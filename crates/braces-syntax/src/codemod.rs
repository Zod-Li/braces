use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use ast_grep_config::{GlobalRules, RuleConfig, from_yaml_string};
use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{
    IgnoreMatcher, MAX_MANIFEST_BYTES, normalize_workspace_rel, read_bounded_regular_file,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::escape_hatches::is_test_path;
use crate::{BracesLang, SyntaxError};

/// Single compiled codemod rule loaded from `codemods/*.yml`.
pub struct LoadedCodemod {
    pub id: String,
    pub language: BracesLang,
    pub postcondition_rule_absent: bool,
    rule: RuleConfig<BracesLang>,
}

/// Planned in-memory rewrite for a single source file (zero disk mutation during planning).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodFileEdit {
    pub file_path: String,
    pub pre_blake3: String,
    pub post_blake3: String,
    pub original_source: String,
    pub rewritten_source: String,
    pub edits_count: usize,
}

/// Reason why a file's codemod edit was rejected (comment-loss, postcondition, symlink, control-plane, or compiler error).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodRejection {
    pub file_path: String,
    pub reason: String,
}

/// Pure in-memory plan produced by [`plan_codemod_on_repo`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodPlan {
    pub spec_ids: Vec<String>,
    pub edits: Vec<CodemodFileEdit>,
    pub rejections: Vec<CodemodRejection>,
}

/// Final transaction report emitted after verifying and committing a [`CodemodPlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodApplyReport {
    pub tx_mode: String,
    pub applied_files: Vec<String>,
    pub rejected: Vec<CodemodRejection>,
    pub total_edits: usize,
}

/// Loads one or more AST codemod specs from YAML (`codemods/*.yml`), requiring `fix:`.
pub fn load_codemod_spec_yaml(raw_yaml: &str) -> Result<Vec<LoadedCodemod>, SyntaxError> {
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(raw_yaml)
        .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
    let mut out = Vec::with_capacity(docs.len());
    let globals = GlobalRules::default();
    for mut doc in docs {
        let Some(obj) = doc.as_object_mut() else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<unknown>")
            .to_string();
        if !obj.contains_key("fix") {
            return Err(SyntaxError::RuleConfig(format!(
                "codemod `{id}` must declare a `fix:` rewrite template"
            )));
        }
        if let Some(val) = obj.remove("postcondition_rule_absent")
            && val.as_bool() != Some(true)
        {
            return Err(SyntaxError::RuleConfig(format!(
                "codemod `{id}` cannot disable `postcondition_rule_absent`; postcondition absence is mandatory"
            )));
        }
        let postcondition = true;
        let clean_yaml = serde_json::to_string(&doc)
            .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
        let rules = from_yaml_string::<BracesLang>(&clean_yaml, &globals)
            .map_err(|err| SyntaxError::RuleConfig(format!("codemod `{id}`: {err}")))?;
        for rule in rules {
            let _ = rule
                .get_fixer()
                .map_err(|err| SyntaxError::RuleConfig(format!("codemod `{id}` fixer: {err}")))?;
            out.push(LoadedCodemod {
                id: rule.id.clone(),
                language: rule.language,
                postcondition_rule_absent: postcondition,
                rule,
            });
        }
    }
    if out.is_empty() {
        return Err(SyntaxError::RuleConfig(
            "codemod spec contains no valid rules".to_string(),
        ));
    }
    Ok(out)
}

/// Counts Tree-sitter comment AST nodes in `source` for fail-closed comment-conservation gating.
#[must_use]
pub fn count_tree_sitter_comments(lang: BracesLang, source: &str) -> usize {
    let ast = AstGrep::new(source, lang);
    ast.root()
        .dfs()
        .filter(|n| is_comment_kind(n.kind().as_ref()))
        .count()
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(
        kind,
        "comment" | "line_comment" | "block_comment" | "multiline_comment" | "doc_comment"
    ) || kind.contains("comment")
}

/// Options controlling [`plan_codemod_on_repo_with_options`].
#[derive(Debug, Clone, Copy, Default)]
pub struct CodemodPlanOptions<'a> {
    pub control_plane_globs: &'a [String],
    pub ignores: &'a [String],
    pub include_tests: bool,
}

/// Plans AST codemod edits across `repo_root` without mutating disk.
///
/// Refuses symlinks, `control_plane_globs`, test files, comment-dropping edits, and postcondition violations.
pub fn plan_codemod_on_repo(
    repo_root: &Path,
    spec_path: &Path,
    control_plane_globs: &[String],
    ignores: &[String],
) -> Result<CodemodPlan, SyntaxError> {
    plan_codemod_on_repo_with_options(
        repo_root,
        spec_path,
        CodemodPlanOptions {
            control_plane_globs,
            ignores,
            include_tests: false,
        },
    )
}

/// Plans AST codemod edits across `repo_root` with explicit test-file inclusion policy.
///
/// Refuses symlinks, `control_plane_globs`, comment-dropping edits, and postcondition violations.
pub fn plan_codemod_on_repo_with_options(
    repo_root: &Path,
    spec_path: &Path,
    opts: CodemodPlanOptions<'_>,
) -> Result<CodemodPlan, SyntaxError> {
    let safe_spec = resolve_safe_spec_path(repo_root, spec_path)?;
    let raw_spec = read_bounded_regular_file(&safe_spec, MAX_MANIFEST_BYTES, "codemod spec")
        .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
    let codemods = load_codemod_spec_yaml(&raw_spec)?;
    let cp_set = build_glob_set(opts.control_plane_globs)?;
    let ignore_matcher = IgnoreMatcher::compile_lossy(opts.ignores);
    let target_langs: BTreeSet<BracesLang> = codemods.iter().map(|c| c.language).collect();

    let mut plan = CodemodPlan {
        spec_ids: codemods.iter().map(|c| c.id.clone()).collect(),
        edits: Vec::new(),
        rejections: Vec::new(),
    };
    let files = collect_candidate_files(repo_root, &target_langs, &ignore_matcher);
    for (rel, lang) in files {
        if cp_set.is_match(&rel) || (!opts.include_tests && is_test_path(&rel)) {
            continue;
        }
        if braces_ir::has_symlink_component(repo_root, Path::new(&rel)) {
            plan.rejections.push(CodemodRejection {
                file_path: rel,
                reason: "refusing symlink path in codemod target".to_string(),
            });
            continue;
        }
        process_file_codemods(repo_root, &rel, lang, &codemods, &mut plan);
    }
    Ok(plan)
}

/// Materializes a [`CodemodPlan`]'s rewritten files into an isolated `$TMPDIR` overlay directory.
///
/// Rejects absolute paths, `..` traversal, symlink components, and canonical escapes outside `overlay_root`.
pub fn write_plan_to_overlay(
    overlay_root: &Path,
    plan: &CodemodPlan,
) -> Result<(), SyntaxError> {
    let overlay_canon = fs::canonicalize(overlay_root)?;
    for edit in &plan.edits {
        let rel = Path::new(&edit.file_path);
        if rel.is_absolute()
            || rel.as_os_str().is_empty()
            || !rel
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(SyntaxError::RuleConfig(format!(
                "refusing overlay write with unsafe path `{}`",
                edit.file_path
            )));
        }
        if braces_ir::has_symlink_component(overlay_root, rel) {
            return Err(SyntaxError::RuleConfig(format!(
                "refusing overlay write through symlink `{}`",
                edit.file_path
            )));
        }
        let dst = overlay_root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
            let parent_canon = fs::canonicalize(parent)?;
            if !parent_canon.starts_with(&overlay_canon) {
                return Err(SyntaxError::RuleConfig(format!(
                    "refusing overlay write escaping root `{}`",
                    edit.file_path
                )));
            }
        }
        fs::write(&dst, &edit.rewritten_source)?;
    }
    Ok(())
}

fn process_file_codemods(
    repo_root: &Path,
    rel_path: &str,
    lang: BracesLang,
    codemods: &[LoadedCodemod],
    plan: &mut CodemodPlan,
) {
    let Ok(original) = fs::read_to_string(repo_root.join(rel_path)) else {
        return;
    };
    let mut current = original.clone();
    let mut total_edits = 0usize;
    let pre_comments = count_tree_sitter_comments(lang, &original);

    for cm in codemods.iter().filter(|c| c.language == lang) {
        match apply_checked_codemod(cm, lang, &current) {
            Ok((next, count)) => {
                current = next;
                total_edits = total_edits.saturating_add(count);
            }
            Err(reason) => {
                plan.rejections.push(CodemodRejection {
                    file_path: rel_path.to_string(),
                    reason,
                });
                return;
            }
        }
    }
    if total_edits == 0 || current == original {
        return;
    }
    let post_comments = count_tree_sitter_comments(lang, &current);
    if post_comments < pre_comments {
        plan.rejections.push(CodemodRejection {
            file_path: rel_path.to_string(),
            reason: format!(
                "comment-loss gate rejected rewrite: comments dropped from {pre_comments} to {post_comments}"
            ),
        });
        return;
    }
    plan.edits.push(CodemodFileEdit {
        file_path: rel_path.to_string(),
        pre_blake3: blake3::hash(original.as_bytes()).to_hex().to_string(),
        post_blake3: blake3::hash(current.as_bytes()).to_hex().to_string(),
        original_source: original,
        rewritten_source: current,
        edits_count: total_edits,
    });
}

fn apply_checked_codemod(
    cm: &LoadedCodemod,
    lang: BracesLang,
    current: &str,
) -> Result<(String, usize), String> {
    let (next, count) = apply_single_codemod(cm, current)
        .ok_or_else(|| format!("codemod `{}` produced invalid UTF-8 rewrite", cm.id))?;
    if count > 0 && cm.postcondition_rule_absent {
        let post_ast = AstGrep::new(&next, lang);
        let remaining = post_ast.root().find_all(&cm.rule.matcher).count();
        if remaining > 0 {
            return Err(format!(
                "postcondition_rule_absent failed for `{}`: {remaining} match(es) remain",
                cm.id
            ));
        }
    }
    Ok((next, count))
}

fn apply_single_codemod(cm: &LoadedCodemod, source: &str) -> Option<(String, usize)> {
    let Ok(fixers) = cm.rule.get_fixer() else {
        return Some((source.to_string(), 0));
    };
    let Some(fixer) = fixers.first() else {
        return Some((source.to_string(), 0));
    };
    let ast: AstGrep<StrDoc<BracesLang>> = AstGrep::new(source, cm.language);
    let mut raw_edits: Vec<(usize, usize, Vec<u8>)> = ast
        .root()
        .find_all(&cm.rule.matcher)
        .map(|nm| {
            let edit = nm.make_edit(&cm.rule.matcher, fixer);
            (edit.position, edit.position + edit.deleted_length, edit.inserted_text)
        })
        .collect();
    if raw_edits.is_empty() {
        return Some((source.to_string(), 0));
    }
    raw_edits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut non_overlapping = Vec::new();
    let mut last_end = 0usize;
    for (start, end, replacement) in raw_edits {
        if start >= last_end && end <= source.len() {
            non_overlapping.push((start, end, replacement));
            last_end = end;
        }
    }
    let count = non_overlapping.len();
    let mut bytes = source.as_bytes().to_vec();
    for (start, end, replacement) in non_overlapping.into_iter().rev() {
        bytes.splice(start..end, replacement);
    }
    let rewritten = String::from_utf8(bytes).ok()?;
    Some((rewritten, count))
}

fn collect_candidate_files(
    repo_root: &Path,
    target_langs: &BTreeSet<BracesLang>,
    ignores: &IgnoreMatcher,
) -> Vec<(String, BracesLang)> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(repo_root).hidden(false).git_ignore(true).build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(lang) = BracesLang::from_extension(path) else {
            continue;
        };
        if !target_langs.contains(&lang) {
            continue;
        }
        let rel = normalize_workspace_rel(&path.strip_prefix(repo_root).unwrap_or(path).to_string_lossy());
        if rel.starts_with(".git/") || ignores.is_ignored(&rel) {
            continue;
        }
        out.push((rel, lang));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, SyntaxError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat).map_err(|e| SyntaxError::RuleConfig(e.to_string()))?);
    }
    builder
        .build()
        .map_err(|e| SyntaxError::RuleConfig(e.to_string()))
}

fn resolve_safe_spec_path(repo_root: &Path, spec_path: &Path) -> Result<PathBuf, SyntaxError> {
    let canon_root = fs::canonicalize(repo_root).map_err(|err| {
        SyntaxError::RuleConfig(format!(
            "cannot canonicalize repo_root `{}`: {err}",
            repo_root.display()
        ))
    })?;
    let (base, rel) = if spec_path.is_relative() {
        (repo_root, spec_path)
    } else if let Ok(r) = spec_path.strip_prefix(repo_root) {
        (repo_root, r)
    } else if let Ok(r) = spec_path.strip_prefix(&canon_root) {
        (canon_root.as_path(), r)
    } else {
        return Err(SyntaxError::RuleConfig(format!(
            "refusing codemod spec outside repo_root: `{}`",
            spec_path.display()
        )));
    };
    if rel.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SyntaxError::RuleConfig(format!(
            "refusing parent-dir traversal in codemod spec path: `{}`",
            spec_path.display()
        )));
    }
    if braces_ir::has_symlink_component(base, rel) {
        return Err(SyntaxError::RuleConfig(format!(
            "refusing symlink component in codemod spec path: `{}`",
            spec_path.display()
        )));
    }
    let candidate = base.join(rel);
    let canon_spec = fs::canonicalize(&candidate).map_err(|err| {
        SyntaxError::RuleConfig(format!(
            "cannot resolve codemod spec `{}`: {err}",
            candidate.display()
        ))
    })?;
    if !canon_spec.starts_with(&canon_root) {
        return Err(SyntaxError::RuleConfig(format!(
            "refusing codemod spec escaping repo_root: `{}`",
            spec_path.display()
        )));
    }
    Ok(candidate)
}
