mod go_imports;
mod jvm_fqn;
mod jvm_fqn_guard;
mod py_go;
mod ts_jvm;

use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DagConfig, ImportEdge, ImportSymbolBinding, WildcardReexport};
use braces_syntax::BracesLang;

use crate::extractor::resolve_package;
use braces_syntax::WorkspacePackageRegistry;
use crate::rust_imports::collect_rust_import;

use self::go_imports::collect_go_import;
use self::jvm_fqn::collect_jvm_import;
use self::py_go::{collect_python_import, precollect_python_dyn_aliases};
use self::ts_jvm::collect_ts_import;

/// Extracted imports, symbol bindings, and barrel re-export names for one file.
pub struct ExtractedImports {
    pub edges: Vec<ImportEdge>,
    pub reexports: Vec<String>,
    pub wildcard_reexports: Vec<WildcardReexport>,
    pub bindings: Vec<ImportSymbolBinding>,
}

#[derive(Default)]
pub(crate) struct PyDynImportAliases {
    pub importlib_mods: BTreeSet<String>,
    pub import_module_fns: BTreeSet<String>,
    pub builtins_mods: BTreeSet<String>,
    pub dunder_import_fns: BTreeSet<String>,
}

#[derive(Default)]
pub(crate) struct ImportSink {
    pub edges: Vec<ImportEdge>,
    pub reexports: BTreeSet<String>,
    pub wildcard_reexports: Vec<WildcardReexport>,
    pub bindings: Vec<ImportSymbolBinding>,
    pub rust_extern_aliases: BTreeMap<String, String>,
    pub py_dyn: PyDynImportAliases,
}

pub(crate) struct ImportCtx<'a> {
    pub rel_path: &'a str,
    pub src_pkg: &'a str,
    pub cfg: &'a DagConfig,
    pub known_pkgs: &'a BTreeSet<String>,
    pub deny_roots: &'a BTreeSet<String>,
    pub registry: Option<&'a WorkspacePackageRegistry>,
}

impl ImportCtx<'_> {
    pub(crate) fn resolve_pkg_alias(&self, raw: &str) -> String {
        if let Some(reg) = self.registry {
            if let Some(scoped) = reg.resolve_scoped_dep_alias(self.src_pkg, raw) {
                return scoped.to_string();
            }
            if let Some(canon) = reg.resolve_package_alias(raw) {
                return canon.to_string();
            }
        }
        raw.trim().replace('_', "-")
    }

    pub(crate) fn resolve_path_pkg(&self, probe_rel: &str) -> String {
        if let Some(reg) = self.registry {
            reg.resolve_package_for_path(probe_rel, None, self.cfg)
        } else {
            resolve_package(probe_rel, self.cfg)
        }
    }

    pub(crate) fn strip_pkg_prefix_for_probe(
        &self,
        probe_rel: &str,
        segs: &[String],
        pkg: &str,
    ) -> Vec<String> {
        if let Some(dir) = self.registry.and_then(|r| r.matched_manifest_dir(probe_rel)) {
            let dsegs: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= dsegs.len()
                && segs[..dsegs.len()].iter().map(String::as_str).eq(dsegs.iter().copied())
            {
                return strip_leading_src_or_dist(&segs[dsegs.len()..]);
            }
        }
        strip_package_prefix_segments(segs, pkg)
    }
}

/// File path and resolved source package passed to [`extract_imports_and_reexports_with_registry`].
#[derive(Debug, Clone, Copy)]
pub struct ImportExtractTarget<'a> {
    pub rel_path: &'a str,
    pub src_pkg: &'a str,
}

/// Extracts all cross-package imports, symbol bindings, and re-exports using an optional package registry.
#[must_use]
pub fn extract_imports_and_reexports_with_registry(
    target: ImportExtractTarget<'_>,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
) -> ExtractedImports {
    let rel_path = target.rel_path;
    let src_pkg = target.src_pkg;
    let known_pkgs = build_known_packages(cfg, registry);
    let deny_roots = collect_deny_roots(cfg);
    let mut sink = ImportSink::default();
    let ctx = ImportCtx {
        rel_path,
        src_pkg,
        cfg,
        known_pkgs: &known_pkgs,
        deny_roots: &deny_roots,
        registry,
    };

    if lang == BracesLang::Python {
        precollect_python_dyn_aliases(&root.root(), &mut sink.py_dyn);
    }
    for node in root.root().dfs() {
        let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
        match lang {
            BracesLang::Python => collect_python_import(&ctx, line, &node, &mut sink),
            BracesLang::Rust => collect_rust_import(&ctx, line, &node, &mut sink),
            BracesLang::Go => collect_go_import(&ctx, line, &node, &mut sink),
            BracesLang::Java | BracesLang::Kotlin => {
                collect_jvm_import(&ctx, line, &node, lang, &mut sink);
            }
            BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
                collect_ts_import(&ctx, line, &node, &mut sink);
            }
            _ => {}
        }
    }

    ExtractedImports {
        edges: sink.edges,
        reexports: sink.reexports.into_iter().collect(),
        wildcard_reexports: sink.wildcard_reexports,
        bindings: sink.bindings,
    }
}

/// Extracts Java/Kotlin declared `package foo.bar;` identifier if present via the unified header lexer.
#[must_use]
pub fn extract_jvm_declared_package(
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> Option<String> {
    if !matches!(lang, BracesLang::Java | BracesLang::Kotlin) {
        return None;
    }
    braces_syntax::scan_source_header(lang, &root.root().text()).package_name
}

fn build_known_packages(
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
) -> BTreeSet<String> {
    let base_pkgs = collect_base_packages(cfg, registry);
    let mut known_pkgs = base_pkgs.clone();
    for norm in cfg
        .deny_imports
        .iter()
        .flat_map(|rule| rule.deny.iter())
        .map(|p| p.trim().replace('_', "-"))
    {
        if !norm.is_empty()
            && !norm.contains('*')
            && !is_strict_subpath_of_any(&norm, &base_pkgs)
        {
            known_pkgs.insert(norm);
        }
    }
    known_pkgs
}

fn collect_base_packages(
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
) -> BTreeSet<String> {
    let mut base_pkgs: BTreeSet<String> = cfg
        .layers
        .iter()
        .flat_map(|layer| layer.packages.iter())
        .map(|p| p.trim().replace('_', "-"))
        .filter(|p| !p.is_empty())
        .collect();
    if let Some(reg) = registry {
        base_pkgs.extend(reg.known_packages());
    }
    base_pkgs
}

fn is_strict_subpath_of_any(candidate: &str, base_pkgs: &BTreeSet<String>) -> bool {
    base_pkgs.iter().any(|pkg| {
        candidate.strip_prefix(pkg.as_str()).is_some_and(|rest| {
            rest.starts_with('.') || rest.starts_with('/') || rest.starts_with("::")
        })
    })
}

fn collect_deny_roots(cfg: &DagConfig) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    for rule in &cfg.deny_imports {
        for raw in &rule.deny {
            let trimmed = raw.trim();
            if trimmed.starts_with('*') {
                roots.insert("*".to_string());
                continue;
            }
            let head = trimmed
                .split("::")
                .next()
                .unwrap_or(trimmed)
                .split(['/', '.'])
                .next()
                .unwrap_or(trimmed)
                .trim_end_matches('*')
                .trim();
            if !head.is_empty() {
                roots.insert(head.to_ascii_lowercase());
                roots.insert(head.replace('_', "-").to_ascii_lowercase());
            }
        }
    }
    roots
}

fn strip_leading_src_or_dist(rest: &[String]) -> Vec<String> {
    if rest.first().is_some_and(|s| matches!(s.as_str(), "src" | "dist")) {
        rest[1..].to_vec()
    } else {
        rest.to_vec()
    }
}

pub(crate) fn strip_package_prefix_segments(segs: &[String], pkg: &str) -> Vec<String> {
    let norm_pkg = pkg.replace('_', "-");
    let pkg_tail = norm_pkg.rsplit(['/', '.']).next().unwrap_or(&norm_pkg);
    let mut start = None;
    for (idx, seg) in segs.iter().enumerate() {
        let ns = seg.replace('_', "-");
        if ns == norm_pkg || ns == pkg_tail {
            start = Some(idx + 1);
        }
    }
    start.map_or_else(|| segs.to_vec(), |s| strip_leading_src_or_dist(&segs[s..]))
}

pub(super) fn match_dotted_package(
    segs: &[String],
    known_pkgs: &BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    if segs.is_empty() {
        return None;
    }
    if let Some(hit) = match_longest_window(segs, ".", known_pkgs) {
        return Some(hit);
    }
    Some((segs[0].clone(), segs[1..].to_vec()))
}

pub(super) fn match_slash_package(
    segs: &[String],
    known_pkgs: &BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    match_longest_window(segs, "/", known_pkgs)
}

pub(super) fn match_prefix_window(
    segs: &[String],
    sep: &str,
    known_pkgs: &BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    for len in (1..=segs.len()).rev() {
        let candidate = segs[..len].join(sep).replace('_', "-");
        if known_pkgs.contains(&candidate) {
            return Some((candidate, segs[len..].to_vec()));
        }
    }
    None
}

pub(super) fn match_longest_window(
    segs: &[String],
    sep: &str,
    known_pkgs: &BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    for len in (1..=segs.len()).rev() {
        for start in 0..=(segs.len() - len) {
            let candidate = segs[start..start + len].join(sep).replace('_', "-");
            if known_pkgs.contains(&candidate) {
                return Some((candidate, segs[start + len..].to_vec()));
            }
        }
    }
    None
}
