use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use braces_ir::{FileSemanticFacts, ImportEdge};
use globset::GlobSet;

use super::norm_pkg;

pub(super) const ROOT_BARREL_STEMS: &[&str] = &["lib", "mod", "index", "__init__"];

#[derive(Debug, Default)]
struct PackageModuleInfo {
    submodules: BTreeSet<String>,
    root_barrel_exports: BTreeSet<String>,
    public_seam_prefixes: BTreeSet<Vec<String>>,
    pkg_dirs: BTreeSet<String>,
    has_explicit_seam: bool,
    has_root_barrel: bool,
    has_private_submodule: bool,
}

/// Real package submodule tree constructed from workspace [`FileSemanticFacts`].
#[derive(Debug, Default)]
pub(super) struct PackageModuleTree {
    packages: BTreeMap<String, PackageModuleInfo>,
    jvm_roots: BTreeMap<String, Vec<String>>,
    explicit_pkg_public: BTreeMap<String, GlobSet>,
}

impl PackageModuleTree {
    pub(super) fn build(
        facts: &[&FileSemanticFacts],
        seam_names: &BTreeSet<&str>,
        public_root_globs: &GlobSet,
        explicit_pkg_public: BTreeMap<String, GlobSet>,
    ) -> Self {
        let jvm_roots = compute_jvm_pkg_lcp_roots(facts, seam_names);
        let mut packages: BTreeMap<String, PackageModuleInfo> = BTreeMap::new();
        for f in facts {
            let pkg = norm_pkg(&f.package);
            if pkg.is_empty() || pkg == "<root>" {
                continue;
            }
            let info = packages.entry(pkg.clone()).or_default();
            let reg_ctx = PkgFileRegisterCtx {
                norm_package: &pkg,
                seams: seam_names,
                jvm_root: jvm_roots.get(&pkg).map(Vec::as_slice),
                public_root_globs,
            };
            register_file_in_pkg(f, &reg_ctx, info);
        }
        Self {
            packages,
            jvm_roots,
            explicit_pkg_public,
        }
    }

    pub(super) fn file_rel_segments(&self, f: &FileSemanticFacts) -> Vec<String> {
        let pkg = norm_pkg(&f.package);
        let jvm_root = self.jvm_roots.get(&pkg).map(Vec::as_slice);
        relative_segments_inside_pkg(&f.file_path, &pkg, &f.language, jvm_root)
    }

    pub(super) fn is_private_seam_bypass(
        &self,
        edge: &ImportEdge,
        seams: &BTreeSet<&str>,
    ) -> bool {
        let eff_segs = if edge.target_segments.len() >= 2
            && matches!(edge.target_segments[0].as_str(), "src" | "dist")
        {
            &edge.target_segments[1..]
        } else {
            &edge.target_segments[..]
        };
        let Some(first) = eff_segs.first() else {
            return false;
        };
        if has_explicit_private_segment(eff_segs, seams) {
            return true;
        }
        let dst = norm_pkg(&edge.target_package);
        if let Some(explicit) = self.explicit_pkg_public.get(&dst) {
            return !self.matches_explicit_public(&dst, explicit, eff_segs);
        }
        let seg0 = strip_code_ext(first);
        if seams.contains(seg0) {
            return false;
        }
        if let Some(info) = self.packages.get(&dst) {
            if matches_public_seam_prefix(&info.public_seam_prefixes, eff_segs) {
                return false;
            }
            return has_submodule(&info.submodules, seg0) && info.enforces_seam_boundary();
        }
        fallback_unknown_pkg_bypass(edge, seg0, seams)
    }

    pub(super) fn is_member_binding_private_seam_bypass(
        &self,
        dst_pkg: &str,
        member: &str,
        seams: &BTreeSet<&str>,
    ) -> bool {
        let clean = strip_code_ext(member.trim());
        if clean.is_empty() || clean == "*" || seams.contains(clean) {
            return false;
        }
        let dst = norm_pkg(dst_pkg);
        if let Some(explicit) = self.explicit_pkg_public.get(&dst) {
            let segs = [clean.to_string()];
            return !self.matches_explicit_public(&dst, explicit, &segs);
        }
        if let Some(info) = self.packages.get(&dst) {
            if info.root_barrel_exports.contains(clean) {
                return false;
            }
            return (is_explicit_private_name(clean) || has_submodule(&info.submodules, clean))
                && info.enforces_seam_boundary();
        }
        is_explicit_private_name(clean)
    }

    fn matches_explicit_public(
        &self,
        dst: &str,
        explicit: &GlobSet,
        eff_segs: &[String],
    ) -> bool {
        let raw_joined = eff_segs.join("/");
        let stripped_joined = eff_segs
            .iter()
            .map(|s| strip_code_ext(s))
            .collect::<Vec<_>>()
            .join("/");
        if explicit.is_match(&raw_joined) || explicit.is_match(&stripped_joined) {
            return true;
        }
        let Some(info) = self.packages.get(dst) else {
            return false;
        };
        info.pkg_dirs.iter().any(|dir| {
            let pref_raw = format!("{dir}/{raw_joined}");
            let pref_stripped = format!("{dir}/{stripped_joined}");
            explicit.is_match(&pref_raw) || explicit.is_match(&pref_stripped)
        })
    }

    pub(super) fn has_non_seam_submodule(&self, pkg: &str, seg: &str, seams: &BTreeSet<&str>) -> bool {
        if seams.contains(seg) {
            return false;
        }
        let Some(info) = self.packages.get(&norm_pkg(pkg)) else {
            return true;
        };
        if info.submodules.is_empty() {
            return true;
        }
        has_submodule(&info.submodules, seg)
    }
}

impl PackageModuleInfo {
    const fn enforces_seam_boundary(&self) -> bool {
        self.has_explicit_seam || self.has_root_barrel || self.has_private_submodule
    }
}

fn has_explicit_private_segment(segments: &[String], seams: &BTreeSet<&str>) -> bool {
    segments.iter().any(|seg| {
        let clean = strip_code_ext(seg);
        !seams.contains(clean) && is_explicit_private_name(clean)
    })
}

pub(super) fn is_explicit_private_name(clean: &str) -> bool {
    (clean.starts_with('_') && clean != "__init__") || clean == "internal"
}

fn compute_jvm_pkg_lcp_roots(
    facts: &[&FileSemanticFacts],
    seam_names: &BTreeSet<&str>,
) -> BTreeMap<String, Vec<String>> {
    let mut dir_lists: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    for f in facts {
        if !matches!(f.language.as_str(), "java" | "kotlin") {
            continue;
        }
        let pkg = norm_pkg(&f.package);
        if pkg.is_empty() || pkg == "<root>" {
            continue;
        }
        let segs = relative_segments_inside_pkg(&f.file_path, &pkg, &f.language, None);
        if segs.len() >= 2 {
            dir_lists.entry(pkg).or_default().push(segs[..segs.len() - 1].to_vec());
        }
    }
    let mut roots = BTreeMap::new();
    for (pkg, dirs) in dir_lists {
        if let Some(lcp) = lcp_jvm_dirs(&dirs, seam_names) {
            roots.insert(pkg, lcp);
        }
    }
    roots
}

fn lcp_jvm_dirs(dirs: &[Vec<String>], seam_names: &BTreeSet<&str>) -> Option<Vec<String>> {
    let mut prefix = dirs.first()?.clone();
    for d in dirs.iter().skip(1) {
        let common = prefix.iter().zip(d.iter()).take_while(|(a, b)| a == b).count();
        prefix.truncate(common);
    }
    while prefix.len() > 1 {
        let last = prefix[prefix.len() - 1].as_str();
        if seam_names.contains(last) || is_explicit_private_name(last) {
            prefix.pop();
        } else {
            break;
        }
    }
    (!prefix.is_empty()).then_some(prefix)
}

struct PkgFileRegisterCtx<'a> {
    norm_package: &'a str,
    seams: &'a BTreeSet<&'a str>,
    jvm_root: Option<&'a [String]>,
    public_root_globs: &'a GlobSet,
}

fn register_file_in_pkg(
    f: &FileSemanticFacts,
    ctx: &PkgFileRegisterCtx<'_>,
    info: &mut PackageModuleInfo,
) {
    let rel_segs =
        relative_segments_inside_pkg(&f.file_path, ctx.norm_package, &f.language, ctx.jvm_root);
    if rel_segs.is_empty() {
        return;
    }
    record_pkg_dir_prefix(&f.file_path, &rel_segs, info);
    if ctx.public_root_globs.is_match(&f.file_path)
        && !has_explicit_private_segment(&rel_segs, ctx.seams)
    {
        record_public_seam_prefix(&rel_segs, info);
    }
    if rel_segs.len() == 1 {
        register_root_level_file(f, &rel_segs[0], ctx.seams, info);
        return;
    }
    record_submod(&rel_segs[0], ctx.seams, info);
}

fn register_root_level_file(
    f: &FileSemanticFacts,
    file_seg: &str,
    seams: &BTreeSet<&str>,
    info: &mut PackageModuleInfo,
) {
    let stem = strip_code_ext(file_seg);
    if ROOT_BARREL_STEMS.contains(&stem) {
        info.has_root_barrel = true;
        for name in f.declared_types.iter().chain(&f.reexports) {
            if name != "*" {
                info.root_barrel_exports.insert(name.clone());
            }
        }
        return;
    }
    let is_dir_scoped_lang = matches!(f.language.as_str(), "java" | "kotlin" | "go");
    if !is_dir_scoped_lang && stem != "main" && !stem.is_empty() {
        record_submod(stem, seams, info);
    }
}

fn record_pkg_dir_prefix(file_path: &str, rel_segs: &[String], info: &mut PackageModuleInfo) {
    let norm = file_path.replace('\\', "/");
    let suffix = rel_segs.join("/");
    if let Some(prefix) = norm.strip_suffix(&suffix) {
        let trimmed = prefix.trim_end_matches('/').trim_start_matches("./");
        if !trimmed.is_empty() {
            info.pkg_dirs.insert(trimmed.to_string());
        }
    }
}

fn record_public_seam_prefix(rel_segs: &[String], info: &mut PackageModuleInfo) {
    let mut normalized: Vec<String> = rel_segs
        .iter()
        .map(|s| strip_code_ext(s).replace('-', "_"))
        .collect();
    if let Some(last) = normalized.last()
        && ROOT_BARREL_STEMS.contains(&last.as_str())
    {
        normalized.pop();
    }
    if normalized.is_empty() {
        info.has_root_barrel = true;
        return;
    }
    info.has_explicit_seam = true;
    info.public_seam_prefixes.insert(normalized.clone());
    if normalized.len() >= 2 {
        info.public_seam_prefixes
            .insert(normalized[..normalized.len() - 1].to_vec());
    }
}

fn matches_public_seam_prefix(prefixes: &BTreeSet<Vec<String>>, eff_segs: &[String]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    let norm_eff: Vec<String> = eff_segs
        .iter()
        .map(|s| strip_code_ext(s).replace('-', "_"))
        .collect();
    prefixes.iter().any(|pref| {
        norm_eff.len() >= pref.len() && norm_eff[..pref.len()] == pref[..]
    })
}

fn record_submod(seg: &str, seams: &BTreeSet<&str>, info: &mut PackageModuleInfo) {
    info.submodules.insert(seg.to_string());
    if seams.contains(seg) && !ROOT_BARREL_STEMS.contains(&seg) {
        info.has_explicit_seam = true;
    }
    if (seg.starts_with('_') && seg != "__init__") || seg == "internal" {
        info.has_private_submodule = true;
    }
}

fn relative_segments_inside_pkg(
    file_path: &str,
    norm_pkg_name: &str,
    lang: &str,
    jvm_root: Option<&[String]>,
) -> Vec<String> {
    let norm = file_path.replace('\\', "/");
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Vec::new();
    }
    let pkg_tail = norm_pkg_name
        .rsplit(['/', '.'])
        .next()
        .unwrap_or(norm_pkg_name);
    let mut start = 0usize;
    for (idx, seg) in segs.iter().enumerate() {
        let norm_seg = seg.replace('_', "-");
        if norm_seg == norm_pkg_name || norm_seg == pkg_tail {
            if start > 0
                && segs[start..idx]
                    .iter()
                    .any(|s| is_explicit_private_name(strip_code_ext(s)))
            {
                break;
            }
            start = idx + 1;
        }
    }
    let mut rest: Vec<String> = segs[start..].iter().map(|s| (*s).to_string()).collect();
    if matches!(lang, "java" | "kotlin") {
        rest = strip_jvm_source_prefix(rest, norm_pkg_name, jvm_root);
    } else if rest.len() >= 2 && rest[0] == "src" {
        rest.remove(0);
    }
    rest
}

fn strip_jvm_source_prefix(
    mut segs: Vec<String>,
    norm_pkg_name: &str,
    jvm_root: Option<&[String]>,
) -> Vec<String> {
    if let Some(pos) = segs
        .iter()
        .position(|s| matches!(s.as_str(), "java" | "kotlin"))
    {
        segs = segs[pos + 1..].to_vec();
    } else if segs.len() >= 2 && segs[0] == "src" {
        segs.remove(0);
    }
    if let Some(root) = jvm_root
        && segs.len() > root.len()
        && segs[..root.len()] == *root
    {
        return segs[root.len()..].to_vec();
    }
    let pkg_parts: Vec<&str> = norm_pkg_name.split('.').filter(|s| !s.is_empty()).collect();
    if pkg_parts.len() >= 2
        && segs.len() > pkg_parts.len()
        && segs
            .iter()
            .zip(pkg_parts.iter())
            .all(|(a, b)| a.replace('_', "-") == *b)
    {
        segs = segs[pkg_parts.len()..].to_vec();
    }
    segs
}

fn has_submodule(submods: &BTreeSet<String>, seg: &str) -> bool {
    submods.contains(seg)
        || submods.contains(&seg.replace('-', "_"))
        || submods.contains(&seg.replace('_', "-"))
}

fn fallback_unknown_pkg_bypass(edge: &ImportEdge, seg0: &str, seams: &BTreeSet<&str>) -> bool {
    let ext = Path::new(&edge.source_file)
        .extension()
        .and_then(|e| e.to_str());
    let starts_lower = seg0.chars().next().is_some_and(char::is_lowercase);
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("py")) {
        return starts_lower && !seams.contains(seg0);
    }
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("rs")) && edge.target_segments.len() >= 2 {
        return starts_lower && !seams.contains(seg0);
    }
    false
}

pub(super) fn strip_code_ext(seg: &str) -> &str {
    for ext in [".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".go", ".java", ".kt"] {
        if let Some(stem) = seg.strip_suffix(ext) {
            return stem;
        }
    }
    seg
}
