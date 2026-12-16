use std::path::Path;

use braces_ir::{FileSemanticFacts, ImportSymbolBinding, SymbolDef};

use crate::dag::{norm_pkg, normalize_rel_path, pkg_can_reach};

use super::symbol_graph::{SymId, SymbolGraph};

const TS_EXTS: &[&str] = &[".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"];

#[derive(Clone, Copy)]
struct OriginSite<'a> {
    file: &'a str,
    line: Option<u32>,
}

impl<'a> OriginSite<'a> {
    fn from_sym(sym: &'a SymbolDef) -> Self {
        Self { file: sym.file_path.as_str(), line: Some(sym.line) }
    }
}

impl SymbolGraph<'_> {
    pub(super) fn resolve_wildcard_reexport_target(&self, sym: &SymbolDef, raw: &str) -> Vec<SymId> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        if trimmed.starts_with("./") || trimmed.starts_with("../") {
            return self.resolve_ts_relative_wildcard(sym, trimmed);
        }
        if trimmed.ends_with("::*") || trimmed == "*" {
            return self.resolve_rust_wildcard(sym, trimmed);
        }
        if trimmed.starts_with('.') {
            return self.resolve_python_relative_wildcard(sym, trimmed);
        }
        self.resolve_named_wildcard(sym, trimmed)
    }

    pub(super) fn resolve_wildcard_import_binding(
        &self,
        file: &FileSemanticFacts,
        binding: &ImportSymbolBinding,
    ) -> Vec<SymId> {
        let src_pkg = self.file_pkg(file);
        let dst = if binding.target_package.is_empty() {
            src_pkg.to_string()
        } else {
            norm_pkg(&binding.target_package)
        };
        if !pkg_can_reach(src_pkg, &dst, self.pkg_reach) {
            return Vec::new();
        }
        let seg_refs: Vec<&str> = binding.target_segments.iter().map(String::as_str).collect();
        let origin = OriginSite { file: file.file_path.as_str(), line: None };
        self.resolve_pkg_wildcard_excluding(origin, &dst, &seg_refs)
    }

    fn resolve_ts_relative_wildcard(&self, sym: &SymbolDef, raw: &str) -> Vec<SymId> {
        let norm_src = normalize_rel_path(&sym.file_path);
        let parent = Path::new(&norm_src)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let target_base = strip_ts_ext(&join_lexical(parent, raw)).to_string();
        let index_base = format!("{target_base}/index");
        self.collect_public_syms_matching(sym, |norm_path| {
            let stem_path = strip_ts_ext(norm_path);
            stem_path == target_base || stem_path == index_base
        })
    }

    fn resolve_python_relative_wildcard(&self, sym: &SymbolDef, raw: &str) -> Vec<SymId> {
        let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        let norm_src = normalize_rel_path(&sym.file_path);
        let dots = compact.bytes().take_while(|&b| b == b'.').count();
        let rest = &compact[dots..];
        let mut parts = python_relative_parent_parts(&norm_src, dots);
        if rest.is_empty() {
            let dir = parts.join("/");
            return self.collect_python_dir_siblings(sym, &norm_src, &dir);
        }
        for seg in rest.split('.').filter(|s| !s.is_empty()) {
            parts.push(seg);
        }
        let base = parts.join("/");
        let py_file = format!("{base}.py");
        let init_file = format!("{base}/__init__.py");
        let exact = self.collect_public_syms_matching(sym, |norm_path| {
            norm_path == py_file || norm_path == init_file
        });
        if !exact.is_empty() || dots > 1 {
            return exact;
        }
        let slash = rest.replace('.', "/");
        let src_pkg = norm_pkg(&sym.package);
        self.collect_public_syms_in_pkg(OriginSite::from_sym(sym), &src_pkg, |p| {
            path_matches_module_suffix(p, &slash)
        })
    }

    fn collect_python_dir_siblings(
        &self,
        sym: &SymbolDef,
        norm_src: &str,
        dir: &str,
    ) -> Vec<SymId> {
        self.collect_public_syms_matching(sym, |norm_path| {
            let path = Path::new(norm_path);
            let is_py = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("py"));
            if norm_path == norm_src || !is_py {
                return false;
            }
            let parent = path.parent().and_then(|p| p.to_str()).unwrap_or("");
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            parent == dir && fname != "__init__.py"
        })
    }

    fn resolve_rust_wildcard(&self, sym: &SymbolDef, raw: &str) -> Vec<SymId> {
        let mod_path = raw.strip_suffix("::*").unwrap_or("").trim();
        if mod_path.is_empty() {
            return Vec::new();
        }
        let src_pkg = norm_pkg(&sym.package);
        let segs: Vec<&str> = mod_path.split("::").filter(|s| !s.is_empty()).collect();
        if let Some(&first) = segs.first() {
            let norm_first = norm_pkg(first);
            if norm_first != src_pkg
                && self.known_pkgs.contains(&norm_first)
                && pkg_can_reach(&src_pkg, &norm_first, self.pkg_reach)
            {
                return self.resolve_pkg_wildcard_target(sym, &norm_first, &segs[1..]);
            }
        }
        let base = resolve_rust_local_base(&normalize_rel_path(&sym.file_path), mod_path);
        let rs_file = format!("{base}.rs");
        let mod_file = format!("{base}/mod.rs");
        let hits = self.collect_public_syms_matching(sym, |norm_path| {
            norm_path == rs_file || norm_path == mod_file
        });
        if !hits.is_empty() {
            return hits;
        }
        segs.last()
            .map(|&last| self.resolve_enum_wildcard(&src_pkg, last))
            .unwrap_or_default()
    }

    fn resolve_named_wildcard(&self, sym: &SymbolDef, raw: &str) -> Vec<SymId> {
        let src_pkg = norm_pkg(&sym.package);
        let mut out = Vec::new();
        if let Some(file) = self.files_by_path.get(sym.file_path.as_str()) {
            for edge in file.imports.iter().filter(|e| e.line == sym.line) {
                let dst = norm_pkg(&edge.target_package);
                if pkg_can_reach(&src_pkg, &dst, self.pkg_reach) {
                    let seg_refs: Vec<&str> =
                        edge.target_segments.iter().map(String::as_str).collect();
                    out.extend(self.resolve_pkg_wildcard_target(sym, &dst, &seg_refs));
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
        let slash = raw.replace('.', "/");
        let py_file = format!("{slash}.py");
        let init_file = format!("{slash}/__init__.py");
        let py_suffix = format!("/{py_file}");
        let init_suffix = format!("/{init_file}");
        self.collect_public_syms_matching(sym, |norm_path| {
            norm_path == py_file
                || norm_path == init_file
                || norm_path.ends_with(&py_suffix)
                || norm_path.ends_with(&init_suffix)
        })
    }

    fn resolve_pkg_wildcard_target(
        &self,
        sym: &SymbolDef,
        dst_pkg: &str,
        sub_segs: &[&str],
    ) -> Vec<SymId> {
        self.resolve_pkg_wildcard_excluding(OriginSite::from_sym(sym), dst_pkg, sub_segs)
    }

    fn resolve_pkg_wildcard_excluding(
        &self,
        origin: OriginSite<'_>,
        dst_pkg: &str,
        sub_segs: &[&str],
    ) -> Vec<SymId> {
        if !sub_segs.is_empty() {
            let sub = sub_segs.join("/");
            let hits = self.collect_public_syms_in_pkg(origin, dst_pkg, |p| {
                path_matches_module_suffix(p, &sub)
            });
            if !hits.is_empty() {
                return hits;
            }
        }
        let barrels = self.collect_public_syms_in_pkg(origin, dst_pkg, is_barrel_file);
        if !barrels.is_empty() {
            return barrels;
        }
        self.collect_public_syms_in_pkg(origin, dst_pkg, |_| true)
    }

    fn collect_public_syms_matching(
        &self,
        sym: &SymbolDef,
        pred: impl Fn(&str) -> bool,
    ) -> Vec<SymId> {
        let origin = OriginSite::from_sym(sym);
        let mut out = Vec::new();
        for &f in &self.files {
            if pred(&normalize_rel_path(&f.file_path)) {
                self.push_public_file_syms(origin, f.file_path.as_str(), &mut out);
            }
        }
        out
    }

    fn collect_public_syms_in_pkg(
        &self,
        origin: OriginSite<'_>,
        dst_pkg: &str,
        pred: impl Fn(&str) -> bool,
    ) -> Vec<SymId> {
        let mut out = Vec::new();
        for &f in &self.files {
            if self.file_pkg(f) == dst_pkg && pred(&normalize_rel_path(&f.file_path)) {
                self.push_public_file_syms(origin, f.file_path.as_str(), &mut out);
            }
        }
        out
    }

    fn push_public_file_syms(&self, origin: OriginSite<'_>, file_path: &str, out: &mut Vec<SymId>) {
        let Some(ids) = self.syms_by_file.get(file_path) else {
            return;
        };
        for &id in ids {
            let target = self.symbols[id];
            let is_origin = target.file_path == origin.file
                && origin.line.is_none_or(|line| target.line == line);
            if target.is_public && !is_origin {
                out.push(id);
            }
        }
    }
}

fn python_relative_parent_parts(norm_src: &str, dots: usize) -> Vec<&str> {
    let mut parts: Vec<&str> = Path::new(norm_src)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for _ in 1..dots {
        parts.pop();
    }
    parts
}

fn resolve_rust_local_base(norm_src: &str, mod_path: &str) -> String {
    let (mut parts, rest) = if let Some(after_crate) = mod_path.strip_prefix("crate::") {
        let src_root = rust_crate_src_root(norm_src);
        (
            src_root.split('/').filter(|s| !s.is_empty()).collect(),
            after_crate,
        )
    } else if mod_path.starts_with("super::") {
        resolve_rust_super_prefix(norm_src, mod_path)
    } else {
        resolve_rust_self_prefix(norm_src, mod_path)
    };
    for seg in rest.split("::").filter(|s| !s.is_empty()) {
        parts.push(seg);
    }
    parts.join("/")
}

fn resolve_rust_super_prefix<'a>(norm_src: &'a str, mod_path: &'a str) -> (Vec<&'a str>, &'a str) {
    let mut parts = rust_parent_dir_parts(norm_src);
    let is_mod_root = matches!(rust_file_stem(norm_src), "mod" | "lib" | "main");
    let mut rem = mod_path;
    let mut first_super = true;
    while let Some(after) = rem.strip_prefix("super::") {
        if !first_super || is_mod_root {
            parts.pop();
        }
        first_super = false;
        rem = after;
    }
    (parts, rem)
}

fn resolve_rust_self_prefix<'a>(norm_src: &'a str, mod_path: &'a str) -> (Vec<&'a str>, &'a str) {
    let mut parts = rust_parent_dir_parts(norm_src);
    let stem = rust_file_stem(norm_src);
    if !stem.is_empty() && !matches!(stem, "mod" | "lib" | "main") {
        parts.push(stem);
    }
    (parts, mod_path.strip_prefix("self::").unwrap_or(mod_path))
}

fn rust_file_stem(norm_src: &str) -> &str {
    Path::new(norm_src)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
}

fn rust_crate_src_root(norm_src: &str) -> &str {
    if let Some(idx) = norm_src.rfind("/src/") {
        return &norm_src[..idx + 4];
    }
    if norm_src.starts_with("src/") {
        return "src";
    }
    ""
}

fn rust_parent_dir_parts(norm_src: &str) -> Vec<&str> {
    Path::new(norm_src)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn join_lexical(base: &str, rel: &str) -> String {
    let mut stack: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn strip_ts_ext(path: &str) -> &str {
    for ext in TS_EXTS {
        if let Some(stripped) = path.strip_suffix(ext) {
            return stripped;
        }
    }
    path
}

fn is_barrel_file(norm_path: &str) -> bool {
    let fname = Path::new(norm_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        fname,
        "lib.rs" | "index.ts" | "index.tsx" | "index.js" | "index.jsx" | "__init__.py"
    )
}

fn path_matches_module_suffix(norm_path: &str, sub: &str) -> bool {
    let clean = strip_ts_ext(norm_path);
    let clean = clean
        .strip_suffix(".rs")
        .or_else(|| clean.strip_suffix(".py"))
        .unwrap_or(clean);
    let exact_mod = format!("/{sub}");
    let dir_barrel = [
        format!("/{sub}/mod"),
        format!("/{sub}/index"),
        format!("/{sub}/__init__"),
    ];
    clean == sub
        || clean.ends_with(&exact_mod)
        || dir_barrel
            .iter()
            .any(|b| clean == b.trim_start_matches('/') || clean.ends_with(b))
}
