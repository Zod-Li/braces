use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use braces_ir::{DagConfig, Ecosystem, ImportEdge};

use crate::jvm_manifests::{parse_gradle_build, parse_maven_pom};
use crate::manifest_deps::{
    ParsedManifest, compute_manifest_digest, parse_cargo_manifest,
    parse_cargo_workspace_dep_renames, parse_go_mod_manifest, parse_package_json_manifest,
    parse_pyproject_manifest,
};
use crate::pkg_discover::{
    discover_workspace_files, reconcile_jvm_packages_and_aliases, rel_unix,
};
use crate::registry_digest::{
    PendingManifestEdges, RegistryDigestInputs, align_with_configured_pkg,
    collect_configured_pkg_names, finalize_registry_digest, format_resolved_ts_type_source,
    match_go_module_target_dir, resolve_pending_edges, resolve_scoped_dep_aliases,
};
use crate::ts_paths::TsPathResolver;

/// Resolution state of a Go import path against local workspace directory `package` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GoDirPkgResolution<'a> {
    Resolved(&'a str),
    Ambiguous,
    NotWorkspaceModule,
}

/// Workspace-wide package registry built in a single recursive walk over manifests and configs.
#[derive(Debug, Clone, Default)]
pub struct WorkspacePackageRegistry {
    dir_to_pkg: BTreeMap<String, String>,
    eco_dir_to_pkg: BTreeMap<(Ecosystem, String), String>,
    go_dir_to_module: BTreeMap<String, String>,
    name_aliases: BTreeMap<String, String>,
    scoped_dep_aliases: BTreeMap<(String, String), String>,
    manifest_edges: Vec<ImportEdge>,
    manifest_digest: String,
    ts_resolver: TsPathResolver,
    root_ts_stems: BTreeSet<String>,
    root_py_stems: BTreeSet<String>,
    jvm_declared_pkgs: BTreeSet<String>,
    jvm_owner_roots: BTreeMap<String, String>,
    go_dir_pkg_names: BTreeMap<String, String>,
    go_ambiguous_dirs: BTreeSet<String>,
}

struct RegistryBuilder {
    cfg_pkgs: BTreeMap<String, String>,
    scoped_ws_renames: BTreeMap<String, BTreeMap<String, String>>,
    dir_to_pkg: BTreeMap<String, String>,
    eco_dir_to_pkg: BTreeMap<(Ecosystem, String), String>,
    go_dir_to_module: BTreeMap<String, String>,
    name_aliases: BTreeMap<String, String>,
    pending_renames: Vec<(String, String, String)>,
    pending: Vec<PendingManifestEdges>,
}

impl RegistryBuilder {
    fn from_manifests(
        repo_root: &Path,
        manifests: &[std::path::PathBuf],
        dag_cfg: &DagConfig,
    ) -> Self {
        let mut scoped_ws_renames: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for path in manifests {
            if path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml") {
                let renames = parse_cargo_workspace_dep_renames(path);
                if !renames.is_empty() {
                    let dir_rel = manifest_dir_rel(repo_root, path);
                    scoped_ws_renames
                        .entry(dir_rel)
                        .or_default()
                        .extend(renames);
                }
            }
        }
        let mut builder = Self {
            cfg_pkgs: collect_configured_pkg_names(dag_cfg),
            scoped_ws_renames,
            dir_to_pkg: BTreeMap::new(),
            eco_dir_to_pkg: BTreeMap::new(),
            go_dir_to_module: BTreeMap::new(),
            name_aliases: BTreeMap::new(),
            pending_renames: Vec::new(),
            pending: Vec::new(),
        };
        for path in manifests {
            builder.register_manifest_file(repo_root, path);
        }
        builder
    }

    fn cargo_ws_renames_for(&self, dir_rel: &str) -> BTreeMap<String, String> {
        let mut best: Option<(&str, &BTreeMap<String, String>)> = None;
        for (ws_dir, renames) in &self.scoped_ws_renames {
            let matches =
                ws_dir.is_empty() || dir_rel == ws_dir || dir_rel.starts_with(&format!("{ws_dir}/"));
            if matches && best.is_none_or(|(prev, _)| ws_dir.len() > prev.len()) {
                best = Some((ws_dir.as_str(), renames));
            }
        }
        best.map_or_else(BTreeMap::new, |(_, map)| map.clone())
    }
}

impl WorkspacePackageRegistry {
    /// Recursively discovers all workspace manifests, TS path aliases, and lock/config digests.
    #[must_use]
    pub fn discover(repo_root: &Path, ignores: &[String], dag_cfg: &DagConfig) -> Self {
        let found = discover_workspace_files(repo_root, ignores);
        let mut builder = RegistryBuilder::from_manifests(repo_root, &found.manifests, dag_cfg);
        let jvm_reconciled = reconcile_jvm_packages_and_aliases(
            &found.jvm_file_pkgs,
            dag_cfg,
            &builder.cfg_pkgs,
            &builder.dir_to_pkg,
            &mut builder.name_aliases,
        );
        let manifest_edges = resolve_pending_edges(&builder.pending, &builder.name_aliases);
        let scoped_dep_aliases =
            resolve_scoped_dep_aliases(&builder.pending_renames, &builder.name_aliases);
        let ts_resolver = TsPathResolver::from_config_files(repo_root, &found.tsconfigs)
            .with_known_ts_files(found.ts_rel_files.clone());
        let mut digest_files = found.digest_files;
        digest_files.extend(ts_resolver.loaded_files().iter().cloned());
        digest_files.sort();
        digest_files.dedup();
        let raw_digest = compute_manifest_digest(repo_root, &digest_files);
        let manifest_digest = finalize_registry_digest(&RegistryDigestInputs {
            raw_file_digest: &raw_digest,
            dag_cfg,
            dir_to_pkg: &builder.dir_to_pkg,
            eco_dir_to_pkg: &builder.eco_dir_to_pkg,
            go_dir_to_module: &builder.go_dir_to_module,
            name_aliases: &builder.name_aliases,
            scoped_dep_aliases: &scoped_dep_aliases,
            root_ts_stems: &found.root_ts_stems,
            root_py_stems: &found.root_py_stems,
            ts_rel_files: &found.ts_rel_files,
            jvm_declared_pkgs: &jvm_reconciled.declared_pkgs,
            jvm_owner_roots: &jvm_reconciled.owner_lcp_roots,
            go_dir_pkg_names: &found.go_dir_pkg_names,
            go_ambiguous_dirs: &found.go_ambiguous_dirs,
        });
        Self {
            dir_to_pkg: builder.dir_to_pkg,
            eco_dir_to_pkg: builder.eco_dir_to_pkg,
            go_dir_to_module: builder.go_dir_to_module,
            name_aliases: builder.name_aliases,
            scoped_dep_aliases,
            manifest_edges,
            manifest_digest,
            ts_resolver,
            root_ts_stems: found.root_ts_stems,
            root_py_stems: found.root_py_stems,
            jvm_declared_pkgs: jvm_reconciled.declared_pkgs,
            jvm_owner_roots: jvm_reconciled.owner_lcp_roots,
            go_dir_pkg_names: found.go_dir_pkg_names,
            go_ambiguous_dirs: found.go_ambiguous_dirs,
        }
    }

    /// Resolves the canonical package owning `rel_path` via 2D `(Ecosystem, Dir)` longest prefix, falling back to `dag_cfg`.
    #[must_use]
    pub fn resolve_package_for_path(
        &self,
        rel_path: &str,
        jvm_pkg: Option<&str>,
        dag_cfg: &DagConfig,
    ) -> String {
        let norm = rel_path.replace('\\', "/");
        let eco = Ecosystem::from_path(&norm);
        if let Some((matched_dir, pkg)) = self.longest_eco_dir_prefix_match(eco, &norm) {
            if matched_dir.is_empty()
                && let Some(sub_pkg) = match_explicit_configured_pkg(&norm, jvm_pkg, dag_cfg)
            {
                return sub_pkg;
            }
            return pkg.to_string();
        }
        if matches!(eco, Ecosystem::Other | Ecosystem::Shell | Ecosystem::Sql)
            && let Some((matched_dir, pkg)) = self.longest_dir_prefix_match(&norm)
        {
            if matched_dir.is_empty()
                && let Some(sub_pkg) = match_explicit_configured_pkg(&norm, jvm_pkg, dag_cfg)
            {
                return sub_pkg;
            }
            return pkg.to_string();
        }
        resolve_package_with_hint(&norm, jvm_pkg, dag_cfg)
    }

    fn longest_eco_dir_prefix_match(&self, eco: Ecosystem, norm_path: &str) -> Option<(&str, &str)> {
        let mut best: Option<(&str, &str)> = None;
        for ((entry_eco, dir), pkg) in &self.eco_dir_to_pkg {
            if *entry_eco != eco {
                continue;
            }
            let matches =
                dir.is_empty() || norm_path == dir || norm_path.starts_with(&format!("{dir}/"));
            if matches && best.is_none_or(|(prev_dir, _)| dir.len() > prev_dir.len()) {
                best = Some((dir.as_str(), pkg.as_str()));
            }
        }
        best
    }

    /// Returns the matched non-root manifest directory prefix (e.g. `"packages/core"`) for `rel_path`.
    #[must_use]
    pub fn matched_manifest_dir(&self, rel_path: &str) -> Option<&str> {
        let norm = rel_path.replace('\\', "/");
        self.longest_dir_prefix_match(&norm)
            .map(|(dir, _)| dir)
            .filter(|dir| !dir.is_empty())
    }

    /// Resolves the exact type-resolution package scope for `rel_path`, isolating Go directory subpackages via `go.mod` location.
    #[must_use]
    pub fn resolve_type_scope_package(&self, rel_path: &str, canonical_pkg: &str) -> String {
        let norm = rel_path.replace('\\', "/");
        let path = Path::new(&norm);
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("go"))
        {
            return canonical_pkg.to_string();
        }
        let file_dir = path
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("")
            .trim_matches('/');
        if let Some((mod_dir, mod_pkg)) = longest_prefix_in(&self.go_dir_to_module, &norm)
            .or_else(|| self.longest_dir_prefix_match(&norm))
        {
            let sub_dir = if mod_dir.is_empty() {
                file_dir
            } else {
                file_dir
                    .strip_prefix(mod_dir)
                    .unwrap_or(file_dir)
                    .trim_matches('/')
            };
            return if sub_dir.is_empty() {
                mod_pkg.to_string()
            } else {
                format!("{mod_pkg}/{sub_dir}")
            };
        }
        if file_dir.is_empty() {
            return canonical_pkg.to_string();
        }
        let clean = canonical_pkg.trim();
        if clean.is_empty() || clean == "<root>" {
            file_dir.to_string()
        } else {
            format!("{clean}/{file_dir}")
        }
    }

    /// Resolves an ecosystem package alias (e.g. `@scope/pkg`, `group:artifact`, `:a:b`) to a canonical package id.
    #[must_use]
    pub fn resolve_package_alias(&self, raw: &str) -> Option<&str> {
        let trimmed = raw.trim();
        self.name_aliases
            .get(trimmed)
            .or_else(|| self.name_aliases.get(&trimmed.replace('_', "-")))
            .map(String::as_str)
    }

    /// Resolves a crate/package-scoped renamed dependency (e.g. Cargo `my_alias = { package = "core-pkg" }`).
    #[must_use]
    pub fn resolve_scoped_dep_alias(&self, src_pkg: &str, raw_dep: &str) -> Option<&str> {
        let norm_src = src_pkg.trim().replace('_', "-");
        let trimmed = raw_dep.trim();
        self.scoped_dep_aliases
            .get(&(norm_src.clone(), trimmed.to_string()))
            .or_else(|| {
                self.scoped_dep_aliases
                    .get(&(norm_src, trimmed.replace('_', "-")))
            })
            .map(String::as_str)
    }

    /// Returns the inferred longest-common dotted JVM package root for canonical module `pkg`.
    #[must_use]
    pub fn jvm_root_for_package(&self, pkg: &str) -> Option<&str> {
        let norm = pkg.trim().replace('_', "-");
        self.jvm_owner_roots.get(&norm).map(String::as_str)
    }

    /// Returns deduplicated manifest-level dependency edges across all ecosystems.
    #[must_use]
    pub fn manifest_edges(&self) -> &[ImportEdge] {
        &self.manifest_edges
    }

    /// Returns the deterministic BLAKE3 digest of all workspace manifests, lockfiles, and toolchain configs.
    #[must_use]
    pub fn manifest_digest_blake3(&self) -> &str {
        &self.manifest_digest
    }

    /// Returns the pre-loaded TypeScript/JavaScript `paths` alias resolver.
    #[must_use]
    pub fn ts_resolver(&self) -> &TsPathResolver {
        &self.ts_resolver
    }

    /// Returns all canonical package IDs discovered from workspace manifests and JVM package headers.
    #[must_use]
    pub fn known_packages(&self) -> BTreeSet<String> {
        let mut pkgs: BTreeSet<String> = self.dir_to_pkg.values().cloned().collect();
        pkgs.extend(self.jvm_declared_pkgs.iter().cloned());
        pkgs
    }

    /// Returns `true` when `stem` matches a root-level TypeScript/JavaScript source file.
    #[must_use]
    pub fn has_root_ts_stem(&self, stem: &str) -> bool {
        self.root_ts_stems.contains(stem)
    }

    /// Returns `true` when `stem` matches a root-level Python module file.
    #[must_use]
    pub fn has_root_py_stem(&self, stem: &str) -> bool {
        self.root_py_stems.contains(stem)
    }

    /// Returns `true` when `pkg` is an explicitly discovered JVM package root in this workspace.
    #[must_use]
    pub fn is_declared_jvm_package(&self, pkg: &str) -> bool {
        self.jvm_declared_pkgs.contains(pkg)
    }

    /// Returns `true` when this workspace declares at least one `go.mod` module.
    #[must_use]
    pub fn has_go_modules(&self) -> bool {
        !self.go_dir_to_module.is_empty()
    }

    /// Classifies an import path against local workspace Go directory `package` headers.
    #[must_use]
    fn classify_go_import_local_name(&self, clean_import: &str) -> GoDirPkgResolution<'_> {
        let Some(target_dir) = match_go_module_target_dir(&self.go_dir_to_module, clean_import)
        else {
            return GoDirPkgResolution::NotWorkspaceModule;
        };
        if self.go_ambiguous_dirs.contains(&target_dir) {
            return GoDirPkgResolution::Ambiguous;
        }
        match self.go_dir_pkg_names.get(&target_dir) {
            Some(pkg) => GoDirPkgResolution::Resolved(pkg.as_str()),
            None => GoDirPkgResolution::NotWorkspaceModule,
        }
    }

    /// Resolves the declared Go `package <name>` clause for an internal workspace import path.
    #[must_use]
    pub fn resolve_go_import_local_name(&self, clean_import: &str) -> Option<&str> {
        match self.classify_go_import_local_name(clean_import) {
            GoDirPkgResolution::Resolved(pkg) => Some(pkg),
            GoDirPkgResolution::Ambiguous | GoDirPkgResolution::NotWorkspaceModule => None,
        }
    }

    /// Resolves an internal Go import path via declared `go.mod` modules to `(canonical_pkg, trailing_segments)`.
    #[must_use]
    pub fn resolve_go_import_target(
        &self,
        clean_import: &str,
        dag_cfg: &DagConfig,
    ) -> Option<(String, Vec<String>)> {
        let target_dir = match_go_module_target_dir(&self.go_dir_to_module, clean_import)?;
        let probe = if target_dir.is_empty() {
            "probe.go".to_string()
        } else {
            format!("{target_dir}/probe.go")
        };
        let pkg = self.resolve_package_for_path(&probe, None, dag_cfg);
        let segs: Vec<String> = target_dir
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let trailing = if let Some(dir) = self.matched_manifest_dir(&probe) {
            let dlen = dir.split('/').filter(|s| !s.is_empty()).count();
            segs.get(dlen..).unwrap_or_default().to_vec()
        } else {
            strip_pkg_prefix_segs(&segs, &pkg)
        };
        Some((pkg, trailing))
    }

    /// Resolves a TypeScript/JavaScript `tsconfig.json` `paths` alias into a canonical `<pkg>/src/<stem>` scope specifier.
    #[must_use]
    pub fn resolve_ts_type_import_source(
        &self,
        source_rel_path: &str,
        raw_spec: &str,
        dag_cfg: &DagConfig,
    ) -> Option<String> {
        let targets = self.ts_resolver.resolve_alias(source_rel_path, raw_spec);
        let target_rel = targets.first()?;
        let probe = if target_rel.contains('.') {
            target_rel.clone()
        } else if !target_rel.contains('/') && self.has_root_ts_stem(target_rel) {
            format!("{target_rel}.ts")
        } else {
            format!("{target_rel}/index.ts")
        };
        let pkg = self.resolve_package_for_path(&probe, None, dag_cfg);
        let matched_dir = self.matched_manifest_dir(&probe);
        Some(format_resolved_ts_type_source(target_rel, pkg, matched_dir))
    }

    fn longest_dir_prefix_match(&self, norm_path: &str) -> Option<(&str, &str)> {
        longest_prefix_in(&self.dir_to_pkg, norm_path)
    }
}

/// Resolves the logical package/crate name owning `rel_path`.
#[must_use]
pub fn resolve_package(rel_path: &str, cfg: &DagConfig) -> String {
    let norm = rel_path.replace('\\', "/");
    resolve_package_with_hint(&norm, None, cfg)
}

/// Resolves the logical package/crate name owning `rel_path` with an optional JVM `package` header hint.
#[must_use]
pub fn resolve_package_with_hint(
    rel_path: &str,
    jvm_pkg: Option<&str>,
    cfg: &DagConfig,
) -> String {
    let norm = rel_path.replace('\\', "/");
    if let Some(pkg) = match_explicit_configured_pkg(&norm, jvm_pkg, cfg) {
        return pkg;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.len() >= 3
        && matches!(
            parts[0],
            "crates" | "packages" | "apps" | "services" | "libs" | "modules"
        )
    {
        return parts[1].to_string();
    }
    if parts.len() >= 2 {
        return parts[0].to_string();
    }
    "<root>".to_string()
}

pub(crate) fn match_explicit_configured_pkg(
    norm_path: &str,
    jvm_pkg: Option<&str>,
    cfg: &DagConfig,
) -> Option<String> {
    cfg.layers
        .iter()
        .flat_map(|layer| layer.packages.iter())
        .filter(|pkg| matches_configured_pkg(norm_path, pkg) || jvm_pkg_matches(jvm_pkg, pkg))
        .max_by_key(|pkg| pkg.len())
        .cloned()
}

fn jvm_pkg_matches(jvm_pkg: Option<&str>, configured: &str) -> bool {
    let Some(decl) = jvm_pkg else {
        return false;
    };
    let cfg_norm = configured.trim();
    decl == cfg_norm
        || decl.starts_with(&format!("{cfg_norm}."))
        || decl.split('.').any(|seg| seg == cfg_norm)
}

fn matches_configured_pkg(norm_path: &str, pkg: &str) -> bool {
    let pkg_norm = pkg.trim_matches('/');
    norm_path.starts_with(&format!("{pkg_norm}/"))
        || norm_path.starts_with(&format!("crates/{pkg_norm}/"))
        || norm_path.contains(&format!("/{pkg_norm}/"))
}

fn strip_pkg_prefix_segs(segs: &[String], pkg: &str) -> Vec<String> {
    let norm_pkg = pkg.replace('_', "-");
    let pkg_tail = norm_pkg.rsplit(['/', '.']).next().unwrap_or(&norm_pkg);
    let mut start = None;
    for (idx, seg) in segs.iter().enumerate() {
        let ns = seg.replace('_', "-");
        if ns == norm_pkg || ns == pkg_tail {
            start = Some(idx + 1);
        }
    }
    let rest = start.map_or(segs, |s| &segs[s..]);
    if rest.first().is_some_and(|s| matches!(s.as_str(), "src" | "dist")) {
        rest[1..].to_vec()
    } else {
        rest.to_vec()
    }
}

fn longest_prefix_in<'a>(
    map: &'a BTreeMap<String, String>,
    norm_path: &str,
) -> Option<(&'a str, &'a str)> {
    let mut best: Option<(&str, &str)> = None;
    for (dir, pkg) in map {
        let matches =
            dir.is_empty() || norm_path == dir || norm_path.starts_with(&format!("{dir}/"));
        if matches && best.is_none_or(|(prev_dir, _)| dir.len() > prev_dir.len()) {
            best = Some((dir.as_str(), pkg.as_str()));
        }
    }
    best
}

impl RegistryBuilder {
    fn register_manifest_file(&mut self, repo_root: &Path, path: &Path) {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let rel_file = rel_unix(repo_root, path);
        let dir_rel = manifest_dir_rel(repo_root, path);
        if matches!(fname, "pom.xml" | "build.gradle" | "build.gradle.kts") {
            self.register_jvm_manifest(fname, path, &rel_file, &dir_rel);
            return;
        }
        self.register_standard_manifest(fname, path, &rel_file, &dir_rel);
    }

    fn register_jvm_manifest(&mut self, fname: &str, path: &Path, rel_file: &str, dir_rel: &str) {
        let info = if fname == "pom.xml" {
            parse_maven_pom(path)
        } else {
            parse_gradle_build(path, dir_rel)
        };
        let Some(jvm) = info else {
            return;
        };
        let canon = align_with_configured_pkg(&jvm.canonical_pkg, &jvm.aliases, &self.cfg_pkgs);
        if !(dir_rel.is_empty() && jvm.raw_deps.is_empty()) {
            self.dir_to_pkg
                .entry(dir_rel.to_string())
                .or_insert_with(|| canon.clone());
            self.eco_dir_to_pkg
                .entry((Ecosystem::Jvm, dir_rel.to_string()))
                .or_insert_with(|| canon.clone());
        }
        record_aliases(&canon, &jvm.aliases, &mut self.name_aliases);
        self.pending.push(PendingManifestEdges {
            rel_file: rel_file.to_string(),
            src_pkg: canon,
            raw_deps: jvm.raw_deps,
            is_jvm: true,
        });
    }

    fn register_standard_manifest(
        &mut self,
        fname: &str,
        path: &Path,
        rel_file: &str,
        dir_rel: &str,
    ) {
        let parsed: Option<ParsedManifest> = match fname {
            "Cargo.toml" => {
                let renames = self.cargo_ws_renames_for(dir_rel);
                parse_cargo_manifest(path, &renames)
            }
            "package.json" => parse_package_json_manifest(path),
            "pyproject.toml" => parse_pyproject_manifest(path),
            "go.mod" => parse_go_mod_manifest(path),
            _ => None,
        };
        let Some(m) = parsed else {
            return;
        };
        let canon = align_with_configured_pkg(&m.canonical_pkg, &m.aliases, &self.cfg_pkgs);
        if !m.is_workspace_aggregator {
            self.dir_to_pkg.insert(dir_rel.to_string(), canon.clone());
            if let Some(eco) = Ecosystem::from_manifest_name(fname) {
                self.eco_dir_to_pkg
                    .insert((eco, dir_rel.to_string()), canon.clone());
            }
            if fname == "go.mod" {
                self.go_dir_to_module
                    .insert(dir_rel.to_string(), m.canonical_pkg.clone());
            }
        }
        record_aliases(&canon, &m.aliases, &mut self.name_aliases);
        for (alias_key, actual_pkg) in m.dep_renames {
            self.pending_renames
                .push((canon.clone(), alias_key, actual_pkg));
        }
        self.pending.push(PendingManifestEdges {
            rel_file: rel_file.to_string(),
            src_pkg: canon,
            raw_deps: m.raw_deps,
            is_jvm: false,
        });
    }
}

fn manifest_dir_rel(repo_root: &Path, path: &Path) -> String {
    path.parent()
        .and_then(|p| p.strip_prefix(repo_root).ok())
        .map_or_else(String::new, |p| {
            p.to_string_lossy()
                .replace('\\', "/")
                .trim_matches('/')
                .to_string()
        })
}

fn record_aliases(canon: &str, aliases: &[String], out: &mut BTreeMap<String, String>) {
    out.insert(canon.to_string(), canon.to_string());
    out.insert(canon.replace('_', "-"), canon.to_string());
    for a in aliases {
        out.entry(a.clone()).or_insert_with(|| canon.to_string());
        out.entry(a.replace('_', "-"))
            .or_insert_with(|| canon.to_string());
    }
}
