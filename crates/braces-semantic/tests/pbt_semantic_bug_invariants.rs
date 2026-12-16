use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, FileSemanticFacts, FindingCategory, ForbiddenImportRule, LayerSpec};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex};
use proptest::collection::vec as prop_vec;
use proptest::prelude::{
    Strategy, TestCaseError, any, prop_assert, prop_assert_eq, prop_assert_ne, prop_oneof, proptest,
};
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type SourceUnit = (String, BracesLang, String);
type MonorepoPopulated = (Vec<(String, String)>, Vec<SourceUnit>);
type SeamWorkspace = (String, String, Vec<SourceUnit>);

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), TestCaseError> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
    }
    fs::write(&full, content).map_err(|e| TestCaseError::fail(e.to_string()))
}

fn extract_workspace_facts(
    sources: &[SourceUnit],
    dag_cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
) -> Vec<FileSemanticFacts> {
    let parsed_asts: Vec<(&str, BracesLang, &str, AstGrep<ast_grep_core::tree_sitter::StrDoc<BracesLang>>)> =
        sources
            .iter()
            .map(|(rel, lang, src)| (rel.as_str(), *lang, src.as_str(), AstGrep::new(src, *lang)))
            .collect();

    let mut ws_index = WorkspaceTypeIndex::default();
    for (rel, lang, _, ast) in &parsed_asts {
        let stem = braces_syntax::type_infer::module_stem_from_path(rel);
        ws_index.extend_from_ast_with_module(stem.as_deref(), *lang, ast);
    }

    parsed_asts
        .iter()
        .map(|(rel, lang, src, ast)| {
            let type_env = ScopedTypeEnv::build_with_index(*lang, ast, Some(&ws_index));
            let unit = ParsedSourceUnit {
                rel_path: rel,
                lang: *lang,
                source: src,
                root: ast,
                type_env: &type_env,
            };
            extract_file_semantic_facts_with_registry(&unit, dag_cfg, registry)
        })
        .collect()
}

// ============================================================================
// PBT-10: Nested Monorepo Discovery, Package Identity Separation, & DAG Policy
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum MonorepoEcosystem {
    RustCargo,
    TsPackageJson,
    MavenPom,
    GradleKts,
    TsConfigExtendsPaths,
}

#[derive(Debug, Clone, Copy)]
enum PolicyKind {
    ReverseLayer,
    DenyImport,
}

#[derive(Debug, Clone)]
struct MonorepoCase {
    ecosystem: MonorepoEcosystem,
    policy: PolicyKind,
    container: &'static str,
    grp1: String,
    grp2: String,
    depths: Vec<usize>,
    pkg_stems: Vec<String>,
    src_idx: usize,
    dst_idx: usize,
}

fn arb_ecosystem() -> impl Strategy<Value = MonorepoEcosystem> {
    prop_oneof![
        proptest::strategy::Just(MonorepoEcosystem::RustCargo),
        proptest::strategy::Just(MonorepoEcosystem::TsPackageJson),
        proptest::strategy::Just(MonorepoEcosystem::MavenPom),
        proptest::strategy::Just(MonorepoEcosystem::GradleKts),
        proptest::strategy::Just(MonorepoEcosystem::TsConfigExtendsPaths),
    ]
}

fn arb_container() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        proptest::strategy::Just("crates"),
        proptest::strategy::Just("packages"),
        proptest::strategy::Just("services"),
        proptest::strategy::Just("apps"),
        proptest::strategy::Just("modules"),
    ]
}

fn arb_monorepo_case() -> impl Strategy<Value = MonorepoCase> {
    (
        arb_ecosystem(),
        any::<bool>(),
        arb_container(),
        "[a-z]{2,4}",
        "[a-z]{2,4}",
        2usize..=4usize,
    )
        .prop_flat_map(|(ecosystem, is_reverse, container, g1, g2, count)| {
            let policy = if is_reverse {
                PolicyKind::ReverseLayer
            } else {
                PolicyKind::DenyImport
            };
            (
                proptest::strategy::Just(ecosystem),
                proptest::strategy::Just(policy),
                proptest::strategy::Just(container),
                proptest::strategy::Just(format!("grp_{g1}")),
                proptest::strategy::Just(format!("dom_{g2}")),
                prop_vec(1usize..=3usize, count),
                prop_vec("[a-z]{2,4}", count),
                0usize..(count - 1),
            )
                .prop_flat_map(
                    move |(eco, pol, cont, grp1, grp2, depths, stems, low_idx)| {
                        ((low_idx + 1)..count).prop_map(move |high_idx| {
                            let pkg_stems = stems
                                .iter()
                                .enumerate()
                                .map(|(i, s)| format!("prop-pkg-{i}-{s}"))
                                .collect();
                            MonorepoCase {
                                ecosystem: eco,
                                policy: pol,
                                container: cont,
                                grp1: grp1.clone(),
                                grp2: grp2.clone(),
                                depths: depths.clone(),
                                pkg_stems,
                                src_idx: low_idx,
                                dst_idx: high_idx,
                            }
                        })
                    },
                )
        })
}

fn nested_pkg_dir(case: &MonorepoCase, idx: usize) -> String {
    let pkg = &case.pkg_stems[idx];
    let depth = case.depths[idx];
    match depth {
        1 => format!("{}/{pkg}", case.container),
        2 => format!("{}/{}/{pkg}", case.container, case.grp1),
        _ => format!("{}/{}/{}/{pkg}", case.container, case.grp1, case.grp2),
    }
}

fn build_monorepo_dag_cfg(case: &MonorepoCase) -> DagConfig {
    let layers = case
        .pkg_stems
        .iter()
        .enumerate()
        .map(|(idx, pkg)| LayerSpec {
            name: format!("layer_{idx}"),
            rank: u32::try_from(idx).unwrap_or(0),
            packages: vec![pkg.clone()],
        })
        .collect();
    let deny_imports = match case.policy {
        PolicyKind::ReverseLayer => Vec::new(),
        PolicyKind::DenyImport => vec![ForbiddenImportRule {
            from: case.pkg_stems[case.src_idx].clone(),
            deny: vec![case.pkg_stems[case.dst_idx].clone()],
            reason: "pbt10 forbidden cross-package edge".to_string(),
        }],
    };
    DagConfig {
        enabled: Some(true),
        layers,
        deny_imports,
        ..DagConfig::default()
    }
}

fn populate_monorepo_case(
    root: &Path,
    case: &MonorepoCase,
) -> Result<MonorepoPopulated, TestCaseError> {
    let pkg_dirs: Vec<String> = (0..case.pkg_stems.len())
        .map(|i| nested_pkg_dir(case, i))
        .collect();
    let mut sample_files = Vec::new();
    let mut sources = Vec::new();

    if matches!(case.ecosystem, MonorepoEcosystem::TsConfigExtendsPaths) {
        let mut paths_map = serde_json::Map::new();
        for (i, pkg) in case.pkg_stems.iter().enumerate() {
            let alias = format!("@prop-alias/{pkg}/*");
            let target = format!("{}/src/*", pkg_dirs[i]);
            paths_map.insert(alias, serde_json::json!([target]));
        }
        let base_cfg = serde_json::json!({
            "compilerOptions": {
                "baseUrl": ".",
                "paths": paths_map
            }
        });
        write_rel(root, "tsconfig.base.json", &base_cfg.to_string())?;
    }

    for (idx, pkg) in case.pkg_stems.iter().enumerate() {
        let dir = &pkg_dirs[idx];
        let dep_opt = (idx == case.src_idx).then_some(case.dst_idx);
        populate_single_monorepo_pkg(
            root,
            case,
            (idx, pkg, dir, &pkg_dirs, dep_opt),
            &mut sample_files,
            &mut sources,
        )?;
    }

    Ok((sample_files, sources))
}

type MonorepoPkgCtx<'a> = (usize, &'a str, &'a str, &'a [String], Option<usize>);

fn populate_single_monorepo_pkg(
    root: &Path,
    case: &MonorepoCase,
    ctx: MonorepoPkgCtx<'_>,
    sample_files: &mut Vec<(String, String)>,
    sources: &mut Vec<SourceUnit>,
) -> Result<(), TestCaseError> {
    let (idx, pkg, dir, pkg_dirs, dep_opt) = ctx;
    match case.ecosystem {
        MonorepoEcosystem::RustCargo => {
            let dep_line = dep_opt.map_or_else(String::new, |d| {
                let target_pkg = &case.pkg_stems[d];
                format!("{target_pkg} = {{ path = \"../{target_pkg}\" }}\n")
            });
            let cargo = format!(
                "[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{dep_line}"
            );
            write_rel(root, &format!("{dir}/Cargo.toml"), &cargo)?;
            let rel_src = format!("{dir}/src/lib.rs");
            let body = format!("pub fn prop_fn_{idx}() -> i64 {{ {idx} }}\n");
            write_rel(root, &rel_src, &body)?;
            sample_files.push((rel_src.clone(), pkg.to_string()));
            sources.push((rel_src, BracesLang::Rust, body));
        }
        MonorepoEcosystem::TsPackageJson => {
            let deps_json = dep_opt.map_or_else(
                || "{}".to_string(),
                |d| format!("{{\"@prop-org/{}\": \"workspace:*\"}}", case.pkg_stems[d]),
            );
            let pkg_json = format!(
                "{{\"name\": \"@prop-org/{pkg}\", \"version\": \"0.1.0\", \"dependencies\": {deps_json}}}"
            );
            write_rel(root, &format!("{dir}/package.json"), &pkg_json)?;
            let rel_src = format!("{dir}/src/index.ts");
            let body = format!("export function propFn{idx}(): number {{ return {idx}; }}\n");
            write_rel(root, &rel_src, &body)?;
            sample_files.push((rel_src.clone(), pkg.to_string()));
            sources.push((rel_src, BracesLang::TypeScript, body));
        }
        MonorepoEcosystem::MavenPom => {
            let dep_xml = dep_opt.map_or_else(String::new, |d| {
                let target_pkg = &case.pkg_stems[d];
                format!(
                    "<dependency><groupId>com.prop.acme</groupId><artifactId>{target_pkg}</artifactId></dependency>"
                )
            });
            let pom = format!(
                "<project><groupId>com.prop.acme</groupId><artifactId>{pkg}</artifactId><dependencies>{dep_xml}</dependencies></project>\n"
            );
            write_rel(root, &format!("{dir}/pom.xml"), &pom)?;
            let rel_src = format!("{dir}/src/main/java/com/prop/acme/PropMod{idx}.java");
            let body = format!("package com.prop.acme;\npublic class PropMod{idx} {{}}\n");
            write_rel(root, &rel_src, &body)?;
            sample_files.push((rel_src.clone(), pkg.to_string()));
            sources.push((rel_src, BracesLang::Java, body));
        }
        MonorepoEcosystem::GradleKts => {
            let dep_kts = dep_opt.map_or_else(String::new, |d| {
                let gradle_path = format!(":{}", pkg_dirs[d].replace('/', ":"));
                format!("dependencies {{\n    implementation(project(\"{gradle_path}\"))\n}}\n")
            });
            let kts = format!("plugins {{ kotlin(\"jvm\") }}\n{dep_kts}");
            write_rel(root, &format!("{dir}/build.gradle.kts"), &kts)?;
            let rel_src = format!("{dir}/src/main/kotlin/com/prop/acme/PropMod{idx}.kt");
            let body = format!("package com.prop.acme\nclass PropMod{idx}\n");
            write_rel(root, &rel_src, &body)?;
            sample_files.push((rel_src.clone(), pkg.to_string()));
            sources.push((rel_src, BracesLang::Kotlin, body));
        }
        MonorepoEcosystem::TsConfigExtendsPaths => {
            let pkg_json = format!("{{\"name\": \"@prop-org/{pkg}\", \"version\": \"0.1.0\"}}");
            write_rel(root, &format!("{dir}/package.json"), &pkg_json)?;
            let depth_segs = dir.split('/').count();
            let up = vec![".."; depth_segs].join("/");
            let child_ts = serde_json::json!({
                "extends": format!("{up}/tsconfig.base.json"),
                "compilerOptions": {
                    "baseUrl": up
                }
            });
            write_rel(root, &format!("{dir}/tsconfig.json"), &child_ts.to_string())?;
            let rel_src = format!("{dir}/src/api.ts");
            let import_line = dep_opt.map_or_else(String::new, |d| {
                let target_pkg = &case.pkg_stems[d];
                format!("import {{ propSym{d} }} from \"@prop-alias/{target_pkg}/api\";\n")
            });
            let use_line = dep_opt.map_or_else(
                || format!("{idx}"),
                |d| format!("propSym{d}() + {idx}"),
            );
            let body = format!(
                "{import_line}export function propSym{idx}(): number {{ return {use_line}; }}\n"
            );
            write_rel(root, &rel_src, &body)?;
            sample_files.push((rel_src.clone(), pkg.to_string()));
            sources.push((rel_src, BracesLang::TypeScript, body));
        }
    }
    Ok(())
}

// ============================================================================
// PBT-11: Seam Boundary Bypass + Leaky Barrel Wildcard vs Zero-FP Root/Java
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum SeamLang {
    Rust,
    TypeScript,
    Java,
    Python,
}

#[derive(Debug, Clone)]
struct SeamCase {
    lang: SeamLang,
    dst_suffix: String,
    src_suffix: String,
    seams: Vec<&'static str>,
    internals: Vec<&'static str>,
}

fn arb_seam_case() -> impl Strategy<Value = SeamCase> {
    let lang_strat = prop_oneof![
        proptest::strategy::Just(SeamLang::Rust),
        proptest::strategy::Just(SeamLang::TypeScript),
        proptest::strategy::Just(SeamLang::Java),
        proptest::strategy::Just(SeamLang::Python),
    ];
    let seam_pool = ["contracts", "ports", "api"];
    let int_pool = ["repo", "detail", "engine_impl"];
    (
        lang_strat,
        "[a-z]{2,4}",
        "[a-z]{2,4}",
        0usize..3usize,
        any::<bool>(),
        0usize..3usize,
        any::<bool>(),
    )
        .prop_map(
            move |(lang, dst_s, src_s, s_idx, two_seams, i_idx, two_ints)| {
                let mut seams = vec![seam_pool[s_idx]];
                if two_seams {
                    seams.push(seam_pool[(s_idx + 1) % seam_pool.len()]);
                }
                let mut internals = vec![int_pool[i_idx]];
                if two_ints {
                    internals.push(int_pool[(i_idx + 1) % int_pool.len()]);
                }
                SeamCase {
                    lang,
                    dst_suffix: dst_s,
                    src_suffix: src_s,
                    seams,
                    internals,
                }
            },
        )
}

#[derive(Debug, Clone, Copy)]
enum SeamScenario {
    SafeRootAndSeam,
    BypassInternal,
    LeakyBarrelWildcard,
}

fn run_seam_scenario(case: &SeamCase, scenario: SeamScenario) -> Result<Vec<String>, TestCaseError> {
    let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
    let root = tmp.path();
    let (dst_pkg, src_pkg, sources) = build_seam_workspace(root, case, scenario)?;
    let dag_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "domain".to_string(),
                rank: 0,
                packages: vec![dst_pkg],
            },
            LayerSpec {
                name: "app".to_string(),
                rank: 1,
                packages: vec![src_pkg],
            },
        ],
        ..DagConfig::default()
    };
    let registry = WorkspacePackageRegistry::discover(root, &[], &dag_cfg);
    let facts = extract_workspace_facts(&sources, &dag_cfg, Some(&registry));
    let report = analyze_architecture_dag_with_extra_edges(&facts, &dag_cfg, registry.manifest_edges())
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    Ok(report.findings.into_iter().map(|f| f.rule_id).collect())
}

fn build_seam_workspace(
    root: &Path,
    case: &SeamCase,
    scenario: SeamScenario,
) -> Result<SeamWorkspace, TestCaseError> {
    match case.lang {
        SeamLang::Rust => build_rust_seam_ws(root, case, scenario),
        SeamLang::TypeScript => build_ts_seam_ws(root, case, scenario),
        SeamLang::Java => build_java_seam_ws(root, case, scenario),
        SeamLang::Python => build_py_seam_ws(root, case, scenario),
    }
}

fn build_rust_seam_ws(
    root: &Path,
    case: &SeamCase,
    scenario: SeamScenario,
) -> Result<SeamWorkspace, TestCaseError> {
    let dst_pkg = format!("prop-dst-{}", case.dst_suffix);
    let src_pkg = format!("prop-src-{}", case.src_suffix);
    let dst_us = dst_pkg.replace('-', "_");
    write_rel(
        root,
        &format!("crates/{dst_pkg}/Cargo.toml"),
        &format!("[package]\nname = \"{dst_pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
    )?;
    write_rel(
        root,
        &format!("crates/{src_pkg}/Cargo.toml"),
        &format!(
            "[package]\nname = \"{src_pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{dst_pkg} = {{ path = \"../{dst_pkg}\" }}\n"
        ),
    )?;

    let mut sources = Vec::new();
    let mut lib_lines = vec!["pub struct PropRootExport;\n".to_string()];
    for s in &case.seams {
        lib_lines.push(format!("pub mod {s};\n"));
        let rel = format!("crates/{dst_pkg}/src/{s}.rs");
        let code = "pub struct PropSeamItem;\n".to_string();
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::Rust, code));
    }
    lib_lines.push(format!("pub use crate::{}::*;\n", case.seams[0]));
    for i in &case.internals {
        lib_lines.push(format!("pub mod {i};\n"));
        let rel = format!("crates/{dst_pkg}/src/{i}.rs");
        let code = "pub struct PropInternalItem;\n".to_string();
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::Rust, code));
    }
    if matches!(scenario, SeamScenario::LeakyBarrelWildcard) {
        lib_lines.push(format!("pub use crate::{}::*;\n", case.internals[0]));
    }
    let dst_lib_rel = format!("crates/{dst_pkg}/src/lib.rs");
    let dst_lib_code = lib_lines.concat();
    write_rel(root, &dst_lib_rel, &dst_lib_code)?;
    sources.push((dst_lib_rel, BracesLang::Rust, dst_lib_code));

    let consumer_code = match scenario {
        SeamScenario::SafeRootAndSeam | SeamScenario::LeakyBarrelWildcard => format!(
            "use {dst_us}::PropRootExport;\nuse {dst_us}::{}::PropSeamItem;\npub fn prop_use(_a: PropRootExport, _b: PropSeamItem) {{}}\n",
            case.seams[0]
        ),
        SeamScenario::BypassInternal => format!(
            "use {dst_us}::{}::PropInternalItem;\npub fn prop_use(_a: PropInternalItem) {{}}\n",
            case.internals[0]
        ),
    };
    let src_lib_rel = format!("crates/{src_pkg}/src/lib.rs");
    write_rel(root, &src_lib_rel, &consumer_code)?;
    sources.push((src_lib_rel, BracesLang::Rust, consumer_code));
    Ok((dst_pkg, src_pkg, sources))
}

fn build_ts_seam_ws(
    root: &Path,
    case: &SeamCase,
    scenario: SeamScenario,
) -> Result<SeamWorkspace, TestCaseError> {
    let dst_pkg = format!("prop-dst-{}", case.dst_suffix);
    let src_pkg = format!("prop-src-{}", case.src_suffix);
    write_rel(
        root,
        &format!("packages/{dst_pkg}/package.json"),
        &format!("{{\"name\": \"{dst_pkg}\", \"version\": \"0.1.0\"}}"),
    )?;
    write_rel(
        root,
        &format!("packages/{src_pkg}/package.json"),
        &format!(
            "{{\"name\": \"{src_pkg}\", \"version\": \"0.1.0\", \"dependencies\": {{\"{dst_pkg}\": \"workspace:*\"}}}}"
        ),
    )?;

    let mut sources = Vec::new();
    for s in &case.seams {
        let rel = format!("packages/{dst_pkg}/src/{s}/item.ts");
        let code = "export interface PropSeamItem { id: number; }\n".to_string();
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::TypeScript, code));
    }
    for i in &case.internals {
        let rel = format!("packages/{dst_pkg}/src/{i}/store.ts");
        let code = "export interface PropInternalItem { secret: string; }\n".to_string();
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::TypeScript, code));
    }
    let barrel_extra = if matches!(scenario, SeamScenario::LeakyBarrelWildcard) {
        format!("export * from './{}';\n", case.internals[0])
    } else {
        format!("export * from './{}';\n", case.seams[0])
    };
    let idx_rel = format!("packages/{dst_pkg}/src/index.ts");
    let idx_code = format!("export interface PropRootExport {{ ok: boolean; }}\n{barrel_extra}");
    write_rel(root, &idx_rel, &idx_code)?;
    sources.push((idx_rel, BracesLang::TypeScript, idx_code));

    let consumer_code = match scenario {
        SeamScenario::SafeRootAndSeam | SeamScenario::LeakyBarrelWildcard => format!(
            "import {{ PropRootExport }} from \"{dst_pkg}\";\nimport {{ PropSeamItem }} from \"{dst_pkg}/{}\";\nexport function propUse(a: PropRootExport, b: PropSeamItem): boolean {{ return a.ok && b.id > 0; }}\n",
            case.seams[0]
        ),
        SeamScenario::BypassInternal => format!(
            "import {{ PropInternalItem }} from \"{dst_pkg}/{}\";\nexport function propUse(a: PropInternalItem): string {{ return a.secret; }}\n",
            case.internals[0]
        ),
    };
    let app_rel = format!("packages/{src_pkg}/src/app.ts");
    write_rel(root, &app_rel, &consumer_code)?;
    sources.push((app_rel, BracesLang::TypeScript, consumer_code));
    Ok((dst_pkg, src_pkg, sources))
}

fn build_java_seam_ws(
    root: &Path,
    case: &SeamCase,
    scenario: SeamScenario,
) -> Result<SeamWorkspace, TestCaseError> {
    let dst_pkg = format!("com.acme.propdst{}", case.dst_suffix);
    let src_pkg = format!("com.acme.propsrc{}", case.src_suffix);
    let dst_path_seg = dst_pkg.replace('.', "/");
    let src_path_seg = src_pkg.replace('.', "/");

    let mut sources = Vec::new();
    let root_cls_rel = format!("services/dst/src/main/java/{dst_path_seg}/PropRootFacade.java");
    let root_cls_code = format!("package {dst_pkg};\npublic class PropRootFacade {{}}\n");
    write_rel(root, &root_cls_rel, &root_cls_code)?;
    sources.push((root_cls_rel, BracesLang::Java, root_cls_code));

    for s in &case.seams {
        let rel = format!("services/dst/src/main/java/{dst_path_seg}/{s}/PropSeamDto.java");
        let code = format!("package {dst_pkg}.{s};\npublic class PropSeamDto {{}}\n");
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::Java, code));
    }
    for i in &case.internals {
        let rel = format!("services/dst/src/main/java/{dst_path_seg}/{i}/PropInternalStore.java");
        let code = format!("package {dst_pkg}.{i};\npublic class PropInternalStore {{}}\n");
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::Java, code));
    }

    let consumer_code = match scenario {
        SeamScenario::SafeRootAndSeam | SeamScenario::LeakyBarrelWildcard => format!(
            "package {src_pkg};\nimport {dst_pkg}.PropRootFacade;\nimport {dst_pkg}.{}.PropSeamDto;\npublic class PropConsumer {{}}\n",
            case.seams[0]
        ),
        SeamScenario::BypassInternal => format!(
            "package {src_pkg};\nimport {dst_pkg}.{}.PropInternalStore;\npublic class PropConsumer {{}}\n",
            case.internals[0]
        ),
    };
    let src_rel = format!("services/src/src/main/java/{src_path_seg}/PropConsumer.java");
    write_rel(root, &src_rel, &consumer_code)?;
    sources.push((src_rel, BracesLang::Java, consumer_code));
    Ok((dst_pkg, src_pkg, sources))
}

fn build_py_seam_ws(
    root: &Path,
    case: &SeamCase,
    scenario: SeamScenario,
) -> Result<SeamWorkspace, TestCaseError> {
    let dst_pkg = format!("prop-dst-{}", case.dst_suffix);
    let src_pkg = format!("prop-src-{}", case.src_suffix);
    let dst_mod = dst_pkg.replace('-', "_");
    let src_mod = src_pkg.replace('-', "_");
    write_rel(
        root,
        &format!("packages/{dst_pkg}/pyproject.toml"),
        &format!("[project]\nname = \"{dst_pkg}\"\nversion = \"0.1.0\"\n"),
    )?;
    write_rel(
        root,
        &format!("packages/{src_pkg}/pyproject.toml"),
        &format!(
            "[project]\nname = \"{src_pkg}\"\nversion = \"0.1.0\"\ndependencies = [\"{dst_pkg}\"]\n"
        ),
    )?;

    let mut sources = Vec::new();
    for s in &case.seams {
        let rel = format!("packages/{dst_pkg}/{dst_mod}/{s}.py");
        let code = "class PropSeamItem:\n    pass\n".to_string();
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::Python, code));
    }
    for i in &case.internals {
        let rel = format!("packages/{dst_pkg}/{dst_mod}/{i}.py");
        let code = "class PropInternalItem:\n    pass\n".to_string();
        write_rel(root, &rel, &code)?;
        sources.push((rel, BracesLang::Python, code));
    }
    let init_extra = if matches!(scenario, SeamScenario::LeakyBarrelWildcard) {
        format!("from .{} import *\n", case.internals[0])
    } else {
        format!("from .{} import *\n", case.seams[0])
    };
    let init_rel = format!("packages/{dst_pkg}/{dst_mod}/__init__.py");
    let init_code = format!("class PropRootExport:\n    pass\n{init_extra}");
    write_rel(root, &init_rel, &init_code)?;
    sources.push((init_rel, BracesLang::Python, init_code));

    let consumer_code = match scenario {
        SeamScenario::SafeRootAndSeam | SeamScenario::LeakyBarrelWildcard => format!(
            "from {dst_mod} import PropRootExport\nfrom {dst_mod}.{} import PropSeamItem\n",
            case.seams[0]
        ),
        SeamScenario::BypassInternal => format!(
            "from {dst_mod}.{} import PropInternalItem\n",
            case.internals[0]
        ),
    };
    let app_rel = format!("packages/{src_pkg}/{src_mod}/app.py");
    write_rel(root, &app_rel, &consumer_code)?;
    sources.push((app_rel, BracesLang::Python, consumer_code));
    Ok((dst_pkg, src_pkg, sources))
}

// ============================================================================
// PBT-12: RTA Dead-Symbol Precision & Recall Across Collision/SmartPtr/Trait/Reexport
// ============================================================================

#[derive(Debug, Clone)]
struct ReachabilityNames {
    pkg_live: String,
    pkg_unimp: String,
    pkg_app: String,
    live_ty: String,
    dead_ty: String,
    collision_ty: String,
    shared_m: String,
    arc_m: String,
    direct_fn: String,
    inline_target: String,
    trait_priv_helper: String,
    dead_priv_fn: String,
    reexp_live_orig: String,
    reexp_dead_orig: String,
    live_alias: String,
    dead_alias: String,
}

fn arb_reachability_names() -> impl Strategy<Value = ReachabilityNames> {
    ("[a-z]{2,4}", "[a-z]{2,4}", "[a-z]{2,4}").prop_map(|(a, b, c)| {
        let cap_a = capitalize_ascii(&a);
        let cap_b = capitalize_ascii(&b);
        let cap_c = capitalize_ascii(&c);
        ReachabilityNames {
            pkg_live: format!("prop-live-{a}"),
            pkg_unimp: format!("prop-unimp-{b}"),
            pkg_app: format!("prop-app-{c}"),
            live_ty: format!("PropLive{cap_a}"),
            dead_ty: format!("PropDead{cap_b}"),
            collision_ty: format!("PropCfg{cap_c}"),
            shared_m: format!("prop_shared_{a}"),
            arc_m: format!("prop_arc_{b}"),
            direct_fn: format!("prop_direct_{c}"),
            inline_target: format!("prop_mod_target_{a}"),
            trait_priv_helper: format!("prop_trait_help_{b}"),
            dead_priv_fn: format!("prop_dead_priv_{c}"),
            reexp_live_orig: format!("prop_reexp_live_{a}"),
            reexp_dead_orig: format!("prop_reexp_dead_{b}"),
            live_alias: format!("prop_live_alias_{c}"),
            dead_alias: format!("prop_dead_alias_{a}"),
        }
    })
}

fn capitalize_ascii(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn write_reachability_manifests(root: &Path, n: &ReachabilityNames) -> Result<(), TestCaseError> {
    write_rel(
        root,
        &format!("crates/{}/Cargo.toml", n.pkg_live),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n", n.pkg_live),
    )?;
    write_rel(
        root,
        &format!("crates/{}/Cargo.toml", n.pkg_unimp),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n", n.pkg_unimp),
    )?;
    write_rel(
        root,
        &format!("crates/{}/Cargo.toml", n.pkg_app),
        &format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{} = {{ path = \"../{}\" }}\n",
            n.pkg_app, n.pkg_live, n.pkg_live
        ),
    )
}

fn render_live_lib_code(n: &ReachabilityNames) -> String {
    format!(
        "mod inner;\n\
         pub use crate::inner::{rl} as {la};\n\
         pub use crate::inner::{rd} as {da};\n\
         pub struct {lt} {{ pub val: i64 }}\n\
         impl {lt} {{\n\
             pub fn new(val: i64) -> Self {{ Self {{ val }} }}\n\
             pub fn {sm}(&self) -> i64 {{ self.val }}\n\
             pub fn {am}(&self) -> i64 {{ self.val + 1 }}\n\
         }}\n\
         fn {th}(x: i64) -> i64 {{ x + 7 }}\n\
         impl std::fmt::Display for {lt} {{\n\
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{\n\
                 write!(f, \"{{}}\", {th}(self.val))\n\
             }}\n\
         }}\n\
         pub struct {dt} {{ pub x: i64 }}\n\
         impl {dt} {{\n\
             pub fn {sm}(&self) -> i64 {{ self.x }}\n\
             pub fn get(&self) -> i64 {{ self.x }}\n\
             pub fn self_ref(&self) -> {dt} {{ {dt} {{ x: self.x }} }}\n\
         }}\n\
         pub fn {df}() -> i64 {{ 1 }}\n\
         pub fn {it}() -> i64 {{ 2 }}\n\
         fn {dp}() -> i64 {{ 99 }}\n",
        rl = n.reexp_live_orig,
        la = n.live_alias,
        rd = n.reexp_dead_orig,
        da = n.dead_alias,
        lt = n.live_ty,
        sm = n.shared_m,
        am = n.arc_m,
        th = n.trait_priv_helper,
        dt = n.dead_ty,
        df = n.direct_fn,
        it = n.inline_target,
        dp = n.dead_priv_fn,
    )
}

fn render_app_main_code(n: &ReachabilityNames) -> String {
    let live_us = n.pkg_live.replace('-', "_");
    format!(
        "use std::collections::HashMap;\n\
         use std::sync::Arc;\n\
         use {live_us}::{{{lt}, {df}, {it}, {la}}};\n\
         struct {coll} {{ v: i64 }}\n\
         mod worker {{\n\
             use super::{it};\n\
             pub fn run() -> i64 {{ {it}() }}\n\
         }}\n\
         fn main() {{\n\
             let local_cfg = {coll} {{ v: 5 }};\n\
             let mut map: HashMap<String, i64> = HashMap::new();\n\
             let _ = map.get(\"k\");\n\
             let item: {lt} = {lt}::new(local_cfg.v);\n\
             let _ = item.{sm}();\n\
             let boxed: Arc<Box<{lt}>> = Arc::new(Box::new(item));\n\
             let _ = boxed.{am}();\n\
             let _ = {df}();\n\
             let _ = worker::run();\n\
             let _ = {la}();\n\
         }}\n",
        lt = n.live_ty,
        df = n.direct_fn,
        it = n.inline_target,
        la = n.live_alias,
        coll = n.collision_ty,
        sm = n.shared_m,
        am = n.arc_m,
    )
}

fn build_reachability_workspace(
    root: &Path,
    n: &ReachabilityNames,
) -> Result<(DagConfig, Vec<SourceUnit>), TestCaseError> {
    write_reachability_manifests(root, n)?;
    let sources = vec![
        (
            format!("crates/{}/src/lib.rs", n.pkg_unimp),
            BracesLang::Rust,
            format!(
                "pub struct {coll} {{ pub v: i64 }}\nimpl {coll} {{\n    pub fn make_self() -> Self {{ Self {{ v: 0 }} }}\n}}\n",
                coll = n.collision_ty
            ),
        ),
        (
            format!("crates/{}/src/inner.rs", n.pkg_live),
            BracesLang::Rust,
            format!(
                "pub fn {}() -> i64 {{ 11 }}\npub fn {}() -> i64 {{ 22 }}\n",
                n.reexp_live_orig, n.reexp_dead_orig,
            ),
        ),
        (
            format!("crates/{}/src/lib.rs", n.pkg_live),
            BracesLang::Rust,
            render_live_lib_code(n),
        ),
        (
            format!("crates/{}/src/main.rs", n.pkg_app),
            BracesLang::Rust,
            render_app_main_code(n),
        ),
    ];
    for (rel, _, code) in &sources {
        write_rel(root, rel, code)?;
    }

    let dag_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        entrypoints: vec!["**/main.rs".to_string()],
        layers: vec![
            LayerSpec {
                name: "libs".to_string(),
                rank: 0,
                packages: vec![n.pkg_live.clone(), n.pkg_unimp.clone()],
            },
            LayerSpec {
                name: "app".to_string(),
                rank: 1,
                packages: vec![n.pkg_app.clone()],
            },
        ],
        ..DagConfig::default()
    };
    Ok((dag_cfg, sources))
}

proptest! {
    #![proptest_config(det_cfg(24, 0x1010_2026_0010))]

    #[test]
    fn pbt10_nested_monorepo_discovery_and_dag_enforcement(case in arb_monorepo_case()) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        let dag_cfg = build_monorepo_dag_cfg(&case);
        let (sample_files, sources) = populate_monorepo_case(root, &case)?;

        let registry = WorkspacePackageRegistry::discover(root, &[], &dag_cfg);

        // 1. Every sibling package gets a distinct canonical package ID and never collapses to container/group dirs.
        let mut resolved_ids = BTreeSet::new();
        for (rel_file, expected_pkg) in &sample_files {
            let resolved = registry.resolve_package_for_path(rel_file, None, &dag_cfg);
            prop_assert_eq!(
                &resolved,
                expected_pkg,
                "file `{}` collapsed to `{}` instead of `{}`",
                rel_file,
                resolved,
                expected_pkg
            );
            prop_assert_ne!(resolved.as_str(), case.container);
            prop_assert_ne!(resolved.as_str(), case.grp1.as_str());
            prop_assert_ne!(resolved.as_str(), case.grp2.as_str());
            resolved_ids.insert(resolved);
        }
        prop_assert_eq!(
            resolved_ids.len(),
            case.pkg_stems.len(),
            "sibling packages collapsed: {:?}",
            resolved_ids
        );

        // 2. Reverse-layer or deny_imports edge is 100% detected by analyze_architecture_dag_with_extra_edges.
        let facts = extract_workspace_facts(&sources, &dag_cfg, Some(&registry));
        let report = analyze_architecture_dag_with_extra_edges(
            &facts,
            &dag_cfg,
            registry.manifest_edges(),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let expected_rule = match case.policy {
            PolicyKind::ReverseLayer => "dag-layer-direction-violation",
            PolicyKind::DenyImport => "dag-forbidden-import",
        };
        let expected_qual = format!(
            "{}->{}",
            case.pkg_stems[case.src_idx], case.pkg_stems[case.dst_idx]
        );
        let matched = report.findings.iter().any(|f| {
            f.rule_id == expected_rule && f.fingerprint.symbol_qualname == expected_qual
        });
        prop_assert!(
            matched,
            "expected `{}` for `{}` in {:?} (policy={:?}), got findings: {:#?}",
            expected_rule,
            expected_qual,
            case.ecosystem,
            case.policy,
            report.findings
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(48, 0x1011_2026_0011))]

    #[test]
    fn pbt11_seam_bypass_and_leaky_barrel_vs_zero_fp_root_exports(case in arb_seam_case()) {
        // 1. Safe seam + root barrel / Java root top-level class -> 0 seam violations.
        let safe_rules = run_seam_scenario(&case, SeamScenario::SafeRootAndSeam)?;
        let safe_seam_hits: Vec<&String> = safe_rules
            .iter()
            .filter(|r| {
                r.as_str() == "dag-private-seam-violation"
                    || r.as_str() == "dag-leaky-barrel-wildcard"
            })
            .collect();
        prop_assert!(
            safe_seam_hits.is_empty(),
            "expected 0 seam findings on safe root/seam imports for {:?}, got {:?}",
            case,
            safe_seam_hits
        );

        // 2. Direct cross-package import into real non-seam internal submodule -> always dag-private-seam-violation.
        let bypass_rules = run_seam_scenario(&case, SeamScenario::BypassInternal)?;
        prop_assert!(
            bypass_rules.iter().any(|r| r == "dag-private-seam-violation"),
            "expected dag-private-seam-violation on internal import for {:?}, got {:?}",
            case,
            bypass_rules
        );

        // 3. Root barrel wildcard dumping a non-seam internal submodule -> always dag-leaky-barrel-wildcard (Rust/TS/Py).
        if !matches!(case.lang, SeamLang::Java) {
            let leaky_rules = run_seam_scenario(&case, SeamScenario::LeakyBarrelWildcard)?;
            prop_assert!(
                leaky_rules.iter().any(|r| r == "dag-leaky-barrel-wildcard"),
                "expected dag-leaky-barrel-wildcard for {:?}, got {:?}",
                case,
                leaky_rules
            );
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(48, 0x1012_2026_0012))]

    #[test]
    fn pbt12_rta_dead_symbol_recall_and_live_symbol_zero_fp(names in arb_reachability_names()) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        let (dag_cfg, sources) = build_reachability_workspace(root, &names)?;
        let registry = WorkspacePackageRegistry::discover(root, &[], &dag_cfg);
        let facts = extract_workspace_facts(&sources, &dag_cfg, Some(&registry));
        let report = analyze_architecture_dag_with_extra_edges(
            &facts,
            &dag_cfg,
            registry.manifest_edges(),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let dead_by_qual: BTreeMap<(&str, &str), &str> = report
            .findings
            .iter()
            .filter(|f| f.category == FindingCategory::DeadSymbol)
            .map(|f| {
                (
                    (f.fingerprint.symbol_qualname.as_str(), f.file_path.as_str()),
                    f.rule_id.as_str(),
                )
            })
            .collect();

        let unimp_file = format!("crates/{}/src/lib.rs", names.pkg_unimp);
        let live_file = format!("crates/{}/src/lib.rs", names.pkg_live);
        let dead_shared_method = format!("{}.{}", names.dead_ty, names.shared_m);
        let dead_get_method = format!("{}.get", names.dead_ty);

        // 100% Recall: every dead symbol must be reported.
        let required_dead: Vec<(&str, &str, &str)> = vec![
            (names.collision_ty.as_str(), unimp_file.as_str(), "dead-unwired-public-symbol"),
            (names.dead_ty.as_str(), live_file.as_str(), "dead-unwired-public-symbol"),
            (dead_shared_method.as_str(), live_file.as_str(), "dead-unwired-public-symbol"),
            (dead_get_method.as_str(), live_file.as_str(), "dead-unwired-public-symbol"),
            (names.dead_priv_fn.as_str(), live_file.as_str(), "dead-private-symbol"),
            (names.dead_alias.as_str(), live_file.as_str(), "dead-unwired-public-symbol"),
        ];
        for (qual, path, expected_rule) in required_dead {
            let actual = dead_by_qual.get(&(qual, path)).copied();
            prop_assert_eq!(
                actual,
                Some(expected_rule),
                "missing dead symbol `{}` in `{}`; all dead findings: {:#?}",
                qual,
                path,
                dead_by_qual
            );
        }

        // 0% False Positives: no live symbol may be reported as dead.
        let dead_qualnames: BTreeSet<&str> = report
            .findings
            .iter()
            .filter(|f| f.category == FindingCategory::DeadSymbol)
            .map(|f| f.fingerprint.symbol_qualname.as_str())
            .collect();
        let live_new = format!("{}.new", names.live_ty);
        let live_shared = format!("{}.{}", names.live_ty, names.shared_m);
        let live_arc = format!("{}.{}", names.live_ty, names.arc_m);
        let must_be_live = [
            names.live_ty.as_str(),
            live_new.as_str(),
            live_shared.as_str(),
            live_arc.as_str(),
            names.direct_fn.as_str(),
            names.inline_target.as_str(),
            names.trait_priv_helper.as_str(),
            names.live_alias.as_str(),
            names.reexp_live_orig.as_str(),
        ];
        for live_sym in must_be_live {
            prop_assert!(
                !dead_qualnames.contains(live_sym),
                "false positive dead finding on live symbol `{}`; all dead: {:?}",
                live_sym,
                dead_qualnames
            );
        }
    }
}
