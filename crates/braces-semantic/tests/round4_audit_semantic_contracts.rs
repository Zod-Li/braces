use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractBindingSpec, ContractInvariantKind, ContractLang,
    ContractSourceSpec, ContractsConfig, DagConfig, FileSemanticFacts, ForbiddenImportRule,
    LayerSpec, NumericMeta,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, verify_contract_bindings,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r4-sem-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, reg)
}

fn find_field<'a>(
    facts: &'a FileSemanticFacts,
    record_name: &str,
    field_canonical: &str,
) -> Option<&'a braces_ir::ContractField> {
    facts.declarations.iter().find_map(|d| match d {
        AlgebraicDeclaration::Record { name, fields, .. } if name == record_name => {
            fields.iter().find(|f| f.canonical_name == field_canonical)
        }
        _ => None,
    })
}

// ============================================================================
// P0-1: Local Workspace Package Named `core`/`std`/`alloc` Not Filtered Out
// ============================================================================

#[test]
fn p0_1_local_workspace_core_package_participates_in_dag_cycles_seams_and_rta() -> TestResult {
    let tmp = TempDir::new("local-core")?;
    tmp.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )?;
    tmp.write(
        "crates/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )?;
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["core".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: true,
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let core_api = "use app::api::app_hook;\npub fn core_live() -> i32 { app_hook() }\n";
    let core_internal = "pub fn secret_core() -> i32 { 7 }\n";
    let app_api = "pub fn app_hook() -> i32 { 1 }\n";
    let app_main = "use core::api::core_live;\nuse core::internal::secret_core;\npub fn main() { let _ = core_live() + secret_core(); }\n";

    let facts = vec![
        extract_facts("crates/core/src/api.rs", BracesLang::Rust, core_api, &cfg, Some(&reg)),
        extract_facts(
            "crates/core/src/internal.rs",
            BracesLang::Rust,
            core_internal,
            &cfg,
            Some(&reg),
        ),
        extract_facts("crates/app/src/api.rs", BracesLang::Rust, app_api, &cfg, Some(&reg)),
        extract_facts("crates/app/src/main.rs", BracesLang::Rust, app_main, &cfg, Some(&reg)),
    ];
    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.cycle_count >= 1
            && rep
                .findings
                .iter()
                .any(|f| f.rule_id == "dag-cycle-detected"),
        "local workspace `core <-> app` cycle must trigger dag-cycle-detected: {rep:#?}"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation" && f.file_path == "crates/app/src/main.rs"
        }),
        "app -> core/internal must trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dead-unwired-public-symbol" && f.message.contains("`core_live`")
        }),
        "core::api::core_live called by app must stay alive: {:#?}",
        rep.findings
    );

    // Control: when `core`/`std`/`alloc` is NOT a known workspace package, stdlib imports emit 0 edges.
    let stdlib_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![LayerSpec {
            name: "L0".to_owned(),
            rank: 0,
            packages: vec!["solo".to_owned()],
        }],
        ..DagConfig::default()
    };
    let solo_src = "use core::fmt;\nuse std::io;\nuse alloc::vec::Vec;\npub fn f() { let _ = (fmt::format, io::stdin, Vec::<u8>::new); }\n";
    let solo_facts = extract_facts("crates/solo/src/lib.rs", BracesLang::Rust, solo_src, &stdlib_cfg, None);
    let solo_rep = analyze_architecture_dag_with_extra_edges(&[solo_facts], &stdlib_cfg, &[])?;
    assert_eq!(solo_rep.edges_count, 0);
    Ok(())
}

// ============================================================================
// P0-3 & P2-1: JSONC Trailing Commas, UTF-8 Preservation & Monorepo Extends Rebase
// ============================================================================

#[test]
fn p0_3_tsconfig_jsonc_utf8_trailing_commas_and_monorepo_single_and_array_extends() -> TestResult {
    let tmp = TempDir::new("tsconfig-extends")?;
    tmp.write(
        "tsconfig.base.json",
        r#"{
  // 根目录基础配置：包含中文注释与尾随逗号
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@infra/*": ["packages/infra/src/*"],
    },
  },
}
"#,
    )?;
    tmp.write(
        "tsconfig.extra.json",
        r#"{
  /* 额外中文块注释 */
  "compilerOptions": {
    "paths": {
      "@extra/*": ["packages/infra/src/*"],
    },
  },
}
"#,
    )?;
    tmp.write(
        "packages/domain/tsconfig.json",
        r#"{
  // 单继承并重基准根目录路径
  "extends": "../../tsconfig.base.json",
  "compilerOptions": {
    "strict": true,
  },
}
"#,
    )?;
    tmp.write(
        "packages/domain_arr/tsconfig.json",
        r#"{
  // TS 5.0 数组继承
  "extends": ["../../tsconfig.base.json", "../../tsconfig.extra.json"],
}
"#,
    )?;
    tmp.write(
        "packages/infra/src/internal/db.ts",
        "export const db = 1;\n",
    )?;

    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["domain".to_owned(), "domain_arr".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["infra".to_owned()],
            },
        ],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };
    let reg = WorkspacePackageRegistry::discover(&tmp.path, &[], &cfg);

    let dom_src = "import { db } from \"@infra/internal/db\";\nexport const x = db;\n";
    let arr_src = "import { db } from \"@extra/internal/db\";\nexport const y = db;\n";
    let infra_src = "export const db = 1;\n";

    let f_infra = extract_facts(
        "packages/infra/src/internal/db.ts",
        BracesLang::TypeScript,
        infra_src,
        &cfg,
        Some(&reg),
    );
    for (rel, src, label) in [
        ("packages/domain/src/use_db.ts", dom_src, "single extends"),
        ("packages/domain_arr/src/use_db.ts", arr_src, "TS 5.0 array extends"),
    ] {
        let f_dom = extract_facts(rel, BracesLang::TypeScript, src, &cfg, Some(&reg));
        let rep = analyze_architecture_dag_with_extra_edges(&[f_dom, f_infra.clone()], &cfg, &[])?;
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-layer-direction-violation" && f.file_path == rel
            }),
            "{label} must rebase @infra/internal -> packages/infra/src/internal and trigger layer violation: {:#?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| {
                f.rule_id == "dag-private-seam-violation" && f.file_path == rel
            }),
            "{label} must trigger dag-private-seam-violation: {:#?}",
            rep.findings
        );
    }
    Ok(())
}

// ============================================================================
// P0-7: Polyglot Algebraic Type Normalization & ArbitraryInt Precision Checks
// ============================================================================

fn src_spec(lang: ContractLang, path: &str, symbol: &str) -> ContractSourceSpec {
    ContractSourceSpec {
        lang,
        path: path.to_owned(),
        symbol: symbol.to_owned(),
    }
}

#[test]
fn p0_7_map_and_nullable_sequence_types_normalize_isomorphically_across_languages() {
    let dag = DagConfig::default();

    let rs_src = r"use std::collections::{BTreeMap, HashMap};
pub struct Payload {
    pub tags: HashMap<String, i64>,
    pub scores: BTreeMap<String, i64>,
    pub items: Vec<Option<String>>,
}
";
    let ts_src = r"export interface Payload {
    tags: Record<string, bigint>;
    scores: Record<string, bigint>;
    items: (string | null)[];
}
export interface PayloadAlt {
    tags: Record<string, bigint>;
    scores: Record<string, bigint>;
    items: Array<string | null>;
}
export interface PayloadNonNull {
    tags: Record<string, bigint>;
    scores: Record<string, bigint>;
    items: string[];
}
";
    let py_src = "class Payload:\n    tags: dict[str, int]\n    scores: dict[str, int]\n    items: list[str | None]\n";
    let go_src = "package model\ntype Payload struct {\n    Tags   map[string]int64\n    Scores map[string]int64\n    Items  []*string\n}\n";

    let rust_facts = extract_facts("src/p.rs", BracesLang::Rust, rs_src, &dag, None);
    let ts_facts = extract_facts("src/p.ts", BracesLang::TypeScript, ts_src, &dag, None);
    let py_facts = extract_facts("src/p.py", BracesLang::Python, py_src, &dag, None);
    let go_facts = extract_facts("pkg/p.go", BracesLang::Go, go_src, &dag, None);

    let expected_map = AlgebraicType::Map(
        Box::new(AlgebraicType::Text),
        Box::new(AlgebraicType::Integer),
    );
    let expected_seq = AlgebraicType::Sequence(Box::new(AlgebraicType::Option(Box::new(
        AlgebraicType::Text,
    ))));
    for (label, f) in [
        ("rust", &rust_facts),
        ("ts", &ts_facts),
        ("py", &py_facts),
        ("go", &go_facts),
    ] {
        assert_eq!(find_field(f, "Payload", "tags").map(|c| &c.ty), Some(&expected_map), "{label}");
        assert_eq!(find_field(f, "Payload", "items").map(|c| &c.ty), Some(&expected_seq), "{label}");
    }

    let ok_cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "PayloadMatch".to_owned(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
            ],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Rust, "src/p.rs", "Payload"),
                src_spec(ContractLang::TypeScript, "src/p.ts", "Payload"),
                src_spec(ContractLang::TypeScript, "src/p.ts", "PayloadAlt"),
                src_spec(ContractLang::Python, "src/p.py", "Payload"),
                src_spec(ContractLang::Go, "pkg/p.go", "Payload"),
            ],
        }],
    };
    let ok_rep = verify_contract_bindings(
        &[rust_facts.clone(), ts_facts.clone(), py_facts, go_facts],
        &ok_cfg,
    );
    assert!(ok_rep.findings.is_empty(), "{:#?}", ok_rep.findings);

    let mismatch_cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "SeqMismatch".to_owned(),
            invariants: vec![ContractInvariantKind::AlignedNullability],
            field_aliases: BTreeMap::new(),
            sources: vec![
                src_spec(ContractLang::Rust, "src/p.rs", "Payload"),
                src_spec(ContractLang::TypeScript, "src/p.ts", "PayloadNonNull"),
            ],
        }],
    };
    let bad_rep = verify_contract_bindings(&[rust_facts, ts_facts], &mismatch_cfg);
    assert!(
        !bad_rep.findings.is_empty(),
        "Sequence(Option(Text)) vs Sequence(Text) must trigger contract mismatch"
    );
}

#[test]
fn p0_7_wide_ints_and_sql_types_normalize_width_signedness_and_collections() {
    let dag = DagConfig::default();

    let rs_src = "pub struct Wide {\n    pub s128: i128,\n    pub u128_v: u128,\n}\n";
    let go_src = "package m\ntype GoNums struct {\n    Count uint\n}\n";
    let kt_src = "data class KtNums(val a: UInt, val b: ULong)\n";
    let sql_src = r"CREATE TABLE sql_ext (
    label CHARACTER VARYING(64) NOT NULL,
    ratio DOUBLE PRECISION NOT NULL,
    f32_col FLOAT4 NOT NULL,
    f64_col FLOAT8 NOT NULL,
    tags TEXT[] NOT NULL
);
";

    let rust_facts = extract_facts("src/wide.rs", BracesLang::Rust, rs_src, &dag, None);
    let go_facts = extract_facts("pkg/nums.go", BracesLang::Go, go_src, &dag, None);
    let kt_facts = extract_facts("src/Nums.kt", BracesLang::Kotlin, kt_src, &dag, None);
    let sql_facts = extract_facts("db/ext.sql", BracesLang::Sql, sql_src, &dag, None);

    assert_eq!(
        find_field(&rust_facts, "Wide", "s128").and_then(|f| f.numeric_meta.as_ref()),
        Some(&NumericMeta::IntBits { bits: 128, signed: true })
    );
    assert_eq!(
        find_field(&rust_facts, "Wide", "u128_v").and_then(|f| f.numeric_meta.as_ref()),
        Some(&NumericMeta::IntBits { bits: 128, signed: false })
    );
    assert_eq!(
        find_field(&go_facts, "GoNums", "count").and_then(|f| f.numeric_meta.as_ref()),
        Some(&NumericMeta::IntBits { bits: 64, signed: false })
    );
    assert_eq!(
        find_field(&kt_facts, "KtNums", "a").and_then(|f| f.numeric_meta.as_ref()),
        Some(&NumericMeta::IntBits { bits: 32, signed: false })
    );
    assert_eq!(
        find_field(&kt_facts, "KtNums", "b").and_then(|f| f.numeric_meta.as_ref()),
        Some(&NumericMeta::IntBits { bits: 64, signed: false })
    );
    assert_eq!(find_field(&sql_facts, "sql_ext", "label").map(|f| &f.ty), Some(&AlgebraicType::Text));
    for col in ["ratio", "f32_col", "f64_col"] {
        assert_eq!(find_field(&sql_facts, "sql_ext", col).map(|f| &f.ty), Some(&AlgebraicType::Float));
    }
    assert_eq!(
        find_field(&sql_facts, "sql_ext", "tags").map(|f| &f.ty),
        Some(&AlgebraicType::Sequence(Box::new(AlgebraicType::Text)))
    );
}

#[test]
fn p0_7_arbitrary_int_anchor_flags_sub64_precision_loss_and_allows_64bit_peers() {
    let dag = DagConfig::default();

    let rs_src = "pub struct Wide {\n    pub small: i32,\n    pub exact64: i64,\n}\n";
    let sql_src = "CREATE TABLE sql_int (\n    narrow_col INTEGER NOT NULL,\n    wide_col BIGINT NOT NULL\n);\n";
    let ts_src = "export interface BigAnchor {\n    small: bigint;\n    exact64: bigint;\n}\n";
    let py_src = "class PyAnchor:\n    narrow_col: int\n    wide_col: int\n";

    let rust_facts = extract_facts("src/wide.rs", BracesLang::Rust, rs_src, &dag, None);
    let sql_facts = extract_facts("db/int.sql", BracesLang::Sql, sql_src, &dag, None);
    let ts_facts = extract_facts("src/big.ts", BracesLang::TypeScript, ts_src, &dag, None);
    let py_facts = extract_facts("src/big.py", BracesLang::Python, py_src, &dag, None);

    let precision_cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "TsBigIntVsRust".to_owned(),
                invariants: vec![ContractInvariantKind::LosslessNumericPrecision],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::TypeScript, "src/big.ts", "BigAnchor"),
                    src_spec(ContractLang::Rust, "src/wide.rs", "Wide"),
                ],
            },
            ContractBindingSpec {
                name: "PyIntVsSql".to_owned(),
                invariants: vec![ContractInvariantKind::LosslessNumericPrecision],
                field_aliases: BTreeMap::new(),
                sources: vec![
                    src_spec(ContractLang::Python, "src/big.py", "PyAnchor"),
                    src_spec(ContractLang::Sql, "db/int.sql", "sql_int"),
                ],
            },
        ],
    };
    let rep = verify_contract_bindings(&[ts_facts, rust_facts, py_facts, sql_facts], &precision_cfg);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("small")),
        "TS bigint -> Rust i32 must trigger contract-precision-loss: {:#?}",
        rep.findings
    );
    assert!(!rep.findings.iter().any(|f| f.message.contains("exact64")));
    assert!(
        rep.findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("narrow_col")),
        "Python int -> SQL INTEGER must trigger contract-precision-loss: {:#?}",
        rep.findings
    );
    assert!(!rep.findings.iter().any(|f| f.message.contains("wide_col")));
}

// ============================================================================
// P1-1: Python `from <pkg> import <private_submod>` Seam & `deny_imports`
// ============================================================================

#[test]
fn p1_1_python_from_pkg_import_private_submod_triggers_seam_and_deny_imports() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0".to_owned(),
                rank: 0,
                packages: vec!["kernel".to_owned()],
            },
            LayerSpec {
                name: "L1".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        deny_imports: vec![ForbiddenImportRule {
            from: "*".to_owned(),
            deny: vec!["os.system".to_owned()],
            reason: "disallow os.system shell execution".to_owned(),
        }],
        public_seam_names: vec!["api".to_owned()],
        ..DagConfig::default()
    };

    let kernel_init = "from .api import pub_fn\n__all__ = [\"pub_fn\"]\n";
    let kernel_api = "def pub_fn() -> int:\n    return 1\n";
    let kernel_internal = "def secret() -> int:\n    return 2\n";
    let app_bad_seam = "from kernel import internal\ndef run(): return internal.secret()\n";
    let app_good_export = "from kernel import pub_fn\nfrom kernel import api\ndef ok(): return pub_fn() + api.pub_fn()\n";
    let app_bad_os = "from os import system\ndef boom(): return system('ls')\n";

    let facts = vec![
        extract_facts("kernel/__init__.py", BracesLang::Python, kernel_init, &cfg, None),
        extract_facts("kernel/api.py", BracesLang::Python, kernel_api, &cfg, None),
        extract_facts(
            "kernel/internal.py",
            BracesLang::Python,
            kernel_internal,
            &cfg,
            None,
        ),
        extract_facts("app/bad_seam.py", BracesLang::Python, app_bad_seam, &cfg, None),
        extract_facts("app/good.py", BracesLang::Python, app_good_export, &cfg, None),
        extract_facts("app/bad_os.py", BracesLang::Python, app_bad_os, &cfg, None),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation" && f.file_path == "app/bad_seam.py"
        }),
        "Python `from kernel import internal` must trigger dag-private-seam-violation: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.rule_id == "dag-private-seam-violation" && f.file_path == "app/good.py"
        }),
        "Python `from kernel import pub_fn` and `from kernel import api` must NOT false-positive: {:#?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.rule_id == "dag-forbidden-import" && f.file_path == "app/bad_os.py"
        }),
        "Python `from os import system` must match deny = [\"os.system\"]: {:#?}",
        rep.findings
    );
    Ok(())
}
