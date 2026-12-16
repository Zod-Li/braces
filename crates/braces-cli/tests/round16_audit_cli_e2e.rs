use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r16-cli-{prefix}-{}-{seq}",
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

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

// ============================================================================
// P1-7 (CLI): TS ctor param properties resolve in `braces scan` `type_matches`
// ============================================================================

#[test]
fn round16_audit_ts_ctor_param_props_scan_type_matches() -> TestResult {
    let repo = TempDir::new("p1-7-ts-ctor-scan")?;
    let rule_yml = concat!(
        "id: ts-client-send\n",
        "language: typescript\n",
        "severity: warning\n",
        "message: \"Disallow Client.send\"\n",
        "rule:\n",
        "  pattern: $X.send()\n",
        "semantic:\n",
        "  X:\n",
        "    type_matches: [Client]\n",
    );
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\ndirs = [\"rules\"]\n[daemon]\nenabled = false\n",
        ),
        ("rules/client.yml", rule_yml),
        (
            "src/client.ts",
            "export class Client { send(): void {} }\nexport class Other { send(): void {} }\n",
        ),
        (
            "src/gateway.ts",
            concat!(
                "import { Client, Other } from \"./client\";\n",
                "export class Gateway {\n",
                "  constructor(private readonly client: Client, private readonly other: Other) {}\n",
                "  run(): void {\n",
                "    this.client.send();\n",
                "    this.other.send();\n",
                "  }\n",
                "}\n",
            ),
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let out = run_braces(&repo.path, &["scan", "--no-cache", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let findings = report["findings"].as_array().ok_or("missing findings")?;
    let matched_lines: Vec<u64> = findings
        .iter()
        .filter(|f| {
            f["file_path"].as_str() == Some("src/gateway.ts")
                && f["rule_id"].as_str() == Some("ts-client-send")
        })
        .filter_map(|f| f["span"]["start_line"].as_u64())
        .collect();
    assert_eq!(
        matched_lines,
        vec![5],
        "TS ctor param prop `this.client` (line 5) must match X=Client and `this.other` (line 6) must not: {report:#}"
    );
    Ok(())
}

fn matched_rule_lines(report: &serde_json::Value, file: &str, rule_id: &str) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    let findings = report["findings"].as_array().ok_or("missing findings")?;
    Ok(findings
        .iter()
        .filter(|f| f["file_path"].as_str() == Some(file) && f["rule_id"].as_str() == Some(rule_id))
        .filter_map(|f| f["span"]["start_line"].as_u64())
        .collect())
}

// ============================================================================
// P1-8 (CLI): Rust trait & TS interface return types in `braces scan` `type_matches`
// ============================================================================

#[test]
fn round16_audit_interface_trait_return_types_scan_rust_and_ts() -> TestResult {
    let repo = TempDir::new("p1-8-trait-iface-scan")?;
    let rs_rule = "id: rs-item-process\nlanguage: rust\nseverity: warning\nmessage: \"Disallow Item.process\"\nrule:\n  pattern: $X.process()\nsemantic:\n  X:\n    type_matches: [Item]\n";
    let ts_rule = "id: ts-item-process\nlanguage: typescript\nseverity: warning\nmessage: \"Disallow Item.process\"\nrule:\n  pattern: $X.process()\nsemantic:\n  X:\n    type_matches: [Item]\n";
    let fixtures = [
        (
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\ndirs = [\"rules\"]\n[daemon]\nenabled = false\n",
        ),
        ("rules/rs_item.yml", rs_rule),
        ("rules/ts_item.yml", ts_rule),
        (
            "src/store.rs",
            concat!(
                "pub struct Item;\n",
                "impl Item { pub fn process(&self) {} }\n",
                "pub struct Other;\n",
                "impl Other { pub fn process(&self) {} }\n",
                "pub trait Store { fn get(&self) -> Item; }\n",
                "pub trait OtherStore { fn get(&self) -> Other; }\n",
                "pub fn run(s: &dyn Store, o: &dyn OtherStore) {\n",
                "    let x = s.get();\n",
                "    x.process();\n",
                "    let y = o.get();\n",
                "    y.process();\n",
                "}\n",
            ),
        ),
        (
            "src/store.ts",
            concat!(
                "export class Item { process(): void {} }\n",
                "export class Other { process(): void {} }\n",
                "export interface Store { get(): Item; }\n",
                "export interface OtherStore { get(): Other; }\n",
                "export function run(s: Store, o: OtherStore): void {\n",
                "  const x = s.get();\n",
                "  x.process();\n",
                "  const y = o.get();\n",
                "  y.process();\n",
                "}\n",
            ),
        ),
    ];
    for (rel, content) in fixtures {
        repo.write(rel, content)?;
    }

    let out = run_braces(&repo.path, &["scan", "--no-cache", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        matched_rule_lines(&report, "src/store.rs", "rs-item-process")?,
        vec![9],
        "Rust trait return type must match only Item receiver (line 9): {report:#}"
    );
    assert_eq!(
        matched_rule_lines(&report, "src/store.ts", "ts-item-process")?,
        vec![7],
        "TS interface return type must match only Item receiver (line 7): {report:#}"
    );
    Ok(())
}

// ============================================================================
// P1-9 (CLI): Go interface `method_elem` triggers `entropy-function` & `shape-*` in `braces check`
// ============================================================================

#[test]
fn round16_audit_go_interface_method_elem_cli_check() -> TestResult {
    let repo = TempDir::new("p1-9-go-iface-check")?;
    let manifest = concat!(
        "schema_version = \"2.0\"\n",
        "[rules]\nuse_builtin_packs = false\n",
        "[daemon]\nenabled = false\n",
        "[ratchet.entropy]\n",
        "max_params = 5\n",
        "enforce_boolean_traps = true\n",
    );
    repo.write("braces.toml", manifest)?;
    repo.write("go.mod", "module example.com/p19\n\ngo 1.22\n")?;
    repo.write(
        "pkg/api/processor.go",
        concat!(
            "package api\n",
            "type Processor interface {\n",
            "    TooMany(a int, b int, c int, d int, e int, f int) error\n",
            "    BoolTrap(dryRun bool, force bool) error\n",
            "    Clump(a string, b string, c string, d string) error\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["check", "--path", ".", "--no-cache", "--format", "json"])?;
    assert_ne!(
        out.status.code(),
        Some(0),
        "braces check must fail on Go interface method_elem violations: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let violations = json["violations"]
        .as_array()
        .ok_or("expected JSON violations array")?;

    let has_too_many = violations.iter().any(|v| {
        v["rule_id"].as_str() == Some("entropy-function")
            && v["message"].as_str().is_some_and(|m| m.contains("TooMany"))
    });
    let has_bool_trap = violations.iter().any(|v| {
        v["rule_id"].as_str() == Some("entropy-function")
            && v["message"].as_str().is_some_and(|m| m.contains("BoolTrap"))
    });
    let has_clump = violations.iter().any(|v| {
        v["rule_id"].as_str() == Some("shape-positional-primitive-clump")
            && v["file_path"].as_str() == Some("pkg/api/processor.go")
    });
    assert!(
        has_too_many && has_bool_trap && has_clump,
        "expected TooMany entropy, BoolTrap entropy, and shape-positional-primitive-clump on Go interface: {json:#}"
    );
    Ok(())
}
