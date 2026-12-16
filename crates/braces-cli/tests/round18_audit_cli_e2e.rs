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
            "braces-r18-cli-{prefix}-{}-{seq}",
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
// 8 (CLI): Kotlin shallow wrappers report `entropy-function` in `braces check`
// ============================================================================

#[test]
fn round18_audit_kotlin_shallow_wrappers_cli_check() -> TestResult {
    let repo = TempDir::new("kt-shallow-cli")?;
    repo.write(
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[ratchet.entropy]\n",
            "enforce_shallow_wrappers = true\n",
        ),
    )?;
    repo.write(
        "src/service.kt",
        concat!(
            "package svc\n\n",
            "fun purePos(a: Int, b: Int, c: Int): Int {\n",
            "    return target(a, b, c)\n",
            "}\n\n",
            "fun pureNamed(a: Int, b: Int, c: Int): Int {\n",
            "    return target(x = a, y = b, z = c)\n",
            "}\n\n",
            "fun pureExpr(a: Int, b: Int, c: Int): Int = target(a, b, c)\n\n",
            "fun transformedNamed(x: Int, y: Int, z: Int): Int {\n",
            "    return target(x = compute(x), y = compute(y), z = z)\n",
            "}\n\n",
            "fun withTx(a: Int, b: Int, c: Int): Int {\n",
            "    return db.transaction { target(a, b, c) }\n",
            "}\n\n",
            "fun withDefault(a: Int = compute(1)): Int = target(a)\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["check", "--path", ".", "--no-cache", "--format", "json"])?;
    assert_ne!(
        out.status.code(),
        Some(0),
        "braces check must flag Kotlin shallow wrappers: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let violations = json["violations"]
        .as_array()
        .ok_or("expected JSON violations array")?;

    let mut shallow_lines: Vec<u64> = violations
        .iter()
        .filter(|v| v["rule_id"].as_str() == Some("entropy-function"))
        .filter_map(|v| v["line"].as_u64())
        .collect();
    shallow_lines.sort_unstable();
    assert_eq!(
        shallow_lines,
        vec![3, 7, 11],
        "only purePos (L3), pureNamed (L7), and pureExpr (L11) must be flagged as Kotlin shallow wrappers: {json:#}"
    );
    Ok(())
}

// ============================================================================
// 7 (CLI): Go `/v2` unaliased module import in `braces dag`
// ============================================================================

#[test]
fn round18_audit_go_v2_unaliased_module_cli_dag() -> TestResult {
    let repo = TempDir::new("go-v2-cli-dag")?;
    repo.write(
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\n",
            "enabled = true\n",
            "enforce_entrypoint_reachability = true\n",
            "entrypoints = [\"cmd/app/main.go\"]\n",
        ),
    )?;
    repo.write("pkg/billing/go.mod", "module example.com/billing/v2\n\ngo 1.22\n")?;
    repo.write(
        "cmd/app/go.mod",
        "module example.com/app\n\ngo 1.22\n\nrequire example.com/billing/v2 v2.0.0\n\nreplace example.com/billing/v2 => ../../pkg/billing\n",
    )?;
    repo.write(
        "pkg/billing/charge.go",
        concat!(
            "package billing\n\n",
            "func Charge(cents int) int { return cents }\n\n",
            "// Deprecated: use Charge instead.\n",
            "func LegacyCharge(cents int) int { return cents }\n",
        ),
    )?;
    repo.write(
        "cmd/app/main.go",
        concat!(
            "package main\n\n",
            "import \"example.com/billing/v2\"\n\n",
            "func main() {\n",
            "\t_ = billing.Charge(100)\n",
            "\t_ = billing.LegacyCharge(50)\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["dag", "--format", "json"])?;
    let dag_json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let arr = dag_json.as_array().ok_or("expected JSON array from braces dag")?;
    assert!(
        !arr.iter()
            .any(|f| f["rule_id"].as_str() == Some("dead-unwired-public-symbol")),
        "Go /v2 unaliased import must have 0 dead-unwired-public-symbol findings: {dag_json:#}"
    );
    let dep_count = arr
        .iter()
        .filter(|f| f["rule_id"].as_str() == Some("legacy-deprecated-api-usage"))
        .count();
    assert_eq!(
        dep_count, 1,
        "Go /v2 unaliased import must emit exactly 1 legacy-deprecated-api-usage: {dag_json:#}"
    );
    Ok(())
}

// ============================================================================
// 3c (CLI): Kotlin unannotated local constructor RTA precision in `braces dag`
// ============================================================================

#[test]
fn round18_audit_kotlin_inferred_local_rta_cli_dag() -> TestResult {
    let repo = TempDir::new("kt-inferred-cli-dag")?;
    repo.write(
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\n",
            "enabled = true\n",
            "enforce_entrypoint_reachability = true\n",
            "entrypoints = [\"src/Main.kt\"]\n",
        ),
    )?;
    repo.write(
        "src/LiveA.kt",
        "package svc\nclass LiveA {\n    fun run(): Int = 1\n}\n",
    )?;
    repo.write(
        "src/LiveB.kt",
        "package svc\nclass LiveB {\n    fun run(): Int = 2\n    fun usedB(): Int = 3\n}\n",
    )?;
    repo.write(
        "src/Main.kt",
        concat!(
            "package app\n",
            "import svc.LiveA\n",
            "import svc.LiveB\n",
            "fun main() {\n",
            "    val a = LiveA()\n",
            "    a.run()\n",
            "    val b = LiveB()\n",
            "    b.usedB()\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["dag", "--format", "json"])?;
    let dag_json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let arr = dag_json.as_array().ok_or("expected JSON array from braces dag")?;
    assert!(
        arr.iter().any(|f| {
            f["rule_id"].as_str() == Some("dead-unwired-public-symbol")
                && f["message"].as_str().is_some_and(|m| m.contains("`LiveB.run`"))
        }),
        "braces dag must report LiveB.run as dead-unwired-public-symbol: {dag_json:#}"
    );
    assert!(
        !arr.iter().any(|f| {
            f["message"]
                .as_str()
                .is_some_and(|m| m.contains("`LiveA.run`") || m.contains("`LiveB.usedB`"))
        }),
        "braces dag must NOT false-positive on LiveA.run or LiveB.usedB: {dag_json:#}"
    );
    Ok(())
}
