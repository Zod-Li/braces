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
            "braces-r19-cli-{prefix}-{}-{seq}",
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
// 1d (CLI): Go `/v1`, `api/v2` (`package v2`), `billing/v2` (`package billing`)
// ============================================================================

#[test]
fn round19_audit_go_v1_v2_header_sniffing_cli_dag() -> TestResult {
    let repo = TempDir::new("go-v1-v2-cli")?;
    repo.write(
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\n",
            "enabled = true\n",
            "enforce_entrypoint_reachability = true\n",
            "entrypoints = [\"cmd/main.go\"]\n",
        ),
    )?;
    repo.write("go.mod", "module example.com/acme\n\ngo 1.22\n")?;
    repo.write(
        "billing/go.mod",
        "module example.com/billing/v2\n\ngo 1.22\n",
    )?;
    repo.write(
        "api/v1/handler.go",
        "package v1\n\nfunc Handle() int { return 1 }\nfunc DeadV1() int { return 0 }\n",
    )?;
    repo.write(
        "api/v2/handler.go",
        "package v2\n\nfunc Handle() int { return 2 }\nfunc DeadV2() int { return 0 }\n",
    )?;
    repo.write(
        "billing/charge.go",
        "package billing\n\nfunc Charge() int { return 3 }\nfunc DeadCharge() int { return 0 }\n",
    )?;
    repo.write(
        "cmd/main.go",
        concat!(
            "package main\n\n",
            "import (\n",
            "\t\"example.com/acme/api/v1\"\n",
            "\t\"example.com/acme/api/v2\"\n",
            "\t\"example.com/billing/v2\"\n",
            ")\n\n",
            "func main() {\n",
            "\t_ = v1.Handle()\n",
            "\t_ = v2.Handle()\n",
            "\t_ = billing.Charge()\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["dag", "--format", "json"])?;
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let arr = json.as_array().ok_or("expected JSON array from braces dag")?;
    for live in ["`Handle`", "`Charge`"] {
        assert!(
            !arr.iter()
                .any(|f| f["message"].as_str().is_some_and(|m| m.contains(live))),
            "live Go symbol {live} must not be reported dead: {json:#}"
        );
    }
    for dead in ["`DeadV1`", "`DeadV2`", "`DeadCharge`"] {
        assert!(
            arr.iter().any(|f| {
                f["rule_id"].as_str() == Some("dead-unwired-public-symbol")
                    && f["message"].as_str().is_some_and(|m| m.contains(dead))
            }),
            "dead Go symbol {dead} must be flagged: {json:#}"
        );
    }
    Ok(())
}

// ============================================================================
// 6 (CLI): Kotlin `OrderService.forwardOrder` reports real qualname (not `<top>`)
// ============================================================================

#[test]
fn round19_audit_kotlin_qualname_not_top_in_cli_check() -> TestResult {
    let repo = TempDir::new("kt-qualname-cli")?;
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
        "src/OrderService.kt",
        concat!(
            "class OrderService {\n",
            "    fun forwardOrder(a: Int, b: Int, c: Int): Int = target(a, b, c)\n",
            "}\n",
        ),
    )?;

    let out = run_braces(&repo.path, &["check", "--path", ".", "--no-cache", "--format", "json"])?;
    assert_ne!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let violations = json["violations"]
        .as_array()
        .ok_or("expected JSON violations array")?;
    assert!(
        violations.iter().any(|v| {
            v["rule_id"].as_str() == Some("entropy-function")
                && v["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("OrderService.forwardOrder") && !m.contains("<top>"))
        }),
        "Kotlin class method violation must report `OrderService.forwardOrder` rather than `<top>`: {json:#}"
    );
    Ok(())
}
