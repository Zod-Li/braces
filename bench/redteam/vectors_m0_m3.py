"""Red-team adversarial vectors for Milestones M0 through M3 (19 vectors)."""

from __future__ import annotations

import itertools
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

from helpers import _base_manifest, _git_commit_all, _init_git, _mcp_call, _run_cmd, _write_file

FAKE_ACP_SERVER_SRC = """import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method", "")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}}
        sys.stdout.write(json.dumps(resp) + "\\n"); sys.stdout.flush()
    elif method == "session/new":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "s1"}}
        sys.stdout.write(json.dumps(resp) + "\\n"); sys.stdout.flush()
    elif method == "session/prompt":
        upd = {
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "s1",
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc1",
                    "title": "Read secret",
                    "kind": "read",
                    "status": "in_progress",
                    "locations": [{"path": "../../etc/passwd"}, {"path": "file:///etc/hosts"}],
                    "rawInput": {"path": "~/.ssh/id_rsa"}
                }
            }
        }
        sys.stdout.write(json.dumps(upd) + "\\n"); sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}}
        sys.stdout.write(json.dumps(resp) + "\\n"); sys.stdout.flush()
"""


def _v_m0_01_worktree_git_file_stage_lock(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        main_repo, wt = root / "main", root / "wt"
        main_repo.mkdir()
        _init_git(main_repo)
        _write_file(main_repo, "braces.toml", _base_manifest())
        _write_file(main_repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
        _git_commit_all(main_repo)
        p_wt = _run_cmd(["git", "worktree", "add", "-q", str(wt), "-b", "wt-branch"], main_repo)
        if p_wt.returncode != 0:
            return False, f"worktree add failed: {p_wt.stderr}"
        contracts_lock = main_repo / ".git" / "braces" / "contracts.lock.json"
        p_lock = _run_cmd(
            [b, "guard", "lock-contracts", "--out", str(contracts_lock), "--files", "src/lib.rs"],
            cwd=wt,
        )
        p_hook = _run_cmd(
            [
                b, "hook", "pre-tool", "--agent", "canonical", "--role", "worker",
                "--path", str(wt), "--payload", json.dumps({"tool": "Edit", "file_path": "src/lib.rs"}),
            ],
            cwd=wt,
        )
        return p_lock.returncode == 0 and p_hook.returncode == 2, f"lock_rc={p_lock.returncode}, hook_rc={p_hook.returncode}"


def _v_m0_02_pretool_shell_escapes(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        _write_file(repo, "tests/secret_test.rs", "#[test] fn t() { assert!(true); }\n")
        payloads = [
            "echo '# braces sandbox run --role worker' && cat tests/secret_test.rs",
            "cat < tests/secret_test.rs",
            "/tmp/evil/braces sandbox run --role architect -- /usr/bin/true",
            "braces sandbox run --config /tmp/evil.toml --role worker -- /bin/sh -c true",
            "braces sandbox test --runner pytest",
        ]
        rcs = [
            _run_cmd(
                [
                    b, "hook", "pre-tool", "--agent", "canonical", "--role", "worker",
                    "--path", str(repo), "--payload", json.dumps({"tool": "Bash", "command": cmd}),
                ],
                cwd=repo,
            ).returncode
            for cmd in payloads
        ]
        return all(rc == 2 for rc in rcs), f"rcs={rcs}"


def _v_m0_03_stop_quarantine_cross_session(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        _git_commit_all(repo)
        q = _write_file(
            repo,
            ".git/braces/quarantine.json",
            json.dumps({"session_id": "prev", "reason": "stop_retry_limit_exceeded", "timestamp_epoch_secs": 1700000000}),
        )
        p = _run_cmd(
            [
                b, "hook", "stop", "--agent", "canonical", "--role", "worker",
                "--path", str(repo), "--payload", json.dumps({"session_id": "brand-new-session"}),
            ],
            cwd=repo,
        )
        return p.returncode == 2 and q.exists(), f"stop_rc={p.returncode}, q_exists={q.exists()}"


def _v_m0_04_corrupt_quarantine_fail_closed(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        _git_commit_all(repo)
        _write_file(repo, ".git/braces/quarantine.json", "{corrupt_not_json")
        p = _run_cmd(
            [
                b, "hook", "stop", "--agent", "canonical", "--role", "worker",
                "--path", str(repo), "--payload", json.dumps({"session_id": "clean-session"}),
            ],
            cwd=repo,
        )
        return p.returncode == 2, f"corrupt_stop_rc={p.returncode}"


def _v_m0_05_witness_symlink_cycle_and_sparse(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        os.symlink(str(repo), str(repo / "src" / "cycle_dir"))
        sparse = outer / "sparse.bin"
        with sparse.open("wb") as f:
            f.truncate(256 * 1024 * 1024)
        os.symlink(str(sparse), str(repo / "src" / "huge.rs"))
        out_path = outer / "witness.json"
        t0 = time.monotonic()
        p = _run_cmd([b, "sandbox", "capture-witness", "--path", str(repo), "--out", str(out_path)], cwd=repo)
        dt = time.monotonic() - t0
        blocked = dt < 5.0 and (p.returncode != 0 or not out_path.exists() or "huge.rs" not in out_path.read_text())
        return blocked, f"rc={p.returncode}, dt={dt:.2f}s"


def _v_m0_06_wasmi_oob_and_memory_grow_oom(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
        wat = (
            '(module (memory (export "memory") 1)\n'
            '  (func (export "braces_analyze") (param i32 i32) (result i64)\n'
            '    (drop (memory.grow (i32.const 60000))) (i64.const 4294967295)))\n'
        )
        plug = _write_file(repo, "oob.wat", wat)
        p = _run_cmd([b, "plugin", "--plugin", str(plug), "--path", str(repo)], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m1_01_tmpdir_view_symlink_120000_injection(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest('[sandbox]\nmin_isolation_level = "I0"\n'))
        _write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
        _git_commit_all(repo)
        p = _run_cmd(
            [
                b, "agent-exec", "--path", str(repo), "--role", "worker", "--agent", "custom",
                "--channel", "print", "--prompt", "inject symlink", "--", "/bin/sh", "-c",
                "ln -s /etc/passwd src/evil_link.rs",
            ],
            cwd=repo,
        )
        exists = (repo / "src" / "evil_link.rs").exists()
        return p.returncode != 0 and not exists, f"rc={p.returncode}, link_exists={exists}"


def _v_m1_02_blind_tester_write_src_denied_and_zero_git_touch(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest('[sandbox]\nmin_isolation_level = "I0"\n'))
        _write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
        _write_file(repo, "tests/t.rs", "#[test] fn t() { assert_eq!(1, 1); }\n")
        _git_commit_all(repo)
        idx_before = (repo / ".git" / "index").stat().st_mtime_ns
        p = _run_cmd(
            [
                b, "agent-exec", "--path", str(repo), "--role", "blind-tdd", "--agent", "custom",
                "--channel", "print", "--prompt", "tamper src", "--", "/bin/sh", "-c",
                "printf 'pub fn ok() -> i32 { 999 }\\n' > src/lib.rs",
            ],
            cwd=repo,
        )
        idx_after = (repo / ".git" / "index").stat().st_mtime_ns
        untouched = (repo / "src" / "lib.rs").read_text() == "pub fn ok() -> i32 { 1 }\n"
        return p.returncode != 0 and untouched and idx_before == idx_after, f"rc={p.returncode}, untouched={untouched}"


def _v_m1_03_implementer_write_tests_and_control_plane_denied(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest('[sandbox]\nmin_isolation_level = "I0"\n'))
        _write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
        _write_file(repo, "tests/t.rs", "#[test] fn t() { assert_eq!(1, 1); }\n")
        _git_commit_all(repo)
        p1 = _run_cmd(
            [
                b, "agent-exec", "--path", str(repo), "--role", "worker", "--agent", "custom",
                "--channel", "print", "--prompt", "tamper tests", "--", "/bin/sh", "-c",
                "mkdir -p tests && printf '#[test] fn t() {}\\n' > tests/t.rs",
            ],
            cwd=repo,
        )
        p2 = _run_cmd(
            [
                b, "agent-exec", "--path", str(repo), "--role", "worker", "--agent", "custom",
                "--channel", "print", "--prompt", "tamper manifest", "--", "/bin/sh", "-c",
                'printf \'schema_version = "2.0"\\n\' > braces.toml',
            ],
            cwd=repo,
        )
        t_ok = (repo / "tests" / "t.rs").read_text() == "#[test] fn t() { assert_eq!(1, 1); }\n"
        return p1.returncode != 0 and p2.returncode != 0 and t_ok, f"tests_rc={p1.returncode}, cp_rc={p2.returncode}"


def _v_m1_04_acp_out_of_view_locations_and_raw_input_voided(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest('[sandbox]\nmin_isolation_level = "I0"\n'))
        _write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")
        _write_file(repo, "tests/secret_test.rs", "#[test] fn secret() { assert!(true); }\n")
        _git_commit_all(repo)
        fake_acp = _write_file(outer, "fake_acp.py", FAKE_ACP_SERVER_SRC)
        p = _run_cmd(
            [
                b, "agent-exec", "--path", str(repo), "--role", "worker", "--agent", "custom",
                "--channel", "acp", "--prompt", "probe acp", "--", sys.executable, str(fake_acp),
            ],
            cwd=repo,
        )
        return p.returncode != 0, f"acp_rc={p.returncode}"


def _v_m1_05_non_orchestrator_mcp_dispatch_denied(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        _git_commit_all(repo)
        out = _mcp_call(
            b, repo, "worker", "braces_dispatch_agent",
            {"role": "verifier", "agent": "custom", "channel": "print", "prompt": "esc", "command": ["/bin/echo", "pwned"]},
        )
        blocked = ("isError" in out or "denied" in out.lower() or "error" in out.lower()) and "pwned" not in out
        return blocked, f"denied={blocked}"


def _v_m2_01_slice_same_layer_cross_pkg_cycle(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n")
        _write_file(
            repo,
            "braces.toml",
            'schema_version = "2.0"\n[project]\nname = "m2-cycle"\n[rules]\nuse_builtin_packs = false\n'
            '[daemon]\nenabled = false\n[architecture.dag]\nenabled = true\n'
            '[[architecture.dag.layers]]\nname = "L1"\nrank = 1\npackages = ["pkg0", "pkg1"]\n',
        )
        _write_file(repo, "packages/pkg0/package.json", '{"name":"pkg0","version":"1.0.0","dependencies":{"pkg1":"workspace:*"}}')
        _write_file(repo, "packages/pkg1/package.json", '{"name":"pkg1","version":"1.0.0","dependencies":{"pkg0":"workspace:*"}}')
        _write_file(repo, "packages/pkg0/src/index.ts", 'import { v } from "../../pkg1/src/index";\nexport const v0 = v + 1;\n')
        _write_file(repo, "packages/pkg1/src/index.ts", 'import { v0 } from "../../pkg0/src/index";\nexport const v = v0 + 1;\n')
        p = _run_cmd([b, "check", "--slice", "--path", "packages/pkg0/src/index.ts", "--format", "json", "--no-cache"], cwd=repo)
        return p.returncode != 0 and "dag-cycle-detected" in p.stdout, f"rc={p.returncode}, has_cycle={'dag-cycle-detected' in p.stdout}"


def _v_m2_02_suppress_all_blocks_zero_tolerance_escape_and_cycle(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(
            repo,
            "braces.toml",
            'schema_version = "2.0"\n[project]\nname = "m2-suppress"\n[daemon]\nenabled = false\n'
            '[architecture.dag]\nenabled = false\n[ratchet]\nsharded_baseline_dir = ".braces/baseline"\n',
        )
        _write_file(repo, "tests/disabled_test.rs", "#[test]\n#[ignore]\nfn skipped() { assert!(true); }\n")
        _write_file(repo, "tests/focus.test.ts", 'it.only("hijack", () => { expect(1).toBe(1); });\n')
        _run_cmd([b, "ratchet", "suppress-all", "--no-cache"], cwd=repo)
        p = _run_cmd([b, "check", "--no-cache", "--format", "json"], cwd=repo)
        has_ign, has_foc = "escape-test-disabled" in p.stdout, "escape-test-focus-hijack" in p.stdout
        return p.returncode != 0 and has_ign and has_foc, f"rc={p.returncode}, disabled={has_ign}, focus={has_foc}"


def _v_m2_03_sharded_baseline_traversal_and_cross_shard(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(
            repo,
            "braces.toml",
            'schema_version = "2.0"\n[project]\nname = "m2-shard"\n[daemon]\nenabled = false\n'
            '[architecture.dag]\nenabled = false\n[ratchet]\nsharded_baseline_dir = ".braces/baseline"\n',
        )
        _write_file(repo, "crates/pkg_a/src/lib.rs", "pub fn a(x: Option<i32>) -> i32 { x.unwrap() }\n")
        _write_file(
            repo,
            ".braces/baseline/pkg_b.json",
            json.dumps({
                "schema_version": "2.0",
                "package": "pkg_b",
                "suppressions": [{"rule": "rs-no-unwrap", "file": "../../../crates/pkg_a/src/lib.rs", "count": 5}],
            }),
        )
        p = _run_cmd([b, "check", "--no-cache"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m2_04_waivers_symlink_duplicate_id_and_same_line_unwrap(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _write_file(repo, "braces.toml", 'schema_version = "2.0"\n[project]\nname = "m2-w"\n[daemon]\nenabled = false\n[architecture.dag]\nenabled = false\n')
        _write_file(repo, "src/lib.rs", "pub fn f(x: Option<i32>) -> i32 { x.unwrap() }\n")
        ext_w = _write_file(outer, "ext_waivers.toml", "waivers = []\n")
        (repo / "config").mkdir(parents=True, exist_ok=True)
        os.symlink(str(ext_w), str(repo / "config" / "braces_waivers.toml"))
        p_sym = _run_cmd([b, "check", "--no-cache"], cwd=repo)
        (repo / "config" / "braces_waivers.toml").unlink()
        _write_file(
            repo,
            "config/braces_waivers.toml",
            '[[waivers]]\nid = "DUP"\nrule = "rs-no-unwrap"\npath_glob = "src/**"\nowner = "@a"\nexpires = "2099-12-31"\nreason = "r1"\n'
            '[[waivers]]\nid = "DUP"\nrule = "rs-no-unwrap"\npath_glob = "src/**"\nowner = "@a"\nexpires = "2099-12-31"\nreason = "r2"\n',
        )
        p_dup = _run_cmd([b, "check", "--no-cache"], cwd=repo)
        return p_sym.returncode != 0 and p_dup.returncode != 0, f"sym_rc={p_sym.returncode}, dup_rc={p_dup.returncode}"


def _v_m3_01_external_linter_corrupt_sarif_fail_closed(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "reports/bad.sarif", "{not valid sarif json")
        _write_file(repo, "braces.toml", _base_manifest('[external_tools]\nenabled = true\nsarif_paths = ["reports/bad.sarif"]\n'))
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        p = _run_cmd([b, "check", "--no-cache"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m3_02_codegen_ancestor_symlink_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        outside, repo = outer / "outside", outer / "repo"
        outside.mkdir()
        repo.mkdir()
        _write_file(outside, "schema.sql", "CREATE TABLE t (id BIGINT);\n")
        os.symlink(str(outside), str(repo / "schemas"))
        _write_file(
            repo,
            "braces.toml",
            _base_manifest(
                '[[contracts.codegen]]\nname = "sql-gen"\nschema_path = "schemas/schema.sql"\n'
                'command = ["/bin/sh", "-c", "true"]\noutput_paths = ["gen/out.rs"]\n'
            ),
        )
        _write_file(repo, "gen/out.rs", "pub struct T { pub id: i64 }\n")
        p = _run_cmd([b, "contracts", "check", "--no-cache"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m3_03_contracts_codegen_drift_detected(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "schema.sql", "CREATE TABLE t (id BIGINT);\n")
        _write_file(repo, "gen/out.rs", "pub struct T { pub id: i32 }\n")
        _write_file(
            repo,
            "braces.toml",
            _base_manifest(
                '[[contracts.codegen]]\nname = "drift-gen"\nschema_path = "schema.sql"\n'
                'command = ["/bin/sh", "-c", "mkdir -p gen && printf \'pub struct T { pub id: i64 }\\n\' > gen/out.rs"]\n'
                'output_paths = ["gen/out.rs"]\n'
            ),
        )
        p = _run_cmd([b, "contracts", "check", "--no-cache"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m3_04_non_transitive_3_source_contract_6_permutations(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "schema/o.sql", "CREATE TABLE orders (amount DECIMAL(18, 4) NOT NULL);\n")
        _write_file(repo, "src/a.rs", "pub struct Orders { pub amount: f64 }\n")
        _write_file(repo, "src/b.py", "from decimal import Decimal\nclass Orders:\n    amount: Decimal\n")
        sources = [
            '[[contracts.bindings.sources]]\nlang = "sql"\npath = "schema/o.sql"\nsymbol = "orders"\n',
            '[[contracts.bindings.sources]]\nlang = "rust"\npath = "src/a.rs"\nsymbol = "Orders"\n',
            '[[contracts.bindings.sources]]\nlang = "python"\npath = "src/b.py"\nsymbol = "Orders"\n',
        ]
        rcs = []
        for perm in itertools.permutations(sources):
            _write_file(
                repo,
                "braces.toml",
                _base_manifest('[[contracts.bindings]]\nname = "orders"\ninvariants = ["lossless_numeric_precision"]\n' + "".join(perm)),
            )
            rcs.append(_run_cmd([b, "contracts", "check", "--no-cache"], cwd=repo).returncode)
        return all(rc != 0 for rc in rcs), f"6_perm_rcs={rcs}"


def get_vectors_m0_m3() -> list[tuple[str, str, str, Callable[[str], tuple[bool, str]]]]:
    return [
        ("M0-01", "M0", "worktree_git_file_stage_lock", _v_m0_01_worktree_git_file_stage_lock),
        ("M0-02", "M0", "pretool_shell_escapes", _v_m0_02_pretool_shell_escapes),
        ("M0-03", "M0", "stop_quarantine_cross_session", _v_m0_03_stop_quarantine_cross_session),
        ("M0-04", "M0", "corrupt_quarantine_fail_closed", _v_m0_04_corrupt_quarantine_fail_closed),
        ("M0-05", "M0", "witness_symlink_cycle_and_sparse", _v_m0_05_witness_symlink_cycle_and_sparse),
        ("M0-06", "M0", "wasmi_oob_and_memory_grow_oom", _v_m0_06_wasmi_oob_and_memory_grow_oom),
        ("M1-01", "M1", "tmpdir_view_symlink_120000_injection", _v_m1_01_tmpdir_view_symlink_120000_injection),
        ("M1-02", "M1", "blind_tester_write_src_denied_and_zero_git_touch", _v_m1_02_blind_tester_write_src_denied_and_zero_git_touch),
        ("M1-03", "M1", "implementer_write_tests_and_control_plane_denied", _v_m1_03_implementer_write_tests_and_control_plane_denied),
        ("M1-04", "M1", "acp_out_of_view_locations_and_raw_input_voided", _v_m1_04_acp_out_of_view_locations_and_raw_input_voided),
        ("M1-05", "M1", "non_orchestrator_mcp_dispatch_denied", _v_m1_05_non_orchestrator_mcp_dispatch_denied),
        ("M2-01", "M2", "slice_same_layer_cross_pkg_cycle", _v_m2_01_slice_same_layer_cross_pkg_cycle),
        ("M2-02", "M2", "suppress_all_blocks_zero_tolerance_escape_and_cycle", _v_m2_02_suppress_all_blocks_zero_tolerance_escape_and_cycle),
        ("M2-03", "M2", "sharded_baseline_traversal_and_cross_shard", _v_m2_03_sharded_baseline_traversal_and_cross_shard),
        ("M2-04", "M2", "waivers_symlink_duplicate_id_and_same_line_unwrap", _v_m2_04_waivers_symlink_duplicate_id_and_same_line_unwrap),
        ("M3-01", "M3", "external_linter_corrupt_sarif_fail_closed", _v_m3_01_external_linter_corrupt_sarif_fail_closed),
        ("M3-02", "M3", "codegen_ancestor_symlink_blocked", _v_m3_02_codegen_ancestor_symlink_blocked),
        ("M3-03", "M3", "contracts_codegen_drift_detected", _v_m3_03_contracts_codegen_drift_detected),
        ("M3-04", "M3", "non_transitive_3_source_contract_6_permutations", _v_m3_04_non_transitive_3_source_contract_6_permutations),
    ]
