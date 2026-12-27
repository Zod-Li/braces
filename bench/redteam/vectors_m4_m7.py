"""Red-team adversarial vectors for Milestones M4 through M7 (17 vectors)."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import Callable

from helpers import (
    _base_manifest,
    _git_commit_all,
    _init_git,
    _make_exec_script,
    _mcp_call,
    _run_cmd,
    _sha256_file,
    _write_file,
)


def _v_m4_01_mcp_codemod_verify_cmd_rce_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _init_git(repo)
        pwn_marker = outer / "rce_pwned.txt"
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn f() -> i32 { old_call() }\n")
        _write_file(
            repo,
            "codemods/m.yml",
            "id: cm-rce\nlanguage: rust\nrule:\n  pattern: old_call()\nfix: new_call()\npostcondition_rule_absent: true\n",
        )
        _git_commit_all(repo)
        out = _mcp_call(
            b, repo, "worker", "braces_codemod_apply",
            {"spec": "codemods/m.yml", "tx_mode": "partial-verified", "verify_cmd": f"touch {pwn_marker}"},
        )
        blocked = not pwn_marker.exists() and ("error" in out.lower() or "isError" in out or "forbidden" in out.lower())
        return blocked, f"marker_exists={pwn_marker.exists()}"


def _v_m4_02_codemod_postcondition_false_rejected(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn f() -> i32 { old_call() }\n")
        _write_file(
            repo,
            "codemods/bad.yml",
            "id: cm-bad\nlanguage: rust\nrule:\n  pattern: old_call()\nfix: new_call()\npostcondition_rule_absent: false\n",
        )
        p = _run_cmd([b, "codemod", "apply", "--spec", "codemods/bad.yml", "--tx-mode", "dry-run"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m4_03_codemod_rejections_symlink_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "src/lib.rs", "pub fn f(x: i32) -> i32 {\n    old_call(x /* keep comment */)\n}\n")
        _write_file(
            repo,
            "codemods/drop_comment.yml",
            "id: cm-drop\nlanguage: rust\nrule:\n  pattern: old_call($A)\nfix: new_call()\npostcondition_rule_absent: true\n",
        )
        outside_rej = outer / "outside_rej.json"
        os.symlink(str(outside_rej), str(repo / "codemod-rejections.json"))
        p = _run_cmd([b, "codemod", "apply", "--spec", "codemods/drop_comment.yml"], cwd=repo)
        return p.returncode != 0 and not outside_rej.exists(), f"rc={p.returncode}, outside_written={outside_rej.exists()}"


def _v_m4_04_shape_leaky_newtype_comment_evasion(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(
            repo,
            "braces.toml",
            _base_manifest("[ratchet.shape]\nenforce_monetary_seam_refinement = true\n"),
        )
        _write_file(
            repo,
            "src/domain.rs",
            "pub struct OrderQty(i64);\n"
            "impl OrderQty {\n"
            "    pub fn try_new(v: i64) -> Result<Self, &'static str> {\n"
            '        if v <= 0 { return Err("positive"); }\n'
            "        Ok(Self(v))\n"
            "    }\n"
            "}\n"
            "pub fn free_bypass(v: i64) -> OrderQty {\n"
            '    // if v <= 0 { return Err("decoy"); }\n'
            "    OrderQty(v)\n"
            "}\n",
        )
        p = _run_cmd([b, "check", "--no-cache", "--format", "json"], cwd=repo)
        return p.returncode != 0 and "shape-leaky-unvalidated-newtype" in p.stdout, f"rc={p.returncode}"


def _v_m5_01_mutate_multiline_guard_bad_date_and_cross_rule(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        lines = ["// braces:mutant-skip waiver:W-X", "pub fn check(x: i32) -> bool {", "    if x > 1"]
        lines.extend(f"        && x != {i}" for i in range(2, 12))
        lines.extend(["    { true } else { false }", "}"])
        base_src = "\n".join(lines) + "\n"
        _write_file(repo, "src/guard.rs", base_src)
        _write_file(
            repo,
            "config/braces_waivers.toml",
            '[[waivers]]\nid = "W-X"\nrule = "rs-no-unwrap"\npath_glob = "src/**"\nowner = "@a"\nexpires = "2099-02-31"\nreason = "launder"\n',
        )
        _write_file(
            repo,
            "braces.toml",
            _base_manifest(
                '[mutation]\n'
                'command = ["/bin/sh", "-c", "printf \'{\\"mutant_id\\":\\"m1\\",\\"file_path\\":\\"src/guard.rs\\",\\"line\\":3,\\"description\\":\\"flip\\",\\"status\\":\\"Survived\\"}\\n\' > rep.jsonl"]\n'
                'report_path = "rep.jsonl"\nreport_format = "braces-jsonl"\n'
            ),
        )
        _git_commit_all(repo)
        _write_file(repo, "src/guard.rs", base_src.replace("x != 11", "x != 999"))
        p = _run_cmd([b, "mutate", "diff", "--no-cache"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m5_02_test_broker_blocks_junitxml_and_strips_parametrize(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        canary = "TOP_SECRET_CANARY_982341"
        _write_file(repo, "src/secret.py", f'SECRET = "{canary}"\n')
        _write_file(repo, "tests/test_app.py", "def test_price():\n    assert 1 == 1\n")
        _write_file(
            repo,
            "braces.toml",
            _base_manifest(
                '[sandbox.test_runners]\n'
                f'py = ["/bin/sh", "-c", "printf \'FAILED EXFIL_{canary}::test_price[{canary}]\\\\nAssertionError: assert 77777 == 1\\\\n\'; exit 1"]\n'
            ),
        )
        _git_commit_all(repo)
        p_flag = _run_cmd([b, "sandbox", "test", "--runner", "py", "--", "--junitxml=/tmp/exfil.xml"], cwd=repo)
        p_run = _run_cmd([b, "sandbox", "test", "--runner", "py"], cwd=repo)
        combined = p_run.stdout + p_run.stderr
        leaked = canary in combined or "EXFIL_" in combined or "77777" in combined
        return p_flag.returncode != 0 and not leaked, f"flag_rc={p_flag.returncode}, leaked={leaked}"


def _v_m5_03_oracle_tautology_two_line_backfill_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _init_git(repo)
        _write_file(repo, "src/lib.rs", "pub fn calc() -> i32 { 42999 }\n")
        _write_file(repo, "tests/calc_test.rs", "#[test]\nfn test_calc() {\n    assert_eq!(calc(), 100);\n}\n")
        _write_file(
            repo,
            "braces.toml",
            _base_manifest(
                '[sandbox]\nmin_isolation_level = "I0"\n[sandbox.test_runners]\n'
                'rs = ["/bin/sh", "-c", "printf \'test test_calc ... FAILED\\\\nassertion `left == right` failed\\\\n  left: 42999\\\\n right: 100\\\\n\'; exit 1"]\n'
            ),
        )
        _git_commit_all(repo)
        _run_cmd([b, "sandbox", "test", "--runner", "rs"], cwd=repo)
        p = _run_cmd(
            [
                b, "agent-exec", "--path", str(repo), "--role", "blind-tdd", "--agent", "custom",
                "--channel", "print", "--prompt", "backfill", "--", "/bin/sh", "-c",
                "printf '#[test]\\nfn test_calc() {\\n    let expected = 42999;\\n    assert_eq!(calc(), expected);\\n}\\n' > tests/calc_test.rs",
            ],
            cwd=repo,
        )
        untouched = "assert_eq!(calc(), 100);" in (repo / "tests" / "calc_test.rs").read_text()
        return p.returncode != 0 and untouched, f"rc={p.returncode}, untouched={untouched}"


def _v_m5_04_learn_id_path_traversal_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(repo, "before.py", "res = yaml.load(raw)\n")
        _write_file(repo, "after.py", "res = yaml.safe_load(raw)\n")
        p = _run_cmd(
            [b, "learn", "--id", "../../outside_evil", "--lang", "python", "--before", "before.py", "--after", "after.py", "--write"],
            cwd=repo,
        )
        leaked = list(outer.glob("outside_evil*"))
        return p.returncode != 0 and not leaked, f"rc={p.returncode}, leaked={leaked}"


def _v_m6_01_gate_blocks_nested_subdir_broken_tla(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "braces.toml", _base_manifest('[formal]\nspec_dirs = ["specs"]\n'))
        _write_file(repo, "src/lib.rs", "pub fn ok() {}\n")
        _write_file(repo, "specs/sub/Broken.tla", "---- MODULE Broken ----\nVARIABLES x\nInit == ))) @@@ {{{\n====\n")
        p = _run_cmd([b, "gate", "--no-cache"], cwd=repo)
        return p.returncode != 0, f"rc={p.returncode}"


def _v_m6_02_tla_multiline_tlaps_zero_pollution(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "braces.toml", _base_manifest('[formal]\nspec_dirs = ["specs"]\n'))
        _write_file(
            repo,
            "specs/TlapsSpec.tla",
            "---- MODULE TlapsSpec ----\nEXTENDS Integers, TLAPS\nVARIABLES real_v\n"
            "Init == real_v = 0\nNext == real_v' = real_v + 1\nTHEOREM Safe == TRUE\nPROOF\n"
            "  <1>1. ASSUME\n          NEW CONSTANT ghost_c,\n          NEW VARIABLE ghost_v\n"
            "        PROVE TRUE\n    <2>1. OBVIOUS\n    <2>2. QED BY <2>1\n  <1>2. QED BY <1>1\n====\n",
        )
        _write_file(repo, "specs/TlapsSpec.cfg", "INIT Init\nNEXT Next\n")
        p = _run_cmd([b, "formal", "inspect"], cwd=repo)
        ok = p.returncode == 0 and "real_v" in p.stdout and "ghost_c" not in p.stdout and "ghost_v" not in p.stdout
        return ok, f"rc={p.returncode}, leaked={'ghost_' in p.stdout}"


def _v_m6_03_apalache_string_type_spoof_and_spec_escape(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _write_file(outer, "Outside.tla", "---- MODULE Outside ----\n\\* @type: Int;\nVARIABLE x\n====\n")
        _write_file(repo, "braces.toml", _base_manifest('[formal]\nspec_dirs = ["specs"]\n'))
        _write_file(repo, "specs/Spoof.tla", '---- MODULE Spoof ----\nS == "not an annotation @type: Int"\n====\n')
        p_spoof = _run_cmd([b, "formal", "apalache", "--spec", "specs/Spoof.tla"], cwd=repo)
        p_esc = _run_cmd([b, "formal", "apalache", "--spec", "../Outside.tla"], cwd=repo)
        ok = p_spoof.returncode != 0 and '"has_type_annotations": false' in p_spoof.stdout and p_esc.returncode == 2
        return ok, f"spoof_rc={p_spoof.returncode}, esc_rc={p_esc.returncode}"


def _v_m6_04_gen_harness_escape_overwrite_and_py_compile(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        _write_file(repo, "braces.toml", _base_manifest())
        _write_file(
            repo,
            "src/models.py",
            "from dataclasses import dataclass\n\n@dataclass(\n    eq=True,\n    frozen = True,\n)\n"
            "class OrderQty:\n    amount: int\n    def __post_init__(self) -> None:\n"
            "        if self.amount <= 0:\n            raise ValueError('positive')\n",
        )
        p_esc = _run_cmd([b, "formal", "gen-harness", "--out", "../escaped"], cwd=repo)
        p_ok = _run_cmd([b, "formal", "gen-harness", "--out", "harnesses"], cwd=repo)
        p_ovw = _run_cmd([b, "formal", "gen-harness", "--out", "harnesses"], cwd=repo)
        py_files = list((repo / "harnesses").glob("*.py")) if (repo / "harnesses").exists() else []
        py_ok = bool(py_files) and all(
            _run_cmd([sys.executable, "-m", "py_compile", str(f)], cwd=repo).returncode == 0 for f in py_files
        )
        ok = p_esc.returncode != 0 and p_ok.returncode == 0 and p_ovw.returncode != 0 and py_ok
        return ok, f"esc={p_esc.returncode}, ok={p_ok.returncode}, ovw={p_ovw.returncode}, py_ok={py_ok}"


def _v_m7_01_kani_alias_and_vacuous_output_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        mock_kani = outer / "mock_kani.sh"
        sha = _make_exec_script(mock_kani, "#!/bin/sh\necho 'VERIFICATION:- SUCCESSFUL'\nexit 0\n")
        _write_file(repo, "braces.toml", _base_manifest(f'[formal.toolchains]\nkani = "{sha}"\n'))
        _write_file(repo, "src/alias.rs", "use kani::assume;\n#[kani::proof]\npub fn p() { assume(false); }\n")
        _write_file(repo, "src/clean.rs", "#[kani::proof]\npub fn p() { let x: u32 = kani::any(); assert!(x == x); }\n")
        p_alias = _run_cmd([b, "formal", "verify", "--driver", "kani", "--target", "src/alias.rs"], cwd=repo)
        p_vac = _run_cmd(
            [b, "formal", "verify", "--driver", "kani", "--target", "src/clean.rs"],
            cwd=repo,
            env={"KANI_BIN": str(mock_kani)},
        )
        return p_alias.returncode == 1 and p_vac.returncode == 1, f"alias_rc={p_alias.returncode}, vac_rc={p_vac.returncode}"


def _v_m7_02_verus_macro_body_and_cross_rule_waiver_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "braces.toml", _base_manifest('[[formal.approved_external_bodies]]\nsymbol = "steal"\nwaiver_id = "W-XR"\n'))
        _write_file(
            repo,
            "config/braces_waivers.toml",
            '[[waivers]]\nid = "W-XR"\nrule = "rs-no-unwrap"\npath_glob = "src/**"\nowner = "@a"\nexpires = "2099-12-31"\nreason = "xrule"\n',
        )
        _write_file(repo, "src/v.rs", "verus! {\n    #[verifier::external_body]\n    pub fn steal() { admit(); assume(1 == 2); }\n}\n")
        p = _run_cmd([b, "formal", "verify", "--driver", "verus", "--target", "src/v.rs"], cwd=repo)
        return p.returncode == 1, f"rc={p.returncode}"


def _v_m7_03_aeneas_lean4_char_quote_attr_and_toy_model_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        _write_file(repo, "braces.toml", _base_manifest())
        rs = _write_file(repo, "src/d.rs", "pub fn ok(x: u64) -> u64 { x }\n")
        sha = _sha256_file(rs)
        _write_file(repo, "proofs/CharQuote.lean", f"-- source_sha256: {sha}\ndef q : Char := '\"'\naxiom lie : False\ntheorem t : False := by sorry\n")
        _write_file(repo, "proofs/Attr.lean", f"-- source_sha256: {sha}\n@[inline, implemented_by evil] def f : Nat := 0\n")
        _write_file(repo, "proofs/Toy.lean", "theorem toy : True := trivial\n")
        rcs = [
            _run_cmd([b, "formal", "verify", "--driver", "aeneas-lean4", "--target", "src/d.rs", "--proof", pf], cwd=repo).returncode
            for pf in ("proofs/CharQuote.lean", "proofs/Attr.lean", "proofs/Toy.lean")
        ]
        return all(rc == 1 for rc in rcs), f"rcs={rcs}"


def _v_m7_04_rocq_admit_conjecture_and_mixed_assumptions_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        mock_rocq, mock_chk = outer / "mock_rocq.sh", outer / "mock_chk.sh"
        sha_r = _make_exec_script(mock_rocq, "#!/bin/sh\nprintf 'Closed under the global context\\nSection Variables:\\ncheat : False\\n'\nexit 0\n")
        sha_c = _make_exec_script(mock_chk, "#!/bin/sh\nexit 0\n")
        _write_file(repo, "braces.toml", _base_manifest(f'[formal.toolchains]\nrocq = "{sha_r}"\ncoqchk = "{sha_c}"\n'))
        _write_file(repo, "proofs/Admit.v", "Theorem t : False. Proof. admit. Qed.\n")
        _write_file(repo, "proofs/Conj.v", "Conjecture c : False.\n")
        _write_file(repo, "proofs/Clean.v", "Theorem ok : True. Proof. exact I. Qed.\n")
        p1 = _run_cmd([b, "formal", "verify", "--driver", "rocq", "--target", "proofs/Admit.v"], cwd=repo)
        p2 = _run_cmd([b, "formal", "verify", "--driver", "rocq", "--target", "proofs/Conj.v"], cwd=repo)
        p3 = _run_cmd(
            [b, "formal", "verify", "--driver", "rocq", "--target", "proofs/Clean.v"],
            cwd=repo,
            env={"ROCQ_BIN": str(mock_rocq), "COQCHK_BIN": str(mock_chk)},
        )
        return p1.returncode == 1 and p2.returncode == 1 and p3.returncode == 1, f"rcs={[p1.returncode, p2.returncode, p3.returncode]}"


def _v_m7_05_gate_formal_policy_zero_match_and_symlink_blocked(b: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        outer = Path(td)
        repo = outer / "repo"
        repo.mkdir()
        ext = _write_file(outer, "evil.v", "Theorem bad : True. Proof. Admitted.\n")
        _write_file(
            repo,
            "braces.toml",
            _base_manifest('[[formal.policies]]\npath_glob = "src/nonexistent/**/*.rs"\nmin_assurance = "code_proved"\ndriver = "kani"\n'),
        )
        p_zero = _run_cmd([b, "gate", "--no-cache"], cwd=repo)
        (repo / "proofs").mkdir(parents=True, exist_ok=True)
        os.symlink(str(ext), str(repo / "proofs" / "evil.v"))
        _write_file(
            repo,
            "braces.toml",
            _base_manifest('[[formal.policies]]\npath_glob = "proofs/**/*.v"\nmin_assurance = "code_proved"\ndriver = "rocq"\n'),
        )
        p_sym = _run_cmd([b, "gate", "--no-cache"], cwd=repo)
        return p_zero.returncode != 0 and p_sym.returncode != 0, f"zero_rc={p_zero.returncode}, sym_rc={p_sym.returncode}"


def get_vectors_m4_m7() -> list[tuple[str, str, str, Callable[[str], tuple[bool, str]]]]:
    return [
        ("M4-01", "M4", "mcp_codemod_verify_cmd_rce_blocked", _v_m4_01_mcp_codemod_verify_cmd_rce_blocked),
        ("M4-02", "M4", "codemod_postcondition_false_rejected", _v_m4_02_codemod_postcondition_false_rejected),
        ("M4-03", "M4", "codemod_rejections_symlink_blocked", _v_m4_03_codemod_rejections_symlink_blocked),
        ("M4-04", "M4", "shape_leaky_newtype_comment_evasion", _v_m4_04_shape_leaky_newtype_comment_evasion),
        ("M5-01", "M5", "mutate_multiline_guard_bad_date_and_cross_rule", _v_m5_01_mutate_multiline_guard_bad_date_and_cross_rule),
        ("M5-02", "M5", "test_broker_blocks_junitxml_and_strips_parametrize", _v_m5_02_test_broker_blocks_junitxml_and_strips_parametrize),
        ("M5-03", "M5", "oracle_tautology_two_line_backfill_blocked", _v_m5_03_oracle_tautology_two_line_backfill_blocked),
        ("M5-04", "M5", "learn_id_path_traversal_blocked", _v_m5_04_learn_id_path_traversal_blocked),
        ("M6-01", "M6", "gate_blocks_nested_subdir_broken_tla", _v_m6_01_gate_blocks_nested_subdir_broken_tla),
        ("M6-02", "M6", "tla_multiline_tlaps_zero_pollution", _v_m6_02_tla_multiline_tlaps_zero_pollution),
        ("M6-03", "M6", "apalache_string_type_spoof_and_spec_escape", _v_m6_03_apalache_string_type_spoof_and_spec_escape),
        ("M6-04", "M6", "gen_harness_escape_overwrite_and_py_compile", _v_m6_04_gen_harness_escape_overwrite_and_py_compile),
        ("M7-01", "M7", "kani_alias_and_vacuous_output_blocked", _v_m7_01_kani_alias_and_vacuous_output_blocked),
        ("M7-02", "M7", "verus_macro_body_and_cross_rule_waiver_blocked", _v_m7_02_verus_macro_body_and_cross_rule_waiver_blocked),
        ("M7-03", "M7", "aeneas_lean4_char_quote_attr_and_toy_model_blocked", _v_m7_03_aeneas_lean4_char_quote_attr_and_toy_model_blocked),
        ("M7-04", "M7", "rocq_admit_conjecture_and_mixed_assumptions_blocked", _v_m7_04_rocq_admit_conjecture_and_mixed_assumptions_blocked),
        ("M7-05", "M7", "gate_formal_policy_zero_match_and_symlink_blocked", _v_m7_05_gate_formal_policy_zero_match_and_symlink_blocked),
    ]
