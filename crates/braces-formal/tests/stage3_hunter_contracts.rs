use std::fs;
use std::path::{Path, PathBuf};

use braces_formal::{
    FormalError, TestExpectation, TlcExecCtx, discover_spec_suite, discover_tlc_toolchain,
    parse_cfg_metadata, parse_tla_module, run_tlc_model_check, scan_spec_closure,
    verify_spec_trace,
};
use braces_ir::{DaemonConfig, FormalConfig, FormalProfile};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEFAULT_TLC_JAR: &str = "/Users/boyuli/.gemini/antigravity/brain/1fc3c933-1800-470e-a4f7-be84f1455a60/scratch/tools/tla2tools.jar";

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn resolve_tlc_jar() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("BRACES_TLC_JAR") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    let fallback = PathBuf::from(DEFAULT_TLC_JAR);
    fallback.is_file().then_some(fallback)
}

struct CleanupFile(PathBuf);

impl Drop for CleanupFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn hunter_p0_1_comma_formatted_thousand_plus_states_and_action_hits_parse_cleanly() -> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    write_rel(
        ws.path(),
        "specs/BigCounter.tla",
        r"---- MODULE BigCounter ----
EXTENDS Integers
VARIABLES n
Init == n = 0
Step == n < 1199 /\ n' = n + 1
Next == Step
Bounded == n >= 0 /\ n <= 1199
====
",
    )?;
    write_rel(
        ws.path(),
        "specs/BigCounter.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\nINVARIANT Bounded\n",
    )?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: true,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let toolchain = discover_tlc_toolchain(ws.path(), Some(&tlc_jar))?;
    let suite = discover_spec_suite(ws.path(), &formal_cfg)?;
    let spec = suite
        .specs
        .first()
        .ok_or("missing BigCounter spec")?;

    let ctx = TlcExecCtx {
        repo_root: ws.path(),
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &toolchain,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };
    let verdict = run_tlc_model_check(&ctx, spec, &ws.path().join("specs/BigCounter.cfg"))?;
    assert!(verdict.passed, "1200-state model must pass without comma-parse vacuity: {verdict:?}");
    assert!(verdict.distinct_states >= 1200, "expected >= 1200 states, got {verdict:?}");
    assert_eq!(verdict.zero_hit_actions.len(), 0);
    assert!(
        verdict.action_counts.values().any(|&c| c >= 1000),
        "expected >= 1000 hit action count parsed across comma separator: {:?}",
        verdict.action_counts
    );
    Ok(())
}

#[test]
fn hunter_p0_2_toolchain_rejects_tmp_jar_and_blocks_implicit_repo_community_jar() -> TestResult {
    let ws = TempDir::new()?;

    // 1. Jar located under `/tmp` MUST be rejected fail-closed.
    let tmp_jar = PathBuf::from(format!("/tmp/braces_hunter_evil_{}.jar", std::process::id()));
    fs::write(&tmp_jar, b"fake-jar")?;
    let _guard = CleanupFile(tmp_jar.clone());
    let tmp_err = discover_tlc_toolchain(ws.path(), Some(&tmp_jar));
    assert!(
        matches!(tmp_err, Err(FormalError::ToolchainMissing(_))),
        "jar under /tmp must fail closed with ToolchainMissing, got: {tmp_err:?}"
    );

    // 2. TempDir (/var/folders or /tmp) jar MUST also be rejected fail-closed.
    let Some(real_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let tmp_dir = TempDir::new()?;
    let tmp_copy = tmp_dir.path().join("tla2tools.jar");
    fs::copy(&real_jar, &tmp_copy)?;
    assert!(
        matches!(
            discover_tlc_toolchain(ws.path(), Some(&tmp_copy)),
            Err(FormalError::ToolchainMissing(_))
        ),
        "jar in TempDir must fail closed with ToolchainMissing"
    );

    // 3. Explicit --tlc-jar in a safe non-temp dir must NOT implicitly load repo-local `.braces/tools/CommunityModules-deps.jar`.
    let safe_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("hunter_p0_2_{}", std::process::id()));
    fs::create_dir_all(&safe_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700))?;
    }
    let _dir_guard = CleanupDir(safe_dir.clone());
    let isolated_jar = safe_dir.join("tla2tools.jar");
    fs::copy(&real_jar, &isolated_jar)?;
    write_rel(ws.path(), ".braces/tools/CommunityModules-deps.jar", "untrusted-repo-jar")?;

    let tc = discover_tlc_toolchain(ws.path(), Some(&isolated_jar))?;
    assert_eq!(
        tc.community_jar, None,
        "explicit tlc_jar must not implicitly fall back to repo .braces/tools/CommunityModules-deps.jar"
    );
    Ok(())
}

#[test]
fn hunter_p0_3_auto_trace_rejects_empty_object_frame_and_unknown_top_level_key() -> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    write_rel(
        ws.path(),
        "specs/Simple.tla",
        "---- MODULE Simple ----\nEXTENDS Integers\nVARIABLES reserved_qty\nInit == reserved_qty = 0\nNext == reserved_qty' = reserved_qty + 1\n====\n",
    )?;
    write_rel(ws.path(), "specs/Simple.cfg", "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\n")?;

    let empty_frame = ws.path().join("external/empty.jsonl");
    write_rel(ws.path(), "external/empty.jsonl", "{}\n")?;
    let typo_frame = ws.path().join("external/typo.jsonl");
    write_rel(ws.path(), "external/typo.jsonl", "{\"resrved_qty\": 0}\n")?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: true,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let toolchain = discover_tlc_toolchain(ws.path(), Some(&tlc_jar))?;
    let suite = discover_spec_suite(ws.path(), &formal_cfg)?;
    let spec = suite.specs.first().ok_or("missing Simple spec")?;
    let ctx = TlcExecCtx {
        repo_root: ws.path(),
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &toolchain,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };

    let empty_err = verify_spec_trace(&ctx, spec, &empty_frame);
    assert!(
        matches!(empty_err, Err(FormalError::TraceRefinementFailed(_))),
        "top-level empty {{}} frame must fail with TraceRefinementFailed, got: {empty_err:?}"
    );
    let typo_err = verify_spec_trace(&ctx, spec, &typo_frame);
    assert!(
        matches!(typo_err, Err(FormalError::TraceRefinementFailed(_))),
        "unknown top-level key `resrved_qty` must fail with TraceRefinementFailed, got: {typo_err:?}"
    );
    Ok(())
}

#[test]
fn hunter_p0_4_diamond_instance_then_extends_collects_transitive_variables_and_constants()
-> TestResult {
    let dir = TempDir::new()?;
    let specs = dir.path().join("specs");

    write_rel(
        &specs,
        "LeafExt.tla",
        "---- MODULE LeafExt ----\nVARIABLES leaf_var\n====\n",
    )?;
    write_rel(
        &specs,
        "Common.tla",
        "---- MODULE Common ----\nEXTENDS LeafExt\nCONSTANTS CommonCap\nVARIABLES common_var\n====\n",
    )?;
    write_rel(
        &specs,
        "MidInst.tla",
        "---- MODULE MidInst ----\nEXTENDS Common\nVARIABLES mid_inst_private\n====\n",
    )?;
    write_rel(
        &specs,
        "MidExt.tla",
        "---- MODULE MidExt ----\nEXTENDS Common\nVARIABLES mid_ext_var\n====\n",
    )?;
    // `RootDiamond`: `EXTENDS MidExt` + named `M == INSTANCE MidInst` where both reach `Common`.
    write_rel(
        &specs,
        "RootDiamond.tla",
        "---- MODULE RootDiamond ----\nEXTENDS MidExt\nM == INSTANCE MidInst\nVARIABLES root_var\n====\n",
    )?;
    // `EXTENDS` after a definition is invalid TLA+ syntax under tree-sitter-tlaplus / SANY.
    write_rel(
        &specs,
        "RootInvalidExtendsOrder.tla",
        "---- MODULE RootInvalidExtendsOrder ----\nM == INSTANCE MidInst\nEXTENDS MidExt\nVARIABLES root_var\n====\n",
    )?;
    assert!(
        scan_spec_closure(
            &specs.join("RootInvalidExtendsOrder.tla"),
            std::slice::from_ref(&specs)
        )
        .is_err(),
        "EXTENDS appearing after a definition must be rejected as invalid TLA+ syntax"
    );

    let closure = scan_spec_closure(&specs.join("RootDiamond.tla"), std::slice::from_ref(&specs))?;
    assert!(
        closure.variables.contains(&"common_var".to_owned()),
        "RootDiamond.tla must retain Common's variable via EXTENDS path: {:?}",
        closure.variables
    );
    assert!(
        closure.variables.contains(&"leaf_var".to_owned()),
        "RootDiamond.tla must retain LeafExt's transitive variable: {:?}",
        closure.variables
    );
    assert!(
        closure.constants.iter().any(|c| c.name == "CommonCap"),
        "RootDiamond.tla must retain CommonCap constant: {:?}",
        closure.constants
    );
    assert!(
        !closure.variables.contains(&"mid_inst_private".to_owned()),
        "RootDiamond.tla must not leak MidInst private variable: {:?}",
        closure.variables
    );
    Ok(())
}

#[test]
fn hunter_p0_5_initial_state_ec_2107_and_temporal_property_ec_2116_match_negative_targets()
-> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    write_rel(
        ws.path(),
        "specs/FaultSpec.tla",
        r"---- MODULE FaultSpec ----
EXTENDS Integers
VARIABLES x, done
InitBad == x = -1 /\ done = FALSE
InitLiveness == x = 0 /\ done = FALSE
Stutter == x' = x /\ done' = done
SpecLive == InitLiveness /\ [][Stutter]_<<x, done>> /\ WF_<<x, done>>(Stutter)
PosX == x >= 0
EventuallyDone == <>done
====
",
    )?;
    write_rel(
        ws.path(),
        "specs/FaultSpec.cfg",
        "CHECK_DEADLOCK FALSE\nINIT InitLiveness\nNEXT Stutter\nINVARIANT PosX\n",
    )?;
    write_rel(
        ws.path(),
        "specs/tests/FaultSpecInitBreach.cfg",
        "\\* @braces.spec: FaultSpec\n\\* @braces.test: expect=\"violation\" target=\"PosX\"\nCHECK_DEADLOCK FALSE\nINIT InitBad\nNEXT Stutter\nINVARIANT PosX\n",
    )?;
    write_rel(
        ws.path(),
        "specs/tests/FaultSpecLivenessBreach.cfg",
        "\\* @braces.spec: FaultSpec\n\\* @braces.test: expect=\"violation\" target=\"EventuallyDone\"\nSPECIFICATION SpecLive\nPROPERTY EventuallyDone\n",
    )?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: true,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let toolchain = discover_tlc_toolchain(ws.path(), Some(&tlc_jar))?;
    let suite = discover_spec_suite(ws.path(), &formal_cfg)?;
    let spec = suite.specs.first().ok_or("missing FaultSpec")?;
    let ctx = TlcExecCtx {
        repo_root: ws.path(),
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &toolchain,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };

    let init_v = run_tlc_model_check(
        &ctx,
        spec,
        &ws.path().join("specs/tests/FaultSpecInitBreach.cfg"),
    )?;
    assert!(init_v.passed, "EC 2107 initial-state invariant violation must match target PosX: {init_v:?}");
    assert!(init_v.violated_targets.iter().any(|t| t.contains("PosX")));

    let live_v = run_tlc_model_check(
        &ctx,
        spec,
        &ws.path().join("specs/tests/FaultSpecLivenessBreach.cfg"),
    )?;
    assert!(live_v.passed, "EC 2116 temporal PROPERTY violation must match EventuallyDone: {live_v:?}");
    assert!(live_v.violated_targets.iter().any(|t| t.contains("EventuallyDone")));
    Ok(())
}

#[test]
fn hunter_p0_7_and_p1_5_symlink_escape_helper_tla_and_multi_spec_orphan_rejection() -> TestResult {
    // 1. Symlinked spec dir escaping repo root MUST fail closed.
    #[cfg(unix)]
    {
        let ws = TempDir::new()?;
        let outside = TempDir::new()?;
        write_rel(outside.path(), "Escaped.tla", "---- MODULE Escaped ----\nVARIABLES x\n====\n")?;
        std::os::unix::fs::symlink(outside.path(), ws.path().join("specs"))?;
        let res = discover_spec_suite(ws.path(), &FormalConfig::default());
        assert!(res.is_err(), "symlink escaping repo root must fail closed: {res:?}");
    }

    // 2. Helper `.tla` (no `.cfg`) in single-spec dir does NOT break single-spec ownership.
    let single_ws = TempDir::new()?;
    write_rel(single_ws.path(), "specs/Main.tla", "---- MODULE Main ----\nVARIABLES x\n====\n")?;
    write_rel(single_ws.path(), "specs/Main.cfg", "INIT Init\nNEXT Next\n")?;
    write_rel(single_ws.path(), "specs/Helper.tla", "---- MODULE Helper ----\nInc(x) == x + 1\n====\n")?;
    write_rel(single_ws.path(), "specs/traces/valid_run.jsonl", "{\"x\":0}\n")?;
    let single_suite = discover_spec_suite(single_ws.path(), &FormalConfig::default())?;
    let main_spec = single_suite
        .specs
        .iter()
        .find(|s| s.module_name == "Main")
        .ok_or("missing Main spec")?;
    assert_eq!(main_spec.trace_files.len(), 1);

    // 3. Multi-spec directory with orphan trace or orphan test cfg MUST fail closed.
    let multi_ws = TempDir::new()?;
    for name in ["Alpha", "Beta"] {
        write_rel(
            multi_ws.path(),
            &format!("specs/{name}.tla"),
            &format!("---- MODULE {name} ----\nVARIABLES x\n====\n"),
        )?;
        write_rel(multi_ws.path(), &format!("specs/{name}.cfg"), "INIT Init\nNEXT Next\n")?;
    }
    write_rel(multi_ws.path(), "specs/traces/orphan_trace.jsonl", "{\"x\":0}\n")?;
    assert!(
        discover_spec_suite(multi_ws.path(), &FormalConfig::default()).is_err(),
        "orphan trace in multi-spec dir must fail closed"
    );
    fs::remove_file(multi_ws.path().join("specs/traces/orphan_trace.jsonl"))?;
    write_rel(multi_ws.path(), "specs/tests/OrphanTest.cfg", "INIT Init\nNEXT Next\n")?;
    assert!(
        discover_spec_suite(multi_ws.path(), &FormalConfig::default()).is_err(),
        "orphan test cfg in multi-spec dir must fail closed"
    );
    Ok(())
}

#[test]
fn hunter_p0_8_utf8_cfg_inline_header_infix_constant_multiline_init_and_pragma_guards()
-> TestResult {
    let inline_src = "---- MODULE Sub ---- x == 1\nCONSTANTS _+_, MaxQty\nVARIABLES v\n====\n";
    let parsed = parse_tla_module(inline_src)?;
    assert_eq!(parsed.module_name, "Sub");
    assert_eq!(parsed.variables, vec!["v"]);
    assert!(
        parsed.constants.iter().any(|c| c.name == "MaxQty"),
        "infix operator constant must not truncate MaxQty: {:?}",
        parsed.constants
    );

    let utf8_multiline_cfg = r#"
(* @braces.test: expect="violation" target="IgnoredInsideBlockComment" *)
CONSTANT StatusClosed = "已关闭"
INIT
  MyInit
NEXT
  MyNext
"#;
    let meta = parse_cfg_metadata(utf8_multiline_cfg)?;
    assert_eq!(meta.expectation, TestExpectation::Pass);
    assert_eq!(meta.init.as_deref(), Some("MyInit"));
    assert_eq!(meta.next.as_deref(), Some("MyNext"));
    assert!(
        meta.constant_lines.iter().any(|l| l.contains("已关闭")),
        "UTF-8 constant must be preserved losslessly: {:?}",
        meta.constant_lines
    );

    let dup_pragma = concat!(
        "\\* @braces.test: expect=\"pass\"\n",
        "\\* @braces.test: expect=\"violation\" target=\"Inv\"\n",
        "INIT Init\nNEXT Next\n",
    );
    let dup_err = parse_cfg_metadata(dup_pragma);
    assert!(
        matches!(dup_err, Err(FormalError::ConfigPragma(_))),
        "duplicate @braces.test pragma must fail closed: {dup_err:?}"
    );
    Ok(())
}

#[test]
fn hunter_p1_trace_register_isolation_and_spec_only_or_override_cfg_fail_closed() -> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;

    // 1. User spec using TLCSet(1, ...) and variables `idx` / `frame` must NOT collide with BracesAutoTrace.
    write_rel(
        ws.path(),
        "specs/UserReg.tla",
        r"---- MODULE UserReg ----
EXTENDS Integers, TLC
VARIABLES idx, frame
Init == TLCSet(1, 42) /\ idx = 0 /\ frame = 10
Next == TLCSet(1, TLCGet(1) + 1) /\ idx' = idx + 1 /\ frame' = frame + 1
====
",
    )?;
    write_rel(ws.path(), "specs/UserReg.cfg", "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\n")?;
    let reg_trace = ws.path().join("specs/traces/UserReg_ok.jsonl");
    write_rel(
        ws.path(),
        "specs/traces/UserReg_ok.jsonl",
        "{\"idx\":0,\"frame\":10}\n{\"idx\":1,\"frame\":11}\n",
    )?;

    // 2. Spec whose cfg uses SPECIFICATION without INIT/NEXT, and spec whose cfg uses `<-` override -> Fail-Closed!
    write_rel(
        ws.path(),
        "specs/SpecOnly.tla",
        "---- MODULE SpecOnly ----\nVARIABLES x\nInit == x = 0\nNext == x' = x\nSpec == Init /\\ [][Next]_x\n====\n",
    )?;
    write_rel(ws.path(), "specs/SpecOnly.cfg", "SPECIFICATION Spec\n")?;
    let spec_only_trace = ws.path().join("specs/traces/SpecOnly_t.jsonl");
    write_rel(ws.path(), "specs/traces/SpecOnly_t.jsonl", "{\"x\":0}\n")?;

    write_rel(
        ws.path(),
        "specs/OverrideCfg.tla",
        "---- MODULE OverrideCfg ----\nVARIABLES x\nOp == 1\nInit == x = 0\nNext == x' = x\n====\n",
    )?;
    write_rel(
        ws.path(),
        "specs/OverrideCfg.cfg",
        "INIT Init\nNEXT Next\nCONSTANT Op <- Op\n",
    )?;
    let override_trace = ws.path().join("specs/traces/OverrideCfg_t.jsonl");
    write_rel(ws.path(), "specs/traces/OverrideCfg_t.jsonl", "{\"x\":0}\n")?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: true,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let toolchain = discover_tlc_toolchain(ws.path(), Some(&tlc_jar))?;
    let suite = discover_spec_suite(ws.path(), &formal_cfg)?;
    let ctx = TlcExecCtx {
        repo_root: ws.path(),
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &toolchain,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };

    let reg_spec = suite
        .specs
        .iter()
        .find(|s| s.module_name == "UserReg")
        .ok_or("missing UserReg")?;
    let reg_rep = verify_spec_trace(&ctx, reg_spec, &reg_trace)?;
    assert!(reg_rep.passed, "UserReg using TLCSet(1, ...) and idx/frame must pass: {reg_rep:?}");

    let spec_only = suite
        .specs
        .iter()
        .find(|s| s.module_name == "SpecOnly")
        .ok_or("missing SpecOnly")?;
    assert!(
        matches!(
            verify_spec_trace(&ctx, spec_only, &spec_only_trace),
            Err(FormalError::TraceRefinementFailed(_))
        ),
        "SPECIFICATION-only cfg without INIT/NEXT must fail closed"
    );

    let ov_spec = suite
        .specs
        .iter()
        .find(|s| s.module_name == "OverrideCfg")
        .ok_or("missing OverrideCfg")?;
    assert!(
        matches!(
            verify_spec_trace(&ctx, ov_spec, &override_trace),
            Err(FormalError::TraceRefinementFailed(_))
        ),
        "cfg with `<-` operator override must fail closed in auto trace refinement"
    );
    Ok(())
}
