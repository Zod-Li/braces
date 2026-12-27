use std::fmt::Write as _;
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

#[test]
fn scanner_lexical_laws_nested_comments_strings_eof_constants_arity_and_isolation() -> TestResult {
    let dir = TempDir::new()?;
    let specs_dir = dir.path().join("specs");

    let ext_mod = r"---- MODULE HelperExt ----
VARIABLES ext_state
====
";
    let inst_mod = r"---- MODULE PrivateSub ----
VARIABLES secret_internal_var
HelperOp(x) == x + 1
====
";
    let root_mod = r#"---- MODULE RootSpec ----
EXTENDS Integers, HelperExt
(* outer comment (* nested VARIABLES FakeNested ==== *) still comment *)
\* line comment VARIABLES FakeLine
S == INSTANCE PrivateSub
CONSTANTS Cap, Op(_, _), Unary(_)
VARIABLES status, qty

Banner == "===="
Init == status = "OPEN" /\ qty = 0 /\ ext_state = 0
====
VARIABLES TrailingGarbageAfterEofBar
CONSTANTS FakeConstAfterBar
"#;

    write_rel(&specs_dir, "HelperExt.tla", ext_mod)?;
    write_rel(&specs_dir, "PrivateSub.tla", inst_mod)?;
    write_rel(&specs_dir, "RootSpec.tla", root_mod)?;

    let parsed = parse_tla_module(root_mod)?;
    assert_eq!(parsed.module_name, "RootSpec");
    assert_eq!(parsed.extends, vec!["Integers", "HelperExt"]);
    assert_eq!(parsed.instances, vec!["PrivateSub"]);
    assert_eq!(parsed.variables, vec!["status", "qty"]);
    assert_eq!(parsed.constants.len(), 3);
    assert_eq!(parsed.constants[0].name, "Cap");
    assert_eq!(parsed.constants[0].arity, 0);
    assert_eq!(parsed.constants[1].name, "Op");
    assert_eq!(parsed.constants[1].arity, 2);
    assert_eq!(parsed.constants[2].name, "Unary");
    assert_eq!(parsed.constants[2].arity, 1);

    let closure = scan_spec_closure(&specs_dir.join("RootSpec.tla"), std::slice::from_ref(&specs_dir))?;
    assert_eq!(closure.root_module, "RootSpec");
    assert!(closure.closure_files.contains_key("HelperExt"));
    assert!(closure.closure_files.contains_key("PrivateSub"));
    assert!(closure.variables.contains(&"ext_state".to_owned()));
    assert!(!closure.variables.contains(&"secret_internal_var".to_owned()));
    assert!(!closure.variables.contains(&"TrailingGarbageAfterEofBar".to_owned()));

    // Mutating the INSTANCEd module MUST change closure_blake3.
    let old_hash = closure.closure_blake3.clone();
    write_rel(
        &specs_dir,
        "PrivateSub.tla",
        "---- MODULE PrivateSub ----\nVARIABLES secret_internal_var\nHelperOp(x) == x + 2\n====\n",
    )?;
    let updated = scan_spec_closure(&specs_dir.join("RootSpec.tla"), &[specs_dir])?;
    assert_ne!(updated.closure_blake3, old_hash);
    Ok(())
}

#[test]
fn scanner_closure_fails_closed_on_missing_or_cyclic_modules_and_validates_cfg_pragmas()
-> TestResult {
    let dir = TempDir::new()?;
    let specs = dir.path().join("specs");

    write_rel(
        &specs,
        "MissingRef.tla",
        "---- MODULE MissingRef ----\nEXTENDS DoesNotExist\nVARIABLES x\n====\n",
    )?;
    let missing_err = scan_spec_closure(&specs.join("MissingRef.tla"), std::slice::from_ref(&specs));
    assert!(
        matches!(missing_err, Err(FormalError::SpecSyntax(_))),
        "missing local module must fail with SpecSyntax, got: {missing_err:?}"
    );

    write_rel(
        &specs,
        "CycleA.tla",
        "---- MODULE CycleA ----\nEXTENDS CycleB\nVARIABLES a\n====\n",
    )?;
    write_rel(
        &specs,
        "CycleB.tla",
        "---- MODULE CycleB ----\nEXTENDS CycleA\nVARIABLES b\n====\n",
    )?;
    let cycle_err = scan_spec_closure(&specs.join("CycleA.tla"), &[specs]);
    assert!(
        matches!(cycle_err, Err(FormalError::SpecSyntax(_))),
        "cyclic module import must fail with SpecSyntax, got: {cycle_err:?}"
    );

    let pass_cfg = r#"
\* @braces.spec: OrderGate
\* @braces.test: expect="pass"
\* @braces.allow_unreachable_actions: DeadAct, EmergencyAct
INIT Init
NEXT Next
INVARIANT TypeOK
"#;
    let pass_meta = parse_cfg_metadata(pass_cfg)?;
    assert_eq!(pass_meta.spec_override.as_deref(), Some("OrderGate"));
    assert_eq!(pass_meta.expectation, TestExpectation::Pass);
    assert_eq!(
        pass_meta.allow_unreachable_actions,
        vec!["DeadAct", "EmergencyAct"]
    );

    let viol_cfg = "\\* @braces.test: expect=\"violation\" target=\"NoOverReserve\"\nINIT Init\nNEXT Next\n";
    let viol_meta = parse_cfg_metadata(viol_cfg)?;
    assert_eq!(
        viol_meta.expectation,
        TestExpectation::Violation {
            target: "NoOverReserve".to_owned(),
        }
    );

    for bad_cfg in [
        "\\* @braces.test: expect=\"violation\"\nINIT Init\n",
        "\\* @braces.test: expect=\"unknown\"\nINIT Init\n",
    ] {
        let err = parse_cfg_metadata(bad_cfg);
        assert!(
            matches!(err, Err(FormalError::ConfigPragma(_))),
            "invalid pragma `{bad_cfg}` must return ConfigPragma, got: {err:?}"
        );
    }
    Ok(())
}

const ORDER_GATE_TLA: &str = r#"---- MODULE OrderGate ----
EXTENDS Integers
H == INSTANCE HelperMod
VARIABLES status, qty

Init == status = "OPEN" /\ qty = 0

Reserve ==
  /\ status = "OPEN"
  /\ status' = "RESERVED"
  /\ qty' = H!Inc(qty)

Close ==
  /\ status = "RESERVED"
  /\ status' = "CLOSED"
  /\ qty' = qty

DeadAction ==
  /\ FALSE
  /\ status' = "CLOSED"
  /\ qty' = qty

BadBreach ==
  /\ status = "OPEN"
  /\ status' = "RESERVED"
  /\ qty' = -1

BadType ==
  /\ status = "OPEN"
  /\ status' = 999
  /\ qty' = qty

NextClean == Reserve \/ Close
NextWithDead == Reserve \/ Close \/ DeadAction
NextBreach == Reserve \/ Close \/ BadBreach
NextBadType == Reserve \/ Close \/ BadType

TypeOK == status \in {"OPEN", "RESERVED", "CLOSED"} /\ qty \in Int
NeverNegative == qty >= 0
====
"#;

fn setup_order_gate_workspace(root: &Path) -> Result<(), std::io::Error> {
    write_rel(
        root,
        "specs/HelperMod.tla",
        "---- MODULE HelperMod ----\nEXTENDS Integers\nInc(x) == x + 1\n====\n",
    )?;
    write_rel(root, "specs/OrderGate.tla", ORDER_GATE_TLA)?;
    write_rel(
        root,
        "specs/OrderGate.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextClean\nINVARIANT TypeOK\nINVARIANT NeverNegative\n",
    )?;
    write_rel(
        root,
        "specs/tests/OrderGateDead.cfg",
        "\\* @braces.spec: OrderGate\nCHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextWithDead\nINVARIANT TypeOK\n",
    )?;
    write_rel(
        root,
        "specs/tests/OrderGateDeadAllowed.cfg",
        "\\* @braces.spec: OrderGate\n\\* @braces.allow_unreachable_actions: DeadAction\nCHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextWithDead\nINVARIANT TypeOK\n",
    )?;
    write_rel(
        root,
        "specs/tests/OrderGateBreach.cfg",
        "\\* @braces.spec: OrderGate\n\\* @braces.test: expect=\"violation\" target=\"NeverNegative\"\nCHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextBreach\nINVARIANT TypeOK\nINVARIANT NeverNegative\n",
    )?;
    write_rel(
        root,
        "specs/tests/OrderGateWrongTarget.cfg",
        "\\* @braces.spec: OrderGate\n\\* @braces.test: expect=\"violation\" target=\"NeverNegative\"\nCHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextBadType\nINVARIANT TypeOK\nINVARIANT NeverNegative\n",
    )
}

#[test]
fn real_tlc_model_check_enforces_coverage_negative_targets_and_instance_cache_invalidation()
-> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    setup_order_gate_workspace(ws.path())?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: true,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let toolchain = discover_tlc_toolchain(ws.path(), Some(&tlc_jar))?;
    let suite = discover_spec_suite(ws.path(), &formal_cfg)?;
    let spec = suite
        .specs
        .iter()
        .find(|s| s.module_name == "OrderGate")
        .ok_or("missing OrderGate in discovered suite")?;

    let ctx = TlcExecCtx {
        repo_root: ws.path(),
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &toolchain,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: true,
    };

    // 1. Clean smoke model passes with action counts and zero dead actions.
    let smoke_cfg = ws.path().join("specs/OrderGate.cfg");
    let v_ok = run_tlc_model_check(&ctx, spec, &smoke_cfg)?;
    assert!(v_ok.passed, "clean smoke model must pass: {v_ok:?}");
    assert!(!v_ok.cache_hit);
    assert!(v_ok.distinct_states >= 3);
    assert_eq!(v_ok.zero_hit_actions.len(), 0);
    assert_ne!(v_ok.action_counts.len(), 0);

    // 2. Second identical run hits SlotCache.
    let v_cached = run_tlc_model_check(&ctx, spec, &smoke_cfg)?;
    assert!(v_cached.passed);
    assert!(v_cached.cache_hit);

    // 3. Dead guard action fails anti-vacuity; allow_unreachable_actions permits it.
    let v_dead =
        run_tlc_model_check(&ctx, spec, &ws.path().join("specs/tests/OrderGateDead.cfg"))?;
    assert!(!v_dead.passed, "dead action must fail coverage check: {v_dead:?}");
    assert!(
        v_dead.zero_hit_actions.iter().any(|a| a.contains("DeadAction")),
        "expected DeadAction in zero_hit_actions: {:?}",
        v_dead.zero_hit_actions
    );

    let v_allowed = run_tlc_model_check(
        &ctx,
        spec,
        &ws.path().join("specs/tests/OrderGateDeadAllowed.cfg"),
    )?;
    assert!(v_allowed.passed, "allow_unreachable_actions must allow DeadAction: {v_allowed:?}");

    // 4. Negative violation tests: exact target passes; wrong invariant fails.
    let v_neg_ok =
        run_tlc_model_check(&ctx, spec, &ws.path().join("specs/tests/OrderGateBreach.cfg"))?;
    assert!(v_neg_ok.passed, "matching target violation must pass: {v_neg_ok:?}");
    assert!(
        v_neg_ok
            .violated_targets
            .iter()
            .any(|t| t.contains("NeverNegative"))
    );

    let v_neg_wrong = run_tlc_model_check(
        &ctx,
        spec,
        &ws.path().join("specs/tests/OrderGateWrongTarget.cfg"),
    )?;
    assert!(
        !v_neg_wrong.passed,
        "violating TypeOK instead of NeverNegative must fail negative test: {v_neg_wrong:?}"
    );

    // 5. Modifying the INSTANCEd HelperMod.tla invalidates cache.
    write_rel(
        ws.path(),
        "specs/HelperMod.tla",
        "---- MODULE HelperMod ----\nEXTENDS Integers\nInc(x) == x + 2\n====\n",
    )?;
    let v_after_edit = run_tlc_model_check(&ctx, spec, &smoke_cfg)?;
    assert!(v_after_edit.passed);
    assert!(
        !v_after_edit.cache_hit,
        "modifying INSTANCEd module must invalidate TLC SlotCache"
    );
    Ok(())
}

const TRACE_SPEC_TLA: &str = r#"---- MODULE TraceSpec ----
EXTENDS Integers, TLC
VARIABLES status, qty, hidden_seq, meta

Init ==
  /\ status = "OPEN"
  /\ qty = 0
  /\ hidden_seq = 1
  /\ meta = [__k \in {} |-> FALSE]

StepMeta ==
  /\ status = "OPEN"
  /\ status' = "RESERVED"
  /\ qty' = 5
  /\ hidden_seq' = hidden_seq + 1
  /\ meta' = ("order-id" :> "ord-1")

Close ==
  /\ status = "RESERVED"
  /\ status' = "CLOSED"
  /\ qty' = qty
  /\ hidden_seq' = hidden_seq + 1
  /\ meta' = meta

Next == StepMeta \/ Close
TypeOK == status \in {"OPEN", "RESERVED", "CLOSED"} /\ qty >= 0 /\ hidden_seq >= 1
====
"#;

fn write_trace_refinement_fixtures(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf), std::io::Error> {
    write_rel(root, "specs/TraceSpec.tla", TRACE_SPEC_TLA)?;
    write_rel(
        root,
        "specs/TraceSpec.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\nINVARIANT TypeOK\n",
    )?;
    write_rel(
        root,
        "specs/LongCounter.tla",
        "---- MODULE LongCounter ----\nEXTENDS Integers\nVARIABLES step\nInit == step = 0\nNext == step' = step + 1\n====\n",
    )?;
    write_rel(
        root,
        "specs/LongCounter.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\n",
    )?;
    let partial_omitted = root.join("specs/traces/TraceSpec_partial_omitted.jsonl");
    write_rel(
        root,
        "specs/traces/TraceSpec_partial_omitted.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0,\"meta\":{}}\n{\"status\":\"RESERVED\",\"qty\":5,\"meta\":{\"order-id\":\"ord-1\"}}\n",
    )?;
    let full_ok = root.join("specs/traces/TraceSpec_full_ok.jsonl");
    write_rel(
        root,
        "specs/traces/TraceSpec_full_ok.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0,\"hidden_seq\":1,\"meta\":{}}\n{\"status\":\"RESERVED\",\"qty\":5,\"hidden_seq\":2,\"meta\":{\"order-id\":\"ord-1\"}}\n{\"status\":\"CLOSED\",\"qty\":5,\"hidden_seq\":3,\"meta\":{\"order-id\":\"ord-1\"}}\n",
    )?;
    let bad_jump = root.join("specs/traces/TraceSpec_bad_jump.jsonl");
    write_rel(
        root,
        "specs/traces/TraceSpec_bad_jump.jsonl",
        "{\"status\":\"OPEN\",\"qty\":0,\"hidden_seq\":1,\"meta\":{}}\n{\"status\":\"RESERVED\",\"qty\":5,\"hidden_seq\":2,\"meta\":{\"order-id\":\"ord-1\"}}\n{\"status\":\"OPEN\",\"qty\":99,\"hidden_seq\":3,\"meta\":{}}\n",
    )?;
    Ok((partial_omitted, full_ok, bad_jump))
}

#[test]
fn real_tlc_trace_refinement_handles_hidden_vars_special_json_illegal_jump_and_over_500_steps()
-> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    let (partial_omitted_path, full_ok_path, bad_jump_path) =
        write_trace_refinement_fixtures(ws.path())?;

    let formal_cfg = FormalConfig::default();
    let daemon_cfg = DaemonConfig {
        enabled: true,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let toolchain = discover_tlc_toolchain(ws.path(), Some(&tlc_jar))?;
    let suite = discover_spec_suite(ws.path(), &formal_cfg)?;
    let trace_spec = suite
        .specs
        .iter()
        .find(|s| s.module_name == "TraceSpec")
        .ok_or("missing TraceSpec")?;

    let ctx = TlcExecCtx {
        repo_root: ws.path(),
        formal_cfg: &formal_cfg,
        daemon_cfg: &daemon_cfg,
        toolchain: &toolchain,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: false,
    };

    let omitted_res = verify_spec_trace(&ctx, trace_spec, &partial_omitted_path);
    assert!(
        matches!(omitted_res, Err(FormalError::TraceRefinementFailed(_))),
        "M6 ADR-0010 requires all declared VARIABLES in every trace frame; missing hidden_seq must fail closed: {omitted_res:?}"
    );

    if toolchain.community_jar.is_some() {
        let ok_rep = verify_spec_trace(&ctx, trace_spec, &full_ok_path)?;
        assert!(
            ok_rep.passed,
            "full-variable + special JSON trace must pass via unified ndJsonDeserialize: {ok_rep:?}"
        );
        assert_eq!(ok_rep.trace_len, 3);

        let bad_rep = verify_spec_trace(&ctx, trace_spec, &bad_jump_path)?;
        assert!(
            !bad_rep.passed,
            "mid-trace illegal jump must fail BracesTraceAccepted: {bad_rep:?}"
        );

        let mut long_lines = String::new();
        for step in 0..505 {
            let _ = writeln!(long_lines, "{{\"step\":{step}}}");
        }
        let long_path = ws.path().join("specs/traces/LongCounter_505.jsonl");
        write_rel(ws.path(), "specs/traces/LongCounter_505.jsonl", &long_lines)?;
        let counter_spec = suite
            .specs
            .iter()
            .find(|s| s.module_name == "LongCounter")
            .ok_or("missing LongCounter")?;
        let long_rep = verify_spec_trace(&ctx, counter_spec, &long_path)?;
        assert!(
            long_rep.passed,
            "505-step ndJsonDeserialize trace must pass with CommunityModules: {long_rep:?}"
        );
        assert_eq!(long_rep.trace_len, 505);
    }
    Ok(())
}
