use std::collections::BTreeMap;
use std::path::Path;

use braces_formal::{
    WriteDiskMode, eval_bool_expr, eval_formal_expr, load_invariant_suite, parse_formal_expr,
    project_machine, render_java_expr, render_python_expr, render_rust_expr, render_tla_expr,
    verify_jsonl_traces,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TLC_JAR_PATH: &str =
    "/Users/boyuli/.gemini/antigravity/brain/0be94d4e-54b0-43fc-8980-c44cf27ad891/scratch/tla/tla2tools.jar";

const ORDER_SUITE_TOML: &str = r#"
[invariants.order_reservation]
name = "order_reservation"
projections = ["tla", "proptest", "runtime-monitor"]

[[invariants.order_reservation.variables]]
name = "status"
ty = "string"
init = "OPEN"

[[invariants.order_reservation.variables]]
name = "reserved_qty"
ty = "int"
init = 0

[[invariants.order_reservation.variables]]
name = "filled_qty"
ty = "int"
init = 0

[[invariants.order_reservation.variables]]
name = "approved_qty_cap"
ty = "int"
init = 10

[[invariants.order_reservation.variables]]
name = "broker_terminal_ack_seen"
ty = "bool"
init = false

[[invariants.order_reservation.transitions]]
name = "Reserve"
guard = "status == 'OPEN' && reserved_qty + 5 + filled_qty <= approved_qty_cap"
updates = { status = "'RESERVED'", reserved_qty = "reserved_qty + 5" }

[[invariants.order_reservation.transitions]]
name = "Fill"
guard = "status == 'RESERVED' && reserved_qty >= 5"
updates = { reserved_qty = "reserved_qty - 5", filled_qty = "filled_qty + 5" }

[[invariants.order_reservation.transitions]]
name = "BrokerAckClose"
guard = "status == 'RESERVED'"
updates = { status = "'CLOSED'", broker_terminal_ack_seen = "true" }

[[invariants.order_reservation.rules]]
id = "NoOverReservation"
expr = "reserved_qty >= 0 && filled_qty >= 0 && reserved_qty + filled_qty <= approved_qty_cap"
severity = "fatal"

[[invariants.order_reservation.rules]]
id = "NeverCloseWithoutBrokerAck"
expr = "status == 'CLOSED' => broker_terminal_ack_seen"
severity = "fatal"
"#;

#[test]
fn formal_expr_parse_eval_and_cross_language_renderers() -> TestResult {
    let mut state = BTreeMap::new();
    state.insert("status".to_owned(), serde_json::json!("CLOSED"));
    state.insert("ack".to_owned(), serde_json::json!(true));
    state.insert("reserved".to_owned(), serde_json::json!(4));
    state.insert("filled".to_owned(), serde_json::json!(6));
    state.insert("cap".to_owned(), serde_json::json!(10));

    let inv_expr = parse_formal_expr("status == 'CLOSED' => ack && reserved + filled <= cap")?;
    assert!(eval_bool_expr(&inv_expr, &state)?);

    let list_expr = parse_formal_expr("status in ['OPEN', 'RESERVED', 'CLOSED']")?;
    assert!(eval_bool_expr(&list_expr, &state)?);

    let arith_expr = parse_formal_expr("reserved * 2 + filled - 1")?;
    let val = eval_formal_expr(&arith_expr, &state)?;
    assert_eq!(val.as_i64(), Some(13));

    assert_ne!(render_tla_expr(&inv_expr), "");
    assert_ne!(render_rust_expr(&inv_expr, "s."), "");
    assert_ne!(render_python_expr(&inv_expr), "");
    assert_ne!(render_java_expr(&inv_expr, "s."), "");

    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn formal_expr_eval_tautologies_consistent_without_panic(
        a in -10_000i64..=10_000i64,
        b in -10_000i64..=10_000i64,
        p in any::<bool>(),
        q in any::<bool>(),
    ) {
        let mut state = BTreeMap::new();
        state.insert("a".to_owned(), serde_json::json!(a));
        state.insert("b".to_owned(), serde_json::json!(b));
        state.insert("p".to_owned(), serde_json::json!(p));
        state.insert("q".to_owned(), serde_json::json!(q));

        let comm = parse_formal_expr("a + b == b + a");
        prop_assert!(comm.is_ok());
        if let Ok(expr) = comm {
            prop_assert_eq!(eval_bool_expr(&expr, &state).ok(), Some(true));
        }

        let order_imp = parse_formal_expr("(a > b) => !(a <= b)");
        prop_assert!(order_imp.is_ok());
        if let Ok(expr) = order_imp {
            prop_assert_eq!(eval_bool_expr(&expr, &state).ok(), Some(true));
        }

        let demorgan = parse_formal_expr("!(p && q) == (!p || !q)");
        prop_assert!(demorgan.is_ok());
        if let Ok(expr) = demorgan {
            prop_assert_eq!(eval_bool_expr(&expr, &state).ok(), Some(true));
        }
    }
}

#[test]
fn project_machine_generates_six_artifacts_on_disk() -> TestResult {
    let dir = tempfile::tempdir()?;
    let suite_path = dir.path().join("invariants/order.toml");
    if let Some(parent) = suite_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&suite_path, ORDER_SUITE_TOML)?;

    let suite = load_invariant_suite(&suite_path)?;
    let spec = suite
        .machines
        .get("order_reservation")
        .ok_or("missing order_reservation machine")?;

    let out_dir = dir.path().join("generated");
    let bundle = project_machine(spec, &out_dir, WriteDiskMode::Write)?;
    assert_eq!(bundle.machine_name, "order_reservation");
    assert_eq!(
        bundle.artifacts.len(),
        6,
        "expected 6 projection artifacts (tla, cfg, rust/python/java monitors, rust pbt), got: {:?}",
        bundle
            .artifacts
            .iter()
            .map(|a| (&a.kind, &a.file_name))
            .collect::<Vec<_>>()
    );
    for art in &bundle.artifacts {
        assert!(
            out_dir.join(&art.file_name).exists(),
            "projected file {} missing on disk",
            art.file_name
        );
        assert_ne!(art.content, "");
    }

    Ok(())
}

#[test]
fn verify_jsonl_traces_with_real_tlc_valid_invariant_breach_and_illegal_jump() -> TestResult {
    let dir = tempfile::tempdir()?;
    let suite_path = dir.path().join("order.toml");
    std::fs::write(&suite_path, ORDER_SUITE_TOML)?;
    let suite = load_invariant_suite(&suite_path)?;
    let spec = suite
        .machines
        .get("order_reservation")
        .ok_or("missing order_reservation machine")?;

    let tlc_jar = Path::new(TLC_JAR_PATH);
    assert!(tlc_jar.exists(), "expected tlc jar at {TLC_JAR_PATH}");

    // 1. Valid trace -> passed && tlc_executed && tlc_verified
    let valid_trace = concat!(
        r#"{"status":"OPEN","reserved_qty":0,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"RESERVED","reserved_qty":5,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"RESERVED","reserved_qty":0,"filled_qty":5,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"CLOSED","reserved_qty":0,"filled_qty":5,"approved_qty_cap":10,"broker_terminal_ack_seen":true}"#,
        "\n",
    );
    let ok_report = verify_jsonl_traces(spec, valid_trace, Some(tlc_jar))?;
    assert!(
        ok_report.passed && ok_report.tlc_executed && ok_report.tlc_verified,
        "expected valid trace to pass built-in + real TLC, got: {ok_report:?}"
    );

    // 2a. Invariant breach: reserved_qty + filled_qty > approved_qty_cap
    let over_reserved_trace = concat!(
        r#"{"status":"OPEN","reserved_qty":0,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"RESERVED","reserved_qty":12,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
    );
    let over_report = verify_jsonl_traces(spec, over_reserved_trace, Some(tlc_jar))?;
    assert!(!over_report.passed);
    assert!(!over_report.tlc_verified);

    // 2b. Invariant breach: CLOSED without broker_terminal_ack_seen
    let unacked_close_trace = concat!(
        r#"{"status":"OPEN","reserved_qty":0,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"RESERVED","reserved_qty":5,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"CLOSED","reserved_qty":5,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
    );
    let unacked_report = verify_jsonl_traces(spec, unacked_close_trace, Some(tlc_jar))?;
    assert!(!unacked_report.passed);
    assert!(!unacked_report.tlc_verified);

    // 3. Illegal transition jump: OPEN -> CLOSED directly (even with broker_terminal_ack_seen = true)
    let illegal_jump_trace = concat!(
        r#"{"status":"OPEN","reserved_qty":0,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":false}"#,
        "\n",
        r#"{"status":"CLOSED","reserved_qty":0,"filled_qty":0,"approved_qty_cap":10,"broker_terminal_ack_seen":true}"#,
        "\n",
    );
    let jump_report = verify_jsonl_traces(spec, illegal_jump_trace, Some(tlc_jar))?;
    assert!(!jump_report.passed);
    assert!(!jump_report.tlc_verified);

    Ok(())
}
