use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::StateMachineSpec;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::TempDir;

use crate::FormalError;
use crate::expr::{eval_bool_expr, eval_formal_expr, parse_formal_expr, render_tla_expr};
use crate::projector::{json_to_tla_literal, pascal_name};

/// Verification report produced by [`verify_jsonl_traces`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceReport {
    pub total_events: usize,
    pub transitions_checked: usize,
    pub passed: bool,
    pub tlc_executed: bool,
    pub tlc_verified: bool,
    pub violations: Vec<String>,
}

/// Verifies a JSONL state trace refines `spec` and satisfies all invariants (plus real TLC when `tlc_jar` is set).
pub fn verify_jsonl_traces(
    spec: &StateMachineSpec,
    trace_jsonl: &str,
    tlc_jar: Option<&Path>,
) -> Result<TraceReport, FormalError> {
    let events = parse_trace_events(trace_jsonl)?;
    if events.is_empty() {
        return Ok(TraceReport {
            total_events: 0,
            transitions_checked: 0,
            passed: false,
            tlc_executed: false,
            tlc_verified: false,
            violations: vec!["empty JSONL trace stream".to_string()],
        });
    }

    let mut violations = Vec::new();
    check_initial_state(spec, &events[0], &mut violations);
    check_invariants_at_step(spec, 0, &events[0], &mut violations)?;

    let mut transitions_checked = 0usize;
    for idx in 1..events.len() {
        transitions_checked += 1;
        check_transition_step(spec, idx, &events[idx - 1], &events[idx], &mut violations)?;
        check_invariants_at_step(spec, idx, &events[idx], &mut violations)?;
    }

    let mut tlc_executed = false;
    let mut tlc_verified = false;
    if let Some(jar_path) = tlc_jar {
        tlc_executed = true;
        let tlc_errs = run_tlc_trace_check(spec, &events, jar_path)?;
        tlc_verified = tlc_errs.is_empty();
        violations.extend(tlc_errs);
    }

    Ok(TraceReport {
        total_events: events.len(),
        transitions_checked,
        passed: violations.is_empty(),
        tlc_executed,
        tlc_verified,
        violations,
    })
}

fn parse_trace_events(raw: &str) -> Result<Vec<BTreeMap<String, Value>>, FormalError> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let map: BTreeMap<String, Value> = serde_json::from_str(trimmed)?;
        out.push(map);
    }
    Ok(out)
}

fn check_initial_state(
    spec: &StateMachineSpec,
    first: &BTreeMap<String, Value>,
    violations: &mut Vec<String>,
) {
    for var in &spec.variables {
        match first.get(&var.name) {
            Some(actual) if *actual == var.init => {}
            Some(actual) => violations.push(format!(
                "step 0 initial state drift: variable `{}` expected {}, got {actual}",
                var.name, var.init
            )),
            None => violations.push(format!("step 0 missing declared variable `{}`", var.name)),
        }
    }
}

fn check_invariants_at_step(
    spec: &StateMachineSpec,
    step_idx: usize,
    state: &BTreeMap<String, Value>,
    violations: &mut Vec<String>,
) -> Result<(), FormalError> {
    for rule in &spec.rules {
        let expr = parse_formal_expr(&rule.expr)?;
        match eval_bool_expr(&expr, state) {
            Ok(true) => {}
            Ok(false) => violations.push(format!(
                "step {step_idx} violates formal invariant `{}` ({})",
                rule.id, rule.expr
            )),
            Err(err) => violations.push(format!("step {step_idx} failed to evaluate invariant `{}`: {err}", rule.id)),
        }
    }
    Ok(())
}

fn check_transition_step(
    spec: &StateMachineSpec,
    step_idx: usize,
    prev: &BTreeMap<String, Value>,
    curr: &BTreeMap<String, Value>,
    violations: &mut Vec<String>,
) -> Result<(), FormalError> {
    if state_vars_equal(spec, prev, curr) {
        return Ok(());
    }
    for tr in &spec.transitions {
        let guard = parse_formal_expr(&tr.guard)?;
        if !eval_bool_expr(&guard, prev).unwrap_or(false) {
            continue;
        }
        if transition_matches(spec, tr, prev, curr)? {
            return Ok(());
        }
    }
    violations.push(format!(
        "step {} -> {step_idx} does not match any valid state machine transition (refinement mismatch)",
        step_idx - 1
    ));
    Ok(())
}

fn state_vars_equal(
    spec: &StateMachineSpec,
    a: &BTreeMap<String, Value>,
    b: &BTreeMap<String, Value>,
) -> bool {
    spec.variables
        .iter()
        .all(|v| a.get(&v.name).is_some() && a.get(&v.name) == b.get(&v.name))
}

fn transition_matches(
    spec: &StateMachineSpec,
    tr: &braces_ir::TransitionSpec,
    prev: &BTreeMap<String, Value>,
    curr: &BTreeMap<String, Value>,
) -> Result<bool, FormalError> {
    for var in &spec.variables {
        let expected = if let Some(upd_raw) = tr.updates.get(&var.name) {
            let upd = parse_formal_expr(upd_raw)?;
            eval_formal_expr(&upd, prev)?
        } else if let Some(old_val) = prev.get(&var.name) {
            old_val.clone()
        } else {
            return Ok(false);
        };
        if curr.get(&var.name) != Some(&expected) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn run_tlc_trace_check(
    spec: &StateMachineSpec,
    events: &[BTreeMap<String, Value>],
    jar_path: &Path,
) -> Result<Vec<String>, FormalError> {
    if !jar_path.is_file() {
        return Err(FormalError::Tlc(format!("TLC jar not found: {}", jar_path.display())));
    }
    let dir = TempDir::new()?;
    let mod_name = format!("{}TraceCheck", pascal_name(&spec.name));
    let tla_src = render_trace_check_tla(&mod_name, spec, events)?;
    let cfg_src = render_trace_check_cfg(spec);
    let tla_path = dir.path().join(format!("{mod_name}.tla"));
    let cfg_path = dir.path().join(format!("{mod_name}.cfg"));
    let meta_dir = dir.path().join("states");
    fs::write(&tla_path, tla_src)?;
    fs::write(&cfg_path, cfg_src)?;

    let out = Command::new("java")
        .arg("-XX:+UseParallelGC")
        .arg("-cp")
        .arg(jar_path)
        .arg("tlc2.TLC")
        .arg("-cleanup")
        .arg("-nowarning")
        .arg("-workers")
        .arg("1")
        .arg("-metadir")
        .arg(&meta_dir)
        .arg("-config")
        .arg(&cfg_path)
        .arg(&tla_path)
        .current_dir(dir.path())
        .output()?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() && combined.contains("No error has been found") {
        return Ok(Vec::new());
    }
    let summary = combined
        .lines()
        .filter(|l| l.contains("Error:") || l.contains("violated") || l.contains("Deadlock"))
        .take(4)
        .collect::<Vec<_>>()
        .join(" | ");
    let msg = if summary.is_empty() {
        combined.lines().take(5).collect::<Vec<_>>().join(" | ")
    } else {
        summary
    };
    Ok(vec![format!("TLC verification failed: {msg}")])
}

fn render_trace_check_tla(
    mod_name: &str,
    spec: &StateMachineSpec,
    events: &[BTreeMap<String, Value>],
) -> Result<String, FormalError> {
    let mut lines = render_trace_header(mod_name, spec, events);
    append_trace_init_and_next(&mut lines, spec)?;
    lines.push("Spec == Init /\\ [][Next]_vars".to_string());
    for rule in &spec.rules {
        let expr = parse_formal_expr(&rule.expr)?;
        lines.push(format!("{} == {}", rule.id, render_tla_expr(&expr)));
    }
    lines.push("====".to_string());
    Ok(lines.join("\n"))
}

fn render_trace_header(
    mod_name: &str,
    spec: &StateMachineSpec,
    events: &[BTreeMap<String, Value>],
) -> Vec<String> {
    let mut all_vars = vec!["trace_step".to_string()];
    all_vars.extend(spec.variables.iter().map(|v| v.name.clone()));
    let mut lines = vec![
        format!("---- MODULE {mod_name} ----"),
        "EXTENDS Integers, Sequences".to_string(),
        format!("VARIABLES {}", all_vars.join(", ")),
        format!("vars == <<{}>>", all_vars.join(", ")),
        String::new(),
        "TraceLog == <<".to_string(),
    ];
    for (idx, ev) in events.iter().enumerate() {
        let fields: Vec<String> = spec
            .variables
            .iter()
            .map(|v| format!("{} |-> {}", v.name, json_to_tla_literal(ev.get(&v.name).unwrap_or(&v.init))))
            .collect();
        let comma = if idx + 1 < events.len() { "," } else { "" };
        lines.push(format!("    [{}]{comma}", fields.join(", ")));
    }
    lines.push(">>".to_string());
    lines.push(String::new());
    lines.push("MatchesTraceNext(i) ==".to_string());
    for v in &spec.variables {
        lines.push(format!("    /\\ {}' = TraceLog[i].{}", v.name, v.name));
    }
    lines.push(String::new());
    lines
}

fn append_trace_init_and_next(lines: &mut Vec<String>, spec: &StateMachineSpec) -> Result<(), FormalError> {
    lines.push("Init ==".to_string());
    lines.push("    /\\ trace_step = 1".to_string());
    for v in &spec.variables {
        lines.push(format!("    /\\ {} = {}", v.name, json_to_tla_literal(&v.init)));
        lines.push(format!("    /\\ {} = TraceLog[1].{}", v.name, v.name));
    }
    lines.push(String::new());
    lines.push("SpecNext ==".to_string());
    let mut step_actions = Vec::new();
    for tr in &spec.transitions {
        let g = parse_formal_expr(&tr.guard)?;
        let mut conj = vec![render_tla_expr(&g)];
        for v in &spec.variables {
            if let Some(upd) = tr.updates.get(&v.name) {
                conj.push(format!("{}' = {}", v.name, render_tla_expr(&parse_formal_expr(upd)?)));
            } else {
                conj.push(format!("{}' = {}", v.name, v.name));
            }
        }
        step_actions.push(format!("({})", conj.join(" /\\ ")));
    }
    let stutter: Vec<String> = spec.variables.iter().map(|v| format!("{}' = {}", v.name, v.name)).collect();
    step_actions.push(format!("({})", stutter.join(" /\\ ")));
    lines.push(format!("    {}", step_actions.join(" \\/ ")));
    lines.push(String::new());
    lines.push("Next ==".to_string());
    lines.push("    \\/ /\\ trace_step < Len(TraceLog)".to_string());
    lines.push("       /\\ trace_step' = trace_step + 1".to_string());
    lines.push("       /\\ SpecNext".to_string());
    lines.push("       /\\ MatchesTraceNext(trace_step + 1)".to_string());
    lines.push("    \\/ /\\ trace_step = Len(TraceLog)".to_string());
    lines.push("       /\\ UNCHANGED vars".to_string());
    Ok(())
}

fn render_trace_check_cfg(spec: &StateMachineSpec) -> String {
    let mut lines = vec!["SPECIFICATION Spec".to_string()];
    for rule in &spec.rules {
        lines.push(format!("INVARIANT {}", rule.id));
    }
    lines.join("\n")
}
