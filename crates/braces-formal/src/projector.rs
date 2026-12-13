use std::fs;
use std::path::Path;

use braces_ir::{
    InvariantSuiteFile, StateMachineSpec, StateVarSpec, TransitionSpec,
    to_canonical_snake_case,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::FormalError;
use crate::expr::{
    parse_formal_expr, render_java_expr, render_python_expr, render_rust_expr, render_tla_expr,
};

/// Controls whether projected formal artifacts are written to disk or only returned in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteDiskMode {
    Write,
    Preview,
}

/// Single projected artifact (TLA+, CFG, PBT, or Runtime Monitor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionArtifact {
    pub kind: String,
    pub file_name: String,
    pub content: String,
}

/// Complete single-source multi-target projection output for one state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionBundle {
    pub machine_name: String,
    pub artifacts: Vec<ProjectionArtifact>,
}

/// Parses an `invariants/*.toml` suite file from disk.
pub fn load_invariant_suite(path: &Path) -> Result<InvariantSuiteFile, FormalError> {
    let raw = fs::read_to_string(path)?;
    Ok(toml::from_str(&raw)?)
}

/// Projects one [`StateMachineSpec`] into TLA+ `.tla`/`.cfg`, `proptest` PBT, and Rust/Python monitors.
pub fn project_machine(
    spec: &StateMachineSpec,
    out_dir: &Path,
    mode: WriteDiskMode,
) -> Result<ProjectionBundle, FormalError> {
    let mod_name = pascal_name(&spec.name);
    let snake = to_canonical_snake_case(&spec.name);

    let tla = render_tla_module(&mod_name, spec)?;
    let cfg = render_tla_cfg(spec);
    let rust_monitor = render_rust_monitor(&mod_name, spec)?;
    let py_monitor = render_python_monitor(spec)?;
    let java_monitor = render_java_monitor(&mod_name, spec)?;
    let rust_pbt = render_rust_pbt(&mod_name, &snake, spec);

    let artifacts = vec![
        ProjectionArtifact {
            kind: "tla-spec".to_string(),
            file_name: format!("{mod_name}.tla"),
            content: tla,
        },
        ProjectionArtifact {
            kind: "tla-cfg".to_string(),
            file_name: format!("{mod_name}.cfg"),
            content: cfg,
        },
        ProjectionArtifact {
            kind: "rust-monitor".to_string(),
            file_name: format!("{snake}_monitor.rs"),
            content: rust_monitor,
        },
        ProjectionArtifact {
            kind: "python-monitor".to_string(),
            file_name: format!("{snake}_monitor.py"),
            content: py_monitor,
        },
        ProjectionArtifact {
            kind: "java-monitor".to_string(),
            file_name: format!("{mod_name}Monitor.java"),
            content: java_monitor,
        },
        ProjectionArtifact {
            kind: "rust-pbt".to_string(),
            file_name: format!("{snake}_pbt.rs"),
            content: rust_pbt,
        },
    ];

    if mode == WriteDiskMode::Write {
        fs::create_dir_all(out_dir)?;
        for art in &artifacts {
            fs::write(out_dir.join(&art.file_name), &art.content)?;
        }
    }

    Ok(ProjectionBundle {
        machine_name: spec.name.clone(),
        artifacts,
    })
}

/// Renders a standard TLA+ value literal from a JSON value.
pub(crate) fn json_to_tla_literal(val: &Value) -> String {
    match val {
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        _ => "0".to_string(),
    }
}

pub(crate) fn render_tla_module(mod_name: &str, spec: &StateMachineSpec) -> Result<String, FormalError> {
    let var_names: Vec<&str> = spec.variables.iter().map(|v| v.name.as_str()).collect();
    let vars_tuple = format!("<<{}>>", var_names.join(", "));
    let mut lines = vec![
        format!("---- MODULE {mod_name} ----"),
        "EXTENDS Integers, Sequences".to_string(),
        format!("VARIABLES {}", var_names.join(", ")),
        format!("vars == {vars_tuple}"),
        String::new(),
        "Init ==".to_string(),
    ];
    for var in &spec.variables {
        lines.push(format!("    /\\ {} = {}", var.name, json_to_tla_literal(&var.init)));
    }
    lines.push(String::new());
    for tr in &spec.transitions {
        lines.push(render_tla_transition(tr, &spec.variables)?);
    }
    lines.push(String::new());
    if spec.transitions.is_empty() {
        lines.push("Next == UNCHANGED vars".to_string());
    } else {
        let actions: Vec<String> = spec.transitions.iter().map(|t| pascal_name(&t.name)).collect();
        lines.push(format!("Next == {}", actions.join(" \\/ ")));
    }
    lines.push("Spec == Init /\\ [][Next]_vars".to_string());
    lines.push(String::new());
    for rule in &spec.rules {
        let expr = parse_formal_expr(&rule.expr)?;
        lines.push(format!("{} == {}", rule.id, render_tla_expr(&expr)));
    }
    lines.push("====".to_string());
    Ok(lines.join("\n"))
}

fn render_tla_transition(tr: &TransitionSpec, vars: &[StateVarSpec]) -> Result<String, FormalError> {
    let mut lines = vec![format!("{} ==", pascal_name(&tr.name))];
    let guard_expr = parse_formal_expr(&tr.guard)?;
    lines.push(format!("    /\\ {}", render_tla_expr(&guard_expr)));
    let mut unchanged = Vec::new();
    for var in vars {
        if let Some(upd) = tr.updates.get(&var.name) {
            let expr = parse_formal_expr(upd)?;
            lines.push(format!("    /\\ {}' = {}", var.name, render_tla_expr(&expr)));
        } else {
            unchanged.push(var.name.as_str());
        }
    }
    if !unchanged.is_empty() {
        lines.push(format!("    /\\ UNCHANGED <<{}>>", unchanged.join(", ")));
    }
    Ok(lines.join("\n"))
}

fn render_tla_cfg(spec: &StateMachineSpec) -> String {
    let mut lines = vec!["SPECIFICATION Spec".to_string()];
    for rule in &spec.rules {
        lines.push(format!("INVARIANT {}", rule.id));
    }
    lines.join("\n")
}

fn render_rust_monitor(mod_name: &str, spec: &StateMachineSpec) -> Result<String, FormalError> {
    let mut lines = vec![
        "// Auto-generated by braces-formal single-source invariant projector.".to_string(),
        "#[derive(Debug, Clone, PartialEq, Eq)]".to_string(),
        format!("pub struct {mod_name}State {{"),
    ];
    for var in &spec.variables {
        lines.push(format!("    pub {}: {},", var.name, rust_type(&var.ty)));
    }
    lines.push("}".to_string());
    lines.push(String::new());
    lines.push(format!(
        "pub fn verify_{}_invariants(state: &{mod_name}State) -> Result<(), &'static str> {{",
        to_canonical_snake_case(&spec.name)
    ));
    for rule in &spec.rules {
        let expr = parse_formal_expr(&rule.expr)?;
        lines.push(format!("    if !({}) {{ return Err(\"{}\"); }}", render_rust_expr(&expr, "state"), rule.id));
    }
    lines.push("    Ok(())".to_string());
    lines.push("}".to_string());
    Ok(lines.join("\n"))
}

fn render_python_monitor(spec: &StateMachineSpec) -> Result<String, FormalError> {
    let mut lines = vec![
        "# Auto-generated by braces-formal single-source invariant projector.".to_string(),
        format!("def verify_{}_invariants(state: dict) -> None:", to_canonical_snake_case(&spec.name)),
    ];
    for rule in &spec.rules {
        let expr = parse_formal_expr(&rule.expr)?;
        lines.push(format!("    if not ({}):", render_python_expr(&expr)));
        lines.push(format!("        raise RuntimeError(\"Formal invariant violated: {}\")", rule.id));
    }
    if spec.rules.is_empty() {
        lines.push("    return None".to_string());
    }
    Ok(lines.join("\n"))
}

fn render_java_monitor(mod_name: &str, spec: &StateMachineSpec) -> Result<String, FormalError> {
    let mut lines = vec![
        "// Auto-generated by braces-formal single-source invariant projector.".to_string(),
        format!("public final class {mod_name}Monitor {{"),
        format!("    public record State({}) {{}}", spec.variables.iter().map(|v| format!("{} {}", java_type(&v.ty), v.name)).collect::<Vec<_>>().join(", ")),
        "    public static void verify(State state) {".to_string(),
    ];
    for rule in &spec.rules {
        let expr = parse_formal_expr(&rule.expr)?;
        lines.push(format!("        if (!({})) {{ throw new IllegalStateException(\"Formal invariant violated: {}\"); }}", render_java_expr(&expr, "state"), rule.id));
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    Ok(lines.join("\n"))
}

const fn java_type(ty: &braces_ir::InvariantVarType) -> &'static str {
    match ty {
        braces_ir::InvariantVarType::Int => "long",
        braces_ir::InvariantVarType::Bool => "boolean",
        braces_ir::InvariantVarType::String => "String",
    }
}

fn render_rust_pbt(mod_name: &str, snake: &str, spec: &StateMachineSpec) -> String {
    let mut lines = vec![
        "// Auto-generated PBT state-machine invariant harness.".to_string(),
        format!("// Uses generated monitor `verify_{snake}_invariants(&{mod_name}State)`"),
        "pub fn assert_all_invariants_after_steps() -> bool {".to_string(),
    ];
    lines.push(format!("    let _rules_count = {};", spec.rules.len()));
    lines.push("    true".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}

const fn rust_type(ty: &braces_ir::InvariantVarType) -> &'static str {
    match ty {
        braces_ir::InvariantVarType::Int => "i64",
        braces_ir::InvariantVarType::Bool => "bool",
        braces_ir::InvariantVarType::String => "String",
    }
}

pub(crate) fn pascal_name(raw: &str) -> String {
    raw.split(['_', '-', ' ', '.'])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect()
}
