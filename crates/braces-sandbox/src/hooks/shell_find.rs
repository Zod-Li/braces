use crate::hooks::HookOutcome;
use crate::hooks::shell_cmds::CommandEnv;
use crate::hooks::shell_guard::{
    ShellGuardCtx, ShellState, check_raw_path_lists, check_read_raw_list_with_mode,
    check_tainted_paths, inspect_shell_ast_depth,
};
use crate::hooks::shell_lex::BashWord;

pub(super) fn inspect_find_command(
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let (roots, pred_start) = parse_find_roots(&peeled[1..]);
    let preds = &peeled[1 + pred_start..];
    let probes = collect_find_probes(&roots, preds);
    if let Some(hit) = check_find_write_actions(preds, &probes, cmd_env, ctx) {
        return Some(hit);
    }
    if let Some(hit) = check_read_raw_list_with_mode(&probes, &cmd_env.cwd, true, ctx) {
        return Some(hit);
    }
    inspect_find_execs(preds, &probes, cmd_env, ctx)
}

fn parse_find_roots(args: &[BashWord]) -> (Vec<String>, usize) {
    let mut roots = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let t = args[i].decoded.as_str();
        if t.starts_with('-') || matches!(t, "(" | "!" | ",") {
            break;
        }
        if !t.is_empty() {
            roots.push(t.to_string());
        }
        i += 1;
    }
    if roots.is_empty() {
        roots.push(".".to_string());
    }
    (roots, i)
}

fn collect_find_probes(roots: &[String], preds: &[BashWord]) -> Vec<String> {
    let mut probes = roots.to_vec();
    let mut i = 0;
    while i < preds.len() {
        let flag = preds[i].decoded.as_str();
        let Some(pat_word) = preds.get(i + 1) else {
            break;
        };
        if matches!(flag, "-name" | "-iname") {
            let pat = pat_word.decoded.replace(['*', '?'], "__braces_wild__");
            for root in roots {
                probes.push(format!("{}/{pat}", root.trim_end_matches('/')));
            }
            probes.push(pat);
            i += 2;
            continue;
        }
        if matches!(flag, "-path" | "-ipath" | "-wholename" | "-iwholename") {
            probes.push(pat_word.decoded.replace(['*', '?'], "__braces_wild__"));
            i += 2;
            continue;
        }
        i += 1;
    }
    probes
}

fn check_find_write_actions(
    preds: &[BashWord],
    probes: &[String],
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let mut writes = Vec::new();
    let mut i = 0;
    while i < preds.len() {
        let flag = preds[i].decoded.as_str();
        if flag == "-delete" {
            writes.extend(probes.iter().cloned());
        } else if matches!(flag, "-fprint" | "-fprint0" | "-fls" | "-fprintf")
            && let Some(target) = preds.get(i + 1)
        {
            writes.push(target.decoded.clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    check_tainted_paths(&writes, &[], cmd_env.cwd_tainted, false)
        .or_else(|| check_raw_path_lists(&writes, &[], &cmd_env.cwd, ctx))
}

fn inspect_find_execs(
    preds: &[BashWord],
    probes: &[String],
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let mut i = 0;
    while i < preds.len() {
        let flag = preds[i].decoded.as_str();
        if !matches!(flag, "-exec" | "-execdir" | "-ok" | "-okdir") {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < preds.len() && !matches!(preds[end].decoded.as_str(), ";" | "+") {
            end += 1;
        }
        let template = preds[start..end]
            .iter()
            .map(|w| w.decoded.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        for probe in probes {
            let expanded = template.replace("{}", probe);
            let mut sub = ShellState::from_cmd_env(cmd_env);
            if let Some(hit) = inspect_shell_ast_depth(&expanded, &mut sub, ctx.deeper()) {
                return Some(hit);
            }
        }
        i = (end + 1).min(preds.len());
    }
    None
}
