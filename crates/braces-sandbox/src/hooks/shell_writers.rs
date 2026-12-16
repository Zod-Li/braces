use std::collections::BTreeMap;

use crate::hooks::HookOutcome;
use crate::hooks::shell_cmds::{
    GOVERNANCE_ENV_VARS, extract_flag_val, is_awk_prog, is_grep_like_search_cmd, is_perl_or_ruby,
    is_recursive_reader_cmd, is_regex_first_search_cmd, is_sed_prog,
};
use crate::hooks::shell_glob::expand_brace_alternatives;
use crate::hooks::shell_guard::ShellState;
use crate::hooks::shell_lex::{BashWord, decode_shell_word, extract_quoted_literals};
use crate::hooks::shell_script_policy::{collapse_script_string_concats, looks_like_path_literal};

pub(super) fn push_verified_write_word(
    word: &BashWord,
    writes: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    if word.has_dynamic {
        return Err((
            HookOutcome::Block,
            "dynamic variable expansion in shell write option cannot be statically verified"
                .to_string(),
        ));
    }
    if word.has_unquoted_brace {
        let expanded = expand_brace_alternatives(&word.decoded).map_err(|()| {
            (
                HookOutcome::Block,
                "unverifiable brace expansion in shell write option".to_string(),
            )
        })?;
        writes.extend(expanded);
    } else if !word.decoded.is_empty() {
        writes.push(word.decoded.clone());
    }
    Ok(())
}

pub(super) fn apply_builtin_var_clobbers(
    prog: &str,
    args: &[BashWord],
    state: &mut ShellState,
) -> Option<(HookOutcome, String)> {
    match prog {
        "read" => clobber_read_vars(args, state),
        "mapfile" | "readarray" => clobber_mapfile_vars(args, state),
        "printf" => clobber_printf_v_var(args, state),
        "getopts" => clobber_getopts_vars(args, state),
        _ => None,
    }
}

fn taint_target_var(var: &BashWord, state: &mut ShellState) -> Option<(HookOutcome, String)> {
    if var.has_dynamic {
        state.vars.clear();
        return None;
    }
    let name = var.decoded.split('[').next().unwrap_or(&var.decoded).trim();
    if name.is_empty() {
        return None;
    }
    if GOVERNANCE_ENV_VARS.contains(&name.to_ascii_lowercase().as_str()) {
        return Some((
            HookOutcome::Block,
            format!("overwriting governance environment marker `{name}` is forbidden"),
        ));
    }
    if name == "CDPATH" {
        state.cwd_tainted = true;
    }
    state.vars.remove(name);
    state.dynamic_vars.insert(name.to_string());
    None
}

fn clobber_read_vars(args: &[BashWord], state: &mut ShellState) -> Option<(HookOutcome, String)> {
    let mut i = 0;
    let mut found_any = false;
    while i < args.len() {
        if args[i].decoded == "--" {
            i += 1;
            break;
        }
        let step = match step_read_flag(args, i, state, &mut found_any) {
            Ok(Some(step)) => step,
            Ok(None) => break,
            Err(hit) => return Some(hit),
        };
        i += step;
    }
    for w in &args[i..] {
        found_any = true;
        if let Some(hit) = taint_target_var(w, state) {
            return Some(hit);
        }
    }
    if !found_any {
        state.vars.remove("REPLY");
        state.dynamic_vars.insert("REPLY".to_string());
    }
    None
}

fn step_read_flag(
    args: &[BashWord],
    i: usize,
    state: &mut ShellState,
    found_any: &mut bool,
) -> Result<Option<usize>, (HookOutcome, String)> {
    let t = args[i].decoded.as_str();
    if t == "-a" {
        if let Some(arr) = args.get(i + 1) {
            *found_any = true;
            if let Some(hit) = taint_target_var(arr, state) {
                return Err(hit);
            }
        }
        return Ok(Some(2));
    }
    if matches!(t, "-u" | "-d" | "-n" | "-N" | "-p" | "-t" | "-i") {
        return Ok(Some(2));
    }
    Ok(t.starts_with('-').then_some(1))
}

fn clobber_mapfile_vars(args: &[BashWord], state: &mut ShellState) -> Option<(HookOutcome, String)> {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].decoded.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if matches!(t, "-d" | "-n" | "-O" | "-s" | "-u" | "-C" | "-c") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    if let Some(w) = args.get(i) {
        return taint_target_var(w, state);
    }
    state.vars.remove("MAPFILE");
    state.dynamic_vars.insert("MAPFILE".to_string());
    None
}

fn clobber_printf_v_var(args: &[BashWord], state: &mut ShellState) -> Option<(HookOutcome, String)> {
    if let Some((var, _)) = extract_flag_val(args, 0, &["-v"], &["-v"]) {
        return taint_target_var(&var, state);
    }
    None
}

fn clobber_getopts_vars(args: &[BashWord], state: &mut ShellState) -> Option<(HookOutcome, String)> {
    state.vars.remove("OPTARG");
    state.dynamic_vars.insert("OPTARG".to_string());
    if let Some(w) = args.get(1) {
        return taint_target_var(w, state);
    }
    None
}

pub(super) fn has_explicit_sed_script_flag(words: &[BashWord]) -> bool {
    for w in words.iter().skip(1) {
        let t = w.decoded.as_str();
        if t == "--" {
            break;
        }
        if matches!(t, "-e" | "--expression" | "-f" | "--file")
            || t.starts_with("-e")
            || t.starts_with("-f")
            || t.starts_with("--expression=")
            || t.starts_with("--file=")
        {
            return true;
        }
    }
    false
}

const GREP_VALUE_OPTS: &[&str] = &[
    "-A", "--after-context", "-B", "--before-context", "-C", "--context", "-m", "--max-count",
    "-d", "--max-depth", "--maxdepth", "-g", "--glob", "--iglob", "-t", "--type", "-T",
    "--type-not", "--type-add", "-j", "--threads", "-M", "--max-columns", "-E", "--encoding",
    "--color", "--colour", "--colors", "--path-separator", "--context-separator",
    "--field-match-separator", "--field-context-separator", "--dfa-size-limit",
    "--regex-size-limit", "--max-filesize", "--binary-files", "--devices", "--directories",
    "--include", "--exclude", "--exclude-dir", "--pre-glob",
];

const FD_VALUE_OPTS: &[&str] = &[
    "-e", "--extension", "-E", "--exclude", "-t", "--type", "-d", "--max-depth", "--maxdepth",
    "--min-depth", "-S", "--size", "--changed-within", "--changed-before", "-o", "--owner", "-j",
    "--threads", "-c", "--color", "--path-separator", "--max-results",
];

fn consume_special_opt(
    prog: &str,
    words: &[BashWord],
    i: usize,
    st: &mut PositionalScanState<'_>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    if is_sed_prog(prog) {
        return consume_sed_opt(words, i, st.writes, st.reads);
    }
    if is_perl_or_ruby(prog) && is_perl_ruby_script_flag(&words[i].decoded) {
        return Ok(Some(2));
    }
    if prog == "curl" {
        return consume_curl_opt(words, i, st.writes);
    }
    if prog == "wget" {
        return consume_wget_opt(words, i, st.writes);
    }
    if matches!(prog, "sort" | "patch") {
        return consume_sort_opt(words, i, st.writes);
    }
    if is_awk_prog(prog) {
        return consume_awk_opt(words, i, st.reads);
    }
    if is_grep_like_search_cmd(prog, words) {
        return consume_grep_opt(words, i, st.reads);
    }
    if matches!(prog, "fd" | "fdfind") {
        return consume_fd_opt(words, i, st);
    }
    Ok(None)
}

fn consume_grep_opt(
    words: &[BashWord],
    i: usize,
    reads: &mut Vec<String>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    let t = words[i].decoded.as_str();
    if t == "--pre" || t.starts_with("--pre=") {
        return Err((
            HookOutcome::Block,
            "preprocessor execution via `--pre` cannot be statically verified".to_string(),
        ));
    }
    if let Some((_, step)) =
        extract_flag_val(words, i, &["-e", "--regexp"], &["-e", "--regexp="])
    {
        return Ok(Some(step));
    }
    if let Some((file, step)) = extract_flag_val(
        words,
        i,
        &["-f", "--file", "--exclude-from", "--ignore-file"],
        &["-f", "--file=", "--exclude-from=", "--ignore-file="],
    ) {
        reads.push(file.decoded);
        return Ok(Some(step));
    }
    if let Some((_, step)) = extract_flag_val(words, i, GREP_VALUE_OPTS, &[]) {
        return Ok(Some(step));
    }
    Ok(None)
}

fn consume_fd_opt(
    words: &[BashWord],
    i: usize,
    st: &mut PositionalScanState<'_>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    let t = words[i].decoded.as_str();
    if matches!(t, "-x" | "-X" | "--exec" | "--exec-batch")
        || t.starts_with("--exec=")
        || t.starts_with("--exec-batch=")
    {
        return Err((
            HookOutcome::Block,
            "arbitrary command execution via `fd --exec` cannot be statically verified".to_string(),
        ));
    }
    if let Some((dir, step)) = extract_flag_val(
        words,
        i,
        &["--search-path", "--base-directory", "-C"],
        &["--search-path=", "--base-directory="],
    ) {
        st.seen_target_paths += 1;
        st.reads.push(dir.decoded);
        return Ok(Some(step));
    }
    if let Some((file, step)) =
        extract_flag_val(words, i, &["--ignore-file"], &["--ignore-file="])
    {
        st.reads.push(file.decoded);
        return Ok(Some(step));
    }
    if let Some((_, step)) = extract_flag_val(words, i, FD_VALUE_OPTS, &[]) {
        return Ok(Some(step));
    }
    Ok(None)
}

fn is_perl_ruby_script_flag(flag: &str) -> bool {
    flag.starts_with('-')
        && !flag.starts_with("--")
        && flag.len() >= 2
        && flag.ends_with(['e', 'E'])
}

fn consume_sed_opt(
    words: &[BashWord],
    i: usize,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    if let Some((expr, step)) =
        extract_flag_val(words, i, &["-e", "--expression"], &["-e", "--expression="])
    {
        extract_sed_script_io(&expr, writes, reads)?;
        return Ok(Some(step));
    }
    if let Some((file, step)) =
        extract_flag_val(words, i, &["-f", "--file"], &["-f", "--file="])
    {
        if file.has_dynamic {
            return Err((
                HookOutcome::Block,
                "dynamic expansion in `sed -f` script file cannot be statically verified"
                    .to_string(),
            ));
        }
        reads.push(file.decoded);
        return Ok(Some(step));
    }
    Ok(None)
}

fn consume_curl_opt(
    words: &[BashWord],
    i: usize,
    writes: &mut Vec<String>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    if let Some((file, step)) = extract_flag_val(
        words,
        i,
        &["-o", "--output", "-D", "--dump-header", "-c", "--cookie-jar"],
        &["-o", "--output=", "-D", "--dump-header=", "-c", "--cookie-jar="],
    ) {
        push_verified_write_word(&file, writes)?;
        return Ok(Some(step));
    }
    if matches!(words[i].decoded.as_str(), "-O" | "--remote-name") {
        writes.push(".".to_string());
        return Ok(Some(1));
    }
    Ok(None)
}

fn consume_wget_opt(
    words: &[BashWord],
    i: usize,
    writes: &mut Vec<String>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    if let Some((file, step)) = extract_flag_val(
        words,
        i,
        &["-O", "--output-document", "-o", "--output-file", "-P", "--directory-prefix"],
        &["-O", "--output-document=", "-o", "--output-file=", "-P", "--directory-prefix="],
    ) {
        push_verified_write_word(&file, writes)?;
        return Ok(Some(step));
    }
    Ok(None)
}

fn consume_sort_opt(
    words: &[BashWord],
    i: usize,
    writes: &mut Vec<String>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    if let Some((file, step)) = extract_flag_val(words, i, &["-o", "--output"], &["-o", "--output="])
    {
        push_verified_write_word(&file, writes)?;
        return Ok(Some(step));
    }
    Ok(None)
}

fn consume_awk_opt(
    words: &[BashWord],
    i: usize,
    reads: &mut Vec<String>,
) -> Result<Option<usize>, (HookOutcome, String)> {
    if let Some((_, step)) = extract_flag_val(words, i, &["-v", "--assign"], &["-v", "--assign="]) {
        return Ok(Some(step));
    }
    if let Some((file, step)) = extract_flag_val(words, i, &["-f", "--file"], &["-f", "--file="]) {
        if file.has_dynamic {
            return Err((
                HookOutcome::Block,
                "dynamic expansion in `awk -f` script file cannot be statically verified"
                    .to_string(),
            ));
        }
        reads.push(file.decoded);
        return Ok(Some(step));
    }
    Ok(None)
}

pub(super) fn extract_sed_script_io(
    script_word: &BashWord,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    if script_word.has_dynamic && script_word.decoded.contains(['w', 'W', 'e', 'r', 'R']) {
        return Err((
            HookOutcome::Block,
            "dynamic expansion in `sed` script with I/O or exec command cannot be statically verified"
                .to_string(),
        ));
    }
    for stmt in script_word.decoded.split([';', '\n', '{', '}']) {
        inspect_sed_stmt(stmt, writes, reads)?;
    }
    Ok(())
}

fn inspect_sed_stmt(
    stmt: &str,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    let cmd = strip_sed_address_prefix(stmt.trim());
    if cmd.is_empty() {
        return Ok(());
    }
    if cmd == "e" || cmd.starts_with("e ") || sed_subst_has_exec_flag(cmd) {
        return Err((
            HookOutcome::Block,
            "GNU `sed` shell command execution (`e`) is forbidden".to_string(),
        ));
    }
    if let Some(sub_target) = extract_sed_subst_write_flag(cmd) {
        writes.push(decode_shell_word(&sub_target));
        return Ok(());
    }
    if let Some(rest) = cmd.strip_prefix(['w', 'W']) {
        let target = rest.trim();
        if !target.is_empty() {
            writes.push(decode_shell_word(target));
        }
    } else if let Some(rest) = cmd.strip_prefix(['r', 'R']) {
        let target = rest.trim();
        if !target.is_empty() {
            reads.push(decode_shell_word(target));
        }
    }
    Ok(())
}

fn strip_sed_address_prefix(mut s: &str) -> &str {
    loop {
        let next = s.trim_start_matches(|c: char| {
            c.is_ascii_digit() || matches!(c, ',' | '$' | '!' | '{' | '}' | ' ' | '\t')
        });
        if let Some(after_slash) = next.strip_prefix('/')
            && let Some(end_idx) = find_unescaped_char(after_slash, '/')
        {
            s = &after_slash[end_idx + 1..];
            continue;
        }
        return next;
    }
}

fn extract_sed_subst_flags(cmd: &str) -> Option<&str> {
    let rest = cmd.strip_prefix('s')?;
    let delim = rest.chars().next()?;
    if delim.is_ascii_alphanumeric() || delim.is_whitespace() {
        return None;
    }
    let after_d1 = &rest[delim.len_utf8()..];
    let idx2 = find_unescaped_char(after_d1, delim)?;
    let after_d2 = &after_d1[idx2 + delim.len_utf8()..];
    let idx3 = find_unescaped_char(after_d2, delim)?;
    Some(&after_d2[idx3 + delim.len_utf8()..])
}

fn sed_subst_has_exec_flag(cmd: &str) -> bool {
    let Some(flags) = extract_sed_subst_flags(cmd) else {
        return false;
    };
    let before_w = flags.split(['w', 'W']).next().unwrap_or(flags);
    before_w.contains('e')
}

fn extract_sed_subst_write_flag(cmd: &str) -> Option<String> {
    let flags = extract_sed_subst_flags(cmd)?;
    let w_pos = flags.find(['w', 'W'])?;
    let target = flags[w_pos + 1..].trim();
    (!target.is_empty()).then(|| target.to_string())
}

fn find_unescaped_char(s: &str, needle: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == needle {
            return Some(idx);
        }
    }
    None
}

pub(super) fn collect_awk_inline_io(
    peeled: &[BashWord],
    has_read_restrict: bool,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    let awk_vars = collect_awk_vars(peeled);
    for w in peeled.iter().skip(1) {
        let lower = w.decoded.to_ascii_lowercase();
        if lower.contains("system(") || has_awk_unquoted_single_pipe(&w.decoded) {
            return Err((
                HookOutcome::Block,
                "`awk` subprocess execution (`system(...)` or command pipe `|`) is forbidden"
                    .to_string(),
            ));
        }
        inspect_awk_print_redirects(w, &awk_vars, writes)?;
        inspect_awk_getline_reads(w, &awk_vars, has_read_restrict, reads)?;
    }
    Ok(())
}

fn has_awk_unquoted_single_pipe(script: &str) -> bool {
    let chars: Vec<char> = script.chars().collect();
    let mut in_quote = false;
    let mut escaped = false;
    for (i, &ch) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote {
            escaped = true;
        } else if ch == '"' {
            in_quote = !in_quote;
        } else if !in_quote && is_isolated_pipe(&chars, i) {
            return true;
        }
    }
    false
}

fn is_isolated_pipe(chars: &[char], i: usize) -> bool {
    chars[i] == '|'
        && (i == 0 || chars[i - 1] != '|')
        && chars.get(i + 1) != Some(&'|')
}

fn collect_awk_vars(peeled: &[BashWord]) -> BTreeMap<String, BashWord> {
    let mut vars = BTreeMap::new();
    let mut i = 1;
    while i < peeled.len() {
        if let Some((assign, step)) =
            extract_flag_val(peeled, i, &["-v", "--assign"], &["-v", "--assign="])
        {
            if let Some((k, v)) = assign.decoded.split_once('=') {
                vars.insert(
                    k.trim().to_string(),
                    BashWord {
                        decoded: v.to_string(),
                        has_dynamic: assign.has_dynamic,
                        has_unquoted_brace: false,
                    },
                );
            }
            i += step;
            continue;
        }
        i += 1;
    }
    vars
}

fn inspect_awk_print_redirects(
    word: &BashWord,
    awk_vars: &BTreeMap<String, BashWord>,
    writes: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    let script = word.decoded.as_str();
    let lower = script.to_ascii_lowercase();
    if !(lower.contains("print") && script.contains('>')) {
        return Ok(());
    }
    if word.has_dynamic {
        return Err((
            HookOutcome::Block,
            "dynamic expansion in `awk` output redirection cannot be statically verified"
                .to_string(),
        ));
    }
    let collapsed = collapse_script_string_concats(script);
    for lit in extract_quoted_literals(&collapsed) {
        if looks_like_path_literal(&lit) {
            writes.push(lit);
        }
    }
    for stmt in script.split([';', '\n', '{', '}']) {
        inspect_awk_stmt_redirect(stmt, awk_vars, writes)?;
    }
    Ok(())
}

fn inspect_awk_stmt_redirect(
    stmt: &str,
    awk_vars: &BTreeMap<String, BashWord>,
    writes: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    let lower = stmt.to_ascii_lowercase();
    let Some(print_pos) = lower.find("print") else {
        return Ok(());
    };
    let tail = &stmt[print_pos + 5..];
    let Some(gt_pos) = find_unquoted_char(tail, '>') else {
        return Ok(());
    };
    let after = tail[gt_pos + 1..].trim_start_matches('>').trim();
    resolve_awk_io_target(after, awk_vars, writes, true)
}

fn inspect_awk_getline_reads(
    word: &BashWord,
    awk_vars: &BTreeMap<String, BashWord>,
    has_read_restrict: bool,
    reads: &mut Vec<String>,
) -> Result<(), (HookOutcome, String)> {
    let script = word.decoded.as_str();
    if !(script.to_ascii_lowercase().contains("getline") && script.contains('<')) {
        return Ok(());
    }
    for stmt in script.split([';', '\n', '{', '}']) {
        let lower = stmt.to_ascii_lowercase();
        let Some(gl_pos) = lower.find("getline") else {
            continue;
        };
        let tail = &stmt[gl_pos + 7..];
        let Some(lt_pos) = find_unquoted_char(tail, '<') else {
            continue;
        };
        let after = tail[lt_pos + 1..].trim();
        resolve_awk_io_target(after, awk_vars, reads, has_read_restrict)?;
    }
    Ok(())
}

fn resolve_awk_io_target(
    after: &str,
    awk_vars: &BTreeMap<String, BashWord>,
    targets: &mut Vec<String>,
    strict_fail_closed: bool,
) -> Result<(), (HookOutcome, String)> {
    if after.is_empty() {
        return Ok(());
    }
    if let Some(joined_lit) = parse_pure_awk_string_concat(after) {
        targets.push(joined_lit);
        return Ok(());
    }
    let ident: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if !ident.is_empty()
        && after[ident.len()..].trim().is_empty()
        && let Some(val) = awk_vars.get(&ident)
    {
        return if strict_fail_closed {
            push_verified_write_word(val, targets)
        } else {
            targets.push(val.decoded.clone());
            Ok(())
        };
    }
    if strict_fail_closed {
        return Err((
            HookOutcome::Block,
            "unverifiable dynamic `awk` I/O redirection target is forbidden".to_string(),
        ));
    }
    Ok(())
}

fn parse_pure_awk_string_concat(expr: &str) -> Option<String> {
    let chars: Vec<char> = expr.trim().chars().collect();
    if chars.first() != Some(&'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        i = consume_awk_dquote_chunk(&chars, i, &mut out)?;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn consume_awk_dquote_chunk(chars: &[char], start: usize, out: &mut String) -> Option<usize> {
    if chars.get(start) != Some(&'"') {
        return None;
    }
    let mut i = start + 1;
    while i < chars.len() && chars[i] != '"' {
        if chars[i] == '\\' {
            let next = *chars.get(i + 1)?;
            if matches!(next, 'x' | 'X' | 'u' | 'U' | '0'..='7') {
                return None;
            }
            out.push(next);
            i += 2;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    (i < chars.len()).then_some(i + 1)
}

fn find_unquoted_char(s: &str, needle: char) -> Option<usize> {
    let mut in_quote = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quote {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quote = !in_quote;
            continue;
        }
        if !in_quote && ch == needle {
            return Some(idx);
        }
    }
    None
}

pub(super) struct PositionalScanCtx<'a> {
    pub prog: &'a str,
    pub mutating_cmd: bool,
    pub enforce_read_dynamic: bool,
}

struct PositionalScanState<'a> {
    need_sed_script: bool,
    skip_regex_positional: bool,
    past_double_dash: bool,
    seen_target_paths: usize,
    writes: &'a mut Vec<String>,
    reads: &'a mut Vec<String>,
}

pub(super) fn collect_positional_paths(
    peeled: &[BashWord],
    scan_ctx: &PositionalScanCtx<'_>,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Option<(HookOutcome, String)> {
    let mut scan_state = PositionalScanState {
        need_sed_script: is_sed_prog(scan_ctx.prog) && !has_explicit_sed_script_flag(peeled),
        skip_regex_positional: is_regex_first_search_cmd(scan_ctx.prog, peeled),
        past_double_dash: false,
        seen_target_paths: 0,
        writes,
        reads,
    };
    let mut i = if scan_ctx.prog == "git" && is_grep_like_search_cmd(scan_ctx.prog, peeled) {
        2
    } else {
        1
    };
    while i < peeled.len() {
        match step_positional_word(peeled, i, scan_ctx, &mut scan_state) {
            Ok(step) => i += step,
            Err(hit) => return Some(hit),
        }
    }
    if scan_state.seen_target_paths == 0 && is_recursive_reader_cmd(scan_ctx.prog, peeled) {
        scan_state.reads.push(".".to_string());
    }
    None
}

fn step_positional_word(
    peeled: &[BashWord],
    i: usize,
    scan_ctx: &PositionalScanCtx<'_>,
    st: &mut PositionalScanState<'_>,
) -> Result<usize, (HookOutcome, String)> {
    let w = &peeled[i];
    if !st.past_double_dash && w.decoded == "--" {
        st.past_double_dash = true;
        return Ok(1);
    }
    if !st.past_double_dash
        && let Some(step) = consume_special_opt(scan_ctx.prog, peeled, i, st)?
    {
        return Ok(step);
    }
    if let Some(dd_res) =
        try_consume_dd_operand(w, scan_ctx.enforce_read_dynamic, st.writes, st.reads)
    {
        dd_res?;
        return Ok(1);
    }
    let is_pos = st.past_double_dash || is_positional_word(&w.decoded);
    if !is_pos {
        return Ok(1);
    }
    if st.need_sed_script {
        extract_sed_script_io(w, st.writes, st.reads)?;
        st.need_sed_script = false;
        return Ok(1);
    }
    if st.skip_regex_positional {
        st.skip_regex_positional = false;
        return Ok(1);
    }
    record_positional_target(w, scan_ctx, st)?;
    Ok(1)
}

fn record_positional_target(
    w: &BashWord,
    scan_ctx: &PositionalScanCtx<'_>,
    st: &mut PositionalScanState<'_>,
) -> Result<(), (HookOutcome, String)> {
    st.seen_target_paths += 1;
    if scan_ctx.prog == "git"
        && let Some((_, tail)) = w.decoded.rsplit_once(':')
        && !tail.is_empty()
    {
        st.reads.push(tail.to_string());
    }
    if let Some(hit) = push_arg_word(w, scan_ctx, st.writes, st.reads) {
        return Err(hit);
    }
    Ok(())
}

fn try_consume_dd_operand(
    w: &BashWord,
    enforce_read_dynamic: bool,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Option<Result<(), (HookOutcome, String)>> {
    if let Some(of_path) = w.decoded.strip_prefix("of=") {
        if w.has_dynamic {
            return Some(Err((
                HookOutcome::Block,
                "dynamic variable expansion in `dd of=` output target cannot be statically verified"
                    .to_string(),
            )));
        }
        writes.push(decode_shell_word(of_path));
        return Some(Ok(()));
    }
    if let Some(if_path) = w.decoded.strip_prefix("if=") {
        if w.has_dynamic && enforce_read_dynamic {
            return Some(Err((
                HookOutcome::Block,
                "dynamic variable expansion in `dd if=` read source cannot be statically verified under blind isolation"
                    .to_string(),
            )));
        }
        reads.push(decode_shell_word(if_path));
        return Some(Ok(()));
    }
    None
}

fn is_positional_word(decoded: &str) -> bool {
    !decoded.is_empty() && !decoded.starts_with('-')
}

fn push_arg_word(
    w: &BashWord,
    scan_ctx: &PositionalScanCtx<'_>,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Option<(HookOutcome, String)> {
    if w.decoded.is_empty() {
        return None;
    }
    if let Some(hit) = validate_arg_word_dynamic(w, scan_ctx) {
        return Some(hit);
    }
    let strict = scan_ctx.mutating_cmd || scan_ctx.enforce_read_dynamic;
    let expanded = match expand_arg_braces(w, strict) {
        Ok(list) => list,
        Err(hit) => return Some(hit),
    };
    for item in expanded {
        if scan_ctx.mutating_cmd {
            writes.push(item.clone());
        }
        reads.push(item);
    }
    None
}

fn validate_arg_word_dynamic(
    w: &BashWord,
    scan_ctx: &PositionalScanCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if !w.has_dynamic {
        return None;
    }
    if scan_ctx.mutating_cmd {
        return Some((
            HookOutcome::Block,
            "dynamic variable expansion in mutating shell command argument cannot be statically verified"
                .to_string(),
        ));
    }
    if scan_ctx.enforce_read_dynamic {
        return Some((
            HookOutcome::Block,
            format!(
                "dynamic variable expansion in `{}` argument cannot be statically verified under blind isolation",
                scan_ctx.prog
            ),
        ));
    }
    None
}

fn expand_arg_braces(
    w: &BashWord,
    strict_fail_closed: bool,
) -> Result<Vec<String>, (HookOutcome, String)> {
    if !w.has_unquoted_brace {
        return Ok(vec![w.decoded.clone()]);
    }
    match expand_brace_alternatives(&w.decoded) {
        Ok(list) => Ok(list),
        Err(()) if strict_fail_closed => Err((
            HookOutcome::Block,
            "unverifiable brace expansion in protected shell command argument".to_string(),
        )),
        Err(()) => Ok(vec![w.decoded.clone()]),
    }
}
