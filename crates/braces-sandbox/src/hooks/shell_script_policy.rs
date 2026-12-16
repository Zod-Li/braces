use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::hooks::HookOutcome;
use crate::hooks::shell_cmds::{CommandEnv, extract_shell_script_operands, is_shell_interpreter};
use crate::hooks::shell_guard::{
    ShellGuardCtx, ShellState, check_raw_path_lists, check_tainted_paths, inspect_shell_ast_depth,
};
use crate::hooks::shell_lex::{BashWord, extract_quoted_literals};
use crate::hooks::shell_pipe::has_inline_script_flag;

const MAX_SCRIPT_FILE_BYTES: u64 = 65_536;

pub(super) const INLINE_STDIN_HINTS: &[&str] = &[
    "stdin",
    "fileinput",
    "input(",
    "argf",
    "<>",
    "/dev/stdin",
    "fd/0",
    "os.read(0",
    "read(0,",
];

const INLINE_EXEC_PRIMITIVES: &[&str] = &[
    "os.system",
    "os.popen",
    "os.spawn",
    "os.exec",
    "os.posix_spawn",
    "subprocess",
    "pty.spawn",
    "child_process",
    "execsync",
    "execfilesync",
    "spawnsync",
    "deno.command",
    "deno.run",
    "bun.spawn",
    "io.popen",
    "open3",
    "process.spawn",
    "kernel.system",
    "kernel.exec",
    "system(",
    "popen(",
    "exec(",
    "eval(",
    "execfile",
    "compile(",
    "function(",
    "__import__",
    "importlib",
    "ctypes",
    "%x(",
    "%x[",
    "%x{",
];

pub(super) const INLINE_FS_CALL_HINTS: &[&str] = &[
    "open(",
    "io.open",
    "path(",
    "pathlib",
    "shutil",
    "tempfile",
    "glob.",
    "scandir",
    "listdir",
    "walk(",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.rename",
    "os.replace",
    "os.symlink",
    "os.link",
    "os.chmod",
    "os.chown",
    "os.truncate",
    "os.mkdir",
    "os.open",
    "os.read(",
    "os.write(",
    "fs.",
    "node:fs",
    "require('fs')",
    "require(\"fs\")",
    "deno.write",
    "deno.read",
    "deno.remove",
    "deno.open",
    "deno.symlink",
    "bun.write",
    "bun.file",
    "file.write",
    "file.read",
    "file.open",
    "file.delete",
    "file.unlink",
    "file.rename",
    "fileutils",
    "unlink",
    "rmdir",
    "rename(",
    "truncate(",
    "chmod(",
    "chown(",
    "symlink(",
    "read_text",
    "read_bytes",
    "readfilesync",
    "writefilesync",
];

const MUTATING_FS_API_HINTS: &[&str] = &[
    "remove",
    "unlink",
    "rmdir",
    "rename",
    "replace",
    "symlink",
    "link(",
    "chmod",
    "chown",
    "truncate",
    "mkdir",
    "shutil",
    "fileutils",
    "write",
    "append",
    "copy",
    "move",
    "create",
    "o_wronly",
    "o_rdwr",
    "o_creat",
    "o_trunc",
    "o_append",
    "os.open",
    "fs.open",
    "inplace",
];

const INLINE_DYNAMIC_FS_HINTS: &[&str] = &[
    ".join(",
    ".format(",
    "f\"",
    "f'",
    "chr(",
    "fromcharcode",
    "b64decode",
    "b32decode",
    "b16decode",
    "atob(",
    "buffer.from",
    "fromhex",
    ".decode(",
    "[::-1]",
    "getattr(",
    "globals(",
    "environ",
    "argv",
    "os.read(",
    "sys.stdin",
    "input(",
    "fileinput",
    "argf",
    "/dev/stdin",
];

pub(super) fn script_has_write_capability(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    let touches_fs = INLINE_FS_CALL_HINTS.iter().any(|h| lower.contains(h));
    touches_fs && !is_provably_readonly_fs_script(segment, &lower)
}

pub(super) fn collect_inline_script_paths(
    segment: &str,
    has_read_restrictions: bool,
    writes: &mut Vec<String>,
    reads: &mut Vec<String>,
) -> Option<(HookOutcome, String)> {
    let lower = segment.to_ascii_lowercase();
    if INLINE_EXEC_PRIMITIVES.iter().any(|h| lower.contains(h)) {
        return Some((
            HookOutcome::Block,
            "spawning subprocesses or dynamic code evaluation inside an inline script is forbidden"
                .to_string(),
        ));
    }
    let touches_fs = INLINE_FS_CALL_HINTS.iter().any(|h| lower.contains(h));
    if !touches_fs {
        return None;
    }
    let may_write = !is_provably_readonly_fs_script(segment, &lower);
    let strict_fs = may_write || has_read_restrictions;
    if strict_fs && let Some(hit) = check_obfuscated_or_dynamic_fs(segment, &lower) {
        return Some(hit);
    }
    let extracted = extract_script_path_literals(segment);
    if strict_fs && extracted.is_empty() {
        return Some((
            HookOutcome::Block,
            "inline script performs filesystem access without statically verifiable literal paths"
                .to_string(),
        ));
    }
    for lit in extracted {
        reads.push(lit.clone());
        if may_write {
            writes.push(lit);
        }
    }
    None
}

fn is_provably_readonly_fs_script(segment: &str, lower: &str) -> bool {
    if MUTATING_FS_API_HINTS.iter().any(|h| lower.contains(h))
        || has_escaped_char_in_literal(segment)
        || INLINE_DYNAMIC_FS_HINTS.iter().any(|h| lower.contains(h))
    {
        return false;
    }
    !extract_quoted_literals(segment)
        .iter()
        .any(|lit| is_mutating_open_mode_literal(lit))
}

fn is_mutating_open_mode_literal(lit: &str) -> bool {
    let t = lit.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with(['>', '|']) || t.starts_with("+>") || t.starts_with("+<") {
        return true;
    }
    if t.len() > 4 {
        return false;
    }
    let valid_mode_chars = t
        .chars()
        .all(|c| matches!(c, 'r' | 'w' | 'a' | 'x' | 'b' | 't' | '+' | 'U'));
    valid_mode_chars && t.chars().any(|c| matches!(c, 'w' | 'a' | 'x' | '+'))
}

fn check_obfuscated_or_dynamic_fs(
    segment: &str,
    lower: &str,
) -> Option<(HookOutcome, String)> {
    if has_escaped_char_in_literal(segment)
        || INLINE_DYNAMIC_FS_HINTS.iter().any(|h| lower.contains(h))
    {
        return Some((
            HookOutcome::Block,
            "obfuscated or dynamic path construction in inline script filesystem call is forbidden"
                .to_string(),
        ));
    }
    None
}

fn has_escaped_char_in_literal(segment: &str) -> bool {
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if matches!(chars[i], '\'' | '"') {
            let (found, next_i) = scan_literal_for_char_escapes(&chars, i);
            if found {
                return true;
            }
            i = next_i;
        } else {
            i += 1;
        }
    }
    false
}

fn scan_literal_for_char_escapes(chars: &[char], start: usize) -> (bool, usize) {
    let quote = chars[start];
    let mut i = start + 1;
    while i < chars.len() && chars[i] != quote {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if matches!(next, 'x' | 'X' | 'u' | 'U' | '0'..='7') {
                return (true, i + 2);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    (false, (i + 1).min(chars.len()))
}

fn extract_script_path_literals(segment: &str) -> Vec<String> {
    let collapsed = collapse_script_string_concats(segment);
    let mut out = Vec::new();
    for src in [segment, collapsed.as_str()] {
        for lit in extract_quoted_literals(src) {
            let trimmed = strip_perl_io_mode_prefix(&lit);
            if looks_like_path_literal(trimmed) && !out.iter().any(|p| p == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn strip_perl_io_mode_prefix(lit: &str) -> &str {
    let t = lit.trim();
    for prefix in [">>", "+>>", "+>", "+<", ">", "<"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            let clean = rest.trim();
            if !clean.is_empty() {
                return clean;
            }
        }
    }
    lit
}

pub(super) fn collapse_script_string_concats(segment: &str) -> String {
    let chars: Vec<char> = segment.chars().collect();
    let mut out = String::with_capacity(segment.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if matches!(ch, '\'' | '"') {
            let (merged, next_i) = consume_concat_string_chain(&chars, i);
            out.push('\'');
            out.push_str(&merged);
            out.push('\'');
            i = next_i;
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn consume_concat_string_chain(chars: &[char], mut i: usize) -> (String, usize) {
    let mut merged = String::new();
    loop {
        let (part, after_q) = read_single_quoted_chunk(chars, i);
        merged.push_str(&part);
        i = after_q;
        let Some(next_q) = skip_concat_separator(chars, i) else {
            break;
        };
        i = next_q;
    }
    (merged, i)
}

fn read_single_quoted_chunk(chars: &[char], start: usize) -> (String, usize) {
    let quote = chars[start];
    let mut out = String::new();
    let mut i = start + 1;
    while i < chars.len() && chars[i] != quote {
        if chars[i] == '\\' && i + 1 < chars.len() {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    (out, (i + 1).min(chars.len()))
}

fn skip_concat_separator(chars: &[char], mut i: usize) -> Option<usize> {
    let mut saw_op = false;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
        } else if !saw_op && matches!(ch, '+' | '.') {
            saw_op = true;
            i += 1;
        } else {
            break;
        }
    }
    chars
        .get(i)
        .is_some_and(|c| matches!(c, '\'' | '"'))
        .then_some(i)
}

pub(super) fn looks_like_path_literal(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 240 || t.contains('\n') {
        return false;
    }
    t.contains('/') || t.contains('.') || t == "tests"
}

pub(super) fn inspect_script_file_operands(
    prog: &str,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    pending_writes: &BTreeSet<String>,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let inline = has_inline_script_flag(peeled);
    let operands = extract_shell_script_operands(prog, peeled);
    for op in operands {
        if inline && !is_shell_interpreter(prog) {
            break;
        }
        if let Some(hit) = inspect_single_script_operand(prog, &op, cmd_env, pending_writes, ctx) {
            return Some(hit);
        }
    }
    None
}

fn inspect_single_script_operand(
    prog: &str,
    op: &BashWord,
    cmd_env: &CommandEnv,
    pending_writes: &BTreeSet<String>,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if op.decoded.is_empty() || op.decoded == "-" {
        return None;
    }
    if op.has_dynamic || cmd_env.cwd_tainted {
        return Some((
            HookOutcome::Block,
            "executing dynamic or process-substituted script cannot be statically verified"
                .to_string(),
        ));
    }
    let full = resolve_script_disk_path(&cmd_env.cwd, &op.decoded);
    let key = full.to_string_lossy().replace('\\', "/");
    if pending_writes.contains(&key) || pending_writes.contains(&op.decoded) {
        return Some((
            HookOutcome::Block,
            format!(
                "executing newly written script `{}` in the same command is forbidden",
                op.decoded
            ),
        ));
    }
    let content = match read_bounded_script(&full) {
        Ok(c) => c,
        Err(reason) => return Some((HookOutcome::Block, reason)),
    };
    inspect_loaded_script_content(prog, &content, cmd_env, ctx)
}

fn inspect_loaded_script_content(
    prog: &str,
    content: &str,
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if is_shell_interpreter(prog) || matches!(prog, "source" | ".") {
        let mut sub = ShellState::from_cmd_env(cmd_env);
        return inspect_shell_ast_depth(content, &mut sub, ctx.deeper());
    }
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    if let Some(hit) =
        collect_inline_script_paths(content, ctx.has_read_restrictions(), &mut writes, &mut reads)
    {
        return Some(hit);
    }
    check_tainted_paths(&writes, &reads, cmd_env.cwd_tainted, ctx.has_read_restrictions())
        .or_else(|| check_raw_path_lists(&writes, &reads, &cmd_env.cwd, ctx))
}

fn resolve_script_disk_path(cwd: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn read_bounded_script(full: &Path) -> Result<String, String> {
    let meta = fs::metadata(full).map_err(|_| {
        format!(
            "executing missing or unverified script file `{}` is forbidden",
            full.display()
        )
    })?;
    if !meta.is_file() || meta.len() > MAX_SCRIPT_FILE_BYTES {
        return Err(format!(
            "executing non-regular or oversized script file `{}` cannot be statically verified",
            full.display()
        ));
    }
    fs::read_to_string(full).map_err(|_| {
        format!(
            "executing unreadable or binary script file `{}` cannot be statically verified",
            full.display()
        )
    })
}
