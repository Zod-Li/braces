use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use ast_grep_core::tree_sitter::LanguageExt;
use braces_ir::{
    BracesManifest, IgnoreMatcher, Principal, normalize_workspace_rel, read_bounded_regular_file,
};
use braces_syntax::{BracesLang, CodemodApplyReport, CodemodRejection, is_test_path};
use serde_json::{Value, json};

use crate::cli_args::OutputFormat;
use crate::commands::codemod_verify::{
    collect_control_plane_globs, has_symlink_component, next_temp_seq, print_codemod_report,
    resolve_cli_sandbox_role, should_include_tests_for_codemod, validate_spec_path_inside_repo,
};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_INDETERMINATE, EXIT_OK};

const LSP_MSG_MAX_BYTES: usize = 16 * 1024 * 1024;
const LSP_MAX_HEADER_LINES: usize = 64;
const LSP_MAX_HEADER_LINE_BYTES: usize = 8192;
const LSP_TIMEOUT: Duration = Duration::from_secs(60);

/// Arguments for `braces codemod rename`.
pub(crate) struct LspRenameArgs<'a> {
    pub file: &'a Path,
    pub line: u32,
    pub col: u32,
    pub new_name: &'a str,
    pub server: Option<&'a str>,
    pub format: OutputFormat,
}

#[derive(Debug)]
struct TextEditOp {
    start_line: u32,
    start_utf16: u32,
    end_line: u32,
    end_utf16: u32,
    new_text: String,
}

enum RenameOutcome {
    Applied(CodemodApplyReport),
    Unavailable(String),
    Failed(String),
}

struct LspSession {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<Value, String>>,
    next_id: i64,
}

impl Drop for LspSession {
    fn drop(&mut self) {
        #[cfg(unix)]
        kill_process_group(self.child.id());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    if let Ok(pgid) = i32::try_from(pid)
        && pgid > 0
    {
        let _ = Command::new("/bin/kill")
            .args(["-KILL", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub(crate) fn cmd_codemod_rename(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &LspRenameArgs<'_>,
) -> u8 {
    match execute_lsp_rename(repo_root, manifest, args) {
        RenameOutcome::Applied(report) => {
            print_codemod_report(&report, args.format);
            if report.rejected.is_empty() {
                EXIT_OK
            } else {
                EXIT_GATE_VIOLATION
            }
        }
        RenameOutcome::Unavailable(msg) => {
            eprintln!("[braces codemod rename] indeterminate: {msg}");
            EXIT_INDETERMINATE
        }
        RenameOutcome::Failed(msg) => {
            eprintln!("[braces codemod rename] {msg}");
            EXIT_ERROR
        }
    }
}

fn execute_lsp_rename(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &LspRenameArgs<'_>,
) -> RenameOutcome {
    let (role, repo_canon, target_path) = match validate_rename_context(repo_root, args) {
        Ok(v) => v,
        Err(e) => return RenameOutcome::Failed(e),
    };
    let mut session = match open_lsp_session(&target_path, args.server, &repo_canon) {
        Ok(s) => s,
        Err(e) => return RenameOutcome::Unavailable(e),
    };
    let (workspace_edit, opened_hashes) =
        match run_lsp_rename_protocol(&mut session, &repo_canon, &target_path, args) {
            Ok(res) => res,
            Err(e) => return RenameOutcome::Failed(e),
        };
    session.shutdown();
    match apply_workspace_edit(&repo_canon, manifest, role, &workspace_edit, &opened_hashes) {
        Ok(report) => RenameOutcome::Applied(report),
        Err(e) => RenameOutcome::Failed(e),
    }
}

fn validate_rename_context(
    repo_root: &Path,
    args: &LspRenameArgs<'_>,
) -> Result<(Option<Principal>, PathBuf, PathBuf), String> {
    let role = resolve_cli_sandbox_role()?;
    if role == Some(Principal::BlindTester) {
        return Err("codemod rename is denied under `blind-tdd` role".to_string());
    }
    if args.line == 0 || args.col == 0 || args.new_name.trim().is_empty() {
        return Err(
            "line and col must be 1-based positive integers and --new-name must be non-empty"
                .to_string(),
        );
    }
    let repo_canon =
        fs::canonicalize(repo_root).map_err(|e| format!("canonicalize repo root: {e}"))?;
    let target_path = validate_spec_path_inside_repo(&repo_canon, args.file)?;
    Ok((role, repo_canon, target_path))
}

fn open_lsp_session(
    target_path: &Path,
    server: Option<&str>,
    repo_canon: &Path,
) -> Result<LspSession, String> {
    let (prog, server_args) = resolve_lsp_command(target_path, server).ok_or_else(|| {
        format!(
            "no LSP server configured or installed for `{}`",
            target_path.display()
        )
    })?;
    LspSession::spawn(&prog, &server_args, repo_canon)
}

fn resolve_lsp_command(target_path: &Path, explicit: Option<&str>) -> Option<(String, Vec<String>)> {
    if let Some(raw) = explicit {
        let mut parts = raw.split_whitespace();
        let prog = parts.next()?.to_string();
        if !binary_available(&prog) {
            return None;
        }
        return Some((prog, parts.map(ToString::to_string).collect()));
    }
    let candidates: &[(&str, &[&str])] = match BracesLang::from_extension(target_path) {
        Some(BracesLang::Rust) => &[("rust-analyzer", &[])],
        Some(BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript) => {
            &[("typescript-language-server", &["--stdio"])]
        }
        Some(BracesLang::Python) => &[
            ("basedpyright-langserver", &["--stdio"]),
            ("pyright-langserver", &["--stdio"]),
        ],
        Some(BracesLang::Go) => &[("gopls", &[])],
        _ => return None,
    };
    for (prog, args) in candidates {
        if binary_available(prog) {
            return Some(((*prog).to_string(), args.iter().map(|s| (*s).to_string()).collect()));
        }
    }
    None
}

fn binary_available(prog: &str) -> bool {
    let p = Path::new(prog);
    if p.is_absolute() || prog.contains('/') {
        return is_executable_file(p);
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(prog)))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

impl LspSession {
    fn spawn(prog: &str, args: &[String], repo_canon: &Path) -> Result<Self, String> {
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .current_dir(repo_canon)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch LSP server `{prog}`: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "LSP stdin pipe unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "LSP stdout pipe unavailable".to_string())?;
        let (tx, rx) = mpsc::sync_channel(256);
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_lsp_message(&mut reader) {
                    Ok(Some(msg)) => {
                        if tx.send(Ok(msg)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            rx,
            next_id: 1,
        })
    }

    fn send_json(&mut self, value: &Value) -> Result<(), String> {
        let body = serde_json::to_vec(value).map_err(|e| format!("LSP encode failed: {e}"))?;
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        self.stdin
            .write_all(header.as_bytes())
            .and_then(|()| self.stdin.write_all(&body))
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("LSP write failed: {e}"))
    }

    fn request(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;
        let deadline = Instant::now() + LSP_TIMEOUT;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| format!("LSP request `{method}` timed out"))?;
            let msg = match self.rx.recv_timeout(remaining) {
                Ok(Ok(val)) => val,
                Ok(Err(e)) => return Err(format!("LSP stream error during `{method}`: {e}")),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("LSP request `{method}` timed out"));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("LSP server disconnected during `{method}`"));
                }
            };
            if let Some(res) = self.handle_incoming(id, method, &msg)? {
                return Ok(res);
            }
        }
    }

    fn handle_incoming(&mut self, req_id: i64, method: &str, msg: &Value) -> Result<Option<Value>, String> {
        if msg.get("id").and_then(Value::as_i64) == Some(req_id) && msg.get("method").is_none() {
            if let Some(err) = msg.get("error") {
                return Err(format!("LSP `{method}` error: {err}"));
            }
            return Ok(Some(msg.get("result").cloned().unwrap_or(Value::Null)));
        }
        if let Some(srv_id) = msg.get("id").cloned()
            && msg.get("method").is_some()
        {
            let _ = self.send_json(&json!({
                "jsonrpc": "2.0",
                "id": srv_id,
                "result": Value::Null,
            }));
        }
        Ok(None)
    }

    fn notify(&mut self, method: &str, params: &Value) -> Result<(), String> {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
    }

    fn shutdown(&mut self) {
        let _ = self.request("shutdown", &Value::Null);
        let _ = self.notify("exit", &Value::Null);
    }
}

fn read_lsp_message(reader: &mut impl BufRead) -> Result<Option<Value>, String> {
    let content_len = read_lsp_content_length(reader)?;
    let Some(len) = content_len else {
        return Ok(None);
    };
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("LSP read body failed: {e}"))?;
    let val = serde_json::from_slice(&buf).map_err(|e| format!("LSP decode failed: {e}"))?;
    Ok(Some(val))
}

fn read_lsp_content_length(reader: &mut impl BufRead) -> Result<Option<usize>, String> {
    let mut content_len: Option<usize> = None;
    for _ in 0..LSP_MAX_HEADER_LINES {
        let Some(line) = read_bounded_line(reader, LSP_MAX_HEADER_LINE_BYTES)? else {
            if content_len.is_some() {
                return Err("LSP stream truncated after Content-Length header".to_string());
            }
            return Ok(None);
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return content_len
                .map(Some)
                .ok_or_else(|| "LSP message missing Content-Length".to_string());
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = v
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("invalid Content-Length: {e}"))?;
            if parsed > LSP_MSG_MAX_BYTES {
                return Err("LSP message exceeds 16 MiB limit".to_string());
            }
            content_len = Some(parsed);
        }
    }
    Err("LSP header exceeds max line count".to_string())
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> Result<Option<String>, String> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("LSP read header failed: {e}"))?;
        if avail.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8_lossy(&buf).to_string()))
            };
        }
        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take = nl_pos.map_or(avail.len(), |i| i + 1);
        if buf.len().saturating_add(take) > max_bytes {
            return Err("LSP header line exceeds max byte limit".to_string());
        }
        buf.extend_from_slice(&avail[..take]);
        reader.consume(take);
        if nl_pos.is_some() {
            return Ok(Some(String::from_utf8_lossy(&buf).to_string()));
        }
    }
}

fn run_lsp_rename_protocol(
    session: &mut LspSession,
    repo_canon: &Path,
    target_path: &Path,
    args: &LspRenameArgs<'_>,
) -> Result<(Value, BTreeMap<PathBuf, String>), String> {
    let file_canon =
        fs::canonicalize(target_path).map_err(|e| format!("canonicalize target file: {e}"))?;
    let root_uri = path_to_file_uri(repo_canon);
    let file_uri = path_to_file_uri(&file_canon);
    let bytes = read_bounded_regular_file(&file_canon, LSP_MSG_MAX_BYTES as u64, "LSP target")
        .map_err(|e| format!("read target file: {e}"))?;
    let mut opened_hashes = BTreeMap::new();
    opened_hashes.insert(file_canon.clone(), blake3::hash(bytes.as_bytes()).to_hex().to_string());
    let lang_id = lsp_language_id(&file_canon);

    let _ = session.request(
        "initialize",
        &json!({
            "processId": std::process::id(),
            "rootUri": root_uri,
            "capabilities": {
                "workspace": {
                    "workspaceEdit": { "documentChanges": true }
                }
            }
        }),
    )?;
    session.notify("initialized", &json!({}))?;
    session.notify(
        "textDocument/didOpen",
        &json!({
            "textDocument": {
                "uri": file_uri,
                "languageId": lang_id,
                "version": 1,
                "text": bytes,
            }
        }),
    )?;
    let edit = session.request(
        "textDocument/rename",
        &json!({
            "textDocument": { "uri": file_uri },
            "position": { "line": args.line - 1, "character": args.col - 1 },
            "newName": args.new_name,
        }),
    )?;
    Ok((edit, opened_hashes))
}

fn apply_workspace_edit(
    repo_canon: &Path,
    manifest: &BracesManifest,
    role: Option<Principal>,
    edit: &Value,
    opened_hashes: &BTreeMap<PathBuf, String>,
) -> Result<CodemodApplyReport, String> {
    if edit.is_null() {
        return Err("LSP server returned null WorkspaceEdit (symbol may not be renameable)".to_string());
    }
    let edits_by_uri = collect_workspace_text_edits(edit)?;
    if edits_by_uri.is_empty() {
        return Err("LSP WorkspaceEdit contained no text edits".to_string());
    }
    let cp_set = IgnoreMatcher::compile(&collect_control_plane_globs(manifest, &[]))
        .map_err(|e| format!("invalid control-plane glob: {e}"))?;
    let include_tests = should_include_tests_for_codemod(manifest, role);
    let mut staged = Vec::new();
    let mut rejected = Vec::new();
    let stage_ctx = LspStageCtx {
        repo_canon,
        cp_set: &cp_set,
        include_tests,
        opened_hashes,
    };
    for (uri, ops) in edits_by_uri {
        match stage_single_file_edits(&stage_ctx, &uri, &ops) {
            Ok(item) => staged.push(item),
            Err(rej) => rejected.push(rej),
        }
    }
    if !rejected.is_empty() {
        return Ok(CodemodApplyReport {
            tx_mode: "lsp-rename".to_string(),
            applied_files: Vec::new(),
            rejected,
            total_edits: 0,
        });
    }
    let (applied_files, total_edits, write_rejs) = commit_staged_lsp_edits(repo_canon, staged);
    Ok(CodemodApplyReport {
        tx_mode: "lsp-rename".to_string(),
        applied_files,
        rejected: write_rejs,
        total_edits,
    })
}

struct LspStageCtx<'a> {
    repo_canon: &'a Path,
    cp_set: &'a IgnoreMatcher,
    include_tests: bool,
    opened_hashes: &'a BTreeMap<PathBuf, String>,
}

struct StagedLspEdit {
    rel: String,
    rel_path: PathBuf,
    full: PathBuf,
    pre_hash: String,
    rewritten: String,
    count: usize,
}

fn stage_single_file_edits(
    ctx: &LspStageCtx<'_>,
    uri: &str,
    ops: &[TextEditOp],
) -> Result<StagedLspEdit, CodemodRejection> {
    let rej = |file_path: String, reason: String| CodemodRejection { file_path, reason };
    let path = file_uri_to_path(uri)
        .ok_or_else(|| rej(uri.to_string(), "unsupported or unsafe file URI".to_string()))?;
    let rel_path = path
        .strip_prefix(ctx.repo_canon)
        .map_err(|_| rej(uri.to_string(), "LSP edit escapes repository root".to_string()))?
        .to_path_buf();
    let rel = normalize_workspace_rel(&rel_path.to_string_lossy());
    if ctx.cp_set.is_ignored(&rel) || (!ctx.include_tests && is_test_path(&rel)) {
        return Err(rej(rel, "refusing LSP edit on protected control-plane or test file".to_string()));
    }
    if has_symlink_component(ctx.repo_canon, &rel_path).unwrap_or(true) {
        return Err(rej(rel, "refusing symlink path in LSP edit".to_string()));
    }
    let full = ctx.repo_canon.join(&rel_path);
    let original = read_bounded_regular_file(&full, LSP_MSG_MAX_BYTES as u64, "LSP target")
        .map_err(|e| rej(rel.clone(), format!("failed to read target: {e}")))?;
    let pre_hash = blake3::hash(original.as_bytes()).to_hex().to_string();
    if let Some(opened) = ctx.opened_hashes.get(&full)
        && opened != &pre_hash
    {
        return Err(rej(rel, "target file changed between didOpen and rename apply".to_string()));
    }
    let rewritten = apply_utf16_text_edits(&original, ops).map_err(|e| rej(rel.clone(), e))?;
    if let Some(lang) = BracesLang::from_extension(&full)
        && lang
            .ast_grep(&rewritten)
            .root()
            .dfs()
            .any(|n| n.is_error() || n.is_missing())
    {
        return Err(rej(rel, "LSP edit introduced Tree-sitter syntax errors".to_string()));
    }
    Ok(StagedLspEdit {
        rel,
        rel_path,
        full,
        pre_hash,
        rewritten,
        count: ops.len(),
    })
}

fn commit_staged_lsp_edits(
    repo_canon: &Path,
    staged: Vec<StagedLspEdit>,
) -> (Vec<String>, usize, Vec<CodemodRejection>) {
    let mut applied = Vec::new();
    let mut total = 0usize;
    let mut rejections = Vec::new();
    for item in staged {
        match write_atomic_checked(repo_canon, &item) {
            Ok(()) => {
                applied.push(item.rel);
                total = total.saturating_add(item.count);
            }
            Err(reason) => rejections.push(CodemodRejection {
                file_path: item.rel,
                reason,
            }),
        }
    }
    (applied, total, rejections)
}

fn collect_workspace_text_edits(edit: &Value) -> Result<BTreeMap<String, Vec<TextEditOp>>, String> {
    let mut map: BTreeMap<String, Vec<TextEditOp>> = BTreeMap::new();
    if let Some(doc_changes) = edit.get("documentChanges").and_then(Value::as_array) {
        for dc in doc_changes {
            if dc.get("kind").is_some() {
                return Err("unsupported resource operation in LSP documentChanges".to_string());
            }
            let Some(uri) = dc
                .get("textDocument")
                .and_then(|td| td.get("uri"))
                .and_then(Value::as_str)
            else {
                return Err("malformed entry in LSP documentChanges".to_string());
            };
            let edits = dc
                .get("edits")
                .ok_or_else(|| "missing edits array in LSP documentChanges".to_string())?;
            push_edit_array(edits, map.entry(uri.to_string()).or_default())?;
        }
        return Ok(map);
    }
    if let Some(changes) = edit.get("changes").and_then(Value::as_object) {
        for (uri, arr) in changes {
            push_edit_array(arr, map.entry(uri.clone()).or_default())?;
        }
    }
    Ok(map)
}

fn push_edit_array(val: &Value, out: &mut Vec<TextEditOp>) -> Result<(), String> {
    let arr = val
        .as_array()
        .ok_or_else(|| "LSP edits field must be an array".to_string())?;
    for item in arr {
        let range = item
            .get("range")
            .ok_or_else(|| "LSP TextEdit missing range".to_string())?;
        let start = range
            .get("start")
            .ok_or_else(|| "LSP Range missing start".to_string())?;
        let end = range
            .get("end")
            .ok_or_else(|| "LSP Range missing end".to_string())?;
        let new_text = item
            .get("newText")
            .and_then(Value::as_str)
            .ok_or_else(|| "LSP TextEdit missing newText".to_string())?;
        out.push(TextEditOp {
            start_line: parse_u32_field(start, "line")?,
            start_utf16: parse_u32_field(start, "character")?,
            end_line: parse_u32_field(end, "line")?,
            end_utf16: parse_u32_field(end, "character")?,
            new_text: new_text.to_string(),
        });
    }
    Ok(())
}

fn parse_u32_field(obj: &Value, key: &str) -> Result<u32, String> {
    let v = obj
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("LSP position missing `{key}`"))?;
    u32::try_from(v).map_err(|_| format!("LSP `{key}` overflows u32"))
}

fn apply_utf16_text_edits(source: &str, ops: &[TextEditOp]) -> Result<String, String> {
    let mut ranges: Vec<(usize, usize, &str)> = Vec::with_capacity(ops.len());
    for op in ops {
        let start = utf16_pos_to_byte_offset(source, op.start_line, op.start_utf16)
            .ok_or_else(|| "LSP edit start position out of range".to_string())?;
        let end = utf16_pos_to_byte_offset(source, op.end_line, op.end_utf16)
            .ok_or_else(|| "LSP edit end position out of range".to_string())?;
        if end < start {
            return Err("LSP edit range end precedes start".to_string());
        }
        ranges.push((start, end, op.new_text.as_str()));
    }
    ranges.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 || (pair[0].0 == pair[1].0 && pair[0].1 == pair[1].1) {
            return Err("LSP WorkspaceEdit contains overlapping or duplicate ranges".to_string());
        }
    }
    let mut bytes = source.as_bytes().to_vec();
    for (start, end, replacement) in ranges.into_iter().rev() {
        if end > bytes.len() {
            return Err("LSP edit byte offset out of bounds".to_string());
        }
        bytes.splice(start..end, replacement.as_bytes().iter().copied());
    }
    String::from_utf8(bytes).map_err(|e| format!("LSP edit produced invalid UTF-8: {e}"))
}

fn utf16_pos_to_byte_offset(source: &str, line: u32, utf16_col: u32) -> Option<usize> {
    let mut byte_offset = 0usize;
    let mut cur_line = 0u32;
    for chunk in source.split_inclusive('\n') {
        if cur_line == line {
            return chunk_utf16_to_offset(chunk, byte_offset, utf16_col);
        }
        byte_offset = byte_offset.saturating_add(chunk.len());
        cur_line = cur_line.saturating_add(1);
    }
    if cur_line == line && utf16_col == 0 {
        return Some(byte_offset);
    }
    None
}

fn chunk_utf16_to_offset(chunk: &str, line_start: usize, target_utf16: u32) -> Option<usize> {
    let mut seen_utf16 = 0u32;
    let no_lf = chunk.strip_suffix('\n').unwrap_or(chunk);
    let trimmed = no_lf.strip_suffix('\r').unwrap_or(no_lf);
    for (rel_idx, ch) in trimmed.char_indices() {
        if seen_utf16 == target_utf16 {
            return Some(line_start.saturating_add(rel_idx));
        }
        seen_utf16 = seen_utf16.saturating_add(u32::try_from(ch.len_utf16()).unwrap_or(1));
    }
    (seen_utf16 == target_utf16).then_some(line_start.saturating_add(trimmed.len()))
}

fn write_atomic_checked(repo_canon: &Path, item: &StagedLspEdit) -> Result<(), String> {
    if has_symlink_component(repo_canon, &item.rel_path)? {
        return Err("refusing symlink swap detected before LSP write".to_string());
    }
    let meta = fs::symlink_metadata(&item.full)
        .map_err(|_| "target file disappeared before LSP write".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular file before LSP write".to_string());
    }
    let disk_bytes =
        read_bounded_regular_file(&item.full, LSP_MSG_MAX_BYTES as u64, "LSP target")
            .map_err(|e| format!("OCC re-read failed: {e}"))?;
    if blake3::hash(disk_bytes.as_bytes()).to_hex().as_str() != item.pre_hash {
        return Err("optimistic concurrency conflict before LSP write".to_string());
    }
    let parent = item
        .full
        .parent()
        .ok_or_else(|| "target has no parent directory".to_string())?;
    let tmp_path = parent.join(format!(
        ".braces-lsp-{}-{}.tmp",
        std::process::id(),
        next_temp_seq()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("create temp file failed: {e}"))?;
    let write_res = file
        .write_all(item.rewritten.as_bytes())
        .and_then(|()| file.set_permissions(meta.permissions()));
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp file failed: {e}"));
    }
    if has_symlink_component(repo_canon, &item.rel_path)? {
        let _ = fs::remove_file(&tmp_path);
        return Err("refusing symlink swap detected immediately before rename".to_string());
    }
    fs::rename(&tmp_path, &item.full).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic rename failed: {e}")
    })
}

fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut out = String::from("file://");
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        10..=15 => char::from(b'A' + (nibble - 10)),
        _ => '0',
    }
}

fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri
        .strip_prefix("file://localhost/")
        .map(|s| format!("/{s}"))
        .or_else(|| uri.strip_prefix("file://").map(ToString::to_string))?;
    if !rest.starts_with('/') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let mut bytes = Vec::with_capacity(rest.len());
    let mut iter = rest.bytes();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let h1 = iter.next().and_then(from_hex)?;
            let h2 = iter.next().and_then(from_hex)?;
            let decoded = (h1 << 4) | h2;
            if decoded == 0 {
                return None;
            }
            bytes.push(decoded);
        } else {
            bytes.push(b);
        }
    }
    let path = PathBuf::from(String::from_utf8(bytes).ok()?);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(path)
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

fn lsp_language_id(path: &Path) -> &'static str {
    match BracesLang::from_extension(path) {
        Some(BracesLang::Rust) => "rust",
        Some(BracesLang::TypeScript) => "typescript",
        Some(BracesLang::Tsx) => "typescriptreact",
        Some(BracesLang::JavaScript) => "javascript",
        Some(BracesLang::Python) => "python",
        Some(BracesLang::Go) => "go",
        Some(BracesLang::Java) => "java",
        Some(BracesLang::Kotlin) => "kotlin",
        _ => "plaintext",
    }
}
