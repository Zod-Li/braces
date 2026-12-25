use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::SandboxError;

/// Metadata for a single MCP tool exposed by `braces mcp serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolDescriptor {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Port trait backed by `braces-cli` pipeline handlers without coupling sandbox to CLI.
pub trait McpToolBackend {
    fn handle_tool(&self, tool_name: &str, args: Value) -> Result<Value, String>;
}

/// Returns the canonical MCP tool catalog exposed by `braces mcp serve`.
#[must_use]
pub fn builtin_mcp_tools() -> Vec<McpToolDescriptor> {
    vec![
        tool_desc("braces_gate", "Run unified deterministic gate: rule self-tests, ratchet, DAG, contracts, and Stage-3 lock"),
        tool_desc("braces_check", "Run deterministic AST, entropy, escape-hatch, and ratchet gate"),
        tool_desc("braces_classify_risk", "Evaluate 4D blast radius and governance routing track"),
        tool_desc("braces_verify_contracts", "Verify polyglot algebraic contract bindings"),
        tool_desc("braces_dag", "Verify cross-language layer DAG, seams, and reachability"),
        tool_desc("braces_ratchet_stats", "Inspect current monotonic fingerprint baseline stats"),
        McpToolDescriptor {
            name: "braces_mutate_diff".to_string(),
            description: "Run diff-scoped external mutation gate with role-locked Blind-TDD projection".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Repository root path" },
                    "base": { "type": "string", "description": "Optional git base ref for diff scoping" }
                }
            }),
        },
        McpToolDescriptor {
            name: "braces_formal_test".to_string(),
            description: "Run native TLA+ / TLC model checking, negative tests, and JSONL trace refinement".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Repository root path" },
                    "spec": { "type": "string", "description": "Optional TLA+ module name filter" }
                }
            }),
        },
    ]
}

fn tool_desc(name: &str, description: &str) -> McpToolDescriptor {
    McpToolDescriptor {
        name: name.to_string(),
        description: description.to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "Repository root path" }
            }
        }),
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Serves MCP JSON-RPC 2.0 requests over `stdio` until EOF (supports NDJSON and `Content-Length` frames).
pub fn serve_mcp_stdio<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    backend: &dyn McpToolBackend,
) -> Result<(), SandboxError> {
    while let Some((msg, framed)) = read_jsonrpc_message(reader)? {
        let req: JsonRpcRequest = match serde_json::from_str(&msg) {
            Ok(r) => r,
            Err(err) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                write_jsonrpc_message(writer, &err_resp, framed)?;
                continue;
            }
        };
        if let Some(resp) = handle_rpc_request(req, backend) {
            write_jsonrpc_message(writer, &resp, framed)?;
        }
    }
    Ok(())
}

fn handle_rpc_request(req: JsonRpcRequest, backend: &dyn McpToolBackend) -> Option<Value> {
    let id = req.id?;
    let resp = match req.method.as_str() {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": { "name": "braces-mcp", "version": env!("CARGO_PKG_VERSION") },
                "capabilities": { "tools": {} }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": builtin_mcp_tools() }
        }),
        "tools/call" => dispatch_tool_call(&id, &req.params, backend),
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        }),
    };
    Some(resp)
}

fn dispatch_tool_call(id: &Value, params: &Value, backend: &dyn McpToolBackend) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match backend.handle_tool(name, args) {
        Ok(payload) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_default() }],
                "isError": false
            }
        }),
        Err(msg) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": msg }],
                "isError": true
            }
        }),
    }
}

fn read_jsonrpc_message<R: BufRead>(reader: &mut R) -> Result<Option<(String, bool)>, SandboxError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(len_str) = trimmed.strip_prefix("Content-Length:") {
            let content_len: usize = len_str
                .trim()
                .parse()
                .map_err(|_| SandboxError::Execution("invalid Content-Length header".into()))?;
            let payload = read_content_length_body(reader, content_len)?;
            return Ok(Some((payload, true)));
        }
        return Ok(Some((trimmed.to_string(), false)));
    }
}

fn read_content_length_body<R: BufRead>(reader: &mut R, len: usize) -> Result<String, SandboxError> {
    let mut header = String::new();
    loop {
        header.clear();
        let n = reader.read_line(&mut header)?;
        if n == 0 || header.trim().is_empty() {
            break;
        }
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn write_jsonrpc_message<W: Write>(
    writer: &mut W,
    value: &Value,
    framed: bool,
) -> Result<(), SandboxError> {
    let body = serde_json::to_string(value)?;
    if framed {
        write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    } else {
        writeln!(writer, "{body}")?;
    }
    writer.flush()?;
    Ok(())
}
