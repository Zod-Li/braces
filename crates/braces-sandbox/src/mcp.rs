use std::sync::Arc;

use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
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
pub trait McpToolBackend: Send + Sync {
    fn handle_tool(&self, tool_name: &str, args: Value) -> Result<Value, String>;
}

/// Official `rmcp` server adapter exposing `braces` deterministic governance tools.
#[derive(Clone)]
pub struct BracesMcpServer {
    backend: Arc<dyn McpToolBackend>,
}

impl BracesMcpServer {
    /// Wraps a `McpToolBackend` implementation in an `rmcp::ServerHandler`.
    #[must_use]
    pub fn new(backend: Arc<dyn McpToolBackend>) -> Self {
        Self { backend }
    }
}

impl ServerHandler for BracesMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.server_info = Implementation::new("braces-mcp", env!("CARGO_PKG_VERSION"));
        info
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        let tools = rmcp_tools();
        std::future::ready(Ok(ListToolsResult::with_all_items(tools)))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        rmcp_tools().into_iter().find(|t| t.name.as_ref() == name)
    }

    fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<CallToolResponse, McpError>> + Send + '_ {
        let args = Value::Object(request.arguments.unwrap_or_default());
        let result = match self.backend.handle_tool(request.name.as_ref(), args) {
            Ok(payload) => {
                let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Err(msg) => CallToolResult::error(vec![ContentBlock::text(msg)]),
        };
        std::future::ready(Ok(CallToolResponse::Complete(result)))
    }
}

/// Returns the canonical MCP tool catalog exposed by `braces mcp serve`.
#[must_use]
pub fn builtin_mcp_tools() -> Vec<McpToolDescriptor> {
    vec![
        tool_desc(
            "braces_gate",
            "Run unified deterministic gate: rule self-tests, ratchet, DAG, contracts, and Stage-3 lock",
        ),
        tool_desc(
            "braces_check",
            "Run deterministic AST, entropy, escape-hatch, and ratchet gate",
        ),
        tool_desc(
            "braces_classify_risk",
            "Evaluate 4D blast radius and governance routing track",
        ),
        tool_desc(
            "braces_verify_contracts",
            "Verify polyglot algebraic contract bindings",
        ),
        tool_desc(
            "braces_dag",
            "Verify cross-language layer DAG, seams, and reachability",
        ),
        tool_desc(
            "braces_ratchet_stats",
            "Inspect current monotonic fingerprint baseline stats",
        ),
        McpToolDescriptor {
            name: "braces_mutate_diff".to_string(),
            description:
                "Run diff-scoped external mutation gate with role-locked Blind-TDD projection"
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Repository root path" },
                    "base": { "type": "string", "description": "Optional git base ref for diff scoping" }
                }
            }),
        },
        formal_tool_desc(),
        dispatch_agent_tool_desc(),
        codemod_apply_tool_desc(),
    ]
}

fn codemod_apply_tool_desc() -> McpToolDescriptor {
    McpToolDescriptor {
        name: "braces_codemod_apply".to_string(),
        description:
            "Apply a transactional AST codemod spec with $TMPDIR overlay built-in verification, comment-loss guard, and OCC commit"
                .to_string(),
        input_schema: json!({
            "type": "object",
            "required": ["spec"],
            "properties": {
                "path": { "type": "string", "description": "Repository root path" },
                "spec": { "type": "string", "description": "Repository-relative path to codemods/*.yml spec file" },
                "tx_mode": { "type": "string", "description": "Transaction mode: partial-verified (default), atomic, or dry-run" }
            }
        }),
    }
}

fn formal_tool_desc() -> McpToolDescriptor {
    McpToolDescriptor {
        name: "braces_formal_test".to_string(),
        description:
            "Run native TLA+ / TLC model checking, negative tests, and JSONL trace refinement"
                .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "Repository root path" },
                "spec": { "type": "string", "description": "Optional TLA+ module name filter" }
            }
        }),
    }
}

fn dispatch_agent_tool_desc() -> McpToolDescriptor {
    McpToolDescriptor {
        name: "braces_dispatch_agent".to_string(),
        description:
            "Dispatch a headless role-isolated sub-agent inside a $TMPDIR projected view via ACP or print fallback"
                .to_string(),
        input_schema: json!({
            "type": "object",
            "required": ["role", "agent", "prompt"],
            "properties": {
                "path": { "type": "string", "description": "Repository root path" },
                "role": { "type": "string", "description": "Principal/role (orchestrator, implementer, blind-tester, worker, blind-tdd)" },
                "agent": { "type": "string", "description": "Agent target (claude-code, codex, gemini, antigravity, opencode, copilot, custom)" },
                "prompt": { "type": "string", "description": "Task prompt for the headless sub-agent" },
                "channel": { "type": "string", "description": "Dispatch channel: acp (default) or print" },
                "command": { "type": "array", "items": { "type": "string" }, "description": "Optional custom command override" }
            }
        }),
    }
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

fn rmcp_tools() -> Vec<Tool> {
    builtin_mcp_tools()
        .into_iter()
        .map(|desc| {
            let schema_obj: JsonObject = desc
                .input_schema
                .as_object()
                .cloned()
                .unwrap_or_default();
            Tool::new(desc.name, desc.description, Arc::new(schema_obj))
        })
        .collect()
}

/// Serves MCP JSON-RPC requests over process `stdin`/`stdout` using the official `rmcp` SDK transport.
pub fn serve_mcp_stdio(backend: Arc<dyn McpToolBackend>) -> Result<(), SandboxError> {
    let rt = build_mcp_runtime()?;
    rt.block_on(async move {
        let server = BracesMcpServer::new(backend);
        let running = server
            .serve(rmcp::transport::stdio())
            .await
            .map_err(|err| SandboxError::Execution(format!("rmcp stdio init failed: {err}")))?;
        running
            .waiting()
            .await
            .map_err(|err| SandboxError::Execution(format!("rmcp stdio loop failed: {err}")))?;
        Ok(())
    })
}

fn build_mcp_runtime() -> Result<tokio::runtime::Runtime, SandboxError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| SandboxError::Execution(format!("failed to start tokio runtime: {err}")))
}
