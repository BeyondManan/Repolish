#![forbid(unsafe_code)]

//! MCP stdio protocol adapter for repolish harnesses.
//!
//! The MCP server reports into the active local session, reads the playbook,
//! captures reasoning notes and verification outcomes, syncs workspace changes
//! and runs curated scoring plugins. It never stores model API keys.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use repolish_core::{
    AuditProfile, Error as CoreError, Session, SessionMode, Store, VerificationRunRecord,
    WorkflowFlags, add_git_worktree, build_release_zip, build_semantic_graph,
    canonical_project_path, discover_verification_commands, ensure_active_session,
    list_git_worktrees, list_skills, phases_for_flags, plan_mutations, playbook, random_token,
    route_task, run_mutations, run_property_checks, run_repository_audit_with_profile,
    run_verification, scan_security, skill_markdown, summarize_learning, summarize_performance,
    sync_workspace, verify_integrity,
};
use repolish_scoring::{run_scoring, score_summary};
use serde_json::{Value, json};

pub const SERVER_NAME: &str = "repolish";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct McpError {
    pub code: String,
    pub message: String,
    pub next_step: String,
}

impl McpError {
    pub fn new(code: &str, message: impl Into<String>, next_step: &str) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            next_step: next_step.to_owned(),
        }
    }

    pub fn from_core(error: CoreError) -> Self {
        let code = match &error {
            CoreError::NotFound(_) => "not_found",
            CoreError::InputRejected(_) => "input_rejected",
            CoreError::Auth(_) => "auth_error",
            CoreError::Database(_) | CoreError::Storage(_) => "storage_error",
            _ => "internal_error",
        };
        Self::new(
            code,
            error.to_string(),
            "Inspect the repolish session/workspace state and retry.",
        )
    }

    fn to_json(&self) -> Value {
        json!({"code": self.code, "message": self.message, "next_step": self.next_step})
    }
}

pub struct McpServer {
    store: Store,
    project: PathBuf,
}

impl McpServer {
    pub fn new(store: Store, project: impl AsRef<Path>) -> Result<Self, McpError> {
        let canonical = canonical_project_path(project.as_ref()).map_err(|error| {
            McpError::new(
                "invalid_project",
                format!(
                    "Project path {:?} could not be resolved: {error}",
                    project.as_ref()
                ),
                "Pass an existing repository directory with `repolish mcp --project DIR`.",
            )
        })?;
        Ok(Self {
            store,
            project: canonical,
        })
    }

    fn project_string(&self) -> String {
        self.project.to_string_lossy().into_owned()
    }

    fn active_session(&self) -> Result<Session, McpError> {
        let path = self.project_string();
        if let Ok(Some(session)) = self.store.find_active_session_for_path(&path) {
            return Ok(session);
        }
        if let Ok(Some(session)) = self.store.find_active_session(&path, SessionMode::InPlace) {
            return Ok(session);
        }
        if let Ok(Some(session)) = self.store.find_active_session(&path, SessionMode::Derived) {
            return Ok(session);
        }
        if let Ok(Some(session)) = self.store.find_latest_session_for_repo(&path) {
            return Ok(session);
        }
        Err(McpError::new(
            "no_active_session",
            "No repolish session exists for this project.",
            "Call repolish_session first or run `repolish session ensure --project .`.",
        ))
    }

    fn session_from_args(&self, args: &Value) -> Result<Session, McpError> {
        if let Some(id) = args
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return self
                .store
                .get_session(id.trim())
                .map_err(McpError::from_core);
        }
        self.active_session()
    }

    fn ensure_session(&self, harness: &str, in_place: bool) -> Result<(Session, bool), McpError> {
        let mode = if in_place {
            SessionMode::InPlace
        } else {
            SessionMode::Derived
        };
        ensure_active_session(&self.store, &self.project, harness, mode)
            .map_err(McpError::from_core)
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, McpError> {
        match name {
            "repolish_session" => {
                let harness = optional_str(args, "harness")?.unwrap_or("mcp");
                let in_place = optional_bool(args, "in_place", true)?;
                let (session, created) = self.ensure_session(harness, in_place)?;
                if created {
                    let _ = self.store.add_event(
                        &session.id,
                        "harness",
                        harness,
                        "Harness attached through MCP",
                        Some(&format!(
                            "Session ensured in {} mode for {}.",
                            session.mode.as_str(),
                            self.project.display()
                        )),
                        json!({"harness": harness, "transport": "mcp"}),
                    );
                }
                Ok(json!({
                    "created": created,
                    "session": session,
                    "playbook_version": session.playbook_version,
                    "next": "Call repolish_playbook, then report reasoning with repolish_note and commands/tests with repolish_report."
                }))
            }
            "repolish_playbook" => Ok(json!(playbook())),
            "repolish_note" => {
                let session = self.session_from_args(args)?;
                let kind = optional_str(args, "kind")?.unwrap_or("summary");
                let title = required_str(args, "title")?;
                let body = required_str(args, "body")?;
                let files = string_array(args, "files")?;
                let note = self
                    .store
                    .add_note(&session.id, kind, title, body, &files)
                    .map_err(McpError::from_core)?;
                self.store
                    .add_event(
                        &session.id,
                        "note",
                        session.harness.as_str(),
                        &format!("Harness note: {title}"),
                        Some(body),
                        json!({"kind": kind, "files": files, "note_id": note.id}),
                    )
                    .map_err(McpError::from_core)?;
                let _ = sync_workspace(&self.store, &session.id);
                Ok(json!({"session_id": session.id, "note": note}))
            }
            "repolish_report" => {
                let session = self.session_from_args(args)?;
                let kind = optional_str(args, "kind")?.unwrap_or("event");
                let title = required_str(args, "title")?;
                let command = optional_str(args, "command")?;
                let exit_code = args.get("exit_code").and_then(Value::as_i64);
                let output = optional_str(args, "output")?.unwrap_or("");
                let files = string_array(args, "files")?;
                let detail = if output.trim().is_empty() {
                    command.map(str::to_owned)
                } else if let Some(command) = command {
                    Some(format!("$ {command}\n{output}"))
                } else {
                    Some(output.to_owned())
                };
                let event_id = self
                    .store
                    .add_event(
                        &session.id,
                        kind,
                        &session.harness,
                        title,
                        detail.as_deref(),
                        json!({
                            "command": command,
                            "exit_code": exit_code,
                            "files": files,
                        }),
                    )
                    .map_err(McpError::from_core)?;
                let _ = sync_workspace(&self.store, &session.id);
                Ok(json!({"session_id": session.id, "event_id": event_id}))
            }
            "repolish_sync" => {
                let session = self.session_from_args(args)?;
                let changes =
                    sync_workspace(&self.store, &session.id).map_err(McpError::from_core)?;
                Ok(json!({
                    "session_id": session.id,
                    "change_count": changes.len(),
                    "changes": changes.iter().map(|change| json!({
                        "path": change.path,
                        "type": change.change_type,
                        "additions": change.additions,
                        "deletions": change.deletions,
                        "sensitive": change.sensitive,
                        "attributed": change.attributed,
                    })).collect::<Vec<_>>(),
                }))
            }
            "repolish_score" => {
                let session = self.session_from_args(args)?;
                let _ = sync_workspace(&self.store, &session.id);
                let run = run_scoring(&self.store, &session.id).map_err(McpError::from_core)?;
                Ok(score_summary(&run))
            }
            "repolish_history" => {
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(20)
                    .clamp(1, 200) as usize;
                let sessions = self
                    .store
                    .list_sessions(limit)
                    .map_err(McpError::from_core)?;
                Ok(json!({"sessions": sessions}))
            }
            other => Err(McpError::new(
                "unknown_tool",
                format!("Unknown tool `{other}`."),
                "Call tools/list to see available repolish tools.",
            )),
        }
    }

    pub fn handle_line(&self, line: &str) -> Option<Value> {
        let message: Value = serde_json::from_str(line).ok()?;
        let id = message.get("id")?.clone();
        let method = message.get("method")?.as_str()?;
        let response = match method {
            "initialize" => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }),
            "tools/list" => json!({"tools": tool_definitions()}),
            "tools/call" => {
                let name = message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let args = message
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(name, &args) {
                    Ok(payload) => tool_success(payload),
                    Err(error) => tool_error(&error),
                }
            }
            "ping" => json!({}),
            _ => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": format!("Method not found: {method}")},
                }));
            }
        };
        Some(json!({"jsonrpc": "2.0", "id": id, "result": response}))
    }

    pub fn serve_io<R: BufRead, W: Write>(&self, mut input: R, mut output: W) -> io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            if input.read_line(&mut line)? == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(response) = self.handle_line(trimmed) else {
                continue;
            };
            let text = serde_json::to_string(&response).map_err(io::Error::other)?;
            output.write_all(text.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
        Ok(())
    }
}

pub fn run_stdio(store: Store, project: &Path) -> Result<(), McpError> {
    let server = McpServer::new(store, project)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    server
        .serve_io(stdin.lock(), stdout.lock())
        .map_err(|error| {
            McpError::new(
                "stdio_error",
                format!("MCP stdio failed: {error}"),
                "Restart the MCP server.",
            )
        })
}

fn tool_success(payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": false,
    })
}

fn tool_error(error: &McpError) -> Value {
    let payload = json!({"error": error.to_json()});
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": true,
    })
}

fn required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, McpError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            McpError::new(
                "invalid_arguments",
                format!("Missing required string argument `{key}`."),
                "Pass the argument as a non-empty string.",
            )
        })
}

fn optional_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.trim().is_empty() => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.trim())),
        Some(_) => Err(McpError::new(
            "invalid_arguments",
            format!("Argument `{key}` must be a string."),
            "Pass a string or omit the argument.",
        )),
    }
}

fn optional_bool(args: &Value, key: &str, default: bool) -> Result<bool, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(McpError::new(
            "invalid_arguments",
            format!("Argument `{key}` must be a boolean."),
            "Pass true or false.",
        )),
    }
}

fn string_array(args: &Value, key: &str) -> Result<Vec<String>, McpError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect()),
        Some(Value::String(value)) => Ok(value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect()),
        Some(_) => Err(McpError::new(
            "invalid_arguments",
            format!("Argument `{key}` must be an array of strings."),
            "Pass a JSON string array.",
        )),
    }
}

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "repolish_session",
            "description": "Ensure a repolish observability session exists for this repository and return session/workspace metadata. In-place is the default here because the harness is already editing this directory; use repolish init for a derived workspace session.",
            "inputSchema": schema(json!({
                "harness": {"type": "string", "description": "Harness name, e.g. opencode."},
                "in_place": {"type": "boolean", "description": "Attach to the current repository in place (default true)."}
            }), &[]),
        }),
        json!({
            "name": "repolish_playbook",
            "description": "Return the versioned repolish playbook: phases, reporting requirements, tools and safety rules.",
            "inputSchema": schema(json!({}), &[]),
        }),
        json!({
            "name": "repolish_note",
            "description": "Report harness reasoning, a plan, a decision, a risk or the final summary. Notes are linked to files and shown truthfully as harness-reported reasoning.",
            "inputSchema": schema(json!({
                "session_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["plan", "decision", "risk", "summary", "reasoning"]},
                "title": {"type": "string"},
                "body": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}}
            }), &["title", "body"]),
        }),
        json!({
            "name": "repolish_report",
            "description": "Report a real command, test, tool or event outcome. Output is redacted and bounded. Use exit_code for commands/tests.",
            "inputSchema": schema(json!({
                "session_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["command", "test", "tool", "event", "harness"]},
                "title": {"type": "string"},
                "command": {"type": "string"},
                "exit_code": {"type": "integer"},
                "output": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}}
            }), &["title"]),
        }),
        json!({
            "name": "repolish_sync",
            "description": "Compare the session workspace against its baseline and record real file additions, modifications and deletions with unified diffs.",
            "inputSchema": schema(json!({"session_id": {"type": "string"}}), &[]),
        }),
        json!({
            "name": "repolish_score",
            "description": "Sync the workspace and run curated scoring plugins. Returns score, coverage, per-plugin evidence and not-evaluated reasons.",
            "inputSchema": schema(json!({"session_id": {"type": "string"}}), &[]),
        }),
        json!({
            "name": "repolish_history",
            "description": "List recent persisted sessions with score, coverage and change counts.",
            "inputSchema": schema(json!({"limit": {"type": "integer", "minimum": 1, "maximum": 200}}), &[]),
        }),
    ]
}

/// MCP server exposing repolish-owned workspace tools to a compute harness.
/// Every call goes through the root-access runtime executor.
pub struct ToolServer {
    runtime: repolish_runtime::ToolRuntime,
    session_id: String,
}

impl ToolServer {
    pub fn new(store: Store, session_id: &str) -> Result<Self, McpError> {
        store.get_session(session_id).map_err(McpError::from_core)?;
        Ok(Self {
            runtime: repolish_runtime::ToolRuntime::new(store),
            session_id: session_id.to_owned(),
        })
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, McpError> {
        if let Some(payload) =
            call_control_tool(self.runtime.store(), Some(&self.session_id), name, args)?
        {
            return Ok(payload);
        }
        let result = self
            .runtime
            .request_tool_call(&self.session_id, name, args)
            .map_err(|message| {
                McpError::new(
                    "tool_runtime_error",
                    message,
                    "Use only repolish_* tools and stay inside the session workspace.",
                )
            })?;
        Ok(serde_json::to_value(result).unwrap_or(Value::Null))
    }

    pub fn handle_line(&self, line: &str) -> Option<Value> {
        let message: Value = serde_json::from_str(line).ok()?;
        let id = message.get("id")?.clone();
        let method = message.get("method")?.as_str()?;
        let response = match method {
            "initialize" => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "repolish-runtime", "version": SERVER_VERSION},
            }),
            "tools/list" => json!({"tools": backend_tool_definitions()}),
            "prompts/list" => json!({"prompts": prompt_definitions()}),
            "prompts/get" => {
                let name = message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match prompt_get(name) {
                    Some(payload) => payload,
                    None => {
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": format!("Unknown prompt: {name}")},
                        }));
                    }
                }
            }
            "resources/list" => json!({"resources": resource_definitions()}),
            "resources/read" => {
                let uri = message
                    .pointer("/params/uri")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match resource_read(uri) {
                    Some(payload) => payload,
                    None => {
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": format!("Unknown resource: {uri}")},
                        }));
                    }
                }
            }
            "tools/call" => {
                let name = message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let args = message
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(name, &args) {
                    Ok(payload) => {
                        let summary = payload
                            .get("summary")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let detail = payload
                            .get("detail")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let text = if detail.trim().is_empty() {
                            summary
                        } else {
                            format!("{summary}\n\n{detail}")
                        };
                        let is_error = payload
                            .get("is_error")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        json!({
                            "content": [{"type": "text", "text": text}],
                            "structuredContent": payload,
                            "isError": is_error,
                        })
                    }
                    Err(error) => field_error(&error),
                }
            }
            "ping" => json!({}),
            _ => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": format!("Method not found: {method}")},
                }));
            }
        };
        Some(json!({"jsonrpc": "2.0", "id": id, "result": response}))
    }

    pub fn serve_io<R: BufRead, W: Write>(&self, mut input: R, mut output: W) -> io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            if input.read_line(&mut line)? == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(response) = self.handle_line(trimmed) else {
                continue;
            };
            let text = serde_json::to_string(&response).map_err(io::Error::other)?;
            output.write_all(text.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
        Ok(())
    }
}

fn field_error(error: &McpError) -> Value {
    let payload = json!({"error": error.to_json()});
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": true,
    })
}

pub fn run_tool_stdio(store: Store, session_id: &str) -> Result<(), McpError> {
    let server = ToolServer::new(store, session_id)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    server
        .serve_io(stdin.lock(), stdout.lock())
        .map_err(|error| {
            McpError::new(
                "stdio_error",
                format!("MCP tool stdio failed: {error}"),
                "Restart the compute run so the repolish tool server can be reattached.",
            )
        })
}

fn backend_tool_definitions() -> Vec<Value> {
    let mut tools = repolish_runtime::tool_definitions();
    tools.extend(control_tool_definitions());
    tools
}

pub fn control_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "repolish_status",
            "description": "Get full session status: session, live state, compute worker, recent tool calls and latest workflow.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_workflow_status",
            "description": "Inspect a durable workflow run and its phase checkpoints.",
            "inputSchema": {"type":"object","properties":{"run_id":{"type":"string"},"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_workflow_list",
            "description": "List durable workflow runs.",
            "inputSchema": {"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_workflow_start",
            "description": "Start the durable oneshotzip workflow for a session with optional enabled tools. Requires explicit flags in arguments.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"enable":{"type":"array","items":{"type":"string"}},"diagram_design":{"type":"boolean"},"harness":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_workflow_resume",
            "description": "Resume an interrupted/failed durable workflow run.",
            "inputSchema": {"type":"object","properties":{"run_id":{"type":"string"}},"required":["run_id"],"additionalProperties":false}
        }),
        json!({
            "name": "repolish_release_zip",
            "description": "Build the cleaned release ZIP for a session with docs, diagrams, reports and manifest. Returns path, size and SHA-256.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"enable":{"type":"array","items":{"type":"string"}},"diagram_design":{"type":"boolean"},"output":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_score",
            "description": "Sync the workspace and run curated scoring plugins. Returns score, coverage and per-plugin evidence.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_artifacts",
            "description": "List artifacts stored in SQLite for a session (exports, release ZIPs, diagrams).",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_audit",
            "description": "Run the first-party automated repository audit kernel. Returns weighted score, coverage, feature vector and per-dimension evidence; writes docs/REPO_AUDIT.md and docs/repolish-audit.json in the workspace.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"profile":{"type":"string","enum":["library","cli","service","web"]}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_diagram",
            "description": "Render a first-party static architecture diagram (HTML + SVG, no scripts) from the workspace graph. Writes diagrams/architecture.html and .svg.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"view":{"type":"string","enum":["architecture","dependency","flow","deployment","sequence","class","state"]}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_integrity",
            "description": "Verify deterministic source fingerprints/Merkle root and optionally measure identifier-normalized similarity against local reference corpora. Returns passed/threshold/comparisons.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"corpus":{"type":"array","items":{"type":"string"}},"threshold":{"type":"number"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_graph",
            "description": "Build the semantic repository graph (files, symbols, imports, tests, cycles, dead-code candidates) for the session workspace.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_security",
            "description": "Scan the session workspace for secret patterns and dangerous constructs. Returns score, coverage and redacted findings.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_verify_run",
            "description": "Run discovered verification commands in the session workspace, persist timed results and return exit codes/output.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"continue_on_error":{"type":"boolean"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_mutation_plan",
            "description": "Plan simple operator mutants (dry-run) for source files in the session workspace.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_learn",
            "description": "Summarize workflow phase/harness success rates and recommendations from persisted outcomes.",
            "inputSchema": {"type":"object","properties":{},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_route",
            "description": "Recommend a harness for a task from detected availability, task keywords and learned success rates.",
            "inputSchema": {"type":"object","properties":{"task":{"type":"string"}},"required":["task"],"additionalProperties":false}
        }),
        json!({
            "name": "repolish_perf",
            "description": "Summarize persisted verification timings (avg/latest/max and regression flags) for a session.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_mutation_run",
            "description": "Execute planned mutants in a disposable copy with a verification command; returns killed/survived per mutant. Source tree is never mutated.",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":500},"command":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_property",
            "description": "Run deterministic property checks over integrity/graph kernels on mutated copies (seeded).",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"seed":{"type":"integer"},"cases":{"type":"integer","minimum":1,"maximum":100}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_worktree",
            "description": "Create or list git worktrees for the session repository (op=add|list).",
            "inputSchema": {"type":"object","properties":{"session_id":{"type":"string"},"op":{"type":"string","enum":["add","list"]},"path":{"type":"string"},"branch":{"type":"string"}},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_skills",
            "description": "List canonical repolish skills available to harnesses.",
            "inputSchema": {"type":"object","properties":{},"additionalProperties":false}
        }),
        json!({
            "name": "repolish_skill_read",
            "description": "Read one canonical repolish skill markdown.",
            "inputSchema": {"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}
        }),
    ]
}

fn resolve_backend_session(
    store: &Store,
    session_id: Option<&str>,
    args: &Value,
) -> Result<Session, McpError> {
    if let Some(id) = args
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return store.get_session(id.trim()).map_err(McpError::from_core);
    }
    if let Some(id) = session_id.filter(|s| !s.trim().is_empty()) {
        return store.get_session(id).map_err(McpError::from_core);
    }
    let sessions = store.list_sessions(1).map_err(McpError::from_core)?;
    sessions.into_iter().next().ok_or_else(|| {
        McpError::new(
            "no_sessions",
            "No repolish session exists yet.",
            "Start a session with `repolish --oneshotzip` or `repolish --enable ...`.",
        )
    })
}

fn workflow_flags_from_args(args: &Value, fallback: Option<&WorkflowFlags>) -> WorkflowFlags {
    let mut flags = if let Some(fallback) = fallback {
        fallback.clone()
    } else {
        WorkflowFlags::default()
    };
    if let Some(items) = args.get("enable").and_then(Value::as_array) {
        flags.enable = items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
    }
    if let Some(diagram) = args.get("diagram_design").and_then(Value::as_bool) {
        flags.diagram_design = diagram;
    }
    flags.normalized()
}

fn spawn_workflow_worker(store: &Store, run_id: &str) -> Result<(), McpError> {
    let exe = std::env::current_exe().map_err(|error| {
        McpError::new(
            "spawn_failed",
            format!("could not locate repolish binary: {error}"),
            "Run the workflow from the repolish CLI.",
        )
    })?;
    let log_path = store.root().join(format!("workflow-{run_id}.log"));
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|error| {
            McpError::new(
                "spawn_failed",
                format!("could not open workflow log: {error}"),
                "Check REPOPOLISH_HOME permissions.",
            )
        })?;
    let log_err = log.try_clone().map_err(|error| {
        McpError::new(
            "spawn_failed",
            error.to_string(),
            "Check REPOPOLISH_HOME permissions.",
        )
    })?;
    std::process::Command::new(exe)
        .args(["workflow", "worker", "--run", run_id])
        .env("REPOPOLISH_HOME", store.root())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err))
        .spawn()
        .map_err(|error| {
            McpError::new(
                "spawn_failed",
                format!("could not start workflow worker: {error}"),
                "Run `repolish workflow worker --run <id>` manually.",
            )
        })?;
    Ok(())
}

pub fn call_control_tool(
    store: &Store,
    session_id: Option<&str>,
    name: &str,
    args: &Value,
) -> Result<Option<Value>, McpError> {
    let payload = match name {
        "repolish_status" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let live = store.get_live_state(&session.id).ok().flatten();
            let compute = store.get_compute_session(&session.id).ok().flatten();
            let calls = store.list_tool_calls(&session.id, 20).unwrap_or_default();
            let workflow = store
                .list_workflows(Some(&session.repo_path), 1)
                .ok()
                .and_then(|runs| runs.into_iter().next());
            json!({
                "session": session,
                "live_state": live,
                "compute": compute,
                "tool_calls": calls,
                "workflow": workflow,
            })
        }
        "repolish_workflow_status" => {
            if let Some(run_id) = args
                .get("run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let run = store
                    .get_workflow(run_id.trim())
                    .map_err(McpError::from_core)?;
                let phases = store
                    .list_workflow_phases(&run.id)
                    .map_err(McpError::from_core)?;
                json!({"workflow": run, "phases": phases})
            } else {
                let session = resolve_backend_session(store, session_id, args)?;
                let run = store
                    .list_workflows(Some(&session.repo_path), 1)
                    .map_err(McpError::from_core)?
                    .into_iter()
                    .next();
                let phases = match &run {
                    Some(run) => store.list_workflow_phases(&run.id).unwrap_or_default(),
                    None => Vec::new(),
                };
                json!({"workflow": run, "phases": phases})
            }
        }
        "repolish_workflow_list" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 200) as usize;
            let runs = store
                .list_workflows(None, limit)
                .map_err(McpError::from_core)?;
            json!({"workflows": runs})
        }
        "repolish_workflow_start" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let flags = workflow_flags_from_args(args, None);
            for tool in &flags.enable {
                if repolish_core::optional_tool_entry(tool).is_none() {
                    return Err(McpError::new(
                        "invalid_arguments",
                        format!("unknown optional tool {tool}"),
                        "Use repo-audit or diagram-design.",
                    ));
                }
            }
            let phases = phases_for_flags(&flags);
            let run = store
                .create_workflow(
                    &session.id,
                    &session.repo_path,
                    &session.harness,
                    &json!(flags),
                    &phases,
                    None,
                )
                .map_err(McpError::from_core)?;
            let mut enabled = flags.enable.clone();
            enabled.sort();
            enabled.dedup();
            store
                .set_session_policy(&session.id, true, &enabled)
                .map_err(McpError::from_core)?;
            spawn_workflow_worker(store, &run.id)?;
            json!({"workflow": run})
        }
        "repolish_workflow_resume" => {
            let run_id = required_str(args, "run_id")?;
            let run = store.get_workflow(run_id).map_err(McpError::from_core)?;
            let phases = run.phases.clone();
            let resumed = store
                .create_workflow(
                    &run.session_id,
                    &run.project_path,
                    &run.harness,
                    &run.flags,
                    &phases,
                    Some(&run.id),
                )
                .map_err(McpError::from_core)?;
            store
                .set_session_policy(&run.session_id, true, &[])
                .map_err(McpError::from_core)?;
            spawn_workflow_worker(store, &resumed.id)?;
            json!({"workflow": resumed})
        }
        "repolish_release_zip" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let workflow_flags = store
                .list_workflows(Some(&session.repo_path), 1)
                .ok()
                .and_then(|runs| runs.into_iter().next())
                .and_then(|run| serde_json::from_value::<WorkflowFlags>(run.flags).ok());
            let flags = workflow_flags_from_args(args, workflow_flags.as_ref());
            let output = args
                .get("output")
                .and_then(Value::as_str)
                .map(std::path::PathBuf::from);
            let summary = build_release_zip(store, &session.id, &flags, output.as_deref())
                .map_err(McpError::from_core)?;
            json!(summary)
        }
        "repolish_score" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let _ = sync_workspace(store, &session.id);
            let run = run_scoring(store, &session.id).map_err(McpError::from_core)?;
            score_summary(&run)
        }
        "repolish_artifacts" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let artifacts = store
                .list_artifacts(&session.id)
                .map_err(McpError::from_core)?;
            let items = artifacts
                .into_iter()
                .map(|item| json!({"id": item.id, "kind": item.kind, "name": item.name, "size": item.size, "created_at": item.created_at}))
                .collect::<Vec<_>>();
            json!({"artifacts": items})
        }
        "repolish_audit" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let profile = match args.get("profile").and_then(Value::as_str) {
                Some(value) => AuditProfile::parse(value).ok_or_else(|| {
                    McpError::new(
                        "invalid_arguments",
                        format!("unknown audit profile {value:?}"),
                        "Use library, cli, service or web.",
                    )
                })?,
                None => AuditProfile::Library,
            };
            let report = run_repository_audit_with_profile(store, &session.id, profile)
                .map_err(McpError::from_core)?;
            json!(report)
        }
        "repolish_diagram" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let workspace = std::path::PathBuf::from(&session.workspace_path);
            let view = args
                .get("view")
                .and_then(Value::as_str)
                .unwrap_or("architecture");
            let files =
                repolish_core::render_diagram(&workspace, view).map_err(McpError::from_core)?;
            let _ = sync_workspace(store, &session.id);
            json!({"session_id": session.id, "files": files})
        }
        "repolish_integrity" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let corpora = args
                .get("corpus")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(std::path::PathBuf::from)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let threshold = args
                .get("threshold")
                .and_then(Value::as_f64)
                .unwrap_or(repolish_core::DEFAULT_SIMILARITY_THRESHOLD);
            let report = verify_integrity(
                &std::path::PathBuf::from(&session.workspace_path),
                &corpora,
                threshold,
            )
            .map_err(McpError::from_core)?;
            json!(report)
        }
        "repolish_graph" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let report = build_semantic_graph(&std::path::PathBuf::from(&session.workspace_path))
                .map_err(McpError::from_core)?;
            json!(report)
        }
        "repolish_security" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let report = scan_security(&std::path::PathBuf::from(&session.workspace_path))
                .map_err(McpError::from_core)?;
            json!(report)
        }
        "repolish_verify_run" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let workspace = std::path::PathBuf::from(&session.workspace_path);
            let commands = discover_verification_commands(&workspace);
            let continue_on_error = args
                .get("continue_on_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let results = run_verification(&workspace, &commands, continue_on_error);
            let mut failed = false;
            for result in &results {
                if result.exit_code != Some(0) {
                    failed = true;
                }
                let _ = store.save_verification_run(&VerificationRunRecord {
                    id: random_token("verify"),
                    session_id: session.id.clone(),
                    project_path: session.repo_path.clone(),
                    kind: result.kind.clone(),
                    command: result.command.clone(),
                    exit_code: result.exit_code,
                    duration_ms: result.duration_ms,
                    output: result.output.clone(),
                    created_at: repolish_core::now_epoch(),
                });
                let _ = store.add_event(
                    &session.id,
                    if result.kind == "test" { "test" } else { "command" },
                    "repolish-verify",
                    &format!("$ {} (exit {})", result.command, result.exit_code.unwrap_or(-1)),
                    Some(&result.output),
                    json!({"command": result.command, "exit_code": result.exit_code, "duration_ms": result.duration_ms}),
                );
            }
            json!({"results": results, "is_error": failed})
        }
        "repolish_mutation_plan" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(1, 500) as usize;
            let mutants = plan_mutations(&std::path::PathBuf::from(&session.workspace_path), limit)
                .map_err(McpError::from_core)?;
            json!({"mutants": mutants})
        }
        "repolish_learn" => {
            let summary = summarize_learning(store).map_err(McpError::from_core)?;
            json!(summary)
        }
        "repolish_route" => {
            let task = required_str(args, "task")?;
            let mut available: Vec<String> = repolish_harness::detect_statuses()
                .into_iter()
                .filter(|status| status.available)
                .map(|status| status.id)
                .collect();
            available.push("generic".to_owned());
            let learning = summarize_learning(store).ok();
            json!(route_task(task, &available, learning.as_ref()))
        }
        "repolish_perf" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let entries = summarize_performance(store, Some(&session.id), Some(&session.repo_path))
                .map_err(McpError::from_core)?;
            json!({"entries": entries})
        }
        "repolish_mutation_run" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let workspace = std::path::PathBuf::from(&session.workspace_path);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(10)
                .clamp(1, 500) as usize;
            let mutants = plan_mutations(&workspace, limit).map_err(McpError::from_core)?;
            let command = args
                .get("command")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    discover_verification_commands(&workspace)
                        .into_iter()
                        .find(|item| item.kind == "test")
                        .map(|item| item.command)
                        .unwrap_or_else(|| "cargo test".to_owned())
                });
            let results =
                run_mutations(&workspace, &mutants, &command).map_err(McpError::from_core)?;
            let killed = results
                .iter()
                .filter(|item| item.status == "killed")
                .count();
            let survived = results
                .iter()
                .filter(|item| item.status == "survived")
                .count();
            let _ = store.add_event(
                &session.id,
                "mutation",
                "repolish-verify",
                &format!("Mutation run: {killed} killed, {survived} survived"),
                Some(&format!("command={command}")),
                json!({"command": command, "killed": killed, "survived": survived}),
            );
            json!({"results": results, "killed": killed, "survived": survived, "is_error": false})
        }
        "repolish_property" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let seed = args.get("seed").and_then(Value::as_u64).unwrap_or(42);
            let cases = args
                .get("cases")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .clamp(1, 100) as usize;
            let report = run_property_checks(
                &std::path::PathBuf::from(&session.workspace_path),
                seed,
                cases,
            )
            .map_err(McpError::from_core)?;
            json!(report)
        }
        "repolish_worktree" => {
            let session = resolve_backend_session(store, session_id, args)?;
            let repo = std::path::PathBuf::from(&session.repo_path);
            let op = args.get("op").and_then(Value::as_str).unwrap_or("list");
            match op {
                "add" => {
                    let raw_path = required_str(args, "path")?;
                    let dest = {
                        let candidate = std::path::PathBuf::from(raw_path);
                        if candidate.is_absolute() {
                            candidate
                        } else {
                            repo.join(candidate)
                        }
                    };
                    let branch = optional_str(args, "branch")?;
                    let created =
                        add_git_worktree(&repo, &dest, branch).map_err(McpError::from_core)?;
                    json!({"path": created.to_string_lossy(), "is_error": false})
                }
                _ => {
                    let output = list_git_worktrees(&repo).map_err(McpError::from_core)?;
                    json!({"worktrees": output, "is_error": false})
                }
            }
        }
        "repolish_skills" => json!({"skills": list_skills()}),
        "repolish_skill_read" => {
            let id = required_str(args, "id")?;
            let markdown = skill_markdown(id).ok_or_else(|| {
                McpError::new(
                    "not_found",
                    format!("unknown skill {id}"),
                    "Call repolish_skills for available ids.",
                )
            })?;
            json!({"id": id, "markdown": markdown})
        }
        _ => return Ok(None),
    };
    Ok(Some(payload))
}

fn prompt_definitions() -> Vec<Value> {
    list_skills()
        .into_iter()
        .map(|skill| {
            json!({
                "name": skill.id,
                "description": skill.description,
            })
        })
        .collect()
}

fn prompt_get(name: &str) -> Option<Value> {
    let markdown = skill_markdown(name)?;
    Some(json!({
        "description": format!("repolish skill {name}"),
        "messages": [{"role": "user", "content": {"type": "text", "text": markdown}}]
    }))
}

fn resource_definitions() -> Vec<Value> {
    let mut resources = vec![
        json!({
            "uri": "repolish://ontology",
            "name": "repolish algebraic ontology",
            "description": "Symbol definitions, ranges and invariants for audit/diagram kernels.",
            "mimeType": "application/json",
        }),
        json!({
                "uri": "repolish://playbook",
            "name": "repolish middleman playbook",
            "mimeType": "text/markdown",
        }),
    ];
    for skill in list_skills() {
        resources.push(json!({
            "uri": format!("repolish://skills/{}", skill.id),
            "name": skill.name,
            "description": skill.description,
            "mimeType": "text/markdown",
        }));
    }
    resources
}

fn resource_read(uri: &str) -> Option<Value> {
    let text = if uri == "repolish://ontology" {
        repolish_core::ontology_json()
    } else if uri == "repolish://playbook" {
        serde_json::to_string_pretty(&playbook()).unwrap_or_default()
    } else {
        let id = uri.strip_prefix("repolish://skills/")?;
        skill_markdown(id)?
    };
    Some(json!({
        "contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]
    }))
}

/// Handle one JSON-RPC MCP message for the loopback HTTP/SSE backend.
/// Returns `None` for notifications.
pub fn handle_backend_message(store: &Store, message: &Value) -> Option<Value> {
    handle_backend_message_for_session(store, None, message)
}

pub fn handle_backend_message_for_session(
    store: &Store,
    preferred_session: Option<&str>,
    message: &Value,
) -> Option<Value> {
    let id = message.get("id")?.clone();
    let method = message.get("method")?.as_str()?;
    let response = match method {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
            "serverInfo": {"name": "repolish", "version": SERVER_VERSION},
        }),
        "tools/list" => json!({"tools": backend_tool_definitions()}),
        "tools/call" => {
            let name = message
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = message
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = if repolish_runtime::tool_definitions()
                .iter()
                .any(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
            {
                match resolve_backend_session(store, preferred_session, &args) {
                    Ok(session) => {
                        let runtime = repolish_runtime::ToolRuntime::new(store.clone());
                        runtime
                            .request_tool_call(&session.id, name, &args)
                            .map(|result| serde_json::to_value(result).unwrap_or(Value::Null))
                            .map_err(|message| {
                                McpError::new(
                                    "tool_runtime_error",
                                    message,
                                    "Use only repolish_* tools inside the workspace.",
                                )
                            })
                    }
                    Err(error) => Err(error),
                }
            } else {
                call_control_tool(store, preferred_session, name, &args).and_then(|value| {
                    value.ok_or_else(|| {
                        McpError::new(
                            "unknown_tool",
                            format!("Unknown tool {name}"),
                            "Call tools/list.",
                        )
                    })
                })
            };
            match result {
                Ok(payload) => {
                    let summary = payload
                        .get("summary")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let detail = payload
                        .get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let text = if detail.trim().is_empty() {
                        if !summary.is_empty() {
                            summary
                        } else {
                            payload.to_string()
                        }
                    } else {
                        format!("{summary}\n\n{detail}")
                    };
                    let is_error = payload
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    json!({"content": [{"type": "text", "text": text}], "structuredContent": payload, "isError": is_error})
                }
                Err(error) => tool_error(&error),
            }
        }
        "prompts/list" => json!({"prompts": prompt_definitions()}),
        "prompts/get" => {
            let name = message
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            match prompt_get(name) {
                Some(payload) => payload,
                None => {
                    return Some(
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":format!("Unknown prompt: {name}")}}),
                    );
                }
            }
        }
        "resources/list" => json!({"resources": resource_definitions()}),
        "resources/read" => {
            let uri = message
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            match resource_read(uri) {
                Some(payload) => payload,
                None => {
                    return Some(
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":format!("Unknown resource: {uri}")}}),
                    );
                }
            }
        }
        "ping" => json!({}),
        _ => {
            return Some(
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":format!("Method not found: {method}")}}),
            );
        }
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": response}))
}
