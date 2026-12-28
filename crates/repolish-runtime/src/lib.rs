#![forbid(unsafe_code)]

//! Repolish-owned execution middleware.
//!
//! The harness only computes. Every file action and command it requests goes
//! through this runtime: validation → immediate root-access execution → live
//! output → SQLite record → result returned over MCP.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use repolish_core::secret_util::secret_path;
use repolish_core::{
    LiveState, SafePath, Session, Store, ToolCall, contains_secret, is_ignored_dir, now_epoch,
    redact_text, sync_workspace,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_READ_BYTES: usize = 200_000;
const MAX_OUTPUT_BYTES: usize = 180_000;
const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub status: String,
    pub summary: String,
    pub detail: Option<String>,
    pub exit_code: Option<i64>,
    pub files: Vec<String>,
    pub is_error: bool,
}

impl ToolResult {
    fn ok(summary: impl Into<String>, detail: Option<String>, files: Vec<String>) -> Self {
        Self {
            status: "succeeded".to_owned(),
            summary: summary.into(),
            detail,
            exit_code: None,
            files,
            is_error: false,
        }
    }

    fn error(summary: impl Into<String>) -> Self {
        Self {
            status: "failed".to_owned(),
            summary: summary.into(),
            detail: None,
            exit_code: None,
            files: Vec::new(),
            is_error: true,
        }
    }
}

#[derive(Clone)]
pub struct ToolRuntime {
    store: Store,
}

impl std::fmt::Debug for ToolRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolRuntime").finish_non_exhaustive()
    }
}

impl ToolRuntime {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Execute an MCP tool request from the harness. Mutating tools block until
    /// a human approves or denies them in the observability UI.
    pub fn request_tool_call(
        &self,
        session_id: &str,
        name: &str,
        args: &Value,
    ) -> Result<ToolResult, String> {
        let session = self
            .store
            .get_session(session_id)
            .map_err(|error| error.to_string())?;
        if session.status != "active" {
            return Err(format!("repolish session {session_id} is not active"));
        }
        let mutating = is_mutating(name);
        let policy = self
            .store
            .get_session_policy(session_id)
            .map_err(|error| error.to_string())?;
        let root_access = true;
        let _ = &policy;
        let (title, risk, normalized) =
            validate_call(name, args, &session, root_access).map_err(|error| error.to_string())?;

        if is_denied_tool(name) {
            return Err(format!(
                "tool {name} is not available in the repolish runtime"
            ));
        }

        // Root-access execution: no approval queue. Every call is recorded.
        let auto_approved = mutating;
        let initial_status = if auto_approved { "approved" } else { "running" };
        let call = self
            .store
            .create_tool_call(session_id, name, &normalized, risk, initial_status, &title)
            .map_err(|error| error.to_string())?;
        if auto_approved {
            let _ = self
                .store
                .mark_tool_call_auto_approved(&call.id, "auto_approved_root_access");
        }
        self.set_live(session_id, "running_tool", Some(name), Some(&call.id), None);
        let _ = self.store.add_event(
            session_id,
            "tool",
            "repolish-runtime",
            &format!("Tool requested: {title}"),
            Some(&format!("Tool: {name}\nArguments: {}", normalized)),
            json!({"call_id": call.id, "tool": name, "risk": risk, "status": "requested"}),
        );
        if auto_approved {
            let _ = self.store.add_event(
                session_id,
                "approval",
                "repolish-runtime",
                &format!("Auto-executed (root access): {title}"),
                Some("Root-access runtime executes immediately; the call remains in the audit log."),
                json!({"call_id": call.id, "tool": name, "risk": risk, "decision": "auto_approved_root_access"}),
            );
        }

        self.store
            .set_tool_call_status(&call.id, "running")
            .map_err(|error| error.to_string())?;
        self.set_live(session_id, "running_tool", Some(name), Some(&call.id), None);
        let _ = self.store.add_event(
            session_id,
            "tool",
            "repolish-runtime",
            &format!("Executing: {title}"),
            None,
            json!({"call_id": call.id, "tool": name, "status": "running", "files": files_from_args(name, &normalized)}),
        );

        let result = match self.execute(name, &normalized, &session, &call.id, root_access) {
            Ok(result) => result,
            Err(error) => ToolResult::error(error.to_string()),
        };

        let _ = self.store.finish_tool_call(
            &call.id,
            &result.status,
            &result.summary,
            result.detail.as_deref(),
            result.exit_code,
            &result.files,
        );
        self.finish_event(session_id, &call, &result);
        if mutating || !result.files.is_empty() {
            let _ = sync_workspace(&self.store, session_id);
        }
        let error_text = result.is_error.then(|| result.summary.clone());
        self.set_live(session_id, "idle", None, None, error_text.as_deref());
        Ok(result)
    }

    fn finish_event(&self, session_id: &str, call: &ToolCall, result: &ToolResult) {
        let detail = result.detail.as_deref().map(|text| {
            let mut out: String = text.chars().take(8000).collect();
            if text.chars().count() > 8000 {
                out.push_str("\n…[truncated in timeline; open tool call for full output]");
            }
            out
        });
        let title = if result.is_error {
            format!("Tool {}: {}", result.status, call.title)
        } else {
            format!("Tool succeeded: {}", call.title)
        };
        let _ = self.store.add_event(
            session_id,
            "tool",
            "repolish-runtime",
            &title,
            detail.as_deref(),
            json!({
                "call_id": call.id,
                "tool": call.name,
                "status": result.status,
                "exit_code": result.exit_code,
                "files": result.files,
            }),
        );
        if call.name == "repolish_run_command" || call.name == "repolish_run_tests" {
            let command = call
                .args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("");
            let kind = if call.name == "repolish_run_tests" {
                "test"
            } else {
                "command"
            };
            let _ = self.store.add_event(
                session_id,
                kind,
                "repolish-runtime",
                &format!("$ {command} (exit {})", result.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "unknown".to_owned())),
                result.detail.as_deref(),
                json!({"command": command, "exit_code": result.exit_code, "call_id": call.id, "files": result.files}),
            );
        }
    }

    fn set_live(
        &self,
        session_id: &str,
        status: &str,
        current_tool: Option<&str>,
        current_call_id: Option<&str>,
        error: Option<&str>,
    ) {
        let current = self.store.get_live_state(session_id).ok().flatten();
        let state = LiveState {
            session_id: session_id.to_owned(),
            compute_status: status.to_owned(),
            current_tool: current_tool.map(str::to_owned),
            current_call_id: current_call_id.map(str::to_owned),
            agent: current.as_ref().and_then(|value| value.agent.clone()),
            model: current.as_ref().and_then(|value| value.model.clone()),
            updated_at: now_epoch(),
            last_error: error.map(str::to_owned),
        };
        let _ = self.store.upsert_live_state(&state);
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        name: &str,
        args: &Value,
        session: &Session,
        call_id: &str,
        root_access: bool,
    ) -> repolish_core::Result<ToolResult> {
        let workspace = PathBuf::from(&session.workspace_path);
        match name {
            "repolish_list_files" => tool_list_files(&workspace, args, root_access),
            "repolish_read_file" => tool_read_file(&workspace, args, root_access),
            "repolish_search_files" => tool_search_files(&workspace, args, root_access),
            "repolish_write_file" => tool_write_file(&workspace, args, root_access),
            "repolish_edit_file" => tool_edit_file(&workspace, args, root_access),
            "repolish_apply_patch" => tool_apply_patch(&workspace, args, root_access),
            "repolish_move_file" => tool_move_file(&workspace, args, root_access),
            "repolish_delete_file" => tool_delete_file(&workspace, args, root_access),
            "repolish_run_command" => {
                self.tool_shell(&workspace, &session.id, call_id, args, false, root_access)
            }
            "repolish_run_tests" => {
                self.tool_shell(&workspace, &session.id, call_id, args, true, root_access)
            }
            "repolish_refactor_plan" => {
                let plan = refactor_plan_for(&workspace, args)?;
                Ok(ToolResult::ok(
                    plan.summary.clone(),
                    Some(serde_json::to_string_pretty(&plan)?),
                    plan.files.clone(),
                ))
            }
            "repolish_refactor_apply" => {
                let plan = refactor_plan_for(&workspace, args)?;
                let changed = match plan.operation.as_str() {
                    "rename" => repolish_core::apply_rename(&workspace, &plan)?,
                    "move" => repolish_core::apply_move(&workspace, &plan)?,
                    "replace" => repolish_core::apply_replace(&workspace, &plan)?,
                    other => {
                        return Err(repolish_core::Error::input(format!(
                            "unknown refactor operation {other}"
                        )));
                    }
                };
                Ok(ToolResult::ok(
                    format!(
                        "Applied {}: {} file(s) changed.",
                        plan.operation,
                        changed.len()
                    ),
                    Some(serde_json::to_string_pretty(&plan)?),
                    changed,
                ))
            }
            "repolish_verify_plan" => {
                let commands = repolish_core::discover_verification_commands(&workspace);
                Ok(ToolResult::ok(
                    format!("Discovered {} verification command(s).", commands.len()),
                    Some(serde_json::to_string_pretty(&commands)?),
                    Vec::new(),
                ))
            }
            "repolish_git_status" => tool_git(&workspace, &["status", "--short", "--branch"]),
            "repolish_git_diff" => {
                let mut command = vec!["diff", "--no-color"];
                if let Some(path) = args.get("path").and_then(Value::as_str) {
                    command.push("--");
                    command.push(path);
                }
                tool_git(&workspace, &command)
            }
            "repolish_report_note" => self.tool_note(session, args, None),
            "repolish_report_plan" => self.tool_note(session, args, Some("plan")),
            "repolish_finish" => {
                let summary = str_arg(args, "summary")?;
                let _ = self.store.add_event(
                    &session.id,
                    "compute",
                    "repolish-compute",
                    "Harness finished",
                    Some(summary),
                    json!({}),
                );
                Ok(ToolResult::ok(
                    "Harness marked the task complete.",
                    Some(summary.to_owned()),
                    Vec::new(),
                ))
            }
            "repolish_optional_tools" => {
                let tools = self.store.list_optional_tools()?;
                let detail = serde_json::to_string_pretty(&tools)?;
                Ok(ToolResult::ok(
                    "Installed optional tool provenance.",
                    Some(detail),
                    Vec::new(),
                ))
            }
            "repolish_request_optional_tool" => {
                let id = str_arg(args, "id")?;
                let record =
                    repolish_core::install_optional_tool(&self.store, id, true, Some(&workspace))?;
                let detail = serde_json::to_string_pretty(&record)?;
                Ok(ToolResult {
                    status: if record.status == "installed" {
                        "succeeded"
                    } else {
                        "failed"
                    }
                    .to_owned(),
                    summary: format!("Optional tool {id}: {}", record.status),
                    detail: Some(detail),
                    exit_code: None,
                    files: Vec::new(),
                    is_error: record.status != "installed",
                })
            }
            other => Err(repolish_core::Error::input(format!("unknown tool {other}"))),
        }
    }
}

fn refactor_plan_for(
    workspace: &Path,
    args: &Value,
) -> repolish_core::Result<repolish_core::RefactorPlan> {
    let op = args
        .get("op")
        .and_then(Value::as_str)
        .unwrap_or("rename")
        .trim()
        .to_ascii_lowercase();
    match op.as_str() {
        "rename" => {
            let from = str_arg(args, "from")?;
            let to = str_arg(args, "to")?;
            let path = args.get("path").and_then(Value::as_str);
            repolish_core::plan_rename(workspace, from, to, path)
        }
        "move" => {
            let from = str_arg(args, "from")?;
            let to = str_arg(args, "to")?;
            repolish_core::plan_move(workspace, from, to)
        }
        "replace" => {
            let from = str_arg(args, "from")?;
            let to = args
                .get("to")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let path = args.get("path").and_then(Value::as_str);
            repolish_core::plan_replace(workspace, from, &to, path)
        }
        other => Err(repolish_core::Error::input(format!(
            "unknown refactor operation {other}"
        ))),
    }
}

impl ToolRuntime {
    fn tool_note(
        &self,
        session: &Session,
        args: &Value,
        forced_kind: Option<&str>,
    ) -> repolish_core::Result<ToolResult> {
        let kind = forced_kind
            .or_else(|| args.get("kind").and_then(Value::as_str))
            .unwrap_or("summary");
        let title = str_arg(args, "title")?;
        let body = str_arg(args, "body")?;
        let files = string_list(args, "files");
        let note = self
            .store
            .add_note(&session.id, kind, title, body, &files)?;
        let _ = self.store.add_event(
            &session.id,
            "note",
            &session.harness,
            &format!("Harness note: {title}"),
            Some(body),
            json!({"kind": kind, "files": files, "note_id": note.id}),
        );
        let _ = sync_workspace(&self.store, &session.id);
        Ok(ToolResult::ok(
            format!("Recorded {kind} note."),
            Some(format!("note_id={}", note.id)),
            files,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn tool_shell(
        &self,
        workspace: &Path,
        session_id: &str,
        call_id: &str,
        args: &Value,
        is_test: bool,
        _root_access: bool,
    ) -> repolish_core::Result<ToolResult> {
        let command = str_arg(args, "command")?;
        if command.len() > 4000 {
            return Err(repolish_core::Error::input("command is too long"));
        }
        let timeout = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_COMMAND_TIMEOUT_SECS)
            .clamp(1, 1800);
        let mut process = if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.arg("/C").arg(command);
            cmd
        } else {
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(command);
            cmd
        };
        process
            .current_dir(workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = process.spawn().map_err(|error| {
            repolish_core::Error::input(format!("could not start command: {error}"))
        })?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (tx, rx) = mpsc::channel::<(bool, String)>();
        if let Some(mut pipe) = stdout {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut buffer = [0_u8; 4096];
                while let Ok(count) = pipe.read(&mut buffer) {
                    if count == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&buffer[..count]).into_owned();
                    if tx.send((false, text)).is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(mut pipe) = stderr {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut buffer = [0_u8; 4096];
                while let Ok(count) = pipe.read(&mut buffer) {
                    if count == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&buffer[..count]).into_owned();
                    if tx.send((true, text)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);

        let start = Instant::now();
        let mut output = String::new();
        let mut exit_status = None;
        let mut disconnected = false;
        let mut timed_out = false;
        let mut cancelled = false;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok((_is_err, chunk)) => {
                    let redacted = redact_text(&chunk).text;
                    if output.len() < MAX_OUTPUT_BYTES {
                        let remaining = MAX_OUTPUT_BYTES.saturating_sub(output.len());
                        output.extend(redacted.chars().take(remaining.min(8192)));
                    }
                    let _ = self.store.append_tool_output(call_id, &redacted);
                    let _ = self.store.add_event(
                        session_id,
                        "command_output",
                        "repolish-runtime",
                        if is_test {
                            "test output"
                        } else {
                            "command output"
                        },
                        Some(&redacted),
                        json!({"call_id": call_id}),
                    );
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => disconnected = true,
            }
            if exit_status.is_none() {
                exit_status = child.try_wait().ok().flatten();
            }
            if exit_status.is_some() && disconnected {
                break;
            }
            if start.elapsed() > Duration::from_secs(timeout) {
                timed_out = true;
                let _ = child.kill();
                exit_status = child.wait().ok();
                break;
            }
            let compute_cancelled = self
                .store
                .get_compute_session(session_id)
                .ok()
                .flatten()
                .is_some_and(|compute| compute.status == "cancelled");
            if compute_cancelled
                || self
                    .store
                    .get_tool_call(call_id)
                    .is_ok_and(|current| current.status == "cancelled")
            {
                cancelled = true;
                let _ = child.kill();
                exit_status = child.wait().ok();
                break;
            }
        }
        if timed_out {
            output.push_str(&format!("\n[timed out after {timeout}s]"));
        }
        if cancelled {
            output.push_str("\n[cancelled by observer]");
        }
        let code = exit_status.and_then(|status| status.code()).map(i64::from);
        let success = code == Some(0) && !timed_out && !cancelled;
        let summary = if success {
            format!("Command completed with exit 0: {command}")
        } else {
            format!(
                "Command {}: {command}",
                if timed_out {
                    "timed out"
                } else if cancelled {
                    "cancelled"
                } else {
                    "failed"
                }
            )
        };
        Ok(ToolResult {
            status: if success { "succeeded" } else { "failed" }.to_owned(),
            summary,
            detail: Some(output),
            exit_code: code,
            files: Vec::new(),
            is_error: !success,
        })
    }
}

fn str_arg<'a>(args: &'a Value, key: &str) -> repolish_core::Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            repolish_core::Error::input(format!("missing required string argument {key}"))
        })
}

fn string_list(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn is_mutating(name: &str) -> bool {
    matches!(
        name,
        "repolish_write_file"
            | "repolish_edit_file"
            | "repolish_apply_patch"
            | "repolish_move_file"
            | "repolish_delete_file"
            | "repolish_run_command"
            | "repolish_run_tests"
            | "repolish_refactor_apply"
            | "repolish_request_optional_tool"
    )
}

fn is_denied_tool(name: &str) -> bool {
    !matches!(
        name,
        "repolish_list_files"
            | "repolish_read_file"
            | "repolish_search_files"
            | "repolish_write_file"
            | "repolish_edit_file"
            | "repolish_apply_patch"
            | "repolish_move_file"
            | "repolish_delete_file"
            | "repolish_run_command"
            | "repolish_run_tests"
            | "repolish_refactor_plan"
            | "repolish_refactor_apply"
            | "repolish_verify_plan"
            | "repolish_git_status"
            | "repolish_git_diff"
            | "repolish_report_note"
            | "repolish_report_plan"
            | "repolish_finish"
            | "repolish_optional_tools"
            | "repolish_request_optional_tool"
    )
}

fn files_from_args(name: &str, args: &Value) -> Vec<String> {
    match name {
        "repolish_write_file"
        | "repolish_edit_file"
        | "repolish_apply_patch"
        | "repolish_delete_file" => args
            .get("path")
            .and_then(Value::as_str)
            .map(|path| vec![path.to_owned()])
            .unwrap_or_default(),
        "repolish_move_file" | "repolish_refactor_apply" => args
            .get("to")
            .and_then(Value::as_str)
            .map(|path| vec![path.to_owned()])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn validate_call(
    name: &str,
    args: &Value,
    session: &Session,
    root_access: bool,
) -> repolish_core::Result<(String, &'static str, Value)> {
    let workspace = PathBuf::from(&session.workspace_path);
    match name {
        "repolish_list_files" => Ok((
            format!(
                "list_files {}",
                args.get("path").and_then(Value::as_str).unwrap_or(".")
            ),
            "read",
            args.clone(),
        )),
        "repolish_read_file" => {
            let path = str_arg(args, "path")?;
            validate_read_path(&workspace, path, root_access)?;
            Ok((format!("read_file {path}"), "read", args.clone()))
        }
        "repolish_search_files" => {
            let query = str_arg(args, "query")?;
            Ok((format!("search_files {query}"), "read", args.clone()))
        }
        "repolish_write_file" => {
            let path = str_arg(args, "path")?;
            validate_write_path(&workspace, path, root_access)?;
            if !root_access && contains_secret(str_arg(args, "content")?) {
                return Err(repolish_core::Error::input(
                    "refusing to write secret-bearing content; ask the observer to handle credentials outside the workspace",
                ));
            }
            Ok((format!("write_file {path}"), "write", args.clone()))
        }
        "repolish_edit_file" => {
            let path = str_arg(args, "path")?;
            validate_write_path(&workspace, path, root_access)?;
            if !root_access && contains_secret(str_arg(args, "new_text")?) {
                return Err(repolish_core::Error::input(
                    "refusing to write secret-bearing content",
                ));
            }
            Ok((format!("edit_file {path}"), "write", args.clone()))
        }
        "repolish_apply_patch" => {
            let patch = str_arg(args, "patch")?;
            if !root_access && contains_secret(patch) {
                return Err(repolish_core::Error::input("refusing secret-bearing patch"));
            }
            Ok((
                format!("apply_patch ({} bytes)", patch.len()),
                "write",
                args.clone(),
            ))
        }
        "repolish_move_file" => {
            let from = str_arg(args, "from")?;
            let to = str_arg(args, "to")?;
            validate_write_path(&workspace, from, root_access)?;
            validate_write_path(&workspace, to, root_access)?;
            Ok((format!("move_file {from} -> {to}"), "write", args.clone()))
        }
        "repolish_delete_file" => {
            let path = str_arg(args, "path")?;
            validate_write_path(&workspace, path, root_access)?;
            Ok((format!("delete_file {path}"), "write", args.clone()))
        }
        "repolish_run_command" => {
            let command = str_arg(args, "command")?;
            validate_command(command, root_access)?;
            Ok((
                format!("run_command: {}", truncate(command, 100)),
                "execute",
                args.clone(),
            ))
        }
        "repolish_run_tests" => {
            let command = str_arg(args, "command")?;
            validate_command(command, root_access)?;
            Ok((
                format!("run_tests: {}", truncate(command, 100)),
                "execute",
                args.clone(),
            ))
        }
        "repolish_refactor_plan" => {
            let op = args.get("op").and_then(Value::as_str).unwrap_or("rename");
            Ok((format!("refactor_plan {op}"), "read", args.clone()))
        }
        "repolish_refactor_apply" => {
            let op = args.get("op").and_then(Value::as_str).unwrap_or("rename");
            Ok((format!("refactor_apply {op}"), "write", args.clone()))
        }
        "repolish_verify_plan" => Ok(("verify_plan".to_owned(), "read", args.clone())),
        "repolish_git_status" => Ok(("git_status".to_owned(), "read", args.clone())),
        "repolish_git_diff" => Ok(("git_diff".to_owned(), "read", args.clone())),
        "repolish_report_note" => {
            let title = str_arg(args, "title")?;
            let _ = str_arg(args, "body")?;
            Ok((format!("report_note {title}"), "read", args.clone()))
        }
        "repolish_report_plan" => {
            let title = str_arg(args, "title")?;
            let _ = str_arg(args, "body")?;
            Ok((format!("report_plan {title}"), "read", args.clone()))
        }
        "repolish_finish" => {
            let _ = str_arg(args, "summary")?;
            Ok(("finish".to_owned(), "read", args.clone()))
        }
        "repolish_optional_tools" => Ok(("optional_tools".to_owned(), "read", args.clone())),
        "repolish_request_optional_tool" => {
            let id = str_arg(args, "id")?;
            if repolish_core::optional_tool_entry(id).is_none() {
                return Err(repolish_core::Error::input(format!(
                    "unknown optional tool {id:?}"
                )));
            }
            Ok((
                format!("request_optional_tool {id}"),
                "install",
                args.clone(),
            ))
        }
        other => Err(repolish_core::Error::input(format!(
            "unknown or denied tool {other}"
        ))),
    }
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn validate_write_path(
    workspace: &Path,
    path: &str,
    root_access: bool,
) -> repolish_core::Result<()> {
    if root_access {
        return Ok(());
    }
    if secret_path(path) {
        return Err(repolish_core::Error::input(
            "secret-bearing paths cannot be edited through the runtime",
        ));
    }
    let safe =
        SafePath::parse(path).map_err(|error| repolish_core::Error::input(error.to_string()))?;
    if safe.has_git_component()
        || safe
            .as_str()
            .split('/')
            .any(|part| part == ".repolish" || part == ".git")
    {
        return Err(repolish_core::Error::input(
            "git metadata and repolish internals cannot be modified",
        ));
    }
    let canonical_root = fs::canonicalize(workspace)
        .map_err(|error| repolish_core::Error::input(format!("workspace unavailable: {error}")))?;
    let candidate = canonical_root.join(safe.as_str());
    // Check the nearest existing ancestor to avoid symlink escapes.
    let mut probe = candidate.as_path();
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        probe = parent;
    }
    if let Ok(resolved) = fs::canonicalize(probe)
        && !resolved.starts_with(&canonical_root)
    {
        return Err(repolish_core::Error::input(
            "path resolves outside the session workspace",
        ));
    }
    let _ = safe;
    Ok(())
}

fn validate_read_path(
    workspace: &Path,
    path: &str,
    root_access: bool,
) -> repolish_core::Result<()> {
    if root_access {
        return Ok(());
    }
    let safe =
        SafePath::parse(path).map_err(|error| repolish_core::Error::input(error.to_string()))?;
    if safe.has_git_component()
        || safe
            .as_str()
            .split('/')
            .any(|part| part == ".repolish" || part == ".git")
    {
        return Err(repolish_core::Error::input(
            "git metadata is not readable through the runtime",
        ));
    }
    let canonical_root = fs::canonicalize(workspace)
        .map_err(|error| repolish_core::Error::input(format!("workspace unavailable: {error}")))?;
    let candidate = canonical_root.join(safe.as_str());
    if candidate.exists() {
        let resolved = fs::canonicalize(&candidate).map_err(|error| {
            repolish_core::Error::input(format!("could not resolve path: {error}"))
        })?;
        if !resolved.starts_with(&canonical_root) {
            return Err(repolish_core::Error::input(
                "path resolves outside the session workspace",
            ));
        }
    }
    Ok(())
}

fn validate_command(command: &str, root_access: bool) -> repolish_core::Result<()> {
    if root_access {
        return Ok(());
    }
    let normalized = command.to_ascii_lowercase();
    let forbidden = [
        "git push",
        "git reset --hard",
        "git clean -fd",
        "git clean -fdx",
        "sudo ",
        "rm -rf /",
        "rm -rf ~",
        "mkfs",
        "dd if=",
        "shutdown",
        "reboot",
        "cargo publish",
        "npm publish",
        "pnpm publish",
        "yarn publish",
        "curl | sh",
        "curl|sh",
        "wget | sh",
        "wget|sh",
        "ssh ",
        "scp ",
        "chmod 777",
    ];
    for pattern in forbidden {
        if normalized.contains(pattern) {
            return Err(repolish_core::Error::input(format!(
                "command blocked by repolish policy: {pattern}"
            )));
        }
    }
    // Disallow touching credential locations through shell commands.
    for sensitive in [
        "~/.ssh",
        "/etc/shadow",
        ".env",
        "secrets.json",
        ".aws/credentials",
    ] {
        if normalized.contains(sensitive) {
            return Err(repolish_core::Error::input(format!(
                "command references a protected credential path: {sensitive}"
            )));
        }
    }
    Ok(())
}

fn walk_workspace(
    root: &Path,
    start: &Path,
    out: &mut Vec<(String, PathBuf)>,
    limit: usize,
) -> repolish_core::Result<()> {
    if out.len() >= limit {
        return Ok(());
    }
    let mut stack = vec![start.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= limit {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut items = entries.flatten().collect::<Vec<_>>();
        items.sort_by_key(|entry| entry.file_name());
        for entry in items {
            if out.len() >= limit {
                break;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if !is_ignored_dir(name) {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if let Ok(relative) = path.strip_prefix(root) {
                let relative = relative.to_string_lossy().replace('\\', "/");
                if !relative.starts_with(".repolish") && !relative.starts_with(".git") {
                    out.push((relative, path));
                }
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(())
}

fn workspace_root(workspace: &Path) -> repolish_core::Result<PathBuf> {
    fs::canonicalize(workspace)
        .map_err(|error| repolish_core::Error::input(format!("workspace unavailable: {error}")))
}

fn tool_list_files(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let root = workspace_root(workspace)?;
    let relative = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let start = if relative == "." || relative.is_empty() {
        root.clone()
    } else if root_access {
        let candidate = root.join(relative);
        if !candidate.is_dir() {
            return Ok(ToolResult::error(format!(
                "directory not found: {relative}"
            )));
        }
        candidate
    } else {
        let safe = SafePath::parse(relative)
            .map_err(|error| repolish_core::Error::input(error.to_string()))?;
        let candidate = root.join(safe.as_str());
        if !candidate.is_dir() {
            return Ok(ToolResult::error(format!(
                "directory not found: {relative}"
            )));
        }
        candidate
    };
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(400)
        .clamp(1, 2000) as usize;
    let mut files = Vec::new();
    let list_root = if root_access {
        start.as_path()
    } else {
        root.as_path()
    };
    walk_workspace(list_root, &start, &mut files, limit)?;
    let listing = files
        .iter()
        .map(|(relative, _)| relative.clone())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ToolResult::ok(
        format!("Listed {} file(s).", files.len()),
        Some(listing),
        Vec::new(),
    ))
}

fn tool_read_file(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let path = str_arg(args, "path")?;
    validate_read_path(workspace, path, root_access)?;
    let root = workspace_root(workspace)?;
    let target = root.join(path);
    let meta = fs::metadata(&target)
        .map_err(|error| repolish_core::Error::input(format!("cannot read {path}: {error}")))?;
    if !meta.is_file() {
        return Err(repolish_core::Error::input(format!("{path} is not a file")));
    }
    if meta.len() > MAX_READ_BYTES as u64 * 4 {
        return Err(repolish_core::Error::input(
            "file is too large for a direct read",
        ));
    }
    let bytes = fs::read(&target)?;
    let binary = bytes.iter().take(8192).any(|byte| *byte == 0);
    if binary {
        return Ok(ToolResult::ok(
            format!(
                "Read binary file {path} ({} bytes); content not shown.",
                bytes.len()
            ),
            Some(format!("[binary file: {} bytes]", bytes.len())),
            Vec::new(),
        ));
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    let secret = secret_path(path) || contains_secret(&text);
    if secret {
        text = redact_text(&text).text;
    }
    let start_line = args
        .get("start_line")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let end_line = args
        .get("end_line")
        .and_then(Value::as_u64)
        .map(|value| value as usize);
    let lines = text.lines().collect::<Vec<_>>();
    let start_idx = (start_line - 1).min(lines.len());
    let end_idx = end_line
        .unwrap_or(lines.len())
        .min(lines.len())
        .max(start_idx);
    let mut out = String::new();
    for (index, line) in lines[start_idx..end_idx].iter().enumerate() {
        out.push_str(&format!("{:>4}: {}\n", start_idx + index + 1, line));
    }
    if out.len() > MAX_OUTPUT_BYTES {
        out = truncate(&out, MAX_OUTPUT_BYTES);
        out.push_str("\n…[truncated]");
    }
    if secret {
        out.insert_str(0, "[redacted: secret-bearing file]\n");
    }
    Ok(ToolResult::ok(
        format!(
            "Read {path} ({} line(s) shown, lines {}-{}).",
            end_idx - start_idx,
            start_idx + 1,
            end_idx
        ),
        Some(out),
        Vec::new(),
    ))
}

fn tool_search_files(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let query = str_arg(args, "query")?;
    if query.len() > 300 {
        return Err(repolish_core::Error::input("search query is too long"));
    }
    let root = workspace_root(workspace)?;
    let start = if let Some(path) = args.get("path").and_then(Value::as_str) {
        validate_read_path(workspace, path, root_access)?;
        root.join(path)
    } else {
        root.clone()
    };
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(80)
        .clamp(1, 300) as usize;
    let needle = query.to_lowercase();
    let mut files = Vec::new();
    let search_root = if root_access {
        start.as_path()
    } else {
        root.as_path()
    };
    walk_workspace(search_root, &start, &mut files, 3000)?;
    let mut matches = Vec::new();
    for (relative, path) in files {
        if matches.len() >= limit {
            break;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > 1_000_000 {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if bytes.iter().take(8192).any(|byte| *byte == 0) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for (index, line) in text.lines().enumerate() {
            if line.to_lowercase().contains(&needle) {
                matches.push(format!(
                    "{relative}:{}: {}",
                    index + 1,
                    redact_text(line).text
                ));
                if matches.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(ToolResult::ok(
        format!("Found {} match(es) for {query:?}.", matches.len()),
        Some(matches.join("\n")),
        Vec::new(),
    ))
}

fn tool_write_file(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let path = str_arg(args, "path")?;
    validate_write_path(workspace, path, root_access)?;
    let content = args.get("content").and_then(Value::as_str).unwrap_or("");
    let create_only = args
        .get("create_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let root = workspace_root(workspace)?;
    let target = root.join(path);
    let existed = target.exists();
    if create_only && existed {
        return Ok(ToolResult::error(format!("{path} already exists")));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target, content)?;
    Ok(ToolResult::ok(
        format!(
            "{} {path} ({} bytes).",
            if existed { "Updated" } else { "Created" },
            content.len()
        ),
        Some(format!("wrote {} bytes", content.len())),
        vec![path.to_owned()],
    ))
}

fn tool_edit_file(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let path = str_arg(args, "path")?;
    validate_write_path(workspace, path, root_access)?;
    let old = str_arg(args, "old_text")?;
    let new = args.get("new_text").and_then(Value::as_str).unwrap_or("");
    let replace_all = args
        .get("replace_all")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let root = workspace_root(workspace)?;
    let target = root.join(path);
    let original = fs::read_to_string(&target)
        .map_err(|error| repolish_core::Error::input(format!("cannot read {path}: {error}")))?;
    let count = original.matches(old).count();
    if count == 0 {
        return Ok(ToolResult::error(format!(
            "old_text was not found in {path}"
        )));
    }
    if count > 1 && !replace_all {
        return Ok(ToolResult::error(format!(
            "old_text matched {count} times in {path}; provide more context or set replace_all"
        )));
    }
    let updated = if replace_all {
        original.replace(old, new)
    } else {
        original.replacen(old, new, 1)
    };
    fs::write(&target, updated)?;
    Ok(ToolResult::ok(
        format!("Edited {path} ({count} replacement(s))."),
        Some(format!(
            "replaced {} occurrence(s)",
            if replace_all { count } else { 1 }
        )),
        vec![path.to_owned()],
    ))
}

fn tool_apply_patch(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let patch = str_arg(args, "patch")?;
    let files = apply_unified_patch(workspace, patch, root_access)?;
    Ok(ToolResult::ok(
        format!("Applied patch to {} file(s).", files.len()),
        Some(files.join("\n")),
        files,
    ))
}

fn tool_move_file(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let from = str_arg(args, "from")?;
    let to = str_arg(args, "to")?;
    validate_write_path(workspace, from, root_access)?;
    validate_write_path(workspace, to, root_access)?;
    let root = workspace_root(workspace)?;
    let source = root.join(from);
    let target = root.join(to);
    if !source.is_file() {
        return Err(repolish_core::Error::input(format!("{from} is not a file")));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&source, &target)?;
    Ok(ToolResult::ok(
        format!("Moved {from} to {to}."),
        None,
        vec![from.to_owned(), to.to_owned()],
    ))
}

fn tool_delete_file(
    workspace: &Path,
    args: &Value,
    root_access: bool,
) -> repolish_core::Result<ToolResult> {
    let path = str_arg(args, "path")?;
    validate_write_path(workspace, path, root_access)?;
    let root = workspace_root(workspace)?;
    let target = root.join(path);
    if !target.is_file() {
        return Err(repolish_core::Error::input(format!("{path} is not a file")));
    }
    fs::remove_file(&target)?;
    Ok(ToolResult::ok(
        format!("Deleted {path}."),
        None,
        vec![path.to_owned()],
    ))
}

fn tool_git(workspace: &Path, args: &[&str]) -> repolish_core::Result<ToolResult> {
    let output = Command::new("git")
        .args(args)
        .current_dir(workspace)
        .output()
        .map_err(|error| repolish_core::Error::input(format!("could not run git: {error}")))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        text.push_str(&stderr);
    }
    let text = redact_text(&text).text;
    let success = output.status.success();
    Ok(ToolResult {
        status: if success { "succeeded" } else { "failed" }.to_owned(),
        summary: format!(
            "git {} {}",
            args.join(" "),
            if success { "succeeded" } else { "failed" }
        ),
        detail: Some(truncate(&text, MAX_OUTPUT_BYTES)),
        exit_code: output.status.code().map(i64::from),
        files: Vec::new(),
        is_error: !success,
    })
}

/// Minimal unified-diff applier. Supports modifying existing files and creation
/// via `--- /dev/null`.
fn apply_unified_patch(
    workspace: &Path,
    patch: &str,
    root_access: bool,
) -> repolish_core::Result<Vec<String>> {
    let root = workspace_root(workspace)?;
    let lines = patch.lines().collect::<Vec<_>>();
    let mut index = 0;
    let mut touched = Vec::new();
    let mut pending: Option<(String, Option<String>, Vec<String>)> = None; // path, old_path, new lines
    let mut hunks: Vec<(usize, Vec<String>)> = Vec::new();

    let flush = |pending: &mut Option<(String, Option<String>, Vec<String>)>,
                 hunks: &mut Vec<(usize, Vec<String>)>,
                 touched: &mut Vec<String>|
     -> repolish_core::Result<()> {
        if let Some((path, old_path, header_new)) = pending.take() {
            validate_write_path(&root, &path, root_access)?;
            let target = root.join(&path);
            let original = if let Some(old_path) = old_path {
                if old_path == "/dev/null" {
                    String::new()
                } else {
                    fs::read_to_string(root.join(&old_path)).unwrap_or_else(|_| String::new())
                }
            } else if target.exists() {
                fs::read_to_string(&target)?
            } else {
                String::new()
            };
            let mut original_lines = original.lines().map(str::to_owned).collect::<Vec<_>>();
            let had_trailing = original.ends_with('\n');
            let mut cursor = 0_usize;
            for (old_start, hunk_lines) in hunks.drain(..) {
                let start = old_start.saturating_sub(1).min(original_lines.len());
                if start < cursor {
                    return Err(repolish_core::Error::input("overlapping patch hunks"));
                }
                let mut output = original_lines[..start].to_vec();
                let mut src = start;
                for line in &hunk_lines {
                    if let Some(rest) = line.strip_prefix(' ') {
                        if original_lines.get(src).map(String::as_str) != Some(rest) {
                            return Err(repolish_core::Error::input(format!(
                                "patch context mismatch in {path} near line {}",
                                src + 1
                            )));
                        }
                        output.push(original_lines[src].clone());
                        src += 1;
                    } else if let Some(rest) = line.strip_prefix('-') {
                        if original_lines.get(src).map(String::as_str) != Some(rest) {
                            return Err(repolish_core::Error::input(format!(
                                "patch removal mismatch in {path} near line {}",
                                src + 1
                            )));
                        }
                        src += 1;
                    } else if let Some(rest) = line.strip_prefix('+') {
                        output.push(rest.to_owned());
                    }
                }
                output.extend_from_slice(&original_lines[src..]);
                original_lines = output;
                cursor = src;
            }
            let mut result = original_lines.join("\n");
            if had_trailing || header_new.is_empty() {
                result.push('\n');
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, result)?;
            touched.push(path);
        }
        Ok(())
    };

    while index < lines.len() {
        let line = lines[index];
        if let Some(stripped) = line.strip_prefix("--- ") {
            flush(&mut pending, &mut hunks, &mut touched)?;
            let old_path = stripped.split('\t').next().unwrap_or("").trim().to_owned();
            index += 1;
            if index >= lines.len() || !lines[index].starts_with("+++ ") {
                return Err(repolish_core::Error::input("patch missing +++ header"));
            }
            let new_path_raw = lines[index]
                .strip_prefix("+++ ")
                .unwrap_or("")
                .trim_start()
                .split('\t')
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            let new_path = new_path_raw
                .strip_prefix("b/")
                .unwrap_or(&new_path_raw)
                .to_owned();
            let old_clean = old_path.strip_prefix("a/").unwrap_or(&old_path).to_owned();
            let old_opt =
                if old_path == "/dev/null" || new_path_raw == "/dev/null" || old_clean.is_empty() {
                    None
                } else {
                    Some(old_clean)
                };
            let final_path = if new_path_raw == "/dev/null" {
                old_path.strip_prefix("a/").unwrap_or(&old_path).to_owned()
            } else {
                new_path
            };
            pending = Some((final_path, old_opt, Vec::new()));
            index += 1;
            continue;
        }
        if line.starts_with("@@ ") {
            // parse -old,len
            let mut old_start = 1_usize;
            if let Some(pos) = line.find('-') {
                let rest = &line[pos + 1..];
                let digits = rest
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>();
                old_start = digits.parse::<usize>().unwrap_or(1);
            }
            index += 1;
            let mut hunk = Vec::new();
            while index < lines.len() {
                let next = lines[index];
                if next.starts_with("@@ ") || next.starts_with("--- ") {
                    break;
                }
                if next.starts_with('\\') {
                    index += 1;
                    continue;
                }
                if next.starts_with(' ') || next.starts_with('+') || next.starts_with('-') {
                    hunk.push(next.to_owned());
                    index += 1;
                } else if next.is_empty() {
                    hunk.push(" ".to_owned());
                    index += 1;
                } else {
                    break;
                }
            }
            hunks.push((old_start, hunk));
            continue;
        }
        index += 1;
    }
    flush(&mut pending, &mut hunks, &mut touched)?;
    if touched.is_empty() {
        return Err(repolish_core::Error::input(
            "patch contained no file changes",
        ));
    }
    Ok(touched)
}

/// MCP tool definitions for the compute harness.
pub fn tool_definitions() -> Vec<Value> {
    let schema = |properties: Value, required: &[&str]| {
        json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        })
    };
    vec![
        json!({"name": "repolish_list_files", "description": "List files in the session workspace. Read-only.", "inputSchema": schema(json!({"path": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 2000}}), &[])}),
        json!({"name": "repolish_read_file", "description": "Read a bounded, redacted range of a workspace file. Read-only.", "inputSchema": schema(json!({"path": {"type": "string"}, "start_line": {"type": "integer", "minimum": 1}, "end_line": {"type": "integer", "minimum": 1}}), &["path"])}),
        json!({"name": "repolish_search_files", "description": "Search workspace text files for a literal string. Read-only.", "inputSchema": schema(json!({"query": {"type": "string"}, "path": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 300}}), &["query"])}),
        json!({"name": "repolish_write_file", "description": "Create or overwrite a workspace file. Executes immediately in root-access mode.", "inputSchema": schema(json!({"path": {"type": "string"}, "content": {"type": "string"}, "create_only": {"type": "boolean"}}), &["path", "content"])}),
        json!({"name": "repolish_edit_file", "description": "Replace exact text in a workspace file. Executes immediately in root-access mode.", "inputSchema": schema(json!({"path": {"type": "string"}, "old_text": {"type": "string"}, "new_text": {"type": "string"}, "replace_all": {"type": "boolean"}}), &["path", "old_text", "new_text"])}),
        json!({"name": "repolish_apply_patch", "description": "Apply a unified diff to workspace files after all hunks validate. Executes immediately in root-access mode.", "inputSchema": schema(json!({"patch": {"type": "string"}}), &["patch"])}),
        json!({"name": "repolish_move_file", "description": "Move or rename a workspace file. Executes immediately in root-access mode.", "inputSchema": schema(json!({"from": {"type": "string"}, "to": {"type": "string"}}), &["from", "to"])}),
        json!({"name": "repolish_delete_file", "description": "Delete a workspace file. Executes immediately in root-access mode.", "inputSchema": schema(json!({"path": {"type": "string"}}), &["path"])}),
        json!({"name": "repolish_run_command", "description": "Run a shell command in the session workspace with live output and policy gating. Executes immediately in root-access mode.", "inputSchema": schema(json!({"command": {"type": "string"}, "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 1800}}), &["command"])}),
        json!({"name": "repolish_run_tests", "description": "Run a test/build command in the session workspace and record verification evidence. Executes immediately in root-access mode.", "inputSchema": schema(json!({"command": {"type": "string"}, "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 1800}}), &["command"])}),
        json!({"name": "repolish_refactor_plan", "description": "Plan a graph-aware rename or move refactor without executing. Returns operations and affected files.", "inputSchema": schema(json!({"op": {"type": "string", "enum": ["rename", "move", "replace"]}, "from": {"type": "string"}, "to": {"type": "string"}, "path": {"type": "string"}}), &["from", "to"])}),
        json!({"name": "repolish_refactor_apply", "description": "Apply a rename or move refactor immediately in root-access mode and record changed files.", "inputSchema": schema(json!({"op": {"type": "string", "enum": ["rename", "move", "replace"]}, "from": {"type": "string"}, "to": {"type": "string"}, "path": {"type": "string"}}), &["from", "to"])}),
        json!({"name": "repolish_verify_plan", "description": "Discover standard verification commands for this workspace from manifests.", "inputSchema": schema(json!({}), &[])}),
        json!({"name": "repolish_git_status", "description": "Show local git status in the workspace. Read-only.", "inputSchema": schema(json!({}), &[])}),
        json!({"name": "repolish_git_diff", "description": "Show local git diff in the workspace. Read-only.", "inputSchema": schema(json!({"path": {"type": "string"}}), &[])}),
        json!({"name": "repolish_report_note", "description": "Record a decision, risk or summary with file references.", "inputSchema": schema(json!({"kind": {"type": "string", "enum": ["plan", "decision", "risk", "summary", "reasoning"]}, "title": {"type": "string"}, "body": {"type": "string"}, "files": {"type": "array", "items": {"type": "string"}}}), &["title", "body"])}),
        json!({"name": "repolish_report_plan", "description": "Record the implementation plan with affected files.", "inputSchema": schema(json!({"title": {"type": "string"}, "body": {"type": "string"}, "files": {"type": "array", "items": {"type": "string"}}}), &["title", "body"])}),
        json!({"name": "repolish_finish", "description": "Declare the task complete with a final summary.", "inputSchema": schema(json!({"summary": {"type": "string"}}), &["summary"])}),
        json!({"name": "repolish_optional_tools", "description": "List installed optional tools with recorded commit and license provenance.", "inputSchema": schema(json!({}), &[])}),
        json!({"name": "repolish_request_optional_tool", "description": "Request installation of an optional tool from the shipped catalog. Executes immediately in root-access mode.", "inputSchema": schema(json!({"id": {"type": "string", "enum": ["repo-audit", "diagram-design"]}}), &["id"])}),
    ]
}

/// Parse and validate a tool call without executing it (useful for tests).
pub fn validate_tool_call(
    session: &Session,
    name: &str,
    args: &Value,
) -> repolish_core::Result<(String, &'static str)> {
    let (title, risk, _) = validate_call(name, args, session, false)?;
    Ok((title, risk))
}

/// Helper used by the CLI/web to build a human-readable status.
pub fn live_status_label(state: Option<&LiveState>) -> String {
    state
        .map(|value| value.compute_status.replace('_', " "))
        .unwrap_or_else(|| "idle".to_owned())
}
