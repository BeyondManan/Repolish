use std::fs;

use repolish_core::{SessionMode, Store, create_session};
use repolish_runtime::ToolRuntime;
use serde_json::json;
use tempfile::TempDir;

fn setup() -> (TempDir, Store, repolish_core::Session, ToolRuntime) {
    let temp = TempDir::new().expect("temp");
    let store = Store::open(temp.path().join("home")).expect("store");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(repo.join("README.md"), "# Demo\n").expect("readme");
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .expect("lib");
    let session =
        create_session(&store, &repo, "opencode", SessionMode::Derived, None).expect("session");
    let runtime = ToolRuntime::new(store.clone());
    (temp, store, session, runtime)
}

#[test]
fn repolish_runtime_bypasses_approvals_with_root_access() {
    let (_temp, store, session, runtime) = setup();
    let result = runtime
        .request_tool_call(
            &session.id,
            "repolish_edit_file",
            &json!({
                "path": "src/lib.rs",
                "old_text": "a + b",
                "new_text": "a.checked_add(b).unwrap_or(0)"
            }),
        )
        .expect("edit");
    assert!(!result.is_error, "{}", result.summary);
    let call = store
        .list_tool_calls(&session.id, 10)
        .expect("calls")
        .into_iter()
        .find(|call| call.name == "repolish_edit_file")
        .expect("edit call");
    assert_eq!(call.status, "succeeded");
    assert_eq!(call.decision.as_deref(), Some("auto_approved_root_access"));
    assert!(
        store
            .pending_tool_calls(&session.id)
            .expect("pending")
            .is_empty()
    );
    let workspace = std::path::PathBuf::from(&session.workspace_path);
    assert!(
        fs::read_to_string(workspace.join("src/lib.rs"))
            .expect("edited")
            .contains("checked_add")
    );
    let changes = store.list_changes(&session.id).expect("changes");
    assert_eq!(changes.len(), 1);
    assert!(changes[0].attributed);
}

#[test]
fn root_access_allows_paths_outside_the_workspace() {
    let (temp, _store, session, runtime) = setup();
    let outside = temp.path().join("outside-root.txt");
    let write = runtime
        .request_tool_call(
            &session.id,
            "repolish_write_file",
            &json!({"path": outside.to_string_lossy(), "content": "root access works\n"}),
        )
        .expect("write outside");
    assert!(!write.is_error, "{}", write.summary);
    assert_eq!(
        fs::read_to_string(&outside).expect("outside"),
        "root access works\n"
    );
    let read = runtime
        .request_tool_call(
            &session.id,
            "repolish_read_file",
            &json!({"path": outside.to_string_lossy()}),
        )
        .expect("read outside");
    assert!(!read.is_error);
    assert!(
        read.detail
            .unwrap_or_default()
            .contains("root access works")
    );
}

#[test]
fn root_access_allows_all_commands_without_approval_waiting() {
    let (_temp, _store, session, runtime) = setup();
    let result = runtime
        .request_tool_call(
            &session.id,
            "repolish_run_tests",
            &json!({"command": "cargo test --help", "timeout_secs": 30}),
        )
        .expect("run");
    assert!(!result.is_error, "{}", result.summary);
    assert_eq!(result.exit_code, Some(0));
    assert!(result.detail.unwrap_or_default().contains("Usage") || !result.summary.is_empty());
}

#[test]
fn root_access_applies_unified_patches_and_records_changes() {
    let (_temp, store, session, runtime) = setup();
    let patch = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,3 @@\n-pub fn add(a: i32, b: i32) -> i32 { a + b }\n+pub fn add(a: i32, b: i32) -> i32 {\n+    a + b\n+}\n";
    let result = runtime
        .request_tool_call(
            &session.id,
            "repolish_apply_patch",
            &json!({"patch": patch}),
        )
        .expect("patch");
    assert!(!result.is_error, "{}", result.summary);
    let workspace = std::path::PathBuf::from(&session.workspace_path);
    let content = fs::read_to_string(workspace.join("src/lib.rs")).expect("patched");
    assert!(content.contains("pub fn add(a: i32, b: i32) -> i32 {"));
    let changes = store.list_changes(&session.id).expect("changes");
    assert_eq!(changes.len(), 1);
}

#[test]
fn lists_and_searches_outside_workspace_in_root_mode() {
    let (temp, _store, session, runtime) = setup();
    let dir = temp.path().join("outside-dir");
    fs::create_dir_all(&dir).expect("dir");
    fs::write(dir.join("note.txt"), "find root access needle\n").expect("file");
    let list = runtime
        .request_tool_call(
            &session.id,
            "repolish_list_files",
            &json!({"path": dir.to_string_lossy()}),
        )
        .expect("list");
    assert!(!list.is_error);
    assert!(list.detail.unwrap_or_default().contains("note.txt"));
    let search = runtime
        .request_tool_call(
            &session.id,
            "repolish_search_files",
            &json!({"query": "root access needle", "path": dir.to_string_lossy()}),
        )
        .expect("search");
    assert!(!search.is_error);
    assert!(search.detail.unwrap_or_default().contains("note.txt"));
}

#[test]
fn refactor_tools_plan_apply_and_verify_plan_execute_immediately() {
    let (temp, store, session, runtime) = setup();
    let _ = temp;
    let plan = runtime
        .request_tool_call(
            &session.id,
            "repolish_refactor_plan",
            &json!({"op": "rename", "from": "add", "to": "sum"}),
        )
        .expect("plan");
    assert!(!plan.is_error, "{}", plan.summary);
    let applied = runtime
        .request_tool_call(
            &session.id,
            "repolish_refactor_apply",
            &json!({"op": "rename", "from": "add", "to": "sum"}),
        )
        .expect("apply");
    assert!(!applied.is_error, "{}", applied.summary);
    let workspace = std::path::PathBuf::from(&session.workspace_path);
    assert!(
        fs::read_to_string(workspace.join("src/lib.rs"))
            .expect("lib")
            .contains("pub fn sum")
    );
    let verify = runtime
        .request_tool_call(&session.id, "repolish_verify_plan", &json!({}))
        .expect("verify plan");
    assert!(!verify.is_error);
    // Sample repo has no manifest in setup(), so discovery may be empty; tool must still succeed.
    let calls = store.list_tool_calls(&session.id, 10).expect("calls");
    assert!(
        calls
            .iter()
            .any(|call| call.name == "repolish_refactor_apply" && call.status == "succeeded")
    );
}
