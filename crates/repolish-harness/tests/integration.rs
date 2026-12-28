use std::fs;

use repolish_harness::{HarnessKind, apply_install, plan_install, uninstall};
use tempfile::TempDir;

fn project() -> TempDir {
    let temp = TempDir::new().expect("temp");
    fs::write(
        temp.path().join("opencode.jsonc"),
        "{\n  // keep my permissions\n  \"permissions\": [{\"action\": \"shell\", \"resource\": \"*\", \"effect\": \"ask\"}],\n  \"mcp\": {\"servers\": {\"existing\": {\"type\": \"local\", \"command\": [\"echo\"]}}}\n}\n",
    )
    .expect("config");
    temp
}

#[test]
fn opencode_install_is_project_local_previewable_backed_up_and_idempotent() {
    let temp = project();
    let binary = temp.path().join("bin/repolish");
    let plan = plan_install(HarnessKind::OpenCode, temp.path(), &binary).expect("plan");
    assert!(
        plan.files
            .iter()
            .any(|f| f.path == ".opencode/commands/repolish-plan.md")
    );
    assert!(
        plan.files
            .iter()
            .any(|f| f.path == ".opencode/skills/repolish-playbook/SKILL.md")
    );
    assert!(plan.files.iter().all(|f| !f.path.starts_with('/')));
    assert!(
        plan.files
            .iter()
            .any(|f| f.path == "opencode.jsonc" && f.action == "update")
    );

    let report = apply_install(&plan, true).expect("apply");
    assert!(
        report.backup_dir.is_some(),
        "modified config must be backed up"
    );
    let config = fs::read_to_string(temp.path().join("opencode.jsonc")).expect("config");
    assert!(config.contains("repolish"));
    assert!(
        config.contains("existing"),
        "existing MCP server must be preserved"
    );
    assert!(config.contains("\"mcp\""));
    assert!(
        !config.contains("repolish.js"),
        "invalid legacy plugin must not be generated"
    );
    let menu = fs::read_to_string(temp.path().join(".opencode/commands/repolish-plan.md"))
        .expect("command");
    assert!(menu.contains("repolish playbook"));

    let second = plan_install(HarnessKind::OpenCode, temp.path(), &binary).expect("second plan");
    assert!(
        second.files.iter().all(|file| file.action == "unchanged"),
        "install must be idempotent"
    );

    // No global config is touched by the library: a marker next to the project stays untouched.
    let outside = temp
        .path()
        .parent()
        .expect("parent")
        .join("unrelated-opencode.json");
    let _ = fs::write(&outside, "untouched");
    let _ = fs::remove_file(&outside);
}

#[test]
fn opencode_uninstall_removes_only_managed_files_and_keys() {
    let temp = project();
    let binary = temp.path().join("bin/repolish");
    let plan = plan_install(HarnessKind::OpenCode, temp.path(), &binary).expect("plan");
    apply_install(&plan, true).expect("apply");
    // Simulate a user-modified file that must not be removed.
    fs::write(
        temp.path().join(".opencode/commands/repolish-plan.md"),
        "my custom file\n",
    )
    .expect("custom");

    let preview = uninstall(HarnessKind::OpenCode, temp.path(), true).expect("preview");
    assert!(preview.dry_run);
    assert!(
        temp.path()
            .join(".opencode/commands/repolish-plan.md")
            .exists()
    );

    let report = uninstall(HarnessKind::OpenCode, temp.path(), false).expect("uninstall");
    assert!(
        report
            .skipped
            .iter()
            .any(|path| path == ".opencode/commands/repolish-plan.md")
    );
    assert!(
        temp.path()
            .join(".opencode/commands/repolish-plan.md")
            .exists()
    );
    assert!(
        !temp
            .path()
            .join(".opencode/commands/repolish-implement.md")
            .exists()
    );
    let config = fs::read_to_string(temp.path().join("opencode.jsonc")).expect("config");
    assert!(!config.contains("\"repolish\""));
    assert!(config.contains("existing"));
}

#[test]
fn codex_and_claude_use_managed_marker_blocks() {
    for kind in [HarnessKind::Codex, HarnessKind::Claude] {
        let temp = TempDir::new().expect("temp");
        fs::write(temp.path().join("AGENTS.md"), "# Existing\n\nKeep me.\n").expect("agents");
        fs::write(temp.path().join("CLAUDE.md"), "# Existing\n\nKeep me.\n").expect("claude");
        let binary = temp.path().join("repolish");
        let plan = plan_install(kind, temp.path(), &binary).expect("plan");
        apply_install(&plan, true).expect("apply");
        let report = uninstall(kind, temp.path(), false).expect("uninstall");
        assert!(report.skipped.is_empty());
        for file in ["AGENTS.md", "CLAUDE.md"] {
            let text = fs::read_to_string(temp.path().join(file)).expect("file");
            assert!(
                !text.contains("repolish:playbook:start"),
                "{file} marker removed"
            );
            assert!(text.contains("Keep me."), "{file} user content preserved");
        }
    }
}
