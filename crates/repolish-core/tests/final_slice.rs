use std::fs;
use std::process::Command;

use repolish_core::{
    apply_replace, plan_replace, route_task, run_property_checks, summarize_learning,
};
use tempfile::TempDir;

fn write(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, content).expect("write");
}

#[test]
fn property_checks_are_deterministic_and_pass_on_clean_tree() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("src/lib.rs"), "pub fn value() -> u32 { 7 }\n");
    let report = run_property_checks(&root, 12345, 3).expect("property");
    assert!(report.passed, "{:?}", report.failures);
    assert!(report.checks >= 3);
    let again = run_property_checks(&root, 12345, 3).expect("again");
    assert_eq!(report.checks, again.checks);
    assert_eq!(report.passed, again.passed);
}

#[test]
fn replace_codemod_plans_and_applies_literal_changes() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("src/a.txt"), "hello OLD world OLD\n");
    write(&root.join("src/b.txt"), "nothing here\n");
    let plan = plan_replace(&root, "OLD", "NEW", None).expect("plan");
    assert_eq!(plan.operation, "replace");
    assert_eq!(plan.files, vec!["src/a.txt".to_owned()]);
    let changed = apply_replace(&root, &plan).expect("apply");
    assert_eq!(changed, vec!["src/a.txt".to_owned()]);
    assert_eq!(
        fs::read_to_string(root.join("src/a.txt")).expect("a"),
        "hello NEW world NEW\n"
    );
}

#[test]
fn git_worktree_add_and_list_roundtrip() {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    write(&repo.join("file.txt"), "hello\n");
    let run = |args: &[&str]| {
        let output = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&["init"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    run(&["add", "."]);
    run(&["commit", "-m", "init"]);
    let dest = temp.path().join("wt");
    let created = repolish_core::add_git_worktree(&repo, &dest, None).expect("worktree add");
    assert!(created.join("file.txt").is_file());
    let listed = repolish_core::list_git_worktrees(&repo).expect("list");
    assert!(listed.contains("wt") || listed.contains(&dest.to_string_lossy().to_string()));
    let _ = route_task(
        "x",
        &["opencode".to_owned()],
        None::<&repolish_core::LearningSummary>,
    );
}

#[test]
fn learning_summary_handles_empty_history() {
    let temp = TempDir::new().expect("temp");
    let store = repolish_core::Store::open(temp.path().join("home")).expect("store");
    let summary = summarize_learning(&store).expect("learn");
    assert_eq!(summary.total_workflows, 0);
    assert!(!summary.recommendations.is_empty());
}
