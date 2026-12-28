use std::fs;

use repolish_core::{
    AuditProfile, SessionMode, Store, apply_move, apply_rename, create_session,
    discover_verification_commands, plan_move, plan_rename, render_diagram,
    run_repository_audit_with_profile,
};
use tempfile::TempDir;

fn write(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, content).expect("write");
}

#[test]
fn rename_plan_and_apply_are_word_boundary_safe() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(
        &root.join("src/lib.rs"),
        "pub fn old_name() -> u32 { 1 }\npub fn old_name_extra() -> u32 { 2 }\n",
    );
    write(
        &root.join("src/use.rs"),
        "use crate::old_name;\nfn call() { old_name(); }\n",
    );
    let plan = plan_rename(&root, "old_name", "new_name", None).expect("plan");
    assert_eq!(plan.files.len(), 2);
    let total: usize = plan
        .operations
        .iter()
        .map(|op| match op {
            repolish_core::RefactorOp::ReplaceInFile { count, .. } => *count,
            _ => 0,
        })
        .sum();
    assert_eq!(total, 3);
    let changed = apply_rename(&root, &plan).expect("apply");
    assert_eq!(changed.len(), 2);
    let lib = fs::read_to_string(root.join("src/lib.rs")).expect("lib");
    assert!(lib.contains("pub fn new_name()"));
    assert!(
        lib.contains("old_name_extra"),
        "longer identifiers must be untouched"
    );
    assert!(
        fs::read_to_string(root.join("src/use.rs"))
            .expect("use")
            .contains("new_name")
    );
}

#[test]
fn move_plan_and_apply_relocate_files() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("src/old.rs"), "pub fn x() {}\n");
    let plan = plan_move(&root, "src/old.rs", "src/nested/new.rs").expect("plan");
    let changed = apply_move(&root, &plan).expect("apply");
    assert_eq!(changed.len(), 2);
    assert!(!root.join("src/old.rs").exists());
    assert!(root.join("src/nested/new.rs").exists());
}

#[test]
fn verification_discovery_uses_manifests() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("Cargo.toml"), "[package]\nname=\"x\"\n");
    write(
        &root.join("package.json"),
        "{\"scripts\":{\"test\":\"vitest\",\"build\":\"tsc\"}}\n",
    );
    let commands = discover_verification_commands(&root);
    assert!(commands.iter().any(|c| c.command == "cargo test"));
    assert!(
        commands
            .iter()
            .any(|c| c.command == "cargo clippy --all-targets -- -D warnings")
    );
    assert!(commands.iter().any(|c| c.command == "npm run test"));
    assert!(commands.iter().any(|c| c.command == "npm run build"));
}

#[test]
fn audit_profiles_persist_history_with_uncertainty() {
    let temp = TempDir::new().expect("temp");
    let store = Store::open(temp.path().join("home")).expect("store");
    let repo = temp.path().join("repo");
    write(
        &repo.join("README.md"),
        "# Demo\n\nSome documentation here.\n",
    );
    write(&repo.join("src/lib.rs"), "pub fn ok() {}\n");
    write(&repo.join("Cargo.toml"), "[package]\nname=\"x\"\n");
    let session =
        create_session(&store, &repo, "opencode", SessionMode::Derived, None).expect("session");
    let service = run_repository_audit_with_profile(&store, &session.id, AuditProfile::Service)
        .expect("service audit");
    assert_eq!(service.profile, "service");
    assert!(service.uncertainty > 0.0);
    assert!(service.dimensions.iter().all(|d| d.uncertainty > 0.0));
    let library = run_repository_audit_with_profile(&store, &session.id, AuditProfile::Library)
        .expect("library audit");
    assert_eq!(library.profile, "library");
    let history = store
        .list_audit_runs(Some(&session.id), None, 10)
        .expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].profile, "library");
    assert_eq!(history[1].profile, "service");
    let by_project = store
        .list_audit_runs(None, Some(&session.repo_path), 10)
        .expect("by project");
    assert_eq!(by_project.len(), 2);
}

#[test]
fn diagram_views_render_static_files_deterministically() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("src/lib.rs"), "pub fn ok() {}\n");
    write(&root.join("tests/it.rs"), "#[test] fn ok() {}\n");
    write(&root.join("docs/guide.md"), "# Guide\n");
    for view in [
        "architecture",
        "dependency",
        "flow",
        "deployment",
        "sequence",
        "class",
        "state",
    ] {
        let files = render_diagram(&root, view).expect("render");
        assert_eq!(files.len(), 2);
        for file in &files {
            let path = root.join(file);
            assert!(path.is_file(), "{file}");
            assert!(
                repolish_core::validate_diagram_file(&path),
                "{file} should validate"
            );
        }
        let first = fs::read_to_string(root.join(format!("diagrams/{view}.svg"))).expect("svg");
        let _again = render_diagram(&root, view).expect("render again");
        let second = fs::read_to_string(root.join(format!("diagrams/{view}.svg"))).expect("svg2");
        assert_eq!(first, second, "{view} must be deterministic");
    }
    assert!(render_diagram(&root, "bogus").is_err());
}
