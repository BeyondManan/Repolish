use std::fs;

use repolish_core::{
    SessionMode, Store, VerificationRunRecord, build_semantic_graph_cached, create_session,
    plan_mutations, route_task, run_mutations, summarize_learning, summarize_performance,
};
use tempfile::TempDir;

fn write(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, content).expect("write");
}

#[test]
fn routing_prefers_task_fit_and_learned_success() {
    let available = vec![
        "opencode".to_owned(),
        "codex".to_owned(),
        "claude".to_owned(),
    ];
    let verify = route_task("debug the failing test suite", &available, None);
    assert_eq!(verify.recommended, "codex");
    let docs = route_task("draw a diagram and document the audit", &available, None);
    assert_eq!(docs.recommended, "claude");
    let transform = route_task("refactor and migrate this module", &available, None);
    assert_eq!(transform.recommended, "opencode");
    assert!(transform.scores.iter().all(|s| s.score > 0.0));
}

#[test]
fn graph_cache_reuses_matching_merkle_root_and_invalidates_on_change() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("src/lib.rs"), "pub fn one() -> u32 { 1 }\n");
    let (first, hit1) = build_semantic_graph_cached(&root).expect("first");
    assert!(!hit1);
    let (second, hit2) = build_semantic_graph_cached(&root).expect("second");
    assert!(hit2);
    assert_eq!(first.node_count, second.node_count);
    write(
        &root.join("src/lib.rs"),
        "pub fn one() -> u32 { 1 }\npub fn two() -> u32 { 2 }\n",
    );
    let (third, hit3) = build_semantic_graph_cached(&root).expect("third");
    assert!(!hit3);
    assert!(third.node_count > second.node_count);
}

#[test]
fn mutation_run_kills_mutant_and_never_touches_source() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(
        &root.join("src/lib.rs"),
        "pub fn eq(a: u32, b: u32) -> bool { a == b }\n",
    );
    let mutants = plan_mutations(&root, 5).expect("mutants");
    assert!(!mutants.is_empty());
    let results = run_mutations(
        &root,
        &mutants,
        "test \"$(grep -c 'a == b' src/lib.rs)\" = 1",
    )
    .expect("run mutations");
    assert!(results.iter().any(|r| r.status == "killed"));
    assert!(
        fs::read_to_string(root.join("src/lib.rs"))
            .expect("lib")
            .contains("a == b")
    );
}

#[test]
fn perf_summary_flags_regression_from_persisted_runs() {
    let temp = TempDir::new().expect("temp");
    let store = Store::open(temp.path().join("home")).expect("store");
    let repo = temp.path().join("repo");
    write(&repo.join("src/lib.rs"), "pub fn ok() {}\n");
    let session =
        create_session(&store, &repo, "opencode", SessionMode::Derived, None).expect("session");
    for (duration, created) in [(100u64, 10i64), (100, 11), (1000, 12)] {
        store
            .save_verification_run(&VerificationRunRecord {
                id: repolish_core::random_token("verify"),
                session_id: session.id.clone(),
                project_path: session.repo_path.clone(),
                kind: "test".to_owned(),
                command: "cargo test".to_owned(),
                exit_code: Some(0),
                duration_ms: duration,
                output: "ok".to_owned(),
                created_at: created,
            })
            .expect("save");
    }
    let entries = summarize_performance(&store, Some(&session.id), None).expect("perf");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].count, 3);
    assert!(entries[0].regression);
    let summary = summarize_learning(&store).expect("learn");
    assert_eq!(summary.total_workflows, 0);
}
