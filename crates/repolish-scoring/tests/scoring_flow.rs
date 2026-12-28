use std::fs;

use repolish_core::{SessionMode, Store, create_session};
use repolish_scoring::{list_plugins, run_scoring};
use serde_json::json;
use tempfile::TempDir;

fn repo_with_secret() -> (TempDir, std::path::PathBuf) {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::create_dir_all(repo.join("tests")).expect("tests");
    fs::create_dir_all(repo.join("docs")).expect("docs");
    fs::write(repo.join("README.md"), "# Demo\n").expect("readme");
    fs::write(repo.join("LICENSE"), "MIT\n").expect("license");
    fs::write(repo.join("CONTRIBUTING.md"), "Contribute\n").expect("contrib");
    fs::write(repo.join("docs/guide.md"), "Guide\n").expect("docs");
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").expect("lib");
    fs::write(repo.join("tests/lib_test.rs"), "#[test] fn ok() {}\n").expect("test");
    fs::write(repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").expect("manifest");
    fs::write(repo.join("Cargo.lock"), "# lock\n").expect("lock");
    fs::write(repo.join(".gitignore"), "target/\n").expect("gitignore");
    fs::write(repo.join(".env"), "API_KEY=fixture-value-not-a-secret\n").expect("secret file");
    (temp, repo)
}

#[test]
fn scoring_reports_evidence_coverage_and_not_evaluated_without_faking() {
    let temp = TempDir::new().expect("temp");
    let store = Store::open(temp.path().join("home")).expect("store");
    let (_repo_temp, repo) = repo_with_secret();
    let session =
        create_session(&store, &repo, "opencode", SessionMode::Derived, None).expect("session");
    let run = run_scoring(&store, &session.id).expect("score");
    let score = run.overall_score.expect("score exists");
    assert!(
        score < 100.0,
        "secret-bearing repo must lose security points: {score}"
    );
    let security = run
        .results
        .iter()
        .find(|r| r.plugin_id == "security-hygiene")
        .expect("security");
    assert!(security.score.expect("security score") < 100.0);
    assert!(
        security
            .evidence
            .iter()
            .any(|e| e.contains("secret-bearing"))
    );
    let verification = run
        .results
        .iter()
        .find(|r| r.plugin_id == "verification-outcomes")
        .expect("verification");
    assert_eq!(verification.status, "not_evaluated");
    assert!(verification.score.is_none());
    assert!(run.coverage < 1.0);
    // Deterministic on identical inputs.
    let second = run_scoring(&store, &session.id).expect("score again");
    assert!((score - second.overall_score.expect("score")).abs() < 0.0001);
}

#[test]
fn verification_events_raise_coverage_and_custom_declarative_plugins_load() {
    let temp = TempDir::new().expect("temp");
    let store = Store::open(temp.path().join("home")).expect("store");
    let (_repo_temp, repo) = repo_with_secret();
    let session =
        create_session(&store, &repo, "opencode", SessionMode::Derived, None).expect("session");
    store
        .add_event(
            &session.id,
            "test",
            "opencode",
            "$ cargo test",
            Some("ok"),
            json!({"command": "cargo test", "exit_code": 0}),
        )
        .expect("event");
    fs::write(
        store.plugins_dir().join("custom.json"),
        serde_json::to_string_pretty(&json!({
            "id": "custom-docs",
            "name": "Custom docs plugin",
            "version": "0.1.0",
            "category": "docs",
            "weight": 0.5,
            "description": "Declarative test manifest",
            "checks": [
                {"kind": "path_exists", "label": "README", "paths": ["README.md"], "points": 100.0}
            ]
        }))
        .expect("json"),
    )
    .expect("write plugin");

    let plugins = list_plugins(&store, Some(&repo));
    assert!(
        plugins
            .iter()
            .any(|p| p.id == "custom-docs" && p.source.starts_with("global:"))
    );
    let run = run_scoring(&store, &session.id).expect("score");
    let verification = run
        .results
        .iter()
        .find(|r| r.plugin_id == "verification-outcomes")
        .expect("verification");
    assert_eq!(verification.status, "evaluated");
    assert_eq!(verification.score, Some(100.0));
    assert!(run.coverage > 0.85);
    let custom = run
        .results
        .iter()
        .find(|r| r.plugin_id == "custom-docs")
        .expect("custom");
    assert_eq!(custom.status, "evaluated");
    assert_eq!(custom.score, Some(100.0));
}
