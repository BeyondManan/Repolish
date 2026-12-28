use std::fs;

use repolish_core::{build_semantic_graph, verify_integrity};
use tempfile::TempDir;

fn write(path: &std::path::Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, content).expect("write");
}

#[test]
fn merkle_root_is_deterministic_and_sensitive_to_changes() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(&root.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n");
    write(&root.join("README.md"), "# Demo\n");
    let first = verify_integrity(&root, &[], 0.35).expect("verify");
    let second = verify_integrity(&root, &[], 0.35).expect("verify again");
    assert_eq!(first.merkle_root, second.merkle_root);
    assert_eq!(first.file_count, 2);
    assert!(first.passed);
    write(&root.join("src/lib.rs"), "pub fn answer() -> u32 { 43 }\n");
    let changed = verify_integrity(&root, &[], 0.35).expect("changed");
    assert_ne!(first.merkle_root, changed.merkle_root);
}

#[test]
fn similarity_detects_identical_corpus_and_passes_dissimilar_one() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(
        &root.join("src/lib.rs"),
        "pub fn alpha(beta: u32) -> u32 { beta + 1 }\npub fn gamma() -> u32 { alpha(1) }\n",
    );
    let same = temp.path().join("same");
    write(
        &same.join("src/lib.rs"),
        "pub fn alpha(beta: u32) -> u32 { beta + 1 }\npub fn gamma() -> u32 { alpha(1) }\n",
    );
    let identical = verify_integrity(&root, &[same], 0.35).expect("identical");
    assert!(!identical.passed);
    assert!(identical.comparisons[0].max_jaccard > 0.9);

    let different = temp.path().join("different");
    write(
        &different.join("notes.txt"),
        "completely unrelated prose about gardening and weather patterns\n",
    );
    write(
        &different.join("other.py"),
        "def harvest(rain):\n    return rain * 2 + soil + season\n",
    );
    let dissimilar = verify_integrity(&root, &[different], 0.35).expect("dissimilar");
    assert!(dissimilar.passed);
    assert!(dissimilar.comparisons[0].max_jaccard <= 0.35);
}

#[test]
fn semantic_graph_extracts_symbols_imports_tests_and_cycles() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("repo");
    write(
        &root.join("src/a.rs"),
        "use crate::b::helper;\npub fn alpha() -> u32 { helper() }\n",
    );
    write(
        &root.join("src/b.rs"),
        "use crate::a::alpha;\npub fn helper() -> u32 { 1 }\npub fn unused() -> u32 { 2 }\n",
    );
    write(
        &root.join("tests/a_test.rs"),
        "#[test] fn alpha_works() { assert_eq!(crate::a::alpha(), 1); }\n",
    );
    let graph = build_semantic_graph(&root).expect("graph");
    assert_eq!(graph.file_count, 3);
    assert!(
        graph
            .nodes
            .iter()
            .any(|node| node.kind == "symbol" && node.name == "alpha")
    );
    assert!(
        graph
            .nodes
            .iter()
            .any(|node| node.kind == "symbol" && node.name == "helper")
    );
    assert!(graph.edges.iter().any(|edge| edge.kind == "imports"));
    assert!(graph.edges.iter().any(|edge| edge.kind == "tests"));
    assert!(graph.edges.iter().any(|edge| edge.kind == "defines"));
    assert!(
        !graph.cycles.is_empty(),
        "a<->b import cycle should be reported"
    );
    assert!(
        graph
            .dead_code_candidates
            .iter()
            .any(|id| id.contains("unused")),
        "unused symbol should be a dead-code candidate: {:?}",
        graph.dead_code_candidates
    );
    assert!(graph.top_modules.iter().any(|(name, _)| name == "src/"));
}
