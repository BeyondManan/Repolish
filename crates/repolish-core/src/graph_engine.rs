//! Semantic repository graph kernel.
//!
//! G: nodes are files/modules/symbols; edges are contains/imports/tests.
//! Extraction is heuristic and line-based by design (fast, std-only parsers).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::store::now_epoch;
use crate::workspace_sync::is_ignored_dir;

pub const GRAPH_KERNEL_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub path: String,
    pub module: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphReport {
    pub kernel: String,
    pub generated_at: i64,
    pub root: String,
    pub file_count: usize,
    pub node_count: usize,
    pub edge_count: usize,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub cycles: Vec<Vec<String>>,
    pub dead_code_candidates: Vec<String>,
    pub top_modules: Vec<(String, usize)>,
}

fn is_source(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|part| part.to_str()),
        Some(
            "rs" | "py"
                | "js"
                | "ts"
                | "tsx"
                | "jsx"
                | "mjs"
                | "go"
                | "java"
                | "kt"
                | "rb"
                | "php"
                | "c"
                | "h"
                | "cpp"
                | "cc"
                | "cs"
        )
    )
}

fn collect(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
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
                if !is_ignored_dir(name) && name != ".repolish" {
                    stack.push(path);
                }
                continue;
            }
            if meta.is_file()
                && is_source(&path)
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn module_of(relative: &str) -> String {
    if let Some(top) = relative.split('/').next()
        && relative.contains('/')
    {
        format!("{top}/")
    } else {
        "root".to_owned()
    }
}

fn stem_of(relative: &str) -> String {
    let file = relative.rsplit('/').next().unwrap_or(relative);
    file.split('.').next().unwrap_or(file).to_owned()
}

fn find_cycles(adjacency: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut cycles = Vec::new();
    let mut state: BTreeMap<String, u8> = BTreeMap::new(); // 0 unvisited, 1 visiting, 2 done
    fn dfs(
        node: &str,
        adjacency: &BTreeMap<String, BTreeSet<String>>,
        state: &mut BTreeMap<String, u8>,
        stack: &mut Vec<String>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        if cycles.len() >= 20 {
            return;
        }
        state.insert(node.to_owned(), 1);
        stack.push(node.to_owned());
        if let Some(nexts) = adjacency.get(node) {
            for next in nexts.clone() {
                match state.get(&next).copied().unwrap_or(0) {
                    0 => dfs(&next, adjacency, state, stack, cycles),
                    1 => {
                        if let Some(pos) = stack.iter().position(|item| item == &next) {
                            let mut cycle = stack[pos..].to_vec();
                            cycle.push(next);
                            cycles.push(cycle);
                        }
                    }
                    _ => {}
                }
                if cycles.len() >= 20 {
                    break;
                }
            }
        }
        stack.pop();
        state.insert(node.to_owned(), 2);
    }
    for node in adjacency.keys().cloned().collect::<Vec<_>>() {
        if state.get(&node).copied().unwrap_or(0) == 0 {
            let mut stack = Vec::new();
            dfs(&node, adjacency, &mut state, &mut stack, &mut cycles);
        }
        if cycles.len() >= 20 {
            break;
        }
    }
    cycles
}

/// Build the semantic graph for a workspace/project root.
pub fn build_semantic_graph(root: &Path) -> Result<GraphReport> {
    let files = collect(root);
    let mut nodes: Vec<GraphNode> = Vec::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut seen_edges = BTreeSet::new();
    let mut add_edge = |from: &str, to: &str, kind: &str, edges: &mut Vec<GraphEdge>| {
        if from != to && seen_edges.insert((from.to_owned(), to.to_owned(), kind.to_owned())) {
            edges.push(GraphEdge {
                from: from.to_owned(),
                to: to.to_owned(),
                kind: kind.to_owned(),
            });
        }
    };

    let symbol_patterns: Vec<Regex> = [
        r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*(?:pub\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*(?:pub\s+)?(?:impl|mod)\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*(?:pub\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)",
    ]
    .iter()
    .filter_map(|pattern| Regex::new(pattern).ok())
    .collect();
    let import_patterns: Vec<Regex> = [
        r"(?m)^\s*use\s+([A-Za-z0-9_:]+)",
        r"(?m)^\s*mod\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"(?m)^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)",
        r"(?m)^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b",
        r#"(?m)^\s*#include\s*[<"]([^>"]+)[>"]"#,
        r#"require\(\s*['"]([^'"]+)['"]\s*\)"#,
    ]
    .iter()
    .filter_map(|pattern| Regex::new(pattern).ok())
    .collect();

    let stem_to_file: HashMap<String, String> = files
        .iter()
        .map(|(relative, _)| (stem_of(relative), relative.clone()))
        .collect();
    let mut module_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut symbol_indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut symbol_names: Vec<(String, String)> = Vec::new(); // (symbol id, name)

    for (relative, path) in &files {
        let module = module_of(relative);
        *module_counts.entry(module.clone()).or_insert(0) += 1;
        let file_id = format!("file:{relative}");
        nodes.push(GraphNode {
            id: file_id.clone(),
            kind: "file".to_owned(),
            name: stem_of(relative),
            path: relative.clone(),
            module: module.clone(),
            line: 0,
        });
        let module_id = format!("module:{module}");
        add_edge(&module_id, &file_id, "contains", &mut edges);

        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        if text.len() > 1_000_000 {
            continue;
        }
        for pattern in &symbol_patterns {
            for capture in pattern.captures_iter(&text) {
                let Some(name_match) = capture.get(1) else {
                    continue;
                };
                let name = name_match.as_str().to_owned();
                let line = text[..name_match.start()].matches('\n').count() + 1;
                let symbol_id = format!("symbol:{relative}#{name}");
                if !nodes.iter().any(|node| node.id == symbol_id) {
                    nodes.push(GraphNode {
                        id: symbol_id.clone(),
                        kind: "symbol".to_owned(),
                        name: name.clone(),
                        path: relative.clone(),
                        module: module.clone(),
                        line,
                    });
                    symbol_names.push((symbol_id.clone(), name));
                }
                add_edge(&file_id, &symbol_id, "defines", &mut edges);
            }
        }
        for pattern in &import_patterns {
            for capture in pattern.captures_iter(&text) {
                let Some(target_match) = capture.get(1) else {
                    continue;
                };
                let raw = target_match.as_str();
                let resolved =
                    raw.split([':', '/', '.'])
                        .rev()
                        .map(str::trim)
                        .find_map(|segment| {
                            let clean = segment.trim_end_matches(';');
                            stem_to_file.get(clean).or_else(|| {
                                clean
                                    .split('.')
                                    .next()
                                    .and_then(|stem| stem_to_file.get(stem))
                            })
                        });
                if let Some(target_path) = resolved {
                    let target_id = format!("file:{target_path}");
                    add_edge(&file_id, &target_id, "imports", &mut edges);
                    adjacency
                        .entry(relative.clone())
                        .or_default()
                        .insert(target_path.clone());
                }
            }
        }
        // Symbol references: other files mentioning the symbol name.
        for (symbol_id, name) in symbol_names.clone() {
            if symbol_id.contains(relative) {
                continue;
            }
            if text.contains(&name) {
                let source_file = symbol_id
                    .trim_start_matches("symbol:")
                    .rsplit_once('#')
                    .map(|(path, _)| path.to_owned())
                    .unwrap_or_default();
                if !source_file.is_empty() && source_file != *relative {
                    add_edge(
                        &file_id,
                        &format!("file:{source_file}"),
                        "references",
                        &mut edges,
                    );
                    *symbol_indegree.entry(symbol_id).or_insert(0) += 1;
                }
            }
        }
    }

    // Test edges: test files reference the same-stem source file.
    for (relative, _) in &files {
        let lower = relative.to_ascii_lowercase();
        let is_test = lower.contains("/tests/")
            || lower.contains("/test/")
            || lower.starts_with("tests/")
            || lower.contains("_test.")
            || lower.contains(".test.");
        if is_test {
            let stem = stem_of(relative)
                .trim_end_matches("_test")
                .split('.')
                .next()
                .unwrap_or("")
                .to_owned();
            if let Some(target) = stem_to_file.get(&stem)
                && target != relative
            {
                add_edge(
                    &format!("file:{relative}"),
                    &format!("file:{target}"),
                    "tests",
                    &mut edges,
                );
            }
        }
    }

    for (relative, _) in &files {
        adjacency.entry(relative.clone()).or_default();
    }
    let cycles = find_cycles(&adjacency);
    let mut dead_code_candidates: Vec<String> = symbol_names
        .into_iter()
        .filter(|(id, name)| {
            symbol_indegree.get(id).copied().unwrap_or(0) == 0
                && !matches!(name.as_str(), "main" | "test" | "tests")
        })
        .map(|(id, _)| id)
        .collect();
    dead_code_candidates.sort();
    dead_code_candidates.truncate(200);
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort_by(|a, b| {
        a.from
            .cmp(&b.from)
            .then_with(|| a.to.cmp(&b.to))
            .then_with(|| a.kind.cmp(&b.kind))
    });
    let mut top_modules: Vec<(String, usize)> = module_counts.into_iter().collect();
    top_modules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    Ok(GraphReport {
        kernel: GRAPH_KERNEL_VERSION.to_owned(),
        generated_at: now_epoch(),
        root: root.to_string_lossy().into_owned(),
        file_count: files.len(),
        node_count: nodes.len(),
        edge_count: edges.len(),
        nodes,
        edges,
        cycles,
        dead_code_candidates,
        top_modules,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GraphCache {
    merkle_root: String,
    report: GraphReport,
}

/// Build the graph, reusing `.repolish/graph-cache.json` when the integrity
/// Merkle root is unchanged. Returns `(report, cache_hit)`.
pub fn build_semantic_graph_cached(root: &Path) -> Result<(GraphReport, bool)> {
    let integrity = crate::integrity::verify_integrity(
        root,
        &[],
        crate::integrity::DEFAULT_SIMILARITY_THRESHOLD,
    )?;
    let cache_path = root.join(".repolish").join("graph-cache.json");
    if let Ok(text) = fs::read_to_string(&cache_path)
        && let Ok(cache) = serde_json::from_str::<GraphCache>(&text)
        && cache.merkle_root == integrity.merkle_root
    {
        return Ok((cache.report, true));
    }
    let report = build_semantic_graph(root)?;
    let cache = GraphCache {
        merkle_root: integrity.merkle_root,
        report: report.clone(),
    };
    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(text) = serde_json::to_string_pretty(&cache) {
        let _ = fs::write(&cache_path, format!("{text}\n"));
    }
    Ok((report, false))
}
