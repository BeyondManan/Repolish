//! Timed verification execution and mutation planning.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::refactor_engine::VerificationCommand;
use crate::secrets::redact_text;
use crate::workspace_sync::is_ignored_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub kind: String,
    pub command: String,
    pub source: String,
    pub exit_code: Option<i64>,
    pub duration_ms: u64,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mutation {
    pub id: String,
    pub path: String,
    pub line: usize,
    pub operator: String,
    pub original: String,
    pub mutated: String,
}

/// Execute verification commands in `root`, capturing redacted output.
pub fn run_verification(
    root: &Path,
    commands: &[VerificationCommand],
    continue_on_error: bool,
) -> Vec<VerificationResult> {
    let mut results = Vec::new();
    for command in commands {
        let started = Instant::now();
        let mut process = if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.arg("/C").arg(&command.command);
            cmd
        } else {
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(&command.command);
            cmd
        };
        let output = process.current_dir(root).output();
        let (exit_code, text) = match output {
            Ok(output) => {
                let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
                combined.push_str(&String::from_utf8_lossy(&output.stderr));
                (output.status.code().map(i64::from), combined)
            }
            Err(error) => (None, format!("could not run command: {error}")),
        };
        let result = VerificationResult {
            kind: command.kind.clone(),
            command: command.command.clone(),
            source: command.source.clone(),
            exit_code,
            duration_ms: started.elapsed().as_millis() as u64,
            output: redact_text(&text).text.chars().take(32_000).collect(),
        };
        let failed = result.exit_code != Some(0);
        results.push(result);
        if failed && !continue_on_error {
            break;
        }
    }
    results
}

fn collect_source_files(root: &Path) -> Vec<(String, PathBuf)> {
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
                && matches!(
                    path.extension().and_then(|part| part.to_str()),
                    Some("rs" | "py" | "js" | "ts" | "go" | "java")
                )
                && let Ok(rel) = path.strip_prefix(root)
            {
                out.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Plan simple operator mutants (dry-run; nothing is written).
pub fn plan_mutations(root: &Path, limit: usize) -> Result<Vec<Mutation>> {
    let limit = limit.clamp(1, 500);
    let swaps: Vec<(&str, &str, &str)> = vec![
        ("==", "!=", "equality-negation"),
        ("!=", "==", "inequality-negation"),
        ("<=", "<", "le-to-lt"),
        (">=", ">", "ge-to-gt"),
        ("&&", "||", "and-to-or"),
        ("||", "&&", "or-to-and"),
    ];
    let mut mutations = Vec::new();
    for (relative, path) in collect_source_files(root) {
        if mutations.len() >= limit {
            break;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for (index, line) in text.lines().enumerate() {
            if mutations.len() >= limit {
                break;
            }
            for (from, to, operator) in &swaps {
                if let Some(pos) = line.find(from) {
                    let mut mutated = line.to_owned();
                    mutated.replace_range(pos..pos + from.len(), to);
                    mutations.push(Mutation {
                        id: format!("mut-{path:?}-{}-{operator}", index + 1),
                        path: relative.clone(),
                        line: index + 1,
                        operator: operator.to_string(),
                        original: line.trim().to_owned(),
                        mutated: mutated.trim().to_owned(),
                    });
                    break;
                }
            }
        }
    }
    Ok(mutations)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationResult {
    pub mutation: Mutation,
    pub status: String,
    pub exit_code: Option<i64>,
    pub output: String,
}

fn copy_tree(source: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if is_ignored_dir(name) || matches!(name, ".repolish" | ".git" | "releases") {
            continue;
        }
        let from = entry.path();
        let to = dest.join(name);
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else if from.is_file() {
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Execute mutants in a disposable copy. A mutant is *killed* when the
/// verification command fails against it. The source tree is never mutated.
pub fn run_mutations(
    root: &Path,
    mutants: &[Mutation],
    command: &str,
) -> Result<Vec<MutationResult>> {
    if mutants.is_empty() {
        return Ok(Vec::new());
    }
    let unique = format!(
        "repolish-mut-{}-{}",
        std::process::id(),
        crate::store::now_epoch()
    );
    let copy_root = std::env::temp_dir().join(unique);
    let _ = fs::remove_dir_all(&copy_root);
    copy_tree(root, &copy_root)?;
    let result = (|| {
        let mut results = Vec::new();
        for mutant in mutants {
            let target = copy_root.join(&mutant.path);
            let Ok(original_text) = fs::read_to_string(&target) else {
                results.push(MutationResult {
                    mutation: mutant.clone(),
                    status: "error".to_owned(),
                    exit_code: None,
                    output: "mutant file missing in copy".to_owned(),
                });
                continue;
            };
            let mut lines: Vec<String> = original_text.lines().map(str::to_owned).collect();
            let index = mutant.line.saturating_sub(1);
            if index >= lines.len() {
                results.push(MutationResult {
                    mutation: mutant.clone(),
                    status: "error".to_owned(),
                    exit_code: None,
                    output: "mutant line out of range".to_owned(),
                });
                continue;
            }
            let indent_len = lines[index].len() - lines[index].trim_start().len();
            lines[index] = format!("{}{}", " ".repeat(indent_len), mutant.mutated);
            let mutated_text = format!("{}\n", lines.join("\n"));
            fs::write(&target, &mutated_text)?;
            let mut process = if cfg!(windows) {
                let mut cmd = Command::new("cmd");
                cmd.arg("/C").arg(command);
                cmd
            } else {
                let mut cmd = Command::new("sh");
                cmd.arg("-c").arg(command);
                cmd
            };
            let output = process.current_dir(&copy_root).output();
            // Restore this file before the next mutant.
            fs::write(&target, &original_text)?;
            match output {
                Ok(output) => {
                    let exit_code = output.status.code().map(i64::from);
                    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
                    text.push_str(&String::from_utf8_lossy(&output.stderr));
                    results.push(MutationResult {
                        status: if exit_code == Some(0) {
                            "survived".to_owned()
                        } else {
                            "killed".to_owned()
                        },
                        mutation: mutant.clone(),
                        exit_code,
                        output: redact_text(&text).text.chars().take(8000).collect(),
                    });
                }
                Err(error) => results.push(MutationResult {
                    mutation: mutant.clone(),
                    status: "error".to_owned(),
                    exit_code: None,
                    output: format!("could not run mutation command: {error}"),
                }),
            }
        }
        Ok(results)
    })();
    let _ = fs::remove_dir_all(&copy_root);
    result.map_err(|error: Error| error)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropertyReport {
    pub seed: u64,
    pub cases: usize,
    pub checks: usize,
    pub failures: Vec<String>,
    pub passed: bool,
}

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Deterministic property checks over integrity/graph kernels on mutated copies.
pub fn run_property_checks(root: &Path, seed: u64, cases: usize) -> Result<PropertyReport> {
    let cases = cases.clamp(1, 100);
    let mut rng = Lcg(seed.max(1));
    let mut checks = 0usize;
    let mut failures = Vec::new();
    for case in 0..cases {
        let dir = std::env::temp_dir().join(format!(
            "repolish-prop-{}-{case}-{}",
            std::process::id(),
            rng.next_u64()
        ));
        let result = (|| -> Result<()> {
            let src = dir.join("src");
            fs::create_dir_all(&src)?;
            let suffix = rng.next_u64() % 1_000_000;
            let body = format!(
                "pub fn value_{suffix}() -> u32 {{ {} }}\n",
                rng.next_u64() % 1000
            );
            fs::write(src.join("lib.rs"), body)?;
            let first = crate::integrity::verify_integrity(
                &dir,
                &[],
                crate::integrity::DEFAULT_SIMILARITY_THRESHOLD,
            )?;
            let second = crate::integrity::verify_integrity(
                &dir,
                &[],
                crate::integrity::DEFAULT_SIMILARITY_THRESHOLD,
            )?;
            checks += 1;
            if first.merkle_root != second.merkle_root {
                return Err(crate::Error::input("merkle root must be deterministic"));
            }
            let graph1 = crate::graph_engine::build_semantic_graph(&dir)?;
            let graph2 = crate::graph_engine::build_semantic_graph(&dir)?;
            checks += 1;
            if graph1.node_count != graph2.node_count || graph1.edge_count != graph2.edge_count {
                return Err(crate::Error::input("graph build must be deterministic"));
            }
            checks += 1;
            if graph1.file_count == 0 || graph1.nodes.iter().any(|n| n.id.is_empty()) {
                return Err(crate::Error::input("graph nodes must be non-empty"));
            }
            Ok(())
        })();
        if let Err(error) = result {
            failures.push(format!("case {case}: {error}"));
        }
        let _ = fs::remove_dir_all(&dir);
    }
    // One root-level determinism check when the tree is readable.
    if root.is_dir() {
        let a = crate::integrity::verify_integrity(
            root,
            &[],
            crate::integrity::DEFAULT_SIMILARITY_THRESHOLD,
        );
        let b = crate::integrity::verify_integrity(
            root,
            &[],
            crate::integrity::DEFAULT_SIMILARITY_THRESHOLD,
        );
        checks += 1;
        match (a, b) {
            (Ok(left), Ok(right)) if left.merkle_root == right.merkle_root => {}
            (Ok(_), Ok(_)) => failures.push("root merkle root mismatch".to_owned()),
            (Err(e), _) => failures.push(format!("root integrity error: {e}")),
            (_, Err(e)) => failures.push(format!("root integrity error: {e}")),
        }
    }
    Ok(PropertyReport {
        seed,
        cases,
        checks,
        passed: failures.is_empty(),
        failures,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeInfo {
    pub path: String,
    pub output: String,
}

pub fn add_git_worktree(repo: &Path, dest: &Path, branch: Option<&str>) -> Result<PathBuf> {
    let mut command = Command::new("git");
    command.arg("-C").arg(repo).arg("worktree").arg("add");
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    command.arg(dest);
    if let Some(branch) = branch.filter(|value| !value.trim().is_empty()) {
        command.arg(branch);
    }
    let output = command
        .output()
        .map_err(|error| Error::input(format!("could not run git worktree: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::input(format!(
            "git worktree add failed: {}",
            stderr.chars().take(800).collect::<String>()
        )));
    }
    Ok(dest.to_path_buf())
}

pub fn list_git_worktrees(repo: &Path) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .map_err(|error| Error::input(format!("could not run git worktree list: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::input(format!(
            "git worktree list failed: {}",
            stderr.chars().take(800).collect::<String>()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
