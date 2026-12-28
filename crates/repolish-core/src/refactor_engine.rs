//! Graph-aware refactor engine: plans are pure data, applies are atomic-ish
//! file rewrites recorded by callers. Root-access execution lives in runtime.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::workspace_sync::is_ignored_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefactorOp {
    ReplaceInFile {
        path: String,
        from: String,
        to: String,
        count: usize,
    },
    MoveFile {
        from: String,
        to: String,
    },
    ReplaceLiteral {
        path: String,
        from: String,
        to: String,
        count: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefactorPlan {
    pub operation: String,
    pub root: String,
    pub operations: Vec<RefactorOp>,
    pub files: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationCommand {
    pub kind: String,
    pub command: String,
    pub source: String,
}

fn collect_text_files(root: &Path) -> Vec<(String, PathBuf)> {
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
            if !meta.is_file() || meta.len() > 1_000_000 {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|part| part.to_str())
                .unwrap_or("");
            if matches!(
                ext,
                "rs" | "py"
                    | "js"
                    | "ts"
                    | "tsx"
                    | "jsx"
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
                    | "md"
                    | "toml"
                    | "json"
                    | "yaml"
                    | "yml"
                    | "html"
                    | "css"
                    | "txt"
            ) && let Ok(rel) = path.strip_prefix(root)
            {
                out.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn valid_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    matches!(chars.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        && value.len() <= 128
}

fn replace_word(text: &str, from: &str, to: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    *count = 0;
    while let Some(pos) = rest.find(from) {
        let before_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        let after_index = pos + from.len();
        let after_ok = after_index >= rest.len()
            || !rest[after_index..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if before_ok && after_ok {
            out.push_str(&rest[..pos]);
            out.push_str(to);
            *count += 1;
        } else {
            let split = pos + from.len();
            out.push_str(&rest[..split]);
        }
        rest = &rest[pos + from.len()..];
    }
    out.push_str(rest);
    out
}

fn count_word(text: &str, from: &str) -> usize {
    let mut count = 0;
    let mut probe = text;
    while let Some(pos) = probe.find(from) {
        let before_ok = pos == 0
            || !probe[..pos]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        let after_index = pos + from.len();
        let after_ok = after_index >= probe.len()
            || !probe[after_index..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if before_ok && after_ok {
            count += 1;
        }
        probe = &probe[pos + from.len()..];
    }
    count
}

/// Plan a word-boundary rename across workspace text files.
pub fn plan_rename(
    root: &Path,
    from: &str,
    to: &str,
    only_path: Option<&str>,
) -> Result<RefactorPlan> {
    if !valid_identifier(from) || !valid_identifier(to) {
        return Err(Error::input(
            "rename identifiers must be valid and <=128 chars",
        ));
    }
    if from == to {
        return Err(Error::input("rename source and target are identical"));
    }
    let mut operations = Vec::new();
    let mut files = Vec::new();
    for (relative, path) in collect_text_files(root) {
        if let Some(only) = only_path
            && relative != only
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let count = count_word(&text, from);
        if count > 0 {
            files.push(relative.clone());
            operations.push(RefactorOp::ReplaceInFile {
                path: relative,
                from: from.to_owned(),
                to: to.to_owned(),
                count,
            });
        }
    }
    if operations.is_empty() {
        return Err(Error::input(format!(
            "identifier {from:?} was not found in any editable text file"
        )));
    }
    files.sort();
    files.dedup();
    Ok(RefactorPlan {
        operation: "rename".to_owned(),
        root: root.to_string_lossy().into_owned(),
        operations,
        summary: format!("Rename {from} -> {to} in {} file(s)", files.len()),
        files,
    })
}

/// Apply a rename plan. Returns changed file paths.
pub fn apply_rename(root: &Path, plan: &RefactorPlan) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    for op in &plan.operations {
        let RefactorOp::ReplaceInFile {
            path,
            from,
            to,
            count,
        } = op
        else {
            continue;
        };
        let target = root.join(path);
        let text = fs::read_to_string(&target)
            .map_err(|error| Error::input(format!("cannot read {path}: {error}")))?;
        let found = count_word(&text, from);
        if found == 0 {
            continue;
        }
        let mut applied = 0usize;
        let updated = replace_word(&text, from, to, &mut applied);
        let _ = count;
        fs::write(&target, updated)?;
        changed.push(path.clone());
    }
    changed.sort();
    changed.dedup();
    Ok(changed)
}

/// Plan a file move inside a root.
pub fn plan_move(root: &Path, from: &str, to: &str) -> Result<RefactorPlan> {
    if from.contains("..") || to.contains("..") || from.starts_with('/') || to.starts_with('/') {
        return Err(Error::input("move paths must be relative workspace paths"));
    }
    let source = root.join(from);
    if !source.is_file() {
        return Err(Error::input(format!("source file {from} does not exist")));
    }
    if root.join(to).exists() {
        return Err(Error::input(format!("target {to} already exists")));
    }
    Ok(RefactorPlan {
        operation: "move".to_owned(),
        root: root.to_string_lossy().into_owned(),
        operations: vec![RefactorOp::MoveFile {
            from: from.to_owned(),
            to: to.to_owned(),
        }],
        summary: format!("Move {from} -> {to}"),
        files: vec![from.to_owned(), to.to_owned()],
    })
}

pub fn apply_move(root: &Path, plan: &RefactorPlan) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    for op in &plan.operations {
        let RefactorOp::MoveFile { from, to } = op else {
            continue;
        };
        let source = root.join(from);
        let target = root.join(to);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&source, &target)?;
        changed.push(from.clone());
        changed.push(to.clone());
    }
    changed.sort();
    changed.dedup();
    Ok(changed)
}

/// Discover standard verification commands from repository manifests.
pub fn discover_verification_commands(root: &Path) -> Vec<VerificationCommand> {
    let mut commands: Vec<VerificationCommand> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |kind: &str, command: &str, source: &str| {
        if seen.insert(command.to_owned()) {
            commands.push(VerificationCommand {
                kind: kind.to_owned(),
                command: command.to_owned(),
                source: source.to_owned(),
            });
        }
    };
    if root.join("Cargo.toml").exists() {
        push("test", "cargo test", "Cargo.toml");
        push("build", "cargo build", "Cargo.toml");
        push(
            "lint",
            "cargo clippy --all-targets -- -D warnings",
            "Cargo.toml",
        );
        push("format", "cargo fmt --all -- --check", "Cargo.toml");
    }
    if let Ok(text) = fs::read_to_string(root.join("package.json"))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
    {
        let scripts = value
            .get("scripts")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        for (kind, script) in [
            ("test", "test"),
            ("build", "build"),
            ("lint", "lint"),
            ("typecheck", "typecheck"),
            ("check", "check"),
        ] {
            if scripts.get(script).is_some() {
                push(kind, &format!("npm run {script}"), "package.json");
            }
        }
        if scripts.get("test").is_none() && scripts.get("build").is_none() {
            push("build", "npm run build", "package.json");
        }
    }
    if root.join("pyproject.toml").exists() || root.join("requirements.txt").exists() {
        push(
            "test",
            "python3 -m pytest -q",
            "pyproject.toml/requirements.txt",
        );
    }
    if root.join("go.mod").exists() {
        push("test", "go test ./...", "go.mod");
        push("build", "go build ./...", "go.mod");
    }
    if root.join("pom.xml").exists() {
        push("test", "mvn test", "pom.xml");
    }
    if root.join("Makefile").exists() || root.join("makefile").exists() {
        push("test", "make test", "Makefile");
    }
    commands
}

/// Plan a literal string replacement across text files.
pub fn plan_replace(
    root: &Path,
    from: &str,
    to: &str,
    only_path: Option<&str>,
) -> Result<RefactorPlan> {
    if from.is_empty() {
        return Err(Error::input("replace source cannot be empty"));
    }
    let mut operations = Vec::new();
    let mut files = Vec::new();
    for (relative, path) in collect_text_files(root) {
        if let Some(only) = only_path
            && relative != only
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let count = text.matches(from).count();
        if count > 0 {
            files.push(relative.clone());
            operations.push(RefactorOp::ReplaceLiteral {
                path: relative,
                from: from.to_owned(),
                to: to.to_owned(),
                count,
            });
        }
    }
    if operations.is_empty() {
        return Err(Error::input(
            "literal was not found in any editable text file",
        ));
    }
    files.sort();
    files.dedup();
    Ok(RefactorPlan {
        operation: "replace".to_owned(),
        root: root.to_string_lossy().into_owned(),
        summary: format!("Replace literal in {} file(s)", files.len()),
        files,
        operations,
    })
}

pub fn apply_replace(root: &Path, plan: &RefactorPlan) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    for op in &plan.operations {
        let RefactorOp::ReplaceLiteral { path, from, to, .. } = op else {
            continue;
        };
        let target = root.join(path);
        let text = fs::read_to_string(&target)
            .map_err(|error| Error::input(format!("cannot read {path}: {error}")))?;
        if text.contains(from.as_str()) {
            fs::write(&target, text.replace(from.as_str(), to.as_str()))?;
            changed.push(path.clone());
        }
    }
    changed.sort();
    changed.dedup();
    Ok(changed)
}
