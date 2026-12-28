use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::session::OptionalToolRecord;
use crate::store::{Store, now_epoch};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionalToolInfo {
    pub id: String,
    pub name: String,
    pub repo_url: String,
    pub purpose: String,
    pub install_note: String,
    pub license_hint: String,
}

pub fn catalog() -> Vec<OptionalToolInfo> {
    vec![
        OptionalToolInfo {
            id: "repo-audit".to_owned(),
            name: "repo-audit".to_owned(),
            repo_url: "https://github.com/acoyfellow/repo-audit.git".to_owned(),
            purpose: "Public-repository quality rubric (11 categories) and scoring heuristics. For local code, use the rubric as a manual assessment, not an automated tool score.".to_owned(),
            install_note: "Repolish clones it at runtime into the tool cache only after explicit confirmation, records the resolved commit and license, and never auto-runs it. The harness can inspect/use its rubric as an approved dependency.".to_owned(),
            license_hint: "MIT per upstream README".to_owned(),
        },
        OptionalToolInfo {
            id: "diagram-design".to_owned(),
            name: "diagram-design".to_owned(),
            repo_url: "https://github.com/cathrynlavery/diagram-design.git".to_owned(),
            purpose: "First-party diagram layout/render kernel producing static architecture diagrams. External skill clone is retained only as an optional reference dependency.".to_owned(),
            install_note: "The built-in diagram kernel runs without any download. Explicit installation clones the reference repository only after confirmation, records resolved commit/license, and may copy its skill into a session workspace.".to_owned(),
            license_hint: "MIT per upstream README".to_owned(),
        },
    ]
}

pub fn catalog_entry(id: &str) -> Option<OptionalToolInfo> {
    catalog().into_iter().find(|item| item.id == id)
}

fn copy_dir(source: &Path, dest: &Path) -> Result<usize> {
    let mut count = 0;
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let target = dest.join(entry.file_name());
        if file_type.is_dir() {
            count += copy_dir(&entry.path(), &target)?;
        } else if file_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(entry.path(), &target)?;
            count += 1;
        }
    }
    Ok(count)
}

fn detect_license(path: &Path) -> Option<String> {
    for name in [
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        "COPYING.md",
    ] {
        let candidate = path.join(name);
        if candidate.is_file()
            && let Ok(text) = fs::read_to_string(&candidate)
        {
            let first = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("license file present");
            return Some(format!(
                "{name}: {}",
                first.chars().take(160).collect::<String>()
            ));
        }
    }
    None
}

/// Explicitly install an optional tool into the repolish tool cache.
/// Nothing is downloaded until this is called by an explicit user action.
pub fn install_optional_tool(
    store: &Store,
    id: &str,
    confirmed: bool,
    project: Option<&Path>,
) -> Result<OptionalToolRecord> {
    let entry =
        catalog_entry(id).ok_or_else(|| Error::input(format!("unknown optional tool {id:?}")))?;
    if !confirmed {
        return Err(Error::input(
            "optional tool download requires explicit confirmation",
        ));
    }
    let now = now_epoch();
    let mut record = OptionalToolRecord {
        id: entry.id.clone(),
        repo_url: entry.repo_url.clone(),
        status: "installing".to_owned(),
        commit_sha: None,
        license: None,
        install_path: None,
        requested_at: now,
        installed_at: None,
        error: None,
    };
    store.upsert_optional_tool(&record)?;

    let root = store.root().join("toolchains").join(&entry.id);
    fs::create_dir_all(&root)?;
    let target = root.join(format!(
        "{}-{}",
        now,
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let output = Command::new("git")
        .arg("clone")
        .arg("--depth")
        .arg("1")
        .arg(&entry.repo_url)
        .arg(&target)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            record.status = "failed".to_owned();
            record.error = Some(format!("could not run git: {error}"));
            store.upsert_optional_tool(&record)?;
            return Ok(record);
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        record.status = "failed".to_owned();
        record.error = Some(format!(
            "git clone failed: {}",
            stderr.chars().take(500).collect::<String>()
        ));
        let _ = fs::remove_dir_all(&target);
        store.upsert_optional_tool(&record)?;
        return Ok(record);
    }
    let commit = Command::new("git")
        .arg("-C")
        .arg(&target)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned());
    record.commit_sha = commit;
    record.license = detect_license(&target);
    record.install_path = Some(target.to_string_lossy().into_owned());
    if entry.id == "diagram-design"
        && let Some(project) = project
    {
        let source = target.join("skills").join("diagram-design");
        if !source.is_dir() {
            record.status = "failed".to_owned();
            record.error =
                Some("upstream checkout did not contain skills/diagram-design".to_owned());
            store.upsert_optional_tool(&record)?;
            return Ok(record);
        }
        let canonical_project = crate::workspace_sync::canonical_project_path(project)?;
        let dest = canonical_project
            .join(".opencode")
            .join("skills")
            .join("diagram-design");
        if let Err(error) = copy_dir(&source, &dest) {
            record.status = "failed".to_owned();
            record.error = Some(format!("could not copy diagram-design skill: {error}"));
            store.upsert_optional_tool(&record)?;
            return Ok(record);
        }
    }
    record.status = "installed".to_owned();
    record.installed_at = Some(now_epoch());
    store.upsert_optional_tool(&record)?;
    Ok(record)
}

/// Helper for callers that want the cache base path.
pub fn toolchains_dir(store: &Store) -> PathBuf {
    store.root().join("toolchains")
}

/// Ensure an explicitly enabled tool is installed and, for diagram-design,
/// available inside the session workspace skill directory.
pub fn ensure_optional_tool_for_workspace(
    store: &Store,
    id: &str,
    workspace: &Path,
) -> Result<OptionalToolRecord> {
    let existing = store.get_optional_tool(id)?;
    let record = if let Some(record) = existing
        && record.status == "installed"
        && record
            .install_path
            .as_deref()
            .map(|path| Path::new(path).is_dir())
            .unwrap_or(false)
    {
        record
    } else {
        install_optional_tool(store, id, true, Some(workspace))?
    };
    if id == "diagram-design"
        && record.status == "installed"
        && let Some(path) = record.install_path.as_deref()
    {
        let source = Path::new(path).join("skills").join("diagram-design");
        if source.is_dir() {
            let canonical = crate::workspace_sync::canonical_project_path(workspace)?;
            let dest = canonical
                .join(".opencode")
                .join("skills")
                .join("diagram-design");
            copy_dir(&source, &dest)?;
        }
    }
    Ok(record)
}
