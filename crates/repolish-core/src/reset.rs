use std::fs;
use std::path::Path;

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::store::Store;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetSummary {
    pub scope: String,
    pub message: String,
    pub removed_sessions: usize,
    pub removed_workspaces: usize,
    pub removed_files: usize,
}

fn count_dir_files(path: &Path) -> usize {
    if !path.exists() {
        return 0;
    }
    let mut count = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                count += 1;
            }
        }
    }
    count
}

fn remove_dir_contents(path: &Path) -> usize {
    let removed = count_dir_files(path);
    if path.exists() {
        let _ = fs::remove_dir_all(path);
    }
    removed
}

/// Remove temporary/cache files and orphan blobs without touching history.
pub fn clear_cache(store: &Store) -> Result<ResetSummary> {
    let removed_files = remove_dir_contents(&store.root().join("cache"));
    let orphan_blobs = store.with_raw_connection(|conn| {
        conn.execute(
            "DELETE FROM blobs WHERE sha256 NOT IN (SELECT sha256 FROM baseline_files)",
            [],
        )
    })?;
    store.with_raw_connection(|conn| conn.execute_batch("PRAGMA optimize;"))?;
    Ok(ResetSummary {
        scope: "cache".to_owned(),
        message: format!(
            "Cleared {removed_files} cached file(s) and {orphan_blobs} unreferenced blob(s). Sessions, history, scores, plugins and settings were kept."
        ),
        removed_sessions: 0,
        removed_workspaces: 0,
        removed_files: removed_files + orphan_blobs,
    })
}

fn clear_history_rows(store: &Store) -> Result<usize> {
    let sessions: i64 = store.with_raw_connection(|conn| {
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))?;
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             DELETE FROM plugin_results;
             DELETE FROM score_runs;
             DELETE FROM artifacts;
             DELETE FROM changes;
             DELETE FROM baseline_files;
             DELETE FROM notes;
             DELETE FROM events;
             DELETE FROM sessions;
             DELETE FROM repos;
             DELETE FROM blobs;
             COMMIT;",
        )?;
        Ok(count)
    })?;
    Ok(sessions as usize)
}

/// Remove sessions, events, diffs, scores, artifacts, repos and workspaces.
/// Settings and plugin definitions are preserved.
pub fn clear_history(store: &Store) -> Result<ResetSummary> {
    let removed_sessions = clear_history_rows(store)?;
    let workspaces_dir = store.workspaces_dir();
    let removed_workspaces = fs::read_dir(&workspaces_dir)
        .map(|entries| entries.flatten().count())
        .unwrap_or(0);
    let removed_files = remove_dir_contents(&workspaces_dir);
    fs::create_dir_all(&workspaces_dir)?;
    Ok(ResetSummary {
        scope: "history".to_owned(),
        message: format!(
            "Cleared {removed_sessions} session(s), {removed_workspaces} workspace(s), diffs, scores and artifacts. Settings and plugin definitions were kept."
        ),
        removed_sessions,
        removed_workspaces,
        removed_files,
    })
}

/// Return repolish to first-run state. Project-local harness files inside user
/// repositories are never touched; use `repolish harness uninstall` for those.
pub fn factory_reset(store: &Store) -> Result<ResetSummary> {
    let removed_sessions = clear_history_rows(store)?;
    store.with_raw_connection(|conn| {
        conn.execute("DELETE FROM settings", params![])?;
        conn.execute("DELETE FROM sqlite_sequence", [])?;
        Ok(())
    })?;
    let workspaces_dir = store.workspaces_dir();
    let removed_workspaces = fs::read_dir(&workspaces_dir)
        .map(|entries| entries.flatten().count())
        .unwrap_or(0);
    let mut removed_files = remove_dir_contents(&workspaces_dir);
    fs::create_dir_all(&workspaces_dir)?;
    removed_files += remove_dir_contents(&store.root().join("cache"));
    let plugins = store.plugins_dir();
    removed_files += remove_dir_contents(&plugins);
    fs::create_dir_all(&plugins)?;
    for legacy in [
        "projects",
        "locks",
        "optionals",
        "settings.json",
        "secrets.json",
    ] {
        let path = store.root().join(legacy);
        if path.is_dir() {
            removed_files += remove_dir_contents(&path);
        } else if path.is_file() {
            let _ = fs::remove_file(path);
            removed_files += 1;
        }
    }
    Ok(ResetSummary {
        scope: "all".to_owned(),
        message: format!(
            "Factory reset removed {removed_sessions} session(s), {removed_workspaces} workspace(s) and all local repolish settings, caches and plugins. Project-local harness files in repositories were not modified."
        ),
        removed_sessions,
        removed_workspaces,
        removed_files,
    })
}
