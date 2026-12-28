use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use uuid::Uuid;

use crate::error::Result;
use crate::session::{Session, SessionMode};
use crate::store::Store;
use crate::workspace_sync::{
    canonical_project_path, copy_workspace, snapshot_workspace, sync_workspace,
};

/// Create a session and its baseline. `setup` runs in the workspace before the
/// baseline is captured; it is used to install harness integration files.
pub fn create_session_with_setup<F>(
    store: &Store,
    project: &Path,
    harness: &str,
    mode: SessionMode,
    title: Option<&str>,
    setup: F,
) -> Result<Session>
where
    F: FnOnce(&Path) -> Result<()>,
{
    let canonical = canonical_project_path(project)?;
    let project_str = canonical.to_string_lossy().into_owned();
    let title = title
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "{} · {}",
                canonical
                    .file_name()
                    .and_then(|part| part.to_str())
                    .unwrap_or("project"),
                harness
            )
        });

    let (workspace, cleanup, copied) = match mode {
        SessionMode::Derived => {
            let workspace = store
                .workspaces_dir()
                .join(format!("ws-{}", Uuid::new_v4().simple()));
            let stats = copy_workspace(&canonical, &workspace)?;
            (workspace, true, Some(stats))
        }
        SessionMode::InPlace => (canonical.clone(), false, None),
    };

    let result = (|| -> Result<Session> {
        setup(&workspace)?;
        let records = snapshot_workspace(&workspace)?;
        let session = store.create_session(
            &project_str,
            &workspace.to_string_lossy(),
            mode,
            harness,
            &title,
            records.len() as i64,
        )?;
        store.save_baseline(&session.id, &records)?;
        store.add_event(
            &session.id,
            "session",
            "repolish",
            "Session created",
            Some(&format!(
                "Harness: {harness}. Mode: {}. Workspace: {}.",
                mode.as_str(),
                workspace.display()
            )),
            json!({
                "harness": harness,
                "mode": mode.as_str(),
                "workspace": workspace.to_string_lossy(),
                "baseline_files": records.len(),
            }),
        )?;
        if let Some(stats) = &copied {
            store.add_event(
                &session.id,
                "baseline",
                "repolish",
                "Derived workspace created",
                Some(&format!(
                    "Copied {} file(s), {} byte(s). Quarantined {} secret-bearing file(s); skipped {} large file(s).",
                    stats.files, stats.bytes, stats.quarantined_secrets, stats.skipped_large
                )),
                json!({
                    "files": stats.files,
                    "bytes": stats.bytes,
                    "quarantined_secrets": stats.quarantined_secrets,
                    "skipped_large": stats.skipped_large,
                }),
            )?;
        }
        Ok(session)
    })();

    if result.is_err() && cleanup {
        let _ = fs::remove_dir_all(&workspace);
    }
    result
}

pub fn create_session(
    store: &Store,
    project: &Path,
    harness: &str,
    mode: SessionMode,
    title: Option<&str>,
) -> Result<Session> {
    create_session_with_setup(store, project, harness, mode, title, |_| Ok(()))
}

pub fn ensure_active_session(
    store: &Store,
    project: &Path,
    harness: &str,
    mode: SessionMode,
) -> Result<(Session, bool)> {
    let canonical = canonical_project_path(project)?;
    let path = canonical.to_string_lossy().into_owned();
    // A harness launched inside a derived session workspace must attach to that
    // existing session, not create a nested in-place session for the copy.
    if let Some(session) = store.find_active_session_for_path(&path)? {
        return Ok((session, false));
    }
    if let Some(session) = store.find_active_session(&path, mode)? {
        return Ok((session, false));
    }
    let session = create_session(store, &canonical, harness, mode, None)?;
    Ok((session, true))
}

pub fn sync_session(store: &Store, session_id: &str) -> Result<Vec<crate::session::Change>> {
    crate::workspace_sync::sync_workspace(store, session_id)
}

pub fn sync_by_project(
    store: &Store,
    project: &Path,
) -> Result<Option<Vec<crate::session::Change>>> {
    let canonical = canonical_project_path(project)?;
    let path = canonical.to_string_lossy().into_owned();
    let Some(session) = store.find_latest_session_for_repo(&path)? else {
        return Ok(None);
    };
    sync_workspace(store, &session.id).map(Some)
}

pub fn workspace_path_for(store: &Store, session_id: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(store.get_session(session_id)?.workspace_path))
}
