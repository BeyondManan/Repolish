use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};
use similar::TextDiff;

use crate::error::{Error, Result};
use crate::secret_util::{safe_text, secret_path};
use crate::secrets::redact_text;
use crate::session::{BaselineFile, BaselineRecord, Change};
use crate::store::Store;
use crate::workspace::SafePath;

const MAX_BLOB_BYTES: u64 = 2 * 1024 * 1024;
const MAX_COPY_FILE_BYTES: u64 = 64 * 1024 * 1024;
const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".repolish",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    ".cache",
    "implement",
];

#[derive(Debug, Clone, Default)]
pub struct CopyStats {
    pub files: usize,
    pub bytes: u64,
    pub skipped_large: usize,
    pub skipped_unsafe: usize,
    pub quarantined_secrets: usize,
}

#[derive(Debug, Clone)]
struct ScannedFile {
    file: BaselineFile,
    content: Option<Vec<u8>>,
}

pub fn canonical_project_path(path: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path).map_err(|error| {
        Error::input(format!("cannot open project {}: {error}", path.display()))
    })?;
    if !canonical.is_dir() {
        return Err(Error::input(format!(
            "project path {} is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

pub fn is_ignored_dir(name: &str) -> bool {
    IGNORED_DIRS.contains(&name)
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|byte| *byte == 0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn inspect_bytes(path: &str, bytes: &[u8], executable: bool) -> ScannedFile {
    let sha256 = sha256_hex(bytes);
    let binary = is_binary(bytes);
    let text_secret = !binary
        && bytes.len() as u64 <= MAX_BLOB_BYTES
        && redact_text(&String::from_utf8_lossy(bytes)).count() > 0;
    let secret = secret_path(path) || text_secret;
    let content = if secret || binary || bytes.len() as u64 > MAX_BLOB_BYTES {
        None
    } else {
        Some(bytes.to_vec())
    };
    ScannedFile {
        file: BaselineFile {
            path: path.to_owned(),
            sha256,
            size: bytes.len() as i64,
            executable,
            secret,
            binary,
        },
        content,
    }
}

fn is_executable(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn walk_files(
    root: &Path,
    skip_secret_paths_in_copy: bool,
    max_copy_bytes: Option<u64>,
) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries = fs::read_dir(&dir)
            .map_err(|error| Error::input(format!("cannot read {}: {error}", dir.display())))?
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|error| Error::input(format!("cannot read {}: {error}", dir.display())))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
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
                if !is_ignored_dir(name_str) {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let Some(relative_str) = relative.to_str() else {
                continue;
            };
            let normalized = relative_str.replace('\\', "/");
            if SafePath::parse(&normalized).is_err() {
                continue;
            }
            if meta.len() > MAX_COPY_FILE_BYTES && max_copy_bytes.is_some() {
                continue;
            }
            if skip_secret_paths_in_copy && secret_path(&normalized) {
                continue;
            }
            out.push((normalized, path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Copy safe regular files. Secret-bearing files and symlinks are never copied.
pub fn copy_workspace(source: &Path, dest: &Path) -> Result<CopyStats> {
    let source = canonical_project_path(source)?;
    fs::create_dir_all(dest)?;
    let mut stats = CopyStats::default();
    for (relative, path) in walk_files(&source, true, Some(MAX_COPY_FILE_BYTES))? {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_COPY_FILE_BYTES {
            stats.skipped_large += 1;
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => {
                stats.skipped_unsafe += 1;
                continue;
            }
        };
        let candidate = inspect_bytes(&relative, &bytes, is_executable(&meta));
        if candidate.file.secret {
            stats.quarantined_secrets += 1;
            continue;
        }
        let target = dest.join(&relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, &bytes)?;
        stats.files += 1;
        stats.bytes += bytes.len() as u64;
    }
    Ok(stats)
}

/// Snapshot the current workspace contents as the session baseline.
pub fn snapshot_workspace(root: &Path) -> Result<Vec<BaselineRecord>> {
    let root = canonical_project_path(root)?;
    let mut records = Vec::new();
    for (relative, path) in walk_files(&root, false, None)? {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_COPY_FILE_BYTES {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let scanned = inspect_bytes(&relative, &bytes, is_executable(&meta));
        records.push(BaselineRecord {
            file: scanned.file,
            content: scanned.content,
        });
    }
    Ok(records)
}

fn wait_attribution(store: &Store, session_id: &str, path: &str) -> Result<bool> {
    for note in store.list_notes(session_id)? {
        if note.files.iter().any(|file| file == path) {
            return Ok(true);
        }
    }
    for event in store.list_events(session_id, 0, 5000)? {
        let payload = &event.payload;
        if payload.get("path").and_then(Value::as_str) == Some(path) {
            return Ok(true);
        }
        if let Some(files) = payload.get("files").and_then(Value::as_array)
            && files.iter().any(|item| item.as_str() == Some(path))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn line_count(text: &str) -> i64 {
    if text.is_empty() {
        0
    } else {
        text.lines().count() as i64
    }
}

fn unified_diff(path: &str, old: Option<&str>, new: Option<&str>) -> (String, i64, i64) {
    let old = old.unwrap_or("");
    let new = new.unwrap_or("");
    let diff = TextDiff::from_lines(old, new);
    let mut additions = 0_i64;
    let mut deletions = 0_i64;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => additions += 1,
            similar::ChangeTag::Delete => deletions += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    let text = diff
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{path}"), &format!("b/{path}"))
        .to_string();
    (text, additions, deletions)
}

/// Compare the current workspace with its DB baseline and persist real changes.
pub fn sync_workspace(store: &Store, session_id: &str) -> Result<Vec<Change>> {
    let session = store.get_session(session_id)?;
    let workspace = PathBuf::from(&session.workspace_path);
    if !workspace.is_dir() {
        return Err(Error::input(format!(
            "workspace {} is missing",
            workspace.display()
        )));
    }
    let baseline = store
        .list_baseline(session_id)?
        .into_iter()
        .map(|file| (file.path.clone(), file))
        .collect::<BTreeMap<_, _>>();

    let mut current = BTreeMap::new();
    for (relative, path) in walk_files(&workspace, false, None)? {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_COPY_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let scanned = inspect_bytes(&relative, &bytes, is_executable(&meta));
        current.insert(relative, scanned);
    }

    let mut all_paths = BTreeSet::new();
    all_paths.extend(baseline.keys().cloned());
    all_paths.extend(current.keys().cloned());

    let now = crate::store::now_epoch();
    let mut changes = Vec::new();
    for path in all_paths {
        let old = baseline.get(&path);
        let new = current.get(&path);
        let old_sha = old.map(|file| file.sha256.clone());
        let new_sha = new.map(|file| file.file.sha256.clone());
        if old_sha == new_sha {
            continue;
        }
        let old_secret = old.is_some_and(|file| file.secret);
        let new_secret = new.is_some_and(|file| file.file.secret);
        let sensitive = old_secret || new_secret;
        let old_binary = old.is_some_and(|file| file.binary);
        let new_binary = new.is_some_and(|file| file.file.binary);
        let change_type = match (old, new) {
            (None, Some(_)) => "added",
            (Some(_), None) => "deleted",
            _ => "modified",
        };
        let (diff, additions, deletions) = if sensitive {
            (
                "Sensitive file changed. Content is withheld from history and exports.".to_owned(),
                0,
                0,
            )
        } else if old_binary || new_binary {
            ("Binary file changed.".to_owned(), 0, 0)
        } else {
            let old_text = old
                .and_then(|file| {
                    if file.binary {
                        None
                    } else {
                        store.baseline_content(session_id, &path).ok().flatten()
                    }
                })
                .unwrap_or_default();
            let new_text = new
                .and_then(|file| {
                    if file.file.binary {
                        None
                    } else {
                        file.content
                            .as_ref()
                            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                    }
                })
                .unwrap_or_default();
            let (text, additions, deletions) =
                unified_diff(&path, Some(&old_text), Some(&new_text));
            if change_type == "deleted" && old_text.is_empty() {
                (format!("Deleted file ({path})."), 0, 0)
            } else {
                (text, additions, deletions)
            }
        };
        let attributed = wait_attribution(store, session_id, &path)?;
        changes.push(Change {
            session_id: session_id.to_owned(),
            path,
            change_type: change_type.to_owned(),
            old_sha,
            new_sha,
            diff: safe_text(&diff, 120_000),
            additions,
            deletions,
            sensitive,
            attributed,
            updated_at: now,
        });
    }
    if changes.len() > 500 {
        changes.truncate(500);
    }
    let previous = store.list_changes(session_id)?;
    let signature = |items: &[Change]| {
        items
            .iter()
            .map(|item| {
                (
                    item.path.clone(),
                    item.change_type.clone(),
                    item.old_sha.clone(),
                    item.new_sha.clone(),
                    item.attributed,
                )
            })
            .collect::<Vec<_>>()
    };
    let changed = signature(&previous) != signature(&changes);
    store.replace_changes(session_id, &changes)?;
    store.update_session_counts(session_id, baseline.len() as i64, changes.len() as i64)?;
    if changed && !changes.is_empty() {
        store.add_event(
            session_id,
            "workspace",
            "repolish",
            &format!("{} workspace change(s) observed", changes.len()),
            None,
            serde_json::json!({"count": changes.len()}),
        )?;
    }
    Ok(changes)
}

/// Count lines in a text blob, for report summaries.
pub fn count_lines(text: &str) -> i64 {
    line_count(text)
}

/// Build a patch containing all non-sensitive changed files.
pub fn workspace_patch(store: &Store, session_id: &str) -> Result<String> {
    let changes = store.list_changes(session_id)?;
    let mut out = String::new();
    for change in changes {
        if change.sensitive {
            out.push_str(&format!("# {}: sensitive change withheld\n", change.path));
        } else {
            out.push_str(&change.diff);
            if !change.diff.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    Ok(out)
}
