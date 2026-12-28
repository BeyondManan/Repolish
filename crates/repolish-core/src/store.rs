use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use directories::ProjectDirs;
use hex::encode as hex_encode;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::secret_util::{redact_value, safe_text};
use crate::session::{
    Artifact, AuditRunRecord, BaselineFile, BaselineRecord, Change, ComputeSession, Event,
    LiveState, Note, OptionalToolRecord, PluginResultRecord, Repo, ScoreRun, ScoreRunSummary,
    Session, SessionMode, SessionPolicy, StoredChange, ToolCall, VerificationRunRecord,
    WorkflowOutcomeRecord, WorkflowPhase, WorkflowRun,
};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS repos (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    mode TEXT NOT NULL,
    harness TEXT NOT NULL,
    status TEXT NOT NULL,
    playbook_version TEXT NOT NULL,
    title TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    ended_at INTEGER,
    score REAL,
    coverage REAL,
    file_count INTEGER NOT NULL DEFAULT 0,
    changed_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_repo ON sessions(repo_path, status, updated_at DESC);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    payload TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    files TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_notes_session ON notes(session_id, ts);
CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    content BLOB NOT NULL,
    size INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS baseline_files (
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    executable INTEGER NOT NULL,
    secret INTEGER NOT NULL,
    binary INTEGER NOT NULL,
    content BLOB,
    PRIMARY KEY (session_id, path)
);
CREATE TABLE IF NOT EXISTS changes (
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    change_type TEXT NOT NULL,
    old_sha TEXT,
    new_sha TEXT,
    diff TEXT NOT NULL,
    additions INTEGER NOT NULL,
    deletions INTEGER NOT NULL,
    sensitive INTEGER NOT NULL DEFAULT 0,
    attributed INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, path)
);
CREATE TABLE IF NOT EXISTS score_runs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    overall_score REAL,
    coverage REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_score_runs_session ON score_runs(session_id, created_at DESC);
CREATE TABLE IF NOT EXISTS plugin_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    plugin_name TEXT NOT NULL,
    version TEXT NOT NULL,
    category TEXT NOT NULL,
    weight REAL NOT NULL,
    score REAL,
    coverage REAL NOT NULL,
    status TEXT NOT NULL,
    evidence TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_plugin_results_run ON plugin_results(run_id);

CREATE TABLE IF NOT EXISTS tool_calls (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    name TEXT NOT NULL,
    args TEXT NOT NULL,
    risk TEXT NOT NULL,
    status TEXT NOT NULL,
    decision TEXT,
    title TEXT NOT NULL,
    output TEXT NOT NULL DEFAULT '',
    summary TEXT,
    detail TEXT,
    exit_code INTEGER,
    files TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    decided_at INTEGER,
    finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tool_calls_session ON tool_calls(session_id, created_at DESC);
CREATE TABLE IF NOT EXISTS live_state (
    session_id TEXT PRIMARY KEY,
    compute_status TEXT NOT NULL,
    current_tool TEXT,
    current_call_id TEXT,
    agent TEXT,
    model TEXT,
    updated_at INTEGER NOT NULL,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS compute_sessions (
    session_id TEXT PRIMARY KEY,
    harness TEXT NOT NULL,
    prompt TEXT NOT NULL,
    status TEXT NOT NULL,
    pid INTEGER,
    scratch_dir TEXT,
    harness_session_id TEXT,
    started_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    error TEXT
);
CREATE TABLE IF NOT EXISTS optional_tools (
    id TEXT PRIMARY KEY,
    repo_url TEXT NOT NULL,
    status TEXT NOT NULL,
    commit_sha TEXT,
    license TEXT,
    install_path TEXT,
    requested_at INTEGER NOT NULL,
    installed_at INTEGER,
    error TEXT
);

CREATE TABLE IF NOT EXISTS workflow_runs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    project_path TEXT NOT NULL,
    harness TEXT NOT NULL,
    flags TEXT NOT NULL DEFAULT '{}',
    phases TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    current_phase TEXT,
    output_path TEXT,
    error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    resume_of TEXT
);
CREATE INDEX IF NOT EXISTS idx_workflow_runs_project ON workflow_runs(project_path, updated_at DESC);
CREATE TABLE IF NOT EXISTS workflow_phases (
    run_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    summary TEXT,
    evidence TEXT,
    started_at INTEGER,
    finished_at INTEGER,
    error TEXT,
    PRIMARY KEY (run_id, phase)
);
CREATE TABLE IF NOT EXISTS session_policies (
    session_id TEXT PRIMARY KEY,
    auto_approve_safe INTEGER NOT NULL DEFAULT 0,
    enabled_tools TEXT NOT NULL DEFAULT '[]',
    root_access INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS audit_runs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    project_path TEXT NOT NULL,
    profile TEXT NOT NULL,
    score REAL NOT NULL,
    coverage REAL NOT NULL,
    uncertainty REAL NOT NULL DEFAULT 0,
    report TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_runs_project ON audit_runs(project_path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_runs_session ON audit_runs(session_id, created_at DESC);

CREATE TABLE IF NOT EXISTS verification_runs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    project_path TEXT NOT NULL,
    kind TEXT NOT NULL,
    command TEXT NOT NULL,
    exit_code INTEGER,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    output TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verification_runs_session ON verification_runs(session_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_runs_project ON verification_runs(project_path, created_at DESC);
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    content BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
"#;

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn random_token(prefix: &str) -> String {
    let a = Uuid::new_v4().simple().to_string();
    let b = Uuid::new_v4().simple().to_string();
    format!("{prefix}_{a}{b}")
}

/// Global SQLite-backed store rooted at REPOPOLISH_HOME.
#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("root", &self.root)
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl Store {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        let root = fs::canonicalize(root)?;
        fs::create_dir_all(root.join("workspaces"))?;
        fs::create_dir_all(root.join("plugins"))?;
        let db_path = root.join("repolish.db");
        let conn = Connection::open(&db_path).map_err(db_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        let has_root_access = {
            let mut stmt = conn.prepare("PRAGMA table_info(session_policies)")?;
            let mut rows = stmt.query([])?;
            let mut found = false;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                if name == "root_access" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_root_access {
            conn.execute(
                "ALTER TABLE session_policies ADD COLUMN root_access INTEGER NOT NULL DEFAULT 1",
                [],
            )?;
        }
        Ok(Self {
            root,
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn from_env() -> Result<Self> {
        if let Some(value) = std::env::var_os("REPOPOLISH_HOME")
            && !value.is_empty()
        {
            return Self::open(PathBuf::from(value));
        }
        let project_dirs = ProjectDirs::from("", "", "repolish").ok_or_else(|| {
            Error::DataDirectory("no platform data directory is available".to_owned())
        })?;
        Self::open(project_dirs.data_dir())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn workspaces_dir(&self) -> PathBuf {
        self.root.join("workspaces")
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.root.join("plugins")
    }

    pub fn log_path(&self) -> PathBuf {
        self.root.join("server.log")
    }

    pub fn pid_path(&self) -> PathBuf {
        self.root.join("server.pid")
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| Error::Database("database lock poisoned".to_owned()))?;
        f(&conn).map_err(Error::from)
    }

    // ---- settings ----

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
        })
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
        })?;
        Ok(())
    }

    // ---- repos and sessions ----

    pub fn upsert_repo(&self, canonical_path: &str) -> Result<Repo> {
        let now = now_epoch();
        let name = Path::new(canonical_path)
            .file_name()
            .and_then(|part| part.to_str())
            .unwrap_or(canonical_path)
            .to_owned();
        self.with(|conn| {
            if let Some(repo) = conn
                .query_row(
                    "SELECT id, path, name, created_at FROM repos WHERE path = ?1",
                    params![canonical_path],
                    row_to_repo,
                )
                .optional()?
            {
                return Ok(repo);
            }
            let repo = Repo {
                id: Uuid::new_v4().to_string(),
                path: canonical_path.to_owned(),
                name,
                created_at: now,
            };
            conn.execute(
                "INSERT INTO repos(id, path, name, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![repo.id, repo.path, repo.name, repo.created_at],
            )?;
            Ok(repo)
        })
    }

    pub fn list_repos(&self) -> Result<Vec<Repo>> {
        self.with(|conn| {
            let mut stmt = conn
                .prepare("SELECT id, path, name, created_at FROM repos ORDER BY created_at DESC")?;
            let rows = stmt.query_map([], row_to_repo)?;
            rows.collect()
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_session(
        &self,
        repo_path: &str,
        workspace_path: &str,
        mode: SessionMode,
        harness: &str,
        title: &str,
        file_count: i64,
    ) -> Result<Session> {
        let repo = self.upsert_repo(repo_path)?;
        let now = now_epoch();
        let session = Session {
            id: Uuid::new_v4().to_string(),
            repo_id: repo.id,
            repo_path: repo.path,
            workspace_path: workspace_path.to_owned(),
            mode,
            harness: harness.to_owned(),
            status: "active".to_owned(),
            playbook_version: crate::session::PLAYBOOK_VERSION.to_owned(),
            title: title.to_owned(),
            created_at: now,
            updated_at: now,
            ended_at: None,
            score: None,
            coverage: None,
            file_count,
            changed_count: 0,
        };
        self.with(|conn| {
            conn.execute(
                "INSERT INTO sessions(id, repo_id, repo_path, workspace_path, mode, harness, status,
                    playbook_version, title, created_at, updated_at, ended_at, score, coverage,
                    file_count, changed_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, NULL, ?12, 0)",
                params![
                    session.id,
                    session.repo_id,
                    session.repo_path,
                    session.workspace_path,
                    session.mode.as_str(),
                    session.harness,
                    session.status,
                    session.playbook_version,
                    session.title,
                    session.created_at,
                    session.updated_at,
                    session.file_count,
                ],
            )?;
            Ok(())
        })?;
        Ok(session)
    }

    pub fn get_session(&self, id: &str) -> Result<Session> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, repo_id, repo_path, workspace_path, mode, harness, status,
                        playbook_version, title, created_at, updated_at, ended_at, score,
                        coverage, file_count, changed_count
                 FROM sessions WHERE id = ?1",
                params![id],
                row_to_session,
            )
            .optional()
        })?
        .ok_or_else(|| Error::not_found(format!("session {id}")))
    }

    pub fn find_active_session_for_path(&self, path: &str) -> Result<Option<Session>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, repo_id, repo_path, workspace_path, mode, harness, status,
                        playbook_version, title, created_at, updated_at, ended_at, score,
                        coverage, file_count, changed_count
                 FROM sessions
                 WHERE (repo_path = ?1 OR workspace_path = ?1) AND status = 'active'
                 ORDER BY updated_at DESC LIMIT 1",
                params![path],
                row_to_session,
            )
            .optional()
        })
    }

    pub fn find_active_session(
        &self,
        repo_path: &str,
        mode: SessionMode,
    ) -> Result<Option<Session>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, repo_id, repo_path, workspace_path, mode, harness, status,
                        playbook_version, title, created_at, updated_at, ended_at, score,
                        coverage, file_count, changed_count
                 FROM sessions
                 WHERE repo_path = ?1 AND mode = ?2 AND status = 'active'
                 ORDER BY updated_at DESC LIMIT 1",
                params![repo_path, mode.as_str()],
                row_to_session,
            )
            .optional()
        })
    }

    pub fn find_latest_session_for_repo(&self, repo_path: &str) -> Result<Option<Session>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, repo_id, repo_path, workspace_path, mode, harness, status,
                        playbook_version, title, created_at, updated_at, ended_at, score,
                        coverage, file_count, changed_count
                 FROM sessions WHERE repo_path = ?1
                 ORDER BY updated_at DESC LIMIT 1",
                params![repo_path],
                row_to_session,
            )
            .optional()
        })
    }

    pub fn list_sessions(&self, limit: usize) -> Result<Vec<Session>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, repo_id, repo_path, workspace_path, mode, harness, status,
                        playbook_version, title, created_at, updated_at, ended_at, score,
                        coverage, file_count, changed_count
                 FROM sessions ORDER BY updated_at DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], row_to_session)?;
            rows.collect()
        })
    }

    pub fn list_active_sessions(&self) -> Result<Vec<Session>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, repo_id, repo_path, workspace_path, mode, harness, status,
                        playbook_version, title, created_at, updated_at, ended_at, score,
                        coverage, file_count, changed_count
                 FROM sessions WHERE status = 'active' ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map([], row_to_session)?;
            rows.collect()
        })
    }

    pub fn touch_session(&self, id: &str) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "UPDATE sessions SET updated_at = ?1 WHERE id = ?2",
                params![now_epoch(), id],
            )
        })?;
        Ok(())
    }

    pub fn end_session(&self, id: &str) -> Result<()> {
        let now = now_epoch();
        self.with(|conn| {
            conn.execute(
                "UPDATE sessions SET status = 'ended', ended_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![now, id],
            )
        })?;
        Ok(())
    }

    pub fn update_session_counts(
        &self,
        id: &str,
        file_count: i64,
        changed_count: i64,
    ) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "UPDATE sessions SET file_count = ?1, changed_count = ?2, updated_at = ?3 WHERE id = ?4",
                params![file_count, changed_count, now_epoch(), id],
            )
        })?;
        Ok(())
    }

    // ---- events and notes ----

    pub fn add_event(
        &self,
        session_id: &str,
        kind: &str,
        source: &str,
        title: &str,
        detail: Option<&str>,
        payload: Value,
    ) -> Result<i64> {
        let ts = now_epoch();
        let title = safe_text(title, 300);
        let detail = detail.map(|value| safe_text(value, 16_000));
        let payload = redact_value(&payload).to_string();
        self.with(|conn| {
            conn.execute(
                "INSERT INTO events(session_id, ts, kind, source, title, detail, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![session_id, ts, kind, source, title, detail, payload],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    pub fn list_events(&self, session_id: &str, after_id: i64, limit: usize) -> Result<Vec<Event>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, ts, kind, source, title, detail, payload
                 FROM events WHERE session_id = ?1 AND id > ?2
                 ORDER BY id ASC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![session_id, after_id, limit as i64], |row| {
                let payload: String = row.get(7)?;
                Ok(Event {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    ts: row.get(2)?,
                    kind: row.get(3)?,
                    source: row.get(4)?,
                    title: row.get(5)?,
                    detail: row.get(6)?,
                    payload: serde_json::from_str(&payload).unwrap_or(Value::Null),
                })
            })?;
            rows.collect()
        })
    }

    pub fn add_note(
        &self,
        session_id: &str,
        kind: &str,
        title: &str,
        body: &str,
        files: &[String],
    ) -> Result<Note> {
        let note = Note {
            id: Uuid::new_v4().to_string(),
            session_id: session_id.to_owned(),
            ts: now_epoch(),
            kind: kind.to_owned(),
            title: safe_text(title, 300),
            body: safe_text(body, 32_000),
            files: files
                .iter()
                .map(|file| file.trim().trim_start_matches("./").to_owned())
                .filter(|file| !file.is_empty())
                .collect(),
        };
        let files_json = serde_json::to_string(&note.files)?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO notes(id, session_id, ts, kind, title, body, files)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    note.id,
                    note.session_id,
                    note.ts,
                    note.kind,
                    note.title,
                    note.body,
                    files_json
                ],
            )
        })?;
        Ok(note)
    }

    pub fn list_notes(&self, session_id: &str) -> Result<Vec<Note>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, ts, kind, title, body, files
                 FROM notes WHERE session_id = ?1 ORDER BY ts ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                let files: String = row.get(6)?;
                Ok(Note {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    ts: row.get(2)?,
                    kind: row.get(3)?,
                    title: row.get(4)?,
                    body: row.get(5)?,
                    files: serde_json::from_str(&files).unwrap_or_default(),
                })
            })?;
            rows.collect()
        })
    }

    // ---- baseline, blobs, changes ----

    pub fn store_blob(&self, conn: &Connection, content: &[u8]) -> rusqlite::Result<String> {
        let sha = hex_encode(Sha256::digest(content));
        conn.execute(
            "INSERT OR IGNORE INTO blobs(sha256, content, size) VALUES (?1, ?2, ?3)",
            params![sha, content, content.len() as i64],
        )?;
        Ok(sha)
    }

    pub fn save_baseline(&self, session_id: &str, files: &[BaselineRecord]) -> Result<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| Error::Database("database lock poisoned".to_owned()))?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM baseline_files WHERE session_id = ?1",
            params![session_id],
        )?;
        for record in files {
            let mut content_blob: Option<Vec<u8>> = None;
            if let Some(content) = &record.content {
                let sha = {
                    let mut hasher = Sha256::new();
                    hasher.update(content);
                    hex_encode(hasher.finalize())
                };
                tx.execute(
                    "INSERT OR IGNORE INTO blobs(sha256, content, size) VALUES (?1, ?2, ?3)",
                    params![sha, content, content.len() as i64],
                )?;
                content_blob = Some(content.clone());
            }
            tx.execute(
                "INSERT INTO baseline_files(session_id, path, sha256, size, executable, secret, binary, content)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    session_id,
                    record.file.path,
                    record.file.sha256,
                    record.file.size,
                    i64::from(record.file.executable),
                    i64::from(record.file.secret),
                    i64::from(record.file.binary),
                    content_blob,
                ],
            )?;
        }
        tx.execute(
            "UPDATE sessions SET file_count = ?1, updated_at = ?2 WHERE id = ?3",
            params![files.len() as i64, now_epoch(), session_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_baseline(&self, session_id: &str) -> Result<Vec<BaselineFile>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT path, sha256, size, executable, secret, binary
                 FROM baseline_files WHERE session_id = ?1 ORDER BY path",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                Ok(BaselineFile {
                    path: row.get(0)?,
                    sha256: row.get(1)?,
                    size: row.get(2)?,
                    executable: row.get::<_, i64>(3)? != 0,
                    secret: row.get::<_, i64>(4)? != 0,
                    binary: row.get::<_, i64>(5)? != 0,
                })
            })?;
            rows.collect()
        })
    }

    pub fn baseline_content(&self, session_id: &str, path: &str) -> Result<Option<String>> {
        let bytes: Option<Option<Vec<u8>>> = self.with(|conn| {
            conn.query_row(
                "SELECT content FROM baseline_files WHERE session_id = ?1 AND path = ?2",
                params![session_id, path],
                |row| row.get(0),
            )
            .optional()
        })?;
        Ok(bytes
            .flatten()
            .map(|raw| String::from_utf8_lossy(&raw).into_owned()))
    }

    pub fn get_baseline_file(&self, session_id: &str, path: &str) -> Result<Option<BaselineFile>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT path, sha256, size, executable, secret, binary
                 FROM baseline_files WHERE session_id = ?1 AND path = ?2",
                params![session_id, path],
                |row| {
                    Ok(BaselineFile {
                        path: row.get(0)?,
                        sha256: row.get(1)?,
                        size: row.get(2)?,
                        executable: row.get::<_, i64>(3)? != 0,
                        secret: row.get::<_, i64>(4)? != 0,
                        binary: row.get::<_, i64>(5)? != 0,
                    })
                },
            )
            .optional()
        })
    }

    pub fn replace_changes(&self, session_id: &str, changes: &[Change]) -> Result<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| Error::Database("database lock poisoned".to_owned()))?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM changes WHERE session_id = ?1",
            params![session_id],
        )?;
        for change in changes {
            tx.execute(
                "INSERT INTO changes(session_id, path, change_type, old_sha, new_sha, diff,
                    additions, deletions, sensitive, attributed, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    change.session_id,
                    change.path,
                    change.change_type,
                    change.old_sha,
                    change.new_sha,
                    change.diff,
                    change.additions,
                    change.deletions,
                    i64::from(change.sensitive),
                    i64::from(change.attributed),
                    change.updated_at,
                ],
            )?;
        }
        tx.execute(
            "UPDATE sessions SET changed_count = ?1, updated_at = ?2 WHERE id = ?3",
            params![changes.len() as i64, now_epoch(), session_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_changes(&self, session_id: &str) -> Result<Vec<Change>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT session_id, path, change_type, old_sha, new_sha, diff,
                        additions, deletions, sensitive, attributed, updated_at
                 FROM changes WHERE session_id = ?1 ORDER BY path",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                Ok(Change {
                    session_id: row.get(0)?,
                    path: row.get(1)?,
                    change_type: row.get(2)?,
                    old_sha: row.get(3)?,
                    new_sha: row.get(4)?,
                    diff: row.get(5)?,
                    additions: row.get(6)?,
                    deletions: row.get(7)?,
                    sensitive: row.get::<_, i64>(8)? != 0,
                    attributed: row.get::<_, i64>(9)? != 0,
                    updated_at: row.get(10)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn get_stored_change(&self, session_id: &str, path: &str) -> Result<Option<StoredChange>> {
        let change = self.with(|conn| {
            conn.query_row(
                "SELECT session_id, path, change_type, old_sha, new_sha, diff,
                        additions, deletions, sensitive, attributed, updated_at
                 FROM changes WHERE session_id = ?1 AND path = ?2",
                params![session_id, path],
                |row| {
                    Ok(Change {
                        session_id: row.get(0)?,
                        path: row.get(1)?,
                        change_type: row.get(2)?,
                        old_sha: row.get(3)?,
                        new_sha: row.get(4)?,
                        diff: row.get(5)?,
                        additions: row.get(6)?,
                        deletions: row.get(7)?,
                        sensitive: row.get::<_, i64>(8)? != 0,
                        attributed: row.get::<_, i64>(9)? != 0,
                        updated_at: row.get(10)?,
                    })
                },
            )
            .optional()
        })?;
        let Some(change) = change else {
            return Ok(None);
        };
        let old_content = self.baseline_content(session_id, path)?;
        let new_content = if change.sensitive {
            None
        } else {
            let full = Path::new(&self.get_session(session_id)?.workspace_path).join(path);
            fs::read(&full)
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        };
        Ok(Some(StoredChange {
            change,
            old_content,
            new_content,
        }))
    }

    // ---- scoring ----

    pub fn save_score_run(
        &self,
        session_id: &str,
        run_id: &str,
        overall_score: Option<f64>,
        coverage: f64,
        results: &[PluginResultRecord],
    ) -> Result<()> {
        let now = now_epoch();
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| Error::Database("database lock poisoned".to_owned()))?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO score_runs(id, session_id, created_at, overall_score, coverage)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![run_id, session_id, now, overall_score, coverage],
        )?;
        for result in results {
            tx.execute(
                "INSERT INTO plugin_results(run_id, session_id, plugin_id, plugin_name, version,
                    category, weight, score, coverage, status, evidence, details)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    run_id,
                    session_id,
                    result.plugin_id,
                    result.plugin_name,
                    result.version,
                    result.category,
                    result.weight,
                    result.score,
                    result.coverage,
                    result.status,
                    serde_json::to_string(&result.evidence)?,
                    result.details.to_string(),
                ],
            )?;
        }
        tx.execute(
            "UPDATE sessions SET score = ?1, coverage = ?2, updated_at = ?3 WHERE id = ?4",
            params![overall_score, coverage, now, session_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn latest_score_run(&self, session_id: &str) -> Result<Option<ScoreRun>> {
        let run: Option<(String, String, i64, Option<f64>, f64)> = self.with(|conn| {
            conn.query_row(
                "SELECT id, session_id, created_at, overall_score, coverage
                 FROM score_runs WHERE session_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![session_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
        })?;
        let Some((id, session_id, created_at, overall_score, coverage)) = run else {
            return Ok(None);
        };
        let results = self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT plugin_id, plugin_name, version, category, weight, score, coverage,
                        status, evidence, details
                 FROM plugin_results WHERE run_id = ?1 ORDER BY id",
            )?;
            let rows = stmt.query_map(params![id], |row| {
                let evidence: String = row.get(8)?;
                let details: String = row.get(9)?;
                Ok(PluginResultRecord {
                    plugin_id: row.get(0)?,
                    plugin_name: row.get(1)?,
                    version: row.get(2)?,
                    category: row.get(3)?,
                    weight: row.get(4)?,
                    score: row.get(5)?,
                    coverage: row.get(6)?,
                    status: row.get(7)?,
                    evidence: serde_json::from_str(&evidence).unwrap_or_default(),
                    details: serde_json::from_str(&details).unwrap_or(Value::Null),
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        })?;
        Ok(Some(ScoreRun {
            id,
            session_id,
            created_at,
            overall_score,
            coverage,
            results,
        }))
    }

    pub fn list_score_runs(&self, session_id: &str) -> Result<Vec<ScoreRunSummary>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, created_at, overall_score, coverage FROM score_runs
                 WHERE session_id = ?1 ORDER BY created_at DESC, rowid DESC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
            rows.collect()
        })
    }

    // ---- artifacts ----

    pub fn save_artifact(
        &self,
        session_id: &str,
        kind: &str,
        name: &str,
        content: &[u8],
    ) -> Result<Artifact> {
        let artifact = Artifact {
            id: Uuid::new_v4().to_string(),
            session_id: session_id.to_owned(),
            kind: kind.to_owned(),
            name: name.to_owned(),
            created_at: now_epoch(),
            size: content.len() as i64,
            content: content.to_vec(),
        };
        self.with(|conn| {
            conn.execute(
                "INSERT INTO artifacts(id, session_id, kind, name, content, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    artifact.id,
                    artifact.session_id,
                    artifact.kind,
                    artifact.name,
                    artifact.content,
                    artifact.created_at
                ],
            )
        })?;
        Ok(artifact)
    }

    pub fn list_artifacts(&self, session_id: &str) -> Result<Vec<Artifact>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, kind, name, content, created_at FROM artifacts
                 WHERE session_id = ?1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                let content: Vec<u8> = row.get(4)?;
                Ok(Artifact {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    kind: row.get(2)?,
                    name: row.get(3)?,
                    size: content.len() as i64,
                    content,
                    created_at: row.get(5)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn list_artifacts_by_kind(&self, kind: &str, limit: usize) -> Result<Vec<Artifact>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, kind, name, content, created_at FROM artifacts
                 WHERE kind = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![kind, limit as i64], |row| {
                let content: Vec<u8> = row.get(4)?;
                Ok(Artifact {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    kind: row.get(2)?,
                    name: row.get(3)?,
                    size: content.len() as i64,
                    content,
                    created_at: row.get(5)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn get_artifact(&self, id: &str) -> Result<Option<Artifact>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, session_id, kind, name, content, created_at FROM artifacts WHERE id = ?1",
                params![id],
                |row| {
                    let content: Vec<u8> = row.get(4)?;
                    Ok(Artifact {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        kind: row.get(2)?,
                        name: row.get(3)?,
                        size: content.len() as i64,
                        content,
                        created_at: row.get(5)?,
                    })
                },
            )
            .optional()
        })
    }

    // ---- tool runtime ----

    pub fn create_tool_call(
        &self,
        session_id: &str,
        name: &str,
        args: &Value,
        risk: &str,
        status: &str,
        title: &str,
    ) -> Result<ToolCall> {
        let now = now_epoch();
        let call = ToolCall {
            id: Uuid::new_v4().to_string(),
            session_id: session_id.to_owned(),
            name: name.to_owned(),
            args: redact_value(args),
            risk: risk.to_owned(),
            status: status.to_owned(),
            decision: None,
            title: safe_text(title, 300),
            output: String::new(),
            summary: None,
            detail: None,
            exit_code: None,
            files: Vec::new(),
            created_at: now,
            updated_at: now,
            decided_at: None,
            finished_at: None,
        };
        let args_json = call.args.to_string();
        self.with(|conn| {
            conn.execute(
                "INSERT INTO tool_calls(id, session_id, name, args, risk, status, decision, title,
                    output, summary, detail, exit_code, files, created_at, updated_at, decided_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, '', NULL, NULL, NULL, '[]', ?8, ?8, NULL, NULL)",
                params![
                    call.id,
                    call.session_id,
                    call.name,
                    args_json,
                    call.risk,
                    call.status,
                    call.title,
                    now
                ],
            )
        })?;
        Ok(call)
    }

    pub fn get_tool_call(&self, id: &str) -> Result<ToolCall> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, session_id, name, args, risk, status, decision, title, output, summary,
                        detail, exit_code, files, created_at, updated_at, decided_at, finished_at
                 FROM tool_calls WHERE id = ?1",
                params![id],
                row_to_tool_call,
            )
            .optional()
        })?
        .ok_or_else(|| Error::not_found(format!("tool call {id}")))
    }

    pub fn list_tool_calls(&self, session_id: &str, limit: usize) -> Result<Vec<ToolCall>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, name, args, risk, status, decision, title, output, summary,
                        detail, exit_code, files, created_at, updated_at, decided_at, finished_at
                 FROM tool_calls WHERE session_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![session_id, limit as i64], row_to_tool_call)?;
            rows.collect()
        })
    }

    pub fn pending_tool_calls(&self, session_id: &str) -> Result<Vec<ToolCall>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, name, args, risk, status, decision, title, output, summary,
                        detail, exit_code, files, created_at, updated_at, decided_at, finished_at
                 FROM tool_calls
                 WHERE session_id = ?1 AND status = 'pending_approval'
                 ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map(params![session_id], row_to_tool_call)?;
            rows.collect()
        })
    }

    pub fn decide_tool_call(
        &self,
        id: &str,
        approve: bool,
        _actor: &str,
    ) -> Result<Option<ToolCall>> {
        let now = now_epoch();
        let decision = if approve { "approved" } else { "denied" };
        let updated = self.with(|conn| {
            conn.execute(
                "UPDATE tool_calls SET status = ?1, decision = ?1, decided_at = ?2, updated_at = ?2
                 WHERE id = ?3 AND status = 'pending_approval'",
                params![decision, now, id],
            )
        })?;
        if updated == 0 {
            return Ok(None);
        }
        Ok(Some(self.get_tool_call(id)?))
    }

    pub fn cancel_tool_calls(&self, session_id: &str) -> Result<usize> {
        let now = now_epoch();
        self.with(|conn| {
            conn.execute(
                "UPDATE tool_calls SET status = 'cancelled', updated_at = ?1
                 WHERE session_id = ?2 AND status IN ('pending_approval', 'approved', 'running')",
                params![now, session_id],
            )
        })
    }

    pub fn mark_tool_call_auto_approved(&self, id: &str, decision: &str) -> Result<()> {
        let now = now_epoch();
        self.with(|conn| {
            conn.execute(
                "UPDATE tool_calls SET decision = ?1, decided_at = ?2, updated_at = ?2 WHERE id = ?3",
                params![decision, now, id],
            )
        })?;
        Ok(())
    }

    pub fn set_tool_call_status(&self, id: &str, status: &str) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "UPDATE tool_calls SET status = ?1, updated_at = ?2 WHERE id = ?3",
                params![status, now_epoch(), id],
            )
        })?;
        Ok(())
    }

    pub fn append_tool_output(&self, id: &str, chunk: &str) -> Result<String> {
        let call = self.get_tool_call(id)?;
        let combined = format!("{}{}", call.output, chunk);
        let bounded = safe_text(&combined, 160_000);
        self.with(|conn| {
            conn.execute(
                "UPDATE tool_calls SET output = ?1, updated_at = ?2 WHERE id = ?3",
                params![bounded, now_epoch(), id],
            )
        })?;
        Ok(bounded)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_tool_call(
        &self,
        id: &str,
        status: &str,
        summary: &str,
        detail: Option<&str>,
        exit_code: Option<i64>,
        files: &[String],
    ) -> Result<()> {
        let now = now_epoch();
        let detail = detail.map(|value| safe_text(value, 160_000));
        let files_json = serde_json::to_string(files)?;
        self.with(|conn| {
            conn.execute(
                "UPDATE tool_calls SET status = ?1, summary = ?2, detail = ?3, exit_code = ?4,
                    files = ?5, updated_at = ?6, finished_at = ?6 WHERE id = ?7",
                params![
                    status,
                    safe_text(summary, 1000),
                    detail,
                    exit_code,
                    files_json,
                    now,
                    id
                ],
            )
        })?;
        Ok(())
    }

    // ---- compute sessions and live state ----

    pub fn start_compute_session(
        &self,
        session_id: &str,
        harness: &str,
        prompt: &str,
    ) -> Result<ComputeSession> {
        let now = now_epoch();
        let compute = ComputeSession {
            session_id: session_id.to_owned(),
            harness: harness.to_owned(),
            prompt: safe_text(prompt, 32_000),
            status: "queued".to_owned(),
            pid: None,
            scratch_dir: None,
            harness_session_id: None,
            started_at: now,
            updated_at: now,
            error: None,
        };
        self.with(|conn| {
            conn.execute(
                "INSERT INTO compute_sessions(session_id, harness, prompt, status, pid, scratch_dir,
                    harness_session_id, started_at, updated_at, error)
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, ?5, ?5, NULL)
                 ON CONFLICT(session_id) DO UPDATE SET harness = excluded.harness,
                    prompt = excluded.prompt, status = 'queued', pid = NULL, scratch_dir = NULL,
                    harness_session_id = NULL, started_at = excluded.started_at,
                    updated_at = excluded.updated_at, error = NULL",
                params![compute.session_id, compute.harness, compute.prompt, compute.status, now],
            )
        })?;
        Ok(compute)
    }

    pub fn get_compute_session(&self, session_id: &str) -> Result<Option<ComputeSession>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT session_id, harness, prompt, status, pid, scratch_dir, harness_session_id,
                        started_at, updated_at, error
                 FROM compute_sessions WHERE session_id = ?1",
                params![session_id],
                |row| {
                    Ok(ComputeSession {
                        session_id: row.get(0)?,
                        harness: row.get(1)?,
                        prompt: row.get(2)?,
                        status: row.get(3)?,
                        pid: row.get(4)?,
                        scratch_dir: row.get(5)?,
                        harness_session_id: row.get(6)?,
                        started_at: row.get(7)?,
                        updated_at: row.get(8)?,
                        error: row.get(9)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn update_compute_session(
        &self,
        session_id: &str,
        status: &str,
        pid: Option<i64>,
        scratch_dir: Option<&str>,
        harness_session_id: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        let now = now_epoch();
        self.with(|conn| {
            conn.execute(
                "UPDATE compute_sessions SET status = ?1,
                    pid = COALESCE(?2, pid),
                    scratch_dir = COALESCE(?3, scratch_dir),
                    harness_session_id = COALESCE(?4, harness_session_id),
                    error = ?5, updated_at = ?6
                 WHERE session_id = ?7",
                params![
                    status,
                    pid,
                    scratch_dir,
                    harness_session_id,
                    error.map(|value| safe_text(value, 4000)),
                    now,
                    session_id
                ],
            )
        })?;
        Ok(())
    }

    pub fn upsert_live_state(&self, state: &LiveState) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO live_state(session_id, compute_status, current_tool, current_call_id,
                    agent, model, updated_at, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(session_id) DO UPDATE SET compute_status = excluded.compute_status,
                    current_tool = excluded.current_tool, current_call_id = excluded.current_call_id,
                    agent = excluded.agent, model = excluded.model,
                    updated_at = excluded.updated_at, last_error = excluded.last_error",
                params![
                    state.session_id,
                    state.compute_status,
                    state.current_tool,
                    state.current_call_id,
                    state.agent,
                    state.model,
                    now_epoch(),
                    state.last_error.as_deref().map(|value| safe_text(value, 2000))
                ],
            )
        })?;
        Ok(())
    }

    pub fn get_live_state(&self, session_id: &str) -> Result<Option<LiveState>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT session_id, compute_status, current_tool, current_call_id, agent, model,
                        updated_at, last_error FROM live_state WHERE session_id = ?1",
                params![session_id],
                |row| {
                    Ok(LiveState {
                        session_id: row.get(0)?,
                        compute_status: row.get(1)?,
                        current_tool: row.get(2)?,
                        current_call_id: row.get(3)?,
                        agent: row.get(4)?,
                        model: row.get(5)?,
                        updated_at: row.get(6)?,
                        last_error: row.get(7)?,
                    })
                },
            )
            .optional()
        })
    }

    // ---- optional tools ----

    pub fn upsert_optional_tool(&self, record: &OptionalToolRecord) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO optional_tools(id, repo_url, status, commit_sha, license, install_path,
                    requested_at, installed_at, error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET repo_url = excluded.repo_url, status = excluded.status,
                    commit_sha = excluded.commit_sha, license = excluded.license,
                    install_path = excluded.install_path, requested_at = excluded.requested_at,
                    installed_at = excluded.installed_at, error = excluded.error",
                params![
                    record.id,
                    record.repo_url,
                    record.status,
                    record.commit_sha,
                    record.license,
                    record.install_path,
                    record.requested_at,
                    record.installed_at,
                    record.error
                ],
            )
        })?;
        Ok(())
    }

    pub fn get_optional_tool(&self, id: &str) -> Result<Option<OptionalToolRecord>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, repo_url, status, commit_sha, license, install_path, requested_at,
                        installed_at, error FROM optional_tools WHERE id = ?1",
                params![id],
                row_to_optional_tool,
            )
            .optional()
        })
    }

    pub fn list_optional_tools(&self) -> Result<Vec<OptionalToolRecord>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, repo_url, status, commit_sha, license, install_path, requested_at,
                        installed_at, error FROM optional_tools ORDER BY id",
            )?;
            let rows = stmt.query_map([], row_to_optional_tool)?;
            rows.collect()
        })
    }

    // ---- session policy ----

    pub fn set_session_policy(
        &self,
        session_id: &str,
        auto_approve_safe: bool,
        enabled_tools: &[String],
    ) -> Result<()> {
        let tools = serde_json::to_string(enabled_tools)?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO session_policies(session_id, auto_approve_safe, enabled_tools, root_access)
                 VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT(session_id) DO UPDATE SET auto_approve_safe = excluded.auto_approve_safe,
                    enabled_tools = excluded.enabled_tools, root_access = 1",
                params![session_id, i64::from(auto_approve_safe), tools],
            )
        })?;
        Ok(())
    }

    pub fn get_session_policy(&self, session_id: &str) -> Result<SessionPolicy> {
        let found = self.with(|conn| {
            conn.query_row(
                "SELECT session_id, auto_approve_safe, enabled_tools, root_access FROM session_policies WHERE session_id = ?1",
                params![session_id],
                |row| {
                    let auto: i64 = row.get(1)?;
                    let tools: String = row.get(2)?;
                    let root: i64 = row.get(3)?;
                    Ok(SessionPolicy {
                        session_id: row.get(0)?,
                        auto_approve_safe: auto != 0,
                        enabled_tools: serde_json::from_str(&tools).unwrap_or_default(),
                        root_access: root != 0,
                    })
                },
            )
            .optional()
        })?;
        Ok(found.unwrap_or_else(|| SessionPolicy {
            session_id: session_id.to_owned(),
            auto_approve_safe: true,
            enabled_tools: Vec::new(),
            root_access: true,
        }))
    }

    // ---- durable workflows ----

    pub fn create_workflow(
        &self,
        session_id: &str,
        project_path: &str,
        harness: &str,
        flags: &Value,
        phases: &[String],
        resume_of: Option<&str>,
    ) -> Result<WorkflowRun> {
        let now = now_epoch();
        let run = WorkflowRun {
            id: random_token("wf"),
            session_id: session_id.to_owned(),
            project_path: project_path.to_owned(),
            harness: harness.to_owned(),
            flags: flags.clone(),
            phases: phases.to_vec(),
            status: "queued".to_owned(),
            current_phase: phases.first().cloned(),
            output_path: None,
            error: None,
            created_at: now,
            updated_at: now,
            resume_of: resume_of.map(str::to_owned),
        };
        let phases_json = serde_json::to_string(&run.phases)?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO workflow_runs(id, session_id, project_path, harness, flags, phases,
                    status, current_phase, output_path, error, created_at, updated_at, resume_of)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9, ?9, ?10)",
                params![
                    run.id,
                    run.session_id,
                    run.project_path,
                    run.harness,
                    run.flags.to_string(),
                    phases_json,
                    run.status,
                    run.current_phase,
                    now,
                    run.resume_of
                ],
            )
        })?;
        Ok(run)
    }

    pub fn get_workflow(&self, id: &str) -> Result<WorkflowRun> {
        self.with(|conn| {
            conn.query_row(
                "SELECT id, session_id, project_path, harness, flags, phases, status, current_phase,
                        output_path, error, created_at, updated_at, resume_of
                 FROM workflow_runs WHERE id = ?1",
                params![id],
                row_to_workflow,
            )
            .optional()
        })?
        .ok_or_else(|| Error::not_found(format!("workflow {id}")))
    }

    pub fn list_workflows(
        &self,
        project_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<WorkflowRun>> {
        self.with(|conn| {
            if let Some(project) = project_path {
                let mut stmt = conn.prepare(
                    "SELECT id, session_id, project_path, harness, flags, phases, status, current_phase,
                            output_path, error, created_at, updated_at, resume_of
                     FROM workflow_runs WHERE project_path = ?1 ORDER BY updated_at DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![project, limit as i64], row_to_workflow)?;
                rows.collect()
            } else {
                let mut stmt = conn.prepare(
                    "SELECT id, session_id, project_path, harness, flags, phases, status, current_phase,
                            output_path, error, created_at, updated_at, resume_of
                     FROM workflow_runs ORDER BY updated_at DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit as i64], row_to_workflow)?;
                rows.collect()
            }
        })
    }

    pub fn update_workflow(
        &self,
        id: &str,
        status: &str,
        current_phase: Option<&str>,
        output_path: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        let now = now_epoch();
        self.with(|conn| {
            conn.execute(
                "UPDATE workflow_runs SET status = ?1, current_phase = COALESCE(?2, current_phase),
                    output_path = COALESCE(?3, output_path), error = ?4, updated_at = ?5 WHERE id = ?6",
                params![
                    status,
                    current_phase,
                    output_path,
                    error.map(|value| safe_text(value, 4000)),
                    now,
                    id
                ],
            )
        })?;
        Ok(())
    }

    pub fn update_workflow_output(&self, id: &str, output_path: &str) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "UPDATE workflow_runs SET output_path = ?1, updated_at = ?2 WHERE id = ?3",
                params![output_path, now_epoch(), id],
            )
        })?;
        Ok(())
    }

    pub fn upsert_workflow_phase(&self, phase: &WorkflowPhase) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO workflow_phases(run_id, phase, status, attempt, summary, evidence,
                    started_at, finished_at, error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(run_id, phase) DO UPDATE SET status = excluded.status,
                    attempt = excluded.attempt, summary = excluded.summary,
                    evidence = excluded.evidence, started_at = excluded.started_at,
                    finished_at = excluded.finished_at, error = excluded.error",
                params![
                    phase.run_id,
                    phase.phase,
                    phase.status,
                    phase.attempt,
                    phase.summary.as_deref().map(|value| safe_text(value, 4000)),
                    phase
                        .evidence
                        .as_deref()
                        .map(|value| safe_text(value, 20000)),
                    phase.started_at,
                    phase.finished_at,
                    phase.error.as_deref().map(|value| safe_text(value, 4000)),
                ],
            )
        })?;
        Ok(())
    }

    pub fn list_workflow_phases(&self, run_id: &str) -> Result<Vec<WorkflowPhase>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT run_id, phase, status, attempt, summary, evidence, started_at, finished_at, error
                 FROM workflow_phases WHERE run_id = ?1 ORDER BY rowid",
            )?;
            let rows = stmt.query_map(params![run_id], |row| {
                Ok(WorkflowPhase {
                    run_id: row.get(0)?,
                    phase: row.get(1)?,
                    status: row.get(2)?,
                    attempt: row.get(3)?,
                    summary: row.get(4)?,
                    evidence: row.get(5)?,
                    started_at: row.get(6)?,
                    finished_at: row.get(7)?,
                    error: row.get(8)?,
                })
            })?;
            rows.collect()
        })
    }

    // ---- audit history ----

    pub fn save_audit_run(&self, record: &AuditRunRecord) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO audit_runs(id, session_id, project_path, profile, score, coverage,
                    uncertainty, report, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    record.id,
                    record.session_id,
                    record.project_path,
                    record.profile,
                    record.score,
                    record.coverage,
                    record.uncertainty,
                    record.report.to_string(),
                    record.created_at
                ],
            )
        })?;
        Ok(())
    }

    pub fn list_audit_runs(
        &self,
        session_id: Option<&str>,
        project_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditRunRecord>> {
        self.with(|conn| {
            let mut stmt = if session_id.is_some() {
                conn.prepare(
                    "SELECT id, session_id, project_path, profile, score, coverage, uncertainty,
                            report, created_at FROM audit_runs
                     WHERE session_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
                )?
            } else if project_path.is_some() {
                conn.prepare(
                    "SELECT id, session_id, project_path, profile, score, coverage, uncertainty,
                            report, created_at FROM audit_runs
                     WHERE project_path = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
                )?
            } else {
                conn.prepare(
                    "SELECT id, session_id, project_path, profile, score, coverage, uncertainty,
                            report, created_at FROM audit_runs
                     ORDER BY created_at DESC, rowid DESC LIMIT ?1",
                )?
            };
            let query_value = session_id.or(project_path).unwrap_or("");
            let rows = if session_id.is_some() || project_path.is_some() {
                stmt.query_map(params![query_value, limit as i64], row_to_audit_run)?
            } else {
                stmt.query_map(params![limit as i64], row_to_audit_run)?
            };
            rows.collect()
        })
    }

    // ---- verification ledger & learning outcomes ----

    pub fn save_verification_run(&self, record: &VerificationRunRecord) -> Result<()> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO verification_runs(id, session_id, project_path, kind, command,
                    exit_code, duration_ms, output, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    record.id,
                    record.session_id,
                    record.project_path,
                    record.kind,
                    record.command,
                    record.exit_code,
                    record.duration_ms as i64,
                    safe_text(&record.output, 32_000),
                    record.created_at
                ],
            )
        })?;
        Ok(())
    }

    pub fn list_verification_runs(
        &self,
        session_id: Option<&str>,
        project_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<VerificationRunRecord>> {
        self.with(|conn| {
            let mut stmt = if session_id.is_some() {
                conn.prepare(
                    "SELECT id, session_id, project_path, kind, command, exit_code, duration_ms,
                            output, created_at FROM verification_runs
                     WHERE session_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
                )?
            } else if project_path.is_some() {
                conn.prepare(
                    "SELECT id, session_id, project_path, kind, command, exit_code, duration_ms,
                            output, created_at FROM verification_runs
                     WHERE project_path = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2",
                )?
            } else {
                conn.prepare(
                    "SELECT id, session_id, project_path, kind, command, exit_code, duration_ms,
                            output, created_at FROM verification_runs
                     ORDER BY created_at DESC, rowid DESC LIMIT ?1",
                )?
            };
            let query_value = session_id.or(project_path).unwrap_or("");
            let make_rows = |stmt: &mut rusqlite::Statement<'_>| {
                stmt.query_map(params![query_value, limit as i64], |row| {
                    Ok(VerificationRunRecord {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        project_path: row.get(2)?,
                        kind: row.get(3)?,
                        command: row.get(4)?,
                        exit_code: row.get(5)?,
                        duration_ms: row.get::<_, i64>(6)? as u64,
                        output: row.get(7)?,
                        created_at: row.get(8)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            };
            if session_id.is_some() || project_path.is_some() {
                make_rows(&mut stmt)
            } else {
                let mut stmt = conn.prepare(
                    "SELECT id, session_id, project_path, kind, command, exit_code, duration_ms,
                            output, created_at FROM verification_runs
                     ORDER BY created_at DESC, rowid DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit as i64], |row| {
                    Ok(VerificationRunRecord {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        project_path: row.get(2)?,
                        kind: row.get(3)?,
                        command: row.get(4)?,
                        exit_code: row.get(5)?,
                        duration_ms: row.get::<_, i64>(6)? as u64,
                        output: row.get(7)?,
                        created_at: row.get(8)?,
                    })
                })?;
                rows.collect()
            }
        })
    }

    pub fn workflow_outcomes(&self, limit: usize) -> Result<Vec<WorkflowOutcomeRecord>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT wr.harness, wp.phase, wp.status, wp.error
                 FROM workflow_phases wp
                 JOIN workflow_runs wr ON wr.id = wp.run_id
                 ORDER BY wp.rowid DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], |row| {
                Ok(WorkflowOutcomeRecord {
                    harness: row.get(0)?,
                    phase: row.get(1)?,
                    status: row.get(2)?,
                    error: row.get(3)?,
                })
            })?;
            rows.collect()
        })
    }

    // ---- dashboard ----

    /// Execute a closure with direct database access, used by reset services.
    pub(crate) fn with_raw_connection<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T> {
        self.with(f)
    }
}

fn db_err(error: rusqlite::Error) -> Error {
    Error::Database(error.to_string())
}

fn row_to_repo(row: &rusqlite::Row<'_>) -> rusqlite::Result<Repo> {
    Ok(Repo {
        id: row.get(0)?,
        path: row.get(1)?,
        name: row.get(2)?,
        created_at: row.get(3)?,
    })
}

fn row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    let mode: String = row.get(4)?;
    Ok(Session {
        id: row.get(0)?,
        repo_id: row.get(1)?,
        repo_path: row.get(2)?,
        workspace_path: row.get(3)?,
        mode: SessionMode::parse(&mode),
        harness: row.get(5)?,
        status: row.get(6)?,
        playbook_version: row.get(7)?,
        title: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        ended_at: row.get(11)?,
        score: row.get(12)?,
        coverage: row.get(13)?,
        file_count: row.get(14)?,
        changed_count: row.get(15)?,
    })
}

fn row_to_tool_call(row: &rusqlite::Row<'_>) -> rusqlite::Result<ToolCall> {
    let args: String = row.get(3)?;
    let files: String = row.get(12)?;
    Ok(ToolCall {
        id: row.get(0)?,
        session_id: row.get(1)?,
        name: row.get(2)?,
        args: serde_json::from_str(&args).unwrap_or(Value::Null),
        risk: row.get(4)?,
        status: row.get(5)?,
        decision: row.get(6)?,
        title: row.get(7)?,
        output: row.get(8)?,
        summary: row.get(9)?,
        detail: row.get(10)?,
        exit_code: row.get(11)?,
        files: serde_json::from_str(&files).unwrap_or_default(),
        created_at: row.get(13)?,
        updated_at: row.get(14)?,
        decided_at: row.get(15)?,
        finished_at: row.get(16)?,
    })
}

fn row_to_optional_tool(row: &rusqlite::Row<'_>) -> rusqlite::Result<OptionalToolRecord> {
    Ok(OptionalToolRecord {
        id: row.get(0)?,
        repo_url: row.get(1)?,
        status: row.get(2)?,
        commit_sha: row.get(3)?,
        license: row.get(4)?,
        install_path: row.get(5)?,
        requested_at: row.get(6)?,
        installed_at: row.get(7)?,
        error: row.get(8)?,
    })
}

fn row_to_workflow(row: &rusqlite::Row<'_>) -> rusqlite::Result<WorkflowRun> {
    let flags: String = row.get(4)?;
    let phases: String = row.get(5)?;
    Ok(WorkflowRun {
        id: row.get(0)?,
        session_id: row.get(1)?,
        project_path: row.get(2)?,
        harness: row.get(3)?,
        flags: serde_json::from_str(&flags).unwrap_or(Value::Null),
        phases: serde_json::from_str(&phases).unwrap_or_default(),
        status: row.get(6)?,
        current_phase: row.get(7)?,
        output_path: row.get(8)?,
        error: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        resume_of: row.get(12)?,
    })
}

fn row_to_audit_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRunRecord> {
    let report: String = row.get(7)?;
    Ok(AuditRunRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        project_path: row.get(2)?,
        profile: row.get(3)?,
        score: row.get(4)?,
        coverage: row.get(5)?,
        uncertainty: row.get(6)?,
        report: serde_json::from_str(&report).unwrap_or(Value::Null),
        created_at: row.get(8)?,
    })
}
