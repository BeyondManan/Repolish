use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PLAYBOOK_VERSION: &str = "1.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    Derived,
    InPlace,
}

impl SessionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Derived => "derived",
            Self::InPlace => "in_place",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "in_place" => Self::InPlace,
            _ => Self::Derived,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repo {
    pub id: String,
    pub path: String,
    pub name: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub repo_id: String,
    pub repo_path: String,
    pub workspace_path: String,
    pub mode: SessionMode,
    pub harness: String,
    pub status: String,
    pub playbook_version: String,
    pub title: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub ended_at: Option<i64>,
    pub score: Option<f64>,
    pub coverage: Option<f64>,
    pub file_count: i64,
    pub changed_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub session_id: String,
    pub ts: i64,
    pub kind: String,
    pub source: String,
    pub title: String,
    pub detail: Option<String>,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub id: String,
    pub session_id: String,
    pub ts: i64,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub executable: bool,
    pub secret: bool,
    pub binary: bool,
}

#[derive(Debug, Clone)]
pub struct BaselineRecord {
    pub file: BaselineFile,
    pub content: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub session_id: String,
    pub path: String,
    pub change_type: String,
    pub old_sha: Option<String>,
    pub new_sha: Option<String>,
    pub diff: String,
    pub additions: i64,
    pub deletions: i64,
    pub sensitive: bool,
    pub attributed: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredChange {
    #[serde(flatten)]
    pub change: Change,
    pub old_content: Option<String>,
    pub new_content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginResultRecord {
    pub plugin_id: String,
    pub plugin_name: String,
    pub version: String,
    pub category: String,
    pub weight: f64,
    pub score: Option<f64>,
    pub coverage: f64,
    pub status: String,
    pub evidence: Vec<String>,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreRun {
    pub id: String,
    pub session_id: String,
    pub created_at: i64,
    pub overall_score: Option<f64>,
    pub coverage: f64,
    pub results: Vec<PluginResultRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub session_id: String,
    pub kind: String,
    pub name: String,
    pub created_at: i64,
    pub size: i64,
    pub content: Vec<u8>,
}

pub type ScoreRunSummary = (String, i64, Option<f64>, f64);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub session_id: String,
    pub name: String,
    pub args: Value,
    pub risk: String,
    pub status: String,
    pub decision: Option<String>,
    pub title: String,
    pub output: String,
    pub summary: Option<String>,
    pub detail: Option<String>,
    pub exit_code: Option<i64>,
    pub files: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub decided_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveState {
    pub session_id: String,
    pub compute_status: String,
    pub current_tool: Option<String>,
    pub current_call_id: Option<String>,
    pub agent: Option<String>,
    pub model: Option<String>,
    pub updated_at: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeSession {
    pub session_id: String,
    pub harness: String,
    pub prompt: String,
    pub status: String,
    pub pid: Option<i64>,
    pub scratch_dir: Option<String>,
    pub harness_session_id: Option<String>,
    pub started_at: i64,
    pub updated_at: i64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionalToolRecord {
    pub id: String,
    pub repo_url: String,
    pub status: String,
    pub commit_sha: Option<String>,
    pub license: Option<String>,
    pub install_path: Option<String>,
    pub requested_at: i64,
    pub installed_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowRun {
    pub id: String,
    pub session_id: String,
    pub project_path: String,
    pub harness: String,
    pub flags: Value,
    pub phases: Vec<String>,
    pub status: String,
    pub current_phase: Option<String>,
    pub output_path: Option<String>,
    pub error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub resume_of: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowPhase {
    pub run_id: String,
    pub phase: String,
    pub status: String,
    pub attempt: i64,
    pub summary: Option<String>,
    pub evidence: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPolicy {
    pub session_id: String,
    pub auto_approve_safe: bool,
    pub enabled_tools: Vec<String>,
    pub root_access: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseSummary {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub file_count: usize,
    pub artifact_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRunRecord {
    pub id: String,
    pub session_id: String,
    pub project_path: String,
    pub profile: String,
    pub score: f64,
    pub coverage: f64,
    pub uncertainty: f64,
    pub report: Value,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationRunRecord {
    pub id: String,
    pub session_id: String,
    pub project_path: String,
    pub kind: String,
    pub command: String,
    pub exit_code: Option<i64>,
    pub duration_ms: u64,
    pub output: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowOutcomeRecord {
    pub harness: String,
    pub phase: String,
    pub status: String,
    pub error: Option<String>,
}
