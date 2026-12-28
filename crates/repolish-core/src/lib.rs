#![forbid(unsafe_code)]

//! Harness-first core for repolish.
//!
//! The harness owns model calls, tools and editing. Core owns sessions, SQLite
//! history, baseline/diff tracking, versioned playbooks, declarative scoring
//! inputs and reset controls.

pub mod audit_engine;
pub mod diagram_engine;
pub mod error;
pub mod graph_engine;
pub mod integrity;
pub mod learning_engine;
pub mod ontology;
pub mod optional_tools;
pub mod perf_engine;
pub mod playbook;
pub mod refactor_engine;
pub mod reset;
pub mod routing_engine;
pub mod secret_util;
pub mod secrets;
pub mod security_engine;
pub mod service;
pub mod session;
pub mod skills;
pub mod store;
pub mod verify_engine;
pub mod workflow;
pub mod workspace;
pub mod workspace_sync;

pub use audit_engine::{
    AUDIT_KERNEL_VERSION, AuditDimension, AuditProfile, AuditReport, run_repository_audit,
    run_repository_audit_with_profile,
};
pub use diagram_engine::{
    normalize_diagram_view, render_architecture_diagram, render_diagram, validate_diagram_file,
};
pub use error::{Error, Result};
pub use graph_engine::{
    GRAPH_KERNEL_VERSION, GraphEdge, GraphNode, GraphReport, build_semantic_graph,
    build_semantic_graph_cached,
};
pub use integrity::{
    CorpusComparison, DEFAULT_SIMILARITY_THRESHOLD, INTEGRITY_KERNEL_VERSION, IntegrityReport,
    SourceFingerprint, verify_integrity, write_integrity_report,
};
pub use learning_engine::{
    HarnessStat, LEARNING_KERNEL_VERSION, LearningSummary, PhaseStat, summarize_learning,
};
pub use ontology::{AUDIT_WEIGHTS, GRID_PX, ontology_json};
pub use optional_tools::{
    OptionalToolInfo, catalog as optional_tool_catalog, catalog_entry as optional_tool_entry,
    ensure_optional_tool_for_workspace, install_optional_tool, toolchains_dir,
};
pub use perf_engine::{PerfEntry, summarize_performance};
pub use playbook::{
    Playbook, PlaybookPhase, generic_prompt, playbook, render_command_markdown,
    render_skill_markdown,
};
pub use refactor_engine::{
    RefactorOp, RefactorPlan, VerificationCommand, apply_move, apply_rename, apply_replace,
    discover_verification_commands, plan_move, plan_rename, plan_replace,
};
pub use reset::{ResetSummary, clear_cache, clear_history, factory_reset};
pub use routing_engine::{HarnessScore, RouteDecision, route_task};
pub use secrets::{RedactionHit, RedactionResult, contains_secret, redact_text};
pub use security_engine::{
    SECURITY_KERNEL_VERSION, SecurityFinding, SecurityReport, scan_security,
};
pub use service::{
    create_session, create_session_with_setup, ensure_active_session, sync_by_project,
    sync_session, workspace_path_for,
};
pub use session::{
    Artifact, BaselineFile, BaselineRecord, Change, ComputeSession, Event, LiveState, Note,
    OptionalToolRecord, PLAYBOOK_VERSION, PluginResultRecord, ReleaseSummary, Repo, ScoreRun,
    ScoreRunSummary, Session, SessionMode, SessionPolicy, StoredChange, ToolCall,
    VerificationRunRecord, WorkflowOutcomeRecord, WorkflowPhase, WorkflowRun,
};
pub use skills::{SkillInfo, install_skills, list_skills, skill_markdown};
pub use store::{Store, now_epoch, random_token};
pub use verify_engine::{
    Mutation, MutationResult, PropertyReport, VerificationResult, WorktreeInfo, add_git_worktree,
    list_git_worktrees, plan_mutations, run_mutations, run_property_checks, run_verification,
};
pub use workflow::{
    PhaseOutcome, ReleaseOutput, WorkflowFlags, build_release_zip, ensure_architecture_diagram,
    ensure_baseline_docs, ensure_repo_audit_doc, finalize_phase_artifacts, list_release_outputs,
    phase_prompt, phases_for_flags, validate_phase_name, validate_release_ready,
};
pub use workspace::{PathError, SafePath, Workspace};
pub use workspace_sync::{
    CopyStats, canonical_project_path, copy_workspace, is_ignored_dir, snapshot_workspace,
    sync_workspace, workspace_patch,
};
