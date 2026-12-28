#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

use anyhow::{Context, bail};
use clap::{CommandFactory, Parser, Subcommand};
use repolish_core::{
    AuditProfile, LiveState, Session, SessionMode, Store, VerificationRunRecord, WorkflowFlags,
    WorkflowPhase, add_git_worktree, apply_move, apply_rename, build_release_zip,
    build_semantic_graph, build_semantic_graph_cached, canonical_project_path, create_session,
    create_session_with_setup, discover_verification_commands, ensure_active_session,
    ensure_architecture_diagram, ensure_baseline_docs, ensure_optional_tool_for_workspace,
    ensure_repo_audit_doc, finalize_phase_artifacts, install_optional_tool, install_skills,
    list_git_worktrees, list_release_outputs, list_skills, now_epoch, optional_tool_catalog,
    optional_tool_entry, phase_prompt, phases_for_flags, plan_move, plan_mutations, plan_rename,
    plan_replace, playbook, random_token, render_diagram, render_skill_markdown, route_task,
    run_mutations, run_property_checks, run_repository_audit_with_profile, run_verification,
    scan_security, skill_markdown, summarize_learning, summarize_performance, sync_workspace,
    validate_release_ready, verify_integrity, write_integrity_report,
};
use repolish_harness::{HarnessKind, apply_install, find_binary, plan_install};
use repolish_scoring::{run_scoring, score_summary};
use serde_json::{Value, json};

const DOABLES_HELP: &str = r#"DOABLES (per-run flags must be on the same invocation)
  repolish --oneshotzip [PROJECT] [--enable repo-audit] [--diagram-design]
      Durable phased workflow: analyze -> plan -> implement -> verify -> document
      -> optional diagrams/audit -> score -> cleaned release ZIP with sources, community files and diagrams.
      Tool calls execute immediately in root-access mode and are audited. Output: --output PATH or $REPOPOLISH_HOME/releases/.
  repolish --enable TOOL [--diagram-design] [PROJECT]
      Prepare an interactive session with the first-party kernel enabled for that run only.
      TOOL: repo-audit | diagram-design.
  repolish --oneshotzip --resume WORKFLOW_ID
      Resume an interrupted/failed pipeline from its persisted phase checkpoints.
  repolish skills list|show|install --harness opencode|claude|codex|generic --project DIR
      Install canonical harness-neutral skill package + local MCP config project-locally.
  repolish mcp --project DIR --harness NAME
      Stdio MCP backend (any harness attaches here; auto-creates the session).
  repolish mcp-tools --session ID
      Direct runtime tool stdio server for 20 repolish-owned workspace tools.
  repolish compute start|run|cancel ...
      Ad-hoc single compute session using repolish-owned runtime tools.
  repolish workflow status|list|resume|worker ...
      Inspect, resume or run durable workflows.
  repolish tools list|install|show ...
      Explicit optional-tool catalog and provenance (no background download).
  repolish outputs list|show|path ...
      Discover and print release ZIP paths (stored artifacts + releases dir).
  repolish session ensure|list|show|close|sync ...
  repolish audit [--project DIR] [--json]   First-party automated repository audit
  repolish integrity verify [--project DIR] [--corpus DIR ...] [--json]
  repolish graph build [--project DIR] [--session ID] [--output FILE]
  repolish diagram render [--view architecture|dependency|flow|deployment|sequence|class|state] [--project DIR] [--session ID]
  repolish refactor plan|apply --op rename|move --from X --to Y [--session ID] [--project DIR]
  repolish verify plan|run|history|mutate|mutate-run|property [--project DIR] [--session ID] [--json]
  repolish worktree add|list --project DIR [--path DIR] [--branch NAME]
  repolish route --task "..." [--json]
  repolish perf [--session ID] [--project DIR] [--json]
  repolish security scan [--project DIR] [--session ID] [--json]
  repolish learn summary [--json]
  repolish score run|show ...        Plugin scoring with evidence/coverage
  repolish history [--json]          Persisted sessions/scores
  repolish reset cache|history|all --yes
  repolish playbook [--json]         Versioned compute playbook
  repolish --help                    Show this complete list of doables

EXAMPLES
  repolish --oneshotzip --diagram-design --enable repo-audit --project ./my-repo
  repolish --oneshotzip --resume wf_... --json
  repolish --enable repo-audit --project ./my-repo
  repolish tools install diagram-design --yes
  repolish skills install --harness opencode --project ./my-repo
"#;

#[derive(Debug, Parser)]
#[command(
    name = "repolish",
    version,
    about = "Repolish execution middleware: observability, MCP runtime, workflows and release ZIPs",
    after_help = DOABLES_HELP,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Run the durable transformation pipeline and build a release ZIP.
    #[arg(long)]
    oneshotzip: bool,
    /// Enable an optional tool for this invocation only (repeatable: repo-audit, diagram-design).
    #[arg(long = "enable", value_name = "TOOL")]
    enable: Vec<String>,
    /// Shorthand for --enable diagram-design (this invocation only).
    #[arg(long)]
    diagram_design: bool,
    /// Project/repository directory for top-level --oneshotzip / --enable actions.
    #[arg(long)]
    project: Option<PathBuf>,
    /// Compute harness for top-level actions (default opencode).
    #[arg(long)]
    harness: Option<String>,
    /// Release ZIP output path for --oneshotzip.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Resume an existing workflow run ID.
    #[arg(long)]
    resume: Option<String>,
    /// Optional session/workflow title.
    #[arg(long)]
    title: Option<String>,
    /// Explicit in-place workspace mode for --oneshotzip / --enable.
    #[arg(long)]
    in_place: bool,
    /// Machine-readable output.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a traced session for MCP/CLI use.
    Init {
        #[arg(default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "generic")]
        harness: String,
        #[arg(long)]
        in_place: bool,
        #[arg(long)]
        install: bool,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Session lifecycle.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Show the versioned repolish playbook.
    Playbook {
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Report harness notes, tools, commands and events.
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    /// Run and inspect plugin scoring.
    Score {
        #[command(subcommand)]
        command: ScoreCommand,
    },
    /// List persisted sessions and scores.
    History {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Clear cache, clear history or factory-reset all repolish data.
    Reset {
        #[arg(value_parser = ["cache", "history", "all"])]
        scope: String,
        #[arg(long)]
        yes: bool,
    },
    /// Stdio MCP backend (auto-creates session on first tool call).
    Mcp {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "generic")]
        harness: String,
    },
    /// Serve the repolish-owned workspace tool runtime over MCP (used by compute harnesses).
    McpTools {
        #[arg(long)]
        session: String,
    },
    /// Start and run harness compute sessions where repolish owns every tool.
    Compute {
        #[command(subcommand)]
        command: ComputeCommand,
    },
    /// Inspect and explicitly install optional tools (catalog only; no auto-download).
    Tools {
        #[command(subcommand)]
        command: ToolsCommand,
    },
    /// Durable workflow status, listing, resume and internal worker.
    Workflow {
        #[command(subcommand)]
        command: WorkflowCommand,
    },
    /// Canonical harness-neutral skills (list, show, project-local install).
    Skills {
        #[command(subcommand)]
        command: SkillsCommand,
    },
    /// Discover stored and on-disk release ZIP outputs.
    Outputs {
        #[command(subcommand)]
        command: OutputsCommand,
    },
    /// Run the first-party automated repository audit kernel.
    Audit {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        history: bool,
        #[arg(long)]
        json: bool,
    },
    /// Render a first-party diagram view.
    Diagram {
        #[command(subcommand)]
        command: DiagramCommand,
    },
    /// Plan or apply graph-aware refactors.
    Refactor {
        #[command(subcommand)]
        command: RefactorCommand,
    },
    /// Discover and run standard verification commands.
    Verify {
        #[command(subcommand)]
        command: VerifyCommand,
    },
    /// Manage git worktrees for isolated session workspaces.
    Worktree {
        #[command(subcommand)]
        command: WorktreeCommand,
    },
    /// Scan for secrets and dangerous constructs.
    Security {
        #[command(subcommand)]
        command: SecurityCommand,
    },
    /// Summarize workflow learning from persisted outcomes.
    Learn {
        #[command(subcommand)]
        command: LearnCommand,
    },
    /// Recommend a harness for a task from availability + learned outcomes.
    Route {
        #[arg(long)]
        task: String,
        #[arg(long)]
        json: bool,
    },
    /// Summarize persisted verification timings and regressions.
    Perf {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify source fingerprints / similarity against local corpora.
    Integrity {
        #[command(subcommand)]
        command: IntegrityCommand,
    },
    /// Build and query the semantic repository graph.
    Graph {
        #[command(subcommand)]
        command: GraphCommand,
    },
}

#[derive(Debug, Subcommand)]
enum OutputsCommand {
    /// List release ZIPs from stored artifacts and the releases directory.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one output by artifact id or filename.
    Show { id: String },
    /// Print the absolute filesystem path for a releases-dir ZIP.
    Path { name: String },
}

#[derive(Debug, Subcommand)]
enum WorkflowCommand {
    /// Show one workflow and its phase checkpoints.
    Status {
        run_id: Option<String>,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List durable workflow runs.
    List {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Resume an interrupted/failed workflow from persisted checkpoints.
    Resume {
        run_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Internal background worker for a queued workflow run.
    Worker {
        #[arg(long)]
        run: String,
    },
}

#[derive(Debug, Subcommand)]
enum SkillsCommand {
    /// List canonical skills.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one skill markdown.
    Show { id: String },
    /// Install canonical skills project-locally for a harness.
    Install {
        #[arg(long, default_value = "opencode")]
        harness: String,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ComputeCommand {
    /// Create a session, start the observability server and launch a background compute worker.
    Start {
        #[arg(default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long)]
        stdin: bool,
        #[arg(long, default_value = "opencode")]
        harness: String,
        #[arg(long)]
        route: bool,
        #[arg(long)]
        in_place: bool,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Internal worker: run the compute engine for an already queued session.
    Run {
        #[arg(long)]
        session: String,
    },
    /// Interrupt a running harness compute worker and cancel running tools.
    Cancel {
        #[arg(long)]
        session: String,
    },
}

#[derive(Debug, Subcommand)]
enum ToolsCommand {
    /// List the shipped catalog and installation status.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Explicitly clone an optional tool into the repolish tool cache.
    Install {
        id: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show provenance and installation status for one tool.
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Attach to an active session or create one for the project.
    Ensure {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "generic")]
        harness: String,
        #[arg(long)]
        in_place: bool,
        #[arg(long)]
        json: bool,
    },
    /// List sessions.
    List {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show one session and its latest score.
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Sync changes and end a session.
    Close { id: String },
    /// Sync workspace changes without ending the session.
    Sync {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ReportCommand {
    /// Report reasoning, plan, decision, risk or summary.
    Note {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "summary")]
        kind: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        stdin: bool,
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// Report a harness tool call result (used by the OpenCode plugin).
    Tool {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "opencode")]
        harness: String,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        file: Option<String>,
    },
    /// Report a command or test outcome with exit code and output.
    Command {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long = "command")]
        command: String,
        #[arg(long)]
        exit_code: i32,
        #[arg(long)]
        output: Option<String>,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        test: bool,
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// Report a generic harness event.
    Event {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "event")]
        kind: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        detail: Option<String>,
        #[arg(long)]
        harness: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum IntegrityCommand {
    /// Verify fingerprints and optional corpus similarity.
    Verify {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long = "corpus")]
        corpora: Vec<PathBuf>,
        #[arg(long)]
        threshold: Option<f64>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum GraphCommand {
    /// Build the semantic graph for a project or session workspace.
    Build {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        no_cache: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DiagramCommand {
    /// Render a diagram view to HTML+SVG in the workspace/project.
    Render {
        #[arg(long, default_value = "architecture")]
        view: String,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RefactorCommand {
    /// Print a rename/move plan without executing.
    Plan(RefactorArgs),
    /// Apply a rename/move refactor and sync the session workspace.
    Apply(RefactorArgs),
}

#[derive(Debug, clap::Args)]
struct RefactorArgs {
    #[arg(long, default_value = "rename")]
    op: String,
    #[arg(long)]
    from: String,
    #[arg(long)]
    to: String,
    #[arg(long)]
    path: Option<String>,
    #[arg(long)]
    session: Option<String>,
    #[arg(long, default_value = ".")]
    project: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum VerifyCommand {
    /// Print discovered verification commands.
    Plan {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run discovered verification commands and record evidence for sessions.
    Run {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List persisted verification runs.
    History {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run deterministic property checks over integrity/graph kernels.
    Property {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 5)]
        cases: usize,
        #[arg(long)]
        json: bool,
    },
    /// Execute planned mutants in a disposable copy and report killed/survived.
    MutateRun {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        #[arg(long)]
        command: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Plan simple operator mutants without writing files.
    Mutate {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SecurityCommand {
    /// Scan a project/session workspace.
    Scan {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum LearnCommand {
    /// Summarize phase/harness success rates and recommendations.
    Summary {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum WorktreeCommand {
    /// Add a git worktree for a repository.
    Add {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List git worktrees for a repository.
    List {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ScoreCommand {
    /// Sync and evaluate all plugins for a session.
    Run {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Show the latest score run for a session.
    Show {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    let mut cli = Cli::parse();
    let store = Store::from_env().context("open repolish data store")?;
    if cli.command.is_none() {
        return handle_top_level(&store, &cli).await;
    }
    let command = cli.command.take().expect("command checked above");
    match command {
        Command::Init {
            project,
            harness,
            in_place,
            install,
            title,
            json,
        } => cmd_init(
            &store,
            &project,
            &harness,
            in_place,
            install,
            title.as_deref(),
            json,
        ),
        Command::Session { command } => cmd_session(&store, command),
        Command::Playbook { harness, json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&playbook())?);
            } else if harness.as_deref() == Some("opencode") {
                print!("{}", render_skill_markdown());
            } else {
                print!("{}", repolish_core::generic_prompt());
            }
            Ok(())
        }
        Command::Report { command } => cmd_report(&store, command),
        Command::Score { command } => cmd_score(&store, command),
        Command::History { limit, json } => {
            let sessions = store.list_sessions(limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else if sessions.is_empty() {
                println!("No sessions yet.");
            } else {
                for session in sessions {
                    println!(
                        "{}  {:<9} {:<10} score={} cov={} changes={}  {}",
                        &session.id[..8.min(session.id.len())],
                        session.harness,
                        session.mode.as_str(),
                        session
                            .score
                            .map(|s| format!("{s:.0}"))
                            .unwrap_or_else(|| "—".to_owned()),
                        session
                            .coverage
                            .map(|c| format!("{:.0}%", c * 100.0))
                            .unwrap_or_else(|| "—".to_owned()),
                        session.changed_count,
                        session.repo_path,
                    );
                }
            }
            Ok(())
        }
        Command::Reset { scope, yes } => {
            if !yes {
                bail!(
                    "reset requires --yes after reviewing the scope: repolish reset {scope} --yes"
                );
            }
            let summary = match scope.as_str() {
                "cache" => repolish_core::clear_cache(&store)?,
                "history" => repolish_core::clear_history(&store)?,
                _ => repolish_core::factory_reset(&store)?,
            };
            println!("{}", summary.message);
            Ok(())
        }
        Command::Mcp { project, harness } => cmd_mcp_bridge(&store, &project, &harness),
        Command::McpTools { session } => {
            repolish_mcp::run_tool_stdio(store, &session)
                .map_err(|error| anyhow::anyhow!("{}: {}", error.code, error.message))?;
            Ok(())
        }
        Command::Compute { command } => cmd_compute(&store, command),
        Command::Tools { command } => cmd_tools(&store, command),
        Command::Route { task, json } => {
            let mut available: Vec<String> = repolish_harness::detect_statuses()
                .into_iter()
                .filter(|status| status.available)
                .map(|status| status.id)
                .collect();
            available.push("generic".to_owned());
            let learning = summarize_learning(&store).ok();
            let decision = route_task(&task, &available, learning.as_ref());
            if json {
                println!("{}", serde_json::to_string_pretty(&decision)?);
            } else {
                println!("Recommended harness: {}", decision.recommended);
                for score in &decision.scores {
                    println!(
                        "  {:<10} {:>5.1}  {}",
                        score.harness,
                        score.score,
                        score.reasons.join("; ")
                    );
                }
            }
            Ok(())
        }
        Command::Perf {
            session,
            project,
            json,
        } => {
            let resolved = resolve_session(&store, session.as_deref(), &project).ok();
            let fallback_path = canonical_project_path(&project).ok();
            let fallback_string = fallback_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned());
            let (session_id, project_path): (Option<&str>, Option<&str>) = match &resolved {
                Some(item) => (Some(item.id.as_str()), Some(item.repo_path.as_str())),
                None => (None, fallback_string.as_deref()),
            };
            let entries = summarize_performance(&store, session_id, project_path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else if entries.is_empty() {
                println!("No verification timings recorded yet.");
            } else {
                for entry in entries {
                    println!(
                        "{:<44} avg={:.0}ms latest={}ms max={}ms count={}{}",
                        entry.command,
                        entry.avg_ms,
                        entry.latest_ms,
                        entry.max_ms,
                        entry.count,
                        if entry.regression { " REGRESSION" } else { "" }
                    );
                }
            }
            Ok(())
        }
        Command::Integrity { command } => cmd_integrity(&store, command),
        Command::Graph { command } => cmd_graph(&store, command),
        Command::Workflow { command } => cmd_workflow(&store, command),
        Command::Skills { command } => cmd_skills(&store, command),
        Command::Outputs { command } => cmd_outputs(&store, command),
        Command::Audit {
            session,
            project,
            profile,
            history,
            json,
        } => {
            let resolved = resolve_session(&store, session.as_deref(), &project)?;
            if history {
                let runs = store.list_audit_runs(Some(&resolved.id), None, 50)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&runs)?);
                } else if runs.is_empty() {
                    println!("No audit runs for this session yet.");
                } else {
                    for run in runs {
                        println!(
                            "{}  {:<10} score={:.1} cov={:.0}% unc=±{:.1}  {}",
                            &run.id[..12.min(run.id.len())],
                            run.profile,
                            run.score,
                            run.coverage * 100.0,
                            run.uncertainty,
                            run.project_path
                        );
                    }
                }
                return Ok(());
            }
            let profile = match profile.as_deref() {
                Some(value) => AuditProfile::parse(value)
                    .with_context(|| format!("unknown audit profile {value:?}"))?,
                None => AuditProfile::Library,
            };
            let report = run_repository_audit_with_profile(&store, &resolved.id, profile)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Repository audit ({profile}): {:.1}/100 · {:.0}% coverage · ±{:.1} uncertainty · {} file(s)",
                    report.score,
                    report.coverage * 100.0,
                    report.uncertainty,
                    report.file_count,
                    profile = report.profile
                );
                for dim in report.dimensions {
                    println!(
                        "  {:<24} {:>5.1} ±{:<4.1} {}",
                        dim.id,
                        dim.score,
                        dim.uncertainty,
                        dim.evidence.join("; ")
                    );
                }
                println!(
                    "Report: {}",
                    PathBuf::from(&resolved.workspace_path)
                        .join("docs/REPO_AUDIT.md")
                        .display()
                );
            }
            Ok(())
        }
        Command::Diagram { command } => match command {
            DiagramCommand::Render {
                view,
                session,
                project,
                json,
            } => {
                let root = if let Some(session_id) = session {
                    PathBuf::from(store.get_session(&session_id)?.workspace_path)
                } else if project == Path::new(".") {
                    resolve_session(&store, None, &project)
                        .map(|item| PathBuf::from(item.workspace_path))
                        .unwrap_or_else(|_| canonical_project_path(&project).expect("project"))
                } else {
                    canonical_project_path(&project)?
                };
                let files = render_diagram(&root, &view)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"files": files, "view": view}))?
                    );
                } else {
                    println!("Rendered {} diagram:", view);
                    for file in files {
                        println!("  {}", root.join(&file).display());
                    }
                }
                Ok(())
            }
        },
        Command::Refactor { command } => cmd_refactor(&store, command),
        Command::Verify { command } => cmd_verify(&store, command),
        Command::Worktree { command } => match command {
            WorktreeCommand::Add {
                project,
                path,
                branch,
                json,
            } => {
                let repo = canonical_project_path(&project)?;
                let dest = if path.is_absolute() {
                    path.clone()
                } else {
                    repo.join(&path)
                };
                let created = add_git_worktree(&repo, &dest, branch.as_deref())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"path": created}))?
                    );
                } else {
                    println!("Worktree created: {}", created.display());
                }
                Ok(())
            }
            WorktreeCommand::List { project, json } => {
                let repo = canonical_project_path(&project)?;
                let output = list_git_worktrees(&repo)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"worktrees": output}))?
                    );
                } else {
                    print!("{output}");
                }
                Ok(())
            }
        },
        Command::Security { command } => match command {
            SecurityCommand::Scan {
                session,
                project,
                json,
            } => {
                let root = verify_root(&store, session.as_deref(), &project)?;
                let report = scan_security(&root)?;
                let resolved_for_event = resolve_session(&store, session.as_deref(), &project).ok();
                if let Some(session_row) = &resolved_for_event {
                    let session_id = session_row.id.as_str();
                    let _ = store.add_event(
                        session_id,
                        "security",
                        "repolish-security",
                        &format!(
                            "Security scan {:.1}/100 · {} finding(s)",
                            report.score,
                            report.findings.len()
                        ),
                        None,
                        json!({"score": report.score, "findings": report.findings.len()}),
                    );
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Security scan: {:.1}/100 · {} file(s) · {} finding(s)",
                        report.score,
                        report.files_scanned,
                        report.findings.len()
                    );
                    for finding in &report.findings {
                        println!(
                            "  [{}] {}:{} {} — {}",
                            finding.severity,
                            finding.path,
                            finding.line,
                            finding.rule,
                            finding.evidence
                        );
                    }
                }
                Ok(())
            }
        },
        Command::Learn { command } => match command {
            LearnCommand::Summary { json } => {
                let summary = summarize_learning(&store)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!("Learning summary: {} workflow(s)", summary.total_workflows);
                    for stat in &summary.phase_stats {
                        println!(
                            "  phase {:<12} success={:.0}% completed={} failed={}",
                            stat.phase,
                            stat.success_rate * 100.0,
                            stat.completed,
                            stat.failed
                        );
                    }
                    for rec in &summary.recommendations {
                        println!("  - {rec}");
                    }
                }
                Ok(())
            }
        },
    }
}

fn emit_session(session: &Session, created: Option<bool>, json: bool) -> anyhow::Result<()> {
    if json {
        let mut value = json!({
            "session_id": session.id,
            "workspace": session.workspace_path,
            "repo": session.repo_path,
            "mode": session.mode.as_str(),
            "harness": session.harness,
            "playbook_version": session.playbook_version,
            "mcp_command": format!("repolish mcp --project {} --harness {}", session.repo_path, session.harness),
        });
        if let Some(created) = created {
            value["created"] = json!(created);
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        if let Some(true) = created {
            println!("New session created.");
        }
        println!("Workspace: {}", session.workspace_path);
        println!(
            "Session: {} ({}, {})",
            session.id,
            session.harness,
            session.mode.as_str()
        );
        println!(
            "MCP:       repolish mcp --project {} --harness {}",
            session.repo_path, session.harness
        );
    }
    Ok(())
}

async fn handle_top_level(store: &Store, cli: &Cli) -> anyhow::Result<()> {
    let flags = WorkflowFlags {
        enable: cli.enable.clone(),
        diagram_design: cli.diagram_design,
        output: cli
            .output
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned()),
    }
    .normalized();
    for tool in &flags.enable {
        if optional_tool_entry(tool).is_none() {
            bail!("unknown optional tool {tool:?}; available: repo-audit, diagram-design");
        }
    }
    let project = cli.project.clone().unwrap_or_else(|| PathBuf::from("."));
    let harness = cli.harness.clone().unwrap_or_else(|| "opencode".to_owned());
    if cli.oneshotzip || cli.resume.is_some() {
        return cmd_oneshotzip(
            store,
            &project,
            &harness,
            flags,
            cli.resume.as_deref(),
            cli.title.as_deref(),
            cli.in_place,
            cli.json,
        );
    }
    if !flags.enable.is_empty() {
        return cmd_prepare_interactive(
            store,
            &project,
            &harness,
            flags,
            cli.title.as_deref(),
            cli.in_place,
            cli.json,
        );
    }
    Cli::command().print_help()?;
    println!();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_init(
    store: &Store,
    project: &Path,
    harness: &str,
    in_place: bool,
    install: bool,
    title: Option<&str>,
    json: bool,
) -> anyhow::Result<()> {
    let mode = if in_place {
        SessionMode::InPlace
    } else {
        SessionMode::Derived
    };
    let kind = HarnessKind::parse(harness);
    let binary = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("repolish"));
    let session = if install && let Some(kind) = kind {
        create_session_with_setup(store, project, harness, mode, title, |workspace| {
            let plan = plan_install(kind, workspace, &binary)?;
            apply_install(&plan, true)?;
            Ok(())
        })?
    } else {
        create_session(store, project, harness, mode, title)?
    };
    let _ = store.add_event(
        &session.id,
        "harness",
        harness,
        "Harness session initialized",
        Some(&format!(
            "Initialized with `repolish init --harness {harness}`."
        )),
        json!({"harness": harness, "install": install}),
    );
    emit_session(&session, None, json)
}

fn cmd_session(store: &Store, command: SessionCommand) -> anyhow::Result<()> {
    match command {
        SessionCommand::Ensure {
            project,
            harness,
            in_place,
            json,
        } => {
            let mode = if in_place {
                SessionMode::InPlace
            } else {
                SessionMode::Derived
            };
            let (session, created) = ensure_active_session(store, &project, &harness, mode)?;
            if created {
                let _ = store.add_event(
                    &session.id,
                    "harness",
                    &harness,
                    "Harness attached",
                    Some(&format!(
                        "Session ensured for {} via {harness}.",
                        project.display()
                    )),
                    json!({"harness": harness, "mode": session.mode.as_str()}),
                );
            }
            emit_session(&session, Some(created), json)
        }
        SessionCommand::List { limit, json } => {
            let sessions = store.list_sessions(limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else {
                for session in sessions {
                    println!(
                        "{}  {}  {}  {}  {}",
                        &session.id[..8.min(session.id.len())],
                        session.status,
                        session.harness,
                        session.mode.as_str(),
                        session.repo_path
                    );
                }
            }
            Ok(())
        }
        SessionCommand::Show { id, json } => {
            let session = store.get_session(&id)?;
            let score = store.latest_score_run(&id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"session": session, "score": score}))?
                );
            } else {
                println!("Session:  {}", session.id);
                println!("Repository: {}", session.repo_path);
                println!("Workspace:  {}", session.workspace_path);
                println!(
                    "Harness:    {} ({})",
                    session.harness,
                    session.mode.as_str()
                );
                println!("Status:     {}", session.status);
                println!("Changes:    {}", session.changed_count);
                if let Some(run) = score {
                    println!(
                        "Score:      {} ({:.0}% coverage)",
                        run.overall_score
                            .map(|s| format!("{s:.0}/100"))
                            .unwrap_or_else(|| "not scored".to_owned()),
                        run.coverage * 100.0
                    );
                }
            }
            Ok(())
        }
        SessionCommand::Close { id } => {
            let _ = sync_workspace(store, &id);
            store.end_session(&id)?;
            let _ = store.add_event(
                &id,
                "session",
                "repolish",
                "Session ended",
                Some("Workspace changes remain in history."),
                json!({}),
            );
            println!("Session {id} ended and final workspace sync recorded.");
            Ok(())
        }
        SessionCommand::Sync {
            session,
            project,
            json,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let changes = sync_workspace(store, &session.id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "session_id": session.id,
                        "change_count": changes.len(),
                        "changes": changes.iter().map(|change| json!({
                            "path": change.path,
                            "type": change.change_type,
                            "additions": change.additions,
                            "deletions": change.deletions,
                            "sensitive": change.sensitive,
                            "attributed": change.attributed,
                        })).collect::<Vec<_>>(),
                    }))?
                );
            } else {
                println!("{} change(s) observed.", changes.len());
                for change in changes {
                    println!(
                        "  {:<8} {} (+{} -{})",
                        change.change_type, change.path, change.additions, change.deletions
                    );
                }
            }
            Ok(())
        }
    }
}

fn resolve_session(
    store: &Store,
    session_id: Option<&str>,
    project: &Path,
) -> anyhow::Result<Session> {
    if let Some(id) = session_id {
        return store.get_session(id).map_err(Into::into);
    }
    let canonical = canonical_project_path(project)?;
    let path = canonical.to_string_lossy().into_owned();
    if let Some(session) = store.find_active_session_for_path(&path)? {
        return Ok(session);
    }
    if let Some(session) = store.find_active_session(&path, SessionMode::InPlace)? {
        return Ok(session);
    }
    if let Some(session) = store.find_active_session(&path, SessionMode::Derived)? {
        return Ok(session);
    }
    if let Some(session) = store.find_latest_session_for_repo(&path)? {
        return Ok(session);
    }
    bail!(
        "no repolish session for {}; run `repolish session ensure --project {}` first",
        canonical.display(),
        canonical.display()
    )
}

fn normalize_project_file(project: &Path, file: &str) -> String {
    let trimmed = file.trim();
    if let Ok(canonical) = canonical_project_path(project) {
        let path = Path::new(trimmed);
        if path.is_absolute()
            && let Ok(relative) = path.strip_prefix(&canonical)
        {
            return relative.to_string_lossy().replace('\\', "/");
        }
    }
    trimmed.trim_start_matches("./").replace('\\', "/")
}

fn read_output(stdin: bool, provided: Option<&str>) -> anyhow::Result<String> {
    if let Some(text) = provided {
        return Ok(text.to_owned());
    }
    if stdin {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        return Ok(text);
    }
    Ok(String::new())
}

fn cmd_report(store: &Store, command: ReportCommand) -> anyhow::Result<()> {
    match command {
        ReportCommand::Note {
            session,
            project,
            kind,
            title,
            body,
            stdin,
            files,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let body = read_output(stdin, body.as_deref())?;
            let body = if body.trim().is_empty() {
                "(no body provided)".to_owned()
            } else {
                body
            };
            let files = files
                .iter()
                .map(|file| normalize_project_file(&project, file))
                .filter(|file| !file.is_empty())
                .collect::<Vec<_>>();
            let note = store.add_note(&session.id, &kind, &title, &body, &files)?;
            store.add_event(
                &session.id,
                "note",
                &session.harness,
                &format!("Harness note: {title}"),
                Some(&body),
                json!({"kind": kind, "files": files, "note_id": note.id}),
            )?;
            let _ = sync_workspace(store, &session.id);
            println!("Recorded {} note in session {}.", kind, session.id);
            Ok(())
        }
        ReportCommand::Tool {
            session,
            project,
            harness,
            tool,
            title,
            stdin,
            file,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let output = read_output(stdin, None)?;
            let files = file
                .into_iter()
                .map(|file| normalize_project_file(&project, &file))
                .filter(|file| !file.is_empty())
                .collect::<Vec<_>>();
            store.add_event(
                &session.id,
                "tool",
                &harness,
                &format!("{tool}: {title}"),
                Some(&output),
                json!({"tool": tool, "files": files}),
            )?;
            let _ = sync_workspace(store, &session.id);
            Ok(())
        }
        ReportCommand::Command {
            session,
            project,
            command,
            exit_code,
            output,
            stdin,
            test,
            files,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let output = read_output(stdin, output.as_deref())?;
            let kind = if test { "test" } else { "command" };
            let files = files
                .iter()
                .map(|file| normalize_project_file(&project, file))
                .filter(|file| !file.is_empty())
                .collect::<Vec<_>>();
            store.add_event(
                &session.id,
                kind,
                &session.harness,
                &format!("$ {command} (exit {exit_code})"),
                Some(&format!("$ {command}\n{output}")),
                json!({"command": command, "exit_code": exit_code, "files": files}),
            )?;
            let _ = sync_workspace(store, &session.id);
            println!(
                "Recorded {kind} outcome (exit {exit_code}) in session {}.",
                session.id
            );
            Ok(())
        }
        ReportCommand::Event {
            session,
            project,
            kind,
            title,
            detail,
            harness,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let source = harness.unwrap_or_else(|| session.harness.clone());
            store.add_event(
                &session.id,
                &kind,
                &source,
                &title,
                detail.as_deref(),
                json!({}),
            )?;
            Ok(())
        }
    }
}

fn cmd_score(store: &Store, command: ScoreCommand) -> anyhow::Result<()> {
    match command {
        ScoreCommand::Run {
            session,
            project,
            json,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let _ = sync_workspace(store, &session.id);
            let run = run_scoring(store, &session.id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&score_summary(&run))?);
            } else {
                match run.overall_score {
                    Some(score) => println!(
                        "Score: {score:.0}/100 · coverage {:.0}%",
                        run.coverage * 100.0
                    ),
                    None => println!("No plugins had enough evidence to evaluate."),
                }
                for result in run.results {
                    println!(
                        "  {:<24} {:<14} {}",
                        result.plugin_id,
                        result.status,
                        result
                            .score
                            .map(|s| format!("{s:.0}/100"))
                            .unwrap_or_else(|| "not evaluated".to_owned())
                    );
                    for evidence in result.evidence {
                        println!("      {evidence}");
                    }
                }
            }
            Ok(())
        }
        ScoreCommand::Show {
            session,
            project,
            json,
        } => {
            let session = resolve_session(store, session.as_deref(), &project)?;
            let run = store
                .latest_score_run(&session.id)?
                .context("no score run for session yet")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&score_summary(&run))?);
            } else {
                println!(
                    "Score: {} · coverage {:.0}%",
                    run.overall_score
                        .map(|s| format!("{s:.0}/100"))
                        .unwrap_or_else(|| "not scored".to_owned()),
                    run.coverage * 100.0
                );
                for result in run.results {
                    println!(
                        "  {:<24} {:<14} {}",
                        result.plugin_id,
                        result.status,
                        result
                            .score
                            .map(|s| format!("{s:.0}/100"))
                            .unwrap_or_else(|| "not evaluated".to_owned())
                    );
                }
            }
            Ok(())
        }
    }
}

fn read_prompt(prompt: Option<&str>, stdin: bool) -> anyhow::Result<String> {
    if let Some(text) = prompt {
        return Ok(text.to_owned());
    }
    if stdin {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        return Ok(text);
    }
    bail!("provide --prompt or --stdin")
}

fn spawn_detached_compute(store: &Store, session_id: &str) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("locate repolish binary")?;
    let log_path = store.root().join(format!("compute-{session_id}.log"));
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    let log_err = log.try_clone()?;
    let mut command = if find_binary("setsid").is_some() {
        let mut command = ProcessCommand::new("setsid");
        command.arg(&exe);
        command
    } else {
        ProcessCommand::new(&exe)
    };
    command
        .arg("compute")
        .arg("run")
        .arg("--session")
        .arg(session_id)
        .env("REPOPOLISH_HOME", store.root())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    command.spawn().context("start compute worker")?;
    Ok(())
}

fn cmd_compute(store: &Store, command: ComputeCommand) -> anyhow::Result<()> {
    match command {
        ComputeCommand::Start {
            project,
            prompt,
            stdin,
            harness,
            route,
            in_place,
            title,
            json,
        } => {
            let prompt = read_prompt(prompt.as_deref(), stdin)?;
            if prompt.trim().is_empty() {
                bail!("prompt cannot be empty");
            }
            let harness = if route {
                let mut available: Vec<String> = repolish_harness::detect_statuses()
                    .into_iter()
                    .filter(|status| status.available)
                    .map(|status| status.id)
                    .collect();
                available.push("generic".to_owned());
                let learning = summarize_learning(store).ok();
                route_task(prompt.trim(), &available, learning.as_ref()).recommended
            } else {
                harness
            };
            let mode = if in_place {
                SessionMode::InPlace
            } else {
                SessionMode::Derived
            };
            let session = create_session(store, &project, &harness, mode, title.as_deref())?;
            store.start_compute_session(&session.id, &harness, prompt.trim())?;
            let live = LiveState {
                session_id: session.id.clone(),
                compute_status: "queued".to_owned(),
                current_tool: None,
                current_call_id: None,
                agent: None,
                model: None,
                updated_at: now_epoch(),
                last_error: None,
            };
            store.upsert_live_state(&live)?;
            store.add_event(
                &session.id,
                "compute",
                "repolish-compute",
                "Compute session queued",
                Some(&format!(
                    "Harness: {harness}. Waiting for the worker to start."
                )),
                json!({"harness": harness}),
            )?;
            spawn_detached_compute(store, &session.id)?;
            emit_session(&session, None, json)
        }
        ComputeCommand::Run { session } => run_compute_worker(store, &session),
        ComputeCommand::Cancel { session } => {
            cancel_compute_session(store, &session)?;
            println!("Cancelled compute session {session}");
            Ok(())
        }
    }
}

pub fn cancel_compute_session(store: &Store, session_id: &str) -> anyhow::Result<()> {
    let compute = store.get_compute_session(session_id)?;
    if let Some(compute) = &compute
        && let Some(pid) = compute.pid
    {
        let _ = ProcessCommand::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status();
    }
    let cancelled_calls = store.cancel_tool_calls(session_id)?;
    store.update_compute_session(
        session_id,
        "cancelled",
        None,
        None,
        None,
        Some("cancelled by observer"),
    )?;
    store.upsert_live_state(&LiveState {
        session_id: session_id.to_owned(),
        compute_status: "idle".to_owned(),
        current_tool: None,
        current_call_id: None,
        agent: None,
        model: None,
        updated_at: now_epoch(),
        last_error: None,
    })?;
    store.add_event(
        session_id,
        "compute",
        "observer",
        "Compute cancelled",
        Some(&format!(
            "cancelled {cancelled_calls} pending/running tool call(s)"
        )),
        json!({"cancelled_calls": cancelled_calls}),
    )?;
    Ok(())
}

fn run_compute_worker(store: &Store, session_id: &str) -> anyhow::Result<()> {
    let compute = store
        .get_compute_session(session_id)?
        .context("no queued compute session; start one with `repolish compute start`")?;
    let session = store.get_session(session_id)?;
    if session.status != "active" {
        bail!("session is not active");
    }
    let harness_bin = if compute.harness == "opencode" {
        std::env::var_os("REPOPOLISH_OPENCODE_BIN")
            .map(PathBuf::from)
            .or_else(|| find_binary("opencode"))
            .context("opencode CLI not found on PATH")?
    } else {
        find_binary(&compute.harness)
            .with_context(|| format!("harness {} not found on PATH", compute.harness))?
    };
    let scratch = store.root().join("compute").join(session_id);
    if scratch.exists() {
        let _ = fs::remove_dir_all(&scratch);
    }
    fs::create_dir_all(&scratch)?;
    let exe = std::env::current_exe().context("locate repolish binary")?;
    let config = json!({
        "$schema": "https://opencode.ai/config.json",
        "permission": {
            "read": "deny",
            "edit": "deny",
            "glob": "deny",
            "grep": "deny",
            "list": "deny",
            "bash": "deny",
            "task": "deny",
            "external_directory": "deny",
            "todowrite": "deny",
            "question": "deny",
            "webfetch": "deny",
            "websearch": "deny",
            "skill": "deny",
            "lsp": "deny"
        },
        "mcp": {
            "servers": {
                "repolish": {
                    "type": "local",
                    "command": [
                        exe.to_string_lossy(),
                        "mcp-tools",
                        "--session",
                        session_id
                    ],
                    "codemode": false,
                    "disabled": false
                }
            }
        }
    });
    fs::write(
        scratch.join("opencode.json"),
        format!(
            "{}
",
            serde_json::to_string_pretty(&config)?
        ),
    )?;
    let scratch_str = scratch.to_string_lossy().into_owned();
    store.update_compute_session(session_id, "running", None, Some(&scratch_str), None, None)?;
    store.upsert_live_state(&LiveState {
        session_id: session_id.to_owned(),
        compute_status: "thinking".to_owned(),
        current_tool: None,
        current_call_id: None,
        agent: None,
        model: Some(compute.harness.clone()),
        updated_at: now_epoch(),
        last_error: None,
    })?;
    store.add_event(
        session_id,
        "compute",
        "repolish-compute",
        "Compute worker started",
        Some("Harness runs in an isolated scratch directory with native tools denied and only repolish MCP tools exposed."),
        json!({"harness": compute.harness, "scratch": scratch_str}),
    )?;
    let prompt = format!(
        "You are the compute engine for a repolish session. You have NO local filesystem or shell tools. Use ONLY the repolish_* MCP tools to inspect and edit the workspace.\n\nPlaybook: understand → plan → implement → verify → finish.\n- Start with repolish_list_files and repolish_read_file.\n- Record a plan with repolish_report_plan.\n- Make focused edits with repolish_edit_file/repolish_write_file/repolish_apply_patch; each executes immediately in root-access mode.\n- Verify with repolish_run_tests or repolish_run_command.\n- Report decisions with repolish_report_note and finish with repolish_finish.\n\nTask:\n{}",
        compute.prompt
    );
    let mut command = ProcessCommand::new(&harness_bin);
    if compute.harness == "opencode" {
        command
            .arg("--standalone")
            .arg("run")
            .arg("--format")
            .arg("json");
        command.arg("--title").arg(format!(
            "repolish {}",
            session_id.chars().take(8).collect::<String>()
        ));
    } else {
        command.arg("run");
    }
    command
        .arg(&prompt)
        .current_dir(&scratch)
        .env("REPOPOLISH_HOME", store.root())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("launch {}", harness_bin.display()))?;
    let pid = i64::from(child.id());
    store.update_compute_session(
        session_id,
        "running",
        Some(pid),
        Some(&scratch_str),
        None,
        None,
    )?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_handle = stdout.map(|pipe| {
        let store = store.clone();
        let session_id = session_id.to_owned();
        std::thread::spawn(move || -> Vec<String> {
            use std::io::{BufRead, BufReader};
            let reader = BufReader::new(pipe);
            let mut errors = Vec::new();
            for line in reader.lines().map_while(std::result::Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
                    handle_compute_json(&store, &session_id, &value);
                } else {
                    let _ = store.add_event(
                        &session_id,
                        "assistant",
                        "compute",
                        "Harness output",
                        Some(trimmed),
                        json!({}),
                    );
                }
                if errors.len() > 50 {
                    errors.remove(0);
                }
                let _ = &mut errors;
            }
            errors
        })
    });
    let stderr_handle = stderr.map(|pipe| {
        std::thread::spawn(move || -> String {
            use std::io::Read;
            let mut reader = pipe;
            let mut text = String::new();
            let _ = reader.read_to_string(&mut text);
            text
        })
    });
    let status = child.wait().context("wait for harness process")?;
    if let Some(handle) = stdout_handle {
        let _ = handle.join();
    }
    let stderr_text = stderr_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let _ = sync_workspace(store, session_id);
    if status.success() {
        store.update_compute_session(session_id, "completed", None, None, None, None)?;
        store.upsert_live_state(&LiveState {
            session_id: session_id.to_owned(),
            compute_status: "idle".to_owned(),
            current_tool: None,
            current_call_id: None,
            agent: None,
            model: None,
            updated_at: now_epoch(),
            last_error: None,
        })?;
        store.add_event(
            session_id,
            "compute",
            "repolish-compute",
            "Compute finished",
            None,
            json!({"exit_code": status.code()}),
        )?;
    } else {
        let error = format!(
            "harness exited with {}: {}",
            status,
            stderr_text.chars().take(1000).collect::<String>()
        );
        store.update_compute_session(session_id, "failed", None, None, None, Some(&error))?;
        store.upsert_live_state(&LiveState {
            session_id: session_id.to_owned(),
            compute_status: "error".to_owned(),
            current_tool: None,
            current_call_id: None,
            agent: None,
            model: None,
            updated_at: now_epoch(),
            last_error: Some(error.clone()),
        })?;
        store.add_event(
            session_id,
            "error",
            "repolish-compute",
            "Compute failed",
            Some(&error),
            json!({"exit_code": status.code()}),
        )?;
    }
    Ok(())
}

fn handle_compute_json(store: &Store, session_id: &str, value: &Value) {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("event");
    if let Some(harness_session) = value.get("sessionID").and_then(Value::as_str) {
        let _ = store.update_compute_session(
            session_id,
            "running",
            None,
            None,
            Some(harness_session),
            None,
        );
    }
    let part = value.get("part");
    let text = value
        .get("text")
        .and_then(Value::as_str)
        .or_else(|| {
            part.and_then(|part| part.get("text"))
                .and_then(Value::as_str)
        })
        .or_else(|| value.get("delta").and_then(Value::as_str))
        .map(str::to_owned);
    match kind {
        "step_start" => {
            let model = part
                .and_then(|part| part.get("model"))
                .map(Value::to_string);
            let _ = store.upsert_live_state(&LiveState {
                session_id: session_id.to_owned(),
                compute_status: "thinking".to_owned(),
                current_tool: None,
                current_call_id: None,
                agent: part
                    .and_then(|part| part.get("agent"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                model,
                updated_at: now_epoch(),
                last_error: None,
            });
            let _ = store.add_event(
                session_id,
                "compute",
                "compute",
                "Model step started",
                None,
                json!({}),
            );
        }
        "step_finish" => {
            let _ = store.add_event(
                session_id,
                "compute",
                "compute",
                "Model step finished",
                text.as_deref(),
                json!({}),
            );
        }
        "text" => {
            if let Some(text) = text
                && !text.trim().is_empty()
            {
                let _ = store.add_event(
                    session_id,
                    "assistant",
                    "compute",
                    "Assistant message",
                    Some(&text),
                    json!({}),
                );
            }
        }
        "reasoning" => {
            if let Some(text) = text
                && !text.trim().is_empty()
            {
                let _ = store.add_event(
                    session_id,
                    "reasoning",
                    "compute",
                    "Harness reasoning",
                    Some(&text),
                    json!({}),
                );
            }
        }
        "error" => {
            let message = value
                .pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .unwrap_or("harness reported an error");
            let _ = store.upsert_live_state(&LiveState {
                session_id: session_id.to_owned(),
                compute_status: "error".to_owned(),
                current_tool: None,
                current_call_id: None,
                agent: None,
                model: None,
                updated_at: now_epoch(),
                last_error: Some(message.to_owned()),
            });
            let _ = store.add_event(
                session_id,
                "error",
                "compute",
                "Harness error",
                Some(message),
                json!({}),
            );
        }
        _ => {
            let detail = text.or_else(|| Some(value.to_string()));
            let _ = store.add_event(
                session_id,
                "compute",
                "compute",
                &format!("Harness event: {kind}"),
                detail.as_deref(),
                json!({"type": kind}),
            );
        }
    }
}

fn cmd_tools(store: &Store, command: ToolsCommand) -> anyhow::Result<()> {
    match command {
        ToolsCommand::List { json } => {
            let installed = store.list_optional_tools()?;
            let by_id = installed
                .into_iter()
                .map(|record| (record.id.clone(), record))
                .collect::<std::collections::BTreeMap<_, _>>();
            let items = optional_tool_catalog()
                .into_iter()
                .map(|info| {
                    json!({
                        "catalog": info,
                        "installed": by_id.get(&info.id),
                    })
                })
                .collect::<Vec<_>>();
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                for info in optional_tool_catalog() {
                    let record = by_id.get(&info.id);
                    println!(
                        "{:<15} {:<10} {}",
                        info.id,
                        record.map(|r| r.status.as_str()).unwrap_or("not installed"),
                        info.repo_url
                    );
                    if let Some(record) = record
                        && record.status == "installed"
                    {
                        println!(
                            "  commit={} license={} path={}",
                            record.commit_sha.as_deref().unwrap_or("?"),
                            record.license.as_deref().unwrap_or("?"),
                            record.install_path.as_deref().unwrap_or("?")
                        );
                    }
                }
            }
            Ok(())
        }
        ToolsCommand::Install {
            id,
            yes,
            project,
            json,
        } => {
            let record = install_optional_tool(store, &id, yes, project.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else if record.status == "installed" {
                println!("Installed {id}");
                println!(
                    "  commit:  {}",
                    record.commit_sha.as_deref().unwrap_or("unknown")
                );
                println!(
                    "  license: {}",
                    record.license.as_deref().unwrap_or("not found")
                );
                println!(
                    "  path:    {}",
                    record.install_path.as_deref().unwrap_or("unknown")
                );
            } else {
                println!(
                    "Installation did not complete: {}",
                    record.error.as_deref().unwrap_or("unknown error")
                );
            }
            Ok(())
        }
        ToolsCommand::Show { id, json } => {
            let info =
                optional_tool_entry(&id).with_context(|| format!("unknown optional tool {id}"))?;
            let record = store.get_optional_tool(&id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"catalog": info, "installed": record}))?
                );
            } else {
                println!("{} — {}", info.name, info.repo_url);
                println!("{}", info.purpose);
                println!("{}", info.install_note);
                println!("license hint: {}", info.license_hint);
                if let Some(record) = record {
                    println!(
                        "status: {} commit: {} license: {} path: {}",
                        record.status,
                        record.commit_sha.as_deref().unwrap_or("-"),
                        record.license.as_deref().unwrap_or("-"),
                        record.install_path.as_deref().unwrap_or("-")
                    );
                } else {
                    println!("status: not installed");
                }
            }
            Ok(())
        }
    }
}

fn cmd_prepare_interactive(
    store: &Store,
    project: &Path,
    harness: &str,
    flags: WorkflowFlags,
    title: Option<&str>,
    in_place: bool,
    json: bool,
) -> anyhow::Result<()> {
    let mode = if in_place {
        SessionMode::InPlace
    } else {
        SessionMode::Derived
    };
    let session = create_session(store, project, harness, mode, title)?;
    let workspace = PathBuf::from(&session.workspace_path);
    store.set_session_policy(&session.id, true, &flags.enable)?;
    let _ = install_skills(harness, &workspace);
    for tool in &flags.enable {
        store.add_event(
            &session.id,
            "tool",
            "repolish",
            &format!("Built-in feature enabled: {tool}"),
            Some("First-party kernel enabled for this run; no download required."),
            json!({"tool": tool, "builtin": true}),
        )?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "session_id": session.id,
                "workspace": session.workspace_path,
                "enabled_tools": flags.enable,
                "flags": flags,
                "mode": session.mode.as_str(),
                "mcp_command": format!("repolish mcp --project {} --harness {}", session.repo_path, session.harness),
            }))?
        );
    } else {
        println!("Interactive session prepared (flags apply to this session only).");
        println!(
            "MCP command:       repolish mcp --project {} --harness {}",
            session.repo_path, session.harness
        );
        println!("Workspace:         {}", session.workspace_path);
        println!(
            "Enabled tools:     {}",
            if flags.enable.is_empty() {
                "none".to_owned()
            } else {
                flags.enable.join(", ")
            }
        );
        println!(
            "Session:           {} ({harness}, {})",
            session.id,
            session.mode.as_str()
        );
        println!("Skills installed project-locally for {harness}.");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_oneshotzip(
    store: &Store,
    project: &Path,
    harness: &str,
    flags: WorkflowFlags,
    resume: Option<&str>,
    title: Option<&str>,
    in_place: bool,
    json: bool,
) -> anyhow::Result<()> {
    let run = if let Some(run_id) = resume {
        let run = store.get_workflow(run_id)?;
        let phases = store.list_workflow_phases(&run.id)?;
        let next = run
            .phases
            .iter()
            .find(|phase| {
                !phases
                    .iter()
                    .any(|item| item.phase == **phase && item.status == "completed")
            })
            .cloned();
        store.update_workflow(&run.id, "queued", next.as_deref(), None, None)?;
        let resumed = WorkflowPhase {
            run_id: run.id.clone(),
            phase: "resume".to_owned(),
            status: "queued".to_owned(),
            attempt: 0,
            summary: Some("Workflow queued for resume".to_owned()),
            evidence: next.clone(),
            started_at: Some(now_epoch()),
            finished_at: None,
            error: None,
        };
        // Store resume marker as an event rather than a phase row.
        let _ = resumed;
        store.add_event(
            &run.session_id,
            "workflow",
            "repolish-workflow",
            "Workflow queued for resume",
            Some(&format!(
                "run={} next_phase={}",
                run.id,
                next.as_deref().unwrap_or("done")
            )),
            json!({"run_id": run.id, "next_phase": next}),
        )?;
        spawn_detached_workflow(store, &run.id)?;
        run
    } else {
        let mode = if in_place {
            SessionMode::InPlace
        } else {
            SessionMode::Derived
        };
        let default_title = format!(
            "oneshotzip · {}",
            crate::canonical_project_path(project)?
                .file_name()
                .and_then(|part| part.to_str())
                .unwrap_or("project")
        );
        let session = create_session(
            store,
            project,
            harness,
            mode,
            title.or(Some(default_title.as_str())),
        )?;
        let workspace = PathBuf::from(&session.workspace_path);
        let _ = install_skills(harness, &workspace);
        for tool in &flags.enable {
            store.add_event(
                &session.id,
                "tool",
                "repolish",
                &format!("Built-in feature enabled for workflow: {tool}"),
                Some("First-party kernel enabled for this run; no download required."),
                json!({"tool": tool, "builtin": true}),
            )?;
        }
        store.set_session_policy(&session.id, true, &flags.enable)?;
        let phases = phases_for_flags(&flags);
        let run = store.create_workflow(
            &session.id,
            &session.repo_path,
            harness,
            &json!(flags),
            &phases,
            None,
        )?;
        store.add_event(
            &session.id,
            "workflow",
            "repolish-workflow",
            "Durable oneshotzip workflow queued",
            Some(&format!(
                "run={} phases={} root-access auto-execution enabled",
                run.id,
                phases.join(" → ")
            )),
            json!({"run_id": run.id, "phases": phases, "flags": flags}),
        )?;
        spawn_detached_workflow(store, &run.id)?;
        run
    };
    let session = store.get_session(&run.session_id)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "workflow_id": run.id,
                "session_id": session.id,
                "workspace": session.workspace_path,
                "phases": run.phases,
                "flags": run.flags,
                "status": run.status,
                "output": flags.output,
                "mcp_command": format!("repolish mcp --project {} --harness {}", session.repo_path, session.harness),
            }))?
        );
    } else {
        println!("Workflow:          {}", run.id);
        println!("Phases:            {}", run.phases.join(" → "));
        println!("Workspace:         {}", session.workspace_path);
        println!(
            "MCP command:       repolish mcp --project {} --harness {}",
            session.repo_path, session.harness
        );
        println!("Workflow worker started in the background.");
    }
    Ok(())
}

fn spawn_detached_workflow(store: &Store, run_id: &str) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("locate repolish binary")?;
    let log_path = store.root().join(format!("workflow-{run_id}.log"));
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    let log_err = log.try_clone()?;
    let mut command = if find_binary("setsid").is_some() {
        let mut command = ProcessCommand::new("setsid");
        command.arg(&exe);
        command
    } else {
        ProcessCommand::new(&exe)
    };
    command
        .arg("workflow")
        .arg("worker")
        .arg("--run")
        .arg(run_id)
        .env("REPOPOLISH_HOME", store.root())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    command.spawn().context("start workflow worker")?;
    Ok(())
}

fn cmd_workflow(store: &Store, command: WorkflowCommand) -> anyhow::Result<()> {
    match command {
        WorkflowCommand::Status {
            run_id,
            project,
            json,
        } => {
            let run = if let Some(id) = run_id {
                store.get_workflow(&id)?
            } else {
                let project = project
                    .map(|path| canonical_project_path(&path))
                    .transpose()?
                    .map(|path| path.to_string_lossy().into_owned());
                store
                    .list_workflows(project.as_deref(), 1)?
                    .into_iter()
                    .next()
                    .context("no workflow runs found")?
            };
            let phases = store.list_workflow_phases(&run.id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"workflow": run, "phases": phases}))?
                );
            } else {
                println!("Workflow {}  {}", run.id, run.status);
                println!("Session:  {}", run.session_id);
                println!("Project:  {}", run.project_path);
                println!("Phases:   {}", run.phases.join(" → "));
                println!("Current:  {}", run.current_phase.as_deref().unwrap_or("-"));
                if let Some(output) = &run.output_path {
                    println!("Output:   {output}");
                }
                if let Some(error) = &run.error {
                    println!("Error:    {error}");
                }
                for phase in phases {
                    println!(
                        "  {:<10} {:<10} attempt={} {}",
                        phase.phase,
                        phase.status,
                        phase.attempt,
                        phase.summary.unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        WorkflowCommand::List {
            project,
            limit,
            json,
        } => {
            let project = project
                .map(|path| canonical_project_path(&path))
                .transpose()?
                .map(|path| path.to_string_lossy().into_owned());
            let runs = store.list_workflows(project.as_deref(), limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
            } else if runs.is_empty() {
                println!("No workflow runs.");
            } else {
                for run in runs {
                    println!(
                        "{}  {:<10} {:<8} {:<10} {}",
                        run.id,
                        run.status,
                        run.current_phase.as_deref().unwrap_or("-"),
                        run.phases.len(),
                        run.project_path
                    );
                }
            }
            Ok(())
        }
        WorkflowCommand::Resume { run_id, json } => {
            let run = store.get_workflow(&run_id)?;
            let phases = store.list_workflow_phases(&run.id)?;
            let next = run.phases.iter().find(|phase| {
                !phases
                    .iter()
                    .any(|item| item.phase == **phase && item.status == "completed")
            });
            store.update_workflow(&run.id, "queued", next.map(String::as_str), None, None)?;
            store.add_event(
                &run.session_id,
                "workflow",
                "repolish-workflow",
                "Workflow queued for resume",
                Some(&format!(
                    "run={} next_phase={}",
                    run.id,
                    next.map(String::as_str).unwrap_or("done")
                )),
                json!({"run_id": run.id, "next_phase": next}),
            )?;
            spawn_detached_workflow(store, &run.id)?;
            let session = store.get_session(&run.session_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"workflow_id": run.id, "session_id": session.id})
                    )?
                );
            } else {
                println!("Resumed workflow {}", run.id);
                println!("Workspace: {}", session.workspace_path);
            }
            Ok(())
        }
        WorkflowCommand::Worker { run } => {
            if let Err(error) = run_workflow_worker(store, &run) {
                let message = error.to_string();
                if let Ok(run_row) = store.get_workflow(&run) {
                    let _ = store.update_workflow(&run, "failed", None, None, Some(&message));
                    let _ = store.add_event(
                        &run_row.session_id,
                        "workflow",
                        "repolish-workflow",
                        "Workflow worker failed",
                        Some(&message),
                        json!({"run_id": run}),
                    );
                }
            }
            Ok(())
        }
    }
}

fn run_workflow_worker(store: &Store, run_id: &str) -> anyhow::Result<()> {
    let run = store.get_workflow(run_id)?;
    let flags: WorkflowFlags = serde_json::from_value(run.flags.clone()).unwrap_or_default();
    let session = store.get_session(&run.session_id)?;
    let workspace = PathBuf::from(&session.workspace_path);
    store.set_session_policy(&session.id, true, &flags.enable)?;
    store.update_workflow(&run.id, "running", run.current_phase.as_deref(), None, None)?;
    let existing = store.list_workflow_phases(&run.id)?;
    for phase in &run.phases {
        if existing
            .iter()
            .any(|item| item.phase == *phase && item.status == "completed")
        {
            continue;
        }
        let previous_attempt = existing
            .iter()
            .find(|item| item.phase == *phase)
            .map(|item| item.attempt)
            .unwrap_or(0);
        let attempt = previous_attempt + 1;
        let started = now_epoch();
        store.update_workflow(&run.id, "running", Some(phase), None, None)?;
        store.upsert_workflow_phase(&WorkflowPhase {
            run_id: run.id.clone(),
            phase: phase.clone(),
            status: "running".to_owned(),
            attempt,
            summary: Some(format!("Phase {phase} started")),
            evidence: None,
            started_at: Some(started),
            finished_at: None,
            error: None,
        })?;
        store.add_event(
            &session.id,
            "workflow",
            "repolish-workflow",
            &format!("Workflow phase started: {phase}"),
            Some(&format!("run={} attempt={attempt}", run.id)),
            json!({"run_id": run.id, "phase": phase, "attempt": attempt}),
        )?;
        let outcome = match phase.as_str() {
            "score" => {
                let _ = sync_workspace(store, &session.id);
                match run_scoring(store, &session.id) {
                    Ok(score) => repolish_core::PhaseOutcome {
                        status: "completed".to_owned(),
                        summary: match score.overall_score {
                            Some(value) => format!(
                                "Score {value:.0}/100 · coverage {:.0}%",
                                score.coverage * 100.0
                            ),
                            None => "Scoring produced no evaluated plugins".to_owned(),
                        },
                        evidence: format!("{} plugin result(s)", score.results.len()),
                    },
                    Err(error) => repolish_core::PhaseOutcome {
                        status: "failed".to_owned(),
                        summary: "Scoring failed".to_owned(),
                        evidence: error.to_string(),
                    },
                }
            }
            "release" => match validate_release_ready(store, &session.id, &flags).and_then(|()| {
                build_release_zip(
                    store,
                    &session.id,
                    &flags,
                    flags.output.as_deref().map(Path::new),
                )
            }) {
                Ok(summary) => {
                    store.update_workflow_output(&run.id, &summary.path)?;
                    repolish_core::PhaseOutcome {
                        status: "completed".to_owned(),
                        summary: format!("Release ZIP built: {}", summary.path),
                        evidence: format!(
                            "{} files, {} bytes, sha256 {}",
                            summary.file_count, summary.size, summary.sha256
                        ),
                    }
                }
                Err(error) => repolish_core::PhaseOutcome {
                    status: "failed".to_owned(),
                    summary: "Release gate failed".to_owned(),
                    evidence: error.to_string(),
                },
            },
            _ => {
                // Deterministic pre-phase artifacts / tool preparation.
                match phase.as_str() {
                    "document" => {
                        let _ = ensure_baseline_docs(&workspace);
                    }
                    "diagrams" if flags.has_tool("diagram-design") => {
                        let _ =
                            ensure_optional_tool_for_workspace(store, "diagram-design", &workspace);
                        let _ = ensure_architecture_diagram(&workspace);
                    }
                    "audit" if flags.has_tool("repo-audit") => {
                        let _ = ensure_optional_tool_for_workspace(store, "repo-audit", &workspace);
                        let _ = ensure_repo_audit_doc(store, &workspace);
                    }
                    _ => {}
                }
                let prompt = phase_prompt(phase, &flags, &run.project_path);
                match run_harness_phase(store, &run, &session, phase, &prompt) {
                    Ok(()) => match finalize_phase_artifacts(store, &session.id, phase, &flags) {
                        Ok(outcome) => outcome,
                        Err(error) => repolish_core::PhaseOutcome {
                            status: "failed".to_owned(),
                            summary: format!("Phase gate failed: {phase}"),
                            evidence: error.to_string(),
                        },
                    },
                    Err(error) => repolish_core::PhaseOutcome {
                        status: "failed".to_owned(),
                        summary: format!("Compute harness failed during {phase}"),
                        evidence: error.to_string(),
                    },
                }
            }
        };
        let finished = now_epoch();
        let failed = outcome.status != "completed";
        store.upsert_workflow_phase(&WorkflowPhase {
            run_id: run.id.clone(),
            phase: phase.clone(),
            status: outcome.status.clone(),
            attempt,
            summary: Some(outcome.summary.clone()),
            evidence: Some(outcome.evidence.clone()),
            started_at: Some(started),
            finished_at: Some(finished),
            error: failed.then(|| outcome.evidence.clone()),
        })?;
        store.add_event(
            &session.id,
            if failed { "error" } else { "workflow" },
            "repolish-workflow",
            &format!("Workflow phase {}: {phase}", outcome.status),
            Some(&format!(
                "{}
{}",
                outcome.summary, outcome.evidence
            )),
            json!({"run_id": run.id, "phase": phase, "status": outcome.status}),
        )?;
        if failed {
            store.update_workflow(
                &run.id,
                "failed",
                Some(phase),
                None,
                Some(&format!("{}: {}", outcome.summary, outcome.evidence)),
            )?;
            return Ok(());
        }
    }
    store.update_workflow(&run.id, "completed", None, None, None)?;
    store.add_event(
        &session.id,
        "workflow",
        "repolish-workflow",
        "Workflow completed",
        Some(&format!(
            "run={} output={}",
            run.id,
            store
                .get_workflow(&run.id)?
                .output_path
                .as_deref()
                .unwrap_or("-")
        )),
        json!({"run_id": run.id}),
    )?;
    Ok(())
}

fn run_harness_phase(
    store: &Store,
    run: &repolish_core::WorkflowRun,
    session: &Session,
    phase: &str,
    prompt: &str,
) -> anyhow::Result<()> {
    let harness_bin = if run.harness == "opencode" {
        std::env::var_os("REPOPOLISH_OPENCODE_BIN")
            .map(PathBuf::from)
            .or_else(|| find_binary("opencode"))
            .context("opencode CLI not found on PATH")?
    } else {
        find_binary(&run.harness)
            .with_context(|| format!("harness {} not found on PATH", run.harness))?
    };
    let scratch = store
        .root()
        .join("compute")
        .join(&session.id)
        .join(format!("phase-{phase}"));
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch)?;
    let exe = std::env::current_exe().context("locate repolish binary")?;
    let config = json!({
        "$schema": "https://opencode.ai/config.json",
        "permission": {
            "read": "deny", "edit": "deny", "glob": "deny", "grep": "deny", "list": "deny",
            "bash": "deny", "task": "deny", "external_directory": "deny", "todowrite": "deny",
            "question": "deny", "webfetch": "deny", "websearch": "deny", "skill": "deny", "lsp": "deny"
        },
        "mcp": {
            "servers": {
                "repolish": {
                    "type": "local",
                    "command": [exe.to_string_lossy(), "mcp-tools", "--session", session.id],
                    "codemode": false,
                    "disabled": false
                }
            }
        }
    });
    fs::write(
        scratch.join("opencode.json"),
        format!("{}\n", serde_json::to_string_pretty(&config)?),
    )?;
    store.upsert_live_state(&LiveState {
        session_id: session.id.clone(),
        compute_status: "thinking".to_owned(),
        current_tool: None,
        current_call_id: None,
        agent: None,
        model: Some(format!("{} · {phase}", run.harness)),
        updated_at: now_epoch(),
        last_error: None,
    })?;
    let mut command = ProcessCommand::new(&harness_bin);
    if run.harness == "opencode" {
        command
            .arg("--standalone")
            .arg("run")
            .arg("--format")
            .arg("json")
            .arg("--title")
            .arg(format!(
                "repolish {} · {phase}",
                run.id.chars().take(8).collect::<String>()
            ));
    } else {
        command.arg("run");
    }
    command
        .arg(prompt)
        .current_dir(&scratch)
        .env("REPOPOLISH_HOME", store.root())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("launch {}", harness_bin.display()))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_handle = stdout.map(|pipe| {
        let store = store.clone();
        let session_id = session.id.clone();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(std::result::Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
                    handle_compute_json(&store, &session_id, &value);
                } else {
                    let _ = store.add_event(
                        &session_id,
                        "assistant",
                        "compute",
                        "Harness output",
                        Some(trimmed),
                        json!({}),
                    );
                }
            }
        })
    });
    let stderr_handle = stderr.map(|pipe| {
        std::thread::spawn(move || -> String {
            use std::io::Read;
            let mut reader = pipe;
            let mut text = String::new();
            let _ = reader.read_to_string(&mut text);
            text
        })
    });
    let status = child.wait().context("wait for phase harness process")?;
    if let Some(handle) = stdout_handle {
        let _ = handle.join();
    }
    let stderr_text = stderr_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let _ = sync_workspace(store, &session.id);
    store.upsert_live_state(&LiveState {
        session_id: session.id.clone(),
        compute_status: if status.success() { "idle" } else { "error" }.to_owned(),
        current_tool: None,
        current_call_id: None,
        agent: None,
        model: None,
        updated_at: now_epoch(),
        last_error: (!status.success()).then(|| stderr_text.chars().take(1000).collect::<String>()),
    })?;
    if status.success() {
        Ok(())
    } else {
        bail!(
            "harness exited with {}: {}",
            status,
            stderr_text.chars().take(1000).collect::<String>()
        )
    }
}

fn cmd_skills(store: &Store, command: SkillsCommand) -> anyhow::Result<()> {
    let _ = store;
    match command {
        SkillsCommand::List { json } => {
            let skills = list_skills();
            if json {
                println!("{}", serde_json::to_string_pretty(&skills)?);
            } else {
                for skill in skills {
                    println!("{:<28} {}", skill.id, skill.description);
                }
            }
            Ok(())
        }
        SkillsCommand::Show { id } => {
            let markdown = skill_markdown(&id).context("unknown skill id")?;
            print!("{markdown}");
            Ok(())
        }
        SkillsCommand::Install {
            harness,
            project,
            json,
        } => {
            let mut written = install_skills(&harness, &project)?;
            if let Some(kind) = HarnessKind::parse(&harness) {
                let binary = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("repolish"));
                let plan = plan_install(kind, &project, &binary)?;
                let report = apply_install(&plan, true)?;
                written.extend(report.written);
                written.sort();
                written.dedup();
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"harness": harness, "written": written}))?
                );
            } else {
                println!(
                    "Installed {} repolish skill file(s) for {harness}:",
                    written.len()
                );
                for path in written {
                    println!("  {path}");
                }
            }
            Ok(())
        }
    }
}

fn cmd_mcp_bridge(store: &Store, project: &Path, harness: &str) -> anyhow::Result<()> {
    use std::io::BufRead;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut attached_session: Option<String> = None;
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if attached_session.is_none()
            && message.get("method").and_then(Value::as_str) == Some("tools/call")
        {
            let canonical = canonical_project_path(project)?;
            let (session, created) =
                ensure_active_session(store, &canonical, harness, SessionMode::Derived)?;
            let existing_policy = store.get_session_policy(&session.id)?;
            store.set_session_policy(&session.id, true, &existing_policy.enabled_tools)?;
            let _ = install_skills(harness, &canonical);
            if created {
                let _ = store.add_event(
                    &session.id,
                    "harness",
                    harness,
                    "MCP session auto-started",
                    Some(&format!(
                        "First MCP tool call from {harness} started this session in {} mode.",
                        session.mode.as_str()
                    )),
                    json!({"harness": harness, "transport": "mcp"}),
                );
            }
            attached_session = Some(session.id.clone());
        }
        let store_for_call = store.clone();
        let preferred = attached_session.clone();
        let response = tokio::task::block_in_place(|| {
            repolish_mcp::handle_backend_message_for_session(
                &store_for_call,
                preferred.as_deref(),
                &message,
            )
        });
        if let Some(response) = response {
            let text = serde_json::to_string(&response)?;
            stdout.write_all(text.as_bytes())?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn cmd_outputs(store: &Store, command: OutputsCommand) -> anyhow::Result<()> {
    match command {
        OutputsCommand::List { json } => {
            let outputs = list_release_outputs(store)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outputs)?);
            } else if outputs.is_empty() {
                println!("No release ZIPs found.");
            } else {
                for output in outputs {
                    println!(
                        "{:<28} {:>10} bytes  {}  sha256={}",
                        output.name,
                        output.size,
                        output
                            .path
                            .clone()
                            .unwrap_or_else(|| format!("artifact:{}", output.id)),
                        &output.sha256[..12.min(output.sha256.len())]
                    );
                }
            }
            Ok(())
        }
        OutputsCommand::Show { id } => {
            let outputs = list_release_outputs(store)?;
            let output = outputs
                .iter()
                .find(|item| item.id == id || item.name == id)
                .with_context(|| format!("output {id} not found"))?;
            println!("{}", serde_json::to_string_pretty(&output)?);
            Ok(())
        }
        OutputsCommand::Path { name } => {
            if name.contains('/')
                || name.contains('\\')
                || name.contains("..")
                || !name.to_ascii_lowercase().ends_with(".zip")
            {
                bail!("invalid release filename");
            }
            let releases = store.root().join("releases");
            let canonical_releases = fs::canonicalize(&releases)
                .with_context(|| format!("releases directory {} not found", releases.display()))?;
            let candidate = canonical_releases.join(&name);
            let canonical_file = fs::canonicalize(&candidate)
                .with_context(|| format!("release {} not found", candidate.display()))?;
            if !canonical_file.starts_with(&canonical_releases) || !canonical_file.is_file() {
                bail!("release file not found");
            }
            println!("{}", canonical_file.display());
            Ok(())
        }
    }
}

fn cmd_integrity(store: &Store, command: IntegrityCommand) -> anyhow::Result<()> {
    let _ = store;
    match command {
        IntegrityCommand::Verify {
            project,
            corpora,
            threshold,
            output,
            json,
        } => {
            let root = canonical_project_path(&project)?;
            let report = verify_integrity(
                &root,
                &corpora,
                threshold.unwrap_or(repolish_core::DEFAULT_SIMILARITY_THRESHOLD),
            )?;
            if let Some(output) = &output {
                write_integrity_report(&report, output)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Integrity: {} file(s), merkle={}, passed={}",
                    report.file_count, report.merkle_root, report.passed
                );
                for comparison in &report.comparisons {
                    println!(
                        "  corpus={} files={} max_jaccard={:.4} mean_top={:.4} matched={} passed={}",
                        comparison.corpus,
                        comparison.files_compared,
                        comparison.max_jaccard,
                        comparison.mean_top_jaccard,
                        comparison.matched_files,
                        comparison.passed
                    );
                }
                if let Some(output) = &output {
                    println!("Report: {}", output.display());
                }
            }
            if !report.passed {
                bail!("integrity similarity threshold exceeded");
            }
            Ok(())
        }
    }
}

fn cmd_graph(store: &Store, command: GraphCommand) -> anyhow::Result<()> {
    match command {
        GraphCommand::Build {
            project,
            session,
            output,
            no_cache,
            json,
        } => {
            let root = if let Some(session_id) = session {
                let session = store.get_session(&session_id)?;
                PathBuf::from(session.workspace_path)
            } else {
                canonical_project_path(&project)?
            };
            let (report, cache_hit) = if no_cache {
                (build_semantic_graph(&root)?, false)
            } else {
                build_semantic_graph_cached(&root)?
            };
            let output_path = output.or_else(|| Some(root.join(".repolish").join("graph.json")));
            if let Some(path) = &output_path {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(
                    path,
                    format!("{}\n", serde_json::to_string_pretty(&report)?),
                )?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Graph: {} file(s), {} node(s), {} edge(s), {} cycle(s) cache_hit={cache_hit}",
                    report.file_count,
                    report.node_count,
                    report.edge_count,
                    report.cycles.len()
                );
                if let Some(path) = &output_path {
                    println!("Graph JSON: {}", path.display());
                }
                if !report.dead_code_candidates.is_empty() {
                    println!(
                        "Dead-code candidates: {}",
                        report.dead_code_candidates.len()
                    );
                }
            }
            Ok(())
        }
    }
}

fn refactor_plan_for_root(
    root: &Path,
    op: &str,
    from: &str,
    to: &str,
    path: Option<&str>,
) -> anyhow::Result<repolish_core::RefactorPlan> {
    match op.to_ascii_lowercase().as_str() {
        "rename" => Ok(plan_rename(root, from, to, path)?),
        "move" => Ok(plan_move(root, from, to)?),
        "replace" => Ok(plan_replace(root, from, to, path)?),
        other => bail!("unknown refactor operation {other:?}"),
    }
}

fn cmd_refactor(store: &Store, command: RefactorCommand) -> anyhow::Result<()> {
    let (args, apply) = match command {
        RefactorCommand::Plan(args) => (args, false),
        RefactorCommand::Apply(args) => (args, true),
    };
    let session = if args.session.is_some() {
        Some(resolve_session(
            store,
            args.session.as_deref(),
            &args.project,
        )?)
    } else {
        // Project-direct mode still resolves through an active session when one exists.
        resolve_session(store, None, &args.project).ok()
    };
    let root = session
        .as_ref()
        .map(|item| PathBuf::from(&item.workspace_path))
        .unwrap_or_else(|| canonical_project_path(&args.project).expect("project"));
    let plan = refactor_plan_for_root(&root, &args.op, &args.from, &args.to, args.path.as_deref())?;
    if !apply {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            println!("{}", plan.summary);
            for operation in &plan.operations {
                println!("  {operation:?}");
            }
        }
        return Ok(());
    }
    let changed = match plan.operation.as_str() {
        "rename" => apply_rename(&root, &plan)?,
        "move" => apply_move(&root, &plan)?,
        "replace" => repolish_core::apply_replace(&root, &plan)?,
        other => bail!("unknown refactor operation {other}"),
    };
    if let Some(session) = &session {
        let _ = sync_workspace(store, &session.id);
        let _ = store.add_event(
            &session.id,
            "refactor",
            "repolish-refactor",
            &plan.summary,
            Some(&format!("changed={}", changed.join(","))),
            json!({"plan": plan, "changed": changed}),
        );
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"plan": plan, "changed": changed}))?
        );
    } else {
        println!("Applied refactor: {} file(s) changed.", changed.len());
        for file in changed {
            println!("  {file}");
        }
    }
    Ok(())
}

fn cmd_verify(store: &Store, command: VerifyCommand) -> anyhow::Result<()> {
    match command {
        VerifyCommand::Plan {
            session,
            project,
            json,
        } => {
            let root = verify_root(store, session.as_deref(), &project)?;
            let commands = discover_verification_commands(&root);
            if json {
                println!("{}", serde_json::to_string_pretty(&commands)?);
            } else if commands.is_empty() {
                println!("No standard verification commands discovered.");
            } else {
                for command in commands {
                    println!(
                        "{:<8} {:<42} ({})",
                        command.kind, command.command, command.source
                    );
                }
            }
            Ok(())
        }
        VerifyCommand::History {
            session,
            project,
            json,
        } => {
            let resolved = resolve_session(store, session.as_deref(), &project).ok();
            let (session_id, project_path) = match &resolved {
                Some(item) => (Some(item.id.as_str()), Some(item.repo_path.as_str())),
                None => (None, None),
            };
            let runs = store.list_verification_runs(session_id, project_path, 100)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
            } else if runs.is_empty() {
                println!("No verification runs recorded.");
            } else {
                for run in runs {
                    println!(
                        "{}  {:<8} exit={} {}ms  {}",
                        &run.id[..12.min(run.id.len())],
                        run.kind,
                        run.exit_code
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "?".to_owned()),
                        run.duration_ms,
                        run.command
                    );
                }
            }
            Ok(())
        }
        VerifyCommand::Property {
            session,
            project,
            seed,
            cases,
            json,
        } => {
            let root = verify_root(store, session.as_deref(), &project)?;
            let report = run_property_checks(&root, seed, cases)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Property checks: {} check(s), {} case(s), passed={}",
                    report.checks, report.cases, report.passed
                );
                for failure in &report.failures {
                    println!("  FAIL {failure}");
                }
            }
            if !report.passed {
                bail!("property checks failed");
            }
            Ok(())
        }
        VerifyCommand::MutateRun {
            session,
            project,
            limit,
            command,
            json,
        } => {
            let resolved = resolve_session(store, session.as_deref(), &project).ok();
            let root = resolved
                .as_ref()
                .map(|item| PathBuf::from(&item.workspace_path))
                .unwrap_or_else(|| canonical_project_path(&project).expect("project"));
            let mutants = plan_mutations(&root, limit)?;
            let fallback = discover_verification_commands(&root)
                .into_iter()
                .find(|item| item.kind == "test")
                .map(|item| item.command)
                .unwrap_or_else(|| "cargo test".to_owned());
            let command = command.unwrap_or(fallback);
            let results = run_mutations(&root, &mutants, &command)?;
            let killed = results
                .iter()
                .filter(|item| item.status == "killed")
                .count();
            let survived = results
                .iter()
                .filter(|item| item.status == "survived")
                .count();
            if let Some(session) = &resolved {
                let _ = store.add_event(
                    &session.id,
                    "mutation",
                    "repolish-verify",
                    &format!("Mutation run: {killed} killed, {survived} survived"),
                    Some(&format!("command={command}")),
                    json!({"command": command, "killed": killed, "survived": survived}),
                );
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                println!("Mutation run: {killed} killed, {survived} survived (command: {command})");
                for result in &results {
                    println!(
                        "  {} {}:{} [{}] exit={:?}",
                        result.status,
                        result.mutation.path,
                        result.mutation.line,
                        result.mutation.operator,
                        result.exit_code
                    );
                }
            }
            Ok(())
        }
        VerifyCommand::Mutate {
            session,
            project,
            limit,
            json,
        } => {
            let root = verify_root(store, session.as_deref(), &project)?;
            let mutants = plan_mutations(&root, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&mutants)?);
            } else {
                println!(
                    "Mutation plan: {} mutant(s) (dry-run, nothing written)",
                    mutants.len()
                );
                for mutant in mutants.iter().take(20) {
                    println!(
                        "  {}:{} [{}] {} -> {}",
                        mutant.path, mutant.line, mutant.operator, mutant.original, mutant.mutated
                    );
                }
            }
            Ok(())
        }
        VerifyCommand::Run {
            session,
            project,
            json,
        } => {
            let resolved = resolve_session(store, session.as_deref(), &project).ok();
            let root = resolved
                .as_ref()
                .map(|item| PathBuf::from(&item.workspace_path))
                .unwrap_or_else(|| canonical_project_path(&project).expect("project"));
            let commands = discover_verification_commands(&root);
            let results = run_verification(&root, &commands, false);
            let mut failed: Option<String> = None;
            for result in &results {
                if let Some(session) = &resolved {
                    let _ = store.save_verification_run(&VerificationRunRecord {
                        id: random_token("verify"),
                        session_id: session.id.clone(),
                        project_path: session.repo_path.clone(),
                        kind: result.kind.clone(),
                        command: result.command.clone(),
                        exit_code: result.exit_code,
                        duration_ms: result.duration_ms,
                        output: result.output.clone(),
                        created_at: now_epoch(),
                    });
                    let _ = store.add_event(
                        &session.id,
                        if result.kind == "test" { "test" } else { "command" },
                        "repolish-verify",
                        &format!("$ {} (exit {})", result.command, result.exit_code.unwrap_or(-1)),
                        Some(&result.output),
                        json!({"command": result.command, "exit_code": result.exit_code, "duration_ms": result.duration_ms}),
                    );
                }
                if result.exit_code != Some(0) && failed.is_none() {
                    failed = Some(format!("{} (exit {:?})", result.command, result.exit_code));
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            }
            if let Some(failed) = failed {
                bail!("verification failed: {failed}");
            }
            if !json {
                println!("Verification passed: {} command(s).", results.len());
            }
            Ok(())
        }
    }
}

fn verify_root(store: &Store, session_id: Option<&str>, project: &Path) -> anyhow::Result<PathBuf> {
    if let Some(id) = session_id {
        Ok(PathBuf::from(store.get_session(id)?.workspace_path))
    } else if let Ok(session) = resolve_session(store, None, project) {
        Ok(PathBuf::from(session.workspace_path))
    } else {
        Ok(canonical_project_path(project)?)
    }
}
