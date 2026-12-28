use serde::{Deserialize, Serialize};

use crate::session::PLAYBOOK_VERSION;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookPhase {
    pub id: &'static str,
    pub title: &'static str,
    pub instructions: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Playbook {
    pub version: &'static str,
    pub title: &'static str,
    pub phases: Vec<PlaybookPhase>,
    pub rules: Vec<&'static str>,
    pub tools: Vec<&'static str>,
}

pub fn playbook() -> Playbook {
    Playbook {
        version: PLAYBOOK_VERSION,
        title: "repolish harness playbook",
        phases: vec![
            PlaybookPhase {
                id: "understand",
                title: "Understand",
                instructions: "Use repolish_list_files, repolish_read_file and repolish_search_files. The harness has no local filesystem or shell tools; repolish owns the workspace.",
            },
            PlaybookPhase {
                id: "plan",
                title: "Plan",
                instructions: "Write a short concrete plan and call repolish_report_plan with affected files.",
            },
            PlaybookPhase {
                id: "implement",
                title: "Implement",
                instructions: "Use repolish_write_file, repolish_edit_file, repolish_apply_patch, repolish_move_file or repolish_delete_file. Every mutation executes immediately through repolish root-access runtime.",
            },
            PlaybookPhase {
                id: "verify",
                title: "Verify",
                instructions: "Run tests/builds through repolish_run_tests or repolish_run_command. repolish streams the real output, records the exit code and computes the diff.",
            },
            PlaybookPhase {
                id: "score",
                title: "Review",
                instructions: "Scoring and diffs are recorded in SQLite and surfaced via MCP/CLI. Treat missing coverage as not evaluated, never as a perfect score.",
            },
            PlaybookPhase {
                id: "summarize",
                title: "Summarize",
                instructions: "Call repolish_report_note with kind=summary and finish with repolish_finish. Include what changed, why, verification evidence and remaining risks.",
            },
        ],
        rules: vec![
            "You have no local filesystem or shell tools. Use only the repolish_* MCP runtime tools.",
            "Tool calls execute immediately in root-access mode and are recorded for audit.",
            "Root-access mode may touch any permitted path; repolish still redacts secret values from recorded logs where applicable.",
            "Root-access calls execute as the launching OS user; derived sessions still start from a copied workspace baseline.",
            "Never claim tests passed without real repolish_run_tests/run_command execution.",
            "Do not push, publish, choose a license, or perform destructive git operations; those commands are blocked.",
        ],
        tools: vec![
            "repolish_list_files",
            "repolish_read_file",
            "repolish_search_files",
            "repolish_write_file",
            "repolish_edit_file",
            "repolish_apply_patch",
            "repolish_move_file",
            "repolish_delete_file",
            "repolish_run_command",
            "repolish_run_tests",
            "repolish_git_status",
            "repolish_git_diff",
            "repolish_report_plan",
            "repolish_report_note",
            "repolish_optional_tools",
            "repolish_request_optional_tool",
            "repolish_status",
            "repolish_workflow_status",
            "repolish_score",
            "repolish_artifacts",
            "repolish_release_zip",
            "repolish_skills",
            "repolish_skill_read",
            "repolish_finish",
        ],
    }
}

pub fn render_skill_markdown() -> String {
    let pb = playbook();
    let mut out = String::new();
    out.push_str("---\nname: repolish-playbook\ndescription: Use repolish observability, playbook reporting and scoring while working in a repository.\n---\n\n");
    out.push_str(&format!(
        "# {}\n\nVersion `{}`.\n\n## Phases\n\n",
        pb.title, pb.version
    ));
    for phase in &pb.phases {
        out.push_str(&format!(
            "### {} (`{}`)\n\n{}\n\n",
            phase.title, phase.id, phase.instructions
        ));
    }
    out.push_str("## Reporting tools\n\n");
    out.push_str("Use the repolish MCP tools when connected, otherwise the CLI:\n\n");
    for tool in &pb.tools {
        out.push_str(&format!("- `{tool}`\n"));
    }
    out.push_str("\n## Rules\n\n");
    for rule in &pb.rules {
        out.push_str(&format!("- {rule}\n"));
    }
    out
}

pub fn render_command_markdown(command: &str) -> String {
    let (description, body) = match command {
        "plan" => (
            "Plan a change with repolish reasoning capture",
            "Follow the repolish playbook. Inspect the workspace, then record your concrete plan and affected files using the `repolish_note` MCP tool or `repolish report note --kind plan`. Do not edit code in this step.",
        ),
        "implement" => (
            "Implement a change with repolish observability",
            "Follow the repolish playbook. Confirm or create an active repolish session, make focused edits inside the session workspace, and record important decisions with `repolish_note`. Run verification before summarizing.",
        ),
        "verify" => (
            "Verify changes and report evidence to repolish",
            "Run the relevant tests/build/lint commands in the session workspace. Report each command and result using `repolish_report` or `repolish report command`. Then call `repolish_sync` and `repolish_score`.",
        ),
        "score" => (
            "Sync the workspace and run repolish scoring plugins",
            "Call `repolish_sync` and `repolish_score` (or `repolish score run --session <id>`). Summarize the overall score, coverage, evaluated plugins and every not-evaluated plugin without inventing results.",
        ),
        _ => (
            "repolish playbook command",
            "Follow the repolish playbook and report decisions, commands, verification and the final summary through repolish MCP tools or CLI.",
        ),
    };
    format!("---\ndescription: {description}\n---\n{body}\n")
}

pub fn generic_prompt() -> String {
    let mut out = render_skill_markdown();
    out.push_str("\n## CLI fallback\n\n```bash\nrepolish session ensure --harness <harness> --project . --open-if-new\nrepolish report note --project . --kind plan --title \"Plan\" --body \"...\" --file path/to/file\nrepolish report command --project . --command \"cargo test\" --exit-code 0 --output \"...\"\nrepolish score run --project .\n```\n");
    out
}
