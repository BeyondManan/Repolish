use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::playbook::{generic_prompt, render_command_markdown, render_skill_markdown};

const MARKER: &str = "repolish-managed";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillInfo {
    pub id: String,
    pub name: String,
    pub description: String,
}

pub fn list_skills() -> Vec<SkillInfo> {
    vec![
        SkillInfo {
            id: "repolish-oneshotzip".to_owned(),
            name: "repolish oneshotzip".to_owned(),
            description: "Run the full durable workflow from analysis through implementation, verification, documentation, optional diagrams/audit and release ZIP.".to_owned(),
        },
        SkillInfo {
            id: "repolish-improve".to_owned(),
            name: "repolish improve".to_owned(),
            description: "Analyze, plan, implement and verify code improvements using repolish-owned MCP runtime tools.".to_owned(),
        },
        SkillInfo {
            id: "repolish-document".to_owned(),
            name: "repolish document".to_owned(),
            description: "Produce and verify usable README, architecture, setup, security, contribution and changelog documentation.".to_owned(),
        },
        SkillInfo {
            id: "repolish-diagram-design".to_owned(),
            name: "repolish diagram-design".to_owned(),
            description: "Install and use the optional diagram-design skill for architecture and technical diagrams only.".to_owned(),
        },
        SkillInfo {
            id: "repolish-repo-audit".to_owned(),
            name: "repolish repo-audit".to_owned(),
            description: "Run the first-party automated repository audit kernel with evidence and coverage.".to_owned(),
        },
        SkillInfo {
            id: "repolish-integrity".to_owned(),
            name: "repolish integrity".to_owned(),
            description: "Verify Merkle fingerprints and measure similarity against local corpora with the integrity lab.".to_owned(),
        },
        SkillInfo {
            id: "repolish-security".to_owned(),
            name: "repolish security".to_owned(),
            description: "Scan for secret patterns and dangerous constructs with the first-party security kernel.".to_owned(),
        },
        SkillInfo {
            id: "repolish-release".to_owned(),
            name: "repolish release".to_owned(),
            description: "Check release gates, build the cleaned release ZIP and report artifacts/manifest/provenance.".to_owned(),
        },
    ]
}

fn frontmatter(name: &str, description: &str) -> String {
    format!("---\nname: {name}\ndescription: {description}\n---\n\n")
}

pub fn skill_markdown(id: &str) -> Option<String> {
    let base = render_skill_markdown();
    let (name, description, body) = match id {
        "repolish-oneshotzip" => (
            "repolish-oneshotzip",
            "Execute the repolish durable phased workflow and release ZIP.",
            "Follow the repolish middleman playbook. Every workspace action must use repolish_* MCP tools; no local filesystem or shell tools.\n\nPhases: analyze → plan → implement → verify → document → optional diagrams → optional repo-audit → score → release.\n\nUse repolish_workflow_status to inspect phase state. Complete each phase's deliverables, call repolish_report_note with a concise summary, and call repolish_finish. Never claim tests passed without repolish_run_tests/run_command exit 0. The observer can call repolish_release_zip or the workflow release phase builds it.\n",
        ),
        "repolish-improve" => (
            "repolish-improve",
            "Improve an existing codebase through repolish MCP tools.",
            "Inspect with repolish_list_files/read_file/search_files. Write a plan with repolish_report_plan. Make focused edits with repolish_edit_file/write_file/apply_patch/move_file/delete_file. Verify with repolish_run_tests/run_command. Record decisions and a final summary with repolish_report_note.\n",
        ),
        "repolish-document" => (
            "repolish-document",
            "Generate factual, maintainer-ready documentation.",
            "Ensure these exist and are accurate: README.md, SECURITY.md, CODE_OF_CONDUCT.md and CONTRIBUTING.md. Use repolish tools for edits. Repolish baseline docs are factual; enrich them with real codebase details and never invent claims.\n",
        ),
        "repolish-diagram-design" => (
            "repolish-diagram-design",
            "Create static architecture and technical diagrams with diagram-design.",
            "When enabled with --diagram-design, call repolish_diagram (first-party kernel) to render diagrams/architecture.html and .svg with no scripts. Repolish validates and includes them in the release ZIP.\n",
        ),
        "repolish-repo-audit" => (
            "repolish-repo-audit",
            "Run the first-party automated repository audit kernel.",
            "When enabled with --enable repo-audit, repolish runs its built-in algebraic audit kernel (see repolish://ontology) and writes docs/REPO_AUDIT.md plus docs/repolish-audit.json with dimension scores, coverage and feature evidence.\n",
        ),
        "repolish-integrity" => (
            "repolish-integrity",
            "Verify clean-room integrity evidence for this codebase.",
            "Call repolish_integrity to produce deterministic fingerprints/Merkle root; pass local corpus paths only for comparison measurement. Or run `repolish integrity verify --project . --json`. Review passed/max_jaccard/mean_top before release.\n",
        ),
        "repolish-security" => (
            "repolish-security",
            "Scan the workspace for secrets and dangerous constructs.",
            "Call repolish_security (or `repolish security scan`) and review findings by severity. Secret values are redacted in evidence. Fix critical/high findings before release.\n",
        ),
        "repolish-release" => (
            "repolish-release",
            "Verify release gates and build the cleaned release ZIP.",
            "Ensure docs, verification evidence, diagrams and audit are complete as enabled. Call repolish_release_zip (or let the workflow release phase do it) and repolish_finish. The ZIP includes safe code/docs/artifacts/report/manifest and excludes secrets, git metadata, caches and vendor junk.\n",
        ),
        _ => return None,
    };
    let extra = format!(
        "{}{MARKER}\n{body}\n\n## Shared middleman playbook\n\n{base}",
        frontmatter(name, description)
    );
    Some(extra)
}

fn with_frontmatter_marker(content: &str) -> String {
    if let Some(rest) = content.strip_prefix("---\n")
        && let Some(end) = rest.find("\n---\n")
    {
        let split = 4 + end + 5;
        return format!(
            "{}<!-- {MARKER} -->\n{}",
            &content[..split],
            &content[split..]
        );
    }
    format!("<!-- {MARKER} -->\n{content}")
}

fn write_skill(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

/// Install canonical skills project-locally for a harness. Never writes global
/// config. Existing files are overwritten only when they contain the managed
/// marker or do not exist.
pub fn install_skills(harness: &str, project: &Path) -> Result<Vec<String>> {
    let project = crate::workspace_sync::canonical_project_path(project)?;
    let mut written = Vec::new();
    for info in list_skills() {
        let Some(content) = skill_markdown(&info.id) else {
            continue;
        };
        let candidate = match harness {
            "opencode" => project
                .join(".opencode/skills")
                .join(&info.id)
                .join("SKILL.md"),
            "claude" => project
                .join(".claude/skills")
                .join(&info.id)
                .join("SKILL.md"),
            "codex" => project
                .join(".agents/skills")
                .join(&info.id)
                .join("SKILL.md"),
            _ => project
                .join(".repolish/skills")
                .join(format!("{}.md", info.id)),
        };
        if candidate.exists() {
            let existing = fs::read_to_string(&candidate).unwrap_or_default();
            if !existing.contains(MARKER) {
                continue;
            }
        }
        write_skill(&candidate, &content)?;
        written.push(
            candidate
                .strip_prefix(&project)
                .unwrap_or(&candidate)
                .to_string_lossy()
                .replace('\\', "/"),
        );
        if harness == "opencode" && info.id == "repolish-oneshotzip" {
            let command = project.join(".opencode/commands/repolish-oneshotzip.md");
            let body = with_frontmatter_marker(&render_command_markdown("implement"));
            write_skill(&command, &body)?;
            written.push(".opencode/commands/repolish-oneshotzip.md".to_owned());
        }
    }
    // Algebraic ontology for agents (symbols, ranges, invariants).
    let ontology_path = project.join(".repolish/ontology.json");
    let ontology_existing = fs::read_to_string(&ontology_path).unwrap_or_default();
    if !ontology_path.exists() || ontology_existing.contains("repolish") {
        write_skill(
            &ontology_path,
            &format!("{}\n", crate::ontology::ontology_json()),
        )?;
        written.push(".repolish/ontology.json".to_owned());
    }
    // Generic playbook file for all harnesses.
    let playbook_path = project.join(".repolish/playbook.md");
    let existing = fs::read_to_string(&playbook_path).unwrap_or_default();
    if !playbook_path.exists() || existing.contains(MARKER) {
        write_skill(
            &playbook_path,
            &format!("<!-- {MARKER} -->\n{}", generic_prompt()),
        )?;
        written.push(".repolish/playbook.md".to_owned());
    }
    written.sort();
    written.dedup();
    Ok(written)
}
