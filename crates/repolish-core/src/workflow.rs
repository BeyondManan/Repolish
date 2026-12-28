use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::error::{Error, Result};
use crate::secret_util::secret_path;
use crate::secrets::{contains_secret, redact_text};
use crate::session::{ReleaseSummary, Session};
use crate::store::Store;
use crate::workspace_sync::{is_ignored_dir, sync_workspace};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkflowFlags {
    #[serde(default)]
    pub enable: Vec<String>,
    #[serde(default)]
    pub diagram_design: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

impl WorkflowFlags {
    pub fn normalized(mut self) -> Self {
        if self.diagram_design && !self.enable.iter().any(|tool| tool == "diagram-design") {
            self.enable.push("diagram-design".to_owned());
        }
        self.enable.sort();
        self.enable.dedup();
        self
    }

    pub fn has_tool(&self, id: &str) -> bool {
        self.enable.iter().any(|tool| tool == id)
    }
}

pub fn phases_for_flags(flags: &WorkflowFlags) -> Vec<String> {
    let mut phases = vec![
        "analyze".to_owned(),
        "plan".to_owned(),
        "implement".to_owned(),
        "verify".to_owned(),
        "document".to_owned(),
    ];
    if flags.has_tool("diagram-design") {
        phases.push("diagrams".to_owned());
    }
    if flags.has_tool("repo-audit") {
        phases.push("audit".to_owned());
    }
    phases.push("score".to_owned());
    phases.push("release".to_owned());
    phases
}

pub fn phase_prompt(phase: &str, flags: &WorkflowFlags, project_name: &str) -> String {
    let common = format!(
        "You are the compute engine for repolish workflow phase `{phase}` on `{project_name}`. You have NO local filesystem or shell tools. Use ONLY repolish_* MCP tools; every mutation/command is validated and executed by repolish. Do not finish until this phase's deliverables are complete, then call repolish_finish.\n"
    );
    let body = match phase {
        "analyze" => {
            "Inspect the workspace with repolish_list_files/read_file/search_files. Identify the stack, entry points, risks and improvement opportunities. Record a concise analysis with repolish_report_note (kind=reasoning). Do not edit files in this phase."
        }
        "plan" => {
            "Create a concrete implementation plan covering code improvements, verification commands and documentation. Record it with repolish_report_plan including affected files. Do not edit files in this phase."
        }
        "implement" => {
            "Implement the plan using repolish_edit_file/write_file/apply_patch/move_file/delete_file. Make focused, working improvements; keep code understandable. Record key decisions with repolish_report_note."
        }
        "verify" => {
            "Run the relevant tests/build/lint with repolish_run_tests or repolish_run_command. If commands fail, fix the code with repolish tools and rerun. Report real outcomes; never claim success without a real zero exit code."
        }
        "document" => {
            "Review and improve README.md, ARCHITECTURE.md, docs/SETUP.md, docs/SECURITY.md, docs/CONTRIBUTING.md and docs/CHANGELOG.md using repolish tools. Keep them factual to this codebase and useful to a new maintainer."
        }
        "diagrams" => {
            "The diagram-design skill is being installed project-locally. Use it to create a clear architecture diagram at docs/diagrams/architecture.html (self-contained HTML + inline SVG, no scripts, no remote dependencies). repolish will validate and store artifacts."
        }
        "audit" => {
            "repo-audit is enabled. Read the installed repo-audit rubric files with repolish tools, then produce docs/REPO_AUDIT.md as a clearly labeled MANUAL ASSESSMENT using its 11-category rubric, not an automated tool score. Include the resolved commit provenance."
        }
        "score" => {
            "Call repolish_score to evaluate curated plugins. Review the evidence and summarize coverage and remaining gaps using repolish_report_note."
        }
        "release" => {
            "Ensure documentation and verification are complete. Call repolish_release_zip and then repolish_finish with the final release summary."
        }
        _ => "Continue the repolish workflow.",
    };
    let flags_note = if flags.enable.is_empty() {
        String::new()
    } else {
        format!("Enabled optional tools: {}.\n", flags.enable.join(", "))
    };
    format!("{common}{flags_note}\n{body}\n")
}

pub fn validate_phase_name(phase: &str) -> Result<()> {
    if matches!(
        phase,
        "analyze"
            | "plan"
            | "implement"
            | "verify"
            | "document"
            | "diagrams"
            | "audit"
            | "score"
            | "release"
    ) {
        Ok(())
    } else {
        Err(Error::input(format!("unknown workflow phase {phase:?}")))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhaseOutcome {
    pub status: String,
    pub summary: String,
    pub evidence: String,
}

fn walk_release_files(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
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
                if !is_ignored_dir(name_str)
                    && !matches!(
                        name_str,
                        ".opencode"
                            | ".claude"
                            | ".codex"
                            | ".mcp.json"
                            | "toolchains"
                            | "releases"
                    )
                {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if let Ok(relative) = path.strip_prefix(root) {
                let relative = relative.to_string_lossy().replace('\\', "/");
                if relative.starts_with(".repolish/")
                    || relative.starts_with(".git/")
                    || secret_path(&relative)
                {
                    continue;
                }
                files.push((relative, path));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

pub(crate) fn display_project_name(root: &Path) -> String {
    if root.join("crates/repolish-cli/Cargo.toml").exists() {
        return "Repolish".to_owned();
    }
    if let Ok(text) = fs::read_to_string(root.join("Cargo.toml"))
        && let Some(start) = text.find("name = \"")
    {
        let rest = &text[start + "name = \"".len()..];
        if let Some(end) = rest.find('"') {
            let raw = &rest[..end];
            let cleaned = raw
                .trim_end_matches("-cli")
                .trim_end_matches("-core")
                .trim_end_matches("-app")
                .to_owned();
            if !cleaned.is_empty() {
                let mut chars = cleaned.chars();
                if let Some(first) = chars.next() {
                    return format!("{}{}", first.to_ascii_uppercase(), chars.as_str());
                }
            }
        }
    }
    let base = root
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("Project")
        .to_owned();
    let hex_part = base.strip_prefix("ws-").unwrap_or("");
    if base.starts_with("ws-")
        && hex_part.len() >= 12
        && hex_part.chars().all(|ch| ch.is_ascii_hexdigit())
    {
        return "Project".to_owned();
    }
    if base == "repocheck" {
        return "Repolish".to_owned();
    }
    base
}

fn project_name(project_path: &Path) -> String {
    display_project_name(project_path)
}

fn scrub_workspace_ids(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("ws-") {
        let after = &rest[pos + 3..];
        let hex_len = after
            .chars()
            .take_while(|ch| ch.is_ascii_hexdigit())
            .count();
        if hex_len >= 12 {
            out.push_str(&rest[..pos]);
            out.push_str("workspace");
            rest = &after[hex_len..];
        } else {
            out.push_str(&rest[..pos + 3]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn sanitize_release_text(
    text: &str,
    session: &Session,
    display: &str,
    store_root: &Path,
) -> String {
    let mut out = text.to_owned();
    for (from, to) in [
        (session.workspace_path.as_str(), "."),
        (session.repo_path.as_str(), display),
        (store_root.to_string_lossy().as_ref(), "."),
        (session.id.as_str(), "release"),
    ] {
        if !from.is_empty() {
            out = out.replace(from, to);
        }
    }
    scrub_workspace_ids(&out)
}

fn write_if_missing_or_thin(path: &Path, content: &str) -> Result<bool> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    if existing.trim().len() >= 220 && !existing.contains("repolish:baseline-doc") {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(true)
}

fn language_summary(files: &[(String, PathBuf)]) -> BTreeMap<String, usize> {
    let mut languages = BTreeMap::new();
    for (path, _) in files {
        let ext = Path::new(path)
            .extension()
            .and_then(|part| part.to_str())
            .unwrap_or("other")
            .to_ascii_lowercase();
        let language = match ext.as_str() {
            "rs" => "Rust",
            "ts" | "tsx" => "TypeScript",
            "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
            "py" => "Python",
            "go" => "Go",
            "java" | "kt" | "kts" => "JVM",
            "rb" => "Ruby",
            "php" => "PHP",
            "c" | "h" => "C",
            "cpp" | "cc" | "hpp" => "C++",
            "cs" => "C#",
            "swift" => "Swift",
            "md" => "Markdown",
            "toml" | "json" | "yaml" | "yml" => "Config",
            _ => "Other",
        };
        *languages.entry(language.to_owned()).or_insert(0) += 1;
    }
    languages
}

fn top_level_map(files: &[(String, PathBuf)]) -> BTreeMap<String, usize> {
    let mut dirs = BTreeMap::new();
    for (path, _) in files {
        let top = path.split('/').next().unwrap_or(path);
        let key = if path.contains('/') {
            format!("{top}/")
        } else {
            top.to_owned()
        };
        *dirs.entry(key).or_insert(0) += 1;
    }
    dirs
}

fn manifest_quickstart(root: &Path) -> (String, Vec<String>) {
    if root.join("Cargo.toml").exists() {
        (
            "Rust / Cargo".to_owned(),
            vec![
                "cargo build".to_owned(),
                "cargo test".to_owned(),
                "cargo clippy --all-targets -- -D warnings".to_owned(),
            ],
        )
    } else if root.join("package.json").exists() {
        let scripts = fs::read_to_string(root.join("package.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|value| value.get("scripts").cloned())
            .unwrap_or(serde_json::Value::Null);
        let mut commands = Vec::new();
        if scripts.get("test").is_some() {
            commands.push("npm test".to_owned());
        }
        if scripts.get("build").is_some() {
            commands.push("npm run build".to_owned());
        }
        if commands.is_empty() {
            commands.push("npm install".to_owned());
        }
        ("Node.js".to_owned(), commands)
    } else if root.join("pyproject.toml").exists() || root.join("requirements.txt").exists() {
        (
            "Python".to_owned(),
            vec![
                "pip install -r requirements.txt".to_owned(),
                "pytest".to_owned(),
            ],
        )
    } else if root.join("go.mod").exists() {
        (
            "Go".to_owned(),
            vec!["go test ./...".to_owned(), "go build ./...".to_owned()],
        )
    } else {
        (
            "Project".to_owned(),
            vec!["Inspect the repository for build instructions".to_owned()],
        )
    }
}

/// Create factual baseline docs when missing or too thin. Existing substantive
/// documentation is never overwritten.
pub fn ensure_baseline_docs(workspace: &Path) -> Result<Vec<String>> {
    let files = walk_release_files(workspace)?;
    let name = project_name(workspace);
    let languages = language_summary(&files);
    let dirs = top_level_map(&files);
    let (stack, commands) = manifest_quickstart(workspace);
    let mut generated = Vec::new();
    let lang_rows = languages
        .iter()
        .map(|(language, count)| format!("| {language} | {count} |"))
        .collect::<Vec<_>>()
        .join("\n");
    let dir_rows = dirs
        .iter()
        .map(|(dir, count)| format!("| `{dir}` | {count} |"))
        .collect::<Vec<_>>()
        .join("\n");
    let command_list = commands
        .iter()
        .map(|cmd| format!("```bash\n{cmd}\n```"))
        .collect::<Vec<_>>()
        .join("\n\n");
    let file_count = files.len();

    let readme = format!(
        "<!-- repolish:baseline-doc -->\n# {name}\n\nConvert a messy, unregulated codebase into a reproducible, well-documented release — audited, diagrammed, verified and archived through CLI and MCP tools.\n\nThis {stack} project has {file_count} tracked file(s). A harness supplies reasoning and task direction; repolish executes every file action and command and records the evidence.\n\n## Quick start\n\n{command_list}\n\n## Repository map\n\n| Path | Files |\n|---|---:|\n{dir_rows}\n\n## Language mix\n\n| Language | Files |\n|---|---:|\n{lang_rows}\n\n## Community\n\n- [Code of Conduct](CODE_OF_CONDUCT.md)\n- [Contributing](CONTRIBUTING.md)\n- [Security](SECURITY.md)\n- Diagrams live in `diagrams/`\n\n## Support\n\nInclude reproduction steps, the failing command and its exit code in every defect report. Keep secret values out of issues and logs.\n"
    );
    if write_if_missing_or_thin(&workspace.join("README.md"), &readme)? {
        generated.push("README.md".to_owned());
    }

    let security = format!(
        "<!-- repolish:baseline-doc -->\n# Security — {name}\n\n## Scope\n\nThis policy covers the {name} codebase and its release artifacts.\n\n## Operating model\n\nRepolish executes harness-requested tools immediately as the launching OS user, streams output, diffs the workspace against a baseline and records every call. Derived sessions start from a copied workspace; in-place sessions operate on the original tree.\n\n## Credential handling\n\n- Store credentials in your harness or secret manager, outside this repository.\n- Keep secret-bearing files out of commits and release archives; repolish quarantines them from derived workspaces and redacts recorded logs.\n- Rotate any credential that appears in a log, issue or archive.\n\n## Reporting\n\nSend vulnerability reports privately to the maintainers with reproduction steps, affected versions and impact assessment. The maintainers acknowledge reports, assess severity, prepare a fix and coordinate disclosure.\n\n## Release hygiene\n\n- Verify the archive contents and checksums before distribution.\n- Keep dependencies patched and review changes before publishing.\n"
    );
    if write_if_missing_or_thin(&workspace.join("SECURITY.md"), &security)? {
        generated.push("SECURITY.md".to_owned());
    }

    let code_of_conduct = format!(
        r#"<!-- repolish:baseline-doc -->
# Code of Conduct — {name}

## Our pledge

We pledge to make participation in this project a harassment-free experience
for everyone, regardless of age, body size, visible or invisible disability,
ethnicity, sex characteristics, gender identity and expression, level of
experience, education, socio-economic status, nationality, personal
appearance, race, religion, or sexual identity and orientation.

We pledge to act and interact in ways that contribute to an open, welcoming,
diverse, inclusive, and healthy community.

## Our standards

Examples of behavior that contributes to a positive environment:

- Demonstrating empathy and kindness toward other people
- Being respectful of differing opinions, viewpoints, and experiences
- Giving and gracefully accepting constructive feedback
- Accepting responsibility and apologizing to those affected by our mistakes,
  and learning from the experience
- Focusing on what is best for the community

Examples of unacceptable behavior:

- The use of sexualized language or imagery, and sexual attention or advances
  of any kind
- Trolling, insulting or derogatory comments, and personal or political attacks
- Public or private harassment
- Publishing others' private information, such as physical or email addresses,
  without their explicit permission
- Other conduct which could reasonably be considered inappropriate in a
  professional setting

## Enforcement responsibilities

Project maintainers are responsible for clarifying and enforcing these
standards and will take appropriate and fair corrective action in response to
any behavior that they deem inappropriate, threatening, offensive, or harmful.

Maintainers have the right and responsibility to remove, edit, or reject
comments, commits, code, wiki edits, issues, and other contributions that are
not aligned to this Code of Conduct, and will communicate reasons for
moderation decisions when appropriate.

## Scope

This Code of Conduct applies within all project spaces, and also applies when
an individual is officially representing the project in public spaces.

## Reporting

Instances of abusive, harassing, or otherwise unacceptable behavior may be
reported privately to the project maintainers. All complaints will be reviewed
and investigated promptly and fairly, with regard for the privacy and safety
of the reporter.

## Attribution

This Code of Conduct is adapted from the Contributor Covenant, version 2.1,
available at https://www.contributor-covenant.org/version/2/1/code_of_conduct.html
"#
    );
    if write_if_missing_or_thin(&workspace.join("CODE_OF_CONDUCT.md"), &code_of_conduct)? {
        generated.push("CODE_OF_CONDUCT.md".to_owned());
    }

    let contributing = format!(
        r#"<!-- repolish:baseline-doc -->
# Contributing — {name}

## Getting started

Read `README.md` and `SECURITY.md` first.

{command_list}

## Development workflow

1. Open an issue describing the change before large work starts.
2. Work on a focused branch or in a git worktree.
3. Keep the change small and consistent with the surrounding code and naming.
4. Add or update tests for behavior changes.
5. Update `README.md`, `SECURITY.md`, or the files in `diagrams/` when
   behavior or structure changes.
6. Open a pull request using the pull request template, with the commands you
   ran and their outcomes.

## Style

- Prefer deterministic, testable implementations.
- Keep tests meaningful; do not weaken tests or safety checks to make a
  suite pass.
- Write commit messages that describe the change in one line, with detail in
  the body when needed.

## Security

- Keep credentials out of the repository, issues, logs, and pull requests.
- Report vulnerabilities privately as described in `SECURITY.md`.

## Conduct

Participation follows `CODE_OF_CONDUCT.md`.
"#
    );
    if write_if_missing_or_thin(&workspace.join("CONTRIBUTING.md"), &contributing)? {
        generated.push("CONTRIBUTING.md".to_owned());
    }

    let bug_report = r#"---
name: Bug report
about: Report a defect
title: "[Bug]: "
labels: bug
assignees: ""
---

## Summary

A clear description of the defect.

## Steps to reproduce

1.
2.
3.

## Expected behavior

What should happen.

## Actual behavior

What happens instead, including the exact command and exit code.

## Environment

- Version:
- Operating system:

## Logs

Paste relevant output with secret values removed.
"#;
    if write_if_missing_or_thin(
        &workspace.join(".github/ISSUE_TEMPLATE/bug_report.md"),
        bug_report,
    )? {
        generated.push(".github/ISSUE_TEMPLATE/bug_report.md".to_owned());
    }

    let feature_request = r#"---
name: Feature request
about: Propose a new capability
title: "[Feature]: "
labels: enhancement
assignees: ""
---

## Summary

A clear description of the requested capability.

## Motivation

The problem it solves and who it serves.

## Proposed solution

How it should behave, including commands or tool names where relevant.

## Alternatives considered

Other approaches and why they are less suitable.
"#;
    if write_if_missing_or_thin(
        &workspace.join(".github/ISSUE_TEMPLATE/feature_request.md"),
        feature_request,
    )? {
        generated.push(".github/ISSUE_TEMPLATE/feature_request.md".to_owned());
    }

    let pr_template = r#"## Summary

What changed and why.

## Changes

-

## Verification

- [ ] Tests pass with real exit codes recorded

Results:

## Documentation

- [ ] README, SECURITY, or diagrams updated where behavior changed
- [ ] No secret values in code, tests, logs, or screenshots

## Risk

Rollback plan and any follow-up work.
"#;
    if write_if_missing_or_thin(
        &workspace.join(".github/pull_request_template.md"),
        pr_template,
    )? {
        generated.push(".github/pull_request_template.md".to_owned());
    }
    generated.sort();
    generated.dedup();
    Ok(generated)
}

fn diagram_has_valid_file(dir: &Path) -> bool {
    // `dir` is the workspace root; diagrams live under diagrams/.
    let diagrams = dir.join("diagrams");
    if crate::diagram_engine::validate_diagram_file(&diagrams.join("architecture.html"))
        || crate::diagram_engine::validate_diagram_file(&diagrams.join("architecture.svg"))
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(&diagrams) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|part| part.to_str())
            .unwrap_or("");
        if (ext == "svg" || ext == "html")
            && let Ok(text) = fs::read_to_string(&path)
            && !text.to_ascii_lowercase().contains("<script")
            && text.len() > 120
        {
            return true;
        }
    }
    false
}

/// Generate a self-contained static architecture diagram when none exists.
pub fn ensure_architecture_diagram(workspace: &Path) -> Result<Vec<String>> {
    let dir = workspace.join("diagrams");
    let all_views_valid = [
        "architecture",
        "dependency",
        "flow",
        "deployment",
        "sequence",
        "class",
        "state",
    ]
    .iter()
    .all(|view| crate::diagram_engine::validate_diagram_file(&dir.join(format!("{view}.html"))));
    if all_views_valid {
        return Ok(Vec::new());
    }
    crate::diagram_engine::render_all_diagrams(workspace)
}

pub fn ensure_repo_audit_doc(store: &Store, workspace: &Path) -> Result<Vec<String>> {
    // First-party automated audit kernel (clean-room). The legacy signature is
    // kept for workflow callers; session resolution happens via workspace match.
    let sessions = store.list_sessions(50)?;
    let session = sessions
        .iter()
        .find(|item| Path::new(&item.workspace_path) == workspace)
        .or_else(|| sessions.first())
        .cloned()
        .ok_or_else(|| Error::input("no session found for repository audit"))?;
    let report = crate::audit_engine::run_repository_audit(store, &session.id)?;
    let _ = report;
    let mut generated = vec![
        "docs/REPO_AUDIT.md".to_owned(),
        "docs/repolish-audit.json".to_owned(),
    ];
    generated.sort();
    generated.dedup();
    Ok(generated)
}

pub fn finalize_phase_artifacts(
    store: &Store,
    session_id: &str,
    phase: &str,
    flags: &WorkflowFlags,
) -> Result<PhaseOutcome> {
    let session = store.get_session(session_id)?;
    let workspace = PathBuf::from(&session.workspace_path);
    let mut generated = Vec::new();
    let outcome = match phase {
        "document" => {
            generated.extend(ensure_baseline_docs(&workspace)?);
            let required = [
                "README.md",
                "SECURITY.md",
                "CODE_OF_CONDUCT.md",
                "CONTRIBUTING.md",
            ];
            let missing = required
                .iter()
                .filter(|path| {
                    fs::read_to_string(workspace.join(path))
                        .map(|text| text.trim().len() < 80)
                        .unwrap_or(true)
                })
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                return Err(Error::input(format!(
                    "documentation gate failed; missing/thin: {}",
                    missing
                        .iter()
                        .map(|path| **path)
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            PhaseOutcome {
                status: "completed".to_owned(),
                summary: format!(
                    "Documentation verified ({} file(s) generated by repolish).",
                    generated.len()
                ),
                evidence: format!("required docs present; generated: {}", generated.join(", ")),
            }
        }
        "diagrams" if flags.has_tool("diagram-design") => {
            generated.extend(ensure_architecture_diagram(&workspace)?);
            if !diagram_has_valid_file(&workspace) {
                return Err(Error::input(
                    "diagram gate failed: no valid static HTML/SVG diagram found",
                ));
            }
            PhaseOutcome {
                status: "completed".to_owned(),
                summary: "Diagram artifact validated (static HTML/SVG, no scripts).".to_owned(),
                evidence: format!("diagram files present; generated: {}", generated.join(", ")),
            }
        }
        "audit" if flags.has_tool("repo-audit") => {
            generated.extend(ensure_repo_audit_doc(store, &workspace)?);
            let text = fs::read_to_string(workspace.join("docs/REPO_AUDIT.md")).unwrap_or_default();
            if !text.to_lowercase().contains("repository audit") || !text.contains("Score:") {
                return Err(Error::input(
                    "audit gate failed: docs/REPO_AUDIT.md must contain the first-party audit score",
                ));
            }
            PhaseOutcome {
                status: "completed".to_owned(),
                summary: "First-party repository audit completed.".to_owned(),
                evidence: format!(
                    "docs/REPO_AUDIT.md validated; generated: {}",
                    generated.join(", ")
                ),
            }
        }
        "verify" => {
            let events = store.list_events(session_id, 0, 5000)?;
            let runs = events
                .iter()
                .filter(|event| event.kind == "test" || event.kind == "command")
                .filter_map(|event| {
                    event
                        .payload
                        .get("exit_code")
                        .and_then(serde_json::Value::as_i64)
                })
                .collect::<Vec<_>>();
            if runs.is_empty() {
                return Err(Error::input(
                    "verification gate failed: no real command/test exit code was recorded",
                ));
            }
            if runs.iter().any(|code| *code != 0) {
                return Err(Error::input(
                    "verification gate failed: at least one reported command/test exited non-zero",
                ));
            }
            PhaseOutcome {
                status: "completed".to_owned(),
                summary: format!("{} verification command(s) passed.", runs.len()),
                evidence: format!("exit codes: {runs:?}"),
            }
        }
        "score" => PhaseOutcome {
            status: "completed".to_owned(),
            summary: "Scoring stage finalized; see the session score panel.".to_owned(),
            evidence: "Score can be generated by the observer or repolish_score tool.".to_owned(),
        },
        _ => PhaseOutcome {
            status: "completed".to_owned(),
            summary: format!("Phase {phase} completed."),
            evidence: "phase finished by compute harness".to_owned(),
        },
    };
    if !generated.is_empty() {
        let _ = store.add_event(
            session_id,
            "workflow",
            "repolish-workflow",
            &format!("Generated phase artifacts: {}", generated.join(", ")),
            Some(&format!("phase={phase}")),
            serde_json::json!({"phase": phase, "files": generated}),
        );
    }
    let _ = sync_workspace(store, session_id);
    Ok(outcome)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReleaseOutput {
    pub id: String,
    pub name: String,
    pub path: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub session_id: Option<String>,
    pub source: String,
    pub created_at: i64,
}

/// Discover release ZIPs from stored artifacts and the releases directory.
pub fn list_release_outputs(store: &Store) -> Result<Vec<ReleaseOutput>> {
    let artifacts = store.list_artifacts_by_kind("release_zip", 500)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut outputs: Vec<ReleaseOutput> = Vec::new();
    let releases_dir = store.root().join("releases");
    let mut disk_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(&releases_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|part| part.to_str()) else {
                continue;
            };
            if path.is_file() && name.to_ascii_lowercase().ends_with(".zip") {
                disk_paths.insert(name.to_owned(), path);
            }
        }
    }
    for artifact in &artifacts {
        let sha256 = hex::encode(sha2::Sha256::digest(&artifact.content));
        let path = disk_paths
            .get(&artifact.name)
            .map(|path| path.to_string_lossy().into_owned());
        seen.insert((artifact.name.clone(), artifact.size as u64));
        outputs.push(ReleaseOutput {
            id: artifact.id.clone(),
            name: artifact.name.clone(),
            path,
            size: artifact.size as u64,
            sha256,
            session_id: Some(artifact.session_id.clone()),
            source: "artifact".to_owned(),
            created_at: artifact.created_at,
        });
    }
    for (name, path) in disk_paths {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let size = bytes.len() as u64;
        if seen.contains(&(name.clone(), size)) {
            continue;
        }
        let modified = fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        outputs.push(ReleaseOutput {
            id: name.clone(),
            name: name.clone(),
            path: Some(path.to_string_lossy().into_owned()),
            size,
            sha256: hex::encode(sha2::Sha256::digest(&bytes)),
            session_id: None,
            source: "releases_dir".to_owned(),
            created_at: modified,
        });
    }
    outputs.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(outputs)
}

pub const RELEASE_MD_ALLOWLIST: &[&str] = &[
    "README.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
];

pub const RELEASE_GITHUB_TEMPLATES: &[&str] = &[
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/feature_request.md",
    ".github/pull_request_template.md",
];

fn is_release_file(relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    if lower.ends_with(".json") || lower.ends_with(".jsonc") {
        return false;
    }
    if relative == ".gitignore" || relative == "MANIFEST.sha256" || relative.starts_with("docs/") {
        return false;
    }
    if relative.starts_with(".github/") {
        return RELEASE_GITHUB_TEMPLATES.contains(&relative);
    }
    if relative.split('/').any(|part| {
        matches!(
            part,
            ".opencode"
                | ".claude"
                | ".codex"
                | ".agents"
                | ".repocheck"
                | ".repolish"
                | ".git"
                | "target"
                | "implement"
                | "node_modules"
        )
    }) {
        return false;
    }
    if lower.ends_with(".md") && !RELEASE_MD_ALLOWLIST.contains(&relative) {
        return false;
    }
    if (lower.ends_with(".html") || lower.ends_with(".svg")) && !relative.starts_with("diagrams/") {
        return false;
    }
    true
}

/// Build the cleaned release ZIP.
pub fn build_release_zip(
    store: &Store,
    session_id: &str,
    flags: &WorkflowFlags,
    output: Option<&Path>,
) -> Result<ReleaseSummary> {
    let session = store.get_session(session_id)?;
    let workspace = PathBuf::from(&session.workspace_path);
    if !workspace.is_dir() {
        return Err(Error::input("session workspace is missing"));
    }
    ensure_baseline_docs(&workspace)?;
    if flags.has_tool("diagram-design") {
        ensure_architecture_diagram(&workspace)?;
    }
    if flags.has_tool("repo-audit") {
        ensure_repo_audit_doc(store, &workspace)?;
    }

    let display_name = project_name(&workspace);
    let mut files = Vec::<(String, Vec<u8>)>::new();
    for (relative, path) in walk_release_files(&workspace)? {
        if !is_release_file(&relative) {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > 16 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let binary = bytes.iter().take(8192).any(|byte| *byte == 0);
        let bytes = if binary {
            if !relative.starts_with("diagrams/") {
                continue;
            }
            bytes
        } else {
            let text = String::from_utf8_lossy(&bytes);
            if contains_secret(&text) {
                continue;
            }
            sanitize_release_text(&text, &session, &display_name, store.root()).into_bytes()
        };
        files.push((relative, bytes));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let zip_path = if let Some(output) = output {
        output.to_path_buf()
    } else {
        let releases = store.root().join("releases");
        fs::create_dir_all(&releases)?;
        let name = project_name(&workspace)
            .to_ascii_lowercase()
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_owned();
        let slug = if name.is_empty() {
            "project".to_owned()
        } else {
            name
        };
        releases.join(format!("{slug}-release.zip"))
    };
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp_path = zip_path.with_extension(format!("zip.tmp-{}", process_id()));
    let file = fs::File::create(&temp_path)?;
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (path, bytes) in &files {
        zip.start_file(path, options)
            .map_err(|error| Error::Storage(std::io::Error::other(error.to_string())))?;
        zip.write_all(bytes)?;
    }
    zip.finish()
        .map_err(|error| Error::Storage(std::io::Error::other(error.to_string())))?;
    fs::rename(&temp_path, &zip_path)?;
    let zip_bytes = fs::read(&zip_path)?;
    let sha256 = hex::encode(Sha256::digest(&zip_bytes));
    let file_count = files.len();
    let artifact = store.save_artifact(
        session_id,
        "release_zip",
        zip_path
            .file_name()
            .and_then(|part| part.to_str())
            .unwrap_or("release.zip"),
        &zip_bytes,
    )?;
    let summary = ReleaseSummary {
        path: zip_path.to_string_lossy().into_owned(),
        size: zip_bytes.len() as u64,
        sha256,
        file_count,
        artifact_id: artifact.id,
    };
    let _ = store.add_event(
        session_id,
        "release",
        "repolish-workflow",
        "Release ZIP built",
        Some(&format!("{} ({} files, {} bytes)", summary.path, summary.file_count, summary.size)),
        serde_json::json!({"path": summary.path, "sha256": summary.sha256, "file_count": summary.file_count}),
    );
    Ok(summary)
}

fn process_id() -> u32 {
    std::process::id()
}

/// Safe text summary used in workflow errors.
pub fn redacted_error(error: &Error) -> String {
    redact_text(&error.to_string()).text
}

/// Check all required artifacts exist without mutating them.
pub fn validate_release_ready(
    store: &Store,
    session_id: &str,
    flags: &WorkflowFlags,
) -> Result<()> {
    let session = store.get_session(session_id)?;
    let workspace = PathBuf::from(&session.workspace_path);
    let required: BTreeSet<&str> = [
        "README.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "CONTRIBUTING.md",
    ]
    .into_iter()
    .collect();
    let missing = required
        .iter()
        .filter(|path| !workspace.join(path).is_file())
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(Error::input(format!(
            "release gate: missing documentation {}",
            missing.iter().map(|p| **p).collect::<Vec<_>>().join(", ")
        )));
    }
    if flags.has_tool("diagram-design") && !diagram_has_valid_file(&workspace) {
        return Err(Error::input(
            "release gate: diagram-design enabled but no valid diagram found",
        ));
    }
    if flags.has_tool("repo-audit") && !workspace.join("docs/REPO_AUDIT.md").is_file() {
        return Err(Error::input(
            "release gate: repo-audit enabled but docs/REPO_AUDIT.md is missing",
        ));
    }
    Ok(())
}
