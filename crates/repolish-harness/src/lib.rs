#![forbid(unsafe_code)]

//! Generic harness protocol with OpenCode-first project-local integration.
//!
//! Installation only writes inside the project directory. Every change is
//! previewable, backed up and idempotent; existing config is merged with a diff.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use repolish_core::{Result, generic_prompt, render_command_markdown, render_skill_markdown};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use similar::TextDiff;

const MANAGED_MARKER: &str = "repolish-managed";
const BLOCK_START: &str = "<!-- repolish:playbook:start -->";
const BLOCK_END: &str = "<!-- repolish:playbook:end -->";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    OpenCode,
    Codex,
    Claude,
}

impl HarnessKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "opencode" | "open-code" => Some(Self::OpenCode),
            "codex" => Some(Self::Codex),
            "claude" | "claude-code" => Some(Self::Claude),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenCode => "opencode",
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }

    pub fn binary(self) -> &'static str {
        match self {
            Self::OpenCode => "opencode",
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessStatus {
    pub id: String,
    pub name: String,
    pub binary: String,
    pub available: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub integration: String,
}

pub fn find_binary(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn detect_statuses() -> Vec<HarnessStatus> {
    [
        (
            HarnessKind::OpenCode,
            "OpenCode",
            "Project-local commands, skill and MCP auto-attach config",
        ),
        (
            HarnessKind::Codex,
            "Codex",
            "Project-local AGENTS.md playbook and CLI/MCP protocol",
        ),
        (
            HarnessKind::Claude,
            "Claude Code",
            "Project-local commands, skill, .mcp.json and CLAUDE.md playbook",
        ),
    ]
    .into_iter()
    .map(|(kind, name, integration)| {
        let found = find_binary(kind.binary());
        let version = found.as_ref().and_then(|path| {
            Command::new(path)
                .arg("--version")
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
                .filter(|text| !text.is_empty())
        });
        HarnessStatus {
            id: kind.as_str().to_owned(),
            name: name.to_owned(),
            binary: kind.binary().to_owned(),
            available: found.is_some(),
            path: found.map(|path| path.to_string_lossy().into_owned()),
            version,
            integration: integration.to_owned(),
        }
    })
    .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedFile {
    pub path: String,
    pub action: String,
    pub diff: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub marker: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallPlan {
    pub harness: String,
    pub project_root: String,
    pub files: Vec<PlannedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallReport {
    pub harness: String,
    pub project_root: String,
    pub written: Vec<String>,
    pub unchanged: Vec<String>,
    pub backup_dir: Option<String>,
    pub files: Vec<PlannedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallReport {
    pub harness: String,
    pub project_root: String,
    pub dry_run: bool,
    pub removed: Vec<String>,
    pub updated: Vec<String>,
    pub skipped: Vec<String>,
    pub files: Vec<PlannedFile>,
}

fn normalize_rel(path: &str) -> Result<String> {
    let path = Path::new(path);
    if path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(repolish_core::Error::input(format!(
            "unsafe project path {path:?}"
        )));
    }
    Ok(path.to_string_lossy().replace('\\', "/"))
}

fn project_path(project: &Path, relative: &str) -> Result<PathBuf> {
    Ok(project.join(normalize_rel(relative)?))
}

fn unified_diff(path: &str, before: Option<&str>, after: Option<&str>) -> String {
    let before = before.unwrap_or("");
    let after = after.unwrap_or("");
    if before == after {
        return String::new();
    }
    let diff = TextDiff::from_lines(before, after);
    diff.unified_diff()
        .context_radius(3)
        .header(&format!("a/{path}"), &format!("b/{path}"))
        .to_string()
}

fn planned(path: &str, before: Option<String>, after: String, marker: bool) -> PlannedFile {
    let action = match &before {
        None => "create",
        Some(old) if *old == after => "unchanged",
        Some(_) => "update",
    }
    .to_owned();
    let diff = unified_diff(path, before.as_deref(), Some(&after));
    PlannedFile {
        path: path.to_owned(),
        action,
        diff,
        before,
        after: Some(after),
        marker,
    }
}

fn read_optional(path: &Path) -> Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&fs::read(path)?).into_owned()))
}

/// Strip JSONC comments and trailing commas outside strings.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && ch == '/' && bytes[i + 1] as char == '/' {
            while i < bytes.len() && bytes[i] as char != '\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && ch == '/' && bytes[i + 1] as char == '*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] as char == '*' && bytes[i + 1] as char == '/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(ch);
        i += 1;
    }
    // Remove trailing commas outside strings.
    let chars: Vec<char> = out.chars().collect();
    let mut cleaned = String::with_capacity(out.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, ch) in chars.iter().enumerate() {
        if in_string {
            cleaned.push(*ch);
            if escaped {
                escaped = false;
            } else if *ch == '\\' {
                escaped = true;
            } else if *ch == '"' {
                in_string = false;
            }
            continue;
        }
        if *ch == '"' {
            in_string = true;
            cleaned.push(*ch);
            continue;
        }
        if *ch == ','
            && let Some(next) = chars[index + 1..].iter().find(|c| !c.is_whitespace())
            && (*next == '}' || *next == ']')
        {
            continue;
        }
        cleaned.push(*ch);
    }
    cleaned
}

fn opencode_config_path(project: &Path) -> PathBuf {
    let json = project.join("opencode.json");
    let jsonc = project.join("opencode.jsonc");
    if json.exists() {
        json
    } else if jsonc.exists() {
        jsonc
    } else {
        json
    }
}

fn merge_opencode_config(project: &Path, before: Option<&str>, binary: &str) -> Result<String> {
    let mut root: Value = match before {
        Some(text) => {
            let cleaned = strip_jsonc(text);
            serde_json::from_str(&cleaned).unwrap_or_else(|_| json!({}))
        }
        None => json!({}),
    };
    if !root.is_object() {
        root = json!({});
    }
    let object = root.as_object_mut().expect("object");
    let mcp = object.entry("mcp").or_insert_with(|| json!({}));
    if !mcp.is_object() {
        *mcp = json!({});
    }
    let servers = mcp
        .as_object_mut()
        .expect("object")
        .entry("servers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    servers.as_object_mut().expect("object").insert(
        "repolish".to_owned(),
        json!({
            "type": "local",
            "command": [binary, "mcp", "--project", ".", "--harness", "opencode"],
            "codemode": false,
            "disabled": false
        }),
    );
    let _ = project;
    Ok(format!("{}\n", serde_json::to_string_pretty(&root)?))
}

fn merge_block(existing: Option<&str>, block: &str) -> String {
    let existing = existing.unwrap_or("");
    let full = format!("{BLOCK_START}\n{block}\n{BLOCK_END}");
    if let (Some(start), Some(end)) = (existing.find(BLOCK_START), existing.find(BLOCK_END)) {
        let end_index = end + BLOCK_END.len();
        format!("{}{}{}", &existing[..start], full, &existing[end_index..])
    } else if existing.trim().is_empty() {
        format!("{full}\n")
    } else {
        format!("{}\n\n{full}\n", existing.trim_end())
    }
}

fn remove_block(existing: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(BLOCK_START), existing.find(BLOCK_END)) {
        let mut out = String::new();
        out.push_str(existing[..start].trim_end());
        let tail = existing[end + BLOCK_END.len()..].trim_start_matches('\n');
        if !out.is_empty() && !tail.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(tail);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out
    } else {
        existing.to_owned()
    }
}

fn with_managed_marker(content: &str) -> String {
    // Markdown frontmatter must stay at byte 0 for OpenCode/Claude discovery.
    if let Some(rest) = content.strip_prefix("---\n")
        && let Some(end) = rest.find("\n---\n")
    {
        let split = 4 + end + 5;
        return format!(
            "{}<!-- {MANAGED_MARKER} -->\n{}",
            &content[..split],
            &content[split..]
        );
    }
    format!("<!-- {MANAGED_MARKER} -->\n{content}")
}

type PlannedEntry = (String, Option<String>, String, bool);

fn base_files(harness: HarnessKind, project: &Path, binary: &str) -> Result<Vec<PlannedEntry>> {
    let mut files: Vec<PlannedEntry> = Vec::new();
    match harness {
        HarnessKind::OpenCode => {
            let files_md = [
                (
                    ".opencode/skills/repolish-playbook/SKILL.md",
                    with_managed_marker(&render_skill_markdown()),
                ),
                (
                    ".opencode/commands/repolish-plan.md",
                    with_managed_marker(&render_command_markdown("plan")),
                ),
                (
                    ".opencode/commands/repolish-implement.md",
                    with_managed_marker(&render_command_markdown("implement")),
                ),
                (
                    ".opencode/commands/repolish-verify.md",
                    with_managed_marker(&render_command_markdown("verify")),
                ),
                (
                    ".opencode/commands/repolish-score.md",
                    with_managed_marker(&render_command_markdown("score")),
                ),
            ];
            for (path, content) in files_md {
                files.push((path.to_owned(), None, content, true));
            }
            let config = opencode_config_path(project);
            let relative = config
                .strip_prefix(project)
                .unwrap_or(&config)
                .to_string_lossy()
                .replace('\\', "/");
            let before = read_optional(&config)?;
            let after = merge_opencode_config(project, before.as_deref(), binary)?;
            files.push((relative, before, after, false));
        }
        HarnessKind::Codex => {
            let guide = format!(
                "<!-- {MANAGED_MARKER} -->\n# repolish playbook\n\n{}\n",
                generic_prompt()
            );
            files.push((
                ".repolish/harness/codex/playbook.md".to_owned(),
                None,
                guide.clone(),
                true,
            ));
            let before = read_optional(&project.join("AGENTS.md"))?;
            let after = merge_block(before.as_deref(), &generic_prompt());
            files.push(("AGENTS.md".to_owned(), before, after, false));
        }
        HarnessKind::Claude => {
            for (name, command) in [
                ("repolish-plan.md", "plan"),
                ("repolish-implement.md", "implement"),
                ("repolish-verify.md", "verify"),
                ("repolish-score.md", "score"),
            ] {
                files.push((
                    format!(".claude/commands/{name}"),
                    None,
                    with_managed_marker(&render_command_markdown(command)),
                    true,
                ));
            }
            files.push((
                ".claude/skills/repolish-playbook/SKILL.md".to_owned(),
                None,
                with_managed_marker(&render_skill_markdown()),
                true,
            ));
            let before = read_optional(&project.join("CLAUDE.md"))?;
            let after = merge_block(before.as_deref(), &generic_prompt());
            files.push(("CLAUDE.md".to_owned(), before, after, false));
            let mcp_path = project.join(".mcp.json");
            let before = read_optional(&mcp_path)?;
            let mut root: Value = before
                .as_deref()
                .and_then(|text| serde_json::from_str(&strip_jsonc(text)).ok())
                .unwrap_or_else(|| json!({}));
            if !root.is_object() {
                root = json!({});
            }
            let servers = root
                .as_object_mut()
                .expect("object")
                .entry("mcpServers")
                .or_insert_with(|| json!({}));
            if !servers.is_object() {
                *servers = json!({});
            }
            servers.as_object_mut().expect("object").insert(
                "repolish".to_owned(),
                json!({"command": binary, "args": ["mcp", "--project", "."]}),
            );
            files.push((
                ".mcp.json".to_owned(),
                before,
                format!("{}\n", serde_json::to_string_pretty(&root)?),
                false,
            ));
        }
    }
    Ok(files)
}

/// Compute the project-local install plan without writing anything.
pub fn plan_install(harness: HarnessKind, project: &Path, binary: &Path) -> Result<InstallPlan> {
    let project = repolish_core::canonical_project_path(project)?;
    let binary_str = binary.to_string_lossy().into_owned();
    let entries = base_files(harness, &project, &binary_str)?;
    let mut files = Vec::new();
    for (relative, explicit_before, after, marker) in entries {
        let before = match explicit_before {
            Some(value) => Some(value),
            None => read_optional(&project_path(&project, &relative)?)?,
        };
        files.push(planned(&relative, before, after, marker));
    }
    Ok(InstallPlan {
        harness: harness.as_str().to_owned(),
        project_root: project.to_string_lossy().into_owned(),
        files,
    })
}

/// Apply a plan, backing up modified files under `.repolish/backups/`.
pub fn apply_install(plan: &InstallPlan, backup: bool) -> Result<InstallReport> {
    let project = PathBuf::from(&plan.project_root);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let backup_dir = project
        .join(".repolish")
        .join("backups")
        .join(format!("{}-{timestamp}", plan.harness));
    let mut written = Vec::new();
    let mut unchanged = Vec::new();
    let mut used_backup = false;
    for file in &plan.files {
        let target = project_path(&project, &file.path)?;
        if file.action == "unchanged" {
            unchanged.push(file.path.clone());
            continue;
        }
        if backup && let Some(before) = &file.before {
            let backup_target = backup_dir.join(&file.path);
            if let Some(parent) = backup_target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&backup_target, before)?;
            used_backup = true;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Some(after) = &file.after {
            fs::write(&target, after)?;
            written.push(file.path.clone());
        }
    }
    Ok(InstallReport {
        harness: plan.harness.clone(),
        project_root: plan.project_root.clone(),
        written,
        unchanged,
        backup_dir: used_backup.then(|| backup_dir.to_string_lossy().into_owned()),
        files: plan.files.clone(),
    })
}

/// Remove only repolish-managed files/sections. Never touches global config.
pub fn uninstall(harness: HarnessKind, project: &Path, dry_run: bool) -> Result<UninstallReport> {
    let project = repolish_core::canonical_project_path(project)?;
    let mut files = Vec::new();
    let mut removed = Vec::new();
    let mut updated = Vec::new();
    let mut skipped = Vec::new();
    let mut remove_file = |relative: &str| -> Result<()> {
        let path = project_path(&project, relative)?;
        let Some(before) = read_optional(&path)? else {
            return Ok(());
        };
        if !before.contains(MANAGED_MARKER) {
            skipped.push(relative.to_owned());
            return Ok(());
        }
        files.push(planned(relative, Some(before), String::new(), true));
        if !dry_run {
            fs::remove_file(&path)?;
        }
        removed.push(relative.to_owned());
        Ok(())
    };
    match harness {
        HarnessKind::OpenCode => {
            for relative in [
                ".opencode/skills/repolish-playbook/SKILL.md",
                ".opencode/commands/repolish-plan.md",
                ".opencode/commands/repolish-implement.md",
                ".opencode/commands/repolish-verify.md",
                ".opencode/commands/repolish-score.md",
                ".opencode/plugins/repolish.js",
            ] {
                remove_file(relative)?;
            }
            let config = opencode_config_path(&project);
            if let Some(before) = read_optional(&config)? {
                let relative = config
                    .strip_prefix(&project)
                    .unwrap_or(&config)
                    .to_string_lossy()
                    .replace('\\', "/");
                let mut root: Value =
                    serde_json::from_str(&strip_jsonc(&before)).unwrap_or_else(|_| json!({}));
                let mut changed = false;
                if let Some(server) = root
                    .pointer_mut("/mcp/servers")
                    .and_then(Value::as_object_mut)
                    && server.remove("repolish").is_some()
                {
                    changed = true;
                }
                if changed {
                    let after = format!("{}\n", serde_json::to_string_pretty(&root)?);
                    files.push(planned(&relative, Some(before), after.clone(), false));
                    if !dry_run {
                        fs::write(&config, after)?;
                    }
                    updated.push(relative);
                }
            }
        }
        HarnessKind::Codex => {
            remove_file(".repolish/harness/codex/playbook.md")?;
            if let Some(before) = read_optional(&project.join("AGENTS.md"))? {
                let after = remove_block(&before);
                if after != before {
                    files.push(planned("AGENTS.md", Some(before), after.clone(), false));
                    if !dry_run {
                        fs::write(project.join("AGENTS.md"), after)?;
                    }
                    updated.push("AGENTS.md".to_owned());
                }
            }
        }
        HarnessKind::Claude => {
            for relative in [
                ".claude/commands/repolish-plan.md",
                ".claude/commands/repolish-implement.md",
                ".claude/commands/repolish-verify.md",
                ".claude/commands/repolish-score.md",
                ".claude/skills/repolish-playbook/SKILL.md",
            ] {
                remove_file(relative)?;
            }
            if let Some(before) = read_optional(&project.join("CLAUDE.md"))? {
                let after = remove_block(&before);
                if after != before {
                    files.push(planned("CLAUDE.md", Some(before), after.clone(), false));
                    if !dry_run {
                        fs::write(project.join("CLAUDE.md"), after)?;
                    }
                    updated.push("CLAUDE.md".to_owned());
                }
            }
            let mcp_path = project.join(".mcp.json");
            if let Some(before) = read_optional(&mcp_path)? {
                let mut root: Value =
                    serde_json::from_str(&strip_jsonc(&before)).unwrap_or_else(|_| json!({}));
                let changed = root
                    .pointer_mut("/mcpServers")
                    .and_then(Value::as_object_mut)
                    .map(|servers| servers.remove("repolish").is_some())
                    .unwrap_or(false);
                if changed {
                    let after = format!("{}\n", serde_json::to_string_pretty(&root)?);
                    files.push(planned(".mcp.json", Some(before), after.clone(), false));
                    if !dry_run {
                        fs::write(&mcp_path, after)?;
                    }
                    updated.push(".mcp.json".to_owned());
                }
            }
        }
    }
    Ok(UninstallReport {
        harness: harness.as_str().to_owned(),
        project_root: project.to_string_lossy().into_owned(),
        dry_run,
        removed,
        updated,
        skipped,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_jsonc_comments_and_trailing_commas() {
        let input = "{\n // comment\n \"a\": 1,\n /* block */ \"b\": [1,2,],\n}\n";
        let parsed: Value = serde_json::from_str(&strip_jsonc(input)).expect("jsonc");
        assert_eq!(parsed["a"], 1);
        assert_eq!(parsed["b"][1], 2);
    }

    #[test]
    fn managed_block_roundtrip() {
        let existing = "# My instructions\n\nKeep this.\n";
        let merged = merge_block(Some(existing), "playbook");
        assert!(merged.contains(BLOCK_START));
        assert!(merged.contains("Keep this."));
        let removed = remove_block(&merged);
        assert!(!removed.contains(BLOCK_START));
        assert!(removed.contains("Keep this."));
    }
}
