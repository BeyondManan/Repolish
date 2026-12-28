//! First-party security scan kernel (clean-room heuristics).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::secrets::{matching_rules, redact_text};
use crate::store::now_epoch;
use crate::workspace_sync::is_ignored_dir;

pub const SECURITY_KERNEL_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub rule: String,
    pub severity: String,
    pub path: String,
    pub line: usize,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub kernel: String,
    pub generated_at: i64,
    pub root: String,
    pub files_scanned: usize,
    pub findings: Vec<SecurityFinding>,
    pub score: f64,
    pub coverage: f64,
}

fn collect(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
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
                if !is_ignored_dir(name) && name != ".repolish" {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() || meta.len() > 512 * 1024 {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root)
                && let Ok(bytes) = fs::read(&path)
                && !bytes.iter().take(8192).any(|byte| *byte == 0)
            {
                out.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn severity_weight(severity: &str) -> f64 {
    match severity {
        "critical" => 25.0,
        "high" => 12.0,
        "medium" => 5.0,
        _ => 2.0,
    }
}

fn snippet(line: &str) -> String {
    let redacted = redact_text(line).text;
    redacted.chars().take(180).collect()
}

/// Scan a workspace/project tree for secret patterns and dangerous constructs.
pub fn scan_security(root: &Path) -> Result<SecurityReport> {
    let files = collect(root);
    let mut findings: Vec<SecurityFinding> = Vec::new();
    for (relative, path) in &files {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let lower_path = relative.to_ascii_lowercase();
        for (index, line) in text.lines().enumerate() {
            let line_no = index + 1;
            for rule in matching_rules(line) {
                findings.push(SecurityFinding {
                    rule: format!("secret:{rule}"),
                    severity: "critical".to_owned(),
                    path: relative.clone(),
                    line: line_no,
                    evidence: snippet(line),
                });
            }
            let lower = line.to_ascii_lowercase();
            let checks: Vec<(&str, &str, bool)> = vec![
                (
                    "dangerous-exec",
                    "high",
                    lower.contains("eval(") || lower.contains("exec("),
                ),
                (
                    "shell-true",
                    "high",
                    lower.contains("shell=true") || lower.contains("shell = true"),
                ),
                (
                    "os-system",
                    "high",
                    lower.contains("os.system") || lower.contains("popen("),
                ),
                (
                    "pipe-to-shell",
                    "critical",
                    (lower.contains("curl") || lower.contains("wget"))
                        && (lower.contains("| sh")
                            || lower.contains("|sh")
                            || lower.contains("| bash")),
                ),
                ("sudo-command", "medium", lower.contains("sudo ")),
                (
                    "recursive-delete",
                    "high",
                    lower.contains("rm -rf") || lower.contains("rm -fr"),
                ),
                (
                    "permissive-chmod",
                    "medium",
                    lower.contains("chmod 777")
                        || lower.contains("chmod 666")
                        || lower.contains("chmod a+rwx"),
                ),
                (
                    "unsafe-rust",
                    "medium",
                    lower_path.ends_with(".rs")
                        && (line.contains("unsafe {") || line.contains("unsafe fn")),
                ),
                (
                    "tls-verify-disabled",
                    "high",
                    lower.contains("verify=false")
                        || lower.contains("insecure=true")
                        || lower.contains("rejectunauthorized: false"),
                ),
                (
                    "cors-wildcard",
                    "medium",
                    lower.contains("access-control-allow-origin") && line.contains('*'),
                ),
            ];
            for (rule, severity, hit) in checks {
                if hit {
                    findings.push(SecurityFinding {
                        rule: rule.to_owned(),
                        severity: severity.to_owned(),
                        path: relative.clone(),
                        line: line_no,
                        evidence: snippet(line),
                    });
                }
            }
        }
    }
    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });
    findings.dedup_by(|a, b| a.rule == b.rule && a.path == b.path && a.line == b.line);
    let deduction: f64 = findings.iter().map(|f| severity_weight(&f.severity)).sum();
    let score = (100.0 - deduction).clamp(0.0, 100.0);
    Ok(SecurityReport {
        kernel: SECURITY_KERNEL_VERSION.to_owned(),
        generated_at: now_epoch(),
        root: root.to_string_lossy().into_owned(),
        files_scanned: files.len(),
        findings,
        score: (score * 10.0).round() / 10.0,
        coverage: if files.is_empty() { 0.0 } else { 1.0 },
    })
}
