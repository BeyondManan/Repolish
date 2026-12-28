#![forbid(unsafe_code)]

//! Curated built-in and declarative scoring plugins.
//!
//! Every score includes evidence and coverage. A plugin that lacks inputs
//! records `not_evaluated`; it never invents a perfect score.

use std::fs;
use std::path::{Component, Path, PathBuf};

use repolish_core::secret_util::secret_path;
use repolish_core::{
    BaselineFile, Change, Event, PluginResultRecord, Result, ScoreRun, Session, Store,
    contains_secret, is_ignored_dir, now_epoch, random_token,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: String,
    pub weight: f64,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub requires: Vec<String>,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Check {
    PathExists {
        label: String,
        paths: Vec<String>,
        points: f64,
    },
    PathAbsent {
        label: String,
        paths: Vec<String>,
        points: f64,
    },
    DirHasFiles {
        label: String,
        path: String,
        min_files: usize,
        points: f64,
    },
    SuffixPresent {
        label: String,
        suffixes: Vec<String>,
        min_count: usize,
        points: f64,
    },
    FileContains {
        label: String,
        path: String,
        needle: String,
        points: f64,
    },
    SecurityHygiene {
        label: String,
        points: f64,
    },
    VerificationOutcomes {
        label: String,
        points: f64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: String,
    pub weight: f64,
    pub description: String,
    pub source: String,
    pub checks: usize,
}

#[derive(Debug, Clone)]
struct CheckOutcome {
    label: String,
    applicable: bool,
    achieved: f64,
    possible: f64,
    evidence: String,
    passed: Option<bool>,
}

struct EvalContext<'a> {
    repo_path: &'a Path,
    workspace_path: &'a Path,
    baseline: &'a [BaselineFile],
    events: &'a [Event],
}

fn builtin_manifests() -> Vec<PluginManifest> {
    vec![
        PluginManifest {
            id: "security-hygiene".to_owned(),
            name: "Security & secret hygiene".to_owned(),
            version: "1.0.0".to_owned(),
            category: "security".to_owned(),
            weight: 0.25,
            description: "Checks for quarantined secret-bearing files and committed .env files."
                .to_owned(),
            requires: Vec::new(),
            checks: vec![
                Check::SecurityHygiene {
                    label: "No secret-bearing repository files".to_owned(),
                    points: 70.0,
                },
                Check::PathAbsent {
                    label: "No committed .env file".to_owned(),
                    paths: vec![".env".to_owned()],
                    points: 30.0,
                },
            ],
        },
        PluginManifest {
            id: "documentation".to_owned(),
            name: "Documentation quality".to_owned(),
            version: "1.0.0".to_owned(),
            category: "docs".to_owned(),
            weight: 0.15,
            description: "Checks README, license, contribution guidance and docs directory."
                .to_owned(),
            requires: Vec::new(),
            checks: vec![
                Check::PathExists {
                    label: "README is present".to_owned(),
                    paths: vec!["README.md".into(), "README".into(), "README.rst".into()],
                    points: 35.0,
                },
                Check::PathExists {
                    label: "License is present".to_owned(),
                    paths: vec!["LICENSE".into(), "LICENSE.md".into(), "COPYING".into()],
                    points: 15.0,
                },
                Check::PathExists {
                    label: "Contribution guidance is present".to_owned(),
                    paths: vec!["CONTRIBUTING.md".into(), "docs/CONTRIBUTING.md".into()],
                    points: 20.0,
                },
                Check::DirHasFiles {
                    label: "Docs directory contains files".to_owned(),
                    path: "docs".to_owned(),
                    min_files: 1,
                    points: 30.0,
                },
            ],
        },
        PluginManifest {
            id: "tests-ci".to_owned(),
            name: "Tests & CI".to_owned(),
            version: "1.0.0".to_owned(),
            category: "testing".to_owned(),
            weight: 0.20,
            description: "Checks test suites and continuous integration configuration.".to_owned(),
            requires: Vec::new(),
            checks: vec![
                Check::PathExists {
                    label: "Test directory is present".to_owned(),
                    paths: vec![
                        "tests".into(),
                        "test".into(),
                        "spec".into(),
                        "__tests__".into(),
                    ],
                    points: 30.0,
                },
                Check::SuffixPresent {
                    label: "Test files are present".to_owned(),
                    suffixes: vec![
                        "_test.rs".into(),
                        "_test.go".into(),
                        ".test.ts".into(),
                        ".test.tsx".into(),
                        ".test.js".into(),
                        ".spec.ts".into(),
                        "test_".into(),
                    ],
                    min_count: 1,
                    points: 35.0,
                },
                Check::PathExists {
                    label: "CI configuration is present".to_owned(),
                    paths: vec![
                        ".github/workflows".into(),
                        ".gitlab-ci.yml".into(),
                        ".circleci".into(),
                        "azure-pipelines.yml".into(),
                    ],
                    points: 35.0,
                },
            ],
        },
        PluginManifest {
            id: "dependency-hygiene".to_owned(),
            name: "Dependencies & manifests".to_owned(),
            version: "1.0.0".to_owned(),
            category: "dependencies".to_owned(),
            weight: 0.15,
            description: "Checks that dependency manifests and lockfiles exist.".to_owned(),
            requires: Vec::new(),
            checks: vec![
                Check::PathExists {
                    label: "A dependency manifest exists".to_owned(),
                    paths: vec![
                        "package.json".into(),
                        "Cargo.toml".into(),
                        "pyproject.toml".into(),
                        "go.mod".into(),
                        "requirements.txt".into(),
                    ],
                    points: 45.0,
                },
                Check::PathExists {
                    label: "A lockfile exists".to_owned(),
                    paths: vec![
                        "package-lock.json".into(),
                        "yarn.lock".into(),
                        "pnpm-lock.yaml".into(),
                        "Cargo.lock".into(),
                        "poetry.lock".into(),
                        "uv.lock".into(),
                        "go.sum".into(),
                    ],
                    points: 55.0,
                },
            ],
        },
        PluginManifest {
            id: "git-hygiene".to_owned(),
            name: "Git hygiene".to_owned(),
            version: "1.0.0".to_owned(),
            category: "git".to_owned(),
            weight: 0.10,
            description: "Checks git metadata hygiene. Not evaluated outside a git repository."
                .to_owned(),
            requires: vec![".git".to_owned()],
            checks: vec![
                Check::PathExists {
                    label: ".gitignore is present".to_owned(),
                    paths: vec![".gitignore".into()],
                    points: 60.0,
                },
                Check::PathExists {
                    label: ".editorconfig is present".to_owned(),
                    paths: vec![".editorconfig".into()],
                    points: 40.0,
                },
            ],
        },
        PluginManifest {
            id: "verification-outcomes".to_owned(),
            name: "Verification outcomes".to_owned(),
            version: "1.0.0".to_owned(),
            category: "verification".to_owned(),
            weight: 0.15,
            description:
                "Scores harness-reported command and test outcomes. Not evaluated without reports."
                    .to_owned(),
            requires: Vec::new(),
            checks: vec![Check::VerificationOutcomes {
                label: "Reported commands and tests pass".to_owned(),
                points: 100.0,
            }],
        },
    ]
}

fn count_repository_secret_files(root: &Path) -> usize {
    let mut count = 0;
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
                if !is_ignored_dir(name) {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .ok()
                .and_then(|p| p.to_str())
                .unwrap_or(name)
                .replace('\\', "/");
            if secret_path(&relative) {
                count += 1;
                continue;
            }
            if let Ok(bytes) = fs::read(&path)
                && !bytes.iter().take(8192).any(|byte| *byte == 0)
                && contains_secret(&String::from_utf8_lossy(&bytes))
            {
                count += 1;
            }
        }
    }
    count
}

fn safe_join(root: &Path, relative: &str) -> Option<PathBuf> {
    let path = Path::new(relative);
    if path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return None;
    }
    let joined = root.join(path);
    if joined.exists() {
        let root_canonical = fs::canonicalize(root).ok()?;
        let resolved = fs::canonicalize(&joined).ok()?;
        if !resolved.starts_with(&root_canonical) {
            return None;
        }
        Some(resolved)
    } else {
        Some(joined)
    }
}

fn evaluate_check(check: &Check, ctx: &EvalContext<'_>, root: &Path) -> CheckOutcome {
    match check {
        Check::PathExists {
            label,
            paths,
            points,
        } => {
            let found = paths
                .iter()
                .filter_map(|path| safe_join(root, path))
                .find(|path| path.exists());
            CheckOutcome {
                label: label.clone(),
                applicable: true,
                achieved: if found.is_some() { *points } else { 0.0 },
                possible: *points,
                evidence: match &found {
                    Some(path) => format!("Found {}.", path.display()),
                    None => format!("None of {:?} exists.", paths),
                },
                passed: Some(found.is_some()),
            }
        }
        Check::PathAbsent {
            label,
            paths,
            points,
        } => {
            let found = paths
                .iter()
                .filter_map(|path| safe_join(root, path))
                .find(|path| path.exists());
            CheckOutcome {
                label: label.clone(),
                applicable: true,
                achieved: if found.is_none() { *points } else { 0.0 },
                possible: *points,
                evidence: match &found {
                    Some(path) => format!("Found {}.", path.display()),
                    None => "No forbidden path exists.".to_owned(),
                },
                passed: Some(found.is_none()),
            }
        }
        Check::DirHasFiles {
            label,
            path,
            min_files,
            points,
        } => {
            let count = safe_join(root, path)
                .and_then(|dir| fs::read_dir(dir).ok())
                .map(|entries| {
                    entries
                        .flatten()
                        .filter(|entry| entry.path().is_file())
                        .count()
                })
                .unwrap_or(0);
            CheckOutcome {
                label: label.clone(),
                applicable: true,
                achieved: if count >= *min_files { *points } else { 0.0 },
                possible: *points,
                evidence: format!("{count} file(s) found in {path}; required {min_files}."),
                passed: Some(count >= *min_files),
            }
        }
        Check::SuffixPresent {
            label,
            suffixes,
            min_count,
            points,
        } => {
            let count = ctx
                .baseline
                .iter()
                .filter(|file| {
                    let lower = file.path.to_ascii_lowercase();
                    suffixes
                        .iter()
                        .any(|suffix| lower.ends_with(&suffix.to_ascii_lowercase()))
                })
                .count();
            CheckOutcome {
                label: label.clone(),
                applicable: true,
                achieved: if count >= *min_count { *points } else { 0.0 },
                possible: *points,
                evidence: format!("{count} matching file(s) found; required {min_count}."),
                passed: Some(count >= *min_count),
            }
        }
        Check::FileContains {
            label,
            path,
            needle,
            points,
        } => {
            let found = safe_join(root, path)
                .and_then(|file| fs::read_to_string(file).ok())
                .is_some_and(|text| text.contains(needle));
            CheckOutcome {
                label: label.clone(),
                applicable: true,
                achieved: if found { *points } else { 0.0 },
                possible: *points,
                evidence: if found {
                    format!("{path} contains the expected text.")
                } else {
                    format!("{path} is missing or does not contain the expected text.")
                },
                passed: Some(found),
            }
        }
        Check::SecurityHygiene { label, points } => {
            let baseline_secrets = ctx.baseline.iter().filter(|file| file.secret).count();
            let repo_secrets = count_repository_secret_files(ctx.repo_path);
            let secrets = baseline_secrets.max(repo_secrets);
            let achieved = if secrets == 0 {
                *points
            } else {
                *points * (0.0_f64).max(1.0 - secrets as f64 * 0.25)
            };
            CheckOutcome {
                label: label.clone(),
                applicable: true,
                achieved,
                possible: *points,
                evidence: format!(
                    "{secrets} secret-bearing file(s) detected in the repository ({repo_secrets} in repository scan, {baseline_secrets} in session baseline of {} files).",
                    ctx.baseline.len()
                ),
                passed: Some(secrets == 0),
            }
        }
        Check::VerificationOutcomes { label, points } => {
            let outcomes: Vec<bool> = ctx
                .events
                .iter()
                .filter(|event| event.kind == "test" || event.kind == "command")
                .filter_map(|event| {
                    event
                        .payload
                        .get("exit_code")
                        .and_then(Value::as_i64)
                        .map(|code| code == 0)
                })
                .collect();
            if outcomes.is_empty() {
                CheckOutcome {
                    label: label.clone(),
                    applicable: false,
                    achieved: 0.0,
                    possible: *points,
                    evidence: "No command or test outcomes were reported by the harness."
                        .to_owned(),
                    passed: None,
                }
            } else {
                let passed = outcomes.iter().filter(|ok| **ok).count();
                let ratio = passed as f64 / outcomes.len() as f64;
                CheckOutcome {
                    label: label.clone(),
                    applicable: true,
                    achieved: *points * ratio,
                    possible: *points,
                    evidence: format!(
                        "{passed}/{} reported command/test outcome(s) passed.",
                        outcomes.len()
                    ),
                    passed: Some(passed == outcomes.len()),
                }
            }
        }
    }
}

fn evaluate_manifest(
    manifest: &PluginManifest,
    ctx: &EvalContext<'_>,
    source: &str,
) -> (PluginResultRecord, Option<f64>) {
    let root = if manifest.id == "git-hygiene" {
        ctx.repo_path
    } else {
        ctx.workspace_path
    };
    let required_ok = manifest.requires.iter().all(|path| {
        safe_join(root, path)
            .map(|resolved| resolved.exists())
            .unwrap_or(false)
    });
    if !required_ok {
        return (
            PluginResultRecord {
                plugin_id: manifest.id.clone(),
                plugin_name: manifest.name.clone(),
                version: manifest.version.clone(),
                category: manifest.category.clone(),
                weight: manifest.weight,
                score: None,
                coverage: 0.0,
                status: "not_evaluated".to_owned(),
                evidence: vec![format!(
                    "Required inputs are missing: {}.",
                    manifest.requires.join(", ")
                )],
                details: json!({"source": source, "checks": []}),
            },
            None,
        );
    }

    let outcomes: Vec<CheckOutcome> = manifest
        .checks
        .iter()
        .map(|check| evaluate_check(check, ctx, root))
        .collect();
    let applicable: Vec<&CheckOutcome> = outcomes.iter().filter(|item| item.applicable).collect();
    let possible: f64 = applicable.iter().map(|item| item.possible).sum();
    let achieved: f64 = applicable.iter().map(|item| item.achieved).sum();
    let all_possible: f64 = outcomes.iter().map(|item| item.possible).sum();
    let score = if possible > 0.0 {
        Some((achieved / possible * 100.0).clamp(0.0, 100.0))
    } else {
        None
    };
    let coverage = if all_possible > 0.0 {
        (possible / all_possible).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let status = if score.is_some() {
        "evaluated"
    } else {
        "not_evaluated"
    }
    .to_owned();
    let evidence = outcomes
        .iter()
        .map(|item| item.evidence.clone())
        .collect::<Vec<_>>();
    let details = json!({
        "source": source,
        "checks": outcomes.iter().map(|item| json!({
            "label": item.label,
            "applicable": item.applicable,
            "passed": item.passed,
            "achieved": item.achieved,
            "possible": item.possible,
            "evidence": item.evidence,
        })).collect::<Vec<_>>()
    });
    (
        PluginResultRecord {
            plugin_id: manifest.id.clone(),
            plugin_name: manifest.name.clone(),
            version: manifest.version.clone(),
            category: manifest.category.clone(),
            weight: manifest.weight,
            score,
            coverage,
            status,
            evidence,
            details,
        },
        score,
    )
}

fn load_plugins(store: &Store, repo_path: &Path) -> Vec<(PluginManifest, String)> {
    let mut plugins = builtin_manifests()
        .into_iter()
        .map(|manifest| (manifest, "builtin".to_owned()))
        .collect::<Vec<_>>();
    let mut seen = plugins
        .iter()
        .map(|(manifest, _)| manifest.id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let dirs = [
        (store.plugins_dir(), "global"),
        (repo_path.join(".repolish").join("plugins"), "project"),
    ];
    for (dir, source) in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths = entries
            .flatten()
            .map(|entry| entry.path())
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|part| part.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<PluginManifest>(&text) else {
                continue;
            };
            if manifest.id.trim().is_empty()
                || manifest.checks.is_empty()
                || manifest.weight <= 0.0
                || !manifest.weight.is_finite()
                || manifest.id.len() > 80
                || seen.contains(&manifest.id)
            {
                continue;
            }
            seen.insert(manifest.id.clone());
            plugins.push((manifest, format!("{source}:{}", path.display())));
        }
    }
    plugins
}

/// List all active plugin definitions (built-in, global, project-local).
pub fn list_plugins(store: &Store, repo_path: Option<&Path>) -> Vec<PluginInfo> {
    let fallback = store.root().to_path_buf();
    let repo = repo_path.unwrap_or(&fallback);
    load_plugins(store, repo)
        .into_iter()
        .map(|(manifest, source)| PluginInfo {
            id: manifest.id,
            name: manifest.name,
            version: manifest.version,
            category: manifest.category,
            weight: manifest.weight,
            description: manifest.description,
            source,
            checks: manifest.checks.len(),
        })
        .collect()
}

/// Evaluate all plugins for a session, persist provenance and update its score.
pub fn run_scoring(store: &Store, session_id: &str) -> Result<ScoreRun> {
    let session = store.get_session(session_id)?;
    let baseline = store.list_baseline(session_id)?;
    let events = store.list_events(session_id, 0, 5000)?;
    let repo_path = PathBuf::from(&session.repo_path);
    let workspace_path = PathBuf::from(&session.workspace_path);
    let ctx = EvalContext {
        repo_path: &repo_path,
        workspace_path: &workspace_path,
        baseline: &baseline,
        events: &events,
    };
    let plugins = load_plugins(store, &repo_path);
    let total_weight: f64 = plugins.iter().map(|(manifest, _)| manifest.weight).sum();
    let mut records = Vec::new();
    let mut weighted_score = 0.0;
    let mut evaluated_weight = 0.0;
    for (manifest, source) in &plugins {
        let (record, score) = evaluate_manifest(manifest, &ctx, source);
        if let Some(score) = score {
            weighted_score += score * manifest.weight;
            evaluated_weight += manifest.weight;
        }
        records.push(record);
    }
    let overall_score = if evaluated_weight > 0.0 {
        Some(weighted_score / evaluated_weight)
    } else {
        None
    };
    let coverage = if total_weight > 0.0 {
        evaluated_weight / total_weight
    } else {
        0.0
    };
    let run_id = random_token("score");
    store.save_score_run(session_id, &run_id, overall_score, coverage, &records)?;
    let title = match overall_score {
        Some(score) => format!("Score {:.0}/100 · {:.0}% coverage", score, coverage * 100.0),
        None => "Scoring produced no evaluated plugins".to_owned(),
    };
    store.add_event(
        session_id,
        "score",
        "repolish",
        &title,
        Some(&format!(
            "{} plugin(s): {} evaluated, {} not evaluated.",
            records.len(),
            records
                .iter()
                .filter(|item| item.status == "evaluated")
                .count(),
            records
                .iter()
                .filter(|item| item.status != "evaluated")
                .count(),
        )),
        json!({"score": overall_score, "coverage": coverage, "run_id": run_id}),
    )?;
    let run = ScoreRun {
        id: run_id,
        session_id: session_id.to_owned(),
        created_at: now_epoch(),
        overall_score,
        coverage,
        results: records,
    };
    Ok(run)
}

/// Score a session for MCP/report consumers without duplicating logic.
pub fn score_summary(run: &ScoreRun) -> Value {
    json!({
        "run_id": run.id,
        "session_id": run.session_id,
        "created_at": run.created_at,
        "score": run.overall_score,
        "coverage": run.coverage,
        "plugins": run.results,
    })
}

/// Helper used by tests and diagnostics.
pub fn session_evidence_summary(session: &Session, changes: &[Change]) -> Value {
    json!({
        "session_id": session.id,
        "repo": session.repo_path,
        "harness": session.harness,
        "mode": session.mode.as_str(),
        "changes": changes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_plugins_cover_expected_categories() {
        let plugins = builtin_manifests();
        assert!(plugins.len() >= 5);
        assert!(plugins.iter().any(|plugin| plugin.id == "security-hygiene"));
        assert!(
            plugins
                .iter()
                .any(|plugin| plugin.id == "verification-outcomes")
        );
    }
}
