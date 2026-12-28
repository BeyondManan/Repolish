//! First-party repository audit kernel (clean-room implementation).
//!
//! phi: G -> x, sigma tables -> dimension scores, geometric aggregation.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::Result;
use crate::ontology::AUDIT_WEIGHTS;
use crate::secret_util::secret_path;
use crate::secrets::contains_secret;
use crate::store::Store;
use crate::workspace_sync::is_ignored_dir;

pub const AUDIT_KERNEL_VERSION: &str = "2.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditProfile {
    Library,
    Cli,
    Service,
    Web,
}

impl AuditProfile {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "library" | "lib" => Some(Self::Library),
            "cli" => Some(Self::Cli),
            "service" | "server" | "api" => Some(Self::Service),
            "web" | "app" => Some(Self::Web),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Library => "library",
            Self::Cli => "cli",
            Self::Service => "service",
            Self::Web => "web",
        }
    }

    fn multipliers(self) -> [f64; 6] {
        // documentation, testing_ci, security, dependencies, structure, licensing
        match self {
            Self::Library => [1.0, 1.0, 1.1, 1.0, 1.1, 1.2],
            Self::Cli => [1.1, 1.2, 1.0, 1.1, 1.0, 1.0],
            Self::Service => [1.0, 1.1, 1.4, 1.2, 1.0, 1.0],
            Self::Web => [1.0, 1.0, 1.4, 1.2, 0.9, 1.0],
        }
    }

    fn weights(self) -> [f64; 6] {
        let mult = self.multipliers();
        let mut weights = [0.0; 6];
        for i in 0..6 {
            weights[i] = AUDIT_WEIGHTS[i] * mult[i];
        }
        let total: f64 = weights.iter().sum();
        let target: f64 = AUDIT_WEIGHTS.iter().sum();
        if total > 0.0 {
            for weight in &mut weights {
                *weight *= target / total;
            }
        }
        weights
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditDimension {
    pub id: String,
    pub name: String,
    pub weight: f64,
    pub score: f64,
    pub uncertainty: f64,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub kernel: String,
    pub session_id: String,
    pub profile: String,
    pub score: f64,
    pub coverage: f64,
    pub uncertainty: f64,
    pub file_count: usize,
    pub features: BTreeMap<String, f64>,
    pub dimensions: Vec<AuditDimension>,
}

#[derive(Debug, Clone, Default)]
struct Features {
    files: usize,
    text_files: usize,
    source_files: usize,
    test_files: usize,
    doc_files: usize,
    secret_files: usize,
    readme_bytes: usize,
    has_readme: bool,
    has_architecture: bool,
    has_setup: bool,
    has_security_doc: bool,
    has_contributing: bool,
    has_changelog: bool,
    has_license: bool,
    has_manifest: bool,
    has_lockfile: bool,
    has_ci: bool,
    has_gitignore: bool,
    top_modules: usize,
}

fn saturate(count: usize, tau: f64) -> f64 {
    1.0 - (-(count as f64) / tau.max(0.001)).exp()
}

fn ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        (numerator as f64 / denominator as f64).clamp(0.0, 1.0)
    }
}

fn presence(found: bool) -> f64 {
    if found { 1.0 } else { 0.0 }
}

fn walk(root: &Path) -> Vec<(String, PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if !is_ignored_dir(name)
                    && !matches!(
                        name,
                        ".repolish"
                            | ".opencode"
                            | ".claude"
                            | ".codex"
                            | ".agents"
                            | ".github"
                            | ".git"
                    )
                {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                let rel = rel.to_string_lossy().replace('\\', "/");
                if rel.starts_with("docs/diagrams/")
                    || rel.starts_with("diagrams/")
                    || rel == "docs/REPO_AUDIT.md"
                    || rel == "docs/repolish-audit.json"
                    || rel == "integrity-report.json"
                    || rel == "semantic-graph.json"
                {
                    continue;
                }
                out.push((rel, path, meta.len()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn extract(root: &Path) -> Features {
    let mut f = Features::default();
    let mut modules = std::collections::BTreeSet::new();
    for (relative, path, size) in walk(root) {
        f.files += 1;
        let top = relative.split('/').next().unwrap_or("");
        if relative.contains('/') {
            modules.insert(top.to_owned());
        }
        let lower = relative.to_ascii_lowercase();
        let binary = fs::read(&path)
            .map(|bytes| {
                let head = &bytes[..bytes.len().min(8192)];
                head.contains(&0)
            })
            .unwrap_or(false);
        if !binary {
            f.text_files += 1;
        }
        let is_source = lower.ends_with(".rs")
            || lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".py")
            || lower.ends_with(".go")
            || lower.ends_with(".java")
            || lower.ends_with(".rb")
            || lower.ends_with(".php")
            || lower.ends_with(".c")
            || lower.ends_with(".cpp")
            || lower.ends_with(".cs");
        if is_source {
            f.source_files += 1;
        }
        let is_test = lower.contains("test_")
            || lower.ends_with("_test.rs")
            || lower.ends_with("_test.go")
            || lower.contains("/tests/")
            || lower.contains("/test/")
            || lower.contains(".test.")
            || lower.contains(".spec.");
        if is_test {
            f.test_files += 1;
        }
        if lower.starts_with("docs/") || lower.ends_with(".md") {
            f.doc_files += 1;
        }
        if secret_path(&lower) {
            f.secret_files += 1;
        } else if !binary
            && size <= 256 * 1024
            && let Ok(bytes) = fs::read(&path)
            && contains_secret(&String::from_utf8_lossy(&bytes))
        {
            f.secret_files += 1;
        }
        match relative.as_str() {
            "README.md" | "README" | "README.rst" => {
                f.has_readme = true;
                f.readme_bytes = size as usize;
            }
            "ARCHITECTURE.md" => f.has_architecture = true,
            "docs/SETUP.md" => f.has_setup = true,
            "docs/SECURITY.md" | "SECURITY.md" => f.has_security_doc = true,
            "CONTRIBUTING.md" | "docs/CONTRIBUTING.md" => f.has_contributing = true,
            "docs/CHANGELOG.md" | "CHANGELOG.md" => f.has_changelog = true,
            "LICENSE" | "LICENSE.md" | "COPYING" => f.has_license = true,
            ".gitignore" => f.has_gitignore = true,
            _ => {}
        }
        if matches!(
            relative.as_str(),
            "Cargo.toml"
                | "package.json"
                | "pyproject.toml"
                | "requirements.txt"
                | "go.mod"
                | "pom.xml"
                | "build.gradle"
        ) {
            f.has_manifest = true;
        }
        if matches!(
            relative.as_str(),
            "Cargo.lock"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "poetry.lock"
                | "uv.lock"
                | "go.sum"
        ) {
            f.has_lockfile = true;
        }
        if relative.starts_with(".github/workflows")
            || relative == ".gitlab-ci.yml"
            || relative.starts_with(".circleci")
            || relative == "azure-pipelines.yml"
        {
            f.has_ci = true;
        }
    }
    f.top_modules = modules.len();
    f
}

fn dimension(
    id: &str,
    name: &str,
    weight: f64,
    score: f64,
    evidence: Vec<String>,
) -> AuditDimension {
    let evidence_terms: usize = evidence
        .iter()
        .map(|line| line.split_whitespace().count())
        .sum();
    let uncertainty = (26.0 - (evidence_terms as f64) * 0.35).clamp(3.0, 24.0);
    AuditDimension {
        id: id.to_owned(),
        name: name.to_owned(),
        weight,
        score: (score.clamp(0.0, 100.0) * 10.0).round() / 10.0,
        uncertainty: (uncertainty * 10.0).round() / 10.0,
        evidence,
    }
}

/// Evaluate the first-party audit kernel over a session workspace.
pub fn run_repository_audit(store: &Store, session_id: &str) -> Result<AuditReport> {
    run_repository_audit_with_profile(store, session_id, AuditProfile::Library)
}

pub fn run_repository_audit_with_profile(
    store: &Store,
    session_id: &str,
    profile: AuditProfile,
) -> Result<AuditReport> {
    let session = store.get_session(session_id)?;
    let workspace = PathBuf::from(&session.workspace_path);
    let repo = PathBuf::from(&session.repo_path);
    let evidence_root = if repo.is_dir() {
        repo.clone()
    } else {
        workspace.clone()
    };
    let f = extract(&workspace);
    let repo_f = if evidence_root != workspace {
        extract(&evidence_root)
    } else {
        extract(&workspace)
    };
    let secret_files = f.secret_files.max(repo_f.secret_files);

    let test_ratio = ratio(f.test_files, f.source_files.max(1));
    let doc_score = 100.0
        * (0.30 * presence(f.has_readme)
            + 0.20 * saturate(f.readme_bytes / 200, 3.0)
            + 0.20 * presence(f.has_architecture)
            + 0.10 * presence(f.has_setup)
            + 0.10 * presence(f.has_contributing)
            + 0.10 * saturate(f.doc_files, 4.0));
    let testing_score = 100.0
        * (0.45 * presence(f.test_files > 0)
            + 0.35 * saturate(f.test_files, 3.0)
            + 0.20 * presence(f.has_ci));
    let security_score = 100.0
        * ((1.0 - (secret_files as f64 * 0.35).min(1.0)) * 0.60
            + presence(f.has_gitignore) * 0.20
            + presence(f.has_security_doc) * 0.20);
    let dependency_score =
        100.0 * (0.55 * presence(f.has_manifest) + 0.45 * presence(f.has_lockfile));
    let structure_score = 100.0
        * (0.45 * saturate(f.source_files, 6.0)
            + 0.30 * saturate(f.top_modules, 3.0)
            + 0.25 * saturate(f.files, 12.0));
    let licensing_score = 100.0
        * (0.55 * presence(f.has_license)
            + 0.30 * presence(f.has_contributing)
            + 0.15 * presence(f.has_changelog));

    let weights = profile.weights();
    let dimensions = vec![
        dimension(
            "documentation",
            "Documentation",
            weights[0],
            doc_score,
            vec![
                format!("README present={} bytes={}", f.has_readme, f.readme_bytes),
                format!(
                    "architecture={} setup={} contributing={} changelog={}",
                    f.has_architecture, f.has_setup, f.has_contributing, f.has_changelog
                ),
                format!("doc files={}", f.doc_files),
            ],
        ),
        dimension(
            "testing_ci",
            "Testing & CI",
            weights[1],
            testing_score,
            vec![
                format!(
                    "test files={} source files={} ratio={test_ratio:.2}",
                    f.test_files, f.source_files
                ),
                format!("CI present={}", f.has_ci),
            ],
        ),
        dimension(
            "security",
            "Security hygiene",
            weights[2],
            security_score,
            vec![
                format!("secret-bearing files detected={secret_files}"),
                format!(
                    "gitignore={} security doc={}",
                    f.has_gitignore, f.has_security_doc
                ),
            ],
        ),
        dimension(
            "dependencies",
            "Dependencies",
            weights[3],
            dependency_score,
            vec![format!(
                "manifest={} lockfile={}",
                f.has_manifest, f.has_lockfile
            )],
        ),
        dimension(
            "structure",
            "Code structure",
            weights[4],
            structure_score,
            vec![format!(
                "source files={} top modules={} total files={}",
                f.source_files, f.top_modules, f.files
            )],
        ),
        dimension(
            "licensing_community",
            "Licensing & community",
            weights[5],
            licensing_score,
            vec![format!(
                "license={} contributing={} changelog={}",
                f.has_license, f.has_contributing, f.has_changelog
            )],
        ),
    ];

    let total_weight: f64 = dimensions.iter().map(|d| d.weight).sum();
    let log_sum: f64 = dimensions
        .iter()
        .map(|d| d.weight * (d.score.max(0.1) / 100.0).ln())
        .sum();
    let score = (log_sum / total_weight.max(f64::EPSILON)).exp() * 100.0;
    let coverage = total_weight / AUDIT_WEIGHTS.iter().sum::<f64>();
    let features = BTreeMap::from([
        ("files".to_owned(), f.files as f64),
        ("text_files".to_owned(), f.text_files as f64),
        ("source_files".to_owned(), f.source_files as f64),
        ("test_files".to_owned(), f.test_files as f64),
        ("doc_files".to_owned(), f.doc_files as f64),
        ("secret_files".to_owned(), secret_files as f64),
        ("readme_bytes".to_owned(), f.readme_bytes as f64),
        (
            "test_ratio".to_owned(),
            (test_ratio * 1000.0).round() / 1000.0,
        ),
    ]);
    let weighted_uncertainty: f64 = dimensions
        .iter()
        .map(|dim| dim.weight * dim.uncertainty)
        .sum::<f64>()
        / total_weight.max(f64::EPSILON);
    let report = AuditReport {
        kernel: AUDIT_KERNEL_VERSION.to_owned(),
        session_id: session_id.to_owned(),
        profile: profile.as_str().to_owned(),
        score: (score.clamp(0.0, 100.0) * 10.0).round() / 10.0,
        coverage: (coverage.clamp(0.0, 1.0) * 1000.0).round() / 1000.0,
        uncertainty: (weighted_uncertainty.clamp(0.0, 100.0) * 10.0).round() / 10.0,
        file_count: f.files,
        features,
        dimensions,
    };
    write_report(&workspace, &report)?;
    let record = crate::session::AuditRunRecord {
        id: crate::store::random_token("audit"),
        session_id: session_id.to_owned(),
        project_path: session.repo_path.clone(),
        profile: profile.as_str().to_owned(),
        score: report.score,
        coverage: report.coverage,
        uncertainty: report.uncertainty,
        report: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
        created_at: crate::store::now_epoch(),
    };
    let _ = store.save_audit_run(&record);
    store.add_event(
        session_id,
        "audit",
        "repolish-audit",
        &format!(
            "Repository audit {:.0}/100 · {:.0}% coverage",
            report.score,
            report.coverage * 100.0
        ),
        Some(&format!(
            "files={} dimensions={}",
            report.file_count,
            report.dimensions.len()
        )),
        json!({"score": report.score, "coverage": report.coverage, "kernel": report.kernel}),
    )?;
    Ok(report)
}

fn write_report(workspace: &Path, report: &AuditReport) -> Result<()> {
    let docs = workspace.join("docs");
    fs::create_dir_all(&docs)?;
    let mut md = String::new();
    md.push_str(&format!(
        "# Repository Audit\n\nFirst-party repolish audit kernel v{} (profile: {}).\n\n- Score: **{:.1}/100**\n- Coverage: **{:.0}%**\n- Uncertainty: **±{:.1}**\n- Files analyzed: {}\n\n",
        report.kernel,
        report.profile,
        report.score,
        report.coverage * 100.0,
        report.uncertainty,
        report.file_count
    ));
    md.push_str("| Dimension | Score | ± | Weight | Evidence |\n|---|---:|---:|---:|---|\n");
    for dim in &report.dimensions {
        md.push_str(&format!(
            "| {} | {:.1} | {:.1} | {:.2} | {} |\n",
            dim.name,
            dim.score,
            dim.uncertainty,
            dim.weight,
            dim.evidence.join("; ")
        ));
    }
    md.push_str("\n## Features\n\n");
    for (key, value) in &report.features {
        md.push_str(&format!("- `{key}` = {value}\n"));
    }
    fs::write(docs.join("REPO_AUDIT.md"), md)?;
    let json_text = serde_json::to_string_pretty(report)?;
    fs::write(docs.join("repolish-audit.json"), format!("{json_text}\n"))?;
    Ok(())
}
