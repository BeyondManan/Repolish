//! Learning-informed harness routing (recommendation only; harness owns auth).

use serde::{Deserialize, Serialize};

use crate::learning_engine::LearningSummary;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessScore {
    pub harness: String,
    pub score: f64,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub task: String,
    pub recommended: String,
    pub available: Vec<String>,
    pub scores: Vec<HarnessScore>,
}

fn base_score(harness: &str) -> f64 {
    match harness {
        "opencode" => 50.0,
        "codex" => 45.0,
        "claude" => 45.0,
        _ => 30.0,
    }
}

pub fn route_task(
    task: &str,
    available: &[String],
    learning: Option<&LearningSummary>,
) -> RouteDecision {
    let lower = task.to_ascii_lowercase();
    let mut pool: Vec<String> = available
        .iter()
        .map(|item| item.trim().to_ascii_lowercase())
        .filter(|item| !item.is_empty())
        .collect();
    pool.sort();
    pool.dedup();
    if pool.is_empty() {
        pool.push("opencode".to_owned());
    }
    let mut scores: Vec<HarnessScore> = pool
        .iter()
        .map(|harness| HarnessScore {
            harness: harness.clone(),
            score: base_score(harness),
            reasons: vec![format!("base availability {harness}")],
        })
        .collect();
    let boost = |scores: &mut Vec<HarnessScore>, harness: &str, points: f64, reason: &str| {
        if let Some(entry) = scores.iter_mut().find(|item| item.harness == harness) {
            entry.score += points;
            entry.reasons.push(reason.to_owned());
        }
    };
    if lower.contains("refactor") || lower.contains("migrate") || lower.contains("rewrite") {
        boost(&mut scores, "opencode", 10.0, "general code transformation");
        boost(&mut scores, "codex", 8.0, "structured code change");
    }
    if lower.contains("test") || lower.contains("verify") || lower.contains("debug") {
        boost(&mut scores, "codex", 12.0, "verification-heavy task");
        boost(&mut scores, "opencode", 6.0, "tool-loop verification");
    }
    if lower.contains("diagram")
        || lower.contains("document")
        || lower.contains("audit")
        || lower.contains("explain")
    {
        boost(&mut scores, "claude", 12.0, "documentation/diagram task");
        boost(&mut scores, "opencode", 6.0, "documentation support");
    }
    if lower.contains("security") || lower.contains("performance") || lower.contains("benchmark") {
        boost(&mut scores, "claude", 8.0, "analysis-heavy task");
        boost(&mut scores, "codex", 8.0, "measurement-heavy task");
    }
    if let Some(summary) = learning {
        for stat in &summary.harness_stats {
            if stat.workflows == 0 {
                continue;
            }
            let rate = stat.completed as f64 / stat.workflows.max(1) as f64;
            let delta = (rate - 0.5) * 20.0;
            if let Some(entry) = scores.iter_mut().find(|item| item.harness == stat.harness) {
                entry.score += delta;
                entry.reasons.push(format!(
                    "learned success rate {:.0}% over {} workflow(s) ({delta:+.1})",
                    rate * 100.0,
                    stat.workflows
                ));
            }
        }
    }
    for entry in &mut scores {
        entry.score = (entry.score * 10.0).round() / 10.0;
        entry.reasons.sort();
        entry.reasons.dedup();
    }
    scores.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.harness.cmp(&b.harness))
    });
    RouteDecision {
        task: task.to_owned(),
        recommended: scores
            .first()
            .map(|item| item.harness.clone())
            .unwrap_or_else(|| "opencode".to_owned()),
        available: pool,
        scores,
    }
}
