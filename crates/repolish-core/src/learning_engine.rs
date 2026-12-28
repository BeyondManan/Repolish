//! Learning summary over persisted workflow outcomes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::store::Store;

pub const LEARNING_KERNEL_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseStat {
    pub phase: String,
    pub completed: usize,
    pub failed: usize,
    pub success_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessStat {
    pub harness: String,
    pub workflows: usize,
    pub completed: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningSummary {
    pub kernel: String,
    pub generated_at: i64,
    pub total_workflows: usize,
    pub phase_stats: Vec<PhaseStat>,
    pub harness_stats: Vec<HarnessStat>,
    pub recommendations: Vec<String>,
}

pub fn summarize_learning(store: &Store) -> Result<LearningSummary> {
    let outcomes = store.workflow_outcomes(2000)?;
    let workflows = store.list_workflows(None, 2000).unwrap_or_default();
    let mut by_phase: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut by_harness: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for outcome in &outcomes {
        let entry = by_phase.entry(outcome.phase.clone()).or_default();
        if outcome.status == "completed" {
            entry.0 += 1;
        } else if outcome.status == "failed" {
            entry.1 += 1;
        }
    }
    for run in &workflows {
        let entry = by_harness.entry(run.harness.clone()).or_default();
        entry.0 += 1;
        match run.status.as_str() {
            "completed" => entry.1 += 1,
            "failed" => entry.2 += 1,
            _ => {}
        }
    }
    let mut phase_stats: Vec<PhaseStat> = by_phase
        .into_iter()
        .map(|(phase, (completed, failed))| {
            let total = completed + failed;
            PhaseStat {
                phase,
                completed,
                failed,
                success_rate: if total == 0 {
                    1.0
                } else {
                    completed as f64 / total as f64
                },
            }
        })
        .collect();
    phase_stats.sort_by(|a, b| {
        a.success_rate
            .partial_cmp(&b.success_rate)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.phase.cmp(&b.phase))
    });
    let mut harness_stats: Vec<HarnessStat> = by_harness
        .into_iter()
        .map(|(harness, (workflows, completed, failed))| HarnessStat {
            harness,
            workflows,
            completed,
            failed,
        })
        .collect();
    harness_stats.sort_by(|a, b| a.harness.cmp(&b.harness));

    let mut recommendations = Vec::new();
    for stat in phase_stats.iter().filter(|item| item.failed > 0).take(3) {
        recommendations.push(format!(
            "Phase {} fails {:.0}% of recorded attempts ({} failed); inspect its last checkpoint errors before resuming.",
            stat.phase,
            (1.0 - stat.success_rate) * 100.0,
            stat.failed
        ));
    }
    for stat in harness_stats.iter().filter(|item| item.failed > 0) {
        recommendations.push(format!(
            "Harness {} has {} failed workflow(s); check provider/auth availability before routing new phases to it.",
            stat.harness, stat.failed
        ));
    }
    if recommendations.is_empty() {
        recommendations.push("No recorded phase failures; keep current routing.".to_owned());
    }
    Ok(LearningSummary {
        kernel: LEARNING_KERNEL_VERSION.to_owned(),
        generated_at: crate::store::now_epoch(),
        total_workflows: workflows.len(),
        phase_stats,
        harness_stats,
        recommendations,
    })
}
