//! Performance ledger summary over persisted verification runs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::store::Store;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfEntry {
    pub command: String,
    pub kind: String,
    pub count: usize,
    pub avg_ms: f64,
    pub latest_ms: u64,
    pub max_ms: u64,
    pub regression: bool,
}

pub fn summarize_performance(
    store: &Store,
    session_id: Option<&str>,
    project_path: Option<&str>,
) -> Result<Vec<PerfEntry>> {
    let runs = store.list_verification_runs(session_id, project_path, 1000)?;
    let mut groups: BTreeMap<String, Vec<crate::session::VerificationRunRecord>> = BTreeMap::new();
    for run in runs {
        groups.entry(run.command.clone()).or_default().push(run);
    }
    let mut out = Vec::new();
    for (command, mut records) in groups {
        records.sort_by_key(|item| std::cmp::Reverse(item.created_at));
        let count = records.len();
        let total: u64 = records.iter().map(|item| item.duration_ms).sum();
        let avg = if count == 0 {
            0.0
        } else {
            total as f64 / count as f64
        };
        let latest = records.first().map(|item| item.duration_ms).unwrap_or(0);
        let max_ms = records
            .iter()
            .map(|item| item.duration_ms)
            .max()
            .unwrap_or(0);
        let regression =
            count >= 2 && avg > 0.0 && (latest as f64) > avg * 1.2 && latest as f64 - avg > 250.0;
        out.push(PerfEntry {
            kind: records
                .first()
                .map(|item| item.kind.clone())
                .unwrap_or_default(),
            command,
            count,
            avg_ms: (avg * 10.0).round() / 10.0,
            latest_ms: latest,
            max_ms,
            regression,
        });
    }
    out.sort_by(|a, b| {
        b.avg_ms
            .partial_cmp(&a.avg_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(out)
}
