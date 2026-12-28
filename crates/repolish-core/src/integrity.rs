//! Integrity lab: deterministic source fingerprints, Merkle roots and
//! identifier-normalized similarity measurement against local corpora.
//!
//! This module measures overlap; it does not copy or transform reference
//! material. Corpora are read locally only for comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::store::now_epoch;
use crate::workspace_sync::is_ignored_dir;

pub const INTEGRITY_KERNEL_VERSION: &str = "1.0";
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.35;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SHINGLE_SIZE: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFingerprint {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub token_count: usize,
    pub shingle_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusComparison {
    pub corpus: String,
    pub files_compared: usize,
    pub max_jaccard: f64,
    pub mean_top_jaccard: f64,
    pub matched_files: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub kernel: String,
    pub generated_at: i64,
    pub source_root: String,
    pub file_count: usize,
    pub merkle_root: String,
    pub threshold: f64,
    pub passed: bool,
    pub files: Vec<SourceFingerprint>,
    pub comparisons: Vec<CorpusComparison>,
}

#[derive(Debug, Clone)]
struct IndexedFile {
    fingerprint: SourceFingerprint,
    shingles: BTreeSet<u64>,
}

fn is_source_path(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|part| part.to_str()),
        Some(
            "rs" | "toml"
                | "md"
                | "json"
                | "js"
                | "ts"
                | "tsx"
                | "jsx"
                | "mjs"
                | "cjs"
                | "py"
                | "go"
                | "java"
                | "kt"
                | "kts"
                | "rb"
                | "php"
                | "c"
                | "h"
                | "cpp"
                | "cc"
                | "hpp"
                | "cs"
                | "swift"
                | "sh"
                | "css"
                | "html"
                | "yaml"
                | "yml"
        )
    )
}

fn collect_files(root: &Path) -> Vec<(String, PathBuf)> {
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
            if !meta.is_file() || meta.len() > MAX_FILE_BYTES || !is_source_path(&path) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                let rel = rel.to_string_lossy().replace('\\', "/");
                if rel == "integrity-report.json" || rel == "docs/repolish-audit.json" {
                    continue;
                }
                out.push((rel, path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn shingles_for_tokens(tokens: &[String]) -> BTreeSet<u64> {
    if tokens.is_empty() {
        return BTreeSet::new();
    }
    if tokens.len() < SHINGLE_SIZE {
        let joined = tokens.join(" ");
        return BTreeSet::from([fnv1a(joined.as_bytes())]);
    }
    tokens
        .windows(SHINGLE_SIZE)
        .map(|window| fnv1a(window.join(" ").as_bytes()))
        .collect()
}

fn index_one(relative: String, path: PathBuf) -> Option<IndexedFile> {
    let bytes = fs::read(&path).ok()?;
    if bytes.iter().take(8192).any(|byte| *byte == 0) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let tokens = tokenize(&text);
    let shingles = shingles_for_tokens(&tokens);
    let mut shingle_hasher = Sha256::new();
    for shingle in &shingles {
        shingle_hasher.update(shingle.to_le_bytes());
    }
    Some(IndexedFile {
        fingerprint: SourceFingerprint {
            path: relative,
            size: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(&bytes)),
            token_count: tokens.len(),
            shingle_root: hex::encode(shingle_hasher.finalize()),
        },
        shingles,
    })
}

fn index_files(root: &Path) -> Result<Vec<IndexedFile>> {
    let entries = collect_files(root);
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(entries.len());
    if workers <= 1 {
        return Ok(entries
            .into_iter()
            .filter_map(|(relative, path)| index_one(relative, path))
            .collect());
    }
    let chunk_size = entries.len().div_ceil(workers);
    let chunks: Vec<Vec<(String, PathBuf)>> = entries
        .chunks(chunk_size)
        .map(|chunk| chunk.to_vec())
        .collect();
    let mut indexed: Vec<IndexedFile> = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in chunks {
            handles.push(scope.spawn(move || {
                chunk
                    .into_iter()
                    .filter_map(|(relative, path)| index_one(relative, path))
                    .collect::<Vec<_>>()
            }));
        }
        for handle in handles {
            if let Ok(mut part) = handle.join() {
                indexed.append(&mut part);
            }
        }
    });
    indexed.sort_by(|a, b| a.fingerprint.path.cmp(&b.fingerprint.path));
    Ok(indexed)
}

fn merkle_root(files: &[SourceFingerprint]) -> String {
    if files.is_empty() {
        return hex::encode(Sha256::digest(b""));
    }
    let mut level: Vec<Vec<u8>> = files
        .iter()
        .map(|file| {
            let mut hasher = Sha256::new();
            hasher.update(file.path.as_bytes());
            hasher.update(file.size.to_le_bytes());
            hasher.update(file.sha256.as_bytes());
            hasher.finalize().to_vec()
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        for pair in level.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(&pair[0]);
            if pair.len() == 2 {
                hasher.update(&pair[1]);
            }
            next.push(hasher.finalize().to_vec());
        }
        level = next;
    }
    hex::encode(&level[0])
}

fn compare_corpus(
    self_files: &[IndexedFile],
    corpus_root: &Path,
    threshold: f64,
) -> Result<CorpusComparison> {
    let corpus_files = index_files(corpus_root)?;
    // Inverted index: shingle -> corpus file indexes, for intersection counts.
    let mut inverted: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, file) in corpus_files.iter().enumerate() {
        for shingle in &file.shingles {
            inverted.entry(*shingle).or_default().push(index);
        }
    }
    let mut best_scores: Vec<f64> = Vec::new();
    let mut matched = 0usize;
    for file in self_files {
        let mut shared: BTreeMap<usize, usize> = BTreeMap::new();
        for shingle in &file.shingles {
            if let Some(indexes) = inverted.get(shingle) {
                for index in indexes {
                    *shared.entry(*index).or_insert(0) += 1;
                }
            }
        }
        let mut best = 0.0f64;
        for (index, common) in shared {
            let corpus_file = &corpus_files[index];
            let union = (file.shingles.len() + corpus_file.shingles.len() - common) as f64;
            let score = if union > 0.0 {
                common as f64 / union
            } else {
                0.0
            };
            best = best.max(score);
        }
        if best > threshold {
            matched += 1;
        }
        best_scores.push(best);
    }
    let max_jaccard = best_scores.iter().copied().fold(0.0f64, f64::max);
    let mean_top = if best_scores.is_empty() {
        0.0
    } else {
        let sum: f64 = best_scores.iter().sum();
        sum / best_scores.len() as f64
    };
    let round = |value: f64| (value * 1_000_000.0).round() / 1_000_000.0;
    Ok(CorpusComparison {
        corpus: corpus_root.to_string_lossy().into_owned(),
        files_compared: corpus_files.len(),
        max_jaccard: round(max_jaccard),
        mean_top_jaccard: round(mean_top),
        matched_files: matched,
        passed: max_jaccard <= threshold,
    })
}

/// Verify source fingerprints and (optionally) measure similarity to corpora.
pub fn verify_integrity(
    root: &Path,
    corpora: &[PathBuf],
    threshold: f64,
) -> Result<IntegrityReport> {
    let threshold = if threshold.is_finite() {
        threshold.clamp(0.0, 1.0)
    } else {
        DEFAULT_SIMILARITY_THRESHOLD
    };
    let indexed = index_files(root)?;
    let files: Vec<SourceFingerprint> = indexed
        .iter()
        .map(|file| file.fingerprint.clone())
        .collect();
    let mut comparisons = Vec::new();
    for corpus in corpora {
        if corpus.is_dir() {
            comparisons.push(compare_corpus(&indexed, corpus, threshold)?);
        }
    }
    let passed = comparisons.iter().all(|item| item.passed);
    Ok(IntegrityReport {
        kernel: INTEGRITY_KERNEL_VERSION.to_owned(),
        generated_at: now_epoch(),
        source_root: root.to_string_lossy().into_owned(),
        file_count: files.len(),
        merkle_root: merkle_root(&files),
        threshold,
        passed,
        files,
        comparisons,
    })
}

pub fn write_integrity_report(report: &IntegrityReport, output: &Path) -> Result<()> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        output,
        format!("{}\n", serde_json::to_string_pretty(report)?),
    )?;
    Ok(())
}
