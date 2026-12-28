//! Machine-readable algebraic ontology for repolish kernels.
//!
//! Symbols are intentionally compact and defined here once. Agents and humans
//! should read this file (or `repolish://ontology`) before interpreting the
//! audit/diagram kernels.

pub const GRID_PX: i64 = 4;

/// Dimension weights for the built-in repository audit kernel. Order:
/// documentation, testing_ci, security, dependencies, structure, licensing.
pub const AUDIT_WEIGHTS: [f64; 6] = [0.22, 0.20, 0.20, 0.14, 0.12, 0.12];

pub fn ontology_json() -> String {
    serde_json::json!({
        "version": "1.0",
        "grid_px": GRID_PX,
        "symbols": {
            "G": "repository file graph: nodes are safe files, grouped by top-level module",
            "x": "feature vector in [0,1]^n extracted from G",
            "phi": "feature extraction operator: G -> x with evidence strings",
            "tau": "saturation scale for count features: 1-exp(-c/tau)",
            "sigma": "monotonic calibration: logistic/piecewise maps from features to dimension scores",
            "Theta": "versioned weight/calibration tables (audit weights, diagram gaps)",
            "s_d": "score of audit dimension d in [0,100]",
            "C": "coverage: evaluated weight / total weight",
            "score": "weighted geometric aggregation exp(sum(w_d*ln(max(s_d,eps)))/sum(w_d))",
            "Lambda": "layered graph layout operator",
            "Gamma": "layout constraints: grid alignment, non-overlap, bounds, orthogonal edges",
            "Pi": "render projection from placed graph Gamma to static HTML/SVG",
            "M": "integrity Merkle root over sorted source fingerprints",
            "J": "identifier-normalized token-shingle Jaccard similarity against a corpus",
            "E": "semantic graph edges: contains/defines/imports/tests/references",
        },
        "audit": {
            "profiles": ["library", "cli", "service", "web"],
            "weights": AUDIT_WEIGHTS,
            "dimensions": ["documentation", "testing_ci", "security", "dependencies", "structure", "licensing_community"],
            "transforms": {
                "saturating_count": "1-exp(-c/tau), tau per feature in kernel tables",
                "ratio": "a/max(b,1)",
                "presence": "1 if present else 0",
            },
            "invariants": [
                "every feature and dimension score is finite and in [0,1] or [0,100]",
                "missing evidence reduces coverage; it never becomes a perfect score",
                "identical workspace inputs produce identical reports",
            ],
        },
        "integrity": {
            "kernel": crate::integrity::INTEGRITY_KERNEL_VERSION,
            "default_threshold": crate::integrity::DEFAULT_SIMILARITY_THRESHOLD,
            "shingle_size": 5,
            "invariants": [
                "fingerprints are sorted by path and deterministic",
                "similarity uses inverted shingle indexes; identical files score near 1",
            ],
        },
        "refactor": {
            "ops": ["rename", "move"],
            "invariants": [
                "rename is word-boundary safe",
                "plans contain explicit operations and affected files; applies recompute and record changed files",
            ],
        },
        "verify": {
            "discovery": "manifests (Cargo/package.json/Python/Go/Maven/Makefile) -> ordered commands",
            "ledger": "timed verification_runs with command, exit_code, duration_ms and redacted output",
            "mutation": "dry-run operator swaps (==/!=, <=/<, &&/||) planned, never written by the planner",
        },
        "security": {
            "score": "100 - sum(severity weights), clamped [0,100]",
            "invariants": ["secret values are redacted from evidence", "findings are sorted by path/line/rule"],
        },
        "learning": {
            "rates": "phase/harness success = completed/(completed+failed) over persisted workflow_phases",
        },
        "property": {
            "checks": "deterministic integrity/graph invariants over seeded mutated copies",
        },
        "worktree": {
            "ops": ["add", "list"],
            "isolation": "git worktree add/list via the system git binary",
        },
        "routing": {
            "score": "base availability + task keyword fit + learned adjustment (rate-0.5)*20",
        },
        "perf": {
            "regression": "latest_ms > 1.2*avg_ms with at least 250ms absolute delta over >=2 runs",
        },
        "graph_cache": {
            "key": "integrity Merkle root over source fingerprints",
            "path": ".repolish/graph-cache.json",
        },
        "graph": {
            "kernel": crate::graph_engine::GRAPH_KERNEL_VERSION,
            "invariants": [
                "file/module/symbol nodes are stable ids from relative paths",
                "cycles and dead-code candidates are heuristic reports, not proofs",
            ],
        },
        "diagram": {
            "views": ["architecture", "dependency", "flow", "deployment", "sequence", "class", "state"],
            "grid_px": GRID_PX,
            "node_px": {"width": 176, "height": 56},
            "gaps_px": {"x": 28, "y": 32},
            "invariants": [
                "all coordinates multiples of grid_px",
                "nodes do not overlap",
                "no scripts or remote references in rendered output",
            ],
        },
    })
    .to_string()
}
