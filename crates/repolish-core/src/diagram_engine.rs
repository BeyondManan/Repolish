//! First-party diagram layout/render kernel (clean-room implementation).
//!
//! Lambda: layered graph placement. Gamma: grid/non-overlap constraints.
//! Pi: static HTML/SVG rendering with no scripts or remote references.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::Result;
use crate::ontology::GRID_PX;
use crate::workspace_sync::is_ignored_dir;

const NODE_W: i64 = 176;
const NODE_H: i64 = 56;
const GAP_X: i64 = 28;
const GAP_Y: i64 = 32;

#[derive(Debug, Clone)]
struct Node {
    id: String,
    label: String,
    detail: String,
    layer: usize,
    x: i64,
    y: i64,
}

pub(crate) fn diagram_display_name(root: &Path) -> String {
    if root.join("crates/repolish-cli/Cargo.toml").is_file() {
        return "Repolish".to_owned();
    }
    if let Ok(text) = fs::read_to_string(root.join("Cargo.toml"))
        && let Some(start) = text.find("name = \"")
    {
        let rest = &text[start + "name = \"".len()..];
        if let Some(end) = rest.find('"') {
            let raw = rest[..end]
                .trim_end_matches("-cli")
                .trim_end_matches("-core")
                .to_owned();
            if !raw.is_empty() {
                let mut chars = raw.chars();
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

pub fn render_all_diagrams(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    for view in [
        "architecture",
        "dependency",
        "flow",
        "deployment",
        "sequence",
        "class",
        "state",
    ] {
        files.extend(render_diagram(root, view)?);
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn snap(value: i64) -> i64 {
    ((value + GRID_PX / 2) / GRID_PX) * GRID_PX
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn module_counts(root: &Path) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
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
                if rel.starts_with(".repolish/")
                    || rel.starts_with(".git/")
                    || rel.starts_with("docs/")
                    || rel.starts_with("diagrams/")
                {
                    continue;
                }
                let top = rel.split('/').next().unwrap_or("");
                let key = if rel.contains('/') {
                    format!("{top}/")
                } else {
                    "root files".to_owned()
                };
                *counts.entry(key).or_insert(0) += 1;
            }
        }
    }
    counts
}

fn layer_for(name: &str, view: &str) -> usize {
    match view {
        "dependency" => {
            if name == "root files" {
                0
            } else if name.starts_with("tests")
                || name.starts_with("test")
                || name.starts_with("docs")
            {
                2
            } else {
                1
            }
        }
        "deployment" => {
            if name == "root files" || name.starts_with("docs") {
                0
            } else if name.starts_with("tests") || name.starts_with("test") {
                2
            } else {
                1
            }
        }
        "sequence" => 0,
        "class" => {
            if name == "root files" {
                0
            } else if name.starts_with("tests")
                || name.starts_with("test")
                || name.starts_with("docs")
            {
                2
            } else {
                1
            }
        }
        "state" => {
            if name == "root files" {
                0
            } else if name.starts_with("src") || name.starts_with("crates") {
                1
            } else {
                2
            }
        }
        _ => {
            if name == "root files" || name.starts_with("docs") {
                0
            } else if name.starts_with("tests") || name.starts_with("test") {
                2
            } else {
                1
            }
        }
    }
}

pub fn normalize_diagram_view(view: &str) -> Option<&'static str> {
    match view.to_ascii_lowercase().as_str() {
        "architecture" | "arch" => Some("architecture"),
        "dependency" | "deps" => Some("dependency"),
        "flow" | "layered" => Some("flow"),
        "deployment" | "deploy" => Some("deployment"),
        "sequence" | "seq" => Some("sequence"),
        "class" | "module" | "modules" => Some("class"),
        "state" | "lifecycle" => Some("state"),
        _ => None,
    }
}

/// Render the default architecture view.
pub fn render_architecture_diagram(root: &Path) -> Result<Vec<String>> {
    render_diagram(root, "architecture")
}

/// Render a deterministic diagram view from the workspace graph.
pub fn render_diagram(root: &Path, view: &str) -> Result<Vec<String>> {
    let view = normalize_diagram_view(view)
        .ok_or_else(|| crate::Error::input(format!("unknown diagram view {view:?}")))?;
    let view_title = match view {
        "dependency" => "Dependency",
        "flow" => "Flow",
        "deployment" => "Deployment",
        "sequence" => "Sequence",
        "class" => "Class / Modules",
        "state" => "State",
        _ => "Architecture",
    };
    let counts = module_counts(root);
    let mut nodes: Vec<Node> = Vec::new();
    let project = crate::diagram_engine::diagram_display_name(root);
    nodes.push(Node {
        id: "root".to_owned(),
        label: project.clone(),
        detail: "workspace entry".to_owned(),
        layer: 0,
        x: 0,
        y: 0,
    });
    let symbol_counts: BTreeMap<String, usize> = if view == "class" {
        crate::graph_engine::build_semantic_graph(root)
            .map(|graph| {
                let mut map = BTreeMap::new();
                for node in graph.nodes.iter().filter(|node| node.kind == "symbol") {
                    *map.entry(node.module.clone()).or_insert(0usize) += 1;
                }
                map
            })
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let mut layer_index: BTreeMap<usize, usize> = BTreeMap::new();
    for (name, count) in &counts {
        if name == "docs/" && view != "deployment" {
            continue;
        }
        let layer = layer_for(name, view);
        let idx = *layer_index.entry(layer).or_insert(0);
        layer_index.insert(layer, idx + 1);
        nodes.push(Node {
            id: name.clone(),
            label: name.clone(),
            detail: if view == "class" {
                format!(
                    "{count} file(s) · {} symbol(s)",
                    symbol_counts.get(name).copied().unwrap_or(0)
                )
            } else {
                format!("{count} file(s)")
            },
            layer,
            x: 0,
            y: 0,
        });
    }
    if nodes.len() == 1 {
        nodes.push(Node {
            id: "src/".to_owned(),
            label: "src/".to_owned(),
            detail: "source".to_owned(),
            layer: 1,
            x: 0,
            y: 0,
        });
    }

    // Lambda: order each layer by (label) — a deterministic barycenter substitute
    // for a single-source layered graph — then snap coordinates to the grid.
    let mut by_layer: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, node) in nodes.iter().enumerate() {
        by_layer.entry(node.layer).or_default().push(i);
    }
    let max_layer_len = by_layer.values().map(Vec::len).max().unwrap_or(1) as i64;
    if view == "sequence" {
        let mut ordered: Vec<usize> = (0..nodes.len()).collect();
        ordered.sort_by(|a, b| nodes[*a].label.cmp(&nodes[*b].label));
        for (pos, index) in ordered.iter().enumerate() {
            nodes[*index].x = 0;
            nodes[*index].y = snap(pos as i64 * (NODE_H + GAP_Y));
        }
    }
    for (layer, indices) in &mut by_layer {
        if view == "sequence" {
            break;
        }
        indices.sort_by(|a, b| nodes[*a].label.cmp(&nodes[*b].label));
        let y = snap((*layer as i64) * (NODE_H + GAP_Y));
        for (pos, index) in indices.iter().enumerate() {
            nodes[*index].x = snap(pos as i64 * (NODE_W + GAP_X));
            nodes[*index].y = y;
        }
    }
    // Root spans the first layer for readability.
    if let Some(root_node) = nodes.iter_mut().find(|node| node.id == "root") {
        root_node.x = 0;
        root_node.y = 0;
    }

    let width = snap(max_layer_len * (NODE_W + GAP_X) - GAP_X + 32).max(320);
    let height = if view == "sequence" {
        snap((nodes.len() as i64) * (NODE_H + GAP_Y) - GAP_Y + 32).max(160)
    } else {
        snap((by_layer.len() as i64) * (NODE_H + GAP_Y) - GAP_Y + 32).max(160)
    };

    let edges: Vec<(usize, usize)> = {
        let mut edges = Vec::new();
        let root_idx = nodes.iter().position(|n| n.id == "root").unwrap_or(0);
        for (i, node) in nodes.iter().enumerate() {
            if node.layer > 0 {
                edges.push((root_idx, i));
            }
        }
        edges
    };

    let purpose = match view {
        "dependency" => {
            "Module dependency structure: which top-level modules exist and how code is partitioned."
        }
        "flow" => {
            "Execution flow layers from entry points through core services to verification and release."
        }
        "deployment" => {
            "Deployment view: runtime artifacts, documentation, tests and supporting files."
        }
        "sequence" => "Ordered module sequence for the primary execution path.",
        "class" => "Module/class inventory with symbol counts per module.",
        "state" => "Lifecycle states of a typical session workspace from entry to release.",
        _ => "System architecture: entry point, core modules, tests and documentation surfaces.",
    };
    let mut svg = String::new();
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\" role=\"img\" aria-labelledby=\"diagram-title diagram-desc\">\n<title id=\"diagram-title\">{view_title} diagram — {project}</title><desc id=\"diagram-desc\">{purpose}</desc>\n",
        project = escape(&project),
        purpose = escape(purpose),
    ));
    svg.push_str("<style>text{font-family:system-ui,sans-serif}.n{fill:#f8faf6;stroke:#9eada2;stroke-width:1}.t{font-size:13px;font-weight:650;fill:#14201a}.d{font-size:10px;font-family:ui-monospace,monospace;fill:#56675e}.e{stroke:#8b4708;stroke-width:1.4;fill:none}</style>\n");
    for (from, to) in &edges {
        let a = &nodes[*from];
        let b = &nodes[*to];
        let x1 = a.x + NODE_W / 2;
        let y1 = a.y + NODE_H;
        let x2 = b.x + NODE_W / 2;
        let y2 = b.y;
        let mid = snap((y1 + y2) / 2);
        svg.push_str(&format!(
            "<path class=\"e\" d=\"M{x1} {y1} V{mid} H{x2} V{y2}\"/>\n"
        ));
    }
    for node in &nodes {
        svg.push_str(&format!(
            "<g><rect class=\"n\" x=\"{}\" y=\"{}\" width=\"{NODE_W}\" height=\"{NODE_H}\"/><text class=\"t\" x=\"{}\" y=\"{}\">{}</text><text class=\"d\" x=\"{}\" y=\"{}\">{}</text></g>\n",
            node.x,
            node.y,
            node.x + 12,
            node.y + 24,
            escape(&node.label),
            node.x + 12,
            node.y + 42,
            escape(&node.detail)
        ));
    }
    svg.push_str("</svg>\n");

    let total_files: usize = counts.values().sum();
    let table_rows = counts
        .iter()
        .map(|(name, count)| format!("<tr><td>{}</td><td>{}</td></tr>", escape(name), count))
        .collect::<Vec<_>>()
        .join("\n");
    let html = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{view_title} — {}</title><style>body{{margin:0;padding:28px;background:#eef2ed;color:#14201a;font-family:system-ui,sans-serif}}h1{{font-size:20px;margin:0 0 8px}}p{{color:#56675e;font-size:12px;max-width:72ch}}table{{border-collapse:collapse;margin:14px 0 18px;font-size:12px}}td,th{{border:1px solid #c8d2ca;padding:5px 9px;text-align:left}}th{{background:#e2e8e1}}</style></head><body>\n<h1>{view_title} — {}</h1>\n<p>{purpose} {total_files} tracked file(s) across {} module(s).</p>\n{svg}\n<table><tr><th>Module</th><th>Files</th></tr>\n{table_rows}\n</table>\n<p>Static diagram generated by the repolish diagram kernel. No scripts or external references.</p>\n</body></html>\n",
        escape(&project),
        escape(&project),
        counts.len(),
        purpose = purpose,
        total_files = total_files,
    );

    let dir = root.join("diagrams");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(format!("{view}.svg")), &svg)?;
    fs::write(dir.join(format!("{view}.html")), html)?;
    Ok(vec![
        format!("diagrams/{view}.html"),
        format!("diagrams/{view}.svg"),
    ])
}

/// Validate rendered diagram output: static, bounded, no external refs.
pub fn validate_diagram_file(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let lower = text
        .to_ascii_lowercase()
        .replace("http://www.w3.org/2000/svg", "")
        .replace("https://fonts.googleapis.com", "")
        .replace("https://fonts.gstatic.com", "");
    !lower.contains("<script")
        && !lower.contains("http://")
        && !lower.contains("https://")
        && text.len() > 120
        && text.len() < 2_000_000
}
