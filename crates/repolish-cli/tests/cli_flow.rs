use std::fs;

use assert_cmd::Command;
use tempfile::TempDir;

fn bin() -> Command {
    Command::cargo_bin("repolish").expect("binary")
}

#[test]
fn playbook_and_skills_install_work() {
    let temp = TempDir::new().expect("temp");
    fs::write(
        temp.path().join("opencode.json"),
        "{\"mcp\":{\"servers\":{}}}\n",
    )
    .expect("config");
    let home = temp.path().join("home");
    let output = bin()
        .args(["playbook", "--json"])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("playbook");
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(value["version"], "1.0");
    assert!(value["phases"].as_array().expect("phases").len() >= 6);

    let output = bin()
        .args([
            "skills",
            "install",
            "--harness",
            "opencode",
            "--project",
            temp.path().to_str().expect("path"),
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("skills install");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    let written = report["written"].as_array().expect("written");
    assert!(
        written
            .iter()
            .any(|file| file.as_str() == Some(".opencode/skills/repolish-improve/SKILL.md"))
    );
    assert!(
        temp.path()
            .join(".opencode/skills/repolish-improve/SKILL.md")
            .exists()
    );
    assert!(temp.path().join(".repolish/ontology.json").exists());
    let config = fs::read_to_string(temp.path().join("opencode.json")).expect("config");
    assert!(
        config.contains("repolish"),
        "skill install should merge local MCP config"
    );
}

#[test]
fn reset_requires_explicit_yes() {
    let temp = TempDir::new().expect("temp");
    let output = bin()
        .args(["reset", "history"])
        .env("REPOPOLISH_HOME", temp.path().join("home"))
        .output()
        .expect("reset");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--yes"));
}

#[test]
fn tools_list_reports_catalog() {
    let temp = TempDir::new().expect("temp");
    let output = bin()
        .args(["tools", "list", "--json"])
        .env("REPOPOLISH_HOME", temp.path().join("home"))
        .output()
        .expect("tools");
    assert!(output.status.success());
    let items: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    let catalog_ids = items
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|item| item["catalog"]["id"].as_str())
        .collect::<Vec<_>>();
    assert!(catalog_ids.contains(&"repo-audit"));
    assert!(catalog_ids.contains(&"diagram-design"));
}

#[test]
fn help_lists_doables_and_skills_list_is_available() {
    let temp = TempDir::new().expect("temp");
    let output = bin()
        .args(["--help"])
        .env("REPOPOLISH_HOME", temp.path().join("home"))
        .output()
        .expect("help");
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("DOABLES"));
    assert!(help.contains("--oneshotzip"));
    assert!(help.contains("--diagram-design"));
    assert!(help.contains("repo-audit"));
    assert!(help.contains("skills"));
    assert!(help.contains("integrity"));
    assert!(help.contains("outputs"));
    assert!(help.contains("route"));
    assert!(help.contains("perf"));
    assert!(help.contains("worktree"));

    let output = bin()
        .args(["skills", "list", "--json"])
        .env("REPOPOLISH_HOME", temp.path().join("home"))
        .output()
        .expect("skills");
    assert!(output.status.success());
    let skills: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(skills.as_array().expect("array").len(), 8);
    assert!(
        skills
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "repolish-oneshotzip")
    );
}

#[test]
fn integrity_and_graph_commands_work_on_a_temp_project() {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(repo.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("lib");
    fs::write(repo.join("README.md"), "# Demo\n").expect("readme");
    let home = temp.path().join("home");
    let output = bin()
        .args([
            "integrity",
            "verify",
            "--project",
            repo.to_str().expect("path"),
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("integrity");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(report["file_count"], 2);
    assert!(!report["merkle_root"].as_str().expect("merkle").is_empty());

    let output = bin()
        .args([
            "graph",
            "build",
            "--project",
            repo.to_str().expect("path"),
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("graph");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let graph: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(graph["file_count"], 1);
    assert!(
        graph["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .any(|n| n["kind"] == "symbol")
    );
    assert!(repo.join(".repolish/graph.json").exists());
}

#[test]
fn audit_diagram_refactor_and_verify_commands_work() {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(repo.join("src/lib.rs"), "pub fn old_name() -> u32 { 1 }\n").expect("lib");
    fs::write(repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").expect("cargo");
    fs::write(repo.join("README.md"), "# Demo\n").expect("readme");
    let home = temp.path().join("home");
    let init = bin()
        .args([
            "init",
            repo.to_str().expect("path"),
            "--harness",
            "opencode",
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout).expect("json");
    let session_id = init_json["session_id"]
        .as_str()
        .expect("session id")
        .to_owned();

    let audit = bin()
        .args([
            "audit",
            "--session",
            &session_id,
            "--profile",
            "service",
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("audit");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&audit.stdout).expect("json");
    assert_eq!(report["profile"], "service");
    assert!(report["uncertainty"].as_f64().expect("uncertainty") > 0.0);

    let history = bin()
        .args(["audit", "--session", &session_id, "--history", "--json"])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("history");
    assert!(history.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&history.stdout)
            .expect("json")
            .as_array()
            .expect("array")
            .len(),
        1
    );

    let diagram = bin()
        .args([
            "diagram",
            "render",
            "--view",
            "dependency",
            "--session",
            &session_id,
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("diagram");
    assert!(
        diagram.status.success(),
        "{}",
        String::from_utf8_lossy(&diagram.stderr)
    );

    let plan = bin()
        .args([
            "refactor",
            "plan",
            "--op",
            "rename",
            "--from",
            "old_name",
            "--to",
            "new_name",
            "--session",
            &session_id,
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("refactor plan");
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let apply = bin()
        .args([
            "refactor",
            "apply",
            "--op",
            "rename",
            "--from",
            "old_name",
            "--to",
            "new_name",
            "--session",
            &session_id,
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("refactor apply");
    assert!(
        apply.status.success(),
        "{}",
        String::from_utf8_lossy(&apply.stderr)
    );

    let verify = bin()
        .args(["verify", "plan", "--session", &session_id, "--json"])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("verify");
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let commands: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("json");
    assert!(
        commands
            .as_array()
            .expect("array")
            .iter()
            .any(|c| c["command"] == "cargo test")
    );
}

#[test]
fn security_learn_and_verify_history_commands_work() {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn x() -> bool { unsafe { true } }\n",
    )
    .expect("lib");
    fs::write(repo.join("config.py"), "eval(input())\n").expect("py");
    fs::write(repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").expect("cargo");
    let home = temp.path().join("home");
    let security = bin()
        .args([
            "security",
            "scan",
            "--project",
            repo.to_str().expect("path"),
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("security");
    assert!(
        security.status.success(),
        "{}",
        String::from_utf8_lossy(&security.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&security.stdout).expect("json");
    assert!(report["findings"].as_array().expect("findings").len() >= 2);
    assert!(report["score"].as_f64().expect("score") < 100.0);

    let learn = bin()
        .args(["learn", "summary", "--json"])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("learn");
    assert!(learn.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&learn.stdout).expect("json");
    assert!(summary["recommendations"].is_array());

    let history = bin()
        .args([
            "verify",
            "history",
            "--project",
            repo.to_str().expect("path"),
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("history");
    assert!(history.status.success());
}

#[test]
fn route_perf_and_mutation_run_commands_work() {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn eq(a: u32, b: u32) -> bool { a == b }\n",
    )
    .expect("lib");
    let home = temp.path().join("home");
    let route = bin()
        .args(["route", "--task", "debug the failing test suite", "--json"])
        .env("REPOPOLISH_HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .output()
        .expect("route");
    assert!(
        route.status.success(),
        "{}",
        String::from_utf8_lossy(&route.stderr)
    );
    let decision: serde_json::Value = serde_json::from_slice(&route.stdout).expect("json");
    assert!(
        !decision["recommended"]
            .as_str()
            .expect("recommended")
            .is_empty()
    );

    let init = bin()
        .args([
            "init",
            repo.to_str().expect("path"),
            "--harness",
            "opencode",
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("init");
    assert!(init.status.success());
    let session_id =
        serde_json::from_slice::<serde_json::Value>(&init.stdout).expect("json")["session_id"]
            .as_str()
            .expect("session")
            .to_owned();
    let mutate = bin()
        .args([
            "verify",
            "mutate-run",
            "--session",
            &session_id,
            "--limit",
            "3",
            "--command",
            "test \"$(grep -c 'a == b' src/lib.rs)\" = 1",
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("mutate run");
    assert!(
        mutate.status.success(),
        "{}",
        String::from_utf8_lossy(&mutate.stderr)
    );
    let results: serde_json::Value = serde_json::from_slice(&mutate.stdout).expect("json");
    assert!(
        results
            .as_array()
            .expect("array")
            .iter()
            .any(|r| r["status"] == "killed")
    );

    let perf = bin()
        .args(["perf", "--session", &session_id, "--json"])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("perf");
    assert!(
        perf.status.success(),
        "{}",
        String::from_utf8_lossy(&perf.stderr)
    );
}

#[test]
fn property_and_worktree_commands_work() {
    let temp = TempDir::new().expect("temp");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(repo.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").expect("lib");
    let home = temp.path().join("home");
    let property = bin()
        .args([
            "verify",
            "property",
            "--project",
            repo.to_str().expect("path"),
            "--seed",
            "7",
            "--cases",
            "2",
            "--json",
        ])
        .env("REPOPOLISH_HOME", &home)
        .output()
        .expect("property");
    assert!(
        property.status.success(),
        "{}",
        String::from_utf8_lossy(&property.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&property.stdout).expect("json");
    assert_eq!(report["passed"], true);

    // Git worktree roundtrip (skips gracefully when git identity cannot commit).
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git")
    };
    let _ = git(&["init"]);
    let _ = git(&["config", "user.email", "test@example.com"]);
    let _ = git(&["config", "user.name", "Test"]);
    let _ = git(&["add", "."]);
    let committed = git(&["commit", "-m", "init"]).status.success();
    if committed {
        let dest = temp.path().join("wt2");
        let add = bin()
            .args([
                "worktree",
                "add",
                "--project",
                repo.to_str().expect("path"),
                "--path",
                dest.to_str().expect("dest"),
                "--json",
            ])
            .env("REPOPOLISH_HOME", &home)
            .output()
            .expect("worktree add");
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        assert!(dest.join("src/lib.rs").exists());
        let list = bin()
            .args([
                "worktree",
                "list",
                "--project",
                repo.to_str().expect("path"),
                "--json",
            ])
            .env("REPOPOLISH_HOME", &home)
            .output()
            .expect("worktree list");
        assert!(list.status.success());
    }
}
