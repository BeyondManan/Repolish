# Repolish

Repolish turns an unstructured codebase into a documented, verified and
reproducible release. A coding harness supplies the reasoning; Repolish
executes each file operation and command, records the evidence in SQLite and
builds a cleaned release archive.

![Repolish architecture](diagrams/architecture.svg)

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Command reference](#command-reference)
- [Harness integration](#harness-integration)
- [Data and release archives](#data-and-release-archives)
- [Project structure](#project-structure)
- [Diagrams](#diagrams)
- [Community](#community)
- [License](#license)

## Features

- **Durable workflows.** Each phase is checkpointed, so a failed or
  interrupted run can be resumed.
- **Full traceability.** Tool calls, command output, file diffs, scores and
  artifacts are stored in a local SQLite database.
- **Isolated by default.** Sessions work on a copy of your project unless you
  choose in-place mode.
- **MCP native.** Harnesses connect over standard input and output.
- **Built-in analysis.** Repository audit, security scan, integrity check,
  semantic graph, refactoring, verification and diagram rendering.

## Requirements

- A current stable Rust toolchain
- Git, for the Git and worktree commands
- A supported harness CLI on your `PATH` for automated workflows
  (OpenCode is the default)

## Installation

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"
repolish --help
```

## Quick start

Run the full pipeline and build a release archive:

```bash
repolish --oneshotzip --project ./my-repo
```

The command prints a workflow ID and continues in the background. Follow its
progress with:

```bash
repolish workflow status            # latest run
repolish workflow list              # all recent runs
repolish workflow resume <run-id>   # continue a failed or interrupted run
```

Enable the optional diagram and audit phases for a single run:

```bash
repolish --oneshotzip --diagram-design --enable repo-audit --project ./my-repo
```

Or prepare an interactive session and connect your own harness:

```bash
repolish --enable repo-audit --project ./my-repo
```

> [!IMPORTANT]
> Tool calls run immediately, without an approval prompt, with the permissions
> of the user who started Repolish. Read the [security policy](SECURITY.md)
> before you run it on a project.

## How it works

A workflow moves through these phases in order. The `diagrams` and `audit`
phases run only when enabled.

```text
analyze → plan → implement → verify → document → [diagrams] → [audit] → score → release
```

![Pipeline steps](diagrams/steps.svg)

The harness performs the phases up to `audit` through Repolish tools. Repolish
runs `score` and `release` itself. A phase that fails stops the run, and
resuming it skips the phases already completed.

## Command reference

| Area | Commands |
|---|---|
| Workflows | `repolish --oneshotzip`, `repolish workflow status\|list\|resume` |
| Sessions | `repolish init`, `repolish session ensure\|list\|show\|sync\|close`, `repolish history` |
| Audit | `repolish audit --profile service`, `repolish audit --history` |
| Security | `repolish security scan --project .` |
| Integrity | `repolish integrity verify --project .` |
| Graph | `repolish graph build --project .` |
| Diagrams | `repolish diagram render --view <view>` |
| Refactoring | `repolish refactor plan\|apply --op rename\|move\|replace --from <a> --to <b>` |
| Verification | `repolish verify plan\|run\|history\|mutate\|mutate-run\|property` |
| Worktrees | `repolish worktree add\|list` |
| Scoring | `repolish score run\|show` |
| Insights | `repolish learn summary`, `repolish route --task "..."`, `repolish perf` |
| Outputs | `repolish outputs list\|show\|path` |
| Optional tools | `repolish tools list\|show\|install` |
| Maintenance | `repolish reset cache\|history\|all --yes` |

Diagram views are `architecture`, `dependency`, `flow`, `deployment`,
`sequence`, `class` and `state`.

`repolish audit` needs an existing session. Create one with
`repolish session ensure --project <path>`.

## Harness integration

Install the skills, commands and MCP configuration into a project:

```bash
repolish skills install --harness opencode --project ./my-repo
repolish skills list
repolish skills show repolish-oneshotzip
```

| Harness | `--harness` value |
|---|---|
| OpenCode | `opencode` |
| Claude Code | `claude` |
| Codex | `codex` |
| Other MCP clients | `generic` |

Harnesses connect through `repolish mcp --project <path> --harness <name>`.
Results are structured and include status, output, exit code and changed files.

## Data and release archives

Repolish keeps its database, workspaces, logs, plugins and releases in the
platform data directory. Set `REPOPOLISH_HOME` to use another location.

Release archives are written to `$REPOPOLISH_HOME/releases/` unless you pass
`--output <path>`. They contain the project sources, tests and manifests,
`README.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, the issue
and pull request templates, and the files in `diagrams/`. Each build reports
the archive path, size and SHA-256 checksum.

## Project structure

| Crate | Responsibility |
|---|---|
| [`repolish-cli`](crates/repolish-cli) | The `repolish` binary, background workers and MCP bridge |
| [`repolish-core`](crates/repolish-core) | Store, sessions, workflows, release builder, skills and analysis engines |
| [`repolish-runtime`](crates/repolish-runtime) | Workspace tool execution |
| [`repolish-mcp`](crates/repolish-mcp) | MCP servers for runtime and control tools |
| [`repolish-harness`](crates/repolish-harness) | Harness detection and configuration |
| [`repolish-scoring`](crates/repolish-scoring) | Declarative scoring plugins |

## Diagrams

| Diagram | Shows |
|---|---|
| [Architecture](diagrams/architecture.svg) | Entry points, crates and local storage |
| [Layers](diagrams/layers.svg) | Layered structure of the system |
| [Dependency](diagrams/dependency.svg) | Crate and library dependencies |
| [Class](diagrams/class.svg) | Principal types and their relationships |
| [Database](diagrams/er.svg) | SQLite tables and logical relationships |
| [Flow](diagrams/flow.svg) | Workflow control flow |
| [Steps](diagrams/steps.svg) | Pipeline phases |
| [Sequence](diagrams/sequence.svg) | A complete `--oneshotzip` run |
| [State](diagrams/state.svg) | Lifecycles of runs, phases, calls and sessions |
| [Data flow](diagrams/data-flow.svg) | Movement of files, calls and results |
| [Deployment](diagrams/deployment.svg) | Processes and directories on the host |

Each diagram also has a standalone HTML version in [`diagrams/`](diagrams) for
viewing in a browser.

## Community

- [Contributing guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

For bugs and feature requests, open an issue with the matching template.
Include reproduction steps, the failing command and its exit code, and remove
any credentials first.

## License

Released under the [MIT License](LICENSE).
