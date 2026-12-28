# Contributing to Repolish

Thank you for your interest in improving Repolish. Bug reports, documentation
fixes, feature proposals and code changes are all welcome.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- Read the [README](README.md) and the [security policy](SECURITY.md).
- Search existing issues to avoid duplicates.
- Open an issue to discuss large or design-level changes before you write code.
- Report vulnerabilities privately, as described in
  [SECURITY.md](SECURITY.md). Do not open a public issue.

## Development setup

You need a current stable Rust toolchain. `rust-toolchain.toml` selects the
stable channel with `rustfmt` and `clippy`.

```bash
cargo build --release
cargo test --workspace
```

The [README](README.md#project-structure) describes each crate, and the
[architecture diagram](diagrams/architecture.svg) shows how they fit together.

## Making a change

1. Fork the repository and create a focused branch or Git worktree.
2. Keep the change small and consistent with the surrounding code and naming.
3. Add or update tests for any change in behavior.
4. Update the documentation and diagrams when behavior or structure changes.
5. Run the verification checks below.
6. Open a pull request using the template.

## Verification

All of these must pass before review:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

## Style

- Prefer deterministic, testable implementations.
- Keep tests meaningful. Do not weaken tests or safety checks to make a suite
  pass.
- Start each commit message with a one-line description of the change, and add
  detail in the body when needed.

## Documentation and diagrams

- Write in plain, direct language and check commands against the CLI.
- Keep diagrams visual: short labels, no explanatory paragraphs.
- Update the `.svg` and `.html` versions of a diagram together.
- Diagrams in `diagrams/` are maintained by hand. `repolish diagram render`
  overwrites files with the same view name, so review the diff before you
  commit.

## Pull requests

Describe what changed and why, list the commands you ran with their results,
and link any related issue. Maintainers review contributions on a best-effort
basis and may request changes before merging.

Contributions are licensed under the project's [MIT License](LICENSE).
