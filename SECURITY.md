# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately. **Do not open a public issue.**

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and select **Report a vulnerability**.

Include:

- A description of the issue and its impact
- Steps to reproduce it
- The affected versions
- Relevant logs, with all secret values removed

Maintainers will acknowledge the report, assess its severity, prepare a fix
and coordinate disclosure with you.

## Scope

This policy covers the Repolish codebase and its release artifacts.

## Operating model

Repolish runs harness-requested tools immediately, as the operating system
user who launched it. It streams output, compares the workspace against a
baseline and records every call.

- **Derived sessions** (default) work on a copy of the project.
- **In-place sessions** change the original files. Use them only for
  deliberate, supervised work.

A derived workspace separates file changes from your original project. Run
Repolish only with harnesses and projects you trust.

## Handling credentials

- Store credentials in your harness or a secret manager, outside the
  repository.
- Keep files that contain secrets out of commits and release archives.
  Repolish quarantines them from derived workspaces and redacts recorded logs.
- Rotate any credential that appears in a log, issue or archive.

## Before you distribute a release

- Check the archive contents and checksum.
- Keep dependencies patched.
- Review all changes.
