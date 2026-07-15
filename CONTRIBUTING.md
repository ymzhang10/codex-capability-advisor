# Contributing

Thank you for helping improve Codex Capability Advisor.

## Before you start

- Search existing issues before opening a new one.
- For substantial behavior, schema, privacy, or compatibility changes, open an
  issue first so the boundary can be discussed before implementation.
- Use [GitHub Security Advisories](SECURITY.md) rather than a public issue for a
  vulnerability or possible secret exposure.

## Development requirements

- Python 3.11 or newer.
- Runtime code must remain Python standard-library only unless a future design
  decision explicitly changes that contract.
- Preserve the distinction between installed, available, disabled, local,
  system, and cache-only states.
- Never turn unknown authentication, reachability, tool visibility, or
  callability into a positive readiness claim.
- Never persist secret values, HTTP headers, environment values, command
  argument values, URL query parameters, or sensitive record content.
- Do not weaken an integrity or privacy check only to make a test pass.

## Local validation

Run the repository validation before submitting a pull request:

```bash
bash scripts/validate.sh
```

Add or update focused tests for every behavior change. Tests must use temporary
directories and synthetic fixtures; do not commit a real generated catalog or
machine-specific evidence paths.

## Documentation

Update the relevant reference when behavior changes:

- User-facing commands: `docs/CLI.md`
- Collection or publication design: `docs/ARCHITECTURE.md`
- Privacy or permission boundaries: `docs/SECURITY-PRIVACY.md`
- Skill routing behavior: files under `skills/capability-advisor/references/`
- User-visible change: `CHANGELOG.md`

Keep English and Chinese README content aligned for important installation,
safety, and scope changes.

## Pull requests

A pull request should contain one coherent change, a short rationale, test
evidence, and any compatibility implications. By contributing, you agree that
your contribution is licensed under the repository's [MIT License](LICENSE).
