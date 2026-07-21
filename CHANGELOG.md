# Changelog

All notable changes to this project will be documented in this file.

The project follows [Semantic Versioning](docs/VERSIONING.md). Dates use the
`YYYY-MM-DD` format.

## [Unreleased]

### Changed

- Defined the project as a local capability-routing Skill and Python catalog
  layer used by the active Codex task Agent, rather than a standalone Agent.
- Documented routing ownership and the boundaries for execution subagents,
  existing tasks, other hosts, and remote Agents.
- Made architecture and installation documents required public artifacts.

### Fixed

- Removed a date-sensitive fast-status test failure while preserving the
  24-hour catalog-expiry behavior, with an explicit expiry regression test.
- Kept repository-only documentation checks out of isolated installed-Skill
  validation while continuing to enforce them in the public repository.

## [0.1.0] - 2026-07-15

### Added

- Initial public release of the `capability-advisor` Codex skill.
- Local inventory for plugins, skills, apps, and MCP capabilities.
- `status`, `refresh`, `query`, and `inventory` commands with structured
  `done`, `clean-skip`, `partial`, and `blocked` outcomes.
- Integrity-checked catalog generations and privacy-oriented metadata
  sanitization.
- Local-first routing and read-only external-discovery policies.
- Standard-library test suite and public-repository documentation.

[0.1.0]: https://github.com/ymzhang10/codex-capability-advisor/releases/tag/v0.1.0
[Unreleased]: https://github.com/ymzhang10/codex-capability-advisor/compare/v0.1.0...HEAD
