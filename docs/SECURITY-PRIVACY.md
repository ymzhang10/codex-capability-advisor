# Security and Privacy

Capability Advisor is local-first, but “local” does not mean “contains no
sensitive metadata.” This document describes what the project filters, what it
can still expose, and which actions remain behind confirmation gates.

## Data collected

Depending on the local Codex installation, a refresh can inspect:

- plugin, marketplace, and MCP metadata returned by the Codex CLI;
- local/system skill instructions and plugin manifests;
- app and MCP declarations;
- cached package metadata;
- filesystem paths used as evidence.

The catalog records capability facts such as names, descriptions, versions,
states, parent plugins, repository and license metadata, content hashes,
warnings, source health, and evidence paths.

## Data excluded

The sanitizer is designed to exclude:

- tokens, passwords, credentials, and authorization values;
- HTTP headers and environment-variable values;
- command argument values and execution configuration;
- URL query parameters;
- secret-like path fragments;
- medical, financial, student, child, account, or other sensitive record
  contents.

Warnings are generalized to avoid copying sensitive source text into generated
artifacts. Tests cover common key-name variants and false-positive boundaries.
No sanitizer can make arbitrary local metadata safe to publish without review.

## Generated artifacts are private by default

The normal outputs are:

- `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor/catalog.json`
- `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor/catalog.md`
- `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor/state.json`
- `$HOME/Codex-插件清单.md`

They may contain capability names and absolute local evidence paths. Do not
commit them, paste them into public issues, or attach them to reports without a
manual review and redaction pass. Use synthetic fixtures when reporting bugs.

## Network boundary

Fast `status --json`, `query`, and `inventory` operate on persisted local
artifacts. `status --live` and `refresh` invoke the local Codex CLI. The advisor
does not intentionally install or authenticate during collection, but it cannot
guarantee that every Codex CLI version performs its underlying list operations
offline.

External discovery is performed by Codex only after a confirmed core gap. It
must use abstract capability terms. Never put a local path, filename, document
content, account identifier, medical/financial/student/child detail, secret, or
personal information into a web or registry query. If a task cannot be safely
abstracted, external discovery should stop as `blocked`.

## Permission gates

Catalog inspection and read-only research do not authorize any of the following:

- install, update, or enable a plugin, skill, app, CLI, library, or MCP server;
- authenticate an account or grant permissions;
- pay for a service;
- start a background service;
- execute third-party candidate code;
- write to an external system.

Each action requires explicit user confirmation. A later external write may
need a separate confirmation even after installation is approved.

## Trust and readiness

- Marketplace availability is not installation.
- Cache presence is not installation.
- A manifest declaration is not authentication or reachability.
- An installed state is not tool visibility or callability.
- Current-session visibility is not persistent installation proof.
- Unknown runtime evidence stays unknown.

Third-party candidates must pass source, license, compatibility, permission, and
high-risk-code gates before recommendation. Do not execute candidate code merely
to assess it.

## Reporting a problem

Use the private process in [SECURITY.md](../SECURITY.md). Do not attach a real
catalog or secret. Reproduce with synthetic metadata wherever possible.
