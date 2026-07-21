# Architecture

Codex Capability Advisor is a local skill package with two cooperating layers:

1. A Python catalog CLI that collects, normalizes, validates, publishes, and
   queries local capability metadata.
2. Skill instructions that tell Codex when to query the catalog, how to assess
   task fit, and when read-only external discovery is justified.

The Python code does not make the final `full`, `partial`, `gap`, or `blocked`
task decision. It supplies ranked evidence; the model reads the complete
instructions for selected skills and makes the task-level judgment.

## Execution ownership and scope

The active main task Agent reads the Skill instructions, interprets the local
catalog evidence, and owns the final routing and execution decision. The Python
layer only collects and ranks local evidence.

The package does not run as a standalone Agent, does not dispatch subagents,
and has no autonomous loop or cross-task memory. Execution subagents reuse a
decision handed off by the main task Agent instead of rerunning capability
routing independently.

Catalog and runtime-readiness evidence is host-local, not cross-host state.
Remote Agents and other machines must install the Skill and build their own
catalog; they cannot treat this host's session visibility, authentication, or
callability as fact. `agents/openai.yaml` is Codex UI metadata for the Skill,
not the definition of an independent Agent.

## Data flow

```text
Codex CLI output ─┐
plugin manifests ─┤
SKILL.md files ───┼─> collect -> normalize -> sanitize -> fingerprint
MCP metadata ─────┤                                 |
cache metadata ───┘                                 v
                                        atomic catalog generation
                                                  |
                                status / inventory / query
                                                  |
                                     task routing by Codex
                                                  |
                              optional read-only external discovery
```

## Collection

For live operations, the CLI discovers a working Codex executable by checking
an explicit `CODEX_CLI_PATH`, the process `PATH`, and known application-bundled
locations. Candidate executables are validated before use rather than accepted
by path alone.

The collector combines these evidence classes:

- authoritative plugin, marketplace, and MCP output from the local Codex CLI;
- plugin manifests and complete local/system `SKILL.md` files;
- app and MCP declarations, which describe capability presence but do not prove
  runtime reachability;
- cache-only packages, retained only as historical discovery candidates;
- optional runtime skill visibility, treated as session evidence and never as
  persistent installation proof.

If an authoritative source is unavailable, the result is degraded. A partial
live collection does not overwrite a previously complete generation.

## Normalization and identity

Plugin, skill, app, and MCP rows share a common capability shape. Stable IDs use
namespaces, source class, portable root identifiers, relative resource paths,
and semantic identity. This keeps same-name skills from different plugins
separate without embedding a user's absolute home path in the identity.

Installed and discovered versions are preserved separately. Version mismatch
warnings are limited to comparable strict semantic versions; cache fallback is
never promoted to installation evidence.

## Runtime readiness

Relevance and readiness are independent. Runtime fields such as `enabled`,
`authenticated`, `reachable`, `tools_visible`, `callable`, and
`session_visible` are tri-state: `true`, `false`, or unknown. Positive values
require direct evidence, explicit negative evidence produces `false`, and
missing evidence remains unknown.

Query results surface blockers and source health so a relevant but unauthenticated
or disabled capability is not presented as ready.

## Publication and integrity

A successful refresh renders four artifacts as one generation:

- `catalog.json`: structured catalog;
- `catalog.md`: detailed human-readable catalog;
- `state.json`: generation identity, source fingerprints, schema contract, and
  artifact hashes;
- a compact summary at `$HOME/Codex-插件清单.md` by default.

Publication uses staged files, backups, atomic replacement, and post-publication
validation. Catalog readers validate the current generation before returning
candidates. Mixed, missing, legacy-unverified, redirected, or tampered artifact
sets cannot silently become a fresh complete catalog.

The compatibility contract is `schema_version: 1`; the current incremental
contract is `schema_revision: 2`.

## Freshness

Fast status validates persisted artifacts and compares a cheap local source
fingerprint. A full refresh is required when artifacts are missing or invalid,
the local fingerprint changes, or the generation is older than 24 hours.
`status --live` additionally collects authoritative sources and compares their
source fingerprint without writing artifacts.

## Privacy boundary

Sanitization happens before persistence and fingerprinting. The catalog omits
secret values, credentials, headers, environment values, command argument
values, URL query parameters, and sensitive record content. Warnings are
generalized. The catalog may still contain capability names and local evidence
paths, so generated artifacts remain local metadata and should not be committed
or shared without review.

See [Security and privacy](SECURITY-PRIVACY.md) for the operational boundary.

## Deliberate non-goals

Version 0.1.x does not provide a background process, scheduler, UI, database,
automatic external search, marketplace updater, installer, authentication
manager, or external-write engine.
