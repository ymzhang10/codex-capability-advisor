# CLI Reference

Set a reusable path after installing the skill:

```bash
advisor="${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py"
```

All commands use Python 3.11 or newer and the standard library only.

## Default locations

- Workspace: `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor`
- Compact summary: `$HOME/Codex-插件清单.md`

Every command accepts `--workspace PATH` and `--summary-path PATH` so tests or
isolated runs can use alternate destinations. Keep those two destinations
separate; publication rejects unsafe overlapping targets.

## `status`

```bash
python3 "$advisor" status --json
python3 "$advisor" status --live --json
```

`--json` is required for this command.

The default fast status reads and validates persisted artifacts, checks their
age, and compares a cheap local source fingerprint. It does not call the live
Codex CLI. Important fields include `fresh`, `artifact_valid`,
`artifact_status`, `cheap_source_match`, `refresh_required`, and
`validation_scope: "fast"`.

`--live` also discovers and calls the local Codex CLI, collects authoritative
sources, and compares their fingerprint with the validated generation. It is
read-only at the capability-advisor layer, but the underlying Codex CLI may use
network access depending on its version and configuration.

## `refresh`

```bash
python3 "$advisor" refresh
python3 "$advisor" refresh --dry-run
python3 "$advisor" refresh --force
```

Refresh performs live collection and publishes a complete artifact generation
when the current one is missing, invalid, changed, or older than 24 hours.

- `--dry-run` renders and validates the proposed generation logic but does not
  publish it.
- `--force` rebuilds even when the current generation is fresh and unchanged.
- With neither flag, a fresh unchanged generation returns `clean-skip`.

If an authoritative source is partial, refresh does not overwrite a prior
complete generation. If no complete prior generation exists, the operation can
be `blocked`.

## `query`

```bash
python3 "$advisor" query \
  --term "修复持续集成" \
  --term "fix CI" \
  --limit 12 \
  --json
```

At least one `--term` is required; repeat it for bilingual terms and synonyms.
The command reads a validated persisted catalog and does not perform a live
refresh.

Options:

- `--limit N`: maximum number of candidates; default `12`.
- `--kind KIND`: repeatable capability-kind filter.
- `--state STATE`: repeatable state filter.
- `--parent-plugin ID`: restrict children to one plugin.
- `--exact`: require exact search behavior instead of fallback matching.
- `--explain`: include token-level match details.
- `--json`: emit structured JSON instead of compact text.

Candidates include relevance score, readiness tier, state, parent plugin,
runtime evidence, warnings, blockers, and an evidence path. Ranking is a
shortlisting aid, not proof that a capability can run.

## `inventory`

```bash
python3 "$advisor" inventory
python3 "$advisor" inventory --all --json
python3 "$advisor" inventory --kind skill --state local --json
```

By default, inventory lists capabilities present on the machine and excludes
`available` and `cache_only` entries. `--all` includes the full discovery
catalog. It supports the same `--kind`, `--state`, and `--parent-plugin`
filters as query.

## Outcomes and exit codes

Every structured result includes an `outcome`:

| Outcome | Meaning | Exit code |
|---|---|---:|
| `done` | Requested check or operation completed with healthy evidence | `0` |
| `clean-skip` | Refresh was unnecessary because the generation was fresh and unchanged | `0` |
| `partial` | Usable result exists, but sources, freshness, or artifacts are degraded | `2` |
| `blocked` | A hard input, CLI, filesystem, integrity, or source condition prevents a trustworthy result | `3` |

Automation must inspect both the exit code and the JSON result frame. In
particular, exit code `0` can mean either `done` or `clean-skip`, and exit code
`2` must not be reported as a complete success.

## Typical safe sequence

```bash
python3 "$advisor" status --json
# If refresh_required is true and the result is rebuildable:
python3 "$advisor" refresh
python3 "$advisor" status --json
python3 "$advisor" query --term "<abstract task term>" --json
```

Do not query an untrusted catalog after status reports invalid artifacts. First
refresh successfully, or stop and report the blocker.
