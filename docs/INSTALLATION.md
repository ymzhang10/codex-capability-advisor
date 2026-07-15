# Installation

## 1. Review the package

Clone the repository and inspect `skills/capability-advisor/` before copying it
into your Codex home:

```bash
git clone https://github.com/ymzhang10/codex-capability-advisor.git
cd codex-capability-advisor
bash scripts/validate.sh
```

The runtime implementation uses Python 3.11+ and the standard library only.

## 2. Copy the skill

Only the skill package belongs in the Codex skills directory. The repository
README, community documents, and CI files stay outside it.

```bash
codex_home="${CODEX_HOME:-$HOME/.codex}"
skill_target="$codex_home/skills/capability-advisor"

if [ -e "$skill_target" ]; then
  mv "$skill_target" "$skill_target.backup-$(date +%Y%m%d-%H%M%S)"
fi

mkdir -p "$codex_home/skills"
cp -R skills/capability-advisor "$skill_target"
```

This creates a timestamped local backup when an existing installation is
present. It does not modify a marketplace, start a service, or authenticate an
account.

## 3. Validate the installed package

```bash
installed="${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor"
test -f "$installed/SKILL.md"
python3 "$installed/scripts/capability_catalog.py" --help
python3 -m unittest discover -s "$installed/tests"
```

Open a new Codex task and confirm that `capability-advisor` appears in the
available skills list.

## 4. Build the first local catalog

Start with a dry run, then publish only after inspecting the result frame:

```bash
advisor="${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py"
python3 "$advisor" refresh --dry-run
python3 "$advisor" refresh
python3 "$advisor" status --json
```

`refresh` and `status --live` call the local Codex CLI. They do not install or
authenticate anything, but the underlying Codex CLI may use network access.

The default generated files are local metadata under
`${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor`, plus the compact
summary `$HOME/Codex-插件清单.md`. Do not commit or publicly share them without
review because they can contain capability names and local evidence paths.

## 5. Optional automatic routing

Explicit invocation is always available:

```text
Use $capability-advisor to assess this non-trivial task before selecting tools.
```

For automatic use, add a thin rule like this to
`${CODEX_HOME:-$HOME/.codex}/AGENTS.md`:

```markdown
## Capability Routing

- Route each logical task once: for a new non-simple task that requires tool or
  skill selection, use `$capability-advisor` first.
- If the user explicitly names a skill or plugin, perform only a lightweight
  visibility, instruction, and blocker check.
- Skip simple translation, simple formatting, current time/date, one-line shell
  syntax, single stable facts, and maintenance of the advisor itself.
- Allow local refresh and read-only gap research. Require explicit confirmation
  before installation, configuration, authentication, payment, background
  services, third-party code execution, or external writes.
```

A closer project-level `AGENTS.md` can refine or override this global default.

## Update

Pull the repository, validate it, back up the installed directory, and copy the
new package using the same steps. Review [CHANGELOG.md](../CHANGELOG.md) and
[Versioning](VERSIONING.md) before updating across minor or major versions.

## Uninstall

Removing a skill or generated catalog is a local destructive action. Back up
anything you need, then remove it manually. This project intentionally does not
ship an automatic uninstaller.
