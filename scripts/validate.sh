#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
skill_root="$repo_root/skills/capability-advisor"

python3 "$repo_root/scripts/validate_public_repo.py"
python3 -m py_compile \
  "$skill_root/scripts/capability_catalog.py" \
  "$skill_root/scripts/catalog_core.py"
python3 -m unittest discover \
  -s "$skill_root/tests" \
  -p 'test_*.py'

quick_validate="${CODEX_HOME:-$HOME/.codex}/skills/.system/skill-creator/scripts/quick_validate.py"
if [[ -f "$quick_validate" ]]; then
  python3 "$quick_validate" "$skill_root"
else
  echo "system quick_validate.py: skipped (not installed)"
fi

echo "repository validation: OK"
