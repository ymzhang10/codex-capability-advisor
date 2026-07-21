#!/usr/bin/env python3
"""Validate the public repository without third-party dependencies."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_ROOT = REPO_ROOT / "skills" / "capability-advisor"
REQUIRED_FILES = (
    "README.md",
    "README.zh.md",
    "LICENSE",
    "NOTICE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "docs/ARCHITECTURE.md",
    "docs/INSTALLATION.md",
    "skills/capability-advisor/SKILL.md",
    "skills/capability-advisor/agents/openai.yaml",
    "skills/capability-advisor/scripts/capability_catalog.py",
    "skills/capability-advisor/scripts/catalog_core.py",
    "skills/capability-advisor/references/routing-policy.md",
    "skills/capability-advisor/references/external-discovery.md",
    "skills/capability-advisor/references/registry-schema.md",
    "skills/capability-advisor/tests/fixtures/AGENTS.capability-routing.md",
    "examples/AGENTS.capability-routing.md",
)
FORBIDDEN_TRACKED_PARTS = {"__pycache__", ".DS_Store"}
FORBIDDEN_TRACKED_NAMES = {"catalog.json", "catalog.md", "state.json", "Codex-插件清单.md"}
SECRET_SHAPES = (
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
)
TEXT_SUFFIXES = {
    "",
    ".md",
    ".py",
    ".sh",
    ".txt",
    ".yaml",
    ".yml",
}


def repository_files() -> list[Path]:
    completed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    if completed.returncode == 0:
        return sorted(
            REPO_ROOT / item.decode("utf-8")
            for item in completed.stdout.split(b"\0")
            if item
        )
    return sorted(path for path in REPO_ROOT.rglob("*") if path.is_file() and ".git" not in path.parts)


def validate_required_files(errors: list[str]) -> None:
    for relative in REQUIRED_FILES:
        if not (REPO_ROOT / relative).is_file():
            errors.append(f"missing required file: {relative}")


def validate_skill_frontmatter(errors: list[str]) -> None:
    skill_path = SKILL_ROOT / "SKILL.md"
    if not skill_path.is_file():
        return
    text = skill_path.read_text(encoding="utf-8")
    match = re.match(r"\A---\n(?P<header>.*?)\n---\n", text, re.S)
    if match is None:
        errors.append("SKILL.md must begin with YAML frontmatter")
        return
    keys = re.findall(r"^([A-Za-z_][A-Za-z0-9_-]*):", match.group("header"), re.M)
    if keys != ["name", "description"]:
        errors.append(f"SKILL.md frontmatter keys must be name, description; got {keys}")
    if not re.search(r"(?m)^name:\s*capability-advisor\s*$", match.group("header")):
        errors.append("SKILL.md name must be capability-advisor")


def validate_markdown_links(errors: list[str]) -> None:
    link_pattern = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    for path in repository_files():
        if path.suffix.lower() != ".md":
            continue
        text = path.read_text(encoding="utf-8")
        for raw_target in link_pattern.findall(text):
            target = raw_target.strip().split(maxsplit=1)[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            relative_target = target.split("#", 1)[0]
            if relative_target and not (path.parent / relative_target).resolve().exists():
                errors.append(f"broken local Markdown link: {path.relative_to(REPO_ROOT)} -> {target}")


def validate_public_files(errors: list[str]) -> None:
    forbidden_home = "/Users" + "/ymzhang"
    for path in repository_files():
        relative = path.relative_to(REPO_ROOT)
        if any(part in FORBIDDEN_TRACKED_PARTS for part in relative.parts):
            errors.append(f"generated/private file must not be tracked: {relative}")
            continue
        if path.name.endswith((".pyc", ".pyo")) or path.name in FORBIDDEN_TRACKED_NAMES:
            errors.append(f"generated/private file must not be tracked: {relative}")
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if forbidden_home in text:
            errors.append(f"personal home path found: {relative}")
        for pattern in SECRET_SHAPES:
            if pattern.search(text):
                errors.append(f"secret-shaped literal found: {relative} ({pattern.pattern})")


def main() -> int:
    errors: list[str] = []
    validate_required_files(errors)
    validate_skill_frontmatter(errors)
    validate_markdown_links(errors)
    validate_public_files(errors)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("public repository validation: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
