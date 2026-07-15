#!/usr/bin/env python3
"""Local-only capability catalog collector and command-line interface."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import uuid
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

import catalog_core as core


SCHEMA_VERSION = 1
SCHEMA_REVISION = 2
STATE_SCHEMA_VERSION = 2
CHEAP_SOURCE_SCOPE_VERSION = 1
STATE_SELF_HASH_ALGORITHM = "sha256-with-self-field-zeroed-v1"
ZERO_SHA256 = "0" * 64
GENERATION_MARKER_PREFIX = "capability-catalog-generation:"


def _default_home() -> Path:
    return Path(os.environ.get("HOME") or Path.home()).expanduser()


def _default_codex_home() -> Path:
    return Path(os.environ.get("CODEX_HOME") or (_default_home() / ".codex")).expanduser()


def _default_workspace() -> Path:
    return _default_codex_home() / "workspaces" / "capability-advisor"


def _default_summary_path() -> Path:
    return _default_home() / "Codex-插件清单.md"


DEFAULT_WORKSPACE = _default_workspace()
DEFAULT_SUMMARY_PATH = _default_summary_path()
FRESH_SECONDS = 24 * 60 * 60
DEFAULT_APP_CANDIDATES = (
    Path("/Applications/ChatGPT.app/Contents/Resources/codex"),
    Path("/Applications/Codex.app/Contents/Resources/codex"),
)
CAPABILITY_KINDS = {"plugin", "skill", "app", "mcp"}
CAPABILITY_STATES = {
    "installed_enabled",
    "installed_disabled",
    "local",
    "system",
    "available",
    "cache_only",
}
MACHINE_PRESENT_STATES = {
    "installed_enabled",
    "installed_disabled",
    "local",
    "system",
}


class CliDiscoveryError(RuntimeError):
    def __init__(self, warnings: list[str]):
        super().__init__("no working Codex CLI found")
        self.warnings = warnings


class ArtifactPublicationError(RuntimeError):
    def __init__(self, message: str, recovery_backups: Iterable[Path | str] = ()):
        super().__init__(message)
        self.recovery_backups = tuple(str(path) for path in recovery_backups)


def discover_codex_cli(
    *,
    env: Mapping[str, str] | None = None,
    which_func=shutil.which,
    runner=subprocess.run,
    app_candidates: Iterable[Path | str] | None = None,
) -> dict[str, Any]:
    """Find the first executable Codex CLI that passes a version probe."""

    environment = os.environ if env is None else env
    candidates: list[Path] = []
    configured = environment.get("CODEX_CLI_PATH")
    if configured:
        candidates.append(Path(configured).expanduser())
    from_path = which_func("codex")
    if from_path:
        candidates.append(Path(from_path).expanduser())
    candidates.extend(Path(item).expanduser() for item in (app_candidates or DEFAULT_APP_CANDIDATES))

    warnings: list[str] = []
    attempted: set[str] = set()
    for candidate in candidates:
        candidate_text = str(candidate)
        if candidate_text in attempted:
            continue
        attempted.add(candidate_text)
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            warnings.append(f"Codex CLI candidate is not executable: {candidate_text}")
            continue
        try:
            completed = runner(
                [candidate_text, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except subprocess.TimeoutExpired:
            warnings.append(f"Codex CLI version probe timed out: {candidate_text}")
            continue
        except OSError as exc:
            warnings.append(
                f"Codex CLI version probe failed: {candidate_text} ({exc.__class__.__name__})"
            )
            continue
        if completed.returncode != 0:
            warnings.append(
                f"Codex CLI candidate failed validation: {candidate_text} "
                f"(exit {completed.returncode})"
            )
            continue
        version = str(completed.stdout or "").strip().splitlines()
        version_text = version[0] if version else "unknown"
        return {
            "path": candidate_text,
            "version": version_text,
            "warnings": warnings,
        }
    raise CliDiscoveryError(warnings)


def _run_codex_json(
    cli_path: Path | str,
    arguments: list[str],
    *,
    runner=subprocess.run,
) -> tuple[Any, str, str | None]:
    command = [str(cli_path), *arguments]
    label = " ".join(arguments[:-1])
    try:
        completed = runner(
            command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {}, "partial", f"Codex CLI command timed out: {label}"
    except OSError as exc:
        return {}, "partial", f"Codex CLI command failed: {label} ({exc.__class__.__name__})"
    if completed.returncode != 0:
        return {}, "partial", f"Codex CLI command failed: {label} (exit {completed.returncode})"
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return {}, "partial", f"Codex CLI command returned invalid JSON: {label}"
    return core.recursive_redact(payload), "done", None


def collect_live_sources(
    cli_path: Path | str,
    *,
    runner=subprocess.run,
) -> dict[str, Any]:
    """Collect the three authoritative live JSON sources without shell execution."""

    commands = {
        "plugin_list": ["plugin", "list", "--available", "--json"],
        "marketplace_list": ["plugin", "marketplace", "list", "--json"],
        "mcp_list": ["mcp", "list", "--json"],
    }
    payloads: dict[str, Any] = {}
    source_health: dict[str, str] = {}
    warnings: list[str] = []
    for name, arguments in commands.items():
        payload, health, warning = _run_codex_json(cli_path, arguments, runner=runner)
        if health == "done" and not _valid_cli_payload_shape(name, payload):
            payload = {}
            health = "partial"
            warning = f"Codex CLI JSON schema mismatch: {name}"
        payloads[name] = payload
        source_health[name] = health
        if warning:
            warnings.append(warning)
    outcome = "done" if all(value == "done" for value in source_health.values()) else "partial"
    return {
        "plugin_cli_data": payloads["plugin_list"],
        "marketplace_data": payloads["marketplace_list"],
        "mcp_data": payloads["mcp_list"],
        "source_health": source_health,
        "warnings": warnings,
        "outcome": outcome,
    }


def _valid_cli_payload_shape(source_name: str, payload: Any) -> bool:
    """Accept the documented 0.144.2 shapes while allowing future extra fields."""

    if source_name == "plugin_list":
        if not isinstance(payload, Mapping):
            return False

        def valid_plugin_row(row: Any) -> bool:
            if not isinstance(row, Mapping):
                return False
            for field in ("installed", "enabled"):
                if field in row and type(row.get(field)) is not bool:
                    return False
            return "state" not in row or isinstance(row.get("state"), str)

        plugins = payload.get("plugins")
        if isinstance(plugins, list):
            return all(valid_plugin_row(row) for row in plugins)
        if isinstance(plugins, Mapping):
            return all(valid_plugin_row(row) for row in plugins.values())
        installed = payload.get("installed")
        available = payload.get("available")
        return (
            isinstance(installed, list)
            and isinstance(available, list)
            and all(valid_plugin_row(row) for row in [*installed, *available])
        )
    if source_name == "marketplace_list":
        return isinstance(payload, Mapping) and isinstance(
            payload.get("marketplaces"), list
        )
    if source_name == "mcp_list":
        if isinstance(payload, list):
            return True
        return isinstance(payload, Mapping) and isinstance(
            payload.get("servers"), (list, Mapping)
        )
    return False


_SCOPE_TYPE_ALIASES = {
    "repo": "repo",
    "repository": "repo",
    "project": "repo",
    "workspace": "repo",
    "session": "repo",
    "user": "user",
    "global": "user",
    "user_codex": "user",
    "user_agents": "user",
    "admin": "admin",
    "administrator": "admin",
    "etc": "admin",
    "system": "system",
    "builtin": "system",
    "built_in": "system",
    "plugin": "plugin",
    "extra": "extra",
}


def _normalized_scope(
    value: Any,
    *,
    default_type: str = "user",
    default_root: Any = None,
) -> dict[str, Any]:
    if isinstance(value, Mapping):
        raw_type = value.get("type")
        raw_root = value.get("root", default_root)
    elif isinstance(value, str):
        raw_type = value
        raw_root = default_root
    else:
        raw_type = default_type
        raw_root = default_root
    normalized_type = core.normalize_text(raw_type).replace("-", "_")
    scope_type = _SCOPE_TYPE_ALIASES.get(
        normalized_type,
        _SCOPE_TYPE_ALIASES.get(default_type, "user"),
    )
    return {
        "type": scope_type,
        "root": str(raw_root) if raw_root else None,
    }


def probe_runtime_skills(
    cli_path: Path | str,
    *,
    cwd: Path | str | None = None,
    popen_factory=subprocess.Popen,
) -> dict[str, Any]:
    """Read the current app-server skill view without enabling remote features."""

    effective_cwd = (
        Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()
    )
    command = [
        str(cli_path),
        "--disable",
        "remote_plugin",
        "--disable",
        "apps",
        "app-server",
    ]
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "clientInfo": {"name": "capability-advisor", "version": "1"},
                "capabilities": {},
            },
        },
        {"jsonrpc": "2.0", "method": "initialized", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "skills/list",
            "params": {"cwds": [str(effective_cwd)], "forceReload": False},
        },
    ]
    deadline = time.monotonic() + 10.0
    process = None
    reader_thread = None
    stderr_thread = None
    response_queue: queue.Queue[Any] = queue.Queue()
    stream_closed = object()

    def fallback(warning: str) -> dict[str, Any]:
        return {
            "rows": [],
            "source_health": "partial",
            "mode": "fallback",
            "warnings": [warning],
        }

    def remaining_seconds() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return remaining

    def read_stdout(stream) -> None:
        try:
            while True:
                line = stream.readline()
                if not line:
                    break
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(message, Mapping):
                    response_queue.put(dict(message))
        except (OSError, ValueError):
            pass
        finally:
            response_queue.put(stream_closed)

    def discard_stderr(stream) -> None:
        try:
            while stream.read(8192):
                pass
        except (OSError, ValueError):
            pass

    def send_message(stream, message: Mapping[str, Any]) -> None:
        stream.write(
            json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n"
        )
        stream.flush()

    def await_response(response_id: int) -> Mapping[str, Any]:
        while True:
            try:
                response = response_queue.get(timeout=remaining_seconds())
            except queue.Empty as exc:
                raise TimeoutError from exc
            if response is stream_closed:
                raise RuntimeError("app-server output closed")
            if response.get("id") != response_id:
                continue
            if response.get("error") is not None:
                raise RuntimeError("app-server returned an error")
            return response

    try:
        process = popen_factory(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(effective_cwd),
            bufsize=1,
        )
        if process.stdin is None or process.stdout is None:
            raise RuntimeError("app-server pipes unavailable")
        reader_thread = threading.Thread(
            target=read_stdout,
            args=(process.stdout,),
            daemon=True,
            name="capability-advisor-app-server-stdout",
        )
        reader_thread.start()
        if process.stderr is not None:
            stderr_thread = threading.Thread(
                target=discard_stderr,
                args=(process.stderr,),
                daemon=True,
                name="capability-advisor-app-server-stderr",
            )
            stderr_thread.start()

        send_message(process.stdin, messages[0])
        await_response(1)
        send_message(process.stdin, messages[1])
        send_message(process.stdin, messages[2])
        result_payload = await_response(2).get("result")
    except (TimeoutError, subprocess.TimeoutExpired):
        return fallback("runtime skills probe timed out; filesystem fallback used")
    except (OSError, RuntimeError, AttributeError, TypeError):
        return fallback("runtime skills probe failed; filesystem fallback used")
    finally:
        if process is not None:
            try:
                if process.poll() is None:
                    process.terminate()
            except (AttributeError, OSError):
                pass
            try:
                if process.stdin is not None:
                    process.stdin.close()
            except (AttributeError, OSError, ValueError):
                pass
            try:
                process.wait(timeout=max(0.01, deadline - time.monotonic()))
            except (AttributeError, OSError, subprocess.TimeoutExpired):
                try:
                    process.kill()
                    process.wait(timeout=0.25)
                except (AttributeError, OSError, subprocess.TimeoutExpired):
                    pass
            for stream_name in ("stdout", "stderr"):
                try:
                    stream = getattr(process, stream_name)
                    if stream is not None:
                        stream.close()
                except (AttributeError, OSError, ValueError):
                    pass
        for thread in (reader_thread, stderr_thread):
            if thread is not None:
                thread.join(timeout=0.25)

    grouped_errors = 0
    skills: Any
    if isinstance(result_payload, Mapping) and isinstance(result_payload.get("data"), list):
        skills = []
        for group in result_payload["data"]:
            if not isinstance(group, Mapping):
                grouped_errors += 1
                continue
            errors = group.get("errors")
            if errors:
                grouped_errors += len(errors) if isinstance(errors, list) else 1
            group_skills = group.get("skills")
            if group_skills is None:
                group_skills = []
            if not isinstance(group_skills, list):
                grouped_errors += 1
                continue
            for item in group_skills:
                if not isinstance(item, Mapping):
                    grouped_errors += 1
                    continue
                skills.append({**dict(item), "_group_cwd": group.get("cwd")})
    elif isinstance(result_payload, Mapping):
        skills = result_payload.get("skills")
    else:
        skills = result_payload
    if not isinstance(skills, list):
        return {
            "rows": [],
            "source_health": "partial",
            "mode": "fallback",
            "warnings": ["runtime skills probe returned an unsupported response; filesystem fallback used"],
        }

    rows: list[dict[str, Any]] = []
    for item in skills:
        if not isinstance(item, Mapping) or not item.get("path"):
            continue
        enabled = item.get("enabled")
        raw_scope = item.get("scope")
        group_cwd = item.get("_group_cwd")
        scope = _normalized_scope(
            raw_scope,
            default_type="repo" if group_cwd else "user",
            default_root=group_cwd,
        )
        rows.append(
            {
                "path": str(Path(str(item["path"])).expanduser().resolve()),
                "enabled": enabled if isinstance(enabled, bool) else None,
                "scope": scope,
                "session_visible": True,
            }
        )
    warnings = []
    if grouped_errors:
        warnings.append(
            f"runtime skills probe reported {grouped_errors} grouped error(s)"
        )
    return {
        "rows": rows,
        "source_health": "partial" if grouped_errors else "done",
        "mode": "live-partial" if grouped_errors else "live",
        "warnings": warnings,
    }


def _canonical_plugin_id(value: Any) -> str:
    return core.normalize_text(value)


def _stable_source_record_key(
    item: Any,
    identity_keys: tuple[str, ...],
) -> tuple[tuple[str, ...], str]:
    if isinstance(item, Mapping):
        identity = tuple(core.normalize_text(item.get(key)) for key in identity_keys)
    else:
        identity = ()
    serialized = json.dumps(
        core.recursive_redact(item),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return identity, serialized


def _sorted_source_records(value: Any, identity_keys: tuple[str, ...]) -> Any:
    if not isinstance(value, list):
        return value
    return sorted(value, key=lambda item: _stable_source_record_key(item, identity_keys))


def _plugin_cli_fingerprint_input(payload: Any) -> Any:
    identity_keys = (
        "pluginId",
        "plugin_id",
        "id",
        "name",
        "marketplaceName",
    )
    if isinstance(payload, list):
        return _sorted_source_records(payload, identity_keys)
    if not isinstance(payload, dict):
        return payload
    ordered = dict(payload)
    for key in ("installed", "available", "plugins"):
        if key in ordered:
            ordered[key] = _sorted_source_records(ordered[key], identity_keys)
    return ordered


def _marketplace_fingerprint_input(payload: Any) -> Any:
    identity_keys = ("name", "id", "root")
    if isinstance(payload, list):
        return _sorted_source_records(payload, identity_keys)
    if not isinstance(payload, dict):
        return payload
    ordered = dict(payload)
    if "marketplaces" in ordered:
        ordered["marketplaces"] = _sorted_source_records(
            ordered["marketplaces"], identity_keys
        )
    return ordered


def _strict_semver(value: Any) -> bool:
    return core.compare_semver(value, value) == 0


def _version_mismatch_warning(installed: Any, discovered: Any) -> str | None:
    comparison = core.compare_semver(installed, discovered)
    if comparison in {-1, 1}:
        return f"version mismatch: installed {installed}, discovered {discovered}"
    return None


_PLUGIN_INTERFACE_ALIASES = {
    "display_name": ("display_name", "displayName"),
    "short_description": ("short_description", "shortDescription"),
    "long_description": ("long_description", "longDescription"),
    "developer_name": ("developer_name", "developerName"),
    "category": ("category",),
    "capabilities": ("capabilities",),
    "website_url": ("website_url", "websiteURL"),
    "privacy_policy_url": ("privacy_policy_url", "privacyPolicyURL"),
    "terms_of_service_url": ("terms_of_service_url", "termsOfServiceURL"),
    "default_prompt": ("default_prompt", "defaultPrompt"),
    "brand_color": ("brand_color", "brandColor"),
    "composer_icon": ("composer_icon", "composerIcon"),
    "logo": ("logo",),
    "support_url": ("support_url", "supportURL"),
    "brand_color_dark": ("brand_color_dark", "brandColorDark"),
    "screenshots": ("screenshots",),
}


_PLUGIN_INTERFACE_STRING_FIELDS = frozenset(
    {
        "display_name",
        "short_description",
        "long_description",
        "developer_name",
        "category",
        "website_url",
        "privacy_policy_url",
        "terms_of_service_url",
        "brand_color",
        "composer_icon",
        "logo",
        "support_url",
        "brand_color_dark",
    }
)
_PLUGIN_INTERFACE_LIST_FIELDS = frozenset({"capabilities", "screenshots"})


def _normalized_plugin_interface(value: Any) -> tuple[dict[str, Any], list[str]]:
    if value is None:
        return {}, []
    if not isinstance(value, Mapping):
        return {}, ["plugin manifest interface is not a mapping"]
    normalized: dict[str, Any] = {}
    warnings: list[str] = []
    for target, aliases in _PLUGIN_INTERFACE_ALIASES.items():
        for alias in aliases:
            if alias in value:
                item = value[alias]
                valid = False
                if target in _PLUGIN_INTERFACE_STRING_FIELDS:
                    valid = isinstance(item, str) and bool(item.strip())
                elif target in _PLUGIN_INTERFACE_LIST_FIELDS:
                    valid = isinstance(item, list) and all(
                        isinstance(entry, str) and bool(entry.strip()) for entry in item
                    )
                elif target == "default_prompt":
                    valid = (
                        isinstance(item, str)
                        and bool(item.strip())
                    ) or (
                        isinstance(item, list)
                        and all(
                            isinstance(entry, str) and bool(entry.strip())
                            for entry in item
                        )
                    )
                if valid:
                    normalized[target] = core.recursive_redact(item)
                elif item is not None:
                    warnings.append(
                        f"plugin manifest interface field {target} has invalid type"
                    )
                break
    return normalized, warnings


def _entry_text(
    entry: Mapping[str, Any], snake_case: str, camel_case: str
) -> tuple[str | None, str | None]:
    key = snake_case if snake_case in entry else camel_case
    if key not in entry or entry.get(key) is None:
        return None, None
    value = entry.get(key)
    if isinstance(value, str) and value.strip():
        sanitized = core.recursive_redact(value)
        return (sanitized if isinstance(sanitized, str) else None), None
    return None, f"plugin CLI field {snake_case} has invalid type"


def _safe_provenance(value: Any) -> tuple[dict[str, Any] | None, str | None]:
    if value is None:
        return None, None
    if isinstance(value, str):
        kind = core.normalize_text(value)
    elif isinstance(value, Mapping):
        item = value.get("kind")
        kind = core.normalize_text(item) if isinstance(item, str) else ""
        if item is None:
            return None, None
    else:
        return None, "plugin CLI field provenance has invalid type"
    if not kind or re.fullmatch(r"[a-z0-9_.-]+", kind) is None:
        return None, "plugin CLI field provenance.kind has invalid type"
    return {"kind": kind}, None


def _extract_cli_plugin_entries(payload: Any) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if isinstance(payload, list):
        entries.extend(item for item in payload if isinstance(item, dict))
    elif isinstance(payload, dict):
        plugins = payload.get("plugins")
        if isinstance(plugins, list):
            entries.extend(item for item in plugins if isinstance(item, dict))
        elif isinstance(plugins, dict):
            for raw_id, item in plugins.items():
                if isinstance(item, dict):
                    entries.append({"id": raw_id, **item})
        for state_key, installed in (("installed", True), ("available", False)):
            state_entries = payload.get(state_key)
            if not isinstance(state_entries, list):
                continue
            for item in state_entries:
                if isinstance(item, dict):
                    entries.append(
                        {
                            **item,
                            "installed": installed,
                            state_key: True,
                            "_catalog_container_state": state_key,
                        }
                    )
    return entries


def _manifest_path_from_entry(entry: Mapping[str, Any]) -> Path | None:
    source = entry.get("source")
    source_path = source.get("path") if isinstance(source, Mapping) else None
    raw_path = (
        source_path
        or entry.get("manifest_path")
        or entry.get("install_path")
        or entry.get("plugin_path")
        or entry.get("path")
        or entry.get("root")
    )
    if not raw_path:
        return None
    path = Path(str(raw_path)).expanduser()
    if path.name == "plugin.json":
        return path.resolve()
    return (path / ".codex-plugin" / "plugin.json").resolve()


def _plugin_state(entry: Mapping[str, Any]) -> str:
    container_state = entry.get("_catalog_container_state")
    if container_state == "available":
        return "available"
    state = str(entry.get("state") or "").casefold()
    explicit_installed = entry.get("installed")
    if type(explicit_installed) is bool:
        installed = explicit_installed
    else:
        installed = container_state == "installed" or state in {
            "installed",
            "installed_enabled",
            "installed_disabled",
        }
    if installed:
        enabled = entry.get("enabled")
        if isinstance(enabled, bool):
            return "installed_enabled" if enabled else "installed_disabled"
        return "installed_enabled" if state == "installed_enabled" else "installed_disabled"
    return "available"


def _cache_candidates(cache_root: Path) -> dict[str, list[dict[str, Any]]]:
    candidates: dict[str, list[dict[str, Any]]] = {}
    if not cache_root.is_dir():
        return candidates
    for manifest_path in sorted(cache_root.rglob(".codex-plugin/plugin.json")):
        parsed = core.parse_plugin_manifest(manifest_path)
        data = parsed["data"]
        try:
            relative_parts = manifest_path.relative_to(cache_root).parts
        except ValueError:
            relative_parts = ()
        marketplace_name = relative_parts[0] if len(relative_parts) >= 5 else None
        path_plugin_name = relative_parts[1] if len(relative_parts) >= 5 else None
        plugin_name = data.get("id") or data.get("name") or path_plugin_name
        if plugin_name is None:
            continue
        raw_id = str(plugin_name)
        if marketplace_name and "@" not in raw_id:
            raw_id = f"{raw_id}@{marketplace_name}"
        canonical = _canonical_plugin_id(raw_id)
        path_version = relative_parts[2] if len(relative_parts) >= 5 else None
        version = data.get("version") or path_version or manifest_path.parent.parent.name
        candidates.setdefault(canonical, []).append(
            {
                "raw_id": str(raw_id),
                "plugin_name": str(plugin_name),
                "marketplace_name": marketplace_name,
                "version": str(version) if version is not None else None,
                "manifest": parsed,
                "manifest_path": manifest_path.resolve(),
            }
        )
    return candidates


def _newest_cache_candidate(candidates: Iterable[dict[str, Any]]) -> dict[str, Any]:
    candidate_list = list(candidates)
    if not candidate_list:
        raise ValueError("cache candidate list must not be empty")
    comparable = [item for item in candidate_list if _strict_semver(item.get("version"))]
    warnings: list[str] = []
    if len(comparable) == len(candidate_list):
        chosen = comparable[0]
        for candidate in comparable[1:]:
            comparison = core.compare_semver(candidate.get("version"), chosen.get("version"))
            if comparison == 1 or (
                comparison == 0
                and str(candidate.get("manifest_path") or "")
                > str(chosen.get("manifest_path") or "")
            ):
                chosen = candidate
    elif len(candidate_list) == 1:
        chosen = candidate_list[0]
    else:
        chosen = max(
            candidate_list,
            key=lambda item: str(item.get("manifest_path") or ""),
        )
        warnings.append(
            "cache candidate versions are not all strict SemVer; "
            "incomparable candidates used deterministic path fallback"
        )
    return {**chosen, "selection_warnings": warnings}


def _matching_cache_candidate(
    candidates: Iterable[dict[str, Any]], installed_version: Any
) -> dict[str, Any] | None:
    if not isinstance(installed_version, str) or not installed_version:
        return None
    candidate_list = list(candidates)
    exact = [
        item for item in candidate_list if item.get("version") == installed_version
    ]
    matches = exact or [
        item
        for item in candidate_list
        if core.compare_semver(installed_version, item.get("version")) == 0
    ]
    if not matches:
        return None
    chosen = max(matches, key=lambda item: str(item.get("manifest_path") or ""))
    return {**chosen, "selection_warnings": []}


def _plugin_root(manifest_path: Path) -> Path:
    return manifest_path.parent.parent


def _resource_refs(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, str):
        return [{"path": value}]
    if isinstance(value, list):
        refs: list[dict[str, Any]] = []
        for item in value:
            refs.extend(_resource_refs(item))
        return refs
    if not isinstance(value, dict):
        return []
    if any(key in value for key in ("path", "name", "id", "description")):
        return [dict(value)]
    refs = []
    for name, item in value.items():
        if isinstance(item, str):
            refs.append({"name": name, "path": item})
        elif isinstance(item, dict):
            refs.append({"name": name, **item})
        else:
            refs.append({"name": name})
    return refs


def _read_json_resource(path: Path) -> tuple[Any, str | None, list[str], str]:
    warnings: list[str] = []
    try:
        payload = path.read_bytes()
    except OSError as exc:
        return {}, None, [f"unable to read referenced resource: {exc.__class__.__name__}"], "low"
    try:
        data = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        data = {}
        warnings.append(f"malformed referenced resource: {exc.__class__.__name__}")
    if not isinstance(data, (dict, list)):
        data = {}
        warnings.append("referenced resource root is not an object or list")
    return (
        core.recursive_redact(data),
        core.content_sha256(payload),
        warnings,
        "low" if warnings else "high",
    )


def _resource_path(
    root: Path,
    ref: Mapping[str, Any],
) -> tuple[Path | None, str | None]:
    raw_path = ref.get("path")
    if not raw_path:
        return None, None
    relative_path = Path(str(raw_path))
    if relative_path.is_absolute():
        return None, "rejected manifest resource path: absolute paths are not allowed"
    if ".." in relative_path.parts:
        return None, "rejected manifest resource path: parent traversal is not allowed"
    resolved_root = root.resolve()
    path = (resolved_root / relative_path).resolve()
    try:
        path.relative_to(resolved_root)
    except ValueError:
        return None, "rejected manifest resource path: symlink escaped plugin root"
    return path, None


def _skill_resource_paths(
    root: Path,
    ref: Mapping[str, Any],
) -> tuple[list[Path], list[str]]:
    path, rejected = _resource_path(root, ref)
    if rejected:
        return [], [rejected]
    if path is None:
        return [], []
    if not path.is_dir():
        return [path], []

    resolved_root = root.resolve()
    paths: list[Path] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for candidate in sorted(path.rglob("SKILL.md")):
        resolved = candidate.resolve()
        try:
            resolved.relative_to(resolved_root)
        except ValueError:
            warnings.append("rejected manifest resource path: symlink escaped plugin root")
            continue
        key = str(resolved)
        if key not in seen and resolved.is_file():
            seen.add(key)
            paths.append(resolved)
    return paths, warnings


_JSON_SINGLE_RESOURCE_KEYS = {
    "name",
    "id",
    "description",
    "type",
    "transport",
    "url",
    "endpoint",
    "command",
    "args",
    "cwd",
    "repository",
    "auth_status",
}


def _json_collection_items(data: Any, wrapper: str, fallback_name: str) -> list[dict[str, Any]]:
    payload = data
    if isinstance(data, dict):
        wrapper_aliases = {
            "apps": ("apps",),
            "mcpServers": ("mcpServers", "mcp_servers", "mcp"),
        }.get(wrapper, (wrapper,))
        for alias in wrapper_aliases:
            if alias in data:
                payload = data[alias]
                break

    if isinstance(payload, list):
        rows: list[dict[str, Any]] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            row = dict(item)
            row.setdefault(
                "name",
                str(
                    row.get("id")
                    or f"{fallback_name}-{core.fingerprint_payload(row)[:12]}"
                ),
            )
            rows.append(row)
        return rows

    if not isinstance(payload, dict):
        return []
    if _JSON_SINGLE_RESOURCE_KEYS.intersection(payload):
        row = dict(payload)
        row.setdefault("name", str(row.get("id") or fallback_name))
        return [row]

    rows = []
    for map_name, item in payload.items():
        if not isinstance(item, dict):
            continue
        row = dict(item)
        row.setdefault("name", str(map_name))
        rows.append(row)
    return rows


_RESOURCE_IDENTITY_FIELDS = (
    "id",
    "name",
    "slug",
    "connector_id",
    "connectorId",
    "connector",
    "endpoint",
    "url",
    "command",
    "type",
    "transport",
)
_RESOURCE_STRONG_IDENTITY_FIELDS = {
    "id",
    "slug",
    "connector_id",
    "connectorId",
    "connector",
    "endpoint",
    "url",
    "command",
}


def _resource_semantic_fingerprint(resource: Mapping[str, Any], wrapper: str) -> str:
    identity = {
        key: resource.get(key)
        for key in _RESOURCE_IDENTITY_FIELDS
        if resource.get(key) is not None
    }
    if not _RESOURCE_STRONG_IDENTITY_FIELDS.intersection(identity):
        identity = {"resource": dict(resource)}
    return core.fingerprint_payload({"wrapper": wrapper, "identity": identity})[:16]


def _stable_resource_namespaces(
    resources: list[Mapping[str, Any]],
    *,
    wrapper: str,
    prefix: str,
) -> list[str]:
    semantic = [
        _resource_semantic_fingerprint(resource, wrapper) for resource in resources
    ]
    return [f"{prefix}:{identity}" for identity in semantic]


def _expanded_json_resources(
    root: Path,
    ref: Mapping[str, Any],
    *,
    wrapper: str,
    inline_namespace: str | None = None,
) -> list[dict[str, Any]]:
    if inline_namespace is None:
        inline_namespace = _stable_resource_namespaces(
            [ref], wrapper=wrapper, prefix="inline"
        )[0]
    path, rejected = _resource_path(root, ref)
    if rejected:
        return [
            {
                "data": dict(ref),
                "content_hash": None,
                "warnings": [rejected],
                "evidence_confidence": "low",
                "evidence_paths": [],
                "resource_namespace": inline_namespace,
            }
        ]
    if path is None:
        return [
            {
                "data": dict(ref),
                "content_hash": None,
                "warnings": [],
                "evidence_confidence": "medium",
                "evidence_paths": [],
                "resource_namespace": inline_namespace,
            }
        ]

    resource_data, content_hash, warnings, confidence = _read_json_resource(path)
    items = _json_collection_items(resource_data, wrapper, path.stem)
    if not items and warnings:
        items = [{}]
    rows = []
    relative_path = path.resolve().relative_to(root.resolve()).as_posix()
    resource_namespaces = _stable_resource_namespaces(
        items,
        wrapper=wrapper,
        prefix=relative_path,
    )
    for item, resource_namespace in zip(items, resource_namespaces):
        rows.append(
            {
                "data": {**dict(ref), **item},
                "content_hash": content_hash,
                "warnings": list(warnings),
                "evidence_confidence": confidence,
                "evidence_paths": [str(path)],
                "resource_namespace": resource_namespace,
            }
        )
    return rows


def _transport_details(entry: Mapping[str, Any]) -> tuple[str | None, str | None, str]:
    transport_config = entry.get("transport")
    if isinstance(transport_config, Mapping):
        transport = transport_config.get("type")
        raw_endpoint = transport_config.get("url") or transport_config.get("endpoint")
    else:
        transport = entry.get("transport_type") or transport_config or entry.get("type")
        raw_endpoint = None
    transport_type = str(transport) if transport is not None else None
    endpoint = core.sanitize_endpoint(raw_endpoint or entry.get("url") or entry.get("endpoint"))
    normalized = core.normalize_text(transport_type).replace("-", "_")
    if normalized in {"http", "https", "streamable_http", "sse"} or endpoint:
        family = "http"
    elif normalized in {"stdio", "process", "command"} or entry.get("command"):
        family = "stdio"
    else:
        family = normalized or "unknown"
    return transport_type, endpoint, family


def _authentication_truth(auth_status: Any) -> bool | None:
    normalized = core.normalize_text(auth_status).replace("-", "_")
    if normalized in {"not_logged_in", "not logged in", "unauthenticated"}:
        return False
    if normalized in {"logged_in", "logged in", "authenticated", "authorized"}:
        return True
    return None


def _runtime_target_id(
    name: str,
    *,
    parent_plugin_id: str | None,
    endpoint: str | None,
    transport_family: str,
) -> str:
    return core.stable_capability_id(
        "runtime_target",
        name,
        parent_plugin_id=parent_plugin_id,
        origin="runtime",
        namespace=f"{transport_family}:{endpoint or ''}",
    )


def _deduplicated_strings(values: Iterable[Any]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str) or not value.strip():
            continue
        key = core.normalize_text(value)
        if key and key not in seen:
            seen.add(key)
            result.append(value)
    return result


def _merged_confidence(*values: Any) -> str:
    rank = {"low": 0, "medium": 1, "high": 2}
    normalized = [str(value) for value in values if str(value) in rank]
    return min(normalized, key=rank.__getitem__) if normalized else "low"


def _skill_metadata_bundle(skill_path: Path, skill: Mapping[str, Any]) -> dict[str, Any]:
    skill_evidence = str(skill.get("evidence_path") or skill_path.resolve())
    base = {
        "interface": {},
        "policy": {},
        "dependencies": {},
        "default_prompts": _deduplicated_strings(skill.get("default_prompts") or []),
        "evidence_paths": [skill_evidence],
        "content_hash": skill.get("content_hash"),
        "warnings": _deduplicated_strings(skill.get("warnings") or []),
        "evidence_confidence": str(skill.get("evidence_confidence") or "low"),
    }
    metadata_path = skill_path.parent / "agents" / "openai.yaml"
    if not metadata_path.exists() and not metadata_path.is_symlink():
        return base

    try:
        resolved_metadata = metadata_path.resolve()
        resolved_metadata.relative_to(skill_path.parent.resolve())
    except (OSError, ValueError):
        return {
            **base,
            "evidence_paths": [*base["evidence_paths"], str(metadata_path.absolute())],
            "warnings": [
                *base["warnings"],
                "rejected openai metadata path: symlink escaped skill root",
            ],
            "evidence_confidence": "low",
            "content_hash": core.fingerprint_payload(
                {
                    "skill_md": skill.get("content_hash"),
                    "openai_yaml": None,
                }
            ),
        }

    metadata = core.parse_openai_yaml(resolved_metadata)
    interface = metadata.get("interface") if isinstance(metadata.get("interface"), Mapping) else {}
    default_prompt = interface.get("default_prompt") if isinstance(interface, Mapping) else None
    evidence_paths = _deduplicated_strings(
        [*base["evidence_paths"], metadata.get("evidence_path")]
    )
    warnings = _deduplicated_strings(
        [*base["warnings"], *(metadata.get("warnings") or [])]
    )
    return {
        "interface": dict(interface),
        "policy": (
            dict(metadata["policy"])
            if isinstance(metadata.get("policy"), Mapping)
            else {}
        ),
        "dependencies": (
            dict(metadata["dependencies"])
            if isinstance(metadata.get("dependencies"), Mapping)
            else {}
        ),
        "default_prompts": _deduplicated_strings(
            [*base["default_prompts"], default_prompt]
        ),
        "evidence_paths": evidence_paths,
        "content_hash": core.fingerprint_payload(
            {
                "skill_md": skill.get("content_hash"),
                "openai_yaml": metadata.get("content_hash"),
            }
        ),
        "warnings": warnings,
        "evidence_confidence": _merged_confidence(
            base["evidence_confidence"], metadata.get("evidence_confidence")
        ),
    }


def _plugin_skill_namespace(root: Path, path: Path) -> str:
    relative = path.resolve().relative_to(root.resolve()).as_posix()
    return f"plugin_skill:{relative}"


def _manifest_capabilities(
    plugin: Mapping[str, Any], checked_at: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    manifest_path_value = plugin.get("manifest_path")
    if not manifest_path_value:
        return [], []
    manifest_path = Path(str(manifest_path_value))
    parsed = core.parse_plugin_manifest(manifest_path)
    data = parsed["data"]
    root = _plugin_root(manifest_path)
    rows: list[dict[str, Any]] = []
    runtime_targets: list[dict[str, Any]] = []
    plugin_enabled = plugin.get("enabled") if isinstance(plugin.get("enabled"), bool) else None
    plugin_scope = {"type": "plugin", "root": str(root.resolve())}
    cache_manifest_trust = plugin.get("_cache_manifest_trust")
    fallback_manifest = cache_manifest_trust == "fallback"
    child_state = "cache_only" if fallback_manifest else str(plugin["state"])
    child_origin = "cache" if fallback_manifest else str(plugin["origin"])
    child_enabled = None if fallback_manifest else plugin_enabled
    child_installed_version = (
        None if fallback_manifest else plugin.get("installed_version")
    )
    child_install_state = "unknown" if fallback_manifest else None
    child_blockers = [
        dict(item)
        for item in (plugin.get("_child_manifest_blockers") or [])
        if isinstance(item, Mapping)
    ]
    base_child_warnings = _deduplicated_strings(
        plugin.get("_child_manifest_warnings") or []
    )
    child_runtime_confidence = (
        "low"
        if fallback_manifest or plugin.get("state") == "cache_only"
        else "medium"
        if cache_manifest_trust == "matched"
        else None
    )

    def child_warnings(values: Iterable[Any]) -> list[str]:
        return _deduplicated_strings([*values, *base_child_warnings])

    def child_evidence_confidence(value: Any) -> str:
        if fallback_manifest or plugin.get("state") == "cache_only":
            return "low"
        if cache_manifest_trust == "matched":
            return _merged_confidence(value, "medium")
        return str(value or "low")

    seen_skill_paths: set[str] = set()
    for ref in _resource_refs(data.get("skills")):
        skill_paths, path_warnings = _skill_resource_paths(root, ref)
        if not skill_paths and path_warnings:
            raw_path = Path(str(ref.get("path") or "skill"))
            name = str(ref.get("name") or ref.get("id") or raw_path.stem or "skill")
            namespace_parts = [
                part
                for part in raw_path.parts
                if part not in {raw_path.anchor, "/", ".", ".."}
            ]
            namespace_path = "/".join(namespace_parts) or name
            rows.append(
                core.make_capability(
                    kind="skill",
                    name=name,
                    parent_plugin_id=str(plugin["id"]),
                    origin=child_origin,
                    state=child_state,
                    checked_at=checked_at,
                    installed_version=child_installed_version,
                    discovered_version=None,
                    warnings=child_warnings(path_warnings),
                    evidence_confidence="low",
                    namespace=f"plugin_skill:{namespace_path}",
                    install_state=child_install_state,
                    enabled=child_enabled,
                    scope=plugin_scope,
                    blockers=child_blockers,
                    runtime_confidence=child_runtime_confidence,
                )
            )
            continue
        for index, path in enumerate(skill_paths):
            path_key = str(path)
            if path_key in seen_skill_paths:
                continue
            seen_skill_paths.add(path_key)
            skill = core.parse_skill_frontmatter(path)
            metadata = _skill_metadata_bundle(path, skill)
            skill_warnings = child_warnings(metadata["warnings"])
            if index == 0:
                skill_warnings = _deduplicated_strings(
                    [*skill_warnings, *path_warnings]
                )
            rows.append(
                core.make_capability(
                    kind="skill",
                    name=str(skill["name"]),
                    parent_plugin_id=str(plugin["id"]),
                    origin=child_origin,
                    state=child_state,
                    checked_at=checked_at,
                    installed_version=child_installed_version,
                    discovered_version=plugin.get("discovered_version"),
                    description=skill.get("description"),
                    keywords=skill.get("keywords"),
                    default_prompts=metadata["default_prompts"],
                    category=skill.get("category"),
                    capabilities=skill.get("capabilities"),
                    repository=skill.get("repository"),
                    license_name=skill.get("license"),
                    evidence_paths=metadata["evidence_paths"],
                    content_hash=metadata["content_hash"],
                    warnings=skill_warnings,
                    evidence_confidence=child_evidence_confidence(
                        metadata["evidence_confidence"]
                    ),
                    namespace=_plugin_skill_namespace(root, path),
                    install_state=child_install_state,
                    enabled=child_enabled,
                    scope=plugin_scope,
                    blockers=child_blockers,
                    runtime_confidence=child_runtime_confidence,
                    interface=metadata["interface"],
                    policy=metadata["policy"],
                    dependencies=metadata["dependencies"],
                )
            )

    app_refs = _resource_refs(data.get("apps"))
    app_namespaces = _stable_resource_namespaces(
        app_refs,
        wrapper="apps",
        prefix="inline",
    )
    for ref, inline_namespace in zip(app_refs, app_namespaces):
        for resource in _expanded_json_resources(
            root,
            ref,
            wrapper="apps",
            inline_namespace=inline_namespace,
        ):
            merged = resource["data"]
            name = str(merged.get("name") or merged.get("id") or "app")
            rows.append(
                core.make_capability(
                    kind="app",
                    name=name,
                    parent_plugin_id=str(plugin["id"]),
                    origin=child_origin,
                    state=child_state,
                    checked_at=checked_at,
                    installed_version=child_installed_version,
                    discovered_version=plugin.get("discovered_version"),
                    description=merged.get("description"),
                    keywords=(
                        merged.get("keywords") if isinstance(merged.get("keywords"), list) else []
                    ),
                    default_prompts=(
                        merged.get("default_prompts")
                        if isinstance(merged.get("default_prompts"), list)
                        else []
                    ),
                    category=merged.get("category"),
                    capabilities=(
                        merged.get("capabilities")
                        if isinstance(merged.get("capabilities"), list)
                        else []
                    ),
                    repository=merged.get("repository"),
                    license_name=merged.get("license"),
                    evidence_paths=resource["evidence_paths"],
                    content_hash=resource["content_hash"],
                    warnings=child_warnings(resource["warnings"]),
                    evidence_confidence=child_evidence_confidence(
                        resource["evidence_confidence"]
                    ),
                    install_state=child_install_state,
                    enabled=child_enabled,
                    scope=plugin_scope,
                    blockers=child_blockers,
                    runtime_confidence=child_runtime_confidence,
                    accessibility="unknown",
                    namespace=f"plugin_app:{resource['resource_namespace']}",
                )
            )

    mcp_value = data.get("mcp")
    if mcp_value is None:
        mcp_value = data.get("mcp_servers", data.get("mcpServers"))
    mcp_refs = _resource_refs(mcp_value)
    mcp_namespaces = _stable_resource_namespaces(
        mcp_refs,
        wrapper="mcpServers",
        prefix="inline",
    )
    for ref, inline_namespace in zip(mcp_refs, mcp_namespaces):
        for resource in _expanded_json_resources(
            root,
            ref,
            wrapper="mcpServers",
            inline_namespace=inline_namespace,
        ):
            merged = resource["data"]
            name = str(merged.get("name") or merged.get("id") or "mcp")
            transport_type, endpoint, transport_family = _transport_details(merged)
            target_id = _runtime_target_id(
                name,
                parent_plugin_id=str(plugin["id"]),
                endpoint=endpoint,
                transport_family=transport_family,
            )
            runtime_targets.append(
                {
                    "id": target_id,
                    "name": name,
                    "parent_plugin_id": str(plugin["id"]),
                    "transport_type": transport_type,
                    "transport_family": transport_family,
                    "endpoint": endpoint,
                    "install_state": (
                        "unknown"
                        if fallback_manifest
                        else {
                            "cache_only": "cache_only",
                            "available": "available",
                        }.get(str(plugin.get("state")), "installed")
                    ),
                    "enabled": child_enabled,
                    "authenticated": None,
                    "reachable": None,
                    "tools_visible": None,
                    "callable": (
                        False
                        if child_enabled is False or child_blockers
                        else None
                    ),
                    "session_visible": None,
                    "scope": plugin_scope,
                    "capability_ids": [],
                    "blockers": [
                        {**blocker, "runtime_target_id": target_id}
                        for blocker in child_blockers
                    ],
                    "runtime_confidence": child_runtime_confidence or "medium",
                    "evidence_sources": ["plugin_manifest"],
                }
            )
            rows.append(
                core.make_capability(
                    kind="mcp",
                    name=name,
                    parent_plugin_id=str(plugin["id"]),
                    origin=child_origin,
                    state=child_state,
                    checked_at=checked_at,
                    installed_version=child_installed_version,
                    discovered_version=plugin.get("discovered_version"),
                    description=merged.get("description"),
                    evidence_paths=resource["evidence_paths"],
                    content_hash=resource["content_hash"],
                    auth_status=merged.get("auth_status"),
                    warnings=child_warnings(resource["warnings"]),
                    evidence_confidence=child_evidence_confidence(
                        resource["evidence_confidence"]
                    ),
                    install_state=child_install_state,
                    enabled=child_enabled,
                    scope=plugin_scope,
                    runtime_target_ids=[target_id],
                    blockers=child_blockers,
                    runtime_confidence=child_runtime_confidence or "medium",
                    namespace=f"plugin_mcp:{resource['resource_namespace']}",
                )
            )
            runtime_targets[-1]["capability_ids"].append(rows[-1]["id"])
    return rows, runtime_targets


def _disabled_skill_paths(config_path: Path) -> set[Path]:
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return set()
    skills = data.get("skills") if isinstance(data, Mapping) else None
    configured = skills.get("config") if isinstance(skills, Mapping) else None
    if not isinstance(configured, list):
        return set()
    disabled: set[Path] = set()
    for item in configured:
        if not isinstance(item, Mapping) or item.get("enabled") is not False or not item.get("path"):
            continue
        disabled.add(Path(str(item["path"])).expanduser().resolve())
    return disabled


def _repo_skill_roots(cwd: Path) -> list[tuple[Path, Path]]:
    current = cwd.expanduser().resolve()
    if current.is_file():
        current = current.parent
    ancestors = [current, *current.parents]
    repo_root = next((path for path in ancestors if (path / ".git").exists()), None)
    if repo_root is None:
        return []
    roots: list[tuple[Path, Path]] = []
    for path in ancestors:
        if repo_root not in (path, *path.parents):
            continue
        roots.append((path / ".agents" / "skills", repo_root))
        if path == repo_root:
            break
    return roots


def _portable_extra_root_key(
    path: Path,
    *,
    codex_home: Path,
    agents_home: Path,
) -> str:
    for base in (codex_home.resolve().parent, agents_home.resolve().parent):
        try:
            return f"home:{path.relative_to(base).as_posix()}"
        except ValueError:
            continue
    home = Path.home().expanduser().resolve()
    try:
        return f"home:{path.relative_to(home).as_posix()}"
    except ValueError:
        pass

    inventory: list[dict[str, str | None]] = []
    if path.is_dir():
        for skill_path in sorted(path.rglob("SKILL.md")):
            try:
                relative = skill_path.relative_to(path).as_posix()
            except ValueError:
                continue
            try:
                content_hash = core.content_sha256(skill_path.read_bytes())
            except OSError:
                content_hash = None
            inventory.append({"path": relative, "content_hash": content_hash})
    content_identity = core.fingerprint_payload(
        {"root_name": path.name, "skills": inventory}
    )
    return f"external:{path.name}:{content_identity}"


def _standalone_skills(
    codex_home: Path,
    agents_home: Path,
    checked_at: str,
    *,
    cwd: Path | None = None,
    system_skill_root: Path = Path("/etc/codex/skills"),
    extra_skill_roots: Iterable[Path | str] = (),
    runtime_skills_data: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    root_specs: list[tuple[Path, str, str, str, dict[str, Any]]] = [
        (
            codex_home / "skills",
            "user_codex",
            "local",
            "local",
            {"type": "user", "root": str(codex_home.resolve())},
        ),
        (
            agents_home / "skills",
            "user_agents",
            "local",
            "local",
            {"type": "user", "root": str(agents_home.resolve())},
        ),
        (
            system_skill_root,
            "system",
            "system",
            "system",
            {"type": "admin", "root": str(system_skill_root.resolve())},
        ),
    ]
    for project_skills, repo_root in _repo_skill_roots(cwd or Path.cwd()):
        project_source = project_skills.relative_to(repo_root).as_posix()
        root_specs.append(
            (
                project_skills,
                f"project:{project_source}",
                "local",
                "local",
                {"type": "repo", "root": str(repo_root.resolve())},
            )
        )
    for extra_root in extra_skill_roots:
        path = Path(extra_root).expanduser().resolve()
        portable_label = core.normalize_text(path.name).replace(" ", "-") or "root"
        portable_key = _portable_extra_root_key(
            path,
            codex_home=codex_home,
            agents_home=agents_home,
        )
        root_key = core.fingerprint_payload({"extra_root": portable_key})[:12]
        root_specs.append(
            (
                path,
                f"extra:{portable_label}:{root_key}",
                "local",
                "local",
                {"type": "extra", "root": str(path)},
            )
        )

    disabled_paths = _disabled_skill_paths(codex_home / "config.toml")
    runtime_by_path: dict[str, Mapping[str, Any]] = {}
    if isinstance(runtime_skills_data, Mapping):
        for item in runtime_skills_data.get("rows") or []:
            if isinstance(item, Mapping) and item.get("path"):
                runtime_by_path[str(Path(str(item["path"])).expanduser().resolve())] = item

    seen_paths: set[str] = set()
    for root, source_label, default_state, default_origin, default_scope in root_specs:
        if not root.is_dir():
            continue
        for skill_path in sorted(root.rglob("SKILL.md")):
            resolved_skill_path = skill_path.resolve()
            path_key = str(resolved_skill_path)
            if path_key in seen_paths:
                continue
            seen_paths.add(path_key)
            relative = skill_path.relative_to(root)
            system = bool(relative.parts and relative.parts[0] == ".system")
            skill = core.parse_skill_frontmatter(skill_path)
            metadata = _skill_metadata_bundle(skill_path, skill)
            state = "system" if system else default_state
            origin = "system" if system else default_origin
            scope = (
                {"type": "system", "root": str(root.resolve())}
                if system
                else dict(default_scope)
            )
            explicitly_disabled = any(
                disabled == resolved_skill_path
                or disabled == resolved_skill_path.parent
                or disabled in resolved_skill_path.parents
                for disabled in disabled_paths
            )
            runtime = runtime_by_path.get(path_key)
            enabled: bool | None = False if explicitly_disabled else None
            session_visible: bool | None = None
            if isinstance(runtime, Mapping):
                if isinstance(runtime.get("enabled"), bool):
                    enabled = runtime["enabled"]
                if isinstance(runtime.get("session_visible"), bool):
                    session_visible = runtime["session_visible"]
                if runtime.get("scope") is not None:
                    scope = _normalized_scope(runtime["scope"])
            rows.append(
                core.make_capability(
                    kind="skill",
                    name=str(skill["name"]),
                    parent_plugin_id=None,
                    origin=origin,
                    state=state,
                    checked_at=checked_at,
                    discovered_version=skill.get("version"),
                    description=skill.get("description"),
                    keywords=skill.get("keywords"),
                    default_prompts=metadata["default_prompts"],
                    category=skill.get("category"),
                    capabilities=skill.get("capabilities"),
                    repository=skill.get("repository"),
                    license_name=skill.get("license"),
                    evidence_paths=metadata["evidence_paths"],
                    content_hash=metadata["content_hash"],
                    warnings=metadata["warnings"],
                    evidence_confidence=metadata["evidence_confidence"],
                    namespace=f"{source_label}:{relative.as_posix()}",
                    enabled=enabled,
                    session_visible=session_visible,
                    scope=scope,
                    runtime_confidence="high" if runtime is not None else "unknown",
                    interface=metadata["interface"],
                    policy=metadata["policy"],
                    dependencies=metadata["dependencies"],
                )
            )
    return rows


def _extract_mcp_entries(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [dict(item) for item in payload if isinstance(item, dict)]
    if not isinstance(payload, dict):
        return []
    servers = payload.get("servers", payload.get("mcp_servers", []))
    if isinstance(servers, list):
        return [dict(item) for item in servers if isinstance(item, dict)]
    if isinstance(servers, dict):
        return [
            {"name": name, **(item if isinstance(item, dict) else {})}
            for name, item in servers.items()
        ]
    return []


def _live_mcp_rows(payload: Any, checked_at: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    servers: list[dict[str, Any]] = []
    runtime_targets: list[dict[str, Any]] = []
    seen_identities: set[tuple[str, str, str]] = set()
    for entry in _extract_mcp_entries(payload):
        name = str(entry.get("name") or entry.get("id") or "unnamed")
        transport_type, endpoint, transport_family = _transport_details(entry)
        auth_status = entry.get("auth_status")
        enabled_value = entry.get("enabled")
        enabled = enabled_value if isinstance(enabled_value, bool) else None
        identity = (
            core.normalize_text(name),
            transport_family,
            endpoint or "",
        )
        if identity in seen_identities:
            continue
        seen_identities.add(identity)
        server = {
            "name": name,
            "enabled": enabled,
            "transport_type": transport_type,
            "endpoint": endpoint,
            "auth_status": str(auth_status) if auth_status is not None else None,
        }
        servers.append(server)
        authenticated = _authentication_truth(auth_status)
        blockers: list[dict[str, Any]] = []
        target_id = _runtime_target_id(
            name,
            parent_plugin_id=None,
            endpoint=endpoint,
            transport_family=transport_family,
        )
        if authenticated is False:
            blockers.append(
                {
                    "code": "mcp_not_authenticated",
                    "message": "MCP server is not authenticated",
                    "runtime_target_id": target_id,
                }
            )
        runtime_targets.append(
            {
                "id": target_id,
                "name": name,
                "parent_plugin_id": None,
                "transport_type": transport_type,
                "transport_family": transport_family,
                "endpoint": endpoint,
                "install_state": "installed",
                "enabled": enabled,
                "authenticated": authenticated,
                "reachable": None,
                "tools_visible": None,
                "callable": False if enabled is False or authenticated is False else None,
                "session_visible": None,
                "scope": {"type": "user", "root": None},
                "capability_ids": [],
                "blockers": blockers,
                "runtime_confidence": "high",
                "evidence_sources": ["mcp_list"],
                "auth_status": server["auth_status"],
            }
        )
    return servers, runtime_targets


def _runtime_target_key(target: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        core.normalize_text(target.get("name")),
        core.normalize_text(target.get("transport_family")),
        str(target.get("endpoint") or ""),
    )


def _merge_runtime_targets(
    manifest_targets: list[dict[str, Any]],
    live_targets: list[dict[str, Any]],
    checked_at: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for target in manifest_targets:
        by_key.setdefault(_runtime_target_key(target), []).append(target)
    unmatched: list[dict[str, Any]] = []
    for live in live_targets:
        matches = by_key.get(_runtime_target_key(live), [])
        if len(matches) > 1:
            machine_present = [
                target
                for target in matches
                if target.get("install_state") == "installed"
                or target.get("state") in MACHINE_PRESENT_STATES
            ]
            matches = machine_present if len(machine_present) == 1 else []
        if len(matches) != 1:
            unmatched.append(live)
            continue
        target = matches[0]
        for field in (
            "enabled",
            "authenticated",
            "reachable",
            "tools_visible",
            "callable",
            "session_visible",
            "auth_status",
        ):
            if live.get(field) is not None:
                target[field] = live[field]
        target["runtime_confidence"] = "high"
        target["evidence_sources"] = sorted(
            set(target.get("evidence_sources") or [])
            | set(live.get("evidence_sources") or [])
        )
        blockers = []
        for blocker in live.get("blockers") or []:
            copied = dict(blocker)
            copied["runtime_target_id"] = target["id"]
            blockers.append(copied)
        target["blockers"] = blockers
        if blockers:
            target["callable"] = False

    standalone_rows: list[dict[str, Any]] = []
    for target in unmatched:
        blockers = list(target.get("blockers") or [])
        row = core.make_capability(
            kind="mcp",
            name=str(target["name"]),
            parent_plugin_id=None,
            origin="mcp",
            state=(
                "installed_disabled"
                if target.get("enabled") is False
                else "installed_enabled"
            ),
            checked_at=checked_at,
            auth_status=target.get("auth_status"),
            warnings=(
                [f"MCP authentication status: {target.get('auth_status')}"]
                if target.get("authenticated") is False
                else []
            ),
            evidence_confidence="high",
            namespace=(
                f"live:{target['name']}:{target.get('transport_family') or ''}:"
                f"{target.get('endpoint') or ''}"
            ),
            enabled=target.get("enabled"),
            authenticated=target.get("authenticated"),
            reachable=target.get("reachable"),
            tools_visible=target.get("tools_visible"),
            callable=target.get("callable"),
            session_visible=target.get("session_visible"),
            scope=target.get("scope"),
            runtime_target_ids=[str(target["id"])],
            blockers=blockers,
            runtime_confidence="high",
        )
        target["capability_ids"] = [row["id"]]
        standalone_rows.append(row)
    return [*manifest_targets, *unmatched], standalone_rows


def _aggregate_runtime_bool(targets: list[Mapping[str, Any]], field: str) -> bool | None:
    values = [target.get(field) for target in targets]
    if any(value is False for value in values):
        return False
    if values and all(value is True for value in values):
        return True
    return None


def _propagate_runtime_truth(
    capabilities: list[dict[str, Any]], runtime_targets: list[dict[str, Any]]
) -> None:
    targets_by_parent: dict[str, list[dict[str, Any]]] = {}
    for target in runtime_targets:
        parent = target.get("parent_plugin_id")
        if parent:
            targets_by_parent.setdefault(str(parent), []).append(target)
    for parent_id, targets in targets_by_parent.items():
        target_ids = [str(target["id"]) for target in targets]
        blockers: list[dict[str, Any]] = []
        seen_blockers: set[tuple[str, str]] = set()
        for target in targets:
            for blocker in target.get("blockers") or []:
                key = (str(blocker.get("code") or ""), str(blocker.get("runtime_target_id") or ""))
                if key not in seen_blockers:
                    blockers.append(dict(blocker))
                    seen_blockers.add(key)
        for row in capabilities:
            if row.get("id") != parent_id and row.get("parent_plugin_id") != parent_id:
                continue
            if row.get("kind") != "mcp" or not row.get("runtime_target_ids"):
                row["runtime_target_ids"] = list(target_ids)
            selected_targets = [
                target
                for target in targets
                if target["id"] in (row.get("runtime_target_ids") or [])
            ] or targets
            for field in (
                "authenticated",
                "reachable",
                "tools_visible",
                "callable",
                "session_visible",
            ):
                row[field] = _aggregate_runtime_bool(selected_targets, field)
            if row.get("enabled") is None:
                row["enabled"] = _aggregate_runtime_bool(selected_targets, "enabled")
            row_blockers = []
            selected_ids = set(row.get("runtime_target_ids") or [])
            for blocker in blockers:
                if blocker.get("runtime_target_id") in selected_ids:
                    row_blockers.append(dict(blocker))
            row["blockers"] = row_blockers
            if row_blockers:
                row["callable"] = False
            if any(target.get("runtime_confidence") == "high" for target in selected_targets):
                row["runtime_confidence"] = "high"
            for target in selected_targets:
                if row["id"] not in target["capability_ids"]:
                    target["capability_ids"].append(row["id"])


def build_catalog_from_sources(
    *,
    plugin_cli_data: Any,
    marketplace_data: Any,
    mcp_data: Any,
    codex_home: Path | str,
    agents_home: Path | str,
    cache_root: Path | str,
    codex_cli: Mapping[str, Any],
    checked_at: str,
    source_health: Mapping[str, str] | None = None,
    source_warnings: Iterable[str] = (),
    cwd: Path | str | None = None,
    system_skill_root: Path | str = Path("/etc/codex/skills"),
    extra_skill_roots: Iterable[Path | str] = (),
    runtime_skills_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a sanitized catalog from already-collected CLI and filesystem sources."""

    codex_home_path = Path(codex_home).expanduser().resolve()
    agents_home_path = Path(agents_home).expanduser().resolve()
    cache_root_path = Path(cache_root).expanduser().resolve()
    health = {
        "plugin_list": "done",
        "marketplace_list": "done",
        "mcp_list": "done",
        "filesystem": "done",
        "runtime_skills": "fallback",
        **dict(source_health or {}),
    }
    if isinstance(runtime_skills_data, Mapping):
        runtime_health = runtime_skills_data.get("source_health")
        if isinstance(runtime_health, str):
            health["runtime_skills"] = runtime_health
    plugin_truth_healthy = health.get("plugin_list") == "done"
    plugin_entries = _extract_cli_plugin_entries(plugin_cli_data) if plugin_truth_healthy else []
    cache = _cache_candidates(cache_root_path) if plugin_truth_healthy else {}
    cache_identities_by_name: dict[str, set[str]] = {}
    for cache_identity, candidates in cache.items():
        for candidate in candidates:
            plugin_name = candidate.get("plugin_name")
            if plugin_name:
                cache_identities_by_name.setdefault(
                    _canonical_plugin_id(plugin_name), set()
                ).add(cache_identity)
    health_warnings = []
    if not plugin_truth_healthy:
        health_warnings.append(
            "plugin list unavailable; plugin and cache classifications were not rebuilt"
        )
    for source_name in ("marketplace_list", "mcp_list"):
        if health.get(source_name) != "done":
            health_warnings.append(f"{source_name} unavailable; prior artifacts must be retained")
    if isinstance(runtime_skills_data, Mapping):
        health_warnings.extend(str(item) for item in runtime_skills_data.get("warnings") or [])
    plugins_by_raw_id: dict[str, dict[str, Any]] = {}

    for entry in plugin_entries:
        explicit_plugin_id = entry.get("pluginId") or entry.get("plugin_id")
        raw_id_value = explicit_plugin_id or entry.get("id") or entry.get("name")
        if raw_id_value is None:
            continue
        raw_id = str(raw_id_value)
        canonical = _canonical_plugin_id(raw_id)
        if not explicit_plugin_id and "@" not in raw_id:
            legacy_matches = cache_identities_by_name.get(canonical, set())
            if len(legacy_matches) == 1:
                canonical = next(iter(legacy_matches))
                raw_id = str(_newest_cache_candidate(cache[canonical])["raw_id"])
        state = _plugin_state(entry)
        existing = plugins_by_raw_id.get(canonical)
        if existing and existing["state"].startswith("installed_") and state == "available":
            continue
        manifest_path = _manifest_path_from_entry(entry)
        manifest = (
            core.parse_plugin_manifest(manifest_path)
            if manifest_path is not None and manifest_path.is_file()
            else {"data": {}, "warnings": [], "evidence_confidence": "medium", "content_hash": None}
        )
        manifest_data = manifest["data"]
        name = str(entry.get("name") or manifest_data.get("name") or raw_id)
        installed_version = None
        if state.startswith("installed_"):
            installed_version_value = entry.get("installed_version") or entry.get("version")
            installed_version = (
                str(installed_version_value) if installed_version_value is not None else None
            )
        discovered_value = manifest_data.get("version")
        if discovered_value is None and not state.startswith("installed_"):
            discovered_value = entry.get("version") or entry.get("discovered_version")
        discovered_version = str(discovered_value) if discovered_value is not None else None
        interface, interface_warnings = _normalized_plugin_interface(
            manifest_data.get("interface")
        )
        auth_policy, auth_policy_warning = _entry_text(
            entry, "auth_policy", "authPolicy"
        )
        install_policy, install_policy_warning = _entry_text(
            entry, "install_policy", "installPolicy"
        )
        install_policy_source, install_policy_source_warning = _entry_text(
            entry, "install_policy_source", "installPolicySource"
        )
        marketplace_name, marketplace_name_warning = _entry_text(
            entry, "marketplace_name", "marketplaceName"
        )
        provenance, provenance_warning = _safe_provenance(entry.get("provenance"))
        metadata_warnings = [
            *interface_warnings,
            *(
                warning
                for warning in (
                    auth_policy_warning,
                    install_policy_warning,
                    install_policy_source_warning,
                    marketplace_name_warning,
                    provenance_warning,
                )
                if warning
            ),
        ]
        warnings = [*list(manifest.get("warnings") or []), *metadata_warnings]
        mismatch_warning = _version_mismatch_warning(installed_version, discovered_version)
        if mismatch_warning:
            warnings.append(mismatch_warning)
        origin = "plugin" if state.startswith("installed_") else "marketplace"
        if marketplace_name is None and "@" in raw_id:
            marketplace_name = raw_id.rsplit("@", 1)[1]
        plugin_id = core.stable_capability_id(
            "plugin", raw_id, parent_plugin_id=None, origin="cli", namespace=canonical
        )
        evidence_paths = [str(manifest_path)] if manifest_path and manifest_path.is_file() else []
        plugins_by_raw_id[canonical] = {
            "id": plugin_id,
            "raw_id": raw_id,
            "name": name,
            "state": state,
            "origin": origin,
            "enabled": state == "installed_enabled" if state.startswith("installed_") else None,
            "installed_version": installed_version,
            "discovered_version": discovered_version,
            "description": manifest_data.get("description") or entry.get("description"),
            "repository": manifest_data.get("repository") or entry.get("repository"),
            "license": manifest_data.get("license") or entry.get("license"),
            "interface": interface,
            "auth_policy": auth_policy,
            "install_policy": install_policy,
            "install_policy_source": install_policy_source,
            "marketplace_name": marketplace_name,
            "provenance": provenance,
            "manifest_path": str(manifest_path) if manifest_path and manifest_path.is_file() else None,
            "evidence_paths": evidence_paths,
            "content_hash": manifest.get("content_hash"),
            "warnings": warnings,
            "evidence_confidence": (
                "low"
                if metadata_warnings
                else manifest.get("evidence_confidence", "medium")
            ),
            "last_checked_at": checked_at,
        }

    for canonical, candidates in sorted(cache.items()):
        newest = _newest_cache_candidate(candidates)
        chosen = newest
        if canonical in plugins_by_raw_id:
            existing = plugins_by_raw_id[canonical]
            if not existing.get("manifest_path"):
                cache_trust: str | None = None
                fallback_warning: str | None = None
                installed_plugin = str(existing.get("state") or "").startswith(
                    "installed_"
                )
                expected_version = (
                    existing.get("installed_version")
                    if installed_plugin
                    else existing.get("discovered_version")
                )
                matching = _matching_cache_candidate(candidates, expected_version)
                if matching is not None:
                    chosen = matching
                    cache_trust = "matched"
                else:
                    cache_trust = "fallback"
                    lifecycle_label = "installed" if installed_plugin else "available"
                    fallback_warning = (
                        f"cache manifest does not match {lifecycle_label} plugin version; "
                        "child capabilities are unverified"
                    )
                parsed = chosen["manifest"]
                data = parsed["data"]
                cached_interface, interface_warnings = _normalized_plugin_interface(
                    data.get("interface")
                )
                existing["manifest_path"] = str(chosen["manifest_path"])
                existing["evidence_paths"] = [str(chosen["manifest_path"])]
                existing["content_hash"] = parsed.get("content_hash")
                if installed_plugin or not existing.get("discovered_version"):
                    existing["discovered_version"] = chosen.get("version")
                existing["description"] = existing.get("description") or data.get("description")
                existing["interface"] = (
                    existing.get("interface")
                    or cached_interface
                )
                existing["marketplace_name"] = (
                    existing.get("marketplace_name") or chosen.get("marketplace_name")
                )
                existing["warnings"].extend(parsed.get("warnings") or [])
                existing["warnings"].extend(chosen.get("selection_warnings") or [])
                existing["warnings"].extend(interface_warnings)
                if cache_trust is not None:
                    existing["_cache_manifest_trust"] = cache_trust
                if fallback_warning:
                    existing["warnings"].append(fallback_warning)
                    existing["_child_manifest_warnings"] = [fallback_warning]
                    existing["_child_manifest_blockers"] = [
                        {
                            "code": "cache_manifest_version_unverified",
                            "message": (
                                "Cache manifest version is unverified for the "
                                + ("installed" if installed_plugin else "available")
                                + " plugin"
                            ),
                        }
                    ]
                    existing["evidence_confidence"] = "low"
                elif cache_trust == "matched":
                    existing["evidence_confidence"] = _merged_confidence(
                        existing.get("evidence_confidence"), "medium"
                    )
                if interface_warnings:
                    existing["evidence_confidence"] = "low"
                mismatch_warning = _version_mismatch_warning(
                    existing.get("installed_version"), existing.get("discovered_version")
                )
                if mismatch_warning:
                    existing["warnings"].append(mismatch_warning)
            continue
        parsed = chosen["manifest"]
        data = parsed["data"]
        cached_interface, interface_warnings = _normalized_plugin_interface(
            data.get("interface")
        )
        raw_id = chosen["raw_id"]
        plugin_id = core.stable_capability_id(
            "plugin", raw_id, parent_plugin_id=None, origin="cache", namespace=canonical
        )
        warnings = [
            *list(parsed.get("warnings") or []),
            *list(chosen.get("selection_warnings") or []),
            *interface_warnings,
        ]
        if len(candidates) > 1:
            warnings.append(
                f"deduplicated {len(candidates)} cache versions; retained {chosen.get('version')}"
            )
        plugins_by_raw_id[canonical] = {
            "id": plugin_id,
            "raw_id": raw_id,
            "name": str(data.get("name") or raw_id),
            "state": "cache_only",
            "origin": "cache",
            "enabled": None,
            "installed_version": None,
            "discovered_version": chosen.get("version"),
            "description": data.get("description"),
            "repository": data.get("repository"),
            "license": data.get("license"),
            "interface": cached_interface,
            "auth_policy": None,
            "install_policy": None,
            "install_policy_source": None,
            "marketplace_name": chosen.get("marketplace_name"),
            "provenance": {"kind": "cache"},
            "manifest_path": str(chosen["manifest_path"]),
            "evidence_paths": [str(chosen["manifest_path"])],
            "content_hash": parsed.get("content_hash"),
            "warnings": warnings,
            "evidence_confidence": "low",
            "last_checked_at": checked_at,
        }

    plugins = sorted(
        plugins_by_raw_id.values(),
        key=lambda item: (core.normalize_text(item["name"]), item["id"]),
    )
    capabilities: list[dict[str, Any]] = []
    manifest_runtime_targets: list[dict[str, Any]] = []
    for plugin in plugins:
        plugin_scope = {
            "type": "plugin",
            "root": (
                str(_plugin_root(Path(str(plugin["manifest_path"]))).resolve())
                if plugin.get("manifest_path")
                else None
            ),
        }
        capabilities.append(
            core.make_capability(
                capability_id=str(plugin["id"]),
                kind="plugin",
                name=str(plugin["name"]),
                parent_plugin_id=None,
                origin=str(plugin["origin"]),
                state=str(plugin["state"]),
                checked_at=checked_at,
                installed_version=plugin.get("installed_version"),
                discovered_version=plugin.get("discovered_version"),
                description=plugin.get("description"),
                repository=plugin.get("repository"),
                license_name=plugin.get("license"),
                evidence_paths=plugin.get("evidence_paths"),
                content_hash=plugin.get("content_hash"),
                warnings=plugin.get("warnings"),
                evidence_confidence=str(plugin.get("evidence_confidence") or "low"),
                namespace=str(plugin["raw_id"]),
                enabled=plugin.get("enabled"),
                scope=plugin_scope,
                runtime_confidence=(
                    "low" if plugin.get("state") == "cache_only" else "medium"
                ),
                interface=plugin.get("interface"),
                auth_policy=plugin.get("auth_policy"),
                install_policy=plugin.get("install_policy"),
                install_policy_source=plugin.get("install_policy_source"),
                marketplace_name=plugin.get("marketplace_name"),
                provenance=plugin.get("provenance"),
            )
        )
        child_rows, child_targets = _manifest_capabilities(plugin, checked_at)
        capabilities.extend(child_rows)
        manifest_runtime_targets.extend(child_targets)
        for transient_key in (
            "_cache_manifest_trust",
            "_child_manifest_warnings",
            "_child_manifest_blockers",
        ):
            plugin.pop(transient_key, None)

    capabilities.extend(
        _standalone_skills(
            codex_home_path,
            agents_home_path,
            checked_at,
            cwd=Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd(),
            system_skill_root=Path(system_skill_root).expanduser().resolve(),
            extra_skill_roots=extra_skill_roots,
            runtime_skills_data=runtime_skills_data,
        )
    )
    mcp_servers, live_runtime_targets = _live_mcp_rows(mcp_data, checked_at)
    runtime_targets, standalone_mcp_rows = _merge_runtime_targets(
        manifest_runtime_targets,
        live_runtime_targets,
        checked_at,
    )
    capabilities.extend(standalone_mcp_rows)
    _propagate_runtime_truth(capabilities, runtime_targets)
    for target in runtime_targets:
        target["capability_ids"] = sorted(set(target.get("capability_ids") or []))
    runtime_targets.sort(
        key=lambda item: (
            core.normalize_text(item.get("name")),
            str(item.get("endpoint") or ""),
            str(item.get("id") or ""),
        )
    )
    capabilities.sort(key=lambda item: (item["kind"], core.normalize_text(item["name"]), item["id"]))

    warnings = sorted(
        set(str(warning) for warning in source_warnings)
        | set(health_warnings)
        | {
            str(warning)
            for item in [*plugins, *capabilities]
            for warning in (item.get("warnings") or [])
        }
    )
    counts = {
        "plugins": len(plugins),
        "installed_enabled": sum(
            item["state"] == "installed_enabled" for item in plugins
        ),
        "installed_disabled": sum(
            item["state"] == "installed_disabled" for item in plugins
        ),
        "available": sum(item["state"] == "available" for item in plugins),
        "capabilities": len(capabilities),
        "plugin_capabilities": sum(item["kind"] == "plugin" for item in capabilities),
        "skills": sum(item["kind"] == "skill" for item in capabilities),
        "apps": sum(item["kind"] == "app" for item in capabilities),
        "mcp_capabilities": sum(item["kind"] == "mcp" for item in capabilities),
        "mcp_servers": len(mcp_servers),
        "cache_only": sum(item["state"] == "cache_only" for item in plugins),
        "warnings": len(warnings),
    }
    sanitized_codex_cli = core.recursive_redact(dict(codex_cli))
    fingerprint = core.fingerprint_payload(
        {
            "codex_cli": sanitized_codex_cli,
            "source_health": health,
            "warnings": warnings,
            "plugin_cli_data": _plugin_cli_fingerprint_input(plugin_cli_data),
            "marketplace_data": _marketplace_fingerprint_input(marketplace_data),
            "mcp_servers": _sorted_source_records(
                mcp_servers,
                ("name", "transport_type", "endpoint", "auth_status"),
            ),
            "runtime_targets": runtime_targets,
            "plugins": [
                {
                    key: value
                    for key, value in plugin.items()
                    if key not in {"last_checked_at"}
                }
                for plugin in plugins
            ],
            "capabilities": [
                {
                    key: value
                    for key, value in item.items()
                    if key not in {"last_checked_at"}
                }
                for item in capabilities
            ],
        }
    )
    catalog = {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "generated_at": checked_at,
        "fingerprint": fingerprint,
        "codex_cli": sanitized_codex_cli,
        "source_health": health,
        "plugins": plugins,
        "capabilities": capabilities,
        "mcp_servers": mcp_servers,
        "runtime_targets": runtime_targets,
        "warnings": warnings,
        "counts": counts,
    }
    return core.recursive_redact(catalog)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_time(value: datetime) -> str:
    normalized = value.astimezone(timezone.utc)
    return normalized.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _read_json_file(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"unable to read {path.name}: {exc.__class__.__name__}"
    if not isinstance(parsed, dict):
        return None, f"unable to read {path.name}: root is not an object"
    return parsed, None


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _state_self_hash(state: Mapping[str, Any]) -> str:
    normalized = deepcopy(dict(state))
    artifacts = normalized.get("artifacts")
    if not isinstance(artifacts, dict) or not isinstance(artifacts.get("state"), dict):
        return ""
    artifacts["state"]["sha256"] = ZERO_SHA256
    return _sha256_bytes(_canonical_json_bytes(normalized))


def _render_state_document(state: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    document = deepcopy(dict(state))
    state_record = document["artifacts"]["state"]
    state_record["sha256"] = ZERO_SHA256
    state_record["size"] = 0
    for _ in range(10):
        state_record["sha256"] = _state_self_hash(document)
        rendered = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
        rendered_size = len(rendered.encode("utf-8"))
        if state_record["size"] == rendered_size:
            final_hash = _state_self_hash(document)
            state_record["sha256"] = final_hash
            rendered = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
            if len(rendered.encode("utf-8")) == rendered_size:
                return document, rendered
        state_record["size"] = rendered_size
    raise ArtifactPublicationError("state self-hash size did not stabilize")


def _metadata_kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


def compute_cheap_source_fingerprint(
    *,
    catalog: Mapping[str, Any] | None = None,
    codex_home: Path | str | None = None,
    agents_home: Path | str | None = None,
    cli_path: Path | str | None = None,
) -> str:
    """Hash stable local stat facts without reading source file contents."""

    codex_root = Path(codex_home or _default_codex_home()).expanduser().resolve()
    agents_root = Path(agents_home or (_default_home() / ".agents")).expanduser().resolve()
    candidates: dict[Path, tuple[str, str]] = {}

    def safe_anchor(path: Path) -> str:
        for prefix, root in (("codex", codex_root), ("agents", agents_root)):
            try:
                relative = path.relative_to(root)
            except ValueError:
                continue
            return f"{prefix}:{relative.as_posix()}"
        return "external:" + hashlib.sha256(str(path).encode("utf-8")).hexdigest()

    def add(path: Path | str, role: str, *, anchor: str | None = None) -> None:
        resolved = Path(path).expanduser().resolve(strict=False)
        candidates.setdefault(resolved, (role, anchor or safe_anchor(resolved)))

    configured_cli = cli_path
    if configured_cli is None and isinstance(catalog, Mapping):
        codex_cli = catalog.get("codex_cli")
        if isinstance(codex_cli, Mapping):
            configured_cli = codex_cli.get("path")
    if configured_cli:
        add(Path(str(configured_cli)), "cli")
    add(codex_root / "config.toml", "codex:config.toml")

    for root, prefix in (
        (codex_root / "skills", "codex:skills"),
        (agents_root / "skills", "agents:skills"),
    ):
        if root.is_dir():
            for path in root.rglob("SKILL.md"):
                try:
                    relative = path.resolve(strict=False).relative_to(root.resolve())
                except ValueError:
                    relative = Path(hashlib.sha256(str(path).encode()).hexdigest()[:16])
                add(path, f"{prefix}:{relative.as_posix()}")
                add(
                    path.parent / "agents" / "openai.yaml",
                    f"{prefix}:metadata:{relative.parent.as_posix()}",
                )

    plugins_root = codex_root / "plugins"
    if plugins_root.is_dir():
        for path in plugins_root.rglob("plugin.json"):
            if path.parent.name != ".codex-plugin":
                continue
            try:
                relative = path.resolve(strict=False).relative_to(codex_root)
            except ValueError:
                relative = Path(hashlib.sha256(str(path).encode()).hexdigest()[:16])
            add(path, f"codex:{relative.as_posix()}")

    if isinstance(catalog, Mapping):
        scoped_roots: dict[
            tuple[str, Path],
            dict[str, set[str]],
        ] = {}

        def register_scope(
            item: Mapping[str, Any],
            *,
            collection_name: str,
            explicit_scope: Mapping[str, Any] | None = None,
        ) -> None:
            scope = explicit_scope if explicit_scope is not None else item.get("scope")
            if not isinstance(scope, Mapping):
                return
            scope_type = str(scope.get("type") or "").strip().lower()
            root_value = scope.get("root")
            if scope_type not in {"repo", "admin", "system", "extra", "plugin"}:
                return
            if not isinstance(root_value, (str, os.PathLike)) or not str(root_value):
                return
            root = Path(root_value).expanduser().resolve(strict=False)
            entry = scoped_roots.setdefault(
                (scope_type, root),
                {"item_ids": set(), "evidence_paths": set()},
            )
            item_id = str(item.get("id") or item.get("name") or "unknown")
            entry["item_ids"].add(f"{collection_name}:{item_id}")
            for evidence_path in item.get("evidence_paths") or []:
                if evidence_path:
                    entry["evidence_paths"].add(str(evidence_path))

        for collection_name in ("capabilities", "runtime_targets"):
            for item in catalog.get(collection_name) or []:
                if isinstance(item, Mapping):
                    register_scope(item, collection_name=collection_name)

        for plugin in catalog.get("plugins") or []:
            if not isinstance(plugin, Mapping) or not plugin.get("manifest_path"):
                continue
            manifest_path = Path(str(plugin["manifest_path"])).expanduser().resolve(
                strict=False
            )
            plugin_root = (
                manifest_path.parent.parent
                if manifest_path.name == "plugin.json"
                and manifest_path.parent.name == ".codex-plugin"
                else manifest_path.parent
            )
            register_scope(
                plugin,
                collection_name="plugins",
                explicit_scope={"type": "plugin", "root": str(plugin_root)},
            )

        for (scope_type, root), scope_data in sorted(
            scoped_roots.items(),
            key=lambda entry: (entry[0][0], str(entry[0][1])),
        ):
            scope_token = _sha256_bytes(
                _canonical_json_bytes(
                    {
                        "scope_type": scope_type,
                        "item_ids": sorted(scope_data["item_ids"]),
                    }
                )
            )[:16]

            def add_scoped(path: Path, resource_kind: str) -> None:
                resolved = path.expanduser().resolve(strict=False)
                try:
                    relative = resolved.relative_to(root)
                except ValueError:
                    return
                add(
                    resolved,
                    f"scope:{scope_type}:{resource_kind}",
                    anchor=(
                        f"scope:{scope_type}:{scope_token}:"
                        f"{relative.as_posix()}"
                    ),
                )

            skill_roots: set[Path] = set()
            declaration_roots: set[Path] = set()
            if scope_type == "repo":
                skill_roots.add(root / ".agents" / "skills")
            elif scope_type in {"admin", "system", "extra"}:
                skill_roots.add(root)
            elif scope_type == "plugin":
                skill_roots.add(root / "skills")
                add_scoped(root / ".codex-plugin" / "plugin.json", "manifest")

            for raw_evidence in scope_data["evidence_paths"]:
                evidence = Path(raw_evidence).expanduser().resolve(strict=False)
                try:
                    relative = evidence.relative_to(root)
                except ValueError:
                    continue
                if evidence.name == "SKILL.md":
                    parts = relative.parts
                    if scope_type == "repo" and ".agents" in parts:
                        for index in range(len(parts) - 1):
                            if parts[index : index + 2] == (".agents", "skills"):
                                skill_roots.add(root.joinpath(*parts[: index + 2]))
                                break
                    elif scope_type != "repo":
                        skill_roots.add(evidence.parent.parent)
                elif scope_type == "plugin" and evidence.suffix.lower() == ".json":
                    if not (
                        evidence.name == "plugin.json"
                        and evidence.parent.name == ".codex-plugin"
                    ):
                        declaration_roots.add(evidence.parent)

            for skill_root in sorted(skill_roots, key=str):
                if not skill_root.is_dir():
                    continue
                for skill_path in skill_root.rglob("SKILL.md"):
                    add_scoped(skill_path, "skill")
                    add_scoped(
                        skill_path.parent / "agents" / "openai.yaml",
                        "skill_metadata",
                    )
            for declaration_root in sorted(declaration_roots, key=str):
                if not declaration_root.is_dir():
                    continue
                for declaration_path in declaration_root.rglob("*.json"):
                    add_scoped(declaration_path, "declaration")

        for collection_name in ("plugins", "capabilities"):
            for item in catalog.get(collection_name) or []:
                if not isinstance(item, Mapping):
                    continue
                item_id = str(item.get("id") or item.get("name") or "unknown")
                for index, evidence_path in enumerate(item.get("evidence_paths") or []):
                    if evidence_path:
                        add(
                            Path(str(evidence_path)),
                            "evidence:"
                            + hashlib.sha256(f"{item_id}:{index}".encode()).hexdigest()[:16],
                        )

    facts: list[dict[str, Any]] = []
    for path, (role, anchor) in candidates.items():
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            facts.append(
                {
                    "role": role,
                    "anchor": anchor,
                    "present": False,
                    "kind": "missing",
                }
            )
        except OSError:
            facts.append(
                {
                    "role": role,
                    "anchor": anchor,
                    "present": None,
                    "kind": "unavailable",
                }
            )
        else:
            facts.append(
                {
                    "role": role,
                    "anchor": anchor,
                    "present": True,
                    "kind": _metadata_kind(metadata.st_mode),
                    "size": metadata.st_size,
                    "mtime_ns": metadata.st_mtime_ns,
                }
            )
    facts.sort(key=lambda item: _canonical_json_bytes(item))
    return _sha256_bytes(
        _canonical_json_bytes(
            {
                "scope_version": CHEAP_SOURCE_SCOPE_VERSION,
                "facts": facts,
            }
        )
    )


def _generation_marker(generation_id: str) -> str:
    return f"<!-- {GENERATION_MARKER_PREFIX}{generation_id} -->"


def _extract_generation_marker(payload: bytes) -> str | None:
    text = payload.decode("utf-8", errors="replace")
    match = re.search(
        rf"{re.escape(GENERATION_MARKER_PREFIX)}([0-9a-fA-F-]{{36}})",
        text,
    )
    return match.group(1) if match else None


def _artifact_record(path: Path, payload: bytes) -> dict[str, Any]:
    return {
        "path": str(path.resolve()),
        "size": len(payload),
        "sha256": _sha256_bytes(payload),
    }


def _build_generation_documents(
    *,
    workspace: Path,
    summary_path: Path,
    catalog: Mapping[str, Any],
    generation_id: str,
    generated_at: str,
    warnings: list[str],
) -> tuple[dict[str, Any], list[tuple[Path, str]]]:
    catalog_document = deepcopy(dict(catalog))
    catalog_document["schema_version"] = SCHEMA_VERSION
    catalog_document["schema_revision"] = SCHEMA_REVISION
    catalog_document["generation_id"] = generation_id
    catalog_document["generated_at"] = generated_at
    catalog_json = core.render_catalog_json(catalog_document)
    marker = _generation_marker(generation_id)
    catalog_markdown = marker + "\n" + core.render_catalog_markdown(catalog_document)
    summary = marker + "\n" + core.render_compact_summary(
        catalog_document,
        workspace / "catalog.md",
    )
    paths = {
        "catalog_json": workspace / "catalog.json",
        "catalog_markdown": workspace / "catalog.md",
        "summary": summary_path,
        "state": workspace / "state.json",
    }
    payloads = {
        "catalog_json": catalog_json.encode("utf-8"),
        "catalog_markdown": catalog_markdown.encode("utf-8"),
        "summary": summary.encode("utf-8"),
    }
    cheap_fingerprint = compute_cheap_source_fingerprint(catalog=catalog_document)
    state_document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "state_schema_version": STATE_SCHEMA_VERSION,
        "generation_id": generation_id,
        "generated_at": generated_at,
        "source_fingerprint": str(catalog.get("fingerprint") or ""),
        "fingerprint": str(catalog.get("fingerprint") or ""),
        "cheap_source_fingerprint": cheap_fingerprint,
        "cheap_source_scope_version": CHEAP_SOURCE_SCOPE_VERSION,
        "self_hash_algorithm": STATE_SELF_HASH_ALGORITHM,
        "artifacts": {
            name: _artifact_record(paths[name], payload)
            for name, payload in payloads.items()
        },
        "counts": catalog.get("counts") or {},
        "warnings": list(warnings),
    }
    state_document["artifacts"]["state"] = {
        "path": str(paths["state"].resolve()),
        "size": 0,
        "sha256": ZERO_SHA256,
    }
    state_document, state_json = _render_state_document(state_document)
    documents = [
        (paths["catalog_json"], catalog_json),
        (paths["catalog_markdown"], catalog_markdown),
        (paths["summary"], summary),
        (paths["state"], state_json),
    ]
    return state_document, documents


def _stage_text(path: Path, content: str, *, label: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.{label}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return temporary_path


def _publish_artifacts(
    documents: list[tuple[Path, str]],
    *,
    post_publish_validate=None,
) -> None:
    """Publish one generation, retaining backups through post-write validation."""

    staged: dict[Path, Path] = {}
    backups: dict[Path, Path | None] = {}
    attempted: list[Path] = []
    preserve_backups = False
    try:
        for path, content in documents:
            staged[path] = _stage_text(path, content, label="stage")
        for path, _ in documents:
            if not path.exists():
                backups[path] = None
                continue
            descriptor, backup_name = tempfile.mkstemp(
                dir=path.parent,
                prefix=f".{path.name}.backup.",
                suffix=".tmp",
            )
            os.close(descriptor)
            backup_path = Path(backup_name)
            shutil.copy2(path, backup_path)
            backups[path] = backup_path

        for path, _ in documents:
            attempted.append(path)
            os.replace(staged[path], path)
            staged.pop(path, None)
        if callable(post_publish_validate):
            post_publish_validate()
    except Exception as exc:
        rollback_errors: list[str] = []
        for path in reversed(attempted):
            backup = backups.get(path)
            try:
                if backup is not None and backup.exists():
                    os.replace(backup, path)
                    backups[path] = None
                elif path.exists():
                    path.unlink()
            except OSError as rollback_exc:
                rollback_errors.append(f"{path.name}:{rollback_exc.__class__.__name__}")
        if rollback_errors:
            preserve_backups = True
            recovery_backups = sorted(
                str(backup_path)
                for backup_path in backups.values()
                if backup_path is not None and backup_path.exists()
            )
            raise ArtifactPublicationError(
                "artifact publication and rollback failed: " + ", ".join(rollback_errors),
                recovery_backups,
            ) from exc
        if isinstance(exc, ArtifactPublicationError):
            raise ArtifactPublicationError(
                f"{exc}; previous generation restored"
            ) from exc
        raise ArtifactPublicationError("artifact publication failed; previous generation restored") from exc
    finally:
        for temporary_path in staged.values():
            temporary_path.unlink(missing_ok=True)
        for backup_path in backups.values():
            if backup_path is not None and not preserve_backups:
                backup_path.unlink(missing_ok=True)


def _artifact_paths(workspace: Path, summary_path: Path) -> dict[str, str]:
    return {
        "catalog_json": str(workspace / "catalog.json"),
        "catalog_markdown": str(workspace / "catalog.md"),
        "state": str(workspace / "state.json"),
        "summary": str(summary_path),
    }


def _validate_publication_targets(targets: Iterable[Path]) -> None:
    resolved_targets = [target.expanduser().resolve() for target in targets]
    if len(resolved_targets) != 4 or len(set(resolved_targets)) != 4:
        raise ArtifactPublicationError(
            "publication targets must be four unique resolved paths"
        )


def _parse_json_bytes(payload: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return dict(value) if isinstance(value, Mapping) else None


def _validation_frame(
    *,
    status: str,
    trusted_catalog: dict[str, Any] | None,
    age_seconds: float | None,
    reason: str,
    details: Mapping[str, Any] | None = None,
    state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "artifact_valid": status == "valid",
        "trusted_catalog": trusted_catalog,
        "age_seconds": age_seconds,
        "reason": reason,
        "details": dict(details or {}),
        "generation_id": (state or {}).get("generation_id"),
        "source_fingerprint": (
            (state or {}).get("source_fingerprint")
            or (state or {}).get("fingerprint")
        ),
        "cheap_source_fingerprint": (state or {}).get("cheap_source_fingerprint"),
        "cheap_source_scope_version": (state or {}).get(
            "cheap_source_scope_version"
        ),
        "state": dict(state) if isinstance(state, Mapping) else None,
    }


def validate_artifacts(
    workspace: Path | str,
    summary_path: Path | str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate one persisted generation and return the already-read trusted catalog."""

    workspace_path = Path(workspace).expanduser().resolve()
    state_path = workspace_path / "state.json"
    catalog_path = workspace_path / "catalog.json"
    markdown_path = workspace_path / "catalog.md"
    expected_summary_path = Path(
        summary_path if summary_path is not None else _default_summary_path()
    ).expanduser().resolve(strict=False)
    checked_now = (now or _utc_now()).astimezone(timezone.utc)

    try:
        state_payload = state_path.read_bytes()
    except FileNotFoundError:
        state_payload = None
    except OSError:
        return _validation_frame(
            status="state_corrupt",
            trusted_catalog=None,
            age_seconds=None,
            reason="state artifact is unreadable",
            details={"damaged_artifacts": ["state"]},
        )

    try:
        catalog_payload = catalog_path.read_bytes()
    except FileNotFoundError:
        catalog_payload = None
    except OSError:
        catalog_payload = None

    if state_payload is None:
        legacy_catalog = (
            _parse_json_bytes(catalog_payload) if catalog_payload is not None else None
        )
        if legacy_catalog is not None and not legacy_catalog.get("generation_id"):
            generated_at = _parse_time(legacy_catalog.get("generated_at"))
            age = (
                max(0.0, (checked_now - generated_at).total_seconds())
                if generated_at is not None
                else None
            )
            return _validation_frame(
                status="legacy_unverified",
                trusted_catalog=None,
                age_seconds=age,
                reason="legacy catalog has no state verification metadata",
                details={
                    "damaged_artifacts": ["state"],
                    "compatibility_mode": "catalog_only",
                },
            )
        return _validation_frame(
            status="missing",
            trusted_catalog=None,
            age_seconds=None,
            reason="catalog generation is missing",
            details={"damaged_artifacts": ["state", "catalog_json"]},
        )

    state = _parse_json_bytes(state_payload)
    if state is None:
        return _validation_frame(
            status="state_corrupt",
            trusted_catalog=None,
            age_seconds=None,
            reason="state artifact is corrupt",
            details={"damaged_artifacts": ["state"]},
        )
    generated_at = _parse_time(state.get("generated_at"))
    age_seconds = (
        max(0.0, (checked_now - generated_at).total_seconds())
        if generated_at is not None
        else None
    )
    catalog = _parse_json_bytes(catalog_payload) if catalog_payload is not None else None
    v2_marker_fields = {
        "state_schema_version",
        "schema_revision",
        "generation_id",
        "source_fingerprint",
        "cheap_source_fingerprint",
        "cheap_source_scope_version",
        "self_hash_algorithm",
        "artifacts",
    }
    is_v2_shaped = any(field in state for field in v2_marker_fields)
    if not is_v2_shaped:
        legacy_required_fields = {
            "schema_version",
            "generated_at",
            "fingerprint",
            "catalog_path",
        }
        legacy_allowed_fields = legacy_required_fields | {"counts", "warnings"}
        legacy_catalog_path = state.get("catalog_path")
        legacy_shape_valid = (
            legacy_required_fields.issubset(state)
            and set(state).issubset(legacy_allowed_fields)
            and state.get("schema_version") == SCHEMA_VERSION
            and _parse_time(state.get("generated_at")) is not None
            and isinstance(state.get("fingerprint"), str)
            and bool(state.get("fingerprint"))
            and isinstance(legacy_catalog_path, str)
            and Path(legacy_catalog_path).expanduser().resolve(strict=False)
            == catalog_path
            and (
                "counts" not in state or isinstance(state.get("counts"), Mapping)
            )
            and (
                "warnings" not in state or isinstance(state.get("warnings"), list)
            )
        )
        catalog_is_legacy = catalog is None or not catalog.get("generation_id")
        if legacy_shape_valid and catalog_is_legacy:
            return _validation_frame(
                status="legacy_unverified",
                trusted_catalog=None,
                age_seconds=age_seconds,
                reason="legacy state has no artifact verification metadata",
                details={"damaged_artifacts": []},
                state=state,
            )
        return _validation_frame(
            status="state_corrupt",
            trusted_catalog=None,
            age_seconds=age_seconds,
            reason="state shape is not a recognized legacy generation",
            details={"damaged_artifacts": ["state"]},
            state=state,
        )

    artifacts = state.get("artifacts")
    state_record = artifacts.get("state") if isinstance(artifacts, Mapping) else None
    if (
        state.get("self_hash_algorithm") != STATE_SELF_HASH_ALGORITHM
        or not isinstance(state_record, Mapping)
        or not isinstance(state_record.get("sha256"), str)
        or not isinstance(state_record.get("size"), int)
    ):
        return _validation_frame(
            status="state_corrupt",
            trusted_catalog=None,
            age_seconds=age_seconds,
            reason="state verification metadata is invalid",
            details={"damaged_artifacts": ["state"]},
            state=state,
        )
    if _state_self_hash(state) != state_record.get("sha256"):
        return _validation_frame(
            status="state_self_hash_mismatch",
            trusted_catalog=None,
            age_seconds=age_seconds,
            reason="state self-hash mismatch",
            details={"damaged_artifacts": ["state"]},
            state=state,
        )
    if len(state_payload) != state_record.get("size"):
        return _validation_frame(
            status="state_self_hash_mismatch",
            trusted_catalog=None,
            age_seconds=age_seconds,
            reason="state size mismatch",
            details={"damaged_artifacts": ["state"]},
            state=state,
        )

    generation_id_value = state.get("generation_id")
    try:
        parsed_generation_id = uuid.UUID(str(generation_id_value))
    except (ValueError, TypeError, AttributeError):
        parsed_generation_id = None
    valid_generation_id = (
        isinstance(generation_id_value, str)
        and parsed_generation_id is not None
        and str(parsed_generation_id) == generation_id_value
    )
    source_fingerprint = state.get("source_fingerprint")
    cheap_source_fingerprint = state.get("cheap_source_fingerprint")
    expected_artifact_names = {
        "catalog_json",
        "catalog_markdown",
        "summary",
        "state",
    }

    def resolved_artifact_record_path(record: Any) -> Path | None:
        if not isinstance(record, Mapping) or not isinstance(record.get("path"), str):
            return None
        try:
            raw_path = Path(record["path"]).expanduser()
            if not raw_path.is_absolute():
                return None
            return raw_path.resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            return None

    def valid_artifact_record(record: Any) -> bool:
        return (
            isinstance(record, Mapping)
            and isinstance(record.get("path"), str)
            and bool(record.get("path"))
            and resolved_artifact_record_path(record) is not None
            and type(record.get("size")) is int
            and record.get("size") >= 0
            and isinstance(record.get("sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", record.get("sha256")) is not None
        )

    expected_record_paths = {
        "catalog_json": catalog_path,
        "catalog_markdown": markdown_path,
        "state": state_path,
        "summary": expected_summary_path,
    }

    required_metadata_valid = (
        type(state.get("schema_version")) is int
        and state.get("schema_version") == SCHEMA_VERSION
        and type(state.get("schema_revision")) is int
        and state.get("schema_revision") == SCHEMA_REVISION
        and type(state.get("state_schema_version")) is int
        and state.get("state_schema_version") == STATE_SCHEMA_VERSION
        and valid_generation_id
        and _parse_time(state.get("generated_at")) is not None
        and isinstance(source_fingerprint, str)
        and bool(source_fingerprint)
        and state.get("fingerprint") == source_fingerprint
        and isinstance(cheap_source_fingerprint, str)
        and re.fullmatch(r"[0-9a-f]{64}", cheap_source_fingerprint) is not None
        and type(state.get("cheap_source_scope_version")) is int
        and state.get("cheap_source_scope_version") == CHEAP_SOURCE_SCOPE_VERSION
        and isinstance(artifacts, Mapping)
        and set(artifacts) == expected_artifact_names
        and all(
            valid_artifact_record(artifacts.get(name))
            for name in expected_artifact_names
        )
        and all(
            resolved_artifact_record_path(artifacts.get(name)) == expected_path
            for name, expected_path in expected_record_paths.items()
        )
    )
    if not required_metadata_valid:
        return _validation_frame(
            status="state_corrupt",
            trusted_catalog=None,
            age_seconds=age_seconds,
            reason="state required metadata is invalid",
            details={"damaged_artifacts": ["state"]},
            state=state,
        )
    if catalog is not None:
        catalog_metadata_valid = (
            type(catalog.get("schema_version")) is int
            and catalog.get("schema_version") == state.get("schema_version")
            and type(catalog.get("schema_revision")) is int
            and catalog.get("schema_revision") == state.get("schema_revision")
            and catalog.get("fingerprint") == source_fingerprint
            and catalog.get("generated_at") == state.get("generated_at")
        )
        if not catalog_metadata_valid:
            return _validation_frame(
                status="state_corrupt",
                trusted_catalog=None,
                age_seconds=age_seconds,
                reason="state and catalog metadata do not match",
                details={"damaged_artifacts": ["state", "catalog_json"]},
                state=state,
            )

    summary = expected_summary_path
    paths = {
        "catalog_json": catalog_path,
        "catalog_markdown": markdown_path,
        "summary": summary,
    }
    payloads: dict[str, bytes] = {}
    missing: list[str] = []
    for name, path in paths.items():
        if name == "catalog_json" and catalog_payload is not None:
            payloads[name] = catalog_payload
            continue
        try:
            payloads[name] = path.read_bytes()
        except (FileNotFoundError, OSError):
            missing.append(name)

    generation_id = state.get("generation_id")
    catalog_generation = catalog.get("generation_id") if isinstance(catalog, Mapping) else None
    generation_mismatches: list[str] = []
    if catalog_generation != generation_id:
        generation_mismatches.append("catalog_json")
    for name in ("catalog_markdown", "summary"):
        payload = payloads.get(name)
        if payload is not None and _extract_generation_marker(payload) != generation_id:
            generation_mismatches.append(name)

    hash_mismatches: list[str] = []
    for name, payload in payloads.items():
        record = artifacts.get(name) if isinstance(artifacts, Mapping) else None
        if not isinstance(record, Mapping):
            hash_mismatches.append(name)
            continue
        if record.get("size") != len(payload) or record.get("sha256") != _sha256_bytes(payload):
            hash_mismatches.append(name)

    catalog_hash_valid = (
        catalog is not None
        and "catalog_json" not in missing
        and "catalog_json" not in generation_mismatches
        and "catalog_json" not in hash_mismatches
    )
    trusted_catalog = catalog if catalog_hash_valid else None
    if missing:
        return _validation_frame(
            status="missing",
            trusted_catalog=trusted_catalog,
            age_seconds=age_seconds,
            reason="one or more generation artifacts are missing",
            details={"damaged_artifacts": sorted(missing)},
            state=state,
        )
    if generation_mismatches:
        return _validation_frame(
            status="mixed_generation",
            trusted_catalog=trusted_catalog,
            age_seconds=age_seconds,
            reason="artifact generation markers do not match",
            details={"damaged_artifacts": sorted(generation_mismatches)},
            state=state,
        )
    if hash_mismatches:
        return _validation_frame(
            status="artifact_hash_mismatch",
            trusted_catalog=trusted_catalog,
            age_seconds=age_seconds,
            reason="artifact hash or size mismatch",
            details={"damaged_artifacts": sorted(hash_mismatches)},
            state=state,
        )
    return _validation_frame(
        status="valid",
        trusted_catalog=catalog,
        age_seconds=age_seconds,
        reason="artifact generation is valid",
        details={"damaged_artifacts": []},
        state=state,
    )


def refresh_artifacts(
    *,
    workspace: Path | str,
    summary_path: Path | str,
    catalog: Mapping[str, Any],
    source_outcome: str,
    force: bool = False,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Render and, when required, atomically replace all catalog artifacts."""

    workspace_path = Path(workspace).expanduser().resolve()
    summary = Path(summary_path).expanduser().resolve()
    paths = _artifact_paths(workspace_path, summary)
    catalog_json_path = Path(paths["catalog_json"])
    catalog_markdown_path = Path(paths["catalog_markdown"])
    state_path = Path(paths["state"])
    _validate_publication_targets(
        [catalog_json_path, catalog_markdown_path, state_path, summary]
    )
    checked_now = (now or _utc_now()).astimezone(timezone.utc)
    fingerprint = str(catalog.get("fingerprint") or "")
    warnings = list(catalog.get("warnings") or [])
    source_health = dict(catalog.get("source_health") or {})
    validation = validate_artifacts(workspace_path, summary_path=summary, now=checked_now)
    previous_artifact_status = validation["status"]

    unhealthy_authoritative = [
        name
        for name in ("plugin_list", "marketplace_list", "mcp_list")
        if (catalog.get("source_health") or {}).get(name) != "done"
    ]
    if unhealthy_authoritative:
        reason = (
            "authoritative plugin list unavailable"
            if unhealthy_authoritative == ["plugin_list"]
            else "authoritative source unavailable: " + ", ".join(unhealthy_authoritative)
        )
        legacy_complete = (
            validation["status"] == "legacy_unverified"
            and validation.get("trusted_catalog") is not None
            and all(
                path.is_file()
                for path in (catalog_json_path, catalog_markdown_path, state_path, summary)
            )
        )
        previous_complete = validation["artifact_valid"] or legacy_complete
        return {
            "schema_version": SCHEMA_VERSION,
            "schema_revision": SCHEMA_REVISION,
            "outcome": "partial" if previous_complete else "blocked",
            "reason": reason,
            "artifact_paths": paths,
            "counts": catalog.get("counts") or {},
            "warnings": warnings,
            "source_health": source_health,
            "fingerprint": fingerprint,
            "generation_id": validation.get("generation_id"),
            "artifact_status": validation["status"],
            "previous_artifact_status": previous_artifact_status,
            "would_artifact_status": None,
            "dry_run": bool(dry_run),
        }

    if force:
        rebuild = True
        reason = "forced refresh"
    elif validation["status"] != "valid":
        rebuild = True
        reason = (
            "catalog or state missing"
            if validation["status"] == "missing"
            else "artifact validation requires rebuild"
        )
    elif validation.get("source_fingerprint") != fingerprint:
        rebuild = True
        reason = "fingerprint changed"
    elif validation.get("age_seconds") is None or validation["age_seconds"] > FRESH_SECONDS:
        rebuild = True
        reason = "catalog older than 24 hours"
    else:
        rebuild = False
        reason = "fresh unchanged catalog"

    if not rebuild:
        outcome = "clean-skip" if source_outcome == "done" else "partial"
        generation_id = validation.get("generation_id")
        artifact_status = validation["status"]
        would_artifact_status = None
    else:
        outcome = "done" if source_outcome == "done" else "partial"
        generation_id = str(uuid.uuid4())
        would_artifact_status = "valid"
        _state_document, documents = _build_generation_documents(
            workspace=workspace_path,
            summary_path=summary,
            catalog=catalog,
            generation_id=generation_id,
            generated_at=_iso_time(checked_now),
            warnings=warnings,
        )
        if dry_run:
            artifact_status = validation["status"]
        else:
            published_validation: dict[str, Any] | None = None

            def validate_published_generation() -> None:
                nonlocal published_validation
                published_validation = validate_artifacts(
                    workspace_path,
                    summary_path=summary,
                    now=checked_now,
                )
                if (
                    published_validation["status"] != "valid"
                    or published_validation.get("generation_id") != generation_id
                ):
                    raise ArtifactPublicationError(
                        "published artifact validation failed: "
                        + str(published_validation["status"])
                    )

            _publish_artifacts(
                documents,
                post_publish_validate=validate_published_generation,
            )
            if published_validation is None:
                raise ArtifactPublicationError(
                    "published artifact validation did not run"
                )
            artifact_status = published_validation["status"]

    return {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "outcome": outcome,
        "reason": reason,
        "artifact_paths": paths,
        "counts": catalog.get("counts") or {},
        "warnings": warnings,
        "source_health": source_health,
        "fingerprint": fingerprint,
        "generation_id": generation_id,
        "artifact_status": artifact_status,
        "previous_artifact_status": previous_artifact_status,
        "would_artifact_status": would_artifact_status,
        "dry_run": bool(dry_run),
    }


def status_from_collection(
    *,
    workspace: Path | str,
    catalog: Mapping[str, Any],
    source_outcome: str,
    warnings: Iterable[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compare a live fingerprint with persisted state without writing anything."""

    workspace_path = Path(workspace).expanduser().resolve()
    catalog_path = workspace_path / "catalog.json"
    state_path = workspace_path / "state.json"
    state, state_warning = _read_json_file(state_path)
    current_warnings = list(warnings)
    if state_warning:
        current_warnings.append(state_warning)
    checked_now = (now or _utc_now()).astimezone(timezone.utc)
    state_time = _parse_time(state.get("generated_at")) if state else None
    age_seconds = (
        max(0.0, (checked_now - state_time).total_seconds()) if state_time is not None else None
    )
    fingerprint = str(catalog.get("fingerprint") or "")

    if state is None or not catalog_path.is_file():
        fresh = False
        reason = "catalog or state missing"
    elif state.get("fingerprint") != fingerprint:
        fresh = False
        reason = "fingerprint changed"
    elif age_seconds is None or age_seconds > FRESH_SECONDS:
        fresh = False
        reason = "catalog older than 24 hours"
    else:
        fresh = True
        reason = "fresh unchanged catalog"
    if source_outcome == "partial":
        outcome = "partial"
        if fresh:
            reason = "source collection partial"
    else:
        outcome = "done" if fresh else "partial"

    return {
        "schema_version": SCHEMA_VERSION,
        "outcome": outcome,
        "fresh": fresh,
        "reason": reason,
        "catalog_path": str(catalog_path),
        "state_path": str(state_path),
        "age_seconds": age_seconds,
        "fingerprint": fingerprint,
        "warnings": current_warnings,
    }


def status_from_artifacts(
    workspace: Path | str,
    *,
    summary_path: Path | str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return a fast, read-only status from persisted bytes and local stat facts."""

    workspace_path = Path(workspace).expanduser().resolve()
    validation = validate_artifacts(workspace_path, summary_path=summary_path, now=now)
    catalog = validation.get("trusted_catalog")
    state = validation.get("state") or {}
    cheap_match: bool | None = None
    if isinstance(catalog, Mapping) and state.get("cheap_source_fingerprint"):
        current_cheap = compute_cheap_source_fingerprint(catalog=catalog)
        cheap_match = current_cheap == state.get("cheap_source_fingerprint")
    age_seconds = validation.get("age_seconds")
    age_stale = age_seconds is None or age_seconds > FRESH_SECONDS
    refresh_required = (
        validation["status"] != "valid"
        or age_stale
        or cheap_match is False
    )
    trusted = isinstance(catalog, Mapping)
    if not trusted:
        outcome = "partial"
    elif refresh_required:
        outcome = "partial"
    else:
        outcome = "done"
    if validation["status"] != "valid":
        reason = validation["reason"]
    elif cheap_match is False:
        reason = "cheap local source fingerprint changed"
    elif age_stale:
        reason = "catalog older than 24 hours"
    else:
        reason = "artifact generation is fresh; live sources not checked"
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "outcome": outcome,
        "fresh": outcome == "done",
        "reason": reason,
        "catalog_path": str(workspace_path / "catalog.json"),
        "state_path": str(workspace_path / "state.json"),
        "age_seconds": age_seconds,
        "fingerprint": validation.get("source_fingerprint"),
        "generation_id": validation.get("generation_id"),
        "validation_scope": "fast",
        "live_checked": False,
        "artifact_status": validation["status"],
        "artifact_valid": validation["artifact_valid"],
        "source_current": None,
        "cheap_source_match": cheap_match,
        "refresh_required": refresh_required,
        "source_health": dict(catalog.get("source_health") or {}) if trusted else {},
        "warnings": list(catalog.get("warnings") or []) if trusted else [],
    }


def status_from_live_collection(
    *,
    workspace: Path | str,
    catalog: Mapping[str, Any],
    source_outcome: str,
    warnings: Iterable[str],
    summary_path: Path | str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compare a read-only live collection with one validated persisted generation."""

    workspace_path = Path(workspace).expanduser().resolve()
    validation = validate_artifacts(workspace_path, summary_path=summary_path, now=now)
    live_health = dict(catalog.get("source_health") or {})
    authoritative_done = all(
        live_health.get(name) == "done"
        for name in ("plugin_list", "marketplace_list", "mcp_list")
    )
    if (
        source_outcome != "done"
        or not authoritative_done
        or validation.get("trusted_catalog") is None
        or validation["status"] == "legacy_unverified"
    ):
        source_current: bool | None = None
    else:
        source_current = (
            validation.get("source_fingerprint")
            == str(catalog.get("fingerprint") or "")
        )
    age_seconds = validation.get("age_seconds")
    age_stale = age_seconds is None or age_seconds > FRESH_SECONDS
    refresh_required = (
        validation["status"] != "valid"
        or age_stale
        or source_current is not True
    )
    if validation.get("trusted_catalog") is None:
        outcome = (
            "partial"
            if validation["status"] in {"missing", "legacy_unverified"}
            else "blocked"
        )
    elif refresh_required:
        outcome = "partial"
    else:
        outcome = "done"
    if validation["status"] != "valid":
        reason = validation["reason"]
    elif source_current is None:
        reason = "live source collection is partial"
    elif source_current is False:
        reason = "live source fingerprint changed"
    elif age_stale:
        reason = "catalog older than 24 hours"
    else:
        reason = "artifact generation matches live sources"
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "outcome": outcome,
        "fresh": outcome == "done",
        "reason": reason,
        "catalog_path": str(workspace_path / "catalog.json"),
        "state_path": str(workspace_path / "state.json"),
        "age_seconds": age_seconds,
        "fingerprint": validation.get("source_fingerprint"),
        "generation_id": validation.get("generation_id"),
        "validation_scope": "live",
        "live_checked": True,
        "artifact_status": validation["status"],
        "artifact_valid": validation["artifact_valid"],
        "source_current": source_current,
        "cheap_source_match": None,
        "refresh_required": refresh_required,
        "source_health": live_health,
        "warnings": list(warnings),
    }


class RuntimeInputError(ValueError):
    pass


def _normalized_filter_values(
    values: Iterable[str] | str | None,
    *,
    option: str,
    allowed: set[str],
) -> list[str]:
    raw_values: Iterable[str]
    if values is None:
        raw_values = ()
    elif isinstance(values, str):
        raw_values = (values,)
    else:
        raw_values = values
    normalized: list[str] = []
    seen: set[str] = set()
    for value in raw_values:
        if not isinstance(value, str):
            raise RuntimeInputError(f"{option} values must be strings")
        item = core.normalize_text(value)
        if item not in allowed:
            raise RuntimeInputError(
                f"{option} has unsupported value: {value}; expected one of {', '.join(sorted(allowed))}"
            )
        if item not in seen:
            normalized.append(item)
            seen.add(item)
    return normalized


def _catalog_capabilities(
    workspace: Path | str,
    *,
    summary_path: Path | str | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, Any]]:
    validation = validate_artifacts(workspace, summary_path=summary_path)
    catalog = validation.get("trusted_catalog")
    if not isinstance(catalog, Mapping):
        return None, [], validation
    catalog = dict(catalog)
    capabilities = catalog.get("capabilities")
    if not isinstance(capabilities, list) or not all(
        isinstance(item, Mapping) for item in capabilities
    ):
        raise RuntimeInputError("catalog capabilities are invalid")
    required_strings = ("id", "kind", "name", "state")
    required_string_lists = (
        "evidence_paths",
        "keywords",
        "default_prompts",
        "capabilities",
        "warnings",
    )
    normalized_rows: list[dict[str, Any]] = []
    for index, item in enumerate(capabilities):
        row = dict(item)
        for field in required_strings:
            if not isinstance(row.get(field), str):
                raise RuntimeInputError(
                    f"catalog capabilities[{index}].{field} must be a string"
                )
        for field in required_string_lists:
            value = row.get(field)
            if not isinstance(value, list) or not all(
                isinstance(entry, str) for entry in value
            ):
                raise RuntimeInputError(
                    f"catalog capabilities[{index}].{field} must be a list of strings"
                )
        normalized_rows.append(row)
    return catalog, normalized_rows, validation


def _filter_capabilities(
    capabilities: Iterable[Mapping[str, Any]],
    *,
    kinds: Iterable[str] = (),
    states: Iterable[str] = (),
    parent_plugin: str | None = None,
    machine_present_only: bool = False,
) -> list[dict[str, Any]]:
    kind_filter = set(kinds)
    state_filter = set(states)
    parent_filter = core.normalize_text(parent_plugin) if parent_plugin else None
    filtered: list[dict[str, Any]] = []
    for capability in capabilities:
        kind = core.normalize_text(capability.get("kind"))
        state = core.normalize_text(capability.get("state"))
        parent = core.normalize_text(capability.get("parent_plugin_id"))
        if machine_present_only and state not in MACHINE_PRESENT_STATES:
            continue
        if kind_filter and kind not in kind_filter:
            continue
        if state_filter and state not in state_filter:
            continue
        if parent_filter and parent != parent_filter:
            continue
        filtered.append(dict(capability))
    return filtered


def query_catalog(
    *,
    workspace: Path | str,
    summary_path: Path | str | None = None,
    terms: Iterable[str],
    limit: int = 12,
    kinds: Iterable[str] | str | None = None,
    states: Iterable[str] | str | None = None,
    parent_plugin: str | None = None,
    exact: bool = False,
    explain: bool = False,
) -> dict[str, Any]:
    """Read the persisted catalog and return normalized ranked candidate rows."""

    normalized_terms: list[str] = []
    seen_terms: set[str] = set()
    for term in terms:
        normalized = core.normalize_text(term)
        if normalized and normalized not in seen_terms:
            normalized_terms.append(normalized)
            seen_terms.add(normalized)
    if not normalized_terms:
        raise RuntimeInputError("at least one --term is required")
    if limit <= 0:
        raise RuntimeInputError("--limit must be greater than zero")
    normalized_kinds = _normalized_filter_values(
        kinds,
        option="--kind",
        allowed=CAPABILITY_KINDS,
    )
    normalized_states = _normalized_filter_values(
        states,
        option="--state",
        allowed=CAPABILITY_STATES,
    )
    if parent_plugin is not None and not isinstance(parent_plugin, str):
        raise RuntimeInputError("--parent-plugin must be a string")
    normalized_parent = core.normalize_text(parent_plugin) or None
    catalog, capabilities, artifact_validation = _catalog_capabilities(
        workspace,
        summary_path=summary_path,
    )
    if catalog is None:
        unavailable_outcome = (
            "partial"
            if artifact_validation["status"] == "legacy_unverified"
            else "blocked"
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "schema_revision": SCHEMA_REVISION,
            "outcome": unavailable_outcome,
            "reason": artifact_validation["reason"],
            "terms": normalized_terms,
            "limit": limit,
            "count": 0,
            "candidates": [],
            "filters": {
                "kinds": normalized_kinds,
                "states": normalized_states,
                "parent_plugin": normalized_parent,
                "exact": bool(exact),
            },
            "fallback_used": False,
            "explain": bool(explain),
            "score_compatibility": "legacy",
            "source_health": {},
            "blocking_evidence": [],
            "artifact_status": artifact_validation["status"],
            "artifact_valid": False,
            "warnings": [],
        }
    filtered = _filter_capabilities(
        capabilities,
        kinds=normalized_kinds,
        states=normalized_states,
        parent_plugin=normalized_parent,
    )
    search_result = core.search_capabilities(
        filtered,
        normalized_terms,
        limit=limit,
        exact=bool(exact),
        explain=bool(explain),
    )
    blocking_search = core.search_capabilities(
        filtered,
        normalized_terms,
        limit=max(1, len(filtered)),
        exact=bool(exact),
        explain=False,
    )
    blocking_evidence: list[dict[str, Any]] = []
    seen_blocking: set[tuple[str, str, str]] = set()
    for matched in blocking_search.get("items") or []:
        for blocker in matched.get("blockers") or []:
            if not isinstance(blocker, Mapping):
                continue
            evidence = {
                "code": blocker.get("code"),
                "message": blocker.get("message"),
                "runtime_target_id": blocker.get("runtime_target_id"),
                "capability_id": matched.get("id"),
                "capability_name": matched.get("name"),
            }
            key = (
                str(evidence["code"] or ""),
                str(evidence["runtime_target_id"] or ""),
                str(evidence["capability_id"] or ""),
            )
            if key not in seen_blocking:
                seen_blocking.add(key)
                blocking_evidence.append(evidence)
    candidates = []
    for item in search_result["items"]:
        evidence_paths = item.get("evidence_paths") or []
        candidate = {
            "id": item.get("id"),
            "kind": item.get("kind"),
            "name": item.get("name"),
            "score": item.get("score"),
            "match_reasons": item.get("match_reasons") or [],
            "state": item.get("state"),
            "parent_plugin_id": item.get("parent_plugin_id"),
            "description": item.get("description"),
            "evidence_path": evidence_paths[0] if evidence_paths else None,
            "auth_status": item.get("auth_status"),
            "warnings": item.get("warnings") or [],
            "install_state": item.get("install_state"),
            "enabled": item.get("enabled") if isinstance(item.get("enabled"), bool) else None,
            "authenticated": (
                item.get("authenticated")
                if isinstance(item.get("authenticated"), bool)
                else None
            ),
            "reachable": (
                item.get("reachable") if isinstance(item.get("reachable"), bool) else None
            ),
            "tools_visible": (
                item.get("tools_visible")
                if isinstance(item.get("tools_visible"), bool)
                else None
            ),
            "callable": (
                item.get("callable") if isinstance(item.get("callable"), bool) else None
            ),
            "session_visible": (
                item.get("session_visible")
                if isinstance(item.get("session_visible"), bool)
                else None
            ),
            "scope": item.get("scope") or {"type": "unknown", "root": None},
            "runtime_target_ids": list(item.get("runtime_target_ids") or []),
            "blockers": [
                dict(blocker)
                for blocker in (item.get("blockers") or [])
                if isinstance(blocker, Mapping)
            ],
            "runtime_confidence": item.get("runtime_confidence") or "unknown",
        }
        candidate.update(
            {
                "relevance_score": item.get("relevance_score"),
                "readiness_tier": item.get("readiness_tier"),
                "exact_match": bool(item.get("exact_match")),
                "weak_match": bool(item.get("weak_match")),
                "fallback_used": bool(item.get("fallback_used")),
            }
        )
        if explain:
            candidate["match_details"] = item.get("match_details") or []
        candidates.append(candidate)
    source_health = dict(catalog.get("source_health") or {})
    authoritative_healthy = all(
        source_health.get(name) == "done"
        for name in ("plugin_list", "marketplace_list", "mcp_list")
    )
    artifact_degraded = artifact_validation["status"] != "valid"
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "outcome": (
            "done" if authoritative_healthy and not artifact_degraded else "partial"
        ),
        "terms": normalized_terms,
        "limit": limit,
        "count": len(candidates),
        "candidates": candidates,
        "filters": {
            "kinds": normalized_kinds,
            "states": normalized_states,
            "parent_plugin": normalized_parent,
            "exact": bool(exact),
        },
        "fallback_used": bool(search_result.get("fallback_used")),
        "explain": bool(explain),
        "score_compatibility": "legacy",
        "source_health": source_health,
        "blocking_evidence": blocking_evidence,
        "artifact_status": artifact_validation["status"],
        "artifact_valid": artifact_validation["artifact_valid"],
        "warnings": list(catalog.get("warnings") or []),
    }


def inventory_catalog(
    *,
    workspace: Path | str,
    summary_path: Path | str | None = None,
    include_all: bool = False,
    kinds: Iterable[str] | str | None = None,
    states: Iterable[str] | str | None = None,
    parent_plugin: str | None = None,
) -> dict[str, Any]:
    """List persisted capabilities without refreshing live sources."""

    normalized_kinds = _normalized_filter_values(
        kinds,
        option="--kind",
        allowed=CAPABILITY_KINDS,
    )
    normalized_states = _normalized_filter_values(
        states,
        option="--state",
        allowed=CAPABILITY_STATES,
    )
    if parent_plugin is not None and not isinstance(parent_plugin, str):
        raise RuntimeInputError("--parent-plugin must be a string")
    normalized_parent = core.normalize_text(parent_plugin) or None
    catalog, capabilities, artifact_validation = _catalog_capabilities(
        workspace,
        summary_path=summary_path,
    )
    if catalog is None:
        unavailable_outcome = (
            "partial"
            if artifact_validation["status"] == "legacy_unverified"
            else "blocked"
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "schema_revision": SCHEMA_REVISION,
            "outcome": unavailable_outcome,
            "reason": artifact_validation["reason"],
            "filters": {
                "all": bool(include_all),
                "kinds": normalized_kinds,
                "states": normalized_states,
                "parent_plugin": normalized_parent,
            },
            "count": 0,
            "counts": {"kind": {}, "state": {}},
            "items": [],
            "artifact_status": artifact_validation["status"],
            "artifact_valid": False,
            "source_health": {},
            "warnings": [],
        }
    filtered = _filter_capabilities(
        capabilities,
        kinds=normalized_kinds,
        states=normalized_states,
        parent_plugin=normalized_parent,
        machine_present_only=not include_all,
    )
    filtered.sort(
        key=lambda item: (
            core.normalize_text(item.get("kind")),
            core.normalize_text(item.get("name")),
            str(item.get("id") or ""),
        )
    )
    items: list[dict[str, Any]] = []
    for item in filtered:
        evidence_paths = item.get("evidence_paths") or []
        items.append(
            {
                "id": item.get("id"),
                "kind": item.get("kind"),
                "name": item.get("name"),
                "state": item.get("state"),
                "origin": item.get("origin"),
                "parent_plugin_id": item.get("parent_plugin_id"),
                "installed_version": item.get("installed_version"),
                "discovered_version": item.get("discovered_version"),
                "description": item.get("description"),
                "evidence_path": evidence_paths[0] if evidence_paths else None,
                "auth_status": item.get("auth_status"),
                "warnings": item.get("warnings") or [],
            }
        )
    kind_counts: dict[str, int] = {}
    state_counts: dict[str, int] = {}
    for item in items:
        kind = str(item.get("kind") or "unknown")
        state = str(item.get("state") or "unknown")
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        state_counts[state] = state_counts.get(state, 0) + 1
    artifact_degraded = artifact_validation["status"] != "valid"
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "outcome": "partial" if artifact_degraded else "done",
        "filters": {
            "all": bool(include_all),
            "kinds": normalized_kinds,
            "states": normalized_states,
            "parent_plugin": normalized_parent,
        },
        "count": len(items),
        "counts": {
            "kind": dict(sorted(kind_counts.items())),
            "state": dict(sorted(state_counts.items())),
        },
        "items": items,
        "artifact_status": artifact_validation["status"],
        "artifact_valid": artifact_validation["artifact_valid"],
        "source_health": dict(catalog.get("source_health") or {}),
        "warnings": list(catalog.get("warnings") or []),
    }


def collect_current_catalog(
    *,
    now: datetime | None = None,
    cwd: Path | str | None = None,
    runtime_probe=None,
) -> tuple[dict[str, Any], str, list[str]]:
    checked_now = (now or _utc_now()).astimezone(timezone.utc)
    discovered = discover_codex_cli()
    live = collect_live_sources(discovered["path"])
    effective_cwd = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()
    runtime_skills = {
        "rows": [],
        "source_health": "fallback",
        "mode": "fallback",
        "warnings": [
            "runtime skills probe not started; current-session Available Skills cross-check required"
        ],
    }
    if callable(runtime_probe):
        runtime_skills = runtime_probe(discovered["path"], cwd=effective_cwd)
    source_warnings = sorted(
        set(discovered.get("warnings") or [])
        | set(live.get("warnings") or [])
        | set(runtime_skills.get("warnings") or [])
    )
    codex_home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
    catalog = build_catalog_from_sources(
        plugin_cli_data=live["plugin_cli_data"],
        marketplace_data=live["marketplace_data"],
        mcp_data=live["mcp_data"],
        codex_home=codex_home,
        agents_home=Path.home() / ".agents",
        cache_root=codex_home / "plugins" / "cache",
        codex_cli={"path": discovered["path"], "version": discovered["version"]},
        checked_at=_iso_time(checked_now),
        source_health={
            **live["source_health"],
            "filesystem": "done",
            "runtime_skills": runtime_skills.get("source_health", "partial"),
        },
        source_warnings=source_warnings,
        cwd=effective_cwd,
        runtime_skills_data=runtime_skills,
    )
    warnings = list(catalog.get("warnings") or [])
    return catalog, str(live["outcome"]), warnings


class CatalogArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise RuntimeInputError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = CatalogArgumentParser(
        prog="capability_catalog.py",
        epilog="兼容核心命令：{status,refresh,query}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    status_parser = subparsers.add_parser("status")
    status_parser.add_argument("--json", action="store_true", required=True)
    status_parser.add_argument("--live", action="store_true")
    status_parser.add_argument("--workspace", type=Path, default=_default_workspace())
    status_parser.add_argument("--summary-path", type=Path, default=_default_summary_path())

    refresh_parser = subparsers.add_parser("refresh")
    refresh_parser.add_argument("--force", action="store_true")
    refresh_parser.add_argument("--dry-run", action="store_true")
    refresh_parser.add_argument("--workspace", type=Path, default=_default_workspace())
    refresh_parser.add_argument("--summary-path", type=Path, default=_default_summary_path())

    query_parser = subparsers.add_parser("query")
    query_parser.add_argument("--term", action="append", required=True)
    query_parser.add_argument("--limit", type=int, default=12)
    query_parser.add_argument("--workspace", type=Path, default=_default_workspace())
    query_parser.add_argument("--summary-path", type=Path, default=_default_summary_path())
    query_parser.add_argument("--kind", action="append")
    query_parser.add_argument("--state", action="append")
    query_parser.add_argument("--parent-plugin")
    query_parser.add_argument("--exact", action="store_true")
    query_parser.add_argument("--explain", action="store_true")
    query_parser.add_argument("--json", action="store_true")

    inventory_parser = subparsers.add_parser("inventory")
    inventory_parser.add_argument("--all", action="store_true", dest="include_all")
    inventory_parser.add_argument("--kind", action="append")
    inventory_parser.add_argument("--state", action="append")
    inventory_parser.add_argument("--parent-plugin")
    inventory_parser.add_argument("--workspace", type=Path, default=_default_workspace())
    inventory_parser.add_argument("--summary-path", type=Path, default=_default_summary_path())
    inventory_parser.add_argument("--json", action="store_true")
    return parser


def _blocked_result(
    command: str | None,
    reason: str,
    *,
    arguments: argparse.Namespace | None = None,
    warnings: Iterable[str] = (),
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "schema_revision": SCHEMA_REVISION,
        "outcome": "blocked",
        "reason": reason,
        "source_health": {},
        "warnings": list(warnings),
    }
    if command == "status":
        workspace = Path(
            getattr(arguments, "workspace", _default_workspace())
        ).expanduser().resolve()
        result.update(
            {
                "schema_revision": SCHEMA_REVISION,
                "fresh": False,
                "catalog_path": str(workspace / "catalog.json"),
                "state_path": str(workspace / "state.json"),
                "age_seconds": None,
                "fingerprint": None,
                "generation_id": None,
                "validation_scope": (
                    "live" if bool(getattr(arguments, "live", False)) else "fast"
                ),
                "live_checked": False,
                "artifact_status": "unknown",
                "artifact_valid": False,
                "source_current": None,
                "cheap_source_match": None,
                "refresh_required": True,
                "source_health": {},
            }
        )
    elif command == "refresh":
        workspace = Path(
            getattr(arguments, "workspace", _default_workspace())
        ).expanduser().resolve()
        summary_path = Path(
            getattr(arguments, "summary_path", _default_summary_path())
        ).expanduser().resolve()
        result.update(
            {
                "artifact_paths": _artifact_paths(workspace, summary_path),
                "counts": {},
                "fingerprint": None,
            }
        )
    elif command == "query":
        result.update(
            {
                "terms": list(getattr(arguments, "term", None) or []),
                "limit": int(getattr(arguments, "limit", 12)),
                "count": 0,
                "candidates": [],
            }
        )
    elif command == "inventory":
        result.update(
            {
                "count": 0,
                "counts": {"kind": {}, "state": {}},
                "items": [],
            }
        )
    return result


def _exit_code(outcome: str) -> int:
    if outcome in {"done", "clean-skip"}:
        return 0
    if outcome == "partial":
        return 2
    return 3


def _render_query_text(result: Mapping[str, Any]) -> str:
    lines = [f"候选能力：{result.get('count', 0)}"]
    for candidate in result.get("candidates") or []:
        lines.append(
            f"- {candidate.get('name')} [{candidate.get('kind')}; "
            f"{candidate.get('state')}; 相关性={candidate.get('relevance_score')}; "
            f"就绪层={candidate.get('readiness_tier')}; "
            f"兼容分数={candidate.get('score')}]"
        )
        if candidate.get("description"):
            lines.append(f"  {candidate['description']}")
        if candidate.get("evidence_path"):
            lines.append(f"  证据：{candidate['evidence_path']}")
        if result.get("explain") and candidate.get("match_details"):
            lines.append("  匹配：")
            for detail in candidate["match_details"]:
                lines.append(
                    "    - "
                    f"{detail.get('token')} -> {detail.get('matched')} "
                    f"@ {detail.get('field')} ({detail.get('match_type')})"
                )
    return "\n".join(lines)


def _render_inventory_text(result: Mapping[str, Any]) -> str:
    title = "目录能力" if (result.get("filters") or {}).get("all") else "本机能力"
    lines = [f"{title}：{result.get('count', 0)}"]
    for item in result.get("items") or []:
        lines.append(
            f"- {item.get('name')} [{item.get('kind')}; {item.get('state')}]"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    raw_arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        arguments = build_parser().parse_args(raw_arguments)
    except RuntimeInputError as exc:
        command = raw_arguments[0] if raw_arguments else None
        result = _blocked_result(command, str(exc))
        print(json.dumps(result, ensure_ascii=False))
        return 3

    try:
        if arguments.command in {"query", "inventory"}:
            if arguments.command == "query":
                result = query_catalog(
                    workspace=arguments.workspace,
                    summary_path=arguments.summary_path,
                    terms=arguments.term,
                    limit=arguments.limit,
                    kinds=arguments.kind,
                    states=arguments.state,
                    parent_plugin=arguments.parent_plugin,
                    exact=arguments.exact,
                    explain=arguments.explain,
                )
                rendered = _render_query_text(result)
            else:
                result = inventory_catalog(
                    workspace=arguments.workspace,
                    summary_path=arguments.summary_path,
                    include_all=arguments.include_all,
                    kinds=arguments.kind,
                    states=arguments.state,
                    parent_plugin=arguments.parent_plugin,
                )
                rendered = _render_inventory_text(result)
            if arguments.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print(rendered)
            return _exit_code(str(result["outcome"]))

        if arguments.command == "status" and not arguments.live:
            result = status_from_artifacts(
                arguments.workspace,
                summary_path=arguments.summary_path,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return _exit_code(str(result["outcome"]))

        catalog, source_outcome, warnings = collect_current_catalog()
        if arguments.command == "status":
            result = status_from_live_collection(
                workspace=arguments.workspace,
                summary_path=arguments.summary_path,
                catalog=catalog,
                source_outcome=source_outcome,
                warnings=warnings,
            )
        else:
            result = refresh_artifacts(
                workspace=arguments.workspace,
                summary_path=arguments.summary_path,
                catalog=catalog,
                source_outcome=source_outcome,
                force=arguments.force,
                dry_run=arguments.dry_run,
            )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return _exit_code(str(result["outcome"]))
    except CliDiscoveryError as exc:
        result = _blocked_result(
            arguments.command,
            "no working Codex CLI found",
            arguments=arguments,
            warnings=exc.warnings,
        )
    except RuntimeInputError as exc:
        result = _blocked_result(arguments.command, str(exc), arguments=arguments)
    except ArtifactPublicationError as exc:
        recovery_warnings = [
            f"recovery backup preserved: {path}" for path in exc.recovery_backups
        ]
        result = _blocked_result(
            arguments.command,
            str(exc),
            arguments=arguments,
            warnings=recovery_warnings,
        )
    except OSError as exc:
        result = _blocked_result(
            arguments.command,
            f"filesystem operation failed: {exc.__class__.__name__}",
            arguments=arguments,
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 3


if __name__ == "__main__":
    sys.exit(main())
