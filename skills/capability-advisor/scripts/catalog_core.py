"""Pure helpers for the local capability catalog."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from copy import deepcopy
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import quote, unquote, urlsplit, urlunsplit


REDACTED = "[REDACTED]"
SENSITIVE_KEY_TOKENS = frozenset(
    {
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "key",
        "passphrase",
        "password",
        "secret",
        "token",
    }
)
SENSITIVE_KEY_COMPOUNDS = frozenset({"apikey", "accesskey", "privatekey"})
SENSITIVE_CHINESE_KEY_PARTS = ("密码", "密钥", "令牌", "凭据")
SECRET_SCALAR_PATTERNS = (
    re.compile(r"(?i)^bearer\s+\S{8,}$"),
    re.compile(r"^sk-[A-Za-z0-9_-]{16,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),
    re.compile(r"^github_pat_[A-Za-z0-9_]{20,}$"),
    re.compile(r"^glpat-[A-Za-z0-9_-]{16,}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{16,}$"),
    re.compile(r"^AIza[0-9A-Za-z_-]{20,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}$"),
)
SECRET_INLINE_PATTERNS = (
    re.compile(r"(?i)\bbearer\s+\S{8,}"),
    re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{16,}(?![A-Za-z0-9-])"),
    re.compile(r"(?<![0-9A-Za-z_-])AIza[0-9A-Za-z_-]{20,}(?![0-9A-Za-z_-])"),
    re.compile(r"(?<![0-9A-Z])AKIA[0-9A-Z]{16}(?![0-9A-Z])"),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
    ),
)
SEMVER_PATTERN = re.compile(
    r"^(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def normalize_text(value: Any) -> str:
    """Return stable, case-insensitive text for matching and identifiers."""

    normalized = unicodedata.normalize("NFKC", str(value or "")).casefold()
    return " ".join(normalized.split())


def _identifier_tokens(value: Any) -> list[str]:
    text = unicodedata.normalize("NFKC", str(value or ""))
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", text)
    return [token.casefold() for token in re.split(r"[\W_]+", text, flags=re.UNICODE) if token]


def _is_sensitive_key(key: Any) -> bool:
    normalized = unicodedata.normalize("NFKC", str(key or "")).casefold()
    if any(part in normalized for part in SENSITIVE_CHINESE_KEY_PARTS):
        return True
    tokens = _identifier_tokens(key)
    if any(token in SENSITIVE_KEY_TOKENS for token in tokens):
        return True
    compact = "".join(tokens)
    if compact in SENSITIVE_KEY_COMPOUNDS:
        return True
    return "auth" in tokens and any(token in {"header", "headers"} for token in tokens)


def _is_known_secret_scalar(value: str) -> bool:
    stripped = value.strip()
    return any(pattern.fullmatch(stripped) for pattern in SECRET_SCALAR_PATTERNS)


def _redact_known_secret_substrings(value: str) -> str:
    redacted = value
    for pattern in SECRET_INLINE_PATTERNS:
        redacted = pattern.sub(REDACTED, redacted)
    return redacted


def _is_secret_path_label(segment: str) -> bool:
    decoded = unquote(segment)
    tokens = _identifier_tokens(decoded)
    compact = "".join(tokens)
    if compact in SENSITIVE_KEY_COMPOUNDS:
        return True
    secret_tokens = {
        "credential",
        "credentials",
        "key",
        "keys",
        "passphrase",
        "passphrases",
        "password",
        "passwords",
        "secret",
        "secrets",
        "token",
        "tokens",
    }
    return bool(tokens) and all(
        token in secret_tokens or token in {"api", "access", "private"}
        for token in tokens
    ) and any(token in secret_tokens for token in tokens)


def _sanitize_url_path(path: str) -> str:
    segments = path.split("/")
    redact_next = False
    sanitized: list[str] = []
    for segment in segments:
        if not segment:
            sanitized.append(segment)
            continue
        decoded = unquote(segment)
        if redact_next or _is_known_secret_scalar(decoded):
            sanitized.append(REDACTED)
            redact_next = False
            continue
        redacted_decoded = _redact_known_secret_substrings(decoded)
        if redacted_decoded != decoded:
            sanitized.append(quote(redacted_decoded, safe="!$&'()*+,;=:@-._~"))
        else:
            sanitized.append(segment)
        redact_next = _is_secret_path_label(decoded)
    return "/".join(sanitized)


def recursive_redact(value: Any) -> Any:
    """Copy JSON-like data while removing sensitive keys, scalars, and URL parts."""

    if isinstance(value, Mapping):
        return {
            str(key): REDACTED if _is_sensitive_key(key) else recursive_redact(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [recursive_redact(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, str):
        if _is_known_secret_scalar(value):
            return REDACTED
        stripped = value.strip()
        url_like = bool(
            re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", stripped)
            or stripped.startswith("//")
        )
        try:
            parsed = urlsplit(stripped)
        except ValueError:
            parsed = None
        if parsed is not None and parsed.scheme and parsed.hostname:
            sanitized = sanitize_endpoint(value)
            if sanitized is not None:
                return _redact_known_secret_substrings(sanitized)
        if url_like:
            return REDACTED
        return _redact_known_secret_substrings(value)
    return deepcopy(value)


def sanitize_endpoint(endpoint: Any) -> str | None:
    """Keep a URL's location while removing userinfo, secrets, query, and fragment."""

    if endpoint is None:
        return None
    raw = str(endpoint).strip()
    if not raw:
        return None
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        if not parsed.scheme or not hostname:
            return None
        host = f"[{hostname}]" if ":" in hostname else hostname
        try:
            port = parsed.port
        except ValueError:
            return None
        netloc = f"{host}:{port}" if port is not None else host
        sanitized_path = _sanitize_url_path(parsed.path or "")
        return urlunsplit((parsed.scheme.lower(), netloc, sanitized_path, "", ""))
    except (TypeError, ValueError):
        return None


def _stable_json(value: Any) -> str:
    return json.dumps(
        recursive_redact(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def fingerprint_payload(value: Any) -> str:
    """Return a deterministic SHA-256 fingerprint for sanitized source facts."""

    return hashlib.sha256(_stable_json(value).encode("utf-8")).hexdigest()


def _parse_semver(value: Any) -> tuple[tuple[int, int, int], tuple[str, ...] | None] | None:
    if not isinstance(value, str):
        return None
    match = SEMVER_PATTERN.fullmatch(value)
    if match is None:
        return None
    prerelease_text = match.group(4)
    prerelease = tuple(prerelease_text.split(".")) if prerelease_text is not None else None
    if prerelease is not None and any(
        identifier.isdigit() and len(identifier) > 1 and identifier.startswith("0")
        for identifier in prerelease
    ):
        return None
    return (
        (int(match.group(1)), int(match.group(2)), int(match.group(3))),
        prerelease,
    )


def compare_semver(left: Any, right: Any) -> int | None:
    """Compare strict SemVer values, returning -1, 0, 1, or None when unknown."""

    parsed_left = _parse_semver(left)
    parsed_right = _parse_semver(right)
    if parsed_left is None or parsed_right is None:
        return None
    left_core, left_prerelease = parsed_left
    right_core, right_prerelease = parsed_right
    if left_core != right_core:
        return -1 if left_core < right_core else 1
    if left_prerelease is None or right_prerelease is None:
        if left_prerelease is right_prerelease:
            return 0
        return 1 if left_prerelease is None else -1
    for left_identifier, right_identifier in zip(left_prerelease, right_prerelease):
        if left_identifier == right_identifier:
            continue
        left_numeric = left_identifier.isdigit()
        right_numeric = right_identifier.isdigit()
        if left_numeric and right_numeric:
            return -1 if int(left_identifier) < int(right_identifier) else 1
        if left_numeric != right_numeric:
            return -1 if left_numeric else 1
        return -1 if left_identifier < right_identifier else 1
    if len(left_prerelease) == len(right_prerelease):
        return 0
    return -1 if len(left_prerelease) < len(right_prerelease) else 1


def _slug(value: Any) -> str:
    normalized = normalize_text(value)
    slug = re.sub(r"[^\w.-]+", "-", normalized, flags=re.UNICODE).strip("-._")
    return slug or "unnamed"


def stable_capability_id(
    kind: str,
    name: str,
    *,
    parent_plugin_id: str | None,
    origin: str,
    namespace: str | None = None,
) -> str:
    """Namespace capability IDs by identity facts, independent of lifecycle origin."""

    namespace = {
        "kind": normalize_text(kind),
        "name": normalize_text(name),
        "parent_plugin_id": normalize_text(parent_plugin_id),
        "namespace": normalize_text(namespace),
    }
    digest = hashlib.sha256(_stable_json(namespace).encode("utf-8")).hexdigest()[:12]
    return f"{_slug(kind)}:{_slug(name)}:{digest}"


def content_sha256(content: bytes | str) -> str:
    payload = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(payload).hexdigest()


def _decode_scalar(value: str) -> Any:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in "\"'":
        return stripped[1:-1]
    stripped = re.sub(r"\s+#.*$", "", stripped).rstrip()
    lowered = stripped.casefold()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    if stripped.startswith("[") and stripped.endswith("]"):
        body = stripped[1:-1].strip()
        if not body:
            return []
        return [_decode_scalar(item) for item in body.split(",")]
    return stripped


def _yaml_content_index(lines: Sequence[str], index: int) -> int:
    while index < len(lines):
        stripped = lines[index].strip()
        if stripped and not stripped.startswith("#"):
            break
        index += 1
    return index


def _yaml_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _strip_yaml_comment(value: str) -> str:
    quote: str | None = None
    escaped = False
    for index, character in enumerate(value):
        if quote == '"':
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if quote == "'":
            if character == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    continue
                quote = None
            continue
        if character in {'"', "'"}:
            quote = character
        elif character == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def _split_yaml_flow(value: str) -> list[str]:
    items: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    escaped = False
    for index, character in enumerate(value):
        if quote == '"':
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if quote == "'":
            if character == quote:
                quote = None
            continue
        if character in {'"', "'"}:
            quote = character
        elif character in "[{":
            depth += 1
        elif character in "]}":
            depth = max(0, depth - 1)
        elif character == "," and depth == 0:
            items.append(value[start:index].strip())
            start = index + 1
    items.append(value[start:].strip())
    return [item for item in items if item]


def _split_yaml_mapping_entry(value: str) -> tuple[str, str] | None:
    quote: str | None = None
    escaped = False
    depth = 0
    for index, character in enumerate(value):
        if quote == '"':
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if quote == "'":
            if character == quote:
                quote = None
            continue
        if character in {'"', "'"}:
            quote = character
        elif character in "[{":
            depth += 1
        elif character in "]}":
            depth = max(0, depth - 1)
        elif character == ":" and depth == 0:
            key = value[:index].strip()
            if key:
                return key, value[index + 1 :].strip()
            return None
    return None


def _decode_yaml_scalar(value: str) -> Any:
    stripped = _strip_yaml_comment(value.strip())
    if not stripped:
        return None
    if len(stripped) >= 2 and stripped[0] == stripped[-1] == "'":
        return stripped[1:-1].replace("''", "'")
    if len(stripped) >= 2 and stripped[0] == stripped[-1] == '"':
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            return stripped[1:-1]
    lowered = stripped.casefold()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    if stripped.startswith("[") and stripped.endswith("]"):
        return [_decode_yaml_scalar(item) for item in _split_yaml_flow(stripped[1:-1])]
    if stripped.startswith("{") and stripped.endswith("}"):
        result: dict[str, Any] = {}
        for item in _split_yaml_flow(stripped[1:-1]):
            entry = _split_yaml_mapping_entry(item)
            if entry is not None:
                key, raw_value = entry
                result[str(_decode_yaml_scalar(key))] = _decode_yaml_scalar(raw_value)
        return result
    if re.fullmatch(r"-?(?:0|[1-9]\d*)", stripped):
        return int(stripped)
    if re.fullmatch(r"-?(?:0|[1-9]\d*)\.\d+", stripped):
        return float(stripped)
    return stripped


def _yaml_quoted_scalar_closed(value: str) -> bool:
    if not value or value[0] not in {'"', "'"}:
        return False
    quote = value[0]
    index = 1
    escaped = False
    while index < len(value):
        character = value[index]
        if quote == '"':
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                return not value[index + 1 :].strip()
        elif character == quote:
            if index + 1 < len(value) and value[index + 1] == quote:
                index += 1
            else:
                return not value[index + 1 :].strip()
        index += 1
    return False


def _yaml_block_scalar(
    lines: Sequence[str],
    index: int,
    parent_indent: int,
    indicator: str,
) -> tuple[str, int]:
    end = index
    block_lines: list[str] = []
    while end < len(lines):
        line = lines[end]
        if line.strip() and _yaml_indent(line) <= parent_indent:
            break
        block_lines.append(line)
        end += 1
    nonempty_indents = [_yaml_indent(line) for line in block_lines if line.strip()]
    content_indent = min(nonempty_indents) if nonempty_indents else parent_indent + 1
    content = [line[content_indent:] if line.strip() else "" for line in block_lines]
    if indicator.startswith(">"):
        paragraphs: list[str] = []
        current: list[str] = []
        for line in content:
            if line.strip():
                current.append(line.strip())
            else:
                if current:
                    paragraphs.append(" ".join(current))
                    current = []
        if current:
            paragraphs.append(" ".join(current))
        rendered = "\n".join(paragraphs)
    else:
        rendered = "\n".join(content)
    return rendered.rstrip("\n"), end


def _parse_yaml_node(
    lines: Sequence[str],
    index: int,
    indent: int,
    warnings: list[str],
) -> tuple[Any, int]:
    index = _yaml_content_index(lines, index)
    if index >= len(lines):
        return {}, index
    content = lines[index][indent:]
    if content == "-" or content.startswith("- "):
        return _parse_yaml_sequence(lines, index, indent, warnings)
    return _parse_yaml_mapping(lines, index, indent, warnings)


def _parse_yaml_value(
    lines: Sequence[str],
    index: int,
    parent_indent: int,
    raw_value: str,
    warnings: list[str],
) -> tuple[Any, int]:
    block_indicator = re.fullmatch(r"([|>])[-+]?", raw_value)
    if block_indicator:
        return _yaml_block_scalar(lines, index, parent_indent, raw_value)
    if raw_value:
        stripped_raw = _strip_yaml_comment(raw_value.strip())
        if stripped_raw and stripped_raw[0] in {'"', "'"} and not _yaml_quoted_scalar_closed(
            stripped_raw
        ):
            quoted_parts = [stripped_raw]
            while index < len(lines) and _yaml_indent(lines[index]) > parent_indent:
                quoted_parts.append(lines[index].strip())
                index += 1
                combined = " ".join(quoted_parts)
                if _yaml_quoted_scalar_closed(combined):
                    return _decode_yaml_scalar(combined), index
            warnings.append("unterminated quoted YAML scalar")
            return " ".join(quoted_parts), index
        decoded = _decode_yaml_scalar(raw_value)
        stripped = stripped_raw
        is_plain_string = (
            isinstance(decoded, str)
            and bool(stripped)
            and stripped[0] not in {'"', "'", "[", "{"}
        )
        if is_plain_string:
            folded = [decoded]
            while index < len(lines):
                continuation = lines[index]
                if not continuation.strip():
                    break
                if _yaml_indent(continuation) <= parent_indent:
                    break
                content = _strip_yaml_comment(continuation.strip())
                if not content or content == "-" or content.startswith("- "):
                    break
                if re.match(r"^[^:]+:\s", content):
                    break
                folded.append(content)
                index += 1
            decoded = " ".join(folded)
        return decoded, index
    child_index = _yaml_content_index(lines, index)
    if child_index < len(lines) and _yaml_indent(lines[child_index]) > parent_indent:
        return _parse_yaml_node(
            lines,
            child_index,
            _yaml_indent(lines[child_index]),
            warnings,
        )
    return None, index


def _parse_yaml_mapping(
    lines: Sequence[str],
    index: int,
    indent: int,
    warnings: list[str],
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while True:
        index = _yaml_content_index(lines, index)
        if index >= len(lines):
            break
        line = lines[index]
        line_indent = _yaml_indent(line)
        if line_indent < indent:
            break
        if line_indent > indent:
            warnings.append(f"unexpected indentation at line {index + 1}")
            index += 1
            continue
        content = line[indent:]
        if content == "-" or content.startswith("- "):
            break
        entry = _split_yaml_mapping_entry(content)
        if entry is None:
            warnings.append(f"malformed YAML mapping at line {index + 1}")
            index += 1
            continue
        key, raw_value = entry
        decoded_key = _decode_yaml_scalar(key)
        index += 1
        parsed_value, index = _parse_yaml_value(
            lines,
            index,
            indent,
            raw_value,
            warnings,
        )
        result[str(decoded_key)] = parsed_value
    return result, index


def _parse_yaml_sequence(
    lines: Sequence[str],
    index: int,
    indent: int,
    warnings: list[str],
) -> tuple[list[Any], int]:
    result: list[Any] = []
    while True:
        index = _yaml_content_index(lines, index)
        if index >= len(lines):
            break
        line = lines[index]
        line_indent = _yaml_indent(line)
        if line_indent < indent:
            break
        content = line[indent:]
        if line_indent != indent or not (content == "-" or content.startswith("- ")):
            break
        item_text = content[1:].strip()
        index += 1
        entry = _split_yaml_mapping_entry(item_text) if item_text else None
        if entry is None:
            if item_text:
                result.append(_decode_yaml_scalar(item_text))
            else:
                child_index = _yaml_content_index(lines, index)
                if child_index < len(lines) and _yaml_indent(lines[child_index]) > indent:
                    item, index = _parse_yaml_node(
                        lines,
                        child_index,
                        _yaml_indent(lines[child_index]),
                        warnings,
                    )
                    result.append(item)
                else:
                    result.append(None)
            continue

        key, raw_value = entry
        mapping_indent = indent + 2
        item: dict[str, Any] = {}
        if raw_value:
            parsed_value, index = _parse_yaml_value(
                lines,
                index,
                mapping_indent,
                raw_value,
                warnings,
            )
        else:
            child_index = _yaml_content_index(lines, index)
            if child_index < len(lines) and _yaml_indent(lines[child_index]) > mapping_indent:
                parsed_value, index = _parse_yaml_node(
                    lines,
                    child_index,
                    _yaml_indent(lines[child_index]),
                    warnings,
                )
            else:
                parsed_value = None
        item[str(_decode_yaml_scalar(key))] = parsed_value
        sibling_index = _yaml_content_index(lines, index)
        if sibling_index < len(lines) and _yaml_indent(lines[sibling_index]) == mapping_indent:
            siblings, index = _parse_yaml_mapping(
                lines,
                sibling_index,
                mapping_indent,
                warnings,
            )
            item.update(siblings)
        result.append(item)
    return result, index


def _parse_yaml_subset(text: str) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    lines = text.splitlines()
    first = _yaml_content_index(lines, 0)
    if first >= len(lines):
        return {}, ["openai metadata is empty"]
    if _yaml_indent(lines[first]) != 0:
        warnings.append("openai metadata root must not be indented")
    parsed, _ = _parse_yaml_node(lines, first, _yaml_indent(lines[first]), warnings)
    if not isinstance(parsed, dict):
        warnings.append("openai metadata root is not a mapping")
        return {}, warnings
    return parsed, warnings


def _openai_metadata_result(
    parsed: Mapping[str, Any],
    *,
    evidence_path: str,
    content_hash: str | None,
    warnings: Sequence[str],
) -> dict[str, Any]:
    current_warnings = list(warnings)
    interface_source = parsed.get("interface")
    if not isinstance(interface_source, Mapping):
        if interface_source is not None:
            current_warnings.append("openai metadata interface is not a mapping")
        interface_source = {}
    icons_source = interface_source.get("icons")
    if not isinstance(icons_source, Mapping):
        if icons_source is not None:
            current_warnings.append("openai metadata interface.icons is not a mapping")
        icons_source = {}

    def optional_string(field: str, value: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, str) and value.strip():
            return value
        current_warnings.append(f"openai metadata interface.{field} is not a string")
        return None

    interface = {
        "display_name": optional_string(
            "display_name", interface_source.get("display_name")
        ),
        "short_description": optional_string(
            "short_description", interface_source.get("short_description")
        ),
        "default_prompt": optional_string(
            "default_prompt", interface_source.get("default_prompt")
        ),
        "brand_color": optional_string(
            "brand_color", interface_source.get("brand_color")
        ),
        "icons": {
            "small": optional_string(
                "icons.small",
                interface_source.get("icon_small", icons_source.get("small"))
            ),
            "large": optional_string(
                "icons.large",
                interface_source.get("icon_large", icons_source.get("large"))
            ),
        },
    }

    policy_source = parsed.get("policy")
    if not isinstance(policy_source, Mapping):
        if policy_source is not None:
            current_warnings.append("openai metadata policy is not a mapping")
        policy_source = {}
    implicit = policy_source.get("allow_implicit_invocation")
    if implicit is not None and not isinstance(implicit, bool):
        current_warnings.append("allow_implicit_invocation is not boolean")
        implicit = None

    dependency_source = parsed.get("dependencies")
    if not isinstance(dependency_source, Mapping):
        if dependency_source is not None:
            current_warnings.append("openai metadata dependencies is not a mapping")
        dependency_source = {}
    tools_source = dependency_source.get("tools") if "tools" in dependency_source else []
    tools: list[dict[str, Any]] = []
    if not isinstance(tools_source, list):
        current_warnings.append("openai metadata dependencies.tools is not a list")
    else:
        for index, tool in enumerate(tools_source):
            if isinstance(tool, Mapping):
                sanitized_tool: dict[str, Any] = {}
                string_fields = ("type", "value", "description", "transport", "url")
                for field in string_fields:
                    if field not in tool:
                        continue
                    value = tool.get(field)
                    if isinstance(value, str) and value.strip():
                        sanitized_tool[field] = recursive_redact(value)
                    else:
                        current_warnings.append(
                            f"openai metadata tool {index}.{field} is not a string"
                        )
                if "optional" in tool:
                    optional = tool.get("optional")
                    if optional is None or isinstance(optional, bool):
                        sanitized_tool["optional"] = optional
                    else:
                        current_warnings.append(
                            f"openai metadata tool {index}.optional is not boolean or null"
                        )
                unsupported_count = len(
                    set(tool)
                    - {
                        "type",
                        "value",
                        "description",
                        "transport",
                        "url",
                        "optional",
                    }
                )
                if unsupported_count:
                    current_warnings.append(
                        f"openai metadata tool {index} dropped unsupported fields"
                    )
                tools.append(sanitized_tool)
            else:
                current_warnings.append(f"openai metadata tool {index} is not a mapping")

    result = {
        "interface": interface,
        "policy": {"allow_implicit_invocation": implicit},
        "dependencies": {"tools": tools},
        "evidence_path": evidence_path,
        "content_hash": content_hash,
        "warnings": current_warnings,
        "evidence_confidence": "low" if current_warnings else "high",
    }
    return recursive_redact(result)


def parse_openai_yaml(path: Path | str) -> dict[str, Any]:
    """Parse and sanitize the supported agents/openai.yaml metadata subset."""

    evidence_path = Path(path).expanduser().resolve()
    try:
        payload = evidence_path.read_bytes()
    except OSError as exc:
        return _openai_metadata_result(
            {},
            evidence_path=str(evidence_path),
            content_hash=None,
            warnings=[f"unable to read openai metadata: {exc.__class__.__name__}"],
        )
    text = payload.decode("utf-8", errors="replace")
    parsed, warnings = _parse_yaml_subset(text)
    if "\ufffd" in text:
        warnings.append("openai metadata contains invalid UTF-8")
    return _openai_metadata_result(
        parsed,
        evidence_path=str(evidence_path),
        content_hash=content_sha256(payload),
        warnings=warnings,
    )


def _parse_frontmatter_lines(lines: list[str]) -> tuple[dict[str, Any], list[str]]:
    data: dict[str, Any] = {}
    warnings: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        index += 1
        if not stripped or stripped.startswith("#"):
            continue
        if line[:1].isspace() or ":" not in line:
            warnings.append(f"malformed frontmatter line {index}")
            continue
        key, raw_value = line.split(":", 1)
        key = key.strip()
        if not key:
            warnings.append(f"empty frontmatter key at line {index}")
            continue
        value = raw_value.strip()
        block_indicator = re.fullmatch(r"([|>])[+-]?", value)
        if block_indicator:
            block: list[str] = []
            while index < len(lines):
                candidate = lines[index]
                if candidate and not candidate[:1].isspace():
                    break
                block.append(candidate.strip())
                index += 1
            data[key] = (
                "\n" if block_indicator.group(1) == "|" else " "
            ).join(block).strip()
            continue
        if not value:
            nested_lines: list[str] = []
            nested_indents: list[int] = []
            while index < len(lines):
                candidate = lines[index]
                if candidate and not candidate[:1].isspace():
                    break
                nested_lines.append(candidate)
                if candidate.strip():
                    nested_indents.append(len(candidate) - len(candidate.lstrip()))
                index += 1
            minimum_indent = min(nested_indents) if nested_indents else None
            sequence: list[Any] = []
            for candidate in nested_lines:
                item = candidate.strip()
                indentation = len(candidate) - len(candidate.lstrip())
                if item.startswith("- ") and indentation == minimum_indent:
                    sequence.append(_decode_scalar(item[2:]))
            data[key] = sequence
            continue
        decoded = _decode_scalar(value)
        if (
            isinstance(decoded, str)
            and value[:1] not in {"\"", "'", "[", "{"}
        ):
            continuation: list[str] = []
            while index < len(lines):
                candidate = lines[index]
                if not candidate[:1].isspace():
                    break
                if candidate.strip():
                    continuation.append(candidate.strip())
                index += 1
            if continuation:
                decoded = " ".join([decoded, *continuation])
        data[key] = decoded
    return data, warnings


def parse_skill_frontmatter(path: Path | str) -> dict[str, Any]:
    """Parse only a SKILL.md frontmatter block without a YAML dependency."""

    evidence_path = Path(path).expanduser().resolve()
    warnings: list[str] = []
    try:
        payload = evidence_path.read_bytes()
    except OSError as exc:
        return {
            "name": evidence_path.parent.name,
            "description": None,
            "version": None,
            "keywords": [],
            "default_prompts": [],
            "category": None,
            "capabilities": [],
            "repository": None,
            "license": None,
            "evidence_path": str(evidence_path),
            "content_hash": None,
            "warnings": [f"unable to read skill frontmatter: {exc.__class__.__name__}"],
            "evidence_confidence": "low",
        }

    text = payload.decode("utf-8", errors="replace")
    if "\ufffd" in text:
        warnings.append("skill file contains invalid UTF-8")
    lines = text.splitlines()
    data: dict[str, Any] = {}
    if not lines or lines[0].strip() != "---":
        warnings.append("missing opening frontmatter delimiter")
    else:
        try:
            closing = next(
                index for index, line in enumerate(lines[1:], start=1) if line.strip() == "---"
            )
        except StopIteration:
            warnings.append("missing closing frontmatter delimiter")
        else:
            data, parse_warnings = _parse_frontmatter_lines(lines[1:closing])
            warnings.extend(parse_warnings)

    name = data.get("name")
    description = data.get("description")
    if not isinstance(name, str) or not name.strip():
        warnings.append("frontmatter name is missing")
        name = evidence_path.parent.name
    if not isinstance(description, str) or not description.strip():
        warnings.append("frontmatter description is missing")
        description = None

    def string_list(key: str) -> list[str]:
        value = data.get(key) or []
        if isinstance(value, list):
            return [str(item) for item in value]
        return [str(value)] if value else []

    return {
        "name": name.strip(),
        "description": description.strip() if description else None,
        "version": str(data.get("version")) if data.get("version") is not None else None,
        "keywords": string_list("keywords"),
        "default_prompts": string_list("default_prompts"),
        "category": str(data.get("category")) if data.get("category") else None,
        "capabilities": string_list("capabilities"),
        "repository": str(data.get("repository")) if data.get("repository") else None,
        "license": str(data.get("license")) if data.get("license") else None,
        "evidence_path": str(evidence_path),
        "content_hash": content_sha256(payload),
        "warnings": warnings,
        "evidence_confidence": "low" if warnings else "high",
    }


def parse_plugin_manifest(path: Path | str) -> dict[str, Any]:
    """Parse and sanitize a plugin manifest, degrading confidence on failure."""

    evidence_path = Path(path).expanduser().resolve()
    warnings: list[str] = []
    try:
        payload = evidence_path.read_bytes()
    except OSError as exc:
        return {
            "data": {},
            "evidence_path": str(evidence_path),
            "content_hash": None,
            "warnings": [f"unable to read plugin manifest: {exc.__class__.__name__}"],
            "evidence_confidence": "low",
        }
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        parsed = {}
        warnings.append(f"malformed plugin manifest: {exc.__class__.__name__}")
    if not isinstance(parsed, dict):
        warnings.append("plugin manifest root is not an object")
        parsed = {}
    return {
        "data": recursive_redact(parsed),
        "evidence_path": str(evidence_path),
        "content_hash": content_sha256(payload),
        "warnings": warnings,
        "evidence_confidence": "low" if warnings else "high",
    }


def make_capability(
    *,
    capability_id: str | None = None,
    kind: str,
    name: str,
    parent_plugin_id: str | None,
    origin: str,
    state: str,
    checked_at: str,
    installed_version: str | None = None,
    discovered_version: str | None = None,
    description: str | None = None,
    keywords: Sequence[str] | None = None,
    default_prompts: Sequence[str] | None = None,
    category: str | None = None,
    capabilities: Sequence[str] | None = None,
    repository: str | None = None,
    license_name: str | None = None,
    evidence_paths: Sequence[str] | None = None,
    content_hash: str | None = None,
    auth_status: str | None = None,
    warnings: Sequence[str] | None = None,
    evidence_confidence: str = "high",
    namespace: str | None = None,
    install_state: str | None = None,
    enabled: bool | None = None,
    authenticated: bool | None = None,
    reachable: bool | None = None,
    tools_visible: bool | None = None,
    callable: bool | None = None,
    session_visible: bool | None = None,
    scope: Mapping[str, Any] | None = None,
    runtime_target_ids: Sequence[str] | None = None,
    blockers: Sequence[Mapping[str, Any]] | None = None,
    runtime_confidence: str | None = None,
    interface: Mapping[str, Any] | None = None,
    policy: Mapping[str, Any] | None = None,
    dependencies: Mapping[str, Any] | None = None,
    auth_policy: str | None = None,
    install_policy: str | None = None,
    install_policy_source: str | None = None,
    marketplace_name: str | None = None,
    provenance: Mapping[str, Any] | None = None,
    accessibility: str | None = None,
) -> dict[str, Any]:
    """Create a capability row with every required schema field."""

    inferred_install_state = {
        "installed_enabled": "installed",
        "installed_disabled": "installed",
        "local": "installed",
        "system": "installed",
        "available": "available",
        "cache_only": "cache_only",
    }.get(state, "unknown")

    def runtime_bool(value: Any) -> bool | None:
        return value if isinstance(value, bool) else None

    normalized_blockers = [dict(item) for item in (blockers or []) if isinstance(item, Mapping)]
    normalized_callable = runtime_bool(callable)
    if any(item.get("code") for item in normalized_blockers):
        normalized_callable = False
    confidence = runtime_confidence or ("low" if state == "cache_only" else "unknown")
    default_scope_type = (
        "system"
        if state == "system" or origin == "system"
        else "plugin"
        if origin in {"plugin", "marketplace", "cache"}
        else "user"
    )

    row = {
        "id": capability_id
        or stable_capability_id(
            kind,
            name,
            parent_plugin_id=parent_plugin_id,
            origin=origin,
            namespace=namespace,
        ),
        "kind": kind,
        "name": name,
        "parent_plugin_id": parent_plugin_id,
        "origin": origin,
        "state": state,
        "installed_version": installed_version,
        "discovered_version": discovered_version,
        "description": description,
        "keywords": list(keywords or []),
        "default_prompts": list(default_prompts or []),
        "category": category,
        "capabilities": list(capabilities or []),
        "repository": repository,
        "license": license_name,
        "evidence_paths": list(evidence_paths or []),
        "content_hash": content_hash,
        "auth_status": auth_status,
        "warnings": list(warnings or []),
        "evidence_confidence": "low" if state == "cache_only" else evidence_confidence,
        "last_checked_at": checked_at,
        "install_state": install_state or inferred_install_state,
        "enabled": runtime_bool(enabled),
        "authenticated": runtime_bool(authenticated),
        "reachable": runtime_bool(reachable),
        "tools_visible": runtime_bool(tools_visible),
        "callable": normalized_callable,
        "session_visible": runtime_bool(session_visible),
        "scope": dict(scope or {"type": default_scope_type, "root": None}),
        "runtime_target_ids": list(runtime_target_ids or []),
        "blockers": normalized_blockers,
        "runtime_confidence": "low" if state == "cache_only" else confidence,
        "interface": dict(interface) if isinstance(interface, Mapping) else None,
        "policy": dict(policy) if isinstance(policy, Mapping) else None,
        "dependencies": dict(dependencies) if isinstance(dependencies, Mapping) else None,
        "auth_policy": auth_policy,
        "install_policy": install_policy,
        "install_policy_source": install_policy_source,
        "marketplace_name": marketplace_name,
        "provenance": dict(provenance) if isinstance(provenance, Mapping) else None,
        "accessibility": accessibility,
    }
    return recursive_redact(row)


_STATE_PRIORITY = {
    "installed_enabled": 500,
    "installed_disabled": 450,
    "local": 400,
    "system": 390,
    "available": 300,
    "cache_only": 0,
}
_ORIGIN_PRIORITY = {
    "local": 40,
    "system": 30,
    "plugin": 20,
    "marketplace": 10,
    "cache": 0,
}
_STATE_TIER = {
    "installed_enabled": 0,
    "local": 1,
    "system": 1,
    "installed_disabled": 2,
    "available": 3,
    "cache_only": 4,
}


def _search_text(capability: Mapping[str, Any]) -> str:
    fields: list[Any] = [
        capability.get("id"),
        capability.get("kind"),
        capability.get("name"),
        capability.get("description"),
        capability.get("category"),
        capability.get("parent_plugin_id"),
    ]
    for key in ("keywords", "default_prompts", "capabilities"):
        value = capability.get(key) or []
        fields.extend(value if isinstance(value, list) else [value])
    return normalize_text(" ".join(str(value or "") for value in fields))


def rank_capabilities(
    capabilities: Iterable[Mapping[str, Any]],
    terms: Sequence[str],
    *,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Return matching normalized rows ordered by source authority and relevance."""

    normalized_terms: list[str] = []
    seen_terms: set[str] = set()
    for term in terms:
        normalized = normalize_text(term)
        if normalized and normalized not in seen_terms:
            normalized_terms.append(normalized)
            seen_terms.add(normalized)
    if not normalized_terms or limit <= 0:
        return []

    ranked: list[dict[str, Any]] = []
    for capability in capabilities:
        haystack = _search_text(capability)
        reasons = [term for term in normalized_terms if term in haystack]
        if not reasons:
            continue
        state = str(capability.get("state") or "")
        origin = str(capability.get("origin") or "")
        score = _STATE_PRIORITY.get(state, 100) + _ORIGIN_PRIORITY.get(origin, 0)
        score += len(reasons) * 25
        name = normalize_text(capability.get("name"))
        score += sum(20 for term in reasons if term in name)

        row = dict(capability)
        row["score"] = score
        row["match_reasons"] = reasons
        ranked.append(row)

    ranked.sort(
        key=lambda item: (
            _STATE_TIER.get(str(item.get("state") or ""), 3),
            -int(item["score"]),
            normalize_text(item.get("name")),
            str(item.get("id") or ""),
        )
    )
    return ranked[:limit]


_QUERY_SYNONYM_GROUPS = (
    ("video", "videos", "视频"),
    ("subtitle", "subtitles", "caption", "captions", "字幕"),
    ("export", "render", "导出"),
    ("add", "adding", "添加", "加"),
    ("fix", "repair", "修复"),
    ("github", "gh"),
    ("ci", "continuous integration", "持续集成"),
)
_QUERY_STOP_WORDS = {
    "a",
    "an",
    "and",
    "for",
    "i",
    "in",
    "me",
    "my",
    "of",
    "please",
    "the",
    "to",
    "with",
}
_QUERY_FIELD_WEIGHTS = {
    "id": 110,
    "name": 120,
    "keywords": 90,
    "capabilities": 80,
    "category": 70,
    "description": 45,
    "default_prompts": 45,
    "kind": 25,
    "parent_plugin_id": 25,
}
_CJK_RUN = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")
_LATIN_QUERY_TOKEN = re.compile(r"[a-z0-9]+(?:[-_.:@/][a-z0-9]+)*")


def _deduplicate(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        normalized = normalize_text(value)
        if normalized and normalized not in seen:
            result.append(normalized)
            seen.add(normalized)
    return result


def _query_synonyms() -> dict[str, tuple[str, ...]]:
    mapping: dict[str, tuple[str, ...]] = {}
    for group in _QUERY_SYNONYM_GROUPS:
        normalized_group = tuple(_deduplicate(group))
        for value in normalized_group:
            mapping[value] = normalized_group
    return mapping


def _structured_query_lexicon(capabilities: Sequence[Mapping[str, Any]]) -> set[str]:
    lexicon = {
        alias
        for group in _QUERY_SYNONYM_GROUPS
        for alias in group
        if 2 <= len(alias) <= 24
    }
    for capability in capabilities:
        for key in ("name", "keywords", "capabilities", "category"):
            raw = capability.get(key) or []
            values = raw if isinstance(raw, list) else [raw]
            for value in values:
                normalized = normalize_text(value)
                for run in _CJK_RUN.findall(normalized):
                    if 2 <= len(run) <= 24:
                        lexicon.add(run)
    return {normalize_text(value) for value in lexicon if normalize_text(value)}


def _tokenize_query_clause(clause: str, *, lexicon: set[str]) -> list[str]:
    normalized = normalize_text(clause)
    tokens = [
        token
        for token in _LATIN_QUERY_TOKEN.findall(normalized)
        if token not in _QUERY_STOP_WORDS
    ]
    for run in _CJK_RUN.findall(normalized):
        matches = sorted(
            (item for item in lexicon if item in run and len(item) >= 2),
            key=lambda item: (-len(item), item),
        )
        if matches:
            tokens.extend(matches)
        elif len(run) >= 2:
            tokens.append(run)
    return _deduplicate(tokens)


def _search_fields(capability: Mapping[str, Any]) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for key in (
        "id",
        "name",
        "keywords",
        "capabilities",
        "category",
        "description",
        "default_prompts",
        "kind",
        "parent_plugin_id",
    ):
        raw = capability.get(key) or []
        values = raw if isinstance(raw, list) else [raw]
        fields[key] = _deduplicate(str(value or "") for value in values)
    return fields


def _contains_query_alias(text: str, alias: str) -> bool:
    if not alias:
        return False
    if _CJK_RUN.search(alias):
        return alias in text
    if re.fullmatch(r"[a-z0-9]+", alias):
        return re.search(
            rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])",
            text,
        ) is not None
    return alias in text


def _legacy_query_score(
    capability: Mapping[str, Any],
    reasons: Sequence[str],
) -> int:
    state = str(capability.get("state") or "")
    origin = str(capability.get("origin") or "")
    score = _STATE_PRIORITY.get(state, 100) + _ORIGIN_PRIORITY.get(origin, 0)
    score += len(reasons) * 25
    name = normalize_text(capability.get("name"))
    score += sum(20 for reason in reasons if reason in name)
    return score


def _match_query_capability(
    capability: Mapping[str, Any],
    clauses: Sequence[str],
    *,
    lexicon: set[str],
    exact_only: bool,
) -> dict[str, Any] | None:
    fields = _search_fields(capability)
    name = normalize_text(capability.get("name"))
    identifier = normalize_text(capability.get("id"))
    synonyms = _query_synonyms()
    exact_reasons = [clause for clause in clauses if clause in {name, identifier}]
    exact_match = bool(exact_reasons)
    if exact_only and not exact_match:
        return None

    match_reasons: list[str] = []
    match_details: list[dict[str, Any]] = []
    relevance_score = 1000 if exact_match else 0
    for clause in clauses:
        tokens = _tokenize_query_clause(clause, lexicon=lexicon)
        if not tokens:
            continue
        clause_details: list[dict[str, Any]] = []
        matched_tokens = 0
        clause_score = 0
        for token in tokens:
            aliases = synonyms.get(token, (token,))
            best_detail: dict[str, Any] | None = None
            for field_name, values in fields.items():
                field_weight = _QUERY_FIELD_WEIGHTS[field_name]
                for value in values:
                    for alias in aliases:
                        if not _contains_query_alias(value, alias):
                            continue
                        detail = {
                            "term": clause,
                            "token": token,
                            "matched": alias,
                            "field": field_name,
                            "match_type": "direct" if alias == token else "synonym",
                            "weight": field_weight,
                        }
                        if best_detail is None or field_weight > int(best_detail["weight"]):
                            best_detail = detail
            if best_detail is not None:
                matched_tokens += 1
                clause_score += int(best_detail["weight"])
                clause_details.append(best_detail)
        required = max(1, (len(tokens) + 1) // 2)
        clause_matches = matched_tokens >= required
        if clause in exact_reasons:
            clause_matches = True
            clause_details.insert(
                0,
                {
                    "term": clause,
                    "token": clause,
                    "matched": clause,
                    "field": "name" if clause == name else "id",
                    "match_type": "exact",
                    "weight": 1000,
                },
            )
        if clause_matches:
            match_reasons.append(clause)
            match_details.extend(clause_details)
            relevance_score += clause_score + int(100 * matched_tokens / len(tokens))

    if not match_reasons and not exact_match:
        return None
    row = dict(capability)
    row.update(
        {
            "score": _legacy_query_score(capability, match_reasons),
            "match_reasons": _deduplicate(match_reasons),
            "relevance_score": relevance_score,
            "readiness_tier": _STATE_TIER.get(str(capability.get("state") or ""), 3),
            "exact_match": exact_match,
            "match_details": match_details,
            "weak_match": False,
            "fallback_used": False,
        }
    )
    return row


def _fuzzy_name_matches(
    capabilities: Sequence[Mapping[str, Any]],
    clauses: Sequence[str],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    ranked: list[dict[str, Any]] = []
    for capability in capabilities:
        name = normalize_text(capability.get("name"))
        if len(name) < 5:
            continue
        best_clause = ""
        best_ratio = 0.0
        for clause in clauses:
            if len(clause) < 5 or " " in clause:
                continue
            ratio = SequenceMatcher(None, clause, name, autojunk=False).ratio()
            if ratio > best_ratio:
                best_clause = clause
                best_ratio = ratio
        if best_ratio < 0.84:
            continue
        row = dict(capability)
        reasons = [best_clause]
        row.update(
            {
                "score": _legacy_query_score(capability, reasons),
                "match_reasons": reasons,
                "relevance_score": int(round(best_ratio * 100)),
                "readiness_tier": _STATE_TIER.get(str(capability.get("state") or ""), 3),
                "exact_match": False,
                "match_details": [
                    {
                        "term": best_clause,
                        "token": best_clause,
                        "matched": name,
                        "field": "name",
                        "match_type": "fuzzy_name",
                        "similarity": round(best_ratio, 3),
                        "weight": int(round(best_ratio * 100)),
                    }
                ],
                "weak_match": True,
                "fallback_used": True,
            }
        )
        ranked.append(row)
    ranked.sort(
        key=lambda item: (
            -int(item["relevance_score"]),
            int(item["readiness_tier"]),
            normalize_text(item.get("name")),
            str(item.get("id") or ""),
        )
    )
    return ranked[:limit]


def search_capabilities(
    capabilities: Iterable[Mapping[str, Any]],
    terms: Sequence[str],
    *,
    limit: int = 12,
    exact: bool = False,
    explain: bool = False,
) -> dict[str, Any]:
    """Search sentence queries while keeping relevance separate from readiness."""

    del explain  # Match details remain machine-readable for both API and CLI callers.
    rows = [dict(capability) for capability in capabilities]
    clauses = _deduplicate(terms)
    if not clauses or limit <= 0:
        return {"items": [], "fallback_used": False}
    lexicon = _structured_query_lexicon(rows)
    matched = [
        result
        for capability in rows
        if (
            result := _match_query_capability(
                capability,
                clauses,
                lexicon=lexicon,
                exact_only=exact,
            )
        )
        is not None
    ]
    matched.sort(
        key=lambda item: (
            0 if item["exact_match"] else 1,
            -int(item["relevance_score"]),
            int(item["readiness_tier"]),
            -_ORIGIN_PRIORITY.get(str(item.get("origin") or ""), 0),
            normalize_text(item.get("name")),
            str(item.get("id") or ""),
        )
    )
    if matched or exact:
        return {"items": matched[:limit], "fallback_used": False}
    fallback = _fuzzy_name_matches(rows, clauses, limit=limit)
    return {"items": fallback, "fallback_used": bool(fallback)}


def render_catalog_json(catalog: Mapping[str, Any]) -> str:
    """Render a sanitized catalog as stable, readable JSON."""

    return json.dumps(
        recursive_redact(catalog),
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
    ) + "\n"


def _markdown_cell(value: Any, *, limit: int | None = None) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, (list, tuple)):
        text = "<br>".join(str(item) for item in value) if value else "—"
    else:
        text = str(value)
    text = " ".join(text.splitlines()).strip() if "<br>" not in text else text
    if limit is not None and len(text) > limit:
        text = text[: max(1, limit - 1)].rstrip() + "…"
    return text.replace("|", "\\|")


_COUNT_LABELS = {
    "plugins": "插件总数",
    "installed_enabled": "已安装且启用",
    "installed_disabled": "已安装但停用",
    "available": "可安装",
    "cache_only": "仅缓存",
    "capabilities": "能力总数",
    "plugin_capabilities": "插件能力",
    "skills": "技能",
    "apps": "应用",
    "mcp_capabilities": "MCP 能力",
    "mcp_servers": "MCP 服务",
    "warnings": "异常/警告",
}


def render_catalog_markdown(catalog: Mapping[str, Any]) -> str:
    """Render the detailed human-readable catalog."""

    safe = recursive_redact(catalog)
    lines = [
        "# Codex 能力详细目录",
        "",
        f"- 模式版本：{safe.get('schema_version')}",
        f"- 生成时间：{safe.get('generated_at') or '未知'}",
        f"- 指纹：`{safe.get('fingerprint') or '未知'}`",
        "",
        "## 统计",
        "",
    ]
    counts = safe.get("counts") or {}
    for key in sorted(counts):
        lines.append(f"- {_COUNT_LABELS.get(key, key)}：{counts[key]}")

    lines.extend(
        [
            "",
            "## 插件",
            "",
            "| 规范 ID | 名称 | 状态 | 安装版本 | 发现版本 | 描述 | 证据路径 | 警告 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    plugins = safe.get("plugins") or []
    if not plugins:
        lines.append("| — | 无 | — | — | — | — | — | — |")
    for plugin in plugins:
        evidence_paths = plugin.get("evidence_paths") or []
        if not evidence_paths and plugin.get("manifest_path"):
            evidence_paths = [plugin["manifest_path"]]
        cells = (
            plugin.get("id"),
            plugin.get("name"),
            plugin.get("state"),
            plugin.get("installed_version"),
            plugin.get("discovered_version"),
            plugin.get("description"),
            evidence_paths,
            plugin.get("warnings") or [],
        )
        lines.append(
            "| "
            + " | ".join(
                _markdown_cell(cell, limit=140 if index == 5 else None)
                for index, cell in enumerate(cells)
            )
            + " |"
        )

    lines.extend(
        [
            "",
            "## 能力",
            "",
            "| 规范 ID | 类型 | 名称 | 状态 | 安装版本 | 发现版本 | 父插件 | 描述 | 认证状态 | 证据路径 | 警告 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    capabilities = safe.get("capabilities") or []
    if not capabilities:
        lines.append("| — | — | 无 | — | — | — | — | — | — | — | — |")
    for capability in capabilities:
        cells = (
            capability.get("id"),
            capability.get("kind"),
            capability.get("name"),
            capability.get("state"),
            capability.get("installed_version"),
            capability.get("discovered_version"),
            capability.get("parent_plugin_id"),
            capability.get("description"),
            capability.get("auth_status"),
            capability.get("evidence_paths") or [],
            capability.get("warnings") or [],
        )
        lines.append(
            "| "
            + " | ".join(
                _markdown_cell(cell, limit=140 if index == 7 else None)
                for index, cell in enumerate(cells)
            )
            + " |"
        )

    lines.extend(
        [
            "",
            "## MCP 服务",
            "",
            "| 名称 | 状态 | 传输类型 | 端点 | 认证状态 |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    servers = safe.get("mcp_servers") or []
    if not servers:
        lines.append("| 无 | — | — | — | — |")
    for server in servers:
        cells = (
            server.get("name"),
            "启用" if server.get("enabled") else "停用",
            server.get("transport_type"),
            server.get("endpoint"),
            server.get("auth_status"),
        )
        lines.append("| " + " | ".join(_markdown_cell(cell) for cell in cells) + " |")

    lines.extend(["", "## 异常与警告", ""])
    warnings = safe.get("warnings") or []
    lines.extend(f"- {warning}" for warning in warnings)
    if not warnings:
        lines.append("- 无")
    return "\n".join(lines) + "\n"


def render_compact_summary(catalog: Mapping[str, Any], catalog_path: Path | str) -> str:
    """Render the generated compact summary used outside the workspace."""

    safe = recursive_redact(catalog)
    counts = safe.get("counts") or {}
    lines = [
        "# Codex 插件与能力摘要",
        "",
        "> 此文件由 capability-advisor 自动生成，请勿手动编辑。",
        "",
        f"- 插件总数：{counts.get('plugins', 0)}",
        f"- 已安装且启用：{counts.get('installed_enabled', 0)}",
        f"- 已安装但停用：{counts.get('installed_disabled', 0)}",
        f"- 可安装：{counts.get('available', 0)}",
        f"- 仅缓存：{counts.get('cache_only', 0)}",
        f"- 能力总数：{counts.get('capabilities', 0)}",
        f"- MCP 服务：{counts.get('mcp_servers', 0)}",
        f"- 异常/警告：{counts.get('warnings', len(safe.get('warnings') or []))}",
        f"- 详细目录：`{catalog_path}`",
        "",
        "## 已安装插件",
        "",
    ]
    installed = [
        plugin
        for plugin in (safe.get("plugins") or [])
        if str(plugin.get("state") or "").startswith("installed_")
    ]
    lines.extend(
        f"- {plugin.get('name') or plugin.get('id')} ({plugin.get('state')})"
        for plugin in installed
    )
    if not installed:
        lines.append("- 无")
    lines.extend(["", "## 异常与警告", ""])
    warnings = safe.get("warnings") or []
    lines.extend(f"- {warning}" for warning in warnings)
    if not warnings:
        lines.append("- 无")
    lines.extend(
        [
            "",
            "> 仅缓存记录只代表发现证据，不代表已经安装。",
            "",
        ]
    )
    return "\n".join(lines)
