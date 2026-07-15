from __future__ import annotations

import contextlib
import hashlib
import io
import importlib
import inspect
import json
import os
import queue
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))


def load_optional_module(name: str):
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError:
        return None


catalog_core = load_optional_module("catalog_core")
capability_catalog = load_optional_module("capability_catalog")


class CoreBehaviorTests(unittest.TestCase):
    def require_core(self):
        self.assertIsNotNone(
            catalog_core,
            "catalog_core.py is missing; the catalog core behavior is not implemented",
        )
        return catalog_core

    def test_endpoint_and_recursive_secret_sanitization(self):
        core = self.require_core()
        endpoint = "https://alice:pw@example.test:8443/rpc?token=hidden#fragment"

        self.assertEqual(
            core.sanitize_endpoint(endpoint),
            "https://example.test:8443/rpc",
        )

        fixture = {
            "apiToken": "fixture-token-value",
            "keywords": ["deploy", "部署"],
            "nested": [
                {
                    "Authorization": "Bearer fixture-auth-value",
                    "safe": "kept",
                }
            ],
        }
        sanitized = core.recursive_redact(fixture)
        serialized = json.dumps(sanitized, sort_keys=True)
        self.assertEqual(sanitized["apiToken"], "[REDACTED]")
        self.assertEqual(sanitized["keywords"], ["deploy", "部署"])
        self.assertEqual(sanitized["nested"][0]["safe"], "kept")
        self.assertNotIn("fixture-token-value", serialized)
        self.assertNotIn("fixture-auth-value", serialized)

        url_metadata = core.recursive_redact(
            {
                "repository": (
                    "https://fixture-user:fixture-password@example.test/project"
                    "?token=fixture-query-secret#fragment"
                )
            }
        )
        self.assertEqual(
            url_metadata["repository"],
            "https://example.test/project",
        )

    def test_fingerprint_is_deterministic_and_detects_changes(self):
        core = self.require_core()
        first = {"plugins": [{"id": "alpha", "enabled": True}], "mcp": []}
        reordered = {"mcp": [], "plugins": [{"enabled": True, "id": "alpha"}]}
        changed = {"plugins": [{"id": "alpha", "enabled": False}], "mcp": []}

        self.assertEqual(
            core.fingerprint_payload(first),
            core.fingerprint_payload(reordered),
        )
        self.assertNotEqual(
            core.fingerprint_payload(first),
            core.fingerprint_payload(changed),
        )

    def test_same_name_skills_use_distinct_namespaced_ids(self):
        core = self.require_core()
        first = core.stable_capability_id(
            "skill",
            "deploy",
            parent_plugin_id="plugin:one",
            origin="plugin",
        )
        second = core.stable_capability_id(
            "skill",
            "deploy",
            parent_plugin_id="plugin:two",
            origin="plugin",
        )

        self.assertNotEqual(first, second)
        self.assertTrue(first.startswith("skill:"))
        self.assertTrue(second.startswith("skill:"))

    def test_query_ranking_prefers_installed_then_local_then_available_then_cache(self):
        core = self.require_core()

        def row(identifier: str, state: str, origin: str, description: str):
            return {
                "id": identifier,
                "kind": "skill",
                "name": "deploy helper",
                "parent_plugin_id": None,
                "origin": origin,
                "state": state,
                "installed_version": None,
                "discovered_version": None,
                "description": description,
                "keywords": [],
                "default_prompts": [],
                "category": None,
                "capabilities": [],
                "repository": None,
                "license": None,
                "evidence_paths": [],
                "content_hash": None,
                "auth_status": None,
                "warnings": [],
                "evidence_confidence": "high",
                "last_checked_at": "2026-07-14T00:00:00Z",
            }

        candidates = [
            row("skill:cache", "cache_only", "cache", "部署工具"),
            row("skill:available", "available", "marketplace", "部署工具"),
            row("skill:local", "local", "local", "部署工具"),
            row("skill:installed", "installed_enabled", "plugin", "部署工具"),
        ]
        ranked = core.rank_capabilities(candidates, ["deploy", "部署"], limit=12)

        self.assertEqual(
            [item["id"] for item in ranked],
            ["skill:installed", "skill:local", "skill:available", "skill:cache"],
        )
        self.assertEqual(ranked[0]["match_reasons"], ["deploy", "部署"])
        self.assertTrue(all("score" in item for item in ranked))

    def test_json_and_markdown_renders_include_schema_status_without_secrets(self):
        core = self.require_core()
        catalog = {
            "schema_version": 1,
            "generated_at": "2026-07-14T00:00:00Z",
            "fingerprint": "abc123",
            "codex_cli": {
                "path": "/tmp/codex",
                "version": "codex 1.0",
                "api_key": "fixture-render-secret",
            },
            "source_health": {"plugin_list": "done"},
            "plugins": [
                {
                    "id": "plugin:alpha",
                    "raw_id": "alpha@fixture",
                    "name": "alpha",
                    "state": "installed_enabled",
                    "installed_version": "1.0.0",
                    "discovered_version": "1.0.0",
                    "description": "Alpha plugin description",
                    "evidence_paths": ["/tmp/plugin.json"],
                    "warnings": ["plugin warning"],
                }
            ],
            "capabilities": [
                {
                    "id": "skill:child",
                    "kind": "skill",
                    "name": "child",
                    "state": "installed_enabled",
                    "installed_version": "1.0.0",
                    "discovered_version": "1.1.0",
                    "parent_plugin_id": "plugin:alpha",
                    "description": "Child capability description",
                    "auth_status": "not_logged_in",
                    "evidence_paths": ["/tmp/child/SKILL.md"],
                    "warnings": ["child warning"],
                }
            ],
            "mcp_servers": [
                {
                    "name": "fixture-mcp",
                    "enabled": True,
                    "transport_type": "streamable_http",
                    "endpoint": "https://mcp.example.test/rpc",
                    "auth_status": "not_logged_in",
                }
            ],
            "warnings": ["one warning"],
            "counts": {
                "plugins": 1,
                "capabilities": 1,
                "mcp_servers": 1,
                "warnings": 1,
                "installed_enabled": 1,
                "installed_disabled": 0,
                "available": 0,
                "cache_only": 0,
            },
        }

        json_render = core.render_catalog_json(catalog)
        markdown_render = core.render_catalog_markdown(catalog)
        summary_render = core.render_compact_summary(
            catalog,
            Path("/tmp/workspace/catalog.md"),
        )

        self.assertEqual(json.loads(json_render)["schema_version"], 1)
        self.assertIn("# Codex 能力详细目录", markdown_render)
        self.assertIn("模式版本：1", markdown_render)
        self.assertIn("## 统计", markdown_render)
        self.assertIn("## 插件", markdown_render)
        self.assertIn("## 能力", markdown_render)
        self.assertIn("规范 ID", markdown_render)
        self.assertIn("父插件", markdown_render)
        self.assertIn("认证状态", markdown_render)
        self.assertIn("证据路径", markdown_render)
        self.assertIn("plugin:alpha", markdown_render)
        self.assertIn("skill:child", markdown_render)
        self.assertIn("/tmp/child/SKILL.md", markdown_render)
        self.assertIn("child warning", markdown_render)
        self.assertIn("installed_enabled", markdown_render)
        self.assertNotIn("# Codex Capability Catalog", markdown_render)
        self.assertIn("已安装且启用：1", summary_render)
        self.assertIn("已安装但停用：0", summary_render)
        self.assertIn("可安装：0", summary_render)
        self.assertIn("仅缓存：0", summary_render)
        self.assertIn("异常/警告：1", summary_render)
        self.assertIn("详细目录：", summary_render)
        self.assertIn("/tmp/workspace/catalog.md", summary_render)
        self.assertIn("one warning", summary_render)
        self.assertNotIn("Cache-only", summary_render)
        for rendered in (json_render, markdown_render, summary_render):
            self.assertNotIn("fixture-render-secret", rendered)

    def test_markdown_description_pipe_is_escaped_exactly_once(self):
        core = self.require_core()
        rendered = core.render_catalog_markdown(
            {
                "schema_version": 1,
                "generated_at": "2026-07-15T00:00:00Z",
                "fingerprint": "fixture",
                "counts": {"plugins": 1},
                "plugins": [
                    {
                        "id": "plugin:pipe",
                        "name": "pipe",
                        "state": "available",
                        "description": "a | b",
                    }
                ],
                "capabilities": [],
                "mcp_servers": [],
                "warnings": [],
            }
        )

        self.assertEqual(rendered.count(r"a \| b"), 1)
        self.assertNotIn(r"a \\| b", rendered)

    def test_query_text_uses_chinese_human_readable_labels(self):
        self.assertIsNotNone(capability_catalog)
        rendered = capability_catalog._render_query_text(
            {
                "count": 1,
                "candidates": [
                    {
                        "name": "deploy-helper",
                        "kind": "skill",
                        "state": "local",
                        "score": 100,
                        "description": "部署助手",
                        "evidence_path": "/tmp/deploy/SKILL.md",
                    }
                ],
            }
        )

        self.assertIn("候选能力：1", rendered)
        self.assertIn("分数=100", rendered)
        self.assertIn("证据：/tmp/deploy/SKILL.md", rendered)
        self.assertNotIn("Candidates", rendered)
        self.assertNotIn("Evidence", rendered)

    def test_query_uses_hard_state_tiers_and_deduplicates_repeated_terms(self):
        core = self.require_core()
        rich_terms = [f"rich{i}" for i in range(30)]

        def row(identifier, state, origin, description):
            return {
                "id": identifier,
                "kind": "skill",
                "name": "deploy helper",
                "parent_plugin_id": None,
                "origin": origin,
                "state": state,
                "installed_version": None,
                "discovered_version": None,
                "description": description,
                "keywords": [],
                "default_prompts": [],
                "category": None,
                "capabilities": [],
                "repository": None,
                "license": None,
                "evidence_paths": [],
                "content_hash": None,
                "auth_status": None,
                "warnings": [],
                "evidence_confidence": "high",
                "last_checked_at": "2026-07-14T00:00:00Z",
            }

        rich_description = "deploy 部署 " + " ".join(rich_terms)
        candidates = [
            row("skill:cache", "cache_only", "cache", rich_description),
            row("skill:unknown", "unknown", "unknown", rich_description),
            row("skill:available", "available", "marketplace", rich_description),
            row("skill:local", "local", "local", "deploy 部署"),
            row("skill:installed", "installed_enabled", "plugin", "deploy"),
        ]
        ranked = core.rank_capabilities(
            candidates,
            ["deploy", "部署", "部署", *rich_terms],
            limit=12,
        )

        self.assertEqual(
            [item["state"] for item in ranked],
            ["installed_enabled", "local", "available", "unknown", "cache_only"],
        )
        local_reasons = ranked[1]["match_reasons"]
        self.assertEqual(local_reasons, ["deploy", "部署"])
        self.assertEqual(len(ranked[-1]["match_reasons"]), len(set(ranked[-1]["match_reasons"])))

    def test_sentence_queries_split_cjk_and_english_and_find_video_and_ci_skills(self):
        core = self.require_core()
        self.assertTrue(
            hasattr(core, "search_capabilities"),
            "catalog_core.search_capabilities is required for sentence search",
        )

        def row(identifier, name, description, keywords, parent_plugin_id):
            return {
                "id": identifier,
                "kind": "skill",
                "name": name,
                "parent_plugin_id": parent_plugin_id,
                "origin": "plugin",
                "state": "installed_enabled",
                "description": description,
                "keywords": keywords,
                "default_prompts": [],
                "category": None,
                "capabilities": [],
                "evidence_paths": [],
                "auth_status": None,
                "warnings": [],
            }

        candidates = [
            row(
                "skill:chatcut-captions",
                "chatcut:talking-head-guide",
                "为视频添加字幕并导出成片; add subtitles and export video",
                ["视频", "字幕", "导出", "video", "subtitles", "export"],
                "plugin:chatcut",
            ),
            row(
                "skill:gh-fix-ci",
                "gh-fix-ci",
                "修复 GitHub CI 失败; fix GitHub CI failures",
                ["修复", "github", "ci", "fix"],
                "plugin:github",
            ),
        ]

        expectations = {
            "视频加字幕并导出": "skill:chatcut-captions",
            "add subtitles and export video": "skill:chatcut-captions",
            "修复 GitHub CI": "skill:gh-fix-ci",
            "fix GitHub CI": "skill:gh-fix-ci",
        }
        for phrase, expected_id in expectations.items():
            with self.subTest(phrase=phrase):
                result = core.search_capabilities(candidates, [phrase], limit=5)
                self.assertTrue(result["items"])
                self.assertEqual(result["items"][0]["id"], expected_id)
                self.assertFalse(result["items"][0]["fallback_used"])
                self.assertFalse(result["items"][0]["weak_match"])

    def test_exact_available_outranks_weak_local_with_separate_relevance_and_readiness(self):
        core = self.require_core()
        self.assertTrue(hasattr(core, "search_capabilities"))
        common = {
            "kind": "skill",
            "parent_plugin_id": None,
            "installed_version": None,
            "discovered_version": None,
            "keywords": [],
            "default_prompts": [],
            "category": None,
            "capabilities": [],
            "evidence_paths": [],
            "auth_status": None,
            "warnings": [],
        }
        candidates = [
            {
                **common,
                "id": "skill:weak-local",
                "name": "local-ci-notes",
                "origin": "local",
                "state": "local",
                "description": "Notes that mention gh-fix-ci once.",
            },
            {
                **common,
                "id": "skill:exact-available",
                "name": "gh-fix-ci",
                "origin": "marketplace",
                "state": "available",
                "description": "Fix GitHub CI failures.",
            },
        ]

        result = core.search_capabilities(candidates, ["gh-fix-ci"], limit=5, explain=True)

        exact, weak = result["items"]
        self.assertEqual(exact["id"], "skill:exact-available")
        self.assertTrue(exact["exact_match"])
        self.assertFalse(weak["exact_match"])
        self.assertGreater(exact["relevance_score"], weak["relevance_score"])
        self.assertGreater(exact["readiness_tier"], weak["readiness_tier"])
        for item in result["items"]:
            self.assertIn("score", item)
            self.assertIn("match_reasons", item)
            self.assertIn("match_details", item)

    def test_fuzzy_name_fallback_is_bounded_and_marked_weak(self):
        core = self.require_core()
        self.assertTrue(hasattr(core, "search_capabilities"))
        candidates = [
            {
                "id": "skill:gh-fix-ci",
                "kind": "skill",
                "name": "gh-fix-ci",
                "parent_plugin_id": "plugin:github",
                "origin": "plugin",
                "state": "installed_enabled",
                "description": "Fix CI failures",
                "keywords": [],
                "default_prompts": [],
                "category": None,
                "capabilities": [],
            },
            {
                "id": "skill:invoice",
                "kind": "skill",
                "name": "invoice-pdf-to-excel",
                "parent_plugin_id": None,
                "origin": "local",
                "state": "local",
                "description": "Extract invoice tables",
                "keywords": [],
                "default_prompts": [],
                "category": None,
                "capabilities": [],
            },
        ]

        result = core.search_capabilities(candidates, ["gh-fx-ci"], limit=5)
        self.assertTrue(result["fallback_used"])
        self.assertEqual([item["id"] for item in result["items"]], ["skill:gh-fix-ci"])
        self.assertTrue(result["items"][0]["fallback_used"])
        self.assertTrue(result["items"][0]["weak_match"])
        self.assertFalse(result["items"][0]["exact_match"])

        unrelated = core.search_capabilities(candidates, ["totally-unrelated-zzzzz"], limit=5)
        self.assertEqual(unrelated["items"], [])


class ParsingAndCollectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.fixture_root = Path(self.temporary_directory.name)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def require_core_callable(self, name: str):
        self.assertIsNotNone(catalog_core)
        self.assertTrue(
            hasattr(catalog_core, name),
            f"catalog_core.{name} is not implemented",
        )
        return getattr(catalog_core, name)

    def require_catalog_module(self):
        self.assertIsNotNone(
            capability_catalog,
            "capability_catalog.py is missing; collection is not implemented",
        )
        return capability_catalog

    def write_text(self, relative_path: str, content: str) -> Path:
        path = self.fixture_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, relative_path: str, value) -> Path:
        return self.write_text(
            relative_path,
            json.dumps(value, ensure_ascii=False, indent=2),
        )

    def test_malformed_manifest_and_frontmatter_lower_confidence_without_crashing(self):
        parse_skill = self.require_core_callable("parse_skill_frontmatter")
        parse_manifest = self.require_core_callable("parse_plugin_manifest")
        skill_path = self.write_text(
            "malformed-skill/SKILL.md",
            "---\nname: malformed\nthis line has no separator\n---\nbody ignored\n",
        )
        manifest_path = self.write_text(
            "malformed-plugin/.codex-plugin/plugin.json",
            "{ definitely not json }",
        )

        skill = parse_skill(skill_path)
        manifest = parse_manifest(manifest_path)

        self.assertEqual(skill["evidence_confidence"], "low")
        self.assertTrue(skill["warnings"])
        self.assertEqual(skill["evidence_path"], str(skill_path.resolve()))
        self.assertEqual(len(skill["content_hash"]), 64)
        self.assertEqual(manifest["evidence_confidence"], "low")
        self.assertTrue(manifest["warnings"])
        self.assertEqual(manifest["data"], {})

    def test_valid_yaml_block_indicator_and_nested_metadata_do_not_create_parser_warnings(self):
        parse_skill = self.require_core_callable("parse_skill_frontmatter")
        skill_path = self.write_text(
            "valid-yaml/SKILL.md",
            """---
name: valid-yaml
description: >-
  Folded description line one
  and line two.
metadata:
  priority: high
  references:
    - https://docs.example.test/reference
---
body ignored
""",
        )

        skill = parse_skill(skill_path)

        self.assertEqual(
            skill["description"],
            "Folded description line one and line two.",
        )
        self.assertEqual(skill["warnings"], [])
        self.assertEqual(skill["evidence_confidence"], "high")

        continued_path = self.write_text(
            "valid-continuation/SKILL.md",
            """---
name: valid-continuation
description: Plain scalar line one
  and line two.
---
""",
        )
        continued = parse_skill(continued_path)
        self.assertEqual(
            continued["description"],
            "Plain scalar line one and line two.",
        )
        self.assertEqual(continued["warnings"], [])
        self.assertEqual(continued["evidence_confidence"], "high")

    def test_yaml_unquoted_inline_comment_is_removed_but_quoted_hash_is_preserved(self):
        parse_skill = self.require_core_callable("parse_skill_frontmatter")
        unquoted_path = self.write_text(
            "inline-comment/SKILL.md",
            """---
name: inline-comment
description: Inline comment fixture
version: 3.1.0 # x-release-please-version
---
""",
        )
        quoted_path = self.write_text(
            "quoted-hash/SKILL.md",
            """---
name: quoted-hash
description: Quoted hash fixture
version: "3.1.0 # keep-this"
---
""",
        )

        unquoted = parse_skill(unquoted_path)
        quoted = parse_skill(quoted_path)

        self.assertEqual(unquoted["version"], "3.1.0")
        self.assertEqual(quoted["version"], "3.1.0 # keep-this")

    def test_cli_truth_classifies_installed_available_and_cache_only(self):
        module = self.require_catalog_module()
        codex_home = self.fixture_root / "codex-home"
        agents_home = self.fixture_root / "agents-home"
        cache_root = self.fixture_root / "cache"
        installed_root = self.fixture_root / "installed-alpha"

        self.write_json(
            "installed-alpha/.codex-plugin/plugin.json",
            {
                "id": "alpha",
                "name": "Alpha",
                "version": "2.0.0",
                "description": "Installed fixture plugin",
                "skills": ["skills/shared/SKILL.md"],
                "apps": [{"name": "shared", "path": "apps/shared.json"}],
                "mcp": [{"name": "shared", "path": "mcp/shared.json"}],
            },
        )
        self.write_text(
            "installed-alpha/skills/shared/SKILL.md",
            "---\nname: shared\ndescription: Shared fixture skill\n---\nignored body\n",
        )
        self.write_json(
            "installed-alpha/apps/shared.json",
            {
                "name": "shared",
                "description": "Fixture app",
                "client_secret": "fixture-app-secret",
            },
        )
        self.write_json(
            "installed-alpha/mcp/shared.json",
            {"name": "shared", "description": "Fixture MCP resource"},
        )
        self.write_text(
            "codex-home/skills/local-helper/SKILL.md",
            "---\nname: local-helper\ndescription: Local helper\n---\n",
        )
        self.write_text(
            "codex-home/skills/.system/system-helper/SKILL.md",
            "---\nname: system-helper\ndescription: System helper\n---\n",
        )
        self.write_text(
            "agents-home/skills/agent-helper/SKILL.md",
            "---\nname: agent-helper\ndescription: Agent helper\n---\n",
        )
        self.write_json(
            "cache/market/alpha/9.0.0/.codex-plugin/plugin.json",
            {"id": "alpha", "name": "Alpha", "version": "9.0.0"},
        )
        self.write_json(
            "cache/market/beta/4.0.0/.codex-plugin/plugin.json",
            {"id": "beta", "name": "Beta", "version": "4.0.0"},
        )
        self.write_json(
            "cache/market/ghost/1.0.0/.codex-plugin/plugin.json",
            {"id": "ghost", "name": "Ghost", "version": "1.0.0"},
        )
        self.write_json(
            "cache/market/ghost/2.0.0/.codex-plugin/plugin.json",
            {"id": "ghost", "name": "Ghost", "version": "2.0.0"},
        )

        plugin_cli_data = {
            "plugins": [
                {
                    "id": "alpha",
                    "name": "Alpha",
                    "installed": True,
                    "enabled": True,
                    "installed_version": "1.0.0",
                    "path": str(installed_root),
                },
                {
                    "id": "beta",
                    "name": "Beta",
                    "installed": False,
                    "available": True,
                    "version": "4.0.0",
                },
            ]
        }
        catalog = module.build_catalog_from_sources(
            plugin_cli_data=plugin_cli_data,
            marketplace_data={"marketplaces": [{"name": "market"}]},
            mcp_data={"servers": []},
            codex_home=codex_home,
            agents_home=agents_home,
            cache_root=cache_root,
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        by_name = {plugin["name"].casefold(): plugin for plugin in catalog["plugins"]}
        self.assertEqual(by_name["alpha"]["state"], "installed_enabled")
        self.assertEqual(by_name["alpha"]["installed_version"], "1.0.0")
        self.assertEqual(by_name["alpha"]["discovered_version"], "2.0.0")
        self.assertTrue(any("version mismatch" in item for item in by_name["alpha"]["warnings"]))
        self.assertEqual(by_name["beta"]["state"], "available")
        self.assertEqual(by_name["ghost"]["state"], "cache_only")
        self.assertEqual(by_name["ghost"]["discovered_version"], "2.0.0")
        self.assertEqual(
            [plugin["name"].casefold() for plugin in catalog["plugins"]].count("ghost"),
            1,
        )
        self.assertFalse(
            any(
                plugin["name"].casefold() == "alpha" and plugin["state"] == "cache_only"
                for plugin in catalog["plugins"]
            )
        )

        shared = [item for item in catalog["capabilities"] if item["name"] == "shared"]
        self.assertEqual({item["kind"] for item in shared}, {"skill", "app", "mcp"})
        self.assertEqual(len({item["id"] for item in shared}), 3)
        states = {item["name"]: item["state"] for item in catalog["capabilities"]}
        self.assertEqual(states["local-helper"], "local")
        self.assertEqual(states["system-helper"], "system")
        self.assertEqual(states["agent-helper"], "local")
        self.assertNotIn("fixture-app-secret", json.dumps(catalog, ensure_ascii=False))

    def test_live_mcp_records_persist_only_sanitized_allowed_fields(self):
        module = self.require_catalog_module()
        catalog = module.build_catalog_from_sources(
            plugin_cli_data={"plugins": []},
            marketplace_data={"marketplaces": []},
            mcp_data={
                "servers": [
                    {
                        "name": "private-server",
                        "enabled": True,
                        "transport": "http",
                        "url": "https://user:pass@mcp.example.test/rpc?token=fixture-query-secret#x",
                        "headers": {"Authorization": "Bearer fixture-header-secret"},
                        "env": {"API_KEY": "fixture-env-secret"},
                        "auth_status": "configured",
                    }
                ]
            },
            codex_home=self.fixture_root / "empty-codex-home",
            agents_home=self.fixture_root / "empty-agents-home",
            cache_root=self.fixture_root / "empty-cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        self.assertEqual(len(catalog["mcp_servers"]), 1)
        server = catalog["mcp_servers"][0]
        self.assertEqual(
            set(server),
            {"name", "enabled", "transport_type", "endpoint", "auth_status"},
        )
        self.assertEqual(server["endpoint"], "https://mcp.example.test/rpc")
        serialized = json.dumps(catalog, ensure_ascii=False)
        self.assertNotIn("fixture-query-secret", serialized)
        self.assertNotIn("fixture-header-secret", serialized)
        self.assertNotIn("fixture-env-secret", serialized)

    def test_partial_plugin_truth_never_creates_cache_only_classifications(self):
        module = self.require_catalog_module()
        self.write_json(
            "cache/market/ghost/1.0.0/.codex-plugin/plugin.json",
            {"id": "ghost", "name": "Ghost", "version": "1.0.0"},
        )
        self.assertIn(
            "source_health",
            inspect.signature(module.build_catalog_from_sources).parameters,
            "collector must receive authoritative source health",
        )

        catalog = module.build_catalog_from_sources(
            plugin_cli_data={},
            marketplace_data={},
            mcp_data={},
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
            source_health={
                "plugin_list": "partial",
                "marketplace_list": "done",
                "mcp_list": "done",
                "filesystem": "done",
            },
        )

        self.assertEqual(catalog["plugins"], [])
        self.assertEqual(catalog["counts"]["cache_only"], 0)
        self.assertTrue(
            any("plugin list" in warning.lower() for warning in catalog["warnings"])
        )

    def test_manifest_references_cannot_escape_plugin_root(self):
        module = self.require_catalog_module()
        plugin_root = self.fixture_root / "installed-alpha"
        outside_skill = self.write_text(
            "outside-skill/SKILL.md",
            "---\nname: outside-skill\ndescription: fixture-outside-skill-secret\n---\n",
        )
        self.write_json(
            "outside-app.json",
            {"name": "outside-app", "description": "fixture-outside-app-secret"},
        )
        outside_mcp = self.write_json(
            "outside-mcp.json",
            {"name": "outside-mcp", "description": "fixture-outside-mcp-secret"},
        )
        plugin_root.mkdir(parents=True, exist_ok=True)
        (plugin_root / "mcp-link.json").symlink_to(outside_mcp)
        self.write_json(
            "installed-alpha/.codex-plugin/plugin.json",
            {
                "id": "alpha",
                "name": "Alpha",
                "version": "1.0.0",
                "skills": [{"name": "escaped-skill", "path": str(outside_skill)}],
                "apps": [{"name": "escaped-app", "path": "../outside-app.json"}],
                "mcp": [{"name": "escaped-mcp", "path": "mcp-link.json"}],
            },
        )

        catalog = module.build_catalog_from_sources(
            plugin_cli_data={
                "plugins": [
                    {
                        "id": "alpha",
                        "name": "Alpha",
                        "installed": True,
                        "enabled": True,
                        "installed_version": "1.0.0",
                        "path": str(plugin_root),
                    }
                ]
            },
            marketplace_data={},
            mcp_data={},
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        referenced = [item for item in catalog["capabilities"] if item["kind"] != "plugin"]
        self.assertEqual({item["kind"] for item in referenced}, {"skill", "app", "mcp"})
        for item in referenced:
            self.assertEqual(item["evidence_confidence"], "low")
            self.assertEqual(item["evidence_paths"], [])
            self.assertTrue(any("rejected" in warning for warning in item["warnings"]))
        serialized = json.dumps(catalog, ensure_ascii=False)
        self.assertNotIn("fixture-outside-skill-secret", serialized)
        self.assertNotIn("fixture-outside-app-secret", serialized)
        self.assertNotIn("fixture-outside-mcp-secret", serialized)

    def test_plugin_ids_stay_stable_across_lifecycle_and_parent_links_resolve(self):
        module = self.require_catalog_module()
        plugin_id = "alpha-id"
        plugin_name = "Alpha Display"
        manifest = {
            "id": plugin_id,
            "name": plugin_name,
            "version": "1.0.0",
            "skills": ["skills/child/SKILL.md"],
        }
        self.write_json(
            "cache/market/alpha-id/1.0.0/.codex-plugin/plugin.json",
            manifest,
        )
        self.write_text(
            "cache/market/alpha-id/1.0.0/skills/child/SKILL.md",
            "---\nname: child\ndescription: Child skill\n---\n",
        )
        installed_root = self.fixture_root / "installed-alpha"
        self.write_json("installed-alpha/.codex-plugin/plugin.json", manifest)
        self.write_text(
            "installed-alpha/skills/child/SKILL.md",
            "---\nname: child\ndescription: Child skill\n---\n",
        )

        def build(plugin_cli_data):
            return module.build_catalog_from_sources(
                plugin_cli_data=plugin_cli_data,
                marketplace_data={},
                mcp_data={},
                codex_home=self.fixture_root / "codex-home",
                agents_home=self.fixture_root / "agents-home",
                cache_root=self.fixture_root / "cache",
                codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
                checked_at="2026-07-14T00:00:00Z",
            )

        catalogs = [
            build({"plugins": []}),
            build(
                {
                    "plugins": [
                        {
                            "id": plugin_id,
                            "name": plugin_name,
                            "available": True,
                            "version": "1.0.0",
                        }
                    ]
                }
            ),
            build(
                {
                    "plugins": [
                        {
                            "id": plugin_id,
                            "name": plugin_name,
                            "installed": True,
                            "enabled": True,
                            "installed_version": "1.0.0",
                            "path": str(installed_root),
                        }
                    ]
                }
            ),
        ]

        lifecycle_ids = []
        for catalog in catalogs:
            facts_id = catalog["plugins"][0]["id"]
            plugin_capabilities = [
                item for item in catalog["capabilities"] if item["kind"] == "plugin"
            ]
            child_capabilities = [
                item for item in catalog["capabilities"] if item["kind"] == "skill"
            ]
            self.assertEqual(plugin_capabilities[0]["id"], facts_id)
            self.assertTrue(child_capabilities)
            self.assertTrue(
                all(item["parent_plugin_id"] == facts_id for item in child_capabilities)
            )
            lifecycle_ids.append(facts_id)
        self.assertEqual(len(set(lifecycle_ids)), 1)

    def test_final_source_warnings_are_persisted_and_change_fingerprint(self):
        module = self.require_catalog_module()
        self.assertIn(
            "source_warnings",
            inspect.signature(module.build_catalog_from_sources).parameters,
            "final collector warnings must be supplied before fingerprinting",
        )

        def build(warning):
            return module.build_catalog_from_sources(
                plugin_cli_data={"plugins": []},
                marketplace_data={},
                mcp_data={},
                codex_home=self.fixture_root / "codex-home",
                agents_home=self.fixture_root / "agents-home",
                cache_root=self.fixture_root / "cache",
                codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
                checked_at="2026-07-14T00:00:00Z",
                source_warnings=[warning],
            )

        first = build("first source warning")
        second = build("second source warning")
        self.assertIn("first source warning", first["warnings"])
        self.assertIn("second source warning", second["warnings"])
        self.assertNotEqual(first["fingerprint"], second["fingerprint"])

    def test_fingerprint_ignores_authoritative_source_list_permutations(self):
        module = self.require_catalog_module()
        installed = [
            {
                "pluginId": "alpha@fixture",
                "name": "alpha",
                "installed": True,
                "enabled": True,
                "version": "1.0.0",
            },
            {
                "pluginId": "beta@fixture",
                "name": "beta",
                "installed": True,
                "enabled": False,
                "version": "2.0.0",
            },
        ]
        available = [
            {
                "pluginId": "gamma@market-a",
                "name": "gamma",
                "installed": False,
                "version": "3.0.0",
            },
            {
                "pluginId": "delta@market-b",
                "name": "delta",
                "installed": False,
                "version": "4.0.0",
            },
        ]
        marketplaces = [
            {"name": "market-a", "root": "/fixture/market-a"},
            {"name": "market-b", "root": "/fixture/market-b"},
        ]
        mcp_entries = [
            {
                "name": "first-mcp",
                "enabled": True,
                "auth_status": "unsupported",
                "transport": {"type": "stdio", "command": "fixture-first"},
            },
            {
                "name": "second-mcp",
                "enabled": True,
                "auth_status": "not_logged_in",
                "transport": {
                    "type": "streamable_http",
                    "url": "https://mcp.example.test/rpc",
                },
            },
        ]

        def build(reverse: bool):
            ordered = lambda items: list(reversed(items)) if reverse else list(items)
            return module.build_catalog_from_sources(
                plugin_cli_data={
                    "installed": ordered(installed),
                    "available": ordered(available),
                },
                marketplace_data={"marketplaces": ordered(marketplaces)},
                mcp_data=ordered(mcp_entries),
                codex_home=self.fixture_root / "codex-home",
                agents_home=self.fixture_root / "agents-home",
                cache_root=self.fixture_root / "cache",
                codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
                checked_at="2026-07-15T00:00:00Z",
            )

        first = build(False)
        permuted = build(True)

        self.assertNotEqual(
            [item["name"] for item in first["mcp_servers"]],
            [item["name"] for item in permuted["mcp_servers"]],
            "catalog display order should continue to reflect the live MCP input",
        )
        self.assertEqual(first["fingerprint"], permuted["fingerprint"])

    def test_child_skill_frontmatter_version_is_not_compared_with_plugin_version(self):
        module = self.require_catalog_module()
        plugin_root = self.fixture_root / "installed-alpha"
        self.write_json(
            "installed-alpha/.codex-plugin/plugin.json",
            {
                "id": "alpha",
                "name": "Alpha",
                "version": "1.0.0",
                "skills": ["skills/child/SKILL.md"],
            },
        )
        self.write_text(
            "installed-alpha/skills/child/SKILL.md",
            "---\nname: child\ndescription: Child skill\nversion: 2.0.0\n---\n",
        )

        catalog = module.build_catalog_from_sources(
            plugin_cli_data={
                "plugins": [
                    {
                        "id": "alpha",
                        "name": "Alpha",
                        "installed": True,
                        "enabled": True,
                        "installed_version": "1.0.0",
                        "path": str(plugin_root),
                    }
                ]
            },
            marketplace_data={},
            mcp_data={},
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        child = next(item for item in catalog["capabilities"] if item["kind"] == "skill")
        self.assertEqual(child["installed_version"], "1.0.0")
        self.assertEqual(child["discovered_version"], "1.0.0")
        expected = "version mismatch: installed 1.0.0, discovered 2.0.0"
        self.assertNotIn(expected, child["warnings"])
        self.assertNotIn(expected, catalog["warnings"])

    def test_camel_case_plugin_identity_uses_nested_source_and_preserves_marketplace(self):
        module = self.require_catalog_module()
        installed_root = self.fixture_root / "installed-tool"
        disabled_root = self.fixture_root / "disabled-tool"
        available_root = self.fixture_root / "available-tool"
        for relative, name, version in (
            ("installed-tool", "Same Name", "1.0.0"),
            ("disabled-tool", "Disabled", "2.0.0"),
            ("available-tool", "Same Name", "3.0.0"),
        ):
            self.write_json(
                f"{relative}/.codex-plugin/plugin.json",
                {
                    "name": name,
                    "version": version,
                    "description": f"manifest-{relative}",
                },
            )
        self.write_json(
            "cache/market-a/tool/0.9.0/.codex-plugin/plugin.json",
            {"name": "tool", "version": "0.9.0"},
        )
        self.write_json(
            "cache/market-c/tool/4.0.0/.codex-plugin/plugin.json",
            {"name": "tool", "version": "4.0.0"},
        )

        catalog = module.build_catalog_from_sources(
            plugin_cli_data={
                "installed": [
                    {
                        "pluginId": "tool@market-a",
                        "name": "Same Name",
                        "installed": True,
                        "enabled": True,
                        "version": "1.0.0",
                        "source": {"path": str(installed_root)},
                    },
                    {
                        "pluginId": "disabled@market-a",
                        "name": "Disabled",
                        "installed": True,
                        "enabled": False,
                        "version": "2.0.0",
                        "source": {"path": str(disabled_root)},
                    },
                ],
                "available": [
                    {
                        "pluginId": "tool@market-b",
                        "name": "Same Name",
                        "installed": False,
                        "enabled": False,
                        "version": "3.0.0",
                        "source": {"path": str(available_root)},
                    }
                ],
            },
            marketplace_data={
                "marketplaces": [
                    {"name": "market-a"},
                    {"name": "market-b"},
                    {"name": "market-c"},
                ]
            },
            mcp_data=[],
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        state_sets = {
            state: {
                item["raw_id"] for item in catalog["plugins"] if item["state"] == state
            }
            for state in (
                "installed_enabled",
                "installed_disabled",
                "available",
                "cache_only",
            )
        }
        self.assertEqual(state_sets["installed_enabled"], {"tool@market-a"})
        self.assertEqual(state_sets["installed_disabled"], {"disabled@market-a"})
        self.assertEqual(state_sets["available"], {"tool@market-b"})
        self.assertEqual(state_sets["cache_only"], {"tool@market-c"})
        self.assertEqual(catalog["counts"]["installed_enabled"], 1)
        self.assertEqual(catalog["counts"]["installed_disabled"], 1)
        self.assertEqual(catalog["counts"]["available"], 1)
        self.assertEqual(catalog["counts"]["cache_only"], 1)
        by_raw_id = {item["raw_id"]: item for item in catalog["plugins"]}
        self.assertEqual(
            by_raw_id["tool@market-a"]["manifest_path"],
            str((installed_root / ".codex-plugin/plugin.json").resolve()),
        )
        self.assertEqual(
            by_raw_id["tool@market-b"]["manifest_path"],
            str((available_root / ".codex-plugin/plugin.json").resolve()),
        )
        self.assertEqual(by_raw_id["tool@market-a"]["description"], "manifest-installed-tool")
        self.assertEqual(by_raw_id["tool@market-b"]["description"], "manifest-available-tool")

    def test_skill_directory_reference_expands_child_skill_files_without_phantom_warning(self):
        module = self.require_catalog_module()
        plugin_root = self.fixture_root / "collection-plugin"
        self.write_json(
            "collection-plugin/.codex-plugin/plugin.json",
            {
                "name": "collection-plugin",
                "version": "1.0.0",
                "skills": "./skills/",
            },
        )
        self.write_text(
            "collection-plugin/skills/alpha/SKILL.md",
            "---\nname: alpha\ndescription: Alpha child\n---\n",
        )
        self.write_text(
            "collection-plugin/skills/group/beta/SKILL.md",
            "---\nname: beta\ndescription: Nested beta child\n---\n",
        )
        outside = self.write_text(
            "outside-secret/SKILL.md",
            "---\nname: escaped\ndescription: fixture-outside-collection-secret\n---\n",
        ).parent
        (plugin_root / "skills" / "escaped-link").symlink_to(outside, target_is_directory=True)

        catalog = module.build_catalog_from_sources(
            plugin_cli_data={
                "installed": [
                    {
                        "pluginId": "collection-plugin@fixture",
                        "name": "collection-plugin",
                        "installed": True,
                        "enabled": True,
                        "version": "1.0.0",
                        "source": {"path": str(plugin_root)},
                    }
                ],
                "available": [],
            },
            marketplace_data={},
            mcp_data=[],
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        skills = [item for item in catalog["capabilities"] if item["kind"] == "skill"]
        self.assertEqual({item["name"] for item in skills}, {"alpha", "beta"})
        self.assertFalse(
            any("FileNotFoundError" in warning for item in skills for warning in item["warnings"])
        )
        serialized = json.dumps(catalog, ensure_ascii=False)
        self.assertNotIn("fixture-outside-collection-secret", serialized)

    def test_wrapped_app_and_mcp_resource_maps_expand_to_distinct_sanitized_rows(self):
        module = self.require_catalog_module()
        plugin_root = self.fixture_root / "resource-plugin"
        self.write_json(
            "resource-plugin/.codex-plugin/plugin.json",
            {
                "name": "resource-plugin",
                "version": "1.0.0",
                "repository": (
                    "https://fixture-user:fixture-password@example.test/repository"
                    "?token=fixture-plugin-query-secret#fragment"
                ),
                "apps": "./.app.json",
                "mcpServers": "./.mcp.json",
            },
        )
        self.write_json(
            "resource-plugin/.app.json",
            {
                "apps": {
                    "first-app": {
                        "id": "opaque-connector-one",
                        "description": "First app",
                        "repository": (
                            "https://fixture-user:fixture-password@app.example.test/path"
                            "?token=fixture-app-query-secret#fragment"
                        ),
                        "client_secret": "fixture-app-secret",
                    },
                    "second-app": {"id": "opaque-connector-two"},
                }
            },
        )
        self.write_json(
            "resource-plugin/.mcp.json",
            {
                "mcpServers": {
                    "first-mcp": {
                        "command": "fixture-command",
                        "env": {"API_TOKEN": "fixture-mcp-env-secret"},
                    },
                    "second-mcp": {
                        "url": (
                            "https://fixture-user:fixture-password@mcp.example.test/rpc"
                            "?token=fixture-mcp-query-secret#fragment"
                        ),
                        "headers": {"Authorization": "fixture-mcp-header-secret"},
                    },
                }
            },
        )

        catalog = module.build_catalog_from_sources(
            plugin_cli_data={
                "installed": [
                    {
                        "pluginId": "resource-plugin@fixture",
                        "name": "resource-plugin",
                        "installed": True,
                        "enabled": True,
                        "version": "1.0.0",
                        "source": {"path": str(plugin_root)},
                    }
                ],
                "available": [],
            },
            marketplace_data={},
            mcp_data=[],
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        apps = [item for item in catalog["capabilities"] if item["kind"] == "app"]
        mcps = [item for item in catalog["capabilities"] if item["kind"] == "mcp"]
        self.assertEqual({item["name"] for item in apps}, {"first-app", "second-app"})
        self.assertEqual({item["name"] for item in mcps}, {"first-mcp", "second-mcp"})
        self.assertEqual(len({item["id"] for item in apps}), 2)
        self.assertEqual(len({item["id"] for item in mcps}), 2)
        serialized = json.dumps(catalog, ensure_ascii=False)
        for secret in (
            "fixture-plugin-query-secret",
            "fixture-app-query-secret",
            "fixture-app-secret",
            "fixture-mcp-env-secret",
            "fixture-mcp-query-secret",
            "fixture-mcp-header-secret",
            "fixture-user",
            "fixture-password",
        ):
            self.assertNotIn(secret, serialized)
        self.assertIn("https://example.test/repository", serialized)
        self.assertIn("https://app.example.test/path", serialized)

    def test_nested_live_mcp_transport_never_serializes_config_and_preserves_auth_truth(self):
        module = self.require_catalog_module()
        first = {
            "name": "same-name",
            "enabled": True,
            "auth_status": "not_logged_in",
            "transport": {
                "type": "streamable_http",
                "url": (
                    "https://fixture-user:fixture-password@mcp.example.test/rpc"
                    "?token=fixture-live-query-secret#fragment"
                ),
                "http_headers": {"Authorization": "fixture-live-header-secret"},
                "env_http_headers": {"X-Key": "FIXTURE_SECRET_ENV_NAME"},
            },
        }
        distinct_same_name = {
            "name": "same-name",
            "enabled": True,
            "auth_status": "unsupported",
            "transport": {
                "type": "stdio",
                "command": "fixture-secret-command",
                "args": ["fixture-secret-arg"],
                "env": {"TOKEN": "fixture-live-env-secret"},
            },
        }
        catalog = module.build_catalog_from_sources(
            plugin_cli_data={"installed": [], "available": []},
            marketplace_data={},
            mcp_data=[first, dict(first), distinct_same_name],
            codex_home=self.fixture_root / "codex-home",
            agents_home=self.fixture_root / "agents-home",
            cache_root=self.fixture_root / "cache",
            codex_cli={"path": "/fixture/codex", "version": "codex 1.0"},
            checked_at="2026-07-14T00:00:00Z",
        )

        self.assertEqual(len(catalog["mcp_servers"]), 2)
        by_transport = {item["transport_type"]: item for item in catalog["mcp_servers"]}
        self.assertEqual(set(by_transport), {"streamable_http", "stdio"})
        self.assertEqual(
            by_transport["streamable_http"]["endpoint"],
            "https://mcp.example.test/rpc",
        )
        self.assertEqual(by_transport["streamable_http"]["auth_status"], "not_logged_in")
        live_capabilities = [
            item
            for item in catalog["capabilities"]
            if item["kind"] == "mcp" and item["origin"] == "mcp"
        ]
        self.assertEqual(len(live_capabilities), 2)
        self.assertEqual(len({item["id"] for item in live_capabilities}), 2)
        not_logged_in = next(
            item for item in live_capabilities if item["auth_status"] == "not_logged_in"
        )
        self.assertTrue(any("not_logged_in" in warning for warning in not_logged_in["warnings"]))
        serialized = json.dumps(catalog, ensure_ascii=False)
        for secret in (
            "fixture-live-query-secret",
            "fixture-live-header-secret",
            "FIXTURE_SECRET_ENV_NAME",
            "fixture-secret-command",
            "fixture-secret-arg",
            "fixture-live-env-secret",
            "fixture-user",
            "fixture-password",
        ):
            self.assertNotIn(secret, serialized)


class CliDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.fixture_root = Path(self.temporary_directory.name)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def require_callable(self, name: str):
        self.assertIsNotNone(capability_catalog)
        self.assertTrue(
            hasattr(capability_catalog, name),
            f"capability_catalog.{name} is not implemented",
        )
        return getattr(capability_catalog, name)

    def executable(self, name: str) -> Path:
        path = self.fixture_root / name
        path.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        path.chmod(0o755)
        return path

    def test_broken_path_cli_falls_back_to_chatgpt_app_candidate(self):
        discover = self.require_callable("discover_codex_cli")
        broken_path_cli = self.executable("path-codex")
        chatgpt_cli = self.executable("chatgpt-codex")
        codex_app_cli = self.executable("codex-app-codex")
        attempts = []

        def fake_runner(command, **kwargs):
            attempts.append((command, kwargs))
            if Path(command[0]) == broken_path_cli:
                return SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr="fixture-version-stderr-secret",
                )
            return SimpleNamespace(returncode=0, stdout="codex 9.9.9\n", stderr="")

        discovered = discover(
            env={},
            which_func=lambda _: str(broken_path_cli),
            runner=fake_runner,
            app_candidates=(chatgpt_cli, codex_app_cli),
        )

        self.assertEqual(discovered["path"], str(chatgpt_cli))
        self.assertEqual(discovered["version"], "codex 9.9.9")
        self.assertEqual([Path(item[0][0]) for item in attempts], [broken_path_cli, chatgpt_cli])
        self.assertTrue(all(item[1]["timeout"] == 10 for item in attempts))
        self.assertNotIn("fixture-version-stderr-secret", json.dumps(discovered))

    def test_live_collectors_run_required_json_commands_with_ten_second_timeouts(self):
        collect = self.require_callable("collect_live_sources")
        cli_path = self.executable("codex")
        calls = []
        outputs = {
            ("plugin", "list", "--available", "--json"): {"plugins": []},
            ("plugin", "marketplace", "list", "--json"): {"marketplaces": []},
            ("mcp", "list", "--json"): {"servers": []},
        }

        def fake_runner(command, **kwargs):
            calls.append((command, kwargs))
            payload = outputs[tuple(command[1:])]
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(payload),
                stderr="",
            )

        collected = collect(cli_path, runner=fake_runner)

        self.assertEqual(
            [tuple(item[0][1:]) for item in calls],
            list(outputs),
        )
        self.assertTrue(all(item[1]["timeout"] == 10 for item in calls))
        self.assertEqual(collected["source_health"], {
            "plugin_list": "done",
            "marketplace_list": "done",
            "mcp_list": "done",
        })
        self.assertEqual(collected["outcome"], "done")
        self.assertEqual(collected["warnings"], [])

    def test_live_collectors_continue_after_failure_and_do_not_persist_stderr(self):
        collect = self.require_callable("collect_live_sources")
        cli_path = self.executable("codex")
        calls = []

        def fake_runner(command, **kwargs):
            calls.append(command)
            if command[1:3] == ["plugin", "list"]:
                return SimpleNamespace(
                    returncode=7,
                    stdout="",
                    stderr="fixture-command-stderr-secret",
                )
            return SimpleNamespace(returncode=0, stdout="{}", stderr="")

        collected = collect(cli_path, runner=fake_runner)

        self.assertEqual(len(calls), 3)
        self.assertEqual(collected["source_health"]["plugin_list"], "partial")
        self.assertEqual(collected["outcome"], "partial")
        self.assertTrue(collected["warnings"])
        self.assertNotIn("fixture-command-stderr-secret", json.dumps(collected))


class ArtifactAndQueryTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.fixture_root = Path(self.temporary_directory.name)
        self.home_patch = mock.patch.dict(
            os.environ,
            {"HOME": str(self.fixture_root)},
            clear=False,
        )
        self.home_patch.start()
        self.workspace = self.fixture_root / "workspace"
        self.summary_path = capability_catalog._default_summary_path()
        self.now = datetime(2026, 7, 14, 12, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.home_patch.stop()
        self.temporary_directory.cleanup()

    def require_callable(self, name: str):
        self.assertIsNotNone(capability_catalog)
        self.assertTrue(
            hasattr(capability_catalog, name),
            f"capability_catalog.{name} is not implemented",
        )
        return getattr(capability_catalog, name)

    def sample_catalog(self):
        capabilities = []
        for identifier, state, origin in (
            ("skill:installed", "installed_enabled", "plugin"),
            ("skill:local", "local", "local"),
            ("skill:available", "available", "marketplace"),
            ("skill:cache", "cache_only", "cache"),
        ):
            capabilities.append(
                {
                    "id": identifier,
                    "kind": "skill",
                    "name": "deploy helper",
                    "parent_plugin_id": "plugin:alpha" if origin == "plugin" else None,
                    "origin": origin,
                    "state": state,
                    "installed_version": "1.0.0" if origin == "plugin" else None,
                    "discovered_version": "1.0.0",
                    "description": "用于部署的 deploy helper",
                    "keywords": ["deploy", "部署"],
                    "default_prompts": [],
                    "category": None,
                    "capabilities": [],
                    "repository": None,
                    "license": None,
                    "evidence_paths": [f"/fixture/{identifier}.md"],
                    "content_hash": None,
                    "auth_status": None,
                    "warnings": [],
                    "evidence_confidence": "high",
                    "last_checked_at": "2026-07-14T12:00:00Z",
                }
            )
        return {
            "schema_version": 1,
            "generated_at": "2026-07-14T12:00:00Z",
            "fingerprint": "fixture-fingerprint",
            "codex_cli": {"path": "/fixture/codex", "version": "codex 1.0"},
            "source_health": {
                "plugin_list": "done",
                "marketplace_list": "done",
                "mcp_list": "done",
                "filesystem": "done",
            },
            "plugins": [
                {
                    "id": "plugin:alpha",
                    "name": "Alpha",
                    "state": "installed_enabled",
                }
            ],
            "capabilities": capabilities,
            "mcp_servers": [],
            "warnings": [],
            "counts": {
                "plugins": 1,
                "capabilities": 4,
                "mcp_servers": 0,
                "cache_only": 1,
                "warnings": 0,
            },
        }

    def test_fresh_unchanged_refresh_clean_skips_without_rewriting_files(self):
        refresh = self.require_callable("refresh_artifacts")
        catalog = self.sample_catalog()

        first = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now,
        )
        self.assertEqual(first["outcome"], "done")
        self.assertEqual(first["schema_revision"], 2)
        self.assertEqual(first["source_health"], catalog["source_health"])
        artifact_paths = [
            self.workspace / "catalog.json",
            self.workspace / "catalog.md",
            self.workspace / "state.json",
            self.summary_path,
        ]
        self.assertTrue(all(path.is_file() for path in artifact_paths))

        fixed_timestamp = 1_700_000_000
        for path in artifact_paths:
            os.utime(path, (fixed_timestamp, fixed_timestamp))
        before = {path: path.stat().st_mtime_ns for path in artifact_paths}

        second = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now + timedelta(hours=1),
        )

        self.assertEqual(second["outcome"], "clean-skip")
        self.assertEqual(second["reason"], "fresh unchanged catalog")
        self.assertEqual(second["source_health"], catalog["source_health"])
        self.assertEqual(before, {path: path.stat().st_mtime_ns for path in artifact_paths})

    def test_dry_run_renders_but_writes_no_artifacts(self):
        refresh = self.require_callable("refresh_artifacts")
        result = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=self.sample_catalog(),
            source_outcome="done",
            dry_run=True,
            now=self.now,
        )

        self.assertEqual(result["outcome"], "done")
        self.assertTrue(result["dry_run"])
        self.assertFalse(self.workspace.exists())
        self.assertFalse(self.summary_path.exists())

    def test_status_is_read_only_and_reports_required_fresh_fields(self):
        refresh = self.require_callable("refresh_artifacts")
        status = self.require_callable("status_from_collection")
        catalog = self.sample_catalog()
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now,
        )
        before = {
            path: path.read_bytes()
            for path in self.workspace.iterdir()
            if path.is_file()
        }

        result = status(
            workspace=self.workspace,
            catalog=catalog,
            source_outcome="done",
            warnings=[],
            now=self.now + timedelta(hours=2),
        )

        self.assertEqual(
            set(result),
            {
                "schema_version",
                "outcome",
                "fresh",
                "reason",
                "catalog_path",
                "state_path",
                "age_seconds",
                "fingerprint",
                "warnings",
            },
        )
        self.assertEqual(result["outcome"], "done")
        self.assertTrue(result["fresh"])
        self.assertEqual(result["age_seconds"], 7200.0)
        self.assertEqual(
            before,
            {
                path: path.read_bytes()
                for path in self.workspace.iterdir()
                if path.is_file()
            },
        )

    def test_query_supports_repeated_terms_and_normalized_candidate_rows(self):
        refresh = self.require_callable("refresh_artifacts")
        query = self.require_callable("query_catalog")
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=self.sample_catalog(),
            source_outcome="done",
            now=self.now,
        )

        result = query(
            workspace=self.workspace,
            terms=["deploy", "部署", "部署"],
            limit=12,
        )

        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["terms"], ["deploy", "部署"])
        self.assertEqual(
            [item["state"] for item in result["candidates"]],
            ["installed_enabled", "local", "available", "cache_only"],
        )
        required = {
            "id",
            "kind",
            "name",
            "score",
            "match_reasons",
            "relevance_score",
            "readiness_tier",
            "exact_match",
            "weak_match",
            "fallback_used",
            "state",
            "parent_plugin_id",
            "description",
            "evidence_path",
            "auth_status",
            "warnings",
        }
        self.assertLessEqual(required, set(result["candidates"][0]))
        self.assertEqual(result["candidates"][0]["match_reasons"], ["deploy", "部署"])

    def test_malformed_capability_field_types_block_query_and_inventory_cli(self):
        main = self.require_callable("main")
        malformed_values = {
            "evidence_paths": "/fixture/not-a-list",
            "keywords": "deploy",
            "default_prompts": {"prompt": "deploy"},
            "capabilities": "deploy",
            "warnings": "warning",
            "id": 123,
            "kind": ["skill"],
            "name": None,
            "state": {"value": "local"},
        }

        for field, bad_value in malformed_values.items():
            for command in ("query", "inventory"):
                with self.subTest(field=field, command=command):
                    catalog = self.sample_catalog()
                    capability_catalog.refresh_artifacts(
                        workspace=self.workspace,
                        summary_path=self.summary_path,
                        catalog=catalog,
                        source_outcome="done",
                        force=True,
                        now=self.now,
                    )
                    catalog_path = self.workspace / "catalog.json"
                    persisted = json.loads(catalog_path.read_text(encoding="utf-8"))
                    persisted["capabilities"][0][field] = bad_value
                    catalog_payload = (
                        json.dumps(persisted, ensure_ascii=False, indent=2) + "\n"
                    ).encode("utf-8")
                    catalog_path.write_bytes(catalog_payload)
                    state_path = self.workspace / "state.json"
                    state = json.loads(state_path.read_text(encoding="utf-8"))
                    state["artifacts"]["catalog_json"]["size"] = len(catalog_payload)
                    state["artifacts"]["catalog_json"]["sha256"] = hashlib.sha256(
                        catalog_payload
                    ).hexdigest()
                    _document, state_rendered = capability_catalog._render_state_document(
                        state
                    )
                    state_path.write_text(state_rendered, encoding="utf-8")
                    arguments = [command]
                    if command == "query":
                        arguments.extend(["--term", "deploy"])
                    arguments.extend(["--workspace", str(self.workspace), "--json"])
                    output = io.StringIO()
                    errors = io.StringIO()
                    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                        exit_code = main(arguments)
                    result = json.loads(output.getvalue())
                    self.assertEqual(exit_code, 3)
                    self.assertEqual(result["outcome"], "blocked")
                    self.assertIn(f"capabilities[0].{field}", result["reason"])
                    self.assertEqual(errors.getvalue(), "")

    def test_query_json_always_exposes_dual_axis_and_explain_only_controls_details(self):
        refresh = self.require_callable("refresh_artifacts")
        query = self.require_callable("query_catalog")
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=self.sample_catalog(),
            source_outcome="done",
            now=self.now,
        )

        compact = query(workspace=self.workspace, terms=["deploy"], limit=1)
        compact_candidate = compact["candidates"][0]
        self.assertEqual(compact["score_compatibility"], "legacy")
        self.assertTrue(
            {
                "score",
                "match_reasons",
                "relevance_score",
                "readiness_tier",
                "exact_match",
                "weak_match",
                "fallback_used",
            }.issubset(compact_candidate)
        )
        self.assertNotIn("match_details", compact_candidate)

        explained = query(
            workspace=self.workspace,
            terms=["deploy"],
            limit=1,
            explain=True,
        )
        self.assertTrue(explained["candidates"][0]["match_details"])

    def test_query_text_explain_and_inventory_all_titles_are_explicit(self):
        refresh = self.require_callable("refresh_artifacts")
        main = self.require_callable("main")
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=self.sample_catalog(),
            source_outcome="done",
            now=self.now,
        )

        explained_output = io.StringIO()
        with contextlib.redirect_stdout(explained_output), contextlib.redirect_stderr(io.StringIO()):
            explained_exit = main(
                [
                    "query",
                    "--term",
                    "deploy",
                    "--limit",
                    "1",
                    "--explain",
                    "--workspace",
                    str(self.workspace),
                ]
            )
        explained_text = explained_output.getvalue()
        self.assertEqual(explained_exit, 0)
        self.assertIn("相关性=", explained_text)
        self.assertIn("就绪层=", explained_text)
        self.assertIn("兼容分数=", explained_text)
        self.assertIn("匹配：", explained_text)

        inventory_output = io.StringIO()
        with contextlib.redirect_stdout(inventory_output), contextlib.redirect_stderr(io.StringIO()):
            inventory_exit = main(
                ["inventory", "--all", "--workspace", str(self.workspace)]
            )
        self.assertEqual(inventory_exit, 0)
        self.assertTrue(inventory_output.getvalue().startswith("目录能力："))

    def test_help_lists_all_four_subcommands_normally(self):
        parser = self.require_callable("build_parser")()
        help_text = parser.format_help()
        self.assertIn("{status,refresh,query,inventory}", help_text)

    def test_query_filters_exact_and_explain_are_exposed_by_api(self):
        refresh = self.require_callable("refresh_artifacts")
        query = self.require_callable("query_catalog")
        catalog = self.sample_catalog()
        catalog["capabilities"][1]["parent_plugin_id"] = "plugin:beta"
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now,
        )

        result = query(
            workspace=self.workspace,
            terms=["deploy helper"],
            limit=12,
            kinds=["skill"],
            states=["local"],
            parent_plugin="plugin:beta",
            exact=True,
            explain=True,
        )

        self.assertEqual(result["count"], 1)
        candidate = result["candidates"][0]
        self.assertEqual(candidate["state"], "local")
        self.assertEqual(candidate["parent_plugin_id"], "plugin:beta")
        self.assertTrue(candidate["exact_match"])
        self.assertTrue(candidate["match_details"])
        self.assertEqual(
            result["filters"],
            {
                "kinds": ["skill"],
                "states": ["local"],
                "parent_plugin": "plugin:beta",
                "exact": True,
            },
        )

    def test_query_cli_accepts_repeatable_filters_and_returns_structured_type_errors(self):
        refresh = self.require_callable("refresh_artifacts")
        main = self.require_callable("main")
        catalog = self.sample_catalog()
        catalog["capabilities"][1]["parent_plugin_id"] = "plugin:beta"
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now,
        )

        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            exit_code = main(
                [
                    "query",
                    "--term",
                    "deploy helper",
                    "--kind",
                    "skill",
                    "--kind",
                    "plugin",
                    "--state",
                    "local",
                    "--parent-plugin",
                    "plugin:beta",
                    "--exact",
                    "--explain",
                    "--workspace",
                    str(self.workspace),
                    "--json",
                ]
            )
        result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(result["count"], 1)

        blocked_output = io.StringIO()
        blocked_errors = io.StringIO()
        with contextlib.redirect_stdout(blocked_output), contextlib.redirect_stderr(blocked_errors):
            blocked_exit = main(
                [
                    "query",
                    "--term",
                    "deploy",
                    "--kind",
                    "not-a-kind",
                    "--workspace",
                    str(self.workspace),
                    "--json",
                ]
            )
        blocked = json.loads(blocked_output.getvalue())
        self.assertEqual(blocked_exit, 3)
        self.assertEqual(blocked["outcome"], "blocked")
        self.assertIn("--kind", blocked["reason"])
        self.assertEqual(blocked_errors.getvalue(), "")

    def test_inventory_defaults_to_machine_present_and_supports_all_filters(self):
        refresh = self.require_callable("refresh_artifacts")
        inventory = self.require_callable("inventory_catalog")
        main = self.require_callable("main")
        catalog = self.sample_catalog()
        catalog["capabilities"].append(
            {
                **catalog["capabilities"][0],
                "id": "app:available",
                "kind": "app",
                "name": "available-app",
                "state": "available",
                "origin": "marketplace",
                "parent_plugin_id": "plugin:beta",
            }
        )
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now,
        )

        default_result = inventory(workspace=self.workspace)
        self.assertEqual(
            {item["state"] for item in default_result["items"]},
            {"installed_enabled", "local"},
        )
        self.assertEqual(default_result["count"], 2)
        self.assertEqual(default_result["counts"]["state"]["installed_enabled"], 1)
        self.assertEqual(default_result["counts"]["kind"]["skill"], 2)
        self.assertEqual(default_result["source_health"], catalog["source_health"])

        all_result = inventory(
            workspace=self.workspace,
            include_all=True,
            kinds=["app"],
            states=["available"],
            parent_plugin="plugin:beta",
        )
        self.assertEqual([item["id"] for item in all_result["items"]], ["app:available"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            exit_code = main(
                [
                    "inventory",
                    "--all",
                    "--kind",
                    "app",
                    "--state",
                    "available",
                    "--parent-plugin",
                    "plugin:beta",
                    "--workspace",
                    str(self.workspace),
                    "--json",
                ]
            )
        cli_result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(cli_result["count"], 1)
        self.assertEqual(cli_result["items"][0]["id"], "app:available")

    def test_invalid_cli_input_returns_blocked_result_and_exit_three(self):
        main = self.require_callable("main")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            exit_code = main(["query", "--term", "deploy", "--limit", "0", "--json"])

        result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 3)
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["schema_revision"], 2)
        self.assertEqual(result["source_health"], {})
        self.assertEqual(
            set(result),
            {
                "schema_version",
                "schema_revision",
                "outcome",
                "reason",
                "terms",
                "limit",
                "count",
                "candidates",
                "source_health",
                "warnings",
            },
        )
        self.assertEqual(result["terms"], ["deploy"])
        self.assertEqual(result["limit"], 0)
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["candidates"], [])
        self.assertIn("warnings", result)

        inventory_output = io.StringIO()
        with contextlib.redirect_stdout(inventory_output), contextlib.redirect_stderr(
            io.StringIO()
        ):
            inventory_exit = main(["inventory", "--kind", "unsupported", "--json"])
        inventory_result = json.loads(inventory_output.getvalue())
        self.assertEqual(inventory_exit, 3)
        self.assertEqual(inventory_result["outcome"], "blocked")
        self.assertEqual(inventory_result["schema_revision"], 2)
        self.assertEqual(inventory_result["source_health"], {})

    def test_status_and_refresh_blocked_frames_are_command_specific_and_complete(self):
        main = self.require_callable("main")

        def invoke(arguments):
            output = io.StringIO()
            errors = io.StringIO()
            with (
                mock.patch.object(
                    capability_catalog,
                    "collect_current_catalog",
                    side_effect=capability_catalog.CliDiscoveryError(["fixture probe failed"]),
                ),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(errors),
            ):
                exit_code = main(arguments)
            self.assertEqual(errors.getvalue(), "")
            return exit_code, json.loads(output.getvalue())

        status_code, status = invoke(
            ["status", "--json", "--workspace", str(self.workspace)]
        )
        self.assertEqual(status_code, 2)
        self.assertEqual(
            set(status),
            {
                "schema_version",
                "schema_revision",
                "outcome",
                "fresh",
                "reason",
                "catalog_path",
                "state_path",
                "age_seconds",
                "fingerprint",
                "generation_id",
                "validation_scope",
                "live_checked",
                "artifact_status",
                "artifact_valid",
                "source_current",
                "cheap_source_match",
                "refresh_required",
                "source_health",
                "warnings",
            },
        )
        self.assertEqual(status["outcome"], "partial")
        self.assertEqual(status["validation_scope"], "fast")
        self.assertFalse(status["live_checked"])
        self.assertFalse(status["artifact_valid"])
        self.assertIsNone(status["source_current"])
        self.assertTrue(status["refresh_required"])

        live_status_code, live_status = invoke(
            ["status", "--live", "--json", "--workspace", str(self.workspace)]
        )
        self.assertEqual(live_status_code, 3)
        self.assertEqual(set(live_status), set(status))
        self.assertEqual(live_status["validation_scope"], "live")
        self.assertFalse(live_status["live_checked"])
        self.assertFalse(live_status["artifact_valid"])
        self.assertIsNone(live_status["source_current"])
        self.assertTrue(live_status["refresh_required"])

        refresh_code, refresh = invoke(
            [
                "refresh",
                "--workspace",
                str(self.workspace),
                "--summary-path",
                str(self.summary_path),
            ]
        )
        self.assertEqual(refresh_code, 3)
        self.assertEqual(
            set(refresh),
            {
                "schema_version",
                "schema_revision",
                "outcome",
                "reason",
                "artifact_paths",
                "counts",
                "fingerprint",
                "source_health",
                "warnings",
            },
        )
        self.assertEqual(refresh["outcome"], "blocked")
        self.assertEqual(refresh["counts"], {})
        self.assertIsNone(refresh["fingerprint"])
        self.assertEqual(refresh["source_health"], {})

    def test_partial_plugin_truth_preserves_trusted_artifacts_even_when_forced(self):
        refresh = self.require_callable("refresh_artifacts")
        trusted = self.sample_catalog()
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=trusted,
            source_outcome="done",
            now=self.now,
        )
        paths = [
            self.workspace / "catalog.json",
            self.workspace / "catalog.md",
            self.workspace / "state.json",
            self.summary_path,
        ]
        before = {path: path.read_bytes() for path in paths}
        partial = json.loads(json.dumps(trusted))
        partial["fingerprint"] = "untrusted-partial-fingerprint"
        partial["source_health"]["plugin_list"] = "partial"

        result = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=partial,
            source_outcome="partial",
            force=True,
            now=self.now + timedelta(hours=1),
        )

        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["reason"], "authoritative plugin list unavailable")
        self.assertEqual(before, {path: path.read_bytes() for path in paths})

    def test_intermediate_publication_failure_rolls_back_all_artifacts_and_blocks_cli(self):
        refresh = self.require_callable("refresh_artifacts")
        main = self.require_callable("main")
        trusted = self.sample_catalog()
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=trusted,
            source_outcome="done",
            now=self.now,
        )
        paths = [
            self.workspace / "catalog.json",
            self.workspace / "catalog.md",
            self.workspace / "state.json",
            self.summary_path,
        ]
        before = {path: path.read_bytes() for path in paths}
        replacement = json.loads(json.dumps(trusted))
        replacement["fingerprint"] = "replacement-fingerprint"
        replacement["warnings"] = ["replacement generation"]
        real_replace = os.replace
        replace_calls = 0

        def fail_second_replace(source, destination):
            nonlocal replace_calls
            replace_calls += 1
            if replace_calls == 2:
                raise OSError("injected intermediate replace failure")
            return real_replace(source, destination)

        output = io.StringIO()
        with (
            mock.patch.object(
                capability_catalog,
                "collect_current_catalog",
                return_value=(replacement, "done", replacement["warnings"]),
            ),
            mock.patch.object(capability_catalog.os, "replace", side_effect=fail_second_replace),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            try:
                exit_code = main(
                    [
                        "refresh",
                        "--force",
                        "--workspace",
                        str(self.workspace),
                        "--summary-path",
                        str(self.summary_path),
                    ]
                )
            except OSError as exc:
                self.fail(f"CLI leaked publication error instead of blocked JSON: {exc}")

        result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 3)
        self.assertEqual(result["outcome"], "blocked")
        self.assertIn("artifact_paths", result)
        self.assertEqual(before, {path: path.read_bytes() for path in paths})

    def assert_summary_alias_is_blocked_before_staging(self, aliased_filename):
        refresh = self.require_callable("refresh_artifacts")
        main = self.require_callable("main")
        trusted = self.sample_catalog()
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=trusted,
            source_outcome="done",
            now=self.now,
        )
        replacement = json.loads(json.dumps(trusted))
        replacement["fingerprint"] = f"alias-{aliased_filename}-fingerprint"

        def snapshot():
            return {
                str(path.relative_to(self.fixture_root)): path.read_bytes()
                for path in self.fixture_root.rglob("*")
                if path.is_file()
            }

        before = snapshot()
        output = io.StringIO()
        errors = io.StringIO()
        alias_path = self.workspace / aliased_filename
        with (
            mock.patch.object(
                capability_catalog,
                "collect_current_catalog",
                return_value=(replacement, "done", []),
            ),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            exit_code = main(
                [
                    "refresh",
                    "--force",
                    "--workspace",
                    str(self.workspace),
                    "--summary-path",
                    str(alias_path),
                ]
            )

        result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 3)
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(before, snapshot())
        self.assertIn("four unique resolved paths", result["reason"])

    def test_summary_alias_of_catalog_is_blocked_before_staging(self):
        self.assert_summary_alias_is_blocked_before_staging("catalog.json")

    def test_summary_alias_of_state_is_blocked_before_staging(self):
        self.assert_summary_alias_is_blocked_before_staging("state.json")

    def test_rollback_failure_preserves_recovery_backups_and_reports_paths(self):
        refresh = self.require_callable("refresh_artifacts")
        main = self.require_callable("main")
        trusted = self.sample_catalog()
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=trusted,
            source_outcome="done",
            now=self.now,
        )
        targets = [
            self.workspace / "catalog.json",
            self.workspace / "catalog.md",
            self.workspace / "state.json",
            self.summary_path,
        ]
        before = {path: path.read_bytes() for path in targets}
        replacement = json.loads(json.dumps(trusted))
        replacement["fingerprint"] = "rollback-failure-fingerprint"
        real_replace = os.replace
        replace_calls = 0

        def fail_commit_and_one_rollback(source, destination):
            nonlocal replace_calls
            replace_calls += 1
            if replace_calls in {2, 4}:
                raise OSError("injected commit/rollback replace failure")
            return real_replace(source, destination)

        output = io.StringIO()
        errors = io.StringIO()
        with (
            mock.patch.object(
                capability_catalog,
                "collect_current_catalog",
                return_value=(replacement, "done", []),
            ),
            mock.patch.object(
                capability_catalog.os,
                "replace",
                side_effect=fail_commit_and_one_rollback,
            ),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            exit_code = main(
                [
                    "refresh",
                    "--force",
                    "--workspace",
                    str(self.workspace),
                    "--summary-path",
                    str(self.summary_path),
                ]
            )

        result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 3)
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(result["outcome"], "blocked")
        prefix = "recovery backup preserved: "
        backup_paths = [
            Path(warning.removeprefix(prefix))
            for warning in result["warnings"]
            if warning.startswith(prefix)
        ]
        self.assertTrue(backup_paths, "blocked frame must report preserved recovery backups")
        self.assertTrue(all(path.is_file() for path in backup_paths))
        recovery_payloads = {path.read_bytes() for path in backup_paths}
        for target, old_payload in before.items():
            if target.is_file() and target.read_bytes() == old_payload:
                continue
            self.assertIn(old_payload, recovery_payloads)

    def test_cli_identity_and_source_health_changes_stale_status_and_rebuild(self):
        build = self.require_callable("build_catalog_from_sources")
        refresh = self.require_callable("refresh_artifacts")
        status = self.require_callable("status_from_collection")

        def catalog(cli_path, cli_version, mcp_health="done"):
            return build(
                plugin_cli_data={"plugins": []},
                marketplace_data={},
                mcp_data={},
                codex_home=self.fixture_root / "codex-home",
                agents_home=self.fixture_root / "agents-home",
                cache_root=self.fixture_root / "cache",
                codex_cli={"path": cli_path, "version": cli_version},
                checked_at="2026-07-14T12:00:00Z",
                source_health={
                    "plugin_list": "done",
                    "marketplace_list": "done",
                    "mcp_list": mcp_health,
                    "filesystem": "done",
                },
            )

        original = catalog("/fixture/codex-a", "codex 1.0")
        changed_cli = catalog("/fixture/codex-b", "codex 2.0")
        changed_health = catalog("/fixture/codex-a", "codex 1.0", mcp_health="partial")
        self.assertNotEqual(original["fingerprint"], changed_cli["fingerprint"])
        self.assertNotEqual(original["fingerprint"], changed_health["fingerprint"])

        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=original,
            source_outcome="done",
            now=self.now,
        )
        status_result = status(
            workspace=self.workspace,
            catalog=changed_cli,
            source_outcome="done",
            warnings=[],
            now=self.now + timedelta(minutes=5),
        )
        self.assertFalse(status_result["fresh"])
        self.assertEqual(status_result["reason"], "fingerprint changed")

        refresh_result = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=changed_cli,
            source_outcome="done",
            now=self.now + timedelta(minutes=5),
        )
        self.assertEqual(refresh_result["outcome"], "done")
        self.assertEqual(refresh_result["reason"], "fingerprint changed")
        persisted = json.loads((self.workspace / "catalog.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["codex_cli"]["path"], "/fixture/codex-b")

    def test_force_and_older_than_24_hours_each_rebuild_unchanged_catalog(self):
        refresh = self.require_callable("refresh_artifacts")
        catalog = self.sample_catalog()
        refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now,
        )
        paths = [
            self.workspace / "catalog.json",
            self.workspace / "catalog.md",
            self.workspace / "state.json",
            self.summary_path,
        ]

        fixed_timestamp = 1_700_000_000
        for path in paths:
            os.utime(path, (fixed_timestamp, fixed_timestamp))
        forced = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            force=True,
            now=self.now + timedelta(hours=1),
        )
        self.assertEqual(forced["outcome"], "done")
        self.assertEqual(forced["reason"], "forced refresh")
        self.assertTrue(all(path.stat().st_mtime_ns != fixed_timestamp * 1_000_000_000 for path in paths))

        for path in paths:
            os.utime(path, (fixed_timestamp, fixed_timestamp))
        stale = refresh(
            workspace=self.workspace,
            summary_path=self.summary_path,
            catalog=catalog,
            source_outcome="done",
            now=self.now + timedelta(hours=26),
        )
        self.assertEqual(stale["outcome"], "done")
        self.assertEqual(stale["reason"], "catalog older than 24 hours")
        self.assertTrue(all(path.stat().st_mtime_ns != fixed_timestamp * 1_000_000_000 for path in paths))


class RuntimeTruthRevisionTests(unittest.TestCase):
    """Contract tests for schema revision 2 runtime truth semantics."""

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.codex_home = self.root / "codex-home"
        self.agents_home = self.root / "agents-home"
        self.cache_root = self.root / "cache"
        self.checked_at = "2026-07-15T00:00:00Z"

    def tearDown(self):
        self.temporary_directory.cleanup()

    def write_text(self, path: Path, content: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, path: Path, value) -> Path:
        return self.write_text(
            path,
            json.dumps(value, ensure_ascii=False, indent=2),
        )

    def write_skill(self, root: Path, name: str) -> Path:
        return self.write_text(
            root / name / "SKILL.md",
            f"---\nname: {name}\ndescription: {name} fixture\n---\n",
        )

    def build(self, **overrides):
        arguments = {
            "plugin_cli_data": {"plugins": []},
            "marketplace_data": {"marketplaces": []},
            "mcp_data": {"servers": []},
            "codex_home": self.codex_home,
            "agents_home": self.agents_home,
            "cache_root": self.cache_root,
            "codex_cli": {"path": "/fixture/codex", "version": "codex-cli 0.144.2"},
            "checked_at": self.checked_at,
        }
        arguments.update(overrides)
        return capability_catalog.build_catalog_from_sources(**arguments)

    def interactive_probe_factory(
        self,
        result_payload,
        *,
        calls=None,
        stderr_text="",
        exit_on_initialize=None,
    ):
        calls = calls if calls is not None else {}
        calls.setdefault("input", "")
        calls.setdefault("read_ids", [])
        response_queue = queue.Queue()
        process_holder = {}

        class Stdout:
            def readline(self):
                line = response_queue.get(timeout=2)
                if line is None:
                    return ""
                calls["read_ids"].append(json.loads(line).get("id"))
                return line

            def close(self):
                pass

        class Stdin:
            def __init__(self):
                self.buffer = ""

            def write(self, value):
                calls["input"] += value
                self.buffer += value
                while "\n" in self.buffer:
                    line, self.buffer = self.buffer.split("\n", 1)
                    if not line:
                        continue
                    message = json.loads(line)
                    method = message.get("method")
                    if method == "initialize":
                        if exit_on_initialize is not None:
                            process_holder["process"].returncode = exit_on_initialize
                            response_queue.put(None)
                        else:
                            response_queue.put(
                                json.dumps(
                                    {"jsonrpc": "2.0", "id": 1, "result": {}}
                                )
                                + "\n"
                            )
                    elif method in {"initialized", "skills/list"}:
                        if 1 not in calls["read_ids"]:
                            raise AssertionError(
                                "follow-up request sent before initialize response"
                            )
                        if method == "skills/list":
                            response_queue.put(
                                json.dumps(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": 2,
                                        "result": result_payload,
                                    }
                                )
                                + "\n"
                            )
                return len(value)

            def flush(self):
                pass

            def close(self):
                pass

        class Process:
            def __init__(self):
                self.stdin = Stdin()
                self.stdout = Stdout()
                self.stderr = io.StringIO(stderr_text)
                self.returncode = None

            def poll(self):
                return self.returncode

            def terminate(self):
                self.returncode = -15
                response_queue.put(None)

            def kill(self):
                self.returncode = -9
                response_queue.put(None)

            def wait(self, timeout=None):
                calls.setdefault("wait_timeouts", []).append(timeout)
                return self.returncode

        process = Process()
        process_holder["process"] = process

        def factory(command, **kwargs):
            calls["command"] = command
            calls["kwargs"] = kwargs
            return process

        return factory

    def installed_plugin_fixture(
        self,
        *,
        name: str = "figma",
        enabled: bool = True,
        endpoint: str = "https://mcp.example.test/rpc",
    ) -> tuple[Path, dict]:
        plugin_root = self.root / f"plugin-{name}"
        self.write_json(
            plugin_root / ".codex-plugin" / "plugin.json",
            {
                "id": name,
                "name": name.title(),
                "version": "1.0.0",
                "skills": ["skills/helper/SKILL.md"],
                "apps": [{"name": name, "path": "apps/app.json"}],
                "mcp": [{"name": name, "path": "mcp/server.json"}],
            },
        )
        self.write_skill(plugin_root / "skills", "helper")
        self.write_json(
            plugin_root / "apps" / "app.json",
            {"name": name, "description": "Fixture app"},
        )
        self.write_json(
            plugin_root / "mcp" / "server.json",
            {
                "name": name,
                "transport": "streamable_http",
                "url": endpoint,
            },
        )
        entry = {
            "id": name,
            "name": name.title(),
            "installed": True,
            "enabled": enabled,
            "installed_version": "1.0.0",
            "path": str(plugin_root),
        }
        return plugin_root, entry

    def test_schema_revision_two_adds_typed_runtime_fields_without_optimism(self):
        row = catalog_core.make_capability(
            kind="skill",
            name="local-helper",
            parent_plugin_id=None,
            origin="local",
            state="local",
            checked_at=self.checked_at,
        )
        for field in (
            "install_state",
            "enabled",
            "authenticated",
            "reachable",
            "tools_visible",
            "callable",
            "session_visible",
            "scope",
            "runtime_target_ids",
            "blockers",
            "runtime_confidence",
        ):
            self.assertIn(field, row)
        for field in (
            "enabled",
            "authenticated",
            "reachable",
            "tools_visible",
            "callable",
            "session_visible",
        ):
            self.assertIsNone(row[field])
        catalog = self.build()
        self.assertEqual(catalog["schema_version"], 1)
        self.assertEqual(catalog["schema_revision"], 2)

    def test_cli_01442_supported_shapes_accept_extra_fields(self):
        collect = capability_catalog.collect_live_sources
        payload_sets = (
            {
                "plugin_list": {"installed": [], "available": [], "future": 1},
                "marketplace_list": {"marketplaces": [], "future": 1},
                "mcp_list": [],
            },
            {
                "plugin_list": {"plugins": {}, "future": 1},
                "marketplace_list": {"marketplaces": [], "future": 1},
                "mcp_list": {"servers": {}, "future": 1},
            },
        )
        command_to_key = {
            ("plugin", "list", "--available", "--json"): "plugin_list",
            ("plugin", "marketplace", "list", "--json"): "marketplace_list",
            ("mcp", "list", "--json"): "mcp_list",
        }
        for payloads in payload_sets:
            with self.subTest(payloads=payloads):
                def fake_runner(command, **_kwargs):
                    return SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps(payloads[command_to_key[tuple(command[1:])]]),
                        stderr="",
                    )

                result = collect("/fixture/codex", runner=fake_runner)
                self.assertEqual(result["outcome"], "done")
                self.assertTrue(all(value == "done" for value in result["source_health"].values()))

    def test_valid_json_wrong_shape_is_partial_with_generic_warning(self):
        bad_shapes = {
            "plugin_list": {"unexpected": []},
            "marketplace_list": [],
            "mcp_list": {"unexpected": []},
        }
        command_to_key = {
            ("plugin", "list", "--available", "--json"): "plugin_list",
            ("plugin", "marketplace", "list", "--json"): "marketplace_list",
            ("mcp", "list", "--json"): "mcp_list",
        }

        def fake_runner(command, **_kwargs):
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(bad_shapes[command_to_key[tuple(command[1:])]]),
                stderr="fixture-schema-stderr-secret",
            )

        result = capability_catalog.collect_live_sources("/fixture/codex", runner=fake_runner)
        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(set(result["source_health"].values()), {"partial"})
        self.assertTrue(all("schema" in warning.casefold() for warning in result["warnings"]))
        self.assertNotIn("fixture-schema-stderr-secret", json.dumps(result))

    def test_any_authoritative_partial_source_blocks_forced_publication(self):
        workspace = self.root / "workspace"
        summary = self.root / "summary.md"
        baseline = self.build()
        first = capability_catalog.refresh_artifacts(
            workspace=workspace,
            summary_path=summary,
            catalog=baseline,
            source_outcome="done",
        )
        self.assertEqual(first["outcome"], "done")
        artifact_paths = [workspace / "catalog.json", workspace / "catalog.md", workspace / "state.json", summary]
        original = {path: path.read_bytes() for path in artifact_paths}
        for source in ("plugin_list", "marketplace_list", "mcp_list"):
            with self.subTest(source=source):
                partial = self.build(
                    source_health={
                        "plugin_list": "done",
                        "marketplace_list": "done",
                        "mcp_list": "done",
                        source: "partial",
                    }
                )
                result = capability_catalog.refresh_artifacts(
                    workspace=workspace,
                    summary_path=summary,
                    catalog=partial,
                    source_outcome="partial",
                    force=True,
                )
                self.assertEqual(result["outcome"], "partial")
                self.assertTrue(all(path.read_bytes() == original[path] for path in artifact_paths))

    def test_manifest_and_live_mcp_merge_on_normalized_name_endpoint_and_transport_family(self):
        _root, plugin = self.installed_plugin_fixture(endpoint="https://mcp.example.test/rpc?token=x")
        catalog = self.build(
            plugin_cli_data={"plugins": [plugin]},
            mcp_data={
                "servers": [
                    {
                        "name": " FIGMA ",
                        "enabled": True,
                        "transport_type": "http",
                        "url": "https://mcp.example.test/rpc#fragment",
                        "auth_status": "authenticated",
                    }
                ]
            },
        )
        self.assertEqual(len(catalog["runtime_targets"]), 1)
        target = catalog["runtime_targets"][0]
        self.assertEqual(target["endpoint"], "https://mcp.example.test/rpc")
        self.assertTrue(target["authenticated"])
        self.assertEqual(
            len([row for row in catalog["capabilities"] if row["kind"] == "mcp"]),
            1,
        )

    def test_same_mcp_name_with_different_endpoint_does_not_merge(self):
        _root, plugin = self.installed_plugin_fixture(endpoint="https://one.example.test/rpc")
        catalog = self.build(
            plugin_cli_data={"plugins": [plugin]},
            mcp_data={
                "servers": [
                    {
                        "name": "figma",
                        "transport_type": "http",
                        "url": "https://two.example.test/rpc",
                    }
                ]
            },
        )
        self.assertEqual(len(catalog["runtime_targets"]), 2)
        self.assertEqual(
            len([row for row in catalog["capabilities"] if row["kind"] == "mcp"]),
            2,
        )

    def test_unowned_live_mcp_remains_standalone(self):
        catalog = self.build(
            mcp_data={
                "servers": [
                    {"name": "standalone", "transport_type": "stdio", "enabled": True}
                ]
            }
        )
        self.assertEqual(len(catalog["runtime_targets"]), 1)
        target = catalog["runtime_targets"][0]
        self.assertIsNone(target["parent_plugin_id"])
        rows = [row for row in catalog["capabilities"] if row["kind"] == "mcp"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["runtime_target_ids"], [target["id"]])

    def test_not_logged_in_blocks_parent_plugin_and_all_children(self):
        _root, plugin = self.installed_plugin_fixture()
        catalog = self.build(
            plugin_cli_data={"plugins": [plugin]},
            mcp_data={
                "servers": [
                    {
                        "name": "figma",
                        "transport_type": "streamable_http",
                        "url": "https://mcp.example.test/rpc",
                        "auth_status": "not_logged_in",
                    }
                ]
            },
        )
        parent_id = next(row["id"] for row in catalog["capabilities"] if row["kind"] == "plugin")
        affected = [
            row
            for row in catalog["capabilities"]
            if row["id"] == parent_id or row.get("parent_plugin_id") == parent_id
        ]
        self.assertEqual({row["kind"] for row in affected}, {"plugin", "skill", "app", "mcp"})
        for row in affected:
            self.assertFalse(row["authenticated"])
            self.assertFalse(row["callable"])
            self.assertIn("mcp_not_authenticated", {item["code"] for item in row["blockers"]})

    def test_authentication_true_requires_explicit_positive_status(self):
        statuses = {
            "logged_in": True,
            "authenticated": True,
            "authorized": True,
            "o_auth": None,
            "bearer": None,
            "unsupported": None,
            "configured": None,
        }
        for status, expected in statuses.items():
            with self.subTest(status=status):
                catalog = self.build(
                    mcp_data={
                        "servers": [
                            {
                                "name": f"mcp-{status}",
                                "transport_type": "stdio",
                                "auth_status": status,
                            }
                        ]
                    }
                )
                self.assertIs(catalog["runtime_targets"][0]["authenticated"], expected)

    def test_scope_discovery_uses_repo_user_admin_system_plugin_extra_vocabulary(self):
        repo = self.root / "repo"
        (repo / ".git").mkdir(parents=True)
        cwd = repo / "nested" / "work"
        cwd.mkdir(parents=True)
        project_skill = self.write_skill(repo / ".agents" / "skills", "project-helper")
        global_skill = self.write_skill(self.codex_home / "skills", "global-helper")
        self.write_skill(self.agents_home / "skills", "agents-helper")
        self.write_skill(self.codex_home / "skills" / ".system", "builtin-helper")
        admin_root = self.root / "etc-codex-skills"
        self.write_skill(admin_root, "admin-helper")
        extra_root = self.root / "extra-skills"
        self.write_skill(extra_root, "extra-helper")
        self.write_text(
            self.codex_home / "config.toml",
            f'[[skills.config]]\npath = "{global_skill.parent}"\nenabled = false\n',
        )
        catalog = self.build(
            cwd=cwd,
            system_skill_root=admin_root,
            extra_skill_roots=[extra_root],
        )
        by_name = {row["name"]: row for row in catalog["capabilities"] if row["kind"] == "skill"}
        self.assertEqual(by_name["project-helper"]["scope"], {"type": "repo", "root": str(repo.resolve())})
        self.assertEqual(by_name["global-helper"]["scope"]["type"], "user")
        self.assertEqual(by_name["agents-helper"]["scope"]["type"], "user")
        self.assertEqual(by_name["admin-helper"]["scope"]["type"], "admin")
        self.assertEqual(by_name["builtin-helper"]["scope"]["type"], "system")
        self.assertEqual(by_name["extra-helper"]["scope"]["type"], "extra")
        self.assertFalse(by_name["global-helper"]["enabled"])
        self.assertEqual(by_name["project-helper"]["evidence_paths"], [str(project_skill.resolve())])

    def test_plugin_disabled_children_false_but_unobserved_standalone_is_null(self):
        _root, plugin = self.installed_plugin_fixture(enabled=False)
        self.write_skill(self.codex_home / "skills", "standalone")
        catalog = self.build(
            plugin_cli_data={"plugins": [plugin]},
            runtime_skills_data={
                "rows": [],
                "source_health": "done",
                "warnings": [],
            },
        )
        plugin_rows = [row for row in catalog["capabilities"] if row.get("parent_plugin_id")]
        self.assertTrue(plugin_rows)
        self.assertTrue(all(row["enabled"] is False for row in plugin_rows))
        standalone = next(row for row in catalog["capabilities"] if row["name"] == "standalone")
        self.assertIsNone(standalone["enabled"])
        self.assertIsNone(standalone["session_visible"])

    def test_runtime_skills_probe_uses_disabled_remote_features_and_jsonl_handshake(self):
        calls = {}
        fake_popen = self.interactive_probe_factory(
            {
                "skills": [
                    {
                        "path": "/fixture/skills/helper/SKILL.md",
                        "enabled": True,
                        "scope": {"type": "repo", "root": "/fixture"},
                    }
                ]
            },
            calls=calls,
            stderr_text="fixture-probe-stderr-secret",
        )

        result = capability_catalog.probe_runtime_skills(
            "/fixture/codex",
            cwd=self.root,
            popen_factory=fake_popen,
        )
        command = calls["command"]
        self.assertIn(["--disable", "remote_plugin"], [command[index:index + 2] for index in range(len(command) - 1)])
        self.assertIn(["--disable", "apps"], [command[index:index + 2] for index in range(len(command) - 1)])
        messages = [json.loads(line) for line in calls["input"].splitlines()]
        self.assertEqual([message.get("method") for message in messages], ["initialize", "initialized", "skills/list"])
        self.assertEqual(result["source_health"], "done")
        self.assertTrue(result["rows"][0]["session_visible"])
        self.assertNotIn("fixture-probe-stderr-secret", json.dumps(result))

    def test_runtime_skills_probe_keeps_stdin_open_for_sequenced_handshake(self):
        events = []
        response_queue = queue.Queue()

        class SequencedStdout:
            def readline(self):
                line = response_queue.get(timeout=2)
                if line is None:
                    return ""
                message = json.loads(line)
                events.append(f"read:{message['id']}")
                return line

            def close(self):
                events.append("stdout:close")

        class SequencedStdin:
            def __init__(self):
                self.buffer = ""

            def write(self, value):
                self.buffer += value
                while "\n" in self.buffer:
                    line, self.buffer = self.buffer.split("\n", 1)
                    if not line:
                        continue
                    message = json.loads(line)
                    method = message.get("method")
                    events.append(f"write:{method}")
                    if method == "initialize":
                        response_queue.put(
                            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}) + "\n"
                        )
                    elif method == "initialized":
                        self.assert_initialize_was_read()
                    elif method == "skills/list":
                        self.assert_initialize_was_read()
                        response_queue.put(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": 2,
                                    "result": {"data": []},
                                }
                            )
                            + "\n"
                        )
                return len(value)

            def assert_initialize_was_read(self):
                if "read:1" not in events:
                    raise AssertionError("id=2 was sent before initialize response id=1")

            def flush(self):
                events.append("stdin:flush")

            def close(self):
                events.append("stdin:close")

        class SequencedProcess:
            def __init__(self):
                self.stdin = SequencedStdin()
                self.stdout = SequencedStdout()
                self.stderr = io.StringIO("fixture-interactive-stderr-secret")
                self.returncode = None

            def poll(self):
                return self.returncode

            def terminate(self):
                events.append("process:terminate")
                self.returncode = -15
                response_queue.put(None)

            def kill(self):
                events.append("process:kill")
                self.returncode = -9
                response_queue.put(None)

            def wait(self, timeout=None):
                events.append("process:wait")
                return self.returncode

        result = capability_catalog.probe_runtime_skills(
            "/fixture/codex",
            cwd=self.root,
            popen_factory=lambda *_args, **_kwargs: SequencedProcess(),
        )

        ordered = [
            "write:initialize",
            "read:1",
            "write:initialized",
            "write:skills/list",
            "read:2",
        ]
        self.assertEqual([event for event in events if event in ordered], ordered)
        self.assertIn("process:terminate", events)
        self.assertEqual(result["source_health"], "done")
        self.assertNotIn("fixture-interactive-stderr-secret", json.dumps(result))

    def test_runtime_skills_probe_supports_grouped_data_and_cwd_params(self):
        skill_path = self.write_skill(self.codex_home / "skills", "grouped-visible")
        group_cwd = str(self.root.resolve())
        calls = {}
        fake_popen = self.interactive_probe_factory(
            {
                "data": [
                    {
                        "cwd": group_cwd,
                        "skills": [
                            {
                                "path": str(skill_path),
                                "enabled": False,
                                "scope": "repo",
                            }
                        ],
                        "errors": [],
                    }
                ]
            },
            calls=calls,
        )

        result = capability_catalog.probe_runtime_skills(
            "/fixture/codex",
            cwd=self.root,
            popen_factory=fake_popen,
        )
        requests = [json.loads(line) for line in calls["input"].splitlines()]
        skills_request = next(message for message in requests if message.get("method") == "skills/list")
        self.assertEqual(
            skills_request["params"],
            {"cwds": [str(self.root.resolve())], "forceReload": False},
        )
        self.assertEqual(result["source_health"], "done")
        self.assertEqual(result["mode"], "live")
        self.assertEqual(result["rows"][0]["path"], str(skill_path.resolve()))
        self.assertFalse(result["rows"][0]["enabled"])
        self.assertEqual(result["rows"][0]["scope"]["type"], "repo")
        self.assertTrue(result["rows"][0]["session_visible"])

        catalog = self.build(runtime_skills_data=result)
        row = next(
            item for item in catalog["capabilities"] if item["name"] == "grouped-visible"
        )
        self.assertFalse(row["enabled"])
        self.assertEqual(row["scope"]["type"], "repo")
        self.assertTrue(row["session_visible"])

    def test_runtime_skills_group_errors_are_generic_partial_without_error_text(self):
        group_cwd = str(self.root.resolve())
        fake_popen = self.interactive_probe_factory(
            {
                "data": [
                    {
                        "cwd": group_cwd,
                        "skills": [],
                        "errors": ["fixture-group-error-secret"],
                    }
                ]
            }
        )

        result = capability_catalog.probe_runtime_skills(
            "/fixture/codex",
            cwd=self.root,
            popen_factory=fake_popen,
        )
        self.assertEqual(result["source_health"], "partial")
        self.assertEqual(result["mode"], "live-partial")
        self.assertTrue(result["warnings"])
        self.assertNotIn("fixture-group-error-secret", json.dumps(result))

    def test_runtime_skills_probe_failure_is_generic_partial_fallback(self):
        result = capability_catalog.probe_runtime_skills(
            "/fixture/codex",
            popen_factory=self.interactive_probe_factory(
                None,
                stderr_text="fixture-probe-secret",
                exit_on_initialize=7,
            ),
        )
        self.assertEqual(result["source_health"], "partial")
        self.assertEqual(result["mode"], "fallback")
        self.assertEqual(result["rows"], [])
        self.assertNotIn("fixture-probe-secret", json.dumps(result))

    def test_runtime_skills_partial_does_not_block_publication(self):
        catalog = self.build(
            source_health={
                "plugin_list": "done",
                "marketplace_list": "done",
                "mcp_list": "done",
                "runtime_skills": "partial",
            }
        )
        result = capability_catalog.refresh_artifacts(
            workspace=self.root / "workspace",
            summary_path=self.root / "summary.md",
            catalog=catalog,
            source_outcome="done",
        )
        self.assertEqual(result["outcome"], "done")
        self.assertTrue((self.root / "workspace" / "catalog.json").is_file())

    def test_runtime_skills_success_merges_by_path_without_disabling_missing_rows(self):
        visible = self.write_skill(self.codex_home / "skills", "visible")
        self.write_skill(self.codex_home / "skills", "unlisted")
        catalog = self.build(
            runtime_skills_data={
                "source_health": "done",
                "warnings": [],
                "rows": [
                    {
                        "path": str(visible),
                        "enabled": True,
                        "scope": {"type": "repo", "root": str(self.root)},
                        "session_visible": True,
                    }
                ],
            }
        )
        by_name = {row["name"]: row for row in catalog["capabilities"] if row["kind"] == "skill"}
        self.assertTrue(by_name["visible"]["enabled"])
        self.assertTrue(by_name["visible"]["session_visible"])
        self.assertEqual(by_name["visible"]["scope"]["type"], "repo")
        self.assertIsNone(by_name["unlisted"]["enabled"])
        self.assertIsNone(by_name["unlisted"]["session_visible"])

    def test_collect_current_catalog_defaults_to_safe_runtime_skills_fallback(self):
        collect = capability_catalog.collect_current_catalog
        self.assertIsNone(
            inspect.signature(collect).parameters["runtime_probe"].default,
            "default collection must not start app-server",
        )
        captured = {}

        def fake_build(**kwargs):
            captured.update(kwargs)
            return {
                "warnings": list(kwargs.get("source_warnings") or []),
                "source_health": dict(kwargs.get("source_health") or {}),
            }

        with mock.patch.object(
            capability_catalog,
            "discover_codex_cli",
            return_value={"path": "/fixture/codex", "version": "0.144.2", "warnings": []},
        ), mock.patch.object(
            capability_catalog,
            "collect_live_sources",
            return_value={
                "plugin_cli_data": {"plugins": []},
                "marketplace_data": {"marketplaces": []},
                "mcp_data": {"servers": []},
                "source_health": {
                    "plugin_list": "done",
                    "marketplace_list": "done",
                    "mcp_list": "done",
                },
                "warnings": [],
                "outcome": "done",
            },
        ), mock.patch.object(
            capability_catalog,
            "build_catalog_from_sources",
            side_effect=fake_build,
        ), mock.patch.object(
            capability_catalog,
            "probe_runtime_skills",
            side_effect=AssertionError("default collection started app-server"),
        ) as probe:
            _catalog, outcome, _warnings = collect(now=datetime(2026, 7, 15, tzinfo=timezone.utc))

        self.assertEqual(outcome, "done")
        probe.assert_not_called()
        runtime = captured["runtime_skills_data"]
        self.assertEqual(runtime["source_health"], "fallback")
        self.assertEqual(runtime["mode"], "fallback")
        self.assertEqual(runtime["rows"], [])
        self.assertTrue(runtime["warnings"])
        self.assertEqual(captured["source_health"]["runtime_skills"], "fallback")

    def test_query_exposes_runtime_truth_blocking_evidence_and_source_health(self):
        _root, plugin = self.installed_plugin_fixture()
        catalog = self.build(
            plugin_cli_data={"plugins": [plugin]},
            mcp_data={
                "servers": [
                    {
                        "name": "figma",
                        "transport_type": "http",
                        "url": "https://mcp.example.test/rpc",
                        "auth_status": "not_logged_in",
                    }
                ]
            },
        )
        workspace = self.root / "query-workspace"
        summary_path = self.root / "query-summary.md"
        capability_catalog.refresh_artifacts(
            workspace=workspace,
            summary_path=summary_path,
            catalog=catalog,
            source_outcome="done",
            now=datetime(2026, 7, 15, tzinfo=timezone.utc),
        )
        result = capability_catalog.query_catalog(
            workspace=workspace,
            summary_path=summary_path,
            terms=["figma"],
        )
        self.assertEqual(result["source_health"], catalog["source_health"])
        self.assertIn("mcp_not_authenticated", {item["code"] for item in result["blocking_evidence"]})
        candidate = result["candidates"][0]
        for field in (
            "install_state",
            "enabled",
            "authenticated",
            "reachable",
            "tools_visible",
            "callable",
            "session_visible",
            "scope",
            "runtime_target_ids",
            "blockers",
            "runtime_confidence",
        ):
            self.assertIn(field, candidate)

    def test_query_old_partial_catalog_reports_partial_not_done(self):
        row = catalog_core.make_capability(
            kind="skill",
            name="legacy-helper",
            parent_plugin_id=None,
            origin="local",
            state="local",
            checked_at=self.checked_at,
        )
        workspace = self.root / "legacy-workspace"
        workspace.mkdir()
        self.write_json(
            workspace / "catalog.json",
            {
                "schema_version": 1,
                "generated_at": self.checked_at,
                "source_health": {
                    "plugin_list": "partial",
                    "marketplace_list": "done",
                    "mcp_list": "done",
                },
                "capabilities": [row],
                "warnings": [],
            },
        )
        result = capability_catalog.query_catalog(workspace=workspace, terms=["legacy"])
        self.assertEqual(result["outcome"], "partial")

    def test_live_mcp_prefers_unique_installed_target_over_same_key_cache_target(self):
        _installed_root, installed_plugin = self.installed_plugin_fixture()
        cached_root = self.cache_root / "market" / "cached-figma" / "1.0.0"
        self.write_json(
            cached_root / ".codex-plugin" / "plugin.json",
            {
                "id": "cached-figma",
                "name": "Cached Figma",
                "version": "1.0.0",
                "skills": ["skills/cached-helper/SKILL.md"],
                "mcp": [{"name": "figma", "path": "mcp/server.json"}],
            },
        )
        self.write_skill(cached_root / "skills", "cached-helper")
        self.write_json(
            cached_root / "mcp" / "server.json",
            {
                "name": "figma",
                "transport": "streamable_http",
                "url": "https://mcp.example.test/rpc",
            },
        )

        catalog = self.build(
            plugin_cli_data={"plugins": [installed_plugin]},
            mcp_data={
                "servers": [
                    {
                        "name": "figma",
                        "transport_type": "http",
                        "url": "https://mcp.example.test/rpc",
                        "auth_status": "not_logged_in",
                    }
                ]
            },
        )

        installed_parent = next(
            row
            for row in catalog["capabilities"]
            if row["kind"] == "plugin" and row["state"] == "installed_enabled"
        )
        installed_family = [
            row
            for row in catalog["capabilities"]
            if row["id"] == installed_parent["id"]
            or row.get("parent_plugin_id") == installed_parent["id"]
        ]
        self.assertTrue(installed_family)
        for row in installed_family:
            self.assertFalse(row["authenticated"])
            self.assertFalse(row["callable"])
            self.assertIn(
                "mcp_not_authenticated",
                {blocker["code"] for blocker in row["blockers"]},
            )

        self.assertFalse(
            any(
                row["kind"] == "mcp" and row.get("parent_plugin_id") is None
                for row in catalog["capabilities"]
            ),
            "matched live MCP must not create a duplicate standalone capability",
        )
        cache_rows = [
            row for row in catalog["capabilities"] if row["state"] == "cache_only"
        ]
        self.assertTrue(cache_rows)
        self.assertTrue(all(row["install_state"] == "cache_only" for row in cache_rows))
        self.assertTrue(all(row["authenticated"] is None for row in cache_rows))
        cache_targets = [
            target
            for target in catalog["runtime_targets"]
            if target["install_state"] == "cache_only"
        ]
        self.assertEqual(len(cache_targets), 1)
        self.assertIsNone(cache_targets[0]["authenticated"])

    def test_cache_only_plugin_and_children_have_low_evidence_confidence(self):
        plugin_root = self.cache_root / "market" / "cached" / "1.0.0"
        self.write_json(
            plugin_root / ".codex-plugin" / "plugin.json",
            {
                "id": "cached",
                "name": "Cached",
                "version": "1.0.0",
                "skills": ["skills/helper/SKILL.md"],
            },
        )
        self.write_skill(plugin_root / "skills", "helper")
        catalog = self.build()
        cached = [
            row
            for row in catalog["capabilities"]
            if row["state"] == "cache_only"
        ]
        self.assertEqual({row["kind"] for row in cached}, {"plugin", "skill"})
        self.assertTrue(all(row["evidence_confidence"] == "low" for row in cached))
        self.assertTrue(all(row["runtime_confidence"] == "low" for row in cached))


if __name__ == "__main__":
    unittest.main()
