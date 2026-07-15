from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import capability_catalog  # noqa: E402


class CatalogMetadataIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.codex_home = self.root / "codex-home"
        self.agents_home = self.root / "agents-home"
        self.cache_root = self.root / "cache"
        self.cwd = self.root / "cwd"
        self.system_skill_root = self.root / "system-skills"
        self.cwd.mkdir()
        self.checked_at = "2026-07-15T00:00:00Z"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def write_text(self, path: Path, content: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, path: Path, value: object) -> Path:
        return self.write_text(
            path,
            json.dumps(value, ensure_ascii=False, indent=2),
        )

    def write_skill(
        self,
        skill_dir: Path,
        *,
        name: str,
        description: str,
        version: str | None = None,
        default_prompts: tuple[str, ...] = (),
        openai_yaml: str | None = None,
    ) -> tuple[Path, Path | None]:
        frontmatter = [f"name: {name}", f"description: {description}"]
        if version is not None:
            frontmatter.append(f"version: {version}")
        if default_prompts:
            encoded = ", ".join(json.dumps(item) for item in default_prompts)
            frontmatter.append(f"default_prompts: [{encoded}]")
        skill_path = self.write_text(
            skill_dir / "SKILL.md",
            "---\n" + "\n".join(frontmatter) + "\n---\n",
        )
        metadata_path = None
        if openai_yaml is not None:
            metadata_path = self.write_text(
                skill_dir / "agents" / "openai.yaml",
                openai_yaml,
            )
        return skill_path, metadata_path

    def write_plugin(
        self,
        slug: str,
        *,
        manifest_overrides: dict | None = None,
        cli_overrides: dict | None = None,
    ) -> tuple[Path, dict]:
        plugin_root = self.root / f"plugin-{slug}"
        manifest = {
            "name": slug,
            "version": "1.0.0",
        }
        manifest.update(manifest_overrides or {})
        self.write_json(plugin_root / ".codex-plugin" / "plugin.json", manifest)
        cli_entry = {
            "pluginId": f"{slug}@fixture-market",
            "name": slug,
            "installed": True,
            "enabled": True,
            "version": "1.0.0",
            "source": {"path": str(plugin_root)},
        }
        cli_entry.update(cli_overrides or {})
        return plugin_root, cli_entry

    def build(self, **overrides) -> dict:
        arguments = {
            "plugin_cli_data": {"installed": [], "available": []},
            "marketplace_data": {"marketplaces": []},
            "mcp_data": {"servers": []},
            "codex_home": self.codex_home,
            "agents_home": self.agents_home,
            "cache_root": self.cache_root,
            "codex_cli": {
                "path": "/fixture/codex",
                "version": "codex-cli 0.144.2",
            },
            "checked_at": self.checked_at,
            "cwd": self.cwd,
            "system_skill_root": self.system_skill_root,
        }
        arguments.update(overrides)
        return capability_catalog.build_catalog_from_sources(**arguments)

    def capability_row(
        self,
        catalog: dict,
        *,
        kind: str,
        name: str | None = None,
    ) -> dict:
        matches = [
            row
            for row in catalog["capabilities"]
            if row["kind"] == kind and (name is None or row["name"] == name)
        ]
        self.assertEqual(len(matches), 1, (kind, name, matches))
        return matches[0]

    def assert_no_version_mismatch(self, record: dict) -> None:
        self.assertFalse(
            any("version mismatch" in warning for warning in record.get("warnings", [])),
            record.get("warnings"),
        )

    def test_standalone_skill_merges_openai_metadata_without_overwriting_canonical_fields(self):
        metadata = """\
interface:
  display_name: Standalone UI Name
  short_description: UI-only summary
  default_prompt: Metadata prompt
  brand_color: '#123456'
  icon_small: ./small.svg
  icon_large: ./large.png
policy:
  allow_implicit_invocation: false
dependencies:
  tools:
    - type: mcp
      value: fixture-mcp
      url: https://user:password@example.test/mcp?token=fixture-secret
"""
        skill_path, metadata_path = self.write_skill(
            self.codex_home / "skills" / "standalone",
            name="canonical-standalone",
            description="Frontmatter description stays canonical",
            default_prompts=("Frontmatter prompt",),
            openai_yaml=metadata,
        )

        first = self.capability_row(
            self.build(), kind="skill", name="canonical-standalone"
        )
        repeated = self.capability_row(
            self.build(), kind="skill", name="canonical-standalone"
        )

        self.assertEqual(first["name"], "canonical-standalone")
        self.assertEqual(first["description"], "Frontmatter description stays canonical")
        self.assertNotIn("display_name", first)
        self.assertEqual(
            first.get("interface"),
            {
                "display_name": "Standalone UI Name",
                "short_description": "UI-only summary",
                "default_prompt": "Metadata prompt",
                "brand_color": "#123456",
                "icons": {"small": "./small.svg", "large": "./large.png"},
            },
        )
        self.assertEqual(first.get("policy"), {"allow_implicit_invocation": False})
        self.assertEqual(
            first.get("dependencies"),
            {
                "tools": [
                    {
                        "type": "mcp",
                        "value": "fixture-mcp",
                        "url": "https://example.test/mcp",
                    }
                ]
            },
        )
        self.assertEqual(
            first["default_prompts"],
            ["Frontmatter prompt", "Metadata prompt"],
        )
        self.assertEqual(
            set(first["evidence_paths"]),
            {str(skill_path.resolve()), str(metadata_path.resolve())},
        )
        self.assertRegex(first["content_hash"], r"^[0-9a-f]{64}$")
        self.assertEqual(first["content_hash"], repeated["content_hash"])
        self.assertEqual(first["warnings"], [])
        self.assertEqual(first["evidence_confidence"], "high")

        self.write_text(metadata_path, metadata.replace("Metadata prompt", "Changed prompt"))
        changed = self.capability_row(
            self.build(), kind="skill", name="canonical-standalone"
        )
        self.assertNotEqual(changed["content_hash"], first["content_hash"])

    def test_plugin_child_merges_openai_metadata_and_deduplicates_default_prompt(self):
        plugin_root, entry = self.write_plugin(
            "metadata-plugin",
            manifest_overrides={"skills": ["skills/child/SKILL.md"]},
        )
        skill_path, metadata_path = self.write_skill(
            plugin_root / "skills" / "child",
            name="canonical-child",
            description="Child frontmatter description",
            default_prompts=("Shared prompt", "Child-only prompt"),
            openai_yaml="""\
interface:
  display_name: Child UI Name
  short_description: Child UI summary
  default_prompt: Shared prompt
policy:
  allow_implicit_invocation: true
dependencies:
  tools: []
""",
        )

        catalog = self.build(plugin_cli_data={"installed": [entry], "available": []})
        plugin = catalog["plugins"][0]
        child = self.capability_row(catalog, kind="skill", name="canonical-child")

        self.assertEqual(child["parent_plugin_id"], plugin["id"])
        self.assertEqual(child["name"], "canonical-child")
        self.assertEqual(child["description"], "Child frontmatter description")
        self.assertNotIn("display_name", child)
        self.assertEqual(child.get("interface", {}).get("display_name"), "Child UI Name")
        self.assertEqual(child.get("policy"), {"allow_implicit_invocation": True})
        self.assertEqual(child.get("dependencies"), {"tools": []})
        self.assertEqual(child["default_prompts"], ["Shared prompt", "Child-only prompt"])
        self.assertEqual(
            set(child["evidence_paths"]),
            {str(skill_path.resolve()), str(metadata_path.resolve())},
        )

    def test_present_malformed_openai_metadata_degrades_only_that_skill(self):
        _plain_path, _ = self.write_skill(
            self.codex_home / "skills" / "plain",
            name="plain-skill",
            description="No optional metadata",
        )
        _broken_path, metadata_path = self.write_skill(
            self.codex_home / "skills" / "broken",
            name="broken-metadata",
            description="Valid frontmatter",
            openai_yaml=(
                "interface:\n"
                "  display_name: Broken UI\n"
                "    impossible: indentation\n"
            ),
        )

        catalog = self.build()
        plain = self.capability_row(catalog, kind="skill", name="plain-skill")
        broken = self.capability_row(catalog, kind="skill", name="broken-metadata")

        self.assertEqual(plain["warnings"], [])
        self.assertEqual(plain["evidence_confidence"], "high")
        self.assertIn(str(metadata_path.resolve()), broken["evidence_paths"])
        self.assertTrue(broken["warnings"])
        self.assertEqual(broken["evidence_confidence"], "low")

    def test_plugin_manifest_and_cli_metadata_are_snake_case_and_provenance_is_filtered(self):
        plugin_root, entry = self.write_plugin(
            "normalized-plugin",
            manifest_overrides={
                "interface": {
                    "displayName": "Normalized Plugin UI",
                    "shortDescription": "Normalized short description",
                    "longDescription": "Normalized long description",
                    "developerName": "Fixture Developer",
                    "category": "productivity",
                    "capabilities": ["summarize", "search"],
                    "websiteURL": "https://user:password@example.test/plugin?token=fixture-secret",
                    "privacyPolicyURL": "https://example.test/privacy?secret=fixture-secret",
                    "termsOfServiceURL": "https://example.test/terms#fixture-secret",
                    "defaultPrompt": ["First plugin prompt", "Second plugin prompt"],
                    "brandColor": "#ABCDEF",
                    "composerIcon": "./composer.svg",
                    "logo": "./logo.png",
                    "supportURL": "https://example.test/support?token=fixture-secret",
                    "brandColorDark": "#102030",
                    "screenshots": [
                        "https://example.test/screenshots/one.png?token=fixture-secret",
                        "./screenshots/two.png",
                    ],
                    "ignoredFutureField": "must not leak into the normalized contract",
                }
            },
            cli_overrides={
                "authPolicy": "oauth",
                "installPolicy": "allowed",
                "installPolicySource": "organization",
                "marketplaceName": "fixture-market",
                "provenance": {
                    "kind": "marketplace",
                    "source": {
                        "path": "/private/provenance-source",
                        "apiToken": "fixture-provenance-secret",
                    },
                },
            },
        )
        self.assertTrue((plugin_root / ".codex-plugin" / "plugin.json").is_file())

        catalog = self.build(plugin_cli_data={"installed": [entry], "available": []})
        plugin = catalog["plugins"][0]
        plugin_capability = self.capability_row(catalog, kind="plugin")

        expected_cli_fields = {
            "auth_policy": "oauth",
            "install_policy": "allowed",
            "install_policy_source": "organization",
            "marketplace_name": "fixture-market",
            "provenance": {"kind": "marketplace"},
        }
        for record_kind, record in (
            ("plugin_facts", plugin),
            ("plugin_capability", plugin_capability),
        ):
            record_id = record.get("id")
            with self.subTest(
                record=record_id,
                record_kind=record_kind,
                section="cli_metadata",
            ):
                for key, expected in expected_cli_fields.items():
                    self.assertEqual(record.get(key), expected, key)
            with self.subTest(
                record=record_id,
                record_kind=record_kind,
                section="manifest_interface",
            ):
                interface = record.get("interface")
                self.assertIsInstance(interface, dict)
                self.assertEqual(interface.get("display_name"), "Normalized Plugin UI")
                self.assertEqual(
                    interface.get("short_description"),
                    "Normalized short description",
                )
                self.assertEqual(
                    interface.get("long_description"),
                    "Normalized long description",
                )
                self.assertEqual(interface.get("developer_name"), "Fixture Developer")
                self.assertEqual(interface.get("category"), "productivity")
                self.assertEqual(interface.get("capabilities"), ["summarize", "search"])
                self.assertEqual(interface.get("website_url"), "https://example.test/plugin")
                self.assertEqual(
                    interface.get("privacy_policy_url"),
                    "https://example.test/privacy",
                )
                self.assertEqual(
                    interface.get("terms_of_service_url"),
                    "https://example.test/terms",
                )
                self.assertEqual(
                    interface.get("default_prompt"),
                    ["First plugin prompt", "Second plugin prompt"],
                )
                self.assertEqual(interface.get("brand_color"), "#ABCDEF")
                self.assertEqual(interface.get("composer_icon"), "./composer.svg")
                self.assertEqual(interface.get("logo"), "./logo.png")
                self.assertEqual(interface.get("support_url"), "https://example.test/support")
                self.assertEqual(interface.get("brand_color_dark"), "#102030")
                self.assertEqual(
                    interface.get("screenshots"),
                    ["https://example.test/screenshots/one.png", "./screenshots/two.png"],
                )
                self.assertNotIn("ignoredFutureField", interface)
            with self.subTest(
                record=record_id,
                record_kind=record_kind,
                section="snake_case_only",
            ):
                interface = record.get("interface") or {}
                for camel_case in (
                    "authPolicy",
                    "installPolicy",
                    "installPolicySource",
                    "marketplaceName",
                    "displayName",
                    "shortDescription",
                    "longDescription",
                    "developerName",
                    "websiteURL",
                    "privacyPolicyURL",
                    "termsOfServiceURL",
                    "defaultPrompt",
                    "brandColor",
                    "composerIcon",
                    "supportURL",
                    "brandColorDark",
                ):
                    self.assertNotIn(camel_case, record)
                    self.assertNotIn(camel_case, interface)
        serialized = json.dumps(catalog, ensure_ascii=False, sort_keys=True)
        self.assertNotIn("fixture-provenance-secret", serialized)
        self.assertNotIn("/private/provenance-source", serialized)

    def test_invalid_plugin_metadata_types_are_dropped_and_lower_confidence(self):
        _plugin_root, entry = self.write_plugin(
            "invalid-metadata-types",
            manifest_overrides={
                "interface": {
                    "displayName": {"note": "raw-private-interface-value"},
                    "shortDescription": "Still valid",
                    "capabilities": "must-be-a-list",
                    "screenshots": [
                        "./valid.png",
                        {"note": "raw-private-screenshot-value"},
                    ],
                }
            },
            cli_overrides={
                "pluginId": "invalid-metadata-types",
                "authPolicy": {"note": "raw-private-auth-value"},
                "installPolicy": ["allowed"],
                "installPolicySource": 7,
                "marketplaceName": ["fixture-market"],
                "provenance": {
                    "kind": "marketplace",
                    "sourceKind": "/private/provenance-source-kind",
                },
            },
        )

        catalog = self.build(plugin_cli_data={"installed": [entry], "available": []})
        plugin = catalog["plugins"][0]
        plugin_capability = self.capability_row(catalog, kind="plugin")

        for record in (plugin, plugin_capability):
            with self.subTest(record=record["id"]):
                self.assertEqual(record["interface"], {"short_description": "Still valid"})
                self.assertIsNone(record.get("auth_policy"))
                self.assertIsNone(record.get("install_policy"))
                self.assertIsNone(record.get("install_policy_source"))
                self.assertIsNone(record.get("marketplace_name"))
                self.assertEqual(record.get("provenance"), {"kind": "marketplace"})
                self.assertEqual(record.get("evidence_confidence"), "low")
                self.assertTrue(record.get("warnings"))

        serialized = json.dumps(catalog, ensure_ascii=False, sort_keys=True)
        for private_value in (
            "raw-private-interface-value",
            "raw-private-screenshot-value",
            "raw-private-auth-value",
            "/private/provenance-source-kind",
        ):
            self.assertNotIn(private_value, serialized)

    def test_plugin_version_warning_requires_two_comparable_strict_semvers(self):
        _semver_root, semver = self.write_plugin(
            "semver-mismatch",
            manifest_overrides={"version": "2.0.0"},
            cli_overrides={"version": "1.0.0"},
        )
        _commit_root, commit = self.write_plugin(
            "commit-revision",
            manifest_overrides={"version": "2.0.0"},
            cli_overrides={"version": "abcdef123456"},
        )
        _build_root, build = self.write_plugin(
            "build-metadata",
            manifest_overrides={"version": "1.0.0+manifest"},
            cli_overrides={"version": "1.0.0+installed"},
        )
        _unicode_root, unicode_digits = self.write_plugin(
            "unicode-digits",
            manifest_overrides={"version": "2.0.0"},
            cli_overrides={"version": "1١.0.0"},
        )

        catalog = self.build(
            plugin_cli_data={
                "installed": [semver, commit, build, unicode_digits],
                "available": [],
            }
        )
        by_raw_id = {record["raw_id"]: record for record in catalog["plugins"]}

        with self.subTest(case="strict_semver_mismatch"):
            self.assertTrue(
                any(
                    "version mismatch" in warning
                    for warning in by_raw_id["semver-mismatch@fixture-market"]["warnings"]
                )
            )
        with self.subTest(case="commit_is_not_comparable"):
            self.assert_no_version_mismatch(by_raw_id["commit-revision@fixture-market"])
        with self.subTest(case="build_metadata_has_equal_precedence"):
            self.assert_no_version_mismatch(by_raw_id["build-metadata@fixture-market"])
        with self.subTest(case="unicode_digits_are_not_strict_semver"):
            self.assert_no_version_mismatch(by_raw_id["unicode-digits@fixture-market"])

    def test_cache_selection_uses_semver_precedence_and_warns_when_versions_are_incomparable(self):
        for version in ("1.0.0-alpha", "1.0.0"):
            self.write_json(
                self.cache_root
                / "market"
                / "cache-choice"
                / version
                / ".codex-plugin"
                / "plugin.json",
                {"name": "cache-choice", "version": version},
            )
        for version in ("abcdef123456", "rev-main"):
            self.write_json(
                self.cache_root
                / "market"
                / "incomparable-choice"
                / version
                / ".codex-plugin"
                / "plugin.json",
                {"name": "incomparable-choice", "version": version},
            )

        catalog = self.build()
        by_raw_id = {record["raw_id"]: record for record in catalog["plugins"]}

        with self.subTest(case="release_outranks_prerelease"):
            self.assertEqual(
                by_raw_id["cache-choice@market"]["discovered_version"],
                "1.0.0",
            )
        with self.subTest(case="incomparable_versions_warn"):
            warnings = by_raw_id["incomparable-choice@market"]["warnings"]
            self.assertTrue(
                any(
                    "semver" in warning.casefold()
                    and (
                        "not" in warning.casefold()
                        or "incomparable" in warning.casefold()
                    )
                    for warning in warnings
                ),
                warnings,
            )

    def test_installed_cache_backfill_prefers_matching_version_and_degrades_fallback_children(self):
        def write_cached_version(
            plugin_name: str,
            version: str,
            child_name: str,
        ) -> None:
            version_root = self.cache_root / "market" / plugin_name / version
            self.write_json(
                version_root / ".codex-plugin" / "plugin.json",
                {
                    "name": plugin_name,
                    "version": version,
                    "skills": ["skills/child/SKILL.md"],
                },
            )
            self.write_skill(
                version_root / "skills" / "child",
                name=child_name,
                description=f"Child from {version}",
            )

        write_cached_version("matching-backfill", "1.0.0+cache", "matching-child")
        write_cached_version("matching-backfill", "2.0.0", "future-child")
        write_cached_version("fallback-backfill", "1.0.0", "old-fallback-child")
        write_cached_version("fallback-backfill", "2.0.0", "fallback-child")

        matching_entry = {
            "pluginId": "matching-backfill@market",
            "name": "matching-backfill",
            "installed": True,
            "enabled": True,
            "version": "1.0.0+installed",
        }
        fallback_entry = {
            "pluginId": "fallback-backfill@market",
            "name": "fallback-backfill",
            "installed": True,
            "enabled": True,
            "version": "3.0.0",
        }

        catalog = self.build(
            plugin_cli_data={
                "installed": [matching_entry, fallback_entry],
                "available": [],
            }
        )
        plugins = {record["raw_id"]: record for record in catalog["plugins"]}
        children = {
            record["name"]: record
            for record in catalog["capabilities"]
            if record["kind"] == "skill"
        }

        matching = plugins["matching-backfill@market"]
        self.assertEqual(matching["discovered_version"], "1.0.0+cache")
        self.assertIn("matching-child", children)
        self.assertNotIn("future-child", children)
        self.assertEqual(children["matching-child"]["state"], "installed_enabled")
        self.assertEqual(children["matching-child"]["evidence_confidence"], "medium")
        self.assertFalse(
            any("cache manifest" in warning.casefold() for warning in matching["warnings"]),
            matching["warnings"],
        )

        fallback = plugins["fallback-backfill@market"]
        self.assertEqual(fallback["discovered_version"], "2.0.0")
        self.assertIn("fallback-child", children)
        self.assertNotIn("old-fallback-child", children)
        fallback_warning = "cache manifest does not match installed plugin version"
        self.assertTrue(
            any(fallback_warning in warning.casefold() for warning in fallback["warnings"]),
            fallback["warnings"],
        )
        self.assertEqual(children["fallback-child"]["evidence_confidence"], "low")
        self.assertEqual(children["fallback-child"]["state"], "cache_only")
        self.assertEqual(children["fallback-child"]["origin"], "cache")
        self.assertEqual(children["fallback-child"]["install_state"], "unknown")
        self.assertTrue(
            any(
                blocker.get("code") == "cache_manifest_version_unverified"
                for blocker in children["fallback-child"]["blockers"]
            ),
            children["fallback-child"]["blockers"],
        )
        self.assertTrue(
            any(
                fallback_warning in warning.casefold()
                for warning in children["fallback-child"]["warnings"]
            ),
            children["fallback-child"]["warnings"],
        )

    def test_skill_frontmatter_version_is_not_compared_with_plugin_version(self):
        plugin_root, entry = self.write_plugin(
            "skill-version",
            manifest_overrides={
                "version": "1.0.0",
                "skills": ["skills/child/SKILL.md"],
            },
            cli_overrides={"version": "1.0.0"},
        )
        self.write_skill(
            plugin_root / "skills" / "child",
            name="versioned-child",
            description="Versioned child",
            version="9.9.9",
        )

        catalog = self.build(plugin_cli_data={"installed": [entry], "available": []})
        child = self.capability_row(catalog, kind="skill", name="versioned-child")

        self.assert_no_version_mismatch(child)

    def test_same_name_skill_ids_use_relative_paths_and_are_stable_across_home_roots(self):
        def catalog_for(label: str) -> tuple[dict, Path]:
            home_root = self.root / label
            codex_home = home_root / "codex-home"
            for relative in ("alpha/helper", "beta/helper"):
                self.write_skill(
                    codex_home / "skills" / relative,
                    name="duplicate-name",
                    description=f"Fixture at {relative}",
                )
            catalog = self.build(
                codex_home=codex_home,
                agents_home=home_root / "agents-home",
                cache_root=home_root / "cache",
            )
            return catalog, codex_home

        first_catalog, first_home = catalog_for("first")
        second_catalog, second_home = catalog_for("second")

        def ids_by_relative_path(catalog: dict, codex_home: Path) -> dict[str, str]:
            rows = [
                row
                for row in catalog["capabilities"]
                if row["kind"] == "skill" and row["name"] == "duplicate-name"
            ]
            self.assertEqual(len(rows), 2)
            return {
                Path(row["evidence_paths"][0])
                .relative_to((codex_home / "skills").resolve())
                .as_posix(): row["id"]
                for row in rows
            }

        first_ids = ids_by_relative_path(first_catalog, first_home)
        second_ids = ids_by_relative_path(second_catalog, second_home)

        self.assertEqual(set(first_ids), {"alpha/helper/SKILL.md", "beta/helper/SKILL.md"})
        self.assertEqual(len(set(first_ids.values())), 2)
        self.assertEqual(first_ids, second_ids)

    def test_same_name_plugin_child_ids_are_relative_and_stable_across_plugin_roots(self):
        def catalog_for(label: str) -> tuple[dict, Path]:
            plugin_root = self.root / label / "plugin-root"
            skill_refs = []
            for relative in ("skills/alpha/helper", "skills/beta/helper"):
                skill_path, _ = self.write_skill(
                    plugin_root / relative,
                    name="duplicate-plugin-child",
                    description=f"Fixture at {relative}",
                )
                skill_refs.append(skill_path.relative_to(plugin_root).as_posix())
            self.write_json(
                plugin_root / ".codex-plugin" / "plugin.json",
                {
                    "name": "duplicate-plugin",
                    "version": "1.0.0",
                    "skills": skill_refs,
                },
            )
            entry = {
                "pluginId": "duplicate-plugin@fixture-market",
                "name": "duplicate-plugin",
                "installed": True,
                "enabled": True,
                "version": "1.0.0",
                "source": {"path": str(plugin_root)},
            }
            catalog = self.build(
                plugin_cli_data={"installed": [entry], "available": []},
                codex_home=self.root / label / "codex-home",
                agents_home=self.root / label / "agents-home",
                cache_root=self.root / label / "cache",
            )
            return catalog, plugin_root

        first_catalog, first_root = catalog_for("first-plugin-location")
        second_catalog, second_root = catalog_for("second-plugin-location")

        def ids_by_relative_path(catalog: dict, plugin_root: Path) -> dict[str, str]:
            rows = [
                row
                for row in catalog["capabilities"]
                if row["kind"] == "skill" and row["name"] == "duplicate-plugin-child"
            ]
            self.assertEqual(len(rows), 2)
            return {
                Path(row["evidence_paths"][0])
                .relative_to(plugin_root.resolve())
                .as_posix(): row["id"]
                for row in rows
            }

        first_ids = ids_by_relative_path(first_catalog, first_root)
        second_ids = ids_by_relative_path(second_catalog, second_root)

        self.assertEqual(
            set(first_ids),
            {"skills/alpha/helper/SKILL.md", "skills/beta/helper/SKILL.md"},
        )
        self.assertEqual(len(set(first_ids.values())), 2)
        self.assertEqual(first_ids, second_ids)

    def test_nested_project_skill_ids_include_the_repo_relative_source_root(self):
        def catalog_for(label: str) -> tuple[dict, Path]:
            repo_root = self.root / label / "repo"
            (repo_root / ".git").mkdir(parents=True)
            cwd = repo_root / "nested" / "worktree"
            cwd.mkdir(parents=True)
            for relative in (
                ".agents/skills/helper",
                "nested/.agents/skills/helper",
            ):
                self.write_skill(
                    repo_root / relative,
                    name="duplicate-project-skill",
                    description=f"Fixture at {relative}",
                )
            catalog = self.build(
                cwd=cwd,
                codex_home=self.root / label / "codex-home",
                agents_home=self.root / label / "agents-home",
                cache_root=self.root / label / "cache",
            )
            return catalog, repo_root

        first_catalog, first_root = catalog_for("first-project-location")
        second_catalog, second_root = catalog_for("second-project-location")

        def ids_by_repo_relative_path(catalog: dict, repo_root: Path) -> dict[str, str]:
            rows = [
                row
                for row in catalog["capabilities"]
                if row["kind"] == "skill" and row["name"] == "duplicate-project-skill"
            ]
            self.assertEqual(len(rows), 2)
            return {
                Path(row["evidence_paths"][0])
                .relative_to(repo_root.resolve())
                .as_posix(): row["id"]
                for row in rows
            }

        first_ids = ids_by_repo_relative_path(first_catalog, first_root)
        second_ids = ids_by_repo_relative_path(second_catalog, second_root)

        self.assertEqual(
            set(first_ids),
            {
                ".agents/skills/helper/SKILL.md",
                "nested/.agents/skills/helper/SKILL.md",
            },
        )
        self.assertEqual(len(set(first_ids.values())), 2)
        self.assertEqual(first_ids, second_ids)

    def test_extra_root_skill_ids_do_not_depend_on_argument_order(self):
        alpha_root = self.root / "alpha-extra-root"
        beta_root = self.root / "beta-extra-root"
        self.write_skill(
            alpha_root / "helper",
            name="alpha-extra",
            description="Alpha extra skill",
        )
        self.write_skill(
            beta_root / "helper",
            name="beta-extra",
            description="Beta extra skill",
        )

        first = self.build(extra_skill_roots=[alpha_root, beta_root])
        second = self.build(extra_skill_roots=[beta_root, alpha_root])

        names = {"alpha-extra", "beta-extra"}
        first_ids = {
            row["name"]: row["id"]
            for row in first["capabilities"]
            if row["name"] in names
        }
        second_ids = {
            row["name"]: row["id"]
            for row in second["capabilities"]
            if row["name"] in names
        }
        self.assertEqual(first_ids, second_ids)

    def test_same_basename_extra_roots_have_distinct_order_stable_skill_ids(self):
        first_root = self.root / "one" / "shared"
        second_root = self.root / "two" / "shared"
        for root, description in (
            (first_root, "First shared root"),
            (second_root, "Second shared root"),
        ):
            self.write_skill(
                root / "helper",
                name="same-extra",
                description=description,
            )

        first = self.build(extra_skill_roots=[first_root, second_root])
        second = self.build(extra_skill_roots=[second_root, first_root])

        def ids_by_description(catalog: dict) -> dict[str, str]:
            rows = [
                row
                for row in catalog["capabilities"]
                if row["kind"] == "skill" and row["name"] == "same-extra"
            ]
            self.assertEqual(len(rows), 2)
            return {str(row["description"]): str(row["id"]) for row in rows}

        first_ids = ids_by_description(first)
        second_ids = ids_by_description(second)
        self.assertEqual(len(set(first_ids.values())), 2)
        self.assertEqual(first_ids, second_ids)

    def test_extra_root_ids_are_portable_across_equivalent_home_layouts(self):
        def catalog_for(label: str) -> dict:
            home = self.root / label
            extra_root = home / "shared-extra"
            self.write_skill(
                extra_root / "helper",
                name="portable-extra",
                description="Portable extra skill",
            )
            return self.build(
                codex_home=home / ".codex",
                agents_home=home / ".agents",
                cache_root=home / "cache",
                extra_skill_roots=[extra_root],
            )

        first = self.capability_row(
            catalog_for("first-home"), kind="skill", name="portable-extra"
        )
        second = self.capability_row(
            catalog_for("second-home"), kind="skill", name="portable-extra"
        )
        self.assertEqual(first["id"], second["id"])

    def test_external_extra_root_ids_are_portable_across_relocation(self):
        def catalog_for(label: str) -> dict:
            host_root = self.root / f"host-{label}"
            external_root = self.root / f"mount-{label}" / "shared-extra"
            self.write_skill(
                external_root / "helper",
                name="portable-external",
                description="Portable external skill",
            )
            return self.build(
                codex_home=host_root / "home" / ".codex",
                agents_home=host_root / "home" / ".agents",
                cache_root=host_root / "cache",
                extra_skill_roots=[external_root],
            )

        first = self.capability_row(
            catalog_for("first"), kind="skill", name="portable-external"
        )
        second = self.capability_row(
            catalog_for("second"), kind="skill", name="portable-external"
        )
        self.assertEqual(first["id"], second["id"])

    def test_same_name_app_and_mcp_resources_have_path_unique_ids(self):
        plugin_root, entry = self.write_plugin(
            "duplicate-resources",
            manifest_overrides={
                "apps": ["apps/a.json", "apps/b.json"],
                "mcp": ["mcp/a.json", "mcp/b.json"],
            },
        )
        self.write_json(plugin_root / "apps" / "a.json", {"name": "same-app"})
        self.write_json(plugin_root / "apps" / "b.json", {"name": "same-app"})
        self.write_json(
            plugin_root / "mcp" / "a.json",
            {"name": "same-mcp", "url": "https://a.example.test/mcp"},
        )
        self.write_json(
            plugin_root / "mcp" / "b.json",
            {"name": "same-mcp", "url": "https://b.example.test/mcp"},
        )

        catalog = self.build(plugin_cli_data={"installed": [entry], "available": []})

        for kind, name in (("app", "same-app"), ("mcp", "same-mcp")):
            with self.subTest(kind=kind):
                rows = [
                    row
                    for row in catalog["capabilities"]
                    if row["kind"] == kind and row["name"] == name
                ]
                self.assertEqual(len(rows), 2)
                self.assertEqual(len({row["id"] for row in rows}), 2)

    def test_json_resource_array_reordering_does_not_change_app_or_mcp_ids(self):
        plugin_root, entry = self.write_plugin(
            "ordered-resources",
            manifest_overrides={
                "apps": ["apps/items.json"],
                "mcp": ["mcp/servers.json"],
            },
        )
        app_path = plugin_root / "apps" / "items.json"
        mcp_path = plugin_root / "mcp" / "servers.json"
        apps = [
            {"name": "alpha-app", "description": "Alpha"},
            {"name": "beta-app", "description": "Beta"},
        ]
        mcps = [
            {"name": "alpha-mcp", "url": "https://alpha.example.test/mcp"},
            {"name": "beta-mcp", "url": "https://beta.example.test/mcp"},
        ]
        self.write_json(app_path, apps)
        self.write_json(mcp_path, mcps)
        first = self.build(plugin_cli_data={"installed": [entry], "available": []})

        self.write_json(app_path, list(reversed(apps)))
        self.write_json(mcp_path, list(reversed(mcps)))
        second = self.build(plugin_cli_data={"installed": [entry], "available": []})

        names = {"alpha-app", "beta-app", "alpha-mcp", "beta-mcp"}
        first_ids = {
            row["name"]: row["id"]
            for row in first["capabilities"]
            if row["name"] in names
        }
        second_ids = {
            row["name"]: row["id"]
            for row in second["capabilities"]
            if row["name"] in names
        }
        self.assertEqual(set(first_ids), names)
        self.assertEqual(first_ids, second_ids)

    def test_same_name_inline_app_and_mcp_resources_have_unique_ids(self):
        _plugin_root, entry = self.write_plugin(
            "inline-resources",
            manifest_overrides={
                "apps": [
                    {"name": "same-inline-app", "description": "Alpha"},
                    {"name": "same-inline-app", "description": "Beta"},
                ],
                "mcp": [
                    {
                        "name": "same-inline-mcp",
                        "url": "https://alpha.example.test/mcp",
                    },
                    {
                        "name": "same-inline-mcp",
                        "url": "https://beta.example.test/mcp",
                    },
                ],
            },
        )
        catalog = self.build(
            plugin_cli_data={"installed": [entry], "available": []}
        )

        for kind, name in (
            ("app", "same-inline-app"),
            ("mcp", "same-inline-mcp"),
        ):
            with self.subTest(kind=kind):
                rows = [
                    row
                    for row in catalog["capabilities"]
                    if row["kind"] == kind and row["name"] == name
                ]
                self.assertEqual(len(rows), 2)
                self.assertEqual(len({row["id"] for row in rows}), 2)

    def test_inline_resource_id_does_not_change_when_a_same_name_sibling_is_added(self):
        plugin_root, entry = self.write_plugin(
            "stable-inline",
            manifest_overrides={
                "apps": [{"name": "same-app", "description": "Alpha"}],
            },
        )
        first_catalog = self.build(
            plugin_cli_data={"installed": [entry], "available": []}
        )
        first_alpha = next(
            row
            for row in first_catalog["capabilities"]
            if row["kind"] == "app" and row["description"] == "Alpha"
        )

        self.write_json(
            plugin_root / ".codex-plugin" / "plugin.json",
            {
                "name": "stable-inline",
                "version": "1.0.0",
                "apps": [
                    {"name": "same-app", "description": "Alpha"},
                    {"name": "same-app", "description": "Beta"},
                ],
            },
        )
        second_catalog = self.build(
            plugin_cli_data={"installed": [entry], "available": []}
        )
        second_alpha = next(
            row
            for row in second_catalog["capabilities"]
            if row["kind"] == "app" and row["description"] == "Alpha"
        )

        self.assertEqual(first_alpha["id"], second_alpha["id"])

    def test_available_plugin_cache_version_mismatch_degrades_children(self):
        cache_plugin_root = self.cache_root / "market" / "future-cache" / "2.0.0"
        self.write_json(
            cache_plugin_root / ".codex-plugin" / "plugin.json",
            {
                "name": "future-cache",
                "version": "2.0.0",
                "skills": ["skills/future/SKILL.md"],
            },
        )
        self.write_skill(
            cache_plugin_root / "skills" / "future",
            name="future-only",
            description="Only declared by the mismatched cache",
        )
        available = {
            "pluginId": "future-cache@market",
            "name": "future-cache",
            "installed": False,
            "version": "1.0.0",
        }

        catalog = self.build(
            plugin_cli_data={"installed": [], "available": [available]}
        )
        plugin = next(
            row for row in catalog["plugins"] if row["raw_id"] == "future-cache@market"
        )
        child = self.capability_row(catalog, kind="skill", name="future-only")

        self.assertEqual(plugin["discovered_version"], "1.0.0")
        self.assertEqual(child["state"], "cache_only")
        self.assertEqual(child["install_state"], "unknown")
        self.assertEqual(child["evidence_confidence"], "low")
        self.assertTrue(
            any(
                blocker.get("code") == "cache_manifest_version_unverified"
                for blocker in child["blockers"]
            )
        )

    def test_plugin_state_does_not_treat_string_booleans_as_truthy(self):
        catalog = self.build(
            plugin_cli_data={
                "plugins": [
                    {
                        "pluginId": "ghost@market",
                        "name": "ghost",
                        "installed": "false",
                        "enabled": "false",
                        "version": "1.0.0",
                    }
                ]
            }
        )

        plugin = next(row for row in catalog["plugins"] if row["raw_id"] == "ghost@market")
        self.assertEqual(plugin["state"], "available")
        self.assertIsNone(plugin["enabled"])

    def test_available_container_cannot_claim_an_installed_state(self):
        payload = {
            "installed": [],
            "available": [
                {
                    "pluginId": "ghost@market",
                    "name": "ghost",
                    "state": "installed_enabled",
                    "version": "1.0.0",
                }
            ],
        }
        self.assertTrue(
            capability_catalog._valid_cli_payload_shape("plugin_list", payload)
        )

        catalog = self.build(plugin_cli_data=payload)
        plugin = next(
            row for row in catalog["plugins"] if row["raw_id"] == "ghost@market"
        )
        self.assertEqual(plugin["state"], "available")
        self.assertIsNone(plugin["enabled"])

    def test_explicit_installed_false_overrides_a_conflicting_state_string(self):
        payload = {
            "plugins": [
                {
                    "pluginId": "ghost@market",
                    "name": "ghost",
                    "installed": False,
                    "state": "installed_enabled",
                    "version": "1.0.0",
                }
            ]
        }
        self.assertTrue(
            capability_catalog._valid_cli_payload_shape("plugin_list", payload)
        )

        catalog = self.build(plugin_cli_data=payload)
        plugin = next(
            row for row in catalog["plugins"] if row["raw_id"] == "ghost@market"
        )
        self.assertEqual(plugin["state"], "available")
        self.assertIsNone(plugin["enabled"])

    def test_live_collection_rejects_string_plugin_boolean_fields(self):
        outputs = {
            ("plugin", "list", "--available", "--json"): {
                "plugins": [
                    {
                        "pluginId": "ghost@market",
                        "installed": "false",
                        "enabled": "false",
                    }
                ]
            },
            ("plugin", "marketplace", "list", "--json"): {"marketplaces": []},
            ("mcp", "list", "--json"): {"servers": []},
        }

        def fake_runner(command, **_kwargs):
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(outputs[tuple(command[1:])]),
                stderr="",
            )

        result = capability_catalog.collect_live_sources(
            "/fixture/codex",
            runner=fake_runner,
        )

        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["source_health"]["plugin_list"], "partial")
        self.assertTrue(any("schema mismatch" in warning for warning in result["warnings"]))

    def test_app_capability_accessibility_is_explicitly_unknown(self):
        plugin_root, entry = self.write_plugin(
            "app-plugin",
            manifest_overrides={"apps": [{"name": "fixture-app", "path": "apps/app.json"}]},
        )
        self.write_json(
            plugin_root / "apps" / "app.json",
            {"name": "fixture-app", "description": "Fixture app"},
        )

        catalog = self.build(plugin_cli_data={"installed": [entry], "available": []})
        app = self.capability_row(catalog, kind="app", name="fixture-app")

        self.assertEqual(app.get("accessibility"), "unknown")

    def test_live_collection_never_invokes_an_app_list_command(self):
        calls: list[tuple[str, ...]] = []
        outputs = {
            ("plugin", "list", "--available", "--json"): {"plugins": []},
            ("plugin", "marketplace", "list", "--json"): {"marketplaces": []},
            ("mcp", "list", "--json"): {"servers": []},
        }

        def fake_runner(command, **_kwargs):
            arguments = tuple(command[1:])
            calls.append(arguments)
            self.assertIn(arguments, outputs)
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(outputs[arguments]),
                stderr="",
            )

        result = capability_catalog.collect_live_sources(
            "/fixture/codex",
            runner=fake_runner,
        )

        self.assertEqual(calls, list(outputs))
        self.assertNotIn(("app", "list", "--json"), calls)
        self.assertEqual(result["outcome"], "done")


if __name__ == "__main__":
    unittest.main()
