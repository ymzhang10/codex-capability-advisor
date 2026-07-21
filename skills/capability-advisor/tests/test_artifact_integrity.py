from __future__ import annotations

import contextlib
import hashlib
import inspect
import io
import json
import os
import re
import sys
import tempfile
import unittest
import uuid
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock


SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import capability_catalog  # noqa: E402


class ArtifactIntegrityTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.home = self.root / "home"
        self.codex_home = self.home / ".codex"
        self.agents_home = self.home / ".agents"
        self.workspace = self.root / "workspace"
        self.summary = self.root / "outside" / "summary.md"
        self.now = datetime(2026, 7, 15, 8, 0, tzinfo=timezone.utc)
        self.cli_path = self.root / "bin" / "codex"
        self.cli_path.parent.mkdir(parents=True)
        self.cli_path.write_bytes(b"fixture-cli")
        self.skill_path = self.codex_home / "skills" / "deploy" / "SKILL.md"
        self.skill_path.parent.mkdir(parents=True)
        self.skill_path.write_text("fixture skill body secret", encoding="utf-8")
        self.env_patch = mock.patch.dict(
            os.environ,
            {"HOME": str(self.home), "CODEX_HOME": str(self.codex_home)},
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.temporary_directory.cleanup()

    def require(self, name: str):
        self.assertTrue(
            hasattr(capability_catalog, name),
            f"capability_catalog.{name} is required by the artifact v2 contract",
        )
        return getattr(capability_catalog, name)

    def sample_catalog(self, fingerprint: str = "fixture-source-fingerprint"):
        capability = {
            "id": "skill:deploy",
            "kind": "skill",
            "name": "deploy helper",
            "parent_plugin_id": None,
            "origin": "local",
            "state": "local",
            "installed_version": None,
            "discovered_version": "1.0.0",
            "description": "deploy fixture",
            "keywords": ["deploy"],
            "default_prompts": [],
            "category": None,
            "capabilities": [],
            "repository": None,
            "license": None,
            "evidence_paths": [str(self.skill_path)],
            "content_hash": None,
            "auth_status": None,
            "warnings": [],
            "evidence_confidence": "high",
            "last_checked_at": "2026-07-15T08:00:00Z",
            "install_state": "installed",
            "enabled": None,
            "authenticated": None,
            "reachable": None,
            "tools_visible": None,
            "callable": None,
            "session_visible": None,
            "scope": {"type": "user", "root": str(self.codex_home)},
            "runtime_target_ids": [],
            "blockers": [],
            "runtime_confidence": "unknown",
        }
        return {
            "schema_version": 1,
            "schema_revision": 2,
            "generated_at": "2026-07-15T08:00:00Z",
            "fingerprint": fingerprint,
            "codex_cli": {"path": str(self.cli_path), "version": "0.144.2"},
            "source_health": {
                "plugin_list": "done",
                "marketplace_list": "done",
                "mcp_list": "done",
                "filesystem": "done",
                "runtime_skills": "fallback",
            },
            "plugins": [],
            "capabilities": [capability],
            "mcp_servers": [],
            "runtime_targets": [],
            "warnings": [],
            "counts": {"plugins": 0, "capabilities": 1, "warnings": 0},
        }

    def publish(self, catalog=None, *, now=None, force=False, dry_run=False):
        return capability_catalog.refresh_artifacts(
            workspace=self.workspace,
            summary_path=self.summary,
            catalog=catalog or self.sample_catalog(),
            source_outcome="done",
            force=force,
            dry_run=dry_run,
            now=now or self.now,
        )

    def state(self):
        return json.loads((self.workspace / "state.json").read_text(encoding="utf-8"))

    def artifact_paths(self):
        return {
            "catalog_json": self.workspace / "catalog.json",
            "catalog_markdown": self.workspace / "catalog.md",
            "summary": self.summary,
            "state": self.workspace / "state.json",
        }

    def snapshot(self):
        return {
            path: path.read_bytes()
            for path in self.artifact_paths().values()
            if path.is_file()
        }

    def invoke_main(self, arguments):
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            exit_code = capability_catalog.main(arguments)
        self.assertEqual(errors.getvalue(), "")
        return exit_code, json.loads(output.getvalue())

    def test_portable_defaults_have_no_hard_coded_user_path(self):
        source = Path(capability_catalog.__file__).read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"/Users/[A-Za-z0-9._-]+(?:/|$)", source),
            "production code must not hard-code a macOS user home",
        )
        self.assertEqual(
            capability_catalog.DEFAULT_WORKSPACE.name,
            "capability-advisor",
        )
        self.assertEqual(capability_catalog.DEFAULT_SUMMARY_PATH.name, "Codex-插件清单.md")

    def test_all_read_commands_accept_an_explicit_summary_target(self):
        for function_name in (
            "status_from_artifacts",
            "status_from_live_collection",
            "query_catalog",
            "inventory_catalog",
        ):
            with self.subTest(function=function_name):
                parameters = inspect.signature(
                    getattr(capability_catalog, function_name)
                ).parameters
                self.assertIn("summary_path", parameters)

        parser = capability_catalog.build_parser()
        for arguments in (
            ["status", "--json"],
            ["query", "--term", "fixture"],
            ["inventory"],
        ):
            with self.subTest(command=arguments[0]):
                parsed = parser.parse_args(
                    [*arguments, "--summary-path", str(self.summary)]
                )
                self.assertEqual(parsed.summary_path, self.summary)

    def test_first_rebuild_writes_state_v2_generation_and_four_hash_records(self):
        result = self.publish()
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["artifact_status"], "valid")
        self.assertEqual(result["previous_artifact_status"], "missing")
        state = self.state()
        self.assertEqual(state["state_schema_version"], 2)
        self.assertEqual(state["self_hash_algorithm"], "sha256-with-self-field-zeroed-v1")
        self.assertEqual(state["source_fingerprint"], "fixture-source-fingerprint")
        self.assertEqual(state["cheap_source_scope_version"], 1)
        self.assertRegex(state["cheap_source_fingerprint"], r"^[0-9a-f]{64}$")
        generation_id = state["generation_id"]
        uuid.UUID(generation_id)
        self.assertEqual(result["generation_id"], generation_id)
        catalog = json.loads((self.workspace / "catalog.json").read_text(encoding="utf-8"))
        self.assertEqual(catalog["schema_version"], 1)
        self.assertEqual(catalog["schema_revision"], 2)
        self.assertEqual(catalog["generation_id"], generation_id)
        self.assertIn(generation_id, (self.workspace / "catalog.md").read_text(encoding="utf-8"))
        self.assertIn(generation_id, self.summary.read_text(encoding="utf-8"))
        self.assertEqual(set(state["artifacts"]), set(self.artifact_paths()))
        for name, path in self.artifact_paths().items():
            record = state["artifacts"][name]
            self.assertEqual(record["path"], str(path.resolve()))
            self.assertEqual(record["size"], len(path.read_bytes()))
            self.assertRegex(record["sha256"], r"^[0-9a-f]{64}$")
            if name != "state":
                self.assertEqual(
                    record["sha256"],
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                )

    def test_validator_accepts_fresh_v2_and_returns_single_trusted_catalog(self):
        validate = self.require("validate_artifacts")
        self.publish()
        result = validate(self.workspace, summary_path=self.summary, now=self.now + timedelta(hours=1))
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["artifact_valid"])
        self.assertEqual(result["age_seconds"], 3600.0)
        self.assertEqual(result["trusted_catalog"]["generation_id"], self.state()["generation_id"])

    def test_state_non_hash_tamper_is_self_hash_mismatch_and_untrusted(self):
        validate = self.require("validate_artifacts")
        self.publish()
        state = self.state()
        state["reason_for_tamper"] = "fixture"
        (self.workspace / "state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "state_self_hash_mismatch")
        self.assertFalse(result["artifact_valid"])
        self.assertIsNone(result["trusted_catalog"])

    def test_state_corrupt_is_blocked(self):
        validate = self.require("validate_artifacts")
        self.publish()
        (self.workspace / "state.json").write_text("{not-json", encoding="utf-8")
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "state_corrupt")
        self.assertIsNone(result["trusted_catalog"])

    def test_catalog_hash_tamper_is_untrusted(self):
        validate = self.require("validate_artifacts")
        self.publish()
        with (self.workspace / "catalog.json").open("a", encoding="utf-8") as handle:
            handle.write(" \n")
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "artifact_hash_mismatch")
        self.assertIsNone(result["trusted_catalog"])

    def test_markdown_hash_tamper_is_partial_but_catalog_remains_trusted(self):
        validate = self.require("validate_artifacts")
        self.publish()
        with (self.workspace / "catalog.md").open("a", encoding="utf-8") as handle:
            handle.write("\nfixture docs tamper\n")
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "artifact_hash_mismatch")
        self.assertFalse(result["artifact_valid"])
        self.assertIsNotNone(result["trusted_catalog"])
        self.assertEqual(result["details"]["damaged_artifacts"], ["catalog_markdown"])

    def test_deleted_summary_is_missing_but_catalog_remains_trusted(self):
        validate = self.require("validate_artifacts")
        self.publish()
        self.summary.unlink()
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "missing")
        self.assertIsNotNone(result["trusted_catalog"])
        self.assertIn("summary", result["details"]["damaged_artifacts"])

    def test_mixed_markdown_generation_is_detected_before_hash_mismatch(self):
        validate = self.require("validate_artifacts")
        self.publish()
        generation = self.state()["generation_id"]
        markdown_path = self.workspace / "catalog.md"
        markdown_path.write_text(
            markdown_path.read_text(encoding="utf-8").replace(generation, str(uuid.uuid4())),
            encoding="utf-8",
        )
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "mixed_generation")
        self.assertIsNotNone(result["trusted_catalog"])

    def test_missing_generation_is_untrusted(self):
        validate = self.require("validate_artifacts")
        result = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(result["status"], "missing")
        self.assertFalse(result["artifact_valid"])
        self.assertIsNone(result["trusted_catalog"])

    def test_clean_skip_keeps_generation_and_all_bytes(self):
        self.publish()
        before = self.snapshot()
        generation = self.state()["generation_id"]
        result = self.publish(now=self.now + timedelta(hours=1))
        self.assertEqual(result["outcome"], "clean-skip")
        self.assertEqual(result["generation_id"], generation)
        self.assertEqual(self.snapshot(), before)

    def test_force_refresh_creates_new_generation(self):
        self.publish()
        old_generation = self.state()["generation_id"]
        result = self.publish(force=True, now=self.now + timedelta(minutes=1))
        self.assertEqual(result["outcome"], "done")
        self.assertNotEqual(result["generation_id"], old_generation)
        self.assertEqual(result["generation_id"], self.state()["generation_id"])

    def test_healthy_refresh_rebuilds_docs_only_damage_instead_of_clean_skip(self):
        self.publish()
        old_generation = self.state()["generation_id"]
        with (self.workspace / "catalog.md").open("a", encoding="utf-8") as handle:
            handle.write("tamper")
        result = self.publish(now=self.now + timedelta(minutes=1))
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["artifact_status"], "valid")
        self.assertEqual(
            result["previous_artifact_status"],
            "artifact_hash_mismatch",
        )
        self.assertNotEqual(result["generation_id"], old_generation)
        self.assertEqual(
            self.require("validate_artifacts")(
                self.workspace, summary_path=self.summary
            )["status"],
            "valid",
        )

    def test_authoritative_partial_preserves_valid_previous_generation(self):
        self.publish()
        before = self.snapshot()
        partial = self.sample_catalog("partial-fingerprint")
        partial["source_health"]["marketplace_list"] = "partial"
        result = capability_catalog.refresh_artifacts(
            workspace=self.workspace,
            summary_path=self.summary,
            catalog=partial,
            source_outcome="partial",
            force=True,
            now=self.now + timedelta(hours=1),
        )
        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["source_health"], partial["source_health"])
        self.assertEqual(self.snapshot(), before)

    def test_authoritative_partial_with_untrusted_previous_catalog_is_blocked(self):
        self.publish()
        with (self.workspace / "catalog.json").open("a", encoding="utf-8") as handle:
            handle.write(" \n")
        before = self.snapshot()
        partial = self.sample_catalog("partial-fingerprint")
        partial["source_health"]["mcp_list"] = "partial"
        result = capability_catalog.refresh_artifacts(
            workspace=self.workspace,
            summary_path=self.summary,
            catalog=partial,
            source_outcome="partial",
            force=True,
            now=self.now + timedelta(hours=1),
        )
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(self.snapshot(), before)

    def test_dry_run_is_zero_write_even_for_missing_generation(self):
        result = self.publish(dry_run=True)
        self.assertEqual(result["outcome"], "done")
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["artifact_status"], "missing")
        self.assertEqual(result["would_artifact_status"], "valid")
        self.assertFalse(self.workspace.exists())
        self.assertFalse(self.summary.exists())

    def test_post_publication_validation_failure_raises_publication_error(self):
        real_publish = capability_catalog._publish_artifacts

        def tamper_catalog():
            with (self.workspace / "catalog.json").open("a", encoding="utf-8") as handle:
                handle.write(" \n")

        def publish_then_tamper(documents, post_publish_validate=None):
            if post_publish_validate is None:
                real_publish(documents)
                tamper_catalog()
                return

            def tamper_then_validate():
                tamper_catalog()
                post_publish_validate()

            real_publish(
                documents,
                post_publish_validate=tamper_then_validate,
            )

        with mock.patch.object(
            capability_catalog,
            "_publish_artifacts",
            side_effect=publish_then_tamper,
        ):
            with self.assertRaisesRegex(
                capability_catalog.ArtifactPublicationError,
                "published artifact validation failed",
            ):
                self.publish()

    def test_post_publication_validation_failure_restores_previous_generation(self):
        self.publish()
        before = self.snapshot()
        previous_generation = self.state()["generation_id"]
        real_publish = capability_catalog._publish_artifacts

        def tamper_catalog():
            with (self.workspace / "catalog.json").open("a", encoding="utf-8") as handle:
                handle.write(" \n")

        def publish_then_tamper(documents, post_publish_validate=None):
            if post_publish_validate is None:
                real_publish(documents)
                tamper_catalog()
                return

            def tamper_then_validate():
                tamper_catalog()
                post_publish_validate()

            real_publish(
                documents,
                post_publish_validate=tamper_then_validate,
            )

        with mock.patch.object(
            capability_catalog,
            "_publish_artifacts",
            side_effect=publish_then_tamper,
        ):
            with self.assertRaisesRegex(
                capability_catalog.ArtifactPublicationError,
                "published artifact validation failed",
            ):
                self.publish(force=True, now=self.now + timedelta(minutes=1))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.state()["generation_id"], previous_generation)

    def test_legacy_state_is_partial_but_not_trusted_for_routing(self):
        validate = self.require("validate_artifacts")
        self.workspace.mkdir(parents=True)
        catalog = self.sample_catalog()
        (self.workspace / "catalog.json").write_text(
            json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        (self.workspace / "catalog.md").write_text("legacy docs\n", encoding="utf-8")
        self.summary.parent.mkdir(parents=True)
        self.summary.write_text("legacy summary\n", encoding="utf-8")
        (self.workspace / "state.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "generated_at": "2026-07-15T08:00:00Z",
                    "fingerprint": catalog["fingerprint"],
                    "catalog_path": str(self.workspace / "catalog.json"),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        validation = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(validation["status"], "legacy_unverified")
        self.assertIsNone(validation["trusted_catalog"])
        query = capability_catalog.query_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
            terms=["deploy"],
        )
        self.assertEqual(query["outcome"], "partial")
        self.assertEqual(query["count"], 0)
        self.assertEqual(query["candidates"], [])

    def test_catalog_only_legacy_query_and_inventory_are_partial_without_rows(self):
        self.workspace.mkdir(parents=True)
        (self.workspace / "catalog.json").write_text(
            json.dumps(self.sample_catalog(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        query = capability_catalog.query_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
            terms=["deploy"],
        )
        inventory = capability_catalog.inventory_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
        )
        for result in (query, inventory):
            self.assertEqual(result["outcome"], "partial")
            self.assertEqual(result["artifact_status"], "legacy_unverified")
            self.assertFalse(result["artifact_valid"])
            self.assertEqual(result["count"], 0)
            self.assertEqual(result["source_health"], {})

    def test_query_docs_damage_is_partial_and_uses_validator_catalog_without_second_read(self):
        self.publish()
        with (self.workspace / "catalog.md").open("a", encoding="utf-8") as handle:
            handle.write("tamper")
        catalog_path = (self.workspace / "catalog.json").resolve()
        real_read_bytes = Path.read_bytes
        reads = 0

        def tracked_read_bytes(path):
            nonlocal reads
            if path.resolve() == catalog_path:
                reads += 1
                if reads > 1:
                    raise AssertionError("catalog was read again after validation")
            return real_read_bytes(path)

        with mock.patch.object(Path, "read_bytes", tracked_read_bytes):
            result = capability_catalog.query_catalog(
                workspace=self.workspace,
                summary_path=self.summary,
                terms=["deploy"],
            )
        self.assertEqual(reads, 1)
        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["artifact_status"], "artifact_hash_mismatch")

    def test_inventory_docs_damage_is_partial_and_readable(self):
        self.publish()
        self.summary.unlink()
        result = capability_catalog.inventory_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
        )
        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["artifact_status"], "missing")

    def test_query_and_inventory_block_untrusted_catalog_without_rows(self):
        self.publish()
        with (self.workspace / "catalog.json").open("a", encoding="utf-8") as handle:
            handle.write(" \n")
        query = capability_catalog.query_catalog(workspace=self.workspace, terms=["deploy"])
        inventory = capability_catalog.inventory_catalog(workspace=self.workspace)
        self.assertEqual(query["outcome"], "blocked")
        self.assertEqual(query["candidates"], [])
        self.assertEqual(inventory["outcome"], "blocked")
        self.assertEqual(inventory["items"], [])

    def test_empty_workspace_status_is_partial_and_requests_safe_refresh(self):
        result = capability_catalog.status_from_artifacts(
            self.workspace,
            summary_path=self.summary,
            now=self.now,
        )

        self.assertEqual(result["outcome"], "partial")
        self.assertFalse(result["fresh"])
        self.assertEqual(result["artifact_status"], "missing")
        self.assertFalse(result["artifact_valid"])
        self.assertTrue(result["refresh_required"])

    def test_empty_workspace_live_status_is_partial_and_requests_safe_refresh(self):
        result = capability_catalog.status_from_live_collection(
            workspace=self.workspace,
            summary_path=self.summary,
            catalog=self.sample_catalog(),
            source_outcome="done",
            warnings=[],
            now=self.now,
        )

        self.assertEqual(result["outcome"], "partial")
        self.assertFalse(result["fresh"])
        self.assertEqual(result["artifact_status"], "missing")
        self.assertFalse(result["artifact_valid"])
        self.assertTrue(result["live_checked"])
        self.assertIsNone(result["source_current"])
        self.assertTrue(result["refresh_required"])

    def test_default_status_is_fast_read_only_and_calls_no_live_or_publisher(self):
        self.publish()
        before = self.snapshot()
        with mock.patch.object(
            capability_catalog,
            "collect_current_catalog",
            side_effect=AssertionError("fast status called live collection"),
        ), mock.patch.object(
            capability_catalog,
            "discover_codex_cli",
            side_effect=AssertionError("fast status discovered CLI"),
        ), mock.patch.object(
            capability_catalog,
            "_publish_artifacts",
            side_effect=AssertionError("fast status published artifacts"),
        ), mock.patch.object(
            capability_catalog,
            "_utc_now",
            return_value=self.now,
        ):
            code, result = self.invoke_main(
                [
                    "status",
                    "--json",
                    "--workspace",
                    str(self.workspace),
                    "--summary-path",
                    str(self.summary),
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(result["validation_scope"], "fast")
        self.assertFalse(result["live_checked"])
        self.assertTrue(result["artifact_valid"])
        self.assertIsNone(result["source_current"])
        self.assertTrue(result["cheap_source_match"])
        self.assertFalse(result["refresh_required"])
        self.assertEqual(self.snapshot(), before)

    def test_default_status_reports_expired_valid_generation_as_partial(self):
        self.publish()
        expired_now = self.now + timedelta(
            seconds=capability_catalog.FRESH_SECONDS + 1
        )
        with mock.patch.object(
            capability_catalog,
            "collect_current_catalog",
            side_effect=AssertionError("fast status called live collection"),
        ), mock.patch.object(
            capability_catalog,
            "discover_codex_cli",
            side_effect=AssertionError("fast status discovered CLI"),
        ), mock.patch.object(
            capability_catalog,
            "_publish_artifacts",
            side_effect=AssertionError("fast status published artifacts"),
        ), mock.patch.object(
            capability_catalog,
            "_utc_now",
            return_value=expired_now,
        ):
            code, result = self.invoke_main(
                [
                    "status",
                    "--json",
                    "--workspace",
                    str(self.workspace),
                    "--summary-path",
                    str(self.summary),
                ]
            )

        self.assertEqual(code, 2)
        self.assertEqual(result["outcome"], "partial")
        self.assertEqual(result["reason"], "catalog older than 24 hours")
        self.assertTrue(result["artifact_valid"])
        self.assertTrue(result["cheap_source_match"])
        self.assertTrue(result["refresh_required"])
        self.assertFalse(result["live_checked"])

    def test_live_status_reports_source_current_true_false_and_null_without_publish(self):
        self.publish()
        cases = (
            (self.sample_catalog(), "done", True),
            (self.sample_catalog("changed-source"), "done", False),
            (self.sample_catalog("unknown-source"), "partial", None),
        )
        for catalog, source_outcome, expected in cases:
            with self.subTest(expected=expected), mock.patch.object(
                capability_catalog,
                "collect_current_catalog",
                return_value=(catalog, source_outcome, []),
            ) as collect, mock.patch.object(
                capability_catalog,
                "_publish_artifacts",
                side_effect=AssertionError("live status published artifacts"),
            ):
                _code, result = self.invoke_main(
                    [
                        "status",
                        "--live",
                        "--json",
                        "--workspace",
                        str(self.workspace),
                        "--summary-path",
                        str(self.summary),
                    ]
                )
            collect.assert_called_once()
            self.assertEqual(result["validation_scope"], "live")
            self.assertTrue(result["live_checked"])
            self.assertIs(result["source_current"], expected)

    def test_live_status_never_claims_source_current_from_untrusted_state(self):
        self.publish()
        state = self.state()
        state["tampered"] = True
        (self.workspace / "state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        result = capability_catalog.status_from_live_collection(
            workspace=self.workspace,
            summary_path=self.summary,
            catalog=self.sample_catalog(),
            source_outcome="done",
            warnings=[],
            now=self.now,
        )
        self.assertEqual(result["outcome"], "blocked")
        self.assertFalse(result["artifact_valid"])
        self.assertIsNone(result["source_current"])

    def test_live_status_legacy_unverified_source_current_is_null(self):
        for mode in ("catalog_only", "legacy_state"):
            with self.subTest(mode=mode):
                workspace = self.root / mode / "workspace"
                summary = self.root / mode / "summary.md"
                workspace.mkdir(parents=True)
                catalog = self.sample_catalog()
                (workspace / "catalog.json").write_text(
                    json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
                if mode == "legacy_state":
                    (workspace / "state.json").write_text(
                        json.dumps(
                            {
                                "schema_version": 1,
                                "generated_at": "2026-07-15T08:00:00Z",
                                "fingerprint": catalog["fingerprint"],
                                "catalog_path": str(
                                    (workspace / "catalog.json").resolve()
                                ),
                            },
                            ensure_ascii=False,
                            indent=2,
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                result = capability_catalog.status_from_live_collection(
                    workspace=workspace,
                    summary_path=summary,
                    catalog=catalog,
                    source_outcome="done",
                    warnings=[],
                    now=self.now,
                )
                self.assertEqual(result["artifact_status"], "legacy_unverified")
                self.assertEqual(result["outcome"], "partial")
                self.assertTrue(result["refresh_required"])
                self.assertIsNone(result["source_current"])

    def test_cheap_fingerprint_uses_only_relevant_stats_and_never_reads_content(self):
        compute = self.require("compute_cheap_source_fingerprint")
        config = self.codex_home / "config.toml"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("fixture-config-secret", encoding="utf-8")
        manifest = self.codex_home / "plugins" / "cache" / "p" / ".codex-plugin" / "plugin.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("fixture-manifest-secret", encoding="utf-8")
        with mock.patch.object(
            Path,
            "read_text",
            side_effect=AssertionError("cheap fingerprint read text"),
        ), mock.patch.object(
            Path,
            "read_bytes",
            side_effect=AssertionError("cheap fingerprint read bytes"),
        ):
            first = compute(
                catalog=self.sample_catalog(),
                codex_home=self.codex_home,
                agents_home=self.agents_home,
            )
        unrelated = self.codex_home / "skills" / "deploy" / "notes.txt"
        unrelated.write_text("unrelated", encoding="utf-8")
        second = compute(
            catalog=self.sample_catalog(),
            codex_home=self.codex_home,
            agents_home=self.agents_home,
        )
        self.assertEqual(first, second)
        os.utime(config, ns=(config.stat().st_atime_ns, config.stat().st_mtime_ns + 1_000_000))
        third = compute(
            catalog=self.sample_catalog(),
            codex_home=self.codex_home,
            agents_home=self.agents_home,
        )
        self.assertNotEqual(second, third)
        self.assertRegex(third, r"^[0-9a-f]{64}$")

    def test_fast_status_detects_new_sibling_openai_metadata_file(self):
        self.publish()
        before = capability_catalog.status_from_artifacts(
            self.workspace,
            summary_path=self.summary,
            now=self.now,
        )
        metadata = self.skill_path.parent / "agents" / "openai.yaml"
        metadata.parent.mkdir()
        metadata.write_text(
            "interface:\n  display_name: Added later\n",
            encoding="utf-8",
        )

        after = capability_catalog.status_from_artifacts(
            self.workspace,
            summary_path=self.summary,
            now=self.now,
        )

        self.assertTrue(before["cheap_source_match"])
        self.assertFalse(after["cheap_source_match"])
        self.assertFalse(after["fresh"])
        self.assertTrue(after["refresh_required"])

    def test_cheap_fingerprint_is_order_and_absolute_root_independent(self):
        compute = self.require("compute_cheap_source_fingerprint")
        fixed_ns = 1_700_000_000_000_000_000

        def fixture(base: Path, reverse: bool):
            codex = base / ".codex"
            agents = base / ".agents"
            paths = [
                codex / "config.toml",
                codex / "skills" / "a" / "SKILL.md",
                agents / "skills" / "b" / "SKILL.md",
                codex / "plugins" / "cache" / "p" / ".codex-plugin" / "plugin.json",
            ]
            for path in reversed(paths) if reverse else paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("same-size", encoding="utf-8")
                os.utime(path, ns=(fixed_ns, fixed_ns))
            return codex, agents

        first_codex, first_agents = fixture(self.root / "first-user", False)
        second_codex, second_agents = fixture(self.root / "second-user", True)
        first = compute(codex_home=first_codex, agents_home=first_agents)
        second = compute(codex_home=second_codex, agents_home=second_agents)
        self.assertEqual(first, second)

    def test_cheap_fingerprint_includes_a_non_leaking_evidence_path_anchor(self):
        compute = self.require("compute_cheap_source_fingerprint")
        fixed_ns = 1_700_000_000_000_000_000
        first_path = self.root / "external-one" / "resource.json"
        second_path = self.root / "external-two" / "resource.json"
        for path in (first_path, second_path):
            path.parent.mkdir(parents=True)
            path.write_text("same-size", encoding="utf-8")
            os.utime(path, ns=(fixed_ns, fixed_ns))
        first_catalog = self.sample_catalog()
        second_catalog = deepcopy(first_catalog)
        first_catalog["capabilities"][0]["evidence_paths"] = [str(first_path)]
        second_catalog["capabilities"][0]["evidence_paths"] = [str(second_path)]
        first = compute(
            catalog=first_catalog,
            codex_home=self.codex_home,
            agents_home=self.agents_home,
            cli_path=None,
        )
        second = compute(
            catalog=second_catalog,
            codex_home=self.codex_home,
            agents_home=self.agents_home,
            cli_path=None,
        )
        self.assertNotEqual(first, second)

    def test_cheap_fingerprint_tracks_skill_add_delete_in_catalog_scopes(self):
        compute = self.require("compute_cheap_source_fingerprint")
        for scope_type in ("repo", "admin", "system", "extra"):
            with self.subTest(scope_type=scope_type):
                scope_root = self.root / f"{scope_type}-scope"
                skill_root = (
                    scope_root / ".agents" / "skills"
                    if scope_type == "repo"
                    else scope_root
                )
                existing = skill_root / "existing" / "SKILL.md"
                existing.parent.mkdir(parents=True)
                existing.write_text("existing skill", encoding="utf-8")
                catalog = self.sample_catalog()
                catalog["capabilities"][0]["scope"] = {
                    "type": scope_type,
                    "root": str(scope_root),
                }
                catalog["capabilities"][0]["evidence_paths"] = [str(existing)]
                baseline = compute(
                    catalog=catalog,
                    codex_home=self.codex_home,
                    agents_home=self.agents_home,
                    cli_path=None,
                )
                added = skill_root / "new" / "SKILL.md"
                added.parent.mkdir(parents=True)
                added.write_text("new skill body", encoding="utf-8")
                changed = compute(
                    catalog=catalog,
                    codex_home=self.codex_home,
                    agents_home=self.agents_home,
                    cli_path=None,
                )
                self.assertNotEqual(baseline, changed)
                added.unlink()
                restored = compute(
                    catalog=catalog,
                    codex_home=self.codex_home,
                    agents_home=self.agents_home,
                    cli_path=None,
                )
                self.assertEqual(baseline, restored)

    def test_cheap_fingerprint_tracks_plugin_manifest_skill_and_declaration_json(self):
        compute = self.require("compute_cheap_source_fingerprint")
        plugin_root = self.root / "plugin-scope"
        manifest = plugin_root / ".codex-plugin" / "plugin.json"
        existing_skill = plugin_root / "skills" / "existing" / "SKILL.md"
        declaration = plugin_root / "apps" / "existing.json"
        for path, body in (
            (manifest, "{}"),
            (existing_skill, "existing skill"),
            (declaration, "{}"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        catalog = self.sample_catalog()
        catalog["capabilities"][0]["scope"] = {
            "type": "plugin",
            "root": str(plugin_root),
        }
        catalog["capabilities"][0]["evidence_paths"] = [
            str(manifest),
            str(existing_skill),
            str(declaration),
        ]
        baseline = compute(
            catalog=catalog,
            codex_home=self.codex_home,
            agents_home=self.agents_home,
            cli_path=None,
        )
        for relative, body in (
            (Path("skills/new/SKILL.md"), "new skill"),
            (Path("apps/new.json"), "{}"),
        ):
            with self.subTest(relative=str(relative)):
                added = plugin_root / relative
                added.parent.mkdir(parents=True, exist_ok=True)
                added.write_text(body, encoding="utf-8")
                changed = compute(
                    catalog=catalog,
                    codex_home=self.codex_home,
                    agents_home=self.agents_home,
                    cli_path=None,
                )
                self.assertNotEqual(baseline, changed)
                added.unlink()
                restored = compute(
                    catalog=catalog,
                    codex_home=self.codex_home,
                    agents_home=self.agents_home,
                    cli_path=None,
                )
                self.assertEqual(baseline, restored)

    def test_cheap_fingerprint_catalog_scope_is_absolute_root_independent(self):
        compute = self.require("compute_cheap_source_fingerprint")
        fixed_ns = 1_700_000_000_000_000_000

        def scoped_catalog(base: Path):
            skill = base / ".agents" / "skills" / "existing" / "SKILL.md"
            skill.parent.mkdir(parents=True)
            skill.write_text("same-size", encoding="utf-8")
            os.utime(skill, ns=(fixed_ns, fixed_ns))
            catalog = self.sample_catalog()
            catalog["capabilities"][0]["scope"] = {
                "type": "repo",
                "root": str(base),
            }
            catalog["capabilities"][0]["evidence_paths"] = [str(skill)]
            return catalog

        first = compute(
            catalog=scoped_catalog(self.root / "first-repo"),
            codex_home=self.codex_home,
            agents_home=self.agents_home,
            cli_path=None,
        )
        second = compute(
            catalog=scoped_catalog(self.root / "second-repo"),
            codex_home=self.codex_home,
            agents_home=self.agents_home,
            cli_path=None,
        )
        self.assertEqual(first, second)

    def test_v2_state_cannot_downgrade_to_legacy_and_trust_tampered_catalog(self):
        validate = self.require("validate_artifacts")
        self.publish()
        state = self.state()
        state["state_schema_version"] = 1
        (self.workspace / "state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        catalog = json.loads(
            (self.workspace / "catalog.json").read_text(encoding="utf-8")
        )
        catalog["capabilities"][0]["name"] = "tampered candidate"
        (self.workspace / "catalog.json").write_text(
            json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        validation = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(validation["status"], "state_self_hash_mismatch")
        self.assertIsNone(validation["trusted_catalog"])
        query = capability_catalog.query_catalog(
            workspace=self.workspace,
            terms=["tampered"],
        )
        self.assertEqual(query["outcome"], "blocked")
        self.assertEqual(query["candidates"], [])

    def test_deleted_v2_state_and_stripped_catalog_do_not_expose_forged_candidates(self):
        self.publish()
        catalog_path = self.workspace / "catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        catalog.pop("generation_id")
        forged = deepcopy(catalog["capabilities"][0])
        forged["id"] = "skill:forged:000000000000"
        forged["name"] = "forged-needle"
        forged["description"] = "forged-needle"
        catalog["capabilities"].append(forged)
        catalog_path.write_text(
            json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (self.workspace / "state.json").unlink()

        query = capability_catalog.query_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
            terms=["forged-needle"],
        )
        inventory = capability_catalog.inventory_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
            include_all=True,
        )

        self.assertEqual(query["outcome"], "partial")
        self.assertEqual(query["candidates"], [])
        self.assertEqual(inventory["outcome"], "partial")
        self.assertEqual(inventory["items"], [])

    def test_v2_catalog_marker_blocks_fully_stripped_state_downgrade(self):
        validate = self.require("validate_artifacts")
        self.publish()
        state = self.state()
        for field in (
            "state_schema_version",
            "schema_revision",
            "generation_id",
            "source_fingerprint",
            "cheap_source_fingerprint",
            "cheap_source_scope_version",
            "self_hash_algorithm",
            "artifacts",
        ):
            state.pop(field)
        state["catalog_path"] = str((self.workspace / "catalog.json").resolve())
        (self.workspace / "state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        catalog = json.loads(
            (self.workspace / "catalog.json").read_text(encoding="utf-8")
        )
        catalog["capabilities"][0]["name"] = "tampered candidate"
        (self.workspace / "catalog.json").write_text(
            json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        validation = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(validation["status"], "state_corrupt")
        self.assertIsNone(validation["trusted_catalog"])

    def test_v2_required_metadata_invalid_after_valid_rehash_is_state_corrupt(self):
        validate = self.require("validate_artifacts")
        mutations = {
            "state_schema_version": lambda state: state.__setitem__(
                "state_schema_version", 1
            ),
            "schema_version": lambda state: state.__setitem__("schema_version", 999),
            "schema_version_bool": lambda state: state.__setitem__(
                "schema_version", True
            ),
            "schema_revision": lambda state: state.__setitem__("schema_revision", 999),
            "generation_id": lambda state: state.__setitem__(
                "generation_id", "not-a-uuid"
            ),
            "source_fingerprint": lambda state: state.pop("source_fingerprint"),
            "cheap_source_fingerprint": lambda state: state.pop(
                "cheap_source_fingerprint"
            ),
            "cheap_source_scope_version": lambda state: state.pop(
                "cheap_source_scope_version"
            ),
            "cheap_source_scope_version_bool": lambda state: state.__setitem__(
                "cheap_source_scope_version", True
            ),
        }
        for field, mutate in mutations.items():
            with self.subTest(field=field):
                self.publish(force=True)
                state = self.state()
                mutate(state)
                _document, rendered = capability_catalog._render_state_document(state)
                (self.workspace / "state.json").write_text(rendered, encoding="utf-8")
                validation = validate(self.workspace, summary_path=self.summary)
                self.assertEqual(validation["status"], "state_corrupt")
                self.assertIsNone(validation["trusted_catalog"])

    def test_v2_artifact_record_paths_must_match_publication_targets(self):
        validate = self.require("validate_artifacts")
        for artifact_name in self.artifact_paths():
            with self.subTest(artifact_name=artifact_name):
                self.publish(force=True)
                state = self.state()
                state["artifacts"][artifact_name]["path"] = str(
                    (self.root / "wrong-target" / artifact_name).resolve()
                )
                _document, rendered = capability_catalog._render_state_document(state)
                (self.workspace / "state.json").write_text(rendered, encoding="utf-8")
                validation = validate(
                    self.workspace,
                    summary_path=self.summary,
                )
                self.assertEqual(validation["status"], "state_corrupt")
                self.assertIsNone(validation["trusted_catalog"])

    def test_read_commands_reject_state_redirect_to_a_different_summary_path(self):
        self.publish()
        redirected_summary = self.root / "redirected" / "summary.md"
        redirected_summary.parent.mkdir(parents=True)
        redirected_summary.write_bytes(self.summary.read_bytes())
        state = self.state()
        state["artifacts"]["summary"]["path"] = str(redirected_summary.resolve())
        _document, rendered = capability_catalog._render_state_document(state)
        (self.workspace / "state.json").write_text(rendered, encoding="utf-8")
        self.summary.unlink()

        status = capability_catalog.status_from_artifacts(
            self.workspace,
            summary_path=self.summary,
            now=self.now,
        )
        query = capability_catalog.query_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
            terms=["deploy"],
        )
        inventory = capability_catalog.inventory_catalog(
            workspace=self.workspace,
            summary_path=self.summary,
        )

        self.assertEqual(status["outcome"], "partial")
        self.assertEqual(status["artifact_status"], "state_corrupt")
        self.assertFalse(status["artifact_valid"])
        self.assertTrue(status["refresh_required"])
        self.assertEqual(query["outcome"], "blocked")
        self.assertEqual(query["candidates"], [])
        self.assertEqual(inventory["outcome"], "blocked")
        self.assertEqual(inventory["items"], [])

    def test_v2_state_source_fingerprint_must_match_hashed_catalog(self):
        validate = self.require("validate_artifacts")
        self.publish()
        previous_generation = self.state()["generation_id"]
        state = self.state()
        state["source_fingerprint"] = "new-live-fingerprint"
        state["fingerprint"] = "new-live-fingerprint"
        _document, rendered = capability_catalog._render_state_document(state)
        (self.workspace / "state.json").write_text(rendered, encoding="utf-8")
        validation = validate(self.workspace, summary_path=self.summary)
        self.assertEqual(validation["status"], "state_corrupt")
        self.assertIsNone(validation["trusted_catalog"])

        result = self.publish(
            catalog=self.sample_catalog("new-live-fingerprint"),
            now=self.now + timedelta(minutes=1),
        )
        self.assertEqual(result["outcome"], "done")
        self.assertEqual(result["artifact_status"], "valid")
        self.assertNotEqual(result["generation_id"], previous_generation)
        persisted = json.loads(
            (self.workspace / "catalog.json").read_text(encoding="utf-8")
        )
        self.assertEqual(persisted["fingerprint"], "new-live-fingerprint")

    def test_v2_state_generated_at_must_match_hashed_catalog(self):
        validate = self.require("validate_artifacts")
        self.publish()
        state = self.state()
        state["generated_at"] = "2026-07-15T09:00:00Z"
        _document, rendered = capability_catalog._render_state_document(state)
        (self.workspace / "state.json").write_text(rendered, encoding="utf-8")

        validation = validate(
            self.workspace,
            summary_path=self.summary,
            now=self.now + timedelta(hours=1),
        )

        self.assertEqual(validation["status"], "state_corrupt")
        self.assertIsNone(validation["trusted_catalog"])

    def test_v2_catalog_schema_must_match_state_schema(self):
        validate = self.require("validate_artifacts")
        for field in ("schema_version", "schema_revision"):
            with self.subTest(field=field):
                self.publish(force=True)
                state = self.state()
                catalog_path = self.workspace / "catalog.json"
                catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
                catalog[field] = 999
                catalog_payload = (
                    json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"
                ).encode("utf-8")
                catalog_path.write_bytes(catalog_payload)
                state["artifacts"]["catalog_json"]["size"] = len(catalog_payload)
                state["artifacts"]["catalog_json"]["sha256"] = hashlib.sha256(
                    catalog_payload
                ).hexdigest()
                _document, rendered = capability_catalog._render_state_document(state)
                (self.workspace / "state.json").write_text(rendered, encoding="utf-8")
                validation = validate(self.workspace, summary_path=self.summary)
                self.assertEqual(validation["status"], "state_corrupt")
                self.assertIsNone(validation["trusted_catalog"])

    def test_fast_status_cheap_change_requires_refresh_but_unchanged_is_not_true(self):
        status = self.require("status_from_artifacts")
        self.publish()
        unchanged = status(self.workspace, summary_path=self.summary, now=self.now)
        self.assertIsNone(unchanged["source_current"])
        self.assertTrue(unchanged["cheap_source_match"])
        self.assertFalse(unchanged["refresh_required"])
        added = self.codex_home / "skills" / "new" / "SKILL.md"
        added.parent.mkdir(parents=True)
        added.write_text("new skill", encoding="utf-8")
        changed = status(self.workspace, summary_path=self.summary, now=self.now)
        self.assertIsNone(changed["source_current"])
        self.assertFalse(changed["cheap_source_match"])
        self.assertTrue(changed["refresh_required"])


if __name__ == "__main__":
    unittest.main()
