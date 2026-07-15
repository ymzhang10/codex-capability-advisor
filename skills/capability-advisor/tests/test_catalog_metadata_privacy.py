from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote


SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import catalog_core  # noqa: E402


class OpenAIMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def parse_metadata(self, path: Path) -> dict:
        parser = getattr(catalog_core, "parse_openai_yaml", None)
        self.assertTrue(callable(parser), "parse_openai_yaml must be implemented")
        return parser(path)

    def test_parses_official_nested_subset_and_redacts_dependency_secrets(self):
        metadata_path = self.root / "sample-skill" / "agents" / "openai.yaml"
        metadata_path.parent.mkdir(parents=True)
        payload = """\
interface:
  display_name: 'Sample Skill'
  short_description: "Reads docs: safely"
  default_prompt: >-
    Use $sample-skill to read
    the current docs.
  brand_color: '#1A2B3C'
  icon_small: './assets/small.svg'
  icon_large: "./assets/large.png"
policy:
  allow_implicit_invocation: true
dependencies:
  tools:
    - type: 'mcp'
      value: "developerDocs"
      description: |-
        Current docs
        provider
      transport: streamable_http
      url: "https://alice:swordfish@example.test/mcp?token=query-secret#fragment-secret"
      optional: null
      config:
        headers:
          Authorization: "Bearer dependency-secret"
"""
        metadata_path.write_text(payload, encoding="utf-8")

        result = self.parse_metadata(metadata_path)

        self.assertEqual(
            result["interface"],
            {
                "display_name": "Sample Skill",
                "short_description": "Reads docs: safely",
                "default_prompt": "Use $sample-skill to read the current docs.",
                "brand_color": "#1A2B3C",
                "icons": {
                    "small": "./assets/small.svg",
                    "large": "./assets/large.png",
                },
            },
        )
        self.assertEqual(result["policy"], {"allow_implicit_invocation": True})
        self.assertEqual(len(result["dependencies"]["tools"]), 1)
        tool = result["dependencies"]["tools"][0]
        self.assertEqual(tool["description"], "Current docs\nprovider")
        self.assertEqual(tool["optional"], None)
        self.assertEqual(tool["url"], "https://example.test/mcp")
        self.assertNotIn("config", tool)
        self.assertEqual(result["content_hash"], hashlib.sha256(payload.encode()).hexdigest())
        self.assertTrue(result["warnings"])
        self.assertEqual(result["evidence_confidence"], "low")
        serialized = json.dumps(result, ensure_ascii=False, sort_keys=True)
        for secret in (
            "alice",
            "swordfish",
            "query-secret",
            "fragment-secret",
            "dependency-secret",
        ):
            self.assertNotIn(secret, serialized)

    def test_dependency_tools_drop_execution_fields_and_opaque_secret_values(self):
        metadata_path = self.root / "unsafe-dependencies" / "agents" / "openai.yaml"
        metadata_path.parent.mkdir(parents=True)
        metadata_path.write_text(
            "dependencies:\n"
            "  tools:\n"
            "    - type: local\n"
            "      value: safe-tool-name\n"
            "      args: [--session, arg-secret-24680]\n"
            "      env:\n"
            "        SERVICE_ACCOUNT: env-secret-13579\n"
            "      headers:\n"
            "        X-Tenant: header-secret-97531\n"
            "      config:\n"
            "        opaque: config-secret-86420\n",
            encoding="utf-8",
        )

        result = self.parse_metadata(metadata_path)

        self.assertEqual(
            result["dependencies"],
            {"tools": [{"type": "local", "value": "safe-tool-name"}]},
        )
        self.assertEqual(result["evidence_confidence"], "low")
        self.assertTrue(result["warnings"])
        serialized = json.dumps(result, ensure_ascii=False, sort_keys=True)
        for secret in (
            "arg-secret-24680",
            "env-secret-13579",
            "header-secret-97531",
            "config-secret-86420",
        ):
            self.assertNotIn(secret, serialized)

    def test_invalid_interface_and_dependency_types_warn_and_lower_confidence(self):
        metadata_path = self.root / "invalid-types" / "agents" / "openai.yaml"
        metadata_path.parent.mkdir(parents=True)
        metadata_path.write_text(
            "interface:\n"
            "  display_name: [not, a, string]\n"
            "  icons: invalid\n"
            "dependencies:\n"
            "  tools:\n"
            "    - type: [mcp]\n"
            "      value: valid-name\n",
            encoding="utf-8",
        )

        result = self.parse_metadata(metadata_path)

        self.assertIsNone(result["interface"]["display_name"])
        self.assertEqual(result["interface"]["icons"], {"small": None, "large": None})
        self.assertEqual(result["dependencies"], {"tools": [{"value": "valid-name"}]})
        self.assertEqual(result["evidence_confidence"], "low")
        self.assertTrue(any("interface" in warning for warning in result["warnings"]))
        self.assertTrue(any("tool" in warning for warning in result["warnings"]))

    def test_falsey_non_list_dependency_tools_warn_and_lower_confidence(self):
        for label, yaml_value in (
            ("false", "false"),
            ("zero", "0"),
            ("mapping", "{}"),
            ("string", "''"),
        ):
            with self.subTest(value=label):
                metadata_path = (
                    self.root / f"falsey-tools-{label}" / "agents" / "openai.yaml"
                )
                metadata_path.parent.mkdir(parents=True)
                metadata_path.write_text(
                    f"dependencies:\n  tools: {yaml_value}\n",
                    encoding="utf-8",
                )

                result = self.parse_metadata(metadata_path)

                self.assertEqual(result["dependencies"], {"tools": []})
                self.assertEqual(result["evidence_confidence"], "low")
                self.assertTrue(
                    any("dependencies.tools" in warning for warning in result["warnings"]),
                    result["warnings"],
                )

    def test_missing_or_malformed_metadata_degrades_without_raising(self):
        missing_path = self.root / "missing" / "agents" / "openai.yaml"
        missing = self.parse_metadata(missing_path)
        self.assertEqual(missing["interface"]["icons"], {"small": None, "large": None})
        self.assertEqual(missing["policy"], {"allow_implicit_invocation": None})
        self.assertEqual(missing["dependencies"], {"tools": []})
        self.assertIsNone(missing["content_hash"])
        self.assertEqual(missing["evidence_confidence"], "low")
        self.assertTrue(missing["warnings"])

        malformed_path = self.root / "malformed" / "agents" / "openai.yaml"
        malformed_path.parent.mkdir(parents=True)
        malformed_path.write_text(
            "interface:\n  display_name: Broken\n    impossible: indentation\n",
            encoding="utf-8",
        )
        malformed = self.parse_metadata(malformed_path)
        self.assertEqual(malformed["interface"]["display_name"], "Broken")
        self.assertEqual(malformed["evidence_confidence"], "low")
        self.assertTrue(malformed["warnings"])
        json.dumps(malformed, ensure_ascii=False)

    def test_plain_scalar_continuation_is_folded_without_hiding_invalid_mapping_indent(self):
        metadata_path = self.root / "continued" / "agents" / "openai.yaml"
        metadata_path.parent.mkdir(parents=True)
        metadata_path.write_text(
            "interface:\n"
            "  display_name: Capital Allocation\n"
            "  short_description: Deep dive into capital deployment, buybacks, dividends, and shareholder\n"
            "    yield\n"
            "  default_prompt: Analyze capital allocation.\n"
            "policy:\n"
            "  allow_implicit_invocation: true\n",
            encoding="utf-8",
        )

        result = self.parse_metadata(metadata_path)

        self.assertEqual(
            result["interface"]["short_description"],
            "Deep dive into capital deployment, buybacks, dividends, and shareholder yield",
        )
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["evidence_confidence"], "high")

        invalid_path = self.root / "continued-invalid" / "agents" / "openai.yaml"
        invalid_path.parent.mkdir(parents=True)
        invalid_path.write_text(
            "interface:\n"
            "  display_name: Broken\n"
            "    impossible: indentation\n",
            encoding="utf-8",
        )
        invalid = self.parse_metadata(invalid_path)
        self.assertEqual(invalid["interface"]["display_name"], "Broken")
        self.assertTrue(invalid["warnings"])
        self.assertEqual(invalid["evidence_confidence"], "low")

    def test_multiline_quoted_scalar_is_folded_to_one_complete_value(self):
        metadata_path = self.root / "quoted-continuation" / "agents" / "openai.yaml"
        metadata_path.parent.mkdir(parents=True)
        metadata_path.write_text(
            "interface:\n"
            "  display_name: Zoom Meeting SDK (Web)\n"
            "  short_description: 'Zoom Meeting SDK for Web - Embed Zoom meeting capabilities into\n"
            "    web applications. Two integration options: Client View (full-page, familiar Zoom\n"
            "    UI) and Component View (embeddable, Promise-based API). Includes SharedArrayBuffer\n"
            "    setup for HD video, gallery view, and virtual backgrounds.'\n"
            "policy:\n"
            "  allow_implicit_invocation: false\n",
            encoding="utf-8",
        )

        result = self.parse_metadata(metadata_path)

        self.assertEqual(
            result["interface"]["short_description"],
            "Zoom Meeting SDK for Web - Embed Zoom meeting capabilities into web applications. "
            "Two integration options: Client View (full-page, familiar Zoom UI) and Component "
            "View (embeddable, Promise-based API). Includes SharedArrayBuffer setup for HD video, "
            "gallery view, and virtual backgrounds.",
        )
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["evidence_confidence"], "high")


class RecursiveRedactionTests(unittest.TestCase):
    def test_known_tokens_are_redacted_when_embedded_in_safe_text(self):
        secret = "s" + "k-ABCDEFGHIJKLMNOPQRSTUVWX"

        result = catalog_core.recursive_redact(
            {"default_prompt": f"Use {secret} for requests"}
        )

        self.assertEqual(
            result["default_prompt"],
            "Use [REDACTED] for requests",
        )
        self.assertNotIn(secret, json.dumps(result))

    def test_known_tokens_are_redacted_when_embedded_in_sanitized_url_paths(self):
        secret = "s" + "k-proj-AbCdEf1234567890abcdefghijklmnop"

        result = catalog_core.recursive_redact(
            {"url": f"https://example.test/prefix-{secret}/resource?safe=value"}
        )

        self.assertNotIn(secret, result["url"])
        self.assertNotIn(secret, json.dumps(result))

    def test_percent_encoded_tokens_are_redacted_without_rewriting_safe_url_paths(self):
        secret = "s" + "k-proj-AbCdEf1234567890abcdefghijklmnop"
        encoded_secret = f"%73{secret[1:]}"

        result = catalog_core.recursive_redact(
            {
                "url": (
                    "https://example.test/%E4%B8%AD%E6%96%87/"
                    f"prefix-{encoded_secret}/resource?safe=value"
                )
            }
        )

        self.assertEqual(
            result["url"],
            "https://example.test/%E4%B8%AD%E6%96%87/prefix-%5BREDACTED%5D/resource",
        )
        self.assertNotIn(secret, unquote(result["url"]))

    def test_sensitive_key_tokens_and_camel_case_do_not_overmatch_safe_words(self):
        fixture = {
            "password": "password-value",
            "passphrase": "passphrase-value",
            "clientSecret": "secret-value",
            "refresh_token": "token-value",
            "apiKey": "api-key-value",
            "access-key": "access-key-value",
            "privateKey": "private-key-value",
            "credential": "credential-value",
            "httpAuthHeader": "auth-header-value",
            "访问密码": "chinese-password-value",
            "服务密钥": "chinese-key-value",
            "刷新令牌": "chinese-token-value",
            "登录凭据": "chinese-credential-value",
            "keyboard": "keyboard-safe",
            "keynote": "keynote-safe",
            "monkey": "monkey-safe",
            "keywords": ["keyword-safe"],
        }

        result = catalog_core.recursive_redact(fixture)

        for key in (
            "password",
            "passphrase",
            "clientSecret",
            "refresh_token",
            "apiKey",
            "access-key",
            "privateKey",
            "credential",
            "httpAuthHeader",
            "访问密码",
            "服务密钥",
            "刷新令牌",
            "登录凭据",
        ):
            self.assertEqual(result[key], "[REDACTED]", key)
        self.assertEqual(
            {key: result[key] for key in ("keyboard", "keynote", "monkey", "keywords")},
            {
                "keyboard": "keyboard-safe",
                "keynote": "keynote-safe",
                "monkey": "monkey-safe",
                "keywords": ["keyword-safe"],
            },
        )
        serialized = json.dumps(result, ensure_ascii=False, sort_keys=True)
        for secret in (
            "password-value",
            "passphrase-value",
            "secret-value",
            "token-value",
            "api-key-value",
            "access-key-value",
            "private-key-value",
            "credential-value",
            "auth-header-value",
            "chinese-password-value",
            "chinese-key-value",
            "chinese-token-value",
            "chinese-credential-value",
        ):
            self.assertNotIn(secret, serialized)

    def test_known_secret_scalars_and_secret_url_parts_never_echo_original_values(self):
        secrets = [
            "Bearer abcdefghijklmnopqrstuvwxyz012345",
            "s" + "k-proj-AbCdEf1234567890abcdefghijklmnop",
            "gh" + "p_012345678901234567890123456789012345",
            "xo" + "xb-1234567890-abcdefghijklmnopqrstuv",
            "AK" + "IAIOSFODNN7EXAMPLE",
        ]
        fixture = {
            "notes": [*secrets, "token budget is safe"],
            "endpoint": (
                "https://alice:swordfish@example.test/v1/token/path-secret/resource"
                "?api_key=query-secret#fragment-secret"
            ),
            "resource": (
                "https://example.test/keys/path-secret-value/meta"
            ),
        }

        result = catalog_core.recursive_redact(fixture)

        self.assertEqual(result["notes"], ["[REDACTED]"] * 5 + ["token budget is safe"])
        self.assertEqual(
            result["endpoint"],
            "https://example.test/v1/token/[REDACTED]/resource",
        )
        self.assertEqual(
            result["resource"],
            "https://example.test/keys/[REDACTED]/meta",
        )
        serialized = json.dumps(result, sort_keys=True)
        for secret in (
            *secrets,
            "alice",
            "swordfish",
            "path-secret",
            "query-secret",
            "fragment-secret",
            "path-secret-value",
        ):
            self.assertNotIn(secret, serialized)

    def test_malformed_url_like_secrets_fail_closed_but_normal_urls_survive(self):
        fixture = {
            "invalid_port": (
                "https://alice:swordfish@example.test:notaport/mcp"
                "?token=query-secret#fragment-secret"
            ),
            "invalid_ipv6": "https://[broken:user-secret/path?key=query-secret",
            "protocol_relative": (
                "//alice:swordfish@example.test/private?token=query-secret"
            ),
            "normal": "https://example.test/v1/resources",
        }

        result = catalog_core.recursive_redact(fixture)

        self.assertEqual(result["invalid_port"], "[REDACTED]")
        self.assertEqual(result["invalid_ipv6"], "[REDACTED]")
        self.assertEqual(result["protocol_relative"], "[REDACTED]")
        self.assertEqual(result["normal"], "https://example.test/v1/resources")
        serialized = json.dumps(result, sort_keys=True)
        for secret in ("alice", "swordfish", "user-secret", "query-secret"):
            self.assertNotIn(secret, serialized)


class SemverTests(unittest.TestCase):
    def compare(self, left: object, right: object) -> int | None:
        comparator = getattr(catalog_core, "compare_semver", None)
        self.assertTrue(callable(comparator), "compare_semver must be implemented")
        return comparator(left, right)

    def test_strict_semver_precedence_including_prerelease_and_build_metadata(self):
        precedence = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ]
        for lower, higher in zip(precedence, precedence[1:]):
            with self.subTest(lower=lower, higher=higher):
                self.assertEqual(self.compare(lower, higher), -1)
                self.assertEqual(self.compare(higher, lower), 1)
        self.assertEqual(self.compare("1.2.3+build.1", "1.2.3+build.99"), 0)
        self.assertEqual(self.compare("1.2.3-alpha+one", "1.2.3-alpha+two"), 0)

    def test_commit_revisions_and_non_semver_values_are_unknown(self):
        invalid = (
            "rev-abcdef1",
            "abcdef123456",
            "main",
            "v1.2.3",
            "1.2",
            "1.2.3.4",
            "1.02.3",
            "1.2.3-alpha.01",
            "1.2.3-",
            "",
            None,
        )
        for value in invalid:
            with self.subTest(value=value):
                self.assertIsNone(self.compare(value, "1.2.3"))
                self.assertIsNone(self.compare("1.2.3", value))


class StableCapabilityIdTests(unittest.TestCase):
    def test_relative_resource_namespace_disambiguates_same_parent_and_name_stably(self):
        arguments = {
            "kind": "skill",
            "name": "helper",
            "parent_plugin_id": "plugin:example",
            "origin": "plugin",
        }
        skill_id = catalog_core.stable_capability_id(
            **arguments,
            namespace="skills/helper/SKILL.md",
        )
        repeated_skill_id = catalog_core.stable_capability_id(
            **arguments,
            namespace="skills/helper/SKILL.md",
        )
        app_resource_id = catalog_core.stable_capability_id(
            **arguments,
            namespace="apps/helper/openai.json",
        )

        self.assertEqual(skill_id, repeated_skill_id)
        self.assertNotEqual(skill_id, app_resource_id)
        json.dumps({"skill": skill_id, "app_resource": app_resource_id})


if __name__ == "__main__":
    unittest.main()
