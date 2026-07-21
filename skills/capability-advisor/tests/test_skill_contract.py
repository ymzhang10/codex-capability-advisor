from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


SKILL_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_ROOT.parents[1]
SKILL_PATH = SKILL_ROOT / "SKILL.md"
OPENAI_YAML_PATH = SKILL_ROOT / "agents" / "openai.yaml"
ROUTING_POLICY_PATH = SKILL_ROOT / "references" / "routing-policy.md"
EXTERNAL_DISCOVERY_PATH = SKILL_ROOT / "references" / "external-discovery.md"
REGISTRY_SCHEMA_PATH = SKILL_ROOT / "references" / "registry-schema.md"
README_PATH = REPO_ROOT / "README.md"
README_ZH_PATH = REPO_ROOT / "README.zh.md"
ARCHITECTURE_PATH = REPO_ROOT / "docs" / "ARCHITECTURE.md"
INSTALLATION_PATH = REPO_ROOT / "docs" / "INSTALLATION.md"
PUBLIC_REPO_VALIDATOR_PATH = REPO_ROOT / "scripts" / "validate_public_repo.py"
PUBLIC_AGENTS_EXAMPLE_PATH = REPO_ROOT / "examples" / "AGENTS.capability-routing.md"
BUNDLED_AGENTS_EXAMPLE_PATH = (
    SKILL_ROOT / "tests" / "fixtures" / "AGENTS.capability-routing.md"
)
CATALOG_SCRIPT_PATH = SKILL_ROOT / "scripts" / "capability_catalog.py"
PORTABLE_CATALOG_COMMAND = (
    'python3 "${CODEX_HOME:-$HOME/.codex}/skills/'
    'capability-advisor/scripts/capability_catalog.py"'
)


class SkillContractTests(unittest.TestCase):
    maxDiff = None

    def read_required(self, path: Path) -> str:
        self.assertTrue(path.is_file(), f"required contract file is missing: {path}")
        return path.read_text(encoding="utf-8")

    def assert_contains_all(self, text: str, terms: list[str], label: str) -> None:
        missing = [term for term in terms if term not in text]
        self.assertEqual(missing, [], f"{label} is missing required terms: {missing}")

    def skill_parts(self) -> tuple[str, str, str]:
        text = self.read_required(SKILL_PATH)
        match = re.match(r"\A---\n(?P<frontmatter>.*?)\n---\n(?P<body>.*)\Z", text, re.S)
        self.assertIsNotNone(match, "SKILL.md must have one leading YAML frontmatter block")
        assert match is not None
        return text, match.group("frontmatter"), match.group("body")

    def test_frontmatter_has_only_name_and_complete_chinese_description(self):
        text, frontmatter, _ = self.skill_parts()
        keys = re.findall(r"^([A-Za-z_][A-Za-z0-9_-]*):", frontmatter, re.M)

        self.assertEqual(keys, ["name", "description"])
        self.assertRegex(frontmatter, r"(?m)^name:\s*capability-advisor\s*$")
        self.assertNotRegex(text, r"(?i)TODO|placeholder")
        self.assert_contains_all(
            frontmatter,
            [
                "新项目",
                "非简单",
                "复杂任务",
                "工具",
                "插件",
                "技能",
                "能力适配",
                "已安装清单",
                "能力缺口",
                "外部发现",
                "简单翻译",
                "简单格式化",
                "单一稳定事实",
                "不需要",
            ],
            "SKILL.md description",
        )

    def test_skill_body_is_concise_imperative_and_routes_direct_references(self):
        text, _, body = self.skill_parts()
        self.assertLess(len(text.splitlines()), 500)
        self.assertNotIn("递归调用 $capability-advisor", body)
        self.assert_contains_all(
            body,
            [
                "[routing-policy.md](references/routing-policy.md)",
                "[external-discovery.md](references/external-discovery.md)",
                "[registry-schema.md](references/registry-schema.md)",
                "读取条件",
                "不要递归调用本技能",
            ],
            "SKILL.md body",
        )
        self.assertRegex(body, r"(?m)^\d+\. (运行|提取|生成|交叉核对|完整读取|分类|优先|仅当)")

    def test_ui_metadata_is_chinese_synchronized_and_implicitly_invokable(self):
        text = self.read_required(OPENAI_YAML_PATH)
        self.assertNotRegex(text, r"(?i)TODO|placeholder")
        self.assert_contains_all(
            text,
            [
                'display_name: "Codex 能力顾问"',
                "任务 Agent",
                "本机能力路由",
                "当前任务",
                "已安装",
                "能力",
                "缺口",
                "只读",
                "$capability-advisor",
                "policy:",
                "allow_implicit_invocation: true",
            ],
            "agents/openai.yaml",
        )

    def test_core_workflow_uses_real_cli_and_runtime_visibility_correctly(self):
        _, _, body = self.skill_parts()
        self.assert_contains_all(
            body,
            [
                "status --json",
                "partial",
                "refresh",
                "明确要求",
                "任务目标",
                "输入",
                "输出",
                "平台",
                "隐私",
                "外部服务",
                "认证",
                "付费",
                "写入",
                "成功证据",
                "中英双语搜索词",
                "query --term",
                "inventory",
                "Available Skills",
                "当前会话可见性",
                "安装事实",
                "完整读取",
                "SKILL.md",
            ],
            "core workflow",
        )

    def test_catalog_commands_are_portable_cwd_independent_and_follow_status_json_contract(self):
        _, _, body = self.skill_parts()

        self.assertTrue(CATALOG_SCRIPT_PATH.is_absolute())
        self.assertTrue(CATALOG_SCRIPT_PATH.is_file())
        self.assertIn('`${CODEX_HOME:-$HOME/.codex}`', body)
        for subcommand in ("status --json", "refresh", "query --term", "inventory"):
            self.assertIn(f"{PORTABLE_CATALOG_COMMAND} {subcommand}", body)
        self.assertIsNone(
            re.search(r"/Users/[A-Za-z0-9._-]+(?:/|$)", body),
            "SKILL.md must not hard-code a macOS user home",
        )
        self.assertNotIn("python3 scripts/capability_catalog.py", body)

        status_step_match = re.search(r"(?m)^1\. (?P<step>.*)$", body)
        self.assertIsNotNone(status_step_match)
        assert status_step_match is not None
        status_step = status_step_match.group("step")
        self.assert_contains_all(
            status_step,
            [
                "`refresh_required == true`",
                "`outcome == partial`",
                "`missing`",
                "`legacy_unverified`",
                "`outcome == blocked`",
                "硬阻塞",
                "报告后停止",
            ],
            "status JSON branching",
        )
        self.assertLess(
            status_step.index("`outcome == partial`"),
            status_step.index("`outcome == blocked`"),
            "rebuildable partial must be distinguished from hard blocked",
        )
        self.assertNotIn("stale", status_step)

        with tempfile.TemporaryDirectory() as unrelated_project:
            completed = subprocess.run(
                ["python3", str(CATALOG_SCRIPT_PATH), "--help"],
                cwd=unrelated_project,
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("{status,refresh,query,inventory}", completed.stdout)

    def test_live_status_json_contract_runs_with_an_isolated_fake_cli(self):
        fake_cli_source = """#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
if args == ["--version"]:
    print("codex-cli 0.144.2")
elif args == ["plugin", "list", "--available", "--json"]:
    print(json.dumps({"plugins": []}))
elif args == ["plugin", "marketplace", "list", "--json"]:
    print(json.dumps({"marketplaces": []}))
elif args == ["mcp", "list", "--json"]:
    print(json.dumps({"servers": []}))
else:
    print(json.dumps({}))
"""
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            fake_cli = root / "codex"
            fake_cli.write_text(fake_cli_source, encoding="utf-8")
            fake_cli.chmod(0o755)
            workspace = root / "workspace"
            environment = {
                **os.environ,
                "HOME": str(root / "home"),
                "CODEX_HOME": str(root / "home" / ".codex"),
                "CODEX_CLI_PATH": str(fake_cli),
            }
            completed = subprocess.run(
                [
                    "python3",
                    str(CATALOG_SCRIPT_PATH),
                    "status",
                    "--live",
                    "--json",
                    "--workspace",
                    str(workspace),
                ],
                cwd=root,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertIn(completed.returncode, {0, 2, 3}, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result["validation_scope"], "live")
        self.assertTrue(result["live_checked"])
        self.assertIn(result["outcome"], {"done", "partial", "blocked"})
        self.assert_contains_all(
            result,
            [
                "schema_version",
                "schema_revision",
                "artifact_status",
                "artifact_valid",
                "source_current",
                "refresh_required",
                "source_health",
            ],
            "live status JSON result",
        )

    def test_production_scripts_do_not_hardcode_the_current_user_home(self):
        scripts = list((SKILL_ROOT / "scripts").glob("*.py"))
        self.assertTrue(scripts)
        for script in scripts:
            with self.subTest(script=script.name):
                self.assertIsNone(
                    re.search(
                        r"/Users/[A-Za-z0-9._-]+(?:/|$)",
                        script.read_text(encoding="utf-8"),
                    ),
                    "production code must not hard-code a macOS user home",
                )

    def test_workflow_modes_route_once_and_use_fast_status_by_default(self):
        _, _, body = self.skill_parts()
        self.assert_contains_all(
            body,
            [
                "inventory",
                "match",
                "direct/no-special-capability",
                "assess-only",
                "execute",
                "每个逻辑任务只路由一次",
                "显式点名",
                "轻量核验",
                "默认快速检查",
                "status --live --json",
                "明确要求实时核验",
                "不会安装、认证或写入外部系统",
            ],
            "workflow modes and fast status contract",
        )

    def test_skill_and_routing_policy_define_task_agent_and_host_boundaries(self):
        _, _, body = self.skill_parts()
        routing_policy = self.read_required(ROUTING_POLICY_PATH)
        required_terms = [
            "主任务 Agent",
            "执行子 Agent",
            "同机",
            "旧任务",
            "远程 Agent",
            "核心目标",
            "目录状态改变",
            "用户要求重新评估",
            "不重复路由",
        ]
        self.assert_contains_all(body, required_terms, "SKILL task/host boundary")
        self.assert_contains_all(
            routing_policy,
            required_terms,
            "routing policy task/host boundary",
        )

    def test_public_docs_define_skill_agent_ownership_and_runtime_scope(self):
        if not PUBLIC_REPO_VALIDATOR_PATH.is_file():
            self.skipTest(
                "public repository documents are not bundled with the installed Skill"
            )

        readme = self.read_required(README_PATH)
        readme_zh = self.read_required(README_ZH_PATH)
        architecture = self.read_required(ARCHITECTURE_PATH)
        installation = self.read_required(INSTALLATION_PATH)

        self.assert_contains_all(
            readme,
            [
                "local capability-routing Skill",
                "Python catalog layer",
                "not a standalone Agent",
                "can load and use it",
                "main task Agent",
                "execution subagents",
                "existing tasks",
                "remote Agents",
                "same Codex home",
            ],
            "English README project definition",
        )
        self.assert_contains_all(
            readme_zh,
            [
                "面向 Codex 任务 Agent",
                "本地能力路由 Skill",
                "Python 目录层",
                "不是独立 Agent",
                "可以加载使用",
                "主任务 Agent",
                "执行子 Agent",
                "旧任务",
                "远程 Agent",
                "同机",
            ],
            "Chinese README project definition",
        )
        self.assert_contains_all(
            architecture,
            [
                "## Execution ownership and scope",
                "main task Agent",
                "does not run as a standalone Agent",
                "does not dispatch subagents",
                "cross-host",
                "`agents/openai.yaml`",
            ],
            "architecture execution boundary",
        )
        self.assert_contains_all(
            installation,
            [
                "### Availability model",
                "same Codex home",
                "new tasks",
                "existing tasks",
                "execution subagents",
                "other machines",
                "remote Agents",
                "route once",
            ],
            "installation availability model",
        )

    def test_rebuildable_artifact_states_refresh_without_trusting_legacy_rows(self):
        _, _, body = self.skill_parts()
        self.assert_contains_all(
            body,
            [
                "refresh_required == true",
                "outcome == partial",
                "missing",
                "legacy_unverified",
                "可重建",
                "未验证 catalog",
                "不得返回候选",
                "硬阻塞",
            ],
            "artifact recovery workflow",
        )

    def test_fit_states_outputs_and_honest_outcomes_are_explicit(self):
        _, _, body = self.skill_parts()
        self.assert_contains_all(
            body,
            [
                "`full`",
                "`partial`",
                "`gap`",
                "`blocked`",
                "观察事实",
                "推断",
                "一句简短路由语句",
                "需求",
                "候选",
                "状态",
                "适配",
                "限制/证据",
                "下一步",
                "`done`",
                "`clean-skip`",
                "`not-done`",
            ],
            "fit/output contract",
        )

    def test_local_first_external_and_install_gates_are_explicit(self):
        _, _, body = self.skill_parts()
        self.assert_contains_all(
            body,
            [
                "已安装/本地组合",
                "核心能力缺口",
                "external-discovery.md",
                "只读",
                "明确确认",
                "安装",
                "启用",
                "认证",
                "更新 marketplace",
                "付费",
                "后台服务",
                "第三方代码",
                "外部写入",
            ],
            "safety gates",
        )

    def test_routing_policy_covers_precedence_states_and_edge_cases(self):
        text = self.read_required(ROUTING_POLICY_PATH)
        self.assert_contains_all(
            text,
            [
                "简单翻译",
                "简单格式化",
                "当前时间/日期",
                "单行 shell 语法",
                "单一稳定事实",
                "任务目标",
                "输入",
                "输出",
                "平台",
                "隐私",
                "外部服务",
                "认证",
                "付费",
                "写入",
                "成功证据",
                "installed_enabled",
                "local",
                "system",
                "session-visible verified",
                "available",
                "cache_only",
                "fresh",
                "stale",
                "full",
                "partial",
                "gap",
                "blocked",
                "重复名称",
                "版本不一致",
                "认证状态未知",
                "运行健康未知",
                "当前会话可见",
                "不等于已安装",
            ],
            "routing policy",
        )
        self.assertRegex(text, r"\|\s*需求\s*\|\s*候选\s*\|\s*状态\s*\|\s*适配\s*\|\s*限制/证据\s*\|")
        self.assertIn("下一步", text)

    def test_registry_schema_documents_authority_state_and_privacy(self):
        text = self.read_required(REGISTRY_SCHEMA_PATH)
        self.assert_contains_all(
            text,
            [
                "schema_version: 1",
                "schema_revision: 2",
                "generated_at",
                "fingerprint",
                "codex_cli",
                "source_health",
                "plugins",
                "capabilities",
                "mcp_servers",
                "runtime_targets",
                "warnings",
                "counts",
                "outcome",
                "fresh",
                "reason",
                "catalog_path",
                "state_path",
                "age_seconds",
                "id",
                "kind",
                "name",
                "origin",
                "state",
                "installed_version",
                "discovered_version",
                "evidence_paths",
                "evidence_confidence",
                "runtime_confidence",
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
                "interface",
                "policy",
                "dependencies",
                "auth_policy",
                "install_policy",
                "install_policy_source",
                "marketplace_name",
                "provenance",
                "accessibility",
                "generation_id",
                "state_schema_version: 2",
                "source_fingerprint",
                "cheap_source_fingerprint",
                "cheap_source_scope_version",
                "self_hash_algorithm",
                "artifact_valid",
                "source_current",
                "refresh_required",
                "validation_scope",
                "live_checked",
                "blocking_evidence",
                "plugin",
                "skill",
                "app",
                "MCP",
                "cache_only",
                "high",
                "medium",
                "low",
                "CLI 状态是权威依据",
                "缓存永不证明已安装",
                "密钥",
                "敏感记录内容",
            ],
            "registry schema",
        )

    def test_registry_distinguishes_catalog_trust_docs_damage_and_fast_live_freshness(self):
        text = self.read_required(REGISTRY_SCHEMA_PATH)
        self.assert_contains_all(
            text,
            [
                "catalog/state 不可信",
                "文档或摘要单独损坏",
                "继续 partial query/inventory",
                "`source_current` 只表示 live",
                "`cheap_source_match` 表示 fast",
                "generated_at",
                "summary 目标路径",
                "`dependencies.tools` 严格 allowlist",
                "args/env/headers/config",
                "available 版本",
                "cache_only",
            ],
            "artifact and metadata trust contract",
        )

    def test_external_discovery_is_ordered_read_only_scored_and_bounded(self):
        text = self.read_required(EXTERNAL_DISCOVERY_PATH)
        ordered_sources = [
            "已配置 marketplace 元数据",
            "OpenAI 官方插件仓库",
            "发布者官方仓库/文档",
            "GitHub 第一方源码",
                "官方 MCP Registry",
            "成熟 CLI/库/API",
        ]
        positions = [text.find(source) for source in ordered_sources]
        self.assertTrue(all(position >= 0 for position in positions), positions)
        self.assertEqual(positions, sorted(positions), "discovery sources must keep the required order")
        self.assert_contains_all(
            text,
            [
                "只读",
                "本地路径",
                "文件名",
                "记录内容",
                "账号标识",
                "医疗",
                "财务",
                "学生",
                "儿童",
                "密钥",
                "不可追溯",
                "未固定",
                "许可证",
                "schema",
                "平台不兼容",
                "高风险权限",
                "可疑安装逻辑",
                "critical/high",
                "任务适配 30",
                "来源可信 20",
                "安全/隐私 25",
                "兼容/可运行 15",
                "维护 10",
                ">=80",
                "65–79",
                "40–64",
                "<40",
                "证据置信度",
                "stars",
                "最多 3 个",
                "免安装方案",
                "不得执行候选代码",
                "明确批准安装",
                "版本/SHA",
                "新任务",
                "最小只读冒烟测试",
                "单独确认",
                "preview",
                "v0.1",
                "所有权验证不等于可信、可安装、已认证或健康",
            ],
            "external discovery policy",
        )

    def test_agents_example_has_thin_capability_route(self):
        text = self.read_required(BUNDLED_AGENTS_EXAMPLE_PATH)
        if PUBLIC_AGENTS_EXAMPLE_PATH.is_file():
            self.assertEqual(
                PUBLIC_AGENTS_EXAMPLE_PATH.read_text(encoding="utf-8"),
                text,
                "public AGENTS example must match the installable test fixture",
            )
        self.assert_contains_all(
            text,
            [
                "## Capability Routing",
                "$capability-advisor",
                "每个逻辑任务只路由一次",
                "显式点名技能",
                "轻量核验",
                "简单翻译",
                "简单格式化",
                "当前时间/日期",
                "单行 shell 语法",
                "单一稳定事实",
                "能力顾问自身实现/维护",
                "本地 refresh",
                "只读缺口搜索",
                "明确确认",
                "安装",
                "配置",
                "认证",
                "付费",
                "后台服务",
                "外部写入",
                "更近的项目级 `AGENTS.md`",
                "覆盖",
                "主任务 Agent",
                "执行子 Agent",
                "同机",
                "旧任务",
                "远程 Agent",
                "目录状态改变",
                "用户要求重新评估",
                "不重复路由",
            ],
            "AGENTS routing example",
        )


if __name__ == "__main__":
    unittest.main()
