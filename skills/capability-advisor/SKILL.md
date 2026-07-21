---
name: capability-advisor
description: "为 Codex 盘点并匹配本机能力、判断能力适配与缺口，并在必要时安全发现外部候选。用于新项目、非简单或复杂任务、工具/插件/技能选择、能力适配检查、已安装清单检查，以及由能力缺口驱动的外部发现；简单翻译、简单格式化和单一稳定事实问题不需要使用。"
---

# Codex 能力顾问

先核实现有能力，再决定是否需要外部候选。本技能由当前 Codex 任务的主任务 Agent 使用；它不是独立 Agent，不自主执行任务，也不派发或管理执行子 Agent。每个逻辑任务只路由一次，不要递归调用本技能。目录命令统一使用 `${CODEX_HOME:-$HOME/.codex}`，不要写死用户名。

## 任务与主机边界

- 同机的新逻辑任务由主任务 Agent 路由一次，并由它负责最终能力判断。
- 执行子 Agent 沿用主任务 Agent 交付的候选、限制与证据，不重复路由。
- 旧任务或同一任务的后续补充沿用已有结论；只有核心目标改变、目录状态改变或用户要求重新评估时，才由主任务 Agent 重跑。
- 远程 Agent 和其他主机不得把本机目录、当前会话可见性、认证或运行就绪度当作自己的事实；应在各自主机独立安装、检查和建目录。

## 选择模式

- `inventory`：用户询问“装了什么”时，运行 `python3 "${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py" inventory`；默认只列本机能力，只有明确要求时才加 `--all`。
- `match`：新项目或非简单任务需要选能力时，查询目录并判断 `full`、`partial`、`gap` 或 `blocked`。
- `direct/no-special-capability`：简单翻译、简单格式化、当前时间/日期、单行 shell 语法或单一稳定事实直接处理。
- `assess-only`：用户只要评估时，停在只读结论；不会安装、认证或写入外部系统。
- `execute`：用户要求完成任务时，评估后继续使用入围能力；仍遵守安装、认证、付费和外部写入确认门槛。

显式点名某个技能或插件时，只做轻量核验：确认当前会话可见、读取其完整说明并检查阻塞，不再进行无关的全目录匹配。

## 工作流

1. 运行 `python3 "${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py" status --json` 做默认快速检查。先读取 JSON：若 `refresh_required == true` 且 `outcome == partial`，包括 `missing`、`legacy_unverified` 或其他可重建 artifact 状态，运行 `python3 "${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py" refresh` 后重新检查；重建前未验证 catalog 不得返回候选。若 `outcome == blocked`，把它视为权限、CLI、路径或 I/O 等硬阻塞，报告后停止。不要把 partial 或 blocked 伪装成最新完整清单。
2. 仅在用户明确要求实时核验，或执行前必须确认运行状态时，运行 `python3 "${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py" status --live --json`；状态检查本身不会安装、认证或写入外部系统。
3. 提取任务目标、输入、输出、平台、隐私边界、外部服务、认证、付费、写入要求和成功证据。
4. 生成中英双语搜索词，运行 `python3 "${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py" query --term "<中文>" --term "<English>" --limit 12 --json`，形成短名单；按需用 `--kind`、`--state`、`--parent-plugin`、`--exact` 或 `--explain` 缩小范围。
5. 交叉核对当前运行时的 Available Skills 列表。把当前会话可见性仅作为会话证据，绝不持久化为安装事实。
6. 完整读取每个入围且适用技能的 `SKILL.md` 后再使用；未读完整说明时不要声称可用。
7. 分类为 `full`、`partial`、`gap` 或 `blocked`，并把观察事实与推断分开表述。候选有 `blockers` 或 `blocking_evidence` 时先处理阻塞，再决定是否执行。
8. 优先组合已安装/本地组合。仅当核心能力缺口仍存在时，读取 [external-discovery.md](references/external-discovery.md) 并进行只读外部搜索。
9. 仅在用户明确确认后，才可安装、启用、认证、更新 marketplace、付费、启动后台服务、运行第三方代码或执行外部写入。

## 分类与输出

- `full`：现有已启用或本地能力覆盖全部核心需求，且没有阻断执行的条件。输出一句简短路由语句后继续。
- `partial`：需要组合能力、认证、依赖或补充工具，或目录快照来源不完整。
- `gap`：现有能力无法覆盖核心需求，触发只读外部发现。
- `blocked`：权限、安全、平台、认证或运行条件阻止使用。

对 `partial`、`gap` 或 `blocked` 输出紧凑矩阵：

| 需求 | 候选 | 状态 | 适配 | 限制/证据 |
|---|---|---|---|---|
| `<核心需求>` | `<能力或免安装方案>` | `<安装/启用/认证/运行状态>` | `<partial/gap/blocked>` | `<观察事实；推断另标>` |

随后给出“下一步”。操作结果只使用 `done`、`partial`、`clean-skip`、`blocked` 或 `not-done`，并按实际证据报告。

## 按需读取

- 读取条件：需要拆解需求、排序候选、判断目录新鲜度或套用输出模板时，读取 [routing-policy.md](references/routing-policy.md)。
- 读取条件：确认核心缺口仍存在且准备只读搜索时，读取 [external-discovery.md](references/external-discovery.md)。
- 读取条件：需要解释目录字段、状态、证据置信度、运行时就绪度、完整性或隐私边界时，读取 [registry-schema.md](references/registry-schema.md)。
