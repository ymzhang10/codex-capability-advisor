# Codex 能力顾问

[English](README.md) · [为什么需要它](docs/WHY-CAPABILITY-ADVISOR.zh.md) · [安装指南](docs/INSTALLATION.md) · [命令行参考](docs/CLI.md) · [安全与隐私](docs/SECURITY-PRIVACY.md)

Codex 能力顾问是面向 Codex 任务 Agent 的本地能力路由 Skill 与 Python 目录层。它会在非简单任务开始前盘点插件、技能、app 与 MCP 能力。它不是独立 Agent：当前任务的主任务 Agent 读取技能规则、查询本机证据，并负责最终路由与执行判断。

这是独立的社区项目，不是 OpenAI 产品，也不隶属于 OpenAI 或获得 OpenAI 背书。

## 为什么需要它

你有没有在使用 Codex 时，陆续安装了很多个“以后或许用得到”的 Skill，却在真正做项目时想不起自己装过什么？

你有没有明明已经拥有合适的插件，却因为没有想到它，只好重新搜索工具，甚至从头再做一遍？

面对一个新任务，你是否还要手动判断：现有能力够不够、应该组合哪些工具、缺口在哪里，以及外部候选是否安全？

`$capability-advisor` 让 Codex 替你盘点和匹配这些能力。你只需要说明想完成什么，它会先盘点本机插件、技能、app 和 MCP，判断任务属于 `full`、`partial`、`gap` 还是 `blocked`；只有核心能力缺口仍然存在时，才进入保护隐私的只读外部发现。

你不需要记住每个 Skill。Codex 应该知道它什么时候能派上用场。

[阅读完整的项目故事与宣传文案](docs/WHY-CAPABILITY-ADVISOR.zh.md)。

## 它能做什么

- 根据 Codex CLI 输出、插件 manifest、`SKILL.md`、MCP 元数据和缓存元数据，建立带证据的本地能力目录。
- 严格区分已安装、可安装、已禁用、本地、系统和仅缓存状态；缓存绝不作为安装证明。
- 用中英文任务关键词检索目录，同时区分“相关性”和“运行就绪度”。
- 将任务判断为 `full`、`partial`、`gap` 或 `blocked`，并要求使用候选技能前完整读取其说明。
- 只有确认核心能力缺口后，才指导 Codex 进行保护隐私的只读外部发现。
- 安装、启用、认证、付费、启动后台服务、运行第三方代码或外部写入前，必须取得用户明确确认。

附带的 Python 命令只负责生成和查询本地目录，**不会**自己联网搜索或安装第三方软件。外部发现是 Codex 在完成本地评估后遵守的工作策略。

## 任务与主机边界

- 同机且使用同一个 Codex home 时，只要任务 Agent 的 Available Skills 中能看到 `capability-advisor`，就可以加载使用；每个逻辑任务仍由主任务 Agent 路由一次，并由它决定是否重新评估。
- 执行子 Agent 沿用主任务 Agent 交付的候选与证据，不自行重复能力路由。
- 旧任务或同一任务的后续补充沿用已有结论；只有核心目标或目录状态改变，或用户要求重新评估时才重跑。
- 远程 Agent 和其他电脑不会继承本机目录、会话可见性、认证或运行就绪度事实；每台主机都要单独安装 Skill 并建立自己的本地目录。

## 环境要求

- Python 3.11 或更高版本；运行代码只使用 Python 标准库。
- 实时采集需要本机存在可工作的 Codex CLI。
- 目前主要在 macOS 上验证。其他平台在 CLI 和能力路径可被发现时可能可用，但暂不承诺完整兼容。

## 安装

克隆仓库后，只把技能目录复制到 Codex skills 目录：

```bash
git clone https://github.com/ymzhang10/codex-capability-advisor.git
cd codex-capability-advisor

codex_home="${CODEX_HOME:-$HOME/.codex}"
skill_target="$codex_home/skills/capability-advisor"

if [ -e "$skill_target" ]; then
  mv "$skill_target" "$skill_target.backup-$(date +%Y%m%d-%H%M%S)"
fi

mkdir -p "$codex_home/skills"
cp -R skills/capability-advisor "$skill_target"
```

随后新建一个 Codex 任务，让技能列表重新加载。验证方法和可选的全局自动路由规则见[安装指南](docs/INSTALLATION.md)。

## 日常使用

可以在需求中显式调用：

```text
请使用 $capability-advisor 评估这个任务可使用的已安装能力，识别缺口；
只有核心缺口仍存在时，才做只读外部发现。
```

如果希望对非简单新任务自动评估，可把安装指南中的能力路由示例加入全局 `AGENTS.md`。简单翻译、简单格式化、时间/日期、单行 shell 语法和单一稳定事实应直接处理，不启动能力顾问。

本地目录命令有四个：

```bash
advisor="${CODEX_HOME:-$HOME/.codex}/skills/capability-advisor/scripts/capability_catalog.py"

python3 "$advisor" status --json
python3 "$advisor" refresh
python3 "$advisor" query --term "视频字幕" --term "video subtitles" --json
python3 "$advisor" inventory --json
```

- `status --json`：只校验已有目录，不调用实时 Codex CLI。
- `status --live --json`：采集实时来源并与已有目录比较。
- `refresh [--force] [--dry-run]`：采集当前来源，并在需要时安全发布新目录。
- `query`：按相关性和就绪度返回候选；可以重复使用 `--term` 输入中英文关键词。
- `inventory`：默认只列本机现有能力；加 `--all` 才包含可安装和仅缓存条目。

`status --live` 和 `refresh` 会调用本机 Codex CLI。它们本身不安装、不认证，但底层 CLI 是否使用网络取决于本机 Codex 版本和配置，不能把它们视为绝对离线操作。

过滤参数、结果帧和退出码见[命令行参考](docs/CLI.md)。

## 本地生成数据

默认写入：

- `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor/catalog.json`
- `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor/catalog.md`
- `${CODEX_HOME:-$HOME/.codex}/workspaces/capability-advisor/state.json`
- `$HOME/Codex-插件清单.md`

这些动态文件不会进入本仓库。目录虽然会过滤密钥值，但仍可能包含能力名称和本地证据路径。请把它当作本地元数据；未经人工检查和脱敏，不要公开发布或作为附件分享。

## 安全模型

能力顾问会把观察事实与推断分开，不把“可安装”或“存在缓存”误报为“已安装”，并将未知认证状态和未知运行健康度保留为未知。处理敏感任务时，外部查询只能使用抽象能力词，不能带本地路径、文件名、记录正文、账号标识或个人信息。

涉及敏感项目时，请先阅读[安全与隐私](docs/SECURITY-PRIVACY.md)。

## 开发与验证

```bash
bash scripts/validate.sh
```

测试覆盖 CLI 回退、目录状态分类、同名能力命名空间、版本处理、元数据隐私、artifact 完整性、刷新逻辑和查询排序。进一步说明见[贡献指南](CONTRIBUTING.md)和[架构说明](docs/ARCHITECTURE.md)。

## 范围与限制

- 不包含后台服务、定时任务、数据库、UI 或 marketplace 自动更新。
- 不会自动安装、启用、认证、付费或执行外部写入。
- 当前会话可见性只是会话级复核，不会被持久化为安装事实。
- 目录是快照；过期、损坏或来源改变时应先检查并刷新。
- app 或 MCP 声明存在，不代表已经认证、端点可达、工具可见或可以调用。

## 许可

采用 [MIT License](LICENSE)。项目归属与商标说明见 [NOTICE](NOTICE)。
