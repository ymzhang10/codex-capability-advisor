# 能力目录 Schema

兼容契约保持 `schema_version: 1`，当前增量契约为 `schema_revision: 2`。CLI 状态是权威依据；缓存永不证明已安装，manifest 也不证明运行端点可达。

## 顶层目录字段

- `schema_version` / `schema_revision`：分别为 `1` / `2`。
- `generation_id`、`generated_at`、`fingerprint`：一次原子生成的身份、时间和去敏来源指纹。
- `codex_cli`：实际发现的 CLI 路径、版本与泛化告警，不含参数值或秘密。
- `source_health`：`plugin_list`、`marketplace_list`、`mcp_list`、`filesystem`、`runtime_skills` 的采集状态和降级信息。
- `plugins`：插件安装、启用、可安装或缓存状态行。
- `capabilities`：统一的 plugin、skill、app、MCP 能力行。
- `runtime_targets`：从 manifest 与实时 CLI 聚合的 MCP 等运行目标；同名但端点或传输族不同的目标不得误合并。
- `mcp_servers`：兼容旧消费者的实时 MCP 摘要。
- `warnings`、`counts`：泛化异常和分层计数。

## 命令结果字段

- 通用：`schema_version`、`schema_revision`、`outcome`、`warnings`、`source_health`。
- `status --json`：默认只做快速持久化校验，返回 `fresh`、`reason`、`catalog_path`、`state_path`、`age_seconds`、`fingerprint`、`validation_scope`、`live_checked`、`artifact_valid`、`source_current`、`cheap_source_match`、`refresh_required`。`status --live --json` 才运行实时来源检查。status/query/inventory 都接受 `--summary-path`；未提供时绑定当前 HOME 下的默认摘要目标。
- `refresh`：`reason`、`artifact_paths`、`counts`、`fingerprint`、`generation_id`、`dry_run`。任一权威 CLI 来源为 partial 时，不覆盖上一代完整 artifact。
- `query`：`terms`、`limit`、`count`、`candidates`、快照 `source_health` 和首屏 `blocking_evidence`；候选同时返回相关性与运行就绪证据。
- `inventory`：默认只返回本机安装或独立本地能力；`--all` 才包含 available 和 cache_only。

## 能力身份与来源字段

每个能力行至少包含：`id`、`kind`、`name`、`parent_plugin_id`、`origin`、`state`、`install_state`、`installed_version`、`discovered_version`、`description`、`keywords`、`default_prompts`、`category`、`capabilities`、`repository`、`license`、`evidence_paths`、`content_hash`、`warnings`、`evidence_confidence`、`runtime_confidence`、`last_checked_at`，以及可为空的 `interface`、`policy`、`dependencies`、`auth_policy`、`install_policy`、`install_policy_source`、`marketplace_name`、`provenance`、`accessibility`。

- `plugin`：可安装或已安装插件包，也可作为子能力父级。
- `skill`：带 `SKILL.md` 的指令能力；使用前仍需完整读取说明。
- `app`：插件声明的连接器能力；声明存在不等于认证或工具可见。
- `MCP`：MCP server 或插件声明的运行能力；声明存在不等于端点可达。
- `cache_only`：一种 `state`，只说明本机缓存发现过元数据，不是 kind，也不是 installed。
- 其他常见 state：`installed_enabled`、`installed_disabled`、`local`、`system`、`available`。
- `scope`：包含 `type` 与 `root`；区分 repo、user、admin、system、plugin 和显式 extra root。
- `agents/openai.yaml` 是技能的可选界面元数据；`name` 与主体 `description` 仍以 `SKILL.md` 为准。`interface.default_prompt` 去重并入 `default_prompts`，两份文件共同进入 `evidence_paths` 与组合内容哈希。文件缺失是正常状态；文件存在但解析异常才降低置信度。
- `dependencies.tools` 严格 allowlist 只保留经过类型校验的 `type`、`value`、`description`、`transport`、`url` 和 `optional`；`args/env/headers/config` 及其他执行配置不进入目录。非法 interface、icons 或 dependency 字段必须产生泛化 warning 并降低置信度。
- 插件 manifest 的 camelCase 界面字段统一写成 snake_case，包括显示名、长短说明、开发者、类别、能力、站点与政策链接、默认提示、品牌色和图标。CLI 的认证/安装策略与 marketplace 名称也统一为 snake_case；`provenance` 只保留经过类型校验的安全 `kind`，不复制来源配置。
- `app.accessibility` 在没有会话级直接证据时固定为 `unknown`；目录不会为了推断该字段而自动调用未定义的 app/list 命令。
- 稳定 ID 对文件型资源使用来源标签、可移植根键的短哈希、相对资源路径和语义身份；inline app/MCP 优先使用经过脱敏的 id、name、endpoint、connector 等语义字段，同一语义键重复时再用脱敏资源指纹消歧。数组顺序和绝对 home、repo、插件根目录不得进入 ID namespace；同名但来源不同的能力必须保持不同 ID。

## 运行就绪字段

每个能力行都有 `enabled`、`authenticated`、`reachable`、`tools_visible`、`callable`、`session_visible`、`runtime_target_ids` 和 `blockers`。布尔运行字段只能是 true、false 或 null：

- true 只能来自相应维度的直接运行时证据；配置或 manifest 不得推断 `reachable`、`tools_visible` 或 `callable` 为 true。
- false 需要明确反证，例如禁用、`not_logged_in` 或工具明确不可见。
- null 表示没有足够证据，不能写成成功或失败。
- `blocking_evidence` 是 query 对候选 `blockers` 与来源限制的首屏汇总。
- `evidence_confidence` 描述来源质量；`runtime_confidence` 只描述运行时判断强度，两者不得混用。cache-only 插件及其子能力的证据置信度固定为 low。

## Artifact 与状态完整性

`state.json` 为当前代的提交记录。v2 状态明确保存 `state_schema_version: 2`、`schema_version`、`schema_revision`、UUID `generation_id`、`source_fingerprint`、`cheap_source_fingerprint`、`cheap_source_scope_version`、`self_hash_algorithm`、四个 artifact 的路径/SHA-256/size，以及排除自身字段后的 state payload 哈希。读取入口共用同一个 validator：

- catalog/state 不可信时，`artifact_valid: false`，不得把目录判为 fresh，也不得继续使用 query/inventory 候选。文档或摘要单独损坏、但 catalog 仍通过本代哈希与 generation 校验时，可继续 partial query/inventory，并明确损坏项。
- state 的 source fingerprint、schema version/revision、`generated_at` 必须与已哈希 catalog 交叉一致；artifact 记录路径必须绑定真实发布目标，尤其不能让 state 把 summary 目标路径重定向到调用方未指定的位置。不能仅重算 state 自哈希来伪造一致性。
- 旧 state 没有 revision 或哈希时保持可识别，但不再信任其中的 catalog 行；status 返回 partial、`refresh_required: true`，query/inventory 返回零候选，等待一次安全重建。
- `source_current` 只表示 live 权威来源与持久化 source fingerprint 的比对；`cheap_source_match` 表示 fast 本地 stat 指纹比对，且每个 `SKILL.md` 都固定纳入 sibling `agents/openai.yaml` 的存在或缺失。`live_checked` 只表示本次是否运行权威 CLI；`validation_scope` 说明 fast 或 live，不能互相冒充。
- refresh 的 clean-skip 之前也必须验证现有 artifact；混代或被篡改的文件必须重建或明确 blocked。
- 发布采用带备份的原子替换；发布后重新运行完整 validator。若发布后校验失败，四个 artifact 与旧 `generation_id` 必须完整回滚。

## 证据、告警与隐私

- `evidence_confidence: high`：来自当前 CLI 或成功解析的直接证据。
- `evidence_confidence: medium`：证据部分直接，但字段或来源不完整。
- `evidence_confidence: low`：仅缓存、解析失败或推断性较强；必须配合 warnings 阅读。
- warnings 不会自动阻断候选，但来源不健康、认证未知、运行未知或解析失败必须降低结论强度。版本提示只在两个插件版本都是严格 ASCII SemVer 且优先级不等时产生；提交 revision、不可比版本、仅 build metadata 不同，以及技能 frontmatter 版本与父插件版本都不得比较。
- cache 多版本全部可按严格 SemVer 比较时才选择最高优先级；存在不可比值时只能做确定性路径回退并给出泛化 warning。安装版本或 CLI 的 available 版本缺 manifest 时，只有精确或同优先级版本的 cache 能作为中等置信度辅助证据；不匹配回退的子能力必须是 `cache_only`、`install_state: unknown`、low，并带阻塞证据。
- 目录排除密钥、secret、token、密码、令牌、凭据、Authorization、HTTP headers、环境变量值、命令参数值、URL 查询参数和秘密型路径片段。键名按词边界与 camelCase 识别，不能误删 `keyboard`、`keynote`、`monkey` 或 `keywords`。
- 医疗、财务、学生、儿童等敏感记录内容只允许抽象能力词，目录不保存文件名、正文、账号或个人信息。
