---
name: cnb-pipeline
description: 编写、修改、审查 .cnb.yml 流水线配置，诊断构建失败原因并优化性能，分析长日志耗时
---

# CNB 流水线配置与诊断

> 项目有 `.cnb.yml` 既有约定、`CONTRIBUTING` 或其它明确说明时，一律以项目规定为准。

## 事实来源（重要）

**平台知识现查官方文档**。字段名、内置任务参数、事件适用性、变量清单、构建节点规格、插件用法，
一律用 `cnb-docs` skill 现查。

**判据留主干；模式、语法、插件、诊断的操作细节放 `references/` 按需读**，「模式判定」一节列每册的读取时机。

- **先看后写**：写 `.cnb.yml` 前先查文档，字段和事件名以文档原文为据。
- **错从哪里错**：配置与文档不一致时，先回官方文档核对原文，再回头读对应分册。
- **以文档为准**：配置与文档不符时信文档；顺手把本文件里过时的表述改掉。
- **示例值是占位**：文中镜像名、架构标签、插件名、内置任务参数都不是约定，落笔前按文档取实际值。

## 模式判定

先按下表定位到该走哪条流程、该读哪一册；主干只留判据，操作细节都在分册里。

| 触发 | 走哪里 |
|---|---|
| 写/改流水线 | 「配置工作流程」（主干） |
| 定时任务（crontab）配置与排查 | `references/crontab.md`（分支限定、同步机制、负责人、触发管控） |
| 失败/报错/慢/优化 | 「诊断工作流程」（主干）→ `references/diagnose-guide.md` |
| 耗时分析（"时间花在哪"，CI 日志 / 会话日志 / 慢命令） | `references/log-duration-analysis.md`（耗时取 `duration`、命令间隔按残差单列；先判合理性再归因；有模型轮次时给三层占比） |
| 选节点/调度/自托管 Runner 配置与排查 | 「自托管构建机」（主干）→ `references/self-hosted-runner.md` |
| 写 `type` 内置任务 | `references/builtin-tasks.md` |
| 写 `env`/`imports`/`exports`/变量取值 | `references/env-variables.md` |
| 字段易错点、结构骨架、三链语义取值 | `references/syntax-reference.md` |
| 搜插件市场、生成插件任务配置 | `references/plugin-search.md` |
| 复用、多模块编排、套现成模式 | `references/best-practices.md` |

分册按需读：落到对应那一步再读；简单流水线直接套骨架。

## 配置工作流程

按序执行（前四步**先看后写**，第五步**落笔**，第六步**对照文档核对**）：

1. **先问需求** — 明确触发分支、事件、构建语言/环境、构建步骤、特殊需求。信息充足可直接生成。
2. **先读现状** — 修改场景下先读 `.cnb.yml` 与 `.ci/` 目录。
3. **查文档** — 事件名、字段、变量、节点规格这类平台事实，先让 `cnb-docs` 现查官方文档，
   **拿不准就查，写之前先有文档原文**。
4. **插件查证** — 需要插件任务（`image` + `settings`）时按 `references/plugin-search.md` 走：
   搜索插件市场 → 读插件 README → 生成配置片段，`settings` 参数以插件 README 为准现取。
5. **套骨架生成** — 按 `references/syntax-reference.md`「结构骨架」生成完整可运行的配置。
6. **对照文档核对** — 每次生成/修改后，逐项拿官方文档核对一遍（见下）。
7. **解释要点** — 简要说明关键部分。

### 对照文档核对

不跑校验脚本（`node validator/validate.js`）。核对一律走官方文档。

生成/改完后按下表逐项核对，**每一条都要有文档出处**：

| 核对项 | 怎么核 |
|---|---|
| 结构 | 字段名、层级、缩进是否与官方语法手册一致（`.cnb.yml` 用空格缩进） |
| 事件 | 触发事件名是否存在、是否适用该内置任务（查任务页「适用事件」小节） |
| 变量 | 内置变量名拼写、在哪个事件/阶段才有值（查环境变量文档） |
| 插件 | `settings` 参数名、必填性是否与插件 README 一致 |
| 骨架 | 与 `references/syntax-reference.md`「结构骨架」逐字段比对，含 `version`/`main` 等结构字段 |

核对不过时按失败的那一环回查：

1. **语法问题** → YAML 缩进用空格、引号、特殊字符转义
2. **语义问题** → 字段/变量/事件的语义回官方文档核对原文，再读对应分册
3. **Schema 问题** → 字段名拼写、类型、必填项，对照官方语法手册

> 分册里的规则表按写作参考使用，**与文档不一致时以文档为准**，并顺手把分册里过时的表述改掉。

## 诊断工作流程

两种模式：**🔧 失败诊断**（根因分析 + 修复）｜**⚡ 性能优化**（瓶颈分析 + 加速）。
失败 + 慢并存时，先诊断失败，再附耗时分析。依赖 `cnb-api` 查构建状态、下载日志。

1. **取数据** — 失败诊断用 `cnb pulls get-ci-logs`（自动定位失败构建，可用 `--sn` 指定）；
   性能优化先取 Stage 耗时与慢 Stage 日志（如 `cnb pulls get-ci-timing`）。
   需指定构建号时，取 `cnb pulls check-status` 的 `target_url` 末段作为 `--sn`，
   也可从构建链接的 `/-/build/logs/{sn}` 片段取，或 `cnb build get-build-logs` 查历史构建。
   只有构建链接、没有 PR 时 `pulls get-ci-logs` 用不了，走 `build get-build-status` → `build get-build-stage`；
   单段日志被平台截断（102400 上限）时用 `build build-runner-download-log` 取全量。
2. **先判后修** — 判定失败类型或耗时瓶颈，给出修复/优化建议；配置相关问题查 `cnb-docs` 对应文档后分析。
   判定口径、报告模板与注意事项见 `references/diagnose-guide.md`。
3. **顺手沉淀** — 诊断发现项目可改进项时，只完善与本次失败直接相关的现有 skill，
   且必须有用户明确要求；项目里已有该 skill 不等于自动授权。不新建、不跨主题扩张，
   新建 skill 单独走任务。
4. **修后即收工** — 修复 CI 报错并推送后**立即结束**，不等待、不轮询。

**失败类型判定**（代码 🔴 / 配置 🟡 / 外部服务 🔵 的关键词对照表）、**性能优化要点**
（瓶颈日志特征、并行空间判断）、**报告模板**与**注意事项**，见 `references/diagnose-guide.md`。
一句话取舍：多 Stage 失败先看**最先失败**的，多类型并存按 代码 > 配置 > 外部服务，失败诊断时长日志只看**末尾**
（耗时分析按 `references/log-duration-analysis.md` 全量读）。

---

## 自托管构建机

自定义构建机把自有物理机/虚拟机接入平台作为构建节点。**接入后的配置限制、平台识别与问题排查
见 `references/self-hosted-runner.md`**；新增节点等一次性接入操作用 `cnb-docs` 查官方文档。

一句话：调度靠 **`runner.namespace: group` + `runner.tags` 双配必需**（缺一则报 `RUNNER_TAGS_REQUIRED`），
标签是「与」关系；Mac/Windows 上平台级 Docker 构建环境关闭（`docker.image` 不生效），
排查前先从构建日志的 `Platform detection results:` 认出 Runner 类型。

---

## 约束速查

跨册红线，字段级易错点见 `references/syntax-reference.md`，变量与复用细节见各自分册。

**语法**

- **缩进用空格**：YAML 缩进一律空格；分支名含特殊字符时用引号包裹，如 `"feature/*"`

**语义**

- **执行定序**：Pipeline 内 Stage 顺序执行；Stage 内 `jobs` 数组为串行
- **密钥就近**：`imports` Pipeline 级对全部 stages 生效，Stage 级仅对当前 Stage 生效——仅特定 Stage 需要的密钥在 Stage 级引用
- **仓库级事件归位**：`issue.*`/`tag_push`/`tag_deploy.*`/`vscode`/`auto_tag` 与分支无关，
  写在 `$` 兜底分支下；`crontab` 写在具体分支名下；`issue.comment@npc`/`pull_request.comment@npc`
  按角色名写在 `$` 或具体角色名下（角色名与 `npc.roles[].name` 精确匹配，glob 不生效）
- **内置任务事件**：内置任务支持的事件各不相同，写 `type` 前先查该任务文档页的「适用事件」

**安全**

- **敏感走 push**：PR 事件 `CNB_TOKEN` 权限受限，敏感操作放 `push`/`pull_request.target`/`tag_push`

**收工**

- **修后即收工**：推送修复代码后立即结束，不 `sleep`、不循环查询 `check-status`
