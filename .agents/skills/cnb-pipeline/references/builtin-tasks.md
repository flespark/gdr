# CNB 内置任务参考

**任务清单、参数、适用事件一律以官方文档为准**，统一交给 `cnb-docs` 现查。

> 本文件只留**用法骨架**和容易踩的判断点。

## 用法骨架

内置任务用 `type` 指定（点分名称 `<分类>:<任务名>`），`options` 传参，`exports` 导出结果为环境变量：

```yaml
- name: my-task
  type: <type>
  options:
    key: value
  # optionsFrom: options.yml     # 从文件加载 options
  exports:
    output_key: ENV_VAR_NAME
```

判断要点：

- **点分名称不是命令**：`xxx:yyy` 都是内置任务类型（`npc:go`、`cnb:apply`、`vscode:go`…），
  含义以官方文档为准，字面只作线索。
- **先查适用事件**：部分任务只在特定事件下生效，用错事件会构建失败或无效果。
  写 `type` 之前先翻该任务的文档页，确认当前事件在列表里。
- **导出优先于解析日志**：任务结果用 `exports` 拿，grep 日志作兜底。

## 常用任务：先查再写

常见的内置任务（触发其他仓库 `cnb:trigger`、触发子流水线 `cnb:apply`、多 Pipeline 协作
`cnb:await`/`cnb:resolve`、缓存镜像 `docker:cache`、自动合并 `git:auto-merge`、
发布 `git:release`、评审人 `git:reviewer`、Issue/PR 更新、覆盖率上报、TAPD、
`vscode:go`、`npc:go`…）的**用途可以凭名字猜，参数和适用事件以文档为据**——
写 `type` 之前先让 `cnb-docs` 查该任务的文档页。

判断顺序：

1. 先确认这个任务在当前事件下有效（任务页的「适用事件」小节就是答案）。
   `api_trigger_*` / `web_trigger_*` / `tag_deploy.*` 这类前缀事件，按文档对
   `api_trigger` / `web_trigger` / `tag_deploy` 的说明判断。
2. 再确认 `options` 参数名与必填性。
3. 拿不准就先查，查清再写。

> **事件的可用性一律以官方任务页「适用事件」为准**；查到与本文表述不符时，顺手把这里改掉。

## npc:go 要点

让 AI 在流水线里干活的入口，支持所有事件。**参数与用法以官方 `npc:go` 与 NPC 文档为准**，
用 `cnb-docs` 现查。这里只记容易搞错的几条：

- **提示词来源取决于触发方式**：评论触发（`issue.comment@npc` / `pull_request.comment@npc`）
  由平台按 `.cnb/settings.yml` 的角色定义注入，`options` 里配的提示词会被忽略；
  其他触发方式（`api_trigger`、`push`、`crontab`、手动触发等）需要自己在 `options` 里给提示词，
  且**用户输入类参数要写全**，只配角色名会被拦下。
- **角色名精确匹配**：注释触发的角色名须与 `npc.roles[].name` 完全一致，不支持 glob。
- **权限随人**：NPC 的 `CNB_TOKEN` 上限看触发用户在仓库里的角色；低权限角色拿不到工作模式
  （工作模式指 NPC 可自主写码、推分支、提 PR，由评论区的「替我上班」开关开启）。
- **跑在指定镜像里**：默认 `cnbcool/default-npc:latest`，可在 `docker.image` 换成自带
  CLI/Skills 的镜像。

失败通知场景常与 `failStages` 搭配；成功/失败通知的放置规则见 `SKILL.md`「Stage 执行语义」。
