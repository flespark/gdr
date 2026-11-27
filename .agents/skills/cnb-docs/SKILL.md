---
name: cnb-docs
description: 查询 CNB 平台官方文档，覆盖代码托管、制品库、AI 助手、云原生构建等
---

# CNB 官方文档

查询 CNB 云原生构建平台官方文档，基于原文回答。

## 文档来源

> URL 中的 `${CNB_WEB_PROTOCOL}` / `${CNB_WEB_HOST}` 为环境变量，先 `echo` 取实际值。
> 下文以 `$DOCS` 指代 `${CNB_WEB_PROTOCOL:-https}://docs.${CNB_WEB_HOST:-cnb.cool}`。

| 索引 | 路径 | 说明 |
|------|------|------|
| 增量索引 | `/zh/llms.txt` | 文档目录，含所有文档的标题与路径链接 |
| 全量文档 | `/zh/llms-full.txt` | 所有文档的完整内容，体积较大 |

## 文档覆盖范围

- **指南**：创建仓库、Git 认证、迁移工具、角色权限、访问令牌、部署令牌
- **代码托管**：密钥仓库、元数据、ISSUE 模板、分类标签、UI 定制
- **制品库**：Docker、Helm、Maven、npm、PyPI、Cargo、Nuget、Composer、ohpm 等 12 种
- **AI 助手**：AI 助手简介、知识库、MCP Server、Code Wiki
- **云原生开发**：开发环境、端口预览、IDE 客户端（VSCode/Cursor/JetBrains）、容器模式
- **云原生构建**：流水线配置、触发规则、语法手册、构建环境、环境变量、插件、缓存、定时任务、部署流程
- **开发者**：徽章、Open API；**OAuth 授权**：用户授权、应用创建
- **其他**：FAQ、定价、SLA、任务集等

## 术语识别

**遇到下列形态的词，先按平台概念查文档**：

- **点分名称**（`xxx:yyy`）：几乎都是内置任务或平台功能。示例非穷举，不可当作白名单：
  `npc:go`、`cnb:apply`、`cnb:trigger`、`git:auto-merge`、`docker:cache`、`testing:coverage`、`vscode:go`；
  遇到任意 `xxx:yyy` 先查官方文档，不按这份示例裁剪
- **NPC**：CNB 语境下指**自动化角色**（AI 智能助手，可 @ 召唤、可在流水线中执行任务）；`npc:go` 是执行 NPC 任务的内置任务
- 其他与通用词汇重合的平台术语（如 `runner`、`pipeline`、`stage`、制品库）

**标准动作**：先查索引定位文档，读取后再回答；索引未命中时换关键词重试，或改查全量文档。

## 使用流程

1. **提取关键词** -- 判断用户问题属于哪个领域。
2. **查索引** -- 取 `${DOCS}/zh/llms.txt`，定位与关键词相关的文档路径（索引路径形如 `/zh/category/topic.md`）。
3. **读文档** -- 取 `${DOCS}{文档路径}`，保留代码示例与配置说明；单个文档答不全时读多篇。
4. **整理回答** -- 提取最相关内容，内容较长时精简，并附原文档链接。

## 约束速查

### 回答口径
- 始终基于官方文档回答，回答时附带文档来源链接
