# CNB 环境变量详解

> **完整变量清单以官方文档为准**，用 `cnb-docs` skill 现查。
> 本文件只写**机制与写法**。

## 声明和导入

```yaml
- env:                           # Pipeline/Job 级
    MY_VAR: value
  imports:                       # 导入密钥仓库（通过 https 绝对路径引用独立密钥仓库）
    - https://cnb.cool/<org>/<secret-repo>/-/blob/main/secrets.yml
    - $NEXT_FILE                 # 前面文件的变量对后面有效
```

`env` 与 `imports` key 冲突时，`env` 优先；跨 Stage 传递用 `exports`（见下节）。

> **密钥仓库引用方式**：敏感信息（token、密码、webhook url 等）放独立密钥仓库，用 https 绝对路径引用：`https://cnb.cool/<org>/<secret-repo>/-/blob/main/<file>.yml`。权限校验有问题时用 `cnb-docs` 查官方文件引用文档。

---

## 导出和传递（跨 Stage）

### 方式 1：从脚本输出解析

```yaml
- name: set-version
  script: echo "##[set-output VERSION=1.0.0]"
  exports:
    VERSION: MY_VERSION          # from-key: to-key
```

### 方式 2：从执行结果导出

```yaml
- name: run-script
  script: echo -n "hello"
  exports:
    info: SCRIPT_OUTPUT          # info/code/stdout/stderr/skip
```

### 方式 3：从内置任务导出

```yaml
- name: release
  type: git:release
  options: { tag: v1.0.0 }
  exports:
    version: RELEASE_VERSION
```

---

## set-output 编码

`##[set-output key=value]` 支持以下编码前缀（用于含换行等特殊字符的值）：

- `##[set-output key=base64,<base64编码值>]`
- `##[set-output key=escape<转义值>]`

变量值的长度上限以官方环境变量文档为准。

---

## 变量替换

以下字段支持 `$VAR` 替换：

- `env`、`imports`
- `options` / `optionsFrom`
- `settings` / `settingsFrom`
- `docker`（image / build / volumes）
- `stage.image`
- `ifModify`、`name`
- `lock.key`、`allowFailure`
- `runner.tags`

用 `\$` 阻止替换。

只有 `$VAR` 这一种写法，没有 `${{VAR}}`；写成 `${{}}` 会原样留在配置里当字面量。
变量在该事件下不注入时替换为空字符串，判真一律写 `[ -n "$VAR" ]`。
不假定不注入时是某个具体字面量。

---

## 最容易用错的几个

全表交给 `cnb-docs`，这里只列判读时最容易踩的：

- `CNB_BRANCH`：合并类事件下是**目标分支**，`push` / `vscode` 等是当前分支。按「当前分支」打镜像 tag
  在 PR 流水线里会打成主干名，按事件取分支
- `CNB_COMMIT`：随事件变——`push` 取最后一次提交、`pull_request` 取源分支、`issue.*` 取默认分支、
  `pull_request.merged` 取合并后 SHA。工作区版本同样不固定（预合并 / 目标分支 / clone 落地的那条分支），
  不假定只有一种

- `CNB_PIPELINE_KEY`：对象形式的流水线取 key 名（如 `frontend`），数组形式取自动索引（如 `pipeline-0`）；
  按 key 关联配置时优先用它，`CNB_PIPELINE_NAME` 在未声明 `name` 时为空
- `CNB_PIPELINE_STATUS` / `CNB_BUILD_FAILED_MSG`：分别在 `endStages` / `failStages` 中才有值
- `CNB_TOKEN`：构建期临时令牌，权限随事件分三档（工作模式 NPC / 不可信事件 / 其它可信事件）；
  PR 事件的权限受限，敏感操作放 `push`/`pull_request.target`/`tag_push`
- `CNB_` 前缀为系统保留，自定义变量另起前缀；引用非内置 `CNB_` 变量按拼写错误处理。
  **优先用内置变量**，不用 `date`、`git rev-parse` 自己拼：`CNB_BUILD_ID`、`CNB_BUILD_WEB_URL`、
  `CNB_COMMIT_SHORT`、`CNB_BRANCH_SHA`、`CNB_REPO_URL_HTTPS` 平台已注入

## 内置变量怎么查

1. **要全表** → 用 `cnb-docs` 查官方内置变量文档：按基础 / 提交 / 仓库 / 构建 / 合并 /
   云原生开发 / Issue / 评论 / NPC 分类，且标注了每个变量的可用事件。
2. **要判读某个变量** → 看该页对应条目；涉及**在哪个阶段有值**（如收尾/失败阶段才注入的）尤其要回查文档。
3. **要确认某个 `CNB_*` 是不是内置** → 查文档；查不到按拼写错误处理。

常被写错的两类：

- **阶段相关**：只在 `endStages` / `failStages` 中有值的变量，在 `stages` 里读是空的。
- **事件相关**：PR 类、Issue 类、评论类、NPC 类变量只在对应事件下注入。

> **内置变量清单以官方环境变量文档为准**；发现文档已更新时，顺手把本文过时的表述改掉。

---

## 变量命名规则

- 由字母、数字、下划线组成
- 以字母或下划线开头
- 大小写敏感
- **另起前缀**：所有 `CNB_` 开头的变量为系统内置只读变量，用户自定义变量使用其他前缀
