# CI 流水线诊断指南

两种模式：**🔧 失败诊断**（根因分析 + 修复）｜**⚡ 性能优化**（瓶颈分析 + 加速）。
失败 + 慢并存时，先诊断失败，再附耗时分析。

依赖 [cnb-api] skill：查询构建状态、下载日志。

---

## Step 1：确定构建 sn（可选）

默认不传 `--sn`，CLI 自动定位失败构建。需显式指定时，从 `cnb pulls check-status` 对应检查项的 `target_url` 末段取 sn（形如 `cnb-xxx-xxxxxxxxx`）；`context` 字段只作展示名。

其他来源：

| 用户输入 | 获取方式 |
|---------|---------|
| 构建链接 | URL 中 `/-/build/logs/{sn}` 片段 |
| 已知 sn | 直接使用 |
| 历史构建 | `cnb build get-build-logs --repo ... --sourceRef ...` 查询后挑选 |

只有构建链接、没有对应 PR 时 `pulls get-ci-logs` 用不了（它要 PR 编号），改走 build 模块：

```bash
cnb build get-build-status --repo R --sn <sn>                            # 阶段状态与耗时，拿到 pipelineId / stageId
cnb build get-build-stage  --repo R --sn <sn> --pipelineId P --stageId S # 单段日志
cnb build build-runner-download-log --repo R --pipelineId P              # 全量日志，返回落盘文件路径
```

- 阶段日志在平台侧有 102400 字符上限，超出会插入 `The log length exceeds the limit(102400)` 并丢掉中间那段，换参数也拿不回来；先看末尾报错，需要全文用 `build-runner-download-log`。
- 参数命名不统一：`--pipelineId` / `--stageId` 是驼峰，`--sn` / `--page-size` 是连字符；写错时报错会带 `--help`。
- 输出超过 100KB 时 MCP 只回开头和结尾，中间在结果给出的临时文件里，用 grep / tail 查。

---

## 🔧 失败诊断

```bash
cnb pulls get-ci-logs           # 自动定位失败构建
```

CLI 自动：查询状态 → 定位失败 Stage → 获取详细日志（无日志时降级到全量 + base64 解码）→ 输出耗时概览。

**失败类型判定**：

| 类型 | 特征关键词 | 处理 |
|------|-----------|------|
| 🔴 代码 | `error:` `FAILED` `test failed` `eslint` `TypeError` `SyntaxError` `npm ERR!` `ERESOLVE` | 定位错误文件/行号，关联最近提交 |
| 🟡 配置 | `image not found` `pull image failed` `invalid configuration` `env not set` `permission denied` `OOM` | 读取 `.cnb.yml` / `.ci/` 分析配置 |
| 🔵 外部服务 | `ETIMEDOUT` `ECONNREFUSED` `ENOTFOUND` `502/503/504` `rate limit` `SSL` | 指出故障服务，给出重试动作 |

---

## ⚡ 性能优化

通过 `cnb build --help` / `cnb pulls --help` 探索可用命令，获取构建的 Stage 耗时数据和慢 Stage 日志。

分析要点：耗时 >5min、占比 >50%、无依赖可并行。

**常见瓶颈**：

| 优化点 | 日志特征 |
|--------|---------|
| 依赖安装慢 | `added X packages in Ys`（>60s）、无 `cache hit` |
| 缺少缓存 | 每次重新下载依赖 |
| 镜像拉取慢 | `Pulling from`、`Status: Downloaded` |
| 测试执行慢 | `Test Suites:`、`Duration` |
| 串行可并行 | 多个无依赖 Stage 串行 |
| 重复工作 | 多处相同 install/build |

结合 `.cnb.yml` / `.ci/` 分析并行空间、缓存配置、镜像选择。

分析对象是**长日志**（CI 日志、会话日志、慢命令输出）时，字段识别、耗时归因与输出模板
见 `references/log-duration-analysis.md`（核心口径：耗时取 `duration` 字段、命令间隔按残差单列；
日志含模型轮次时另算「模型 / 命令 / 平台」三层占比并给总结）。

---

## 报告输出

- **失败诊断**：构建编号、失败类型、Pipeline/Stage 状态表、根因（含关键日志）、修复建议。
- **性能优化**：构建编号、总耗时、Stage 耗时排行、瓶颈分析、按收益排序的优化建议（附预估节省时间与 `.cnb.yml` 修改片段）。
  长日志按 `references/log-duration-analysis.md` 的模板输出：**先判合理性**——耗时合理时给
  「耗时构成 + 可选提速」；存在可避免的浪费时，按根因合并、按浪费时长降序输出
  「N. **根因** —— 浪费约 X 分钟（其中 Y 分钟是纯失败）」+ 证据段 + 闭合校验。

报告遵循**结论先行**：先给判定结论，再附证据日志。

---

## 注意事项

- **先失效先查**：多 Stage 失败时优先分析**最先失败**的（根因）。
- **类型定优先级**：多类型并存时按 代码 > 配置 > 外部服务。
- **只看末尾**：失败诊断时长日志只关注**末尾**错误信息（耗时分析需全量读）。
- **脱敏输出**：不暴露 Token / 密码等敏感信息。
- **建议可操作**：优化建议只写在仓库或流水线里用户自己能改的部分，优先最大收益方案；
  平台内部机制（模型选择、agent 策略、会话超时等）只作备注，不列为建议。
- **改后即收工**：推送修复代码后立即结束，不 `sleep`、不循环查询。
