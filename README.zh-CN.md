# GDR

[English](README.md) | 简体中文

面向 RTOS 嵌入式固件调试的 GDB 辅助框架。

GDR 运行在 GDB Python 解释器中，在目标停机时以只读、无 inferior call 方式提供三层调试能力，思路参考 [GEF](#致谢) 与 [Asterinas GDB helper](#致谢)：

1. **RTOS 命令树** — 每个 RTOS 适配器提供独立命令树（如 `rtt threads`、`frt tasks`、`rtt check`、`rtt heap dump`、`rtt bt`）汇总系统状态与诊断信息。
2. **pretty-printer** — 在 GDB 打印已知内核结构体（如 `p ui_task`）时折叠为一行摘要，需要原始视图时使用 `p /r`。
3. **便利函数** — `$gdr_task("main")`、`$gdr_tasks()`、`$gdr_object(kind, target)` 返回目标原生 `gdb.Value`，继续使用原生 GDB 表达式检查字段。

## 支持的 RTOS

| RTOS | 版本 | 栈回溯与已保存 `PC` 支持的 ISA | 状态 |
| --- | --- | --- | --- |
| RT-Thread | 3.1.x、4.0.x、4.1.x | Armv6-M/v7-M/v7E-M/v8-M Mainline（无 SMP/MPU）、Armv7-A、RV32/RV64（无厂商扩展） | 已实现；[支持矩阵](docs/user/zh/reference/support-matrix.md) / [适配器](docs/dev/rtos-adapter/rtthread.md) · [栈回溯](docs/dev/backtrace/rtthread.md) |
| FreeRTOS | V10.3.0–V11.3.x | Armv6-M/v7-M/v7E-M/v8-M Mainline（SMP/MPU）、RV32/RV64（无厂商扩展） | 已实现；[支持矩阵](docs/user/zh/reference/support-matrix.md) / [适配器](docs/dev/rtos-adapter/freertos.md) · [栈回溯](docs/dev/backtrace/freertos.md) |

`timer`、`IPC`、`heap` 与 `task` 结构体字段仅依赖 DWARF 调试信息，适用于任意 GDB 支持的架构；仅 `backtrace` 与已保存任务的 `PC` 列解码依赖上表 ISA（未支持 ISA 显示 `N/A`）。

## 快速开始

需要启用 Python 3.10+ 的 GDB 以及未 strip 的带 DWARF 调试信息 `.elf` 文件（推荐编译选项 `-g3 -gdwarf-4 -funwind-tables`）。

1. 从 [GitHub Releases](https://github.com/flespark/gdr/releases/latest)（或 [CNB Releases](https://cnb.cool/flespark-2026/gdr/-/releases)）下载并解压归档包：

   ```bash
   curl -LO https://github.com/flespark/gdr/releases/latest/download/gdr-latest.tar.gz
   tar -xzf gdr-latest.tar.gz
   ```

2. 在 GDB 中加载 `gdr.py` 并显式初始化 RTOS 与版本（不自动猜测 RTOS）：

   ```gdb
   (gdb) source gdr/gdr.py
   (gdb) gdr init rtt 4.0.5
   (gdb) rtt system
   (gdb) rtt tasks
   (gdb) rtt bt
   ```

   FreeRTOS 会话使用 `gdr init frt 11.1.0` 与 `frt` 命令树；完整安装步骤、Windows 下载命令与编译配置要求见 [快速上手](docs/user/zh/getting-started.md)。

## 文档与扩展

- **用户文档**：
  - [用户文档首页](docs/user/zh/index.md)与[快速上手](docs/user/zh/getting-started.md)
  - [日常调试工作流](docs/user/zh/guides/workflow.md)（命令树、对象引用解析、pretty-printer、便利函数、`watch` 与 JSON API）
  - [栈回溯指南](docs/user/zh/guides/backtrace.md)与[诊断与堆分析](docs/user/zh/guides/diagnostics.md)
  - [支持矩阵](docs/user/zh/reference/support-matrix.md)
- **VS Code 扩展**：[VS Code 扩展指南](docs/user/zh/guides/vscode.md)与扩展开发说明 [vscode/README.md](vscode/README.md)
- **贡献者与设计文档**：
  - [贡献指南](AGENTS.md)
  - [架构设计](docs/dev/architecture.md)
  - [运行时输出与 JSON API](docs/dev/runtime-output.md)
  - [RTOS 适配器与边界](docs/dev/rtos-adapter.md)与[栈回溯矩阵](docs/dev/backtrace.md)

## 致谢

- [GEF](https://github.com/hugsy/gef)
- [Asterinas GDB helper](https://mp.weixin.qq.com/s/mntHv8Ax0SXcTksX1xiKxA)
- [pytest-embedded](https://github.com/espressif/pytest-embedded)

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
