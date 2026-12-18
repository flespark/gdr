# GDR

GDR（GDB helper framework for RTOS）是运行在 GDB Python 解释器中的 RTOS 嵌入式固件调试框架，面向 RT-Thread 与 FreeRTOS 提供停机状态检查、栈回溯、一致性诊断与堆可视化能力。

## 三层调试能力

GDR 将导航与聚合留在辅助层，将结构体展开与表达式求值交还原生 GDB：

1. **RTOS 命令树** — 每个 RTOS 适配器注册独立的 GDB 命令树（`rtt` 或 `frt`），以表格或 `Key: Value` 详情汇总任务、定时器、IPC、堆、栈回溯与一致性检查结果。
2. **pretty-printer** — 在 GDB 打印已知内核结构体（例如 `p ui_task`）时自动折叠为一行摘要；需要原始布局时可使用 `p /r` 绕过折叠。
3. **便利函数** — `$gdr_task("main")`、`$gdr_tasks()` 与 `$gdr_object(kind, target)` 返回目标原生 `gdb.Value`，便于继续使用原生 GDB 表达式检查任意字段。

## 非侵入停机检查保证

- **只读不驱动**：GDR 仅在目标停机时读取内存与寄存器，不恢复目标运行，不写入目标内存，也不调用任何固件函数（无 inferior call）。
- **显式选择 RTOS**：用户通过 `gdr init <rtos> <version>` 显式指定 RTOS 与版本，GDR 不做静默自动猜测；内核配置特性（SMP、堆管理器、IPC 组件等）在初始化时从 ELF 符号与 DWARF 调试信息中探测。
- **栈回溯证据**：GDR 依据 `.ARM.exidx`/`.ARM.extab`、DWARF CFI 与经验证的指令或帧指针证据进行栈回溯，绝不扫描原始栈内存猜测返回地址。

## 文档导航

| 文档 | 内容 |
| --- | --- |
| [快速上手](getting-started.md) | 环境检查、下载安装包、加载 `gdr.py` 与首次初始化 |
| [日常调试工作流](guides/workflow.md) | `rtt`/`frt` 命令树、对象引用解析、pretty-printer、便利函数、停机观察与 JSON API |
| [栈回溯指南](guides/backtrace.md) | `gdr backtrace` / `rtt bt` / `frt bt` 用法、输出解读与固件编译配置要求 |
| [诊断与堆分析](guides/diagnostics.md) | `rtt check` / `frt check` 一致性检查、堆状态报告与 `heap dump` 堆占用图 |
| [VS Code 扩展指南](guides/vscode.md) | `GDB RTOS Views` 支持的调试适配器、面板功能与配置项 |
| [支持矩阵](reference/support-matrix.md) | 支持的 RTOS 版本、栈回溯 ISA 范围与通用运行边界 |
| [命令参考：GDR 根命令](reference/generated/gdr.md) | 由 `src/core/help.py` 自动生成的 `gdr` 引导命令参考 |
| [命令参考：RT-Thread (`rtt`)](reference/generated/rtthread.md) | 由 `src/core/help.py` 自动生成的 `rtt` 命令与 pretty-printer 字段参考 |
| [命令参考：FreeRTOS (`frt`)](reference/generated/freertos.md) | 由 `src/core/help.py` 自动生成的 `frt` 命令与 pretty-printer 字段参考 |

如需了解内部架构、完整工程边界或参与开发，请参阅 GitHub 仓库中的 [架构设计](https://github.com/flespark/gdr/blob/main/docs/dev/architecture.md)、[RTOS 适配器参考](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md)、[栈回溯与矩阵参考](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md) 与 [贡献指南](https://github.com/flespark/gdr/blob/main/AGENTS.md)。
