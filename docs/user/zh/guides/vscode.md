# VS Code 扩展指南

`GDB RTOS Views` 是 GDR 的官方 VS Code 扩展，通过 JSON API 将 RT-Thread 与 FreeRTOS 的任务、对象、堆占用图与一致性诊断实时呈现在编辑器面板中。

## 工作方式

面板与停机目标之间分为四层，数据流向为：VS Code 面板 -> 调试适配器 -> GDB/GDR -> 停机目标。

- **GDB** 负责目标连接、符号解析、内存读取与运行控制，并托管运行 GDR 的 Python 解释器（所用 GDB 必须内置 Python 3.10+）。
- **调试适配器** 负责启动 GDB 并驱动单步/断点。扩展仅在启动配置中注入 `source gdr.py`，并通过 DAP `evaluate` 发送查询请求。
- **GDR** 与命令行共用同一套采集器，在目标停机时生成 JSON 快照响应，保证面板视图与 GDB 命令行（如 `rtt threads`）结果一致，且绝不写入目标内存或调用固件函数。
- **VS Code 扩展** 负责会话生命周期（检查 Python、加载 GDR、探测 RTOS、初始化），通过内联 `evaluate` 或大载荷临时文件通道传输 JSON 快照响应，校验内置运行时的 JSON schema 版本并渲染面板。内核结构体由 GDR 解析。

首次停机时，扩展运行 `probe` 获取候选证据与置信度（`exact`、`range`、`undetected`）。仅当结果唯一且为 `exact` 时自动初始化；否则附带探测证据弹窗由用户确认，并按 launch configuration 缓存选择。

## 支持的调试适配器

不同调试适配器读取不同的 GDB 启动钩子与可执行文件配置项，扩展按适配器精准注入加载命令：

| 调试适配器 | 加载命令注入字段 | GDB 路径配置项 | 验证状态 |
| --- | --- | --- | --- |
| `cortex-debug` | `postLaunchCommands` / `postAttachCommands` | `gdbPath` | 已在真实目标验证 |
| `cppdbg` | `setupCommands`（Eclipse 风格条目） | `miDebuggerPath` | 已在真实目标验证 |
| `stlinkgdbtarget`（STM32Cube ST-LINK GDB Server） | `initCommands` | `gdb` | 扩展路径与适配器契约已在 QEMU 目标验证；未覆盖 ST 设备探测与真实探针 |
| `gdbtarget` | `initCommands` | `gdb` | 依据适配器文档映射，尚未实测 |
| `jlinkgdbtarget` | `setupCommands` | `gdb` | 尚未验证 |
| `probe-rs-debug`、`cspy` | — | — | 明确拒绝（无 GDB 控制台承载 GDR） |

当调试会话无法承载 GDR 时，扩展会打开标签页直接说明原因。使用 xPack 工具链时，请将 GDB 路径指向带 Python 3 的二进制文件（例如 `arm-none-eabi-gdb-py3`）。

## 依赖 `mcu-debug.debug-tracker-vscode` 的原因

`mcu-debug.debug-tracker-vscode` 在扩展清单中声明为强制 `extensionDependencies`。VS Code 原生调试 API 不暴露底层调试适配器的停机/运行状态事件，也不暴露停机栈帧，因此扩展通过该 tracker 订阅四类事件：

- `started`：打开当前会话的 GDR 标签页。
- `first-stack-trace`：每次目标停机时触发一次按事件刷新（无需后台轮询）。
- `running`：目标恢复运行时将当前快照标记为过期。
- `terminated`：会话结束时清理状态并关闭视图。

若 tracker 缺失或不可用，扩展会在启动阶段直接报错，避免呈现静默空白面板。

## 面板功能

- **多会话标签页**：每个活动调试会话拥有独立标签页，展示最近一次停机的完整快照。
- **System 摘要与对象卡片**：顶部展示当前任务、Tick 与调度器状态；下方按对象类型分卡片展示任务、定时器、堆及各类 IPC，并附带一致性诊断列。
- **交互式堆占用图**：堆卡片可选渲染与 `<rtos> heap dump` 一致的堆占用图，支持指针悬停查看块详情与属主。
- **提示栏与差异高亮**：提示栏展示 GDR 返回的警告与固件编译建议；相较上一次停机发生变化的单元格数值以主题数字色高亮显示。
- **自定义显示与布局持久化**：通过 **Display selection** 两级勾选树控制显示的表格与列（当前构建缺失的表呈置灰状态）；卡片与表格列支持拖拽排序与边缘调宽，布局按工作区自动保存。
- **源码与内存导航**：点击已解析的源码位置可跳转至工作区文件，点击对象地址可打开内存视图。

## 设置项参考

| 设置项 | 说明 |
| --- | --- |
| `gdr.runtimePath` | 包含 `gdr.py` 的目录路径。留空时使用扩展内置副本；本地调试 GDR 源码时可指向开发仓库的 `src` 目录。 |
| `gdr.rtos` / `gdr.version` | 强制初始化指定的 RTOS 适配器与版本，跳过 `probe` 决策（以 `--allow-unverified` 注册并在提示栏展示说明）。 |
| `gdr.autoInit` | 当 `probe` 返回唯一精确匹配时自动初始化（默认开启）。 |
| `gdr.refreshOnStop` | 每次目标停机时自动刷新面板（默认开启）。 |
| `gdr.refreshHeaps` | 每次刷新时包含堆快照（默认开启；堆遍历通常耗时最高，大堆场景可按需关闭）。 |
| `gdr.refreshDetails` | 每次刷新时包含各类对象的合并详情表（默认开启）。 |
| `gdr.recordSnapshotsDir` | 每次刷新时将快照 JSON 保存到指定目录供离线排查（默认留空即关闭）。 |
| `gdr.snapshotTransport` | 快照传输方式：`evaluate`（默认）或 `file`（超大载荷）；当适配器的 `evaluate` 无法承载当前载荷时，GDR 会自动切换到 `file`。 |

## 已知限制

- 文件传输通道要求 VS Code 扩展进程能够读取 GDB 写入的同一文件系统路径，因此运行在独立文件系统命名空间中的 GDB（例如 WSL 环境）无法与 `cortex-debug` 配合使用该回退路径；发生此情况时面板会明确提示失败原因。
- 扩展开发构建、打包 VSIX 与集成测试命令见 GitHub 仓库中的 [vscode/README.md](https://github.com/flespark/gdr/blob/main/vscode/README.md)。
