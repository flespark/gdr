# 日常调试工作流

在 GDB 中，可在命令后加 `-h` 或 `--help` 查看对应帮助。
例如，`rtt bt -h` 显示栈回溯帮助，`frt heap dump --help` 显示图像导出帮助。
`gdr init` 遇到未知选项、`gdr reset` 遇到多余参数时，都会报错并保留当前会话。

本指南介绍 RTOS 初始化后的常用 GDB 交互方式。完整命令列表、别名、字段定义与配置依赖由代码中的 `HelpTree` 自动生成，请直接查阅 [GDR 根命令](../reference/generated/gdr.md)、[RT-Thread (`rtt`)](../reference/generated/rtthread.md) 与 [FreeRTOS (`frt`)](../reference/generated/freertos.md) 参考页（在 GDB 内亦可随时运行 `gdr help`、`rtt help [topic]` 或 `frt help [topic]`）。

## 命令树与 Tab 补全

RT-Thread 注册 `rtt` 命令树，FreeRTOS 注册 `frt` 命令树。两套命令树遵循一致的复数列表 / 单数详情约定，并提供子命令与实时对象名 Tab 补全：

- **系统总览**：`rtt system` / `frt system` 汇总当前运行任务、Tick、调度器锁/中断状态、对象计数与堆摘要。
- **复数列表命令**：如 `rtt threads`、`rtt mutexes`（别名 `rtt mtxs`）、`frt tasks`、`frt queues`、`frt timers`，以紧凑表格列出同类型内核对象。
- **单数详情命令**：如 `rtt thread <target>`、`frt queue <target>`，以纵向 `Key: Value` 展示单个对象的完整字段与诊断信息。
- **对象计数概览**：`rtt objects` / `frt objects` 汇总各已启用对象类型的数量与发现渠道。

## 三层对象引用解析

所有单数详情命令、`watch` 目标与便利函数共享同一套三层引用解析规则（`src/core/object_ref.py`），按以下顺序匹配 `<target>`：

1. **精确对象名称**：匹配任务名、内核对象注册表名或定时器名。对象名含空格时必须用双引号包围，例如 `frt task "Tmr Svc"`。
2. **C 符号名**：匹配固件中的静态结构体变量名（取变量自身地址）或动态句柄/指针变量名（解引用其指向的非空对象地址）。
3. **显式目标地址**：匹配 `0x` 十六进制或十进制地址。

当同一名称或符号匹配到多个不同地址的内核对象时，GDR 拒绝静默猜测，直接输出歧义告警并列出冲突地址，提示改用唯一符号或显式地址。

## pretty-printer 折叠与原始视图

`gdr init` 会按当前结构体布局注册内核结构体的 pretty-printer。直接执行 `p <obj>` 时，GDB 将已知结构体折叠为一行摘要：

```gdb
(gdb) p spi1_mtx
$1 = Mutex(name="spi1_mtx", policy=PRIO, value=0, original_priority=20, hold=1, owner="main")

(gdb) p rx_sem
$2 = Semaphore(name="rx_sem", policy=FIFO, value=3)

(gdb) p pm_task
$3 = Thread(name="pm_task", sp=<pm_task_entry+0x12c>, entry=<pm_task_entry>, stack_size=2048, stat=READY, current_priority=5, init_priority=5)
```

需要查看未折叠的原生 C 结构体字段时，使用 GDB 原生选项 `/r`：

```gdb
(gdb) p /r spi1_mtx
```

已注册的结构体类型与摘要字段列表见 [RT-Thread 参考](../reference/generated/rtthread.md) 与 [FreeRTOS 参考](../reference/generated/freertos.md) 中的 `pretty-printers` 章节，或在 GDB 中运行 `<rtos> help pretty-printers`。

## 便利函数

三个 RTOS 无关的便利函数负责内核对象导航，返回目标原生 `gdb.Value`，方便与 GDB 表达式、条件断点或类型转换组合使用：

| 便利函数 | 返回值 | 示例 |
| --- | --- | --- |
| `$gdr_task("<name-or-address>")` | 单个任务原生 `gdb.Value`（未找到或歧义返回 `0`） | `p $gdr_task("worker1").stat` |
| `$gdr_tasks()` | 所有任务指针组成的目标原生数组 | `p *$gdr_tasks()[0]` |
| `$gdr_object("<kind>", "<name-or-address>")` | 指定类型对象的原生 `gdb.Value` | `p $gdr_object("semaphore", "my_sem")` |

便利函数遵循与命令相同的只读约束，不会调用目标代码；按地址或符号查询时仅匹配当前 RTOS 适配器可枚举的对象。

## 停机自动观察（`watch` / `unwatch`）

`<rtos> watch` 类似于 GDB 的 `display`，在**每次目标停机时**自动打印指定对象列表、单体详情或任务栈回溯；它不会设置硬件断点，也不会主动暂停目标。

```gdb
(gdb) rtt watch threads
(gdb) rtt watch mutex spi1_mtx
(gdb) rtt watch bt worker1 --max-depth 8
(gdb) rtt watch
[gdr] [watch 0] rtt threads
[gdr] [watch 1] rtt mutex spi1_mtx
[gdr] [watch 2] rtt bt worker1 --max-depth 8
```

常用操作与约束：

- `watch backtrace [<task>] [--max-depth N]`（支持别名 `bt`）省略 `<task>` 时观察当前停机核心的调用栈，`N` 范围为 `1–64`。
- 添加单体对象或指定任务的栈回溯观察时，该目标在添加时刻必须存在；每次停机时 GDR 重新解析目标，若对象已销毁/脱离注册表，则显示 `gone (detached?)` 而非读取过期地址。
- 移除单条观察使用 `<rtos> unwatch <kind> | <object> <target> | backtrace [<task>]`，全部清空使用 `<rtos> unwatch --all`。
- `watch` 列表属于当前会话状态，执行 `gdr reset` 时会自动清空。若输出表较长且开启了 `set pagination on`，每次停机可能触发分页提示，建议保持观察范围精简。

## 机器可读 JSON API

GDR 的 JSON 响应遵循带版本号的 JSON schema。JSON API 与文本命令共用采集器，保证命令行与插件视图的数据一致。

### `gdr api` 命令

```gdb
(gdb) gdr api probe
(gdb) gdr api tasks --json
(gdb) gdr api snapshot --out /tmp/gdr-snapshot.json
```

- 默认输出缩进美化 JSON；`--json` 输出单行紧凑 JSON；`--out <path>` 将结果写入文件。
- 执行 `gdr init` 前可调用 `probe` 与裸机栈回溯子命令 `backtrace`（`bt`）。其余子命令返回 `error.code = "not_initialized"`。
- 执行 `gdr init` 后还可调用 `system`、`tasks`、`objects`（`list`）、`detail <kind> <target>`、`table <kind>`、`heap`、`heap-dump`、`check`（`checks`）、`capabilities` 和 `snapshot [--no-heap] [--no-details]`。
- 初始化后，未知的 API 操作返回 `error.code = "unknown_verb"`，错误消息列出可用操作。

### 传输便利函数（`$gdr_json` / `$gdr_json_chunk` / `$gdr_dump`）

`source gdr.py` 加载后即注册以下函数（无需先初始化 RTOS 适配器），供插件通过 DAP `evaluate` 读取数据：

- `p $gdr_json("tasks")`：载荷在阈值内时直接内联返回 JSON 响应；超出阈值时返回分块元帧。
- `p $gdr_json_chunk(0, "tasks")` / `p $gdr_json_chunk(1, "tasks")`：索引 `0` 返回元帧，`1..total` 返回冻结快照的 base64 分块（在同一 `generation` 内保持一致性）。
- `p $gdr_dump("/tmp/gdr-probe.json", "probe")`：将 JSON 响应写入文件并返回写入字节数（失败返回 `-1`）。

每个 JSON 响应均携带 `schema_version`、`ok`、`data`、`rtos`、`rtos_version`、`gdr_version`、`generation`、`elapsed_ms`，并在存在告警或失败时附带 `warnings` 或 `error` 字段。JSON schema 和分块传输方式见 GitHub 仓库中的 [运行时输出参考](https://github.com/flespark/gdr/blob/main/docs/dev/runtime-output.md#json-schema-and-chunked-transport)。
