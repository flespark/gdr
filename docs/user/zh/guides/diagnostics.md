# 诊断与堆分析

本指南说明如何在停机状态下执行 RTOS 一致性检查、解读堆状态报告以及生成堆占用图。

## 一致性检查（`check`）

日常命令（如 `system`、`heap` 与对象详情）只在高亮异常时输出 `fail` 或 `skipped` 项。需要核查所有校验规则（包括已通过项与因缺少符号而跳过的项）时，运行 `check` 命令。不带范围的 `rtt check` 与 `frt check`（支持别名 `frt checks`）执行全路径 `all` 检查，在同一张表中覆盖系统、堆、任务或线程、定时器以及已启用的 IPC 或缓冲对象范围。显式执行 `rtt check all` 与 `frt check all` 运行相同的检查；`rtt check system` 与 `frt check system` 仅输出系统级检查结果。

```gdb
# RT-Thread
(gdb) rtt check
(gdb) rtt check all
(gdb) rtt check system
(gdb) rtt check heap
(gdb) rtt check mutex spi1_mtx

# FreeRTOS（支持别名 frt checks）
(gdb) frt check
(gdb) frt check all
(gdb) frt check system
(gdb) frt check task worker1
(gdb) frt check streambuffer sb0
```

支持的检查范围：

- **RT-Thread**：`all`、`system`、`heap`、`thread`、`semaphore`、`mutex`、`event`、`mailbox`、`messagequeue`（别名 `msgqueue`）、`mempool`、`timer`。对象范围还支持可选的目标名称、符号或地址。
- **FreeRTOS**：`all`、`system`、`heap`、`task`、`queue`、`semaphore`、`mutex`、`timer`、`eventgroup`、`streambuffer`（别名 `sb`）。对象范围还支持可选的目标名称、符号或地址。`streambuffer` 范围对发现的流缓冲区、消息缓冲区与批处理缓冲区报告 `BoundsCheck`。

全路径 `all` 检查较慢时，一旦耗时达到 `0.5s`，CLI 会向 `gdb.STDERR` 输出延迟的分范围进度并立即刷新。最终表格仍写入标准输出，JSON API 响应不包含进度文本。

机器可读检查使用 `gdr api check [scope [target]]`，支持与 CLI 相同的范围及可选对象目标，包括 `gdr api check all`。不带参数时仅报告系统级检查，JSON 响应采用 `{findings, counts}` schema。

输出逐条给出对象名称与地址、检查项名称、结论（`ok`、`fail`、`skipped`）以及观测到的内存字段或地址证据：

- `ok`：对应不变量在当前快照中成立。
- `fail`：检测到破坏或不一致（例如链表断链、堆块头损坏、计数交叉校验不匹配、FreeRTOS 延时阻塞时间异常），继续运行目标前应先定位原因。
- `skipped`：固件未启用对应内核配置或缺少符号（证据列会列出缺失的宏、字段或符号）。

> **注意**：GDR 在单个停机快照上只读检查内存。若断点停在内核更新链表或堆头的临界区中途，检查结果可能出现瞬态失败；建议在内核初始化完成且处于稳定停机点时复核。

## 堆状态报告（`heap`）

`rtt heap` 与 `frt heap` 依据初始化时探测到的堆算法读取分配器计数器，并在安全边界内执行有界块链表遍历。

### RT-Thread（`rtt heap`）

```gdb
(gdb) rtt heap
Algorithm: small_mem
TotalSize: 7630516 B
 UsedSize: 16108 B
  MaxUsed: 16108 B
 MemTrace: enabled
   Blocks: 36 used, 2 free, 38 total
```

- 自动识别 `small_mem`、`slab` 或 `memheap`；若内核未导出某计数器，显示 `N/A` 而非 `0`。
- `Status` 反映堆完整性状态（`good`、`corrupt`、`overrun` 或受限提示）。
- 启用 `RT_USING_MEMTRACE` 时可追踪每个已分配块的属主线程（受限于内核属主名字段长度，长线程名可能被截断）。

### FreeRTOS（`frt heap`）

- 自动识别 `heap_1`–`heap_5`：
  - `TotalSize`、`FreeSize`、`MinEver` 单位为字节；将 `MinEver` 与当前 `FreeSize` 对比，可区分历史峰值压力与当前余量。
  - `Allocated` 与 `Freed` 表示累计成功分配/释放的**操作次数**，而非字节数或当前存活块数。
  - 启用 `configENABLE_HEAP_PROTECTOR` 时显示 canary 保护器状态；`Check[HeapCrossCheck]` 仅在发现不一致或跳过比较时出现（查看全部结果请运行 `frt check heap`）。
- 已知算法边界：
  - FreeRTOS `BlockLink_t` 不包含属主字段，`frt heap` 无法按任务归属已分配块。
  - `heap_3` 封装标准库 `malloc`，没有可遍历的 FreeRTOS 堆区间。
  - `heap_5` 未启用 `configENABLE_HEAP_PROTECTOR` 时无法可靠获取线性区域边界，线性遍历会被跳过并在 `Check[HeapCrossCheck]` 中说明。
  - 在 `prvHeapInit` 完成堆初始化前，省略 `Heap used` 仅显示 `Heap total`。

## 堆占用图（`heap dump`）

`<rtos> heap dump` 将有界块链表按顺序渲染为彩色网格位图，直观展示堆碎片与占用分布：

```gdb
(gdb) rtt heap dump
[gdr] small_mem: 38 blocks, 16108 B used, 7614424 B free, arena 7630532 B
[gdr]   owner:main  12228 B  #e15e3a
[gdr]   owner:NONE  2856 B  #3aa66c
[gdr]   owner:erx  628 B  #9b59b6
[gdr]   owner:tcpi  396 B  #e8b11c
[gdr] heap map written to /path/to/workdir/gdr-heap-rtthread-gen0.png (5131 bytes)
```

### 命令语法与参数

```gdb
rtt heap dump [path] [--cell-pixel N] [--width W] [--row-bytes N]
frt heap dump [path] [--cell-pixel N] [--width W] [--row-bytes N]
```

| 参数 | 说明 |
| --- | --- |
| `path` | 可选输出文件路径；省略且终端不支持内联图像时，默认写入当前工作目录下的 `gdr-heap-<rtos>-gen<N>.png` |
| `--cell-pixel N` | 每个网格单元的像素尺寸，范围 `1–64`，默认 `10` |
| `--width W` | 限制输出图像最大像素宽度，默认 `800`（不得小于单个网格宽度） |
| `--row-bytes N` | 固定每行映射恰好 `N` 字节且不折叠；若导致总行数超过 `4096` 行则报错 |

### 配色与终端显示模式

- **颜色含义**：灰色代表空闲块；RT-Thread 开启 `RT_USING_MEMTRACE` 时，按各属主总分配字节数从大到小分配固定色板并在摘要中列出图例；无属主信息（未开启 MEMTRACE 或 FreeRTOS 分配器）的已分配块统一以中性蓝色绘制。每个块至少占据一个网格单元，确保小块分配同样可见。
- **自动输出模式**：检测到 iTerm2（`TERM_PROGRAM=iTerm.app`）或 Kitty（`KITTY_WINDOW_ID`）且未显式传入 `path` 时，直接在终端内联显示位图；其他终端或 VS Code 调试控制台自动保存为 PNG 文件。
- **强制指定模式**：可通过环境变量 `GDR_HEAP_IMAGE=iterm|kitty|file` 覆盖自动终端检测。
- FreeRTOS 下仅线性块遍历支持绘制位图（`heap_3` 或仅含空闲链表的场景无已分配块可绘制）。VS Code 扩展中的堆卡片共用同一套网格与配色，并支持悬停查看块地址、大小与属主，详见 [VS Code 扩展指南](vscode.md)。

## 相关文档

- RT-Thread 与 FreeRTOS 的 `check` 和 `heap` 字段详见 [RT-Thread 命令参考](../reference/generated/rtthread.md)与 [FreeRTOS 命令参考](../reference/generated/freertos.md)。
- 命令树与 JSON API 用法详见[日常调试工作流](workflow.md)。
- 分配器与诊断边界详见 GitHub 仓库中的 [RTOS 适配器参考（`docs/dev/rtos-adapter.md`）](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md)。
