# 栈回溯指南

GDR 能够在目标停机时非侵入地回溯裸机现场、运行中任务、已挂起/就绪任务以及跨中断/异常栈的调用链，不恢复目标运行，不写入目标内存，不调用固件代码，也不通过原始栈扫描猜测返回地址。

## 基本用法

### RTOS 会话中的任务栈回溯

初始化 RTOS 适配器后，使用 `rtt backtrace` 或 `frt backtrace`（均支持别名 `bt` 与 `cb`）：

```gdb
(gdb) rtt backtrace
(gdb) rtt bt worker1
(gdb) frt bt --max-depth 24 "Tmr Svc"
```

- 省略 `<task>` 参数时，回溯当前停机核心正在运行的任务（或在调度器启动前直接回溯当前现场）。
- 传入 `<task>` 参数时，按 [三层对象引用解析](workflow.md#三层对象引用解析)（名称、C 符号或 TCB 地址）定位任务，并从其已保存上下文（或停机核心上的运行现场）展开调用栈。
- `--max-depth N` 限制最大展开帧数，默认 `32`，允许范围 `1–64`。可放在任务选择器前或后；任务名含空格时必须用双引号包围。
- 如需每次停机自动回溯指定任务，可注册栈回溯观察（例如 `rtt watch bt worker1 --max-depth 12`，见 [调试工作流](workflow.md) 中的停机自动观察章节）。

### 裸机栈回溯

未初始化 RTOS 适配器时，可使用根命令 `gdr backtrace`（别名 `gdr bt`）基于 ELF 符号、栈展开表与当前寄存器回溯停机核心：

```gdb
(gdb) gdr backtrace
(gdb) gdr bt --max-depth 16 --json
```

- `--max-depth N` 接受 `1` 至 `64`（默认 `32`）。
- `--json` 输出单行 JSON 栈回溯响应。
- 一旦已执行 `gdr init`，`gdr bt` 会拒绝执行并提示改用 `rtt bt` 或 `frt bt`。

## 输出字段与结果解读

栈回溯输出包含一张帧表和一行汇总：

```text
#  PC          Function                Source                  Method
-  ----------  ----------------------  ----------------------  ------
0  0x08001244  worker_step+20          app/worker.c:48         seed
1  0x0800129c  worker_loop+36          app/worker.c:72         ehabi
2  0x08000910  rt_thread_exit          kernel/src/thread.c:64  cfi
worker1: armv7-m, saved, ehabi+cfi, complete (task-exit)
```

### 帧表列说明

| 列 | 含义 |
| --- | --- |
| `#` | 帧序号，`0` 为任务当前或已保存的初始 PC |
| `PC` | 该帧的指令地址，按列内统一宽度（至少 8 位十六进制）补零并右对齐 |
| `Function` | 解析出的函数符号及偏移，无符号时显示补零后的十六进制地址 |
| `Source` | DWARF 行号覆盖该 PC 时对应的源码文件与行号，按 GDB 工作目录、推断出的 SDK 根目录或 ELF 构建根目录缩短为相对路径 |
| `Method` | 恢复该帧所依据的证据来源（`seed`、`ehabi`、`cfi`、`leaf`、`epilogue`、`frame-pointer` 或 `exception`） |

### 栈回溯方法（`Method`）与回退顺序

GDR 逐帧按严格优先级尝试恢复调用者：

1. **`seed`**：第 `0` 帧的初始上下文（运行寄存器、已保存切换帧、调度器过渡现场或异常入口）。
2. **`ehabi`**（仅 Arm ELF）：使用与外层含大小信息的 `STT_FUNC` 符号精确对齐的 `.ARM.exidx` / `.ARM.extab` 表项。在函数入口或序言前有界直线且栈指针不变的前缀（精确停机 PC）处，交由按 PC 精确描述的 DWARF CFI 或 `leaf` 证明接管（两者均无法恢复调用者时以 `ehabi-prologue-unexecuted` 终止）；当按 PC 的 DWARF CFI 与 EHABI 结果不一致时，由 DWARF CFI 接管。
3. **`cfi`**：读取 `.debug_frame` 或 `.eh_frame` 中的调用帧信息（CFI），支持 CIE v1/v3/v4，并可求值调用帧指令（`DW_CFA_*`）携带的有界整数 DWARF 表达式。
4. **`leaf`**：仅在无栈展开表覆盖（或 EHABI 序言未执行交接）且 `.ARM.exidx` 结构完整时启用，对含大小信息的 `STT_FUNC` 函数执行有界指令解码，证明栈指针不变且直接经 `LR`/`ra` 返回。
5. **`epilogue`**（仅 Arm ELF）：仅在受 `.ARM.exidx` 覆盖且含大小信息的 Arm 函数中的精确停机指令 PC 处运行（且未命中 `leaf`）；在有界前瞻步数内结合栈边界检查的栈内存读取模拟剩余直线尾声指令。可覆盖已过期的序言后 EHABI 或恒定规范帧地址（CFA）的非异步 `.debug_frame` 规则，但当按 PC 的异步 DWARF CFI 存在且有效时仍以 CFI 为准。
6. **`frame-pointer`**：仅作为干净的栈展开表缺口的最后回退（Armv7-A 无条件禁用）。一旦当前 PC 存在 EHABI 或 DWARF CFI 但解析或求值失败，GDR 禁止降级到 `frame-pointer`，立即以该栈展开表错误终止。
7. **`exception`**：识别到 ARM M-profile `EXC_RETURN` 或 RISC-V M-mode Trap 跨栈边界时，经由架构钩子验证异常帧并切回被中断的栈段。

### 末尾汇总行与常见 `stop_reason`

汇总行格式为 `<task>: <architecture>, <source>, <method>, <complete|partial> (<stop_reason>)`：

- `complete`：栈回溯正常到达已验证的根帧，常见 `stop_reason` 为 `task-entry`（到达任务入口）、`task-exit`（到达已验证的任务退出例程）或 `return-zero`（返回地址为 `0`）。
- `partial`：栈回溯因边界、配置或保护门限提前结束，常见 `stop_reason` 包括：

| `stop_reason` | 含义与排查方向 |
| --- | --- |
| `synchronous-fault` | 精确同步故障（ARM M-profile 的 `UsageFault`/`BusFault`/`MemManage` 或 RISC-V M-mode 的 `mcause` `0`/`1`/`2`/`4`/`5`/`6`/`7`）已跨栈回溯至触发故障的任务 |
| `max-depth` | 达到 `--max-depth N` 上限（可调大至最多 `64`） |
| `stack-bounds-unavailable` | 缺少可验证的任务栈边界（FreeRTOS 需启用 `configRECORD_STACK_HIGH_ADDRESS=1`，RT-Thread 需确认 DWARF 类型包含 `stack_addr` 与 `stack_size`） |
| `smp-no-context` | SMP 系统中该任务正在非当前 GDB 停机核心上运行，无已保存上下文 |
| `no-unwind-info` | 当前 PC 缺少可用的 `.ARM.exidx`、`.debug_frame`/`.eh_frame`、`leaf` 证明或合法 `frame-pointer` 链，请检查 `-g3 -gdwarf-4` 与 `-funwind-tables` |
| `ehabi-prologue-unexecuted` | 停在 Arm 函数入口或序言前前缀，EHABI 序言后规则不适用且按 PC 的 DWARF CFI 与 `leaf` 证明均未恢复调用者 |
| `fault-frame-imprecise` | 故障为非精确、压栈失败、取向量失败、调试事件、`NMI`、`DebugMonitor` 或缺少故障状态寄存器的 Armv6-M `HardFault`，无法可靠恢复异常帧 |
| `exception-number-unverified` | 遇到保留异常号或超出目标外部向量容量上限的异常号 |
| `port-configuration-unavailable` | Armv8-M Mainline ELF 缺少必需的 FPU/TrustZone/MPU 编译宏（请使用 `-g3 -gdwarf-4` 编译） |
| `unverified-port` | 目标架构或端口配置不在已验证范围内（例如 Armv8-M Baseline / Cortex-M23） |
| `nested-trap-epc-unproven` | 嵌套 RISC-V 陷阱在保存 `mepc` 前已将其覆盖（例如 RT-Thread E310 且 `rt_interrupt_nest > 1`） |
| `loop` | 检测到重复的 `(segment, pc, sp)` 状态或栈指针未单调推进，防止死循环 |
| `task-not-found` / `ambiguous-target` | 指定的任务名未匹配到任何任务，或匹配到多个任务（请传入唯一 C 符号或 TCB 地址） |

开启调试日志后，GDR 会随汇总一并打印详细的逐帧诊断消息。

## 固件编译与配置要求

GDR 依赖未剥离的 ELF 文件中的符号、DWARF 调试信息和栈展开表来验证内核版本、解析布局并执行栈回溯。

### 必需编译与链接选项

1. **显式目标架构与 ABI 参数**：在编译参数中明确指定 CPU/ISA 与浮点 ABI（Arm 使用 `-mcpu=... -mthumb -mfloat-abi=...`，RISC-V 使用 `-march=... -mabi=...`），使 ELF 属性与目标调用约定（`aapcs32`、`aapcs32-vfp`、`ilp32`、`lp64`）一致。
2. **DWARF 4 调试与宏信息（`-g3 -gdwarf-4`）**：
   - 保留内核结构体类型信息和 `.debug_frame` 中的 CFI（CIE v1/v3/v4）。
   - GCC 可将 `.debug_macro` 作为 DWARF 4 扩展生成。GDR 的 ELF 宏读取器在 `.debug_macro`、`.debug_str` 和 `.debug_line_str` 中查找版本与配置宏，供 `gdr probe` 与 `gdr init` 使用。该读取器不扫描 `.debug_macinfo`。
3. **栈展开表（`-funwind-tables`）**：在 Arm 上生成 `.ARM.exidx` / `.ARM.extab`，在 RISC-V 上生成 `.eh_frame`，供 GDR 展开 C 函数的栈帧。
4. **保留未 strip 的 `.elf` 与回溯段**：
   - 传递给 GDB 的 `.elf` 必须保留完整调试信息与含大小信息的 `STT_FUNC` 符号（勿对 GDB 用 `.elf` 执行 `-s` strip）。
   - 启用 `-Wl,--gc-sections` 时，在链接脚本中保留回溯段：RISC-V/CFI 目标使用 `KEEP(*(.eh_frame))`（如有索引段一并 `KEEP(*(.eh_frame_hdr))`）；Arm 目标保留 `*(.ARM.exidx*)` 及 `__exidx_start` / `__exidx_end`。

### 必需 RTOS 与中断栈配置

- **向下生长栈与任务栈边界**：仅支持向下生长栈（`portSTACK_GROWTH < 0`）。FreeRTOS 必须启用 `configRECORD_STACK_HIGH_ADDRESS=1` 以在 TCB 中记录 `pxEndOfStack`；RT-Thread 使用 TCB 中的 `stack_addr` 与 `stack_size`。
- **导出中断栈（MSP / ISR）边界**：跨栈回溯 IRQ、Fault 与 Trap 需要已知中断栈范围：
  - **ARM M-profile**：导出标准链接符号（`__StackLimit`..`__StackTop` 或 `_sstack`..`_estack`）、独立栈段（`.irq_stack`、`.isr_stack`、`.stack`）或向量表初始 MSP；需要手动覆盖时可导出 `__gdr_irq_stack_low` 与 `__gdr_irq_stack_top`（Armv6-M 向量容量覆盖符号为 `__gdr_vector_table_end` 与 `__gdr_armv6m_irq_count`）。
  - **RISC-V**：导出 `__freertos_irq_stack_top` / `xISRStackTop` 与 `configISR_STACK_SIZE_WORDS`（或对应 RT-Thread 中断栈符号），并配合直接或向量模式 M-mode `mtvec`（`mstatus.MPP == M`）。

### 推荐选项

按重要性从高到低排列：

1. **汇编参数 `AFLAGS` 加入 `-g3 -gdwarf-4`**：保留汇编入口符号边界，并生成汇编器 `.cfi_*` 伪指令描述的 CFI。
2. **`-fno-lto`**：请保持关闭 LTO；开启 `-flto` 可能丢弃 `.debug_macro`、重命名静态内核符号，并影响端口与内存分配器探测。
3. **`-O0` 或 `-Og`（优化级别）**：`-O0` 与 `-Og` 可保留最完整的调用栈；在满足上述必需选项的前提下，也支持 `-Os`、`-O2`、`-O3`（尾调用消除与函数内联会合法缩短调用链；无需强制 `-fno-omit-frame-pointer`，GDR 优先使用 EHABI 与 DWARF CFI）。

## 相关文档

- 在 [支持矩阵](../reference/support-matrix.md) 中查看支持的架构与端口范围。
- 在 GitHub 仓库的 [任务栈回溯内部设计（`docs/dev/backtrace.md`）](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md) 中查看完整栈回溯规范。
