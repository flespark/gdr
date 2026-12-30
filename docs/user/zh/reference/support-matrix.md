# 支持矩阵

本页汇总 GDR 支持的 RTOS 版本、栈回溯 ISA 范围与通用运行边界。完整逐端口测试矩阵、指令级门限与每项排除说明请查阅 GitHub 仓库中的 [RTOS 适配器参考](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md)与[栈回溯参考](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md)。

## 支持的 RTOS 与 ISA

| RTOS | 支持版本 | 栈回溯与已保存 `PC` 支持的 ISA | 命令参考 / 工程边界 |
| --- | --- | --- | --- |
| RT-Thread | `3.1.x`（`3.1.0–3.1.5`）、`4.0.x`、`4.1.x`（`4.0.0–4.1.1`） | Armv6-M / Armv7-M / Armv7E-M / Armv8-M Mainline（无 SMP/MPU）、Armv7-A、RV32 / RV64（`4.1.1` 含 FPU/SMP；无厂商扩展） | [命令参考](generated/rtthread.md) / [适配器](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter/rtthread.md) · [栈回溯](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace/rtthread.md) |
| FreeRTOS | `V10.3.0–V11.3.x` | Armv6-M / Armv7-M / Armv7E-M / Armv8-M Mainline（含 SMP/MPU）、RV32 / RV64（`V11.3.1` 含 FPU；无厂商扩展） | [命令参考](generated/freertos.md) / [适配器](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter/freertos.md) · [栈回溯](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace/freertos.md) |

- **架构无关能力**：`timer`、`IPC`、`heap` 与 `task` 结构体字段检查仅依赖 DWARF 调试信息，可在任意 GDB 支持的目标架构上运行。
- **架构相关能力**：仅 `backtrace` 与已保存任务的 `PC` 列解码依赖上表所列 ISA；在未支持 ISA 上，已保存任务的 `PC` 列显示为 `N/A`。

## RTOS 专项范围摘要

### RT-Thread

- `3.1.x`（`3.1.0–3.1.5`）覆盖 Armv7-A（`cortex-a9` 64 字节 plain 已保存上下文与运行态栈回溯及 `PC` 解码）；`4.0.x–4.1.1` 覆盖 Armv6-M / Armv7-M / Armv7E-M（`soft`/`softfp`/`fpu`）/ Armv8-M Mainline（单安全态 `tz=0` 整数/`softfp`/`fpu`）、Armv7-A（72 字节 LWP 及 `4.0.5` 双核 SMP）、RV32（`4.0.5`）与 RV64（`4.0.4–4.1.1`）。RV64 `4.1.1` 还覆盖 `ARCH_RISCV_FPU` 两段 FPU 保存上下文、陷阱帧与调度器转换，以及 `RT_USING_SMP` / `RT_USING_SIGNALS`（`-smp 2` 逐核中断栈边界、延迟 `_cpus[hart].current_thread` 归属、辅助函数与 `rt_signal_check` 阶段、选定核心实时展开及非选定核心 `smp-no-context`）。
- 支持的堆管理器：`small_mem`、`slab` 与 `memheap`（按符号探测分派，缺失计数器显示 `N/A`）。
- `4.0.0` 零填充未启动分类、Armv8-M Baseline（Cortex-M23）、双安全世界 TrustZone、RT-Thread ARM M-profile SMP/MPU、Armv7-A IRQ/故障/调度器/VFP、RV32 `E310` SMP/嵌套陷阱、跨 `_signal_entry` 返回以及 RISC-V 厂商中断扩展均处于拒绝或未验证范围。

### FreeRTOS

- 覆盖 `ARM_CM0`、`ARM_CM3`、`ARM_CM4F`（`softfp`/`fpu`）、`ARM_CM33_NTZ`（单核整数/`fpu`/`mpu-fpu` 与独立的双核 `smp`/`smp-fpu`、`mpu` 变体；`smp`/`smp-fpu` 支持选定核心（CPU0）上的已保存/运行态、首次启动与切入未启动、单次/嵌套/SysTick IRQ、同步故障与调度器转换及逐核 MSP 边界，并通过 `smp-fpu` 的 CPU1 已保存上下文验证扩展 FPU 帧（SSE-200 CPU0 无 FPU 硬件，故实时 CPU0 惰性 FPU IRQ 属于板级/固件限制），`mpu`/`mpu-fpu` 支持已保存/运行态、首次启动与切入未启动、IRQ/故障与调度器转换，以及双段 `task-syscall` 系统调用栈与 `vRequestSystemCallExit` 桥接；上游不支持同时启用 SMP 与 MPU）以及 RV32 / RV64（`V11.3.1` 的 `rv32-fpu`/`rv64-fpu` 支持条件 FPU 保存上下文、IRQ 与精确同步故障以及调度器转换）。
- 任务表不含 `Entry` 列（`tskTaskControlBlock` 在创建任务后不保留入口指针）；`Stack`、`Used` 与 `HighWater` 依赖 `configRECORD_STACK_HIGH_ADDRESS=1`。
- 对象枚举合并六条发现渠道（`mpu-pool`、`registry`、`active`、`symbol`、`waiter`、`user`）；未注册且无全局句柄可达的动态对象以及已停止/已过期的单次定时器无法枚举。
- `heap_1`–`heap_5` 均支持摘要与按能力遍历，`heap_3` 包装标准库 `malloc` 无可遍历堆区；`BlockLink_t` 无属主字段，不提供按任务堆归属。

## 通用运行边界

### 非侵入停机检查

- GDR 仅检查停机状态下的目标内存与寄存器，不恢复目标运行，不执行 inferior call，不修改目标内存。
- 在内核修改链表或堆头的临界区中途停机时，检查命令可能报告瞬态不一致。
- 版本验证与特性探测依赖未剥离的 ELF 文件中的符号和宏信息。结构体布局解析使用 DWARF 类型信息。若缺少宏信息，`gdr init` 会发出版本未经验证的告警后继续，显式版本不匹配则拒绝初始化（`version_mismatch`）。

### SMP 多核上下文

- SMP 目标上的核心归属与每核当前任务指针取自内核共享内存（FreeRTOS `pxCurrentTCBs[]`、RT-Thread `_cpus[hart]`/`rt_cpu_index`），非零选定核心解析显式逐核中断栈边界，RT-Thread RV64 `4.1.1` SMP 并遵循延迟更新 `_cpus[hart].current_thread` 的切换归属；GDR 不会切换 GDB inferior 或读取其他核心的寄存器组。
- 正在非当前 GDB 停机核心上运行的任务没有已保存上下文，对其执行栈回溯统一返回 `smp-no-context`。

### 栈方向与栈边界

- 两个 RTOS 适配器均仅支持向下生长栈（`portSTACK_GROWTH < 0`），并要求目标保留可验证的任务栈边界（FreeRTOS `configRECORD_STACK_HIGH_ADDRESS=1`，RT-Thread `stack_addr`/`stack_size`）；缺少边界时栈回溯返回 `stack-bounds-unavailable`。

### 栈回溯通用门限

- **栈展开表失败不降级**：一旦 EHABI 或 DWARF CFI 覆盖目标 PC 但解析或求值失败，严格禁止回退至帧指针；Armv7-A 始终禁用帧指针回退。
- **ARM M-profile**：IRQ 跨栈回溯按目标向量表边界限制外部向量容量（保留异常号或越界向量返回 `exception-number-unverified`）；`NMI`、`DebugMonitor`、缺少故障状态寄存器的 Armv6-M `HardFault` 以及非精确、压栈、取向量与调试事件故障返回 `fault-frame-imprecise`；Cortex-M0+、重定位 Armv6-M VTOR 与 Armv8-M Baseline（Cortex-M23）未验证。
- **RISC-V**：支持直接或向量模式 M-mode `mtvec` 分发（`mstatus.MPP == M`）、已知 ISR 栈边界、已验证的调度器/陷阱指令序列以及精确 M-mode 同步故障（`mcause` `0`/`1`/`2`/`4`/`5`/`6`/`7`）；FreeRTOS `V11.3.1` 的 `rv32-fpu`/`rv64-fpu` 支持条件 FPU 保存上下文、FPU 陷阱帧与调度器转换；RT-Thread RV64 `4.1.1` 支持 `ARCH_RISCV_FPU` 两段 FPU 保存上下文、陷阱帧与调度器转换，以及 `RT_USING_SMP`/`RT_USING_SIGNALS`（逐核中断栈边界、延迟归属、辅助函数与 `rt_signal_check` 阶段、选定核心实时展开、非选定核心 `smp-no-context`、`_signal_entry` 注入帧校验）；未建模同步故障原因（`exception-frame-type-unproven`）、厂商中断/故障扩展、RV32 `E310` SMP/嵌套陷阱、跨 `_signal_entry` 返回、FreeRTOS RISC-V `V11.3.1` 以前的 FPU、`rv64if`（`F < W`）、`configENABLE_VPU == 1` 与 FreeRTOS RISC-V SMP 不受支持。
- **MPU v2 系统调用栈**：活动的 FreeRTOS MPU v2 系统调用栈按独立 `task-syscall` 段展开，并在 `vRequestSystemCallExit` 处桥接回主任务段；桥接上下文、栈边界、PSPLIM 或入口代码无法证明时均按失败关闭处理。

固件构建与链接配置步骤见 [栈回溯指南](../guides/backtrace.md#固件编译与配置要求)；完整逐靶机、逐变体边界与排除清单见 GitHub 仓库的 [docs/dev/rtos-adapter.md](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md) 与 [docs/dev/backtrace.md](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md)。
