# Support Matrix

Quick lookup for supported RTOS versions, ISA coverage for backtraces and saved `PC` decoding, and general operational limits.

## Supported RTOSes

| RTOS | Supported versions | ISA (backtrace & saved `PC`) | Engineering matrix |
| --- | --- | --- | --- |
| RT-Thread | `3.1.x`, `4.0.x`, `4.1.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (no SMP/MPU), Armv7-A, RV32, RV64 (`4.1.1` FPU/SMP; no vendor extensions) | [Adapter limits](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter/rtthread.md) · [Backtrace matrix](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace/rtthread.md) |
| FreeRTOS | `V10.3.0`–`V11.3.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (SMP/MPU), RV32, RV64 (V11.3.1 FPU; no vendor extensions) | [Adapter limits](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter/freertos.md) · [Backtrace matrix](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace/freertos.md) |

`task`, `timer`, `IPC`, and `heap` struct inspection rely on DWARF debugging information and work on any GDB target architecture. Only `backtrace` and saved-task `PC` decoding depend on the ISAs listed above; unsupported ISAs report `N/A` for saved `PC` and refuse unwinding with `unverified-port`.

## Backtrace & Saved `PC` Coverage by ISA

| ISA family | RT-Thread | FreeRTOS | Key exclusions |
| --- | --- | --- | --- |
| **Armv6-M** | `4.0.5` saved/live, IRQ cross-stack, scheduler stops | `ARM_CM0` saved/live, IRQ cross-stack, scheduler stops | Cortex-M0+, relocated VTOR, fault cross-stack unverified/refused |
| **Armv7-M** | `4.0.5` saved/live, IRQ & precise fault cross-stack, scheduler stops | `ARM_CM3` saved/live, IRQ & precise fault cross-stack, scheduler stops | Bounded external vector capacity; `NMI` and `DebugMonitor` fail closed (`fault-frame-imprecise`) |
| **Armv7E-M** | `soft`, `softfp`, `fpu` saved/live, IRQ & precise fault cross-stack, lazy FPU | `ARM_CM3` (`soft`), `ARM_CM4F` (`softfp`/`fpu`) saved/live, IRQ & precise fault, lazy FPU | Missing `FPCCR` refuses FPU exception decode (`exception-fp-state-unavailable`) |
| **Armv8-M Mainline** | Single-Secure `tz=0` integer, `softfp` & `fpu` saved/live, IRQ, precise fault & scheduler stops | `ARM_CM33_NTZ` integer & `fpu` (saved/live/IRQ/fault/scheduler), plus separate SMP (`smp`/`smp-fpu`: CPU0 selected-core saved/live/first-start+incoming unstarted/single+nested+SysTick IRQ/fault/scheduler with per-core MSP bounds and `smp-fpu` CPU1 extended FPU saved frames) and MPU v2/MPU+FPU (saved/live/first-start+incoming unstarted/IRQ/fault/scheduler with dual-segment `task-syscall` and `vRequestSystemCallExit` bridge) | Armv8-M Baseline (`Cortex-M23`), dual-world TrustZone, `SecureFault`, MVE/PACBTI, combined SMP+MPU (upstream `#error`), other-core SMP (`smp-no-context`), live CPU0 lazy-FPU IRQs (board/fixture limit: SSE-200 CPU0 has no FPU hardware), and MPU v1 unverified |
| **Armv7-A** | `3.1.0–3.1.5` (64B plain) & `4.0.0–4.1.1` (72B LWP, including `4.0.5` dual-core SMP) integer saved/live (`EHABI`; no FP fallback) | — | `4.0.0` unstarted classification (zero-fill), Armv7-A IRQ/fault/scheduler transitions, and VFP unsupported |
| **RV32 / RV64** | RV32 (`4.0.5`) & RV64 (`4.0.4–4.1.1`) integer `ilp32`/`lp64`, M-mode direct or vectored `mtvec` IRQs, precise sync faults (`mcause` 0/1/2/4/5/6/7), scheduler stops; RV64 `4.1.1` adds two-segment FPU saved/trap/scheduler frames and SMP (`RT_USING_SMP`/`RT_USING_SIGNALS`: per-hart IRQ bounds, deferred switch ownership, helper/`rt_signal_check` stages, selected-core live unwind, other-core `smp-no-context`) | `V10.3.x–V11.3.x` integer `ilp32`/`lp64`, M-mode direct or vectored `mtvec` IRQs, `ecall` yield, precise sync faults (`mcause` 0/1/2/4/5/6/7), scheduler stops; `V11.3.1` `rv32-fpu`/`rv64-fpu` adds clean/dirty FPU saved contexts, FPU trap frames, and scheduler stages | RV32 `E310` SMP/nested trap (upstream port limits), invalid signal-frame injection (`scheduler-signal-context-unproven`), FreeRTOS pre-`V11.3.1` FPU/`rv64if`/`configENABLE_VPU == 1`/SMP, vendor IRQ/fault extensions, and unmodeled sync-fault causes unsupported; cross-`_signal_entry` returns deferred |

## General Operational Limits

- **Halted-target inspection**: GDR reads stopped target memory only and never resumes execution, calls firmware functions, or writes target memory. Halting mid-update inside kernel routines can display transient inconsistencies.
- **Unstripped ELF & `-g3` macros**: Version verification, feature probing, and layout assembly rely on ELF symbols, DWARF types, and macro information. Stripped ELFs or builds missing `-g3 -gdwarf-4` degrade affected probes with warnings instead of guessing.
- **SMP core context**: Core assignments come from shared kernel memory rather than switching GDB inferiors or remote register banks; non-zero selected cores resolve explicit per-core interrupt-stack bounds, and RT-Thread RISC-V `4.1.1` SMP honors deferred `_cpus[hart].current_thread` switch ownership. Backtracing a task actively executing on a core other than the halted GDB core stops with `smp-no-context`.
- **MPU v2 system-call stacks**: An active FreeRTOS MPU v2 system-call stack is unwound as a separate `task-syscall` segment and bridged back to the primary task segment at `vRequestSystemCallExit`; unproven bridge context, stack bounds, PSPLIM, or entry code fail closed.
- **Stack direction & bounds**: Both adapters support downward-growing stacks only (`portSTACK_GROWTH < 0`) and require recorded stack bounds (`configRECORD_STACK_HIGH_ADDRESS=1` on FreeRTOS; `stack_addr`/`stack_size` on RT-Thread) for stack usage metrics and unwinding (`stack-bounds-unavailable` when absent).
- **FreeRTOS object discovery**: FreeRTOS maintains no single global object registry. GDR merges six discovery channels (`mpu-pool`, `registry`, `active`, `symbol`, `waiter`, and explicit `user` lookups); unregistered dynamic objects with no reachable global handle remain invisible to plural listings.

## Full Engineering Specifications

For per-target verification matrices, scheduler transition gates, heap cross-check constraints, and adapter-specific edge cases, read the contributor reference documents in GitHub:

- [RTOS Adapter Reference (`docs/dev/rtos-adapter.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md)
- [Task Backtrace Reference (`docs/dev/backtrace.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md)
- [Architecture (`docs/dev/architecture.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/architecture.md)
