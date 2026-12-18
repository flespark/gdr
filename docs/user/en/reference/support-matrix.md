# Support Matrix

Quick lookup for supported RTOS versions, ISA coverage for backtraces and saved `PC` decoding, and general operational limits.

## Supported RTOSes

| RTOS | Supported versions | ISA (backtrace & saved `PC`) | Engineering matrix |
| --- | --- | --- | --- |
| RT-Thread | `3.1.x`, `4.0.x`, `4.1.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (no SMP/MPU), Armv7-A, RV32, RV64 (no vendor extensions) | [Adapter limits](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter/rtthread.md) · [Backtrace matrix](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace/rtthread.md) |
| FreeRTOS | `V10.3.0`–`V11.3.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (SMP/MPU), RV32, RV64 (no vendor extensions) | [Adapter limits](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter/freertos.md) · [Backtrace matrix](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace/freertos.md) |

`task`, `timer`, `IPC`, and `heap` struct inspection rely on DWARF debugging information and work on any GDB target architecture. Only `backtrace` and saved-task `PC` decoding depend on the ISAs listed above; unsupported ISAs report `N/A` for saved `PC` and refuse unwinding with `unverified-port`.

## Backtrace & Saved `PC` Coverage by ISA

| ISA family | RT-Thread | FreeRTOS | Key exclusions |
| --- | --- | --- | --- |
| **Armv6-M** | `4.0.5` saved/live, IRQ cross-stack, scheduler stops | `ARM_CM0` saved/live, IRQ cross-stack, scheduler stops | Cortex-M0+, relocated VTOR, fault cross-stack unverified/refused |
| **Armv7-M** | `4.0.5` saved/live, IRQ & precise fault cross-stack, scheduler stops | `ARM_CM3` saved/live, IRQ & precise fault cross-stack, scheduler stops | External vector capacity `> 47`, `NMI`, `DebugMonitor` refused |
| **Armv7E-M** | `soft`, `softfp`, `fpu` saved/live, IRQ & precise fault cross-stack, lazy FPU | `ARM_CM3` (`soft`), `ARM_CM4F` (`softfp`/`fpu`) saved/live, IRQ & precise fault, lazy FPU | Missing `FPCCR` refuses FPU exception decode (`exception-fp-state-unavailable`) |
| **Armv8-M Mainline** | Single-Secure `tz=0` integer & `fpu`, IRQ & precise fault | `ARM_CM33_NTZ` integer & FPU, plus SMP+MPU v2 task unwind on halted core | Armv8-M Baseline (`Cortex-M23`), dual-world TrustZone, `SecureFault`, MVE/PACBTI, and SMP/MPU exception handlers unsupported |
| **Armv7-A** | `4.0.5` integer SMP/signal/LWP saved/live (`EHABI`; no FP fallback) | — | RT-Thread `3.1.x` has `stackpc` only; IRQ/fault/scheduler transitions refused |
| **RV32 / RV64** | RV32 (`4.0.5`) & RV64 (`4.0.4–4.1.1`) integer `ilp32`/`lp64`, M-mode direct `mtvec` traps | `V10.3.x–V11.3.x` integer `ilp32`/`lp64`, M-mode direct `mtvec` IRQs & `ecall` yield | RISC-V FPU, SMP, vendor IRQ extensions, and non-`ecall` sync faults unsupported |

## General Operational Limits

- **Halted-target inspection**: GDR reads stopped target memory only and never resumes execution, calls firmware functions, or writes target memory. Halting mid-update inside kernel routines can display transient inconsistencies.
- **Unstripped ELF & `-g3` macros**: Version verification, feature probing, and layout assembly rely on ELF symbols, DWARF types, and macro information. Stripped ELFs or builds missing `-g3 -gdwarf-4` degrade affected probes with warnings instead of guessing.
- **SMP core context**: Core assignments come from shared kernel memory rather than switching GDB inferiors or remote register banks. Backtracing a task actively executing on a core other than the halted GDB core stops with `smp-no-context`.
- **Stack direction & bounds**: Both adapters support downward-growing stacks only (`portSTACK_GROWTH < 0`) and require recorded stack bounds (`configRECORD_STACK_HIGH_ADDRESS=1` on FreeRTOS; `stack_addr`/`stack_size` on RT-Thread) for stack usage metrics and unwinding (`stack-bounds-unavailable` when absent).
- **FreeRTOS object discovery**: FreeRTOS maintains no single global object registry. GDR merges six discovery channels (`mpu-pool`, `registry`, `active`, `symbol`, `waiter`, and explicit `user` lookups); unregistered dynamic objects with no reachable global handle remain invisible to plural listings.

## Full Engineering Specifications

For per-target verification matrices, scheduler transition gates, heap cross-check constraints, and adapter-specific edge cases, read the contributor reference documents in GitHub:

- [RTOS Adapter Reference (`docs/dev/rtos-adapter.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md)
- [Task Backtrace Reference (`docs/dev/backtrace.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md)
- [Architecture (`docs/dev/architecture.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/architecture.md)
