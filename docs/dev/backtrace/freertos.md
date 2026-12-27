# FreeRTOS Backtrace Reference

FreeRTOS target-by-target backtrace matrix, unstarted-task rules, and
scheduler/port exclusions. Cross-RTOS unwind design, firmware build
requirements, and cross-axis exclusions live in
[`backtrace.md`](../backtrace.md); FreeRTOS version scope, stack/heap limits,
and 6-channel discovery live in
[`rtos-adapter/freertos.md`](../rtos-adapter/freertos.md); FreeRTOS QEMU
fixtures live in
[`ci/fixture/freertos/README.md`](../../../ci/fixture/freertos/README.md).

## FreeRTOS Backtrace Matrix

| ISA / Target | Saved / Live task | Unstarted task | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition stop | SMP / MPU / FPU | Primary exclusion / gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`, `ARM_CM0`) | Integer Thumb-1 (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`/`-Os`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick | Refused (`fault-frame-imprecise`) | `ARM_CM0` PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Cortex-M0+ & relocated VTOR unverified |
| Armv7-M (`mps2-an385`, `ARM_CM3`) | Integer (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`/`-Os`/`-Ofast`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick | Precise `UsageFault`/`BusFault`/`MemManage` | `ARM_CM3` PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Bounded external vector capacity |
| Armv7E-M (`mps2-an386`: `ARM_CM3` `soft`, `ARM_CM4F` `softfp`/`fpu`) | Integer (`soft`, `aapcs32`) + basic/extended FPU (`softfp`/`fpu`, VFP callee-saves, `leaf`/`epilogue` recovery; live QEMU `-Og` plus `fpu` `-O2`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick, lazy FPU stacking (`softfp`/`fpu`) | Precise `UsageFault`/`BusFault`/`MemManage` | `ARM_CM3` (`soft`) and `ARM_CM4F` basic/FPU (`softfp`/`fpu`) PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | FPU (`softfp`/`fpu`) | Unavailable FPU state -> `exception-fp-state-unavailable` |
| Armv8-M Mainline (`mps2-an505`, `ARM_CM33_NTZ`) | Integer & FPU (single-Secure NTZ, lazy FP, live/saved stack limit & control checks, VFP callee-saves, `leaf`/`epilogue` recovery; live QEMU `-Og`/`-Os`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick, lazy FPU stacking | Precise `UsageFault`/`BusFault` (`DACCVIOL` unavailable on AN505) | `ARM_CM33_NTZ` basic & FPU PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | FPU (`fpu`) | Dual-world TZ, `SecureFault`, MVE/PACBTI, MPU+FPU variants excluded |
| Armv8-M SMP/MPU (`mps2-an521`) | Integer on selected core (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`) | Refused (no scheduler profile) | Unsupported | Unsupported | Unsupported | SMP or MPU v2 (separate lanes) | Other cores -> `smp-no-context`; SMP/MPU handlers refused |
| RV32 / RV64 (`qemu-virt-rv32`, `qemu-virt-rv64`, `10.3.x–11.3.x`) | Integer `ilp32`/`lp64` (`CFI`/`leaf`, linker-relaxation safe; live QEMU `-Og`, `rv32` `-Os`, `rv64` `-O2`; `pxPortInitialiseStack` recognizer verified `-O0`–`-Ofast`) | `xPortStartFirstTask` + incoming switch target (`unstarted`) | M-mode direct or vectored trap IRQ + yield trap | Refused (`exception-frame-type-unproven` for non-yield faults) | `xPortStartFirstTask`/trap assembly transitions and static/runtime `vTaskSwitchContext`, `processed_source` (`10.3.x`–`11.3.1` layouts) | — | Vendor IRQs/faults, SMP, RV FPU saved contexts, preempted first-start exit refused |

## Unstarted Tasks and Scheduler Partitioning Rules

Without a retained TCB entry pointer, `source=unstarted` is accepted only inside
verified `first-start` or incoming scheduler selection with ELF entry evidence.

On ARM M-profile and RISC-V ports, static and runtime `vTaskSwitchContext`
partitioning follows directly targeted compiler-split clones (such as `.part.*`
or `.cold` companions). Instructions reachable on both pre-update and
post-update paths delegate to runtime ownership classification, while
unreachable tail or literal-pool addresses remain refused
(`scheduler-stage-ambiguous:vTaskSwitchContext`).

On RISC-V, identical-EPC runtime collisions across multiple halted tasks fail
closed, a started first task terminates cleanly rather than treating its entry
link as a caller (other tasks reach `xTaskReturnAddress`), and preemption inside
the final first-start exit window fails closed
(`scheduler-first-start-entry-unproven`).

## Related References

- [`backtrace.md`](../backtrace.md) — core unwind pipeline, firmware build requirements, and cross-axis overview.
- [`rtos-adapter/freertos.md`](../rtos-adapter/freertos.md) — FreeRTOS version verification, stack/heap limits, and 6-channel discovery.
- [`ci/fixture/freertos/README.md`](../../../ci/fixture/freertos/README.md) — FreeRTOS QEMU targets and unwind testcases.
