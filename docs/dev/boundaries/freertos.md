# FreeRTOS Boundaries

FreeRTOS version verification, ISA scope, stack/heap/diagnostics limits,
six-channel object discovery, and backtrace exclusions. Cross-RTOS operational
limits live in [`boundary.md`](../boundary.md); FreeRTOS firmware fixtures live
in [`ci/fixture/freertos/README.md`](../../../ci/fixture/freertos/README.md).

## FreeRTOS version and ISA scope

Accepts versions `10.3.0–11.3.x` across **Armv6-M** (`ARM_CM0`), **Armv7-M**
(`ARM_CM3`), **Armv7E-M** (`ARM_CM3` integer and `ARM_CM4F` `softfp`/`hard`),
**Armv8-M Mainline** (`ARM_CM33_NTZ`, dual-core SMP, and MPU wrappers v2),
**RV32**, and **RV64** (where `TickType_t` matches pointer width and
event-group control flags occupy the top byte). Armv8-M Baseline and grow-up
stacks (`portSTACK_GROWTH > 0`) are unsupported.

GCC `-Os`, `-O2`, and `-O3` builds are supported with
`-fno-lto -g3 -gdwarf-4 -funwind-tables` (see
[`backtrace.md`](../backtrace.md#recommended-build-options)); closed-loop
optimization lanes cover Armv7-M (`-Os`), Armv8-M Mainline FPU (`-Os`), and
RV32 (`-Os`) (see
[`ci/fixture/freertos/README.md`](../../../ci/fixture/freertos/README.md#optimization-lanes)).
Static-allocation probing accepts any linked `x*CreateStatic` API or the TCB
`ucStaticallyAllocated` marker so `--gc-sections` builds without
`xTaskCreateStatic` still detect static allocation. On pre-SMP V10 builds where
`INCLUDE_xTaskGetIdleTaskHandle == 0` allows the optimizer to eliminate
`xIdleTaskHandle`, the idle task renders with `Type: Normal`.

Version verification checks explicit `X.Y.Z` input against `10.3.0–11.3.x`,
confirms target presence via FreeRTOS kernel symbols (overridable only with
`--allow-unverified`), and reads target version constants via `-g3` macro info
in `vTaskStartScheduler`'s compilation unit
(`tskKERNEL_VERSION_MAJOR/_MINOR/_BUILD` triplet first, then
`tskKERNEL_VERSION_NUMBER`, then `gdr_freertos_version_num`). Any detected
mismatch refuses initialization (`version_mismatch`); if markers match without
readable macros, `gdr probe` narrows only the layout era (`V11 SMP-era` vs.
`pre-SMP V10.x` via `xTaskRunState` / `pxCurrentTCBs`) and `gdr init` accepts
the user version with an unverified-version warning.

## Task `Entry` column and stack metrics

`tskTaskControlBlock` discards the task entry pointer after creation, so task
tables omit `Entry`. `Stack`, `Used`, and `HighWater` require
`configRECORD_STACK_HIGH_ADDRESS` (`pxEndOfStack`); `HighWater` reports maximum
bytes *used* (including saved context frames and untouched stack fill) rather
than FreeRTOS's native remaining words. Under MPU wrappers v2, `pxTopOfStack`
addresses the TCB context array rather than the task stack, so `Used` reads the
decoded task stack pointer while fill scanning uses the recorded stack span.
Unfilled, exhausted, or partially read stacks omit affected values.

## Heap inspection limits

`BlockLink_t` carries no owner field, so `frt heap` cannot attribute heap usage
per task; `Allocated`/`Freed` report cumulative successful operation counts.
`heap_4`/`heap_2` linear walks begin from the aligned `ucHeap` arena (skipping
when `ucHeap` is absent) because allocations grow below the free-list head and
`heap_2` sorts by size. `heap_5` skips linear walks unless
`configENABLE_HEAP_PROTECTOR` exports region bounds (`TotalSize` requires a
single contiguous region reaching `pxEnd`); under `-Os`/`-O2`/`-O3` with
`configASSERT` disabled, the compiler can eliminate `pucHeapLowAddress` and
`pucHeapHighAddress` as write-only statics, degrading `heap_5` linear walks to
`unavailable`. Before heap initialization (`prvHeapInit`), `Heap used` is
omitted and only `Heap total` is shown.

## Diagnostics and `NextUnblockTime`

Automatic tables/summaries emit only `fail:`/`skipped:` verdicts, while
`frt check [scope] [name]` reports passes and structural skips.
`NextUnblockTime` checks are skipped before scheduler startup or while
suspended; an earlier cached tick after event unblocking is valid, whereas a
later cached tick reports the delayed task.

## 6 channel object discovery and queue classification

FreeRTOS lacks a global registry for most object kinds, so enumeration merges
five channels in strict priority order while singular lookup supplies `user`:

| Channel | Source & scope | Covers & limits |
| --- | --- | --- |
| `mpu-pool` | `xKernelObjectPool` (`configENABLE_MPU` wrappers v2) | All kinds; skips empty slots, no name, queue slot is inferred until refined |
| `registry` | Full `xQueueRegistry` scan (holes included) | Queue/semaphore/mutex with non-null name & handle; inferred until refined |
| `active` | `pxCurrentTimerList` / `pxOverflowTimerList` | Active timers (`pcTimerName`); stopped and expired one-shots are unlinked |
| `symbol` | Session-cached `info variables` scan | `Static*_t` address or `*Handle_t` value (MPU pool index translated); declared arrays iterate bounded elements; timers prefer `pcTimerName` |
| `waiter` | Live blocked TCB `xEventListItem.pxContainer` | Queue/semaphore/mutex/event group; excludes scheduler lists and checks structural invariants |
| `user` | Singular `0x`/identifier/decimal argument | All kinds; resolves static/handle symbols (with MPU index translation) before decimal fallback |

Enumeration deduplicates by address: the highest-priority channel keeps the
primary `Src` (used for `frt objects` totals) and name (later channels supply a
name only when none was found, as for `mpu-pool` slots), while corroborating
hits append to `Src` (e.g., `registry+symbol+waiter`). Queue-family candidates
are refined before kind filtering: `ucQueueType` is definitive when
`configUSE_TRACE_FACILITY == 1`; without it, `pcHead`/`uxItemSize` inference
leaves binary vs. counting semaphores and plain vs. recursive mutexes
indistinguishable (`?` marker). Unregistered dynamic objects without global
handles and stopped/expired timers remain unreachable, as do write-only or
constant-folded static handles eliminated under `-Os`/`-O2`/`-O3`.

Singular commands redirect when `Queue_t` classification proves a mismatch,
never on inferred results (`?` marker). `waiter` is heuristic (checked via
event-group and queue structural guards), so every earlier channel outranks it.

## FreeRTOS backtrace matrix

| ISA / Target | Saved / Live task | Unstarted task | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition stop | SMP / MPU / FPU | Primary exclusion / gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`, `ARM_CM0`) | Integer Thumb-1 (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick | Refused (`fault-frame-imprecise`) | `ARM_CM0` PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Cortex-M0+ & relocated VTOR unverified |
| Armv7-M (`mps2-an385`, `ARM_CM3`) | Integer (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`/`-Os`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick | Precise `UsageFault`/`BusFault`/`MemManage` | `ARM_CM3` PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Bounded external vector capacity |
| Armv7E-M (`mps2-an386`: `ARM_CM3` `soft`, `ARM_CM4F` `softfp`/`fpu`) | Integer (`soft`, `aapcs32`) + basic/extended FPU (`softfp`/`fpu`, VFP callee-saves, `leaf`/`epilogue` recovery; live QEMU `-Og`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick, lazy FPU stacking (`softfp`/`fpu`) | Precise `UsageFault`/`BusFault`/`MemManage` | `ARM_CM3` (`soft`) and `ARM_CM4F` basic/FPU (`softfp`/`fpu`) PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | FPU (`softfp`/`fpu`) | Unavailable FPU state -> `exception-fp-state-unavailable` |
| Armv8-M Mainline (`mps2-an505`, `ARM_CM33_NTZ`) | Integer & FPU (single-Secure NTZ, lazy FP, live/saved stack limit & control checks, VFP callee-saves, `leaf`/`epilogue` recovery; live QEMU `-Og`/`-Os`) | `first-start` SVC only; PendSV refused | Single, nested, SysTick, lazy FPU stacking | Precise `UsageFault`/`BusFault` (`DACCVIOL` unavailable on AN505) | `ARM_CM33_NTZ` basic & FPU PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Dual-world TZ, `SecureFault`, MVE/PACBTI, MPU+FPU variants excluded |
| Armv8-M SMP+MPU (`mps2-an521`) | Integer on selected core (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`) | Refused (no scheduler profile) | Unsupported | Unsupported | Unsupported | SMP + MPU v2 | Other cores -> `smp-no-context`; SMP/MPU handlers refused |
| RV32 / RV64 (`qemu-virt-rv32`, `qemu-virt-rv64`, `10.3.x–11.3.x`) | Integer `ilp32`/`lp64` (`CFI`/`leaf`, linker-relaxation safe; live QEMU `-Og` plus `rv32` `-Os`; `pxPortInitialiseStack` recognizer verified `-O0`–`-Ofast`) | `xPortStartFirstTask` + incoming switch target (`unstarted`) | M-mode direct or vectored trap IRQ + yield trap | Refused (`exception-frame-type-unproven` for non-yield faults) | `xPortStartFirstTask`/trap assembly transitions and static/runtime `vTaskSwitchContext`, `processed_source` (`10.3.x`–`11.3.1` layouts) | — | Vendor IRQs/faults, SMP, RV FPU saved contexts, preempted first-start exit refused |

Without a retained TCB entry pointer, `source=unstarted` is accepted only
inside verified `first-start` or incoming scheduler selection with ELF entry
evidence. On ARM M-profile and RISC-V ports where static `vTaskSwitchContext`
control-flow partitioning succeeds, instructions reachable on both pre-update
and post-update paths delegate to runtime ownership classification, while
unreachable tail or literal-pool addresses remain refused
(`scheduler-stage-ambiguous:vTaskSwitchContext`). On RISC-V, identical-EPC
runtime collisions across multiple halted tasks fail closed, a started first
task terminates cleanly rather than treating its entry link as a caller (other
tasks reach `xTaskReturnAddress`), and preemption inside the final first-start
exit window fails closed (`scheduler-first-start-entry-unproven`).
