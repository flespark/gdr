# Spec Delta

## Purpose

Define observable backtrace behavior for per-core ARM M-profile interrupt stack resolution and FreeRTOS Armv8-M Mainline SMP (`ARM_CM33_NTZ`) cross-stack IRQ, synchronous fault, scheduler-transition, and unstarted-task unwinding on the halted core.

## ADDED Requirements

### Requirement: Per-Core ARM M-Profile Interrupt Stack Bound Resolution

When unwinding an ARM M-profile handler-mode stop on core `N`, GDR MUST resolve interrupt stack bounds for that exact core before accepting `MSP`. Core `0` or single-core targets SHALL keep the existing four-tier resolution order. Non-zero cores (`N > 0`) MUST resolve `__gdr_irq_stack_low_cpu<N>` and `__gdr_irq_stack_top_cpu<N>`, MUST NEVER substitute core `0` bounds, and SHALL fail closed with `exception-stack-bounds-unavailable` on missing, partial, misaligned, or inverted bounds.

#### Scenario: Core 0 resolves its interrupt stack bounds via primary symbols

- **WHEN** an Armv8-M Mainline SMP target halts in handler mode on core `0` with `__gdr_irq_stack_low` and `__gdr_irq_stack_top` exported and `MSP` inside `[low, high]`
- **THEN** GDR selects `[__gdr_irq_stack_low, __gdr_irq_stack_top]` as the exception stack segment and proceeds to cross-stack unwinding

#### Scenario: Non-zero core resolves its dedicated MSP stack bounds

- **WHEN** an Armv8-M Mainline SMP target halts in handler mode on core `1` with `__gdr_irq_stack_low_cpu1` and `__gdr_irq_stack_top_cpu1` exported and `MSP` inside that span
- **THEN** GDR selects `[__gdr_irq_stack_low_cpu1, __gdr_irq_stack_top_cpu1]` as the exception stack segment

#### Scenario: Non-zero core fails closed when per-core MSP bounds are missing or partial

- **WHEN** an Armv8-M Mainline SMP target halts in handler mode on core `1` and `__gdr_irq_stack_low_cpu1` or `__gdr_irq_stack_top_cpu1` is absent, zero, misaligned, or inverted
- **THEN** GDR refuses cross-stack unwinding with `complete=false` and `stop_reason="exception-stack-bounds-unavailable"` without falling back to core `0` bounds

### Requirement: FreeRTOS Armv8-M Mainline SMP IRQ and Synchronous Fault Cross-Stack Unwinding

When a FreeRTOS `ARM_CM33_NTZ` SMP target (`smp` or `smp-fpu`) halts in an external IRQ, nested IRQ, `SysTick`, or precise synchronous fault on GDB's selected core, GDR MUST validate `PSPLIM`, `CONTROL`, `CCR.STKALIGN`, `EXC_RETURN`, and that core's interrupt stack bounds, then cross from `MSP` onto the interrupted task's `PSP` stack segment. Active tasks on any non-selected SMP core MUST fail closed with `smp-no-context` without switching GDB inferiors or reading remote core registers.

#### Scenario: Single and nested external IRQs cross from selected-core MSP to task PSP on SMP

- **WHEN** a FreeRTOS `mps2-an521` `smp` or `smp-fpu` target halts inside `Timer0_Handler` or nested `Timer1_Handler` on core `0`
- **THEN** GDR reports `source="current"`, `complete=true`, `stop_reason="task-exit"`, and one `method="exception"` transition per active exception returning to the interrupted task's exact stacked PC

#### Scenario: Precise synchronous faults unwind to the faulting task on SMP

- **WHEN** a FreeRTOS `mps2-an521` `smp` or `smp-fpu` target halts in `HardFault_Handler` (`UNDEFINSTR` or precise `BusFault`) or `MemManage_Handler` (`DACCVIOL` with `MMARVALID`) on core `0`
- **THEN** GDR reports `complete=true`, `stop_reason="synchronous-fault"`, and unwinds across the exception frame into the faulting task's frame chain

#### Scenario: Non-selected SMP core running task refuses with smp-no-context

- **WHEN** the user requests a backtrace for a task listed in `pxCurrentTCBs[core]` where `core` differs from GDB's selected core
- **THEN** GDR returns `complete=false` and `stop_reason="smp-no-context"` without reading the selected core's registers

### Requirement: FreeRTOS Armv8-M Mainline SMP Scheduler Transition Classification

When an `ARM_CM33_NTZ` SMP target halts in `PendSV_Handler`, `vRestoreContextOfFirstTask`, `vStartFirstTask`, or `vTaskSwitchContext`, GDR MUST verify `arm-cm33-smp`/`arm-cm33-smp-fpu` sequences and literal pools (`configCORE_ID_REGISTER`, `pxCurrentTCBs`), read `pxCurrentTCBs[selected_core]`, and enforce `PSPLIM`/`EXC_RETURN` invariants. Mismatched instructions, literals, or unprovable states MUST fail closed with `scheduler-profile-mismatch:*` or `scheduler-stage-ambiguous:*`.

#### Scenario: SMP PendSV pre-writeback, switch, and restore stages emit exact task seeds

- **WHEN** a FreeRTOS `mps2-an521` `smp` or `smp-fpu` target halts at verified `PendSV_Handler` entry, save-written, writeback, switch-call, after-switch, restore, or exception-return stages on core `0`
- **THEN** GDR identifies the exact outgoing (`old`) or incoming (`new`) owner from `pxCurrentTCBs[0]`, validates `PSPLIM`, and unwinds cleanly to `task-exit`

#### Scenario: SMP vTaskSwitchContext classifies pre-update and post-update ownership

- **WHEN** a FreeRTOS `mps2-an521` `smp` or `smp-fpu` target halts inside `vTaskSwitchContext` (whether `prvSelectHighestPriorityTask` is out-of-line or inlined)
- **THEN** GDR classifies pre-update stops to the outgoing task (`old`) and post-update stops to the incoming task (`new`) via static CFG partitioning or runtime `MSP` linkage and `pxCurrentTCBs[selected_core]` frame matching, and refuses unprovable stops with `scheduler-stage-ambiguous:vTaskSwitchContext`

### Requirement: FreeRTOS Armv8-M Mainline SMP First-Start and Incoming Unstarted Classification

Inside verified SMP `vRestoreContextOfFirstTask` or after `pxCurrentTCBs[selected_core]` switches to a never-started incoming task, GDR MUST emit `source="unstarted"` with `root_reason="task-entry"` only when initial-register sentinels, `xPSR`, `exit_pc`, and ELF entry-symbol evidence all match, and MUST fail closed with `scheduler-first-start-entry-unproven` or `scheduler-unstarted-selection-unproven` when any proof is absent.

#### Scenario: SMP first-start task reports unstarted with task-entry root

- **WHEN** a FreeRTOS `mps2-an521` `smp` target halts inside `vRestoreContextOfFirstTask` before returning to the first task
- **THEN** GDR validates the initial basic saved frame against `pxCurrentTCBs[selected_core]` and ELF entry-symbol evidence and reports `source="unstarted"`, `complete=true`, `stop_reason="task-entry"`

### Requirement: Armv8-M Mainline SMP Coverage Axis Classification

GDR MUST classify Armv8-M Mainline SMP cells distinctly without conflating ISA limits, upstream port limits, halted-target limits, and board/fixture limits: `Supported` (FreeRTOS `mps2-an521` `smp`/`smp-fpu` selected-core backtrace + CPU1 saved frames), `Excluded (Board/Fixture limit)` (`mps2-an521` CPU0 FPU), `Excluded (ISA architectural limit)` (MVE/PACBTI), `Excluded (Upstream/Halted limit)` (combined `SMP+MPU`, `SMP+TZ`, `smp-no-context`, RT-Thread CM33 SMP), and `Deferred` (dual-world TZ).

#### Scenario: Combined SMP and MPU configuration is refused fail-closed

- **WHEN** an Armv8-M Mainline ELF reports both `smp=True` and `mpu=True`
- **THEN** profile selection rejects the image without selecting a scheduler or saved-context profile
