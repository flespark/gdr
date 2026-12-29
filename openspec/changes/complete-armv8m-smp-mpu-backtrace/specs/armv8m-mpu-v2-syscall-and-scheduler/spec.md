# Spec Delta

## Purpose

Define observable backtrace behavior for FreeRTOS Armv8-M Mainline MPU wrappers v2 (`ARM_CM33_NTZ`, `configENABLE_MPU == 1`, `configUSE_MPU_WRAPPERS_V1 == 0`) scheduler-transition unwinding, IRQ/fault cross-stack unwinding, and `xSystemCallStackInfo` dual-segment syscall-stack bridging back to the unprivileged task stack.

## ADDED Requirements

### Requirement: Thumb-2 Decoding of MPU v2 Barrier and Non-Writeback VFP Transfers

GDR's Thumb-2 decoder MUST decode `dmb` (`0xF3BF 0x8F5F`) and non-writeback `vldmia` (base halfword masked with `0xFFB0 == 0xEC90`, single- and double-precision) with exact base register, first FP register, count, and writeback flag so compiled MPU v2 `PendSV_Handler` and `vRestoreContextOfFirstTask` bodies require zero opaque `other` opcodes.

#### Scenario: MPU v2 PendSV_Handler and vRestoreContextOfFirstTask decode without opaque instructions

- **WHEN** GDR decodes compiled FreeRTOS `ARM_CM33_NTZ` `mpu` and `mpu-fpu` `PendSV_Handler` and `vRestoreContextOfFirstTask` binaries
- **THEN** every instruction decodes to its architectural mnemonic (`dmb`, `vldmia`, `vstmia`, `vldmdb`, `ldmdb`, `stmia`, `msr`, `mrs`, `bic`, `orr`) with zero `other` fallbacks

### Requirement: FreeRTOS Armv8-M Mainline MPU v2 Scheduler Transition Classification

When a FreeRTOS `ARM_CM33_NTZ` MPU v2 target (`mpu` or `mpu-fpu`, 8 or 16 MPU regions) halts in `PendSV_Handler`, `vRestoreContextOfFirstTask`, `vStartFirstTask`, or `vTaskSwitchContext`, GDR MUST verify `arm-cm33-mpu`/`arm-cm33-mpu-fpu` sequences, decode negative-offset `ulContext[]` frames within DWARF TCB bounds, recover `r4-r11` from `ulContext[]` during the save-copy window, handle `restore_context_done` pointer reset, and fail closed on mismatch, missing bounds, or ambiguity.

#### Scenario: MPU v2 PendSV save-copy window recovers unclobbered callee-saved registers

- **WHEN** a FreeRTOS `mpu` or `mpu-fpu` target halts in `PendSV_Handler` after `stmia r1!, {r4-r11}` and `ldmia r2, {r4-r11}` have overwritten live CPU `r4-r11` but before `str r1, [r0]` updates `pxCurrentTCB->pxTopOfStack`
- **THEN** GDR recovers `r4-r11` from the outgoing task's `ulContext[]` buffer, combines them with the live hardware frame on `PSP`, and unwinds cleanly to `task-exit`

#### Scenario: MPU v2 PendSV switch and restore stages decode negative-offset TCB contexts

- **WHEN** a FreeRTOS `mpu` or `mpu-fpu` target halts in `select_next_task`, `vTaskSwitchContext`, `program_mpu`, `restore_context`, or `restore_context_done`
- **THEN** GDR selects basic (`sp_slot_bias=32`) or extended (`sp_slot_bias=104`) TCB context decoding from `EXC_RETURN` at `top - 4` bounded by `ulContext[]` (and transitions to `live-frame-new` once `str r1, [r0]` resets `pxTopOfStack` to `&ulContext[0]`) and unwinds cleanly to `task-exit`

### Requirement: FreeRTOS Armv8-M Mainline MPU v2 First-Start and Incoming Unstarted Classification

Inside verified MPU v2 `vRestoreContextOfFirstTask` or after `pxCurrentTCB` selects a never-started incoming task, GDR MUST emit `source="unstarted"` with `root_reason="task-entry"` only when the negative-offset initial basic frame in `ulContext[]`, `xPSR`, `exit_pc`, and ELF entry-symbol evidence all match, and MUST fail closed when any proof is absent.

#### Scenario: MPU v2 first-start task reports unstarted with task-entry root

- **WHEN** a FreeRTOS `mpu` or `mpu-fpu` target halts inside `vRestoreContextOfFirstTask` before returning to the first task
- **THEN** GDR validates the initial negative-offset basic frame in `ulContext[]` against ELF entry-symbol evidence and reports `source="unstarted"`, `complete=true`, `stop_reason="task-entry"`

### Requirement: MPU v2 System-Call Stack Segment Modeling and PSPLIM Validation

When an MPU v2 task has `pulTaskStack != NULL`, GDR MUST model `ulSystemCallStackBuffer` as a second disjoint process stack segment (`task-syscall`) alongside `task`. Whenever a live, saved, handler, or scheduler seed has `PSP` inside `task-syscall`, GDR MUST validate active `PSPLIM` against `[syscall_low, seed_sp]` and `ulStackLimitRegisterAtSystemCallEntry` against `[task_low, restored_task_sp]`, failing closed with `unsupported-extension-context` on violation.

#### Scenario: Active PSPLIM during a system call validates against syscall stack bounds

- **WHEN** an unprivileged FreeRTOS MPU v2 task halts or blocks inside `MPU_vTaskDelayImpl` with `PSP` in `ulSystemCallStackBuffer` and `PSPLIM == pulSystemCallStackLimit`
- **THEN** GDR admits the `task-syscall` stack segment and validates `ulStackLimitRegisterAtSystemCallEntry` against the primary task stack without rejecting `PSPLIM` as outside `pxStack`

### Requirement: MPU v2 Syscall-Exit Stack Bridging

When unwinding inside `task-syscall` (`pulTaskStack != NULL`) hits `vRequestSystemCallExit`, GDR MUST bridge onto `task` with `pc = ulLinkRegisterAtSystemCallEntry & ~1` and `sp = pulTaskStack + (4 if portSTACK_FRAME_HAS_PADDING_FLAG else 0)` and continue unwinding. If `pulTaskStack` is out of bounds, `ulStackLimitRegisterAtSystemCallEntry` is invalid, or `ulLinkRegisterAtSystemCallEntry` is not code, GDR MUST fail closed without fabricating caller frames.

#### Scenario: Unprivileged task blocked inside a system call unwinds across syscall stack into user task frames

- **WHEN** an unprivileged FreeRTOS MPU v2 task invokes `MPU_vTaskDelay` (or another `SVC` system call), blocks on `ulSystemCallStackBuffer` with `pulTaskStack != NULL`, and is inspected via `frt bt <task>`
- **THEN** GDR unwinds the privileged kernel frames (`vTaskDelay` -> `MPU_vTaskDelayImpl`) to `vRequestSystemCallExit`, bridges onto the primary `task` segment using `pulTaskStack` (plus 4 bytes when `portSTACK_FRAME_HAS_PADDING_FLAG` is set) and `ulLinkRegisterAtSystemCallEntry`, and unwinds the unprivileged task caller chain to `task-exit`

#### Scenario: IRQ or synchronous fault preempting a task inside a system call unwinds three segments

- **WHEN** an external IRQ or precise synchronous fault interrupts an unprivileged FreeRTOS MPU v2 task while executing on `ulSystemCallStackBuffer` (`pulTaskStack != NULL`)
- **THEN** GDR crosses from `MSP` (`exception` segment) onto `task-syscall` via `EXC_RETURN`, unwinds to `vRequestSystemCallExit`, bridges onto the primary `task` segment, and unwinds to `task-exit` (or `synchronous-fault` with `complete=true`)

#### Scenario: Corrupt syscall bridge metadata fails closed

- **WHEN** `pulTaskStack != NULL` on an MPU v2 task and `pulTaskStack` lies outside `[task_low, task_high]`, `ulStackLimitRegisterAtSystemCallEntry` violates `armv8m_psplim_valid`, or `ulLinkRegisterAtSystemCallEntry` does not address executable code
- **THEN** GDR stops fail-closed with a structured error reason and never fabricates caller frames on the primary stack

### Requirement: FreeRTOS Armv8-M Mainline MPU v2 IRQ and Synchronous Fault Cross-Stack Unwinding

When a FreeRTOS `ARM_CM33_NTZ` MPU v2 target (`mps2-an521` `mpu` or `mps2-an505` `mpu-fpu`) halts in an external IRQ, nested IRQ, `SysTick`, or precise synchronous fault, GDR MUST validate `PSPLIM`, `CONTROL` (admitting `nPRIV`, `SPSEL`, and when FPU is enabled `FPCA`/`SFPA`), `CCR.STKALIGN`, and `EXC_RETURN`, then cross from `MSP` to the active task segment (`task` or `task-syscall`). Unproven or imprecise faults MUST fail closed with `fault-frame-imprecise`.

#### Scenario: Unprivileged MemManage DACCVIOL fault unwinds across MemManage_Handler on MPU v2

- **WHEN** an unprivileged task on `mps2-an521` `mpu` or `mps2-an505` `mpu-fpu` attempts an unauthorized store against a FreeRTOS-configured PMSAv8 read-only or privileged region and halts in `MemManage_Handler`
- **THEN** GDR reports `complete=true`, `stop_reason="synchronous-fault"`, and unwinds into the faulting unprivileged task without disturbing kernel MPU regions `0..3`

#### Scenario: Lazy-FPU IRQ cross-stack unwinds cleanly on mps2-an505 mpu-fpu

- **WHEN** an external timer IRQ preempts a floating-point task on `mps2-an505` `mpu-fpu` with `CONTROL.FPCA == 1` (`EXC_RETURN == 0xFFFFFFED`)
- **THEN** GDR validates `FPCCR` and crosses the `0x68`-byte extended hardware frame back into the interrupted task to `task-exit`

### Requirement: Armv8-M Mainline MPU v2 Coverage Axis Classification

GDR MUST classify Armv8-M Mainline MPU cells distinctly without conflating ISA limits, upstream port limits, and board/fixture limits: `Supported` (FreeRTOS `mps2-an521` `mpu` and `mps2-an505` `mpu-fpu`), `Excluded (Board/Fixture limit)` (`mps2-an521` `mpu-fpu` due to SSE-200 CPU0 lacking FPU), `Excluded (ISA architectural limit)` (MVE/PACBTI), `Excluded (Upstream port limit)` (combined `SMP+MPU`, RT-Thread CM33 MPU), and `Deferred` (MPU v1, dual-world TZ, `SecureFault`).

#### Scenario: MPU wrappers v1 configuration is refused fail-closed

- **WHEN** an Armv8-M Mainline ELF declares `configENABLE_MPU=1` with `configUSE_MPU_WRAPPERS_V1=1`
- **THEN** profile selection rejects the image with `port-configuration-conflict`
