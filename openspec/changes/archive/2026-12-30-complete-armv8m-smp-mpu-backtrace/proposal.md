# Proposal

## Why

FreeRTOS Armv8-M Mainline (`ARM_CM33_NTZ/non_secure`, `V11.3.1`) currently verifies saved/live task backtraces on dual-core SMP (`mps2-an521` `smp`, `smp-fpu`) and MPU wrappers v2 (`mps2-an521` `mpu`, `mps2-an505` `mpu-fpu`), but refuses IRQ cross-stack unwinding, synchronous fault cross-stack unwinding, scheduler transition stops (`PendSV_Handler`, `vRestoreContextOfFirstTask`, `vTaskSwitchContext`), and `first-start` / incoming unstarted task classification on those configurations. In addition, an unprivileged MPU v2 task executing inside a kernel system call (`vSystemCallEnter`..`vSystemCallExit`) runs on `xMPUSettings.xSystemCallStackInfo.ulSystemCallStackBuffer` with `PSPLIM = pulSystemCallStackLimit`, which currently fails stack-bounds and `PSPLIM` validation rather than bridging back to the task's primary stack. Closing these gaps brings FreeRTOS Armv8-M Mainline SMP and MPU v2 to parity with single-core non-MPU `ARM_CM33_NTZ` while preserving halted-target non-intrusion and fail-closed verification.

## What Changes

- **Per-core ARM M-profile MSP stack bounds (core, RTOS-agnostic)**:
  - Extend `core.backtrace.unwind_arm.resolve_arm_irq_stack_bounds_detail()` to accept an optional `core_id: int | None` and resolve explicit per-core MSP bounds (`__gdr_irq_stack_low_cpu<N>` / `__gdr_irq_stack_top_cpu<N>`) for non-zero cores without falling back to CPU0's interrupt stack, while retaining the existing 4-tier single-core / CPU0 resolution.
- **Thumb-2 decoder completeness for MPU v2 handlers (core, RTOS-agnostic)**:
  - Extend `core.insn_thumb.decode_thumb()` to recognize `dmb` (`0xF3BF 0x8F5F`) and non-writeback `vldmia` (`0xEC90` mask, e.g. `vldmiaeq r2, {s0-s16}`) so MPU v2 `PendSV_Handler` and `vRestoreContextOfFirstTask` decode with zero opaque `other` instructions.
- **FreeRTOS `ARM_CM33_NTZ` SMP scheduler, unstarted, and cross-stack support**:
  - Add `arm-cm33-smp` and `arm-cm33-smp-fpu` port specifications in `freertos.backtrace.arm_scheduler_switch` that verify two-level `ulPendSVLiteralPool` / `ulFirstTaskLiteralPool` indirection (`configCORE_ID_REGISTER` + `pxCurrentTCBs`), indexed `pxCurrentTCBs[core_id]` access, and `vTaskSwitchContext(BaseType_t xCoreID)` dispatch.
  - Extend `freertos.backtrace.arm_switch_static`, `freertos.backtrace.switch_runtime`, and `freertos.backtrace.unwind_context.current_tcb_address()` to resolve `pxCurrentTCBs[selected_core]` and classify static/runtime `vTaskSwitchContext` stops (including calls to `prvSelectHighestPriorityTask` and inlined indexed stores under `-O2`/`-Os`).
  - Wire `mps2-an521` board fixtures (`linker.ld` `.irq_stack`, `cpu1_start.c` per-core CPU1 MSP bounds symbols, `startup.s` `Timer0_Handler`/`Timer1_Handler` vectors, and `irq.c`/`sched.c`/`fault.c`) for live QEMU verification of `smp` and `smp-fpu`.
- **FreeRTOS `ARM_CM33_NTZ` MPU wrappers v2 scheduler, unstarted, syscall-stack bridging, and cross-stack support**:
  - Add `arm-cm33-mpu` and `arm-cm33-mpu-fpu` port specifications in `freertos.backtrace.arm_scheduler_switch` modeling `vRestoreContextOfFirstTask`, `PendSV_Handler` (including MPU region programming, negative-offset `ulContext[]` save/restore, and `restore_context_done` pointer reset), and `vTaskSwitchContext`.
  - Extend `freertos.backtrace.scheduler_seed` and `freertos.backtrace.switch_runtime` to support `context_in_tcb=True` negative-offset frames (`ARMV8M_MAINLINE_MPU_INTEGER` / `ARMV8M_MAINLINE_MPU_FPU`), `ulContext[]` live-buffer recovery during save/restore, and `first-start` / incoming unstarted task classification.
  - Extend `freertos.layout`, `freertos.navigation`, `freertos.backtrace.unwind`, and `freertos.backtrace.unwind_context` to probe `xMPUSettings.xSystemCallStackInfo` and `ulTaskFlags`, model `ulSystemCallStackBuffer` as a second disjoint task `StackSegment` (`task-syscall`) when `pulTaskStack != NULL`, validate `PSPLIM` against the active stack segment (`pulSystemCallStackLimit` during a syscall; `pxStack` otherwise), and bridge unwind frames reaching `vRequestSystemCallExit` back to the unprivileged task's primary stack via `pulTaskStack`, `ulTaskFlags & portSTACK_FRAME_HAS_PADDING_FLAG`, `ulLinkRegisterAtSystemCallEntry`, and `ulStackLimitRegisterAtSystemCallEntry`.
  - Add an unprivileged MPU task (created with `xTaskCreateRestricted` / `xTaskCreateRestrictedStatic`) plus IRQ/fault/scheduler fixtures on `mps2-an521` `mpu` and `mps2-an505` `mpu-fpu` without clobbering FreeRTOS's static kernel MPU regions `0..3`.
- **Documentation and test matrices**:
  - Update `docs/dev/backtrace.md`, `docs/dev/backtrace/freertos.md`, `docs/dev/testing.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `ci/fixture/freertos/README.md`, and `src/freertos/commands.py` (plus regenerated `docs/user/{en,zh}/reference/generated/freertos.md`) once implementation lands.

### Non-Goals

- Combined `SMP + MPU` or `SMP + TrustZone` builds (upstream FreeRTOS `ARM_CM33_NTZ` `portmacrocommon.h` rejects both with compile-time `#error`).
- Dual-world TrustZone (`configENABLE_TRUSTZONE == 1`), `SecureFault`, Non-secure return transitions, and Armv8.1-M MVE/PACBTI (`configENABLE_MVE != 0` / `configENABLE_PAC != 0`).
- Switching GDB inferiors or reading remote-core register banks for tasks actively executing on non-selected SMP cores (those remain `smp-no-context` by GDR's halted-target non-intrusion contract).
- MPU wrappers v1 (`configUSE_MPU_WRAPPERS_V1 == 1`), which upstream FreeRTOS marks deprecated and which does not use `xSystemCallStackInfo`.
- `mps2-an521` CPU0 FPU execution (ARM SSE-200 hardware equips only CPU1 with FPv5-SP-D16; `MVFR0 == 0` on CPU0).

## Capabilities

### New Capabilities

- `armv8m-smp-cross-stack-and-scheduler`: Per-core ARM M-profile MSP stack-bound resolution plus FreeRTOS `ARM_CM33_NTZ` SMP (`smp`/`smp-fpu`) IRQ/fault cross-stack unwinding, compiled scheduler transition classification, and `first-start`/incoming unstarted task proof on the halted core.
- `armv8m-mpu-v2-syscall-and-scheduler`: FreeRTOS `ARM_CM33_NTZ` MPU wrappers v2 (`mpu`/`mpu-fpu`) `context_in_tcb=True` scheduler-stage & unstarted classification, IRQ/fault cross-stack unwinding, and `xSystemCallStackInfo` dual-segment syscall-stack bridging back to the unprivileged task stack.

### Modified Capabilities

- None (`openspec/specs/` stays empty per repository documentation boundary).

## ISA × Execution-Context × RTOS Scope Matrix

| ISA / Variant | Execution Context | FreeRTOS | RT-Thread | Status / Basis |
| --- | --- | --- | --- | --- |
| Armv8-M Mainline (`ARM_CM33_NTZ`, single-core non-MPU `full`/`fpu`) | Saved / Live / Unstarted / IRQ+lazy FPU / Precise Fault / Scheduler | Supported | Supported (`mps2-an505` `tz=0` `default`/`softfp`/`fpu`) | Existing live baseline; preserved unchanged |
| Armv8-M Mainline (`ARM_CM33_NTZ`, SMP `mps2-an521` `smp`/`smp-fpu`) | Selected-core Saved / Live / First-start & Incoming Unstarted / IRQ / Precise Fault / Scheduler | **Supported (this change)** | Excluded (upstream `cortex-m33` port lacks `RT_USING_SMP`) | Live QEMU on `mps2-an521` CPU0 (`smp`, `smp-fpu`) + CPU1 MSP bounds verified in unit & dual-core fixture |
| Armv8-M Mainline (`ARM_CM33_NTZ`, SMP `mps2-an521` `smp`/`smp-fpu`) | Non-selected-core active running task | Excluded (halted-target contract: `smp-no-context`) | Excluded (halted-target contract: `smp-no-context` on A9 SMP) | No inferior switch or remote register read |
| Armv8-M Mainline (`ARM_CM33_NTZ`, SMP `mps2-an521` `smp-fpu`) | CPU0 live FPU / lazy-FPU IRQ | Excluded (Board/Fixture limit: SSE-200 CPU0 lacks FPU, `MVFR0 == 0`) | Excluded (upstream `cortex-m33` lacks SMP) | CPU1 has FPv5-SP-D16 and saves real 208B extended frames into shared RAM; CPU0 stays `softfp` integer |
| Armv8-M Mainline (`ARM_CM33_NTZ`, MPU v2 `mps2-an521` `mpu` & `mps2-an505` `mpu-fpu`) | Saved / Live / First-start & Incoming Unstarted / Syscall-stack bridge / IRQ / Precise Fault / Scheduler | **Supported (this change)** | Excluded (upstream `cortex-m33` port lacks MPU wrappers v2) | Live QEMU on `mps2-an521` (`mpu`) and `mps2-an505` (`mpu-fpu`, including lazy FPU + MPU) |
| Armv8-M Mainline (`ARM_CM33_NTZ`, combined SMP + MPU or SMP + TZ) | Any | Excluded (upstream port compile `#error` in `portmacrocommon.h`) | Excluded (upstream port absence) | Upstream FreeRTOS prohibits `configNUMBER_OF_CORES > 1` with `configENABLE_MPU == 1` or `configENABLE_TRUSTZONE == 1` |
| Armv8-M Mainline (Dual-world TrustZone / `SecureFault` / MPU wrappers v1) | Any | Deferred | Deferred | Out of scope for single-Secure `tz=0` NTZ and v2 syscall wrappers |
| Armv8.1-M (MVE / PACBTI) | Any | Excluded (ISA architectural limit on Cortex-M33; upstream `#error` for MVE) | Excluded (ISA architectural limit on Cortex-M33) | Armv8.1-M extensions absent on Armv8-M Mainline |
| Armv8-M Baseline (`Cortex-M23`) | Any | Excluded (Board/Fixture limit: QEMU/Unicorn lack `cortex-m23`) | Excluded (Board/Fixture limit) | Remains `unverified-port` |
| Armv6-M, Armv7-M, Armv7E-M, Armv7-A, RV32, RV64 | Existing matrix cells | Supported (unchanged) | Supported (unchanged) | No behavioral regression; shared helpers stay backward compatible |

## Impact

- **Core (RTOS-agnostic)**: `src/core/backtrace/unwind_arm.py` (Tier 2), `src/core/insn_thumb.py` (Tier 1: 100% stmt/branch, >=95% mutation).
- **FreeRTOS adapter**: `src/freertos/layout.py`, `src/freertos/navigation.py`, `src/freertos/backtrace/unwind.py` (Tier 1), `src/freertos/backtrace/arm_scheduler_switch.py` (Tier 1), `src/freertos/backtrace/arm_switch_static.py` (Tier 1), `src/freertos/backtrace/scheduler_seed.py` (Tier 1), `src/freertos/backtrace/switch_runtime.py` (Tier 1), `src/freertos/backtrace/unwind_context.py` (Tier 2), `src/freertos/backtrace/unwind_gdb.py` (Tier 2), `src/freertos/commands.py` (Tier 2).
- **Fixtures & Integration Tests**: `ci/fixture/freertos/build.sh`, `ci/fixture/freertos/profiles/config/{smp,smp-fpu,mpu,mpu-fpu}/FreeRTOSConfig.h`, `ci/fixture/freertos/profiles/board/mps2-an521/{linker.ld,startup.s,cpu1_start.c,gdr_board.h,irq.c,sched.c,fault.c}`, `ci/fixture/freertos/profiles/board/mps2-an505/{irq.c,sched.c,fault.c}`, `ci/fixture/freertos/profiles/main.c`, `tests/integration/freertos/test_backtrace.py`, `tests/unit/`.
- **Docs**: `docs/dev/backtrace.md`, `docs/dev/backtrace/freertos.md`, `docs/dev/testing.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `docs/user/{en,zh}/reference/generated/freertos.md`, `ci/fixture/freertos/README.md`.
