# Design

## Context

This design specifies the implementation architecture for closing the remaining FreeRTOS Armv8-M Mainline (`ARM_CM33_NTZ/non_secure`, `V11.3.1`) backtrace gaps on dual-core SMP (`mps2-an521` `smp`, `smp-fpu`) and MPU wrappers v2 (`mps2-an521` `mpu`, `mps2-an505` `mpu-fpu`). See `proposal.md` for motivation and scope, and `specs/` for behavioral contracts.

### Primary-Source Grounding

Every architectural invariant in this design derives directly from two primary sources:

1. **ARMv8-M Architecture Reference Manual** (`/Users/simon/Project/gdr/ref/arm/architecture/armv8m-ddi0553-b.z.txt`):
   - `§B3.21` (`IKDPG`, `RTCXN`, `RDKSR`, `RZLZG`, `RGGRH`, `RBRLT`, `RQFPF`): `xSPLIM[2:0]` are `RES0` (8-byte aligned); stack pushes below `xSPLIM` trigger synchronous `STKOF` `UsageFault`; `MSR` writes to `PSP`/`PSPLIM` (other than Secure `MSR SP_NS`) do not trigger limit faults, enabling `vSystemCallEnter` to swap `PSP` and `PSPLIM` onto `ulSystemCallStackBuffer`.
   - `§D1.2.13` (`CONTROL`): `nPRIV` (`bit 0`), `SPSEL` (`bit 1`), `FPCA` (`bit 2`), `SFPA` (`bit 3`); bits `[7:4]` (`PACBTI`) are `RES0` on Cortex-M33.
   - `§D1.2.96` (`EXC_RETURN`): `FType` (`bit 4`, `0` = `0x68`-byte extended frame, `1` = `0x20`-byte basic frame), `Mode` (`bit 3`), `SPSEL` (`bit 2`), `S`/`DCRS`/`ES` (`1`/`1`/`1` under single-Secure `configRUN_FREERTOS_SECURE_ONLY=1`).
   - `§D1.2.168` (`MPU_CTRL`): `ENABLE | PRIVDEFENA` (`0x5`) keeps system address map accessible to privileged code while restricting unprivileged tasks to programmed PMSAv8 regions.
2. **FreeRTOS-Kernel `V11.3.1` `ARM_CM33_NTZ/non_secure`** (`ci/.cache/sources/freertos/V11.3.1/`):
   - `portable/GCC/ARM_CM33_NTZ/non_secure/portasm.c`:
     - SMP `vRestoreContextOfFirstTask` (`L137-186`) and `PendSV_Handler` (`L420-515`) use two-word literal tables (`ulFirstTaskLiteralPool`, `ulPendSVLiteralPool`) holding `.word configCORE_ID_REGISTER` and `.word pxCurrentTCBs`, loaded via `ldr r1, =pool; ldmia r1!, {r2, r3}; ldr r2, [r2]; ldr.w r1, [r3, r2, lsl #2]`, passing `core_id` in `r0` to `bl vTaskSwitchContext`.
     - MPU `vRestoreContextOfFirstTask` (`L48-130`) and `PendSV_Handler` (`L290-415`) program `MAIR0` and `RBAR`/`RLAR` (4 regions for `configTOTAL_MPU_REGIONS == 8`, 12 regions for `16`), save/restore negative-offset `ulContext[]` frames (`stmia r1!` / `ldmdb r1!`), store the end-of-context pointer in `pxCurrentTCB->pxTopOfStack` during save, and reset `pxTopOfStack` back to `&ulContext[0]` at `restore_context_done`.
     - MPU v2 `SVC_Handler` (`L520-555`) dispatches `ucSVCNumber < NUM_SYSTEM_CALLS` -> `vSystemCallEnter`, `portSVC_SYSTEM_CALL_EXIT` -> `vSystemCallExit`, else -> `vPortSVCHandler_C` (which invokes `vRestoreContextOfFirstTask` on `portSVC_START_SCHEDULER`).
   - `portable/GCC/ARM_CM33_NTZ/non_secure/port.c` (`L1260-1535`), `mpu_wrappers_v2_asm.c` (`L48-130`), and `portmacrocommon.h` (`L230-366`):
     - Privileged tasks (`CONTROL.nPRIV == 0`) jump straight to `MPU_<API>Impl` on their own stack (`pulTaskStack == NULL`).
     - Unprivileged tasks (`CONTROL.nPRIV == 1`) execute `svc SYSTEM_CALL_<API>` -> `vSystemCallEnter`: saves `ulLinkRegisterAtSystemCallEntry = pulTaskStack[5]`, `ulStackLimitRegisterAtSystemCallEntry = PSPLIM`, `pulTaskStack = pulTaskStack + frame_words` (`8` basic or `26` extended), records `STKALIGN` in `ulTaskFlags & portSTACK_FRAME_HAS_PADDING_FLAG` (`1UL << 0`), switches `PSP` to `pulSystemCallStack - frame_words` and `PSPLIM` to `pulSystemCallStackLimit`, and sets stacked `LR = vRequestSystemCallExit`.
   - `tasks.c` (`L5300-5390`) + empirical `arm-none-eabi-objdump` of `mps2-an521/11.3.1/smp/freertos.elf`:
     - Under `-Og`, `vTaskSwitchContext(BaseType_t xCoreID)` calls out-of-line `prvSelectHighestPriorityTask(xCoreID)` (which performs `pxCurrentTCBs[xCoreID] = pxTCB`), then reloads `pxCurrentTCBs[ucPortGetCoreID()]` and releases ISR/task locks in a shared epilogue.
   - Empirical `decode_thumb` probe on compiled `V11.3.1` ELFs:
     - `smp` `PendSV_Handler` (104 B) and `vRestoreContextOfFirstTask` (72 B) have **0** unrecognized instructions.
     - `mpu` handlers have **1** unrecognized opcode: `dmb sy` (`0xF3BF 0x8F5F`).
     - `mpu-fpu` `PendSV_Handler` (204 B) has **2** unrecognized opcodes: `dmb sy` (`0xF3BF 0x8F5F`) and non-writeback `vldmiaeq r2, {s0-s16}` (`0xEC92 0x0A11`).

## Goals / Non-Goals

**Goals:**

- Achieve full closed-loop live QEMU verification of IRQ, fault, scheduler-transition, and unstarted-task backtracing for FreeRTOS `ARM_CM33_NTZ` SMP (`mps2-an521` `smp`/`smp-fpu`) and MPU v2 (`mps2-an521` `mpu`, `mps2-an505` `mpu-fpu`), including unprivileged MPU v2 syscall-stack bridging.
- Keep `src/core/` 100% RTOS-agnostic (zero FreeRTOS symbols or policy in `src/core/`).
- Maintain Tier 1 coverage (100% statement & branch) and mutation (>=95%) on all modified Tier 1 modules (`insn_thumb.py`, `unwind.py`, `arm_scheduler_switch.py`, `arm_switch_static.py`, `scheduler_seed.py`, `switch_runtime.py`).

**Non-Goals:**

- See `proposal.md` Non-Goals (combined SMP+MPU, dual-world TrustZone, MVE/PACBTI, MPU v1, inferior-switching for remote SMP cores).

## Decisions

### Decision 1: Per-Core ARM M-Profile MSP Stack Bounds (`core.backtrace.unwind_arm`)

- **Choice**: Add optional `core_id: int | None = None` to `resolve_arm_irq_stack_bounds_detail()` (and `resolve_arm_irq_stack_bounds()`). When `core_id is not None and core_id > 0`, resolve ONLY the explicit symbol pair `__gdr_irq_stack_low_cpu{core_id}` and `__gdr_irq_stack_top_cpu{core_id}`, failing closed (`None`) if either is missing, unaligned, or inverted. When `core_id in (None, 0)`, keep the existing 4-tier resolution intact.
- **Rationale**: On Armv8-M SMP (such as SSE-200 `mps2-an521`), secondary cores boot from a private `.bss` stack (`gdr_cpu1_stack_top`) rather than `VTOR[0]` (`_estack`). Falling back to CPU0's `.irq_stack` or `VTOR[0]` for a non-zero core would silently pair CPU1's `MSP` against CPU0's RAM window or trigger false `exception-stack-outside-bounds` / false overlap acceptance. Explicit per-core linker symbols remain completely RTOS-agnostic.
- **Alternatives considered**:
  - *Inferring CPU1 MSP bounds from `live_msp` alone*: Rejected because without a proven upper bound, a corrupted or overflowing `MSP` cannot be bounded safely.
  - *Checking a list of all cores' stacks and picking whichever contains `live_msp`*: Rejected because if CPU1 overflows into CPU0's stack, matching CPU0's span would silently mask a stack overflow instead of failing closed.

### Decision 2: Thumb-2 Decoder Extensions (`core.insn_thumb`)

- **Choice**: Decode `dmb` (`first == 0xF3BF and second == 0x8F5F`) alongside existing `dsb`/`isb`, and extend VFP block transfer decoding to include non-writeback `vldmia` (`first & 0xFFB0 == 0xEC90`, setting `"wback": False` or preserving existing operand dictionary with `"wback": False` only on non-writeback to avoid breaking existing callers — specifically `"wback": False` on `0xEC90` while keeping writeback `vstmdb`/`vldmia`/`vstmia`/`vldmdb` operand dicts unchanged, verified against Capstone in `test_oracle_decoders.py`).
- **Rationale**: Directly verified on compiled `V11.3.1` `mpu` and `mpu-fpu` ELFs; zero `other` instructions remain in `PendSV_Handler` or `vRestoreContextOfFirstTask`.
- **Alternatives considered**:
  - *Allowing wildcard `"other"` instructions inside `_PortSpec`*: Rejected because GDR's scheduler-profile verifier must prove every instruction in naked assembly handlers without blind spots.

### Decision 3: `arm-cm33-smp` and `arm-cm33-smp-fpu` Port Specs & `vTaskSwitchContext` Partitioning

- **Choice**:
  - Extend `_PortSpec` in `src/freertos/backtrace/arm_scheduler_switch.py` with `pendsv_smp_pools: tuple[int, ...]` and `svc_smp_pools: tuple[int, ...]` (indices of `ldr_literal` instructions pointing to the two-word pool `.word configCORE_ID_REGISTER; .word pxCurrentTCBs`). `build_profile()` detects SMP via `elf.symbol_address("pxCurrentTCBs") is not None` (when `pxCurrentTCB` is absent), verifies every pool address resolves word `0` to a non-zero register address and word `1` to `elf.symbol_address("pxCurrentTCBs")`, and records `px_current_tcb = elf.symbol_address("pxCurrentTCBs")` plus `is_smp = True` on `SchedulerProfile`.
  - Extend `src/freertos/backtrace/arm_switch_static.py` (`find_switch_update`) with `indexed: bool = False`: on SMP, accept either (a) a unique indexed store `str rt, [rn, rm, lsl #2]` through a proven `&pxCurrentTCBs` base (inlined under `-O2`/`-Os`), or (b) a unique `bl prvSelectHighestPriorityTask` call inside `vTaskSwitchContext` (out-of-line under `-Og`/`-O0`) as the partition barrier between pre-update and post-update PCs; if neither is uniquely proven, `switch_update = None` cleanly delegates to `resolve_arm_switch_runtime_stage` (`switch-runtime-pending`).
  - Extend `current_tcb_address(core_id: int | None = None)` in `src/freertos/backtrace/unwind_context.py` so SMP builds read `pxCurrentTCBs[core_id]` (defaulting `core_id` to `ctx.current_core` / GDB selected core `0`), and pass `core_id` to `resolve_arm_irq_stack_bounds_detail()`.
- **Rationale**: Matches empirical `V11.3.1` disassembly across `-O0`..`-Ofast` without guessing offsets, while keeping single-core `arm-cm33`/`arm-cm33-fpu` unchanged.
- **Alternatives considered**:
  - *Reading `configCORE_ID_REGISTER` from target memory to discover selected core*: Rejected when GDB's selected thread/core is already known or `current_tasks()` maps `pxCurrentTCBs[core]`, though optional cross-check against `*(uint8_t *)core_id_reg` on target memory is read-only and safe if `core_id_reg` is verified from the pool.

### Decision 4: `arm-cm33-mpu` and `arm-cm33-mpu-fpu` Port Specs & `context_in_tcb=True` Scheduler Seeding

- **Choice**:
  - Add `arm-cm33-mpu` and `arm-cm33-mpu-fpu` port specs in `arm_scheduler_switch.py`. Because `program_mpu` / `program_mpu_first_task` repeats the 4-region block once (`configTOTAL_MPU_REGIONS == 8`) or three times (`configTOTAL_MPU_REGIONS == 16`), parameterize the expected MPU-programming sequence by region count (`8` vs `16`, selected deterministically from the instruction stream length/pattern, failing closed on any other count).
  - Model MPU `PendSV_Handler` stages explicitly to account for `ldmia r2, {r4-r11}` clobbering live CPU `r4-r11`:
    1. `pendsv-entry` .. before `ldmia r2, {r4-r11}` (`save_general_regs` step 2): `owner="old"`, `seed="live-frame"` (live `r4-r11` and `PSP` hardware frame are intact).
    2. `ldmia r2, {r4-r11}` .. before `str r1, [r0]` (`save_special_regs` writeback): `owner="old"`, `seed="saved-tcb-partial"` — live `r4-r11` are clobbered, while `ulContext[]` already contains saved `r4-r11` (at `r1 - 32` or `task_top + (132 if extended else 0)`!) and `PSP` still holds the live hardware frame!
    3. `select_next_task` (`str r1, [r0]` complete) .. `vTaskSwitchContext` .. `program_mpu` .. `restore_context` .. `restore_context_done` (before `str r1, [r0]`): `owner="old"` (pre-switch) or `"new"` (post-switch), `seed="saved-tcb"` — `pxCurrentTCB->pxTopOfStack` points to end of `ulContext[]`, decoded via `decode_cm33_saved_context(..., context_low=ctx_low, context_high=ctx_high)`.
    4. `bx lr` (after `restore_context_done`'s `str r1, [r0]` resets `pxTopOfStack = &ulContext[0]`): `owner="new"`, `seed="live-frame-new"` — `PSP`, `PSPLIM`, `CONTROL`, `LR`, and `r4-r11` are fully restored for the incoming task.
  - Model MPU `vRestoreContextOfFirstTask` symmetrically:
    1. `program_mpu_first_task` .. `restore_context_done_first_task` (before `str r1, [r0]`): `owner="new"`, `seed="first-start-saved"` (negative-offset `ARMV8M_MAINLINE_MPU_INTEGER` in `ulContext[]`, validated against `context_low..context_high` and ELF entry symbol -> `source="unstarted"`, `root_reason="task-entry"`).
    2. `mov r0, #0` .. `bx lr` (after `str r1, [r0]`): `owner="new"`, `seed="first-start-live"` (`PSP` has the initial hardware frame copied onto it, `r4-r11` hold `0x04040404..0x11111111`, `PSPLIM` & `CONTROL` loaded).
  - Extend `scheduler_seed.py` (`build_stage_seed`, `_saved_seed`, `_frame_restored_sp`) and `switch_runtime.py` (`resolve_arm_switch_runtime_stage`) to accept `context_low: int | None`, `context_high: int | None`, and handle `context.context_in_tcb=True` (`sp_slot_offset=-16`, `sp_slot_bias=32|104`, `EXC_RETURN` at `top - 4`, `PSPLIM` at `top - 12`).
- **Rationale**: Accurately reflects FreeRTOS `portasm.c` register and `pxTopOfStack` lifetimes at every single instruction boundary, preventing false register corruption during the `ldmia r2, {r4-r11}` window.
- **Alternatives considered**:
  - *Refusing the save-copy window (`ldmia r2, {r4-r11}` .. `str r1, [r0]`)*: Rejected because `ulContext[]` + `PSP` provide exact, deterministic, non-heuristic evidence for every single register across the entire save sequence.

### Decision 5: MPU v2 `xSystemCallStackInfo` Dual-Segment Modeling and Syscall-Exit Bridging

- **Choice**:
  - Extend `src/freertos/layout.py` (`struct tskTaskControlBlock` when `cfg.mpu_context` is True) to declare DWARF paths for:
    - `mpu_task_flags`: `("xMPUSettings", "ulTaskFlags")`
    - `syscall_stack_buffer`: `("xMPUSettings", "xSystemCallStackInfo", "ulSystemCallStackBuffer")`
    - `syscall_stack_top`: `("xMPUSettings", "xSystemCallStackInfo", "pulSystemCallStack")`
    - `syscall_stack_limit`: `("xMPUSettings", "xSystemCallStackInfo", "pulSystemCallStackLimit")`
    - `syscall_task_stack`: `("xMPUSettings", "xSystemCallStackInfo", "pulTaskStack")`
    - `syscall_entry_lr`: `("xMPUSettings", "xSystemCallStackInfo", "ulLinkRegisterAtSystemCallEntry")`
    - `syscall_entry_psplim`: `("xMPUSettings", "xSystemCallStackInfo", "ulStackLimitRegisterAtSystemCallEntry")`
  - Add a pure dataclass `MpuSyscallContext` in `src/freertos/backtrace/unwind.py` (or `navigation.py` helper returning raw integers) holding `(syscall_low, syscall_high, pul_task_stack, entry_lr, entry_psplim, has_padding)`.
  - When `pul_task_stack != 0`:
    1. Build two disjoint process `StackSegment`s: `task` (`[task_low, task_high]`) and `task-syscall` (`[syscall_low, syscall_high]`).
    2. When a live or saved seed's `SP` (or handler-mode `process_sp`) falls in `[syscall_low, syscall_high]`, validate `SP` and `PSPLIM` against `[syscall_low, syscall_high]` (NOT `[task_low, task_high]`), and separately validate `entry_psplim` against `[task_low, restored_task_sp]` where `restored_task_sp = pul_task_stack + (4 if has_padding else 0)`.
    3. Compose an adapter-level `exception_detector` + `exception_hook` wrapper in `src/freertos/backtrace/unwind_context.py` around `ArmMExceptionHook` (or standalone in thread/saved mode): when `current_segment.ident == "task-syscall"` and `(raw_pc & ~1) == (vRequestSystemCallExit & ~1)`:
       - Verify `restored_task_sp` in `[task_low, task_high]`, `armv8m_psplim_valid(entry_psplim, stack_low=task_low, sp=restored_task_sp)`, and `elf.is_code(entry_lr & ~1)`.
       - Emit `ExceptionTransitionResult(segment=task_segment, pc=entry_lr & ~1, sp=restored_task_sp, registers={**regs, 13: restored_task_sp, 14: entry_lr, 15: entry_lr & ~1}, method="exception", source="syscall-exit", value=raw_pc, bytes_read=0, evidence=...)`.
- **Rationale**: Reuses `core.backtrace.unwind.unwind_chain`'s existing multi-segment transition engine cleanly without leaking any FreeRTOS concept into `src/core/`. Handles saved, live, IRQ-during-syscall, and fault-during-syscall uniformly!
- **Alternatives considered**:
  - *Adding a FreeRTOS syscall-specific hook inside `src/core/backtrace/unwind_arm.py`*: Rejected because it violates the strict layering rule (`src/core/` contains zero RTOS-specific names or behavior).
  - *Only relaxing `PSPLIM` without bridging past `vRequestSystemCallExit`*: Rejected because unwinding would stop prematurely at `vRequestSystemCallExit` (`svc 104`) and miss the entire unprivileged task call stack.

### Decision 6: Board Fixtures (`mps2-an521` & `mps2-an505`)

- **Choice**:
  - **`mps2-an521`**:
    - `linker.ld`: reserve top 16 KiB of RAM as `.irq_stack` exporting `__gdr_irq_stack_low` / `__gdr_irq_stack_top` (`== _estack`) with overlap assertions against `.bss` and `.heap` (matching `mps2-an505/linker.ld`).
    - `cpu1_start.c`: export `__gdr_irq_stack_low_cpu1` (start of `.bss.gdr_cpu1_stack`) and `__gdr_irq_stack_top_cpu1` (alias of `gdr_cpu1_stack_top`).
    - `startup.s`: wire IRQ 3 -> `Timer0_Handler` and IRQ 4 -> `Timer1_Handler` (with weak aliases to `Default_Handler`) so SSE-200 Secure APB Timer0 (`0x50000000`) and Timer1 (`0x50001000`) match `mps2-an505`.
    - Add `irq.c`, `sched.c`, `fault.c` under `ci/fixture/freertos/profiles/board/mps2-an521/`:
      - On `smp` / `smp-fpu`: pin `gdr_irq`, `gdr_fault`, and `gdr_sched*` tasks to core `0` (`0x1U`) so all live IRQ/fault/scheduler breakpoints fire deterministically on GDB's selected core `0`; read `pxCurrentTCBs[0]` instead of `pxCurrentTCB` in `gdr_sched_timer0_begin`.
      - On `mpu` (and `mps2-an505` `mpu-fpu`): NEVER overwrite FreeRTOS's static kernel MPU regions `0..3` in `fault.c`! Create an unprivileged task (`gdr_mpu_unpriv`, via `xTaskCreateRestricted` / `xTaskCreateRestrictedStatic` with an aligned stack + read-only region) that:
        1. Calls `vTaskDelay` / `ulTaskNotifyTake` (triggers `MPU_*` `SVC` -> runs on `ulSystemCallStackBuffer` with `pulTaskStack != NULL` to falsify saved, live, and IRQ-during-syscall bridging!).
        2. On `gdr_fault_gate`, executes `UNDEFINSTR`, precise `BusFault`, and a store to a read-only/privileged address raising genuine FreeRTOS-native PMSAv8 `MemManage` `DACCVIOL + MMARVALID`.
  - **`mps2-an505` `mpu-fpu`**: link `irq.c`, `sched.c`, `fault.c` (using the same `configENABLE_MPU == 1` guards for privileged/unprivileged tasks and kernel-MPU-safe fault setup) so `mpu-fpu` also verifies lazy-FPU IRQs, faults, scheduler stages, and syscall bridging with extended FPU frames!
- **Rationale**: Preserves FreeRTOS's PMSAv8 memory model and SSE-200 hardware constraints (CPU0 FPU absence on `mps2-an521`) while falsifying every single new branch on real QEMU targets.

## Matrix Reconciliation Against Concrete Modules

| Matrix Cell | Owning Modules | Live Verification Lane |
| --- | --- | --- |
| Core per-core MSP bounds | `src/core/backtrace/unwind_arm.py` (`resolve_arm_irq_stack_bounds_detail`) | `mps2-an521` `smp` (CPU0) + unit tests (CPU0/CPU1/missing) |
| Core Thumb-2 `dmb` + non-wb `vldmia` | `src/core/insn_thumb.py` (`decode_thumb`) | `test_insn_arm.py` + `test_oracle_decoders.py` (Capstone) + live `mpu`/`mpu-fpu` |
| Armv8-M SMP IRQ / Fault cross-stack | `src/core/backtrace/unwind_arm.py`, `src/freertos/backtrace/unwind_context.py` | `freertos/mps2-an521/11.3.1/{smp,smp-fpu}` |
| Armv8-M SMP Scheduler + First-Start | `src/freertos/backtrace/{arm_scheduler_switch.py,arm_switch_static.py,scheduler_seed.py,switch_runtime.py,unwind_context.py}` | `freertos/mps2-an521/11.3.1/{smp,smp-fpu}` |
| Armv8-M MPU v2 Scheduler + First-Start (`context_in_tcb=True`) | `src/freertos/backtrace/{arm_scheduler_switch.py,scheduler_seed.py,switch_runtime.py,unwind.py,unwind_context.py}` | `freertos/mps2-an521/11.3.1/mpu`, `freertos/mps2-an505/11.3.1/mpu-fpu` |
| Armv8-M MPU v2 Syscall Stack Segment & Bridge + IRQ / Fault | `src/freertos/{layout.py,navigation.py}`, `src/freertos/backtrace/{unwind.py,unwind_context.py,unwind_gdb.py}` | `freertos/mps2-an521/11.3.1/mpu`, `freertos/mps2-an505/11.3.1/mpu-fpu` |
| Non-selected SMP core (`smp-no-context`) | `src/freertos/backtrace/unwind_context.py` (`_resolve_live_seed`) | `freertos/mps2-an521/11.3.1/{smp,smp-fpu}` |
| Excluded cells (combined SMP+MPU, MPU v1, TZ, MVE/PACBTI, M23) | `src/freertos/stack_frame_profile.py` (`_select_arm_context`, `_arm_configuration_evidence`) | Unit negative tests (`test_backtrace.py`, `test_scheduler_switch_ports.py`) |

## Risks / Trade-offs

- **[Risk] `arm_scheduler_switch.py` / `scheduler_seed.py` module length approaching 1,500-line repo limit** (currently `arm_scheduler_switch.py` = 1,159 lines, `scheduler_seed.py` = 1,436 lines) → **Mitigation**: Extract port-spec tables (`arm_scheduler_specs.py` or factored helper builders for CM33 SMP/MPU) and keep `scheduler_seed.py` <= 1,500 lines by splitting Arm vs RISC-V seed helpers if adding `context_in_tcb` pushes it past 1,450 lines; update `docs/dev/architecture.md` and `tests/coverage_mutation_tiers.json` if any new module is introduced.
- **[Risk] `configTOTAL_HEAP_SIZE` and `configPROTECTED_KERNEL_OBJECT_POOL_SIZE` pressure on `mpu` / `mpu-fpu`** when adding `gdr_irq`, `gdr_fault`, `gdr_sched*`, and `gdr_mpu_unpriv` tasks → **Mitigation**: Bump `configTOTAL_HEAP_SIZE` (e.g. `64 * 1024`) and `configPROTECTED_KERNEL_OBJECT_POOL_SIZE` (e.g. `64`) in `config/mpu/FreeRTOSConfig.h` and `config/mpu-fpu/FreeRTOSConfig.h` (both boards have 2 MiB RAM, leaving ample headroom and empty pool slots for existing discovery assertions).
- **[Risk] MPU `gdr_mpu_boot_priming` vs `gdr_sched_first` priority ordering** (`gdr_mpu_boot_priming` runs at prio 5, same as `gdr_sched_first`) → **Mitigation**: Keep `gdr_mpu_boot_priming` at prio `configMAX_PRIORITIES - 1` or create `gdr_sched_first` at prio 5 while checking `gdr_sched_first` / `gdr_mpu_boot_priming` as the expected first task cleanly on MPU lanes; keep `configMAX_PRIORITIES` sufficient (e.g. `7` if needed).
- **[Risk] GCC optimization (`-O2`/`-Os`) inlining `prvSelectHighestPriorityTask` or reordering MPU `vTaskSwitchContext`** → **Mitigation**: Support both static barrier detection (`bl prvSelectHighestPriorityTask` or unique indexed `pxCurrentTCBs` store) and runtime fallback (`resolve_arm_switch_runtime_stage` with `pxCurrentTCBs[selected_core]` and `context_in_tcb`), and verify on `-Os` / `-O2` in addition to `-Og`.
- **[Risk] Tier 1 100% branch coverage and >=95% mutation kill rate** on `insn_thumb.py`, `unwind.py`, `arm_scheduler_switch.py`, `arm_switch_static.py`, `scheduler_seed.py`, and `switch_runtime.py` → **Mitigation**: Write targeted unit and mutation-killing tests alongside each sub-stage and run `ci/checks/coverage_gate.py` + `python3 ci/test.py mutation --changed` before finishing.
