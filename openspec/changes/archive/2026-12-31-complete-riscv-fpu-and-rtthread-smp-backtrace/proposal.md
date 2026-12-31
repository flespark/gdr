# Proposal

## Why

GDR already unwinds integer-only RISC-V (`RV32`/`RV64`) saved, live, unstarted, M-mode trap, precise synchronous fault, and scheduler-transition stops on both FreeRTOS (`10.3.x–11.3.x`) and RT-Thread (`4.0.4–4.1.1`), but refuses RISC-V floating-point saved contexts (FreeRTOS `V11.3.1` `configENABLE_FPU == 1` and RT-Thread `ARCH_RISCV_FPU`) as well as RT-Thread RISC-V `RT_USING_SMP` (`rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, `rt_hw_context_switch_interrupt`) and `rt_signal_check` exit paths. Closing these gaps brings GDR's RISC-V backtrace coverage to parity with its ARM M-profile FPU and SMP lanes while keeping halted-target non-intrusion, strict `src/core/` RTOS neutrality, and fail-closed verification intact.

## What Changes

- **Core RISC-V FP load/store instruction decoding (RTOS-agnostic)**:
  - Extend `core.insn_riscv.riscv_code_decoder()` to decode 32-bit `flw`/`fld`/`fsw`/`fsd` (`LOAD-FP`/`STORE-FP`) and 16-bit compressed `c.flw`/`c.fld`/`c.fsw`/`c.fsd`/`c.flwsp`/`c.fldsp`/`c.fswsp`/`c.fsdsp` (preserving exact RV32 vs. RV64 Quadrant 0/2 encoding disambiguation and `f0` validity for `c.flwsp`/`c.fldsp`), keep `riscv_written_register()` returning `None` for FP transfers so GPR clobber tracking stays intact, and add pure `riscv_fp_frame_accesses()` / dual-`addi sp` frame helpers.
  - Extend Capstone differential oracle tests in `tests/unit/core/test_oracle_decoders.py` and unit decoder tests in `tests/unit/core/test_insn_riscv.py` across RV32 and RV64.
- **Core RISC-V conditional trap-frame layout support (RTOS-agnostic)**:
  - Extend `core.backtrace.unwind_riscv.RiscvTrapFrameLayout` with an optional `fpu_layout: RiscvTrapFrameLayout | None = None` and `MSTATUS_FS_*` constants (`0x6000` mask / `0x6000` dirty) so `riscv_trap_transition_factory()` can switch cleanly between a basic integer trap frame and an `mstatus.FS == Dirty` extended trap frame without introducing RTOS-specific logic in `src/core/`.
- **FreeRTOS RISC-V `configENABLE_FPU == 1` saved context, trap, and scheduler support (`V11.3.1`)**:
  - Extend `freertos.stack_frame_profile` (`_derive_prologue_slots`, `_analyze_trap_restore`, `_riscv_verify_switch_parts`, `_select_riscv_context`, `analyze_riscv_trap_profile`) to verify `portContext.h`'s conditional `mstatus.FS == Dirty` FPU save/restore block (`portFPU_CONTEXT_SIZE = 33 * F`, `f0..f31` + `fcsr` at `2*W + i*F`, dual `addi sp` offsets, and `pxPortInitialiseStack`'s `MSTATUS_FS_CLEAN` mask), failing closed on `configENABLE_VPU == 1` or overlapping `F < W` (`rv64if` / `lp64f`) layouts.
  - Expose dual `SavedStackContext` profiles (`basic` integer + `alt_context` FPU-dirty) in `freertos.backtrace.unwind` (`decode_riscv_saved_context`), guard `freertos.stackpc.saved_pc_layout_for_task` against reading Arm `EXC_RETURN` on RISC-V `alt_context`, and extend `freertos.backtrace.{riscv_scheduler_switch,scheduler_seed_riscv,switch_runtime,unwind_context}` to resolve every prologue, FPU-save, FPU-restore, and `vTaskSwitchContext` stage accurately for both clean (`FS != Dirty`) and dirty (`FS == Dirty`) tasks.
  - Add FreeRTOS QEMU FPU fixtures (`qemu-virt-rv32` `11.3.1` `rv32-fpu` with `rv32imafdc_zicsr`/`ilp32d` or `rv32imafc_zicsr`/`ilp32f` and `qemu-virt-rv64` `11.3.1` `rv64-fpu` with `rv64imafdc_zicsr`/`lp64d`) exercising both FPU-dirty and FPU-clean tasks across saved, live, unstarted, M-mode IRQ, precise fault, and scheduler stops.
- **RT-Thread RISC-V `ARCH_RISCV_FPU` saved context, trap, and scheduler support**:
  - Extend `rtthread.stack_frame_profile` (`_select_riscv_context`, `_riscv_verify_context_switch`, `analyze_riscv_trap_profile`) and `rtthread.backtrace.unwind` (`RISCV32_FPU_S`, `RISCV32_FPU_D`, `RISCV64_FPU_S`, `RISCV64_FPU_D`) to verify unconditional two-segment FPU stacking (`-32 * FREGBYTES` + `FSTORE f0..f31`, then `-32 * REGBYTES` + integer GPRs; restore pops `32 * REGBYTES`, then `FLOAD f0..f31` + `32 * FREGBYTES`), requiring identical FPU width across `rt_hw_context_switch`, `rt_hw_context_switch_exit`, and `trap_entry` (failing closed on mismatches such as `e310/interrupt_gcc.S` lacking `ARCH_RISCV_FPU`).
  - Extend `rtthread.backtrace.riscv_scheduler_switch` and split `src/rtthread/backtrace/scheduler_seed.py` into `rtthread.backtrace.scheduler_seed_arm` (ARM) and `rtthread.backtrace.scheduler_seed_riscv` (RISC-V) — while aligning `src/freertos/backtrace/scheduler_seed.py` to `freertos.backtrace.scheduler_seed_arm` so both adapters share symmetric `scheduler_seed_{arm,riscv}.py` naming and stay cleanly under the 1,500-line module limit — to classify `context-switch-fpu-saving`, `trap-prologue-fpu-saving`, and `restore-fpu-window` stages.
  - Add an RT-Thread `rv64` `4.1.1` `fpu` QEMU fixture overlay (`ci/fixture/rtthread/patches/rv64/4.1.1/fpu/`) enabling `ARCH_RISCV_FPU` + `ARCH_RISCV_FPU_D` (`512B` frames) and verifying live QEMU saved, live, unstarted, M-mode IRQ, precise fault, and scheduler stops.
- **RT-Thread RISC-V `RT_USING_SMP` and `rt_signal_check` (`virt64` `-smp 2`)**:
  - Extend `rtthread.backtrace.riscv_scheduler_switch`, `rtthread.backtrace.scheduler_seed_riscv`, `rtthread.navigation` (`read_irq_switch_flag`), and `rtthread.backtrace.unwind_context` to verify and classify `RT_USING_SMP` scheduler/trap paths:
    - `rt_hw_context_switch_to` / `rt_hw_context_switch` / `rt_hw_context_switch_interrupt` calling `rt_cpus_lock_status_restore` (accounting for SMP's deferred `_cpus[hart].current_thread` update inside `rt_cpus_lock_status_restore` rather than prior to switch entry),
    - `trap_entry` restoring thread `sp` (`mv sp, s0; mv a0, s0`) and calling `rt_scheduler_do_irq_switch` followed by `tail rt_hw_context_switch_exit`,
    - Per-hart interrupt stack bounds resolved from `_selected_cpu_id()` (`mhartid`) and `_cpus[hart]` (`current_thread`, `irq_nest`, `irq_switch_flag`),
    - Controlled `rt_signal_check` preamble in `rt_hw_context_switch_exit` (verifying per-hart IRQ stack switch, `call rt_signal_check`, `mv sp, a0`, and validated `_signal_entry` frame injection vs. unchanged context, failing closed on invalid signal frames or unproven interior stops).
  - Add an RT-Thread `rv64` `4.1.1` `smp` QEMU `-smp 2` fixture overlay (`ci/fixture/rtthread/patches/rv64/4.1.1/smp/`) wiring secondary hart bring-up, CLINT IPI (`IRQ_M_SOFT` -> `rt_scheduler_ipi_handler`), `RT_USING_SMP` (`RT_CPUS_NR 2`), and `RT_USING_SIGNALS`, verifying live dual-core selected-core unwind, cross-core `smp-no-context` refusal, IRQ/fault cross-stack, SMP scheduler stages, and controlled `rt_signal_check` paths.
- **Documentation and CI matrix updates**:
  - Update `docs/dev/architecture.md`, `docs/dev/instruction-decoders.md`, `docs/dev/backtrace.md`, `docs/dev/backtrace/{freertos,rtthread}.md`, `docs/dev/testing.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `ci/fixture/{freertos,rtthread}/README.md`, `ci/testing/matrix.py`, `tests/support/{freertos,rtthread}_qemu_profiles.py`, and `tests/coverage_mutation_tiers.json`.

### Non-Goals

- RISC-V Vector extension (`V` / `configENABLE_VPU == 1` / `mstatus.VS`) saved contexts, which remain fail-closed (`unsupported-extension-context` / `unrecognizable-stack-frame-layout`).
- Supervisor-mode (`RISCV_S_MODE` / `sstatus` / `sepc` / `scause` / `sret`) or User-mode (`RISCV_U_MODE` / RT-Thread Smart LWP) trap and switch models.
- FreeRTOS RISC-V `rv64if` (`XLEN=64, FLEN=32`, `lp64f`) FPU contexts, where upstream `V11.3.1` `portContext.h` stores an 8-byte `fcsr` at `2*8 + 32*4 = 144` overlapping `x1` at `132 + 16 = 148`.
- FreeRTOS RISC-V `10.3.x–11.1.0` FPU contexts (upstream `portable/GCC/RISC-V/portContext.h` introduced `configENABLE_FPU` only in `V11.3.x`) and FreeRTOS RISC-V SMP (upstream `portable/GCC/RISC-V` has no SMP port).
- RT-Thread RV32 `E310` live FPU or SMP lanes (upstream `libcpu/risc-v/e310/interrupt_gcc.S` lacks both `#ifdef ARCH_RISCV_FPU` and `#ifdef RT_USING_SMP`).
- Vendor RISC-V interrupt controllers (CLIC/ECLIC/PFIC) and switching GDB inferiors to read non-selected SMP harts (other-hart running tasks always return `smp-no-context`).
- Unwinding through an arbitrary active `_signal_entry` user signal handler back across `rt_hw_context_switch_to(&parameter, tid)` into the original interrupted frame after `mret` (handled strictly as a clean thread-entry/signal-root unwind; scheduler-exit `rt_signal_check` injection and return verification are in scope).

## Capabilities

### New Capabilities

- `riscv-fpu-saved-context-and-scheduler`: Core RISC-V FP load/store instruction decoding (`flw`/`fld`/`fsw`/`fsd` and RVC compressed variants) plus FreeRTOS (`configENABLE_FPU == 1`, conditional `mstatus.FS == Dirty`) and RT-Thread (`ARCH_RISCV_FPU`, unconditional `32 * FREGBYTES` + `32 * REGBYTES`) saved-context, M-mode trap cross-stack, and scheduler-transition backtracing.
- `rtthread-riscv-smp-and-signal-scheduler`: RT-Thread RISC-V `virt64` `RT_USING_SMP` scheduler/IRQ-switch verification (`rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, `rt_hw_context_switch_interrupt`, per-hart `_cpus[hart]` state and IRQ stacks), controlled `rt_signal_check` exit-path verification, and live `-smp 2` QEMU parity.

### Modified Capabilities

- None (`openspec/specs/` stays empty per repository documentation boundary).

## ISA × Execution-Context × RTOS Scope Matrix

| ISA / Variant | Execution Context | FreeRTOS | RT-Thread | Status / Basis |
| --- | --- | --- | --- | --- |
| RV32I integer (`ilp32`) | Saved / Live / Unstarted / M-mode IRQ / Precise Fault / Scheduler | Supported (`10.3.x–11.3.1` `qemu-virt-rv32`) | Supported (`4.0.5` `e310`; nested trap Excluded: `nested-trap-epc-unproven`) | Existing live baseline; preserved unchanged |
| RV64I integer (`lp64`) | Saved / Live / Unstarted / M-mode IRQ / Precise Fault / Scheduler | Supported (`10.4.6–11.3.1` `qemu-virt-rv64`) | Supported (`4.0.4–4.1.1` `virt64` UP) | Existing live baseline; preserved unchanged |
| RV32 FPU (`ilp32f` / `ilp32d`, `F`/`D`) | Saved (clean & dirty) / Live / Unstarted / M-mode IRQ / Precise Fault / Scheduler | **Supported (this change)** (`V11.3.1` `configENABLE_FPU == 1`, live QEMU `rv32-fpu`); `V10.3.x–V11.1.0` Excluded (upstream port lacks `configENABLE_FPU`) | Unit-verified `RISCV32_FPU_S`/`D` saved/scheduler profiles; `e310` live lane Excluded (upstream `e310/interrupt_gcc.S` lacks `ARCH_RISCV_FPU`, fails closed on trap/switch width mismatch) | Primary sources: `V11.3.1/portContext.h`, `rtthread/libcpu/risc-v/{common,e310}` |
| RV64 FPU (`lp64d`, `D`) | Saved (clean & dirty) / Live / Unstarted / M-mode IRQ / Precise Fault / Scheduler | **Supported (this change)** (`V11.3.1` `configENABLE_FPU == 1`, live QEMU `rv64-fpu`); `V10.4.6–V11.1.0` Excluded (upstream port lacks `configENABLE_FPU`) | **Supported (this change)** (`4.1.1` `virt64` `fpu`, `ARCH_RISCV_FPU_D`, `512B` frame, live QEMU) | Both RTOSes verified live on QEMU `virt` |
| RV64 FPU (`lp64f`, `XLEN=64, FLEN=32`) | Saved / Trap / Scheduler | Excluded (upstream `V11.3.1` `portContext.h` bug: 8B `sd` of `fcsr` at offset `144` overlaps `x1` at offset `148`) | Unit-verified (`RISCV64_FPU_S`, `384B` frame); no upstream `virt64` `lp64f` BSP lane (Board/Fixture limit) | Fail-closed `F < W` rejection on FreeRTOS; clean disjoint layout on RT-Thread |
| RV64 SMP (`virt64`, `RT_USING_SMP`, `-smp 2`) | Selected-hart Saved / Live / Unstarted / M-mode IRQ / Precise Fault / Scheduler (`rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, `rt_hw_context_switch_interrupt`) / `rt_signal_check` exit | Excluded (upstream `portable/GCC/RISC-V` lacks SMP) | **Supported (this change)** (`4.1.1` `virt64` `smp` `-smp 2`, live QEMU; combined `SMP+FPU` unit-verified on same profile builder) | Primary sources: `rtthread/v4.1.1/libcpu/risc-v/virt64/` + `src/{cpu,scheduler,signal}.c` |
| RV64 SMP (`virt64`, `RT_USING_SMP`, `-smp 2`) | Non-selected-hart actively running thread | Excluded (upstream lacks SMP) | Excluded (halted-target contract: `smp-no-context`) | No inferior switch or remote-hart register read |
| RV32E (`ilp32e`) / RV32/RV64 VPU (`V`, `configENABLE_VPU == 1`) | Any | Excluded (ISA / extension scope: `unsupported-abi` / `unsupported-extension-context`) | Excluded (`unsupported-abi` / `unsupported-extension-context`) | `core.elf.cpu_of` and port verifiers fail closed |
| RISC-V Supervisor/User mode (`RISCV_S_MODE` / `RISCV_U_MODE` / `sret`) & Vendor IRQs (CLIC/ECLIC/PFIC) | Any | Deferred / Excluded (Board/Fixture limit: QEMU `virt` lacks vendor IRQ controllers) | Deferred / Excluded (Board/Fixture limit) | M-mode `mstatus.MPP == M` remains required |
| Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline, Armv7-A | Existing matrix cells | Supported (unchanged) | Supported (unchanged) | Zero behavioral regression |

## Impact

- **Core (RTOS-agnostic)**: `src/core/insn_riscv.py` (Tier 1: 100% stmt/branch, >=95% mutation), `src/core/backtrace/unwind_riscv.py` (Tier 2).
- **FreeRTOS adapter**: `src/freertos/stack_frame_profile.py` (Tier 1), `src/freertos/stackpc.py` (Tier 1), `src/freertos/backtrace/unwind.py` (Tier 1), `src/freertos/backtrace/riscv_scheduler_switch.py` (Tier 1), `src/freertos/backtrace/scheduler_seed_arm.py` (Tier 1, renamed from `scheduler_seed.py`), `src/freertos/backtrace/scheduler_seed_riscv.py` (Tier 1), `src/freertos/backtrace/switch_runtime.py` (Tier 1), `src/freertos/backtrace/unwind_context.py` (Tier 2).
- **RT-Thread adapter**: `src/rtthread/navigation.py` (Tier 2), `src/rtthread/stack_frame_profile.py` (Tier 1), `src/rtthread/backtrace/unwind.py` (Tier 1), `src/rtthread/backtrace/riscv_scheduler_switch.py` (Tier 1), `src/rtthread/backtrace/scheduler_seed_arm.py` (Tier 1, split from `scheduler_seed.py`) + `src/rtthread/backtrace/scheduler_seed_riscv.py` (Tier 1, split from `scheduler_seed.py`), `src/rtthread/backtrace/unwind_context.py` (Tier 2).
- **Fixtures & Tests**: `ci/fixture/freertos/{build.sh,profiles/config/{rv32-fpu,rv64-fpu}/FreeRTOSConfig.h,profiles/board/qemu-virt-rv{32,64}/startup.s,profiles/main.c}`, `ci/fixture/rtthread/patches/rv64/4.1.1/{fpu,smp}/*.patch`, `ci/testing/matrix.py`, `tests/support/{freertos,rtthread}_qemu_profiles.py`, `tests/unit/`, `tests/integration/{freertos,rtthread}/`, `tests/coverage_mutation_tiers.json`.
- **Docs**: `docs/dev/architecture.md`, `docs/dev/instruction-decoders.md`, `docs/dev/backtrace.md`, `docs/dev/backtrace/{freertos,rtthread}.md`, `docs/dev/testing.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `ci/fixture/{freertos,rtthread}/README.md`.
