# Proposal

## Why

[`docs/dev/backtrace.md`](../../docs/dev/backtrace.md) currently recommends `-O0` and `-Og` firmware builds, yet GDR's ISA profile selection, scheduler-transition verification, and metadata unwinder couple compiler-sensitive C codegen into ABI verification gates and reject valid FPU/RISC-V callee-saved unwind metadata. Specifically:

1. **Layer 0 (`stack_frame_profile.py`) couples C disassembly into the global gate**: RT-Thread Arm profile selection disassembles the C function `rt_hw_stack_init` (`cpuport.c`) with `-O0`-specific register and instruction assertions (`rn == 3`, `orn`, `subs #80`/`#68`, rejecting any instruction decoded as `other`), causing `-Og` builds to fail `select_context()` (`unrecognizable-stack-frame-layout`) and break both `saved-PC` and every task backtrace. FreeRTOS Arm CM33 FPU selection depends on the inlinable `static` C helper `prvSetupFPU`, and RISC-V assembly parsers fail under default `gp`-relative (`x3`) linker relaxation (`-mrelax`).
2. **Layer 1 (`*_scheduler_switch.py`) couples C `vTaskSwitchContext` disassembly into the entire FreeRTOS scheduler profile**: when FreeRTOS builds at `-O0` (stack spills, wider instruction mix, or `>512` instructions) or higher optimization levels (`-Os`/`-O2`/`-Ofast`/`-msave-restore`), `_find_switch_update` / `_verify_vtask_switch` fails and discards the entire `SchedulerProfile` — breaking pure-assembly `PendSV_Handler`, `SVC_Handler`, `xPortStartFirstTask`, and `freertos_risc_v_trap_handler` stages as well.
3. **Layer 2 (`core/backtrace/unwind*.py`, `core/elf.py`) rejects valid architectural unwind metadata**: `_unwind_cfi` rejects Arm VFP (`64..95`, `256..287`) and RISC-V FP (`32..63`) callee-saved register rules (`cfi-register-unsupported`), `unwind_ehabi` rejects Arm VFP pop opcodes (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`), `RISCV_CONVENTION.live_registers` omits `t0..t6` and `a0..a7` (blocking `return_column = 5` / `t0` and caller-saved CFI rules), and `unwind_chain` masks explicit `ehabi-*` stop reasons behind `cfi-no-fde` and restricts per-PC CFI override over EHABI to `ehabi_sp != sp`.

Decoupling Layer 0, Layer 1, and Layer 2 establishes a clean compiler-independent contract before building the `unwind-fuzzing` differential verification tier for `-Os`/`-O2`/`-Ofast`.

## What Changes

- **Layer 0 (Saved-Context Profile Selection)**:
  - Restrict `rtthread/stack_frame_profile.py` and `freertos/stack_frame_profile.py` to ELF CPU/ABI attributes, kernel configuration evidence, and pure-assembly / naked ABI boundaries (`PendSV_Handler`, `rt_hw_context_switch`, `rt_hw_context_switch_exit`, `freertos_risc_v_trap_handler`, `xPortStartFirstTask`, RISC-V `pxPortInitialiseStack`).
  - Remove C disassembly of `rt_hw_stack_init` in `rtthread/stack_frame_profile.py` (retaining symbol-presence validation) and allow sized `STT_FUNC` bounds when assembly symbols are non-adjacent.
  - Remove fatal reliance on `static` C symbol `prvSetupFPU` in `freertos/stack_frame_profile.py` by proving Armv8-M Mainline FPU and CM4F ports from compiled `PendSV_Handler` VFP stacking (`vstmdb`/`vldmia`), `configENABLE_FPU`, and port symbols.
  - Add `__global_pointer$` (`gp`/`x3`) constant-address seeding in `core/insn_riscv.py` so RISC-V assembly analysis tolerates default `-mrelax` linker relaxation.
- **Layer 1 (Scheduler-Transition Classification — Split Layer 1A Assembly / Layer 1B Compiled-C)**:
  - **BREAKING (internal profile contract)**: Decouple FreeRTOS `SchedulerProfile` / `RiscvSchedulerProfile` assembly verification (Layer 1A: `PendSV_Handler`, `SVC_Handler`, `prvPortStartFirstTask`/`vStartFirstTask`/`vRestoreContextOfFirstTask`, `xPortStartFirstTask`, `freertos_risc_v_trap_handler`) from compiled-C `vTaskSwitchContext` static store proving (Layer 1B). Static `vTaskSwitchContext` store offsets become optional hints (`int | None`) rather than a fatal gate on `build_profile()` / `build_riscv_profile()`.
  - Add runtime-evidence-first stage classification inside `vTaskSwitchContext` (Arm: handler MSP return proof + `current_tcb->pxTopOfStack` vs. live `PSP` frame alignment; RISC-V: M-mode trap CSRs + `current_tcb->pxTopOfStack` vs. `expected_epc` matching) so `switch-before-update` and `switch-after-update` work across `-O0` and `-Og` without depending on C instruction dataflow, failing closed with `scheduler-stage-ambiguous:vTaskSwitchContext` when runtime evidence is contradictory or ambiguous.
  - Allow RT-Thread `rtthread/backtrace/arm_scheduler_switch.py` to resolve assembly spans from sized `STT_FUNC` symbols when functions are not strictly adjacent.
- **Layer 2 (Pure Metadata-Driven Frame Unwind Engine)**:
  - Implement Arm EHABI VFP VSP-advance opcodes (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`) with strict bounds/truncation validation in `core/backtrace/unwind_ehabi.py`.
  - Allow architectural FP/VFP target registers (`Arm`: `64..95`, `256..287`; `RISC-V`: `32..63`) in `_unwind_cfi` (`core/backtrace/unwind.py`) as ignored non-core callee-save rules while keeping unknown register numbers (`99`, `128`, negative) and non-core CFA/return/source registers fail-closed (`cfi-register-unsupported`, `cfi-cfa-register-unsupported`, `cfi-return-register-unsupported`).
  - Expand `RISCV_CONVENTION.live_registers` (`core/elf.py`) to capture all 31 non-zero integer GPRs (`x1..x31`), unlocking `t0` (`x5`) return-column CFI (`-msave-restore`) and caller-saved register CFI rules.
  - Preserve explicit `ehabi-*` stop reasons when DWARF CFI reports `cfi-no-fde`, and allow per-PC DWARF CFI to override post-prologue EHABI whenever both resolve and disagree on `(sp, pc)`.
  - Support compiler-suffixed static sentinel resolution (`.lto_priv.*` / `.constprop.*` / `.isra.*`) for auxiliary exit sentinels (`prvTaskExitError`) when unambiguous.
- **Verification & Documentation**:
  - Update unit tests across `tests/unit/core/`, `tests/unit/freertos/`, and `tests/unit/rtthread/` for the decoupled Layer 0/1/2 contracts.
  - Validate real `-O0` and `-Og` cross-compiled firmware (RT-Thread Arm at `-Og` and FreeRTOS Arm/RISC-V at `-O0`, including FPU callee-saved `d8-d15` spills) via QEMU/GDB closed-loop verification.
  - Update HEAD reference docs (`docs/dev/backtrace.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/rtthread.md`, `docs/dev/boundaries/freertos.md`, `docs/dev/decisions.md`).

## Scope, Non-Goals, and Coverage Matrix

### In Scope

- Cross-adapter Layer 0 (`stack_frame_profile.py`, `stackpc.py`, `core/stack_frame_parser.py`, `core/insn_riscv.py`), Layer 1 (`<rtos>/backtrace/{arm,riscv}_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`, `unwind_gdb.py`), and Layer 2 (`core/backtrace/unwind.py`, `unwind_ehabi.py`, `unwind_riscv.py`, `core/elf.py`).
- Full `-O0` and `-Og` compatibility across supported RT-Thread and FreeRTOS ISAs, plus foundational Layer 2 readiness (VFP unwind metadata, RISC-V full GPR live seeds, per-PC CFI override) required by downstream `-Os`/`-O2`/`-Ofast` fuzzing.

### Non-Goals

- Does **not** introduce raw stack scanning or heuristic return-address guessing; fail-closed guarantees remain mandatory.
- Does **not** open new RTOS ports, Armv8-M Baseline (`Cortex-M23`), TrustZone dual-world, RISC-V FPU saved-context frames (`portASM.S` FP extensions), RISC-V vendor IRQ controllers, or Armv7-A IRQ/fault cross-stack unwinding.
- Does **not** guarantee full `-flto` scheduler-transition support when LTO erases or inlines assembly/naked port symbols; `-flto` remains documented as best-effort for metadata frames and fail-closed on erased scheduler symbols.
- Does **not** implement the `ci/fuzz/` differential fuzzing harness itself (tracked separately in `openspec/changes/unwind-fuzzing/`).

### ISA × Execution-Context × RTOS Coverage Matrix (`-O0` and `-Og`)

| ISA | RTOS | Saved task & `saved-PC` (Layer 0 + Layer 2) | Live task & VFP/FP callee-saves (Layer 2) | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition window (Layer 1) |
| --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`Cortex-M0`) | RT-Thread | Supported (`-O0`, `-Og`) | Supported (`-O0`, `-Og`, soft-float) | Supported | Excluded (ISA architectural limit: M0 lacks `CFSR`/`HFSR`) | Supported (`-O0`, `-Og`) |
| Armv6-M (`Cortex-M0`) | FreeRTOS | Supported (`-O0`, `-Og`) | Supported (`-O0`, `-Og`, soft-float) | Supported | Excluded (ISA architectural limit: M0 lacks `CFSR`/`HFSR`, `fault-frame-imprecise`) | Supported (`-O0`, `-Og`, Layer 1A + Layer 1B runtime `vTaskSwitchContext`) |
| Armv7-M (`Cortex-M3`) | RT-Thread | Supported (`-O0`, `-Og`) | Supported (`-O0`, `-Og`, soft-float) | Supported | Supported (precise `CFSR`/`HFSR` + trampoline) | Supported (`-O0`, `-Og`) |
| Armv7-M (`Cortex-M3`) | FreeRTOS | Supported (`-O0`, `-Og`) | Supported (`-O0`, `-Og`, soft-float) | Supported | Supported (precise `CFSR`/`HFSR`) | Supported (`-O0`, `-Og`, Layer 1A + Layer 1B runtime `vTaskSwitchContext`) |
| Armv7E-M (`Cortex-M4`/`M4F`) | RT-Thread | Supported (`-O0`, `-Og`, `soft`/`softfp`/`fpu`) | Supported (`-O0`, `-Og`, including VFP `d8-d15` EHABI/CFI) | Supported | Supported | Supported (`-O0`, `-Og`) |
| Armv7E-M (`Cortex-M4`/`M4F`) | FreeRTOS | Supported (`-O0`, `-Og`, `soft`/`softfp`/`fpu`) | Supported (`-O0`, `-Og`, including VFP `d8-d15` EHABI/CFI) | Supported | Supported | Supported (`-O0`, `-Og`, Layer 1A + Layer 1B runtime `vTaskSwitchContext`) |
| Armv8-M Mainline (`Cortex-M33`) | RT-Thread | Supported (`-O0`, `-Og`, single-Secure `tz=0`, int/`fpu`) | Supported (`-O0`, `-Og`, including VFP `d8-d15` EHABI/CFI) | Supported | Supported (`DACCVIOL` Excluded (Board/Fixture limit: AN505 QEMU)) | Supported (`-O0`, `-Og`) |
| Armv8-M Mainline (`Cortex-M33`) | FreeRTOS | Supported (`-O0`, `-Og`, NTZ int/`fpu`, `smp`, `mpu`) | Supported (`-O0`, `-Og`, including VFP `d8-d15` EHABI/CFI; other SMP core Excluded (ISA architectural limit: no cross-core register bank)) | Supported (NTZ); Deferred (SMP/MPU handler cross-stack) | Supported (NTZ; `DACCVIOL` Excluded (Board/Fixture limit: AN505 QEMU)); Deferred (SMP/MPU) | Supported (`-O0`, `-Og`, NTZ Layer 1A + Layer 1B); Deferred (SMP/MPU) |
| Armv8-M Baseline (`Cortex-M23`) | RT-Thread & FreeRTOS | Excluded (Board/Fixture limit: no QEMU Cortex-M23 model) | Excluded (Board/Fixture limit: no QEMU Cortex-M23 model) | Excluded (Board/Fixture limit) | Excluded (Board/Fixture limit) | Excluded (Board/Fixture limit) |
| Armv7-A (`Cortex-A9`) | RT-Thread | Supported (`-O0`, `-Og`, `4.x` LWP; `3.1.x` `stackpc` only) | Supported (`-O0`, `-Og`, integer EHABI/CFI, no FP fallback) | Deferred | Deferred | Deferred |
| Armv7-A (`Cortex-A9`) | FreeRTOS | Deferred (no FreeRTOS Armv7-A port fixture) | Deferred | Deferred | Deferred | Deferred |
| RV32 (`ilp32`) | RT-Thread | Supported (`-O0`, `-Og`, `-mrelax` safe) | Supported (`-O0`, `-Og`, full 31 GPR live seed) | Supported (E310 `deferred-mepc`, nest `<=1`) | Deferred (non-`ecall` sync fault) | Supported (`-O0`, `-Og`) |
| RV32 (`ilp32`) | FreeRTOS | Supported (`-O0`, `-Og`, `-mrelax` safe) | Supported (`-O0`, `-Og`, full 31 GPR live seed) | Supported (M-mode direct `mtvec`) | Deferred (non-`ecall` sync fault) | Supported (`-O0`, `-Og`, Layer 1A + Layer 1B runtime `vTaskSwitchContext`) |
| RV64 (`lp64`) | RT-Thread | Supported (`-O0`, `-Og`, `-mrelax` safe) | Supported (`-O0`, `-Og`, full 31 GPR live seed) | Supported (`stacked-epc`) | Deferred | Supported (`-O0`, `-Og`) |
| RV64 (`lp64`) | FreeRTOS | Supported (`-O0`, `-Og`, `-mrelax` safe) | Supported (`-O0`, `-Og`, full 31 GPR live seed) | Supported (M-mode direct `mtvec`) | Deferred (non-`ecall` sync fault) | Supported (`-O0`, `-Og`, Layer 1A + Layer 1B runtime `vTaskSwitchContext`) |
| RV32 / RV64 FPU (`rv32ifd`/`rv64gc` FP saved frames) | RT-Thread & FreeRTOS | Deferred (saved task FP context slots unverified) | Supported for C CFI `f0..f31` callee-save skip on integer tasks; Deferred for FP saved-context ports | Deferred | Deferred | Deferred |

## Capabilities

### New Capabilities

- `backtrace-profile-layers`: Decoupled Layer 0 (assembly/attribute saved-context profile selection), Layer 1 (assembly transition profile + runtime-evidence-first compiled-C scheduler classification), and Layer 2 (VFP-tolerant EHABI/CFI, full RISC-V live GPR capture, and per-PC CFI override) contracts across RT-Thread, FreeRTOS, and `core/backtrace/`.

### Modified Capabilities

<!-- None: openspec/specs/ stays empty per openspec/config.yaml. -->

## Impact

- **Core modules**: `core/elf.py`, `core/insn_riscv.py`, `core/backtrace/unwind.py`, `core/backtrace/unwind_ehabi.py`, `core/backtrace/unwind_riscv.py`.
- **RT-Thread adapter**: `rtthread/stack_frame_profile.py`, `rtthread/backtrace/arm_scheduler_switch.py`, `rtthread/backtrace/unwind_gdb.py`.
- **FreeRTOS adapter**: `freertos/stack_frame_profile.py`, `freertos/backtrace/arm_scheduler_switch.py`, `freertos/backtrace/riscv_scheduler_switch.py`, `freertos/backtrace/scheduler_seed.py`, `freertos/backtrace/unwind_context.py`, `freertos/backtrace/unwind_gdb.py`.
- **Tests & Docs**: `tests/unit/core/`, `tests/unit/rtthread/`, `tests/unit/freertos/`, `docs/dev/backtrace.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/{rtthread,freertos}.md`, `docs/dev/decisions.md`.
- **Downstream change**: After landing this change, `openspec/changes/unwind-fuzzing/` will be updated via `opsx update` to reflect VFP EHABI/CFI support, full RISC-V `t0` live seeds, and decoupled Layer 0/1/2 boundaries.
