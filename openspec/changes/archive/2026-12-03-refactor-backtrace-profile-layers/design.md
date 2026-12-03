# Design

## Context

See [`proposal.md`](proposal.md) for motivation and the ISA × execution-context × RTOS matrix. Currently GDR's ISA-sensitive code (~21,916 LOC across `core/insn_*.py`, `core/stack_frame_parser.py`, `core/backtrace/`, `{freertos,rtthread}/stackpc.py`, `{freertos,rtthread}/stack_frame_profile.py`, and `{freertos,rtthread}/backtrace/`) blurs three distinct responsibilities:

1. **Layer 0 (`<rtos>/stack_frame_profile.py`)**: Determines the saved-context frame layout consumed by both `stackpc.py` and `backtrace/unwind.py`. In `rtthread/stack_frame_profile.py`, `_m_profile_verify_context`, `_armv7em_fpu_verify_context`, `_armv8m_mainline_verify_context`, `_armv8m_mainline_fpu_verify_context`, and `_armv7a_verify_context` disassemble C-compiled `rt_hw_stack_init` (`cpuport.c`) and hardcode `-O0` register/instruction patterns (`rn == 3`, `orn`, `subs #80`/`#68`, refusing `mnemonic == "other"`). In `freertos/stack_frame_profile.py`, Armv8-M Mainline FPU checks require `static` C symbol `prvSetupFPU`. On RISC-V, `core/insn_riscv.py` (`riscv_update_const_addr`, `riscv_target_loads`) ignores `__global_pointer$` (`gp`/`x3`) linker relaxation.
2. **Layer 1 (`<rtos>/backtrace/{arm,riscv}_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`)**: Classifies live stops inside scheduler transition routines. In FreeRTOS, `build_profile` (`freertos/backtrace/arm_scheduler_switch.py:1183-1378`) and `build_riscv_profile` (`freertos/backtrace/riscv_scheduler_switch.py:706-785`) fail the entire `SchedulerProfile` / `RiscvSchedulerProfile` whenever static C disassembly of `vTaskSwitchContext` (`_find_switch_update`, `_verify_vtask_switch`) rejects a compiler codegen variation (such as `-O0` stack spills, unsupported RISC-V opcodes, or `-msave-restore` tail jumps). In RT-Thread Arm, `arm_scheduler_switch.py` assumes `rt_hw_context_switch < PendSV_Handler < rt_hw_context_switch_to` adjacency via `_code_span`.
3. **Layer 2 (`core/backtrace/unwind.py`, `unwind_ehabi.py`, `unwind_riscv.py`, `core/elf.py`)**: Pure metadata unwinder over `.ARM.exidx`, `.eh_frame`/`.debug_frame`, `unwind_leaf.py`, and gap-only FP fallback. Currently:
   - `unwind_ehabi.py:204-298` lacks Arm EHABI VFP pop opcodes (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`).
   - `unwind.py:307-311` (`_unwind_cfi`) rejects all DWARF register numbers `>= register_count`, failing on valid Arm VFP (`64..95`, `256..287`) and RISC-V FP (`32..63`) callee-saved rules.
   - `core/elf.py:690-713` (`RISCV_CONVENTION.live_registers`) captures only 14 GPRs (`ra`, `sp`, `s0..s11`), omitting `t0..t6` and `a0..a7`.
   - `unwind.py:814-840` restricts per-PC DWARF CFI override over EHABI to `outcome[1] != sp`, and `unwind.py:924-931` filters `cfi_failures` by `("cfi-", "eh-")`, masking `ehabi-*` stop reasons when CFI returns `cfi-no-fde`.

## Goals / Non-Goals

**Goals:**

- Establish explicit, enforceable Layer 0 / Layer 1 (1A + 1B) / Layer 2 boundaries with zero C-function disassembly in Layer 0 and zero fatal C-disassembly coupling in Layer 1A.
- Achieve full `-O0` and `-Og` compatibility across supported RT-Thread and FreeRTOS Arm and RISC-V targets, verified by unit tests and closed-loop QEMU/GDB runs.
- Close Layer 2 architectural metadata gaps (Arm EHABI VFP pop opcodes, DWARF CFI FP/VFP register tolerance, full 31-GPR RISC-V live seeds, exact `ehabi-*` stop-reason reporting, unrestricted per-PC CFI override over EHABI, and unique suffixed sentinel lookup) so downstream `unwind-fuzzing` validates a clean metadata engine.
- Keep all modules under the 1,500-line ceiling (splitting helpers cleanly where `freertos/backtrace/arm_scheduler_switch.py` or `scheduler_seed.py` approach 1,500 lines).

**Non-Goals:**

- Do not replace DWARF CFI / EHABI with static prologue scanning or raw stack scanning.
- Do not add runtime dependencies or invoke GDB inferior calls or `gdb.Frame.older()`.
- Do not change external CLI syntax, JSON schema version, or existing verified stop-reason codes for genuinely malformed/unsupported inputs.

## Architecture and Decisions

### Decision 1: Layer 0 verifies assembly/naked ABI boundaries only — remove C `rt_hw_stack_init` disassembly

- **Choice**:
  - In `rtthread/stack_frame_profile.py`:
    - Remove `_port_instructions(elf, "rt_hw_stack_init", ...)` and all `-O0` register/instruction assertions on `rt_hw_stack_init` across `_m_profile_verify_context`, `_armv7em_fpu_verify_context`, `_armv8m_mainline_verify_context`, `_armv8m_mainline_fpu_verify_context`, and `_armv7a_verify_context`.
    - Replace them with symbol-presence verification (`elf.symbol_address("rt_hw_stack_init") is not None`) paired with pure-assembly `PendSV_Handler` / `rt_hw_context_switch` verification. Every layout-defining detail (CM0 low+high register split, CM3 `r4-r11`, CM4F conditional `vstmdb`/`vldmia d8-d15` + 4-byte FPU flag word, CM33 `r2-r5` TrustZone/`lr`/`psplim`/`control` + conditional `vstmdb`/`vldmia`, Armv7-A 8-byte LWP header + `cpsr` + `r0-r12`/`lr`) is already completely proven by `context_gcc.S` assembly!
    - Update `_code_span(elf, name, end_name)` in `rtthread/stack_frame_profile.py` (shared with `rtthread/backtrace/arm_scheduler_switch.py`) so that when `end_name` is missing or `end <= start` (for example under `-ffunction-sections` section reordering), it falls back to the symbol's own sized `STT_FUNC` span (`symbol.end`), while still rejecting unbounded/zero-size spans or spans `> 1024` bytes.
  - In `freertos/stack_frame_profile.py`:
    - For Armv8-M Mainline FPU (`_select_arm_context`), replace the mandatory `"prvSetupFPU"` symbol check with a helper verifying `PendSV_Handler` contains VFP stacking (`vstmdb`/`vldmia`) OR `prvSetupFPU` is present (alongside `configENABLE_FPU == "1"`, `PendSV_Handler`, `pxPortInitialiseStack`).
    - For `_is_cm4f_port`, accept `vPortEnableVFP` OR (`PendSV_Handler` contains `vstmdb`/`vldmia` AND `xPortSysTickHandler` is present AND `PendSV_Handler` does not access `PSPLIM`).
  - In `core/insn_riscv.py`:
    - Add optional `gp_addr: int | None = None` support to `riscv_update_const_addr` / `riscv_target_loads` (and seed `const_addrs[3] = gp_addr` when `elf.symbol_address("__global_pointer$")` is present) so `gp`-relative `.sdata`/`.sbss` loads/stores resolve identically to `auipc + load/store` pairs.
- **Why**: `rt_hw_stack_init` and `prvSetupFPU` are ordinary C functions whose instructions vary with every optimization flag (`-O0` vs `-Og` vs `-Os` vs `-O2`). Context-switch assembly (`context_gcc.S`, naked `PendSV_Handler`) defines the physical saved-context ABI and is invariant across C optimization levels.
- **Rejected Alternative**: Adding `-Og`/`-Os`/`-O2` instruction templates for `rt_hw_stack_init` — brittle combinatorial explosion across GCC versions and flags.

### Decision 2: Split Layer 1 into Layer 1A (Assembly Transition Profile) and Layer 1B (Runtime-Evidence-First C Scheduler Classification)

- **Choice**:
  - **FreeRTOS Arm (`freertos/backtrace/arm_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`)**:
    - `SchedulerProfile` makes `switch_update: int | None` and `switch_after_update: int | None` optional (while keeping `switch_start`, `switch_end`, `switch_entry`, `switch_return`, and all pure-assembly `PendSV_Handler` / `SVC_Handler` / `prvPortStartFirstTask` stages strictly verified).
    - `build_profile(elf)` still runs `_find_switch_update` + `_switch_cfg_partition` as an optional enrichment step: when static analysis proves a unique store, `switch_update`, `switch_after_update`, `switch_pre_pcs`, `switch_post_pcs` are populated (preserving exact breakpoint hooks for integration tests like `test_tick_preemption_updates_current_tcb_inside_vTaskSwitchContext` at `-Og`); when static analysis fails (e.g., `-O0` stack spills, `-Os`/`-O2`/`-Ofast` codegen), `build_profile(elf)` **still succeeds** with `switch_update=None`, `switch_after_update=None`, `switch_pre_pcs=frozenset()`, `switch_post_pcs=frozenset()`, and records `switch_static_reason` for diagnostics.
    - `classify_stage(profile, pc)` returns:
      - Exact stage for all Layer 1A assembly PCs, `switch_entry`, and statically proven `switch_pre_pcs`/`switch_post_pcs`;
      - For any other PC inside `[switch_start, switch_end)` when `switch_update is None`: returns `SchedulerStage("switch-runtime-pending", "runtime", "saved-tcb", pc)` (instead of failing early as `scheduler-stage-ambiguous`), delegating classification to Layer 1B runtime resolution in `unwind_context.py` / `scheduler_seed.py`.
      - When `switch_update is not None` and a PC lies in `pre & post` (provably reachable on both sides of the unique store), `classify_stage` continues returning `"scheduler-stage-ambiguous:vTaskSwitchContext"`.
    - **Layer 1B runtime resolution on Arm M-profile** (`resolve_arm_switch_runtime_stage` in `scheduler_seed.py`, invoked from `unwind_context.py::_scheduler_live_decision`):
      1. Requires `snapshot.sp == snapshot.msp`, valid MSP bounds, `xSchedulerRunning != 0`, and valid `current_tcb = pxCurrentTCB`.
      2. Verifies call linkage from `PendSV_Handler`: either `pc == profile.switch_entry` and `(lr & ~1) == (profile.pendsv_after_switch & ~1)`, OR unwinding MSP frames from `vTaskSwitchContext` via `unwind_chain` reaches `profile.pendsv_after_switch & ~1` (confirming `vTaskSwitchContext` was actually invoked by `PendSV_Handler` rather than an unrelated context).
      3. Inspects `current_tcb->pxTopOfStack` against live `snapshot.psp`:
         - Determines the software save size `sw_size` (`context.pc_offset - 24` for integer basic frame, or `fpu_context.pc_offset - 24` when `fpu_context` is active and saved `EXC_RETURN` in `current_tcb->pxTopOfStack` is extended).
         - Checks whether `current_tcb` matches live `PSP`: `low <= current_top < live_psp <= high` AND `current_top + sw_size == live_psp` AND the hardware frame at `live_psp` passes `xPSR.T` / `IPSR == 0` / alignment checks.
         - If **match**: classifies as `SchedulerStage("switch-before-update", "old", "saved-tcb", pc)` — `current_tcb` is still the outgoing task (or same-task re-selection with identical saved context).
         - Else if `current_tcb`'s `pxTopOfStack` lies inside `current_tcb`'s bounds, does NOT equal `live_psp - sw_size`, and decodes to a valid saved/unstarted frame (while `live_psp` is outside `current_tcb`'s `[low, high]` or misaligned with `current_tcb`'s saved frame): classifies as `SchedulerStage("switch-after-update", "new", "saved-tcb", pc)`!
         - Else: fails closed with `"scheduler-stage-ambiguous:vTaskSwitchContext"`.
  - **FreeRTOS RISC-V (`freertos/backtrace/riscv_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`)**:
    - Mirror the exact Arm Layer 1A / Layer 1B split symmetrically!
    - `RiscvSchedulerProfile` makes `switch_update_pc: int | None` and `switch_after_update_pc: int | None` optional. Failure of `_verify_vtask_switch` (e.g., `-O0` unsupported scalar opcodes or stack spills, `-msave-restore` `external-tail`) never invalidates `xPortStartFirstTask` or `freertos_risc_v_trap_handler` stages.
    - When halted inside `[switch_start, switch_end)` without static `switch_pre_pcs`/`switch_post_pcs`, Layer 1B verifies `mstatus.MPP == M`, `mtvec` targets `freertos_risc_v_trap_handler`, `sp` in `xISRStack`, and checks `riscv_interrupted_frame_matches(current_top, ..., expected_epc)` (for `mcause` interrupt -> `mepc`, for `ecall` -> `mepc + 4`):
      - If `current_tcb` matches `expected_epc`: `switch-before-update` (`owner="old"`, `seed="saved-tcb"`).
      - Else if `current_tcb` decodes as a valid saved/unstarted frame AND `_resolve_riscv_interrupted_task` proves a distinct outgoing task holds `expected_epc`: `switch-after-update` (`owner="new"`, `seed="saved-tcb"`).
      - Else: fails closed with `"scheduler-stage-ambiguous:vTaskSwitchContext"`.
  - **RT-Thread (`rtthread/backtrace/arm_scheduler_switch.py`, `unwind_gdb.py`)**:
    - Reuse the non-adjacent `_code_span` fallback from `rtthread/stack_frame_profile.py` in `arm_scheduler_switch.py`.
    - Keep `_RT_SCHEDULE_ACTIVE_SYMBOLS` tolerant of suffixed static symbols (`_rt_scheduler_stack_check.*`).
- **Why**: Pure assembly/naked handlers are stable across compiler optimization flags; `vTaskSwitchContext` is C code whose register allocation and instructions change across `-O0`/`-Og`/`-Os`/`-O2`/`-Ofast`. Making runtime hardware/TCB state the primary proof inside `vTaskSwitchContext` (while retaining optional static store offsets when provable) gives 100% compiler-optimization independence with zero guesswork.
- **Rejected Alternative**: Extending `_find_switch_update` and `_verify_vtask_switch` into full multi-basic-block SSA dataflow analyzers and expanding `core/insn_riscv.py` / `core/insn_thumb.py` to full ISA disassemblers — massive maintenance burden (~10k+ LOC already) that still breaks on every new GCC pass.

### Decision 3: Layer 2 architectural VFP/FP unwind metadata & full RISC-V live GPR capture

- **Choice**:
  - **`core/backtrace/unwind_ehabi.py`**:
    - Implement standard ARM EHABI (IHI 0038B §9.3) VFP pop opcodes by advancing `vsp` after checking stack bounds (`stack_low <= vsp` and `vsp + delta <= stack_high`, returning `"eh-stack-underflow"` / `"eh-stack-overflow"` on violation, and `"ehabi-truncated"` if a 2-byte opcode lacks its second byte):
      - `0xB3 0xsc`: `cccc = operand & 0x0F`, `delta = (cccc + 1) * 8 + 4` (`FSTMFDX` includes 4-byte format word).
      - `0xB8..0xBF`: `nnn = opcode & 0x07`, `delta = (nnn + 1) * 8 + 4`.
      - `0xC8 0xsc`: `cccc = operand & 0x0F`, `delta = (cccc + 1) * 8` (`VPUSH`/`FSTMFDD` `d16..d31`).
      - `0xC9 0xsc`: `cccc = operand & 0x0F`, `delta = (cccc + 1) * 8` (`VPUSH`/`FSTMFDD` `d0..d15`).
      - `0xD0..0xD7`: `nnn = opcode & 0x07`, `delta = (nnn + 1) * 8` (`VPUSH`/`FSTMFDD` `d8..d8+nnn`).
    - All other unmodeled opcodes (`0xB4`, `0xC0..0xC7`, `0xCA..0xCF`, `0xD8..0xFF`) continue returning `"ehabi-opcode-unsupported"`.
  - **`core/backtrace/unwind.py`**:
    - Add helper `_is_ignored_fp_register(register: int, *, sp_register: int) -> bool`:
      - Arm (`sp_register == 13`): `64 <= register <= 95` (`s0..s31`) or `256 <= register <= 287` (`d0..d31`).
      - RISC-V (`sp_register == 2`): `32 <= register <= 63` (`f0..f31`).
    - In `_unwind_cfi`:
      - `cfa.register` and `return_register` checks remain strictly within `0 <= r < register_count` (or valid return rule).
      - For each `(register, rule)` in `row.registers.items()`:
        - If `_is_ignored_fp_register(register, sp_register=sp_register)` and `register != return_register`: skip evaluating the rule (never reject the row, never write into `new_regs`).
        - Otherwise enforce `0 <= register < register_count` (or `register == return_register`) and `rule.register is None or 0 <= rule.register < register_count`, failing closed with `"cfi-register-unsupported"` for unknown numbers (`99`, `128`, negative) or core rules reading from a non-core register.
    - In `unwind_chain`:
      - Whenever EHABI returns a valid `(new_regs, new_sp, new_pc)` AND `metadata.cfi_tables` is non-empty, cross-check `_lookup_cfi_row` / `_unwind_cfi` unconditionally (not only when `outcome[1] != sp`) so per-PC DWARF CFI overrides post-prologue EHABI on every shrink-wrapped, pre-prologue, and epilogue PC where they disagree.
      - Preserve explicit `ehabi-*` stop reasons (`ehabi-cantunwind`, `ehabi-opcode-unsupported`, `ehabi-generic-model-unsupported`, `ehabi-unsupported-personality`, `ehabi-refuse`, `ehabi-truncated*`, `ehabi-missing-extab`, `ehabi-opcode-limit`, `ehabi-no-return-address`, `ehabi-zero-return-address`, `ehabi-set-vsp-unsupported`, `ehabi-spare`) when CFI only adds `"cfi-no-fde"` (do not treat informational `"ehabi-no-matching-function"` or `"ehabi-prologue-unexecuted"` as fatal errors when CFI is absent).
  - **`core/elf.py` & `core/backtrace/unwind_riscv.py`**:
    - Expand `RISCV_CONVENTION.live_registers` to all 31 non-zero integer GPRs (`(1, "ra")`, `(2, "sp")`, `(3, "gp")`, `(4, "tp")`, `(5, "t0")`, `(6, "t1")`, `(7, "t2")`, `(8, "s0")`, `(9, "s1")`, `(10, "a0")`..`(17, "a7")`, `(18, "s2")`..`(27, "s11")`, `(28, "t3")`..`(31, "t6")`).
    - In `core/backtrace/unwind_riscv.py` (`riscv_snapshot` and `riscv_live_seed_detail`): require callee-saved core registers (`ra`, `sp`, `s0..s11`) unconditionally (`live-registers-unavailable` on failure), and read the remaining 17 caller-saved/global GPRs (`gp`, `tp`, `t0..t6`, `a0..a7`) into `registers` whenever exposed by GDB's frame (skipping only if an isolated mock/target explicitly omits an optional non-core name, while real QEMU/GDB exposes all 31 GPRs!). Wait — double-check: on real RISC-V GDB targets, all 31 GPRs exist; making missing `t0..t6`/`a0..a7` fail closed on real targets vs optional on minimal stubs? Better: update `RISCV_CONVENTION.live_registers` to all 31 GPRs and read all 31 in `riscv_snapshot` / `riscv_live_seed_detail` (matching `ARM_CONVENTION` reading all 16 GPRs `r0..r15`!), updating any minimal RISC-V mock stubs in `tests/unit/` to supply `x1..x31` cleanly so real targets never silently drop `t0`!
  - **Compiler-suffixed static sentinel resolution (`core/elf.py` + `freertos/backtrace/unwind_context.py`)**:
    - Add `ElfImage.resolve_static_symbol(name: str) -> int | None`: checks exact `symbol_address(name)` first; if `None`, searches sized `STT_FUNC` symbols matching `f"{name}."` with known GCC clone/LTO suffixes (`.lto_priv.`, `.constprop.`, `.isra.`, `.part.`), returning the address only when exactly one distinct address matches (`None` on 0 or `>1`). Use in `freertos/backtrace/unwind_context.py::exit_pc()` as fallback when `eval_identifier("prvTaskExitError")` returns `None`.

### Matrix Reconciliation

| Matrix Row | Governing Modules | Status & Evidence |
| --- | --- | --- |
| RT-Thread Armv6-M/v7-M/v7E-M/v8-M Mainline (`-O0`, `-Og`) | `rtthread/stack_frame_profile.py`, `rtthread/backtrace/arm_scheduler_switch.py`, `core/backtrace/unwind*.py` | Supported — Layer 0 uses `context_gcc.S` only (no `rt_hw_stack_init` C disassembly); Layer 2 handles VFP `d8-d15` EHABI/CFI. Armv6-M fault Excluded (ISA architectural limit: no `CFSR`/`HFSR`); AN505 `DACCVIOL` Excluded (Board/Fixture limit). |
| RT-Thread Armv7-A (`-O0`, `-Og`) | `rtthread/stack_frame_profile.py`, `rtthread/stackpc.py`, `core/backtrace/unwind*.py` | Supported for saved/live task (`4.x` LWP) & `saved-PC` (`3.1.x`/`4.x`); IRQ/fault/scheduler Deferred. |
| RT-Thread RV32/RV64 (`-O0`, `-Og`) | `rtthread/stack_frame_profile.py`, `rtthread/backtrace/riscv_scheduler_switch.py`, `core/insn_riscv.py`, `core/elf.py` | Supported — `gp` relaxation seeded, full 31 GPR live seed; non-`ecall` sync faults & RV FPU saved ports Deferred. |
| FreeRTOS Armv6-M/v7-M/v7E-M/v8-M Mainline NTZ (`-O0`, `-Og`) | `freertos/stack_frame_profile.py`, `freertos/backtrace/arm_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`, `core/backtrace/unwind*.py` | Supported — Layer 0 FPU proven via `PendSV_Handler` + macros; Layer 1A decoupled from `vTaskSwitchContext`; Layer 1B classifies `vTaskSwitchContext` via runtime MSP/PSP/TCB; Layer 2 handles VFP `d8-d15`. Armv6-M fault Excluded (ISA architectural limit); AN505 `DACCVIOL` Excluded (Board/Fixture limit). |
| FreeRTOS Armv8-M Mainline SMP / MPU (`-O0`, `-Og`) | `freertos/stack_frame_profile.py`, `freertos/backtrace/unwind.py`, `unwind_context.py` | Supported for selected-core saved/live; secondary core Excluded (ISA architectural limit: `smp-no-context`); SMP/MPU handler cross-stack Deferred. |
| FreeRTOS RV32/RV64 (`-O0`, `-Og`) | `freertos/stack_frame_profile.py`, `freertos/backtrace/riscv_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`, `core/insn_riscv.py`, `core/elf.py` | Supported — `gp` relaxation seeded, Layer 1A/1B decoupled for `vTaskSwitchContext`, full 31 GPR live seed; non-`ecall` sync faults & RV FPU saved ports Deferred. |
| Armv8-M Baseline (`Cortex-M23`) | `rtthread/stack_frame_profile.py`, `freertos/stack_frame_profile.py` | Excluded (Board/Fixture limit: no QEMU Cortex-M23 model; unit-verified `unverified-port`). |
| FreeRTOS Armv7-A | — | Deferred (no FreeRTOS Armv7-A port fixture). |

## Risks / Trade-offs

- **[Risk] Removing `rt_hw_stack_init` disassembly could accept a custom RT-Thread port that changed `cpuport.c` initial stack layout without changing `PendSV_Handler`** → **Mitigation**: `PendSV_Handler` and `rt_hw_stack_init` MUST agree for any thread to boot and run on hardware; `PendSV_Handler` assembly proves every saved-slot offset directly, and runtime unstarted-thread checks (`rtthread/backtrace/unwind.py`) still verify `PC == entry` plus `0xDEADBEEF` register slots before accepting an unstarted seed.
- **[Risk] Runtime `vTaskSwitchContext` classification when `old == new` (same task re-selected) after the store** → **Mitigation**: When static `switch_post_pcs` is available (e.g., `-Og`), exact stage tagging (`switch-after-update`) is preserved; when static partitioning is absent (e.g., `-O0` or `-Os`) and `old == new`, `current_tcb` and its saved stack frame are identical before and after the store, so `switch-before-update` produces the exact same owner, seed, and caller frames with zero cross-task contamination.
- **[Risk] `freertos/backtrace/arm_scheduler_switch.py` (1,478 LOC) and `scheduler_seed.py` (1,456 LOC) are close to the 1,500-line module limit** → **Mitigation**: Extract shared runtime switch-stage helpers cleanly or keep edits concise (removing fragile code paths where safe) so every production module stays strictly `<= 1500` lines (`tests/unit/core/test_code_hygiene.py` enforces this).
- **[Risk] Existing unit tests assert `b"\xb3"` -> `ehabi-opcode-unsupported`, `profile is None` on malformed `vTaskSwitchContext`, or 14-register RISC-V mock stubs** → **Mitigation**: Deliberately update affected unit tests alongside the new contract and add explicit tests for truncated `0xB3` (`ehabi-truncated`), genuinely unsupported EHABI opcodes (`0xB4`, `0xC0`), unknown CFI register `99` (`cfi-register-unsupported`), and Layer 1A survival + Layer 1B runtime `vTaskSwitchContext` classification.

## Migration Plan

1. Land Layer 2 metadata & RISC-V GPR improvements (`core/elf.py`, `core/insn_riscv.py`, `core/backtrace/unwind_ehabi.py`, `core/backtrace/unwind.py`, `core/backtrace/unwind_riscv.py`) with unit tests.
2. Land Layer 0 decoupling (`rtthread/stack_frame_profile.py`, `freertos/stack_frame_profile.py`) and verify RT-Thread Arm `-Og` and FreeRTOS Arm/RISC-V `-O0`/`-Og` profile selection.
3. Land Layer 1A/1B decoupling (`freertos/backtrace/{arm,riscv}_scheduler_switch.py`, `scheduler_seed.py`, `unwind_context.py`, `rtthread/backtrace/arm_scheduler_switch.py`, `unwind_gdb.py`) with unit tests and closed-loop QEMU/GDB verification of `-O0` and `-Og` builds (including FPU `d8-d15` callee-save unwind).
4. Update HEAD docs (`docs/dev/backtrace.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/{rtthread,freertos}.md`, `docs/dev/decisions.md`), run `gdr-arch-audit`, `gdr-prose-audit`, `vale`, `docs_gate.py`, `ruff`, `pyright`, and `pytest tests/unit --cov`.
5. Update `openspec/changes/unwind-fuzzing/` via `opsx update` to align with the landed Layer 0/1/2 baseline.
