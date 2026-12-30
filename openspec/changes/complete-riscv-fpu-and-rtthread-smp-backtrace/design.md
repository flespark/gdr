# Design

## Context

This design specifies the implementation architecture for RISC-V floating-point saved contexts across FreeRTOS (`V11.3.1`, `configENABLE_FPU == 1`) and RT-Thread (`ARCH_RISCV_FPU`), together with RT-Thread RISC-V `RT_USING_SMP` (`virt64`, `-smp 2`) scheduler/IRQ-switch and `rt_signal_check` support. See `proposal.md` for motivation, scope, and the full ISA × execution-context × RTOS matrix, and `specs/` for observable behavioral contracts.

### Primary-Source Grounding

Every architectural invariant in this design derives directly from primary ISA specifications and cached upstream kernel sources:

1. **RISC-V Unprivileged ISA Specification** (`/Users/simon/Project/gdr/ref/riscv/riscv-unprivileged-20260120.txt`):
   - **Chapter 21 (`F`) & Chapter 22 (`D`)** (`L8083-8110`, `L8504-8530`):
     - `LOAD-FP` (`opcode = 0x07`): `funct3 == 2` -> `flw rd, imm(rs1)`, `funct3 == 3` -> `fld rd, imm(rs1)` (valid on both RV32D and RV64D).
     - `STORE-FP` (`opcode = 0x27`): `funct3 == 2` -> `fsw rs2, imm(rs1)`, `funct3 == 3` -> `fsd rs2, imm(rs1)` (valid on both RV32D and RV64D).
   - **Chapter 28 (`C` / RVC, Table 39, Figures 3–5)** (`L10470-10615`, `L11114-11155`):
     - Quadrant 0 (`op = 0b00`): `fn=1` `C.FLD` (RV32DC/RV64DC), `fn=3` `C.FLW` (RV32FC) vs. `C.LD` (RV64C), `fn=5` `C.FSD` (RV32DC/RV64DC), `fn=7` `C.FSW` (RV32FC) vs. `C.SD` (RV64C).
     - Quadrant 2 (`op = 0b10`): `fn=1` `C.FLDSP` (RV32DC/RV64DC; `rd == 0` / `f0` is valid), `fn=3` `C.FLWSP` (RV32FC; `rd == 0` / `f0` is valid) vs. `C.LDSP` (RV64C; `rd == 0` reserved), `fn=5` `C.FSDSP` (RV32DC/RV64DC), `fn=7` `C.FSWSP` (RV32FC) vs. `C.SDSP` (RV64C).
2. **RISC-V Privileged ISA Specification** (`/Users/simon/Project/gdr/ref/riscv/riscv-privileged-20260120.txt`):
   - **§3.1.6.6 (`mstatus.FS` / `VS`, Figures 7–8, Table 13)** (`L2189-2218`, `L2576-2605`): `mstatus.FS` occupies bits `[14:13]` (`MSTATUS_FS_MASK = 0x6000`) on both RV32 and RV64 with encodings `0` = Off, `1` = Initial (`0x2000`), `2` = Clean (`0x4000`), `3` = Dirty (`0x6000`). `mstatus.VS` occupies bits `[10:9]` (`0x0600`).
3. **FreeRTOS-Kernel `V11.3.1` `portable/GCC/RISC-V`** (`ci/.cache/sources/freertos/V11.3.1/portable/GCC/RISC-V/`):
   - Earlier cached versions (`V10.3.1-kernel-only`, `V10.4.6`, `V10.5.1`, `V11.1.0`) contain zero `configENABLE_FPU` references in `portable/GCC/RISC-V/`.
   - `portContext.h` (`L67-98`, `L127-205`, `L275-466`):
     - `portCONTEXT_SIZE = 31 * W`, `portFPU_REG_SIZE = __riscv_flen / 8` (`F in {4, 8}`), `portFPU_REG_COUNT = 33` (`f0..f31` + `fcsr`), `portFPU_CONTEXT_SIZE = 33 * F` (`132` B for `F=4`, `264` B for `F=8`), `portFPU_REG_OFFSET(i) = 2 * W + i * F`.
     - **Upstream `rv64if` (`W=8, F=4`) bug**: `store_x t0, portFPU_REG_OFFSET(32)(sp)` emits 8-byte `sd` at `16 + 128 = 144..151`, overlapping `x1` at `132 + 16 = 148..155`. Only `F >= W` (`rv32if`, `rv32ifd`, `rv64ifd`) yields a disjoint layout.
     - `portcontextSAVE_CONTEXT_INTERNAL`: (1) `addi sp, sp, -31*W` + store `x1` at `2*W`, `x5..x31` at `3*W..29*W`, `xCriticalNesting` at `30*W`; (2) inspect `mstatus.FS` (`csrr t0, mstatus; srli t1, t0, 13; andi t1, t1, 3; addi t2, x0, 3; bne t1, t2, 1f`): if Dirty, `addi sp, sp, -33*F`, store `f0..f31` at `2*W + i*F(sp)`, `csrr t0, fcsr` (`0x003`), `store_x t0, (2*W + 32*F)(sp)`; (3) at `1:`: `csrr t0, mstatus; store_x t0, 1*W(sp)` (so saved `mstatus` still carries `FS == Dirty` when FPU was saved!), then mark live `mstatus.FS = Clean` (`0x4000`), then store `sp` into `*pxCurrentTCB`.
     - `portcontextRESTORE_CONTEXT`: reload `sp` from `*pxCurrentTCB`, restore `mepc` from `0(sp)`, restore `mstatus` into `t3` from `1*W(sp)`, if `(t3 >> 13) & 3 == 3`: restore `f0..f31`, restore `fcsr`, `addi sp, sp, +33*F`; then restore `xCriticalNesting`, `x1`, `x5..x31`, `addi sp, sp, +31*W`, `mret`.
   - `portASM.S` (`L200-290`): `pxPortInitialiseStack` clears `MSTATUS_FS_MASK` (`0x6000`) and sets `MSTATUS_FS_CLEAN` (`0x4000`), allocating only `31 * W` bytes (no FPU block). `xPortStartFirstTask` pops `31 * W` bytes and executes `ret`.
4. **RT-Thread `v4.1.1` RISC-V `libcpu` and Kernel C** (`ci/.cache/sources/rtthread/v4.1.1/`):
   - `libcpu/risc-v/common/cpuport.h` + `common/cpuport.c` + `common/context_gcc.S` & `libcpu/risc-v/virt64/{context_gcc.S,interrupt_gcc.S,cpuport.c,cpuport.h,stack.h,startup_gcc.S}`:
     - Under `#ifdef ARCH_RISCV_FPU`: `rt_hw_context_switch` and `trap_entry` execute `addi sp, sp, -32 * FREGBYTES` + `FSTORE f0..f31` FIRST, then `addi sp, sp, -32 * REGBYTES` + `STORE x1, xstatus, [xepc], x4..x31`. `rt_hw_context_switch_exit` restores integer GPRs + `addi sp, sp, 32 * REGBYTES`, THEN `FLOAD f0..f31` + `addi sp, sp, 32 * FREGBYTES` + `mret`.
     - Resulting frame: integer block `[sp, sp + 32*W)` at identical offsets to non-FPU, FPU block `[sp + 32*W, sp + 32*W + 32*F)` immediately above it (`sp_offset = 32*W + 32*F`).
     - Upstream `e310/interrupt_gcc.S` (`v4.0.5`) omits `#ifdef ARCH_RISCV_FPU` and `#ifdef RT_USING_SMP`.
     - Upstream `virt64/cpuport.h` and `virt64/stack.h` omit the `FSTORE`/`FLOAD`/`FREGBYTES`/`f0..f31` declarations present in `common/cpuport.{h,c}`, and `virt64/startup_gcc.S` clears `XSTATUS_FS`; `virt64/context_gcc.S` already writes `mstatus = 0x7800` (`FS=Dirty | MPP=M`) in `rt_hw_context_switch_exit`.
   - `src/cpu.c` (`L222-232`), `src/scheduler.c` (`L248-420`, `L554-650`), `src/signal.c` (`L48-85`, `L172-208`):
     - Under `RT_USING_SMP`: `rt_system_scheduler_start`, `rt_schedule`, and `rt_scheduler_do_irq_switch` do **NOT** update `pcpu->current_thread` before calling `rt_hw_context_switch_to` / `rt_hw_context_switch` / `rt_hw_context_switch_interrupt`. Instead, `pcpu->current_thread` stays `NULL` (first start) or `from_thread` (switch) until `rt_cpus_lock_status_restore(to_thread)` executes `pcpu->current_thread = thread` and unlocks `_cpus_lock`! Meanwhile, `to_thread->oncpu = cpu_id` (and `from_thread->oncpu = RT_CPU_DETACHED`) is updated BEFORE the assembly switch call.
     - Under `RT_USING_SMP`, `trap_entry` restores `sp = s0` (interrupted thread stack), passes `a0 = s0` to `call rt_scheduler_do_irq_switch`, and tail-jumps to `rt_hw_context_switch_exit`. When `pcpu->irq_switch_flag != 0` and `to_thread != current_thread`, `rt_scheduler_do_irq_switch` calls `rt_hw_context_switch_interrupt(context, &from->sp, &to->sp, to_thread)` without returning.
     - Under `RT_USING_SMP` + `RT_USING_SIGNALS`, `rt_hw_context_switch_exit` saves `mv a0, sp`, switches `sp` to `(mhartid + 1) * __STACKSIZE__ + __stack_start__`, calls `rt_signal_check(context)`, and executes `mv sp, a0`. When a signal is pending (`current_thread->cpus_lock_nest == 1` and `RT_THREAD_STAT_SIGNAL_PENDING`), `rt_signal_check` builds a new frame via `rt_hw_stack_init(_signal_entry, context, context - 32, RT_NULL)` and returns `sig_context`.

## Goals / Non-Goals

**Goals:**

- Full closed-loop live QEMU verification of RISC-V FPU backtracing on FreeRTOS (`qemu-virt-rv32` `11.3.1` `rv32-fpu`, `qemu-virt-rv64` `11.3.1` `rv64-fpu`) and RT-Thread (`rv64` `4.1.1` `fpu`), plus RT-Thread RISC-V SMP + signal-check backtracing (`rv64` `4.1.1` `smp`, `-smp 2`).
- Keep `src/core/` 100% RTOS-agnostic (zero RTOS names, symbols, or policy in `src/core/`).
- Keep every production module `<= 1,500` lines (explicitly splitting `src/rtthread/backtrace/scheduler_seed.py` into `scheduler_seed_arm.py` + `scheduler_seed_riscv.py`, and renaming `src/freertos/backtrace/scheduler_seed.py` to `scheduler_seed_arm.py` for exact cross-adapter sibling symmetry).
- Maintain Tier 1 coverage (100% statement & branch) and mutation (`>= 95%`) on every modified/added Tier 1 module.

**Non-Goals:**

- See `proposal.md` Non-Goals (VPU/`configENABLE_VPU`, `RISCV_S_MODE`/`RISCV_U_MODE`, FreeRTOS `rv64if`, FreeRTOS pre-11.3.1 FPU / SMP, RT-Thread `e310` FPU / SMP, vendor IRQ controllers, inferior switching on SMP, cross-`_signal_entry` unwinding back through `rt_hw_context_switch_to(&parameter, tid)`).

## Decisions

### Decision 1: Core RISC-V FP Load/Store Decoder & Helpers (`src/core/insn_riscv.py`)

- **Choice**:
  - Extend `riscv_code_decoder(word, size, pc, xlen)` to emit normalized 4-tuples `("flw"|"fld"|"fsw"|"fsd", freg, base_gpr, offset)` for 32-bit `LOAD-FP` (`op == 7, fn in (2, 3)`) / `STORE-FP` (`op == 39, fn in (2, 3)`) and 16-bit RVC Quadrant 0 (`C.FLD`, `C.FSD`, plus RV32-only `C.FLW`, `C.FSW`) and Quadrant 2 (`C.FLDSP`, `C.FSDSP`, plus RV32-only `C.FLWSP`, `C.FSWSP`), allowing `rd == 0` (`f0`) on `C.FLWSP`/`C.FLDSP`.
  - Keep `riscv_written_register(op)` returning `None` for `"flw"`, `"fld"`, `"fsw"`, `"fsd"` so GPR clobber and constant-address propagation never confuse `fN` with `xN`.
  - Add pure `riscv_fp_frame_accesses(code, operation, base)` (returning `dict[int, set[int]]` for `"fsw"`/`"fsd"` or `"flw"`/`"fld"` through `base`) alongside existing integer `riscv_frame_accesses()`.
- **Rationale**: Exact parity with the RISC-V Unprivileged Spec and Capstone across RV32/RV64, with zero impact on existing integer frame analyses.
- **Alternatives considered**:
  - *Returning `("fp", ...)` or encoding `fN` as `32 + N` inside `riscv_frame_accesses()`*: Rejected because distinct mnemonics (`flw`/`fld`/`fsw`/`fsd`) already distinguish FP from integer operations cleanly and mirror Capstone's exact mnemonics.

### Decision 2: Core Conditional RISC-V Trap Frame Layout (`src/core/backtrace/unwind_riscv.py`)

- **Choice**:
  - Export `MSTATUS_FS_MASK = 0x3 << 13` (`0x6000`), `MSTATUS_FS_CLEAN = 0x2 << 13` (`0x4000`), and `MSTATUS_FS_DIRTY = 0x3 << 13` (`0x6000`) in `core.backtrace.unwind_riscv`.
  - Add optional `fpu_layout: RiscvTrapFrameLayout | None = None` to `RiscvTrapFrameLayout`.
  - In `riscv_trap_transition_factory()`, when `layout.fpu_layout is not None` and `layout.mstatus_offset is not None`: first read `mstatus` at `frame_addr + layout.mstatus_offset` (within task segment bounds and exception read budget); if `(saved_mstatus & MSTATUS_FS_MASK) == MSTATUS_FS_DIRTY`, select `active_layout = layout.fpu_layout`, otherwise `active_layout = layout`, then validate bounds, budget, `mstatus.MPP`, `epc`, and GPR offsets using `active_layout`.
- **Rationale**: Completely RTOS-agnostic (keyed solely on architectural `mstatus.FS`), supports FreeRTOS's conditional dirty-FPU layout while RT-Thread's unconditional `ARCH_RISCV_FPU` layout uses `frame_bytes = 32 * W` and `total_frame_bytes = 32 * W + 32 * F` directly without `fpu_layout`.
- **Alternatives considered**:
  - *Wrapping `riscv_trap_transition_factory` in FreeRTOS adapter code to pre-read `mstatus`*: Rejected because `frame_addr` is only resolved inside the transition hook (from `pxCurrentTCB->pxTopOfStack` or `s0`), so resolving `active_layout` inside the hook keeps bounds checking, read-budget accounting, and evidence formatting in one single place.

### Decision 3: FreeRTOS RISC-V `configENABLE_FPU == 1` Verification, Saved Context, and Scheduler Stages

- **Choice**:
  - **Prologue & Restore Analysis (`src/freertos/stack_frame_profile.py`)**:
    - Extend `RiscvTrapPrologue` with `fpu_reg_size: int = 0`, `fpu_context_bytes: int = 0`, `fpu_alloc_pc: int | None = None`, `fpu_join_pc: int | None = None`, `mstatus_store_pc: int | None = None`, and `RiscvTrapRestore` with `fpu_pop_pc: int | None = None`, `fpu_join_pc: int | None = None`.
    - In `_derive_prologue_slots()`: detect either one `addi sp, sp, -frame_bytes` (integer-only, `fpu_context_bytes = 0`) or two ordered `addi sp` instructions: entry `-31 * W` followed inside an `mstatus.FS == Dirty` branch (`csrr mstatus`, `srli 13`, `andi 3`, `addi 3`, `bne -> fpu_join_pc`) by `-33 * F` (`F in (4, 8)` and `F >= W` — explicitly rejecting `F < W` / `rv64if`!). Verify all 32 FP stores (`fsw` for `F=4`, `fsd` for `F=8`) at `2*W + i*F(sp)` and `csrr fcsr (0x003)` + `store_x` at `2*W + 32*F(sp)` inside `[fpu_alloc_pc, fpu_join_pc)`, and verify `store_x mstatus` at `1*W(sp)` AFTER `fpu_join_pc` and BEFORE `tcb_store_pc`. Any extra `addi sp` or VPU CSR/instruction fails closed.
    - In `_analyze_trap_restore()`: when `prologue.fpu_context_bytes > 0`, verify the symmetric `mstatus.FS == Dirty` branch restoring `f0..f31` (`flw`/`fld`), `fcsr` (`csrw 0x003`), and `addi sp, sp, +33 * F` at `fpu_pop_pc`, followed at `fpu_join_pc` by integer GPR loads and final `addi sp, sp, +31 * W` at `pop_pc`.
    - In `_riscv_verify_switch_parts()`: accept `_InitialMstatus(mask & ~(_INITIAL_MSTATUS_SET | _MSTATUS_MIE | MSTATUS_FS_MASK), _INITIAL_MSTATUS_SET | MSTATUS_FS_CLEAN)` when `fpu_context_bytes > 0` (and keep existing integer check when `0`).
    - In `_select_riscv_context()`: pass `macros` through from `select_context()`; when `fpu_context_bytes > 0`, check `macros` (rejecting `configENABLE_VPU == "1"` or `configENABLE_FPU == "0"` when macros are present) and CPU extensions (`"d"` for `F=8`, `"f"` for `F=4`), and return `StackContextSelection(..., context=basic_ctx, alt_context=fpu_ctx)` where `fpu_ctx` shifts every GPR offset and `lr_offset` by `+fpu_context_bytes`, sets `sp_offset = 31*W + fpu_context_bytes`, `context_span = (0, 31*W + fpu_context_bytes)`, and `fpu=True`.
  - **Saved Context & Last-PC Decoding (`src/freertos/backtrace/unwind.py`, `src/freertos/stackpc.py`, `src/freertos/backtrace/unwind_context.py`)**:
    - Add `decode_riscv_saved_context(top, read, *, basic, fpu, mstatus_offset, endian, stack_low, stack_high, exit_pc, entry_pc)` selecting `fpu` iff `(saved_mstatus & MSTATUS_FS_MASK) == MSTATUS_FS_DIRTY`, else `basic`.
    - Guard `freertos.stackpc.saved_pc_layout_for_task()`: when `selection.family == "riscv"`, return `pc_layout(context)` directly (both basic and FPU-dirty frames keep `mepc` at offset `0` and `status_offset=None`).
  - **Scheduler Stages (`riscv_scheduler_switch.py`, `scheduler_seed_riscv.py`, `switch_runtime.py`)**:
    - Carry `fpu_context_bytes`, `fpu_alloc_pc`, `fpu_join_pc`, `mstatus_store_pc`, `restore_fpu_pop_pc`, `restore_fpu_join_pc` on `RiscvSchedulerProfile`.
    - Add stage `"trap-prologue-fpu-saving"` for `fpu_alloc_pc < pc < fpu_join_pc` (SP is already decremented by `31*W + 33*F`; all GPRs already saved at `live_sp + 33*F + basic_offset`).
    - For `fpu_join_pc <= pc <= tcb_store_pc`: determine dirty vs. clean from live `snapshot.mstatus.FS` when `pc <= mstatus_store_pc` and from stacked `read_slot(live_sp + W)` when `pc > mstatus_store_pc`; compute `restored_sp = live_sp + 31*W + (33*F if dirty else 0)` and read GPRs at `live_sp + (33*F if dirty else 0) + basic_offset`.
    - For `processed_source`:
      - `restore.load_sp_pc < pc <= restore.fpu_pop_pc` (or `restore.pop_pc` if integer-only): `restore-sp-loaded` with `snapshot.sp == task_top`, decoding via `decode_riscv_saved_context`.
      - `restore.fpu_pop_pc < pc <= restore.pop_pc` (after FPU pop / join label): `restore-fpu-popped` — decode frame at `task_top` via `decode_riscv_saved_context` to determine `dirty`; verify `snapshot.sp == task_top + (33*F if dirty else 0)`!
      - `pc == restore.mret_pc`: `restore-sp-popped` — verify `snapshot.sp == task_top + 31*W + (33*F if dirty else 0)`!
    - Update `riscv_interrupted_frame_matches()` and `resolve_riscv_switch_runtime_stage()` to accept optional `fpu_context: SavedStackContext | None` and select `basic` vs. `fpu_context` from stacked `mstatus.FS == Dirty`.
- **Rationale**: Exact instruction-by-instruction correspondence with `V11.3.1/portContext.h`; zero heuristics, zero regressions on `10.3.x–11.3.1` integer-only ELFs.
- **Alternatives considered**:
  - *Checking only live `snapshot.mstatus.FS` after `fpu_join_pc`*: Rejected because `portcontextSAVE_CONTEXT_INTERNAL` clears live `mstatus.FS` to `Clean` BEFORE `store_x sp, 0(t0)`; reading stacked `mstatus` after `mstatus_store_pc` is the sole exact discriminator.

### Decision 4: RT-Thread RISC-V `ARCH_RISCV_FPU` Verification & Module Split

- **Choice**:
  - **Profiles (`src/rtthread/backtrace/unwind.py`)**: Add `RISCV32_FPU_S` (`sp_offset=256`), `RISCV32_FPU_D` (`sp_offset=384`), `RISCV64_FPU_S` (`sp_offset=384`), `RISCV64_FPU_D` (`sp_offset=512`), all with `fpu=True`, `validation="live"` (or `"live"` for `RISCV64_FPU_D` verified on QEMU `virt64` `fpu` and `"synthetic"` -> check! Wait: `RISCV32_FPU_S`/`D` and `RISCV64_FPU_S` have no live QEMU lane — per `docs/dev/backtrace.md` only `validation == "live"` passes runtime gates, OR should we verify what `ValidationLevel` rule applies?).
    - **HOLD ON — Good catch to document explicitly in Design**: Per `docs/dev/backtrace.md`, `SavedStackContext.validation == "live"` is gated on closed-loop live QEMU/GDB verification! So:
      - `RISCV64_FPU_D` (`512B`, `virt64` `4.1.1` `fpu` live QEMU lane) gets `validation="live"`.
      - `RISCV32_FPU_S` (`256B`), `RISCV32_FPU_D` (`384B`), and `RISCV64_FPU_S` (`384B`) get `validation="synthetic"` unless a live QEMU lane verifies them (so unit tests verify the layout geometry and compiled-code verification while runtime fails closed with `unverified-port` on unexercised combinations!). Wait: what if we verify `rv32` FPU or keep only `rv64` FPU live? Remember upstream RT-Thread `v4.0.5` `e310/interrupt_gcc.S` lacks `ARCH_RISCV_FPU` completely, so `rv32` cannot even run a live RT-Thread FPU lane without inventing a non-upstream `interrupt_gcc.S`! Marking `RISCV64_FPU_D` `validation="live"` and `RISCV32_FPU_{S,D}` / `RISCV64_FPU_S` `validation="synthetic"` strictly respects GDR's `ValidationLevel` discipline!
  - **Compiled Port Verification (`src/rtthread/stack_frame_profile.py` & `src/rtthread/backtrace/riscv_scheduler_switch.py`)**:
    - Extract a shared helper `_detect_riscv_fpu_block(insns, *, word, direction)` verifying optional `-32 * F` (`F in {4, 8}`) + all 32 `fsw`/`fsd` stores at `0..31*F(sp)` immediately before `-32 * W` (for save in `rt_hw_context_switch` and `trap_entry`), and symmetric `flw`/`fld` at `0..31*F(sp)` + `+32 * F` immediately after `+32 * W` (for restore in `rt_hw_context_switch_exit`).
    - Enforce `switch_fpu_bytes == exit_fpu_bytes == trap_fpu_bytes` across `rt_hw_context_switch`, `rt_hw_context_switch_exit`, and `trap_entry` (failing closed on mismatch!).
    - In `analyze_riscv_trap_profile()`: `frame_bytes = 32 * word`, `total_frame_bytes = 32 * word + fpu_bytes` (note `core.backtrace.unwind_riscv.riscv_trap_transition_factory` ALREADY reads `frame_bytes` and advances `interrupted_sp = frame_addr + total_frame_bytes`!).
    - In `riscv_scheduler_switch.py`: add stages `context-switch-fpu-saving` (between entry and integer `addi sp, sp, -32*W`), `trap-prologue-fpu-saving` (between trap entry and integer `addi sp, sp, -32*W`), and `restore-fpu-window` (between integer `addi sp, sp, +32*W` and FPU `addi sp, sp, +32*F` in `rt_hw_context_switch_exit`, where live GPRs + `mepc` are restored and `caller_sp = live_sp + 32*F`).
  - **Module Split & Symmetric Naming (1,500-line limit & sibling parity)**:
    - Split `src/rtthread/backtrace/scheduler_seed.py` (currently 1,446 lines) into `src/rtthread/backtrace/scheduler_seed_arm.py` (ARM) and `src/rtthread/backtrace/scheduler_seed_riscv.py` (RISC-V), and rename `src/freertos/backtrace/scheduler_seed.py` to `src/freertos/backtrace/scheduler_seed_arm.py` so both adapters expose symmetric `scheduler_seed_arm.py` + `scheduler_seed_riscv.py` siblings. Update all imports, tests, `docs/dev/architecture.md`, and `tests/coverage_mutation_tiers.json` (Tier 1 entries for `scheduler_seed_arm.py` and `scheduler_seed_riscv.py` in both adapters).
- **Rationale**: Keeps every module cleanly under 1,500 lines, maintains 100% sibling parity across adapters, and strictly upholds `ValidationLevel = "live"` gating.

### Decision 5: RT-Thread RISC-V `RT_USING_SMP` and `rt_signal_check` Modeling

- **Choice**:
  - **Mode Detection (`src/rtthread/backtrace/riscv_scheduler_switch.py`)**:
    - Replace the blanket `_SMP_OR_SIGNAL_SYMBOLS` refusal with explicit UP vs. SMP classification:
      - **SMP mode** when `rt_cpus_lock_status_restore` and `rt_scheduler_do_irq_switch` and `rt_hw_context_switch_interrupt` are present and UP globals (`rt_current_thread`, `rt_thread_switch_interrupt_flag`, `rt_interrupt_from_thread`, `rt_interrupt_to_thread`) are absent, plus `_cpus` (or `rt_cpus`/`rt_cpu_table`/`_rt_cpus`) exists.
      - **UP mode** when UP globals exist and SMP symbols are absent.
      - Any partial/hybrid combination fails closed (`scheduler-profile-unsupported-smp` or `scheduler-profile-symbol-missing:*`).
    - **SMP Assembly Verification**:
      - `rt_hw_context_switch_to`: `LOAD sp, (a0)` -> `mv a0, a1` -> `call rt_cpus_lock_status_restore` -> `LOAD a0, 2*W(sp)` -> `csrw mstatus, a0` -> `j rt_hw_context_switch_exit`.
      - `rt_hw_context_switch`: optional FPU save -> integer save (`STORE sp, (a0)`) -> `LOAD sp, (a1)` -> `mv a0, a2` -> `call rt_cpus_lock_status_restore` -> `j rt_hw_context_switch_exit`.
      - `rt_hw_context_switch_interrupt`: `STORE a0, 0(a1)` -> `LOAD sp, 0(a2)` -> `mv a0, a3` -> `call rt_cpus_lock_status_restore` -> `j rt_hw_context_switch_exit`.
      - `trap_entry`: optional FPU save -> integer save -> `mv s0, sp` -> per-hart IRQ stack setup (`csrr t0, mhartid`, `la __stack_start__`, `(t0 + 1) * __STACKSIZE__`) -> `rt_interrupt_enter` / `handle_trap` / `rt_interrupt_leave` -> `mv sp, s0` -> `mv a0, s0` -> `call rt_scheduler_do_irq_switch` -> `tail rt_hw_context_switch_exit` (accepting either relaxed `jal x0, exit_start` or `auipc`+`jalr x0`).
      - `rt_hw_context_switch_exit`: optional `RT_USING_SIGNALS` preamble (`mv a0, sp` -> `csrr t0, mhartid` -> per-hart IRQ stack setup -> `call rt_signal_check` -> `mv sp, a0`), followed by integer restore + optional FPU restore + `mret`. Record `signal_check_call_pc`, `signal_check_return_pc`, `signal_mv_sp_pc`, and `signal_entry_symbol` (`_signal_entry`, resolved via `elf.resolve_static_symbol("_signal_entry")` when present).
      - Also record ELF function spans for `rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, and (when present) `rt_signal_check` on `RiscvSchedulerProfile` so stops inside those C helpers are intercepted and verified via CFI linkage back to the verified assembly call site!
  - **SMP Ownership & Stage Seeding (`src/rtthread/backtrace/scheduler_seed_riscv.py`, `src/rtthread/navigation.py`, `src/rtthread/backtrace/unwind_context.py`)**:
    - Add `read_irq_switch_flag()` in `src/rtthread/navigation.py` (reading `_cpus[_selected_cpu_id()].irq_switch_flag` on SMP) and expose `selected_cpu_id()` so `_riscv_scheduler_decision()` and `_prepare_riscv_handler()` always pass the halted hart ID (`mhartid`) to `_riscv_irq_stack_bounds()`!
    - **Deferred `current_thread` ownership rule** (grounded in `src/scheduler.c` & `src/cpu.c`):
      - In `rt_hw_context_switch` BEFORE `LOAD sp, (a1)`: `owner="old"` is `_cpus[hart].current_thread` (matching `a0 == &from->sp` before `a0` clobber); `to_thread` (`a2`) has `oncpu == hart` and decodes as `"new"` from its saved frame.
      - In `rt_hw_context_switch` AFTER `LOAD sp, (a1)` through `call rt_cpus_lock_status_restore`: `owner="new"` is `to_thread` (matching `a2`/`a0 == thread_addr` or `thread.oncpu == hart` and `snapshot.sp == thread_sp`, even while `_cpus[hart].current_thread` still holds `from_thread`!).
      - In `rt_hw_context_switch_to` before `rt_cpus_lock_status_restore` completes: `owner="new"` is `to_thread` (matching `a0 == &thread->sp` / `a1 == thread_addr` / `sp == thread_sp` and `thread.oncpu == hart`, even while `_cpus[hart].current_thread` is `NULL`!).
      - In `rt_hw_context_switch_interrupt`: BEFORE `LOAD sp, 0(a2)`: `a0` is outgoing `context` frame on `from_thread` (`a1 == &from->sp`, `_cpus[hart].current_thread == from_thread`), `a2 == &to->sp`, `a3 == to_thread`; AFTER `LOAD sp, 0(a2)`: `sp == to_thread->sp`, `owner="new"` is `to_thread` (`a3`/`a0 == to_thread`, `to_thread->oncpu == hart`).
      - Inside `rt_cpus_lock_status_restore`: unwind via DWARF CFI on `to_thread`'s stack to confirm caller return PC equals one of the 3 verified `call rt_cpus_lock_status_restore` return PCs in `rt_hw_context_switch_to` / `rt_hw_context_switch` / `rt_hw_context_switch_interrupt` and recovered `sp == to_thread->sp`, then decode `to_thread`'s saved frame!
      - Inside `rt_scheduler_do_irq_switch` (and `trap_entry`'s post-leave `mv sp, s0; mv a0, s0; call rt_scheduler_do_irq_switch`): `sp` is on the interrupted thread's stack below `s0`; CFI unwind to `trap_entry`'s call return recovers `s0` (`context`), proving `owner="old"` = `_cpus[hart].current_thread` and decoding the intact saved trap frame at `s0`!
      - Inside `rt_hw_context_switch_exit` with `rt_signal_check`:
        - At `signal-check-preamble` (`exit_start <= pc <= signal_check_call_pc`): `frame_base = snapshot.sp` at `mv a0, sp` else `snapshot.registers[10]` (`a0`), validating `sp` on thread stack (at `mv a0, sp`) or on current hart's IRQ stack (after stack switch).
        - Inside `rt_signal_check`: CFI unwind on current hart's IRQ stack proves return PC == `signal_check_return_pc` (`mv sp, a0`); if `a0` is saved/provable or thread's `sp` is intact, recover frame; otherwise fail closed with `scheduler-stage-ambiguous:rt_signal_check`.
        - At `mv sp, a0` (`signal_check_return_pc`): `frame_base = snapshot.registers[10]` (`a0`). If `frame_base == thread_sp`, decode normal saved frame. If `frame_base != thread_sp`, validate **controlled signal-frame injection**: `frame_base` in `[low, high - frame_bytes]`, decoded `epc == _signal_entry`, `ra == 0`, and saved `a0` (`frame_base + 10*W`) points inside `[low, high - frame_bytes]` to a readable saved frame; emit verified seed rooted at `_signal_entry` (or fail closed with `scheduler-signal-context-unproven` if any check fails!).
        - After `mv sp, a0` (`restore-window` / `restore-fpu-window` / `restore-sp-popped`): allow `snapshot.sp == thread_sp` OR validated signal-injected frame at `snapshot.sp`.
- **Rationale**: Accurately models every SMP ownership transition and signal-frame injection invariant from RT-Thread `v4.1.1` source without ever guessing or weakening fail-closed checks.
- **Alternatives considered**:
  - *Refusing stops inside C helpers (`rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, `rt_signal_check`) unconditionally*: Rejected because the prompt explicitly requires modeling `rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, and controlled `rt_signal_check`, and CFI linkage back to the verified assembly call site gives exact, non-heuristic proof.

### Decision 6: QEMU Fixtures for Both RTOSes

- **Choice**:
  - **FreeRTOS RISC-V FPU fixtures** (`ci/fixture/freertos/`):
    - Add `profiles/config/rv32-fpu/FreeRTOSConfig.h` (`configENABLE_FPU 1`) and `profiles/config/rv64-fpu/FreeRTOSConfig.h` (`configENABLE_FPU 1` + `TICK_TYPE_WIDTH_64_BITS`).
    - Update `ci/fixture/freertos/build.sh` target flags for `qemu-virt-rv32` + `rv32-fpu` (`-march=rv32imafdc_zicsr -mabi=ilp32d -mcmodel=medany`, testing 64-bit `fld`/`fsd` + `c.fldsp`/`c.fsdsp` on RV32, or `-march=rv32imafc_zicsr -mabi=ilp32f` testing `flw`/`fsw` + `c.flwsp`/`c.fswsp` — **choose `ilp32f` on `rv32-fpu` and `lp64d` on `rv64-fpu` so live QEMU covers BOTH `flw`/`fsw`/`c.flwsp`/`c.fswsp` (`F=4`, `132B` FPU block) AND `fld`/`fsd`/`c.fldsp`/`c.fsdsp` (`F=8`, `264B` FPU block)!**).
    - Update `profiles/board/qemu-virt-rv{32,64}/startup.s` (or `system_init.c`) under `#if configENABLE_FPU == 1` to set `mstatus.FS = Initial` (`0x2000`) at reset so boot code can execute FP instructions cleanly before `xPortStartFirstTask` (note `pxPortInitialiseStack` sets `MSTATUS_FS_CLEAN` on every task).
    - In `profiles/main.c` (guarded by `configENABLE_FPU == 1 && defined(__riscv)`): have one worker task (`gdr_fpu` or `worker1`) execute real floating-point arithmetic (`volatile float`/`double` multiply-add) before blocking so its saved frame has `mstatus.FS == Dirty` (`0x6000`), while another task (`worker2`) performs zero FP ops so its saved frame remains `mstatus.FS == Clean` (`0x4000`) — falsifying BOTH frame sizes in one live QEMU session!
  - **RT-Thread `rv64` `4.1.1` `fpu` fixture overlay** (`ci/fixture/rtthread/patches/rv64/4.1.1/fpu/`):
    - Enable `ARCH_RISCV_FPU` and `ARCH_RISCV_FPU_D` in `rtconfig.h`, port `FSTORE`/`FLOAD`/`FREGBYTES`/`rv_floatreg_t` into `libcpu/risc-v/virt64/cpuport.h` and `f0..f31` into `stack.h` (matching `common/cpuport.{h,c}`), enable `MSTATUS_FS` in `startup_gcc.S`, bump worker stack sizes from `1024` to `2048` bytes to accommodate `512B` FPU frames + nested calls cleanly, and exercise real `double` FP computation in worker threads.
  - **RT-Thread `rv64` `4.1.1` `smp` fixture overlay** (`ci/fixture/rtthread/patches/rv64/4.1.1/smp/`):
    - Enable `RT_USING_SMP`, `RT_CPUS_NR 2`, `RT_USING_SIGNALS` in `rtconfig.h`; bring up hart 1 in `startup_gcc.S` + `cpuport_smp.c` (following `k210/startup_gcc.S` + `k210/cpuport_smp.c`, using QEMU `virt` CLINT `MSIP` at `0x02000000 + 4 * hart` for `rt_hw_ipi_send` and handling `IRQ_M_SOFT` -> clear `MSIP` + `rt_scheduler_ipi_handler(0, RT_NULL)` in `interrupt.c`); pin a secondary-hart spinner thread to core 1 (`rt_thread_control(..., RT_THREAD_CTRL_BIND_CPU, ...)`) while core 0 runs deterministic fixture threads + a controlled signal-trigger test hook (`rt_signal_install` + `rt_thread_kill`).
    - Update `tests/support/rtthread_qemu_profiles.py` to pass `("-smp", "2")` when `spec.target == "rv64" and spec.config_variant == "smp"`.
    - Register the new lanes (`freertos/qemu-virt-rv32/11.3.1/rv32-fpu`, `freertos/qemu-virt-rv64/11.3.1/rv64-fpu`, `rtthread/rv64/4.1.1/fpu`, `rtthread/rv64/4.1.1/smp`) in `ci/testing/matrix.py`.
- **Rationale**: Choosing `ilp32f` on FreeRTOS `rv32-fpu` and `lp64d` on FreeRTOS `rv64-fpu` + RT-Thread `rv64` `fpu` gives live QEMU coverage of BOTH single-precision (`flw`/`fsw`/`c.flwsp`/`c.fswsp`) and double-precision (`fld`/`fsd`/`c.fldsp`/`c.fsdsp`) FP stacking, and `rv64` `smp` gives live dual-hart `-smp 2` coverage of SMP + `rt_signal_check`!

## Matrix Reconciliation Against Concrete Modules

| Matrix Cell | Owning Modules | Verification Lane |
| --- | --- | --- |
| Core RISC-V FP load/store decoding (`flw`/`fld`/`fsw`/`fsd` + RVC) | `src/core/insn_riscv.py` (`riscv_code_decoder`, `riscv_fp_frame_accesses`) | `test_insn_riscv.py`, `test_oracle_decoders.py` (Capstone RV32/RV64), Tier 1 mutation |
| Core conditional RISC-V trap frame layout (`mstatus.FS == Dirty`) | `src/core/backtrace/unwind_riscv.py` (`RiscvTrapFrameLayout`, `riscv_trap_transition_factory`) | `test_unwind_riscv.py` + live FreeRTOS `rv32-fpu` / `rv64-fpu` |
| FreeRTOS `rv32-fpu` (`ilp32f`) & `rv64-fpu` (`lp64d`) saved / last-PC / IRQ / fault / scheduler | `src/freertos/{stack_frame_profile.py,stackpc.py}`, `src/freertos/backtrace/{unwind.py,riscv_scheduler_switch.py,scheduler_seed_riscv.py,switch_runtime.py,unwind_context.py}` | Live QEMU `freertos/qemu-virt-rv32/11.3.1/rv32-fpu` & `freertos/qemu-virt-rv64/11.3.1/rv64-fpu` + unit tests |
| FreeRTOS `rv64if` (`F < W`), VPU (`configENABLE_VPU == 1`), pre-11.3.1 FPU, SMP | `src/freertos/stack_frame_profile.py`, `src/core/elf.py` | Unit fail-closed negative tests (`test_riscv_scheduler_switch.py`, `test_backtrace.py`) |
| RT-Thread `rv64` `ARCH_RISCV_FPU_D` (`512B`) saved / unstarted / IRQ / fault / scheduler | `src/rtthread/stack_frame_profile.py`, `src/rtthread/backtrace/{unwind.py,riscv_scheduler_switch.py,scheduler_seed_riscv.py,unwind_context.py}` | Live QEMU `rtthread/rv64/4.1.1/fpu` + unit tests |
| RT-Thread `rv32`/`rv64` `FPU_S`/`FPU_D` mismatch (`e310`) & synthetic variants | `src/rtthread/stack_frame_profile.py`, `src/rtthread/backtrace/{unwind.py,riscv_scheduler_switch.py}` | Unit tests (`test_riscv_scheduler_switch.py`, `test_riscv_trap_unwind.py`) |
| RT-Thread `rv64` `RT_USING_SMP` + `rt_signal_check` (`-smp 2`) | `src/rtthread/navigation.py`, `src/rtthread/backtrace/{riscv_scheduler_switch.py,scheduler_seed_riscv.py,unwind_context.py}` | Live QEMU `rtthread/rv64/4.1.1/smp` (`-smp 2`) + unit tests |
| Non-selected SMP hart (`smp-no-context`) | `src/rtthread/backtrace/unwind_context.py` (`_resolve_live_seed`, `_resolve_saved_seed`) | Live QEMU `rtthread/rv64/4.1.1/smp` (`-smp 2`) |
| Excluded/Deferred (`RV32E`, `V`, `RISCV_S_MODE`/`U_MODE`, vendor IRQs) | `src/core/elf.py`, `src/core/backtrace/unwind_riscv.py`, adapter profile verifiers | Existing & new unit fail-closed tests |

## Risks / Trade-offs

- **[Risk] Module size limit (`<= 1,500` lines) on `src/rtthread/backtrace/scheduler_seed.py` (1,446 lines) and `src/freertos/stack_frame_profile.py` (1,336 lines)** → **Mitigation**: Split `src/rtthread/backtrace/scheduler_seed.py` into `scheduler_seed_arm.py` + `scheduler_seed_riscv.py` and align `src/freertos/backtrace/scheduler_seed.py` -> `scheduler_seed_arm.py` right at the start of Stage 3, and keep `src/freertos/stack_frame_profile.py` `<= 1,500` lines (factoring RISC-V trap analysis into a pure sibling module if it approaches 1,450 lines), syncing `docs/dev/architecture.md` and `tests/coverage_mutation_tiers.json`.
- **[Risk] GCC assembler compression of `fsw`/`fsd`/`flw`/`fld` into `c.fswsp`/`c.fsdsp`/`c.flwsp`/`c.fldsp` under `rv32imafc` / `rv64imafdc`** → **Mitigation**: Decode all 8 compressed FP load/store forms into canonical `("flw"|"fld"|"fsw"|"fsd", freg, base, offset)` tuples in `core.insn_riscv` and verify against Capstone and real compiled fixture ELFs.
- **[Risk] RT-Thread `rv64` `4.1.1` `smp` secondary hart boot race or CLINT IPI hang under QEMU `virt -smp 2`** → **Mitigation**: Follow `k210/startup_gcc.S` + `k210/cpuport_smp.c` (`secondary_boot_flag` with `fence rw, rw` + `amoadd`/`amoswap` spinlock via `zaamo`/`zalrsc`), configure `CLINT_MSIP(hart)` (`0x02000000 + 4 * hart`) explicitly, and ensure secondary hart sets `mtvec = trap_entry` and `mstatus.FS` identically to hart 0 before entering `secondary_cpu_c_start`.
- **[Risk] RT-Thread `virt64` `fpu` stack overflow on `1024B` test worker stacks once frames grow from `256B` to `512B`** → **Mitigation**: Increase test fixture worker stack sizes to `2048B` in the `fpu` (and `smp`) overlay patches so nested calls + trap frames + signal frames stay comfortably within bounds.
- **[Risk] Tier 1 100% statement/branch coverage and `>= 95%` mutation kill rate across all touched Tier 1 modules (`insn_riscv.py`, `freertos/stack_frame_profile.py`, `freertos/stackpc.py`, `freertos/backtrace/{unwind,riscv_scheduler_switch,scheduler_seed_riscv,switch_runtime}.py`, `rtthread/stack_frame_profile.py`, `rtthread/backtrace/{unwind,riscv_scheduler_switch,scheduler_seed_riscv}.py`)** → **Mitigation**: Add targeted positive, boundary, and fail-closed negative unit tests at every stage and run `coverage_gate.py` + `python3 ci/test.py mutation --changed` before finishing.
