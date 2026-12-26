# Design

## Context

See [`proposal.md`](proposal.md) for motivation, scope, and the ISA × execution-context × RTOS matrix. Following the decoupled backtrace architecture (`refactor-backtrace-profile-layers`), GDR isolates pure ELF/metadata unwinding from RTOS saved-context selection (`<rtos>/stack_frame_profile.py`), saved-context slot decoding (`core/stack_frame_parser.py`, `<rtos>/backtrace/unwind.py`, `<rtos>/stackpc.py`), and scheduler-transition classification (`<rtos>/backtrace/{arm,riscv}_scheduler_switch.py`, `<rtos>/backtrace/scheduler_seed.py`, `freertos/backtrace/switch_runtime.py`). All of these pure host-side modules carry zero `gdb` dependency:

- [`core/elf.py`](../../../core/elf.py): `ElfImage.from_bytes` / `ElfImage.from_path`, `ElfImage.resolve_static_symbol` (unambiguous `.lto_priv.*`/`.constprop.*`/`.isra.*`/`.part.*` resolution), `ElfSection`, `CodeSymbol`, `cpu_of`, `Method`, `RegisterConvention` (`ARM_CONVENTION` with `r0..r15`; `RISCV_CONVENTION` with all 31 non-zero integer GPRs `x1..x31`), and hard parse/execution ceilings (`MAX_FRAMES = 64`, `MAX_CFI_OPCODES = 200_000`, `MAX_CFI_EXPRESSION_BYTES = 1024`, `MAX_CFI_EXPRESSION_STEPS = 4096`, `MAX_CFI_EXPRESSION_STACK = 64`, `MAX_CFI_EXPRESSION_READS = 32`, `MAX_CFI_EXPRESSION_READ_BYTES = 256`, `MAX_EHABI_OPCODES = 4096`, `MAX_STATE_DEPTH = 64`, `MAX_FRAME_READ = 4096`).
- [`core/backtrace/unwind.py`](../../../core/backtrace/unwind.py): `SeedFrame`, `UnwindFrame`, `UnwindResult`, `UnwindMetadata.from_elf`, and `unwind_chain` (with architectural FP/VFP target-register skipping for Arm `64..95`/`256..287` and RISC-V `32..63`, unconditional per-PC DWARF CFI override over post-prologue EHABI on `(sp, pc)` disagreement, and preservation of explicit fatal `ehabi-*` stop reasons when CFI returns `cfi-no-fde`).
- [`core/backtrace/unwind_cfi.py`](../../../core/backtrace/unwind_cfi.py): `CfaRule`, `RegisterRule`, `EncodedPointerContext`, `CfiRow`, `EhFrameHdr`, `CfiTable`, `parse_cfi_section`, and `parse_eh_frame_hdr`.
- [`core/backtrace/unwind_ehabi.py`](../../../core/backtrace/unwind_ehabi.py): `EhabiTable`, `parse_ehabi`, and `unwind_ehabi` (including VFP pop opcodes `0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7` with `ssss + cccc <= 15` range validation, compact model 0/1/2 word-aligned implicit finish, and stack-bounds checks).
- [`core/backtrace/unwind_expr.py`](../../../core/backtrace/unwind_expr.py): `evaluate_cfi_expression` (bounded integer DWARF 5 §2.5.1 evaluator rejecting `DW_OP_reg*`/`DW_OP_regx` and non-terminal `DW_OP_stack_value`).
- [`core/backtrace/unwind_leaf.py`](../../../core/backtrace/unwind_leaf.py): `LeafProof`, `prove_leaf_return` (`MAX_LEAF_INSTRUCTIONS = 32`, `MAX_LEAF_BYTES = 128`, `MAX_LEAF_SYMBOLS = 65536`), backed by [`core/insn_arm.py`](../../../core/insn_arm.py) (`decode_arm`), [`core/insn_thumb.py`](../../../core/insn_thumb.py) (`decode_thumb`), and [`core/insn_riscv.py`](../../../core/insn_riscv.py) (`riscv_code_decoder` with `__global_pointer$` relaxation support).
- [`core/stack_frame_parser.py`](../../../core/stack_frame_parser.py), [`rtthread/stack_frame_profile.py`](../../../rtthread/stack_frame_profile.py), [`freertos/stack_frame_profile.py`](../../../freertos/stack_frame_profile.py), [`rtthread/backtrace/unwind.py`](../../../rtthread/backtrace/unwind.py), [`freertos/backtrace/unwind.py`](../../../freertos/backtrace/unwind.py), [`rtthread/stackpc.py`](../../../rtthread/stackpc.py), and [`freertos/stackpc.py`](../../../freertos/stackpc.py): saved-context profile selection (`select_context`), slot decoding (`decode_profile_slots`, `decode_*saved_context`), and last-PC projection.
- [`rtthread/backtrace/arm_scheduler_switch.py`](../../../rtthread/backtrace/arm_scheduler_switch.py), [`rtthread/backtrace/riscv_scheduler_switch.py`](../../../rtthread/backtrace/riscv_scheduler_switch.py), [`rtthread/backtrace/scheduler_seed.py`](../../../rtthread/backtrace/scheduler_seed.py), [`freertos/backtrace/arm_scheduler_switch.py`](../../../freertos/backtrace/arm_scheduler_switch.py), [`freertos/backtrace/riscv_scheduler_switch.py`](../../../freertos/backtrace/riscv_scheduler_switch.py), [`freertos/backtrace/scheduler_seed.py`](../../../freertos/backtrace/scheduler_seed.py), and [`freertos/backtrace/switch_runtime.py`](../../../freertos/backtrace/switch_runtime.py): compiled scheduler-transition profiles, runtime `vTaskSwitchContext` stage resolution, and owner-consistent `SeedFrame` reconstruction.

Because every one of these modules takes pure `(ElfImage, Reader, registers)` inputs with zero GDB dependency, Unicorn 2.1.4 can drive all three verification pipelines in-process: (1) v1 pure `core.backtrace` differential fuzzing, (2) v2 BaseSAFE slice execution of `rt_hw_stack_init` / `pxPortInitialiseStack`, and (3) v2 Fuzzware MMIO/SysReg/CSR single-step execution across every instruction PC of RT-Thread and FreeRTOS scheduler-switch handlers.

### Empirical Unicorn 2.1.4 Capabilities Verified on HEAD

Empirical checks against pinned `unicorn==2.1.4` (`[dependency-groups].fuzz-smoke` and `ci/containers/Dockerfile.fuzz`) established the exact emulation capabilities and boundaries that shape Components 8 and 9:

| Capability | Unicorn 2.1.4 empirical result | Harness handling |
| --- | --- | --- |
| Arm Cortex-M CPU models | `UC_CPU_ARM_CORTEX_M0`, `UC_CPU_ARM_CORTEX_M3`, `UC_CPU_ARM_CORTEX_M4`, `UC_CPU_ARM_CORTEX_M33` all supported under `UC_MODE_THUMB \| UC_MODE_MCLASS` | Select exact model per ELF ISA (`armv6-m` -> M0, `armv7-m` -> M3, `armv7e-m` -> M4, `armv8-m.mainline` -> M33). |
| Arm Cortex-M system registers | `UC_ARM_REG_PSP`, `UC_ARM_REG_MSP`, `UC_ARM_REG_CONTROL`, `UC_ARM_REG_BASEPRI`, `UC_ARM_REG_PRIMASK`, `UC_ARM_REG_XPSR`, `UC_ARM_REG_IPSR`, `UC_ARM_REG_FPSCR` natively readable/writable; `mrs`/`msr` execute natively | Read/write natively from Unicorn state. |
| Armv8-M Mainline `PSPLIM` (`sysm=0x0B`) | `Cortex-M33` executes `msr psplim, rN` and `mrs rD, psplim` faithfully (round-trip verified `0x20000800 -> 0x20000800`), but `unicorn.arm_const` exposes **no** `UC_ARM_REG_PSPLIM` constant | Mirror `msr psplim, rN` writes inside the single-step `UC_HOOK_CODE` callback to track live `psplim` in lock-step with CPU execution. |
| Arm Cortex-M4 / M33 VFP (`vstmdb`/`vldmia`) | Enabling `CPACR` (`UC_ARM_REG_C1_C0_2` bits `[23:20]` set to `0xF`) + `UC_ARM_REG_FPEXC = 0x40000000` allows `vstmdb r1!, {s16-s31}` and `vldmia r1!, {s16-s31}` to execute natively | Enable FPU before emulation on FPU profiles; test both basic (`0xFFFFFFFD`) and extended (`0xFFFFFFED`) switch frames. |
| Arm `SCB` MMIO (`0xE000E000..0xE000F000`) | `mu.mmio_map(0xE000E000, 0x1000, r_cb, None, w_cb, None)` cleanly intercepts `SCB->ICSR` (`0xE000ED04`, `PENDSVSET = 0x10000000`), `SCB->VTOR`, `SCB->CCR`, `SCB->FPCCR` | Capture `ICSR.PENDSVSET` writes to trigger architectural PendSV hardware stacking onto `PSP` and handler entry. |
| Arm `bx EXC_RETURN` (`0xFFFFFFFD`/`0xFFFFFFED`) | Unicorn does **not** perform M-profile hardware exception unstacking; executing `bx lr` raises `UcError` (unmapped fetch at `0xFFFFFFFC`) | Assert final `pendsv-exception-return` / `svc-exception-return` stage right before `bx lr`, intercept the instruction in `UC_HOOK_CODE`, and perform Python architectural exception unstacking to verify resumed Task B state. |
| RISC-V RV32/RV64 CSRs & `mret` | `csrr`/`csrw` on `mepc`, `mstatus`, `mcause`, `mtvec` and `mret` execute natively (`mret` updates `pc = mepc` and `mstatus.MIE <- MPIE`) | Drive trap entry (`mcause`, `mepc`, `mstatus`, `pc = mtvec`) and let Unicorn step cleanly through `mret` back into resumed Task B. |

### Codebase Stress Points Under `-O2`, `-Os`, `-Ofast`, and `-flto`

| Compiler optimization / ABI pattern | Affected GDR module & contract | Expected stress / verification behavior |
| --- | --- | --- |
| **Shrink-wrapping** (`-fshrink-wrap`, enabled at `-O2`/`-Os`/`-Ofast`) | `core/backtrace/unwind.py` (`unwind_chain` unconditional per-PC DWARF CFI override over EHABI) | Moves prologue pushes past fast-path branches so PCs after `symbol.start` can have `sp == caller_sp` or partial frames. With `.debug_frame` present, per-PC CFI MUST override post-prologue EHABI whenever `(sp, pc)` disagrees; EHABI-only fast-path returns are recovered by `unwind_arm_epilogue`. |
| **Arm `.ARM.exidx` & non-async epilogue teardown** (`-O0`–`-Ofast` without `-fasynchronous-unwind-tables`) | `core/backtrace/unwind_epilogue.py` (`unwind_arm_epilogue`), `core/backtrace/unwind.py`, `core/insn_thumb.py`, `core/insn_arm.py` | `.ARM.exidx` encodes one post-prologue program per function, and non-async `.debug_frame` keeps the body CFA constant across the epilogue. Forward lookahead from exact halted Arm PCs recovers exact `(regs, caller_sp, caller_pc)` across `add sp`, `mov sp, fp`, `vpop`, Thumb-1 high-register restores (`mov r8..r11, r4..r7`), `pop`, `ldmia sp!`, `ldr_post`, and `bx lr` while failing closed on `IT`-block shadows, conditional A32 ops, branches, calls, and unknown instructions. |
| **Prologue entry (`lookup_pc == symbol.start`)** | `core/backtrace/unwind.py` (`ehabi_unexecuted_prologue`) | EHABI non-zero VSP delta or unpushed-frame read error at `symbol.start` records `ehabi-prologue-unexecuted` and defers to per-PC DWARF CFI or `prove_leaf_return`. |
| **Default linker `.ARM.exidx` entry merging** (without `-Wl,--no-merge-exidx-entries`) | `core/backtrace/unwind.py` (`(entry.start & ~1) == symbol.start`, `.debug_frame` fallback) | Adjacent functions sharing identical unwind programs merge into one `.ARM.exidx` row. Verifies `.debug_frame` recovers merged functions seamlessly when `-g` is present and flags EHABI-only merged gaps explicitly. |
| **`-fomit-frame-pointer`** | `core/backtrace/unwind.py` (`_unwind_frame_pointer`, `allow_frame_pointer`) | Reuses `r7` (Arm Thumb) or `s0`/`fp` (RISC-V) as a general-purpose register; verifies failed EHABI/CFI metadata (`has_metadata == True`) never falls back to `_unwind_frame_pointer`, and gap-only FP fallback rejects bogus values. |
| **Tail-call / sibcall optimization** (`-foptimize-sibling-calls` at `-O2`/`-Os`/`-Ofast`) | `core/backtrace/unwind.py`, `core/backtrace/unwind_epilogue.py` | Replaces `BL`/`JAL` + epilogue with `B`/`J` after popping the intermediate frame. The differential oracle tracks tail-call elision; forward epilogue lookahead refuses tail branches (`b`/`bx rN` with unpopped `rN`). |
| **Epilogue sharing, cold/hot splitting & `-flto` clones** (`-freorder-blocks-and-partition`, `-flto`) | `core/backtrace/unwind_cfi.py` (`CfiTable.row_for`, `DW_CFA_remember_state`/`restore_state`), `core/elf.py` (`resolve_static_symbol`) | Splits functions into `.text.unlikely` / `.cold` spans and clones static helpers (`.lto_priv.*`, `.constprop.*`, `.isra.*`). |
| **RISC-V `-msave-restore`** (common under `-Os`) | `core/backtrace/unwind_cfi.py` (`_parse_fde`, `_run_cfi`), `core/elf.py` (`RISCV_CONVENTION.live_registers` with all 31 GPRs `x1..x31`) | Replaces inline prologues/epilogues with `jal t0, __riscv_save_*` and `tail __riscv_restore_*`. Live seeds halted inside `__riscv_save_*` unwind cleanly whenever `libgcc` emits per-entry `return_column = 5` CFI. |
| **Arm VFP / FP callee-saves under `-Og`/`-Os`/`-Ofast` + hard/softfp ABI** | `core/backtrace/unwind_ehabi.py` (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`), `core/backtrace/unwind_epilogue.py` (`vldmia`), `core/backtrace/unwind.py` (`_is_ignored_fp_register`) | Hard-float functions preserving `d8-d15` across calls MUST unwind cleanly across both body and epilogue PCs; any unexpected `ehabi-opcode-unsupported` or `cfi-register-unsupported` is a true defect. |
| **RTOS initial-stack builders under `-O0`–`-Ofast`** | `rtthread/stack_frame_profile.py`, `freertos/stack_frame_profile.py` (`_riscv_initial_stack`), `core/stack_frame_parser.py` (`decode_profile_slots`), `<rtos>/backtrace/unwind.py` | Verifies compiled `rt_hw_stack_init` and `pxPortInitialiseStack` emit exact byte layouts matching declared `SavedStackContext` tables and exposes static recognizer `-O0` overfitting. |
| **RTOS scheduler-switch & trap handlers at every intermediate PC** | `<rtos>/backtrace/{arm,riscv}_scheduler_switch.py`, `<rtos>/backtrace/scheduler_seed.py`, `freertos/backtrace/switch_runtime.py` | Verifies every single instruction PC from switch request / trap entry through `bx EXC_RETURN` / `mret` produces exact constant call stacks for both outgoing and incoming tasks with a single monotonic ownership handoff. |

## Goals / Non-Goals

**Goals:**

- Catch silent compatibility defects in `core.backtrace` across real GCC `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-fshrink-wrap`, `-msave-restore`, and `-flto` codegen for Arm and RISC-V with zero false alarms from expected fail-closed limits.
- Eliminate Arm `.ARM.exidx` (and non-async `.debug_frame`) mid-epilogue unwind failures in production `core/backtrace/` with zero external dependencies, strict decoder-mnemonic-only implementation, and fail-closed `IT`/branch/conditional rejection.
- Execute real compiled `rt_hw_stack_init` and `pxPortInitialiseStack` binaries (from both cached fixtures and multi-opt slices) inside Unicorn to prove `select_context` + `decode_profile_slots` / `decode_*saved_context` parity and remove any `-O0` static recognizer overfitting.
- Exhaustively single-step every instruction PC of compiled Arm Cortex-M and RISC-V scheduler-switch and trap handlers inside Unicorn with SCB/SysReg/CSR/MMIO hooks to prove constant, owner-consistent `scheduler_seed` + `unwind_chain` recovery across all intermediate stages.
- Keep `angr`, `AFL++`, and `unicornafl` isolated inside `ci/containers/Dockerfile.fuzz` (`unicorn==2.1.4` confined to optional `[dependency-groups].fuzz-smoke`), keeping `pyproject.toml` `project.dependencies == []` and default `uv sync --group dev` free of fuzzing packages.

**Non-Goals:**

- Emulating full hardware NVIC priority preemption, SysTick timers, fault exception entry (`CFSR`/`HFSR`/`MMFAR`/`BFAR`, `FPCCR.LSPACT` lazy FPU stacking), live GDB wire/DWARF/macro probes, or RTOS kernel-object/heap navigation; those remain verified by live QEMU/GDB acceptance suites (`tests/integration/`).
- Replacing live QEMU/GDB `ValidationLevel = "live"` port gates in `docs/dev/boundary.md` or static `pyelftools`/`capstone` decoder oracles in `tests/unit/core/test_oracle_*.py`.
- Modifying `core/` to emit fuzzing telemetry or perform raw stack scanning / heuristic return guessing.

## Architecture

```text
+-----------------------------------------------------------------------------+
| v1 Core Unwind Fuzzing Pipeline (Stages 1-5, shipped)                       |
|   ci/fuzz/corpus/build.py -> ci/fuzz/seeds/synthesize.py (angr)             |
|   -> ci/fuzz/harness/runner.py (AFL++ + unicornafl + shadow_stack.py)       |
|   -> core.backtrace.unwind.unwind_chain (incl. v2 unwind_arm_epilogue!)     |
|   -> ci/fuzz/oracle.py & ci/fuzz/triage.py -> tests/unit/core/              |
+-----------------------------------------------------------------------------+

+-----------------------------------------------------------------------------+
| v2 Production Unwind Improvement (Stage 6)                                  |
|   core/insn_thumb.py & core/insn_arm.py (minimal epilogue mnemonics)        |
|   -> core/backtrace/unwind_epilogue.py::unwind_arm_epilogue                 |
|      - Exact halted Arm PC (lookup_pc == pc) on .ARM.exidx-covered function |
|      - Backward Thumb-2 IT-shadow rejection + A32 cond == "al" guard        |
|      - Straight-line bounded lookahead (<= MAX_EPILOGUE_LOOKAHEAD insns)    |
|      - Exact simulation of add_sp / mov sp,fp / vldmia / pop / ldmia /      |
|        ldr_post / Thumb-1 high-reg mov / terminal return over [low, high)   |
|   -> core/backtrace/unwind.py (supersedes stale post-prologue EHABI /       |
|      constant-CFA non-async .debug_frame rows on exact Arm epilogue PCs)    |
+-----------------------------------------------------------------------------+

+-----------------------------------------------------------------------------+
| v2 BaseSAFE Slice-and-Harness Initial-Stack Verifier (Stage 7)              |
|   Inputs: cached fixture ELFs (ci/.cache/fixtures/) + multi-opt port slices |
|   ci/fuzz/slice_init.py (Unicorn 2.1.4)                                     |
|   -> Execute rt_hw_stack_init / pxPortInitialiseStack with canary args &    |
|      swept stack alignment on fill-initialized synthetic task stack         |
|   -> Differential check against select_context + decode_profile_slots +     |
|      decode_*saved_context + stackpc (pc, arg0, lr, sp, source=="unstarted")|
+-----------------------------------------------------------------------------+

+-----------------------------------------------------------------------------+
| v2 Fuzzware MMIO/SysReg/CSR Single-Step Switch Verifier (Stage 8)           |
|   Inputs: cached RT-Thread & FreeRTOS fixture ELFs (M0/M3/M4F/M33/RV32/64)  |
|   ci/fuzz/switch_step.py (Unicorn 2.1.4 + SCB/SysReg/CSR/CLINT MMIO hooks)  |
|   -> Build Task A (expected_stack_A) & Task B (expected_stack_B) in RAM     |
|   -> Single-step EVERY PC across switch/trap/vTaskSwitchContext/restore     |
|   -> At EVERY PC (before execution): run *_scheduler_switch +               |
|      switch_runtime + scheduler_seed + unwind_chain for active & inactive   |
|      tasks; assert constant call stacks, single old->new transition, 0 gaps |
+-----------------------------------------------------------------------------+
```

### Component 1: Target & Optimization Corpus Builder (`ci/fuzz/corpus/`)

Compiled with GDR's pinned xPack GCC toolchains (matching [`ci/containers/Dockerfile`](../../../ci/containers/Dockerfile): `arm-none-eabi-gcc 15.2.1-1.1` and `riscv-none-elf-gcc 15.2.0-1`), resolving toolchains either from container `/opt/xpack-*` paths or host `ci/.cache/tools/<host_id>/`:

1. **Targeted C and Assembly Micro-Benchmarks (`ci/fuzz/corpus/targets/`)**: shrink-wrapping, Arm VFP `d8-d15` callee-save spills, deep/mutual recursion, tail-call chains, dynamic stack alignment & VLAs, cold/hot splitting & `-flto` static clones, scalar/non-scalar leaf helpers with `$d` literal pools, RISC-V `-msave-restore`, and stripped / partial-metadata / merged-EXIDX variants.
2. **Extracted Pure RTOS Function Slices**: self-contained list/heap/queue helpers compiled under `-Og`/`-Os`/`-Ofast`, expanded in Stage 7 with standalone multi-opt `rt_hw_stack_init` and `pxPortInitialiseStack` slices under `ci/fuzz/corpus/rtos_slices/`.

**Target ISA × Optimization Matrix**:

| Target Cell | Compiler & ISA / ABI Flags | Optimization & Unwind Toggles |
| --- | --- | --- |
| `armv6m-thumb1` | `arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb -mfloat-abi=soft` | `{-O0, -Og, -O2, -Os, -Ofast}` × `{-funwind-tables, -fno-unwind-tables}` × `{-fomit-frame-pointer, -fno-omit-frame-pointer}` |
| `armv7m-thumb2` | `arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -mfloat-abi=soft` | Same + `-fshrink-wrap`, `-freorder-blocks-and-partition`, `-flto`, default vs. `--no-merge-exidx-entries` |
| `armv7em-fpu` | `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard` | `{-O0, -Og, -Os, -Ofast}` × `-funwind-tables` (expects clean VFP `d8-d15` EHABI/CFI + epilogue unwinding) |
| `armv8m-mainline` | `arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -mfloat-abi=soft` | `{-Og, -O2, -Os, -Ofast}` × `-funwind-tables` |
| `armv7a-a32` | `arm-none-eabi-gcc -mcpu=cortex-a9 -marm -mfloat-abi=soft` | `{-O2, -Os, -Ofast}` (`allow_frame_pointer=False`) |
| `rv32-ilp32` | `riscv-none-elf-gcc -march=rv32imac_zicsr -mabi=ilp32` | `{-O0, -Og, -O2, -Os, -Ofast}` × `{-msave-restore, -mno-save-restore}` × `{-funwind-tables, -fasynchronous-unwind-tables}` + `-flto` |
| `rv64-lp64` | `riscv-none-elf-gcc -march=rv64imac_zicsr -mabi=lp64` | Same + `--eh-frame-hdr` (`PT_GNU_EH_FRAME` / `.eh_frame_hdr` binary-search dispatch) |

### Component 2: Seed & State Synthesis (`ci/fuzz/seeds/` via `angr`)

Runs offline once per built corpus cell (`angr.Project(..., auto_load_libs=False)` + `CFGFast` + bounded `SimulationManager` with `DFS` + `LoopSeer` and step/wall-clock ceilings), falling back to deterministic handcrafted seed vectors on solver timeout or when `angr` is unavailable, and caching SHA-256-deduplicated seeds and `sites.json` under `ci/.cache/fuzz/seeds/<cell>/`.

### Component 3: Concrete Execution & Ground-Truth Call-Stack Oracle (`AFL++` + `unicornafl`)

Loads corpus ELF sections and a 64 KiB `0xA5`-filled stack into Unicorn/`unicornafl`, pre-decodes call/return/tail-branch addresses in `ci/fuzz/shadow_stack.py`, captures full architectural GPRs (`r0..r15` on Arm; `x1..x31` on RISC-V) plus bounded stack memory and shadow call stack at sampled stop PCs, resets all GPRs and `XPSR`/`CPSR` between executions, and calls `core.backtrace.unwind.unwind_chain` in-process with zero `gdb` import.

### Component 4: Differential Oracle & Defect Classification (`ci/fuzz/oracle.py`)

Separates true unwinder defects (uncaught exception, wrong caller PC, false `complete=True`, budget/depth/loop/illegal-FP violation, unexpected refusal on valid covered integer or Arm VFP frames) from documented fail-closed telemetry buckets (`tail-call-elided`, `stripped-unwind-gap`, `cfi-expression-register-location`, `libgcc-no-unwind-info`, `libgcc-save-restore-shared-fde`, `max-depth-truncation`, `metadata-mutation-refusal`).

**Stage 6 Oracle Tightening**: Once Component 7 (`unwind_arm_epilogue`) lands, Arm epilogue PCs inside `.ARM.exidx`-covered functions (both in `no-debug-frame` EHABI-only cells and in default non-async `-O2`/`-Os`/`-Ofast` cells) MUST unwind cleanly as `pass` rather than being excused into `ehabi-only-debug-frame-gap` or `non-async-epilogue-gap`. Only genuinely non-epilogue EHABI-only pre-prologue PCs (after `symbol.start` in shrink-wrapped code) and RISC-V non-async epilogues remain in their narrowed fail-closed buckets.

### Component 5: Triage, Minimization & Regression Promotion (`ci/fuzz/triage.py`)

Deduplicates findings by `(isa, opt_flags, defect_kind, failing_symbol_or_stop_reason, normalized_opcode_signature)`, minimizes triggering input buffers via `afl-tmin` or deterministic delta-minimization, persists minimal snapshot JSON under `ci/.cache/fuzz/findings/<cell>/<finding-id>/`, and exports standalone deterministic `pytest` regressions under `tests/unit/core/`.

### Component 6: Container & CI Integration (`ci/containers/Dockerfile.fuzz`, `.cnb.yml`)

- Builds on `debian:trixie-slim` + pinned xPack ARM/RISC-V GCC, `AFL++`, `unicornafl` (ARM + RISC-V), and isolated `/opt/fuzz-venv` (`angr`, `unicornafl`, `capstone`), registered as `--profile fuzz` in `ci/testing/{cli,containers}.py`.
- Optional host group `[dependency-groups].fuzz-smoke = ["unicorn==2.1.4"]` in `pyproject.toml` supports host deterministic runs (`--mode smoke`, `--mode init-slice`, `--mode switch-step`) without polluting `project.dependencies` or default `dev`.
- CNB pipeline `fuzz-unwind` executes on PR, `main` push, and manual `web_trigger` (`.cnb/web_trigger.yml` `FUZZ_DURATION`), auto-scaling workers to runner cores (`--jobs auto` honoring cgroup v1/v2 quotas), printing full summaries directly to console, and uploading `ci/.cache/fuzz-unwind-bundle.tar.gz` via `cnbcool/attachments:latest`.

### Component 7: Production Arm EHABI Epilogue Forward Lookahead (`core/backtrace/unwind_epilogue.py`)

#### Motivation & Trigger Scope

`.ARM.exidx` encodes a single post-prologue unwind program per function, and default `arm-none-eabi-gcc` builds without `-fasynchronous-unwind-tables` emit a single body CFA in `.debug_frame` that does not update across epilogue teardown instructions. When halted at an exact instruction PC (`lookup_pc == pc`, i.e., frame 0 or an exact exception-resumed frame — NEVER a call-return `caller_pc - 1` frame) inside an `.ARM.exidx`-covered Arm function (`symbol is not None`, `(entry.start & ~1) == symbol.start`, `not entry.cant_unwind`):

1. **EHABI-only build** (no `.debug_frame` row for `lookup_pc`): run `unwind_arm_epilogue(...)` directly; if it returns a valid `EpilogueProof`, its `(regs, sp, pc)` supersedes post-prologue `unwind_ehabi` (when halted at the first epilogue instruction, both agree; when halted mid-epilogue after partial teardown, lookahead recovers the exact remaining frame while `unwind_ehabi` would overshoot).
2. **`.ARM.exidx` + non-async `.debug_frame`**: if `.debug_frame` has a row at `lookup_pc` AND a row at `epilogue.return_pc` whose `cfa` and `return_register` rule are **identical** (`row_at_pc.cfa == row_at_ret.cfa` and `row_at_pc.registers.get(14) == row_at_ret.registers.get(14)`), GCC emitted non-async body-only CFI across the epilogue; if `unwind_arm_epilogue` succeeds and disagrees with the stale body CFI (or stale CFI/EHABI failed), `unwind_arm_epilogue` supersedes it. If `.debug_frame` HAS per-PC async CFI (`row_at_pc != row_at_ret`), per-PC DWARF CFI stays authoritative!

#### Exact Forward-Lookahead Algorithm & Fail-Closed Guards

`unwind_arm_epilogue(elf, pc, *, sp, regs, read, stack_low, stack_high, endian, max_instructions=MAX_EPILOGUE_LOOKAHEAD)` lives in new pure module `core/backtrace/unwind_epilogue.py` (`<= 350` lines) and obeys every GDR safety invariant:

1. **Function Boundary & ISA State**:
   - Resolve `symbol = elf.function_containing(pc)` (refuse if `None`, zero-size, unreadable, or `pc` outside `[symbol.start, symbol.end)`).
   - Determine Thumb vs. A32 strictly from `cpu_of(elf)` and `symbol.thumb` (matching `unwind_leaf.py`: Armv7-A requires explicit `symbol.thumb in (True, False)`; M-profile requires `symbol.thumb is not False`).
2. **Conditional Execution / Thumb-2 `IT`-Shadow Rejection (Zero False Positives)**:
   - **A32**: every decoded instruction in the lookahead window MUST satisfy `instruction.operands.get("cond") == "al"`. Any conditional instruction immediately aborts lookahead (`return None`).
   - **Thumb-2**: first, encountering an `it` instruction inside the forward window immediately aborts lookahead. Second, **backward `IT`-shadow check**: scan every halfword address `probe` in `[max(symbol.start, pc - 14), pc)` (step 2); if `decode_thumb16(probe, hw).mnemonic == "it"`, compute the architectural IT block instruction count `n in 1..4` from `mask` (position of lowest set bit in `mask[3:0]`), decode `n` instructions forward from `probe + 2`, and if ANY instruction in that IT block lands at or overlaps `pc`, **abort lookahead immediately (`return None`)**. This guarantees zero false positives on conditional early returns (`itt eq; popeq {r4, pc}`) without needing `xPSR.ITSTATE` in `SeedFrame.regs`.
3. **Bounded Straight-Line Symbolic Epilogue Execution (`max_instructions`)**:
   - Initialize `sim_sp = sp`, `sim_regs = dict(regs)`, `popped_regs: set[int] = set()`, `step_count = 0`, `addr = pc`.
   - Loop while `step_count < max_instructions` and `addr < symbol.end`:
     - Decode strictly via `core.insn_thumb.decode_thumb` or `core.insn_arm.decode_arm` (zero raw bitmask checks in `core/backtrace/`!). Refuse on error string or `mnemonic == "other"`.
     - Admit ONLY the following closed epilogue instruction subset:
       - **SP immediate release**: Thumb `add_sp`, Thumb-2 `add`/`addw` with `rd == 13, rn == 13, imm > 0`, A32 `add` with `rd == 13, rn == 13, immediate > 0` → `sim_sp += imm` (must remain 4-byte aligned and `<= stack_high`).
       - **FP/VLA SP teardown**: `mov` with `rd == 13, rm in (7, 11)` or `sub`/`subw` with `rd == 13, rn in (7, 11)` → ONLY when `rn`/`rm` is known in `sim_regs`, resulting `new_sp >= sim_sp`, 4-byte aligned, and within `[stack_low, stack_high]`; otherwise abort!
       - **Integer stack pops**: Thumb-1 `pop {reglist}`, Thumb-2 `ldmia` (`rn == 13, wback == True`), A32 `ldmia` (`rn == 13, wback == True, user_bank == False`), Thumb-2 `ldr_post` (`rn == 13, imm >= 4`), A32 post-index `ldr` (`rn == 13, pre == False, up == True, byte == False, offset >= 4`):
         - Read each listed register in ascending index order from `[sim_sp, sim_sp + 4)` via `read_slot(..., stack_low=stack_low, stack_high=stack_high)` (refuse immediately on `None` / out-of-bounds).
         - Advance `sim_sp` by `4 * count` (or `imm`/`offset` for single `ldr_post`). Record every loaded register in `sim_regs` and `popped_regs`.
         - If `15` (`pc`) is in the loaded registers: return `EpilogueProof(regs=sim_regs, sp=sim_sp, pc=sim_regs[15], return_pc=addr, insns_scanned=step_count + 1, ...)`!
       - **VFP stack pops**: Thumb-2 / A32 `vldmia` (`rn == 13`) → compute `delta = count * (4 if single else 8)`, validate `stack_low <= sim_sp` and `sim_sp + delta <= stack_high`, advance `sim_sp += delta` (matching `unwind_ehabi.py` VFP VSP advance without altering integer GPRs).
       - **Register-to-register restores / return-value moves**: `mov rd, rm` (covers Armv6-M Thumb-1 `mov r8..r11, r4..r7` and `mov r0, r4` and `mov pc, lr`):
         - If `rd == 15`: admit ONLY if `rm == 14` (and `14 in sim_regs`) → terminate return with `sim_regs[14]`.
         - If `rd == 13`: handled by FP/VLA teardown rule above.
         - Otherwise copy `sim_regs[rm]` to `sim_regs[rd]` if `rm in sim_regs` (else remove `rd` from `sim_regs`), and preserve `popped_regs` membership if `rm in popped_regs`.
       - **Harmless caller-saved return-value setup (`r0..r3, r12` only, no SP/LR/callee-saved writes, no stores)**: `nop`, `mov_imm`, `movw`, `movt`, `adds`, `subs`, `lsls`, `lsrs`, `asrs`, `uxtb`, `uxth`, `sxtb`, `sxth`, `ldr_imm` (non-writeback, `rt in {0, 1, 2, 3, 12}`), `ldr_literal` (`rt in {0, 1, 2, 3, 12}`) → drop `rd`/`rt` from `sim_regs` & `popped_regs` and advance `addr += size`.
       - **Indirect return via link register**: `bx rm`:
         - Admit when `rm == 14` (using `sim_regs.get(14)`), OR on Thumb-1 when `rm in (0, 1, 2, 3)` AND `rm in popped_regs` (GCC Armv6-M `pop {r3}; bx r3` epilogue!). NEVER admit an arbitrary unpopped `bx rN` (which could be an indirect tail call!).
         - Return `EpilogueProof` with `pc = sim_regs[rm]`, `sp = sim_sp`.
       - **Everything else** (`b`, `b_cond`, `bl`, `blx`, `cbz`, `cbnz`, `it`, `str*`, `push`, `stmdb`, `sub_sp`, `other`, writes to `r4..r11` by non-pop/non-mov ops): abort immediately (`return None`).
4. **Minimal Decoder Extensions (Keeping Decoders Own All Bitmasks)**:
   - `core/insn_thumb.py`: add `addw` (`0xF200`, T4 12-bit imm), `sub` (`0xF1A0`, T3 modified imm), `subw` (`0xF2A0`, T4 12-bit imm), Thumb-16 SP-relative `ldr_imm` (`0x9800..0x9FFF`, `rt = (hw >> 8) & 7, rn = 13, imm = (hw & 0xFF) * 4`), and Thumb-2 register `mov` (`0xEA4F`, `orr rd, r15, rm` with shift 0).
   - `core/insn_arm.py`: add A32 `vldmia` (`cond != nv`, `word & 0x0FBF0E00 == 0x0CB00A00` covering double `0xB` and single `0xA` `vpop` with writeback).
   - Cross-verify every new mnemonic against `capstone` in `tests/unit/core/test_oracle_decoders.py`!
5. **Lookahead Depth (`MAX_EPILOGUE_LOOKAHEAD = 8`)**:
   - Thumb-2 / A32 epilogues take `1..4` instructions (`[add sp]; [vpop]; pop {..., pc}` or `pop {..., lr}; bx lr`).
   - Armv6-M Thumb-1 functions spilling `r8..r11` emit **7–8 instructions** (observed directly in v1 fuzzing of `save_restore_stress` under `armv6m-thumb1-O2-omitfp`: `add sp, #20; pop {r4-r7}; mov r8, r4; mov r9, r5; mov r10, r6; mov r11, r7; pop {r4-r7, pc}` — plus `pop {r3}; bx r3` = 8).
   - Fixed bounded ceiling `MAX_EPILOGUE_LOOKAHEAD = 8` (hard ceiling `<= 32` bytes) stays trivial in cost while recovering 100% of both Thumb-2/A32 (`1..4` insns) and Armv6-M Thumb-1 (`5..8` insns) epilogues.
6. **Method & Evidence Reporting**:
   - Add `"epilogue"` to `Method` in `core/elf.py` (parallel to `"leaf"`), recording `evidence=("arm-epilogue-lookahead <isa> <sym>+<off> (<n> insns)",)` on `UnwindFrame`. Existing `vscode/src/snapshot.ts` treats `method` as an open string, so JSON consumers stay 100% compatible without a schema bump.

### Component 8: BaseSAFE Slice-and-Harness Initial-Stack Verifier (`ci/fuzz/slice_init.py`)

#### Dual Target Sources

1. **Real Compiled Fixture ELFs (`ci/.cache/fixtures/`)**:
   - Discovers built RT-Thread (`microbit`, `mps2-an385`, `mps2-an505`, `cortex-a9` `3.1.x`/`4.x`, `rv32`, `rv64`) and FreeRTOS (`microbit`, `mps2-an385` `10.3.1`–`11.1.0`, `mps2-an386` `soft`/`softfp`/`fpu`, `mps2-an505` `full`/`fpu`, `qemu-virt-rv32`, `qemu-virt-rv64`) ELFs.
   - Extracts `rt_hw_stack_init` or `pxPortInitialiseStack` directly from each ELF (mapping `.text`/`.rodata`/`.data`/`.bss` into Unicorn with zero peripheral setup).
2. **Multi-Optimization Standalone Port Slices (`ci/fuzz/corpus/rtos_slices/`)**:
   - Compiles faithful RT-Thread `rt_hw_stack_init` (M0/M3/M4F/M33/A9/RV32/RV64) and FreeRTOS `pxPortInitialiseStack` (CM0/CM3/CM4F/CM33/RV32/RV64) plus minimal companion switch symbols across **`-O0`, `-Og`, `-O2`, `-Os`, `-Ofast`** (`-fomit-frame-pointer`, `-msave-restore`, `-flto`).
   - Ensures every optimization level — not just `-O0`/`-Og` QEMU fixtures — exercises both concrete Unicorn execution AND static `<rtos>/stack_frame_profile.py::select_context` recognition!

#### Concrete Slice Execution & Differential Oracle

For each target ELF/slice and each swept stack-top alignment (`stack_high`, `stack_high - 4`, `stack_high - 8`):

1. **Setup**: Map a 4 KiB synthetic task stack `[stack_low, stack_high)` pre-filled with the RTOS's real stack fill byte (`0x23` on RT-Thread, `0xA5` on FreeRTOS), plus a separate 4 KiB caller stack for running the initializer itself. Seed `mstatus` (`0x1880`) on RISC-V so `csrr` inside `pxPortInitialiseStack` produces a realistic M-mode value.
2. **ABI Invocation**:
   - **RT-Thread**: `rt_hw_stack_init(tentry=CANARY_ENTRY, parameter=CANARY_PARAM, stack_addr=top_in, texit=CANARY_EXIT)` in `r0..r3` (Arm) or `a0..a3` (RISC-V); `LR`/`ra = RETURN_SENTINEL`.
   - **FreeRTOS**: detect 3-arg `(pxTopOfStack, pxCode, pvParameters)` vs. 4-arg Armv8-M Mainline `(pxTopOfStack, pxEndOfStack=stack_low, pxCode, pvParameters)` from port profile / DWARF prototype, set `r0..r3` or `a0..a2`, and run until `RETURN_SENTINEL` (hard ceiling `4_000` instructions).
3. **Differential Assertions against GDR Production Code**:
   - Call `<rtos>.stack_frame_profile.select_context(elf, ...)` → assert `selection.reason == "ok"` and `selection.context is not None`. Any rejection on a valid `-O2`/`-Os`/`-Ofast` slice flags **static recognizer `-O0` overfitting**!
   - Select the active profile (`decode_armv7em_saved_context` / `decode_armv8m_mainline_saved_context` / `decode_cm4f_saved_context` / `decode_cm33_saved_context` / `decode_saved_context`) and ALSO invoke `core.stack_frame_parser.decode_profile_slots` directly on Unicorn's returned `r0`/`a0` (`top_of_stack`) and task stack bytes.
   - Assert:
     - `stack_low <= top_of_stack < stack_high` and `decoded.sp <= stack_high` matches expected aligned top.
     - `decoded.code_pc == normalize_pc(CANARY_ENTRY)`.
     - `decoded.registers[arg0_reg] == CANARY_PARAM` (`r0` on Arm, `a0`/`x10` on RISC-V).
     - `decoded.lr` matches `CANARY_EXIT` (RT-Thread) or `prvTaskExitError` / `xTaskReturnAddress` / `0` (FreeRTOS, cross-checked against `riscv_zero_lr_sentinel(elf)`).
     - `seed.source == "unstarted"` (verifying `fill_word` / `initial_registers` / `xPSR == 0x01000000` / `PSPLIM` / `EXC_RETURN` / `CPSR` invariants).
     - `<rtos>.stackpc` returns `SavedPc(pc=normalize_pc(CANARY_ENTRY), how="started" | "unstarted")`.
4. **Static Recognizer Audit Scope**:
   - Explicitly audit `freertos/stack_frame_profile.py::_riscv_initial_stack` (abstract interpreter on `pxPortInitialiseStack`) and `rtthread/stack_frame_profile.py` against all `-O0`–`-Ofast` compiled slices and relax any brittle register-allocation / instruction-selection assumption uncovered while keeping fail-closed rejection of mismatched layouts intact.

### Component 9: Fuzzware MMIO/SysReg/CSR Single-Step Scheduler-Switch Verifier (`ci/fuzz/switch_step.py`)

#### Two-Task Synthetic World on Real Compiled Fixture ELFs

For every supported fixture ELF (RT-Thread Armv6-M `microbit`, Armv7-M `mps2-an385`, Armv8-M `mps2-an505`, RV32 `rv32`, RV64 `rv64`; FreeRTOS Armv6-M `microbit`, Armv7-M `mps2-an385`, Armv7E-M `mps2-an386` `soft`/`fpu`, Armv8-M `mps2-an505` `full`/`fpu`, RV32 `qemu-virt-rv32`, RV64 `qemu-virt-rv64`):

1. **ELF & Stack World**: Map all `PT_LOAD`/`SHF_ALLOC` segments into Unicorn RAM/ROM. Allocate two disjoint 4 KiB task stacks (`Task A`: `[low_A, high_A)`, `Task B`: `[low_B, high_B)`) and a 4 KiB IRQ/MSP stack (`[irq_low, irq_high)`).
2. **Real Multi-Frame Ground-Truth Call Stacks (`expected_stack_A`, `expected_stack_B`)**:
   - Construct valid 2–3 frame call chains on `Task A`'s and `Task B`'s stacks using real functions in the fixture ELF whose DWARF/EHABI unwind tables resolve cleanly via `UnwindMetadata.from_elf(elf)` (verified via a pre-flight `unwind_chain` assertion before starting the switch trace!).
   - Place Task B's saved switch frame at `top_B` (testing BOTH a previously-switched multi-frame Task B AND an unstarted initial-stack Task B, plus FPU extended `0xFFFFFFED` vs. basic `0xFFFFFFFD` frames on M4F/M33!).
3. **RTOS Kernel Globals & TCB Wiring**:
   - Populate minimal valid TCB structs (`rt_thread::sp` + `entry` + `stack_addr` + `stack_size` for RT-Thread; `tskTaskControlBlock::pxTopOfStack` + `pxStack` + `pxEndOfStack` + `pxReadyTasksLists` / `uxTopReadyPriority` for FreeRTOS) at real ELF symbol addresses (`rt_current_thread`, `rt_interrupt_from_thread`, `rt_interrupt_to_thread`, `rt_thread_switch_interrupt_flag`, `rt_trustzone_current_context`, `pxCurrentTCB`, `xISRStackTop`, `xCriticalNesting`, `uxSchedulerSuspended`).
   - Because `pxReadyTasksLists` and `uxTopReadyPriority` are validly populated, FreeRTOS's real compiled `vTaskSwitchContext` executes natively inside Unicorn from entry to return — exercising `freertos/backtrace/switch_runtime.py` at **every single PC** inside `vTaskSwitchContext`!

#### Architecture-Specific MMIO / SysReg / CSR Hooks

- **Arm Cortex-M (`M0`/`M3`/`M4`/`M33`)**:
  - `mu.mmio_map(0xE000E000, 0x1000, ...)`: services `SCB->ICSR` (`0xE000ED04`, recording `PENDSVSET`), `SCB->VTOR` (`0xE000ED08`), `SCB->CCR` (`0xE000ED14`, `STKALIGN = 1 << 9`), `SCB->CPACR` (`0xE000ED88`), `SCB->FPCCR` (`0xE000EF34`).
  - **PendSV Entry Simulation**: When `rt_hw_context_switch` finishes `bx lr` after setting `ICSR.PENDSVSET` (or directly entering `PendSV_Handler` for FreeRTOS), push the architectural 8-word basic (or 26-word extended FPU) hardware exception frame for Task A onto `PSP`, switch active `SP` to `MSP`, set `IPSR = 14`, `LR = 0xFFFFFFFD` (or `0xFFFFFFED`), and jump to `PendSV_Handler`.
  - **M33 `PSPLIM` Mirroring**: In `UC_HOOK_CODE`, decode `msr psplim, rN` (`sysm == 0x0B`) via `core.insn_thumb.decode_thumb` and update `harness.psplim = mu.reg_read(rN)` immediately after the instruction executes.
  - **`EXC_RETURN` Exit Interception**: Right before executing `bx lr` when `LR & 0xF0000000 == 0xF0000000`, verify the final `pendsv-exception-return` / `svc-exception-return` stage, stop Unicorn, perform architectural exception unstacking in Python from `PSP`, and assert the unstacked Task B registers & `PC` match `expected_stack_B[0]`!
  - Also trace `SVC_Handler` (FreeRTOS first-task start) and `rt_hw_context_switch_to` (RT-Thread first-task start) using the same mechanism.
- **RISC-V (`RV32`/`RV64`)**:
  - Map CLINT/PLIC peripheral ranges discovered from ELF/board profile via `mu.mmio_map` returning deterministic interrupt-claim/ack values (or benign zeros for timer compare).
  - Trace three real paths:
    1. **RT-Thread cooperative switch**: `rt_hw_context_switch(&tcb_A.sp, &tcb_B.sp)` → `rt_hw_context_switch_exit` → `mret` into Task B.
    2. **RT-Thread async IRQ switch**: enter `trap_entry` with `mcause = (1 << (XLEN - 1)) | 7`, `mepc = task_A_pc`, `mstatus = 0x1880` (with `rt_thread_switch_interrupt_flag = 1`, `rt_interrupt_from_thread`, `rt_interrupt_to_thread` set by stubbed/real trap handler) → `mret` into Task B.
    3. **FreeRTOS sync yield (`ecall`, `mcause = 11`, `mepc = task_A_ecall_pc`) & async timer IRQ (`mcause = (1 << (XLEN - 1)) | 7`)**: enter `freertos_risc_v_trap_handler` → `vTaskSwitchContext` → `processed_source` → `mret` into Task B, plus `xPortStartFirstTask` → `ret` into Task B!

#### Exhaustive Per-PC Invariant Oracle

At **every single instruction PC** visited inside `UC_HOOK_CODE` (*before* the instruction executes, matching GDB breakpoint semantics):

1. Capture full architectural registers (`r0..r15`, `PSP`, `MSP`, `xPSR`, `CONTROL`, `PSPLIM`, `BASEPRI`, `PRIMASK` on Arm; `x1..x31`, `pc`, `mepc`, `mcause`, `mstatus`, `mtvec` on RISC-V) and RAM snapshot.
2. Run GDR's exact pure scheduler classifier + runtime switch resolver + `scheduler_seed` builder + `unwind_chain`:
   - **RT-Thread**: `build_profile` / `build_riscv_profile` → `classify_stage` / `classify_riscv_stage` → `build_stage_seed` / `build_riscv_stage_seed` → `unwind_chain`.
   - **FreeRTOS**: `build_profile` / `build_riscv_profile` → `classify_stage` / `classify_riscv_stage` → `resolve_arm_switch_runtime_stage` / `resolve_riscv_switch_runtime_stage` (when inside `vTaskSwitchContext`) → `build_stage_seed` / `build_riscv_stage_seed` → `unwind_chain`.
3. **Assert Four Strict Invariants at Every PC**:
   - **Invariant 1 (Zero Unclassified PC Gaps)**: Every executed PC inside verified switch/trap/switch-runtime symbols MUST either classify into a named stage OR fall inside an explicitly declared `refused_spans` window (never returning an unexpected `None` or undocumented refusal).
   - **Invariant 2 (Constant Owner-Consistent Call Stack)**:
     - At every PC where `stage.owner == "old"`: `build_*stage_seed` MUST return `ok` and `unwind_chain` MUST recover **exact `expected_stack_A`** (`[f.pc for f in result.frames] == expected_stack_A`, `result.complete is True`).
     - At every PC where `stage.owner == "new"`: `build_*stage_seed` MUST return `ok` and `unwind_chain` MUST recover **exact `expected_stack_B`** (`[f.pc for f in result.frames] == expected_stack_B`, `result.complete is True`).
   - **Invariant 3 (Single Monotonic Ownership Transition)**: Along the entire ordered sequence of visited PCs, `stage.owner` MUST transition from `"old"` to `"new"` **at most once** (never oscillating `old -> new -> old` and never mixing Task A's registers with Task B's stack).
   - **Invariant 4 (Simultaneous Inactive-Task Integrity)**: At every PC during the switch, querying the *other* task (Task B while `owner == "old"`, Task A while `owner == "new"`) via `build_*stage_seed` + `unwind_chain` MUST ALSO recover its constant call stack (`expected_stack_B` or `expected_stack_A`) without corruption!

### Matrix Reconciliation

| Matrix Cell | Governing Components | Status & Evidence |
| --- | --- | --- |
| `armv6m-thumb1` (`Cortex-M0`) | `core/backtrace/unwind_epilogue.py` (`MAX_EPILOGUE_LOOKAHEAD = 8`), `ci/fuzz/{corpus,shadow_stack,harness,oracle,slice_init,switch_step}.py`, `<rtos>/stack_frame_profile.py`, `<rtos>/backtrace/arm_scheduler_switch.py` | Pure fuzzing, Arm EHABI epilogue lookahead (incl. 7–8-insn high-reg epilogues), initial-stack slice verification, and Cortex-M0 per-PC switch stepping all Supported; VFP & `-msave-restore` Excluded (ISA architectural limit); M0 hardware fault Excluded (ISA architectural limit). |
| `armv7m-thumb2` (`Cortex-M3`) | Same + Thumb-2 `IT`-shadow check & `addw`/`sub.w`/`ldmia`/`ldr_post` decoders | Pure fuzzing, Arm EHABI epilogue lookahead, initial-stack slice verification, and Cortex-M3 per-PC switch stepping all Supported; VFP & `-msave-restore` Excluded (ISA architectural limit). |
| `armv7em-fpu` (`Cortex-M4F`) | Same + `unwind_ehabi.py` VFP pops + `unwind_epilogue.py` `vldmia` + Unicorn M4 native VFP | Pure fuzzing, VFP callee-save fuzzing, Arm EHABI+VFP epilogue lookahead, initial-stack slice verification, and Cortex-M4 basic/extended (`0xFFFFFFED`) per-PC switch stepping all Supported; `-msave-restore` Excluded (ISA architectural limit). |
| `armv8m-mainline` (`Cortex-M33`) | Same + Unicorn M33 native VFP & mirrored `PSPLIM` hook | Pure fuzzing, VFP, Arm EHABI epilogue lookahead, non-MPU basic/FPU initial-stack slices, and non-MPU single-core basic/FPU per-PC switch stepping all Supported; MPU v2 TCB-resident init & SMP/MPU switch Deferred; TrustZone Secure/MVE & AN505 `DACCVIOL` Excluded (Board/Fixture limit). |
| `Armv8-M Baseline` (`Cortex-M23`) | — | Excluded (Board/Fixture limit: no Unicorn/QEMU Cortex-M23 model; `unverified-port`). |
| `armv7a-a32` (`Cortex-A9`) | `core/insn_arm.py` (`vldmia`), `core/backtrace/unwind_epilogue.py` (A32 `cond == "al"`), `ci/fuzz/slice_init.py` (RT-Thread `3.1.x`/`4.x`) | Pure fuzzing (`allow_frame_pointer=False`), A32 EHABI epilogue lookahead, and RT-Thread `rt_hw_stack_init` CPSR/LWP slice verification Supported; FreeRTOS Armv7-A, VFP fuzzing, and Armv7-A scheduler-switch profiling Deferred; `-msave-restore` Excluded (ISA architectural limit). |
| `rv32-ilp32`, `rv64-lp64` | `core/elf.py` full 31-GPR `RISCV_CONVENTION`, `core/backtrace/unwind_cfi.py`, `ci/fuzz/{slice_init,switch_step}.py`, `<rtos>/backtrace/riscv_scheduler_switch.py` | Pure fuzzing, `-msave-restore`, initial-stack slice verification (exercising `_riscv_initial_stack`), and native Unicorn RV32/RV64 CSR+`mret` per-PC switch/trap stepping all Supported; Arm EHABI epilogue lookahead Excluded (ISA architectural limit: RISC-V uses DWARF CFI); RISC-V FPU corpus & non-`ecall` sync fault Deferred. |
| Live hardware IRQ/SysTick/fault/kernel acceptance | `tests/integration/` (QEMU/GDB) | Deferred to live QEMU/GDB suites; Unicorn verification never substitutes for `ValidationLevel = "live"` acceptance. |

## Decisions

### Decision 1: Hybrid `angr` (offline seed synthesis) + `AFL++ unicornafl` (concrete differential fuzzing)

- **Choice**: Run `angr` offline per corpus ELF to synthesize initial seeds reaching shrink-wrapped, VFP-spilling, cold-split, and deep call-chain PCs, then execute mutated inputs concretely in `AFL++` + `unicornafl` with a dynamic shadow call stack invoking `core.backtrace.unwind.unwind_chain` in-process.
- **Why**: `angr` solves compound branch guards offline while `unicornafl` delivers native JIT concrete execution with exact architectural ground truth and zero GDB/QEMU IPC overhead.

### Decision 2: Pre-decoded static call/return hook table for shadow call stack

- **Choice**: Pre-decode call, return, and tail-branch addresses once per ELF at startup (`ci/fuzz/shadow_stack.py`) and trigger shadow-stack updates only at those addresses plus sampled stops.
- **Why**: Avoids per-instruction Python decode overhead while faithfully modeling Thumb-1/Thumb-2, A32, RVC/RV32/RV64, tail-call elision, and RISC-V `t0` `-msave-restore` helper calls.

### Decision 3: Dedicated `ci/containers/Dockerfile.fuzz` image isolated from `uv sync --group dev`

- **Choice**: Isolate `AFL++`, `unicornafl`, and `angr` inside `ci/containers/Dockerfile.fuzz` (`/opt/fuzz-venv`) and confine `unicorn==2.1.4` to optional `[dependency-groups].fuzz-smoke` while keeping `project.dependencies == []` and default `uv sync --group dev` completely free of fuzzing packages.
- **Why**: Keeps GDR runtime zero-dependency and default developer setups lightweight across macOS/Linux hosts while enabling fast host smoke runs for v1 and v2 Unicorn verifiers.

### Decision 4: Dedicated `core/backtrace/unwind_epilogue.py` with bounded `MAX_EPILOGUE_LOOKAHEAD = 8` and backward `IT`-shadow rejection

- **Choice**: Place Arm forward epilogue simulation in a separate pure module `core/backtrace/unwind_epilogue.py` using only `core/insn_thumb.py` and `core/insn_arm.py` mnemonics, with a default ceiling of `8` straight-line instructions (covering both `1..4`-instruction Thumb-2/A32 epilogues and `5..8`-instruction Armv6-M Thumb-1 high-register `mov r8..r11, r4..r7` epilogues), strict `lookup_pc == pc` exact-PC gating, conservative backward `IT`-shadow rejection, and `Method = "epilogue"`.
- **Why**: Keeps `core/backtrace/unwind.py` comfortably under 1500 lines, maintains zero external dependencies and decoder-only bitmask discipline, prevents false positives on conditional `IT`-predicated early returns or `bl` call-return frames, and resolves both EHABI-only and non-async `.debug_frame` Arm epilogue failures across Armv6-M through Armv8-M and Armv7-A.

### Decision 5: Dual-source BaseSAFE slice verification (real fixture ELFs + multi-opt standalone slices)

- **Choice**: Run `ci/fuzz/slice_init.py` against both real compiled fixture ELFs in `ci/.cache/fixtures/` AND standalone `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast` port slices under `ci/fuzz/corpus/rtos_slices/`.
- **Why**: Fixture ELFs prove exact parity against genuine upstream RT-Thread and FreeRTOS versions (catching upstream ABI drift), while standalone slices prove `-O2`/`-Os`/`-Ofast` resilience without having to rebuild full QEMU board firmware at every optimization level.

### Decision 6: Real compiled fixture ELFs with SCB/SysReg/CSR hooks for Fuzzware single-step switch verification

- **Choice**: Load real compiled RT-Thread and FreeRTOS fixture ELFs into Unicorn 2.1.4 (`ci/fuzz/switch_step.py`), wire minimal two-task TCB/ready-list RAM structures + SCB/CLINT MMIO hooks + M33 mirrored `PSPLIM` + `EXC_RETURN` interception, and assert constant call stacks at every single instruction PC.
- **Why**: Tests the exact upstream assembly and compiled `vTaskSwitchContext` bytes that users debug on hardware, achieves 100% per-instruction stage coverage in milliseconds without QEMU breakpoint jitter, and verifies both active and inactive task integrity simultaneously.

### Rejected Alternatives

1. **QEMU TCG + GDB per-input fuzzing or `stepi` per-PC switch sweeps**: 1–10 execs/s, subject to asynchronous SysTick preemption jitter during `stepi`, and duplicates live QEMU integration suites.
2. **Using `capstone` or Unicorn inside GDR production `core/backtrace/`**: Violates GDR's zero-external-runtime-dependency contract (`project.dependencies == []`, runs inside GDB Python).
3. **Hard-capping forward lookahead at 4 instructions without evaluating Thumb-1**: Leaves Armv6-M high-register epilogues (`add sp; pop {r4-r7}; mov r8..r11; pop {r4-r7, pc}`, 7–8 insns — already triggered in v1 fuzzing) unresolved on Cortex-M0.
4. **Raw stack scanning or ignoring Thumb-2 `IT` blocks in forward lookahead**: Violates GDR's fail-closed contract; stopping at a false-predicated `popeq {r4, pc}` would silently fabricate a caller frame.
5. **Evaluating forward lookahead on `caller_pc - 1` frames**: Call-return frames point into `bl`/`blx`, never an epilogue; gating on `lookup_pc == pc` eliminates wasted decode work and prevents any confusion with call sites.
6. **Pure random byte fuzzing of `.eh_frame`/`.ARM.exidx` without real compiler codegen**: Never produces correlated `(machine code, register/stack state, real GCC metadata)` triples; retained only as a secondary mutation sub-mode.
7. **Mocking `vTaskSwitchContext` in `switch_step.py` instead of executing compiled code**: Would skip testing `freertos/backtrace/switch_runtime.py` across every intermediate instruction of real compiled `vTaskSwitchContext`.

## Risks / Trade-offs

- **[Risk] Subtle Thumb-2 `IT` block or non-standard epilogue instruction causes false positive in `unwind_arm_epilogue`** → **Mitigation**: Conservative backward `IT`-shadow scan over `[max(symbol.start, pc - 14), pc)`, strict closed instruction whitelist, strict `popped_regs` check before admitting Thumb-1 `bx r0..r3`, and immediate differential validation across all 44 v1 corpus cells (`-O0`–`-Ofast`, `-fshrink-wrap`, `-flto`).
- **[Risk] Non-async `.debug_frame` precedence interacts unexpectedly with shrink-wrapped fast paths** → **Mitigation**: Only allow `unwind_arm_epilogue` to supersede a `.debug_frame` row when `row_at_pc` and `row_at_ret` have identical CFA and LR rules (proving GCC emitted no per-PC async epilogue CFI) AND `lookup_pc == pc`; verify across both `-funwind-tables` and `-fasynchronous-unwind-tables` corpus cells.
- **[Risk] Fixture ELFs in `ci/.cache/fixtures/` may not be pre-built on a fresh checkout or inside `Dockerfile.fuzz`** → **Mitigation**: `ci/fuzz/slice_init.py` always runs against built multi-opt standalone slices (`ci/fuzz/corpus/rtos_slices/`) with zero fixture dependency, and automatically extends coverage to any cached fixture ELFs found under `ci/.cache/fixtures/`; `ci/fuzz/switch_step.py` accepts explicit `--fixtures-dir` (using cached fixtures when present and building or reporting explicit skip/fail policy when `--require-fixtures` is passed in CI).
- **[Risk] Unicorn M33 lacks `UC_ARM_REG_PSPLIM` constant and M-class lacks native `bx EXC_RETURN` unstacking** → **Mitigation**: Empirically verified on Unicorn 2.1.4; mirror `msr psplim, rN` in `UC_HOOK_CODE` and perform explicit architectural exception unstacking in Python on `bx EXC_RETURN`, with dedicated unit tests validating both helpers.
- **[Risk] Tail-call / sibcall and `-msave-restore` helper transitions in v1 shadow stack** → **Mitigation**: Already mitigated via ELF `STT_FUNC` and `__riscv_save_*`/`__riscv_restore_*` pre-decoding in `ci/fuzz/shadow_stack.py`.

## Confirmed Design Decisions

1. **Forward-lookahead instruction ceiling (`MAX_EPILOGUE_LOOKAHEAD = 8`)**: Confirmed at `8` straight-line instructions (hard ceiling `<= 32` bytes) to cover both `1..4`-instruction Thumb-2/A32 epilogues and `5..8`-instruction Armv6-M Thumb-1 high-register `mov r8..r11, r4..r7` epilogues.
2. **Non-async `.debug_frame` precedence on `.ARM.exidx`-covered Arm functions**: Confirmed active for **both** EHABI-only builds (no `.debug_frame`) **and** default non-async `.debug_frame` builds where CFA/LR rules stay constant through the return instruction (`row_at_pc == row_at_ret`), while keeping per-PC `-fasynchronous-unwind-tables` `.debug_frame` authoritative.
3. **`UnwindFrame.method` identifier**: Confirmed adding `"epilogue"` to `core/elf.py::Method` (parallel to `"leaf"`), preserving full compatibility with `vscode/src/snapshot.ts` without a JSON schema bump.

## Migration Plan

1. **Stages 1–5 (shipped on `main`)**: Pure `core.backtrace` differential fuzzing tier, `Dockerfile.fuzz`, CNB `fuzz-unwind` pipeline, optional `fuzz-smoke` group, and v1 HEAD docs.
2. **Stage 6 (Production Arm Epilogue Forward Lookahead)**: Extend `core/insn_thumb.py` and `core/insn_arm.py` (+ `capstone` oracle parity tests), implement `core/backtrace/unwind_epilogue.py` + `core/backtrace/unwind.py` integration + comprehensive unit tests, tighten `ci/fuzz/oracle.py` Arm epilogue assertions, and run full fuzz smoke across all Arm `-O0`–`-Ofast` cells to confirm zero Arm epilogue failures.
3. **Stage 7 (BaseSAFE Initial-Stack Slice-and-Harness)**: Build `ci/fuzz/corpus/rtos_slices/` and `ci/fuzz/slice_init.py`, run across all supported RT-Thread & FreeRTOS Arm/RISC-V targets and `-O0`–`-Ofast`, remediate any `-O0` static recognizer overfitting in `<rtos>/stack_frame_profile.py`, and add deterministic unit tests.
4. **Stage 8 (Fuzzware MMIO/SysReg/CSR Single-Step Switch Verifier + CI & Docs Sync)**: Implement `ci/fuzz/switch_step.py`, run exhaustive per-PC switch sweeps across all supported Arm Cortex-M (`M0`/`M3`/`M4F`/`M33`) and RISC-V (`RV32`/`RV64`) fixture ELFs, fix any stage-boundary bugs with promoted unit regressions, integrate into `ci/fuzz/run.py` and CI smoke, update HEAD docs, and run all repository gates.
