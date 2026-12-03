# Design

## Context

See [`proposal.md`](proposal.md) for motivation, scope, and the ISA × execution-context × RTOS matrix. Following the decoupled backtrace architecture (`refactor-backtrace-profile-layers`), GDR isolates pure ELF/metadata unwinding from RTOS saved-context selection (`<rtos>/stack_frame_profile.py`) and scheduler-transition classification (`<rtos>/backtrace/*_scheduler_switch.py`, `freertos/backtrace/switch_runtime.py`). The pure host-side unwinding modules carry zero `gdb` dependency:

- [`core/elf.py`](../../../core/elf.py): `ElfImage.from_bytes` / `ElfImage.from_path`, `ElfImage.resolve_static_symbol` (unambiguous `.lto_priv.*`/`.constprop.*`/`.isra.*`/`.part.*` resolution), `ElfSection`, `CodeSymbol`, `cpu_of`, `RegisterConvention` (`ARM_CONVENTION` with `r0..r15`; `RISCV_CONVENTION` with all 31 non-zero integer GPRs `x1..x31`), and hard parse/execution ceilings (`MAX_FRAMES = 64`, `MAX_CFI_OPCODES = 200_000`, `MAX_CFI_EXPRESSION_BYTES = 1024`, `MAX_CFI_EXPRESSION_STEPS = 4096`, `MAX_CFI_EXPRESSION_STACK = 64`, `MAX_CFI_EXPRESSION_READS = 32`, `MAX_CFI_EXPRESSION_READ_BYTES = 256`, `MAX_EHABI_OPCODES = 4096`, `MAX_STATE_DEPTH = 64`, `MAX_FRAME_READ = 4096`).
- [`core/backtrace/unwind.py`](../../../core/backtrace/unwind.py): `SeedFrame`, `UnwindFrame`, `UnwindResult`, `UnwindMetadata.from_elf`, and `unwind_chain` (with architectural FP/VFP target-register skipping for Arm `64..95`/`256..287` and RISC-V `32..63`, unconditional per-PC DWARF CFI override over post-prologue EHABI on `(sp, pc)` disagreement, and preservation of explicit fatal `ehabi-*` stop reasons when CFI returns `cfi-no-fde`).
- [`core/backtrace/unwind_cfi.py`](../../../core/backtrace/unwind_cfi.py): `CfaRule`, `RegisterRule`, `EncodedPointerContext`, `CfiRow`, `EhFrameHdr`, `CfiTable`, `parse_cfi_section`, and `parse_eh_frame_hdr`.
- [`core/backtrace/unwind_ehabi.py`](../../../core/backtrace/unwind_ehabi.py): `EhabiTable`, `parse_ehabi`, and `unwind_ehabi` (including VFP pop opcodes `0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7` with `ssss + cccc <= 15` range validation and stack-bounds checks).
- [`core/backtrace/unwind_expr.py`](../../../core/backtrace/unwind_expr.py): `evaluate_cfi_expression` (bounded integer DWARF 5 §2.5.1 evaluator rejecting `DW_OP_reg*`/`DW_OP_regx` and non-terminal `DW_OP_stack_value`).
- [`core/backtrace/unwind_leaf.py`](../../../core/backtrace/unwind_leaf.py): `LeafProof`, `prove_leaf_return` (`MAX_LEAF_INSTRUCTIONS = 32`, `MAX_LEAF_BYTES = 128`, `MAX_LEAF_SYMBOLS = 65536`), backed by [`core/insn_arm.py`](../../../core/insn_arm.py) (`decode_arm`), [`core/insn_thumb.py`](../../../core/insn_thumb.py) (`decode_thumb`), and [`core/insn_riscv.py`](../../../core/insn_riscv.py) (`riscv_code_decoder` with `__global_pointer$` relaxation support).

Because `unwind_chain` consumes only `SeedFrame`, `UnwindMetadata`, and a pure `Reader = Callable[[int, int], bytes | None]` callback, a host-side differential fuzzer feeds exact emulated memory and registers directly into GDR's production unwinder at thousands of snapshots per second without launching GDB or QEMU.

### Codebase Stress Points Under `-O2`, `-Os`, `-Ofast`, and `-flto`

| Compiler optimization / ABI pattern | Affected GDR module & contract | Expected stress / verification behavior |
| --- | --- | --- |
| **Shrink-wrapping** (`-fshrink-wrap`, enabled at `-O2`/`-Os`/`-Ofast`) | `core/backtrace/unwind.py` (`unwind_chain` unconditional per-PC DWARF CFI override over EHABI) | Moves prologue pushes past fast-path branches so PCs after `symbol.start` can have `sp == caller_sp` or partial frames. With `.debug_frame` present, per-PC CFI MUST override post-prologue EHABI whenever `(sp, pc)` disagrees; EHABI-only stripped builds track expected pre-prologue divergence separately. |
| **Prologue entry (`lookup_pc == symbol.start`)** | `core/backtrace/unwind.py` (`ehabi_unexecuted_prologue`) | EHABI non-zero VSP delta at `symbol.start` records `ehabi-prologue-unexecuted` and defers to per-PC DWARF CFI or `prove_leaf_return`; optimized entry/cold-entry labels test `(entry.start & ~1) == symbol.start`. |
| **Default linker `.ARM.exidx` entry merging** (without `-Wl,--no-merge-exidx-entries`) | `core/backtrace/unwind.py` (`(entry.start & ~1) == symbol.start`, `.debug_frame` fallback) | Adjacent functions sharing identical unwind programs merge into one `.ARM.exidx` row. Verifies `.debug_frame` recovers merged functions seamlessly when `-g` is present and flags EHABI-only merged gaps explicitly. |
| **`-fomit-frame-pointer`** | `core/backtrace/unwind.py` (`_unwind_frame_pointer`, `allow_frame_pointer`) | Reuses `r7` (Arm Thumb) or `s0`/`fp` (RISC-V) as a general-purpose register; verifies failed EHABI/CFI metadata (`has_metadata == True`) never falls back to `_unwind_frame_pointer`, and gap-only FP fallback rejects bogus values. |
| **Tail-call / sibcall optimization** (`-foptimize-sibling-calls` at `-O2`/`-Os`/`-Ofast`) | `core/backtrace/unwind.py` (`unwind_chain` caller chain) | Replaces `BL`/`JAL` + epilogue with `B`/`J` after popping the intermediate frame. The differential oracle tracks tail-call elision rather than reporting false mismatches. |
| **Epilogue sharing, cold/hot splitting & `-flto` clones** (`-freorder-blocks-and-partition`, `-flto`) | `core/backtrace/unwind_cfi.py` (`CfiTable.row_for`, `DW_CFA_remember_state`/`restore_state`), `core/elf.py` (`resolve_static_symbol`) | Splits functions into `.text.unlikely` / `.cold` spans and clones static helpers (`.lto_priv.*`, `.constprop.*`, `.isra.*`). Verifies physical caller recovery through split FDEs and unambiguous static-sentinel resolution. |
| **RISC-V `-msave-restore`** (common under `-Os`) | `core/backtrace/unwind_cfi.py` (`_parse_fde`, `_run_cfi`), `core/elf.py` (`RISCV_CONVENTION.live_registers` with all 31 GPRs `x1..x31`) | Replaces inline prologues/epilogues with `jal t0, __riscv_save_*` and `tail __riscv_restore_*`. Because `RISCV_CONVENTION.live_registers` includes `t0` (`x5`), live seeds halted inside `__riscv_save_*` MUST unwind cleanly whenever `libgcc` emits `return_column = 5` CFI (and fail closed cleanly if stripped of CFI). |
| **Arm VFP / FP callee-saves under `-Og`/`-Os`/`-Ofast` + hard/softfp ABI** | `core/backtrace/unwind_ehabi.py` (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`), `core/backtrace/unwind.py` (`_is_ignored_fp_register`: Arm `64..95`/`256..287`, RISC-V `32..63`) | Hard-float functions preserving `d8-d15` across calls MUST unwind cleanly via both EHABI and DWARF CFI; any `ehabi-opcode-unsupported` or `cfi-register-unsupported` on valid VFP callee-saves is now classified as a **true defect**. |
| **Aggressive inlining & literal pools** | `core/backtrace/unwind_leaf.py` (`_function_span`, `$d` anchor trimming), `core/insn_thumb.py` (`ldr_literal`) | Places literal pools inside/after Thumb functions (`$d` anchors) and synthesizes leaf helpers; stresses `prove_leaf_return` subset boundaries and clobbered-register stripping. |
| **DWARF CFI expression rules** | `core/backtrace/unwind_cfi.py` (`0x0F`, `0x10`, `0x16`), `core/backtrace/unwind_expr.py` (`evaluate_cfi_expression`) | Dynamic stack realignment (VLAs, over-aligned locals at `-Ofast`) emits `DW_CFA_def_cfa_expression`, `DW_CFA_expression`, and `DW_CFA_val_expression`, stressing `breg`/`bregx`, `DW_OP_deref`, `DW_OP_bra`/`skip`, and terminal `DW_OP_stack_value`. |

## Goals / Non-Goals

**Goals:**

- Catch silent compatibility defects in `core.backtrace` across real GCC `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-fshrink-wrap`, `-msave-restore`, and `-flto` codegen for Arm (Thumb-1, Thumb-2 including hard-float VFP, A32) and RISC-V (RV32, RV64) with zero false alarms from expected fail-closed limits.
- Achieve high snapshot throughput (`10^3`–`10^4` unwind evaluations per second per worker) by running concrete execution in `unicornafl` and calling `core.backtrace.unwind.unwind_chain` in-process without GDB or QEMU process startup overhead.
- Use `angr` offline to synthesize inputs reaching shrink-wrapped, VFP-spilling, deep, and cold-split paths that blind byte mutation rarely enters.
- Keep `angr`, `AFL++`, and `unicornafl` isolated inside `ci/containers/Dockerfile.fuzz`, while ensuring host-side pure modules (`ci/fuzz/corpus/build.py`, `ci/fuzz/shadow_stack.py`, `ci/fuzz/oracle.py`, `ci/fuzz/triage.py`) and promoted regressions under `tests/unit/core/` run under default `uv run pytest tests/unit --cov` with zero fuzzing dependencies.

**Non-Goals:**

- Emulating RTOS hardware peripherals (NVIC, SCB `CFSR`/`HFSR`/`FPCCR`, `SysTick`, RISC-V CLINT/PLIC) or RTOS scheduler context-switch assembly; those remain verified by live QEMU/GDB suites (`tests/integration/`).
- Modifying `core/` to emit fuzzing telemetry or conditionally alter runtime behavior under fuzzing.
- Replacing static `pyelftools`/`capstone` structural decoder oracles (`tests/unit/core/test_oracle_*.py`); this tier complements static section/instruction parity with dynamic execution call-stack parity.

## Architecture

```text
+-----------------------------------------------------------------------------+
| 1. Target & Optimization Corpus Builder (ci/fuzz/corpus/)                   |
|    C/ASM micro-benchmarks (incl. VFP d8-d15 spills) + pure RTOS C slices    |
|    xPack arm-none-eabi-gcc & riscv-none-elf-gcc                             |
|    Flags: -O0/-Og/-O2/-Os/-Ofast x -fomit-frame-pointer x -fshrink-wrap     |
|           x -msave-restore x -flto x exidx-merge x -funwind-tables/stripped |
|    Output: ELF + manifest.json (ISA, flags, entry, stop sites, symbols)     |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 2. Offline Seed & State Synthesis (ci/fuzz/seeds/ -- angr)                  |
|    CFGFast -> enumerate prologue / body / epilogue / VFP / cold-split PCs   |
|    Bounded symbolic/concolic exploration -> solve input bytes reaching PCs  |
|    Output: initial AFL++ seed corpus (ci/.cache/fuzz/seeds/<cell>/)         |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 3. Concrete Execution & Shadow-Stack Oracle (ci/fuzz/harness/ -- AFL++ +    |
|    unicornafl)                                                              |
|    Load ELF PT_LOAD / SHF_ALLOC into Unicorn RAM/ROM + deterministic stack  |
|    Hook call/return instructions -> maintain exact dynamic shadow stack     |
|    At sampled stop PCs: snapshot (r0..r15 / x1..x31, stack, shadow_stack)   |
|    Invoke core.backtrace.unwind.unwind_chain(seed, metadata, read=...)      |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 4. Differential Oracle & Triage (ci/fuzz/oracle.py, ci/fuzz/triage.py)      |
|    Compare UnwindResult vs. shadow stack (tail-call & PC-1 aware)           |
|    Bucket: DEFECT (crash/mismatch/unexpected VFP or t0 refusal)             |
|            vs. EXPECTED_FAIL_CLOSED (telemetry)                             |
|    Minimize failing (ELF, input, stop_pc) -> deterministic tests/unit/core/ |
+-----------------------------------------------------------------------------+
```

### Component 1: Target & Optimization Corpus Builder (`ci/fuzz/corpus/`)

Compiled with GDR's pinned xPack GCC toolchains (matching [`ci/containers/Dockerfile`](../../../ci/containers/Dockerfile): `arm-none-eabi-gcc 15.2.1-1.1` and `riscv-none-elf-gcc 15.2.0-1`), resolving toolchains either from container `/opt/xpack-*` paths or host `ci/.cache/tools/<host_id>/`:

1. **Targeted C and Assembly Micro-Benchmarks (`ci/fuzz/corpus/targets/`)**:
   - **Shrink-wrapping & fast-path/slow-path branches**: early returns skipping callee-saved pushes versus slow paths spilling 4–8 callee-saved registers and calling nested callees.
   - **Arm VFP `d8-d15` callee-save spills**: hard-float C functions keeping live `double`/`float` values across nested calls to force GCC `vpush {d8..d11}` (`0xC9`/`0xD0..0xD7` EHABI + DWARF `r264..r271`/`r80..r95` CFI).
   - **Deep recursion & mutual recursion with input-driven depth**: drives stack growth up to `MAX_FRAMES` (64) and exercises `max-depth` truncation versus complete `fuzz_root_sentinel` termination.
   - **Tail-call / sibcall chains**: `-foptimize-sibling-calls` mixed with non-tail calls to test oracle tail-call accounting and `caller_pc - 1` lookup accuracy at function end.
   - **Dynamic stack alignment & VLAs (`__attribute__((aligned(32)))`, `alloca`)**: forces `DW_CFA_def_cfa_expression`, `DW_CFA_expression`, and EHABI `0x90..0x9F` VSP-from-register rules.
   - **Cold/hot splitting, jump tables & `-flto` static clones**: `__attribute__((cold))`, dense switch tables (`DW_CFA_remember_state`/`restore_state`), and multi-TU `-flto` compilation exercising `ElfImage.resolve_static_symbol` and split `.cold` FDEs.
   - **Leaf & assembly helpers**: pure scalar leaf functions (with and without `$d` literal pools), hand-written assembly routines lacking unwind sections (`prove_leaf_return`), and intentionally non-scalar leaves that `prove_leaf_return` must refuse.
   - **RISC-V `-msave-restore` stress**: multi-register callee-save functions compiled with `-Os -msave-restore` linking `__riscv_save_0..12` and `__riscv_restore_0..12`.
   - **Stripped / partial-metadata & merged-EXIDX variants**: `objcopy --remove-section=.debug_frame` (EHABI-only on Arm; `.eh_frame`-only on RISC-V), `--remove-section=.ARM.exidx` (CFI-only on Arm), all-stripped (leaf / gap-only FP fallback), and Arm links both with and without `-Wl,--no-merge-exidx-entries`.
2. **Extracted Pure RTOS Function Slices**:
   - Self-contained C algorithms mirroring RT-Thread and FreeRTOS list/heap/queue helpers (zero hardware MMIO) compiled under `-Og`, `-Os`, and `-Ofast`.

**Target ISA × Optimization Matrix**:

| Target Cell | Compiler & ISA / ABI Flags | Optimization & Unwind Toggles |
| --- | --- | --- |
| `armv6m-thumb1` | `arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb -mfloat-abi=soft` | `{-O0, -Og, -O2, -Os, -Ofast}` × `{-funwind-tables, -fno-unwind-tables}` × `{-fomit-frame-pointer, -fno-omit-frame-pointer}` |
| `armv7m-thumb2` | `arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -mfloat-abi=soft` | Same + `-fshrink-wrap`, `-freorder-blocks-and-partition`, `-flto`, default vs. `--no-merge-exidx-entries` |
| `armv7em-fpu` | `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard` | `{-O0, -Og, -Os, -Ofast}` × `-funwind-tables` (expects clean VFP `d8-d15` EHABI/CFI unwinding) |
| `armv8m-mainline` | `arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -mfloat-abi=soft` | `{-Og, -O2, -Os, -Ofast}` × `-funwind-tables` |
| `armv7a-a32` | `arm-none-eabi-gcc -mcpu=cortex-a9 -marm -mfloat-abi=soft` | `{-O2, -Os, -Ofast}` (`allow_frame_pointer=False`) |
| `rv32-ilp32` | `riscv-none-elf-gcc -march=rv32imac_zicsr -mabi=ilp32` | `{-O0, -Og, -O2, -Os, -Ofast}` × `{-msave-restore, -mno-save-restore}` × `{-funwind-tables, -fasynchronous-unwind-tables}` + `-flto` |
| `rv64-lp64` | `riscv-none-elf-gcc -march=rv64imac_zicsr -mabi=lp64` | Same + `--eh-frame-hdr` (`PT_GNU_EH_FRAME` / `.eh_frame_hdr` binary-search dispatch) |

Every cell links against a minimal flat bare-metal linker script placing `.text` at a fixed base (`0x08000000` Arm, `0x80000000` RISC-V), `.data`/`.bss`/stack at fixed RAM (`0x20000000`..`0x20010000`, 64 KiB downward-growing stack with known `[stack_low, stack_high)`), retaining `KEEP(*(.eh_frame))`, `KEEP(*(.eh_frame_hdr))`, and `*(.ARM.exidx*)`, and exporting `fuzz_entry(const uint8_t *buf, size_t len)` with return sentinel `fuzz_root_sentinel` (`SeedFrame.root_pc`).

### Component 2: Seed & State Synthesis (`ci/fuzz/seeds/` via `angr`)

`angr` runs **offline once per built corpus cell** (never in the `AFL++` hot loop):

1. **CFG and Site Discovery**: Loads the corpus ELF with `angr.Project(elf_path, auto_load_libs=False)` and runs `CFGFast` from `fuzz_entry`, selecting prologue (`symbol.start`), mid-prologue, shrink-wrap transition, VFP-spill, pre/post-call, cold-split (`.text.unlikely`), and mid-epilogue PCs.
2. **Bounded Concolic / Symbolic Solving**: Maps a symbolic buffer (`<= 256` bytes) at a fixed input buffer address passed in `r0`/`a0` (length in `r1`/`a1`), runs `SimulationManager` with `DFS` + `LoopSeer` and strict step/wall-clock budgets, and concretizes input bytes reaching each target PC.
3. **Fallback & Caching**: Falls back to deterministic handcrafted seed vectors on solver timeout or when `angr` is unavailable in host unit tests, caching SHA-256-deduplicated seeds and `sites.json` under `ci/.cache/fuzz/seeds/<cell>/`.

### Component 3: Concrete Execution & Ground-Truth Call-Stack Oracle (`AFL++` + `unicornafl`)

1. **Memory & Register Setup**: Parses `ElfImage.from_path(elf_path)` and `UnwindMetadata.from_elf(elf)` once before fork-server startup; maps ELF `PT_LOAD`/`SHF_ALLOC` sections and a 64 KiB `0xA5`-filled stack; initializes `SP = stack_high` and `LR`/`ra = fuzz_root_sentinel`; enforces a hard instruction ceiling (`50_000` instructions).
2. **Dynamic Shadow Call Stack (`ci/fuzz/shadow_stack.py`)**:
   - Pre-decodes call/return/tail-branch addresses from the ELF once at startup so Unicorn hooks fire only at known control-transfer and sampled stop PCs:
     - **Arm (Thumb/A32)**: pushes on `BL`/`BLX`; pops on `BX LR`, `MOV PC, LR`, `POP {..., pc}`, `LDMIA sp!, {..., pc}`, `LDR pc, [sp], #...`; records tail-call annotations on inter-function `B`/`BX rN` targeting another `STT_FUNC` start.
     - **RISC-V (RV32/RV64)**: pushes on `JAL`/`JALR` with `rd in (1, 5)` (`ra` or `-msave-restore` `t0`); pops on `RET` (`jalr x0, x1, 0`) or `JR t0` (`jalr x0, x5, 0`); records tail-call annotations on inter-function `J`/`JR` (`rd == 0`, `rs1 not in (1, 5)`), including `tail __riscv_restore_*`.
3. **In-Process GDR Unwind Invocation (`ci/fuzz/harness/runner.py`)**:
   - Captures `r0..r15` (Arm, matching `ARM_CONVENTION.live_registers`) or all 31 non-zero integer GPRs `x1..x31` (RISC-V, matching `RISCV_CONVENTION.live_registers`), wraps stack reads in a bounds-asserting `Reader` clamped to `[stack_low, stack_high)`, constructs `SeedFrame(source="live", root_pc=fuzz_root_sentinel, root_reason="task-entry")`, and calls `core.backtrace.unwind.unwind_chain`.

### Component 4: Differential Oracle & Defect Classification (`ci/fuzz/oracle.py`)

#### True Defect Predicates (MUST fail / trigger crash bundle)

1. **Uncaught exception**: Any Python exception escaping `ElfImage.from_bytes`, `UnwindMetadata.from_elf`, `unwind_chain`, or `prove_leaf_return`.
2. **Wrong recovered caller PC**: Any recovered frame `i >= 1` whose `frame.pc` diverges from the dynamic shadow call stack (accounting for tail-call elision and `caller_pc - 1` normalization).
3. **False completeness**: `result.complete is True` when `result.stop_reason != seed.root_reason`, when the recovered chain did not reach `fuzz_root_sentinel`, or when `result.truncated is True`.
4. **Budget / invariant violation**: `len(result.frames) > max_depth` or `> MAX_FRAMES`, empty frames on a valid seed, `stop_reason == "loop"` on an acyclic shadow stack with valid metadata, illegal `frame-pointer` fallback on Armv7-A or after metadata failure (`has_metadata == True`), or any out-of-bounds / `> MAX_FRAME_READ` stack read.
5. **Unexpected refusal on covered integer or Arm VFP code**: On cells compiled with `-funwind-tables` (including `armv7em-fpu` hard-float `d8-d15` spills and RISC-V `-msave-restore` frames where `libgcc` carries `t0` CFI), failing with `cfi-register-unsupported`, `ehabi-opcode-unsupported`, `cfi-return-address-missing`, or early `complete=False` on valid compiler-generated unwind tables is classified as a **true defect**.

#### Expected Fail-Closed Classifications (Telemetry Only, Non-Defect)

| Condition | Expected `UnwindResult` | Oracle handling |
| --- | --- | --- |
| Tail-call / sibcall elided intermediate frame | Intermediate callee absent; caller above matches `shadow_stack` | Accepted using shadow-stack tail-call annotation. |
| Stripped / `-fno-unwind-tables` non-leaf function without FP, or stripped `libgcc` `__riscv_save_*`/`__riscv_restore_*` without CFI | `complete=False`, `stop_reason` in `{"no-unwind-info", "fp-*", "ehabi-cantunwind"}` | Accepted as fail-closed; verifies every prefix frame recovered before the stop matches `shadow_stack`. |
| EHABI-only (`--remove-section=.debug_frame`) merged `.ARM.exidx` or shrink-wrapped pre-prologue PC | `complete=False` or `ehabi-no-matching-function` / `no-unwind-info` when `.debug_frame` was intentionally stripped | Tracked in stripped-debug-frame telemetry; cells retaining `.debug_frame` MUST override EHABI cleanly via per-PC CFI. |
| Unimplemented DWARF expression location (`DW_OP_reg*`/`DW_OP_regx`) | `complete=False`, `stop_reason == "cfi-expression-register-location"` | Accepted as documented fail-closed contract (`docs/dev/boundary.md`). |
| Truly unmodeled non-VFP EHABI opcodes (WMMX `0xC0..0xC7`, spare `0xB4`/`0xCA..0xCF`/`0xD8..0xFF`) or unknown DWARF register numbers | `complete=False`, `stop_reason` in `{"ehabi-opcode-unsupported", "ehabi-spare", "cfi-register-unsupported"}` on structural-mutation or synthetic negative cells | Accepted only on negative/mutation cells; verifies prefix frames match `shadow_stack`. |
| Deep recursion exceeding `MAX_FRAMES` (64) | `complete=False`, `truncated=True`, `stop_reason == "max-depth"`, `len(result.frames) == 64` | Accepted if all 64 recovered frames match the top 64 frames of `shadow_stack`. |
| Unwind metadata structural mutation sub-mode | `complete=False` with any documented `cfi-*`, `eh-*`, or `ehabi-*` stop reason | Accepted as fail-closed; only uncaught exceptions, budget overruns, or wrong PCs fail. |

### Component 5: Triage, Minimization & Regression Promotion (`ci/fuzz/triage.py`)

Deduplicates findings by `(isa, opt_flags, defect_kind, failing_symbol_or_stop_reason, normalized_opcode_signature)`, minimizes triggering input buffers via `afl-tmin` or deterministic delta-minimization, persists minimal snapshot JSON under `ci/.cache/fuzz/findings/<cell>/<finding-id>/`, and exports standalone deterministic `pytest` regressions under `tests/unit/core/` built via `tests/unit/core/oracle_support.py::build_elf` or compact byte fixtures (zero fuzzing imports).

### Component 6: Container & CI Integration (`ci/containers/Dockerfile.fuzz`)

- Builds on `debian:trixie-slim` + pinned xPack ARM/RISC-V GCC (matching `ci/containers/Dockerfile`), adding `AFL++`, `unicornafl` (ARM + RISC-V backends), and isolated `/opt/fuzz-venv` (`angr`, `unicornafl`, `capstone`).
- Registers `"fuzz"` in `ci/testing/cli.py` (`--profile` choices) and `ci/testing/containers.py` (mapping `"fuzz"` to `ci/containers/Dockerfile.fuzz` and executing `["/opt/fuzz-venv/bin/python", "ci/fuzz/run.py", *(forwarded or ["--mode", "smoke"])]`).
- Adds scheduled/manual CNB pipeline `fuzz-unwind` and Dockerfile-keyed `publish-fuzz-image` in `.cnb.yml` without gating fast PR `validate` jobs.

### Matrix Reconciliation

| Matrix Cell | Governing Components | Status & Evidence |
| --- | --- | --- |
| `armv6m-thumb1`, `armv7m-thumb2`, `armv8m-mainline`, `armv7a-a32` | `ci/fuzz/corpus/build.py`, `ci/fuzz/shadow_stack.py`, `ci/fuzz/harness/runner.py`, `ci/fuzz/oracle.py`, `core/backtrace/` | Supported across `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-fshrink-wrap`, `-flto`, and default vs. `--no-merge-exidx-entries`; Armv6-M/v7-M VFP and `-msave-restore` Excluded (ISA architectural limit). |
| `armv7em-fpu` | Same + `core/backtrace/unwind_ehabi.py` VFP pops + `core/backtrace/unwind.py` VFP CFI skip | Supported across `-O0`/`-Og`/`-Os`/`-Ofast` hard-float `d8-d15` spills; `-msave-restore` Excluded (ISA architectural limit). |
| `rv32-ilp32`, `rv64-lp64` | Same + `core/elf.py` full 31-GPR `RISCV_CONVENTION` + `core/backtrace/unwind_cfi.py` `.eh_frame_hdr` | Supported across `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-msave-restore` (`t0` link reg), `-flto`, and `--eh-frame-hdr`; RISC-V FPU corpus Deferred. |
| `Armv8-M Baseline` (`Cortex-M23`) | — | Excluded (Board/Fixture limit: no Unicorn/QEMU Cortex-M23 model). |
| RTOS saved-context / IRQ / fault / scheduler windows | `tests/integration/` (QEMU/GDB) | Deferred to live QEMU/GDB suites (`tests/integration/`); fuzzing never substitutes for RTOS integration acceptance. |

## Decisions

### Decision 1: Hybrid `angr` (offline seed synthesis) + `AFL++ unicornafl` (concrete differential fuzzing)

- **Choice**: Run `angr` offline per corpus ELF to synthesize initial seeds reaching shrink-wrapped, VFP-spilling, cold-split, and deep call-chain PCs, then execute mutated inputs concretely in `AFL++` + `unicornafl` with a dynamic shadow call stack invoking `core.backtrace.unwind.unwind_chain` in-process.
- **Why**: `angr` solves compound branch guards offline while `unicornafl` delivers native JIT concrete execution with exact architectural ground truth and zero GDB/QEMU IPC overhead.

### Decision 2: Pre-decoded static call/return hook table for shadow call stack

- **Choice**: Pre-decode call, return, and tail-branch addresses once per ELF at startup (`ci/fuzz/shadow_stack.py`) and trigger shadow-stack updates only at those addresses plus sampled stops.
- **Why**: Avoids per-instruction Python decode overhead while faithfully modeling Thumb-1/Thumb-2, A32, RVC/RV32/RV64, tail-call elision, and RISC-V `t0` `-msave-restore` helper calls.

### Decision 3: Dedicated `ci/containers/Dockerfile.fuzz` image isolated from `uv sync --group dev`

- **Choice**: Isolate `AFL++`, `unicornafl`, and `angr` inside `ci/containers/Dockerfile.fuzz` (`/opt/fuzz-venv`) while keeping host-runnable unit tests for `ci/fuzz/corpus/build.py`, `ci/fuzz/shadow_stack.py`, `ci/fuzz/oracle.py`, and `ci/fuzz/triage.py` completely free of `angr`/`unicornafl` imports.
- **Why**: Keeps `pyproject.toml` `project.dependencies == []` and default `uv sync --group dev` lightweight and portable across macOS/Linux hosts.

### Rejected Alternatives

1. **QEMU TCG + GDB per-input fuzzing**: 1–10 execs/s instead of `10^3`–`10^4` execs/s; duplicates live QEMU integration suites.
2. **Pure random byte fuzzing of `.eh_frame`/`.ARM.exidx` without real compiler codegen**: Never produces correlated `(machine code, register/stack state, real GCC metadata)` triples; retained only as a secondary mutation sub-mode.
3. **Pure `angr` symbolic execution without `unicornafl`**: Path explosion on deep recursion/loops and lacks an independent concrete architectural oracle.
4. **Using GDB `bt` as differential oracle**: Shares the same DWARF/EHABI tables as GDR (correlated errors) and collapses throughput.

## Risks / Trade-offs

- **[Risk] Tail-call / sibcall and `-msave-restore` helper transitions can confuse a naive call/return shadow stack** → **Mitigation**: Identify all `STT_FUNC` ranges and `__riscv_save_*`/`__riscv_restore_*` symbols from ELF metadata at startup; validate `ci/fuzz/shadow_stack.py` against `-O0`, `-Og`, `-Os`, and `-Ofast` reference traces in Stage 1 unit tests.
- **[Risk] Unicorn ARM/RISC-V emulation differences for niche `-Ofast` instructions** → **Mitigation**: Restrict corpus CPU flags to ISA subsets supported by Unicorn ARM/RISC-V backends, separate `UC_ERR_INSN_INVALID` telemetry from GDR unwind defects, and pin versions in `Dockerfile.fuzz`.
- **[Risk] `angr` seed generation timeout on complex C slices** → **Mitigation**: Enforce strict per-target step and wall-clock budgets with deterministic fallback seeds and ELF-fingerprint caching under `ci/.cache/fuzz/seeds/`.
- **[Risk] Host developer machines without a running Podman VM cannot execute the `fuzz` container smoke run** → **Mitigation**: Keep corpus compilation (via local xPack GCC), shadow-stack unit tests, differential oracle unit tests, triage/promotion unit tests, and CLI/container wiring unit tests 100% runnable on the host under `uv run pytest`, while gating live `unicornafl`/`angr` runs inside `ci/containers/Dockerfile.fuzz` and scheduled CNB `fuzz-unwind` jobs.

## Migration Plan

1. Implement `ci/fuzz/` and pure host unit tests across Stages 1–3 in [`tasks.md`](tasks.md) without touching GDR runtime packages unless real defects are uncovered and minimized.
2. Implement `ci/containers/Dockerfile.fuzz`, `ci/testing/{cli,containers}.py` `fuzz` profile support, and `ci/fuzz/run.py` (Stage 4), running container smoke when Podman is active or verifying host-side build/CLI/unit coverage and documenting any container-runtime deferral explicitly.
3. Add CNB pipeline configuration (`fuzz-unwind` / `publish-fuzz-image`), `ci/fuzz/README.md`, and HEAD documentation updates (Stage 5), then run all repository quality and prose gates.
