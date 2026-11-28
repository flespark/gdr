# Design

## Context

See [`proposal.md`](proposal.md) for motivation and scope. GDR already isolates its core ELF parsing, instruction decoding, and stack unwinding into pure Python modules with zero `gdb` dependency:

- [`core/elf.py`](../../../core/elf.py): `ElfImage.from_bytes` / `ElfImage.from_path`, `ElfSection`, `CodeSymbol`, `cpu_of`, `RegisterConvention` (`ARM_CONVENTION`, `RISCV_CONVENTION`), and hard parse/execution ceilings (`MAX_FRAMES = 64`, `MAX_CFI_OPCODES = 200_000`, `MAX_CFI_EXPRESSION_BYTES = 1024`, `MAX_CFI_EXPRESSION_STEPS = 4096`, `MAX_CFI_EXPRESSION_STACK = 64`, `MAX_CFI_EXPRESSION_READS = 32`, `MAX_CFI_EXPRESSION_READ_BYTES = 256`, `MAX_EHABI_OPCODES = 4096`, `MAX_STATE_DEPTH = 64`, `MAX_FRAME_READ = 4096`).
- [`core/backtrace/unwind.py`](../../../core/backtrace/unwind.py): `SeedFrame`, `UnwindFrame`, `UnwindResult`, `UnwindMetadata.from_elf`, and `unwind_chain`.
- [`core/backtrace/unwind_cfi.py`](../../../core/backtrace/unwind_cfi.py): `CfaRule`, `RegisterRule`, `EncodedPointerContext`, `CfiRow`, `EhFrameHdr`, `CfiTable`, `parse_cfi_section`, and `parse_eh_frame_hdr`.
- [`core/backtrace/unwind_ehabi.py`](../../../core/backtrace/unwind_ehabi.py): `EhabiTable`, `parse_ehabi`, and `unwind_ehabi`.
- [`core/backtrace/unwind_expr.py`](../../../core/backtrace/unwind_expr.py): `evaluate_cfi_expression` (bounded integer DWARF 5 §2.5.1 evaluator rejecting `DW_OP_reg*`/`DW_OP_regx` and non-terminal `DW_OP_stack_value`).
- [`core/backtrace/unwind_leaf.py`](../../../core/backtrace/unwind_leaf.py): `LeafProof`, `prove_leaf_return` (`MAX_LEAF_INSTRUCTIONS = 32`, `MAX_LEAF_BYTES = 128`, `MAX_LEAF_SYMBOLS = 65536`), backed by [`core/insn_arm.py`](../../../core/insn_arm.py) (`decode_arm`), [`core/insn_thumb.py`](../../../core/insn_thumb.py) (`decode_thumb`), and [`core/insn_riscv.py`](../../../core/insn_riscv.py) (`riscv_code_decoder`).

Because `unwind_chain` consumes only `SeedFrame`, `UnwindMetadata`, and a pure `Reader = Callable[[int, int], bytes | None]` callback, a host-side differential fuzzer can feed exact emulated memory and registers directly into GDR's production unwinder at thousands of snapshots per second without launching GDB or QEMU.

### Current Codebase Stress Points Under `-Os` and `-Ofast`

Inspecting `core/backtrace/` directly reveals exact compiler-codegen interactions that `-O0`/`-Og` QEMU fixtures rarely or never exercise:

| Compiler optimization / ABI pattern | Affected GDR module & line contract | Expected stress / failure behavior |
| --- | --- | --- |
| **Shrink-wrapping** (`-fshrink-wrap`, enabled at `-O2`/`-Os`/`-Ofast`) | `core/backtrace/unwind.py` (`unwind_chain`, EHABI-vs-CFI override when `outcome[1] != sp`) | Moves prologue pushes past fast-path branches so PCs after `symbol.start` have `sp == caller_sp`. EHABI encodes one post-prologue rule per function; GDR must override EHABI with per-PC DWARF CFI when CFI disagrees, and must not mis-unwind when only EHABI is present. |
| **Prologue entry (`lookup_pc == symbol.start`)** | `core/backtrace/unwind.py` (`ehabi_unexecuted_prologue`) | EHABI non-zero VSP delta at `symbol.start` records `ehabi-prologue-unexecuted` and defers to per-PC DWARF CFI or `prove_leaf_return`; optimized tail-entry/cold-entry labels test symbol-start matching (`(entry.start & ~1) == symbol.start`). |
| **`-fomit-frame-pointer`** | `core/backtrace/unwind.py` (`_unwind_frame_pointer`, `allow_frame_pointer`) | Reuses `r7` (Arm Thumb) or `s0`/`fp` (RISC-V) as a general-purpose register; verifies that failed EHABI/CFI metadata (`has_metadata == True`) never falls back to `_unwind_frame_pointer`, and that gap-only FP fallback rejects misaligned/out-of-bounds GP values. |
| **Tail-call / sibcall optimization** (`-foptimize-sibling-calls` at `-O2`/`-Os`/`-Ofast`) | `core/backtrace/unwind.py` (`unwind_chain` caller chain) | Replaces `BL`/`JAL` + epilogue with `B`/`J` after popping the intermediate frame. The intermediate callee legally vanishes from stack/LR, so the differential oracle must model tail-call elision rather than reporting false mismatches. |
| **Epilogue sharing & cold/hot block splitting** (`-freorder-blocks-and-partition`, `.text.unlikely`) | `core/backtrace/unwind_cfi.py` (`CfiTable.row_for`, `DW_CFA_remember_state` `0x0A`, `DW_CFA_restore_state` `0x0B`), `core/backtrace/unwind_ehabi.py` (`EhabiTable.entry_for`) | Splits one logical function into disjoint code spans with separate FDEs or shared epilogue blocks, stressing `DW_CFA_remember_state`/`restore_state` (`MAX_STATE_DEPTH = 64`), overlapping/duplicate FDE start PCs, and `ElfImage.function_containing` matching. |
| **RISC-V `-msave-restore`** (common under `-Os`) | `core/backtrace/unwind_cfi.py` (`_parse_fde`, `_run_cfi`), `core/backtrace/unwind_leaf.py` (`prove_leaf_return`), `core/elf.py` (`RISCV_CONVENTION.live_registers`) | Replaces inline prologues/epilogues with calls/tail-jumps to `__riscv_save_*` and `__riscv_restore_*` helpers using `t0` (`x5`) as an alternate link register and custom CFI rules (`return_register != 1`, `DW_CFA_def_cfa_offset`, `DW_CFA_register`). Note that `RISCV_CONVENTION.live_registers` currently captures only 14 registers (`ra`/`x1`, `sp`/`x2`, `s0..s11`) and omits `t0` (`x5`), so live seeds halted inside `__riscv_save_*` fail with `cfi-return-address-missing` unless `t0` is populated. |
| **Aggressive inlining & constant/literal pools** | `core/backtrace/unwind_leaf.py` (`_function_span`, `$d` anchor trimming), `core/insn_thumb.py` (`ldr_literal`) | Places literal pools inside/after Thumb functions (delimited by `$d` mapping symbols) and synthesizes tiny leaf helpers; stresses `prove_leaf_return` straight-line subset boundaries and clobbered-register stripping (`leaf-register-unavailable`). |
| **Compact EHABI inline vs. `.ARM.extab` personality 1/2** | `core/backtrace/unwind_ehabi.py` (`_eh_insn_words`, `unwind_ehabi`) | Large frames or complex saves spill from 3-byte compact model 0 into multi-word `.ARM.extab` (personality `1`/`2`), exercising `0xB2` ULEB VSP increments, `0x80..0x8F` arbitrary masks, `0x90..0x9F` VSP-from-reg (`r7`/`r11`), and `0xB1` low-register pops. |
| **VFP / FP callee-saved rules under `-Ofast` + hard/softfp ABI** | `core/backtrace/unwind.py` (`_unwind_cfi` `register_count = 16`), `core/backtrace/unwind_ehabi.py` (`unwind_ehabi`) | `_unwind_cfi` rejects DWARF register numbers `>= 16` on Arm (`cfi-register-unsupported`), and `unwind_ehabi` rejects VFP pop opcodes `0xB3`/`0xC8`/`0xC9`/`0xD0..0xD7` (`ehabi-opcode-unsupported`). Differential fuzzing tracks these exact fail-closed triggers and guides future VFP-register support if opened. |
| **DWARF CFI expression rules** | `core/backtrace/unwind_cfi.py` (`0x0F`, `0x10`, `0x16`), `core/backtrace/unwind_expr.py` (`evaluate_cfi_expression`) | Dynamic stack realignment (VLAs, over-aligned locals at `-Ofast` vectorization) emits `DW_CFA_def_cfa_expression`, `DW_CFA_expression`, and `DW_CFA_val_expression`, stressing `breg`/`bregx`, `DW_OP_deref`/`deref_size`, `DW_OP_bra`/`skip` boundary checks, and `DW_OP_stack_value` terminal-only checks. |

## Goals / Non-Goals

**Goals:**

- Catch silent compatibility defects in `core.backtrace` across real GCC `-Os`/`-Ofast` codegen for Arm (Thumb-1, Thumb-2, A32) and RISC-V (RV32, RV64) with zero false alarms from expected fail-closed limits.
- Achieve high snapshot throughput (`10^3`–`10^4` unwind evaluations per second per worker) by running concrete execution in `unicornafl` and calling `core.backtrace.unwind.unwind_chain` in-process without GDB or QEMU process startup overhead.
- Use `angr` offline to synthesize inputs that reach shrink-wrapped, deep, and cold-split paths that blind byte mutation rarely enters.
- Keep `angr`, `AFL++`, and `unicornafl` completely isolated inside `ci/containers/Dockerfile.fuzz`, while promoting every confirmed finding into a standalone deterministic `tests/unit/core/` regression test.

**Non-Goals:**

- Emulating RTOS hardware peripherals (NVIC, SCB `CFSR`/`HFSR`/`FPCCR`, `SysTick`, RISC-V CLINT/PLIC) or scheduler context-switch assembly; those remain exclusively verified by live QEMU/GDB suites (`tests/integration/`).
- Modifying `core/` to emit fuzzing telemetry or conditionally alter runtime behavior under fuzzing.
- Replacing Layer 1/2 `pyelftools`/`capstone` structural decoder oracles (`tests/unit/core/test_oracle_*.py`); this tier complements static section/instruction parity with dynamic execution call-stack parity.

## Architecture

```text
+-----------------------------------------------------------------------------+
| 1. Target & Optimization Corpus Builder (ci/fuzz/corpus/)                   |
|    C/ASM micro-benchmarks + RTOS pure C slices                              |
|    xPack arm-none-eabi-gcc & riscv-none-elf-gcc                             |
|    Flags: -O0/-O2/-Os/-Ofast x -fomit-frame-pointer x -fshrink-wrap         |
|           x -msave-restore x -mthumb/-marm x -funwind-tables / stripped     |
|    Output: ELF + manifest.json (ISA, flags, entry, stop sites, symbols)     |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 2. Offline Seed & State Synthesis (ci/fuzz/seeds/ -- angr)                  |
|    CFGFast -> enumerate prologue / body / epilogue / cold-split / helper PCs|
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
|    At sampled stop PCs: snapshot (regs, stack_bytes, shadow_stack)          |
|    Invoke core.backtrace.unwind.unwind_chain(seed, metadata, read=...)      |
+-------------------------------------+---------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 4. Differential Oracle & Triage (ci/fuzz/oracle.py, ci/fuzz/triage.py)      |
|    Compare UnwindResult vs. shadow stack (tail-call & PC-1 aware)           |
|    Bucket: DEFECT (crash/mismatch) vs. EXPECTED_FAIL_CLOSED (telemetry)     |
|    Minimize failing (ELF, input, stop_pc) -> deterministic tests/unit/core/ |
+-----------------------------------------------------------------------------+
```

### Component 1: Target & Optimization Corpus Builder (`ci/fuzz/corpus/`)

The corpus consists of two source classes compiled with GDR's pinned xPack GCC toolchains (matching [`ci/containers/Dockerfile`](../../../ci/containers/Dockerfile): `arm-none-eabi-gcc 15.2.1-1.1` and `riscv-none-elf-gcc 15.2.0-1`):

1. **Targeted C and Assembly Micro-Benchmarks (`ci/fuzz/corpus/targets/`)**:
   - **Shrink-wrapping & fast-path/slow-path branches**: functions whose early return skips callee-saved pushes while the slow path spills 4–8 callee-saved registers and calls nested callees.
   - **Deep recursion & mutual recursion with input-driven depth**: drives stack growth up to `MAX_FRAMES` (64) and exercises `max-depth` truncation versus complete root termination (`seed.root_pc`).
   - **Tail-call / sibcall chains**: functions compiled with `-foptimize-sibling-calls` mixed with non-tail calls to test oracle tail-call accounting and `caller_pc - 1` lookup accuracy at the end of a function.
   - **Dynamic stack alignment & VLAs (`__attribute__((aligned(32)))`, `alloca`)**: forces GCC to emit `DW_CFA_def_cfa_expression`, `DW_CFA_expression`, and frame-pointer/CFA re-anchoring (`0x90..0x9F` in EHABI).
   - **Cold/hot splitting & switch jump tables**: `__attribute__((cold))` / `__builtin_expect` blocks and dense switch tables producing multiple FDEs or `.ARM.exidx` entries and `DW_CFA_remember_state`/`DW_CFA_restore_state`.
   - **Leaf & assembly helpers**: pure scalar leaf functions (with and without literal pools / `$d` anchors), hand-written assembly routines lacking `.eh_frame`/`.ARM.exidx` to exercise `prove_leaf_return`, and intentionally non-scalar leaf routines (containing conditional branches or SP updates) that `prove_leaf_return` must refuse.
   - **RISC-V `-msave-restore` stress**: multi-register callee-save functions compiled with `-Os -msave-restore` so GCC links `__riscv_save_0..12` and `__riscv_restore_0..12`.
   - **Stripped / partial-metadata variants**: same compiled ELF passed through `objcopy --remove-section=.debug_frame` (EHABI-only on Arm; `.eh_frame`-only on RISC-V), `--remove-section=.ARM.exidx` (CFI-only on Arm), and `--remove-section=.eh_frame --remove-section=.debug_frame --remove-section=.ARM.exidx` (leaf / gap-only FP fallback).
2. **Extracted Pure RTOS Function Slices**:
   - Self-contained C algorithms mirroring RT-Thread and FreeRTOS list/heap/queue helpers (without hardware MMIO dependencies) compiled under `-Os` and `-Ofast` to capture realistic embedded control-flow density and register pressure.

**Target ISA × Optimization Matrix**:

| Target Cell | Compiler & ISA / ABI Flags | Optimization & Unwind Toggles |
| --- | --- | --- |
| `armv6m-thumb1` | `arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb -mfloat-abi=soft` | `{-O0, -O2, -Os, -Ofast}` × `{-funwind-tables, -fno-unwind-tables}` × `{-fomit-frame-pointer, -fno-omit-frame-pointer}` |
| `armv7m-thumb2` | `arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -mfloat-abi=soft` | Same + `-fshrink-wrap`, `-freorder-blocks-and-partition` |
| `armv7em-fpu` | `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard` | `{-Os, -Ofast}` (tracks expected VFP fail-closed stop reasons vs. integer-only frame parity) |
| `armv8m-mainline` | `arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -mfloat-abi=soft` | `{-O2, -Os, -Ofast}` × `-funwind-tables` |
| `armv7a-a32` | `arm-none-eabi-gcc -mcpu=cortex-a9 -marm -mfloat-abi=soft` | `{-O2, -Os, -Ofast}` (validates A32 leaf proofs & EHABI with `allow_frame_pointer=False`) |
| `rv32-ilp32` | `riscv-none-elf-gcc -march=rv32imac_zicsr -mabi=ilp32` | `{-O0, -O2, -Os, -Ofast}` × `{-msave-restore, -mno-save-restore}` × `{-funwind-tables, -fasynchronous-unwind-tables}` |
| `rv64-lp64` | `riscv-none-elf-gcc -march=rv64imac_zicsr -mabi=lp64` | Same + `--eh-frame-hdr` (`PT_GNU_EH_FRAME` / `.eh_frame_hdr` binary-search dispatch) |

Every cell links against a minimal flat bare-metal linker script placing `.text` at a fixed flash base (for example `0x08000000` on Arm, `0x80000000` on RISC-V), `.data`/`.bss`/stack at fixed RAM (for example `0x20000000`..`0x20010000`, 64 KiB downward-growing stack with known `[stack_low, stack_high)`), retaining `KEEP(*(.eh_frame))`, `KEEP(*(.eh_frame_hdr))`, and `*(.ARM.exidx*)`, and exporting a single deterministic entry symbol `fuzz_entry(const uint8_t *buf, size_t len)` whose return address is a dedicated sentinel symbol `fuzz_root_sentinel` (passed as `SeedFrame.root_pc`).

### Component 2: Seed & State Synthesis (`ci/fuzz/seeds/` via `angr`)

Pure coverage-guided mutation struggles to satisfy compound branch guards leading into cold-split blocks, VLA alignment paths, or deep recursive branches in compiled C code. `angr` runs **offline once per built corpus cell** (never in the `AFL++` hot loop):

1. **CFG and Site Discovery**: Loads the corpus ELF with `angr.Project(elf_path, auto_load_libs=False)` and runs `CFGFast` to map every reachable function from `fuzz_entry`. For each function, selects high-value target PCs:
   - Exact entry instruction (`symbol.start`, testing `ehabi-prologue-unexecuted`),
   - Mid-prologue and post-prologue instructions (testing per-PC CFI advancement and shrink-wrap transition boundaries),
   - Pre-call / post-call sites and cold-split blocks (`.text.unlikely`),
   - Mid-epilogue instructions (where callee-saved registers are partially restored and `DW_CFA_restore_state` applies).
2. **Bounded Concolic / Symbolic Solving**: Creates a symbolic input buffer (`claripy.BVS("fuzz_in", 8 * max_len)`) mapped at a fixed input buffer address passed in `r0`/`a0` (with symbolic length in `r1`/`a1`, bounded to `<= 256` bytes), runs `SimulationManager` with `DFS` + loop-limiter (`LoopSeer`) and strict per-target budgets (`max_steps`, `timeout_seconds`), and concretizes a valid byte vector whenever a state reaches an uncovered target PC.
3. **Corpus Emission**: Deduplicates synthesized byte vectors by SHA-256 and writes them to `ci/.cache/fuzz/seeds/<cell>/` alongside a `sites.json` list of interesting PCs for deterministic stop sampling.

### Component 3: Concrete Execution & Ground-Truth Call-Stack Oracle (`AFL++` + `unicornafl`)

During fuzzing, `AFL++` mutates input byte buffers (`fuzz_entry(buf, len)`) using `unicornafl` (`uc_afl_fuzz` / Python `unicornafl.uc_afl_fuzz`) in persistent fork-server mode:

1. **Memory & Register Setup**:
   - Loads `ElfImage.from_path(elf_path)` and `UnwindMetadata.from_elf(elf)` **once before the fork server** so ELF/CFI/EHABI table parsing is amortized across all fuzz iterations (with a separate periodic cold-parse mode when fuzzing `.eh_frame`/`.ARM.exidx` structural mutations).
   - Maps ELF executable and data sections into Unicorn, maps a dedicated 64 KiB stack `[stack_low, stack_high)` pre-filled with a deterministic sentinel pattern (`0xA5`), initializes `SP = stack_high`, sets `LR`/`ra = fuzz_root_sentinel` (Thumb bit set when `fuzz_root_sentinel` is Thumb), and copies the `AFL++` mutated input bytes into the fixed input buffer.
   - Enforces a hard instruction limit (for example `50_000` instructions per input) via Unicorn `count` parameter so infinite loops never wedge a worker.
2. **Dynamic Shadow Call Stack (Ground-Truth Oracle)**:
   - Installs a lightweight code hook (`UC_HOOK_CODE` or block-boundary + branch-site pre-decoded table using `core.insn_arm` / `core.insn_thumb` / `core.insn_riscv` or `capstone` computed once at startup) tracking exact call/return events:
     - **Arm (Thumb/A32)**:
       - On `BL` / `BLX`: pushes `ShadowFrame(call_site_pc=pc, return_pc=next_pc_normalized, sp_at_call=sp, callee_pc=target_normalized, is_helper=target in helper_addrs)`.
       - On `BX LR`, `MOV PC, LR`, `POP {..., pc}`, `LDMIA sp!, {..., pc}`, `LDR pc, [sp], #...`: pops matching `ShadowFrame` entries whose `sp_at_call <= new_sp` (and reconciles tail-call chains where multiple calls share the same `return_pc` / `sp_at_call`).
       - On intra-function-exit `B` / `BX rN` to another `STT_FUNC` entry (tail-call / sibcall): annotates the top `ShadowFrame` as `tail_called_from.append(prev_func)` without pushing a new return frame, preserving exact ground-truth knowledge of elided frames.
     - **RISC-V (RV32/RV64)**:
       - On `JAL rd, target` or `JALR rd, rs1, imm` with `rd == 1` (`ra`) or `rd == 5` (`t0`, used by `-msave-restore` `__riscv_save_*` helpers): pushes `ShadowFrame(call_site_pc=pc, return_pc=next_pc, sp_at_call=sp, link_reg=rd, callee_pc=target)`.
       - On `RET` (`jalr x0, x1, 0`) or `JR t0` (`jalr x0, x5, 0`, used by `__riscv_save_*` return): pops matching `ShadowFrame`.
       - On `J target` (`jal x0, target`) / `JR rs1` (`rs1 not in (1, 5)`) targeting another `STT_FUNC` entry (including `__riscv_restore_*` tail-jumps): records a tail-call annotation on the active frame.
   - Pre-decoding static branch/call/return PCs from the ELF once at startup avoids per-instruction decoding overhead inside the Unicorn hook: the hook only triggers at known call/return addresses and sampled stop addresses!
3. **In-Process GDR Unwind Invocation**:
   - At sampled stop PCs (all `sites.json` targets hit during the run, plus deterministic stride/edge-triggered stops inside prologues, bodies, and epilogues):
     - Reads the architectural register map into `SeedFrame.regs`: `r0..r15` on Arm (matching `ARM_CONVENTION.live_registers`) and the full `x1..x31` GPR set on RISC-V (covering `ra`/`x1`, `sp`/`x2`, `s0..s11`, plus caller-saved GPRs such as `t0`/`x5` needed by `-msave-restore` helpers — noting that `RISCV_CONVENTION.live_registers` in `core/elf.py` currently reads only the 14 registers `ra`, `sp`, `s0..s11` for live GDB seeds, which can also be cross-checked in a strict live-seed sub-check).
     - Snapshots stack bytes `[min(sp, stack_high), stack_high]` (or serves a bounded `read(addr, size)` directly over Unicorn's stack slice clamped to `[stack_low, stack_high)`).
     - Builds `SeedFrame(pc=cur_pc, sp=cur_sp, regs=reg_map, source="live", root_pc=fuzz_root_sentinel, root_reason="task-entry")`.
     - Calls `core.backtrace.unwind.unwind_chain(seed, metadata, read=stack_reader, max_depth=MAX_FRAMES, stack_low=stack_low, stack_high=stack_high, allow_frame_pointer=(isa != "armv7-a"))`.

### Component 4: Differential Oracle & Crash/Mismatch Predicates (`ci/fuzz/oracle.py`)

For each `(shadow_stack, unwind_result)` pair at a stop PC, the differential oracle enforces strict invariants and classifies outcomes into **True Defects** (triggering an `AFL++` crash / CI failure) versus **Expected Fail-Closed Refusals** (recorded as telemetry counters):

#### True Defect Predicates (MUST fail / trigger `SIGABRT` in `AFL++` worker)

1. **Uncaught exception**: Any Python exception escaping `ElfImage.from_bytes`, `UnwindMetadata.from_elf`, `unwind_chain`, or `prove_leaf_return` (GDR's unwinder contract converts every malformed or unsupported record into a string `stop_reason`).
2. **Wrong recovered caller PC**: For any recovered frame `i >= 1` in `result.frames` (excluding the seed frame `0`), `frame.pc` MUST equal the corresponding expected `return_pc` in the dynamic shadow call stack (top-to-bottom, skipping tail-call-elided callees that left no return address on stack/LR). Any divergent PC, skipped non-tail frame, or fabricated address is a **critical mismatch defect**.
3. **False completeness**: `result.complete is True` when either:
   - `result.stop_reason != seed.root_reason`, or
   - the recovered chain did not reach `fuzz_root_sentinel` at the bottom of the shadow stack, or
   - `result.truncated is True` simultaneously with `result.complete is True`.
4. **Silent budget / contract violation**:
   - `len(result.frames) > max_depth` or `len(result.frames) > MAX_FRAMES`,
   - `result.frames == ()` on a valid in-code, in-bounds seed,
   - `result.stop_reason == "loop"` when the dynamic shadow stack contains no cycle and valid metadata covers the PC,
   - `frame.method == "frame-pointer"` on an Armv7-A target (`allow_frame_pointer=False`) or at a PC where metadata (`ehabi`/`cfi`) was present and failed (violating GDR's no-fallback-after-metadata-failure invariant).
5. **Non-monotonic or out-of-bounds SP progression**: Any unwound step that succeeds while reading outside `[stack_low, stack_high)` (verified by a wrapper `Reader` asserting every `read(addr, size)` request stays inside `[stack_low, stack_high)` and `size <= MAX_FRAME_READ`).
6. **Unexpected refusal on fully-covered core-integer code**: On corpus cells compiled with `-funwind-tables` and soft/integer ABI (where no VFP callee-save or unsupported DWARF register rule exists), stopping early with `complete=False` on a non-tail frame covered by valid GCC-emitted CFI/EHABI is flagged as a **coverage-gap / compatibility defect** for triage.

#### Expected Fail-Closed Classifications (Telemetry Only, Non-Crash)

| Condition | Expected `UnwindResult` | Oracle handling |
| --- | --- | --- |
| Tail-call / sibcall elided intermediate frame | Intermediate callee absent from `result.frames`; caller above it matches `shadow_stack` | Accepted as exact match using shadow-stack tail-call annotation. |
| Stripped / `-fno-unwind-tables` non-leaf function without FP | `complete=False`, `stop_reason` in `{"no-unwind-info", "fp-register-missing", "fp-misaligned", "fp-stack-underflow", "fp-stack-overflow", "fp-no-progress", "fp-below-sp", "fp-memory-error"}` | Accepted as expected fail-closed stop; still verifies every frame recovered *before* the stop matches the shadow stack! |
| Arm VFP / FP callee-saves (`-mfloat-abi=hard`/`softfp`, `-Ofast` FP spill) | `complete=False`, `stop_reason` in `{"ehabi-opcode-unsupported", "cfi-register-unsupported"}` | Accepted as known fail-closed limit (tracked in telemetry to quantify `-Ofast` FPU impact); verifies prefix frames match shadow stack. |
| Unimplemented DWARF expression location (`DW_OP_reg*`/`DW_OP_regx`) | `complete=False`, `stop_reason == "cfi-expression-register-location"` | Accepted as documented fail-closed contract (`docs/dev/boundary.md`). |
| Unaligned / non-scalar leaf function without unwind table | `prove_leaf_return` returns `None`; `complete=False` | Accepted as expected fail-closed refusal. |
| Deep recursion exceeding `MAX_FRAMES` (64) | `complete=False`, `truncated=True`, `stop_reason == "max-depth"`, `len(result.frames) == 64` | Accepted if all 64 recovered frames match the top 64 frames of `shadow_stack`. |
| Unwind metadata structural mutation sub-mode (fuzzed `.eh_frame`/`.ARM.exidx` bytes) | `complete=False` with any documented `cfi-*`, `eh-*`, or `ehabi-*` stop reason | Accepted as fail-closed; only uncaught exceptions, hangs/budget overruns, or wrong recovered PCs fail. |

### Component 5: Triage, Minimization & Regression Promotion (`ci/fuzz/triage.py`)

When a defect is captured under `ci/.cache/fuzz/findings/<cell>/<finding-id>/`:

1. **Deduplication**: Fingerprints findings by `(isa, opt_flags, defect_kind, failing_symbol_or_stop_reason, normalized_opcode_signature)` so duplicate inputs hitting the same compiler/unwinder bug collapse into one triage bucket.
2. **Input & State Minimization**:
   - Runs `afl-tmin` (or delta-minimization over the input buffer) to find the shortest input reaching the failing `(stop_pc, defect_kind)`.
   - Captures the exact minimal snapshot JSON (`elf_sha256`, `stop_pc`, `seed_regs`, `stack_low`, `stack_high`, `stack_bytes_hex`, `expected_shadow_pcs`, `actual_result`).
3. **Deterministic Unit-Test Promotion**:
   - Exports a self-contained regression generator that extracts either:
     - the minimal ELF sections (`.text` slice, `.ARM.exidx`/`.ARM.extab` or `.eh_frame`/`.debug_frame`, `.symtab`, `.ARM.attributes`/`.riscv.attributes`) packaged via `tests/unit/core/oracle_support.py::build_elf`, or
     - a compact byte fixture in `tests/unit/core/test_unwind_*.py` invoking `UnwindMetadata.from_elf` and `unwind_chain` directly.
   - Promoted tests run under standard `uv run pytest tests/unit --cov` with **zero** `angr`, `AFL++`, or `unicornafl` imports.

### Component 6: Container & CI Integration (`ci/containers/Dockerfile.fuzz`)

- **Dedicated Image (`ci/containers/Dockerfile.fuzz`)**: Builds on top of the same `debian:trixie-slim` + pinned xPack ARM/RISC-V GCC base convention as [`ci/containers/Dockerfile`](../../../ci/containers/Dockerfile), adding `AFL++`, `unicornafl` (compiled with ARM and RISC-V Unicorn backends), and an isolated Python virtualenv (`/opt/fuzz-venv`) containing `angr`, `unicornafl`, and `capstone`.
- **Zero Impact on Default Dev / Runtime**: `pyproject.toml` `project.dependencies` remains `[]`, `dependency-groups.dev` remains unchanged, and `tests/unit/core/test_boundary.py` requires no relaxation.
- **Container Profile & CLI**: Registers `fuzz` in both `ci/testing/cli.py` (extending `--profile` choices from `("qemu", "gdb12", "gdb-latest")` to include `"fuzz"`) and `ci/testing/containers.py` (mapping `fuzz` to `ci/containers/Dockerfile.fuzz` and dispatching its container command to `["/opt/fuzz-venv/bin/python", "ci/fuzz/run.py", *(forwarded or ["--mode", "smoke"])]` instead of the default `["python3", "ci/test.py", *inner]` runner). Contributors invoke `python3 ci/test.py container run --profile fuzz -- --mode smoke` (or `--mode campaign --duration <seconds>`, `--mode replay --finding <path>`):
  - `--mode smoke`: short deterministic corpus build + `angr` seed pass + bounded 60-second `unicornafl` campaign for local verification,
  - `--mode campaign --duration <seconds>`: multi-core scheduled/manual CI fuzzing run with persistent corpus cache under `ci/.cache/fuzz/`,
  - `--mode replay --finding <path>`: zero-fuzz deterministic replay of a captured defect.
- **Hosted CI Mode**: Scheduled weekly (or manual trigger) CNB pipeline (`fuzz-unwind`) + `publish-fuzz-image` keyed strictly by `ci/containers/Dockerfile.fuzz`, publishing crash artifacts and summary telemetry without slowing down per-PR `validate`, `rtthread`, or `freertos` pipelines.

## Decisions

### Decision 1: Hybrid `angr` (offline seed synthesis) + `AFL++ unicornafl` (concrete differential fuzzing)

- **Choice**: Run `angr` offline per corpus ELF to synthesize initial seeds reaching shrink-wrapped, cold-split, and deep call-chain PCs, then execute mutated inputs concretely in `AFL++` + `unicornafl` with a dynamic shadow call stack invoking `core.backtrace.unwind.unwind_chain` in-process.
- **Why**: `angr` excels at solving branch conditions to reach hard-to-enter compiled control-flow paths, while `unicornafl` delivers fast concrete register/stack execution with zero GDB/QEMU startup cost and exact architectural PC/SP ground truth. Calling `unwind_chain` in-process tests GDR's exact production code paths directly.

### Decision 2: Pre-decoded static call/return hook table for shadow call stack

- **Choice**: Disassemble each corpus ELF once at harness startup to build a `set[int]` of call, return, and tail-branch addresses (plus stop-sampling PCs), and only inspect/update the shadow stack at those PCs inside Unicorn hooks.
- **Why**: Decoding every executed instruction inside Python during Unicorn execution would bottleneck throughput by 10–50x. Pre-computing branch/call/return descriptors once per ELF keeps the Unicorn hook fast while remaining 100% faithful to Thumb-1/Thumb-2, A32, and RVC/RV32/RV64 instruction semantics.

### Decision 3: Dedicated `ci/containers/Dockerfile.fuzz` image isolated from `uv sync --group dev`

- **Choice**: Isolate `AFL++`, `unicornafl`, and `angr` inside `ci/containers/Dockerfile.fuzz` (`/opt/fuzz-venv`) rather than adding them to `pyproject.toml` `[dependency-groups].dev` or `ci/containers/Dockerfile`.
- **Why**: `angr` pulls heavy native solvers (`z3`, `claripy`, `pyvex`, `cle`) and `unicornafl` requires custom-built `AFL++` + Unicorn C libraries that conflict with lightweight macOS/Linux contributor setups and bloat the QEMU matrix image. Isolation preserves fast `uv sync --group dev` and enforces `tests/unit/core/test_boundary.py`.

### Rejected Alternatives

1. **QEMU TCG + GDB per-input fuzzing**:
   - *Why rejected*: Spawning or driving QEMU + GDB remote RSP per mutated input yields ~1–10 executions/second instead of `10^3`–`10^4`/second, adds massive IPC flakiness, and duplicates what `tests/integration/` already tests deterministically. Live QEMU remains the right tool for RTOS hardware IRQ/fault/scheduler acceptance, not high-throughput `-Os`/`-Ofast` codegen fuzzing.
2. **Pure random byte fuzzing of `.eh_frame` / `.ARM.exidx` sections without real compiler codegen**:
   - *Why rejected*: Random byte mutation tests parser crash-resistance (which GDR already heavily bounds via `MAX_*` constants and unit tests) but never produces correlated `(compiled machine code, dynamic register/stack state, real GCC CFI/EHABI metadata)` triples. It therefore misses real `-Os`/`-Ofast` ABI bugs such as shrink-wrapped EHABI-vs-CFI disagreement, `-msave-restore` `t0` link-register handling, or epilogue `DW_CFA_restore_state` drift. (Structural section mutation is kept only as a secondary sub-mode, never the primary oracle.)
3. **Pure `angr` symbolic execution without `unicornafl` concrete shadow-stack execution**:
   - *Why rejected*: Symbolic execution suffers path explosion on deep call chains, loops, and stack-array indexing; symbolic register/memory states must still be concretized before feeding GDR's concrete `Reader` and `SeedFrame`; and `angr`'s own unwinder/stack model cannot act as an independent ground-truth oracle without risking correlated assumptions. `unicornafl` concrete execution provides an independent architectural ground-truth shadow call stack at native JIT speed.
4. **Using GDB's own `bt` command as the differential oracle instead of a dynamic shadow call stack**:
   - *Why rejected*: GDB reads the exact same `.eh_frame`/`.debug_frame`/`.ARM.exidx` sections as GDR, so compiler metadata bugs or shared misinterpretations between GDB and GDR would agree silently; furthermore, invoking GDB per stop destroys fuzzing throughput. A dynamic shadow call stack recorded during concrete execution is ground truth independent of unwind metadata.

## Risks / Trade-offs

- **[Risk] Tail-call / sibcall and `-msave-restore` helper transitions can confuse a naive call/return shadow stack** → **Mitigation**: Identify all `STT_FUNC` entry ranges and `__riscv_save_*`/`__riscv_restore_*` helper symbols from ELF metadata at startup; distinguish intra-function branches from inter-function tail jumps (`B`/`J`/`JR` into another `STT_FUNC` start) and validate the shadow-stack tracker itself against `-O0` and `-Os` reference traces in Stage 1 unit tests before enabling fuzzing.
- **[Risk] Unicorn ARM/RISC-V emulation differences for niche `-Ofast` instructions (e.g., DSP/SIMD or specific Armv8-M encodings)** → **Mitigation**: Restrict corpus CPU flags to ISA subsets supported by Unicorn's ARM (`UC_ARCH_ARM`, Cortex-M/A modes) and RISC-V (`UC_ARCH_RISCV`, RV32/RV64) backends, log Unicorn decode/fetch errors (`UC_ERR_INSN_INVALID`) separately from GDR unwind defects, and pin Unicorn/unicornafl versions in `ci/containers/Dockerfile.fuzz`.
- **[Risk] `angr` seed generation timeout on complex C slices** → **Mitigation**: Cap `angr` exploration strictly per target function (step count + wall-clock timeout), fall back to deterministic handcrafted seed inputs for any timed-out target, and cache generated seeds by ELF fingerprint in `ci/.cache/fuzz/seeds/`.
- **[Risk] High volume of expected fail-closed stops under `-Ofast` VFP builds masking true integer-path defects** → **Mitigation**: Keep soft-float integer cells separate from `armv7em-fpu` cells, report per-stop-reason telemetry histograms per cell, and alert on any regression in recovered-frame rate or any new unexpected stop reason.
- **[Risk] Maintenance drift between `ci/fuzz/` and `core/backtrace/` APIs** → **Mitigation**: Run `--mode smoke` in scheduled CI and cover `ci/fuzz/oracle.py` classification logic with fast unit tests (using pure mock snapshots without importing `angr`/`unicornafl`).

## Migration Plan

1. Implement `ci/fuzz/` and `ci/containers/Dockerfile.fuzz` incrementally across Stages 1–5 in [`tasks.md`](tasks.md) without touching GDR runtime packages until real defects are discovered and minimized.
2. Run initial `-Os`/`-Ofast` fuzzing campaigns locally and in manual CI to triage findings, fix any confirmed `core/backtrace/` defects, and promote minimized unit tests to `tests/unit/core/`.
3. Enable the scheduled weekly CI campaign (`fuzz-unwind`) and land HEAD documentation updates (`ci/fuzz/README.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`).
4. Rollback is trivial: because `ci/fuzz/` and `ci/containers/Dockerfile.fuzz` are fully decoupled from `core/`, `rtthread/`, `freertos/`, and default CI pipelines, disabling the scheduled job or removing `ci/fuzz/` leaves runtime and unit/integration suites completely unaffected.
