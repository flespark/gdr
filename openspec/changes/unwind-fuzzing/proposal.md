# Proposal

## Why

GDR currently validates task unwinding through host unit tests (`tests/unit/core/test_unwind*.py`), static `pyelftools`/`capstone` decoder oracles (`tests/unit/core/test_oracle_*.py`), and closed-loop QEMU/GDB integration suites compiled predominantly at `-O0` or `-Og` (`docs/dev/backtrace.md`, `docs/dev/testing.md`). Production embedded firmware frequently compiles with `-Os` or `-Ofast` alongside `-fomit-frame-pointer`, `-fshrink-wrap`, `-msave-restore`, cold/hot block splitting, and aggressive register allocation, generating DWARF CFI, ARM EHABI, and leaf-function instruction sequences that `-O0`/`-Og` fixtures never emit. Without a dedicated differential verification tier over real optimized compiler output and dynamic call-stack execution, subtle incompatibilities in `core/backtrace/` (mis-selected EHABI vs. per-PC CFI rows, unhandled `DW_CFA_*` or EHABI opcodes, leaf-proof over-acceptance or over-rejection, or silent frame-pointer/loop defects) remain undetected until users hit them on field firmware.

## What Changes

- Introduce an isolated `angr + AFL++ unicornafl` differential fuzzing verification tier under `ci/fuzz/` (with a dedicated `ci/containers/Dockerfile.fuzz` image and `fuzz` container profile) targeting GDR's pure, GDB-independent unwinding stack (`core/elf.py`, `core/backtrace/unwind.py`, `core/backtrace/unwind_cfi.py`, `core/backtrace/unwind_ehabi.py`, `core/backtrace/unwind_expr.py`, `core/backtrace/unwind_leaf.py`, and instruction decoders `core/insn_arm.py`, `core/insn_thumb.py`, `core/insn_riscv.py`).
- Add a multi-ISA compiler corpus builder compiling C and assembly micro-benchmarks plus extracted RTOS function slices across Arm (Armv6-M Thumb-1, Armv7-M/Armv7E-M Thumb-2, Armv7-A A32/Thumb) and RISC-V (RV32 `ilp32`, RV64 `lp64`) under `-O0`, `-O2`, `-Os`, `-Ofast`, `-fomit-frame-pointer`, `-fshrink-wrap`, `-msave-restore`, `-mthumb`/`-marm`, and `-funwind-tables` versus stripped/partial unwind metadata.
- Add an `angr`-based offline seed and state synthesizer that recovers CFGs, samples reachable prologue/body/epilogue/cold-split PCs across call chains, and solves path constraints to generate valid initial inputs and register/stack seeds reaching deep or shrink-wrapped execution points.
- Add an `AFL++` + `unicornafl` concrete execution and shadow-call-stack oracle harness that hooks hardware call/return instructions (`BL`/`BLX`/`BX LR`/`POP {pc}` on Arm; `JAL`/`JALR` on RISC-V), captures exact dynamic ground-truth call chains alongside live registers and bounded stack memory at sampled stops, and invokes `core.backtrace.unwind.unwind_chain` directly with zero GDB dependency.
- Add a differential oracle classifier separating true unwinder defects from expected fail-closed refusals (such as tail-call frame elision, absent unwind metadata, or unsupported `DW_OP_reg*` / VFP register rules), paired with an automated minimization and regression-promotion workflow that exports minimized deterministic unit tests into `tests/unit/core/` requiring zero fuzzing dependencies.
- Add scheduled and manual CI fuzzing campaign orchestration with persistent corpus caching, and update HEAD documentation (`ci/fuzz/README.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`) once the harness lands.

## Scope and Non-Goals

### In Scope

- Pure `core.backtrace` unwinding (`UnwindMetadata.from_elf` and `unwind_chain`) across ARM EHABI (`.ARM.exidx`/`.ARM.extab`), DWARF CFI (`.eh_frame`, `.eh_frame_hdr`/`PT_GNU_EH_FRAME`, `.debug_frame`, and `evaluate_cfi_expression`), instruction-proven leaf returns (`prove_leaf_return`), and gap-only frame-pointer fallback (`_unwind_frame_pointer`).
- Compiler optimization stress across Arm (`armv6-m`, `armv7-m`, `armv7e-m`, `armv8-m.mainline`, `armv7-a`) and RISC-V (`riscv32`, `riscv64`) builds using GDR's pinned xPack GCC toolchains (`arm-none-eabi-gcc` and `riscv-none-elf-gcc`).
- Bounded differential checks verifying exact caller PC recovery, stack-pointer monotonicity, complete vs. partial stop reasons, loop prevention, and memory/opcode budget enforcement.

### Non-Goals

- Does **not** replace or weaken live QEMU/GDB closed-loop acceptance suites (`tests/integration/`) for RTOS kernel layouts, hardware IRQ/SysTick/fault cross-stack transitions (`core/backtrace/unwind_arm.py`, `core/backtrace/unwind_riscv.py`), SCB/FPU lazy stacking, or compiled scheduler-switch verification (`<rtos>/backtrace/*_scheduler_switch.py`).
- Does **not** add `angr`, `AFL++`, `unicornafl`, `unicorn`, or any other third-party package to GDR's runtime (`pyproject.toml` `project.dependencies` stays `[]`) or to default `uv sync --group dev`.
- Does **not** perform raw stack scanning or heuristic return-address guessing; GDR's fail-closed contract remains mandatory.
- Does **not** add unshipped roadmap claims or empty skeleton files to HEAD documentation (`docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`, `AGENTS.md`) before the harness is implemented.

## Deliverables and Acceptance Criteria

1. **Corpus & Shadow-Stack Oracle Prototype**: Builds `-O0`/`-O2`/`-Os`/`-Ofast` Arm and RISC-V micro-benchmark ELFs, runs them in `unicornafl` with a verified shadow call stack, and invokes `core.backtrace.unwind.unwind_chain` directly on captured snapshots with zero uncaught exceptions.
2. **`angr` Seed Synthesis Pipeline**: Generates concrete input seeds reaching shrink-wrapped prologues, cold-split blocks, `-msave-restore` helpers, and deep multi-frame chains across the corpus.
3. **Differential Oracle & Triage Classifier**: Classifies every mismatch into actionable defect buckets versus documented fail-closed exclusions, with unit tests verifying zero false negatives on injected unwind bugs (wrong caller PC, silent loop, false `complete=True`, uncaught exception).
4. **Regression Promotion**: Minimizes at least one real or injected `-Os`/`-Ofast` failure into a standalone deterministic `pytest` case under `tests/unit/core/` that passes under default `uv run pytest tests/unit --cov` with zero fuzzing dependencies installed.
5. **Isolated Container, CI Campaign & HEAD Docs**: Ships `ci/containers/Dockerfile.fuzz`, scheduled/manual CI workflow support, and HEAD documentation following the verification-tier checklist in `.agents/skills/gdr-doc/SKILL.md` (`ci/fuzz/README.md` plus concise links/updates in `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, and `ci/README.md`).

## Capabilities

### New Capabilities

- `unwind-fuzzing`: Differential `angr + AFL++ unicornafl` fuzzing verification tier for GDR's pure `core.backtrace` CFI, EHABI, leaf-proof, and gap-only frame-pointer unwinder under `-Os`/`-Ofast` and aggressive compiler optimization flags across Arm and RISC-V.

### Modified Capabilities

<!-- None: no existing capability specs under openspec/specs/ are modified. -->

## Impact

- **Affected runtime code**: Read-only verification target across `core/elf.py`, `core/backtrace/unwind.py`, `core/backtrace/unwind_cfi.py`, `core/backtrace/unwind_ehabi.py`, `core/backtrace/unwind_expr.py`, `core/backtrace/unwind_leaf.py`, `core/insn_arm.py`, `core/insn_thumb.py`, and `core/insn_riscv.py`; any real defects uncovered during fuzzing campaigns produce targeted fixes and deterministic unit tests under `tests/unit/core/`.
- **New tooling paths (on implementation)**: `ci/fuzz/` (corpus sources, compiler matrix builder, `angr` seed generator, `unicornafl` harness and differential oracle, minimizer/promoter, and `ci/fuzz/README.md`) and `ci/containers/Dockerfile.fuzz`.
- **Dependencies and CI**: Zero changes to `pyproject.toml` `project.dependencies` or default `dev` dependency group (`tests/unit/core/test_boundary.py::test_runtime_dependencies_stay_empty` stays untouched and green); fuzzing dependencies live exclusively inside `ci/containers/Dockerfile.fuzz` and optional fuzzing CI jobs.
- **Planned HEAD documentation updates (upon implementation)**: `ci/fuzz/README.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`, and `AGENTS.md` CI pipeline table if a dedicated CI pipeline is added.
