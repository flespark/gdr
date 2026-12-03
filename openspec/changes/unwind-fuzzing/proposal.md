# Proposal

## Why

GDR verifies `-O0` and `-Og` firmware across RT-Thread and FreeRTOS through host unit tests (`tests/unit/core/test_unwind*.py`), static `pyelftools`/`capstone` decoder oracles (`tests/unit/core/test_oracle_*.py`), and closed-loop QEMU/GDB integration suites (`docs/dev/backtrace.md`, `docs/dev/testing.md`). With saved-context profile selection (`<rtos>/stack_frame_profile.py`), assembly transition profiles versus runtime `vTaskSwitchContext` classification (`freertos/backtrace/switch_runtime.py`), Arm EHABI/CFI VFP callee-save handling, and full 31-GPR RISC-V live seeds established in `core/backtrace/`, production firmware still exercises aggressive compiler optimizations (`-O2`, `-Os`, `-Ofast`, `-fomit-frame-pointer`, `-fshrink-wrap`, `-msave-restore`, `-flto`, cold/hot block splitting, and default linker `.ARM.exidx` entry merging) that `-O0`/`-Og` QEMU fixtures never emit. Without a dedicated differential verification tier over real optimized compiler output and dynamic call-stack execution, subtle incompatibilities in `core/backtrace/` (shrink-wrapped EHABI-vs-CFI disagreement, merged `.ARM.exidx` gaps, VFP pop edge cases, unhandled `DW_CFA_*` rules, `-msave-restore` helper transitions, or silent frame-pointer/loop defects) remain undetected until users hit them on field firmware.

## What Changes

- Introduce an isolated `angr + AFL++ unicornafl` differential fuzzing verification tier under `ci/fuzz/` (with a dedicated `ci/containers/Dockerfile.fuzz` image and `fuzz` container profile) targeting GDR's pure, GDB-independent unwinding stack (`core/elf.py`, `core/backtrace/unwind.py`, `core/backtrace/unwind_cfi.py`, `core/backtrace/unwind_ehabi.py`, `core/backtrace/unwind_expr.py`, `core/backtrace/unwind_leaf.py`, and instruction decoders `core/insn_arm.py`, `core/insn_thumb.py`, `core/insn_riscv.py`).
- Add a multi-ISA compiler corpus builder compiling C and assembly micro-benchmarks plus extracted pure RTOS C function slices across Arm (Armv6-M Thumb-1, Armv7-M/Armv7E-M Thumb-2 including hard-float VFP `d8-d15` spills, Armv8-M Mainline, Armv7-A A32) and RISC-V (RV32 `ilp32`, RV64 `lp64`) under `-O0`, `-Og`, `-O2`, `-Os`, `-Ofast`, `-fomit-frame-pointer`, `-fshrink-wrap`, `-msave-restore`, `-flto`, `-mthumb`/`-marm`, default versus `--no-merge-exidx-entries` linking, and `-funwind-tables` / `-fasynchronous-unwind-tables` versus stripped/partial unwind metadata.
- Add an `angr`-based offline seed and state synthesizer that recovers CFGs, samples reachable prologue/body/epilogue/cold-split PCs across call chains, and solves path constraints to generate concrete initial input seeds reaching deep or shrink-wrapped execution points.
- Add an `AFL++` + `unicornafl` concrete execution and shadow-call-stack oracle harness that hooks hardware call/return instructions (`BL`/`BLX`/`BX LR`/`POP {pc}` on Arm; `JAL`/`JALR` including `t0`/`x5` `-msave-restore` links on RISC-V), captures exact dynamic ground-truth call chains alongside full live architectural registers (`r0..r15` on Arm, all 31 non-zero integer GPRs `x1..x31` matching `RISCV_CONVENTION.live_registers` on RISC-V) and bounded stack memory at sampled stops, and invokes `core.backtrace.unwind.unwind_chain` directly with zero GDB dependency.
- Add a differential oracle classifier separating true unwinder defects (including unexpected failures on Arm VFP `d8-d15` spills or RISC-V `t0` `-msave-restore` helpers covered by valid GCC unwind metadata) from documented fail-closed refusals (such as tail-call frame elision, stripped-code metadata gaps, `DW_OP_reg*`, unmodeled WMMX/spare EHABI opcodes, or unknown register numbers), paired with an automated minimization and regression-promotion workflow that exports minimized deterministic unit tests into `tests/unit/core/` requiring zero fuzzing dependencies.
- Add scheduled and manual CI fuzzing campaign orchestration (`fuzz-unwind` and `publish-fuzz-image` in `.cnb.yml`) with persistent corpus caching, and update HEAD documentation (`ci/fuzz/README.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`, `AGENTS.md`) once the harness lands.

## Scope, Non-Goals, and Coverage Matrix

### In Scope

- Pure `core.backtrace` unwinding (`UnwindMetadata.from_elf`, `ElfImage.resolve_static_symbol`, and `unwind_chain`) across Arm EHABI (`.ARM.exidx`/`.ARM.extab`, including VFP pop opcodes `0xB3`/`0xB8..0xBF`/`0xC8`/`0xC9`/`0xD0..0xD7` and default entry merging), DWARF CFI (`.eh_frame`, `.eh_frame_hdr`/`PT_GNU_EH_FRAME`, `.debug_frame`, unconditional per-PC CFI override over EHABI, architectural FP/VFP target-register skipping, and `evaluate_cfi_expression`), instruction-proven leaf returns (`prove_leaf_return`), and gap-only frame-pointer fallback (`_unwind_frame_pointer`).
- Compiler optimization stress across Arm (`armv6-m`, `armv7-m`, `armv7e-m` soft & hard-float FPU, `armv8-m.mainline`, `armv7-a`) and RISC-V (`riscv32`, `riscv64`) builds using GDR's pinned xPack GCC toolchains (`arm-none-eabi-gcc` and `riscv-none-elf-gcc`).
- Bounded differential checks verifying exact caller PC recovery, stack-pointer monotonicity, complete versus partial stop reasons, preserved explicit `ehabi-*` errors, loop prevention, and memory/opcode budget enforcement.

### Non-Goals

- Does **not** replace or weaken live QEMU/GDB closed-loop acceptance suites (`tests/integration/`) for RTOS kernel layouts, saved-context profile selection (`<rtos>/stack_frame_profile.py`), hardware IRQ/SysTick/fault cross-stack transitions (`core/backtrace/unwind_arm.py`, `core/backtrace/unwind_riscv.py`), SCB/FPU lazy stacking, or assembly/runtime scheduler-transition verification (`<rtos>/backtrace/*_scheduler_switch.py`, `freertos/backtrace/switch_runtime.py`).
- Does **not** add `angr`, `AFL++`, `unicornafl`, `unicorn`, or any other third-party package to GDR's runtime (`pyproject.toml` `project.dependencies` stays `[]`) or to default `uv sync --group dev`.
- Does **not** perform raw stack scanning or heuristic return-address guessing; GDR's fail-closed contract remains mandatory.
- Does **not** add unshipped roadmap claims or empty skeleton files to HEAD documentation (`docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`, `AGENTS.md`) before the harness is implemented.

### ISA × Execution-Context × RTOS Coverage Matrix

| ISA | RTOS / Target Scope | Pure C/ASM Unwind Fuzzing (`-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-fshrink-wrap`, `-flto`) | VFP / FP Callee-Save Fuzzing | `-msave-restore` & `t0` Live Seeds | RTOS Saved-Context / IRQ / Fault / Scheduler Windows |
| --- | --- | --- | --- | --- | --- |
| Armv6-M (`Cortex-M0`, Thumb-1) | Pure `core/backtrace/` (RTOS-agnostic; covers RT-Thread & FreeRTOS codegen) | Supported | Excluded (ISA architectural limit: Armv6-M has no VFP unit) | Excluded (ISA architectural limit: RISC-V-only option) | Deferred to live QEMU/GDB (`tests/integration/`; M0 fault Excluded: ISA architectural limit) |
| Armv7-M (`Cortex-M3`, Thumb-2) | Pure `core/backtrace/` (RT-Thread & FreeRTOS codegen) | Supported (incl. `-fshrink-wrap`, cold split, default `.ARM.exidx` merge) | Excluded (ISA architectural limit: Cortex-M3 has no FPU) | Excluded (ISA architectural limit) | Deferred to live QEMU/GDB (`tests/integration/`) |
| Armv7E-M (`Cortex-M4`/`M4F`, Thumb-2) | Pure `core/backtrace/` (RT-Thread & FreeRTOS codegen) | Supported | Supported (hard-float `d8-d15` EHABI `0xB3`/`0xC8`/`0xC9`/`0xD0..0xD7` & CFI `64..95`/`256..287`) | Excluded (ISA architectural limit) | Deferred to live QEMU/GDB (`tests/integration/`) |
| Armv8-M Mainline (`Cortex-M33`, Thumb-2) | Pure `core/backtrace/` (RT-Thread & FreeRTOS codegen) | Supported | Supported (when `fpv5-sp-d16` enabled; soft-float integer baseline in default cell) | Excluded (ISA architectural limit) | Deferred to live QEMU/GDB (`tests/integration/`; AN505 `DACCVIOL` Excluded: Board/Fixture limit) |
| Armv8-M Baseline (`Cortex-M23`) | Pure `core/backtrace/` | Excluded (Board/Fixture limit: no Unicorn/QEMU Cortex-M23 profile) | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) | Excluded (Board/Fixture limit: `unverified-port`) |
| Armv7-A (`Cortex-A9`, A32) | Pure `core/backtrace/` (RT-Thread `4.x` codegen; FreeRTOS Armv7-A Deferred) | Supported (`allow_frame_pointer=False`) | Deferred | Excluded (ISA architectural limit) | Deferred to live QEMU/GDB (RT-Thread saved/live) / Deferred (IRQ/fault/scheduler) |
| RV32 (`rv32imac_zicsr`, `ilp32`) | Pure `core/backtrace/` (RT-Thread & FreeRTOS codegen) | Supported (incl. `-flto`, `-fshrink-wrap`, `.eh_frame` & `.debug_frame`) | Deferred (`rv32imac` integer corpus; CFI `f0..f31` unit-verified) | Supported (`-msave-restore`, full `x1..x31` live seed including `t0`/`x5`) | Deferred to live QEMU/GDB (`tests/integration/`; non-`ecall` sync fault Deferred) |
| RV64 (`rv64imac_zicsr`, `lp64`) | Pure `core/backtrace/` (RT-Thread & FreeRTOS codegen) | Supported (incl. `--eh-frame-hdr` / `PT_GNU_EH_FRAME` binary search, `-flto`) | Deferred (`rv64imac` integer corpus; CFI `f0..f31` unit-verified) | Supported (`-msave-restore`, full `x1..x31` live seed including `t0`/`x5`) | Deferred to live QEMU/GDB (`tests/integration/`; non-`ecall` sync fault Deferred) |

## Deliverables and Acceptance Criteria

1. **Corpus & Shadow-Stack Oracle Prototype**: Builds `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast` (plus `-fshrink-wrap`, `-msave-restore`, `-flto`, Arm VFP `d8-d15` spills, and default `.ARM.exidx` merging) Arm and RISC-V micro-benchmark ELFs, runs concrete execution with a verified shadow call stack, and invokes `core.backtrace.unwind.unwind_chain` directly on captured snapshots with zero uncaught exceptions.
2. **`angr` Seed Synthesis Pipeline**: Generates concrete input seeds reaching shrink-wrapped prologues, cold-split blocks, VFP spill frames, `-msave-restore` helpers, and deep multi-frame chains across the corpus.
3. **Differential Oracle & Triage Classifier**: Classifies every mismatch into actionable defect buckets versus documented fail-closed exclusions, with pure unit tests verifying zero false negatives on injected unwind bugs (wrong caller PC, silent loop, false `complete=True`, uncaught exception, unexpected refusal on VFP `d8-d15` or `-msave-restore` `t0` frames).
4. **Regression Promotion**: Minimizes at least one real or injected `-Os`/`-Ofast` failure into a standalone deterministic `pytest` case under `tests/unit/core/` that passes under default `uv run pytest tests/unit --cov` with zero fuzzing dependencies installed.
5. **Isolated Container, CI Campaign & HEAD Docs**: Ships `ci/containers/Dockerfile.fuzz`, registers the `fuzz` profile in `ci/testing/cli.py` and `ci/testing/containers.py`, adds scheduled/manual CNB workflow support, and updates HEAD documentation following `.agents/skills/gdr-doc/SKILL.md` (`ci/fuzz/README.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`, `AGENTS.md`).

## Capabilities

### New Capabilities

- `unwind-fuzzing`: Differential `angr + AFL++ unicornafl` fuzzing verification tier for GDR's pure `core.backtrace` CFI, EHABI (including VFP pops and merged entries), leaf-proof, and gap-only frame-pointer unwinder under `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-fshrink-wrap`, `-msave-restore`, and `-flto` across Arm and RISC-V.

### Modified Capabilities

<!-- None: openspec/specs/ stays empty per openspec/config.yaml. -->

## Impact

- **Affected runtime code**: Read-only verification target across `core/elf.py`, `core/backtrace/unwind.py`, `core/backtrace/unwind_cfi.py`, `core/backtrace/unwind_ehabi.py`, `core/backtrace/unwind_expr.py`, `core/backtrace/unwind_leaf.py`, `core/insn_arm.py`, `core/insn_thumb.py`, and `core/insn_riscv.py`; any real defects uncovered during fuzzing campaigns produce targeted fixes and deterministic unit tests under `tests/unit/core/`.
- **New tooling paths (on implementation)**: `ci/fuzz/` (corpus sources, compiler matrix builder, `angr` seed generator, `unicornafl` harness and differential oracle, minimizer/promoter, and `ci/fuzz/README.md`) and `ci/containers/Dockerfile.fuzz`.
- **Dependencies and CI**: Zero changes to `pyproject.toml` `project.dependencies` or default `dev` dependency group (`tests/unit/core/test_boundary.py::test_runtime_dependencies_stay_empty` stays untouched and green); fuzzing dependencies live exclusively inside `ci/containers/Dockerfile.fuzz` and optional fuzzing CI jobs.
- **Planned HEAD documentation updates (upon implementation)**: `ci/fuzz/README.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`, `docs/dev/backtrace.md`, `ci/README.md`, and `AGENTS.md` CI pipeline table.
