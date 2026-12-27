---
name: gdr-arch-audit
description: Post-implementation structural and behavioral audit for multi-module, cross-adapter, or file-layout GDR changes — checks cross-axis sibling parity, symmetric peer naming, core helper reuse and orphan cleanup, test-to-module alignment, architecture/manifest sync, and exact behavioral contracts plus dispatch hygiene.
---

# GDR Architecture Audit

Run this skill as a **post-implementation audit pass** before finishing multi-module, cross-adapter, or file-layout changes. Inspect `git status --short` and `git diff --stat`, execute all six checks in order, and fix concrete gaps directly.

## Check 1: Cross-axis sibling parity

Classify each modified file by its governing variation axis and sweep every sibling before finishing:

| Modified area | Governing axes | Required sibling sweep |
| --- | --- | --- |
| **ISA-sensitive unwinding and decoders** (`src/<rtos>/{stackpc,stack_frame_profile}.py`, `src/<rtos>/backtrace/`, `src/core/backtrace/`, `src/core/insn_*.py`, `src/core/elf.py`) | RTOS adapter × ISA × execution context | Sweep sibling RTOS adapters (`src/freertos/` ↔ `src/rtthread/`) **and** sibling ISAs (`unwind_arm` ↔ `unwind_riscv`, `insn_arm`/`insn_thumb` ↔ `insn_riscv`, `arm_scheduler_switch` ↔ `riscv_scheduler_switch`). Separate ISA architectural limits from QEMU board/fixture limits. |
| **Kernel-object and inspection logic** (`src/<rtos>/{layout,navigation,adapter,views,diagnostics,commands,objects,heap}.py`) | RTOS adapter × kernel version / config toggle | Sweep sibling RTOS adapters **and** version/config branches (version eras, SMP, MPU, FPU, trace-off, static-only, heap managers). Do not invent ISA splits for DWARF/config-driven inspection. |
| **Shared `src/core/` contracts** | Core contract × every consumer | Sweep every `RtosAdapter`, `src/gdr.py`, and `vscode/` when JSON schema fields or command contracts change. |

Record an explicit disposition for every sibling: **Applied symmetrically** (change + test landed) or **Inapplicable with evidence** (`file:line` kernel ABI or ISA justification). Never leave a sibling silently unchecked.

## Check 2: Symmetric peer naming

When a second architecture, variant, or domain joins a module or package, qualify **all** peers symmetrically at both file level (`arm_scheduler_switch.py` alongside `riscv_scheduler_switch.py`; `unwind_arm.py` alongside `unwind_riscv.py`) and in-file symbol level (`arm_*` alongside `riscv_*`). Update all imports, [`docs/dev/architecture.md`](../../../docs/dev/architecture.md) (diagram and inventory), `tests/unit/core/test_boundary.py`, and `tests/coverage_mutation_tiers.json` in the same change.

## Check 3: Shared `src/core/` reuse and orphaned-symbol cleanup

Consult the per-file inventory in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md) before keeping any new helper inside an adapter or subpackage:

1. Reuse existing `src/core/` primitives for GDB console I/O (`gdb_bridge`), DWARF layout/list access (`gdb_layout`), macros (`gdb_macros`), presentation models (`presentation`), formatting/tables/help (`formatting`, `printers`, `help`), object resolution (`object_ref`), version decoding (`version`), ELF/decoders (`elf`, `insn_*`), and unwind orchestration (`backtrace/`).
2. Keep a helper adapter-local only when kernel ABI semantics genuinely differ; lift shared cross-adapter helpers into `src/core/` with zero RTOS identifiers (gated by `tests/unit/core/test_boundary.py`).
3. **Delete orphaned and superseded symbols**: remove zero-caller legacy classes, functions, constants, or compatibility aliases/wrappers instead of keeping unused definitions; confirm with `rg` across `src/` and `tests/`.

## Check 4: Test-to-module structural alignment

- **Host unit tests (`tests/unit/<pkg>/`)**: mirror production modules as `test_<module>.py` (focused splits reserved for large subpackages such as `test_unwind_*.py`, `test_*scheduler_*.py`, `test_oracle_*.py`).
- **Closed-loop tests (`tests/integration/<rtos>/`, `tests/integration/bare/`)**: group by exercised capability (`test_printers.py`, `test_commands.py`, `test_api.py`, `test_backtrace.py`, etc.); place cross-RTOS panel invariants in `tests/integration/test_panel_tables.py`.
- **No ad-hoc bug/PR test files**: add regression cases to the test module owning the modified production module or capability.
- **Narrow CI unit scope**: keep `tests/unit/ci/` strictly scoped to `ci/testing/` (no unit tests for standalone scripts under `ci/checks/`, `ci/scripts/`, or `ci/release/`).

## Check 5: Directory ownership and inventory sync

Verify every added or moved file resides in its owning directory per [`AGENTS.md`](../../../AGENTS.md) and [`docs/dev/architecture.md`](../../../docs/dev/architecture.md) (never mix RTOS-specific logic into `src/core/`, production `layout.py` imports into `tests/support/`, or per-RTOS fixtures into `ci/testing/`).

Whenever a production module is added, moved, renamed, or removed, synchronize all four inventories in the same change:

- The ASCII layering diagram in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md).
- The sole per-file responsibility inventory table in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md).
- The module/layer map in `tests/unit/core/test_boundary.py` (for `src/core/` modules).
- The coverage/mutation tier manifest in `tests/coverage_mutation_tiers.json`.

Whenever `ci/testing/`, `ci/fixture/`, or `tests/fuzz/` changes CLI options,
matrix groups, builder overrides, or fixture layouts, load
[`ci/AGENTS.md`](../../../ci/AGENTS.md) and synchronize
[`ci/README.md`](../../../ci/README.md),
[`docs/dev/testing.md`](../../../docs/dev/testing.md), and the owning fixture or
tier README in the same change.

## Check 6: Behavioral contracts and dispatch hygiene

- **Assert exact output and state**: verify every CLI/API scenario (`--help`/`-h` renders `HelpTree` without warnings, tab completion works with intermixed flags, invalid/empty arguments fail closed without breaking the GDB session) with exact assertions rather than non-crash checks.
- **Hot-path dispatch hygiene**: cache declarative command trees and `ArgumentParser` instances rather than rebuilding them on every command or completion keystroke, and parse `argv` once per dispatch.

## Completion criteria

```bash
uv run pytest tests/unit/core/test_boundary.py tests/unit/core/test_code_hygiene.py
uv run ruff check .
uv run pyright
```

Pass requires: explicit disposition for every sibling, symmetric peer names, zero duplicated `core/` helpers or zero-caller orphan symbols, aligned test modules, synchronized `docs/dev/architecture.md` + boundary/tier manifests, and exact behavioral/dispatch assertions.
