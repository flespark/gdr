---
name: gdr-arch-audit
description: Run as a post-implementation structural and behavioral audit pass over non-trivial GDR code, test, or layout changes — checks scope-aware cross-axis sibling parity (RTOS adapters, ISAs, kernel versions/config toggles), symmetric naming across files and symbols, shared core/ helper reuse and orphaned-symbol cleanup, test-to-module structural alignment, directory ownership and architecture-map synchronization, and end-to-end behavioral contracts plus runtime dispatch hygiene.
---

# GDR Architecture Audit

Run this skill as a **post-implementation audit pass** before finishing non-trivial code, test, or file-layout changes. It catches six recurring structural and behavioral blind spots that unit tests and static linters do not detect on their own.

## Workflow

Inspect the full outgoing diff (`git status --short` and `git diff --stat`) and execute all six checks in order. Fix structural and behavioral gaps directly rather than deferring them silently.

### Check 1: Cross-axis sibling parity (scope-aware)

Classify every modified file by its governing variation axis before sweeping siblings:

| Modified area | Governing axes | Required sibling sweep |
| --- | --- | --- |
| **ISA-sensitive unwinding and profiles** (`src/<rtos>/stackpc.py`, `src/<rtos>/stack_frame_profile.py`, `src/<rtos>/backtrace/`, `src/core/backtrace/`, `src/core/insn_arm.py`, `src/core/insn_thumb.py`, `src/core/insn_riscv.py`, `src/core/elf.py`) | RTOS adapter × ISA × execution context | Sweep **both** sibling RTOS adapters (`src/freertos/` ↔ `src/rtthread/` across `stackpc.py`, `stack_frame_profile.py`, and `backtrace/{unwind,unwind_context,unwind_gdb,arm_scheduler_switch,riscv_scheduler_switch,scheduler_seed}.py`) **and** sibling ISAs (`src/core/backtrace/unwind_arm.py` ↔ `src/core/backtrace/unwind_riscv.py`, `src/core/insn_arm.py` / `src/core/insn_thumb.py` ↔ `src/core/insn_riscv.py`, `arm_scheduler_switch.py` ↔ `riscv_scheduler_switch.py`). Separate **ISA architectural limits** (such as Armv6-M lacking `VTOR`/`ICTR`/`CCR` or RISC-V `mepc` nesting constraints) from **board/fixture limits** (such as a QEMU machine lacking a fault register or live IRQ trigger). |
| **Kernel-object and inspection logic** (`src/<rtos>/layout.py`, `src/<rtos>/navigation.py`, `src/<rtos>/adapter.py`, `src/<rtos>/views.py`, `src/<rtos>/diagnostics.py`, `src/<rtos>/commands.py`, `src/freertos/objects.py`, `src/freertos/heap.py`) | RTOS adapter × kernel version / config toggle | Sweep sibling RTOS adapters **and** kernel-version / compile-time config-toggle branches within each adapter (such as version eras, SMP, MPU, FPU, trace-off, static-only, and heap managers). Do not invent artificial ISA splits when the inspection logic is DWARF-, version-, or config-driven. |
| **Shared `src/core/` modules** (`src/core/adapter.py`, `src/core/presentation.py`, `src/core/api.py`, `src/core/commands.py`, `src/core/formatting.py`, `src/core/gdb_bridge.py`, `src/core/gdb_layout.py`, `src/core/heapmap.py`, `src/core/help.py`, `src/core/layout.py`, `src/core/object_ref.py`, `src/core/source_paths.py`, `src/core/version.py`) | Core contract × every consumer | Sweep every `RtosAdapter` (`src/freertos/`, `src/rtthread/`, and any additional adapter), `src/gdr.py`, and `vscode/` when JSON schema fields or command contracts change. |

Record an explicit disposition for every sibling before finishing:

- **Applied symmetrically**: the matching change and test landed in the sibling.
- **Inapplicable with evidence**: cite the concrete kernel ABI or ISA reason (`file:line`) why the sibling does not share the condition.

Never leave a sibling silently unchecked.

### Check 2: Symmetric naming (files and in-file symbols)

Whenever a peer architecture, variant, or domain joins an existing module or package, qualify **all** peers symmetrically:

- **Files**: prefix every peer by its distinguishing axis instead of leaving the original peer unprefixed while prefixing only the newcomer (for example, `arm_scheduler_switch.py` alongside `riscv_scheduler_switch.py`; `src/core/backtrace/unwind_arm.py` alongside `src/core/backtrace/unwind_riscv.py`).
- **In-file symbols**: apply the same symmetric qualification to peer classes, functions, helper names, and constants inside `backtrace/` modules and `stack_frame_profile.py` (for example, `arm_*` alongside `riscv_*` rather than an unprefixed default alongside `riscv_*`).

If a single-peer module gains a second peer, rename the first peer symmetrically in the same change and update its imports, `pyproject.toml` `[tool.coverage.run]` entries, both the ASCII layering diagram and module responsibility table in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md), and the [`AGENTS.md`](../../../AGENTS.md) file map.

### Check 3: Shared `src/core/` helper reuse and orphaned-symbol cleanup

Before keeping a new helper function or data structure inside an adapter or subpackage, check whether a shared primitive already exists in `src/core/`:

- [`src/core/gdb_bridge.py`](../../../src/core/gdb_bridge.py): single-home GDB console I/O (`write_stdout`, `write_stderr`, `warn`, `err`, `info`), symbol and type lookup, `classify_value_type`, `arch_or_default`, `get_arch_info`, `loaded_object_path`, `loadable_ranges`, `list_variables`, `read_int`, `read_uint_at`, `safe_dereference`, `array_item`, `TARGET_ACCESS_ERRORS`, and command/function exception guards.
- [`src/core/gdb_macros.py`](../../../src/core/gdb_macros.py): `macro_defined`, `read_macro_int`, `read_macro_int_in_source`, `read_macro_text`, and `read_macro_text_in_source`.
- [`src/core/gdb_layout.py`](../../../src/core/gdb_layout.py): `member_offset`, `container_of`, `value_at`, `read_field`, `read_field_at`, `read_path`, `resolve_list_head`, and `iter_list`.
- [`src/core/printers.py`](../../../src/core/printers.py) and [`src/core/help.py`](../../../src/core/help.py): terminal width detection, layout-driven pretty-printers, `ProgressReporter`, table/detail formatting, structured help, and help rendering.
- [`src/core/source_paths.py`](../../../src/core/source_paths.py): GDB and ELF/DWARF source path resolution and session caching.
- [`src/core/layout.py`](../../../src/core/layout.py): pure metadata declarations (`SupportsStructs`, `StructField`, `StructLayout`, `ListHook`). Printer registration belongs to [`src/core/printers.py`](../../../src/core/printers.py).
- [`src/core/presentation.py`](../../../src/core/presentation.py), [`src/core/adapter.py`](../../../src/core/adapter.py), [`src/core/commands.py`](../../../src/core/commands.py), and [`src/core/formatting.py`](../../../src/core/formatting.py): pure typed cell/table/detail/report builders, `RtosAdapter` protocol, shared command parsers and renderers, address and source formatting, `fill_watermark`, and `format_waiters`.
- [`src/core/object_ref.py`](../../../src/core/object_ref.py) and [`src/core/version.py`](../../../src/core/version.py): object reference resolution, version parsing and decoding, and target verdicts.
- [`src/core/elf.py`](../../../src/core/elf.py), [`src/core/stack_frame_parser.py`](../../../src/core/stack_frame_parser.py), and the [Arm](../../../src/core/insn_arm.py), [Thumb](../../../src/core/insn_thumb.py), and [RISC-V](../../../src/core/insn_riscv.py) decoders: ELF evidence, bounded slot readers, ISA checks, and control-flow analysis.
- [`src/core/backtrace/`](../../../src/core/backtrace/): unwind types/budgets (`unwind_types.py`), live and saved seeds, scheduler-stage evidence, task and boot report assembly, exception and trap adapters, stack segments, and the bounded unwind driver.

Apply three rules:

1. Reuse an existing `core/` helper instead of adding a local duplicate for GDB evaluation, DWARF field/type access, list walking, formatting, object-reference resolution, or live/boot unwind orchestration.
2. Keep a helper adapter-local only when kernel ABI semantics genuinely differ; lift repeated cross-adapter patterns into `core/` without leaking any RTOS identifier into `core/` (verified by `tests/unit/core/test_boundary.py`).
3. **Remove orphaned and superseded symbols**: after replacing, splitting, or consolidating code, delete every zero-caller legacy class, function, helper, constant, or compatibility wrapper left behind in production modules instead of retaining unused definitions. Confirm with `rg` across the repository that no unreferenced superseded symbol remains.

### Check 4: Test-to-module structural alignment

Verify that every added or modified test file matches GDR's module-aligned test layout:

- **Host unit tests (`tests/unit/<pkg>/`)**: mirror production module names as `test_<module>.py` (with focused subsystem splits reserved for large subpackages such as `core/backtrace/` -> `test_unwind_*.py`, `<rtos>/backtrace/` -> `test_backtrace*.py` / `test_*scheduler_*.py` / `test_*trap_unwind.py`, and differential `test_oracle_*.py`).
- **Closed-loop integration tests (`tests/integration/<rtos>/`)**: group tests by exercised capability (`test_printers.py`, `test_functions.py`, `test_commands.py`, `test_api.py`, `test_startup.py`, `test_backtrace.py`, `test_fixtures.py`, plus explicit RTOS lanes such as `test_smp.py`, `test_snapshot.py`, `test_boot.py`, `test_variants.py`), and place cross-RTOS snapshot/panel invariants in `tests/integration/test_panel_tables.py`.
- **No ad-hoc test files**: never create bug-name, PR-name, or single-board feature-name test modules; place new regression cases in the test module owning the modified production module or capability.
- **Narrow CI unit scope**: keep `tests/unit/ci/` strictly scoped to `ci/testing/`; do not add unit tests for standalone scripts under `ci/checks/`, `ci/scripts/`, or `ci/release/`.

### Check 5: Directory ownership, role separation, and architecture-map sync

Verify that every added or moved file belongs to a directory whose declared role matches the file's responsibility:

| Directory | Declared ownership | Must not contain |
| --- | --- | --- |
| `src/core/` | RTOS-agnostic runtime primitives, ELF/instruction decoders, pure unwinder | RTOS names, kernel struct/symbol literals, third-party runtime imports |
| `src/<rtos>/` (`src/freertos/`, `src/rtthread/`) | RTOS-specific layouts, navigation, models, views, diagnostics, commands, backtrace adapters | Shared RTOS-neutral helpers duplicated across adapters |
| `tests/unit/core/`, `tests/unit/<rtos>/`, `tests/unit/ci/` | Host-only unit tests mirroring `core/`, `<rtos>/`, and `ci/testing/` | Live QEMU/GDB suites, standalone `ci/checks/` or `ci/scripts/` tests |
| `tests/support/` | Harnesses, GDB/QEMU session transport, `QemuProfile` definitions, independent expectation oracles | Production `layout.py` imports, test cases |
| `tests/integration/<rtos>/`, `tests/integration/bare/` | Closed-loop QEMU/GDB and static-ELF suites (`bare/` for RTOS-independent ELF/CFI lanes) | Host-only unit tests |
| `ci/testing/` | Shared `ci/test.py` runner, CLI, cache, matrix, and container orchestration | Per-RTOS build recipes, standalone release/API scripts |
| `ci/checks/` | Verification gates and API/doc checks (`docs_gate.py`, `gdb_api.py`, `gdb-python.sh`) | Container installers, toolchain build scripts |
| `ci/scripts/` | Container, toolchain, and doc-generation helper scripts (`build_latest_gdb.py`, `gdb-api-apt.sh`, `gen_docs.py`) | Verification gates, release publishers |
| `ci/containers/` | Container image definitions (`Dockerfile*`) | Application or fixture source code |
| `ci/release/` | Source archive, changelog extraction, and release publishing scripts | Test runners or build checks |
| `ci/fixture/<rtos>/`, `ci/fixture/bare/` | Firmware build scripts, patches, board/config profiles, RTOS-independent fixtures (`bare/`) | Cross-RTOS fixtures placed inside one RTOS directory |
| `docs/dev/`, `docs/user/{en,zh}/` | Contributor/design references (`docs/dev/`: 3 global docs + 7 module docs + `rtos-adapter/<rtos>.md` and `backtrace/<rtos>.md`) and bilingual Zensical user docs (`docs/user/{en,zh}/`, with generated CLI references under `reference/generated/`) | Mixed-audience prose, hand edits to `reference/generated/`, unshipped proposals (`openspec/changes/`) |

Never force a file with a new role into a nearby existing directory whose ownership does not match. When a genuinely new role appears, create a dedicated directory and document its ownership in [`AGENTS.md`](../../../AGENTS.md) and the relevant scoped `AGENTS.md` or `README.md`.

Whenever a production module is added, moved, renamed, or removed, synchronize **all three** architecture inventories in the same change:

- The ASCII layering diagram (`## Layering`) in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md).
- The module responsibility table in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md).
- The architecture file map in [`AGENTS.md`](../../../AGENTS.md) (and `pyproject.toml` `[tool.coverage.run]` when coverage-tracked modules change path).

### Check 6: End-to-end behavioral contract verification

Verify both user-facing outcomes and runtime dispatch hygiene before accepting a change:

- **Assert exact expected output and state**: exercise every user-facing scenario defined in `openspec/changes/<name>/specs/` or the feature's CLI/API contract and assert exact output and resulting state; never treat "did not crash" or exit code `0` as acceptance. For example:
  - `--help` and `-h` on the root command and on every subcommand or RTOS command must render `HelpTree` topic documentation rather than emitting a usage warning.
  - Tab completion must return valid candidates when flags and positional arguments are intermixed.
  - Unknown flags and invalid arguments must fail with clear usage diagnostics while keeping the GDB session alive.
- **Check runtime allocation and dispatch hygiene on hot or repeated paths**: inspect frequently called handlers and completion hooks for redundant rebuilds or repeated parsing. For example:
  - Cache declarative command trees and argument parsers instead of rebuilding full `ArgumentParser` or `CommandGroup` trees on every invocation or tab-completion keystroke.
  - Parse each `argv` sequence once per dispatch rather than double-parsing the same arguments across wrapper and handler layers.

## Completion criteria

Run the standard repository verification commands after resolving any structural findings:

```bash
uv run pytest tests/unit/core/test_boundary.py tests/unit/core/test_code_hygiene.py
uv run ruff check .
uv run pyright
```

The audit passes when:

- Every sibling along the change's governing axis has an explicit disposition (symmetrically updated or documented as inapplicable with `file:line` evidence).
- All peer files and in-file symbols are named symmetrically.
- No adapter or subpackage duplicates an existing `core/` helper, and no zero-caller orphaned or superseded class, function, helper, constant, or compatibility wrapper remains in modified production modules.
- Every added or moved test file mirrors its owning production module or capability, and `tests/unit/ci/` stays scoped to `ci/testing/`.
- Every added or moved file resides in the directory that owns its role, both the ASCII layering diagram and module responsibility table in `docs/dev/architecture.md` plus the `AGENTS.md` file map match every added, moved, renamed, or removed module, and boundary/hygiene tests exit `0`.
- Every user-facing scenario in `openspec/changes/<name>/specs/` or the feature's CLI/API contract passes exact output/state assertions, and hot or repeated paths avoid redundant command-tree/parser rebuilds and double-parsing.
