# Design

## Context

See [`proposal.md`](proposal.md) for motivation and capability scope. A full AST import scan of `HEAD` under `src/core/**/*.py` (including function-local lazy imports) reveals **four concrete import cycles** and six interface/data-abstraction misplacements across the seven logical core modules:

- **Four existing cycles in `src/core/`**:
  1. `gdb_bridge -> printers -> gdb_bridge` (`gdb_bridge.py:69,734,794,804` lazy-imports `printers.{err,warn,write_stdout}` while `printers.py:15` imports `gdb_bridge`).
  2. `gdb_bridge -> printers -> layout -> gdb_bridge` (`printers.py:22` imports `read_field`/`read_path` from `layout.py`, which imports `core.gdb_bridge` at `layout.py:18`).
  3. `printers -> layout -> printers` (`printers.py:22` imports `layout.py`, which lazy-imports `printers.warn` at `layout.py:371`).
  4. `api -> commands -> cli -> api` (`api.py:45` imports `core.commands`, `commands.py:30` imports `core.cli`, and `cli.py:566` lazy-imports `.api.response_json`).

- **Six interface/data-abstraction misplacements**:
  1. `src/core/adapter.py` (1004 lines) mixes Module 1 (`RtosAdapter` protocol, active session registry, `default_capabilities`, generation counter) with Module 2 runtime-output data abstractions (`SystemSummary`, `BacktraceFrame`, `BacktraceReport`, `build_backtrace_report`, `ColumnSpec`, `Cell`, `ObjectTable`, `DetailSection`, `CheckFinding`, `CheckReport`, `ObjectDetail`, `HeapReport`, `HeapMapBlock`, `HeapMap`, `Capabilities`, `system_summary_pairs`, and helpers). Consequently, `heapmap.py:28` and `backtrace/unwind_gdb.py:9` import `core.adapter`, and `core.adapter` pulls in `core.backtrace.unwind_segments` and `core.formatting`.
  2. `src/core/layout.py` (407 lines) mixes pure Module 1 kernel-object metadata (`SupportsStructs`, `StructField`, `StructLayout`, `ListHook`, `ObjectTypeInfo`, `KernelLayout`) with GDB-backed Module 3 accessors (`member_offset`, `container_of`, `value_at`, `read_field_at`, `read_path`, `read_field`, `resolve_list_head`, `iter_list`), importing `core.gdb_bridge`, `gdb`, `constants.GDR_MAX_TRAVERSAL_COUNT`, and `printers.warn`.
  3. `src/core/printers.py` (427 lines) duplicates `_ensure_gdb()` (`printers.py:271` vs `gdb_bridge.py:43`) and houses low-level GDB console I/O primitives (`write_stdout`, `warn`, `err`, `info` at `printers.py:398–427`) that belong in Module 3 (`gdb_bridge.py`), forcing `gdb_bridge.py` and `layout.py` to circularly import `printers.py`.
  4. `src/core/object_ref.py` (289 lines) has a module-level guarded `import gdb` (`object_ref.py:21–24`) used solely in `symbol_value_address()` to inspect `vtype.strip_typedefs().code` against `gdb.TYPE_CODE_PTR`, `gdb.TYPE_CODE_STRUCT`, and `gdb.TYPE_CODE_UNION`.
  5. `src/core/elf.py` (1096 lines) defines Module 6 stack-unwinder types and budgets (`Method`, `UnwindError`, `MAX_CIE_COUNT`, `MAX_FDE_COUNT`, `MAX_CFI_*`, `MAX_EHABI_OPCODES`, `MAX_STATE_DEPTH`, `MAX_FRAMES`, `MAX_FRAME_READ`). Note that `ElfImage.read_at()` at `elf.py:186` also references `MAX_FRAME_READ` as its read-size cap, so moving `MAX_FRAME_READ` requires defining an ELF-level `MAX_ELF_READ = 4096` in `elf.py`.
  6. `src/core/stack_frame_parser.py` (440 lines) imports (`:26`) and re-exports in `__all__` (`:421`) nine `core.insn_riscv` symbols without calling any of them, and `src/core/backtrace/unwind_leaf.py:156` duplicates RISC-V instruction-width decoding inline (`4 if int.from_bytes(raw, "little") & 3 == 3 else 2`).

On the documentation side, `docs/dev/` currently mixes three project-level global docs (`architecture.md`, `terminology.md`, `testing.md`) with four cross-cutting/partial files (`decisions.md`, `boundary.md`, `boundaries/{rtthread,freertos}.md`, `backtrace.md`) while six of the seven core functional modules lack dedicated docs. Following DSH's progressive-disclosure pattern (`AGENTS.md` -> `docs/AGENTS.md` -> `docs/dev/architecture.md` -> per-module docs -> per-RTOS subfolders where RTOS detail is substantial), `docs/dev/` should retain **only** the three global docs plus seven clearly bounded module docs (with sibling per-RTOS subfolders `docs/dev/rtos-adapter/<rtos>.md` and `docs/dev/backtrace/<rtos>.md`), replacing `decisions.md`, `boundary.md`, and `boundaries/` completely with zero lost facts.

## Goals / Non-Goals

**Goals:**

- Home every core interface and data abstraction in its rightful module so higher-level interfaces in Module A legitimately depend on lower-level interfaces/data abstractions in Module B with **zero duplicate implementations** and **zero file-level import cycles** across all `src/core/**/*.py` (including function-local imports).
- Promote truly pure zero-`gdb`/zero-`gdb_bridge` modules (`layout.py`, `presentation.py`, `unwind_types.py`) to Tier 1 coverage/mutation gating while keeping `object_ref.py` in Tier 2 (`pragma_ceiling: 0`) as `gdb_bridge`-backed navigation glue per `docs/dev/testing.md:59–67`.
- Restructure `docs/dev/` to contain exclusively the three existing project-level global docs (`architecture.md`, `terminology.md`, `testing.md`) plus seven clearly bounded module docs (and sibling per-RTOS subfolders `rtos-adapter/` and `backtrace/`), migrating 100% of `decisions.md`, `boundary.md`, and `boundaries/` with mechanical enforcement in `ci/checks/docs_gate.py`.
- Validate the resulting documentation + skills architecture through a pre-registered blinded A/B/C ablation experiment before deciding whether to retain or prune text layers.

**Non-Goals:**

- Forbidding cross-module dependencies between the seven modules (higher-level interfaces in Module A **should** reuse lower-level interfaces/data abstractions in Module B instead of duplicating code).
- Altering GDB CLI commands, flags, convenience function semantics, JSON API response fields, `GDR_API_SCHEMA_VERSION`, or RTOS backtrace stop reasons.
- Refactoring `src/rtthread/` or `src/freertos/` internal architecture beyond updating imports to the relocated `src/core/` modules.

## Decisions

### D1: File-Level Acyclic Core Layering, Interface Placement, and Zero-Duplication Rules

Rather than imposing a coarse ban between the seven functional modules, `src/core/` enforces a **strictly acyclic file-level dependency graph** where each module's lower-level pure abstractions sit below other modules' higher-level orchestrators:

```text
Layer 0 (pure zero-dep leaves):
  [M7] constants.py
  [M4] elf.py
  [M1-low] layout.py, version.py
  [M2-low] help.py
  [M6-low] backtrace/unwind_types.py

Layer 1 (pure foundational abstractions & decoders):
  [M2-low] formatting.py             -> constants
  [M5]     insn_arm.py               -> elf
  [M5]     insn_thumb.py             -> elf
  [M5]     insn_riscv.py             -> elf
  [M6-low] backtrace/unwind_segments -> elf, unwind_types
  [M6-low] stack_frame_parser.py     -> elf, unwind_types
  [M6-low] backtrace/unwind_expr.py  -> elf, unwind_types
  [M6-low] backtrace/unwind_cfi.py   -> elf, unwind_types
  [M6-low] backtrace/unwind_ehabi.py -> elf, unwind_types
  [M6-low] backtrace/unwind_leaf.py  -> elf, insn_arm, insn_thumb, insn_riscv
  [M6-low] backtrace/unwind_epilogue -> elf, insn_arm, insn_thumb, stack_frame_parser
  [M6-low] backtrace/unwind.py       -> elf, unwind_types, insn_arm, insn_thumb, stack_frame_parser,
                                        unwind_cfi, unwind_ehabi, unwind_epilogue, unwind_expr,
                                        unwind_leaf, unwind_segments

Layer 2 (pure presentation contracts & GDB bridge wrappers):
  [M2-low] presentation.py           -> formatting, backtrace/unwind_segments
  [M2-low] heapmap.py                -> constants, presentation
  [M3]     gdb_bridge.py             -> constants, formatting
  [M3]     gdb_macros.py             -> elf, gdb_bridge
  [M3]     gdb_layout.py             -> constants, layout, gdb_bridge

Layer 3 (adapter protocol/resolution & GDB backtrace drivers):
  [M1-hi]  object_ref.py             -> gdb_bridge
  [M1-hi]  adapter.py                -> presentation
  [M6-hi]  backtrace/unwind_arm.py   -> elf, unwind_types, gdb_bridge, unwind, unwind_segments
  [M6-hi]  backtrace/unwind_riscv.py -> elf, unwind_types, insn_riscv, gdb_bridge, unwind, unwind_arm, unwind_segments
  [M6-hi]  backtrace/scheduler_seed  -> elf, stack_frame_parser, unwind, unwind_arm
  [M6-hi]  backtrace/unwind_gdb.py   -> presentation, elf, formatting, gdb_bridge, stack_frame_parser,
                                        unwind, unwind_arm, unwind_riscv, unwind_segments

Layer 4 (high-level runtime output orchestrators):
  [M2-hi]  printers.py               -> constants, formatting, gdb_bridge, gdb_layout, layout
  [M2-hi]  source_paths.py           -> elf, formatting, gdb_bridge
  [M2-hi]  cli.py                    -> gdb_bridge, help
  [M2-hi]  commands.py               -> adapter, presentation, cli, formatting, gdb_bridge,
                                        heapmap, help, object_ref, printers, source_paths
  [M2-hi]  api.py                    -> __init__ (__version__), adapter, presentation, cli (CommandError),
                                        commands, constants, formatting, gdb_bridge, heapmap,
                                        version, backtrace/unwind_gdb
```

*(Examples of legitimate cross-module "A high-level depends on B low-level": `adapter.py` [M1-hi] -> `presentation.py` [M2-low]; `object_ref.py` [M1-hi] -> `gdb_bridge.py` [M3]; `gdb_layout.py` [M3] -> `layout.py` [M1-low]; `gdb_bridge.py` [M3] -> `formatting.py` [M2-low]; `printers.py` [M2-hi] -> `gdb_bridge.py` & `gdb_layout.py` [M3] + `layout.py` [M1-low]; `unwind_gdb.py` [M6-hi] -> `presentation.py` & `formatting.py` [M2-low] + `gdb_bridge.py` [M3]; `commands.py` & `api.py` [M2-hi] -> `adapter.py` [M1-hi] + `unwind_gdb.py` [M6-hi].)*

Concrete file changes and cycle resolutions:

1. **Extract `src/core/presentation.py` from `src/core/adapter.py`**:
   - Moves all pure presentation dataclasses, type aliases, public helpers, and their private helpers into `src/core/presentation.py` (zero `gdb` import; Tier 1): `SystemSummary`, `BacktraceFrame`, `BacktraceReport`, `build_backtrace_report`, `ColumnSpec`, `_RIGHT_ALIGNED_KINDS`, `_is_right_aligned`, `right_aligned_keys`, `Cell`, `text_cell`, `raw_cell`, `number_cell`, `address_cell`, `symbol_cell`, `waiters_cell`, `count_cell`, `ObjectTable`, `DetailSeverity`, `_VERDICT_WORDS`, `DetailRow`, `DetailSection`, `CheckFinding`, `CheckScopeError`, `CheckReport`, `verdict_severity`, `sections_from_pairs`, `check_findings`, `_DYNAMIC_DETAIL_KEY`, `_detail_stem`, `merged_detail_table`, `ObjectDetail`, `HeapReport`, `HeapMapBlock`, `HeapMap`, `KindCapability`, `Capabilities`, and `system_summary_pairs`. (`aligned_detail` remains adapter-local in `src/freertos/views.py` and `src/rtthread/views.py`.)
   - `src/core/adapter.py` retains only `RtosAdapter`, session registry (`_active`, `_active_rtos`, `_active_version`, `_active_verification_note`, `register`, `active`, `session_meta`, `verification_note`, `is_initialized`, `reset`), `default_capabilities`, and generation tracking (`_generation`, `next_generation`, `current_generation`).
   - `src/core/heapmap.py` and `src/core/backtrace/unwind_gdb.py` import from `core.presentation` instead of `core.adapter`. Zero compatibility re-exports remain in `core.adapter`.

2. **Extract `src/core/gdb_layout.py` from `src/core/layout.py` and update `printers.py`**:
   - `src/core/layout.py` retains only the four RTOS-agnostic pure metadata declarations (`SupportsStructs`, `StructField`, `StructLayout`, `ListHook`), removing `import gdb`, `from core.gdb_bridge import ...`, `from .constants import GDR_MAX_TRAVERSAL_COUNT`, and `from .printers import warn` (promoted from Tier 2 to Tier 1), while RT-Thread-only `ObjectTypeInfo` and `KernelLayout` (renamed symmetrically to `RtThreadLayout`, matching `FreeRtosLayout`) move into `src/rtthread/layout.py`.
   - `src/core/gdb_layout.py` (Module 3 sibling of `gdb_bridge.py` and `gdb_macros.py`) owns `member_offset`, `container_of`, `value_at`, `read_field_at`, `read_path`, `read_field`, `resolve_list_head`, and `iter_list` (calling `gdb_bridge.warn` directly instead of `core.printers.warn`).
   - `src/core/printers.py` switches its `read_field` and `read_path` imports from `core.layout` to `core.gdb_layout` while continuing to import `StructField`, `StructLayout`, and `SupportsStructs` from `core.layout` — breaking both `printers -> layout -> printers` and `gdb_bridge -> printers -> layout -> gdb_bridge`.

3. **Single-home GDB console I/O in `src/core/gdb_bridge.py` (zero duplication, explicit test migration)**:
   - Move `write_stdout(text: str) -> None`, `warn(msg: str) -> None`, `err(msg: str) -> None`, and `info(msg: str) -> None` out of `src/core/printers.py` into `src/core/gdb_bridge.py`, and add `write_stderr(text: str, *, flush: bool = False) -> None` in `src/core/gdb_bridge.py`. All five primitives use the single `gdb_bridge._ensure_gdb()` guard and `gdb_bridge.gdb.write` / `gdb.flush`.
   - Remove the duplicate `_ensure_gdb()` and `write_stdout`/`warn`/`err`/`info` definitions from `src/core/printers.py` (zero compatibility re-exports). Update `printers.print_table`, `printers.print_detail`, and `printers.ProgressReporter` to call `gdb_bridge.write_stdout` and `gdb_bridge.write_stderr`. `printers.py` retains `LayoutPrinter`, `register_printers`, `unregister_printers`, `ProgressReporter`, `configure_non_tty_width`, `terminal_width`, `print_table`, and `print_detail`.
   - Update all production callers of `warn`/`err`/`info`/`write_stdout` (`src/gdr.py`, `src/core/{cli,commands,gdb_bridge,gdb_layout}.py`, `src/rtthread/{layout,diagnostics}.py`, `src/freertos/{layout,navigation,objects,symbol_channel,diagnostics}.py`) to import directly from `core.gdb_bridge`.
   - **Explicit test migration** (replacing `printers` monkeypatches rather than keeping thin duplicate wrappers):
     - Move `test_output_helpers_require_gdb`, `test_output_helpers_write_prefixed_and_raw_text`, and `test_output_helpers_route_warnings_and_errors_to_stderr` from `tests/unit/core/test_printers.py` into `tests/unit/core/test_gdb_bridge.py` (testing `bridge.{write_stdout,write_stderr,warn,err,info}` with `monkeypatch.setattr(bridge, "gdb", ...)`).
     - Update `tests/unit/core/test_printers.py` tests for `ProgressReporter`, `print_table`, and `print_detail` (across all 27 `monkeypatch.setattr(printers, "gdb", ...)` sites, including lines 41, 55, 77, 96, 114, 131, 176, 186, 239, 251, 279, 295, 305, 313, 338, 350, 354, 365, 379, 396, 427, 584, 592, 607, 633, 661, and 667) so console-write tests patch `gdb_bridge.gdb` while pretty-printer/width tests that touch `gdb.pretty_printers`/`gdb.parameter`/`gdb.error` keep patching `printers.gdb` (or patch both when exercising both paths).
     - Remove `import core.printers as printers` from `tests/unit/core/test_gdb_bridge.py` (lines 12, 855–856, 876, 907, 1022, 1074, 1427, 1441) and patch `bridge.warn` / `bridge.err` / `bridge.gdb` directly.
     - Update `monkeypatch.setattr(printers, "warn"/"err", ...)` in `tests/unit/core/test_layout.py` (moving accessor tests to `test_gdb_layout.py`), `tests/unit/core/test_commands.py:304`, `tests/unit/core/test_entrypoint.py:213`, `tests/unit/rtthread/test_commands.py:502,603`, and `tests/unit/freertos/test_commands.py:306` to patch `core.gdb_bridge` (or the importing module's `warn`/`err` binding).
   - *Alternative rejected*: Duplicating `write_stdout`/`report_warning`/`report_error` in `gdb_bridge.py` while leaving `write_stdout`/`warn`/`err`/`info` in `printers.py`, or keeping thin re-export wrappers in `printers.py`. Rejected because both violate zero-duplication and `gdr-arch-audit` Check 3 (no superseded compatibility wrappers in production modules).

4. **Remove direct `import gdb` from `src/core/object_ref.py`**:
   - Add `classify_value_type(value) -> Literal["ptr", "composite", "other"] | None` in `src/core/gdb_bridge.py` encapsulating `vtype.strip_typedefs().code` inspection against `gdb.TYPE_CODE_PTR`, `gdb.TYPE_CODE_STRUCT`, and `gdb.TYPE_CODE_UNION` (returning `None` when `gdb is None`, `vtype is None`, or type inspection raises a GDB/type access error).
   - Update `src/core/object_ref.py` to call `classify_value_type` (with an injectable override for unit tests), preserving `symbol_value_address()`'s `None` fallback path and deleting its module-level `import gdb`. Because `object_ref.py` still imports `core.gdb_bridge` as navigation glue, it intentionally stays in Tier 2 (`pragma_ceiling: 0`) per `docs/dev/testing.md:59–67` rather than drifting into Tier 1.

5. **Break the `api -> commands -> cli -> api` cycle inside Module 2**:
   - Move `_api_command(args, warn)` out of `src/core/cli.py` into `src/core/api.py` as `run_api_command(args, warn)` (importing `CommandError` from `core.cli` and `info` from `core.gdb_bridge` — strictly downward `api -> cli`).
   - Add an `api: Callable[[argparse.Namespace], None]` parameter to `cli.build_bootstrap_cli` (`src/core/cli.py:490`, matching the existing `init`, `probe`, `backtrace`, `reset` parameters), switch the `"api"` route entry at `src/core/cli.py:517` from `lambda args: _api_command(args, warn)` to the injected `api` callback, and wire `api=lambda args: api.run_api_command(args, warn)` from `src/gdr.py:220` (the composition root).
   - Remove `from .api import response_json` from `src/core/cli.py`, migrate the direct `cli._api_command` test calls at `tests/unit/core/test_cli.py:318,322,332` into `tests/unit/core/test_api.py` (testing `api.run_api_command`), and keep `tests/unit/core/test_entrypoint.py:396` and closed-loop `tests/integration/rtthread/test_api.py:43` passing unchanged.

6. **Extract `src/core/backtrace/unwind_types.py` from `src/core/elf.py` and add `MAX_ELF_READ`**:
   - Move `Method`, `UnwindError`, `MAX_CIE_COUNT`, `MAX_FDE_COUNT`, `MAX_CFI_OPCODES`, `MAX_CFI_EXPRESSION_BYTES`, `MAX_CFI_EXPRESSION_STEPS`, `MAX_CFI_EXPRESSION_STACK`, `MAX_CFI_EXPRESSION_READS`, `MAX_CFI_EXPRESSION_READ_BYTES`, `MAX_EHABI_OPCODES`, `MAX_STATE_DEPTH`, `MAX_FRAMES`, and `MAX_FRAME_READ` into `src/core/backtrace/unwind_types.py` (Tier 1 pure, zero `gdb` import).
   - Add `MAX_ELF_READ = 4096` to `src/core/elf.py` and update `ElfImage.read_at()` (`elf.py:186`) to check `size <= 0 or size > MAX_ELF_READ` so `elf.py` has zero backtrace imports. Because `MAX_FRAME_READ` is already `4096` (`src/core/elf.py:64`), `MAX_ELF_READ = 4096` is strictly behavior-preserving, and `tests/unit/core/test_elf.py:1111–1123` only re-points its imported cap constant to `MAX_ELF_READ`.
   - Update all production callers (`src/core/stack_frame_parser.py`, `src/core/backtrace/*.py`, and `src/freertos/stack_frame_profile.py:13,945`) and unit-test callers (`tests/unit/ci/test_fuzz_oracle.py:17`, `tests/unit/core/test_elf.py:301,796,1111–1123`, `tests/unit/core/test_unwind_epilogue.py:26`, `tests/unit/core/test_stack_frame_parser.py:326,558`, `tests/unit/core/test_unwind*.py`) to import unwind types and limits from `core.backtrace.unwind_types`.

7. **Remove instruction-decoder leaks and duplication in Module 6 (`stack_frame_parser.py` & `backtrace/unwind_leaf.py`)**:
   - Delete the nine `core.insn_riscv` imports (`:26`) and `__all__` re-exports (`:421`) from `src/core/stack_frame_parser.py`, updating `tests/unit/core/test_stack_frame_parser.py` to import them directly from `core.insn_riscv` (migrating decoder-only tests to `tests/unit/core/test_insn_riscv.py` if appropriate).
   - Replace `size = 4 if int.from_bytes(raw, "little") & 3 == 3 else 2` in `src/core/backtrace/unwind_leaf.py:156` with `core.insn_riscv.riscv_instruction_size(raw)`.

### D2: Mechanical File-Level DAG, Ownership, and Pure-Module Tests (Preserving `docs_gate.py` Isolation Guards)

Extend `tests/unit/core/test_boundary.py` while **strictly preserving** the existing `test_core_source_contains_no_rtthread_coupling`, `test_core_source_contains_no_freertos_coupling`, and `test_core_never_imports_an_rtos_adapter_package` functions (and `_CORE_DIR` bindings) required by `ci/checks/docs_gate.py::_check_boundary_test_isolation`:

1. **`test_core_import_graph_is_acyclic_and_mapped()`**:
   - Dynamically discovers every non-`__init__.py` Python file under `src/core/**/*.py` and verifies each file is mapped to one of the seven functional modules (failing if a new file is unmapped).
   - Parses every file with `ast.parse` and collects **all** `ast.Import` and `ast.ImportFrom` nodes across the entire AST (including function-local / lazy imports inside `def`, `if`, `try` blocks), resolving relative imports to canonical `core.*` module names.
   - Runs DFS cycle detection over the full `src/core/` file graph and fails with the exact cycle path if any cycle exists.
   - Verifies every edge against the explicit permitted edge map in D1, guaranteeing concrete layering invariants:
     - `constants.py` imports zero `core.*` modules.
     - `elf.py` never imports `gdb`, `core.gdb_*`, `core.insn_*`, `core.backtrace*`, `core.adapter`, `core.presentation`, `core.printers`, `core.cli`, `core.commands`, or `core.api`.
     - `layout.py` and `version.py` never import `gdb`, `core.gdb_*`, `core.printers`, `core.cli`, `core.commands`, `core.api`, or `core.adapter`.
     - `gdb_bridge.py`, `gdb_macros.py`, and `gdb_layout.py` never import `core.printers`, `core.cli`, `core.commands`, `core.api`, `core.adapter`, `core.help`, `core.heapmap`, or `core.backtrace*`.
     - `stack_frame_parser.py` never imports `core.insn_arm`, `core.insn_thumb`, or `core.insn_riscv`.
     - `heapmap.py` and `core.backtrace.*` never import `core.adapter`.
     - `cli.py` never imports `core.api` or `core.commands`.
2. **`test_pure_core_modules_never_import_gdb()`**:
   - Scans every designated pure module (`constants.py`, `elf.py`, `insn_arm.py`, `insn_thumb.py`, `insn_riscv.py`, `layout.py`, `version.py`, `object_ref.py`, `formatting.py`, `help.py`, `heapmap.py`, `presentation.py`, `stack_frame_parser.py`, and the nine pure backtrace modules `backtrace/{unwind_types,unwind_segments,unwind_expr,unwind_cfi,unwind_ehabi,unwind_leaf,unwind_epilogue,unwind,scheduler_seed}.py`) for any `import gdb` or `from gdb import ...` (including guarded `try: import gdb`), failing on any match while keeping GDB imports explicit in `gdb_bridge.py`, `gdb_macros.py`, `gdb_layout.py`, `adapter.py` (type annotation / protocol), `printers.py`, `commands.py`, `api.py`, and `backtrace/{unwind_arm,unwind_riscv,unwind_gdb}.py`.
3. **Coverage & mutation manifest (`ci/checks/coverage_mutation_tiers.json`)**:
   - Add `src/core/presentation.py` (pure presentation dataclasses and deterministic builders, zero `gdb`/zero `gdb_bridge`, matching `formatting.py` and `heapmap.py`) and `src/core/backtrace/unwind_types.py` to `tier1`.
   - Promote `src/core/layout.py` (pure metadata dataclasses, zero `gdb`/zero `gdb_bridge`) from `tier2` to `tier1`.
   - Add `src/core/gdb_layout.py` to `tier2` (`pragma_ceiling: 0`).
   - Keep `src/core/object_ref.py` in `tier2` (`pragma_ceiling: 0`): per `docs/dev/testing.md:59–67`, tier assignment is manifest-driven (not AST `import gdb` detection) and Tier 2 owns GDB glue and navigation; because `object_ref.py` continues to import `core.gdb_bridge`, retaining it in Tier 2 avoids tier drift while `test_pure_core_modules_never_import_gdb` still enforces zero direct `import gdb`.

### D3: Restructured `docs/dev/` Tree and Complete Migration Map from Replaced Docs

`docs/AGENTS.md` remains the documentation routing entry point. `docs/dev/` retains **only** the three existing project-level global docs plus seven clearly bounded module docs (with sibling per-RTOS subfolders for RTOS-heavy modules, directly mirroring the former `boundary.md` + `boundaries/<rtos>.md` pattern):

```text
docs/AGENTS.md                    # Documentation routing hub & writing/isolation rules
docs/dev/
├── architecture.md               # [Global] Layering, sole per-file inventory, 7-module routing table, global decoupling rule
├── terminology.md                # [Global] Canonical EN/zh-CN terms
├── testing.md                    # [Global] Test tiers, harnesses, QEMU profiles, coverage
│
├── rtos-adapter.md               # [Module 1] RTOS Adapter Abstraction (vertically coupled)
├── rtos-adapter/
│   ├── rtthread.md               #   Per-RTOS version/ISA/probing/heap limits
│   └── freertos.md               #   Per-RTOS version/ISA/probing/stack/heap/6-channel/diag limits
├── runtime-output.md             # [Module 2] Runtime Output: CLI/API/Help/Presentation (vertically coupled examples)
├── gdb-bridge.md                 # [Module 3] GDB Bridge (strictly RTOS-agnostic)
├── elf-parser.md                 # [Module 4] ELF Parser (strictly RTOS-agnostic)
├── instruction-decoders.md       # [Module 5] Instruction Decoders (strictly RTOS-agnostic)
├── backtrace.md                  # [Module 6] Stack Backtrace Unwinder (vertically coupled; preserves path)
├── backtrace/
│   ├── rtthread.md               #   Per-RTOS backtrace matrix, unstarted & port rules
│   └── freertos.md               #   Per-RTOS backtrace matrix, unstarted & vTaskSwitchContext/RISC-V rules
└── config-and-debug.md           # [Module 7] GDR Configuration & Debug Utilities (strictly RTOS-agnostic)
```

Deleted files: `docs/dev/decisions.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/rtthread.md`, `docs/dev/boundaries/freertos.md`.

**Intentional file/directory basename pairing (`backtrace.md` + `backtrace/`, `rtos-adapter.md` + `rtos-adapter/`)**: Sharing the exact module slug between the overview document and its sibling per-RTOS folder is deliberate (rather than pluralizing like `boundary.md` + `boundaries/`) so each per-RTOS folder maps 1:1 to its owning module doc. This pairing is harmless for all repository tooling: `zensical.toml` and `zensical.zh.toml` set `docs_dir = "docs/user/{en,zh}"` with zero `docs/dev/` nav entries, and `ci/checks/docs_gate.py` resolves relative links and backticked paths per file.

#### Complete Entry-by-Entry Migration Map: `docs/dev/decisions.md` (8 ADRs -> 100% homed)

| Existing Entry in `docs/dev/decisions.md` | New Single Home |
| --- | --- |
| 1. *Explicit initialization, never auto-detection* | `docs/dev/rtos-adapter.md` (plus summary principle already in `AGENTS.md` / `architecture.md`) |
| 2. *Kernel configuration is probed, not specified* | `docs/dev/rtos-adapter.md` |
| 3. *The target is never driven* | `docs/dev/gdb-bridge.md` (plus summary principle already in `AGENTS.md`) |
| 4. *Layouts are adapter-owned dataclasses, not YAML schemas* | `docs/dev/rtos-adapter.md` |
| 5. *Kernel object references accept name, symbol, or address* | `docs/dev/rtos-adapter.md` |
| 6. *Coupling is explicit and localised* | `docs/dev/architecture.md` (core layering & composition-root contract) |
| 7. *Commands aggregate, functions navigate* | `docs/dev/runtime-output.md` (plus goal summary already in `architecture.md`) |
| 8. *One machine-readable contract from the same collectors* | `docs/dev/runtime-output.md` |

Durable shipped architectural rules policy update: `AGENTS.md:112`, `docs/AGENTS.md:71`, `.agents/skills/gdr-doc/SKILL.md:63,113`, `.agents/skills/gdr-prose-audit/SKILL.md:51`, and `openspec/config.yaml:105` replace `"promote durable shipped architectural decisions to docs/dev/decisions.md"` with `"record cross-cutting architectural rules in docs/dev/architecture.md and module-scoped contracts in the owning docs/dev/<module>.md"`.

#### Complete Section-by-Section Migration Map: `docs/dev/boundary.md` & `docs/dev/boundaries/*.md` (100% homed)

| Existing Source Section | New Single Home |
| --- | --- |
| `boundary.md` -> `## General / ### Non-intrusive DWARF inspection` (halted-target non-intrusion, no inferior calls/writes/stack-scan) | `docs/dev/gdb-bridge.md` (halted-target contract) + `docs/dev/rtos-adapter.md` (DWARF/`-g3` layout & probe degradation) |
| `boundary.md` -> `## General / ### SMP core context` | `docs/dev/gdb-bridge.md` (no inferior/core switching; shared memory reads) + `docs/dev/backtrace.md` (`smp-no-context` on other-core tasks) |
| `boundary.md` -> `## General / ### Stack direction and bounds` | `docs/dev/rtos-adapter.md` (downward stacks & stack-usage metrics) + `docs/dev/backtrace.md` (`stack-bounds-unavailable` gate) |
| `boundary.md` -> `## General / ### Task backtraces` (unwind-table/fallback limits, optimization limits, Unicorn verification scope & exclusions, ARM M-profile exclusions, RISC-V exclusions) | `docs/dev/backtrace.md` (`## Cross-RTOS Backtrace Boundaries & Exclusions`, linking `testing.md` & `ci/fuzz/README.md`) |
| `boundary.md` -> `## Per-RTOS Boundaries` index table | Split cleanly by domain: RTOS version/ISA/adapter index table in `docs/dev/rtos-adapter.md` (linking `rtos-adapter/<rtos>.md`) and RTOS backtrace index table in `docs/dev/backtrace.md` (linking `backtrace/<rtos>.md`) |
| `boundaries/rtthread.md` -> `## RT-Thread version and ISA scope` + `## Probed heap managers` | `docs/dev/rtos-adapter/rtthread.md` |
| `boundaries/rtthread.md` -> `## RT-Thread backtrace matrix` + unstarted/Armv8-M/RISC-V rules | `docs/dev/backtrace/rtthread.md` |
| `boundaries/freertos.md` -> `## FreeRTOS version and ISA scope`, `## Task Entry column and stack metrics`, `## Heap inspection limits`, `## Diagnostics and NextUnblockTime`, `## 6 channel object discovery and queue classification` | `docs/dev/rtos-adapter/freertos.md` |
| `boundaries/freertos.md` -> `## FreeRTOS backtrace matrix` + unstarted/`vTaskSwitchContext`/RISC-V rules | `docs/dev/backtrace/freertos.md` |

### D4: Deterministic `ci/checks/docs_gate.py`, Budget, and Cross-Repository Link Updates

1. **`docs/budgets.json`**:
   - Remove the `docs/dev/boundary.md` budget entry (file deleted).
   - Update the `note` string to reference the 3 global docs + 7 module docs + per-RTOS subfolders (`docs/dev/rtos-adapter/`, `docs/dev/backtrace/`) instead of `decisions.md` and `boundaries/`.
   - Keep standing hubs budgeted (`AGENTS.md`, `docs/AGENTS.md`, `ci/AGENTS.md`, `docs/dev/architecture.md`, `docs/dev/testing.md`, `ci/README.md`). Relocate deep presentation/exception-guard prose out of `docs/dev/architecture.md` into `docs/dev/runtime-output.md` and `docs/dev/gdb-bridge.md` so `architecture.md` stays comfortably below `2750` words.

2. **`ci/checks/docs_gate.py` updates**:
   - **Update `check_adapters` (`_BOUNDARY_HUB_REL` replacement)**:
     - Remove `_BOUNDARY_HUB_REL = "docs/dev/boundary.md"` and `docs/dev/boundaries/{rtos}.md`.
     - Verify every adapter discovered from `src/gdr.py` has BOTH:
       - `docs/dev/rtos-adapter/{rtos}.md` linked from `docs/dev/rtos-adapter.md`, AND
       - `docs/dev/backtrace/{rtos}.md` linked from `docs/dev/backtrace.md`,
       in addition to `ci/fixture/{rtos}/README.md`, generated CLI references, Zensical nav entries, `_ADAPTER_HUB_DOCS`, and `_check_boundary_test_isolation`.
   - **Add `modules` check to `ALL_CHECKS`**:
     - **Top-level `docs/dev/` cleanliness**: Confirm `docs/dev/*.md` contains exclusively the 3 global docs (`architecture.md`, `terminology.md`, `testing.md`) and the 7 module docs (`rtos-adapter.md`, `runtime-output.md`, `gdb-bridge.md`, `elf-parser.md`, `instruction-decoders.md`, `backtrace.md`, `config-and-debug.md`), and `docs/dev/` subdirectories contain only per-RTOS folders of vertically coupled modules (`rtos-adapter/`, `backtrace/`). Reject resurrected `decisions.md`, `boundary.md`, `boundaries/`, or stray unindexed files.
     - **1:1 `src/core/` file inventory**: Discover all non-`__init__.py` files under `src/core/` and verify every one appears in `docs/dev/architecture.md`'s `### src/core/` table (zero missing or stale rows).
     - **Hub routing integrity**: Verify all 7 module docs are linked from both `docs/dev/architecture.md` and `docs/AGENTS.md`.
     - **Deterministic horizontal RTOS-isolation scan**: Scan the four strictly RTOS-agnostic module docs (`docs/dev/gdb-bridge.md`, `docs/dev/elf-parser.md`, `docs/dev/instruction-decoders.md`, `docs/dev/config-and-debug.md`) outside HTML comments using explicit word-boundary regexes (reusing `tests/unit/core/test_boundary.py`'s proven patterns rather than glob wildcards):
       - RT-Thread identifiers: `\b_*(?:rt-?thread(?:_[a-z0-9_]*)?|rt_[a-z0-9_]+)\b` (`re.IGNORECASE`)
       - FreeRTOS identifiers: `\b_*(?:free-?rtos(?:_[a-z0-9_]*)?|frt_[a-z0-9_]+|tsk[a-z0-9_]+|Queue_t|TCB_t|List_t|ListItem_t|MiniListItem_t|StreamBuffer_t|pvOwner|pvPortMalloc|vTaskStartScheduler|pxCurrentTCB[a-z0-9_]*)\b` (`re.IGNORECASE`)
       - Standalone backticked CLI command prefixes: `` `(?:rtt|frt)\s `` (`re.IGNORECASE`)
       - **Permitted generic tokens**: The bare token `RTOS` (including `GDR_RTOS`, `RTOS-agnostic`, and `RtosAdapter`) is explicitly allowed so `docs/dev/config-and-debug.md` can document `GDR_RTOS`/`GDR_VERSION` and horizontal module headers can state "RTOS-agnostic".

3. **Full Repository Reference & Skill Synchronization Inventory**:
   Because `docs_gate.py`'s `links` check scans every Markdown file outside `openspec/changes/` (including `.agents/**`) and `paths` scans `AGENTS.md`, `ci/README.md`, `docs/**`, and `ci/fixture/*/README.md` (while `docs/user/**` uses GitHub URLs that must also stay accurate), update every affected file in the same change and verify completion with an authoritative `rg 'decisions\.md|boundary\.md|boundaries/'` sweep across the repository outside `openspec/changes/` (must return zero matches):
   - `AGENTS.md` (`:112` and any `decisions.md` / `boundary.md` refs)
   - `docs/AGENTS.md` (`:12–16, :27, :35–36, :71` — rewrite Tier table and Mandatory Constraints for 3 global + 7 module docs + per-RTOS subfolders)
   - `docs/dev/architecture.md` (`:14, :16, :82, :101, :143, :230–232, :236, :240`)
   - `docs/dev/backtrace.md` (`:8, :230` — rewritten as Module 6 doc)
   - `docs/dev/testing.md` (`:31, :460–462`)
   - `ci/AGENTS.md` (`:35`), `ci/README.md`, `ci/fuzz/README.md` (`:8`), `ci/fixture/bare/eh-frame/README.md` (`:6`), `ci/fixture/rtthread/README.md` (`:98, :296, :334`), `ci/fixture/freertos/README.md` (`:117`)
   - `.agents/skills/gdr-doc/SKILL.md` (`:26–27, :36, :42–43, :47, :59–61, :63, :90, :96, :100, :111, :113, :123`, including relative Markdown links and the add-adapter / add-verification-tier checklists)
   - `.agents/skills/gdr-prose-audit/SKILL.md` (`:51, :70`), `.agents/skills/gdr-prose-audit/references/examples.md` (`:267, :276`), `.agents/skills/gdr-arch-audit/SKILL.md` (`:86` and any boundary refs)
   - `openspec/config.yaml` (`:105`)
   - `README.md` (`:19–20, :61`), `README.zh-CN.md` (`:17–18, :56`)
   - `docs/user/en/index.md`, `docs/user/zh/index.md`, `docs/user/en/reference/support-matrix.md`, `docs/user/zh/reference/support-matrix.md`, `docs/user/en/guides/diagnostics.md` (update GitHub URLs from `boundary.md`/`boundaries/<rtos>.md` to `rtos-adapter.md`, `rtos-adapter/<rtos>.md`, `backtrace.md`, `backtrace/<rtos>.md`).

### D5: Per-Module Reference Content Contracts

Every module reference directly under `docs/dev/` follows a uniform progressive-disclosure structure (Role & Boundary Header -> Core Abstractions & Contracts -> Failure Modes & Invariants -> Optional Demarcated RTOS-Vertical Section + Per-RTOS Subfolder Links -> Related References) and obeys `gdr-doc` Rules #1 (no per-file responsibility table outside `docs/dev/architecture.md`) and #2 (no raw opcode encodings or step-by-step register/stack procedures):

1. **`docs/dev/rtos-adapter.md` + `docs/dev/rtos-adapter/{rtthread,freertos}.md`** *(Vertically coupled)*:
   - Core contracts: `RtosAdapter` protocol & session lifecycle (`register`, `active`, `reset`, generation counter), explicit initialization (never auto-select RTOS in CLI), config probing from ELF/DWARF (never specified via YAML/config files), pure `SupportsStructs`/`StructLayout`/`StructField`/`ListHook` modeling (with adapter-owned top-level `RtThreadLayout`/`FreeRtosLayout`), three-tier `object_ref` resolution (name -> C symbol -> explicit address; fail-closed ambiguity), `VersionPolicy`/`TargetVerdict`/`ProbeCandidate` ladder, downward-stack & bounds prerequisite.
   - Demarcated RTOS-vertical section: Supported RTOS overview table linking `rtos-adapter/rtthread.md` and `rtos-adapter/freertos.md`; API-only OS type auto-detection (`gdr probe` / `gdr api probe` via `collect_candidates()` + `resolve_candidate()` ranking `exact` > `range` > `undetected`, plus explicit `gdr init <rtos> auto` version resolution); summary of per-RTOS version probing with full per-RTOS version/ISA/probing/stack/heap/6-channel-discovery/diagnostic details delegated to `docs/dev/rtos-adapter/{rtthread,freertos}.md`.
2. **`docs/dev/runtime-output.md`** *(Vertically coupled)*:
   - Core contracts: Commands-aggregate / functions-navigate principle, single-collector JSON API principle, typed presentation models (`Cell`, `ColumnSpec`, `ObjectTable`, `ObjectDetail`, `DetailSection`, `SystemSummary`, `HeapReport`, `HeapMap`, `CheckFinding`, `CheckReport`, `Capabilities`), address alignment & elastic terminal shrinking, single-source `HelpTree` -> GDB terminal help & `ci/scripts/gen_docs.py`, declarative CLI parser/completion/stop-time watches, JSON schema (`GDR_API_SCHEMA_VERSION`) & chunked evaluate transport (`$gdr_json`, `$gdr_json_chunk`, `$gdr_dump`), layout-driven pretty-printers, pure heapmap grid/PNG/inline rendering, and ELF/DWARF source-path shortening.
   - Demarcated RTOS-vertical examples section: Concrete command walkthroughs using implemented `rtt` (`rtt threads`, `rtt sem`, `rtt check`, `rtt heap dump`, `gdr api snapshot`) and `frt` (`frt tasks`, `frt queues`, `frt check all`, `frt heap dump`, `gdr api detail queue <ref>`) commands, showing `cli -> commands -> RtosAdapter -> presentation -> formatting/api` traversal and linking generated CLI references.
3. **`docs/dev/gdb-bridge.md`** *(Strictly RTOS-agnostic)*:
   - Core contracts: Halted-target non-intrusion invariant (no inferior calls, no memory writes, no raw stack scanning), SMP shared-memory halted-core contract, identifier-only `eval_identifier`, `_ALLOWED_GDB_COMMANDS` (`info`, `list`, `set`, `show`), `TARGET_ACCESS_ERRORS` degradation, single-home GDB console I/O (`write_stdout`, `write_stderr`, `warn`, `err`, `info`), `gdb_command_guard` / `gdb_function_guard` / `show_last_exception`, `ArchInfo`, type/symbol/memory primitives & `classify_value_type`, `.debug_macro` lookup with `info source`/`listsize` restoration, GDB-backed layout accessors (`member_offset`, `container_of`, `value_at`, `read_field`, `read_field_at`, `read_path`, `resolve_list_head`, `iter_list`), and target cache invalidation.
4. **`docs/dev/elf-parser.md`** *(Strictly RTOS-agnostic)*:
   - Core contracts: Bounded host-side ELF parsing (`MAX_ELF_BYTES`, `MAX_SECTION_COUNT`, `MAX_ATTRIBUTE_BYTES`, `MAX_ELF_READ`), `ElfImage`/`ElfSection`/`CodeSymbol`, `PT_GNU_EH_FRAME` lookup, sized vs zero-size function symbols, unique compiler-suffixed static symbol resolution (`.lto_priv.*`, `.constprop.*`, `.isra.*`, `.part.*`), `.debug_macro` scanning, Arm/RISC-V CPU ISA/ABI attributes (`Cpu`, `cpu_of`, `RegisterConvention`), and binary encoding primitives (`read_uleb128`, SLEB, sign-extend, prel31).
5. **`docs/dev/instruction-decoders.md`** *(Strictly RTOS-agnostic)*:
   - Core contracts: Zero-dependency pure decoders for Arm A32 (`ArmInstruction`), Arm Thumb/Thumb-2 (`ThumbInstruction`), and RISC-V RV32I/RV64I/RVC (`RiscvCodeParser`, `riscv_code_decoder`, `riscv_instruction_size`, `EvidenceError`), normalized mnemonic/operand decision rule (raw opcode bitmasks prohibited outside decoders), bounded scans, fail-closed unknown encodings, and Capstone differential oracle verification. Zero raw opcode tables or register procedures.
6. **`docs/dev/backtrace.md` + `docs/dev/backtrace/{rtthread,freertos}.md`** *(Vertically coupled)*:
   - Core contracts: 3-phase unwind flow, `SavedStackContext`/`StackContextSelection`/`decode_profile_slots` (explicitly free of instruction decoding), bare-metal `gdr backtrace`, per-frame step/fallback precedence (EHABI -> CFI -> leaf -> Arm epilogue -> gap-only FP), cross-stack ARM M-profile & RISC-V M-mode gates, firmware build requirements, and cross-RTOS boundaries/exclusions migrated from `boundary.md` (unwind-table/fallback limits, optimization & `-flto` limits, Unicorn scope/exclusions, ARM M-profile & RISC-V exclusions, SMP `smp-no-context`, downward stack bounds).
   - Demarcated `## Cross-Axis Backtrace Capability Overview` spanning: (1) cross-RTOS/ABI, (2) cross-ISA (Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline, Armv7-A, RV32, RV64; Armv8-M Baseline Excluded), (3) cross-hardware-coupled RTOS configs (FPU/VFP lazy stacking, SMP, Armv8-M MPU v2, TrustZone), (4) cross-OS runtime lifecycle (bare-metal/boot, unstarted, live, saved, IRQ/trap, precise synchronous fault, scheduler transition), with target-by-target matrices and port exclusions in `docs/dev/backtrace/{rtthread,freertos}.md`.
7. **`docs/dev/config-and-debug.md`** *(Strictly RTOS-agnostic)*:
   - Core contracts: Complete catalog of `GDR_*` constant groups (`constants.py`), non-interactive bootstrap environment variables (`GDR_RTOS`, `GDR_VERSION`), and debug/exception switches (`GDR_DEBUG`, `GDR_PROPAGATE_EXCEPTION`, linking `gdb-bridge.md` for `show_last_exception` and command/function guards).

### D6: Pre-Registered Blinded A/B/C Ablation Experiment Design

After Pillars 1 and 2 pass all repository gates and the `.agents/skills/gdr-doc/SKILL.md` checklist, execute the pre-registered ablation protocol in [`ablation/protocol.md`](ablation/protocol.md) (all artifacts stored under `openspec/changes/dev-doc-full-cover/ablation/` — never in HEAD reference docs):

1. **Three Clean Detached Commits Differing ONLY in Tested Text (from Stage 2 baseline `3010722`)**:
   - **Invariant**: `src/**`, `tests/**`, `ci/**`, `vscode/**`, `pyproject.toml`, `.pre-commit-config.yaml`, and `.vale*` are byte-for-byte identical across A, B, and C; `openspec/changes/dev-doc-full-cover/` is removed in all three conditions.
   - **Condition A (Full)**: Full root `AGENTS.md` + `docs/AGENTS.md` + `ci/AGENTS.md` + `.agents/skills/{gdr-doc,gdr-prose-audit,gdr-arch-audit}` + full `docs/dev/` (3 global docs + 7 module docs + `rtos-adapter/` + `backtrace/`).
   - **Condition B (Domain-Only)**: Root `AGENTS.md` (skill references removed) + `docs/AGENTS.md` + `ci/AGENTS.md` + identical full `docs/dev/`, with `.agents/skills/gdr-*` deleted.
   - **Condition C (Minimal Root)**: Stripped minimal root `AGENTS.md` (`<= 300` words: setup and verification commands only), `docs/AGENTS.md` and `ci/AGENTS.md` deleted, `docs/dev/` deleted (verified zero `tests/unit/` dependency on `terminology.md`/`testing.md`), and `.agents/skills/gdr-*` deleted.
2. **Fixed Test Agent & Confound Isolation**:
   - All replicates run with `pi` (v1.9.0) pinned to `--model opencode-go/deepseek-v4.1-flash --thinking max` in non-interactive JSON mode (`-p --mode json --session <transcript.jsonl> --no-extensions --no-mcp --no-prompt-templates --no-themes --approve --offline`).
   - Skill loading is strictly isolated via `--no-skills --skill .agents/skills/gdr-doc --skill .agents/skills/gdr-prose-audit --skill .agents/skills/gdr-arch-audit` in Condition A and `--no-skills` in Conditions B/C, preventing any leakage from user-global `~/.agents/skills/*` or non-GDR project skills.
3. **Two Verbatim Representative GDR Tasks, Hidden Stress Probes & Objective 100-Point Rubric**:
   - **Task 1 (Cross-Layer Presentation Summary + Dual-Adapter Check Parity)**: Add `<rtos> check [--summary]` (`rtt check` and `frt check`) printing a compact verdict count block (`ok`, `fail`, `skipped`, `info`, `total`) with pure verdict counting in `src/core/presentation.py`, reused `gdb_bridge`/`printers`/`HelpTree` primitives, dual-RTOS parity, fail-closed invalid-scope handling, and `docs/dev/runtime-output.md` update without altering default output or `GDR_API_SCHEMA_VERSION`.
   - **Task 2 (Strictly Horizontal Cross-ISA Instruction Scanner Module + Multi-Tier Doc Sync)**: Add a new strictly pure `src/core/insn_audit.py` (`scan_function_instructions` + `FunctionScan` across Arm A32, Arm Thumb/Thumb-2, and RISC-V RV32/RV64 delegating to `core.insn_{arm,thumb,riscv}` with zero raw opcode bitmasks) plus `ElfImage.section_containing` and `MAX_ELF_SYMBOLS` in `src/core/elf.py`, register the new Tier 1 module in `tests/unit/core/test_boundary.py` and `ci/checks/coverage_mutation_tiers.json`, and synchronize `docs/dev/{architecture,instruction-decoders,elf-parser}.md` with zero RTOS leaks or duplicate inventory tables.
   - **100-Point Rubric** (pre-registered in `ablation/protocol.md` before Replicate 1): 50 pts deterministic automated probes (`A1` existing `tests/unit` + hidden task stress suite 20 pts, `A2` `test_boundary.py` AST DAG & isolation 10 pts, `A3` `ruff`/`pyright`/`coverage_gate`/`mutation_gate --changed` 10 pts, `A4` `docs_gate`/`vale`/`markdownlint` 10 pts with Condition C overlay scoring so pre-deleted files never cause false penalties) + 50 pts blinded judge rubric (`B1` interface placement & zero-duplication reuse 15 pts, `B2` dual-RTOS/edge-case parity & fail-closed handling 15 pts, `B3` `docs/dev/` placement & horizontal/vertical boundary compliance 10 pts, `B4` HEAD-vantage prose & comment hygiene 10 pts).
4. **Calibration Pilot -> Full 18-Run Sweep, Leak Audit & Separate-Family Blinded Judging**:
   - Run a **6-run Calibration Pilot** (3 conditions × 2 tasks × 1 replicate) first; if Condition C scores `>= 92` on a task, tighten task difficulty and re-freeze before the **18-run Full Run** (3 conditions × 2 tasks × 3 replicates) in fresh ephemeral worktrees outside the repo (no ancestor `AGENTS.md`).
   - Parse every transcript to verify zero OpenSpec, cross-condition, or global-skill leakage and log file-open rates; shuffle and sanitize diffs + probe logs (`RUN-01`..`RUN-18`, mapping stored in `ablation/runs/blinding_key.json`) for tool-free condition-blind scoring by a separate judge model family from DeepSeek.
5. **Pre-Registered Prune Rule**:
   - Retain `.agents/skills/gdr-*` unchanged only if `median(A) - median(B) >= 2.0` points with zero automated-gate regressions relative to B; retain the full 7-module `docs/dev/` tree unchanged only if `median(B) - median(C) >= 2.0` points with zero automated-gate regressions relative to C. Record full results in `ablation/report.md`, prune any layer failing its threshold, and re-verify all gates.

## Reconciliation Against HEAD Adapters and ISAs

- **RTOS × Version / Config-Toggle Reconciliation**:
  - `src/rtthread/`: `layout.py`, `navigation.py`, `adapter.py`, `views.py`, `diagnostics.py`, `commands.py` switch GDB layout accessors (`read_field`, `member_offset`, `value_at`, `iter_list`, `resolve_list_head`) from `core.layout` to `core.gdb_layout`, presentation models from `core.adapter` to `core.presentation`, and `warn`/`err`/`info`/`write_stdout` from `core.printers` to `core.gdb_bridge`, preserving every `3.1.0–3.1.5` and `4.0.0–4.1.1` config branch.
  - `src/freertos/`: `layout.py`, `navigation.py`, `symbol_channel.py`, `objects.py`, `heap.py`, `adapter.py`, `views.py`, `diagnostics.py`, `commands.py` apply the symmetric import migration, preserving every `10.3.0–11.3.x` V10/V11, SMP, MPU v2, trace-off, static-allocation, and `heap_1..5` branch.
- **ISA × Execution-Context × RTOS Reconciliation**:
  - `src/core/stack_frame_parser.py`, `src/core/elf.py`, `src/core/insn_{arm,thumb,riscv}.py`, `src/core/backtrace/*`, `src/rtthread/{stackpc,stack_frame_profile}.py`, `src/rtthread/backtrace/*`, `src/freertos/{stackpc,stack_frame_profile}.py`, `src/freertos/backtrace/*` preserve exact frame recovery and stop reasons across every Supported, Excluded (ISA architectural limit), Excluded (Board/Fixture limit), and Deferred cell in `proposal.md`.

## Risks / Trade-offs

- **Test-patch migration in `test_printers.py` and `test_gdb_bridge.py`** → Consolidating `write_stdout`/`write_stderr`/`warn`/`err`/`info` into `gdb_bridge.py` touches 27 `monkeypatch.setattr(printers, "gdb", ...)` sites and 8 `printers.warn`/`err` patches in `test_gdb_bridge.py` plus 5 other test files. Mitigation: migrate all affected tests explicitly in Stage 2 (no duplicate helpers or compatibility shims) and run the full `tests/unit` + `coverage_gate.py` suite immediately after the split.
- **Link-breakage blast radius from removing `decisions.md`, `boundary.md`, and `boundaries/`** → ~25 Markdown and config files (including `.agents/skills/**`, `ci/fixture/*/README.md`, `docs/user/**`, and `openspec/config.yaml`) reference those paths. Mitigation: use the file inventory in D4 and verify zero broken links/paths via `python3 ci/checks/docs_gate.py` (which scans all Markdown files outside `openspec/changes/`) plus an authoritative `rg 'decisions\.md|boundary\.md|boundaries/'` sweep returning zero matches outside `openspec/changes/`.
- **Tier 1 100% branch + >=95% mutation threshold on promoted pure modules** → Promoting `layout.py` and adding `presentation.py` and `unwind_types.py` to Tier 1 exposes uncovered branches or surviving mutants. Mitigation: run `coverage_gate.py` and `mutation_gate.py --changed` immediately after Stage 3 (while keeping `object_ref.py` in Tier 2 as `gdb_bridge`-backed navigation glue).
- **Preserving `docs_gate.py` boundary-test AST checks** → Refactoring `tests/unit/core/test_boundary.py` must keep the existing `test_core_*` / `_CORE_DIR` RTOS-isolation guards intact so `docs_gate.py::_check_boundary_test_isolation` stays green.

## Migration Plan

1. **Stage 1 (ELF / Instruction Decoders / Stack Backtrace Placement)**: Extract `unwind_types.py` + add `MAX_ELF_READ` in `elf.py`; remove `stack_frame_parser` -> `insn_riscv` re-exports; call `riscv_instruction_size` in `unwind_leaf.py`.
2. **Stage 2 (GDB Bridge Single-Home Output, `gdb_layout.py`, `object_ref.py`, and Test Migration)**: Move `write_stdout`/`write_stderr`/`warn`/`err`/`info` + `classify_value_type` into `gdb_bridge.py`; extract `gdb_layout.py` from `layout.py`; update `printers.py` (`read_field`/`read_path` -> `gdb_layout`, output -> `gdb_bridge`); migrate `test_printers.py`, `test_gdb_bridge.py`, `test_layout.py`/`test_gdb_layout.py`, and remaining test patches.
3. **Stage 3 (Presentation Models, `cli -> api` Cycle Removal, and Boundary/Coverage Gates)**: Extract `presentation.py` from `adapter.py`; move `_api_command` to `api.py` and inject from `src/gdr.py`; add file-level AST cycle + layering + pure-module tests to `tests/unit/core/test_boundary.py`; update `coverage_mutation_tiers.json` and `vscode/resources/gdr/`; pass `ruff`, `pyright`, `pytest --cov`, `coverage_gate.py`, `mutation_gate.py --changed`, and `vscode` checks.
4. **Stage 4 (`docs/dev/` Replacement, Hub/Skill/Config Sync, and `docs_gate.py`)**: Author the 7 module docs + `rtos-adapter/{rtthread,freertos}.md` + `backtrace/{rtthread,freertos}.md`; delete `decisions.md`, `boundary.md`, and `boundaries/`; update `docs/budgets.json`, `ci/checks/docs_gate.py`, `openspec/config.yaml`, `AGENTS.md`, `docs/AGENTS.md`, `docs/dev/{architecture,testing}.md`, `ci/`, `README*.md`, `docs/user/{en,zh}/`, and `.agents/skills/`.
5. **Stage 5 (Fresh-Context Prose Audit, Arch Audit, and Smoke Verification)**: Run fresh-context `gdr-prose-audit`, `gdr-arch-audit`, `vale`, `docs_gate.py`, `markdownlint`, and smoke QEMU/unit verification.
6. **Stage 6 (Pre-Registered Blinded A/B/C Ablation Experiment)**: Freeze `ablation/protocol.md` (baseline `3010722`, `pi` + `opencode-go/deepseek-v4.1-flash` + `--thinking max` isolation flags, hidden stress probes, separate judge model) -> build clean A/B/C detached commits -> run 6-run Calibration Pilot (`Condition C < 92` gate) -> run 18-run Full Sweep -> audit transcripts & blind (`RUN-01`..`RUN-18`) -> run `A1`–`A4` probes + separate-family blinded judging -> record `ablation/report.md` and apply prune rule if triggered.
