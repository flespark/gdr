# Spec Delta

## Purpose

Defines mechanically enforced interface and data-abstraction placement, file-level acyclic layering (allowing higher-level interfaces in one module to depend on lower-level interfaces or data abstractions in another without duplicating implementations), single-home GDB console I/O, and pure-logic isolation across the seven functional modules under `src/core/`, preserving exact CLI, convenience function, and JSON API behavior across RT-Thread and FreeRTOS adapters.

## ADDED Requirements

### Requirement: Acyclic file-level dependency graph with layered cross-module reuse

When any `src/core/` file imports another core module (at module scope or inside a function), the file import graph MUST remain acyclic, every file MUST map to one of the seven functional modules, and lower-level modules MUST NEVER import higher-level orchestrators. Higher-level interfaces MAY depend on lower-level interfaces across modules. Any cycle, unmapped file, or disallowed reverse import MUST fail `tests/unit/core/test_boundary.py`.

#### Scenario: Full AST scan detects zero import cycles including lazy function-local imports

- **WHEN** `tests/unit/core/test_boundary.py` parses every non-`__init__.py` file under `src/core/` and extracts all module-level and function-local `import` / `from ... import` edges
- **THEN** the directed file import graph contains zero cycles (including none of `gdb_bridge <-> printers`, `gdb_bridge -> printers -> layout -> gdb_bridge`, `printers <-> layout`, or `api -> commands -> cli -> api`), and introducing any direct or lazy cycle causes the test to fail with the cycle path

#### Scenario: Higher-level interfaces depend on lower-level contracts across modules without cycles

- **WHEN** `src/core/adapter.py` imports presentation dataclasses from `src/core/presentation.py`, `src/core/object_ref.py` imports lookup/type helpers from `src/core/gdb_bridge.py`, `src/core/gdb_layout.py` imports `StructLayout`/`ListHook` from `src/core/layout.py`, `src/core/gdb_bridge.py` imports `SourceLoc`/`format_symbol_or_address` from `src/core/formatting.py`, `src/core/printers.py` imports `gdb_bridge`/`gdb_layout`/`layout`, and `src/core/backtrace/unwind_gdb.py` imports `BacktraceReport` from `src/core/presentation.py`
- **THEN** every edge satisfies the permitted file-level DAG in `tests/unit/core/test_boundary.py` and passes with zero cycles

#### Scenario: Leaf and bridge modules refuse upward dependencies

- **WHEN** `tests/unit/core/test_boundary.py` inspects imports in `constants.py`, `elf.py`, `layout.py`, `version.py`, `gdb_bridge.py`, `gdb_macros.py`, `gdb_layout.py`, and `cli.py`
- **THEN** `constants.py` imports zero `core.*` modules; `elf.py` imports zero `gdb`, `core.gdb_*`, `core.insn_*`, `core.backtrace*`, `core.adapter`, `core.presentation`, or `core.{printers,cli,commands,api}` modules; `layout.py` and `version.py` import zero `gdb`, `core.gdb_*`, `core.adapter`, or `core.{printers,cli,commands,api}` modules; `gdb_bridge.py`/`gdb_macros.py`/`gdb_layout.py` import zero `core.{printers,cli,commands,api,adapter,help,heapmap}` or `core.backtrace*` modules; and `cli.py` imports zero `core.api` or `core.commands` modules, failing the test on any violation

#### Scenario: Existing RTOS-isolation boundary guards remain intact

- **WHEN** `ci/checks/docs_gate.py` inspects `tests/unit/core/test_boundary.py` via `_check_boundary_test_isolation`
- **THEN** `tests/unit/core/test_boundary.py` retains `test_core_*` / `_CORE_DIR` source-coupling and import-isolation tests referencing every registered RTOS adapter (`rtthread`, `freertos`)

### Requirement: Single-home GDB console I/O and zero duplicate bridge primitives

When any core or adapter module writes output, warnings, errors, or info messages to GDB stdout or stderr, it MUST call the single implementation in `src/core/gdb_bridge.py` (`write_stdout`, `write_stderr`, `warn`, `err`, `info`) backed by `gdb_bridge._ensure_gdb()`. `src/core/printers.py` MUST NOT duplicate `_ensure_gdb()` or those output helpers, and MUST import layout accessors from `src/core/gdb_layout.py`. Any duplicate helper or reverse bridge import MUST fail boundary and unit tests.

#### Scenario: High-level printers reuse gdb_bridge output primitives without duplication

- **WHEN** `src/core/printers.py` renders tables (`print_table`), detail blocks (`print_detail`), or progress lines (`ProgressReporter`), and `src/core/gdb_bridge.py` or `src/core/gdb_layout.py` emits diagnostics
- **THEN** all GDB console writes funnel through `core.gdb_bridge.{write_stdout,write_stderr,warn,err,info}` using one `_ensure_gdb()` check raising `RuntimeError("not running inside GDB")` when `gdb_bridge.gdb is None`, `src/core/printers.py` defines zero `warn`/`err`/`info`/`write_stdout`/`_ensure_gdb` wrappers, and all unit tests in `tests/unit/core/test_gdb_bridge.py`, `tests/unit/core/test_printers.py`, and command/layout suites pass

#### Scenario: Bootstrap CLI delegates API dispatch via composition-root callback

- **WHEN** `src/gdr.py` builds the bootstrap command parser via `core.cli.build_bootstrap_cli` and a user runs `gdr api <subcommand>`
- **THEN** `src/core/cli.py` invokes the injected `core.api.run_api_command` handler from the `"api"` route without importing `core.api`, preserving exact stdout/file output and error reporting across unit and closed-loop integration tests

### Requirement: Pure-logic isolation for layout metadata, presentation models, object references, and ELF parsing

When GDR runs host-only unit tests without GDB installed, the designated pure modules under `src/core/` (`constants.py`, `elf.py`, `insn_arm.py`, `insn_thumb.py`, `insn_riscv.py`, `layout.py`, `version.py`, `object_ref.py`, `formatting.py`, `help.py`, `heapmap.py`, `presentation.py`, `stack_frame_parser.py`, and the nine non-GDB `backtrace/` modules) MUST import with zero `import gdb` statements. Any direct `import gdb` in those modules MUST fail `tests/unit/core/test_boundary.py`.

#### Scenario: Kernel layout metadata stays separate from GDB layout accessors

- **WHEN** an adapter, `src/core/printers.py`, or a unit test imports `StructField`, `StructLayout`, `ListHook`, or `SupportsStructs` from `src/core/layout.py` outside GDB
- **THEN** the import succeeds with zero `gdb`, `core.gdb_bridge`, or `core.printers` import, RT-Thread-only `RtThreadLayout` and `ObjectTypeInfo` live in `src/rtthread/layout.py` (symmetric with `FreeRtosLayout` in `src/freertos/layout.py`), and GDB-backed accessors (`member_offset`, `container_of`, `value_at`, `read_field`, `read_field_at`, `read_path`, `resolve_list_head`, `iter_list`) reside in `src/core/gdb_layout.py`

#### Scenario: Presentation dataclasses stay separate from the RTOS adapter registry

- **WHEN** `src/core/heapmap.py` or `src/core/backtrace/unwind_gdb.py` imports presentation models (`HeapMap`, `HeapMapBlock`, `BacktraceReport`, `build_backtrace_report`)
- **THEN** those modules import from `src/core/presentation.py` without importing `src/core/adapter.py`, and `src/core/adapter.py` retains only `RtosAdapter`, active session registry, `default_capabilities`, and generation state

#### Scenario: Object reference resolution delegates GDB type checks to the GDB bridge

- **WHEN** `src/core/object_ref.py` resolves a symbol value address for a pointer, composite struct/union, or scalar value (with or without a live GDB session)
- **THEN** `src/core/object_ref.py` delegates GDB type classification to `core.gdb_bridge.classify_value_type`, preserves the `gdb is None` fallback path, and contains zero direct `import gdb` statements

#### Scenario: ELF parser owns bounded ELF reads while backtrace owns unwind types and limits

- **WHEN** `ElfImage.read_at()` enforces its read-size cap in `src/core/elf.py` and `src/core/backtrace/*` parses unwind sections
- **THEN** `src/core/elf.py` enforces `MAX_ELF_READ` with zero backtrace imports, while `Method`, `UnwindError`, `MAX_CIE_COUNT`, `MAX_FDE_COUNT`, `MAX_CFI_*`, `MAX_EHABI_OPCODES`, `MAX_STATE_DEPTH`, `MAX_FRAMES`, and `MAX_FRAME_READ` live in `src/core/backtrace/unwind_types.py`

#### Scenario: Pure backtrace modules exclude GDB while GDB-facing backtrace drivers remain explicit

- **WHEN** `tests/unit/core/test_boundary.py` inspects `src/core/backtrace/` for direct `import gdb` statements
- **THEN** `unwind_types.py`, `unwind_segments.py`, `unwind_expr.py`, `unwind_cfi.py`, `unwind_ehabi.py`, `unwind_leaf.py`, `unwind_epilogue.py`, `unwind.py`, and `scheduler_seed.py` contain zero `import gdb` statements, while only `unwind_arm.py`, `unwind_riscv.py`, and `unwind_gdb.py` may import `gdb`

### Requirement: Stack backtrace module isolation from instruction decoding implementations

When stack-frame profiling or unwinding inspects compiled code, `src/core/stack_frame_parser.py` MUST NOT import or re-export any symbol from `src/core/insn_arm.py`, `src/core/insn_thumb.py`, or `src/core/insn_riscv.py`, and `src/core/backtrace/` MUST delegate all instruction width and opcode decoding to `core.insn_*`. Any raw instruction-encoding bitmask or decoder re-export leak MUST fail boundary and review checks.

#### Scenario: Stack frame parser contains no instruction-decoder imports or re-exports

- **WHEN** `tests/unit/core/test_boundary.py` inspects `src/core/stack_frame_parser.py`
- **THEN** `src/core/stack_frame_parser.py` imports zero symbols from `core.insn_arm`, `core.insn_thumb`, or `core.insn_riscv`, and `tests/unit/core/test_stack_frame_parser.py` (alongside all production callers) imports RISC-V decoder helpers directly from `core.insn_riscv`

#### Scenario: Leaf unwind proof delegates RISC-V instruction width decoding

- **WHEN** `src/core/backtrace/unwind_leaf.py` determines whether a RISC-V instruction is 16-bit or 32-bit
- **THEN** it calls `core.insn_riscv.riscv_instruction_size` instead of bit-masking raw instruction bytes directly

### Requirement: Behavior preservation across RT-Thread and FreeRTOS adapters

When core module placement and cycle elimination are active, GDR MUST preserve exact CLI output, convenience function behavior (`$gdr_task`, `$gdr_tasks`, `$gdr_object`, `$gdr_json`, `$gdr_json_chunk`, `$gdr_dump`), `GDR_API_SCHEMA_VERSION`, and backtrace stop reasons across all supported RT-Thread (`3.1.0–3.1.5`, `4.0.0–4.1.1`) and FreeRTOS (`10.3.0–11.3.x`) config toggles and verified ISAs. Any regression MUST fail unit, coverage, mutation, or smoke integration gates.

#### Scenario: All supported RT-Thread and FreeRTOS adapter inspection paths pass unchanged

- **WHEN** the full unit test suite, `ci/checks/coverage_gate.py`, `ci/checks/mutation_gate.py --changed`, and `vscode` vendor/type/test checks run across RT-Thread (`3.1.0–3.1.5`, `4.0.0–4.1.1`) and FreeRTOS (`10.3.0–11.3.x`) config branches (SMP, MPU v2, `heap_1..5`, `small_mem`/`slab`/`memheap`, static allocation, trace-off, optional IPC/timers)
- **THEN** every Tier 1 module (including `layout.py`, `presentation.py`, `unwind_types.py`) satisfies 100% statement/branch coverage and >=95% mutation kill rate, every Tier 2 module (including `gdb_layout.py` and `object_ref.py`) satisfies >=95% statement/branch coverage, and `vscode/` builds and passes tests cleanly

#### Scenario: Unwind and scheduler contracts across every verified ISA remain invariant

- **WHEN** pure unwind unit suites, Capstone differential decoder tests, and smoke QEMU lanes run across Armv6-M, Armv7-M, Armv7E-M (soft/softfp/fpu), Armv8-M Mainline (integer/fpu/SMP+MPU), Armv7-A, RV32, and RV64 (with Armv8-M Baseline remaining Excluded as `unverified-port`)
- **THEN** every Supported cell produces identical frames and stop reasons, every Excluded (ISA architectural limit) and Excluded (Board/Fixture limit) cell preserves its exact fail-closed stop reason, and no Deferred cell silently changes status
