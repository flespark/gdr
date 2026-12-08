# Proposal

## Why

GDR currently enforces a single repository-wide `coverage.py` combined threshold (`fail_under = 85` in `pyproject.toml`), which leaves three verification blind spots for Agent-assisted and human development:

1. **Pure branch gaps are masked by statement volume**: across the 59 currently listed modules in `[tool.coverage.run].source`, statement coverage is 88.31% while pure branch coverage is only 79.64% (1,781 missed branches), yet the weighted combined score (85.58%) passes. Across all 65 production modules under `src/`, statement coverage is 87.37% and pure branch coverage is 78.54% (2,037 missed branches).
2. **Six production modules under `src/` are silently excluded from coverage**: `src/gdr.py` (76.3% stmt / 63.3% branch), `src/core/layout.py` (80.8% / 63.8%), `src/core/object_ref.py` (95.3% / 84.5%), `src/freertos/navigation.py` (74.1% / 65.1%), `src/freertos/symbol_channel.py` (77.8% / 72.0%), and `src/rtthread/navigation.py` (72.9% / 59.6%) are absent from `[tool.coverage.run].source`.
3. **100% branch coverage still allows weak assertions**: a closed-loop PoC on `src/core/backtrace/unwind_ehabi.py` (already 100% statement and 100% branch covered) exposed 55 real missing behavioral assertions out of 672 `mutmut` mutants (baseline 90.18% → 98.36% after adding pure black-box behavioral tests, with all 11 remaining survivors mathematically equivalent).

Raising coverage to strict two-tier per-module statement and pure-branch gates—backed by `mutmut` mutation testing on pure logic modules—prevents coverage gaming, catches subtle boundary and decoding defects before QEMU integration, and keeps GDB-coupled test maintenance sustainable.

## What Changes

- **Complete 65-module two-tier inventory under `src/`**: classify every non-`__init__.py` production module under `src/` (`src/gdr.py`, `src/core/`, `src/freertos/`, `src/rtthread/`) into an authoritative tier manifest with zero omitted modules:
  - **Tier 1 (Pure Logic Core — 31 modules)**: zero `gdb` / `core.gdb_bridge` / `core.object_ref` / `core.gdb_macros` dependency; pure parsers, binary/instruction decoders, unwinders, stack-frame profiles, scheduler-switch analyzers, heapmap, formatting, and version logic. Enforced at **100% statement coverage**, **100% pure branch coverage**, and **≥ 95% `mutmut` mutation score**.
  - **Tier 2 (GDB Glue, Navigation, Commands & Presentation — 34 modules)**: entry point (`src/gdr.py`), GDB bridge/macros/printers, command trees/help, live layout/navigation/objects/heap/views/diagnostics, and hybrid GDB unwind/context helpers. Enforced at **≥ 95% statement coverage** and **≥ 95% pure branch coverage**; excluded from `mutmut` (live GDB semantics continue to be verified by QEMU/GDB and `compat-gdb` suites).
- **Unified `src/` coverage collection**: simplify `[tool.coverage.run]` to `source = ["src"]` with `omit = ["src/**/__init__.py"]`, which automatically measures all 65 production modules including `src/gdr.py` with zero `module-not-imported` warnings; standardize `[tool.coverage.report].exclude_also` for unexecutable typing/protocol guards.
- **Pure-branch & statement coverage gate (`ci/checks/coverage_gate.py`)**: parse `coverage json` emitted by `uv run pytest tests/unit --cov`, verify manifest completeness against all non-`__init__.py` files under `src/`, enforce exact Tier 1 (100% / 100%) and Tier 2 (≥ 95% / ≥ 95%) thresholds independently on statements and branches, and audit `# pragma: no cover` usage (zero allowed in Tier 1; explicit `-- <reason>` and per-file ceiling required in Tier 2).
- **Isolated `mutmut` runner and gate (`ci/checks/mutation_gate.py`)**: add an optional `[dependency-groups].mutation` group (`mutmut>=3.10`, outside runtime `project.dependencies` and default `dev`), execute `mutmut` inside an isolated scratch workspace copying `src/`, `tests/`, and `ci/` so generated `mutants/` files never pollute the repo or trip `test_code_hygiene.py` / `test_boundary.py`, select focused per-module functional test subsets, support single-module (`--module`), PR incremental (`--changed`), and full Tier 1 (`--all`) modes, and enforce **≥ 95%** mutation score per Tier 1 module.
- **CI integration and staged rollout**:
  - Wire `ci/checks/coverage_gate.py` into CNB `validate` (both Python 3.14 and Python 3.10, with zero dependency on cached firmware fixtures).
  - Wire incremental Tier 1 `mutation_gate.py --changed` into PR validation and scheduled/manual full Tier 1 `mutation_gate.py --all` reporting into CNB.
  - Execute test-hardening batches across Tier 1 (31 modules) and Tier 2 (34 modules) until every module under `src/` satisfies its locked gate.
- **Documentation updates**: update `docs/dev/testing.md`, `ci/README.md`, and `AGENTS.md` (and `docs/dev/decisions.md` upon archival) to document the two-tier coverage contract, `mutmut` workflow, and `# pragma: no cover` policy.

### Non-Goals

- Does **not** add `mutmut` or any third-party package to runtime `project.dependencies` (`[]` remains mandatory) or require `mutmut` in default `uv sync --group dev`.
- Does **not** run `mutmut` on Tier 2 GDB glue, navigation, command metadata, or display-heavy presentation modules.
- Does **not** refactor hybrid GDB modules (`src/core/backtrace/unwind_arm.py`, `src/core/backtrace/unwind_riscv.py`, `src/freertos/diagnostics.py`, `src/rtthread/diagnostics.py`) to split pure helpers out of GDB wrappers during this change; those modules are governed under Tier 2 (95% / 95%) as structured today.
- Does **not** replace or weaken live QEMU/GDB integration suites (`tests/integration/`), `compat-gdb`, or `ci/fuzz/` differential unwind fuzzing.
- Does **not** permit weakening production fail-closed checks or fabricating implementation-mirroring mocks to chase equivalent mutants beyond the 95% Tier 1 gate.

### Verification Scope Matrix

This change governs host-side verification gates across all 65 production modules under `src/` (both RTOS adapters and RTOS-agnostic `src/core/` + `src/gdr.py`) rather than introducing a new ISA decoder or kernel-object command:

| Tier | Scope | Module Count | Baseline Stmt / Branch | Target Stmt / Branch | Target `mutmut` Score | `# pragma: no cover` Policy |
| --- | --- | ---: | --- | --- | --- | --- |
| Tier 1 (Pure Logic) | `src/core/` pure decoders, ELF, unwinders, formatting, heapmap, version (17); `src/freertos/` pure stack/switch/seed/unwind (8); `src/rtthread/` pure stack/switch/seed/unwind (6) | 31 | 88.73% / 80.13% (1,044 stmts, 977 branches missing) | **100% / 100%** per module | **≥ 95%** per module (`total_mutants > 0`) | **Forbidden (0)** |
| Tier 2 (GDB Glue & Navigation) | `src/gdr.py` (1); `src/core/` bridge/cli/commands/printers/layout/object_ref/source_paths/hybrid unwind (14); `src/freertos/` adapter/commands/layout/navigation/objects/heap/views/diagnostics/context (11); `src/rtthread/` adapter/commands/layout/navigation/views/diagnostics/context (8) | 34 | 86.28% / 76.83% (1,579 stmts, 1,060 branches missing, incl. `src/gdr.py`) | **≥ 95% / ≥ 95%** per module | Not required (covered by QEMU/GDB & `compat-gdb`) | Allowed only with explicit `-- <reason>` and per-file audit ceiling |

## Capabilities

### New Capabilities

- `tiered-unit-coverage-gate`: Deterministic per-module two-tier statement and pure-branch coverage enforcement across all 65 production modules under `src/`, manifest completeness verification, and `# pragma: no cover` governance across Python 3.10 and 3.14 without cached firmware fixtures.
- `tier1-mutation-testing-gate`: Isolated `mutmut` execution harness and ≥ 95% per-module mutation score gate for Tier 1 pure logic modules under `src/` with per-module functional test selection, PR incremental checking, full baseline sweep, and surviving-mutant audit output.

### Modified Capabilities

<!-- None: openspec/specs/ is intentionally empty in GDR per openspec/config.yaml. -->

## Impact

- **Config & Dependencies**: `pyproject.toml` (`[dependency-groups].mutation`, `[tool.coverage.run]`, `[tool.coverage.report]`), `uv.lock`, `.cnb.yml`.
- **CI Gates**: new `ci/checks/coverage_gate.py`, `ci/checks/mutation_gate.py`, and authoritative tier manifest `ci/checks/coverage_mutation_tiers.json` (plus unit tests under `tests/unit/ci/`).
- **Unit Test Suites**: expanded behavioral and boundary unit tests across `tests/unit/core/`, `tests/unit/freertos/`, and `tests/unit/rtthread/`.
- **Production Modules**: minor dead-code cleanup under `src/` only where branch or mutation analysis proves an unreachable branch (for example redundant fallback branches observed in `src/core/backtrace/unwind_expr.py`); no runtime API or protocol breaking changes.
- **Documentation**: `docs/dev/testing.md`, `ci/README.md`, `AGENTS.md`, and `docs/dev/decisions.md` (upon archive).
