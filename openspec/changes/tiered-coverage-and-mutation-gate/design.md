# Design

## Context

See `proposal.md` for motivation and scope. Current HEAD (`src/` runtime layout, `[tool.pytest.ini_options].pythonpath = ["src"]`) measurements establish the exact baseline across all 65 non-`__init__.py` production modules under `src/`:

- **Host unit test speed**: `uv run pytest tests/unit` runs 3,203 passed / 40 fixture-skipped tests in ~6.3s (no cov) / ~11.1s (with `--cov=src --cov-branch`).
- **Current coverage blind spots**:
  - `[tool.coverage.run]` in `pyproject.toml` lists 59 module names with `branch = true` and `fail_under = 85`. Combined coverage is `85.58%` (`88.31%` statement, `79.64%` pure branch — 1,781 missed branches).
  - Six production modules under `src/` are omitted from `[tool.coverage.run].source`: `src/gdr.py` (304 stmts, 76.3% stmt / 63.3% branch), `src/core/layout.py` (80.8% / 63.8%), `src/core/object_ref.py` (95.3% / 84.5%), `src/freertos/navigation.py` (74.1% / 65.1%), `src/freertos/symbol_channel.py` (77.8% / 72.0%), and `src/rtthread/navigation.py` (72.9% / 59.6%).
  - Measuring the `src` directory directly (`--cov=src`) captures all 65 files including `src/gdr.py` with zero `module-not-imported` warnings even though `tests/unit/core/test_entrypoint.py` loads `src/gdr.py` via `importlib.util.spec_from_file_location("gdr_entrypoint", path)`.
  - Aggregate baseline across all 65 files: Tier 1 (31 modules) sits at `88.73%` statement / `80.13%` pure branch (1,044 stmts, 977 branches missing); Tier 2 (34 modules) sits at `86.28%` statement / `76.83%` pure branch (1,579 stmts, 1,060 branches missing).
- **Closed-loop `mutmut` PoC measurements** (macOS, Python 3.13.3, `mutmut 3.10.0`, verified on `src/` layout):
  - `src/core/backtrace/unwind_ehabi.py` (100% stmt / 100% branch): baseline `606/672` (**90.18%**, 66 survivors, ~10s). Adding pure black-box behavioral assertions in `tests/unit/core/test_unwind_ehabi.py` (zero production edits) killed all 55 killable mutants to reach `661/672` (**98.36%**, 10.2s, 112.5 mutants/s). All 11 remaining survivors (`1.64%`) are mathematically equivalent (2 falsy-init `False→None`, 3 domain-invariant bounds `range(12)→13`, `range(4)→5`, `0xBF→192`, and 6 defensive `.get(reg, 0)` defaults on guaranteed-present keys).
  - `src/core/backtrace/unwind_expr.py` (85.6% stmt / 79.7% branch): `730/986` (**74.0%**, 32.9s), also exposing redundant dead branches (`opcode == 0x18` duplicate return).
  - `src/freertos/backtrace/switch_runtime.py` (74.4% stmt / 54.0% branch): `224/427` (**52.5%**, 13.0s) full / `224/379` (**59.1%**, 7.3s) with `mutate_only_covered_lines = true`.

## Goals / Non-Goals

**Goals:**

- Enforce **100% statement + 100% pure-branch coverage** and **≥ 95% `mutmut` mutation score** on every Tier 1 pure logic module under `src/` (31 modules).
- Enforce **≥ 95% statement + ≥ 95% pure-branch coverage** on every Tier 2 GDB glue, navigation, command, and presentation module under `src/` (34 modules).
- Guarantee zero omitted production modules via manifest completeness checking across `src/`.
- Keep `mutmut` isolated from runtime dependencies, default dev sync, repository working tree, and static AST/hygiene suites (`test_boundary.py`, `test_code_hygiene.py`).
- Keep `validate` fast (< 15s coverage check on Python 3.14 and 3.10, zero fixture cache dependency) and PR mutation checking incremental (seconds to ~2 minutes per changed Tier 1 module).

**Non-Goals:**

- Splitting hybrid pure+GDB modules (`src/core/backtrace/unwind_arm.py`, `src/core/backtrace/unwind_riscv.py`, `src/freertos/diagnostics.py`, `src/rtthread/diagnostics.py`) into separate pure/GDB files during this change.
- Running `mutmut` on Tier 2 modules or on `tests/` / `ci/` helper scripts.
- Modifying `tests/integration/` QEMU/GDB or `ci/fuzz/` pipelines.

## Decisions

### 1. Authoritative 65-Module Tier Manifest (`ci/checks/coverage_mutation_tiers.json`)

**Decision:** Store the complete 65-module `src/` classification, per-module `tier1` functional test mappings, and per-file `tier2` `# pragma: no cover` ceilings in a single JSON manifest `ci/checks/coverage_mutation_tiers.json`, consumed by both `ci/checks/coverage_gate.py` and `ci/checks/mutation_gate.py`.

**Classification rule:**

- **Tier 1 (31 modules)**: zero `import gdb`, zero `core.gdb_bridge` / `core.object_ref` / `core.gdb_macros` imports, and algorithmic/decoding/unwinding/profiling/formatting logic.
  - `src/core/` (17): `src/core/constants.py`, `src/core/elf.py`, `src/core/formatting.py`, `src/core/heapmap.py`, `src/core/insn_arm.py`, `src/core/insn_riscv.py`, `src/core/insn_thumb.py`, `src/core/stack_frame_parser.py`, `src/core/version.py`, `src/core/backtrace/scheduler_seed.py`, `src/core/backtrace/unwind.py`, `src/core/backtrace/unwind_cfi.py`, `src/core/backtrace/unwind_ehabi.py`, `src/core/backtrace/unwind_epilogue.py`, `src/core/backtrace/unwind_expr.py`, `src/core/backtrace/unwind_leaf.py`, `src/core/backtrace/unwind_segments.py`.
  - `src/freertos/` (8): `src/freertos/stackpc.py`, `src/freertos/stack_frame_profile.py`, `src/freertos/backtrace/arm_scheduler_switch.py`, `src/freertos/backtrace/arm_switch_static.py`, `src/freertos/backtrace/riscv_scheduler_switch.py`, `src/freertos/backtrace/scheduler_seed.py`, `src/freertos/backtrace/switch_runtime.py`, `src/freertos/backtrace/unwind.py`.
  - `src/rtthread/` (6): `src/rtthread/stackpc.py`, `src/rtthread/stack_frame_profile.py`, `src/rtthread/backtrace/arm_scheduler_switch.py`, `src/rtthread/backtrace/riscv_scheduler_switch.py`, `src/rtthread/backtrace/scheduler_seed.py`, `src/rtthread/backtrace/unwind.py`.
- **Tier 2 (34 modules)**: imports `gdb` / `core.gdb_bridge` / `core.object_ref`, or owns GDB command trees / help text metadata.
  - Entry point (1): `src/gdr.py`.
  - `src/core/` (14): `src/core/adapter.py`, `src/core/api.py`, `src/core/cli.py`, `src/core/commands.py`, `src/core/gdb_bridge.py`, `src/core/gdb_macros.py`, `src/core/help.py`, `src/core/layout.py`, `src/core/object_ref.py`, `src/core/printers.py`, `src/core/source_paths.py`, `src/core/backtrace/unwind_arm.py` (hybrid pure + live SCB/VTOR GDB helpers), `src/core/backtrace/unwind_gdb.py`, `src/core/backtrace/unwind_riscv.py` (hybrid pure + live CSR GDB helpers).
  - `src/freertos/` (11): `src/freertos/adapter.py`, `src/freertos/commands.py`, `src/freertos/diagnostics.py`, `src/freertos/heap.py`, `src/freertos/layout.py`, `src/freertos/navigation.py`, `src/freertos/objects.py`, `src/freertos/symbol_channel.py`, `src/freertos/views.py`, `src/freertos/backtrace/unwind_context.py`, `src/freertos/backtrace/unwind_gdb.py`.
  - `src/rtthread/` (8): `src/rtthread/adapter.py`, `src/rtthread/commands.py`, `src/rtthread/diagnostics.py`, `src/rtthread/layout.py`, `src/rtthread/navigation.py`, `src/rtthread/views.py`, `src/rtthread/backtrace/unwind_context.py`, `src/rtthread/backtrace/unwind_gdb.py`.

**Borderline classification rationale:**

- `src/core/help.py`, `src/freertos/commands.py`, `src/rtthread/commands.py` contain primarily `HelpTree` / `CommandSpec` display prose and command wiring; mutating help strings yields high noise with low bug-finding signal, so they sit in Tier 2 (≥ 95% / ≥ 95%, no `mutmut`).
- `src/core/backtrace/unwind_arm.py` and `src/core/backtrace/unwind_riscv.py` mix `import gdb` and live SCB/CSR GDB helpers with pure decoders; keeping them in Tier 2 avoids coupling this change to a production module split (a future split can promote pure halves to Tier 1).
- `src/core/constants.py` has 0 branches and 0 functions; it belongs to Tier 1 coverage (100% / 100%) and naturally produces `0/0` mutants in `mutation_gate.py`.

**Alternatives considered:**

- *Auto-classifying via AST `import gdb` scan at runtime*: rejected because borderline presentation modules (`*/commands.py`, `src/core/help.py`) would be misclassified into `mutmut`, and silent tier flips during refactors could weaken gates without review. An explicit manifest verified for completeness against `src/` files gives both explicitness and zero-omission safety.

### 2. Unified `src/` Coverage Collection & Independent Pure-Branch Gate (`ci/checks/coverage_gate.py`)

**Decision:** Replace the 59-entry module list in `[tool.coverage.run]` with directory-scoped collection over `src/`:

```toml
[tool.coverage.run]
branch = true
source = ["src"]
omit = ["src/**/__init__.py"]
```

Verified empirically: `uv run pytest tests/unit --cov=src --cov-branch` measures all 65 non-`__init__.py` files under `src/`, including `src/gdr.py` loaded through `importlib.util.spec_from_file_location`, with zero `module-not-imported` warnings and zero changes required to `tests/unit/core/test_entrypoint.py`.

Emit `coverage json` and run `python3 ci/checks/coverage_gate.py --coverage-json <path>` to enforce per-module independent thresholds:

- For every `tier1` module: `statement_pct == 100.0` AND `branch_pct == 100.0`.
- For every `tier2` module: `statement_pct >= 95.0` AND `branch_pct >= 95.0`.
- Zero-branch modules (`num_branches == 0`) evaluate `branch_pct = 100.0`.

**Alternatives considered:**

- *Raising `pyproject.toml` `[tool.coverage.report].fail_under` alone*: rejected because `coverage.py` combines statements and branches into one weighted number (`(executed_stmts + executed_branches) / (total_stmts + total_branches)`) and aggregates across all files rather than enforcing per-tier, per-module pure-branch floors.
- *Keeping a hand-maintained 65-item module list in `pyproject.toml`*: rejected because `source = ["src"]` works natively with the new `src/` layout, eliminates duplicate lists, and measures `src/gdr.py` without import workarounds.

### 3. `# pragma: no cover` and `exclude_also` Governance

**Decision:**

- Configure `[tool.coverage.report].exclude_also` in `pyproject.toml` with a narrow, auditable list of genuinely unexecutable Python constructs:
  - `if TYPE_CHECKING:`
  - `^\s*raise NotImplementedError\b`
  - `if __name__ == .__main__.:`
  - `^\s*@overload\b`
  - (Specifically do **not** globally exclude `if gdb is None:` or `except ImportError:` — those paths represent real host-vs-GDB fallback behavior and are testable in Tier 2 up to the 95% ceiling.)
- Audit inline `# pragma: no cover` comments in `ci/checks/coverage_gate.py`:
  - **Tier 1**: strictly `0` inline `# pragma: no cover` markers allowed.
  - **Tier 2**: every marker MUST match `# pragma: no cover -- <non-empty reason>`, and per-file counts MUST not exceed the explicit ceiling declared in `ci/checks/coverage_mutation_tiers.json` (currently `src/gdr.py: 3`, `src/core/commands.py: 3`, `0` elsewhere unless justified during review).

**Alternatives considered:**

- *Allowing unrestricted `# pragma: no cover`*: rejected because Agent-driven test generation tends to silence hard-to-reach branches with pragmas instead of writing real tests or deleting dead code.

### 4. Isolated `mutmut` Runner (`ci/checks/mutation_gate.py`)

**Decision:**

- Add `[dependency-groups].mutation = ["mutmut>=3.10"]` in `pyproject.toml`, keeping `project.dependencies = []` and default `dev` unchanged (same isolation pattern as `[dependency-groups].fuzz-smoke`). Add a `test_boundary.py` check blocking `mutmut` imports under `src/`.
- Execute `mutmut` inside a temporary scratch directory created via `tempfile.TemporaryDirectory`:
  1. Copy `src/`, `tests/`, `ci/`, `pyproject.toml`, and `uv.lock` (ignoring `__pycache__`, `.cache`, `.pytest_cache`).
  2. Append a generated `[tool.mutmut]` table to the scratch `pyproject.toml` specifying:
     - `source_paths = ["<src/... target_module>"]`
     - `also_copy = ["src", "tests", "ci"]`
     - `pytest_add_cli_args = ["-q", "--no-cov"]`
     - `pytest_add_cli_args_test_selection = <mapped functional tests from quality_tiers.json>`
  3. Invoke `mutmut run`, parse `mutants/<target_module>.meta` directly in Python (`exit_code_by_key`, using `mutmut.__main__.get_diff_for_mutant` when `--show-survivors` is passed—avoiding N subprocess launches), and verify `killed / total >= 0.95`.
- Keep all default `mutmut` mutators enabled (including string mutations), because stop-reason strings (`"ehabi-..."`, `"cfi-..."`) and formatted outputs (`src/core/formatting.py`, `src/core/heapmap.py`) are part of GDR's public behavioral contract.
- Support CLI modes:
  - `--module <path>` (one or more Tier 1 `src/...` modules — Agent local closed-loop workflow)
  - `--changed [--base <git-ref>]` (runs only Tier 1 modules modified in git diff; exits 0 no-op if none)
  - `--all` (runs all 31 Tier 1 modules with a per-module summary table for scheduled/manual CI sweep)
  - `--show-survivors` (prints unified diffs for surviving mutants)
  - `--only-covered` (optional diagnostic flag setting `mutate_only_covered_lines = true` during work-in-progress debugging; never weakens the 95% gate)

**Why 95% threshold is achievable and right-sized:**

- In the `src/core/backtrace/unwind_ehabi.py` closed-loop PoC, killing all 55 real gaps without touching production code reached **98.36%** (`661/672`, leaving 1.64% proven equivalent mutants).
- Setting the hard gate to **95.0%** leaves a 5% ceiling for mathematically equivalent mutants while forcing every real missing boundary/condition/error-reason assertion to be caught. Where a Tier 1 module hits >5% survivors due to redundant dead code (such as `src/core/backtrace/unwind_expr.py`'s duplicate `0x18` branch) or unreachable `.get(k, default)` fallbacks, cleaning the dead branch in production improves both code clarity and mutation score.

**Alternatives considered:**

- *Running `mutmut` directly in the repository root*: rejected because `mutmut 3.x` writes `mutants/` in-place and triggers `test_code_hygiene.py` (1500-line ceiling and EOF layout checks) and `test_boundary.py`.
- *Using `mutmut` `tests_dir`*: rejected because `mutmut 3.10` deprecates `tests_dir` and collects static scan suites inside `tests/unit/core/`.

### 5. CI Wiring & Staged Ratification

**Decision:**

- **CNB `validate` pipeline** (Python 3.14 and Python 3.10): run `uv run pytest tests/unit -v --cov --cov-report=json:/tmp/coverage.json` followed by `python3 ci/checks/coverage_gate.py --coverage-json /tmp/coverage.json`.
- **CNB PR mutation check** (fast stage on PRs): run `uv sync --locked --group dev --group mutation` and `uv run --group mutation python3 ci/checks/mutation_gate.py --changed --base origin/${CNB_PULL_REQUEST_TARGET_BRANCH:-main}`.
- **CNB full Tier 1 mutation pipeline** (`mutation-tier1`, scheduled weekly + manual `web_trigger`, mirroring `fuzz-unwind` / `compat-gdb-latest`): run `mutation_gate.py --all` across all 31 Tier 1 modules (estimated ~5–10 minutes total at ~10–30s/module) to guard against cross-module regressions when a PR modifies shared helpers or tests.
- **Staged rollout inside the implementation branch**:
  - `ci/checks/coverage_mutation_tiers.json` supports an optional temporary `ratchet` map ONLY while test-hardening batches are in progress on the feature branch. Before finalizing the PR and removing the `ratchet` field, **every single module** in `tier1` must pass `100% / 100% / ≥ 95% mutmut` and every module in `tier2` must pass `≥ 95% / ≥ 95%` with zero ratchet overrides remaining.

## Risks / Trade-offs

- **[Risk] Tier 1 module contains >5% mathematically equivalent mutants (e.g., dense defensive `.get()` defaults or non-contract log messages)** → **Mitigation:** First inspect survivors to separate real dead code (clean up safely under existing QEMU/oracle verification) from true equivalent mutants. If an audited Tier 1 module provably cannot exceed 95% even with 0 killable survivors left, record an explicit, reviewed per-module threshold override with documented equivalent-mutant proofs only with human approval—never silently lower the global 95% gate.
- **[Risk] Python 3.10 vs 3.14 bytecode/branch arc differences** → **Mitigation:** `coverage.py` occasionally tracks slightly different exception/match/comprehension arcs between Python 3.10 and 3.14. Both versions run `coverage_gate.py` in CNB `validate`; any version-specific arc delta is resolved by writing clean tests that exercise both branches rather than relaxing thresholds.
- **[Risk] Tier 2 95% branch target encourages brittle deep GDB mocks in `navigation.py` / `gdb_bridge.py` / `printers.py`** → **Mitigation:** Use the existing lightweight fake `gdb` / `FakeValue` / `FakeType` harnesses already established in `tests/unit/`, keep 5% headroom specifically for untestable live-GDB-only internals, and review tests via `gdr-arch-audit` so assertions verify observable outputs/errors rather than internal call counts.
- **[Risk] `mutmut` runtime grows on large Tier 1 modules (`src/core/backtrace/unwind_cfi.py` 831 stmts, `src/core/elf.py` 661 stmts, `src/freertos/stack_frame_profile.py` 666 stmts)** → **Mitigation:** Keep per-module test selection tightly scoped (typically 0.1–0.5s per clean pytest run, yielding ~20–60s per large module); run only `--changed` on PRs and `--all` asynchronously on schedule/manual trigger.
- **[Risk] `tests/unit/` fixture-dependent skipped tests (`40 skipped`) accidentally needed to reach 100% / 95%** → **Mitigation:** Every test batch MUST be verified with `ci/.cache/fixtures` absent (or ignored) so 100% Tier 1 and 95% Tier 2 pass deterministically on a fresh checkout with zero external fixtures.

## Migration Plan

1. **Stage 1 — Gate Infrastructure & Manifest**: add `[dependency-groups].mutation`, simplify `[tool.coverage.run]` to `source = ["src"]` + `omit = ["src/**/__init__.py"]` and standardize `[tool.coverage.report].exclude_also`, author `ci/checks/coverage_mutation_tiers.json`, `ci/checks/coverage_gate.py`, `ci/checks/mutation_gate.py`, and unit tests under `tests/unit/ci/`.
2. **Stage 2 — Tier 1 Pure Logic Hardening (31 modules under `src/`, grouped by subsystem)**:
   - Batch 2A: `src/core/` binary & instruction decoders (`src/core/elf.py`, `src/core/insn_arm.py`, `src/core/insn_thumb.py`, `src/core/insn_riscv.py`, `src/core/stack_frame_parser.py`).
   - Batch 2B: `src/core/backtrace/` pure unwinders (`unwind_ehabi.py`, `unwind.py`, `unwind_cfi.py`, `unwind_expr.py`, `unwind_epilogue.py`, `unwind_leaf.py`, `unwind_segments.py`, `scheduler_seed.py`).
   - Batch 2C: `src/core/` utility logic (`src/core/formatting.py`, `src/core/heapmap.py`, `src/core/version.py`, `src/core/constants.py`).
   - Batch 2D: `src/freertos/` pure stack/switch/seed/unwind (8 modules).
   - Batch 2E: `src/rtthread/` pure stack/switch/seed/unwind (6 modules).
   Each module is closed with the loop: *100% stmt + 100% branch → `mutation_gate.py --module` ≥ 95% → classify remaining ≤ 5% survivors*.
3. **Stage 3 — Tier 2 GDB Glue & Navigation Hardening (34 modules under `src/`, grouped by package)**:
   - Batch 3A: `src/gdr.py` + `src/core/` Tier 2 GDB glue & layout (15 modules).
   - Batch 3B: `src/freertos/` Tier 2 GDB glue & navigation (11 modules).
   - Batch 3C: `src/rtthread/` Tier 2 GDB glue & navigation (8 modules).
4. **Stage 4 — Full Lock-In, CI Wiring & Documentation**: remove any temporary ratchet overrides, wire `coverage_gate.py` and `mutation_gate.py` into `.cnb.yml`, verify clean-host Python 3.14 & 3.10 + full `mutation_gate.py --all`, run `gdr-arch-audit` + `gdr-prose-audit` + `docs_gate.py`, and update `docs/dev/testing.md`, `ci/README.md`, `AGENTS.md`, and `docs/dev/decisions.md`.
