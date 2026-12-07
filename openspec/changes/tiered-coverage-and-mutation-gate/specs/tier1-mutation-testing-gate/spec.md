# Spec Delta

## Purpose

Defines isolated `mutmut` mutation testing execution and the 95% per-module mutation score gate for GDR Tier 1 pure logic modules under `src/` while keeping mutation tooling outside runtime dependencies and static source scans.

## ADDED Requirements

### Requirement: Isolated mutation dependency boundary

Mutation testing tooling (`mutmut`) MUST stay outside runtime `project.dependencies` (`[]`) and default `dev` dependencies, living in an optional `[dependency-groups].mutation` dependency group. Any production import of `mutmut` under `src/` MUST fail `tests/unit/core/test_boundary.py`.

#### Scenario: Runtime and default dev environments remain free of mutmut

- **WHEN** a contributor runs `uv sync --group dev` and `uv run pytest tests/unit --cov` without installing the `mutation` group
- **THEN** all unit tests and `tests/unit/core/test_boundary.py` pass with `project.dependencies == []` and zero `mutmut` imports in production modules under `src/`

### Requirement: Isolated scratch execution without workspace pollution

`ci/checks/mutation_gate.py` MUST copy `src/`, `tests/`, `ci/`, `pyproject.toml`, and `uv.lock` into a temporary isolated directory, configure `source_paths` and `also_copy` inside that temporary workspace, and execute `mutmut` there without writing `mutants/` artifacts into the repository working tree. Any execution failure or missing module mapping MUST exit non-zero and clean up the scratch directory unless `--keep-scratch` is specified.

#### Scenario: Repository working tree stays clean after mutation testing

- **WHEN** a contributor runs `uv run --group mutation python3 ci/checks/mutation_gate.py --module src/core/backtrace/unwind_ehabi.py`
- **THEN** `git status` reports zero untracked `mutants/` or `.mutmut-cache` files in the repository and `tests/unit/core/test_code_hygiene.py` remains unaffected

### Requirement: Focused functional test selection isolated from static source scans

For every `tier1` module in `ci/checks/coverage_mutation_tiers.json`, the mutation runner MUST select only mapped functional unit test files via `pytest_add_cli_args_test_selection` and MUST exclude static AST/hygiene suites (`test_boundary.py`, `test_code_hygiene.py`, `tests/unit/ci/`). Any `tier1` module with `total_mutants > 0` and an empty or missing test mapping MUST exit non-zero.

#### Scenario: Static hygiene suites never execute inside mutated scratch copies

- **WHEN** `ci/checks/mutation_gate.py` runs on `src/core/backtrace/unwind_ehabi.py`
- **THEN** pytest executes only the mapped functional test files (`test_unwind_ehabi.py`, `test_unwind.py`, `test_unwind_driver.py`, `test_unwind_semantics.py`) and never fails on 1500-line or EOF layout checks inside `mutants/`

#### Scenario: Tier 2 modules are rejected as mutation targets

- **WHEN** a caller invokes `ci/checks/mutation_gate.py --module src/core/gdb_bridge.py` on a `tier2` module
- **THEN** the runner exits non-zero explaining that mutation gating applies exclusively to `tier1` modules

### Requirement: Tier 1 95% per-module mutation score gate

For every `tier1` module with `total_mutants > 0`, `ci/checks/mutation_gate.py` MUST compute `score = killed / total_mutants * 100` (treating survived, timeout, and suspicious mutants as non-killed) and MUST exit non-zero if `score < 95.0`. Modules with `total_mutants == 0` (such as constant-only modules) MUST pass with an explicit `0/0` summary.

#### Scenario: Tier 1 module below 95% mutation score fails the gate

- **WHEN** a `tier1` module finishes mutation testing with `killed / total_mutants < 0.95`
- **THEN** `ci/checks/mutation_gate.py` exits non-zero and prints total, killed, survived, timeout counts, exact score, and surviving mutant identifiers

#### Scenario: Tier 1 module at or above 95% mutation score passes

- **WHEN** `ci/checks/mutation_gate.py --module src/core/backtrace/unwind_ehabi.py` completes with `killed / total_mutants >= 0.95`
- **THEN** the gate exits zero and prints the module score summary

### Requirement: Single-module, PR incremental, and full Tier 1 execution modes

`ci/checks/mutation_gate.py` MUST support `--module <path>` for single-module verification, `--changed --base <ref>` for PR incremental verification over changed `tier1` modules, `--all` for full `tier1` sweep, and `--show-survivors` for exporting surviving mutant unified diffs. When `--changed` detects zero modified `tier1` modules, the runner MUST exit zero with an explicit no-op message.

#### Scenario: PR touching only Tier 2 or documentation exits zero in incremental mode

- **WHEN** `ci/checks/mutation_gate.py --changed --base origin/main` runs on a diff modifying only `src/core/printers.py` and `docs/dev/testing.md`
- **THEN** the runner selects zero `tier1` targets, reports a no-op skip, and exits zero

#### Scenario: PR touching a Tier 1 module enforces the 95% gate on that module

- **WHEN** `ci/checks/mutation_gate.py --changed --base origin/main` runs on a diff modifying `src/core/backtrace/unwind_ehabi.py`
- **THEN** the runner mutates `src/core/backtrace/unwind_ehabi.py` against its mapped functional unit tests and enforces the `95.0%` threshold
