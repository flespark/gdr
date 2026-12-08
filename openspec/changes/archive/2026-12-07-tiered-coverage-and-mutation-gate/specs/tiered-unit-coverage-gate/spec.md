# Spec Delta

## Purpose

Defines deterministic two-tier per-module statement and pure-branch coverage enforcement, complete `src/` production module accounting, and inline coverage-exclusion governance for GDR host unit tests.

## ADDED Requirements

### Requirement: Complete production module tier manifest

The coverage gate MUST verify that every non-`__init__.py` production Python module under `src/` (`src/gdr.py`, `src/core/`, `src/freertos/`, and `src/rtthread/`) belongs to exactly one tier (`tier1` or `tier2`) in `ci/checks/coverage_mutation_tiers.json`, and MUST reject stale entries referencing missing files. Any unclassified or missing production module MUST exit non-zero with the offending file paths.

#### Scenario: Unclassified production module fails the coverage gate

- **WHEN** a contributor adds a new production module under `src/core/`, `src/freertos/`, or `src/rtthread/` without registering it in `ci/checks/coverage_mutation_tiers.json`
- **THEN** `ci/checks/coverage_gate.py` exits non-zero and prints the unclassified module path

#### Scenario: Stale manifest entry fails the coverage gate

- **WHEN** `ci/checks/coverage_mutation_tiers.json` lists a module path that does not exist on disk or duplicates a module across tiers
- **THEN** `ci/checks/coverage_gate.py` exits non-zero and names the invalid manifest entry

#### Scenario: Entry point module is measured without coverage warnings

- **WHEN** the host unit test suite runs with coverage collection over `src`
- **THEN** `src/gdr.py` reports non-zero measured statements and branches in the coverage JSON report with zero `module-not-imported` warnings

### Requirement: Tier 1 pure logic 100% statement and pure-branch gate

For every module registered in `tier1`, the coverage gate MUST enforce both `statement_pct == 100.0` and `branch_pct == 100.0` independently from `coverage json` (treating zero-branch modules as `100.0%` branch coverage). Any missed statement or missed branch in any `tier1` module MUST cause the gate to exit non-zero and print the exact missed line and arc counts.

#### Scenario: Tier 1 module with missed branch fails even at high statement coverage

- **WHEN** a `tier1` module achieves `100.0%` statement coverage but leaves one partial branch uncovered in `coverage json`
- **THEN** `ci/checks/coverage_gate.py` exits non-zero and identifies the module, its statement percentage, and its failing pure-branch percentage

#### Scenario: Tier 1 module at full statement and branch coverage passes

- **WHEN** a `tier1` module records zero missed statements and zero missed branches (or zero total branches) in `coverage json`
- **THEN** `ci/checks/coverage_gate.py` marks the module as passing both Tier 1 coverage thresholds

### Requirement: Tier 2 GDB glue and navigation 95% statement and pure-branch gate

For every module registered in `tier2`, the coverage gate MUST enforce both `statement_pct >= 95.0` and `branch_pct >= 95.0` independently from `coverage json` (treating zero-branch modules as `100.0%` branch coverage). Any `tier2` module below `95.0%` on either metric MUST cause the gate to exit non-zero and print the shortfall.

#### Scenario: Tier 2 module below 95% pure branch coverage fails

- **WHEN** a `tier2` module records `96.0%` statement coverage and `94.2%` pure-branch coverage in `coverage json`
- **THEN** `ci/checks/coverage_gate.py` exits non-zero and reports the pure-branch deficit against the `95.0%` Tier 2 threshold

#### Scenario: Tier 2 module at or above 95% on both metrics passes

- **WHEN** every `tier2` module records at least `95.0%` statement coverage and at least `95.0%` pure-branch coverage in `coverage json`
- **THEN** `ci/checks/coverage_gate.py` exits zero for the Tier 2 check

### Requirement: Inline pragma no cover governance

The coverage gate MUST audit all `# pragma: no cover` markers across production modules under `src/`: `tier1` modules MUST contain zero `# pragma: no cover` markers, and every `# pragma: no cover` marker in `tier2` modules MUST include an explicit `-- <reason>` suffix and stay within the manifest's declared per-file ceiling. Any violation MUST exit non-zero.

#### Scenario: Inline pragma no cover in Tier 1 is rejected

- **WHEN** any `tier1` production module under `src/` contains a `# pragma: no cover` comment
- **THEN** `ci/checks/coverage_gate.py` exits non-zero and reports the file path and line number

#### Scenario: Unexplained or over-budget pragma no cover in Tier 2 is rejected

- **WHEN** a `tier2` module under `src/` adds a bare `# pragma: no cover` without `-- <reason>` or exceeds its registered pragma ceiling in `ci/checks/coverage_mutation_tiers.json`
- **THEN** `ci/checks/coverage_gate.py` exits non-zero and lists the offending marker or budget overrun

### Requirement: Fixture-free cross-version coverage determinism

The coverage gate MUST pass on both Python 3.10 and Python 3.14 in CI `validate` when `ci/.cache/fixtures` and cross-compilers are absent. Any coverage rule that relies on cached firmware ELFs or host toolchains MUST fail the clean-host CI run.

#### Scenario: Clean CI container without cached fixtures satisfies tiered coverage gates

- **WHEN** `uv run pytest tests/unit --cov` followed by `ci/checks/coverage_gate.py` runs on Python 3.10 and Python 3.14 with no cached firmware ELFs or cross-compilers
- **THEN** all Tier 1 and Tier 2 coverage thresholds and pragma audits pass with exit code 0
