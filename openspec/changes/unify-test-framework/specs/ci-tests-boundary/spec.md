# Spec Delta

## Purpose

Defines the repository ownership boundary separating runtime-decoupled test infrastructure under `ci/` from GDR runtime-coupled test suites, harnesses, oracles, and module manifests under `tests/`.

## ADDED Requirements

### Requirement: Runtime-coupled fuzzing and Unicorn suites live under tests

All differential unwind fuzzing code, benchmark targets, RTOS initializer slices, Unicorn harnesses, differential oracles, and regression triage tools MUST reside under `tests/fuzz/` (with unit tests under `tests/unit/fuzz/`). The `ci/fuzz/` directory MUST NOT exist.

#### Scenario: Fuzzing package and unit tests resolve under tests

- **WHEN** a contributor or runner imports `tests.fuzz.run` or runs `pytest tests/unit/fuzz`
- **THEN** all fuzzing, `init-slice`, and `switch-step` modules load from `tests/fuzz/` and `ci/fuzz/` is absent from the repository

### Requirement: Tiered coverage and mutation manifest lives under tests

The module-to-test manifest mapping every `src/` production module to its Tier 1 functional unit tests and Tier 2 pragma ceilings MUST reside at `tests/coverage_mutation_tiers.json`. Both `ci/checks/coverage_gate.py` and `ci/checks/mutation_gate.py` MUST read `tests/coverage_mutation_tiers.json` by default and MUST exclude `tests/unit/fuzz/` alongside `tests/unit/ci/` from Tier 1 mutation test mappings.

#### Scenario: Coverage and mutation gates load the manifest from tests

- **WHEN** `ci/checks/coverage_gate.py --check-manifest-only` runs without `--manifest`
- **THEN** it loads `tests/coverage_mutation_tiers.json`, validates all `src/` modules, and rejects any Tier 1 mapping that references `tests/unit/fuzz/` or `tests/unit/ci/`

### Requirement: CI framework and checks remain decoupled from GDR runtime packages

Python modules under `ci/testing/` and `ci/checks/` MUST NOT import GDR runtime packages (`gdr`, `core`, `freertos`, `rtthread`, or `src.*`) directly, and `ci/checks/gdb_api.py` MUST discover runtime packages dynamically under `src/` rather than hardcoding RTOS adapter names. Violations MUST fail the host unit suite.

#### Scenario: Static AST guard rejects runtime imports in CI framework modules

- **WHEN** `pytest tests/unit/ci` runs against the repository
- **THEN** the static boundary test verifies zero imports of `gdr`, `core`, `freertos`, `rtthread`, or `src.*` in `ci/testing/` and `ci/checks/`, and `ci/checks/gdb_api.py` discovers every runtime package under `src/` dynamically
