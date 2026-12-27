# Spec Delta

## Purpose

Defines the unified `ci/test.py` CLI covering all GDR verification tiers, full local macOS Podman CI reproduction, Agent change-impact planning, structured evidence persistence, and single-source `.cnb.yml` and GitHub Actions alignment.

## ADDED Requirements

### Requirement: Unified CLI entry for all verification tiers

`python3 ci/test.py` MUST provide subcommands `validate`, `mutation`, `extension`, `compat-gdb`, and `fuzz` alongside `cache`, `setup`, `list`, `doctor`, `build`, `run`, `matrix`, and `container`. Every subcommand MUST store managed environments, downloads, and temporary state under `ci/.cache` and MUST exit non-zero on any check, build, or test failure.

#### Scenario: Running mutation testing and fuzzing through ci/test.py

- **WHEN** a caller executes `python3 ci/test.py mutation --changed --base origin/main` or `python3 ci/test.py fuzz corpus`
- **THEN** `ci/test.py` prepares the required cache-backed environment, invokes `ci/checks/mutation_gate.py` or `tests/fuzz/run.py`, writes structured reports under `ci/.cache/reports/`, and returns the exact gate exit code

#### Scenario: Running host validation and extension checks through ci/test.py

- **WHEN** a caller executes `python3 ci/test.py validate --scope all` or `python3 ci/test.py extension --package`
- **THEN** `ci/test.py` executes the full static/unit/docs checks (including `coverage_gate.py`) or VS Code vendor/schema/typecheck/test/VSIX steps and persists structured reports under `ci/.cache/reports/`

### Requirement: Full local CI reproduction via macOS Podman

`ci/test.py container` MUST support Dockerfile-backed profiles (`qemu`, `gdb12`, `gdb-latest`, `fuzz`) and stock-image profiles (`validate`, `validate-py310`, `extension`), routing every profile (including `fuzz`) through `python3 ci/test.py`. `ci/test.py ci <pipeline|all>` MUST execute any verification pipeline defined in `.cnb.yml` locally using Podman containers and the unified `ci/.cache` mount.

#### Scenario: Fuzz container dispatches through ci/test.py

- **WHEN** `python3 ci/test.py container run --profile fuzz -- fuzz smoke` executes
- **THEN** Podman invokes `python3 ci/test.py fuzz smoke` inside the `fuzz` container, which automatically selects `/opt/fuzz-venv/bin/python` and stores outputs under `ci/.cache/fuzz/` and `ci/.cache/reports/fuzz/`

#### Scenario: Local CI pipeline execution mirrors CNB

- **WHEN** a developer on macOS runs `python3 ci/test.py ci --list` or `python3 ci/test.py ci validate`
- **THEN** `ci/test.py` enumerates or executes the exact verification pipeline set defined in `.cnb.yml` using cache-owned Podman environments rooted at `ci/.cache`

### Requirement: Agent change-impact planning and verification status

`python3 ci/test.py plan --changed [--base REF] [--files PATH ...] [--json]` MUST deterministically compute the minimal verification commands (targeted unit tests, Tier 1 mutation modules, static/doc/extension checks, Unicorn checks, and QEMU matrix groups or lanes) from the repository manifests and changed paths. `python3 ci/test.py status [--json]` MUST summarize `ci/.cache` readiness and latest structured run reports without modifying files.

#### Scenario: Planning verification for a modified Tier 1 unwind module

- **WHEN** an Agent runs `python3 ci/test.py plan --files src/core/backtrace/unwind_ehabi.py --json`
- **THEN** the JSON output lists the exact mapped unit tests from `tests/coverage_mutation_tiers.json`, the Tier 1 `ci/test.py mutation --module src/core/backtrace/unwind_ehabi.py` command, relevant `fuzz` checks, and matching QEMU integration commands

### Requirement: Structured evidence persistence and bundling

Every verification command in `ci/test.py` MUST write a structured `summary.json` (alongside JUnit XML, coverage JSON/LCOV, mutation JSON, or fuzz telemetry where produced) under `ci/.cache/reports/<scope>/`, and `python3 ci/test.py bundle <scope> --output <path>` MUST archive available evidence into one tarball.

#### Scenario: Bundling verification evidence into one archive

- **WHEN** a verification command finishes and a caller runs `python3 ci/test.py bundle validate --output ci/.cache/validate-evidence.tar.gz`
- **THEN** `ci/test.py` writes `summary.json` under `ci/.cache/reports/validate/` and packages the available report artifacts into the requested archive

### Requirement: Single-source CI pipeline configuration and caching

`.cnb.yml` and `.github/workflows/ci.yml` verification stages MUST delegate to `python3 ci/test.py`. CNB pipelines MUST mount only non-overlapping cache volumes (excluding `logs` and `reports`), CNB `validate` MUST report LCOV coverage via `testing:coverage`, and CNB verification pipelines MUST persist evidence bundles in `endStages`.

#### Scenario: Static CI alignment test enforces single-source configuration

- **WHEN** `pytest tests/unit/ci` runs against `.cnb.yml` and `.github/workflows/ci.yml`
- **THEN** the alignment test confirms every verification pipeline in `.cnb.yml` is registered in `ci/testing/pipelines.py`, every referenced matrix group exists in `ci/testing/matrix.py`, all `docker.volumes` entries per pipeline are non-overlapping, and verification stages invoke `ci/test.py`
