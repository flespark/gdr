# Tasks

## 1. Clean `ci/` vs. `tests/` Boundary

- [x] 1.1 Relocate `ci/fuzz/` to `tests/fuzz/` and `tests/unit/ci/test_fuzz_*.py` to `tests/unit/fuzz/`, rewrite internal `ci.fuzz` imports to `tests.fuzz`, and verify `uv run pytest tests/unit/fuzz` and `uv run pyright` pass cleanly.
- [x] 1.2 Relocate `ci/checks/coverage_mutation_tiers.json` to `tests/coverage_mutation_tiers.json`, update `ci/checks/coverage_gate.py` (`DEFAULT_MANIFEST_REL` and `EXCLUDED_MUTATION_TEST_PREFIXES`) and `tests/unit/ci/test_coverage_mutation_gates.py`, and verify `python3 ci/checks/coverage_gate.py --check-manifest-only` passes.
- [x] 1.3 Update `ci/checks/gdb_api.py` to discover runtime packages dynamically under `src/` instead of hardcoding RTOS adapter names, and verify existing and new unit checks pass.
- [x] 1.4 Add `tests/unit/ci/test_ci_boundary.py` asserting zero GDR runtime imports in `ci/testing/` and `ci/checks/` and absence of `ci/fuzz/` and `ci/checks/coverage_mutation_tiers.json`, and verify `uv run pytest tests/unit/ci/test_ci_boundary.py` passes.

## 2. Orthogonal Optimization and Toolchain Coordinates

- [x] 2.1 Refactor `ci/testing/matrix.py` to add orthogonal `opt` (`O0|Og|O2|O3|Os|Ofast`) and `toolchain` fields to `Lane`, remove `opt_level_for`/`config_name_for` suffix hacks, preserve baseline cache keys while isolating non-default builds under `opt-<level>/` (and `tc-<slug>/`), expand `freertos-opt` and `rtthread-opt` across Armv6-M, Armv7-M, Armv7E-M FPU, Armv8-M Mainline FPU, Armv7-A, RV32, and RV64, and verify with `tests/unit/ci/test_ci_testing.py`.
- [x] 2.2 Update `ci/fixture/freertos/build.sh` and `ci/fixture/rtthread/build.sh` to accept `--opt-level <FLAG>` cleanly (supporting upstream `cortex-a9` and `rv64` `rtconfig.py` layouts alongside `gdr-*` BSPs), update `ci/testing/runner.py` to pass `--opt-level` and optional `--toolchain` into builders and fingerprints, and verify builder/runner unit tests pass.
- [x] 2.3 Update `tests/support/loader.py`, `tests/support/freertos_fixture_profiles.py`, `tests/unit/{freertos,rtthread}/`, `tests/fuzz/slice_init.py`, and `tests/integration/` to consume pure `GDR_FIXTURE_VARIANT` and orthogonal `GDR_OPT_LEVEL` without importing `ci.testing.matrix`, and verify `uv run pytest tests/unit` passes.

## 3. Unified `ci/test.py` Verification Entry and Evidence Persistence

- [x] 3.1 Add `ci/testing/reports.py` and extend `ci/testing/cache.py` (`reports`, `fuzz` cache directories) to write structured `summary.json` reports under `ci/.cache/reports/<scope>/`, implement `bundle` archiving and `status` reporting, and verify with unit tests.
- [x] 3.2 Add `ci/testing/checks.py` unifying `validate`, `mutation` (with structured JSON report + `--base auto`), `extension`, `compat-gdb` (`api`, `gdb12`, `latest`, `all-distros`), and `fuzz` (auto-selecting `/opt/fuzz-venv/bin/python` or locked `uv` groups), and update `ci/checks/mutation_gate.py` with optional `--json-out` report emission; verify with host unit tests.
- [x] 3.3 Add `ci/testing/pipelines.py` (single-source pipeline registry for `ci <pipeline|all>` and Agent change-impact `plan --changed [--base REF] [--files ...] [--json]`), update `ci/testing/containers.py` (stock-image profiles `validate`, `validate-py310`, `extension`, multi-distro `compat-gdb`, and routing `fuzz` through `ci/test.py`), and wire all commands in `ci/testing/cli.py`; verify with `tests/unit/ci/test_ci_testing.py`.

## 4. Align `.cnb.yml`, `.github/workflows/ci.yml`, Caching, and Evidence Persistence

- [x] 4.1 Rewrite `.cnb.yml` verification pipelines to call `python3 ci/test.py ...`, configure non-overlapping `docker.volumes` (`copy-on-write` on `main` push, `copy-on-write-read-only` on PR; excluding `logs` and `reports`), add `testing:coverage` for unit LCOV reporting, and add `endStages` using `python3 ci/test.py bundle` + `cnbcool/attachments:latest`; verify YAML validity and alignment.
- [x] 4.2 Simplify `.github/workflows/ci.yml` (`validate`, `docs`, `extension`) to invoke `python3 ci/test.py ...` and add `tests/unit/ci/test_ci_pipeline_alignment.py` enforcing 1:1 parity between `.cnb.yml`, `.github/workflows/ci.yml`, `ci/testing/pipelines.py`, and `ci/testing/matrix.py`; verify `uv run pytest tests/unit/ci/test_ci_pipeline_alignment.py` passes.

## 5. Documentation and End-to-End Verification

- [x] 5.1 Update `AGENTS.md`, `ci/AGENTS.md`, `ci/README.md`, `docs/dev/testing.md`, `docs/dev/architecture.md`, `tests/fuzz/README.md`, and `ci/fixture/{freertos,rtthread}/README.md` (keeping all budgeted hubs within `docs/budgets.json` and HEAD-only prose), and verify `python3 ci/checks/docs_gate.py`, `uv run vale`, and `markdownlint` pass cleanly.
- [x] 5.2 Run full host verification via the new unified CLI (`python3 ci/test.py validate --scope all`, `python3 ci/test.py extension`, `python3 ci/test.py plan --changed --json`, `python3 ci/test.py status --json`), verify mutation gate and empirical `-Os`/`-O2`/`-Ofast` fixture compilation/execution where available, and confirm zero regressions.
