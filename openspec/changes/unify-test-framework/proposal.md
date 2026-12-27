# Proposal

## Why

GDR's verification infrastructure grew incrementally around `ci/test.py` (originally a QEMU closed-loop runner), resulting in four structural defects that slow both human contributors and AI agents:

1. **Fragmented entry points**: Differential unwind fuzzing and Unicorn RTOS checks (`ci/fuzz/run.py`), Tier 1 `mutmut` mutation testing (`ci/checks/mutation_gate.py`), host validation (`ruff`/`pyright`/`vale`/`docs_gate`/`pytest --cov`/Zensical), VS Code extension checks, and GDB compatibility checks each have separate ad-hoc invocations instead of living under `ci/test.py`.
2. **Broken `ci/` vs. `tests/` boundary**: Runtime-coupled test suites, oracles, and test manifests (`ci/fuzz/` importing `src/core/`, `src/freertos/`, `src/rtthread/`, and `ci/checks/coverage_mutation_tiers.json` mapping `src/` modules to `tests/unit/`) live under `ci/`, while `ci/testing/containers.py` bypasses `ci/test.py` for `--profile fuzz` and `tests/` imports suffix helpers back from `ci/testing/matrix.py`.
3. **Hardcoded optimization suffixes and coverage gaps**: GCC optimization testing is patched into `variant` string suffixes (`-os`/`-o2`) across only 6 hardcoded lanes, preventing on-demand `--opt` selection for arbitrary boards/variants and leaving Armv6-M (`microbit`), Armv7E-M FPU (`mps2-an386`), Armv7-A (`cortex-a9`), RISC-V RV64 (`rv64` / `qemu-virt-rv64`), FreeRTOS `-O2`, and `-Ofast` untested in QEMU closed-loop CI.
4. **Duplicated CI configuration, missing cache reuse, and lost test evidence**: `.cnb.yml` and `.github/workflows/ci.yml` duplicate multi-step shell scripts instead of delegating to `ci/test.py`; macOS Podman cannot locally reproduce the full CI suite (`validate`, `extension`, multi-distro `compat-gdb`); CNB pipelines outside `fuzz-unwind` lack `docker.volumes` caching and `endStages` evidence persistence; and Agents lack a single deterministic command to derive minimal regression plans from changed files.

Unifying all verification tiers under `ci/test.py`, restoring the `ci/` (framework) vs. `tests/` (runtime-coupled suites and manifests) boundary, making compilation optimization and toolchain coordinates orthogonal, and aligning `.cnb.yml`, GitHub Actions, and local Podman eliminates drift and creates a reliable autonomous regression loop for upcoming adapter work (including Zephyr and vendor RISC-V quadrants).

## What Changes

- **Boundary cleanup (`ci/` vs. `tests/`) — BREAKING internal paths**:
  - Relocate `ci/fuzz/` (differential unwind fuzzing corpus, seeds, shadow stack, harness, oracle, triage, `rtos_slices`, `slice_init`, `switch_step`, and `README.md`) to `tests/fuzz/` and relocate `tests/unit/ci/test_fuzz_*.py` to `tests/unit/fuzz/`.
  - Relocate `ci/checks/coverage_mutation_tiers.json` to `tests/coverage_mutation_tiers.json`.
  - Update `ci/checks/gdb_api.py` to discover runtime packages dynamically under `src/` rather than hardcoding RTOS adapter names.
  - Add static AST boundary enforcement under `tests/unit/ci/` verifying that `ci/testing/` and `ci/checks/` never import GDR runtime packages (`gdr`, `core`, `freertos`, `rtthread`, `src.*`) and that legacy runtime-coupled paths under `ci/` do not return.
- **Orthogonal `--opt` and `--toolchain` fixture coordinates + expanded `opt` matrix**:
  - Replace `-os`/`-o2` variant-suffix parsing with explicit orthogonal `opt` (`O0|Og|O2|O3|Os|Ofast`) and `toolchain` fields on `Lane`, exposed via `--opt` and `--toolchain` on `ci/test.py` `doctor`, `build`, `run`, and `matrix`.
  - Preserve existing baseline fixture cache paths under `ci/.cache/fixtures/<rtos>/<target>/<version>[/<variant>]/` when `--opt` and `--toolchain` are omitted, appending explicit `opt-<level>/` (and `tc-<slug>/` when a custom toolchain is selected) only for non-default builds.
  - Update `ci/fixture/freertos/build.sh` and `ci/fixture/rtthread/build.sh` (including upstream `cortex-a9` and `rv64` `rtconfig.py` layouts) to accept explicit `--opt-level <FLAG>` without variant-suffix parsing.
  - Remove `opt_level_for`/`config_name_for` suffix hacks from `ci/testing/matrix.py` and `tests/support/loader.py`; transport pure `GDR_FIXTURE_VARIANT` and orthogonal `GDR_OPT_LEVEL`.
  - Expand the standing `opt` matrix from 6 lanes to cover every supported ISA and both RTOSes across `-Os`, `-O2`, and verified `-Ofast` lanes (closing Armv6-M `microbit`, Armv7E-M `mps2-an386` FPU, Armv7-A `cortex-a9`, RV64 `rv64`/`qemu-virt-rv64`, FreeRTOS `-O2`, and `-Ofast` gaps).
- **Unified `ci/test.py` CLI, full local macOS Podman CI, and Agent workflow awareness**:
  - Add unified subcommands to `ci/test.py`: `validate`, `mutation`, `extension`, `compat-gdb`, `fuzz`, `ci`, `plan`, `status`, and `bundle`.
  - Route `container run --profile fuzz` through `ci/test.py fuzz` instead of bypassing `ci/test.py`, and add lightweight container profiles (`validate`, `validate-py310`, `extension`) plus multi-distro `compat-gdb` container dispatch so macOS Podman reproduces every verification pipeline in `.cnb.yml` while sharing `ci/.cache`.
  - Add `ci/test.py plan --changed [--base REF] [--json]` and `ci/test.py status [--json]` so Agents can deterministically compute required unit tests, Tier 1 mutation modules, static/doc/extension checks, Unicorn slice/switch checks, and QEMU lanes from `git diff` and inspect local cache/report state.
- **Single-source `.cnb.yml` and `.github/workflows/ci.yml` with CNB caching and persistent evidence**:
  - Rewrite `.cnb.yml` and `.github/workflows/ci.yml` verification stages to invoke `python3 ci/test.py ...` directly, backed by a static alignment unit test verifying 1:1 parity between `.cnb.yml` and `ci/testing/pipelines.py`.
  - Standardize structured test reports (`summary.json`, JUnit XML, coverage JSON + LCOV, mutation JSON + survivor diffs, fuzz telemetry/findings) under `ci/.cache/reports/<scope>/`.
  - Configure non-overlapping CNB `docker.volumes` caching (`sources`, `fixtures`, `downloads`, `fuzz`, `pre-commit`, `npm`; `copy-on-write` on `main` push and `copy-on-write-read-only` on PR) while leaving `logs` and `reports` unmounted per run, add CNB `testing:coverage` for unit coverage trend reporting, and add `endStages` calling `python3 ci/test.py bundle ...` + `cnbcool/attachments:latest` to persist test evidence.

### Non-Goals

- Does **not** add any third-party dependency to runtime `project.dependencies` (`[]` remains mandatory) or alter GDB runtime behavior under `src/`.
- Does **not** move CNB forge-specific image publishing (`publish-*-image`) or tag release CD (`release`, `.github/workflows/release.yml`) into `ci/test.py`.
- Does **not** add `-flto` RTOS firmware lanes (remains out of scope per `docs/dev/testing.md`) or implement the Zephyr adapter itself (only prepares the orthogonal coordinate and runtime-decoupled check infrastructure).

## Capabilities

### New Capabilities

- `ci-tests-boundary`: Enforces clear repository ownership between `ci/` (runtime-decoupled test runner, containers, firmware builders, generic checks) and `tests/` (unit suites, integration suites, Unicorn fuzzing/emulation suites under `tests/fuzz/`, and `tests/coverage_mutation_tiers.json`).
- `orthogonal-fixture-options`: Provides orthogonal GCC optimization (`--opt`) and toolchain (`--toolchain`) coordinates across `ci/test.py`, firmware builders, fixture caches, and `tests/support/loader.py`, alongside expanded cross-ISA optimization lanes.
- `unified-test-cli`: Unifies all host, mutation, extension, GDB-compatibility, fuzzing, and QEMU verification pipelines under `ci/test.py` with full macOS Podman reproduction, Agent change-impact planning, structured report persistence, and single-source `.cnb.yml` / GitHub Actions alignment.

### Modified Capabilities

<!-- None: openspec/specs/ remains empty per openspec/config.yaml. -->

## Impact

- **Test & CI framework**: `ci/test.py`, `ci/testing/{cache,cli,containers,matrix,runner}.py`, new `ci/testing/{checks,pipelines,reports}.py`, `ci/checks/{coverage_gate,mutation_gate,gdb_api,docs_gate}.py`, `ci/fixture/{freertos,rtthread}/build.sh`, `pyproject.toml`.
- **Tests & manifests**: relocated `tests/fuzz/`, `tests/unit/fuzz/`, `tests/coverage_mutation_tiers.json`; updated `tests/support/{loader,freertos_fixture_profiles}.py`, `tests/unit/{ci,freertos,rtthread}/`, `tests/integration/{freertos,rtthread}/`.
- **Hosted CI**: `.cnb.yml`, `.github/workflows/ci.yml`.
- **Documentation**: `AGENTS.md`, `ci/AGENTS.md`, `ci/README.md`, `docs/dev/testing.md`, `docs/dev/architecture.md`, `tests/fuzz/README.md`, `ci/fixture/{freertos,rtthread}/README.md`.
