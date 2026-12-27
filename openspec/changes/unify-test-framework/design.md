# Design

## Context

See [`proposal.md`](proposal.md) for motivation, scope, and non-goals.

Current HEAD verification tooling is split across four disconnected layers:

- `ci/test.py` (`ci/testing/{cache,cli,containers,matrix,runner}.py`) manages `ci/.cache`, cross-tool registration, firmware builds, QEMU/static-ELF pytest runs, and Podman containers (`qemu`, `gdb12`, `gdb-latest`, `fuzz`).
- `ci/fuzz/` holds differential unwind fuzzing (`corpus`, `seeds`, `shadow_stack`, `harness`, `oracle`, `triage`) and deterministic Unicorn RTOS suites (`corpus/rtos_slices`, `slice_init.py`, `switch_step.py`), importing `core.*`, `freertos.*`, and `rtthread.*` directly; `ci/testing/containers.py` special-cases `--profile fuzz` to invoke `/opt/fuzz-venv/bin/python ci/fuzz/run.py` directly.
- `ci/checks/` holds `coverage_gate.py`, `mutation_gate.py`, `coverage_mutation_tiers.json` (which maps every `src/` module to `tests/unit/`), `docs_gate.py`, `gdb_api.py` (with hardcoded `DEFAULT_ROOTS`), and `gdb-python.sh`.
- `.cnb.yml` and `.github/workflows/ci.yml` inline shell blocks for `validate`, `extension`, `mutation-pr`, `mutation-tier1`, `compat-gdb`, `compat-gdb-latest`, and `fuzz-unwind` bundling; only `.fuzz-unwind` mounts CNB `docker.volumes` or uploads evidence via `endStages`.

Constraints from `AGENTS.md` and `openspec/config.yaml`:

- `pyproject.toml` `project.dependencies` stays `[]`; `unicorn` stays confined to `[dependency-groups].fuzz-smoke` and `mutmut` to `[dependency-groups].mutation`.
- `ci/.cache` (or its explicit symlink destination) remains the sole repository-owned writable cache root; existing baseline firmware paths under `ci/.cache/fixtures/<rtos>/<target>/<version>[/<variant>]/` must remain reusable without invalidation.
- `docs/budgets.json`, `ci/checks/docs_gate.py`, Vale, `ruff`, and `pyright` must stay green across all Python and Markdown changes.

## Goals / Non-Goals

**Goals:**

- Establish a hard, test-enforced ownership boundary: `tests/` owns all GDR runtime-coupled tests, harnesses, oracles, fuzz targets, and module-tier manifests; `ci/` owns runtime-decoupled orchestration, containers, firmware builders, and generic checks.
- Decouple GCC optimization level (`--opt`) and toolchain (`--toolchain`) from `Lane.variant` so any supported RT-Thread or FreeRTOS live lane compiles and executes under any selected optimization level with isolated `opt-<level>/` cache cells.
- Close standing GCC optimization coverage gaps across Armv6-M, Armv7E-M FPU, Armv7-A, RV64, FreeRTOS `-O2`, and verified `-Ofast` lanes.
- Provide one CLI (`python3 ci/test.py`) that executes every verification pipeline on host, in macOS Podman, in `.cnb.yml`, and in `.github/workflows/ci.yml`, persists structured reports under `ci/.cache/reports/`, accelerates CNB with non-overlapping `docker.volumes`, and exposes deterministic `plan` and `status` commands for Agents.

**Non-Goals:**

- Modifying GDR's runtime Python packages under `src/` unless an empirically built `-Ofast`/`-O2`/`-Os` QEMU lane exposes a genuine defect (any such defect would be tracked and tested explicitly).
- Replacing `cnbcool/attachments:latest`, CNB `docker:cache` image publishers, or tag release workflows.
- Caching `ci/.cache/logs` or `ci/.cache/reports` across CNB runs (evidence directories must stay clean per run).

## Decisions

### Decision 1: Move `ci/fuzz/` to `tests/fuzz/` and `coverage_mutation_tiers.json` to `tests/coverage_mutation_tiers.json`

- **Choice**:
  - Move `ci/fuzz/` intact to `tests/fuzz/` (including `corpus/`, `corpus/rtos_slices/`, `seeds/`, `shadow_stack.py`, `harness/`, `oracle.py`, `triage.py`, `slice_init.py`, `switch_step.py`, `run.py`, `README.md`) and move `tests/unit/ci/test_fuzz_*.py` to `tests/unit/fuzz/`.
  - Move `ci/checks/coverage_mutation_tiers.json` to `tests/coverage_mutation_tiers.json` and update `ci/checks/coverage_gate.py::DEFAULT_MANIFEST_REL` (which `mutation_gate.py` inherits).
  - Add `"tests/unit/fuzz/"` to `EXCLUDED_MUTATION_TEST_PREFIXES` in `ci/checks/coverage_gate.py` so mutmut test-mapping validation keeps fuzz-harness unit tests excluded alongside `tests/unit/ci/`.
  - Change `ci/checks/gdb_api.py` to discover runtime packages dynamically under `src/` (`src/gdr.py` plus non-hidden subdirectories containing `__init__.py` or `.py` files) instead of hardcoding `("src/gdr.py", "src/core", "src/rtthread", "src/freertos")`.
  - Add a static AST boundary test (`tests/unit/ci/test_ci_boundary.py`) asserting that no Python file under `ci/testing/` or `ci/checks/` imports `gdr`, `core`, `freertos`, `rtthread`, or `src.*`, and that `ci/fuzz/` and `ci/checks/coverage_mutation_tiers.json` no longer exist.
  - Handle optional third-party imports (`unicorn`, `unicornafl`, `angr`) in `tests/fuzz/` cleanly under `[tool.pyright]` so `uv run pyright` passes with zero errors without installing optional fuzz packages into `.venv`.
- **Alternatives considered**:
  - *Split `ci/fuzz/` into `tests/fuzz/` and `tests/emulation/`*: Rejected because `slice_init.py` and `switch_step.py` share Unicorn setup, segment loading, and corpus builders directly with `tests/fuzz/run.py` and `tests/fuzz/corpus/`; keeping one `tests/fuzz/` package preserves cohesion and matches the `tests/{unit,integration,fuzz,support}/` four-tree layout.
  - *Keep `ci/fuzz/harness/` and `ci/fuzz/run.py` under `ci/`*: Rejected because `harness/runner.py`, `seeds/synthesize.py`, `shadow_stack.py`, `triage.py`, and `run.py` all import `core.elf`, `core.insn_*`, and `core.backtrace.*`; splitting them across `ci/` and `tests/` would preserve the runtime coupling this change eliminates.

### Decision 2: Orthogonal `opt` and `toolchain` coordinates on `Lane`, builders, cache layout, and `loader.py`

- **Choice**:
  - Extend `Lane` in `ci/testing/matrix.py` with `opt: str = ""` (validated against `OPT_LEVELS = ("O0", "Og", "O2", "O3", "Os", "Ofast")`) and `toolchain: str = ""` (optional path or named toolchain directory).
  - Keep baseline `Lane.key` unchanged when `opt == ""` and `toolchain == ""` (`<rtos>/<target>/<version>[/<variant>]`). Append `opt-<level>` when `opt` is non-empty (for example `freertos/mps2-an385/11.1.0/full/opt-Os`, `rtthread/mps2-an385/4.0.5/opt-Os`, `rtthread/mps2-an505/4.0.5/fpu/opt-Os`), and append `tc-<slug>` when a custom `--toolchain` is supplied so custom toolchains never overwrite default xPack cache cells.
  - Validate `select(rtos, target, version, variant=None, *, opt="", toolchain="")` against baseline `SUPPORTED` lanes; reject non-empty `opt` on `bare/eh-frame` and `freertos/.../snapshot`. Allow `matrix GROUP --opt LEVEL` to apply an optimization override across every live lane in `GROUP` (rejecting groups composed exclusively of non-optimizable lanes, and leaving non-optimizable lanes untouched only when part of mixed groups like `smoke`/`all` or skipping opt on snapshot/eh-frame cleanly).
  - Replace variant-suffix parsing (`resolve_variant_parts`) in `ci/fixture/freertos/build.sh` and `ci/fixture/rtthread/build.sh` with an explicit `--opt-level <FLAG>` option. In `ci/fixture/rtthread/build.sh::set_optimization_level`, rewrite existing `-O[0123gs]|-Ofast` flags on any `CFLAGS` assignment line (both `CFLAGS =` in custom `gdr-*` BSPs and `CFLAGS +=` in upstream `cortex-a9`/`rv64` `rtconfig.py`), or append `CFLAGS += ' <level>'` if the BSP omits an explicit `-O*` flag, so every RT-Thread board supports `--opt`.
  - Remove `opt_level_for` and `config_name_for` from `ci/testing/matrix.py`. Pass pure `GDR_FIXTURE_VARIANT`, explicit `GDR_OPT_LEVEL`, and optional `GDR_TOOLCHAIN_ID` to pytest; update `tests/support/loader.py::IntegrationSpec` to build `fixture_dir()` directly from those fields, and update `tests/unit/{freertos,rtthread}/` and `tests/fuzz/slice_init.py` to recognize `opt-*` directories without importing `ci.testing.matrix`.
  - Include `lane.opt`, `lane.toolchain`, and compiler version output in `runner.fingerprint(lane)` so cache reuse is exact per `(lane, opt, toolchain)`.
- **Alternatives considered**:
  - *Always append `opt-<default>` to every cache path (including baseline `-Og`/`-O0`)*: Rejected because it invalidates all existing local fixture caches under `ci/.cache/fixtures/` and breaks existing path assumptions in `vscode/test/integration/` and unit ELF scanners.
  - *Keep variant suffixes (`full-os`, `fpu-os`) as aliases alongside `--opt`*: Rejected because maintaining two spellings for the same coordinate preserves duplicate matrix/loader logic and encourages drift.

### Decision 3: Standing `opt` matrix expansion to close ISA and optimization-level gaps

- **Choice**:
  - Replace the 6 suffix-based optimization lanes with an orthogonal standing `opt` group partitioned into `freertos-opt` and `rtthread-opt` covering all supported ISAs and optimization levels (`-Os`, `-O2`, and verified `-Ofast`):
    - **`freertos-opt`** (7 standing lanes):
      1. `freertos/microbit/11.1.0/full/opt-Os` (Armv6-M Thumb-1, `-Os`)
      2. `freertos/mps2-an385/11.1.0/full/opt-Os` (Armv7-M, `-Os`)
      3. `freertos/mps2-an385/11.1.0/full/opt-O2` (Armv7-M, `-O2`; `--opt Ofast` remains available on demand while GCC 15 partial-inlining splits `vTaskSwitchContext.part.0`)
      4. `freertos/mps2-an386/11.3.1/fpu/opt-O2` (Armv7E-M CM4F FPU, `-O2`)
      5. `freertos/mps2-an505/11.3.1/fpu/opt-Os` (Armv8-M Mainline FPU, `-Os`)
      6. `freertos/qemu-virt-rv32/11.1.0/base/opt-Os` (RV32 `ilp32`, `-Os`)
      7. `freertos/qemu-virt-rv64/11.3.1/rv64/opt-O2` (RV64 `lp64`, `-O2`)
    - **`rtthread-opt`** (7 standing lanes):
      1. `rtthread/microbit/4.0.5/opt-Os` (Armv6-M Thumb-1, `-Os`)
      2. `rtthread/mps2-an385/4.0.5/opt-Os` (Armv7-M, `-Os`)
      3. `rtthread/mps2-an385/4.0.5/opt-Ofast` (Armv7-M, `-Ofast`, empirically verified in QEMU)
      4. `rtthread/mps2-an505/4.0.5/fpu/opt-Os` (Armv8-M Mainline FPU, `-Os`)
      5. `rtthread/cortex-a9/4.0.5/opt-O2` (Armv7-A A32, `-O2`)
      6. `rtthread/rv32/4.0.5/opt-O2` (RV32 `ilp32`, `-O2`)
      7. `rtthread/rv64/4.1.1/opt-Os` (RV64 `lp64`, `-Os`)
  - Keep `GROUPS["opt"] == GROUPS["freertos-opt"] + GROUPS["rtthread-opt"]`.
- **Alternatives considered**:
  - *Cartesian expansion (`all targets × {O2, Os, Ofast}`)*: Rejected because it adds 40+ slow QEMU lanes to every PR without proportional signal beyond covering every ISA, FPU ABI, and optimization level at least once while keeping `--opt` available on demand for any lane.

### Decision 4: Modular `ci/testing/` architecture, unified `ci/test.py` subcommands, and MacOS Podman full CI

- **Choice**:
  - Add three focused modules under `ci/testing/` (keeping each well under 600 lines and zero `src/` imports):
    1. `ci/testing/reports.py`: standardizes `ci/.cache/reports/<scope>/<run-id>/` (plus a `latest` pointer / `summary.json`), implements `bundle` archiving (replacing ad-hoc shell `tar` loops in `.cnb.yml`), and implements `status` summarization.
    2. `ci/testing/checks.py`: owns unified execution of `validate` (`--scope all|static|docs|unit`), `mutation` (`--module`/`--changed`/`--all`, auto-resolving CNB PR target SHA when `--base auto`), `extension` (`--package`/`--no-install`, caching npm under `ci/.cache/downloads/npm`), `compat-gdb` (`api`, `gdb12`, `latest`, `all-distros`), and `fuzz` (auto-selecting `/opt/fuzz-venv/bin/python` inside `Dockerfile.fuzz` or locked `uv --group fuzz-smoke`/`dev` on host, forwarding directly to `tests/fuzz/run.py`).
    3. `ci/testing/pipelines.py`: authoritative pipeline catalog (`validate`, `mutation-pr`, `mutation-tier1`, `extension`, `compat-gdb`, `compat-gdb-latest`, `bare-eh-frame`, `rtthread`, `freertos`, `fuzz-unwind`) shared by `ci/test.py ci <pipeline|all>` and static `.cnb.yml` alignment tests; also owns `recommend_plan()` for `ci/test.py plan --changed [--base REF] [--files ...] [--json]`.
  - Extend `ci/testing/containers.py` with both Dockerfile-backed profiles (`qemu`, `gdb12`, `gdb-latest`, `fuzz`) and stock registry-image profiles (`validate` -> `python:3.14`, `validate-py310` -> `python:3.10`, `extension` -> `node:24`, plus multi-distro images `debian:bookworm-slim`, `ubuntu:24.04`, `debian:trixie-slim`, `debian:sid-slim` for `compat-gdb all-distros`).
  - Route `container run --profile fuzz` through `["python3", "ci/test.py", *(forwarded or ["fuzz", "smoke"])]` so every container profile speaks the exact same `ci/test.py` CLI.
  - For stock Python container profiles (`validate`, `validate-py310`), ensure `uv` is bootstrapped once into `ci/.cache/tools/<host>/bin/uv` (or image PATH) and all venvs, wheels, `PRE_COMMIT_HOME`, and Vale caches live under `ci/.cache/` so repeated local Podman runs avoid network re-downloads.
- **Alternatives considered**:
  - *Add new Dockerfiles for `validate` and `extension`*: Rejected because `.cnb.yml` already uses official `python:3.14`, `python:3.10`, and `node:24` images directly; adding Dockerfiles would introduce unnecessary CNB image-publishing pipelines and Dockerfile drift.
  - *Keep `validate` and `extension` host-only on macOS*: Rejected because macOS hosts frequently run newer Python (e.g. 3.15) or Node (e.g. 26) than the pinned CI boundary (`Python 3.10/3.14`, `Node 24`) and lack Linux-specific `gdb-multiarch` distro matrices.

### Decision 5: Single-source `.cnb.yml` & `.github/workflows/ci.yml`, CNB `docker.volumes`, and evidence persistence

- **Choice**:
  - Rewrite `.cnb.yml` verification stages so every stage executes a single `python3 ci/test.py <subcommand> ...` command (keeping only `publish-*-image` and `release` CD outside `ci/test.py`). Mirror the simplification in `.github/workflows/ci.yml` (`validate`, `docs`, `extension`).
  - Add non-overlapping CNB `docker.volumes` caching:
    - Closed-loop QEMU/GDB pipelines (`bare-eh-frame`, `rtthread`, `freertos`, `compat-gdb`, `compat-gdb-latest`): mount `main:./ci/.cache/sources:<mode>`, `main:./ci/.cache/fixtures:<mode>`, `main:./ci/.cache/downloads:<mode>` (`copy-on-write` on `main` push; `copy-on-write-read-only` on `pull_request` so PRs reuse `main`'s warm cache without polluting it).
    - `validate` / `mutation-pr` / `mutation-tier1`: mount `main:./ci/.cache/downloads:<mode>` and `main:/root/.cache/pre-commit:<mode>` (non-overlapping paths).
    - `extension`: mount `main:./ci/.cache/downloads:<mode>`.
    - `fuzz-unwind`: mount `main:./ci/.cache/fuzz:<mode>` (preserving existing fuzz seed/corpus reuse).
    - Never mount `./ci/.cache/logs` or `./ci/.cache/reports` as persistent volumes so every run produces isolated, clean evidence.
  - Persist evidence in CNB:
    - In `validate`, emit `coverage.lcov` alongside `coverage.json` and add a `type: testing:coverage` stage (`options: { pattern: "ci/.cache/reports/validate/**/coverage.lcov", allowExts: ".py", breakIfNoCoverage: false }`) to report full and PR-incremental coverage trends in CNB Insights.
    - Add standardized `endStages` across verification pipelines calling `python3 ci/test.py bundle <scope> --output ci/.cache/<pipeline>-evidence.tar.gz` followed by `cnbcool/attachments:latest` (`ttl: 7`, `allowFailure: true`).
  - Add a unit test (`tests/unit/ci/test_ci_pipeline_alignment.py`) parsing `.cnb.yml` and `.github/workflows/ci.yml` to verify every verification stage routes through `ci/test.py`, every referenced matrix group exists in `ci/testing/matrix.py`, every declared `docker.volumes` list has zero overlapping paths, and every verification pipeline in `.cnb.yml` is registered in `ci/testing/pipelines.py`.
- **Alternatives considered**:
  - *Generate `.cnb.yml` from Python*: Rejected because CNB YAML anchors, `ifModify` path globs, `crontab`/`cnb:apply` triggers, and secret imports are cleaner to review as hand-authored declarative YAML validated by a deterministic alignment test rather than a code generator.

## Risks / Trade-offs

- **[Risk] Moving `ci/fuzz/` into `tests/fuzz/` brings optional fuzzing imports (`unicorn`, `unicornafl`, `angr`) into `pyright`'s `include = ["tests"]` scan** → **Mitigation**: Audit and cleanly annotate optional third-party imports in `tests/fuzz/` and verify `uv run pyright` passes cleanly in the default `dev` environment with zero `fuzz-smoke`/`angr` packages installed.
- **[Risk] Upstream FreeRTOS or RT-Thread kernel C code may emit warnings (`-Werror`) or behavioral regressions under `-Ofast` or on newly added `opt` lanes (`microbit`, `cortex-a9`, `rv64`, `mps2-an386`)** → **Mitigation**: Keep `--opt Ofast` supported in CLI and builders, empirically verify every new standing `opt` lane in Podman/QEMU (where host/Podman environment allows), and include only lanes that build cleanly and pass assertions; record any measured compiler constraint explicitly in fixture READMEs.
- **[Risk] CNB `docker.volumes` path-nesting validation rejects overlapping mounts (`./ci/.cache` + `./ci/.cache/fuzz`)** → **Mitigation**: Mount only disjoint leaf subdirectories (`./ci/.cache/sources`, `./ci/.cache/fixtures`, `./ci/.cache/downloads`, `./ci/.cache/fuzz`) and enforce the non-overlapping invariant in `tests/unit/ci/test_ci_pipeline_alignment.py`.
- **[Risk] `docs/budgets.json` word ceilings on `AGENTS.md`, `ci/README.md`, or `docs/dev/testing.md` could overflow when documenting new CLI subcommands** → **Mitigation**: Keep `AGENTS.md` concise by consolidating scattered commands into one `ci/test.py` table, place detailed CLI contracts in `ci/README.md` and `tests/fuzz/README.md`, and verify `python3 ci/checks/docs_gate.py`, Vale, and `markdownlint`.

## Migration Plan

1. Move `ci/fuzz/` → `tests/fuzz/`, `tests/unit/ci/test_fuzz_*.py` → `tests/unit/fuzz/`, and `ci/checks/coverage_mutation_tiers.json` → `tests/coverage_mutation_tiers.json`; update imports, `gdb_api.py` discovery, and boundary tests.
2. Refactor `Lane`, `matrix.py`, `runner.py`, `loader.py`, and `ci/fixture/{freertos,rtthread}/build.sh` to orthogonal `--opt` / `--toolchain` coordinates and expand `freertos-opt` / `rtthread-opt`.
3. Add `ci/testing/{reports,checks,pipelines}.py`, update `ci/testing/{cache,cli,containers}.py` to unify all verification commands, macOS Podman profiles, `ci`, `plan`, `status`, and `bundle`.
4. Update `.cnb.yml` and `.github/workflows/ci.yml` to delegate to `python3 ci/test.py ...` with CNB volume caching, `testing:coverage`, and `endStages` evidence bundling, guarded by static alignment tests.
5. Update `AGENTS.md`, `ci/AGENTS.md`, `ci/README.md`, `docs/dev/testing.md`, `docs/dev/architecture.md`, `tests/fuzz/README.md`, and `ci/fixture/{freertos,rtthread}/README.md`; run full host gates (`ruff`, `pyright`, `pytest --cov`, `coverage_gate`, `mutation`, `docs_gate`, `vale`, `markdownlint`) and Podman/QEMU checks.
