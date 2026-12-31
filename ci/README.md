# CI and verification tooling

`ci/` owns the runtime-decoupled local and hosted verification infrastructure:
the unified CLI (`python3 ci/test.py`), Podman container profiles, firmware
builders, generic quality/compatibility checks, helper scripts, release
packaging, and hosted CI pipelines (`.cnb.yml` and `.github/workflows/`).
Runtime-coupled test suites, Unicorn/fuzz harnesses (`tests/fuzz/`), and the
module-tier manifest (`tests/coverage_mutation_tiers.json`) live under `tests/`.

- Test architecture, suite placement, and acceptance contracts live in
  [`docs/dev/testing.md`](../docs/dev/testing.md).
- Per-target firmware build mechanics live in the
  [RT-Thread](fixture/rtthread/README.md),
  [FreeRTOS](fixture/freertos/README.md), and
  [bare `.eh_frame`](fixture/bare/eh-frame/README.md) fixture READMEs.
- Differential unwind fuzzing and Unicorn checks live in
  [`tests/fuzz/README.md`](../tests/fuzz/README.md).
- Extension build, schema check, and VSIX packaging live in
  [`vscode/README.md`](../vscode/README.md).

`python3 ci/test.py` requires Python 3.10+. `--help`, `list`, `plan`, `status`,
and `ci --list` require no installed dependencies and do not create `ci/.cache`.
Run examples from the repository root; an absolute path to `ci/test.py` works
from elsewhere.

## Quick start

```bash
python3 ci/test.py plan --changed
python3 ci/test.py status
python3 ci/test.py validate --scope all
python3 ci/test.py cache init
python3 ci/test.py setup
python3 ci/test.py run freertos mps2-an385 11.1.0 full --opt Os -- -k backtrace
python3 ci/test.py ci validate
```

On first interactive use, cache initialization offers either the default
directory or a link to another location. To choose explicitly before
`ci/.cache` exists:

```bash
python3 ci/test.py cache init --directory /path/to/gdr-cache
python3 ci/test.py cache path
```

An existing cache is never moved, replaced, or deleted automatically. A broken
link must be repaired explicitly. Neither cache-root environment variables nor
developer-home paths configure this runner.

## Commands and matrix groups

| Command | Contract |
| --- | --- |
| `cache init [--directory DIR]` / `cache path` | Create or symlink `ci/.cache`, or print logical and resolved paths without creating them. |
| `setup` | Register installed host tools with platform-specific links; no tool downloads. |
| `list [GROUP] [--json]` | List supported RTOS/target/version/variant/opt coordinates without side effects. |
| `plan [--changed] [--base REF] [--files ...] [--json]` | Compute minimal unit, mutation, static, docs, extension, fuzz, and QEMU commands for changed files. |
| `status [--json]` | Summarize `ci/.cache` readiness, registered tools, cached fixtures, and latest structured reports. |
| `validate [--scope all\|static\|unit\|docs\|cached-elfs] [--rtos all\|rtthread\|freertos] [--skip-hooks]` | Run ruff, pyright, `docs_gate.py`, Vale, hooks, `pytest tests/unit --cov` + `coverage_gate.py`, Zensical build, or Layer-2 cached-ELF differential/analyzer checks. |
| `mutation --module PATH\|--changed [--base REF\|auto]\|--all` | Run isolated Tier 1 `mutmut` gate against `tests/coverage_mutation_tiers.json` with JSON report output. |
| `extension [--package] [--no-install]` | Run `vscode/` install, vendor, schema handshake, type-check, tests, and optional VSIX packaging. |
| `compat-gdb api\|gdb12\|latest\|all-distros` | Run GDB Python API checks, GDB 12/latest Cortex-A9 closed-loop, or full multi-distro Podman sweep. |
| `fuzz corpus\|smoke\|campaign\|replay\|init-slice\|switch-step` | Run `tests/fuzz/run.py` using `/opt/fuzz-venv/bin/python` in container or cached `uv` groups on host. |
| `doctor\|build\|run RTOS TARGET VERSION [VARIANT]` | Preflight, build, or run one firmware lane; accepts `--opt LEVEL`, `--toolchain DIR`, `--rebuild`, `--gdb12`, `--gdb PATH`. |
| `matrix GROUP` | Run a named matrix through the same lane runner; accepts `--opt LEVEL`, `--toolchain DIR`, `--rebuild`, `--gdb12`, `--gdb PATH`. |
| `ci <PIPELINE\|all> [--host] [--list]` | Execute `.cnb.yml` verification pipelines locally in Podman (default) or on host; `all` runs the 8 push/PR pipelines (scheduled `mutation-tier1` and `compat-gdb-latest` run by name). |
| `container init\|build\|run\|stop [--profile ...]` | Manage cache-owned Podman environments (`qemu`, `gdb12`, `gdb-latest`, `fuzz`, `validate`, `validate-py310`, `extension`). |
| `bundle SCOPE --output PATH` | Archive available logs, structured reports, and fuzz telemetry/findings into a `.tar.gz` bundle. |

`--opt` accepts `O0`, `Og`, `O2`, `O3`, `Os`, or `Ofast` (with or without a
leading `-`) on live RT-Thread and FreeRTOS lanes. Single-lane commands
(`doctor`, `build`, `run`) reject `--opt` on `snapshot` and `eh-frame`;
`matrix` applies `--opt` to optimizable lanes, leaves `snapshot` and `eh-frame`
un-overridden, and fails only when no lane in the group supports `--opt`.
`--toolchain` points to a cross-compiler root or `bin/` directory
for custom vendor toolchains. Use `--` to forward pytest arguments on `run` and
`matrix` or inner commands on `container run`:

```bash
python3 ci/test.py run rtthread cortex-a9 4.0.5 --opt O2 -- tests/integration/rtthread/test_backtrace.py -x
python3 ci/test.py run bare qemu-virt-rv64 none eh-frame
python3 ci/test.py run freertos mps2-an521 11.1.0 snapshot
python3 ci/test.py matrix freertos-ports --opt Os -- -k backtrace
python3 ci/test.py mutation --module src/core/backtrace/unwind_ehabi.py --show-survivors
python3 ci/test.py fuzz smoke --no-angr --include-init-slice --include-switch-step
```

An explicit pytest path replaces the default suite selection. Otherwise, live
lanes include the RTOS suite and shared `tests/integration/test_panel_tables.py`.
The `snapshot` and `eh-frame` cells select their dedicated tests. A successful
pytest exit with zero executed tests is an error, except for collection/help.

Matrix groups are partitioned by architecture in `ci/testing/matrix.py`:

| Family | Groups | Scope |
| --- | --- | --- |
| RT-Thread | `rtthread-arm-ports`, `rtthread-a9`, `rtthread-rv32`, `rtthread-rv64`, `rtthread-riscv`, `rtthread-opt`, `rtthread-ports`, `rtthread` | Cortex-M ports (`microbit`, `mps2-an385`, `mps2-an386` `soft`/`softfp`/`fpu`, `mps2-an505` default/`fpu`), Cortex-A9 (`3.1.0–4.1.1`), RV32/RV64 (including `rv64` `4.1.1` `fpu` and `smp` lanes), and cross-ISA `-Os`/`-O2`/`-Ofast` optimization lanes. |
| FreeRTOS | `freertos-snapshot`, `freertos-config`, `freertos-arm-version`, `freertos-arm-m0`, `freertos-arm-m4`, `freertos-arm-m33`, `freertos-arm-smp-mpu`, `freertos-rv32`, `freertos-rv64`, `freertos-opt`, `freertos-version`, `freertos-ports`, `freertos` | File-only snapshot, M3 10.3.1 config matrix and 10.4.6–11.1.0 sweep, M0/M4/M33/SMP+MPU ports, RV32/RV64 (including `11.3.1` `rv32-fpu` and `rv64-fpu` lanes), and cross-ISA `-Os`/`-O2`/`-Ofast` optimization lanes. |
| Shared / compat | `bare`, `opt`, `gdb12`, `gdb-latest`, `smoke`, `all` | Isolated RV64 `.eh_frame`, cross-RTOS `-Os`/`-O2`/`-Ofast` optimization lanes, GDB 12/latest Cortex-A9 baselines, quick smoke set, and full catalog. |

The `rtthread-a9` matrix compiles `3.1.1`, `3.1.2`, and `3.1.4` without running
tests; explicit `run` or forwarded pytest arguments execute them. `list all`
also lists supported Cortex-A9 releases outside the default matrix (`4.0.1–4.0.4`,
`4.1.0`).

## Cache and build inputs

All verification-owned writable state uses the git-ignored `ci/.cache` root (or
its symlink destination):

```text
ci/.cache/
  tools/<host>/             registered tool links and managed Python/uv
  sources/<rtos>/<tag>/     clean, tagged upstream checkouts
  build/<host>/<lane>/      private build directories and build.log
  fixtures/<lane>/          published ELF/BIN/metadata and manifest.json
  env/<host>/<os-python>/   locked uv virtual environments (dev, docs, mutation, fuzz-smoke)
  logs/<host>/<lane>/       pytest.log, results.xml, and test temporaries
  reports/<scope>/          structured summary.json, latest.json, JUnit, coverage JSON/LCOV, mutation JSON
  fuzz/                     differential fuzzing corpus ELFs, angr seeds, campaign state, findings, telemetry
  locks/                    firmware, source, tool, and environment locks
  downloads/                uv, pre-commit, npm, and pip caches
  containers/               dedicated Podman configuration, images, and VM state
  tmp/                      tool caches and temporary files
```

`<lane>` is `<rtos>/<target>/<version>[/<variant>][/opt-<level>][/tc-<slug>]`.
Baseline builds (omitting `--opt` and `--toolchain`) drop `/opt-*` and `/tc-*`;
explicit `--opt` or custom `--toolchain` builds publish into isolated
subdirectories without invalidating baseline artifacts. `setup` links host
tools without copying compiler distributions. `doctor` rejects missing or
incompatible tools before source fetches. Source checkouts retry transient
`git clone` failures up to three times with backoff and reject dirty checkouts.
Firmware manifests fingerprint fixture inputs, `lane.key`, and compiler
identity; reuse requires both a matching fingerprint and every expected
artifact present and non-empty, failed builds retain logs without publishing a
valid manifest, and `--rebuild` bypasses reuse. Same-lane operations fail
immediately on concurrent access while shared source, tool, and environment
operations serialize under `locks/`.

## Containers

Install Podman, then initialize its dedicated `gdr-ci` environment on macOS:

```bash
python3 ci/test.py container init
python3 ci/test.py container stop
python3 ci/test.py container build --profile qemu
python3 ci/test.py container run --profile qemu -- matrix smoke
python3 ci/test.py container run --profile fuzz -- fuzz smoke
python3 ci/test.py ci all
```

| Profile | Source | Purpose | Platform |
| --- | --- | --- | --- |
| `qemu` (default) | `ci/containers/Dockerfile` | Full ARM/RISC-V QEMU matrix (`debian:trixie-slim`, xPack ARM/RISC-V GCC, QEMU, `gdb-multiarch`, SCons 4, isolated Python 2 / SCons 3). | Host CPU |
| `gdb12` | `ci/containers/Dockerfile.gdb12` | Minimum GDB compatibility baseline (`ubuntu:22.04`, GDB 12 / Python 3.10, pinned ARM toolchain, `qemu-system-arm`). | `linux/amd64` only |
| `gdb-latest` | `ci/containers/Dockerfile.gdb-latest` | Upper-bound GDB environment (`debian:trixie-slim`, ARM toolchain, `qemu-system-arm`, native GDB build deps). | `linux/amd64` only |
| `fuzz` | `ci/containers/Dockerfile.fuzz` | Isolated differential unwind fuzzing (`debian:trixie-slim`, xPack GCC, `AFL++`, `unicornafl`, `angr`, `capstone` in `/opt/fuzz-venv`). | Host CPU |
| `validate` | `python:3.14` | Host-side static checks, unit coverage, docs build, and Tier 1 mutation testing. | Host CPU |
| `validate-py310` | `python:3.10` | Minimum Python 3.10 unit coverage boundary. | Host CPU |
| `extension` | `node:24` | VS Code extension vendor, schema handshake, type-check, test, and VSIX packaging. | Host CPU |

Every container profile dispatches through `python3 ci/test.py` with identical
repository and external-cache bind mounts. `container build` accepts
`--platform linux/amd64|linux/arm64`, and `container run --no-build` requires
an existing local image and fails if missing. On macOS, `container init` is the
only command that creates `gdr-ci` (`build` and `run` fail when uninitialized);
`container build` and `container run` auto-start a stopped machine and restart
stale VM state unless `--no-start` is set, refuse to force-remove a wedged VM,
and `container stop` stops it. On Linux, native Podman is used and
`container stop` is a no-op.

## Generic checks, scripts, and release tools

`ci/testing/` and `ci/checks/` stay decoupled from GDR runtime packages under
`src/` (enforced by `tests/unit/ci/test_ci_boundary.py`):

| Path | Role |
| --- | --- |
| `ci/checks/coverage_gate.py` | Enforces `tests/coverage_mutation_tiers.json` completeness against `src/`, per-module statement/branch floors (`100%` Tier 1, `>= 95%` Tier 2), and `# pragma: no cover -- <reason>` ceilings. |
| `ci/checks/mutation_gate.py` | Runs isolated `mutmut` in a scratch workspace against mapped Tier 1 tests, enforces `>= 95.0%` kill rate, and writes `--json-out` reports. |
| `ci/checks/docs_gate.py` | Verifies doc budgets, Markdown links/anchors, HEAD paths, CHANGELOG scope, generated docs, adapter completeness, and `docs/dev/` layout. |
| `ci/checks/gdb_api.py` | Discovers runtime packages under `src/` dynamically via AST, probes `gdb.*` chains and class members inside GDB, and verifies sourcing `src/gdr.py`. |
| `ci/checks/gdb-python.sh` | Preflight invoked by `doctor`: verifies embedded Python (`>= 3.10`), optional `--major`/`--python` pins, and `--architecture` support. |
| `ci/scripts/gen_docs.py` | Renders `docs/user/{en,zh}/reference/generated/*.md` from `HelpTree` definitions (`--check` verifies freshness). |
| `ci/scripts/gdb-api-apt.sh` | Minimal Debian/Ubuntu helper installing distro `gdb-multiarch` + `python3` (handling `/etc/localtime` `tzdata` mounts) and invoking `ci/test.py compat-gdb api`. |
| `ci/scripts/build_latest_gdb.py` | Fetches and builds the latest stable upstream GNU GDB into `<prefix>/bin/gdb-multiarch`. |
| `ci/release/{create-archives,extract-changelog,publish-cnb}.sh` | Tag-triggered source archives, release notes extraction, and CNB Release publishing. |

## Hosted CI pipelines

Hosted verification delegates every test stage to `python3 ci/test.py` and
splits execution across GitHub Actions and CNB (1:1 alignment with
`ci/testing/pipelines.py` is enforced by
`tests/unit/ci/test_ci_pipeline_alignment.py`):

- **GitHub Actions** (`.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `.github/dependabot.yml`): runs `validate` (`validate --scope static` and
  `--scope unit` on Python 3.10 & 3.14), `docs` (`validate --scope docs`),
  `extension` (`extension --package` + VSIX upload), and tag/dispatch releases.
- **CNB** (`.cnb.yml`): runs every verification pipeline (`validate`,
  `mutation-pr`, `mutation-tier1`, `extension`, `compat-gdb`,
  `compat-gdb-latest`, `bare-eh-frame`, `rtthread`, `freertos`, `fuzz-unwind`)
  plus Dockerfile-keyed `docker:cache` image publishers and tag-triggered CNB
  Releases.

| Pipeline | Trigger | Unified CLI stages | Cache volumes & evidence |
| --- | --- | --- | --- |
| `validate` | `main` push, PR | `validate --scope static`, `--scope unit` (Py 3.14 + `testing:coverage` LCOV), `--scope docs`, `--scope unit` (Py 3.10) inside `qemu-matrix` image | `ci/.cache/downloads`; `validate-evidence.tar.gz` |
| `mutation-pr` / `mutation-tier1` | PR `ifModify` / weekly cron (`cnb:apply`) & triggers | `mutation --changed --base auto` / `mutation --all` | `ci/.cache/downloads`; `mutation-*-evidence.tar.gz` |
| `extension` | `main` push, PR | `extension --package` (+ VSIX attachment on push) | `ci/.cache/downloads`; `extension-evidence.tar.gz` |
| `compat-gdb` | `main` push, PR `ifModify` | `compat-gdb gdb12` + bookworm/24.04/trixie/sid `gdb-api-apt.sh` | `sources`, `fixtures`, `downloads`; `compat-gdb-evidence.tar.gz` |
| `compat-gdb-latest` | Monthly cron (`cnb:apply`) & API trigger | `compat-gdb latest --prefix /opt/gdb-latest` | `sources`, `fixtures`, `downloads`; `compat-gdb-latest-evidence.tar.gz` |
| `bare-eh-frame` | `main` push, PR | `matrix bare` | `sources`, `fixtures`, `downloads`; `bare-eh-frame-evidence.tar.gz` |
| `rtthread` | `main` push, PR | `matrix rtthread-{arm-ports,a9,riscv,opt}` + `validate --scope cached-elfs --rtos rtthread` | `sources`, `fixtures`, `downloads`; `rtthread-evidence.tar.gz` |
| `freertos` | `main` push, PR | `matrix freertos-{snapshot,config,arm-version,arm-m0,arm-m4,arm-m33,arm-smp-mpu,rv32,rv64,opt}` + `validate --scope cached-elfs --rtos freertos` | `sources`, `fixtures`, `downloads`; `freertos-evidence.tar.gz` |
| `fuzz-unwind` | `main` push, PR, web/API triggers | `fuzz smoke`, `fuzz campaign --duration ${FUZZ_DURATION:-300}` | `ci/.cache/fuzz`; `fuzz-unwind-bundle.tar.gz` |

CNB mounts non-overlapping volumes (`copy-on-write` on `main` push,
`copy-on-write-read-only` on PRs) while leaving `ci/.cache/logs` and
`ci/.cache/reports` unmounted per run so `endStages` (`ci/test.py bundle` +
`cnbcool/attachments:latest`, `ttl: 7`) archives only current-run evidence.

## Layering and new lanes

| Path | Responsibility |
| --- | --- |
| `test.py` | Bootstrap imports and exit status. |
| `testing/cli.py` | Public argument parsing and dispatch. |
| `testing/cache.py` | Cache/link safety and host identity. |
| `testing/matrix.py` | Orthogonal lane coordinates (`opt`, `toolchain`), artifacts, and matrix groups. |
| `testing/runner.py` | Tool registration, `uv` bootstrap, locks, source retries, manifests, builds, and pytest transport. |
| `testing/reports.py` | Structured `summary.json` persistence, `bundle` archiving, and `status` summaries. |
| `testing/checks.py` | Unified `validate`, `mutation`, `extension`, `compat-gdb`, and `fuzz` runners. |
| `testing/pipelines.py` | Single-source CI pipeline catalog (`ci`) and Agent change-impact planner (`plan`). |
| `testing/containers.py` | Podman profiles (Dockerfile + stock images), macOS VM lifecycle, and cache mounts. |
| `checks/`, `scripts/`, `containers/`, `release/`, `fixture/` | Generic gates, helper scripts, Dockerfiles, release scripts, and firmware builders. |

To add a new verification lane:

1. Add deterministic board/config/assembly inputs under `ci/fixture/<rtos>/`
   (or `ci/fixture/bare/`) and document measured build facts in its fixture
   README.
2. Declare explicit baseline coordinates, artifacts, and matrix membership in
   `ci/testing/matrix.py`.
3. Add independent positive and negative expectations under `tests/support/`
   and `tests/integration/<rtos>/`.
4. Satisfy exception and scheduler unwind acceptance requirements in
   [`docs/dev/testing.md`](../docs/dev/testing.md#exception-unwind-acceptance).
