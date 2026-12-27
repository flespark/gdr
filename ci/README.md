# CI and integration tooling

`ci/` owns the local and hosted verification infrastructure: the shared
integration CLI (`python3 ci/test.py`), container definitions, standalone GDB
compatibility checks and helper scripts, release packaging, and hosted CI
pipelines (`.cnb.yml` and `.github/workflows/`).

- Test architecture, file organization, QEMU profiles, and suite coverage live
  in [`docs/dev/testing.md`](../docs/dev/testing.md).
- Per-target firmware build mechanics live in the
  [RT-Thread](fixture/rtthread/README.md),
  [FreeRTOS](fixture/freertos/README.md), and
  [bare `.eh_frame`](fixture/bare/eh-frame/README.md) fixture READMEs.
- Extension build, schema check, and VSIX packaging live in
  [`vscode/README.md`](../vscode/README.md).

`python3 ci/test.py` requires Python 3.10+. `--help` and `list` require no
installed dependencies and do not initialize the cache. Run examples from the
repository root; an absolute path to `ci/test.py` works from elsewhere.

## Quick start

```bash
python3 ci/test.py cache init
python3 ci/test.py setup
python3 ci/test.py list smoke
python3 ci/test.py doctor freertos mps2-an385 11.1.0 full
python3 ci/test.py run freertos mps2-an385 11.1.0 full -- -k backtrace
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
| `cache init [--directory DIR]` | Create `ci/.cache` or link an absent cache to a directory. |
| `cache path` | Print logical and resolved cache paths without creating them. |
| `setup` | Register installed tools with platform-specific links; no tool downloads. |
| `list [GROUP]` | List supported RTOS/target/version/variant coordinates. |
| `doctor RTOS TARGET VERSION [VARIANT]` | Check compiler, QEMU, GDB Python/ISA support, and RT-Thread build dependencies. |
| `build RTOS TARGET VERSION [VARIANT]` | Prepare a release checkout and build or reuse one firmware cell. |
| `run RTOS TARGET VERSION [VARIANT] -- [PYTEST_ARGS]` | Preflight, build if needed, and execute selected integration tests. |
| `matrix GROUP -- [PYTEST_ARGS]` | Run a named matrix through the same build/run functions. |
| `container init\|build\|run\|stop` | Initialize, build, run inside, or stop an isolated Podman environment. |

Each command has `--help`. `doctor`, `build`, `run`, and `matrix` accept
`--rebuild` (bypass firmware manifest reuse), `--gdb12` (enforce the GDB 12 /
Python 3.10 gate), and `--gdb PATH` (override the GDB executable used by
`doctor` and `pytest`). Use `--` to separate CLI options from pytest arguments:

```bash
python3 ci/test.py run rtthread cortex-a9 4.0.5 -- tests/integration/rtthread/test_backtrace.py -x
python3 ci/test.py run bare qemu-virt-rv64 none eh-frame
python3 ci/test.py run freertos mps2-an521 11.1.0 snapshot
python3 ci/test.py matrix freertos-ports -- -k backtrace
python3 ci/test.py matrix gdb-latest --gdb /opt/gdb-latest/bin/gdb-multiarch
```

An explicit pytest path replaces the default suite selection. Otherwise, live
lanes include the RTOS suite and shared `tests/integration/test_panel_tables.py`.
The `snapshot` and `eh-frame` cells select their dedicated tests. A successful
pytest exit with zero executed tests is an error, except for collection/help.
Individual capability-specific skips remain valid. Direct pytest runs can skip
absent tools/artifacts, but never build or fetch firmware.

Matrix groups are partitioned by architecture in `ci/testing/matrix.py`:

| Family | Groups | Scope |
| --- | --- | --- |
| RT-Thread | `rtthread-arm-ports`, `rtthread-a9`, `rtthread-rv32`, `rtthread-rv64`, `rtthread-riscv`, `rtthread-opt`, `rtthread-ports`, `rtthread` | Cortex-M ports (`microbit`, `mps2-an385`, `mps2-an386` `soft`/`softfp`/`fpu`, `mps2-an505` default/`fpu`), Cortex-A9 (`3.1.0–4.1.1`), RV32/RV64, and `-Os`/`-O2` optimization lanes. |
| FreeRTOS | `freertos-snapshot`, `freertos-config`, `freertos-arm-version`, `freertos-arm-m0`, `freertos-arm-m4`, `freertos-arm-m33`, `freertos-arm-smp-mpu`, `freertos-rv32`, `freertos-rv64`, `freertos-opt`, `freertos-version`, `freertos-ports`, `freertos` | File-only snapshot, M3 10.3.1 config matrix and 10.4.6–11.1.0 sweep, M0/M4/M33/SMP+MPU ports, RV32/RV64, and `-Os` optimization lanes. |
| Shared / compat | `bare`, `opt`, `gdb12`, `gdb-latest`, `smoke`, `all` | Isolated RV64 `.eh_frame`, cross-RTOS `-Os`/`-O2` optimization lanes, GDB 12/latest Cortex-A9 baselines, quick smoke set, and full catalog. |

The `rtthread-a9` matrix compiles `3.1.1`, `3.1.2`, and `3.1.4` without running
tests; explicit `run` or forwarded pytest arguments execute them. `list all`
also lists supported Cortex-A9 releases outside the default matrix (`4.0.1–4.0.4`,
`4.1.0`).

## Cache and build inputs

All integration-owned writable state uses the git-ignored `ci/.cache` root (or
its symlink destination):

```text
ci/.cache/
  tools/<host>/             registered tool links and managed Python
  sources/<rtos>/<tag>/     clean, tagged upstream checkouts
  build/<host>/<lane>/      private build directories and build.log
  fixtures/<lane>/          published ELF/BIN/metadata and manifest.json
  env/<host>/<os-python>/   locked development virtual environments
  logs/<host>/<lane>/       pytest.log, results.xml, and test temporaries
  locks/                    firmware, source, tool, and environment locks
  downloads/                uv downloads
  containers/               dedicated Podman configuration, images, and VM state
  fuzz/                     differential fuzzing corpus ELFs, angr seeds, campaign state, findings, and telemetry
  tmp/                      tool caches and temporary files
```

`<lane>` means `<rtos>/<target>/<version>[/<variant>]`. `setup` links tools
already on `PATH`; ARM and RISC-V compiler distributions remain intact and are
not copied. `doctor` rejects missing or incompatible tools before downloading
sources. RT-Thread 3.1.x requires Python 2 / SCons 3; the `qemu` container
supplies that isolated dependency.

Source checkouts retry transient `git clone` failures up to three times with
backoff before failing, and modified source checkouts are rejected rather than
reset or cleaned. A firmware manifest fingerprints fixture/build inputs and
compiler identity; reuse requires both a matching fingerprint and every
non-empty artifact. `--rebuild` bypasses reuse. Failed builds retain logs but
never publish a valid manifest. Same-lane operations fail on concurrent access;
shared source and environment operations serialize. Logs persist until removed
explicitly.

## Containers

Install Podman, then initialize its dedicated `gdr-ci` environment on macOS:

```bash
python3 ci/test.py container init
python3 ci/test.py container stop
python3 ci/test.py container build
python3 ci/test.py container run -- run freertos mps2-an385 11.1.0 full -- -k backtrace
python3 ci/test.py container run --no-build -- matrix smoke
python3 ci/test.py container run --profile gdb12 -- matrix gdb12
python3 ci/test.py container run --profile gdb-latest -- matrix gdb-latest
python3 ci/test.py container run --profile fuzz -- --mode smoke
```

| Profile | Dockerfile | Purpose | Platform |
| --- | --- | --- | --- |
| `qemu` (default) | `ci/containers/Dockerfile` | Full ARM/RISC-V QEMU matrix (`debian:trixie-slim`, xPack ARM/RISC-V GCC, QEMU, `gdb-multiarch`, SCons 4, isolated Python 2 / SCons 3 for RT-Thread 3.1.x). | Host CPU (`linux/amd64` or `linux/arm64`) |
| `gdb12` | `ci/containers/Dockerfile.gdb12` | Minimum GDB compatibility baseline (`ubuntu:22.04`, GDB 12 / Python 3.10, pinned ARM toolchain + `qemu-system-arm`). | `linux/amd64` only |
| `gdb-latest` | `ci/containers/Dockerfile.gdb-latest` | Upper-bound GDB compatibility environment (`debian:trixie-slim`, pinned ARM toolchain + `qemu-system-arm` + native GDB build dependencies, omitting distro `gdb-multiarch` so upstream GNU GDB is built into `/opt/gdb-latest`). | `linux/amd64` only |
| `fuzz` | `ci/containers/Dockerfile.fuzz` | Isolated differential unwind fuzzing (`debian:trixie-slim`, pinned xPack ARM/RISC-V GCC, `AFL++`, `unicornafl`, `angr`, and `capstone` in `/opt/fuzz-venv`), dispatching `tests/fuzz/run.py` directly. | Host CPU (`linux/amd64` or `linux/arm64`) |

Image builds download pinned toolchains and can be large. `--no-build` requires
an existing image. `--platform linux/amd64` or `linux/arm64` overrides the
default `qemu` architecture. Repository and external-cache mounts retain their
absolute paths, including symlink targets; container internals such as `/opt`
belong to the image rather than the host filesystem.

On macOS, `container build` and `container run` start `gdr-ci` when stopped and
restart it when its recorded state is stale; `--no-start` opts out.
`container init` is the only command that creates the machine. A machine whose
VM process is wedged is not force-removed; restart it or the host, then retry.
`container stop` stops a running `gdr-ci` (no-op if absent or already stopped).
On Linux, native Podman is used and `container stop` is a no-op.

## Standalone checks, scripts, and release tools

These utilities run directly in hosted pipelines or local compatibility checks
and stay separate from `ci/testing/`:

| Path | Role and usage |
| --- | --- |
| `tests/coverage_mutation_tiers.json` | Authoritative tier manifest classifying every non-`__init__.py` production module under `src/` into Tier 1 (with per-module functional test mappings) or Tier 2 (with per-file `# pragma: no cover` ceilings). |
| `ci/checks/coverage_gate.py` | Enforces manifest completeness against `src/`, independent per-module statement and pure-branch floors (`100%`/`100%` Tier 1, `>= 95%`/`>= 95%` Tier 2) from `coverage json`, and `# pragma: no cover -- <reason>` format and ceilings. |
| `ci/checks/mutation_gate.py` | Runs `mutmut` inside a temporary scratch copy of `src/`, `tests/`, and `ci/` using each Tier 1 module's mapped functional unit tests (`--module`, `--changed --base`, `--all`, `--show-survivors`) and enforces a `>= 95.0%` kill rate. |
| `ci/checks/gdb_api.py` | Parses unguarded `gdb.*` attribute chains and imports from runtime packages via `ast`, pairs them with essential GDB built-in class member probes (`gdb.Value`, `gdb.Type`, `gdb.Frame`, etc.), resolves every attribute inside the target GDB's embedded Python interpreter, and verifies `source src/gdr.py` plus importing every runtime module. Accepts `--gdb`, `--expected-major`, and `--min-major`. |
| `ci/checks/gdb-python.sh` | Preflight invoked by `doctor`: verifies embedded Python (`>= 3.10`), optional `--major` / `--python` pins, and optional `--architecture` support (e.g. `riscv:rv64`). |
| `ci/scripts/gdb-api-apt.sh` | Container helper for minimal Debian/Ubuntu images: installs distro `gdb-multiarch` and `python3` (handling CNB's `/etc/localtime` bind-mount `tzdata.postinst` `EBUSY` on Ubuntu 24.04) and executes `ci/checks/gdb_api.py`. |
| `ci/scripts/build_latest_gdb.py` | Queries GNU release mirrors (with retries) for the newest stable `gdb-X.Y(.Z).tar.xz` (excluding `.90+` prereleases), builds multi-arch GDB with host Python and `expat`, and installs a `gdb-multiarch` symlink under `<prefix>/bin`. |
| `ci/release/create-archives.sh` | Builds `dist/gdr-<tag>.{tar.gz,zip}` and `dist/gdr-latest.{tar.gz,zip}` from an exact git tag, fetching the tag on demand when a shallow or cached clone lacks the ref locally. |
| `ci/release/extract-changelog.sh` | Extracts one version section (`## [<tag>]`) from `CHANGELOG.md` for release notes. |
| `ci/release/publish-cnb.sh` | Publishes source archives and the versioned VSIX built by `vscode/scripts/build-vsix.sh` as a CNB Release using `CNB_TOKEN`. |

```bash
python3 ci/checks/coverage_gate.py --coverage-json /tmp/coverage.json
uv run --group mutation python3 ci/checks/mutation_gate.py --changed --base origin/main
python3 ci/checks/gdb_api.py --gdb gdb-multiarch
python3 ci/scripts/build_latest_gdb.py --prefix /opt/gdb-latest
```

## Hosted CI pipelines

Hosted verification splits responsibilities across GitHub Actions and CNB:

- **GitHub Actions** (`.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `.github/dependabot.yml`):
  - `ci.yml` runs host-side validation on `main` push and PRs: `validate`
    (Python 3.10 & 3.14: `ruff check`, `ruff format --check`, `pyright`,
    remaining `pre-commit` hooks, `pytest tests/unit --cov` with
    `ci/checks/coverage_gate.py`) and `extension`
    (Node 24: `npm ci`, `npm run vendor`, `check-vendored-schema.py`,
    `check-types`, `npm test`, VSIX packaging and build-artifact upload). All
    workflow actions are pinned to commit SHAs and tracked by Dependabot.
  - `release.yml` publishes GitHub Releases (`dist/gdr-<tag>.*`,
    `dist/gdr-latest.*`, and patch-0 VSIX) on `20*.*` (`YYYY.MM`) tag pushes,
    and supports manual `workflow_dispatch` (`gdr_tag`) to build and upload an
    extension-only `--patch` VSIX onto an existing release.
- **CNB** (`.cnb.yml`): runs both host-side validation (`validate`, `extension`)
  and every closed-loop QEMU/GDB integration pipeline on `cnb:arch:amd64`
  runners, plus Dockerfile-keyed image publishers and tag-triggered CNB Releases.

### CNB pipeline summary

| Pipeline | Trigger | What it runs |
| --- | --- | --- |
| `validate` | `main` push, PR | `ruff`, `pyright`, `pre-commit` hooks, and two-tier unit coverage plus pragma audit (`ci/checks/coverage_gate.py`) on Python 3.14 and 3.10 in isolated virtual environments. |
| `mutation-pr` | PR with `ifModify` (`src/**`, `ci/checks/mutation_gate.py`, `tests/coverage_mutation_tiers.json`) | Installs `--group dev --group mutation` and runs `ci/checks/mutation_gate.py --changed` against `CNB_PULL_REQUEST_TARGET_SHA` (fallback `origin/${CNB_BRANCH:-main}`). |
| `mutation-tier1` | Weekly cron (`0 4 * * 0`, Sunday 04:00 Asia/Shanghai) via `cnb:apply`, `web_trigger_mutation_tier1`, `api_trigger_mutation_tier1` | Runs `ci/checks/mutation_gate.py --all` across all Tier 1 pure logic modules. |
| `extension` | `main` push, PR | Node 24 vendor/schema check, `check-types`, `npm test`, and VSIX packaging; attaches `vscode/gdb-rtos-views.vsix` via `cnbcool/attachments` on `main` push. |
| `compat-gdb` | `main` push; PR with `ifModify` (`src/**`, `ci/checks/gdb_api.py`, `ci/containers/Dockerfile.gdb12`) | GDB Python API compatibility checks across GDB 12 (Ubuntu 22.04 / Py 3.10), 13 (Debian bookworm / Py 3.11), 15 (Ubuntu 24.04 / Py 3.12), 16 (Debian trixie / Py 3.13), and latest (Debian sid) via `ci/scripts/gdb-api-apt.sh`, plus `matrix gdb12` Cortex-A9 closed-loop. |
| `compat-gdb-latest` | Monthly cron (`0 3 1 * *`, 1st 03:00 Asia/Shanghai) via `cnb:apply`, `api_trigger_compat_gdb_latest` | Builds latest stable upstream GNU GDB via `ci/scripts/build_latest_gdb.py --prefix /opt/gdb-latest`, checks `gdb_api.py --min-major 16`, and runs `matrix gdb-latest --gdb /opt/gdb-latest/bin/gdb-multiarch`. |
| `bare-eh-frame` | `main` push, PR | `matrix bare` (RTOS-independent RV64 `.eh_frame`/`.eh_frame_hdr` CFI suite). |
| `rtthread` | `main` push, PR | `matrix rtthread-arm-ports` → `matrix rtthread-a9` → `matrix rtthread-riscv` → `matrix rtthread-opt`. |
| `freertos` | `main` push, PR | `matrix freertos-snapshot` → `freertos-config` → `freertos-arm-version` → `freertos-arm-m0` → `freertos-arm-m4` → `freertos-arm-m33` → `freertos-arm-smp-mpu` → `freertos-rv32` → `freertos-rv64` → `freertos-opt`. |
| `fuzz-unwind` | `main` push, PR, `web_trigger` / `web_trigger_fuzz_unwind` (`.cnb/web_trigger.yml` `FUZZ_DURATION`), and `api_trigger` / `api_trigger_fuzz_unwind` | Runs `/opt/fuzz-venv/bin/python tests/fuzz/run.py --mode smoke --jobs "${FUZZ_JOBS:-auto}"` and `--mode campaign --jobs "${FUZZ_JOBS:-auto}" --duration "${FUZZ_DURATION:-300}"` inside `Dockerfile.fuzz`, printing summaries/findings to console and uploading `ci/.cache/fuzz-unwind-bundle.tar.gz` via `cnbcool/attachments` (`ttl: 7`). |
| `publish-qemu-matrix-image`, `publish-gdb12-compat-image`, `publish-gdb-latest-compat-image`, `publish-fuzz-image` | `main` push with `ifModify` on the corresponding Dockerfile | Reuses the shared `docker:cache` image (`sync: true`, keyed by `by` / `versionBy` on the Dockerfile) and pushes `YYYYMMDD-HHMMSS` and `latest` tags to `docker.cnb.cool/flespark-2026/gdr/{qemu-matrix,gdb12-compat,gdb-latest-compat,fuzz-unwind}`. |
| `release` | `tag_push` (`$`) | Runs `ci/release/create-archives.sh`, `vscode/scripts/build-vsix.sh`, and `ci/release/publish-cnb.sh` using the imported CNB Secret repository token. |

Closed-loop pipelines build their environments with `docker.build` scoped via
`by` and `versionBy` strictly to each Dockerfile, so unchanged Dockerfiles pull
the cached registry image directly without rebuilding. Scheduled crontabs
dispatch `api_trigger_mutation_tier1` and `api_trigger_compat_gdb_latest` via
`cnb:apply` (`sync: false`, `cpus: 1`) with custom `options.title` values so
the CNB build list shows the pipeline name instead of `Crontab job`. Because
`sync: false` returns immediately after dispatching, the `Crontab job` row
reports dispatch status while the triggered `api_trigger_*` row carries the
actual build outcome.

## Layering and new lanes

| Path | Responsibility |
| --- | --- |
| `test.py` | Bootstrap imports and exit status. |
| `testing/cli.py` | Public argument parsing and dispatch. |
| `testing/cache.py` | Cache/link safety and host identity. |
| `testing/matrix.py` | Explicit lane coordinates, artifact lists, and architecture-partitioned matrix groups. |
| `testing/runner.py` | Tool registration, locks, source fetch retries, manifest fingerprints, builds, and pytest transport. |
| `testing/containers.py` | Podman configuration, profile/platform image builds, macOS VM lifecycle, and mounts. |
| `checks/` | Two-tier coverage and pragma gate (`coverage_gate.py`, `coverage_mutation_tiers.json`), isolated Tier 1 mutation gate (`mutation_gate.py`), docs gate (`docs_gate.py`), GDB Python API compatibility check (`gdb_api.py`), and embedded-Python/ISA preflight (`gdb-python.sh`). |
| `scripts/` | Container helper scripts (`gdb-api-apt.sh`, `build_latest_gdb.py`). |
| `containers/` | Image definitions (`Dockerfile`, `Dockerfile.gdb12`, `Dockerfile.gdb-latest`, `Dockerfile.fuzz`). |
| `fuzz/` | Differential unwind fuzzing corpus, `angr` seed synthesis, `unicornafl` harness, oracle, and triage ([fuzz README](../tests/fuzz/README.md)). |
| `release/` | Source archive creation, changelog extraction, and CNB Release publishing. |
| `fixture/freertos/build.sh`, `fixture/freertos/lib.sh` | FreeRTOS compilation and artifact installation ([FreeRTOS fixture README](fixture/freertos/README.md)). |
| `fixture/rtthread/build.sh` | RT-Thread BSP cloning, patches, and compilation ([RT-Thread fixture README](fixture/rtthread/README.md)). |
| `fixture/bare/eh-frame/build.sh` | Bare RV64 `.eh_frame` assembly and linker-script build ([bare fixture README](fixture/bare/eh-frame/README.md)). |

Builders are internal interfaces; they receive explicit paths and never
orchestrate pytest. Extension packaging and schema scripts live under
`vscode/scripts/`.

To add a new verification lane:

1. Add deterministic board/config/assembly inputs under the owning
   `ci/fixture/<rtos>/` (or `ci/fixture/bare/`) directory and document measured
   build facts in its fixture README.
2. Declare explicit coordinates, artifacts, and matrix group membership in
   `ci/testing/matrix.py`.
3. Add independent positive and negative expectations under `tests/support/`
   and `tests/integration/<rtos>/`.
4. For exception or scheduler unwind work, satisfy separate architecture and
   RTOS-port acceptance requirements (see
   [`docs/dev/testing.md`](../docs/dev/testing.md#exception-unwind-acceptance)); a
   signal CIE alone does not prove hardware IRQ or cross-stack support. New
   runtime capabilities require a falsifiable fixture before support is opened.
