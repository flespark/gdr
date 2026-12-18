# Unwind Fuzzing and Fixture Verification

The runner under `ci/fuzz/` uses Unicorn to compare the pure GDR unwinder
against a dynamic shadow stack, verify compiled task initializers against
saved-frame decoders, and verify both task call stacks across scheduler
switches. See [`docs/dev/testing.md`](../../docs/dev/testing.md) for the
verification tiers and
[`docs/dev/backtrace.md`](../../docs/dev/backtrace.md#cross-rtos-backtrace-boundaries-and-exclusions) for
operational limits.

## Container and host commands

Host unit tests and `--mode corpus` / `--mode replay` run with the default
`dev` group. Host smoke emulation (`--mode smoke --no-angr`),
`--mode init-slice`, and `--mode switch-step` use the optional `fuzz-smoke`
group, which supplies Unicorn. Full `angr` seed synthesis and `AFL++` /
`unicornafl` campaigns run inside the isolated Podman image defined in
[`ci/containers/Dockerfile.fuzz`](../containers/Dockerfile.fuzz)
(`/opt/fuzz-venv`, xPack ARM `15.2.1-1.1` and RISC-V `15.2.0-1` GCC, `AFL++`,
`unicornafl`, `unicorn`, `angr`, and `capstone`).

```bash
# Host-side corpus build and static ELF/unwind-table validation
uv run python ci/fuzz/run.py --mode corpus

# Host-side parallel deterministic smoke check (optional fuzz-smoke group; --jobs defaults to auto)
uv run --locked --group fuzz-smoke python ci/fuzz/run.py --mode smoke --no-angr
uv sync --locked --group dev -q

# Host-side unit tests for fuzzing helpers and CLI modes
uv run pytest tests/unit/ci/test_fuzz_*.py

# Container image build and parallel smoke run via ci/test.py
python3 ci/test.py container build --profile fuzz
python3 ci/test.py container run --profile fuzz -- --mode smoke

# Bounded parallel AFL++ + unicornafl campaign inside the fuzz container
python3 ci/test.py container run --profile fuzz --no-build -- \
  --mode campaign --duration 120 --target armv7em-fpu
```

## `run.py` modes

| Mode | Required dependencies | Outputs under `ci/.cache/fuzz/` | Contract |
| --- | --- | --- | --- |
| `--mode corpus` | Host Python + xPack GCC | `corpus/manifest.json`, `corpus/summary.json` | Compiles all selected cells atomically and verifies ELF loading, unwind-table parsing, and control-flow pre-decoding. |
| `--mode smoke` | `unicorn` (`--group fuzz-smoke` or container) + optional `angr` | `seeds/<cell>/`, `telemetry.json`, `findings/` | Synthesizes or loads cached seeds and runs up to `--max-seeds` inputs per cell in Unicorn (parallelized via `--jobs`), exiting non-zero on any defect. |
| `--mode campaign --duration N` | `afl-fuzz`, `unicornafl` (container) | `campaign/<cell>/`, `campaign_report.json`, `findings/` | Splits `--duration` wall-clock seconds across `--jobs` parallel worker batches, drives persistent `afl-fuzz -U` / `afl-worker` fork-server runs, minimizes crashes, exits non-zero if any cell aborts or reports a defect, and records findings. |
| `--mode replay --finding PATH` | Host Python | Optional `--promote PATH` pytest file | Rebuilds the compact ELF, re-evaluates unwinding, and optionally exports a standalone regression test. |
| `--mode init-slice` | Unicorn and cross-compilers for generated slices | `rtos_slices/`, `init_slice_report.json` | Executes compiled task stack initializers and checks their decoded initial frames across stack-top alignments. |
| `--mode switch-step` | Unicorn and cached fixture ELFs | `switch_step_report.json` | Checks scheduler classification, ownership, and task call stacks at recorded pre-instruction PCs. |

Common filters and controls: `--target <name>` (repeatable), `--cell <cell_id>`
(repeatable), `--jobs <auto|N>` (defaults to `auto`, scaled to available CPU
cores / cgroup quota), `--rebuild`, `--no-angr`, `--cache-dir <dir>`,
`--max-instructions <N>`, `--sample-interval <N>`, `--max-snapshots <N>`, and
`--max-seeds <N>`.

## Corpus targets and ISA matrix

Micro-benchmark C and assembly sources under `ci/fuzz/corpus/targets/` link
against flat bare-metal linker scripts exporting `fuzz_entry`,
`fuzz_root_sentinel`, and stack bounds. Any compiler failure, empty `.text`, or
missing required metadata aborts publication before writing
`corpus/manifest.json`.

| Target | ISA / ABI flags | Optimization and unwind-table cells |
| --- | --- | --- |
| `armv6m-thumb1` | `-mcpu=cortex-m0 -mthumb -mfloat-abi=soft` | `-O0`/`-Og` (`-fno-omit-frame-pointer`), `-O2`/`-Os`/`-Ofast` (`-fomit-frame-pointer`), `-Os -fno-unwind-tables` (`no-exidx`) |
| `armv7m-thumb2` | `-mcpu=cortex-m3 -mthumb -mfloat-abi=soft` | `-O0`/`-Og`, `-O2`/`-Os` (`-fshrink-wrap`), `-Os` (`-Wl,--no-merge-exidx-entries`), `-Ofast` (`-freorder-blocks-and-partition`), `-Os -flto`, `-Os` (`no-debug-frame`, `no-exidx`, `stripped`) |
| `armv7em-fpu` | `-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard` | `-O0`/`-Og`/`-Os`/`-Ofast`, `-Os -flto`, `-Os` (`no-debug-frame`); exercises hard-float VFP callee-save unwinding |
| `armv8m-mainline` | `-mcpu=cortex-m33 -mthumb -mfloat-abi=soft` | `-Og`/`-O2`/`-Os`/`-Ofast` (`-fshrink-wrap`) |
| `armv7a-a32` | `-mcpu=cortex-a9 -marm -mfloat-abi=soft` | `-O2`/`-Os`/`-Ofast`, `-Os` (`-Wl,--no-merge-exidx-entries`); `allow_frame_pointer=False` |
| `rv32-ilp32` | `-march=rv32imac_zicsr -mabi=ilp32` | `-O0`/`-Og`, `-O2` (`-fasynchronous-unwind-tables -fshrink-wrap`), `-Os -msave-restore`, `-Ofast -fomit-frame-pointer`, `-Os -flto`, `-Os` (`stripped`) |
| `rv64-lp64` | `-march=rv64imac_zicsr -mabi=lp64 -mcmodel=medany` | `-O0`/`-Og`, `-O2` (`-fasynchronous-unwind-tables -fshrink-wrap`), `-Os -msave-restore`, `-Ofast -fomit-frame-pointer`, `-Os -flto`, `-Os` with injected `.eh_frame_hdr` |

## Seed synthesis and shadow-stack harness

Offline seed synthesis runs `angr` once per ELF fingerprint under bounded step,
loop, and timeout limits, merging solved inputs with deterministic fallback
vectors under `ci/.cache/fuzz/seeds/<cell_id>/` (`sites.json`,
`.fingerprint.json`, `seed_*.bin`). Pass `--no-angr` (or omit `angr`) to fall
back to static site discovery and deterministic seed vectors.

During concrete execution, the harness pre-decodes call, return, and
tail-branch sites once per ELF to maintain an independent dynamic shadow call
stack (accounting for tail-call elision and RISC-V `-msave-restore` helpers) up
to the configured instruction ceiling. At sampled stop PCs, it captures live
architectural state plus bounds-checked stack memory and invokes GDR's pure
unwinder directly.

## Differential oracle, telemetry buckets, and promotion

The differential oracle separates actionable unwinder bugs (`defect`) from
documented fail-closed stops (`expected_fail_closed`):

- **Defect buckets**: `uncaught-exception`, `memory-budget-violation`,
  `empty-frames`, `depth-budget-violation`, `seed-pc-mismatch`,
  `illegal-fp-fallback`, `extra-frames`, `wrong-caller-pc`,
  `false-completeness`, `false-max-depth`, `spurious-loop`,
  `unexpected-unwind-refusal` (including any unexpected refusal on `-funwind-tables`
  VFP or covered integer code).
- **Expected fail-closed buckets**: `max-depth-truncation`,
  `metadata-mutation-refusal`, `cfi-expression-register-location`,
  `stripped-unwind-gap`, `ehabi-only-debug-frame-gap`,
  `libgcc-save-restore-no-cfi`, `libgcc-save-restore-shared-fde`,
  `libgcc-no-unwind-info`, `nonscalar-asm-leaf`, `ehabi-cantunwind-sentinel`,
  `non-async-epilogue-gap` (RISC-V epilogue teardown without asynchronous CFI),
  and `arm-epilogue-no-exidx` (Arm epilogues without matching EHABI coverage or
  asynchronous CFI). Every fail-closed run still checks the recovered prefix
  against the shadow stack. Complete matching traces that use an epilogue proof
  report the `epilogue` pass bucket.

Confirmed defects are deduplicated under
`ci/.cache/fuzz/findings/<cell_id>/<finding_id>/` (`finding.json` +
`input.bin`), minimized via `afl-tmin` or deterministic delta minimization, and
replayed or promoted into standalone host regressions under `tests/unit/core/`
with:

```bash
uv run python ci/fuzz/run.py --mode replay \
  --finding ci/.cache/fuzz/findings/<cell_id>/<finding_id>/finding.json \
  --promote tests/unit/core/test_promoted_<id>.py
```

## Initial-stack verification

`--mode init-slice` runs compiled RT-Thread and FreeRTOS task stack
initializers in Unicorn across both standalone `-O0`–`-Ofast` port slices under
`ci/fuzz/corpus/rtos_slices/` and cached RTOS fixture ELFs under
`ci/.cache/fixtures/`. It sweeps stack-top alignments and compares the returned
stack pointer and decoded initial frame against the expected initializer ABI.

Use `--source all|slices|fixtures` to select ELF inputs (default `all`). Use
`--fixtures-dir` to select a fixture cache, `--rtos` to select an RTOS,
repeatable `--target` to select targets, and `--rebuild` to recompile generated
slices.

```bash
uv run --locked --group fuzz-smoke python ci/fuzz/run.py --mode init-slice \
  --source fixtures --rtos rtthread --target microbit
uv sync --locked --group dev -q
```

## Scheduler-switch verification

`--mode switch-step` executes compiled scheduler-switch handlers from cached
RT-Thread and FreeRTOS fixture ELFs in Unicorn, modeling Cortex-M system
control/VFP/exception-return semantics and RISC-V Machine-mode trap/interrupt
semantics. It verifies both ground-truth task call stacks before switching and
confirms the resumed task matches the incoming frame.

At every recorded pre-instruction PC, the verifier invokes GDR's scheduler
classifiers, seed builders, and unwinder. Active and inactive task call stacks
must stay constant throughout a two-task switch, and ownership can move from
outgoing to incoming at most once. Arm runs require visiting every expected
assembly checkpoint and count documented assembly refusals and RISC-V
`refused_spans` by reason; any unclassified scheduler PC outside those refusals
is a defect, while ordinary helper instructions are counted separately.

Use `--fixtures-dir`, `--rtos`, repeatable `--target`, `--elf`, or `--scenario`
to narrow the run. Both verification modes save JSON reports under
`--cache-dir` and exit non-zero on defects or errors.

```bash
uv run --locked --group fuzz-smoke python ci/fuzz/run.py --mode switch-step \
  --rtos freertos --target microbit --scenario pendsv
uv run --locked --group fuzz-smoke python ci/fuzz/run.py --mode smoke --no-angr \
  --include-init-slice --include-switch-step
uv sync --locked --group dev -q
```

The smoke inclusion flags write the selected check summaries to
`smoke_report.json` alongside differential smoke results while keeping each
individual report. In smoke mode `--target` filters the differential corpus;
use `--rtos` and the corresponding source, ELF, or scenario filters for the
included checks.
