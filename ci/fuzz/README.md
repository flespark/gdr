# Differential Unwind Fuzzing

Isolated `angr` + `AFL++` / `unicornafl` differential verification harness for
GDR's GDB-independent unwind stack (`core/elf.py`, `core/backtrace/unwind.py`,
`unwind_cfi.py`, `unwind_ehabi.py`, `unwind_expr.py`, `unwind_leaf.py`, and
instruction decoders `core/insn_arm.py`, `core/insn_thumb.py`,
`core/insn_riscv.py`). Execution architecture and verification layering live in
[`docs/dev/testing.md`](../../docs/dev/testing.md).

## Container and host commands

Host unit tests and `--mode corpus` / `--mode replay` run without `angr` or
`unicornafl` installed. Deterministic host-side smoke emulation (`--mode smoke --no-angr`)
can run directly via the optional `fuzz-smoke` dependency group (`unicorn` only,
kept outside `project.dependencies` and default `dev`). Full `angr` seed
synthesis and `AFL++` / `unicornafl` campaigns run inside the isolated Podman
image defined in
[`ci/containers/Dockerfile.fuzz`](../containers/Dockerfile.fuzz)
(`/opt/fuzz-venv`, xPack ARM `15.2.1-1.1` and RISC-V `15.2.0-1` GCC, `AFL++`,
`unicornafl`, `unicorn`, `angr`, and `capstone`).

```bash
# Host-side corpus build and static ElfImage / UnwindMetadata validation
uv run python ci/fuzz/run.py --mode corpus

# Host-side parallel deterministic smoke check (optional fuzz-smoke group; --jobs defaults to auto)
uv run --group fuzz-smoke python ci/fuzz/run.py --mode smoke --no-angr

# Host-side unit tests for corpus, shadow stack, oracle, triage, and CLI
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
| `--mode corpus` | Host Python + xPack GCC | `corpus/manifest.json`, `corpus/summary.json` | Compiles all selected cells atomically and verifies `ElfImage.from_path`, `UnwindMetadata.from_elf`, and `StaticControlFlowTable.from_elf`. |
| `--mode smoke` | `unicorn` (`--group fuzz-smoke` or container) + optional `angr` | `seeds/<cell>/`, `telemetry.json`, `findings/` | Synthesizes or loads cached seeds and runs up to `--max-seeds` inputs per cell in Unicorn (parallelized via `--jobs`), exiting non-zero on any defect. |
| `--mode campaign --duration N` | `afl-fuzz`, `unicornafl` (container) | `campaign/<cell>/`, `campaign_report.json`, `findings/` | Splits `--duration` wall-clock seconds across `--jobs` parallel worker batches, drives persistent `afl-fuzz -U` / `afl-worker` fork-server runs, minimizes crashes, exits non-zero if any cell aborts or reports a defect, and records findings. |
| `--mode replay --finding PATH` | Host Python | Optional `--promote PATH` pytest file | Rebuilds the compact ELF via `tests/unit/core/oracle_support.py`, re-evaluates `unwind_chain`, and optionally exports a standalone regression test. |

Common filters and controls: `--target <name>` (repeatable), `--cell <cell_id>`
(repeatable), `--jobs <auto|N>` (defaults to `auto`, scaled to available CPU
cores / cgroup quota), `--rebuild`, `--no-angr`, `--cache-dir <dir>`,
`--max-instructions <N>`, `--sample-interval <N>`, `--max-snapshots <N>`, and
`--max-seeds <N>`.

## Corpus targets and ISA matrix

Micro-benchmark sources under `ci/fuzz/corpus/targets/` (`entry.c`,
`shrink_wrap.c`, `vfp_and_vla.c`, `lto_helper.c`, `lto_main.c`,
`rtos_slices.c`, `leaf_arm.S`, `leaf_riscv.S`) link against flat bare-metal
scripts (`linker_arm.ld`, `linker_riscv.ld`) exporting `fuzz_entry`,
`fuzz_root_sentinel`, `__stack_low`, and `__stack_high`. Any compiler failure,
empty `.text`, or missing required metadata aborts publication before writing
`corpus/manifest.json`.

| Target | ISA / ABI flags | Optimization and unwind-table cells |
| --- | --- | --- |
| `armv6m-thumb1` | `-mcpu=cortex-m0 -mthumb -mfloat-abi=soft` | `-O0`/`-Og` (`-fno-omit-frame-pointer`), `-O2`/`-Os`/`-Ofast` (`-fomit-frame-pointer`), `-Os -fno-unwind-tables` (`no-exidx`) |
| `armv7m-thumb2` | `-mcpu=cortex-m3 -mthumb -mfloat-abi=soft` | `-O0`/`-Og`, `-O2`/`-Os` (`-fshrink-wrap`), `-Os` (`-Wl,--no-merge-exidx-entries`), `-Ofast` (`-freorder-blocks-and-partition`), `-Os -flto`, `-Os` (`no-debug-frame`, `no-exidx`, `stripped`) |
| `armv7em-fpu` | `-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard` | `-O0`/`-Og`/`-Os`/`-Ofast`, `-Os -flto`, `-Os` (`no-debug-frame`); exercises VFP `d8-d15` callee-save unwinding |
| `armv8m-mainline` | `-mcpu=cortex-m33 -mthumb -mfloat-abi=soft` | `-Og`/`-O2`/`-Os`/`-Ofast` (`-fshrink-wrap`) |
| `armv7a-a32` | `-mcpu=cortex-a9 -marm -mfloat-abi=soft` | `-O2`/`-Os`/`-Ofast`, `-Os` (`-Wl,--no-merge-exidx-entries`); `allow_frame_pointer=False` |
| `rv32-ilp32` | `-march=rv32imac_zicsr -mabi=ilp32` | `-O0`/`-Og`, `-O2` (`-fasynchronous-unwind-tables -fshrink-wrap`), `-Os -msave-restore`, `-Ofast -fomit-frame-pointer`, `-Os -flto`, `-Os` (`stripped`) |
| `rv64-lp64` | `-march=rv64imac_zicsr -mabi=lp64 -mcmodel=medany` | `-O0`/`-Og`, `-O2` (`-fasynchronous-unwind-tables -fshrink-wrap`), `-Os -msave-restore`, `-Ofast -fomit-frame-pointer`, `-Os -flto`, `-Os` with injected `.eh_frame_hdr` |

## Seed synthesis and shadow-stack harness

`ci/fuzz/seeds/synthesize.py` runs `angr` offline once per ELF fingerprint
(`CFGFast` plus bounded `DFS` + `LoopSeer` exploration: `256` steps, `2.0s`
timeout per site, loop bound `8`, up to `24` sites, `64`-byte symbolic input)
and merges solved inputs with deterministic fallback vectors under
`ci/.cache/fuzz/seeds/<cell_id>/` (`sites.json`, `.fingerprint.json`,
`seed_*.bin`). Pass `--no-angr` (or omit `angr`) to fall back to static site
discovery and deterministic seed vectors.

During concrete execution (`ci/fuzz/harness/runner.py`,
`ci/fuzz/shadow_stack.py`), `StaticControlFlowTable.from_elf` pre-decodes call,
return, and tail-branch sites once per ELF so `ShadowStackTracker` tracks the
active call chain (including Arm `BL`/`BLX`/`BX LR`/`POP {pc}`, tail-call
elision, and RISC-V `JAL`/`JALR` `t0`/`x5` `-msave-restore` helper links) up to
`50_000` instructions (`DEFAULT_MAX_INSTRUCTIONS`). At sampled stop PCs, the
harness captures full GPRs (`r0..r15` on Arm, `x1..x31` on RISC-V) and a
bounds-checked `BoundedMemoryReader` over `[stack_low, stack_high)` and calls
`core.backtrace.unwind.unwind_chain` directly.

## Differential oracle, telemetry buckets, and promotion

`ci/fuzz/oracle.py` separates actionable unwinder bugs (`defect`) from
documented fail-closed stops (`expected_fail_closed`):

- **Defect buckets**: `uncaught-exception`, `memory-budget-violation`,
  `empty-frames`, `depth-budget-violation`, `seed-pc-mismatch`,
  `illegal-fp-fallback`, `extra-frames`, `wrong-caller-pc`,
  `false-completeness`, `false-max-depth`, `spurious-loop`,
  `unexpected-unwind-refusal` (including any unexpected refusal on `-funwind-tables`
  Arm VFP `d8-d15` or covered integer code).
- **Expected fail-closed buckets**: `max-depth-truncation`,
  `metadata-mutation-refusal`, `cfi-expression-register-location`
  (`DW_OP_reg*`), `stripped-unwind-gap`, `ehabi-only-debug-frame-gap`,
  `libgcc-save-restore-no-cfi` (stripped `libgcc` `__riscv_save_*` /
  `__riscv_restore_*` helpers without CFI), `libgcc-save-restore-shared-fde`
  (RISC-V `-msave-restore` multi-entry `libgcc` FDEs), `libgcc-no-unwind-info`,
  `nonscalar-asm-leaf` (`fuzz_asm_nonscalar_leaf`), `ehabi-cantunwind-sentinel`
  (linker `EXIDX_CANTUNWIND` entries on leaf assembly), and
  `non-async-epilogue-gap` (epilogue return sites without
  `-fasynchronous-unwind-tables`). Every fail-closed run still checks all
  recovered prefix frames against the shadow call stack.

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
