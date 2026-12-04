# Proposal

## Why

Production embedded firmware routinely compiles with GCC `-Os`, `-O2`, or `-O3` alongside `-ffunction-sections -fdata-sections -Wl,--gc-sections` to satisfy flash budgets and real-time deadlines. While `main` (`19a690c`) already decoupled RT-Thread/FreeRTOS saved-frame profiles from `-O0` C initializers, added VFP/RISC-V `t0`/Arm epilogue unwinding, and added runtime `vTaskSwitchContext` classification (`switch_runtime.py`), five concrete gaps remain before GDR can formally support `-Os`/`-O2`/`-O3` (with `-fno-lto -g3 -gdwarf-4 -funwind-tables`):

1. **CNB `fuzz-unwind` failure (`cnb-9t4-1k8vt3d3c`)**: In `armv7m-thumb2-Os-ehabi-only` and `armv7em-fpu-Os-ehabi-only`, GCC `-Os` schedules a scalar instruction (`lsls`) ahead of `push {r4}`; `core/backtrace/unwind.py` guards `ehabi-prologue-unexecuted` only at `lookup_pc == symbol.start` (offset `0`), so offset `+2` applies post-prologue `.save {r4}` prematurely, shifting `SP` by `+4` and triggering `ehabi-zero-return-address` on Frame 1, while `ci/fuzz/oracle.py` checks only `failing_pc` rather than Frame 0 propagation.
2. **RISC-V `vTaskSwitchContext` shared epilogue & symbol-size bounds**: `freertos/backtrace/riscv_scheduler_switch.py` discards the entire static CFG partition whenever `pre_pcs` and `post_pcs` share an optimized epilogue (unlike Arm `arm_switch_static.py`'s 3-way split), and `freertos/stack_frame_profile.py` / `rtthread/stack_frame_profile.py` prefer adjacent symbol boundaries over unique `symbol.size`, risking cross-function decode under `-ffunction-sections`.
3. **RTOS config probing & GDB bridge gaps under `--gc-sections` and `-Os`/`-O2`/`-O3`**: `rtthread/layout.py:detect_config()` probes 12 features exclusively via `rt_*_init`/`rt_cpu_index`/`rt_device_register` (discarded by `--gc-sections` in dynamic-only `rt_*_create` builds), `freertos/layout.py:detect_config()` probes `static_allocation` solely via `xTaskCreateStatic`, `core/gdb_bridge.py` does not filter `is_optimized_out`, lets unreadable `needs_frame` locals shadow kernel globals, and rejects GCC clone suffixes in `source_definition_at`, and FreeRTOS Channel 4 (`freertos/navigation.py`) mishandles array declarations (`QueueHandle_t q[4]`, `StaticQueue_t bufs[4]`).
4. **Zero closed-loop `-Os`/`-O2` QEMU integration coverage**: FreeRTOS QEMU fixtures compile only at `-Og` and RT-Thread QEMU fixtures only at `-O0`, leaving RTOS state collection, diagnostics (`rtt check`/`frt check`), saved task `PC`, and `switch_runtime.py` untested under `-Os`/`-O2`.
5. **HEAD documentation still recommends `-O0`/`-Og`**: `docs/dev/backtrace.md` and bilingual user guides need updated guidance formally opening `-Os`/`-O2`/`-O3` (`-fno-lto -g3 -gdwarf-4 -funwind-tables`) while documenting exact `-Os`/`-O2`/`-O3` degradation boundaries and retaining `-fno-lto`.

## What Changes

- **Stage 1 — Fix Arm EHABI pre-prologue detection and CNB `fuzz-unwind` defects**:
  - Extend `core/backtrace/unwind.py` so `ehabi-prologue-unexecuted` recognizes bounded straight-line pre-prologue instruction offsets (`lookup_pc > symbol.start` where every instruction in `[symbol.start, lookup_pc)` preserves `SP` and `LR` with no branch/call/store-to-stack), allowing per-PC CFI or `leaf` proof to recover caller state without `+4` SP corruption.
  - Update `ci/fuzz/oracle.py` so `ehabi-only-debug-frame-gap` accounts for Frame 0 EHABI pre-prologue propagation when `.debug_frame` is stripped, and promote deterministic unit regressions in `tests/unit/core/test_unwind_optimized_regressions.py` and `tests/unit/ci/test_fuzz_oracle.py`.
- **Stage 2 — Align FreeRTOS RISC-V `vTaskSwitchContext` 3-way CFG partition and symbol-size-first span guards**:
  - Update `freertos/backtrace/riscv_scheduler_switch.py` to keep `pre - post`, `post - pre`, and `shared = pre & post` sets (mirroring `freertos/backtrace/arm_switch_static.py`), routing only shared epilogue PCs to runtime classification rather than dropping the whole static partition.
  - Update `freertos/stack_frame_profile.py` (`_riscv_initial_stack`) and `rtthread/stack_frame_profile.py` (`_code_span`) to prefer a unique non-zero `symbol.size` over adjacent symbol `end_name` fallback so `-ffunction-sections` layout changes never decode intervening functions.
- **Stage 3 — Harden RTOS feature probing, Channel 4 array handling, and `core/gdb_bridge.py`**:
  - Update `rtthread/layout.py:detect_config()` so optional IPC, memheap, mempool, device, signal, and SMP probes survive `--gc-sections` in dynamic-only builds without false positives on disabled subsystems.
  - Update `freertos/layout.py:detect_config()` so `cfg.static_allocation` recognizes all static creation APIs and `ucStaticallyAllocated`.
  - Update `core/gdb_bridge.py` (`_read_symbol_value`, `lookup_symbol`, `source_definition_at`) to treat `is_optimized_out` as `None`, fall back from unreadable `needs_frame` locals to global/static symbols, and normalize GCC clone/local-static suffixes before `is_plain_identifier`.
  - Fix array declaration handling in `freertos/navigation.py` Channel 4 (`_DECLARATION_RE` / `_resolve_symbol_objects`) so `QueueHandle_t q[N]` never fabricates bogus objects from array addresses and `Static*_t bufs[N]` handles elements safely.
- **Stage 4 — Add lean `-Os`/`-O2` QEMU fixtures and closed-loop `opt` integration lanes**:
  - Extend `ci/fixture/freertos/build.sh` and `ci/fixture/rtthread/build.sh` with `-Os`/`-O2` variant support without altering existing `-O0`/`-Og` baseline lanes.
  - Register a 6-lane `opt` matrix group in `ci/testing/matrix.py` and `ci/testing/runner.py` (`freertos` `mps2-an385` `11.1.0` `full-os`, `freertos` `mps2-an505` `11.3.1` `fpu-os`, `freertos` `qemu-virt-rv32` `11.1.0` `base-os`, `rtthread` `mps2-an385` `4.0.5` `os`, `rtthread` `mps2-an505` `4.0.5` `fpu-os`, `rtthread` `rv32` `4.0.5` `o2`) asserting exact task/timer/IPC/heap tables, `rtt check`/`frt check`, non-`N/A` saved task `PC`, ordinary saved-task unwinding, and FreeRTOS `switch_runtime.py` behavior.
- **Stage 5 — Update HEAD documentation, pass full quality gates, and archive**:
  - Update `docs/dev/backtrace.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/{rtthread,freertos}.md`, `docs/dev/testing.md`, `docs/dev/decisions.md`, `docs/user/{en,zh}/guides/backtrace.md`, and `ci/fixture/*/README.md` to document verified `-Os`/`-O2`/`-O3` support (`-fno-lto -g3 -gdwarf-4 -funwind-tables`), exact degradation boundaries, and `-fno-lto` rationale.

## Scope and Coverage Matrices

### Scope and Non-Goals

- **In Scope**:
  - GCC `-Os`, `-O2`, and `-O3` builds with `-fno-lto -g3 -gdwarf-4 -funwind-tables` and `-ffunction-sections -fdata-sections -Wl,--gc-sections` (retaining unwind sections via linker `KEEP`).
  - RTOS state collection, consistency diagnostics, saved task `PC`, ordinary/cross-stack/scheduler-transition backtraces, and fixing the CNB `fuzz-unwind` `*-Os-ehabi-only` pre-prologue defect.
- **Non-Goals**:
  - **`-flto` support**: Deferred; `-flto` renames dozens of file-static kernel globals across `rtthread/` and `freertos/` to `.lto_priv.<N>`, drops `.debug_macro` (breaking Armv8-M config macros, RISC-V `portBYTE_ALIGNMENT=16`, and version probing), inlines `vPortDefineHeapRegions` (misclassifying `heap_5` as `heap_4`), and canonicalizes DWARF typedefs.
  - **RISC-V epilogue lookahead or full `-msave-restore` libgcc shared-FDE emulation**: Deferred; RISC-V `-O2`/`-Os`/`-Ofast` builds with `-g3 -gdwarf-4 -funwind-tables` already pass 100% of `fuzz-unwind` RV32/RV64 cells (`0` defects).

### Matrix 1: ISA × Execution-Context × RTOS (under `-Os`/`-O2`/`-O3` with `-fno-lto -g3 -gdwarf-4 -funwind-tables`)

| ISA | RTOS | Saved-frame profile & task `PC` (`stack_frame_profile.py` / `stackpc.py`) | Ordinary saved & live task backtrace | Unstarted task backtrace | IRQ / Trap cross-stack backtrace | Synchronous fault cross-stack backtrace | Scheduler-transition stop (`*_scheduler_switch.py` / `switch_runtime.py`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`) | RT-Thread | **Supported** | **Supported** | **Supported** | **Supported** | **Excluded (ISA architectural limit)** (Armv6-M lacks `CFSR`/`HFSR`/`MMFAR`/`BFAR`) | **Supported** (assembly switch routines) |
| Armv6-M (`microbit`) | FreeRTOS | **Supported** | **Supported** | **Supported** (`first-start` SVC; PendSV refused per boundary) | **Supported** | **Excluded (ISA architectural limit)** (Armv6-M lacks precise fault registers) | **Supported** (static 3-way partition + `switch_runtime.py` MSP linkage) |
| Armv7-M (`mps2-an385`) | RT-Thread | **Supported** | **Supported** (incl. EHABI pre-prologue fix) | **Supported** | **Supported** | **Supported** (assembly `HardFault_Handler` trampoline) | **Supported** |
| Armv7-M (`mps2-an385`) | FreeRTOS | **Supported** | **Supported** (incl. EHABI pre-prologue fix) | **Supported** (`first-start` SVC) | **Supported** | **Supported** | **Supported** (static 3-way partition + `switch_runtime.py`) |
| Armv7E-M (`mps2-an386`: `soft`/`softfp`/`fpu`) | RT-Thread | **Supported** | **Supported** (incl. VFP pop & EHABI pre-prologue fix) | **Supported** | **Supported** | **Supported** | **Supported** |
| Armv7E-M (`mps2-an386`: `soft`/`softfp`/`fpu`) | FreeRTOS | **Supported** | **Supported** (incl. VFP pop & EHABI pre-prologue fix) | **Supported** (`first-start` SVC) | **Supported** | **Supported** | **Supported** (static 3-way partition + `switch_runtime.py`) |
| Armv8-M Mainline (`mps2-an505`: integer/`fpu`) | RT-Thread | **Supported** | **Supported** | **Supported** | **Supported** | **Supported** (`DACCVIOL` **Excluded (Board/Fixture limit)** on AN505) | **Supported** |
| Armv8-M Mainline (`mps2-an505`: integer/`fpu`) | FreeRTOS | **Supported** (`PendSV_Handler` VFP stacking fallback for inlined `prvSetupFPU`) | **Supported** | **Supported** (`first-start` SVC) | **Supported** | **Supported** | **Supported** (static 3-way partition + `switch_runtime.py`) |
| Armv8-M Mainline SMP+MPU (`mps2-an521`) | FreeRTOS | **Supported** (selected core + MPU context SP decode) | **Supported** (selected core; other cores **Excluded (ISA architectural limit)** `smp-no-context`) | **Excluded (Board/Fixture limit)** (no SMP/MPU scheduler profile) | **Excluded (Board/Fixture limit)** | **Excluded (Board/Fixture limit)** | **Excluded (Board/Fixture limit)** |
| Armv8-M Baseline (`Cortex-M23`) | RT-Thread / FreeRTOS | **Excluded (ISA architectural limit)** (`unverified-port`) | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** |
| Armv7-A (`cortex-a9`) | RT-Thread | **Supported** | **Supported** (`4.0.x–4.1.1`; `3.1.x` unwind **Excluded (Board/Fixture limit)**) | **Supported** (`4.0.x–4.1.1`) | **Deferred** (refused per RT-Thread boundary) | **Deferred** (refused per RT-Thread boundary) | **Deferred** |
| Armv7-A | FreeRTOS | **Excluded (Board/Fixture limit)** (no FreeRTOS Armv7-A port/fixture) | **Excluded (Board/Fixture limit)** | **Excluded (Board/Fixture limit)** | **Excluded (Board/Fixture limit)** | **Excluded (Board/Fixture limit)** | **Excluded (Board/Fixture limit)** |
| RV32 (`rv32` / `qemu-virt-rv32`) | RT-Thread | **Supported** | **Supported** (31 GPR live seed) | **Supported** | **Supported** (E310 nested trap `>1` **Excluded (Board/Fixture limit)**) | **Excluded (ISA architectural limit)** (`exception-model-unverified`) | **Supported** |
| RV32 (`qemu-virt-rv32`) | FreeRTOS | **Supported** (symbol-size-first `_riscv_initial_stack`) | **Supported** (31 GPR live seed) | **Supported** | **Supported** | **Excluded (ISA architectural limit)** (`exception-frame-type-unproven`) | **Supported** (3-way CFG partition + `switch_runtime.py`; multi-task identical-EPC collision fails closed) |
| RV64 (`rv64` / `qemu-virt-rv64`) | RT-Thread | **Supported** | **Supported** | **Supported** | **Supported** | **Excluded (ISA architectural limit)** (`exception-model-unverified`) | **Supported** |
| RV64 (`qemu-virt-rv64`) | FreeRTOS | **Supported** (symbol-size-first `_riscv_initial_stack`) | **Supported** | **Supported** | **Supported** | **Excluded (ISA architectural limit)** (`exception-frame-type-unproven`) | **Supported** (3-way CFG partition + `switch_runtime.py`; multi-task identical-EPC collision fails closed) |

### Matrix 2: RTOS × Kernel-Version / Config-Toggle (under `-Os`/`-O2`/`-O3` + `--gc-sections` with `-fno-lto -g3 -gdwarf-4`)

| RTOS | Kernel version / config toggle | Tasks & Timers | IPC & Object Discovery | Heap & Heapmap | Diagnostics (`rtt check` / `frt check`) | Optimization / GC-sections contract |
| --- | --- | --- | --- | --- | --- | --- |
| RT-Thread | `3.1.0–3.1.5` (`small_mem`, optional soft timer, IPC) | **Supported** | **Supported** (dynamic-only `--gc-sections` resilient) | **Supported** | **Supported** | `rt_*_create` / guarded struct probes preserve dynamic-only IPC; `source_definition_at` strips GCC suffixes |
| RT-Thread | `4.0.0–4.0.5` (`small_mem`/`slab`/`memheap`, `RT_USING_MEMTRACE`, SMP, LWP, signals) | **Supported** | **Supported** | **Supported** | **Supported** | SMP/IPC probes survive `--gc-sections`; `used_mem`/`max_mem` retained without `-flto` |
| RT-Thread | `4.1.0–4.1.1` (`system_heap` handle: `rt_smem_t`/`rt_slab_t`/`rt_memheap`, `RT_USING_MEMTRACE`) | **Supported** | **Supported** | **Supported** | **Supported** | `lookup_symbol` avoids shadowing `system_heap`/`_heap` with optimized-out locals; typedefs intact without `-flto` |
| FreeRTOS | `10.3.0–10.5.x` (`base`, `full`, `trace-off`, `static-only`, `static-dynamic`, `registry-0`, `tick16`, `streams`, `pend-callback`) | **Supported** | **Supported** (Channels 2, 3, 5 full; Channel 4 array bug fixed + write-only static handle boundary documented) | **Supported** (`heap_1`..`heap_5`) | **Supported** | `static_allocation` survives `--gc-sections` without `xTaskCreateStatic`; `xIdleTaskHandle` elimination degrades `Type` cleanly |
| FreeRTOS | `11.0.0–11.3.x` (`base`, `full`, `heap-protector`, `heap-5-protector`, `fpu`/`softfp`, `smp`, `mpu`) | **Supported** (incl. CM33 FPU `PC` and MPU `Used`/`HighWater`) | **Supported** (Channels 1, 2, 3, 5 full; Channel 4 array fix + documented boundary) | **Supported** (`heap_5` protector linear walk degrades cleanly to `unavailable` if `configASSERT` is disabled) | **Supported** | `-g3` preserves `portBYTE_ALIGNMENT` and Armv8-M config macros without `-flto` |

## Capabilities

### New Capabilities

- `gcc-optimize-compat`: Verified GCC `-Os`/`-O2`/`-O3` (with `-fno-lto -g3 -gdwarf-4 -funwind-tables` and `-ffunction-sections -fdata-sections -Wl,--gc-sections`) compatibility covering Arm EHABI pre-prologue unwinding, RISC-V 3-way `vTaskSwitchContext` partitioning, symbol-size-first port spans, GC-sections-resilient RTOS probing, optimization-safe GDB symbol/Channel-4 resolution, and closed-loop `-Os`/`-O2` QEMU verification.

### Modified Capabilities

<!-- None: openspec/specs/ stays empty per openspec/config.yaml. -->

## Impact

- **Affected production modules**: `core/backtrace/unwind.py`, `core/gdb_bridge.py`, `freertos/backtrace/riscv_scheduler_switch.py`, `freertos/stack_frame_profile.py`, `freertos/layout.py`, `freertos/navigation.py`, `rtthread/stack_frame_profile.py`, `rtthread/layout.py`.
- **Affected fuzzing & CI tooling**: `ci/fuzz/oracle.py`, `ci/fixture/freertos/build.sh`, `ci/fixture/rtthread/build.sh`, `ci/testing/matrix.py`, `ci/testing/runner.py`.
- **Affected test suites**: `tests/unit/core/{test_unwind_optimized_regressions,test_gdb_bridge}.py`, `tests/unit/ci/test_fuzz_oracle.py`, `tests/unit/freertos/{test_riscv_scheduler_switch,test_layout,test_objects}.py`, `tests/unit/rtthread/{test_stack_frame_profile,test_layout}.py`, `tests/integration/`.
- **Affected HEAD documentation**: `docs/dev/{backtrace,boundary,testing,decisions}.md`, `docs/dev/boundaries/{rtthread,freertos}.md`, `docs/user/{en,zh}/guides/backtrace.md`, `ci/fixture/{freertos,rtthread}/README.md`.
- **Dependencies**: Zero changes to `pyproject.toml` runtime or dev dependencies.
