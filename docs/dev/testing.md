# Testing

## Aspect

GDR verifies its runtime across three complementary Python tiers:

- **Host-side suites (`tests/unit/`)**: fast unit tests, static architectural
  invariants, and `pyelftools`/`capstone` differential oracles with enforced
  branch coverage.
- **Closed-loop suites (`tests/integration/`)**: live QEMU/GDB and static-ELF
  tests against real firmware images that catch silent kernel-state decode
  drift when Python code raises no exception.
- **Differential unwind fuzzing (`ci/fuzz/`)**: offline `angr` seed synthesis
  and `AFL++` / `unicornafl` concrete execution feeding `core.backtrace.unwind`
  across `-O0`/`-Og`/`-O2`/`-Os`/`-Ofast`, `-fshrink-wrap`, `-msave-restore`,
  and `-flto` Arm and RISC-V builds; complements rather than replaces live
  QEMU/GDB acceptance suites (see [`ci/fuzz/README.md`](../../ci/fuzz/README.md)).

The VS Code extension has a separate Node 24 test suite under `vscode/test/`
covering pure panel/transport logic plus an optional QEMU/GDB live-session
check that consumes the same cached firmware; see
[`vscode/README.md`](../../vscode/README.md) for its workflow.

Hosted CI pipelines, CLI orchestration, shared cache, containers, and release
automation live in [`ci/README.md`](../../ci/README.md). Measured firmware build
facts, linker scripts, and board quirks live in the
[RT-Thread](../../ci/fixture/rtthread/README.md),
[FreeRTOS](../../ci/fixture/freertos/README.md), and
[bare `.eh_frame`](../../ci/fixture/bare/eh-frame/README.md) fixture READMEs.
Runtime architecture, backtrace mechanics, and verified support matrices live
in [`architecture.md`](architecture.md), [`backtrace.md`](backtrace.md), and
[`boundary.md`](boundary.md).

## Verification layering

```text
tests/
  unit/                host-only (no QEMU, no live GDB; pytest + branch coverage >= 85%)
    core/              core modules, decoders/unwinder, static invariants, differential oracles
    rtthread/          RT-Thread adapter, layouts, diagnostics, backtrace/scheduler profiles
    freertos/          FreeRTOS adapter, layouts, objects, heap, backtrace/scheduler profiles
    ci/                shared integration runner framework (ci/testing/) and host ci/fuzz/ tests
  support/             RTOS-neutral harnesses, session transport, independent profiles/oracles
  integration/         closed-loop suites against real firmware (driven via ci/test.py)
    conftest.py        session-scoped QEMU/GDB fixtures and lane collection filter
    test_panel_tables.py  shared JSON snapshot, typed-table, and navigation contract
    rtthread/          RT-Thread live QEMU suites (Armv7-A, Armv6-M..v8-M, RV32, RV64)
    freertos/          FreeRTOS live QEMU suites + file-only static ELF snapshot negatives
    bare/              RTOS-independent RV64 .eh_frame / .eh_frame_hdr CFI suite
```

### `tests/unit/` — Host-side coverage, invariants, and oracles

`uv run pytest tests/unit --cov` enforces branch coverage
across the runtime modules listed in `[tool.coverage.run]` of `pyproject.toml`
(hardware-independent `core/`, `rtthread/`, and `freertos/` modules, ELF and
instruction decoders, stack parsers, and `backtrace/` subpackages). Focused
unit tests and closed-loop QEMU suites verify the layout and navigation
modules (`core/layout.py`, `rtthread/navigation.py`, and
`freertos/navigation.py`), where correctness depends on live target types and
memory. Host coverage includes the GDB bridge and macro queries, source path
resolution, terminal output, argument parsing and completion, and printer registration.

Locate existing unit tests and place new cases by following four conventions:

- **Mirror production modules**: functional tests under `tests/unit/core/`,
  `tests/unit/rtthread/`, and `tests/unit/freertos/` follow `test_<module>.py`
  naming (with unwind, decoder, and scheduler-switch coverage split by
  subsystem, such as `core/test_unwind_*.py` and adapter
  `test_backtrace*.py` / `test_*scheduler_*.py` / `test_*trap_unwind.py`). Any
  change to pure parsing, formatting, layout assembly, diagnostics, or unwind
  policy belongs in the matching module test; synthetic mutations test
  rejection paths but do not substitute for live port acceptance.
- **Enforce architecture and hygiene invariants**: two static suites run on
  every unit invocation and own repository-wide rules:
  - `tests/unit/core/test_boundary.py` enforces zero RTOS identifiers or
    adapter imports in `core/`; keeps kernel symbol/type literals inside owning
    domain modules (`layout.py`, `navigation.py`, `diagnostics.py`,
    `objects.py`, `heap.py`); requires adapters to use `read_field` /
    `value_at` / bridge primitives rather than inline `read_path`, raw
    `gdb.lookup_type`, or raw DWARF `.sizeof` / `.fields()` access; and blocks
    third-party runtime dependencies or production imports of dev-only
    `pyelftools` / `capstone`.
  - `tests/unit/core/test_code_hygiene.py` enforces the file line ceiling on
    production modules, `N/A` cell sentinels (reserving `"unavailable: <reason>"`
    for verdicts), shared `TARGET_ACCESS_ERRORS` handling without bare
    `except Exception:` outside completion, and module-EOF layout hygiene (no
    trailing data models or non-dunder constants after functions).
- **Cross-check binary decoders against external oracles**:
  `tests/unit/core/test_oracle_*.py` (built on `oracle_support.py`)
  cross-checks bounded ELF/section, CFI, EHABI, DWARF-expression, and
  Thumb/A32/RISC-V decoders against dev-only `pyelftools` and `capstone`. Layer
  1 deterministic in-memory corpora always run in CI; Layer 2 cached firmware
  ELFs under `ci/.cache/fixtures` are scanned when the local cache exists. Add
  encoding or decoder parity regressions here whenever extending binary
  parsers.
- **Keep CI unit scope narrow**: `tests/unit/ci/test_ci_testing.py` tests
  the shared integration framework (`ci/testing/`), and
  `tests/unit/ci/test_fuzz_*.py` tests pure host `ci/fuzz/` logic without
  `angr` or `unicornafl`; do not add unit tests for standalone CI scripts under
  `ci/checks/`, `ci/scripts/`, or `ci/release/`.

### `tests/support/` — Harnesses and independent test oracles

Support code keeps process plumbing, launch configuration, and expected test
answers strictly separated so integration modules stay focused on behavioral
assertions:

- **Single session transport and reusable GDB plumbing**: `loader.py` is the
  only reader of `GDR_*` environment variables (`GDR_RTOS`, `GDR_VERSION`,
  `GDR_QEMU_TARGET`, `GDR_FIXTURE_VARIANT`, and GDB/QEMU overrides) and maps
  them to fixed paths under `ci/.cache/fixtures/<rtos>/`; pytest never builds
  or downloads artifacts. `gdb_process.py` owns persistent `pexpect` GDB
  lifecycle and output normalization shared by `qemu_harness.py`
  (`QemuSession`, `GdbSession`, `QemuProfile`) and `freertos_elf_harness.py`
  (`StaticElfSession` for file-only `snapshot` inspection).
- **Launch profiles vs independent expectation oracles**:
  `*_qemu_profiles.py` defines target machine, firmware flag, semihosting, and
  `gdr init` settings; `*_fixture_profiles.py` records expected kernel
  capabilities, object names, and layouts. Fixture profiles **never** import
  production `layout.py` so a layout regression cannot silently update expected
  answers. Shared CLI/backtrace oracle helpers (`detail_text.py`,
  `freertos_backtrace_oracles.py`) live here when reused across integration
  suites.

### `tests/integration/` — Closed-loop suite placement

`conftest.py` resolves the active `QemuProfile` via `loader.py`, manages
session-scoped `qemu` / `gdb` fixtures and per-test `gdb_session`, and isolates
`bare/eh-frame` collection via `pytest_ignore_collect`.

- **Cross-RTOS API contract**: place panel-facing `gdr api snapshot --json`
  invariants (typed columns, stack-usage monotonicity, waiter payloads,
  navigation metadata) in `test_panel_tables.py` so every live RTOS lane runs
  them.
- **Per-RTOS capabilities**: place live or snapshot checks under
  `tests/integration/rtthread/` or `tests/integration/freertos/` in the module
  matching the exercised capability (printers, convenience functions, commands,
  API, startup, backtrace, or RTOS-specific lanes such as SMP/snapshot/variants
  — see the suite tables under [Integration suites](#integration-suites)).
- **RTOS-independent unwind encodings**: place standalone DWARF CFI encoding
  and `.eh_frame_hdr` checks in `tests/integration/bare/test_eh_frame.py`.

### `ci/fuzz/` — Differential unwind fuzzing

The differential fuzzing tier exercises `core.backtrace.unwind.unwind_chain`,
DWARF CFI, Arm EHABI (including VFP `d8-d15` pops and merged `.ARM.exidx`
entries), leaf-return proofs, and gap-only frame-pointer fallback directly over
optimized Arm (`armv6m-thumb1`, `armv7m-thumb2`, `armv7em-fpu`,
`armv8m-mainline`, `armv7a-a32`) and RISC-V (`rv32-ilp32`, `rv64-lp64`) ELF
builds without launching GDB or QEMU. It complements rather than replaces
`tests/integration/` live QEMU/GDB suites for RTOS kernel layouts, saved-context
profiles, IRQ/fault cross-stack transitions, and scheduler windows.

```bash
uv run --group fuzz-smoke python ci/fuzz/run.py --mode smoke --no-angr
python3 ci/test.py container run --profile fuzz -- --mode smoke
```

Corpus compilation flags, `angr` seed synthesis budgets, differential oracle
buckets, and minimized regression promotion to `tests/unit/core/` live in
[`ci/fuzz/README.md`](../../ci/fuzz/README.md).

## Closed-loop verification flow

The [shared integration CLI](../../ci/README.md) owns cache initialization, source
preparation, firmware manifests, tool preflight, and pytest invocation. Live
suites reuse one persistent `pexpect`-driven GDB session instead of spawning a
batch GDB process per test:

```text
python3 ci/test.py (cache, sources, manifest, firmware build, tool preflight)
  -> env transport (GDR_RTOS, GDR_VERSION, GDR_QEMU_TARGET, GDR_FIXTURE_VARIANT)
  -> tests/integration/conftest.py + tests/support/loader.py
       |-> live lane: QemuSession (dynamic -gdb tcp::<port>, wait ready marker)
       |     -> GdbSession (pexpect, source gdr.py once) -> pytest modules
       |-> snapshot lane: StaticElfSession (GDB file only, no QEMU) -> test_snapshot.py
       |-> bare lane: QemuSession + GdbSession -> bare/test_eh_frame.py
```

Every live RTOS lane exercises the same four contracts so silent decode drift
fails even when Python helpers raise no exception:

- **Pretty-printers** register once and fold kernel structs into one-line
  summaries (`p task_name`).
- **Convenience functions** (`$gdr_task`, `$gdr_tasks`, `$gdr_object`) return
  non-null target-native `gdb.Value` objects with expected struct fields.
- **Aggregate commands** (`rtt ...` / `frt ...`) render complete tables,
  singular `Key: Value` details, heap reports, consistency checks, and
  stop-time watches.
- **Machine-readable API** (`gdr api <subcommand>`, `$gdr_json`, `$gdr_json_chunk`,
  `$gdr_dump`) round-trips valid JSON responses, reassembles chunked frames,
  and preserves typed cell values and source/address navigation metadata
  (`tests/integration/test_panel_tables.py`).

### QEMU target profiles

On RISC-V lanes, QEMU boots the raw `.bin` image via `-bios` while GDB loads
the companion DWARF `.elf`.

| Target | RTOS | QEMU startup | GDB symbols | Pointer / ABI |
| --- | --- | --- | --- | --- |
| `cortex-a9` | RT-Thread | `qemu-system-arm -M vexpress-a9 -kernel rtthread.elf` | `rtthread.elf` | 32-bit ARM |
| `rv64` | RT-Thread | `qemu-system-riscv64 -M virt -cpu rv64 -m 256M -bios rtthread.bin` | `rtthread.elf` | 64-bit RISC-V (`riscv:rv64`) |
| `mps2-an385` | RT-Thread | `qemu-system-arm -M mps2-an385 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv7-M (Cortex-M3) |
| `microbit` | RT-Thread | `qemu-system-arm -M microbit -global nrf51-soc.sram-size=262144 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv6-M (Cortex-M0) |
| `mps2-an505` | RT-Thread | `qemu-system-arm -M mps2-an505 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv8-M Mainline (single Cortex-M33; default/`fpu`) |
| `mps2-an386` | RT-Thread | `qemu-system-arm -M mps2-an386 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv7E-M (single Cortex-M4; `soft`/`softfp`/`fpu`) |
| `rv32` | RT-Thread | `qemu-system-riscv32 -M virt -cpu rv32 -m 256M -bios rtthread.bin` | `rtthread.elf` | 32-bit RISC-V (`riscv:rv32`) |
| `mps2-an385` | FreeRTOS | `qemu-system-arm -M mps2-an385 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv7-M (Cortex-M3) |
| `mps2-an386` | FreeRTOS | `qemu-system-arm -M mps2-an386 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv7E-M (single Cortex-M4; `soft`/`softfp`/`fpu`) |
| `mps2-an505` | FreeRTOS | `qemu-system-arm -M mps2-an505 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv8-M Mainline (single Cortex-M33; `full`/`fpu`) |
| `mps2-an521` | FreeRTOS | `qemu-system-arm -M mps2-an521 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv8-M Mainline (dual Cortex-M33, SSE-200) |
| `microbit` | FreeRTOS | `qemu-system-arm -M microbit -global nrf51-soc.sram-size=262144 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv6-M (Cortex-M0, Thumb-1) |
| `qemu-virt-rv32` | FreeRTOS | `qemu-system-riscv32 -M virt -cpu rv32 -m 256M -bios freertos.bin -semihosting-config enable=on` | `freertos.elf` | 32-bit RISC-V (`riscv:rv32`) |
| `qemu-virt-rv64` | FreeRTOS | `qemu-system-riscv64 -M virt -cpu rv64 -m 256M -bios freertos.bin -semihosting-config enable=on` | `freertos.elf` | 64-bit RISC-V (`riscv:rv64`) |

## Integration suites

### RT-Thread (`tests/integration/rtthread/`)

RT-Thread fixtures apply platform- and version-scoped patch series
(`ci/fixture/rtthread/patches/<target>/<version>/`) to upstream RT-Thread BSPs
and cache `ci/.cache/fixtures/rtthread/<target>/<version>[/<variant>]/rtthread.elf`
(plus `rtthread.bin` on RISC-V). Build inputs and board details live in the
[RT-Thread fixture guide](../../ci/fixture/rtthread/README.md).

- **`cortex-a9` (`3.1.0–3.1.5`, `4.0.0–4.1.1`)**: Runs the full integration
  suite across representative releases (`3.1.0`, `3.1.3`, `3.1.5`, `4.0.0`,
  `4.0.5`, `4.1.1`) to pin the pre-`Null` `rt_object_class_type` enum
  (`<= 3.1.2`), the `3.1.3` enum shift, the `3.1.4` addition of
  `rt_messagequeue.suspend_sender_thread` (dropped in `4.0.0–4.0.1` and
  restored in `4.0.2`), and the `4.0.x` to `4.1.x` layout transitions. The
  default matrix compiles `3.1.1`, `3.1.2`, and `3.1.4` only; explicit CLI runs
  execute them. Cortex-A9 patches set `RT_NAME_MAX` to 16 so canonical fixture
  names match the RV64 BSPs.
- **`rv64` (`4.0.4`, `4.0.5`, `4.1.0`, `4.1.1`)**: Verifies 64-bit pointer
  alignment, 64-bit switch-frame `PC` recovery, and BSP path transitions
  (`bsp/qemu-riscv-virt64` through `4.1.0`, `bsp/qemu-virt64-riscv` in
  `4.1.1`). Upstream has no QEMU RV64 BSP for `3.1.x`.
- **Arm Cortex-M and RV32 ports (`4.0.5`)**: `microbit` (Armv6-M),
  `mps2-an385` (Armv7-M), `mps2-an386` (`soft`/`softfp`/`fpu` Armv7E-M),
  `mps2-an505` (default and `fpu` single-core Armv8-M Mainline), and `rv32`
  run the shared suite plus compiled-port/saved-frame, initial entry/exit,
  IRQ/SysTick, fault, and scheduler-transition checks.

Each fixture spawns healthy and blocked worker threads (`worker1`..`worker11`,
`locker`) contended on canonical IPC objects (`test_sem`/`wait_sem`,
`test_mutex`/`wait_mutex`, `test_event`/`wait_event`,
`test_mailbox`/`wait_mb_recv`/`wait_mb_send`,
`test_msgqueue`/`wait_mq_recv`/`wait_mq_send`, `test_mempool`/`wait_mp`,
`test_timer`).

#### RT-Thread suite organization and capability coverage

| Test module | Verified capabilities |
| --- | --- |
| `test_printers.py` | One-line pretty-printer folds for `rt_thread`, `rt_semaphore`, `rt_mutex`, `rt_event`, `rt_mailbox`, `rt_messagequeue`, `rt_mempool`, and `rt_timer`; symbolic `ThreadState` names and timer/IPC flag decoding. |
| `test_functions.py` | `$gdr_task`, `$gdr_tasks`, and `$gdr_object` returning native `gdb.Value` structs by name or address; version-aware `suspend_sender_thread` field presence on message queues. |
| `test_commands.py` | Every `rtt` list and detail command (`threads`/`thread`, `semaphores`, `mutexes`, `events`, `mailboxes`, `msgqueues`, `mempools`, `timers`, `objects`, `system`, `heap`, `heap dump`, `check`, `watch`/`unwatch`), waiter chains (`count@names`), mailbox slot addresses, timer `Src` discovery channels (`registry+active`), and proven saved-frame `PC`. |
| `test_api.py` | `$gdr_json`, `$gdr_json_chunk`, `$gdr_dump`, `gdr api <subcommand>`, `gdr probe` evidence, and `gdr reset` / `--force` / `--allow-unverified` session lifecycle. |
| `test_startup.py` | Separate paused-at-reset QEMU session verifying that snapshots taken before kernel initialization safely stop on `NULL` timer-list heads instead of fabricating wrapped object addresses, and recover once the scheduler starts. |
| `test_backtrace.py` | Saved/current chains (including `soft`/`softfp`/`fpu` ABI coverage on AN386 and `worker_fpu` FPU frames on AN386/AN505), unstarted roots, exit completeness, external IRQ & SysTick cross-stack unwinding, real Arm M-profile and RISC-V (`rv32`/`rv64`) scheduler/trap transition stages (`rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry` prologue/epilogue switches, `rt_hw_context_switch_exit`/`spurious_interrupt`, and E310 `nested-trap-epc-unproven`), deterministic `synchronous-fault` hook frames, `NMI`/`DebugMonitor` refusals, bounded output, structured refusals, and unchanged target state. |
| `test_fixtures.py` | Consolidated port/fixture oracles: Armv6-M/Armv7-M instructions, DWARF offsets, raw frames and bounded MSP/heap/vector evidence; Armv8-M Mainline 80-byte DWARF/Secure header/raw-seed exit checks; RV32 128-byte DWARF/raw-seed exit checks; and `microbit` PendSV `0xFFFFFFFD` return, TIMER2 tick registers, IRQ10 vector and unused SysTick vector. |

### FreeRTOS (`tests/integration/freertos/`)

FreeRTOS fixtures compile directly from `FreeRTOS-Kernel` git tags via
`ci/fixture/freertos/build.sh`, combining shared application code
(`ci/fixture/freertos/profiles/main.c`), board startup
(`profiles/board/<target>/`), and per-variant headers
(`profiles/config/<variant>/FreeRTOSConfig.h`) into
`ci/.cache/fixtures/freertos/<target>/<version>/<variant>/freertos.elf`. Build
details live in the [FreeRTOS fixture guide](../../ci/fixture/freertos/README.md).
Verification spans three execution arms:

1. **Config-variant and version matrix on Armv7-M (`mps2-an385`)**:
   - **14 config variants at `10.3.1`**: `base` (default backward-compatible
     `pvContainer`, `heap_4`, trace on, no `pxEndOfStack`), `full`
     (`pxEndOfStack`, runtime stats, queue sets, plus gated IRQ/scheduler/fault
     fixtures), `static-only` (no heap), `static-dynamic`, `trace-off` (no
     `ucQueueType`, no stack prefill), `heap-1`, `heap-2`, `heap-3` (libc
     wrapper), `heap-5`, `heap-protector`, `registry-0`, `pend-callback`
     (`xTimerPendFunctionCall` queued on daemon), `streams`
     (stream/message/batching ring wrap and deleted-buffer state), and
     `tick16` (16-bit `TickType_t`).
   - **Version sweep (`10.4.6`, `10.5.1`, `11.1.0`)**: Exercises task
     notification arrays (`>= 10.4`), `configUSE_MINI_LIST_ITEM`,
     `heap-protector` and `heap-5-protector` canary decoding (`>= 11.0`), and
     stream-buffer `uxNotificationIndex` (`>= 11.1`).
2. **Architecture, SMP, and MPU lanes**:
   - **Armv6-M (`microbit` / `11.1.0` / `full`)**: `ARM_CM0` Thumb-1 context
     frame, EHABI/CFI selection, IRQ/SysTick handler unwinding,
     `fault-frame-imprecise` refusal, and Armv6-M scheduler transitions.
   - **Armv7E-M (`mps2-an386` / `11.3.1` / `fpu`, `softfp`, `soft`)**:
     `ARM_CM4F` (`fpu`, `softfp`) and `ARM_CM3` (`soft`) on Cortex-M4;
     `aapcs32` integer and `aapcs32`/`aapcs32-vfp` extended FPU task/handler
     frames (`0xFFFFFFE1/E9/ED`), synchronous faults, SysTick, and CM3/CM4F
     scheduler stages.
   - **Single-core Armv8-M Mainline (`mps2-an505` / `11.3.1` / `full`, `fpu`)**:
     `ARM_CM33_NTZ/non_secure` in single-Secure-state QEMU execution; integer
     and FPU (`aapcs32-vfp`) saved frames (`0xFFFFFFFD`/`ED`), external IRQ
     `19`/`20`, `FPCA` lazy stacking, SysTick, synchronous faults, and CM33
     basic/FPU scheduler transitions.
   - **Dual-core SMP & MPU (`mps2-an521` / `11.3.1` / `smp`, `mpu`)**: Dual
     Cortex-M33 on SSE-200 (`cpu1_start.c` wakes CPU1 via `INITSVTOR1` then
     `CPUWAIT`) verifying `pxCurrentTCBs[]`, `CPU`, and `Affinity` without
     `target extended-remote`; MPU wrappers v2 verifying `xKernelObjectPool`
     discovery and external-index-to-handle translation.
   - **RISC-V (`qemu-virt-rv32` `10.3.1`/`10.4.6`/`11.1.0`/`11.3.1` `base`,
     `qemu-virt-rv64` `10.4.6`/`11.1.0`/`11.3.1` `rv64`)**: `rv32imac_zicsr`
     (`ilp32`) and `rv64imac_zicsr` (`lp64`, 64-bit ticks and heap bitmasks);
     saved/live CFI unwinding across `10.3.x–11.3.1` trap layouts, M-mode IRQ
     traps, synchronous `ecall` yield, `xPortStartFirstTask` first-start
     stages, `vTaskSwitchContext` before/after TCB writeback,
     `processed_source` restore stages, and fail-closed non-`ecall` sync faults.
3. **File-only static snapshot for corruption negatives
   (`mps2-an521/11.1.0/snapshot`)**:
   - Loaded via `StaticElfSession` (`tests/support/freertos_elf_harness.py`)
     using GDB `file` only (no QEMU). Pre-initialized `.data` structures in
     `freertos.elf` and `snapshot_heap.elf` falsify diagnostic checks that a
     healthy running kernel cannot produce: corrupt scheduler lists,
     `ListIntegrityBytes` failures, a timer on the overflow list, heap
     free-list/linear/counter mismatches, and a free-list block carrying the
     allocated MSB.

#### FreeRTOS suite organization and capability coverage

| Test module | Verified capabilities |
| --- | --- |
| `test_boot.py` & `test_variants.py` | Retained DWARF struct visibility (`tskTaskControlBlock`, `QueueDefinition`, `tmrTimerControl`), target pointer width, and live `detect_config()` parity against every field of `FreeRtosTestProfile`. |
| `test_printers.py` & `test_functions.py` | Typedef-spelled `Task` / `List` / `Queue` folds; `$gdr_task`, `$gdr_tasks`, and `$gdr_object` resolution across all six discovery channels. |
| `test_commands.py` & `test_api.py` | Full `frt` command tree and JSON API parity across variants: task watermark/runtime/notification details, queue FIFO `Item[0]` addresses and `Set` column, `?` inferred-kind markers on `trace-off`, recursive mutexes (`Held`/`Owner`/`Recursive`), timer daemon command queue (`pend-callback`), event-group waiter conditions (including stack-handle-only `gdr_waiter_only_eg_task` found exclusively via the waiter channel), stream/message/batching buffers, and `heap_1..5` + canary cross-checks. |
| `test_smp.py` | Dual-core `pxCurrentTCBs[0..1]` running-task resolution, `CPU` placement, core-affinity masks (`gdr_bound`), and preemption-disable state (`gdr_preempt`). |
| `test_snapshot.py` | File-only negative testing for `frt check` and inline `Check[...]` failure/mismatch/corrupt verdicts on `freertos.elf` and `snapshot_heap.elf`. |
| `test_startup.py` | Pre-task-creation vs post-scheduler-startup command output on `mps2-an385/full`. |
| `test_backtrace.py` | Saved-context and live chains across all ports, proven exit completeness versus partial RISC-V first-task chains, external IRQ & SysTick cross-stack unwinding (including extended FPU frames on `mps2-an386`), real M-profile PendSV/SVC and RISC-V `xPortStartFirstTask`/`ecall`/trap-prologue/`vTaskSwitchContext`/`processed_source` transition stages with raw oracles, deterministic synchronous faults (`synchronous-fault` on M3/M4/M33, `fault-frame-imprecise` on M0, `exception-frame-type-unproven` on non-`ecall` RISC-V), bounded depth, explicit refusals, and unchanged halted target state. |

### Isolated `.eh_frame` variant

`tests/integration/bare/test_eh_frame.py` runs against the
`bare/qemu-virt-rv64/none/eh-frame` cell. Its GNU-assembled RV64 images carry
`.eh_frame` (plus companion `PT_GNU_EH_FRAME`/`.eh_frame_hdr` and
encoded-pointer fixtures), no `.debug_frame` or EHABI, and frame-pointer
fallback disabled. Fourteen tests verify:

- An ordered four-frame chain with an extended offset and virtual return column
  128.
- A signal-CIE exact boundary PC (not a hardware interrupt or cross-stack
  unwind proof).
- All three CFI expression rules (`DW_CFA_def_cfa_expression`,
  `DW_CFA_expression`, `DW_CFA_val_expression`) and rejection of a forbidden
  expression without fallback.
- Missing/truncated metadata or unavailable pointer bases; undefined return
  columns remain partial endpoints.
- On-demand `PT_GNU_EH_FRAME`/`.eh_frame_hdr` binary search (and safe fallback
  when the index is damaged while still rejecting truncated `.eh_frame`).
- Live resolution and rejection of `DW_EH_PE_textrel`, `DW_EH_PE_datarel`,
  `DW_EH_PE_funcrel`, and `DW_EH_PE_indirect` against QEMU RAM.

The fixture is RTOS-independent because it exercises the shared `core` CFI
decoder for both adapters. Regular RISC-V lanes (`qemu-virt-rv32/base`,
`qemu-virt-rv64/rv64`) carry compiler-generated `.eh_frame` (`-funwind-tables`
plus linker `KEEP`); this isolated fixture covers adversarial encodings normal
compiler output does not emit. Build details live in the
[`.eh_frame` fixture README](../../ci/fixture/bare/eh-frame/README.md); lane
extension rules live in [`ci/README.md`](../../ci/README.md#layering-and-new-lanes).

## Unwind acceptance contracts

### Exception unwind acceptance

Architecture and RTOS-port acceptance are separate requirements. Passing one
does not establish the other; synthetic frames and offline ELF mutations test
rejection behavior, not live port support.

| Layer | Acceptance requirements | Evidence |
| --- | --- | --- |
| Architecture | ISA-specific EXC_RETURN/IPSR widths and exception tables; shared eight-word frame register layout; Armv6-M mandatory 8-byte entry alignment versus Armv7-M `CCR.STKALIGN`; exact stacked PC, padding, bounds and independent budgets. | `core/backtrace/unwind_arm.py`, `tests/unit/core/test_unwind_armv6m.py`, `test_unwind_armv7m.py`, and shared driver tests. |
| RTOS port | Proven task ownership and stack spans, target-specific capacity/vector evidence, ISA hook selection and fail-before-unwind refusals; actual IRQ, nested handler and handler C-call chains; raw frame oracles and unchanged target state. | `tests/unit/freertos/test_backtrace_armv6m.py`, `test_backtrace_gdb.py`, and `tests/integration/freertos/test_backtrace.py`. |

Live IRQ tests select `freertos/microbit/11.1.0/full`, `mps2-an385/full`,
`mps2-an386/11.3.1/{fpu,softfp,soft}`, or `mps2-an505/11.3.1/{full,fpu}`
(gated by `gdr_irq_gate`). Their oracle reads GDB MSP/PSP, xPSR, CONTROL, raw
hardware frames, task bounds, and linker symbols independently of GDR's
transition result. Register, task/IRQ-stack hashes, current TCB, and tick
snapshots must remain unchanged across a query. Both Armv6-M and Armv7-M lanes
exercise single IRQs, nesting, ordinary handler calls, four-byte alignment
padding, vector-entry proof, missing MSP bounds, and separate exception budgets.

Armv6-M port tests require Cortex-M0 CPUID (`0x410CC200`), fixed-zero vectors,
and explicit linker capacity; the live read oracle rejects ICTR, VTOR, and CCR
accesses. Missing/conflicting CPUID, vector, or capacity facts and missing
scheduler ownership fail closed. Reserved IPSR values, faults, and scheduler
exceptions retain separate refusal reasons. Armv7-M capacity tests check ICTR
upper bound 47 and reject malformed/unreadable ICTR or out-of-capacity
live/restored exception numbers. Only exception numbers 24/25 have live
vector/handler coverage; capacity acceptance of 47 is not a live handler proof.
Other ports and extended frames require their own fixtures. Build facts live in
the [microbit](../../ci/fixture/freertos/README.md#microbit-armv6-m) and
[AN385](../../ci/fixture/freertos/README.md#mps2-an385-armv7-m) fixture guides.

```bash
uv run pytest tests/unit/core/test_unwind_armv6m.py tests/unit/core/test_unwind_armv7m.py tests/unit/freertos/test_backtrace_armv6m.py tests/unit/freertos/test_backtrace_gdb.py
python3 ci/test.py run freertos microbit 11.1.0 full -- tests/integration/freertos/test_backtrace.py
python3 ci/test.py run freertos mps2-an385 11.1.0 full -- tests/integration/freertos/test_backtrace.py
```

### Scheduler unwind acceptance

Scheduler transition tests span Arm M-profile (`freertos/mps2-an385/full`,
`freertos/microbit/11.1.0/full`, `freertos/mps2-an386/11.3.1/{fpu,softfp,soft}`,
`freertos/mps2-an505/11.3.1/{full,fpu}`, `rtthread/{microbit,mps2-an385,mps2-an386,mps2-an505}/4.0.5`)
and RISC-V (`freertos/qemu-virt-rv32/{10.3.1,10.4.6,11.1.0,11.3.1}/base`,
`freertos/qemu-virt-rv64/{10.4.6,11.1.0,11.3.1}/rv64`, `rtthread/rv32/4.0.5`,
`rtthread/rv64/4.0.5`). Tests check compiled instruction bytes, raw TCBs, saved
core registers, hardware frames, PSP/MSP, and xPSR independently of GDR's stage
decision.

Breakpoints observe SysTick before PendSV, the current-TCB store before/after
execution, restored registers before PSP writeback, real timer preemption
before scheduling, and the first SVC / `xPortStartFirstTask` /
`rt_hw_context_switch_to` paths. Refusal tests cover unmatched profiles and
unproven stops. Unit/synthetic mutations and offline ELF perturbations test
rejection but do not establish additional live support. Build facts live in the
[FreeRTOS](../../ci/fixture/freertos/README.md#mps2-an385-armv7-m) and
[RT-Thread](../../ci/fixture/rtthread/README.md) fixture guides; supported stages
and exclusions live in [boundaries](boundary.md#task-backtraces)
([FreeRTOS](boundaries/freertos.md#freertos-backtrace-matrix),
[RT-Thread](boundaries/rtthread.md#rt-thread-backtrace-matrix)).

## Strategy comparison: RT-Thread vs FreeRTOS

Hosted CI execution, platform splits, and pipeline triggers live in
[`ci/README.md`](../../ci/README.md#hosted-ci-pipelines).

| Dimension | RT-Thread (`ci/fixture/rtthread/`) | FreeRTOS (`ci/fixture/freertos/`) |
| --- | --- | --- |
| **Firmware source** | Upstream RT-Thread repo + per-BSP/version patch sets | Upstream `FreeRTOS-Kernel` tags + shared `profiles/main.c`, `board/`, `config/<variant>/` |
| **Primary matrix axis** | Kernel release history (`3.1.0–3.1.5`, `4.0.0–4.1.1`) across 32-bit ARM and 32/64-bit RISC-V | Compile-time `FreeRTOSConfig.h` feature matrix (22 variants) + kernel version sweep (`10.3.1–11.3.1`) |
| **QEMU targets** | `cortex-a9` (`vexpress-a9`), `rv32`, `rv64` (`virt`), `microbit`, `mps2-an385`, `mps2-an386`, `mps2-an505` | `microbit` (Armv6-M), `mps2-an385` (Armv7-M), `mps2-an386` (Armv7E-M `soft`/`softfp`/`fpu`), `mps2-an505` (Armv8-M Mainline single-core), `mps2-an521` (Armv8-M Mainline SMP / MPU), `qemu-virt-rv32`, `qemu-virt-rv64` |
| **Negative / corruption testing** | Unit tests + reset-vector `NULL`-head startup session (`test_startup.py`) | Dedicated file-only static ELF pair (`test_snapshot.py`: `freertos.elf` + `snapshot_heap.elf`) |
| **Expectation oracle** | `tests/support/rtthread_fixture_profiles.py` | `tests/support/freertos_fixture_profiles.py` |
