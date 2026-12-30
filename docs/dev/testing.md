# Testing

## Aspect

GDR verifies its runtime across three complementary Python tiers:

- **Host-side suites (`tests/unit/`)**: fast unit tests, static architectural
  invariants, and `pyelftools`/`capstone` differential oracles with enforced
  branch coverage.
- **Closed-loop suites (`tests/integration/`)**: live QEMU/GDB and static-ELF
  tests against real firmware images that catch silent kernel-state decode
  drift when Python code raises no exception.
- **Unwind and fixture verification (`tests/fuzz/`)**: differential unwinding of
  optimized Arm and RISC-V builds, initial-stack verification, and
  scheduler-switch invariants. See
  [Unwind fuzzing and fixture verification](#testsfuzz--unwind-fuzzing-and-fixture-verification).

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
Runtime architecture, adapter contracts, and backtrace verification matrices
live in [`architecture.md`](architecture.md),
[`rtos-adapter.md`](rtos-adapter.md), and [`backtrace.md`](backtrace.md).

## Verification layering

```text
tests/
  coverage_mutation_tiers.json  authoritative src/ Tier 1 & Tier 2 test/pragma manifest
  unit/                host-only (no QEMU, no live GDB; two-tier branch coverage & Tier 1 mutation gate)
    core/              core modules, decoders/unwinder, static invariants, differential oracles
    rtthread/          RT-Thread adapter, layouts, diagnostics, backtrace/scheduler profiles
    freertos/          FreeRTOS adapter, layouts, objects, heap, backtrace/scheduler profiles
    ci/                unified runner (ci/testing/), coverage/mutation gates, boundary & CI alignment checks
    fuzz/              host unit tests for tests/fuzz/ differential and Unicorn harnesses
  support/             RTOS-neutral harnesses, session transport, independent profiles/oracles
  fuzz/                Unicorn differential unwind fuzzing, init-slice, and switch-step suites
  integration/         closed-loop suites against real firmware (driven via ci/test.py)
    conftest.py        session-scoped QEMU/GDB fixtures and lane collection filter
    test_panel_tables.py  shared JSON snapshot, typed-table, and navigation contract
    rtthread/          RT-Thread live QEMU suites (Armv7-A, Armv6-M..v8-M, RV32, RV64)
    freertos/          FreeRTOS live QEMU suites + file-only static ELF snapshot negatives
    bare/              RTOS-independent RV64 .eh_frame / .eh_frame_hdr CFI suite
```

### `tests/unit/` — Host-side coverage, mutation, invariants, and oracles

`python3 ci/test.py validate --scope unit` (or
`uv run pytest tests/unit --cov --cov-report=term-missing --cov-report=json:/tmp/coverage.json`)
measures statement and branch coverage across all non-`__init__.py` production
modules under `src/`, and `ci/checks/coverage_gate.py` enforces two per-module
tiers declared in `tests/coverage_mutation_tiers.json` with zero cached
fixtures:

- **Tier 1 (pure logic)**: `100%` statement and `100%` pure-branch coverage,
  zero `# pragma: no cover` markers, and `>= 95%` `mutmut` mutation kill rate
  verified via `python3 ci/test.py mutation` (`--module <path>`,
  `--changed --base <ref|auto>`, or `--all`). Mutation runs execute in an
  isolated temporary directory against each module's mapped functional unit
  tests so `mutants/` artifacts never enter the repository tree and static
  AST/hygiene suites never run against mutated copies.
- **Tier 2 (GDB glue, commands, navigation, and presentation)**: `>= 95%`
  statement and `>= 95%` pure-branch coverage; every `# pragma: no cover` line
  must carry a `-- <reason>` suffix and stay within the manifest's per-file
  ceiling. Focused unit tests and closed-loop QEMU suites verify live target
  traversal where correctness depends on target DWARF types and memory.

`ci/checks/coverage_gate.py` rejects any unclassified production module under
`src/` or stale manifest entry so new runtime modules cannot bypass coverage
accounting. This design enforces independent per-module statement and
pure-branch floors rather than a single aggregate `fail_under` percentage,
preventing high-coverage files from masking missed branches in parsers or
unwinders. Using an explicit manifest instead of AST `import gdb`
auto-classification prevents silent tier drift during refactors and keeps
help-prose and command-wiring modules out of mutation testing. Auditing
reason-annotated `# pragma: no cover` markers against per-file ceilings
prevents suppressing hard-to-reach branches instead of adding behavioral tests
or removing dead code. Isolating `mutmut` inside `[dependency-groups].mutation`
and a temporary scratch workspace keeps runtime and default dev dependencies
free of mutation tooling, avoids `mutants/` collisions with static hygiene
checks, counts timeouts and suspicious outcomes as non-killed, and reserves a
bounded 5% margin for mathematically equivalent mutants. See
[`architecture.md`](architecture.md) for per-module runtime responsibilities
and [`ci/README.md`](../../ci/README.md) for hosted CI wiring.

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
    adapter imports in `src/core/`; keeps kernel symbol and type literals inside
    their owning adapter domain modules; requires adapters to use core bridge
    primitives rather than inline `read_path`, raw `gdb.lookup_type`, or raw
    DWARF `.sizeof` / `.fields()` access; and blocks third-party runtime
    dependencies or production imports of dev-only `pyelftools`, `capstone`, or
    `mutmut`.
  - `tests/unit/core/test_code_hygiene.py` enforces the file line ceiling on
    production modules, `N/A` cell sentinels (reserving `"unavailable: <reason>"`
    for verdicts), shared `TARGET_ACCESS_ERRORS` handling without bare
    `except Exception:` outside completion, and module-EOF layout hygiene (no
    trailing data models or non-dunder constants after functions).
- **Cross-check binary decoders against external oracles**:
  `tests/unit/core/test_oracle_*.py` (built on `oracle_support.py`)
  cross-checks bounded ELF/section, CFI, EHABI, DWARF-expression, and
  Thumb/A32/RISC-V decoders against dev-only `pyelftools` and `capstone`.
  CI always runs deterministic in-memory corpora and scans firmware ELFs
  under `ci/.cache/fixtures` when the cache exists. Add encoding or decoder
  parity regressions here whenever extending binary parsers.
- **Keep CI and fuzz unit scope clean**: `tests/unit/ci/` tests the unified
  runner (`ci/testing/`), coverage/mutation gates, `ci/` vs `tests/` runtime
  decoupling (`test_ci_boundary.py`), and `.cnb.yml` / GitHub Actions alignment
  (`test_ci_pipeline_alignment.py`). `tests/unit/fuzz/` exercises host
  `tests/fuzz/` logic in the default dev environment; tests that execute an
  initializer or switch in Unicorn use the optional `fuzz-smoke` group.

### `tests/support/` — Harnesses and independent test oracles

Support code keeps process plumbing, launch configuration, and expected test
answers strictly separated so integration modules stay focused on behavioral
assertions:

- **Single session transport and reusable GDB plumbing**: `loader.py` is the
  only reader of `GDR_*` environment variables (`GDR_RTOS`, `GDR_VERSION`,
  `GDR_QEMU_TARGET`, `GDR_FIXTURE_VARIANT`, `GDR_OPT_LEVEL`,
  `GDR_TOOLCHAIN_SLUG`, and GDB/QEMU overrides) and maps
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
  `table_text.py`, `freertos_backtrace_oracles.py`) live here when reused across
  integration suites.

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

### `tests/fuzz/` — Unwind fuzzing and fixture verification

Host-side Unicorn harnesses under `tests/fuzz/` (dispatched via
`python3 ci/test.py fuzz <mode>`) exercise GDR's GDB-independent
unwinding, profile-selection, and scheduler-classification layers directly:
differential unwinder fuzzing with offline concolic seed synthesis in
`smoke` and `campaign`, multi-optimization initial-stack parity
in `init-slice`, and per-PC scheduler-switch invariants in
`switch-step`. Running these sweeps against compiled firmware fixtures
in Unicorn executes deterministically in seconds without the GDB single-step
overhead or asynchronous timer preemption jitter of live QEMU/GDB sessions,
while catching real compiler-optimization and ABI interactions that synthetic
byte blobs or mocked scheduler routines miss. Heavy fuzzing tools stay isolated
inside the dedicated fuzz container image and Unicorn stays confined to
`[dependency-groups].fuzz-smoke` so runtime dependencies remain empty and
default developer installs stay lightweight. Confirmed defects promote into
standalone deterministic unit regressions under `tests/unit/`, while live
QEMU/GDB suites in `tests/integration/` remain the sole gate for
`ValidationLevel = "live"` port support, kernel layouts, hardware faults, and
GDB wire behavior. See [`tests/fuzz/README.md`](../../tests/fuzz/README.md) for
commands, fixture inputs, and regression promotion.

## Closed-loop verification flow

The [shared integration CLI](../../ci/README.md) owns cache initialization, source
preparation, firmware manifests, tool preflight, and pytest invocation. Live
suites reuse one persistent `pexpect`-driven GDB session instead of spawning a
batch GDB process per test:

```text
python3 ci/test.py (cache, sources, manifest, firmware build, tool preflight)
  -> env transport (GDR_RTOS, GDR_VERSION, GDR_QEMU_TARGET, GDR_FIXTURE_VARIANT,
                    GDR_OPT_LEVEL, GDR_TOOLCHAIN_SLUG)
  -> tests/integration/conftest.py + tests/support/loader.py
       |-> live lane: QemuSession (dynamic -gdb tcp::<port>, wait ready marker)
       |     -> GdbSession (pexpect, source src/gdr.py once) -> pytest modules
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
| `cortex-a9` | RT-Thread | `qemu-system-arm -M vexpress-a9 -kernel rtthread.elf` (plus `-smp 2` on `smp`) | `rtthread.elf` | 32-bit ARM (default, `4.0.5` `smp`) |
| `rv64` | RT-Thread | `qemu-system-riscv64 -M virt -cpu rv64 -m 256M -bios rtthread.bin` (plus `-smp 2` on `smp`) | `rtthread.elf` | 64-bit RISC-V (`riscv:rv64`; default/`fpu`/`smp`) |
| `mps2-an385` | RT-Thread | `qemu-system-arm -M mps2-an385 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv7-M (Cortex-M3) |
| `microbit` | RT-Thread | `qemu-system-arm -M microbit -global nrf51-soc.sram-size=262144 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv6-M (Cortex-M0) |
| `mps2-an505` | RT-Thread | `qemu-system-arm -M mps2-an505 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv8-M Mainline (single Cortex-M33; default/`softfp`/`fpu`) |
| `mps2-an386` | RT-Thread | `qemu-system-arm -M mps2-an386 -kernel rtthread.elf` | `rtthread.elf` | 32-bit Armv7E-M (single Cortex-M4; `soft`/`softfp`/`fpu`) |
| `rv32` | RT-Thread | `qemu-system-riscv32 -M virt -cpu rv32 -m 256M -bios rtthread.bin` | `rtthread.elf` | 32-bit RISC-V (`riscv:rv32`) |
| `mps2-an385` | FreeRTOS | `qemu-system-arm -M mps2-an385 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv7-M (Cortex-M3) |
| `mps2-an386` | FreeRTOS | `qemu-system-arm -M mps2-an386 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv7E-M (single Cortex-M4; `soft`/`softfp`/`fpu`) |
| `mps2-an505` | FreeRTOS | `qemu-system-arm -M mps2-an505 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv8-M Mainline (single Cortex-M33; `full`/`fpu`/`mpu-fpu`) |
| `mps2-an521` | FreeRTOS | `qemu-system-arm -M mps2-an521 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv8-M Mainline (dual Cortex-M33, SSE-200) |
| `microbit` | FreeRTOS | `qemu-system-arm -M microbit -global nrf51-soc.sram-size=262144 -kernel freertos.elf -semihosting-config enable=on,target=native` | `freertos.elf` | 32-bit Armv6-M (Cortex-M0, Thumb-1) |
| `qemu-virt-rv32` | FreeRTOS | `qemu-system-riscv32 -M virt -cpu rv32 -m 256M -bios freertos.bin -semihosting-config enable=on` | `freertos.elf` | 32-bit RISC-V (`riscv:rv32`; `base`, `rv32-fpu`) |
| `qemu-virt-rv64` | FreeRTOS | `qemu-system-riscv64 -M virt -cpu rv64 -m 256M -bios freertos.bin -semihosting-config enable=on` | `freertos.elf` | 64-bit RISC-V (`riscv:rv64`; `rv64`, `rv64-fpu`) |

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
  `4.1.1`). Upstream has no QEMU RV64 BSP for `3.1.x`. The `4.1.1` `fpu`
  overlay enables `ARCH_RISCV_FPU`/`ARCH_RISCV_FPU_D`, FPU stack slots and
  live FP workers; the `4.1.1` `smp` overlay enables `RT_USING_SMP`,
  `RT_CPUS_NR 2`, `RT_USING_SIGNALS`, per-hart stacks, CLINT MSIP IPI
  dispatch, a pinned core-1 spinner, and a CPU0 signal trigger on `-smp 2`.
- **Arm Cortex-M and RV32 ports (`4.0.5`)**: `microbit` (Armv6-M),
  `mps2-an385` (Armv7-M), `mps2-an386` (`soft`/`softfp`/`fpu` Armv7E-M),
  `mps2-an505` (default, `softfp`, and `fpu` single-core Armv8-M Mainline), and `rv32`
  run the shared suite plus compiled-port/saved-frame, initial entry/exit,
  IRQ/SysTick, fault, and scheduler-transition checks.
- **Optimization lanes (`opt` group & `--opt`)**: any live RT-Thread lane
  accepts orthogonal `--opt O0|Og|O2|O3|Os|Ofast` (and `--toolchain DIR`); the
  standing `rtthread-opt` group exercises `microbit` (`-Os`), `mps2-an385`
  (`-Os`, `-Ofast`), `mps2-an505` `fpu` (`-Os`), `cortex-a9` (`-O2`), `rv32`
  (`-O2`), and `rv64` (`-Os`) with DWARF producer checks via
  `python3 ci/test.py matrix opt` (`list opt` prints exact coordinates; build
  override mechanics live in the
  [RT-Thread fixture guide](../../ci/fixture/rtthread/README.md#build-dependencies-and-overrides)).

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
| `test_backtrace.py` | Saved/current chains (including `soft`/`softfp`/`fpu` ABI coverage on AN386, `worker_fpu` FPU frames on AN386/AN505, and RV64 `fpu` two-segment FPU frames), unstarted roots, exit completeness, external IRQ & SysTick cross-stack unwinding (including Armv8-M SMP and RV64 `smp` per-hart selected-core IRQs), real ARM M-profile and RISC-V (`rv32`/`rv64`) scheduler/trap transition stages (including SMP `PendSV_Handler`, static/runtime `vTaskSwitchContext`, and `vRestoreContextOfFirstTask` first-start; `rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry` prologue/epilogue switches, `rt_hw_context_switch_exit`/`spurious_interrupt`, RV64 `fpu`/`smp` stages, `rt_cpus_lock_status_restore`/`rt_scheduler_do_irq_switch`/`rt_signal_check` helper stops including signal-injection validation, and E310 `nested-trap-epc-unproven`), deterministic `synchronous-fault` frames (including Armv8-M SMP and RV64 `fpu` faults), `NMI`/`DebugMonitor` refusals, bounded output, structured refusals, `smp-no-context`, and unchanged target state. |
| `test_smp.py` | Dual-core `_cpus[]`/`rt_cpu_index` running-task resolution, selected-core live unwinding, and cross-core `smp-no-context` refusal on `cortex-a9` `4.0.5` and RV64 `4.1.1` `smp` (`-smp 2`). |
| `test_fixtures.py` | Consolidated port/fixture oracles: Armv6-M/Armv7-M, Armv8-M Mainline, and RV32 saved-frame offsets, raw-seed exit checks, bounded interrupt-stack/heap/vector evidence, and `microbit` PendSV/timer/IRQ vector checks. |

### FreeRTOS (`tests/integration/freertos/`)

FreeRTOS fixtures compile directly from `FreeRTOS-Kernel` git tags via
`ci/fixture/freertos/build.sh`, combining shared application code
(`ci/fixture/freertos/profiles/main.c`), board startup
(`profiles/board/<target>/`), and per-variant headers
(`profiles/config/<variant>/FreeRTOSConfig.h`) into
`ci/.cache/fixtures/freertos/<target>/<version>/<variant>/freertos.elf`. Build
details live in the [FreeRTOS fixture guide](../../ci/fixture/freertos/README.md).
Verification spans four execution arms:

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
     integer and extended FPU task/handler frames, synchronous faults, SysTick,
     and CM3/CM4F scheduler stages.
   - **Single-core Armv8-M Mainline (`mps2-an505` / `11.3.1` / `full`, `fpu`,
     `mpu-fpu`)**: `ARM_CM33_NTZ/non_secure` in single-Secure-state QEMU
     execution; integer and FPU saved/live frames, active `FPCA`/`SFPA` live
     tasks, MPU wrappers v2 basic/extended TCB contexts (`mpu-fpu`), external
     IRQs, lazy FPU stacking, SysTick, synchronous faults, and CM33 basic/FPU
     scheduler transitions. `mpu-fpu` additionally verifies `arm-cm33-mpu-fpu`
     8-region PendSV/SVC stages (save-copy partial context, restore and
     first-start/incoming unstarted proofs), live fault/IRQ cross-stack
     unwinding from the restricted unprivileged task `gdr_mpu_unpriv`, and
     saved/live/IRQ-in-syscall dual-segment (`task` + `task-syscall`)
     `vRequestSystemCallExit` bridging.
   - **Dual-core SMP & MPU (`mps2-an521` / `11.3.1` / `smp`, `smp-fpu`,
     `mpu`)**: Dual Cortex-M33 on SSE-200 (`cpu1_start.c` wakes CPU1 via
     `INITSVTOR1` then `CPUWAIT`) verifying `pxCurrentTCBs[]`, `CPU`,
     `Affinity`, CPU1 extended FPU saved frames (`smp-fpu`), and `smp-no-context`
     without `target extended-remote`. The SMP lanes also verify live CPU0
     single/nested/SysTick IRQs, synchronous faults (`UNDEFINSTR`, precise
     `BusFault`, PMSAv8 `MemManage` `DACCVIOL`), `arm-cm33-smp` /
     `arm-cm33-smp-fpu` scheduler stages (`PendSV_Handler`,
     `vTaskSwitchContext`, `vRestoreContextOfFirstTask` first-start
     `unstarted`), and per-core MSP bounds. SSE-200 CPU0 lacks FPU hardware, so
     live CPU0 lazy-FPU IRQ stacking is a board/fixture limit; `smp-fpu`
     verifies FPU extended frames through CPU1 saved contexts instead. The MPU
     variant (`configUSE_MPU_WRAPPERS_V1 = 0`) verifies `xKernelObjectPool`
     discovery, external-index-to-handle translation, `arm-cm33-mpu` scheduler
     stages, live IRQ/fault cross-stack unwinding from `gdr_mpu_unpriv`, and
     IRQ-in-syscall dual-segment bridging with stack padding.
   - **RISC-V (`qemu-virt-rv32` `10.3.1`/`10.4.6`/`11.1.0`/`11.3.1` `base` plus
     `11.3.1` `rv32-fpu`; `qemu-virt-rv64` `10.4.6`/`11.1.0`/`11.3.1` `rv64`
     plus `11.3.1` `rv64-fpu`)**: `rv32imac_zicsr` (`ilp32`), `rv64imac_zicsr`
     (`lp64`, 64-bit ticks and heap bitmasks), and `rv32imafc_zicsr`/`ilp32f`
     plus `rv64imafdc_zicsr`/`lp64d` for `configENABLE_FPU == 1` lanes;
     saved/live CFI unwinding across `10.3.x–11.3.1` trap layouts, clean and
     dirty FPU saved frames, M-mode IRQ traps (including dirty FPU tasks),
     synchronous `ecall` yield, dirty-FPU precise sync faults,
     `xPortStartFirstTask` first-start stages, `vTaskSwitchContext`
     before/after TCB writeback, `processed_source` restore stages (including
     `trap-prologue-fpu-saving` and `restore-fpu-popped`), and fail-closed
     non-`ecall` sync faults.
3. **Optimization lanes (`opt` group & `--opt`)**: any live FreeRTOS lane
   accepts orthogonal `--opt O0|Og|O2|O3|Os|Ofast` (and `--toolchain DIR`); the
   standing `freertos-opt` group exercises `microbit` `full` (`-Os`),
   `mps2-an385` `full` (`-Os`, `-Ofast`), `mps2-an386` `fpu` (`-O2`),
   `mps2-an505` `fpu` (`-Os`), `qemu-virt-rv32` `base` (`-Os`), and
   `qemu-virt-rv64` `rv64` (`-O2`) with DWARF producer checks via
   `python3 ci/test.py matrix opt` (`list opt` prints exact coordinates; build
   override mechanics live in the
   [FreeRTOS fixture guide](../../ci/fixture/freertos/README.md#build-dependencies-and-overrides)).
4. **File-only static snapshot for corruption negatives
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
| `test_backtrace.py` | Saved-context and live chains across all ports, proven exit completeness versus partial RISC-V first-task chains, external IRQ & SysTick cross-stack unwinding (including extended FPU frames on `mps2-an386` and clean/dirty RISC-V FPU frames on `rv32-fpu`/`rv64-fpu`), real ARM M-profile PendSV/SVC and RISC-V `xPortStartFirstTask`/`ecall`/trap-prologue/`vTaskSwitchContext`/`processed_source` transition stages (including RISC-V `trap-prologue-fpu-saving`/`restore-fpu-popped` and `frt tasks` saved PCs) with raw oracles, MPU v2 save-copy/restore/first-start/incoming scheduler stages, live/saved/IRQ-in-syscall dual-segment bridge and padding checks, deterministic synchronous faults (`synchronous-fault` on M3/M4/M33 including MPU restricted unprivileged tasks and dirty RISC-V FPU faults, `fault-frame-imprecise` on M0, `exception-frame-type-unproven` on non-`ecall` RISC-V), bounded depth, explicit refusals, and unchanged halted target state. |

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
| Architecture | ISA-specific exception return and vector policies, shared integer exception-frame recovery, entry stack-alignment rules, bounds, and independent exception budgets. | `tests/unit/core/test_unwind_armv6m.py`, `test_unwind_armv7m.py`, and shared unwinder tests. |
| RTOS port | Proven task ownership and stack spans, target-specific capacity/vector evidence, ISA hook selection and fail-before-unwind refusals; actual IRQ, nested handler and handler C-call chains; raw frame oracles and unchanged target state. | `tests/unit/freertos/test_backtrace_armv6m.py`, `test_backtrace_gdb.py`, and `tests/integration/freertos/test_backtrace.py`. |

Live IRQ tests select `freertos/microbit/11.1.0/full`, `mps2-an385/full`,
`mps2-an386/11.3.1/{fpu,softfp,soft}`, or `mps2-an505/11.3.1/{full,fpu}`
(gated by `gdr_irq_gate`). Their oracle reads live system state, raw hardware
frames, task bounds, and linker symbols independently of GDR's transition
result. Register, task/IRQ-stack hashes, current TCB, and tick snapshots must
remain unchanged across a query. Both Armv6-M and Armv7-M lanes exercise single
IRQs, nesting, ordinary handler calls, alignment padding, vector-entry proof,
missing interrupt-stack bounds, and separate exception budgets.

Armv6-M port tests require verified Cortex-M0 identity, fixed-zero vector
tables, and explicit linker vector capacity; missing or conflicting identity,
vector, capacity, or scheduler-ownership evidence fails closed. Reserved
exception numbers, faults, and scheduler exceptions retain separate refusal
reasons. Armv7-M capacity tests validate bounded vector capacity and reject
malformed, unreadable, or out-of-capacity exception numbers; capacity checks do
not substitute for live handler fixtures on unverified ports. Build facts live
in the [microbit](../../ci/fixture/freertos/README.md#microbit-armv6-m) and
[AN385](../../ci/fixture/freertos/README.md#mps2-an385-armv7-m) fixture guides.

```bash
uv run pytest tests/unit/core/test_unwind_armv6m.py tests/unit/core/test_unwind_armv7m.py tests/unit/freertos/test_backtrace_armv6m.py tests/unit/freertos/test_backtrace_gdb.py
python3 ci/test.py run freertos microbit 11.1.0 full -- tests/integration/freertos/test_backtrace.py
python3 ci/test.py run freertos mps2-an385 11.1.0 full -- tests/integration/freertos/test_backtrace.py
```

### Scheduler unwind acceptance

Scheduler transition tests span ARM M-profile (`freertos/mps2-an385/full`,
`freertos/microbit/11.1.0/full`, `freertos/mps2-an386/11.3.1/{fpu,softfp,soft}`,
`freertos/mps2-an505/11.3.1/{full,fpu}`, `rtthread/{microbit,mps2-an385,mps2-an386,mps2-an505}/4.0.5`)
and RISC-V (`freertos/qemu-virt-rv32/{10.3.1,10.4.6,11.1.0,11.3.1}/base`,
`freertos/qemu-virt-rv64/{10.4.6,11.1.0,11.3.1}/rv64`, `rtthread/rv32/4.0.5`,
`rtthread/rv64/4.0.5`). Tests check compiled transition sequences, raw TCBs, saved task context,
hardware frames, and live handler state independently of GDR's stage decision.

Breakpoints observe timer ticks before context switch, the current-TCB update
before and after execution, restored context before stack-pointer writeback,
real timer preemption before scheduling, and first-task start paths. Refusal tests cover unmatched profiles and
unproven stops. Unit/synthetic mutations and offline ELF perturbations test
rejection but do not establish additional live support. Build facts live in the
[FreeRTOS](../../ci/fixture/freertos/README.md#mps2-an385-armv7-m) and
[RT-Thread](../../ci/fixture/rtthread/README.md) fixture guides; supported stages
and exclusions live in [`backtrace.md`](backtrace.md#cross-rtos-backtrace-boundaries-and-exclusions)
([FreeRTOS](backtrace/freertos.md#freertos-backtrace-matrix),
[RT-Thread](backtrace/rtthread.md#rt-thread-backtrace-matrix)).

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
