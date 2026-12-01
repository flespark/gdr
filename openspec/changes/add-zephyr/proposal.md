# Proposal

## Why

GDR currently ships two RTOS adapters — `rtthread/` (RT-Thread `3.1.x` and `4.0.x–4.1.1`) and `freertos/` (FreeRTOS `10.3.0–11.3.x`) — sharing an RTOS-agnostic core (`core/adapter.py`, `core/layout.py`, `core/version.py`, `core/object_ref.py`, `core/commands.py`, `core/api.py`, `core/backtrace/`). Zephyr RTOS (`3.7.x` LTS and `4.x`) is widely deployed on Arm Cortex-M and RISC-V embedded systems where developers hit the same halted-target debugging friction: deep nested kernel structs (`struct k_thread`, `struct z_kernel`, `struct _thread_base`, `struct k_sem`, `struct k_mutex`, `struct k_msgq`, `struct k_timer`, `struct z_heap`), Kconfig-dependent fields, multi-channel object visibility without a universal object registry unless `CONFIG_USERSPACE=y`, and saved thread contexts split between `k_thread.callee_saved` and stack-resident hardware frames (`struct arch_esf`).

Adding a first-class Zephyr RTOS adapter (`zephyr/`) validates GDR's multi-RTOS `RtosAdapter` architecture against a third kernel family whose ABI differs substantially from both RT-Thread's global object registry and FreeRTOS's `List_t`/`QueueDefinition` model, while preserving GDR's core guarantees: halted-target inspection only, zero inferior calls, explicit version selection without RTOS auto-detection, DWARF/symbol-based config probing, and falsifiable QEMU/GDB closed-loop fixtures before opening support.

## What Changes

- Add a new `zephyr/` adapter package mirroring the exact module layout and symmetric naming of `rtthread/` and `freertos/`:
  - `zephyr/layout.py`: `ZephyrConfig`, DWARF/symbol config probing (`detect_config`), dataclass layout builders (`build_layout`), version verification (`check_target`), and `gdr probe` candidate reporting (`probe`).
  - `zephyr/navigation.py`: bounded thread traversal (`_kernel.threads` when `CONFIG_THREAD_MONITOR=y`, degraded scheduler/timeout/symbol merge when disabled), multi-channel kernel object discovery, and wait-queue traversal (`_wait_q_t`).
  - `zephyr/objects.py`: per-kind decoders for timers (`struct k_timer` + `_timeout_q` delta-tick expiry), semaphores (`struct k_sem`), mutexes (`struct k_mutex`), message queues (`struct k_msgq`), queues/FIFOs/LIFOs (`struct k_queue`), and events (`struct k_event`).
  - `zephyr/heap.py`: `sys_heap` / `k_heap` / `z_malloc_heap` (`struct z_heap`) chunk-header linear walk, free-bucket chain walk, `CONFIG_SYS_HEAP_RUNTIME_STATS` cross-checks, and `HeapMap` generation.
  - `zephyr/adapter.py`: `ZephyrAdapter` implementing the `core/adapter.py::RtosAdapter` protocol, intermediate models, `Capabilities`, and three-tier object lookup via `core/object_ref.py`.
  - `zephyr/views.py`: `ColumnSpec` contracts, typed `Cell` tables, vertical detail builders, and merged detail tables.
  - `zephyr/diagnostics.py`: bounded consistency checks (`zph check` / `gdr api check`) for kernel lists, thread stacks, IPC invariants, timers, and `sys_heap`.
  - `zephyr/commands.py`: `zephyr` / `zph` command tree, completion, watches, and `build_help_tree()` using `core/help.py` (`HelpTree`, `CommandHelp`, `HelpField`).
  - `zephyr/stackpc.py`, `zephyr/stack_frame_profile.py`, and `zephyr/backtrace/{unwind,unwind_gdb,arm_scheduler_switch,riscv_scheduler_switch,scheduler_seed}.py`: saved-PC proof and bounded task/IRQ/fault/scheduler backtrace reusing `core/stack_frame_parser.py` and `core/backtrace/`.
- Wire `zephyr` (alias `zph`) into `gdr.py` (`_setup_zephyr`, `_format_zephyr_config`, `_setup_rtos`, `_resolve_auto`, `_register_probes`, `_RTOS_CLI_PREFIX`, `_root_help_tree`) without introducing any Zephyr identifiers into `core/`.
- Add falsifiable QEMU/GDB firmware fixtures under `ci/fixture/zephyr/`, lane definitions in `ci/testing/matrix.py`, independent `QemuProfile` and expectation oracles in `tests/support/zephyr_{qemu,fixture}_profiles.py`, host unit suites in `tests/unit/zephyr/`, and closed-loop suites in `tests/integration/zephyr/`.
- Add repository isolation guards and documentation deliverables on implementation:
  - `_ZEPHYR_TERMS` and adapter boundary checks in `tests/unit/core/test_boundary.py`.
  - `docs/dev/boundaries/zephyr.md` (linked from `docs/dev/boundary.md`), `ci/fixture/zephyr/README.md` (4-section per-target template), generated EN/ZH command references (`docs/user/{en,zh}/reference/generated/zephyr.md` via `ci/scripts/gen_docs.py` + `docs/generated.json` + `zensical.toml` / `zensical.zh.toml`), and one-line index updates across `README.md`, `README.zh-CN.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `AGENTS.md`, `docs/dev/architecture.md`, `docs/dev/testing.md`, and `ci/README.md`, verified by `python3 ci/checks/docs_gate.py`.

## Scope and Non-Goals

### In Scope

- **Target Zephyr releases**: Explicit `X.Y.Z` initialization (`gdr init zephyr 3.7.0` or `gdr init zephyr 4.x.y`) covering Zephyr `3.7.x` LTS (`3.7.0–3.7.99`) and `4.x` releases (`4.0.0–4.x.y`, pinned to verified upstream releases in `SUPPORTED_VERSION_RANGES`). Version verification probes `-g3` DWARF macros in `z_cstart` / `sys_kernel_version_get` (`KERNEL_VERSION_MAJOR`/`KERNEL_VERSION_MINOR`/`KERNEL_PATCHLEVEL` triplet first, then byte-packed 24-bit `KERNEL_VERSION_NUMBER` / `ZEPHYR_VERSION_CODE` via `core.version.decode_packed_hex_version`, plus optional test/fixture symbol `gdr_zephyr_version_num`; `APPVERSION` / `APP_VERSION_NUMBER` is treated as optional application metadata only and never substitutes for kernel version). Presence markers confirm `_kernel` and `struct k_thread` without auto-selecting the adapter.
- **Initial object, heap, and diagnostic scope**: Threads (`k_thread`), timers (`k_timer` + `_timeout_q`), semaphores (`k_sem`), mutexes (`k_mutex`), message queues (`k_msgq`), queues/FIFOs/LIFOs (`k_queue`), events (`k_event`), and `sys_heap` (`_system_heap` / `z_malloc_heap` / `k_heap`) inspection, pretty-printers, convenience functions (`$gdr_task`, `$gdr_tasks`, `$gdr_object`), `zph` commands, and JSON API operations (`gdr api <subcommand>` / `$gdr_json`).
- **Initial ISA and backtrace scope**: Verified QEMU lanes for Armv7-M (`qemu_cortex_m3`), Armv6-M (`qemu_cortex_m0`), RV32 (`qemu_riscv32`), and RV64 (`qemu_riscv64`), plus explicit disposition of Armv7E-M FPU, Armv8-M Mainline, Armv8-M Baseline, and Armv7-A in the coverage matrices below.

### Non-Goals

- **No inferior calls or target mutation**: Halted target inspection only. GDR never invokes Zephyr runtime helpers (`k_thread_name_get`, `k_thread_stack_space_get`, `sys_kernel_version_get`, `sys_heap_runtime_stats_get`, `k_uptime_ticks`) or writes target memory.
- **No RTOS auto-detection**: Users pass `gdr init zephyr <X.Y.Z>` (or `gdr init zephyr auto` only when `gdr probe` reports a single `exact` candidate).
- **No `.config` or `autoconf.h` file parsing**: Every feature toggle is probed directly from loaded ELF/DWARF symbols, types, array bounds, and `-g3` macro tables.
- **No external runtime dependencies**: `pyproject.toml` `project.dependencies` stays `[]`; `west`, CMake, Ninja, and Zephyr SDK/xPack toolchains exist only inside the `ci/fixture/zephyr/` build workflow and container environment.
- **No Zephyr coupling in `core/`**: Every Zephyr struct tag, symbol name, Kconfig toggle, and ABI constant stays strictly under `zephyr/`.

## Orthogonal Coverage Matrices

Per `openspec/config.yaml`, coverage splits cleanly along the two governing variation axes.

### Matrix 1: RTOS × Kernel Version / Config Toggle (Kernel Objects, Heap, Commands, API)

| Feature / Config Axis | RT-Thread (`3.1.x` / `4.0.x–4.1.1`) | FreeRTOS (`10.3.x–11.3.x`) | Zephyr `3.7.x` LTS | Zephyr `4.x` |
| --- | --- | --- | --- | --- |
| Thread enumeration toggle | Global `rt_object_container` always present | Scheduler ready/delay/suspended/terminated lists | `CONFIG_THREAD_MONITOR=y` (`_kernel.threads`); degraded union (`cpus[].current` + `ready_q` + `_timeout_q` + symbols) when `=n` | Same (`_kernel.threads` + degraded union with explicit warning and build hint) |
| Thread naming toggle | `rt_thread.name[RT_NAME_MAX]` always present | `pcTaskName[configMAX_TASK_NAME_LEN]` always present | `CONFIG_THREAD_NAME=y` (`k_thread.name`); falls back to symbol or address when `=n` | Same |
| Stack bounds & watermark | `stack_addr`/`stack_size` + `0x23` (`'#'`) fill | `configRECORD_STACK_HIGH_ADDRESS` (`pxEndOfStack`) + `0xA5` fill | `CONFIG_THREAD_STACK_INFO=y` (`stack_info.{start,size,delta}`) + `CONFIG_INIT_STACKS=y` (`0xAA` fill); `N/A` when disabled | Same (tracks `stack_info.delta` and `stack_info.start` DWARF field types) |
| Ready-queue / wait-queue data structure | Fixed priority array (`rt_thread_priority_table`) | Fixed priority array (`pxReadyTasksLists`) | Probed `CONFIG_SCHED_DUMB` (`sys_dlist_t`), `CONFIG_SCHED_SCALABLE` (`rbtree`), `CONFIG_SCHED_MULTIQ` (`queues[]` + bitmask); `CONFIG_WAITQ_DUMB` vs `CONFIG_WAITQ_SCALABLE` | Same (probed from `struct _ready_q` and `_wait_q_t` DWARF fields) |
| Kernel object discovery & `CONFIG_USERSPACE` | Global kernel object container + active timers | Six channels (`mpu-pool`, `registry`, `active`, `symbol`, `waiter`, `user`) | Multi-channel (`userspace` gperf table when `CONFIG_USERSPACE=y`, `active` `_timeout_q`, `symbol` / iterable sections, `waiter` `base.pended_on`, `user`) | Same (probes both `struct k_object` and `struct z_object` DWARF tags) |
| Timeout width & timer expiry | 32-bit `rt_tick_t` wrap-safe expiry | 16/32/64-bit `TickType_t` current/overflow epochs | `CONFIG_TIMEOUT_64BIT=y/n` (`dticks` width via DWARF); cumulative delta walk along `_timeout_q` | Same |
| Heap manager & stats | `small_mem`, `slab`, `memheap` + optional `MEMTRACE` owner | `heap_1..5` + optional `configENABLE_HEAP_PROTECTOR`; no owner | `sys_heap` (`struct z_heap`, small 16-bit vs big 32-bit chunk headers) + `CONFIG_SYS_HEAP_RUNTIME_STATS`; no owner | Same (`_system_heap` / `z_malloc_heap` / named `k_heap`) |
| SMP placement & affinity | `RT_USING_SMP` (`_cpus[]`, `oncpu`, `bind_cpu`) | `configNUMBER_OF_CORES > 1` (`pxCurrentTCBs[]`, `uxCoreAffinityMask`) | `CONFIG_SMP=y` (`_kernel.cpus[]`, `base.cpu`, `CONFIG_SCHED_CPU_MASK` `base.cpu_mask`) | Same |
| Runtime statistics | `RemainingTick` / `Error` | `configGENERATE_RUN_TIME_STATS` (`ulRunTimeCounter`) | `CONFIG_THREAD_RUNTIME_STATS=y` (`base.usage` execution cycles) | Same |

### Matrix 2: ISA × Execution Context × RTOS (Saved PC & Task Backtrace)

Every cell carries an explicit status (`Supported`, `Excluded (ISA architectural limit)`, `Excluded (Board/Fixture limit)`, or `Deferred`). Sibling RT-Thread and FreeRTOS baseline statuses reflect `docs/dev/boundaries/rtthread.md` and `docs/dev/boundaries/freertos.md`; Zephyr target cells separate architectural limits from board/fixture limits and staged deferrals.

| ISA | RTOS | Saved (Coop / Preempt) | Live (Running) | Pre-scheduler (Boot) | Unstarted | Async IRQ / Trap | Sync Fault | Scheduler Switch |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M | RT-Thread / FreeRTOS | Supported | Supported | Supported | Supported (RTT: saved+first-start; FRT: SVC only) | Supported (`microbit`, fixed VTOR=0) | Excluded (ISA architectural limit: no `CFSR`/`HFSR`/`MMFAR`/`BFAR`) | Supported |
| Armv6-M | Zephyr (`qemu_cortex_m0`) | Supported | Supported | Supported | Supported (`_THREAD_PRESTART` / `z_thread_entry` proof) | Supported (fixed VTOR=0, `z_interrupt_stacks` bounds) | Excluded (ISA architectural limit: Armv6-M lacks `CFSR`/`HFSR`/`MMFAR`/`BFAR` fault status registers) | Supported (`z_arm_pendsv` / `arch_swap`) |
| Armv7-M | RT-Thread / FreeRTOS | Supported | Supported | Supported | Supported | Supported (`mps2-an385`, `ICTR <= 47`) | Supported (precise `CFSR`/`HFSR`) | Supported |
| Armv7-M | Zephyr (`qemu_cortex_m3`) | Supported | Supported | Supported | Supported (`z_thread_entry` + fill proof) | Supported (`ICTR <= 47`, `z_interrupt_stacks`) | Supported (precise `CFSR`/`HFSR`, `z_arm_fault` trampoline; `IACCVIOL` Excluded (Board/Fixture limit) in QEMU) | Supported (`z_arm_pendsv`, `arch_swap`, `z_arm_exc_exit`) |
| Armv7E-M (Integer) | RT-Thread / FreeRTOS | Supported | Supported | Supported | Supported | Supported (`mps2-an386` `soft`) | Supported | Supported |
| Armv7E-M (Integer) | Zephyr | Deferred (pending `mps2/an386` Zephyr fixture) | Deferred | Deferred | Deferred | Deferred | Deferred | Deferred |
| Armv7E-M (FPU) | RT-Thread / FreeRTOS | Supported (`mps2-an386` `softfp`/`fpu`) | Supported | Supported | Supported | Supported (`0x68`B extended frame, `FPCCR`) | Supported | Supported |
| Armv7E-M (FPU) | Zephyr | Deferred (`CONFIG_FPU_SHARING` `arch.preempt_float` + `mode_exc_return`; `qemu_cortex_m3` Excluded (Board/Fixture limit: no FPU)) | Deferred | Deferred | Deferred | Deferred | Deferred | Deferred |
| Armv8-M Mainline (Int / FPU) | RT-Thread / FreeRTOS | Supported (`mps2-an505` single-Secure; FRT `mps2-an521` SMP/MPU) | Supported | Supported | Supported | Supported (single-Secure; FRT SMP/MPU Excluded (Board/Fixture limit)) | Supported (`DACCVIOL` Excluded (Board/Fixture limit) on AN505) | Supported (single-Secure; FRT SMP/MPU Deferred) |
| Armv8-M Mainline (Int / FPU) | Zephyr | Deferred (pending `mps2/an505` or `mps2/an521` Zephyr fixture; dual-world TZ Excluded (ISA architectural limit) without NS-state access) | Deferred | Deferred | Deferred | Deferred | Deferred | Deferred |
| Armv8-M Baseline | RT-Thread / FreeRTOS / Zephyr | Excluded (ISA architectural limit: lacks Armv8-M Mainline `CFSR`/`HFSR` and Thumb-2 port verification across GDR) | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) |
| Armv7-A | RT-Thread / FreeRTOS / Zephyr | RTT: Supported (`cortex-a9`); FRT: Excluded (Board/Fixture limit: no A9 port); Zephyr: Deferred | RTT: Supported; FRT: Excluded (Board/Fixture limit); Zephyr: Deferred | RTT: Supported; FRT: Excluded (Board/Fixture limit); Zephyr: Deferred | RTT: Supported; FRT: Excluded (Board/Fixture limit); Zephyr: Deferred | RTT/FRT/Zephyr: Deferred | RTT/FRT/Zephyr: Deferred | RTT/FRT/Zephyr: Deferred |
| RV32 (`ilp32`) | RT-Thread / FreeRTOS | Supported | Supported | Supported | Supported | Supported (M-mode direct `mtvec`) | Excluded (ISA architectural limit / Deferred: non-`ecall` sync fault frame unproven) | Supported |
| RV32 (`ilp32`) | Zephyr (`qemu_riscv32`) | Supported (`z_riscv_switch` + `arch_esf` compiled proof) | Supported | Supported | Supported (`z_thread_entry_wrapper` / `z_thread_entry`) | Supported (M-mode `_isr_wrapper`, `z_interrupt_stacks`) | Deferred (non-`ecall` sync fault; RV FPU Deferred) | Supported (`z_riscv_switch`, `_isr_wrapper` prologue/epilogue) |
| RV64 (`lp64`) | RT-Thread / FreeRTOS | Supported | Supported | Supported | Supported | Supported (M-mode direct `mtvec`) | Deferred (non-`ecall` sync fault) | Supported |
| RV64 (`lp64`) | Zephyr (`qemu_riscv64`) | Supported (`z_riscv_switch` + `arch_esf` compiled proof) | Supported | Supported | Supported (`z_thread_entry_wrapper` / `z_thread_entry`) | Supported (M-mode `_isr_wrapper`, `z_interrupt_stacks`) | Deferred (non-`ecall` sync fault; RV FPU Deferred) | Supported (`z_riscv_switch`, `_isr_wrapper` prologue/epilogue) |

## Capabilities

### New Capabilities

- `zephyr-adapter`: Read-only, non-intrusive Zephyr RTOS (`3.7.x` LTS and `4.x`) GDB adapter providing DWARF-probed layouts, pretty-printers, convenience functions, multi-channel object discovery, `sys_heap` inspection and bitmap rendering, consistency diagnostics, `zephyr`/`zph` commands, JSON API integration, proven saved-PC decoding, and bounded Arm M-profile and RISC-V task/IRQ/fault/scheduler backtraces.

### Modified Capabilities

<!-- None: no existing capability specs under openspec/specs/ are modified. -->

## Impact

- **New runtime package (on implementation)**: `zephyr/` (`layout.py`, `navigation.py`, `objects.py`, `heap.py`, `adapter.py`, `views.py`, `diagnostics.py`, `commands.py`, `stackpc.py`, `stack_frame_profile.py`, `backtrace/{unwind,unwind_gdb,arm_scheduler_switch,riscv_scheduler_switch,scheduler_seed}.py`).
- **Composition root and build/doc generators (on implementation)**: `gdr.py` (register `zephyr` / `zph` setup, probe, and help topic), `ci/scripts/gen_docs.py`, `docs/generated.json`, `zensical.toml`, `zensical.zh.toml`, `pyproject.toml` (`[tool.coverage.run]` entries for `zephyr/`), and `vscode/scripts/vendor-gdr.sh` / `vscode/test/` contract checks.
- **Boundary and documentation gates (on implementation)**: `tests/unit/core/test_boundary.py` (`_ZEPHYR_TERMS`, `_ZEPHYR_DIR`, `_ZEPHYR_DOMAIN_FILES`, import and raw-DWARF guards), `docs/dev/boundaries/zephyr.md`, `ci/fixture/zephyr/README.md`, `docs/user/{en,zh}/reference/generated/zephyr.md`, hub doc tables, and `python3 ci/checks/docs_gate.py --only adapters` parity.
- **Fixtures and CI (on implementation)**: `ci/fixture/zephyr/`, `ci/testing/matrix.py` (`zephyr-*` lanes), `tests/support/zephyr_{qemu,fixture}_profiles.py`, `tests/unit/zephyr/`, `tests/integration/zephyr/`, and a dedicated `zephyr` pipeline in `.cnb.yml`.
