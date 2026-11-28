# Spec Delta

## Purpose

Defines the read-only Zephyr RTOS adapter (`zephyr/`) for GDR covering explicit version verification (`3.7.x` LTS and `4.x`), DWARF/symbol configuration probing, multi-channel object discovery, `sys_heap` inspection, `zephyr`/`zph` commands, JSON API integration, proven saved-PC decoding, and bounded Arm M-profile and RISC-V backtraces. See `docs/dev/architecture.md` for core layering and `docs/dev/boundary.md` for cross-RTOS operational boundaries.

## ADDED Requirements

### Requirement: Explicit Zephyr initialization and version verification

`gdr.py` and `zephyr/layout.py::check_target` MUST require explicit `X.Y.Z` selection (`gdr init zephyr <X.Y.Z>` or `zph`, or `auto` on a single `exact` probe candidate) within supported `3.7.x` LTS and `4.x` ranges. `check_target` MUST verify `_kernel` / `struct k_thread` markers and `-g3` version macros, refusing mismatches or absent markers (`version_mismatch` / `target_unverified`) without `--allow-unverified`.

#### Scenario: Matching Zephyr 3.7.x LTS or 4.x target initializes cleanly

- **WHEN** a user runs `gdr init zephyr 3.7.0` (or a supported `4.x.y` release) against a halted Zephyr ELF compiled with `-g3 -gdwarf-4` exporting `_kernel` and matching `KERNEL_VERSION_MAJOR`/`KERNEL_VERSION_MINOR`/`KERNEL_PATCHLEVEL` or 24-bit `KERNEL_VERSION_NUMBER` macros
- **THEN** `gdr.py` initializes `ZephyrAdapter` and registers pretty-printers, convenience functions (`$gdr_task`, `$gdr_tasks`, `$gdr_object`), and the `zephyr` / `zph` command tree

#### Scenario: Version mismatch refuses registration

- **WHEN** a user runs `gdr init zephyr 3.7.0` against a halted Zephyr `4.0.0` ELF whose `-g3` macros export `KERNEL_VERSION_NUMBER == 0x040000`
- **THEN** `zephyr/layout.py::check_target` returns `TargetVerdict(code="version_mismatch")`, warns (or emits a coded JSON error under `--json`), and registers no adapter

#### Scenario: Presence markers without exported version macros accept with warning

- **WHEN** a user runs `gdr init zephyr 3.7.0` against a halted Zephyr ELF containing `_kernel` and `struct k_thread` without `-g3` version macros
- **THEN** `gdr probe` reports `confidence="undetected"` and `gdr init zephyr 3.7.0` registers `ZephyrAdapter` while repeating a verification warning in every API envelope's `warnings`

#### Scenario: Unverified target without `--allow-unverified` is refused

- **WHEN** a user runs `gdr init zephyr 3.7.0` against an ELF lacking Zephyr presence markers and omits `--allow-unverified`
- **THEN** `check_target` returns `TargetVerdict(code="target_unverified")` and registers no adapter

### Requirement: Halted-target non-intrusive inspection

`zephyr/` MUST inspect halted target memory and ELF/DWARF metadata passively and MUST NEVER resume the target, write target memory, or invoke target inferior functions such as `sys_kernel_version_get()`, `k_thread_name_get()`, `k_thread_stack_space_get()`, or `sys_heap_runtime_stats_get()`. Any probe or read encountering `TARGET_ACCESS_ERRORS` MUST degrade cleanly to `N/A`, a warning, or a coded API error rather than raising an unhandled exception.

#### Scenario: Target registers and memory remain unchanged across inspection commands

- **WHEN** `zph threads`, `zph objects`, `zph heap`, `zph check`, `zph bt`, and `gdr api snapshot` execute against a halted Zephyr target
- **THEN** every core register, tick counter, kernel struct, and stack byte remains byte-for-byte identical before and after inspection

### Requirement: DWARF and symbol-based Kconfig probing

`zephyr/layout.py::detect_config` MUST probe debugger-visible Kconfig toggles across Zephyr `3.7.x` LTS and `4.x` strictly from loaded ELF symbols, DWARF struct fields, array bounds, and `-g3` macros (`core/gdb_bridge.py`) and MUST NEVER read host `.config` or `autoconf.h` files. Missing or unreadable probes MUST degrade to safe defaults with warnings rather than fabricating struct offsets.

#### Scenario: `CONFIG_THREAD_MONITOR=n` degrades thread discovery with explicit warning

- **WHEN** a Zephyr ELF is built with `CONFIG_THREAD_MONITOR=n` (no `threads` field on `struct z_kernel`)
- **THEN** `detect_config()` sets `thread_monitor=False`, `zph threads` enumerates the deduplicated union of `_kernel.cpus[].current`, `_kernel.ready_q`, `_timeout_q`, and global `struct k_thread` symbols, and emits both an `ObjectTable.messages` notice and a `Capabilities.build_hints` recommendation

#### Scenario: Ready-queue and wait-queue variants dispatch from DWARF container types

- **WHEN** a Zephyr ELF is compiled with `CONFIG_SCHED_DUMB=y`, `CONFIG_SCHED_SCALABLE=y`, or `CONFIG_SCHED_MULTIQ=y` (and `CONFIG_WAITQ_DUMB=y` or `CONFIG_WAITQ_SCALABLE=y`)
- **THEN** `detect_config()` identifies the container type from `struct _ready_q` and `struct _wait_q` DWARF fields and `zephyr/navigation.py` walks the matching `sys_dlist_t`, bounded `rbtree`, or priority-bitmask queue

#### Scenario: Optional stack, name, SMP, runtime, and timeout toggles gate columns cleanly

- **WHEN** a Zephyr ELF toggles `CONFIG_THREAD_NAME`, `CONFIG_THREAD_STACK_INFO`, `CONFIG_INIT_STACKS`, `CONFIG_SMP`, `CONFIG_SCHED_CPU_MASK`, `CONFIG_THREAD_RUNTIME_STATS`, `CONFIG_TIMEOUT_64BIT`, `CONFIG_USE_SWITCH`, `CONFIG_FPU_SHARING`, or `CONFIG_ARM_MPU`
- **THEN** `zephyr/views.py` includes or omits the matching columns, `zephyr/objects.py` decodes 32-bit or 64-bit `dticks`, and `0xAA`-filled stacks preserve `HighWater >= Used`

### Requirement: Multi-channel kernel object discovery and three-tier lookup

`zephyr/navigation.py` MUST discover kernel objects (`k_sem`, `k_mutex`, `k_msgq`, `k_queue`, `k_event`, `k_timer`, `k_heap`) by merging channels in priority order (`userspace`, `active`, `symbol`, `waiter`, `user`), deduplicating by address and recording corroborating channels in `Src`. Singular lookups MUST resolve through `core/object_ref.py::resolve_object_ref` and refuse ambiguous matches with conflicting addresses.

#### Scenario: Userspace and non-userspace builds report exact discovery source channels

- **WHEN** `zph objects` or `gdr api objects` runs on a `CONFIG_USERSPACE=y` Zephyr ELF (`struct k_object` or `struct z_object`) versus a `CONFIG_USERSPACE=n` Zephyr ELF
- **THEN** the `CONFIG_USERSPACE=y` build reports primary `Src="userspace"` (appending `+symbol`/`+active`/`+waiter` on corroboration), while the `CONFIG_USERSPACE=n` build omits the `userspace` channel and reports objects found via `active`, `symbol`, and `waiter`

#### Scenario: Ambiguous object reference fails closed with conflicting addresses

- **WHEN** a user invokes `zph sem <name-or-symbol>` or `$gdr_object("sem", "<name-or-symbol>")` and multiple distinct live semaphores match that reference
- **THEN** `core/object_ref.py::resolve_object_ref` returns `status="ambiguous"` listing the conflicting hexadecimal addresses and prompts for a unique symbol or explicit address

### Requirement: Zephyr timer delta-queue and `sys_heap` inspection

`zephyr/objects.py` MUST compute active `k_timer` `ExpiresIn` counts by accumulating relative `dticks` along `_timeout_q` within `GDR_MAX_TRAVERSAL_COUNT`. `zephyr/heap.py` MUST decode `struct z_heap` using 16-bit (`end_chunk <= 0x7FFF`) or 32-bit (`end_chunk > 0x7FFF`) chunk headers, cross-check bounded linear walks against free-bucket walks and optional `CONFIG_SYS_HEAP_RUNTIME_STATS`, emit a `core.adapter.HeapMap` with `owners=False`, and report corruption or mismatches as `fail:` findings.

#### Scenario: Active timer expiry accumulates `_timeout_q` delta ticks

- **WHEN** `zph timers` or `zph timer <ref>` inspects active `struct k_timer` instances linked in `_timeout_q`
- **THEN** `zephyr/objects.py` accumulates `dticks` sequentially along `_timeout_q` up to each timer's `_timeout` node and reports cumulative `ExpiresIn` ticks without calling target code

#### Scenario: `sys_heap` corruption or counter mismatch fails consistency checks

- **WHEN** `zph heap` or `zph check heap` inspects a `struct z_heap` whose chunk `left_size` back-pointer, free-bucket links, coalescing invariant, or `CONFIG_SYS_HEAP_RUNTIME_STATS` counters disagree with the bounded linear walk
- **THEN** `zephyr/heap.py` and `zephyr/diagnostics.py` emit a structured `fail:` `CheckFinding` naming the violated invariant and never fabricate matching totals from a truncated walk

### Requirement: Proven saved-PC decoding and supported Arm and RISC-V backtraces

`zephyr/stackpc.py`, `zephyr/stack_frame_profile.py`, and `zephyr/backtrace/` MUST decode verified DWARF `k_thread.callee_saved` + stack `arch_esf` (Arm M-profile) or compiled `z_riscv_switch` / `_isr_wrapper` frames (RV32/RV64) using `core/stack_frame_parser.py`, `core/backtrace/`, `core/insn_thumb.py`, and `core/insn_riscv.py`. Unproven PCs MUST render `N/A`, and supported QEMU lanes MUST unwind cleanly without mutating target state.

#### Scenario: Armv7-M and Armv6-M saved, IRQ, and scheduler-switch backtraces unwind cleanly

- **WHEN** `zph bt <thread>` or `gdr api backtrace` runs on a halted `qemu_cortex_m3` (Armv7-M) or `qemu_cortex_m0` (Armv6-M) Zephyr target in Saved, Live, Pre-scheduler, Unstarted (`z_thread_entry`), Async IRQ (`z_interrupt_stacks`), or verified `z_arm_pendsv` / `arch_swap` scheduler-switch state
- **THEN** `zephyr/backtrace/unwind_gdb.py` recovers bounded frames terminating at `z_thread_entry` (`complete=True`, `stop_reason="task-entry"`) and leaves target state unchanged

#### Scenario: Armv7-M precise synchronous fault unwinds into faulting thread

- **WHEN** `zph bt` runs on a halted Armv7-M (`qemu_cortex_m3`) Zephyr target stopped inside `z_arm_fault` after a precise `UsageFault` or `BusFault`
- **THEN** `zephyr/backtrace/unwind_gdb.py` validates `SCB` `CFSR`/`HFSR` precision via `core/backtrace/unwind_arm.py`, crosses from `z_interrupt_stacks` to the faulting thread's `StackSegment`, and returns `stop_reason="synchronous-fault"`

#### Scenario: RV32 and RV64 saved, trap, and scheduler-switch backtraces unwind cleanly

- **WHEN** `zph bt <thread>` runs on a halted `qemu_riscv32` or `qemu_riscv64` Zephyr target in Saved, Live, Pre-scheduler, Unstarted (`z_thread_entry_wrapper`), Async M-mode Trap (`_isr_wrapper` on `z_interrupt_stacks`), or `z_riscv_switch` transition state
- **THEN** `zephyr/stack_frame_profile.py` and `zephyr/backtrace/riscv_scheduler_switch.py` verify compiled instructions via `core/insn_riscv.py`, decode the saved context, and unwind bounded CFI/leaf frames without raw instruction-stream hashes

### Requirement: Fail-closed exclusions and deferrals across ISA and execution contexts

`zephyr/backtrace/` MUST fail closed with exact refusal stop reasons for every non-supported cell of the `ISA × Execution Context × RTOS` matrix, separating ISA architectural limits from board/fixture limits and deferred ports. Unwinding MUST NEVER guess register offsets or scan raw stack memory when a port, fault frame, stack bound, or remote SMP core context is unproven.

#### Scenario: Armv6-M synchronous fault fails closed as an ISA architectural limit

- **WHEN** `zph bt` runs on a halted Armv6-M (`qemu_cortex_m0`) Zephyr target inside `HardFault`
- **THEN** `core/backtrace/unwind_arm.py` refuses fault frame attribution with `stop_reason="fault-frame-imprecise"` without reading nonexistent Armv7-M `CFSR`/`HFSR`/`MMFAR`/`BFAR` registers

#### Scenario: Board/fixture limits, excluded ISAs, deferred ports, missing bounds, and remote SMP cores fail closed

- **WHEN** `zph bt` targets an Armv8-M Baseline or dual-world TrustZone binary (ISA limit), `qemu_cortex_m3` FPU or Armv7-M `IACCVIOL` (board/fixture limit), a deferred Armv7E-M / Armv8-M Mainline / Armv7-A / RV FPU / RV non-`ecall` fault context, a `CONFIG_THREAD_STACK_INFO=n` build, or an SMP thread executing on another core
- **THEN** `ZephyrAdapter.backtrace` returns `complete=False` with the exact structured refusal (`unverified-port`, `exception-frame-type-unproven`, `stack-bounds-unavailable`, or `smp-no-context`)

### Requirement: Core isolation, single-sourced help, and documentation gate parity

`core/` MUST contain zero Zephyr identifiers, struct names, Kconfig symbols, or `zephyr` imports, enforced by `_ZEPHYR_TERMS` and import checks in `tests/unit/core/test_boundary.py`. `zephyr/commands.py::build_help_tree()` MUST use `core/help.py` (`HelpTree`, `CommandHelp`, `HelpField`) for `ci/scripts/gen_docs.py`, and shipping the adapter MUST pass `python3 ci/checks/docs_gate.py` (`--only adapters`).

#### Scenario: Core boundary and adapter completeness gates pass after Zephyr lands

- **WHEN** a contributor runs `uv run pytest tests/unit/core/test_boundary.py tests/unit/core/test_code_hygiene.py` and `python3 ci/checks/docs_gate.py` after registering `zephyr` in `gdr.py`
- **THEN** zero Zephyr symbols or imports exist in `core/`, every `zephyr/` consumer accesses struct fields through `core.layout.read_field` and `core.layout.value_at`, generated EN/ZH CLI references match `build_help_tree()` byte-for-byte across `docs/dev/boundaries/zephyr.md`, `ci/fixture/zephyr/README.md`, `docs/generated.json`, and `zensical*.toml`, and `docs_gate.py` exits `0`
