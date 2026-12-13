# Architecture

## Goals

Reduce the cognitive load of debugging complex RTOS-based embedded
firmware in GDB by:

- Folding noisy wrapper-type output (pretty-printers).
- Solving object navigation once (convenience functions).
- Aggregating multi-object state and diagnostics data (commands).

Non-goals: replacing GDB expressions, wrapping QEMU monitor commands, or
duplicating what GDB already displays well. Design rationale lives in
[`decisions.md`](decisions.md), backtrace pipeline and build rules in
[`backtrace.md`](backtrace.md), verification in [`testing.md`](testing.md), and
known limits in [`boundary.md`](boundary.md).

## Layering

```text
                     src/gdr.py  (entry: adapter selection and session lifecycle)
                        |
        +---------------+----------------+
        |                                |
   src/core/  (RTOS-agnostic core)  src/<rtos>/  (selected RTOS adapter)
         |                                |
  adapter.py / commands.py / api.py   layout.py / navigation.py
  version.py / gdb_bridge.py          adapter.py / diagnostics.py
  layout.py / heapmap.py / help.py    commands.py / views.py
  gdb_macros.py / source_paths.py
  printers.py                         backtrace/unwind_gdb.py
  backtrace/unwind_gdb.py             backtrace/unwind_context.py
  backtrace/scheduler_seed.py
  backtrace/unwind_epilogue.py
  cli.py
```

### `src/core/` — RTOS-agnostic core

| Module | Responsibility |
| -------- | --------------- |
| `gdb_bridge.py` | Identifier-only symbol lookup, target memory and type access, image metadata, and GDB command/function exception guards. |
| `gdb_macros.py` | GDB and ELF macro lookup and compilation-unit selection with GDB source-context restoration. |
| `source_paths.py` | ELF/DWARF prefix-map detection, source shortening from the GDB process working directory, inferred SDK roots, and ELF compile-unit/directory fallback roots, plus session caching. |
| `constants.py` | Shared traversal limits, string/table defaults, and the JSON schema version. |
| `formatting.py` | Pure optional/address/symbol/table formatting plus RTOS-neutral derived values (wrap-safe timer expiry, fill-byte watermark, waiter cells). No GDB dependency. |
| `layout.py` | Generic `StructLayout` / `StructField` / `ListHook` dataclasses, field access, and list traversal. |
| `printers.py` | GDB terminal width, output, and layout-driven pretty-printers. Type matching uses `strip_typedefs().unqualified().tag` so typedef-spelled values resolve. |
| `version.py` | Version parsing and decoding, evidence-gated initialization verdicts, and the probe registry behind `gdr probe`. |
| `adapter.py` | `RtosAdapter` protocol, presentation dataclasses (`Cell`, `ColumnSpec`, `ObjectTable`, `ObjectDetail`, `SystemSummary`, `HeapReport`, `CheckFinding`), and the active session. |
| `object_ref.py` | Shared three-tier kernel object reference resolver (name, static/dynamic symbol, explicit address) with duplicate-conflict reporting. |
| `api.py` | API dispatch to the same collectors as the text renderers, the JSON schema, and GDB convenience functions for evaluate and file transport. `probe` and current-context `backtrace` also run before initialization. |
| `cli.py` | GDB command registration, bootstrap and adapter argument parsing, structured help, completion, and CLI JSON transport. |
| `commands.py` | Adapter command declarations, retryable registration, shared collectors and renderers, stop-time watches, and convenience functions (`$gdr_task`, `$gdr_tasks`, `$gdr_object`). |
| `heapmap.py` | Heap-block layout to grid, owner palette, PNG and inline-terminal frames, including the dependency-free bitmap lettering for legends. Pure; no GDB import. |
| `elf.py` | Bounded ELF section reads, `PT_GNU_EH_FRAME` segment lookup, code symbols (including unique compiler-suffixed static symbols via `resolve_static_symbol`), common binary encodings, and Arm/RISC-V CPU ISA/ABI attributes (`RegisterConvention`). |
| `insn_arm.py` | Bounded ARM/A32 instruction decoder with normalized mnemonic/operand evidence for instruction-leaf proofs and compiled port checks. |
| `insn_riscv.py` | Bounded RISC-V instruction decoding, ELF code ranges, and control-flow analysis for compiled port checks. |
| `insn_thumb.py` | Bounded Arm Thumb/Thumb-2 instruction and stream decoder for port evidence checks. |
| `stack_frame_parser.py` | Immutable saved-frame profiles with buffer spans, explicit slot aliases, bounded slot readers, typed xPSR/CPSR decoding and synthetic/file-only/live validation tiers. |
| `backtrace/unwind.py` | Pure bounded task unwind driver: seed validation, EHABI/CFI/instruction proof/frame-pointer selection, stack-segment/PC/progress validation, evidence-gated transitions, per-frame method and stop reason. |
| `backtrace/unwind_gdb.py` | GDB-facing live-register seed readers, ELF unwind-table cache, ARM M-profile/RISC-V boot stack bounds, and task and standalone live backtrace assembly. |
| `backtrace/scheduler_seed.py` | Scheduler-stage seed records, frame bounds and saved-register comparisons. |
| `backtrace/unwind_segments.py` | RTOS-neutral stack-segment ownership, transition evidence and independent exception-depth/read budgets. |
| `backtrace/unwind_arm.py` | Shared ARM M-profile exception frame recovery, Armv6-M/Armv7-M exception policies, system-control and vector-table readers, agnostic interrupt-stack and vector-capacity resolvers, and handler-mode unwind setup. |
| `backtrace/unwind_riscv.py` | Shared RISC-V Machine-mode trap frame recovery, generic trap-block analysis, IRQ stack bounds resolution, and handler-mode unwind setup. |
| `backtrace/unwind_leaf.py` | Architecture-neutral, bounded scalar instruction proofs for straight-line stack-neutral leaf returns. ELF function types and instruction state define the scan; unknown code, calls, branches, and stack-bank changes refuse the proof. |
| `backtrace/unwind_epilogue.py` | Bounded Arm epilogue proof that recovers caller state from decoded instructions and bounds-checked stack reads. |
| `backtrace/unwind_cfi.py` | Bounded DWARF CFI (`.debug_frame`/`.eh_frame`), `.eh_frame_hdr` binary search on demand with safe fallback to linear `.eh_frame` parsing, and encoded pointers; rejects unsupported rules and unavailable pointer bases. |
| `backtrace/unwind_expr.py` | Pure integer evaluation of DWARF expressions for CFA, register-save addresses and direct register values, with independent bytecode, step, stack and memory-read budgets. |
| `backtrace/unwind_ehabi.py` | Bounded ARM EHABI (`.ARM.exidx`/`.ARM.extab`) tables and virtual-register unwinding. |
| `help.py` | Structured help schema (`HelpTree`, `CommandHelp`, `HelpField`) and terminal renderer; `ci/scripts/gen_docs.py` consumes the same structured definitions to render Markdown command references. |

### `src/rtthread/` — RT-Thread adapter

| Module | Responsibility |
| -------- | --------------- |
| `layout.py` | **The only place that knows RT-Thread struct layouts.** `RtConfig`, symbol-presence probing, `build_layouts(config)`, version policy and probe evidence. |
| `navigation.py` | Registry/current-thread/tick symbols, type codes, timer traversal, halted system-heap snapshot. Returns raw `gdb.Value`. |
| `stackpc.py` | Last PC from the version-specific frame, retaining the Cortex-A9 path. Verified RV64 uses the selected saved-context profile. |
| `stack_frame_profile.py` | Saved-context ISA selection and pure-assembly Arm/RISC-V save/restore evidence (supporting sized non-adjacent assembly spans and linker relaxation) without disassembling `rt_hw_stack_init`; unverified profiles remain gated. |
| `backtrace/unwind.py` / `backtrace/unwind_gdb.py` | Pure saved-context layouts for integer Arm M/A-profile and RV32/RV64, thread selection, and backtrace entry. See [RT-Thread boundaries](boundaries/rtthread.md#rt-thread-backtrace-matrix). |
| `backtrace/unwind_context.py` | Bounded live and saved seeds, libcpu scheduler evidence, and Arm and RISC-V handler setup. |
| `backtrace/arm_scheduler_switch.py` | Pure compiled ARM M-profile (`armv6-m`, `armv7-m`, `armv7e-m-fpu`, single-Secure-state `armv8m-integer`/`fpu`) scheduler transition profiles (`rt_hw_context_switch`, `PendSV_Handler`, `rt_hw_context_switch_to`) and stage classification. |
| `backtrace/riscv_scheduler_switch.py` | Pure compiled RISC-V scheduler/trap transition profiles and stage classification (`rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry`, `rt_hw_context_switch_exit`, `spurious_interrupt`; distinguishing `virt64` `stacked-epc` from `e310` `deferred-mepc`). |
| `backtrace/scheduler_seed.py` | Owner-consistent seeds from classified ARM M-profile and RISC-V scheduler/trap stages. |
| `adapter.py` | Intermediate models, value conversion, task/object tables, detail dispatch, system summaries. |
| `views.py` | Column contracts, object detail pairs, typed navigation cells, and heap views. |
| `diagnostics.py` | Bounded raw-memory walks, IPC and heap verdicts, and `rtt check`. |
| `commands.py` | The `rtthread` / `rtt` help tree, command configuration, and live name discovery. |

### `src/freertos/` — FreeRTOS adapter

| Module | Responsibility |
| -------- | --------------- |
| `layout.py` | Config/DWARF probes, struct paths, version policy and probe evidence. |
| `navigation.py` | Scheduler-list traversal and five-channel object discovery (MPU pool, registry, active lists, waiter hosts, user addresses). |
| `symbol_channel.py` | DWARF `info variables` declaration scan and symbol-channel resolution, including bounded array-element iteration for handle and static-buffer pools. |
| `stackpc.py` | Last PC projection from the selected saved-context profile. |
| `stack_frame_profile.py` | Saved-context ISA/ABI, symbol, configuration, and assembly/naked save-layout and trap-frame evidence (proving VFP stacking from `PendSV_Handler` without requiring static `prvSetupFPU`, plus RISC-V linker relaxation) for verified ARM M-profile (`aapcs32`/`aapcs32-vfp`) and RISC-V (`10.3.x–11.3.1`) profile selection. |
| `backtrace/unwind.py` / `backtrace/unwind_gdb.py` | Pure saved-context layouts, task selection, and backtrace entry. See [FreeRTOS boundaries](boundaries/freertos.md#freertos-backtrace-matrix). |
| `backtrace/unwind_context.py` | Bounded live and saved seeds, port scheduler evidence, Arm/RISC-V handler setup, and runtime switch-stage dispatch. |
| `backtrace/arm_scheduler_switch.py` | Pure compiled ARM M-profile (`ARM_CM0`, `ARM_CM3`, `ARM_CM4F`, `ARM_CM33_NTZ`) assembly transition profiles and stage classification, enriched with optional static `vTaskSwitchContext` offsets. |
| `backtrace/arm_switch_static.py` | Optional bounded static Thumb analysis extracting unique `vTaskSwitchContext` `pxCurrentTCB` store offsets when statically provable. |
| `backtrace/riscv_scheduler_switch.py` | Pure compiled RISC-V assembly transition profiles (`xPortStartFirstTask`, `freertos_risc_v_trap_handler`) and optional static `vTaskSwitchContext` store partitioning across `10.3.x–11.3.1` port variants. |
| `backtrace/scheduler_seed.py` | Owner-consistent seeds from classified ARM M-profile (basic/FPU) and RISC-V scheduler/trap stages. |
| `backtrace/switch_runtime.py` | Runtime stage classification inside compiled FreeRTOS `vTaskSwitchContext` from Arm handler stack/TCB alignment or RISC-V Machine-mode trap state and interrupted frames. |
| `objects.py` | Per-kind decode: software timers, event groups, stream/message buffers. |
| `heap.py` | Heap-1..5 snapshot, canary decode, free-list/linear walks with cross-check verdicts. |
| `adapter.py` | Task/object models, conversion, tables, summaries, `RtosAdapter` implementation. |
| `views.py` | Column contracts, vertical detail builders, merged detail tables. |
| `diagnostics.py` | Bounded consistency checks and `frt check`. |
| `commands.py` | The `freertos` / `frt` help tree, command configuration, and live name discovery. |

## Runtime data flows

Initialization selects the adapter and builds its layout before registration:

```text
gdr init -> RTOS version policy -> config probes/layout -> adapter
         -> printers/functions/api registration
```

Machine-readable clients use the same collectors as the text commands:

```text
gdr api <subcommand> / $gdr_json -> collector -> active adapter
  -> ObjectTable/ObjectDetail/SystemSummary/HeapReport
  -> JSON response (inline, or chunked when it exceeds one evaluate result)
```

Aggregate commands use the adapter-owned presentation path:

```text
rtt/freertos command -> generic coordinator -> active adapter
  -> RTOS navigation/layout -> adapter intermediate model
  -> ObjectTable/ObjectDetail/SystemSummary
  -> shared formatting -> GDB output
```

Task backtraces resolve the task or halted context (before or after
`gdr init`), parse the loaded ELF's unwind sections, and step bounded frames
(details in [`backtrace.md`](backtrace.md) and [`boundary.md`](boundary.md#task-backtraces)):

```text
gdr backtrace [--max-depth N] [--json] / pre-init gdr api backtrace
  -> core.backtrace.unwind_gdb (live registers, stack/vector bounds, core.elf)
rtt/frt backtrace [<task>] / post-init gdr api backtrace
  -> active adapter (backtrace/unwind_gdb.py)
  -> bounded task context and seed (backtrace/unwind_context.py)
  -> core.backtrace.unwind_gdb (task driver and report assembly)
  -> core.elf (ELF sections, sized symbols, CPU attributes, code bytes)
  -> core.backtrace.unwind (strict EHABI -> CFI -> leaf -> epilogue -> gap-only FP, segments, budgets)
  -> frames + method + complete/stop_reason + messages
```

Native inspection stays separate:

```text
$gdr_task/$gdr_tasks/$gdr_object -> active adapter -> pure RTOS navigation
  -> raw gdb.Value or target-native pointer array
GDB p/bt/info -> registered printer -> active layout metadata -> GDB display
```

## Core mechanisms

### Unified routing through the active adapter

Every renderer resolves the target through `adapter.active()` and dispatches
on the `RtosAdapter` protocol, so `src/core/` never branches on an RTOS name. A
new RTOS only implements the protocol to obtain the command tree,
pretty-printers and convenience functions. `gdr reset` (and `gdr init
--force`) clears the session together with adapter caches and the
layout-derived printer lookup, so re-initializing cannot fold objects through
the previous adapter's layout.

### Typed presentation contract for machine clients

[`src/core/api.py`](../../src/core/api.py) defines the JSON schema and chunk transport.
Each response carries the schema version and any result in `data`.
`$gdr_json` returns the JSON response inline or returns a chunk metadata
frame when the response exceeds the inline limit. In that case,
`$gdr_json_chunk` returns base64 slices of the same serialized response.

A row is built from `Cell(text, value, source)` objects, and
`ObjectTable.from_specs` derives `rows`, `value_rows` and `source_rows` from
the same cells, so a column cannot be typed into the wrong position. Each
adapter declares its columns once in `src/<rtos>/views.py` (`ColumnSpec` kinds,
alignment, shrink priority), and the capability claim derives from the same
declaration. Tables name their identity column (`id_key`, usually `Addr`) so
clients keep selection state across refreshes. Detail blocks keep `pairs` as
the complete flat view and add `sections` with per-row `ok`/`fail`/`skipped`
severity, so grouping adds severity without replacing terminal output.

Building a table zero-pads every `addr`/`pc`/`symbol` column to one shared
width (at least eight hex digits) and right-aligns data cells for every column
with `align="right"` (`addr` columns derive `right` automatically), so the
text table and JSON rows carry the same aligned values. Each adapter aligns
every complete detail block through one `aligned_detail` funnel so pairs
appended after a builder returns share the same width. Non-address values (bit
masks, message-length prefixes, heap occupancy map legend labels) keep their
compact width.

### Extra derived data for debugging

List and detail output add derived state computed from the target's own
structures: symbolized addresses, `count@names` waiter summaries from live
suspend-list walks (never cached counters), capacity/policy columns, and
bounded corruption-guarded diagnostics. Tables adapt to the terminal width by
shrinking only adapter-marked `elastic` text columns; numeric, state, and
address cells are never truncated. Critical fields (waiters, `Addr`,
`ExpiresIn`, priorities, SMP placement) survive any adaptation; deep state
stays in singular details or native `gdb.Value` inspection. Every memory size
prints in bytes (`<n> B`); table headers stay plain names and byte columns
carry the unit in their documentation.

### Exception guard for kernel data collection

Any target read can raise `gdb.error` / `gdb.MemoryError`. Every command
dispatch and shared renderer is wrapped in `gdb_command_guard` (recoverable
reads warn and continue; anything else prints a one-line diagnostic, or the
full trace with `GDR_DEBUG`). Convenience functions use `gdb_function_guard`,
which converts errors into `gdb.GdbError`. Probe helpers degrade to safe
defaults on the shared `TARGET_ACCESS_ERRORS` set. The JSON API returns
failures in the response's `error` field, with `target_unavailable` for reads
a client retries after the next stop and `internal` for other exceptions.

## Adapter capability comparison

Boundary details behind each row live in [`boundary.md`](boundary.md) and per-RTOS
pages under `docs/dev/boundaries/<rtos>.md` ([RT-Thread](boundaries/rtthread.md),
[FreeRTOS](boundaries/freertos.md)).

| Debugging dimension | RT-Thread (`rtt`) | FreeRTOS (`frt`) |
| --- | --- | --- |
| **Versions and architectures** | `3.1.0–3.1.5`, `4.0.0–4.1.1` (Arm M/A-profile 32-bit, RISC-V 32/64-bit; verified version/port combinations in [boundaries](boundaries/rtthread.md)) | `10.3.0–11.3.x` (Armv6-M, Armv7-M, Armv8-M Mainline SMP and MPU 32-bit; RISC-V 32/64-bit; verified version/port combinations in [boundaries](boundaries/freertos.md)) |
| **Object discovery** | Kernel global object registry plus the active timer lists | Six-channel evidence merge (MPU pool, registry, active lists, symbols, waiter hosts, user addresses) `Src` lists the channels and `Queue_t` identifies the queue kind (`?` when inferred) |
| **Task basics** | TCB keeps `Entry`; `Stack`/`Used`/`HighWater` always derivable; `Error` and `RemainingTick`; SMP `CPU`/`Bind` | No retained `Entry`; `Stack`/`Used`/`HighWater` need `pxEndOfStack`; `Runtime`, `WakeTick`/`BlockedOn`, `Notify[n]`; SMP `CPU`/`Affinity` |
| **Last PC (`stackpc.py`)** | Slot keyed by version and pointer width; entry/call/code proof | Slot keyed by port evidence (build attributes and port symbols); code symbol plus ARM M-profile Thumb-bit proof |
| **Task backtrace (`backtrace`)** | Compiled port evidence selects integer saved contexts; EHABI/CFI and instruction-proven leaves recover bounded saved/current chains. Unstarted roots require the retained entry and initial fill; configuration and IRQ acceptance are listed in [boundaries](boundaries/rtthread.md#rt-thread-backtrace-matrix). | Armv6-M, Armv7-M/Armv7E-M (`CM4F` integer+FPU), Armv8-M Mainline (NTZ integer+FPU, SMP, MPU), RV32 and RV64; EHABI preferred, DWARF CFI and validated frame-pointer fallback; SMP task on another core reports `smp-no-context` ([boundaries](boundaries/freertos.md#freertos-backtrace-matrix)) |
| **IPC and sync objects** | Semaphores, mutexes, events, mailboxes (with slot addresses), message queues, memory pools; unified `FIFO`/`PRIO` policy | Queue family (queues with FIFO item addresses and set membership, binary/counting semaphores, recursive mutexes), event groups with per-waiter conditions, stream/message/batch buffers |
| **Software timers** | Hard/soft and one-shot/periodic modes; registry vs active-list `Src` evidence | Current/overflow epoch handling, symbolic IDs, daemon command-queue decode |
| **Heap (`heap` / `heap dump`)** | `small_mem`, `memheap`, `slab`; per-thread owner colours with `MEMTRACE`; walk-vs-counter accounting | `heap_1..5` (heap_3 wraps malloc); no owner field so no per-task attribution; protector canary decode; free-list/linear cross-check |
| **Consistency checks (`check`)** | `all` (default): `system`, `heap`, `thread`, `timer`, six IPC kinds (name collisions, list integrity, block headers) | `all` (default): `system` (ready bitmaps, delay lists, unblock time), `heap`, `task`, queue family, `timer`, `eventgroup`, `streambuffer` |
