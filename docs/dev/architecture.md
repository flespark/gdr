# Architecture

## Goals

Reduce the cognitive load of debugging complex RTOS-based embedded firmware in
GDB by:

- Folding noisy wrapper-type output (pretty-printers).
- Solving object navigation once (convenience functions).
- Aggregating multi-object state and diagnostics data (commands).

Non-goals: replacing GDB expressions, wrapping QEMU monitor commands, or
duplicating what GDB already displays well. Module-scoped contracts and limits
live in the seven core module references routed below; canonical terminology
lives in [`terminology.md`](terminology.md); test tiers and verification live
in [`testing.md`](testing.md).

## Core Decoupling Rule

Coupling is explicit and localized. All RTOS-specific ABI layouts, symbols,
traversal, presentation models, and diagnostics stay inside the owning adapter
package (`src/<rtos>/`). `src/gdr.py` is the composition root, `src/core/` never
imports or identifies an RTOS, and adapters depend only on core contracts and
their own package. Inside `src/core/`, modules form a strictly acyclic
file-level import graph where higher-level orchestrators depend on lower-level
pure abstractions without duplicating implementations (enforced by
`tests/unit/core/test_boundary.py`).

## Module Reference Routing

| Module | Scope | Vertical coupling | Reference |
| --- | --- | --- | --- |
| RTOS Adapter Abstraction | `RtosAdapter`, explicit init, config probes, pure layouts, object reference resolution, version verification | Yes | [`rtos-adapter.md`](rtos-adapter.md) ([RT-Thread](rtos-adapter/rtthread.md), [FreeRTOS](rtos-adapter/freertos.md)) |
| Runtime Output (CLI / API / Help) | Presentation models, alignment, `HelpTree`, CLI parser/watches, JSON schema/chunks, pretty-printers, heap occupancy map, source paths | Yes (examples) | [`runtime-output.md`](runtime-output.md) |
| GDB Bridge | Halted-target reads, identifier-only evaluation, console I/O, exception guards, macro queries, GDB layout accessors | Strictly RTOS-agnostic | [`gdb-bridge.md`](gdb-bridge.md) |
| ELF Parser | Bounded ELF sections, `PT_GNU_EH_FRAME`, sized/static symbols, `.debug_macro`, CPU attributes, encodings | Strictly RTOS-agnostic | [`elf-parser.md`](elf-parser.md) |
| Instruction Decoders | Pure Arm A32, Arm Thumb/Thumb-2, and RISC-V RV32I/RV64I/RVC decoders and Capstone oracle rules | Strictly RTOS-agnostic | [`instruction-decoders.md`](instruction-decoders.md) |
| Task Backtrace | 3-phase unwind flow, saved-frame profiles, bare-metal `gdr bt`, cross-stack gates, build rules, 4-axis capability overview | Yes | [`backtrace.md`](backtrace.md) ([RT-Thread](backtrace/rtthread.md), [FreeRTOS](backtrace/freertos.md)) |
| Configuration and Debug | `GDR_*` constants, `GDR_RTOS`/`GDR_VERSION` bootstrap, `GDR_DEBUG`/`GDR_PROPAGATE_EXCEPTION` switches | Strictly RTOS-agnostic | [`config-and-debug.md`](config-and-debug.md) |

## Layering

```text
                     src/gdr.py  (composition root: adapter selection and lifecycle)
                        |
        +---------------+----------------+
        |                                |
   src/core/  (RTOS-agnostic DAG)   src/<rtos>/  (selected RTOS adapter)
        |                                |
  [Leaves]   constants, elf, layout,     layout.py / navigation.py
             version, help,              adapter.py / diagnostics.py
             backtrace/unwind_types      commands.py / views.py
  [Pure]     formatting, insn_{arm,      stackpc.py / stack_frame_profile.py
             thumb,riscv},               backtrace/{unwind,unwind_gdb,
             stack_frame_parser,         unwind_context,scheduler_seed_arm,
             backtrace/{unwind_segments, scheduler_seed_riscv,
             unwind_expr,unwind_cfi,     riscv_trap_profile,
             unwind_ehabi,unwind_leaf,   arm_scheduler_switch,
             unwind_epilogue,unwind}     arm_scheduler_specs,
                                         riscv_scheduler_switch,
                                         riscv_smp_verify,
                                         riscv_smp_seed}.py
  [Contracts presentation, heapmap,
   & Bridge] gdb_bridge, gdb_macros,
             gdb_layout
  [Drivers]  object_ref, adapter,
             backtrace/{unwind_arm,
             unwind_riscv,scheduler_seed,
             unwind_gdb}
  [Output]   printers, source_paths,
             cli, commands, api
```

### `src/core/` — RTOS-agnostic core

| Module | Responsibility |
| -------- | --------------- |
| `constants.py` | Shared `GDR_*` traversal limits, string/table/heapmap defaults, debug switches, and the JSON schema version. Pure; no GDB import. |
| `elf.py` | Bounded ELF section reads (`MAX_ELF_READ`), `PT_GNU_EH_FRAME` lookup, sized/zero-size code symbols, unique compiler-suffixed static symbols (`resolve_static_symbol`), `.debug_macro` scanning, binary encodings, and Arm/RISC-V CPU ISA/ABI attributes (`Cpu`, `RegisterConvention`). Pure; no GDB import. |
| `layout.py` | Pure generic kernel layout metadata (`SupportsStructs`, `StructLayout`, `StructField`, `ListHook`). No GDB import. |
| `version.py` | Version parsing and decoding, evidence-gated initialization verdicts (`VersionPolicy`, `TargetVerdict`), and the probe registry (`ProbeCandidate`) behind `gdr probe`. Pure; no GDB import. |
| `help.py` | Structured help schema (`HelpTree`, `HelpTopic`, `CommandHelp`, `HelpField`) and terminal renderer; `ci/scripts/gen_docs.py` consumes the same definitions to render Markdown references. Pure; no GDB import. |
| `backtrace/unwind_types.py` | Shared stack-unwinder `Method`, `UnwindError`, and bounded parse/evaluation ceilings (`MAX_CIE_COUNT`, `MAX_FDE_COUNT`, `MAX_CFI_*`, `MAX_EHABI_OPCODES`, `MAX_STATE_DEPTH`, `MAX_FRAMES`, `MAX_FRAME_READ`). Pure; no GDB import. |
| `formatting.py` | Pure optional/address/symbol/table formatting plus RTOS-neutral derived values (wrap-safe timer expiry, fill-byte watermark, waiter cells). No GDB import. |
| `insn_arm.py` | Bounded ARM/A32 instruction decoder with normalized mnemonic/operand evidence for leaf proofs, epilogue proofs, and compiled port checks. Pure; no GDB import. |
| `insn_thumb.py` | Bounded Arm Thumb/Thumb-2 instruction and stream decoder with relocatable literal-pool symbol normalization. Pure; no GDB import. |
| `insn_riscv.py` | Bounded RISC-V RV32I/RV64I/RVC instruction decoding, ELF code ranges, and local control-flow analysis for compiled port checks. Pure; no GDB import. |
| `stack_frame_parser.py` | Pure saved-frame profile descriptions (`SavedStackContext`, `StackContextSelection`), bounded slot readers (`decode_profile_slots`), typed xPSR/CPSR decoding, and synthetic/file-only/live validation tiers. No instruction decoding or GDB import. |
| `backtrace/unwind_segments.py` | RTOS-neutral stack-segment ownership, transition evidence, and independent exception-depth/read budgets. Pure; no GDB import. |
| `backtrace/unwind_expr.py` | Pure integer evaluation of DWARF expressions for CFA, register-save addresses, and direct register values under independent bytecode/step/stack/read budgets. |
| `backtrace/unwind_cfi.py` | Bounded DWARF CFI (`.debug_frame`/`.eh_frame`), `.eh_frame_hdr` binary search on demand with linear fallback, and encoded pointers; rejects unsupported rules and unavailable pointer bases. Pure; no GDB import. |
| `backtrace/unwind_ehabi.py` | Bounded ARM EHABI (`.ARM.exidx`/`.ARM.extab`) tables and virtual-register unwinding. Pure; no GDB import. |
| `backtrace/unwind_leaf.py` | Architecture-neutral, bounded scalar instruction proofs for straight-line stack-neutral leaf returns. Pure; no GDB import. |
| `backtrace/unwind_epilogue.py` | Bounded Arm epilogue proof recovering caller state from decoded instructions and bounds-checked stack reads. Pure; no GDB import. |
| `backtrace/unwind.py` | Pure bounded task unwind driver: seed validation, EHABI/CFI/leaf/epilogue/gap-only FP selection, stack-segment/PC/progress validation, evidence-gated transitions, and per-frame method and stop reason. |
| `presentation.py` | Pure presentation dataclasses and builders (`Cell`, `ColumnSpec`, `ObjectTable`, `DetailRow`, `DetailSection`, `ObjectDetail`, `SystemSummary`, `CheckFinding`, `CheckReport`, `HeapReport`, `HeapMapBlock`, `HeapMap`, `BacktraceFrame`, `BacktraceReport`, `Capabilities`). No GDB import. |
| `heapmap.py` | Heap-block layout to grid, owner palette, PNG, and inline-terminal frames, including dependency-free bitmap legend lettering. Pure; no GDB import. |
| `gdb_bridge.py` | Single-home GDB console I/O (`write_stdout`, `write_stderr`, `warn`, `err`, `info`), identifier-only symbol lookup, target memory/type access, `classify_value_type`, `ArchInfo`, `TARGET_ACCESS_ERRORS`, and GDB command/function exception guards. |
| `gdb_macros.py` | GDB and ELF `.debug_macro` lookup and compilation-unit selection with GDB source-context restoration. |
| `gdb_layout.py` | GDB-backed struct and list accessors (`member_offset`, `container_of`, `value_at`, `read_field_at`, `read_path`, `read_field`, `resolve_list_head`, `iter_list`) over pure `StructLayout`/`ListHook` metadata. |
| `object_ref.py` | Shared three-tier kernel object reference resolver (name, static/dynamic symbol, explicit address) with duplicate-conflict reporting. |
| `adapter.py` | `RtosAdapter` protocol, active session registry, `default_capabilities`, and session generation counter. |
| `backtrace/unwind_arm.py` | Shared ARM M-profile exception frame recovery, Armv6-M/Armv7-M/Armv8-M policies, system-control and vector-table readers, interrupt-stack/vector-capacity resolvers, and handler-mode unwind setup. |
| `backtrace/unwind_riscv.py` | Shared RISC-V Machine-mode trap frame recovery, generic trap-block analysis, IRQ stack bounds resolution, and handler-mode unwind setup. |
| `backtrace/scheduler_seed.py` | Scheduler-stage seed records, frame bounds, and saved-register comparisons. |
| `backtrace/unwind_gdb.py` | GDB-facing live-register seed readers, ELF unwind-table cache, ARM M-profile/RISC-V boot stack bounds, and task and bare-metal live backtrace assembly. |
| `printers.py` | GDB terminal width detection, `ProgressReporter`, table/detail output via `gdb_bridge`, and layout-driven pretty-printers matching typedef-spelled kernel structs. |
| `source_paths.py` | ELF/DWARF prefix-map detection, source shortening from GDB's working directory, inferred SDK roots, ELF compile-unit/directory fallback roots, and session caching. |
| `cli.py` | GDB command registration, declarative bootstrap/adapter argument parsing (with injected `api` callback from `src/gdr.py`), structured help dispatch, and tab completion. |
| `commands.py` | Adapter command declarations, retryable registration, shared collectors and renderers, stop-time watches, and convenience functions (`$gdr_task`, `$gdr_tasks`, `$gdr_object`). |
| `api.py` | API dispatch to the same collectors as text renderers, JSON schema, `run_api_command`, and GDB transport convenience functions (`$gdr_json`, `$gdr_json_chunk`, `$gdr_dump`). `probe` and bare-metal `backtrace` run before initialization. |

### `src/rtthread/` — RT-Thread adapter

| Module | Responsibility |
| -------- | --------------- |
| `layout.py` | The only place that knows RT-Thread struct layouts. `RtConfig`, `ObjectTypeInfo`, `RtThreadLayout`, symbol-presence probing, `build_layouts(config)`, version policy, and probe evidence. |
| `navigation.py` | Registry/current-thread/tick symbols, type codes, timer traversal, halted system-heap snapshot. Returns raw `gdb.Value`. |
| `stackpc.py` | Last PC from version-specific frames (Cortex-A9) and verified saved-context profiles (`decode_verified_saved_pc` for ARM M-profile integer/FPU and RISC-V). |
| `stack_frame_profile.py` | Saved-context ISA selection and pure-assembly Arm/RISC-V save/restore evidence (supporting sized non-adjacent assembly spans and linker relaxation) without disassembling `rt_hw_stack_init`; unverified profiles remain gated. |
| `backtrace/unwind.py` / `backtrace/unwind_gdb.py` | Pure saved-context layouts for integer/FPU ARM M-profile, integer Armv7-A, and RV32/RV64, thread selection, and backtrace entry. See [RT-Thread backtrace reference](backtrace/rtthread.md#rt-thread-backtrace-matrix). |
| `backtrace/unwind_context.py` | Bounded live and saved seeds, libcpu scheduler evidence, and Arm and RISC-V handler setup. |
| `backtrace/arm_scheduler_switch.py` | Pure compiled ARM M-profile (`armv6-m`, `armv7-m`, `armv7e-m-fpu`, single-Secure-state `armv8m-integer`/`fpu`) scheduler transition profiles (`rt_hw_context_switch`, `PendSV_Handler`, `rt_hw_context_switch_to`) and stage classification. |
| `backtrace/riscv_scheduler_switch.py` | Pure compiled RISC-V scheduler/trap transition profiles and stage classification (`rt_hw_context_switch_to`, `rt_hw_context_switch`, `rt_hw_context_switch_interrupt`, `trap_entry`, `rt_hw_context_switch_exit`, `spurious_interrupt`; mutually exclusive UP and `RT_USING_SMP` profiles distinguishing `virt64` `stacked-epc` from `e310` `deferred-mepc`, with optional per-hart `RT_USING_SIGNALS` helper stages). |
| `backtrace/riscv_smp_verify.py` | Pure compiled `RT_USING_SMP` RISC-V switch, trap, `rt_signal_check`, and C helper-span verification consumed by the scheduler profile builder. |
| `backtrace/scheduler_seed_arm.py` | Owner-consistent seeds from classified ARM M-profile scheduler stages. |
| `backtrace/scheduler_seed_riscv.py` | Owner-consistent seeds from classified RISC-V scheduler/trap stages across UP and SMP profiles. |
| `backtrace/riscv_smp_seed.py` | SMP RISC-V stage seed decoding across deferred `_cpus[hart].current_thread` ownership, helper CFI linkage, and validated `_signal_entry` signal frames. |
| `adapter.py` | Intermediate models, value conversion, task/object tables, detail dispatch, system summaries. |
| `views.py` | Column contracts, object detail pairs, typed navigation cells, and heap views. |
| `diagnostics.py` | Bounded raw-memory walks, IPC and heap verdicts, and `rtt check`. |
| `commands.py` | The `rtthread` / `rtt` help tree, command configuration, and live name discovery. |

### `src/freertos/` — FreeRTOS adapter

| Module | Responsibility |
| -------- | --------------- |
| `layout.py` | `FreeRtosConfig`, `FreeRtosLayout`, config/DWARF probes, struct paths, version policy, and probe evidence. |
| `navigation.py` | Scheduler-list traversal and five-channel object discovery (MPU pool, registry, active lists, waiter hosts, user addresses). |
| `symbol_channel.py` | DWARF `info variables` declaration scan and symbol-channel resolution, including bounded array-element iteration for handle and static-buffer pools. |
| `stackpc.py` | Last PC projection from the selected saved-context profile. |
| `stack_frame_profile.py` | Saved-context ISA/ABI, symbol, configuration, and assembly save-layout evidence (proving VFP stacking from `PendSV_Handler` without requiring static `prvSetupFPU`, plus RISC-V linker relaxation) for verified ARM M-profile (`aapcs32`/`aapcs32-vfp`) and RISC-V (`10.3.x–11.3.1`, including V11.3.1 conditional FPU) profile selection. |
| `backtrace/riscv_trap_profile.py` | Pure compiled FreeRTOS RISC-V trap prologue, dispatch, and restore verification, including V11.3.1 conditional `mstatus.FS == Dirty` FPU save/restore blocks and trap-frame layout derivation. |
| `backtrace/unwind.py` / `backtrace/unwind_gdb.py` | Pure saved-context layouts (including dual RISC-V basic/FPU-dirty profiles selected by saved `mstatus.FS`), task selection, dual-segment MPU v2 syscall-stack bridge hooks, and backtrace entry. See [FreeRTOS backtrace reference](backtrace/freertos.md#freertos-backtrace-matrix). |
| `backtrace/unwind_context.py` | Bounded live and saved seeds, port scheduler evidence, Arm/RISC-V handler setup, and runtime switch-stage dispatch. |
| `backtrace/arm_scheduler_switch.py` | Pure compiled ARM M-profile (`ARM_CM0`, `ARM_CM3`, `ARM_CM4F`, `ARM_CM33_NTZ` basic/FPU, SMP literal-pool, and MPU v2 8/16-region profiles) assembly transition verification and stage classification, enriched with optional static `vTaskSwitchContext` offsets. |
| `backtrace/arm_scheduler_specs.py` | Pure compiled ARM M-profile port sequence specifications consumed by `arm_scheduler_switch.py`, including SMP two-word literal pools and MPU v2 8/16-region `program_mpu` blocks. |
| `backtrace/arm_switch_static.py` | Optional bounded static Thumb analysis extracting unique `vTaskSwitchContext` `pxCurrentTCB`/`pxCurrentTCBs` update or select-call offsets when statically provable. |
| `backtrace/riscv_scheduler_switch.py` | Pure compiled RISC-V assembly transition profiles (`xPortStartFirstTask`, `freertos_risc_v_trap_handler`) and optional static `vTaskSwitchContext` store partitioning across `10.3.x–11.3.1` port variants, including V11.3.1 `trap-prologue-fpu-saving` and `restore-fpu-popped` stages. |
| `backtrace/scheduler_seed_arm.py` | Owner-consistent seeds from classified ARM M-profile stages (basic/FPU, TCB contexts, save-copy partial saves, restore/first-start unstarted proofs). |
| `backtrace/scheduler_seed_riscv.py` | RISC-V owner-consistent scheduler/trap stage seed decoding, including clean/dirty FPU frame sizing and register offsets across prologue and restore stages. |
| `backtrace/switch_runtime.py` | Runtime stage classification inside compiled FreeRTOS `vTaskSwitchContext` from Arm handler stack/TCB alignment (single-core, SMP, MPU v2 TCB/syscall contexts) or RISC-V Machine-mode trap state and interrupted frames. |
| `objects.py` | Per-kind decode: software timers, event groups, stream/message buffers. |
| `heap.py` | Heap-1..5 snapshot, canary decode, free-list/linear walks with cross-check verdicts. |
| `adapter.py` | Task/object models, conversion, tables, summaries, `RtosAdapter` implementation. |
| `views.py` | Column contracts, vertical detail builders, merged detail tables. |
| `diagnostics.py` | Bounded consistency checks and `frt check`. |
| `commands.py` | The `freertos` / `frt` help tree, command configuration, and live name discovery. |

## Runtime Data Flows

Initialization selects the adapter and builds its layout before registration
(see [`rtos-adapter.md`](rtos-adapter.md)):

```text
gdr init -> RTOS version policy -> config probes/layout -> adapter
         -> printers/functions/api registration
```

Aggregate commands and machine-readable API operations share the same collectors
and typed presentation models (see [`runtime-output.md`](runtime-output.md)):

```text
rtt/frt command  -> shared coordinator -> active RtosAdapter -> presentation models -> formatting -> GDB stdout
gdr api / $gdr_json -> same collectors -> presentation models -> JSON response (inline or chunked)
```

Task backtraces resolve the task or halted context (before or after `gdr init`),
parse the loaded ELF's unwind sections, and step bounded frames (see
[`backtrace.md`](backtrace.md)):

```text
gdr backtrace [--max-depth N] [--json] / pre-init gdr api backtrace
  -> core.backtrace.unwind_gdb (live registers, stack/vector bounds, core.elf)
rtt/frt backtrace [<task>] / post-init gdr api backtrace
  -> active adapter (backtrace/unwind_gdb.py -> backtrace/unwind_context.py)
  -> core.backtrace.unwind_gdb -> core.elf -> core.backtrace.unwind
  -> frames + method + complete/stop_reason + messages
```

Native inspection stays separate:

```text
$gdr_task/$gdr_tasks/$gdr_object -> active adapter -> pure RTOS navigation -> raw gdb.Value
GDB p/bt/info -> registered LayoutPrinter -> SupportsStructs metadata -> GDB display
```

## Core Mechanisms

- **Unified routing through `RtosAdapter`**: Every renderer resolves state via
  `adapter.active()` so `src/core/` never branches on an RTOS name; `gdr reset`
  and `gdr init --force` clear session caches and pretty-printers cleanly (see
  [`rtos-adapter.md`](rtos-adapter.md)).
- **Typed presentation and JSON transport**: Adapters declare columns once via
  `ColumnSpec` and `Cell` so terminal alignment, elastic shrinking, byte units,
  capabilities, and `$gdr_json` / `$gdr_json_chunk` / `$gdr_dump` responses
  agree (see [`runtime-output.md`](runtime-output.md)).
- **Guarded target access and diagnostics**: `gdb_command_guard`,
  `gdb_function_guard`, and `TARGET_ACCESS_ERRORS` degrade recoverable target
  reads cleanly while `GDR_DEBUG` / `GDR_PROPAGATE_EXCEPTION` control verbose
  tracebacks (see [`gdb-bridge.md`](gdb-bridge.md) and
  [`config-and-debug.md`](config-and-debug.md)).

## Adapter Capability Comparison

Detailed version verification, heap/discovery limits, and target-by-target
backtrace matrices live in [`rtos-adapter.md`](rtos-adapter.md)
([RT-Thread](rtos-adapter/rtthread.md), [FreeRTOS](rtos-adapter/freertos.md))
and [`backtrace.md`](backtrace.md) ([RT-Thread](backtrace/rtthread.md),
[FreeRTOS](backtrace/freertos.md)).

| Debugging dimension | RT-Thread (`rtt`) | FreeRTOS (`frt`) |
| --- | --- | --- |
| **Versions and architectures** | `3.1.0–3.1.5`, `4.0.0–4.1.1` (ARM M-profile and Armv7-A 32-bit, RISC-V 32/64-bit; details in [RT-Thread adapter](rtos-adapter/rtthread.md)) | `10.3.0–11.3.x` (Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline separate SMP and MPU 32-bit; RISC-V 32/64-bit; details in [FreeRTOS adapter](rtos-adapter/freertos.md)) |
| **Object discovery** | Kernel global object registry plus the active timer lists | Six-channel evidence merge (MPU pool, registry, active lists, symbols, waiter hosts, user addresses); `Src` lists the channels and `Queue_t` identifies the queue kind (`?` when inferred) |
| **Task basics** | TCB keeps `Entry`; `Stack`/`Used`/`HighWater` always derivable; `Error` and `RemainingTick`; SMP `CPU`/`Bind` | No retained `Entry`; `Stack`/`Used`/`HighWater` need `pxEndOfStack`; `Runtime`, `WakeTick`/`BlockedOn`, `Notify[n]`; SMP `CPU`/`Affinity` |
| **Last PC (`stackpc.py`)** | Version/pointer-width slot (Cortex-A9/RV64) or verified saved-context profile (ARM M-profile integer/FPU, RISC-V); entry/call/code and Thumb-bit proof | Slot keyed by port evidence (build attributes and port symbols); code symbol plus ARM M-profile Thumb-bit proof |
| **Task backtrace (`backtrace`)** | Compiled port evidence selects integer/FPU saved contexts; EHABI/CFI/leaf/epilogue recover bounded saved/current chains; unstarted roots require retained entry and initial fill ([RT-Thread backtrace](backtrace/rtthread.md#rt-thread-backtrace-matrix)) | Armv6-M, Armv7-M/Armv7E-M (`CM4F` integer+FPU), Armv8-M Mainline (NTZ integer+FPU, separate SMP/MPU), RV32 and RV64 (including V11.3.1 conditional FPU); EHABI preferred, DWARF CFI, leaf/epilogue, and gap-only FP; other-core SMP reports `smp-no-context` ([FreeRTOS backtrace](backtrace/freertos.md#freertos-backtrace-matrix)) |
| **IPC and sync objects** | Semaphores, mutexes, events, mailboxes (with slot addresses), message queues, memory pools; unified `FIFO`/`PRIO` policy | Queue family (queues with FIFO item addresses and set membership, binary/counting semaphores, recursive mutexes), event groups with per-waiter conditions, stream/message/batch buffers |
| **Software timers** | Hard/soft and one-shot/periodic modes; registry vs. active-list `Src` evidence | Current/overflow epoch handling, symbolic IDs, daemon command-queue decode |
| **Heap (`heap` / `heap dump`)** | `small_mem`, `memheap`, `slab`; per-thread owner colours with `MEMTRACE`; walk-vs-counter accounting | `heap_1..5` (`heap_3` wraps `malloc`); no owner field so no per-task attribution; protector canary decode; free-list/linear cross-check |
| **Consistency checks (`check`)** | `all` (default): `system`, `heap`, `thread`, `timer`, six IPC kinds (name collisions, list integrity, block headers) | `all` (default): `system` (ready bitmaps, delay lists, unblock time), `heap`, `task`, queue family, `timer`, `eventgroup`, `streambuffer` |
