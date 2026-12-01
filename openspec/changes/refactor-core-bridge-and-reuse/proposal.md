# Proposal

## Why

GDB target access, session source resolution, terminal rendering, and macro
lookup share a module and private imports. Equivalent adapter operations
also use different target readers, so a fix to one path can miss its sibling.

## What Changes

- Keep source path resolution and its session cache in `core/source_paths.py`.
  Derive search roots from GDB session information and keep editor
  configuration out of the runtime.
- Put terminal width and output in `core/printers.py`, command and function
  exception guards in `core/gdb_bridge.py`, and macro lookup in
  `core/gdb_macros.py`. Route session invalidation through the entry point.
- Reuse bounded conversion, memory, display, and RISC-V instruction helpers
  in the adapter call sites identified in the repair plan.
- Align RT-Thread detail builders and heap findings with their FreeRTOS
  counterparts. Remove superseded private imports and update module inventories.
- Preserve existing public commands, JSON responses, pretty-printer output,
  and verified unwind profiles. Scheduler orchestration and adapter startup
  remain outside this change.

## Capabilities

### New Capabilities

- `halted-target-inspection` — target reads, macro probing, output, and
  session state contracts shared by both RTOS adapters.

### Modified Capabilities

## Impact

Both adapters, `core/`, `gdr.py`, and the Python tests use the shared
contracts. The extension receives JSON responses with the same fields.

### Backtrace qualification

The cells refer to GDR configurations represented in the fixture and oracle
suites. Profile selection and exclusions follow
[RT-Thread boundaries](../../../docs/dev/boundaries/rtthread.md) and
[FreeRTOS boundaries](../../../docs/dev/boundaries/freertos.md).

| ISA and execution context | RT-Thread | FreeRTOS |
| --- | --- | --- |
| Armv6-M task, first start, IRQ | Supported | Supported |
| Armv6-M precise fault recovery | Excluded (ISA architectural limit) | Excluded (ISA architectural limit) |
| Armv7-M task, scheduler, IRQ, precise fault | Supported | Supported |
| Armv7E-M integer/FPU task, scheduler, IRQ, precise fault | Supported | Supported |
| Armv8-M Mainline single-Secure task, scheduler, IRQ, precise fault | Supported on NTZ fixtures | Supported on NTZ fixtures |
| Armv8-M SMP/MPU integer saved context | Deferred | Supported on verified SMP/MPU fixtures |
| Armv7-A integer saved task, RT-Thread 4.0.5 | Supported | Deferred |
| RV32/RV64 integer task, scheduler transition, M-mode direct trap | Supported on E310/virt64 fixtures | Supported on virt32/virt64 fixtures |
| RV32 E310 nested interrupted EPC | Excluded (board/fixture limit) | Deferred |
| Unverified profiles, including RISC-V extension state | Deferred | Deferred |

### Kernel inspection qualification

| Adapter | Kernel versions / config toggles | Scope |
| --- | --- | --- |
| RT-Thread | 3.1.x and 4.x, SMP markers, absent IPC, allocator and alignment variants, upward stack growth | Existing config-selected fields, heap findings, waiter summaries, and version evidence |
| FreeRTOS | Supported 10.x and 11.x, SMP/MPU, trace/static and optional objects, heap_1 through heap_5 | Existing discovery channels, version and allocator macro evidence, object detail and list checks |
