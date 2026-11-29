# Shared RTOS engine design

## Context

Both command trees expose routing metadata in `HelpTree`. Both version gates
read an adapter-specific version and presence markers. Both GDB backtrace
adapters construct fenced stack segments and call the bounded unwind driver.

## Goals / Non-Goals

- Preserve command names, aliases, usage diagnostics, target verdicts,
  registration order, backtrace frames, and stop reasons.
- Keep kernel names, port evidence, and target ownership in the adapters.
- Keep the existing GDB and JSON entry points. Add no autodetection or
  target execution.

## Decisions

- Cache command routes and completion specifications at construction. The
  adapters supply active help layouts, live names, check renderers, and name
  grammar. A second registration step installs the alias and can be retried.
- Pass version policy and evidence readers to the common gate. Bootstrap
  descriptors supply adapter factories and messages, with active-session
  publication following printer, convenience function, API, and command
  registration.
- Share task context, segment creation, and handler results in the task unwind
  pipeline. Each adapter's `backtrace/unwind_context.py` resolves seeds and
  handler evidence for `backtrace/unwind_gdb.py`. The entry modules select
  tasks and call the shared report driver. RT-Thread applies the exit root
  before handler setup and disables Armv7-A frame-pointer fallback.
  FreeRTOS applies the exit root after handler setup.
- RT-Thread layout and navigation own 3.1.x/4.x IPC, SMP, and heap decisions.
  FreeRTOS layout, navigation, and heap inspection own 10.x/11.x MPU, SMP,
  trace, allocation, and heap decisions. The shared command layer receives
  their existing tables and diagnostics.
- The Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline, Armv7-A, RV32, and RV64
  rows in the existing adapter matrices retain their individual context
  decisions. For example, RT-Thread Armv7-A keeps its saved-context gate, and
  E310 retains its nested-trap rejection when the port has no stacked EPC.
  FreeRTOS Armv8-M SMP/MPU retains its selected-core check and handler
  exclusion. FreeRTOS Armv6-M retains its fault refusal.
- A shared RTOS or port discriminator would tie the common code to the current
  implementations. Adapter callbacks preserve the individual evidence order.

## Risks / Trade-offs

Command help and watch labels are externally visible, and registration can
fail after a GDB command exists but before its alias does. Unit and real GDB
tests pin those outcomes. Task tests exercise both seed origins and unwind
stops. The QEMU/GDB smoke matrix exercises the available port fixtures.

## Verification scope

| Adapter and kernel profiles | Existing command and version evidence |
| --- | --- |
| RT-Thread 3.1.x and 4.x | `layout.py` verifies the version and resolves IPC and heap configuration. `navigation.py` owns the object registry. |
| FreeRTOS 10.x and 11.x | `layout.py` verifies the version and resolves SMP, MPU, trace, and allocation configuration. `navigation.py` and `heap.py` own object discovery and heap manager evidence. |

The supported and excluded backtrace contexts for each ISA and port stay
defined by the [RT-Thread](../../../docs/dev/boundaries/rtthread.md#rt-thread-backtrace-matrix)
and [FreeRTOS](../../../docs/dev/boundaries/freertos.md#freertos-backtrace-matrix)
matrices. Tests exercise task seeds, exception segments, and their refusal
paths on both sides of the shared driver.
