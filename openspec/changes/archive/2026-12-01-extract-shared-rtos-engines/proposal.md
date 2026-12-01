# Extract shared RTOS engines

## Why

Both adapters implement the same GDB command dispatch, version gate, registration
sequence, and task backtrace assembly. These paths require parallel maintenance
even when kernel policies agree.

## What Changes

- Derive shared command dispatch and completion from each adapter's help tree.
- Share version validation, target verdicts, and entry-point registration.
- Share GDB task unwind assembly and scheduler evidence primitives while keeping
  target ownership, saved-frame decoding, and port-specific guards in adapters.

## Capabilities

### New Capabilities

- `rtos-runtime-dispatch` defines command, registration, and task unwind contracts.

### Modified Capabilities

None.

## Impact

Affects `gdr.py`, `core/commands.py`, `core/version.py`, `core/backtrace/`, and the
RT-Thread and FreeRTOS command, layout, and backtrace adapters. The version and
configuration axes are RT-Thread 3.1.x and 4.x (SMP, IPC, heap managers) and
FreeRTOS 10.x and 11.x (SMP, MPU, trace, allocation mode, heap managers). The
saved/live, unstarted, IRQ/trap, fault, and scheduler contexts retain the
support and exclusions in the [RT-Thread matrix](../../../docs/dev/boundaries/rtthread.md#rt-thread-backtrace-matrix)
and the [FreeRTOS matrix](../../../docs/dev/boundaries/freertos.md#freertos-backtrace-matrix).
The change adds no kernel, board, ISA, or execution-context support.
