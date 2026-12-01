# Standard-library parsing for GDR commands

## Why

The bootstrap and adapter command trees share a dispatch model, but their
argument handling still spans separate branches for root options, object names,
watches, backtraces, and heap export. A standard-library parser can validate
those arguments from the same command definitions that drive in-GDB completion.

## What Changes

- Build cached `argparse` parsers for `gdr`, `rtthread`/`rtt`, and
  `freertos`/`frt` from explicitly registered commands and handlers. Borrow
  Python Fire's mapping of named command groups to callables.
- Use structured GDR help for `help [topic]` and for `-h`/`--help` on
  registered command paths. Complete aliases, options, and live object names
  from the same definitions that govern dispatch.
- Reject unrecognized options on `gdr init` and surplus arguments on
  `gdr reset` before initialization, reinitialization, or reset can change
  session state. Preserve valid existing invocations, output contracts, and
  the exact spelling of quoted object names. Require double quotes around
  object names containing whitespace and accept depth flags on either side.
- Keep the GDB Python runtime dependency-free. The change excludes automatic
  callable discovery, target inspection policy, and JSON protocol changes.
- Evaluate design quality and functional coverage against the OpenSpec in
  `~/Project/gdr-eval-cli-v2`. Use Phase 2 as the compatibility reference for
  behaviors outside the specified grammar changes.

## Capabilities

### New Capabilities

- `gdb-command-parsing` defines help, completion, argument rejection, and
  transport delegation in the GDB command trees.

### Modified Capabilities

None. The in-flight `rtos-runtime-dispatch` change owns target version gating,
registration, and unwind behavior.

## Impact

`core/cli.py` owns bootstrap and adapter parsing, GDB registration, help and
completion. `gdr.py` supplies bootstrap operations. Adapter command
declarations describe which diagnostic scopes accept an object selector. The `gdr api` wrapper retains its transport
options and delegates operation arguments to the existing API handlers. The
convenience functions, JSON schema, VSCode bootstrap and transport, and
RTOS-specific collectors remain outside the migration.

| RTOS and version range | Configuration coverage |
| --- | --- |
| RT-Thread 3.1.0–3.1.5 | Older object type mapping and configured IPC and heap support. |
| RT-Thread 4.0.0–4.1.1 | IPC enabled and disabled, heap manager selection including no heap, and SMP/UP fields when the layout exposes them. |
| FreeRTOS 10.x from 10.3.0 | Trace and registry enabled and disabled, static and dynamic allocation, and selected heap managers. |
| FreeRTOS 11.0.0–11.3.x | Single-core, SMP and MPU layouts, trace and registry configuration, and selected heap managers. |

The same grammar applies across each adapter's supported kernel configurations.
The change affects backtrace command arguments and help, while frame recovery
continues to follow the existing adapter and ISA contracts.
