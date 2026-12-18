# GDR

GDR is a GDB helper framework for debugging RTOS-based embedded firmware. It runs inside the GDB Python interpreter with no external runtime dependencies and inspects halted targets through DWARF debug information and ELF symbols.

## Design Guarantees

- **Non-intrusive inspection**: GDR inspects halted targets only. It never resumes or drives the target, invokes inferior functions, writes target memory, or scans raw stacks for candidate return addresses.
- **Explicit adapter selection**: GDR does not auto-detect the RTOS during initialization. You choose the RTOS and version explicitly with `gdr init <rtos> <version>` (or inspect target evidence first with `gdr probe`), while kernel feature toggles (SMP, heap allocator, IPC components) are probed from ELF symbols and DWARF debugging information.
- **Single source of data**: Interactive GDB commands, `gdr api` JSON responses, and the VS Code extension share the same collectors, so every view reports the same stopped snapshot.

## Three Debugging Layers

1. **RTOS commands** — Each adapter registers a dedicated command tree (`rtt` for RT-Thread, `frt` for FreeRTOS) that aggregates tasks, timers, IPC objects, heap state, consistency checks, and task backtraces.
2. **Pretty-printers** — Registered kernel structs fold into one-line summaries whenever GDB prints a value (for example, `p spi1_mtx`). Pass `/r` (`p /r spi1_mtx`) to view raw native struct fields.
3. **Convenience functions** — `$gdr_task()`, `$gdr_tasks()`, and `$gdr_object()` navigate kernel structures and return target-native `gdb.Value` objects so standard GDB expressions handle detailed field inspection.

## Documentation Map

### Tutorials & Guides

| Page | Purpose |
| --- | --- |
| [Getting Started](getting-started.md) | Verify Python-enabled GDB, download a release archive, load `gdr.py`, and run your first inspection. |
| [Debugging Workflow](guides/workflow.md) | Use command trees, object reference resolution, pretty-printers, convenience functions, stop-time watches, and the JSON API. |
| [Backtraces](guides/backtrace.md) | Run bare-metal and RTOS task backtraces, interpret unwind methods and stop reasons, and configure firmware build flags. |
| [Diagnostics & Heap Analysis](guides/diagnostics.md) | Run explicit consistency checks (`check`), read heap reports (`heap`), and generate heap occupancy maps (`heap dump`). |
| [VS Code Extension](guides/vscode.md) | Connect the `GDB RTOS Views` panel to supported debug adapters and configure stop-time refreshes. |

### Reference

| Page | Purpose |
| --- | --- |
| [Support Matrix](reference/support-matrix.md) | Supported RTOS versions, ISA coverage for backtrace and saved `PC`, and operational limits. |
| [GDR Bootstrap Reference](reference/generated/gdr.md) | Generated reference for top-level `gdr` subcommands. |
| [RT-Thread Command Reference](reference/generated/rtthread.md) | Generated reference for `rtt` commands, fields, options, and pretty-printers. |
| [FreeRTOS Command Reference](reference/generated/freertos.md) | Generated reference for `frt` commands, fields, options, and pretty-printers. |

### Contributor Documentation

Engineering specifications live in the GitHub repository outside the user manual:

- [Contributor Guide (`AGENTS.md`)](https://github.com/flespark/gdr/blob/main/AGENTS.md)
- [Architecture (`docs/dev/architecture.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/architecture.md)
- [RTOS Adapters & Limits (`docs/dev/rtos-adapter.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/rtos-adapter.md)
- [Task Backtrace & Verification Matrices (`docs/dev/backtrace.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md)
