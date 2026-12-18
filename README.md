# GDR

English | [简体中文](README.zh-CN.md)

GDB helper framework for debugging RTOS-based embedded firmware.

GDR runs inside the GDB Python interpreter (no external runtime dependencies) and inspects halted targets non-intrusively through three layers, inspired by [GEF](#acknowledgements) and the [Asterinas GDB helper](#acknowledgements):

1. **RTOS command trees** — Each RTOS adapter registers a command tree (`rtt` or `frt`) for tasks, timers, IPC objects, heap reports and occupancy maps, consistency checks, stop-time watches, and backtraces.
2. **Pretty-printers** — Fold known kernel structs into one-line summaries whenever GDB prints a value (`p spi1_mtx`, or `p /r spi1_mtx` for raw fields).
3. **Convenience functions** — `$gdr_task()`, `$gdr_tasks()`, and `$gdr_object()` return target-native `gdb.Value` objects for standard GDB expressions.

GDR never resumes the target, invokes inferior calls, writes target memory, or auto-detects the RTOS. You select the RTOS and version explicitly with `gdr init <rtos> <version>`, while kernel config toggles are probed from ELF symbols and DWARF debugging information.

## Supported RTOS

| RTOS | Versions | ISA (backtrace & saved `PC`) | Details |
| --- | --- | --- | --- |
| RT-Thread | 3.1.x, 4.0.x, 4.1.x | Armv6-M/v7-M/v7E-M/v8-M Mainline (no SMP/MPU), Armv7-A, RV32/RV64 (no vendor extensions) | [Support matrix](docs/user/en/reference/support-matrix.md) / [adapter](docs/dev/rtos-adapter/rtthread.md) · [backtrace](docs/dev/backtrace/rtthread.md) |
| FreeRTOS | V10.3.0–V11.3.x | Armv6-M/v7-M/v7E-M/v8-M Mainline (SMP/MPU), RV32/RV64 (no vendor extensions) | [Support matrix](docs/user/en/reference/support-matrix.md) / [adapter](docs/dev/rtos-adapter/freertos.md) · [backtrace](docs/dev/backtrace/freertos.md) |

`task`, `timer`, `IPC`, and `heap` struct inspection use DWARF debugging information on any GDB target; unsupported ISAs report `N/A` for saved `PC`.

## Quick Start

Requires Python-enabled GDB (Python 3.10+) and an unstripped `.elf` built with `-g3 -gdwarf-4` (plus `-funwind-tables` for backtraces). Download the unified archive from [GitHub Releases](https://github.com/flespark/gdr/releases/latest) (`.zip` for Windows is covered in [Getting Started](docs/user/en/getting-started.md)):

```bash
curl -LO https://github.com/flespark/gdr/releases/latest/download/gdr-latest.tar.gz
tar -xzf gdr-latest.tar.gz
```

Load GDR in GDB and initialize your RTOS adapter:

```gdb
(gdb) source gdr/gdr.py
[gdr] GDR loaded. Run `gdr init <rtos> <version>` to initialise support.
(gdb) gdr init rtt 4.0.5
[gdr] RT-Thread support ready. Type 'rtt help' for commands.
(gdb) rtt system
(gdb) rtt tasks
(gdb) rtt backtrace
```

## Documentation

### User Guides

- [Documentation Home](docs/user/en/index.md) — Overview and navigation
- [Getting Started](docs/user/en/getting-started.md) — Prerequisites, downloads (macOS/Linux/Windows), and first session
- [Debugging Workflow](docs/user/en/guides/workflow.md) — Command trees, object lookup, pretty-printers, convenience functions, watches, and JSON API
- [Backtraces](docs/user/en/guides/backtrace.md) — Bare-metal & RTOS unwinding, stop reasons, and firmware build flags
- [Diagnostics & Heap Analysis](docs/user/en/guides/diagnostics.md) — `check`, `heap`, and `heap dump` bitmaps
- [VS Code Extension](docs/user/en/guides/vscode.md) — `GDB RTOS Views` setup, adapters, and settings ([extension README](vscode/README.md))
- [Support Matrix](docs/user/en/reference/support-matrix.md) — RTOS versions, ISA matrix, and operational limits

### Contributor Docs

- [Contributor Guide](AGENTS.md) — Repository layout, setup, and workflow commands
- [Architecture](docs/dev/architecture.md) — Layering, module routing, and per-file inventory
- [Runtime Output & JSON API](docs/dev/runtime-output.md) — Presentation models, CLI/help, JSON schema, and chunk transport
- [RTOS Adapters & Limits](docs/dev/rtos-adapter.md) and [Backtrace Matrices](docs/dev/backtrace.md) — Per-RTOS adapter contracts, verification matrices, and exclusions

## Acknowledgements

- [GEF](https://github.com/hugsy/gef)
- [Asterinas GDB helper](https://mp.weixin.qq.com/s/mntHv8Ax0SXcTksX1xiKxA)
- [pytest-embedded](https://github.com/espressif/pytest-embedded)

## License

Licensed under the [MIT License](LICENSE).
