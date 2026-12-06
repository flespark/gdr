# VS Code Extension

**GDB RTOS Views** (`flespark.gdb-rtos-views`) brings GDR's live RTOS state, consistency verdicts, and heap occupancy map into a VS Code panel without duplicating any kernel decoding logic.

## How It Works

Data flows through four layers: **VS Code panel -> debug adapter -> GDB / GDR -> halted target**.

- **GDB** owns the target connection, symbols, memory reads, and run/halt control, and runs GDR inside its embedded Python interpreter.
- **The debug adapter** launches GDB and handles breakpoints and stepping. The extension injects GDR's loader into the adapter's launch commands and queries GDR through DAP `evaluate` (the same channel used by watch expressions) or via a temporary JSON file for very large payloads.
- **GDR** executes all kernel walks and returns one JSON snapshot response per stop. Because CLI commands and the JSON API share collectors, panel tables match `rtt` and `frt` terminal output. Nothing is read while the target runs, and no target memory is written.
- **The extension** runs the first-stop lifecycle (Python check, load `gdr.py`, probe, initialize) and renders the panel. When `gdr probe` returns one unambiguous `exact` match and `gdr.autoInit` is enabled, the extension initializes automatically; otherwise it prompts with the probe evidence and caches your choice per launch configuration.

## Prerequisites

1. **Python-enabled GDB**: Configure your debug adapter to launch a GDB built with Python 3.10+ (for xPack toolchains, select the `-py3` binary such as `arm-none-eabi-gdb-py3`).
2. **Unstripped `.elf`**: Build firmware with DWARF debugging information (`-g3 -gdwarf-4`, `-funwind-tables` for backtraces; see [Firmware Build Requirements](backtrace.md#firmware-build-requirements)).
3. **Tracker extension (`mcu-debug.debug-tracker-vscode`)**: Installed automatically as a declared dependency.

### Why `mcu-debug.debug-tracker-vscode` Is Required

VS Code's built-in debug API does not expose debug-adapter stop/run transitions or the first stopped stack frame to third-party views. `mcu-debug.debug-tracker-vscode` provides `started` (open the tab), `first-stack-trace` (refresh once per stop without polling), `running` (mark the displayed snapshot stale), and `terminated` (clean up and close). If the tracker extension is missing or unrecognized, GDB RTOS Views reports an explicit startup error rather than leaving an empty panel.

## Supported Debug Adapters

The extension injects `source gdr.py` using the launch configuration key each adapter reads:

| Adapter | Loader injection key | GDB binary setting | Verification status |
| --- | --- | --- | --- |
| `cortex-debug` | `postLaunchCommands` / `postAttachCommands` | `gdbPath` | Verified on real targets |
| `cppdbg` | `setupCommands` (Eclipse-style entries) | `miDebuggerPath` | Verified on real targets |
| `stlinkgdbtarget` (STM32Cube ST-LINK GDB Server) | `initCommands` | `gdb` | Extension path and adapter contract verified on QEMU; ST device lookup and physical probe not exercised |
| `gdbtarget` | `initCommands` | `gdb` | Mapped from adapter documentation; not yet exercised |
| `jlinkgdbtarget` | `setupCommands` | `gdb` | Not verified |
| `probe-rs-debug`, `cspy` | — | — | Refused (no GDB console to host GDR) |

When a session uses an unsupported adapter or a GDB without Python, the extension opens a tab explaining why GDR cannot attach.

## Using the GDR Panel

Open the **GDR** panel container or run `GDR: Open RTOS Views` from the Command Palette. Available palette commands are `GDR: Open RTOS Views`, `GDR: Refresh RTOS Views`, and `GDR: Show Adapter Status`.

- **Session tabs & System row**: One tab per active debug session, with a top System summary showing the current task, tick count, scheduler state, and heap status.
- **Object cards & diagnostics**: One card per object kind (tasks, timers, heap, and IPC kinds), including consistency verdict columns when checks fail or skip, plus hint bars for GDR warnings and build advice.
- **Heap occupancy map**: The heap card displays the same colour-coded bitmap as `<rtos> heap dump`, with an interactive hover readout showing block address, size, state, and owner.
- **Display selection & layout**: Toggle visible tables and columns with the **Display selection** checklist (unavailable tables appear greyed out). Drag cards and columns to reorder them and drag column edges to resize; layout preferences persist per workspace.
- **Change highlighting**: Values that changed since the previous stop highlight in your VS Code theme's number colour.
- **Source & memory navigation**:
  - Clicking a source location resolves the debug-info path against your workspace and jumps directly to the file and line.
  - Clicking a hexadecimal address opens the `mcu-debug.memory-view` extension at that address (if `mcu-debug.memory-view` is not installed, the panel shows an install hint).

## Settings Reference

| Setting | Default | Meaning |
| --- | --- | --- |
| `gdr.runtimePath` | `""` | Directory containing `gdr.py`. Leave empty to use the bundled runtime, or point to a local GDR checkout's `src` directory for development. |
| `gdr.rtos` | `""` | Adapter to initialize (`""`, `"rtthread"`, or `"freertos"`), overriding `gdr probe` when set together with `gdr.version`. |
| `gdr.version` | `""` | Exact RTOS version to initialize alongside `gdr.rtos` (registers with `--allow-unverified` if needed, showing any caveat as a hint). |
| `gdr.autoInit` | `true` | Automatically initialize at the first stop when `gdr probe` returns an unambiguous `exact` result. |
| `gdr.refreshOnStop` | `true` | Refresh the panel on every target stop; disable to refresh only on init or manually via the refresh button. |
| `gdr.refreshHeaps` | `true` | Include the heap walk on every refresh (disable to reduce stop latency on large heaps). |
| `gdr.refreshDetails` | `true` | Include per-kind detail tables on every refresh (disable to reduce stop latency when many IPC objects exist). |
| `gdr.recordSnapshotsDir` | `""` | Directory where each applied refresh writes its JSON snapshot for offline analysis or bug reports. Empty disables recording. |
| `gdr.snapshotTransport` | `"evaluate"` | `"evaluate"` transfers snapshot responses via DAP `evaluate` (inline or base64 chunks); `"file"` writes to a temporary file via GDB (`gdr api snapshot --json --out <tmp>`) and reads it back. GDR falls back to `"file"` automatically if an adapter cannot carry an `evaluate` payload. |

## Known Limits

- **Filesystem visibility for `file` transport**: The `"file"` transport requires the extension host to read the filesystem that GDB writes to. This works for local GDB sessions, remote `gdbserver` sessions driven by a local GDB, and Remote-SSH / Dev Containers (where the extension runs beside GDB), but does not work when GDB runs inside a separate filesystem namespace such as WSL with a Windows VS Code host.

## Extension Development

For building, vendoring the bundled GDR runtime, running schema checks, and packaging a `.vsix`, see [VS Code Extension README (`vscode/README.md`)](https://github.com/flespark/gdr/blob/main/vscode/README.md).
