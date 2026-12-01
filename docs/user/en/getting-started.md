# Getting Started

This guide takes you from verifying GDB prerequisites to inspecting a halted RTOS firmware image with GDR.

## Prerequisites

### 1. Python-enabled GDB (Python 3.10+)

Verify the Python interpreter embedded in the GDB binary you use for debugging:

```bash
gdb --nx --quiet --batch -ex 'python import sys; print(sys.version)'
```

Supported configurations run Python 3.10 or newer inside GDB. Older Python builds are untested.

- **ARM and RISC-V prebuilt toolchains**: Download from [xPack Dev Tools](https://github.com/xpack-dev-tools/) and use the Python-enabled binary (for example, `arm-none-eabi-gdb-py3`).
- **Custom builds**: Configure GDB from source with `./configure --target="<target-triple>" --enable-targets=all --with-python`.
- **Installation tips**: See [Installing GDB for ARM | Interrupt](https://interrupt.memfault.com/blog/installing-gdb#summary-of-strategies).

### 2. Unstripped Firmware ELF with DWARF Info

Attach GDB to an unstripped `.elf` containing DWARF debug types and ELF symbols. Flashing a stripped `.bin` or `.hex` to the target is fine, provided GDB loads the matching unstripped `.elf`.

For version verification and full backtraces, compile firmware with `-g3 -gdwarf-4` and `-funwind-tables` (see [Firmware Build Requirements](guides/backtrace.md#firmware-build-requirements)).

## Download GDR

Download the unified release archive (containing both RT-Thread and FreeRTOS adapters) from [GitHub Releases](https://github.com/flespark/gdr/releases/latest).

On macOS or Linux:

```bash
curl -LO https://github.com/flespark/gdr/releases/latest/download/gdr-latest.tar.gz
tar -xzf gdr-latest.tar.gz
cd gdr
```

On Windows (PowerShell):

```powershell
Invoke-WebRequest https://github.com/flespark/gdr/releases/latest/download/gdr-latest.zip -OutFile gdr-latest.zip
Expand-Archive -Path .\gdr-latest.zip -DestinationPath .
Set-Location .\gdr
```

## Load and Initialize in GDB

Attach GDB to your halted target with symbols loaded (`file firmware.elf`), then source `gdr.py`:

```gdb
(gdb) source /path/to/gdr/gdr.py
[gdr] GDR loaded. Run `gdr init <rtos> <version>` to initialise support.
```

If you are unsure which RTOS version the ELF exports, inspect target evidence without initializing an adapter:

```gdb
(gdb) gdr probe
```

Initialize the RTOS adapter by passing the RTOS name (`rtthread` / `rtt` or `freertos` / `frt`) and exact kernel version (for example, `4.0.5` for RT-Thread or `11.1.0` for FreeRTOS):

```gdb
(gdb) gdr init rtt 4.0.5
[gdr] setting up RT-Thread v4.0.5...
[gdr]   config: smp: enable, cores: 2, heap: small_mem, semaphore: enable, mutex: enable, event: enable, mailbox: enable, messagequeue: enable, mempool: enable, timer-soft: enable, memtrace: enable
[gdr]   layout: 11 structs, 2 list hooks
[gdr] rtthread commands registered (alias: rtt)
[gdr] RT-Thread support ready. Type 'rtt help' for commands.
```

Useful initialization options:

- `gdr init <rtos> auto` — Uses the version reported by `gdr probe` only when exactly one unambiguous `exact` match exists.
- `gdr init <rtos> <version> --force` — Replaces an already initialized adapter without restarting GDB.
- `gdr init <rtos> <version> --allow-unverified` — Registers even when no expected RTOS symbol matches the target (for modified or partially stripped kernels). Successful API responses include the override in `warnings`.
- `GDR_RTOS` and `GDR_VERSION` environment variables — Allow non-interactive launchers to load and initialize an adapter automatically when sourcing `gdr.py`.
- `gdr reset` — Drops the active adapter, clears session caches, and removes active watches.

## Run Your First Inspection

Check overall system health, task state, and heap counters (replace `rtt` with `frt` on FreeRTOS):

```gdb
(gdb) rtt system
   Current task: main
    Task number: 24
     Tick count: 103
Scheduler state: Unlocked
          Ready: 17
        Suspend: 6
        Running: 1
...
 Heap allocator: small_mem
      Heap used: 16108 B
     Heap total: 7630516 B
    Heap status: good
```

List every task with priority, stack usage, watermark, and saved `PC`:

```gdb
(gdb) rtt tasks
Name          State    Prio  BasePrio  PC                      SP          Stack  Used  HighWater  Entry                      CPU  Bind  Addr
------------  -------  ----  --------  ----------------------  ----------  -----  ----  ---------  -------------------------  ---  ----  ----------
locker        Ready    20    20        <locker_entry>          0x600a1498  1024   76    76         <locker_entry>             N/A  N/A   0x600a40e4
tshell        Ready    20    20        <finsh_thread_entry>    0x600bcbe8  4096   76    76         <finsh_thread_entry>       N/A  N/A   0x600bbb78
main *        Running  10    10        <main+2556>             0x600b9b80  2048   212   752        <main_thread_entry>        0    N/A   0x600b9398
```

Run `rtt help` or `frt help` at any time to browse available commands, fields, configuration prerequisites, and limitations inside GDB.

## Next Steps

- Learn daily inspection, watches, pretty-printers, and convenience functions in [Debugging Workflow](guides/workflow.md).
- Unwind halted and saved task stacks in [Backtraces](guides/backtrace.md).
- Run consistency checks and generate heap occupancy maps in [Diagnostics & Heap Analysis](guides/diagnostics.md).
- Use the graphical panel inside VS Code with [VS Code Extension](guides/vscode.md).
- Check verified kernel versions and ISAs in [Support Matrix](reference/support-matrix.md).
