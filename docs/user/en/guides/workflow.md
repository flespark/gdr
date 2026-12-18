# Debugging Workflow

Use `-h` or `--help` on a command path to open its help in GDB. For
example, `rtt bt -h` opens backtrace help and `frt heap dump --help` opens
image export help. `gdr init` rejects unknown options and `gdr reset`
rejects extra arguments before changing the active session.

This guide covers everyday RTOS debugging with GDR inside GDB: navigating command trees, looking up individual objects, using pretty-printers and convenience functions, adding stop-time watches, and querying the JSON API.

## Command Trees and Built-in Help

Each initialized adapter registers an RTOS-specific command prefix (`rtt` for RT-Thread, `frt` for FreeRTOS). Plural commands list every object of a kind in a table, and singular commands print one object as vertical `Key: Value` pairs:

```gdb
(gdb) rtt system
(gdb) rtt threads
(gdb) rtt thread main
(gdb) rtt mutexes
(gdb) rtt mutex mu0
```

```gdb
(gdb) frt system
(gdb) frt tasks
(gdb) frt task "Tmr Svc"
(gdb) frt queues
(gdb) frt queue cmd_q
```

Use interactive help inside GDB to inspect command usage, output columns, configuration prerequisites, and limitations:

```gdb
(gdb) gdr help
(gdb) rtt help
(gdb) rtt help threads
(gdb) frt help queues
```

For full command and field listings generated directly from GDR's help definitions, see:

- [GDR Bootstrap Reference](../reference/generated/gdr.md)
- [RT-Thread Command Reference](../reference/generated/rtthread.md)
- [FreeRTOS Command Reference](../reference/generated/freertos.md)

## Object Reference Resolution

Singular commands (`<rtos> <object> <target>`), watches, backtraces, and convenience functions resolve `<target>` through a consistent three-tier order:

1. **Exact object name** — Matches a kernel registry name, task name, or timer name (for example, `main` or `Tmr Svc`). Enclose names containing whitespace in double quotes, as in `frt task "Tmr Svc"`.
2. **C symbol name** — Matches a statically defined kernel struct or a pointer/handle variable (for example, `spi1_mtx` or `xWorkQueue`).
3. **Explicit target address** — Matches a `0x`-prefixed hexadecimal or decimal address (for example, `0x600b9cdc`).

If multiple distinct objects match a name or symbol, GDR refuses to guess and prints an ambiguity diagnostic listing the conflicting addresses so you can pass a unique symbol or address.

## Pretty-Printers

After `gdr init`, GDR registers GDB pretty-printers derived from the active adapter's struct layouts. Printing a known kernel struct folds it into a one-line summary:

```gdb
(gdb) p spi1_mtx
$1 = Mutex(name="spi1_mtx", policy=PRIO, value=0, original_priority=20, hold=1, owner="main")

(gdb) p rx_sem
$2 = Semaphore(name="rx_sem", policy=FIFO, value=3)

(gdb) p pm_task
$3 = Thread(name="pm_task", sp=<pm_task_entry+0x12c>, entry=<pm_task_entry>, stack_size=2048, stat=READY, current_priority=5, init_priority=5)
```

- Pass `/r` to bypass GDR's pretty-printer and inspect the raw native struct layout:

  ```gdb
  (gdb) p /r spi1_mtx
  ```

- List every registered printer and its summary fields with `rtt help pretty-printers` or `frt help pretty-printers` (or browse the generated [RT-Thread](../reference/generated/rtthread.md) and [FreeRTOS](../reference/generated/freertos.md) references).

## Convenience Functions

Convenience functions handle kernel navigation and return target-native `gdb.Value` objects so you can inspect arbitrary fields with standard GDB expressions:

| Function | Returns | Example |
| --- | --- | --- |
| `$gdr_task(target)` | Target-native task `gdb.Value` (or `0` when absent) | `p $gdr_task("worker1").stat` |
| `$gdr_tasks()` | Target-native pointer array of scheduler tasks | `p *$gdr_tasks()[0]` |
| `$gdr_object(kind, target)` | Target-native object `gdb.Value` (or `0` when absent) | `p $gdr_object("semaphore", "my_sem")` |

All three functions accept object names, C symbols, or target addresses through the same three-tier resolver used by CLI commands and never call inferior code.

## Stop-Time Watches

`<rtos> watch` automatically prints selected tables, singular object details, or bounded backtraces every time the target stops. Like GDB's `display`, it prints on stop and never sets hardware watchpoints or halts the target itself.

```gdb
(gdb) rtt watch tasks
(gdb) rtt watch mutex mu0
(gdb) rtt watch backtrace worker1 --max-depth 8
(gdb) rtt watch
```

```gdb
(gdb) frt watch queues
(gdb) frt watch bt --max-depth 8 "Tmr Svc"
```

- Running bare `<rtos> watch` lists active watches with their index and display label.
- The `bt` alias works after `watch` and `unwatch`. Omitting the task name in `watch backtrace` unwinds the current halted core on each stop.
- A singular object or named backtrace target must exist when the watch is added. GDR re-resolves it on every stop so a later detach reports `gone` instead of reading a stale address.
- Remove watches individually or clear all at once:

  ```gdb
  (gdb) rtt unwatch mutex mu0
  (gdb) rtt unwatch backtrace worker1
  (gdb) rtt unwatch --all
  ```

- Watches are session state and are cleared automatically by `gdr reset`. Keep watched tables narrow when GDB pagination (`set pagination on`) is enabled.

## Machine-Readable JSON API

GDR uses the same collectors for text commands and JSON responses. Responses follow GDR's versioned JSON schema.

```gdb
(gdb) gdr api probe
(gdb) gdr api tasks --json
(gdb) gdr api snapshot --no-heap --out /tmp/snapshot.json
```

- **CLI command**: `gdr api <subcommand> [args...] [--json] [--out <path>]` prints pretty-formatted JSON by default, compact single-line JSON with `--json`, or writes directly to a file with `--out`.
- **Convenience functions** (available immediately after `source gdr.py`):
  - `$gdr_json(operation, ...)` — Returns the compact JSON response inline, or a chunked-transport metadata frame when the payload exceeds the inline limit.
  - `$gdr_json_chunk(index, operation, ...)` — Fetches frame `0` (metadata with `total` and `sha256`) and base64 frames `1..total` from a frozen stop-generation snapshot.
  - `$gdr_dump(path, operation, ...)` — Writes the compact JSON response to `path` and returns the byte count (or `-1` on error).

- **Before `gdr init`** use `probe` or `backtrace` (`bt`). Other subcommands return `error.code = "not_initialized"`.
- **After `gdr init`** the subcommands also include `system`, `tasks`, `objects` (`list`), `detail <kind> <target>`, `table <kind>`, `heap`, `heap-dump`, `check` (`checks`), `capabilities`, and `snapshot [--no-heap] [--no-details]`.
- Unknown API operations return `error.code = "unknown_verb"` after initialization. The error message lists the available operations.

For the JSON schema and chunk transport, see [Runtime Output (`docs/dev/runtime-output.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/runtime-output.md#json-schema-and-chunked-transport).
