# Configuration and Debug Utilities

Strictly RTOS-agnostic reference for GDR's shared `GDR_*` constants,
non-interactive bootstrap environment variables, and debug/exception toggles.
Per-file module ownership lives in [`architecture.md`](architecture.md).

## Shared `GDR_*` Constants

All core configuration constants use the `GDR_` prefix so star imports cannot
collide with adapter or target symbols. They are organized into five functional
groups:

### Debug and exception switches

| Constant | Default | Contract |
| --- | --- | --- |
| `GDR_DEBUG` | `False` | Master switch for verbose exception diagnostics; read via `is_debug()` in the GDB bridge. Kept as a source constant so behavior stays deterministic and testable without environment plumbing. |
| `GDR_PROPAGATE_EXCEPTION` | `False` | Read via `propagate_exception()`. Meaningful only when `GDR_DEBUG` is `True`; re-raises unexpected exceptions after printing the diagnostic so defects propagate to GDB or unit tests. |

### Target traversal and string safety limits

| Constant | Default | Contract |
| --- | --- | --- |
| `GDR_MAX_TRAVERSAL_COUNT` | `4096` | Upper bound on intrusive-list and registry walks. Guards against corrupted or cyclic lists hanging GDB; truncated walks emit a warning and report incomplete results. |
| `GDR_MAX_CSTRING_LENGTH` | `256` | Upper bound in bytes for bounded `char*` reads so unterminated or corrupt target pointers cannot read unbounded memory. |

### Table layout and terminal formatting defaults

| Constant | Default | Contract |
| --- | --- | --- |
| `GDR_DEFAULT_TERMINAL_WIDTH` | `120` | Fallback column width when neither GDB `set width` nor the host terminal reports a width. |
| `GDR_TABLE_COLUMN_GAP` | `2` | Spaces inserted between adjacent rendered table columns. |
| `GDR_MIN_ELASTIC_COLUMN_WIDTH` | `5` | Minimum rendered width for an elastic text column so the truncation suffix stays visually distinct even when the column header is shorter. |
| `GDR_TABLE_TRUNCATION_SUFFIX` | `".."` | Suffix appended to elastic text cells truncated to fit the active terminal width. |

### Heap occupancy map pixel budget

| Constant | Default | Contract |
| --- | --- | --- |
| `GDR_HEAP_MAX_PIXEL_WIDTH` | `800` | Upper bound on heap occupancy map width in pixels; shared by grid column sizing and legend line wrapping so both stay within one width budget. |
| `GDR_HEAP_MIN_PIXEL_WIDTH` | `200` | Lower bound on heap occupancy map width in pixels so narrow arenas remain legible and interactive. |

### Machine-readable API contract and transport

| Constant | Default | Contract |
| --- | --- | --- |
| `GDR_API_SCHEMA_VERSION` | `3` | Version of the JSON schema and chunk transport protocol. Increments only on breaking changes to response fields or chunk framing, independent of GDR's release version. |
| `GDR_API_INLINE_LIMIT` | `2048` | Maximum character length returned inline by `$gdr_json`; larger payloads switch to chunked evaluate transport so GDB print-element limits and MI varobj truncation do not clip responses. |
| `GDR_API_CHUNK_SIZE` | `128` | Base64 characters per `$gdr_json_chunk` frame; kept below GDB's default `set print elements` limit (`200`) without altering session print settings and free of characters that require evaluate escaping. |

## Non-Interactive Bootstrap Environment Variables

When `src/gdr.py` is sourced inside GDB, `initialize()` reads two optional
environment variables for non-interactive launchers (interactive sessions use
`gdr init <rtos> <version>` instead):

| Variable | Role |
| --- | --- |
| `GDR_RTOS` | Explicit RTOS adapter selector (or supported alias). |
| `GDR_VERSION` | Explicit target kernel version string. |

Bootstrap rules:

1. **Neither variable set**: GDR registers the `gdr` bootstrap command tree,
   adapter probes, API transport functions, and session event hooks, then prints
   an informational banner waiting for `gdr init <rtos> <version>`.
2. **Only one variable set**: GDR prints a warning stating that both `GDR_RTOS`
   and `GDR_VERSION` are required for automatic initialization, displays the
   bootstrap help text, and leaves no active adapter.
3. **Both variables set**: GDR invokes `_setup_rtos(rtos, version, allow_unverified=False)`
   directly — the same explicit verification and adapter setup path as
   `gdr init <rtos> <version>`, except `GDR_RTOS` must be lowercase and
   `GDR_VERSION` must be an explicit version string (not `auto`). If setup or
   verification fails, GDR remains loaded without an active adapter and prints
   a prompt to run `gdr init <rtos> <version>`.
4. **Module import vs. GDB script load**: Environment-based initialization runs
   only when sourced as `__main__` inside GDB; importing `src/gdr.py` in host
   unit tests skips `initialize()`.

### Heap Occupancy Map Output Override

`GDR_HEAP_IMAGE` optionally overrides the heap occupancy map output mode in
`output_mode()`: accepted values (case-insensitive) are `iterm`, `kitty`, and
`file`. When unset or set to any other value, GDR auto-detects `iterm` from
`TERM_PROGRAM=iTerm.app`, `kitty` from `KITTY_WINDOW_ID` or `TERM=xterm-kitty`,
and otherwise writes a PNG file (`file`).

## Debug and Exception Diagnostics Behavior

Exception handling in command bodies and convenience functions is governed by
`GDR_DEBUG` and `GDR_PROPAGATE_EXCEPTION` through the GDB bridge's
`is_debug()` and `propagate_exception()` accessors:

- **Default (`GDR_DEBUG = False`)**: Recoverable target read errors
  (`gdb.error`, `gdb.MemoryError`) warn in commands or raise `gdb.GdbError` in
  convenience functions. Unexpected Python exceptions print a one-line
  `Type: message` diagnostic in commands or convert to `gdb.GdbError` in
  convenience functions.
- **Debug enabled (`GDR_DEBUG = True`)**: Unexpected exceptions print the full
  exception summary, reversed stacktrace with best-effort source lines, and
  GDB/Python/OS versions via `show_last_exception()`. Commands then return
  `None`, while convenience functions still raise `gdb.GdbError`.
- **Debug with propagation (`GDR_DEBUG = True`, `GDR_PROPAGATE_EXCEPTION = True`)**:
  After printing `show_last_exception()`, the guard re-raises the exception so
  GDB or a test harness receives the original traceback. Setting
  `GDR_PROPAGATE_EXCEPTION = True` while `GDR_DEBUG = False` has no effect.

For full guard contracts (`gdb_command_guard`, `gdb_function_guard`,
`TARGET_ACCESS_ERRORS`, and `show_last_exception`), see
[`gdb-bridge.md`](gdb-bridge.md#error-degradation-guards-and-diagnostics).

## Failure Modes and Invariants

- All shared constants remain pure zero-dependency Python literals; no constant
  read invokes GDB or inspects target state.
- Exceeding `GDR_MAX_TRAVERSAL_COUNT` or `GDR_MAX_CSTRING_LENGTH` truncates
  safely rather than looping indefinitely or reading unbounded target memory.
- Sourcing `src/gdr.py` outside GDB prints an error to `sys.stderr` and exits
  with status `1`.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory and composition root.
- [`gdb-bridge.md`](gdb-bridge.md) — exception guards, `show_last_exception()`, and console I/O.
- [`testing.md`](testing.md) — unit and integration testing tiers.
