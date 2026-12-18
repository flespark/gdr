# Runtime Output (CLI, API, Help, and Presentation)

Vertically coupled module reference for GDR's user-facing and machine-facing
output pipeline: presentation models, terminal alignment and shrinking,
single-source `HelpTree`, declarative CLI parsing and stop-time watches, JSON
schema and chunked evaluate transport, pretty-printers, heap occupancy map
rendering, and DWARF source-path shortening, followed by concrete RTOS command
binding examples. Per-file module ownership lives in
[`architecture.md`](architecture.md).

## Core Output Principles

- **Commands aggregate, functions navigate**: Commands provide multi-object
  tables, trees, and derived summaries that GDB expressions cannot produce.
  Convenience functions (`$gdr_task`, `$gdr_tasks`, `$gdr_object`) navigate
  collections and return raw `gdb.Value` objects (or target-native pointer
  arrays), leaving individual field inspection to native GDB expressions so
  commands stay small and resilient to field renames.
- **One machine-readable contract from the same collectors**: API operations
  route to the same collectors (`collect_task_table`, `collect_object_overview`,
  `collect_object_listing`, `collect_object_detail`, `collect_detail_table`,
  `collect_heap_report`) as text renderers so both outputs always agree.
  `$gdr_json_chunk` slices one serialized response cached per session generation
  to prevent mixed snapshots, and `GDR_API_SCHEMA_VERSION` increments only on
  breaking contract changes, independently of GDR's release version.

## Typed Presentation Models

Pure presentation dataclasses decouple adapter data collection from terminal
rendering and JSON serialization:

- **Tables and cells**: `Cell(text, value, source)` (constructed with
  `text_cell`, `raw_cell`, `number_cell`, `address_cell`, `symbol_cell`,
  `waiters_cell`, `count_cell`) binds terminal display text to its machine value
  and optional `SourceLoc`. `ColumnSpec(key, kind, align, elastic, doc, group)`
  declares each column once (`right_aligned_keys` derives right alignment
  automatically for `addr` columns). `ObjectTable.from_specs` derives `rows`,
  `value_rows`, and `source_rows` from the same cells so a column cannot be
  typed into the wrong position, and names an identity column (`id_key`, usually
  `Addr`) so machine clients keep selection state across refreshes.
- **Details, checks, and summaries**: `ObjectDetail` keeps flat `pairs` for
  terminal `Key: Value` output and adds grouped `sections` (`DetailSection`,
  `DetailRow`) with per-row `DetailSeverity` (`ok`/`fail`/`skipped` via
  `verdict_severity` and `sections_from_pairs`). `merged_detail_table` merges
  per-object details into one table with diagnostic columns grouped under
  `diag`. `CheckFinding`, `CheckScopeError`, `CheckReport`, and `check_findings`
  carry consistency check results. `SystemSummary` and `system_summary_pairs`
  present system-level overview pairs.
- **Heap, backtrace, and capabilities**: `HeapReport`, `HeapMapBlock`, and
  `HeapMap` carry heap snapshots and block layouts. `BacktraceFrame`,
  `BacktraceReport`, and `build_backtrace_report` carry bounded unwind reports.
  `KindCapability` and `Capabilities` declare adapter-supported kinds, gated
  columns, and unlock macros derived from the same `ColumnSpec` declarations.

## Address Alignment, Units, and Elastic Shrinking

- **Shared hexadecimal address alignment**: Building a table zero-pads every
  `addr`, `pc`, and `symbol` column to one shared width (at least eight hex
  digits via `format_address` and `align_hex_addresses`) and right-aligns data
  cells for every column with `align="right"` so text tables and JSON rows carry
  identical aligned values. Each adapter routes complete detail blocks through
  `align_detail_addresses` so appended pairs share the same width. Non-address
  values (bit masks, message-length prefixes, heap occupancy map legend labels)
  keep compact width.
- **Explicit byte units and derived fields**: Every memory size renders in bytes
  (`<n> B` or `N/A` via `format_optional_bytes`); table headers remain plain
  names and document byte units in their `HelpField` descriptions. Waiter
  columns format live suspend-list walks as `count@names` (never cached
  counters).
- **Elastic terminal shrinking**: `print_table` adapts to `terminal_width()`
  (after `configure_non_tty_width()` clears GDB's 80-column non-TTY fallback on
  MI/pipe sessions) by shrinking only adapter-marked `elastic` text columns
  (`left` or `right` truncation modes down to `GDR_MIN_ELASTIC_COLUMN_WIDTH`
  with `GDR_TABLE_TRUNCATION_SUFFIX`; `full` disables shrinking). Numeric,
  state, and address cells are never truncated so critical fields (`Waiters`,
  `Addr`, `ExpiresIn`, priorities, SMP placement) survive narrow terminals.

## Single-Source `HelpTree`

`HelpTree`, `HelpTopic`, `CommandHelp`, and `HelpField` represent command
documentation as structured data rather than preformatted text:

- `render_terminal(tree, path)` renders overview and per-topic GDB terminal help
  (resolving command aliases via `find_topic`).
- `ci/scripts/gen_docs.py` consumes the exact same `HelpTree` instances (plus
  `pretty_printer_topic` and `functions_topic`) to generate
  `docs/user/{en,zh}/reference/generated/*.md`, gated by `docs/generated.json`.
- Never hand-edit generated Markdown references; update `HelpTree` definitions
  and regenerate with `python3 ci/scripts/gen_docs.py`.

## Declarative CLI Parsing, Completion, and Stop-Time Watches

- **Declarative command trees**: `Command`, `Argument`, `CommandError`, and
  `CommandParser` handle shell-style quoting (`quote_argument`), alias dispatch,
  `-h`/`--help` routing, and tab completion (including live object-selector
  candidates) before registering GDB commands via `register_gdb_command`.
- **Injected bootstrap composition**: `build_bootstrap_cli` accepts injected
  `init`, `probe`, `backtrace`, `api`, and `reset` callbacks from `src/gdr.py`
  so CLI parsing stays acyclic with respect to API dispatch and adapter commands.
- **Stop-time watches**: Shared `watch` / `unwatch` commands record watched
  objects or tables and render updates from the guarded GDB `stop` event hook in
  `src/gdr.py`; `gdr reset` clears all watches.

## JSON Schema and Chunked Transport

- **Response fields**: `build_response` emits `schema_version`
  (`GDR_API_SCHEMA_VERSION`), `ok`, `data`, `rtos`, `rtos_version`,
  `gdr_version`, `generation`, `elapsed_ms`, optional `warnings` (with any
  session `verification_note()` first), and optional `error` (`{"code",
  "message"}`, including `target_unavailable` for retryable target reads,
  `bare_metal_only`, `bad_args`, `backtrace_unavailable`, `no_heap`, and
  `internal`).
- **Operations**: `probe` and bare-metal `backtrace` (`bt`) run before
  `gdr init`; post-init operations cover `tasks`, `objects`, `list`, `detail`,
  `table`, `system`, `heap`, `heap-dump`, `check` (`checks`), `backtrace`
  (`bt`), `capabilities`, `probe`, and `snapshot` (`--no-heap`,
  `--no-details`).
- **CLI and evaluate/file transports**:
  - `gdr api <subcommand> [args...] [--json] [--out <path>]` executes
    `run_api_command` to print indented JSON (compact with `--json`) or write
    compact JSON to a host file.
  - `$gdr_json(op, ...)` returns the JSON response inline when within
    `GDR_API_INLINE_LIMIT`, or returns chunk metadata frame `0` (chunk count and
    SHA-256 digest) while freezing the serialized response in a generation-keyed
    snapshot cache (`_CHUNK_SNAPSHOTS`).
  - `$gdr_json_chunk(index, op, ...)` returns frame `0` (metadata) or base64
    slices `1..total` of `GDR_API_CHUNK_SIZE` characters from that frozen
    response so multi-round-trip DAP `evaluate` pulls stay consistent across a
    single stop and within GDB's default `set print elements` limit.
  - `$gdr_dump(path, op, ...)` writes the JSON response to a host file and
    returns bytes written (or `-1` on write failure) for clients that cannot
    carry strings through `evaluate`.

## Pretty-Printers, Heap Occupancy Map, and Source Paths

- **Pretty-printers and progress reporting**: `register_printers(layout)`
  registers one `LayoutPrinter` lookup from `SupportsStructs` metadata and
  matches values by `strip_typedefs().unqualified().tag` so typedef-spelled
  kernel structs fold cleanly; `unregister_printers()` removes it on session
  reset. `ProgressReporter` emits delayed progress output to GDB stderr during
  long consistency checks.
- **Heap occupancy map**: Pure zero-`gdb` layout engine (`grid_layout`,
  `build_palette`, `MAX_CELLS = 16384`, `MAX_ROWS = 4096`) maps heap blocks onto
  an adaptive size-weighted grid with deterministic owner colors ordered by
  allocated bytes (grey for free blocks, neutral blue for unattributed used
  blocks). Encodes PNG images with stdlib `zlib` and built-in bitmap legend
  lettering, and frames inline terminal images (iTerm2 OSC and chunked Kitty
  APC) within the shared `GDR_HEAP_MIN_PIXEL_WIDTH`..`GDR_HEAP_MAX_PIXEL_WIDTH`
  budget.
- **Source-path shortening**: `SourcePathResolver` (`source_path_resolver`,
  `display_path`, `format_source_loc`) scans ELF DWARF string/line sections for
  prefix-map hints, matches paths against GDB's working directory and inferred
  local SDK roots, falls back to ELF compile-unit/directory roots, and handles
  uncollapsed `..` segments across POSIX and Windows paths. `reset_source_caches`
  drops cached resolvers on session reset or `new_objfile`.

## RTOS Command Binding Examples

This section illustrates how concrete RT-Thread (`rtt`) and FreeRTOS (`frt`)
commands traverse the shared runtime-output pipeline (`CLI -> shared coordinator
-> active RtosAdapter -> presentation models -> formatting / JSON API`):

| Command | Adapter collector & presentation model | Rendered output / API parity |
| --- | --- | --- |
| `rtt threads` / `frt tasks` | `collect_task_table` -> `ObjectTable` (`id_key="Addr"`, aligned `PC`/`SP`/`Addr`, right-aligned numeric metrics) | Adapts elastic columns to `terminal_width()`; matches `gdr api tasks` and `$gdr_json("tasks")`. |
| `rtt sem <ref>` / `frt queues` | `resolve_object_ref` + `collect_object_detail` (`ObjectDetail`) or `collect_object_listing` (`ObjectTable`) | Singular `rtt sem` prints aligned `Key: Value` pairs + verdict sections; `frt queues` tabulates 6-channel `Src` and `?`-marked inferred types. |
| `rtt check` / `frt check all` | `RtosAdapter.check_report` -> `CheckReport` (`CheckFinding` rows with `ok`/`fail`/`skipped`) | Streams progress via `ProgressReporter`; matches `gdr api check all`. |
| `rtt heap dump` / `frt heap dump` | `RtosAdapter.heap_map` -> `HeapMap` -> pure grid/PNG/inline renderer | Renders owner-colored blocks on RT-Thread (`RT_USING_MEMTRACE`) or neutral used blocks on FreeRTOS; matches `gdr api heap-dump`. |
| `gdr api snapshot` / `gdr api detail queue <ref>` | `api_call` -> `ObjectTable`/`ObjectDetail`/`SystemSummary`/`HeapReport` -> `build_response` | Emits schema-versioned JSON from the same collectors as `rtt`/`frt` commands, chunking automatically through `$gdr_json` / `$gdr_json_chunk` when above `GDR_API_INLINE_LIMIT`. |

For full per-command usage, output fields, and aliases, see the generated CLI
references: [GDR bootstrap](../user/en/reference/generated/gdr.md),
[RT-Thread](../user/en/reference/generated/rtthread.md), and
[FreeRTOS](../user/en/reference/generated/freertos.md).

## Failure Modes and Invariants

- All command bodies run under `gdb_command_guard` and all convenience functions
  run under `gdb_function_guard`; JSON API operations return structured `error`
  objects instead of printing raw tracebacks.
- Calling post-init API operations before `gdr init` returns an error response
  rather than silently selecting an adapter; calling `gdr backtrace` after
  `gdr init` refuses with `bare_metal_only`.
- Heap dump `--row-bytes` requests exceeding `MAX_ROWS` raise `ValueError`
  (reported as a CLI warning by `render_heap_dump`) rather than generating an
  unnavigable PNG.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory and runtime data flows.
- [`rtos-adapter.md`](rtos-adapter.md) — `RtosAdapter` protocol and object reference resolution.
- [`gdb-bridge.md`](gdb-bridge.md) — console I/O and exception guards.
- [`config-and-debug.md`](config-and-debug.md) — `GDR_API_*`, `GDR_HEAP_*`, and table defaults.
- [`backtrace.md`](backtrace.md) — `BacktraceReport` semantics and unwind stop reasons.
