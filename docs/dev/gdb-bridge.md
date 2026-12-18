# GDB Bridge

Strictly RTOS-agnostic contract for GDR's GDB Python API boundary: halted-target
non-intrusion, identifier-only evaluation, allowlisted GDB CLI execution,
single-home GDB console I/O, exception guards, preprocessor macro queries,
GDB-backed struct/list accessors, and target cache lifecycle. Per-file module
ownership lives in [`architecture.md`](architecture.md).

## Halted-Target Non-Intrusion and SMP Contract

GDR inspects halted targets only. It never drives the target, invokes inferior
function calls, writes target memory, or scans raw stacks for candidate return
addresses. Inferior calls resume the core and allow pending timers or interrupt
service routines to mutate kernel state, so every collection path relies solely
on identifier-only symbol lookup, `gdb.Value` member access, raw halted-memory
reads, and host-side macro expansion. Because targets are read in a stopped
snapshot, interrupted kernel state updates can appear transient in diagnostic
output.

For SMP hardware, core assignments and per-core task pointers come from shared
kernel memory rather than switching GDB inferiors or per-core register banks.
Current-CPU identity comes solely from halted core state or GDB's selected
thread.

## Identifier-Only Evaluation and CLI Allowlist

All GDB expression and CLI access funnels through guarded helpers so malformed
input cannot trigger inferior execution or arbitrary GDB commands:

- **Single-identifier gate (`is_plain_identifier`)**: Accepts only a single C
  identifier (`[A-Za-z_][A-Za-z0-9_]*`). Calls (`foo()`), array indexing
  (`arr[0]`), pointer expressions, and GDB convenience variables are rejected
  before reaching GDB.
- **Host-side evaluation (`eval_identifier`, `linker_symbol_address`)**:
  `eval_identifier` evaluates one plain C identifier via `gdb.parse_and_eval` so
  GDB expands preprocessor macros and compile-time constants on the host without
  resuming the inferior. `linker_symbol_address` evaluates `&<name>` for
  absolute linker labels that carry no DWARF type. Both return `None` on invalid
  identifiers or lookup failure.
- **Allowlisted GDB CLI execution (`_gdb_execute`)**: Every `gdb.execute` call
  routes through one choke point restricted by `_ALLOWED_GDB_COMMANDS`
  (`info`, `list`, `set`, `show`). Any command outside the allowlist logs an
  error via `err()` and returns `""`; `gdb.error` also degrades to `""`.

## Single-Home GDB Console I/O

Low-level GDB stream output is defined once behind `_ensure_gdb()`, which raises
`RuntimeError("not running inside GDB")` when `gdb` is unavailable:

| Helper | Stream | Format and contract |
| --- | --- | --- |
| `write_stdout(text)` | GDB stdout | Writes raw text without prefix or wrapping. |
| `write_stderr(text, *, flush=False)` | GDB stderr | Writes raw text and optionally calls `gdb.flush(gdb.STDERR)` when present. |
| `info(msg)` | GDB stdout | Prints `[gdr] <msg>\n`. |
| `warn(msg)` | GDB stderr | Prints `[gdr] warning: <msg>\n` for recoverable degradation (for example, an absent symbol or truncated list). |
| `err(msg)` | GDB stderr | Prints `[gdr] error: <msg>\n` for a command or operation that failed outright. |

## Symbol, Type, Memory, and Architecture Primitives

### Target architecture and raw reads

- **`ArchInfo(ptrsize, endian)`**: Immutable snapshot of pointer width in bytes
  and target byte order (`"little"` or `"big"`).
- **`get_arch_info()`**: Queries pointer width (via inferior architecture void
  pointer, falling back to `void *`) and `show endian`. The result is never
  cached because reconnecting or switching target architecture invalidates it.
- **`arch_or_default()`**: Returns `(ptrsize, endian)` when known and pointer
  width is `4` or `8`; otherwise degrades to `(4, "little")` so raw decoders
  outside a live GDB session never crash on `None`.
- **Memory and scalar readers**: `read_bytes(addr, size)` reads raw inferior
  memory without byte reordering; `read_uint_at(address, size, *, endian=None)`
  decodes unsigned integers using target byte order; `read_int` and
  `array_item` degrade to `None` on `TARGET_ACCESS_ERRORS` while letting
  unexpected errors propagate; `safe_int`, `value_address`, and
  `safe_dereference` catch any `Exception` for best-effort degradation;
  `read_cstring(value, max_len=GDR_MAX_CSTRING_LENGTH)` reads `char[]` or
  bounded `char*` strings with replacement decoding and truncates at the first
  NUL byte.

### Symbols, source locations, and types

- **Symbol lookup**: `lookup_symbol` resolves a plain identifier in the selected
  frame first, then global symbols, then file-static symbols; an unreadable or
  `<optimized out>` frame-local symbol falls back to global or file-static
  symbols so it never shadows kernel state. Frame-local (`needs_frame`) symbols
  bypass the session symbol cache. `lookup_symbols` returns all matching global
  and file-static values (reading `symbol.value()` live on each stop so dynamic
  pointers stay current). `symbol_exists` checks visibility without reading
  `symbol.value()`.
- **Address and source resolution**: `lookup_symbol_at(addr)` returns a
  display-ready `symbol+offset` string (bounded session cache of 4096 entries;
  transient GDB errors are never cached). `source_location_at(addr)` queries
  `gdb.find_pc_line` after clearing Arm Thumb bit 0 (`addr & ~1`).
  `source_definition_at(addr)` strips offsets and GCC clone/local-static
  suffixes (`.constprop.*`, `.isra.*`, `.part.*`, `.cold`, `.lto_priv.*`, or
  numeric suffixes) before looking up a data symbol's declaration, falling back
  to `source_location_at`. `format_code_address` renders a code address as a
  symbol or hexadecimal. `loaded_object_path`, `list_variables`, and
  `loadable_ranges` expose loaded program-space metadata.
- **Type queries and classification**: `lookup_type`, `type_size`,
  `array_bound` (treats unbounded `extern T sym[]` declarations as `None`), and
  `type_field_names` (strips typedefs and returns an empty `frozenset` on
  absence). `classify_value_type(value)` inspects `vtype.strip_typedefs().code`
  and returns `"ptr"`, `"composite"` (struct or union), `"other"`, or `None`
  when GDB or type metadata is unavailable.

## Error Degradation, Guards, and Diagnostics

- **`TARGET_ACCESS_ERRORS`**: Single shared tuple of expected target access
  exceptions (`gdb.error`, `gdb.MemoryError`, `IndexError`, `TypeError`,
  `ValueError`, `AttributeError`; the `gdb.*` types are omitted when imported
  outside GDB). Probing and layout helpers catch `TARGET_ACCESS_ERRORS` to
  degrade to safe defaults (`None`, `0`, `[]`), while unexpected exceptions
  propagate to command or function guards.
- **`gdb_command_guard`**: Wraps GDB command bodies. `gdb.error` and
  `gdb.MemoryError` emit a recoverable `warn()`. Any other `Exception` emits a
  one-line `err()` via `format_exception()` when debug mode is disabled, or
  prints `show_last_exception()` (and re-raises if `propagate_exception()` is
  enabled) when `is_debug()` is true. Return values pass through on success and
  become `None` on failure.
- **`gdb_function_guard`**: Wraps GDB convenience-function bodies, which GDB
  requires to return a `gdb.Value`. `gdb.GdbError` re-raises unchanged,
  `gdb.error` and `gdb.MemoryError` convert to `gdb.GdbError`, and unexpected
  exceptions raise `gdb.GdbError` — in debug mode, printing
  `show_last_exception()` first and re-raising the original exception instead
  when `propagate_exception()` is enabled — so GDB never receives an invalid
  `None` return.
- **`show_last_exception()`**: Prints the active exception summary, a reversed
  traceback with best-effort source lines, and GDB, Python, and OS versions to
  GDB stdout. Calling it outside an active exception handler reports an error
  via `err()`. See [`config-and-debug.md`](config-and-debug.md) for the
  `GDR_DEBUG` and `GDR_PROPAGATE_EXCEPTION` toggles controlling `is_debug()` and
  `propagate_exception()`.

## Preprocessor Macro Queries and Source-Context Restoration

Macro helpers query `-g3` DWARF macro definitions without resuming the target:

- `macro_defined(name)` and `read_macro_text(name)` query `info macro <name>` in
  the current GDB source context, stripping enclosing quotes from string-valued
  macros.
- `read_macro_int(name)` delegates to `eval_identifier` so GDB expands nested
  macro arithmetic on the host.
- `read_macro_text_in_source(name, source)` and
  `read_macro_int_in_source(name, source)` query macros scoped to a named
  function's compilation unit. `read_macro_int_in_source` checks GDB's current
  source context first, then the session-cached host ELF `.debug_macro` table
  (see [`elf-parser.md`](elf-parser.md)), and falls back to switching GDB's
  source context only when needed.
- **Source-context restoration**: Before executing `list <source>`, the bridge
  captures `info source` (stripping only the trailing sentence period so
  filenames containing dots stay intact) and `show listsize`, temporarily sets
  `listsize 1`, runs the macro query, and restores both `listsize` and the prior
  source file in a `finally` block.

## GDB-Backed Layout Accessors

Layout accessors pair pure `StructLayout` and `ListHook` descriptions with live
GDB DWARF type and memory lookups:

- **`member_offset(type_name, path)`**: Computes a nested struct or array member
  byte offset directly from DWARF fields (`bitpos` and element `type_size`);
  returns `None` when the type or path is missing.
- **`container_of(node_ptr, container_type, member_path)`**: Computes the
  containing struct address from an embedded list-node pointer and returns its
  dereferenced `gdb.Value`; raises `ValueError` when the type, offset, or node
  address is unavailable.
- **`value_at(address, struct_layout)`**: Casts a non-zero raw address to
  `struct_layout.struct_name *` and dereferences it, returning `None` on zero
  addresses, missing types, or `TARGET_ACCESS_ERRORS`.
- **`read_field_at(addr, struct_layout, field, width, endian)`**: Reads a
  fixed-width integer field using its DWARF `member_offset` (never a hardcoded
  offset) and decodes raw bytes with target byte order.
- **`read_path(value, path)`** and **`read_field(value, layout, field_name)`**:
  Safely traverse nested `gdb.Value` fields and return `None` when a
  config-conditional field is absent or unreadable.
- **`resolve_list_head(hook)`**: Looks up `hook.head_symbol` via `lookup_symbol`
  and applies `hook.head_index` with `gdb.Value` indexing without expression
  evaluation.
- **`iter_list(head_value, hook, max_count=GDR_MAX_TRAVERSAL_COUNT)`**: Walks a
  doubly-linked list and yields dereferenced container `gdb.Value` objects.
  Stops and warns via `warn()` on a NULL node (uninitialized or corrupted list),
  a repeated node address (corrupted cycle), or reaching `max_count`, and stops
  cleanly on `TARGET_ACCESS_ERRORS`.

## Target Cache Lifecycle

- **`reset_target_caches()`** drops cached `loadable_ranges()`, clears the
  symbol-cache owner key, and empties the symbol, multi-symbol, and
  address-to-symbol caches. Symbol caches also auto-invalidate whenever the
  bound `gdb` module or `_gdb_execute` object changes (for example, under unit
  test monkeypatching).
- **`reset_macro_cache()`** clears per-image ELF macro tables.
- Session resets (`gdr reset`, `gdr init --force`) and GDB `new_objfile` events
  invoke both reset functions so reflashing or loading a new ELF image never
  reuses stale symbol or macro data.

## Failure Modes and Invariants

- Helpers that require a live GDB session raise `RuntimeError` when `gdb` is
  `None` unless their contract explicitly specifies an offline fallback (such as
  `arch_or_default()`, `loaded_object_path()`, `loadable_ranges()`,
  `classify_value_type()`, or `value_at()`).
- Non-identifier strings never reach `gdb.parse_and_eval` or `info macro`.
- Unmapped memory, dropped remote links, or stripped DWARF degrade to `None`,
  empty collections, or `warn()` messages rather than raw Python tracebacks.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory and core layering.
- [`config-and-debug.md`](config-and-debug.md) — `GDR_*` limits and debug switches.
- [`elf-parser.md`](elf-parser.md) — host-side ELF `.debug_macro` table parsing.
- [`backtrace.md`](backtrace.md) — halted-target live-register and unwinding contracts.
