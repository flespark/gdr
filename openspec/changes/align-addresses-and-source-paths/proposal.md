# Proposal

## Why

Every GDR table and detail block renders target addresses as bare `hex()`, so
`rtt bt` printed `0x5a6c` next to `0x4d3a` in a left-aligned column and a
64-bit lane mixed 8-digit and 10-digit values inside one block. Backtrace
`Source` cells printed the machine's absolute build path whenever neither the
GDB working directory nor an inferred SDK root covered it, and a redirected
`gdb -ex ... > file` capture then left-truncated that path to
`..ci-cache/build/...`. Both defects come from the same gap: address and
source-path presentation had no single rule, so each renderer formatted on its
own.

## What Changes

- Building an `ObjectTable` zero-pads every `addr`/`pc`/`symbol` column to one
  shared width, and the text renderer right-aligns the data cells of every
  column a spec declares `right` (an `addr` column without declaring it).
- `format_address` renders at least eight hex digits; column and block
  alignment live in `align_hex_addresses` and `align_detail_addresses`, which
  also widen an address embedded in a longer value (`@0x9000 payload=...`).
- Each adapter declares its detail address keys once and funnels every detail
  block (`object_detail`, `detail_table`, consistency checks) through one
  alignment call.
- `SourcePathResolver` shortens an unresolved absolute debug path under
  ELF-derived fallback roots: the common directory of the ELF's own compile
  units, then the ELF's directory.
- `-ffile-prefix-map` detection counts compile units only, so an `-I.` header
  no longer disables those fallback roots, and one mapped compile unit still
  flags a build that links absolute-path toolchain units.
- Values that are not addresses (bit masks, message-length prefixes, heap
  occupancy map legend labels) keep their compact width.

## Capabilities

### New Capabilities

- `address-presentation`: one width and alignment rule for address-typed table
  cells and detail values across both adapters and the JSON rows, plus the
  source-path shortening contract behind backtrace `Source` cells.

### Modified Capabilities

<!-- openspec/specs/ is intentionally empty in this repository; all behavioral requirements live under this change's delta spec. -->

## RTOS × Kernel-Version / Config-Toggle Matrix

| RTOS | Version / Config Toggle | Address and source-path presentation | Status |
| --- | --- | --- | --- |
| RT-Thread | `3.1.0–4.1.1`, `RT_USING_SMP` on/off | Thread table `SP`/`Addr`, IPC tables `Addr`, detail blocks (`Address`, `SP`, `Stack`, `Entry`, `Callback`, `Parameter`, `MsgPool`, `StartAddress`, `BlockList`, `Slot[n]`, `Msg[n]`) share one width per block; SMP adds `CPU`/`Bind` numeric columns without changing address keys. | Supported |
| RT-Thread | `heap_type` `small_mem`/`memheap`/`slab`/`none`, `RT_USING_MEMTRACE` | Heap detail pairs carry no address key; heap occupancy map legend labels stay compact `hex()`. | Supported |
| FreeRTOS | `10.3.0–11.3.x`, `configUSE_SMP` on/off | Task table `SP`/`Addr`, queue-family `Addr`/`Set`, detail blocks (`Address`, `SP`, `Stack`, `Head`, `Tail`, `WriteTo`, `ReadFrom`, `Set`, `Callback`, `ID`, `Item[n]`) share one width per block. | Supported |
| FreeRTOS | `configUSE_QUEUE_SETS`, `configUSE_TIMERS`, `configUSE_EVENT_GROUPS`, `configUSE_STREAM_BUFFERS` | Optional `Set`/`Callback`/`ID` keys align through the same funnel; `Bits` and `NextMsg` stay compact because they are masks and length prefixes. | Supported |
| Both | 32-bit and 64-bit targets (RV32/RV64, Cortex-A9) | One width per column or block, widened to the highest significant hex digit; no column ever mixes widths. | Supported |
| Both | Firmware with absolute DWARF paths, `-ffile-prefix-map`, or an ELF outside the GDB working directory | `Source` cells shorten under local roots, inferred SDK roots, then ELF fallback roots; a redirected capture keeps the shortened path. | Supported |

## Impact

- **Core**: `src/core/formatting.py` (`format_address`, `align_hex_addresses`, `align_detail_addresses`), `src/core/adapter.py` (`ColumnSpec` alignment derivation, `ObjectTable.right_align_keys`), `src/core/commands.py` (shared table and backtrace rendering), `src/core/source_paths.py` (`infer_elf_source_roots`, fallback roots, `-ffile-prefix-map` detection), `src/core/printers.py` (pointer fields), `src/core/gdb_bridge.py`.
- **RT-Thread**: `src/rtthread/views.py` (detail address keys, raw builders), `src/rtthread/adapter.py` (single alignment funnel).
- **FreeRTOS**: `src/freertos/views.py` (detail address keys, `aligned_detail`, `detail_object`), `src/freertos/adapter.py`, `src/freertos/heap.py`, `src/freertos/objects.py`.
- **Tests**: unit suites for core formatting, adapter, commands, source paths, printers, and both adapter view packages; shared table-geometry helper (`tests/support/table_text.py`) and closed-loop QEMU assertions for table address columns and backtrace `PC`/`Source`, including a redirected capture.
- **Docs**: `docs/dev/architecture.md` (presentation contract), `docs/dev/testing.md`, `docs/user/{en,zh}/` (`getting-started.md`, `guides/backtrace.md`), `CHANGELOG.md`.
- **Non-Goals**:
  - Changing the JSON schema version or the typed `value_rows`/`ids` payload.
  - Renormalizing `SourceLoc` in JSON responses; the extension resolves `file`/`name` itself.
  - Padding bit masks, length prefixes, or heap occupancy map legend labels.
  - Rewriting the prefix-mapping inference that maps an ELF root onto a local SDK root.
