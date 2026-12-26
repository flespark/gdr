# Design

## Context

`src/core/formatting.py` owns value formatting and `format_table`;
`src/core/adapter.py` owns `Cell`, `ColumnSpec`, and `ObjectTable`;
`src/core/source_paths.py` owns `SourcePathResolver`. Both adapters declare
columns in `src/<rtos>/views.py` and build rows in `src/<rtos>/adapter.py`.
`print_detail` writes one `Key: Value` line per pair, and `api.py` serializes
the same rows and pairs the CLI prints.

## Goals / Non-Goals

**Goals:**

- One address width per table column and per detail block, in both the CLI
  text and the JSON rows.
- One right-alignment rule shared by the text renderer and the plugin contract.
- Shortened `Source` paths that drop machine-specific build directories, including in redirected captures (while allowing the elastic column to left-truncate shortened tails at narrow terminal widths).
- No adapter-local formatting of an address outside the shared helpers.

**Non-Goals:**

- Changing `GDR_API_SCHEMA_VERSION`, `value_rows`, or `ids`.
- Normalizing `SourceLoc` inside JSON responses; `vscode/src/sourceFiles.ts`
  resolves `file`/`name` against the workspace.
- Padding values that are not addresses.

## Decisions

### 1. Pad at table construction, align at render time

`ObjectTable.from_cells` pads every `addr`/`pc`/`symbol` column with
`align_hex_addresses`, so `rows` (text) and `value_rows` (typed) stay one
construction path and the JSON client receives the same aligned text the
terminal shows. `format_table` gains `right_align` (header names, matching the
existing `elastic` convention) and right-aligns data cells only; headers stay
left, as the webview already does.

Rejected: formatting addresses inside each adapter row builder. It leaves the
width rule per adapter and misses cells produced by overrides, merged detail
tables, and the backtrace renderer.

Rejected: aligning by column index in `format_table`. Renderers pass headers,
and `elastic`/`elastic_modes` already key on header names.

### 2. Alignment derives from the column kind, not from a second declaration

`ColumnSpec.align` becomes the single value: `_RIGHT_ALIGNED_KINDS` (`addr`)
implies `right`, `ObjectTable.__post_init__` stores the derived value, and
`ObjectTable.right_align_keys()` feeds `print_table`. `right_aligned_keys`
serves renderers that build rows without a table (the backtrace).

Consequence: numeric columns that already declare `align="right"` now
right-align in the terminal too, so the plugin grid and the text table agree.

Rejected: keeping the CLI on a kind check while adapters restate `align`. Two
rules for one property drift, and `ColumnSpec`'s contract ("the text renderer
ignores this metadata") would stay false.

### 3. Detail blocks align once, at the adapter funnel

Each adapter declares `DETAIL_ADDR_KEYS` plus key prefixes and exposes
`aligned_detail`; RT-Thread funnels through `RtThreadAdapter._detail_pairs_for`
(object detail, merged detail table, and consistency checks), FreeRTOS through
`detail_object` and `views.detail_table`. Builders return raw pairs.

Rejected: aligning inside every builder. Adapter code appends pairs after a
builder returns (`_ipc_detail_pairs`, `KernelTick`, waiter rows), so a builder's
own alignment runs before the block is complete.

### 4. One width mechanism, including embedded addresses

`align_hex_addresses` pads bare `0x…` cells; `align_detail_addresses` adds
`embedded_prefixes` for values that carry an address next to other text
(`@0x9000 payload=00ff`) and shares one width across both groups. The embedded
pattern skips a token preceded by `+` or a word character, so a symbolized
offset (`<fn+0x10>`) keeps its own width.

Rejected: a `digits` parameter on `format_address`/`format_symbol_or_address`/
`format_code_address` threaded from a builder. It coupled two functions
through a returned width and left the rule in two places.

### 5. ELF-derived fallback roots for source paths

`infer_elf_source_roots` returns the common directory of the ELF's own
absolute compile units (dominant first-segment cluster) and then the ELF's
directory. `SourcePathResolver` shortens under them after local roots and
inferred prefix mappings fail, and also prefers an ELF fallback root when it
sits at least two directory levels below a matching local root (dropping nested
repo/cache build prefixes while keeping single-level directories such as `src/`
relative to `cwd`). `source_path_resolver` skips fallback roots for a
prefix-mapped build, whose paths are already relative. When an absolute path
still remains because GDB resolved `fullname` under a relocated root that
differs from the absolute DWARF `name`, `SourcePathResolver` keeps the trailing
path segments shared below both roots.

Rejected: printing the path relative to the GDB working directory only. An
out-of-tree CI build directory then keeps machine-specific absolute paths,
which is the reported defect.

Rejected: widening the elastic `Source` column instead of shortening. It
trades one unreadable path for a wider table and still leaks the build layout.

### 6. `-ffile-prefix-map` detection counts compile units

`_has_structural_prefix_map` returns true when any compile-unit path is
prefix-mapped (`./…` or a `/./` segment). Headers and a `.` include directory are
not evidence, because an `-I.` build records `./rtconfig.h` without being
prefix mapped; a majority vote is not evidence either, because a mapped
project links absolute-path libgcc and newlib units.

Rejected: keeping the `.debug_line` include-directory signal. `include_dir="."`
appears in ordinary builds and would disable the fallback roots for them.

### 7. Compact widths stay for non-address values

Bit masks, message-length prefixes, and heap occupancy map legend labels keep
`hex()`: their character count sizes the bitmap and wraps legend rows, and a
mask's width carries no meaning.

## Risks / Trade-offs

- A detail block whose keys are all narrower than eight digits still renders
  eight digits, which widens short tables; the shared floor keeps every lane
  consistent.
- `Source` shortening can hide which build tree a path came from; the JSON
  `source.file`/`source.name` fields still carry the raw paths for clients
  that need them.
- Fallback roots depend on DWARF content; an ELF with unreadable source paths
  yields its own directory only, which shortens paths under the build tree and
  nothing else.
