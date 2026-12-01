# Diagnostics & Heap Analysis

GDR validates kernel object invariants, inspects allocator counters and block chains, and visualizes heap occupancy on halted targets without modifying memory or running target code.

## Running Consistency Checks

Regular list and summary commands (`system`, `tasks`, `heap`, object tables) display only failing or incomplete checks so healthy output stays compact. Use `check` to print every pass, failure, and skip along with the object address and observed field evidence:

- **RT-Thread**:

  ```gdb
  (gdb) rtt check
  (gdb) rtt check heap
  (gdb) rtt check mutex mu0
  ```

  Supported scopes: `system`, `heap`, `thread`, `semaphore`, `mutex`, `event`, `mailbox`, `messagequeue`, `mempool`, `timer` (plus an optional target name, symbol, or address).

- **FreeRTOS** (`frt check` or alias `frt checks`):

  ```gdb
  (gdb) frt check
  (gdb) frt check heap
  (gdb) frt check queue cmd_q
  ```

  Supported scopes: `system`, `heap`, `task`, `queue`, `semaphore`, `mutex`, `timer`, `eventgroup` (plus an optional target name, symbol, or address).

### Interpreting Verdicts

| Verdict | Meaning |
| --- | --- |
| `ok` | All checked structural invariants hold for this stopped snapshot. |
| `fail` | A pointer chain, counter, lock state, canary, or cross-check disagrees with the kernel invariant. Inspect the `Evidence` column before resuming the target. |
| `skipped` | A required symbol, config macro, or safe traversal bound is unavailable, or the invariant does not apply to that object subtype (for example, data-queue storage bounds on a FreeRTOS mutex or semaphore). |

Because GDR inspects one halted snapshot without synchronizing with the kernel, halting inside an active kernel update can produce a transient failure. Run `check` after kernel startup and verify whether an unexpected finding persists across stops.

## Reading Heap Reports

Run `rtt heap` or `frt heap` to inspect allocator counters, status, and bounded block walks.

### RT-Thread (`rtt heap`)

```gdb
(gdb) rtt heap
Algorithm: small_mem
TotalSize: 7630516 B
 UsedSize: 16108 B
  MaxUsed: 16108 B
 MemTrace: enabled
   Blocks: 36 used, 2 free, 38 total
```

- GDR detects `small_mem`, `memheap`, or `slab` from target symbols and prints missing counters as `N/A` rather than `0`.
- `Status` reports `good`, `corrupt`, `overrun`, or a capability state. Investigate `corrupt` or `overrun` immediately before continuing execution.
- Per-thread heap ownership requires `RT_USING_MEMTRACE`; without it, owner attribution reports `N/A`.

### FreeRTOS (`frt heap`)

- Supports `heap_1` through `heap_5` (and detects `heap_3`, which wraps libc `malloc` and exposes no FreeRTOS arena to walk).
- Reports `TotalSize`, `FreeSize`, `MinEver`, `Protector` canary state (when `configENABLE_HEAP_PROTECTOR` is enabled), and cumulative `Allocated` / `Freed` operation counts (operation counts, not byte totals or live block counts).
- Compare `MinEver` against current `FreeSize` to distinguish a past allocation spike from current memory pressure.
- `BlockLink_t` carries no owner field, so FreeRTOS heap reports cannot attribute allocations to individual tasks.
- On `heap_5`, linear physical-block cross-checks require `configENABLE_HEAP_PROTECTOR` to export region bounds; otherwise `Check[HeapCrossCheck]` reports `skipped` and explains why.

## Generating Heap Occupancy Maps

Use `<rtos> heap dump` to render a heap occupancy map as a colour-coded block bitmap:

```gdb
(gdb) rtt heap dump
[gdr] small_mem: 38 blocks, 16108 B used, 7614424 B free, arena 7630532 B
[gdr]   owner:main  12228 B  #e15e3a
[gdr]   owner:NONE  2856 B  #3aa66c
[gdr]   owner:erx  628 B  #9b59b6
[gdr]   owner:tcpi  396 B  #e8b11c
[gdr] heap map written to /path/to/gdr-heap-rtthread-gen0.png (5131 bytes)
```

```gdb
(gdb) frt heap dump /tmp/freertos-heap.png --cell-pixel 12 --width 960
```

### Usage and Options

```text
<rtos> heap dump [path] [--cell-pixel N] [--width W] [--row-bytes N]
```

| Option | Effect |
| --- | --- |
| `path` | Destination PNG file path. Defaults to `gdr-heap-<rtos>-gen<N>.png` in the current working directory when writing to disk. |
| `--cell-pixel N` | Sets each grid cell size in pixels (`1`–`64`, default `10`). |
| `--width W` | Caps bitmap pixel width (default `800`); must be at least `--cell-pixel`. |
| `--row-bytes N` | Maps exactly `N` arena bytes per row with no folding; returns an error if the arena exceeds `4096` rows. |

### Colour Legend and Output Mode

- **Colours**: Free blocks render in grey. On RT-Thread with `RT_USING_MEMTRACE`, each owning thread receives a distinct palette colour ordered from largest total allocation down. Used blocks without owner metadata (RT-Thread without MEMTRACE and all FreeRTOS heaps) render in a neutral blue.
- **Inline vs. PNG file**: When no `path` is given, GDR renders the image inline in iTerm2 (`TERM_PROGRAM=iTerm.app`) and Kitty (`KITTY_WINDOW_ID`), and writes a PNG file in other terminals (including the VS Code Debug Console). Set `GDR_HEAP_IMAGE=iterm`, `kitty`, or `file` to override terminal detection.
- **Availability**: `heap dump` requires a resolvable linear block chain (`heap_3` and free-list-only walks have no allocated block layout to draw). The [VS Code extension](vscode.md) renders the same bitmap interactively with a pointer hover readout.

## Related Documentation

- See exact `check` and `heap` fields in [RT-Thread Command Reference](../reference/generated/rtthread.md) and [FreeRTOS Command Reference](../reference/generated/freertos.md).
- Review allocator and diagnostic boundaries in [Full Boundaries & Limits (`docs/dev/boundary.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/boundary.md).
