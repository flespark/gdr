# Backtraces

GDR unwinds halted bare-metal targets, currently running RTOS tasks, saved task contexts, and cross-stack IRQ/fault/trap frames without resuming the target, writing target memory, calling inferior code, or scanning raw stack memory for return addresses.

## Running Backtraces

### RTOS Sessions (After `gdr init`)

After initializing an RTOS adapter, use `rtt backtrace` on RT-Thread or `frt backtrace` on FreeRTOS (aliases `bt` and `cb`):

```gdb
(gdb) rtt backtrace
(gdb) rtt bt worker1
(gdb) frt bt --max-depth 24 "Tmr Svc"
```

- Omitting `<task>` unwinds the selected core's currently running task (or the live pre-scheduler context if halted before scheduler startup).
- Passing `<task>` resolves the task via [Object Reference Resolution](workflow.md#object-reference-resolution) (name, C symbol, or TCB address) and unwinds its saved switch context (or live context if that task is running on the halted core).
- `--max-depth N` limits the frame count (`1` through `64`, default `32`). Place it before or after the task selector, and enclose task names containing spaces in double quotes.
- To unwind a task automatically on every stop, register a backtrace watch (for example, `rtt watch bt worker1 --max-depth 12`; see [Stop-Time Watches](workflow.md#stop-time-watches)).

### Bare-Metal Targets (Before `gdr init`)

Use `gdr backtrace` (alias `gdr bt`) when no RTOS adapter is initialized to unwind the halted core from ELF symbols, unwind tables, and live registers:

```gdb
(gdb) gdr backtrace
(gdb) gdr bt --max-depth 16 --json
```

- `--max-depth N` accepts `1` through `64` (default `32`).
- `--json` outputs one JSON backtrace response.
- Once `gdr init` has initialized an RTOS adapter, `gdr backtrace` refuses to run and directs you to `rtt bt` or `frt bt`.

## Reading Backtrace Output

Each backtrace prints a frame table followed by a one-line summary:

```text
#  PC          Function                Source                  Method
-  ----------  ----------------------  ----------------------  ------
0  0x08001244  worker_step+20          app/worker.c:48         seed
1  0x0800129c  worker_loop+36          app/worker.c:72         ehabi
2  0x08000910  rt_thread_exit          kernel/src/thread.c:64  cfi
worker1: armv7-m, saved, ehabi+cfi, complete (task-exit)
```

### Frame Columns

| Column | Meaning |
| --- | --- |
| `#` | Frame index starting at `0` for the current or saved seed PC. |
| `PC` | Instruction address of the frame, zero-padded to a shared width (at least eight hex digits) and right-aligned. |
| `Function` | Resolved symbol and offset, or zero-padded hexadecimal address when unnamed. |
| `Source` | Source file and line number when DWARF line info covers the PC, shortened relative to the GDB working directory, inferred SDK root, or ELF build root. |
| `Method` | Unwind evidence that produced this frame (`seed`, `ehabi`, `cfi`, `leaf`, `epilogue`, `frame-pointer`, or `exception`). |

### Unwind Methods (`Method`) and Fallback Order

GDR recovers each caller frame in strict priority order:

1. **`seed`** — Frame `0` initial context (live registers, saved switch frame, scheduler transition state, or exception entry).
2. **`ehabi`** *(Arm ELFs only)* — Uses `.ARM.exidx` / `.ARM.extab` entries matched strictly to enclosing sized `STT_FUNC` symbols. At function entry — or at an exact stop PC inside a bounded straight-line, stack-neutral pre-prologue prefix — EHABI defers to per-PC DWARF CFI or `leaf` proof (stopping with `ehabi-prologue-unexecuted` when neither recovers a caller). Per-PC DWARF CFI overrides EHABI when they disagree.
3. **`cfi`** — Evaluates `.debug_frame` or `.eh_frame` call frame information (CFI) for CIE versions `1`, `3`, and `4`, including bounded integer DWARF expressions carried by call frame instructions (`DW_CFA_*`).
4. **`leaf`** — Runs only on clean unwind-table gaps (or unexecuted-prologue deferral) when `.ARM.exidx` is structurally intact; bounded instruction decoding inside a sized `STT_FUNC` proves SP preservation and return via `LR`/`ra`.
5. **`epilogue`** *(Arm ELFs only)* — Runs strictly on exact halted Arm instruction PCs inside `.ARM.exidx`-covered sized functions when `leaf` did not run; simulates the remaining straight-line epilogue over bounds-checked stack reads up to a bounded lookahead ceiling. Supersedes stale post-prologue EHABI or constant-CFA non-async `.debug_frame` rows, while leaving per-PC asynchronous DWARF CFI authoritative.
6. **`frame-pointer`** — Strictly gap-only last fallback (disabled unconditionally on Armv7-A). Whenever covering EHABI or DWARF CFI fails to parse or evaluate, GDR refuses to fall back to `frame-pointer` and stops immediately with that unwind-table error.
7. **`exception`** — Cross-stack transition when a recovered return address or frame marker signals an ARM M-profile `EXC_RETURN` or RISC-V M-mode trap; architecture hooks validate the exception frame and switch back to the interrupted stack segment.

### Summary Line and Common `stop_reason` Values

The summary line reports `<task>: <architecture>, <source>, <method>, <complete|partial> (<stop_reason>)`:

- `complete` means unwinding reached a verified root frame: `task-entry` (task entry), `task-exit` (proven task-exit routine), or `return-zero` (zero return address).
- `partial` means unwinding stopped early at a safety bound, missing unwind tables, or unverified port/state gate.

Common `stop_reason` values:

| `stop_reason` | Meaning and action |
| --- | --- |
| `synchronous-fault` | Crossed a precise ARM M-profile (`UsageFault`/`BusFault`/`MemManage`) or RISC-V M-mode (`mcause` 0/1/2/4/5/6/7) synchronous fault into the faulting task. |
| `max-depth` | Reached `--max-depth N` (maximum `64`). Increase `--max-depth` if the call stack is deeper. |
| `stack-bounds-unavailable` | Task stack bounds are missing. Enable `configRECORD_STACK_HIGH_ADDRESS=1` on FreeRTOS or verify that RT-Thread's DWARF types describe `stack_addr` and `stack_size`. |
| `smp-no-context` | Target task is actively running on a different SMP core than the halted GDB core. |
| `no-unwind-info` | No EHABI, DWARF CFI, `leaf` proof, or valid `frame-pointer` chain covered the frame PC. Check `-g3 -gdwarf-4` and `-funwind-tables`. |
| `ehabi-prologue-unexecuted` | Halted at an Arm function entry or pre-prologue prefix where EHABI's post-prologue rule does not apply and neither per-PC DWARF CFI nor `leaf` proof recovered a caller. |
| `fault-frame-imprecise` | Imprecise, stacking, vector-fetch, debug-event, `NMI`, `DebugMonitor`, or Armv6-M `HardFault` frame cannot be unwound reliably. |
| `exception-number-unverified` | Halted in a reserved exception number or an out-of-range external vector. |
| `port-configuration-unavailable` | Armv8-M Mainline ELF is missing required FPU/TrustZone/MPU compile macros (build with `-g3 -gdwarf-4`). |
| `unverified-port` | Target ISA/port or scheduler routine has no verified unwind profile (for example, Armv8-M Baseline / Cortex-M23). |
| `nested-trap-epc-unproven` | Nested RISC-V trap overwrote `mepc` before saving it (for example, RT-Thread E310 with `rt_interrupt_nest > 1`). |
| `loop` | Unwinding revisited an identical `(segment, pc, sp)` state or failed to advance SP monotonically, halting to prevent infinite recursion. |
| `task-not-found` / `ambiguous-target` | The requested task name did not match, or matched multiple tasks (pass a unique C symbol or TCB address). |

Enable debug logging to print detailed per-step diagnostic messages alongside the summary.

## Firmware Build Requirements

GDR relies on symbols, DWARF debugging information, and unwind tables in the unstripped ELF file to perform version verification, resolve layouts, and unwind task stacks.

### Mandatory Compiler and Linker Settings

1. **Explicit target and ABI flags** — Pass `-mcpu=... -mthumb -mfloat-abi=...` on Arm or `-march=... -mabi=...` on RISC-V so ELF CPU attributes match the target ABI (`aapcs32`, `aapcs32-vfp`, `ilp32`, `lp64`).
2. **DWARF 4 debugging and macro information (`-g3 -gdwarf-4`)**:
   - Retains kernel struct types and `.debug_frame` CFI (CIE versions `1`, `3`, and `4`).
   - GCC emits `.debug_macro` as a DWARF 4 extension. GDR's ELF macro reader checks `.debug_macro`, `.debug_str`, and `.debug_line_str` for version and configuration macros used by `gdr probe` and `gdr init`; it does not scan `.debug_macinfo`.
3. **Unwind tables (`-funwind-tables`)** — Emits `.ARM.exidx`/`.ARM.extab` on Arm and `.eh_frame` on RISC-V so every C frame carries deterministic unwind tables.
4. **Unstripped `.elf` and linker section retention**:
   - Load an unstripped `.elf` with full debugging information and sized `STT_FUNC` symbols in GDB (never pass `-s` to the GDB ELF).
   - Under `-Wl,--gc-sections`, keep unwind sections in the linker script: `KEEP(*(.eh_frame))` (and `KEEP(*(.eh_frame_hdr))` if present) on RISC-V/CFI targets; `*(.ARM.exidx*)` bounded by `__exidx_start` and `__exidx_end` on Arm targets.

### Mandatory RTOS and Interrupt Stack Configuration

- **Downward-growing stacks and task stack bounds** — Downward-growing stacks only (`portSTACK_GROWTH < 0`). FreeRTOS requires `configRECORD_STACK_HIGH_ADDRESS = 1` (`pxEndOfStack`); RT-Thread reads `stack_addr` and `stack_size` from the TCB.
- **Interrupt stack (MSP / ISR) bounds** — Cross-stack IRQ, fault, and trap unwinding requires known interrupt-stack bounds:
  - **ARM M-profile**: Export standard linker symbols (`__StackLimit`..`__StackTop` or `_sstack`..`_estack`), dedicated stack sections (`.irq_stack`, `.isr_stack`, `.stack`), or the vector-table initial MSP. Override with `__gdr_irq_stack_low` and `__gdr_irq_stack_top` for custom linker layouts (and `__gdr_vector_table_end` / `__gdr_armv6m_irq_count` on Armv6-M).
  - **RISC-V**: Export `__freertos_irq_stack_top` / `xISRStackTop` and `configISR_STACK_SIZE_WORDS` (or RT-Thread's verified trap stack symbols), with direct or vectored M-mode `mtvec` (`mstatus.MPP == M`).

### Recommended Settings

Listed from highest to lowest importance:

1. **`-g3 -gdwarf-4` in assembler flags (`AFLAGS`)** — Preserves assembly symbol bounds and emits the CFI described by the assembly handlers' `.cfi_*` directives.
2. **`-fno-lto`** — Keep LTO disabled; `-flto` can drop `.debug_macro`, rename static kernel symbols, and disrupt port or allocator detection.
3. **`-O0` or `-Og` (optimization level)** — `-O0` and `-Og` preserve the fullest call stacks. `-Os`, `-O2`, and `-O3` are supported alongside the mandatory settings above, though tail-call elision and inlining can shorten recovered call chains (`-fno-omit-frame-pointer` is optional because EHABI and DWARF CFI run first).

## Related Documentation

- Check ISA and port coverage in [Support Matrix](../reference/support-matrix.md).
- Read the full unwind pipeline specification in [Task Backtrace Engineering Reference (`docs/dev/backtrace.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md).
