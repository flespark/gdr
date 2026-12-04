# Backtraces

GDR unwinds halted bare-metal targets, currently running RTOS tasks, saved task contexts, and cross-stack IRQ/fault/trap frames without resuming the target, calling inferior code, or scanning raw stack memory for return addresses.

## Running Backtraces

### Bare-Metal Targets (Before `gdr init`)

Use `gdr backtrace` (alias `gdr bt`) when debugging bare-metal firmware with no active RTOS adapter:

```gdb
(gdb) gdr backtrace
(gdb) gdr backtrace --max-depth 16
(gdb) gdr backtrace --json
```

- `--max-depth N` accepts `1` through `64` (default `32`).
- `--json` outputs one JSON backtrace response.
- Once an RTOS adapter is initialized, `gdr backtrace` refuses to run and directs you to `rtt bt` or `frt bt`.

### RTOS Sessions (After `gdr init`)

Use `rtt backtrace` on RT-Thread or `frt backtrace` on FreeRTOS (aliases `bt` and `cb`):

```gdb
(gdb) rtt backtrace
(gdb) rtt bt worker1
(gdb) frt bt --max-depth 24 "Tmr Svc"
```

- Omitting `<task>` unwinds the selected core's currently running task (or the live pre-scheduler context if halted before scheduler startup).
- Place `--max-depth` before or after the task selector. Enclose task names containing spaces in double quotes.
- Passing `<task>` resolves the task by name, C symbol, or TCB address and unwinds its saved switch context (or live context if that task is running on the halted core).
- To unwind a task automatically on every stop, register a backtrace watch (for example, `rtt watch bt worker1 --max-depth 12`; see [Stop-Time Watches](workflow.md#stop-time-watches)).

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
| `#` | Frame index starting at `0` for the seed PC. |
| `PC` | Instruction address of the frame. |
| `Function` | Resolved symbol and offset, or raw hexadecimal address when unnamed. |
| `Source` | Source file and line number when DWARF line info covers the PC. |
| `Method` | Unwind evidence that produced this frame (`seed`, `ehabi`, `cfi`, `leaf`, `frame-pointer`, or exception transition). |

### Unwind Priority Order

At each frame, GDR applies unwind mechanisms in strict order:

1. **ARM `.ARM.exidx` / `.ARM.extab` (`ehabi`)** — ARM ELFs only, matched strictly to enclosing sized `STT_FUNC` symbols. Per-PC DWARF CFI overrides EHABI at prologue or shrink-wrapped sites when EHABI's single post-prologue rule disagrees.
2. **DWARF call frame information (CFI, `cfi`)** — Evaluates `.debug_frame` / `.eh_frame` (CIE versions `1`, `3`, and `4`).
3. **Instruction-proven leaf return (`leaf`)** — Runs only on clean metadata gaps when bounded instruction decoding inside the sized `STT_FUNC` proves SP preservation and return via `LR`/`ra`.
4. **Frame-pointer fallback (`frame-pointer`)** — Strictly gap-only (disabled whenever EHABI or DWARF CFI covered the PC and failed to parse or evaluate, and disabled unconditionally on Armv7-A).

### Summary Line and Stop Reasons

The summary line reports `<task>: <architecture>, <source>, <method>, complete|partial (<stop_reason>)`:

- `complete` means unwinding reached a verified task root or zero return address.
- `partial` means unwinding stopped early at a safety bound, missing metadata, or unverified port/state gate.

Common `stop_reason` values:

| Stop reason | Meaning and action |
| --- | --- |
| `max-depth` | Reached `--max-depth N` (maximum `64`). Increase `--max-depth` if the call stack is deeper. |
| `stack-bounds-unavailable` | Task stack bounds are missing. Enable `configRECORD_STACK_HIGH_ADDRESS=1` on FreeRTOS or check that RT-Thread's DWARF types describe `stack_addr` and `stack_size`. |
| `smp-no-context` | Target task is actively running on a different SMP core than the halted GDB core. |
| `no-unwind-info` | No EHABI, DWARF CFI, leaf proof, or valid frame-pointer chain covered the frame PC. Check `-g3 -gdwarf-4` and `-funwind-tables`. |
| `synchronous-fault` | Crossed a precise Arm M-profile synchronous fault (`CFSR`/`HFSR`) into the faulting task. |
| `fault-frame-imprecise` | Imprecise, stacking, vector-fetch, or debug-event fault cannot be unwound reliably. |
| `exception-number-unverified` | Halted in `NMI`, `DebugMonitor`, or an out-of-range vector (`> 47`). |
| `port-configuration-unavailable` | Armv8-M Mainline ELF is missing required FPU/TrustZone/MPU compile macros (build with `-g3 -gdwarf-4`). |
| `unverified-port` | Target ISA/port or scheduler routine has no verified unwind profile (for example, Armv8-M Baseline / Cortex-M23). |
| `nested-trap-epc-unproven` | Nested RISC-V trap overwrote `mepc` before saving it (for example, RT-Thread E310 with `rt_interrupt_nest > 1`). |
| `loop` | Unwinding revisited an identical `(segment, pc, sp)` state and halted to prevent infinite recursion. |
| `task-not-found` / `ambiguous-target` | The requested task name did not match, or matched multiple tasks (pass a unique symbol or TCB address). |

## Firmware Build Requirements

### Mandatory Settings

1. **Explicit target and ABI flags** — Pass `-mcpu=... -mthumb -mfloat-abi=...` on Arm or `-march=... -mabi=...` on RISC-V so ELF CPU attributes match the target ABI (`aapcs32`, `aapcs32-vfp`, `ilp32`, `lp64`).
2. **DWARF 4 debugging and macro information (`-g3 -gdwarf-4`)** — Retain kernel struct types and CFI in `.debug_frame`. GCC can emit `.debug_macro` as a DWARF 4 extension. GDR's ELF macro reader checks `.debug_macro`, `.debug_str`, and `.debug_line_str` for version and configuration macros. It does not scan `.debug_macinfo`.
3. **Unwind tables (`-funwind-tables`)** — Emits `.ARM.exidx`/`.ARM.extab` on Arm and `.eh_frame` on RISC-V so every C frame carries deterministic unwind metadata.
4. **Unstripped `.elf` and linker section retention** — Load an unstripped `.elf` with sized `STT_FUNC` symbols in GDB (never pass `-s` to the GDB ELF). Under `-Wl,--gc-sections`, keep unwind sections in the linker script:
   - RISC-V / CFI targets: `KEEP(*(.eh_frame))` (and `KEEP(*(.eh_frame_hdr))` if present).
   - Arm targets: `*(.ARM.exidx*)` bounded by `__exidx_start` and `__exidx_end`.
5. **Task and ISR stack bounds**:
   - **FreeRTOS**: Set `configRECORD_STACK_HIGH_ADDRESS = 1` (`pxEndOfStack`). Downward-growing stacks only (`portSTACK_GROWTH < 0`).
   - **Arm M-profile IRQ/fault stacks**: Export MSP bounds via standard linker symbols (`__StackLimit`..`__StackTop` or `_sstack`..`_estack`), dedicated stack sections (`.irq_stack`, `.isr_stack`, `.stack`), or the vector-table initial MSP. Override with `__gdr_irq_stack_low` and `__gdr_irq_stack_top` when custom linker layouts are used (and `__gdr_vector_table_end` / `__gdr_armv6m_irq_count` on Armv6-M).
   - **RISC-V M-mode trap stacks**: Export `__freertos_irq_stack_top` / `xISRStackTop` / `configISR_STACK_SIZE_WORDS` (or RT-Thread's verified trap stack symbols) with direct-mode `mtvec` (`mstatus.MPP == M`).

### Recommended Settings

- **`-O0`, `-Og`, `-Os`, `-O2`, or `-O3`** — `-O0` and `-Og` preserve the fullest call stacks. `-Os`, `-O2`, and `-O3` are supported alongside the mandatory settings above; tail-call elision and inlining can shorten recovered call chains. (`-fno-omit-frame-pointer` is optional because EHABI and DWARF CFI run first.)
- **`-fno-lto`** — Keep LTO disabled; `-flto` can drop `.debug_macro`, rename static kernel symbols, and disrupt port or allocator detection.
- **`-g3 -gdwarf-4` in assembler flags (`AFLAGS`)** — Preserves symbol bounds and emits the CFI described by the assembly handlers' `.cfi_*` directives.

## Related Documentation

- Check ISA and port coverage in [Support Matrix](../reference/support-matrix.md).
- Read the full unwind pipeline specification in [Task Backtrace Engineering Reference (`docs/dev/backtrace.md`)](https://github.com/flespark/gdr/blob/main/docs/dev/backtrace.md).
