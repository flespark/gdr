# Task Backtrace

Design, unwind rules, cross-stack verification gates, and target firmware
build requirements for `gdr backtrace`, `rtt backtrace`, `frt backtrace`, and
`gdr api backtrace`.
For module inventories see [`architecture.md`](architecture.md); for cross-RTOS
exclusions and per-RTOS/ISA matrices see [`boundary.md`](boundary.md)
([RT-Thread](boundaries/rtthread.md), [FreeRTOS](boundaries/freertos.md)); for
fixture lanes and acceptance tests see [`testing.md`](testing.md).

## End-to-End Task Backtrace Flow

GDR unwinds halted targets non-intrusively without inferior function calls,
memory writes, or raw stack scanning for candidate return addresses. Every task
backtrace runs through three sequential phases.

### 1. Seed, ABI, and Stack-Segment Validation

Before stepping any caller frame, GDR resolves the halted core or target task
(`core/backtrace/unwind_gdb.py` for bare-metal `gdr backtrace` / pre-init `gdr api backtrace`, and
`<rtos>/backtrace/unwind_gdb.py` when an adapter is active) and validates the
seed ([`core/backtrace/unwind.py`](../../core/backtrace/unwind.py)):

1. **RTOS identity, version, and struct layout**: Verified from explicit
   `gdr init <rtos> <version>` against ELF symbols and `-g3` DWARF macros;
   kernel feature toggles and TCB offsets derive from ELF DWARF (`<rtos>/layout.py`).
2. **ISA / ABI, saved-context, and scheduler verification**:
   - **Saved-context profile selection (`<rtos>/stack_frame_profile.py`)**: Reads
     ELF CPU attributes ([`core/elf.py`](../../core/elf.py)), kernel configuration
     macros, and pure-assembly or naked port switch/trap boundaries (supporting
     non-adjacent sized `STT_FUNC` spans and RISC-V `__global_pointer$`
     (`gp`/`x3`) linker relaxation), without disassembling C initialization
     routines (`rt_hw_stack_init`, Arm `pxPortInitialiseStack`) or requiring
     inlinable static C helpers (`prvSetupFPU`). Saved contexts decode only
     verified layouts (`<rtos>/backtrace/unwind.py`).
   - **Scheduler-transition verification (`<rtos>/backtrace/*_scheduler_switch.py`, `freertos/backtrace/switch_runtime.py`)**:
     Verifies pure-assembly and naked handler transition profiles
     (`PendSV_Handler`, `SVC_Handler`, first-task start,
     `freertos_risc_v_trap_handler`, `rt_hw_context_switch`, `trap_entry`)
     independently of compiled-C `vTaskSwitchContext`. Optional static store
     offsets (`freertos/backtrace/arm_switch_static.py`,
     `riscv_scheduler_switch.py`) distinguish pre-update and post-update PCs.
     The assembly profiles remain active when static offsets are unavailable.
     For missing offsets or reachable Arm PCs shared by both paths,
     `freertos/backtrace/switch_runtime.py` classifies `switch-before-update`
     versus `switch-after-update` from verified runtime handler stack linkage,
     M-profile `MSP`/`PSP`/`pxCurrentTCB` alignment, or RISC-V M-mode trap CSRs
     and interrupted frames (`scheduler-stage-ambiguous:vTaskSwitchContext` on
     ambiguity).
3. **Seed & segment bounds**:
   - Enforces recorded downward-growing task stack bounds
     (`configRECORD_STACK_HIGH_ADDRESS` on FreeRTOS; `stack_addr`/`stack_size` on
     RT-Thread) via typed `StackSegment` objects (`stack-bounds-unavailable`
     when absent).
   - Validates `seed.pc > 0` inside ELF `SHF_EXECINSTR` ranges and
     `low <= seed.sp <= high` (or refuses unstarted tasks unless TCB/entry/fill
     or verified first-start/switch-target evidence holds).
   - If halted directly at an exception entry (`seed.at_exception_entry`),
     runs `exception_hook` immediately under the exception budget before entering
     the ordinary frame loop.

```text
gdr backtrace [--max-depth N] [--json] / pre-init gdr api backtrace
  -> core.backtrace.unwind_gdb (live register seed, linker/ELF stack bounds)
rtt/frt backtrace [<task>] / gdr api backtrace -> adapter (backtrace/unwind_gdb.py)
  -> saved task profile (backtrace/unwind.py + stack_frame_profile.py)
     or live/handler/scheduler seed (backtrace/scheduler_seed.py / unwind_arm.py / unwind_riscv.py)
  -> core.elf (ELF sections, sized STT_FUNC symbols, CPU attributes, code bytes)
  -> step order: EHABI -> DWARF CFI -> leaf proof -> Arm epilogue proof -> FP fallback
  -> core.backtrace.unwind (PC - 1 normalization, exception hooks, bounds, budgets)
  -> frames + method + complete/stop_reason + messages
```

### 2. Per-Frame Step and Fallback Order

At each frame (`lookup_pc`), [`core/backtrace/unwind.py`](../../core/backtrace/unwind.py) tries
unwinding mechanisms in the order below.

1. **ARM `.ARM.exidx` / `.ARM.extab` (EHABI) first** *(ARM ELFs only)*:
   - Matches only when an `.ARM.exidx` entry pairs with an enclosing sized
     `STT_FUNC` symbol (`(entry.start & ~1) == symbol.start`); entries never
     inherit across uncovered gaps.
   - Executes integer pops and advances `vsp` across architectural VFP pop
     opcodes (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`) with strict
     register-range (`(operand >> 4) + (operand & 0x0F) <= 15` for `0xB3`,
     `0xC8`, `0xC9`, failing closed with `ehabi-spare`) and `[stack_low, stack_high]`
     bounds checks (`eh-stack-underflow` / `eh-stack-overflow`, `ehabi-truncated`).
     Compact model 0/1/2 programs that restore `LR` and end on a word boundary
     without a trailing `0xB0` (`Finish`) opcode resolve `PC` from restored `LR`.
   - Marks `has_metadata = True`. Because EHABI encodes a single post-prologue
     program per function, if `lookup_pc == symbol.start` and EHABI computes
     `new_sp != sp`, it logs `ehabi-prologue-unexecuted` and defers to per-PC
     DWARF CFI. A successful per-PC DWARF CFI step takes precedence over a
     conflicting EHABI result before the instruction checks below. Explicit
     `ehabi-*` stop reasons (`ehabi-cantunwind`, `ehabi-opcode-unsupported`, and
     so on) survive when CFI only reports `cfi-no-fde`.
2. **DWARF CFI second**:
   - Evaluates `.debug_frame`/`.eh_frame` (CIE versions `1`, `3`, and `4`) with
     on-demand binary search of the `.eh_frame_hdr` index (located via
     `PT_GNU_EH_FRAME` when present) and linear `.eh_frame` parsing if the
     index fails. Call frame instructions (`DW_CFA_*`) can carry bounded
     integer DWARF expressions. `DW_OP_stack_value` is terminal only and
     `DW_OP_reg*` is rejected.
   - Skips architectural FP/VFP target-register callee-save rules (Arm `64..95`
     and `256..287`; RISC-V `32..63`) during integer frame recovery while
     failing closed (`cfi-register-unsupported`, `cfi-cfa-register-unsupported`,
     `cfi-return-register-unsupported`) on unknown register numbers or non-core
     CFA, return, or source registers.
   - Captures all 31 non-zero RISC-V integer GPRs (`x1..x31` in
     `RISCV_CONVENTION.live_registers`) for live seeds so `t0` (`x5`)
     return-column CFI (`-msave-restore`) and caller-saved register rules unwind.
   - Resolves unique compiler-suffixed static task-exit sentinels
     (`ElfImage.resolve_static_symbol` matching `.lto_priv.*`, `.constprop.*`,
     `.isra.*`, `.part.*`) when the bare symbol is absent.
   - Marks `has_metadata = True` whenever an FDE row or metadata parse error is
     present.
3. **Instruction-proven `leaf` return third**:
   - Runs **only** on a clean metadata gap (`not has_metadata`, or
     `ehabi-prologue-unexecuted` without parse failures) when `.ARM.exidx` is
     structurally intact.
   - Decodes bounded straight-line instructions inside the sized `STT_FUNC`
     function (`core/backtrace/unwind_leaf.py`) to prove SP preservation and return
     through `LR`/`ra`, stripping any clobbered registers so stale values are
     not reused by callers.
4. **Arm epilogue proof**:
   - At an exact halted Arm instruction PC (`lookup_pc == pc`),
     [`unwind_epilogue.py`](../../core/backtrace/unwind_epilogue.py) simulates the
     remaining straight-line epilogue within the sized ELF function. The proof
     scans up to eight instructions (`MAX_EPILOGUE_LOOKAHEAD = 8`) and checks
     stack bounds and an unconditional return. A backward Thumb-2 `IT`-shadow
     check and the A32 condition code rule refuse potentially predicated
     instructions.
   - GDR requires a matching EHABI entry whose program succeeds or reports
     a recognized stale-state error. The proof can recover the caller when
     EHABI and any non-async `.debug_frame` row describe a frame the epilogue
     has dismantled. GDR records `method == "epilogue"` when the proof supplies
     the caller. A valid per-PC asynchronous CFI row takes precedence when its
     CFA or return rules change through the epilogue. CFI also takes precedence
     when it agrees with the proof. RISC-V uses its CFI and metadata-gap rules.
5. **Frame-pointer (`FP`) fallback last — strictly gap-only**:
   - Runs **only** when `outcome is None`, `allow_frame_pointer` is enabled,
     and `not has_metadata` (disabled unconditionally on Armv7-A).
   - **No fallback after metadata failure**: whenever EHABI or DWARF CFI
     covered `lookup_pc` (`has_metadata == True`) and failed (corrupt table,
     unsupported CFA rule, expression error/budget exhaustion), `FP` fallback
     is prohibited and unwinding stops immediately with that metadata error.

### 3. Cross-Stack Transitions, PC Normalization, and Invariants

After recovering `(new_regs, new_sp, raw_caller)` from a step:

- **Exception/trap crossing**: If `exception_detector(raw_caller)` matches
  (such as Arm M-profile `EXC_RETURN`), `_apply_transition` invokes the
  architecture `exception_hook` (`core/backtrace/unwind_arm.py` or `core/backtrace/unwind_riscv.py`)
  to validate the exception frame and switch back to the interrupted segment
  under independent `max_exception_depth` and `max_exception_bytes` budgets.
- **PC lookup normalization**: Ordinary call sites look up caller unwind info at
  `caller_pc - 1`; seeds, signal CIE frames, crossed exception PCs, and proven
  task roots retain exact PCs.
- **Safety checks**: Every step requires `caller_lookup_pc` inside executable ELF
  code ranges (`is_code`), monotonic stack progression (`new_sp >= sp`), valid
  segment bounds (`low <= new_sp <= high`), unique `(segment, pc, sp)` state
  (`loop` rejection), and depth within `max_depth`.

## Cross-Stack Exception, Fault, and Scheduler Gates

### Arm M-Profile IRQ, Fault, and Vector Resolution

Cross-stack M-profile unwinding (`core/backtrace/unwind_arm.py`) requires readable
`xPSR`/`MSP`/`PSP`, proven running-scheduler task ownership, resolved MSP
bounds, and external vector capacity checks:

- **MSP bounds resolution**: Resolves interrupt stack bounds from standard
  linker symbols (`__StackLimit`..`__StackTop`, `_sstack`..`_estack`), dedicated
  ELF stack sections (`.irq_stack`, `.isr_stack`, `.stack`), or the vector-table
  initial MSP (`__gdr_irq_stack_low` and `__gdr_irq_stack_top` override).
- **Vector capacity & VTOR**:
  - **Armv6-M** requires Cortex-M0 `CPUID`, fixed-zero vector base without
    `ICTR`/`VTOR`/`CCR`, and derives external IRQ capacity from `.isr_vector`,
    `__Vectors_End`, or the first code symbol after `0x0` (`__gdr_vector_table_end`
    and `__gdr_armv6m_irq_count` override). Cortex-M0+ and relocated VTOR are
    unverified.
  - **Armv7-M / Armv7E-M / Armv8-M Mainline** enforce `ICTR` external vector
    capacity `<= 47` and readable `FPCCR` when decoding extended VFP frames
    (`EXC_RETURN=0xFFFFFFE1/E9/ED`).
- **Exception numbers & faults**:
  - `NMI` and `DebugMonitor` stop with `exception-number-unverified`.
  - Synchronous faults unwind into the faulting task with
    `stop_reason=synchronous-fault` when SCB registers (`CFSR`/`HFSR`/`MMFAR`/`BFAR`)
    prove a precise fault cause; imprecise, stacking, vector-fetch, and
    debug-event faults stop with `fault-frame-imprecise`. `IACCVIOL` has no live
    QEMU fault path.
  - **Armv8-M Mainline** requires explicit FPU/TrustZone/MPU compile macros
    (`port-configuration-unavailable` otherwise). **Armv8-M Baseline**
    (`Cortex-M23`) is unsupported (`unverified-port`).

### RISC-V M-Mode Trap & Scheduler Verification

RISC-V unwinding (`core/backtrace/unwind_riscv.py`, `<rtos>/backtrace/riscv_scheduler_switch.py`)
verifies that the direct or vectored `mtvec` slot reaches the trap entry
directly or through a single decoded jump. It requires resolved ISR stack bounds
(`__freertos_irq_stack_top`, `xISRStackTop`, or `configISR_STACK_SIZE_WORDS`) and
compiled instruction evidence for the trap and switch blocks
(`scheduler-stage-ambiguous:*` when unverified). Machine-mode entry requires
live `mstatus.MPP == M`. After the trap saves its frame, GDR can verify a
cleared live `mstatus` against a readable saved Machine-mode status slot.

## Firmware Build & Configuration Requirements

### Mandatory for Unwinding and Verification

1. **Target architecture and ABI flags**: Pass explicit CPU, ISA, and float ABI
   flags (`-mcpu=... -mthumb -mfloat-abi=...` on Arm; `-march=... -mabi=...` on
   RISC-V) so ELF attributes match target calling conventions (`aapcs32`,
   `aapcs32-vfp`, `ilp32`, `lp64`).
2. **DWARF debugging and macro information (`-g3 -gdwarf-4`)**:
   - `-g` emits `.debug_frame` (used alongside `.ARM.exidx` and required for
     entry/no-EHABI sites) plus kernel struct debug types.
   - `-g3 -gdwarf-4` keeps `.debug_frame` within supported CIE versions
     `1`/`3`/`4`. GCC can emit `.debug_macro` as an extension when targeting
     DWARF 4. The ELF macro reader checks `.debug_macro`, `.debug_str`, and
     `.debug_line_str` for kernel version and configuration macros used by
     `gdr init` and `gdr probe`. It does not scan `.debug_macinfo`.
3. **Unwind tables (`-funwind-tables`)**: Emits `.ARM.exidx`/`.ARM.extab` on Arm
   and `.eh_frame` on RISC-V so every C frame carries deterministic unwind
   metadata.
4. **Unstripped `.elf` & linker section retention**:
   - Keep full debug info and sized `STT_FUNC` symbols in the `.elf` passed to
     GDB (never strip `-s` the GDB `.elf`; flashing a separate `.bin` is fine).
   - Under `-Wl,--gc-sections`, keep unwind sections alive:
     `KEEP(*(.eh_frame))` (and `KEEP(*(.eh_frame_hdr))` if present) on
     RISC-V/CFI targets, and `*(.ARM.exidx*)` with `__exidx_start`/`__exidx_end`
     on Arm.
5. **RTOS stack bounds & IRQ stack symbols**:
   - Enable `configRECORD_STACK_HIGH_ADDRESS = 1` in FreeRTOS
     (`pxEndOfStack`). Downward-growing stacks only (`portSTACK_GROWTH < 0`).
   - Export MSP / ISR stack bounds (linker symbols/sections above on Arm;
     `__freertos_irq_stack_top` / `xISRStackTop` / `configISR_STACK_SIZE_WORDS`
     on RISC-V) for cross-stack IRQ, fault, and trap unwinding.

### Recommended Build Options

- **`-fno-lto`**: Avoids cross-TU inlining/splitting that can erase or alter
  `STT_FUNC` boundaries and compiled port/scheduler verification patterns.
- **`-g3 -gdwarf-4` in `AFLAGS`**: Preserves symbol bounds and emits the CFI
  described by assembly handlers' `.cfi_*` directives in `.debug_frame`.
- **`-O0` or `-Og`**: Keeps prologue/epilogue CFI and compiled port routines
  predictable (`-fno-omit-frame-pointer` is optional because metadata unwinds
  first and `FP` runs only on clean metadata gaps).
