# Task Backtrace

Vertically coupled module reference for GDR's bounded unwinding pipeline:
RTOS-agnostic 3-phase unwind flow, saved-frame profiles, bare-metal
`gdr backtrace`, cross-stack verification contracts, firmware build
requirements, and cross-RTOS exclusions, followed by a four-axis capability
overview and per-RTOS backtrace matrices under `docs/dev/backtrace/`. Per-file
module ownership lives in [`architecture.md`](architecture.md); ELF parsing
lives in [`elf-parser.md`](elf-parser.md); instruction decoders live in
[`instruction-decoders.md`](instruction-decoders.md); verification tiers and
fixture lanes live in [`testing.md`](testing.md).

## End-to-End Task Backtrace Flow

GDR unwinds halted targets non-intrusively without inferior function calls,
memory writes, or raw stack scanning for candidate return addresses. Both
bare-metal (`gdr backtrace` / `gdr bt`, refused once an RTOS adapter is active
— returning `bare_metal_only` with `--json` — plus pre-init `gdr api backtrace`)
and RTOS task backtraces (`<rtos> bt [<task>]` and post-init
`gdr api backtrace`) run through three sequential phases under explicit unwind
budgets (`Method`, `UnwindError`, `MAX_CIE_COUNT`, `MAX_FDE_COUNT`,
`MAX_CFI_*`, `MAX_EHABI_OPCODES`, `MAX_STATE_DEPTH`, `MAX_FRAMES`, and
`MAX_FRAME_READ`).

### 1. Seed, ABI, and Stack-Segment Validation

Before stepping any caller frame, GDR resolves the halted core or requested task
and validates its initial seed:

1. **Bare-metal vs. adapter identity and layout**:
   - **Bare-metal (`gdr backtrace`)**: Runs only when no RTOS adapter is
     initialized. Reads live target registers, ELF CPU attributes, ELF unwind
     tables, and linker/ELF/vector boot-stack bounds directly in core.
   - **RTOS task backtrace**: Verified from explicit `gdr init <rtos> <version>`
     against ELF symbols and `-g3` DWARF macros; kernel feature toggles and
     task-struct layouts derive from ELF DWARF debugging information.
2. **ISA / ABI, saved-context profiles, and scheduler verification**:
   - **Saved-frame profiles (`SavedStackContext`, `StackContextSelection`, `decode_profile_slots`)**:
     Core defines immutable saved-frame profile records (slot offsets,
     `context_span`, optional `context_in_tcb`, explicit `slot_aliases`,
     `ValidationLevel` in `"synthetic"` / `"file-only"` / `"live"`, and
     `StatusKind` for Arm xPSR/CPSR) plus bounded slot readers (`read_slot`,
     `read_block`, `decode_profile_slots`, `armv8m_psplim_valid`). Only
     `validation == "live"` profiles pass runtime gates. Saved-frame parsing is
     strictly pure and performs zero instruction decoding; all instruction
     decoding stays localized to [`instruction-decoders.md`](instruction-decoders.md).
   - **Saved-context profile selection**: Optimizing compilers (`-O0` through
     `-Ofast`, `-ffunction-sections`, `-Wl,--gc-sections`, shrink-wrapping, and
     save/restore outlining) reshape compiled C prologues, epilogues, and
     scheduler helpers and can reorder sections between port routines. Adapters
     therefore select saved-context layouts from ELF CPU/ABI attributes, kernel
     configuration macros, and pure-assembly or naked port switch/trap evidence
     — bounding compiled port routines by each symbol's unique non-zero ELF
     function size first (falling back to adjacent assembly labels only when
     symbol size is zero) so section reordering never decodes intervening
     functions — rather than matching brittle instruction templates against
     inlinable C helpers. Saved contexts decode only verified layouts. When a
     kernel TCB omits a live program counter, GDR reads a task's last PC from
     its saved switch frame only when port evidence proves the frame layout and
     the decoded address resolves to valid executable code or a proven entry
     site; unproven PCs render `N/A`.
   - **Scheduler-transition verification**: Pure-assembly and naked switch/trap
     handlers are verified independently of compiled-C task-selection routines.
     When static store-offset analysis proves a unique task-pointer store with
     shared return epilogues, three-way scheduler partitioning keeps exclusive
     pre-update and post-update PCs on static stages and delegates only shared
     PCs (or unpartitioned compiled-C paths) to runtime classification from
     verified live handler state — avoiding both wholesale loss of static stages
     and ambiguous ownership guesses, and failing closed on ambiguity.
3. **Seed and segment bounds**:
   - Enforces kernel-recorded downward-growing task stack bounds via typed stack
     segments (`stack-bounds-unavailable` when absent).
   - Validates that the seed PC falls inside executable ELF ranges and the seed
     SP lies within recorded segment bounds (or requires explicit entry/fill or
     verified first-start/switch-target evidence for unstarted tasks).
   - When halted directly at an exception entry, validates and crosses the
     exception transition under independent exception budgets before entering
     the ordinary frame loop.

```text
gdr backtrace [--max-depth N] [--json] / pre-init gdr api backtrace
  -> core live-register seed, linker/ELF stack bounds, ELF unwind tables
adapter backtrace [<task>] / post-init gdr api backtrace
  -> adapter saved-context, live, handler, or scheduler-stage seed
  -> ELF unwind sections, sized symbols, CPU attributes, executable ranges
  -> step order: EHABI -> DWARF CFI -> leaf proof -> Arm epilogue proof -> gap-only FP
  -> cross-stack transition hooks, segment bounds, loop and budget guards
  -> frames + method + complete/stop_reason + messages
```

### 2. Per-Frame Step and Fallback Order

At each frame, the core unwinder evaluates recovery mechanisms in the order
below:

1. **ARM `.ARM.exidx` / `.ARM.extab` (EHABI) first** *(Arm ELFs only)*:
   - Matches only when an `.ARM.exidx` entry pairs with an enclosing sized
     function symbol; entries never inherit across uncovered gaps.
   - Handles integer and architectural VFP stack pops with register-range and
     stack-bounds validation, failing closed on unsupported or truncated
     programs.
   - Because `.ARM.exidx` encodes one post-prologue program per function and
     optimizing compilers can schedule stack-neutral instructions ahead of a
     prologue, an unexecuted prologue at function entry — or at an exact stop PC
     inside a bounded straight-line, stack-neutral prefix before the prologue —
     defers to per-PC DWARF CFI or leaf proof (stopping with
     `ehabi-prologue-unexecuted` when neither recovers a caller) instead of
     applying post-prologue EHABI to an unpushed stack or stepping directly
     without proof (which risks fabricating caller frames if execution jumped
     into the prefix mid-block). A successful per-PC CFI step takes precedence
     over a conflicting EHABI result, while explicit fatal `ehabi-*` stop
     reasons survive when CFI reports no covering FDE.
2. **DWARF CFI second**:
   - Evaluates `.debug_frame`/`.eh_frame` (CIE versions `1`, `3`, and `4`) with
     on-demand binary search of `.eh_frame_hdr` (`PT_GNU_EH_FRAME`) and linear
     fallback when the index is unavailable.
   - Supports bounded integer DWARF expressions while rejecting
     register-location expressions and non-core CFA, return, or source
     registers; skips architectural FP/VFP callee-save rules during integer
     recovery.
   - Captures the full integer register set on live seeds so compiler
     save/restore outlined helpers (`-msave-restore`) unwind cleanly when CFI
     is present, and resolves unique compiler-suffixed static task-exit
     sentinels (`.lto_priv.*`, `.constprop.*`, `.isra.*`, `.part.*`).
3. **Instruction-proven `leaf` return third**:
   - Runs **only** on a clean unwind-table gap (or unexecuted-prologue deferral)
     when unwind tables are structurally intact.
   - Proves a bounded straight-line stack-neutral return within a sized function
     and clears clobbered registers so stale values are not reused by callers.
4. **Arm epilogue proof fourth** *(Arm ELFs only)*:
   - Because `.ARM.exidx` carries a single post-prologue unwind program and
     default Arm builds without `-fasynchronous-unwind-tables` keep body CFA
     rules constant across epilogue teardown in `.debug_frame`, halting
     mid-epilogue causes post-prologue tables to overshoot the caller frame. On
     exact halted Arm instruction PCs inside `.ARM.exidx`-covered sized
     functions, GDR therefore runs a bounded forward proof over its built-in,
     zero-dependency instruction decoders and bounds-checked stack reads up to
     the lookahead ceiling — recovering callers without an external
     disassembler, asynchronous unwind tables, or raw stack scanning.
   - Fails closed on predicated execution blocks, conditional instructions,
     branches, calls, unpopped indirect returns, out-of-bounds reads, and
     unknown code so false-predicated early returns never fabricate callers.
   - Supersedes stale post-prologue EHABI or constant-CFA non-async
     `.debug_frame` rows and records `method == "epilogue"`, while leaving
     per-PC asynchronous DWARF CFI authoritative. RISC-V never invokes Arm
     epilogue proofs because RISC-V uses per-PC DWARF CFI rather than
     `.ARM.exidx`. Any newly admitted Arm epilogue encoding stays localized to
     the built-in decoders with differential decoder parity tests.
5. **Frame-pointer (`FP`) fallback last — strictly gap-only**:
   - Runs **only** when no earlier mechanism succeeded, frame-pointer fallback
     is enabled (disabled unconditionally on Armv7-A), and neither EHABI nor CFI
     covered the frame.
   - Whenever covering unwind tables fail to parse or evaluate with an error,
     `FP` fallback is prohibited and unwinding stops immediately with that
     table error.

### 3. Cross-Stack Transitions, PC Normalization, and Invariants

After each frame step recovers caller state:

- **Exception/trap crossing**: When a recovered return address or frame marker
  signals an exception boundary, the architecture transition hook validates the
  exception frame and switches segments under independent exception-depth and
  byte-read budgets.
- **Call-site lookup normalization**: Ordinary call sites resolve unwind tables
  inside the call instruction rather than the following instruction; halted
  seeds, signal frames, crossed exception frames, and proven task roots retain
  exact addresses.
- **Safety checks**: Every step requires an executable caller address, monotonic
  stack progression within segment bounds, acyclic `(segment, pc, sp)` state
  (`loop` rejection), and depth within `max_depth`.

## Cross-Stack Exception, Fault, and Scheduler Gates

### ARM M-profile IRQ, Fault, and Vector Resolution

Cross-stack ARM M-profile unwinding requires readable live exception/stack
system state, proven running-scheduler task ownership, resolved interrupt-stack
bounds, and external vector capacity verification:

- **Interrupt-stack bounds resolution**: Resolves handler stack bounds from
  standard linker symbols, dedicated ELF stack sections, vector-table initial
  stack pointer, or explicit GDR override symbols. Non-zero SMP cores resolve
  their explicit per-core bound symbol pair and fail closed without falling
  back to core `0`.
- **Vector capacity and vector base**:
  - **Armv6-M** requires verified Cortex-M0 identity and fixed-zero vector base,
    deriving external IRQ capacity from the vector section or symbol bounds
    (with explicit GDR override symbols). Cortex-M0+ and relocated vector tables
    are unverified.
  - **Armv7-M / Armv7E-M / Armv8-M Mainline** enforce bounded external vector
    capacity and readable floating-point context state when decoding extended
    VFP exception frames.
- **Exception numbers and faults**:
  - System exceptions (`NMI`, `DebugMonitor`, `SysTick`) unwind across the
    handler stack; reserved exception numbers stop with
    `exception-number-invalid` and external IRQs beyond resolved vector capacity
    stop with `exception-number-unimplemented` (or `exception-capacity-unavailable`
    when capacity cannot be proved).
  - Synchronous faults unwind into the faulting task with
    `stop_reason=synchronous-fault` only when system fault status registers
    prove a precise fault cause; imprecise, stacking, vector-fetch, and
    debug-event faults stop with `fault-frame-imprecise`.
  - **Armv8-M Mainline** requires explicit FPU/TrustZone/MPU compile macros
    (`port-configuration-unavailable` otherwise). **Armv8-M Baseline**
    (`Cortex-M23`) is unsupported (`unverified-port`).

### RISC-V M-Mode Trap & Scheduler Verification

RISC-V unwinding verifies that the direct or vectored trap-vector slot reaches
the verified trap entry directly or through a single decoded jump. It requires
resolved interrupt-stack bounds and compiled instruction evidence for the port's
trap and context-switch blocks (`scheduler-stage-ambiguous:*` when unverified).
Machine-mode entry requires Machine-mode privilege status; once the trap
prologue has saved its frame, GDR can validate a cleared live status register
against a readable saved Machine-mode status slot in the trap frame.

FreeRTOS `V11.3.1` `configENABLE_FPU == 1` images verify the conditional
`mstatus.FS == Dirty` FPU save/restore block (`f0..f31` plus `fcsr`), dual
stack-pointer adjustments, and the `mstatus.FS` clean initial-stack mask before
selecting dual basic and FPU-dirty saved-context profiles. Clean and dirty
frames both keep `mepc` at offset zero; GDR selects the active layout from
saved `mstatus.FS` (or live status before the trap stores it) and crosses clean
or dirty trap frames with the matching frame extent. Verification fails closed
on `configENABLE_VPU == 1`, unsupported FP widths, `rv64if` (`F < W`), extra
stack adjustments, missing FPU/VPU context macros when present, and missing CPU
`f`/`d` extensions.

RT-Thread `rv64` `4.1.1` `ARCH_RISCV_FPU` images verify unconditional
two-segment `32 * FREGBYTES` + `32 * REGBYTES` frames across
`rt_hw_context_switch`, `rt_hw_context_switch_exit`, and `trap_entry`, plus
`context-switch-fpu-saving`, `trap-prologue-fpu-saving`, and
`restore-fpu-window` stages; width mismatches fail closed. RT-Thread
`RT_USING_SMP` images select mutually exclusive SMP profiles (never UP) that
verify `rt_hw_context_switch_to`, `rt_hw_context_switch`,
`rt_hw_context_switch_interrupt` (`rt_cpus_lock_status_restore`), `trap_entry`
(`rt_scheduler_do_irq_switch` and tail `rt_hw_context_switch_exit`), and the
optional `RT_USING_SIGNALS` preamble (`rt_signal_check` over the per-hart IRQ
stack). Stops inside `rt_cpus_lock_status_restore`,
`rt_scheduler_do_irq_switch`, and `rt_signal_check` require CFI linkage;
injected signal frames must match `_signal_entry`, `ra == 0`, and in-bounds
saved `a0`, otherwise unwinding fails closed with
`scheduler-signal-context-unproven`. Hybrid/partial symbol sets, `e310` SMP,
and FreeRTOS RISC-V SMP images fail closed.

## Firmware Build & Configuration Requirements

### Mandatory for Unwinding and Verification

1. **Target architecture and ABI flags**: Pass explicit CPU, ISA, and float ABI
   flags (`-mcpu=... -mthumb -mfloat-abi=...` on Arm; `-march=... -mabi=...` on
   RISC-V) so ELF attributes match target calling conventions.
2. **DWARF debugging information and macro tables (`-g3 -gdwarf-4`)**:
   - `-g` emits `.debug_frame` plus kernel struct debug types.
   - `-g3 -gdwarf-4` keeps `.debug_frame` within supported CIE versions
     `1`/`3`/`4` and emits `.debug_macro` tables used by `gdr init` and
     `gdr probe` (`.debug_macinfo` is not scanned).
3. **Unwind tables (`-funwind-tables`)**: Emits `.ARM.exidx`/`.ARM.extab` on Arm
   and `.eh_frame` on RISC-V so every C frame carries deterministic unwind
   tables.
4. **Unstripped `.elf` and linker section retention**:
   - Keep full DWARF debugging information and sized function symbols in the
     `.elf` loaded into GDB (flashing a separate `.bin` is fine).
   - Under `-Wl,--gc-sections`, keep unwind sections alive (`.eh_frame` and
     optional `.eh_frame_hdr` on RISC-V/CFI targets; `.ARM.exidx*` with its
     linker start/end bounds on Arm).
5. **Stack bounds and IRQ stack symbols**:
   - Enable adapter-required task stack-high-address recording (see per-RTOS
     adapter references) with downward-growing stacks.
   - Export interrupt-stack bounds symbols or sections for cross-stack IRQ,
     fault, and trap unwinding.

### Recommended Build Options

Listed from highest to lowest importance:

1. **`-g3 -gdwarf-4` in `AFLAGS`**: Preserves symbol bounds and emits
   `.debug_frame` CFI for assembly handlers.
2. **`-fno-lto`**: Keep LTO disabled; `-flto` can drop `.debug_macro`, rename
   file-static kernel globals, and inline verified kernel routines across
   translation units.
3. **`-O0` or `-Og` (optimization level)**: `-O0` and `-Og` preserve the fullest
   call chains; `-Os`, `-O2`, and `-O3` are supported alongside the mandatory
   flags above (see
   [Cross-RTOS Backtrace Boundaries and Exclusions](#cross-rtos-backtrace-boundaries-and-exclusions)
   and [`testing.md`](testing.md) for verified `-Os`/`-O2`/`-Ofast` QEMU lanes).
   `-fno-omit-frame-pointer` is optional because unwind tables run before
   frame-pointer fallback.

## Cross-RTOS Backtrace Boundaries and Exclusions

The operational limits below apply across bare-metal and all RTOS adapters:

- **SMP core context**: Core assignments and per-core task pointers come from
  shared kernel memory rather than switching GDB inferiors or per-core register
  banks (see [`gdb-bridge.md`](gdb-bridge.md#halted-target-non-intrusion-and-smp-contract)).
  Tasks actively executing on cores other than the halted GDB core always fail
  backtrace with `smp-no-context`.
- **Stack direction and bounds**: Unwinding supports downward-growing stacks
  only and requires kernel-recorded or boot stack bounds
  (`stack-bounds-unavailable` when absent; see
  [`rtos-adapter.md`](rtos-adapter.md#downward-stack-direction-and-bounds-prerequisite)).
- **Unwind-table and fallback limits**: Frame-pointer fallback is prohibited
  whenever CFI or EHABI tables fail to parse or evaluate with an error, and is
  disabled on Armv7-A. DWARF expressions are limited to bounded integer value
  evaluation (register-location expressions are rejected). DWARF CFI tolerates
  architectural FP/VFP callee-save rules during integer frame recovery while
  failing closed on unknown or non-core CFA, return, or source registers. Arm
  epilogue proofs (`method == "epilogue"`) run only on exact halted Arm PCs
  inside `.ARM.exidx`-covered functions and fail closed on predicated execution,
  branches, calls, unpopped indirect returns, and RISC-V.
- **Optimization limits**: GCC `-Os`, `-O2`, and `-O3` are supported with
  `-fno-lto -g3 -gdwarf-4 -funwind-tables`. Tail-call elision and inlining
  legitimately omit intermediate frames, and identical code folding
  (`-fipa-icf`) can alias distinct callbacks to one symbol name. Without
  `.debug_frame`, shrink-wrapped pre-prologue PCs or merged `.ARM.exidx` gaps
  can fail closed; stripped compiler save/restore helpers without CFI stop with
  `no-unwind-info`. `-flto` is unsupported because it renames file-static kernel
  globals, drops `.debug_macro`, inlines verified port and allocator routines
  across translation units, and can erase DWARF typedef aliases.
- **Unicorn verification scope**: Differential fuzzing covers pure core
  unwinding and Arm epilogue recovery across optimization levels. Compiled
  initializer checks cover initial-stack decoding across optimization levels,
  and cached fixture ELFs cover per-PC Cortex-M and RISC-V scheduler switches.
  Live QEMU/GDB suites remain the sole gate for `ValidationLevel = "live"` port
  support and IRQ, fault, and scheduler acceptance. See
  [`tests/fuzz/README.md`](../../tests/fuzz/README.md).
- **Unicorn exclusions**: Armv8-M Baseline has no supported CPU model. Armv6-M
  and Armv7-M have no VFP. Armv7-A scheduler switches, Armv8-M MPU, SMP, and
  TrustZone switches, and hardware fault suites are outside the current Unicorn
  fixture scope.
- **ARM M-profile exclusions**: IRQ cross-stack unwinding enforces bounded
  external vector capacity (`exception-number-unimplemented` /
  `exception-capacity-unavailable`) and rejects reserved exception numbers
  (`exception-number-invalid`); Cortex-M0+ and relocated Armv6-M vector
  tables are unverified (standard QEMU and Unicorn lack `cortex-m0plus` models).
  Imprecise, stacking, vector-fetch, and debug-event faults refuse
  (`fault-frame-imprecise`), and `IACCVIOL` has no live QEMU fault path. Armv8-M
  Mainline requires explicit FPU/TrustZone/MPU compile macros
  (`port-configuration-unavailable`); Armv8-M Baseline (`Cortex-M23`) is
  unsupported (`unverified-port`).
- **RISC-V exclusions**: Unwinding requires the
  [verified Machine-mode trap and scheduler model](#risc-v-m-mode-trap--scheduler-verification).
  FreeRTOS RISC-V FPU support is limited to `V11.3.1` `F >= W` layouts with
  `configENABLE_VPU == 0`; `rv64if`, VPU contexts, pre-`V11.3.1` FPU, and
  Supervisor/User-mode or vendor IRQ models remain outside scope. RT-Thread
  RISC-V FPU and SMP support is limited to `rv64` `4.1.1` (`ARCH_RISCV_FPU_D`,
  `RT_USING_SMP`/`RT_USING_SIGNALS`); RV32 `E310` SMP and cross-`_signal_entry`
  return unwinding remain outside scope. Vendor IRQ extensions and non-yield
  synchronous fault fixture suites are outside the current Unicorn scope.

## Cross-Axis Backtrace Capability Overview

This RTOS-vertical section reconciles verified backtrace support across four
capability axes without conflating ISA architectural limits, board/fixture
limits, and deferred scope. Detailed per-target matrices and port exclusions
live in `docs/dev/backtrace/<rtos>.md`.

### 1. Cross-RTOS and ABI Summary

| Runtime / RTOS | Command | Supported versions | Backtrace reference |
| --- | --- | --- | --- |
| Bare-metal | `gdr bt` (pre-init) | N/A (ELF-only live registers) | This document |
| RT-Thread | `rtt bt` | `3.1.0–3.1.5`, `4.0.0–4.1.1` | [`backtrace/rtthread.md`](backtrace/rtthread.md) |
| FreeRTOS | `frt bt` | `10.3.0–11.3.x` | [`backtrace/freertos.md`](backtrace/freertos.md) |

### 2. Cross-ISA Support Matrix

| ISA | Bare-metal (`gdr bt`) | RT-Thread (`rtt bt`) | FreeRTOS (`frt bt`) | Limit classification |
| --- | --- | --- | --- | --- |
| Armv6-M | Supported (live, IRQ) | Supported (`4.0.5`: saved/live/unstarted/IRQ/scheduler); fault Excluded (ISA architectural limit: no CFSR/MMFAR/BFAR); M0+/relocated VTOR Excluded (board/fixture limit: no QEMU `cortex-m0plus`) | Supported (`ARM_CM0`: saved/live/first-start+incoming PendSV unstarted/IRQ/scheduler); fault Excluded (ISA architectural limit); saved-only unstarted Excluded (RTOS ABI: no retained TCB entry) | ISA vs. board/fixture separated |
| Armv7-M | Supported (live, IRQ, precise fault) | Supported (`4.0.5`: saved/live/unstarted/IRQ/precise fault/scheduler) | Supported (`ARM_CM3`: saved/live/first-start+incoming PendSV unstarted/IRQ/precise fault/scheduler) | Bounded external vector capacity |
| Armv7E-M (integer + FPU) | Supported (live, IRQ, precise fault) | Supported (`soft`/`softfp`/`fpu`: saved/live/unstarted/IRQ+lazy FPU/precise fault/scheduler) | Supported (`ARM_CM3` soft, `ARM_CM4F` `softfp`/`fpu`: saved/live/first-start+incoming PendSV unstarted/IRQ+lazy FPU/precise fault/scheduler) | Unavailable FPU state fails closed |
| Armv8-M Mainline | Supported (live, IRQ, precise fault; single-Secure NTZ) | Supported (`mps2-an505` single-Secure `tz=0` integer/`softfp`/`fpu` saved/live/unstarted/IRQ+lazy FPU/precise fault/scheduler); SMP Excluded (upstream `cortex-m33` port lacks `RT_USING_SMP`); dual-world TZ Deferred | Supported (`ARM_CM33_NTZ` `mps2-an505` integer/`fpu`/`mpu-fpu` saved/live/first-start+incoming unstarted/IRQ+lazy FPU/precise fault/scheduler; `mps2-an521` `smp`/`smp-fpu` selected-core (CPU0) saved/live/first-start+incoming unstarted/single+nested+SysTick IRQ/precise fault/scheduler (`arm-cm33-smp`/`arm-cm33-smp-fpu`) with per-core MSP bounds and `smp-fpu` CPU1 extended FPU saved frames, plus `mpu`/`mpu-fpu` first-start+incoming unstarted/IRQ/fault/scheduler and MPU v2 `task-syscall` bridge with `vRequestSystemCallExit`); live CPU0 lazy-FPU IRQs Excluded (board/fixture limit: SSE-200 CPU0 lacks FPU hardware); combined SMP+MPU Excluded (upstream `#error`); other-core SMP Excluded (halted-core limit: `smp-no-context`); MPU v1 & dual-world TZ Deferred | ISA vs. upstream vs. fixture vs. deferred separated |
| Armv8-M Baseline | Excluded (ISA/port unverified: `unverified-port`) | Excluded (ISA/port unverified; QEMU/Unicorn lack `cortex-m23`) | Excluded (ISA/port unverified; QEMU/Unicorn lack `cortex-m23`) | Excluded (ISA/port + fixture) |
| Armv7-A | Supported (live, no FP fallback) | Supported (`3.1.0–3.1.5` 64B plain & `4.0.0–4.1.1` 72B LWP saved/live/SMP/signal); `4.0.0` unstarted Excluded (upstream zero-fill); IRQ/fault/scheduler/VFP Deferred | Deferred (no FreeRTOS Cortex-A9 adapter lane) | FP fallback disabled by ABI policy |
| RV32 / RV64 | Supported (live, M-mode trap) | Supported (`4.0.5` RV32 E310, `4.0.4–4.1.1` RV64 virt64: saved/live/unstarted/M-mode IRQ/precise sync fault/scheduler); RV64 `4.1.1` adds `fpu` two-segment FPU saved/trap/scheduler frames and `smp` (`RT_USING_SMP`/`RT_USING_SIGNALS` per-hart IRQ bounds, deferred ownership, helper/`rt_signal_check` stages); E310 nested trap & RV32 E310 SMP Excluded (upstream port limits); other-core SMP Excluded (`smp-no-context`); cross-`_signal_entry` return Deferred | Supported (`10.3.x–11.3.x` RV32/RV64: saved/live/first-start+incoming unstarted/M-mode IRQ+yield/precise sync fault/scheduler); `V11.3.1` `rv32-fpu`/`rv64-fpu` adds clean/dirty FPU saved frames, M-mode IRQ/fault, and scheduler stages; SMP Excluded (upstream port lacks SMP); pre-`V11.3.1` FPU, `rv64if` (`F < W`), and VPU Excluded (upstream port limits) | ISA/ABI/upstream vs. deferred separated |

### 3. Cross-Hardware-Coupled RTOS Configurations

- **FPU and VFP lazy stacking**: Verified on Armv7E-M (`softfp`/`fpu`) and
  Armv8-M Mainline (`fpu`, `softfp`, `mpu-fpu`) across saved, live,
  IRQ/lazy-FPU, fault, and scheduler stops; `mps2-an521` `smp-fpu` verifies
  extended FPU saved frames on CPU1 only because SSE-200 CPU0 lacks FPU
  hardware (live CPU0 lazy-FPU IRQs excluded as a board/fixture limit).
  Unreadable or inactive floating-point context fails closed
  (`exception-fp-state-unavailable` or `unsupported-extension-context`).
  FreeRTOS `V11.3.1` also verifies RISC-V clean/dirty FPU saved contexts,
  M-mode IRQ/fault trap frames, and `trap-prologue-fpu-saving`/
  `restore-fpu-popped` scheduler stages on `rv32-fpu` and `rv64-fpu`;
  RT-Thread RV64 `4.1.1` `fpu` verifies two-segment RISC-V FPU saved/trap
  frames and `context-switch-fpu-saving`/`trap-prologue-fpu-saving`/
  `restore-fpu-window` stages. FreeRTOS RISC-V `rv64if`/VPU and live RV32
  RT-Thread FPU remain deferred.
- **SMP**: Halted-core tasks unwind from live registers and other-core actively
  running tasks fail closed with `smp-no-context`. Live multi-core SMP unwinding
  is verified on FreeRTOS Armv8-M Mainline (`mps2-an521` `smp` and `smp-fpu`:
  selected-core (CPU0) saved/live, first-start/incoming unstarted,
  single/nested/SysTick IRQ, precise faults, `arm-cm33-smp`/`arm-cm33-smp-fpu`
  scheduler transitions, per-core MSP bounds, and `smp-fpu` CPU1 extended FPU
  saved frames), RT-Thread Armv7-A (`cortex-a9` `4.0.5` `smp` `-smp 2`
  dual-core lane with `_cpus` globals and live cross-core `smp-no-context`
  refusal), and RT-Thread RISC-V `rv64` `4.1.1` `smp` (`-smp 2` with
  `_cpus[hart]` state, per-hart IRQ bounds, deferred switch ownership, and
  SMP/helper/`rt_signal_check` stages; other-core threads report
  `smp-no-context`).
- **Armv8-M MPU wrappers v2**: FreeRTOS (`mps2-an521` `mpu` and `mps2-an505`
  `mpu-fpu`) stores task saved contexts in the TCB (`context_in_tcb=True`),
  recovering the real task SP from the saved SP slot for basic and extended FPU
  frames. Verified scheduler profiles cover 8/16-region transitions, save-copy
  partial `ulContext[]` recovery, `restore_context_done`, and first-start /
  incoming unstarted proofs; live IRQ and precise fault stops cross the handler
  stack to the task. An active system-call stack is modeled as a separate
  `task-syscall` segment, bridged at `vRequestSystemCallExit` with validated
  `PSPLIM`, restored primary task SP/LR, and fail-closed corrupt-bridge reasons.
  Combined SMP+MPU images and MPU v1 sequences remain unavailable.
- **TrustZone**: Single-Secure non-TrustZone (`tz=0` / `ARM_CM33_NTZ`) is
  supported on Armv8-M Mainline; dual-world TrustZone, non-Secure returns, and
  `SecureFault` are excluded or deferred.

### 4. Cross-OS Runtime Lifecycles

- **Bare-metal / boot**: Live halted registers with linker, ELF section, or
  vector-table boot stack bounds (`gdr bt`).
- **Unstarted tasks**: RT-Thread requires retained `rt_thread.entry` matching
  the saved PC alongside intact initial fill sentinels; FreeRTOS lacks a
  retained TCB entry pointer and admits `source=unstarted` only inside verified
  `first-start` or incoming scheduler selection with ELF entry evidence.
- **Live and saved tasks**: Current core tasks unwind from live GDB registers;
  switched-out tasks decode verified `ValidationLevel = "live"` saved frames.
- **IRQ / M-mode trap and precise synchronous fault**: Cross-stack transitions
  verify vector capacity, privilege/status, and precise fault status before
  entering the interrupted task's stack segment.
- **Scheduler transitions**: Verified pure-assembly switch/trap handlers and
  three-way static/runtime C scheduler partitioning emit owner-consistent seeds
  and fail closed (`scheduler-stage-ambiguous:*`) on unreachable or ambiguous
  sites.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory and backtrace data flow.
- [`backtrace/rtthread.md`](backtrace/rtthread.md) — RT-Thread backtrace matrix and port exclusions.
- [`backtrace/freertos.md`](backtrace/freertos.md) — FreeRTOS backtrace matrix and port exclusions.
- [`elf-parser.md`](elf-parser.md) — ELF sections, sized function symbols, and CPU ISA/ABI attributes.
- [`instruction-decoders.md`](instruction-decoders.md) — built-in Arm A32, Thumb/Thumb-2, and RISC-V decoders.
- [`testing.md`](testing.md) — QEMU integration lanes, Unicorn fuzzing, and unwind acceptance criteria.
