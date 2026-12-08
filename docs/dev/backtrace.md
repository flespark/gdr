# Task Backtrace

RTOS-agnostic design, unwind precedence, cross-stack verification contracts,
and target firmware build requirements for `gdr backtrace`, adapter backtrace
commands, and `gdr api backtrace`.
For per-module ownership see [`architecture.md`](architecture.md); for
cross-RTOS exclusions and per-RTOS boundary matrices see
[`boundary.md`](boundary.md); for fixture lanes and acceptance tests see
[`testing.md`](testing.md).

## End-to-End Task Backtrace Flow

GDR unwinds halted targets non-intrusively without inferior function calls,
memory writes, or raw stack scanning for candidate return addresses. Every task
backtrace runs through three sequential phases.

### 1. Seed, ABI, and Stack-Segment Validation

Before stepping any caller frame, GDR resolves the halted core or requested
task and validates its initial seed:

1. **Adapter identity, version, and layout**: Verified from explicit
   `gdr init <rtos> <version>` against ELF symbols and `-g3` DWARF macros;
   kernel feature toggles and task-struct layouts derive from ELF DWARF.
2. **ISA / ABI, saved-context, and scheduler verification**:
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
   - Runs **only** on a clean metadata gap (or unexecuted-prologue deferral)
     when unwind tables are structurally intact.
   - Proves a bounded straight-line stack-neutral return within a sized
     function and clears clobbered registers so stale values are not reused by
     callers.
4. **Arm epilogue proof fourth** *(Arm ELFs only)*:
   - Because `.ARM.exidx` carries a single post-prologue unwind program and
     default Arm builds without `-fasynchronous-unwind-tables` keep body CFA
     rules constant across epilogue teardown in `.debug_frame`, halting
     mid-epilogue causes post-prologue metadata to overshoot the caller frame.
     On exact halted Arm instruction PCs inside `.ARM.exidx`-covered sized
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
     is enabled (disabled unconditionally on Armv7-A), and neither EHABI nor
     CFI covered the frame.
   - Whenever covering metadata fails to parse or evaluates with an error, `FP`
     fallback is prohibited and unwinding stops immediately with that metadata
     error.

### 3. Cross-Stack Transitions, PC Normalization, and Invariants

After each frame step recovers caller state:

- **Exception/trap crossing**: When a recovered return address or frame marker
  signals an exception boundary, the architecture transition hook validates the
  exception frame and switches segments under independent exception-depth and
  byte-read budgets.
- **Call-site lookup normalization**: Ordinary call sites resolve unwind
  tables inside the call instruction rather than the following instruction;
  halted seeds, signal frames, crossed exception frames, and proven task roots
  retain exact addresses.
- **Safety checks**: Every step requires an executable caller address,
  monotonic stack progression within segment bounds, acyclic `(segment, pc, sp)`
  state (`loop` rejection), and depth within `max_depth`.

## Cross-Stack Exception, Fault, and Scheduler Gates

### ARM M-profile IRQ, Fault, and Vector Resolution

Cross-stack ARM M-profile unwinding requires readable live exception/stack system
state, proven running-scheduler task ownership, resolved interrupt-stack
bounds, and external vector capacity verification:

- **Interrupt-stack bounds resolution**: Resolves handler stack bounds from
  standard linker symbols, dedicated ELF stack sections, vector-table initial
  stack pointer, or explicit GDR override symbols.
- **Vector capacity and vector base**:
  - **Armv6-M** requires verified Cortex-M0 identity and fixed-zero vector base,
    deriving external IRQ capacity from the vector section or symbol bounds
    (with explicit GDR override symbols). Cortex-M0+ and relocated vector
    tables are unverified.
  - **Armv7-M / Armv7E-M / Armv8-M Mainline** enforce bounded external vector
    capacity and readable floating-point context state when decoding extended
    VFP exception frames.
- **Exception numbers and faults**:
  - `NMI` and `DebugMonitor` stop with `exception-number-unverified`.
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
resolved interrupt-stack bounds and compiled instruction evidence for the
port's trap and context-switch blocks (`scheduler-stage-ambiguous:*` when
unverified). Machine-mode entry requires Machine-mode privilege status; once
the trap prologue has saved its frame, GDR can validate a cleared live status
register against a readable saved Machine-mode status slot in the trap frame.

## Firmware Build & Configuration Requirements

### Mandatory for Unwinding and Verification

1. **Target architecture and ABI flags**: Pass explicit CPU, ISA, and float ABI
   flags (`-mcpu=... -mthumb -mfloat-abi=...` on Arm; `-march=... -mabi=...` on
   RISC-V) so ELF attributes match target calling conventions.
2. **DWARF debugging and macro information (`-g3 -gdwarf-4`)**:
   - `-g` emits `.debug_frame` plus kernel struct debug types.
   - `-g3 -gdwarf-4` keeps `.debug_frame` within supported CIE versions
     `1`/`3`/`4` and emits `.debug_macro` tables used by `gdr init` and
     `gdr probe` (`.debug_macinfo` is not scanned).
3. **Unwind tables (`-funwind-tables`)**: Emits `.ARM.exidx`/`.ARM.extab` on Arm
   and `.eh_frame` on RISC-V so every C frame carries deterministic unwind
   tables.
4. **Unstripped `.elf` and linker section retention**:
   - Keep full debug info and sized function symbols in the `.elf` loaded into
     GDB (flashing a separate `.bin` is fine).
   - Under `-Wl,--gc-sections`, keep unwind sections alive (`.eh_frame` and
     optional `.eh_frame_hdr` on RISC-V/CFI targets; `.ARM.exidx*` with its
     linker start/end bounds on Arm).
5. **Stack bounds and IRQ stack symbols**:
   - Enable adapter-required task stack-high-address recording (see per-RTOS
     boundaries) with downward-growing stacks.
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
   flags above (see [`boundary.md`](boundary.md#task-backtraces) for
   optimization limits and [`testing.md`](testing.md) for verified `-Os`/`-O2`
   QEMU lanes). `-fno-omit-frame-pointer` is optional because unwind tables
   run before frame-pointer fallback.
