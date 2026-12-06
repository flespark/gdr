# Decisions

The RTOS-agnostic architecture decisions behind GDR's layering. Each entry
states the rule and why it exists; module ownership and runtime mechanisms live
in [`architecture.md`](architecture.md), and cross-adapter limits live in
[`boundary.md`](boundary.md).

## Explicit initialization, never auto-detection

Users specify the RTOS and exact version (`gdr init <rtos> <version>`).
Probing a version string from symbols and matching struct patterns fails on
attach and across remote configurations, so GDR never selects an adapter on the
user's behalf.

`gdr probe` and `gdr init` read the same evidence in the same order — the
adapter's presence markers, then the version constants — and differ only in
what they do with a missing answer: `probe` reports `undetected` and leaves
the decision to the user, while `init` refuses to register. An adapter
registered against a target with no matching symbol answers every read with
empty tables, which looks like a broken kernel rather than a wrong adapter.

Two deliberate asymmetries keep real workflows working:

- **Markers present but no exported version** is *accepted* with a note: the
  user asserted the version, which is what a client needs after an
  `undetected` probe.
- **`--allow-unverified`** registers anyway, for a kernel whose symbols were
  deliberately modified or stripped. The override is not silent: the verdict's
  note is stored on the session and prepended to every subsequent JSON
  response's `warnings`, so a client keeps it available without silently
  trusting the reads.

## Kernel configuration is probed, not specified

Kernel structures vary by *configuration* (such as SMP support, heap allocator
selection, and optional IPC components) far more than by release version.
Probing configuration toggles by ELF symbol and DWARF macro presence is
reliable and cheap, and spares users from reciting their kernel config. Probing
falls back to safe defaults with a warning when a symbol is ambiguous, using
only non-intrusive DWARF/ELF lookup rather than GDB expressions that could call
into the target.

## The target is never driven

GDR inspects a halted target only. Inferior calls resume the core until the
dummy frame returns, allowing pending timers and peripheral ISRs to mutate
ticks, task state, and IPC objects. Collection therefore uses only
identifier-only symbol lookup, `gdb.Value` member access, and host-side macro
expansion. Target helper functions are never called; SMP current-CPU identity
comes from the halted core state or GDB's selected thread.

## Layouts are adapter-owned dataclasses, not YAML schemas

Structs vary by **config**, not version. A YAML schema would need conditional
fields and overlays, turning the loader into a mini interpreter; per-version
files would be largely duplicate. Python dataclasses handle config-conditional
fields cleanly through factory functions with minimal version conditionals.

Each adapter owns concrete type names, field paths, display labels, state
encodings, target symbols, and object-registry traversal. The core consumes
generic layout metadata only, so adding an RTOS requires no changes in `src/core/`.

## Kernel object references accept name, symbol, or address

Not every RTOS stores a name field inside every kernel object struct. Command,
watch, convenience-function, and API parameters that identify a kernel object
therefore follow a three-tier compatibility contract:

- Every parameter that accepts an object's **name** must also accept a C
  **symbol** naming either a statically defined object struct or a
  pointer/handle variable holding a dynamically allocated object.
- Every parameter that accepts a **symbol** must also accept an explicit
  **address** (`0x`-hex or decimal) of a static or dynamic object.
- All adapters resolve object references through the shared core resolver using
  identifier-only lookup without driving the target. When a name or symbol
  matches more than one distinct object, GDR refuses to pick arbitrarily and
  reports the conflicting addresses with a prompt for a more specific
  reference.

## Coupling is explicit and localised

All RTOS-specific ABI layouts, symbols, traversal, presentation models, and
diagnostics stay localized inside the owning adapter package (see
[`architecture.md`](architecture.md) for per-module ownership). `src/gdr.py` is the
composition root; `src/core/` never imports or identifies an RTOS. An adapter
depends only on `src/core/` contracts and its own package, never on another
adapter. Presentation flows inward as
`adapter -> ObjectTable/ObjectDetail -> core renderer`; the core does not
inspect RTOS model fields.

## Commands aggregate, functions navigate

Commands provide the multi-object presentation GDB expressions cannot
produce: tables, trees, and derived summaries. Convenience functions may
navigate a collection but return raw `gdb.Value`, leaving element inspection
to native GDB expressions. This keeps the command set small and avoids
commands silently breaking when a field is renamed.

## One machine-readable contract from the same collectors

IDE clients read responses that follow GDR's versioned JSON schema.
`$gdr_json_chunk` serves all base64 slices from one serialized response so
clients can reassemble it without mixing snapshots. API requests route to the
same collectors as text commands so both outputs agree.
`GDR_API_SCHEMA_VERSION` changes only on breaking contract changes,
independently of the GDR release version.

## A task's last PC is proven, never guessed

When a kernel TCB does not retain a live program counter, GDR reads the task's
last PC from its saved switch frame only when port evidence proves the frame
layout and the decoded address resolves to valid executable code or a proven
entry/call site. Anything unproven renders `N/A`.

## Backtrace verification separates ABI assembly, runtime switch state, and metadata

**Problem**: Compiler optimization levels (`-O0` through `-Ofast`,
shrink-wrapping, save/restore outlining, and LTO) reshape compiled C prologues,
epilogues, and scheduler routines, breaking naive template matchers or masking
valid unwind tables.

**Decision**: Backtrace verification separates three layers:

- **Saved-context profile selection**: Adapters select saved-context layouts
  from ELF CPU/ABI attributes, kernel configuration macros, and pure-assembly
  or naked port handlers, avoiding rigid instruction-template matching against
  compiled C initialization or helper functions.
- **Assembly transition profiles vs. runtime switch classification**:
  Pure-assembly and naked scheduler/trap handlers are verified independently of
  compiled-C task-selection routines. Optional static store-offset partitioning
  enriches compiled-C switch classification when provable; when static
  partitioning is absent or a reachable PC belongs to both pre-update and
  post-update control-flow paths, runtime classification resolves task
  ownership from verified live handler state and fails closed on ambiguity.
- **Metadata-first frame unwinding**: Core unwinding steps in strict priority
  from ELF unwind tables (EHABI and DWARF CFI, with per-PC CFI overriding
  conflicting EHABI), to bounded instruction proofs (leaf and Arm epilogue), to
  strictly gap-only frame-pointer fallback.

**Alternatives considered**:

- **Matching rigid C instruction templates across compiler optimization
  passes**: Brittle and combinatorial across compiler versions and flags.
- **Raw stack scanning for candidate return addresses**: Violates GDR's
  fail-closed unwind contract and fabricates frames on stale stack data.

**Consequences**: Optimization changes in C kernel code do not break assembly
ABI recognition or mask valid unwind tables, while unproven states fail closed
with explicit stop reasons.

## Bounded Arm epilogue proofs recover mid-epilogue stops without async CFI

**Problem**: `.ARM.exidx` encodes one post-prologue unwind program per
function, and default Arm builds without `-fasynchronous-unwind-tables` keep
body CFA rules constant across epilogue teardown in `.debug_frame`. Halting
mid-epilogue therefore causes post-prologue metadata to overshoot the caller
frame and fail.

**Decision**: On exact halted Arm instruction PCs inside `.ARM.exidx`-covered
sized functions, GDR runs a bounded, zero-dependency forward epilogue proof
using its built-in instruction decoders and bounds-checked stack reads. The
proof supersedes stale post-prologue EHABI or constant-CFA non-async
`.debug_frame` rows while leaving per-PC asynchronous DWARF CFI authoritative,
and reports `method == "epilogue"`. Predicated blocks, conditional execution,
branches, calls, unpopped indirect returns, out-of-bounds reads, and non-Arm
architectures fail closed.

**Alternatives considered**:

- **Tighter lookahead ceiling covering only short epilogues**: Covers common
  Thumb-2 and A32 epilogues but leaves longer Thumb-1 high-register epilogues
  unresolved.
- **Embedding an external disassembler inside the core unwinder**: Violates
  GDR's zero-external-runtime-dependency contract inside GDB's Python
  interpreter.
- **Ignoring predicated execution blocks or scanning raw stack words**: Risks
  fabricating caller frames on false-predicated early returns and breaks
  fail-closed guarantees.
- **Applying forward lookahead to call-return frames or RISC-V**: Call-return
  sites are not epilogues, and RISC-V uses per-PC DWARF CFI rather than
  `.ARM.exidx`.

**Consequences**: Mid-epilogue stops across ARM M-profile and Armv7-A recover
exact callers without requiring asynchronous unwind tables or a JSON schema
bump. Any newly admitted Arm epilogue encoding stays localized to the built-in
decoders and must carry differential decoder parity tests.

## Optimized-firmware compatibility stays fail-closed and evidence-first

**Problem**: Embedded firmware commonly builds with `-Os`, `-O2`, or `-O3` and
`-ffunction-sections -fdata-sections -Wl,--gc-sections`. Optimizing compilers
schedule stack-neutral instructions ahead of prologues, merge scheduler
epilogues across pre-update and post-update paths, reorder sections between
port routines, and discard uncalled init functions or dead local variables.

**Decision**:

- **Bounded Arm EHABI pre-prologue deferral**: An exact stop PC inside a
  bounded straight-line, stack-neutral prefix ahead of a function prologue
  defers to per-PC DWARF CFI or leaf proof (stopping fail-closed with
  `ehabi-prologue-unexecuted` when neither recovers a caller) instead of
  applying the post-prologue EHABI program to an unpushed stack.
- **Symbol-size-first port spans**: Compiled port routines use their unique
  non-zero ELF function symbol size first, falling back to adjacent assembly
  labels only when a symbol carries zero size, so section reordering never
  decodes intervening functions.
- **Three-way scheduler partitioning**: When static scheduler-switch analysis
  proves a unique task-pointer store with shared return paths, exclusive
  pre-update and post-update PCs retain static stages while only shared PCs
  delegate to runtime classification from verified handler state.
- **GC-sections-resilient probing and symbol lookup**: Adapters probe optional
  subsystems across init, dynamic-creation, lookup APIs, and guarded DWARF
  structs; the GDB bridge ignores `<optimized out>` values, falls through from
  unreadable frame-local symbols to kernel globals/statics, and strips GCC
  clone suffixes when resolving source declarations.

**Alternatives considered**:

- **Stepping directly from a pre-prologue prefix without CFI or leaf proof**:
  Risks fabricating caller frames if execution jumped into the prefix mid-block.
- **Discarding the entire static scheduler partition on shared epilogues**:
  Forces every scheduler PC into runtime classification, increasing ambiguity
  when multiple tasks pause at identical call sites.
- **Probing subsystems from init symbols alone**: Disables tables and checks on
  `--gc-sections` builds that link only dynamic-creation APIs.

**Consequences**: `-Os`, `-O2`, and `-O3` firmware compiled with
`-fno-lto -g3 -gdwarf-4 -funwind-tables` works through the same fail-closed,
metadata-first pipeline as `-O0`/`-Og`, guarded by closed-loop `opt` QEMU lanes
(see [`testing.md`](testing.md)). `-flto` remains excluded under the limits in
[`boundary.md`](boundary.md#task-backtraces).

## Isolated Unicorn verification complements live QEMU/GDB acceptance

**Problem**: Live QEMU/GDB suites gate real kernel layouts, hardware
interrupts, faults, and GDB wire behavior, but GDB stepping overhead and
asynchronous timer jitter prevent exhaustive optimization-matrix fuzzing,
multi-optimization initial-stack sweeps, and per-instruction scheduler-switch
verification.

**Decision**: GDR runs host-side Unicorn harnesses under `ci/fuzz/` directly
against its GDB-independent unwinding, profile-selection, and
scheduler-classification layers: differential unwinder fuzzing with offline
concolic seed synthesis, multi-optimization initial-stack verification, and
per-PC scheduler-switch invariant verification. Heavy fuzzing tools stay
isolated inside the dedicated fuzz container image, and Unicorn stays confined
to an optional dependency group so runtime dependencies remain empty and
default developer installs stay lightweight. Confirmed defects promote into
standalone deterministic unit regressions under `tests/unit/`.

**Alternatives considered**:

- **Driving QEMU and GDB single-step for fuzzing or exhaustive per-PC switch
  sweeps**: Orders of magnitude slower, exposed to asynchronous timer
  preemption jitter, and redundant with live acceptance suites.
- **Mocking compiled scheduler routines or testing synthetic byte blobs
  alone**: Misses real compiler optimization and ABI interactions across
  compiled firmware targets.
- **Adding fuzzing or emulation packages to runtime or default dev
  dependencies**: Bloats standard contributor setups and violates GDR's
  zero-dependency runtime boundary.

**Consequences**: Optimization fuzzing, initial-stack parity checks, and per-PC
scheduler invariants execute deterministically in seconds, while live QEMU/GDB
suites remain the sole gate for `ValidationLevel = "live"` port support,
hardware faults, and GDB wire behavior.
