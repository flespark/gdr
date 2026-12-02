# Decisions

The architecture decisions behind GDR's layering. Each entry states the rule
and why it exists; the mechanisms themselves are described in
`architecture.md`, and current limitations in `boundary.md`.

## Explicit initialization, never auto-detection

Users specify the RTOS and exact version (`gdr init rtthread 4.0.5`).
Probing a version string from symbols and matching struct patterns failed on
attach and across remote configurations, so GDR never selects an adapter on
the user's behalf.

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
  note is stored on the session and prepended to every subsequent JSON response's
  `warnings`, so a client keeps it available without silently trusting the
  reads.

## Kernel configuration is probed, not specified

RTOS kernels vary by *configuration* far more than by version. For RT-Thread,
`RT_USING_SMP` adds `oncpu` to `rt_thread`, the heap manager changes the heap
structures entirely, and IPC components may be absent. Probing these by symbol
presence is reliable and cheap, and spares users from reciting their `.config`.
Probing falls back to safe defaults with a warning when a symbol is ambiguous.
Symbol presence uses DWARF/ELF lookup, never a GDB expression that could call
into the target.

## The target is never driven

GDR inspects a halted RTOS. `gdb.parse_and_eval("foo()")` resumes the core
until the dummy frame returns, so SysTick and pending peripheral ISRs can
mutate ticks, thread state, and IPC objects. Collection therefore uses only
symbol lookup for identifiers, `gdb.Value` field/index access for members and
arrays, and identifier-only `eval_identifier` so GDB expands macros such as
packed version constants on the host. Target helpers such as `rt_tick_get()`
are never called; SMP current-CPU identity comes from the halted register file
or GDB's selected thread.

## Layouts are adapter-owned dataclasses, not YAML schemas

Structs vary by **config**, not version. A YAML schema would need conditional
fields and overlays, turning the loader into a mini interpreter; per-version
files would be 99% duplicate. Python dataclasses handle config-conditional
fields naturally via factory functions (`build_layouts(config)`), with
minimal conditional fields for small version deltas.

The adapter owns concrete type names, field paths, display labels, state
encodings, target symbols, and object-registry traversal. The core only
consumes generic layout metadata, so another RTOS can use different wrappers
and object types without changing `core/`.

## Kernel object references accept name, symbol, or address

RT-Thread embeds a `name` field in every kernel object, whereas FreeRTOS and
Zephyr do not guarantee kernel-stored names across object kinds. Command,
watch, convenience-function, and API parameters that identify a kernel object
therefore follow a three-tier compatibility contract:

- Every parameter that accepts an object's **name** must also accept a C
  **symbol** naming either a statically defined object struct or a
  pointer/handle variable holding a dynamically allocated object.
- Every parameter that accepts a **symbol** must also accept an explicit
  **address** (`0x`-hex or decimal) of a static or dynamic object.
- All RTOS adapters resolve object references through the shared core resolver
  (`core/object_ref.py`) using identifier-only symbol lookup without driving
  the target. When a name or symbol matches more than one distinct object, GDR
  refuses to pick arbitrarily and reports the conflicting addresses with a
  prompt to use a more specific reference (a unique symbol or an explicit
  address).

## Coupling is explicit and localised

All RT-Thread coupling lives under `rtthread/` (ABI field paths and state
encodings in `layout.py`, symbols and raw traversal in `navigation.py`,
presentation models and tables in `adapter.py`, bounded raw-memory walks in
`diagnostics.py`). `gdr.py` is the composition root; modules inside `core/`
never import or identify an RTOS. An adapter depends only on `core/`
contracts and its own package, never on another adapter. Presentation flows
inward as `adapter -> ObjectTable/ObjectDetail -> core renderer`; the core
does not inspect RTOS model fields.

## Commands aggregate, functions navigate

Commands provide the multi-object presentation GDB expressions cannot
produce: tables, trees, and derived summaries. Convenience functions may
navigate a collection but return raw `gdb.Value`, leaving element inspection
to native GDB expressions. This keeps the command set small and avoids
commands silently breaking when a field is renamed.

## One machine-readable contract from the same collectors

IDE clients read responses that follow GDR's versioned JSON schema.
`$gdr_json_chunk` serves all base64 slices from one serialized response so
clients can reassemble it without mixing snapshots. `core/api.py` routes API
requests to the same collectors as the text commands so their results agree.
`GDR_API_SCHEMA_VERSION` changes only when a change breaks compatibility,
independently of the GDR release version.

## A thread's last PC is proven, never guessed

No supported RTOS keeps a program counter in its TCB, so the
PC column is read from the thread's saved switch frame and admitted only with
proof. For RT-Thread the frame slot is keyed by version and pointer width,
and a value must equal the thread's entry, follow a call to
`rt_hw_context_switch`, or name a symbolised code address. For FreeRTOS the
slot is keyed by port evidence (build attributes and port symbols, since
Armv6-M, Armv7-M and Armv8-M Mainline ports share `PendSV_Handler`), and a
frame must name code with the Thumb bit set (Arm M-profile) or a symbol
(RISC-V). Anything unproven renders `N/A`.

## Backtrace verification separates ABI assembly, runtime switch state, and metadata

Backtrace verification separates three layers so compiler optimization levels
(`-O0`, `-Og`) never break ABI recognition or mask valid unwind tables:

- **Saved-context profile selection**: `<rtos>/stack_frame_profile.py` proves
  saved-context layouts exclusively from ELF CPU/ABI attributes, kernel
  configuration macros, and pure-assembly or naked port handlers
  (`PendSV_Handler`, `rt_hw_context_switch`, `freertos_risc_v_trap_handler`,
  `xPortStartFirstTask`), never disassembling C initialization functions such as
  `rt_hw_stack_init` or requiring inlinable static C helpers such as
  `prvSetupFPU`.
- **Assembly transition profiles vs. runtime switch classification**:
  `<rtos>/backtrace/*_scheduler_switch.py` verifies pure-assembly/naked handlers
  independently of compiled-C `vTaskSwitchContext`. Static `vTaskSwitchContext`
  store-offset partitioning is an optional hint; when static partitioning is
  absent, `freertos/backtrace/switch_runtime.py` classifies `switch-before-update`
  versus `switch-after-update` from verified runtime handler stack linkage,
  Arm `MSP`/`PSP`/`pxCurrentTCB` alignment, or RISC-V M-mode trap CSRs and
  interrupted frames, failing closed with `scheduler-stage-ambiguous:vTaskSwitchContext`
  on contradiction.
- **Metadata frame unwinding**: `core/backtrace/` steps solely from
  `.ARM.exidx` (advancing `vsp` across VFP pops), DWARF CFI (skipping
  architectural FP/VFP target-register saves while rejecting unknown registers,
  and overriding EHABI unconditionally when both resolve and disagree),
  leaf instruction proofs, and gap-only FP fallback, seeded with all 31
  non-zero RISC-V integer GPRs for live frames.

Coupling saved-context profile selection or assembly transition verification to
C instruction templates across every GCC optimization pass was rejected as
brittle and combinatorial, while raw stack scanning remains prohibited.
