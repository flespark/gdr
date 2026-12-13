# Decisions

Cross-cutting, RTOS-agnostic design principles behind GDR. Each entry states
one key architectural rule in a single paragraph (`<= 50` words); module
ownership lives in [`architecture.md`](architecture.md), backtrace design in
[`backtrace.md`](backtrace.md), verification design in
[`testing.md`](testing.md), and limits in [`boundary.md`](boundary.md).

## Explicit initialization, never auto-detection

Users always specify the RTOS and version via `gdr init <rtos> <version>`;
probing never selects an adapter automatically. `gdr probe` reports
`undetected` on missing evidence, while `gdr init` refuses registration unless
`--allow-unverified` is passed, which prepends the warning to every subsequent
JSON response.

## Kernel configuration is probed, not specified

Kernel structures vary by configuration far more than by release version.
Adapters probe feature toggles from non-intrusive ELF symbol and DWARF macro
presence across init, creation, and lookup paths — staying resilient to
`--gc-sections` and `<optimized out>` locals — and fall back safely with
warnings when ambiguous.

## The target is never driven

GDR inspects halted targets only. Inferior calls resume the core and let
pending timers or ISRs mutate kernel state, so collection uses only
identifier-only symbol lookup, `gdb.Value` member access, and host-side macro
expansion. SMP current-CPU identity comes solely from halted core state or
GDB's selected thread.

## Layouts are adapter-owned dataclasses, not YAML schemas

Structs vary by compile-time configuration rather than version alone, so Python
dataclass factories assemble config-conditional field sets without turning a
YAML loader into an interpreter. Each adapter owns its concrete types, symbols,
labels, and traversal while the core consumes generic layout metadata only.

## Kernel object references accept name, symbol, or address

Because not every kernel object carries a name field, object parameters accept
a name, a static or handle C symbol, or an explicit address through one shared
core resolver without driving the target. Ambiguous matches fail closed and
report every conflicting address.

## Coupling is explicit and localised

All RTOS-specific ABI layouts, symbols, traversal, presentation models, and
diagnostics stay inside the owning adapter package (see
[`architecture.md`](architecture.md)). `src/gdr.py` is the composition root,
`src/core/` never imports or identifies an RTOS, and adapters depend only on
core contracts and their own package.

## Commands aggregate, functions navigate

Commands provide multi-object tables, trees, and derived summaries that GDB
expressions cannot produce. Convenience functions navigate collections and
return raw `gdb.Value` objects, leaving individual field inspection to native
GDB expressions so commands stay small and resilient to field renames.

## One machine-readable contract from the same collectors

API endpoints route to the same collectors as text commands so both outputs
always agree. `$gdr_json_chunk` slices one serialized response to prevent mixed
snapshots, and `GDR_API_SCHEMA_VERSION` increments only on breaking contract
changes, independently of GDR's release version.

## Address presentation has one rule per renderer

Table columns and detail blocks pad every address to one shared width, and one
alignment drives both the terminal and the plugin grid. Each adapter aligns a
block at one funnel. Unresolved source paths shorten under the ELF's
compile-unit root and directory, so a redirected capture prints no build path.
