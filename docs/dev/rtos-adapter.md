# RTOS Adapter Abstraction

Vertically coupled module reference for GDR's RTOS adapter protocol, explicit
initialization, configuration probing, pure struct/list layout metadata,
three-tier object reference resolution, and version verification, followed by
the supported RTOS overview and links to per-RTOS adapter references. Per-file
module ownership lives in [`architecture.md`](architecture.md).

## `RtosAdapter` Protocol and Session Lifecycle

Every shared command renderer, convenience function, and API collector accesses
kernel state solely through `adapter.active()` and the `RtosAdapter` structural
protocol so `src/core/` never branches on a concrete RTOS name:

- **Required protocol operations**: `find_task`, `find_object`, `object_counts`,
  `object_table`, `object_detail`, `iter_tasks`, `task_table`, and
  `system_summary`.
- **Optional protocol extensions** (returning `None` or no-op by default):
  `object_summary_table`, `heap_report`, `capabilities` (falling back to
  `default_capabilities`), `detail_table` (clients fall back to `object_table`),
  `heap_map`, `reset`, `diagnostics_report`, `check_report` (raising
  `CheckScopeError` on invalid scope or selector), and `backtrace`.
- **Active session registry**: `register(adapter, *, rtos, version, verification_note)`
  binds one active adapter per session and raises `RuntimeError` if another
  adapter is already active. `session_meta()` returns `(rtos, version)` and
  `verification_note()` returns any unverified-target note prepended to
  subsequent API `warnings`.
- **Generation tracking and reset**: `next_generation()` increments the session
  generation counter (`current_generation()`) on GDB `stop`, `new_objfile`, and
  `gdr reset` events so JSON API clients can discard stale responses.
  `gdr reset` (and `gdr init --force`) calls `RtosAdapter.reset()`, clears
  target/macro/source/boot-metadata caches, unregisters layout-derived
  pretty-printers (so re-initializing cannot fold objects through the previous
  adapter's layout), clears the active session via `core.adapter.reset()`, and
  clears stop-time watches.

## Explicit Initialization and Configuration Probing

- **Explicit initialization, never auto-detection**: Users always specify the
  RTOS and version via `gdr init <rtos> <version>`; probing never selects an
  adapter automatically. `gdr probe` reports no candidates when marker symbols
  are absent (and `undetected` or `range` when markers match without readable
  version constants), while `gdr init` refuses registration on missing marker
  evidence unless `--allow-unverified` is passed, which prepends the warning to
  every subsequent successful JSON response.
- **Kernel configuration is probed, not specified**: Kernel structures vary by
  compile-time configuration far more than by release version. Adapters derive
  versions, type widths, feature toggles, and struct layouts from non-intrusive
  ELF symbols, DWARF debugging information, and `-g3` macro tables across init,
  creation, and lookup paths — staying resilient to `--gc-sections` and
  `<optimized out>` locals — rather than external config files or version
  strings. Stripped ELF images or halts outside macro scope degrade affected
  probes to safe defaults with warnings instead of guessing.

## Pure Layout Metadata

Structs vary by compile-time configuration rather than version alone, so Python
dataclass factories assemble config-conditional field sets without turning a
YAML loader into an interpreter. Each adapter owns its concrete top-level layout
dataclass, types, symbols, labels, and traversal while core consumes generic
zero-`gdb` layout metadata only:

- **`StructField(path, kind, summary, enum_map, pointee_string_path, formatter)`**:
  Describes one logical field by its nested GDB member/array `path`, optional
  display `kind` (`""`, `"string"`, `"ptr"`, `"enum"`, `"flags"`, `"hex"`),
  one-line pretty-printer `summary` opt-in, `enum_map`, `pointee_string_path`,
  or adapter-supplied `formatter`.
- **`StructLayout(struct_name, fields, display_name)`**: Maps logical field
  names to `StructField` entries for one GDB struct type.
- **`SupportsStructs`**: Structural protocol requiring a `structs` mapping from
  GDB type name to `StructLayout`, consumed by pretty-printer registration and
  help generation without imposing a shared base class.
- **`ListHook(head_symbol, node_path, container_type, next_path, head_index)`**:
  Declares intrusive doubly-linked list geometry independently of target memory
  reads.

GDB-backed struct offsets, field reads, and bounded list traversal live in
[`gdb-bridge.md`](gdb-bridge.md#gdb-backed-layout-accessors).

## Three-Tier Object Reference Resolution

Because not every kernel object carries a name field, object parameters accept a
name, a static or handle C symbol, or an explicit address through one shared
core resolver (`resolve_object_ref`) without driving the target:

1. **Exact object name**: Matches `ObjectCandidate.name` across deduplicated
   live objects. Multiple distinct objects with the same name fail closed with
   `status="ambiguous"` (`matched_by="name"`).
2. **C symbol name**: When `target` is a plain C identifier (or an all-digit
   token when `allow_numeric_symbol=True`), `symbol_addresses_for` resolves
   every global and file-static matching symbol via `symbol_value_address`
   (using `classify_value_type`: pointers yield their non-zero pointed address,
   never the pointer variable's address on NULL; structs/unions yield their own
   address; non-pointer scalars return `None`). Multiple distinct object
   addresses fail closed with `status="ambiguous"` (`matched_by="symbol"`).
3. **Explicit target address**: `parse_user_address` accepts `0x`-prefixed
   hexadecimal or decimal literals (zero resolves to `None`, never to the null
   object) and matches discovered candidates or calls `synthesize_address` when
   supplied.

On ambiguity, `format_ambiguity_message` reports the match count and up to six
conflicting addresses (plus `+N more`) and prompts for a unique symbol or
explicit address instead of silently picking one object.

## Version Verification and Probe Registry

- **`VersionPolicy` and `check_target_verdict`**: Validates explicit `X.Y.Z`
  input (`parse_version`, `version_in_ranges`), checks target marker symbols
  (refusing with `no_target_evidence` unless `--allow-unverified` is set), and
  compares any probed target version (`read_version_triplet`,
  `decode_decimal_version`, `decode_packed_hex_version`, `decode_version`)
  against the requested version (refusing on mismatch with `version_mismatch`).
- **`TargetVerdict`**: Carries an accepted `version` plus optional `note`
  (recorded as the session verification note when markers matched without
  exported version constants or when `--allow-unverified` forced registration)
  or a refusal `code` and `message` (`unsupported_rtos`, `already_initialized`,
  `unsupported_version`, `version_mismatch`, `no_target_evidence`; `gdr init`
  also refuses unresolved `auto` versions with `auto_unresolved`).
- **`ProbeCandidate` and probe registry**: `register_probe`,
  `registered_probes`, `reset_probes`, `collect_candidates`, and
  `resolve_candidate` provide the shared evidence ladder behind `gdr probe` and
  `gdr api probe`. Candidates rank by confidence (`exact` > `range` >
  `undetected`) and then RTOS name; `resolve_candidate` returns a candidate only
  when exactly one `exact` match exists.

## Downward Stack Direction and Bounds Prerequisite

All adapters support downward-growing stacks only and require kernel-recorded
stack bounds for stack usage metrics and backtraces (`stack-bounds-unavailable`
when absent). Required kernel macros or TCB fields are documented in each
per-RTOS adapter page below.

## Supported RTOS Adapters

This section documents the concrete RTOS adapters registered in `src/gdr.py` and
routes per-RTOS kernel specifics to their dedicated pages under
`docs/dev/rtos-adapter/`.

### Supported RTOS Overview

| RTOS | CLI selector / aliases | Supported versions | ISA scope | Adapter reference | Backtrace reference |
| --- | --- | --- | --- | --- | --- |
| RT-Thread | `rtthread` (`rtt`, `rt-thread`) | `3.1.0–3.1.5`, `4.0.0–4.1.1` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline, Armv7-A, RV32, RV64 | [`rtos-adapter/rtthread.md`](rtos-adapter/rtthread.md) | [`backtrace/rtthread.md`](backtrace/rtthread.md) |
| FreeRTOS | `freertos` (`frt`) | `10.3.0–11.3.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (SMP/MPU), RV32, RV64 | [`rtos-adapter/freertos.md`](rtos-adapter/freertos.md) | [`backtrace/freertos.md`](backtrace/freertos.md) |

### API-Only OS Auto-Detection and `auto` Version Resolution

- **Pre-init probing (`gdr probe` / `gdr api probe`)**: `src/gdr.py` registers
  both adapter probes (`rtthread.layout.probe` and `freertos.layout.probe`) and
  transport convenience functions (`$gdr_json`, `$gdr_json_chunk`, `$gdr_dump`)
  at script load, before any adapter is initialized. `gdr probe` and
  `gdr api probe` run `collect_candidates()` across every registered adapter,
  return all matching `ProbeCandidate` records with human-readable evidence, and
  set `resolved` via `resolve_candidate()` only when one adapter achieves
  `confidence == "exact"`.
- **No silent CLI auto-selection**: Neither `gdr probe` nor `source src/gdr.py`
  ever auto-registers an adapter. Machine clients (such as the VS Code
  extension) inspect `gdr api probe` / `$gdr_json("probe")` to propose or run an
  explicit `gdr init <rtos> <version>` call.
- **Explicit-RTOS `auto` version (`gdr init <rtos> auto`)**: Resolves the
  version automatically only when the user-named RTOS produces a single
  `confidence == "exact"` candidate; a `range` result, an `undetected` version,
  or conflicting candidates fail closed with `auto_unresolved` and direct the
  user to `gdr probe`.

### Per-RTOS Version Probing Overview

- **RT-Thread**: Probes `-g3` version macros for an `exact` version match or
  degrades to `undetected` when markers match without readable macros; see
  [`rtos-adapter/rtthread.md#subsystem-and-version-probing`](rtos-adapter/rtthread.md#subsystem-and-version-probing)
  for exact macros, ISA scope, and probed heap managers.
- **FreeRTOS**: Probes `-g3` version macros for an `exact` version match or
  narrows macro-absent images to a TCB-era `range`; see
  [`rtos-adapter/freertos.md#version-verification`](rtos-adapter/freertos.md#version-verification)
  for exact macros, ISA scope, stack/heap/diagnostic limits, and 6-channel
  object discovery.

## Failure Modes and Invariants

- Registering a second adapter without `gdr reset` or `gdr init --force` is
  refused (`already_initialized`).
- Ambiguous object names or C symbols never silently select an arbitrary object;
  `resolve_object_ref` returns `status="ambiguous"` with conflicting addresses.
- Unverified registrations (`--allow-unverified` or missing version macros)
  record `verification_note()` on the session and prepend that warning first in
  every successful JSON API response.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory, composition root, and adapter capability comparison.
- [`gdb-bridge.md`](gdb-bridge.md) — GDB-backed layout accessors and macro queries.
- [`runtime-output.md`](runtime-output.md) — presentation models, commands, and JSON API contracts.
- [`backtrace.md`](backtrace.md) — core unwind pipeline and cross-axis capability overview.
- [`rtos-adapter/rtthread.md`](rtos-adapter/rtthread.md) — RT-Thread adapter rules and limits.
- [`rtos-adapter/freertos.md`](rtos-adapter/freertos.md) — FreeRTOS adapter rules and limits.
