# Design

## Context

`gdr.py` owns startup and refresh. `gdb_bridge.py` currently also owns
terminal output, source-path caches, and CU-scoped macro probing.
`core.commands` renders data and installs convenience functions.
`core.api` uses the same collectors as those renderers.

## Goals / Non-Goals

**Goals:** Give each GDB-facing module one responsibility and keep the
adapters on shared primitives while retaining CLI and JSON compatibility.

**Non-Goals:** Add an RTOS, an unwind profile, or a transport dependency.
Arm hardware-decoding policy remains in its current module pending a
separate architecture-specific split.

## Decisions

- Keep the source resolver and its cache in `core/source_paths.py`. The
  session entry points obtain the working directory of the GDB process and
  the loaded image path through the bridge. The resolver uses the ELF's
  DWARF source paths and searches the local filesystem under those inputs.
  A separate binding module would split one responsibility, and reading
  IDE launch configuration would make terminal output depend on editor state.
- Put terminal width detection and output alongside pretty-printers in
  `core/printers.py`. Keep exception guards and diagnostics in
  `core/gdb_bridge.py`. Guards delegate rendering to the printers at the
  point of failure, which keeps the bridge importable without loading
  printers. A combined UI module would mix GDB invocation policy with
  output formatting.
- Keep CU/ELF macro queries in `core/gdb_macros.py`. Import each shared
  function from its owning module.
- Keep user-driven GDB operations restricted to narrow helpers. Use fixed
  commands for variable discovery, validated macro identifiers, and a
  source context transaction that restores list size and source selection.
  Exposing a general console command API would bypass those boundaries.
- Keep backtrace reports in the adapter contract and assemble boot reports
  in the live unwinder. Keep API serialization in the API module and put
  transport registration with that implementation. Leave adapter and ISA
  verification policies at their current call sites.
- Put RISC-V CFG analysis in `insn_riscv.py`, whose bounded decoder already
  supplies instruction evidence. Keep trap frame interpretation in the
  unwinder. Resolve linker labels with GDB first and ELF fallback.
- Keep kernel-specific layout and derived fields in their adapter. Use shared
  primitives for bounded word reads, optional integers, object details,
  source serialization, symbol display, and stack watermarks. FreeRTOS
  heap macro fallback and RT-Thread IPC waiters retain their kernel rules.

## Risks / Trade-offs

The move affects standalone pre-init commands, adapter probes, repeated
initialization, and the VS Code bundled runtime. Check the fixture cells
named in the proposal, including non-applicable states and corrupt data.
The GDB binding modules remain importable by host tests. Moved tests should
patch hardware and GDB access at the modules that own those calls.
