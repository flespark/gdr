# Tasks

## 1. Shared GDB modules

- [x] 1.1 Isolate macro queries, close the API and boot-report import cycles, and migrate callers to the owning modules.
- [x] 1.2 Consolidate shared ELF and RISC-V decoder helpers, session-cache reset, layout field access, and heap dump option parsing.

## 2. Adapter reuse

- [x] 2.1 Route both adapters through shared macro, raw-memory, field, formatting, and detail helpers while preserving config-dependent behavior.
- [x] 2.2 Align RT-Thread details, heap findings, and stack direction ownership. Remove private imports and dead helpers.

## 3. Verification

- [x] 3.1 Synchronize the architecture and skill inventories, run static and prose gates, and pass the unit suite and coverage gate.
- [x] 3.2 Pass the QEMU/GDB smoke matrix across both adapters and the bare-metal lane.

## 4. Source path and output ownership

- [x] 4.1 Remove editor launch-file discovery. Consolidate GDB source path resolution, caching, and tests in `source_paths.py`.
- [x] 4.2 Consolidate terminal width and output in `printers.py` and command/function guards in `gdb_bridge.py`. Update all callers and tests.
- [x] 4.3 Synchronize the module inventories and verify source paths, GDB output, exception guards, and the affected integration lanes.
