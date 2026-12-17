# Spec Delta

## Purpose

Defines GDR's restructured developer documentation tree under `docs/dev/` (retaining `docs/AGENTS.md` as the routing entry point, keeping only the three existing project-level global docs `architecture.md`, `terminology.md`, and `testing.md`, and replacing all other `docs/dev/` files with seven clearly bounded module docs plus sibling per-RTOS subfolders `rtos-adapter/<rtos>.md` and `backtrace/<rtos>.md`), with deterministic validation in `ci/checks/docs_gate.py`.

## ADDED Requirements

### Requirement: Clean `docs/dev/` layout with three global docs and seven module docs

When a contributor browses `docs/dev/`, top-level Markdown files MUST contain only the three global docs (`architecture.md`, `terminology.md`, `testing.md`) and the seven module docs, and subdirectories MUST contain only `rtos-adapter/` and `backtrace/`. Legacy `decisions.md`, `boundary.md`, and `boundaries/` MUST NOT exist, and `docs/AGENTS.md` plus `architecture.md` MUST link all seven module docs and inventory every `src/core/` file; any violation MUST fail `ci/checks/docs_gate.py`.

#### Scenario: Core files and `docs/dev/` layout pass `docs_gate.py`

- **WHEN** `python3 ci/checks/docs_gate.py` runs `budgets`, `links`, `paths`, `changelog`, `generated`, `adapters`, and `modules` checks
- **THEN** `docs/dev/*.md` contains exactly the 3 global docs and 7 module docs, every non-`__init__.py` file under `src/core/` is inventoried in `docs/dev/architecture.md`, `docs/dev/architecture.md` and `docs/AGENTS.md` link all 7 module docs, `docs/budgets.json` contains zero entries for deleted files, and every standing hub remains within its word ceiling

#### Scenario: Undocumented core file or unindexed `docs/dev/` file fails the gate

- **WHEN** a new Python file is added under `src/core/` without updating `docs/dev/architecture.md`, or a stray/legacy file (`docs/dev/decisions.md` or `docs/dev/boundary.md`) appears under `docs/dev/`
- **THEN** `python3 ci/checks/docs_gate.py` exits non-zero and reports the exact unmapped or disallowed path

### Requirement: Deterministic RTOS isolation for strictly horizontal module references

When `ci/checks/docs_gate.py` scans the four strictly RTOS-agnostic module documents (`docs/dev/gdb-bridge.md`, `docs/dev/elf-parser.md`, `docs/dev/instruction-decoders.md`, `docs/dev/config-and-debug.md`), those files MUST contain zero concrete RTOS names, RTOS CLI command prefixes, or RTOS kernel symbols outside HTML comments. Any RTOS identifier in those four files MUST fail `ci/checks/docs_gate.py`.

#### Scenario: Four strictly horizontal core module docs pass RTOS isolation checks

- **WHEN** `python3 ci/checks/docs_gate.py` runs its word-boundary regex `modules` isolation check on `docs/dev/gdb-bridge.md`, `docs/dev/elf-parser.md`, `docs/dev/instruction-decoders.md`, and `docs/dev/config-and-debug.md`
- **THEN** zero concrete RTOS names (`RT-Thread`, `FreeRTOS`), backticked CLI prefixes (`rtt` / `frt`), or RTOS kernel symbols (`\brt_[a-z0-9_]+`, `\btsk[a-z0-9_]+`, `vTaskStartScheduler`, `Queue_t`, `TCB_t`, `pxCurrentTCB*`) match, while bare generic tokens (`RTOS`, `GDR_RTOS`, `RTOS-agnostic`, `RtosAdapter`) are permitted and the check exits zero

#### Scenario: RTOS identifier leak into a horizontal module doc fails the gate

- **WHEN** a contributor mentions `FreeRTOS`, `RT-Thread`, `vTaskStartScheduler`, or `rt_thread` inside `docs/dev/gdb-bridge.md`, `docs/dev/elf-parser.md`, `docs/dev/instruction-decoders.md`, or `docs/dev/config-and-debug.md`
- **THEN** `python3 ci/checks/docs_gate.py` exits non-zero with file path, line number, and matched RTOS identifier

### Requirement: Vertically coupled module docs with per-RTOS subfolders for high-volume RTOS detail

When GDR documents vertically coupled core modules (`docs/dev/rtos-adapter.md`, `docs/dev/runtime-output.md`, `docs/dev/backtrace.md`), each file MUST separate its RTOS-agnostic contract from its demarcated RTOS-vertical section. For every registered adapter in `src/gdr.py`, `rtos-adapter.md` MUST link `docs/dev/rtos-adapter/<rtos>.md` and `backtrace.md` MUST link `docs/dev/backtrace/<rtos>.md`. Missing per-RTOS files or links MUST fail `ci/checks/docs_gate.py`.

#### Scenario: RTOS adapter doc and per-RTOS subfolder own version scope, API auto-detection, and adapter limits

- **WHEN** a reader opens `docs/dev/rtos-adapter.md` and `docs/dev/rtos-adapter/{rtthread,freertos}.md`
- **THEN** `docs/dev/rtos-adapter.md` specifies the RTOS-agnostic `RtosAdapter`, explicit initialization, config-probing, `SupportsStructs`/`StructLayout`/`StructField`/`ListHook`, `object_ref`, and `VersionPolicy`/`ProbeCandidate` contracts first, followed by a demarcated RTOS-vertical section covering supported RTOS ranges (`RT-Thread 3.1.0–3.1.5, 4.0.0–4.1.1`; `FreeRTOS 10.3.0–11.3.x`), API-only OS type auto-detection (`gdr probe` / `gdr init <rtos> auto`), and links to `docs/dev/rtos-adapter/rtthread.md` and `docs/dev/rtos-adapter/freertos.md` (which own per-RTOS version probing, heap/stack/diagnostic limits, and FreeRTOS 6-channel object discovery)

#### Scenario: Runtime output doc illustrates adapter binding with concrete RTOS commands

- **WHEN** a reader opens `docs/dev/runtime-output.md`
- **THEN** the document specifies commands-aggregate / functions-navigate and single-collector API contracts, typed presentation models, `HelpTree` single-sourcing, CLI parsing/watches, JSON schema/chunk transport, pretty-printers, heap occupancy map, and source-path contracts first, followed by a demarcated RTOS-vertical examples section using real `rtt` and `frt` commands (`rtt threads`, `frt queues`, `rtt check`, `frt heap dump`, `gdr api snapshot`)

#### Scenario: Backtrace doc and per-RTOS subfolder cover four capability axes and full target matrices

- **WHEN** a reader opens `docs/dev/backtrace.md` and `docs/dev/backtrace/{rtthread,freertos}.md`
- **THEN** `docs/dev/backtrace.md` specifies the RTOS-agnostic 3-phase unwind flow, `SavedStackContext`/`StackContextSelection` (free of instruction decoding), bare-metal `gdr backtrace`, firmware build rules, and cross-RTOS unwind/optimization/Unicorn/ARM/RISC-V/SMP/stack-bounds limits, followed by a demarcated four-axis capability overview (cross-RTOS/ABI, cross-ISA including Armv8-M Baseline Excluded, cross-hardware-coupled RTOS configs SMP/MPU/FPU/TrustZone, and cross-OS runtime lifecycles) linking `docs/dev/backtrace/rtthread.md` and `docs/dev/backtrace/freertos.md` for full target matrices and port exclusions

### Requirement: Complete repository link integrity, granularity, and prose gates

When legacy `docs/dev/` files are replaced by the seven module docs and per-RTOS subfolders, every repo doc, skill, CI README, user guide, and `openspec/config.yaml` MUST reference the new owning homes with zero broken links or stale paths. Every `docs/dev/` reference MUST keep `docs/dev/architecture.md` as the sole per-file inventory, omit raw opcodes or register procedures, state HEAD facts without narration, and pass Vale, `markdownlint`, and `ci/checks/docs_gate.py`.

#### Scenario: All migrated docs, skills, and user guides pass repository gates with zero stale links

- **WHEN** `uv run pre-commit run vale --all-files`, `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint` execute across the repository
- **THEN** all three checks exit zero, zero files outside `openspec/changes/` reference deleted `docs/dev/decisions.md`, `docs/dev/boundary.md`, or `docs/dev/boundaries/`, `docs/dev/instruction-decoders.md` records decoder contracts and Capstone oracle rules without raw opcode bit-tables, and no document outside `docs/dev/architecture.md` duplicates a per-file module responsibility table
