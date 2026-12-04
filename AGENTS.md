# AGENTS.md

Guidance for AI agents (and humans) working in this repository.

## Project

GDR is a GDB helper framework for debugging RTOS-based embedded firmware.
It runs **inside the GDB Python interpreter** via `source gdr.py` and provides
pretty-printers, convenience functions and RTOS-specific command trees.

## Architecture (layered)

```text
gdr.py                 entry point: parse args, select adapter, verify and register
core/                  RTOS-agnostic core (bounded modules; adapters mirror its layout)
  gdb_bridge.py        GDB target access and command/function exception guards
  gdb_macros.py        GDB and ELF macro queries with source context restoration
  constants.py         shared traversal, string/table defaults, JSON schema version
  formatting.py        pure value/table formatting + derived diagnostics helpers
  source_paths.py      GDB/ELF source path resolution and session cache
  version.py           version parsing, evidence gates, and probe registry
  layout.py            generic StructLayout, field access, and list traversal
  printers.py          GDB terminal width, output, and layout-driven pretty-printers
  help.py              structured help schema + terminal renderer (consumed by ci/scripts/gen_docs.py for Markdown docs)
  adapter.py           adapter protocol, tables, details and active session
  object_ref.py        shared kernel object reference resolver (name, symbol, address, ambiguity)
  api.py               API dispatch, JSON schema, and GDB transport registration
  cli.py               GDB registration, cached argparse parsers, help and completion
  commands.py          adapter command registration, watches, and renderers
  heapmap.py           heap grid, owner palette, PNG/inline frames, legend lettering
  elf.py               bounded ELF sections, symbols, encodings and CPU ISA/ABI evidence
  insn_arm.py          bounded ARM/A32 instruction decoder for code-evidence checks
  insn_riscv.py        bounded RISC-V instruction decoding and code-range evidence
  insn_thumb.py        bounded Arm Thumb/Thumb-2 instruction and stream decoding
  stack_frame_parser.py validated task-frame profiles and bounded slot readers
  backtrace/           task/exception unwind subpackage
    unwind.py          pure bounded task unwind driver (seed, stack/PC validation, stop reasons)
    unwind_gdb.py      GDB task and boot unwind orchestration, live seeds, and ELF metadata cache
    scheduler_seed.py  scheduler stage seed and bounded saved-register comparisons
    unwind_leaf.py     bounded instruction proofs for stack-neutral scalar leaf returns
    unwind_epilogue.py bounded instruction proofs for Arm epilogue returns
    unwind_cfi.py      bounded DWARF CFI decoding and encoded-pointer decoding
    unwind_expr.py     bounded integer DWARF expressions and guarded memory reads
    unwind_segments.py typed stack segments, transition evidence and exception budgets
    unwind_arm.py      Arm M-profile frame recovery, Armv6-M/Armv7-M rules, SCB/vector reads and handler setup
    unwind_riscv.py    RISC-V M-mode trap frame recovery, IRQ stack bounds and handler setup
    unwind_ehabi.py    bounded ARM EHABI tables and virtual-register unwinding
rtthread/              RT-Thread 3.1.x/4.x adapter
  layout.py            ABI layouts + build_layouts(config) + version/probe policy
  navigation.py        symbols, object navigation, and heap snapshot
  stackpc.py           last PC from the saved switch frame (pure; slot table + proofs)
  stack_frame_profile.py compiled save-layout evidence and profile selection
  adapter.py           intermediate models, value converters, summaries and tables
  views.py             column contracts, object detail builders, and heap views
  diagnostics.py       bounded raw-memory walks, heap verdicts, and `rtt check`
  commands.py          structured help, live completion candidates, and command configuration
  backtrace/           RT-Thread backtrace subpackage
    unwind.py          saved-context layouts and seed decoding (pure)
    unwind_gdb.py      thread lookup, live owner selection, and backtrace entry
    unwind_context.py  task seeds and exception context from halted target evidence
    arm_scheduler_switch.py   compiled M-profile transition profiles and stage classification
    riscv_scheduler_switch.py compiled RISC-V scheduler/trap profiles and stage classification
    scheduler_seed.py         owner-consistent seeds from classified M-profile/RISC-V stages
freertos/              FreeRTOS adapter
  layout.py            config/DWARF probes, struct paths, version/probe policy
  navigation.py        scheduler lists + six-channel object discovery
  stackpc.py           last PC from the saved frame (pure; port evidence + proofs)
  stack_frame_profile.py compiled save-layout evidence and profile selection
  objects.py           per-kind decode: timers, event groups, stream buffers
  heap.py              heap_1..5 snapshot, canary, walks and cross-check verdicts
  adapter.py           task/object models, conversion, list tables, summaries
  views.py             column contracts, detail builders, merged detail tables
  diagnostics.py       bounded consistency checks + `frt check`
  commands.py          structured help, live completion candidates, and command configuration
  backtrace/           FreeRTOS backtrace subpackage
    unwind.py          saved-context layouts and seed decoding (pure)
    unwind_gdb.py      task lookup, live owner selection, and backtrace entry
    unwind_context.py  task seeds and exception context from halted target evidence
    arm_scheduler_switch.py   compiled M-profile assembly transition profiles and stage classification
    arm_switch_static.py      optional static Thumb vTaskSwitchContext store-offset analysis
    riscv_scheduler_switch.py compiled RISC-V assembly transition profiles and stage classification
    scheduler_seed.py         owner-consistent seeds from classified stages (basic/FPU geometry)
    switch_runtime.py         runtime stage classification inside compiled vTaskSwitchContext
vscode/                VS Code extension: a client of GDR's JSON API
  src/transport.ts     evaluate transport: $gdr_json, chunk reassembly, response parsing
  src/probe.ts         probe payload -> init decision (never guesses a version)
  src/inject.ts        per-debug-adapter loader injection plan
  src/session.ts       first-stop lifecycle: Python check, load, probe, init
  src/runtime.ts       bundled runtime path + JSON schema version check
  src/snapshot.ts      snapshot types and parsing (per-kind tables, heap occupancy map),
                       cost args, freshness guard
  src/diff.ts          changed-cell baseline: values that moved since the last stop
  src/sourceFiles.ts   debug-info source path -> workspace file (pure resolver)
  src/memoryNav.ts     address -> mcu-debug memory-view URI (pure)
  src/panel.ts         panel controller: session tabs, stop-refresh, layout, heap occupancy map, nav
  src/webview/         host-rendered panel markup, webview client, style, state
    checkboxes.ts      two-level table/column checkbox tree (pure)
    layoutEdits.ts     drag-reorder and column-width rules (pure; client restates them)
    heapCanvas.ts      heap canvas grid, pointer-to-block lookup, hover readout (pure)
  src/extension.ts     activation, launch-config provider, debug-tracker wiring
  scripts/vendor-gdr.sh  generate resources/gdr from this repository's runtime
  media/               extension icons
  test/                node --test units, adapter-contract consistency, and a real QEMU/GDB session check
docs/                  documentation hub (see docs/AGENTS.md)
  AGENTS.md            documentation map, budget guardrails, classification, and audit rules
  budgets.json         max_words ceilings for standing hub documents
  generated.json       manifest gating generated command-reference freshness
  dev/                 contributor architecture, backtrace, boundary hub (+ boundaries/<rtos>.md), testing, decisions, and GDB API reference
  user/                bilingual Zensical user documentation (en/, zh/, reference/generated/)
```

Key design principles (see [`docs/dev/architecture.md`](docs/dev/architecture.md)):

- **Navigation belongs to helpers; display belongs to GDB.** Convenience functions return `gdb.Value`; commands aggregate and tabulate.
- **No RTOS auto-detection.** Users specify `gdr init rtthread 4.0.5`; kernel config features (SMP, heap type, IPC) are probed from ELF symbols and DWARF debugging information.
- **Never drive target.** Target RTOS stays halted during inspection. Inferior calls (`foo()`) are prohibited; identifier-only `gdb.parse_and_eval` is allowed only through `core.gdb_bridge.eval_identifier`.
- **Layout is dataclass-driven, not YAML.** `build_layouts(config)` assembles the active field set from probed config toggles with minimal version conditionals.
- **Coupling is explicit.** Struct layouts live in `<rtos>/layout.py`; symbols and traversal live in `<rtos>/navigation.py`. `core/` contains zero RTOS-specific names or behavior.

## Setup

```bash
uv sync --group dev                         # create .venv and install dev dependencies
uv run vale sync                            # download Vale python, c, cpp, and typescript tree-sitter grammars
uv run pre-commit install                   # activate git hooks
npm install -g @fission-ai/openspec@2.2.0   # optional: OpenSpec CLI for openspec/changes/
```

When `@fission-ai/openspec` is not installed globally, invoke `npx --yes @fission-ai/openspec@2.2.0` instead.

## Commands

All commands run via `uv run` (auto-activates the `.venv`):

| Command | Purpose |
| --------- | --------- |
| `uv run ruff check .` | Lint |
| `uv run ruff format .` | Format (black-compatible) |
| `uv run ruff format --check .` | Verify formatting without writing |
| `uv run pyright` | Type check |
| `uv run pytest tests/unit --cov` | Run unit tests and enforce core coverage |
| `uv run vale <files>` | Run Vale prose/comment rules on Markdown, C/TypeScript comments, and Python comments/docstrings after `uv run vale sync` (`uv run pre-commit run vale --all-files` for repo-wide check) |
| `python3 ci/checks/docs_gate.py` | Run doc budgets, Markdown link/anchor, HEAD path, CHANGELOG, generated-doc, and adapter checks |
| `python3 ci/scripts/gen_docs.py` | Render `docs/user/{en,zh}/reference/generated/*.md` from `core/help.py` `HelpTree` definitions (`--check` verifies freshness) |
| `python3 ci/test.py run RTOS TARGET VERSION [VARIANT]` | Prepare and run one integration lane |
| `cd vscode && npm run vendor` | Refresh the extension's bundled GDR runtime |
| `cd vscode && npm run check-types` | Type-check the extension |
| `cd vscode && npm test` | Extension units + real-session check (skips without fixtures) |

There is **no separate `black` tool**; `ruff format` is the drop-in
replacement and the only formatter used.

## Verification and CI

The public integration entry point is `python3 ci/test.py`. Commands, cache
initialization/linking, tool registration, containers, logs, and interface
layering are documented in [ci/README.md](ci/README.md). Coverage and target
profiles live in [docs/dev/testing.md](docs/dev/testing.md); measured build facts
belong to the [FreeRTOS](ci/fixture/freertos/README.md) and
[RT-Thread](ci/fixture/rtthread/README.md) lane READMEs.

```bash
python3 ci/test.py list smoke
python3 ci/test.py run freertos mps2-an385 11.1.0 full -- -k backtrace
python3 ci/test.py matrix rtthread-rv64
python3 ci/test.py container run -- matrix smoke
```

Any work that consumes a config branch (SMP, heap_N, static allocation,
stream buffers, MPU, runtime stats, IRQ stacks, scheduling transitions, …)
must first have a fixture or snapshot that can falsify it. Target-specific
patches belong under `ci/fixture/rtthread/patches/<target>/<version>/`; verify each
BSP/toolchain before sharing a patch.

### CI pipelines

| Verification axis | CNB pipeline | CLI matrix / command |
| --- | --- | --- |
| Python lint, pyright, hooks, unit coverage (3.14 & 3.10) | `validate` | `uv run pytest tests/unit --cov` |
| VS Code build, schema check, tests, VSIX | `extension` | See `vscode/README.md`. |
| GDB version scope Python API + GDB 12 baseline | `compat-gdb` | `ci/checks/gdb_api.py`, `matrix gdb12` |
| Latest stable upstream GNU GDB upper-bound closed-loop | `compat-gdb-latest` | `ci/scripts/build_latest_gdb.py`, `matrix gdb-latest` |
| Bare RISC-V `.eh_frame` CFI suite | `bare-eh-frame` | `matrix bare` |
| RT-Thread (ARM Cortex-M, Cortex-A9, RISC-V RV32/RV64) | `rtthread` | `matrix rtthread` |
| FreeRTOS (snapshot, ARM M3/M0/M4/M33/SMP+MPU, RISC-V RV32/RV64) | `freertos` | `matrix freertos` |
| Pure unwind differential fuzzing (`-O0`–`-Ofast`, `-flto`, `-msave-restore`) | `fuzz-unwind` | `container run --profile fuzz -- --mode smoke` |

Trigger rules, image publishers, and the CNB vs. GitHub Actions split are documented in [ci/README.md](ci/README.md#hosted-ci-pipelines).

## Documentation and comments contract

- **HEAD state only**: Code comments, docstrings, and repository docs describe current HEAD behavior, contracts, and invariants. Never include change narration outside `CHANGELOG.md`; write regression guards as present-tense counterfactuals (`Without X, Y happens`), and omit reviewer justifications or control-flow restatements.
- **Spillway and OpenSpec trigger**: Before implementing a new `core/` module, a cross-adapter CLI/API/protocol/unwind refactor, a new RTOS adapter, or any multi-option architectural choice, create a concise `openspec/changes/<name>/` (`proposal.md`, `design.md` capturing trade-offs and rejected alternatives, `specs/<cap>/spec.md` with testable `WHEN`/`THEN` behavioral scenarios, and `tasks.md`) and validate it with `openspec validate <name> --strict --no-interactive` before writing production code (archive via `/opsx:archive`). Localized single-file bugfixes and narrow edits skip OpenSpec. Never place exploratory research, proposals, experiment logs, or rejected alternatives in code comments or reference docs; promote durable shipped architectural decisions to [`docs/dev/decisions.md`](docs/dev/decisions.md).
- **Scoped instructions**: Load [`docs/AGENTS.md`](docs/AGENTS.md) before editing repository docs (`README*.md`, `docs/dev/`, `docs/user/`, `CHANGELOG.md`, `vscode/README.md`). Load [`ci/AGENTS.md`](ci/AGENTS.md) before editing CI or fixture docs (`ci/README.md`, `ci/fixture/`).
- **Code comments**: No explanatory inline comments by default; bare code-restating comments (such as `# Positional argument.`) are prohibited. Use `# NOTE:` only for non-obvious contracts (GDB API traps, kernel ABI pitfalls, ordering invariants), `# TODO:` for deferred follow-ups, and `# FIXME:` for known defects. `# ---` section dividers are permitted to separate major logical blocks inside a module. Docstrings state contracts (inputs, outputs, side effects, failure modes).
- **Skills and gates**: Use the `gdr-doc` skill when placing or restructuring docs and run `gdr-prose-audit` as a separate audit pass after drafting comments or docs. Run `uv run vale <files>` (after `uv run vale sync`, checking Markdown, C/TypeScript comments, and Python comments/docstrings; or `uv run pre-commit run vale --all-files`) and `python3 ci/checks/docs_gate.py` before finishing; pre-commit and CI `validate` enforce both.

## Conventions

- Python 3.10+, PEP8, type hints, Google-style docstrings, relative imports within packages.
- Production source modules <= 1500 lines (excludes tests); split when approaching the limit.
- Instruction-behaviour decisions in production logic must use decoder mnemonics and operands; direct matching of raw instruction encodings belongs only in architecture decoders and decoder tests.
- No external runtime dependencies (GDB Python API only). Dev tools live in `[dependency-groups].dev`; `pexpect` drives persistent GDB sessions in tests.
- When a layout-sensitive struct field changes in `rtthread/layout.py`, add or update the corresponding test assertion in `tests/`.

## Workflow

1. Read this file and [`docs/dev/architecture.md`](docs/dev/architecture.md) before changing architecture; load [`docs/AGENTS.md`](docs/AGENTS.md) or [`ci/AGENTS.md`](ci/AGENTS.md) when editing documentation.
2. Run the `gdr-arch-audit` skill before finishing non-trivial code, test, or file-layout changes (sibling RTOS/ISA parity, symmetric naming, `core/` helper reuse, orphaned-symbol cleanup, test-to-module alignment, directory ownership and architecture-map sync, and end-to-end behavioral contracts asserting exact expected output rather than non-crash execution).
3. Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, `uv run vale <files>` (or `uv run pre-commit run vale --all-files`), and `python3 ci/checks/docs_gate.py` before committing; pre-commit and CI enforce all five.
4. For layout changes, add or adjust a QEMU smoke test so the closed loop catches silent output drift.
