# AGENTS.md

Guidance for AI agents (and humans) working in this repository.

## Project

GDR is a GDB helper framework for debugging RTOS-based embedded firmware.
It runs **inside the GDB Python interpreter** via `source src/gdr.py` (or `source gdr/gdr.py` from a release archive) and provides
pretty-printers, convenience functions and RTOS-specific command trees.

## Architecture (layered)

Per-file module responsibilities live exclusively in
[`docs/dev/architecture.md`](docs/dev/architecture.md). Top-level layout:

```text
src/         GDB Python runtime
  gdr.py     entry point: parse args, select adapter, verify, and register
  core/      RTOS-agnostic core (GDB bridge, layout, CLI/API, ELF/decoders, backtrace)
  rtthread/  RT-Thread adapter (layouts, navigation, views, diagnostics, backtrace)
  freertos/  FreeRTOS adapter (layouts, navigation, objects/heap, views, diagnostics, backtrace)
vscode/      VS Code extension client of GDR's JSON API
docs/        documentation hub (see docs/AGENTS.md; dev/ contributor refs and user/ Zensical site)
ci/          integration runner (ci/test.py), fixture lanes, fuzzing verifier, containers, and checks
tests/       unit suites (tests/unit/), harnesses/oracles (tests/support/), and QEMU suites (tests/integration/)
```

Key design principles (see [`docs/dev/architecture.md`](docs/dev/architecture.md)):

- **Navigation belongs to helpers; display belongs to GDB.** Convenience functions return `gdb.Value`; commands aggregate and tabulate.
- **No RTOS auto-detection.** Users specify `gdr init <rtos> <version>`; kernel config features are probed from ELF symbols and DWARF debugging information.
- **Never drive target.** Target RTOS stays halted during inspection. Inferior calls (`foo()`) are prohibited; identifier-only `gdb.parse_and_eval` is allowed only through the core GDB bridge.
- **Layout is dataclass-driven, not YAML.** Adapters assemble active struct field sets from probed config toggles with minimal version conditionals.
- **Coupling is explicit.** All RTOS-specific layouts, symbols, and traversal stay localized inside each adapter package under `src/`; `src/core/` contains zero RTOS-specific names or behavior.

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
| `uv run pytest tests/unit --cov` | Run unit tests and measure `src/` branch coverage |
| `uv run python3 ci/checks/coverage_gate.py --coverage-json <path>` | Enforce per-module Tier 1 (100%/100%) and Tier 2 (>=95%/95%) coverage, manifest completeness, and `# pragma: no cover` ceilings |
| `uv run --group mutation python3 ci/checks/mutation_gate.py --module <path>` | Run isolated Tier 1 `mutmut` gate (>=95% kill rate; also supports `--changed` and `--all`) |
| `uv run vale <files>` | Run Vale prose/comment rules on Markdown, C/TypeScript comments, and Python comments/docstrings after `uv run vale sync` (`uv run pre-commit run vale --all-files` for repo-wide check) |
| `python3 ci/checks/docs_gate.py` | Run doc budgets, Markdown link/anchor, HEAD path, CHANGELOG, generated-doc, adapter, and `docs/dev/` module checks |
| `python3 ci/scripts/gen_docs.py` | Render `docs/user/{en,zh}/reference/generated/*.md` from `HelpTree` definitions (`--check` verifies freshness) |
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
| Python lint, pyright, hooks, two-tier unit coverage (3.14 & 3.10) | `validate` | `uv run pytest tests/unit --cov`, `ci/checks/coverage_gate.py` |
| Tier 1 pure-logic mutation gate (PR incremental / weekly full sweep) | `mutation-pr`, `mutation-tier1` | `uv run --group mutation python3 ci/checks/mutation_gate.py` |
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
- **Spillway and OpenSpec trigger**: Before implementing a new `src/core/` module, a cross-adapter CLI/API/protocol/unwind refactor, a new RTOS adapter, or any multi-option architectural choice, create a concise `openspec/changes/<name>/` (`proposal.md`, `design.md` capturing trade-offs and rejected alternatives, `specs/<cap>/spec.md` with testable `WHEN`/`THEN` behavioral scenarios, and `tasks.md`) and validate it with `openspec validate <name> --strict --no-interactive` before writing production code (archive via `/opsx:archive`). Localized single-file bugfixes and narrow edits skip OpenSpec. Never place exploratory research, proposals, experiment logs, or rejected alternatives in code comments or reference docs; record cross-cutting architectural rules in [`docs/dev/architecture.md`](docs/dev/architecture.md) and module-scoped contracts in the owning `docs/dev/<module>.md`.
- **Scoped instructions**: Load [`docs/AGENTS.md`](docs/AGENTS.md) before editing repository docs (`README*.md`, `docs/dev/`, `docs/user/`, `CHANGELOG.md`, `vscode/README.md`). Load [`ci/AGENTS.md`](ci/AGENTS.md) before editing CI or fixture docs (`ci/README.md`, `ci/fixture/`).
- **Code comments**: No explanatory inline comments by default; bare code-restating comments (such as `# Positional argument.`) are prohibited. Use `# NOTE:` only for non-obvious contracts (GDB API traps, kernel ABI pitfalls, ordering invariants), `# TODO:` for deferred follow-ups, and `# FIXME:` for known defects. `# ---` section dividers are permitted to separate major logical blocks inside a module. Docstrings state contracts (inputs, outputs, side effects, failure modes).
- **Skills and gates**: Routine single-doc updates follow [`docs/AGENTS.md`](docs/AGENTS.md) and deterministic gates directly; load `gdr-doc` when restructuring docs, resolving budget overflows, or adding a verification tier/RTOS adapter, and run `gdr-prose-audit` as an independent fresh-context audit pass for new core docs or substantial prose rewrites. Run `uv run vale <files>` (after `uv run vale sync`, checking Markdown, C/TypeScript comments, and Python comments/docstrings; or `uv run pre-commit run vale --all-files`), `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <changed-md-files>` before finishing; pre-commit and CI `validate` enforce them.

## Conventions

- Python 3.10+, PEP8, type hints, Google-style docstrings, relative imports within packages.
- Production source modules <= 1500 lines (excludes tests); split when approaching the limit.
- Instruction-behaviour decisions in production logic must use decoder mnemonics and operands; direct matching of raw instruction encodings belongs only in architecture decoders and decoder tests.
- No external runtime dependencies (GDB Python API only). Dev tools live in `[dependency-groups].dev`; `pexpect` drives persistent GDB sessions in tests.
- When a layout-sensitive struct field changes in an adapter, add or update the corresponding test assertion in `tests/`.

## Workflow

1. Read this file and [`docs/dev/architecture.md`](docs/dev/architecture.md) before changing architecture; load [`docs/AGENTS.md`](docs/AGENTS.md) or [`ci/AGENTS.md`](ci/AGENTS.md) when editing documentation.
2. Run `gdr-arch-audit` before finishing multi-module, cross-adapter, or file-layout changes (sibling RTOS/ISA parity, symmetric naming, `src/core/` helper reuse and orphan cleanup, test-to-module alignment, `docs/dev/architecture.md` and manifest sync, and exact behavioral contracts).
3. Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, `uv run vale <files>` (or `uv run pre-commit run vale --all-files`), `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <changed-md-files>` before committing; pre-commit and CI enforce all six.
4. For layout changes, add or adjust a QEMU smoke test so the closed loop catches silent output drift.
