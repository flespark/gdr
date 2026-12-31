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
ci/          unified verification CLI (ci/test.py), fixture builders, containers, checks, scripts, and release tools (see ci/AGENTS.md)
tests/       unit suites (tests/unit/), harnesses/oracles (tests/support/), Unicorn/fuzz suites (tests/fuzz/), tier manifest, and QEMU suites (tests/integration/)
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

`python3 ci/test.py` is the unified verification entry point (managing `ci/.cache`,
reports, Podman containers, and hosted CI parity); direct `uv run` shortcuts
also support fast local loops:

| Command | Purpose |
| --------- | --------- |
| `python3 ci/test.py plan --changed [--json]` | Compute minimal unit, mutation, static, fuzz, and QEMU commands for changed files |
| `python3 ci/test.py status [--json]` | Inspect `ci/.cache` readiness and latest structured run reports |
| `python3 ci/test.py validate [--scope all\|static\|unit\|docs\|cached-elfs]` | Run `ruff`, `pyright`, `docs_gate.py`, Vale, hooks, `pytest tests/unit --cov` + `coverage_gate.py`, Zensical build, or Layer-2 cached-ELF checks |
| `python3 ci/test.py mutation --module <path>\|--changed\|--all` | Run isolated Tier 1 `mutmut` gate (`>=95%` kill rate) against `tests/coverage_mutation_tiers.json` |
| `python3 ci/test.py extension [--package]` | Vendor runtime, verify schema handshake, type-check, test, and package `vscode/` |
| `python3 ci/test.py compat-gdb api\|gdb12\|latest\|all-distros` | Run GDB Python API checks and GDB 12 / latest closed-loop baselines |
| `python3 ci/test.py fuzz corpus\|smoke\|campaign\|replay\|init-slice\|switch-step` | Run differential unwind fuzzing and Unicorn initializer/scheduler checks (`tests/fuzz/`) |
| `python3 ci/test.py run RTOS TARGET VERSION [VARIANT] [--opt LEVEL] [--toolchain DIR]` | Prepare and run one integration lane with optional orthogonal GCC optimization (`O0\|Og\|O2\|O3\|Os\|Ofast`) and compiler override |
| `python3 ci/test.py ci <pipeline\|all>` | Run any `.cnb.yml` verification pipeline locally via Podman |
| `uv run ruff check .` / `uv run ruff format --check .` | Fast local lint and format check (no separate `black` tool) |
| `uv run pyright` / `uv run vale <files>` / `python3 ci/checks/docs_gate.py` | Fast local type, prose/comment, and documentation gate checks |
| `python3 ci/scripts/gen_docs.py` | Render `docs/user/{en,zh}/reference/generated/*.md` from `HelpTree` definitions (`--check` verifies freshness) |

## Verification and CI

The public integration entry point is `python3 ci/test.py`. Commands, cache
initialization/linking, tool registration, containers, logs, and interface
layering are documented in [ci/README.md](ci/README.md). Coverage and target
profiles live in [docs/dev/testing.md](docs/dev/testing.md); measured build facts
belong to the [FreeRTOS](ci/fixture/freertos/README.md) and
[RT-Thread](ci/fixture/rtthread/README.md) lane READMEs.

```bash
python3 ci/test.py plan --changed
python3 ci/test.py list smoke
python3 ci/test.py run freertos mps2-an385 11.1.0 full --opt Os -- -k backtrace
python3 ci/test.py matrix opt
python3 ci/test.py ci validate
```

Any work that consumes a config branch (SMP, heap_N, static allocation,
stream buffers, MPU, runtime stats, IRQ stacks, scheduling transitions, …)
must first have a fixture or snapshot that can falsify it. Keep target- or
version-specific SDK overrides (patch series, board/config profiles, or
overlays) scoped under `ci/fixture/<rtos>/` without mutating cached upstream
checkouts, and verify each target/toolchain before sharing overrides across
boards or versions.

### CI pipelines

| Verification axis | CNB pipeline | Unified CLI command |
| --- | --- | --- |
| Python lint, pyright, docs, Vale, hooks, two-tier unit coverage (3.14 & 3.10) | `validate` | `python3 ci/test.py validate` (`ci validate`) |
| Tier 1 pure-logic mutation gate (PR incremental / weekly full sweep) | `mutation-pr`, `mutation-tier1` | `python3 ci/test.py mutation --changed\|--all` |
| VS Code build, schema check, tests, VSIX | `extension` | `python3 ci/test.py extension --package` |
| GDB 12–latest Python API + GDB 12 baseline | `compat-gdb` | `python3 ci/test.py compat-gdb gdb12\|all-distros` |
| Latest stable upstream GNU GDB upper-bound closed-loop | `compat-gdb-latest` | `python3 ci/test.py compat-gdb latest` |
| Bare RISC-V `.eh_frame` CFI suite | `bare-eh-frame` | `python3 ci/test.py matrix bare` |
| RT-Thread (ARM Cortex-M, Cortex-A9, RISC-V RV32/RV64, opt lanes) | `rtthread` | `python3 ci/test.py matrix rtthread` |
| FreeRTOS (snapshot, ARM M3/M0/M4/M33/SMP+MPU, RISC-V RV32/RV64, opt lanes) | `freertos` | `python3 ci/test.py matrix freertos` |
| Pure unwind differential fuzzing (`-O0`–`-Ofast`, `-flto`, `-msave-restore`) | `fuzz-unwind` | `python3 ci/test.py container run --profile fuzz -- fuzz smoke` |

Trigger rules, image publishers, and the CNB vs. GitHub Actions split are documented in [ci/README.md](ci/README.md#hosted-ci-pipelines).

## Documentation and comments contract

- **HEAD state only**: Code comments, docstrings, and repository docs describe current HEAD behavior, contracts, and invariants. Never include change narration outside `CHANGELOG.md`; write regression guards as present-tense counterfactuals (`Without X, Y happens`), and omit reviewer justifications or control-flow restatements.
- **Spillway and OpenSpec trigger**: Before implementing a new `src/core/` module, a cross-adapter CLI/API/protocol/unwind refactor, a new RTOS adapter, or any multi-option architectural choice, create a concise `openspec/changes/<name>/` (`proposal.md`, `design.md` capturing trade-offs and rejected alternatives, `specs/<cap>/spec.md` with testable `WHEN`/`THEN` behavioral scenarios, and `tasks.md`) and validate it with `openspec validate <name> --strict --no-interactive` before writing production code (archive via `/opsx:archive`). Localized single-file bugfixes and narrow edits skip OpenSpec. Never place exploratory research, proposals, experiment logs, or rejected alternatives in code comments or reference docs; record cross-cutting architectural rules in [`docs/dev/architecture.md`](docs/dev/architecture.md) and module-scoped contracts in the owning `docs/dev/<module>.md`.
- **Scoped instructions**: Load [`docs/AGENTS.md`](docs/AGENTS.md) before editing repository docs (`README*.md`, `docs/dev/`, `docs/user/`, `CHANGELOG.md`, `vscode/README.md`). Load [`ci/AGENTS.md`](ci/AGENTS.md) before changing `ci/`, `tests/fuzz/`, or their documentation (`ci/README.md`, `ci/fixture/*/README.md`, `tests/fuzz/README.md`).
- **Code comments**: No explanatory inline comments by default; bare code-restating comments (such as `# Positional argument.`) are prohibited. Use `# NOTE:` only for non-obvious contracts (GDB API traps, kernel ABI pitfalls, ordering invariants), `# TODO:` for deferred follow-ups, and `# FIXME:` for known defects. `# ---` section dividers are permitted to separate major logical blocks inside a module. Docstrings state contracts (inputs, outputs, side effects, failure modes).
- **Skills and gates**: Routine single-doc updates follow [`docs/AGENTS.md`](docs/AGENTS.md) and deterministic gates directly; load `gdr-doc` when restructuring docs, resolving budget overflows, or adding a verification tier/RTOS adapter, and run `gdr-prose-audit` as an independent fresh-context audit pass for new core docs or substantial prose rewrites. Run `uv run vale <files>` (after `uv run vale sync`, checking Markdown, C/TypeScript comments, and Python comments/docstrings; or `uv run pre-commit run vale --all-files`), `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <changed-md-files>` before finishing; pre-commit and CI `validate` enforce them.

## Conventions

- Python 3.10+, PEP8, type hints, Google-style docstrings, relative imports within packages.
- Production source modules <= 1500 lines (excludes tests); split when approaching the limit.
- Instruction-behaviour decisions in production logic must use decoder mnemonics and operands; direct matching of raw instruction encodings belongs only in architecture decoders and decoder tests.
- No external runtime dependencies (GDB Python API only). Dev tools live in `[dependency-groups].dev`; `pexpect` drives persistent GDB sessions in tests.
- When a layout-sensitive struct field changes in an adapter, add or update the corresponding test assertion in `tests/`.

## Workflow

1. Read this file and [`docs/dev/architecture.md`](docs/dev/architecture.md) before changing architecture; load [`docs/AGENTS.md`](docs/AGENTS.md) when editing repository docs and [`ci/AGENTS.md`](ci/AGENTS.md) when changing `ci/` or `tests/fuzz/`.
2. Run `gdr-arch-audit` before finishing multi-module, cross-adapter, or file-layout changes (sibling RTOS/ISA parity, symmetric naming, `src/core/` helper reuse and orphan cleanup, test-to-module alignment, `docs/dev/architecture.md` and manifest sync, and exact behavioral contracts).
3. Run `python3 ci/test.py plan --changed` to identify required unit, mutation, fuzz, and QEMU checks, and run `python3 ci/test.py validate --scope static` (or `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, `uv run vale <files>`, `python3 ci/checks/docs_gate.py`, and `markdownlint`) before committing; pre-commit and CI enforce them.
4. For layout changes, add or adjust a QEMU smoke test so the closed loop catches silent output drift.
