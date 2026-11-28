---
name: gdr-doc
description: Place, structure, and gate GDR documentation across docs/, ci/, READMEs, and openspec/changes/ — enforces one home per fact, tutorial-vs-reference classification, docs/budgets.json guardrail handling, and checklists for adding a verification tier or an RTOS adapter. Use when adding, moving, restructuring, or budgeting GDR docs.
---

# GDR Documentation Placement

Place every fact in the single repository file that owns it, and link there from everywhere else. Decide where a fact belongs before writing prose, and verify every claimed command, path, and option against `HEAD`.

## Authoring order

Execute these six steps in order for every documentation change:

1. **Locate** the target document in GDR's repository tree; identify its subject and direct child documents.
2. **Set permitted detail** — full specification for the document's own subject, a one-sentence responsibility summary for direct children, and relative links for descendant detail.
3. **Classify** the document as **tutorial** or **reference** from intended reader use, not from its filename or title.
4. **Relocate descendant detail** that belongs in a lower tier (`ci/fixture/<rtos>/README.md`, a verification-tier README under `ci/`, `docs/dev/boundaries/<rtos>.md`, or `openspec/changes/<change>/`) before adding new prose.
5. **Link** to each owning document with a relative path that resolves at `HEAD`.
6. **Audit and gate** — run [gdr-prose-audit](../gdr-prose-audit/SKILL.md), `uv run vale <changed-files>` (after `uv run vale sync`, enforcing `GDR.CoTLeakage` / `GDR.CoTLeakageZH` on Markdown, Python comments/docstrings, and C/TypeScript comments), and `python3 ci/checks/docs_gate.py` (which enforces budgets, links, HEAD paths, `CHANGELOG.md` scope, generated references, and adapter completeness). For new core docs or substantial rewrites, run `gdr-prose-audit` in fresh-context single-language mode (an isolated subagent given only minimal project context, the target file, and `git diff` — zero authoring conversation history) to detect over-compression and implicit session references from a cold-reader vantage, applying minimal targeted patches without re-churning compliant prose; routine small edits remain single-pass.

## Tier taxonomy and ownership

| Tier / Path | Audience | Owns | Must not carry |
| --- | --- | --- | --- |
| `AGENTS.md`, `docs/AGENTS.md`, `ci/AGENTS.md` | Contributors, agents | Global routing, file map, setup/commands, CI lane table, doc/CI ownership rules | Per-module prose, worked examples, fixture recipes |
| `README.md`, `README.zh-CN.md` | Users | Project landing summary, supported RTOS overview, quick start, doc/extension links (<=110 lines, mirrored EN/zh-CN) | Detailed guides (`docs/user/`), kernel internals, CI/fixture mechanics, design rationale |
| `docs/user/{en,zh}/` *(Zensical site)* | Users | Bilingual user guides, support matrix, and generated command references (`docs/user/{en,zh}/reference/generated/`) | Contributor architecture (`docs/dev/`), CI/fixture builds, hand-edited generated pages |
| `docs/dev/architecture.md`, `docs/dev/backtrace.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/<rtos>.md`, `docs/dev/testing.md` | Design readers, contributors | Layering and module contracts (`architecture.md`), unwind flow and firmware build rules (`backtrace.md`), cross-RTOS limits and RTOS boundary index (`boundary.md`), per-RTOS/ISA support matrices and exclusions (`boundaries/<rtos>.md`), test tiers and harnesses (`testing.md`) | Fixture build steps, trial-and-error logs, PR history, VSCode DOM detail |
| `docs/dev/decisions.md` | Design readers | Durable shipped Architecture Decision Records (context, decision, alternatives considered, consequences) | Unshipped proposals, experiment logs, mechanism restatement |
| `openspec/changes/<change>/` *(OpenSpec CLI spillway, archived via `/opsx:archive`)* | Contributors, agents | Proposals, exploratory research, rejected alternatives, experiment logs, migration deltas | Durable user-facing references or HEAD-only runtime contracts |
| `ci/README.md` | Contributors | Hosted CI pipelines (`.cnb.yml`, `.github/workflows/`), `python3 ci/test.py` CLI, cache layout, containers, checks/scripts/releases | RTOS build mechanics, adapter design |
| `ci/fixture/<rtos>/README.md`, `ci/fixture/bare/eh-frame/README.md`, or `ci/<tier>/README.md` | Lane / tier maintainers | Measured firmware build facts, toolchains, linker traps, unreachable variants, 4-section per-target entries, tier-specific corpus/harness/repro mechanics | Adapter architecture, top-level test-tier policy |
| `vscode/README.md` | Extension users, maintainers | Extension build, vendor, schema check, test, supported debug adapters, extension limits | GDR core internals, envelope design |
| `CHANGELOG.md` | Users | User-visible behavior changes (<=3 lines per bullet) | Fixture patches, CI tweaks, same-cycle test fixes, internal refactors |

Keep user-facing guides strictly separated from contributor/architecture references by audience; see [docs/AGENTS.md](../../../docs/AGENTS.md) for the full documentation map and [ci/AGENTS.md](../../../ci/AGENTS.md) for `ci/` and `ci/fixture/` rules.

## Never hand-edit generated or scraped files

- `docs/dev/gdb_python_reference.md`: scraped upstream GDB Python API manual; read-only reference.
- `docs/user/{en,zh}/reference/generated/*.md`: rendered by `python3 ci/scripts/gen_docs.py` from `core/help.py` `HelpTree` definitions (gated by `docs/generated.json`). Edit structured `HelpTree` / `CommandHelp` / `HelpField` definitions in `gdr.py`, `<rtos>/commands.py::build_help_tree()`, or `core/help.py` and regenerate.
- `vscode/resources/gdr/`: vendored GDR runtime; regenerate via `cd vscode && npm run vendor`.

## User-visible behavior gate

Passing `python3 ci/scripts/gen_docs.py --check` verifies only that generated `docs/user/{en,zh}/reference/generated/*.md` pages match `HelpTree` definitions. It does **not** detect changed CLI parsing semantics, flags, option handling, diagnostics, or user workflows.

Whenever a change alters any user-visible behavior, CLI syntax, option handling, diagnostic output, or operational limit, explicitly evaluate and update all affected user and test docs:

- **`CHANGELOG.md` (`## [Unreleased]`)**: add or update concise bullets (<=3 lines each) for user-visible behavior changes; omit internal refactors, CI edits, and same-cycle test fixes.
- **`docs/user/en/` and `docs/user/zh/`**: update guides and reference pages in **both** languages, keeping EN and zh-CN content mirrored.
- **[`docs/dev/testing.md`](../../../docs/dev/testing.md)**: update the test inventory or verification-tier summary whenever unit or integration test layout changes.

## Classify tutorial vs reference

- **Tutorial**: follows an ordered path to a concrete outcome; declares prerequisites before dependent concepts; introduces only what each step requires (for example, quick-start setup in `README.md` or `docs/user/{en,zh}/guides/*.md`).
- **Reference**: defines a lookup scope, matrix, schema, or contract; supports random-access lookup without sequential reading (for example, `docs/dev/architecture.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/<rtos>.md`, `ci/README.md`, or `docs/user/{en,zh}/reference/`).

Split mixed documents when both parts are substantial. When one part is small (such as a quick-start block at the top of `ci/README.md`), label that section explicitly and keep the remainder pure reference.

## Budget-red handling protocol

[`docs/budgets.json`](../../../docs/budgets.json) defines single-metric `max_words` ceilings with headroom on standing hub docs only, enforced by `python3 ci/checks/docs_gate.py` (append-only ADRs such as `docs/dev/decisions.md`, user-site pages under `docs/user/`, and user-facing `README*.md` remain unbudgeted). Treat ceilings as structural guardrails against duplication and bloat, never as reduction targets.

When `docs_gate.py` reports a budget overflow, follow this exact sequence:

1. **Relocate first**: identify detail owned by a child document (per-target build flags, board quirks, RTOS matrix rows, experiment results) and move it to its owning doc (`ci/fixture/<rtos>/README.md`, a verification-tier README under `ci/`, `docs/dev/boundaries/<rtos>.md`, or `openspec/changes/<change>/`), leaving a one-line relative link.
2. **Condense prose second**: run [gdr-prose-audit](../gdr-prose-audit/SKILL.md) to delete filler, repetition, and derivation transcripts. Preserve every factual proposition (actor, condition, modality, failure mode); never delete a technical constraint to fit a word ceiling.
3. **Raise the ceiling last**: only increase `max_words` in `docs/budgets.json` after steps 1 and 2 when the document's own subject genuinely requires the space. State the justification in the change summary.

## Checklist: adding a verification tier or test quadrant

Use this checklist when adding a verification layer (such as a static-analysis suite, differential oracle, fuzzing harness, hardware-in-the-loop lane, or closed-loop suite):

- [ ] Put exploratory design, tradeoffs, experiments, and rejected approaches in `openspec/changes/<change>/` (archive with `/opsx:archive` once shipped).
- [ ] Create the owning operational README under `ci/` (for example, `ci/<tier>/README.md` or `ci/fixture/<scope>/README.md`) covering tool setup, build/run commands, corpus or fixture layout, triage, and standalone reproduction steps.
- [ ] Add a `<=20`-line tier entry in [`docs/dev/testing.md`](../../../docs/dev/testing.md) naming the tier's verification scope, entry command, and relative link to its `ci/` README; never duplicate build, corpus, or board recipes into `docs/dev/testing.md`.
- [ ] Record newly verified compiler, optimization, target, or runtime exclusions in [`docs/dev/boundary.md`](../../../docs/dev/boundary.md) (cross-RTOS) or `docs/dev/boundaries/<rtos>.md` (per-RTOS), and update [`docs/dev/backtrace.md`](../../../docs/dev/backtrace.md) only if unwind fallback rules or firmware build requirements change.
- [ ] Register any new CI job or CLI command in [`ci/README.md`](../../../ci/README.md) (and the CI pipeline table in `AGENTS.md` if a new pipeline exists).
- [ ] Add a shipped ADR to [`docs/dev/decisions.md`](../../../docs/dev/decisions.md) only if the verification tier establishes a durable architectural rule.
- [ ] Run [gdr-prose-audit](../gdr-prose-audit/SKILL.md), `uv run vale <changed-files>`, and `python3 ci/checks/docs_gate.py`.

## Checklist: adding an RTOS adapter

Use this checklist when adding a new RTOS adapter package `<rtos>/`:

- [ ] Open `openspec/changes/add-<rtos>/` for proposal, kernel ABI investigation, rejected layout choices, and bring-up logs; archive via `/opsx:archive` after shipping.
- [ ] Implement `<rtos>/commands.py::build_help_tree()` using `core/help.py` (`HelpTree`, `CommandHelp`, `HelpField`) so GDB terminal help and `ci/scripts/gen_docs.py` Markdown references stay single-sourced, then run `python3 ci/scripts/gen_docs.py`.
- [ ] Add `<rtos>` symbol/type isolation patterns and package-import checks in `tests/unit/core/test_boundary.py` so `<rtos>` identifiers never enter `core/`.
- [ ] Create `docs/dev/boundaries/<rtos>.md` with the `<rtos>` version/ISA scope, version-verification rules, allocator/object discovery limits, and backtrace matrix, and add a row linking it from [`docs/dev/boundary.md`](../../../docs/dev/boundary.md).
- [ ] Create `ci/fixture/<rtos>/README.md` with the required 4-section per-target template for every verified target:
  - `### RTOS config`
  - `### Build option`
  - `### QEMU boot`
  - `### Unwind testcase`
- [ ] Update top-level index tables with concise one-line rows and relative links only:
  - `README.md`, `README.zh-CN.md`, and `docs/user/{en,zh}/reference/support-matrix.md` (supported RTOS table, mirrored in both languages)
  - `AGENTS.md` (architecture file map and CI pipeline table)
  - [`docs/dev/architecture.md`](../../../docs/dev/architecture.md) (adapter module responsibility table)
  - [`docs/dev/testing.md`](../../../docs/dev/testing.md) (integration suite directory entry and fixture README link)
  - [`ci/README.md`](../../../ci/README.md) (matrix groups table and fixture README link)
- [ ] Add a user-visible `### Added` entry to `CHANGELOG.md` (<=3 lines; omit fixture, CI, and test-fix details).
- [ ] Run [gdr-prose-audit](../gdr-prose-audit/SKILL.md), `uv run vale <changed-files>`, `python3 ci/checks/docs_gate.py`, and `uv run pytest tests/unit --cov`.

## Verification commands

Run these gates after every documentation edit (`uv run vale` uses the `python`, `c`, `cpp`, and `typescript` tree-sitter grammars installed by `uv run vale sync` to enforce `GDR.CoTLeakage` / `GDR.CoTLeakageZH` on Markdown, Python comments/docstrings, and C/TypeScript comments; `docs_gate.py` runs `budgets`, `links`, `paths`, `changelog`, `generated`, and `adapters` checks):

```bash
uv run vale sync  # once per clone to install python, c, cpp, and typescript grammars
uv run vale <changed-files>
# Full-repo prose check: uv run pre-commit run vale --all-files
python3 ci/checks/docs_gate.py
uv run pre-commit run markdownlint --files <changed-markdown-files>
```
