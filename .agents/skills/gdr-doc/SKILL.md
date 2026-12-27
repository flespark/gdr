---
name: gdr-doc
description: Restructure GDR documentation, handle docs/budgets.json overflows, or follow checklists for adding a verification tier or an RTOS adapter. Routine single-doc edits follow docs/AGENTS.md directly.
---

# GDR Documentation Placement

Place every fact in the single repository file that owns it, and link there from everywhere else. Tier ownership, granularity/isolation rules, generated-file rules, and bilingual sync live in [`docs/AGENTS.md`](../../../docs/AGENTS.md) (and [`ci/AGENTS.md`](../../../ci/AGENTS.md) for `ci/` and `ci/fixture/`); load those first and use this skill for structural changes, budget overflows, or onboarding checklists.

## Authoring order

1. **Locate** the target document in GDR's tier tree (`docs/AGENTS.md`) and identify its direct children.
2. **Set permitted detail**: full specification for the document's own subject, a one-sentence summary for direct children, and relative links for descendant detail.
3. **Classify** intended reader use as **tutorial** (ordered steps to a goal; prerequisites declared up front) or **reference** (lookup table, matrix, schema, or contract). Split mixed docs when both parts are substantial; otherwise label a small quick-start block explicitly.
4. **Relocate descendant detail** (`ci/fixture/<rtos>/README.md`, `tests/fuzz/README.md`, `docs/dev/rtos-adapter/<rtos>.md`, `docs/dev/backtrace/<rtos>.md`, or `openspec/changes/<change>/`) before adding new prose.
5. **Link** each owning document with a `HEAD`-valid relative path (or GitHub URL from `docs/user/` to `docs/dev/`).
6. **Gate**: run `uv run vale <changed-files>`, `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <changed-md-files>`. For new core docs or substantial rewrites, run [gdr-prose-audit](../gdr-prose-audit/SKILL.md) in fresh-context single-language mode.

## Budget-overflow sequence

[`docs/budgets.json`](../../../docs/budgets.json) caps standing hub docs only (`AGENTS.md`, `docs/AGENTS.md`, `ci/AGENTS.md`, `docs/dev/architecture.md`, `docs/dev/testing.md`, `ci/README.md`). Treat ceilings as guardrails against duplication, not reduction targets. On overflow, act strictly in order:

1. **Relocate first**: move child-owned detail to its owning doc and leave a one-line relative link.
2. **Condense second**: cut filler and repetition without dropping actors, conditions, timing, modal boundaries, or failure consequences (run [gdr-prose-audit](../gdr-prose-audit/SKILL.md)).
3. **Raise ceiling last**: increase `max_words` in `docs/budgets.json` only after steps 1–2 when genuinely new scope enters the hub, and note the justification in the change summary.

## Checklist: adding a verification tier or test quadrant

- [ ] Put proposals, trade-offs, experiments, and rejected approaches in `openspec/changes/<change>/` (archive via `/opsx:archive` after shipping).
- [ ] Create the operational README in the owning tree (`tests/<tier>/README.md` for runtime-coupled tiers such as `tests/fuzz/`, or `ci/fixture/<scope>/README.md` for fixture builders) covering setup, commands, corpus/fixture layout, triage, and standalone reproduction.
- [ ] Add a `<=20`-line tier entry in [`docs/dev/testing.md`](../../../docs/dev/testing.md) stating scope, entry command, and relative link to its operational README without copying build/board recipes.
- [ ] Record newly verified compiler, optimization, target, or runtime exclusions in [`docs/dev/backtrace.md`](../../../docs/dev/backtrace.md#cross-rtos-backtrace-boundaries-and-exclusions), `docs/dev/backtrace/<rtos>.md`, or `docs/dev/rtos-adapter/<rtos>.md`.
- [ ] Register any new CI job or CLI command in [`ci/README.md`](../../../ci/README.md) (and the CI pipeline table in `AGENTS.md` for new pipelines).
- [ ] Record durable cross-cutting rules in [`docs/dev/architecture.md`](../../../docs/dev/architecture.md) or module-scoped contracts in the owning `docs/dev/<module>.md`.
- [ ] Run `uv run vale <changed-files>`, `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <changed-md-files>`.

## Checklist: adding an RTOS adapter

- [ ] Open `openspec/changes/add-<rtos>/` for proposal, kernel ABI investigation, rejected layouts, and bring-up logs; archive via `/opsx:archive` after shipping.
- [ ] Implement `src/<rtos>/commands.py::build_help_tree()` via `src/core/help.py` (`HelpTree`, `CommandHelp`, `HelpField`) and run `python3 ci/scripts/gen_docs.py`.
- [ ] Add `<rtos>` symbol/type isolation patterns and package-import checks in `tests/unit/core/test_boundary.py` and `ci/checks/docs_gate.py`.
- [ ] Create `docs/dev/rtos-adapter/<rtos>.md` linked from [`docs/dev/rtos-adapter.md`](../../../docs/dev/rtos-adapter.md) and `docs/dev/backtrace/<rtos>.md` linked from [`docs/dev/backtrace.md`](../../../docs/dev/backtrace.md).
- [ ] Create `ci/fixture/<rtos>/README.md` with the 4-section per-target template (`### RTOS config`, `### Build option`, `### QEMU boot`, `### Unwind testcase`).
- [ ] Add one-line rows with relative links in `README.md`, `README.zh-CN.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `AGENTS.md`, [`docs/dev/architecture.md`](../../../docs/dev/architecture.md), [`docs/dev/testing.md`](../../../docs/dev/testing.md), and [`ci/README.md`](../../../ci/README.md).
- [ ] Add a user-visible `### Added` bullet (`<=3` lines) to `CHANGELOG.md`.
- [ ] Run [gdr-prose-audit](../gdr-prose-audit/SKILL.md), `uv run vale <changed-files>`, `python3 ci/checks/docs_gate.py`, and `uv run pytest tests/unit --cov`.
