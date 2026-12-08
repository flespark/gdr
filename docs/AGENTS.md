# Documentation instructions

Scoped rules for editing repository documentation. Load alongside root
[`AGENTS.md`](../AGENTS.md) (and [`ci/AGENTS.md`](../ci/AGENTS.md) for `ci/`
and `ci/fixture/` docs).

## Document tiers

Each fact belongs in one owning tier and is linked via relative path everywhere
else:

| Tier | Audience | Owns |
| --- | --- | --- |
| `README*.md`, `docs/user/{en,zh}/`, `zensical*.toml` | Users | Landing summary, bilingual guides, support matrix, generated CLI references |
| `docs/dev/` (`architecture`, `backtrace`, `boundary`, `boundaries/<rtos>`, `testing`, `terminology`) | Design readers, contributors | Architecture and sole per-file inventory (`architecture.md`), RTOS-agnostic backtrace design/limits (`backtrace.md`), per-RTOS boundaries, test/verification design (`testing.md`), canonical terms |
| `docs/dev/decisions.md` | Design readers | Cross-cutting RTOS-agnostic key design points (one paragraph, `<= 50` words per entry) |
| `openspec/changes/` | Contributors, agents | Proposals, trade-offs, experiment logs, rejected alternatives (spillway) |
| `ci/README.md`, `ci/<tier>/README.md`, `ci/fixture/*/README.md`, `vscode/README.md` | Maintainers, users | CI pipelines, fixture/tier operational docs, extension usage |
| `CHANGELOG.md` | Users | User-visible behavior changes (`<=3` lines per bullet) |

## Mandatory constraints

1. **Placement and mode separation**: Keep one home per fact and never mix
   goal-oriented tutorials with lookup reference tables inside one section.
   Place domain-specific design rationale as design explanations in its owning
   topic document (`docs/dev/testing.md` for testing and verification design;
   `docs/dev/backtrace.md` for backtrace design). Keep `docs/dev/decisions.md`
   strictly to cross-cutting, RTOS-agnostic key design points that fit in one
   paragraph (`<= 50` words per entry), linking to the owning topic document for
   deeper design details.
2. **Granularity and isolation**:
   - Keep per-file module ownership exclusively in `docs/dev/architecture.md`.
   - Omit instruction sequences, raw opcodes, register-bit arithmetic, and
     step-by-step register/stack operation flows in all docs.
   - Keep non-RTOS docs (`decisions.md`, `boundary.md` above its index table,
     `backtrace.md`) strictly RTOS-agnostic.
3. **Generated outputs and user-visible behavior**:
   - Never hand-edit `docs/user/{en,zh}/reference/generated/*.md` (regenerate
     with `python3 ci/scripts/gen_docs.py`) or `vscode/resources/gdr/`.
   - On any user-visible CLI, flag, diagnostic, workflow, or limit change,
     evaluate and update `CHANGELOG.md` (`## [Unreleased]`) and both
     `docs/user/en/` and `docs/user/zh/`.
4. **Budget guardrails**: Standing hub `max_words` ceilings live in
   [`docs/budgets.json`](budgets.json); resolve overflows strictly in order:
   relocate child detail first, condense filler without dropping technical
   propositions second, and raise a ceiling only for genuinely new scope.

## Bilingual, terminology, and spillway rules

- **User-site links to contributor docs**: Keep contributor references in
  `docs/dev/` and link to them from `docs/user/` via GitHub URLs so links
  resolve after Zensical builds.
- **Bilingual 1:1 sync**: Update `README.md`/`README.zh-CN.md`, authored
  `docs/user/{en,zh}/` pages, and `zensical.toml`/`zensical.zh.toml` navigation
  together in the same change so instructions, examples, limits, and nav
  entries mirror across locales.
- **Canonical terminology and HEAD-only prose**: Use exact terms from
  [`docs/dev/terminology.md`](dev/terminology.md) and describe current `HEAD`
  state only (no change narration outside `CHANGELOG.md` and
  `openspec/changes/`). Vale rejects registered aliases in Markdown prose,
  source comments, and docstrings, and enforces Simplified Chinese terminology
  on `README.zh-CN.md` and authored `docs/user/zh/` pages (scope in
  [`.vale.ini`](../.vale.ini)).
- **OpenSpec spillway (`openspec/changes/`)**: Before implementing a new
  `src/core/` module, cross-adapter CLI/API/protocol/unwind refactor, new RTOS
  adapter, or multi-option architectural choice, author and validate
  `openspec/changes/<name>/` (`openspec validate <name> --strict --no-interactive`;
  archive via `/opsx:archive`). Localized single-file bugfixes skip OpenSpec.
  Never leak draft reasoning, session context, or rejected alternatives into
  `docs/`, `README*.md`, or source comments; promote only durable shipped
  architectural rules to [`docs/dev/decisions.md`](dev/decisions.md).
