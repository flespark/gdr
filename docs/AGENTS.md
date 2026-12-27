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
| `docs/dev/` global docs (`architecture.md`, `terminology.md`, `testing.md`) | Design readers, contributors | Architecture, core layering, decoupling rule, and sole per-file inventory ([`architecture.md`](dev/architecture.md)); canonical EN/zh-CN terms ([`terminology.md`](dev/terminology.md)); test/verification design ([`testing.md`](dev/testing.md)) |
| `docs/dev/` strictly horizontal module docs | Design readers, contributors | Strictly RTOS-agnostic core contracts: [`gdb-bridge.md`](dev/gdb-bridge.md), [`elf-parser.md`](dev/elf-parser.md), [`instruction-decoders.md`](dev/instruction-decoders.md), [`config-and-debug.md`](dev/config-and-debug.md) |
| `docs/dev/` vertically coupled module docs & per-RTOS subfolders | Design readers, contributors | RTOS-agnostic contracts plus demarcated RTOS-vertical sections: [`rtos-adapter.md`](dev/rtos-adapter.md) + `docs/dev/rtos-adapter/<rtos>.md`, [`runtime-output.md`](dev/runtime-output.md), [`backtrace.md`](dev/backtrace.md) + `docs/dev/backtrace/<rtos>.md` |
| `openspec/changes/` | Contributors, agents | Proposals, trade-offs, experiment logs, rejected alternatives (spillway) |
| `ci/README.md`, `ci/fixture/*/README.md`, `tests/fuzz/README.md`, `vscode/README.md` | Maintainers, users | CI pipelines, fixture/tier operational docs, extension usage |
| `CHANGELOG.md` | Users | User-visible behavior changes (`<=3` lines per bullet) |

## Mandatory constraints

1. **Placement and mode separation**: Keep one home per fact and never mix
   goal-oriented tutorials with lookup reference tables inside one section.
   Place cross-cutting architectural rules in [`docs/dev/architecture.md`](dev/architecture.md)
   and module-scoped contracts, design rules, and limits in the owning module
   reference under `docs/dev/` (`rtos-adapter.md`, `runtime-output.md`,
   `gdb-bridge.md`, `elf-parser.md`, `instruction-decoders.md`, `backtrace.md`,
   `config-and-debug.md`, with high-volume per-RTOS details in
   `docs/dev/rtos-adapter/<rtos>.md` and `docs/dev/backtrace/<rtos>.md`).
   `docs/dev/*.md` contains exclusively the three global docs and seven module
   docs, and `docs/dev/` subdirectories contain only `rtos-adapter/` and
   `backtrace/`.
2. **Granularity and isolation**:
   - Keep per-file module ownership exclusively in `docs/dev/architecture.md`.
   - Omit instruction sequences, raw opcodes, register-bit arithmetic, and
     step-by-step register/stack operation flows in all docs.
   - Keep the four strictly horizontal core module docs (`gdb-bridge.md`,
     `elf-parser.md`, `instruction-decoders.md`, `config-and-debug.md`) free of
     concrete RTOS names, CLI command prefixes, and kernel symbols (enforced by
     `ci/checks/docs_gate.py`). In vertically coupled module docs
     (`rtos-adapter.md`, `runtime-output.md`, `backtrace.md`), keep RTOS-agnostic
     contracts cleanly separated above the demarcated RTOS-vertical section.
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
  `docs/`, `README*.md`, or source comments; record cross-cutting architectural
  rules in [`docs/dev/architecture.md`](dev/architecture.md) and module-scoped
  contracts in the owning `docs/dev/<module>.md`.
