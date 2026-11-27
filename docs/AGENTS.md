# Documentation instructions

Authoritative placement, budget, classification, and audit rules for GDR
documentation. Load alongside root [`AGENTS.md`](../AGENTS.md); for `ci/` and
`ci/fixture/` docs also load [`ci/AGENTS.md`](../ci/AGENTS.md).

## Documentation map

Each repository document serves one audience. A fact belongs in exactly one
file and is linked via relative path from every other file, never rephrased.
When behavior changes, update the single owning file below:

| File | Audience | Owns | Must **not** carry | Granularity |
| --- | --- | --- | --- | --- |
| `README.md` / `README.zh-CN.md` | users | install, load, command index, output-decode notes | kernel internals, fixtures/CI, design rationale | each note <=2 lines, mirror both languages |
| `AGENTS.md` | contributors/agents | file map, setup/commands, CI pipeline index, code conventions, doc routing | per-module prose (`docs/architecture.md`), doc map (`docs/AGENTS.md`), lane internals (`ci/fixture/*/README.md`) | one line per file |
| `docs/AGENTS.md` | contributors/agents | documentation map, budget policy, classification, placement rules, audit pass | code style rules (`AGENTS.md`), CI build template (`ci/AGENTS.md`) | concise rules and tables |
| `ci/AGENTS.md` | contributors/agents | `ci/` doc ownership and 4-section per-target fixture template | hosted pipeline tables (`ci/README.md`), test-tier taxonomy (`docs/testing.md`) | <=60 lines |
| `docs/architecture.md` | design readers | layering, module contracts, runtime flows, core mechanisms, RTOS capability comparison | VSCode panel/DOM detail, trial-and-error history, fixture build details | module-table cells <=1–3 sentences |
| `docs/backtrace.md` | users & design readers | end-to-end backtrace flow, step fallback order, cross-stack checks, firmware build requirements | per-RTOS support matrices (`docs/boundary.md`), fixture builds (`ci/fixture/*/README.md`) | concise pipeline and option lists |
| `docs/decisions.md` | design readers | durable shipped architecture decisions and why they exist | runtime mechanisms (`docs/architecture.md`), limits (`docs/boundary.md`), in-flight proposals (`openspec/changes/`) | one decision per section, present-tense rules |
| `docs/testing.md` | contributors | test layering, `tests/` file organization, harnesses, QEMU profiles, suite coverage, unwind acceptance | hosted CI pipelines (`ci/README.md`), fixture build steps (`ci/fixture/*/README.md`) | link lane READMEs, never copy |
| `docs/boundary.md` | design readers | functional limits, supported RTOS versions and ISAs, per-adapter exclusions | development rules (`AGENTS.md`), CI/test history | sections and matrices by scope/adapter |
| `docs/gdb_python_reference.md` | developers | offline GDB Python API reference for bridge and stack work | project-specific claims | upstream reference, never hand-edit |
| `CHANGELOG.md` | users | user-visible behavior changes | fixture/CI/lane/variant internals, implementation narrative, test-fix logs | one line per change, <=3 lines each |
| `ci/README.md` | contributors | hosted CI pipelines (CNB/GitHub), integration CLI, shared cache, containers, checks/scripts/release tools, lane layering | RTOS build mechanics (`ci/fixture/*/README.md`) | command- and reference-oriented |
| `ci/fixture/<rtos>/README.md` | lane maintainers | measured build facts, toolchains, linker traps, board quirks, unwind testcases | adapter design, test-tier taxonomy | 4-section per-target template (`ci/AGENTS.md`) |
| `ci/fixture/bare/eh-frame/README.md` | lane maintainers | isolated RV64 `.eh_frame` build, expression rules, deterministic checkpoints | unwinder architecture (`docs/architecture.md`) | measured assembly and linker facts |
| `vscode/README.md` | extension users & maintainers | build/test/vendor commands, supported adapters, known limits | GDR internals, JSON envelope design (`docs/architecture.md`) | short sections, no per-file prose |

## Tutorial vs reference classification

Classify each document or section before drafting; never blend both modes inside
one section:

- **Tutorial / guide** (quick-start flows in [`README.md`](../README.md) and
  end-user guides): goal-oriented sequence that moves a reader from setup to a
  working result. Omit exhaustive option matrices and link to the reference
  document.
- **Reference** ([`architecture.md`](architecture.md),
  [`backtrace.md`](backtrace.md), [`boundary.md`](boundary.md),
  [`testing.md`](testing.md), [`ci/README.md`](../ci/README.md), and generated
  command references): fact-oriented lookup keyed by module, command, or matrix.
  State exact actors, preconditions, options, and failure modes without
  walkthrough narration.

## Placement principles and spillway

- **Audience separation**: Keep user-facing documentation (install, load, CLI
  commands, and output notes in [`README.md`](../README.md),
  [`README.zh-CN.md`](../README.zh-CN.md), and any user-guide subtree) separate
  from contributor and design documentation (`docs/architecture.md`,
  `docs/backtrace.md`, `docs/boundary.md`, `docs/decisions.md`,
  `docs/testing.md`). Mirror user-facing updates across `EN` and `zh-CN`.
- **Generated and upstream references**: Author structured command and
  pretty-printer metadata once in `<rtos>/commands.py` and render Markdown via
  [`core/help.py`](../core/help.py) (`render_markdown()`). Never hand-edit
  generated reference files or upstream references such as
  `docs/gdb_python_reference.md`.
- **Spillway (`openspec/changes/`)**: Exploratory research, design proposals,
  experiment logs, and rejected alternatives live in `openspec/changes/<name>/`
  and archive through `/opsx:archive`. Never leak draft reasoning, session
  context, or rejected alternatives into `docs/`, `README*.md`, or source
  comments. Promote only durable shipped architectural rules to
  [`decisions.md`](decisions.md).

## Budget guardrails

`docs/budgets.json` sets single-metric `max_words` ceilings on standing hub
documents (`AGENTS.md`, `docs/AGENTS.md`, `ci/AGENTS.md`,
`docs/architecture.md`, `docs/testing.md`, `docs/boundary.md`, `ci/README.md`)
and is enforced by `python3 ci/checks/docs_gate.py`. Append-by-design records
(`docs/decisions.md`), specialized references (`docs/backtrace.md`), and
user-facing READMEs (`README*.md`, `vscode/README.md`) remain unbudgeted and are
governed by review. Ceilings guard against append-bloat; treat them as
guardrails, not tight reduction targets. When a budgeted hub exceeds its
ceiling, resolve it in strict order:

1. **Relocate child detail first**: Move module-level, target-level, or
   lane-level details to the owning child document (for example
   `ci/fixture/<rtos>/README.md` or a dedicated subsystem doc) and replace them
   with a one-sentence summary plus a relative link.
2. **Condense prose second**: Cut filler adjectives, redundant phrasing, and
   restatements while preserving every technical proposition — actor, action,
   condition/timing, `must`/`may`/`never` modality, and failure consequence.
   Never drop a contract to meet a ceiling.
3. **Raise the ceiling last**: Increase a `max_words` entry in
   `docs/budgets.json` only when genuinely new architectural or operational
   scope requires it, and state the justification in the PR or commit message.

## Mandatory audit pass

Separate drafting from auditing. After editing docs, docstrings, or source
comments, execute this audit sequence:

1. **Placement**: Use the `gdr-doc` skill when placing new docs, adding an RTOS
   adapter, or adding a verification tier.
2. **Prose audit**: Run the `gdr-prose-audit` skill on every modified file to
   enforce HEAD-only verifiability (no change narration outside `CHANGELOG.md`,
   no reviewer justifications, no control-flow restatements), preserve complete
   propositions, replace vague metaphors with concrete GDR nouns, and keep
   `CHANGELOG.md` strictly user-facing. For new core documents or substantial
   rewrites, run a fresh-context single-language audit via `gdr-prose-audit`
   (minimal project context, target file, and `git diff`; zero authoring session
   history) to catch expression compression and implicit references, applying
   minimal targeted patches without re-churning reviewed prose. Routine small
   edits remain single-pass.
3. **Deterministic gates**: Run both local gates (also enforced in pre-commit
   and CI `validate`) and resolve every error:
   - `uv run vale <files>` (or `uv run pre-commit run vale --all-files` for
     full-repo checks; pass explicit files rather than `.` so Vale never walks
     `.venv/`, `node_modules/`, or `ci/.cache/`): checks Markdown and source
     comments against `.vale/styles/GDR/` (skips `docs/gdb_python_reference.md`,
     upstream patches, and vendored output; exempts `CHANGELOG.md` and
     `openspec/changes/` from history-narration errors).
   - `python3 ci/checks/docs_gate.py`: checks `docs/budgets.json` `max_words`
     ceilings, relative Markdown links and `#anchor` headings, HEAD repo-path
     references, and `CHANGELOG.md` scope.
