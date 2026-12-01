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
| `README.md` / `README.zh-CN.md` | users | landing summary, RTOS overview, quick start, links to user docs, VS Code extension, and contributor docs | detailed guides, kernel internals, fixtures/CI, design rationale | <=110 lines |
| `docs/user/{en,zh}/` | users | Zensical guides and support matrix | contributor architecture, CI/fixture builds, hand-copied command tables | 1:1 page paths across locales |
| `docs/user/{en,zh}/reference/generated/` | users | generated CLI command, flag, convenience function, and pretty-printer references | hand edits | one page per command tree |
| `zensical.toml` / `zensical.zh.toml` | docs maintainers | bilingual Zensical build config, theme, language switcher, and `nav` tree | prose content | mirror EN and zh-CN `nav` entries 1:1 |
| `AGENTS.md` | contributors/agents | file map, setup/commands, CI pipeline index, code conventions, doc routing | per-module prose (`docs/dev/architecture.md`), doc map (`docs/AGENTS.md`), lane internals (`ci/fixture/*/README.md`) | one line per file |
| `docs/AGENTS.md` | contributors/agents | documentation map, budget policy, classification, placement rules, audit pass | code style rules (`AGENTS.md`), CI build template (`ci/AGENTS.md`) | concise rules and tables |
| `ci/AGENTS.md` | contributors/agents | `ci/` doc ownership and 4-section per-target fixture template | hosted pipeline tables (`ci/README.md`), test-tier taxonomy (`docs/dev/testing.md`) | <=60 lines |
| `docs/dev/architecture.md` | design readers | layering, module contracts, runtime flows, core mechanisms, RTOS capability comparison | VS Code panel/DOM detail, trial-and-error history, fixture build details | module-table cells <=1–3 sentences |
| [`docs/dev/terminology.md`](dev/terminology.md) | contributors | canonical English and Simplified Chinese terms and their meanings | command or implementation details | one row per concept |
| `docs/dev/backtrace.md` | design readers | end-to-end backtrace flow, step fallback order, cross-stack checks, firmware build requirements | per-RTOS support matrices (`docs/dev/boundaries/<rtos>.md`), fixture builds (`ci/fixture/*/README.md`) | concise pipeline and option lists |
| `docs/dev/decisions.md` | design readers | durable shipped architecture decisions and why they exist | runtime mechanisms (`docs/dev/architecture.md`), limits (`docs/dev/boundary.md`, `docs/dev/boundaries/<rtos>.md`), in-flight proposals (`openspec/changes/`) | one decision per section, present-tense rules |
| `docs/dev/testing.md` | contributors | test layering, `tests/` file organization, harnesses, QEMU profiles, suite coverage, unwind acceptance | hosted CI pipelines (`ci/README.md`), fixture build steps (`ci/fixture/*/README.md`) | link lane READMEs, never copy |
| `docs/dev/boundary.md` | design readers | cross-RTOS functional limits, backtrace exclusions, and per-RTOS boundary index | per-RTOS version/ISA matrices (`docs/dev/boundaries/<rtos>.md`), development rules (`AGENTS.md`), CI/test history | general sections plus one-line RTOS index table |
| `docs/dev/boundaries/<rtos>.md` | design readers | per-RTOS version/ISA scope, version-verification rules, allocator/discovery limits, and backtrace matrix | cross-RTOS rules (`docs/dev/boundary.md`), fixture build steps (`ci/fixture/<rtos>/README.md`) | sections and matrices by adapter |
| `docs/dev/gdb_python_reference.md` | developers | offline GDB Python API reference for bridge and stack work | project-specific claims | upstream reference, never hand-edit |
| `CHANGELOG.md` | users | user-visible behavior changes | fixture/CI/lane/variant internals, implementation narrative, test-fix logs | one line per change, <=3 lines each |
| `ci/README.md` | contributors | hosted CI pipelines (CNB/GitHub), integration CLI, shared cache, containers, checks/scripts/release tools, lane layering | RTOS build mechanics (`ci/fixture/*/README.md`) | command- and reference-oriented |
| `ci/fixture/<rtos>/README.md` | lane maintainers | measured build facts, toolchains, linker traps, board quirks, unwind testcases | adapter design, test-tier taxonomy | 4-section per-target template (`ci/AGENTS.md`) |
| `ci/fixture/bare/eh-frame/README.md` | lane maintainers | isolated RV64 `.eh_frame` build, expression rules, deterministic checkpoints | unwinder architecture (`docs/dev/architecture.md`) | measured assembly and linker facts |
| `vscode/README.md` | extension users & maintainers | build/test/vendor commands, supported adapters, known limits | GDR internals, JSON schema (`docs/dev/architecture.md`) | short sections, no per-file prose |

## Tutorial vs reference classification

Classify each document or section before drafting; never blend both modes inside
one section:

- **Tutorial / guide** (quick-start flows in [`README.md`](../README.md),
  `docs/user/{en,zh}/getting-started.md`, and `docs/user/{en,zh}/guides/*.md`):
  goal-oriented sequence that moves a reader from setup to a working result.
  Omit exhaustive option matrices and link to the reference document.
- **Reference** ([`dev/architecture.md`](dev/architecture.md),
  [`dev/backtrace.md`](dev/backtrace.md), [`dev/boundary.md`](dev/boundary.md),
  `docs/dev/boundaries/<rtos>.md`, [`dev/testing.md`](dev/testing.md),
  [`ci/README.md`](../ci/README.md),
  `docs/user/{en,zh}/reference/support-matrix.md`, and generated command
  references under `docs/user/{en,zh}/reference/generated/`): fact-oriented
  lookup keyed by module, command, or matrix. State exact actors, preconditions,
  options, and failure modes without walkthrough narration.

## Placement principles and spillway

- Keep contributor references in `docs/dev/`. Link to them from the user site
  via GitHub URLs so links resolve after the Zensical build.
- Keep the root READMEs and authored pages in `docs/user/{en,zh}/` in sync in
  the same change. Match instructions, examples, limits, and Zensical navigation
  entries across locales. Review verifies meaning and terminology. CI builds
  both sites. The adapter completeness check verifies required support-matrix
  entries and generated reference navigation.
- Edit the shared `HelpTree` metadata in `gdr.py` and `<rtos>/commands.py` and
  run `python3 ci/scripts/gen_docs.py`. Both command references use the same
  English body. The Chinese site adds a Chinese notice. The documentation gate
  verifies both outputs against `docs/generated.json`. Upstream references such
  as `docs/dev/gdb_python_reference.md` are read-only.
- Use the canonical terms from the [terminology reference](dev/terminology.md).
  Vale rejects registered aliases in Markdown prose, source comments, and
  docstrings. The Simplified Chinese rule applies to the authored Chinese README
  and user pages. Controlled prose warnings require choosing the exact concept
  in context. [Vale scope and exclusions](../.vale.ini)
- **User-visible behavior gate**: `python3 ci/scripts/gen_docs.py --check`
  verifies `HelpTree` text freshness only. Whenever a change alters
  user-visible CLI parsing, flags, error messages, workflows, or capabilities,
  explicitly evaluate and update [`CHANGELOG.md`](../CHANGELOG.md)
  (`## [Unreleased]`) and both `docs/user/en/` and `docs/user/zh/` (plus
  [`dev/testing.md`](dev/testing.md) when test layout changes).
- **Spillway (`openspec/changes/`)**: Before implementing a new `core/` module,
  a cross-adapter CLI/API/protocol/unwind refactor, a new RTOS adapter, or any
  multi-option architectural choice, create a concise `openspec/changes/<name>/`
  (`proposal.md`, `design.md` capturing trade-offs and rejected alternatives,
  `specs/<cap>/spec.md` with testable `WHEN`/`THEN` behavioral scenarios, and
  `tasks.md`) and validate it with
  `openspec validate <name> --strict --no-interactive` before writing production
  code (archive through `/opsx:archive`). Localized single-file bugfixes and
  narrow edits skip OpenSpec. Never leak draft reasoning, session context, or
  rejected alternatives into `docs/`, `README*.md`, or source comments; promote
  only durable shipped architectural rules to
  [`dev/decisions.md`](dev/decisions.md).

## Budget guardrails

`docs/budgets.json` sets single-metric `max_words` ceilings on standing hub
documents (`AGENTS.md`, `docs/AGENTS.md`, `ci/AGENTS.md`,
`docs/dev/architecture.md`, `docs/dev/testing.md`, `docs/dev/boundary.md`,
`ci/README.md`) and is enforced by `python3 ci/checks/docs_gate.py`.
Append-by-design records (`docs/dev/decisions.md`), specialized references
(`docs/dev/backtrace.md`, `docs/dev/boundaries/<rtos>.md`), user-site pages
(`docs/user/{en,zh}/`), and user-facing READMEs (`README*.md`, `vscode/README.md`)
remain unbudgeted and are governed by review. Ceilings guard against
append-bloat; treat them as guardrails, not tight reduction targets. When a
budgeted hub exceeds its ceiling, resolve it in strict order:

1. **Relocate child detail first**: Move module-level, target-level, or
   lane-level details to the owning child document (for example
   `ci/fixture/<rtos>/README.md`, `docs/dev/boundaries/<rtos>.md`, or a
   dedicated subsystem doc) and replace them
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
   - `uv run vale <files>` (after `uv run vale sync` downloads Vale's `python`,
     `c`, `cpp`, and `typescript` tree-sitter grammars; or
     `uv run pre-commit run vale --all-files` for full-repo checks; pass
     explicit files rather than `.` so Vale never walks `.venv/`,
     `node_modules/`, or `ci/.cache/`): checks Markdown, C/TypeScript comments,
     and Python comments/docstrings against `.vale/styles/GDR/` (skips
     `docs/dev/gdb_python_reference.md`, `site/`, upstream patches, and vendored
     output; exempts `CHANGELOG.md` and `openspec/changes/` from
     history-narration errors).
   - `python3 ci/checks/docs_gate.py`: checks `docs/budgets.json` `max_words`
     ceilings, relative Markdown links and `#anchor` headings, HEAD repo-path
     references, `CHANGELOG.md` scope, `docs/generated.json` freshness, and
     adapter completeness.
4. **Structural and behavioral audit**: For non-trivial code, test, or layout
   changes, run `gdr-arch-audit` to verify end-to-end behavioral contracts
   (asserting exact expected output rather than non-crash execution) alongside
   cross-axis structural symmetry.
