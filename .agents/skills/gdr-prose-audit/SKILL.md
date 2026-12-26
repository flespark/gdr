---
name: gdr-prose-audit
description: Independent post-draft prose audit for new core docs, substantial prose rewrites, or multi-file documentation/comment changes — applies the HEAD-vantage One Test, catches prompt-echo compatibility phrasing and non-Vale comment/docstring defects, preserves complete technical propositions, and verifies CHANGELOG scope. Routine small edits use vale and docs_gate.py directly.
---

# GDR Prose Audit

Run this skill as a **separate audit pass** after drafting new core docs, substantial rewrites, or multi-file doc/comment changes. For new core docs or major rewrites, run in an isolated fresh-context single-language subagent (minimal project context, target file, and `git diff` — zero authoring history) to detect over-compression and implicit session references; patch only concrete defects without re-churning compliant prose.

## Step 1: Run deterministic gates and non-Vale probes

Run `uv run vale <modified-files>` (after `uv run vale sync`), `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <modified-md-files>`.

Because `.vale.ini` disables `GDR.ControlledProse` on source files and does not catch bare inline comments or prompt-echo compatibility phrasing, run these two `rg` probes on modified non-exempt files (`FILES`, excluding `CHANGELOG.md`, `openspec/changes/**`, and `vscode/resources/gdr/**`):

```bash
# 1. Imprecise abstract nouns in Python docstrings/comments (replace with exact GDR nouns)
rg -n -i '\b(seams?|shapes?|surfaces?|vocabulary|provenance|envelop(?:es?|ed|ing)|verbs?)\b' $FILES

# 2. Bare non-tag inline comments in modified .py files (keep only NOTE/TODO/FIXME/directives/---/#!)
PY_FILES=$(printf '%s\n' $FILES | rg '\.py$' || true)
[ -n "$PY_FILES" ] && rg -n -H '(^|\s)#\s*\S' $PY_FILES \
  | rg -v '#\s*(NOTE:|TODO:|FIXME:|noqa\b|type:|pyright:|---|!)'
```

## Step 2: Apply the HEAD-vantage One Test

For every new or edited paragraph, docstring, or comment, ask:

> **Can a reader with only the current `HEAD` repository — without this conversation, PR thread, or prompt — resolve every reference and verify every claim?**

Classify failures into seven buckets:

1. **Prompt-echo and diff-relative baseline phrasing**: statements comparing implicitly to an unstated prior revision (`existing table`, `remains unchanged`, `stays fixed`, `keeps the existing ...`, `既有表格`, `保持不变`, `仍按原有方式`). Rewrite as a direct present-tense `HEAD` invariant (`appends the verdict summary after the findings table`; `gdr api check emits {findings, counts} under GDR_API_SCHEMA_VERSION`).
2. **Change narration**: historical contrast outside `CHANGELOG.md` or `openspec/changes/`. Rewrite regression guards as present-tense counterfactuals (`Without X, Y happens`).
3. **Dead citations and plan labels**: uncommitted section refs, decision ordinals, or roadmap phase labels. Cite a committed file path or state the surviving contract directly.
4. **Reviewer-addressed justifications**: defensive claims aimed at a reviewer (`safe because ...`, `# NOTE:` arguing against a style rule). Keep only the exact precondition or delete when code expresses it directly.
5. **Derivation transcripts and bare inline comments**: step-by-step control-flow walkthroughs or code-restating `#` comments. Delete them; keep `# NOTE:` only for non-obvious GDB API traps, kernel ABI invariants, or ordering rules.
6. **Hedges and planning residue**: unverified confidence qualifiers or temporary markers. Replace with exact measured bounds or a tracked `# TODO:`.
7. **Misplaced rationale**: exploratory comparisons, rejected alternatives, or experiment logs. Move to `openspec/changes/<change>/` (keep durable cross-cutting rules in `docs/dev/architecture.md` and module contracts in `docs/dev/<module>.md`).

**Not leakage**: keep instrumental phrasing (`key used to index`), runtime state transitions (`outgoing task saves registers before the incoming task resumes`), counterfactual-present regression guards (`Without X, Y happens`), measured bounds, external standard citations (`DWARF §6.4`), and contract `# NOTE:` blocks.

## Step 3: Preserve complete propositions and exact nouns

Before rewriting any flagged passage, enumerate its four clauses and preserve all four:

1. **Actor and action** (explicit executing component).
2. **Condition and timing** (exact trigger state, pre-init vs post-init, or ordering).
3. **Modality** (`must`, `may`, `never`, `refuses`).
4. **Failure mode and consequence** (exact stop reason, exception, or hazard).

Replace vague architectural metaphors with concrete GDR nouns (`RtosAdapter`, `ELF section`, `DWARF CFI`, `EHABI`, `QemuProfile`, `JSON schema fields`, `CLI arguments`, `StackSegment`, `StructLayout`), keep canonical terms from [`docs/dev/terminology.md`](../../../docs/dev/terminology.md), and reserve bold spans for behavior-changing clauses or primary comparison keys (avoid `>=3` decorative bold spans on one line).

## Step 4: Verify `CHANGELOG.md` scope and re-gate

If `CHANGELOG.md` changed, keep only user-visible behavior bullets (`<=3` lines each: commands, flags, convenience functions, pretty-printers, JSON schema fields/versions, supported RTOS/ISA scope, user-facing fixes); strip CI, fixture, linter, internal-refactor, and same-cycle test-fix noise. Re-run `uv run vale <modified-files>`, `python3 ci/checks/docs_gate.py`, and `uv run pre-commit run markdownlint --files <modified-md-files>`.
