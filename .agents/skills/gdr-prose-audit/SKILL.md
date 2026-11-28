---
name: gdr-prose-audit
description: Run as an independent post-draft audit pass over modified GDR docs, code comments, docstrings, and CHANGELOG.md — executes Vale and ripgrep probes, applies the HEAD-vantage One Test for CoT leakage, preserves complete technical propositions, enforces exact GDR nouns, and checks CHANGELOG scope.
---

# GDR Prose Audit

Run this skill as a **separate audit pass** after drafting or editing code comments, Python docstrings, Markdown docs, or `CHANGELOG.md`. Drafting carries reasoning momentum from the authoring session; auditing inspects the resulting diff from the vantage of a reader who has only `HEAD`.

## Fresh-context audit mode

For new core documents or substantial rewrites, run this workflow in an isolated fresh-context single-language pass (for example, a clean-context subagent given only minimal project context, the target file, and `git diff` — zero authoring conversation history); routine small edits remain single-pass.

- **Cold-reader completeness check**: alongside the HEAD-vantage One Test (Step 2) and proposition enumeration (Step 3), verify that no precondition, timing/ordering rule, modality, or failure consequence was dropped through LLM over-compression, and that no implicit session reference survives.
- **Minimal-patch discipline**: patch only concrete defects (missing propositions, leaked session vantage, vague nouns, or broken contracts). Never rewrite already-compliant sentences and never run round-trip translation across languages.

## Workflow

### Step 1: Run automated probes

1. Ensure Vale's `python`, `c`, `cpp`, and `typescript` tree-sitter grammars are installed (`uv run vale sync`), then run `vale` on every modified Markdown and source file:

   ```bash
   uv run vale <modified-files>
   ```

   `vale` enforces `GDR.CoTLeakage` (English errors) and `GDR.CoTLeakageZH` (Chinese errors) on Markdown, Python comments and docstrings, and C/TypeScript comments, plus `GDR.ControlledProse` (vague-metaphor warnings) on Markdown. Because `.vale.ini` sets `GDR.ControlledProse = NO` on source files, use the ripgrep probes below to audit Python docstrings for vague metaphors and `.py` files for bare explanatory inline comments.

2. Run the `rg` probes in [references/recall-batteries.md](references/recall-batteries.md) against modified files to catch patterns outside static rule tokens (plan-phase labels, derivation transcripts, hedges, vague metaphors in Python docstrings, bare non-tag inline comments in `.py` files, over-bolding, and `CHANGELOG.md` noise).
3. Run the structural documentation gate:

   ```bash
   python3 ci/checks/docs_gate.py
   ```

   `docs_gate.py` enforces budgets, links, HEAD paths, `CHANGELOG.md` scope, generated docs, and adapter completeness checks.

### Step 2: Apply the One Test for CoT Leakage

For every flagged passage and every newly added comment or paragraph, ask:

> **Can a reader with only the current `HEAD` repository — no access to this conversation, PR review comments, issue threads, or uncommitted drafts — resolve every reference and verify every claim?**

Classify failures into six buckets:

- **Dead citations and plan labels**: uncommitted section references, decision ordinals, or roadmap stage labels that resolve nowhere at `HEAD`. Cite a committed owner by path or delete the label and state the surviving fact directly.
- **Change narration**: historical contrast outside `CHANGELOG.md` or `openspec/changes/`. Rewrite regression guards as present-tense counterfactual contracts (`Without X, Y happens`).
- **Reviewer-addressed justification**: defensive claims aimed at a PR reviewer rather than a maintainer reading `HEAD`. Replace with the exact precondition or invariant, or delete when the code states it directly.
- **Derivation transcript**: step-by-step control-flow restatement or test-run narration. Keep only the resulting contract or invariant.
- **Hedges and planning residue**: unverified confidence qualifiers or temporary-work markers. Replace with the exact verified bound or a tracked `# TODO:` comment.
- **Misplaced rationale**: exploratory comparisons, rejected alternatives, or experiment logs embedded in comments or durable docs. Relocate them to `openspec/changes/<change>/` (or `docs/dev/decisions.md` for shipped architectural decisions).

**What is not leakage**: keep instrumental phrasing (`"key used to sign"`), runtime state transitions (`"the old task saves context before the new task resumes"`), counterfactual-present regression guards (`"Without X, Y happens"`), measured bounds, external standard citations (`DWARF §6.4`), and `# NOTE:` contract comments.

### Step 3: Enumerate complete propositions before rewriting

Before editing any flagged sentence or comment, list every factual clause it carries:

1. **Actor and action**: which component performs which operation (`GDR reads`, `GDB raises`, `RtosAdapter decodes`).
2. **Condition and timing**: exact trigger state, pre-init vs post-init timing, or ordering rule.
3. **Modality**: exact obligation or prohibition (`must`, `may`, `never`, `refuses`).
4. **Failure mode and consequence**: exact stop reason, exception, or hazard if the rule is violated.

Never drop a factual clause to shorten a paragraph or satisfy a word budget.

### Step 4: Rewrite at HEAD vantage

Rewrite each passage so every enumerated proposition survives in current-state technical prose:

- **Name exact GDR subjects**: treat `GDR.ControlledProse` flags as terms to check before use, not blind bans. Replace vague architectural metaphors with concrete nouns (`RtosAdapter`, `ELF section`, `DWARF CFI`, `EHABI`, `QemuProfile`, `JSON envelope fields`, `CLI arguments`, `StackSegment`, `StructLayout`); keep a term when it names the exact technical subject or path (such as `docs/dev/boundary.md`).
- **Keep terminology fixed**: use one term per concept across the repository and give every sentence an explicit executing actor.
- **Apply controlled emphasis**: bold only a clause that changes runtime behavior or a primary comparison key. Remove decorative bolding on routine lead-ins or full sentences.
- **Audit Python docstrings explicitly**: `uv run vale` (with the `python` tree-sitter grammar installed via `uv run vale sync`) enforces `GDR.CoTLeakage` / `GDR.CoTLeakageZH` on Python docstrings; also check every modified Python docstring manually for vague metaphors (`surface`, `seam`, `shape`, `vocabulary`, `provenance`, because `GDR.ControlledProse = NO` on source files), replacing abstract nouns with exact GDR subjects. Docstrings state inputs, outputs, side effects, and failure modes.
- **Audit bare inline comments in `.py` files**: remove bare explanatory comments that merely restate control flow or code (for example, `# Positional argument.`). Keep only `# NOTE:` for non-obvious contracts (GDB Python API traps, kernel ABI invariants, or ordering rules whose removal invites a wrong simplification), `# TODO:` for tracked follow-ups, `# FIXME:` for known defects, tool directives (`# noqa`, `# type:`, `# pyright:`), and `# ---` major section dividers.
- **Check against examples and traps**: compare each edit with [references/examples.md](references/examples.md) and verify every rewrite clears [references/examples.md#overcorrection-traps](references/examples.md#overcorrection-traps).

### Step 5: Check `CHANGELOG.md` scope

If `CHANGELOG.md` changed, inspect every added or edited bullet:

- Keep only user-visible behavior changes: commands, flags, convenience functions, pretty-printers, JSON envelope fields or schema versions, supported RTOS/ISA scope, and user-facing bug fixes (<=3 lines per bullet).
- Remove same-cycle test fixes, QEMU fixture patches, CI workflow edits, linter/formatter churn, and internal helper refactors. Those belong in commit messages or `openspec/changes/<change>/`.

## Completion criteria

Re-run all checks after applying rewrites:

```bash
uv run vale <modified-files>
python3 ci/checks/docs_gate.py
uv run pre-commit run markdownlint --files <modified-markdown-files>
```

The audit passes when:

- `vale` (with `python`, `c`, `cpp`, and `typescript` grammars synced via `uv run vale sync`) exits `0`, and any `GDR.ControlledProse` warning is either replaced with an exact GDR noun or verified as an exact technical term.
- `python3 ci/checks/docs_gate.py` exits `0`.
- Modified Python docstrings contain no CoT leakage or vague metaphors, and modified `.py` files contain no bare code-restating inline comments.
- Every rewritten passage preserves all propositions from Step 3 and passes the HEAD-vantage One Test.
- Every `CHANGELOG.md` bullet describes a user-visible behavior change only.
