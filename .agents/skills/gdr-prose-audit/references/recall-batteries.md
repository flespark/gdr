# GDR Prose Audit Recall Batteries

Run these `rg` probes against modified files before finalizing a documentation, comment, or `CHANGELOG.md` edit. Every match is a triage candidate — verify each hit against the HEAD-vantage One Test in [SKILL.md](../SKILL.md) and the rewrites in [examples.md](examples.md).

## Target file selection

Collect modified non-exempt files (excluding `CHANGELOG.md`, OpenSpec spillway, scraped GDB reference, vendored VSCode runtime, and these reference files):

```bash
FILES=$(git diff --name-only HEAD -- \
  ':!CHANGELOG.md' \
  ':!openspec/changes/**' \
  ':!docs/dev/gdb_python_reference.md' \
  ':!vscode/resources/gdr/**' \
  ':!.agents/skills/gdr-prose-audit/references/**')
```

When scanning directories instead of an explicit `$FILES` list, pass `--hidden --glob '!.git/**'` so `.agents/` is searched, and append exclusions last (`--glob '!docs/dev/gdb_python_reference.md' --glob '!site/**' --glob '!vscode/resources/gdr/**' --glob '!.agents/skills/gdr-prose-audit/references/**'`).

## 1. English change narration, dead citations, and session/PR vantage

Flags historical contrast, uncommitted draft/phase labels, and PR/review references that cannot be verified from `HEAD` alone:

```bash
rg -n -i '\b(used to|no longer|previously|formerly|the old |was moved|was renamed|this cut|this pr|in this pr|later pr|rejected in review|review comment|as requested|decision \d+|phase\s+\d+|roadmap|will be added in)\b' $FILES
```

## 2. Reviewer-addressed justifications and derivation transcripts

Flags defensive explanations aimed at a reviewer and step-by-step control-flow narration:

```bash
rg -n -i '\b(this is safe because|safe because|reason:\s*simply|simply because|note that we|first we |then we |next we |as discussed|for clarity|for convenience|obviously|basically)\b' $FILES
```

## 3. Hedges and planning residue

Flags unverified bounds and temporary-work qualifiers that should become exact bounds or tracked `# TODO:` items:

```bash
rg -n -i '\b(probably fine|should be enough|good enough for now|for now|temporary hack|might work|hopefully|roughly)\b' $FILES
```

## 4. Imprecise terms

Flags abstract filler nouns in docs, comments, and Python docstrings (`GDR.ControlledProse = NO` on source files in `.vale.ini`); replace each non-exact hit with a concrete GDR noun (`RtosAdapter`, `ELF section`, `DWARF CFI`, `EHABI`, `QemuProfile`, `JSON schema fields`, `CLI arguments`, `StackSegment`, `StructLayout`):

```bash
rg -n -i '\b(seams?|shapes?|surfaces?|vocabulary|provenance|envelop(?:es?|ed|ing)|verbs?)\b|(?:JSON|API)[ \t]*信封|响应信封' $FILES
```

## 5. Chinese CoT leakage, change narration, and filler

Flags Chinese historical narration, reviewer justifications, and unverified hedges in `README.zh-CN.md`, Chinese docs, and comments:

```bash
rg -n '(之前|不再|原来的|旧版|重构后|改造后|为了安全起见|简单来说|顺带|暂时够用|本次\s*PR|审阅意见|目前先)' $FILES
```

## 6. Over-emphasis in Markdown

Flags Markdown lines carrying three or more bold spans (`**...**`), which usually indicates decorative emphasis instead of targeted behavior-changing emphasis:

```bash
rg -n '(\*\*[^*]+\*\*.*){3,}' $(printf '%s\n' $FILES | rg '\.md$' || true)
```

## 7. `CHANGELOG.md` internal-noise probe

Run on `CHANGELOG.md` diffs to catch CI, fixture, linter, and same-cycle test-fix leaks:

```bash
git diff HEAD -- CHANGELOG.md | rg '^\+' | rg -i '\b(fixture|ci/|pre-commit|ruff|pyright|pytest|unit test|flaky|refactor|internal helper|docs_gate|budgets\.json|vale)\b'
```

## 8. Bare non-tag inline comments in Python files

Flags inline `#` comments in modified `.py` files outside allowed tags (`# NOTE:`, `# TODO:`, `# FIXME:`), tool directives (`# noqa`, `# type:`, `# pyright:`), major section dividers (`# ---`), and shebangs (`#!`):

```bash
PY_FILES=$(printf '%s\n' $FILES | rg '\.py$' || true)
[ -n "$PY_FILES" ] && rg -n -H '(^|\s)#\s*\S' $PY_FILES \
  | rg -v '#\s*(NOTE:|TODO:|FIXME:|noqa\b|type:|pyright:|---|!)'
```

Remove every hit that merely restates code or control flow (for example, `# Positional argument.`); keep multi-line continuation lines belonging to a `# NOTE:` / `# TODO:` / `# FIXME:` block.

## Known false-positive families

Keep these legitimate usages after confirming context:

- **Instrumental "used to"**: `"key used to index the cache"` states purpose, not history.
- **Runtime old/new transitions**: `"the outgoing task saves registers before the new task resumes"` describes runtime behavior, not repository history.
- **"PR" in contributor workflow docs**: describing pull-request policy is valid; adopting one PR's vantage inside runtime or reference prose is leakage.
- **External standard citations**: `"DWARF §6.4"` resolves outside the repository by design.

## 9. Mandatory static gates

Pair the recall batteries above with GDR's deterministic gates (`uv run vale` checks Markdown, Python comments/docstrings, and C/TypeScript comments using the `python`, `c`, `cpp`, and `typescript` tree-sitter grammars from `uv run vale sync`; `docs_gate.py` checks budgets, links, HEAD paths, `CHANGELOG.md` scope, generated docs, and adapter completeness):

```bash
uv run vale sync  # once per clone to install python, c, cpp, and typescript grammars
uv run vale $FILES
python3 ci/checks/docs_gate.py
```
