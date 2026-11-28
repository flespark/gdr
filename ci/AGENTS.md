# CI and fixture documentation instructions

Scoped rules for documentation under `ci/`. Load alongside root
[`AGENTS.md`](../AGENTS.md) and [`docs/AGENTS.md`](../docs/AGENTS.md).

## Ownership split

| File | Owns | Must not carry |
| --- | --- | --- |
| [`ci/README.md`](README.md) | Hosted pipelines (CNB/GitHub), `ci/test.py` CLI, cache layout, containers, `ci/checks/`, `ci/scripts/`, `ci/release/`, lane layering | Per-RTOS build flags, linker scripts, board quirks |
| `ci/fixture/<rtos>/README.md` | Measured build facts, toolchains, linker traps, board quirks, patch rules, per-target unwind testcases | Adapter design, test-tier architecture |
| [`ci/fixture/bare/eh-frame/README.md`](fixture/bare/eh-frame/README.md) | Isolated RV64 `.eh_frame` assembly, linker scripts, expression rules, checkpoints | Unwinder architecture (`docs/dev/architecture.md`) |
| `ci/<tier>/README.md` (standalone verification tiers) | Tier-specific harness build, input/corpus layout, and failure reproduction commands | Verification-tier summary (`docs/dev/testing.md`), experiment logs (`openspec/changes/`) |

Never duplicate firmware build flags, linker addresses, patch series, or QEMU
invocation lines into [`docs/dev/testing.md`](../docs/dev/testing.md). Link from
`docs/dev/testing.md` to the owning fixture README instead.

## Per-target fixture README template

Document each supported board/target in `ci/fixture/<rtos>/README.md`
([FreeRTOS](fixture/freertos/README.md), [RT-Thread](fixture/rtthread/README.md))
with a ``## `<target>` (<ISA>)`` heading containing a runnable
`python3 ci/test.py` snippet followed by these four subsections in order:

1. `### RTOS config` — port/BSP path, kernel config defines, flash/RAM map,
   IRQ stack symbols, and timer/peripheral addresses.
2. `### Build option` — toolchain prefix, compiler/linker flags, extra board
   sources or patches, and published artifacts.
3. `### QEMU boot` — exact QEMU command line, readiness sentinel (semihosting
   or UART), and GDB architecture.
4. `### Unwind testcase` — scheduled/saved, IRQ, and fault scenarios with
   relative links to [`docs/dev/testing.md`](../docs/dev/testing.md) and
   [`docs/dev/boundary.md`](../docs/dev/boundary.md).

Include `<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->`
at the top of multi-target fixture READMEs so repeated per-target subsection
headings pass `markdownlint`.

## Audit before finishing

Describe current HEAD behavior only; place build investigations and rejected
toolchain experiments in `openspec/changes/`. Run `gdr-prose-audit`,
`uv run vale <files>`, and `python3 ci/checks/docs_gate.py` after editing any
doc under `ci/`.
