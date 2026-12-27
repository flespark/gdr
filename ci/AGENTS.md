# CI and fixture documentation instructions

Scoped rules for changes and documentation under `ci/` and
`tests/fuzz/`. Load alongside root [`AGENTS.md`](../AGENTS.md) and
[`docs/AGENTS.md`](../docs/AGENTS.md).

## Ownership split

| File | Owns | Must not carry |
| --- | --- | --- |
| [`ci/README.md`](README.md) | Hosted pipelines (CNB/GitHub), `ci/test.py` CLI (`--opt`, `--toolchain`), cache layout, containers, `ci/checks/`, `ci/scripts/`, `ci/release/`, lane layering | Per-RTOS build flags, linker scripts, board quirks |
| `ci/fixture/<rtos>/README.md` | Measured build facts, toolchains, builder flag/override mechanics, linker traps, board quirks, SDK override rules, per-target unwind testcases | Adapter design, test-tier architecture, duplicated standing matrix tables (`ci/testing/matrix.py` / `docs/dev/testing.md`), generic container/cache plumbing |
| [`ci/fixture/bare/eh-frame/README.md`](fixture/bare/eh-frame/README.md) | Isolated RV64 `.eh_frame` assembly, linker scripts, expression rules, checkpoints | Unwinder architecture (`docs/dev/architecture.md`) |
| `tests/fuzz/README.md` (standalone Unicorn/fuzz tier) | Fuzz/Unicorn harness build, input/corpus layout, and failure reproduction commands | Verification-tier summary (`docs/dev/testing.md`), experiment logs (`openspec/changes/`) |

Never duplicate firmware build flags, linker addresses, patch series, or QEMU
invocation lines into [`docs/dev/testing.md`](../docs/dev/testing.md). Link from
`docs/dev/testing.md` to the owning fixture README instead. Place build
investigations and rejected toolchain experiments in `openspec/changes/`.

## Sync rules when changing `ci/` or fixtures

Update the owning documents in the same change whenever code alters a verified
interface or build contract:

- **`ci/testing/` CLI, matrix groups, cache layout, containers, or pipelines**:
  sync [`ci/README.md`](README.md) (and [`AGENTS.md`](../AGENTS.md) for top-level
  commands or CI pipelines).
- **Standing lane or optimization coverage**: sync
  [`docs/dev/testing.md`](../docs/dev/testing.md) and affected per-RTOS matrices
  (`docs/dev/backtrace/<rtos>.md`, `docs/dev/rtos-adapter/<rtos>.md`); keep
  `ci/testing/matrix.py` (`python3 ci/test.py list`) as the single lane catalog.
- **`ci/fixture/<rtos>/` (`build.sh`, `--opt-level`/`--toolchain-path` overrides,
  profiles, patches) or `tests/fuzz/`**: sync `ci/fixture/<rtos>/README.md`,
  [`ci/fixture/bare/eh-frame/README.md`](fixture/bare/eh-frame/README.md), or
  [`tests/fuzz/README.md`](../tests/fuzz/README.md).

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
   `docs/dev/backtrace/<rtos>.md`.

Include `<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->`
at the top of multi-target fixture READMEs so repeated per-target subsection
headings pass `markdownlint`.
