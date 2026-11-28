# Tasks

## 1. Stage 1: Corpus Builder & Shadow-Stack Oracle Prototype

- [ ] 1.1 Create `ci/fuzz/corpus/` with targeted C and assembly micro-benchmarks (shrink-wrapping, `-fomit-frame-pointer`, tail-call/sibcall chains, dynamic stack alignment/VLA CFI expressions, cold/hot block splitting, leaf functions with literal pools, and RISC-V `-msave-restore` stress) plus flat Arm and RISC-V linker scripts exporting `fuzz_entry` and `fuzz_root_sentinel`; verify compilation succeeds across `-O0`, `-O2`, `-Os`, and `-Ofast` using the xPack toolchains.
- [ ] 1.2 Implement `ci/fuzz/corpus/build.py` compiling the Arm (`armv6m-thumb1`, `armv7m-thumb2`, `armv7em-fpu`, `armv8m-mainline`, `armv7a-a32`) and RISC-V (`rv32-ilp32`, `rv64-lp64`) optimization matrix and writing fingerprinted `manifest.json` outputs (including stripped/partial unwind section variants via `objcopy`); verify invalid flag cells exit non-zero without publishing partial manifests.
- [ ] 1.3 Implement `ci/fuzz/shadow_stack.py` (pre-decoded static call/return/tail-branch address table + dynamic shadow call stack tracker for Thumb/A32 and RV32/RV64, including `-msave-restore` `t0` link-register handling) and verify tracker accuracy against `-O0`, `-Os`, and `-Ofast` reference traces in unit tests.
- [ ] 1.4 Implement `ci/fuzz/harness/runner.py` loading corpus ELFs into Unicorn/`unicornafl`, enforcing a hard instruction-count ceiling, capturing `(regs, stack_bytes, shadow_stack)` at sampled stop PCs, and calling `core.backtrace.unwind.unwind_chain` with zero `gdb` import; verify a deterministic smoke run over `-O0` and `-Os` Arm/RISC-V ELFs completes with zero uncaught exceptions.

## 2. Stage 2: Offline `angr` Seed & State Synthesis

- [ ] 2.1 Implement `ci/fuzz/seeds/synthesize.py` using `angr` (`CFGFast` + bounded `SimulationManager` with `LoopSeer` and per-target step/time budgets) to identify prologue (`symbol.start`), shrink-wrapped body, epilogue, and cold-split PCs and concretize valid input seeds into `ci/.cache/fuzz/seeds/<cell>/` alongside `sites.json`.
- [ ] 2.2 Add fallback deterministic seed generation and ELF-fingerprint seed caching so timed-out symbolic paths abort cleanly within budget and report skipped-site counts; verify synthesized seeds increase reached prologue/shrink-wrap/cold-split stop coverage in `unicornafl` compared to empty/random seeds.

## 3. Stage 3: Differential Oracle & Triage / Regression Promotion

- [ ] 3.1 Implement `ci/fuzz/oracle.py` comparing `UnwindResult` against the dynamic shadow call stack to detect uncaught exceptions, wrong recovered caller PCs, false `complete=True`, illegal metadata-to-FP fallbacks, loop defects, and memory/depth budget violations while classifying tail-call elision, stripped-code gaps, `cfi-expression-register-location`, `ehabi-opcode-unsupported`, and `cfi-register-unsupported` into separate fail-closed telemetry buckets.
- [ ] 3.2 Add pure unit tests (requiring zero `angr`/`unicornafl` imports) verifying `ci/fuzz/oracle.py` catches injected unwind defects (wrong caller PC, silent loop, false `complete=True`, out-of-bounds read, unexpected refusal on soft-float `-funwind-tables` code) and accepts every documented fail-closed case without false positives.
- [ ] 3.3 Implement `ci/fuzz/triage.py` for defect deduplication, `afl-tmin`/delta input minimization, snapshot serialization, and promotion of confirmed failures into standalone deterministic `pytest` regressions under `tests/unit/core/` (built via `tests/unit/core/oracle_support.py::build_elf` or compact byte fixtures); verify a promoted synthetic/real `-Os` regression executes under `uv run pytest tests/unit --cov` with zero fuzzing dependencies.

## 4. Stage 4: Isolated Fuzzing Container & `AFL++` Campaign Driver

- [ ] 4.1 Create `ci/containers/Dockerfile.fuzz` (`debian:trixie-slim`, pinned xPack ARM/RISC-V GCC, `AFL++`, `unicornafl` ARM/RISC-V backends, and isolated `/opt/fuzz-venv` with `angr` and `unicornafl`), register `"fuzz"` in `ci/testing/cli.py` (`--profile` choices) and `ci/testing/containers.py` (dispatching the `fuzz` profile to `["/opt/fuzz-venv/bin/python", "ci/fuzz/run.py", *(forwarded or ["--mode", "smoke"])]` instead of `python3 ci/test.py`), and update `tests/unit/ci/test_ci_testing.py`; verify `pyproject.toml` `project.dependencies` and default `dependency-groups.dev` remain untouched and `uv run pytest tests/unit/core/test_boundary.py tests/unit/ci/test_ci_testing.py` passes.
- [ ] 4.2 Implement `ci/fuzz/run.py` supporting `--mode smoke` (bounded deterministic local check), `--mode campaign --duration <seconds>` (`AFL++` + `unicornafl` fork-server fuzzing with persistent corpus caching under `ci/.cache/fuzz/`), and `--mode replay --finding <path>`; verify `python3 ci/test.py container run --profile fuzz -- --mode smoke` runs end-to-end and emits structured telemetry JSON.
- [ ] 4.3 Run an initial multi-ISA `-Os`/`-Ofast` fuzzing campaign inside the `fuzz` container, triage any real `core/backtrace/` incompatibilities found, land targeted fixes with minimized unit tests under `tests/unit/core/`, and verify `uv run pytest tests/unit --cov`, `uv run ruff check .`, and `uv run pyright` pass cleanly.

## 5. Stage 5: CI Campaign Integration & HEAD Documentation Updates

- [ ] 5.1 Add scheduled/manual CNB pipeline `fuzz-unwind` and Dockerfile-keyed `publish-fuzz-image` in `.cnb.yml` (publishing crash bundles and stop-reason telemetry without gating fast PR `validate` jobs); verify `.cnb.yml` syntax and dry-run pipeline configuration cleanly.
- [ ] 5.2 Create `ci/fuzz/README.md` (following `ci/AGENTS.md` and `.agents/skills/gdr-doc/SKILL.md`) documenting the `fuzz` container build, corpus matrix, `angr` seed synthesis, `run.py` smoke/campaign/replay commands, triage workflow, and regression promotion.
- [ ] 5.3 Update HEAD reference documentation to register the shipped verification tier while obeying one-home-per-fact budgets:
  - Add a `<=20`-line tier entry in `docs/dev/testing.md` linking `ci/fuzz/README.md` and stating that fuzzing complements rather than replaces live QEMU/GDB suites.
  - Record verified `-Os`/`-Ofast` compatibility scope and remaining fail-closed exclusions (such as Arm VFP callee-save opcodes/registers) in `docs/dev/boundary.md`, and update `docs/dev/backtrace.md` only if build requirements or unwind fallback rules changed.
  - Register `Dockerfile.fuzz` (`fuzz` container profile) and the `fuzz-unwind` CI pipeline in `ci/README.md` (and `AGENTS.md` CI pipeline table).
- [ ] 5.4 Run full repository gates (`gdr-prose-audit`, `uv run vale <changed-files>`, `python3 ci/checks/docs_gate.py`, `uv run pre-commit run --all-files`, and `uv run pytest tests/unit --cov`) and verify all checks exit `0`.

## Workflow follow-up

- Archive `openspec/changes/unwind-fuzzing/` via `/opsx:archive` after implementation and review are complete, keeping `openspec/specs/unwind-fuzzing/spec.md` concise and promoting any durable architectural rule to `docs/dev/decisions.md`.
