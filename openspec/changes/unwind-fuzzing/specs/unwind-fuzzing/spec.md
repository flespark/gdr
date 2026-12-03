# Spec Delta

## Purpose

Defines the `angr + AFL++ unicornafl` differential fuzzing verification tier and its v2 expansions: (1) production bounded static Arm `.ARM.exidx` epilogue forward lookahead in `core/backtrace/`, (2) BaseSAFE slice-and-harness initial-stack differential verification of `rt_hw_stack_init` and `pxPortInitialiseStack`, and (3) Fuzzware MMIO/SysReg/CSR single-step per-PC verification of RT-Thread and FreeRTOS scheduler-switch and trap handlers.

## ADDED Requirements

### Requirement: Isolated fuzzing dependency boundary

Heavy fuzzing tools (`angr`, `AFL++`, `unicornafl`) MUST remain strictly outside GDR's runtime (`pyproject.toml` `project.dependencies`) and default `dev` group; an optional `fuzz-smoke` group MAY pin only `unicorn` for host deterministic smoke runs. Any fuzzing import in `core/`, `rtthread/`, `freertos/`, or `gdr.py` MUST fail `tests/unit/core/test_boundary.py`.

#### Scenario: Runtime and default dev environments remain fuzz-dependency free

- **WHEN** a contributor runs `uv sync --group dev` and `uv run pytest tests/unit --cov` without the fuzzing container installed
- **THEN** all unit tests and `tests/unit/core/test_boundary.py` pass with `project.dependencies == []` and zero imports of `angr`, `unicorn`, or `unicornafl` in production modules

#### Scenario: Fuzzing container isolates native and Python dependencies

- **WHEN** the fuzzing verification tier executes via the `fuzz` container profile built from `ci/containers/Dockerfile.fuzz`
- **THEN** the container supplies pinned cross-compilers, `AFL++`, `unicornafl`, and `angr` inside an isolated environment without mutating the host `.venv`

### Requirement: Multi-ISA optimized compiler corpus generation

The corpus builder MUST compile C and assembly targets across supported Arm and RISC-V cells over `-O0`, `-Og`, `-O2`, `-Os`, `-Ofast`, `-fomit-frame-pointer`, `-fshrink-wrap`, `-msave-restore`, `-flto`, default versus `--no-merge-exidx-entries` linking, and partial or stripped unwind sections. Any compiler failure or empty text section MUST exit non-zero without publishing a partial manifest.

#### Scenario: Compiler matrix covers shrink-wrapping, VFP spills, `-msave-restore`, `-flto`, and merged `.ARM.exidx`

- **WHEN** the corpus builder runs across Arm Thumb-2 (including hard-float `armv7em-fpu`) and RISC-V RV32/RV64 cells under `-Og`, `-O2`, `-Os`, `-Ofast`, `-msave-restore`, and `-flto`
- **THEN** the builder outputs ELF artifacts with manifest metadata recording exact compiler version, target flags, optimization flags, linker exidx-merge mode, and present unwind sections (`.ARM.exidx`, `.ARM.extab`, `.eh_frame`, `.eh_frame_hdr`, `.debug_frame`)

#### Scenario: Build failure aborts corpus publication

- **WHEN** an unsupported flag combination or compiler error occurs for a target cell
- **THEN** the corpus builder exits non-zero and NEVER publishes a partial manifest for that cell

### Requirement: Reachable seed and execution-state synthesis

The `angr` seed generator MUST recover target control-flow graphs, enumerate reachable call-chain sites across prologues, bodies, epilogues, VFP spill frames, and split cold blocks, and synthesize concrete input seeds reaching those sites. Unsatisfiable or timed-out paths MUST terminate within per-target step and time budgets and report skipped site counts rather than hanging.

#### Scenario: Seed synthesis reaches shrink-wrapped and deep call chains

- **WHEN** the seed generator analyzes a compiled corpus ELF containing conditional branches guarding shrink-wrapped or cold-split call chains
- **THEN** the generator writes bounded concrete seed files to the `AFL++` input corpus that reach those call-chain stops during concrete `unicornafl` execution

#### Scenario: Symbolic solving respects per-target budgets

- **WHEN** path exploration encounters an unbounded loop or solver timeout
- **THEN** the seed generator aborts exploration for that path at the configured step or time ceiling, records a diagnostic skip count, and continues with remaining targets

### Requirement: Dynamic shadow-call-stack oracle in concrete emulation

The `unicornafl` harness MUST execute mutated inputs with architectural call/return hooks maintaining an independent shadow call stack (including RISC-V `t0`/`x5` `-msave-restore` link registers) and MUST invoke `core.backtrace.unwind.unwind_chain` directly on captured `(ElfImage, SeedFrame, stack_bytes)` snapshots with zero GDB dependency and a hard instruction-count ceiling.

#### Scenario: Concrete snapshot invokes pure GDR unwinder with full architectural GPRs

- **WHEN** execution reaches a sampled stop PC inside `unicornafl`
- **THEN** the harness captures `r0..r15` (Arm) or all 31 non-zero integer GPRs `x1..x31` matching `RISCV_CONVENTION.live_registers` (RISC-V), bounded stack memory, and the shadow call stack, constructs `UnwindMetadata.from_elf(elf)` and `SeedFrame`, and calls `core.backtrace.unwind.unwind_chain` without importing `gdb`

#### Scenario: Emulated target loop terminates under instruction budget

- **WHEN** a mutated input drives the emulated binary into a non-terminating loop
- **THEN** `unicornafl` halts emulation at the configured instruction limit and records the run without crashing the fuzzing worker

### Requirement: Differential defect detection

The differential oracle MUST compare every `UnwindResult` against the dynamic shadow call stack and classify uncaught exceptions, wrong caller PCs, silent loops on acyclic stacks, depth or memory budget overruns, false `complete=True` claims, and unexpected refusals on valid integer or Arm VFP callee-save frames with unwind tables as defects that fail the check and persist a reproducible artifact bundle.

#### Scenario: Wrong caller PC or unexpected VFP refusal triggers a defect artifact

- **WHEN** `unwind_chain` returns a frame PC disagreeing with the shadow call stack (after tail-call and `caller_pc - 1` accounting) or fails with `cfi-register-unsupported` / `ehabi-opcode-unsupported` on a valid hard-float Arm VFP `d8-d15` spill covered by GCC unwind tables
- **THEN** the differential oracle classifies the run as a defect and persists the triggering ELF identifier, input bytes, stop PC, shadow stack, and `UnwindResult`

#### Scenario: False completeness on truncated chain triggers a defect

- **WHEN** `unwind_chain` returns `complete=True` while the shadow call stack still has unrecovered caller frames above the reported root
- **THEN** the differential oracle classifies the run as a completeness defect and fails the check

### Requirement: Expected fail-closed classification

The differential oracle MUST classify documented fail-closed refusals separately from defects and NEVER report them as false-positive crashes while still verifying every prefix frame recovered before the refusal.

#### Scenario: Documented fail-closed refusal is classified as non-defect

- **WHEN** `unwind_chain` halts with `complete=False` and a documented fail-closed stop reason such as `cfi-expression-register-location`, `ehabi-cantunwind`, `ehabi-opcode-unsupported` on unmodeled non-VFP opcodes (such as WMMX), `cfi-register-unsupported` on unknown non-FP register numbers, or `no-unwind-info` on a stripped function
- **THEN** the differential oracle verifies that all recovered prefix frames match the shadow call stack and records the stop-reason telemetry counter without flagging a crash or mismatch defect

### Requirement: Bounded static Arm EHABI epilogue forward lookahead

On exact halted PCs (`lookup_pc == pc`) inside `.ARM.exidx`-covered Arm functions, `core/backtrace/unwind_epilogue.py` MUST decode straight-line unconditional instructions forward through `core/insn_thumb.py` or `core/insn_arm.py` up to the bounded ceiling to recover caller registers, SP, and PC over bounded stack reads. Any Thumb-2 `IT`-block shadow, conditional A32 instruction, branch, call, unpopped indirect `bx`, or unknown opcode MUST abort lookahead fail-closed.

#### Scenario: Mid-epilogue Arm Thumb-1, Thumb-2 VFP, and A32 stops unwind cleanly without async CFI

- **WHEN** `unwind_chain` runs at an exact mid-epilogue PC (after `add sp`, `vpop`/`vldmia`, or partial `pop`, including Armv6-M Thumb-1 high-register `mov r8..r11, r4..r7` teardown) inside an `.ARM.exidx`-covered function lacking per-PC epilogue DWARF CFI
- **THEN** `unwind_arm_epilogue` simulates only the remaining epilogue instructions over `[stack_low, stack_high)`, recovers exact `(regs, caller_sp, caller_pc)` with `method == "epilogue"`, and `ci/fuzz/oracle.py` classifies the snapshot as `pass`

#### Scenario: Predicated IT-block early return or branch refuses forward lookahead fail-closed

- **WHEN** `lookup_pc` sits inside a Thumb-2 `IT` block (such as `itt eq; popeq {r4, pc}`), on a conditional A32 instruction (`cond != "al"`), on a tail-call branch (`b` or unpopped `bx r3`), or on a call-return frame (`lookup_pc == pc - 1`)
- **THEN** `unwind_arm_epilogue` returns `None` without fabricating a frame, and `unwind_chain` retains normal EHABI/CFI evaluation

#### Scenario: RISC-V functions never invoke Arm epilogue lookahead

- **WHEN** `unwind_chain` unwinds a RISC-V RV32 or RV64 frame (Excluded: ISA architectural limit, no `.ARM.exidx`)
- **THEN** `unwind_arm_epilogue` is never called and DWARF CFI or leaf proofs govern the step

### Requirement: Initial-stack slice-and-harness differential verification

The BaseSAFE slice-and-harness verifier (`ci/fuzz/slice_init.py`) MUST execute compiled `rt_hw_stack_init` and `pxPortInitialiseStack` binaries (across real fixture ELFs and `-O0`–`-Ofast` port slices) in Unicorn over swept stack alignments and assert exact parity against `select_context`, `decode_profile_slots`, `decode_*saved_context`, and `stackpc`. Any recognizer rejection on a valid slice or decoded slot mismatch MUST fail the check.

#### Scenario: Multi-optimization RT-Thread and FreeRTOS initializers match GDR profile decoders

- **WHEN** `ci/fuzz/slice_init.py` executes compiled `rt_hw_stack_init` or `pxPortInitialiseStack` across supported Arm (`armv6-m`, `armv7-m`, `armv7e-m` basic/FPU, `armv8-m.mainline` non-MPU basic/FPU, RT-Thread `armv7-a`) and RISC-V (`rv32`, `rv64`) targets compiled at `-O0`, `-Og`, `-O2`, `-Os`, and `-Ofast`
- **THEN** `<rtos>.stack_frame_profile.select_context(elf)` returns `reason == "ok"`, `decode_profile_slots` and `decode_*saved_context` recover exact `CANARY_ENTRY`, `CANARY_PARAM`, expected `LR`/`ra`, aligned `SP`, and `source == "unstarted"`, and `<rtos>.stackpc` reports the entry address

#### Scenario: Static recognizer overfitting or slot-offset drift fails the slice check

- **WHEN** an optimized `-O2`/`-Os`/`-Ofast` initializer produces a valid stack layout rejected by `select_context` (such as `_riscv_initial_stack` rejecting a valid instruction) or shifts a saved register offset relative to `SavedStackContext`
- **THEN** `ci/fuzz/slice_init.py` reports an explicit defect naming the target, optimization flags, and mismatched field and exits non-zero

### Requirement: Exhaustive per-PC scheduler-switch verification with MMIO and SysReg hooks

The Fuzzware single-step verifier (`ci/fuzz/switch_step.py`) MUST single-step compiled Arm Cortex-M and RISC-V scheduler-switch and trap handlers in Unicorn with SCB, SysReg, CSR, and MMIO hooks and assert constant call stacks at every instruction PC. Any unclassified PC outside declared `refused_spans`, non-monotonic ownership transition, or call-stack divergence MUST fail the check.

#### Scenario: Every instruction PC in a Cortex-M or RISC-V context switch preserves constant task call stacks

- **WHEN** `ci/fuzz/switch_step.py` single-steps every PC across `rt_hw_context_switch`, `PendSV_Handler`, `SVC_Handler`, `rt_hw_context_switch_exit`, `trap_entry`, `freertos_risc_v_trap_handler`, `processed_source`, `xPortStartFirstTask`, and `vTaskSwitchContext` on a supported Arm Cortex-M (`M0`, `M3`, `M4F` basic/FPU, `M33` non-MPU basic/FPU with mirrored `PSPLIM`) or RISC-V (`RV32`, `RV64` sync `ecall` and async timer IRQ) fixture ELF
- **THEN** every PC outside explicit `refused_spans` classifies cleanly, `stage.owner` transitions `old -> new` at most once, active-task unwinding equals exact `expected_stack_A` while `owner == "old"` and exact `expected_stack_B` while `owner == "new"`, and inactive-task unwinding remains constant throughout the switch

#### Scenario: Off-by-one scheduler stage boundary fails immediately with exact PC diagnostic

- **WHEN** a scheduler profile misclassifies an intermediate PC (such as before/after `msr psp`, before/after `pxCurrentTCB` write inside `vTaskSwitchContext`, or mid-restore before `mret`) causing wrong caller PCs or an undocumented refusal
- **THEN** `ci/fuzz/switch_step.py` fails non-zero and records the exact ELF, symbol, failing PC, decoded instruction, live SysReg/CSR snapshot, and expected versus actual call stack

### Requirement: Deterministic regression promotion

The triage workflow MUST minimize any confirmed unwind, slice-init, or scheduler-switch defect into a self-contained deterministic regression artifact (input state plus minimal ELF or synthetic `tests/unit/core/oracle_support.py` fixture) that reproduces the failure under `uv run pytest tests/unit` without requiring `angr`, `AFL++`, `unicorn`, or `unicornafl`.

#### Scenario: Minimized failure runs in default unit suite

- **WHEN** a maintainer promotes a triaged fuzzing finding into `tests/unit/core/` or `tests/unit/<rtos>/`
- **THEN** `uv run pytest tests/unit --cov` executes the promoted regression deterministically in the standard developer environment with zero fuzzing packages installed

### Requirement: Scope coverage and non-replacement of live QEMU suites

The differential fuzzing and Unicorn verification tier MUST preserve explicit `Supported`, `Excluded (ISA architectural limit)`, `Excluded (Board/Fixture limit)`, and `Deferred` boundaries across the ISA × execution-context × RTOS matrix in [`proposal.md`](../../proposal.md) and MUST NEVER substitute for live QEMU/GDB acceptance suites (`tests/integration/`) gating `ValidationLevel = "live"`, real hardware NVIC/SysTick/fault entry, GDB macro/wire probes, or kernel-object navigation.

#### Scenario: Unicorn verification does not open live RTOS port support

- **WHEN** the differential fuzzing, initial-stack slice, and per-PC scheduler-switch verifiers pass across Arm and RISC-V cells
- **THEN** RTOS port `ValidationLevel = "live"` status in `docs/dev/boundary.md` and `tests/integration/` remains gated on live QEMU/GDB fixtures, and excluded or deferred cells (`Armv8-M Baseline`, Armv6-M/v7-M VFP, non-RISC-V `-msave-restore`, RISC-V Arm-EHABI lookahead, FreeRTOS Armv7-A, Armv8-M MPU/SMP/TrustZone switches, and hardware fault suites) remain explicitly classified in documentation
