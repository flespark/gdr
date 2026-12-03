# Backtrace Profile Layers

## Purpose

Defines the decoupled three-layer contract governing saved-context profile selection (Layer 0), scheduler-transition classification (Layer 1), and metadata-driven frame unwinding (Layer 2) across RT-Thread, FreeRTOS, and `core/backtrace/`, ensuring `-O0` and `-Og` compiler compatibility while preserving fail-closed safety.

## ADDED Requirements

### Requirement: Layer 0 profile selection relies strictly on ABI and assembly evidence

Each `RtosAdapter` profile selector MUST prove task saved-context offsets exclusively from ELF CPU/ABI attributes, kernel configuration macros, and pure-assembly or naked switch handlers. Layer 0 MUST NEVER disassemble compiled C functions (`rt_hw_stack_init` or Arm `pxPortInitialiseStack`) and MUST fail closed with an explicit rejection reason when evidence is absent or conflicting.

#### Scenario: RT-Thread Arm images compiled with `-O0` or `-Og` pass Layer 0

- **WHEN** GDR loads an RT-Thread ELF for Armv6-M, Armv7-M, Armv7E-M (`soft`, `softfp`, or `fpu`), Armv8-M Mainline (`integer` or `fpu`), or Armv7-A compiled with `-O0` or `-Og`
- **THEN** Layer 0 verifies the pure-assembly switch handler and symbol presence without disassembling `rt_hw_stack_init`, selects the matching verified saved-context profile, and enables both task `saved-PC` decoding and task backtraces

#### Scenario: Non-adjacent RT-Thread assembly handlers remain selectable

- **WHEN** an RT-Thread Arm ELF built with `-ffunction-sections` places `rt_hw_context_switch`, `PendSV_Handler`, and `rt_hw_context_switch_to` in non-contiguous addresses with sized `STT_FUNC` symbols
- **THEN** Layer 0 resolves each handler from its own sized `STT_FUNC` bounds rather than assuming adjacency, or rejects the image with `unrecognizable-stack-frame-layout` when bounds are missing

#### Scenario: FreeRTOS Arm FPU ports remain selectable when static C helpers are inlined

- **WHEN** a FreeRTOS Armv8-M Mainline FPU or Armv7E-M CM4F ELF compiled with `-O0` or `-Og` inlines `prvSetupFPU` while retaining compiled VFP stacking instructions in `PendSV_Handler` and valid kernel configuration macros
- **THEN** Layer 0 selects the dual basic/FPU saved-context profile pair without requiring `prvSetupFPU` as a standalone ELF symbol

#### Scenario: RISC-V assembly profile checks resolve `gp`-relaxed symbol loads

- **WHEN** a FreeRTOS or RT-Thread RISC-V (`ilp32` or `lp64`) ELF uses linker relaxation (`-mrelax`) addressing `.sdata`/`.sbss` kernel globals relative to `gp` (`x3`) with `__global_pointer$` in the ELF symbol table
- **THEN** Layer 0 resolves those symbol addresses identically to `auipc`-relative loads and selects the verified RISC-V profile, or rejects the image with `unrecognizable-stack-frame-layout` when `__global_pointer$` is absent

### Requirement: Layer 1A verifies pure-assembly transition handlers independently of compiled C code

Each `RtosAdapter` scheduler-transition analyzer MUST verify pure-assembly and naked transition handlers (`PendSV_Handler`, `SVC_Handler`, first-task start routines, `freertos_risc_v_trap_handler`, `rt_hw_context_switch`, `trap_entry`, `rt_hw_context_switch_exit`) independently of compiled C functions. Failure to statically locate a `pxCurrentTCB` store inside compiled-C `vTaskSwitchContext` MUST NEVER invalidate Layer 1A assembly transition profiles.

#### Scenario: FreeRTOS `-O0` builds preserve all assembly scheduler stages

- **WHEN** a FreeRTOS Arm (`ARM_CM0`, `ARM_CM3`, `ARM_CM4F`, `ARM_CM33_NTZ`) or RISC-V (`RV32`, `RV64`) ELF compiled with `-O0` emits stack spills, wider instruction mixes, or external tail calls inside `vTaskSwitchContext`
- **THEN** Layer 1A constructs a valid assembly transition profile covering `PendSV_Handler`, `SVC_Handler`, first-task start, and `freertos_risc_v_trap_handler` stages without refusing assembly stops

### Requirement: Layer 1B classifies compiled-C `vTaskSwitchContext` stops from runtime evidence

When halted inside FreeRTOS `vTaskSwitchContext` without static store partitioning, GDR MUST classify `switch-before-update` versus `switch-after-update` from verified non-intrusive hardware and TCB frame state. Whenever runtime state is contradictory or unproven, GDR MUST fail closed with `scheduler-stage-ambiguous:vTaskSwitchContext` and MUST NEVER guess the active owner.

#### Scenario: Arm M-profile runtime evidence classifies `vTaskSwitchContext` before and after `pxCurrentTCB` update

- **WHEN** a FreeRTOS Arm M-profile target compiled with `-O0` or `-Og` halts inside `vTaskSwitchContext` on handler MSP with return linkage to `PendSV_Handler`
- **THEN** GDR classifies the stop as `switch-before-update` (`owner="old"`) when `pxCurrentTCB->pxTopOfStack` aligns with live `PSP` inside the task stack bounds, classifies the stop as `switch-after-update` (`owner="new"`) when `pxCurrentTCB` names a distinct task with a valid saved frame disjoint from live `PSP`, and returns `scheduler-stage-ambiguous:vTaskSwitchContext` otherwise

#### Scenario: RISC-V runtime evidence classifies `vTaskSwitchContext` before and after `pxCurrentTCB` update

- **WHEN** a FreeRTOS RV32 or RV64 target compiled with `-O0` or `-Og` halts inside `vTaskSwitchContext` on `xISRStack` under verified M-mode `freertos_risc_v_trap_handler` dispatch
- **THEN** GDR classifies the stop as `switch-before-update` (`owner="old"`) when `pxCurrentTCB->pxTopOfStack` matches the active trap `expected_epc`, classifies the stop as `switch-after-update` (`owner="new"`) when `pxCurrentTCB` names a distinct valid task while another unique task holds the interrupted `expected_epc` frame, and returns `scheduler-stage-ambiguous:vTaskSwitchContext` when evidence conflicts

### Requirement: Layer 2 metadata unwind tolerates architectural VFP and FP callee-save rules

The pure `core/backtrace/` unwind driver MUST advance past architectural Arm EHABI VFP pops and ignore architectural DWARF CFI FP/VFP target-register rules during integer frame recovery. Unknown register numbers, invalid CFA or return registers, and unmodeled EHABI opcodes MUST fail closed with their explicit error stop reasons (`ehabi-truncated`, `ehabi-opcode-unsupported`, `cfi-register-unsupported`, `cfi-cfa-register-unsupported`, `cfi-return-register-unsupported`).

#### Scenario: Arm EHABI VFP pop opcodes advance VSP accurately

- **WHEN** `core/backtrace/unwind_ehabi.py` executes Arm EHABI VFP pop opcodes (`0xB3`, `0xB8..0xBF`, `0xC8`, `0xC9`, `0xD0..0xD7`) on a frame that saved `d8-d15` or `d16-d31`
- **THEN** the EHABI interpreter advances `vsp` by the exact architectural byte count (including the 4-byte `FSTMFDX` pad for `0xB3` and `0xB8..0xBF`), enforces `[stack_low, stack_high]`, and recovers caller `sp` and `pc`, while truncated two-byte opcodes return `ehabi-truncated` and unmodeled opcodes (`0xB4`, `0xC0..0xC7`, `0xCA..0xCF`, `0xD8..0xFF`) return `ehabi-opcode-unsupported`

#### Scenario: DWARF CFI ignores valid FP/VFP target rules and rejects unknown registers

- **WHEN** `core/backtrace/unwind.py` evaluates a DWARF CFI row containing target register rules in architectural FP/VFP ranges (Arm `64..95` or `256..287`; RISC-V `32..63`) that are neither `cfa.register`, `return_register`, nor source registers for a core GPR rule
- **THEN** the driver ignores those FP/VFP target rules and recovers caller integer registers, `sp`, and `pc`, while unknown register numbers (such as Arm `99` or `128`) or core rules sourcing a non-core register fail closed with `cfi-register-unsupported`

#### Scenario: Explicit EHABI errors survive CFI gaps and per-PC CFI overrides EHABI on disagreement

- **WHEN** an Arm frame matches an `.ARM.exidx` entry that fails with `ehabi-cantunwind` or `ehabi-opcode-unsupported` and DWARF CFI returns `cfi-no-fde`
- **THEN** `unwind_chain` reports that specific `ehabi-*` stop reason instead of collapsing it to `no-unwind-info`

- **WHEN** an Arm frame matches both an `.ARM.exidx` entry and a valid per-PC DWARF CFI row that produce different `(sp, pc)` values
- **THEN** `unwind_chain` selects the per-PC DWARF CFI result regardless of whether EHABI computed `new_sp == sp` or `new_sp != sp`

### Requirement: Layer 2 captures all 31 RISC-V integer GPRs for live seeds

The RISC-V register convention (`core/elf.py`) MUST capture all 31 non-zero integer GPRs (`x1..x31`) for live GDB snapshots so DWARF CFI rules referencing caller-saved registers or alternate return columns (`t0`/`x5`) unwind cleanly. Missing live registers MUST fail closed with `live-registers-unavailable`.

#### Scenario: Live RISC-V seed unwinds through `t0` (`x5`) return-column CFI

- **WHEN** a live RISC-V target halts inside a routine whose DWARF CFI specifies `return_register = 5` (`t0`) or `DW_CFA_register` sourcing `t0..t6` or `a0..a7`
- **THEN** the live snapshot supplies `x1..x31` to `SeedFrame.regs` and `unwind_chain` recovers the caller PC without reporting `cfi-return-address-missing` or `cfi-register-source-missing`

### Requirement: Auxiliary exit-sentinel lookup tolerates unique compiler-suffixed static symbols

FreeRTOS task-exit sentinel resolution (`prvTaskExitError`) MUST check the bare symbol first and MAY resolve a unique compiler-privatized `STT_FUNC` symbol (`.lto_priv.*`, `.constprop.*`, `.isra.*`, `.part.*`) when the bare symbol is absent. Ambiguous matches MUST return `None` without guessing.

#### Scenario: Unique compiler-suffixed exit sentinel completes FreeRTOS unwind

- **WHEN** a FreeRTOS ELF exports `prvTaskExitError.lto_priv.0` without a bare `prvTaskExitError` symbol
- **THEN** sentinel resolution identifies that unique code address so `unwind_chain` marks the task root `complete=True` with `stop_reason="task-exit"`, whereas multiple matching suffixes return `None`

### Requirement: Supported, excluded, and deferred ISA coverage matrix stays explicit under `-O0` and `-Og`

GDR MUST preserve explicit `Supported`, `Excluded (ISA architectural limit)`, `Excluded (Board/Fixture limit)`, and `Deferred` classifications across every ISA × execution-context × RTOS cell defined in [`proposal.md`](../../proposal.md) and [`docs/dev/boundaries/`](../../../../docs/dev/boundaries/). Unverified or excluded cells MUST fail closed with their documented stop reasons.

#### Scenario: Supported `-O0` and `-Og` cells unwind across RT-Thread and FreeRTOS

- **WHEN** GDR unwinds saved tasks, `saved-PC`, live tasks (including Arm VFP `d8-d15` callee-saves), IRQ/trap cross-stack frames, precise M-profile faults (Armv7-M, Armv7E-M, Armv8-M Mainline excluding AN505 `DACCVIOL`), or scheduler transition windows on Supported Arm and RISC-V cells compiled with `-O0` or `-Og`
- **THEN** Layer 0, Layer 1, and Layer 2 recover exact task frames without compiler-optimization mismatches

#### Scenario: Excluded and deferred cells remain fail-closed

- **WHEN** a user invokes task backtrace on `Armv6-M` fault (Excluded: ISA architectural limit), FreeRTOS `Armv8-M Mainline` SMP non-selected core (Excluded: ISA architectural limit), `Armv8-M Baseline` (Excluded: Board/Fixture limit), AN505 `DACCVIOL` (Excluded: Board/Fixture limit), or Deferred cells (FreeRTOS SMP/MPU handler cross-stack, Armv7-A IRQ/fault/scheduler, FreeRTOS Armv7-A, RISC-V non-`ecall` sync fault/vendor IRQ/FPU saved frames)
- **THEN** GDR refuses unwinding with its documented stop reason (`fault-frame-imprecise`, `smp-no-context`, `unverified-port`, or `exception-frame-type-unproven`) without fabricating caller frames
