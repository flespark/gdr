# Spec Delta

## Purpose

Define observable backtrace behavior for RISC-V floating-point load/store instruction decoding and RISC-V FPU saved-context, M-mode trap cross-stack, and scheduler-transition unwinding on FreeRTOS (`configENABLE_FPU == 1`) and RT-Thread (`ARCH_RISCV_FPU`).

## ADDED Requirements

### Requirement: RISC-V Floating-Point Load and Store Decoding

GDR's RISC-V decoder MUST decode 32-bit `flw`/`fld`/`fsw`/`fsd` and 16-bit RVC `c.flw`/`c.fld`/`c.fsw`/`c.fsd`/`c.flwsp`/`c.fldsp`/`c.fswsp`/`c.fsdsp` with exact XLEN Quadrant 0/2 disambiguation and `f0` admission on `c.flwsp`/`c.fldsp`, MUST treat FP transfers as writing no integer GPR, and MUST fail closed on unsupported FP widths or invalid encodings.

#### Scenario: RV32 and RV64 32-bit and compressed FP loads and stores match Capstone

- **WHEN** GDR decodes 32-bit `flw`/`fld`/`fsw`/`fsd` (`LOAD-FP` `0x07`, `STORE-FP` `0x27`, `funct3` in `{2, 3}`) and 16-bit `c.flw`/`c.fld`/`c.fsw`/`c.fsd`/`c.flwsp`/`c.fldsp`/`c.fswsp`/`c.fsdsp` instruction words (including `f0` stack-pointer loads and maximum scaled offsets) on RV32 and RV64
- **THEN** every decoded mnemonic, FP register index, base integer register, and byte offset matches Capstone disassembly and reports no modified integer GPR

#### Scenario: RV32 and RV64 Quadrant 0 and Quadrant 2 shared code points disambiguate by XLEN

- **WHEN** GDR decodes Quadrant 0 (`funct3` in `{3, 7}`) or Quadrant 2 (`funct3` in `{3, 7}`) 16-bit code points
- **THEN** RV32 decodes `flw`/`fsw` (with `f0` permitted on `c.flwsp`) while RV64 decodes integer `ld`/`sd` (with `x0` rejected on `c.ldsp`)

### Requirement: FreeRTOS RISC-V Conditional FPU Saved-Context and Trap Frame Selection

When a FreeRTOS RISC-V ELF enables `configENABLE_FPU == 1`, GDR MUST verify `portContext.h`'s conditional `mstatus.FS == Dirty` `33 * F`-byte FPU save/restore block (`f0..f31` plus `fcsr`), dual `addi sp` offsets, and `MSTATUS_FS_CLEAN` initializer mask before selecting dual basic and FPU-dirty profiles, and MUST fail closed on `configENABLE_VPU == 1`, overlapping `F < W` (`rv64if`), or code mismatches.

#### Scenario: Clean and dirty FreeRTOS RISC-V FPU tasks decode their exact frame geometry

- **WHEN** a halted FreeRTOS `qemu-virt-rv32` (`rv32-fpu`, `ilp32f`) or `qemu-virt-rv64` (`rv64-fpu`, `lp64d`) target holds one switched-out task with saved `mstatus.FS == Clean` (`0x4000`) and another with `mstatus.FS == Dirty` (`0x6000`)
- **THEN** GDR decodes the clean task with the `31 * W`-byte basic frame and the dirty task with the `(31 * W + 33 * F)`-byte extended frame (reading integer GPRs at `+33 * F` offset), unwinding both tasks cleanly to `task-exit`

#### Scenario: FreeRTOS RISC-V FPU last-PC projection reads mepc at offset zero without Arm EXC_RETURN checks

- **WHEN** GDR computes saved task PCs (`frt tasks`) on a FreeRTOS RISC-V FPU target with both basic and FPU-dirty profiles active
- **THEN** GDR reads saved `mepc` at offset `0` for both clean and dirty frames without attempting ARM `EXC_RETURN` slot reads

#### Scenario: Overlapping RV64 single-precision FPU layout and VPU builds fail closed

- **WHEN** GDR inspects a FreeRTOS RISC-V ELF with `XLEN=64` and `FLEN=32` (`F < W`, where 8-byte `fcsr` at offset `144` overlaps `x1` at `148`) or with `configENABLE_VPU == 1`
- **THEN** profile verification refuses the image fail-closed without returning a guessed saved-context or scheduler profile

### Requirement: FreeRTOS RISC-V FPU M-Mode Trap Cross-Stack and Scheduler Stage Classification

On a FreeRTOS `configENABLE_FPU == 1` RISC-V target halted in an M-mode trap or scheduler routine, GDR MUST determine FPU frame presence from live `mstatus.FS` before the `mstatus` store and from stacked `mstatus.FS` at `frame + W` thereafter, MUST track both `addi sp` transitions across save and restore stages, and MUST fail closed on stack-pointer inconsistencies, unreadable CSRs, or ambiguous switch states.

#### Scenario: M-mode IRQ and precise fault on a dirty-FPU task cross from ISR stack to task stack

- **WHEN** a FreeRTOS `rv32-fpu` or `rv64-fpu` task with dirty floating-point state is interrupted by an M-mode timer IRQ or triggers a precise synchronous fault (`IllegalInstruction` or `LoadAccessFault`)
- **THEN** GDR detects `saved_mstatus.FS == Dirty` in the trap frame, crosses from `xISRStack` onto the task stack at `frame + 31 * W + 33 * F`, and unwinds cleanly to `task-exit` (or `synchronous-fault` for the fault case)

#### Scenario: FreeRTOS RISC-V FPU scheduler stages recover exact caller state across clean and dirty paths

- **WHEN** a FreeRTOS `rv32-fpu` or `rv64-fpu` target halts inside `xPortStartFirstTask`, `freertos_risc_v_trap_handler` (before or after conditional FPU `addi sp`), `vTaskSwitchContext`, or `processed_source` (before or after conditional FPU `addi sp`)
- **THEN** GDR emits an owner-consistent seed with exact `sp` compensation across `trap-prologue-saving`, `trap-prologue-fpu-saving`, `restore-sp-loaded`, `restore-fpu-popped`, and `restore-sp-popped` without `scheduler-psp-inconsistent` errors

### Requirement: RT-Thread RISC-V FPU Two-Segment Saved Context, Trap, and Scheduler Verification

When an RT-Thread RISC-V ELF compiles `ARCH_RISCV_FPU`, GDR MUST verify identical `32 * FREGBYTES` FPU stacking plus `32 * REGBYTES` integer stacking across `rt_hw_context_switch`, `rt_hw_context_switch_exit`, and `trap_entry` before selecting the matching FPU profile (`sp_offset = 32 * W + 32 * F`), and MUST fail closed when FPU widths disagree across switch, exit, and trap handlers.

#### Scenario: RT-Thread RV64 virt64 FPU saved, unstarted, IRQ, fault, and scheduler stops unwind cleanly

- **WHEN** a halted RT-Thread `rv64` `4.1.1` `fpu` (`ARCH_RISCV_FPU_D`, `512`-byte frame) target stops on a switched-out thread, an unstarted thread, an M-mode IRQ, a precise synchronous fault, or any instruction in `rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry`, or `rt_hw_context_switch_exit` (including `context-switch-fpu-saving`, `trap-prologue-fpu-saving`, and `restore-fpu-window`)
- **THEN** GDR recovers the exact caller `sp` (`+32 * F`, `+32 * W + 32 * F`, or `+32 * F` post-integer-pop according to stage), classifies unstarted threads with intact `0xdeadbeef` fill sentinels as `source="unstarted"`, and unwinds cleanly to `task-exit` or `synchronous-fault`

#### Scenario: Mismatched switch and trap FPU stacking fails closed

- **WHEN** an RT-Thread RISC-V ELF saves `32 * F` floating-point registers in `rt_hw_context_switch` and `rt_hw_context_switch_exit` while `trap_entry` omits FPU stacking (such as `libcpu/risc-v/e310/interrupt_gcc.S`)
- **THEN** GDR refuses the trap and scheduler profile fail-closed without unwinding through a mismatched frame span

### Requirement: RISC-V FPU Coverage Axis Classification

GDR MUST classify every RISC-V FPU matrix cell distinctly across `Supported`, `Excluded (Upstream port limit)`, `Excluded (ISA/Extension scope)`, `Excluded (Board/Fixture limit)`, and `Deferred` categories, failing closed on all excluded and deferred configurations rather than conflating limit classes or omitting cells.

#### Scenario: Supported, excluded, and deferred RISC-V FPU cells obey explicit runtime gates

- **WHEN** GDR evaluates RISC-V ELFs across supported live FPU lanes (FreeRTOS `V11.3.1` `rv32-fpu` / `rv64-fpu`, RT-Thread `rv64` `4.1.1` `fpu`), upstream-limited ports (FreeRTOS pre-`V11.3.1` FPU, FreeRTOS `rv64if` `F < W`, RT-Thread `e310` `ARCH_RISCV_FPU`), synthetic-only variants (RT-Thread `RISCV32_FPU_S`/`D`, `RISCV64_FPU_S`), ISA exclusions (`RV32E`, `V` / `configENABLE_VPU == 1`), and deferred Supervisor/User modes (`RISCV_S_MODE`/`RISCV_U_MODE`)
- **THEN** only verified `ValidationLevel = "live"` M-mode FPU profiles pass runtime gates, integer-only ELFs remain on integer profiles, and every excluded or deferred cell fails closed with an explicit reason
