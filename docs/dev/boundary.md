# Boundaries and Limits

Cross-RTOS operational boundaries, functional limits of GDR's non-intrusive
debugging model, and index of per-RTOS verification matrices. Development rules
live in [`AGENTS.md`](../../AGENTS.md); acceptance profiles and fixture setups
live in [`testing.md`](testing.md).

## General

### Non-intrusive DWARF inspection

GDR inspects halted targets only: it never drives the target, invokes inferior
calls, writes target memory, or scans raw stacks for candidate return
addresses. Because targets are read in a stopped snapshot, interrupted kernel
state updates can appear transient in diagnostic output.

Adapters derive versions, type widths, config features, and struct layouts from
ELF DWARF and `-g3` macro tables rather than `.config` parsing or version
strings. Stripped ELF images or halts outside macro scope degrade affected
probes to safe defaults with warnings instead of guessing.

### SMP core context

For SMP hardware, core assignments and per-core pointers come from shared kernel memory
(`pxCurrentTCBs[]` on FreeRTOS, `rt_cpu_index` on RT-Thread) rather than
switching GDB inferiors or per-core register banks. Tasks actively executing on
cores other than the halted GDB core always fail backtrace with
`smp-no-context`.

### Stack direction and bounds

Both RTOS adapters support downward-growing stacks only and require recorded stack
bounds (`configRECORD_STACK_HIGH_ADDRESS` on FreeRTOS; `stack_addr`/`stack_size`
on RT-Thread) for stack usage metrics and unwinding (`stack-bounds-unavailable`
when absent).

### Task backtraces

Unwind flow, fallback precedence, cross-stack symbol resolution, and firmware
build requirements live in [`backtrace.md`](backtrace.md); operational boundaries
and exclusions apply across all adapters:

- **Metadata and fallback limits**: Frame-pointer fallback is prohibited whenever
  CFI or `EXIDX` metadata fails to parse or evaluates with an error, and is
  disabled on Armv7-A. `DW_CFA_*` expressions support bounded integers with
  terminal `DW_OP_stack_value` only (`DW_OP_reg*` rejected). DWARF CFI tolerates
  architectural FP/VFP callee-save target rules (Arm `64..95` and `256..287`;
  RISC-V `32..63`) during integer frame recovery, while unknown register
  numbers and non-core CFA, return, or source registers fail closed.
- **Compiler optimization fuzzing boundaries**: Differential fuzzing
  ([`ci/fuzz/README.md`](../../ci/fuzz/README.md)) validates pure
  `core/backtrace/` unwinding across `-O0`, `-Og`, `-O2`, `-Os`, `-Ofast`,
  `-fshrink-wrap`, `-flto`, `-msave-restore`, Arm VFP `d8-d15` spills, and
  merged `.ARM.exidx` tables. Tail-call/sibcall elision omits intermediate
  frames, stripped `.debug_frame` cells fail closed on shrink-wrapped
  pre-prologue PCs or merged `.ARM.exidx` gaps, and stripped `libgcc`
  `__riscv_save_*`/`__riscv_restore_*` helpers without CFI stop fail-closed
  (`no-unwind-info`). Optimization fuzzing never establishes RTOS port support
  or IRQ/fault/scheduler acceptance, which remain gated on live QEMU/GDB suites.
- **Arm M-profile exclusions**: IRQ cross-stack unwinding enforces external
  vector capacity `<= 47` and rejects `NMI`/`DebugMonitor`
  (`exception-number-unverified`); Cortex-M0+ and relocated Armv6-M VTOR are
  unverified. Imprecise, stacking, vector-fetch, and debug-event faults refuse
  (`fault-frame-imprecise`), and `IACCVIOL` has no live QEMU fault path.
  Armv8-M Mainline requires explicit FPU/TrustZone/MPU compile macros
  (`port-configuration-unavailable`); **Armv8-M Baseline** (`Cortex-M23`) is
  unsupported (`unverified-port`).
- **RISC-V exclusions**: Requires compiled direct-mode `mtvec` dispatch
  (`mstatus.MPP == M`), resolved ISR stack bounds, and verified scheduler/trap
  instructions (`scheduler-stage-ambiguous:*` on unverified PCs); vendor IRQ
  extensions and non-`ecall` sync faults remain unsupported.

## Per-RTOS Boundaries

Each RTOS adapter maintains its version-verification rules, ISA and backtrace
matrices, allocator/object discovery limits, and adapter-specific exclusions
under `docs/dev/boundaries/<rtos>.md`:

| RTOS | Supported versions | ISA scope | Reference |
| --- | --- | --- | --- |
| RT-Thread | `3.1.0–3.1.5`, `4.0.0–4.1.1` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline, Armv7-A, RV32, RV64 | [`boundaries/rtthread.md`](boundaries/rtthread.md) |
| FreeRTOS | `10.3.0–11.3.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (SMP/MPU), RV32, RV64 | [`boundaries/freertos.md`](boundaries/freertos.md) |
