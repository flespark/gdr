# Boundaries and Limits

RTOS-agnostic operational boundaries, functional limits of GDR's non-intrusive
debugging model, and index of per-RTOS verification matrices. Module ownership
lives in [`architecture.md`](architecture.md); development rules live in
[`AGENTS.md`](../../AGENTS.md); acceptance profiles and fixture setups live in
[`testing.md`](testing.md).

## General

### Non-intrusive DWARF inspection

GDR inspects halted targets only: it never drives the target, invokes inferior
calls, writes target memory, or scans raw stacks for candidate return
addresses. Because targets are read in a stopped snapshot, interrupted kernel
state updates can appear transient in diagnostic output.

Adapters derive versions, type widths, config features, and struct layouts from
ELF DWARF and `-g3` macro tables rather than kernel config files or version
strings. Stripped ELF images or halts outside macro scope degrade affected
probes to safe defaults with warnings instead of guessing.

### SMP core context

For SMP hardware, core assignments and per-core task pointers come from shared
kernel memory rather than switching GDB inferiors or per-core register banks.
Tasks actively executing on cores other than the halted GDB core always fail
backtrace with `smp-no-context`.

### Stack direction and bounds

All adapters support downward-growing stacks only and require kernel-recorded
stack bounds for stack usage metrics and unwinding (`stack-bounds-unavailable`
when absent). Required kernel macros or TCB fields are listed in each per-RTOS
boundary reference below.

### Task backtraces

Unwind flow, fallback precedence, cross-stack verification contracts, and
firmware build requirements live in [`backtrace.md`](backtrace.md); cross-RTOS
operational boundaries and exclusions apply across all adapters:

- **Metadata and fallback limits**: Frame-pointer fallback is prohibited
  whenever CFI or EHABI metadata fails to parse or evaluates with an error, and
  is disabled on Armv7-A. DWARF expressions are limited to bounded integer
  value evaluation (register-location expressions are rejected). DWARF CFI
  tolerates architectural FP/VFP callee-save rules during integer frame
  recovery while failing closed on unknown or non-core CFA, return, or source
  registers. Arm epilogue proofs (`method == "epilogue"`) run only on exact
  halted Arm PCs inside `.ARM.exidx`-covered functions and fail closed on
  predicated execution, branches, calls, unpopped indirect returns, and RISC-V.
- **Optimization limits**: GCC `-Os`, `-O2`, and `-O3` are supported with
  `-fno-lto -g3 -gdwarf-4 -funwind-tables` (see
  [`backtrace.md`](backtrace.md#firmware-build--configuration-requirements)).
  Tail-call elision and inlining legitimately omit intermediate frames, and
  identical code folding (`-fipa-icf`) can alias distinct callbacks to one
  symbol name. Without `.debug_frame`, shrink-wrapped pre-prologue PCs or
  merged `.ARM.exidx` gaps can fail closed; stripped compiler save/restore
  helpers without CFI stop with `no-unwind-info`. `-flto` is unsupported
  because it renames file-static kernel globals, drops `.debug_macro`, inlines
  verified port and allocator routines across translation units, and can erase
  DWARF typedef aliases.
- **Unicorn verification scope**: Differential fuzzing covers pure core
  unwinding and Arm epilogue recovery across optimization levels. Compiled
  initializer checks cover initial-stack decoding across optimization levels,
  and cached fixture ELFs cover per-PC Cortex-M and RISC-V scheduler switches.
  Live QEMU/GDB suites remain the sole gate for `ValidationLevel = "live"`
  port support and IRQ, fault, and scheduler acceptance. See the
  [verification workflows](../../ci/fuzz/README.md).
- **Unicorn exclusions**: Armv8-M Baseline has no supported CPU model.
  Armv6-M and Armv7-M have no VFP. Armv7-A scheduler switches, Armv8-M MPU,
  SMP, and TrustZone switches, and hardware fault suites are outside the
  current Unicorn fixture scope.
- **Arm M-profile exclusions**: IRQ cross-stack unwinding enforces bounded
  external vector capacity and rejects `NMI`/`DebugMonitor`
  (`exception-number-unverified`); Cortex-M0+ and relocated Armv6-M vector
  tables are unverified. Imprecise, stacking, vector-fetch, and debug-event
  faults refuse (`fault-frame-imprecise`), and `IACCVIOL` has no live QEMU
  fault path. Armv8-M Mainline requires explicit FPU/TrustZone/MPU compile
  macros (`port-configuration-unavailable`); **Armv8-M Baseline**
  (`Cortex-M23`) is unsupported (`unverified-port`).
- **RISC-V exclusions**: Unwinding requires the
  [verified Machine-mode trap and scheduler model](backtrace.md#risc-v-m-mode-trap--scheduler-verification).
  Vendor IRQ extensions and non-yield synchronous fault fixture suites are
  outside the current Unicorn scope.

## Per-RTOS Boundaries

Each RTOS adapter maintains its version-verification rules, ISA and backtrace
matrices, allocator/object discovery limits, and adapter-specific exclusions
under `docs/dev/boundaries/<rtos>.md`:

| RTOS | Supported versions | ISA scope | Reference |
| --- | --- | --- | --- |
| RT-Thread | `3.1.0–3.1.5`, `4.0.0–4.1.1` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline, Armv7-A, RV32, RV64 | [`boundaries/rtthread.md`](boundaries/rtthread.md) |
| FreeRTOS | `10.3.0–11.3.x` | Armv6-M, Armv7-M, Armv7E-M, Armv8-M Mainline (SMP/MPU), RV32, RV64 | [`boundaries/freertos.md`](boundaries/freertos.md) |
