# FreeRTOS Backtrace Reference

FreeRTOS target-by-target backtrace matrix, unstarted-task rules, and
scheduler/port exclusions. Cross-RTOS unwind design, firmware build
requirements, and cross-axis exclusions live in
[`backtrace.md`](../backtrace.md); FreeRTOS version scope, stack/heap limits,
and 6-channel discovery live in
[`rtos-adapter/freertos.md`](../rtos-adapter/freertos.md); FreeRTOS QEMU
fixtures live in
[`ci/fixture/freertos/README.md`](../../../ci/fixture/freertos/README.md).

## FreeRTOS Backtrace Matrix

| ISA / Target | Saved / Live task | Unstarted task | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition stop | SMP / MPU / FPU | Primary exclusion / gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`, `ARM_CM0`) | Integer Thumb-1 (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`/`-Os`) | `first-start` SVC + incoming PendSV target (`unstarted`); saved-only refused | Single, nested, SysTick | Refused (`fault-frame-imprecise`) | `ARM_CM0` PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Cortex-M0+ & relocated VTOR unverified |
| Armv7-M (`mps2-an385`, `ARM_CM3`) | Integer (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`/`-Os`/`-Ofast`) | `first-start` SVC + incoming PendSV target (`unstarted`); saved-only refused | Single, nested, SysTick | Precise `UsageFault`/`BusFault`/`MemManage` | `ARM_CM3` PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | — | Bounded external vector capacity |
| Armv7E-M (`mps2-an386`: `ARM_CM3` `soft`, `ARM_CM4F` `softfp`/`fpu`) | Integer (`soft`, `aapcs32`) + basic/extended FPU (`softfp`/`fpu`, VFP callee-saves, `leaf`/`epilogue` recovery; live QEMU `-Og` plus `fpu` `-O2`) | `first-start` SVC + incoming PendSV target (`unstarted`); saved-only refused | Single, nested, SysTick, lazy FPU stacking (`softfp`/`fpu`) | Precise `UsageFault`/`BusFault`/`MemManage` | `ARM_CM3` (`soft`) and `ARM_CM4F` basic/FPU (`softfp`/`fpu`) PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs) | FPU (`softfp`/`fpu`) | Unavailable FPU state -> `exception-fp-state-unavailable` |
| Armv8-M Mainline (`mps2-an505`, `ARM_CM33_NTZ`) | Integer & FPU (single-Secure NTZ, `full`/`fpu`/`mpu-fpu`, lazy FP, live/saved stack limit & control checks, VFP callee-saves, `leaf`/`epilogue` recovery; live QEMU `-Og`/`-Os`) | `first-start` SVC + incoming PendSV target (`unstarted`); saved-only refused | Single, nested, SysTick (`full`/`fpu`/`mpu-fpu`), lazy FPU stacking (`fpu`/`mpu-fpu`) | Precise `UsageFault`/`BusFault`/`MemManage` (`full`/`fpu`/`mpu-fpu`) | `ARM_CM33_NTZ` basic & FPU PendSV/SVC assembly transitions and static/runtime `vTaskSwitchContext` (including shared-epilogue PCs; `full`/`fpu`/`mpu-fpu`) | FPU (`fpu`), MPU+FPU (`mpu-fpu`) | Dual-world TZ, `SecureFault`, MVE/PACBTI excluded |
| Armv8-M Mainline SMP (`mps2-an521`, `smp`/`smp-fpu`) | Integer on selected core; `smp-fpu` CPU1 extended FPU saved frames (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-Og`/`-Os`, per-core MSP bounds, `pxCurrentTCBs[selected_core]`, stack limit & control checks) | `first-start` SVC + incoming PendSV target (`unstarted`); saved-only refused | Single, nested, SysTick on selected core (CPU0); live CPU0 lazy-FPU IRQ excluded (SSE-200 CPU0 lacks FPU hardware) | Precise `UsageFault`/`BusFault`/`MemManage` on selected core | `arm-cm33-smp`/`arm-cm33-smp-fpu` basic & FPU PendSV/SVC transitions and static/runtime `vTaskSwitchContext` (out-of-line select call and inlined indexed array store) | SMP, SMP+FPU (`smp-fpu`), per-core MSP bounds, CPU1 extended FPU saved frames | CPU0 FPU absent (board/fixture limit for live lazy-FPU IRQs); other cores -> `smp-no-context`; combined SMP+MPU / SMP+TrustZone excluded (upstream `#error`) |
| Armv8-M Mainline MPU v2 (`mps2-an521` `mpu`, `mps2-an505` `mpu-fpu`) | Integer & FPU saved/live on halted core (`EHABI`/`CFI`/`leaf`/`epilogue`; TCB `ulContext[]` negative-offset frames, stack limit & control checks) | `first-start` SVC + incoming PendSV target (`unstarted`) including MPU restore stages; saved-only refused | Single, nested, SysTick, lazy FPU stacking (`fpu`/`mpu-fpu`), and IRQ inside a system-call stack (`task-syscall` dual segment) | Precise `UsageFault`/`BusFault`/`MemManage` from the unprivileged task while kernel regions `0..3` stay intact | `arm-cm33-mpu`/`arm-cm33-mpu-fpu` 8/16-region PendSV/SVC transitions, save-copy partial `ulContext[]`, `restore_context_done`, first-start/incoming stages, static/runtime `vTaskSwitchContext`, `vRequestSystemCallExit` bridge | MPU wrappers v2 (`context_in_tcb`), MPU+FPU (`mpu-fpu`) | Combined SMP+MPU excluded (upstream `#error`); MPU v1 unverified; dual-world TZ/MVE/PACBTI excluded |
| RV32 / RV64 (`qemu-virt-rv32`, `qemu-virt-rv64`, `10.3.x–11.3.x`) | Integer `ilp32`/`lp64` (`CFI`/`leaf`, linker-relaxation safe; live QEMU `-Og`, `rv32` `-Os`, `rv64` `-O2`; `pxPortInitialiseStack` recognizer verified `-O0`–`-Ofast`); `V11.3.1` `configENABLE_FPU == 1` adds basic (clean) and extended (dirty) FPU saved contexts (`rv32-fpu` `ilp32f`, `rv64-fpu` `lp64d`) | `xPortStartFirstTask` + incoming switch target (`unstarted`); saved-only refused | M-mode direct or vectored trap IRQ + yield trap, including clean and dirty FPU trap frames (`mstatus.FS`) | Precise M-mode sync faults (`mcause` 0/1/2/4/5/6/7; live QEMU `IllegalInstruction` & `LoadAccessFault`, including dirty FPU task frames); unmodeled causes -> `exception-frame-type-unproven` | `xPortStartFirstTask`/trap assembly transitions and static/runtime `vTaskSwitchContext`, `processed_source` (`10.3.x`–`11.3.1` layouts), including V11.3.1 `trap-prologue-fpu-saving` and `restore-fpu-popped` stages | FPU (`V11.3.1` `rv32-fpu`/`rv64-fpu` only) | Vendor IRQs/faults, SMP, pre-`V11.3.1` FPU, `rv64if` (`F < W`), `configENABLE_VPU == 1`, and preempted first-start exit refused |

## Unstarted Tasks and Scheduler Partitioning Rules

Without a retained TCB entry pointer, `source=unstarted` is accepted only inside
verified `first-start` or incoming scheduler selection with ELF entry evidence.

On ARM M-profile and RISC-V ports, static and runtime `vTaskSwitchContext`
partitioning follows directly targeted compiler-split clones (such as `.part.*`
or `.cold` companions). Instructions reachable on both pre-update and
post-update paths delegate to runtime ownership classification, while
unreachable tail or literal-pool addresses remain refused
(`scheduler-stage-ambiguous:vTaskSwitchContext`).

On Armv8-M Mainline SMP, the scheduler profile verifies the two-word literal
pools carrying the core-id register address and `pxCurrentTCBs`, then partitions
`vTaskSwitchContext` at either the unique out-of-line
`prvSelectHighestPriorityTask` call or a unique inlined indexed store through a
proven `pxCurrentTCBs` base. Absent either proof, switch ownership falls back to
runtime `pxCurrentTCBs[selected_core]` and frame matching. Every SMP core
resolves its own interrupt-stack bounds and never falls back to core `0`;
non-selected running cores fail closed with `smp-no-context`. The same unstarted-entry proof applies to `vRestoreContextOfFirstTask` and
verified incoming scheduler stages on the selected core.

On Armv8-M Mainline MPU wrappers v2, task contexts live in the TCB
(`context_in_tcb=True`) and the profile selects `arm-cm33-mpu` or
`arm-cm33-mpu-fpu` only after matching the compiled 8- or 16-region
`program_mpu` sequence. The verified stages include save-copy partial frames
(`saved-tcb-partial`), `restore_context_done` `pxTopOfStack` reset, and
`first-start` and incoming unstarted proofs. Combined SMP+MPU images and MPU v1
sequences fail closed with exact profile refusals. Live QEMU fixtures exercise
the 8-region layout; unit profile tests cover both region widths.

### MPU v2 System-Call Stack and Bridge

MPU v2 tasks with an active system-call stack are modeled as a primary `task`
segment plus a `task-syscall` segment. A live seed on the system-call stack must
have `PSPLIM` inside that buffer; a saved seed needs the saved TCB context and
the saved `PSPLIM`. Crossing `vRequestSystemCallExit` back to the primary task
segment restores `pulTaskStack` (including the `ulTaskFlags` padding offset when
present) and `ulLinkRegisterAtSystemCallEntry`, while validating
`ulStackLimitRegisterAtSystemCallEntry` against the primary task stack. Missing
exit symbols, an unproven bridge segment/context, an out-of-bounds restored task
stack, an invalid `PSPLIM`, or a non-code entry PC all fail closed.

On RISC-V, identical-EPC runtime collisions across multiple halted tasks fail
closed, a started first task terminates cleanly rather than treating its entry
link as a caller (other tasks reach `xTaskReturnAddress`), and preemption inside
the final first-start exit window fails closed
(`scheduler-first-start-entry-unproven`). On FreeRTOS `V11.3.1`
`configENABLE_FPU == 1` images, clean tasks keep the basic saved layout and
dirty tasks extend the saved frame across the conditional FPU save block;
`mepc` stays at offset zero in both, so saved-PC projection never reads an Arm
`EXC_RETURN` slot. Trap and scheduler verification follows the live or stacked
`mstatus.FS` status per stage, treats FPU-save and FPU-pop windows as explicit
compensated intervals, and fails closed on `rv64if` (`F < W`), unsupported FP
widths, extra stack adjustments, and `configENABLE_VPU == 1`.

## Unfillable Limits and Evidence

The exclusions below reflect ISA architecture, upstream kernel port, halted-target
contract, or verification-platform limits rather than deferred implementation:

- **Armv6-M fault cross-stack (`fault-frame-imprecise`) — ISA architectural limit**:
  Armv6-M lacks configurable fault status and address registers (`CFSR`, `HFSR`,
  `MMFAR`, `BFAR`). Precise, imprecise, stacking, and vector-fetch faults all
  collapse into unclassified `HardFault` (exception `3`), leaving the stacked PC
  unproven.
- **Saved-only unstarted task classification — RTOS ABI limit**: FreeRTOS
  `tskTaskControlBlock` discards the task entry pointer after creation. Outside a
  verified `first-start` or incoming scheduler transition with ELF entry-symbol
  evidence, a saved context cannot distinguish an unstarted task from a running
  task preempted at its entry address, so saved frames remain `source=saved`.
- **Armv8-M Mainline combined SMP + MPU or SMP + TrustZone — upstream port compile limit**:
  Upstream FreeRTOS `ARM_CM33_NTZ` (`portmacrocommon.h`) raises a compile-time
  `#error` whenever `configNUMBER_OF_CORES > 1` is combined with
  `configENABLE_MPU == 1` or `configENABLE_TRUSTZONE == 1`.
- **Armv8-M Mainline MVE and PACBTI on `ARM_CM33_NTZ` — ISA generation limit**:
  Helium MVE and PACBTI are Armv8.1-M extensions (Cortex-M55/M85), not Armv8-M
  Mainline (Cortex-M33). Upstream `ARM_CM33_NTZ` (`portmacro.h`) rejects
  `configENABLE_MVE != 0` at compile time.
- **Other-core running tasks in SMP (`smp-no-context`) — halted-target contract**:
  Tasks actively executing on cores other than GDB's selected core have no saved
  context in RAM, and GDR inspects halted targets read-only without switching
  GDB inferiors or reading remote-core register banks (see
  [`gdb-bridge.md`](../gdb-bridge.md#halted-target-non-intrusion-and-smp-contract)).
- **Armv8-M MPU v1 and combined SMP+MPU — upstream/verification scope**:
  MPU wrappers v1 transition sequences are unverified and fail closed, and the
  upstream port rejects combined SMP+MPU at compile time.
- **RV32 / RV64 SMP, pre-`V11.3.1` FPU, `rv64if`, and VPU — upstream port limits**:
  Upstream FreeRTOS `10.3.x–11.3.x` `portable/GCC/RISC-V` implements
  single-core scheduling only and defines neither `portVALIDATED_FOR_SMP` nor
  multi-core `pxCurrentTCBs`. `configENABLE_FPU` appears only in `V11.3.1`;
  earlier tags fail closed. `V11.3.1` `rv64if` (`F < W`) stores an 8-byte `fcsr`
  overlapping saved register slots, so verification rejects it, and
  `configENABLE_VPU == 1` images fail closed.
- **RV32 / RV64 preempted first-start exit and identical-EPC collisions — port ABI limits**:
  `xPortStartFirstTask` enables global Machine interrupts before returning to the
  first task; preemption in that exit window overwrites
  `pxCurrentTCB->pxTopOfStack` with an interior `xPortStartFirstTask` address,
  erasing entry proof (`scheduler-first-start-entry-unproven`). Across
  ISR-triggered switches, the RISC-V port keeps no outgoing-task global pointer,
  so post-update matching relies on the interrupted EPC; multiple halted tasks
  sharing that EPC fail closed (`exception-task-context-conflict` or
  `scheduler-stage-ambiguous:vTaskSwitchContext`).
- **Cortex-M0+ / relocated Armv6-M VTOR, Armv8-M Baseline, `IACCVIOL`, and vendor RISC-V IRQs — verification-platform limits**:
  Cortex-M0 hardware omits `VTOR`, and standard QEMU (`qemu-system-arm`) and
  Unicorn provide neither `cortex-m0plus` nor `cortex-m23` CPU models. QEMU MPS2
  cannot raise a recoverable direct `IACCVIOL` fault on execute-never branches,
  and standard QEMU RISC-V `virt` lacks vendor interrupt controllers and custom
  CSRs (XuanTie CLIC, Nuclei ECLIC, WCH PFIC), preventing `ValidationLevel = "live"`
  verification.

## Related References

- [`backtrace.md`](../backtrace.md) — core unwind pipeline, firmware build requirements, and cross-axis overview.
- [`rtos-adapter/freertos.md`](../rtos-adapter/freertos.md) — FreeRTOS version verification, stack/heap limits, and 6-channel discovery.
- [`ci/fixture/freertos/README.md`](../../../ci/fixture/freertos/README.md) — FreeRTOS QEMU targets and unwind testcases.
