# RT-Thread Backtrace Reference

RT-Thread target-by-target backtrace matrix, unstarted-thread classification,
and port-specific exclusions. Cross-RTOS unwind design, firmware build
requirements, and cross-axis exclusions live in
[`backtrace.md`](../backtrace.md); RT-Thread version scope and heap probing live
in [`rtos-adapter/rtthread.md`](../rtos-adapter/rtthread.md); RT-Thread QEMU
fixtures live in
[`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md).

## RT-Thread Backtrace Matrix

| ISA / Target | Saved / Live task | Unstarted task | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition stop | SMP / MPU / FPU | Primary exclusion / gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`, `4.0.5`) | Integer Thumb-1 (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-O0`/`-Os`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick | Unsupported | `rt_hw_context_switch_to`, PendSV stages, `switch-return` | — | Cortex-M0+ & relocated VTOR unverified |
| Armv7-M (`mps2-an385`, `4.0.5`) | Integer (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-O0`/`-Os`/`-Ofast`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick | Precise faults + `HardFault_Handler` trampoline | First-start, PendSV save/restore, `switch-return` | — | Bounded external vector capacity |
| Armv7E-M (`mps2-an386`: `soft`/`softfp`/`fpu`) | Integer (`soft`) + basic/extended FPU (`softfp`/`fpu`, including VFP callee-saves and epilogue recovery; live QEMU `-O0`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick, extended FPU lazy stacking (`softfp`/`fpu`) | Precise faults + trampoline | Verified M4 integer/`M4F` first-start, PendSV, `switch-return` | FPU (`softfp`/`fpu`) | Unavailable FPU state -> `exception-fp-state-unavailable`; unverified profiles refused |
| Armv8-M Mainline (`mps2-an505`: integer/`softfp`/`fpu`) | Integer + basic/extended FPU (`softfp`/`fpu`, including VFP callee-saves, active FPU `CONTROL` states, and epilogue recovery; live QEMU `-O0`/`-Os`), single-Secure `tz=0`, valid stack limit, privileged control state | Saved + `first-start` / PendSV restore | Single, nested, SysTick, extended FPU lazy stacking (`softfp`/`fpu`) | Precise faults + trampoline | CM33 integer/`softfp`/`fpu` first-start, PendSV (secure FP control state admitted only alongside active FPU context), `switch-return` | FPU (`softfp`/`fpu`) | Non-secure TZ returns, invalid/unaligned stack limits, unprivileged or non-FPU secure-FP control states, SMP, Baseline refused |
| Armv7-A (`cortex-a9`, `3.1.0–3.1.5`, `4.0.0–4.1.1`) | Integer SMP/signal/LWP (`4.x`, 72B LWP frame) & plain integer (`3.1.x`, 64B non-LWP frame; `EHABI`/`CFI`/`epilogue`; no FP fallback; live QEMU `-O0`/`-O2`) | Saved context only (`4.0.0` zero-filled slots remain `saved`) | Refused | Refused | Unsupported | Kernel LWP context (`_cpus` SMP globals on 4.x; live dual-core `-smp 2` lane verifies selected-core live unwind and cross-core `smp-no-context` refusal) | Armv7-A IRQ/fault/scheduler transitions & VFP/NEON saved contexts deferred |
| RV32 (`E310`, `4.0.5`) & RV64 (`virt64`, `4.0.4–4.1.1`) | Integer `ilp32`/`lp64` and RV64 `4.1.1` `ARCH_RISCV_FPU_D` two-segment frames (`CFI`/`leaf`, linker-relaxation safe; live QEMU `-O0`, `rv32` `-O2`, `rv64` `-Os`, `rv64` `fpu`/`smp`) | Saved + switch / trap / restore stages | M-mode direct or vectored trap dispatch (`E310` deferred EPC; `virt64` stacked EPC with saved Machine-mode status verification; per-hart interrupt stack bounds on `virt64` `smp`) | Precise M-mode sync faults (`mcause` 0/1/2/4/5/6/7; live QEMU `IllegalInstruction` & `LoadAccessFault`; FPU traps on `rv64` `fpu`); unmodeled causes -> `exception-frame-type-unproven`; unverified `trap_entry` -> `exception-model-unverified` | `rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry`, `rt_hw_context_switch_exit`, `spurious_interrupt`; `rv64` `fpu` adds `context-switch-fpu-saving`/`trap-prologue-fpu-saving`/`restore-fpu-window`; `smp` adds `rt_hw_context_switch_interrupt`, `rt_scheduler_do_irq_switch`, `rt_cpus_lock_status_restore`, `rt_signal_check` stages | FPU (`rv64` `4.1.1` `fpu`); SMP (`rv64` `4.1.1` `smp` `-smp 2`: `_cpus[hart]` state, per-hart IRQ bounds, deferred switch ownership, selected-hart live unwind, other-hart `smp-no-context`); `RT_USING_SIGNALS` preamble and validated `_signal_entry` frames | `E310` nested trap (`nested-trap-epc-unproven`), RV32 `E310` SMP, hybrid/partial SMP profiles, invalid signal frames (`scheduler-signal-context-unproven`), vendor IRQs refused; cross-`_signal_entry` return deferred |

## Unstarted Threads and Port Rules

Because `rt_thread.entry` persists in the TCB and `rt_hw_stack_init` fills
initial saved slots with the port's unstarted sentinel (except `4.0.0`
`cortex-a9`, whose zero-filled slots stay `source=saved`), `source=unstarted`
requires both an entry-PC match and intact initial sentinel values so running
threads stopped at `entry` are never misclassified as unstarted.

On Armv8-M Mainline (`mps2-an505`), scheduler transitions admit secure
floating-point control state only when both the FPU port profile and active
floating-point context hold; integer-only profiles, unprivileged contexts, and
reserved control states fail closed with `unsupported-extension-context`.

On RISC-V E310 (`rv32`), nested traps fail closed with
`nested-trap-epc-unproven`. On RV64 `virt64`, post-save trap handler stops
validate Machine-mode status from the saved trap frame when the handler clears
live status before return, while non-Machine live status at raw trap entry (or
non-zero non-Machine live status after save) still fails closed with
`unsupported-exception-model`.

On RV64 `virt64` `4.1.1`, compiled `ARCH_RISCV_FPU` profiles require matching
`FREGBYTES` width across `rt_hw_context_switch`, `rt_hw_context_switch_exit`,
and `trap_entry`; mismatched `e310` traps fail closed. `RT_USING_SMP` profiles
are mutually exclusive with UP profiles: they verify
`rt_hw_context_switch_interrupt` (`rt_cpus_lock_status_restore`), `trap_entry`
(`rt_scheduler_do_irq_switch` and tail `rt_hw_context_switch_exit`), and the
optional `RT_USING_SIGNALS` preamble (`rt_signal_check` over the per-hart IRQ
stack), classify stops inside the three C helper spans via CFI linkage, and
honor deferred `_cpus[hart].current_thread` updates until
`rt_cpus_lock_status_restore` completes. An injected frame returned by
`rt_signal_check` must match `_signal_entry`, `ra == 0`, and in-bounds saved
`a0`; otherwise unwinding fails closed with
`scheduler-signal-context-unproven`.

## Unfillable Limits and Evidence

The exclusions below reflect ISA architecture, upstream kernel port, halted-target
contract, or verification-platform limits rather than deferred implementation:

- **Armv6-M fault cross-stack (`fault-frame-imprecise` / unsupported) — ISA architectural and port limit**:
  Armv6-M lacks configurable fault status and address registers (`CFSR`, `HFSR`,
  `MMFAR`, `BFAR`), collapsing all faults into unclassified `HardFault`
  (exception `3`) with an unproven stacked PC. Upstream RT-Thread `4.0.5`
  `libcpu/arm/cortex-m0` also omits `rt_hw_exception_install`.
- **Armv8-M Mainline (`mps2-an505`) SMP — upstream port absence**: Upstream
  RT-Thread `4.0.x–4.1.1` `libcpu/arm/cortex-m33` implements single-core
  scheduling only (`RT_USING_SMP` is absent), and `mps2-an505` is a single-core
  machine.
- **Armv7-A `4.0.0` unstarted-thread classification (`source=saved`) — upstream BSP fill behavior**:
  Upstream RT-Thread `4.0.0` `bsp/qemu-vexpress-a9` compiles a private
  `cpu/stack.c` that zero-fills initial register slots instead of writing the
  `0xDEADBEEF` sentinel. Zero-filled slots cannot be distinguished from a running
  thread whose saved callee-saved registers happen to be zero, so `4.0.0` threads
  remain `source=saved`.
- **Armv7-A frame-pointer fallback disabled — ABI ambiguity**: Core
  frame-pointer fallback targets the two-word Thumb `r7` chain, whereas A32 code
  uses `r11` with ABI-dependent layouts (AAPCS vs. APCS). Disabling FP fallback
  avoids dereferencing unrelated `r7` values while EHABI, DWARF CFI, and epilogue
  recovery remain authoritative.
- **Other-core running threads in SMP (`smp-no-context`) — halted-target contract**:
  Threads actively executing on cores other than GDB's selected core have no
  saved switch frame in RAM, and GDR inspects halted targets read-only without
  switching GDB inferiors or reading remote-core register banks (see
  [`gdb-bridge.md`](../gdb-bridge.md#halted-target-non-intrusion-and-smp-contract)).
- **RV32 `E310` nested trap (`nested-trap-epc-unproven`) — port ABI limit**:
  Upstream `libcpu/risc-v/e310/interrupt_gcc.S` leaves the `mepc` stack slot
  unwritten across `handle_trap` (saving `mepc` only in the post-handler switch
  path) and resets `sp` to the interrupt-stack top on trap entry. A nested trap
  (`rt_interrupt_nest > 1`) overwrites the single hardware `mepc` CSR before the
  outer return address is saved, making outer-task recovery impossible.
- **RV32 `E310` SMP and hybrid/partial SMP profiles — upstream port limit**:
  The verified SMP sequence requires `virt64` `4.1.1`'s
  `rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, and
  `_cpus[hart]` state layout; E310 SMP images, partial symbol sets, and
  FreeRTOS RISC-V SMP-flagged images fail closed instead of selecting a
  profile.
- **RV64 `virt64` `4.1.1` SMP cells**: `rv64` `4.1.1` `smp` (`-smp 2`,
  `RT_USING_SMP`, `RT_USING_SIGNALS`) is supported (including combined
  `ARCH_RISCV_FPU` verification). Other-core actively running threads are
  Excluded by the halted-target contract (`smp-no-context`); cross-`_signal_entry`
  return unwinding through injected signal-handler frames is Deferred.
- **Cortex-M0+ / relocated Armv6-M VTOR, Armv8-M Baseline, `IACCVIOL`, and vendor RISC-V IRQs — verification-platform limits**:
  Cortex-M0 hardware omits `VTOR`, and standard QEMU (`qemu-system-arm`) and
  Unicorn provide neither `cortex-m0plus` nor `cortex-m23` CPU models. QEMU MPS2
  cannot raise a recoverable direct `IACCVIOL` fault on execute-never branches,
  and standard QEMU RISC-V `virt` lacks vendor interrupt controllers and custom
  CSRs (XuanTie CLIC, Nuclei ECLIC, WCH PFIC), preventing `ValidationLevel = "live"`
  verification.

## Related References

- [`backtrace.md`](../backtrace.md) — core unwind pipeline, firmware build requirements, and cross-axis overview.
- [`rtos-adapter/rtthread.md`](../rtos-adapter/rtthread.md) — RT-Thread version verification, ISA scope, and heap probing.
- [`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md) — RT-Thread QEMU targets and unwind testcases.
