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
| Armv8-M Mainline (`mps2-an505`: integer/`fpu`) | Integer + basic/extended FPU (`fpu`, including VFP callee-saves and epilogue recovery; live QEMU `-O0`/`-Os`), single-Secure `tz=0`, valid stack limit, privileged control state | Saved + `first-start` / PendSV restore | Single, nested, SysTick, extended FPU lazy stacking (`fpu`) | Precise faults + trampoline (`DACCVIOL` unavailable on AN505) | CM33 integer/`fpu` first-start, PendSV (secure FP control state admitted only alongside active FPU context), `switch-return` | FPU (`fpu`) | Non-secure TZ returns, invalid/unaligned stack limits, unprivileged or non-FPU secure-FP control states, SMP, Baseline refused |
| Armv7-A (`cortex-a9`, `4.0.5`) | Integer SMP/signal/LWP (`EHABI`/`CFI`/`epilogue`; no FP fallback; live QEMU `-O0`/`-O2`) | Saved context only (`4.0.0` zero-filled slots remain `saved`) | Refused | Refused | Unsupported | Kernel LWP context (`_cpus` SMP globals on 4.x; cross-core refusal unit-tested, no live multi-core lane) | `3.1.x` has no verified saved-context layout beyond saved-PC projection |
| RV32 (`E310`, `4.0.5`) & RV64 (`virt64`, `4.0.4–4.1.1`) | Integer `ilp32`/`lp64` (`CFI`/`leaf`, linker-relaxation safe; live QEMU `-O0`, `rv32` `-O2`, `rv64` `-Os`) | Saved + switch / trap / restore stages | M-mode direct or vectored trap dispatch (`E310` deferred EPC; `virt64` stacked EPC with saved Machine-mode status verification) | No live fault fixture (unmodeled causes -> `exception-frame-type-unproven`; unverified `trap_entry` -> `exception-model-unverified`) | `rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry`, `rt_hw_context_switch_exit`, `spurious_interrupt` | — | `E310` nested trap (`nested-trap-epc-unproven`), `RT_USING_SMP`, `rt_signal_check`, RV FPU saved contexts, vendor IRQs refused |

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

## Related References

- [`backtrace.md`](../backtrace.md) — core unwind pipeline, firmware build requirements, and cross-axis overview.
- [`rtos-adapter/rtthread.md`](../rtos-adapter/rtthread.md) — RT-Thread version verification, ISA scope, and heap probing.
- [`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md) — RT-Thread QEMU targets and unwind testcases.
