# RT-Thread Boundaries

RT-Thread version verification, ISA scope, heap manager probing, and backtrace
exclusions. Cross-RTOS operational limits live in
[`boundary.md`](../boundary.md); RT-Thread firmware fixtures live in
[`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md).

## RT-Thread version and ISA scope

Accepts versions `3.1.0–3.1.5` and `4.0.0–4.1.1` across **Armv6-M**, **Armv7-M**,
**Armv7E-M**, **Armv8-M Mainline**, **Armv7-A**, **RV32**, and **RV64**: `3.1.x`
covers Armv7-A (`cortex-a9`, where `ObjectType` `Null` exists only prior to
`3.1.3`) and lacks verified saved-context unwinding beyond `stackpc` or RV64
support; `4.0.x–4.1.1` cover Armv6-M/Armv7-M/Armv7E-M/Armv8-M Mainline/Armv7-A,
RV32 (`4.0.5`), and RV64 (`4.0.4–4.1.1`). Armv8-M Baseline is unsupported.

Version verification checks explicit `X.Y.Z` input against the supported
ranges, confirms target presence via RT-Thread core symbols (overridable only with
`--allow-unverified`), and probes target version constants in `rt_thread_init`'s
compilation unit (`RT_VERSION`/`RT_SUBVERSION`/`RT_REVISION` triplet first to
cover `3.1.x`, then packed-hex/decimal `RT_VER_NUM`, `RTTHREAD_VERSION`, or
`gdr_rtthread_version_num`). Any detected mismatch refuses initialization
(`version_mismatch`); if markers match without exported version macros,
`gdr probe` reports `undetected` and `gdr init` accepts the user version with an
unverified-version warning.

## Probed heap managers

Because `small_mem`, `slab`, and `memheap` use distinct block headers, heap
walks dispatch from the probed heap manager type and render missing counters as
`N/A` rather than `0`.

## RT-Thread backtrace matrix

| ISA / Target | Saved / Live task | Unstarted task | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition stop | SMP / MPU / FPU | Primary exclusion / gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`, `4.0.5`) | Integer Thumb-1 (`EHABI`/`CFI`/`leaf`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick, 8B-aligned | Unsupported | `rt_hw_context_switch_to`, PendSV stages, `switch-return` | — | Cortex-M0+ & relocated VTOR unverified |
| Armv7-M (`mps2-an385`, `4.0.5`) | Integer (`EHABI`/`CFI`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick, `STKALIGN` | Precise CFSR/HFSR + `HardFault_Handler` trampoline | First-start, PendSV save/restore, `switch-return` | — | Vector capacity `<=47` |
| Armv7E-M (`mps2-an386`: `soft`/`softfp`/`fpu`) | Integer (36B `soft`) + basic/204B FPU (`softfp`/`fpu`, including VFP `d8-d15` EHABI/CFI callee-saves; `-O0`/`-Og`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick, extended FPU lazy stacking (`softfp`/`fpu`) | Precise CFSR/HFSR + trampoline | Verified M4 integer/`M4F` first-start, PendSV, `switch-return` | FPU (`softfp`/`fpu`) | Missing `FPCCR` -> `exception-fp-state-unavailable`; unverified profiles refused |
| Armv8-M Mainline (`mps2-an505`: integer/`fpu`) | Integer (80B) + basic/216B FPU (`fpu`, including VFP `d8-d15` EHABI/CFI callee-saves; `-O0`/`-Og`), single-Secure `tz=0`, valid `PSPLIM`, priv `CONTROL` | Saved + `first-start` / PendSV restore | Single, nested, SysTick, `STKALIGN`, extended FPU lazy stacking (`fpu`) | Precise CFSR/HFSR + trampoline (`DACCVIOL` unavailable on AN505) | CM33 integer/`fpu` first-start, PendSV, `switch-return` | FPU (`fpu`) | Non-secure TZ returns, invalid/unaligned `PSPLIM`, unprivileged contexts, SMP, Baseline refused |
| Armv7-A (`cortex-a9`, `4.0.5`) | Integer SMP/signal/LWP (`EHABI`; no FP fallback) | Saved context only | Refused | Refused | Unsupported | Kernel LWP context | `3.1.x` has no verified saved-context layout beyond `stackpc` |
| RV32 (`E310`, `4.0.5`) & RV64 (`virt64`, `4.0.4–4.1.1`) | Integer `ilp32`/`lp64` (`CFI`/`leaf`; full 31-GPR live seed; `-mrelax` safe; `-O0`/`-Og`) | Saved + switch / trap / restore stages | M-mode direct `mtvec` (`E310` `deferred-mepc`; `virt64` `stacked-epc`) | Unsupported (`exception-model-unverified`) | `rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry` prologue/epilogue (`from`/`to`), `exit`/`spurious_interrupt` | — | `E310` nested trap `>1` (`nested-trap-epc-unproven`), `RT_USING_SMP`, `rt_signal_check`, RV FPU saved-context frames, vendor IRQs refused |

Because `rt_thread.entry` persists in the TCB and `rt_hw_stack_init` fills
initial callee-saved register slots with `0xDEADBEEF`, `source=unstarted` is
proven whenever saved or restored `PC == entry` and those initial callee-saved
register slots still hold `0xDEADBEEF` (without this register check, a running
thread whose PC happens to be at `entry` would be misclassified as unstarted).
On RISC-V E310 (`rv32`), `mepc` is not saved on prologue entry, so nested
interrupts (`rt_interrupt_nest > 1` in dispatch or `> 0` in
prologue/epilogue/`spurious_interrupt`) overwrite `mepc` and fail closed with
`nested-trap-epc-unproven`.
