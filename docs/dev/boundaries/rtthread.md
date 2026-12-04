# RT-Thread Boundaries

RT-Thread version verification, ISA scope, heap manager probing, and backtrace
exclusions. Cross-RTOS operational limits live in
[`boundary.md`](../boundary.md); RT-Thread firmware fixtures live in
[`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md).

## RT-Thread version and ISA scope

Accepts versions `3.1.0–3.1.5` and `4.0.0–4.1.1` across **Armv6-M**, **Armv7-M**,
**Armv7E-M**, **Armv8-M Mainline**, **Armv7-A**, **RV32**, and **RV64**: `3.1.x`
covers Armv7-A (`cortex-a9`, where `ObjectType` `Null` exists only prior to
`3.1.3`) and lacks verified saved-context unwinding beyond saved-PC projection
or RV64 support; `4.0.x–4.1.1` cover Armv6-M/Armv7-M/Armv7E-M/Armv8-M Mainline/Armv7-A,
RV32 (`4.0.5`), and RV64 (`4.0.4–4.1.1`). Armv8-M Baseline is unsupported.

GCC `-Os`, `-O2`, and `-O3` builds are supported with
`-fno-lto -g3 -gdwarf-4 -funwind-tables` (see
[`backtrace.md`](../backtrace.md#recommended-build-options)); closed-loop
optimization lanes cover Armv7-M (`-Os`), Armv8-M Mainline FPU (`-Os`), and
RV32 (`-O2`) (see
[`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md#optimization-lanes)).
Subsystem probing checks init, dynamic-creation, and lookup APIs alongside
guarded kernel DWARF structs and SMP thread/CPU markers so `--gc-sections`
builds that omit `rt_*_init` or `rt_cpu_index` retain their tables and
`rtt check` diagnostics without false positives on disabled subsystems.

Version verification checks explicit `X.Y.Z` input against the supported
ranges, confirms target presence via RT-Thread core symbols (overridable only
with `--allow-unverified`), and probes target version constants in
`rt_thread_init`'s compilation unit (`RT_VERSION`/`RT_SUBVERSION`/`RT_REVISION`
triplet first to cover `3.1.x`, then packed-hex/decimal `RT_VER_NUM`,
`RTTHREAD_VERSION`, or `gdr_rtthread_version_num`). Any detected mismatch
refuses initialization (`version_mismatch`); if markers match without exported
version macros, `gdr probe` reports `undetected` and `gdr init` accepts the
user version with an unverified-version warning.

## Probed heap managers

Because `small_mem`, `slab`, and `memheap` use distinct block headers, heap
walks dispatch from the probed heap manager type and render missing counters as
`N/A` rather than `0`.

## RT-Thread backtrace matrix

| ISA / Target | Saved / Live task | Unstarted task | IRQ / Trap cross-stack | Fault cross-stack | Scheduler transition stop | SMP / MPU / FPU | Primary exclusion / gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M (`microbit`, `4.0.5`) | Integer Thumb-1 (`EHABI`/`CFI`/`leaf`/`epilogue`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick | Unsupported | `rt_hw_context_switch_to`, PendSV stages, `switch-return` | — | Cortex-M0+ & relocated VTOR unverified |
| Armv7-M (`mps2-an385`, `4.0.5`) | Integer (`EHABI`/`CFI`/`leaf`/`epilogue`; live QEMU `-O0`/`-Os`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick | Precise faults + `HardFault_Handler` trampoline | First-start, PendSV save/restore, `switch-return` | — | Bounded external vector capacity |
| Armv7E-M (`mps2-an386`: `soft`/`softfp`/`fpu`) | Integer (`soft`) + basic/extended FPU (`softfp`/`fpu`, including VFP callee-saves and epilogue recovery; live QEMU `-O0`) | Saved + `first-start` / PendSV restore | Single, nested, SysTick, extended FPU lazy stacking (`softfp`/`fpu`) | Precise faults + trampoline | Verified M4 integer/`M4F` first-start, PendSV, `switch-return` | FPU (`softfp`/`fpu`) | Unavailable FPU state -> `exception-fp-state-unavailable`; unverified profiles refused |
| Armv8-M Mainline (`mps2-an505`: integer/`fpu`) | Integer + basic/extended FPU (`fpu`, including VFP callee-saves and epilogue recovery; live QEMU `-O0`/`-Os`), single-Secure `tz=0`, valid stack limit, privileged control state | Saved + `first-start` / PendSV restore | Single, nested, SysTick, extended FPU lazy stacking (`fpu`) | Precise faults + trampoline (`DACCVIOL` unavailable on AN505) | CM33 integer/`fpu` first-start, PendSV (secure FP control state admitted only alongside active FPU context), `switch-return` | FPU (`fpu`) | Non-secure TZ returns, invalid/unaligned stack limits, unprivileged or non-FPU secure-FP control states, SMP, Baseline refused |
| Armv7-A (`cortex-a9`, `4.0.5`) | Integer SMP/signal/LWP (`EHABI`/`CFI`/`epilogue`; no FP fallback) | Saved context only (`4.0.0` zero-filled slots remain `saved`) | Refused | Refused | Unsupported | Kernel LWP context | `3.1.x` has no verified saved-context layout beyond saved-PC projection |
| RV32 (`E310`, `4.0.5`) & RV64 (`virt64`, `4.0.4–4.1.1`) | Integer `ilp32`/`lp64` (`CFI`/`leaf`, linker-relaxation safe; live QEMU `-O0` plus `rv32` `-O2`) | Saved + switch / trap / restore stages | M-mode direct or vectored trap dispatch (`E310` deferred EPC; `virt64` stacked EPC with saved Machine-mode status verification) | Unsupported (`exception-model-unverified`) | `rt_hw_context_switch_to`, `rt_hw_context_switch`, `trap_entry`, `rt_hw_context_switch_exit`, `spurious_interrupt` | — | `E310` nested trap (`nested-trap-epc-unproven`), `RT_USING_SMP`, `rt_signal_check`, RV FPU saved contexts, vendor IRQs refused |

Because `rt_thread.entry` persists in the TCB and `rt_hw_stack_init` fills
initial saved slots with the port's unstarted sentinel (except `4.0.0`
`cortex-a9`, whose zero-filled slots stay `source=saved`), `source=unstarted`
requires both an entry-PC match and intact initial sentinel values so running
threads stopped at `entry` are never misclassified as unstarted. On Armv8-M
Mainline (`mps2-an505`), scheduler transitions admit secure floating-point
control state only when both the FPU port profile and active floating-point
context hold; integer-only profiles, unprivileged contexts, and reserved
control states fail closed with `unsupported-extension-context`. On RISC-V
E310 (`rv32`), nested traps fail closed with `nested-trap-epc-unproven`. On
RV64 `virt64`, post-save trap handler stops validate Machine-mode status from
the saved trap frame when the handler clears live status before return, while
raw trap entry and non-Machine live status still fail closed with
`unsupported-exception-model`.
