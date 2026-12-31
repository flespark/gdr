# Spec Delta

## Purpose

Define observable backtrace behavior for RT-Thread RISC-V `RT_USING_SMP` (`virt64` `-smp 2`) multi-core inspection, per-hart M-mode trap cross-stack unwinding, SMP scheduler-transition classification (`rt_cpus_lock_status_restore`, `rt_scheduler_do_irq_switch`, `rt_hw_context_switch_interrupt`), and controlled `rt_signal_check` signal-frame injection handling.

## ADDED Requirements

### Requirement: RT-Thread RISC-V SMP Multi-Core Inspection and Per-Hart Bounds

On an RT-Thread RISC-V `RT_USING_SMP` target, GDR MUST read selected-hart state (`current_thread`, `irq_nest`, `irq_switch_flag`) from `_cpus[hart]` using `mhartid` (falling back to GDB's selected thread index), MUST bound that hart's IRQ stack to `[__stack_start__ + hart * __STACKSIZE__, __stack_start__ + (hart + 1) * __STACKSIZE__)`, and MUST fail closed with `smp-no-context` for threads running on non-selected harts without switching inferiors.

#### Scenario: Selected hart active thread unwinds live while remote hart active thread returns smp-no-context

- **WHEN** a dual-core RT-Thread `rv64` `4.1.1` `smp` (`-smp 2`) target halts with distinct threads actively running on hart `0` and hart `1` while GDB selects hart `0`
- **THEN** `rtt bt` on hart `0`'s active thread unwinds from live registers (`source="current"`, `complete=true`), switched-out threads unwind from saved frames (`source="saved"`, `complete=true`), and `rtt bt` on hart `1`'s active thread returns `complete=false` with `stop_reason="smp-no-context"`

#### Scenario: Per-hart M-mode IRQ and precise fault cross from the selected hart's interrupt stack to the interrupted thread

- **WHEN** a dual-core RT-Thread `rv64` `4.1.1` `smp` target halts inside an M-mode timer/IPI interrupt or precise synchronous fault on hart `h`
- **THEN** GDR verifies `sp` lies inside `[__stack_start__ + h * __STACKSIZE__, __stack_start__ + (h + 1) * __STACKSIZE__)`, recovers the saved trap frame via `s0`, and unwinds into the interrupted thread (`complete=true`, `stop_reason="task-exit"` or `"synchronous-fault"`)

### Requirement: RT-Thread RISC-V SMP Scheduler and IRQ-Switch Transition Verification

When an RT-Thread RISC-V ELF compiles `RT_USING_SMP` switch and trap paths, GDR MUST verify `rt_hw_context_switch_to`, `rt_hw_context_switch`, `rt_hw_context_switch_interrupt` (`call rt_cpus_lock_status_restore`), and `trap_entry` (`call rt_scheduler_do_irq_switch`), MUST honor SMP's deferred `_cpus[hart].current_thread` update until `rt_cpus_lock_status_restore` completes, and MUST fail closed on mismatched sequences or ambiguous ownership.

#### Scenario: SMP cooperative context switch classifies outgoing and incoming owners across rt_cpus_lock_status_restore

- **WHEN** an RT-Thread `rv64` `4.1.1` `smp` target halts inside `rt_hw_context_switch` before `LOAD sp, (a1)`, after `LOAD sp, (a1)` prior to `rt_cpus_lock_status_restore`, inside `rt_cpus_lock_status_restore`, or inside `rt_hw_context_switch_exit`
- **THEN** GDR attributes pre-load stops to the outgoing thread (`old`, matching `_cpus[hart].current_thread` and `a0 == &from->sp`), attributes post-load and `rt_cpus_lock_status_restore` stops (verified via CFI linkage) to the incoming thread (`new`, matching `a2`/`a0 == to_thread` and `to_thread->oncpu == hart`), and unwinds cleanly to `task-exit`

#### Scenario: SMP IRQ-triggered context switch unwinds across trap_entry, rt_scheduler_do_irq_switch, and rt_hw_context_switch_interrupt

- **WHEN** an RT-Thread `rv64` `4.1.1` `smp` target halts at `trap_entry` post-leave `call rt_scheduler_do_irq_switch`, inside `rt_scheduler_do_irq_switch`, or inside `rt_hw_context_switch_interrupt`
- **THEN** GDR proves the interrupted outgoing thread's saved frame on its stack before `*to` is loaded and the incoming thread's saved frame after `LOAD sp, 0(a2)`, failing closed if stack linkage or thread ownership is ambiguous

#### Scenario: SMP first-start classifies an unstarted thread before _cpus[hart].current_thread is populated

- **WHEN** an RT-Thread `rv64` `4.1.1` `smp` target halts in `rt_hw_context_switch_to` on first scheduler start while `_cpus[hart].current_thread` is still `NULL`
- **THEN** GDR proves ownership from `a0 == &to_thread->sp` / `a1 == to_thread` (or `sp == to_thread->sp` after `LOAD sp, (a0)`) and `to_thread->oncpu == hart`, validates the initial `0xdeadbeef`-filled saved frame against `to_thread->entry`, and reports `source="unstarted"`, `complete=true`

### Requirement: Controlled RT-Thread RISC-V SMP `rt_signal_check` Exit Handling

When an RT-Thread RISC-V `RT_USING_SMP` ELF includes the `RT_USING_SIGNALS` preamble in `rt_hw_context_switch_exit`, GDR MUST verify the per-hart IRQ stack switch and `call rt_signal_check` / `mv sp, a0` sequence, MUST recover the thread's saved frame across pre-call, verified in-call, and unchanged-return stops, and MUST validate any signal-injected frame (`_signal_entry`, `ra == 0`, in-bounds saved `a0`) or fail closed with `scheduler-signal-context-unproven`.

#### Scenario: No-signal rt_hw_context_switch_exit preamble preserves incoming thread unwind

- **WHEN** an RT-Thread `rv64` `4.1.1` `smp` target compiled with `RT_USING_SIGNALS` halts before `call rt_signal_check`, inside `rt_signal_check`, or at `mv sp, a0` when no signal is pending (`a0 == thread->sp`)
- **THEN** GDR recovers the incoming thread's intact saved frame from `a0` (or verified per-hart IRQ-stack CFI linkage) and unwinds cleanly to `task-exit`

#### Scenario: Signal-injected frame returned by rt_signal_check validates _signal_entry and unwinds safely

- **WHEN** `rt_signal_check` injects a new signal frame (`a0 != thread->sp`) for a pending signal and execution halts at `mv sp, a0` or subsequent restore instructions in `rt_hw_context_switch_exit`
- **THEN** GDR verifies `epc == _signal_entry`, `ra == 0`, and saved `a0` within thread stack bounds, emitting a verified seed rooted at `_signal_entry` rather than failing with `scheduler-saved-sp-inconsistent`

#### Scenario: Corrupted or unverified a0 return from rt_signal_check fails closed

- **WHEN** execution halts at `mv sp, a0` with `a0 != thread->sp` and the frame at `a0` fails `_signal_entry`, `ra == 0`, or stack-bounds verification
- **THEN** GDR refuses the unwind fail-closed with `scheduler-signal-context-unproven`

### Requirement: RT-Thread RISC-V SMP Coverage Axis Classification

GDR MUST classify every RISC-V SMP cell distinctly across `Supported`, `Excluded (Halted-target contract)`, `Excluded (Upstream port limit)`, and `Deferred` categories, keeping UP and SMP profile verification mutually exclusive and failing closed on partial or unsupported combinations.

#### Scenario: UP and SMP profile verification remains mutually exclusive across adapters and ports

- **WHEN** GDR builds a RISC-V scheduler profile on an RT-Thread UP ELF (`rt_current_thread` + `rt_thread_switch_interrupt_flag`), an RT-Thread SMP ELF (`_cpus` + `rt_cpus_lock_status_restore` + `rt_scheduler_do_irq_switch`, with optional `ARCH_RISCV_FPU` and `RT_USING_SIGNALS`), a hybrid/partial symbol ELF, a FreeRTOS SMP-flagged RISC-V ELF, or an `e310` SMP ELF
- **THEN** RT-Thread UP selects the UP profile, RT-Thread `virt64` SMP selects the SMP profile (with non-selected harts returning `smp-no-context` and cross-`_signal_entry` return unwinding deferred), and hybrid, FreeRTOS RISC-V SMP, or `e310` SMP images fail closed
