"""RT-Thread task seed and exception context resolution through GDB."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from core.backtrace.scheduler_seed import SchedulerSeed
from core.backtrace.unwind import (
    ElfImage,
    SeedFrame,
    UnwindMetadata,
)
from core.backtrace.unwind_arm import (
    ArmSnapshot,
    FaultPrecision,
    arm_ccr_stkalign,
    arm_external_exception_limit,
    armv6m_vector_entry,
    armv7m_vector_entry,
    prepare_arm_handler_unwind,
    resolve_arm_irq_stack_bounds,
    resolve_arm_irq_stack_bounds_detail,
    resolve_armv6m_vector_limit,
)
from core.backtrace.unwind_arm import (
    arm_snapshot as _core_arm_snapshot,
)
from core.backtrace.unwind_gdb import (
    HandlerSetup,
    SchedulerHandlerContext,
    TaskUnwindContext,
    build_arm_scheduler_handler,
    read_armv8m_regs,
    selected_core,
)
from core.backtrace.unwind_gdb import live_seed_detail as _core_live_seed_detail
from core.backtrace.unwind_riscv import (
    RiscvSnapshot,
    prepare_riscv_handler_unwind,
    resolve_riscv_irq_stack_bounds_detail,
    u_xlen_mask,
)
from core.backtrace.unwind_riscv import (
    riscv_snapshot as _core_riscv_snapshot,
)
from core.backtrace.unwind_segments import (
    ExceptionHook,
    ExceptionTransitionContext,
)
from core.gdb_bridge import (
    arch_or_default,
    eval_identifier,
    linker_symbol_address,
    read_bytes,
    read_int,
    value_address,
)
from core.gdb_layout import member_offset
from core.presentation import BacktraceReport
from core.stack_frame_parser import StackContextSelection, armv8m_psplim_valid
from rtthread.adapter import Thread
from rtthread.backtrace.arm_scheduler_switch import (
    ARM_SCHEDULER_SYMBOLS,
)
from rtthread.backtrace.arm_scheduler_switch import (
    build_profile as build_scheduler_profile,
)
from rtthread.backtrace.arm_scheduler_switch import (
    classify_stage as classify_scheduler_stage,
)
from rtthread.backtrace.riscv_scheduler_switch import (
    build_riscv_profile as build_riscv_scheduler_profile,
)
from rtthread.backtrace.riscv_scheduler_switch import (
    classify_riscv_stage,
    riscv_pc_in_scheduler_symbol,
)
from rtthread.backtrace.scheduler_seed_arm import build_stage_seed
from rtthread.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
from rtthread.backtrace.unwind import (
    apply_hardfault_trampoline,
    decode_armv7em_saved_context,
    decode_armv8m_mainline_saved_context,
)
from rtthread.backtrace.unwind import (
    decode_saved_context as decode_backtrace_context,
)
from rtthread.navigation import (
    read_irq_nest,
    read_irq_switch_flag,
    selected_cpu_id,
)
from rtthread.stack_frame_profile import (
    analyze_hardfault_trampoline,
    analyze_riscv_trap_profile,
)

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


def _apply_hardfault_trampoline(
    seed: SeedFrame,
    metadata: UnwindMetadata | None,
    exception_ident: str,
    base_hook: ExceptionHook,
) -> tuple[UnwindMetadata | None, ExceptionHook]:
    """Attach HardFault_Handler CFI rows and PSP software-frame compensation."""
    return apply_hardfault_trampoline(
        seed,
        metadata,
        exception_ident,
        base_hook,
        analyzer=analyze_hardfault_trampoline,
    )


def _live_seed_detail(
    arch: str,
    isa: str,
    root_pc: int | None,
    stack_low: int | None = None,
    stack_high: int | None = None,
    allow_fpu: bool = False,
) -> tuple[SeedFrame | None, str]:
    m_profile = isa in ("armv6-m", "armv7-m", "armv7e-m", "armv8-m.mainline")
    seed, reason = _core_live_seed_detail(
        arch,
        isa,
        root_pc=root_pc,
        require_exception_registers=m_profile,
        gdb_module=gdb,
    )
    if seed is None:
        return None, reason
    if isa == "armv7-a":
        try:
            status = int(gdb.newest_frame().read_register("cpsr"))
        except (gdb.error, AttributeError, RuntimeError, TypeError):
            return None, "live-registers-unavailable"
        if status & 0x1F not in (0x13, 0x1F):
            return None, "unsupported-exception-model"
    elif m_profile and not seed.exception_number and seed.sp != seed.process_sp:
        return None, "live-stack-selection-invalid"
    if isa == "armv8-m.mainline":
        try:
            frame = gdb.newest_frame()
            control = int(frame.read_register("control"))
            psplim = int(frame.read_register("psplim"))
        except (gdb.error, AttributeError, RuntimeError, TypeError):
            return None, "live-registers-unavailable"
        tz = read_int(eval_identifier("rt_trustzone_current_context"))
        if tz is None:
            return None, "port-configuration-unavailable"
        allowed_controls = (2, 6, 14) if allow_fpu else (2,)
        if (
            tz != 0
            or (psplim & 0x7) != 0
            or (not seed.exception_number and control not in allowed_controls)
        ):
            return None, "unsupported-extension-context"
        if not seed.exception_number:
            if not armv8m_psplim_valid(psplim, stack_low=stack_low, sp=seed.sp):
                return None, "unsupported-extension-context"
        elif (
            stack_low is None
            or stack_high is None
            or (
                seed.process_sp is not None
                and stack_low <= seed.process_sp <= stack_high
            )
        ) and not armv8m_psplim_valid(psplim, stack_low=stack_low, sp=seed.process_sp):
            return None, "unsupported-extension-context"
    return seed, reason


def arm_snapshot() -> tuple[ArmSnapshot | None, str]:
    return _core_arm_snapshot(gdb_module=gdb)


def riscv_snapshot(*, xlen: int = 32) -> tuple[RiscvSnapshot | None, str]:
    return _core_riscv_snapshot(xlen=xlen, gdb_module=gdb)


def riscv_call_args(xlen: int) -> tuple[int | None, int | None]:
    if gdb is None:
        return None, None
    mask = u_xlen_mask(xlen)
    try:
        frame = gdb.newest_frame()
        return (
            int(frame.read_register("a0")) & mask,
            int(frame.read_register("a1")) & mask,
        )
    except (gdb.error, AttributeError, RuntimeError, TypeError):
        return None, None


def _riscv_irq_stack_bounds(
    elf: ElfImage | None, *, hart_id: int = 0
) -> tuple[int, int, str] | None:
    return resolve_riscv_irq_stack_bounds_detail(
        symbol_lookup=linker_symbol_address,
        elf=elf,
        hart_id=hart_id,
    )


def _riscv_scheduler_decision(
    *,
    architecture: str,
    selection: StackContextSelection,
    elf: ElfImage | None,
    thread,
    current,
    low: int,
    high: int,
    metadata: UnwindMetadata | None = None,
) -> SchedulerSeed | tuple[str, str] | None:
    """Resolve active RISC-V scheduler/trap transitions or fail closed."""
    if elf is None:
        return None
    xlen = 64 if architecture == "riscv64" else 32
    profile, profile_reason = build_riscv_scheduler_profile(elf)
    flag = read_irq_switch_flag()
    snapshot, snapshot_reason = riscv_snapshot(xlen=xlen)
    if snapshot is None:
        if flag not in (None, 0):
            return (
                snapshot_reason,
                "live RISC-V registers are unavailable while a context switch is pending",
            )
        if profile is not None and flag is None:
            return (
                "scheduler-state-unavailable",
                "rt_thread_switch_interrupt_flag is not readable",
            )
        return None
    if profile is None:
        if (flag not in (None, 0)) or riscv_pc_in_scheduler_symbol(elf, snapshot.pc):
            return (
                profile_reason,
                "compiled RISC-V switch/trap code does not match a verified profile",
            )
        return None
    smp = bool(getattr(profile, "smp", False))
    if flag is None and not smp:
        return (
            "scheduler-state-unavailable",
            "rt_thread_switch_interrupt_flag is not readable",
        )
    stage = classify_riscv_stage(profile, snapshot.pc)
    if flag == 0 and stage is None:
        return None
    if isinstance(stage, str):
        return stage, "the stop is inside a transition function but not a proven stage"
    if (
        not smp
        and flag == 0
        and stage is not None
        and stage.name in ("trap-entry", "trap-dispatch")
        and current is not None
        and value_address(current) == thread.address
    ):
        # NOTE: Un-switched trap entry and ISR dispatch unwind through
        # prepare_riscv_handler_unwind so frames keep the ISR call chain.
        return None
    if (
        smp
        and stage is not None
        and stage.name in ("trap-entry", "trap-dispatch")
        and current is not None
        and value_address(current) == thread.address
    ):
        return None
    if smp and stage is None:
        return None
    from_ptr = None if smp else read_int(eval_identifier("rt_interrupt_from_thread"))
    to_ptr = None if smp else read_int(eval_identifier("rt_interrupt_to_thread"))
    sp_offset = member_offset("struct rt_thread", ("sp",))
    nest_count = read_irq_nest()
    hart_id = max(0, selected_cpu_id())
    irq_detail = _riscv_irq_stack_bounds(elf, hart_id=hart_id)
    irq_bounds = (irq_detail[0], irq_detail[1]) if irq_detail is not None else None
    live_a0 = snapshot.registers.get(10)
    live_a1 = snapshot.registers.get(11)
    if live_a0 is None or live_a1 is None:
        arg0, arg1 = riscv_call_args(xlen)
        if live_a0 is None:
            live_a0 = arg0
        if live_a1 is None:
            live_a1 = arg1
    outcome = build_riscv_stage_seed(
        profile,
        selection,
        stage,
        flag_value=flag,
        from_ptr=from_ptr,
        to_ptr=to_ptr,
        sp_offset=sp_offset,
        thread_addr=thread.address,
        thread_sp=thread.sp,
        thread_entry=thread.entry or None,
        current_addr=value_address(current) if current is not None else None,
        low=low,
        high=high,
        endian=arch_or_default()[1],
        read=read_bytes,
        snapshot=snapshot,
        nest_count=nest_count,
        irq_bounds=irq_bounds,
        live_a0=live_a0,
        live_a1=live_a1,
        metadata=metadata,
        thread_oncpu=thread.oncpu,
        selected_hart=hart_id,
    )
    if isinstance(outcome, str):
        return outcome, f"the pending RISC-V switch state refused unwind ({outcome})"
    return outcome


def _scheduler_decision(
    *,
    architecture: str,
    selection: StackContextSelection,
    elf: ElfImage | None,
    thread,
    current,
    low: int,
    high: int,
    metadata: UnwindMetadata | None = None,
) -> (
    SchedulerSeed
    | tuple[SchedulerSeed, SchedulerHandlerContext]
    | tuple[str, str]
    | None
):
    """Resolve active ARM M-profile or RISC-V scheduler transitions or fail closed."""
    if architecture in ("riscv32", "riscv64"):
        return _riscv_scheduler_decision(
            architecture=architecture,
            selection=selection,
            elf=elf,
            thread=thread,
            current=current,
            low=low,
            high=high,
            metadata=metadata,
        )
    if architecture not in ("armv6-m", "armv7-m", "armv7e-m", "armv8-m.mainline"):
        return None
    flag = read_int(eval_identifier("rt_thread_switch_interrupt_flag"))
    if flag is None:
        return (
            "scheduler-state-unavailable",
            "rt_thread_switch_interrupt_flag is not readable",
        )
    profile = build_scheduler_profile(elf)
    if profile is None and flag != 0:
        return (
            "scheduler-profile-unverified",
            "compiled ARM M-profile switch handlers do not match a verified profile",
        )
    snapshot, snapshot_reason = arm_snapshot()
    if snapshot is None:
        if flag != 0:
            return (
                snapshot_reason,
                "live registers are unavailable while a context switch is pending",
            )
        return None
    if profile is None:
        pc = snapshot.pc & ~1
        sym = elf.function_containing(pc) if elf is not None else None
        if sym is not None and sym.name in ARM_SCHEDULER_SYMBOLS:
            return (
                "scheduler-profile-unverified",
                "compiled ARM M-profile switch handlers do not match a verified profile",
            )
        return None
    stage = classify_scheduler_stage(profile, snapshot.pc)
    if flag == 0 and stage is None:
        return None
    irq_bounds: tuple[int, int] | None = None
    if (
        stage is not None
        and stage.function == "PendSV_Handler"
        and stage.name != "ambiguous"
    ):
        if snapshot.sp != snapshot.msp:
            return (
                "scheduler-handler-mode-unproven",
                "the live SP is not the handler MSP inside PendSV_Handler",
            )
        irq_bounds = resolve_arm_irq_stack_bounds(
            symbol_lookup=linker_symbol_address,
            read=read_bytes,
            isa=architecture,
            elf=elf,
            live_msp=snapshot.msp,
            task_bounds=(low, high),
        )
        if irq_bounds is None:
            return (
                "exception-stack-bounds-unavailable",
                "the interrupt stack span could not be resolved at PendSV_Handler",
            )
        if not irq_bounds[0] <= snapshot.msp <= irq_bounds[1]:
            return (
                "exception-stack-outside-bounds",
                "the live MSP is outside the resolved interrupt stack span",
            )
    stkalign = True if architecture == "armv6-m" else arm_ccr_stkalign(read=read_bytes)
    if stkalign is None:
        return (
            "exception-alignment-unavailable",
            "CCR.STKALIGN is not readable at a scheduler transition",
        )
    from_ptr = read_int(eval_identifier("rt_interrupt_from_thread"))
    to_ptr = read_int(eval_identifier("rt_interrupt_to_thread"))
    sp_offset = member_offset("struct rt_thread", ("sp",))
    psplim, control = (
        read_armv8m_regs(gdb) if architecture == "armv8-m.mainline" else (None, None)
    )
    outcome = build_stage_seed(
        profile,
        selection,
        flag_value=flag,
        from_ptr=from_ptr,
        to_ptr=to_ptr,
        sp_offset=sp_offset,
        thread_addr=thread.address,
        thread_sp=thread.sp,
        thread_entry=thread.entry or None,
        current_addr=value_address(current) if current is not None else None,
        low=low,
        high=high,
        endian=arch_or_default()[1],
        stkalign=stkalign,
        read=read_bytes,
        live_pc=snapshot.pc,
        live_sp=snapshot.sp,
        live_psp=snapshot.psp,
        live_exc=snapshot.xpsr & 0x1FF,
        live_regs=snapshot.registers,
        live_psplim=psplim,
        live_control=control,
    )
    if isinstance(outcome, str):
        return outcome, f"the pending switch state refused unwind ({outcome})"
    if (
        outcome is not None
        and stage is not None
        and stage.function == "PendSV_Handler"
        and irq_bounds is not None
    ):
        active_owner = (
            "old"
            if stage.name
            in ("pendsv-entry", "pendsv-save-pending", "pendsv-save-written")
            and from_ptr
            else "new"
        )
        if outcome.owner == active_owner:
            return (
                outcome,
                build_arm_scheduler_handler(
                    snapshot, stage_name=stage.name, bounds=irq_bounds
                ),
            )
    return outcome


@dataclass(frozen=True)
class TargetContext(TaskUnwindContext[Thread]):
    current: Any
    is_current: bool


def exit_pc() -> int | None:
    for exit_name in ("rt_thread_exit", "_thread_exit"):
        exit_value = eval_identifier(exit_name)
        if exit_value is not None:
            return value_address(exit_value)
    return None


def _resolve_live_seed(ctx: TargetContext) -> SeedFrame | BacktraceReport:
    thread = ctx.task
    selected = (
        selected_cpu_id() if ctx.selection.family == "riscv" else selected_core(gdb)
    )
    if thread.oncpu is not None and thread.oncpu != selected:
        return ctx.stop(
            "smp-no-context",
            f"thread runs on core {thread.oncpu}; the selected core "
            f"{selected} has no saved context for it",
            source="current",
        )
    if ctx.architecture == "armv8-m.mainline":
        seed, live_reason = _live_seed_detail(
            ctx.selection.family,
            ctx.architecture,
            thread.entry or None,
            ctx.low,
            ctx.high,
            ctx.selection.alt_context is not None,
        )
    else:
        seed, live_reason = _live_seed_detail(
            ctx.selection.family, ctx.architecture, thread.entry or None
        )
    if seed is None:
        return ctx.stop(
            live_reason,
            "the selected core's registers are not readable",
            source="current",
        )
    return seed


def _resolve_saved_seed(ctx: TargetContext) -> SeedFrame | BacktraceReport:
    thread = ctx.task
    context = ctx.selection.context
    if context is None:
        return ctx.stop(
            ctx.selection.reason, "no verified save profile", source="saved"
        )
    if thread.oncpu is not None:
        return ctx.stop(
            "smp-no-context",
            f"thread is running on core {thread.oncpu} and has no saved context",
            source="saved",
        )
    exit_value = eval_identifier("rt_thread_exit")
    exit_pc = value_address(exit_value) if exit_value is not None else None
    if ctx.selection.alt_context is not None and ctx.architecture in (
        "armv7e-m",
        "armv8-m.mainline",
    ):
        decode_pair = (
            decode_armv7em_saved_context
            if ctx.architecture == "armv7e-m"
            else decode_armv8m_mainline_saved_context
        )
        seed, reason = decode_pair(
            thread.sp,
            read_bytes,
            basic=context,
            fpu=ctx.selection.alt_context,
            endian=arch_or_default()[1],
            entry=thread.entry or None,
            stack_low=ctx.low,
            stack_high=ctx.high,
        )
    else:
        seed, reason = decode_backtrace_context(
            context,
            thread.sp,
            read_bytes,
            endian=arch_or_default()[1],
            entry=thread.entry or None,
            stack_low=ctx.low,
            stack_high=ctx.high,
        )
    if seed is None:
        return ctx.stop(
            reason,
            "the saved context is not readable or not proven"
            + (f" (exit {exit_pc:#x})" if exit_pc else ""),
            source="saved",
        )
    return seed


def resolve_target_seed(
    ctx: TargetContext,
) -> (
    tuple[
        SeedFrame,
        SchedulerSeed | None,
        str | None,
        FaultPrecision | None,
        SchedulerHandlerContext | None,
    ]
    | BacktraceReport
):
    raw_decision = _scheduler_decision(
        architecture=ctx.architecture,
        selection=ctx.selection,
        elf=ctx.metadata.elf if ctx.metadata is not None else None,
        thread=ctx.task,
        current=ctx.current,
        low=ctx.low,
        high=ctx.high,
        metadata=ctx.metadata,
    )
    scheduler_handler: SchedulerHandlerContext | None = None
    if isinstance(raw_decision, tuple):
        first, second = raw_decision
        if isinstance(first, str) and isinstance(second, str):
            return ctx.stop(first, second, source="none")
        assert isinstance(first, SchedulerSeed) and not isinstance(second, str)
        scheduler_decision, scheduler_handler = first, second
    else:
        scheduler_decision = raw_decision
    if scheduler_decision is not None:
        scheduler_note = (
            f"scheduler stage {scheduler_decision.stage} "
            f"({scheduler_decision.owner}): {scheduler_decision.evidence}"
        )
        return (
            scheduler_decision.seed,
            scheduler_decision,
            scheduler_note,
            scheduler_decision.fault,
            scheduler_handler,
        )
    seed_or_err = (
        _resolve_live_seed(ctx) if ctx.is_current else _resolve_saved_seed(ctx)
    )
    if isinstance(seed_or_err, BacktraceReport):
        return seed_or_err
    return seed_or_err, None, None, None, None


def _prepare_arm_handler(
    ctx: TargetContext, seed: SeedFrame
) -> HandlerSetup | BacktraceReport:
    if seed.process_sp is None or not ctx.low <= seed.process_sp <= ctx.high:
        return ctx.stop(
            "exception-task-context-conflict",
            "the live PSP does not belong to the requested thread",
        )
    elf = ctx.metadata.elf if ctx.metadata is not None else None
    setup = prepare_arm_handler_unwind(
        seed,
        ctx.architecture,
        scheduler_running=lambda: ctx.current is not None,
        irq_stack_bounds=lambda: resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=linker_symbol_address,
            read=read_bytes,
            isa=ctx.architecture,
            elf=elf,
            live_msp=seed.sp,
            task_bounds=(ctx.low, ctx.high),
        ),
        capacity_reader=(
            lambda: resolve_armv6m_vector_limit(
                symbol_lookup=linker_symbol_address, read=read_bytes, elf=elf
            )
        )
        if ctx.architecture == "armv6-m"
        else (
            lambda: arm_external_exception_limit(
                read=read_bytes, elf=elf, symbol_lookup=linker_symbol_address
            )
        ),
        stkalign_reader=lambda: arm_ccr_stkalign(read=read_bytes),
        vector_entry_reader=(
            lambda number: armv6m_vector_entry(
                number, read=read_bytes, elf=elf, symbol_lookup=linker_symbol_address
            )
        )
        if ctx.architecture == "armv6-m"
        else (
            lambda number: armv7m_vector_entry(
                number, read=read_bytes, elf=elf, symbol_lookup=linker_symbol_address
            )
        ),
        read=read_bytes,
    )
    if isinstance(setup, tuple):
        return ctx.stop(*setup)
    task_segment = ctx.task_segment()
    new_meta, hook = _apply_hardfault_trampoline(
        setup.seed, ctx.metadata, setup.exception_segment.ident, setup.exception_hook
    )
    return replace(
        HandlerSetup.exception_stack(
            setup, task_segment, new_meta, stkalign=setup.stkalign
        ),
        hook=hook,
    )


def _prepare_riscv_handler(
    ctx: TargetContext,
    seed: SeedFrame,
    fault: FaultPrecision | None,
    *,
    scheduler_decision,
    exit_pc: int | None,
) -> HandlerSetup | BacktraceReport:
    thread = ctx.task
    elf_image = ctx.metadata.elf if ctx.metadata is not None else None
    switch_flag = read_irq_switch_flag()
    pending_trap_owner = (
        scheduler_decision is not None
        and scheduler_decision.owner == "old"
        and scheduler_decision.stage
        in ("trap-entry", "trap-dispatch", "pending-before-trap-epilogue")
    )
    if (ctx.is_current and scheduler_decision is None) or pending_trap_owner:
        span = analyze_riscv_trap_profile(elf_image) if elf_image is not None else None
        hart_id = max(0, selected_cpu_id())
        irq_bounds = _riscv_irq_stack_bounds(elf_image, hart_id=hart_id)
        nest_count = read_irq_nest()
        in_isr_stack = (
            irq_bounds is not None and irq_bounds[0] <= seed.sp <= irq_bounds[1]
        )
        in_trap_span = span is not None and (
            seed.pc == span.entry
            or span.entry <= seed.pc < span.exit_end
            or span.refused_reason(seed.pc) is not None
        )
        if in_isr_stack or in_trap_span or bool(nest_count):
            if switch_flag and not pending_trap_owner:
                smp_profile = (
                    build_riscv_scheduler_profile(elf_image)[0]
                    if isinstance(elf_image, ElfImage)
                    else None
                )
                if smp_profile is None or not smp_profile.smp:
                    return ctx.stop(
                        "scheduler-transition-unproven",
                        "rt_thread_switch_interrupt_flag is active during RISC-V trap",
                    )
            if span is None:
                return ctx.stop(
                    "exception-model-unverified",
                    "the compiled RISC-V trap_entry could not be verified from ELF",
                )
            xlen = 64 if ctx.architecture == "riscv64" else 32
            snap, snap_reason = riscv_snapshot(xlen=xlen)
            if snap is None:
                return ctx.stop(
                    snap_reason, "live RISC-V exception CSRs are not readable"
                )
            if span.layout.epc_offset is None and nest_count is None:
                return ctx.stop(
                    "exception-context-unproven",
                    "rt_interrupt_nest is unreadable with deferred mepc storage",
                )
            task_segment = ctx.task_segment()
            mask = u_xlen_mask(xlen)
            endian = arch_or_default()[1]

            def _resolve_rtt_trap_frame(
                context: ExceptionTransitionContext,
            ) -> int | str:
                s0 = context.registers.get(8)
                return "exception-frame-missing" if s0 is None else (s0 & mask)

            setup = prepare_riscv_handler_unwind(
                snap,
                root_pc=exit_pc if exit_pc is not None else (thread.entry or None),
                root_reason="task-exit" if exit_pc is not None else "task-entry",
                span=span,
                task_segment=task_segment,
                irq_stack_bounds=lambda: irq_bounds,
                nest_count=nest_count,
                endian=endian,
                task_frame_resolver=_resolve_rtt_trap_frame,
                elf=elf_image,
                read=read_bytes,
            )
            if isinstance(setup, tuple):
                return ctx.stop(*setup)
            return HandlerSetup.exception_stack(setup, task_segment, ctx.metadata)
    elif switch_flag and scheduler_decision is None:
        smp_profile = (
            build_riscv_scheduler_profile(elf_image)[0]
            if isinstance(elf_image, ElfImage)
            else None
        )
        if smp_profile is None or not smp_profile.smp:
            sp_offset = member_offset("struct rt_thread", ("sp",))
            from_thread = read_int(eval_identifier("rt_interrupt_from_thread"))
            if sp_offset is not None and from_thread == thread.address + sp_offset:
                return ctx.stop(
                    "scheduler-transition-unproven",
                    "thread has a pending RISC-V interrupt context switch",
                )
    return HandlerSetup(seed, fault, metadata=ctx.metadata)


def prepare_handler_setup(
    ctx: TargetContext,
    seed: SeedFrame,
    fault: FaultPrecision | None,
    *,
    scheduler_decision: SchedulerSeed | None,
    exit_pc: int | None,
    scheduler_handler: SchedulerHandlerContext | None = None,
) -> HandlerSetup | BacktraceReport:
    if scheduler_handler is not None:
        task_segment = ctx.task_segment()
        return HandlerSetup.process_stack(
            seed, fault, task_segment, ctx.metadata, scheduler_handler
        )
    if seed.exception_number:
        return _prepare_arm_handler(ctx, seed)
    if ctx.selection.family == "riscv":
        return _prepare_riscv_handler(
            ctx,
            seed,
            fault,
            scheduler_decision=scheduler_decision,
            exit_pc=exit_pc,
        )
    return HandlerSetup(seed, fault, metadata=ctx.metadata)
