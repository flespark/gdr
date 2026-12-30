"""FreeRTOS task seed and exception context resolution through GDB."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from core.adapter import active
from core.backtrace.unwind import (
    ElfImage,
    SeedFrame,
    UnwindMetadata,
)
from core.backtrace.unwind_arm import (
    ArmSnapshot as _ArmSnapshot,
)
from core.backtrace.unwind_arm import (
    FaultPrecision,
    prepare_arm_handler_unwind,
    resolve_arm_irq_stack_bounds,
    resolve_arm_irq_stack_bounds_detail,
    resolve_armv6m_vector_limit,
)
from core.backtrace.unwind_arm import (
    arm_capacity_exception_guard as _capacity_exception_guard,
)
from core.backtrace.unwind_arm import (
    arm_ccr_stkalign as _core_ccr_stkalign,
)
from core.backtrace.unwind_arm import (
    arm_exception_guard as _exception_guard,
)
from core.backtrace.unwind_arm import (
    arm_external_exception_limit as _core_external_exception_limit,
)
from core.backtrace.unwind_arm import (
    arm_snapshot as _core_arm_snapshot,
)
from core.backtrace.unwind_arm import (
    armv6m_vector_entry as _core_armv6m_vector_entry,
)
from core.backtrace.unwind_arm import (
    armv7m_vector_entry as _core_armv7m_vector_entry,
)
from core.backtrace.unwind_gdb import (
    HandlerSetup,
    SchedulerHandlerContext,
    TaskUnwindContext,
    build_arm_scheduler_handler,
    cached_unwind_metadata,
    read_armv8m_regs,
    selected_core,
)
from core.backtrace.unwind_gdb import (
    live_seed_detail as _core_live_seed_detail,
)
from core.backtrace.unwind_riscv import (
    RiscvSnapshot as _RiscvSnapshot,
)
from core.backtrace.unwind_riscv import (
    decode_riscv_mcause as _decode_riscv_mcause,
)
from core.backtrace.unwind_riscv import (
    prepare_riscv_handler_unwind,
    resolve_riscv_irq_stack_bounds_detail,
    riscv_fault_precision,
)
from core.backtrace.unwind_riscv import (
    riscv_snapshot as _core_riscv_snapshot,
)
from core.backtrace.unwind_segments import (
    StackSegment,
)
from core.elf import is_clone_symbol
from core.gdb_bridge import (
    arch_or_default,
    array_item,
    eval_identifier,
    linker_symbol_address,
    loaded_object_path,
    read_bytes,
    read_int,
    read_uint_at,
    type_size,
    value_address,
)
from core.presentation import BacktraceReport
from core.stack_frame_parser import SavedStackContext, read_slot
from freertos.adapter import FreeRtosTask
from freertos.backtrace.arm_scheduler_switch import (
    ARM_SCHEDULER_SYMBOLS,
    classify_stage,
)
from freertos.backtrace.arm_scheduler_switch import (
    build_profile as build_scheduler_profile,
)
from freertos.backtrace.riscv_scheduler_switch import (
    build_riscv_profile as build_riscv_scheduler_profile,
)
from freertos.backtrace.riscv_scheduler_switch import (
    classify_riscv_stage,
    riscv_pc_in_scheduler_symbol,
)
from freertos.backtrace.riscv_trap_profile import analyze_riscv_trap_profile
from freertos.backtrace.scheduler_seed_arm import build_stage_seed
from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
from freertos.backtrace.switch_runtime import (
    resolve_arm_switch_runtime_stage,
    resolve_riscv_switch_runtime_stage,
)
from freertos.backtrace.unwind import (
    MpuSyscallContext,
    compose_mpu_syscall_bridge,
    decode_cm4f_saved_context,
    decode_cm33_saved_context,
    decode_riscv_saved_context,
    mpu_syscall_active,
    validate_armv8m_live_registers,
    validate_saved_mpu_syscall_seed,
)
from freertos.backtrace.unwind import (
    decode_saved_context as decode_backtrace_context,
)
from freertos.navigation import (
    saved_context_bounds,
)
from freertos.stack_frame_profile import (
    riscv_zero_lr_sentinel,
)

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


def unwind_metadata(adapter) -> UnwindMetadata | None:
    """Parse this image's unwind tables once per loaded ELF path."""
    return cached_unwind_metadata(adapter, path_reader=loaded_object_path)


def exit_pc() -> int | None:
    """The port's task-return sentinel address, when the image exports it."""
    value = eval_identifier("prvTaskExitError")
    if value is not None:
        return value_address(value) or None
    x_return = read_int(eval_identifier("xTaskReturnAddress"))
    if x_return is not None:
        return x_return
    path = loaded_object_path()
    loaded = ElfImage.from_path(path) if path is not None else None
    return (
        loaded.resolve_static_symbol("prvTaskExitError") if loaded is not None else None
    )


def target_exit_pc(elf: ElfImage | None) -> int | None:
    if riscv_zero_lr_sentinel(elf):
        return 0
    resolved = exit_pc()
    if resolved is not None:
        return resolved
    return elf.resolve_static_symbol("prvTaskExitError") if elf is not None else None


def arm_snapshot() -> tuple[_ArmSnapshot | None, str]:
    return _core_arm_snapshot(gdb_module=gdb)


def riscv_snapshot(*, xlen: int = 32) -> tuple[_RiscvSnapshot | None, str]:
    return _core_riscv_snapshot(xlen=xlen, gdb_module=gdb)


def riscv_isr_stack_bounds(elf: ElfImage | None) -> tuple[int, int, str] | None:
    def _isr_obj() -> tuple[int, int] | None:
        val = eval_identifier("xISRStack")
        if val is None:
            return None
        addr = value_address(val)
        size = type_size(val.type)
        if addr > 0 and size is not None and size > 0:
            return addr, addr + size
        return None

    return resolve_riscv_irq_stack_bounds_detail(
        symbol_lookup=linker_symbol_address,
        elf=elf,
        stack_object_bounds=_isr_obj,
        section_names=(".irq_stack", ".isr_stack"),
    )


def _live_seed_detail(
    arch: str, isa: str | None = None
) -> tuple[SeedFrame | None, str]:
    return _core_live_seed_detail(
        arch, isa, gdb_module=gdb, snapshot_reader=arm_snapshot
    )


def task_bounds(task: FreeRtosTask) -> tuple[int | None, int | None, str]:
    """Return ``(low, high, provenance)`` for this task's stack."""
    if task.stack_base <= 0:
        return None, None, "unknown"
    if task.stack_size is not None and task.stack_size > 0:
        return task.stack_base, task.stack_base + task.stack_size, "recorded"
    return task.stack_base, None, "unknown"


def _irq_stack_bounds(
    *,
    isa: str | None = "armv7-m",
    elf: ElfImage | None = None,
    live_msp: int | None = None,
    task_bounds: tuple[int, int] | None = None,
    core_id: int | None = None,
) -> tuple[int, int] | None:
    """Return the resolved MSP span, or ``None`` when bounds are unproven."""
    return resolve_arm_irq_stack_bounds(
        symbol_lookup=linker_symbol_address,
        read=read_bytes,
        isa=isa,
        elf=elf,
        live_msp=live_msp,
        task_bounds=task_bounds,
        core_id=core_id,
    )


_DEFAULT_IRQ_STACK_BOUNDS = _irq_stack_bounds


def _ccr_stkalign() -> bool | None:
    return _core_ccr_stkalign(read=read_bytes)


def _external_exception_limit(*, elf: ElfImage | None = None) -> int | None:
    return _core_external_exception_limit(
        read=read_bytes, elf=elf, symbol_lookup=linker_symbol_address
    )


_DEFAULT_EXTERNAL_EXCEPTION_LIMIT = _external_exception_limit


def _armv6m_port_limit(*, elf: ElfImage | None = None) -> int | None:
    """Verify the Armv6-M fixed-zero vector map and external IRQ capacity."""
    if elf is None:
        active_adapter = active()
        if active_adapter is not None:
            metadata = unwind_metadata(active_adapter)
            if metadata is not None:
                elf = metadata.elf
    return resolve_armv6m_vector_limit(
        symbol_lookup=linker_symbol_address,
        read=read_bytes,
        elf=elf,
    )


_DEFAULT_ARMV6M_PORT_LIMIT = _armv6m_port_limit


def _armv6m_vector_entry(
    exception_number: int, *, elf: ElfImage | None = None
) -> int | None:
    return _core_armv6m_vector_entry(
        exception_number, read=read_bytes, elf=elf, symbol_lookup=linker_symbol_address
    )


_DEFAULT_ARMV6M_VECTOR_ENTRY = _armv6m_vector_entry


def _vector_entry(exception_number: int, *, elf: ElfImage | None = None) -> int | None:
    return _core_armv7m_vector_entry(
        exception_number, read=read_bytes, elf=elf, symbol_lookup=linker_symbol_address
    )


_DEFAULT_VECTOR_ENTRY = _vector_entry


def scheduler_running() -> bool | None:
    """Read ``xSchedulerRunning``; ``None`` when the symbol is unavailable."""
    value = read_int(eval_identifier("xSchedulerRunning"))
    if value is None:
        return None
    return value != 0


def current_tcb_address(core_id: int | None = None) -> int | None:
    """Read the selected core's current TCB address without mutating state.

    SMP images expose ``pxCurrentTCBs[]`` and read the selected core (or an
    explicit ``core_id``); single-core images keep ``pxCurrentTCB``.
    """
    array = eval_identifier("pxCurrentTCBs")
    if array is not None and not isinstance(array, str):
        core = selected_core(gdb) if core_id is None else core_id
        pointer = array_item(array, core)
        if pointer is not None:
            return read_int(pointer)
    return read_int(eval_identifier("pxCurrentTCB"))


@dataclass(frozen=True)
class _SchedulerDecision:
    """A scheduler stop's seed, or the exact reason it cannot be built."""

    seed: SeedFrame | None = None
    reason: str | None = None
    message: str = ""
    fault: FaultPrecision | None = None
    handler: SchedulerHandlerContext | None = None


def _riscv_scheduler_live_decision(
    elf: ElfImage,
    context,
    task: FreeRtosTask,
    low: int,
    high: int,
    *,
    isa: str | None = "riscv32",
    interrupted_task_finder: Callable[
        [_RiscvSnapshot, Any, SavedStackContext | None, int | None, int | None],
        tuple[int, int] | str,
    ]
    | None = None,
    fpu_context: SavedStackContext | None = None,
) -> _SchedulerDecision | None:
    """Classify a live RISC-V stop across verified scheduler and trap stages."""
    xlen = 64 if isa == "riscv64" else 32
    snapshot, snap_reason = riscv_snapshot(xlen=xlen)
    if snapshot is None:
        if snap_reason == "exception-registers-unavailable":
            live, _ = _live_seed_detail("riscv", isa)
            if live is not None and riscv_pc_in_scheduler_symbol(elf, live.pc):
                return _SchedulerDecision(
                    reason="exception-registers-unavailable",
                    message="the live RISC-V exception CSRs are not readable",
                )
        return None
    profile, profile_reason = build_riscv_scheduler_profile(elf)
    if profile is None:
        if riscv_pc_in_scheduler_symbol(elf, snapshot.pc):
            return _SchedulerDecision(
                reason=profile_reason,
                message=(
                    "the compiled RISC-V scheduler/trap code does not match a "
                    "verified transition profile"
                ),
            )
        return None
    stage = classify_riscv_stage(profile, snapshot.pc)
    if stage is None:
        return None
    if isinstance(stage, str):
        return _SchedulerDecision(
            reason=stage,
            message="the stop is inside a transition function but not a proven stage",
        )
    is_interrupt, _cause_code = _decode_riscv_mcause(snapshot.mcause, xlen)
    if stage.name in ("trap-entry", "trap-dispatch") and is_interrupt:
        return None
    if (
        (
            stage.name == "trap-entry"
            or (stage.name == "trap-sync-unhandled" and stage.seed == "refused")
        )
        and not is_interrupt
        and riscv_fault_precision(
            snapshot.mcause,
            xlen,
            mepc=snapshot.mepc,
            mtval=snapshot.mtval,
        )
        is not None
    ):
        return None
    running = scheduler_running()
    if running is None:
        return _SchedulerDecision(
            reason="scheduler-state-unavailable",
            message="xSchedulerRunning is not readable at a scheduler transition",
        )
    if not running:
        return _SchedulerDecision(
            reason="scheduler-not-running",
            message="a scheduler transition is visible but the scheduler is stopped",
        )
    current = current_tcb_address()
    if current is None:
        return _SchedulerDecision(
            reason="scheduler-current-tcb-unavailable",
            message="pxCurrentTCB is not readable at a scheduler transition",
        )
    isr_bounds = riscv_isr_stack_bounds(elf)
    irq_span = (isr_bounds[0], isr_bounds[1]) if isr_bounds is not None else None
    endian = arch_or_default()[1]

    def _is_entry(address: int) -> bool:
        symbol = elf.function_containing(address)
        return symbol is not None and symbol.start == address

    resolved_exit = target_exit_pc(elf)
    if stage.name == "switch-runtime-pending":
        resolved_stage = resolve_riscv_switch_runtime_stage(
            profile,
            stage,
            snapshot=snapshot,
            read=read_bytes,
            context=context,
            endian=endian,
            task_tcb=task.address,
            task_top=task.top_of_stack,
            task_low=low,
            task_high=high,
            current_tcb=current,
            exit_pc=resolved_exit,
            is_entry=_is_entry,
            irq_bounds=irq_span,
            elf=elf,
            find_interrupted_task=interrupted_task_finder,
            fpu_context=fpu_context,
        )
        if isinstance(resolved_stage, str):
            return _SchedulerDecision(
                reason=resolved_stage,
                message=(
                    "the runtime state inside vTaskSwitchContext does not prove "
                    "a unique active RISC-V task owner"
                ),
            )
        stage = resolved_stage

    outcome = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=snapshot,
        read=read_bytes,
        context=context,
        endian=endian,
        task_tcb=task.address,
        task_top=task.top_of_stack,
        task_low=low,
        task_high=high,
        current_tcb=current,
        exit_pc=resolved_exit,
        is_entry=_is_entry,
        irq_bounds=irq_span,
        elf=elf,
        fpu_context=fpu_context,
    )
    if isinstance(outcome, str):
        return _SchedulerDecision(
            reason=outcome,
            message=(
                "the RISC-V scheduler stage is visible but its registers, stack, "
                "TCB or CSRs do not form one task's consistent seed"
            ),
        )
    return _SchedulerDecision(
        seed=outcome.seed,
        message=outcome.evidence,
        fault=outcome.fault,
    )


def _scheduler_live_decision(
    elf: ElfImage,
    context,
    task: FreeRtosTask,
    low: int,
    high: int,
    fpu_context=None,
    *,
    isa: str | None = "armv7-m",
    metadata: UnwindMetadata | None = None,
    core_id: int | None = None,
    context_low: int | None = None,
    context_high: int | None = None,
    syscall: MpuSyscallContext | None = None,
) -> _SchedulerDecision | None:
    """Classify a live Arm stop without assuming every stop is an IRQ.

    ``None`` means the PC is not a verified scheduler stage and the ordinary
    live/saved path continues.  A refusal is returned for a PC inside one of
    the port's transition functions when the profile or its invariants do not
    match.
    """
    snapshot, _snapshot_reason = arm_snapshot()
    if snapshot is None:
        return None
    pc = snapshot.pc & ~1
    profile, profile_reason = build_scheduler_profile(elf)
    if profile is None:
        symbol = elf.function_containing(pc)
        if symbol is not None and (
            symbol.name in ARM_SCHEDULER_SYMBOLS
            or any(is_clone_symbol(symbol.name, base) for base in ARM_SCHEDULER_SYMBOLS)
        ):
            return _SchedulerDecision(
                reason=profile_reason,
                message=(
                    "the compiled scheduler transition does not match a "
                    "verified ARM M-profile transition profile"
                ),
            )
        return None
    stage = classify_stage(profile, pc)
    if stage is None:
        return None
    if isinstance(stage, str):
        return _SchedulerDecision(
            reason=stage,
            message="the stop is inside a transition function but not a proven stage",
        )
    if stage.name == "start-first-svc-pending":
        return _SchedulerDecision(
            reason="scheduler-first-start-pending",
            message=(
                "the first task's SVC has not executed; the initial TCB context "
                "is not a running task seed"
            ),
        )
    running = scheduler_running()
    if running is None:
        return _SchedulerDecision(
            reason="scheduler-state-unavailable",
            message="xSchedulerRunning is not readable at a scheduler transition",
        )
    if not running:
        return _SchedulerDecision(
            reason="scheduler-not-running",
            message="a scheduler transition is visible but the scheduler is stopped",
        )
    if snapshot.sp != snapshot.msp:
        return _SchedulerDecision(
            reason="scheduler-handler-mode-unproven",
            message="the live SP is not the handler MSP at a scheduler transition",
        )
    core = selected_core(gdb) if core_id is None else core_id
    irq_bounds = (
        _irq_stack_bounds(
            isa=isa or "armv7-m",
            elf=elf,
            live_msp=snapshot.msp,
            task_bounds=(low, high),
            core_id=core,
        )
        if _irq_stack_bounds is _DEFAULT_IRQ_STACK_BOUNDS
        else _irq_stack_bounds()
    )
    if irq_bounds is None:
        return _SchedulerDecision(
            reason="exception-stack-bounds-unavailable",
            message=(
                "the interrupt stack span could not be resolved from symbols, "
                "ELF sections, or vector-table initial MSP"
            ),
        )
    irq_low, irq_high = irq_bounds
    if not irq_low <= snapshot.msp <= irq_high:
        return _SchedulerDecision(
            reason="exception-stack-outside-bounds",
            message="the live MSP is outside the resolved interrupt stack span",
        )
    stkalign = True if isa == "armv6-m" else _ccr_stkalign()
    if stkalign is None:
        return _SchedulerDecision(
            reason="exception-alignment-unavailable",
            message="CCR.STKALIGN is not readable; the frame layout is unproven",
        )
    current = current_tcb_address() if core == 0 else current_tcb_address(core)
    if current is None:
        return _SchedulerDecision(
            reason="scheduler-current-tcb-unavailable",
            message="pxCurrentTCB is not readable at a scheduler transition",
        )

    live_psplim: int | None = None
    if isa == "armv8-m.mainline":
        live_psplim, _control = read_armv8m_regs(gdb)
        if live_psplim is None:
            return _SchedulerDecision(
                reason="live-registers-unavailable",
                message="PSPLIM is not readable on Armv8-M Mainline",
            )

    def _is_entry(address: int) -> bool:
        symbol = elf.function_containing(address)
        return symbol is not None and symbol.start == address

    resolved_exit = exit_pc()
    if stage.name == "switch-runtime-pending":
        resolved_stage = resolve_arm_switch_runtime_stage(
            profile,
            pc,
            elf=elf,
            metadata=metadata,
            read=read_bytes,
            context=context,
            fpu_context=fpu_context,
            task_tcb=task.address,
            task_top=task.top_of_stack,
            task_low=low,
            task_high=high,
            psp=snapshot.psp,
            msp=snapshot.msp,
            registers=snapshot.registers,
            xpsr=snapshot.xpsr,
            stkalign=stkalign,
            current_tcb=current,
            irq_low=irq_low,
            irq_high=irq_high,
            exit_pc=resolved_exit,
            is_entry=_is_entry,
            context_low=context_low,
            context_high=context_high,
            syscall=syscall,
        )
        if isinstance(resolved_stage, str):
            return _SchedulerDecision(
                reason=resolved_stage,
                message=(
                    "the runtime state inside vTaskSwitchContext does not prove "
                    "a unique active Arm task owner"
                ),
            )
        stage = resolved_stage

    outcome = build_stage_seed(
        profile,
        stage,
        read=read_bytes,
        context=context,
        task_tcb=task.address,
        task_top=task.top_of_stack,
        task_low=low,
        task_high=high,
        psp=snapshot.psp,
        msp=snapshot.msp,
        registers=snapshot.registers,
        xpsr=snapshot.xpsr,
        stkalign=stkalign,
        current_tcb=current,
        exit_pc=resolved_exit,
        is_entry=_is_entry,
        fpu_context=fpu_context,
        live_psplim=live_psplim,
        context_low=context_low,
        context_high=context_high,
        syscall=syscall,
    )
    if isinstance(outcome, str):
        return _SchedulerDecision(
            reason=outcome,
            message=(
                "the scheduler stage is visible but its registers, stack, TCB "
                "or saved context do not form one task's consistent seed"
            ),
        )
    return _SchedulerDecision(
        seed=outcome.seed,
        message=outcome.evidence,
        fault=outcome.fault,
        handler=build_arm_scheduler_handler(
            snapshot,
            stage_name=stage.name,
            bounds=irq_bounds,
            return_pc=profile.pendsv_after_switch & ~1
            if stage.name.startswith("switch-")
            else None,
        ),
    )


@dataclass(frozen=True)
class TargetContext(TaskUnwindContext[FreeRtosTask]):
    adapter: Any
    value: Any
    current_core: int | None
    live_owner: bool = False
    trap_top_override: int | None = None
    interrupted_task_finder: (
        Callable[
            [_RiscvSnapshot, Any, SavedStackContext | None, int | None, int | None],
            tuple[int, int] | str,
        ]
        | None
    ) = None
    syscall: MpuSyscallContext | None = None

    @property
    def stop_source(self) -> str:
        return (
            "current" if self.current_core is not None or self.live_owner else "saved"
        )

    def task_segment(self, *, owner: str | None = None) -> StackSegment:
        return super().task_segment(
            owner=owner
            if owner is not None
            else (self.task.name or f"task@{self.task.address:#x}")
        )

    def process_segments(self) -> tuple[StackSegment, ...]:
        """Return the task segment plus the MPU v2 syscall segment when active."""
        primary = self.task_segment()
        if self.syscall is None or self.syscall.pul_task_stack == 0:
            return (primary,)
        return (
            primary,
            StackSegment(
                ident="task-syscall",
                owner=f"{primary.owner}:syscall",
                low=self.syscall.syscall_low,
                high=self.syscall.syscall_high,
                source="mpu-syscall-buffer",
                stack="process",
                kind="task",
            ),
        )


def _resolve_live_seed(
    ctx: TargetContext,
) -> (
    tuple[SeedFrame, str | None, FaultPrecision | None, SchedulerHandlerContext | None]
    | BacktraceReport
):
    selected = None
    if gdb is not None:
        try:
            selected = gdb.selected_thread().num - 1
        except (gdb.error, AttributeError, RuntimeError):
            selected = None
    if (
        selected is not None
        and ctx.current_core is not None
        and selected != ctx.current_core
    ):
        return ctx.stop(
            "smp-no-context",
            f"task runs on core {ctx.current_core}; the selected core "
            f"{selected} has no saved context for it",
            source="current",
        )
    seed = None
    scheduler_note: str | None = None
    fault: FaultPrecision | None = None
    decision = None
    context_low, context_high = (
        saved_context_bounds(ctx.value, ctx.adapter.layout)
        if ctx.selection.context is not None and ctx.selection.context.context_in_tcb
        else (None, None)
    )
    if (
        ctx.selection.family == "arm"
        and ctx.architecture in ("armv6-m", "armv7-m", "armv7e-m", "armv8-m.mainline")
        and ctx.metadata is not None
    ):
        decision = _scheduler_live_decision(
            ctx.metadata.elf,
            ctx.selection.context,
            ctx.task,
            ctx.low,
            ctx.high,
            fpu_context=ctx.selection.alt_context,
            isa=ctx.architecture,
            metadata=ctx.metadata,
            core_id=ctx.current_core,
            context_low=context_low,
            context_high=context_high,
            syscall=ctx.syscall,
        )
    elif (
        ctx.selection.family == "riscv"
        and ctx.architecture in ("riscv32", "riscv64")
        and ctx.metadata is not None
    ):
        decision = _riscv_scheduler_live_decision(
            ctx.metadata.elf,
            ctx.selection.context,
            ctx.task,
            ctx.low,
            ctx.high,
            isa=ctx.architecture,
            interrupted_task_finder=ctx.interrupted_task_finder,
            fpu_context=ctx.selection.alt_context,
        )
    scheduler_handler: SchedulerHandlerContext | None = None
    if decision is not None:
        if decision.seed is None:
            return ctx.stop(
                decision.reason or "scheduler-owner-unproven",
                decision.message,
                source="current",
            )
        seed = decision.seed
        scheduler_note = decision.message
        fault = decision.fault
        scheduler_handler = decision.handler
    if seed is None:
        seed, live_reason = _live_seed_detail(ctx.selection.family, ctx.architecture)
        if seed is not None and ctx.architecture == "armv8-m.mainline":
            psplim, control = read_armv8m_regs(gdb)
            if psplim is None or control is None:
                return ctx.stop(
                    "live-registers-unavailable",
                    "PSPLIM/CONTROL are not readable on Armv8-M Mainline",
                    source="current",
                )
            ext_err = validate_armv8m_live_registers(
                psplim,
                control,
                mpu=bool(
                    ctx.selection.context and ctx.selection.context.context_in_tcb
                ),
                fpu=ctx.selection.alt_context is not None,
                exception_number=seed.exception_number or 0,
                sp=seed.sp,
                process_sp=seed.process_sp,
                stack_low=ctx.low,
                stack_high=ctx.high,
                syscall=ctx.syscall,
            )
            if ext_err is not None:
                return ctx.stop(
                    ext_err,
                    "live Armv8-M Mainline PSPLIM or CONTROL is unsupported",
                    source="current",
                )
    else:
        live_reason = "ok"
    if seed is None:
        return ctx.stop(
            live_reason,
            "the selected core's registers are not readable or not "
            "consistent with the exception mode",
            source="current",
        )
    return seed, scheduler_note, fault, scheduler_handler


def _resolve_saved_seed(ctx: TargetContext) -> SeedFrame | BacktraceReport:
    context = ctx.selection.context
    if context is None:
        return ctx.stop(
            ctx.selection.reason, "no verified save profile", source="saved"
        )
    context_low, context_high = (
        saved_context_bounds(ctx.value, ctx.adapter.layout)
        if context.context_in_tcb
        else (None, None)
    )
    active_low, active_high = ctx.low, ctx.high
    syscall_active = bool(
        context.context_in_tcb
        and ctx.syscall is not None
        and ctx.syscall.pul_task_stack != 0
        and context_low is not None
        and context_high is not None
        and context.sp_slot_offset is not None
    )
    if syscall_active:
        assert ctx.syscall is not None
        raw_psp = read_slot(
            read_bytes,
            ctx.task.top_of_stack + (context.sp_slot_offset or 0),
            4,
            "little",
            stack_low=context_low,
            stack_high=context_high,
        )
        if raw_psp is not None and mpu_syscall_active(ctx.syscall, raw_psp):
            active_low, active_high = (
                ctx.syscall.syscall_low,
                ctx.syscall.syscall_high,
            )
    if ctx.selection.alt_context is not None or (
        ctx.architecture == "armv8-m.mainline" and not context.context_in_tcb
    ):
        if ctx.architecture == "armv8-m.mainline":
            seed, reason = decode_cm33_saved_context(
                ctx.task.top_of_stack,
                read_bytes,
                basic=context,
                fpu=ctx.selection.alt_context,
                endian=arch_or_default()[1],
                stack_low=active_low,
                stack_high=active_high,
                context_low=context_low,
                context_high=context_high,
                exit_pc=exit_pc(),
            )
        elif ctx.selection.family == "riscv":
            elf_image = ctx.metadata.elf if ctx.metadata is not None else None
            span = (
                analyze_riscv_trap_profile(elf_image) if elf_image is not None else None
            )
            if span is None or span.layout.mstatus_offset is None:
                return ctx.stop(
                    "exception-model-unverified",
                    "the compiled RISC-V trap layout is unavailable for FPU saved-context selection",
                    source="saved",
                )
            seed, reason = decode_riscv_saved_context(
                ctx.task.top_of_stack,
                read_bytes,
                basic=context,
                fpu=ctx.selection.alt_context,
                mstatus_offset=span.layout.mstatus_offset,
                endian=arch_or_default()[1],
                stack_low=active_low,
                stack_high=active_high,
                exit_pc=target_exit_pc(elf_image),
            )
        else:
            seed, reason = decode_cm4f_saved_context(
                ctx.task.top_of_stack,
                read_bytes,
                basic=context,
                fpu=ctx.selection.alt_context,
                endian=arch_or_default()[1],
                stack_low=active_low,
                stack_high=active_high,
                exit_pc=exit_pc(),
            )
    else:
        seed, reason = decode_backtrace_context(
            context,
            ctx.task.top_of_stack,
            read_bytes,
            endian=arch_or_default()[1],
            stack_low=active_low,
            stack_high=active_high,
            context_low=context_low,
            context_high=context_high,
            exit_pc=target_exit_pc(ctx.metadata.elf if ctx.metadata else None),
        )
    if seed is None:
        return ctx.stop(
            reason,
            "the saved context is not readable or not proven",
            source="saved",
        )
    if syscall_active:
        syscall_error = validate_saved_mpu_syscall_seed(
            ctx.syscall,
            top=ctx.task.top_of_stack,
            read=read_bytes,
            context_low=context_low,
            context_high=context_high,
            task_low=ctx.low,
            task_high=ctx.high,
            seed_sp=seed.sp,
        )
        if syscall_error is not None:
            return ctx.stop(
                syscall_error,
                "the saved Armv8-M Mainline PSPLIM or MPU syscall metadata "
                "does not match the task",
                source="saved",
            )
    return seed


def resolve_target_seed(
    ctx: TargetContext,
) -> (
    tuple[SeedFrame, str | None, FaultPrecision | None, SchedulerHandlerContext | None]
    | BacktraceReport
):
    if ctx.live_owner:
        return _resolve_live_seed(ctx)
    saved = _resolve_saved_seed(ctx)
    if isinstance(saved, BacktraceReport):
        return saved
    return saved, None, None, None


def _bridge_hooks(
    ctx: TargetContext,
    seed: SeedFrame,
    process_segments: tuple[StackSegment, ...],
    base_detector=None,
    base_hook=None,
):
    """Build the adapter-owned syscall-exit transition hooks for one unwind."""
    syscall = ctx.syscall
    if syscall is None or syscall.pul_task_stack == 0:
        return base_detector, base_hook
    active_sp = seed.process_sp if seed.process_sp is not None else seed.sp
    if not mpu_syscall_active(syscall, active_sp):
        return base_detector, base_hook
    elf = ctx.metadata.elf if ctx.metadata is not None else None
    exit_symbol = (
        elf.symbol_address("vRequestSystemCallExit") if elf is not None else None
    )
    if exit_symbol is None:
        return ctx.stop(
            "syscall-bridge-symbol-missing",
            "vRequestSystemCallExit is missing from the ELF; the MPU v2 "
            "system-call exit cannot be bridged",
        )
    detector, hook = compose_mpu_syscall_bridge(
        syscall=syscall,
        task_segment=process_segments[0],
        task_low=ctx.low,
        task_high=ctx.high,
        exit_symbol=exit_symbol,
        elf=elf,
        base_detector=base_detector,
        base_hook=base_hook,
    )
    return detector, hook


def _prepare_arm_handler(
    ctx: TargetContext,
    seed: SeedFrame,
    fault: FaultPrecision | None,
    scheduler_handler: SchedulerHandlerContext | None = None,
) -> HandlerSetup | BacktraceReport:
    process_segments = ctx.process_segments()
    task_segment = process_segments[0]
    if not seed.exception_number:
        current_segment = (
            "task-syscall"
            if len(process_segments) > 1 and mpu_syscall_active(ctx.syscall, seed.sp)
            else task_segment.ident
        )
        hooks = _bridge_hooks(ctx, seed, process_segments)
        if isinstance(hooks, BacktraceReport):
            return hooks
        detector, hook = hooks
        return HandlerSetup(
            seed=seed,
            fault=fault,
            segments=process_segments,
            current_segment=current_segment,
            detector=detector,
            hook=hook,
            metadata=ctx.metadata,
            scheduler_handler=scheduler_handler,
        )
    elf_image = ctx.metadata.elf if ctx.metadata is not None else None
    bounds_reader = (
        (
            lambda: resolve_arm_irq_stack_bounds_detail(
                symbol_lookup=linker_symbol_address,
                read=read_bytes,
                isa=ctx.architecture,
                elf=elf_image,
                live_msp=seed.sp,
                task_bounds=(ctx.low, ctx.high),
                core_id=ctx.current_core,
            )
        )
        if _irq_stack_bounds is _DEFAULT_IRQ_STACK_BOUNDS
        else _irq_stack_bounds
    )
    m0_limit = (
        (lambda: _armv6m_port_limit(elf=elf_image))
        if _armv6m_port_limit is _DEFAULT_ARMV6M_PORT_LIMIT
        else _armv6m_port_limit
    )
    ext_limit = (
        (lambda: _external_exception_limit(elf=elf_image))
        if _external_exception_limit is _DEFAULT_EXTERNAL_EXCEPTION_LIMIT
        else _external_exception_limit
    )
    m0_vec = (
        (lambda number: _armv6m_vector_entry(number, elf=elf_image))
        if _armv6m_vector_entry is _DEFAULT_ARMV6M_VECTOR_ENTRY
        else _armv6m_vector_entry
    )
    vec_reader = (
        (lambda number: _vector_entry(number, elf=elf_image))
        if _vector_entry is _DEFAULT_VECTOR_ENTRY
        else _vector_entry
    )
    setup = prepare_arm_handler_unwind(
        seed,
        ctx.architecture,
        scheduler_running=scheduler_running,
        irq_stack_bounds=bounds_reader,
        irq_stack_source="linker:__gdr_irq_stack_low..__gdr_irq_stack_top",
        capacity_reader=m0_limit if ctx.architecture == "armv6-m" else ext_limit,
        stkalign_reader=_ccr_stkalign,
        vector_entry_reader=m0_vec if ctx.architecture == "armv6-m" else vec_reader,
        guard_fn=_exception_guard,
        capacity_guard_factory=_capacity_exception_guard,
        read=read_bytes,
    )
    if isinstance(setup, tuple):
        return ctx.stop(setup[0], setup[1])
    handler = HandlerSetup.exception_stack(
        setup, task_segment, ctx.metadata, stkalign=setup.stkalign
    )
    hooks = _bridge_hooks(
        ctx,
        seed,
        process_segments,
        setup.exception_detector,
        setup.exception_hook,
    )
    if isinstance(hooks, BacktraceReport):
        return hooks
    detector, hook = hooks
    return replace(
        handler,
        segments=(*process_segments, handler.segments[-1]),
        detector=detector,
        hook=hook,
    )


def _prepare_riscv_handler(
    ctx: TargetContext,
    seed: SeedFrame,
    fault: FaultPrecision | None,
    *,
    scheduler_note: str | None,
) -> HandlerSetup | BacktraceReport:
    if not ctx.live_owner:
        return HandlerSetup(seed, fault, metadata=ctx.metadata)
    task_segment = ctx.task_segment()
    default_setup = HandlerSetup.process_stack(seed, fault, task_segment, ctx.metadata)
    if scheduler_note is not None:
        return default_setup
    elf_image = ctx.metadata.elf if ctx.metadata is not None else None
    span = analyze_riscv_trap_profile(elf_image) if elf_image is not None else None
    isr_bounds = riscv_isr_stack_bounds(elf_image)
    in_isr_stack = isr_bounds is not None and isr_bounds[0] <= seed.sp <= isr_bounds[1]
    in_trap_span = span is not None and (
        seed.pc == span.entry
        or span.entry <= seed.pc < span.exit_end
        or span.refused_reason(seed.pc) is not None
    )
    if not (in_isr_stack or in_trap_span):
        return default_setup
    if span is None:
        return ctx.stop(
            "exception-model-unverified",
            "the compiled RISC-V trap handler could not be verified from ELF",
        )
    xlen = 64 if ctx.architecture == "riscv64" else 32
    snap, snap_reason = riscv_snapshot(xlen=xlen)
    if snap is None:
        return ctx.stop(snap_reason, "the live RISC-V exception CSRs are not readable")
    if scheduler_running() is False:
        return ctx.stop(
            "scheduler-not-running",
            "a RISC-V trap handler is active before the scheduler is started",
        )
    current_tcb = (
        ctx.task.address if ctx.trap_top_override is not None else current_tcb_address()
    )
    if current_tcb is None:
        return ctx.stop(
            "scheduler-current-tcb-unavailable",
            "pxCurrentTCB is not readable while unwinding a RISC-V trap frame",
        )
    word = xlen // 8
    endian = arch_or_default()[1]

    def _resolve_frt_trap_frame(_ctx) -> int | str:
        if ctx.trap_top_override is not None:
            return ctx.trap_top_override
        top = read_uint_at(
            current_tcb, word, endian="little" if endian == "little" else "big"
        )
        return top if top is not None else "exception-frame-unreadable"

    setup = prepare_riscv_handler_unwind(
        snap,
        root_pc=target_exit_pc(elf_image),
        span=span,
        task_segment=task_segment,
        irq_stack_bounds=lambda: isr_bounds,
        nest_count=None,
        endian=endian,
        task_frame_resolver=_resolve_frt_trap_frame,
        allow_sync=True,
        elf=elf_image,
        read=read_bytes,
    )
    if isinstance(setup, tuple):
        return ctx.stop(setup[0], setup[1])
    if snap.mcause == 11:
        return ctx.stop(
            "scheduler-transition-unproven",
            "ECALL scheduler transition fell outside proven switch stages",
        )
    if current_tcb != ctx.task.address:
        return ctx.stop(
            "exception-task-context-conflict",
            "pxCurrentTCB does not match the requested task",
        )
    return HandlerSetup.exception_stack(setup, task_segment, ctx.metadata)


def prepare_handler_setup(
    ctx: TargetContext,
    seed: SeedFrame,
    fault: FaultPrecision | None,
    *,
    scheduler_note: str | None,
    scheduler_handler: SchedulerHandlerContext | None = None,
) -> HandlerSetup | BacktraceReport:
    if ctx.selection.family == "arm":
        return _prepare_arm_handler(ctx, seed, fault, scheduler_handler)
    if ctx.selection.family == "riscv":
        return _prepare_riscv_handler(ctx, seed, fault, scheduler_note=scheduler_note)
    return HandlerSetup(seed, fault, metadata=ctx.metadata)
