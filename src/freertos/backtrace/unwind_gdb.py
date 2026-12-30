"""GDB-facing FreeRTOS backtrace orchestration (no target writes).

The pure context layout and ELF/CFI/EHABI parsers live in
:mod:`freertos.backtrace.unwind` and :mod:`core.backtrace.unwind`; this module only resolves
the task, reads live/saved registers through GDB, supplies the linker-owned
interrupt-stack span and exception profile gates, and turns one bounded
:class:`core.backtrace.unwind.UnwindResult` into the adapter presentation model.
"""

from __future__ import annotations

from dataclasses import replace

from core.backtrace.unwind import (
    UnwindMetadata,
    unwind_chain,
)
from core.backtrace.unwind_gdb import (
    arm_boot_state,
    live_boot_backtrace_report,
    selected_core,
    stop_report,
    task_exit_root,
    unwind_task_report,
)
from core.backtrace.unwind_riscv import (
    RiscvSnapshot as _RiscvSnapshot,
)
from core.backtrace.unwind_riscv import (
    decode_riscv_mcause as _decode_riscv_mcause,
)
from core.backtrace.unwind_riscv import (
    u_xlen_mask,
)
from core.elf import is_clone_symbol
from core.gdb_bridge import (
    arch_or_default,
    linker_symbol_address,
    lookup_symbol_at,
    read_bytes,
    source_location_at,
    value_address,
)
from core.object_ref import resolve_or_legacy
from core.presentation import BacktraceReport
from freertos.adapter import FreeRtosTask, find_task, resolve_task, value_to_task
from freertos.adapter import find_task as _adapter_find_task
from freertos.backtrace import unwind_context
from freertos.backtrace.arm_scheduler_switch import (
    ARM_SCHEDULER_SYMBOLS,
)
from freertos.backtrace.riscv_scheduler_switch import (
    RISCV_SWITCH_RESTORE_STAGES,
    classify_riscv_stage,
    riscv_pc_in_scheduler_symbol,
)
from freertos.backtrace.riscv_scheduler_switch import (
    build_riscv_profile as build_riscv_scheduler_profile,
)
from freertos.backtrace.riscv_trap_profile import (
    analyze_riscv_trap_profile,
)
from freertos.backtrace.scheduler_seed_riscv import (
    riscv_interrupted_frame_matches,
)
from freertos.navigation import (
    current_tasks,
    iter_tasks,
    mpu_syscall_context,
    task_state,
)

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


def _task_value_by_address(adapter, address: int):
    if getattr(adapter.layout, "structs", None) is not None:
        for value, _state, _core in iter_tasks(adapter.layout):
            if value_address(value) == address:
                return value
        if callable(getattr(adapter, "find_object", None)):
            found = adapter.find_object("task", f"{address:#x}")
            if found is not None:
                return found
    return find_task(f"{address:#x}", adapter.layout)


def _resolve_riscv_interrupted_task(
    adapter,
    snap: _RiscvSnapshot,
    context,
    *,
    known_task: FreeRtosTask | None = None,
    fpu_context=None,
    mstatus_offset: int | None = None,
    exit_pc: int | None = None,
) -> tuple[int, int] | str:
    """Identify the unique task interrupted onto ``xISRStack`` cleanly.

    After ``portYIELD_FROM_ISR()`` updates ``pxCurrentTCB`` while returning into
    a peripheral ISR, ``pxCurrentTCB`` points to the new task whereas the old
    task still holds ``0(pxTopOfStack) == mepc`` for the active interrupt.
    """
    is_interrupt, _cause = _decode_riscv_mcause(snap.mcause, snap.xlen)
    mask = u_xlen_mask(snap.xlen)
    expected_epc = (
        (snap.mepc & mask & ~1) if is_interrupt else ((snap.mepc + 4) & mask & ~1)
    )
    if expected_epc <= 0:
        return "exception-task-context-conflict"
    endian = arch_or_default()[1]
    resolved_exit = exit_pc if exit_pc is not None else unwind_context.exit_pc()
    current_tcb = unwind_context.current_tcb_address()
    matches: list[tuple[int, int]] = []
    if current_tcb is not None:
        cur_task: FreeRtosTask | None = None
        if known_task is not None and known_task.address == current_tcb:
            cur_task = known_task
        else:
            try:
                current_val = _task_value_by_address(adapter, current_tcb)
            except RuntimeError:
                current_val = None
            if current_val is not None:
                cur_state, cur_core = task_state(current_val, adapter.layout)
                cur_task = value_to_task(
                    current_val,
                    cur_state,
                    cur_core,
                    adapter.layout,
                    collect_stack_metrics=False,
                )
        if cur_task is not None:
            low, high, _ = unwind_context.task_bounds(cur_task)
            if riscv_interrupted_frame_matches(
                cur_task.top_of_stack,
                low,
                high,
                snap,
                context,
                read=read_bytes,
                endian=endian,
                expected_epc=expected_epc,
                mstatus_offset=mstatus_offset,
                exit_pc=resolved_exit,
                fpu_context=fpu_context,
            ):
                matches.append((cur_task.address, cur_task.top_of_stack))

    try:
        candidates = list(iter_tasks(adapter.layout))
    except RuntimeError:
        candidates = []
    for task_val, st, core in candidates:
        cand = value_to_task(
            task_val, st, core, adapter.layout, collect_stack_metrics=False
        )
        if cand.address == current_tcb:
            continue
        low, high, _ = unwind_context.task_bounds(cand)
        if riscv_interrupted_frame_matches(
            cand.top_of_stack,
            low,
            high,
            snap,
            context,
            read=read_bytes,
            endian=endian,
            expected_epc=expected_epc,
            mstatus_offset=mstatus_offset,
            exit_pc=resolved_exit,
            fpu_context=fpu_context,
        ):
            matches.append((cand.address, cand.top_of_stack))
            if len(matches) > 1:
                return "exception-task-context-conflict"
    return matches[0] if len(matches) == 1 else "exception-task-context-conflict"


def _riscv_active_isr_owner(
    adapter,
    selection,
    metadata: UnwindMetadata | None,
    *,
    known_task: FreeRtosTask | None = None,
) -> tuple[int, int] | str | None:
    if (
        selection.family != "riscv"
        or selection.isa not in ("riscv32", "riscv64")
        or selection.context is None
        or not selection.context.verified
        or metadata is None
    ):
        return None
    isr_bounds = unwind_context.riscv_isr_stack_bounds(metadata.elf)
    if isr_bounds is None:
        return None
    xlen = 64 if selection.isa == "riscv64" else 32
    snap, _snap_reason = unwind_context.riscv_snapshot(xlen=xlen)
    if snap is None or not isr_bounds[0] <= snap.sp <= isr_bounds[1]:
        return None
    is_interrupt, _cause = _decode_riscv_mcause(snap.mcause, xlen)
    if not is_interrupt:
        return None
    sym = metadata.elf.function_containing(snap.pc)
    if sym is not None and (
        sym.name in ("vTaskSwitchContext", "processed_source", "xPortStartFirstTask")
        or is_clone_symbol(sym.name, "vTaskSwitchContext")
    ):
        return None
    profile, _ = build_riscv_scheduler_profile(metadata.elf)
    if profile is not None:
        stage = classify_riscv_stage(profile, snap.pc)
        if (
            not isinstance(stage, str)
            and stage is not None
            and (
                stage.name in RISCV_SWITCH_RESTORE_STAGES
                or stage.name.startswith(("trap-prologue-", "trap-sync-"))
            )
        ):
            return None
    span = analyze_riscv_trap_profile(metadata.elf)
    return _resolve_riscv_interrupted_task(
        adapter,
        snap,
        selection.context,
        known_task=known_task,
        fpu_context=selection.alt_context,
        mstatus_offset=profile.mstatus_offset
        if profile is not None
        else (span.layout.mstatus_offset if span is not None else None),
        exit_pc=unwind_context.target_exit_pc(metadata.elf),
    )


def _current_pc_backtrace(adapter, max_depth: int) -> BacktraceReport:
    selected = selected_core(gdb)
    running = unwind_context.scheduler_running()
    current_addr = next(
        (addr for core, addr in current_tasks(adapter.layout) if core == selected),
        None,
    )
    selection = adapter._context_selection()
    metadata = unwind_context.unwind_metadata(adapter)
    boot_state = (
        arm_boot_state(
            selection.isa,
            metadata=metadata,
            scheduler_symbols=ARM_SCHEDULER_SYMBOLS,
            snapshot_reader=unwind_context.arm_snapshot,
        )
        if selection.family == "arm"
        else "other"
    )
    active_scheduler = running is not False and boot_state != "pre-first-task"
    if current_addr is not None and active_scheduler:
        owner = _riscv_active_isr_owner(adapter, selection, metadata)
        target_addr = owner[0] if isinstance(owner, tuple) else current_addr
        value = _task_value_by_address(adapter, target_addr)
        if value is not None:
            return _backtrace_task_value(adapter, value, f"{target_addr:#x}", max_depth)
    context = selection.context
    if context is None or not context.verified:
        return stop_report(
            None,
            selection.isa or "unknown",
            selection.abi,
            max_depth,
            selection.reason,
            "no verified save profile matches the image/configuration evidence",
            bounds="unknown",
            target="<current>",
        )
    architecture = selection.isa or "unknown"
    if active_scheduler and (current_addr is not None or running is True):
        return stop_report(
            None,
            architecture,
            selection.abi,
            max_depth,
            "scheduler-current-tcb-unavailable",
            "pxCurrentTCB is unavailable or invalid on the selected core",
            bounds="unknown",
            target="<current>",
            address=current_addr or 0,
        )
    halted_early = boot_state == "scheduler-symbol"
    if (
        not halted_early
        and metadata is not None
        and selection.family == "riscv"
        and selection.isa in ("riscv32", "riscv64")
    ):
        rv_snap, _ = unwind_context.riscv_snapshot(
            xlen=64 if selection.isa == "riscv64" else 32
        )
        halted_early = rv_snap is not None and riscv_pc_in_scheduler_symbol(
            metadata.elf, rv_snap.pc
        )
    if halted_early:
        return stop_report(
            None,
            architecture,
            selection.abi,
            max_depth,
            "scheduler-not-running",
            "a scheduler transition is halted before xSchedulerRunning",
            bounds="unknown",
            target="<current>",
        )
    return live_boot_backtrace_report(
        architecture=architecture,
        abi=selection.abi,
        family=selection.family,
        max_depth=max_depth,
        metadata=metadata,
        symbol_lookup=lookup_symbol_at,
        source_lookup=source_location_at,
        linker_lookup=linker_symbol_address,
        read=read_bytes,
        hart_id=selected,
        arm_snapshot_reader=unwind_context.arm_snapshot,
        extra_irq_stack_top_symbols=("__freertos_irq_stack_top",),
    )


def backtrace(
    adapter, target: str | None = None, max_depth: int = 32
) -> BacktraceReport:
    """Unwind one FreeRTOS task (or the current halted core context)."""
    if target is None:
        return _current_pc_backtrace(adapter, max_depth)
    res = resolve_or_legacy(
        lambda: resolve_task(target, adapter.layout),
        lambda: find_task(target, adapter.layout),
        find_task is not _adapter_find_task,
    )
    if res.status != "found" or res.value is None:
        reason = "ambiguous-target" if res.ambiguous else "task-not-found"
        msg = res.message or f"task {target!r} was not found in the scheduler lists"
        return stop_report(
            None,
            "unknown",
            None,
            max_depth,
            reason,
            msg,
            source="none",
            bounds="unknown",
            target=target,
        )
    return _backtrace_task_value(adapter, res.value, target, max_depth)


def _backtrace_task_value(
    adapter, value, target: str, max_depth: int = 32
) -> BacktraceReport:
    selection = adapter._context_selection()
    _state, core = task_state(value, adapter.layout)
    task = value_to_task(
        value, _state, core, adapter.layout, collect_stack_metrics=False
    )
    context = selection.context
    architecture = selection.isa or "unknown"
    if context is None or not context.verified:
        return stop_report(
            task,
            architecture,
            selection.abi,
            max_depth,
            selection.reason,
            "no verified save profile matches the image/configuration evidence",
            source="none",
            bounds="unknown",
            target=target,
        )
    low, high, bounds = unwind_context.task_bounds(task)
    if low is None or high is None:
        return stop_report(
            task,
            architecture,
            selection.abi,
            max_depth,
            "stack-bounds-unavailable",
            "the task records no usable stack span; enable configRECORD_STACK_HIGH_ADDRESS",
            source="none",
            bounds=bounds,
            target=target,
        )
    current_core = {
        address: core for core, address in current_tasks(adapter.layout)
    }.get(task.address)
    metadata = unwind_context.unwind_metadata(adapter)
    active_owner = _riscv_active_isr_owner(
        adapter, selection, metadata, known_task=task
    )
    live_owner = current_core is not None
    trap_top_override: int | None = None
    if isinstance(active_owner, tuple):
        owner_tcb, owner_top = active_owner
        if task.address == owner_tcb:
            live_owner = True
            trap_top_override = owner_top
        else:
            live_owner = False
    elif isinstance(active_owner, str) and current_core is not None:
        return stop_report(
            task,
            architecture,
            selection.abi,
            max_depth,
            active_owner,
            "the active RISC-V ISR frame does not match a unique interrupted task",
            source="current",
            bounds=bounds,
            target=target,
        )
    syscall = mpu_syscall_context(value, adapter.layout)
    ctx = unwind_context.TargetContext(
        adapter=adapter,
        value=value,
        task=task,
        target=target,
        selection=selection,
        low=low,
        high=high,
        bounds=bounds,
        current_core=current_core,
        metadata=metadata,
        max_depth=max_depth,
        live_owner=live_owner,
        trap_top_override=trap_top_override,
        syscall=syscall,
        interrupted_task_finder=lambda snap, ctx_obj, fpu_ctx, mstatus_off, ext_pc: (
            _resolve_riscv_interrupted_task(
                adapter,
                snap,
                ctx_obj,
                known_task=task,
                fpu_context=fpu_ctx,
                mstatus_offset=mstatus_off,
                exit_pc=ext_pc,
            )
        ),
    )
    resolved = unwind_context.resolve_target_seed(ctx)
    if isinstance(resolved, BacktraceReport):
        return resolved
    seed, scheduler_note, fault, scheduler_handler = resolved
    handler = unwind_context.prepare_handler_setup(
        ctx,
        seed,
        fault,
        scheduler_note=scheduler_note,
        scheduler_handler=scheduler_handler,
    )
    if isinstance(handler, BacktraceReport):
        return handler
    exit_pc = (
        unwind_context.target_exit_pc(ctx.metadata.elf if ctx.metadata else None)
        if selection.family == "riscv"
        else unwind_context.exit_pc()
    )
    messages = (
        [f"scheduler seed {scheduler_note}"] if scheduler_note is not None else []
    )
    if handler.metadata is None:
        messages.append("no ELF unwind metadata could be read")
    return unwind_task_report(
        ctx,
        replace(handler, seed=task_exit_root(handler.seed, exit_pc)),
        read=read_bytes,
        symbol_lookup=lookup_symbol_at,
        source_lookup=source_location_at,
        unwinder=unwind_chain,
        evidence=scheduler_note,
        messages=messages,
    )
