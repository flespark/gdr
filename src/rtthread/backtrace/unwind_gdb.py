"""GDB-facing RT-Thread backtrace orchestration (no target writes).

Pure saved-context and metadata parsing lives in :mod:`rtthread.backtrace.unwind`
and :mod:`core.backtrace.unwind`; this module resolves one thread, reads live or saved
registers through GDB and converts the bounded result to the adapter model.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from core.backtrace.unwind import (
    ElfImage,
    UnwindMetadata,
    unwind_chain,
)
from core.backtrace.unwind_gdb import (
    arm_boot_state,
    cached_unwind_metadata,
    live_boot_backtrace_report,
    stop_report,
    task_exit_root,
    unwind_task_report,
)
from core.gdb_bridge import (
    arch_or_default,
    eval_identifier,
    linker_symbol_address,
    loaded_object_path,
    lookup_symbol_at,
    read_bytes,
    read_int,
    source_location_at,
    value_address,
)
from core.gdb_layout import member_offset
from core.object_ref import resolve_or_legacy
from core.presentation import BacktraceReport
from core.stack_frame_parser import StackContextSelection
from rtthread.adapter import value_to_thread
from rtthread.backtrace import unwind_context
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
from rtthread.backtrace.unwind import (
    apply_switch_return_cfi as _apply_switch_return_cfi,
)
from rtthread.navigation import (
    find_thread,
    get_current_thread,
    infer_stack_growth,
    iter_threads,
    read_irq_nest,
    read_irq_switch_flag,
    resolve_thread,
)
from rtthread.navigation import (
    find_thread as _nav_find_thread,
)
from rtthread.stack_frame_profile import (
    select_context,
)
from rtthread.stackpc import (
    SavedPcLayout,
    decode_verified_saved_pc,
    selected_saved_pc_layout,
)

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


def _unwind_metadata(adapter) -> UnwindMetadata | None:
    """Parse the loaded image's unwind tables once per ELF path."""
    return cached_unwind_metadata(adapter, path_reader=loaded_object_path)


_context_cache: tuple[str, StackContextSelection] | None = None


def _backtrace_context() -> StackContextSelection:
    """Resolve ISA, ABI and the actual compiled libcpu save convention."""
    global _context_cache
    path = loaded_object_path()
    if path is None:
        return StackContextSelection(None, "unknown", None, "port-undetermined")
    if _context_cache is not None and _context_cache[0] == path:
        return _context_cache[1]
    elf = ElfImage.from_path(path)
    if elf is None:
        return StackContextSelection(None, "unknown", None, "port-undetermined")
    result = select_context(elf)
    _context_cache = (path, result)
    return result


def reset_context_cache() -> None:
    """Drop the image-derived save-profile decision when GDB replaces the image."""
    global _context_cache
    _context_cache = None


def saved_pc_setup(adapter, gdb_available: bool) -> tuple[SavedPcLayout, int] | None:
    """Resolve an image-proven saved-PC layout for the adapter session."""
    if not gdb_available:
        return None
    if not adapter._saved_pc_resolved:
        selection = _backtrace_context()
        if selection.isa in ("riscv64", "armv7-a"):
            switch = eval_identifier("rt_hw_context_switch")
            exit_path = (
                eval_identifier("rt_hw_context_switch_exit")
                if selection.isa == "armv7-a"
                else None
            )
            pointer_size = arch_or_default()[0] if selection.isa == "armv7-a" else 8
            adapter._saved_pc = selected_saved_pc_layout(
                selection,
                adapter.version,
                pointer_size,
                value_address(switch) if switch is not None else None,
                has_exit_path=exit_path is not None,
            )
        adapter._saved_pc_resolved = True
    return adapter._saved_pc


def is_arm_pre_first_task(gdb_module: Any) -> bool:
    """Return True when halted on ARM M-profile Boot MSP before the first thread runs."""
    selection = _backtrace_context()
    return (
        selection.family == "arm"
        and arm_boot_state(selection.isa, gdb_module=gdb_module) == "pre-first-task"
    )


def verified_thread_pc(sp: int, entry: int, *, endian) -> int | None:
    """Decode one non-running thread's PC from its verified ARM M-profile/RV32 profile."""
    selection = _backtrace_context()
    decoded = decode_verified_saved_pc(
        sp,
        entry,
        selection,
        read=read_bytes,
        symbolised=lambda address: lookup_symbol_at(address) is not None,
        endian=endian,
    )
    return decoded.pc if decoded is not None else None


def reset_adapter(adapter) -> None:
    """Drop image-derived decisions and unwind tables for one session."""
    reset_context_cache()
    adapter._saved_pc = None
    adapter._saved_pc_resolved = False
    adapter._unwind_cache = None


_ARM_M_ISAS = frozenset(("armv6-m", "armv7-m", "armv7e-m", "armv8-m.mainline"))
_RT_SCHEDULE_ACTIVE_SYMBOLS = frozenset(
    (
        "rt_schedule",
        "rt_schedule_insert_thread",
        "rt_schedule_remove_thread",
        "_rt_scheduler_stack_check",
    )
)


def _is_schedule_active_symbol(name: str) -> bool:
    return name in _RT_SCHEDULE_ACTIVE_SYMBOLS or name.startswith(
        "_rt_scheduler_stack_check."
    )


def _stack_growth(low: int, high: int) -> bool | None:
    """Infer growth direction from bounded fill sentinels at valid stack edges."""
    size = high - low
    if size <= 0:
        return None
    edge = min(size, 16)
    low_edge = read_bytes(low, edge)
    high_edge = read_bytes(high - edge, edge)
    if (
        low_edge is None
        or high_edge is None
        or len(low_edge) != edge
        or len(high_edge) != edge
    ):
        return None
    return infer_stack_growth(low_edge, high_edge)


def _thread_from_sp_ptr(ptr: int | None, layout):
    sp_offset = member_offset("struct rt_thread", ("sp",))
    if ptr in (None, 0) or sp_offset is None:
        return None
    assert ptr is not None
    return find_thread(f"{ptr - sp_offset:#x}", layout)


def _thread_owning_sp(layout, sp: int):
    if sp <= 0:
        return None
    owner = None
    for cand in iter_threads(layout):
        info = value_to_thread(cand, layout, collect_stack_metrics=False)
        low, high = info.stack_addr, info.stack_addr + info.stack_size
        if low and info.stack_size and low <= sp <= high:
            if owner is not None:
                return None
            owner = cand
    return owner


def _resolve_live_owner(
    adapter,
    current,
    metadata: UnwindMetadata | None,
    selection: StackContextSelection,
    *,
    flag: int | None,
):
    """Return the thread (or ``None`` for boot MSP) owning the live CPU state."""
    if current is None or flag != 0:
        return current
    live_pc: int | None = None
    live_sp = 0
    if selection.isa in _ARM_M_ISAS:
        if (
            arm_boot_state(
                selection.isa,
                metadata=metadata,
                scheduler_symbols=ARM_SCHEDULER_SYMBOLS,
                snapshot_reader=unwind_context.arm_snapshot,
            )
            == "pre-first-task"
        ):
            return None
        snapshot, _reason = unwind_context.arm_snapshot()
        if snapshot is None:
            return current
        live_pc = snapshot.pc & ~1
        live_sp = snapshot.psp if (snapshot.xpsr & 0x1FF) else snapshot.sp
    elif selection.family == "riscv" and metadata is not None:
        xlen = 64 if selection.isa == "riscv64" else 32
        rv_snap, _reason = unwind_context.riscv_snapshot(xlen=xlen)
        nest = read_irq_nest()
        if rv_snap is None or nest not in (None, 0):
            return current
        live_pc, live_sp = rv_snap.pc, rv_snap.sp
        if (
            not riscv_pc_in_scheduler_symbol(metadata.elf, live_pc)
            and (sym := metadata.elf.function_containing(live_pc)) is not None
            and sym.name in ("rt_system_scheduler_start", "rt_schedule_remove_thread")
            and _thread_owning_sp(adapter.layout, live_sp) is None
        ):
            return None
    else:
        return current

    if metadata is None or live_pc is None or live_sp <= 0:
        return current
    sym = metadata.elf.function_containing(live_pc)
    if sym is None or not _is_schedule_active_symbol(sym.name):
        return current
    cur_info = value_to_thread(current, adapter.layout, collect_stack_metrics=False)
    cur_low, cur_high = cur_info.stack_addr, cur_info.stack_addr + cur_info.stack_size
    if cur_low and cur_info.stack_size and cur_low <= live_sp <= cur_high:
        return current
    outgoing = _thread_owning_sp(adapter.layout, live_sp)
    return current if outgoing is None else outgoing


def _riscv_smp_live_stage_thread(
    adapter,
    profile,
    stage,
    snapshot,
    sp_offset: int | None,
):
    """Resolve the thread actively owning an SMP scheduler/helper stop."""
    if not getattr(profile, "smp", False) or sp_offset is None:
        return None
    if stage.name in (
        "context-switch-sp-loaded",
        "switch-interrupt-sp-loaded",
        "cpus-lock-restore",
    ):
        owner = _thread_owning_sp(adapter.layout, snapshot.sp)
        if owner is not None:
            return owner
        for reg in (10, 13):
            value = snapshot.registers.get(reg)
            if value:
                candidate = find_thread(f"{value:#x}", adapter.layout)
                if candidate is not None:
                    return candidate
        return None
    if stage.name in ("switch-to-entry", "switch-to-sp-loaded"):
        registers = snapshot.registers
        a0 = registers.get(10)
        a1 = registers.get(11)
        if stage.name == "switch-to-entry" and a0:
            candidate = find_thread(f"{a0 - sp_offset:#x}", adapter.layout)
            if candidate is not None:
                return candidate
        for value in (a1, a0):
            if value:
                candidate = find_thread(f"{value:#x}", adapter.layout)
                if candidate is not None:
                    return candidate
        if stage.name == "switch-to-sp-loaded":
            return _thread_owning_sp(adapter.layout, snapshot.sp)
    return None


def _riscv_smp_incoming_thread(adapter, metadata, selection):
    """Resolve an SMP first-start incoming thread before current_thread is set."""
    if not isinstance(metadata.elf, ElfImage):
        return None
    xlen = 64 if selection.isa == "riscv64" else 32
    profile, _reason = build_riscv_scheduler_profile(metadata.elf)
    if profile is None or not getattr(profile, "smp", False):
        return None
    snapshot, _snap_reason = unwind_context.riscv_snapshot(xlen=xlen)
    if snapshot is None:
        return None
    stage = classify_riscv_stage(profile, snapshot.pc)
    if isinstance(stage, str) or stage is None:
        return None
    if stage.name not in ("switch-to-entry", "switch-to-sp-loaded"):
        return None
    sp_offset = member_offset("struct rt_thread", ("sp",))
    return _riscv_smp_live_stage_thread(adapter, profile, stage, snapshot, sp_offset)


def _current_pc_backtrace(adapter, max_depth: int) -> BacktraceReport:
    current = get_current_thread()
    selection = _backtrace_context()
    architecture = selection.isa or "unknown"
    metadata = _unwind_metadata(adapter)
    flag = (
        read_irq_switch_flag()
        if selection.family == "riscv"
        else read_int(eval_identifier("rt_thread_switch_interrupt_flag"))
    )
    live_owner = _resolve_live_owner(adapter, current, metadata, selection, flag=flag)
    if live_owner is None and selection.family == "riscv" and metadata is not None:
        live_owner = _riscv_smp_incoming_thread(adapter, metadata, selection)
    if live_owner is not None:
        value = live_owner
        if selection.isa in _ARM_M_ISAS and metadata is not None:
            profile = build_scheduler_profile(metadata.elf)
            snapshot, _reason = unwind_context.arm_snapshot()
            if profile is not None and snapshot is not None:
                stage = classify_scheduler_stage(profile, snapshot.pc)
                use_from = (stage is None and flag == 1) or (
                    stage is not None
                    and stage.name
                    in (
                        "switch-return",
                        "pendsv-entry",
                        "pendsv-save-pending",
                        "pendsv-save-written",
                    )
                )
                if use_from:
                    outgoing = _thread_from_sp_ptr(
                        read_int(eval_identifier("rt_interrupt_from_thread")),
                        adapter.layout,
                    )
                    if outgoing is not None:
                        value = outgoing
        elif selection.family == "riscv" and metadata is not None:
            xlen = 64 if selection.isa == "riscv64" else 32
            rv_profile, _reason = build_riscv_scheduler_profile(metadata.elf)
            rv_snapshot, _snap_reason = unwind_context.riscv_snapshot(xlen=xlen)
            if rv_profile is not None and rv_snapshot is not None:
                rv_stage = classify_riscv_stage(rv_profile, rv_snapshot.pc)
                sp_offset = member_offset("struct rt_thread", ("sp",))
                if (
                    not isinstance(rv_stage, str)
                    and rv_stage is not None
                    and rv_stage.name
                    in (
                        "context-switch-entry",
                        "context-switch-fpu-saving",
                        "context-switch-saving",
                    )
                    and sp_offset is not None
                ):
                    live_a0 = rv_snapshot.registers.get(10)
                    if live_a0 is None:
                        live_a0, _ = unwind_context.riscv_call_args(xlen)
                    outgoing = (
                        find_thread(f"{live_a0 - sp_offset:#x}", adapter.layout)
                        if rv_stage.pc <= rv_profile.switch_a0_clobber_pc
                        and live_a0 not in (None, 0)
                        else _thread_owning_sp(adapter.layout, rv_snapshot.sp)
                    )
                    if outgoing is not None:
                        value = outgoing
                elif not isinstance(rv_stage, str) and rv_stage is not None:
                    smp_owner = _riscv_smp_live_stage_thread(
                        adapter, rv_profile, rv_stage, rv_snapshot, sp_offset
                    )
                    if smp_owner is not None:
                        value = smp_owner
                if (rv_stage is None and flag == 1) or (
                    not isinstance(rv_stage, str)
                    and rv_stage is not None
                    and (
                        (rv_stage.name in ("trap-entry", "trap-dispatch") and flag == 1)
                        or (
                            rv_stage.name
                            in (
                                "trap-epilogue-before-switch-store",
                                "trap-epilogue-before-switch-load",
                            )
                            and (
                                flag == 1 or rv_stage.pc > rv_profile.trap_clear_flag_pc
                            )
                        )
                    )
                ):
                    outgoing = _thread_from_sp_ptr(
                        read_int(eval_identifier("rt_interrupt_from_thread")),
                        adapter.layout,
                    )
                    if outgoing is not None:
                        value = outgoing
        target_addr = value_address(value)
        target_label = (
            f"{target_addr:#x}"
            if isinstance(target_addr, int) and target_addr
            else "<current>"
        )
        return _backtrace_thread(adapter, value, target_label, max_depth)

    if selection.context is None or not selection.context.verified:
        return stop_report(
            None,
            architecture,
            selection.abi,
            max_depth,
            selection.reason,
            "no verified libcpu save profile matches the image evidence",
            bounds="unknown",
            target="<current>",
        )
    if flag:
        return stop_report(
            None,
            architecture,
            selection.abi,
            max_depth,
            "scheduler-current-tcb-unavailable",
            "rt_current_thread is unavailable while a switch is pending",
            bounds="unknown",
            target="<current>",
        )
    if selection.isa in _ARM_M_ISAS and metadata is not None:
        snapshot, _reason = unwind_context.arm_snapshot()
        if snapshot is not None:
            sym = metadata.elf.function_containing(snapshot.pc & ~1)
            if sym is not None and sym.name in ARM_SCHEDULER_SYMBOLS:
                return stop_report(
                    None,
                    architecture,
                    selection.abi,
                    max_depth,
                    "scheduler-current-tcb-unavailable",
                    "rt_current_thread is unavailable inside a scheduler handler",
                    bounds="unknown",
                    target="<current>",
                )
    elif selection.family == "riscv" and metadata is not None:
        xlen = 64 if selection.isa == "riscv64" else 32
        rv_snapshot, _reason = unwind_context.riscv_snapshot(xlen=xlen)
        if rv_snapshot is not None and riscv_pc_in_scheduler_symbol(
            metadata.elf, rv_snapshot.pc
        ):
            return stop_report(
                None,
                architecture,
                selection.abi,
                max_depth,
                "scheduler-current-tcb-unavailable",
                "rt_current_thread is unavailable inside a RISC-V scheduler handler",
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
        arm_snapshot_reader=unwind_context.arm_snapshot,
    )


def backtrace(
    adapter, target: str | None = None, max_depth: int = 32
) -> BacktraceReport:
    """Unwind one RT-Thread thread (or the current halted core context)."""
    if target is None:
        return _current_pc_backtrace(adapter, max_depth)
    res = resolve_or_legacy(
        lambda: resolve_thread(target, adapter.layout),
        lambda: find_thread(target, adapter.layout),
        find_thread is not _nav_find_thread,
    )
    if res.status != "found" or res.value is None:
        reason = "ambiguous-target" if res.ambiguous else "task-not-found"
        msg = res.message or f"thread {target!r} was not found in the registry"
        return BacktraceReport(
            task=target,
            address=0,
            architecture="unknown",
            method="none",
            source="none",
            complete=False,
            stop_reason=reason,
            truncated=False,
            max_depth=max_depth,
            bounds="unknown",
            frames=[],
            messages=[msg],
        )
    return _backtrace_thread(adapter, res.value, target, max_depth)


def _backtrace_thread(
    adapter, value, target: str, max_depth: int = 32
) -> BacktraceReport:
    selection = _backtrace_context()
    thread = value_to_thread(value, adapter.layout, collect_stack_metrics=False)
    context = selection.context
    architecture = selection.isa or "unknown"
    if context is None or not context.verified:
        return stop_report(
            thread,
            architecture,
            selection.abi,
            max_depth,
            selection.reason,
            "no verified libcpu save profile matches the image evidence",
            source="none",
            bounds="unknown",
            target=target,
        )
    low = thread.stack_addr or None
    high = low + thread.stack_size if low is not None and thread.stack_size else None
    if low is None or high is None:
        return stop_report(
            thread,
            architecture,
            selection.abi,
            max_depth,
            "stack-bounds-unavailable",
            "the thread records no usable stack address and size",
            source="none",
            bounds="unknown",
            target=target,
        )
    grows_up = (
        _stack_growth(low, high)
        if thread.stack_grows_up is None
        else thread.stack_grows_up
    )
    if grows_up is not False:
        reason = (
            "unsupported-stack-direction" if grows_up else "stack-direction-unavailable"
        )
        message = (
            "stack growth direction is upward; only downward stacks are supported"
            if grows_up
            else "stack growth direction cannot be proven from configuration or fill sentinels"
        )
        return stop_report(
            thread,
            architecture,
            selection.abi,
            max_depth,
            reason,
            message,
            source="none",
            target=target,
        )
    current = get_current_thread()
    metadata = _unwind_metadata(adapter)
    flag = (
        read_irq_switch_flag()
        if selection.family == "riscv"
        else read_int(eval_identifier("rt_thread_switch_interrupt_flag"))
    )
    live_owner = _resolve_live_owner(adapter, current, metadata, selection, flag=flag)
    ctx = unwind_context.TargetContext(
        task=thread,
        target=target,
        selection=selection,
        low=low,
        high=high,
        current=current,
        is_current=live_owner is not None
        and value_address(live_owner) == thread.address,
        metadata=metadata,
        max_depth=max_depth,
    )
    resolved = unwind_context.resolve_target_seed(ctx)
    if isinstance(resolved, BacktraceReport):
        return resolved
    seed, scheduler_decision, scheduler_note, fault, scheduler_handler = resolved
    exit_pc = unwind_context.exit_pc()
    if seed.root_reason != "signal-entry":
        seed = task_exit_root(seed, exit_pc)
    handler = unwind_context.prepare_handler_setup(
        ctx,
        seed,
        fault,
        scheduler_decision=scheduler_decision,
        exit_pc=exit_pc,
        scheduler_handler=scheduler_handler,
    )
    if isinstance(handler, BacktraceReport):
        return handler
    return unwind_task_report(
        ctx,
        replace(
            handler,
            metadata=_apply_switch_return_cfi(handler.metadata, scheduler_decision),
        ),
        read=read_bytes,
        symbol_lookup=lookup_symbol_at,
        source_lookup=source_location_at,
        unwinder=unwind_chain,
        evidence=scheduler_note,
        messages=[scheduler_note] if scheduler_note is not None else [],
        allow_frame_pointer=architecture != "armv7-a",
    )
