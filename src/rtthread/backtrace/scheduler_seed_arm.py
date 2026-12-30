"""Owner-consistent ARM M-profile scheduler-transition seeds for RT-Thread (pure).

RT-Thread updates ``rt_current_thread`` to the incoming thread before calling
``rt_hw_context_switch`` / ``rt_hw_context_switch_to`` and leaves
``rt_interrupt_from_thread`` / ``rt_interrupt_to_thread`` populated after
PendSV finishes.  A switch is active only while
``rt_thread_switch_interrupt_flag != 0`` or the stopped PC falls inside verified
switch handlers.  RISC-V seeds live in
:mod:`rtthread.backtrace.scheduler_seed_riscv`.
"""

from __future__ import annotations

from collections.abc import Mapping

from core.backtrace.scheduler_seed import (
    SchedulerSeed,
    frame_in_bounds,
    saved_core_matches,
)
from core.backtrace.unwind import SeedFrame
from core.elf import Endian, Reader
from core.stack_frame_parser import (
    SavedStackContext,
    StackContextSelection,
    armv8m_psplim_valid,
    read_slot,
)

from .arm_scheduler_switch import SchedulerProfile, SchedulerStage, classify_stage
from .unwind import (
    ARMV7EM_EXC_RETURN_SLOT,
    ARMV8M_MAINLINE_BASIC_EXC_RETURN,
    ARMV8M_MAINLINE_EXTENDED_EXC_RETURN,
    decode_armv7em_saved_context,
    decode_armv8m_mainline_saved_context,
    decode_saved_context,
)

_XPSR_T_BIT = 1 << 24
_XPSR_STKALIGN_BIT = 1 << 9
_XPSR_IPSR_MASK = 0x1FF
_EXC_RETURN_THREAD_PSP = 0xFFFFFFFD
_EXC_RETURN_THREAD_PSP_FPU = 0xFFFFFFED
_CORE_REGS = tuple(range(4, 12))
_HW_FRAME_SLOTS = (
    (0, 0),
    (1, 4),
    (2, 8),
    (3, 12),
    (12, 16),
    (14, 20),
)
_HW_BASIC_BYTES = 32
_HW_FPU_BYTES = 104


def _sw_size(context: SavedStackContext) -> int:
    return dict(context.registers)[0]


def _select_effective_context(
    profile: SchedulerProfile,
    selection: StackContextSelection,
    *,
    top: int,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
) -> tuple[SavedStackContext | None, int | None, str]:
    if selection.context is None:
        return None, None, "unsupported-port"
    if profile.isa in ("armv6-m", "armv7-m") or (
        profile.isa == "armv7e-m" and not profile.fpu
    ):
        return selection.context, None, "ok"
    if profile.isa == "armv7e-m":
        flag = read_slot(
            read,
            top + ARMV7EM_EXC_RETURN_SLOT,
            4,
            endian,
            stack_low=low,
            stack_high=high,
        )
        if flag is None:
            return None, None, "saved-context-unreadable"
        if flag == 0:
            return selection.context, 0, "ok"
        if flag == 1 and selection.alt_context is not None:
            return selection.alt_context, 1, "ok"
        return None, None, "unsupported-extension-context"
    header = tuple(
        read_slot(read, top + offset, 4, endian, stack_low=low, stack_high=high)
        for offset in range(0, 16, 4)
    )
    if None in header:
        return None, None, "saved-context-unreadable"
    exc_return = header[1]
    ctx = (
        selection.context
        if exc_return == ARMV8M_MAINLINE_BASIC_EXC_RETURN
        else selection.alt_context
        if exc_return == ARMV8M_MAINLINE_EXTENDED_EXC_RETURN
        else None
    )
    if (
        ctx is None
        or header[0] != 0
        or not armv8m_psplim_valid(header[2], stack_low=low, sp=top + ctx.sp_offset)
        or header[3] is None
        or header[3] & 1
    ):
        return None, None, "unsupported-extension-context"
    return ctx, exc_return, "ok"


def _armv8m_control_valid(control: int | None, *, allow_fpu: bool) -> bool:
    if control is None or control & ~0xE:
        return False
    fpca = bool(control & 0x4)
    sfpa = bool(control & 0x8)
    return not sfpa or (allow_fpu and fpca)


def _save_written_core_matches(
    *,
    profile: SchedulerProfile,
    context: SavedStackContext,
    sw_meta: int | None,
    top: int,
    read: Reader,
    registers: Mapping[int, int],
    low: int,
    high: int,
    endian: Endian,
) -> bool:
    if profile.isa == "armv7e-m" and profile.fpu:
        if registers.get(4) != sw_meta:
            return False
        check_regs: tuple[int, ...] = tuple(range(5, 12))
    elif profile.isa == "armv8-m.mainline":
        saved_psplim = read_slot(
            read, top + 8, context.pointer_size, endian, stack_low=low, stack_high=high
        )
        saved_ctrl = read_slot(
            read, top + 12, context.pointer_size, endian, stack_low=low, stack_high=high
        )
        if (
            registers.get(2) != 0
            or registers.get(3) != sw_meta
            or not armv8m_psplim_valid(
                saved_psplim, stack_low=low, sp=top + context.sp_offset
            )
            or registers.get(4) != saved_psplim
            or not _armv8m_control_valid(
                saved_ctrl, allow_fpu=profile.fpu and context.fpu
            )
            or registers.get(5) != saved_ctrl
        ):
            return False
        check_regs = tuple(range(6, 12))
    else:
        check_regs = _CORE_REGS
    return saved_core_matches(
        read=read,
        top=top,
        context=context,
        registers=registers,
        low=low,
        high=high,
        endian=endian,
        check_regs=check_regs,
    )


def _decode_hw_frame(
    *,
    hw_sp: int,
    core_regs: Mapping[int, int],
    fpu_extended: bool,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    stkalign: bool,
    entry: int | None,
    fill_word: int,
    source: str,
) -> tuple[SeedFrame | None, str]:
    frame_bytes = _HW_FPU_BYTES if fpu_extended else _HW_BASIC_BYTES
    if not frame_in_bounds(low, high, hw_sp, frame_bytes):
        return None, "scheduler-frame-outside-task-stack"
    registers: dict[int, int] = {
        register: core_regs[register]
        for register in _CORE_REGS
        if register in core_regs
    }
    if len(registers) != len(_CORE_REGS):
        return None, "live-registers-unavailable"
    for register, offset in _HW_FRAME_SLOTS:
        value = read_slot(
            read, hw_sp + offset, 4, endian, stack_low=low, stack_high=high
        )
        if value is None:
            return None, "scheduler-context-unreadable"
        registers[register] = value
    pc = read_slot(read, hw_sp + 24, 4, endian, stack_low=low, stack_high=high)
    xpsr = read_slot(read, hw_sp + 28, 4, endian, stack_low=low, stack_high=high)
    if pc is None or xpsr is None:
        return None, "scheduler-context-unreadable"
    if not xpsr & _XPSR_T_BIT:
        return None, "scheduler-frame-not-thumb"
    if xpsr & _XPSR_IPSR_MASK:
        return None, "scheduler-frame-ipsr-invalid"
    code_pc = pc & ~1
    unstarted = bool(
        entry
        and source == "unstarted-candidate"
        and code_pc == (entry & ~1)
        and all(registers[reg] == fill_word for reg in _CORE_REGS)
    )
    if code_pc == 0 or ((pc & 1) and not unstarted):
        return None, "scheduler-frame-pc-invalid"
    caller_sp = (
        hw_sp + frame_bytes + (4 if stkalign and (xpsr & _XPSR_STKALIGN_BIT) else 0)
    )
    if caller_sp > high:
        return None, "scheduler-frame-outside-task-stack"
    registers[13] = caller_sp
    registers[15] = code_pc
    resolved_source = (
        "unstarted"
        if unstarted
        else ("current" if source == "unstarted-candidate" else source)
    )
    root_pc = (entry & ~1) if entry else None
    return (
        SeedFrame(
            pc=code_pc,
            sp=caller_sp,
            regs=registers,
            source=resolved_source,
            root_pc=code_pc if unstarted else root_pc,
        ),
        "ok",
    )


def _decode_saved_thread(
    selection: StackContextSelection,
    *,
    top: int,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    entry: int | None,
) -> tuple[SeedFrame | None, str]:
    context = selection.context
    if context is None:
        return None, "unsupported-port"
    if selection.alt_context is not None and selection.isa in (
        "armv7e-m",
        "armv8-m.mainline",
    ):
        decode_pair = (
            decode_armv7em_saved_context
            if selection.isa == "armv7e-m"
            else decode_armv8m_mainline_saved_context
        )
        return decode_pair(
            top,
            read,
            basic=context,
            fpu=selection.alt_context,
            endian=endian,
            entry=entry or None,
            stack_low=low,
            stack_high=high,
        )
    return decode_saved_context(
        context,
        top,
        read,
        endian=endian,
        entry=entry or None,
        stack_low=low,
        stack_high=high,
    )


def _stage_detail(stage: SchedulerStage | None, default: str) -> tuple[str, str]:
    if stage is None:
        return default, "interrupt active prior to PendSV entry"
    return stage.name, stage.detail


def _check_restored_state(
    profile: SchedulerProfile,
    context: SavedStackContext,
    sw_meta: int | None,
    stage: SchedulerStage,
    live_regs: Mapping[int, int],
    live_psplim: int | None,
    live_control: int | None,
    *,
    expected_psplim: int | None = None,
    stack_low: int | None = None,
    expected_sp: int | None = None,
) -> str | None:
    if profile.isa == "armv7e-m" and profile.fpu:
        if live_regs.get(3) != sw_meta:
            return "scheduler-restore-window-inconsistent"
        if stage.name == "pendsv-exception-return":
            want_lr = (
                _EXC_RETURN_THREAD_PSP_FPU if context.fpu else _EXC_RETURN_THREAD_PSP
            )
            if live_regs.get(14) != want_lr:
                return "scheduler-exc-return-inconsistent"
        return None
    if profile.isa == "armv8-m.mainline":
        if (
            not armv8m_psplim_valid(live_psplim, stack_low=stack_low, sp=expected_sp)
            or (expected_psplim is not None and live_psplim != expected_psplim)
            or not _armv8m_control_valid(
                live_control, allow_fpu=profile.fpu and context.fpu
            )
        ):
            return "unsupported-extension-context"
        if live_regs.get(14) != sw_meta:
            return "scheduler-exc-return-inconsistent"
        return None
    if stage.name == "pendsv-exception-return":
        if profile.isa == "armv6-m":
            if live_regs.get(0) != _EXC_RETURN_THREAD_PSP:
                return "scheduler-exc-return-inconsistent"
        elif live_regs.get(14) != _EXC_RETURN_THREAD_PSP:
            return "scheduler-exc-return-inconsistent"
    return None


def _resolve_old_thread(
    profile: SchedulerProfile,
    selection: StackContextSelection,
    stage: SchedulerStage | None,
    *,
    flag_value: int,
    from_ptr: int,
    thread_sp: int,
    thread_entry: int | None,
    low: int,
    high: int,
    endian: Endian,
    stkalign: bool,
    read: Reader,
    live_pc: int,
    live_sp: int,
    live_psp: int | None,
    live_exc: int,
    live_regs: Mapping[int, int],
) -> SchedulerSeed | str:
    stage_name, stage_detail = _stage_detail(stage, "pending-before-pendsv")
    if stage is None or stage.name == "switch-return":
        if flag_value != 1:
            return "scheduler-transition-unproven"
        if live_exc == 14:
            return "scheduler-stage-ambiguous:PendSV_Handler"
        if live_exc == 0:
            if not frame_in_bounds(low, high, live_sp, 0) or live_sp != live_psp:
                return "scheduler-psp-inconsistent"
            seed = SeedFrame(
                pc=live_pc & ~1,
                sp=live_sp,
                regs=dict(live_regs),
                source="current",
                root_pc=(thread_entry & ~1) if thread_entry else None,
            )
            return SchedulerSeed(seed, stage_name, "old", stage_detail)
        if live_psp is None or not frame_in_bounds(low, high, live_psp, 0):
            return "exception-task-context-conflict"
        regs = dict(live_regs)
        regs[13] = live_sp
        seed = SeedFrame(
            pc=live_pc & ~1,
            sp=live_sp,
            regs=regs,
            source="current",
            exception_number=live_exc,
            process_sp=live_psp,
            root_pc=(thread_entry & ~1) if thread_entry else None,
        )
        return SchedulerSeed(seed, stage_name, "old", stage_detail)

    if live_exc != 14:
        return "scheduler-transition-unproven"

    if stage.name in ("pendsv-entry", "pendsv-save-pending"):
        want_flag = 1 if stage.name == "pendsv-entry" else 0
        if flag_value != want_flag:
            return "scheduler-transition-unproven"
        exc_lr = live_regs.get(14, 0)
        allowed_lr = (
            (_EXC_RETURN_THREAD_PSP, _EXC_RETURN_THREAD_PSP_FPU)
            if (profile.isa == "armv7e-m" and profile.fpu)
            or profile.isa == "armv8-m.mainline"
            else (_EXC_RETURN_THREAD_PSP,)
        )
        if exc_lr not in allowed_lr:
            return "scheduler-exc-return-inconsistent"
        fpu_ext = exc_lr == _EXC_RETURN_THREAD_PSP_FPU
        if live_psp is None:
            return "scheduler-psp-inconsistent"
        seed, reason = _decode_hw_frame(
            hw_sp=live_psp,
            core_regs=live_regs,
            fpu_extended=fpu_ext,
            read=read,
            low=low,
            high=high,
            endian=endian,
            stkalign=stkalign,
            entry=thread_entry,
            fill_word=selection.context.fill_word if selection.context else 0xDEADBEEF,
            source="current",
        )
        if seed is None:
            return reason
        return SchedulerSeed(seed, stage_name, "old", stage_detail)

    if stage.name == "pendsv-save-written":
        if flag_value != 0 or live_regs.get(0) != from_ptr:
            return "scheduler-save-window-inconsistent"
        top = live_regs.get(1)
        if top is None or live_psp is None:
            return "scheduler-save-window-inconsistent"
        context, sw_meta, ctx_reason = _select_effective_context(
            profile, selection, top=top, read=read, low=low, high=high, endian=endian
        )
        if context is None:
            return ctx_reason
        if top + _sw_size(context) != live_psp:
            return "scheduler-save-window-inconsistent"
        if not _save_written_core_matches(
            profile=profile,
            context=context,
            sw_meta=sw_meta,
            top=top,
            read=read,
            registers=live_regs,
            low=low,
            high=high,
            endian=endian,
        ):
            return "scheduler-save-window-inconsistent"
        seed, reason = _decode_saved_thread(
            selection,
            top=top,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if seed is None:
            return reason
        seed = SeedFrame(
            pc=seed.pc,
            sp=seed.sp,
            regs=seed.regs,
            source="saved-buffer",
            root_pc=seed.root_pc,
        )
        return SchedulerSeed(seed, stage_name, "old", stage_detail)

    # pendsv-switch-to, pendsv-saved-sp, pendsv-restored-pending-psp, pendsv-psp-written, pendsv-exception-return
    if flag_value != 0:
        return "scheduler-transition-unproven"
    context, _meta, ctx_reason = _select_effective_context(
        profile, selection, top=thread_sp, read=read, low=low, high=high, endian=endian
    )
    if context is None:
        return ctx_reason
    if stage.name in (
        "pendsv-switch-to",
        "pendsv-saved-sp",
        "pendsv-restored-pending-psp",
    ) and live_psp != thread_sp + _sw_size(context):
        return "scheduler-saved-sp-inconsistent"
    seed, reason = _decode_saved_thread(
        selection,
        top=thread_sp,
        read=read,
        low=low,
        high=high,
        endian=endian,
        entry=thread_entry,
    )
    if seed is None:
        return reason
    return SchedulerSeed(seed, stage_name, "old", stage_detail)


def _resolve_new_thread(
    profile: SchedulerProfile,
    selection: StackContextSelection,
    stage: SchedulerStage | None,
    *,
    flag_value: int,
    thread_sp: int,
    thread_entry: int | None,
    low: int,
    high: int,
    endian: Endian,
    stkalign: bool,
    read: Reader,
    live_psp: int | None,
    live_exc: int,
    live_regs: Mapping[int, int],
    live_psplim: int | None,
    live_control: int | None,
) -> SchedulerSeed | str:
    stage_name, stage_detail = _stage_detail(stage, "pending-before-pendsv")
    if stage is None or stage.name in (
        "switch-return",
        "pendsv-entry",
        "pendsv-save-pending",
        "pendsv-save-written",
        "pendsv-switch-to",
        "pendsv-saved-sp",
    ):
        want_flag = (
            1
            if (stage is None or stage.name in ("switch-return", "pendsv-entry"))
            else 0
        )
        if flag_value != want_flag:
            return "scheduler-transition-unproven"
        if stage is not None and stage.name != "switch-return" and live_exc != 14:
            return "scheduler-transition-unproven"
        if (
            stage is not None
            and stage.name == "pendsv-saved-sp"
            and live_regs.get(1) != thread_sp
        ):
            return "scheduler-restore-window-inconsistent"
        seed, reason = _decode_saved_thread(
            selection,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if seed is None:
            return reason
        return SchedulerSeed(seed, stage_name, "new", stage_detail)

    if flag_value != 0 or live_exc != 14:
        return "scheduler-transition-unproven"
    context, sw_meta, ctx_reason = _select_effective_context(
        profile, selection, top=thread_sp, read=read, low=low, high=high, endian=endian
    )
    if context is None:
        return ctx_reason
    expected_hw_sp = thread_sp + _sw_size(context)
    if stage.name == "pendsv-restored-pending-psp":
        if live_regs.get(1) != expected_hw_sp:
            return "scheduler-restore-window-inconsistent"
    elif live_psp != expected_hw_sp:
        return "scheduler-psp-inconsistent"
    if not saved_core_matches(
        read=read,
        top=thread_sp,
        context=context,
        registers=live_regs,
        low=low,
        high=high,
        endian=endian,
    ):
        return "scheduler-restore-window-inconsistent"
    expected_psplim = (
        read_slot(read, thread_sp + 8, 4, endian, stack_low=low, stack_high=high)
        if profile.isa == "armv8-m.mainline"
        else None
    )
    reg_reason = _check_restored_state(
        profile,
        context,
        sw_meta,
        stage,
        live_regs,
        live_psplim,
        live_control,
        expected_psplim=expected_psplim,
        stack_low=low,
        expected_sp=thread_sp + context.sp_offset,
    )
    if reg_reason is not None:
        return reg_reason
    seed, reason = _decode_hw_frame(
        hw_sp=expected_hw_sp,
        core_regs=live_regs,
        fpu_extended=context.fpu,
        read=read,
        low=low,
        high=high,
        endian=endian,
        stkalign=stkalign,
        entry=thread_entry,
        fill_word=context.fill_word,
        source="unstarted-candidate",
    )
    if seed is None:
        return reason
    return SchedulerSeed(seed, stage_name, "new", stage_detail)


def build_stage_seed(
    profile: SchedulerProfile,
    selection: StackContextSelection,
    *,
    flag_value: int | None,
    from_ptr: int | None,
    to_ptr: int | None,
    sp_offset: int | None,
    thread_addr: int,
    thread_sp: int,
    thread_entry: int | None,
    current_addr: int | None,
    low: int,
    high: int,
    endian: Endian,
    stkalign: bool,
    read: Reader,
    live_pc: int,
    live_sp: int,
    live_psp: int | None,
    live_exc: int,
    live_regs: Mapping[int, int],
    live_psplim: int | None = None,
    live_control: int | None = None,
) -> SchedulerSeed | None | str:
    """Resolve one scheduler-transition seed or return an explicit failure reason.

    Returns ``None`` only when both the pending-switch flag is zero and ``live_pc``
    lies outside verified scheduler handlers.
    """
    if flag_value is None or from_ptr is None or to_ptr is None or sp_offset is None:
        return "scheduler-state-unavailable"
    stage = classify_stage(profile, live_pc)
    if flag_value == 0 and stage is None:
        return None
    if profile.trustzone_symbol is not None:
        tz_val = read_slot(read, profile.trustzone_symbol, 4, endian)
        if tz_val is None:
            return "scheduler-state-unavailable"
        if tz_val != 0:
            return "scheduler-trustzone-unsupported"
    if stage is not None and stage.name == "ambiguous":
        return f"scheduler-stage-ambiguous:{stage.function}"
    if to_ptr == 0:
        return "scheduler-transition-unproven"
    if current_addr is None or current_addr + sp_offset != to_ptr:
        return "scheduler-owner-inconsistent"

    target_sp_addr = thread_addr + sp_offset
    from_match = from_ptr != 0 and target_sp_addr == from_ptr
    to_match = target_sp_addr == to_ptr
    if from_match and to_match:
        return "scheduler-owner-inconsistent"

    if not from_match and not to_match:
        seed, reason = _decode_saved_thread(
            selection,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if seed is None:
            return reason
        stage_name, stage_detail = _stage_detail(stage, "pending-before-pendsv")
        return SchedulerSeed(seed, stage_name, "other", stage_detail)

    if from_match:
        return _resolve_old_thread(
            profile,
            selection,
            stage,
            flag_value=flag_value,
            from_ptr=from_ptr,
            thread_sp=thread_sp,
            thread_entry=thread_entry,
            low=low,
            high=high,
            endian=endian,
            stkalign=stkalign,
            read=read,
            live_pc=live_pc,
            live_sp=live_sp,
            live_psp=live_psp,
            live_exc=live_exc,
            live_regs=live_regs,
        )

    return _resolve_new_thread(
        profile,
        selection,
        stage,
        flag_value=flag_value,
        thread_sp=thread_sp,
        thread_entry=thread_entry,
        low=low,
        high=high,
        endian=endian,
        stkalign=stkalign,
        read=read,
        live_psp=live_psp,
        live_exc=live_exc,
        live_regs=live_regs,
        live_psplim=live_psplim,
        live_control=live_control,
    )
