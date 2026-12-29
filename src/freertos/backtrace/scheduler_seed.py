"""Owner-consistent scheduler seeds from classified transition stages (pure).

Proves one task seed from a verified scheduler stop: the compiled stage, the
saved core and hardware frame, and the software-block geometry of the port's
basic or FPU layout.  It never reads target memory itself: the adapter supplies
a reader and the live registers, and every returned seed is bounded by the
task's recorded stack span.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import cast

from core.backtrace.scheduler_seed import (
    SchedulerSeed,
    frame_in_bounds,
    saved_core_matches,
)
from core.backtrace.unwind import SeedFrame
from core.backtrace.unwind_arm import (
    BASIC_EXC_RETURNS,
    EXTENDED_EXC_RETURNS,
    ExceptionReturn,
    decode_armv7m_exception_return,
)
from core.elf import Reader
from core.stack_frame_parser import SavedStackContext, read_slot

from .arm_scheduler_switch import SchedulerProfile, SchedulerStage
from .scheduler_seed_riscv import (
    _riscv_decode_task_frame as _riscv_decode_task_frame,
)
from .scheduler_seed_riscv import (
    _riscv_entry_candidate as _riscv_entry_candidate,
)
from .scheduler_seed_riscv import _riscv_resume_pc as _riscv_resume_pc
from .scheduler_seed_riscv import _riscv_trap_csrs_ok as _riscv_trap_csrs_ok
from .scheduler_seed_riscv import build_riscv_stage_seed as build_riscv_stage_seed
from .scheduler_seed_riscv import (
    riscv_interrupted_frame_matches as riscv_interrupted_frame_matches,
)
from .unwind import (
    CM4F_EXC_RETURN_SLOT,
    CM33_EXC_RETURN_SLOT,
    CM33_MPU_EXC_RETURN_SLOT,
    MpuSyscallContext,
    decode_saved_context,
    mpu_syscall_active,
    validate_cm33_stage_psplim,
)

EXC_RETURN_THREAD_PROCESS = 0xFFFFFFFD
XPSR_T_BIT = 1 << 24
XPSR_ALIGN_BIT = 1 << 9

_CORE_REGS = tuple(range(4, 12))
_HARDWARE_XPSR_OFFSET = 0x1C
_HARDWARE_FRAME_SIZE = 0x20

_EXTENDED_HARDWARE_FRAME_SIZE = 0x68


def _frame_restored_sp(
    *,
    top: int,
    context: SavedStackContext,
    frame_xpsr: int,
    stkalign: bool,
    hardware_frame: bool,
    low: int,
    high: int,
    read: Reader | None = None,
    context_low: int | None = None,
    context_high: int | None = None,
) -> tuple[int | None, str]:
    """Validate one frame's geometry and return the caller SP it restores.

    A hardware-stacked frame is placed by exception entry: with CCR.STKALIGN=1
    its base is 8-byte aligned and the stacked xPSR.ALIGN bit names the padding
    word that follows the basic frame; with CCR.STKALIGN=0 the base is only
    4-byte aligned and xPSR.ALIGN must be clear.  A first-start frame is built
    in software by ``pxPortInitialiseStack`` and is not placed by exception
    entry, so CCR.STKALIGN does not describe it; its builder always clears
    xPSR.ALIGN and there is no padding word.
    """
    if context.status_offset is None:
        return None, "scheduler-frame-layout-unproven"
    hw_size = _EXTENDED_HARDWARE_FRAME_SIZE if context.fpu else _HARDWARE_FRAME_SIZE
    alignment = bool(frame_xpsr & XPSR_ALIGN_BIT)
    if context.context_in_tcb:
        if (
            context.sp_slot_offset is None
            or context.sp_slot_bias != hw_size
            or context_low is None
            or context_high is None
            or read is None
        ):
            return None, "scheduler-frame-layout-unproven"
        frame_base = top + context.status_offset - _HARDWARE_XPSR_OFFSET
        if not frame_in_bounds(
            context_low, context_high, frame_base, _HARDWARE_FRAME_SIZE
        ):
            return None, "scheduler-context-outside-bounds"
        saved_psp = read_slot(
            read,
            top + context.sp_slot_offset,
            context.pointer_size,
            "little",
            stack_low=context_low,
            stack_high=context_high,
        )
        if saved_psp is None:
            return None, "scheduler-context-unreadable"
        if not hardware_frame:
            if alignment:
                return None, "exception-frame-alignment-invalid"
            restored = saved_psp + context.sp_slot_bias
            if not low <= restored <= high:
                return None, "scheduler-frame-outside-task-stack"
            return restored, "ok"
        if not frame_in_bounds(low, high, saved_psp, hw_size):
            return None, "scheduler-frame-outside-task-stack"
        if context.fpu or stkalign:
            if saved_psp & 7:
                return None, "exception-frame-alignment-invalid"
        elif saved_psp & 3:
            return None, "exception-frame-alignment-invalid"
        if alignment and not (context.fpu or stkalign):
            return None, "exception-frame-alignment-invalid"
        sp = saved_psp + context.sp_slot_bias + (4 if alignment else 0)
        if not low <= sp <= high:
            return None, "scheduler-frame-outside-task-stack"
        return sp, "ok"
    if context.sp_offset != context.status_offset + (hw_size - _HARDWARE_XPSR_OFFSET):
        return None, "scheduler-frame-layout-unproven"
    frame_base = top + context.status_offset - _HARDWARE_XPSR_OFFSET
    if not frame_in_bounds(low, high, frame_base, hw_size):
        return None, "scheduler-frame-outside-task-stack"
    restored = top + context.sp_offset
    if not hardware_frame:
        if alignment or frame_base & 3:
            return None, "exception-frame-alignment-invalid"
        return restored, "ok"
    if context.fpu or stkalign:
        if frame_base & 7:
            return None, "exception-frame-alignment-invalid"
    elif frame_base & 3:
        return None, "exception-frame-alignment-invalid"
    if alignment and not (context.fpu or stkalign):
        return None, "exception-frame-alignment-invalid"
    sp = restored + (4 if alignment else 0)
    if not low <= sp <= high:
        return None, "scheduler-frame-outside-task-stack"
    return sp, "ok"


def _decode_frame(
    *,
    top: int,
    core: Mapping[int, int],
    context: SavedStackContext,
    read: Reader,
    low: int,
    high: int,
    source: str,
    stkalign: bool,
    hardware_frame: bool,
    check_initial: bool = False,
    allow_unstarted: bool = False,
    exit_pc: int | None = None,
    is_entry: Callable[[int], bool] | None = None,
) -> tuple[SeedFrame | None, int | None, str]:
    """Decode a saved core block plus the hardware frame above it."""
    span = context.context_span
    if span is None or not frame_in_bounds(low, high, top, span[1]):
        return None, None, "scheduler-frame-outside-task-stack"
    registers: dict[int, int] = {}
    for register, offset in context.registers:
        if register in core:
            registers[register] = core[register]
            continue
        value = read_slot(
            read,
            top + offset,
            context.pointer_size,
            "little",
            stack_low=low,
            stack_high=high,
        )
        if value is None:
            return None, None, "scheduler-context-unreadable"
        registers[register] = value
    pc = read_slot(
        read,
        top + context.pc_offset,
        context.pointer_size,
        "little",
        stack_low=low,
        stack_high=high,
    )
    lr = read_slot(
        read,
        top + context.lr_offset,
        context.pointer_size,
        "little",
        stack_low=low,
        stack_high=high,
    )
    if pc is None or lr is None or context.status_offset is None:
        return None, None, "scheduler-context-unreadable"
    xpsr = read_slot(
        read,
        top + context.status_offset,
        4,
        "little",
        stack_low=low,
        stack_high=high,
    )
    if xpsr is None:
        return None, None, "scheduler-context-unreadable"
    if not xpsr & XPSR_T_BIT:
        return None, xpsr, "scheduler-frame-not-thumb"
    if xpsr & 0x1FF:
        return None, xpsr, "scheduler-frame-ipsr-invalid"
    sp, reason = _frame_restored_sp(
        top=top,
        context=context,
        frame_xpsr=xpsr,
        stkalign=stkalign,
        hardware_frame=hardware_frame,
        low=low,
        high=high,
    )
    if sp is None:
        return None, xpsr, reason
    if (pc & ~1) == 0:
        return None, xpsr, "scheduler-frame-pc-invalid"
    registers.update({13: sp, 14: lr, 15: pc & ~1})
    candidate = SeedFrame(pc=pc & ~1, sp=sp, regs=registers, source=source)
    if check_initial and _initial_pattern(
        candidate,
        frame_xpsr=xpsr,
        exit_pc=exit_pc,
        fill_word=context.fill_word,
        initial_registers=context.initial_registers,
    ):
        if allow_unstarted and is_entry is not None and is_entry(candidate.pc):
            return (
                SeedFrame(
                    pc=candidate.pc,
                    sp=sp,
                    regs=registers,
                    source="unstarted",
                    root_pc=candidate.pc,
                    root_reason="task-entry",
                ),
                xpsr,
                "ok",
            )
        return None, xpsr, "scheduler-unstarted-selection-unproven"
    if hardware_frame and (pc & 1):
        return None, xpsr, "scheduler-frame-pc-invalid"
    return candidate, xpsr, "ok"


def _active_bounds(
    address: int,
    task_low: int,
    task_high: int,
    syscall: MpuSyscallContext | None,
) -> tuple[int, int]:
    """Select task or syscall stack bounds for an active process-stack pointer."""
    if mpu_syscall_active(syscall, address):
        assert syscall is not None
        return syscall.syscall_low, syscall.syscall_high
    return task_low, task_high


def _mpu_hardware_seed(
    *,
    lr: int,
    core: Mapping[int, int],
    context: SavedStackContext,
    psp: int,
    read: Reader,
    stkalign: bool,
    low: int,
    high: int,
    source: str,
    check_initial: bool = False,
    allow_unstarted: bool = False,
    first_start: bool = False,
    exit_pc: int | None = None,
    is_entry: Callable[[int], bool] | None = None,
) -> tuple[SeedFrame | None, int | None, str]:
    """Decode an MPU v2 live hardware frame plus CPU callee-saved registers."""
    extended = _live_extended(lr)
    if extended is None:
        return None, None, "scheduler-fpu-context-unproven"
    hw_size = _EXTENDED_HARDWARE_FRAME_SIZE if extended else _HARDWARE_FRAME_SIZE
    if not frame_in_bounds(low, high, psp, hw_size):
        return None, None, "scheduler-frame-outside-task-stack"
    if extended or stkalign:
        if psp & 7:
            return None, None, "exception-frame-alignment-invalid"
    elif psp & 3:
        return None, None, "exception-frame-alignment-invalid"
    words: list[int] = []
    for index in range(8):
        value = read_slot(
            read,
            psp + index * 4,
            4,
            "little",
            stack_low=low,
            stack_high=high,
        )
        if value is None:
            return None, None, "scheduler-context-unreadable"
        words.append(value)
    xpsr = words[7]
    if not xpsr & XPSR_T_BIT:
        return None, xpsr, "scheduler-frame-not-thumb"
    if xpsr & 0x1FF:
        return None, xpsr, "scheduler-frame-ipsr-invalid"
    alignment = bool(xpsr & XPSR_ALIGN_BIT)
    if not stkalign and alignment:
        return None, xpsr, "exception-frame-alignment-invalid"
    pc = words[6]
    if (pc & ~1) == 0:
        return None, xpsr, "scheduler-frame-pc-invalid"
    sp = psp + hw_size + (4 if alignment else 0)
    if not frame_in_bounds(low, high, sp, 0):
        return None, xpsr, "scheduler-frame-outside-task-stack"
    registers: dict[int, int] = {
        0: words[0],
        1: words[1],
        2: words[2],
        3: words[3],
        12: words[4],
        **{register: core[register] for register in _CORE_REGS},
        13: sp,
        14: words[5],
        15: pc & ~1,
    }
    candidate = SeedFrame(pc=pc & ~1, sp=sp, regs=registers, source=source)
    unstarted = _initial_pattern(
        candidate,
        frame_xpsr=xpsr,
        exit_pc=exit_pc,
        fill_word=context.fill_word,
        initial_registers=context.initial_registers,
    )
    if first_start:
        if not (unstarted and is_entry is not None and is_entry(candidate.pc)):
            if is_entry is None or not is_entry(candidate.pc):
                return None, xpsr, "scheduler-first-start-entry-unproven"
            return None, xpsr, "scheduler-first-start-context-unproven"
        return (
            SeedFrame(
                pc=candidate.pc,
                sp=sp,
                regs=registers,
                source="unstarted",
                root_pc=candidate.pc,
                root_reason="task-entry",
            ),
            xpsr,
            "ok",
        )
    if check_initial and unstarted:
        if allow_unstarted and is_entry is not None and is_entry(candidate.pc):
            return (
                SeedFrame(
                    pc=candidate.pc,
                    sp=sp,
                    regs=registers,
                    source="unstarted",
                    root_pc=candidate.pc,
                    root_reason="task-entry",
                ),
                xpsr,
                "ok",
            )
        return None, xpsr, "scheduler-unstarted-selection-unproven"
    if pc & 1:
        return None, xpsr, "scheduler-frame-pc-invalid"
    return candidate, xpsr, "ok"


def _saved_seed(
    *,
    context: SavedStackContext,
    top: int,
    read: Reader,
    low: int,
    high: int,
    exit_pc: int | None,
    first_start: bool,
    is_entry: Callable[[int], bool] | None,
    stkalign: bool,
    allow_unstarted: bool = False,
    context_low: int | None = None,
    context_high: int | None = None,
) -> tuple[SeedFrame | None, str]:
    if context.status_offset is None:
        return None, "scheduler-frame-layout-unproven"
    in_tcb = context.context_in_tcb
    if in_tcb and (context_low is None or context_high is None):
        return None, "context-bounds-unavailable"
    read_low = context_low if in_tcb else low
    read_high = context_high if in_tcb else high
    frame_xpsr = read_slot(
        read,
        top + context.status_offset,
        4,
        "little",
        stack_low=read_low,
        stack_high=read_high,
    )
    if frame_xpsr is None:
        return None, "scheduler-context-unreadable"
    if in_tcb:
        saved_exc = read_slot(
            read,
            top + CM33_MPU_EXC_RETURN_SLOT,
            4,
            "little",
            stack_low=read_low,
            stack_high=read_high,
        )
        if saved_exc is None:
            return None, "scheduler-context-unreadable"
        if saved_exc in EXTENDED_EXC_RETURNS:
            extended = True
        elif saved_exc in BASIC_EXC_RETURNS:
            extended = False
        else:
            return None, "scheduler-context-exc-return-unproven"
        if extended != context.fpu:
            return None, "scheduler-fpu-context-unproven"
    expected_sp, reason = _frame_restored_sp(
        top=top,
        context=context,
        frame_xpsr=frame_xpsr,
        stkalign=stkalign,
        hardware_frame=not first_start,
        low=low,
        high=high,
        read=read,
        context_low=context_low,
        context_high=context_high,
    )
    if expected_sp is None:
        return None, reason
    entry_pc = None
    if first_start:
        pc = read_slot(
            read,
            top + context.pc_offset,
            context.pointer_size,
            "little",
            stack_low=read_low,
            stack_high=read_high,
        )
        if pc is None or is_entry is None or not is_entry(pc & ~1):
            return None, "scheduler-first-start-entry-unproven"
        entry_pc = pc & ~1
    seed, reason = decode_saved_context(
        context,
        top,
        read,
        endian="little",
        stack_low=low,
        stack_high=high,
        context_low=context_low,
        context_high=context_high,
        exit_pc=exit_pc,
        entry_pc=entry_pc,
    )
    if seed is None:
        return None, reason
    if seed.sp != expected_sp:
        return None, "scheduler-frame-layout-unproven"
    if first_start:
        if seed.source != "unstarted":
            return None, "scheduler-first-start-context-unproven"
        return (
            SeedFrame(
                pc=seed.pc,
                sp=seed.sp,
                regs=seed.regs,
                source="unstarted",
                root_pc=seed.pc,
                root_reason="task-entry",
            ),
            "ok",
        )
    if not first_start and _initial_pattern(
        seed,
        frame_xpsr=frame_xpsr,
        exit_pc=exit_pc,
        fill_word=context.fill_word,
        initial_registers=context.initial_registers,
    ):
        if allow_unstarted and is_entry is not None and is_entry(seed.pc):
            return (
                SeedFrame(
                    pc=seed.pc,
                    sp=seed.sp,
                    regs=seed.regs,
                    source="unstarted",
                    root_pc=seed.pc,
                    root_reason="task-entry",
                ),
                "ok",
            )
        return None, "scheduler-unstarted-selection-unproven"
    return seed, "ok"


def _initial_pattern(
    seed: SeedFrame,
    *,
    frame_xpsr: int | None,
    exit_pc: int | None,
    fill_word: int,
    initial_registers: tuple[int, ...] | None = None,
) -> bool:
    if frame_xpsr != 0x01000000:
        return False
    if exit_pc is None or (seed.regs.get(14, 0) & ~1) != (exit_pc & ~1):
        return False
    core = tuple(seed.regs.get(register, 0) for register in _CORE_REGS)
    if initial_registers is not None:
        return core == initial_registers
    return all(value == fill_word for value in core)


def _looks_unstarted(
    seed: SeedFrame,
    *,
    frame_xpsr: int | None,
    exit_pc: int | None,
    fill_word: int,
    initial_registers: tuple[int, ...] | None,
    is_entry: Callable[[int], bool] | None,
) -> bool:
    if not _initial_pattern(
        seed,
        frame_xpsr=frame_xpsr,
        exit_pc=exit_pc,
        fill_word=fill_word,
        initial_registers=initial_registers,
    ):
        return False
    return is_entry is not None and is_entry(seed.pc)


def _initial_seed_ok(
    *,
    seed: SeedFrame,
    frame_xpsr: int | None,
    exit_pc: int | None,
    fill_word: int,
    initial_registers: tuple[int, ...] | None,
    is_entry: Callable[[int], bool] | None,
) -> bool:
    return _looks_unstarted(
        seed,
        frame_xpsr=frame_xpsr,
        exit_pc=exit_pc,
        fill_word=fill_word,
        initial_registers=initial_registers,
        is_entry=is_entry,
    )


def _require_exception_return(value: int, mode: str, stack: str) -> str | None:
    """Prove one basic or FPU-extended EXC_RETURN against the expected mode/stack."""
    decoded = decode_armv7m_exception_return(value)
    if isinstance(decoded, str):
        return decoded
    if decoded.mode != mode:
        return "scheduler-handler-mode-unproven"
    if decoded.stack != stack:
        return "scheduler-stack-selection-unproven"
    return None


def _live_extended(lr_value: int) -> bool | None:
    """Extended-ness of a live EXC_RETURN, or ``None`` for ordinary code LR."""
    decoded = decode_armv7m_exception_return(lr_value)
    return decoded.extended if isinstance(decoded, ExceptionReturn) else None


def _saved_slot_extended(
    *,
    top: int,
    read: Reader,
    low: int,
    high: int,
    fpu: bool,
    slot: int = CM4F_EXC_RETURN_SLOT,
    strict: bool = False,
) -> bool | str:
    """Extended-ness of a saved task from its EXC_RETURN slot.

    The slot is exact EXC_RETURN only for CM4F/CM33 FPU layouts; basic
    layouts keep task R0 there, so a non-magic word falls through to
    basic and downstream xPSR/PC guards.  An FPU layout requires its
    exact word because its geometry derives from it.
    """
    word = read_slot(
        read,
        top + slot,
        4,
        "little",
        stack_low=low,
        stack_high=high,
    )
    if word in EXTENDED_EXC_RETURNS:
        return True
    if word in BASIC_EXC_RETURNS:
        return False
    if strict:
        return "scheduler-context-exc-return-unproven"
    if fpu:
        return "scheduler-fpu-context-unproven"
    return False


def _resolve_pair_profile(
    context: SavedStackContext,
    extended: bool,
    fpu_context: SavedStackContext | None,
) -> SavedStackContext | str:
    """Select the basic or FPU profile for proven extended-ness.

    A basic context carrying an extended frame upgrades to the supplied FPU
    profile; any other extended/basic mismatch refuses without decoding.
    The pair comes from the adapter selection so future ports need no new
    branches here.
    """
    if extended and not context.fpu and fpu_context is not None and fpu_context.fpu:
        return fpu_context
    if extended != context.fpu:
        return "scheduler-fpu-context-unproven"
    return context


def _check_pendsv_exc_return(
    port: str,
    stage_name: str,
    registers: Mapping[int, int],
    *,
    read: Reader,
    task_top: int,
    task_low: int,
    task_high: int,
) -> str | None:
    """Validate EXC_RETURN for the active PendSV stage and port."""
    lr = registers.get(14, 0) & 0xFFFFFFFF
    if port.startswith("arm-cm33-mpu"):
        if stage_name in (
            "pendsv-entry",
            "pendsv-save-pending",
            "pendsv-save-partial",
            "pendsv-writeback",
            "pendsv-switch-call",
            "pendsv-exception-return",
        ):
            return _require_exception_return(lr, "thread", "process")
        return None
    if stage_name in (
        "pendsv-entry",
        "pendsv-save-pending",
        "pendsv-save-written",
        "pendsv-writeback",
        "pendsv-switch-call",
    ):
        return _require_exception_return(lr, "thread", "process")
    if stage_name == "pendsv-after-switch":
        return None
    if stage_name in ("pendsv-select", "pendsv-saved-sp"):
        if port == "arm-cm3":
            return _require_exception_return(lr, "thread", "process")
        return None
    if stage_name in ("pendsv-restored-pending-psp", "pendsv-psp-written"):
        if port.startswith("arm-cm33"):
            return _require_exception_return(
                registers.get(3, 0) & 0xFFFFFFFF, "thread", "process"
            )
        if port == "arm-cm0":
            slot = read_slot(
                read, task_top, 4, "little", stack_low=task_low, stack_high=task_high
            )
            if slot is None:
                return "scheduler-context-unreadable"
            return _require_exception_return(slot, "thread", "process")
        return _require_exception_return(lr, "thread", "process")
    if stage_name == "pendsv-exception-return":
        reg = 3 if port == "arm-cm0" or port.startswith("arm-cm33") else 14
        return _require_exception_return(
            registers.get(reg, 0) & 0xFFFFFFFF, "thread", "process"
        )
    return None


def _check_svc_exc_return(
    port: str,
    stage_name: str,
    registers: Mapping[int, int],
) -> str | None:
    """Validate EXC_RETURN for the active first-start restore stage and port."""
    lr = registers.get(14, 0) & 0xFFFFFFFF
    if port.startswith("arm-cm33-mpu"):
        if stage_name in (
            "svc-restore-general-regs",
            "svc-restore-context-done",
            "svc-psp-written",
            "svc-exception-return",
        ):
            return _require_exception_return(lr, "thread", "process")
        return None
    if port == "arm-cm0" or port.startswith("arm-cm33"):
        if stage_name in (
            "svc-restored-pending-psp",
            "svc-psp-written",
            "svc-exception-return",
        ):
            return _require_exception_return(
                registers.get(2, 0) & 0xFFFFFFFF, "thread", "process"
            )
        return None
    if port == "arm-cm4f":
        if stage_name in (
            "svc-restored-pending-psp",
            "svc-psp-written",
            "svc-exception-return",
        ):
            return _require_exception_return(lr, "thread", "process")
        return _require_exception_return(lr, "thread", "main")
    if stage_name == "svc-exception-return":
        return _require_exception_return(lr, "thread", "process")
    return _require_exception_return(lr, "thread", "main")


def _stage_live_core_regs(port: str, seed_kind: str) -> tuple[int, ...]:
    """Return callee-saved core registers already live in CPU regs at ``seed_kind``."""
    if seed_kind in ("first-start-buffer", "first-start-live"):
        if port == "arm-cm0" or port.startswith("arm-cm33"):
            return ()
        return _CORE_REGS
    if seed_kind in ("restore-buffer", "live-frame-new"):
        if port == "arm-cm0":
            return (8, 9, 10, 11)
        return _CORE_REGS
    return _CORE_REGS


def _live_core_mapping(
    port: str, stage_name: str, seed_kind: str, registers: Mapping[int, int]
) -> dict[int, int]:
    """Build CPU-register core mapping for ``_decode_frame`` on restore stages."""
    if seed_kind in ("restore-buffer", "live-frame-new"):
        if port == "arm-cm0" and stage_name != "pendsv-exception-return":
            return {r: registers[r] for r in (8, 9, 10, 11)}
        return {r: registers[r] for r in _CORE_REGS}
    if seed_kind in ("first-start-buffer", "first-start-live"):
        if port == "arm-cm0" or port.startswith("arm-cm33"):
            return {}
        return {r: registers[r] for r in _CORE_REGS}
    return {r: registers[r] for r in _CORE_REGS}


def build_stage_seed(
    profile: SchedulerProfile,
    stage: SchedulerStage,
    *,
    read: Reader,
    context: SavedStackContext,
    task_tcb: int,
    task_top: int,
    task_low: int,
    task_high: int,
    psp: int,
    msp: int,
    registers: Mapping[int, int],
    xpsr: int,
    stkalign: bool,
    current_tcb: int,
    exit_pc: int | None,
    is_entry: Callable[[int], bool] | None,
    fpu_context: SavedStackContext | None = None,
    live_psplim: int | None = None,
    context_low: int | None = None,
    context_high: int | None = None,
    syscall: MpuSyscallContext | None = None,
) -> SchedulerSeed | str:
    """Build one owner-consistent seed from the stage's proven context.

    Returns the exact refusal reason when a register, buffer, bounds or owner
    invariant does not match the compiled sequence.  The live PSP is never
    used for a stage whose registers still belong to the previous task.
    """
    ipsr = xpsr & 0x1FF
    if stage.pc == profile.start_first_svc:
        return "scheduler-first-start-pending"
    if not xpsr & XPSR_T_BIT:
        return "scheduler-frame-not-thumb"
    if xpsr & XPSR_ALIGN_BIT and not stkalign:
        return "exception-frame-alignment-invalid"
    lr = registers.get(14, 0) & 0xFFFFFFFF
    live_extended = _live_extended(lr)
    port = getattr(profile, "port", "arm-cm3")
    if stage.pc in range(profile.pendsv_start, profile.pendsv_end):
        if ipsr != 14 or registers.get(13) != msp:
            return "scheduler-handler-mode-unproven"
        reason = _check_pendsv_exc_return(
            port,
            stage.name,
            registers,
            read=read,
            task_top=task_top,
            task_low=task_low,
            task_high=task_high,
        )
        if reason is not None:
            return reason
    elif profile.in_switch_span(stage.pc):
        if ipsr != 14 or registers.get(13) != msp:
            return "scheduler-handler-mode-unproven"
        if stage.name == "switch-entry" and (lr & ~1) != (profile.switch_return & ~1):
            return "scheduler-switch-call-unproven"
    elif stage.pc in range(profile.svc_start, profile.svc_end):
        if ipsr != 11 or registers.get(13) != msp:
            return "scheduler-handler-mode-unproven"
        reason = _check_svc_exc_return(port, stage.name, registers)
        if reason is not None:
            return reason
    else:
        return "scheduler-stage-ambiguous"
    if current_tcb != task_tcb:
        return "scheduler-current-tcb-mismatch"
    is_cm33 = port.startswith("arm-cm33")
    in_tcb = context.context_in_tcb
    mpu_live_seeds = (
        "live-frame",
        "live-frame-new",
        "saved-tcb-partial",
        "first-start-live",
    )
    mpu_saved_seeds = ("saved-tcb", "first-start-saved")
    if in_tcb:
        if stage.seed not in (*mpu_live_seeds, *mpu_saved_seeds):
            return "scheduler-stage-ambiguous"
        if stage.seed in mpu_live_seeds:
            if live_extended is None:
                return "scheduler-fpu-context-unproven"
            evidenced: bool | str = live_extended
        else:
            if context_low is None or context_high is None:
                return "context-bounds-unavailable"
            if task_top <= 0:
                return "scheduler-saved-context-unavailable"
            evidenced = _saved_slot_extended(
                top=task_top,
                read=read,
                low=context_low,
                high=context_high,
                fpu=context.fpu,
                slot=CM33_MPU_EXC_RETURN_SLOT,
                strict=True,
            )
            if isinstance(evidenced, str):
                return evidenced
    elif stage.seed in ("live-frame", "saved-buffer"):
        if live_extended is None:
            return "scheduler-fpu-context-unproven"
        evidenced = live_extended
    elif port != "arm-cm4f" and not context.fpu and fpu_context is None:
        evidenced = False
    else:
        slot = CM33_EXC_RETURN_SLOT if is_cm33 else CM4F_EXC_RETURN_SLOT
        evidenced = _saved_slot_extended(
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            fpu=context.fpu,
            slot=slot,
        )
        if isinstance(evidenced, str):
            return evidenced
    effective = _resolve_pair_profile(context, evidenced, fpu_context)
    if isinstance(effective, str):
        return effective
    if effective.status_offset is None:
        return "scheduler-frame-layout-unproven"
    sw_size = 0 if in_tcb else effective.status_offset - _HARDWARE_XPSR_OFFSET
    hw_size = _EXTENDED_HARDWARE_FRAME_SIZE if effective.fpu else _HARDWARE_FRAME_SIZE

    evidence = (
        f"stage={stage.name} seed={stage.seed} pc={stage.pc:#x}"
        f" profile={profile.profile_id}@{profile.fingerprint}"
        f" owner={stage.owner} current={current_tcb:#x} tcb={task_tcb:#x}"
        f" psp={psp:#x} msp={msp:#x} xpsr={xpsr:#010x}"
    )
    core = {register: registers[register] for register in _CORE_REGS}
    live_core = _live_core_mapping(port, stage.name, stage.seed, registers)
    match_regs = (
        _CORE_REGS
        if stage.name == "pendsv-exception-return"
        else _stage_live_core_regs(port, stage.seed)
    )

    def _admit(resolved: SeedFrame) -> SchedulerSeed | str:
        psplim_error = validate_cm33_stage_psplim(
            port,
            stage.seed,
            stage.owner,
            read=read,
            task_top=task_top,
            psp=psp,
            sw_size=sw_size,
            task_low=task_low,
            task_high=task_high,
            seed_sp=resolved.sp,
            live_psplim=live_psplim,
            context_in_tcb=in_tcb,
            context_low=context_low,
            context_high=context_high,
            syscall=syscall,
        )
        if psplim_error is not None:
            return psplim_error
        return SchedulerSeed(resolved, stage.name, stage.owner, evidence)

    if in_tcb and stage.seed == "live-frame":
        active_low, active_high = _active_bounds(psp, task_low, task_high, syscall)
        seed, _frame_xpsr, reason = _mpu_hardware_seed(
            lr=lr,
            core=core,
            context=effective,
            psp=psp,
            read=read,
            stkalign=stkalign,
            low=active_low,
            high=active_high,
            source="current",
            exit_pc=exit_pc,
            is_entry=is_entry,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if in_tcb and stage.seed == "saved-tcb-partial":
        if context_low is None or context_high is None:
            return "context-bounds-unavailable"
        r4_offset = dict(effective.registers)[4] - effective.context_span[0]
        saved_base = task_top + r4_offset
        if not frame_in_bounds(context_low, context_high, saved_base, 32):
            return "scheduler-saved-context-unavailable"
        saved_core: dict[int, int] = {}
        for register in _CORE_REGS:
            value = read_slot(
                read,
                saved_base + (register - 4) * 4,
                4,
                "little",
                stack_low=context_low,
                stack_high=context_high,
            )
            if value is None:
                return "scheduler-context-unreadable"
            saved_core[register] = value
        active_low, active_high = _active_bounds(psp, task_low, task_high, syscall)
        seed, _frame_xpsr, reason = _mpu_hardware_seed(
            lr=lr,
            core=saved_core,
            context=effective,
            psp=psp,
            read=read,
            stkalign=stkalign,
            low=active_low,
            high=active_high,
            source="current",
            exit_pc=exit_pc,
            is_entry=is_entry,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if in_tcb and stage.seed == "saved-tcb":
        assert context_low is not None and context_high is not None
        sp_slot = cast(int, effective.sp_slot_offset)
        raw_psp = read_slot(
            read,
            task_top + sp_slot,
            4,
            "little",
            stack_low=context_low,
            stack_high=context_high,
        )
        if raw_psp is None:
            return "scheduler-context-unreadable"
        if stage.name == "pendsv-select" and registers.get(0) != task_tcb:
            return "scheduler-new-tcb-inconsistent"
        if stage.name == "pendsv-saved-sp" and registers.get(1) != task_top:
            return "scheduler-new-tcb-inconsistent"
        if stage.owner == "old" and raw_psp != psp:
            return "scheduler-saved-sp-inconsistent"
        active_low, active_high = _active_bounds(raw_psp, task_low, task_high, syscall)
        seed, reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=active_low,
            high=active_high,
            exit_pc=exit_pc,
            first_start=False,
            is_entry=is_entry,
            stkalign=stkalign,
            allow_unstarted=stage.owner == "new",
            context_low=context_low,
            context_high=context_high,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if in_tcb and stage.seed == "first-start-saved":
        assert context_low is not None and context_high is not None
        sp_slot = cast(int, effective.sp_slot_offset)
        raw_psp = read_slot(
            read,
            task_top + sp_slot,
            4,
            "little",
            stack_low=context_low,
            stack_high=context_high,
        )
        if raw_psp is None:
            return "scheduler-context-unreadable"
        if not frame_in_bounds(task_low, task_high, raw_psp, hw_size):
            return "scheduler-frame-outside-task-stack"
        seed, reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            first_start=True,
            is_entry=is_entry,
            stkalign=stkalign,
            context_low=context_low,
            context_high=context_high,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if in_tcb and stage.seed == "live-frame-new":
        active_low, active_high = _active_bounds(psp, task_low, task_high, syscall)
        seed, _frame_xpsr, reason = _mpu_hardware_seed(
            lr=lr,
            core=core,
            context=effective,
            psp=psp,
            read=read,
            stkalign=stkalign,
            low=active_low,
            high=active_high,
            source="current",
            check_initial=True,
            allow_unstarted=stage.owner == "new",
            exit_pc=exit_pc,
            is_entry=is_entry,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if in_tcb and stage.seed == "first-start-live":
        if stage.name == "svc-exception-return" and lr != EXC_RETURN_THREAD_PROCESS:
            return "scheduler-exception-return-unproven"
        seed, _frame_xpsr, reason = _mpu_hardware_seed(
            lr=lr,
            core=core,
            context=effective,
            psp=psp,
            read=read,
            stkalign=stkalign,
            low=task_low,
            high=task_high,
            source="current",
            first_start=True,
            exit_pc=exit_pc,
            is_entry=is_entry,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "live-frame":
        if not frame_in_bounds(task_low, task_high, psp, hw_size):
            return "scheduler-psp-outside-task-stack"
        seed, _frame_xpsr, reason = _decode_frame(
            top=psp - sw_size,
            core=core,
            context=effective,
            read=read,
            low=task_low,
            high=task_high,
            source="current",
            stkalign=stkalign,
            hardware_frame=True,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "saved-buffer":
        saved_top = registers.get(0)
        if saved_top is None or saved_top != psp - sw_size:
            return "scheduler-saved-sp-inconsistent"
        if not saved_core_matches(
            read=read,
            endian="little",
            top=saved_top,
            context=effective,
            registers=registers,
            low=task_low,
            high=task_high,
        ):
            return "scheduler-saved-buffer-inconsistent"
        seed, _frame_xpsr, reason = _decode_frame(
            top=saved_top,
            core=core,
            context=effective,
            read=read,
            low=task_low,
            high=task_high,
            source="current",
            stkalign=stkalign,
            hardware_frame=True,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "saved-tcb":
        if task_top <= 0:
            return "scheduler-saved-context-unavailable"
        if stage.owner == "old" and task_top != psp - sw_size:
            return "scheduler-saved-sp-inconsistent"
        if stage.name == "pendsv-select" and registers.get(1) != task_tcb:
            return "scheduler-new-tcb-inconsistent"
        if stage.name == "pendsv-saved-sp" and registers.get(0) != task_top:
            return "scheduler-new-tcb-inconsistent"
        seed, reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            first_start=False,
            is_entry=is_entry,
            stkalign=stkalign,
            allow_unstarted=stage.owner == "new",
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "restore-buffer":
        if registers.get(0) != task_top + sw_size:
            return "scheduler-restore-window-inconsistent"
        if not saved_core_matches(
            read=read,
            endian="little",
            top=task_top,
            context=effective,
            registers=registers,
            low=task_low,
            high=task_high,
            check_regs=match_regs,
        ):
            return "scheduler-restore-window-inconsistent"
        seed, _frame_xpsr, reason = _decode_frame(
            top=task_top,
            core=live_core,
            context=effective,
            read=read,
            low=task_low,
            high=task_high,
            source="current",
            stkalign=stkalign,
            hardware_frame=True,
            check_initial=True,
            allow_unstarted=stage.owner == "new",
            exit_pc=exit_pc,
            is_entry=is_entry,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "live-frame-new":
        if psp != task_top + sw_size:
            return "scheduler-psp-inconsistent"
        if not saved_core_matches(
            read=read,
            endian="little",
            top=task_top,
            context=effective,
            registers=registers,
            low=task_low,
            high=task_high,
            check_regs=match_regs,
        ):
            return "scheduler-restore-window-inconsistent"
        seed, _frame_xpsr, reason = _decode_frame(
            top=task_top,
            core=live_core,
            context=effective,
            read=read,
            low=task_low,
            high=task_high,
            source="current",
            stkalign=stkalign,
            hardware_frame=True,
            check_initial=True,
            allow_unstarted=stage.owner == "new",
            exit_pc=exit_pc,
            is_entry=is_entry,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "first-start-saved":
        seed, reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            first_start=True,
            is_entry=is_entry,
            stkalign=stkalign,
        )
        if seed is None:
            return reason
        return _admit(seed)

    if stage.seed == "first-start-buffer":
        if registers.get(0) != task_top + sw_size:
            return "scheduler-restore-window-inconsistent"
        if not saved_core_matches(
            read=read,
            endian="little",
            top=task_top,
            context=effective,
            registers=registers,
            low=task_low,
            high=task_high,
            check_regs=match_regs,
        ):
            return "scheduler-saved-buffer-inconsistent"
        seed, frame_xpsr, reason = _decode_frame(
            top=task_top,
            core=live_core,
            context=effective,
            read=read,
            low=task_low,
            high=task_high,
            source="current",
            stkalign=stkalign,
            hardware_frame=False,
        )
        if seed is None:
            return reason
        if not _initial_seed_ok(
            seed=seed,
            frame_xpsr=frame_xpsr,
            exit_pc=exit_pc,
            fill_word=effective.fill_word,
            initial_registers=effective.initial_registers,
            is_entry=is_entry,
        ):
            if is_entry is None or not is_entry(seed.pc):
                return "scheduler-first-start-entry-unproven"
            return "scheduler-first-start-context-unproven"
        return SchedulerSeed(
            SeedFrame(
                pc=seed.pc,
                sp=seed.sp,
                regs=seed.regs,
                source="unstarted",
                root_pc=seed.pc,
                root_reason="task-entry",
            ),
            stage.name,
            stage.owner,
            evidence,
        )

    if stage.seed == "first-start-live":
        if psp != task_top + sw_size:
            return "scheduler-psp-inconsistent"
        if not saved_core_matches(
            read=read,
            endian="little",
            top=task_top,
            context=effective,
            registers=registers,
            low=task_low,
            high=task_high,
            check_regs=match_regs,
        ):
            return "scheduler-saved-buffer-inconsistent"
        exc_reg = 2 if port == "arm-cm0" or port.startswith("arm-cm33") else 14
        if (
            stage.name == "svc-exception-return"
            and registers.get(exc_reg) != EXC_RETURN_THREAD_PROCESS
        ):
            return "scheduler-exception-return-unproven"
        seed, frame_xpsr, reason = _decode_frame(
            top=task_top,
            core=live_core,
            context=effective,
            read=read,
            low=task_low,
            high=task_high,
            source="current",
            stkalign=stkalign,
            hardware_frame=False,
        )
        if seed is None:
            return reason
        if not _initial_seed_ok(
            seed=seed,
            frame_xpsr=frame_xpsr,
            exit_pc=exit_pc,
            fill_word=effective.fill_word,
            initial_registers=effective.initial_registers,
            is_entry=is_entry,
        ):
            if is_entry is None or not is_entry(seed.pc):
                return "scheduler-first-start-entry-unproven"
            return "scheduler-first-start-context-unproven"
        return SchedulerSeed(
            SeedFrame(
                pc=seed.pc,
                sp=seed.sp,
                regs=seed.regs,
                source="unstarted",
                root_pc=seed.pc,
                root_reason="task-entry",
            ),
            stage.name,
            stage.owner,
            evidence,
        )

    return "scheduler-stage-ambiguous"
