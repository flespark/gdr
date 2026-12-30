"""Last-PC decoding projected from the selected immutable save profile.

Only PC and status slots are read; recovering the full register set is not
a prerequisite. Runtime selection belongs to :mod:`freertos.stack_frame_profile`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from core.backtrace.unwind_arm import BASIC_EXC_RETURNS, EXTENDED_EXC_RETURNS
from core.elf import Reader
from core.stack_frame_parser import SavedStackContext, StackContextSelection, read_slot
from freertos.backtrace.unwind import (
    CM4F_EXC_RETURN_SLOT,
    CM33_EXC_RETURN_SLOT,
    CM33_MPU_EXC_RETURN_SLOT,
)


@dataclass(frozen=True)
class SavedPcLayout:
    """PC and optional Arm status slots relative to the saved context pointer."""

    offset: int
    width: int
    status_offset: int | None


Port = Literal["armv6-m", "armv7-m", "armv8-m.mainline", "riscv32", "riscv64"]


def pc_layout(context: SavedStackContext) -> SavedPcLayout:
    """Project the PC-only view without another save-layout registry."""
    return SavedPcLayout(context.pc_offset, context.pointer_size, context.status_offset)


def saved_pc_layout_for_task(
    top_of_stack: int,
    selection: StackContextSelection,
    *,
    read: Reader,
    endian: Literal["little", "big"] = "little",
) -> SavedPcLayout | None:
    """Select one task's saved-PC layout, switching basic/FPU frames via EXC_RETURN."""
    context = selection.context
    if context is None or not context.verified or top_of_stack == 0:
        return None
    if selection.family == "riscv":
        return pc_layout(context)
    if selection.alt_context is not None and selection.alt_context.verified:
        exc_slot = (
            CM33_MPU_EXC_RETURN_SLOT
            if context.context_in_tcb
            else CM33_EXC_RETURN_SLOT
            if selection.isa == "armv8-m.mainline"
            else CM4F_EXC_RETURN_SLOT
        )
        saved_lr = read_slot(read, top_of_stack + exc_slot, 4, endian)
        if saved_lr is None:
            return None
        if saved_lr in EXTENDED_EXC_RETURNS:
            return pc_layout(selection.alt_context)
        if saved_lr in BASIC_EXC_RETURNS:
            return pc_layout(context)
        return None
    return pc_layout(context)


@dataclass(frozen=True)
class SavedPc:
    """A decoded last PC and the proof that admitted it (``switched``/``unstarted``)."""

    pc: int
    how: Literal["switched", "unstarted"]


def decode_saved_pc(
    top_of_stack: int,
    entry: int | None,
    layout: SavedPcLayout,
    *,
    read: Reader,
    symbolised: Callable[[int], bool],
    endian: Literal["little", "big"] = "little",
) -> SavedPc | None:
    """Decode one task's last PC, or ``None`` when no proof admits it.

    ``read(address, size)`` returns target bytes or ``None``; ``symbolised``
    tells whether an address names code. A read failure is an unproven value,
    never an error: a task whose stack is not yet written reads as zeros.
    """
    if top_of_stack == 0:
        return None
    pc = read_slot(read, top_of_stack + layout.offset, layout.width, endian)
    if pc is None:
        return None
    code = pc & ~1
    if code == 0:
        return None
    if entry is not None and code == (entry & ~1):
        return SavedPc(code, "unstarted")
    if not symbolised(code):
        return None
    if layout.status_offset is None:
        return SavedPc(code, "switched")
    xpsr = read_slot(read, top_of_stack + layout.status_offset, 4, endian)
    if xpsr is None:
        return None
    if xpsr & (1 << 24):
        return SavedPc(code, "switched")
    return None
