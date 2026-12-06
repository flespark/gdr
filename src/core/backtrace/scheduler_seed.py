"""Bounded scheduler-transition seed and saved-register evidence."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ..elf import Endian, Reader
from ..stack_frame_parser import SavedStackContext, read_slot
from .unwind import SeedFrame
from .unwind_arm import FaultPrecision


@dataclass(frozen=True)
class SchedulerSeed:
    """Unwind seed with a proven scheduler stage and task owner."""

    seed: SeedFrame
    stage: str
    owner: str
    evidence: str
    fault: FaultPrecision | None = None


def frame_in_bounds(low: int, high: int, address: int, size: int) -> bool:
    """Check an entire frame span or a zero-length stack pointer."""
    return low <= address <= address + size <= high


def saved_core_matches(
    *,
    read: Reader,
    top: int,
    context: SavedStackContext,
    registers: Mapping[int, int],
    low: int,
    high: int,
    endian: Endian,
    check_regs: tuple[int, ...] = tuple(range(4, 12)),
) -> bool:
    """Require each selected saved core register to match its live value."""
    offsets = dict(context.registers)
    for register in check_regs:
        saved = read_slot(
            read,
            top + offsets[register],
            context.pointer_size,
            endian,
            stack_low=low,
            stack_high=high,
        )
        if saved is None or saved != registers.get(register):
            return False
    return True
