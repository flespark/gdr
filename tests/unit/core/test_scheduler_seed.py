"""Scheduler seeds and saved-core evidence stay inside the proven stack span."""

from __future__ import annotations

import pytest

from core.backtrace.scheduler_seed import (
    SchedulerSeed,
    frame_in_bounds,
    saved_core_matches,
)
from core.backtrace.unwind import SeedFrame
from core.stack_frame_parser import SavedStackContext
from tests.unit.core.test_unwind import _Memory

_TOP = 0x2000
_HIGH = 0x2040
_LOW = 0x2000


def _context(pointer_size: int = 4) -> SavedStackContext:
    return SavedStackContext(
        profile_id="test-port",
        pointer_size=pointer_size,
        registers=tuple(
            (register, 4 * index) for index, register in enumerate(range(4, 12))
        ),
        pc_offset=0x20,
        lr_offset=0x24,
        status_offset=0x28,
        sp_offset=0x2C,
        context_span=(0, 0x30),
    )


def _saved(values: tuple[int, ...], *, pointer_size: int = 4) -> _Memory:
    blob = b"".join(value.to_bytes(pointer_size, "little") for value in values)
    return _Memory({_TOP: blob})


def _registers() -> dict[int, int]:
    return {register: 0x1000 + index for index, register in enumerate(range(4, 12))}


def _matches(read, *, low: int = _LOW, high: int = _HIGH, check_regs=None) -> bool:
    kwargs = {} if check_regs is None else {"check_regs": check_regs}
    return saved_core_matches(
        read=read,
        top=_TOP,
        context=_context(),
        registers=_registers(),
        low=low,
        high=high,
        endian="little",
        **kwargs,
    )


def test_saved_core_registers_must_all_match_their_live_values() -> None:
    assert _matches(_saved(tuple(_registers().values()))) is True
    assert _matches(_saved(tuple(_registers().values())), check_regs=(5,)) is True
    assert _matches(_saved((1,) * 8)) is False
    assert _matches(_Memory({}), low=0, high=0xFFFF_FFFF) is False


def test_saved_core_reads_are_bounded_by_the_proven_stack_span() -> None:
    read = _saved(tuple(_registers().values()))
    assert _matches(read, low=0x1000, high=0x3000) is True
    assert _matches(read, low=_TOP + 4) is False
    assert _matches(read, high=_TOP + 0x1C) is False


@pytest.mark.parametrize("pointer_size", [4, 8])
def test_saved_core_slots_use_the_context_width(pointer_size: int) -> None:
    blob = b"".join(
        (0x1000 + index).to_bytes(pointer_size, "little") for index in range(8)
    )
    read = _Memory({_TOP: blob})
    context = SavedStackContext(
        profile_id="wide-port",
        pointer_size=pointer_size,
        registers=tuple(
            (register, pointer_size * index)
            for index, register in enumerate(range(4, 12))
        ),
        pc_offset=pointer_size * 8,
        lr_offset=pointer_size * 9,
        status_offset=None,
        sp_offset=pointer_size * 10,
        context_span=(0, pointer_size * 11),
    )
    assert (
        saved_core_matches(
            read=read,
            top=_TOP,
            context=context,
            registers=_registers(),
            low=_LOW,
            high=_HIGH,
            endian="little",
        )
        is True
    )


@pytest.mark.parametrize(
    "low,high,address,size,expected",
    [
        (0x2000, 0x2040, 0x2000, 4, True),
        (0x2000, 0x2040, 0x2000, 0x40, True),
        (0x2000, 0x2040, 0x2040, 0, True),
        (0x2000, 0x2040, 0x1FFC, 4, False),
        (0x2000, 0x2040, 0x2000, 0x41, False),
        (0x2000, 0x2040, 0x2040, 4, False),
    ],
)
def test_frame_spans_must_stay_inside_the_proven_bounds(
    low: int, high: int, address: int, size: int, expected: bool
) -> None:
    assert frame_in_bounds(low, high, address, size) is expected


def test_scheduler_seed_defaults_to_no_fault_precision() -> None:
    seed = SeedFrame(0x1000, _TOP, {13: _TOP})
    transition = SchedulerSeed(seed, "switch", "task", "pxCurrentTCB")
    assert (transition.seed, transition.stage, transition.owner) == (
        seed,
        "switch",
        "task",
    )
    assert transition.evidence == "pxCurrentTCB" and transition.fault is None
