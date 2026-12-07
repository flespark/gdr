"""Bounded Armv7-M exception-frame decoding and segment transitions."""

from __future__ import annotations

import struct
import types
from dataclasses import replace
from typing import Any

import pytest

import core.backtrace.unwind_arm as arm_module
from core.backtrace.unwind import SeedFrame, unwind_chain
from core.backtrace.unwind_arm import (
    armv7m_exception_number_kind,
    armv7m_exception_return_candidate,
    armv7m_exception_transition,
    armv7m_max_external_exception,
    prepare_arm_handler_unwind,
)
from core.backtrace.unwind_arm import (
    decode_armv7m_exception_return as decode_exception_return,
)
from core.backtrace.unwind_segments import (
    ExceptionTransitionContext,
    ExceptionTransitionResult,
    StackSegment,
)
from tests.unit.core.test_unwind import _cfi_bytes, _cfi_metadata, _Memory

FD = 0xFFFFFFFD
F1 = 0xFFFFFFF1
F9 = 0xFFFFFFF9

TASK = StackSegment(
    ident="task:worker",
    owner="worker",
    low=0x2000,
    high=0x2200,
    source="task-recorded",
    stack="process",
    kind="task",
)
IRQ = StackSegment(
    ident="exception:25",
    owner="exception:25",
    low=0x3000,
    high=0x4000,
    source="linker:irq-stack",
    stack="main",
    kind="exception",
)


def _frame(
    *,
    pc: int,
    lr: int,
    xpsr: int = 0x01000000,
    r0: int = 0,
    r1: int = 0,
    r2: int = 0,
    r3: int = 0,
    r12: int = 0,
) -> bytes:
    return struct.pack("<8I", r0, r1, r2, r3, r12, lr, pc, xpsr)


def _context(
    *,
    value: int = FD,
    frame_sp: int = 0x3010,
    process_sp: int | None = 0x2100,
    **kwargs: Any,
):
    return ExceptionTransitionContext(
        value=value,
        registers=kwargs.pop("registers", {13: frame_sp, 14: value}),
        frame_sp=frame_sp,
        current_segment=kwargs.pop("current_segment", IRQ),
        segments=kwargs.pop("segments", {TASK.ident: TASK, IRQ.ident: IRQ}),
        process_sp=process_sp,
        read=kwargs.pop("read", _Memory({})),
        stkalign=kwargs.pop("stkalign", True),
        remaining_exception_bytes=kwargs.pop("remaining_exception_bytes", 256),
        guard=kwargs.pop("guard", None),
    )


@pytest.mark.parametrize("value", [F1, F9, FD, 0xFFFFFFE9, 0xFFFFFFC1])
def test_exception_return_range_is_recognised(value):
    assert armv7m_exception_return_candidate(value)
    assert not armv7m_exception_return_candidate(0xFFFFFFFE & ~0x100)
    assert not armv7m_exception_return_candidate(0x00FFFFFD)


@pytest.mark.parametrize(
    "number,kind",
    [
        (0, "thread"),
        (1, "invalid"),
        (2, "system"),
        (3, "fault"),
        (4, "fault"),
        (5, "fault"),
        (6, "fault"),
        (7, "invalid"),
        (8, "invalid"),
        (9, "invalid"),
        (10, "invalid"),
        (11, "scheduler"),
        (12, "system"),
        (13, "invalid"),
        (14, "scheduler"),
        (15, "system"),
        (16, "external"),
        (17, "external"),
        (24, "external"),
        (25, "external"),
        (64, "external"),
        (511, "external"),
        (512, "invalid"),
        (-1, "invalid"),
    ],
)
def test_exception_number_classification_follows_the_armv7m_table(number, kind):
    assert armv7m_exception_number_kind(number) == kind


@pytest.mark.parametrize(
    "value,candidate",
    [
        (0xFFFFFFF1, True),
        (0xFFFFFFE1, True),
        (0xFFFFFFC1, True),
        (0xEFFFFFF1, False),
        (0x1234, False),
    ],
)
def test_armv7m_candidate_uses_its_reserved_high_field(value, candidate):
    assert armv7m_exception_return_candidate(value) is candidate


@pytest.mark.parametrize(
    "ictr,limit",
    [
        (0, 47),
        (1, 79),
        (14, 495),
        (15, 511),
        (16, None),
        (0x100, None),
        (-1, None),
        (1 << 32, None),
    ],
)
def test_external_capacity_is_derived_from_ictr_with_safe_limits(ictr, limit):
    assert armv7m_max_external_exception(ictr) == limit


def test_segment_contains_requires_both_bounds():
    assert TASK.contains(0x2000, 0x200)
    assert not TASK.contains(0x1FFF, 1)
    assert not TASK.contains(0x2100, 0x200)
    unknown = StackSegment("unknown", "unknown", None, None, "unknown")
    assert not unknown.contains(0x2000)


@pytest.mark.parametrize(
    "value,reason",
    [
        (0xFFFFFFC1, "exception-return-illegal"),
        (0xFFFFFFD9, "exception-return-illegal"),
        (0xFFFFFFF5, "exception-return-illegal"),
        (0xFFFFFFF0, "exception-return-illegal"),
    ],
)
def test_unsupported_and_illegal_returns_are_named(value, reason):
    assert decode_exception_return(value) == reason


def test_armv7m_decoder_does_not_claim_armv8m_security_encodings():
    assert decode_exception_return(0xFFFFFFC1) == "exception-return-illegal"
    assert decode_exception_return(0xFFFFFFD9) == "exception-return-illegal"


def test_basic_frame_restores_exact_pc_and_registers():
    memory = _Memory(
        {0x2100: _frame(pc=0x1010, lr=0x1101, r0=1, r1=2, r2=3, r3=4, r12=12)}
    )
    result = armv7m_exception_transition(_context(read=memory))
    assert not isinstance(result, str) and result is not None
    assert result.pc == 0x1010
    assert result.sp == 0x2120
    assert result.exact_pc
    assert result.segment.ident == TASK.ident
    assert result.registers[0] == 1 and result.registers[3] == 4
    assert result.registers[12] == 12 and result.registers[14] == 0x1101
    assert result.registers[13] == 0x2120 and result.registers[15] == 0x1010


def test_stkalign_frame_restores_the_four_byte_padding():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0x1101, xpsr=0x01000200)})
    result = armv7m_exception_transition(_context(read=memory))
    assert not isinstance(result, str) and result is not None
    assert result.sp == 0x2124
    assert "xpsr=0x01000200" in result.evidence


def test_handler_setup_refuses_unverified_baseline_model():
    seed = SeedFrame(pc=0x1008, sp=0x2000, regs={}, source="current")
    seed = replace(seed, exception_number=24)
    result = prepare_arm_handler_unwind(
        seed,
        "armv8-m.baseline",
        scheduler_running=lambda: False,
        irq_stack_bounds=lambda: (0x2000, 0x3000),
        capacity_reader=lambda: 32,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
    )
    assert isinstance(result, tuple) and result[0] == "unsupported-exception-model"


def test_handler_frame_creates_a_nested_exception_segment():
    memory = _Memory({0x3010: _frame(pc=0x1008, lr=FD, xpsr=0x01000018, r0=0xAA)})
    result = armv7m_exception_transition(
        _context(value=F1, frame_sp=0x3010, registers={13: 0x3010, 14: F1}, read=memory)
    )
    assert not isinstance(result, str) and result is not None
    assert result.segment.ident == "exception:24"
    assert result.segment.kind == "exception"
    assert result.pc == 0x1008 and result.sp == 0x3030


@pytest.mark.parametrize("ipsr", [1, 7, 8, 9, 10, 13])
def test_handler_frame_rejects_an_architecturally_invalid_ipsr(ipsr):
    memory = _Memory({0x3010: _frame(pc=0x1008, lr=FD, xpsr=0x01000000 | ipsr)})
    result = armv7m_exception_transition(
        _context(
            value=F1,
            frame_sp=0x3010,
            registers={13: 0x3010, 14: F1},
            read=memory,
        )
    )
    assert result == "exception-number-invalid"


@pytest.mark.parametrize("ipsr", [2, 12, 15, 16, 24, 25, 511])
def test_handler_frame_accepts_valid_system_and_external_numbers(ipsr):
    memory = _Memory({0x3010: _frame(pc=0x1008, lr=FD, xpsr=0x01000000 | ipsr)})
    result = armv7m_exception_transition(
        _context(
            value=F1,
            frame_sp=0x3010,
            registers={13: 0x3010, 14: F1},
            read=memory,
        )
    )
    assert not isinstance(result, str) and result is not None
    assert result.segment.ident == f"exception:{ipsr}"
    assert result.evidence.endswith(f"ipsr={ipsr}")


@pytest.mark.parametrize(
    "read,reason",
    [
        (_Memory({}), "exception-frame-unreadable"),
        (
            _Memory({0x2100: _frame(pc=0x1010, lr=0, xpsr=0x00000000)}),
            "exception-frame-not-thumb",
        ),
        (
            _Memory({0x2100: _frame(pc=0x1010, lr=0, xpsr=0x01000001)}),
            "exception-frame-ipsr-invalid",
        ),
        (
            _Memory({0x2100: _frame(pc=0x1011, lr=0)}),
            "exception-frame-pc-invalid",
        ),
    ],
)
def test_corrupted_frames_stop_for_their_exact_reason(read, reason):
    context = _context(read=read)
    result = armv7m_exception_transition(context)
    assert result == reason


def test_frame_outside_the_main_stack_is_rejected():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    context = _context(read=memory, frame_sp=0x2800, registers={13: 0x2800, 14: FD})
    assert armv7m_exception_transition(context) == "exception-frame-outside-main-stack"


def test_alignment_flag_without_stkalign_is_rejected():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0, xpsr=0x01000200)})
    assert (
        armv7m_exception_transition(_context(read=memory, stkalign=False))
        == "exception-frame-alignment-invalid"
    )


def test_stkalign_frame_base_must_be_eight_byte_aligned():
    memory = _Memory({0x2104: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(_context(read=memory, process_sp=0x2104))
        == "exception-frame-misaligned"
    )


def test_non_stkalign_frame_base_is_only_four_byte_aligned():
    memory = _Memory({0x2104: _frame(pc=0x1010, lr=0)})
    result = armv7m_exception_transition(
        _context(read=memory, process_sp=0x2104, stkalign=False)
    )
    assert not isinstance(result, str) and result is not None
    assert result.sp == 0x2124

    memory = _Memory({0x2102: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(
            _context(read=memory, process_sp=0x2102, stkalign=False)
        )
        == "exception-frame-misaligned"
    )


def test_missing_process_sp_and_budget_are_distinct():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(_context(read=memory, process_sp=None))
        == "exception-process-sp-unavailable"
    )
    assert (
        armv7m_exception_transition(_context(read=memory, remaining_exception_bytes=31))
        == "exception-read-budget-exceeded"
    )


def test_current_segment_must_be_an_exception_main_stack():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(_context(read=memory, current_segment=TASK))
        == "exception-context-unproven"
    )
    wrong_stack = StackSegment(
        "exception:25",
        "exception:25",
        0x3000,
        0x4000,
        "linker",
        "process",
        "exception",
    )
    assert (
        armv7m_exception_transition(_context(read=memory, current_segment=wrong_stack))
        == "exception-context-unproven"
    )


def test_process_frame_must_fit_the_selected_task_segment():
    memory = _Memory({0x5000: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(_context(read=memory, process_sp=0x5000))
        == "exception-context-unproven"
    )
    assert (
        armv7m_exception_transition(_context(read=memory, process_sp=0x21F0))
        == "exception-context-unproven"
    )


def test_process_return_does_not_need_a_main_frame_above_the_msp_entry():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    result = armv7m_exception_transition(
        _context(
            read=memory,
            frame_sp=0x3FF0,
            registers={13: 0x3FF0, 14: FD},
        )
    )
    assert not isinstance(result, str) and result is not None
    assert result.segment.ident == TASK.ident


def test_thread_main_return_requires_an_ordinary_main_segment():
    memory = _Memory({0x3010: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(
            _context(
                value=F9,
                frame_sp=0x3010,
                registers={13: 0x3010, 14: F9},
                read=memory,
            )
        )
        == "exception-context-unproven"
    )


def test_non_candidate_values_are_not_decoded():
    assert armv7m_exception_transition(_context(value=0x1234)) is None


def test_frame_base_must_be_positive_and_aligned():
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    assert (
        armv7m_exception_transition(_context(read=memory, process_sp=0))
        == "exception-frame-invalid"
    )
    assert (
        armv7m_exception_transition(_context(read=memory, process_sp=0x2102))
        == "exception-frame-misaligned"
    )
    assert (
        armv7m_exception_transition(
            _context(read=memory, process_sp=0x2102, stkalign=False)
        )
        == "exception-frame-misaligned"
    )


def test_handler_mode_frame_cannot_claim_an_ipsr_zero_context():
    memory = _Memory({0x3010: _frame(pc=0x1010, lr=0, xpsr=0x01000000)})
    assert (
        armv7m_exception_transition(
            _context(
                value=F1,
                frame_sp=0x3010,
                registers={13: 0x3010, 14: F1},
                read=memory,
            )
        )
        == "exception-frame-ipsr-invalid"
    )


def test_handler_restored_sp_must_stay_inside_the_main_segment():
    memory = _Memory({0x3FE0: _frame(pc=0x1010, lr=0, xpsr=0x01000218)})
    assert (
        armv7m_exception_transition(
            _context(
                value=F1,
                frame_sp=0x3FE0,
                registers={13: 0x3FE0, 14: F1},
                read=memory,
            )
        )
        == "exception-context-outside-bounds"
    )


def _single_frame_chain(*, root_pc=0x1010):
    metadata = _cfi_metadata(_cfi_bytes(instructions=b""))
    memory = _Memory(
        {0x2100: _frame(pc=0x1010, lr=0x1101, r0=1, r1=2, r2=3, r3=4, r12=12)}
    )
    seed = SeedFrame(
        0x1004,
        0x3010,
        {13: 0x3010, 14: FD, 4: 0x44, 7: 0x77},
        process_sp=0x2100,
        root_pc=root_pc,
        root_reason="task-entry",
    )
    return metadata, memory, seed


def test_driver_crosses_one_proven_frame_and_keeps_exact_pc():
    metadata, memory, seed = _single_frame_chain()
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        max_depth=4,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1010]
    assert result.frames[1].method == "exception"
    assert result.frames[1].address_in_block == 0x1010
    assert result.frames[1].segment == TASK.ident
    assert result.complete and result.stop_reason == "task-entry"
    assert len(result.transitions) == 1
    transition = result.transitions[0]
    assert transition.from_segment == IRQ.ident
    assert transition.to_segment == TASK.ident
    assert transition.value == FD and transition.exact_pc
    assert {segment.ident for segment in result.segments} == {TASK.ident, IRQ.ident}


def _nested_chain():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b""))
    memory = _Memory(
        {
            0x3010: _frame(pc=0x1008, lr=FD, xpsr=0x01000018),
            0x2100: _frame(pc=0x1010, lr=0, xpsr=0x01000000),
        }
    )
    seed = SeedFrame(
        0x1004,
        0x3010,
        {13: 0x3010, 14: F1, 4: 0x44},
        process_sp=0x2100,
    )
    return metadata, memory, seed


def test_nested_handlers_produce_two_owned_transitions():
    metadata, memory, seed = _nested_chain()
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        max_depth=3,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1008, 0x1010]
    assert [frame.method for frame in result.frames] == [
        "seed",
        "exception",
        "exception",
    ]
    assert [transition.to_segment for transition in result.transitions] == [
        "exception:24",
        TASK.ident,
    ]
    assert result.stop_reason == "max-depth" and result.truncated


def test_exception_depth_budget_is_independent():
    metadata, memory, seed = _nested_chain()
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        max_depth=8,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
        max_exception_depth=1,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1008]
    assert result.stop_reason == "exception-depth-exceeded"
    assert len(result.transitions) == 1


def test_exception_memory_budget_is_independent():
    metadata, memory, seed = _nested_chain()
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        max_depth=8,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
        max_exception_bytes=32,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1008]
    assert result.stop_reason == "exception-read-budget-exceeded"


def test_missing_interrupt_bounds_stop_before_any_transition():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b""))
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    unbounded = StackSegment(
        "exception:25", "exception:25", None, None, "unknown", "main", "exception"
    )
    seed = SeedFrame(0x1004, 0x3010, {13: 0x3010, 14: FD}, process_sp=0x2100)
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        segments=(TASK, unbounded),
        current_segment=unbounded.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert len(result.frames) == 1
    assert result.stop_reason == "exception-frame-bounds-unavailable"


def test_scheduler_guard_refuses_a_nested_pendsv_context():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b""))
    memory = _Memory({0x3010: _frame(pc=0x1008, lr=FD, xpsr=0x0100000E)})
    seed = SeedFrame(0x1004, 0x3010, {13: 0x3010, 14: F1}, process_sp=0x2100)
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
        exception_guard=lambda number, _pc: (
            "scheduler-transition-unproven" if number in (11, 14) else None
        ),
    )
    assert len(result.frames) == 1
    assert result.stop_reason == "scheduler-transition-unproven"


def test_driver_reports_an_invalid_stacked_ipsr_before_any_transition():
    metadata, _memory, seed = _nested_chain()
    memory = _Memory({0x3010: _frame(pc=0x1008, lr=FD, xpsr=0x01000007)})
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "exception-number-invalid"


def test_illegal_exception_return_stops_at_the_boundary():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b""))
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    seed = SeedFrame(0x1004, 0x3010, {13: 0x3010, 14: 0xFFFFFFF5}, process_sp=0x2100)
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert len(result.frames) == 1
    assert result.stop_reason == "exception-return-illegal"


def test_restored_context_cannot_resolve_a_missing_cfa_register():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x0c\x07\x00"))
    memory = _Memory({0x2100: _frame(pc=0x1010, lr=0)})
    seed = SeedFrame(
        0x13FC,
        0x3010,
        {13: 0x3010, 14: FD},
        process_sp=0x2100,
        at_exception_entry=True,
    )
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        max_depth=4,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert [frame.pc for frame in result.frames] == [0x13FC, 0x1010]
    assert result.stop_reason == "cfi-cfa-register-missing"


@pytest.mark.parametrize(
    "registers",
    [
        {13: 0x3010, 14: 0x1100},
        {13: 0x3010},
    ],
)
def test_proven_handler_entry_requires_an_exception_return(registers):
    metadata, _memory, _seed = _nested_chain()
    seed = SeedFrame(
        0x1000,
        0x3010,
        registers,
        process_sp=0x2100,
        at_exception_entry=True,
    )
    result = unwind_chain(
        seed,
        metadata,
        read=_Memory({}),
        max_depth=4,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
    )
    assert [frame.pc for frame in result.frames] == [0x1000]
    assert result.stop_reason == "exception-return-unproven"
    assert not result.complete


def test_proven_handler_entry_requires_the_exception_hook():
    metadata, _memory, _seed = _nested_chain()
    seed = SeedFrame(
        0x1000,
        0x3010,
        {13: 0x3010, 14: FD},
        process_sp=0x2100,
        at_exception_entry=True,
    )
    result = unwind_chain(
        seed,
        metadata,
        read=_Memory({}),
        max_depth=4,
        segments=(TASK, IRQ),
        current_segment=IRQ.ident,
        exception_detector=armv7m_exception_return_candidate,
    )
    assert [frame.pc for frame in result.frames] == [0x1000]
    assert result.stop_reason == "exception-return-unproven"


def test_duplicate_segment_identity_is_rejected_without_unwinding():
    metadata, memory, seed = _single_frame_chain()
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        segments=(TASK, TASK),
        current_segment=TASK.ident,
    )
    assert result.frames == () and result.stop_reason == "segment-duplicate"


def test_loop_identity_includes_the_stack_context():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b""))

    def fake_hook(context):
        current = int(context.current_segment.ident.split(":")[1])
        target = StackSegment(
            ident=f"exception:{current - 1}",
            owner=f"exception:{current - 1}",
            low=0x3000,
            high=0x4000,
            source="fake-exception",
            stack="main",
            kind="exception",
        )
        return ExceptionTransitionResult(
            segment=target,
            pc=0x1010,
            sp=0x3030,
            registers={**context.registers, 13: 0x3030, 14: F1},
            method="exception",
            source="fake-exception",
            value=context.value,
            bytes_read=0,
        )

    seed = SeedFrame(
        0x13FC,
        0x3010,
        {13: 0x3010, 14: F1},
        at_exception_entry=True,
    )
    result = unwind_chain(
        seed,
        metadata,
        read=_Memory({}),
        max_depth=5,
        segments=(IRQ,),
        current_segment=IRQ.ident,
        exception_detector=lambda _value: True,
        exception_hook=fake_hook,
    )
    assert len(result.frames) == 5
    assert len(result.transitions) == 4
    assert result.stop_reason == "max-depth" and result.truncated


def test_unknown_current_segment_is_rejected_without_unwinding():
    metadata, memory, seed = _single_frame_chain()
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        segments=(TASK, IRQ),
        current_segment="missing",
    )
    assert result.frames == () and result.stop_reason == "segment-unknown"


def test_elf_vector_table_fallback_when_scb_unreadable():
    from core.backtrace.unwind_arm import (
        arm_external_exception_limit,
        arm_vector_initial_msp,
        armv6m_vector_entry,
        armv7m_vector_entry,
        resolve_arm_irq_stack_bounds_detail,
    )
    from core.elf import ElfImage, ElfSection

    words = [0] * 32
    words[0] = 0x20004000  # initial MSP
    words[24] = 0x08000301  # external IRQ #8 (IPSR 24)
    words[25] = 0x08000401  # external IRQ #9 (IPSR 25)
    vec_bytes = struct.pack("<32I", *words)
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".isr_vector", 0x00000000, vec_bytes, 0x2, 1),),
        symbols=(),
    )
    no_scb = lambda _addr, _size: None  # noqa: E731

    assert arm_external_exception_limit(read=no_scb, elf=elf) == 31
    assert armv7m_vector_entry(25, read=no_scb, elf=elf) == 0x08000400
    assert armv6m_vector_entry(24, read=no_scb, elf=elf) == 0x08000300
    assert arm_vector_initial_msp("armv7-m", read=no_scb, elf=elf) == 0x20004000
    assert resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=lambda _name: None,
        read=no_scb,
        isa="armv7-m",
        elf=elf,
        live_msp=0x20003FC0,
    ) == (0x20003FC0, 0x20004000, "msp:live..vector[0]")

    # Readable SCB still takes precedence without using ELF fallback.
    def _corrupt_entry_read(addr: int, _size: int) -> bytes | None:
        if addr == 0xE000ED08:
            return struct.pack("<I", 0x20000000)
        if addr == 0x20000000 + 25 * 4:
            return struct.pack("<I", 0)
        return None

    assert armv7m_vector_entry(25, read=_corrupt_entry_read, elf=elf) is None


# ---------------------------------------------------------------------------
# Live register snapshots and seeds
# ---------------------------------------------------------------------------


class _ArmGdbError(Exception):
    pass


def _arm_gdb(registers: dict[str, int], *, fail_on: frozenset[str] = frozenset()):
    class _Frame:
        def pc(self) -> int:
            if "pc" in fail_on:
                raise _ArmGdbError("pc unavailable")
            return registers["pc"]

        def read_register(self, name: str) -> int:
            if name in fail_on or name not in registers:
                raise _ArmGdbError(f"{name} unavailable")
            return registers[name]

    return types.SimpleNamespace(error=_ArmGdbError, newest_frame=lambda: _Frame())


def _arm_regs(**overrides: int) -> dict[str, int]:
    values = {f"r{index}": 0x1000 + index for index in range(13)}
    values.update(
        pc=0x08000101,
        sp=0x2000FFE0,
        msp=0x2000FFE0,
        psp=0x20001000,
        lr=0x08000005,
        xpsr=0x01000000,
    )
    values.update(overrides)
    return values


def test_arm_snapshot_reads_raw_registers_without_masking_the_pc():
    snapshot, reason = arm_module.arm_snapshot(gdb_module=_arm_gdb(_arm_regs()))

    assert reason == "ok" and snapshot is not None
    assert (snapshot.pc, snapshot.sp, snapshot.msp, snapshot.psp) == (
        0x08000101,
        0x2000FFE0,
        0x2000FFE0,
        0x20001000,
    )
    assert snapshot.registers[0] == 0x1000
    assert snapshot.registers[13] == 0x2000FFE0
    assert snapshot.registers[14] == 0x08000005
    assert snapshot.registers[15] == 0x08000101


def test_arm_snapshot_requires_gdb_and_every_register():
    assert arm_module.arm_snapshot() == (None, "live-registers-unavailable")

    for fail_on in (frozenset({"pc"}), frozenset({"r5"})):
        assert arm_module.arm_snapshot(
            gdb_module=_arm_gdb(_arm_regs(), fail_on=fail_on)
        ) == (
            None,
            "live-registers-unavailable",
        )
    assert arm_module.arm_snapshot(
        gdb_module=_arm_gdb(_arm_regs(), fail_on=frozenset({"xpsr"}))
    ) == (None, "exception-registers-unavailable")


def _arm_snapshot_value(**overrides: int) -> arm_module.ArmSnapshot:
    values: dict[str, int] = {
        "pc": 0x08000101,
        "sp": 0x2000FFE0,
        "msp": 0x2000FFE0,
        "psp": 0x20001000,
        "xpsr": 0x01000019,
    }
    values.update(overrides)
    registers = {index: 0x1000 + index for index in range(13)}
    registers.update({13: values["sp"], 14: 0x08000005, 15: values["pc"]})
    return arm_module.ArmSnapshot(
        values["pc"],
        values["sp"],
        values["msp"],
        values["psp"],
        values["xpsr"],
        registers,
    )


def test_arm_live_seed_requires_a_snapshot():
    assert arm_module.arm_live_seed_detail(
        "armv7-m", snapshot_reader=lambda: (None, "snapshot-unavailable")
    ) == (None, "snapshot-unavailable")


@pytest.mark.parametrize(
    "overrides,isa,reason",
    [
        ({"msp": 0}, "armv7-m", "live-registers-unavailable"),
        ({"psp": 0}, "armv7-m", "live-registers-unavailable"),
        ({"xpsr": 0x01000019 & ~0x01000000}, "armv7-m", "exception-frame-not-thumb"),
        ({"xpsr": 0x01000019}, None, "unsupported-exception-model"),
        ({"xpsr": 0x01000007}, "armv7-m", "exception-number-invalid"),
        ({"sp": 0x2000F000}, "armv7-m", "live-stack-selection-invalid"),
    ],
)
def test_arm_live_seed_refuses_unproven_handler_state(overrides, isa, reason):
    snapshot = _arm_snapshot_value(**overrides)

    assert arm_module.arm_live_seed_detail(
        isa, snapshot_reader=lambda: (snapshot, "ok")
    ) == (None, reason)


def test_arm_live_seed_reports_an_exception_context():
    snapshot = _arm_snapshot_value()

    seed, reason = arm_module.arm_live_seed_detail(
        "armv7-m", root_pc=0x1000, snapshot_reader=lambda: (snapshot, "ok")
    )

    assert reason == "ok" and seed is not None
    assert (seed.pc, seed.sp, seed.root_pc) == (0x08000100, 0x2000FFE0, 0x1000)
    assert seed.exception_number == 25
    assert seed.process_sp == 0x20001000


def test_arm_live_seed_reads_a_thread_seed_without_csrs():
    seed, reason = arm_module.arm_live_seed_detail(
        "armv7-m", require_exception_registers=False, gdb_module=_arm_gdb(_arm_regs())
    )
    assert reason == "ok" and seed is not None
    assert (seed.pc, seed.sp) == (0x08000100, 0x2000FFE0)
    assert seed.regs[13] == 0x2000FFE0 and seed.regs[14] == 0x08000005
    assert seed.exception_number is None


def test_arm_live_seed_thread_path_requires_gdb_and_every_register():
    assert arm_module.arm_live_seed_detail(
        "armv7-m", require_exception_registers=False
    ) == (None, "live-registers-unavailable")

    regs = _arm_regs()
    for fail_on in (frozenset({"pc"}), frozenset({"r3"}), frozenset({"lr"})):
        assert arm_module.arm_live_seed_detail(
            "armv7-m",
            require_exception_registers=False,
            gdb_module=_arm_gdb(regs, fail_on=fail_on),
        ) == (None, "live-registers-unavailable")


# ---------------------------------------------------------------------------
# SCB, vector table and ELF fallbacks
# ---------------------------------------------------------------------------


class _VectorElf:
    """ELF stand-in carrying vector sections without raw-reader accessors."""

    def __init__(self, sections: dict[str, tuple[int, bytes]], *, symbols=()):
        self._sections = dict(sections)
        self.symbols = tuple(symbols)

    def section_bounds(self, name: str):
        entry = self._sections.get(name)
        return None if entry is None else (entry[0], entry[0] + len(entry[1]))


class _ReadableVectorElf(_VectorElf):
    """ELF stand-in with ``read_at`` and ``section_data`` accessors."""

    def read_at(self, address: int, size: int):
        for base, blob in self._sections.values():
            if base <= address and address + size <= base + len(blob):
                return blob[address - base : address - base + size]
        return None

    def section_data(self, name: str):
        entry = self._sections.get(name)
        return None if entry is None else entry[1]


class _SectionDataVectorElf(_VectorElf):
    """ELF stand-in whose only vector bytes come from ``section_data``."""

    def section_data(self, name: str):
        entry = self._sections.get(name)
        return None if entry is None else entry[1]


def _vector_sections(*, count: int = 32, base: int = 0x00000000):
    words = [0] * count
    words[0] = 0x20004000
    if count > 24:
        words[24] = 0x08000301
    return {".isr_vector": (base, struct.pack(f"<{count}I", *words))}


def test_safe_mem_read_contains_a_runtime_error():
    def broken(_address: int, _size: int) -> bytes:
        raise RuntimeError("unmapped")

    assert arm_module._safe_mem_read(broken, 0x1000, 4) is None
    assert arm_module._safe_mem_read(lambda _a, _s: b"ab", 0x1000, 2) == b"ab"


def test_elf_vector_section_bounds_prefers_a_valid_section():
    elf = _VectorElf(_vector_sections())

    assert arm_module._elf_vector_section_bounds(None) is None
    assert arm_module._elf_vector_section_bounds(elf) == (0, 128)
    assert arm_module._elf_vector_section_bounds(
        _VectorElf({".vectors": (0x1000, bytes(12))})
    ) == (0x1000, 0x100C)


def test_elf_vector_section_bounds_falls_back_to_symbol_pairs():
    elf = _VectorElf({})
    symbols = {"g_pfnVectors": 0x0, "__Vectors_End": 0x80}

    assert arm_module._elf_vector_section_bounds(elf, symbols.get) == (0x0, 0x80)
    assert (
        arm_module._elf_vector_section_bounds(elf, {"g_pfnVectors": 0x40}.get) is None
    )
    assert (
        arm_module._elf_vector_section_bounds(
            elf, {"g_pfnVectors": 0x0, "__Vectors_End": 0x7E}.get
        )
        is None
    )
    assert (
        arm_module._elf_vector_section_bounds(_VectorElf({}), lambda _name: None)
        is None
    )


def test_elf_vector_word_reads_raw_words_and_rejects_out_of_range_indexes():
    elf = _VectorElf(_vector_sections())

    assert arm_module._elf_vector_word(None, 0) is None
    assert arm_module._elf_vector_word(elf, -1) is None
    assert arm_module._elf_vector_word(_VectorElf({}), 0) is None
    assert arm_module._elf_vector_word(elf, 32) is None
    assert arm_module._elf_vector_word(elf, 0) is None


def test_elf_vector_word_reads_section_data_when_no_raw_reader_exists():
    elf = _SectionDataVectorElf(_vector_sections())

    assert arm_module._elf_vector_word(elf, 24) == 0x08000301
    assert arm_module._elf_vector_word(elf, 0) == 0x20004000


def test_elf_vector_word_reads_raw_words_from_a_readable_elf():
    elf = _ReadableVectorElf(_vector_sections())

    assert arm_module._elf_vector_word(elf, 24) == 0x08000301
    assert arm_module._elf_vector_word(elf, 31) == 0


def test_read_le32_requires_a_complete_word():
    assert arm_module._read_le32(lambda _a, _s: None, 0x1000) is None
    assert arm_module._read_le32(lambda _a, _s: b"\x01\x02", 0x1000) is None
    assert (
        arm_module._read_le32(lambda _a, _s: b"\x01\x02\x03\x04", 0x1000) == 0x04030201
    )


def test_arm_ccr_stkalign_reads_the_alignment_bit():
    def read(value: int | None):
        return lambda _address, _size: (
            None if value is None else struct.pack("<I", value)
        )

    assert arm_module.arm_ccr_stkalign(read=read((1 << 9) | 0x4)) is True
    assert arm_module.arm_ccr_stkalign(read=read(0x4)) is False
    assert arm_module.arm_ccr_stkalign(read=read(None)) is None


def test_arm_cpuid_reads_the_part_number():
    assert (
        arm_module.arm_cpuid(read=lambda _a, _s: struct.pack("<I", 0x410CC200))
        == 0x410CC200
    )
    assert arm_module.arm_cpuid(read=lambda _a, _s: None) is None


@pytest.mark.parametrize(
    "ictr,expected",
    [(None, 31), (0x0, 47), (0xF, 511)],
)
def test_arm_external_exception_limit_prefers_ictr(ictr, expected):
    def read(_address: int, _size: int):
        return None if ictr is None else struct.pack("<I", ictr)

    assert (
        arm_module.arm_external_exception_limit(
            read=read, elf=_VectorElf(_vector_sections())
        )
        == expected
    )


def test_arm_external_exception_limit_validates_the_elf_vector_size():
    def no_scb(_address: int, _size: int):
        return None

    assert (
        arm_module.arm_external_exception_limit(
            read=no_scb, elf=_VectorElf({".isr_vector": (0, bytes(16))})
        )
        is None
    )
    assert (
        arm_module.arm_external_exception_limit(
            read=no_scb, elf=_VectorElf({".isr_vector": (0, bytes(80))})
        )
        == 19
    )
    assert arm_module.arm_external_exception_limit(read=no_scb, elf=None) is None


def test_armv6m_vector_entry_requires_a_valid_number_and_odd_target():
    odd = lambda _a, _s: struct.pack("<I", 0x08000301)  # noqa: E731
    even = lambda _a, _s: struct.pack("<I", 0x08000300)  # noqa: E731

    assert arm_module.armv6m_vector_entry(0, read=odd) is None
    assert arm_module.armv6m_vector_entry(48, read=odd) is None
    assert arm_module.armv6m_vector_entry(1, read=odd) is None
    assert arm_module.armv6m_vector_entry(24, read=odd) == 0x08000300
    assert arm_module.armv6m_vector_entry(24, read=even) is None


def test_armv6m_vector_entry_falls_back_to_the_elf_vector_section():
    elf = _SectionDataVectorElf(_vector_sections())

    assert (
        arm_module.armv6m_vector_entry(24, read=lambda _a, _s: None, elf=elf)
        == 0x08000300
    )
    assert arm_module.armv6m_vector_entry(25, read=lambda _a, _s: None, elf=elf) is None


def test_armv7m_vector_entry_requires_a_positive_number():
    assert arm_module.armv7m_vector_entry(0) is None
    assert arm_module.armv7m_vector_entry(-1) is None


def test_armv7m_vector_entry_reads_vtor_and_falls_back_to_elf():
    def vtor_read(_address: int, _size: int):
        if _address == 0xE000ED08:
            return struct.pack("<I", 0x20000000)
        if _address == 0x20000000 + 25 * 4:
            return struct.pack("<I", 0x08000401)
        return None

    assert arm_module.armv7m_vector_entry(25, read=vtor_read) == 0x08000400

    def zero_entry(_address: int, _size: int):
        if _address == 0xE000ED08:
            return struct.pack("<I", 0x20000000)
        return struct.pack("<I", 0)

    assert (
        arm_module.armv7m_vector_entry(
            25, read=zero_entry, elf=_ReadableVectorElf(_vector_sections())
        )
        is None
    )

    def no_vtor(_address: int, _size: int):
        return None

    assert (
        arm_module.armv7m_vector_entry(
            24, read=no_vtor, elf=_SectionDataVectorElf(_vector_sections())
        )
        == 0x08000300
    )
    assert arm_module.armv7m_vector_entry(24, read=no_vtor, elf=None) is None


@pytest.mark.parametrize(
    "isa,read_value,expected",
    [
        ("armv6-m", 0x20004000, 0x20004000),
        ("armv7-m", 0x20004000, 0x20004000),
        ("armv7e-m", 0x20004000, 0x20004000),
        ("armv8-m.mainline", 0x20004000, 0x20004000),
        ("armv8-m.baseline", 0x20004000, None),
        (None, 0x20004000, None),
    ],
)
def test_arm_vector_initial_msp_reads_the_active_table(isa, read_value, expected):
    def read(_address: int, _size: int):
        return struct.pack("<I", read_value)

    assert arm_module.arm_vector_initial_msp(isa, read=read, elf=None) == expected


def test_arm_vector_initial_msp_rejects_a_misaligned_vtor():
    def read(_address: int, _size: int):
        return struct.pack("<I", 0x20000040)

    assert arm_module.arm_vector_initial_msp("armv7-m", read=read) is None


def test_arm_vector_initial_msp_falls_back_to_the_elf_vector_word():
    elf = _SectionDataVectorElf(_vector_sections())

    assert (
        arm_module.arm_vector_initial_msp("armv7-m", read=lambda _a, _s: None, elf=elf)
        == 0x20004000
    )
    assert (
        arm_module.arm_vector_initial_msp(
            "armv7-m",
            read=lambda _a, _s: struct.pack("<I", 0x20004002),
            elf=elf,
        )
        is None
    )
    assert (
        arm_module.arm_vector_initial_msp("armv7-m", read=lambda _a, _s: None) is None
    )


# ---------------------------------------------------------------------------
# Interrupt stack bounds resolution
# ---------------------------------------------------------------------------


def _symbols(**values: int):
    return values.get


def test_irq_stack_bounds_honors_the_explicit_override():
    assert (
        arm_module.resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=_symbols(__gdr_irq_stack_low=0x3000), elf=None
        )
        is None
    )
    assert (
        arm_module.resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=_symbols(
                __gdr_irq_stack_low=0x3000, __gdr_irq_stack_top=0x3000
            ),
            elf=None,
        )
        is None
    )
    assert arm_module.resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=_symbols(__gdr_irq_stack_low=0x3000, __gdr_irq_stack_top=0x4000),
        elf=None,
    ) == (0x3000, 0x4000, "linker:__gdr_irq_stack_low..__gdr_irq_stack_top")


def test_irq_stack_bounds_uses_standard_linker_pairs():
    assert arm_module.resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=_symbols(__StackLimit=0x3000, __StackTop=0x4000), elf=None
    ) == (0x3000, 0x4000, "linker:__StackLimit..__StackTop")


def test_irq_stack_bounds_uses_a_dedicated_elf_section():
    elf = _VectorElf({".irq_stack": (0x3000, bytes(0x100))})

    assert arm_module.resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=_symbols(__StackTop=0x3100), elf=elf
    ) == (0x3000, 0x3100, "section:.irq_stack")


def test_irq_stack_bounds_pair_the_initial_msp_with_a_live_sp():
    def no_scb(_address: int, _size: int):
        raise RuntimeError("no target")

    assert arm_module.resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=_symbols(__StackTop=0x4000),
        read=no_scb,
        elf=None,
        live_msp=0x3FC0,
    ) == (0x3FC0, 0x4000, "msp:live..__StackTop")

    assert (
        arm_module.resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=_symbols(__StackTop=0x4000),
            read=no_scb,
            elf=None,
            live_msp=0x3FC0,
            task_bounds=(0x3000, 0x3FF0),
        )
        is None
    )


def test_irq_stack_bounds_needs_a_usable_high_address():
    def no_scb(_address: int, _size: int):
        return None

    assert (
        arm_module.resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=_symbols(), read=no_scb, elf=None
        )
        is None
    )
    assert (
        arm_module.resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=_symbols(__StackTop=0x20004002), read=no_scb, elf=None
        )
        is None
    )


def test_irq_stack_bounds_wrapper_returns_the_span_only():
    assert arm_module.resolve_arm_irq_stack_bounds(
        symbol_lookup=_symbols(__StackLimit=0x3000, __StackTop=0x4000), elf=None
    ) == (0x3000, 0x4000)
    assert (
        arm_module.resolve_arm_irq_stack_bounds(
            symbol_lookup=_symbols(), read=lambda _a, _s: None, elf=None
        )
        is None
    )


# ---------------------------------------------------------------------------
# Handler setup validation order
# ---------------------------------------------------------------------------


def _handler_seed(number: int | None = 25, *, pc: int = 0x1008, sp: int = 0x3010):
    seed = SeedFrame(pc, sp, {13: sp}, source="current")
    return replace(seed, exception_number=number)


def _prepare(**overrides: Any):
    options: dict[str, Any] = {
        "scheduler_running": lambda: True,
        "irq_stack_bounds": lambda: (0x3000, 0x4000),
        "capacity_reader": lambda: 47,
        "stkalign_reader": lambda: True,
        "vector_entry_reader": lambda _number: None,
    }
    options.update(overrides)
    return options


@pytest.mark.parametrize(
    "overrides,isa,reason",
    [
        ({"seed": _handler_seed(None)}, "armv7-m", "unsupported-exception-model"),
        (
            {"seed": _handler_seed(7)},
            "armv8-m.mainline",
            "unsupported-exception-model",
        ),
        ({"scheduler_running": lambda: None}, "armv7-m", "scheduler-state-unavailable"),
        ({"scheduler_running": lambda: False}, "armv7-m", "scheduler-not-running"),
        (
            {"irq_stack_bounds": lambda: None},
            "armv7-m",
            "exception-stack-bounds-unavailable",
        ),
        (
            {"irq_stack_bounds": lambda: (0x4000, 0x5000)},
            "armv7-m",
            "exception-stack-outside-bounds",
        ),
        (
            {"capacity_reader": lambda: None},
            "armv7-m",
            "exception-capacity-unavailable",
        ),
        (
            {"capacity_reader": lambda: 4, "seed": _handler_seed(25)},
            "armv7-m",
            "exception-number-unimplemented",
        ),
        (
            {"stkalign_reader": lambda: None},
            "armv7-m",
            "exception-alignment-unavailable",
        ),
    ],
)
def test_prepare_arm_handler_unwind_refusals(overrides, isa, reason):
    options = _prepare(**overrides)

    result = arm_module.prepare_arm_handler_unwind(
        options.pop("seed", _handler_seed()), isa, **options
    )

    assert isinstance(result, tuple)
    assert result[0] == reason


@pytest.mark.parametrize(
    "guard_reason,message_fragment",
    [
        (
            "unsupported-exception-model",
            "handler-mode seeds require a verified Armv6-M/Armv7-M/Armv7E-M model",
        ),
        ("scheduler-transition-unproven", "SVC/PendSV"),
        ("exception-frame-type-unproven", "synchronous fault frame"),
        ("exception-number-unverified", "verified external-IRQ proof scope"),
        ("exception-number-invalid", "no architecturally valid exception"),
    ],
)
def test_prepare_arm_handler_unwind_maps_every_guard_reason(
    guard_reason, message_fragment
):
    result = arm_module.prepare_arm_handler_unwind(
        _handler_seed(25),
        "armv7-m",
        guard_fn=lambda _number, _pc, _isa: guard_reason,
        **_prepare(),
    )

    assert isinstance(result, tuple)
    assert result[0] == guard_reason
    assert message_fragment in result[1]


def test_prepare_arm_handler_unwind_keeps_the_resolved_bounds_source():
    three = arm_module.prepare_arm_handler_unwind(
        _handler_seed(25),
        "armv7-m",
        **_prepare(irq_stack_bounds=lambda: (0x3000, 0x4000, "section:.irq_stack")),
    )
    assert not isinstance(three, tuple)
    assert three.exception_segment.source == "section:.irq_stack"
    assert three.exception_segment.ident == "exception:25"

    two = arm_module.prepare_arm_handler_unwind(
        _handler_seed(25), "armv7-m", **_prepare()
    )
    assert not isinstance(two, tuple)
    assert two.exception_segment.source == (
        "linker:__gdr_irq_stack_low..__gdr_irq_stack_top"
    )


def test_prepare_arm_handler_unwind_marks_a_vector_entry_stop():
    setup = arm_module.prepare_arm_handler_unwind(
        _handler_seed(25),
        "armv7-m",
        **_prepare(vector_entry_reader=lambda number: 0x1008 if number == 25 else None),
    )

    assert not isinstance(setup, tuple)
    assert setup.seed.at_exception_entry is True
    assert setup.exception_detector is arm_module.armv7m_exception_return_candidate
    assert setup.exception_hook is arm_module.armv7m_exception_transition


def test_prepare_arm_handler_unwind_selects_the_isa_hooks():
    v6m = arm_module.prepare_arm_handler_unwind(
        _handler_seed(25), "armv6-m", **_prepare(stkalign_reader=lambda: None)
    )
    assert not isinstance(v6m, tuple)
    assert v6m.stkalign is True
    assert v6m.exception_detector is arm_module.armv6m_exception_return_candidate
    assert v6m.exception_hook is arm_module.armv6m_exception_transition

    mainline = arm_module.prepare_arm_handler_unwind(
        _handler_seed(25), "armv8-m.mainline", **_prepare()
    )
    assert not isinstance(mainline, tuple)
    assert mainline.exception_hook is arm_module.armv8m_mainline_exception_transition


def test_prepare_arm_handler_unwind_admits_a_fault_without_a_guard_call():
    calls: list[int] = []

    def guard(number: int, _pc: int, _isa: str) -> str | None:
        calls.append(number)
        return None

    read = _Memory(
        {
            0xE000ED28: struct.pack("<I", 1 << 16),
            0xE000ED2C: struct.pack("<I", 0),
        }
    )
    setup = arm_module.prepare_arm_handler_unwind(
        _handler_seed(6),
        "armv7-m",
        guard_fn=guard,
        **_prepare(read=read),
    )

    assert not isinstance(setup, tuple)
    assert calls == []
    assert setup.fault is not None and setup.fault.precise is True


def test_transition_guard_reason_short_circuits_the_frame_restore():
    memory = _Memory({0x3010: _frame(pc=0x1010, lr=FD, xpsr=0x01000019)})
    result = armv7m_exception_transition(
        _context(
            value=F1,
            frame_sp=0x3010,
            registers={13: 0x3010, 14: F1},
            read=memory,
            guard=lambda _ipsr, _pc: "exception-number-unverified",
        )
    )

    assert result == "exception-number-unverified"


def test_elf_vector_section_bounds_falls_back_without_a_section_accessor():
    class _SymbolOnlyElf:
        pass

    elf = _SymbolOnlyElf()
    symbols = {"g_pfnVectors": 0x0, "__Vectors_End": 0x80}

    assert arm_module._elf_vector_section_bounds(elf, symbols.get) == (0x0, 0x80)


class _SymbolVectorElf:
    """ELF stand-in whose vector bounds come from symbols, not sections."""

    def section_bounds(self, _name: str):
        return None

    def section_data(self, _name: str):
        return bytes(0x80)


class _ShortSectionElf(_SymbolVectorElf):
    """ELF stand-in whose vector section bytes are shorter than its bounds."""

    def section_bounds(self, _name: str):
        return (0x0, 0x80)

    def section_data(self, _name: str):
        return bytes(0x8)


def test_elf_vector_word_exhausts_sections_that_do_not_match_the_bounds():
    symbols = {"g_pfnVectors": 0x0, "__Vectors_End": 0x80}

    assert arm_module._elf_vector_word(_SymbolVectorElf(), 24, symbols.get) is None
    assert arm_module._elf_vector_word(_ShortSectionElf(), 24, symbols.get) is None


@pytest.mark.parametrize(
    "symbols,expected",
    [
        ({"__StackLimit": 0x3000}, (0x3000, 0x4000, "linker:__StackLimit..vector[0]")),
        ({"__StackTop": 0x4000}, None),
    ],
)
def test_irq_stack_bounds_mixes_linker_lows_with_the_vector_msp(symbols, expected):
    def read(address: int, _size: int):
        if address in (0xE000ED08, 0x0):
            return struct.pack("<I", 0x4000 if address == 0 else 0)
        return None

    assert (
        arm_module.resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=symbols.get, read=read, elf=None
        )
        == expected
    )


def test_irq_stack_bounds_accepts_a_disjoint_task_stack():
    def read(_address: int, _size: int):
        return None

    assert arm_module.resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=_symbols(__StackTop=0x4000),
        read=read,
        elf=None,
        live_msp=0x3FC0,
        task_bounds=(0x2000, 0x3000),
    ) == (0x3FC0, 0x4000, "msp:live..__StackTop")


def test_irq_stack_bounds_skips_unusable_sections():
    elf = _VectorElf(
        {
            ".irq_stack": (0x3001, bytes(0x100)),
            ".isr_stack": (0x3000, bytes(0x100)),
        }
    )

    assert arm_module.resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=_symbols(), read=lambda _a, _s: None, elf=elf
    ) == (0x3000, 0x3100, "section:.isr_stack")


def test_arm_live_seed_returns_a_thread_context_from_the_exception_path():
    snapshot = _arm_snapshot_value(xpsr=0x01000000)

    seed, reason = arm_module.arm_live_seed_detail(
        "armv7-m", snapshot_reader=lambda: (snapshot, "ok")
    )

    assert reason == "ok" and seed is not None
    assert seed.exception_number == 0


def test_armv7m_vector_entry_falls_back_when_the_entry_word_is_unreadable():
    def read(address: int, _size: int):
        if address == 0xE000ED08:
            return struct.pack("<I", 0x20000000)
        return None

    assert (
        arm_module.armv7m_vector_entry(
            24, read=read, elf=_SectionDataVectorElf(_vector_sections())
        )
        == 0x08000300
    )
