"""Pure RT-Thread saved-context decoding tests."""

from __future__ import annotations

import pytest

from core.backtrace.unwind import unwind_chain
from core.elf import Endian
from rtthread.backtrace.unwind import (
    ARMV7A_INTEGER,
    ARMV7A_LWP_INTEGER,
    ARMV7EM_FPU,
    ARMV7EM_INTEGER,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    RISCV32_FPU_D,
    RISCV32_FPU_S,
    RISCV32_INTEGER,
    RISCV64_FPU_D,
    RISCV64_FPU_S,
    RISCV64_INTEGER,
    decode_armv7em_saved_context,
    decode_armv8m_mainline_saved_context,
    decode_saved_context,
)
from tests.unit.core.test_unwind import _cfi_bytes, _cfi_metadata


class _Memory:
    def __init__(self) -> None:
        self.blocks: dict[int, bytearray] = {}

    def put(self, address: int, data: bytes) -> None:
        base = address & ~0xFF
        blob = self.blocks.setdefault(base, bytearray(0x200))
        offset = address - base
        blob[offset : offset + len(data)] = data

    def word(self, address: int, value: int, size: int = 4) -> None:
        self.put(address, value.to_bytes(size, "little"))

    def __call__(self, address: int, size: int) -> bytes | None:
        for base, blob in self.blocks.items():
            if base <= address and address + size <= base + len(blob):
                start = address - base
                return bytes(blob[start : start + size])
        return None


def _m3_context(memory: _Memory, top: int, *, fill: bool = False) -> None:
    for index in range(8):
        memory.word(top + index * 4, 0xDEADBEEF if fill else 0x11111111 + index)
    memory.word(top + 32, 0)
    memory.word(top + 36, 0)
    memory.word(top + 40, 0)
    memory.word(top + 44, 0)
    memory.word(top + 48, 0)
    memory.word(top + 52, 0x600)
    memory.word(top + 56, 0x1001)
    memory.word(top + 60, 0x01000000 if fill else 0x61000000)


def test_m3_context_has_the_verified_rtthread_layout():
    context = ARMV7M_INTEGER
    assert context is not None
    assert context.verified is True
    assert context.pc_offset == 56 and context.sp_offset == 64
    memory = _Memory()
    top = 0x2000
    _m3_context(memory, top)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        entry=0x1000,
        stack_low=0x1000,
        stack_high=0x3000,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x1000
    assert seed.sp == top + 64
    assert seed.root_pc == 0x1000


def _armv8m_context(
    memory: _Memory, top: int, *, fill: bool = False, endian: Endian = "little"
) -> None:
    """Write the port's 20-word integer frame independently of the profile."""
    words = (
        0,
        0xFFFFFFFD,
        0,
        0,
        *(8 * [0xDEADBEEF] if fill else range(4, 12)),
        0x123,
        0,
        0,
        0,
        0,
        0x1331,
        0x1235,
        0x01000000,
    )
    for index, value in enumerate(words):
        memory.put(top + index * 4, value.to_bytes(4, endian))


@pytest.mark.parametrize("fill", [False, True])
@pytest.mark.parametrize("endian", ["little", "big"])
def test_armv8m_context_recovers_task_lr_separately_from_exception_return(fill, endian):
    context = ARMV8M_MAINLINE_INTEGER
    assert context.validation == "live" and context.verified
    assert context.lr_offset == 68
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top, fill=fill, endian=endian)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian=endian,
        entry=0x1234,
        stack_low=0x2000,
        stack_high=0x4000,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x1234
    assert seed.sp == top + 80
    assert seed.regs[14] == 0x1331
    assert seed.regs[0] == 0x123
    assert seed.regs[13] == seed.sp and seed.regs[15] == 0x1235
    assert [seed.regs[register] for register in range(4, 12)] == (
        8 * [0xDEADBEEF] if fill else list(range(4, 12))
    )
    assert seed.source == ("unstarted" if fill else "saved")
    assert seed.root_pc == 0x1234


@pytest.mark.parametrize("lr_readable", [False, True])
def test_armv8m_cfi_uses_only_the_stacked_task_lr(lr_readable):
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top)

    def read(address: int, size: int) -> bytes | None:
        if not lr_readable and address == top + 68:
            return None
        return memory(address, size)

    seed, reason = decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        read,
        endian="little",
        stack_low=top,
        stack_high=top + 0x200,
    )
    assert reason == "ok" and seed is not None
    assert seed.regs.get(14) == (0x1331 if lr_readable else None)
    metadata = _cfi_metadata(
        _cfi_bytes(start=0x1234, length=0x10, instructions=b"\x0e\x04\x08\x0e")
    )
    result = unwind_chain(
        seed,
        metadata,
        read=read,
        max_depth=2,
        stack_low=top,
        stack_high=top + 0x200,
        allow_frame_pointer=False,
    )
    if lr_readable:
        assert [frame.pc for frame in result.frames] == [0x1234, 0x1330]
        assert result.frames[1].method == "cfi"
        assert result.frames[1].address_in_block == 0x132F
        assert result.stop_reason == "max-depth" and result.truncated
    else:
        assert [frame.pc for frame in result.frames] == [0x1234]
        assert result.stop_reason == "cfi-return-address-missing"
        assert not result.truncated
    assert not result.complete


@pytest.mark.parametrize(
    "offset,value",
    [(0, 1), (4, 0xFFFFFFBC), (4, 0xFFFFFFED), (8, 0x2000), (12, 1)],
)
def test_armv8m_extended_or_cross_security_headers_are_refused_before_frame_reads(
    offset, value
):
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top)
    memory.word(top + offset, value)
    reads = []

    def read(address, size):
        reads.append((address, size))
        return memory(address, size)

    assert decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        read,
        endian="little",
        stack_low=top,
        stack_high=top + 80,
    ) == (None, "unsupported-extension-context")
    assert all(address + size <= top + 16 for address, size in reads)


def test_armv8m_privileged_control_with_fp_active_still_decodes():
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top)
    memory.word(top + 12, 0xC)
    seed, reason = decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=top,
        stack_high=top + 80,
    )
    assert reason == "ok" and seed is not None
    assert seed.sp == top + 80


def test_armv8m_header_requires_readable_bounded_slots():
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top)

    def read(address, size):
        assert top + 4 <= address < top + 80
        return memory(address, size)

    assert decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        read,
        endian="little",
        stack_low=top + 4,
        stack_high=top + 80,
    ) == (None, "saved-context-unreadable")


@pytest.mark.parametrize("fill", [False, True])
def test_rv32_four_byte_slots_preserve_integer_registers_and_exit(fill):
    memory = _Memory()
    top = 0x5000
    for index in range(32):
        memory.word(top + index * 4, 0xDEADBEEF if fill else 0x100 + index)
    memory.word(top, 0x80001000)
    memory.word(top + 4, 0x80002000)
    seed, reason = decode_saved_context(
        RISCV32_INTEGER,
        top,
        memory,
        endian="little",
        entry=0x80001000,
        stack_low=top,
        stack_high=top + 0x200,
    )
    assert reason == "ok" and seed is not None
    assert seed.sp == top + 128 and seed.regs[2] == seed.sp
    assert seed.pc == 0x80001000 and seed.regs[1] == 0x80002000
    assert seed.source == ("unstarted" if fill else "saved")
    assert seed.regs[8] == (0xDEADBEEF if fill else 0x108)


def test_rv64_context_is_closed_loop_verified_and_sp_is_above_it():
    context = RISCV64_INTEGER
    assert context is not None and context.verified is True
    memory = _Memory()
    top = 0x5000
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register, size=8)
    memory.word(top, 0x80000123, size=8)
    memory.word(top + 32 * 8, top + 33 * 8, size=8)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        entry=0x80000122,
        stack_low=0x4000,
        stack_high=0x6000,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x80000123
    assert seed.sp == top + 32 * 8
    assert seed.regs[8] == 0x108


def test_rtthread_unstarted_requires_entry_and_fill():
    context = ARMV7M_INTEGER
    assert context is not None
    memory = _Memory()
    top = 0x2000
    _m3_context(memory, top, fill=True)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        entry=0x1000,
        stack_low=0x1000,
        stack_high=0x3000,
    )
    assert reason == "ok" and seed is not None
    assert seed.source == "unstarted" and seed.root_pc == 0x1000


@pytest.mark.parametrize("context,bias", [(ARMV7A_INTEGER, 0), (ARMV7A_LWP_INTEGER, 8)])
@pytest.mark.parametrize("fill", [False, True])
def test_armv7a_cpsr_context_preserves_kernel_registers_and_frame_span(
    context, bias, fill
):
    memory = _Memory()
    top = 0x2000
    if bias:
        memory.word(top, 0x333)
        memory.word(top + 4, 0x444)
    memory.word(top + bias, 0x13)
    for register in range(13):
        memory.word(top + bias + 4 + register * 4, 0xDEADBEEF if fill else register)
    memory.word(top + bias + 56, 0x1100)
    memory.word(top + bias + 60, 0x1000)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        entry=0x1000,
        stack_low=top,
        stack_high=top + 0x200,
    )
    assert reason == "ok" and seed is not None
    assert context.status_kind == "cpsr" and context.pc_offset == bias + 60
    assert seed.pc == 0x1000 and seed.sp == top + bias + 64
    assert seed.regs[13] == seed.sp and seed.regs[14] == 0x1100
    assert seed.source == ("unstarted" if fill else "saved")


def test_armv7a_user_mode_is_not_decoded_as_a_kernel_stack():
    memory = _Memory()
    top = 0x2000
    for offset in range(0, 72, 4):
        memory.word(top + offset, 0)
    memory.word(top + 8, 0x10)
    memory.word(top + 68, 0x1000)
    assert decode_saved_context(ARMV7A_LWP_INTEGER, top, memory, endian="little") == (
        None,
        "unsupported-privilege-context",
    )


def test_vexpress_a9_zero_registers_do_not_prove_unstarted() -> None:
    memory = _Memory()
    top = 0x2000
    for offset in range(0, 72, 4):
        memory.word(top + offset, 0)
    memory.word(top + 8, 0x13)
    memory.word(top + 12, 0x12345678)
    memory.word(top + 64, 0x1100)
    memory.word(top + 68, 0x1000)
    seed, reason = decode_saved_context(
        ARMV7A_LWP_INTEGER, top, memory, endian="little", entry=0x1000
    )
    assert reason == "ok" and seed is not None
    assert (seed.source, seed.pc, seed.sp) == ("saved", 0x1000, top + 72)
    assert seed.regs[0] == 0x12345678 and seed.regs[14] == 0x1100


def test_armv7m_saved_context_honors_alignment_and_refuses_handler_ipsr():
    memory = _Memory()
    top = 0x2000
    _m3_context(memory, top)
    memory.word(top + 60, 0x01000200)
    seed, reason = decode_saved_context(ARMV7M_INTEGER, top, memory, endian="little")
    assert reason == "ok" and seed.sp == top + 68 and seed.regs[13] == seed.sp
    memory.word(top + 60, 0x01000018)
    assert decode_saved_context(ARMV7M_INTEGER, top, memory, endian="little") == (
        None,
        "saved-frame-ipsr-invalid",
    )


def _armv8m_mainline_fpu_context(memory: _Memory, top: int) -> None:
    memory.word(top, 0)
    memory.word(top + 4, 0xFFFFFFED)
    memory.word(top + 8, 0)
    memory.word(top + 12, 0)
    for index in range(8):
        memory.word(top + 16 + index * 4, 0x40 + index)
    for index in range(16):
        memory.word(top + 48 + index * 4, 0xFFFFFFFF)
    memory.word(top + 112, 0x123)
    memory.word(top + 116, 0)
    memory.word(top + 120, 0)
    memory.word(top + 124, 0)
    memory.word(top + 128, 0)
    memory.word(top + 132, 0x1331)
    memory.word(top + 136, 0x1235)
    memory.word(top + 140, 0x01000000)


def _armv7em_fpu_context(memory: _Memory, top: int) -> None:
    memory.word(top, 1)
    for index in range(8):
        memory.word(top + 4 + index * 4, 0x40 + index)
    for index in range(16):
        memory.word(top + 36 + index * 4, 0x55000000 + index)
    memory.word(top + 100, 0x123)
    memory.word(top + 104, 0)
    memory.word(top + 108, 0)
    memory.word(top + 112, 0)
    memory.word(top + 116, 0)
    memory.word(top + 120, 0x1331)
    memory.word(top + 124, 0x1235)
    memory.word(top + 128, 0x01000000)


def test_armv7em_fpu_saved_context_decodes_extended_layout():
    memory = _Memory()
    top = 0x3000
    _armv7em_fpu_context(memory, top)
    seed, reason = decode_armv7em_saved_context(
        top,
        memory,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        entry=0x1234,
        stack_low=0x2000,
        stack_high=0x4000,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x1234
    assert seed.sp == top + 204
    assert seed.source == "saved"
    assert seed.regs[14] == 0x1331
    assert seed.regs[0] == 0x123


def test_armv7em_basic_flag_selects_the_68_byte_layout():
    memory = _Memory()
    top = 0x3000
    memory.word(top, 0)
    for index in range(8):
        memory.word(top + 4 + index * 4, 0x40 + index)
    memory.word(top + 36, 0x123)
    memory.word(top + 40, 0)
    memory.word(top + 44, 0)
    memory.word(top + 48, 0)
    memory.word(top + 52, 0)
    memory.word(top + 56, 0x1331)
    memory.word(top + 60, 0x1234)
    memory.word(top + 64, 0x01000000)
    seed, reason = decode_armv7em_saved_context(
        top,
        memory,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        entry=0x1234,
        stack_low=0x2000,
        stack_high=0x4000,
    )
    assert reason == "ok" and seed is not None
    assert seed.sp == top + 68
    assert seed.source == "saved"


def test_armv7em_foreign_flag_is_refused():
    memory = _Memory()
    top = 0x3000
    _armv7em_fpu_context(memory, top)
    memory.word(top, 2)
    assert decode_armv7em_saved_context(
        top,
        memory,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    ) == (None, "unsupported-extension-context")


def test_armv8m_mainline_fpu_saved_context_decodes_extended_layout():
    memory = _Memory()
    top = 0x3000
    _armv8m_mainline_fpu_context(memory, top)
    seed, reason = decode_armv8m_mainline_saved_context(
        top,
        memory,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        entry=0x1234,
        stack_low=0x2000,
        stack_high=0x4000,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x1234
    assert seed.sp == top + 216
    assert seed.source == "saved"
    assert seed.regs[14] == 0x1331
    assert seed.regs[0] == 0x123


def test_armv8m_mainline_secure_or_foreign_header_is_refused():
    memory = _Memory()
    top = 0x3000
    _armv8m_mainline_fpu_context(memory, top)
    memory.word(top + 4, 0xFFFFFFBC)
    assert decode_armv8m_mainline_saved_context(
        top,
        memory,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    ) == (None, "unsupported-extension-context")


@pytest.mark.parametrize(
    "psplim,expected_ok",
    [
        (0x2000, True),
        (0x3010, True),
        (0x3050, True),
        (0x2004, False),
        (0x1FF8, False),
        (0x3058, False),
    ],
)
def test_armv8m_integer_psplim_bounds_and_alignment(psplim, expected_ok):
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top)
    memory.word(top + 8, psplim)
    seed, reason = decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    )
    if expected_ok:
        assert reason == "ok" and seed is not None and seed.sp == top + 80
    else:
        assert seed is None and reason == "unsupported-extension-context"


@pytest.mark.parametrize(
    "psplim,expected_ok",
    [
        (0x2000, True),
        (0x30D8, True),
        (0x2004, False),
        (0x1FF8, False),
        (0x30E0, False),
    ],
)
def test_armv8m_fpu_psplim_bounds_and_alignment(psplim, expected_ok):
    memory = _Memory()
    top = 0x3000
    _armv8m_mainline_fpu_context(memory, top)
    memory.word(top + 8, psplim)
    seed, reason = decode_armv8m_mainline_saved_context(
        top,
        memory,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    )
    if expected_ok:
        assert reason == "ok" and seed is not None and seed.sp == top + 216
    else:
        assert seed is None and reason == "unsupported-extension-context"


def test_armv8m_nonzero_psplim_without_stack_low_refuses():
    memory = _Memory()
    top = 0x3000
    _armv8m_context(memory, top)
    memory.word(top + 8, 0x2000)
    assert decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        memory,
        endian="little",
    ) == (None, "unsupported-extension-context")


def test_unreadable_and_mismatched_extension_headers_fail_closed():
    empty = _Memory()
    top = 0x3000
    assert decode_armv7em_saved_context(
        top,
        empty,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
    ) == (None, "saved-context-unreadable")
    assert decode_armv8m_mainline_saved_context(
        top,
        empty,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
    ) == (None, "saved-context-unreadable")
    assert decode_saved_context(
        ARMV7EM_INTEGER,
        top,
        empty,
        endian="little",
    ) == (None, "saved-context-unreadable")

    mismatch = _Memory()
    _armv7em_fpu_context(mismatch, top)
    assert decode_saved_context(
        ARMV7EM_INTEGER,
        top,
        mismatch,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    ) == (None, "unsupported-extension-context")


def test_apply_hardfault_trampoline_edge_and_error_branches():
    from dataclasses import replace
    from types import SimpleNamespace
    from typing import cast

    from core.backtrace.unwind import SeedFrame, UnwindMetadata
    from core.backtrace.unwind_segments import (
        ExceptionTransitionContext,
        StackSegment,
    )
    from core.elf import ElfImage
    from rtthread.backtrace.unwind import apply_hardfault_trampoline
    from rtthread.stack_frame_profile import HardFaultTrampolineProfile

    meta = UnwindMetadata(
        elf=cast(ElfImage, SimpleNamespace(pointer_size=4, endian="little")),
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    seed = SeedFrame(
        0x5B09,
        0x20003FD0,
        {13: 0x20003FD0, 14: 0x5B09},
        source="current",
        process_sp=0x20001000,
        exception_number=3,
    )
    task_seg = StackSegment(
        ident="task:0x100",
        owner="worker",
        low=0x20000800,
        high=0x20001800,
        source="task-recorded",
        stack="process",
        kind="task",
    )
    exc_seg = StackSegment(
        ident="exception:3",
        owner="exception:3",
        low=0x20003000,
        high=0x20004000,
        source="linker",
        stack="main",
        kind="exception",
    )

    def sentinel_hook(_ctx: ExceptionTransitionContext):
        return "base-hook-sentinel"

    # When analyzer returns None, original metadata and base_hook are returned unchanged.
    m0, h0 = apply_hardfault_trampoline(
        seed, meta, "exception:3", sentinel_hook, analyzer=lambda _elf: None
    )
    assert m0 is meta and h0 is sentinel_hook

    profile = HardFaultTrampolineProfile(
        start=0x5ADC,
        end=0x5B40,
        msr_psp_after_pc=0x5B00,
        push_lr_after_pc=0x5B04,
        pop_lr_after_pc=0x5B10,
        software_bytes=36,
        r4_offset=4,
    )
    _, hook = apply_hardfault_trampoline(
        seed, meta, "exception:3", sentinel_hook, analyzer=lambda _elf: profile
    )

    sw_bytes = b"".join(
        w.to_bytes(4, "little") for w in [0xFFFFFFFD, *(0x40 + i for i in range(8))]
    )
    base_ctx = ExceptionTransitionContext(
        value=0xFFFFFFFD,
        registers={14: 0xFFFFFFFD},
        frame_sp=0x20003FE0,
        current_segment=exc_seg,
        segments={"task:0x100": task_seg, "exception:3": exc_seg},
        process_sp=0x20001000,
        read=lambda addr, size: sw_bytes if addr == 0x20001000 and size == 36 else None,
        stkalign=True,
        remaining_exception_bytes=256,
    )

    # Non-matching segment ident delegates to base_hook.
    assert hook(replace(base_ctx, current_segment=task_seg)) == "base-hook-sentinel"
    # Missing unique task process segment returns explicit reason.
    assert hook(replace(base_ctx, segments={"exception:3": exc_seg})) == (
        "exception-target-segment-missing"
    )
    # Unreadable or short software frame returns explicit reason.
    assert hook(replace(base_ctx, read=lambda _addr, _size: None)) == (
        "exception-frame-unreadable"
    )
    assert hook(replace(base_ctx, read=lambda _addr, _size: b"\x00" * 4)) == (
        "exception-frame-unreadable"
    )
    # Non-ExceptionTransitionResult from base_hook passes through unmodified.
    assert hook(base_ctx) == "base-hook-sentinel"


def test_context_profile_factories_match_exported_constants():
    from rtthread.backtrace import unwind as rt_unwind

    assert (
        rt_unwind._arm_integer("armv6-m", validation="live") == rt_unwind.ARMV6M_INTEGER
    )
    assert (
        rt_unwind._arm_integer("armv7-m", validation="live") == rt_unwind.ARMV7M_INTEGER
    )
    assert rt_unwind._arm_integer("armv6-m") != rt_unwind.ARMV6M_INTEGER
    assert rt_unwind._armv7em(validation="live") == rt_unwind.ARMV7EM_INTEGER
    assert rt_unwind._armv7em() != rt_unwind.ARMV7EM_INTEGER
    assert rt_unwind._armv7em_fpu(validation="live") == rt_unwind.ARMV7EM_FPU
    assert rt_unwind._armv7em_fpu() != rt_unwind.ARMV7EM_FPU
    assert (
        rt_unwind._armv8m_mainline(validation="live")
        == rt_unwind.ARMV8M_MAINLINE_INTEGER
    )
    assert rt_unwind._armv8m_mainline() != rt_unwind.ARMV8M_MAINLINE_INTEGER
    assert rt_unwind._armv8m_mainline_fpu() == rt_unwind.ARMV8M_MAINLINE_FPU
    assert (
        rt_unwind._armv8m_mainline_fpu(validation="synthetic")
        != rt_unwind.ARMV8M_MAINLINE_FPU
    )
    assert rt_unwind._armv7a(lwp=False) == rt_unwind.ARMV7A_INTEGER
    assert rt_unwind._armv7a(lwp=True) == rt_unwind.ARMV7A_LWP_INTEGER
    assert (
        rt_unwind._riscv("riscv32", 4, validation="live") == rt_unwind.RISCV32_INTEGER
    )
    assert (
        rt_unwind._riscv("riscv64", 8, validation="live") == rt_unwind.RISCV64_INTEGER
    )
    assert (
        rt_unwind._riscv_fpu("riscv32", 4, 4, validation="synthetic")
        == rt_unwind.RISCV32_FPU_S
    )
    assert (
        rt_unwind._riscv_fpu("riscv32", 4, 8, validation="synthetic")
        == rt_unwind.RISCV32_FPU_D
    )
    assert (
        rt_unwind._riscv_fpu("riscv64", 8, 4, validation="synthetic")
        == rt_unwind.RISCV64_FPU_S
    )
    assert (
        rt_unwind._riscv_fpu("riscv64", 8, 8, validation="live")
        == rt_unwind.RISCV64_FPU_D
    )


def test_apply_hardfault_trampoline_and_switch_return_exact_contracts():
    from dataclasses import replace
    from types import SimpleNamespace
    from typing import cast

    from core.backtrace.unwind import SeedFrame, UnwindMetadata
    from core.backtrace.unwind_cfi import CfaRule, RegisterRule
    from core.backtrace.unwind_segments import (
        ExceptionTransitionContext,
        ExceptionTransitionResult,
        StackSegment,
    )
    from core.elf import ElfImage
    from rtthread.backtrace.unwind import (
        apply_hardfault_trampoline,
        apply_switch_return_cfi,
    )
    from rtthread.stack_frame_profile import HardFaultTrampolineProfile

    elf = cast(ElfImage, SimpleNamespace(pointer_size=4, endian="little"))
    meta = UnwindMetadata(
        elf=elf,
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    profile = HardFaultTrampolineProfile(
        start=0x5ADC,
        end=0x5B40,
        msr_psp_after_pc=0x5B00,
        push_lr_after_pc=0x5B04,
        pop_lr_after_pc=0x5B10,
        software_bytes=36,
        r4_offset=4,
    )
    non_hf = SeedFrame(
        0x5B09, 0x20003FD0, {13: 0x20003FD0}, source="current", exception_number=11
    )
    assert (
        apply_hardfault_trampoline(
            non_hf, meta, "exception:3", lambda _c: None, analyzer=lambda _e: profile
        )[0]
        is meta
    )
    hf = SeedFrame(
        0x5B09,
        0x20003FD0,
        {13: 0x20003FD0, 14: 0x5B09},
        source="current",
        process_sp=0x20001000,
        exception_number=3,
    )
    assert (
        apply_hardfault_trampoline(
            hf, None, "exception:3", lambda _c: None, analyzer=lambda _e: profile
        )[0]
        is None
    )

    seen_elf = []
    task_seg = StackSegment(
        ident="task:0x100",
        owner="worker",
        low=0x20000800,
        high=0x20001800,
        source="task-recorded",
        stack="process",
        kind="task",
    )
    other_proc = StackSegment(
        ident="other:1",
        owner="other",
        low=0x20002000,
        high=0x20002800,
        source="linker",
        stack="process",
        kind="exception",
    )
    other_task = StackSegment(
        ident="other:2",
        owner="other",
        low=0x20002800,
        high=0x20003000,
        source="linker",
        stack="main",
        kind="task",
    )
    exc_seg = StackSegment(
        ident="exception:3",
        owner="exception:3",
        low=0x20003000,
        high=0x20004000,
        source="linker",
        stack="main",
        kind="exception",
    )
    delegated = []
    adjusted_seen = []

    def base_hook(ctx: ExceptionTransitionContext):
        delegated.append(ctx)
        return ExceptionTransitionResult(
            segment=task_seg,
            pc=0x1234,
            sp=(ctx.process_sp or 0) + 32,
            registers=ctx.registers,
            method="exception",
            source="armv7m-exception-frame",
            value=ctx.value,
            bytes_read=32,
        )

    updated_meta, hook = apply_hardfault_trampoline(
        hf,
        meta,
        "exception:3",
        base_hook,
        analyzer=lambda e: (seen_elf.append(e), profile)[1],
    )
    assert seen_elf == [elf]
    assert updated_meta is not None
    table = updated_meta.cfi_tables[0]
    assert table.address_size == 4 and table.endian == "little"
    r0 = table.row_for(0x5ADC)
    r1 = table.row_for(0x5B04)
    r2 = table.row_for(0x5B10)
    assert r0 is not None and r0.cfa == CfaRule(13, 0) and r0.return_register == 14
    assert r1 is not None and r1.cfa == CfaRule(13, 4) and r1.return_register == 14
    assert r1.registers[14] == RegisterRule("offset", -4)
    assert r2 is not None and r2.cfa == CfaRule(13, 0) and r2.return_register == 14

    sw_bytes = b"".join(
        w.to_bytes(4, "little") for w in [0xFFFFFFFD, *(0x40 + i for i in range(8))]
    )
    base_ctx = ExceptionTransitionContext(
        value=0xFFFFFFFD,
        registers={14: 0xFFFFFFFD},
        frame_sp=0x20003FE0,
        current_segment=exc_seg,
        segments={
            "task:0x100": task_seg,
            "other:1": other_proc,
            "other:2": other_task,
            "exception:3": exc_seg,
        },
        process_sp=0x20001000,
        read=lambda addr, size: sw_bytes if addr == 0x20001000 and size == 36 else None,
        stkalign=True,
        remaining_exception_bytes=36,
    )

    def capturing_hook(ctx: ExceptionTransitionContext):
        adjusted_seen.append(ctx)
        return base_hook(ctx)

    # Exact budget == software_bytes succeeds and decrements remaining_exception_bytes to 0.
    _, cap_hook = apply_hardfault_trampoline(
        replace(hf, pc=profile.msr_psp_after_pc | 1),
        meta,
        "exception:3",
        capturing_hook,
        analyzer=lambda _e: profile,
    )
    res = cap_hook(base_ctx)
    assert isinstance(res, ExceptionTransitionResult)
    assert adjusted_seen[-1].remaining_exception_bytes == 0
    assert sorted(adjusted_seen[-1].registers) == [4, 5, 6, 7, 8, 9, 10, 11, 14]

    # Budget one byte short refuses; process_sp near segment end refuses.
    assert task_seg.high is not None
    assert cap_hook(replace(base_ctx, remaining_exception_bytes=35)) == (
        "exception-read-budget-exceeded"
    )
    assert cap_hook(replace(base_ctx, process_sp=task_seg.high - 4)) == (
        "exception-frame-outside-bounds"
    )

    # process_sp=None or pc at trampoline.start delegates exact context to base_hook.
    _, start_hook = apply_hardfault_trampoline(
        replace(hf, pc=profile.start | 1),
        meta,
        "exception:3",
        base_hook,
        analyzer=lambda _e: profile,
    )
    none_sp_ctx = replace(base_ctx, process_sp=None)
    hook(none_sp_ctx)
    assert delegated[-1] is none_sp_ctx
    start_hook(base_ctx)
    assert delegated[-1] is base_ctx

    # Odd-halfword start checks bit-0 clearing (& ~1) rather than & ~2.
    odd_hw_profile = replace(profile, start=0x5ADE)
    _, odd_hw_hook = apply_hardfault_trampoline(
        replace(hf, pc=0x5ADF),
        meta,
        "exception:3",
        base_hook,
        analyzer=lambda _e: odd_hw_profile,
    )
    odd_hw_hook(base_ctx)
    assert delegated[-1] is base_ctx

    # apply_switch_return_cfi covers exact Thumb PC clearing, end boundary, and metadata.
    sw_dec = SimpleNamespace(
        stage="switch-return",
        owner="old",
        seed=SimpleNamespace(pc=0x2001),
    )
    sw_meta = apply_switch_return_cfi(meta, sw_dec)
    assert sw_meta is not None and len(sw_meta.cfi_tables) == 1
    sw_tbl = sw_meta.cfi_tables[0]
    assert sw_tbl.address_size == 4 and sw_tbl.endian == "little"
    sw_row = sw_tbl.row_for(0x2000)
    assert (
        sw_row is not None
        and sw_row.cfa == CfaRule(13, 0)
        and sw_row.return_register == 14
    )
    assert sw_tbl.row_for(0x2002) is None


def test_decode_saved_context_bounds_system_mode_and_unstarted_registers():
    # Bounds passed into decode_armv7em_saved_context and decode_armv8m_mainline_saved_context.
    mem = _Memory()
    top = 0x3000
    _armv7em_fpu_context(mem, top)
    assert decode_armv7em_saved_context(
        top,
        mem,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        stack_low=top + 4,
        stack_high=0x4000,
    ) == (None, "saved-context-unreadable")
    assert decode_armv7em_saved_context(
        top,
        mem,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=top + 132,
    ) == (None, "saved-stack-overflow")
    # Unstarted detection propagates entry through decode_armv7em_saved_context.
    for index in range(8):
        mem.word(top + 4 + index * 4, 0xDEADBEEF)
    s7, r7 = decode_armv7em_saved_context(
        top,
        mem,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        entry=0x1235,
        stack_low=0x2000,
        stack_high=0x4000,
    )
    assert r7 == "ok" and s7 is not None and s7.source == "unstarted"

    # Armv8-M Mainline checks header[0] != 0 and header[3] & 1 independently and forwards bounds.
    v8 = _Memory()
    _armv8m_mainline_fpu_context(v8, top)
    v8.word(top, 1)
    assert decode_armv8m_mainline_saved_context(
        top,
        v8,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    ) == (None, "unsupported-extension-context")
    v8.word(top, 0)
    v8.word(top + 12, 1)
    assert decode_armv8m_mainline_saved_context(
        top,
        v8,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=0x4000,
    ) == (None, "unsupported-extension-context")
    v8.word(top + 12, 0)
    assert decode_armv8m_mainline_saved_context(
        top,
        v8,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=top + 4,
        stack_high=0x4000,
    ) == (None, "saved-context-unreadable")
    assert decode_armv8m_mainline_saved_context(
        top,
        v8,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=top + 144,
    ) == (None, "saved-stack-overflow")
    for index in range(8):
        v8.word(top + 16 + index * 4, 0xDEADBEEF)
    s8, r8 = decode_armv8m_mainline_saved_context(
        top,
        v8,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        entry=0x1235,
        stack_low=0x2000,
        stack_high=0x4000,
    )
    assert r8 == "ok" and s8 is not None and s8.source == "unstarted"

    # decode_saved_context: CPSR System mode (0x1F) is valid; saved Thumb entry clears bit 0 for root_pc.
    a9 = _Memory()
    a9.word(top, 0x1F)
    for reg in range(13):
        a9.word(top + 4 + reg * 4, reg)
    a9.word(top + 56, 0x1100)
    a9.word(top + 60, 0x1000)
    sa9, ra9 = decode_saved_context(
        ARMV7A_INTEGER,
        top,
        a9,
        endian="little",
        entry=0x1000,
        stack_low=top,
        stack_high=top + 0x200,
    )
    assert (
        ra9 == "ok"
        and sa9 is not None
        and sa9.source == "saved"
        and sa9.root_pc == 0x1000
    )

    # ARM unstarted checks r4..r11 (clearing r4 drops back to "saved").
    m3 = _Memory()
    _m3_context(m3, top, fill=True)
    m3.word(top, 0)
    sm3, rm3 = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        m3,
        endian="little",
        entry=0x1001,
        stack_low=0x1000,
        stack_high=0x4000,
    )
    assert (
        rm3 == "ok"
        and sm3 is not None
        and sm3.source == "saved"
        and sm3.root_pc == 0x1000
    )

    # RISC-V unstarted checks every callee-saved register in (5..9, 18..27), ignoring r28.
    def _rv32_fill_mem(break_reg: int | None = None) -> _Memory:
        rmem = _Memory()
        rmem.word(top, 0x80000120)
        for reg in range(1, 32):
            if reg in (2, 3):
                continue
            val = 0x11111111 if reg == break_reg else 0xDEADBEEF
            rmem.word(top + reg * 4, val)
        return rmem

    srv_ok, rrv_ok = decode_saved_context(
        RISCV32_INTEGER,
        top,
        _rv32_fill_mem(break_reg=28),
        endian="little",
        entry=0x80000121,
        stack_low=top,
        stack_high=top + 0x200,
    )
    assert rrv_ok == "ok" and srv_ok is not None and srv_ok.source == "unstarted"

    # RISC-V bit-1 differences and unstarted root_pc preserve exact code_pc.
    rmem_b1 = _rv32_fill_mem(break_reg=28)
    rmem_b1.word(top, 0x80000123)
    srv_b1, rrv_b1 = decode_saved_context(
        RISCV32_INTEGER,
        top,
        rmem_b1,
        endian="little",
        entry=0x80000122,
        stack_low=top,
        stack_high=top + 0x200,
    )
    assert rrv_b1 == "ok" and srv_b1 is not None and srv_b1.source == "unstarted"
    assert srv_b1.root_pc == 0x80000123

    # Direct stack_low/stack_high checks on decode_saved_context and wrappers.
    assert decode_armv7em_saved_context(
        top,
        mem,
        basic=ARMV7EM_INTEGER,
        fpu=ARMV7EM_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=top + 2,
    ) == (None, "saved-context-unreadable")
    assert decode_armv8m_mainline_saved_context(
        top,
        v8,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x2000,
        stack_high=top + 12,
    ) == (None, "saved-context-unreadable")
    assert decode_saved_context(
        ARMV7EM_FPU,
        top,
        mem,
        endian="little",
        stack_low=top + 4,
        stack_high=0x4000,
    ) == (None, "saved-context-unreadable")
    assert decode_saved_context(
        ARMV7EM_FPU,
        top,
        mem,
        endian="little",
        stack_low=0x2000,
        stack_high=top + 2,
    ) == (None, "saved-context-unreadable")
    assert decode_saved_context(
        ARMV8M_MAINLINE_FPU,
        top,
        v8,
        endian="little",
        stack_low=0x2000,
        stack_high=top + 12,
    ) == (None, "saved-context-unreadable")
    assert decode_saved_context(
        ARMV7M_INTEGER,
        top,
        m3,
        endian="little",
        stack_low=top + 4,
        stack_high=0x4000,
    ) == (None, "saved-context-unreadable")
    m3.word(top + 56, 0x1002)
    for index in range(8):
        m3.word(top + index * 4, 0xDEADBEEF)
    sm3_b1, rm3_b1 = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        m3,
        endian="little",
        entry=0x1003,
        stack_low=0x1000,
        stack_high=0x4000,
    )
    assert rm3_b1 == "ok" and sm3_b1 is not None and sm3_b1.source == "unstarted"
    assert sm3_b1.root_pc == 0x1002
    for reg in (5, 6, 7, 8, 9, 18, 27):
        srv_bad, rrv_bad = decode_saved_context(
            RISCV32_INTEGER,
            top,
            _rv32_fill_mem(break_reg=reg),
            endian="little",
            entry=0x80000121,
            stack_low=top,
            stack_high=top + 0x200,
        )
        assert rrv_bad == "ok" and srv_bad is not None and srv_bad.source == "saved"


@pytest.mark.parametrize(
    ("context", "profile_id", "pointer_size", "sp_offset", "validation"),
    [
        (RISCV32_FPU_S, "rtthread/riscv32/fpu-s", 4, 256, "synthetic"),
        (RISCV32_FPU_D, "rtthread/riscv32/fpu-d", 4, 384, "synthetic"),
        (RISCV64_FPU_S, "rtthread/riscv64/fpu-s", 8, 384, "synthetic"),
        (RISCV64_FPU_D, "rtthread/riscv64/fpu-d", 8, 512, "live"),
    ],
)
def test_riscv_fpu_profiles_cover_two_segment_layout_and_unstarted_root(
    context, profile_id, pointer_size, sp_offset, validation
):
    assert context.profile_id == profile_id
    assert context.pointer_size == pointer_size
    assert context.pc_offset == 0
    assert context.lr_offset == pointer_size
    assert context.status_offset is None
    assert context.sp_offset == sp_offset
    assert context.context_span == (0, sp_offset)
    assert context.fpu is True
    assert context.validation == validation
    assert context.verified is (validation == "live")
    assert dict(context.registers) == {
        1: pointer_size,
        4: 4 * pointer_size,
        **{register: register * pointer_size for register in range(5, 32)},
    }

    top = 0x5000
    memory = _Memory()
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register, size=pointer_size)
    memory.word(top, 0x80001000, size=pointer_size)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        entry=0x80002000,
        stack_low=top,
        stack_high=top + sp_offset,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x80001000
    assert seed.sp == top + sp_offset
    assert seed.regs[2] == top + sp_offset
    assert seed.source == "saved"
    assert seed.root_pc == 0x80002000

    fill_memory = _Memory()
    for register, offset in context.registers:
        value = (
            context.fill_word
            if register in (5, 6, 7, 8, 9, *range(18, 28))
            else 0x100 + register
        )
        fill_memory.word(top + offset, value, size=pointer_size)
    fill_memory.word(top, 0x80002000, size=pointer_size)
    unstarted, reason = decode_saved_context(
        context,
        top,
        fill_memory,
        endian="little",
        entry=0x80002000,
        stack_low=top,
        stack_high=top + sp_offset,
    )
    assert reason == "ok" and unstarted is not None
    assert unstarted.source == "unstarted"
    assert unstarted.root_pc == 0x80002000
