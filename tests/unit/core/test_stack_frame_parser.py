"""Bounded RISC-V saved-frame code evidence tests."""

from __future__ import annotations

import pytest

from core.elf import CodeSymbol, ElfImage
from core.insn_riscv import (
    EvidenceError,
    RiscvCodeParser,
    riscv_all_store_offsets,
    riscv_code_decoder,
    riscv_frame_accesses,
    riscv_next_pc,
    riscv_slot_map,
    riscv_stack_frame_size,
    riscv_target_loads,
)
from tests.unit.core.test_unwind import _elf


def _i(op: int, rd: int, fn: int, rs: int, imm: int) -> int:
    return (imm & 0xFFF) << 20 | rs << 15 | fn << 12 | rd << 7 | op


def _s(op: int, rs: int, rt: int, imm: int, fn: int) -> int:
    return (
        ((imm >> 5) & 0x7F) << 25
        | rt << 20
        | rs << 15
        | fn << 12
        | (imm & 31) << 7
        | op
    )


def _image(text: bytes) -> ElfImage:
    blob = _elf(
        is_64=True,
        endian="little",
        machine=243,
        sections=[(".text", 0x1000, text, 1, 4)],
    )
    parsed = ElfImage.from_bytes(blob)
    assert parsed is not None
    return ElfImage(
        parsed.pointer_size,
        parsed.endian,
        parsed.machine,
        parsed.sections,
        parsed.symbols,
        parsed.flags,
        (("entry", 0x1000),),
    )


@pytest.mark.parametrize(
    "word,expected",
    [
        (_i(0x13, 5, 0, 6, -8), ("addi", 5, 6, -8)),
        (_i(0x03, 5, 3, 6, 24), ("ld", 5, 6, 24)),
        (_s(0x23, 2, 5, 40, 3), ("sd", 5, 2, 40)),
        (_i(0x73, 5, 2, 0, 0x300), ("csrr", 5, 0x300)),
        (0x30200073, ("mret",)),
    ],
)
def test_normalizes_supported_integer_instructions(word, expected):
    assert riscv_code_decoder(word, 4, 0x1000, 64) == expected


def test_compressed_stack_load_store_and_branch_targets():
    c_ldsp = 0x6002 | (5 << 7) | (3 << 5)
    assert riscv_code_decoder(c_ldsp, 2, 0x1000, 64) == ("ld", 5, 2, 24)
    c_sdsp = 0xE002 | (5 << 2) | (3 << 10)
    assert riscv_code_decoder(c_sdsp, 2, 0x1000, 64) == ("sd", 5, 2, 24)
    assert riscv_code_decoder(0x8082, 2, 0x1000, 64) == ("ret",)


def test_unknown_or_non_integer_extensions_are_rejected():
    with pytest.raises(EvidenceError, match="unsupported"):
        riscv_code_decoder(_i(0x07, 5, 3, 2, 0), 4, 0x1000, 64)
    with pytest.raises(EvidenceError, match="compressed"):
        riscv_code_decoder(0x2002, 2, 0x1000, 32)


def test_decode_rejects_unsupported_float_loads_and_malformed_encodings():
    with pytest.raises(EvidenceError, match="unsupported"):
        riscv_code_decoder(_i(0x07, 5, 3, 2, 0), 4, 0x1000, 64)
    with pytest.raises(EvidenceError, match="unsupported"):
        riscv_code_decoder(0xFFFFFFFF, 4, 0x1000, 64)


def test_elf_code_matching_requires_unique_anchors_and_bounded_executable_reads():
    elf = _image(_i(0x13, 5, 0, 0, 1).to_bytes(4, "little"))
    code = RiscvCodeParser(elf, "entry")
    code.expect("addi", 5, 0, 1)
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        code.take()
    ambiguous = ElfImage(
        elf.pointer_size,
        elf.endian,
        elf.machine,
        elf.sections,
        elf.symbols,
        elf.flags,
        (("entry", 0x1000), ("entry", 0x1002)),
    )
    with pytest.raises(EvidenceError, match="anchor"):
        RiscvCodeParser(ambiguous, "entry")


def test_instruction_matcher_stops_at_the_next_elf_symbol_anchor():
    first = _i(0x13, 5, 0, 0, 1).to_bytes(4, "little")
    second = _i(0x13, 6, 0, 0, 2).to_bytes(4, "little")
    image = _image(first + second)
    bounded = ElfImage(
        image.pointer_size,
        image.endian,
        image.machine,
        image.sections,
        image.symbols,
        image.flags,
        (("entry", 0x1000), ("next", 0x1004)),
    )
    code = RiscvCodeParser(bounded, "entry")
    assert code.end == 0x1004
    code.expect("addi", 5, 0, 1)
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        code.take()


@pytest.mark.parametrize(
    "word,expected",
    [
        (_i(0x03, 5, 2, 6, 24), ("lw", 5, 6, 24)),
        (_i(0x03, 5, 3, 6, 24), ("ld", 5, 6, 24)),
        (_s(0x23, 2, 5, 40, 2), ("sw", 5, 2, 40)),
        (_s(0x23, 2, 5, 40, 3), ("sd", 5, 2, 40)),
        (_i(0x13, 5, 7, 6, -1), ("andi", 5, 6, -1)),
        (_i(0x13, 5, 4, 6, 7), ("xori", 5, 6, 7)),
        (_i(0x13, 5, 1, 6, 3), ("slli", 5, 6, 3)),
        (_i(0x13, 5, 5, 6, 3), ("srli", 5, 6, 3)),
        (_i(0x1B, 5, 0, 6, 7), ("addiw", 5, 6, 7)),
        (_i(0x33, 5, 0, 6, 7), ("add", 5, 6, 7)),
        (_i(0x33, 5, 4, 6, 7), ("xor", 5, 6, 7)),
        (_i(0x33, 5, 6, 6, 7), ("or", 5, 6, 7)),
        (_i(0x33, 5, 7, 6, 7), ("and", 5, 6, 7)),
        (_i(0x17, 5, 0, 0, 0x10), ("auipc", 5, 0x1000000)),
        (_i(0x37, 5, 0, 0, 0x10), ("lui", 5, 0x1000000)),
        (_i(0x73, 5, 2, 0, 0x300), ("csrr", 5, 0x300)),
        (_i(0x73, 0, 1, 5, 0x300), ("csrw", 0x300, 5)),
        (_i(0x73, 0, 2, 5, 0x300), ("csrs", 0x300, 5)),
        (_i(0x67, 5, 0, 6, 8), ("jalr", 5, 6, 8)),
    ],
)
def test_normalizes_integer_arithmetic_loads_and_csrs(word, expected):
    assert riscv_code_decoder(word, 4, 0x1000, 64) == expected


@pytest.mark.parametrize(
    "word,expected",
    [
        (0x00000063, ("beq", 0, 0, 0x1000)),
        (0x00001063, ("bne", 0, 0, 0x1000)),
        (0x00004063, ("blt", 0, 0, 0x1000)),
        (0x00005063, ("bge", 0, 0, 0x1000)),
        (0x00006063, ("bltu", 0, 0, 0x1000)),
        (0x00007063, ("bgeu", 0, 0, 0x1000)),
        (_i(0x6F, 1, 0, 0, 0), ("jal", 1, 0x1000)),
        (_i(0x67, 1, 0, 0, 0), ("jalr", 1, 0, 0)),
    ],
)
def test_normalizes_branches_jumps_and_returns(word, expected):
    assert riscv_code_decoder(word, 4, 0x1000, 64) == expected


@pytest.mark.parametrize(
    "word,expected",
    [
        (0x0001, ("nop",)),
        (0x050D, ("addi", 10, 10, 3)),
        (0x4515, ("addi", 10, 0, 5)),
        (0x2505, ("addiw", 10, 10, 1)),
        (0x6141, ("addi", 2, 2, 16)),
        (0x8105, ("srli", 10, 10, 1)),
        (0x8505, ("srai", 10, 10, 1)),
        (0x8905, ("andi", 10, 10, 1)),
        (0x8D0D, ("sub", 10, 10, 11)),
        (0x8D2D, ("xor", 10, 10, 11)),
        (0x8D4D, ("or", 10, 10, 11)),
        (0x8D6D, ("and", 10, 10, 11)),
        (0x8082, ("ret",)),
        (0x8282, ("jalr", 0, 5, 0)),
        (0x9282, ("jalr", 1, 5, 0)),
        (0x8532, ("add", 10, 0, 12)),
        (0x9532, ("add", 10, 10, 12)),
        (0x0506, ("slli", 10, 10, 1)),
        (0x62A1, ("lui", 5, 0x8000)),
        (0x4108, ("lw", 10, 10, 0)),
        (0x6108, ("ld", 10, 10, 0)),
        (0xC02A, ("sw", 10, 2, 0)),
        (0xE02A, ("sd", 10, 2, 0)),
        (0x4502, ("lw", 10, 2, 0)),
        (0x6502, ("ld", 10, 2, 0)),
        (0xC02E, ("sw", 11, 2, 0)),
        (0xE02E, ("sd", 11, 2, 0)),
    ],
)
def test_normalizes_compressed_integer_instructions(word, expected):
    assert riscv_code_decoder(word, 2, 0x1000, 64) == expected


def test_compressed_wide_loads_are_rejected_on_rv32():
    with pytest.raises(EvidenceError, match="compressed"):
        riscv_code_decoder(0x6108, 2, 0x1000, 32)
    with pytest.raises(EvidenceError, match="compressed"):
        riscv_code_decoder(0xE02A, 2, 0x1000, 32)


def test_compressed_jal_decodes_on_rv32_without_breaking_rv64_addiw():
    assert riscv_code_decoder(0x2021, 2, 0x1000, 32) == ("jal", 1, 0x1008)
    assert riscv_code_decoder(0x352D, 2, 0x800028CC, 32) == ("jal", 1, 0x800026F6)
    assert riscv_code_decoder(0x2505, 2, 0x1000, 64) == ("addiw", 10, 10, 1)


def test_unsupported_instruction_size_is_rejected():
    with pytest.raises(EvidenceError, match="size"):
        riscv_code_decoder(0, 3, 0x1000, 64)


def test_code_decodes_bounded_instructions_and_stops_at_a_terminal_opcode():
    text = (
        _i(0x13, 5, 0, 0, 1).to_bytes(4, "little")
        + b"\x67\x80\x00\x00"
        + _i(0x13, 6, 0, 0, 2).to_bytes(4, "little")
    )
    code = RiscvCodeParser(_image(text), "entry")
    decoded = code.instructions(terminal=("ret",))
    assert list(decoded.values()) == [("addi", 5, 0, 1), ("ret",)]
    assert code.load == "ld" and code.store == "sd"


def test_code_rejects_odd_anchors_and_invalid_ranges():
    text = b"\x13\x05\x00\x00" * 2
    image = _image(text)
    odd = ElfImage(
        image.pointer_size,
        image.endian,
        image.machine,
        image.sections,
        image.symbols,
        image.flags,
        (("entry", 0x1001),),
    )
    with pytest.raises(EvidenceError, match="anchor"):
        RiscvCodeParser(odd, "entry")
    outside = ElfImage(
        image.pointer_size,
        image.endian,
        image.machine,
        image.sections,
        (CodeSymbol("entry", 0x1000, 0x100),),
        image.flags,
        (("entry", 0x1000),),
    )
    with pytest.raises(EvidenceError, match="range"):
        RiscvCodeParser(outside, "entry")


def test_code_load_symbol_resolves_an_adjacent_pc_relative_pair():
    upper = _i(0x17, 10, 0, 0, 0)
    lower = _i(0x03, 10, 3, 10, 8)
    text = upper.to_bytes(4, "little") + lower.to_bytes(4, "little") + b"\x00" * 8
    image = _image(text)
    anchored = ElfImage(
        image.pointer_size,
        image.endian,
        image.machine,
        image.sections,
        image.symbols,
        image.flags,
        (("entry", 0x1000), ("value", 0x1008)),
    )
    code = RiscvCodeParser(anchored, "entry")
    code.load_symbol(10, "value")
    assert code.next_address(0x1000) == 0x1004


def test_helper_maps_project_frame_accesses_and_loads():
    code = {
        0x1000: ("addi", 2, 2, -32),
        0x1004: ("sd", 1, 2, 8),
        0x1008: ("ld", 5, 2, 16),
        0x100C: ("auipc", 10, 0xFF4),
        0x1010: ("ld", 10, 10, 8),
    }
    assert riscv_next_pc(code, 0x1000) == 0x1004
    assert riscv_next_pc(code, 0x1010) is None
    stores = riscv_frame_accesses(code, "store", 2)
    assert stores == {8: {1}}
    assert riscv_all_store_offsets(code, 2) == {8}
    assert riscv_slot_map(stores) == {1: {8}}
    assert riscv_slot_map({}) == {}
    assert riscv_frame_accesses(code, "load", 2) == {16: {5}}
    assert riscv_stack_frame_size(code) == 32
    assert (
        riscv_stack_frame_size(
            {0x1000: ("addi", 2, 2, -8), 0x1004: ("addi", 2, 2, -16)}
        )
        is None
    )
    image = _image(b"\x00" * 32)
    anchored = ElfImage(
        image.pointer_size,
        image.endian,
        image.machine,
        image.sections,
        image.symbols,
        image.flags,
        (("target", 0x2008),),
    )
    assert riscv_target_loads(anchored, code) == {10: "target"}


def test_read_slot_and_read_block_enforce_bounds_and_width():
    from core.backtrace.unwind_types import MAX_FRAME_READ
    from core.elf import ARM_CONVENTION, RISCV_CONVENTION, Cpu
    from core.stack_frame_parser import (
        SavedStackContext,
        StackContextSelection,
        read_block,
        read_slot,
    )

    data = bytes(range(1, 33))

    def read(address: int, size: int) -> bytes | None:
        if address < 0x2000 or address + size > 0x2020:
            return None
        off = address - 0x2000
        return data[off : off + size]

    assert read_slot(read, 0x2000, 0, "little") is None
    assert read_slot(read, 0x2000, 9, "little") is None
    assert read_slot(read, 0, 4, "little") is None
    assert read_slot(read, 0x2000, 4, "little", stack_low=0x2004) is None
    assert read_slot(read, 0x201E, 4, "little", stack_high=0x2020) is None
    assert (
        read_slot(read, 0x2000, 4, "little", stack_low=0x2000, stack_high=0x2004)
        == 0x04030201
    )
    assert read_slot(read, 0x2000, 8, "big") == 0x0102030405060708
    assert read_slot(lambda _a, _s: b"\x01\x02", 0x2000, 4, "little") is None

    assert read_block(read, 0x2000, 0) is None
    assert read_block(read, 0x2000, MAX_FRAME_READ + 1) is None
    assert read_block(read, 0, 4) is None
    assert read_block(read, 0x2000, 4, stack_low=0x2004) is None
    assert read_block(read, 0x201D, 4, stack_high=0x2020) is None
    assert read_block(lambda _a, _s: None, 0x2000, 4) is None
    assert read_block(lambda _a, _s: b"\x01\x02", 0x2000, 4) is None
    assert (
        read_block(read, 0x2000, 4, stack_low=0x2000, stack_high=0x2004)
        == b"\x01\x02\x03\x04"
    )

    unknown_sel = StackContextSelection(None, "unknown", None, "unsupported-cpu")
    assert unknown_sel.convention is None
    arm_cpu = Cpu("armv7-m", "arm", "ok", "aapcs32")
    arm_sel = StackContextSelection.from_cpu(arm_cpu, None, "ok", ("attr",))
    assert arm_sel.convention == ARM_CONVENTION
    assert arm_sel.abi == "aapcs32" and arm_sel.evidence == ("attr",)

    riscv_ctx = SavedStackContext(
        profile_id="test/rv32",
        pointer_size=4,
        registers=((5, 0),),
        pc_offset=4,
        lr_offset=8,
        status_offset=None,
        sp_offset=12,
        context_span=(0, 12),
    )
    assert riscv_ctx.convention == RISCV_CONVENTION


def test_decode_profile_slots_bounds_tcb_riscv_and_psplim():
    from core.stack_frame_parser import (
        SavedStackContext,
        armv8m_psplim_valid,
        decode_profile_slots,
    )

    arm_ctx = SavedStackContext(
        profile_id="test/arm",
        pointer_size=4,
        registers=((4, 0),),
        pc_offset=4,
        lr_offset=8,
        status_offset=12,
        sp_offset=16,
        context_span=(0, 16),
    )
    tcb_ctx = SavedStackContext(
        profile_id="test/tcb",
        pointer_size=4,
        registers=((4, 0),),
        pc_offset=4,
        lr_offset=8,
        status_offset=12,
        sp_offset=16,
        sp_slot_offset=16,
        sp_slot_bias=4,
        context_in_tcb=True,
        context_span=(0, 20),
    )
    rv_ctx = SavedStackContext(
        profile_id="test/rv",
        pointer_size=4,
        registers=((5, 0),),
        pc_offset=4,
        lr_offset=8,
        status_offset=None,
        sp_offset=12,
        context_span=(0, 12),
    )

    def make_reader(mem: dict[int, int]):
        def read(address: int, size: int) -> bytes | None:
            word = mem.get(address)
            if word is None:
                return None
            return word.to_bytes(size, "little")

        return read

    assert decode_profile_slots(arm_ctx, 0, make_reader({}), endian="little") == (
        None,
        "no-saved-context",
    )
    assert decode_profile_slots(tcb_ctx, 0x3000, make_reader({}), endian="little") == (
        None,
        "context-bounds-unavailable",
    )
    assert decode_profile_slots(
        tcb_ctx, 0x3000, make_reader({}), endian="little", context_low=0x3000
    ) == (None, "context-bounds-unavailable")

    assert decode_profile_slots(
        arm_ctx, 0x2000, make_reader({0x2004: 0x1001}), endian="little"
    ) == (None, "saved-context-unreadable")

    assert decode_profile_slots(
        tcb_ctx,
        0x3000,
        make_reader({0x3000: 0x44, 0x3004: 0x1001}),
        endian="little",
        context_low=0x3000,
        context_high=0x3014,
    ) == (None, "saved-context-unreadable")

    tcb_ok, reason = decode_profile_slots(
        tcb_ctx,
        0x3000,
        make_reader(
            {
                0x3000: 0x44,
                0x3004: 0x1001,
                0x3008: 0x1201,
                0x300C: 0x01000000,
                0x3010: 0x2020,
            }
        ),
        endian="little",
        stack_low=0x2000,
        stack_high=0x2100,
        context_low=0x3000,
        context_high=0x3014,
    )
    assert reason == "ok" and tcb_ok is not None
    assert tcb_ok.sp == 0x2024 and tcb_ok.registers[13] == 0x2024

    assert decode_profile_slots(
        arm_ctx,
        0x2000,
        make_reader({0x2000: 1, 0x2004: 0x1001}),
        endian="little",
        stack_low=0x2020,
        context_low=0x2000,
        context_high=0x2010,
    ) == (None, "saved-stack-underflow")

    assert decode_profile_slots(
        arm_ctx,
        0x2000,
        make_reader({0x2000: 1, 0x2004: 0x1001}),
        endian="little",
        stack_high=0x200C,
        context_low=0x2000,
        context_high=0x2010,
    ) == (None, "saved-stack-overflow")

    assert decode_profile_slots(
        arm_ctx,
        0x2000,
        make_reader({0x2000: 1, 0x2004: 0x1001, 0x2008: 0x1201}),
        endian="little",
    ) == (None, "saved-context-unreadable")

    assert decode_profile_slots(
        arm_ctx,
        0x2000,
        make_reader({0x2000: 1, 0x2004: 0x1001, 0x2008: 0x1201, 0x200C: 0x01000200}),
        endian="little",
        stack_high=0x2010,
    ) == (None, "saved-stack-overflow")

    unchecked, reason = decode_profile_slots(
        arm_ctx,
        0x2000,
        make_reader({0x2000: 1, 0x2004: 0x1001, 0x200C: 0x01000213}),
        endian="little",
        check_ipsr_and_align=False,
    )
    assert reason == "ok" and unchecked is not None
    assert unchecked.lr is None and 14 not in unchecked.registers
    assert unchecked.sp == 0x2010 and unchecked.status == 0x01000213

    assert decode_profile_slots(
        arm_ctx,
        0x2000,
        make_reader({0x2000: 1, 0x2004: 1, 0x2008: 0x1201, 0x200C: 0x01000000}),
        endian="little",
    ) == (None, "saved-context-unreadable")

    rv_decoded, rv_reason = decode_profile_slots(
        rv_ctx,
        0x2000,
        make_reader({0x2000: 0xAA, 0x2004: 0x1000, 0x2008: 0x1200}),
        endian="little",
    )
    assert rv_reason == "ok" and rv_decoded is not None
    assert rv_decoded.status is None and rv_decoded.code_pc == 0x1000
    assert rv_decoded.registers == {5: 0xAA, 1: 0x1200, 2: 0x200C}

    assert not armv8m_psplim_valid(None, stack_low=0x2000, sp=0x2010)
    assert not armv8m_psplim_valid(-8, stack_low=0x2000, sp=0x2010)
    assert not armv8m_psplim_valid(0x2004, stack_low=0x2000, sp=0x2010)
    assert armv8m_psplim_valid(0, stack_low=None, sp=None)
    assert not armv8m_psplim_valid(0x2000, stack_low=None, sp=0x2010)
    assert not armv8m_psplim_valid(0x2000, stack_low=0x2000, sp=None)
    assert not armv8m_psplim_valid(0x1FF8, stack_low=0x2000, sp=0x2010)
    assert not armv8m_psplim_valid(0x2018, stack_low=0x2000, sp=0x2010)
    assert armv8m_psplim_valid(0x2000, stack_low=0x2000, sp=0x2010)
    assert armv8m_psplim_valid(0x2010, stack_low=0x2000, sp=0x2010)


def test_stack_frame_parser_contracts_and_boundary_assertions():
    from core.backtrace.unwind_types import MAX_FRAME_READ
    from core.elf import Cpu
    from core.stack_frame_parser import (
        DecodedProfileSlots,
        SavedStackContext,
        StackContextSelection,
        decode_profile_slots,
        read_block,
        read_slot,
    )

    # read_slot & read_block exact boundaries
    def unbounded_read(address: int, size: int) -> bytes:
        return bytes((address + i) & 0xFF for i in range(size))

    assert read_slot(unbounded_read, 1, 1, "little") == 1
    assert read_slot(unbounded_read, 0x2000, 8, "little") == int.from_bytes(
        unbounded_read(0x2000, 8), "little"
    )
    assert (
        read_slot(
            unbounded_read, 0x2000, 4, "little", stack_low=0x2000, stack_high=0x2004
        )
        == 0x03020100
    )
    assert read_block(unbounded_read, 1, 1) == b"\x01"
    assert read_block(unbounded_read, 0x2000, MAX_FRAME_READ) == unbounded_read(
        0x2000, MAX_FRAME_READ
    )
    assert (
        read_block(unbounded_read, 0x2000, 4, stack_low=0x2000, stack_high=0x2004)
        == b"\x00\x01\x02\x03"
    )

    # SavedStackContext exact validation messages and edge cases
    def make_ctx(**overrides):
        base = {
            "profile_id": "p",
            "pointer_size": 4,
            "registers": ((4, 0),),
            "pc_offset": 4,
            "lr_offset": 8,
            "status_offset": 12,
            "sp_offset": 16,
            "context_span": (0, 16),
        }
        base.update(overrides)
        return SavedStackContext(**base)

    invalid_cases = (
        ({"pointer_size": 2}, "invalid saved-context profile"),
        ({"profile_id": ""}, "invalid saved-context profile"),
        ({"validation": "bad"}, "invalid saved-context validation"),
        ({"status_kind": "bad"}, "invalid saved-context status kind"),
        (
            {"status_kind": "cpsr", "status_offset": None},
            "CPSR requires a saved status slot",
        ),
        (
            {
                "registers": ((4, 0), (4, 4)),
                "pc_offset": 8,
                "lr_offset": 12,
                "status_offset": 16,
                "context_span": (0, 20),
            },
            "duplicate saved-context register",
        ),
        ({"registers": ((-1, 0),)}, "invalid saved-context register map"),
        ({"sp_offset": 2}, "unaligned saved-context slot"),
        (
            {
                "pointer_size": 8,
                "registers": ((4, 0),),
                "pc_offset": 8,
                "lr_offset": 16,
                "status_offset": 24,
                "sp_offset": 32,
                "context_span": (0, 32),
            },
            "invalid Arm status slot",
        ),
        ({"context_in_tcb": True}, "TCB context requires a saved task SP"),
        ({"initial_registers": (1,) * 7}, "invalid initial-register proof"),
        ({"fill_word": 1 << 32}, "saved-context value exceeds slot width"),
        ({"context_span": (0, 0)}, "invalid saved-context span"),
        ({"pc_offset": 16}, "saved-context slot outside span"),
        ({"slot_aliases": (("pc", "pc"),)}, "invalid saved-context slot alias"),
        (
            {"registers": ((4, 0), (5, 0))},
            "overlapping saved-context slots require an alias",
        ),
    )
    for overrides, expected_msg in invalid_cases:
        with pytest.raises(ValueError) as exc_info:
            make_ctx(**overrides)
        assert str(exc_info.value) == expected_msg

    # StackContextSelection.from_cpu preserves every field
    alt = make_ctx(profile_id="alt", fpu=True)
    main = make_ctx(profile_id="main")
    cpu = Cpu("armv7e-m", "arm", "ok", "aapcs32-vfp")
    sel = StackContextSelection.from_cpu(cpu, main, "ok", ("ev",), alt)
    assert sel == StackContextSelection(
        isa="armv7e-m",
        family="arm",
        context=main,
        reason="ok",
        evidence=("ev",),
        abi="aapcs32-vfp",
        alt_context=alt,
    )

    # decode_profile_slots: top==1 works, bounds checked per slot, exact DecodedProfileSlots
    one_ctx = SavedStackContext(
        profile_id="p1",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=0,
        lr_offset=8,
        status_offset=12,
        sp_offset=16,
        context_span=(0, 16),
    )

    def map_reader(mem: dict[int, int]):
        def read(address: int, size: int) -> bytes | None:
            val = mem.get(address)
            return val.to_bytes(size, "little") if val is not None else None

        return read

    # top == 1 succeeds when readable
    ok1, r1 = decode_profile_slots(
        one_ctx,
        1,
        map_reader({1: 0x1001, 5: 0x44, 9: 0x1201, 13: 0x01000000}),
        endian="little",
    )
    assert r1 == "ok" and ok1 == DecodedProfileSlots(
        pc=0x1001,
        code_pc=0x1000,
        sp=17,
        lr=0x1201,
        status=0x01000000,
        registers={4: 0x44, 14: 0x1201, 13: 17, 15: 0x1001},
    )

    # TCB context_low/context_high override stack_low/stack_high for reads;
    # and enforce read_low/read_high on each slot individually.
    tcb_ctx = SavedStackContext(
        profile_id="tcb",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=0,
        lr_offset=8,
        status_offset=12,
        sp_offset=16,
        sp_slot_offset=16,
        sp_slot_bias=0,
        context_in_tcb=True,
        context_span=(0, 20),
    )
    tcb_mem = {
        0x1000: 0x2001,
        0x1004: 0x44,
        0x1008: 0x2201,
        0x100C: 0x01000000,
        0x1010: 0x4000,
    }
    res, reason = decode_profile_slots(
        tcb_ctx,
        0x1000,
        map_reader(tcb_mem),
        endian="little",
        stack_low=0x4000,
        stack_high=0x4000,
        context_low=0x1000,
        context_high=0x1014,
    )
    assert reason == "ok" and res == DecodedProfileSlots(
        pc=0x2001,
        code_pc=0x2000,
        sp=0x4000,
        lr=0x2201,
        status=0x01000000,
        registers={4: 0x44, 14: 0x2201, 13: 0x4000, 15: 0x2001},
    )

    # Bound failures via context_low / context_high for pc, reg, sp_slot, lr, status
    assert decode_profile_slots(
        tcb_ctx,
        0x1000,
        map_reader(tcb_mem),
        endian="little",
        context_low=0x1004,
        context_high=0x1014,
    ) == (None, "no-saved-context")
    assert decode_profile_slots(
        tcb_ctx,
        0x1000,
        map_reader(tcb_mem),
        endian="little",
        context_low=0x1000,
        context_high=0x1004,
        pc_override=0x2001,
    ) == (None, "saved-context-unreadable")
    assert decode_profile_slots(
        tcb_ctx,
        0x1000,
        map_reader(tcb_mem),
        endian="little",
        context_low=0x1000,
        context_high=0x1008,
        pc_override=0x2001,
    ) == (None, "saved-context-unreadable")
    assert decode_profile_slots(
        tcb_ctx,
        0x1000,
        map_reader(tcb_mem),
        endian="little",
        context_low=0x1000,
        context_high=0x1010,
    ) == (None, "saved-context-unreadable")

    # lr clipped by read_low / read_high becomes None while rest decodes (if status readable)
    lr_low_ctx = SavedStackContext(
        profile_id="lr_low",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=8,
        lr_offset=0,
        status_offset=12,
        sp_offset=16,
        context_span=(0, 16),
    )
    lr_low_mem = {0x1000: 0x2201, 0x1004: 0x44, 0x1008: 0x2001, 0x100C: 0x01000000}
    lr_clipped, r_lr = decode_profile_slots(
        lr_low_ctx,
        0x1000,
        map_reader(lr_low_mem),
        endian="little",
        context_low=0x1004,
        context_high=0x1010,
    )
    assert r_lr == "ok" and lr_clipped is not None and lr_clipped.lr is None

    lr_high_ctx = SavedStackContext(
        profile_id="lr_high",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=0,
        lr_offset=12,
        status_offset=8,
        sp_offset=16,
        context_span=(0, 16),
    )
    lr_high_mem = {0x1000: 0x2001, 0x1004: 0x44, 0x1008: 0x01000000, 0x100C: 0x2201}
    lr_clipped2, r_lr2 = decode_profile_slots(
        lr_high_ctx,
        0x1000,
        map_reader(lr_high_mem),
        endian="little",
        context_low=0x1000,
        context_high=0x100C,
    )
    assert r_lr2 == "ok" and lr_clipped2 is not None and lr_clipped2.lr is None

    # status clipped by read_low / read_high fails
    st_low_ctx = SavedStackContext(
        profile_id="st_low",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=8,
        lr_offset=12,
        status_offset=0,
        sp_offset=16,
        context_span=(0, 16),
    )
    assert decode_profile_slots(
        st_low_ctx,
        0x1000,
        map_reader({0x1000: 0x01000000, 0x1004: 0x44, 0x1008: 0x2001, 0x100C: 0x2201}),
        endian="little",
        context_low=0x1004,
        context_high=0x1010,
    ) == (None, "saved-context-unreadable")
    assert decode_profile_slots(
        one_ctx,
        0x1000,
        map_reader({0x1000: 0x2001, 0x1004: 0x44, 0x1008: 0x2201, 0x100C: 0x01000000}),
        endian="little",
        context_low=0x1000,
        context_high=0x100C,
    ) == (None, "saved-context-unreadable")

    # xPSR bit 9 alignment exact boundary: sp + 4 == stack_high passes
    aligned_ok, r_align = decode_profile_slots(
        one_ctx,
        0x1000,
        map_reader({0x1000: 0x2001, 0x1004: 0x44, 0x1008: 0x2201, 0x100C: 0x01000200}),
        endian="little",
        stack_low=0x1000,
        stack_high=0x1014,
    )
    assert r_align == "ok" and aligned_ok is not None and aligned_ok.sp == 0x1014

    # All valid CPSR modes are accepted
    cpsr_ctx = SavedStackContext(
        profile_id="cpsr",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=0,
        lr_offset=8,
        status_offset=12,
        sp_offset=16,
        context_span=(0, 16),
        status_kind="cpsr",
    )
    for mode in (0x10, 0x11, 0x12, 0x13, 0x16, 0x17, 0x1A, 0x1B, 0x1F):
        cpsr_res, cpsr_reason = decode_profile_slots(
            cpsr_ctx,
            0x1000,
            map_reader({0x1000: 0x2000, 0x1004: 0x44, 0x1008: 0x2200, 0x100C: mode}),
            endian="little",
        )
        assert cpsr_reason == "ok" and cpsr_res is not None and cpsr_res.status == mode

    # sp_slot_offset read failure via low bound (context_low > top + sp_slot_offset)
    sp_low_ctx = SavedStackContext(
        profile_id="sp_low",
        pointer_size=4,
        registers=((4, 4),),
        pc_offset=8,
        lr_offset=12,
        status_offset=16,
        sp_offset=20,
        sp_slot_offset=0,
        context_span=(0, 20),
    )
    assert decode_profile_slots(
        sp_low_ctx,
        0x1000,
        map_reader(
            {
                0x1000: 0x4000,
                0x1004: 0x44,
                0x1008: 0x2001,
                0x100C: 0x2201,
                0x1010: 0x01000000,
            }
        ),
        endian="little",
        context_low=0x1004,
        context_high=0x1014,
    ) == (None, "saved-context-unreadable")
