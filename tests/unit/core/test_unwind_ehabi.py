"""EHABI virtual-register, stack-pointer and rejection regressions."""

from __future__ import annotations

import pytest

import core.backtrace.unwind_ehabi as eh
from core.backtrace.unwind_ehabi import EhabiTable, _ExidxEntry
from tests.unit.core.test_unwind import _Memory


def _execute(
    instructions,
    *,
    memory=None,
    regs=None,
    low: int | None = 0x2000,
    high: int | None = 0x3000,
):
    words = instructions.ljust(3, b"\xb0")
    assert len(words) == 3
    entry = _ExidxEntry(0x1000, None, False, 0x80000000 | int.from_bytes(words, "big"))
    table = EhabiTable((entry,), lambda _address, _size: None, 0x1100)
    return eh.unwind_ehabi(
        entry,
        table=table,
        sp=0x2000,
        regs={13: 0x2000, 14: 0x1235, **(regs or {})},
        read=memory or _Memory({0x2000: b"\x00" * 0x100}),
        stack_low=low,
        stack_high=high,
        endian="little",
    )


@pytest.mark.parametrize(
    "instructions,delta",
    [
        (b"\x00\xb0", 4),
        (b"\x02\x40\xb0", 8),
        (b"\xb2\x01\xb0", 0x208),
        (b"\xb3\x00\xb0", 12),
        (b"\xb3\x87\xb0", 68),
        (b"\xb8\xb0", 12),
        (b"\xbf\xb0", 68),
        (b"\xc8\x03\xb0", 32),
        (b"\xc8\x87\xb0", 64),
        (b"\xc9\x01\xb0", 16),
        (b"\xc9\x87\xb0", 64),
        (b"\xd0\xb0", 8),
        (b"\xd7\xb0", 64),
    ],
)
def test_adjustments_update_the_returned_virtual_sp(instructions, delta):
    registers, sp, pc = _execute(instructions)
    assert sp == 0x2000 + delta
    assert registers[13] == sp
    assert pc == 0x1235


@pytest.mark.parametrize("opcode,count", [(0xA0, 1), (0xA7, 8), (0xA8, 2), (0xAF, 9)])
def test_compact_register_pops_preserve_order_and_advance_sp(opcode, count):
    values = [0x1100 + index * 4 for index in range(count)]
    memory = _Memory(
        {0x2000: b"".join(value.to_bytes(4, "little") for value in values)}
    )
    registers, sp, pc = _execute(bytes([opcode, 0xB0]), memory=memory)
    assert registers[4] == values[0]
    assert sp == registers[13] == 0x2000 + 4 * count
    assert pc == (values[-1] if opcode >= 0xA8 else 0x1235)


def test_pop_r13_takes_effect_after_other_selected_registers_are_loaded():
    memory = _Memory(
        {0x2000: (0x2080).to_bytes(4, "little") + (0x1123).to_bytes(4, "little")}
    )
    registers, sp, pc = _execute(b"\x8a\x00\xb0", memory=memory)
    assert registers[13] == sp == 0x2080
    assert registers[15] == pc == 0x1123


def test_low_register_mask_and_set_vsp():
    memory = _Memory(
        {0x2000: (0x55).to_bytes(4, "little") + (0x77).to_bytes(4, "little")}
    )
    registers, sp, _ = _execute(b"\xb1\x05\xb0", memory=memory)
    assert (registers[0], registers[2], sp) == (0x55, 0x77, 0x2008)
    assert _execute(b"\x94\xb0", regs={4: 0x2080})[1] == 0x2080


@pytest.mark.parametrize(
    "instructions,reason",
    [
        (b"\x80\x00", "ehabi-refuse"),
        (b"\x00\x00\x80", "ehabi-truncated"),
        (b"\x00\x00\xb1", "ehabi-truncated"),
        (b"\x00\x00\xb2", "ehabi-truncated-uleb"),
        (b"\xb1\x00", "ehabi-spare"),
        (b"\xb1\x10", "ehabi-spare"),
        (b"\x9d", "ehabi-set-vsp-unsupported"),
        (b"\x9f", "ehabi-set-vsp-unsupported"),
        (b"\x94", "ehabi-set-vsp-unsupported"),
        (b"\x00\x00\xb3", "ehabi-truncated"),
        (b"\x00\x00\xc8", "ehabi-truncated"),
        (b"\x00\x00\xc9", "ehabi-truncated"),
        (b"\xb3\x88", "ehabi-spare"),
        (b"\xc8\x97", "ehabi-spare"),
        (b"\xc9\xf1", "ehabi-spare"),
        (b"\xb4", "ehabi-opcode-unsupported"),
        (b"\xc0", "ehabi-opcode-unsupported"),
        (b"\xca", "ehabi-opcode-unsupported"),
        (b"\xd8", "ehabi-opcode-unsupported"),
        (b"\x40\xb0", "eh-no-progress"),
        (b"\x00\x00\x00", "ehabi-no-return-address"),
    ],
)
def test_malformed_or_unsupported_entries_are_explicit_failures(instructions, reason):
    assert _execute(instructions) == reason


@pytest.mark.parametrize("opcode", [b"\xa0", b"\xa8", b"\x80\x01", b"\xb1\x01"])
def test_pop_memory_errors_are_not_successful_frames(opcode):
    assert _execute(opcode, memory=_Memory({})) == "eh-memory-error"


def test_bounds_return_sentinel_and_opcode_budget(monkeypatch):
    assert _execute(b"\xb0", regs={14: 0}) == "ehabi-zero-return-address"
    assert _execute(b"\x00\xb0", high=0x2002) == "eh-stack-overflow"
    assert _execute(b"\xd0\xb0", high=0x2004) == "eh-stack-overflow"
    assert _execute(b"\xb3\x00\xb0", high=0x2008) == "eh-stack-overflow"
    assert _execute(b"\xb0", low=0x2004) == "eh-stack-underflow"
    assert _execute(b"\xd0\xb0", low=0x2004) == "eh-stack-underflow"
    monkeypatch.setattr(eh, "MAX_EHABI_OPCODES", 1)
    assert _execute(b"\x00\xb0") == "ehabi-opcode-limit"


@pytest.mark.parametrize(
    "first,expected",
    [
        (0, "ehabi-generic-model-unsupported"),
        (0x83000000, "ehabi-unsupported-personality"),
    ],
)
def test_noncompact_and_unknown_personalities_fail_closed(first, expected):
    entry = _ExidxEntry(0x1000, None, False, first)
    table = EhabiTable((entry,), lambda _address, _size: None, 0x1100)
    assert (
        eh.unwind_ehabi(
            entry,
            table=table,
            sp=0x2000,
            regs={},
            read=lambda _a, _n: None,
            stack_low=None,
            stack_high=None,
            endian="little",
        )
        == expected
    )


def test_extab_extended_personality_reads_instruction_words():
    words = (0x810100B0).to_bytes(4, "little") + (0xB0B0B0B0).to_bytes(4, "little")
    memory = _Memory({0x1800: words})
    entry = _ExidxEntry(0x1000, 0x1800, False)
    table = EhabiTable((entry,), memory, 0x1100)
    result = eh.unwind_ehabi(
        entry,
        table=table,
        sp=0x2000,
        regs={14: 0x1235},
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
        endian="little",
    )
    assert result[1:] == (0x2004, 0x1235)
    assert eh._eh_insn_words(0, None, "little") is None
    assert eh._eh_insn_words(0x81010000, None, "little") is None
    assert eh._eh_insn_words(0x81010000, b"", "little") is None
    assert eh._eh_insn_words(0x82010000, words[4:], "little").endswith(b"\xb0" * 4)


def test_word_aligned_lr_pop_without_trailing_finish_unwinds_cleanly():
    # Compact model 0 (3 bytes exact): 0xb1 0x08 (pop {r3}), 0xab (pop {r4-r7, lr})
    stack_pr0 = b"".join(val.to_bytes(4, "little") for val in (3, 4, 5, 6, 7, 0x1401))
    mem_pr0 = _Memory({0x2000: stack_pr0})
    entry_pr0 = _ExidxEntry(0x1000, None, False, 0x80B108AB)
    table_pr0 = EhabiTable((entry_pr0,), lambda _a, _n: None, 0x1100)
    res_pr0 = eh.unwind_ehabi(
        entry_pr0,
        table=table_pr0,
        sp=0x2000,
        regs={13: 0x2000, 14: 0x9999},
        read=mem_pr0,
        stack_low=0x2000,
        stack_high=0x2100,
        endian="little",
    )
    assert not isinstance(res_pr0, str)
    assert res_pr0[1:] == (0x2018, 0x1401)

    # Compact model 1 (6 bytes exact): 0xc9 0x83 (pop {d8-d11}), 0xb1 0x08, 0x84 0x00
    words_pr1 = (0x8101C983).to_bytes(4, "little") + (0xB1088400).to_bytes(4, "little")
    stack_pr1 = (
        b"\x00" * 32 + (0x33).to_bytes(4, "little") + (0x1555).to_bytes(4, "little")
    )
    mem_pr1 = _Memory({0x1800: words_pr1, 0x2000: stack_pr1})
    entry_pr1 = _ExidxEntry(0x1000, 0x1800, False)
    table_pr1 = EhabiTable((entry_pr1,), mem_pr1, 0x1100)
    res_pr1 = eh.unwind_ehabi(
        entry_pr1,
        table=table_pr1,
        sp=0x2000,
        regs={13: 0x2000, 14: 0x9999},
        read=mem_pr1,
        stack_low=0x2000,
        stack_high=0x2100,
        endian="little",
    )
    assert not isinstance(res_pr1, str)
    assert res_pr1[1:] == (0x2028, 0x1555)


@pytest.mark.parametrize(
    "entry,reason",
    [
        (_ExidxEntry(0x1000, None, True), "ehabi-cantunwind"),
        (_ExidxEntry(0x1000, None, False), "ehabi-no-entry"),
        (_ExidxEntry(0x1000, 0x1800, False), "ehabi-missing-extab"),
    ],
)
def test_missing_and_cantunwind_entries(entry, reason):
    table = EhabiTable((entry,), lambda _a, _n: None, 0x1100)
    assert table and table.entry_for(0x1000) == entry
    assert table.entry_for(0x1100) is None
    assert (
        eh.unwind_ehabi(
            entry,
            table=table,
            sp=0x2000,
            regs={},
            read=lambda _a, _n: None,
            stack_low=None,
            stack_high=None,
            endian="little",
        )
        == reason
    )


def test_parse_ehabi_big_endian_multiple_entries_and_lookup_boundaries():
    # Two 8-byte PREL31 entries in big-endian order (unordered in section, sorted on parse),
    # plus a third entry via a second parse check for exact interval bounds.
    def _prel31_enc(target: int, place: int) -> int:
        return (target - place) & 0x7FFFFFFF

    exidx_be = b"".join(
        [
            _prel31_enc(0x1080, 0x2000).to_bytes(4, "big"),
            (0x80B0B0B0).to_bytes(4, "big"),
            _prel31_enc(0x1000, 0x2008).to_bytes(4, "big"),
            (0x00000003).to_bytes(
                4, "big"
            ),  # non-inline, non-cant_unwind prel31 offset
            _prel31_enc(0x1040, 0x2010).to_bytes(4, "big"),
            (0x00000001).to_bytes(4, "big"),
        ]
    )
    table = eh.parse_ehabi(
        exidx_be,
        section_address=0x2000,
        read_at=lambda _a, _n: None,
        text_end=0x1100,
        endian="big",
    )
    assert [e.start for e in table.entries] == [0x1000, 0x1040, 0x1080]
    assert table.entries[0].inline is None
    assert table.entries[0].unwind == 0x200C + 3
    assert table.entries[1].cant_unwind is True
    assert table.entries[2].inline == 0x80B0B0B0
    assert table.entry_for(0x1010) == table.entries[0]
    assert table.entry_for(0x1030) == table.entries[0]
    assert table.entry_for(0x1040) == table.entries[1]
    assert table.entry_for(0x1080) == table.entries[2]


def test_ehabi_personality_one_and_two_multiword_extab_and_inline_rejection():
    # Personality 2 with 2 extra words (count=2 => 8 bytes in blob).
    extab_p2 = (
        (0x82020000).to_bytes(4, "little")
        + (0x010203B0).to_bytes(4, "little")
        + (0xB0B0B0B0).to_bytes(4, "little")
    )
    memory = _Memory({0x1800: extab_p2})
    entry_p2 = _ExidxEntry(0x1000, 0x1800, False)
    table_p2 = EhabiTable((entry_p2,), memory, 0x1100)
    res_p2 = eh.unwind_ehabi(
        entry_p2,
        table=table_p2,
        sp=0x2000,
        regs={14: 0x1235},
        read=memory,
        stack_low=None,
        stack_high=None,
        endian="little",
    )
    assert not isinstance(res_p2, str)
    # Byte sequence: 0x00, 0x00, 0x01, 0x02, 0x03, 0xb0 => deltas 4+4+8+12+16 = 44 (0x2c)
    assert res_p2[1:] == (0x202C, 0x1235)

    # Multi-word blob extraction preserves word ordering across count > 1.
    assert eh._eh_insn_words(0x82021122, extab_p2[4:], "little") == (
        b"\x11\x22\x01\x02\x03\xb0\xb0\xb0\xb0\xb0"
    )
    assert eh._eh_insn_words(1, None, "little") is None
    assert eh._eh_insn_words(0x81010000, b"\x00\x01", "little") is None

    # Inline personality 1 with no extab_address cannot read extra words and fails closed.
    entry_inline_p1 = _ExidxEntry(0x1000, None, False, 0x8100B0B0)
    assert (
        eh.unwind_ehabi(
            entry_inline_p1,
            table=EhabiTable((entry_inline_p1,), memory, 0x1100),
            sp=0x2000,
            regs={14: 0x1235},
            read=memory,
            stack_low=None,
            stack_high=None,
            endian="little",
        )
        == "ehabi-unsupported-personality"
    )

    # Non-compact extab word with bit 0 set (bit 31 clear) is rejected as generic model.
    mem_generic = _Memory({0x1800: (1).to_bytes(4, "little")})
    entry_generic = _ExidxEntry(0x1000, 0x1800, False)
    assert (
        eh.unwind_ehabi(
            entry_generic,
            table=EhabiTable((entry_generic,), mem_generic, 0x1100),
            sp=0x2000,
            regs={14: 0x1235},
            read=mem_generic,
            stack_low=None,
            stack_high=None,
            endian="little",
        )
        == "ehabi-generic-model-unsupported"
    )


def test_ehabi_opcode_boundaries_and_memory_bounds(monkeypatch):
    # Opcode 0x3f (add 0x100), 0x7f (sub 0x100), 0x41 (sub 8), 0x90 (vsp=r0), 0x8f (pop r4..r15)
    assert _execute(b"\x3f\x7f\xb0", high=0x3000)[1] == 0x2000
    assert _execute(b"\x3f\x41\xb0", high=0x3000)[1] == 0x20F8
    assert _execute(b"\x90\xb0", regs={0: 0x2080})[1] == 0x2080

    # 0x80 0x01 pops r4 (not lr/pc) and must still execute trailing 0xb0 finish.
    mem_r4 = _Memory({0x2000: (0x44).to_bytes(4, "little")})
    regs_r4, sp_r4, pc_r4 = _execute(b"\x80\x01\xb0", memory=mem_r4)
    assert (regs_r4[4], sp_r4, pc_r4) == (0x44, 0x2004, 0x1235)

    # 0x8f 0xff pops r4..r15 (12 regs).
    vals = [0x100 + i for i in range(12)]
    vals[13 - 4] = 0x2080  # r13
    vals[15 - 4] = 0x1555  # r15
    mem_all = _Memory({0x2000: b"".join(v.to_bytes(4, "little") for v in vals)})
    regs_all, sp_all, pc_all = _execute(b"\x8f\xff\xb0", memory=mem_all)
    assert (regs_all[4], sp_all, pc_all) == (0x100, 0x2080, 0x1555)

    # Set VSP from r15 is unsupported even when r15 is present in regs.
    assert _execute(b"\x9f\xb0", regs={15: 0x2080}) == "ehabi-set-vsp-unsupported"

    # Missing r14 when Finish (0xb0) runs returns ehabi-zero-return-address.
    entry_no_lr = _ExidxEntry(0x1000, None, False, 0x80B0B0B0)
    assert (
        eh.unwind_ehabi(
            entry_no_lr,
            table=EhabiTable((entry_no_lr,), lambda _a, _n: None, 0x1100),
            sp=0x2000,
            regs={},
            read=lambda _a, _n: None,
            stack_low=0x2000,
            stack_high=0x2100,
            endian="little",
        )
        == "ehabi-zero-return-address"
    )

    # Exact final VSP boundaries (vsp == stack_low and vsp == stack_high) succeed.
    assert _execute(b"\xb0", low=0x2000, high=0x2000)[1] == 0x2000
    assert _execute(b"\x00\xb0", low=0x2000, high=0x2004)[1] == 0x2004

    # Intermediate VFP overflow followed by VSP decrement catches overflow in _eh_advance_vfp_vsp.
    assert _execute(b"\xd0\x40\xb0", high=0x2004) == "eh-stack-overflow"
    # Exact VFP boundary vsp + delta == stack_high succeeds; stack_high=None succeeds.
    assert _execute(b"\xd0\xb0", high=0x2008)[1] == 0x2008
    assert _execute(b"\xd0\xb0", low=None, high=None)[1] == 0x2008
    assert _execute(b"\xb3\x00\xb0", low=None, high=None)[1] == 0x200C

    # Each pop arm enforces stack_low and stack_high even when memory has bytes there.
    populated = _Memory({0x1FFC: b"\x11" * 64, 0x2000: b"\x22" * 64})
    for pop_seq in (b"\xa0", b"\xa8", b"\x80\x01", b"\xb1\x01"):
        assert (
            _execute(b"\x40" + pop_seq, memory=populated, low=0x2000, high=0x2100)
            == "eh-memory-error"
        )
        assert (
            _execute(pop_seq, memory=populated, low=0x2000, high=0x2002)
            == "eh-memory-error"
        )

    # Opcode budget exact boundary: 2 opcodes ok, 3 opcodes hit limit when MAX_EHABI_OPCODES=2.
    monkeypatch.setattr(eh, "MAX_EHABI_OPCODES", 2)
    assert _execute(b"\x00\xb0")[1] == 0x2004
    assert _execute(b"\x00\x00\xb0") == "ehabi-opcode-limit"


def test_ehabi_reader_accepts_valid_boundary_sizes_and_addresses():
    mem = _Memory({0x0001: b"\x42", 0x2000: b"\x01\x02\x03\x04\x05\x06\x07\x08"})
    assert eh._read_value(mem, 1, 1, "little", stack_low=None, stack_high=None) == 0x42
    assert (
        eh._read_value(mem, 0x2000, 8, "little", stack_low=0x2000, stack_high=0x2008)
        == 0x0807060504030201
    )


@pytest.mark.parametrize(
    "address,size,low,high",
    [
        (0, 4, None, None),
        (0x2000, 0, None, None),
        (0x2000, 9, None, None),
        (0x2000, 4, 0x2004, None),
        (0x2000, 4, None, 0x2002),
    ],
)
def test_ehabi_reader_rejects_ranges_before_touching_memory(address, size, low, high):
    reads = []
    assert (
        eh._read_value(
            lambda a, n: reads.append((a, n)),
            address,
            size,
            "little",
            stack_low=low,
            stack_high=high,
        )
        is None
    )
    assert reads == []
