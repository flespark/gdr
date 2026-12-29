"""Bounded A32 and Thumb decoding exposes semantic operands and refuses unknown spans."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, cast

from core.backtrace.unwind_leaf import prove_leaf_return
from core.elf import ElfImage, ElfSection
from core.insn_arm import (
    ArmInstruction,
    decode_arm,
    decode_arm_prefix,
    decode_arm_stream,
    decode_arm_word,
    expect_arm,
)
from core.insn_thumb import (
    ThumbInstruction,
    decode_expected_thumb,
    decode_thumb,
    decode_thumb16,
    decode_thumb32,
    decode_thumb_stream,
    expect_thumb,
    literal_pool_start,
    read_thumb_u16,
    read_thumb_u32,
    resolved_literal,
    semantic_token,
    symbol_value_token,
)
from tests.unit.core.test_unwind_leaf import _image


def test_arm_decoder_normalizes_leaf_instructions_and_operands():
    assert decode_arm_word(0x1000, 0xE12FFF1E).mnemonic == "bx"
    mrs = decode_arm_word(0x1000, 0xE10F4000)
    assert expect_arm(mrs, "mrs", {"rd": 4, "psr": "cpsr", "cond": "al"})
    assert decode_arm_word(0x1000, 0xE320F000).mnemonic == "nop"
    cps = decode_arm_word(0x1000, 0xF1020012)
    assert expect_arm(cps, "cps", {"mode": 18, "flags": 0})


def test_arm_decoder_covers_context_save_restore_operand_effects():
    cases = (
        (0xE92D5FFF, "stmdb", {"rn": 13, "wback": True, "reglist": 0x5FFF}),
        (
            0xE8FDDFFF,
            "ldmia",
            {"rn": 13, "wback": True, "user_bank": True, "reglist": 0xDFFF},
        ),
        (0xE24DD008, "sub", {"rd": 13, "rn": 13, "immediate": 8}),
        (0xE580D000, "str", {"rd": 13, "rn": 0, "offset": 0}),
        (0xE591D000, "ldr", {"rd": 13, "rn": 1, "offset": 0}),
        (0xE31E0001, "tst", {"rn": 14, "immediate": 1, "set_flags": True}),
        (0x13844020, "orr", {"rd": 4, "rn": 4, "immediate": 32, "cond": "ne"}),
    )
    for word, mnemonic, operands in cases:
        assert expect_arm(decode_arm_word(0x1000, word), mnemonic, operands)


def test_arm_stream_bounds_alignment_and_unknown_encodings_are_closed():
    elf = _image(bytes.fromhex("1eff2fe100f020e3"), thumb=False, isa="armv7-a")
    decoded = decode_arm_stream(elf, 0x1000, 0x1008, 2)
    assert decoded is not None and [item.mnemonic for item in decoded] == ["bx", "nop"]
    assert decode_arm_prefix(elf, 0x1000, 0x1008, 1) == decoded[:1]
    assert decode_arm(elf, 0x1001, 0x1008) == "instruction-outside-function"
    assert decode_arm_stream(elf, 0x1000, 0x1008, 1) is None
    assert decode_arm_stream(elf, 0x1000, 0x1006, 2) is None
    unknown = decode_arm_word(0x1000, 0xE7F000F0)
    assert unknown.mnemonic == "other"


def test_arm_leaf_proof_uses_decoded_mnemonics_and_refuses_conditions():
    image = _image(
        bytes.fromhex("0d00a0e10000a0e11eff2fe1"), thumb=False, isa="armv7-a"
    )
    proof = prove_leaf_return(image, 0x1008)
    assert proof is not None and proof.return_register == 14
    conditional = _image(
        bytes.fromhex("0d00a0e10000001a1eff2fe1"), thumb=False, isa="armv7-a"
    )
    assert prove_leaf_return(conditional, 0x1008) is None


def test_arm_predicated_scalar_instruction_is_not_a_straight_line_leaf():
    image = _image(
        bytes.fromhex("0d00a0e10000001a1eff2fe1"), thumb=False, isa="armv7-a"
    )
    assert prove_leaf_return(image, 0x1008) is None


def test_thumb_decoder_exposes_branch_alu_shift_and_wide_immediate_semantics():
    cases = (
        (decode_thumb16(0x1000, 0xB11B), "cbz", {"rn": 3, "target": 0x100A}),
        (decode_thumb16(0x1000, 0x4298), "cmp", {"rn": 0, "rm": 3}),
        (decode_thumb16(0x1000, 0xD905), "b_cond", {"cond": "ls", "target": 0x100E}),
        (decode_thumb16(0x1000, 0x1AC3), "subs", {"rd": 3, "rn": 3, "rm": 0}),
        (decode_thumb16(0x1000, 0x441A), "add", {"rd": 2, "rm": 3}),
        (
            decode_thumb32(0x1000, 0xF1B2, 0x3FA5),
            "cmp",
            {"rn": 2, "immediate": 0xA5A5A5A5},
        ),
        (decode_thumb32(0x1000, 0xFAB4, 0xF484), "clz", {"rd": 4, "rm": 4}),
        (
            decode_thumb32(0x1000, 0xF1C4, 0x041F),
            "rsb",
            {"rn": 4, "rd": 4, "immediate": 31},
        ),
        (
            decode_thumb32(0x1000, 0xEB04, 0x0384),
            "add",
            {"rn": 4, "rd": 3, "rm": 4, "shift_amount": 2},
        ),
        (decode_thumb32(0x1000, 0xF241, 0x30FA), "movw", {"rd": 0, "imm": 0x13FA}),
        (
            decode_thumb32(0x1000, 0xF04E, 0x0E0D),
            "orr_imm",
            {"rd": 14, "rn": 14, "imm": 13},
        ),
        (
            decode_thumb16(0x1000, 0xC1F0),
            "stmia",
            {"rn": 1, "wback": True, "reglist": 0xF0},
        ),
        (
            decode_thumb16(0x1000, 0xC9F0),
            "ldmia",
            {"rn": 1, "wback": True, "reglist": 0xF0},
        ),
    )
    for instruction, mnemonic, operands in cases:
        assert instruction.mnemonic == mnemonic
        assert all(
            instruction.operands.get(key) == value for key, value in operands.items()
        )


def test_decoders_read_big_endian_arm_words_and_refuse_partial_instructions():
    image = _image(bytes.fromhex("e12fff1e"), thumb=False, isa="armv7-a")
    sections = tuple(
        replace(section, data=bytes.fromhex("e12fff1e") + section.data[4:])
        if section.name == ".text"
        else section
        for section in image.sections
    )
    big = replace(image, endian="big", sections=sections)
    arm_insn = decode_arm(big, 0x1000, 0x1004)
    assert not isinstance(arm_insn, str) and arm_insn.mnemonic == "bx"
    assert decode_arm(big, 0x1000, 0x1003) == "instruction-outside-function"


def test_thumb_profile_decoder_can_reject_unknown_instruction_evidence():
    elf = _image(bytes.fromhex("00bf00de7047"))
    permissive, reason = decode_thumb_stream(elf, "leaf", 0x1000, 0x1006, 8)
    assert reason == "ok" and permissive is not None
    strict, reason = decode_thumb_stream(
        elf, "leaf", 0x1000, 0x1006, 8, reject_unknown=True
    )
    assert strict is None and reason == "profile-mismatch:leaf:unsupported-instruction"


def test_arm_decode_guards_and_endianness():
    elf = _image(bytes.fromhex("1eff2fe100f020e3"), thumb=False, isa="armv7-a")
    assert decode_arm(elf, -4, 0x1008) == "instruction-outside-function"
    assert decode_arm(elf, 0x1002, 0x1008) == "instruction-outside-function"
    assert decode_arm(elf, 0x1006, 0x1008) == "instruction-outside-function"
    assert decode_arm(elf, 0x2000, 0x2008) == "instruction-unreadable"

    bad_endian = replace(elf, endian=cast(Any, "pdp"))
    assert decode_arm(bad_endian, 0x1000, 0x1008) == "instruction-endian-unsupported"

    short_read = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, b"\x1e\xff\x2f", 0x4, 1),),
    )
    assert decode_arm(short_read, 0x1000, 0x1004) == "instruction-unreadable"


def test_arm_word_branches_system_moves_and_block_transfers():
    cases: tuple[tuple[int, int, str, dict[str, int | bool | str]], ...] = (
        (0x1000, 0x1_012FFF13, "bx", {"rm": 3, "cond": "eq"}),
        (0x1000, 0xEA000004, "b", {"target": 0x1018, "cond": "al"}),
        (0x1000, 0x0BFFFFFE, "bl", {"target": 0x1000, "cond": "eq"}),
        (0x1000, 0xFA000003, "blx", {"target": 0x1014, "cond": "nv"}),
        (0x1000, 0xFBFFFFFF, "blx", {"target": 0x1006, "cond": "nv"}),
        (0x1000, 0xE14F7000, "mrs", {"rd": 7, "psr": "spsr", "cond": "al"}),
        (0x1000, 0xE10F4000, "mrs", {"rd": 4, "psr": "cpsr", "cond": "al"}),
        (
            0x1000,
            0xF10E01D3,
            "cps",
            {"interrupt_mode": 3, "flags": 7, "mode": 0x13, "cond": "unconditional"},
        ),
        (0x1000, 0x030A4BCD, "movw", {"rd": 4, "imm": 0xABCD, "cond": "eq"}),
        (0x1000, 0xE3415234, "movt", {"rd": 5, "imm": 0x1234, "cond": "al"}),
        (0x1000, 0x1320F000, "nop", {"cond": "ne"}),
        (
            0x1000,
            0xE129F004,
            "msr",
            {"psr": "cpsr", "fields": 9, "rm": 4, "cond": "al"},
        ),
        (
            0x1000,
            0x016CF00A,
            "msr",
            {"psr": "spsr", "fields": 12, "rm": 10, "cond": "eq"},
        ),
        (
            0x1000,
            0xE328F412,
            "msr",
            {"psr": "cpsr", "fields": 8, "immediate": 0x12000000, "cond": "al"},
        ),
        (
            0x1000,
            0x0361F0A5,
            "msr",
            {"psr": "spsr", "fields": 1, "immediate": 0xA5, "cond": "eq"},
        ),
        (
            0x1000,
            0xE80D00F0,
            "stmda",
            {
                "rn": 13,
                "wback": False,
                "user_bank": False,
                "reglist": 0x00F0,
                "cond": "al",
            },
        ),
        (
            0x1000,
            0xE9AD000F,
            "stmib",
            {
                "rn": 13,
                "wback": True,
                "user_bank": False,
                "reglist": 0x000F,
                "cond": "al",
            },
        ),
        (
            0x1000,
            0xE89D0003,
            "ldmia",
            {
                "rn": 13,
                "wback": False,
                "user_bank": False,
                "reglist": 0x0003,
                "cond": "al",
            },
        ),
        (
            0x1000,
            0xE9FD8000,
            "ldmib",
            {
                "rn": 13,
                "wback": True,
                "user_bank": True,
                "reglist": 0x8000,
                "cond": "al",
            },
        ),
    )
    for address, word, mnemonic, operands in cases:
        decoded = decode_arm_word(address, word)
        assert decoded == ArmInstruction(address, 4, mnemonic, operands)


def test_arm_word_vfp_ldst_and_data_processing_encodings():
    valid_cases: tuple[tuple[int, str, dict[str, int | bool | str]], ...] = (
        (
            0xECBD4A04,
            "vldmia",
            {
                "rn": 13,
                "first": 8,
                "count": 4,
                "wback": True,
                "cond": "al",
                "single": True,
            },
        ),
        (
            0xECF01A01,
            "vldmia",
            {
                "rn": 0,
                "first": 3,
                "count": 1,
                "wback": True,
                "cond": "al",
                "single": True,
            },
        ),
        (
            0xECB12B06,
            "vldmia",
            {"rn": 1, "first": 2, "count": 3, "wback": True, "cond": "al"},
        ),
        (
            0xECF20B20,
            "vldmia",
            {"rn": 2, "first": 16, "count": 16, "wback": True, "cond": "al"},
        ),
        (
            0xEC9F0A02,
            "vldmia",
            {
                "rn": 15,
                "first": 0,
                "count": 2,
                "wback": False,
                "cond": "al",
                "single": True,
            },
        ),
        (
            0xE402100C,
            "str",
            {
                "rd": 1,
                "rn": 2,
                "offset": 0x00C,
                "pre": False,
                "up": False,
                "byte": False,
                "wback": False,
                "cond": "al",
            },
        ),
        (
            0x15F34123,
            "ldr",
            {
                "rd": 4,
                "rn": 3,
                "offset": 0x123,
                "pre": True,
                "up": True,
                "byte": True,
                "wback": True,
                "cond": "ne",
            },
        ),
        (
            0xE30500FF,
            "movw",
            {"rd": 0, "imm": 0x50FF, "cond": "al"},
        ),
        (
            0xE3A03C01,
            "mov",
            {"rd": 3, "immediate": 0x100, "set_flags": False, "cond": "al"},
        ),
        (
            0xE3F0400F,
            "mvn",
            {"rd": 4, "immediate": 0xF, "set_flags": True, "cond": "al"},
        ),
        (
            0xE3520007,
            "cmp",
            {"rn": 2, "immediate": 7, "set_flags": True, "cond": "al"},
        ),
        (
            0xE3200001,
            "teq",
            {"rn": 0, "immediate": 1, "set_flags": True, "cond": "al"},
        ),
        (
            0xE2945203,
            "add",
            {
                "rd": 5,
                "rn": 4,
                "immediate": 0x30000000,
                "set_flags": True,
                "cond": "al",
            },
        ),
        (
            0xE1140215,
            "tst",
            {
                "rn": 4,
                "rm": 5,
                "set_flags": True,
                "cond": "al",
                "shift": 0,
                "shift_register": 2,
            },
        ),
        (
            0xE15301A4,
            "cmp",
            {"rn": 3, "rm": 4, "set_flags": True, "cond": "al", "shift": 0x0D},
        ),
        (
            0xE1A01002,
            "mov",
            {
                "rd": 1,
                "rm": 2,
                "set_flags": False,
                "cond": "al",
                "shift": 0,
                "shift_amount": 0,
            },
        ),
        (
            0xE1F03134,
            "mvn",
            {
                "rd": 3,
                "rm": 4,
                "set_flags": True,
                "cond": "al",
                "shift": 1,
                "shift_register": 1,
            },
        ),
        (
            0xE0821243,
            "add",
            {
                "rd": 1,
                "rn": 2,
                "rm": 3,
                "set_flags": False,
                "cond": "al",
                "shift": 18,
                "shift_amount": 4,
            },
        ),
        (
            0xE0543552,
            "sub",
            {
                "rd": 3,
                "rn": 4,
                "rm": 2,
                "set_flags": True,
                "cond": "al",
                "shift": 2,
                "shift_register": 5,
            },
        ),
    )
    for word, mnemonic, operands in valid_cases:
        assert decode_arm_word(0x2000, word) == ArmInstruction(
            0x2000, 4, mnemonic, operands
        )

    other_words = (
        0xFC900A02,  # vldmia with cond == 0xF is not vldmia
        0xECB00B03,  # double vldmia with odd count
        0xECB00B22,  # double vldmia with count > 32
        0xECB00B00,  # double vldmia with count == 0
        0xECA00A00,  # single vldmia with count == 0
        0xECD0FA04,  # single vldmia with first + count > 32 (first=31, count=4)
        0xECFF0B02,  # double vldmia with rn=15 and wback=True
        0xE6000000,  # ldr/str register-offset (bit 25 set)
        0xE0010293,  # multiply (bits 7,4 == 1)
        0xE1400001,  # cmp-class opcode with S=0
        0x01000000,  # cps-like bit pattern with cond != 0xF
        0xE1000000,  # tst with S=0
        0xE6FFFFFF,  # unmapped encoding
    )
    for word in other_words:
        assert decode_arm_word(0x2000, word) == ArmInstruction(
            0x2000, 4, "other", {"word": word}
        )


def test_arm_stream_prefix_and_expect_edge_cases():
    elf = _image(bytes.fromhex("1eff2fe100f020e3f000f0e7"), thumb=False, isa="armv7-a")
    assert decode_arm_stream(elf, -4, 0x1008, 4) is None
    assert decode_arm_stream(elf, 0x1002, 0x1008, 4) is None
    assert decode_arm_stream(elf, 0x1008, 0x1008, 4) is None
    assert decode_arm_stream(elf, 0x1000, 0x1008, 0) is None
    assert decode_arm_stream(elf, 0x1000, 0x100C, 4) is None
    assert decode_arm_stream(elf, 0x2000, 0x2004, 1) is None

    stream = decode_arm_stream(elf, 0x1000, 0x1008, 2)
    assert stream == (
        ArmInstruction(0x1000, 4, "bx", {"rm": 14, "cond": "al"}),
        ArmInstruction(0x1004, 4, "nop", {"cond": "al"}),
    )

    assert decode_arm_prefix(elf, -4, 0x1008, 1) is None
    assert decode_arm_prefix(elf, 0x1002, 0x1008, 1) is None
    assert decode_arm_prefix(elf, 0x1008, 0x1008, 1) is None
    assert decode_arm_prefix(elf, 0x1000, 0x1008, 0) is None
    assert decode_arm_prefix(elf, 0x1000, 0x100C, 3) is None
    assert decode_arm_prefix(elf, 0x2000, 0x2004, 1) is None
    assert decode_arm_prefix(elf, 0x1000, 0x1008, 2) == stream

    bx = ArmInstruction(0x1000, 4, "bx", {"rm": 14, "cond": "al"})
    assert expect_arm(bx, "bx", {})
    assert expect_arm(bx, "bx", {"rm": 14})
    assert not expect_arm(bx, "nop", {"rm": 14})
    assert not expect_arm(bx, "nop", {})
    assert not expect_arm(bx, "bx", {"rm": 3})
    assert not expect_arm(bx, "bx", {"missing": 1})


def test_thumb_reads_decode_guards_and_missing_encodings():
    from core.elf import CodeSymbol

    short = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, b"\x00\xf0", 0x4, 1),),
    )
    assert read_thumb_u16(short, 0x1000) == 0xF000
    assert read_thumb_u16(short, 0x1001) is None
    assert read_thumb_u32(short, 0x1000) is None

    assert decode_thumb(short, -2, 0x1004) == "instruction-outside-function"
    assert decode_thumb(short, 0x1000, 0x1001) == "instruction-outside-function"
    assert decode_thumb(short, 0x2000, 0x2004) == "instruction-unreadable"
    assert decode_thumb(short, 0x1000, 0x1002) == "instruction-outside-function"
    assert decode_thumb(short, 0x1000, 0x1004) == "instruction-unreadable"

    # Thumb-16 ALU (0x4000) non-test writes rd; high-reg cmp (0x4500) sets rn only
    assert decode_thumb16(0x1000, 0x4008) == ThumbInstruction(
        0x1000, 2, "ands", {"rm": 1, "set_flags": True, "rn": 0, "rd": 0}
    )
    assert decode_thumb16(0x1000, 0x4208) == ThumbInstruction(
        0x1000, 2, "tst", {"rm": 1, "set_flags": True, "rn": 0}
    )
    assert decode_thumb16(0x1000, 0x454B) == ThumbInstruction(
        0x1000, 2, "cmp", {"rm": 9, "set_flags": True, "rn": 3}
    )
    assert decode_thumb16(0x1000, 0x4780) == ThumbInstruction(
        0x1000, 2, "other", {"first": 0x4780}
    )

    # Thumb-32 encodings: and_imm, bic_imm, ldr_reg, ubfx, _thumb_expand_imm modes
    assert decode_thumb32(0x1000, 0xF001, 0x0203) == ThumbInstruction(
        0x1000, 4, "and_imm", {"rd": 2, "rn": 1, "imm": 3}
    )
    assert decode_thumb32(0x1000, 0xF021, 0x1200) == ThumbInstruction(
        0x1000, 4, "bic_imm", {"rd": 2, "rn": 1, "imm": 0}
    )
    assert decode_thumb32(0x1000, 0xF04F, 0x22AA) == ThumbInstruction(
        0x1000, 4, "mov_imm", {"rd": 2, "imm": 0xAA00AA00}
    )
    assert decode_thumb32(0x1000, 0xF04F, 0x32AA) == ThumbInstruction(
        0x1000, 4, "mov_imm", {"rd": 2, "imm": 0xAAAAAAAA}
    )
    assert decode_thumb32(0x1000, 0xF04F, 0x12AA) == ThumbInstruction(
        0x1000, 4, "mov_imm", {"rd": 2, "imm": 0x00AA00AA}
    )
    assert decode_thumb32(0x1000, 0xF851, 0x2013) == ThumbInstruction(
        0x1000, 4, "ldr_reg", {"rt": 2, "rn": 1, "rm": 3, "shift_amount": 1}
    )
    assert decode_thumb32(0x1000, 0xEBA1, 0x1243) == ThumbInstruction(
        0x1000, 4, "ubfx", {"rn": 1, "rd": 2, "lsb": 5, "width": 4}
    )

    # Invalid VFP block counts and unmapped 0xF000 / 0xEA00 fall back to "other"
    for first, second in (
        (0xED2D, 0x8B00),  # double vfp count == 0
        (0xECBD, 0x0B22),  # double vfp count > 16
        (0xED6D, 0xFB04),  # double vfp first + count > 32
        (0xED2D, 0x8A00),  # single vfp count == 0
        (0xED6D, 0xFA04),  # single vfp first + count > 32
        (0xEC90, 0x8B00),  # non-writeback double vfp count == 0
        (0xEC90, 0x8B03),  # non-writeback double vfp odd imm8
        (0xEC90, 0x0B22),  # non-writeback double vfp count > 16
        (0xECD0, 0xFB04),  # non-writeback double vfp first + count > 32
        (0xEC90, 0x0A00),  # non-writeback single vfp count == 0
        (0xECD0, 0xFA04),  # non-writeback single vfp first + count > 32
        (0xF3BF, 0x8F5E),  # dmb with non-sy option
        (0xF3BF, 0x8F50),  # dmb option 0
        (0xF3BE, 0x8F5F),  # dmb with wrong first halfword
        (0xF0A0, 0x0001),  # 0xF000 unmapped op=5
        (0xF1F0, 0x0F00),  # 0xF000 test_alias unmapped op=15
        (0xEA60, 0x0001),  # 0xEA00 unmapped op=3
    ):
        assert decode_thumb32(0x1000, first, second) == ThumbInstruction(
            0x1000, 4, "other", {"first": first, "second": second}
        )

    # resolved_literal, symbol_value_token, semantic_token, literal_pool_start
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(
            ElfSection(
                ".text",
                0x1000,
                bytes.fromhex(
                    "00bf"  # 0x1000: nop
                    "0248"  # 0x1002: ldr r0, [pc, #8] -> literal at 0x100c
                    "00e0"  # 0x1004: b 0x1008
                    "00d0"  # 0x1006: b_cond eq 0x100a
                    "00f000f8"  # 0x1008: bl 0x100c
                    "10200000"  # 0x100c: pool word -> 0x2010 (global_var)
                ),
                0x4,
                1,
            ),
        ),
        symbols=(CodeSymbol("helper", 0x1000, 0x10, thumb=True),),
        anchors=(
            ("helper", 0x1000),
            ("global_var", 0x2010),
            ("$d", 0x100C),
            ("dup", 0x3000),
            ("dup2", 0x3000),
        ),
    )
    assert resolved_literal(elf, ThumbInstruction(0x1000, 2, "nop", {})) is None
    assert (
        resolved_literal(
            elf, ThumbInstruction(0x1002, 2, "ldr_literal", {"literal": 0x100C})
        )
        == 0x2010
    )
    assert symbol_value_token(elf, 0) == "0"
    assert symbol_value_token(elf, 0x1000) == "fn:helper"
    assert symbol_value_token(elf, 0x1004) == "fn:helper+0x4"
    assert symbol_value_token(elf, 0x2010) == "sym:global_var"
    assert symbol_value_token(elf, 0x3000) == "val:0x3000"

    assert (
        semantic_token(
            elf,
            ThumbInstruction(0x1000, 4, "other", {"first": 0x2010, "second": 0x0000}),
        )
        == "raw_addr:sym:global_var"
    )
    assert (
        semantic_token(
            elf,
            ThumbInstruction(0x1000, 4, "other", {"first": 0x1234, "second": 0x5678}),
        )
        == "raw32:0x1234:0x5678"
    )
    assert (
        semantic_token(elf, ThumbInstruction(0x1000, 2, "other", {"first": 0xDEAD}))
        == "raw16:0xdead"
    )
    assert (
        semantic_token(
            elf,
            ThumbInstruction(0x1000, 2, "ldr_literal", {"rt": 1, "literal": 0x9000}),
        )
        == "ldr_literal:r1:0"
    )
    assert (
        semantic_token(elf, ThumbInstruction(0x1008, 4, "bl", {"target": 0x1000}))
        == "bl:fn:helper"
    )
    assert (
        semantic_token(elf, ThumbInstruction(0x1004, 2, "b", {"target": 0x2010}))
        == "b:sym:global_var:"
    )
    assert (
        semantic_token(elf, ThumbInstruction(0x1006, 2, "b_cond", {"cond": "eq"}))
        == "b_cond:unknown:cond=eq"
    )

    assert literal_pool_start(elf, 0x1000, 0x1010) == 0x100C
    assert literal_pool_start(elf, 0x1000, 0x2000) == 0x2000

    # decode_thumb_stream and decode_expected_thumb edge cases
    assert decode_thumb_stream(elf, "f", 0x1000, 0x1000, 8) == (
        None,
        "profile-symbol-unbounded:f",
    )
    assert decode_thumb_stream(elf, "f", 0x1000, 0x1001, 8) == (
        None,
        "profile-symbol-unbounded:f",
    )
    assert decode_thumb_stream(elf, "f", 0x1000, 0x100C, 1) == (
        None,
        "profile-scan-limit:f",
    )
    assert decode_thumb_stream(elf, "f", 0x1000, 0x100D, 8) == (
        None,
        "profile-mismatch:f:instruction-outside-function",
    )
    stream_ok, stream_reason = decode_thumb_stream(elf, "helper", 0x1000, 0x1010, 16)
    assert stream_reason == "ok" and stream_ok == (
        "nop:",
        "ldr_literal:r0:sym:global_var",
        "b:fn:helper+0x8:",
        "b_cond:fn:helper+0xa:cond=eq",
        "bl:fn:helper+0xc",
        "pool:sym:global_var",
    )

    nop_insn = ThumbInstruction(0x1000, 2, "nop", {})
    assert expect_thumb(nop_insn, "nop", {})
    assert not expect_thumb(nop_insn, "bx", {})
    assert not expect_thumb(
        ThumbInstruction(0x1000, 2, "bx", {"rm": 14}), "bx", {"rm": 3}
    )

    assert decode_expected_thumb(
        elf, "helper", 0x1000, 0x1002, (("nop", {}), ("nop", {}))
    ) == (
        None,
        "profile-mismatch:helper:1:truncated",
    )
    assert decode_expected_thumb(
        elf, "helper", 0x1000, 0x1004, (("nop", {}), ("nop", {})), max_instructions=1
    ) == (None, "profile-mismatch:helper:1:truncated")
    assert decode_expected_thumb(elf, "helper", 0x2000, 0x2004, (("nop", {}),)) == (
        None,
        "profile-mismatch:helper:0:instruction-unreadable",
    )
    assert decode_expected_thumb(elf, "helper", 0x1000, 0x1002, (("bx", {}),)) == (
        None,
        "profile-mismatch:helper:0",
    )
    exp_ok, exp_reason = decode_expected_thumb(
        elf, "helper", 0x1000, 0x1002, (("nop", {}),)
    )
    assert exp_reason == "ok" and exp_ok == (nop_insn,)


def test_thumb_full_decoder_and_token_contracts():
    from core.elf import CodeSymbol
    from core.insn_thumb import decode_block_transfer

    thumb16_cases: tuple[tuple[int, str, dict[str, int | bool | str]], ...] = (
        (0xDF2A, "svc", {"imm": 0x2A}),
        (0x4770, "bx", {"rm": 14}),
        (0x4748, "bx", {"rm": 9}),
        (0xBF00, "nop", {}),
        (0xBF18, "it", {"firstcond": 1, "mask": 8}),
        (0xB661, "cpsie", {"flag": "f"}),
        (0xB662, "cpsie", {"flag": "i"}),
        (0xB671, "cpsid", {"flag": "f"}),
        (0xB672, "cpsid", {"flag": "i"}),
        (0xB530, "push", {"reglist": 0x130}),
        (0xBD30, "pop", {"reglist": 0x130}),
        (0x4B02, "ldr_literal", {"rt": 3, "literal": 0x100C}),
        (0x68CA, "ldr_imm", {"rt": 2, "rn": 1, "imm": 12}),
        (0x9A03, "ldr_imm", {"rt": 2, "rn": 13, "imm": 12}),
        (0x9300, "str_imm", {"rt": 3, "rn": 13, "imm": 0}),
        (0x97FF, "str_imm", {"rt": 7, "rn": 13, "imm": 0x3FC}),
        (0x60CA, "str_imm", {"rt": 2, "rn": 1, "imm": 12}),
        (0x2355, "mov_imm", {"rd": 3, "imm": 0x55}),
        (0xAB04, "add_imm", {"rd": 3, "rn": 13, "imm": 16}),
        (
            0xC238,
            "stmia",
            {"rn": 2, "wback": True, "load": False, "direction": "ia", "reglist": 0x38},
        ),
        (
            0xCA38,
            "ldmia",
            {"rn": 2, "wback": True, "load": True, "direction": "ia", "reglist": 0x38},
        ),
        (0xB003, "add_sp", {"imm": 12}),
        (0xB083, "sub_sp", {"imm": 12}),
        (0x00CA, "lsls", {"rd": 2, "rm": 1, "shift_amount": 3, "set_flags": True}),
        (0x08CA, "lsrs", {"rd": 2, "rm": 1, "shift_amount": 3, "set_flags": True}),
        (0x10CA, "asrs", {"rd": 2, "rm": 1, "shift_amount": 3, "set_flags": True}),
        (0xB11B, "cbz", {"rn": 3, "target": 0x100C}),
        (0xB91B, "cbnz", {"rn": 3, "target": 0x100C}),
        (0xD1FE, "b_cond", {"cond": "ne", "target": 0x1002}),
        (0xE7FE, "b", {"target": 0x1002}),
        (0x188B, "adds", {"rd": 3, "set_flags": True, "rn": 2, "rm": 1}),
        (0x1A8B, "subs", {"rd": 3, "set_flags": True, "rn": 2, "rm": 1}),
        (0x1C8B, "adds", {"rd": 3, "set_flags": True, "rn": 1, "imm": 2}),
        (0x1E8B, "subs", {"rd": 3, "set_flags": True, "rn": 1, "imm": 2}),
        (0x2B12, "cmp", {"rn": 3, "imm": 0x12}),
        (0x3312, "adds", {"rd": 3, "rn": 3, "imm": 0x12, "set_flags": True}),
        (0x3B12, "subs", {"rd": 3, "rn": 3, "imm": 0x12, "set_flags": True}),
        (0x419A, "sbcs", {"rm": 3, "set_flags": True, "rn": 2, "rd": 2}),
        (0x448B, "add", {"rm": 1, "set_flags": False, "rd": 11, "rn": 11}),
        (0x468B, "mov", {"rm": 1, "set_flags": False, "rd": 11}),
        (0xB20A, "sxth", {"rd": 2, "rm": 1}),
        (0xB24A, "sxtb", {"rd": 2, "rm": 1}),
        (0xB28A, "uxth", {"rd": 2, "rm": 1}),
        (0xB2CA, "uxtb", {"rd": 2, "rm": 1}),
        (0x58CA, "ldr_reg", {"rt": 2, "rn": 1, "rm": 3}),
    )
    for hw, mnemonic, operands in thumb16_cases:
        assert decode_thumb16(0x1002, hw) == ThumbInstruction(
            0x1002, 2, mnemonic, operands
        )

    thumb32_cases: tuple[tuple[int, int, str, dict[str, int | bool | str]], ...] = (
        (0xF3EF, 0x8209, "mrs", {"rd": 2, "sysm": 9}),
        (0xF381, 0x8811, "msr", {"rn": 1, "sysm": 0x11}),
        (0xF3AF, 0x8000, "nop", {}),
        (0xF04F, 0x0381, "mov_imm", {"rd": 3, "imm": 0x81}),
        (0xF44F, 0x4301, "mov_imm", {"rd": 3, "imm": 0x8100}),
        (0xF04F, 0x1300, "mov_imm", {"rd": 3, "imm": 0}),
        (0xF04F, 0x1301, "mov_imm", {"rd": 3, "imm": 0x00010001}),
        (0xF001, 0x0203, "and_imm", {"rd": 2, "rn": 1, "imm": 3}),
        (0xF021, 0x0203, "bic_imm", {"rd": 2, "rn": 1, "imm": 3}),
        (0xF011, 0x0F05, "tst_imm", {"rn": 1, "imm": 5}),
        (0xF042, 0x0307, "orr_imm", {"rd": 3, "rn": 2, "imm": 7}),
        (0xF8C1, 0x2014, "str_imm", {"rn": 1, "rt": 2, "imm": 20}),
        (0xF8D1, 0x2014, "ldr_imm", {"rn": 1, "rt": 2, "imm": 20}),
        (0xF853, 0x1C08, "ldr_imm", {"rn": 3, "rt": 1, "imm": -8}),
        (0xF811, 0x2C02, "ldrb_imm", {"rn": 1, "rt": 2, "imm": -2}),
        (0xF81F, 0x2C02, "other", {"first": 0xF81F, "second": 0x2C02}),
        (0xF811, 0x2D02, "other", {"first": 0xF811, "second": 0x2D02}),
        (0xF85F, 0x1C04, "other", {"first": 0xF85F, "second": 0x1C04}),
        (0xF84F, 0x1022, "other", {"first": 0xF84F, "second": 0x1022}),
        (
            0xF845,
            0x6024,
            "str_reg",
            {"rn": 5, "rt": 6, "rm": 4, "shift_amount": 2},
        ),
        (
            0xFB06,
            0x8303,
            "mla",
            {"rd": 3, "rn": 6, "rm": 3, "ra": 8},
        ),
        (
            0xFA0C,
            0xF603,
            "lsl",
            {"rd": 6, "rn": 12, "rm": 3, "set_flags": False},
        ),
        (
            0xFA31,
            0xF204,
            "lsr",
            {"rd": 2, "rn": 1, "rm": 4, "set_flags": True},
        ),
        (
            0xFA61,
            0xF203,
            "ror",
            {"rd": 2, "rn": 1, "rm": 3, "set_flags": False},
        ),
        (
            0xF000,
            0x8092,
            "b_cond",
            {"cond": "eq", "target": 0x1002 + 4 + 0x124},
        ),
        (
            0xF6FF,
            0xAF73,
            "b_cond",
            {"cond": "lt", "target": 0x1002 + 4 - 0x11A},
        ),
        (0xF841, 0x2D08, "str_pre", {"rn": 1, "rt": 2, "imm": -8}),
        (
            0xE881,
            0x00F0,
            "stmia",
            {
                "rn": 1,
                "wback": False,
                "load": False,
                "direction": "ia",
                "reglist": 0xF0,
            },
        ),
        (
            0xE8B1,
            0x00F0,
            "ldmia",
            {"rn": 1, "wback": True, "load": True, "direction": "ia", "reglist": 0xF0},
        ),
        (
            0xE901,
            0x00F0,
            "stmdb",
            {
                "rn": 1,
                "wback": False,
                "load": False,
                "direction": "db",
                "reglist": 0xF0,
            },
        ),
        (
            0xE931,
            0x00F0,
            "ldmdb",
            {"rn": 1, "wback": True, "load": True, "direction": "db", "reglist": 0xF0},
        ),
        (0xED2D, 0x8B04, "vstmdb", {"rn": 13, "first": 8, "count": 2}),
        (0xECBD, 0x8B04, "vldmia", {"rn": 13, "first": 8, "count": 2}),
        (
            0xEC92,
            0x0A11,
            "vldmia",
            {
                "rn": 2,
                "first": 0,
                "count": 17,
                "single": True,
                "wback": False,
            },
        ),
        (
            0xECD0,
            0x0A11,
            "vldmia",
            {
                "rn": 0,
                "first": 1,
                "count": 17,
                "single": True,
                "wback": False,
            },
        ),
        (
            0xEC92,
            0x0B08,
            "vldmia",
            {"rn": 2, "first": 0, "count": 4, "wback": False},
        ),
        (
            0xECD0,
            0x0B04,
            "vldmia",
            {"rn": 0, "first": 16, "count": 2, "wback": False},
        ),
        (0xECA1, 0x8B04, "vstmia", {"rn": 1, "first": 8, "count": 2}),
        (0xED31, 0x8B04, "vldmdb", {"rn": 1, "first": 8, "count": 2}),
        (0xED6D, 0x2A03, "vstmdb", {"rn": 13, "first": 5, "count": 3, "single": True}),
        (0xECFD, 0x2A03, "vldmia", {"rn": 13, "first": 5, "count": 3, "single": True}),
        (0xECA1, 0x8A10, "vstmia", {"rn": 1, "first": 16, "count": 16, "single": True}),
        (0xED31, 0x8A10, "vldmdb", {"rn": 1, "first": 16, "count": 16, "single": True}),
        (0xF3BF, 0x8F4F, "dsb", {}),
        (0xF3BF, 0x8F5F, "dmb", {}),
        (0xF3BF, 0x8F6F, "isb", {}),
        (0xF64A, 0x32CD, "movw", {"rd": 2, "imm": 0xABCD}),
        (0xF6CA, 0x32CD, "movt", {"rd": 2, "imm": 0xABCD}),
        (0xF201, 0x4234, "addw", {"rd": 2, "rn": 1, "imm": 0x434}),
        (0xF2AF, 0x0204, "other", {"first": 0xF2AF, "second": 0x0204}),
        (0xF2A1, 0x4234, "subw", {"rd": 2, "rn": 1, "imm": 0x434}),
        (0xFAB4, 0xF284, "clz", {"rd": 2, "rm": 4}),
        (0xF851, 0x2B04, "ldr_post", {"rn": 1, "rt": 2, "imm": 4}),
        (0xF7FF, 0xFFFE, "bl", {"target": 0x1002}),
        (0xF091, 0x0F01, "teq", {"rn": 1, "immediate": 1, "set_flags": True}),
        (0xF111, 0x0F01, "cmn", {"rn": 1, "immediate": 1, "set_flags": True}),
        (0xF1B1, 0x0F01, "cmp", {"rn": 1, "immediate": 1, "set_flags": True}),
        (0xF101, 0x0208, "add", {"rn": 1, "rd": 2, "immediate": 8, "set_flags": False}),
        (0xEA4F, 0x0203, "mov", {"rd": 2, "rm": 3, "set_flags": False}),
        (
            0xEB11,
            0x1253,
            "add",
            {
                "rn": 1,
                "rd": 2,
                "rm": 3,
                "shift": 1,
                "shift_amount": 5,
                "set_flags": True,
            },
        ),
    )
    for first, second, mnemonic, operands in thumb32_cases:
        assert decode_thumb32(0x1002, first, second) == ThumbInstruction(
            0x1002, 4, mnemonic, operands
        )
    assert decode_block_transfer(0x1000, 0xEA00, 0x0000) is None

    # address=0 works in decode_thumb
    zero_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(
            ElfSection(
                ".text",
                0,
                bytes.fromhex("00bf0020000010200000"),
                0x4,
                1,
            ),
        ),
        symbols=(CodeSymbol("fn0", 0, 10, thumb=True),),
        anchors=(("fn0", 0), ("sym_b", 0x2000), ("sym_a", 0x2010), ("$d", 0x2010)),
    )
    assert decode_thumb(zero_elf, 0, 2) == ThumbInstruction(0, 2, "nop", {})
    assert symbol_value_token(zero_elf, 0x2010) == "sym:sym_a"
    assert literal_pool_start(zero_elf, 0, 10) == 2
    assert literal_pool_start(zero_elf, 1, 10) == 10
    assert decode_thumb_stream(zero_elf, "fn0", 0, 10, 8, prefix="custom") == (
        ("nop:", "pool:sym:sym_b", "pool:sym:sym_a"),
        "ok",
    )

    # semantic_token edge cases for cbz, cbnz, b_cond with multiple operands, bl without target, other without first
    assert (
        semantic_token(
            zero_elf, ThumbInstruction(0, 2, "cbz", {"rn": 3, "target": 0x2010})
        )
        == "cbz:sym:sym_a:rn=3"
    )
    assert (
        semantic_token(zero_elf, ThumbInstruction(0, 2, "cbnz", {"rn": 3, "target": 0}))
        == "cbnz:0:rn=3"
    )
    assert (
        semantic_token(
            zero_elf,
            ThumbInstruction(0, 2, "b_cond", {"cond": "eq", "extra": 1, "target": 0}),
        )
        == "b_cond:0:cond=eq,extra=1"
    )
    assert semantic_token(zero_elf, ThumbInstruction(0, 4, "bl", {})) == "bl:0"
    assert (
        semantic_token(zero_elf, ThumbInstruction(0, 2, "other", {})) == "raw16:0x0000"
    )
    assert (
        semantic_token(
            zero_elf, ThumbInstruction(0, 2, "ldr_imm", {"rt": 1, "literal": 99})
        )
        == "ldr_imm:rt=1"
    )

    assert decode_expected_thumb(
        zero_elf, "fn0", 0, 2, (("nop", {}),), prefix="custom"
    ) == (
        (ThumbInstruction(0, 2, "nop", {}),),
        "ok",
    )
    assert decode_expected_thumb(
        zero_elf, "fn0", 0, 2, (("nop", {}),), max_instructions=0, prefix="custom"
    ) == (
        None,
        "custom-mismatch:fn0:0:truncated",
    )

    # Extra coverage/mutant killers for Thumb-16/32 ALU variants, literal pool, and stream limits
    t16_alu = (
        (0x4009, "ands"),
        (0x4049, "eors"),
        (0x4089, "lsls"),
        (0x40C9, "lsrs"),
        (0x4109, "asrs"),
        (0x4149, "adcs"),
        (0x4189, "sbcs"),
        (0x41C9, "rors"),
        (0x4249, "rsbs"),
        (0x4309, "orrs"),
        (0x4349, "muls"),
        (0x4389, "bics"),
        (0x43C9, "mvns"),
    )
    for hw, mnem in t16_alu:
        assert decode_thumb16(0x1000, hw) == ThumbInstruction(
            0x1000, 2, mnem, {"rm": 1, "set_flags": True, "rn": 1, "rd": 1}
        )
    assert decode_thumb16(0x1000, 0x4289).mnemonic == "cmp"
    assert decode_thumb16(0x1000, 0x42C9).mnemonic == "cmn"
    assert decode_thumb16(0x1000, 0xDF01).operands["imm"] == 1
    assert decode_thumb16(0x1000, 0xB501).operands["reglist"] == 0x101
    assert decode_thumb16(0x1000, 0xBD01).operands["reglist"] == 0x101
    assert decode_thumb16(0x1000, 0x4801).operands["literal"] == 0x1008
    assert decode_thumb16(0x1000, 0xA801).operands["imm"] == 4

    t32_dp_imm = (
        (0xF001, 0x0203, "and_imm"),
        (0xF021, 0x0203, "bic_imm"),
        (0xF061, 0x0203, "orn"),
        (0xF081, 0x0203, "eor"),
        (0xF141, 0x0203, "adc"),
        (0xF161, 0x0203, "sbc"),
        (0xF1A1, 0x0203, "sub"),
        (0xF1C1, 0x0203, "rsb"),
    )
    for first, second, mnem in t32_dp_imm:
        assert decode_thumb32(0x1000, first, second).mnemonic == mnem

    t32_dp_reg = (
        (0xEA01, 0x0203, "and"),
        (0xEA21, 0x0203, "bic"),
        (0xEA41, 0x0203, "orr"),
        (0xEA81, 0x0203, "eor"),
        (0xEBC1, 0x0203, "rsb"),
    )
    for first, second, mnem in t32_dp_reg:
        assert decode_thumb32(0x1000, first, second) == ThumbInstruction(
            0x1000,
            4,
            mnem,
            {
                "rn": 1,
                "rd": 2,
                "rm": 3,
                "shift": 0,
                "shift_amount": 0,
                "set_flags": False,
            },
        )

    # semantic_token with non-zero upper halfword, comma-joined operands, and literal pool fn: entry
    hi_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(
            ElfSection(
                ".text",
                0x10000,
                bytes.fromhex("00bfdead04000100"),
                0x4,
                1,
            ),
        ),
        symbols=(CodeSymbol("fn_hi", 0x10000, 8, thumb=True),),
        anchors=(("fn_hi", 0x10000),),
    )
    assert (
        semantic_token(
            hi_elf,
            ThumbInstruction(0x10000, 4, "other", {"first": 0x0004, "second": 0x0001}),
        )
        == "raw_addr:fn:fn_hi+0x4"
    )
    assert (
        semantic_token(
            hi_elf, ThumbInstruction(0x10000, 2, "mov_imm", {"rd": 1, "imm": 2})
        )
        == "mov_imm:imm=2,rd=1"
    )
    assert decode_thumb_stream(
        hi_elf, "fn_hi", 0x10000, 0x10002, 1, reject_unknown=True
    ) == (("nop:",), "ok")
    assert decode_thumb_stream(hi_elf, "fn_hi", 0x10002, 0x10000, 1) == (
        None,
        "profile-symbol-unbounded:fn_hi",
    )
    assert decode_thumb_stream(
        hi_elf, "fn_hi", 0x10000, 0x10004, 1, reject_unknown=True
    ) == (None, "profile-scan-limit:fn_hi")
    assert decode_thumb_stream(hi_elf, "fn_hi", 0x10004, 0x10008, 1) == (
        ("pool:fn:fn_hi+0x4",),
        "ok",
    )

    # decode_expected_thumb default max_instructions=96 boundary
    many_nops = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, b"\x00\xbf" * 97, 0x4, 1),),
    )
    assert (
        decode_expected_thumb(
            many_nops, "m", 0x1000, 0x1000 + 192, (("nop", {}),) * 96
        )[1]
        == "ok"
    )
    assert decode_expected_thumb(
        many_nops, "m", 0x1000, 0x1000 + 194, (("nop", {}),) * 97
    ) == (
        None,
        "profile-mismatch:m:96:truncated",
    )


_V1131_MPU_PENDSV_BYTES = bytes.fromhex(
    "324a10680168eff30982a1e8f00f92e8f00fa1e8f00feff30b83eff31484a1e81c40"
    "01604ff0040080f31188bff34f8fbff36f8ffdf77efa4ff0000080f31188224a1068"
    "bff35f8f21490a6822f001020a60043001681f4a116004301e491f4a04230b60b0e8"
    "f00f82e8f00f18490a6842f001020a60bff34f8f144a1068016831e91c4082f30988"
    "83f30b8884f3148831e9f00fa2e8f00f31e9f00f01607047"
)
_V1131_MPU_RESTORE_BYTES = bytes.fromhex(
    "5f4a1068bff35f8f5e490a6822f001020a60043001685c4a116004305b495c4a04230"
    "b60b0e8f00f82e8f00f55490a6842f001020a60bff34f8f514a1068016831e91c4082"
    "f3098883f30b8884f3148831e9f00fa2e8f00f31e9f00f01604ff0000080f3118870"
    "47"
)
_V1131_MPU_FPU_PENDSV_BYTES = bytes.fromhex(
    "3d4a10680168eff3098202f120021ef0100f02bfa1ec108a92ec110aa1ec110aa2f1"
    "2002a1e8f00f92e8f00fa1e8f00feff30b83eff31484a1e81c4001604ff0040080f3"
    "1188bff34f8fbff36f8ffdf74bfa4ff0000080f31188274a1068bff35f8f26490a68"
    "22f001020a6004300168234a116004302349234a04230b60b0e8f00f82e8f00f1d49"
    "0a6842f001020a60bff34f8f184a1068016831e91c4082f3098883f30b8884f31488"
    "31e9f00fa2e8f00f31e9f00f1ef0100f02bf31ed110aa2ec110a31ed108a01607047"
)
_V1131_MPU_FPU_RESTORE_BYTES = bytes.fromhex(
    "6a4a1068bff35f8f69490a6822f001020a6004300168674a116004306649674a04230"
    "b60b0e8f00f82e8f00f60490a6842f001020a60bff34f8f5c4a1068016831e91c4082"
    "f3098883f30b8884f3148831e9f00fa2e8f00f31e9f00f01604ff0000080f3118870"
    "47"
)


def test_compiled_v1131_mpu_handlers_decode_without_other_opcodes():
    cases = (
        ("mpu-pendsv", _V1131_MPU_PENDSV_BYTES),
        ("mpu-restore", _V1131_MPU_RESTORE_BYTES),
        ("mpu-fpu-pendsv", _V1131_MPU_FPU_PENDSV_BYTES),
        ("mpu-fpu-restore", _V1131_MPU_FPU_RESTORE_BYTES),
    )
    for label, blob in cases:
        elf = _image(blob)
        address, end = 0x1000, 0x1000 + len(blob)
        count = 0
        while address < end:
            decoded = decode_thumb(elf, address, end)
            assert not isinstance(decoded, str), (label, hex(address), decoded)
            assert decoded.mnemonic != "other", (label, hex(address), decoded)
            address += decoded.size
            count += 1
        assert address == end and count > 0, label
