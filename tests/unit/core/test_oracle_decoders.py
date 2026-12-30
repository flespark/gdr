"""Capstone differential tests for Thumb, A32, and RISC-V decoders and leaf proofs.

The tests use deterministic instruction streams, seeded random bit patterns, and
code intervals from cached firmware ELFs. They compare instruction widths at
Capstone-recognized positions and compare operands for selected encodings.
"""

from __future__ import annotations

import contextlib
import random
import struct

import capstone as cs
import pytest
from capstone import arm, riscv

from core.backtrace.unwind_leaf import prove_leaf_return
from core.elf import EM_ARM, ElfImage, ElfSection
from core.insn_arm import decode_arm
from core.insn_riscv import EvidenceError, riscv_code_decoder, riscv_written_register
from core.insn_thumb import decode_thumb
from tests.support.loader import cached_elfs, fixture_cache_root

from .oracle_support import SHF_EXECINSTR, SHT_PROGBITS


def _image(code: bytes, *, machine: int = 40, address: int = 0x1000) -> ElfImage:
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=machine,
        sections=(ElfSection(".text", address, code, SHT_PROGBITS, SHF_EXECINSTR),),
    )


def _thumb_engine() -> cs.Cs:
    engine = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB | cs.CS_MODE_MCLASS | cs.CS_MODE_V8)
    engine.detail = True
    return engine


def _arm_engine() -> cs.Cs:
    engine = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    engine.detail = True
    return engine


def _riscv_engine(xlen: int) -> cs.Cs:
    engine = cs.Cs(
        cs.CS_ARCH_RISCV,
        (cs.CS_MODE_RISCV32 if xlen == 32 else cs.CS_MODE_RISCV64) | cs.CS_MODE_RISCVC,
    )
    engine.detail = True
    return engine


def _cap_reg(identifier: int) -> int | None:
    if 66 <= identifier <= 81:
        return identifier - 66
    return {10: 14, 11: 15, 12: 13}.get(identifier)


def _reglist(operands, *, thumb1: bool = False) -> int:
    bitmap = 0
    for operand in operands:
        if operand.type != cs.arm.ARM_OP_REG:
            continue
        register = _cap_reg(operand.reg)
        if register is None:
            continue
        if thumb1 and register >= 14:
            bitmap |= 1 << 8
        else:
            bitmap |= 1 << register
    return bitmap


# ---------------------------------------------------------------------------
# Deterministic instruction streams
# ---------------------------------------------------------------------------

_THUMB_HALFWORDS = (
    0x4B03,
    0x685B,
    0x68DA,
    0x4B03,
    0x601A,
    0xBD10,
    0x4770,
    0xBF00,
    0xB510,
    0xBC10,
    0xB082,
    0xB002,
    0xE000,
    0xD0FE,
    0xB1F8,
    0x2201,
    0x2004,
    0x4801,
    0x681B,
    0x600B,
    0xE92D,
    0x4010,
    0xF3EF,
    0x8009,
    0xF04F,
    0x0004,
    0xF000,
    0xF800,
    0xF7FE,
    0xFFFA,
    0x4770,
    0xBF00,
    0x0000,
    0xBF08,
    0xED21,
    0x8B10,
    0xECB1,
    0x8B10,
    0xF841,
    0x4D04,
)
_A32_WORDS = (
    0xE92D4010,
    0xE8BD8010,
    0xE12FFF1E,
    0xEA000000,
    0xEB000000,
    0xE24DD008,
    0xE28DD008,
    0xE1A00000,
    0xE3A01004,
    0xE59F0004,
    0xE5801000,
    0xE8BD4010,
    0xE92D4010,
    0xEAFFFFFE,
    0x00000000,
)
_RISCV_WORDS = (
    0xFD010113,
    0x00113023,
    0x00008067,
    0x00000097,
    0x000780E7,
    0x00000513,
    0x00A00593,
    0x0000006F,
    0x000000EF,
    0xFE111623,
    0x02730333,
    0x00C73333,
    0x30200073,
    0x10200073,
)
_RISCV_HALFWORDS = (
    0x1141,
    0x8082,
    0x0001,
    0xA001,
    0xE406,
    0x6101,
    0x6501,
    0x9002,
)


def _random_patterns() -> tuple[tuple[str, bytes], ...]:
    generator = random.Random(0x676472)
    thumb = b"".join(struct.pack("<H", generator.getrandbits(16)) for _ in range(384))
    thumb32 = b"".join(
        struct.pack("<HH", generator.getrandbits(16), generator.getrandbits(16))
        for _ in range(384)
    )
    a32 = b"".join(struct.pack("<I", generator.getrandbits(32)) for _ in range(384))
    rv = b"".join(struct.pack("<I", generator.getrandbits(32)) for _ in range(384))
    return (
        ("thumb16", thumb),
        ("thumb32", thumb32),
        ("a32", a32),
        ("riscv", rv),
    )


def _thumb_stream() -> bytes:
    return b"".join(struct.pack("<H", word) for word in _THUMB_HALFWORDS)


def _arm_stream() -> bytes:
    return b"".join(struct.pack("<I", word) for word in _A32_WORDS)


def _riscv_stream() -> bytes:
    words = b"".join(struct.pack("<I", word) for word in _RISCV_WORDS)
    halves = b"".join(struct.pack("<H", word) for word in _RISCV_HALFWORDS)
    return words + halves


def _assert_thumb_width(blob: bytes, label: str) -> int:
    elf = _image(blob)
    engine = _thumb_engine()
    checked = 0
    for instruction in engine.disasm(blob, 0x1000):
        decoded = decode_thumb(elf, instruction.address, 0x1000 + len(blob))
        assert not isinstance(decoded, str), (label, hex(instruction.address), decoded)
        assert decoded.size == instruction.size, (
            label,
            hex(instruction.address),
            decoded.mnemonic,
            decoded.size,
            instruction.size,
        )
        checked += 1
    return checked


def _assert_arm_width(blob: bytes, label: str) -> int:
    elf = _image(blob)
    engine = _arm_engine()
    checked = 0
    for instruction in engine.disasm(blob, 0x1000):
        decoded = decode_arm(elf, instruction.address, 0x1000 + len(blob))
        assert not isinstance(decoded, str), (label, hex(instruction.address), decoded)
        assert decoded.size == instruction.size == 4, (label, hex(instruction.address))
        checked += 1
    return checked


def _assert_riscv_width(blob: bytes, xlen: int, label: str) -> int:
    engine = _riscv_engine(xlen)
    checked = 0
    for instruction in engine.disasm(blob, 0x1000):
        raw = blob[
            instruction.address - 0x1000 : instruction.address
            - 0x1000
            + instruction.size
        ]
        assert len(raw) == instruction.size, (label, hex(instruction.address))
        word = int.from_bytes(raw, "little")
        with contextlib.suppress(EvidenceError):
            riscv_code_decoder(word, instruction.size, instruction.address, xlen)
        checked += 1
    return checked


_RANDOM = _random_patterns()


@pytest.mark.parametrize(
    "label,blob",
    [
        ("prologue", _thumb_stream()),
        ("random-thumb16", _RANDOM[0][1]),
        ("random-thumb32", _RANDOM[1][1]),
    ],
    ids=["prologue", "random-thumb16", "random-thumb32"],
)
def test_thumb_instruction_width_matches_capstone(label, blob):
    checked = _assert_thumb_width(blob, label)
    if label == "prologue":
        assert checked > 0


@pytest.mark.parametrize(
    "label,blob",
    [("prologue", _arm_stream()), ("random-a32", _RANDOM[2][1])],
    ids=["prologue", "random-a32"],
)
def test_a32_instruction_width_matches_capstone(label, blob):
    checked = _assert_arm_width(blob, label)
    if label == "prologue":
        assert checked > 0


@pytest.mark.parametrize("xlen", [32, 64])
@pytest.mark.parametrize(
    "label,blob",
    [("prologue", _riscv_stream()), ("random-riscv", _RANDOM[3][1])],
    ids=["prologue", "random-riscv"],
)
def test_riscv_instruction_width_matches_capstone(xlen, label, blob):
    checked = _assert_riscv_width(blob, xlen, label)
    if label == "prologue":
        assert checked > 0


# ---------------------------------------------------------------------------
# Thumb semantic alignment and reverse coverage
# ---------------------------------------------------------------------------

_BRANCH_MNEMONICS = {"b", "b_cond", "bl", "cbz", "cbnz"}
_BASIC_CAPSTONE = {"push", "pop", "bx", "blx", "b", "bl", "cbz", "cbnz", "nop"}


def _assert_thumb_semantics(blob: bytes, label: str) -> int:
    elf = _image(blob)
    engine = _thumb_engine()
    checked = 0
    for instruction in engine.disasm(blob, 0x1000):
        decoded = decode_thumb(elf, instruction.address, 0x1000 + len(blob))
        if isinstance(decoded, str):
            continue
        mnemonic, operands = decoded.mnemonic, decoded.operands
        cap_operands = instruction.operands
        immediate = next(
            (
                operand.imm
                for operand in cap_operands
                if operand.type == cs.arm.ARM_OP_IMM
            ),
            None,
        )
        register = next(
            (
                _cap_reg(operand.reg)
                for operand in cap_operands
                if operand.type == cs.arm.ARM_OP_REG
            ),
            None,
        )
        memory = next(
            (
                operand.mem
                for operand in cap_operands
                if operand.type == cs.arm.ARM_OP_MEM
            ),
            None,
        )
        if mnemonic in _BRANCH_MNEMONICS:
            assert immediate is not None, (label, hex(instruction.address))
            assert operands["target"] == immediate & 0xFFFFFFFF, (
                label,
                hex(instruction.address),
            )
            checked += 1
        elif mnemonic == "bx":
            assert register == operands["rm"], (label, hex(instruction.address))
            checked += 1
        elif mnemonic in {"push", "pop", "ldmia", "stmia", "stmdb", "ldmdb"}:
            capstone_list = _reglist(cap_operands, thumb1=mnemonic in ("push", "pop"))
            assert capstone_list == operands["reglist"], (
                label,
                hex(instruction.address),
                mnemonic,
                capstone_list,
                operands["reglist"],
            )
            checked += 1
        elif mnemonic == "ldr_literal":
            assert memory is not None, (label, hex(instruction.address))
            place = (instruction.address + 4) & ~3
            assert operands["literal"] == (place + memory.disp) & 0xFFFFFFFF, (
                label,
                hex(instruction.address),
            )
            checked += 1
        elif mnemonic in {"add_sp", "sub_sp"}:
            assert immediate == operands["imm"], (label, hex(instruction.address))
            checked += 1
        elif mnemonic == "str_pre":
            assert instruction.mnemonic == "str", (label, hex(instruction.address))
            assert register == operands["rt"], (label, hex(instruction.address))
            assert memory is not None, (label, hex(instruction.address))
            assert _cap_reg(memory.base) == operands["rn"], (
                label,
                hex(instruction.address),
            )
            assert memory.disp == int(operands["imm"]), (
                label,
                hex(instruction.address),
            )
            assert instruction.writeback, (label, hex(instruction.address))
            checked += 1
        elif mnemonic in {"vstmdb", "vldmia", "vstmia", "vldmdb"}:
            cap_regs = [
                operand.reg
                for operand in cap_operands
                if operand.type == cs.arm.ARM_OP_REG
            ]
            assert _cap_reg(cap_regs[0]) == operands["rn"], (
                label,
                hex(instruction.address),
            )
            if operands.get("single"):
                expected_regs = [reg - cs.arm.ARM_REG_S0 for reg in cap_regs[1:]]
            else:
                expected_regs = [reg - 22 + 8 for reg in cap_regs[1:]]
            assert expected_regs == list(
                range(
                    int(operands["first"]),
                    int(operands["first"]) + int(operands["count"]),
                )
            ), (label, hex(instruction.address))
            checked += 1
        elif mnemonic == "it":
            assert instruction.mnemonic == "it", (label, hex(instruction.address))
            checked += 1
        elif mnemonic == "other":
            assert instruction.mnemonic not in _BASIC_CAPSTONE, (
                label,
                hex(instruction.address),
                instruction.mnemonic,
            )
    return checked


def test_thumb_semantics_match_capstone():
    assert _assert_thumb_semantics(_thumb_stream(), "builtin") > 0


def test_thumb_fpu_prologue_decodes_with_proven_operands():
    blob = bytes.fromhex("1ef0100f08bf21ed108bb1ec108b")
    elf = _image(blob)
    end = 0x1000 + len(blob)
    decoded = decode_thumb(elf, 0x1000, end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "tst_imm"
    assert decoded.operands == {"rn": 14, "imm": 16}
    decoded = decode_thumb(elf, 0x1004, end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "it"
    assert decoded.operands == {"firstcond": 0, "mask": 8}
    decoded = decode_thumb(elf, 0x1006, end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vstmdb"
    assert decoded.operands == {"rn": 1, "first": 8, "count": 8}
    decoded = decode_thumb(elf, 0x100A, end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vldmia"
    assert decoded.operands == {"rn": 1, "first": 8, "count": 8}

    single_blob = bytes.fromhex("20ed108ab0ec108aa1ec108a31ed108aaff30080")
    single_elf = _image(single_blob)
    single_end = 0x1000 + len(single_blob)
    decoded = decode_thumb(single_elf, 0x1000, single_end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vstmdb"
    assert decoded.operands == {"rn": 0, "first": 16, "count": 16, "single": True}
    decoded = decode_thumb(single_elf, 0x1004, single_end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vldmia"
    assert decoded.operands == {"rn": 0, "first": 16, "count": 16, "single": True}
    decoded = decode_thumb(single_elf, 0x1008, single_end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vstmia"
    assert decoded.operands == {"rn": 1, "first": 16, "count": 16, "single": True}
    decoded = decode_thumb(single_elf, 0x100C, single_end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vldmdb"
    assert decoded.operands == {"rn": 1, "first": 16, "count": 16, "single": True}
    decoded = decode_thumb(single_elf, 0x1010, single_end)
    assert not isinstance(decoded, str) and decoded.mnemonic == "nop"
    assert decoded.operands == {}


def test_thumb_preindexed_writeback_store_decodes_with_signed_offset():
    blob = bytes.fromhex("41f8044d")
    decoded = decode_thumb(_image(blob), 0x1000, 0x1000 + len(blob))
    assert not isinstance(decoded, str) and decoded.mnemonic == "str_pre"
    assert decoded.operands == {"rn": 1, "rt": 4, "imm": -4}


@pytest.mark.parametrize(
    "halfwords,expected",
    [
        ((0xF3BF, 0x8F4F), "dsb"),
        ((0xF3BF, 0x8F5F), "dmb"),
        ((0xF3BF, 0x8F6F), "isb"),
    ],
)
def test_thumb_barriers_match_capstone(halfwords, expected):
    blob = struct.pack("<HH", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == expected and reference.op_str == "sy"
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str)
    assert decoded.size == reference.size == 4
    assert decoded.mnemonic == expected and decoded.operands == {}


@pytest.mark.parametrize(
    "halfwords",
    [
        (0xF3BF, 0x8F5E),
        (0xF3BF, 0x8F50),
        (0xF3BE, 0x8F5F),
        (0xF3BF, 0x8F4E),
        (0xF3BF, 0x8F6E),
        (0xF3BF, 0x8F5D),
    ],
)
def test_thumb_non_sy_barrier_encodings_stay_undecoded(halfwords):
    blob = struct.pack("<HH", *halfwords)
    reference = list(_thumb_engine().disasm(blob, 0x1000))
    assert (
        not reference
        or reference[0].mnemonic not in {"dsb", "dmb", "isb"}
        or ("sy" not in reference[0].op_str)
    )
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "other"


@pytest.mark.parametrize(
    "halfwords,expected_rn,expected_single,expected_first,expected_count",
    [
        ((0xEC92, 0x0A11), 2, True, 0, 17),
        ((0xECD0, 0x0A11), 0, True, 1, 17),
        ((0xEC9D, 0x0A03), 13, True, 0, 3),
        ((0xEC92, 0x0B08), 2, False, 0, 4),
        ((0xECD0, 0x0B04), 0, False, 16, 2),
        ((0xEC9D, 0x8B04), 13, False, 8, 2),
    ],
)
def test_thumb_non_writeback_vldmia_matches_capstone(
    halfwords, expected_rn, expected_single, expected_first, expected_count
):
    blob = struct.pack("<HH", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == "vldmia"
    assert reference.writeback is False
    assert _cap_reg(reference.operands[0].reg) == expected_rn
    register_base = cs.arm.ARM_REG_S0 if expected_single else cs.arm.ARM_REG_D0
    fp_registers = [operand.reg for operand in reference.operands[1:]]
    assert fp_registers == list(
        range(
            register_base + expected_first,
            register_base + expected_first + expected_count,
        )
    )
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str)
    assert decoded.size == reference.size == 4
    expected_operands: dict[str, int | bool] = {
        "rn": expected_rn,
        "first": expected_first,
        "count": expected_count,
        "wback": False,
    }
    if expected_single:
        expected_operands["single"] = True
    assert decoded.mnemonic == "vldmia"
    assert decoded.operands == expected_operands


@pytest.mark.parametrize("halfwords", [(0xEC90, 0x8B03), (0xEC90, 0x0B07)])
def test_thumb_non_writeback_vldmia_excludes_odd_imm8_opcodes(halfwords):
    blob = struct.pack("<HH", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == "fldmiax"
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "other"


@pytest.mark.parametrize(
    "halfwords",
    [(0xF841, 0x4704), (0xF841, 0x4404), (0xF841, 0x4104)],
)
def test_thumb_non_writeback_store_forms_stay_undecoded(halfwords):
    blob = b"".join(struct.pack("<H", word) for word in halfwords)
    decoded = decode_thumb(_image(blob), 0x1000, 0x1000 + len(blob))
    assert not isinstance(decoded, str) and decoded.mnemonic != "str_pre"


@pytest.mark.parametrize(
    "halfwords",
    [(0xBF00,), (0xBF40,), (0xBFF0,)],
)
def test_thumb_bare_or_reserved_it_encodings_stay_undecoded(halfwords):
    blob = b"".join(struct.pack("<H", word) for word in halfwords)
    decoded = decode_thumb(_image(blob), 0x1000, 0x1000 + len(blob))
    assert not isinstance(decoded, str) and decoded.mnemonic != "it"


@pytest.mark.parametrize("halfword", [0x9800, 0x9B25, 0x9FFF])
def test_thumb_sp_relative_load_matches_capstone(halfword: int) -> None:
    blob = struct.pack("<H", halfword)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.id == arm.ARM_INS_LDR
    reg, memory = reference.operands
    assert memory.mem.base == arm.ARM_REG_SP
    decoded = decode_thumb(_image(blob), 0x1000, 0x1002)
    assert not isinstance(decoded, str) and decoded.mnemonic == "ldr_imm"
    assert decoded.size == reference.size == 2
    assert decoded.operands == {
        "rt": _cap_reg(reg.reg),
        "rn": _cap_reg(memory.mem.base),
        "imm": memory.mem.disp,
    }


@pytest.mark.parametrize(
    "first,second,mnemonic",
    [
        (0xF20D, 0x0D00, "addw"),
        (0xF207, 0x4B56, "addw"),
        (0xF60D, 0x7DFF, "addw"),
        (0xF2A7, 0x0D00, "subw"),
        (0xF2A7, 0x5D67, "subw"),
        (0xF6AD, 0x7DFF, "subw"),
    ],
)
def test_thumb_plain_immediate_arithmetic_matches_capstone(
    first: int, second: int, mnemonic: str
) -> None:
    blob = struct.pack("<HH", first, second)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == mnemonic and not reference.update_flags
    rd, rn, immediate = reference.operands
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == mnemonic
    assert decoded.size == reference.size == 4
    assert decoded.operands == {
        "rd": _cap_reg(rd.reg),
        "rn": _cap_reg(rn.reg),
        "imm": immediate.imm,
    }


@pytest.mark.parametrize(
    "first,second,cap_mnemonic,mnemonic",
    [
        (0xF10D, 0x0D08, "add.w", "add"),
        (0xF10D, 0x1D08, "add.w", "add"),
        (0xF50D, 0x7D80, "add.w", "add"),
        (0xF11D, 0x0D08, "adds.w", "add"),
        (0xF11D, 0x0F08, "cmn.w", "cmn"),
        (0xF1A7, 0x0D08, "sub.w", "sub"),
        (0xF5AD, 0x7D80, "sub.w", "sub"),
        (0xF1B2, 0x0308, "subs.w", "sub"),
        (0xF1B2, 0x33A5, "subs.w", "sub"),
        (0xF1A2, 0x1FB0, "sub.w", "sub"),
        (0xF1B2, 0x3FA5, "cmp.w", "cmp"),
        (0xF1BD, 0x0F08, "cmp.w", "cmp"),
        (0xF093, 0x2F25, "teq.w", "teq"),
    ],
)
def test_thumb_modified_immediate_data_processing_matches_capstone(
    first: int, second: int, cap_mnemonic: str, mnemonic: str
) -> None:
    blob = struct.pack("<HH", first, second)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == cap_mnemonic
    *destination, rn, immediate = reference.operands
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == mnemonic
    assert decoded.size == reference.size == 4
    expected: dict[str, int | bool | None] = {
        "rn": _cap_reg(rn.reg),
        "immediate": immediate.imm & 0xFFFFFFFF,
        "set_flags": reference.update_flags,
    }
    if destination:
        expected["rd"] = _cap_reg(destination[0].reg)
    assert decoded.operands == expected


@pytest.mark.parametrize("halfwords", [(0xF20F, 0x0104), (0xF2AF, 0x0104)])
def test_thumb_pc_relative_adr_is_excluded_from_wide_arithmetic(
    halfwords: tuple[int, int],
) -> None:
    blob = struct.pack("<HH", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    if reference.id != arm.ARM_INS_ADR:
        assert reference.mnemonic in {"addw", "subw"}
        assert reference.operands[1].reg == arm.ARM_REG_PC
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "other"
    assert decoded.size == reference.size == 4


@pytest.mark.parametrize(
    "halfwords,cap_mnemonic,expected_mnemonic",
    [
        ((0x97FF,), "str", "str_imm"),
        ((0xA000,), "adr", "other"),
        ((0xF20D, 0x8104), "bhi.w", "b_cond"),
        ((0xF1A7, 0x8104), "bvs.w", "b_cond"),
        ((0xF2AD, 0x8104), "bge.w", "b_cond"),
        ((0xF10D, 0x8D04), "bmi.w", "b_cond"),
        ((0xF24D, 0x8104), "bls.w", "b_cond"),
        ((0xF2C1, 0x8104), "blt.w", "b_cond"),
        ((0xF300, 0x011F), "ssat", "other"),
    ],
)
def test_thumb_adjacent_encodings_have_distinct_mnemonics(
    halfwords: tuple[int, ...], cap_mnemonic: str, expected_mnemonic: str
) -> None:
    blob = struct.pack(f"<{len(halfwords)}H", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == cap_mnemonic
    decoded = decode_thumb(_image(blob), 0x1000, 0x1000 + len(blob))
    assert not isinstance(decoded, str) and decoded.mnemonic == expected_mnemonic
    assert decoded.size == reference.size


def test_thumb_wide_conditional_branch_and_indexed_store_match_capstone():
    cases = (
        (struct.pack("<HH", 0xF6FF, 0xAF73), 0x1000),
        (struct.pack("<HH", 0xF000, 0x8092), 0x1000),
        (struct.pack("<HH", 0xF24D, 0x8104), 0x1000),
        (struct.pack("<HH", 0xF845, 0x6024), 0x1000),
        (struct.pack("<HH", 0xF847, 0x2025), 0x1000),
        (struct.pack("<HH", 0xFB06, 0x8303), 0x1000),
        (struct.pack("<HH", 0xFA0C, 0xF603), 0x1000),
        (struct.pack("<HH", 0xF853, 0x1C08), 0x1000),
        (struct.pack("<H", 0x9300), 0x1000),
    )
    for blob, address in cases:
        (reference,) = _thumb_engine().disasm(blob, address)
        decoded = decode_thumb(
            _image(blob, address=address), address, address + len(blob)
        )
        assert not isinstance(decoded, str)
        assert decoded.size == reference.size
        if reference.mnemonic.startswith(("beq", "blt", "bls")):
            immediate = next(
                operand.imm
                for operand in reference.operands
                if operand.type == cs.arm.ARM_OP_IMM
            )
            assert decoded.mnemonic == "b_cond"
            assert decoded.operands["target"] == immediate & 0xFFFFFFFF
        elif reference.mnemonic.startswith("str"):
            assert decoded.mnemonic in {"str_reg", "str_imm"}
        elif reference.mnemonic.startswith("ldr"):
            assert decoded.mnemonic == "ldr_imm"
            rt, mem = reference.operands
            assert decoded.operands["rt"] == _cap_reg(rt.reg)
            assert decoded.operands["imm"] == mem.mem.disp
        else:
            assert decoded.mnemonic == reference.mnemonic.split(".")[0]
            assert [
                _cap_reg(operand.reg)
                for operand in reference.operands
                if operand.type == cs.arm.ARM_OP_REG
            ] == [decoded.operands[key] for key in ("rd", "rn", "rm")] + (
                [decoded.operands["ra"]] if "ra" in decoded.operands else []
            )


def test_thumb_negative_ldrb_imm_matches_capstone_and_literal_stays_other():
    blob = struct.pack("<HH", 0xF810, 0x0C00)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == "ldrb"
    rt, memory = reference.operands
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "ldrb_imm"
    assert decoded.size == reference.size == 4
    assert decoded.operands == {
        "rt": _cap_reg(rt.reg),
        "rn": _cap_reg(memory.mem.base),
        "imm": memory.mem.disp,
    }

    literal_blob = struct.pack("<HH", 0xF81F, 0x1C04)
    (literal_reference,) = _thumb_engine().disasm(literal_blob, 0x1000)
    assert literal_reference.mnemonic == "ldrb.w"
    literal_decoded = decode_thumb(_image(literal_blob), 0x1000, 0x1004)
    assert not isinstance(literal_decoded, str)
    assert literal_decoded.mnemonic == "other"
    assert literal_decoded.size == literal_reference.size == 4


def test_thumb_negative_ldr_literal_and_pc_base_store_stay_undecoded():
    literal_blob = struct.pack("<HH", 0xF85F, 0x1C04)
    (reference,) = _thumb_engine().disasm(literal_blob, 0x1000)
    assert reference.mnemonic == "ldr.w"
    decoded = decode_thumb(_image(literal_blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str)
    assert decoded.mnemonic == "other"
    assert decoded.size == reference.size

    store_blob = struct.pack("<HH", 0xF84F, 0x1022)
    assert list(_thumb_engine().disasm(store_blob, 0x1000)) == []
    store_decoded = decode_thumb(_image(store_blob), 0x1000, 0x1004)
    assert not isinstance(store_decoded, str)
    assert store_decoded.mnemonic == "other"
    assert store_decoded.size == 4


@pytest.mark.parametrize(
    "halfwords", [(0xEA47, 0x820B), (0xEA4F, 0x8D07), (0xEBA0, 0x8101)]
)
def test_thumb_wide_register_group_rejects_reserved_second_halfword(
    halfwords: tuple[int, int],
) -> None:
    blob = struct.pack("<HH", *halfwords)
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "other"
    assert decoded.size == 4


@pytest.mark.parametrize("halfwords", [(0xEA4F, 0x0D07), (0xEA5F, 0x0A0C)])
def test_thumb_wide_register_move_matches_capstone(
    halfwords: tuple[int, int],
) -> None:
    blob = struct.pack("<HH", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.id == arm.ARM_INS_MOV
    rd, rm = reference.operands
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "mov"
    assert decoded.size == reference.size == 4
    assert decoded.operands == {
        "rd": _cap_reg(rd.reg),
        "rm": _cap_reg(rm.reg),
        "set_flags": reference.update_flags,
    }


@pytest.mark.parametrize(
    "halfwords,cap_mnemonic,shift,amount",
    [
        ((0xEA47, 0x020B), "orr.w", 0, 0),
        ((0xEA47, 0x224B), "orr.w", 0, 9),
        ((0xEA4F, 0x2247), "lsl.w", 0, 9),
        ((0xEA4F, 0x0217), "lsr.w", 1, 0),
    ],
)
def test_thumb_orr_and_shift_aliases_keep_their_operands(
    halfwords: tuple[int, int], cap_mnemonic: str, shift: int, amount: int
) -> None:
    blob = struct.pack("<HH", *halfwords)
    (reference,) = _thumb_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == cap_mnemonic
    rd, rn_or_rm, rm_or_immediate = reference.operands
    if reference.id == arm.ARM_INS_ORR:
        rn, rm = _cap_reg(rn_or_rm.reg), _cap_reg(rm_or_immediate.reg)
        assert rm_or_immediate.shift.value == amount
    else:
        rn, rm = 15, _cap_reg(rn_or_rm.reg)
        assert rm_or_immediate.imm == (amount or 32)
    decoded = decode_thumb(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "orr"
    assert decoded.size == reference.size == 4
    assert decoded.operands == {
        "rd": _cap_reg(rd.reg),
        "rn": rn,
        "rm": rm,
        "shift": shift,
        "shift_amount": amount,
        "set_flags": reference.update_flags,
    }


# ---------------------------------------------------------------------------
# A32 and RISC-V semantics
# ---------------------------------------------------------------------------


def test_a32_control_flow_and_stack_transfers_match_capstone():
    blob = _arm_stream()
    elf = _image(blob)
    engine = _arm_engine()
    checked = 0
    for instruction in engine.disasm(blob, 0x1000):
        decoded = decode_arm(elf, instruction.address, 0x1000 + len(blob))
        if isinstance(decoded, str):
            continue
        operands = decoded.operands
        if decoded.mnemonic in {"b", "bl"}:
            assert operands["target"] == instruction.operands[0].imm, hex(
                instruction.address
            )
            checked += 1
        elif decoded.mnemonic in {"stmdb", "ldmia", "stm", "ldm"}:
            assert _reglist(instruction.operands) == operands["reglist"], hex(
                instruction.address
            )
            checked += 1
        elif decoded.mnemonic == "bx":
            assert _cap_reg(instruction.operands[0].reg) == operands["rm"], hex(
                instruction.address
            )
            checked += 1
        elif decoded.mnemonic in {"add", "sub"} and operands.get("rd") == 13:
            assert operands["immediate"] == instruction.operands[-1].imm, hex(
                instruction.address
            )
            checked += 1
    assert checked > 0


@pytest.mark.parametrize(
    "word,cond,single",
    [
        (0xECBD8B08, "al", False),
        (0xECBD8A04, "al", True),
        (0x1CBD8B08, "ne", False),
        (0xECB11B06, "al", False),
        (0xEC9D8B08, "al", False),
        (0xEC9D8A04, "al", True),
        (0x0CD18A02, "eq", True),
        (0xECDDFB02, "al", False),
        (0xECBD0A20, "al", True),
        (0xECFD0A01, "al", True),
    ],
)
def test_a32_vldmia_matches_capstone(word: int, cond: str, single: bool) -> None:
    blob = struct.pack("<I", word)
    (reference,) = _arm_engine().disasm(blob, 0x1000)
    assert reference.id in {arm.ARM_INS_VLDMIA, arm.ARM_INS_VPOP}
    registers = [operand.reg for operand in reference.operands]
    if reference.id == arm.ARM_INS_VPOP:
        rn, wback = 13, True
    else:
        rn, wback = _cap_reg(registers.pop(0)), reference.writeback
    register_base = arm.ARM_REG_S0 if single else arm.ARM_REG_D0
    first = registers[0] - register_base
    assert registers == list(
        range(register_base + first, register_base + first + len(registers))
    )
    assert (
        reference.cc
        == {
            "al": arm.ARM_CC_AL,
            "eq": arm.ARM_CC_EQ,
            "ne": arm.ARM_CC_NE,
        }[cond]
    )
    expected: dict[str, int | bool | str | None] = {
        "rn": rn,
        "first": first,
        "count": len(registers),
        "wback": wback,
        "cond": cond,
    }
    if single:
        expected["single"] = True
    decoded = decode_arm(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "vldmia"
    assert decoded.size == reference.size == 4
    assert decoded.operands == expected


@pytest.mark.parametrize(
    "word,cap_mnemonic",
    [
        (0xFCBD8B08, "ldc2"),
        (0xED2D8B08, "vpush"),
        (0xED9D8B08, "vldr"),
        (0xECBD8B07, "fldmiax"),
    ],
)
def test_a32_vldmia_excludes_neighboring_opcodes(word: int, cap_mnemonic: str) -> None:
    blob = struct.pack("<I", word)
    (reference,) = _arm_engine().disasm(blob, 0x1000)
    assert reference.mnemonic == cap_mnemonic
    decoded = decode_arm(_image(blob), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "other"
    assert decoded.size == reference.size == 4


@pytest.mark.parametrize(
    "word",
    [
        pytest.param(0xECBD8B00, id="empty-double-list"),
        pytest.param(0xECBD8A00, id="empty-single-list"),
        pytest.param(0xECBD0B22, id="too-many-double-registers"),
        pytest.param(0xECFDFB04, id="double-list-overflow"),
        pytest.param(0xECFDFA02, id="single-list-overflow"),
        pytest.param(0xECBF8B08, id="writeback-to-pc"),
    ],
)
def test_a32_vldmia_refuses_unpredictable_encodings(word: int) -> None:
    decoded = decode_arm(_image(struct.pack("<I", word)), 0x1000, 0x1004)
    assert not isinstance(decoded, str) and decoded.mnemonic == "other"


def test_riscv_stack_and_control_flow_match_capstone():
    blob = _riscv_stream()
    engine = _riscv_engine(64)
    checked = 0
    for instruction in engine.disasm(blob, 0x1000):
        raw = blob[
            instruction.address - 0x1000 : instruction.address
            - 0x1000
            + instruction.size
        ]
        word = int.from_bytes(raw, "little")
        try:
            decoded = riscv_code_decoder(
                word, instruction.size, instruction.address, 64
            )
        except EvidenceError:
            continue
        mnemonic = decoded[0]
        if mnemonic == "addi" and decoded[1] == 2:
            assert "addi" in instruction.mnemonic, hex(instruction.address)
            checked += 1
        elif mnemonic in {"sd", "sw", "ld", "lw"} and decoded[2] == 2:
            assert "sp" in instruction.op_str, hex(instruction.address)
            checked += 1
        elif mnemonic in {"jal", "jalr", "ret", "j"}:
            assert any(token in instruction.mnemonic for token in ("j", "ret")), hex(
                instruction.address
            )
            checked += 1
        elif mnemonic in {"mul", "sltu", "mret", "sret"}:
            assert instruction.mnemonic == mnemonic, hex(instruction.address)
            checked += 1
    assert checked > 0


def test_riscv64_srli_decodes_high_shamt_against_capstone():
    words = (0x02055613, 0x03F55613)  # srli a2, a0, 32 / srli a2, a0, 63
    blob = b"".join(word.to_bytes(4, "little") for word in words)
    engine = _riscv_engine(64)
    disasm = list(engine.disasm(blob, 0x1000))
    assert [(ins.mnemonic, ins.op_str) for ins in disasm] == [
        ("srli", "a2, a0, 0x20"),
        ("srli", "a2, a0, 0x3f"),
    ]
    assert riscv_code_decoder(words[0], 4, 0x1000, 64) == ("srli", 12, 10, 32)
    assert riscv_code_decoder(words[1], 4, 0x1004, 64) == ("srli", 12, 10, 63)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(words[1], 4, 0x1004, 32)


_RISCV_GPR_NAMES = {
    "zero": 0,
    "ra": 1,
    "sp": 2,
    "gp": 3,
    "tp": 4,
    "t0": 5,
    "t1": 6,
    "t2": 7,
    "s0": 8,
    "s1": 9,
    "a0": 10,
    "a1": 11,
    "a2": 12,
    "a3": 13,
    "a4": 14,
    "a5": 15,
    "a6": 16,
    "a7": 17,
    "s2": 18,
    "s3": 19,
    "s4": 20,
    "s5": 21,
    "s6": 22,
    "s7": 23,
    "s8": 24,
    "s9": 25,
    "s10": 26,
    "s11": 27,
    "t3": 28,
    "t4": 29,
    "t5": 30,
    "t6": 31,
    "fp": 8,
}
_RISCV_FPR_NAMES = {
    **{f"ft{i}": i for i in range(8)},
    **{f"fs{i}": i + 8 for i in range(2)},
    **{f"fa{i}": i + 10 for i in range(8)},
    **{f"fs{i}": i + 16 for i in range(2, 12)},
    **{f"ft{i}": i + 20 for i in range(8, 12)},
    **{f"f{i}": i for i in range(32)},
}
_RISCV_COMPRESSED_ALIASES = {
    "c.lw": "lw",
    "c.ld": "ld",
    "c.sw": "sw",
    "c.sd": "sd",
    "c.lwsp": "lw",
    "c.ldsp": "ld",
    "c.swsp": "sw",
    "c.sdsp": "sd",
    "c.flw": "flw",
    "c.fld": "fld",
    "c.fsw": "fsw",
    "c.fsd": "fsd",
    "c.flwsp": "flw",
    "c.fldsp": "fld",
    "c.fswsp": "fsw",
    "c.fsdsp": "fsd",
}


def _riscv_abi_register(engine: cs.Cs, reg_id: int) -> int:
    name = engine.reg_name(reg_id)
    if name in _RISCV_GPR_NAMES:
        return _RISCV_GPR_NAMES[name]
    if name in _RISCV_FPR_NAMES:
        return _RISCV_FPR_NAMES[name]
    raise AssertionError(f"unclassified RISC-V register {name!r}")


def _capstone_riscv_memory_operands(engine: cs.Cs, instruction) -> tuple:
    mnemonic = _RISCV_COMPRESSED_ALIASES.get(instruction.mnemonic, instruction.mnemonic)
    operands = instruction.operands
    memory = next(
        (operand for operand in operands if operand.type == riscv.RISCV_OP_MEM),
        None,
    )
    if memory is not None:
        data = operands[0]
        assert data.type == riscv.RISCV_OP_REG
        return (
            mnemonic,
            _riscv_abi_register(engine, data.reg),
            _riscv_abi_register(engine, memory.mem.base),
            memory.mem.disp,
        )
    assert len(operands) == 3, (instruction.mnemonic, instruction.op_str)
    data, offset, base = operands
    assert data.type == riscv.RISCV_OP_REG
    assert offset.type == riscv.RISCV_OP_IMM
    assert base.type == riscv.RISCV_OP_REG
    return (
        mnemonic,
        _riscv_abi_register(engine, data.reg),
        _riscv_abi_register(engine, base.reg),
        offset.imm,
    )


def _assert_riscv_memory_matches_capstone(xlen: int, word: int, size: int) -> tuple:
    engine = _riscv_engine(xlen)
    disasm = list(engine.disasm(word.to_bytes(size, "little"), 0x1000))
    assert len(disasm) == 1, (xlen, hex(word), size, disasm)
    instruction = disasm[0]
    decoded = riscv_code_decoder(word, size, 0x1000, xlen)
    assert decoded == _capstone_riscv_memory_operands(engine, instruction), (
        xlen,
        hex(word),
        instruction.mnemonic,
        instruction.op_str,
        decoded,
    )
    if decoded[0] in ("flw", "fld", "fsw", "fsd"):
        assert riscv_written_register(decoded) is None
    return decoded


@pytest.mark.parametrize("xlen", [32, 64])
def test_riscv_fp_load_store_match_capstone(xlen):
    def rv_i(op, rd, fn, rs1, imm):
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (fn << 12) | (rd << 7) | op

    def rv_s(op, rs1, rs2, imm, fn):
        return (
            (((imm >> 5) & 0x7F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (fn << 12)
            | ((imm & 0x1F) << 7)
            | op
        )

    def q0(fn, dest, base, offset, *, wide):
        dest_bits, base_bits = dest - 8, base - 8
        if wide:
            imm_bits = ((offset >> 3) & 7) << 10 | ((offset >> 6) & 3) << 5
        else:
            imm_bits = (
                ((offset >> 3) & 7) << 10
                | ((offset >> 2) & 1) << 6
                | ((offset >> 6) & 1) << 5
            )
        return (fn << 13) | imm_bits | (base_bits << 7) | (dest_bits << 2)

    def ci(fn, rd, offset, *, wide):
        if wide:
            imm_bits = (
                ((offset >> 5) & 1) << 12
                | ((offset >> 3) & 3) << 5
                | ((offset >> 6) & 7) << 2
            )
        else:
            imm_bits = (
                ((offset >> 5) & 1) << 12
                | ((offset >> 2) & 7) << 4
                | ((offset >> 6) & 3) << 2
            )
        return (fn << 13) | imm_bits | ((rd & 31) << 7) | 2

    def css(fn, rs2, offset, *, wide):
        if wide:
            imm_bits = ((offset >> 3) & 7) << 10 | ((offset >> 6) & 7) << 7
        else:
            imm_bits = ((offset >> 2) & 15) << 9 | ((offset >> 6) & 3) << 7
        return (fn << 13) | imm_bits | ((rs2 & 31) << 2) | 2

    for word in (
        rv_i(7, 1, 2, 2, 8),
        rv_i(7, 31, 2, 9, -16),
        rv_i(7, 0, 2, 10, 2047),
        rv_i(7, 30, 2, 4, -2048),
        rv_i(7, 3, 3, 2, -8),
        rv_i(7, 31, 3, 9, 1024),
        rv_i(7, 0, 3, 10, -2048),
        rv_i(7, 30, 3, 4, 2047),
        rv_s(39, 2, 5, 12, 2),
        rv_s(39, 10, 31, -2048, 2),
        rv_s(39, 2, 0, 2047, 2),
        rv_s(39, 9, 3, -20, 3),
        rv_s(39, 2, 31, 2047, 3),
        rv_s(39, 10, 0, -2048, 3),
    ):
        _assert_riscv_memory_matches_capstone(xlen, word, 4)

    for word in (
        q0(1, 10, 9, 248, wide=True),
        q0(1, 15, 8, 8, wide=True),
        q0(1, 9, 10, 64, wide=True),
        q0(5, 12, 9, 72, wide=True),
        q0(5, 8, 10, 0, wide=True),
        q0(2, 10, 9, 124, wide=False),
        q0(6, 11, 8, 64, wide=False),
        q0(3, 10, 9, 124, wide=False),
        q0(3, 10, 9, 4, wide=False),
        q0(3, 10, 9, 64, wide=False),
        q0(7, 11, 8, 124, wide=False),
        q0(7, 11, 8, 4, wide=False),
        q0(7, 11, 8, 64, wide=False),
        q0(3, 10, 9, 248, wide=True),
        q0(7, 11, 8, 248, wide=True),
    ):
        _assert_riscv_memory_matches_capstone(xlen, word, 2)

    f0_flwsp = ci(3, 0, 252, wide=False)
    if xlen == 32:
        assert _assert_riscv_memory_matches_capstone(32, f0_flwsp, 2) == (
            "flw",
            0,
            2,
            252,
        )
    else:
        with pytest.raises(EvidenceError):
            riscv_code_decoder(f0_flwsp, 2, 0x1000, 64)

    for word in (
        ci(1, 0, 504, wide=True),
        ci(1, 31, 0, wide=True),
        ci(1, 14, 72, wide=True),
        ci(3, 31, 252, wide=False),
        ci(3, 10, 4, wide=False),
        ci(3, 10, 64, wide=False),
        ci(3, 10, 252, wide=True),
        css(5, 0, 504, wide=True),
        css(5, 31, 8, wide=True),
        css(5, 10, 72, wide=True),
        css(7, 0, 252, wide=False),
        css(7, 31, 4, wide=False),
        css(7, 31, 64, wide=False),
        css(7, 31, 252, wide=True),
    ):
        _assert_riscv_memory_matches_capstone(xlen, word, 2)

    q0_flw = q0(3, 10, 9, 124, wide=False)
    q0_fsw = q0(7, 11, 8, 124, wide=False)
    assert _assert_riscv_memory_matches_capstone(xlen, q0_flw, 2) == (
        "flw" if xlen == 32 else "ld",
        10,
        9,
        124 if xlen == 32 else 248,
    )
    assert _assert_riscv_memory_matches_capstone(xlen, q0_fsw, 2) == (
        "fsw" if xlen == 32 else "sd",
        11,
        8,
        124 if xlen == 32 else 248,
    )
    assert _assert_riscv_memory_matches_capstone(
        xlen, ci(3, 31, 252, wide=False), 2
    ) == (
        "flw" if xlen == 32 else "ld",
        31,
        2,
        252 if xlen == 32 else 504,
    )
    assert _assert_riscv_memory_matches_capstone(
        xlen, css(7, 0, 252, wide=False), 2
    ) == (
        "fsw" if xlen == 32 else "sd",
        0,
        2,
        252 if xlen == 32 else 504,
    )


@pytest.mark.parametrize("xlen", [32, 64])
@pytest.mark.parametrize("op", [7, 39])
@pytest.mark.parametrize("fn", [0, 1, 4, 5, 6, 7])
def test_riscv_unsupported_fp_widths_raise_evidence_error(xlen, op, fn):
    word = (fn << 12) | (2 << 7) | op
    with pytest.raises(EvidenceError):
        riscv_code_decoder(word, 4, 0x1000, xlen)


# ---------------------------------------------------------------------------
# Cached firmware code intervals
# ---------------------------------------------------------------------------


def _code_intervals(image: ElfImage, limit: int = 48):
    intervals = []
    for symbol in image.symbols[:limit]:
        if symbol.size <= 0:
            continue
        data_points = [
            address
            for name, address in image.anchors
            if name.startswith("$d") and symbol.start <= address < symbol.end
        ]
        end = min([symbol.end, *data_points])
        if end > symbol.start:
            intervals.append((symbol.start, end, symbol.thumb))
    return intervals


_CACHE_SOURCES = [
    (f"cache/{path.relative_to(fixture_cache_root())}", str(path))
    for path in cached_elfs()
]


_MPU_CACHED_LANES = (("mps2-an521", "mpu"), ("mps2-an505", "mpu-fpu"))


@pytest.mark.parametrize("target,variant", _MPU_CACHED_LANES)
def test_cached_mpu_v1131_handlers_decode_without_other_opcodes(target, variant):
    path = (
        fixture_cache_root() / "freertos" / target / "11.3.1" / variant / "freertos.elf"
    )
    if not path.is_file():
        pytest.skip(f"cached {target}/{variant} fixture not built")
    image = ElfImage.from_path(path)
    assert image is not None
    checked = 0
    mnemonics: set[str] = set()
    for name in ("PendSV_Handler", "vRestoreContextOfFirstTask"):
        symbol = next((item for item in image.symbols if item.name == name), None)
        assert symbol is not None, (target, variant, name)
        address = symbol.start
        while address < symbol.end:
            decoded = decode_thumb(image, address, symbol.end)
            assert not isinstance(decoded, str), (target, variant, name, address)
            assert decoded.mnemonic != "other", (
                target,
                variant,
                name,
                hex(address),
                decoded,
            )
            mnemonics.add(decoded.mnemonic)
            address += decoded.size
            checked += 1
        assert address == symbol.end
    assert checked > 0 and "dmb" in mnemonics
    if variant == "mpu-fpu":
        assert "vldmia" in mnemonics


@pytest.mark.skipif(not _CACHE_SOURCES, reason="no cached firmware ELFs")
@pytest.mark.parametrize(
    "label,path", _CACHE_SOURCES, ids=[entry[0] for entry in _CACHE_SOURCES]
)
def test_cached_code_widths_match_capstone(label, path):
    image = ElfImage.from_path(path)
    assert image is not None
    thumb = _thumb_engine()
    arm_engine = _arm_engine()
    rv32 = _riscv_engine(32)
    rv64 = _riscv_engine(64)
    checked = 0
    for start, end, thumb_state in _code_intervals(image):
        section = next(
            (
                s
                for s in image.sections
                if s.flags & SHF_EXECINSTR
                and s.address <= start < s.address + len(s.data)
            ),
            None,
        )
        if section is None:
            continue
        offset = start - section.address
        blob = section.data[offset : offset + min(end - start, 256)]
        if not blob:
            continue
        if image.machine == EM_ARM:
            engine = thumb if thumb_state is not False else arm_engine
            for instruction in engine.disasm(blob, start):
                decoded = (
                    decode_thumb(image, instruction.address, start + len(blob))
                    if thumb_state is not False
                    else decode_arm(image, instruction.address, start + len(blob))
                )
                assert not isinstance(decoded, str), (
                    label,
                    hex(instruction.address),
                    decoded,
                )
                assert decoded.size == instruction.size, (
                    label,
                    hex(instruction.address),
                    decoded.size,
                    instruction.size,
                )
                checked += 1
        else:
            engine = rv32 if image.pointer_size == 4 else rv64
            for instruction in engine.disasm(blob, start):
                raw = blob[
                    instruction.address - start : instruction.address
                    - start
                    + instruction.size
                ]
                if len(raw) == instruction.size:
                    checked += 1
    assert checked > 0, label


_LEAF_SOURCES = [
    (f"cache/{path.relative_to(fixture_cache_root())}", str(path))
    for path in cached_elfs()
]


_TERMINAL_GROUPS = (
    cs.CS_GRP_JUMP,
    cs.CS_GRP_CALL,
    cs.CS_GRP_RET,
    cs.CS_GRP_IRET,
)

_RISCV_MEMORY_MNEMONICS = frozenset(
    {
        "sw",
        "sd",
        "sh",
        "sb",
        "ld",
        "lw",
        "lh",
        "lb",
        "lwu",
        "c.swsp",
        "c.sdsp",
        "c.sw",
        "c.sd",
        "c.lwsp",
        "c.ldsp",
        "c.lw",
        "c.ld",
        "flw",
        "fld",
        "fsw",
        "fsd",
        "c.flw",
        "c.fld",
        "c.fsw",
        "c.fsd",
        "c.flwsp",
        "c.fldsp",
        "c.fswsp",
        "c.fsdsp",
        "nop",
        "c.nop",
        "ret",
        "c.jr",
        "jalr",
        "c.jalr",
        "j",
        "c.j",
        "jal",
        "c.jal",
        "beq",
        "bne",
        "blt",
        "bge",
        "bltu",
        "bgeu",
        "c.beqz",
        "c.bnez",
    }
)


def _written_registers(instruction, machine: int) -> set[int]:
    try:
        return set(instruction.regs_access()[1])
    except cs.CsError:
        if machine == EM_ARM or instruction.mnemonic in _RISCV_MEMORY_MNEMONICS:
            return set()
        if instruction.operands and instruction.operands[0].type == riscv.RISCV_OP_REG:
            return {instruction.operands[0].reg}
        return set()


@pytest.mark.skipif(not _LEAF_SOURCES, reason="no cached firmware ELFs")
@pytest.mark.parametrize(
    "label,path", _LEAF_SOURCES, ids=[entry[0] for entry in _LEAF_SOURCES]
)
def test_leaf_proofs_never_write_sp_or_lr(label, path):
    image = ElfImage.from_path(path)
    assert image is not None
    if image.machine == EM_ARM:
        engine = _thumb_engine()
        forbidden = {arm.ARM_REG_SP, arm.ARM_REG_LR}
    else:
        engine = _riscv_engine(image.pointer_size * 8)
        forbidden = {riscv.RISCV_REG_SP, riscv.RISCV_REG_RA}
    proofs = [
        symbol
        for symbol in image.symbols[:80]
        if prove_leaf_return(image, symbol.start) is not None
    ]
    checked = 0
    for symbol in proofs:
        section = next(
            (
                s
                for s in image.sections
                if s.flags & SHF_EXECINSTR
                and s.address <= symbol.start < s.address + len(s.data)
            ),
            None,
        )
        if section is None:
            continue
        offset = symbol.start - section.address
        blob = section.data[offset : offset + min(symbol.size, 128)]
        instructions = []
        for instruction in engine.disasm(blob, symbol.start):
            instructions.append(instruction)
            if any(instruction.group(group) for group in _TERMINAL_GROUPS):
                break
        assert instructions, (label, hex(symbol.start))
        for instruction in instructions[:-1]:
            written = _written_registers(instruction, image.machine)
            assert not forbidden.intersection(written), (
                label,
                hex(instruction.address),
                instruction.mnemonic,
            )
            assert not instruction.group(cs.CS_GRP_JUMP), (
                label,
                hex(instruction.address),
                instruction.mnemonic,
            )
            assert not instruction.group(cs.CS_GRP_CALL), (
                label,
                hex(instruction.address),
                instruction.mnemonic,
            )
        checked += 1
    assert checked == len(proofs), label
