"""Instruction-derived leaf rules preserve bounds and metadata failure guards."""

from __future__ import annotations

from dataclasses import replace

import pytest

from core.backtrace.unwind import SeedFrame, UnwindMetadata, unwind_chain
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable
from core.backtrace.unwind_leaf import (
    MAX_LEAF_BYTES,
    MAX_LEAF_INSTRUCTIONS,
    MAX_LEAF_SYMBOLS,
    prove_leaf_return,
)
from core.elf import CodeSymbol, ElfImage, ElfSection, _parse_code_symbols
from tests.unit.core.test_cpus import _attributes
from tests.unit.core.test_unwind import _cfi_bytes, _cfi_metadata, _elf, _Memory


def _image(
    code=b"\x80\xf3\x10\x88\x70\x47",
    *,
    zero=False,
    thumb: bool | None = True,
    isa="armv7-m",
):
    riscv = isa.startswith("riscv")
    attributes = _attributes(
        b"riscv" if riscv else b"aeabi",
        [(5, "rv64imac" if isa == "riscv64" else "rv32imac"), (4, 16)]
        if riscv
        else [(6, 10), (7, ord("A") if isa == "armv7-a" else ord("M"))],
    )
    parsed = ElfImage.from_bytes(
        _elf(
            is_64=isa == "riscv64",
            endian="little",
            machine=243 if riscv else 40,
            sections=[
                (".text", 0x1000, code + bytes(0x400 - len(code)), 1, 6),
                (
                    ".riscv.attributes" if riscv else ".ARM.attributes",
                    0,
                    attributes,
                    0x70000003,
                    0,
                ),
            ],
        )
    )
    assert parsed is not None
    symbol = CodeSymbol("vendor_neutral_leaf", 0x1000, 0 if zero else len(code), thumb)
    return replace(
        parsed,
        symbols=(CodeSymbol("caller", 0x1100, 0x20, thumb),)
        if zero
        else (
            symbol,
            CodeSymbol("caller", 0x1100, 0x20, thumb),
        ),
        zero_size_functions=(symbol,) if zero else (),
    )


@pytest.mark.parametrize("zero", [False, True])
def test_thumb_leaf_proof_needs_no_port_name_or_added_cfi(zero):
    proof = prove_leaf_return(_image(zero=zero), 0x1004)
    assert proof is not None and proof.return_register == 14
    assert proof.clobbered == ()
    assert "preserves SP" in " ".join(proof.evidence)
    assert "vendor_neutral_leaf" in " ".join(proof.evidence)


@pytest.mark.parametrize(
    "code",
    [
        b"\x80\xb4\x70\x47",
        b"\x80\xbc\x70\x47",
        b"\x00\xf0\x00\xf8\x70\x47",
        b"\x00\xe0\x70\x47",
        b"\x80\xf3\x08\x88\x70\x47",
        b"\x80\xf3\x09\x88\x70\x47",
        b"\x80\xf3\x14\x88\x70\x47",
        b"\xef\xf3\x10\x8e\x70\x47",
        b"\x00\x47",
        b"\x00\xbf",
    ],
)
def test_thumb_calls_stack_changes_lr_writes_and_unknown_paths_are_not_leaf_proofs(
    code,
):
    assert prove_leaf_return(_image(code), 0x1000) is None


def test_instruction_boundaries_symbol_state_and_prefix_writes_are_preserved():
    assert prove_leaf_return(_image(), 0x1002) is None
    assert prove_leaf_return(_image(thumb=False), 0x1004) is None
    assert prove_leaf_return(replace(_image(), symbols=()), 0x1004) is None
    proof = prove_leaf_return(_image(b"\xef\xf3\x10\x80\x72\xb6\x70\x47"), 0x1006)
    assert proof is not None and proof.clobbered == (0,)


@pytest.mark.parametrize("isa", ["riscv32", "riscv64"])
def test_riscv_scalar_leaf_is_proven_independently_of_a_vendor_port(isa):
    proof = prove_leaf_return(
        _image(b"\x13\x05\x10\x00\x67\x80\x00\x00", thumb=None, isa=isa), 0x1004
    )
    assert proof is not None and proof.return_register == 1 and proof.clobbered == (10,)
    assert (
        prove_leaf_return(
            _image(b"\x13\x01\xc1\xff\x67\x80\x00\x00", thumb=None, isa=isa), 0x1004
        )
        is None
    )
    assert (
        prove_leaf_return(_image(b"\x73\x00\x20\x30", thumb=None, isa=isa), 0x1000)
        is None
    )


def test_arm_instruction_state_uses_the_function_marker_not_cpu_family():
    image = _image(bytes.fromhex("00000fe11eff2fe1"), thumb=False, isa="armv7-a")
    proof = prove_leaf_return(image, 0x1004)
    assert proof is not None and proof.clobbered == (0,)
    assert (
        prove_leaf_return(
            replace(image, symbols=(replace(image.symbols[0], thumb=None),)), 0x1004
        )
        is None
    )


def test_leaf_and_cfi_chain_share_the_normal_bounds_depth_and_pc_checks():
    metadata = replace(_cfi_metadata(_cfi_bytes(start=0x1100)), elf=_image(zero=True))
    memory = _Memory({0x2044: (0x1200).to_bytes(4, "little")})
    seed = SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1105}, root_pc=0x1200)
    result = unwind_chain(
        seed,
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
        allow_frame_pointer=False,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "leaf"),
        (0x1200, "cfi"),
    ]
    assert result.complete and result.frames[1].evidence
    limited = unwind_chain(
        seed, metadata, read=memory, max_depth=2, stack_low=0x2000, stack_high=0x2100
    )
    assert limited.truncated and limited.stop_reason == "max-depth"


def test_leaf_return_never_reuses_a_missing_or_clobbered_register():
    metadata = UnwindMetadata.from_elf(_image())
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert (
        result.stop_reason == "leaf-return-address-missing" and len(result.frames) == 1
    )


def test_leaf_rules_cannot_override_unknown_or_damaged_cfi_coverage():
    metadata = UnwindMetadata.from_elf(_image())
    broken = CfiTable((), address_size=4, endian="little", error="cfi-malformed-fde")
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        replace(metadata, cfi_tables=(broken,)),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert result.stop_reason == "cfi-malformed-fde" and len(result.frames) == 1


def test_generic_labels_cannot_hide_a_stack_changing_prefix():
    image = replace(
        _image(b"\x80\xb4\x70\x47", zero=True), anchors=(("inner_label", 0x1002),)
    )
    assert prove_leaf_return(image, 0x1002) is None


def test_elf_parser_retains_zero_size_function_type_and_thumb_state():
    import struct

    strings = b"\0leaf\0inner\0"
    functions = struct.pack("<IIIBBH", 1, 0x1001, 0, 0x12, 0, 3)
    functions += struct.pack("<IIIBBH", 6, 0x1003, 0, 0x10, 0, 3)
    data = functions + strings
    headers = [
        (0, 0, 0, 0, 0, 0, 0),
        (0, 2, 0, 0, 0, 32, 2),
        (0, 3, 0, 0, 32, len(strings), 0),
        (0, 1, 6, 0x1000, 0, 4, 0),
    ]
    sized, anchors, zero = _parse_code_symbols(
        data, headers, is_64=False, endian="little", machine=40, section_count=4
    )
    assert sized == () and zero == (CodeSymbol("leaf", 0x1000, 0, True),)
    assert anchors == (("leaf", 0x1000), ("inner", 0x1002))


def test_leaf_clobber_reason_survives_into_the_caller_cfa(monkeypatch):
    metadata = UnwindMetadata.from_elf(_image(b"\xef\xf3\x10\x80\x70\x47"))
    table = CfiTable((), address_size=4, endian="little")
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _table, pc: CfiRow(CfaRule(0, 0)) if pc == 0x1103 else None,
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {0: 0x2080, 13: 0x2040, 14: 0x1104}),
        replace(metadata, cfi_tables=(table,)),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert [frame.method for frame in result.frames] == ["seed", "leaf"]
    assert result.stop_reason == "leaf-register-unavailable"


def test_truncated_ehabi_table_cannot_enable_an_instruction_leaf():
    image = _image()
    image = replace(
        image,
        sections=(
            *image.sections,
            ElfSection(".ARM.exidx", 0x1500, b"\0", 0, 0x70000001),
        ),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        UnwindMetadata.from_elf(image),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert result.stop_reason == "ehabi-truncated-table" and len(result.frames) == 1


def test_thumb1_mov_nop_allows_leaf_proof_while_lr_sp_pc_movs_reject():
    # mov r8, r8 (0x46C0) ; bx lr (0x4770)
    proof = prove_leaf_return(_image(b"\xc0\x46\x70\x47"), 0x1002)
    assert proof is not None
    assert proof.return_register == 14
    assert proof.clobbered == (8,)
    assert prove_leaf_return(_image(b"\x86\x46\x70\x47"), 0x1002) is None  # mov lr, r0
    assert prove_leaf_return(_image(b"\x85\x46\x70\x47"), 0x1002) is None  # mov sp, r0
    assert prove_leaf_return(_image(b"\x87\x46\x70\x47"), 0x1002) is None  # mov pc, r0


def _halfwords(*values: int) -> bytes:
    return b"".join(value.to_bytes(2, "little") for value in values)


def _words_le(*values: int) -> bytes:
    return b"".join(value.to_bytes(4, "little") for value in values)


def _rv_r(op: int, fn: int, rd: int, rs1: int, rs2: int, funct7: int = 0) -> bytes:
    return _words_le(op | fn << 12 | rd << 7 | rs1 << 15 | rs2 << 20 | funct7 << 25)


def _rv_i(op: int, fn: int, rd: int, rs1: int, imm: int, funct6: int = 0) -> bytes:
    return _words_le(op | fn << 12 | rd << 7 | rs1 << 15 | imm << 20 | funct6 << 26)


def _rv_s(op: int, fn: int, rs1: int, rs2: int) -> bytes:
    return _words_le(op | fn << 12 | rs1 << 15 | rs2 << 20)


def test_leaf_span_guards_refuse_unsized_ambiguous_and_unescorted_symbols():
    assert (MAX_LEAF_INSTRUCTIONS, MAX_LEAF_BYTES, MAX_LEAF_SYMBOLS) == (32, 128, 65536)
    oversized = tuple(
        CodeSymbol("leaf", 0x1000, 2, True) for _ in range(MAX_LEAF_SYMBOLS + 1)
    )
    assert prove_leaf_return(replace(_image(), symbols=oversized), 0x1000) is None
    ambiguous = (
        CodeSymbol("leaf", 0x1000, 6, True),
        CodeSymbol("alias", 0x1000, 8, True),
    )
    assert prove_leaf_return(replace(_image(), symbols=ambiguous), 0x1004) is None
    conflicting = (
        CodeSymbol("leaf", 0x1000, 0, True),
        CodeSymbol("leaf", 0x1000, 0, None),
    )
    assert (
        prove_leaf_return(
            replace(_image(zero=True), zero_size_functions=conflicting), 0x1004
        )
        is None
    )
    assert prove_leaf_return(_image(zero=True), 0x0FFE) is None
    attributes_only = replace(_image(zero=True), sections=_image().sections[1:])
    assert prove_leaf_return(attributes_only, 0x1004) is None


def test_thumb_step_admits_every_scalar_class_in_one_straight_line_path():
    code = _halfwords(
        0xBF00,  # nop
        0xB661,  # cpsie f
        0xB671,  # cpsid f
        0xF3BF,
        0x8F4F,  # dsb
        0xF3BF,
        0x8F6F,  # isb
        0x6001,  # str r1, [r0]
        0xF380,
        0x8810,  # msr apsr_nzcvq, r0 (sysm 16)
        0xF380,
        0x8811,  # msr apsr_g, r0 (sysm 17)
        0xF380,
        0x8812,  # msr apsr_nzcvqg, r0 (sysm 18)
        0xF380,
        0x8813,  # msr apsr, r0 (sysm 19)
        0xF3EF,
        0x8014,  # mrs r0, control
        0x4608,  # mov r0, r1
        0x2008,  # movs r0, #8
        0xF040,
        0x0001,  # orr r0, r0, #1
        0x4801,  # ldr r0, [pc, #4]
        0x6803,  # ldr r3, [r0]
        0x4770,  # bx lr
    )
    proof = prove_leaf_return(_image(code), 0x1000)
    assert proof is not None and proof.return_register == 14
    assert proof.clobbered == (0, 3)
    assert proof.evidence == (
        "instruction leaf armv7-m vendor_neutral_leaf [0x1000,0x1032) preserves SP and returns via r14",
    )


@pytest.mark.parametrize(
    "code",
    [
        _halfwords(0xD1FE, 0x4770),
        _halfwords(0x4718, 0x4770),
        _halfwords(0xF380, 0x8814, 0x4770),
        _halfwords(0xF3EF, 0x8D14, 0x4770),
        _halfwords(0xF3EF, 0x8E14, 0x4770),
        _halfwords(0xF3EF, 0x8F14, 0x4770),
        _halfwords(0xDE00, 0x4770),
    ],
    ids=["b-cond", "bx-r3", "msr-sysm", "mrs-sp", "mrs-lr", "mrs-pc", "other"],
)
def test_thumb_step_refuses_predication_unknown_and_wide_writes(code):
    assert prove_leaf_return(_image(code), 0x1000) is None


def test_arm_step_admits_every_scalar_class_in_one_straight_line_path():
    code = _words_le(
        0xE1A00002,  # mov r0, r2
        0xE0010002,  # and r0, r1, r2
        0xE0210002,  # eor r0, r1, r2
        0xE0410002,  # sub r0, r1, r2
        0xE0610002,  # rsb r0, r1, r2
        0xE0810002,  # add r0, r1, r2
        0xE0A10002,  # adc r0, r1, r2
        0xE0C10002,  # sbc r0, r1, r2
        0xE0E10002,  # rsc r0, r1, r2
        0xE1810002,  # orr r0, r1, r2
        0xE1C10002,  # bic r0, r1, r2
        0xE1E00002,  # mvn r0, r2
        0xE2000001,  # and r0, r0, #1
        0xE3C00001,  # bic r0, r0, #1
        0xE320F000,  # nop
        0xE10F0000,  # mrs r0, cpsr
        0xF1080000,  # cpsie i
        0xF10C0000,  # cpsid i
        0xE1500002,  # cmp r0, r2
        0xE1700002,  # cmn r0, r2
        0xE1100002,  # tst r0, r2
        0xE1300002,  # teq r0, r2
        0xE12FFF1E,  # bx lr
    )
    proof = prove_leaf_return(_image(code, thumb=False, isa="armv7-a"), 0x1000)
    assert proof is not None and proof.return_register == 14
    assert proof.clobbered == (0,)
    assert proof.evidence == (
        "instruction leaf armv7-a vendor_neutral_leaf [0x1000,0x105c) preserves SP and returns via r14",
    )


@pytest.mark.parametrize(
    "word",
    [
        0x10000000,
        0xE12FFF13,
        0xE10FD000,
        0xE10FE000,
        0xE10FF000,
        0xF1000000,
        0xF1040000,
        0xE1A0F000,
        0xE5900000,
    ],
    ids=[
        "cond-ne",
        "bx-r3",
        "mrs-sp",
        "mrs-lr",
        "mrs-pc",
        "cps-mode",
        "cps-interrupt-mode",
        "mov-pc",
        "unmatched",
    ],
)
def test_arm_step_refuses_predication_unknown_and_wide_writes(word):
    code = _words_le(word, 0xE12FFF1E)
    assert prove_leaf_return(_image(code, thumb=False, isa="armv7-a"), 0x1000) is None


def _riscv_path(isa: str) -> tuple[bytes, tuple[int, ...]]:
    wide = isa == "riscv64"
    code = _halfwords(0x0001)  # c.nop
    code += _rv_i(19, 0, 10, 0, 16)  # addi a0, x0, 16
    code += _rv_i(19, 0, 0, 0, 4)  # addi x0, x0, 4
    code += _rv_i(19, 0, 11, 0, 1)  # addi a1, x0, 1
    code += _rv_i(19, 7, 12, 0, 3)  # andi a2, x0, 3
    code += _rv_i(19, 4, 13, 0, 7)  # xori a3, x0, 7
    code += _rv_i(19, 1, 14, 0, 1)  # slli a4, x0, 1
    code += _rv_i(19, 5, 15, 0, 1)  # srli a5, x0, 1
    code += _rv_s(35, 2, 2, 10)  # sw a0, 0(sp)
    code += _rv_i(115, 1, 0, 5, 0x300)  # csrw mstatus, t0
    code += _rv_i(115, 2, 0, 5, 0x300)  # csrs mstatus, t0
    code += _rv_i(115, 2, 16, 0, 0x300)  # csrr a6, mstatus
    code += _rv_i(3, 2, 17, 2, 0)  # lw a7, 0(sp)
    if wide:
        code += _halfwords(0x8401)  # c.srai s0, 1
        code += _rv_s(35, 3, 2, 10)  # sd a0, 0(sp)
        code += _rv_i(3, 3, 17, 2, 0)  # ld a7, 0(sp)
        code += _rv_i(27, 0, 25, 0, 4)  # addiw s9, x0, 4
        code += _rv_i(19, 5, 26, 0, 1)  # srli s10, x0, 1
    code += _rv_r(51, 0, 18, 0, 0)  # add s2, x0, x0
    code += _rv_r(51, 0, 19, 0, 0, funct7=0b0100000)  # sub s3, x0, x0
    code += _rv_r(51, 4, 20, 0, 0)  # xor s4, x0, x0
    code += _rv_r(51, 6, 21, 0, 0)  # or s5, x0, x0
    code += _rv_r(51, 7, 22, 0, 0)  # and s6, x0, x0
    code += _rv_i(55, 0, 23, 0, 1)  # lui s7, 0x1
    code += _rv_i(23, 0, 24, 0, 0)  # auipc s8, 0
    code += _words_le(0x00008067)  # ret
    clobbered = tuple(range(10, 25)) if not wide else (8, *range(10, 27))
    return code, clobbered


@pytest.mark.parametrize("isa", ["riscv32", "riscv64"])
def test_riscv_step_admits_every_scalar_class_in_one_straight_line_path(isa):
    code, clobbered = _riscv_path(isa)
    proof = prove_leaf_return(_image(code, thumb=None, isa=isa), 0x1000)
    assert proof is not None and proof.return_register == 1
    assert proof.clobbered == clobbered


@pytest.mark.parametrize("isa", ["riscv32", "riscv64"])
def test_riscv_step_refuses_truncated_unreadable_and_unsupported_words(isa):
    truncated = _image(_halfwords(0x0003), thumb=None, isa=isa)
    assert prove_leaf_return(truncated, 0x1000) is None
    unsupported = _image(_words_le(0x0000007F), thumb=None, isa=isa)
    assert prove_leaf_return(unsupported, 0x1000) is None
    image = _image(b"\x01", thumb=None, isa=isa)
    narrow = replace(
        image,
        sections=(ElfSection(".text", 0x1000, b"\x01", 6, 1), *image.sections[1:]),
        symbols=(CodeSymbol("leaf", 0x1000, 1, None),),
        zero_size_functions=(),
    )
    assert prove_leaf_return(narrow, 0x1000) is None


def test_leaf_span_must_stay_inside_executable_bytes_and_the_step_budget():
    beyond = replace(
        _image(),
        symbols=(CodeSymbol("leaf", 0x1000, 0x500, True), _image().symbols[1]),
    )
    assert prove_leaf_return(beyond, 0x1000) is None
    budget = _halfwords(*([0xBF00] * MAX_LEAF_INSTRUCTIONS), 0x4770)
    assert prove_leaf_return(_image(budget), 0x1000) is None
    assert prove_leaf_return(_image(_halfwords(*([0xBF00] * 31), 0x4770)), 0x1000)


def test_a_half_decoded_trailing_instruction_stops_every_isa_scan():
    assert prove_leaf_return(_image(_halfwords(0xBF00) + b"\x70"), 0x1000) is None
    arm = _image(_words_le(0xE320F000) + b"\x00\x00", thumb=False, isa="armv7-a")
    assert prove_leaf_return(arm, 0x1000) is None
    riscv = _image(_words_le(0x00000013) + b"\x00" * 3, thumb=None, isa="riscv32")
    assert prove_leaf_return(riscv, 0x1000) is None


def _zero_sized_image(code=b"\x00\xbf\x70\x47", **kwargs) -> ElfImage:
    image = _image(code, zero=True, **kwargs)
    return replace(
        image,
        symbols=(CodeSymbol("caller", 0x1100, 0x20, image.symbols[0].thumb),),
    )


def test_zero_size_leaf_span_uses_the_enclosing_symbols_and_anchors():
    assert prove_leaf_return(_zero_sized_image(), 0x1000) is not None
    assert prove_leaf_return(_zero_sized_image(), 0x1002) is not None
    assert (
        prove_leaf_return(
            replace(_zero_sized_image(), anchors=(("inner", 0x1002),)), 0x1000
        )
        is not None
    )
    assert (
        prove_leaf_return(
            replace(_zero_sized_image(), anchors=(("$d", 0x1002),)), 0x1000
        )
        is None
    )
    assert (
        prove_leaf_return(
            replace(_zero_sized_image(), anchors=(("$d", 0x1000),)), 0x1000
        )
        is not None
    )


def test_zero_size_leaf_span_stops_at_the_next_function_symbol():
    image = _zero_sized_image(_halfwords(0xBF00, 0xBF00, 0x4770, 0x4770))
    image = replace(
        image,
        symbols=(*image.symbols, CodeSymbol("next", 0x1002, 0x20, True)),
    )
    assert prove_leaf_return(image, 0x1000) is None
    assert prove_leaf_return(image, 0x1006) is None


def test_leaf_span_prefers_the_executable_section_over_overlapping_data():
    image = _image()
    decoy = ElfSection(".rodata", 0x1000, image.sections[0].data + bytes(0x400), 1, 1)
    shadowed = replace(image, sections=(decoy, *image.sections))
    proof = prove_leaf_return(shadowed, 0x1000)
    assert proof is not None and proof.return_register == 14


def test_leaf_symbol_table_limit_is_inclusive():
    at_limit = tuple(
        CodeSymbol("leaf", 0x1000, 6, True) for _ in range(MAX_LEAF_SYMBOLS)
    )
    assert prove_leaf_return(replace(_image(), symbols=at_limit), 0x1004) is not None


def test_covering_leaf_span_is_the_one_that_owns_the_pc():
    code = _halfwords(0xBF00, 0x4770, 0xBF00, 0x4770)
    image = replace(
        _image(code),
        symbols=(
            CodeSymbol("leaf", 0x1000, 4, True),
            CodeSymbol("caller", 0x1004, 4, True),
        ),
    )
    proof = prove_leaf_return(image, 0x1004)
    assert proof is not None and proof.clobbered == ()


def test_leaf_span_must_begin_and_end_inside_executable_bytes():
    code = _halfwords(0xBF00, 0x4770)
    image = _image(code)
    exact = replace(
        image,
        sections=(ElfSection(".text", 0x1000, code, 6, 1), *image.sections[1:]),
    )
    assert prove_leaf_return(exact, 0x1000) is not None
    gap = replace(
        exact,
        sections=(
            ElfSection(".text", 0x1000, code, 6, 1),
            ElfSection(".tail", 0x1005, b"\xbf\x00", 6, 1),
            *image.sections[1:],
        ),
        symbols=(CodeSymbol("leaf", 0x1000, 6, True),),
        zero_size_functions=(),
    )
    assert prove_leaf_return(gap, 0x1000) is not None


def test_armv7a_thumb_functions_use_the_thumb_step():
    proof = prove_leaf_return(_image(_halfwords(0xBF00, 0x4770), isa="armv7-a"), 0x1000)
    assert proof is not None and proof.return_register == 14


def test_a_big_endian_image_cannot_use_instruction_leaf_evidence():
    assert prove_leaf_return(replace(_image(), endian="big"), 0x1000) is None


@pytest.mark.parametrize(
    "word",
    [0xE1A0D000, 0xE1A0E000],
    ids=["mov-sp", "mov-lr"],
)
def test_arm_step_refuses_stack_and_link_register_writes(word):
    code = _words_le(word, 0xE12FFF1E)
    assert prove_leaf_return(_image(code, thumb=False, isa="armv7-a"), 0x1000) is None


def test_riscv_step_reports_the_exact_width_it_proved():
    from core.backtrace.unwind_leaf import _riscv_step

    assert _riscv_step(
        _image(b"\x01\x00", thumb=None, isa="riscv32"), 0x1000, 0x1002
    ) == (
        2,
        None,
        False,
    )
    four = _image(_words_le(0x00008067), thumb=None, isa="riscv32")
    assert _riscv_step(four, 0x1000, 0x1002) is None
    branch = _image(_rv_r(99, 0, 0, 0, 0), thumb=None, isa="riscv32")
    assert _riscv_step(branch, 0x1000, 0x1004) is None
    for register in (0, 1, 2, 3):
        addi = _rv_i(19, 0, register, 0, 4)
        expected = None if register in (1, 2) else (4, register or None, False)
        assert (
            _riscv_step(_image(addi, thumb=None, isa="riscv32"), 0x1000, 0x1004)
            == expected
        )
    csrs = _rv_i(115, 2, 0, 5, 0x300)
    assert _riscv_step(_image(csrs, thumb=None, isa="riscv32"), 0x1000, 0x1004) == (
        4,
        None,
        False,
    )
