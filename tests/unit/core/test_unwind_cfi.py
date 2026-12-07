"""Binary-format regression vectors for the supported DWARF CFI subset."""

from __future__ import annotations

import struct

import pytest

import core.backtrace.unwind_cfi as cfi
from core.backtrace.unwind_cfi import CfaRule, CfiRow, RegisterRule
from core.elf import (
    DW_EH_PE_ABSPTR,
    DW_EH_PE_ALIGNED,
    DW_EH_PE_INDIRECT,
    DW_EH_PE_PCREL,
    DW_EH_PE_SDATA2,
    DW_EH_PE_SDATA4,
    DW_EH_PE_SDATA8,
    DW_EH_PE_SLEB128,
    DW_EH_PE_TEXTREL,
    DW_EH_PE_UDATA2,
    DW_EH_PE_UDATA4,
    DW_EH_PE_UDATA8,
    DW_EH_PE_ULEB128,
    Endian,
)


def _run(
    blob,
    *,
    target=None,
    initial=None,
    endian: Endian = "little",
    code_alignment: int = 1,
    data_alignment: int = -4,
    address_size: int = 4,
    **kwargs,
):
    row = initial or CfiRow(CfaRule(13, 0))
    return cfi._run_cfi(
        blob,
        row,
        location=0x1000,
        target=target,
        code_alignment=code_alignment,
        data_alignment=data_alignment,
        address_size=address_size,
        endian=endian,
        cie_row=row,
        max_steps=kwargs.get("max_steps", 1000),
    )


def _run_row(blob, *, target=None, initial=None, **kwargs) -> CfiRow:
    row = _run(blob, target=target, initial=initial, **kwargs)
    assert isinstance(row, CfiRow)
    return row


@pytest.mark.parametrize(
    "blob,register,kind,value",
    [
        (b"\x8e\x02", 14, "offset", -8),
        (b"\x05\x0e\x02", 14, "offset", -8),
        (b"\x05\x80\x01\x03", 128, "offset", -12),
        (b"\x11\x0e\x7e", 14, "offset", 8),
        (b"\x14\x0e\x02", 14, "val_offset", -8),
        (b"\x15\x0e\x7e", 14, "val_offset", 8),
        (b"\x07\x0e", 14, "undefined", 0),
        (b"\x08\x0e", 14, "same", 0),
        (b"\x2f\x0e\x02", 14, "offset", 8),
    ],
)
def test_register_rules_use_the_specified_operand_signedness(
    blob, register, kind, value
):
    row = _run_row(blob)
    assert row.registers[register].kind == kind
    assert row.registers[register].value == value


@pytest.mark.parametrize(
    "blob,register,offset",
    [
        (b"\x0c\x07\x10", 7, 16),
        (b"\x0d\x07", 7, 0),
        (b"\x0e\x10", 13, 16),
        (b"\x12\x07\x7e", 7, 8),
        (b"\x13\x7d", 13, 12),
    ],
)
def test_cfa_rules_are_distinct_from_register_restore(blob, register, offset):
    row = _run_row(blob)
    assert (row.cfa.register, row.cfa.offset) == (register, offset)


def test_register_copy_and_restore_and_remember_state():
    initial = CfiRow(CfaRule(13, 4), {14: RegisterRule("offset", -4)})
    assert _run_row(b"\x09\x04\x05").registers[4].register == 5
    for restore in (b"\xce", b"\x06\x0e"):
        row = _run_row(b"\x8e\x03" + restore, initial=initial)
        assert row.registers[14] == initial.registers[14]
    for restore in (b"\xc4", b"\x06\x04"):
        assert 4 not in _run_row(b"\x84\x03" + restore).registers
    row = _run_row(b"\x0a\x0e\x20\x0b", initial=initial)
    assert row.cfa == initial.cfa


@pytest.mark.parametrize(
    "advance", [b"\x44", b"\x02\x04", b"\x03\x04\x00", b"\x04\x04\x00\x00\x00"]
)
def test_location_advance_changes_only_subsequent_rows(advance):
    blob = advance + b"\x0e\x08"
    assert _run_row(blob, target=0x1003).cfa.offset == 0
    assert _run_row(blob, target=0x1004).cfa.offset == 8


@pytest.mark.parametrize(
    "blob,reason",
    [
        (b"\x80", "cfi-truncated-uleb"),
        (b"\x05", "cfi-truncated-uleb"),
        (b"\x05\x80", "cfi-truncated-uleb"),
        (b"\x05\x0e", "cfi-truncated-uleb"),
        (b"\x05\x0e\x80", "cfi-truncated-uleb"),
        (b"\x01", "cfi-truncated-set-loc"),
        (b"\x02", "cfi-truncated-advance"),
        (b"\x03\x01", "cfi-truncated-advance"),
        (b"\x04\x01", "cfi-truncated-advance"),
        (b"\x0b", "cfi-state-stack-underflow"),
        (b"\x07", "cfi-truncated-uleb"),
        (b"\x08", "cfi-truncated-uleb"),
        (b"\x09", "cfi-truncated-uleb"),
        (b"\x09\x04", "cfi-truncated-uleb"),
        (b"\x0c", "cfi-truncated-uleb"),
        (b"\x0c\x0d", "cfi-truncated-uleb"),
        (b"\x0d", "cfi-truncated-uleb"),
        (b"\x0e", "cfi-truncated-uleb"),
        (b"\x11", "cfi-truncated-uleb"),
        (b"\x11\x0e", "cfi-truncated-sleb"),
        (b"\x12", "cfi-truncated-uleb"),
        (b"\x12\x0d", "cfi-truncated-sleb"),
        (b"\x13", "cfi-truncated-sleb"),
        (b"\x06", "cfi-truncated-uleb"),
        (b"\x14", "cfi-truncated-uleb"),
        (b"\x14\x0e", "cfi-truncated-uleb"),
        (b"\x2e", "cfi-truncated-uleb"),
        (b"\x2f", "cfi-truncated-uleb"),
        (b"\x2f\x0e", "cfi-truncated-uleb"),
        (b"\x0f", "cfi-truncated-uleb"),
        (b"\x0f\x01", "cfi-truncated-expression"),
        (b"\x10", "cfi-truncated-uleb"),
        (b"\x10\x0e", "cfi-truncated-uleb"),
        (b"\x10\x0e\x01", "cfi-truncated-expression"),
        (b"\x16", "cfi-truncated-uleb"),
        (b"\x16\x0e\x01", "cfi-truncated-expression"),
        (b"\x17", "cfi-opcode-unsupported"),
    ],
)
def test_malformed_instructions_fail_with_specific_reasons(blob, reason):
    assert _run(blob) == reason


def test_cfi_budgets_and_nops(monkeypatch):
    assert isinstance(_run(b"\x00\x2e\x01"), CfiRow)
    assert _run(b"\x00\x00", max_steps=1) == "cfi-opcode-limit"
    monkeypatch.setattr(cfi, "MAX_STATE_DEPTH", 1)
    assert _run(b"\x0a\x0a") == "cfi-state-stack-limit"
    assert _run(b"", initial=CfiRow()) == "cfi-no-cfa"
    assert _run(b"", initial=CfiRow(CfaRule(error="bad-cfa"))) == "bad-cfa"


def _section(
    *,
    version=4,
    dwarf64=False,
    eh=False,
    endian: Endian = "little",
    augmentation=b"",
    aug_data=b"",
    instructions=b"\x0e\x08",
):
    width = 8 if dwarf64 else 4
    address_size = 8 if dwarf64 else 4

    def unit(body):
        length = len(body).to_bytes(width, endian)
        return (b"\xff" * 4 if dwarf64 else b"") + length + body

    identifier = 0 if eh else (1 << (8 * width)) - 1
    cie = identifier.to_bytes(width, endian) + bytes([version]) + augmentation + b"\x00"
    if version == 4:
        cie += bytes([address_size, 0])
    cie += b"\x01\x7c\x0e"
    if augmentation.startswith(b"z"):
        cie += bytes([len(aug_data)]) + aug_data
    cie += b"\x0c\x0d\x00"
    cie = unit(cie)
    id_position = len(cie) + (12 if dwarf64 else 4)
    ref = id_position if eh else 0
    body = ref.to_bytes(width, endian)
    body += (0x1000).to_bytes(address_size, endian) + (0x80).to_bytes(
        address_size, endian
    )
    if augmentation.startswith(b"z"):
        body += b"\x00"
    return cie + unit(body + instructions)


@pytest.mark.parametrize("version", [1, 3, 4])
@pytest.mark.parametrize("dwarf64", [False, True])
@pytest.mark.parametrize("endian", ["little", "big"])
def test_debug_frame_versions_and_dwarf64_identifiers(version, dwarf64, endian):
    table = cfi.parse_cfi_section(
        _section(version=version, dwarf64=dwarf64, endian=endian),
        section_address=0,
        address_size=8 if dwarf64 else 4,
        endian=endian,
        is_eh_frame=False,
    )
    assert table and table.error is None
    assert table.address_size == (8 if dwarf64 else 4)
    assert table.endian == endian
    assert table.row_for(0x1004).cfa.offset == 8
    assert table.row_for(0x2000) is None


def test_eh_frame_augmentation_and_pcrel_fde():
    cie_body = b"\x00" * 4 + b"\x01zR\x00\x01\x7c\x0e\x01\x1b\x0c\x0d\x00"
    cie = struct.pack("<I", len(cie_body)) + cie_body
    pointer_position = len(cie) + 8
    body = struct.pack("<IiI", len(cie) + 4, 0x1000 - (0x4000 + pointer_position), 0x80)
    body += b"\x00\x0e\x08"
    table = cfi.parse_cfi_section(
        cie + struct.pack("<I", len(body)) + body,
        section_address=0x4000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
    )
    assert table.row_for(0x1004).cfa.offset == 8


def _eh_section(
    *,
    encoding,
    start,
    length,
    address_size=4,
    signed_start=False,
    instructions=b"\x0e\x08",
):
    cie_body = (
        b"\x00" * 4
        + b"\x03"
        + b"zR\x00"
        + b"\x01"
        + b"\x7c"
        + b"\x0e"
        + b"\x01"
        + bytes([encoding])
        + b"\x0c\x0d\x00"
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body
    fde_id_offset = len(cie) + 4
    body = struct.pack("<I", fde_id_offset)
    body += int(start).to_bytes(address_size, "little", signed=signed_start)
    body += int(length).to_bytes(address_size, "little")
    body += b"\x00" + instructions
    return cie + struct.pack("<I", len(body)) + body


@pytest.mark.parametrize(
    "address_size,encoding,start,length,signed_start,error",
    [
        (4, 0x03, 0xFFFFFF80, 0x80, False, None),
        (4, 0x03, 0xFFFFFF80, 0x81, False, "cfi-fde-range-invalid"),
        (4, 0x03, 0xFFFFFFFF, 1, False, None),
        (4, 0x03, 0xFFFFFFFF, 2, False, "cfi-fde-range-invalid"),
        (4, 0x0B, -8, 1, True, "cfi-fde-pointer-unavailable"),
        (8, 0x04, 2**64 - 0x80, 0x80, False, None),
        (8, 0x04, 2**64 - 0x80, 0x81, False, "cfi-fde-range-invalid"),
        (8, 0x0C, -8, 1, True, "cfi-fde-pointer-unavailable"),
    ],
)
def test_fde_start_and_range_stay_inside_the_address_space(
    address_size, encoding, start, length, signed_start, error
):
    blob = _eh_section(
        encoding=encoding,
        start=start,
        length=length,
        address_size=address_size,
        signed_start=signed_start,
    )
    table = cfi.parse_cfi_section(
        blob,
        section_address=0,
        address_size=address_size,
        endian="little",
        is_eh_frame=True,
    )
    if error is not None:
        assert table.error == error
        return
    assert table.error is None
    assert table.row_for(start) is not None


@pytest.mark.parametrize(
    "encoding,size,signed",
    [
        (0, 4, False),
        (2, 2, False),
        (3, 4, False),
        (4, 8, False),
        (10, 2, True),
        (11, 4, True),
        (12, 8, True),
    ],
)
def test_fixed_encoded_pointers_are_not_accidentally_aligned(encoding, size, signed):
    value = -12 if signed else 12
    data = b"!" + value.to_bytes(size, "little", signed=signed)
    context = cfi.EncodedPointerContext(
        data_base=0x3000, text_base=0x2000, function_base=0x1000
    )
    for application, base in (
        (0, 0),
        (0x10, 0x4001),
        (0x20, 0x2000),
        (0x30, 0x3000),
        (0x40, 0x1000),
    ):
        result = cfi._decode_encoded_pointer(
            data,
            1,
            len(data),
            encoding=encoding | application,
            address_size=4,
            endian="little",
            section_address=0x4000,
            context=context,
        )
        if signed and application == 0:
            assert result is None
        else:
            assert result == (base + value, len(data))
    assert (
        cfi._decode_encoded_pointer(
            data,
            1,
            len(data) - 1,
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=0,
        )
        is None
    )


@pytest.mark.parametrize(
    "address_size,encoding,value,base,section_address,expected",
    [
        (4, 0x33, b"\xff\xff\xff\xff", 1, 0, None),
        (4, 0x33, b"\xf0\xff\xff\xff", 0x20, 0, None),
        (4, 0x33, b"\xef\xff\xff\xff", 0x10, 0, (0xFFFFFFFF, 4)),
        (4, 0x3B, b"\xff\xff\xff\xff", 1, 0, (0, 4)),
        (4, 0x3B, b"\xfe\xff\xff\xff", 1, 0, None),
        (4, 0x1B, b"\xf4\xff\xff\xff", 0, 0x4001, (0x3FF5, 4)),
        (4, 0x13, b"\xff\xff\xff\xff", 0, 0, (0xFFFFFFFF, 4)),
        (4, 0x13, b"\xff\xff\xff\xff", 0, 1, None),
        (8, 0x34, b"\xff" * 8, 1, 0, None),
        (8, 0x34, (2**64 - 2).to_bytes(8, "little"), 1, 0, (2**64 - 1, 8)),
        (8, 0x3C, b"\xff" * 8, 1, 0, (0, 8)),
        (8, 0x3C, b"\xfe" + b"\xff" * 7, 1, 0, None),
    ],
)
def test_encoded_pointer_base_and_offset_stay_inside_the_address_space(
    address_size, encoding, value, base, section_address, expected
):
    context = cfi.EncodedPointerContext(data_base=base)
    result = cfi._decode_encoded_pointer(
        value,
        0,
        len(value),
        encoding=encoding,
        address_size=address_size,
        endian="little",
        section_address=section_address,
        context=context,
    )
    assert result == expected


@pytest.mark.parametrize(
    "address_size,pointer,result",
    [
        (4, 0xFFFFFFFC, 0x2000),
        (4, 0xFFFFFFFD, None),
        (8, 2**64 - 8, 0x2000),
        (8, 2**64 - 7, None),
    ],
)
def test_indirect_pointer_read_stays_inside_the_address_space(
    address_size, pointer, result
):
    calls = []

    def read(address, size):
        calls.append((address, size))
        return (0x2000).to_bytes(size, "little")

    context = cfi.EncodedPointerContext(read=read)
    decoded = cfi._decode_encoded_pointer(
        int(pointer).to_bytes(address_size, "little"),
        0,
        address_size,
        encoding=0x83 if address_size == 4 else 0x84,
        address_size=address_size,
        endian="little",
        section_address=0,
        context=context,
    )
    if result is None:
        assert decoded is None and calls == []
    else:
        assert decoded == (result, address_size)
        assert calls == [(pointer, address_size)]


@pytest.mark.parametrize(
    "encoding,data,value", [(1, b"\x81\x01", 129), (9, b"\x7e", None), (0xFF, b"", 0)]
)
def test_variable_pointer_encodings(encoding, data, value):
    expected = None if value is None else (value, len(data))
    assert (
        cfi._decode_encoded_pointer(
            data,
            0,
            len(data),
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=0,
        )
        == expected
    )


@pytest.mark.parametrize("encoding", [0x20, 0x40, 0x80, 0x60, 0x07])
def test_unknown_bases_and_indirection_are_rejected(encoding):
    assert (
        cfi._decode_encoded_pointer(
            b"\x00" * 8,
            0,
            8,
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=0,
        )
        is None
    )


@pytest.mark.parametrize("encoding", [0x23, 0x33, 0x43])
def test_non_pc_relative_pointer_without_a_context_is_rejected(encoding):
    assert (
        cfi._decode_encoded_pointer(
            b"\x10\x00\x00\x00",
            0,
            4,
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=0,
        )
        is None
    )


def test_alignment_uses_virtual_address_and_personality_pointer_width():
    data = b"___" + (0x1234).to_bytes(4, "little")
    assert cfi._decode_encoded_pointer(
        data,
        0,
        len(data),
        encoding=0x50,
        address_size=4,
        endian="little",
        section_address=0x4001,
    ) == (0x1234, 7)
    assert cfi._encoded_pointer_skip(b"0" * 8, 0, 0, 8, address_size=8) == 8
    for encoding in (1, 9):
        assert cfi._encoded_pointer_skip(b"\x01", 0, encoding, 1) == 1
        assert cfi._encoded_pointer_skip(b"\x80", 0, encoding, 1) is None
    assert cfi._encoded_pointer_skip(b"", 0, 0xFF, 0) == 0
    assert cfi._encoded_pointer_skip(b"", 0, 7, 0) is None


@pytest.mark.parametrize("eh", [False, True])
def test_cie_initial_failure_keeps_known_fde_coverage(eh):
    blob = _section(eh=eh).replace(b"\x0c\x0d\x00", b"\x0f\x0d\x00", 1)
    table = cfi.parse_cfi_section(
        blob, section_address=0, address_size=4, endian="little", is_eh_frame=eh
    )
    assert table.row_for(0x1004).error == "cfi-truncated-expression"
    assert table.row_for(0x2000) is None and table.error is None


@pytest.mark.parametrize("eh", [False, True])
def test_unknown_cie_is_not_silent_absence(eh):
    blob = bytearray(_section(eh=eh))
    fde_start = int.from_bytes(blob[:4], "little") + 4
    blob[fde_start + 4 : fde_start + 8] = b"\xfe\xff\xff\xff"
    table = cfi.parse_cfi_section(
        bytes(blob), section_address=0, address_size=4, endian="little", is_eh_frame=eh
    )
    assert table.error == "cfi-cie-missing"
    assert table.row_for(0x1004) is None


def test_known_fde_with_truncated_augmentation_keeps_range():
    blob = bytearray(_section(eh=True, augmentation=b"zR", aug_data=b"\x00"))
    fde_start = int.from_bytes(blob[:4], "little") + 4
    blob[fde_start + 16] = 0x7F
    table = cfi.parse_cfi_section(
        bytes(blob),
        section_address=0,
        address_size=4,
        endian="little",
        is_eh_frame=True,
    )
    assert table.row_for(0x1004).error == "cfi-malformed-fde"
    assert table.row_for(0x2000) is None and table.error is None


@pytest.mark.parametrize(
    "augmentation,aug_data,reason",
    [
        (b"zX", b"", "cfi-augmentation-unsupported"),
        (b"zL", b"", "cfi-malformed-cie"),
        (b"eh", b"", "cfi-augmentation-unsupported"),
    ],
)
def test_augmentation_failures_are_retained(augmentation, aug_data, reason):
    table = cfi.parse_cfi_section(
        _section(eh=True, augmentation=augmentation, aug_data=aug_data),
        section_address=0,
        address_size=4,
        endian="little",
        is_eh_frame=True,
    )
    assert table.error == reason


def test_budget_and_truncation_do_not_hide_valid_independent_ranges(monkeypatch):
    blob = _section()
    table = cfi.parse_cfi_section(
        blob + b"!",
        section_address=0,
        address_size=4,
        endian="little",
        is_eh_frame=False,
    )
    assert table.error == "cfi-truncated-length"
    assert table.row_for(0x1004).error is None
    monkeypatch.setattr(cfi, "MAX_FDE_COUNT", 0)
    limited = cfi.parse_cfi_section(
        blob, section_address=0, address_size=4, endian="little", is_eh_frame=False
    )
    assert limited.error == "cfi-record-limit"


def _cie_section(body, *, endian: Endian = "little", dwarf64=False, eh=False):
    width = 8 if dwarf64 else 4
    identifier = (0 if eh else (1 << (8 * width)) - 1).to_bytes(width, endian)
    payload = identifier + body
    prefix = b"\xff" * 4 if dwarf64 else b""
    return prefix + len(payload).to_bytes(width, endian) + payload


def _parse_debug_frame(
    data: bytes, *, endian: Endian = "little", address_size: int = 4
) -> cfi.CfiTable:
    return cfi.parse_cfi_section(
        data,
        section_address=0,
        address_size=address_size,
        endian=endian,
        is_eh_frame=False,
    )


def _parse_eh_frame(data: bytes) -> cfi.CfiTable:
    return cfi.parse_cfi_section(
        data, section_address=0, address_size=4, endian="little", is_eh_frame=True
    )


def _eh_cie(augmentation=b"zR", aug_data=b"\x1b", instructions=b"\x0c\x0d\x00"):
    body = b"\x00" * 4 + b"\x01" + augmentation + b"\x00" + b"\x01\x7c\x0e"
    if augmentation.startswith(b"z"):
        body += bytes([len(aug_data)]) + aug_data
    body += instructions
    return struct.pack("<I", len(body)) + body


def _eh_fde(unit_start, body, *, cie_offset=0):
    payload = struct.pack("<I", unit_start + 4 - cie_offset) + body
    return struct.pack("<I", len(payload)) + payload


def _indexed_table(data: bytes) -> cfi.CfiTable:
    index = cfi.EhFrameHdr(
        hdr_address=0,
        eh_frame_address=0,
        eh_frame_ptr_encoding=0,
        fde_count_encoding=0,
        table_encoding=0,
        fde_count=0,
        starts=(),
        fde_addresses=(),
    )
    return cfi.CfiTable(
        (),
        address_size=4,
        endian="little",
        eh_frame_hdr=index,
        eh_frame_data=data,
        eh_frame_address=0,
    )


def test_set_loc_rebases_the_running_location_with_section_endianness():
    for endian in ("little", "big"):
        blob = b"\x01" + (0x2100).to_bytes(4, endian) + b"\x02\x08\x0e\x08"
        assert _run_row(blob, target=0x2108, endian=endian).cfa.offset == 8
        assert _run_row(blob, target=0x2107, endian=endian).cfa.offset == 0
    jump_past_the_target = (
        b"\x01" + (0x3000).to_bytes(4, "little") + b"\x02\x08\x0e\x08"
    )
    assert _run_row(jump_past_the_target, target=0x2108).cfa.offset == 0


@pytest.mark.parametrize(
    "cfa",
    [CfaRule(register=13, expression=b"\x00"), CfaRule(offset=4, expression=b"\x00")],
)
def test_cfa_expression_rules_forbid_a_register_or_offset(cfa):
    assert _run(b"", initial=CfiRow(cfa)) == "cfi-cfa-rule-invalid"


def test_cfa_expression_rule_is_accepted_alone():
    row = _run_row(b"\x0f\x01\x9c")
    assert row.cfa == CfaRule(expression=b"\x9c")
    assert row.registers == {}


@pytest.mark.parametrize("encoding", [DW_EH_PE_ULEB128, DW_EH_PE_SLEB128])
def test_truncated_variable_length_pointers_are_rejected(encoding):
    assert (
        cfi._decode_encoded_pointer(
            b"\x80",
            0,
            1,
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=0,
        )
        is None
    )


@pytest.mark.parametrize(
    "encoding,section_address,text_base",
    [
        (DW_EH_PE_TEXTREL | DW_EH_PE_SDATA4, 0, 1 << 32),
        (DW_EH_PE_PCREL | DW_EH_PE_SDATA4, 1 << 32, None),
    ],
)
def test_pointer_bases_outside_the_address_space_are_rejected(
    encoding, section_address, text_base
):
    context = (
        None if text_base is None else cfi.EncodedPointerContext(text_base=text_base)
    )
    assert (
        cfi._decode_encoded_pointer(
            b"\x00\x00\x00\x00",
            0,
            4,
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=section_address,
            context=context,
        )
        is None
    )


def test_eh_fde_with_a_variable_length_start_pointer_is_malformed():
    cie = _eh_cie(aug_data=bytes([DW_EH_PE_ULEB128]))
    table = _parse_eh_frame(cie + _eh_fde(len(cie), b"\x81\x01" + b"\x00" * 4))
    assert table.error == "cfi-malformed-fde"
    assert not table


def test_eh_fde_truncated_after_its_start_pointer_is_malformed():
    cie = _eh_cie()
    table = _parse_eh_frame(cie + _eh_fde(len(cie), b"\x00\x00\x00\x00"))
    assert table.error == "cfi-malformed-fde"
    assert not table


def test_debug_frame_fde_without_a_range_is_malformed():
    blob = _cie_section(b"\x01\x00\x01\x7c\x0e") + struct.pack("<II", 4, 0)
    table = _parse_debug_frame(blob)
    assert table.error == "cfi-malformed-fde"
    assert not table


@pytest.mark.parametrize("start,length", [(0, 0x10), (0x1000, 0)])
def test_zero_address_and_zero_length_fdes_are_ignored(start, length):
    blob = _cie_section(b"\x01\x00\x01\x7c\x0e") + struct.pack(
        "<IIII", 12, 0, start, length
    )
    table = _parse_debug_frame(blob)
    assert table.error is None
    assert not table
    assert table.row_for(start) is None


def test_eh_fde_with_truncated_augmentation_keeps_its_range_error():
    cie = _eh_cie(augmentation=b"z", aug_data=b"")
    body = (0x1000).to_bytes(4, "little") + (0x80).to_bytes(4, "little") + b"\x80"
    table = _parse_eh_frame(cie + _eh_fde(len(cie), body))
    assert table.error is None
    assert table.row_for(0x1004).error == "cfi-malformed-fde"
    assert table.row_for(0x2000) is None


@pytest.mark.parametrize(
    "data,error",
    [
        (b"\xff\xff\xff\xff\x00\x00\x00", "cfi-truncated-dwarf64"),
        (b"\x02\x00\x00\x00\x00\x00", "cfi-truncated-id"),
        (b"\x00\x00\x00\x00", None),
    ],
)
def test_cfi_unit_framing_failures_are_reported(data, error):
    table = _parse_debug_frame(data)
    assert table.error == error
    assert not table


@pytest.mark.parametrize(
    "body,error",
    [
        (b"", "cfi-malformed-cie"),
        (b"\x01z", "cfi-malformed-cie"),
        (b"\x04\x00", "cfi-cie-address-size-unsupported"),
        (b"\x04\x00\x08\x00", "cfi-cie-address-size-unsupported"),
        (b"\x01\x00\x80", "cfi-malformed-cie"),
        (b"\x01\x00\x01\x80", "cfi-malformed-cie"),
        (b"\x01\x00\x01\x7c", "cfi-malformed-cie"),
        (b"\x03\x00\x01\x7c\x80", "cfi-malformed-cie"),
        (b"\x01z\x00\x01\x7c\x0e\x80", "cfi-malformed-cie"),
        (b"\x01z\x00\x01\x7c\x0e\x05", "cfi-malformed-cie"),
        (b"\x01zR\x00\x01\x7c\x0e\x00", "cfi-malformed-cie"),
        (b"\x01zL\x00\x01\x7c\x0e\x00", "cfi-malformed-cie"),
        (b"\x01zP\x00\x01\x7c\x0e\x00", "cfi-malformed-cie"),
        (b"\x01zP\x00\x01\x7c\x0e\x01\x00", "cfi-malformed-cie"),
    ],
)
def test_cie_structure_failures_are_reported(body, error):
    table = _parse_debug_frame(_cie_section(body))
    assert table.error == error
    assert not table


@pytest.mark.parametrize(
    "body",
    [
        b"\x01zL\x00\x01\x7c\x0e\x01\x00",
        b"\x01zP\x00\x01\x7c\x0e\x05\x00\x00\x00\x00\x00",
        b"\x01zS\x00\x01\x7c\x0e\x00",
        b"\x01zB\x00\x01\x7c\x0e\x00",
    ],
)
def test_supported_cie_augmentations_are_consumed(body):
    table = _parse_debug_frame(_cie_section(body))
    assert table.error is None
    assert not table


@pytest.mark.parametrize(
    "data,cie_offset,fde_offset",
    [
        (b"", -1, 4),
        (b"\x00" * 8, 0, 2),
        (b"\xff\xff\xff\xff\x00\x00", 0, 6),
        (b"\x00" * 12, 0, 8),
        (b"\x08\x00\x00\x00" + b"\x00" * 8, 0, 4),
        (b"\x02\x00\x00\x00\x00\x00", 0, 6),
        (b"\x04\x00\x00\x00\x01\x00\x00\x00", 0, 8),
        (b"\x06\x00\x00\x00\x00\x00\x00\x00\x09\x00", 0, 10),
    ],
)
def test_indexed_cie_reference_guards_reject_unusable_units(
    data, cie_offset, fde_offset
):
    table = _indexed_table(data)
    assert table._decode_indexed_cie(cie_offset, fde_offset) is None
    assert table._cie_cache == {}
    assert table.index_error is None
    assert table.indexed


def test_from_rows_projects_and_bounds_the_supplied_rows():
    defaults = cfi.CfiTable.from_rows([(0x1000, 0x1010, CfiRow(CfaRule(13, 8)))])
    assert defaults.address_size == 4
    assert defaults.endian == "little"
    assert defaults.row_for(0x1004).return_register == 14

    table = cfi.CfiTable.from_rows(
        [
            (0, 0x1000, CfiRow(CfaRule(13, 4), return_register=5)),
            (1, 0x10, CfiRow(CfaRule(13, 1))),
            (0x2000, 0x2000, CfiRow(CfaRule(13, 4))),
            (0x3000, 0x3010, CfiRow(CfaRule(13, 16), return_register=15)),
            (0x4000, 0x4010, CfiRow(CfaRule(13, 20), signal_frame=True)),
        ],
        address_size=8,
        endian="big",
    )
    assert table.address_size == 8
    assert table.endian == "big"
    assert [fde.start for fde in table._fdes] == [1, 0x3000, 0x4000]
    assert [fde.end for fde in table._fdes] == [0x10, 0x3010, 0x4010]

    projected, signalling = table._fdes[1], table._fdes[2]
    assert projected.instructions == b""
    assert projected.section_address == 0
    assert projected.cie.code_alignment == 1
    assert projected.cie.data_alignment == -4
    assert projected.cie.return_register == 15
    assert projected.cie.augmentation == ""
    assert projected.cie.fde_encoding is None
    assert signalling.cie.return_register == 14
    assert signalling.cie.augmentation == "S"
    assert table.row_for(0x3004).return_register == 15
    assert table.row_for(0x3004).signal_frame is False
    assert table.row_for(0x4004).return_register == 14
    assert table.row_for(0x4004).signal_frame is True
    assert table.row_for(0x3010) is None
    assert table.row_for(0x10) is None


def test_bool_reports_indexed_and_fallback_presence():
    index = cfi.EhFrameHdr(0, 0, 0, 0, 0, 1, (0x1000,), (0x1000,))
    assert bool(cfi.CfiTable((), address_size=4, endian="little", eh_frame_hdr=index))
    assert not bool(
        cfi.CfiTable(
            (),
            address_size=4,
            endian="little",
            eh_frame_hdr=cfi.EhFrameHdr(0, 0, 0, 0, 0, 0, (), ()),
        )
    )
    assert not bool(cfi.CfiTable((), address_size=4, endian="little"))


_OPCODE_SEQUENCE = [
    b"\x44",
    b"\x02\x04",
    b"\x03\x04\x00",
    b"\x04\x04\x00\x00\x00",
    b"\x01\x00\x10\x00\x00",
    b"\x84\x03",
    b"\xce",
    b"\x00",
    b"\x09\x04\x05",
    b"\x07\x04",
    b"\x0c\x07\x10",
    b"\x0d\x07",
    b"\x0e\x10",
    b"\x0f\x01\x9c",
    b"\x10\x04\x01\x9c",
    b"\x16\x04\x01\x9c",
    b"\x05\x04\x03",
    b"\x11\x04\x7e",
    b"\x12\x07\x7e",
    b"\x13\x7d",
    b"\x06\x04",
    b"\x14\x04\x02",
    b"\x15\x04\x7e",
    b"\x2e\x01",
    b"\x2f\x04\x02",
    b"\x0a",
]


@pytest.mark.parametrize("opcode", _OPCODE_SEQUENCE)
def test_every_opcode_falls_through_to_the_next_instruction(opcode):
    row = _run_row(opcode + b"\x08\x0f")
    assert row.registers[15] == RegisterRule("same")


def test_restore_state_continues_with_the_restored_row():
    row = _run_row(b"\x0a\x0e\x08\x0b\x08\x0f")
    assert row.cfa.offset == 0
    assert row.registers[15] == RegisterRule("same")


def test_register_rule_copy_records_the_source_register():
    assert _run_row(b"\x09\x04\x05").registers[4] == RegisterRule(
        "register", register=5
    )


@pytest.mark.parametrize(
    "opcode",
    [
        b"\x0c\x07\x10",
        b"\x0d\x07",
        b"\x0e\x10",
        b"\x0f\x01\x9c",
        b"\x12\x07\x7e",
        b"\x13\x7d",
    ],
)
def test_cfa_updates_preserve_register_rules(opcode):
    row = _run_row(b"\x84\x03" + opcode)
    assert row.registers[4] == RegisterRule("offset", -12)


def test_remember_state_round_trips_register_rules():
    row = _run_row(b"\x84\x03\x0a\x84\x04\x0b")
    assert row.registers[4] == RegisterRule("offset", -12)


@pytest.mark.parametrize("restore", [b"\xce", b"\x06\x0e"])
def test_restore_without_a_current_rule_clears_the_register(restore):
    assert _run_row(restore).registers == {}


def test_restore_uses_the_cie_initial_rule_from_the_fde_context():
    cie = _eh_cie(augmentation=b"z", aug_data=b"", instructions=b"\x8e\x02\x0c\x0d\x00")
    body = (0x1000).to_bytes(4, "little") + (0x80).to_bytes(4, "little") + b"\x00"
    table = _parse_eh_frame(cie + _eh_fde(len(cie), body + b"\x8e\x05\xce"))
    assert table.row_for(0x1004).registers[14] == RegisterRule("offset", -8)

    direct = cfi._run_cfi(
        b"\x8e\x05\xce",
        CfiRow(CfaRule(13, 0), {14: RegisterRule("offset", -8)}),
        location=0,
        target=None,
        code_alignment=1,
        data_alignment=-4,
        address_size=4,
        endian="little",
        cie_row=None,
        max_steps=1000,
    )
    assert isinstance(direct, CfiRow)
    assert 14 not in direct.registers


@pytest.mark.parametrize(
    "advance", [b"\x48", b"\x02\x08", b"\x03\x08\x00", b"\x04\x08\x00\x00\x00"]
)
def test_advance_opcodes_accumulate_from_the_current_location(advance):
    assert _run_row(advance + advance + b"\x0e\x08", target=0x100A).cfa.offset == 0
    assert _run_row(advance + b"\x0e\x08", target=0x1008).cfa.offset == 8
    assert _run_row(advance + b"\x0e\x08", target=0x1007).cfa.offset == 0


@pytest.mark.parametrize(
    "advance", [b"\x42", b"\x02\x02", b"\x03\x02\x00", b"\x04\x02\x00\x00\x00"]
)
def test_advance_delta_scales_with_the_code_alignment(advance):
    assert (
        _run_row(advance + b"\x0e\x08", target=0x1003, code_alignment=2).cfa.offset == 0
    )
    assert (
        _run_row(advance + b"\x0e\x08", target=0x1004, code_alignment=2).cfa.offset == 8
    )


@pytest.mark.parametrize(
    "blob", [b"\x01\x00\x00\x00\x00", b"\x03\x04\x00", b"\x04\x04\x00\x00\x00"]
)
def test_multi_byte_operands_may_end_exactly_at_the_instruction_end(blob):
    row = _run_row(blob, target=0x1004)
    assert row.cfa.offset == 0


def test_advance_operands_are_read_as_fixed_width_fields():
    assert _run_row(b"\x03\x04\x0e\x08", target=0x1004).cfa.offset == 0
    assert _run_row(b"\x04\x00\x00\x00\x0e\x08", target=0x1004).cfa.offset == 0
    assert _run_row(b"\x04\x00\x00\x00\x08\x0e\x08", target=0x1004).cfa.offset == 0


def test_set_loc_reads_exactly_the_address_width():
    assert _run_row(b"\x01\x00\x00\x00\x00").cfa.offset == 0


def test_opcode_budget_counts_each_instruction_once():
    assert isinstance(_run(b"\x00\x00\x00", max_steps=3), CfiRow)
    assert _run(b"\x00\x00\x00", max_steps=2) == "cfi-opcode-limit"


def test_data_alignment_scales_offsets():
    assert _run_row(b"\x84\x03", data_alignment=-2).registers[4].value == -6
    assert _run_row(b"\x84\x03", data_alignment=2).registers[4].value == 6


@pytest.mark.parametrize(
    "blob,value",
    [(b"\x05\x04\x7e", 126 * -4), (b"\x14\x04\x7e", 126 * -4), (b"\x11\x04\x7e", 8)],
)
def test_offset_extended_operand_signedness(blob, value):
    assert _run_row(blob).registers[4].value == value


def _debug_frame_fde(
    start,
    length,
    instructions=b"",
    *,
    endian: Endian = "little",
    address_size: int = 4,
    cie_offset=0,
):
    payload = (
        cie_offset.to_bytes(4, endian)
        + start.to_bytes(address_size, endian)
        + length.to_bytes(address_size, endian)
        + instructions
    )
    return len(payload).to_bytes(4, endian) + payload


def test_cie_header_fields_and_instruction_execution():
    body = b"\x01\x00\x02\x78\x0f" + b"\x8e\x02\x44\x0c\x0d\x00"
    table = _parse_debug_frame(_cie_section(body) + _debug_frame_fde(0x1000, 0x40))
    assert table.error is None
    cie = table._fdes[0].cie
    assert cie.code_alignment == 2
    assert cie.data_alignment == -8
    assert cie.return_register == 15
    assert cie.augmentation == ""
    assert cie.fde_encoding is None
    assert cie.initial.cfa == CfaRule(register=13, offset=0)
    assert cie.initial.registers[14] == RegisterRule("offset", -16)
    row = table.row_for(0x1004)
    assert row.cfa == CfaRule(register=13, offset=0)
    assert row.registers[14] == RegisterRule("offset", -16)
    assert row.return_register == 15
    assert row.signal_frame is False


def test_cie_instructions_read_multi_byte_operands_with_the_section_endianness():
    location = b"\x01" + (0x2100).to_bytes(4, "big")
    body = b"\x01\x00\x01\x7c\x0e" + location + b"\x44\x8e\x02"
    table = _parse_debug_frame(_cie_section(body, endian="big"), endian="big")
    assert table.error is None
    assert table._fdes == ()
    little = _parse_debug_frame(
        _cie_section(body, endian="big") + _debug_frame_fde(0x1000, 0x40, endian="big"),
        endian="big",
    )
    assert little.error is None
    assert little._fdes[0].cie.initial.cfa == CfaRule(register=0, offset=0)


def test_cie_augmentation_bytes_are_decoded_with_replacement():
    table = _parse_debug_frame(_cie_section(b"\x01z\xff\x00\x01\x7c\x0e\x00"))
    assert table.error == "cfi-augmentation-unsupported"
    assert not table


def test_cie_augmentation_terminator_search_is_bounded_by_the_unit():
    unterminated = _cie_section(b"\x09z")
    following = _cie_section(b"\x01\x00\x01\x7c\x0e")
    table = _parse_debug_frame(unterminated + following)
    assert table.error == "cfi-malformed-cie"
    assert not table


@pytest.mark.parametrize(
    "body,error",
    [
        (b"\x04\x00\x04\x00", "cfi-malformed-cie"),
        (b"\x04\x00\x04\x01", "cfi-cie-address-size-unsupported"),
    ],
)
def test_cie_version_4_address_size_pair_is_checked_in_full(body, error):
    table = _parse_debug_frame(_cie_section(body))
    assert table.error == error


def test_version_1_cie_return_register_is_a_single_byte():
    body = b"\x01\x00\x01\x7c\x81" + b"\x0e\x08"
    table = _parse_debug_frame(_cie_section(body) + _debug_frame_fde(0x1000, 0x10))
    assert table.error is None
    assert table._fdes[0].cie.return_register == 0x81
    row = table.row_for(0x1004)
    assert row.error is None
    assert row.return_register == 0x81
    assert row.cfa.offset == 8


def test_version_3_cie_return_register_is_a_uleb128():
    body = b"\x03\x00\x01\x7c\x81\x01"
    table = _parse_debug_frame(_cie_section(body) + _debug_frame_fde(0x1000, 0x10))
    assert table.error is None
    assert table._fdes[0].cie.return_register == 0x81


def test_personality_pointer_consumes_the_declared_width():
    body = b"\x01zP\x00\x01\x7c\x0e\x02\x01\x00"
    table = _parse_debug_frame(_cie_section(body) + _debug_frame_fde(0x1000, 0x10))
    assert table.error is None
    assert table.row_for(0x1004).cfa.offset == 0

    wide = b"\x01zP\x00\x01\x7c\x0e" + b"\x09\x00" + (b"\x00" * 8)
    wide_table = cfi.parse_cfi_section(
        _cie_section(wide, dwarf64=True)
        + _debug_frame_fde(0x1000, 0x10, address_size=8),
        section_address=0,
        address_size=8,
        endian="little",
        is_eh_frame=False,
    )
    assert wide_table.error is None
    assert wide_table._fdes[0].start == 0x1000


def test_personality_pointer_must_fit_the_declared_length():
    body = b"\x01zP\x00\x01\x7c\x0e\x02\x02\x01"
    table = _parse_debug_frame(_cie_section(body))
    assert table.error == "cfi-malformed-cie"


def test_augmentation_characters_after_a_branch_hint_are_consumed():
    body = b"\x01zSB\x00\x01\x7c\x0e\x00"
    table = _parse_debug_frame(_cie_section(body) + _debug_frame_fde(0x1000, 0x10))
    assert table.error is None
    assert table.row_for(0x1004) is not None


def test_eh_frame_augmentation_after_the_branch_hint_selects_the_pointer_encoding():
    cie_body = b"\x00" * 4 + b"\x01zSR\x00\x01\x7c\x0e" + b"\x01\x1b" + b"\x0c\x0d\x00"
    cie = struct.pack("<I", len(cie_body)) + cie_body
    pointer_position = len(cie) + 8
    body = struct.pack("<IiI", len(cie) + 4, 0x1000 - pointer_position, 0x80)
    body += b"\x00\x0e\x08"
    table = _parse_eh_frame(cie + struct.pack("<I", len(body)) + body)
    assert table.error is None
    assert table._fdes[0].cie.fde_encoding == DW_EH_PE_PCREL | DW_EH_PE_SDATA4
    assert table.row_for(0x1004).cfa.offset == 8


def test_eh_fde_length_field_may_end_the_unit():
    cie = _eh_cie(augmentation=b"z", aug_data=b"")
    body = (0x1000).to_bytes(4, "little") + (0x80).to_bytes(4, "little")
    table = _parse_eh_frame(cie + _eh_fde(len(cie), body))
    assert table.error is None
    assert table._fdes[0].error == "cfi-malformed-fde"


def test_eh_fde_augmentation_length_is_skipped_before_the_instructions():
    cie = _eh_cie(augmentation=b"z", aug_data=b"")
    body = (
        (0x1000).to_bytes(4, "little")
        + (0x80).to_bytes(4, "little")
        + b"\x02\x00\x00\x0e\x08"
    )
    table = _parse_eh_frame(cie + _eh_fde(len(cie), body))
    assert table.error is None
    assert table.row_for(0x1004).cfa.offset == 8


def test_fde_opcode_budget_counts_each_record(monkeypatch):
    monkeypatch.setattr(cfi, "MAX_CFI_OPCODES", 2)
    cie = _eh_cie(augmentation=b"z", aug_data=b"")
    first = _eh_fde(
        len(cie),
        (0x1000).to_bytes(4, "little") + (0x80).to_bytes(4, "little") + b"\x00",
    )
    second = _eh_fde(
        len(cie) + len(first),
        (0x1100).to_bytes(4, "little") + (0x80).to_bytes(4, "little") + b"\x00",
    )
    table = _parse_eh_frame(cie + first + second)
    assert table.error == "cfi-opcode-limit"
    assert len(table._fdes) == 1
    assert table.row_for(0x1004) is not None
    assert table.row_for(0x1104) is None


@pytest.mark.parametrize(
    "encoding,pack",
    [
        (DW_EH_PE_UDATA2, "H"),
        (DW_EH_PE_UDATA4, "I"),
        (DW_EH_PE_UDATA8, "Q"),
        (DW_EH_PE_SDATA2, "h"),
        (DW_EH_PE_SDATA4, "i"),
        (DW_EH_PE_SDATA8, "q"),
    ],
)
def test_eh_fde_start_pointer_widths_drive_the_range_bounds(encoding, pack):
    cie_body = (
        b"\x00" * 4
        + b"\x01zR\x00\x01\x7c\x0e"
        + b"\x01"
        + bytes([encoding])
        + b"\x0c\x0d\x00"
    )
    cie = struct.pack("<I", len(cie_body)) + cie_body
    body = struct.pack("<I", len(cie) + 4)
    body += struct.pack(f"<{pack}", 0x1000) + struct.pack(f"<{pack}", 0x40)
    body += b"\x00\x0e\x08"
    table = _parse_eh_frame(cie + struct.pack("<I", len(body)) + body)
    assert table.error is None
    assert table.row_for(0x1004).cfa.offset == 8
    assert table.row_for(0x1044) is None
    assert table._fdes[0].end == 0x1040


def test_debug_frame_fde_truncated_after_the_start_is_malformed():
    body = (0x1000).to_bytes(4, "little")
    blob = _cie_section(b"\x01\x00\x01\x7c\x0e") + (8).to_bytes(4, "little")
    blob += (0).to_bytes(4, "little") + body
    table = _parse_debug_frame(blob)
    assert table.error == "cfi-malformed-fde"


@pytest.mark.parametrize(
    "kind,error",
    [
        ("broken-cie", "cfi-cie-version-unsupported"),
        ("bad-fde", "cfi-malformed-fde"),
        ("empty-fde", None),
    ],
)
def test_failure_units_do_not_stop_the_scan(kind, error):
    cie = _cie_section(b"\x01\x00\x01\x7c\x0e")
    valid = _debug_frame_fde(0x1000, 0x40)
    if kind == "broken-cie":
        broken = _cie_section(b"\x09\x00")
        blob = broken + cie + _debug_frame_fde(0x1000, 0x40, cie_offset=len(broken))
    else:
        body = b"\x00" * (0 if kind == "bad-fde" else 8)
        blob = (
            cie
            + (4 + len(body)).to_bytes(4, "little")
            + b"\x00" * (4 + len(body))
            + valid
        )
    table = _parse_debug_frame(blob)
    assert table.error == error
    assert table.row_for(0x1004).cfa.offset == 0


def test_invalid_cie_reference_keeps_the_cie_error():
    cie = _cie_section(b"\x09\x00")
    fde = (4).to_bytes(4, "little") + (0).to_bytes(4, "little")
    table = _parse_debug_frame(cie + fde)
    assert table.error == "cfi-cie-version-unsupported"
    assert not table


def test_dwarf64_length_field_needs_eight_bytes():
    table = _parse_debug_frame(b"\xff\xff\xff\xff" + (8).to_bytes(8, "little"))
    assert table.error == "cfi-truncated-unit"


def test_cie_record_limit_counts_every_parsed_unit():
    unit = _cie_section(b"")
    table = _parse_debug_frame(unit * (cfi.MAX_CIE_COUNT + 1))
    assert table.error == "cfi-record-limit"


def test_encoded_pointer_alignment_pads_from_the_current_position():
    data = b"\x00" + b"\x01\x02\x03\x04\x05\x06\x07"
    assert cfi._decode_encoded_pointer(
        data,
        1,
        len(data),
        encoding=DW_EH_PE_ALIGNED,
        address_size=4,
        endian="little",
        section_address=0x4001,
    ) == (0x06050403, 7)


def test_pc_relative_pointer_uses_the_supplied_absolute_position():
    data = b"\x00\x00" + (0x100).to_bytes(4, "little")
    assert cfi._decode_encoded_pointer(
        data,
        2,
        len(data),
        encoding=DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
        address_size=4,
        endian="little",
        section_address=0x4000,
        absolute_position=0,
    ) == (0x4100, 6)


def test_fixed_pointer_truncation_uses_the_current_position():
    assert (
        cfi._decode_encoded_pointer(
            b"\x00\x00\x00",
            2,
            3,
            encoding=DW_EH_PE_ABSPTR,
            address_size=4,
            endian="little",
            section_address=0,
        )
        is None
    )


def test_signed_leb_pointer_encoding_decodes_a_value():
    assert cfi._decode_encoded_pointer(
        b"\x0c",
        0,
        1,
        encoding=DW_EH_PE_SLEB128,
        address_size=4,
        endian="little",
        section_address=0,
    ) == (12, 1)


def test_pointer_base_at_the_address_limit_is_rejected():
    assert (
        cfi._decode_encoded_pointer(
            b"\xf8\xff\xff\xff",
            0,
            4,
            encoding=DW_EH_PE_TEXTREL | DW_EH_PE_SDATA4,
            address_size=4,
            endian="little",
            section_address=0,
            context=cfi.EncodedPointerContext(text_base=1 << 32),
        )
        is None
    )


@pytest.mark.parametrize(
    "address,value,expected,reads",
    [
        (0, 0x1000, None, []),
        (1, 0x1000, (0x1000, 4), [(1, 4)]),
        (0x40, 0, None, [(0x40, 4)]),
        (0x40, 1, (1, 4), [(0x40, 4)]),
        (0x40, 0x2000, (0x2000, 4), [(0x40, 4)]),
    ],
)
def test_indirect_pointer_target_must_be_a_positive_address(
    address, value, expected, reads
):
    calls = []

    def read(read_address, size):
        calls.append((read_address, size))
        return value.to_bytes(size, "little")

    context = cfi.EncodedPointerContext(read=read)
    decoded = cfi._decode_encoded_pointer(
        address.to_bytes(4, "little"),
        0,
        4,
        encoding=DW_EH_PE_UDATA4 | DW_EH_PE_INDIRECT,
        address_size=4,
        endian="little",
        section_address=0,
        context=context,
    )
    assert decoded == expected
    assert calls == reads


@pytest.mark.parametrize(
    "encoding,size",
    [
        (DW_EH_PE_ABSPTR, 4),
        (DW_EH_PE_UDATA2, 2),
        (DW_EH_PE_UDATA4, 4),
        (DW_EH_PE_UDATA8, 8),
        (DW_EH_PE_SDATA2, 2),
        (DW_EH_PE_SDATA4, 4),
        (DW_EH_PE_SDATA8, 8),
    ],
)
def test_encoded_pointer_skip_consumes_each_fixed_width(encoding, size):
    data = b"\x00" * (size + 2)
    assert (
        cfi._encoded_pointer_skip(data, 2, encoding, len(data), address_size=4)
        == 2 + size
    )
    assert cfi._encoded_pointer_skip(data[:-1], 2, encoding, len(data) - 1) is None


def test_def_cfa_register_keeps_the_current_offset():
    row = _run(b"\x0d\x07", initial=CfiRow(CfaRule(13, 16)))
    assert isinstance(row, CfiRow)
    assert row.cfa == CfaRule(register=7, offset=16)


def test_restore_extended_without_a_cie_row_clears_the_register():
    row = cfi._run_cfi(
        b"\x8e\x03\x06\x0e",
        CfiRow(CfaRule(13, 0)),
        location=0,
        target=None,
        code_alignment=1,
        data_alignment=-4,
        address_size=4,
        endian="little",
        cie_row=None,
        max_steps=1000,
    )
    assert isinstance(row, CfiRow)
    assert 14 not in row.registers


def test_expression_blocks_may_use_the_full_budget():
    block = b"\x9c" * cfi.MAX_CFI_EXPRESSION_BYTES
    row = _run_row(b"\x0f" + _uleb(len(block)) + block)
    assert row.cfa.expression == block
    assert row.cfa.expression is not None
    assert len(row.cfa.expression) == cfi.MAX_CFI_EXPRESSION_BYTES


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def test_cie_error_rows_keep_the_return_register_and_signal_frame():
    body = b"\x01\x00\x01\x7c\x0e" + b"\x0f\x01"
    table = _parse_debug_frame(_cie_section(body) + _debug_frame_fde(0x1000, 0x40))
    row = table.row_for(0x1004)
    assert row.error == "cfi-truncated-expression"
    assert row.return_register == 14
    assert row.signal_frame is False

    signalling = b"\x01zS\x00\x01\x7c\x0e\x00" + b"\x0f\x01"
    table = _parse_debug_frame(
        _cie_section(signalling) + _debug_frame_fde(0x1000, 0x40, b"\x00")
    )
    row = table.row_for(0x1004)
    assert row.error == "cfi-truncated-expression"
    assert row.return_register == 14
    assert row.signal_frame is True


def test_fde_instructions_execute_with_the_section_endianness():
    instructions = b"\x01" + (0x1010).to_bytes(4, "big") + b"\x02\x08\x0e\x08"
    blob = _cie_section(b"\x01\x00\x01\x7c\x0e", endian="big")
    blob += _debug_frame_fde(0x1000, 0x40, instructions, endian="big")
    table = _parse_debug_frame(blob, endian="big")
    assert table.error is None
    assert table.row_for(0x1018).cfa.offset == 8
    assert table.row_for(0x1014).cfa.offset == 0


@pytest.mark.parametrize(
    "advance", [b"\x44", b"\x02\x04", b"\x03\x04\x00", b"\x04\x04\x00\x00\x00"]
)
def test_advance_distance_is_multiplied_by_the_code_alignment(advance):
    assert (
        _run_row(
            advance + advance + b"\x0e\x08", target=0x100C, code_alignment=2
        ).cfa.offset
        == 0
    )


def test_set_loc_advances_the_instruction_cursor_by_the_address_width():
    row = _run_row(b"\x01" + (0x0E000000).to_bytes(4, "little") + b"\x02\x08\x0e\x08")
    assert row.cfa.offset == 8
    assert row.registers == {}


def test_advance_three_byte_operand_restarts_the_cursor_after_the_operand():
    row = _run_row(b"\x03\x00\x0e\x08\x0e\x0e\x08")
    assert row.cfa.offset == 8
    assert row.registers[14] == RegisterRule("same")


def test_advance_five_byte_operand_restarts_the_cursor_after_the_operand():
    row = _run_row(b"\x04\x00\x00\x00\x0e\x08\x0e\x0e\x08")
    assert row.cfa.offset == 8
    assert row.registers[14] == RegisterRule("same")


def test_same_value_opcode_falls_through_to_the_next_instruction():
    row = _run_row(b"\x08\x04\x08\x0f")
    assert row.registers[4] == RegisterRule("same")
    assert row.registers[15] == RegisterRule("same")


def test_eh_fde_length_field_may_exactly_end_the_unit():
    cie = _eh_cie()
    body = struct.pack("<iI", 0x1000 - (len(cie) + 8), 0x80)
    table = _parse_eh_frame(cie + _eh_fde(len(cie), body))
    assert table.error is None
    assert table._fdes[0].error == "cfi-malformed-fde"


def test_eh_fde_augmentation_may_exactly_fill_the_unit():
    cie = _eh_cie(augmentation=b"z", aug_data=b"")
    body = (0x1000).to_bytes(4, "little") + (0x80).to_bytes(4, "little")
    table = _parse_eh_frame(cie + _eh_fde(len(cie), body + b"\x02\x0e\x08"))
    assert table.error is None
    assert table._fdes[0].error is None
    assert table.row_for(0x1004).cfa.offset == 0


def test_missing_cie_unit_does_not_stop_the_scan():
    orphan = (4).to_bytes(4, "little") + (0x40).to_bytes(4, "little")
    cie = _cie_section(b"\x01\x00\x01\x7c\x0e")
    table = _parse_debug_frame(
        orphan + cie + _debug_frame_fde(0x1000, 0x40, cie_offset=len(orphan))
    )
    assert table.error == "cfi-cie-missing"
    assert table.row_for(0x1004).cfa.offset == 0


def test_from_rows_keeps_ranges_starting_at_one():
    table = cfi.CfiTable.from_rows([(1, 0x10, CfiRow(CfaRule(13, 1)))])
    assert table._prefix_max_end == (0x10,)
    row = table.row_for(1)
    assert row.cfa == CfaRule(register=13, offset=1)


def test_encoded_pointer_skip_defaults_to_four_address_bytes():
    assert cfi._encoded_pointer_skip(b"\x00" * 8, 2, DW_EH_PE_ABSPTR, 8) == 6


@pytest.mark.parametrize("encoding", [DW_EH_PE_UDATA4, DW_EH_PE_SDATA4])
def test_fixed_pointer_truncation_at_a_nonzero_position(encoding):
    assert (
        cfi._decode_encoded_pointer(
            b"\x00" * 5,
            2,
            3,
            encoding=encoding,
            address_size=4,
            endian="little",
            section_address=0,
        )
        is None
    )
