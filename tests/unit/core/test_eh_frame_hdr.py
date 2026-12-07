"""Unit coverage for PT_GNU_EH_FRAME, .eh_frame_hdr, and binary-search CFI."""

from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from core.backtrace import unwind_cfi as cfi
from core.backtrace.unwind import UnwindMetadata
from core.backtrace.unwind_cfi import EncodedPointerContext
from core.elf import (
    DW_EH_PE_ABSPTR,
    DW_EH_PE_DATAREL,
    DW_EH_PE_INDIRECT,
    DW_EH_PE_OMIT,
    DW_EH_PE_PCREL,
    DW_EH_PE_SDATA2,
    DW_EH_PE_SDATA4,
    DW_EH_PE_SDATA8,
    DW_EH_PE_TEXTREL,
    DW_EH_PE_UDATA2,
    DW_EH_PE_UDATA4,
    DW_EH_PE_UDATA8,
    DW_EH_PE_ULEB128,
    EM_ARM,
    EM_RISCV,
    PT_GNU_EH_FRAME,
    ElfImage,
)
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_PROGBITS,
    SectionSpec,
    build_elf,
)


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _eh_frame_with_functions(
    functions: list[tuple[int, int]],
    *,
    eh_address: int = 0x8000,
    endian: str = "little",
    dwarf64_cie: bool = False,
) -> tuple[bytes, list[tuple[int, int]]]:
    """Build a valid `.eh_frame` plus `(start, fde_vaddr)` pairs."""
    order = "<" if endian == "little" else ">"
    cie_body = (
        (b"\x00" * 8 if dwarf64_cie else b"\x00" * 4)
        + b"\x01zR\x00\x01\x7c\x0e\x01"
        + bytes([DW_EH_PE_PCREL | DW_EH_PE_SDATA4])
        + b"\x0c\x0d\x00"
    )
    if dwarf64_cie:
        cie = struct.pack(f"{order}IQ", 0xFFFFFFFF, len(cie_body)) + cie_body
    else:
        cie = struct.pack(f"{order}I", len(cie_body)) + cie_body
    blob = bytearray(cie)
    pairs: list[tuple[int, int]] = []
    for index, (start, size) in enumerate(functions):
        fde_offset = len(blob)
        id_pos = fde_offset + 4
        pc_pos = id_pos + 4
        cfa_offset = 8 + (index % 7) * 4
        body = (
            struct.pack(f"{order}I", id_pos)
            + struct.pack(f"{order}i", start - (eh_address + pc_pos))
            + struct.pack(f"{order}I", size)
            + bytes([0x00, 0x0E, cfa_offset])
        )
        blob.extend(struct.pack(f"{order}I", len(body)) + body)
        pairs.append((start, eh_address + fde_offset))
    return bytes(blob), pairs


def _build_eh_frame_hdr(
    *,
    hdr_address: int,
    eh_address: int,
    pairs: list[tuple[int, int]],
    endian: str = "little",
    version: int = 1,
    ptr_enc: int = DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
    count_enc: int = DW_EH_PE_UDATA4,
    table_enc: int = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4,
    fde_count_override: int | None = None,
) -> bytes:
    order = "<" if endian == "little" else ">"
    out = bytearray([version, ptr_enc, count_enc, table_enc])
    if ptr_enc != DW_EH_PE_OMIT:
        if ptr_enc & 0x70 == DW_EH_PE_PCREL:
            out.extend(struct.pack(f"{order}i", eh_address - (hdr_address + 4)))
        elif ptr_enc & 0x70 == DW_EH_PE_DATAREL:
            out.extend(struct.pack(f"{order}i", eh_address - hdr_address))
        else:
            out.extend(struct.pack(f"{order}I", eh_address))
    if count_enc != DW_EH_PE_OMIT:
        count = len(pairs) if fde_count_override is None else fde_count_override
        out.extend(struct.pack(f"{order}I", count))
    if table_enc == (DW_EH_PE_DATAREL | DW_EH_PE_SDATA4):
        for start, fde_addr in pairs:
            out.extend(
                struct.pack(
                    f"{order}ii",
                    start - hdr_address,
                    fde_addr - hdr_address,
                )
            )
    elif table_enc == (DW_EH_PE_PCREL | DW_EH_PE_SDATA4):
        for start, fde_addr in pairs:
            pos0 = hdr_address + len(out)
            out.extend(struct.pack(f"{order}i", start - pos0))
            pos1 = hdr_address + len(out)
            out.extend(struct.pack(f"{order}i", fde_addr - pos1))
    elif table_enc == DW_EH_PE_ULEB128:
        for start, fde_addr in pairs:
            out.extend(_uleb(start) + _uleb(fde_addr))
    return bytes(out)


def _with_pt_gnu_eh_frame(
    elf_bytes: bytes,
    *,
    is_64: bool,
    endian: str,
    phdrs: list[tuple[int, int, int, int, int]],
) -> bytes:
    """Append ELF program headers ``(p_type, p_offset, p_vaddr, p_filesz, p_memsz)``."""
    order = "<" if endian == "little" else ">"
    data = bytearray(elf_bytes)
    phoff = len(data)
    phentsize = 56 if is_64 else 32
    for p_type, p_offset, p_vaddr, p_filesz, p_memsz in phdrs:
        if is_64:
            data.extend(
                struct.pack(
                    f"{order}IIQQQQQQ",
                    p_type,
                    4,
                    p_offset,
                    p_vaddr,
                    p_vaddr,
                    p_filesz,
                    p_memsz,
                    4,
                )
            )
        else:
            data.extend(
                struct.pack(
                    f"{order}IIIIIIII",
                    p_type,
                    p_offset,
                    p_vaddr,
                    p_vaddr,
                    p_filesz,
                    p_memsz,
                    4,
                    4,
                )
            )
    if is_64:
        struct.pack_into(f"{order}Q", data, 0x20, phoff)
        struct.pack_into(f"{order}HH", data, 0x36, phentsize, len(phdrs))
    else:
        struct.pack_into(f"{order}I", data, 0x1C, phoff)
        struct.pack_into(f"{order}HH", data, 0x2A, phentsize, len(phdrs))
    return bytes(data)


@pytest.mark.parametrize(
    "is_64,endian,table_enc",
    [
        (False, "little", DW_EH_PE_DATAREL | DW_EH_PE_SDATA4),
        (False, "big", DW_EH_PE_DATAREL | DW_EH_PE_SDATA4),
        (True, "little", DW_EH_PE_DATAREL | DW_EH_PE_SDATA4),
        (False, "little", DW_EH_PE_PCREL | DW_EH_PE_SDATA4),
        (False, "little", DW_EH_PE_ULEB128),
    ],
)
def test_pt_gnu_eh_frame_and_eh_frame_hdr_dispatch(is_64, endian, table_enc):
    eh_data, pairs = _eh_frame_with_functions(
        [(0x1000, 0x40), (0x1040, 0x30), (0x1100, 0x50)],
        eh_address=0x8000,
        endian=endian,
    )
    hdr_addr = 0x7000
    hdr_data = _build_eh_frame_hdr(
        hdr_address=hdr_addr,
        eh_address=0x8000,
        pairs=pairs,
        endian=endian,
        table_enc=table_enc,
    )
    blob = build_elf(
        is_64=is_64,
        endian=endian,
        machine=EM_RISCV if is_64 else EM_ARM,
        sections=(
            SectionSpec(
                ".text",
                0x1000,
                b"\x00" * 0x200,
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
            ),
            SectionSpec(".eh_frame_hdr", hdr_addr, hdr_data, SHT_PROGBITS, SHF_ALLOC),
            SectionSpec(".eh_frame", 0x8000, eh_data, SHT_PROGBITS, SHF_ALLOC),
        ),
    )
    hdr_offset = blob.index(hdr_data)
    with_phdr = _with_pt_gnu_eh_frame(
        blob,
        is_64=is_64,
        endian=endian,
        phdrs=[(PT_GNU_EH_FRAME, hdr_offset, hdr_addr, len(hdr_data), len(hdr_data))],
    )
    image = ElfImage.from_bytes(with_phdr)
    assert image is not None
    assert image.gnu_eh_frame == (hdr_addr, hdr_data)
    assert image.gnu_eh_frame_error is None

    metadata = UnwindMetadata.from_elf(image)
    table = metadata.cfi_tables[0]
    assert bool(table) is True
    assert table.indexed and table.error is None and table.index_error is None
    assert table._fdes == ()
    assert table.row_for(0x0900) is None
    assert table.row_for(0x1070) is None
    assert table.row_for(0x1044).cfa.offset == 12
    assert table.row_for(0x1108).cfa.offset == 16
    assert table.row_for(0x1004).cfa.offset == 8
    assert table.indexed and table._fdes == ()


def test_pt_gnu_eh_frame_validation_rejections_degrade_safely():
    eh_data, pairs = _eh_frame_with_functions([(0x1000, 0x40)], eh_address=0x8000)
    hdr_data = _build_eh_frame_hdr(hdr_address=0x7000, eh_address=0x8000, pairs=pairs)
    base = build_elf(
        is_64=False,
        endian="little",
        machine=EM_ARM,
        sections=(
            SectionSpec(
                ".text", 0x1000, b"\x00" * 0x80, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".eh_frame_hdr", 0x7000, hdr_data, SHT_PROGBITS, SHF_ALLOC),
            SectionSpec(".eh_frame", 0x8000, eh_data, SHT_PROGBITS, SHF_ALLOC),
        ),
    )
    hdr_offset = base.index(hdr_data)

    dup = _with_pt_gnu_eh_frame(
        base,
        is_64=False,
        endian="little",
        phdrs=[
            (PT_GNU_EH_FRAME, hdr_offset, 0x7000, len(hdr_data), len(hdr_data)),
            (PT_GNU_EH_FRAME, hdr_offset, 0x7000, len(hdr_data), len(hdr_data)),
        ],
    )
    dup_img = ElfImage.from_bytes(dup)
    assert dup_img is not None and dup_img.gnu_eh_frame_error == "eh-hdr-duplicate-phdr"
    dup_table = UnwindMetadata.from_elf(dup_img).cfi_tables[0]
    assert not dup_table.indexed and dup_table.index_error == "eh-hdr-duplicate-phdr"
    assert dup_table.error is None and dup_table.row_for(0x1010).cfa.offset == 8

    trunc_phdr = _with_pt_gnu_eh_frame(
        base,
        is_64=False,
        endian="little",
        phdrs=[
            (PT_GNU_EH_FRAME, hdr_offset, 0x7000, len(hdr_data) + 99999, len(hdr_data))
        ],
    )
    trunc_img = ElfImage.from_bytes(trunc_phdr)
    assert (
        trunc_img is not None
        and trunc_img.gnu_eh_frame_error == "eh-hdr-truncated-phdr"
    )

    bad_table_phdr = bytearray(trunc_phdr)
    struct.pack_into("<H", bad_table_phdr, 0x2A, 8)
    malformed_img = ElfImage.from_bytes(bytes(bad_table_phdr))
    assert (
        malformed_img is not None
        and malformed_img.gnu_eh_frame_error == "eh-hdr-malformed-phdr"
    )

    valid = ElfImage.from_bytes(
        _with_pt_gnu_eh_frame(
            base,
            is_64=False,
            endian="little",
            phdrs=[(PT_GNU_EH_FRAME, hdr_offset, 0x7000, len(hdr_data), len(hdr_data))],
        )
    )
    assert valid is not None
    mismatched = replace(valid, gnu_eh_frame=(0x7004, hdr_data))
    mm_table = UnwindMetadata.from_elf(mismatched).cfi_tables[0]
    assert mm_table.index_error == "eh-hdr-program-section-mismatch"
    assert mm_table.error is None and mm_table.row_for(0x1010).cfa.offset == 8


@pytest.mark.parametrize(
    "modifier,expected",
    [
        (lambda _eh, _pairs: b"\x01\x1b\x03", "eh-hdr-truncated"),
        (
            lambda _eh, pairs: _build_eh_frame_hdr(
                hdr_address=0x7000, eh_address=0x8000, pairs=pairs, version=2
            ),
            "eh-hdr-version-unsupported",
        ),
        (
            lambda _eh, pairs: _build_eh_frame_hdr(
                hdr_address=0x7000, eh_address=0x9000, pairs=pairs
            ),
            "eh-hdr-pointer-mismatch",
        ),
        (
            lambda _eh, _pairs: _build_eh_frame_hdr(
                hdr_address=0x7000, eh_address=0x8000, pairs=[], count_enc=DW_EH_PE_OMIT
            ),
            "eh-hdr-no-table",
        ),
        (
            lambda _eh, _pairs: _build_eh_frame_hdr(
                hdr_address=0x7000, eh_address=0x8000, pairs=[], table_enc=DW_EH_PE_OMIT
            ),
            "eh-hdr-no-table",
        ),
        (
            lambda _eh, pairs: _build_eh_frame_hdr(
                hdr_address=0x7000,
                eh_address=0x8000,
                pairs=pairs,
                fde_count_override=100000,
            ),
            "eh-hdr-record-limit",
        ),
        (
            lambda _eh, pairs: _build_eh_frame_hdr(
                hdr_address=0x7000, eh_address=0x8000, pairs=list(reversed(pairs))
            ),
            "eh-hdr-unsorted",
        ),
        (
            lambda eh, pairs: _build_eh_frame_hdr(
                hdr_address=0x7000,
                eh_address=0x8000,
                pairs=[(pairs[0][0], 0x8000 + len(eh)), pairs[1]],
            ),
            "eh-hdr-fde-out-of-range",
        ),
    ],
)
def test_parse_eh_frame_hdr_rejects_corrupt_indexes_and_falls_back(modifier, expected):
    eh_data, pairs = _eh_frame_with_functions(
        [(0x1000, 0x20), (0x1020, 0x20)], eh_address=0x8000
    )
    bad_hdr = modifier(eh_data, pairs)
    table = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, bad_hdr),
    )
    assert not table.indexed
    assert table.index_error == expected
    assert table.error is None
    assert table.row_for(0x1004).cfa.offset == 8
    assert table.row_for(0x1024).cfa.offset == 12


def test_indexed_fde_mismatch_and_bad_offset_degrade_to_full_parse():
    eh_data, pairs = _eh_frame_with_functions(
        [(0x1000, 0x20), (0x1020, 0x20)], eh_address=0x8000, dwarf64_cie=True
    )
    # Valid DWARF64 CIE works via index first.
    good_hdr = _build_eh_frame_hdr(hdr_address=0x7000, eh_address=0x8000, pairs=pairs)
    good = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, good_hdr),
    )
    assert good.indexed and good.row_for(0x1024).cfa.offset == 12

    # Point first entry at CIE offset instead of FDE -> degrades safely and still works.
    cie_pointing_hdr = _build_eh_frame_hdr(
        hdr_address=0x7000,
        eh_address=0x8000,
        pairs=[(pairs[0][0], 0x8000), pairs[1]],
    )
    degraded = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, cie_pointing_hdr),
    )
    assert degraded.indexed
    row = degraded.row_for(0x1004)
    assert row is not None and row.cfa.offset == 8
    assert not degraded.indexed
    assert degraded.index_error == "eh-hdr-fde-is-cie"
    assert degraded.error is None

    # Swap FDE addresses while keeping starts sorted -> eh-hdr-fde-mismatch fallback.
    swapped_hdr = _build_eh_frame_hdr(
        hdr_address=0x7000,
        eh_address=0x8000,
        pairs=[(pairs[0][0], pairs[1][1]), (pairs[1][0], pairs[0][1])],
    )
    degraded_swap = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, swapped_hdr),
    )
    assert degraded_swap.row_for(0x1004).cfa.offset == 8
    assert not degraded_swap.indexed
    assert degraded_swap.index_error == "eh-hdr-fde-mismatch"


def test_cfi_table_binary_search_preserves_overlap_and_discarded_fde_semantics():
    rows = [
        (0, 0x2000, cfi.CfiRow(cfa=cfi.CfaRule(register=2, offset=99))),
        (0x1000, 0x1100, cfi.CfiRow(cfa=cfi.CfaRule(register=2, offset=16))),
        (0x1020, 0x1050, cfi.CfiRow(cfa=cfi.CfaRule(register=2, offset=32))),
        (0x1020, 0x1040, cfi.CfiRow(cfa=cfi.CfaRule(register=2, offset=48))),
        (0x1200, 0x1300, cfi.CfiRow(cfa=cfi.CfaRule(register=2, offset=64))),
    ]
    table = cfi.CfiTable.from_rows(rows)
    assert table.row_for(0x0500) is None
    assert table.row_for(0x1010).cfa.offset == 16
    # Highest start address wins when nested; first wins on identical start.
    assert table.row_for(0x1028).cfa.offset == 32
    # Past the nested child, outer FDE [0x1000, 0x1100) still covers 0x1080.
    assert table.row_for(0x1080).cfa.offset == 16
    assert table.row_for(0x1150) is None
    assert table.row_for(0x1210).cfa.offset == 64


def test_large_eh_frame_hdr_table_matches_linear_parse_without_full_decode():
    functions = [(0x10000 + i * 0x40, 0x30) for i in range(5000)]
    eh_data, pairs = _eh_frame_with_functions(functions, eh_address=0x100000)
    hdr_data = _build_eh_frame_hdr(
        hdr_address=0x90000, eh_address=0x100000, pairs=pairs
    )
    indexed = cfi.parse_cfi_section(
        eh_data,
        section_address=0x100000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x90000, hdr_data),
    )
    linear = cfi.parse_cfi_section(
        eh_data,
        section_address=0x100000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
    )
    assert indexed.indexed and indexed._fdes == ()
    for sample in (0, 1, 2500, 4998, 4999):
        pc = 0x10000 + sample * 0x40 + 4
        assert indexed.row_for(pc).cfa.offset == linear.row_for(pc).cfa.offset
        assert indexed.row_for(pc + 0x34) is None
    assert len(indexed._indexed_fdes) == 5


def _indexed_table(eh_data, pairs, *, eh_address=0x8000, hdr_address=0x7000):
    hdr_data = _build_eh_frame_hdr(
        hdr_address=hdr_address, eh_address=eh_address, pairs=pairs
    )
    return cfi.parse_cfi_section(
        eh_data,
        section_address=eh_address,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(hdr_address, hdr_data),
    )


def _patch_fde(eh_data, pairs, offset, replacement):
    data = bytearray(eh_data)
    position = pairs[0][1] - 0x8000 + offset
    data[position : position + len(replacement)] = replacement
    return bytes(data)


def test_eh_frame_hdr_without_a_pointer_field_is_indexed():
    eh_data, pairs = _eh_frame_with_functions([(0x1000, 0x40)], eh_address=0x8000)
    hdr_data = _build_eh_frame_hdr(
        hdr_address=0x7000,
        eh_address=0x8000,
        pairs=pairs,
        ptr_enc=DW_EH_PE_OMIT,
    )
    parsed = cfi.parse_eh_frame_hdr(
        hdr_data,
        hdr_address=0x7000,
        eh_frame_address=0x8000,
        eh_frame_size=len(eh_data),
        address_size=4,
        endian="little",
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert parsed.eh_frame_address is None
    assert parsed.fde_count == 1
    assert parsed.starts == (0x1000,)

    table = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, hdr_data),
    )
    assert table.indexed and table.error is None
    assert table.row_for(0x1004).cfa.offset == 8


@pytest.mark.parametrize(
    "hdr_data,hdr_address,expected",
    [
        (
            bytes([1, 0x07, DW_EH_PE_UDATA4, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4]),
            0x7000,
            "eh-hdr-malformed",
        ),
        (
            bytes([1, 0x00, 0x10, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4])
            + struct.pack("<I", 0x8000),
            0x7000,
            "eh-hdr-malformed",
        ),
        (
            bytes([1, 0x00, 0x07, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4])
            + struct.pack("<I", 0x8000),
            0x7000,
            "eh-hdr-malformed",
        ),
        (
            bytes(
                [1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4]
            )
            + struct.pack("<I", 2)
            + struct.pack("<ii", 0, 0x1000),
            0x7000,
            "eh-hdr-truncated",
        ),
        (
            bytes(
                [1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4]
            )
            + struct.pack("<I", 0),
            1 << 32,
            "eh-hdr-malformed",
        ),
        (
            bytes(
                [1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4]
            )
            + struct.pack("<I", 1)
            + struct.pack("<ii", -0x8000, 0x1000),
            0x7000,
            "eh-hdr-malformed",
        ),
        (
            bytes([1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_ULEB128])
            + struct.pack("<I", 1)
            + b"\x80",
            0x7000,
            "eh-hdr-truncated",
        ),
        (
            bytes([1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_ULEB128])
            + struct.pack("<I", 1)
            + _uleb(0x1000)
            + b"\x80",
            0x7000,
            "eh-hdr-truncated",
        ),
        (
            bytes([1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_ULEB128])
            + struct.pack("<I", 2)
            + _uleb(0x1000)
            + _uleb(0x8000)
            + _uleb(0x0FF0)
            + _uleb(0x8010),
            0x7000,
            "eh-hdr-unsorted",
        ),
        (
            bytes([1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_ULEB128])
            + struct.pack("<I", 1)
            + _uleb(0x1000)
            + _uleb(0x9000),
            0x7000,
            "eh-hdr-fde-out-of-range",
        ),
    ],
)
def test_parse_eh_frame_hdr_rejects_malformed_pointer_and_table_encodings(
    hdr_data, hdr_address, expected
):
    assert (
        cfi.parse_eh_frame_hdr(
            hdr_data,
            hdr_address=hdr_address,
            eh_frame_address=0x8000,
            eh_frame_size=0x100,
            address_size=4,
            endian="little",
        )
        == expected
    )


def test_empty_eh_frame_hdr_index_degrades_to_linear_parse():
    eh_data, _pairs = _eh_frame_with_functions([(0x1000, 0x20)], eh_address=0x8000)
    table = _indexed_table(eh_data, [])
    assert not table.indexed
    assert table.index_error == "eh-hdr-empty"
    assert table.error is None
    assert table.row_for(0x1004).cfa.offset == 8

    tiny_hdr = _build_eh_frame_hdr(
        hdr_address=0x7000, eh_address=0x8000, pairs=[(0x1000, 0x8001)]
    )
    stub = cfi.parse_cfi_section(
        b"\x00\x00\x00",
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, tiny_hdr),
    )
    assert stub.index_error == "eh-hdr-empty"
    assert stub.error == "cfi-truncated-length"
    assert not stub


@pytest.mark.parametrize(
    "modifier,index_error,table_error,cfa_offset",
    [
        (
            lambda eh, pairs: (eh, [(pairs[0][0], 0x8000 + len(eh) - 2)]),
            "eh-hdr-fde-out-of-range",
            None,
            8,
        ),
        (
            lambda eh, pairs: (
                eh + b"\xff\xff\xff\xff\x00\x00",
                [(pairs[0][0], 0x8000 + len(eh))],
            ),
            "cfi-truncated-dwarf64",
            "cfi-truncated-dwarf64",
            8,
        ),
        (
            lambda eh, pairs: (
                eh + b"\x00\x00\x00\x00",
                [(pairs[0][0], 0x8000 + len(eh))],
            ),
            "cfi-truncated-unit",
            None,
            8,
        ),
        (
            lambda eh, pairs: (
                _patch_fde(eh, pairs, 4, b"\xf8\xff\xff\xff"),
                pairs,
            ),
            "cfi-cie-missing",
            "cfi-cie-missing",
            None,
        ),
        (
            lambda eh, pairs: (
                _patch_fde(eh, pairs, 12, b"\x00\x00\x00\x00"),
                pairs,
            ),
            "eh-hdr-fde-mismatch",
            None,
            None,
        ),
        (
            lambda eh, pairs: (
                _patch_fde(eh, pairs, 12, b"\xf0\xff\xff\xff"),
                pairs,
            ),
            "cfi-fde-range-invalid",
            "cfi-fde-range-invalid",
            None,
        ),
    ],
)
def test_indexed_fde_decode_failures_degrade_to_linear_parse(
    modifier, index_error, table_error, cfa_offset
):
    eh_data, pairs = _eh_frame_with_functions([(0x1000, 0x20)], eh_address=0x8000)
    patched_data, patched_pairs = modifier(eh_data, pairs)
    table = _indexed_table(patched_data, patched_pairs)
    assert table.indexed
    row = table.row_for(0x1004)
    assert not table.indexed
    assert table.index_error == index_error
    assert table.error == table_error
    if cfa_offset is None:
        assert row is None
    else:
        assert row.cfa.offset == cfa_offset


def test_indexed_duplicate_starts_preserve_first_entry_and_rescan_selection():
    long_first, pairs = _eh_frame_with_functions(
        [(0x1000, 0x40), (0x1000, 0x20)], eh_address=0x8000
    )
    rescan = _indexed_table(long_first, pairs)
    assert rescan.row_for(0x1030).cfa.offset == 8
    assert rescan.indexed and rescan.error is None

    short_first, pairs = _eh_frame_with_functions(
        [(0x1000, 0x20), (0x1000, 0x40)], eh_address=0x8000
    )
    first_entry = _indexed_table(short_first, pairs)
    assert first_entry.row_for(0x1010).cfa.offset == 8
    assert first_entry.row_for(0x1030).cfa.offset == 12
    assert first_entry.indexed and first_entry.error is None


def test_indexed_duplicate_start_alternate_decode_failure_degrades():
    eh_data, pairs = _eh_frame_with_functions([(0x1000, 0x20)], eh_address=0x8000)
    table = _indexed_table(eh_data, [(0x1000, 0x8000 + len(eh_data) - 2), pairs[0]])
    assert table.indexed
    row = table.row_for(0x1004)
    assert not table.indexed
    assert table.index_error == "eh-hdr-fde-out-of-range"
    assert table.error is None
    assert row.cfa.offset == 8


_FIXED_PACK = {
    (DW_EH_PE_ABSPTR, 4): "I",
    (DW_EH_PE_ABSPTR, 8): "Q",
    (DW_EH_PE_UDATA2, 4): "H",
    (DW_EH_PE_UDATA4, 4): "I",
    (DW_EH_PE_UDATA8, 8): "Q",
    (DW_EH_PE_UDATA8, 4): "Q",
    (DW_EH_PE_SDATA2, 4): "h",
    (DW_EH_PE_SDATA4, 4): "i",
    (DW_EH_PE_SDATA8, 8): "q",
    (DW_EH_PE_SDATA8, 4): "q",
}


def _fixed_hdr(encoding, rows, *, address_size=4, count=None):
    pack = _FIXED_PACK[(encoding & 0x0F, address_size)]
    out = bytearray([1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, encoding])
    out += struct.pack("<I", len(rows) if count is None else count)
    for row in rows:
        for value in row:
            out += struct.pack(f"<{pack}", value)
    return bytes(out)


@pytest.mark.parametrize(
    "encoding,address_size,rows",
    [
        (DW_EH_PE_ABSPTR, 4, ((0x10, 0x1000), (0x80000010, 0x1010))),
        (DW_EH_PE_ABSPTR, 8, ((0x10, 0x1000), (0x8000000000000010, 0x1010))),
        (DW_EH_PE_UDATA2, 4, ((0x10, 0x1000), (0x8010, 0x1010))),
        (DW_EH_PE_UDATA4, 4, ((0x10, 0x1000), (0x80000010, 0x1010))),
        (DW_EH_PE_UDATA8, 8, ((0x10, 0x1000), (0x8000000000000010, 0x1010))),
        (DW_EH_PE_SDATA2, 4, ((0x10, 0x1000), (0x7FF0, 0x1010))),
        (DW_EH_PE_SDATA4, 4, ((0x10, 0x1000), (0x7FFFFFF0, 0x1010))),
        (DW_EH_PE_SDATA8, 8, ((0x10, 0x1000), (0x7FFFFFFFFFFFFFF0, 0x1010))),
    ],
)
def test_fixed_table_encodings_read_the_exact_width_and_signedness(
    encoding, address_size, rows
):
    parsed = cfi.parse_eh_frame_hdr(
        _fixed_hdr(encoding, rows, address_size=address_size),
        hdr_address=0x7000,
        eh_frame_address=0x1000,
        eh_frame_size=0x100,
        address_size=address_size,
        endian="little",
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert parsed.starts == tuple(loc for loc, _fde in rows)
    assert parsed.fde_addresses == tuple(fde for _loc, fde in rows)
    assert parsed.table_encoding == encoding


@pytest.mark.parametrize(
    "encoding,address_size",
    [(DW_EH_PE_SDATA2, 4), (DW_EH_PE_SDATA4, 4), (DW_EH_PE_SDATA8, 8)],
)
def test_signed_fixed_table_values_must_stay_non_negative(encoding, address_size):
    assert (
        cfi.parse_eh_frame_hdr(
            _fixed_hdr(encoding, ((-0x10, 0x1000),), address_size=address_size),
            hdr_address=0x7000,
            eh_frame_address=0x1000,
            eh_frame_size=0x100,
            address_size=address_size,
            endian="little",
        )
        == "eh-hdr-malformed"
    )


@pytest.mark.parametrize(
    "encoding,rows",
    [
        (DW_EH_PE_ABSPTR, ((0x10, 0x10), (0x1010, 0x20))),
        (DW_EH_PE_UDATA2, ((0x10, 0x10), (0x1010, 0x20))),
        (DW_EH_PE_UDATA4, ((0x10, 0x10), (0x1010, 0x20))),
        (DW_EH_PE_UDATA8, ((0x10, 0x10), (0x1010, 0x20))),
        (DW_EH_PE_SDATA2, ((0x10, 0x10), (0x1010, 0x20))),
        (DW_EH_PE_SDATA4, ((0x10, 0x10), (0x1010, 0x20))),
        (DW_EH_PE_SDATA8, ((0x10, 0x10), (0x1010, 0x20))),
    ],
)
def test_datarel_table_values_are_relative_to_the_header(encoding, rows):
    hdr_address = 0x9000
    parsed = cfi.parse_eh_frame_hdr(
        _fixed_hdr(encoding | DW_EH_PE_DATAREL, rows),
        hdr_address=hdr_address,
        eh_frame_address=0x8000,
        eh_frame_size=0x4000,
        address_size=4,
        endian="little",
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert parsed.starts == tuple(hdr_address + loc for loc, _fde in rows)
    assert parsed.fde_addresses == tuple(hdr_address + fde for _loc, fde in rows)


def test_table_entries_at_the_address_space_edges_are_rejected():
    limit = 1 << 32
    at_limit = _fixed_hdr(
        DW_EH_PE_DATAREL | DW_EH_PE_UDATA4, ((limit - 0x7000, 0x1000),)
    )
    assert (
        cfi.parse_eh_frame_hdr(
            at_limit,
            hdr_address=0x7000,
            eh_frame_address=0x8000,
            eh_frame_size=0x100,
            address_size=4,
            endian="little",
        )
        == "eh-hdr-malformed"
    )
    fde_at_limit = _fixed_hdr(
        DW_EH_PE_DATAREL | DW_EH_PE_UDATA4, ((0x1000, limit - 0x7000),)
    )
    assert (
        cfi.parse_eh_frame_hdr(
            fde_at_limit,
            hdr_address=0x7000,
            eh_frame_address=0x8000,
            eh_frame_size=0x100,
            address_size=4,
            endian="little",
        )
        == "eh-hdr-malformed"
    )


def test_zero_address_fde_entries_are_accepted_at_section_start():
    parsed = cfi.parse_eh_frame_hdr(
        _fixed_hdr(DW_EH_PE_DATAREL | DW_EH_PE_SDATA4, ((-0x7000, -0x7000),)),
        hdr_address=0x7000,
        eh_frame_address=0,
        eh_frame_size=0x100,
        address_size=4,
        endian="little",
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert parsed.starts == (0,)
    assert parsed.fde_addresses == (0,)


def _general_hdr(table_enc, rows, *, address_size=4):
    out = bytearray([1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, table_enc])
    out += struct.pack("<I", len(rows))
    fmt = table_enc & 0x0F
    if fmt == DW_EH_PE_ULEB128:
        for start, fde in rows:
            out += _uleb(start) + _uleb(fde)
        return bytes(out)
    pack = _FIXED_PACK[(fmt, address_size)]
    for start, fde in rows:
        out += struct.pack(f"<{pack}{pack}", start, fde)
    return bytes(out)


@pytest.mark.parametrize(
    "table_enc,pointer_context,rows,expected",
    [
        (
            DW_EH_PE_DATAREL | DW_EH_PE_ULEB128,
            None,
            ((0x1000, 0x1000),),
            ((0x8000,), (0x8000,)),
        ),
        (
            DW_EH_PE_TEXTREL | DW_EH_PE_ULEB128,
            EncodedPointerContext(text_base=0x1000),
            ((0x1010, 0x7000),),
            ((0x2010,), (0x8000,)),
        ),
        (
            DW_EH_PE_DATAREL | DW_EH_PE_INDIRECT | DW_EH_PE_UDATA4,
            EncodedPointerContext(
                read=lambda address, size: (address + 4).to_bytes(size, "little")
            ),
            ((0x1000, 0xFFC),),
            ((0x8004,), (0x8000,)),
        ),
        (
            DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
            None,
            ((0xFF8, 0xFF4),),
            ((0x8000,), (0x8000,)),
        ),
    ],
)
def test_general_table_encodings_use_the_header_pointer_context(
    table_enc, pointer_context, rows, expected
):
    parsed = cfi.parse_eh_frame_hdr(
        _general_hdr(table_enc, rows),
        hdr_address=0x7000,
        eh_frame_address=0x8000,
        eh_frame_size=0x100,
        address_size=4,
        endian="little",
        pointer_context=pointer_context,
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert (parsed.starts, parsed.fde_addresses) == expected
    assert parsed.fde_count == len(rows)


@pytest.mark.parametrize(
    "table_enc,rows",
    [
        (DW_EH_PE_TEXTREL | DW_EH_PE_ULEB128, ((0x1000, 0x8000),)),
        (DW_EH_PE_INDIRECT | DW_EH_PE_ULEB128, ((0x1000, 0x8000),)),
        (
            DW_EH_PE_INDIRECT | DW_EH_PE_DATAREL | DW_EH_PE_ULEB128,
            ((0x1000, 0x1000),),
        ),
    ],
)
def test_general_table_encodings_without_a_base_or_reader_are_rejected(table_enc, rows):
    assert (
        cfi.parse_eh_frame_hdr(
            _general_hdr(table_enc, rows),
            hdr_address=0x7000,
            eh_frame_address=0x8000,
            eh_frame_size=0x100,
            address_size=4,
            endian="little",
        )
        == "eh-hdr-truncated"
    )


def test_parsed_header_records_every_field():
    parsed = cfi.parse_eh_frame_hdr(
        _build_eh_frame_hdr(
            hdr_address=0x7000,
            eh_address=0x8000,
            pairs=[(0x1000, 0x8000)],
            table_enc=DW_EH_PE_DATAREL | DW_EH_PE_SDATA4,
        ),
        hdr_address=0x7000,
        eh_frame_address=0x8000,
        eh_frame_size=0x100,
        address_size=4,
        endian="little",
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert parsed.hdr_address == 0x7000
    assert parsed.eh_frame_address == 0x8000
    assert parsed.eh_frame_ptr_encoding == DW_EH_PE_PCREL | DW_EH_PE_SDATA4
    assert parsed.fde_count_encoding == DW_EH_PE_UDATA4
    assert parsed.table_encoding == DW_EH_PE_DATAREL | DW_EH_PE_SDATA4
    assert parsed.fde_count == 1
    assert parsed.starts == (0x1000,)
    assert parsed.fde_addresses == (0x8000,)


def test_fde_count_boundary_rejects_only_overflow():
    from core.backtrace import unwind_cfi as module

    limit = module.MAX_FDE_COUNT
    header = bytes(
        [1, DW_EH_PE_OMIT, DW_EH_PE_UDATA4, DW_EH_PE_DATAREL | DW_EH_PE_SDATA4]
    )
    assert (
        cfi.parse_eh_frame_hdr(
            header + struct.pack("<I", limit),
            hdr_address=0x7000,
            eh_frame_address=0x8000,
            eh_frame_size=0x100,
            address_size=4,
            endian="little",
        )
        == "eh-hdr-truncated"
    )
    assert (
        cfi.parse_eh_frame_hdr(
            header + struct.pack("<I", limit + 1),
            hdr_address=0x7000,
            eh_frame_address=0x8000,
            eh_frame_size=0x100,
            address_size=4,
            endian="little",
        )
        == "eh-hdr-record-limit"
    )


def _eh_frame_datarel(functions, *, eh_address=0x8000, data_base=0x4000):
    cie_body = (
        b"\x00" * 4
        + b"\x01zR\x00\x01\x7c\x0e\x01"
        + bytes([DW_EH_PE_DATAREL | DW_EH_PE_SDATA4])
        + b"\x0c\x0d\x00"
    )
    blob = bytearray(struct.pack("<I", len(cie_body)) + cie_body)
    pairs: list[tuple[int, int]] = []
    for index, (start, size) in enumerate(functions):
        fde_offset = len(blob)
        id_pos = fde_offset + 4
        cfa_offset = 8 + (index % 7) * 4
        body = (
            struct.pack("<I", id_pos)
            + struct.pack("<i", start - data_base)
            + struct.pack("<I", size)
            + bytes([0x00, 0x0E, cfa_offset])
        )
        blob.extend(struct.pack("<I", len(body)) + body)
        pairs.append((start, eh_address + fde_offset))
    return bytes(blob), pairs


def test_pointer_context_reaches_indexed_and_linear_fde_decoding():
    eh_data, pairs = _eh_frame_datarel([(0x1000, 0x40), (0x1040, 0x40)])
    context = EncodedPointerContext(data_base=0x4000)

    linear = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        pointer_context=context,
    )
    assert linear.error is None
    assert linear.row_for(0x1004).cfa.offset == 8
    assert linear.row_for(0x1044).cfa.offset == 12
    without = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
    )
    assert without.row_for(0x1004) is None

    bogus = _forwarded_hdr(0x8000, [(0x1000, 0x8000 + len(eh_data) - 2), pairs[1]])
    indexed = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        pointer_context=EncodedPointerContext(data_base=0x4000, text_base=0x7000),
        eh_frame_hdr=(0x7000, bogus),
    )
    assert indexed.indexed
    assert indexed.row_for(0x1044).cfa.offset == 12
    assert indexed.indexed

    degraded = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        pointer_context=EncodedPointerContext(data_base=0x4000, text_base=0x7000),
        eh_frame_hdr=(0x7000, bogus),
    )
    assert degraded.row_for(0x1004).cfa.offset == 8
    assert not degraded.indexed
    assert degraded.index_error == "eh-hdr-fde-out-of-range"


def _forwarded_hdr(eh_address, pairs, *, text_base=0x7000):
    out = bytearray(
        [1, DW_EH_PE_TEXTREL | DW_EH_PE_SDATA4, DW_EH_PE_UDATA4, DW_EH_PE_ULEB128]
    )
    out += struct.pack("<i", eh_address - text_base)
    out += struct.pack("<I", len(pairs))
    for start, fde_addr in pairs:
        out += _uleb(start) + _uleb(fde_addr)
    return bytes(out)


def test_index_pointer_encoding_uses_the_supplied_text_base():
    eh_data, pairs = _eh_frame_datarel([(0x1000, 0x40)])
    hdr_data = _forwarded_hdr(0x8000, pairs)
    indexed = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        pointer_context=EncodedPointerContext(data_base=0x4000, text_base=0x7000),
        eh_frame_hdr=(0x7000, hdr_data),
    )
    assert indexed.indexed
    assert indexed.row_for(0x1004).cfa.offset == 8

    unindexed = cfi.parse_cfi_section(
        eh_data,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        pointer_context=EncodedPointerContext(data_base=0x4000),
        eh_frame_hdr=(0x7000, hdr_data),
    )
    assert not unindexed.indexed
    assert unindexed.index_error == "eh-hdr-malformed"


def test_general_table_allows_repeated_start_addresses():
    parsed = cfi.parse_eh_frame_hdr(
        _general_hdr(DW_EH_PE_ULEB128, ((0x1000, 0x8000), (0x1000, 0x8010))),
        hdr_address=0x7000,
        eh_frame_address=0x8000,
        eh_frame_size=0x100,
        address_size=4,
        endian="little",
    )
    assert isinstance(parsed, cfi.EhFrameHdr)
    assert parsed.starts == (0x1000, 0x1000)
    assert parsed.fde_addresses == (0x8000, 0x8010)


def test_fde_address_at_the_section_end_is_rejected():
    hdr_data = _fixed_hdr(
        DW_EH_PE_DATAREL | DW_EH_PE_SDATA4, ((0x1000, 0x8000 + 0x100 - 0x7000),)
    )
    table = cfi.parse_cfi_section(
        b"\x00\x00\x00\x00" + b"\x00" * 0xFC,
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, hdr_data),
    )
    assert not table.indexed
    assert table.index_error == "eh-hdr-fde-out-of-range"


def test_index_of_a_minimal_section_still_dispatches():
    hdr_data = _fixed_hdr(DW_EH_PE_SDATA4, ((0x1000, 0x8000),))
    table = cfi.parse_cfi_section(
        b"\x00\x00\x00\x00",
        section_address=0x8000,
        address_size=4,
        endian="little",
        is_eh_frame=True,
        eh_frame_hdr=(0x7000, hdr_data),
    )
    assert table.indexed
    assert bool(table) is True
    assert table.row_for(0x1004) is None
    assert table.index_error == "cfi-truncated-unit"


def test_indexed_cie_may_sit_behind_another_unit():
    extra_body = b"\x00" * 4 + b"\x01\x00\x01\x7c\x0e"
    extra = struct.pack("<I", len(extra_body)) + extra_body
    real_body = b"\x00" * 4 + b"\x01zR\x00\x01\x7c\x0e\x01\x1b\x0c\x0d\x00"
    real = struct.pack("<I", len(real_body)) + real_body
    fde_offset = len(extra) + len(real)
    id_pos = fde_offset + 4
    pc_pos = id_pos + 4
    body = (
        struct.pack("<I", id_pos - len(extra))
        + struct.pack("<i", 0x1000 - (0x8000 + pc_pos))
        + struct.pack("<I", 0x20)
        + b"\x00\x0e\x08"
    )
    eh_data = extra + real + struct.pack("<I", len(body)) + body
    table = _indexed_table(eh_data, [(0x1000, 0x8000 + fde_offset)])
    assert table.indexed
    assert table.row_for(0x1004).cfa.offset == 8
    assert table.indexed


def test_indexed_cie_version_4_address_size_is_checked():
    cie_body = b"\x00" * 4 + b"\x04zR\x00\x04\x00\x01\x7c\x0e\x01\x1b\x0c\x0d\x00"
    cie = struct.pack("<I", len(cie_body)) + cie_body
    fde_offset = len(cie)
    id_pos = fde_offset + 4
    body = (
        struct.pack("<I", id_pos)
        + struct.pack("<i", 0x1000 - (0x8000 + id_pos + 4))
        + struct.pack("<I", 0x20)
        + b"\x00\x0e\x08"
    )
    eh_data = cie + struct.pack("<I", len(body)) + body
    pair = [(0x1000, 0x8000 + fde_offset)]
    table = _indexed_table(eh_data, pair)
    assert table.indexed
    assert table.row_for(0x1004).cfa.offset == 8
    assert table.indexed

    odd = cfi.CfiTable(
        (),
        address_size=8,
        endian="little",
        eh_frame_hdr=table._index,
        eh_frame_data=eh_data,
        eh_frame_address=0x8000,
    )
    assert odd._decode_indexed_cie(0, fde_offset) is None
