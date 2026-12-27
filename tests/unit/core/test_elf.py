"""Unit tests for ELF macro definitions and integer literals."""

from __future__ import annotations

import struct
from collections.abc import Sequence
from pathlib import Path

from core.elf import (
    macro_definitions_from_elf,
    parse_integer_literal,
    scan_definitions,
    section_payloads,
)


def _elf64(sections: dict[str, bytes]) -> bytes:
    """A minimal little-endian ELF64 carrying *sections*."""
    shstr = b""
    name_offsets: dict[str, int] = {}
    for name in [*sections, ".shstrtab"]:
        name_offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"

    payload = b""
    data_offsets: dict[str, int] = {}
    for name, blob in sections.items():
        data_offsets[name] = 64 + len(payload)
        payload += blob
    shstr_offset = 64 + len(payload)
    payload += shstr
    shoff = 64 + len(payload)

    entries = [b"\x00" * 64]
    for name, blob in sections.items():
        entries.append(
            struct.pack(
                "<IIQQQQIIQQ",
                name_offsets[name],
                1,
                0,
                0,
                data_offsets[name],
                len(blob),
                0,
                0,
                1,
                0,
            )
        )
    entries.append(
        struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[".shstrtab"],
            3,
            0,
            0,
            shstr_offset,
            len(shstr),
            0,
            0,
            1,
            0,
        )
    )
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header += struct.pack("<HHI", 1, 0x28, 1)
    header += struct.pack("<QQQ", 0, 0, shoff)
    header += struct.pack("<IHHHHHH", 0, 64, 0, 0, 64, len(entries), len(entries) - 1)
    assert len(header) == 64
    return header + payload + b"".join(entries)


def test_definition_strings_are_recognised_with_their_suffix():
    """A macro definition is a ``NAME VALUE`` string, suffix included."""
    blob = b"RT_VERSION 4L\x00RT_VER_NUM 0x40005\x00RT_SUBVERSION 0\x00"

    assert scan_definitions(blob) == {
        "RT_VERSION": "4L",
        "RT_VER_NUM": "0x40005",
        "RT_SUBVERSION": "0",
    }


def test_ordinary_debug_strings_are_not_mistaken_for_definitions():
    """Types, paths and producers must not leak into the definition map."""
    blob = (
        b"struct tskTaskControlBlock\x00"
        b"/tmp/build/src/thread.c\x00"
        b"GNU C17 15.2.1 -g3 -gdwarf-4\x00"
        b"RT_VERSION 4L\x00"
        b"RT_VERSION 4L extra words\x00"
    )

    assert scan_definitions(blob) == {"RT_VERSION": "4L"}


def test_integer_literals_accept_c_suffixes_and_reject_junk():
    """The image stores C literals; a suffix is not a parse failure."""
    assert parse_integer_literal("4L") == 4
    assert parse_integer_literal("0x40005") == 0x40005
    assert parse_integer_literal("8UL") == 8
    assert parse_integer_literal("n/a") is None
    assert parse_integer_literal("") is None


def test_section_walk_finds_the_debug_sections():
    """The section-header walk is what makes the file scan usable."""
    payloads = {".debug_macro": b"inline text\x00", ".debug_str": b"RT_VERSION 4L\x00"}
    sections = section_payloads(_elf64(payloads))

    assert sections[".debug_str"] == b"RT_VERSION 4L\x00"
    assert sections[".debug_macro"] == b"inline text\x00"


def test_definitions_come_from_the_macro_and_string_sections():
    """Inline and indirect definitions are both recovered from the image."""
    image = _elf64(
        {
            # Inline form: the definition text sits in .debug_macro itself.
            ".debug_macro": b"\x01RT_REVISION 5L\x00",
            # Indirect form: the text is in .debug_str.
            ".debug_str": b"RT_VERSION 4L\x00RT_SUBVERSION 0L\x00",
        }
    )
    tmp = Path(__file__).with_name("synthetic-macros.elf")
    tmp.write_bytes(image)
    try:
        assert macro_definitions_from_elf(tmp) == {
            "RT_REVISION": "5L",
            "RT_VERSION": "4L",
            "RT_SUBVERSION": "0L",
        }
    finally:
        tmp.unlink()


def test_non_elf_and_missing_files_degrade_to_no_definitions():
    """An unreadable image is an empty map, never an exception."""
    tmp = Path(__file__).with_name("not-an-elf.bin")
    tmp.write_bytes(b"not an elf at all")
    try:
        assert macro_definitions_from_elf(tmp) == {}
        assert macro_definitions_from_elf(tmp.with_name("missing-file.bin")) == {}
        assert section_payloads(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8) == {}
    finally:
        tmp.unlink()


def _build_elf(
    *,
    is_64: bool = False,
    endian: str = "little",
    machine: int = 40,
    flags: int = 0,
    ident_ver: int = 1,
    sections: Sequence[tuple[int, int, int, int, bytes, int, int]] | None = None,
    shnum_override: int | None = None,
    shstrndx_override: int | None = None,
    shentsize_override: int | None = None,
    phdrs: Sequence[tuple[int, int, int, int, int]] | None = None,
) -> bytes:
    """Build customizable 32/64-bit little/big-endian ELF bytes for edge tests."""
    order = "<" if endian == "little" else ">"
    sec_list = sections or []
    ehsize = 64 if is_64 else 52
    phsize = (56 if is_64 else 32) if phdrs else 0
    shsize = 64 if is_64 else 40
    phoff = ehsize if phdrs else 0
    cursor = ehsize + phsize * len(phdrs or [])

    payload_parts: list[bytes] = []
    sh_entries: list[bytes] = []
    for name_off, stype, sflags, saddr, sdata, slink, sh_size_override in sec_list:
        if stype in {0, 8}:
            off = 0
            sz = sh_size_override or len(sdata)
        else:
            off = cursor
            payload_parts.append(sdata)
            cursor += len(sdata)
            sz = sh_size_override or len(sdata)
        if is_64:
            sh_entries.append(
                struct.pack(
                    f"{order}IIQQQQIIQQ",
                    name_off,
                    stype,
                    sflags,
                    saddr,
                    off,
                    sz,
                    slink,
                    0,
                    1,
                    0,
                )
            )
        else:
            sh_entries.append(
                struct.pack(
                    f"{order}IIIIIIIIII",
                    name_off,
                    stype,
                    sflags,
                    saddr,
                    off,
                    sz,
                    slink,
                    0,
                    1,
                    0,
                )
            )

    ph_bytes = b""
    if phdrs:
        for p_type, p_offset, p_vaddr, p_filesz, p_memsz in phdrs:
            if is_64:
                ph_bytes += struct.pack(
                    f"{order}IIQQQQQQ",
                    p_type,
                    4,
                    p_offset,
                    p_vaddr,
                    p_vaddr,
                    p_filesz,
                    p_memsz,
                    8,
                )
            else:
                ph_bytes += struct.pack(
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

    shoff = cursor if sh_entries else 0
    shnum = len(sh_entries) if shnum_override is None else shnum_override
    shstrndx = 1 if shstrndx_override is None else shstrndx_override
    shentsize = shsize if shentsize_override is None else shentsize_override

    ei_class = 2 if is_64 else 1
    ei_data = 1 if endian == "little" else 2
    ident = b"\x7fELF" + bytes([ei_class, ei_data, ident_ver, 0]) + b"\x00" * 8
    if is_64:
        hdr = ident + struct.pack(
            f"{order}HHIQQQIHHHHHH",
            2,
            machine,
            1,
            0,
            phoff,
            shoff,
            flags,
            ehsize,
            phsize,
            len(phdrs or []),
            shentsize,
            shnum,
            shstrndx,
        )
    else:
        hdr = ident + struct.pack(
            f"{order}HHIIIIIHHHHHH",
            2,
            machine,
            1,
            0,
            phoff,
            shoff,
            flags,
            ehsize,
            phsize,
            len(phdrs or []),
            shentsize,
            shnum,
            shstrndx,
        )
    return hdr + ph_bytes + b"".join(payload_parts) + b"".join(sh_entries)


def test_elf_image_bounds_headers_and_from_path(tmp_path: Path):
    from core.backtrace.unwind_types import UnwindError
    from core.elf import (
        EM_ARM,
        MAX_ELF_BYTES,
        MAX_SECTION_COUNT,
        PT_GNU_EH_FRAME,
        SHF_EXECINSTR,
        SHT_NOBITS,
        SHT_PROGBITS,
        SHT_STRTAB,
        ElfImage,
        ElfSection,
        iter_elf_section_headers,
    )

    err = UnwindError("bad-dwarf")
    assert err.reason == "bad-dwarf" and str(err) == "bad-dwarf"

    # eh_frame_hdr_source & section_bounds
    img_hdr = ElfImage(
        4,
        "little",
        EM_ARM,
        sections=(ElfSection(".eh_frame_hdr", 0x2000, b"\x01\x00\x00\x00", 0, 1),),
        nobits_sections=((".bss", 0x3000, 16), (".empty_bss", 0x4000, 0)),
    )
    assert img_hdr.eh_frame_hdr_source() == ((0x2000, b"\x01\x00\x00\x00"), None)
    assert img_hdr.section_bounds(".eh_frame_hdr") == (0x2000, 0x2004)
    assert img_hdr.section_bounds(".bss") == (0x3000, 0x3010)
    assert img_hdr.section_bounds(".empty_bss") is None
    assert img_hdr.section_bounds(".missing") is None
    assert ElfImage(4, "little", EM_ARM, sections=()).eh_frame_hdr_source() == (
        None,
        None,
    )
    assert ElfImage(
        4,
        "little",
        EM_ARM,
        sections=(ElfSection(".eh_frame_hdr", 0x2000, b"", 0, 1),),
    ).eh_frame_hdr_source() == (None, None)

    # iter_elf_section_headers validation failures
    assert iter_elf_section_headers(b"\x7fELF") is None
    assert iter_elf_section_headers(b"NOT_ELF" + b"\x00" * 64) is None
    assert iter_elf_section_headers(b"\x7fELF\x09\x01\x01\x00" + b"\x00" * 64) is None
    assert iter_elf_section_headers(b"\x7fELF\x01\x09\x01\x00" + b"\x00" * 64) is None
    assert iter_elf_section_headers(b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 16) is None
    assert iter_elf_section_headers(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 24) is None

    shstr = b"\x00.shstrtab\x00.text\x00.bss\x00.empty\x00"
    valid_secs = [
        (0, 0, 0, 0, b"", 0, 0),
        (1, SHT_STRTAB, 0, 0, shstr, 0, 0),
        (11, SHT_PROGBITS, SHF_EXECINSTR, 0x1000, b"\x00\xbf\x00\xbf", 0, 0),
        (17, SHT_NOBITS, 2, 0x2000, b"", 0, 32),
        (17, SHT_NOBITS, 0, 0x3000, b"", 0, 16),
        (22, SHT_PROGBITS, 0, 0x4000, b"", 0, 0),
        (0, SHT_PROGBITS, 0, 0x5000, b"aa", 0, 0),
    ]
    valid_blob = _build_elf(is_64=False, sections=valid_secs)
    table = iter_elf_section_headers(valid_blob)
    assert table is not None and len(list(table)) == len(valid_secs)

    parsed_img = ElfImage.from_bytes(valid_blob)
    assert parsed_img is not None
    assert parsed_img.nobits_sections == ((".bss", 0x2000, 32),)

    # Extended shnum (shnum==0 -> section 0 size) and extended shstrndx (0xFFFF -> section 0 link)
    ext_secs = [
        (0, 0, 0, 0, b"", 1, 2),
        (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
    ]
    ext_blob = _build_elf(
        is_64=False, sections=ext_secs, shnum_override=0, shstrndx_override=0xFFFF
    )
    ext_table = iter_elf_section_headers(ext_blob)
    assert ext_table is not None and len(ext_table.headers) == 2

    # Extended shnum failures
    assert (
        iter_elf_section_headers(
            _build_elf(is_64=False, sections=ext_secs, shnum_override=0)[
                : 52 + len(b"\x00.shstrtab\x00") + 10
            ]
        )
        is None
    )
    bad_ext_zero = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 1, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        shnum_override=0,
    )
    assert iter_elf_section_headers(bad_ext_zero) is None
    bad_ext_huge = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 1, MAX_SECTION_COUNT + 1),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        shnum_override=0,
    )
    assert iter_elf_section_headers(bad_ext_huge) is None

    # Other header rejection cases
    assert iter_elf_section_headers(_build_elf(sections=[])) is None
    assert (
        iter_elf_section_headers(_build_elf(sections=ext_secs, shentsize_override=10))
        is None
    )
    assert (
        iter_elf_section_headers(
            _build_elf(sections=ext_secs, shnum_override=MAX_SECTION_COUNT + 1)
        )
        is None
    )
    assert (
        iter_elf_section_headers(_build_elf(sections=ext_secs, shnum_override=50))
        is None
    )
    assert (
        iter_elf_section_headers(_build_elf(sections=ext_secs, shstrndx_override=0))
        is None
    )
    assert (
        iter_elf_section_headers(_build_elf(sections=ext_secs, shstrndx_override=5))
        is None
    )
    assert iter_elf_section_headers(valid_blob[:-5]) is None

    # Bad shstrtab offset/size
    bad_shstr = _build_elf(
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 9999),
        ]
    )
    assert iter_elf_section_headers(bad_shstr) is None

    # from_bytes specific rejections
    assert ElfImage.from_bytes(_build_elf(ident_ver=2, sections=ext_secs)) is None
    assert (
        ElfImage.from_bytes(
            _build_elf(
                sections=[
                    (0, 0, 0, 0, b"", 0, 0),
                    (1, SHT_STRTAB, 0, 0, b"X.shstrtab\x00", 0, 0),
                ]
            )
        )
        is None
    )
    assert (
        ElfImage.from_bytes(
            _build_elf(
                sections=[
                    (0, 0, 0, 0, b"", 0, 0),
                    (1, SHT_STRTAB, 0, 0, b"\x00unterminated", 0, 0),
                ]
            )
        )
        is None
    )
    assert (
        ElfImage.from_bytes(
            _build_elf(
                sections=[
                    (0, 0, 0, 0, b"", 0, 0),
                    (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00.text\x00", 0, 0),
                    (11, SHT_PROGBITS, 4, 0x1000, b"\x00\x00", 0, 9999),
                ]
            )
        )
        is None
    )

    # Non-PT_GNU_EH_FRAME phdr skipped before PT_GNU_EH_FRAME
    eh_shstr = b"\x00.shstrtab\x00.eh_frame_hdr\x00"
    eh_blob = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, eh_shstr, 0, 0),
            (11, SHT_PROGBITS, 2, 0x2000, b"\x01\x1b\x03\x3b", 0, 0),
        ],
        phdrs=[
            (1, 0, 0x1000, 4, 4),
            (PT_GNU_EH_FRAME, 52 + 64 + len(eh_shstr), 0x2000, 4, 4),
        ],
    )
    eh_img = ElfImage.from_bytes(eh_blob)
    assert eh_img is not None and eh_img.gnu_eh_frame == (0x2000, b"\x01\x1b\x03\x3b")

    # ElfImage.from_path
    elf_file = tmp_path / "valid.elf"
    elf_file.write_bytes(valid_blob)
    assert ElfImage.from_path(elf_file) is not None
    assert ElfImage.from_path(tmp_path / "missing.elf") is None
    huge_file = tmp_path / "huge.elf"
    with huge_file.open("wb") as fh:
        fh.truncate(MAX_ELF_BYTES + 1)
    assert ElfImage.from_path(huge_file) is None


def test_elf_symbol_tables_leb128_attributes_cpu_and_debug_helpers():
    from core.elf import (
        ARM_CONVENTION,
        EM_ARM,
        EM_RISCV,
        MAX_ATTRIBUTE_BYTES,
        SHF_EXECINSTR,
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        STT_FUNC,
        Cpu,
        ElfImage,
        ElfSection,
        _read_sleb,
        cpu_of,
        file_attributes,
        parse_integer_literal,
        read_cstring_at,
        read_uleb128,
        resolve_symbol_or_elf,
        section_payloads,
    )

    # _parse_code_symbols: 32-bit and 64-bit, valid + invalid entries
    strtab = b"\x00fn_ok\x00fn_zero\x00\x00unterm"
    sym_unterm = strtab.index(b"unterm")
    sym_empty = strtab.index(b"\x00", 15)
    sym32 = b"".join(
        [
            struct.pack("<IIIBBH", 1, 0x1001, 4, STT_FUNC, 0, 2),  # fn_ok (thumb)
            struct.pack("<IIIBBH", 7, 0x1010, 0, STT_FUNC, 0, 2),  # fn_zero
            struct.pack("<IIIBBH", 999, 0x1020, 4, STT_FUNC, 0, 2),  # bad name_at
            struct.pack("<IIIBBH", 1, 0x1030, 4, STT_FUNC, 0, 0),  # section 0
            struct.pack("<IIIBBH", 1, 0x1040, 4, STT_FUNC, 0, 1),  # non-alloc section
            struct.pack(
                "<IIIBBH", sym_unterm, 0x1050, 4, STT_FUNC, 0, 2
            ),  # unterminated
            struct.pack("<IIIBBH", sym_empty, 0x1060, 4, STT_FUNC, 0, 2),  # empty name
        ]
    )
    shstr32 = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00"
    img32 = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            machine=EM_ARM,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr32, 0, 0),
                (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 0x80, 0, 0),
                (17, SHT_SYMTAB, 0, 0, sym32, 4, 0),
                (25, SHT_STRTAB, 0, 0, strtab, 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    assert img32 is not None
    assert len(img32.symbols) == 1 and img32.symbols[0].thumb is True
    assert len(img32.zero_size_functions) == 1

    # Bad symtab link, bad strtab bounds (via unnamed section skipping from_bytes size check), misaligned symtab size
    for sym_name_off, sym_link, sym_size_ov, str_name_off, str_size_ov in (
        (17, 0, 0, 25, 0),
        (17, 99, 0, 25, 0),
        (0, 4, 9999, 25, 0),
        (17, 4, 0, 0, 9999),
        (17, 4, 5, 25, 0),
    ):
        bad_sym_img = ElfImage.from_bytes(
            _build_elf(
                is_64=False,
                sections=[
                    (0, 0, 0, 0, b"", 0, 0),
                    (1, SHT_STRTAB, 0, 0, shstr32, 0, 0),
                    (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 16, 0, 0),
                    (sym_name_off, SHT_SYMTAB, 0, 0, sym32[:16], sym_link, sym_size_ov),
                    (str_name_off, SHT_STRTAB, 0, 0, strtab, 0, str_size_ov),
                ],
            )
        )
        assert bad_sym_img is not None and bad_sym_img.symbols == ()

    # read_uleb128 & _read_sleb boundaries
    assert read_uleb128(b"\x80" * 10 + b"\x00", 0, 11) is None
    assert read_uleb128(b"\x80", 0, 1) is None
    assert _read_sleb(b"\x80" * 10 + b"\x00", 0, 11) is None
    assert _read_sleb(b"\x80", 0, 1) is None
    assert _read_sleb(b"\x7f", 0, 1) == (-1, 1)
    assert _read_sleb(b"\x05", 0, 1) == (5, 1)

    # file_attributes error paths
    assert file_attributes(b"", b"aeabi") is None
    assert file_attributes(b"A" + b"\x00" * MAX_ATTRIBUTE_BYTES, b"aeabi") is None
    assert file_attributes(b"B\x05\x00\x00\x00x\x00", b"aeabi") is None
    assert file_attributes(b"A\x01\x00", b"aeabi") is None
    assert file_attributes(b"A\x04\x00\x00\x00", b"aeabi") is None
    assert file_attributes(b"A\x08\x00\x00\x00aeabi", b"aeabi") is None

    def _attr_section(
        vendor: bytes,
        sub_tag: int,
        body: bytes,
        sub_len_override: int | None = None,
        endian: str = "little",
    ) -> bytes:
        order = "<" if endian == "little" else ">"
        sub_len = (1 + 4 + len(body)) if sub_len_override is None else sub_len_override
        sub = bytes([sub_tag]) + struct.pack(f"{order}I", sub_len) + body
        sec_len = 4 + len(vendor) + 1 + len(sub)
        return b"A" + struct.pack(f"{order}I", sec_len) + vendor + b"\x00" + sub

    # Truncated subsection tag / len / bad subsection_end / non-1 subsection tag
    assert file_attributes(b"A\x0c\x00\x00\x00aeabi\x00\x80", b"aeabi") is None
    assert file_attributes(b"A\x0c\x00\x00\x00aeabi\x00\x01", b"aeabi") is None
    assert (
        file_attributes(_attr_section(b"aeabi", 1, b"", sub_len_override=2), b"aeabi")
        is None
    )
    assert file_attributes(_attr_section(b"aeabi", 2, b"\x01\x00"), b"aeabi") is None

    # aeabi tag 64 skip, tag 1/2/3 invalid & valid nested, tag 32/65, bad strings, bad int, conflict
    assert file_attributes(_attr_section(b"aeabi", 1, b"\x80"), b"aeabi") is None
    assert file_attributes(_attr_section(b"aeabi", 1, b"\x01\x00"), b"aeabi") is None
    assert (
        file_attributes(_attr_section(b"aeabi", 1, b"\x01\x02\x00\x00\x00"), b"aeabi")
        is None
    )
    assert (
        file_attributes(_attr_section(b"aeabi", 1, b"\x01\x05\x00\x00\x00"), b"aeabi")
        is None
    )
    assert (
        file_attributes(
            _attr_section(b"aeabi", 1, b"\x01\x06\x00\x00\x00\x80"), b"aeabi"
        )
        is None
    )
    assert file_attributes(_attr_section(b"aeabi", 1, b"\x20\x80"), b"aeabi") is None
    assert (
        file_attributes(_attr_section(b"aeabi", 1, b"\x04unterminated"), b"aeabi")
        is None
    )
    assert (
        file_attributes(_attr_section(b"aeabi", 1, b"\x04\xff\x00"), b"aeabi") is None
    )
    assert file_attributes(_attr_section(b"aeabi", 1, b"\x06\x80"), b"aeabi") is None
    nested = b"\x40\x01\x09\x00\x00\x00\x06\x0a\x07\x4d\x20\x01x\x00"
    assert file_attributes(_attr_section(b"aeabi", 1, nested), b"aeabi") == {
        6: 10,
        7: ord("M"),
        32: "x",
    }

    # Cpu.convention and cpu_of failure cases
    assert Cpu(None, "unknown", "unsupported-cpu").convention is None
    assert Cpu("armv7-m", "arm", "ok").convention == ARM_CONVENTION
    assert cpu_of(ElfImage(4, "little", 999, ())).reason == "unsupported-cpu"
    assert (
        cpu_of(ElfImage(4, "little", EM_ARM, ())).reason == "cpu-evidence-unavailable"
    )

    arm_64_blob = _attr_section(b"aeabi", 1, b"\x06\x0a\x07\x4d")
    assert (
        cpu_of(
            ElfImage(
                8,
                "little",
                EM_ARM,
                (ElfSection(".ARM.attributes", 0, arm_64_blob, 0, 1),),
            )
        ).reason
        == "unsupported-cpu"
    )
    arm_str_arch = _attr_section(b"aeabi", 1, b"\x07\x4d\x06\x0a")
    assert arm_str_arch is not None
    # tag 6 as string impossible in aeabi, test tag 28 != (0, 1) -> unsupported-abi
    arm_bad_vfp = _attr_section(b"aeabi", 1, b"\x06\x0a\x07\x4d\x1c\x02")
    assert (
        cpu_of(
            ElfImage(
                4,
                "little",
                EM_ARM,
                (ElfSection(".ARM.attributes", 0, arm_bad_vfp, 0, 1),),
            )
        ).reason
        == "unsupported-abi"
    )

    # RISC-V cpu_of errors
    assert (
        cpu_of(ElfImage(4, "little", EM_RISCV, ())).reason == "cpu-evidence-unavailable"
    )
    rv_no_arch = _attr_section(b"riscv", 1, b"\x04\x10")
    assert (
        cpu_of(
            ElfImage(
                4,
                "little",
                EM_RISCV,
                (ElfSection(".riscv.attributes", 0, rv_no_arch, 0, 1),),
            )
        ).reason
        == "cpu-evidence-unavailable"
    )
    rv_bad_arch = _attr_section(b"riscv", 1, b"\x05invalid\x00")
    assert (
        cpu_of(
            ElfImage(
                4,
                "little",
                EM_RISCV,
                (ElfSection(".riscv.attributes", 0, rv_bad_arch, 0, 1),),
            )
        ).reason
        == "unsupported-cpu"
    )
    rv_good_attr = _attr_section(b"riscv", 1, b"\x05rv32imac\x00")
    rv_big_attr = _attr_section(b"riscv", 1, b"\x05rv32imac\x00", endian="big")
    assert (
        cpu_of(
            ElfImage(
                4,
                "big",
                EM_RISCV,
                (ElfSection(".riscv.attributes", 0, rv_big_attr, 0, 1),),
                flags=1,
            )
        ).reason
        == "unsupported-abi"
    )
    assert (
        cpu_of(
            ElfImage(
                4,
                "little",
                EM_RISCV,
                (ElfSection(".riscv.attributes", 0, rv_good_attr, 0, 1),),
                flags=2,
            )
        ).reason
        == "cpu-evidence-conflict"
    )

    # parse_integer_literal, read_cstring_at, resolve_symbol_or_elf, section_payloads
    assert parse_integer_literal("é") is None
    assert parse_integer_literal("9" * 5000) is None
    assert read_cstring_at(b"abc\x00", -1) == (None, 4)
    assert read_cstring_at(b"abc\x00", 4) == (None, 4)
    assert read_cstring_at(b"abc", 0) == (None, 3)

    img_sym = ElfImage(4, "little", EM_ARM, (), anchors=(("sym", 0x1234),))

    def _raising_lookup(_name: str) -> int | None:
        raise RuntimeError("no symbol")

    assert resolve_symbol_or_elf("sym", _raising_lookup, img_sym) == 0x1234
    assert resolve_symbol_or_elf("sym", lambda _n: 0x5678, img_sym) == 0x5678
    assert resolve_symbol_or_elf("missing", None, None) is None
    assert section_payloads(b"\x7fELF\x09\x01\x01\x00" + b"\x00" * 64) == {}

    # resolve_static_symbol, function_containing miss, _prel31, normalize_pc, file_attributes subsection edges
    from core.elf import RISCV_CONVENTION, CodeSymbol, _prel31

    static_img = ElfImage(
        4,
        "little",
        EM_ARM,
        (),
        symbols=(
            CodeSymbol("helper.constprop.0", 0x1000, 8),
            CodeSymbol("dup.isra.0", 0x1010, 8),
            CodeSymbol("dup.part.0", 0x1020, 8),
        ),
        anchors=(("exact_fn", 0x2000),),
    )
    assert static_img.resolve_static_symbol("exact_fn") == 0x2000
    assert static_img.resolve_static_symbol("helper") == 0x1000
    assert static_img.resolve_static_symbol("dup") is None
    assert static_img.function_containing(0x9999) is None
    assert _prel31(0x7FFFFFFF, 0x1000) == 0x0FFF
    assert ARM_CONVENTION.normalize_pc(0x1001) == 0x1000
    assert RISCV_CONVENTION.normalize_pc(0x1001) == 0x1001

    assert file_attributes(b"A\x0b\x00\x00\x00aeabi\x00\x80", b"aeabi") is None
    assert file_attributes(b"A\x0c\x00\x00\x00aeabi\x00\x01\x00", b"aeabi") is None
    other_vendor = (
        b"A\x07\x00\x00\x00xx\x00" + _attr_section(b"aeabi", 1, b"\x06\x0a")[1:]
    )
    assert file_attributes(other_vendor, b"aeabi") == {6: 10}


def test_elf_mutation_hardening_contracts(tmp_path: Path):
    from core.elf import (
        ARM_CONVENTION,
        EM_ARM,
        EM_RISCV,
        MAX_ATTRIBUTE_BYTES,
        MAX_ELF_BYTES,
        MAX_ELF_READ,
        PT_GNU_EH_FRAME,
        RISCV_CONVENTION,
        SHF_EXECINSTR,
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        STT_FUNC,
        CodeSymbol,
        Cpu,
        ElfImage,
        ElfSection,
        _read_sleb,
        _sign_extend,
        convention_for_arch,
        cpu_of,
        file_attributes,
        iter_elf_section_headers,
        macro_definitions_from_elf,
        parse_integer_literal,
        read_cstring_at,
        read_uleb128,
        resolve_symbol_or_elf,
        scan_definitions,
        section_payloads,
    )

    def _attr(
        vendor: bytes,
        sub_tag: int,
        body: bytes,
        endian: str = "little",
    ) -> bytes:
        order = "<" if endian == "little" else ">"
        sub = bytes([sub_tag]) + struct.pack(f"{order}I", 1 + 4 + len(body)) + body
        return (
            b"A"
            + struct.pack(f"{order}I", 4 + len(vendor) + 1 + len(sub))
            + vendor
            + b"\x00"
            + sub
        )

    # Full Cpu equality assertions for ARM and RISC-V
    armv7a = _attr(b"aeabi", 1, b"\x06\x0a\x07\x41")
    assert cpu_of(
        ElfImage(4, "little", EM_ARM, (ElfSection(".ARM.attributes", 0, armv7a, 0, 1),))
    ) == Cpu("armv7-a", "arm", "ok", "aapcs32")

    armv81 = _attr(b"aeabi", 1, b"\x06\x15\x07\x4d")
    assert cpu_of(
        ElfImage(4, "little", EM_ARM, (ElfSection(".ARM.attributes", 0, armv81, 0, 1),))
    ) == Cpu("armv8.1-m.mainline", "arm", "ok", "aapcs32")

    for bad_ext_tag in (12, 48, 50, 52, 74, 76):
        blob = _attr(b"aeabi", 1, bytes([6, 10, 7, ord("M"), bad_ext_tag, 1]))
        assert cpu_of(
            ElfImage(
                4, "little", EM_ARM, (ElfSection(".ARM.attributes", 0, blob, 0, 1),)
            )
        ) == Cpu("armv7-m", "arm", "unsupported-extension-context")

    for valid_fp in (0, 1, 2, 3, 4, 5, 6, 7, 8):
        blob = _attr(b"aeabi", 1, bytes([6, 10, 7, ord("M"), 10, valid_fp]))
        assert (
            cpu_of(
                ElfImage(
                    4, "little", EM_ARM, (ElfSection(".ARM.attributes", 0, blob, 0, 1),)
                )
            ).reason
            == "ok"
        )
    bad_fp_blob = _attr(b"aeabi", 1, bytes([6, 10, 7, ord("M"), 10, 9]))
    assert cpu_of(
        ElfImage(
            4, "little", EM_ARM, (ElfSection(".ARM.attributes", 0, bad_fp_blob, 0, 1),)
        )
    ) == Cpu("armv7-m", "arm", "unsupported-extension-context")

    bad_vfp = _attr(b"aeabi", 1, b"\x06\x0a\x07\x4d\x1c\x02")
    assert cpu_of(
        ElfImage(
            4, "little", EM_ARM, (ElfSection(".ARM.attributes", 0, bad_vfp, 0, 1),)
        )
    ) == Cpu("armv7-m", "arm", "unsupported-abi")

    rv_allowed = _attr(
        b"riscv", 1, b"\x05rv32imac_zifencei_zmmul_zaamo_zalrsc_zca_zcd_zcf\x00"
    )
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (ElfSection(".riscv.attributes", 0, rv_allowed, 0, 1),),
        )
    ) == Cpu(
        "riscv32",
        "riscv",
        "ok",
        "ilp32",
        frozenset(
            {
                "i",
                "m",
                "a",
                "c",
                "zifencei",
                "zmmul",
                "zaamo",
                "zalrsc",
                "zca",
                "zcd",
                "zcf",
            }
        ),
    )

    rv_bad_align = _attr(b"riscv", 1, b"\x04\x08\x05rv32i\x00")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (ElfSection(".riscv.attributes", 0, rv_bad_align, 0, 1),),
        )
    ) == Cpu(
        "riscv32", "riscv", "unsupported-extension-context", extensions=frozenset({"i"})
    )

    rv_q = _attr(b"riscv", 1, b"\x05rv64imac\x00")
    assert cpu_of(
        ElfImage(
            8,
            "little",
            EM_RISCV,
            (ElfSection(".riscv.attributes", 0, rv_q, 0, 1),),
            flags=6,
        )
    ) == Cpu("riscv64", "riscv", "cpu-evidence-conflict")

    rv_e = _attr(b"riscv", 1, b"\x05rv32e\x00")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (ElfSection(".riscv.attributes", 0, rv_e, 0, 1),),
            flags=8,
        )
    ) == Cpu("riscv32", "riscv", "unsupported-abi", extensions=frozenset({"e"}))

    # file_attributes & _parse_file_attribute_values: length==5, empty subsection, max bounds, tags
    empty_vendor = b"A\x05\x00\x00\x00\x00" + _attr(b"aeabi", 1, b"\x06\x0a")[1:]
    assert file_attributes(empty_vendor, b"aeabi") == {6: 10}
    assert file_attributes(_attr(b"aeabi", 1, b""), b"aeabi") == {}
    max_attr = _attr(b"aeabi", 1, b"\x06\x0a")
    max_attr = max_attr + b"A" * 0  # pad inside vendor section to MAX_ATTRIBUTE_BYTES
    pad_len = MAX_ATTRIBUTE_BYTES - len(max_attr)
    padded_attr = _attr(b"aeabi", 1, b"\x06\x0a\x04" + b"a" * (pad_len - 2) + b"\x00")
    assert len(padded_attr) == MAX_ATTRIBUTE_BYTES
    assert file_attributes(padded_attr, b"aeabi") == {6: 10, 4: "a" * (pad_len - 2)}

    # aeabi nested tags 2 & 3, big-endian, string tags 33 / 65 / 67, known int tags, duplicate rules
    big_nested = _attr(
        b"aeabi",
        1,
        b"\x02\x00\x00\x00\x09\x06\x0a\x07\x4d"
        + b"\x03\x00\x00\x00\x09\x08\x02\x08\x05"
        + b"\x21hi\x00\x41\x01compat\x00\x43cpu\x00\x04first\x00\x04second\x00\x09\x03\x32\x01\x44\x01\x48\x01",
        endian="big",
    )
    assert file_attributes(big_nested, b"aeabi", endian="big") == {
        6: 10,
        7: ord("M"),
        8: 5,
        65: "compat",
        67: "cpu",
        4: "first",
        9: 3,
        50: 1,
        68: 1,
        72: 1,
    }
    assert file_attributes(_attr(b"aeabi", 1, b"\x22\x01"), b"aeabi") == {}
    assert file_attributes(_attr(b"aeabi", 1, b"\x07\x01\x07\x02"), b"aeabi") is None
    assert file_attributes(_attr(b"aeabi", 1, b"\x04hi\x00\x05ab\x00"), b"aeabi") == {
        4: "hi",
        5: "ab",
    }
    assert file_attributes(
        _attr(b"riscv", 1, b"\x04\x10\x06\x01\x08\x02\x0a\x03\x0c\x04\x0e\x09"),
        b"riscv",
    ) == {
        4: 16,
        6: 1,
        8: 2,
        10: 3,
        12: 4,
    }

    # iter_elf_section_headers: stride > section_size, flags preserved, 64-bit, exact bounds
    shstr = b"\x00.shstrtab\x00.text\x00"
    custom_64 = _build_elf(
        is_64=True,
        endian="big",
        machine=EM_RISCV,
        flags=0x12345678,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, shstr, 0, 0),
            (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 4, 0, 0),
        ],
    )
    tbl64 = iter_elf_section_headers(custom_64)
    assert tbl64 is not None and tbl64.flags == 0x12345678 and tbl64.shentsize == 64

    # Stride > section_size in 32-bit ELF
    sec0 = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 1, 0) + b"\x00" * 8
    sec1 = (
        struct.pack("<IIIIIIIIII", 1, SHT_STRTAB, 0, 0, 52, len(shstr), 0, 0, 1, 0)
        + b"\x00" * 8
    )
    shoff = 52 + len(shstr)
    hdr_stride = (
        b"\x7fELF\x01\x01\x01\x00"
        + b"\x00" * 8
        + struct.pack(
            "<HHIIIIIHHHHHH", 2, EM_ARM, 1, 0, 0, shoff, 0xABCD, 52, 0, 0, 48, 2, 1
        )
        + shstr
        + sec0
        + sec1
    )
    tbl_stride = iter_elf_section_headers(hdr_stride)
    assert (
        tbl_stride is not None
        and tbl_stride.flags == 0xABCD
        and tbl_stride.shentsize == 48
    )

    # _parse_code_symbols: 64-bit, link==1, value_size==1, non-ASCII decode replacement, non-thumb
    strtab64 = b"\x00fn1\x00\xffbad\x00"
    sym64 = b"".join(
        [
            struct.pack(">IBBHQQ", 1, STT_FUNC, 0, 2, 0x1000, 1),
            struct.pack(">IBBHQQ", 5, STT_FUNC, 0, 2, 0x1004, 2),
        ]
    )
    shstr64 = b"\x00.strtab\x00.text\x00.symtab\x00.shstrtab\x00"
    img64 = ElfImage.from_bytes(
        _build_elf(
            is_64=True,
            endian="big",
            machine=EM_RISCV,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, strtab64, 0, 0),
                (9, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 16, 0, 0),
                (15, SHT_SYMTAB, 0, 0, sym64, 1, 0),
                (23, SHT_STRTAB, 0, 0, shstr64, 0, 0),
            ],
            shstrndx_override=4,
        )
    )
    assert img64 is not None
    assert img64.symbols == (
        CodeSymbol("fn1", 0x1000, 1, None),
        CodeSymbol("\ufffdbad", 0x1004, 2, None),
    )

    # _parse_gnu_eh_frame: 64-bit & 32-bit exact end, 1-byte filesz, memsz < filesz
    eh64_ok = _build_elf(
        is_64=True,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        phdrs=[(PT_GNU_EH_FRAME, 64 + 56, 0x2000, 1, 1)],
    )
    eh64_img = ElfImage.from_bytes(eh64_ok)
    assert eh64_img is not None and eh64_img.gnu_eh_frame == (0x2000, b"\x00")

    eh64_bad = _build_elf(
        is_64=True,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        phdrs=[(PT_GNU_EH_FRAME, 64 + 56, 0x2000, 4, 2)],
    )
    eh64_bad_img = ElfImage.from_bytes(eh64_bad)
    assert (
        eh64_bad_img is not None
        and eh64_bad_img.gnu_eh_frame_error == "eh-hdr-truncated-phdr"
    )

    # read_cstring_at non-UTF8 & offset == len(data)
    assert read_cstring_at(b"\xff\x00", 0) == ("\ufffd", 2)
    assert read_cstring_at(b"a\x00", 2) == (None, 2)

    # _read_sleb multi-byte and shift == 63 boundary (9 bytes -> last shift=56, 10 bytes with non-final MSB=0 -> shift=63)
    assert _read_sleb(b"\x81\x01", 0, 2) == (129, 2)
    assert _read_sleb(b"\xff\x7e", 0, 2) == (-129, 2)
    assert _read_sleb(b"\x80" * 8 + b"\x40", 0, 9) == (-1 << 62, 9)
    assert _read_sleb(b"\x80" * 9 + b"\x01", 0, 10) == (1 << 63, 10)
    assert read_uleb128(b"\x80" * 9 + b"\x01", 0, 10) == (1 << 63, 10)

    # ElfImage helpers: read_at boundaries, is_code, code_end, section_bounds, resolve_static_symbol, convention_for_arch
    img_misc = ElfImage(
        4,
        "little",
        EM_ARM,
        sections=(
            ElfSection(".rodata", 0x8000, b"\x01\x02", 0, 1),
            ElfSection(".text", 1, b"\xaa" * MAX_ELF_READ, SHF_EXECINSTR, 1),
            ElfSection(".empty", 0x5000, b"", SHF_EXECINSTR, 1),
        ),
        symbols=(CodeSymbol("other.constprop.0", 0x10, 4),),
        nobits_sections=((".bss1", 0x9000, 1),),
    )
    assert img_misc.read_at(1, 1) == b"\xaa"
    assert img_misc.read_at(1, MAX_ELF_READ) == b"\xaa" * MAX_ELF_READ
    assert img_misc.read_at(1, MAX_ELF_READ + 1) is None
    assert (
        img_misc.is_code(1) and not img_misc.is_code(0) and not img_misc.is_code(0x8000)
    )
    assert img_misc.code_end() == 1 + MAX_ELF_READ
    assert img_misc.section_bounds(".bss1") == (0x9000, 0x9001)
    assert img_misc.resolve_static_symbol("fn") is None
    assert convention_for_arch("arm") == ARM_CONVENTION
    assert convention_for_arch("riscv") == RISCV_CONVENTION

    # scan_definitions, section_payloads, parse_integer_literal, macro_definitions_from_elf, _sign_extend
    assert scan_definitions(b"  FOO 10UL  ") == {"FOO": "10UL"}
    assert parse_integer_literal("0x10") == 16
    assert _sign_extend(0x80, 8) == -128
    assert resolve_symbol_or_elf("x", None, ElfImage(4, "little", EM_ARM, ())) is None
    empty_dbg = _build_elf(
        is_64=True,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00.debug_str\x00", 0, 0),
            (11, SHT_PROGBITS, 0, 0, b"", 0, 0),
        ],
        shstrndx_override=1,
    )
    assert section_payloads(empty_dbg) == {}
    empty_file = tmp_path / "empty_dbg.elf"
    empty_file.write_bytes(empty_dbg)
    assert macro_definitions_from_elf(empty_file) == {}
    exact_file = tmp_path / "exact_max.elf"
    with exact_file.open("wb") as fh:
        fh.truncate(MAX_ELF_BYTES)
    assert ElfImage.from_path(exact_file) is None


def test_elf_boundary_mutant_killers(tmp_path: Path):
    from core.elf import (
        EM_ARM,
        EM_RISCV,
        MAX_ELF_BYTES,
        PT_GNU_EH_FRAME,
        SHF_EXECINSTR,
        SHT_NOBITS,
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        STT_FUNC,
        CodeSymbol,
        Cpu,
        ElfImage,
        ElfSection,
        _read_sleb,
        cpu_of,
        file_attributes,
        iter_elf_section_headers,
        parse_integer_literal,
        read_cstring_at,
        resolve_symbol_or_elf,
        scan_definitions,
    )

    def _attr(vendor: bytes, sub_tag: int, body: bytes) -> bytes:
        sub = bytes([sub_tag]) + struct.pack("<I", 1 + 4 + len(body)) + body
        return (
            b"A"
            + struct.pack("<I", 4 + len(vendor) + 1 + len(sub))
            + vendor
            + b"\x00"
            + sub
        )

    # Exact Cpu(...) equality on every error branch
    assert cpu_of(ElfImage(4, "little", 999, ())) == Cpu(
        None, "unknown", "unsupported-cpu"
    )
    assert cpu_of(ElfImage(4, "little", EM_ARM, ())) == Cpu(
        None, "arm", "cpu-evidence-unavailable"
    )
    assert cpu_of(
        ElfImage(
            8,
            "little",
            EM_ARM,
            (
                ElfSection(
                    ".ARM.attributes", 0, _attr(b"aeabi", 1, b"\x06\x0a\x07\x4d"), 0, 1
                ),
            ),
        )
    ) == Cpu(None, "arm", "unsupported-cpu")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_ARM,
            (
                ElfSection(
                    ".ARM.attributes", 0, _attr(b"aeabi", 1, b"\x06\x0b\x07\x41"), 0, 1
                ),
            ),
        )
    ) == Cpu(None, "arm", "unsupported-cpu")
    assert cpu_of(ElfImage(4, "little", EM_RISCV, ())) == Cpu(
        None, "riscv", "cpu-evidence-unavailable"
    )
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x04\x10"), 0, 1
                ),
            ),
        )
    ) == Cpu(None, "riscv", "cpu-evidence-unavailable")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05bad\x00"), 0, 1
                ),
            ),
        )
    ) == Cpu(None, "riscv", "unsupported-cpu")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05rv64i\x00"), 0, 1
                ),
            ),
        )
    ) == Cpu("riscv64", "riscv", "cpu-evidence-conflict")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05rv32i\x00"), 0, 1
                ),
            ),
            flags=1,
        )
    ) == Cpu("riscv32", "riscv", "cpu-evidence-conflict")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes",
                    0,
                    _attr(b"riscv", 1, b"\x05rv32i2p0_zicsr2p0\x00"),
                    0,
                    1,
                ),
            ),
        )
    ) == Cpu("riscv32", "riscv", "ok", "ilp32", frozenset({"i", "zicsr"}))

    # Empty ElfImage code_end() == 0, is_code(-1) == False, resolve_static_symbol prefix vs suffix
    empty_img = ElfImage(
        4,
        "little",
        EM_ARM,
        (),
        symbols=(CodeSymbol("xx.constprop.0", 0x100, 4),),
    )
    assert empty_img.code_end() == 0
    assert not empty_img.is_code(-1)
    assert empty_img.resolve_static_symbol("fn") is None

    # from_bytes: NOBITS flags=1 skipped, NOBITS address=1 kept, 1-byte section kept, non-ASCII name,
    # bad name_offset skipped before good section, flags/section_type preserved
    shstr = b"\x00.shstrtab\x00.bss1\x00.bss2\x00.tiny\x00\xffsec\x00"
    secs = [
        (0, 0, 0, 0, b"", 0, 0),
        (1, SHT_STRTAB, 0, 0, shstr, 0, 0),
        (
            len(shstr),
            SHT_PROGBITS,
            0,
            0x900,
            b"\x01",
            0,
            0,
        ),  # name_offset == len(shstr) -> skipped
        (11, SHT_NOBITS, 1, 0x2000, b"", 0, 4),  # flags & 2 == 0 -> skipped
        (17, SHT_NOBITS, 2, 1, b"", 0, 4),  # address == 1 -> kept
        (23, SHT_PROGBITS, SHF_EXECINSTR, 0x1000, b"\x90", 0, 0),  # size == 1 -> kept
        (29, SHT_PROGBITS, 0, 0x3000, b"\xaa", 0, 0),  # non-ASCII name
    ]
    img_blob = _build_elf(is_64=False, flags=0x55, sections=secs, shstrndx_override=1)
    parsed = ElfImage.from_bytes(img_blob)
    assert parsed is not None
    assert parsed.flags == 0x55
    assert parsed.nobits_sections == ((".bss2", 1, 4),)
    assert [s.name for s in parsed.sections] == [".tiny", "\ufffdsec"]
    assert parsed.sections[0].section_type == SHT_PROGBITS

    # Valid file of EXACT MAX_ELF_BYTES passes from_path
    exact_valid = tmp_path / "exact_valid.elf"
    exact_valid.write_bytes(img_blob + b"\x00" * (MAX_ELF_BYTES - len(img_blob)))
    assert ElfImage.from_path(exact_valid) is not None

    # _parse_code_symbols: skipped entries before valid entry, even ARM addr (thumb=False), alloc non-exec anchor,
    # invalid section_index == section_count, flags==1 skipped
    sym_strtab = b"\x00good\x00data_lbl\x00\xffsym\x00"
    shstr_sym2 = b"\x00.shstrtab\x00.strtab\x00.text\x00.rw\x00.ro\x00.symtab\x00"
    sym_entries2 = b"".join(
        [
            struct.pack("<IIIBBH", len(sym_strtab), 0x1000, 4, STT_FUNC, 0, 3),
            struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 7),
            struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 4),
            struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 3),
            struct.pack("<IIIBBH", 6, 0x2000, 4, 0, 0, 5),
            struct.pack("<IIIBBH", 15, 0x1004, 2, STT_FUNC, 0, 3),
        ]
    )
    sym_blob2 = _build_elf(
        is_64=False,
        machine=EM_ARM,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, shstr_sym2, 0, 0),
            (11, SHT_STRTAB, 0, 0, sym_strtab, 0, 0),
            (19, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 16, 0, 0),
            (25, SHT_PROGBITS, 1, 0x3000, b"\x00" * 4, 0, 0),
            (29, SHT_PROGBITS, 2, 0x2000, b"\x00" * 4, 0, 0),
            (33, SHT_SYMTAB, 0, 0, sym_entries2, 2, 0),
        ],
        shstrndx_override=1,
    )
    sym_img = ElfImage.from_bytes(sym_blob2)
    assert sym_img is not None
    assert sym_img.symbols == (
        CodeSymbol("good", 0x1000, 4, False),
        CodeSymbol("\ufffdsym", 0x1004, 2, False),
    )
    assert sym_img.anchors == (
        ("good", 0x1000),
        ("data_lbl", 0x2000),
        ("\ufffdsym", 0x1004),
    )

    # _parse_gnu_eh_frame: 32-bit p_filesz==0, p_memsz < p_filesz, exact EOF p_offset+p_filesz==len(data)
    eh32_zero = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            phdrs=[(PT_GNU_EH_FRAME, 0, 0x2000, 0, 0)],
        )
    )
    assert (
        eh32_zero is not None
        and eh32_zero.gnu_eh_frame_error == "eh-hdr-truncated-phdr"
    )

    eh32_memsz = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            phdrs=[(PT_GNU_EH_FRAME, 0, 0x2000, 4, 2)],
        )
    )
    assert (
        eh32_memsz is not None
        and eh32_memsz.gnu_eh_frame_error == "eh-hdr-truncated-phdr"
    )

    eh32_eof = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        phdrs=[(PT_GNU_EH_FRAME, 0, 0x2000, 4, 4)],
    )
    # Rewrite phdr p_offset to len(eh32_eof) - 4 so p_offset + p_filesz == len(eh32_eof)
    eh32_eof_mod = bytearray(eh32_eof)
    struct.pack_into("<I", eh32_eof_mod, 52 + 4, len(eh32_eof) - 4)
    eh32_eof_img = ElfImage.from_bytes(bytes(eh32_eof_mod))
    assert eh32_eof_img is not None and eh32_eof_img.gnu_eh_frame == (
        0x2000,
        eh32_eof[-4:],
    )

    # iter_elf_section_headers: shnum == MAX_SECTION_COUNT rejected/accepted, shstrndx == shnum rejected
    shnum_eq = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        shstrndx_override=2,
    )
    assert iter_elf_section_headers(shnum_eq) is None

    # file_attributes tags 66, 74, 76 and empty subsection before valid subsection
    empty_sub = (
        b"A\x16\x00\x00\x00aeabi\x00\x02\x05\x00\x00\x00\x01\x07\x00\x00\x00\x06\x0a"
    )
    assert file_attributes(empty_sub, b"aeabi") == {6: 10}
    assert file_attributes(
        _attr(b"aeabi", 1, b"\x42\x01\x4a\x02\x4c\x03"), b"aeabi"
    ) == {
        66: 1,
        74: 2,
        76: 3,
    }

    # read_cstring_at, _read_sleb boundary, scan_definitions continue, resolve_symbol_or_elf
    assert read_cstring_at(b"abc\x00def\x00", 4) == ("def", 8)
    assert _read_sleb(b"\x80" * 8 + b"\x40", 0, 9) == (-1 << 62, 9)
    assert scan_definitions(b"FOO bar baz\x00BAZ 7\x00") == {"BAZ": "7"}
    assert (
        resolve_symbol_or_elf("target", lambda n: 0x42 if n == "target" else None, None)
        == 0x42
    )
    assert resolve_symbol_or_elf("target", None, object()) is None  # type: ignore[arg-type]
    assert parse_integer_literal("123u") == 123


def test_elf_kill_remaining_mutants(tmp_path: Path):
    from core.elf import (
        EM_ARM,
        EM_RISCV,
        PT_GNU_EH_FRAME,
        SHF_EXECINSTR,
        SHT_NOBITS,
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        STT_FUNC,
        CodeSymbol,
        Cpu,
        ElfImage,
        ElfSection,
        cpu_of,
        file_attributes,
        iter_elf_section_headers,
        macro_definitions_from_elf,
        read_cstring_at,
        scan_definitions,
    )

    def _attr(vendor: bytes, sub_tag: int, body: bytes) -> bytes:
        sub = bytes([sub_tag]) + struct.pack("<I", 1 + 4 + len(body)) + body
        return (
            b"A"
            + struct.pack("<I", 4 + len(vendor) + 1 + len(sub))
            + vendor
            + b"\x00"
            + sub
        )

    # .debug_line_str fallback & scan_definitions continue
    dbg_blob = _elf64(
        {
            ".debug_macro": b"\x00",
            ".debug_str": b"\x00",
            ".debug_line_str": b"LINE_DEF 99\x00",
        }
    )
    dbg_file = tmp_path / "line_str.elf"
    dbg_file.write_bytes(dbg_blob)
    assert macro_definitions_from_elf(dbg_file) == {"LINE_DEF": "99"}
    assert scan_definitions(b"FOO 1 extra\x00BAZ 7\x00") == {"BAZ": "7"}

    # read_cstring_at empty string at offset 0 (end == 0)
    assert read_cstring_at(b"\x00abc", 0) == ("", 1)

    # file_attributes: bad magic with valid body, NUL outside vendor end, NUL outside string end,
    # unknown tag 0 & tag 29, max merge on tag 10 & 48
    valid_attr = _attr(b"aeabi", 1, b"\x06\x0a")
    assert file_attributes(b"B" + valid_attr[1:], b"aeabi") is None
    # Vendor with no NUL inside [index+4, end) followed by NUL in next section
    no_nul_vendor = b"A\x09\x00\x00\x00aeabi\x09\x00\x00\x00x\x00"
    assert file_attributes(no_nul_vendor, b"aeabi") is None
    # String attribute with no NUL inside subsection end, followed by NUL after subsection
    no_nul_str = b"A\x10\x00\x00\x00aeabi\x00\x01\x07\x00\x00\x00\x04x\x00"
    assert file_attributes(no_nul_str, b"aeabi") is None
    assert file_attributes(
        _attr(b"aeabi", 1, b"\x00\x01\x1d\x02\x0a\x02\x0a\x05\x30\x01\x30\x03"),
        b"aeabi",
    ) == {
        10: 5,
        48: 3,
    }

    # ElfImage.from_bytes: NOBITS address==0 skipped, empty section before .text,
    # 2-byte UTF-8 sequence in section name (ascii vs utf-8), exact EOF bounds
    shstr_utf = b"\x00.shstrtab\x00.empty\x00.text\x00\xc3\xa9\x00"
    utf_off = shstr_utf.index(b"\xc3\xa9")
    blob_misc = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, shstr_utf, 0, 0),
            (11, SHT_NOBITS, 2, 0, b"", 0, 16),  # address == 0 -> skipped
            (
                shstr_utf.index(b".empty"),
                SHT_PROGBITS,
                0,
                0x2000,
                b"",
                0,
                0,
            ),  # size == 0 -> continue
            (
                shstr_utf.index(b".text"),
                SHT_PROGBITS,
                SHF_EXECINSTR,
                0x1000,
                b"\x00\x00",
                0,
                0,
            ),
            (utf_off, SHT_PROGBITS, 0, 0x3000, b"\x01", 0, 0),
        ],
        shstrndx_override=1,
    )
    img_misc = ElfImage.from_bytes(blob_misc)
    assert img_misc is not None
    assert img_misc.nobits_sections == ()
    assert [s.name for s in img_misc.sections] == [".text", "\ufffd\ufffd"]

    # Non-NOBITS section with size = len(data) - offset + 1 -> None
    over_sec = _build_elf(
        is_64=False,
        sections=[
            (0, 0, 0, 0, b"", 0, 0),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00.d\x00", 0, 0),
            (11, SHT_PROGBITS, 0, 0x1000, b"\x01", 0, 400),
        ],
        shstrndx_override=1,
    )
    assert ElfImage.from_bytes(over_sec) is None

    # iter_elf_section_headers: valid class + bad endian; shstrtab at exact EOF
    assert iter_elf_section_headers(b"\x7fELF\x01\x09\x01\x00" + b"\x00" * 60) is None
    shstr_eof = b"\x00.shstrtab\x00"
    shoff_eof = 52
    sec0_eof = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 1, 0)
    sec1_eof = struct.pack(
        "<IIIIIIIIII", 1, SHT_STRTAB, 0, 0, 52 + 80, len(shstr_eof), 0, 0, 1, 0
    )
    hdr_eof = (
        b"\x7fELF\x01\x01\x01\x00"
        + b"\x00" * 8
        + struct.pack(
            "<HHIIIIIHHHHHH", 2, EM_ARM, 1, 0, 0, shoff_eof, 0, 52, 0, 0, 40, 2, 1
        )
        + sec0_eof
        + sec1_eof
        + shstr_eof
    )
    assert iter_elf_section_headers(hdr_eof) is not None

    # _parse_code_symbols: link==0 with non-empty section 0 rejected; unterminated before valid symbol;
    # utf-8 2-byte name in symtab (ascii replace -> \ufffd\ufffd); tight bounds overflow by 1 byte
    str_sym = b"\x00\xc3\xa9\x00valid\x00unterm"
    sym_data = b"".join(
        [
            struct.pack("<IIIBBH", str_sym.index(b"unterm"), 0x1000, 4, STT_FUNC, 0, 2),
            struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 2),
            struct.pack("<IIIBBH", 4, 0x1004, 4, STT_FUNC, 0, 2),
        ]
    )
    shstr_s = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00"
    sym_img = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            machine=EM_RISCV,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr_s, 0, 0),
                (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 16, 0, 0),
                (17, SHT_SYMTAB, 0, 0, sym_data, 4, 0),
                (25, SHT_STRTAB, 0, 0, str_sym, 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    assert sym_img is not None and sym_img.symbols == (
        CodeSymbol("\ufffd\ufffd", 0x1000, 4, None),
        CodeSymbol("valid", 0x1004, 4, None),
    )

    # link == 0 when section 0 has offset=52, size=10 -> must still return ()
    link0_blob = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr_s, 0, 0),
                (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 16, 0, 0),
                (17, SHT_SYMTAB, 0, 0, sym_data[16:32], 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    shoff_l0 = struct.unpack_from("<I", link0_blob, 0x20)[0]
    struct.pack_into("<II", link0_blob, shoff_l0 + 16, 52 + len(shstr_s), 16)
    link0_img = ElfImage.from_bytes(bytes(link0_blob))
    assert link0_img is not None and link0_img.symbols == ()

    # cpu_of RISC-V float_abi "f" & "d" and ARM non-M/A profile
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_ARM,
            (
                ElfSection(
                    ".ARM.attributes", 0, _attr(b"aeabi", 1, b"\x06\x0a\x07R"), 0, 1
                ),
            ),
        )
    ) == Cpu(None, "arm", "unsupported-cpu")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05rv32if\x00"), 0, 1
                ),
            ),
            flags=2,
        )
    ) == Cpu("riscv32", "riscv", "ok", "ilp32f", frozenset({"i", "f"}))
    assert cpu_of(
        ElfImage(
            8,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05rv64id\x00"), 0, 1
                ),
            ),
            flags=4,
        )
    ) == Cpu("riscv64", "riscv", "ok", "lp64d", frozenset({"i", "d"}))

    # _parse_gnu_eh_frame: 32-bit phoff > len(data)
    bad_phoff = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            phdrs=[(PT_GNU_EH_FRAME, 0, 0x2000, 4, 4)],
        )
    )
    struct.pack_into("<I", bad_phoff, 0x1C, len(bad_phoff) + 4)
    bad_phoff_img = ElfImage.from_bytes(bytes(bad_phoff))
    assert (
        bad_phoff_img is not None
        and bad_phoff_img.gnu_eh_frame_error == "eh-hdr-malformed-phdr"
    )


def test_elf_final_mutant_kills(tmp_path: Path):
    from core.elf import (
        EM_ARM,
        EM_RISCV,
        PT_GNU_EH_FRAME,
        SHF_EXECINSTR,
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        STT_FUNC,
        Cpu,
        ElfImage,
        ElfSection,
        cpu_of,
        file_attributes,
        iter_elf_section_headers,
        scan_definitions,
    )

    def _attr(
        vendor: bytes, sub_tag: int, body: bytes, endian: str = "little"
    ) -> bytes:
        order = "<" if endian == "little" else ">"
        sub = bytes([sub_tag]) + struct.pack(f"{order}I", 1 + 4 + len(body)) + body
        return (
            b"A"
            + struct.pack(f"{order}I", 4 + len(vendor) + 1 + len(sub))
            + vendor
            + b"\x00"
            + sub
        )

    # is_code(0) with section at 0, scan_definitions continue within one chunk
    assert not ElfImage(
        4, "little", EM_ARM, (ElfSection(".t", 0, b"\x00\x00", SHF_EXECINSTR, 1),)
    ).is_code(0)
    assert scan_definitions(b"FOO 1 extra BAR 2") == {"BAR": "2"}

    # _parse_code_symbols: section_index == 1 valid, STT_FUNC without SHF_EXECINSTR ignored,
    # tight 1-byte overflow in symtab & strtab
    shstr = b"\x00.text\x00.shstrtab\x00.ro\x00.symtab\x00.strtab\x00"
    strtab = b"\x00fn_a\x00ro_fn\x00"
    symtab = b"".join(
        [
            struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 1),  # section_index == 1
            struct.pack(
                "<IIIBBH", 6, 0x2000, 4, STT_FUNC, 0, 3
            ),  # alloc, non-exec, STT_FUNC
        ]
    )
    img = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            machine=EM_RISCV,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 8, 0, 0),
                (7, SHT_STRTAB, 0, 0, shstr, 0, 0),
                (17, SHT_PROGBITS, 2, 0x2000, b"\x00" * 8, 0, 0),
                (21, SHT_SYMTAB, 0, 0, symtab, 5, 0),
                (29, SHT_STRTAB, 0, 0, strtab, 0, 0),
            ],
            shstrndx_override=2,
        )
    )
    assert img is not None and [s.name for s in img.symbols] == ["fn_a"]

    # Tight 1-byte size overflow on unnamed symtab / strtab
    base_tight = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr, 0, 0),
                (29, SHT_STRTAB, 0, 0, b"\x00a\x00", 0, 0),
                (0, SHT_SYMTAB, 0, 0, b"", 2, 16),
            ],
            shstrndx_override=1,
        )
    )
    shoff_t = struct.unpack_from("<I", base_tight, 0x20)[0]
    struct.pack_into("<I", base_tight, shoff_t + 3 * 40 + 16, len(base_tight) - 8)
    tight_img = ElfImage.from_bytes(bytes(base_tight))
    assert tight_img is not None and tight_img.symbols == ()

    base_str_tight = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr, 0, 0),
                (21, SHT_SYMTAB, 0, 0, symtab[:16], 3, 0),
                (0, SHT_STRTAB, 0, 0, b"", 0, 16),
            ],
            shstrndx_override=1,
        )
    )
    shoff_st = struct.unpack_from("<I", base_str_tight, 0x20)[0]
    struct.pack_into(
        "<I", base_str_tight, shoff_st + 3 * 40 + 16, len(base_str_tight) - 8
    )
    tight_str_img = ElfImage.from_bytes(bytes(base_str_tight))
    assert tight_str_img is not None and tight_str_img.symbols == ()

    # from_bytes tight 1-byte overflow (size > len(data) - offset while size <= len(data) + offset)
    over_tight = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr, 0, 0),
                (7, SHT_PROGBITS, 0, 0x1000, b"\x01\x02", 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    shoff_o = struct.unpack_from("<I", over_tight, 0x20)[0]
    struct.pack_into("<II", over_tight, shoff_o + 2 * 40 + 16, len(over_tight) - 8, 16)
    assert ElfImage.from_bytes(bytes(over_tight)) is None

    # file_attributes: missing NUL inside vendor end before valid section, subsection_end < cursor before valid,
    # nested big-endian tag 1 inside tag 1, tag 33 followed by tag 6, string NUL outside nested item_end
    bad_then_good_vendor = (
        b"A\x09\x00\x00\x00zzzzz" + _attr(b"aeabi", 1, b"\x06\x0a")[1:]
    )
    assert file_attributes(bad_then_good_vendor, b"aeabi") is None
    bad_sub_then_good = (
        b"A\x15\x00\x00\x00aeabi\x00\x02\x02\x00\x00\x00\x01\x07\x00\x00\x00\x06\x0a"
    )
    assert file_attributes(bad_sub_then_good, b"aeabi") is None

    inner_big = b"\x01\x00\x00\x00\x07\x06\x0d"
    outer_big = _attr(
        b"aeabi",
        1,
        b"\x01" + struct.pack(">I", 5 + len(inner_big)) + inner_big,
        endian="big",
    )
    assert file_attributes(outer_big, b"aeabi", endian="big") == {6: 13}

    assert file_attributes(_attr(b"aeabi", 1, b"\x21ab\x00\x06\x0a"), b"aeabi") == {
        6: 10
    }
    no_nul_nested = _attr(b"aeabi", 1, b"\x01\x07\x00\x00\x00\x04x\x00")
    assert file_attributes(no_nul_nested, b"aeabi") is None

    # iter_elf_section_headers: 64-bit extended shnum/shstrndx, stride header[1] check, shoff==0 with shentsize=40
    ext64 = _build_elf(
        is_64=True,
        sections=[
            (0, 0, 0, 0, b"", 1, 2),
            (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
        ],
        shnum_override=0,
        shstrndx_override=0xFFFF,
    )
    tbl_ext64 = iter_elf_section_headers(ext64)
    assert tbl_ext64 is not None and len(tbl_ext64.headers) == 2

    shstr_s = b"\x00.shstrtab\x00"
    sec0_s = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 1, 0) + b"\x00" * 8
    sec1_s = (
        struct.pack("<IIIIIIIIII", 1, SHT_STRTAB, 0, 0, 52, len(shstr_s), 0, 0, 1, 0)
        + b"\x00" * 8
    )
    hdr_s = (
        b"\x7fELF\x01\x01\x01\x00"
        + b"\x00" * 8
        + struct.pack(
            "<HHIIIIIHHHHHH",
            2,
            EM_ARM,
            1,
            0,
            0,
            52 + len(shstr_s),
            0,
            52,
            0,
            0,
            48,
            2,
            1,
        )
        + shstr_s
        + sec0_s
        + sec1_s
    )
    tbl_s = iter_elf_section_headers(hdr_s)
    assert tbl_s is not None and tbl_s.headers[1].size == len(shstr_s)

    shoff0_hdr = (
        b"\x7fELF\x01\x01\x01\x00"
        + b"\x00" * 8
        + struct.pack("<HHIIIIIHHHHHH", 2, EM_ARM, 1, 0, 0, 0, 0, 52, 0, 0, 40, 1, 0)
    )
    assert iter_elf_section_headers(shoff0_hdr) is None

    # cpu_of: ARM missing tag 6 or missing tag 7; RISC-V flags & ~7 != 0
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_ARM,
            (ElfSection(".ARM.attributes", 0, _attr(b"aeabi", 1, b"\x06\x0a"), 0, 1),),
        )
    ) == Cpu(None, "arm", "cpu-evidence-unavailable")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_ARM,
            (ElfSection(".ARM.attributes", 0, _attr(b"aeabi", 1, b"\x07\x4d"), 0, 1),),
        )
    ) == Cpu(None, "arm", "cpu-evidence-unavailable")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05rv32i\x00"), 0, 1
                ),
            ),
            flags=16,
        )
    ) == Cpu("riscv32", "riscv", "unsupported-abi", extensions=frozenset({"i"}))

    # Empty .debug_macro / .debug_str before non-empty .debug_line_str (continue vs break)
    dbg_empty_first = _elf64(
        {".debug_macro": b"", ".debug_str": b"", ".debug_line_str": b"LINE2 5\x00"}
    )
    dbg_file2 = tmp_path / "line_str2.elf"
    dbg_file2.write_bytes(dbg_empty_first)
    assert macro_definitions_from_elf(dbg_file2) == {"LINE2": "5"}

    # file_attributes: tag 33 odd-length string before tag 6; duplicate tag 9; item_end < cursor before valid tag
    assert file_attributes(_attr(b"aeabi", 1, b"\x21a\x00\x06\x0a"), b"aeabi") == {
        6: 10
    }
    assert file_attributes(_attr(b"aeabi", 1, b"\x09\x02\x09\x05"), b"aeabi") == {9: 5}
    assert (
        file_attributes(_attr(b"aeabi", 1, b"\x01\x04\x00\x00\x00"), b"aeabi") is None
    )

    # iter_elf_section_headers: valid ELF with corrupted e_ident[4] or e_ident[5],
    # names_header.offset == len(data) with size == 0, shnum == MAX_SECTION_COUNT
    valid_base = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    bad_class = bytearray(valid_base)
    bad_class[4] = 9
    assert iter_elf_section_headers(bytes(bad_class)) is None
    bad_endian = bytearray(valid_base)
    bad_endian[5] = 9
    assert iter_elf_section_headers(bytes(bad_endian)) is None

    shoff_vb = struct.unpack_from("<I", valid_base, 0x20)[0]
    eof_names = bytearray(valid_base)
    struct.pack_into("<II", eof_names, shoff_vb + 40 + 16, len(eof_names), 0)
    tbl_eof_names = iter_elf_section_headers(bytes(eof_names))
    assert tbl_eof_names is not None and tbl_eof_names.names == b""

    # _parse_code_symbols: link == section_count rejected; section_index == 0 with SHF_ALLOC on sec 0 rejected
    shstr_s = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00"
    sym_one = struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 2)
    bad_link_eq = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr_s, 0, 0),
                (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 8, 0, 0),
                (17, SHT_SYMTAB, 0, 0, sym_one, 5, 0),
                (25, SHT_STRTAB, 0, 0, b"\x00a\x00", 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    assert bad_link_eq is not None and bad_link_eq.symbols == ()

    sec0_alloc = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 2 | SHF_EXECINSTR, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr_s, 0, 0),
                (
                    17,
                    SHT_SYMTAB,
                    0,
                    0,
                    struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 0),
                    3,
                    0,
                ),
                (25, SHT_STRTAB, 0, 0, b"\x00a\x00", 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    sec0_img = ElfImage.from_bytes(bytes(sec0_alloc))
    assert sec0_img is not None and sec0_img.symbols == ()

    # _parse_gnu_eh_frame: phoff==0 with phnum==1 ignored; tight p_filesz overflow by 2 bytes
    phoff0_num1 = bytearray(valid_base)
    struct.pack_into("<H", phoff0_num1, 0x2C, 1)
    phoff0_img = ElfImage.from_bytes(bytes(phoff0_num1))
    assert phoff0_img is not None and phoff0_img.gnu_eh_frame_error is None

    eh32_tight = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            phdrs=[(PT_GNU_EH_FRAME, 0, 0x2000, 4, 4)],
        )
    )
    struct.pack_into("<I", eh32_tight, 52 + 4, len(eh32_tight) - 2)
    eh32_tight_img = ElfImage.from_bytes(bytes(eh32_tight))
    assert (
        eh32_tight_img is not None
        and eh32_tight_img.gnu_eh_frame_error == "eh-hdr-truncated-phdr"
    )


def test_elf_margin_mutant_kills():
    from core.elf import (
        EM_ARM,
        EM_RISCV,
        MAX_SECTION_COUNT,
        PT_GNU_EH_FRAME,
        SHF_EXECINSTR,
        SHT_PROGBITS,
        SHT_STRTAB,
        SHT_SYMTAB,
        STT_FUNC,
        Cpu,
        ElfImage,
        ElfSection,
        _sign_extend,
        cpu_of,
        iter_elf_section_headers,
    )

    def _attr(vendor: bytes, sub_tag: int, body: bytes) -> bytes:
        sub = bytes([sub_tag]) + struct.pack("<I", 1 + 4 + len(body)) + body
        return (
            b"A"
            + struct.pack("<I", 4 + len(vendor) + 1 + len(sub))
            + vendor
            + b"\x00"
            + sub
        )

    # _sign_extend masks extra bits above `bits`
    assert _sign_extend(0x180, 8) == -128
    assert _sign_extend(0x101, 8) == 1

    # cpu_of: armv7-a ignores extension tag 10; riscv64/32 q-ABI checks 'q' in extensions
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_ARM,
            (
                ElfSection(
                    ".ARM.attributes",
                    0,
                    _attr(b"aeabi", 1, b"\x06\x0a\x07\x41\x0a\x01"),
                    0,
                    1,
                ),
            ),
        )
    ) == Cpu("armv7-a", "arm", "ok", "aapcs32")
    assert cpu_of(
        ElfImage(
            4,
            "little",
            EM_RISCV,
            (
                ElfSection(
                    ".riscv.attributes", 0, _attr(b"riscv", 1, b"\x05rv32iq\x00"), 0, 1
                ),
            ),
            flags=6,
        )
    ) == Cpu(
        "riscv32",
        "riscv",
        "unsupported-extension-context",
        extensions=frozenset({"i", "q"}),
    )

    # _parse_gnu_eh_frame: 64-bit ELF rejects phentsize == 32; phnum == MAX_SECTION_COUNT allowed
    eh64_bad_phent = bytearray(
        _build_elf(
            is_64=True,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            phdrs=[(PT_GNU_EH_FRAME, 0, 0x2000, 4, 4)],
            shstrndx_override=1,
        )
    )
    struct.pack_into("<H", eh64_bad_phent, 0x36, 32)
    eh64_bad_img = ElfImage.from_bytes(bytes(eh64_bad_phent))
    assert (
        eh64_bad_img is not None
        and eh64_bad_img.gnu_eh_frame_error == "eh-hdr-malformed-phdr"
    )

    eh32_max_phnum = bytearray(
        _build_elf(
            is_64=False,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, b"\x00.shstrtab\x00", 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    struct.pack_into("<I", eh32_max_phnum, 0x1C, len(eh32_max_phnum))
    struct.pack_into("<HH", eh32_max_phnum, 0x2A, 32, MAX_SECTION_COUNT)
    eh32_max_phnum.extend(b"\x00" * (32 * MAX_SECTION_COUNT))
    eh32_max_img = ElfImage.from_bytes(bytes(eh32_max_phnum))
    assert eh32_max_img is not None and eh32_max_img.gnu_eh_frame_error is None

    # iter_elf_section_headers: shoff == 0 with valid shstrndx=1 rejected; shoff == 1 accepted;
    # shnum == MAX_SECTION_COUNT and extended shnum == MAX_SECTION_COUNT accepted
    shstr_only = b"\x00.shstrtab\x00"
    sh0_bad = bytearray(
        b"\x7fELF\x01\x01\x01\x00"
        + b"\x00" * 8
        + struct.pack("<HHIIIIIHHHHHH", 2, EM_ARM, 1, 0, 0, 0, 0, 52, 0, 0, 40, 2, 1)
        + b"\x00" * 80
    )
    struct.pack_into("<II", sh0_bad, 52 + 40 + 16, 0, 4)
    assert iter_elf_section_headers(bytes(sh0_bad)) is None

    shoff1 = bytearray(1 + 2 * 40 + len(shstr_only))
    struct.pack_into(
        "<IIIIIIIIII",
        shoff1,
        1 + 40,
        1,
        SHT_STRTAB,
        0,
        0,
        1 + 80,
        len(shstr_only),
        0,
        0,
        0,
        0,
    )
    shoff1[:16] = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8
    struct.pack_into("<IIHHHHHH", shoff1, 0x20, 1, 0, 52, 0, 0, 40, 2, 1)
    shoff1[1 + 80 :] = shstr_only
    tbl_shoff1 = iter_elf_section_headers(bytes(shoff1))
    assert tbl_shoff1 is not None and tbl_shoff1.names == shstr_only

    sec0_b = b"\x00" * 40
    sec1_b = struct.pack(
        "<IIIIIIIIII", 1, SHT_STRTAB, 0, 0, 52, len(shstr_only), 0, 0, 0, 0
    )
    max_sec_hdr = (
        b"\x7fELF\x01\x01\x01\x00"
        + b"\x00" * 8
        + struct.pack(
            "<HHIIIIIHHHHHH",
            2,
            EM_ARM,
            1,
            0,
            0,
            52 + len(shstr_only),
            0,
            52,
            0,
            0,
            40,
            MAX_SECTION_COUNT,
            1,
        )
        + shstr_only
        + sec0_b
        + sec1_b
        + b"\x00" * (40 * (MAX_SECTION_COUNT - 2))
    )
    tbl_max = iter_elf_section_headers(max_sec_hdr)
    assert tbl_max is not None and len(tbl_max.headers) == MAX_SECTION_COUNT

    ext_max = bytearray(max_sec_hdr)
    struct.pack_into("<H", ext_max, 0x30, 0)
    struct.pack_into("<I", ext_max, 52 + len(shstr_only) + 20, MAX_SECTION_COUNT)
    tbl_ext_max = iter_elf_section_headers(bytes(ext_max))
    assert tbl_ext_max is not None and len(tbl_ext_max.headers) == MAX_SECTION_COUNT

    # _parse_code_symbols: step=entry_size ignores unaligned symbol-like bytes at offset+1
    shstr_step = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00"
    fake_unaligned = struct.pack("<IIIBBH", 1, 0x1000, 4, STT_FUNC, 0, 2)
    entry0 = b"\x00" + fake_unaligned[:15]
    strtab_padded = b"\x00" * 256 + b"fn_real\x00"
    entry1 = struct.pack("<IIIBBH", 256, 0x1004, 4, STT_FUNC, 0, 2)
    assert entry1[0] == 0 and fake_unaligned[15] == 0
    step_img = ElfImage.from_bytes(
        _build_elf(
            is_64=False,
            machine=EM_RISCV,
            sections=[
                (0, 0, 0, 0, b"", 0, 0),
                (1, SHT_STRTAB, 0, 0, shstr_step, 0, 0),
                (11, SHT_PROGBITS, 2 | SHF_EXECINSTR, 0x1000, b"\x00" * 16, 0, 0),
                (17, SHT_SYMTAB, 0, 0, entry0 + entry1, 4, 0),
                (25, SHT_STRTAB, 0, 0, strtab_padded, 0, 0),
            ],
            shstrndx_override=1,
        )
    )
    assert step_img is not None and [s.name for s in step_img.symbols] == ["fn_real"]


def test_is_clone_symbol_and_clone_symbols() -> None:
    from core.elf import EM_ARM, CodeSymbol, ElfImage, is_clone_symbol

    for valid in (
        "vTaskSwitchContext.part.0",
        "vTaskSwitchContext.cold",
        "vTaskSwitchContext.cold.1",
        "vTaskSwitchContext.isra.2",
        "vTaskSwitchContext.constprop.0",
        "vTaskSwitchContext.lto_priv.3",
    ):
        assert is_clone_symbol(valid, "vTaskSwitchContext"), valid
    for invalid in (
        "vTaskSwitchContext",
        "vTaskSwitchContext_extra.part.0",
        "vTaskSwitchContext.other",
        "vTaskSwitchContext.part",
        "other.part.0",
    ):
        assert not is_clone_symbol(invalid, "vTaskSwitchContext"), invalid

    img = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_ARM,
        sections=(),
        symbols=(
            CodeSymbol("vTaskSwitchContext", 0x1000, 0x20),
            CodeSymbol("vTaskSwitchContext.part.0", 0x2000, 0x40),
            CodeSymbol("vTaskSwitchContext.cold", 0x2100, 0x10),
            CodeSymbol("vTaskSwitchContext.part.1", 0x2200, 0),
            CodeSymbol("vTaskSwitchContext.custom", 0x2300, 0x10),
        ),
        anchors=(("vTaskSwitchContext", 0x1000),),
    )
    assert [s.name for s in img.clone_symbols("vTaskSwitchContext")] == [
        "vTaskSwitchContext.part.0",
        "vTaskSwitchContext.cold",
    ]
    assert img.resolve_static_symbol("vTaskSwitchContext") == 0x1000
    only_cold = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_ARM,
        sections=(),
        symbols=(CodeSymbol("helper.cold", 0x3000, 0x10),),
        anchors=(),
    )
    assert only_cold.resolve_static_symbol("helper") == 0x3000
