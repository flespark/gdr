"""RT-Thread compiled-port evidence: layout proofs, not fixed stream fingerprints.

Layer 1 builds deterministic Arm A32/Thumb ELFs in memory so the suite runs in
CI without a fixture cache.  Layer 2 scans cached RT-Thread firmware ELFs when
they are present locally.  Mutations remove individual semantic facts and must
still be refused, which guards against a fallback to symbol-name trust.
"""

from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from ci.testing.matrix import config_name_for
from core.elf import ElfImage, cpu_of
from rtthread.stack_frame_profile import (
    _armv7em_fpu_verify_context,
    _armv8m_mainline_fpu_verify_context,
    _code_span,
    analyze_hardfault_trampoline,
    select_context,
)
from tests.support.loader import cached_elfs, fixture_cache_root
from tests.unit.core.oracle_support import (
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)

_FPU_VERIFIERS = {
    "armv7e-m": _armv7em_fpu_verify_context,
    "armv8-m.mainline": _armv8m_mainline_fpu_verify_context,
}


_SHF_CODE = 0x6
_SHT_PROGBITS = 1
_SHT_ATTRIBUTES = 0x70000003
_A32_NOP = 0xE1A00000
_THUMB_NOP = 0xBF00
_THUMB_UDF = 0xDE00

_A32_SWITCH = (
    0xE92D4000,  # stmdb sp!, {lr}
    0xE92D5FFF,  # stmdb sp!, {r0-r12, lr}
    0xE10F4000,  # mrs r4, cpsr
    0xE92D0010,  # stmdb sp!, {r4}
    0xE24DD008,  # sub sp, sp, #8  (LWP header)
    0xE580D000,  # str sp, [r0, #0]
    0xE591D000,  # ldr sp, [r1, #0]
)
_THUMB_PENDSV = (
    0xF3EF,
    0x8109,  # mrs r1, psp
    0xE921,
    0x0FF0,  # stmdb r1!, {r4-r11}
    0x6001,  # str r1, [r0, #0]
    0x6811,  # ldr r1, [r2, #0]
    0xE8B1,
    0x0FF0,  # ldmia r1!, {r4-r11}
    0xF381,
    0x8809,  # msr psp, r1
    0x4770,  # bx lr
)


def _image(isa: str) -> tuple[ElfImage, bytes]:
    """Build one deterministic Arm port ELF for *isa*."""
    a32 = isa == "armv7-a"
    attributes = attributes_blob(
        b"aeabi",
        (
            (5, "7-A" if a32 else "7-M"),
            (6, 10),
            (7, "A" if a32 else "M"),
            (9, 2),
        ),
    )
    text = bytearray(b"\x00" * 0x100)

    def place(offset: int, words: tuple[int, ...], *, halfword: bool = False) -> None:
        raw = b"".join(
            struct.pack("<H", word) if halfword else struct.pack("<I", word)
            for word in words
        )
        text[offset : offset + len(raw)] = raw

    if a32:
        place(0x00, _A32_SWITCH)
        place(0x80, (0xE5810000,))  # rt_hw_stack_init: str r0, [r1, #0]
        symbols = (
            SymbolSpec("rt_hw_context_switch", 0x1000, 0x1C, 2),
            SymbolSpec("rt_hw_context_switch_interrupt", 0x1020, 0, 2),
            SymbolSpec("rt_hw_stack_init", 0x1080, 4, 2),
        )
    else:
        place(0x00, (0x6010,), halfword=True)  # request: str r0, [r2, #0]
        place(0x20, _THUMB_PENDSV, halfword=True)
        place(0x80, (0x6008, 0x4770), halfword=True)  # initializer
        symbols = (
            SymbolSpec("rt_hw_context_switch", 0x1000, 2, 2),
            SymbolSpec("PendSV_Handler", 0x1020, 0x40, 2),
            SymbolSpec("rt_hw_context_switch_to", 0x1060, 0, 2),
            SymbolSpec("rt_hw_stack_init", 0x1080, 4, 2),
        )
    data = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(".text", 0x1000, bytes(text), _SHT_PROGBITS, _SHF_CODE),
            SectionSpec(".ARM.attributes", 0, attributes, _SHT_ATTRIBUTES, 0),
        ),
        symbols=symbols,
    )
    image = ElfImage.from_bytes(data)
    assert image is not None
    return image, data


def _mutate(image: ElfImage, address: int, raw: bytes) -> ElfImage:
    sections = []
    for section in image.sections:
        if section.address <= address < section.address + len(section.data):
            data = bytearray(section.data)
            offset = address - section.address
            data[offset : offset + len(raw)] = raw
            sections.append(replace(section, data=bytes(data)))
        else:
            sections.append(section)
    return ElfImage(
        image.pointer_size,
        image.endian,
        image.machine,
        tuple(sections),
        image.symbols,
        image.flags,
        image.anchors,
        image.nobits_sections,
        image.zero_size_functions,
    )


@pytest.mark.parametrize("isa", ["armv7-a", "armv7-m"])
def test_synthetic_ports_prove_their_layout(isa):
    image, _data = _image(isa)
    selected = select_context(image)
    assert selected.reason == "ok" and selected.context is not None
    assert selected.isa == isa


@pytest.mark.parametrize(
    "offset,raw,label",
    [
        (0x10, struct.pack("<I", _A32_NOP), "no LWP header bias"),
        (0x04, struct.pack("<I", 0xE92D5FFE), "truncated save bitmap"),
        (0x08, struct.pack("<I", _A32_NOP), "no CPSR save"),
        (0x14, struct.pack("<I", _A32_NOP), "no from-SP store"),
        (0x18, struct.pack("<I", _A32_NOP), "no to-SP load"),
    ],
)
def test_a32_mutations_are_refused(offset, raw, label):
    image, _data = _image("armv7-a")
    broken = _mutate(image, 0x1000 + offset, raw)
    result = select_context(broken)
    assert result.context is None, label
    assert result.reason == "unrecognizable-stack-frame-layout", label


@pytest.mark.parametrize(
    "offset,raw,label",
    [
        (0x20, struct.pack("<HH", _THUMB_NOP, _THUMB_NOP), "no PSP read"),
        (0x24, struct.pack("<HH", _THUMB_NOP, _THUMB_NOP), "no core save"),
        (0x28, struct.pack("<H", _THUMB_NOP), "no from-SP store"),
        (0x2A, struct.pack("<H", _THUMB_NOP), "no incoming PSP load"),
        (0x2C, struct.pack("<HH", _THUMB_NOP, _THUMB_NOP), "no core restore"),
        (0x30, struct.pack("<HH", _THUMB_NOP, _THUMB_NOP), "no PSP write"),
        (0x00, struct.pack("<H", _THUMB_NOP), "no switch request store"),
    ],
)
def test_thumb_mutations_are_refused(offset, raw, label):
    image, _data = _image("armv7-m")
    broken = _mutate(image, 0x1000 + offset, raw)
    result = select_context(broken)
    assert result.context is None, label
    assert result.reason == "unrecognizable-stack-frame-layout", label


def test_undecodable_port_instruction_is_refused():
    image, _data = _image("armv7-m")
    broken = _mutate(image, 0x1000, struct.pack("<H", _THUMB_UDF))
    assert select_context(broken).reason == "unrecognizable-stack-frame-layout"


@pytest.mark.parametrize(
    ("saved_flag", "skip_flag"),
    ((True, False), (False, True), (True, True)),
)
def test_soft_armv7em_refuses_extra_psp_word(saved_flag: bool, skip_flag: bool) -> None:
    image, _ = _image("armv7-m")
    armv7em_attributes = attributes_blob(b"aeabi", ((6, 13), (7, "M"), (9, 2)))
    image = replace(
        image,
        sections=tuple(
            replace(section, data=armv7em_attributes)
            if section.name == ".ARM.attributes"
            else section
            for section in image.sections
        ),
    )
    selection = select_context(image)
    assert selection.isa == "armv7e-m" and selection.reason == "ok"
    pend: list[int] = list(_THUMB_PENDSV)
    if skip_flag:
        pend[6:6] = [0x3104]  # adds r1, #4
    if saved_flag:
        pend[4:4] = [0x2400, 0xF841, 0x4D04]  # movs r4, #0; str r4, [r1, #-4]!
    broken = _mutate(image, 0x1020, struct.pack(f"<{len(pend)}H", *pend))
    result = select_context(broken)
    assert result.reason == "unrecognizable-stack-frame-layout"
    assert result.context is None


def test_og_style_initializer_body_is_accepted_when_symbol_is_present():
    image, _data = _image("armv7-m")
    mutated = _mutate(image, 0x1080, struct.pack("<HH", _THUMB_NOP, _THUMB_UDF))
    assert select_context(mutated).reason == "ok"

    a32_image, _ = _image("armv7-a")
    a32_mutated = _mutate(a32_image, 0x1080, struct.pack("<I", _A32_NOP))
    assert select_context(a32_mutated).reason == "ok"


def test_non_adjacent_assembly_symbols_resolve_from_sized_elf_spans():
    attributes = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M"), (9, 2)))
    text = bytearray(b"\x00" * 0x100)
    req_raw = struct.pack("<H", 0x6010)
    pend_raw = b"".join(struct.pack("<H", w) for w in _THUMB_PENDSV)
    text[0x00 : len(req_raw)] = req_raw
    text[0x40 : 0x40 + len(pend_raw)] = pend_raw
    data = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(".text", 0x1000, bytes(text), _SHT_PROGBITS, _SHF_CODE),
            SectionSpec(".ARM.attributes", 0, attributes, _SHT_ATTRIBUTES, 0),
        ),
        symbols=(
            # Place rt_hw_context_switch_to BEFORE PendSV_Handler to force non-adjacent fallback.
            SymbolSpec("rt_hw_context_switch_to", 0x1020, 4, 2),
            SymbolSpec("rt_hw_context_switch", 0x1000, len(req_raw), 2),
            SymbolSpec("PendSV_Handler", 0x1040, len(pend_raw), 2),
            SymbolSpec("rt_hw_stack_init", 0x1080, 4, 2),
        ),
    )
    image = ElfImage.from_bytes(data)
    assert image is not None
    selected = select_context(image)
    assert selected.reason == "ok" and selected.context is not None

    # Zero-sized PendSV_Handler without an adjacent end symbol fails closed.
    zero_sized = replace(
        image,
        symbols=tuple(
            replace(sym, size=0) if sym.name == "PendSV_Handler" else sym
            for sym in image.symbols
        ),
    )
    assert select_context(zero_sized).reason == "unrecognizable-stack-frame-layout"


def test_missing_port_symbols_are_refused():
    image, _data = _image("armv7-m")
    stripped = replace(image, anchors=(), symbols=())
    assert select_context(stripped).reason == "unrecognizable-stack-frame-layout"


def test_sized_pendsv_span_ignores_reordered_intervening_code():
    """A unique sized port function never decodes an intervening function."""
    attributes = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M"), (9, 2)))
    text = bytearray(b"\x00" * 0x100)
    req_raw = struct.pack("<H", 0x6010)
    pend_raw = b"".join(struct.pack("<H", word) for word in _THUMB_PENDSV)
    text[0x00 : len(req_raw)] = req_raw
    text[0x40 : 0x40 + len(pend_raw)] = pend_raw
    # Undecodable bytes of an unrelated function sit between the sized
    # PendSV_Handler and the assembly end boundary.
    for offset in range(0x40 + len(pend_raw), 0x80, 2):
        text[offset : offset + 2] = struct.pack("<H", _THUMB_UDF)
    data = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(".text", 0x1000, bytes(text), _SHT_PROGBITS, _SHF_CODE),
            SectionSpec(".ARM.attributes", 0, attributes, _SHT_ATTRIBUTES, 0),
        ),
        symbols=(
            SymbolSpec("rt_hw_context_switch", 0x1000, len(req_raw), 2),
            SymbolSpec("PendSV_Handler", 0x1040, len(pend_raw), 2),
            SymbolSpec("rt_hw_context_switch_to", 0x1090, 0, 2),
            SymbolSpec("rt_hw_stack_init", 0x10A0, 4, 2),
        ),
    )
    image = ElfImage.from_bytes(data)
    assert image is not None
    assert _code_span(image, "PendSV_Handler", "rt_hw_context_switch_to") == (
        0x1040,
        0x1040 + len(pend_raw),
    )
    selected = select_context(image)
    assert selected.reason == "ok" and selected.context is not None


_CACHE_ELFS = tuple(
    path
    for path in cached_elfs()
    if path.relative_to(fixture_cache_root()).parts[0] == "rtthread"
)


@pytest.mark.skipif(not _CACHE_ELFS, reason="no cached RT-Thread firmware ELFs")
@pytest.mark.parametrize(
    "path",
    _CACHE_ELFS,
    ids=[str(p.relative_to(fixture_cache_root())) for p in _CACHE_ELFS],
)
def test_cached_firmware_selects_a_layout_only_with_lwp_evidence(path):
    image = ElfImage.from_path(path)
    assert image is not None
    result = select_context(image)
    if "cortex-a9/3.1" in str(path):
        # Pre-4.0 ports lack the 8-byte LWP header; the LWP slot table does
        # not apply, so refusing them is a layout decision, not a stale hash.
        assert result.context is None
        assert result.reason == "unrecognizable-stack-frame-layout"
    else:
        assert result.reason == "ok" and result.context is not None


def _vfp_image(cpu_arch: int) -> ElfImage:
    """Minimal integer-ABI-violating VFP ELF; the gate fires before code checks."""
    names = {10: "7-M", 13: "7E-M", 17: "8-M"}
    attributes = attributes_blob(
        b"aeabi",
        ((5, names[cpu_arch]), (6, cpu_arch), (7, "M"), (28, 1)),
    )
    data = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(SectionSpec(".ARM.attributes", 0, attributes, _SHT_ATTRIBUTES, 0),),
    )
    image = ElfImage.from_bytes(data)
    assert image is not None
    return image


@pytest.mark.parametrize("cpu_arch", [10])
def test_vfp_port_without_lane_is_refused(cpu_arch):
    selected = select_context(_vfp_image(cpu_arch))
    assert selected.context is None
    assert selected.reason == "unsupported-extension-context"


def _baseline_image() -> ElfImage:
    """Minimal soft-ABI Armv8-M Baseline ELF; no lane claims the port."""
    attributes = attributes_blob(
        b"aeabi",
        ((5, "8-M.BASE"), (6, 16), (7, "M")),
    )
    data = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(SectionSpec(".ARM.attributes", 0, attributes, _SHT_ATTRIBUTES, 0),),
    )
    image = ElfImage.from_bytes(data)
    assert image is not None
    return image


def test_baseline_without_lane_is_refused():
    selected = select_context(_baseline_image())
    assert selected.context is None
    assert selected.reason == "unverified-port"


def test_vfp_mainline_selects_the_live_fpu_pair(monkeypatch):
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv8m_mainline_fpu_verify_context",
        lambda _elf: True,
    )
    selected = select_context(_vfp_image(17))
    assert selected.reason == "ok"
    assert selected.context is not None
    assert selected.context.profile_id == "rtthread/armv8-m.mainline/integer"
    assert selected.alt_context is not None
    assert selected.alt_context.profile_id == "rtthread/armv8-m.mainline/fpu"
    assert selected.alt_context.fpu


def test_vfp_armv7em_selects_the_live_fpu_pair(monkeypatch):
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv7em_fpu_verify_context",
        lambda _elf: True,
    )
    selected = select_context(_vfp_image(13))
    assert selected.reason == "ok"
    assert selected.context is not None
    assert selected.context.profile_id == "rtthread/armv7e-m/integer"
    assert selected.alt_context is not None
    assert selected.alt_context.profile_id == "rtthread/armv7e-m/fpu"
    assert selected.alt_context.fpu


def test_vfp_armv7em_without_code_proof_is_refused(monkeypatch):
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv7em_fpu_verify_context",
        lambda _elf: False,
    )
    selected = select_context(_vfp_image(13))
    assert selected.context is None
    assert selected.reason == "unrecognizable-stack-frame-layout"


def test_soft_abi_armv7em_admits_integer_and_softfp_fpu(monkeypatch):
    image, _data = _image("armv7-m")
    soft_attrs = attributes_blob(
        b"aeabi", ((5, "7E-M"), (6, 13), (7, "M"), (9, 2), (28, 0))
    )
    soft_image = replace(
        image,
        sections=(
            image.sections[0],
            replace(image.sections[1], data=soft_attrs),
        ),
    )
    # Pure integer soft-ABI port (-mfloat-abi=soft): selects ARMV7M_INTEGER.
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv7em_fpu_verify_context",
        lambda _elf: False,
    )
    soft_selected = select_context(soft_image)
    assert soft_selected.reason == "ok"
    assert soft_selected.abi == "aapcs32"
    assert soft_selected.context is not None
    assert soft_selected.context.profile_id == "rtthread/armv7-m/integer"
    assert soft_selected.alt_context is None

    # Softfp port (-mfloat-abi=softfp): selects ARMV7EM_INTEGER + ARMV7EM_FPU.
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv7em_fpu_verify_context",
        lambda _elf: True,
    )
    softfp_selected = select_context(soft_image)
    assert softfp_selected.reason == "ok"
    assert softfp_selected.abi == "aapcs32"
    assert softfp_selected.context is not None
    assert softfp_selected.context.profile_id == "rtthread/armv7e-m/integer"
    assert softfp_selected.alt_context is not None
    assert softfp_selected.alt_context.profile_id == "rtthread/armv7e-m/fpu"


@pytest.mark.skipif(not _CACHE_ELFS, reason="no cached RT-Thread firmware ELFs")
@pytest.mark.parametrize(
    "path",
    _CACHE_ELFS,
    ids=[str(p.relative_to(fixture_cache_root())) for p in _CACHE_ELFS],
)
def test_cached_firmware_fpu_verifier_matches_only_fpu_lanes(path):
    image = ElfImage.from_path(path)
    assert image is not None
    variant = config_name_for(path.parts[-2])
    if variant in {"fpu", "softfp"}:
        isa = cpu_of(image).isa
        verifier = _FPU_VERIFIERS.get(isa or "")
        assert verifier is not None, isa
        assert verifier(image), isa
        selected = select_context(image)
        assert selected.reason == "ok"
        assert selected.context is not None
        assert selected.alt_context is not None
        assert selected.alt_context.fpu
    elif "mps2-an386" in path.parts and variant != "soft":
        # Hard-float and softfp AN386 builds emit the CM4F FPU flag word even
        # for integer-only lanes; selection must still prefer the integer
        # profile and keep FPU as the per-task alternate.
        assert _armv7em_fpu_verify_context(image)
        selected = select_context(image)
        assert selected.reason == "ok"
        assert selected.context is not None and not selected.context.fpu
        assert selected.alt_context is not None and selected.alt_context.fpu
    else:
        assert not _armv8m_mainline_fpu_verify_context(image)
        assert not _armv7em_fpu_verify_context(image)


@pytest.mark.skipif(not _CACHE_ELFS, reason="no cached RT-Thread firmware ELFs")
@pytest.mark.parametrize(
    "path",
    _CACHE_ELFS,
    ids=[str(p.relative_to(fixture_cache_root())) for p in _CACHE_ELFS],
)
def test_cached_firmware_hardfault_trampoline_matches_m3_m4_m33_lanes(path):
    image = ElfImage.from_path(path)
    assert image is not None
    isa = cpu_of(image).isa
    profile = analyze_hardfault_trampoline(image)
    if isa == "armv7-m" or (isa == "armv7e-m" and "soft" in path.parts):
        assert profile is not None
        assert profile.software_bytes == 36 and profile.r4_offset == 4
    elif isa == "armv7e-m":
        assert profile is not None
        assert profile.software_bytes == 40 and profile.r4_offset == 8
    elif isa == "armv8-m.mainline":
        assert profile is not None
        assert profile.software_bytes == 52 and profile.r4_offset == 20
    else:
        assert profile is None
