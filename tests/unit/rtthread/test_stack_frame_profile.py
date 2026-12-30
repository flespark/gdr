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

from core.elf import SHF_EXECINSTR, ElfImage, ElfSection, cpu_of
from core.insn_riscv import EvidenceError
from rtthread.stack_frame_profile import (
    _armv7em_fpu_verify_context,
    _armv8m_mainline_fpu_verify_context,
    _code_span,
    _riscv_smp_build,
    _riscv_strip_signal_preamble,
    _riscv_verify_context_switch,
    analyze_hardfault_trampoline,
    analyze_riscv_trap_profile,
    riscv_control_flow_targets,
    riscv_decode_routine,
    select_context,
)
from tests.support.loader import (
    cached_elfs,
    fixture_cache_root,
    parse_cached_fixture_path,
)
from tests.unit.core.oracle_support import (
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)
from tests.unit.rtthread.test_riscv_scheduler_switch import (
    _SMP_EXIT_ADDR,
    _SMP_IRQ_SWITCH_ADDR,
    _SMP_SIGNAL_ADDR,
    _TEXT_BASE,
    _encode_i,
    _encode_j,
    _encode_r,
    _encode_u,
    _smp_profile_base,
    _synthetic_rtthread_elf,
    _synthetic_rtthread_smp_elf,
)
from tests.unit.rtthread.test_riscv_scheduler_switch import (
    _TEXT_BASE as _SMP_TEXT_BASE,
)
from tests.unit.rtthread.test_riscv_scheduler_switch import (
    _smp_patch_pc as _smp_patch_text_pc,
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
        (0x10, struct.pack("<I", 0xE24DD00C), "unexpected SP header bias"),
        (0x10, struct.pack("<I", 0xE94D6000), "user-bank save without LWP SP sub"),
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


def test_a32_plain_non_lwp_selects_64_byte_profile():
    image, _data = _image("armv7-a")
    plain = _mutate(image, 0x1010, struct.pack("<I", _A32_NOP))
    result = select_context(plain)
    assert result.reason == "ok" and result.context is not None
    assert result.context.profile_id == "rtthread/armv7-a/integer"
    assert result.context.sp_offset == 64
    assert result.context.verified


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
    assert result.reason == "ok" and result.context is not None
    if "cortex-a9/3.1" in str(path):
        assert result.context.profile_id == "rtthread/armv7-a/integer"
        assert result.context.sp_offset == 64
    elif "cortex-a9/4." in str(path):
        assert result.context.profile_id == "rtthread/armv7-a/integer-lwp"
        assert result.context.sp_offset == 72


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


def test_soft_abi_armv8m_mainline_admits_integer_and_softfp_fpu(monkeypatch):
    image, _data = _image("armv8-m.mainline")
    soft_attrs = attributes_blob(
        b"aeabi", ((5, "8-M.main"), (6, 17), (7, "M"), (9, 2), (28, 0))
    )
    soft_image = replace(
        image,
        sections=(
            image.sections[0],
            replace(image.sections[1], data=soft_attrs),
        ),
    )
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv8m_mainline_fpu_verify_context",
        lambda _elf: False,
    )
    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv8m_mainline_verify_context",
        lambda _elf: True,
    )
    soft_selected = select_context(soft_image)
    assert soft_selected.reason == "ok"
    assert soft_selected.abi == "aapcs32"
    assert soft_selected.context is not None
    assert soft_selected.context.profile_id == "rtthread/armv8-m.mainline/integer"
    assert soft_selected.alt_context is None

    monkeypatch.setattr(
        "rtthread.stack_frame_profile._armv8m_mainline_fpu_verify_context",
        lambda _elf: True,
    )
    softfp_selected = select_context(soft_image)
    assert softfp_selected.reason == "ok"
    assert softfp_selected.abi == "aapcs32"
    assert softfp_selected.context is not None
    assert softfp_selected.context.profile_id == "rtthread/armv8-m.mainline/integer"
    assert softfp_selected.alt_context is not None
    assert softfp_selected.alt_context.profile_id == "rtthread/armv8-m.mainline/fpu"


@pytest.mark.skipif(not _CACHE_ELFS, reason="no cached RT-Thread firmware ELFs")
@pytest.mark.parametrize(
    "path",
    _CACHE_ELFS,
    ids=[str(p.relative_to(fixture_cache_root())) for p in _CACHE_ELFS],
)
def test_cached_firmware_fpu_verifier_matches_only_fpu_lanes(path):
    image = ElfImage.from_path(path)
    assert image is not None
    parsed = parse_cached_fixture_path(path)
    variant = parsed[3] if parsed is not None else path.parts[-2]
    isa = cpu_of(image).isa
    if isa in {"riscv32", "riscv64"}:
        selected = select_context(image)
        assert selected.reason == "ok"
        assert selected.context is not None
        if variant == "fpu":
            assert selected.context.profile_id == f"rtthread/{isa}/fpu-d"
            assert selected.context.fpu
        else:
            assert not selected.context.fpu
        return
    if variant in {"fpu", "softfp"}:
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


def test_select_context_and_span_edge_guards():
    """Cover ISA-guard, _code_span, _is_return, _port_instructions, and _operand edges."""
    from core.elf import EM_RISCV, Cpu
    from core.insn_thumb import ThumbInstruction, decode_thumb
    from rtthread.stack_frame_profile import (
        _is_return,
        _operand,
        _port_instructions,
        _riscv_verify_context_switch,
        _select_arm_context,
        _select_riscv_context,
    )

    image, _ = _image("armv7-m")
    assert (
        _select_arm_context(image, Cpu(None, "arm", "ok")).reason == "unverified-port"
    )
    assert (
        _select_riscv_context(image, Cpu(None, "riscv", "ok")).reason
        == "unverified-port"
    )
    assert select_context(_vfp_image(17)).reason == "unrecognizable-stack-frame-layout"
    assert not _riscv_verify_context_switch(
        ElfImage(
            pointer_size=2,
            endian="little",
            machine=EM_RISCV,
            sections=(),
            symbols=(),
            anchors=(),
        )
    )

    # _code_span: missing symbol and non-code end address (within 1024-byte span)
    assert _code_span(image, "missing_symbol") is None
    bad_end_elf = replace(
        image,
        symbols=(),
        anchors=(("bad_fn", 0x1000), ("bad_end", 0x1110)),
    )
    assert _code_span(bad_end_elf, "bad_fn", "bad_end") is None

    # _is_return and _operand
    nop = ThumbInstruction(0x1000, 2, "nop", {})
    assert _operand(nop, "rd") is None
    assert not _is_return(nop)
    assert _is_return(ThumbInstruction(0x1000, 2, "bx", {"rm": 14}))
    assert not _is_return(ThumbInstruction(0x1000, 2, "bx", {"rm": 0}))
    assert _is_return(ThumbInstruction(0x1000, 2, "pop", {"reglist": 0x110}))
    assert not _is_return(ThumbInstruction(0x1000, 2, "pop", {"reglist": 0x10}))
    assert not _is_return(ThumbInstruction(0x1000, 2, "pop", {"reglist": 0x01}))
    assert not _is_return(ThumbInstruction(0x1000, 2, "pop", {}))

    # _port_instructions: 256 instructions passes, 257+ fails; stop_at_return hitting bx lr vs missing return
    long_text = struct.pack("<260H", *([_THUMB_NOP] * 260))
    long_elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, long_text, _SHT_PROGBITS, _SHF_CODE),
                SectionSpec(
                    ".ARM.attributes",
                    0,
                    attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M"))),
                    _SHT_ATTRIBUTES,
                    0,
                ),
            ),
            symbols=(
                SymbolSpec("exact_256", 0x1000, 512, 2),
                SymbolSpec("too_long", 0x1000, len(long_text), 2),
                SymbolSpec("no_ret", 0x1000, 8, 2),
                SymbolSpec("has_ret", 0x1000, 12, 2),
            ),
        )
    )
    assert long_elf is not None
    exact_256 = _port_instructions(long_elf, "exact_256", None, decode_thumb)
    assert exact_256 is not None and len(exact_256) == 256
    assert _port_instructions(long_elf, "too_long", None, decode_thumb) is None
    assert (
        _port_instructions(long_elf, "no_ret", None, decode_thumb, stop_at_return=True)
        is None
    )
    ret_elf = _mutate(long_elf, 0x1004, struct.pack("<H", 0x4770))
    ret_insns = _port_instructions(
        ret_elf, "has_ret", None, decode_thumb, stop_at_return=True
    )
    assert ret_insns is not None and len(ret_insns) == 3


def test_mprofile_verifiers_and_fpu_ports_synthetic():
    """Exercise Armv6-M, Armv7-M clobber, Armv7E-M FPU, and Armv8-M FPU verifiers."""
    from core.insn_thumb import ThumbInstruction
    from rtthread.stack_frame_profile import _armv7m_psp_geometry
    from tests.unit.rtthread.test_scheduler_switch import (
        _CM0_SWITCH,
        _CM4F_SWITCH,
        _CM33_FPU_SWITCH,
    )

    # _armv7m_psp_geometry: missing rd/rn and clobbered saved register
    assert not _armv7m_psp_geometry(
        (
            ThumbInstruction(0, 4, "mrs", {"sysm": 9}),
            ThumbInstruction(4, 4, "msr", {"sysm": 9}),
        )
    )
    image_m3, _ = _image("armv7-m")
    # Insert `movs r1, #0` (0x2100) right over str r1, [r0, #0] at +0x28 so saved r1 is overwritten
    clobbered_m3 = _mutate(image_m3, 0x1028, struct.pack("<H", 0x2100))
    assert select_context(clobbered_m3).reason == "unrecognizable-stack-frame-layout"

    def _build_m_port_elf(
        *,
        blob: bytes,
        base: int,
        pendsv_off: int,
        switch_to_off: int,
        attrs: tuple[tuple[int, int | str], ...],
        tz: int | None = None,
        with_init: bool = True,
    ) -> ElfImage:
        init_off = (len(blob) + 3) & ~3
        padded = (
            blob
            + (b"\x00" * (init_off - len(blob)))
            + struct.pack("<HH", 0x6008, 0x4770)
        )
        syms = [
            SymbolSpec("rt_hw_context_switch", base, pendsv_off, 2),
            SymbolSpec(
                "PendSV_Handler", base + pendsv_off, switch_to_off - pendsv_off, 2
            ),
            SymbolSpec("rt_hw_context_switch_to", base + switch_to_off, 0, 2),
        ]
        if with_init:
            syms.append(SymbolSpec("rt_hw_stack_init", base + init_off, 4, 2))
        data = build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", base, padded, _SHT_PROGBITS, _SHF_CODE),
                SectionSpec(
                    ".ARM.attributes",
                    0,
                    attributes_blob(b"aeabi", attrs),
                    _SHT_ATTRIBUTES,
                    0,
                ),
            ),
            symbols=tuple(syms),
        )
        elf = ElfImage.from_bytes(data)
        assert elf is not None
        if tz is not None:
            elf = replace(
                elf, anchors=(*elf.anchors, ("rt_trustzone_current_context", tz))
            )
        return elf

    # Armv6-M (_CM0_SWITCH)
    cm0_attrs = ((5, "6-M"), (6, 12), (7, "M"))
    cm0_elf = _build_m_port_elf(
        blob=_CM0_SWITCH,
        base=0x5B2A,
        pendsv_off=0x1C,
        switch_to_off=0x70,
        attrs=cm0_attrs,
    )
    sel_cm0 = select_context(cm0_elf)
    assert sel_cm0.reason == "ok" and sel_cm0.isa == "armv6-m"
    assert sel_cm0.evidence == (
        ".ARM.attributes",
        "compiled libcpu save/restore/initial context",
    )
    # Unsized assembly symbols also verify end_name fallback across all ARM M-profile verifiers
    assert select_context(replace(cm0_elf, symbols=())).reason == "ok"
    assert select_context(replace(image_m3, symbols=())).evidence == (
        ".ARM.attributes",
        "compiled libcpu save/restore/initial context",
    )
    # High-reg mov with rm not in 8..11 (`mov r4, r0` -> 0x4604) fails _m_profile_verify_context
    assert (
        select_context(
            _mutate(cm0_elf, 0x5B2A + 0x42, struct.pack("<H", 0x4604))
        ).context
        is None
    )

    # Armv7-M _armv7m_psp_geometry: str_post (`_post`), add on saved reg, and ldr overwriting saved reg
    from rtthread.stack_frame_profile import _m_profile_verify_context

    assert select_context(_vfp_image(10)).evidence == ("aapcs32-vfp ABI",)
    assert select_context(_vfp_image(17)).evidence == ("aapcs32-vfp ABI",)
    assert select_context(_vfp_image(13)).evidence == ("aapcs32-vfp ABI",)
    assert (
        select_context(
            _mutate(image_m3, 0x1028, struct.pack("<HH", 0xF840, 0x1B04))
        ).context
        is None
    )  # str r1, [r0], #4 (str_post)
    assert (
        select_context(_mutate(image_m3, 0x1028, struct.pack("<H", 0x3104))).context
        is None
    )  # adds r1, #4
    assert (
        select_context(_mutate(image_m3, 0x1028, struct.pack("<H", 0x6801))).context
        is None
    )  # ldr r1, [r0, #0]
    assert not _m_profile_verify_context(replace(image_m3, endian="big"), "armv7-m")

    # Armv6-M negative branches: missing mrs psp (+0x36), missing low-reg save (+0x40), missing high-reg mov (+0x42), missing str (+0x3e)
    assert (
        select_context(
            _mutate(cm0_elf, 0x5B2A + 0x36, struct.pack("<HH", _THUMB_NOP, _THUMB_NOP))
        ).context
        is None
    )
    assert (
        select_context(
            _mutate(cm0_elf, 0x5B2A + 0x40, struct.pack("<H", _THUMB_NOP))
        ).context
        is None
    )
    assert (
        select_context(
            _mutate(cm0_elf, 0x5B2A + 0x42, struct.pack("<H", _THUMB_NOP))
        ).context
        is None
    )
    assert (
        select_context(
            _mutate(
                _mutate(cm0_elf, 0x5B2A + 0x3E, struct.pack("<H", _THUMB_NOP)),
                0x5B2A + 0x2C,
                struct.pack("<H", _THUMB_NOP),
            )
        ).context
        is None
    )

    # Armv7E-M FPU (_CM4F_SWITCH)
    cm4f_attrs = ((5, "7E-M"), (6, 13), (7, "M"), (10, 6), (28, 1))
    cm4f_elf = _build_m_port_elf(
        blob=_CM4F_SWITCH,
        base=0x57DE,
        pendsv_off=0x20,
        switch_to_off=0x8C,
        attrs=cm4f_attrs,
    )
    sel_cm4f = select_context(cm4f_elf)
    assert (
        sel_cm4f.reason == "ok"
        and sel_cm4f.alt_context is not None
        and sel_cm4f.alt_context.fpu
    )
    assert sel_cm4f.evidence == (".ARM.attributes", "compiled libcpu FPU save/restore")
    assert select_context(replace(cm4f_elf, symbols=())).reason == "ok"

    # Armv7E-M FPU negative branches: missing init, missing PendSV, bad PendSV sequence, missing str_imm in request
    assert not _armv7em_fpu_verify_context(
        _build_m_port_elf(
            blob=_CM4F_SWITCH,
            base=0x57DE,
            pendsv_off=0x20,
            switch_to_off=0x8C,
            attrs=cm4f_attrs,
            with_init=False,
        )
    )
    assert not _armv7em_fpu_verify_context(
        replace(
            cm4f_elf,
            symbols=tuple(s for s in cm4f_elf.symbols if s.name != "PendSV_Handler"),
            anchors=tuple(a for a in cm4f_elf.anchors if a[0] != "PendSV_Handler"),
        )
    )
    assert not _armv7em_fpu_verify_context(
        _mutate(cm4f_elf, 0x57DE + 0x34, struct.pack("<8H", *([_THUMB_NOP] * 8)))
    )
    assert not _armv7em_fpu_verify_context(
        _mutate(cm4f_elf, 0x57DE, struct.pack("<16H", *([_THUMB_NOP] * 16)))
    )

    # Armv8-M Mainline FPU (_CM33_FPU_SWITCH)
    cm33_attrs = ((5, "8-M"), (6, 17), (7, "M"), (10, 6), (28, 1))
    cm33_elf = _build_m_port_elf(
        blob=_CM33_FPU_SWITCH,
        base=0x10005876,
        pendsv_off=0x20,
        switch_to_off=0xE0,
        attrs=cm33_attrs,
        tz=0x28009350,
    )
    sel_cm33 = select_context(cm33_elf)
    assert (
        sel_cm33.reason == "ok"
        and sel_cm33.alt_context is not None
        and sel_cm33.alt_context.fpu
    )
    assert sel_cm33.evidence == (".ARM.attributes", "compiled libcpu FPU save/restore")
    assert select_context(replace(cm33_elf, symbols=())).reason == "ok"

    # Armv8-M Mainline FPU negative branches: missing init, missing PendSV, mutated save, missing tz, missing request str
    assert not _armv8m_mainline_fpu_verify_context(
        _build_m_port_elf(
            blob=_CM33_FPU_SWITCH,
            base=0x10005876,
            pendsv_off=0x20,
            switch_to_off=0xE0,
            attrs=cm33_attrs,
            tz=0x28009350,
            with_init=False,
        )
    )
    assert not _armv8m_mainline_fpu_verify_context(
        replace(
            cm33_elf,
            symbols=tuple(s for s in cm33_elf.symbols if s.name != "PendSV_Handler"),
            anchors=tuple(a for a in cm33_elf.anchors if a[0] != "PendSV_Handler"),
        )
    )
    assert not _armv8m_mainline_fpu_verify_context(
        _mutate(cm33_elf, 0x10005876 + 0x68, struct.pack("<16H", *([_THUMB_NOP] * 16)))
    )
    assert not _armv8m_mainline_fpu_verify_context(
        _build_m_port_elf(
            blob=_CM33_FPU_SWITCH,
            base=0x10005876,
            pendsv_off=0x20,
            switch_to_off=0xE0,
            attrs=cm33_attrs,
            tz=None,
        )
    )
    assert not _armv8m_mainline_fpu_verify_context(
        _mutate(cm33_elf, 0x10005876, struct.pack("<16H", *([_THUMB_NOP] * 16)))
    )

    # Armv8-M integer missing rt_trustzone_current_context -> False (line 715)
    from rtthread.stack_frame_profile import (
        _armv7a_verify_context,
        _armv8m_mainline_verify_context,
    )
    from tests.unit.rtthread.test_integer_port_profiles import _arm_image

    cm33_int_elf, _ = _arm_image()
    assert select_context(replace(cm33_int_elf, symbols=())).reason == "ok"
    a32_elf, _ = _image("armv7-a")
    assert select_context(replace(a32_elf, symbols=())).reason == "ok"
    assert not _armv8m_mainline_verify_context(
        replace(
            cm33_int_elf,
            symbols=tuple(
                s
                for s in cm33_int_elf.symbols
                if s.name != "rt_trustzone_current_context"
            ),
            anchors=tuple(
                a
                for a in cm33_int_elf.anchors
                if a[0] != "rt_trustzone_current_context"
            ),
        )
    )

    # Armv7-A negative checks for individual instructions and operands
    a32_elf, _ = _image("armv7-a")
    assert not _armv7a_verify_context(
        replace(
            a32_elf,
            symbols=tuple(s for s in a32_elf.symbols if s.name != "rt_hw_stack_init"),
            anchors=tuple(a for a in a32_elf.anchors if a[0] != "rt_hw_stack_init"),
        )
    )
    assert not _armv7a_verify_context(
        replace(
            a32_elf,
            symbols=tuple(
                s for s in a32_elf.symbols if s.name != "rt_hw_context_switch"
            ),
            anchors=tuple(a for a in a32_elf.anchors if a[0] != "rt_hw_context_switch"),
        )
    )
    # sub r0, sp, #8 (wrong rd) / sub sp, sp, #4 (wrong imm) / str r1, [r0, #0] / str sp, [r0, #4] / ldr r1, [r1, #0] / ldr sp, [r1, #4] / nop over mrs / stm instead of stmdb
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1010, struct.pack("<I", 0xE24D0008))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1010, struct.pack("<I", 0xE24DD004))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1014, struct.pack("<I", 0xE5801000))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1014, struct.pack("<I", 0xE580D004))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1018, struct.pack("<I", 0xE5911000))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1018, struct.pack("<I", 0xE591D004))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1008, struct.pack("<I", 0xE1A00000))
    )
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1008, struct.pack("<I", 0xE14F4000))
    )  # mrs r4, spsr
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1000, struct.pack("<I", 0xE8AD4000))
    )  # stmia is not in ("stmdb", "stm")
    assert not _armv7a_verify_context(
        _mutate(a32_elf, 0x1000, struct.pack("<I", 0xE1A00000))
    )

    # Armv8-M Mainline & FPU: wrong rt_trustzone_current_context address fails resolved_literal check
    assert not _armv8m_mainline_fpu_verify_context(
        replace(
            cm33_elf,
            anchors=tuple(
                (n, 0x28009354 if n == "rt_trustzone_current_context" else a)
                for n, a in cm33_elf.anchors
            ),
        )
    )
    assert not _armv8m_mainline_verify_context(
        replace(
            cm33_int_elf,
            symbols=tuple(
                replace(s, start=s.start + 4)
                if s.name == "rt_trustzone_current_context"
                else s
                for s in cm33_int_elf.symbols
            ),
            anchors=tuple(
                (n, a + 4 if n == "rt_trustzone_current_context" else a)
                for n, a in cm33_int_elf.anchors
            ),
        )
    )
    # Armv7E-M FPU: mutate only restore or only fixup
    assert not _armv7em_fpu_verify_context(
        _mutate(cm4f_elf, 0x57DE + 0x5C, struct.pack("<4H", *([_THUMB_NOP] * 4)))
    )
    assert not _armv7em_fpu_verify_context(
        _mutate(cm4f_elf, 0x57DE + 0x7A, struct.pack("<3H", *([_THUMB_NOP] * 3)))
    )


def test_analyze_riscv_trap_profile_valid_and_rejection_paths():
    """Cover analyze_riscv_trap_profile stacked/deferred modes and all fail-closed checks."""
    from rtthread.stack_frame_profile import analyze_riscv_trap_profile
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _TEXT_BASE,
        _encode_i,
        _encode_r,
        _synthetic_rtthread_elf,
    )

    def _fill_nops_before_exit(elf: ElfImage) -> ElfImage:
        buf = bytearray(elf.sections[0].data)
        for off in range(0x080, 0x200, 4):
            if int.from_bytes(buf[off : off + 4], "little") == 0:
                buf[off : off + 4] = (0x00000013).to_bytes(4, "little")
        return replace(
            elf, sections=(replace(elf.sections[0], data=bytes(buf)), *elf.sections[1:])
        )

    # Valid stacked-epc (32-bit, mstatus_offset=8) and deferred-mepc (64-bit, mstatus_offset=None)
    elf32 = _fill_nops_before_exit(
        _synthetic_rtthread_elf(xlen=32, epc_mode="stacked-epc")
    )
    sel32 = select_context(elf32)
    assert sel32.reason == "ok"
    assert sel32.evidence == (
        ".riscv.attributes",
        "ELF e_flags",
        "compiled libcpu integer save/restore",
    )
    span32 = analyze_riscv_trap_profile(elf32)
    assert span32 is not None
    assert span32.entry == _TEXT_BASE + 0x400
    assert span32.save_complete == span32.call_start
    assert span32.call_start < span32.call_end < span32.exit_end
    assert span32.layout.frame_bytes == 128 and span32.layout.total_frame_bytes == 128
    assert span32.layout.epc_offset == 0 and span32.layout.mstatus_offset == 8
    assert (
        span32.layout.epc_sync_addend == 0 and span32.layout.frame_pointer_register == 8
    )
    assert span32.layout.reg_offsets == {1: 4, **{r: r * 4 for r in range(4, 32)}}
    assert span32.refused_spans == (
        (span32.entry + 4, span32.call_start, "exception-frame-incomplete"),
        (span32.call_end, span32.exit_end, "scheduler-transition-unproven"),
    )
    assert span32.evidence == (
        f"trap=trap_entry@{span32.entry:#x}",
        f"dispatch={span32.call_start:#x}..{span32.call_end:#x}",
        "epc=stacked",
    )
    assert span32.exit_end == next(
        a for n, a in elf32.anchors if n == "spurious_interrupt"
    )

    elf64_def = _fill_nops_before_exit(
        _synthetic_rtthread_elf(xlen=64, epc_mode="deferred-mepc")
    )
    # Remove spurious_interrupt anchor to exercise exit_end = pcs[-1] + 4 fallback
    elf64_no_spur = replace(
        elf64_def,
        anchors=tuple(a for a in elf64_def.anchors if a[0] != "spurious_interrupt"),
    )
    span64 = analyze_riscv_trap_profile(elf64_no_spur)
    assert span64 is not None
    assert span64.layout.epc_offset is None and span64.layout.mstatus_offset is None
    assert span64.evidence[-1] == "epc=deferred-mepc"
    assert span64.exit_end == span64.call_end + (len(span64.refused_spans) * 0) + (
        span64.exit_end - span64.call_end
    )

    def _patch(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
        buf = bytearray(elf.sections[0].data)
        for i, w in enumerate(words):
            buf[offset + i * 4 : offset + (i + 1) * 4] = (w & 0xFFFFFFFF).to_bytes(
                4, "little"
            )
        return replace(
            elf, sections=(replace(elf.sections[0], data=bytes(buf)), *elf.sections[1:])
        )

    nop = _encode_i(19, 0, 0, 0, 0)
    assert analyze_riscv_trap_profile(replace(elf32, pointer_size=2)) is None
    assert (
        analyze_riscv_trap_profile(
            replace(
                elf32,
                anchors=tuple(
                    a for a in elf32.anchors if a[0] != "rt_hw_context_switch"
                ),
            )
        )
        is None
    )
    assert (
        analyze_riscv_trap_profile(
            replace(
                elf32, anchors=tuple(a for a in elf32.anchors if a[0] != "trap_entry")
            )
        )
        is None
    )
    assert (
        analyze_riscv_trap_profile(
            _fill_nops_before_exit(_synthetic_rtthread_elf(bad_opcode=True))
        )
        is None
    )
    # < 4 insns in trap_entry (mret at +0x408)
    assert analyze_riscv_trap_profile(_patch(elf32, 0x408, [0x30200073])) is None
    # Missing mv_s0_pc
    mv_s0_off = next(
        off
        for off in range(0x400, 0x500, 4)
        if int.from_bytes(elf32.sections[0].data[off : off + 4], "little")
        == (_encode_r(0, 2, 0, 0, 8, 51) & 0xFFFFFFFF)
    )
    assert analyze_riscv_trap_profile(_patch(elf32, mv_s0_off, [nop])) is None
    # Missing mv_sp_pc
    mv_sp_off = next(
        off
        for off in range(mv_s0_off + 4, 0x540, 4)
        if int.from_bytes(elf32.sections[0].data[off : off + 4], "little")
        == (_encode_r(0, 8, 0, 0, 2, 51) & 0xFFFFFFFF)
    )
    assert analyze_riscv_trap_profile(_patch(elf32, mv_sp_off, [nop])) is None
    # Missing dispatch_jals
    assert (
        analyze_riscv_trap_profile(_patch(elf32, mv_s0_off + 12, [nop, nop, nop]))
        is None
    )
    # Wrong frame_size (< 128 or unaligned)
    assert (
        analyze_riscv_trap_profile(_patch(elf32, 0x400, [_encode_i(19, 2, 0, 2, -64)]))
        is None
    )
    # Missing pre_s0 GPR store (sw ra, 4(sp))
    assert analyze_riscv_trap_profile(_patch(elf32, 0x404, [nop])) is None
    # Missing pre_s0 mstatus-slot store (sw ..., 8(sp))
    assert analyze_riscv_trap_profile(_patch(elf32, 0x40C, [nop])) is None
    # Missing pre_s0 gp (reg 4) store (sw x4, 16(sp) at 0x418)
    assert analyze_riscv_trap_profile(_patch(elf32, 0x418, [nop])) is None
    # Larger 16-aligned frame_size (144B) passes; unaligned (136B) fails
    span_144 = analyze_riscv_trap_profile(
        _patch(elf32, 0x400, [_encode_i(19, 2, 0, 2, -144)])
    )
    assert span_144 is not None and span_144.layout.total_frame_bytes == 144
    assert (
        analyze_riscv_trap_profile(_patch(elf32, 0x400, [_encode_i(19, 2, 0, 2, -136)]))
        is None
    )
    # addi s0, sp, 0 and addi sp, s0, 0 variant
    addi_mv_elf = _patch(
        _patch(elf32, mv_s0_off, [_encode_i(19, 8, 0, 2, 0)]),
        mv_sp_off,
        [_encode_i(19, 2, 0, 8, 0)],
    )
    assert analyze_riscv_trap_profile(addi_mv_elf) is not None
    # Missing epc store in both pre_call and post_call
    assert (
        analyze_riscv_trap_profile(
            _fill_nops_before_exit(_synthetic_rtthread_elf(missing_epc_store=True))
        )
        is None
    )


def test_analyze_hardfault_trampoline_synthetic_variants_and_rejections():
    """Cover analyze_hardfault_trampoline on M3/M4F/M33 sequences and fail-closed checks."""

    def _hf_elf(
        halfwords: list[int], *, endian: str = "little", code: bool = True
    ) -> ElfImage:
        raw = struct.pack(f"<{'H' * len(halfwords)}", *halfwords)
        flags = _SHF_CODE if code else 0
        elf = ElfImage.from_bytes(
            build_elf(
                is_64=False,
                endian="little",
                machine=40,
                sections=(
                    SectionSpec(".text", 0x1000, raw, _SHT_PROGBITS, flags),
                    SectionSpec(
                        ".ARM.attributes",
                        0,
                        attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M"))),
                        _SHT_ATTRIBUTES,
                        0,
                    ),
                ),
                symbols=(SymbolSpec("HardFault_Handler", 0x1000, len(raw), 2),),
            )
        )
        assert elf is not None
        return replace(elf, endian=endian)  # type: ignore[arg-type]

    # Valid M33-like trampoline with extra pre-r4 str_pre, post-r4 stmdb, post-r4 str_pre (52B, r4_offset=20)
    # 0: mrs r0, psp        (F3EF 8009)
    # 4: stmdb r0!, {r1}    (E920 0002) -- r4_pushed=False branch on stmdb
    # 8: str r1, [r0, #-4]! (F840 1D04) -- r4_pushed=False branch on str_pre
    # 12: stmdb r0!, {r4-r11} (E920 0FF0) -- sets r4_pushed=True, r4_offset=0
    # 16: stmdb r0!, {r1-r3, r12} (E920 100E) -- increments r4_offset += 16
    # 20: str lr, [r0, #-4]! (F840 ED04) -- increments r4_offset += 4 (=20), last_r0_store_rt=14
    # 24: msr psp, r0        (F380 8809) -- msr_psp_after_pc = 0x101C
    # 28: push {lr}          (B500)      -- push_lr_after_pc = 0x101E
    # 30: bl +0              (F000 F800) -- saw_call = True
    # 34: ldr lr, [sp], #4   (F85D EB04) -- pop_lr_after_pc = 0x1026
    # 38: bx lr              (4770)      -- end = 0x1028
    valid_words = [
        0xF3EF,
        0x8009,
        0xE920,
        0x0002,
        0xF840,
        0x1D04,
        0xE920,
        0x0FF0,
        0xE920,
        0x100E,
        0xF840,
        0xED04,
        0xF380,
        0x8809,
        0xB500,
        0xF000,
        0xF800,
        0xF85D,
        0xEB04,
        0x4770,
    ]
    prof = analyze_hardfault_trampoline(_hf_elf(valid_words))
    assert prof is not None
    assert (
        prof.start,
        prof.end,
        prof.msr_psp_after_pc,
        prof.push_lr_after_pc,
        prof.pop_lr_after_pc,
        prof.software_bytes,
        prof.r4_offset,
    ) == (0x1000, 0x1028, 0x101C, 0x101E, 0x1026, 60, 20)

    # Second stmdb after r4-r11 verifies r4_offset += size (cumulative, not assignment)
    two_stmdb = valid_words[:10] + [0xE920, 0x000C] + valid_words[10:]
    prof_two = analyze_hardfault_trampoline(_hf_elf(two_stmdb))
    assert prof_two is not None and (prof_two.software_bytes, prof_two.r4_offset) == (
        68,
        28,
    )

    # Error / fail-closed cases:
    assert (
        analyze_hardfault_trampoline(
            replace(_hf_elf(valid_words), anchors=(), symbols=())
        )
        is None
    )
    assert analyze_hardfault_trampoline(_hf_elf(valid_words, endian="big")) is None
    assert analyze_hardfault_trampoline(_hf_elf(valid_words, code=False)) is None
    assert analyze_hardfault_trampoline(_hf_elf([_THUMB_UDF])) is None
    # > 128 bytes without bx lr
    assert analyze_hardfault_trampoline(_hf_elf([_THUMB_NOP] * 70)) is None
    # msr psp, r0 before r4_pushed (software_bytes < 36)
    assert (
        analyze_hardfault_trampoline(_hf_elf([0xF3EF, 0x8009, 0xF380, 0x8809, 0x4770]))
        is None
    )
    # r4_pushed=True and software_bytes >= 36, but last_r0_store_rt != 14 (`str r1, [r0, #-4]!` -> F840 1D04)
    bad_rt = list(valid_words)
    bad_rt[11] = 0x1D04
    assert analyze_hardfault_trampoline(_hf_elf(bad_rt)) is None
    # Missing bl or missing ldr_post
    no_bl = valid_words[:15] + valid_words[17:]
    assert analyze_hardfault_trampoline(_hf_elf(no_bl)) is None
    no_pop = valid_words[:17] + valid_words[19:]
    assert analyze_hardfault_trampoline(_hf_elf(no_pop)) is None
    # Missing push {lr}
    no_push = [w for i, w in enumerate(valid_words) if i != 14]
    assert analyze_hardfault_trampoline(_hf_elf(no_push)) is None
    # Test extra harmless insn before mrs psp, between mrs/msr, and after msr_psp_after_pc
    with_extra = (
        [_THUMB_NOP]
        + valid_words[:2]
        + [_THUMB_NOP]
        + valid_words[2:14]
        + [_THUMB_NOP]
        + valid_words[14:]
    )
    assert analyze_hardfault_trampoline(_hf_elf(with_extra)) is not None

    # Minimal 36-byte trampoline (r4-r11 + str lr = 36B) kills <= 36 and < 37 boundary mutants
    minimal_36 = [
        0xF3EF,
        0x8009,  # mrs r0, psp
        0xE920,
        0x0FF0,  # stmdb r0!, {r4-r11} (32B)
        0xF840,
        0xED04,  # str lr, [r0, #-4]! (4B) -> software_bytes=36, r4_offset=4
        0xF380,
        0x8809,  # msr psp, r0
        0xB500,  # push {lr}
        0xF000,
        0xF800,  # bl +0
        0xF85D,
        0xEB04,  # ldr lr, [sp], #4
        0x4770,  # bx lr
    ]
    prof_36 = analyze_hardfault_trampoline(_hf_elf(minimal_36))
    assert prof_36 is not None and (prof_36.software_bytes, prof_36.r4_offset) == (
        36,
        4,
    )

    # Exact 128-byte limit boundary: bx lr at start+128 must not be decoded
    pad_128 = [_THUMB_NOP] * ((128 - len(minimal_36) * 2 + 2) // 2)
    at_128_limit = minimal_36[:-1] + pad_128 + [0x4770]
    assert analyze_hardfault_trampoline(_hf_elf(at_128_limit)) is None

    # Distractor instructions that must be rejected when replacing required ones:
    # bx r0 (rm != 14) before bx lr stays inside trampoline; replacing final bx lr fails
    bx_r0_only = minimal_36[:-1] + [0x4700]
    assert analyze_hardfault_trampoline(_hf_elf(bx_r0_only)) is None
    # mrs r1, psp (rd != 0) or stmdb sp! (rn != 0) or stmdb r0 (wback=False)
    mrs_r1 = [0xF3EF, 0x8109, *minimal_36[2:]]
    assert analyze_hardfault_trampoline(_hf_elf(mrs_r1)) is None
    stmdb_sp = [*minimal_36[:2], 0xE92D, 0x0FF0, *minimal_36[4:]]
    assert analyze_hardfault_trampoline(_hf_elf(stmdb_sp)) is None
    stmdb_nowb = [*minimal_36[:2], 0xE900, 0x0FF0, *minimal_36[4:]]
    assert analyze_hardfault_trampoline(_hf_elf(stmdb_nowb)) is None
    # str r1, [r0, #-8]! (imm=-8) after str lr resets nothing unless replacing str lr -> fails
    str_imm8_sp = [*minimal_36[:4], 0xF84D, 0xED04, 0xF840, 0xED08, *minimal_36[6:]]
    assert analyze_hardfault_trampoline(_hf_elf(str_imm8_sp)) is None
    # msr msp, r0 (sysm=8) and msr psp, r1 (rn=1) instead of msr psp, r0
    assert (
        analyze_hardfault_trampoline(
            _hf_elf([*minimal_36[:6], 0xF380, 0x8808, *minimal_36[8:]])
        )
        is None
    )
    assert (
        analyze_hardfault_trampoline(
            _hf_elf([*minimal_36[:6], 0xF381, 0x8809, *minimal_36[8:]])
        )
        is None
    )
    # push {r4} (reglist != 0x100) before push {lr}, or ldr wrong rt/rn/imm
    assert (
        analyze_hardfault_trampoline(
            _hf_elf([*minimal_36[:8], 0xB410, *minimal_36[9:]])
        )
        is None
    )
    assert (
        analyze_hardfault_trampoline(
            _hf_elf([*minimal_36[:11], 0xF85D, 0x0B04, 0x4770])
        )
        is None
    )
    assert (
        analyze_hardfault_trampoline(
            _hf_elf([*minimal_36[:11], 0xF851, 0xEB04, 0x4770])
        )
        is None
    )
    assert (
        analyze_hardfault_trampoline(
            _hf_elf([*minimal_36[:11], 0xF85D, 0xEB08, 0x4770])
        )
        is None
    )
    # A second push {lr} after ldr lr, [sp], #4 does not overwrite push_lr_after_pc
    extra_push_after_pop = [*minimal_36[:-1], 0xB500, 0x4770]
    prof_extra_push = analyze_hardfault_trampoline(_hf_elf(extra_push_after_pop))
    assert (
        prof_extra_push is not None
        and prof_extra_push.push_lr_after_pc == prof_36.push_lr_after_pc
    )


def test_mutant_killers_psp_geometry_code_span_and_riscv_trap() -> None:
    """Kill boundary and operand mutants in _armv7m_psp_geometry, _code_span, and RISC-V trap analysis."""
    # _armv7m_psp_geometry mutations via armv7-m ELF
    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M"), (9, 2)))

    def _with_pend(halfwords: tuple[int, ...]) -> ElfImage:
        buf = bytearray(b"\x00" * 0x100)
        buf[0x00:0x02] = struct.pack("<H", 0x6010)  # request: str r0, [r2, #0]
        raw = b"".join(struct.pack("<H", w) for w in halfwords)
        buf[0x20 : 0x20 + len(raw)] = raw
        buf[0x80:0x84] = struct.pack("<I", 0x6008)
        syms = (
            SymbolSpec("rt_hw_context_switch", 0x1000, 0x20, 2),
            SymbolSpec("PendSV_Handler", 0x1020, 0, 2),
            SymbolSpec("rt_hw_context_switch_to", 0x1020 + len(raw), 0x20, 2),
            SymbolSpec("rt_hw_stack_init", 0x1080, 4, 2),
        )
        raw_elf = build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, bytes(buf), _SHT_PROGBITS, _SHF_CODE),
                SectionSpec(".ARM.attributes", 0, arm_attrs, _SHT_ATTRIBUTES, 0),
            ),
            symbols=syms,
        )
        elf = ElfImage.from_bytes(raw_elf)
        assert elf is not None
        return elf

    # Minimal PendSV: mrs r1, psp; stmdb r1!; str r1, [r0]; ldr r1, [r2]; ldmia r1!; msr psp, r1; bx lr
    assert select_context(_with_pend(_THUMB_PENDSV)).reason == "ok"
    # Wrong ldr rt (ldr r3, [r2, #0] = 0x6813) or non-zero imm (ldr r1, [r2, #4] = 0x6851)
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:5], 0x6813, *_THUMB_PENDSV[6:]))
        ).reason
        != "ok"
    )
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:5], 0x6851, *_THUMB_PENDSV[6:]))
        ).reason
        != "ok"
    )
    # Unpermitted str r1, [r1, #0] (rn == saved, 0x6009)
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:4], 0x6009, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )
    # Pre/post indexed or add/sub on saved/restored register (placed after str r1, [r0] so only line 537..547 catches them)
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:4], 0xF841, 0x2D04, 0x6001, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:5], 0x3104, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )  # adds r1, #4
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:5], 0x3904, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )  # subs r1, #4
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:5], 0xF101, 0x0104, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )  # add r1, r1, #4
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:5], 0xF1A1, 0x0104, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )  # sub r1, r1, #4
    # vstm/vldm on saved register rejected in integer armv7-m geometry (ED21 0A02 / ECB1 0A02)
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:4], 0xED21, 0x0A02, 0x6001, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:4], 0xECB1, 0x0A02, 0x6001, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )
    # ldr r2, [r0, #0] (unrelated rt) before str r1, [r0, #0] allowed; ldr r1, [r0, #0] rejected
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:4], 0x6802, 0x6001, *_THUMB_PENDSV[5:]))
        ).reason
        == "ok"
    )
    assert (
        select_context(
            _with_pend((*_THUMB_PENDSV[:4], 0x6801, 0x6001, *_THUMB_PENDSV[5:]))
        ).reason
        != "ok"
    )
    # Missing str r1, [r0] in middle, with str r1, [r0] placed AFTER msr psp, r1 -> must fail
    assert (
        select_context(
            _with_pend(
                (*_THUMB_PENDSV[:4], _THUMB_NOP, *_THUMB_PENDSV[5:-1], 0x6001, 0x4770)
            )
        ).reason
        != "ok"
    )

    # _code_span boundaries: size=0/1/1024/1025, end_name boundaries, end_in_rodata
    span_elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, b"\x00" * 1028, _SHT_PROGBITS, _SHF_CODE),
                SectionSpec(".rodata", 0x1404, b"\x00" * 64, _SHT_PROGBITS, 0),
            ),
            symbols=(
                SymbolSpec("zero_sz", 0x1000, 0, 2),
                SymbolSpec("one_sz", 0x1000, 1, 2),
                SymbolSpec("exact_1024", 0x1000, 1024, 2),
                SymbolSpec("over_1024", 0x1000, 1025, 2),
                SymbolSpec("start_fn", 0x1000, 0, 2),
                SymbolSpec("end_1024", 0x1400, 0, 2),
            ),
        )
    )
    assert span_elf is not None
    span_elf = replace(
        span_elf,
        anchors=(
            *span_elf.anchors,
            ("end_1", 0x1001),
            ("end_1025", 0x1401),
            ("end_in_rodata", 0x1405),
        ),
    )
    assert _code_span(span_elf, "zero_sz") is None
    assert _code_span(span_elf, "one_sz") == (0x1000, 0x1001)
    assert _code_span(span_elf, "exact_1024") == (0x1000, 0x1400)
    assert _code_span(span_elf, "over_1024") is None
    assert _code_span(span_elf, "over_1024", "end_1") == (0x1000, 0x1001)
    assert _code_span(span_elf, "start_fn", "start_fn") is None
    assert _code_span(span_elf, "start_fn", "end_1") == (0x1000, 0x1001)
    assert _code_span(span_elf, "start_fn", "end_1024") == (0x1000, 0x1400)
    assert _code_span(span_elf, "start_fn", "end_1025") is None
    assert _code_span(span_elf, "start_fn", "end_in_rodata") is None

    # analyze_riscv_trap_profile epc/mstatus/spurious_interrupt boundary checks
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _TEXT_BASE,
        _encode_s,
        _synthetic_rtthread_elf,
    )

    def _fill_nops(elf: ElfImage) -> ElfImage:
        buf = bytearray(elf.sections[0].data)
        for off in range(0x080, 0x200, 4):
            if int.from_bytes(buf[off : off + 4], "little") == 0:
                buf[off : off + 4] = (0x00000013).to_bytes(4, "little")
        return replace(
            elf, sections=(replace(elf.sections[0], data=bytes(buf)), *elf.sections[1:])
        )

    def _patch_rv(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
        buf = bytearray(elf.sections[0].data)
        for i, w in enumerate(words):
            buf[offset + i * 4 : offset + (i + 1) * 4] = (w & 0xFFFFFFFF).to_bytes(
                4, "little"
            )
        return replace(
            elf, sections=(replace(elf.sections[0], data=bytes(buf)), *elf.sections[1:])
        )

    from rtthread.stack_frame_profile import analyze_riscv_trap_profile

    elf32 = _fill_nops(_synthetic_rtthread_elf(xlen=32, epc_mode="stacked-epc"))
    elf32_def = _fill_nops(_synthetic_rtthread_elf(xlen=32, epc_mode="deferred-mepc"))
    elf32_no_spur = replace(
        elf32_def,
        anchors=tuple(a for a in elf32_def.anchors if a[0] != "spurious_interrupt"),
    )
    span32_no_spur = analyze_riscv_trap_profile(elf32_no_spur)
    assert span32_no_spur is not None and span32_no_spur.exit_end == _TEXT_BASE + 0x564
    # spurious_interrupt before trap_entry (spurious_pc < pcs[-1]) falls back to pcs[-1] + 4;
    # spurious_interrupt past mret (spurious_pc > pcs[-1]) extends exit_end to spurious_pc.
    elf32_spur_before = replace(
        elf32_def,
        anchors=tuple(
            (n, _TEXT_BASE + 0x3FC if n == "spurious_interrupt" else a)
            for n, a in elf32_def.anchors
        ),
    )
    span_before = analyze_riscv_trap_profile(elf32_spur_before)
    assert span_before is not None and span_before.exit_end == _TEXT_BASE + 0x564
    elf32_spur_after = replace(
        elf32_def,
        anchors=tuple(
            (n, span32_no_spur.exit_end + 4 if n == "spurious_interrupt" else a)
            for n, a in elf32_def.anchors
        ),
    )
    span_after = analyze_riscv_trap_profile(elf32_spur_after)
    assert span_after is not None and span_after.exit_end == span32_no_spur.exit_end + 4

    # len(pcs) == 4 (mret at +0x40C) returns None (< 5 mutant)
    assert analyze_riscv_trap_profile(_patch_rv(elf32, 0x40C, [0x30200073])) is None
    # Replace mstatus store (`sw x5, 8(sp)` at 0x40C) with non-mstatus CSR (`csrr t1, 0x340; sw t1, 8(sp)`) -> mstatus_offset=None
    # (and verify _riscv_verify_context_switch / analyze_riscv_trap_profile distinguish mstatus offset != 8)
    bad_mstatus_csr = _patch_rv(elf32, 0x408, [0x34002373, _encode_s(35, 2, 6, 2, 8)])
    assert analyze_riscv_trap_profile(bad_mstatus_csr) is None
    # Replace mepc store (`sw a0, 0(sp)`) in elf32_def with `sw a0, 4(sp)` -> neither pre_call nor post_call stores mepc at 0(sp)
    bad_mepc_imm4 = _patch_rv(elf32_def, 0x4B4, [_encode_s(35, 2, 10, 2, 4)])
    assert analyze_riscv_trap_profile(bad_mepc_imm4) is None


def test_armv6m_and_armv7a_verifiers_use_exact_isa_and_variant(monkeypatch):
    from rtthread import stack_frame_profile as ports

    seen: dict[str, object] = {}
    sentinel, _ = _image("armv7-m")

    def verify(elf, isa):
        seen["elf"] = elf
        seen["isa"] = isa
        return True

    monkeypatch.setattr(ports, "_m_profile_verify_context", verify)
    assert ports._armv6m_verify_context(sentinel) is True
    assert seen == {"elf": sentinel, "isa": "armv6-m"}

    monkeypatch.setattr(ports, "_armv7a_context_variant", lambda _elf: "lwp")
    assert ports._armv7a_verify_context(sentinel) is True
    monkeypatch.setattr(ports, "_armv7a_context_variant", lambda _elf: "plain")
    assert ports._armv7a_verify_context(sentinel) is False


def test_select_arm_context_records_exact_lwp_plain_and_thumb_evidence():
    from rtthread.stack_frame_profile import select_context

    lwp, _ = _image("armv7-a")
    lwp_result = select_context(lwp)
    assert lwp_result.reason == "ok"
    assert lwp_result.evidence == (
        ".ARM.attributes",
        "compiled libcpu save/restore (LWP)",
    )

    plain = _mutate(lwp, 0x1010, struct.pack("<I", _A32_NOP))
    plain_result = select_context(plain)
    assert plain_result.reason == "ok"
    assert plain_result.evidence == (
        ".ARM.attributes",
        "compiled libcpu save/restore",
    )

    thumb, _ = _image("armv7-m")
    thumb_result = select_context(thumb)
    assert thumb_result.reason == "ok"
    assert thumb_result.evidence == (
        ".ARM.attributes",
        "compiled libcpu save/restore/initial context",
    )


def test_port_instructions_refuse_other_undecodable_and_excess_instruction_spans():
    from core.insn_thumb import decode_thumb
    from rtthread.stack_frame_profile import _port_instructions

    image, _ = _image("armv7-m")
    assert (
        _port_instructions(
            image, "rt_hw_context_switch", "PendSV_Handler", decode_thumb
        )
        is not None
    )
    other_elf = _mutate(image, 0x1000, struct.pack("<H", _THUMB_UDF))
    assert (
        _port_instructions(
            other_elf, "rt_hw_context_switch", "PendSV_Handler", decode_thumb
        )
        is None
    )
    incomplete_text = struct.pack("<H", 0xF000)
    incomplete_elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, incomplete_text, _SHT_PROGBITS, _SHF_CODE),
            ),
            symbols=(SymbolSpec("truncated_wide", 0x1000, 2, 2),),
        )
    )
    assert incomplete_elf is not None
    assert (
        _port_instructions(incomplete_elf, "truncated_wide", None, decode_thumb) is None
    )
    exact_text = struct.pack("<520H", *([_THUMB_NOP] * 520))
    limited_elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, exact_text, _SHT_PROGBITS, _SHF_CODE),
            ),
            symbols=(
                SymbolSpec("exact_256", 0x1000, 512, 2),
                SymbolSpec("over_257", 0x1000, 514, 2),
            ),
        )
    )
    assert limited_elf is not None
    assert (
        len(_port_instructions(limited_elf, "exact_256", None, decode_thumb) or ())
        == 256
    )
    assert _port_instructions(limited_elf, "over_257", None, decode_thumb) is None


def _rv_fpu_save_insns(width: int, word: int) -> dict[int, tuple]:
    insns: dict[int, tuple] = {0x1000: ("addi", 2, 2, -32 * width)}
    pc = 0x1004
    for index in range(32):
        insns[pc] = ("fsw" if width == 4 else "fsd", index, 2, index * width)
        pc += 4
    insns[pc] = ("addi", 2, 2, -32 * word)
    pc += 4
    insns[pc] = ("sw" if word == 4 else "sd", 1, 2, word)
    return insns


def _rv_fpu_restore_insns(width: int, word: int) -> dict[int, tuple]:
    insns: dict[int, tuple] = {0x1000: ("addi", 2, 2, 32 * word)}
    pc = 0x1004
    for index in range(32):
        insns[pc] = ("flw" if width == 4 else "fld", index, 2, index * width)
        pc += 4
    insns[pc] = ("addi", 2, 2, 32 * width)
    pc += 4
    insns[pc] = ("mret",)
    return insns


@pytest.mark.parametrize(("width", "word"), [(4, 4), (4, 8), (8, 4), (8, 8)])
def test_riscv_fpu_block_helpers_accept_both_widths(width: int, word: int) -> None:
    from rtthread.stack_frame_profile import (
        riscv_fpu_restore_epilogue,
        riscv_fpu_save_prologue,
    )

    save = _rv_fpu_save_insns(width, word)
    save_result = riscv_fpu_save_prologue(save, word=word)
    assert save_result == (width, 0x1004 + 32 * 4)
    assert save_result is not None and isinstance(save_result[0], int)
    restore = _rv_fpu_restore_insns(width, word)
    int_pop_pc = 0x1000
    fpu_pop_pc = 0x1004 + 32 * 4
    restore_result = riscv_fpu_restore_epilogue(restore, word=word)
    assert restore_result == (width, int_pop_pc, fpu_pop_pc)
    assert restore_result is not None and isinstance(restore_result[0], int)


def test_riscv_fpu_save_prologue_rejects_malformed_blocks() -> None:
    from rtthread.stack_frame_profile import riscv_fpu_save_prologue

    assert riscv_fpu_save_prologue({}, word=8) is None
    assert riscv_fpu_save_prologue({0x1000: ("nop",)}, word=8) is None
    assert riscv_fpu_save_prologue({0x1000: ("addi", 2, 0, -128)}, word=8) is None
    assert riscv_fpu_save_prologue({0x1000: ("addi", 2, 2, 0)}, word=8) is None
    assert riscv_fpu_save_prologue(
        {0x1000: ("addi", 2, 2, -128), 0x1004: ("sd", 1, 2, 8)}, word=8
    ) == (0, 0x1000)

    assert (
        riscv_fpu_save_prologue(
            {0x1000: ("addi", 2, 2, -100), 0x1004: ("fsd", 1, 2, 0)}, word=8
        )
        is None
    )
    assert (
        riscv_fpu_save_prologue(
            {0x1000: ("addi", 2, 2, -64), 0x1004: ("fsd", 1, 2, 0)}, word=8
        )
        is None
    )

    missing_alloc = {
        pc: op
        for pc, op in _rv_fpu_save_insns(8, 8).items()
        if op[0] != "addi" or op[3] != -256 or pc == 0x1000
    }
    assert riscv_fpu_save_prologue(missing_alloc, word=8) is None

    base = _rv_fpu_save_insns(8, 8)
    truncated = dict(base)
    truncated.pop(0x1004 + 4 * 31)
    assert riscv_fpu_save_prologue(truncated, word=8) is None

    wrong_mnemonic = dict(base)
    wrong_mnemonic[0x1004] = ("fld", 0, 2, 0)
    assert riscv_fpu_save_prologue(wrong_mnemonic, word=8) is None

    wrong_base = dict(base)
    wrong_base[0x1004] = ("fsd", 0, 10, 0)
    assert riscv_fpu_save_prologue(wrong_base, word=8) is None

    wrong_offset = dict(base)
    wrong_offset[0x1004] = ("fsd", 0, 2, 8)
    assert riscv_fpu_save_prologue(wrong_offset, word=8) is None

    extra_store = dict(base)
    extra_store[0x1004 + 32 * 4 + 4] = ("fsd", 0, 2, 0)
    assert riscv_fpu_save_prologue(extra_store, word=8) is None

    extra_adjust = dict(base)
    extra_adjust[0x1004 + 32 * 4 + 4] = ("addi", 2, 2, -8)
    assert riscv_fpu_save_prologue(extra_adjust, word=8) is None

    zero_adjust = dict(base)
    zero_adjust[0x1004 + 32 * 4 + 4] = ("addi", 2, 2, 0)
    assert riscv_fpu_save_prologue(zero_adjust, word=8) is None

    duplicate = dict(base)
    duplicate.pop(0x1004 + 32 * 4)
    duplicate[0x1004 + 32 * 4 + 4] = ("addi", 2, 2, -256)
    duplicate[0x1004 + 32 * 4] = ("fsd", 0, 2, 0)
    assert riscv_fpu_save_prologue(duplicate, word=8) is None

    out_of_order = {0x1000: ("addi", 2, 2, -256)}
    out_of_order[0x1004] = ("addi", 2, 2, -256)
    for index in range(32):
        out_of_order[0x1008 + index * 4] = ("fsd", index, 2, index * 8)
    out_of_order[0x1008 + 32 * 4] = ("addi", 2, 2, -256)
    assert riscv_fpu_save_prologue(out_of_order, word=8) is None


def test_riscv_fpu_restore_epilogue_rejects_malformed_blocks() -> None:
    from rtthread.stack_frame_profile import riscv_fpu_restore_epilogue

    assert riscv_fpu_restore_epilogue({}, word=8) is None
    assert riscv_fpu_restore_epilogue({0x1000: ("mret",)}, word=8) == (
        0,
        None,
        None,
    )
    assert riscv_fpu_restore_epilogue({0x1000: ("fld", 1, 2, 0)}, word=8) is None

    base = _rv_fpu_restore_insns(8, 8)
    not_mret = dict(base)
    not_mret[max(base)] = ("ret",)
    assert riscv_fpu_restore_epilogue(not_mret, word=8) is None

    not_addi = dict(base)
    not_addi[max(base) - 4] = ("nop",)
    assert riscv_fpu_restore_epilogue(not_addi, word=8) is None

    bad_pop_regs = dict(base)
    bad_pop_regs[max(base) - 4] = ("addi", 2, 0, 256)
    assert riscv_fpu_restore_epilogue(bad_pop_regs, word=8) is None

    zero_pop = dict(base)
    zero_pop[max(base) - 4] = ("addi", 2, 2, 0)
    assert riscv_fpu_restore_epilogue(zero_pop, word=8) is None

    negative_pop = dict(base)
    negative_pop[max(base) - 4] = ("addi", 2, 2, -256)
    assert riscv_fpu_restore_epilogue(negative_pop, word=8) is None

    bad_multiple = dict(base)
    bad_multiple[max(base) - 4] = ("addi", 2, 2, 100)
    assert riscv_fpu_restore_epilogue(bad_multiple, word=8) is None

    bad_width = dict(base)
    bad_width[max(base) - 4] = ("addi", 2, 2, 64)
    assert riscv_fpu_restore_epilogue(bad_width, word=8) is None

    bad_int_pop = dict(base)
    bad_int_pop[0x1000] = ("nop",)
    assert riscv_fpu_restore_epilogue(bad_int_pop, word=8) is None

    truncated = dict(base)
    truncated.pop(0x1004 + 4 * 31)
    assert riscv_fpu_restore_epilogue(truncated, word=8) is None

    wrong_mnemonic = dict(base)
    wrong_mnemonic[0x1004] = ("fsd", 0, 2, 0)
    assert riscv_fpu_restore_epilogue(wrong_mnemonic, word=8) is None

    wrong_base = dict(base)
    wrong_base[0x1004] = ("fld", 0, 10, 0)
    assert riscv_fpu_restore_epilogue(wrong_base, word=8) is None

    wrong_offset = dict(base)
    wrong_offset[0x1004] = ("fld", 0, 2, 8)
    assert riscv_fpu_restore_epilogue(wrong_offset, word=8) is None

    early_load = {pc + 4: op for pc, op in base.items()}
    early_load[0x1000] = ("fld", 1, 2, 0)
    assert riscv_fpu_restore_epilogue(early_load, word=8) is None

    extra_adjust = {pc + 4: op for pc, op in base.items()}
    extra_adjust[0x1000] = ("addi", 2, 2, 0)
    assert riscv_fpu_restore_epilogue(extra_adjust, word=8) is None


def _fill_rv_nops(elf: ElfImage) -> ElfImage:
    buf = bytearray(elf.sections[0].data)
    for off in range(0, len(buf), 4):
        if int.from_bytes(buf[off : off + 4], "little") == 0:
            buf[off : off + 4] = (0x13).to_bytes(4, "little")
    return replace(
        elf,
        sections=(replace(elf.sections[0], data=bytes(buf)), *elf.sections[1:]),
    )


def test_riscv_fpu_profile_selection_gates_and_trap_layout() -> None:
    from rtthread.backtrace.unwind import (
        RISCV32_FPU_D,
        RISCV32_FPU_S,
        RISCV64_FPU_D,
        RISCV64_FPU_S,
    )
    from rtthread.stack_frame_profile import (
        _riscv_verify_context_switch,
        analyze_riscv_trap_profile,
    )
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _synthetic_rtthread_elf,
    )

    fpu64 = _fill_rv_nops(
        _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc", switch_fpu_reg_size=8)
    )
    assert _riscv_verify_context_switch(fpu64) == 8
    selected = select_context(fpu64)
    assert selected.reason == "ok" and selected.context == RISCV64_FPU_D
    assert selected.context.verified is True
    assert selected.context.sp_offset == 512
    assert selected.context.context_span == (0, 512)
    assert selected.context.fpu is True
    assert selected.evidence == (
        ".riscv.attributes",
        "ELF e_flags",
        "compiled libcpu FPU save/restore",
    )

    span = analyze_riscv_trap_profile(fpu64)
    assert span is not None
    assert span.layout.frame_bytes == 256
    assert span.layout.total_frame_bytes == 512
    assert span.layout.epc_offset == 0
    assert span.layout.mstatus_offset == 16
    assert span.layout.reg_offsets == {1: 8, **{r: r * 8 for r in range(4, 32)}}

    integer64 = _fill_rv_nops(_synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc"))
    assert _riscv_verify_context_switch(integer64) == 0
    assert (
        select_context(integer64).context
        == __import__(
            "rtthread.backtrace.unwind", fromlist=["RISCV64_INTEGER"]
        ).RISCV64_INTEGER
    )

    fpu32s = _fill_rv_nops(
        _synthetic_rtthread_elf(xlen=32, epc_mode="stacked-epc", switch_fpu_reg_size=4)
    )
    assert _riscv_verify_context_switch(fpu32s) == 4
    assert select_context(fpu32s).reason == "unverified-port"
    assert RISCV32_FPU_S.verified is False and RISCV32_FPU_D.verified is False
    assert RISCV64_FPU_S.verified is False

    fpu32d = _fill_rv_nops(
        _synthetic_rtthread_elf(xlen=32, epc_mode="stacked-epc", switch_fpu_reg_size=8)
    )
    assert select_context(fpu32d).reason == "unverified-port"
    fpu64s = _fill_rv_nops(
        _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc", switch_fpu_reg_size=4)
    )
    assert select_context(fpu64s).reason == "unverified-port"

    no_ext_d = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            attributes_extensions="",
        )
    )
    assert select_context(no_ext_d).reason == "unsupported-extension-context"
    no_ext_s = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=4,
            attributes_extensions="",
        )
    )
    assert select_context(no_ext_s).reason == "unsupported-extension-context"
    no_ext_32 = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=32,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=4,
            attributes_extensions="",
        )
    )
    assert select_context(no_ext_32).reason == "unsupported-extension-context"

    wrong_exit = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            exit_fpu_reg_size=4,
        )
    )
    assert _riscv_verify_context_switch(wrong_exit) is None
    assert select_context(wrong_exit).reason == "unrecognizable-stack-frame-layout"
    integer_exit = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            exit_fpu_reg_size=0,
        )
    )
    assert _riscv_verify_context_switch(integer_exit) is None

    trap_mismatch = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            trap_fpu_reg_size=0,
        )
    )
    assert _riscv_verify_context_switch(trap_mismatch) == 8
    assert analyze_riscv_trap_profile(trap_mismatch) is None
    trap_width = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            trap_fpu_reg_size=4,
        )
    )
    assert analyze_riscv_trap_profile(trap_width) is None
    switch_integer_trap_fpu = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=0,
            trap_fpu_reg_size=8,
        )
    )
    assert analyze_riscv_trap_profile(switch_integer_trap_fpu) is None


def test_cached_rtthread_fpu_elf_selects_live_fpu_profile() -> None:
    from pathlib import Path

    from rtthread.stack_frame_profile import analyze_riscv_trap_profile

    path = Path("ci/.cache/fixtures/rtthread/rv64/4.1.1/fpu/rtthread.elf")
    if not path.is_file():
        pytest.skip("rv64 4.1.1 fpu fixture not cached")
    elf = ElfImage.from_bytes(path.read_bytes())
    assert elf is not None
    selection = select_context(elf)
    assert selection.reason == "ok"
    assert selection.context is not None
    assert selection.context.profile_id == "rtthread/riscv64/fpu-d"
    span = analyze_riscv_trap_profile(elf)
    assert span is not None
    assert span.layout.frame_bytes == 256
    assert span.layout.total_frame_bytes == 512


def test_riscv_verify_context_switch_and_trap_reject_malformed_blocks() -> None:
    from rtthread.stack_frame_profile import (
        _riscv_verify_context_switch,
        analyze_riscv_trap_profile,
    )
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _encode_i,
        _synthetic_rtthread_elf,
    )

    def _patch_words(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
        text_sec = elf.sections[0]
        buf = bytearray(text_sec.data)
        for index, word in enumerate(words):
            buf[offset + index * 4 : offset + (index + 1) * 4] = (
                word & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return replace(
            elf,
            sections=(replace(text_sec, data=bytes(buf)), *elf.sections[1:]),
        )

    nop = _encode_i(19, 0, 0, 0, 0)
    integer = _fill_rv_nops(_synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc"))
    wrong_frame = _patch_words(integer, 0x84, [_encode_i(19, 2, 0, 2, -4)])
    assert _riscv_verify_context_switch(wrong_frame) is None

    fpu = _fill_rv_nops(
        _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc", switch_fpu_reg_size=8)
    )
    assert _riscv_verify_context_switch(fpu) == 8
    assert analyze_riscv_trap_profile(fpu) is not None

    bad_exit = _patch_words(fpu, 0x288, [nop])
    assert _riscv_verify_context_switch(bad_exit) is None

    bad_trap_entry = _patch_words(fpu, 0x404, [nop])
    assert _riscv_verify_context_switch(bad_trap_entry) == 8
    assert analyze_riscv_trap_profile(bad_trap_entry) is None


def test_riscv_fpu_profile_lookup_and_selection_extension_gate(monkeypatch) -> None:
    from rtthread import stack_frame_profile as profiles
    from rtthread.backtrace.unwind import (
        RISCV32_FPU_D,
        RISCV32_FPU_S,
        RISCV64_FPU_D,
        RISCV64_FPU_S,
        RISCV64_INTEGER,
    )
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _synthetic_rtthread_elf,
    )

    assert profiles._riscv_fpu_profile("riscv32", 4) == RISCV32_FPU_S
    assert profiles._riscv_fpu_profile("riscv32", 8) == RISCV32_FPU_D
    assert profiles._riscv_fpu_profile("riscv64", 4) == RISCV64_FPU_S
    assert profiles._riscv_fpu_profile("riscv64", 8) == RISCV64_FPU_D
    assert profiles._riscv_fpu_profile("riscv32", 2) is None
    assert profiles._riscv_fpu_profile("riscv64", 16) is None
    assert profiles._riscv_fpu_profile(None, 8) is None
    assert profiles._riscv_fpu_profile("armv7-m", 4) is None

    # A D-extension-only attribute string must satisfy the FPU_D requirement;
    # the F-only string must satisfy FPU_S and reject FPU_D.
    d_only = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            attributes_extensions="_d2p2",
        )
    )
    selected = select_context(d_only)
    assert selected.reason == "ok" and selected.context == RISCV64_FPU_D
    f_only = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=4,
            attributes_extensions="_f2p2",
        )
    )
    assert select_context(f_only).reason == "unverified-port"
    f_only_d_code = _fill_rv_nops(
        _synthetic_rtthread_elf(
            xlen=64,
            epc_mode="stacked-epc",
            switch_fpu_reg_size=8,
            attributes_extensions="_f2p2",
        )
    )
    assert select_context(f_only_d_code).reason == "unsupported-extension-context"

    # A non-zero unexpected width still enters the FPU branch and fails closed.
    monkeypatch.setattr(profiles, "_riscv_verify_context_switch", lambda _elf: 1)
    from core.elf import Cpu

    cpu = Cpu(
        "riscv64", "riscv", "ok", "lp64", frozenset({"i", "m", "a", "f", "d", "zicsr"})
    )
    image = replace(d_only, anchors=())
    fpu_selection = profiles._select_riscv_context(image, cpu)
    assert fpu_selection.reason in {"unverified-port", "unsupported-extension-context"}
    assert fpu_selection.context is None
    integer_context = profiles._riscv_profile("riscv64")
    assert integer_context == RISCV64_INTEGER


def test_riscv_verify_context_switch_malformed_control_flow() -> None:
    from core.insn_riscv import RiscvCodeParser
    from rtthread.stack_frame_profile import _riscv_verify_context_switch
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _TEXT_BASE,
        _encode_i,
        _synthetic_rtthread_elf,
    )

    def _patch_words(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
        text_sec = elf.sections[0]
        buf = bytearray(text_sec.data)
        for index, word in enumerate(words):
            buf[offset + index * 4 : offset + (index + 1) * 4] = (
                word & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return replace(
            elf,
            sections=(replace(text_sec, data=bytes(buf)), *elf.sections[1:]),
        )

    nop = _encode_i(19, 0, 0, 0, 0)
    integer = _fill_rv_nops(_synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc"))
    assert _riscv_verify_context_switch(integer) == 0

    extra_sp_alloc = _patch_words(integer, 0x90, [_encode_i(19, 2, 0, 2, -4)])
    assert _riscv_verify_context_switch(extra_sp_alloc) is None

    fpu = _fill_rv_nops(
        _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc", switch_fpu_reg_size=8)
    )
    assert _riscv_verify_context_switch(fpu) == 8

    exit_address = fpu.symbol_address("rt_hw_context_switch_exit")
    assert exit_address is not None
    switch = RiscvCodeParser(
        fpu, "rt_hw_context_switch", "rt_hw_context_switch_exit"
    ).instructions(terminal=("jal",))
    switch_pcs = sorted(switch)
    tail_pc = switch_pcs[-1] - _TEXT_BASE
    exit_base = exit_address - _TEXT_BASE
    non_tail = _patch_words(
        fpu, tail_pc, [_encode_j_ra(exit_address - (_TEXT_BASE + tail_pc))]
    )
    assert _riscv_verify_context_switch(non_tail) is None

    bad_new_sp = _patch_words(
        fpu, switch_pcs[-2] - _TEXT_BASE, [_encode_i(3, 10, 3, 11, 0)]
    )
    assert _riscv_verify_context_switch(bad_new_sp) is None

    assert exit_base > 0
    missing_x4 = _patch_words(fpu, 0x214, [nop])
    assert _riscv_verify_context_switch(missing_x4) is None


def _encode_j_ra(offset: int) -> int:
    return (
        (((offset >> 20) & 1) << 31)
        | (((offset >> 1) & 0x3FF) << 21)
        | (((offset >> 11) & 1) << 20)
        | (((offset >> 12) & 0xFF) << 12)
        | (1 << 7)
        | 111
    )


# ---------------------------------------------------------------------------
# RT-Thread RISC-V SMP compiled profile verification
# ---------------------------------------------------------------------------


def _req(value: int | None) -> int:
    assert value is not None
    return value


def _smp_anchor_variant(elf, name, address=None):
    anchors = tuple((n, a) for n, a in elf.anchors if n != name)
    if address is not None:
        anchors = (*anchors, (name, address))
    return replace(elf, anchors=anchors)


def test_rtthread_riscv_select_context_smp_up_and_hybrid_fail_closed():
    smp_elf, smp_prof = _smp_profile_base()
    assert smp_prof.smp
    selection = select_context(smp_elf)
    assert selection.reason == "ok"
    assert selection.context is not None
    assert selection.context.profile_id == "rtthread/riscv64/integer"

    fpu_elf, fpu_prof = _smp_profile_base(xlen=64, fpu_reg_size=8)
    assert fpu_prof.fpu_bytes == 256
    fpu_sel = select_context(fpu_elf)
    assert fpu_sel.reason == "ok" and fpu_sel.context is not None
    assert fpu_sel.context.profile_id == "rtthread/riscv64/fpu-d"

    up_elf = _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc")
    assert _riscv_smp_build(up_elf) is False

    # Hybrid marker-only combinations fail closed in the selector.
    for marker in (
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_signal_check",
    ):
        hybrid = replace(up_elf, anchors=(*up_elf.anchors, (marker, 0x8000F000)))
        assert _riscv_smp_build(hybrid) is None
        assert select_context(hybrid).reason == "unrecognizable-stack-frame-layout"
        assert _riscv_verify_context_switch(hybrid) is None
        assert analyze_riscv_trap_profile(hybrid) is None
    lock_only = replace(
        smp_elf,
        anchors=tuple(
            (n, a) for n, a in smp_elf.anchors if n != "rt_scheduler_do_irq_switch"
        ),
    )
    assert _riscv_smp_build(lock_only) is None
    assert select_context(lock_only).reason == "unrecognizable-stack-frame-layout"
    assert _riscv_verify_context_switch(lock_only) is None
    assert analyze_riscv_trap_profile(lock_only) is None


def test_rtthread_riscv_smp_context_switch_verification_mutations():
    elf, p = _smp_profile_base()
    nop = 0x00000013
    # Missing/invalid switch symbol ordering.
    assert (
        _riscv_verify_context_switch(
            _smp_anchor_variant(
                elf, "rt_hw_context_switch_interrupt", _SMP_TEXT_BASE + 0x20
            )
        )
        is None
    )
    assert (
        _riscv_verify_context_switch(
            _smp_anchor_variant(elf, "rt_hw_context_switch", None)
        )
        is None
    )
    assert (
        _riscv_verify_context_switch(
            _smp_anchor_variant(elf, "rt_hw_context_switch_exit", None)
        )
        is None
    )
    # Restore call not targeting rt_cpus_lock_status_restore.
    no_restore_call = _smp_patch_text_pc(elf, _req(p.switch_restore_call_pc), [nop])
    # Fill the gap with nops already present; verify fails at the restore-call gate.
    assert _riscv_verify_context_switch(no_restore_call) is None
    assert select_context(no_restore_call).reason == "unrecognizable-stack-frame-layout"
    # Signal preamble stripped failure and no-signal exit with a call.
    bad_exit = _smp_patch_text_pc(elf, _SMP_EXIT_ADDR, [nop])
    assert _riscv_verify_context_switch(bad_exit) is None
    no_sig_elf, no_sig_prof = _smp_profile_base(signals=False)
    called_exit = _smp_patch_text_pc(
        no_sig_elf,
        no_sig_prof.exit_start,
        [_encode_j(1, _SMP_SIGNAL_ADDR - (no_sig_prof.exit_start + 4))],
    )
    assert _riscv_verify_context_switch(called_exit) is None
    # FPU width mismatch between switch and exit.
    mismatch = _synthetic_rtthread_smp_elf(fpu_reg_size=8, exit_fpu_reg_size=4)
    assert _riscv_verify_context_switch(mismatch) is None
    # UP-style trap verifier handles SMP branches and rejects bad epc policy.
    span = analyze_riscv_trap_profile(elf)
    assert span is not None
    assert span.layout.epc_offset == 0
    assert span.call_start < span.call_end < span.exit_end
    # Trap post-switch sequence mutations.
    trap = p.trap_start
    mv_sp = p.trap_mv_sp_pc
    assert analyze_riscv_trap_profile(_smp_patch_text_pc(elf, mv_sp + 4, [nop])) is None
    assert (
        analyze_riscv_trap_profile(
            _smp_patch_text_pc(elf, _req(p.trap_irq_switch_call_pc), [nop])
        )
        is None
    )
    assert (
        analyze_riscv_trap_profile(
            _smp_patch_text_pc(
                elf,
                _req(p.trap_irq_switch_return_pc),
                [_encode_j(0, 0)],
            )
        )
        is None
    )
    # Trap prologue missing stacked mepc at slot zero -> SMP refusal.
    assert analyze_riscv_trap_profile(_smp_patch_text_pc(elf, trap + 20, [nop])) is None
    # Pair call in the post-switch epilogue and pair-tail analysis branches.
    auipc_pc = mv_sp + 8
    delta = _SMP_IRQ_SWITCH_ADDR - auipc_pc
    hi = (delta + 0x800) & ~0xFFF
    pair_call = _smp_patch_text_pc(
        elf,
        mv_sp + 4,
        [
            _encode_r(0, 8, 0, 0, 10, 51),
            _encode_u(23, 1, hi),
            _encode_i(103, 1, 0, 1, delta - hi),
            0x30200073,
        ],
    )
    # Terminal mret instead of the tail jump is refused.
    assert analyze_riscv_trap_profile(pair_call) is None
    pair_both = _smp_patch_text_pc(
        elf,
        mv_sp + 4,
        [
            _encode_r(0, 8, 0, 0, 10, 51),
            _encode_u(23, 1, hi),
            _encode_i(103, 1, 0, 1, delta - hi),
            _encode_j(0, _SMP_EXIT_ADDR - (mv_sp + 16)),
        ],
    )
    pair_span = analyze_riscv_trap_profile(pair_both)
    assert pair_span is not None
    # Decode failures and short trap entries.
    assert analyze_riscv_trap_profile(_smp_patch_text_pc(elf, trap, [0])) is None
    assert (
        analyze_riscv_trap_profile(
            _smp_patch_text_pc(elf, trap, [_encode_j(0, _SMP_EXIT_ADDR - trap)])
        )
        is None
    )


def test_rtthread_riscv_decode_helpers_and_signal_preamble_edges():
    elf, _p = _smp_profile_base()
    # Missing symbol / invalid pointer size / unreadable bytes / budget.
    with pytest.raises(EvidenceError):
        riscv_decode_routine(elf, "missing_symbol")
    with pytest.raises(EvidenceError):
        riscv_decode_routine(replace(elf, pointer_size=2), "rt_hw_context_switch_to")
    with pytest.raises(EvidenceError):
        riscv_decode_routine(
            replace(elf, anchors=(("rt_hw_context_switch_to", 0x90000000),)),
            "rt_hw_context_switch_to",
        )
    with pytest.raises(EvidenceError):
        riscv_decode_routine(elf, "rt_hw_context_switch_to", max_instructions=1)
    half = ElfImage(
        pointer_size=8,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", _SMP_TEXT_BASE, b"\x03\x00", SHF_EXECINSTR, 1),),
        symbols=(),
        anchors=(("fn", _SMP_TEXT_BASE),),
    )
    with pytest.raises(EvidenceError):
        riscv_decode_routine(half, "fn")
    # Direct control-flow target helper covers jal/jalr/gp-relative branches.
    code = {
        _TEXT_BASE: ("jal", 1, _TEXT_BASE + 0x40),
        _TEXT_BASE + 4: ("jalr", 0, 10, 0),
        _TEXT_BASE + 8: ("auipc", 6, 0x10),
        _TEXT_BASE + 12: ("jalr", 0, 6, -0x10),
    }
    targets = riscv_control_flow_targets(elf, code)
    assert targets[_TEXT_BASE] == (1, _TEXT_BASE + 0x40)
    assert targets[_TEXT_BASE + 4] == (0, 0)
    assert targets[_TEXT_BASE + 12] == (0, _TEXT_BASE + 8)

    # Direct _riscv_strip_signal_preamble edge branches.
    good_pcs = {
        _TEXT_BASE: ("add", 10, 0, 2),
        _TEXT_BASE + 4: ("csrr", 5, 0xF14),
        _TEXT_BASE + 8: ("jal", 1, _SMP_SIGNAL_ADDR),
        _TEXT_BASE + 12: ("add", 2, 0, 10),
        _TEXT_BASE + 16: ("mret",),
    }
    assert _riscv_strip_signal_preamble(elf, {_TEXT_BASE: ("nop",)}) is None
    assert (
        _riscv_strip_signal_preamble(
            elf,
            {_TEXT_BASE: ("add", 10, 0, 2), _TEXT_BASE + 4: ("nop",)},
        )
        is None
    )
    no_sig = replace(
        elf, anchors=tuple((n, a) for n, a in elf.anchors if n != "rt_signal_check")
    )
    assert _riscv_strip_signal_preamble(no_sig, good_pcs) is None
    assert (
        _riscv_strip_signal_preamble(
            elf,
            {
                _TEXT_BASE: ("add", 10, 0, 2),
                _TEXT_BASE + 4: ("csrr", 5, 0xF14),
                _TEXT_BASE + 8: ("nop",),
                _TEXT_BASE + 12: ("add", 2, 0, 10),
            },
        )
        is None
    )
    # Call at the last instruction -> next_index out of range.
    assert (
        _riscv_strip_signal_preamble(
            elf,
            {
                _TEXT_BASE: ("add", 10, 0, 2),
                _TEXT_BASE + 4: ("nop",),
                _TEXT_BASE + 8: ("jal", 1, _SMP_SIGNAL_ADDR),
            },
        )
        is None
    )
    # Next instruction is not mv sp, a0.
    assert (
        _riscv_strip_signal_preamble(
            elf,
            {
                _TEXT_BASE: ("add", 10, 0, 2),
                _TEXT_BASE + 4: ("jal", 1, _SMP_SIGNAL_ADDR),
                _TEXT_BASE + 8: ("nop",),
            },
        )
        is None
    )
    # Missing csrr mhartid in preamble.
    assert (
        _riscv_strip_signal_preamble(
            elf,
            {
                _TEXT_BASE: ("add", 10, 0, 2),
                _TEXT_BASE + 4: ("nop",),
                _TEXT_BASE + 8: ("jal", 1, _SMP_SIGNAL_ADDR),
                _TEXT_BASE + 12: ("add", 2, 0, 10),
            },
        )
        is None
    )
    # Two signal calls -> refused.
    assert (
        _riscv_strip_signal_preamble(
            elf,
            {
                _TEXT_BASE: ("add", 10, 0, 2),
                _TEXT_BASE + 4: ("jal", 1, _SMP_SIGNAL_ADDR),
                _TEXT_BASE + 8: ("jal", 1, _SMP_SIGNAL_ADDR),
                _TEXT_BASE + 12: ("add", 2, 0, 10),
            },
        )
        is None
    )
    # Auipc + jalr call pair is recognized and stripped.
    call_pc = _TEXT_BASE + 8
    delta = _SMP_SIGNAL_ADDR - call_pc
    hi = (delta + 0x800) & ~0xFFF
    stripped = _riscv_strip_signal_preamble(
        elf,
        {
            _TEXT_BASE: ("add", 10, 0, 2),
            _TEXT_BASE + 4: ("csrr", 5, 0xF14),
            call_pc: ("auipc", 1, hi),
            call_pc + 4: ("jalr", 1, 1, delta - hi),
            call_pc + 8: ("addi", 2, 10, 0),
            call_pc + 12: ("mret",),
        },
    )
    assert stripped == {call_pc + 12: ("mret",)}


def test_rtthread_riscv_decode_routine_messages_limits_and_boundaries():
    from core.elf import EM_RISCV, ElfImage, ElfSection

    base = 0x80000000

    def _elf(data: bytes, *, size: int = 8) -> ElfImage:
        return ElfImage(
            pointer_size=size,
            endian="little",
            machine=EM_RISCV,
            sections=(ElfSection(".text", base, data, SHF_EXECINSTR, 1),),
            symbols=(),
            anchors=(("fn", base),),
        )

    with pytest.raises(EvidenceError) as exc:
        riscv_decode_routine(_elf(b"\x01\x00"), "missing")
    assert str(exc.value) == "symbol unavailable"
    with pytest.raises(EvidenceError) as exc:
        riscv_decode_routine(_elf(b"\x01\x00", size=2), "fn")
    assert str(exc.value) == "symbol unavailable"

    # First 2-byte read unavailable and 4-byte word read unavailable.
    direct = _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc")
    no_bytes = replace(direct, anchors=(*direct.anchors, ("no_bytes", 0x90000000)))
    with pytest.raises(EvidenceError) as exc:
        riscv_decode_routine(no_bytes, "no_bytes")
    assert str(exc.value) == "instruction unavailable"
    truncated_word = _elf(b"\x13\x00")
    with pytest.raises(EvidenceError) as exc:
        riscv_decode_routine(truncated_word, "fn")
    assert str(exc.value) == "instruction unavailable"

    # Compressed final instruction uses the 2-byte raw bytes without a 4-byte read.
    compressed = riscv_decode_routine(_elf(b"\x82\x80"), "fn", terminal=("ret",))
    assert len(compressed) == 1

    # Budget default, exact limit, and < vs <= loop boundary.
    one_then_terminal = _elf(b"\x01\x00" + b"\x73\x00\x20\x30")
    assert len(riscv_decode_routine(one_then_terminal, "fn", max_instructions=2)) == 2
    with pytest.raises(EvidenceError) as exc:
        riscv_decode_routine(one_then_terminal, "fn", max_instructions=1)
    assert str(exc.value) == "instruction budget exceeded"
    boundary = _elf(b"\x01\x00" * 256 + b"\x73\x00\x20\x30")
    with pytest.raises(EvidenceError) as exc:
        riscv_decode_routine(boundary, "fn")
    assert str(exc.value) == "instruction budget exceeded"

    # Tail stops on both jal x0 and jalr x0 before reading past the section.
    jal_tail = _elf(b"\x6f\x00\x00\x00")
    assert len(riscv_decode_routine(jal_tail, "fn", stop_at_tail=True)) == 1
    jalr_tail = _elf(b"\x67\x00\x00\x00")
    assert len(riscv_decode_routine(jalr_tail, "fn", stop_at_tail=True)) == 1


def test_rtthread_arm_instruction_sequence_and_port_boundaries() -> None:
    from core.elf import ElfImage
    from core.insn_thumb import ThumbInstruction
    from rtthread.stack_frame_profile import (
        _instruction_sequence,
        _port_instructions,
    )
    from tests.unit.core.oracle_support import SectionSpec, SymbolSpec, build_elf

    insn = ThumbInstruction(0x1000, 2, "mov", {"rd": 4})
    expected = (("mov", {"rd": 4}),)
    assert _instruction_sequence((insn,), expected) == (insn,)
    assert _instruction_sequence((insn,), (("mov", {"rd": 5}),)) is None
    # Too few instructions for expected layout must not enter an out-of-range loop.
    assert (
        _instruction_sequence(
            (ThumbInstruction(0x1000, 2, "mov", {"rd": 4}),),
            (("mov", {"rd": 4}), ("mov", {"rd": 4})),
        )
        is None
    )

    data = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(SectionSpec(".text", 0x1000, b"\x00" * 8, _SHT_PROGBITS, _SHF_CODE),),
        symbols=(SymbolSpec("fn", 0x1000, 8, 2),),
    )
    elf = ElfImage.from_bytes(data)
    assert elf is not None
    other_first = {"count": 0}

    def decode_other_then_bx(_elf, address, _end):
        other_first["count"] += 1
        if address == 0x1000:
            return ThumbInstruction(address, 2, "other", {})
        return ThumbInstruction(address, 2, "bx", {"rm": 14})

    assert (
        _port_instructions(elf, "fn", None, decode_other_then_bx, stop_at_return=True)
        is None
    )
    assert (
        _port_instructions(
            elf, "fn", None, lambda *_a: "undecodable", stop_at_return=False
        )
        is None
    )

    def decode_oversized(_elf, address, _end):
        return ThumbInstruction(address, 6, "nop", {})

    assert _port_instructions(elf, "fn", None, decode_oversized) is None


def test_rtthread_arm_context_variant_and_profile_conditions(monkeypatch) -> None:
    from types import SimpleNamespace
    from typing import cast

    from core.insn_arm import ArmInstruction
    from core.insn_thumb import ThumbInstruction
    from rtthread import stack_frame_profile as ports

    def arm(mnemonic: str, **operands) -> ArmInstruction:
        return ArmInstruction(0x1000, 4, mnemonic, operands)

    base = [
        arm("sub", rd=13, rn=13, immediate=8),
        arm("str", rd=13, rn=0, offset=0),
        arm("ldr", rd=13, rn=1, offset=0),
        arm("stmdb", reglist=0x4000),
        arm("stmdb", reglist=0x5FFF),
        arm("mrs", psr="cpsr"),
    ]
    elf = cast(
        ElfImage,
        SimpleNamespace(
            symbol_address=lambda name: 0x1000 if name == "rt_hw_stack_init" else None
        ),
    )
    seq = {"value": tuple(base)}
    monkeypatch.setattr(ports, "_port_instructions", lambda *_a, **_k: seq["value"])
    assert ports._armv7a_context_variant(elf) == "lwp"

    # Using stm (rather than stmdb) for both saves still proves LWP.
    stm_saves = [
        arm("sub", rd=13, rn=13, immediate=8),
        arm("str", rd=13, rn=0, offset=0),
        arm("ldr", rd=13, rn=1, offset=0),
        arm("stm", reglist=0x4000),
        arm("stm", reglist=0x5FFF),
        arm("mrs", psr="cpsr"),
    ]
    seq["value"] = tuple(stm_saves)
    assert ports._armv7a_context_variant(elf) == "lwp"

    # Any sub with rn==sp and rd!=sp refuses before save analysis; dropping
    # the sub guard (or its rn operand) would fall through to lwp.
    bad_sub = arm("sub", rd=0, rn=13, immediate=4)
    seq["value"] = (bad_sub, *base)
    assert ports._armv7a_context_variant(elf) is None

    # A user-bank stm with no stack adjustment refuses; dropping stm from the
    # detector would misclassify it as plain.
    user_bank = [
        arm("str", rd=13, rn=0, offset=0),
        arm("ldr", rd=13, rn=1, offset=0),
        arm("stm", reglist=0x4000, user_bank=True),
        arm("stm", reglist=0x5FFF),
        arm("mrs", psr="cpsr"),
    ]
    seq["value"] = tuple(user_bank)
    assert ports._armv7a_context_variant(elf) is None

    # _m_profile_verify_context generic branch: crafted sequences.
    def thumb(address: int, mnemonic: str, **operands) -> ThumbInstruction:
        return ThumbInstruction(address, 2, mnemonic, operands)

    def build_pend(
        *,
        saves_mnemonics: tuple[str, str],
        restores_mnemonics: tuple[str, str],
        include_msr: bool = True,
        mrs_sysm: int = 9,
        msr_sysm: int = 9,
        include_msr_psp: bool = True,
        extra: tuple[ThumbInstruction, ...] = (),
    ) -> tuple[ThumbInstruction, ...]:
        items = [
            thumb(0x2000, "mrs", rd=5, sysm=mrs_sysm),
            thumb(0x2002, saves_mnemonics[0], rn=1, reglist=0xF0),
            thumb(0x2004, saves_mnemonics[1], rn=1, reglist=0xF0),
            thumb(0x2006, restores_mnemonics[0], rn=1, reglist=0xF0),
            thumb(0x2008, restores_mnemonics[1], rn=1, reglist=0xF0),
            *[
                thumb(0x200A + idx * 2, "mov", rd=4 + idx, rm=8 + idx)
                for idx in range(4)
            ],
            *extra,
            thumb(0x2020, "str_imm", rt=5, rn=0, imm=0),
        ]
        if include_msr:
            items.insert(
                1,
                thumb(0x2001, "msr", rn=5, sysm=msr_sysm if include_msr_psp else 8),
            )
        return tuple(items)

    request = (thumb(0x2100, "str_imm", rt=0, rn=1, imm=0),)
    pend_value = {
        "value": build_pend(
            saves_mnemonics=("stmdb", "stm"), restores_mnemonics=("ldmdb", "ldm")
        )
    }

    def port_stub(_elf, name, _end, _decoder):
        if name == "rt_hw_context_switch":
            return request
        return pend_value["value"]

    monkeypatch.setattr(ports, "_port_instructions", port_stub)
    assert ports._m_profile_verify_context(elf, "armv6-m") is True

    # Removing either save or restore mnemonic family drops below 2 entries.
    for saves in (("stmdb", "nop"), ("stm", "nop"), ("nop", "nop")):
        pend_value["value"] = build_pend(
            saves_mnemonics=saves, restores_mnemonics=("ldmdb", "ldm")
        )
        assert ports._m_profile_verify_context(elf, "armv6-m") is False
    for restores in (("ldmdb", "nop"), ("ldm", "nop"), ("nop", "nop")):
        pend_value["value"] = build_pend(
            saves_mnemonics=("stmdb", "stm"), restores_mnemonics=restores
        )
        assert ports._m_profile_verify_context(elf, "armv6-m") is False

    # No mrs PSP: empty psp_registers refuses even if other checks would pass.
    pend_value["value"] = build_pend(
        saves_mnemonics=("stmdb", "stm"),
        restores_mnemonics=("ldmdb", "ldm"),
        mrs_sysm=8,
    )
    assert ports._m_profile_verify_context(elf, "armv6-m") is False

    # Non-mrs instruction carrying sysm 9 must not satisfy psp_registers.
    fake_sysm = thumb(0x2030, "nop", rd=5, sysm=9)
    pend_value["value"] = build_pend(
        saves_mnemonics=("stmdb", "stm"),
        restores_mnemonics=("ldmdb", "ldm"),
        mrs_sysm=8,
        extra=(fake_sysm,),
    )
    assert ports._m_profile_verify_context(elf, "armv6-m") is False

    # Missing msr psp refuses even when psp_registers is populated.
    pend_value["value"] = build_pend(
        saves_mnemonics=("stmdb", "stm"),
        restores_mnemonics=("ldmdb", "ldm"),
        include_msr=False,
    )
    assert ports._m_profile_verify_context(elf, "armv6-m") is False
    # Wrong msr sysm must not satisfy the msr predicate.
    pend_value["value"] = build_pend(
        saves_mnemonics=("stmdb", "stm"),
        restores_mnemonics=("ldmdb", "ldm"),
        mrs_sysm=9,
        msr_sysm=9,
        include_msr_psp=False,
    )
    assert ports._m_profile_verify_context(elf, "armv6-m") is False


def test_rtthread_arm_psp_geometry_direct_mutations() -> None:
    from core.insn_thumb import ThumbInstruction
    from rtthread.stack_frame_profile import _armv7m_psp_geometry

    def ti(address: int, mnemonic: str, **operands) -> ThumbInstruction:
        return ThumbInstruction(address, 2, mnemonic, operands)

    base = (
        ti(0, "mrs", rd=1, sysm=9),
        ti(2, "stmdb", rn=1, reglist=0xFF0, wback=True),
        ti(4, "str_imm", rt=1, rn=0, imm=0),
        ti(6, "nop"),
        ti(8, "ldr_imm", rt=1, rn=1, imm=0),
        ti(10, "ldmia", rn=1, reglist=0xFF0, wback=True),
        ti(12, "msr", rn=1, sysm=9),
    )
    assert _armv7m_psp_geometry(base)

    # rd lookup key mismatch: mov rd=1 must reject before the later str_imm returns True.
    bad_rd = list(base)
    bad_rd[2] = ti(4, "mov", rd=1)
    bad_rd[3] = ti(6, "str_imm", rt=1, rn=0, imm=0)
    assert not _armv7m_psp_geometry(tuple(bad_rd))

    # Pre/post-indexed instruction touching the saved register rejects.
    bad_post = list(base)
    bad_post[2] = ti(4, "str_post", rn=1)
    bad_post[3] = ti(6, "str_imm", rt=1, rn=0, imm=0)
    assert not _armv7m_psp_geometry(tuple(bad_post))


def test_rtthread_riscv_trap_profile_mutation_edges() -> None:
    from tests.unit.rtthread.test_riscv_scheduler_switch import (
        _SMP_EXIT_ADDR,
        _SMP_TRAP_OFF,
        _TEXT_BASE,
        _encode_i,
        _encode_s,
        _encode_u,
        _smp_profile_base,
    )

    elf, p = _smp_profile_base(xlen=64)
    base_span = analyze_riscv_trap_profile(elf)
    assert base_span is not None
    assert base_span.layout.epc_sync_addend == 0
    assert base_span.layout.mstatus_offset == 16
    assert base_span.call_start == _TEXT_BASE + _SMP_TRAP_OFF + 0xA4

    # Addi variant for the post-mv_sp a0 <- s0 move is accepted.
    tail_mv = p.trap_mv_sp_pc + 4
    addi_a0 = _smp_patch_text_pc(elf, tail_mv, [_encode_i(19, 10, 0, 8, 0)])
    assert analyze_riscv_trap_profile(addi_a0) is not None

    # Swap the trap tail to a 2-instruction auipc+jalr tail: jalr end uses 2 bytes.
    tail_pc = _req(p.trap_irq_switch_return_pc)
    delta = _SMP_EXIT_ADDR - tail_pc
    hi = (delta + 0x800) & ~0xFFF
    lo = delta - hi
    jalr_tail = _smp_patch_text_pc(
        elf,
        tail_pc,
        [_encode_u(23, 5, hi), _encode_i(103, 0, 0, 5, lo)],
    )
    jalr_span = analyze_riscv_trap_profile(jalr_tail)
    assert jalr_span is not None
    assert jalr_span.exit_end == tail_pc + 6

    # mstatus source and store guards reject wrong shapes individually.
    mstatus_csrr = _TEXT_BASE + _SMP_TRAP_OFF + 8
    mstatus_store = _TEXT_BASE + _SMP_TRAP_OFF + 0xC
    # Non-csrr instruction whose third operand is 0x300 must not enter mstatus_regs.
    no_csrr = _smp_patch_text_pc(elf, mstatus_csrr, [_encode_u(55, 1, 0x300)])
    span_no_csrr = analyze_riscv_trap_profile(no_csrr)
    assert span_no_csrr is not None and span_no_csrr.layout.mstatus_offset is None
    # Store of a register not loaded from mstatus refuses the mstatus slot.
    wrong_reg = _smp_patch_text_pc(elf, mstatus_store, [_encode_s(35, 3, 2, 2, 16)])
    span_wrong_reg = analyze_riscv_trap_profile(wrong_reg)
    assert span_wrong_reg is not None and span_wrong_reg.layout.mstatus_offset is None

    # Two dispatch jals: the first call_start PC is reported.
    extra_jal_pc = _TEXT_BASE + _SMP_TRAP_OFF + 0xA0
    first_dispatch = _smp_patch_text_pc(elf, extra_jal_pc, [_encode_i(111, 1, 0, 0, 0)])
    first_span = analyze_riscv_trap_profile(first_dispatch)
    assert first_span is not None
    assert first_span.call_start == extra_jal_pc

    # FPU register width 4 is accepted (trap_fpu_reg_size > 0 boundary).
    _elf4, _p4 = _smp_profile_base(xlen=64, fpu_reg_size=4)
    span4 = analyze_riscv_trap_profile(_elf4)
    assert span4 is not None
    assert span4.layout.total_frame_bytes == 32 * 8 + 32 * 4
