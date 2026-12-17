"""Arm epilogue proofs recover exact caller state within the unwind bounds."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from struct import pack
from unittest.mock import Mock, call

import pytest

from core.backtrace import unwind as driver
from core.backtrace.unwind import (
    SeedFrame,
    UnwindFrame,
    UnwindMetadata,
    UnwindResult,
    unwind_chain,
)
from core.backtrace.unwind_epilogue import (
    MAX_EPILOGUE_BYTES,
    MAX_EPILOGUE_LOOKAHEAD,
    EpilogueProof,
    unwind_arm_epilogue,
)
from core.backtrace.unwind_types import Method
from core.elf import EM_ARM, EM_RISCV, ElfImage, ElfSection, Reader
from tests.unit.core.test_unwind import _Memory

from .oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_ARM_EXIDX,
    SHT_ATTRIBUTES,
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)

_TEXT = 0x1000
_STACK = 0x2040
_CALLER = 0x1104
_ROOT = 0x1200
_RETURN = _CALLER | 1
_REG4_TO_REG7 = {4: 0x44, 5: 0x55, 6: 0x66, 7: 0x77}
_REG8_TO_REG11 = {8: 0x88, 9: 0x99, 10: 0xAA, 11: 0xBB}
_REG4_TO_REG11 = _REG4_TO_REG7 | _REG8_TO_REG11


def _thumb(*halfwords: int) -> bytes:
    return pack(f"<{len(halfwords)}H", *halfwords)


def _words(*words: int) -> bytes:
    return pack(f"<{len(words)}I", *words)


def _arm_image(
    code: bytes,
    *,
    thumb: bool = True,
    arch: int = 10,
    sections: tuple[SectionSpec, ...] = (),
    symbols: tuple[SymbolSpec, ...] = (),
) -> ElfImage:
    attrs = attributes_blob(b"aeabi", ((6, arch), (7, "M" if thumb else "A")))
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=EM_ARM,
            sections=(
                SectionSpec(".text", _TEXT, code, flags=SHF_ALLOC | SHF_EXECINSTR),
                SectionSpec(".ARM.attributes", 0, attrs, SHT_ATTRIBUTES),
                *sections,
            ),
            symbols=symbols
            or (SymbolSpec("teardown", _TEXT, len(code), 2, thumb=thumb),),
        )
    )
    assert elf is not None
    return elf


def _prove(
    elf: ElfImage,
    *,
    offset: int = 0,
    sp: int = _STACK,
    regs: Mapping[int, int] | None = None,
    read: Reader | None = None,
    low: int | None = _STACK,
    high: int | None = _STACK + 0x100,
    max_instructions: int = MAX_EPILOGUE_LOOKAHEAD,
) -> EpilogueProof | None:
    return unwind_arm_epilogue(
        elf,
        _TEXT + offset,
        sp=sp,
        regs={} if regs is None else regs,
        read=_Memory({}) if read is None else read,
        stack_low=low,
        stack_high=high,
        endian=elf.endian,
        max_instructions=max_instructions,
    )


def _evidence(isa: str, offset: int, count: int) -> tuple[str, ...]:
    return (f"arm-epilogue-lookahead {isa} teardown+{offset:#x} ({count} insns)",)


def _expected_proof(
    isa: str,
    offset: int,
    return_offset: int,
    count: int,
    sp: int,
    regs: Mapping[int, int],
    *,
    pc: int = _RETURN,
    clobbered: tuple[int, ...] = (),
) -> EpilogueProof:
    return EpilogueProof(
        regs=dict(regs) | {13: sp, 15: pc},
        sp=sp,
        pc=pc,
        return_pc=_TEXT + return_offset,
        insns_scanned=count,
        clobbered=clobbered,
        evidence=_evidence(isa, offset, count),
    )


def test_thumb1_pop_uses_sp_after_an_executed_add() -> None:
    image = _arm_image(_thumb(0xB002, 0xBDF0), arch=11)
    read = Mock(wraps=_Memory({_STACK + 8: _words(*_REG4_TO_REG7.values(), _RETURN)}))
    assert _prove(image, offset=2, sp=_STACK + 8, read=read) == _expected_proof(
        "armv6-m", 2, 2, 1, _STACK + 28, _REG4_TO_REG7
    )
    assert read.call_args_list == [call(_STACK + delta, 4) for delta in range(8, 28, 4)]


_HIGH_REGISTER_MOVES = _thumb(0x46A0, 0x46A9, 0x46B2, 0x46BB)
_HIGH_REGISTER_POP = _thumb(0xBCF0) + _HIGH_REGISTER_MOVES
_HIGH_REGISTER_RETURN_R3 = _HIGH_REGISTER_POP + _thumb(0xBCF0, 0xBC08, 0x4718)


@pytest.mark.parametrize("split_return", [False, True], ids=["pop-pc", "pop-r3-bx"])
def test_armv6m_high_register_epilogue_at_each_stop(split_return: bool) -> None:
    if split_return:
        code, count, first_move = _HIGH_REGISTER_RETURN_R3, 8, 1
        after_low_pop = {6: (_STACK + 52, _REG4_TO_REG11)}
    else:
        code = _thumb(0xB005) + _HIGH_REGISTER_POP + _thumb(0xBDF0)
        count, first_move = 7, 2
        after_low_pop = {}
    image = _arm_image(code, arch=11)
    saved_high = tuple(_REG8_TO_REG11.values())
    read = Mock(
        wraps=_Memory(
            {_STACK + 20: _words(*saved_high, *_REG4_TO_REG7.values(), _RETURN)}
        )
    )
    temporary_low = dict(zip(range(4, 8), saved_high, strict=True))
    live_high = dict.fromkeys(range(8, 12), 0xDEAD)
    states = {first_move - 1: (_STACK + 20, {}), **after_low_pop}
    if not split_return:
        states[0] = _STACK, {}
    for step in range(first_move, first_move + 5):
        states[step] = _STACK + 36, temporary_low | live_high
        if step < first_move + 4:
            register = step - first_move + 8
            live_high[register] = _REG8_TO_REG11[register]
    expected_regs = _REG4_TO_REG11 | ({3: _RETURN} if split_return else {})
    for step, (sp, regs) in sorted(states.items()):
        result = _prove(image, offset=2 * step, sp=sp, regs=regs, read=read)
        assert result == _expected_proof(
            "armv6-m",
            2 * step,
            2 * (count - 1),
            count - step,
            _STACK + 56,
            expected_regs,
        ), step
    if split_return:
        read.reset_mock()
        assert (
            _prove(image, offset=14, sp=_STACK + 56, regs=expected_regs, read=read)
            is None
        )
        read.assert_not_called()


def test_thumb1_nine_instruction_epilogue_exceeds_the_fixed_limit() -> None:
    image = _arm_image(_thumb(0xB005) + _HIGH_REGISTER_RETURN_R3, arch=11)
    read = _Memory(
        {
            _STACK + 20: _words(
                *_REG8_TO_REG11.values(), *_REG4_TO_REG7.values(), _RETURN
            )
        }
    )
    assert (MAX_EPILOGUE_LOOKAHEAD, MAX_EPILOGUE_BYTES) == (8, 32)
    assert _prove(image, read=read) is None
    assert _prove(image, read=read, max_instructions=9) is None
    assert _prove(image, offset=2, sp=_STACK + 20, read=read) == _expected_proof(
        "armv6-m", 2, 16, 8, _STACK + 56, _REG4_TO_REG11 | {3: _RETURN}
    )


@pytest.mark.parametrize(
    "code,thumb,fp_bytes",
    [
        pytest.param(
            _thumb(0xF10D, 0x0D08, 0xECBD, 0x8B08, 0xBD10),
            True,
            32,
            id="thumb-add-vpop-d",
        ),
        pytest.param(
            _thumb(0xF20D, 0x0D08, 0xECBD, 0x8A04, 0xBD10),
            True,
            16,
            id="thumb-addw-vpop-s",
        ),
        pytest.param(
            _words(0xE28DD008, 0xECBD8B08, 0xE8BD8010), False, 32, id="a32-add-vpop-d"
        ),
        pytest.param(
            _words(0xE28DD008, 0xECBD8A04, 0xE8BD8010), False, 16, id="a32-add-vpop-s"
        ),
    ],
)
def test_arm_vfp_pop_uses_available_stack_bounds(
    code: bytes, thumb: bool, fp_bytes: int
) -> None:
    image = _arm_image(code, thumb=thumb, arch=13 if thumb else 10)
    isa, pc = ("armv7e-m", _RETURN) if thumb else ("armv7-a", _CALLER)
    saved_sp = _STACK + 8 + fp_bytes
    caller_sp = saved_sp + 8
    read = Mock(wraps=_Memory({saved_sp: _words(0x44, pc)}))
    for low, high in (
        (_STACK, caller_sp),
        (None, None),
        (None, caller_sp),
        (_STACK, None),
    ):
        read.reset_mock()
        assert _prove(image, read=read, low=low, high=high) == _expected_proof(
            isa, 0, 8, 3, caller_sp, {4: 0x44}, pc=pc
        )
        assert read.call_args_list == [call(saved_sp, 4), call(saved_sp + 4, 4)]
    read.reset_mock()
    assert _prove(image, read=read, low=None, high=saved_sp - 4) is None
    read.assert_not_called()


@pytest.mark.parametrize("thumb", [True, False], ids=["thumb", "a32"])
def test_ldmia_restores_all_callee_saved_registers_in_slot_order(thumb: bool) -> None:
    code = _thumb(0xE8BD, 0x8FF0) if thumb else _words(0xE8BD8FF0)
    isa, pc = ("armv7-m", _RETURN) if thumb else ("armv7-a", _CALLER)
    read = Mock(wraps=_Memory({_STACK: _words(*_REG4_TO_REG11.values(), pc)}))
    assert _prove(_arm_image(code, thumb=thumb), read=read) == _expected_proof(
        isa, 0, 0, 1, _STACK + 36, _REG4_TO_REG11, pc=pc
    )
    assert read.call_args_list == [call(_STACK + delta, 4) for delta in range(0, 36, 4)]


@pytest.mark.parametrize(
    "code,thumb,pc,advance,return_offset,count,regs",
    [
        pytest.param(
            _thumb(0xF85D, 0xFB04), True, _RETURN, 4, 0, 1, {}, id="thumb-ldr-pc"
        ),
        pytest.param(
            _thumb(0xF85D, 0xEB08, 0x4770),
            True,
            _RETURN,
            8,
            4,
            2,
            {14: _RETURN},
            id="thumb-ldr-lr-bx",
        ),
        pytest.param(_words(0xE49DF004), False, _CALLER, 4, 0, 1, {}, id="a32-ldr-pc"),
    ],
)
def test_postindexed_ldr_reads_one_slot_before_advancing_sp(
    code: bytes,
    thumb: bool,
    pc: int,
    advance: int,
    return_offset: int,
    count: int,
    regs: dict[int, int],
) -> None:
    image = _arm_image(code, thumb=thumb)
    read = Mock(wraps=_Memory({_STACK: _words(pc)}))
    assert _prove(image, read=read) == _expected_proof(
        "armv7-m" if thumb else "armv7-a",
        0,
        return_offset,
        count,
        _STACK + advance,
        regs,
        pc=pc,
    )
    read.assert_called_once_with(_STACK, 4)


def test_a32_mov_pc_lr_preserves_sp_and_known_registers() -> None:
    image = _arm_image(_words(0xE1A0F00E), thumb=False)
    regs = {4: 0x44, 14: _CALLER}
    assert _prove(image, regs=regs) == _expected_proof(
        "armv7-a", 0, 0, 1, _STACK, regs, pc=_CALLER
    )


def test_thumb_return_value_setup_tracks_known_and_unavailable_registers() -> None:
    image = _arm_image(_thumb(0x2000, 0xEA4F, 0x0004, 0x9801, 0xBF00, 0xBD10))
    regs = {0: 0xDEAD, 4: 0x44}
    read = Mock(wraps=_Memory({_STACK: _words(0x55, _RETURN)}))
    assert _prove(image, regs=regs, read=read) == _expected_proof(
        "armv7-m", 0, 10, 5, _STACK + 8, {4: 0x55}, clobbered=(0,)
    )
    assert read.call_args_list == [call(_STACK, 4), call(_STACK + 4, 4)]
    assert regs == {0: 0xDEAD, 4: 0x44}
    assert _prove(image, offset=2, regs=regs, max_instructions=3) is None
    move = _arm_image(_thumb(0x2000, 0xEA4F, 0x0004, 0x4770))
    assert _prove(move, regs=regs | {14: _RETURN}) == _expected_proof(
        "armv7-m", 0, 6, 3, _STACK, {0: 0x44, 4: 0x44, 14: _RETURN}
    )
    missing_source = _arm_image(_thumb(0xEA4F, 0x0004, 0x4770))
    assert _prove(missing_source, regs={0: 0xDEAD, 14: _RETURN}) == _expected_proof(
        "armv7-m", 0, 4, 2, _STACK, {14: _RETURN}, clobbered=(0,)
    )


@pytest.mark.parametrize(
    "adjustment,fp,recovered",
    [
        pytest.param(_thumb(0x46BD), _STACK + 16, {7: 0x77}, id="mov-sp-r7"),
        pytest.param(
            _thumb(0xF1A7, 0x0D08), _STACK + 24, _REG4_TO_REG7, id="sub-sp-r7"
        ),
        pytest.param(
            _thumb(0xF2A7, 0x0D08), _STACK + 24, _REG4_TO_REG7, id="subw-sp-r7"
        ),
        pytest.param(_thumb(0xF207, 0x0D04), _STACK + 12, {7: 0x77}, id="addw-sp-r7"),
    ],
)
def test_thumb_frame_pointer_teardown_requires_a_known_monotonic_base(
    adjustment: bytes, fp: int, recovered: dict[int, int]
) -> None:
    pop = 0xBDF0 if len(recovered) == 4 else 0xBD80
    image = _arm_image(adjustment + _thumb(pop))
    restored = _words(*recovered.values(), _RETURN)
    read = Mock(wraps=_Memory({_STACK + 16: restored}))
    assert _prove(image, regs={7: fp}, read=read) == _expected_proof(
        "armv7-m", 0, len(adjustment), 2, _STACK + 16 + len(restored), recovered
    )
    read.reset_mock()
    assert _prove(image, read=read) is None
    assert _prove(image, regs={7: fp - 20}, read=read) is None
    read.assert_not_called()


@pytest.mark.parametrize(
    "word",
    [
        pytest.param(0x08BD8010, id="popeq"),
        pytest.param(0x012FFF1E, id="bxeq"),
        pytest.param(0x0CBD8B08, id="vldmiaeq"),
        pytest.param(0xE1B0F00E, id="movs-pc-lr"),
        pytest.param(0xE8FD8010, id="user-bank-ldmia"),
        pytest.param(0xEC9D8B08, id="non-writeback-vldmia"),
        pytest.param(0xE4BDF004, id="ldrt"),
        pytest.param(0xE1A0D407, id="shifted-mov-sp-r7"),
        pytest.param(0xE1A0D017, id="register-shifted-mov-sp-r7"),
        pytest.param(0xE1A0D067, id="rrx-mov-sp-r7"),
        pytest.param(0xE1A0400F, id="mov-r4-pc"),
        pytest.param(0xE5800000, id="str-r0"),
        pytest.param(0xE1C100B0, id="strh"),
    ],
)
def test_a32_epilogue_refuses_predication_and_unproven_effects(word: int) -> None:
    image = _arm_image(_words(word, 0xE12FFF1E), thumb=False)
    read = Mock(wraps=_Memory({_STACK: _words(0x44, _CALLER)}))
    assert _prove(image, regs={7: _STACK + 4, 14: _CALLER}, read=read) is None
    read.assert_not_called()


@pytest.mark.parametrize(
    "prefix,offset",
    [
        pytest.param(_thumb(0xBF04, 0xBF00), 4, id="itt-shadow"),
        pytest.param(
            _thumb(0xBF01, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0xF3AF, 0x8000),
            14,
            id="four-instructions-and-14-bytes",
        ),
        pytest.param(_thumb(0xBF00, 0xBF08), 0, id="forward-it"),
    ],
)
def test_thumb_it_shadow_refuses_a_predicated_return(
    prefix: bytes, offset: int
) -> None:
    read = Mock(wraps=_Memory({_STACK: _words(0x44, _RETURN)}))
    assert _prove(_arm_image(prefix + _thumb(0xBD10)), offset=offset, read=read) is None
    read.assert_not_called()


def test_thumb_pop_immediately_after_an_it_block_is_unconditional() -> None:
    image = _arm_image(_thumb(0xBF04, 0xBF00, 0xBF00, 0xBD10))
    read = _Memory({_STACK: _words(0x44, _RETURN)})
    assert _prove(image, offset=6, read=read) == _expected_proof(
        "armv7-m", 6, 6, 1, _STACK + 8, {4: 0x44}
    )


@pytest.mark.parametrize(
    "prefix",
    [
        pytest.param(_thumb(0xE7FE), id="b"),
        pytest.param(_thumb(0xD000), id="b-eq"),
        pytest.param(_thumb(0xB100), id="cbz"),
        pytest.param(_thumb(0xF000, 0xF800), id="bl"),
        pytest.param(_thumb(0xF10D, 0x8D04), id="bmi-wide"),
        pytest.param(_thumb(0x4718), id="unpopped-bx-r3"),
        pytest.param(_thumb(0x6000), id="str"),
        pytest.param(_thumb(0xB410), id="push"),
        pytest.param(_thumb(0xB081), id="sub-sp"),
        pytest.param(_thumb(0xDE00), id="unrecognized"),
    ],
)
def test_thumb_control_flow_and_stack_writes_refuse_an_epilogue(prefix: bytes) -> None:
    read = Mock(wraps=_Memory({_STACK: _words(0x44, _RETURN)}))
    assert (
        _prove(_arm_image(prefix + _thumb(0xBD10)), regs={3: _RETURN}, read=read)
        is None
    )
    read.assert_not_called()


def test_branch_to_a_sized_callee_is_a_tail_call() -> None:
    image = _arm_image(
        _thumb(0xE000, 0xBD10, 0x4770),
        symbols=(
            SymbolSpec("teardown", _TEXT, 4, 2, thumb=True),
            SymbolSpec("callee", _TEXT + 4, 2, 2, thumb=True),
        ),
    )
    read = Mock(wraps=_Memory({_STACK: _words(0x44, _RETURN)}))
    assert _prove(image, regs={14: _RETURN}, read=read) is None
    read.assert_not_called()


def test_integer_pop_rejects_stack_bounds_and_unreadable_slots() -> None:
    image = _arm_image(_thumb(0xBD10))
    read = Mock(wraps=_Memory({_STACK: _words(0x44)}))
    assert _prove(image, high=_STACK + 4, read=read) is None
    read.assert_not_called()
    assert _prove(image, high=_STACK + 8, read=read) is None
    assert read.call_args_list == [call(_STACK, 4), call(_STACK + 4, 4)]


_EPILOGUE_START = _TEXT + 2
_MID_EPILOGUE = _TEXT + 4
_RETURN_INSTRUCTION = _TEXT + 6
_CALLER_START = 0x1100
_CALLER_LOOKUP = _CALLER - 1
_CALLER_PUSH = 0x80A8B0B0
_FRAME_RELEASE_AND_POP = 0x8001A8B0
_BODY_CFI = b"\x0e\x10\x8e\x01"
_AFTER_RELEASE_CFI = b"\x0e\x08\x8e\x01"


def _debug_frame(*entries: tuple[int, int, bytes]) -> SectionSpec:
    cie = b"\xff\xff\xff\xff\x01\x00\x01\x7c\x0e\x0c\x0d\x00"
    records = bytearray(_words(len(cie)) + cie)
    for start, size, instructions in entries:
        fde = _words(0, start, size) + instructions
        records.extend(_words(len(fde)) + fde)
    return SectionSpec(".debug_frame", 0, bytes(records))


def _chain_metadata(
    *,
    epilogue_ehabi: int | None = _FRAME_RELEASE_AND_POP,
    caller_ehabi: int | None = _CALLER_PUSH,
    debug_frame: SectionSpec | None = None,
    return_setup: int = 0xBF00,
) -> UnwindMetadata:
    epilogue = _thumb(0xBF00, 0xB002, return_setup, 0xBD10)
    caller = _thumb(0xF7FF, 0xFF7E, 0xBD10)
    text = bytearray(_ROOT + 2 - _TEXT)
    text[: len(epilogue)] = epilogue
    text[_CALLER_START - _TEXT : _CALLER_START - _TEXT + len(caller)] = caller
    text[_ROOT - _TEXT :] = _thumb(0x4770)
    symbols = (
        SymbolSpec("teardown", _TEXT, len(epilogue), 2, thumb=True),
        SymbolSpec("caller", _CALLER_START, len(caller), 2, thumb=True),
        SymbolSpec("root", _ROOT, 2, 2, thumb=True),
    )
    sections = []
    exidx_address = 0x3000
    entries = bytearray()
    for start, instruction in ((_TEXT, epilogue_ehabi), (_CALLER_START, caller_ehabi)):
        if instruction is not None:
            prel31 = (start - (exidx_address + len(entries))) % 2**31
            entries.extend(_words(prel31, instruction))
    if entries:
        sections.append(
            SectionSpec(".ARM.exidx", exidx_address, bytes(entries), SHT_ARM_EXIDX)
        )
    if debug_frame is not None:
        sections.append(debug_frame)
    return UnwindMetadata.from_elf(
        _arm_image(bytes(text), sections=tuple(sections), symbols=symbols)
    )


def _walk(
    metadata: UnwindMetadata,
    *,
    pc: int = _MID_EPILOGUE,
    sp: int = _STACK,
    regs: Mapping[int, int] | None = None,
    read: Reader | None = None,
) -> UnwindResult:
    stack = _Memory({_STACK: _words(0x44, _RETURN, 0x55, _ROOT | 1)})
    return unwind_chain(
        SeedFrame(pc, sp, {} if regs is None else regs, root_pc=_ROOT),
        metadata,
        read=stack if read is None else read,
        stack_low=_STACK - 8,
        stack_high=_STACK + 0x20,
        allow_frame_pointer=False,
    )


def _assert_chain(
    result: UnwindResult,
    frames: tuple[UnwindFrame, ...],
    *,
    reason: str = "task-entry",
    complete: bool = True,
) -> None:
    method = frames[-1].method if len(frames) > 1 else "saved"
    assert result == UnwindResult(frames, reason, complete, False, "saved", method)


def _assert_epilogue_chain(
    result: UnwindResult, caller_method: Method = "ehabi"
) -> None:
    _assert_chain(
        result,
        (
            UnwindFrame(0, _MID_EPILOGUE, "seed"),
            UnwindFrame(
                1,
                _CALLER,
                "epilogue",
                _CALLER_LOOKUP,
                evidence=_evidence("armv7-m", 4, 2),
            ),
            UnwindFrame(2, _ROOT, caller_method, _ROOT),
        ),
    )


def test_ehabi_mid_epilogue_recovers_the_full_caller_chain() -> None:
    metadata = _chain_metadata()
    assert metadata.elf.section(".debug_frame") is None
    read = Mock(wraps=_Memory({_STACK: _words(0x44, _RETURN, 0x55, _ROOT | 1)}))
    _assert_epilogue_chain(_walk(metadata, read=read))
    assert read.call_args_list == [
        call(_STACK + offset, 4) for offset in (8, 12, 0, 4, 8, 12)
    ]


def test_ehabi_keeps_priority_when_epilogue_start_recovery_agrees() -> None:
    _assert_chain(
        _walk(_chain_metadata(), pc=_EPILOGUE_START, sp=_STACK - 8),
        (
            UnwindFrame(0, _EPILOGUE_START, "seed"),
            UnwindFrame(1, _CALLER, "ehabi", _CALLER_LOOKUP),
            UnwindFrame(2, _ROOT, "ehabi", _ROOT),
        ),
    )


@pytest.mark.parametrize(
    "instructions,failure",
    [
        pytest.param(_BODY_CFI, None, id="wrong-caller-sp"),
        pytest.param(b"\x0e\x40\x8e\x01", "cfi-stack-overflow", id="cfa-overflow"),
        pytest.param(
            b"\x0e\x18\x8e\x01", "cfi-memory-error", id="unreadable-return-slot"
        ),
    ],
)
def test_nonasync_debug_frame_yields_to_the_epilogue(
    instructions: bytes, failure: str | None
) -> None:
    debug_frame = _debug_frame((_TEXT, 8, instructions))
    metadata = _chain_metadata(debug_frame=debug_frame)
    (table,) = metadata.cfi_tables
    assert table.row_for(_MID_EPILOGUE) == table.row_for(_RETURN_INSTRUCTION)
    baseline = _chain_metadata(
        epilogue_ehabi=None, caller_ehabi=None, debug_frame=debug_frame
    )
    if failure is None:
        _assert_chain(
            _walk(baseline),
            (
                UnwindFrame(0, _MID_EPILOGUE, "seed"),
                UnwindFrame(1, _ROOT, "cfi", _ROOT),
            ),
        )
    else:
        _assert_chain(
            _walk(baseline),
            (UnwindFrame(0, _MID_EPILOGUE, "seed"),),
            reason=failure,
            complete=False,
        )
    _assert_epilogue_chain(_walk(metadata))


def test_nonasync_debug_frame_yields_when_only_the_caller_sp_disagrees() -> None:
    metadata = _chain_metadata(
        caller_ehabi=_FRAME_RELEASE_AND_POP,
        debug_frame=_debug_frame((_TEXT, 8, _BODY_CFI)),
    )
    read = Mock(
        wraps=_Memory({_STACK: _words(0x44, _RETURN, 0x55, _RETURN, 0x66, _ROOT | 1)})
    )
    _assert_epilogue_chain(_walk(metadata, read=read))
    assert read.call_args_list[-2:] == [call(_STACK + 16, 4), call(_STACK + 20, 4)]


@pytest.mark.parametrize(
    "instructions",
    [
        pytest.param(_BODY_CFI + b"\x46\x0e\x08", id="cfa-changes"),
        pytest.param(_BODY_CFI + b"\x46\x08\x0e", id="return-rule-changes"),
    ],
)
def test_per_pc_debug_frame_keeps_authority_over_an_epilogue_disagreement(
    instructions: bytes,
) -> None:
    metadata = _chain_metadata(debug_frame=_debug_frame((_TEXT, 8, instructions)))
    (table,) = metadata.cfi_tables
    at_stop, at_return = (
        table.row_for(_MID_EPILOGUE),
        table.row_for(_RETURN_INSTRUCTION),
    )
    assert at_stop is not None and at_return is not None and at_stop != at_return
    _assert_chain(
        _walk(metadata),
        (UnwindFrame(0, _MID_EPILOGUE, "seed"), UnwindFrame(1, _ROOT, "cfi", _ROOT)),
    )


def test_debug_frame_keeps_authority_when_cfa_and_return_match_the_epilogue() -> None:
    instructions = _BODY_CFI + b"\x44\x0e\x08"
    metadata = _chain_metadata(debug_frame=_debug_frame((_TEXT, 8, instructions)))
    _assert_chain(
        _walk(metadata),
        (
            UnwindFrame(0, _MID_EPILOGUE, "seed"),
            UnwindFrame(1, _CALLER, "cfi", _CALLER_LOOKUP),
            UnwindFrame(2, _ROOT, "ehabi", _ROOT),
        ),
    )


def test_clobbered_caller_saved_register_stays_unavailable_in_the_next_frame(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller_cfi = _AFTER_RELEASE_CFI + b"\x09\x04\x00"
    metadata = _chain_metadata(
        caller_ehabi=None,
        debug_frame=_debug_frame((_CALLER_START, 6, caller_cfi)),
        return_setup=0x2000,
    )
    evaluate = Mock(wraps=driver._unwind_cfi)
    monkeypatch.setattr(driver, "_unwind_cfi", evaluate)
    _assert_epilogue_chain(_walk(metadata, regs={0: 0xDEAD}), caller_method="cfi")
    assert evaluate.call_count == 1
    regs = evaluate.call_args.kwargs["regs"]
    assert 0 not in regs
    assert regs.unavailable == {0: "epilogue-register-unavailable"}
    assert (regs[4], regs[13], regs[15]) == (0x44, _STACK + 8, _CALLER)


def test_ordinary_call_return_frame_never_runs_epilogue_lookahead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    metadata = _chain_metadata()
    lookahead = Mock(wraps=unwind_arm_epilogue)
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lookahead)
    _assert_epilogue_chain(_walk(metadata))
    assert lookahead.call_count == 1
    assert lookahead.call_args.args == (metadata.elf, _MID_EPILOGUE)


@pytest.mark.parametrize(
    "instructions,reason",
    [
        pytest.param(1, "ehabi-cantunwind", id="cantunwind"),
        pytest.param(0x80B4B0B0, "ehabi-opcode-unsupported", id="unsupported-opcode"),
    ],
)
def test_fatal_ehabi_errors_prevent_epilogue_lookahead(
    monkeypatch: pytest.MonkeyPatch, instructions: int, reason: str
) -> None:
    lookahead = Mock(wraps=unwind_arm_epilogue)
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lookahead)
    _assert_chain(
        _walk(_chain_metadata(epilogue_ehabi=instructions)),
        (UnwindFrame(0, _MID_EPILOGUE, "seed"),),
        reason=reason,
        complete=False,
    )
    lookahead.assert_not_called()


@pytest.mark.parametrize(
    "instructions,reason",
    [
        pytest.param(
            b"\x10\x0e\x03\x51\x31\x22",
            "cfi-expression-register-location",
            id="register-location",
        ),
        pytest.param(
            b"\x05\x10\x01", "cfi-register-unsupported", id="unsupported-register"
        ),
    ],
)
def test_fatal_debug_frame_errors_prevent_epilogue_lookahead(
    monkeypatch: pytest.MonkeyPatch, instructions: bytes, reason: str
) -> None:
    lookahead = Mock(wraps=unwind_arm_epilogue)
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lookahead)
    metadata = _chain_metadata(
        epilogue_ehabi=0x8094B0B0,
        debug_frame=_debug_frame((_TEXT, 8, _AFTER_RELEASE_CFI + instructions)),
    )
    _assert_chain(
        _walk(metadata),
        (UnwindFrame(0, _MID_EPILOGUE, "seed"),),
        reason=reason,
        complete=False,
    )
    lookahead.assert_not_called()


@pytest.mark.parametrize("xlen", [32, 64])
def test_riscv_unwind_never_runs_arm_epilogue_lookahead(
    monkeypatch: pytest.MonkeyPatch, xlen: int
) -> None:
    attrs = attributes_blob(b"riscv", ((5, f"rv{xlen}imac"), (4, 16)))
    text = _words(0x00008067) + bytes(_ROOT - _TEXT)
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=xlen == 64,
            endian="little",
            machine=EM_RISCV,
            sections=(
                SectionSpec(".text", _TEXT, text, flags=SHF_ALLOC | SHF_EXECINSTR),
                SectionSpec(".riscv.attributes", 0, attrs, SHT_ATTRIBUTES),
            ),
            symbols=(
                SymbolSpec("teardown", _TEXT, 4, 2),
                SymbolSpec("root", _ROOT, 4, 2),
            ),
        )
    )
    assert elf is not None
    lookahead = Mock(wraps=unwind_arm_epilogue)
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lookahead)
    _assert_chain(
        _walk(UnwindMetadata.from_elf(elf), pc=_TEXT, regs={1: _ROOT}),
        (
            UnwindFrame(0, _TEXT, "seed"),
            UnwindFrame(
                1,
                _ROOT,
                "leaf",
                _ROOT,
                evidence=(
                    f"instruction leaf riscv{xlen} teardown [0x1000,0x1004) preserves SP and returns via r1",
                ),
            ),
        ),
    )
    lookahead.assert_not_called()


def test_epilogue_refuses_unsupported_endian_width_and_missing_symbols() -> None:
    image = _arm_image(_thumb(0xBD10))
    assert _prove(image, max_instructions=0) is None
    assert (
        unwind_arm_epilogue(
            image,
            _TEXT,
            sp=_STACK,
            regs={},
            read=_Memory({}),
            stack_low=_STACK,
            stack_high=_STACK + 0x100,
            endian="big",
        )
        is None
    )
    assert _prove(replace(image, endian="big")) is None
    assert _prove(image, offset=0x400) is None
    narrowed = replace(
        image,
        sections=(
            ElfSection(".text", _TEXT, b"\x10\xbd", SHF_ALLOC | SHF_EXECINSTR, 1),
            *image.sections[1:],
        ),
    )
    read = _Memory({_STACK: _words(0x44, _RETURN)})
    assert _prove(narrowed, read=read) is not None


def test_armv7a_epilogue_needs_a_symbol_instruction_state() -> None:
    a32 = _arm_image(_words(0xE12FFF1E), thumb=False)
    assert _prove(a32, regs={14: _CALLER}) == _expected_proof(
        "armv7-a", 0, 0, 1, _STACK, {14: _CALLER}, pc=_CALLER
    )
    unknown = replace(a32, symbols=(replace(a32.symbols[0], thumb=None),))
    assert _prove(unknown) is None


def test_non_armv7a_epilogue_refuses_an_a32_function_symbol() -> None:
    image = _arm_image(_thumb(0xBD10), arch=11)
    a32_symbol = replace(image, symbols=(replace(image.symbols[0], thumb=False),))
    assert _prove(a32_symbol) is None


def test_epilogue_requires_alignment_and_a_plausible_stack_pointer() -> None:
    thumb = _arm_image(_thumb(0xBD10))
    assert _prove(thumb, sp=0) is None
    assert _prove(thumb, sp=_STACK + 2) is None
    assert _prove(thumb, offset=1) is None
    a32 = _arm_image(_words(0xE12FFF1E), thumb=False)
    assert _prove(a32, offset=2) is None


def test_thumb_it_blocks_hide_a_truncated_covered_instruction() -> None:
    assert _prove(_arm_image(_thumb(0xBF08, 0xF000)), offset=2) is None


def test_thumb_it_blocks_hide_a_covered_instruction_that_straddles_the_pc() -> None:
    image = _arm_image(_thumb(0xBF08, 0xF3AF, 0x8000))
    assert _prove(image, offset=4) is None


def test_epilogue_scan_stops_at_unreadable_and_non_executable_addresses() -> None:
    assert _prove(_arm_image(_thumb(0xBF00) + b"\x00")) is None
    split = _arm_image(
        _thumb(0xBF00),
        sections=(
            SectionSpec(".gap", _TEXT + 2, _thumb(0xBF00)),
            SectionSpec(
                ".tail", _TEXT + 4, _thumb(0x4770), flags=SHF_ALLOC | SHF_EXECINSTR
            ),
        ),
        symbols=(SymbolSpec("teardown", _TEXT, 6, 2, thumb=True),),
    )
    assert _prove(split, regs={14: _CALLER}) is None


def test_bx_without_a_recovered_return_address_refuses_the_epilogue() -> None:
    image = _arm_image(_thumb(0x4770))
    assert _prove(image, regs={}) is None
    assert _prove(image, regs={14: 0}) is None


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(_thumb(0x4485), id="add-sp-rm"),
        pytest.param(_thumb(0xEA40, 0x0D00), id="orr-sp-rm"),
    ],
)
def test_sp_writes_without_a_constant_adjustment_refuse_the_epilogue(
    code: bytes,
) -> None:
    image = _arm_image(code + _thumb(0xBD10), arch=11)
    assert _prove(image, regs={0: _STACK}, read=_Memory({})) is None


def test_frame_pointer_offsets_that_are_not_additions_or_subtractions_refuse() -> None:
    image = _arm_image(_thumb(0xF047, 0x0D04, 0xBD10))
    assert (
        _prove(image, regs={7: _STACK + 16}, read=_Memory({_STACK: _words(_RETURN)}))
        is None
    )


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(_thumb(0xBC00), id="pop-empty-list"),
        pytest.param(_thumb(0xE8BD, 0x2010), id="ldmia-includes-sp"),
        pytest.param(_thumb(0xF854, 0x4B04), id="load-from-another-base"),
        pytest.param(_thumb(0xF85D, 0x4B01), id="advance-below-four"),
        pytest.param(_thumb(0xF85D, 0x4B00), id="advance-zero"),
        pytest.param(_thumb(0xE8B4, 0x8010), id="ldmia-from-another-base"),
        pytest.param(_thumb(0xF85D, 0xDB04), id="load-into-sp"),
    ],
)
def test_integer_pop_rejects_unsupported_lists_and_offsets(code: bytes) -> None:
    image = _arm_image(code + _thumb(0xBD10), arch=11)
    assert _prove(image, read=_Memory({_STACK: _words(0x44, _RETURN)})) is None


def test_a32_pre_indexed_ldr_marks_caller_saved_registers_clobbered() -> None:
    image = _arm_image(_words(0xE590C004, 0xE5900004, 0xE12FFF1E), thumb=False)
    assert _prove(image, regs={14: _CALLER}) == _expected_proof(
        "armv7-a", 0, 8, 3, _STACK, {14: _CALLER}, pc=_CALLER, clobbered=(0, 12)
    )


def test_thumb_it_blocks_hide_a_covered_instruction_the_span_cannot_complete() -> None:
    image = _arm_image(_thumb(0xBF04, 0xF3AF) + b"\x00")
    assert _prove(image, offset=4) is None


def test_non_arm_images_never_enter_the_arm_epilogue_simulator() -> None:
    attrs = attributes_blob(b"riscv", ((5, "rv32imac"), (4, 16)))
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=EM_RISCV,
            sections=(
                SectionSpec(
                    ".text", _TEXT, _words(0x00008067), flags=SHF_ALLOC | SHF_EXECINSTR
                ),
                SectionSpec(".riscv.attributes", 0, attrs, SHT_ATTRIBUTES),
            ),
            symbols=(SymbolSpec("teardown", _TEXT, 4, 2),),
        )
    )
    assert elf is not None
    assert (
        unwind_arm_epilogue(
            elf,
            _TEXT,
            sp=_STACK,
            regs={1: _CALLER},
            read=_Memory({}),
            stack_low=_STACK,
            stack_high=_STACK + 0x100,
            endian="little",
        )
        is None
    )


def test_instruction_limit_counts_a_single_instruction_epilogue() -> None:
    image = _arm_image(_thumb(0x4770))
    assert _prove(image, regs={14: _RETURN}, max_instructions=1) == _expected_proof(
        "armv7-m", 0, 0, 1, _STACK, {14: _RETURN}, pc=_RETURN
    )


def test_little_endian_stack_order_refuses_a_big_endian_image() -> None:
    attrs = attributes_blob(b"aeabi", ((6, 11), (7, "M")), "big")
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="big",
            machine=EM_ARM,
            sections=(
                SectionSpec(
                    ".text",
                    _TEXT,
                    _thumb(0xBD10, 0xBF00),
                    flags=SHF_ALLOC | SHF_EXECINSTR,
                ),
                SectionSpec(".ARM.attributes", 0, attrs, SHT_ATTRIBUTES),
            ),
            symbols=(SymbolSpec("teardown", _TEXT, 4, 2, thumb=True),),
        )
    )
    assert elf is not None
    assert (
        unwind_arm_epilogue(
            elf,
            _TEXT,
            sp=_STACK,
            regs={},
            read=_Memory({_STACK: _words(0x44, _RETURN)}),
            stack_low=_STACK,
            stack_high=_STACK + 0x100,
            endian="little",
        )
        is None
    )


def test_thumb_bytes_on_a_riscv_image_never_prove_an_arm_epilogue() -> None:
    attrs = attributes_blob(b"riscv", ((5, "rv32imac"), (4, 16)))
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=EM_RISCV,
            sections=(
                SectionSpec(
                    ".text", _TEXT, _thumb(0xBD10), flags=SHF_ALLOC | SHF_EXECINSTR
                ),
                SectionSpec(".riscv.attributes", 0, attrs, SHT_ATTRIBUTES),
            ),
            symbols=(SymbolSpec("teardown", _TEXT, 2, 2),),
        )
    )
    assert elf is not None
    assert _prove(elf, read=_Memory({_STACK: _words(0x44, _RETURN)})) is None


def test_symbol_span_must_be_code_through_its_last_byte() -> None:
    image = _arm_image(
        _thumb(0x4770, 0xBF00),
        symbols=(SymbolSpec("teardown", _TEXT, 5, 2, thumb=True),),
    )
    assert _prove(image, regs={14: _CALLER}) is None


def test_armv7a_thumb_symbol_selects_the_thumb_decoder() -> None:
    image = _arm_image(
        _thumb(0xBD10),
        thumb=False,
        symbols=(SymbolSpec("teardown", _TEXT, 2, 2, thumb=True),),
    )
    assert _prove(image, read=_Memory({_STACK: _words(0x44, _RETURN)})) == (
        _expected_proof("armv7-a", 0, 0, 1, _STACK + 8, {4: 0x44})
    )


def test_a32_symbol_start_must_be_four_byte_aligned() -> None:
    image = _arm_image(
        b"\x00\x00\x00\x00" + _words(0xE12FFF1E) + b"\x00\x00\x00\x00",
        thumb=False,
        symbols=(SymbolSpec("teardown", _TEXT + 2, 10, 2, thumb=False),),
    )
    assert _prove(image, offset=4, regs={14: _CALLER}) is None


def test_odd_thumb_pc_cannot_decode_a_hidden_epilogue() -> None:
    image = _arm_image(_thumb(0xBF00, 0xBF00, 0x1000, 0x00BD), arch=11)
    assert (
        _prove(image, offset=5, read=_Memory({_STACK: _words(0x44, _RETURN)})) is None
    )


@pytest.mark.parametrize(
    "low,high",
    [
        pytest.param(_STACK + 8, _STACK + 0x100, id="below-low"),
        pytest.param(_STACK - 0x100, _STACK - 8, id="above-high"),
    ],
)
def test_entry_stack_pointer_must_lie_inside_the_bounds(low: int, high: int) -> None:
    image = _arm_image(_thumb(0x4770))
    assert _prove(image, regs={14: _RETURN}, low=low, high=high) is None


@pytest.mark.parametrize(
    "sp",
    [
        pytest.param(0, id="zero"),
        pytest.param(2**32, id="past-4g"),
        pytest.param(2**32 + 4, id="past-4g-plus-a-word"),
    ],
)
def test_stack_pointer_must_be_a_plausible_word_address(sp: int) -> None:
    image = _arm_image(_thumb(0x4770))
    assert _prove(image, sp=sp, regs={14: _RETURN}, low=None, high=None) is None


def test_frame_pointer_release_with_a_zero_immediate_keeps_the_stack_pointer() -> None:
    image = _arm_image(_thumb(0xF107, 0x0D00, 0xBD10))
    assert _prove(
        image, regs={7: _STACK}, read=_Memory({_STACK: _words(0x44, _RETURN)})
    ) == _expected_proof("armv7-m", 0, 4, 2, _STACK + 8, {7: _STACK, 4: 0x44})


def test_frame_pointer_release_with_a_plain_add_restores_the_stack_pointer() -> None:
    image = _arm_image(_thumb(0xF107, 0x0D08, 0xBD10))
    restored = _Memory({_STACK + 16: _words(0x44, _RETURN)})
    assert _prove(image, regs={7: _STACK + 8}, read=restored) == _expected_proof(
        "armv7-m", 0, 4, 2, _STACK + 24, {7: _STACK + 8, 4: 0x44}
    )


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(_thumb(0xB000), id="add-sp-immediate"),
        pytest.param(_thumb(0xF10D, 0x0D00), id="add-sp-sp-immediate"),
    ],
)
def test_thumb_zero_immediate_stack_adjustments_refuse_the_epilogue(
    code: bytes,
) -> None:
    image = _arm_image(code + _thumb(0xBD10), arch=11)
    assert _prove(image, read=_Memory({_STACK: _words(0x44, _RETURN)})) is None


def test_thumb_sp_write_from_a_non_frame_pointer_refuses_the_epilogue() -> None:
    image = _arm_image(_thumb(0x46A5, 0xBD10))
    read = _Memory({_STACK + 8: _words(0x44, _RETURN)})
    assert _prove(image, regs={4: _STACK + 8}, read=read) is None


def test_frame_pointer_release_below_the_current_stack_pointer_refuses() -> None:
    image = _arm_image(_thumb(0xF1A7, 0x0D08, 0xBD10))
    lowered = _Memory({_STACK - 16: _words(0x44, _RETURN)})
    assert (
        _prove(image, regs={7: _STACK - 8}, read=lowered, low=None, high=None) is None
    )


def test_frame_pointer_release_above_the_stack_high_bound_refuses() -> None:
    image = _arm_image(_thumb(0xF107, 0x0D08, 0x4770))
    assert (
        _prove(image, regs={7: _STACK + 0x100, 14: _CALLER}, high=_STACK + 0x100)
        is None
    )


def test_vldmia_single_precision_register_advances_four_bytes() -> None:
    image = _arm_image(_thumb(0xECBD, 0x0A01, 0xBD10))
    assert _prove(
        image, read=_Memory({_STACK + 4: _words(0x44, _RETURN)})
    ) == _expected_proof("armv7-m", 0, 4, 2, _STACK + 12, {4: 0x44})


def test_vldmia_advance_beyond_the_stack_high_bound_refuses() -> None:
    image = _arm_image(_thumb(0xECBD, 0x8B08, 0x4770))
    assert _prove(image, regs={14: _RETURN}, high=_STACK + 16) is None


def test_popped_return_address_of_one_is_a_proof() -> None:
    image = _arm_image(_thumb(0xBD10))
    assert _prove(image, read=_Memory({_STACK: _words(0x44, 1)})) == _expected_proof(
        "armv7-m", 0, 0, 1, _STACK + 8, {4: 0x44}, pc=1
    )


def test_pop_restores_a_previously_clobbered_register() -> None:
    image = _arm_image(_thumb(0x2000, 0xBD01))
    assert _prove(image, read=_Memory({_STACK: _words(0x44, _RETURN)})) == (
        _expected_proof("armv7-m", 0, 2, 2, _STACK + 8, {0: 0x44})
    )


def test_move_from_an_unavailable_register_marks_the_copy_clobbered() -> None:
    image = _arm_image(_thumb(0xEA4F, 0x0004, 0x4770), arch=11)
    assert _prove(image, regs={14: _RETURN}, read=_Memory({})) == _expected_proof(
        "armv6-m", 0, 4, 2, _STACK, {14: _RETURN}, clobbered=(0,)
    )


def test_move_from_a_popped_register_keeps_the_branch_target() -> None:
    image = _arm_image(_thumb(0xBC10, 0x4620, 0x4700), arch=11)
    assert _prove(image, read=_Memory({_STACK: _words(_RETURN)})) == _expected_proof(
        "armv6-m", 0, 4, 3, _STACK + 4, {4: _RETURN, 0: _RETURN}, pc=_RETURN
    )


def test_a32_moves_from_the_live_stack_pointer_keep_their_source() -> None:
    image = _arm_image(_words(0xE1A0400D, 0xE1A0500D, 0xE12FFF1E), thumb=False)
    assert _prove(image, regs={14: _CALLER}, read=_Memory({})) == _expected_proof(
        "armv7-a", 0, 8, 3, _STACK, {4: _STACK, 5: _STACK, 14: _CALLER}, pc=_CALLER
    )


@pytest.mark.parametrize(
    "register,pop,branch",
    [
        pytest.param(0, 0xBC01, 0x4700, id="r0"),
        pytest.param(1, 0xBC02, 0x4708, id="r1"),
        pytest.param(2, 0xBC04, 0x4710, id="r2"),
    ],
)
def test_bx_through_a_popped_low_register_returns(
    register: int, pop: int, branch: int
) -> None:
    image = _arm_image(_thumb(pop, branch), arch=11)
    assert _prove(image, read=_Memory({_STACK: _words(_RETURN)})) == _expected_proof(
        "armv6-m", 0, 2, 2, _STACK + 4, {register: _RETURN}, pc=_RETURN
    )


def test_bx_through_a_popped_high_register_refuses_the_epilogue() -> None:
    image = _arm_image(_thumb(0xE8BD, 0x0100, 0x4740), arch=11)
    assert _prove(image, read=_Memory({_STACK: _words(_RETURN)})) is None


def test_a32_post_indexed_load_with_zero_advance_refuses_the_epilogue() -> None:
    image = _arm_image(_words(0xE49D4000, 0xE12FFF1E), thumb=False)
    assert (
        _prove(image, regs={14: _CALLER}, read=_Memory({_STACK: _words(0x44)})) is None
    )


def test_it_block_with_a_non_power_of_two_mask_hides_a_straddling_instruction() -> None:
    image = _arm_image(_thumb(0xBF00, 0xBF0C, 0xBF00, 0xF85D, 0xBD10), arch=11)
    assert (
        _prove(image, offset=8, read=_Memory({_STACK: _words(0x44, _RETURN)})) is None
    )


def test_it_probe_window_covers_the_fourteen_bytes_before_the_pc() -> None:
    image = _arm_image(
        _thumb(0xBF00, 0xBF01, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0xF3AF, 0x8000, 0xBD10),
        arch=11,
    )
    assert (
        _prove(image, offset=16, read=_Memory({_STACK: _words(0x44, _RETURN)})) is None
    )


def test_it_probes_only_halfword_aligned_addresses() -> None:
    image = _arm_image(_thumb(0xBF00, 0xBF00, 0x0400, 0x00BF, 0xBD10), arch=11)
    assert _prove(
        image, offset=8, read=_Memory({_STACK: _words(0x44, _RETURN)})
    ) == _expected_proof("armv6-m", 8, 8, 1, _STACK + 8, {4: 0x44})
