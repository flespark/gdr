"""Promoted deterministic unwind regressions for armv7em-fpu-Os."""

from __future__ import annotations

import base64
import struct
import zlib

from core.backtrace.unwind import (
    SeedFrame,
    UnwindMetadata,
    _is_arm_ehabi_pre_prologue,
    unwind_chain,
)
from core.elf import ElfImage
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_ARM_EXIDX,
    SHT_ATTRIBUTES,
    SHT_PROGBITS,
    STT_OBJECT,
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)


def _unpack(payload: str) -> bytes:
    return zlib.decompress(base64.b64decode(payload.encode("ascii")))


_OS_TEXT_PAYLOAD = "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"
_OS_EXTAB_PAYLOAD = "eNprOMnYyNDCsZEBCJqR2BwbGRs3bGBoQWcDAEPRDFI="
_OS_EXIDX_PAYLOAD = "eNotkDFLw0AYhmMbIbh0lwxO4tChUwcp1p/gLI4dHBwcxEm8d3B0cBC6FClOqY02FgeH4m9wLI5OjSbttQWpFnp+lzfDx8Pz3st93A1HRkVRhM+MAc5io7reM65j608YxsyTmL1F7ntfwl4B95ZhEZVvnh8IL4xRLSGE1UTu22jiJuF5IHSuCthOuecoZX6c8QGXGdu4TbnnTtiR3lve+8jYgc7dH7O3P6YfWj762JwYteY4zrswCopoaPZeNPOB5j4t7J33MZgyfxV267vYmtF3Zuw1cvfnRoWlPtpz+34P5R/mNWFYl3/4pS/+7DtdeEu6u7T/tA53xbwsPJGpyJzK1Fbs/QMQNezr"
_OS_ATTRS_PAYLOAD = (
    "eNpzNGRgYEhMTUzKZGBUBzJZzV11fRnYeNl9OZm42IRYRBhFGcWZJRilGKUZZRjlWJQYAaXNBRc="
)
_OS_DEBUG_FRAME_PAYLOAD = "eNp1Ur1v00AUP/vuna+Oc4qQhSxkoQhFyAMDAxNiaBxTECxJm6ZsoA4VQkzMDEjxR1Kkqqo6dqo6dOzUPwAxIIQQA38NC7yzn+M0CpaS0+/j/fx873mMsb/4WMz+qL0281j1CMaUjWeNJeIOnj7h24hv4dnXKrWPrAUfIf92ifdW8o3vDf6O0dfFMyZfSPwV8X0dTGUKmch5YfQu6b9QH5d13VRlTi4LmIk5P6x7MJ6exVS40oPhN5F36ZsMfkE4IDy2bnzT1s+vepF5gNqdpcy630/I32v4p64pGrRYj/Rz1N+X/T5MNzKVO4WcwVwc8s/o/qB7tU/bTJ2WviiVGeSi4DN0vHZ1ELeo59U5XVqMXWBdZL6Z8A+7uh/sZ4r1ie7AUMCI78uhHGnFEvJ1OVPnjW+gIxi6MNqAbQU7Dowl7AJMBOxx+7mcyD05lrtyW+5QjJlzmfMFc/bLHL+ZVqI3B23nQPtxu029G29PVLMNCCeI87K2c2Q9c7Xot8p7Ndp31J6s2YN193CFi6qAKZ+yDQ4R362yU5HxvJ6Z0R6TFmuRWolbDizB/3W76nHGXsHNXQ+IfwfV3eM7piLl2f/6G6L3BJrdM/gMsbeELxFr6t/g60WPHiU33t+o3V/Cf6jWJ6wkUw9W9t/wj2S1qxHhCeJv5TvC1MlkDoWY8TlW9PWxZb90dRi3/gGQSY5w"
_OS_VFP_STACK_PAYLOAD = "eNpbuhQBEpkZOJYSAZ6zYFeXzAARZwTSAOlBMDw="


def _promoted_symbols() -> tuple[SymbolSpec, ...]:
    """Every sized function of the promoted armv7em-fpu-Os corpus snapshot."""
    return (
        SymbolSpec("fuzz_root_sentinel", 0x8000000, 4, 2, thumb=True),
        SymbolSpec("abort", 0x8000004, 2, 2, thumb=True),
        SymbolSpec("memset", 0x8000006, 16, 2, thumb=True),
        SymbolSpec("memcpy", 0x8000016, 18, 2, thumb=True),
        SymbolSpec("fuzz_entry", 0x8000028, 104, 2, thumb=True),
        SymbolSpec("shrink_callee_leaf", 0x8000090, 32, 2, thumb=True),
        SymbolSpec("shrink_callee_mid", 0x80000B0, 32, 2, thumb=True),
        SymbolSpec("fuzz_shrink_wrap_branch", 0x80000D0, 84, 2, thumb=True),
        SymbolSpec("tail_terminal", 0x8000124, 28, 2, thumb=True),
        SymbolSpec("tail_step2", 0x8000140, 10, 2, thumb=True),
        SymbolSpec("tail_step1", 0x800014A, 10, 2, thumb=True),
        SymbolSpec("fuzz_tail_entry", 0x8000154, 18, 2, thumb=True),
        SymbolSpec("recurse_b", 0x8000166, 26, 2, thumb=True),
        SymbolSpec("recurse_a", 0x8000180, 34, 2, thumb=True),
        SymbolSpec("save_restore_stress", 0x80001A2, 108, 2, thumb=True),
        SymbolSpec("fuzz_shrink_wrap_entry", 0x800020E, 148, 2, thumb=True),
        SymbolSpec("vla_callee", 0x80002A4, 40, 2, thumb=True),
        SymbolSpec("vfp_callee_inner", 0x80002CC, 84, 2, thumb=True),
        SymbolSpec("fuzz_vfp_callee_save", 0x8000320, 162, 2, thumb=True),
        SymbolSpec("fuzz_vla_align", 0x80003C2, 98, 2, thumb=True),
        SymbolSpec("cold_rare_handler.constprop.0", 0x8000424, 32, 2, thumb=True),
        SymbolSpec("fuzz_cold_switch", 0x8000444, 134, 2, thumb=True),
        SymbolSpec("fuzz_vfp_vla_entry", 0x80004CA, 60, 2, thumb=True),
        SymbolSpec("lto_static_stage_a", 0x8000508, 20, 2, thumb=True),
        SymbolSpec("lto_static_stage_b", 0x800051C, 30, 2, thumb=True),
        SymbolSpec("fuzz_lto_dispatch", 0x800053A, 30, 2, thumb=True),
        SymbolSpec("lto_local_leaf", 0x8000558, 18, 2, thumb=True),
        SymbolSpec("fuzz_lto_entry", 0x800056A, 40, 2, thumb=True),
        SymbolSpec("slice_list_init", 0x8000592, 10, 2, thumb=True),
        SymbolSpec("slice_list_insert_after", 0x800059C, 12, 2, thumb=True),
        SymbolSpec("slice_list_remove", 0x80005A8, 14, 2, thumb=True),
        SymbolSpec("slice_list_walk", 0x80005B6, 30, 2, thumb=True),
        SymbolSpec("slice_ring_pop", 0x80005D4, 38, 2, thumb=True),
        SymbolSpec("slice_pool_free.constprop.0", 0x80005FA, 14, 2, thumb=True),
        SymbolSpec("slice_pool_alloc.constprop.0", 0x8000608, 44, 2, thumb=True),
        SymbolSpec("slice_ring_push.isra.0", 0x8000634, 34, 2, thumb=True),
        SymbolSpec("fuzz_rtos_slices_entry", 0x8000656, 200, 2, thumb=True),
        SymbolSpec("fuzz_asm_scalar_leaf", 0x8000720, 12, 2, thumb=True),
        SymbolSpec("fuzz_asm_nonscalar_leaf", 0x800072C, 10, 2, thumb=True),
        SymbolSpec("selfrel_offset31", 0x8000738, 18, 2, thumb=True),
        SymbolSpec("search_EIT_table", 0x800074C, 102, 2, thumb=True),
        SymbolSpec("__gnu_unwind_get_pr_addr", 0x80007B4, 40, 2, thumb=True),
        SymbolSpec("get_eit_entry", 0x80007DC, 156, 2, thumb=True),
        SymbolSpec("restore_non_core_regs", 0x8000878, 88, 2, thumb=True),
        SymbolSpec(
            "_Unwind_decode_typeinfo_ptr.constprop.0", 0x80008D0, 10, 2, thumb=True
        ),
        SymbolSpec("_Unwind_DebugHook", 0x80008DC, 2, 2, thumb=True),
        SymbolSpec("unwind_phase2", 0x80008E0, 58, 2, thumb=True),
        SymbolSpec("unwind_phase2_forced", 0x800091C, 212, 2, thumb=True),
        SymbolSpec("_Unwind_GetCFA", 0x80009F0, 4, 2, thumb=True),
        SymbolSpec("__gnu_Unwind_RaiseException", 0x80009F4, 110, 2, thumb=True),
        SymbolSpec("__gnu_Unwind_ForcedUnwind", 0x8000A64, 16, 2, thumb=True),
        SymbolSpec("__gnu_Unwind_Resume", 0x8000A74, 68, 2, thumb=True),
        SymbolSpec("__gnu_Unwind_Resume_or_Rethrow", 0x8000AB8, 18, 2, thumb=True),
        SymbolSpec("_Unwind_Complete", 0x8000ACC, 2, 2, thumb=True),
        SymbolSpec("_Unwind_DeleteException", 0x8000AD0, 12, 2, thumb=True),
        SymbolSpec("_Unwind_VRS_Get", 0x8000ADC, 52, 2, thumb=True),
        SymbolSpec("_Unwind_GetGR", 0x8000B10, 24, 2, thumb=True),
        SymbolSpec("_Unwind_VRS_Set", 0x8000B28, 52, 2, thumb=True),
        SymbolSpec("_Unwind_SetGR", 0x8000B5C, 28, 2, thumb=True),
        SymbolSpec("__gnu_Unwind_Backtrace", 0x8000B78, 140, 2, thumb=True),
        SymbolSpec("__gnu_unwind_pr_common", 0x8000C04, 660, 2, thumb=True),
        SymbolSpec("__aeabi_unwind_cpp_pr0", 0x8000E98, 6, 2, thumb=True),
        SymbolSpec("__aeabi_unwind_cpp_pr1", 0x8000EA0, 6, 2, thumb=True),
        SymbolSpec("__aeabi_unwind_cpp_pr2", 0x8000EA8, 6, 2, thumb=True),
        SymbolSpec("_Unwind_VRS_Pop", 0x8000EB0, 762, 2, thumb=True),
        SymbolSpec("__restore_core_regs", 0x80011AC, 24, 2, thumb=True),
        SymbolSpec("restore_core_regs", 0x80011AC, 24, 2, thumb=True),
        SymbolSpec("___Unwind_RaiseException", 0x80012A4, 32, 2, thumb=True),
        SymbolSpec("_Unwind_RaiseException", 0x80012A4, 32, 2, thumb=True),
        SymbolSpec("___Unwind_Resume", 0x80012C4, 32, 2, thumb=True),
        SymbolSpec("_Unwind_Resume", 0x80012C4, 32, 2, thumb=True),
        SymbolSpec("_Unwind_Resume_or_Rethrow", 0x80012E4, 32, 2, thumb=True),
        SymbolSpec("___Unwind_Resume_or_Rethrow", 0x80012E4, 32, 2, thumb=True),
        SymbolSpec("___Unwind_ForcedUnwind", 0x8001304, 32, 2, thumb=True),
        SymbolSpec("_Unwind_ForcedUnwind", 0x8001304, 32, 2, thumb=True),
        SymbolSpec("_Unwind_Backtrace", 0x8001324, 32, 2, thumb=True),
        SymbolSpec("___Unwind_Backtrace", 0x8001324, 32, 2, thumb=True),
        SymbolSpec("next_unwind_byte", 0x8001344, 56, 2, thumb=True),
        SymbolSpec("_Unwind_GetGR.constprop.0", 0x800137C, 24, 2, thumb=True),
        SymbolSpec("unwind_UCB_from_context", 0x8001394, 4, 2, thumb=True),
        SymbolSpec("__gnu_unwind_execute", 0x8001398, 776, 2, thumb=True),
        SymbolSpec("__gnu_unwind_frame", 0x80016A0, 46, 2, thumb=True),
        SymbolSpec("_Unwind_GetRegionStart", 0x80016D0, 10, 2, thumb=True),
        SymbolSpec("_Unwind_GetLanguageSpecificData", 0x80016DC, 18, 2, thumb=True),
        SymbolSpec("_Unwind_GetDataRelBase", 0x80016F0, 6, 2, thumb=True),
        SymbolSpec("_Unwind_GetTextRelBase", 0x80016F6, 6, 2, thumb=True),
    )


def _promoted_elf(*, debug_frame: bool) -> ElfImage:
    """Build the promoted armv7em-fpu-Os snapshot with or without .debug_frame."""
    sections = (
        SectionSpec(
            ".text",
            0x8000000,
            _unpack(_OS_TEXT_PAYLOAD),
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
        ),
        SectionSpec(
            ".ARM.extab",
            0x80016FC,
            _unpack(_OS_EXTAB_PAYLOAD),
            SHT_PROGBITS,
            SHF_ALLOC,
        ),
        SectionSpec(
            ".ARM.exidx",
            0x800172C,
            _unpack(_OS_EXIDX_PAYLOAD),
            SHT_ARM_EXIDX,
            SHF_ALLOC | 0x80,
        ),
        SectionSpec(
            ".ARM.attributes", 0x0, _unpack(_OS_ATTRS_PAYLOAD), SHT_ATTRIBUTES, 0
        ),
    )
    if debug_frame:
        sections = (
            *sections,
            SectionSpec(
                ".debug_frame", 0x0, _unpack(_OS_DEBUG_FRAME_PAYLOAD), SHT_PROGBITS, 0
            ),
        )
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=sections,
        symbols=_promoted_symbols(),
        flags=0x5000400,
        gnu_eh_frame=False,
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    return elf


def _stack_reader(base: int, data: bytes):
    def _read(addr: int, size: int) -> bytes | None:
        if addr < base or addr + size > base + len(data):
            return None
        offset = addr - base
        return data[offset : offset + size]

    return _read


def _lto_dispatch_seed(sp: int) -> SeedFrame:
    """Halt at fuzz_lto_dispatch+0x2 after its lsls, on the unexecuted push."""
    return SeedFrame(
        pc=0x800053C,
        sp=sp,
        regs={
            0: 0x0,
            1: 0x0,
            2: 0x0,
            3: 0x0,
            4: 0x0,
            5: 0x0,
            6: 0x0,
            7: 0x0,
            8: 0x0,
            9: 0x0,
            10: 0x0,
            11: 0x0,
            12: 0x0,
            13: sp,
            14: 0x800057F,
            15: 0x800053C,
        },
        source="live",
        root_pc=0x8000000,
        root_reason="task-entry",
    )


def test_armv7em_fpu_os_vfp_callee_save_unwind() -> None:
    """Verify optimized unwinding on promoted snapshot a5bb1b390697f842."""
    metadata = UnwindMetadata.from_elf(_promoted_elf(debug_frame=True))

    stack_base = 0x2000FFA8
    stack_bytes = _unpack(_OS_VFP_STACK_PAYLOAD)

    seed = SeedFrame(
        pc=0x80002EC,
        sp=0x2000FFA8,
        regs={
            0: 0x0,
            1: 0x0,
            2: 0x0,
            3: 0x0,
            4: 0x0,
            5: 0x0,
            6: 0x0,
            7: 0x0,
            8: 0x0,
            9: 0x0,
            10: 0x0,
            11: 0x0,
            12: 0x0,
            13: 0x2000FFA8,
            14: 0x8000361,
            15: 0x80002EC,
        },
        source="live",
        root_pc=0x8000000,
        root_reason="task-entry",
    )
    result = unwind_chain(
        seed,
        metadata,
        read=_stack_reader(stack_base, stack_bytes),
        stack_low=0x20000000,
        stack_high=0x20010000,
        allow_frame_pointer=True,
    )
    assert result.complete is True
    assert result.stop_reason == "task-entry"
    assert tuple(frame.pc for frame in result.frames) == (
        0x80002EC,
        0x8000360,
        0x80004E6,
        0x8000062,
        0x8000000,
    )


def test_armv7em_fpu_os_ehabi_only_pre_prologue_push_stop_fails_closed() -> None:
    """An EHABI-only stop on the unexecuted push never shifts SP by +4."""
    metadata = UnwindMetadata.from_elf(_promoted_elf(debug_frame=False))

    stack_base = 0x2000FFA8
    result = unwind_chain(
        _lto_dispatch_seed(stack_base),
        metadata,
        read=_stack_reader(stack_base, bytes(0x40)),
        stack_low=0x20000000,
        stack_high=0x20010000,
        allow_frame_pointer=True,
    )
    assert result.complete is False
    assert result.stop_reason == "ehabi-prologue-unexecuted"
    assert [(frame.index, frame.pc, frame.method) for frame in result.frames] == [
        (0, 0x800053C, "seed"),
    ]


def test_armv7em_fpu_os_debug_frame_pre_prologue_push_stop_unwinds_callers() -> None:
    """Per-PC DWARF CFI recovers the callers an EHABI-only image cannot."""
    metadata = UnwindMetadata.from_elf(_promoted_elf(debug_frame=True))

    stack_base = 0x2000FFA8
    stack_bytes = bytearray(0x40)
    stack_bytes[0x0C:0x10] = struct.pack("<I", 0x08000001)
    result = unwind_chain(
        _lto_dispatch_seed(stack_base),
        metadata,
        read=_stack_reader(stack_base, bytes(stack_bytes)),
        stack_low=0x20000000,
        stack_high=0x20010000,
        allow_frame_pointer=True,
    )
    assert result.complete is True
    assert result.stop_reason == "task-entry"
    assert [(frame.index, frame.pc, frame.method) for frame in result.frames] == [
        (0, 0x800053C, "seed"),
        (1, 0x800057E, "cfi"),
        (2, 0x8000000, "ehabi"),
    ]


def _span_elf(
    code: bytes, *, thumb: bool = True, anchors: tuple[tuple[str, int], ...] = ()
) -> ElfImage:
    """One synthetic sized function with optional mapping anchors."""
    attrs = attributes_blob(b"aeabi", ((5, "7E-M"), (6, 10), (7, "M")))
    symbols = [SymbolSpec("fn", 0x1000, len(code), 2, thumb=thumb)]
    symbols.extend(
        SymbolSpec(name, address, 0, 2, info=STT_OBJECT) for name, address in anchors
    )
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(
                    ".text", 0x1000, code, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
                ),
                SectionSpec(".ARM.attributes", 0, attrs, SHT_ATTRIBUTES),
            ),
            symbols=tuple(symbols),
        )
    )
    assert elf is not None
    return elf


def test_is_arm_ehabi_pre_prologue_bounds_anchors_and_instruction_modes() -> None:
    """Only bounded straight-line SP/LR-preserving spans qualify as pre-prologue."""
    elf = _promoted_elf(debug_frame=False)
    dispatch = elf.function_containing(0x800053C)
    assert dispatch is not None and dispatch.name == "fuzz_lto_dispatch"
    assert _is_arm_ehabi_pre_prologue(elf, dispatch, 0x800053A) is True
    assert _is_arm_ehabi_pre_prologue(elf, dispatch, 0x800053C) is True
    assert _is_arm_ehabi_pre_prologue(elf, dispatch, 0x800053E) is False
    assert _is_arm_ehabi_pre_prologue(elf, dispatch, 0x8000542) is False

    scalars = _span_elf(b"\x00\x20" * 12)
    fn = scalars.function_containing(0x1000)
    assert fn is not None
    assert _is_arm_ehabi_pre_prologue(scalars, fn, 0x1000) is True
    assert _is_arm_ehabi_pre_prologue(scalars, fn, 0x1010) is True
    assert _is_arm_ehabi_pre_prologue(scalars, fn, 0x1012) is False
    assert _is_arm_ehabi_pre_prologue(scalars, fn, 0x101A) is False

    anchored = _span_elf(b"\x00\x20" * 12, anchors=(("$d", 0x1008),))
    fn_anchored = anchored.function_containing(0x1000)
    assert fn_anchored is not None
    assert _is_arm_ehabi_pre_prologue(anchored, fn_anchored, 0x1008) is True
    assert _is_arm_ehabi_pre_prologue(anchored, fn_anchored, 0x100A) is False

    arm_state = _span_elf(struct.pack("<II", 0xE3A00000, 0x13A00000), thumb=False)
    fn_a32 = arm_state.function_containing(0x1000)
    assert fn_a32 is not None
    assert _is_arm_ehabi_pre_prologue(arm_state, fn_a32, 0x1004) is True
    assert _is_arm_ehabi_pre_prologue(arm_state, fn_a32, 0x1008) is False
