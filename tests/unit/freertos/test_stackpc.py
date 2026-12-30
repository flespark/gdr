"""Unit tests for the FreeRTOS saved-PC decoder (pure: memory and symbols injected).

The attribute tests use the real ``.ARM.attributes`` bytes of the two Cortex-M
fixtures, so the ``Tag_File`` regression is pinned to real input, not to a
hand-made string. The proof tests inject synthetic memory, so they run without a
GDB session.
"""

from __future__ import annotations

import struct

from core.stack_frame_parser import SavedStackContext, StackContextSelection
from freertos.backtrace.unwind import (
    ARMV6M_INTEGER,
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
    ARMV8M_MAINLINE_SMP_FPU,
    ARMV8M_MAINLINE_SMP_INTEGER,
    RISCV64_INTEGER,
)
from freertos.stackpc import (
    SavedPcLayout,
    decode_saved_pc,
    pc_layout,
    saved_pc_layout_for_task,
)

# Real build-attribute sections of the fixtures (Tag_CPU_name is 7-M and 8-M.MAIN).
M3_ATTRIBUTES = bytes.fromhex(
    "41 2a 00 00 00 61 65 61 62 69 00 01 20 00 00 00 05 37 2d 4d 00 06 0a 07 4d 09 02 12 04 14 01 15 01 17 03 18 01 1a 01 1e 01 22 01"
)
M33_ATTRIBUTES = bytes.fromhex(
    "41 31 00 00 00 61 65 61 62 69 00 01 27 00 00 00 05 38 2d 4d 2e 4d 41 49 4e 00 06 11 07 4d 09 03 12 04 14 01 15 01 17 03 18 01 1a 01 1e 01 22 01 2e 01"
)
M0_ATTRIBUTES = bytes.fromhex(
    "41 2a 00 00 00 61 65 61 62 69 00 01 20 00 00 00 05 36 2d 4d 00 06 0c 07 4d 09 02 12 04 14 01 15 01 17 03 18 01 1a 01 1e 01 22 01"
)


def test_last_pc_layout_is_projected_from_the_saved_context():
    context = SavedStackContext(
        profile_id="test/arm",
        pointer_size=4,
        registers=((4, 0),),
        pc_offset=56,
        lr_offset=52,
        status_offset=60,
        sp_offset=64,
        context_span=(0, 64),
        validation="live",
    )
    assert pc_layout(context) == SavedPcLayout(56, 4, 60)


def test_verified_pc_profiles_are_projected_with_mpu_and_smp_slots():
    assert pc_layout(ARMV6M_INTEGER) == SavedPcLayout(60, 4, 64)
    assert pc_layout(ARMV8M_MAINLINE_SMP_INTEGER) == SavedPcLayout(64, 4, 68)


class _Memory:
    """Sparse target memory: a read outside what was written fails, like a bad pointer."""

    def __init__(self, data: dict[int, bytes]) -> None:
        self.data = data

    def __call__(self, address: int, size: int) -> bytes | None:
        for base, blob in self.data.items():
            if base <= address and address + size <= base + len(blob):
                start = address - base
                return blob[start : start + size]
        return None


def _code(addresses: set[int]):
    return lambda address: address in addresses


def test_a_switched_cortex_m_frame_is_proven_by_code_and_thumb_xpsr():
    """Symbolised PC plus a Thumb xPSR proves a switched Cortex-M task."""
    top = 0x2000_1000
    layout = pc_layout(ARMV7M_INTEGER)
    pc = 0x0000_0DB6
    memory = _Memory(
        {
            top + 56: struct.pack("<I", pc),
            top + 60: struct.pack("<I", 0x6100_0000),  # bit 24 (Thumb) set
        }
    )
    decoded = decode_saved_pc(top, None, layout, read=memory, symbolised=_code({pc}))
    assert decoded is not None
    assert (decoded.pc, decoded.how) == (pc, "switched")


def test_a_frame_without_the_thumb_bit_is_not_proven():
    """A word that is code but whose xPSR lacks the Thumb bit is not a hardware frame."""
    top = 0x2000_1000
    layout = pc_layout(ARMV7M_INTEGER)
    pc = 0x0000_0DB6
    memory = _Memory(
        {
            top + 56: struct.pack("<I", pc),
            top + 60: struct.pack("<I", 0x0000_0000),
        }
    )
    assert (
        decode_saved_pc(top, None, layout, read=memory, symbolised=_code({pc})) is None
    )


def test_the_cortex_m33_frame_lies_below_the_top():
    """M33's PC is 24 bytes below pxTopOfStack; a slot above it is not read."""
    top = 0x2800_5000
    layout = pc_layout(ARMV8M_MAINLINE_MPU_INTEGER)
    pc = 0x1000_0440
    memory = _Memory(
        {
            top - 24: struct.pack("<I", pc),
            top - 20: struct.pack("<I", 0x6100_0000),
        }
    )
    decoded = decode_saved_pc(top, None, layout, read=memory, symbolised=_code({pc}))
    assert decoded is not None
    assert decoded.pc == pc


def test_riscv_proves_by_symbol_alone_in_its_first_slot():
    """RISC-V has no Thumb word to check; the symbol at pxTopOfStack is the proof."""
    top = 0x8002_D000
    layout = pc_layout(RISCV64_INTEGER)
    pc = 0x8000_0020
    memory = _Memory({top: struct.pack("<Q", pc)})
    decoded = decode_saved_pc(
        top, None, layout, read=memory, symbolised=_code({pc}), endian="little"
    )
    assert decoded is not None
    assert (decoded.pc, decoded.how) == (pc, "switched")


def test_riscv_fpu_selection_never_reads_an_arm_exc_return_slot():
    from freertos.backtrace.unwind import build_riscv_saved_context

    basic = RISCV64_INTEGER
    fpu = build_riscv_saved_context("riscv64", 8, fpu=True, fpu_context_bytes=264)
    selection = StackContextSelection("riscv64", "riscv", basic, "ok", alt_context=fpu)
    reads: list[tuple[int, int]] = []

    def read(address: int, size: int):
        reads.append((address, size))
        return

    layout = saved_pc_layout_for_task(0x8002_1000, selection, read=read)
    assert layout == pc_layout(basic)
    assert layout == SavedPcLayout(0, 8, None)
    assert reads == []


def test_the_unstarted_proof_admits_a_slot_equal_to_the_entry():
    """A slot that equals a known entry proves an unstarted task, without a code lookup."""
    top = 0x2000_2000
    layout = pc_layout(ARMV7M_INTEGER)
    entry = 0x0000_0200
    memory = _Memory({top + 56: struct.pack("<I", entry | 1)})
    decoded = decode_saved_pc(top, entry, layout, read=memory, symbolised=_code(set()))
    assert decoded is not None
    assert (decoded.pc, decoded.how) == (entry, "unstarted")


def test_no_proof_means_no_pc_not_an_unverified_address():
    """A value that is neither code nor an entry is refused, never shown."""
    top = 0x2000_3000
    layout = pc_layout(ARMV7M_INTEGER)
    memory = _Memory({top + 56: struct.pack("<I", 0xDEAD_BEEF)})
    assert (
        decode_saved_pc(top, 0x200, layout, read=memory, symbolised=_code(set()))
        is None
    )


def test_missing_memory_and_zero_stacks_are_unproven():
    """An unwritten stack or a null top decodes to nothing, not to an error."""
    layout = pc_layout(ARMV7M_INTEGER)
    assert (
        decode_saved_pc(0, None, layout, read=_Memory({}), symbolised=_code(set()))
        is None
    )
    assert (
        decode_saved_pc(0x2000, None, layout, read=_Memory({}), symbolised=_code(set()))
        is None
    )


def test_fpu_selection_uses_exc_return_for_cm33_and_cm4f():
    """FPU ports choose basic vs extended PC offsets from the saved EXC_RETURN slot."""
    top = 0x2800_1000
    cm33_sel = StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_FPU,
    )
    fpu_pc = 0x1000_28BC
    cm33_fpu_mem = _Memory(
        {
            top + 4: struct.pack("<I", 0xFFFFFFED),
            top + 128: struct.pack("<I", fpu_pc),
            top + 132: struct.pack("<I", 0x6100_0000),
        }
    )
    layout_fpu = saved_pc_layout_for_task(top, cm33_sel, read=cm33_fpu_mem)
    assert layout_fpu is not None and layout_fpu == pc_layout(ARMV8M_MAINLINE_FPU)
    decoded = decode_saved_pc(
        top, None, layout_fpu, read=cm33_fpu_mem, symbolised=_code({fpu_pc})
    )
    assert decoded is not None and decoded.pc == fpu_pc

    cm33_basic_mem = _Memory({top + 4: struct.pack("<I", 0xFFFFFFFD)})
    assert saved_pc_layout_for_task(top, cm33_sel, read=cm33_basic_mem) == pc_layout(
        ARMV8M_MAINLINE_INTEGER
    )
    cm33_bad_mem = _Memory({top + 4: struct.pack("<I", 0x1234_5678)})
    assert saved_pc_layout_for_task(top, cm33_sel, read=cm33_bad_mem) is None

    cm4f_sel = StackContextSelection(
        "armv7e-m",
        "arm",
        ARMV7M_CM4F_BASIC,
        "ok",
        alt_context=ARMV7M_CM4F_FPU,
    )
    cm4f_fpu_mem = _Memory({top + 32: struct.pack("<I", 0xFFFFFFED)})
    assert saved_pc_layout_for_task(top, cm4f_sel, read=cm4f_fpu_mem) == pc_layout(
        ARMV7M_CM4F_FPU
    )
    cm4f_basic_mem = _Memory({top + 32: struct.pack("<I", 0xFFFFFFFD)})
    assert saved_pc_layout_for_task(top, cm4f_sel, read=cm4f_basic_mem) == pc_layout(
        ARMV7M_CM4F_BASIC
    )

    mpu_fpu_sel = StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_MPU_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_MPU_FPU,
    )
    mpu_ext_mem = _Memory({top - 4: struct.pack("<I", 0xFFFFFFED)})
    assert saved_pc_layout_for_task(top, mpu_fpu_sel, read=mpu_ext_mem) == pc_layout(
        ARMV8M_MAINLINE_MPU_FPU
    )
    mpu_basic_mem = _Memory({top - 4: struct.pack("<I", 0xFFFFFFFD)})
    assert saved_pc_layout_for_task(top, mpu_fpu_sel, read=mpu_basic_mem) == pc_layout(
        ARMV8M_MAINLINE_MPU_INTEGER
    )
    mpu_bad_mem = _Memory({top - 4: struct.pack("<I", 0x1234_5678)})
    assert saved_pc_layout_for_task(top, mpu_fpu_sel, read=mpu_bad_mem) is None

    smp_fpu_sel = StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_SMP_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_SMP_FPU,
    )
    assert saved_pc_layout_for_task(top, smp_fpu_sel, read=cm33_fpu_mem) == pc_layout(
        ARMV8M_MAINLINE_SMP_FPU
    )


def test_saved_pc_layout_for_task_rejects_unverified_missing_or_unreadable_exc_slot():
    """Guard clauses in saved_pc_layout_for_task fail closed and fall back when alt is unverified."""
    top = 0x2000_1000
    no_ctx = StackContextSelection("armv7-m", "arm", None, "missing")
    assert saved_pc_layout_for_task(top, no_ctx, read=_Memory({})) is None

    unverified_ctx = SavedStackContext(
        profile_id="test/unverified",
        pointer_size=4,
        registers=((4, 0),),
        pc_offset=56,
        lr_offset=52,
        status_offset=60,
        sp_offset=64,
        context_span=(0, 64),
        validation="file-only",
    )
    unverified_sel = StackContextSelection(
        "armv7-m", "arm", unverified_ctx, "unverified"
    )
    assert saved_pc_layout_for_task(top, unverified_sel, read=_Memory({})) is None

    verified_sel = StackContextSelection(
        "armv7-m", "arm", ARMV7M_INTEGER, "ok", alt_context=unverified_ctx
    )
    assert saved_pc_layout_for_task(0, verified_sel, read=_Memory({})) is None
    assert saved_pc_layout_for_task(1, verified_sel, read=_Memory({})) == pc_layout(
        ARMV7M_INTEGER
    )

    fpu_sel = StackContextSelection(
        "armv7e-m", "arm", ARMV7M_CM4F_BASIC, "ok", alt_context=ARMV7M_CM4F_FPU
    )
    assert saved_pc_layout_for_task(top, fpu_sel, read=_Memory({})) is None


def test_decode_saved_pc_handles_zero_pc_unaligned_entry_and_missing_xpsr():
    """Zero PCs, missing xPSR words, and Thumb-bit entries follow strict proof rules."""
    top = 0x2000_4000
    layout = pc_layout(ARMV7M_INTEGER)

    # Zero code slot is rejected even when entry=0 and symbolised accepts 0.
    zero_mem = _Memory({top + 56: struct.pack("<I", 0)})
    assert (
        decode_saved_pc(top, 0, layout, read=zero_mem, symbolised=lambda _: True)
        is None
    )

    # Thumb bit cleared only with ~1 so entry with bit 1 set still matches.
    entry = 0x0000_0203
    entry_mem = _Memory({top + 56: struct.pack("<I", 0x0000_0202)})
    decoded_entry = decode_saved_pc(
        top, entry, layout, read=entry_mem, symbolised=_code(set())
    )
    assert decoded_entry is not None
    assert (decoded_entry.pc, decoded_entry.how) == (0x0000_0202, "unstarted")

    # Non-zero top=1 still reads memory cleanly rather than short-circuiting.
    one_mem = _Memory({1 + 56: struct.pack("<I", 0x0000_0400)})
    assert (
        decode_saved_pc(1, 0x0000_0400, layout, read=one_mem, symbolised=_code(set()))
        is not None
    )

    # Missing xPSR read fails closed even when PC is symbolised.
    pc = 0x0000_0DB6
    no_xpsr_mem = _Memory({top + 56: struct.pack("<I", pc)})
    assert (
        decode_saved_pc(top, None, layout, read=no_xpsr_mem, symbolised=_code({pc}))
        is None
    )


def test_cm33_fpu_without_prv_setup_fpu_still_drives_saved_pc_layout():
    from core.elf import ElfImage
    from freertos.stack_frame_profile import select_context
    from tests.unit.core.oracle_support import (
        SectionSpec,
        SymbolSpec,
        attributes_blob,
        build_elf,
    )

    pendsv = struct.pack("<HHHHHH", 0xED20, 0x8A10, 0xEC90, 0x8A10, 0xF3EF, 0x820B)
    text = bytearray(b"\x00" * 0x60)
    text[: len(pendsv)] = pendsv
    text[0x40:0x42] = struct.pack("<H", 0x4770)
    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, bytes(text), 1, 6),
                SectionSpec(
                    ".ARM.attributes",
                    0,
                    attributes_blob(b"aeabi", ((5, "8-M"), (6, 17), (7, "M"), (28, 1))),
                    0x70000003,
                    0,
                ),
            ),
            symbols=(
                SymbolSpec("PendSV_Handler", 0x1000, len(pendsv), 2),
                SymbolSpec("pxPortInitialiseStack", 0x1040, 2, 2),
            ),
        )
    )
    assert elf is not None
    sel = select_context(
        elf,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "0",
            "configENABLE_MVE": "0",
        },
    )
    assert sel.reason == "ok" and sel.alt_context == ARMV8M_MAINLINE_FPU
    top = 0x2800_1000
    assert saved_pc_layout_for_task(
        top, sel, read=_Memory({top + 4: struct.pack("<I", 0xFFFFFFED)})
    ) == pc_layout(ARMV8M_MAINLINE_FPU)
