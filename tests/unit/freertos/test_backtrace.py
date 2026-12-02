"""Pure FreeRTOS saved-context decoding tests."""

from __future__ import annotations

from freertos.backtrace.unwind import (
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    ARMV8M_MAINLINE_MPU_INTEGER,
    ARMV8M_MAINLINE_SMP_INTEGER,
    RISCV32_INTEGER,
    RISCV64_INTEGER,
    decode_cm4f_saved_context,
    decode_cm33_saved_context,
    decode_saved_context,
    initial_context,
    validate_armv8m_live_registers,
)


class _Memory:
    def __init__(self) -> None:
        self.blocks: dict[int, bytearray] = {}

    def ensure(self, base: int, size: int) -> bytearray:
        if base not in self.blocks:
            self.blocks[base] = bytearray(size)
        return self.blocks[base]

    def put(self, address: int, data: bytes) -> None:
        base = address & ~0xFF
        blob = self.blocks.get(base)
        if blob is None:
            blob = bytearray(0x200)
            self.blocks[base] = blob
        offset = address - base
        blob[offset : offset + len(data)] = data

    def word(self, address: int, value: int, size: int = 4) -> None:
        self.put(address, value.to_bytes(size, "little"))

    def __call__(self, address: int, size: int) -> bytes | None:
        for base, blob in self.blocks.items():
            if base <= address and address + size <= base + len(blob):
                start = address - base
                return bytes(blob[start : start + size])
        return None


def _arm_saved_context(memory: _Memory, top: int, *, fill: bool = False) -> None:
    for index in range(8):
        memory.word(top + index * 4, 0xA5A5A5A5 if fill else 0x11111111 + index)
    memory.word(top + 32, 0)  # r0
    memory.word(top + 36, 0x2000)
    memory.word(top + 40, 0x100)
    memory.word(top + 44, 0x200)
    memory.word(top + 48, 0x300)
    memory.word(top + 52, 0x400)
    memory.word(top + 56, 0x1001)
    memory.word(top + 60, 0x01000000 if fill else 0x61000000)


def test_cortex_m3_saved_context_decodes_pc_sp_and_registers():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top)
    seed, reason = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == 0x1000
    assert seed.sp == top + 64
    assert seed.source == "saved"
    assert seed.regs[14] == 0x400
    assert seed.regs[13] == top + 64


def test_cortex_m3_initial_frame_requires_independent_entry_evidence():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top, fill=True)
    seed, reason = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x1000,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.source == "unstarted"
    assert seed.root_pc == 0x1000


def test_cortex_m33_mpu_context_uses_the_psp_slot_and_negative_offsets():
    memory = _Memory()
    top = 0x3000
    context = ARMV8M_MAINLINE_MPU_INTEGER
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register)
    memory.word(top - 24, 0x1235)
    memory.word(top - 20, 0x61000000)
    memory.word(top - 28, 0x222)
    memory.word(top - 16, 0x2080)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        stack_low=0x2000,
        stack_high=0x2100,
        context_low=top - 80,
        context_high=top + 4,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == 0x1234
    assert seed.sp == 0x20A0
    assert seed.regs[14] == 0x222


def test_cortex_m33_smp_context_places_the_hardware_frame_above_the_top():
    memory = _Memory()
    top = 0x4000
    context = ARMV8M_MAINLINE_SMP_INTEGER
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register)
    memory.word(top + 64, 0x3457)
    memory.word(top + 68, 0x61000000)
    memory.word(top + 60, 0x222)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        stack_low=0x3000,
        stack_high=0x5000,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == 0x3456
    assert seed.sp == top + 72


def test_riscv64_context_maps_pc_ra_and_saved_sp():
    memory = _Memory()
    top = 0x5000
    context = RISCV64_INTEGER
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register, size=8)
    memory.word(top, 0x80000123, size=8)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        stack_low=0x4000,
        stack_high=0x6000,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == 0x80000123
    assert seed.sp == top + 31 * 8
    assert seed.regs[8] == 0x108


def test_riscv32_context_uses_four_byte_words():
    memory = _Memory()
    top = 0x6000
    context = RISCV32_INTEGER
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register)
    memory.word(top, 0x80000123)
    seed, reason = decode_saved_context(
        context,
        top,
        memory,
        endian="little",
        stack_low=0x5000,
        stack_high=0x7000,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.sp == top + 31 * 4


def test_missing_or_non_thumb_saved_context_is_not_a_frame():
    memory = _Memory()
    assert (
        decode_saved_context(ARMV7M_INTEGER, 0, memory, endian="little")[1]
        == "no-saved-context"
    )
    top = 0x2000
    _arm_saved_context(memory, top)
    memory.word(top + 60, 0)
    assert (
        decode_saved_context(
            ARMV7M_INTEGER,
            top,
            memory,
            endian="little",
            stack_low=0x1000,
            stack_high=0x3000,
        )[1]
        == "saved-frame-not-thumb"
    )


def test_saved_context_rejects_a_handler_ipsr():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top)
    memory.word(top + 60, 0x01000018)
    seed, reason = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    )
    assert seed is None and reason == "saved-frame-ipsr-invalid"


def test_initial_context_requires_the_unstarted_proof():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top)
    assert (
        initial_context(
            ARMV7M_INTEGER,
            top,
            memory,
            endian="little",
            stack_low=0x1000,
            stack_high=0x3000,
        )[1]
        == "not-unstarted"
    )
    _arm_saved_context(memory, top, fill=True)
    seed, reason = initial_context(
        ARMV7M_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        entry_pc=0x1000,
        exit_pc=0x400,
    )
    assert reason == "ok" and seed is not None


def test_initial_registers_without_entry_evidence_do_not_prove_unstarted():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top, fill=True)
    for pc, entry in ((0x100D, None), (0x100D, 0x1000), (0x1001, None)):
        memory.word(top + 56, pc)
        seed, reason = decode_saved_context(
            ARMV7M_INTEGER,
            top,
            memory,
            endian="little",
            exit_pc=0x400,
            entry_pc=entry,
        )
        assert reason == "ok"
        assert seed.source == "saved"
        assert seed.root_pc is None


def test_mpu_context_needs_its_own_bounds_before_reading_memory():
    reads = []
    seed, reason = decode_saved_context(
        ARMV8M_MAINLINE_MPU_INTEGER,
        0x3000,
        lambda address, size: reads.append((address, size)),
        endian="little",
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert seed is None and reason == "context-bounds-unavailable"
    assert reads == []


def test_m33_mpu_and_smp_profiles_have_distinct_ids():
    assert ARMV8M_MAINLINE_MPU_INTEGER.profile_id != (
        ARMV8M_MAINLINE_SMP_INTEGER.profile_id
    )


def test_saved_context_rejects_restored_sp_outside_task_stack():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top)
    seed, reason = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=top,
        stack_high=top + 60,
    )
    assert seed is None and reason == "saved-stack-overflow"


def test_hardware_alignment_padding_is_part_of_restored_sp():
    memory = _Memory()
    top = 0x2000
    _arm_saved_context(memory, top)
    memory.word(top + 60, 0x01000200)
    seed, reason = decode_saved_context(
        ARMV7M_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=top,
        stack_high=top + 68,
    )
    assert reason == "ok" and seed.sp == top + 68
    assert seed.regs[13] == top + 68


def _cm4f_basic_context(memory, top, *, fill=False, pc=0x1001, lr=0x400):
    for index in range(8):
        memory.word(top + index * 4, 0xA5A5A5A5 if fill else 0x11111111 + index)
    memory.word(top + 32, 0xFFFFFFFD)
    memory.word(top + 36, 0)
    memory.word(top + 40, 0x2000)
    memory.word(top + 44, 0x100)
    memory.word(top + 48, 0x200)
    memory.word(top + 52, 0x300)
    memory.word(top + 56, lr)
    memory.word(top + 60, pc)
    memory.word(top + 64, 0x01000000 if fill else 0x61000000)


def _cm4f_fpu_context(memory, top, *, pc=0x1001, lr=0x400):
    for index in range(8):
        memory.word(top + index * 4, 0x40 + index)
    memory.word(top + 32, 0xFFFFFFED)
    for index in range(16):
        memory.word(top + 36 + index * 4, 0xFFFFFFFF)
    memory.word(top + 100, 1)
    memory.word(top + 104, 2)
    memory.word(top + 108, 3)
    memory.word(top + 112, 4)
    memory.word(top + 116, 12)
    memory.word(top + 120, lr)
    memory.word(top + 124, pc)
    memory.word(top + 128, 0x61000000)


def test_cm4f_basic_saved_context_decodes_pc_sp_and_registers():
    memory = _Memory()
    top = 0x2000
    _cm4f_basic_context(memory, top)
    seed, reason = decode_cm4f_saved_context(
        top,
        memory,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == 0x1000
    assert seed.sp == top + 68
    assert seed.source == "saved"
    assert seed.regs[14] == 0x400
    assert seed.regs[0] == 0
    assert seed.regs[4] == 0x11111111


def test_cm4f_fpu_saved_context_decodes_extended_layout():
    memory = _Memory()
    top = 0x2000
    _cm4f_fpu_context(memory, top)
    seed, reason = decode_cm4f_saved_context(
        top,
        memory,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == 0x1000
    assert seed.sp == top + 204
    assert seed.source == "saved"
    assert seed.regs[14] == 0x400
    assert seed.regs[0] == 1
    assert seed.regs[4] == 0x40


def test_cm4f_unstarted_initial_image_selects_the_basic_layout():
    memory = _Memory()
    top = 0x2000
    _cm4f_basic_context(memory, top, fill=True, pc=0x3000, lr=0x400)
    seed, reason = decode_cm4f_saved_context(
        top,
        memory,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x3000,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.source == "unstarted"
    assert seed.root_pc == 0x3000


def test_cm4f_unknown_exc_return_is_refused_without_further_reads():
    memory = _Memory()
    top = 0x2000
    _cm4f_basic_context(memory, top)
    memory.word(top + 32, 0x12345678)
    assert decode_cm4f_saved_context(
        top,
        memory,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "saved-context-exc-return-unproven")


def test_cm4f_unreadable_exc_return_slot_is_refused():
    memory = _Memory()
    assert decode_cm4f_saved_context(
        0x2000,
        memory,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "saved-context-unreadable")


def test_cm4f_basic_and_fpu_profiles_have_distinct_ids():
    assert ARMV7M_CM4F_BASIC.profile_id != ARMV7M_CM4F_FPU.profile_id
    assert ARMV7M_CM4F_FPU.fpu and not ARMV7M_CM4F_BASIC.fpu


def _write_cm33_hw_frame(
    memory: _Memory, base: int, *, pc: int = 0x1001, r0: int = 0x55
) -> None:
    for idx, val in enumerate((r0, 0x2000, 0x100, 0x200, 0x300, 0x400, pc, 0x61000000)):
        memory.word(base + idx * 4, val)


def test_cm33_saved_context_basic_fpu_and_refusals():
    memory = _Memory()
    top = 0x2000
    memory.word(top, 0x1000)  # PSPLIM
    memory.word(top + 4, 0xFFFFFFFD)  # basic EXC_RETURN
    for i in range(8):
        memory.word(top + 8 + i * 4, 0x10 + i)
    _write_cm33_hw_frame(memory, top + 40, r0=0x11)
    seed, reason = decode_cm33_saved_context(
        top,
        memory,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.sp == top + 72
    assert seed.regs[0] == 0x11

    fpu_top = 0x2400
    memory.word(fpu_top, 0x1000)  # PSPLIM
    memory.word(fpu_top + 4, 0xFFFFFFED)  # FPU EXC_RETURN (bit4=0)
    for i in range(8):
        memory.word(fpu_top + 8 + i * 4, 0x20 + i)
    for i in range(16):
        memory.word(fpu_top + 40 + i * 4, 0x80 + i)
    _write_cm33_hw_frame(memory, fpu_top + 104, r0=0x22)
    fpu_seed, fpu_reason = decode_cm33_saved_context(
        fpu_top,
        memory,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
    )
    assert fpu_reason == "ok"
    assert fpu_seed is not None
    assert fpu_seed.sp == fpu_top + 208
    assert fpu_seed.regs[0] == 0x22

    memory.word(top + 4, 0xFFFFFFBC)  # Non-Secure / invalid EXC_RETURN
    ns_seed, ns_reason = decode_cm33_saved_context(
        top,
        memory,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    )
    assert ns_seed is None
    assert ns_reason == "unsupported-extension-context"

    memory.word(top + 4, 0xFFFFFFFD)
    for bad_psplim in (0x1004, 0x0FF8, 0x2050):
        memory.word(top, bad_psplim)
        bad_seed, bad_reason = decode_cm33_saved_context(
            top,
            memory,
            basic=ARMV8M_MAINLINE_INTEGER,
            fpu=ARMV8M_MAINLINE_FPU,
            endian="little",
            stack_low=0x1000,
            stack_high=0x3000,
        )
        assert bad_seed is None
        assert bad_reason == "unsupported-extension-context"


def test_armv8m_saved_psplim_rejected_on_mpu_and_smp_and_live_registers():
    memory = _Memory()
    top = 0x2000
    memory.word(top, 0x1004)  # misaligned PSPLIM
    memory.word(top + 4, 0xFFFFFFFD)
    _write_cm33_hw_frame(memory, top + 40)
    smp_seed, smp_reason = decode_saved_context(
        ARMV8M_MAINLINE_SMP_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    )
    assert smp_seed is None
    assert smp_reason == "unsupported-extension-context"

    _write_cm33_hw_frame(memory, top - 48)
    memory.word(top - 16, 0x2000)  # sp_slot
    memory.word(top - 12, 0x0FF8)  # below stack_low at MPU -12 PSPLIM slot
    memory.word(top - 8, 0xFFFFFFFD)
    mpu_seed, mpu_reason = decode_saved_context(
        ARMV8M_MAINLINE_MPU_INTEGER,
        top,
        memory,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=0x1000,
        context_high=0x3000,
    )
    assert mpu_seed is None
    assert mpu_reason == "unsupported-extension-context"

    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x02,
            mpu=False,
            exception_number=0,
            sp=0x2000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x1004,
            0x02,
            mpu=False,
            exception_number=0,
            sp=0x2000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x03,
            mpu=False,
            exception_number=0,
            sp=0x2000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x03,
            mpu=True,
            exception_number=0,
            sp=0x2000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        is None
    )


def test_fpu_profile_selection_without_static_fpu_helper_symbols(monkeypatch):
    import struct

    from core.elf import ElfImage
    from freertos.backtrace import unwind_context
    from freertos.stack_frame_profile import select_context
    from tests.unit.core.oracle_support import (
        SectionSpec,
        SymbolSpec,
        attributes_blob,
        build_elf,
    )

    # Thumb-2: vstmdb r0!, {s16-s31} = 0xed20 0x8a10; vldmia r0!, {s16-s31} = 0xec90 0x8a10; bx lr = 0x4770
    pendsv_vfp = struct.pack("<HHHHH", 0xED20, 0x8A10, 0xEC90, 0x8A10, 0x4770)
    # Add mrs r2, psplim (0xf3ef 0x820b) for CM33 FPU PendSV.
    pendsv_cm33 = struct.pack("<HH", 0xF3EF, 0x820B) + pendsv_vfp

    def _make_arm_elf(*, isa_attr, pendsv_bytes, symbols):
        text = bytearray(b"\x00" * 0x80)
        text[0x00 : len(pendsv_bytes)] = pendsv_bytes
        text[0x40:0x42] = struct.pack("<H", 0x4770)
        attrs = attributes_blob(b"aeabi", isa_attr)
        raw = build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, bytes(text), 1, 6),
                SectionSpec(".ARM.attributes", 0, attrs, 0x70000003, 0),
            ),
            symbols=symbols,
        )
        elf = ElfImage.from_bytes(raw)
        assert elf is not None
        return elf

    cm33_macros = {
        "configENABLE_FPU": "1",
        "configENABLE_TRUSTZONE": "0",
        "configENABLE_MPU": "0",
        "configENABLE_MVE": "0",
    }
    cm33_elf = _make_arm_elf(
        isa_attr=((5, "8-M"), (6, 17), (7, "M"), (28, 1)),
        pendsv_bytes=pendsv_cm33,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, len(pendsv_cm33), 2),
            SymbolSpec("pxPortInitialiseStack", 0x1040, 2, 2),
        ),
    )
    sel_cm33 = select_context(cm33_elf, macros=cm33_macros)
    assert sel_cm33.reason == "ok" and sel_cm33.alt_context == ARMV8M_MAINLINE_FPU

    cm4f_elf = _make_arm_elf(
        isa_attr=((5, "7E-M"), (6, 13), (7, "M"), (28, 1)),
        pendsv_bytes=pendsv_vfp,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, len(pendsv_vfp), 2),
            SymbolSpec("pxPortInitialiseStack", 0x1040, 2, 2),
            SymbolSpec("xPortSysTickHandler", 0x1040, 2, 2),
        ),
    )
    sel_cm4f = select_context(cm4f_elf, macros={})
    assert sel_cm4f.reason == "ok" and sel_cm4f.context == ARMV7M_CM4F_BASIC
    assert sel_cm4f.alt_context == ARMV7M_CM4F_FPU

    # Unique static suffix fallback in target_exit_pc.
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(unwind_context, "loaded_object_path", lambda: None)
    suffixed = _make_arm_elf(
        isa_attr=((5, "7E-M"), (6, 13), (7, "M"), (28, 1)),
        pendsv_bytes=pendsv_vfp,
        symbols=(SymbolSpec("prvTaskExitError.lto_priv.0", 0x1040, 2, 2),),
    )
    assert unwind_context.target_exit_pc(suffixed) == 0x1040
    ambiguous = _make_arm_elf(
        isa_attr=((5, "7E-M"), (6, 13), (7, "M"), (28, 1)),
        pendsv_bytes=pendsv_vfp,
        symbols=(
            SymbolSpec("prvTaskExitError.constprop.0", 0x1020, 2, 2),
            SymbolSpec("prvTaskExitError.constprop.1", 0x1040, 2, 2),
        ),
    )
    assert unwind_context.target_exit_pc(ambiguous) is None
