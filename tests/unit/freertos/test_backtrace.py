"""Pure FreeRTOS saved-context decoding tests."""

from __future__ import annotations

import struct
from dataclasses import replace

from freertos.backtrace.unwind import (
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
    ARMV8M_MAINLINE_SMP_FPU,
    ARMV8M_MAINLINE_SMP_INTEGER,
    RISCV32_INTEGER,
    RISCV64_INTEGER,
    _armv8m_mainline_non_mpu,
    _armv8m_mainline_non_mpu_fpu,
    build_riscv_saved_context,
    decode_cm4f_saved_context,
    decode_cm33_saved_context,
    decode_riscv_saved_context,
    decode_saved_context,
    initial_context,
    raw_context_words,
    validate_armv8m_live_registers,
    validate_cm33_stage_psplim,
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


def test_riscv_fpu_saved_context_builds_shifted_dirty_layout():
    for xlen, fpu_bytes in ((32, 132), (64, 264)):
        word = xlen // 8
        basic = build_riscv_saved_context(
            "riscv32" if xlen == 32 else "riscv64",
            word,
            gpr_offsets={1: 2 * word, 5: 3 * word, 31: 29 * word},
            frame_bytes=31 * word,
        )
        fpu = build_riscv_saved_context(
            "riscv32" if xlen == 32 else "riscv64",
            word,
            gpr_offsets={1: 2 * word, 5: 3 * word, 31: 29 * word},
            frame_bytes=31 * word,
            fpu=True,
            fpu_context_bytes=fpu_bytes,
        )
        assert fpu.profile_id == basic.profile_id.replace("integer-gpr", "fpu-dirty")
        assert fpu.fpu is True and basic.fpu is False
        assert fpu.pointer_size == word
        assert fpu.registers == (
            (1, 2 * word + fpu_bytes),
            (5, 3 * word + fpu_bytes),
            (31, 29 * word + fpu_bytes),
        )
        assert fpu.lr_offset == 2 * word + fpu_bytes
        assert fpu.sp_offset == 31 * word + fpu_bytes
        assert fpu.context_span == (0, 31 * word + fpu_bytes)
        assert fpu.pc_offset == 0 and fpu.status_offset is None
        assert fpu.verified is True


def test_decode_riscv_saved_context_selects_clean_and_dirty_frames():
    word = 4
    top = 0x6000
    fpu_bytes = 132
    basic = RISCV32_INTEGER
    fpu = build_riscv_saved_context(
        "riscv32", word, fpu=True, fpu_context_bytes=fpu_bytes
    )
    memory = _Memory()
    memory.word(top, 0x80000123)
    memory.word(top + 4, 0x4000)  # mstatus.FS == Clean
    for register, offset in basic.registers:
        memory.word(top + offset, 0x100 + register)
    seed, reason = decode_riscv_saved_context(
        top,
        memory,
        basic=basic,
        fpu=fpu,
        mstatus_offset=4,
        endian="little",
        stack_low=0x5000,
        stack_high=0x7000,
    )
    assert reason == "ok" and seed is not None
    assert seed.sp == top + 31 * word
    assert seed.regs[5] == 0x105

    dirty_memory = _Memory()
    dirty_memory.word(top, 0x80000123)
    dirty_memory.word(top + 4, 0x6000)  # mstatus.FS == Dirty
    for register, offset in fpu.registers:
        dirty_memory.word(top + offset, 0x200 + register)
    dirty_seed, dirty_reason = decode_riscv_saved_context(
        top,
        dirty_memory,
        basic=basic,
        fpu=fpu,
        mstatus_offset=4,
        endian="little",
        stack_low=0x5000,
        stack_high=0x7000,
    )
    assert dirty_reason == "ok" and dirty_seed is not None
    assert dirty_seed.sp == top + 31 * word + fpu_bytes
    assert dirty_seed.regs[5] == 0x205
    assert dirty_seed.regs[1] == 0x201

    # Unreadable and bounded-out mstatus slots fail closed.
    assert decode_riscv_saved_context(
        top,
        _Memory(),
        basic=basic,
        fpu=fpu,
        mstatus_offset=4,
        endian="little",
    ) == (None, "saved-context-unreadable")
    bounded = _Memory()
    bounded.word(top, 0x80000123)
    assert decode_riscv_saved_context(
        top,
        bounded,
        basic=basic,
        fpu=fpu,
        mstatus_offset=4,
        endian="little",
        stack_low=top + 5,
        stack_high=0x7000,
    ) == (None, "saved-context-unreadable")
    # A dirty saved frame without an FPU profile is refused.
    assert decode_riscv_saved_context(
        top,
        dirty_memory,
        basic=basic,
        fpu=None,
        mstatus_offset=4,
        endian="little",
    ) == (None, "unsupported-extension-context")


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


def test_cm4f_cm33_psplim_initial_and_raw_context_edge_paths():
    """Cover CM4F/CM33 extension rejections, PSPLIM stage guards, initial_context errors, and raw_context_words."""
    memory = _Memory()
    top = 0x2000

    # decode_cm4f_saved_context with extended EXC_RETURN and fpu=None fails closed.
    _cm4f_fpu_context(memory, top)
    assert decode_cm4f_saved_context(
        top,
        memory,
        basic=ARMV7M_CM4F_BASIC,
        fpu=None,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "unsupported-extension-context")

    # decode_cm33_saved_context: unreadable EXC_RETURN, missing fpu profile, and non-0xFxxxxxxx word.
    empty_mem = _Memory()
    assert decode_cm33_saved_context(
        top,
        empty_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "saved-context-unreadable")

    cm33_mem = _Memory()
    cm33_mem.word(top, 0x1000)
    cm33_mem.word(top + 4, 0xFFFFFFED)
    assert decode_cm33_saved_context(
        top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=None,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "unsupported-extension-context")

    cm33_mem.word(top + 4, 0x12345678)
    assert decode_cm33_saved_context(
        top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "saved-context-exc-return-unproven")

    # decode_saved_context on CM33 profile with unreadable PSPLIM slot fails closed.
    no_psplim_mem = _Memory()
    no_psplim_mem.word(top + 4, 0xFFFFFFFD)
    for i in range(8):
        no_psplim_mem.word(top + 8 + i * 4, 0x10 + i)
    _write_cm33_hw_frame(no_psplim_mem, top + 40)
    # Remove the PSPLIM word at top+0 by writing into a fresh block starting at top+4.
    partial_mem = _Memory()
    partial_mem.blocks[top + 4] = bytearray(no_psplim_mem(top + 4, 68) or b"")
    assert decode_saved_context(
        ARMV8M_MAINLINE_INTEGER,
        top,
        partial_mem,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "saved-context-unreadable")

    # initial_context propagates decode_saved_context errors.
    assert initial_context(ARMV7M_INTEGER, 0, empty_mem, endian="little") == (
        None,
        "no-saved-context",
    )

    # raw_context_words reads exact byte count and fails closed out of bounds.
    assert raw_context_words(
        ARMV7M_INTEGER, top, memory, count=2, stack_low=0x1000, stack_high=0x3000
    ) == memory(top, 8)
    assert (
        raw_context_words(
            ARMV7M_INTEGER, top, memory, count=2, stack_low=0x1000, stack_high=top + 4
        )
        is None
    )

    # validate_armv8m_live_registers: thread mode CONTROL.SPSEL / PSPLIM checks,
    # and handler mode with process_sp in/out of bounds and missing bounds.
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x00,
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
            0x2500,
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
            0x2500,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x2500,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x4000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=None,
            stack_low=None,
            stack_high=None,
        )
        == "unsupported-extension-context"
    )

    # validate_cm33_stage_psplim across non-CM33, live-frame, saved-tcb, and saved-buffer paths.
    assert (
        validate_cm33_stage_psplim(
            "arm-cm4f",
            "saved-buffer",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1004,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "live-frame",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1004,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "live-frame",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x2500,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "live-frame",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-tcb",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x2500,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-tcb",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=empty_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        == "scheduler-context-unreadable"
    )
    psplim_mem = _Memory()
    psplim_mem.word(top, 0x1004)
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=psplim_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        == "unsupported-extension-context"
    )
    psplim_mem.word(top, 0x1000)
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=psplim_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1800,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=psplim_mem,
            task_top=top,
            psp=top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        is None
    )


def test_profile_builders_riscv_unstarted_and_boundary_mutants():
    """Verify profile builder invariants, RISC-V/Arm unstarted checks, and bounds forwarding."""
    # Profile builders match the exported immutable constants and accept custom maps.
    assert _armv8m_mainline_non_mpu("freertos/armv8-m.mainline/non-mpu") == (
        ARMV8M_MAINLINE_INTEGER
    )
    assert build_riscv_saved_context("riscv32", 4) == RISCV32_INTEGER
    assert build_riscv_saved_context("riscv64", 8) == RISCV64_INTEGER
    custom_rv = build_riscv_saved_context(
        "riscv32", 4, gpr_offsets={1: 4, 5: 8}, frame_bytes=16
    )
    assert custom_rv.registers == ((1, 4), (5, 8))
    assert custom_rv.lr_offset == 4
    assert custom_rv.sp_offset == 16
    assert custom_rv.context_span == (0, 16)

    # RISC-V unstarted proof: ra=0, ra=exit_pc|1, bit-1 mismatch, missing slot, and every callee reg.
    rv_mem = _Memory()
    rv_top = 0x5000
    rv_entry = 0x80000120
    rv_exit = 0x80000200
    fill = RISCV32_INTEGER.fill_word
    for _reg, offset in RISCV32_INTEGER.registers:
        rv_mem.word(rv_top + offset, fill)
    rv_mem.word(rv_top, rv_entry)
    rv_mem.word(rv_top + 4, 0)
    seed_zero, _ = decode_saved_context(
        RISCV32_INTEGER,
        rv_top,
        rv_mem,
        endian="little",
        stack_low=0x4000,
        stack_high=0x6000,
        entry_pc=rv_entry,
        exit_pc=rv_exit,
    )
    assert seed_zero is not None and seed_zero.source == "unstarted"

    rv_mem.word(rv_top + 4, rv_exit | 1)
    seed_exit, _ = decode_saved_context(
        RISCV32_INTEGER,
        rv_top,
        rv_mem,
        endian="little",
        stack_low=0x4000,
        stack_high=0x6000,
        entry_pc=rv_entry,
        exit_pc=rv_exit | 1,
    )
    assert seed_exit is not None and seed_exit.source == "unstarted"

    for bad_ra in (1, rv_exit | 2, 0x80000300):
        rv_mem.word(rv_top + 4, bad_ra)
        bad_seed, _ = decode_saved_context(
            RISCV32_INTEGER,
            rv_top,
            rv_mem,
            endian="little",
            stack_low=0x4000,
            stack_high=0x6000,
            entry_pc=rv_entry,
            exit_pc=rv_exit,
        )
        assert bad_seed is not None and bad_seed.source == "saved"

    rv_mem.word(rv_top + 4, 0)
    for reg in (5, 6, 7, 8, 9, *range(18, 28)):
        off = dict(RISCV32_INTEGER.registers)[reg]
        rv_mem.word(rv_top + off, 0x1111)
        mut_seed, _ = decode_saved_context(
            RISCV32_INTEGER,
            rv_top,
            rv_mem,
            endian="little",
            stack_low=0x4000,
            stack_high=0x6000,
            entry_pc=rv_entry,
            exit_pc=rv_exit,
        )
        assert mut_seed is not None and mut_seed.source == "saved", reg
        rv_mem.word(rv_top + off, fill)

    # Custom RISC-V profile missing callee-saved registers treats missing regs as 0 != fill,
    # whereas changing x28 (outside 18..27) still counts as unstarted.
    rv_mem.word(rv_top + 4, 0)
    rv_mem.word(rv_top + dict(RISCV32_INTEGER.registers)[28], 0x1111)
    x28_seed, _ = decode_saved_context(
        RISCV32_INTEGER,
        rv_top,
        rv_mem,
        endian="little",
        stack_low=0x4000,
        stack_high=0x6000,
        entry_pc=rv_entry,
        exit_pc=rv_exit,
    )
    assert x28_seed is not None and x28_seed.source == "unstarted"

    partial_rv = build_riscv_saved_context(
        "riscv32", 4, gpr_offsets={1: 4, 5: 8}, frame_bytes=16
    )
    rv_mem.word(rv_top + 4, 0)
    rv_mem.word(rv_top + 8, partial_rv.fill_word)
    partial_seed, _ = decode_saved_context(
        partial_rv,
        rv_top,
        rv_mem,
        endian="little",
        stack_low=0x4000,
        stack_high=0x6000,
        entry_pc=rv_entry,
        exit_pc=rv_exit,
    )
    assert partial_seed is not None and partial_seed.source == "saved"

    # stack_low and initial_context bounds enforcement.
    assert (
        decode_saved_context(
            ARMV7M_INTEGER,
            0x2000,
            _Memory(),
            endian="little",
        )[0]
        is None
    )
    arm_check_mem = _Memory()
    _arm_saved_context(arm_check_mem, 0x2000, fill=True)
    assert (
        decode_saved_context(
            ARMV7M_INTEGER,
            0x2000,
            arm_check_mem,
            endian="little",
            stack_low=0x2004,
            stack_high=0x3000,
        )[0]
        is None
    )
    assert (
        initial_context(
            ARMV7M_INTEGER,
            0x2000,
            arm_check_mem,
            endian="little",
            stack_low=0x2004,
            stack_high=0x3000,
            entry_pc=0x1000,
            exit_pc=0x400,
        )[0]
        is None
    )
    assert (
        initial_context(
            ARMV7M_INTEGER,
            0x2000,
            arm_check_mem,
            endian="little",
            stack_low=0x1000,
            stack_high=0x2010,
            entry_pc=0x1000,
            exit_pc=0x400,
        )[0]
        is None
    )

    # Arm unstarted proof checks r4, initial_registers, exit_pc bit-1, and status == 0x01000000.
    arm_mem = _Memory()
    arm_top = 0x2000
    _arm_saved_context(arm_mem, arm_top, fill=True)
    arm_mem.word(arm_top + 52, 0x402)  # exit_pc bit 1 set
    arm_seed, _ = decode_saved_context(
        ARMV7M_INTEGER,
        arm_top,
        arm_mem,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x403,
        entry_pc=0x1000,
    )
    assert arm_seed is not None and arm_seed.source == "unstarted"

    arm_mem.word(arm_top + 52, 0x402)
    bad_lr_seed, _ = decode_saved_context(
        ARMV7M_INTEGER,
        arm_top,
        arm_mem,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x1000,
    )
    assert bad_lr_seed is not None and bad_lr_seed.source == "saved"

    arm_mem.word(arm_top + 52, 0x400)
    arm_mem.word(arm_top + 0, 0x1111)  # r4 alone differs
    r4_seed, _ = decode_saved_context(
        ARMV7M_INTEGER,
        arm_top,
        arm_mem,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x1000,
    )
    assert r4_seed is not None and r4_seed.source == "saved"

    arm_mem.word(arm_top + 0, 0xA5A5A5A5)
    arm_mem.word(arm_top + 60, 0x61000000)  # non-initial xPSR flags
    flags_seed, _ = decode_saved_context(
        ARMV7M_INTEGER,
        arm_top,
        arm_mem,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x1000,
    )
    assert flags_seed is not None and flags_seed.source == "saved"

    # CM33 initial_registers unstarted and MPU context_low/context_high bounds enforcement.
    cm33_mem = _Memory()
    cm33_mem.word(arm_top, 0x1000)
    cm33_mem.word(arm_top + 4, 0xFFFFFFFD)
    for i, val in enumerate(ARMV8M_MAINLINE_INTEGER.initial_registers or ()):
        cm33_mem.word(arm_top + 8 + i * 4, val)
    for off, val in (
        (40, 0),
        (44, 0),
        (48, 0),
        (52, 0),
        (56, 0),
        (60, 0x400),
        (64, 0x1001),
        (68, 0x01000000),
    ):
        cm33_mem.word(arm_top + off, val)
    cm33_unstarted, _ = decode_cm33_saved_context(
        arm_top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x1000,
    )
    assert cm33_unstarted is not None and cm33_unstarted.source == "unstarted"

    cm33_mem.word(arm_top + 8, 0x9999)
    cm33_started, _ = decode_cm33_saved_context(
        arm_top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        exit_pc=0x400,
        entry_pc=0x1000,
    )
    assert cm33_started is not None and cm33_started.source == "saved"

    # Non-Secure / bit-0 odd 0xF0000001 EXC_RETURN is refused as unsupported extension.
    cm33_mem.word(arm_top + 4, 0xF0000001)
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
    ) == (None, "unsupported-extension-context")

    # EXC_RETURN stack_low/stack_high checks on CM33 and CM4F even when memory is populated.
    cm33_mem.word(arm_top + 4, 0xFFFFFFFD)
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=arm_top + 8,
        stack_high=0x3000,
    ) == (None, "saved-context-unreadable")
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mem,
        basic=ARMV8M_MAINLINE_INTEGER,
        fpu=ARMV8M_MAINLINE_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=arm_top + 6,
    ) == (None, "saved-context-unreadable")
    assert (
        decode_cm33_saved_context(
            arm_top,
            cm33_mem,
            basic=ARMV8M_MAINLINE_INTEGER,
            fpu=ARMV8M_MAINLINE_FPU,
            endian="little",
            stack_low=0x1000,
            stack_high=arm_top + 70,
        )[0]
        is None
    )
    cm33_mpu_mem = _Memory()
    mpu_base = arm_top - 0x100
    mpu_blob = cm33_mpu_mem.ensure(mpu_base, 0x300)

    def _put_mpu(addr: int, val: int) -> None:
        off_b = addr - mpu_base
        mpu_blob[off_b : off_b + 4] = val.to_bytes(4, "little")

    for reg, off in ARMV8M_MAINLINE_MPU_INTEGER.registers:
        _put_mpu(arm_top + off, 0x100 + reg)
    _put_mpu(arm_top - 24, 0x1235)
    _put_mpu(arm_top - 20, 0x61000000)
    _put_mpu(arm_top - 28, 0x222)
    _put_mpu(arm_top - 16, 0x1080)
    _put_mpu(arm_top - 12, 0x1000)
    _put_mpu(arm_top - 4, 0xFFFFFFFD)
    basic_mpu_seed, basic_mpu_reason = decode_cm33_saved_context(
        arm_top,
        cm33_mpu_mem,
        basic=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu=ARMV8M_MAINLINE_MPU_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=arm_top - 216,
        context_high=arm_top,
    )
    assert basic_mpu_reason == "ok" and basic_mpu_seed is not None
    assert basic_mpu_seed.sp == 0x1080 + 32

    _put_mpu(arm_top - 4, 0xFFFFFFED)
    fpu_mpu_seed, fpu_mpu_reason = decode_cm33_saved_context(
        arm_top,
        cm33_mpu_mem,
        basic=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu=ARMV8M_MAINLINE_MPU_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=arm_top - 216,
        context_high=arm_top,
    )
    assert fpu_mpu_reason == "ok" and fpu_mpu_seed is not None
    assert fpu_mpu_seed.sp == 0x1080 + 104
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mpu_mem,
        basic=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu=None,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=arm_top - 216,
        context_high=arm_top,
    ) == (None, "unsupported-extension-context")
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mpu_mem,
        basic=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu=ARMV8M_MAINLINE_MPU_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=None,
        context_high=arm_top,
    ) == (None, "context-bounds-unavailable")
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mpu_mem,
        basic=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu=ARMV8M_MAINLINE_MPU_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=arm_top - 216,
        context_high=None,
    ) == (None, "context-bounds-unavailable")
    _put_mpu(arm_top - 4, 0xFFFFFFFD)
    assert (
        decode_cm33_saved_context(
            arm_top,
            cm33_mpu_mem,
            basic=ARMV8M_MAINLINE_MPU_INTEGER,
            fpu=None,
            endian="little",
            stack_low=0x1000,
            stack_high=0x3000,
            context_low=arm_top - 4,
            context_high=arm_top,
        )[0]
        is None
    )
    assert decode_cm33_saved_context(
        arm_top,
        cm33_mpu_mem,
        basic=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu=None,
        endian="little",
        stack_low=0x1000,
        stack_high=0x3000,
        context_low=arm_top - 80,
        context_high=arm_top - 10,
    ) == (None, "saved-context-unreadable")
    assert _armv8m_mainline_non_mpu_fpu("freertos/armv8-m.mainline/non-mpu-fpu") == (
        ARMV8M_MAINLINE_FPU
    )
    assert _armv8m_mainline_non_mpu_fpu(
        "freertos/armv8-m.mainline/non-mpu-smp-fpu"
    ) == (ARMV8M_MAINLINE_SMP_FPU)

    _cm4f_basic_context(arm_mem, arm_top)
    assert decode_cm4f_saved_context(
        arm_top,
        arm_mem,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=arm_top + 36,
        stack_high=0x3000,
    ) == (None, "saved-context-unreadable")
    assert decode_cm4f_saved_context(
        arm_top,
        arm_mem,
        basic=ARMV7M_CM4F_BASIC,
        fpu=ARMV7M_CM4F_FPU,
        endian="little",
        stack_low=0x1000,
        stack_high=arm_top + 34,
    ) == (None, "saved-context-unreadable")
    assert (
        decode_cm4f_saved_context(
            arm_top,
            arm_mem,
            basic=ARMV7M_CM4F_BASIC,
            fpu=ARMV7M_CM4F_FPU,
            endian="little",
            stack_low=arm_top + 16,
            stack_high=0x3000,
        )[0]
        is None
    )
    assert (
        decode_cm4f_saved_context(
            arm_top,
            arm_mem,
            basic=ARMV7M_CM4F_BASIC,
            fpu=ARMV7M_CM4F_FPU,
            endian="little",
            stack_low=0x1000,
            stack_high=arm_top + 64,
        )[0]
        is None
    )

    # raw_context_words enforces stack_low even when memory exists.
    assert (
        raw_context_words(
            ARMV7M_INTEGER,
            arm_top,
            arm_mem,
            count=2,
            stack_low=arm_top + 4,
            stack_high=0x3000,
        )
        is None
    )

    # MPU context_low/context_high bounds on PSPLIM.
    mpu_mem = _Memory()
    mpu_top = 0x3000
    for register, offset in ARMV8M_MAINLINE_MPU_INTEGER.registers:
        mpu_mem.word(mpu_top + offset, 0x100 + register)
    mpu_mem.word(mpu_top - 24, 0x1235)
    mpu_mem.word(mpu_top - 20, 0x61000000)
    mpu_mem.word(mpu_top - 28, 0x222)
    mpu_mem.word(mpu_top - 16, 0x2080)
    mpu_mem.word(mpu_top - 12, 0x2000)
    assert (
        decode_saved_context(
            ARMV8M_MAINLINE_MPU_INTEGER,
            mpu_top,
            mpu_mem,
            endian="little",
            stack_low=0x2000,
            stack_high=0x2100,
            context_low=mpu_top - 80,
            context_high=mpu_top,
        )[1]
        == "ok"
    )
    assert decode_saved_context(
        ARMV8M_MAINLINE_MPU_INTEGER,
        mpu_top,
        mpu_mem,
        endian="little",
        stack_low=0x2000,
        stack_high=0x2100,
        context_low=mpu_top - 8,
        context_high=mpu_top,
    ) == (None, "no-saved-context")

    # validate_armv8m_live_registers boundary conditions.
    assert (
        validate_armv8m_live_registers(
            -8,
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
            0x1001,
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
            0x2500,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=None,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x2000,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=None,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x2000,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x1000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x3800,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x3000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            -8,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x4000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x1001,
            0x00,
            mpu=False,
            exception_number=11,
            sp=0x3000,
            process_sp=0x4000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )

    # Armv8-M Mainline FPU with active SFPA (bit 3) is admitted only when fpu=True.
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x0E,
            mpu=False,
            fpu=False,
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
            0x0E,
            mpu=False,
            fpu=True,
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
            0x1000,
            0x0F,
            mpu=True,
            fpu=True,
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
            0x1000,
            0x1E,
            mpu=True,
            fpu=True,
            exception_number=0,
            sp=0x2000,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
        )
        == "unsupported-extension-context"
    )

    # validate_cm33_stage_psplim boundary conditions.
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-tcb",
            "new",
            read=_Memory(),
            task_top=arm_top,
            psp=arm_top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=-8,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-tcb",
            "new",
            read=_Memory(),
            task_top=arm_top,
            psp=arm_top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "live-frame",
            "old",
            read=cm33_mem,
            task_top=arm_top,
            psp=arm_top + 40,
            sw_size=40,
            task_low=-8,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=-8,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "live-frame",
            "old",
            read=cm33_mem,
            task_top=arm_top,
            psp=arm_top + 40,
            sw_size=40,
            task_low=0,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "live-frame",
            "old",
            read=cm33_mem,
            task_top=arm_top,
            psp=arm_top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1001,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "first-start-saved",
            "new",
            read=_Memory(),
            task_top=arm_top,
            psp=arm_top + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        is None
    )
    buf_mem = _Memory()
    buf_mem.word(0x1800, 0x1000)
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=buf_mem,
            task_top=0x1400,
            psp=0x1800 + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=buf_mem,
            task_top=0x1400,
            psp=0x1800 + 40,
            sw_size=40,
            task_low=0x1808,
            task_high=0x3000,
            seed_sp=0x2000,
            live_psplim=0x1808,
        )
        == "scheduler-context-unreadable"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33",
            "saved-buffer",
            "old",
            read=buf_mem,
            task_top=0x1400,
            psp=0x1800 + 40,
            sw_size=40,
            task_low=0x1000,
            task_high=0x1802,
            seed_sp=0x2000,
            live_psplim=0x1000,
        )
        == "scheduler-context-unreadable"
    )


def test_arm_profile_selection_and_pendsv_decode_edges(monkeypatch):
    """Armv6-M selection, PendSV decode guards, and Armv8-M configuration evidence."""
    import struct

    import freertos.stack_frame_profile as profile_module
    from core.elf import ElfImage
    from freertos.stack_frame_profile import (
        ARMV6M_INTEGER,
        ARMV8M_MAINLINE_FPU,
        _pendsv_thumb_instructions,
        select_context,
    )
    from tests.unit.core.oracle_support import (
        SectionSpec,
        SymbolSpec,
        attributes_blob,
        build_elf,
    )

    def _arm_elf(*, isa_attr, text, symbols):
        attrs = attributes_blob(b"aeabi", isa_attr)
        raw = build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(".text", 0x1000, text, 1, 6),
                SectionSpec(".ARM.attributes", 0, attrs, 0x70000003, 0),
            ),
            symbols=symbols,
        )
        elf = ElfImage.from_bytes(raw)
        assert elf is not None
        return elf

    from dataclasses import replace

    bx_lr = struct.pack("<H", 0x4770)
    armv6m_attr = ((5, "6-M"), (6, 11), (7, "M"), (28, 0))
    armv7_attr = ((5, "7E-M"), (6, 13), (7, "M"), (28, 0))
    armv8m_attr = ((5, "8-M"), (6, 17), (7, "M"), (28, 0))
    fpu_attr = ((5, "8-M"), (6, 17), (7, "M"), (28, 1))

    # Armv6-M selects its integer profile through the shared Armv8-M evidence path.
    v6_elf = _arm_elf(
        isa_attr=armv6m_attr,
        text=bx_lr * 4,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, 2, 2),
            SymbolSpec("pxPortInitialiseStack", 0x1004, 2, 2),
        ),
    )
    v6_selection = select_context(v6_elf)
    assert v6_selection.reason == "ok" and v6_selection.context == ARMV6M_INTEGER

    # An image without CPU attributes fails before profile selection.
    assert (
        select_context(
            ElfImage(pointer_size=4, endian="little", machine=0, sections=())
        ).reason
        == "unsupported-cpu"
    )

    # PendSV decoding requires one sized candidate inside the code section.
    assert (
        _pendsv_thumb_instructions(
            ElfImage(pointer_size=4, endian="little", machine=40, sections=())
        )
        == ()
    )
    ambiguous = _arm_elf(
        isa_attr=armv7_attr,
        text=bx_lr * 4,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, 2, 2),
            SymbolSpec("PendSV_Handler", 0x1002, 2, 2),
        ),
    )
    assert _pendsv_thumb_instructions(ambiguous) == ()
    outside = _arm_elf(
        isa_attr=armv7_attr,
        text=bx_lr * 4,
        symbols=(SymbolSpec("PendSV_Handler", 0x2000, 2, 2),),
    )
    assert _pendsv_thumb_instructions(outside) == ()
    # A span that ends inside a halfword keeps the instructions decoded so far.
    truncated = _arm_elf(
        isa_attr=armv7_attr,
        text=bx_lr * 2,
        symbols=(SymbolSpec("PendSV_Handler", 0x1000, 3, 2),),
    )
    stopped = _pendsv_thumb_instructions(truncated)
    assert len(stopped) == 1 and stopped[0].mnemonic == "bx"

    # Unsupported Armv8-M FPU configurations are refused with their evidence reason.
    cm33_fpu = _arm_elf(
        isa_attr=fpu_attr,
        text=struct.pack("<HHHH", 0xED20, 0x8A10, 0xEC90, 0x8A10) + bx_lr,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, 10, 2),
            SymbolSpec("pxPortInitialiseStack", 0x100C, 2, 2),
        ),
    )
    rejected = select_context(
        cm33_fpu,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "0",
            "configENABLE_MVE": "1",
        },
    )
    assert rejected.reason == "unsupported-extension-context"
    # A profile that is not live-validated cannot be selected even with clean evidence.
    monkeypatch.setattr(
        profile_module,
        "ARMV8M_MAINLINE_FPU",
        replace(ARMV8M_MAINLINE_FPU, validation="file-only"),
    )
    unverified = select_context(
        cm33_fpu,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "0",
        },
    )
    assert unverified.reason == "unverified-port"

    # MPU + FPU requires VFP stacking evidence or prvSetupFPU.
    mpu_elf = _arm_elf(
        isa_attr=armv8m_attr,
        text=bx_lr * 4,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, 2, 2),
            SymbolSpec("pxPortInitialiseStack", 0x1004, 2, 2),
        ),
    )
    fpu_mpu_missing = select_context(
        mpu_elf,
        mpu=True,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "1",
            "configUSE_MPU_WRAPPERS_V1": "0",
        },
    )
    assert fpu_mpu_missing.reason == "unrecognizable-stack-frame-layout"

    mpu_fpu_elf = _arm_elf(
        isa_attr=fpu_attr,
        text=struct.pack("<HHHH", 0xECA1, 0x8A10, 0xED31, 0x8A10) + bx_lr,
        symbols=(
            SymbolSpec("PendSV_Handler", 0x1000, 10, 2),
            SymbolSpec("pxPortInitialiseStack", 0x100C, 2, 2),
        ),
    )
    fpu_mpu_ok = select_context(
        mpu_fpu_elf,
        mpu=True,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "1",
            "configUSE_MPU_WRAPPERS_V1": "0",
        },
    )
    assert fpu_mpu_ok.reason == "ok"
    assert fpu_mpu_ok.context == ARMV8M_MAINLINE_MPU_INTEGER
    assert fpu_mpu_ok.alt_context == ARMV8M_MAINLINE_MPU_FPU

    smp_fpu_ok = select_context(
        cm33_fpu,
        smp=True,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "0",
        },
    )
    assert smp_fpu_ok.reason == "ok"
    assert smp_fpu_ok.context == ARMV8M_MAINLINE_SMP_INTEGER
    assert smp_fpu_ok.alt_context == ARMV8M_MAINLINE_SMP_FPU

    smp_mpu_fpu_refused = select_context(
        mpu_fpu_elf,
        smp=True,
        mpu=True,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "1",
            "configUSE_MPU_WRAPPERS_V1": "0",
        },
    )
    assert smp_mpu_fpu_refused.reason == "unsupported-extension-context"


# --- stack_frame_profile: PendSV decode and Armv8-M configuration evidence ---

_PENDSV_ADDRESS = 0x1000
_THUMB_VSTMDB = struct.pack("<HH", 0xED20, 0x8A10)
_THUMB_VLDMIA = struct.pack("<HH", 0xECB0, 0x8A10)
_THUMB_VSTMIA = struct.pack("<HH", 0xECA1, 0x8A10)
_THUMB_VLDMDB = struct.pack("<HH", 0xED31, 0x8A10)
_THUMB_MRS_PSPLIM = struct.pack("<HH", 0xF3EF, 0x800B)
_THUMB_MSR_PSPLIM = struct.pack("<HH", 0xF380, 0x880B)
_THUMB_MRS_PSP = struct.pack("<HH", 0xF3EF, 0x8009)
_THUMB_NOP32 = struct.pack("<HH", 0xF3AF, 0x8000)
_THUMB_NOP16 = struct.pack("<H", 0xBF00)


def _pendsv_image(
    code, *, start=_PENDSV_ADDRESS, size=None, flags=6, extra=(), symbols=()
):
    from core.elf import ElfImage
    from tests.unit.core.oracle_support import SectionSpec, SymbolSpec, build_elf

    raw = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(SectionSpec(".text", start, code, 1, flags), *extra),
        symbols=(
            SymbolSpec(
                "PendSV_Handler",
                start,
                len(code) if size is None else size,
                2,
            ),
            *symbols,
        ),
    )
    elf = ElfImage.from_bytes(raw)
    assert elf is not None
    return elf


def test_freertos_pendsv_decode_classifies_psplim_and_vfp_accesses() -> None:
    from freertos.stack_frame_profile import (
        _pendsv_has_vfp_stacking,
        _pendsv_thumb_instructions,
        _pendsv_uses_psplim,
    )

    assert _pendsv_uses_psplim(_pendsv_image(_THUMB_MRS_PSPLIM)) is True
    assert _pendsv_uses_psplim(_pendsv_image(_THUMB_MSR_PSPLIM)) is True
    assert _pendsv_uses_psplim(_pendsv_image(_THUMB_MRS_PSP)) is False
    assert _pendsv_uses_psplim(_pendsv_image(_THUMB_VSTMDB)) is False
    assert _pendsv_has_vfp_stacking(_pendsv_image(_THUMB_VSTMDB)) is True
    assert _pendsv_has_vfp_stacking(_pendsv_image(_THUMB_VLDMIA)) is True
    assert _pendsv_has_vfp_stacking(_pendsv_image(_THUMB_VSTMIA)) is True
    assert _pendsv_has_vfp_stacking(_pendsv_image(_THUMB_VLDMDB)) is True
    assert _pendsv_has_vfp_stacking(_pendsv_image(_THUMB_MRS_PSPLIM)) is False
    mnemonics = [
        insn.mnemonic
        for insn in _pendsv_thumb_instructions(
            _pendsv_image(_THUMB_MRS_PSPLIM + _THUMB_MSR_PSPLIM + _THUMB_VLDMIA)
        )
    ]
    assert mnemonics == ["mrs", "msr", "vldmia"]


def test_freertos_pendsv_decode_enforces_the_verified_span() -> None:
    from freertos.stack_frame_profile import _pendsv_thumb_instructions

    # A symbol that runs past its code section is not decoded.
    overrun = _pendsv_image(_THUMB_NOP32 * 2, size=16)
    assert _pendsv_thumb_instructions(overrun) == ()
    # Both edges of the decoded span must be executable.
    straddling = _pendsv_image(
        _THUMB_NOP32 + _THUMB_NOP16,
        size=8,
        extra=(_tail_section(),),
    )
    assert [insn.mnemonic for insn in _pendsv_thumb_instructions(straddling)] == [
        "nop",
        "nop",
    ]


def test_freertos_pendsv_decode_caps_the_span_and_instruction_count() -> None:
    from freertos.stack_frame_profile import _pendsv_thumb_instructions

    within = _pendsv_thumb_instructions(_pendsv_image(_THUMB_NOP32 * 256))
    assert len(within) == 256
    assert {insn.mnemonic for insn in within} == {"nop"}
    beyond = _pendsv_thumb_instructions(
        _pendsv_image(_THUMB_NOP32 * 256 + _THUMB_NOP16, size=1025)
    )
    assert beyond == ()
    capped = _pendsv_thumb_instructions(_pendsv_image(_THUMB_NOP16 * 260))
    assert len(capped) == 256


def test_freertos_cm4f_port_rejects_a_psplim_pendsv() -> None:
    from core.elf import Cpu
    from freertos.stack_frame_profile import _is_cm4f_port
    from tests.unit.core.oracle_support import SymbolSpec

    cpu = Cpu("armv7e-m", "arm", "ok", "aapcs32-vfp")
    systick = (SymbolSpec("xPortSysTickHandler", 0x2000, 2, 2),)
    psplim = _pendsv_image(
        _THUMB_VSTMDB + _THUMB_MRS_PSPLIM,
        symbols=systick,
    )
    assert _is_cm4f_port(psplim, cpu) is False
    assert _is_cm4f_port(_pendsv_image(_THUMB_VSTMDB, symbols=systick), cpu) is True
    assert _is_cm4f_port(_pendsv_image(_THUMB_VSTMDB), cpu) is False


def _tail_section():
    from tests.unit.core.oracle_support import SectionSpec

    return SectionSpec(".tail", _PENDSV_ADDRESS + 7, b"\xbf\x00", 1, 6)


def _arm_attributes_elf(isa_attr, text, symbols):
    from core.elf import ElfImage
    from tests.unit.core.oracle_support import (
        SectionSpec,
        SymbolSpec,
        attributes_blob,
        build_elf,
    )

    specs = tuple(SymbolSpec(name, value, size, 2) for name, value, size in symbols)
    raw = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(".text", 0x1000, text, 1, 6),
            SectionSpec(
                ".ARM.attributes", 0, attributes_blob(b"aeabi", isa_attr), 0x70000003, 0
            ),
        ),
        symbols=specs,
    )
    elf = ElfImage.from_bytes(raw)
    assert elf is not None
    return elf


def test_freertos_armv8m_selection_reports_exact_evidence() -> None:
    from freertos.stack_frame_profile import select_context

    fpu_attr = ((5, "8-M"), (6, 17), (7, "M"), (28, 1))
    fpu_elf = _arm_attributes_elf(
        fpu_attr,
        _THUMB_VSTMDB + _THUMB_NOP32,
        (
            ("PendSV_Handler", 0x1000, 4),
            ("pxPortInitialiseStack", 0x1004, 4),
        ),
    )
    selection = select_context(
        fpu_elf,
        macros={
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "0",
        },
    )
    assert selection.reason == "ok"
    assert selection.evidence == (
        "aapcs32-vfp ABI",
        "port symbols",
        "kernel configuration",
    )


def test_freertos_arm_selection_reports_unsupported_extension_evidence() -> None:
    from freertos.stack_frame_profile import select_context

    vfp_attr = ((5, "7E-M"), (6, 13), (7, "M"), (28, 1))
    vfp_elf = _arm_attributes_elf(
        vfp_attr,
        _THUMB_NOP32,
        (("PendSV_Handler", 0x1000, 4),),
    )
    selection = select_context(vfp_elf)
    assert selection.reason == "unsupported-extension-context"
    assert selection.evidence == ("aapcs32-vfp ABI",)


def test_freertos_armv6m_mpu_selection_is_unverified() -> None:
    from freertos.stack_frame_profile import select_context

    armv6m_attr = ((5, "6-M"), (6, 11), (7, "M"), (28, 0))
    elf = _arm_attributes_elf(
        armv6m_attr,
        _THUMB_NOP32,
        (
            ("PendSV_Handler", 0x1000, 4),
            ("pxPortInitialiseStack", 0x1004, 4),
        ),
    )
    assert select_context(elf, mpu=True).reason == "unverified-port"


# ---------------------------------------------------------------------------
# MPU v2 syscall metadata, PSPLIM validation, and syscall-exit bridge hooks
# ---------------------------------------------------------------------------

from core.backtrace.unwind_segments import (  # noqa: E402
    ExceptionTransitionContext,
    StackSegment,
)
from freertos.backtrace.unwind import (  # noqa: E402
    MpuSyscallContext,
    compose_mpu_syscall_bridge,
    mpu_syscall_active,
    mpu_syscall_restored_sp,
    validate_mpu_syscall_seed,
    validate_saved_mpu_syscall_seed,
)

_SYSCALL = MpuSyscallContext(
    syscall_low=0x20005000,
    syscall_high=0x20005200,
    pul_task_stack=0x28000C00,
    entry_lr=0x10001235,
    entry_psplim=0x28000000,
    has_padding=False,
)


def _syscall_task_segment() -> StackSegment:
    return StackSegment(
        "task:0x2000",
        "worker",
        0x28000000,
        0x28001000,
        "task-recorded",
        "process",
        "task",
    )


def _syscall_context(
    *,
    value: int = 0x10001235,
    segment: StackSegment,
    _syscall: MpuSyscallContext | None = _SYSCALL,
):
    return ExceptionTransitionContext(
        value=value,
        registers={4: 0x44, 13: 0x20005080},
        frame_sp=0x20005080,
        current_segment=segment,
        segments={segment.ident: segment},
        process_sp=0x20005080,
        read=lambda _address, _size: None,
        stkalign=True,
        remaining_exception_bytes=64,
    )


def test_mpu_syscall_metadata_helpers_and_seed_validation():
    assert mpu_syscall_active(None, 0x20005080) is False
    inactive = replace(_SYSCALL, pul_task_stack=0)
    assert mpu_syscall_active(inactive, 0x20005080) is False
    assert mpu_syscall_active(_SYSCALL, 0x20005080) is True
    assert mpu_syscall_restored_sp(_SYSCALL) == 0x28000C00
    padded = replace(_SYSCALL, has_padding=True)
    assert mpu_syscall_restored_sp(padded) == 0x28000C04

    assert (
        validate_mpu_syscall_seed(
            None,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
            psplim=0x20005000,
        )
        is None
    )
    assert (
        validate_mpu_syscall_seed(
            _SYSCALL,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
            psplim=0x20005000,
        )
        is None
    )
    assert (
        validate_mpu_syscall_seed(
            _SYSCALL,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
            psplim=0x20004F00,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_mpu_syscall_seed(
            replace(_SYSCALL, pul_task_stack=0x30000000),
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
            psplim=0x20005000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_mpu_syscall_seed(
            replace(_SYSCALL, entry_psplim=0x28000004),
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
            psplim=0x20005000,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_saved_mpu_syscall_seed(
            None,
            top=0x3000,
            read=lambda _a, _s: None,
            context_low=0x1000,
            context_high=0x4000,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
        )
        is None
    )
    memory = _Memory()
    memory.word(0x3000 - 12, 0x20005000)
    assert (
        validate_saved_mpu_syscall_seed(
            _SYSCALL,
            top=0x3000,
            read=memory,
            context_low=0x1000,
            context_high=0x4000,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
        )
        is None
    )
    assert (
        validate_saved_mpu_syscall_seed(
            _SYSCALL,
            top=0x3000,
            read=lambda _a, _s: None,
            context_low=0x1000,
            context_high=0x4000,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
        )
        == "saved-context-unreadable"
    )


def test_armv8m_live_registers_validate_active_syscall_psplim():
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x2,
            mpu=True,
            exception_number=0,
            sp=0x20005080,
            process_sp=None,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x20004F00,
            0x2,
            mpu=True,
            exception_number=0,
            sp=0x20005080,
            process_sp=None,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x2,
            mpu=True,
            exception_number=16,
            sp=0x20004000,
            process_sp=0x20005080,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x20004F00,
            0x2,
            mpu=True,
            exception_number=16,
            sp=0x20004000,
            process_sp=0x20005080,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
        )
        == "unsupported-extension-context"
    )


def test_validate_cm33_stage_psplim_mpu_syscall_and_legacy_guards():
    reader = _Memory()
    reader.word(0x4000, 0)
    reader.word(0x2000 - 12, 0x20005000)
    # Non-syscall in-TCB live and old-owner PSPLIM checks.
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "live-frame",
            "old",
            read=reader,
            task_top=0x4000,
            psp=0x28000E00,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x28000E20,
            live_psplim=0x28000E28,
            context_in_tcb=True,
            context_low=0x2000,
            context_high=0x2200,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "saved-tcb",
            "old",
            read=reader,
            task_top=0x4000,
            psp=0x28000E00,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x28000E20,
            live_psplim=0x28000E28,
            context_in_tcb=True,
            context_low=0x2000,
            context_high=0x2200,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "saved-buffer",
            "new",
            read=reader,
            task_top=0x4000,
            psp=0x28000E00,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x28000E20,
            live_psplim=0x28000000,
            context_in_tcb=True,
            context_low=0x2000,
            context_high=0x2200,
        )
        == "scheduler-frame-layout-unproven"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "unknown-seed",
            "new",
            read=reader,
            task_top=0x4000,
            psp=0x28000E00,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x28000E20,
            live_psplim=0x28000000,
            context_in_tcb=True,
            context_low=0x2000,
            context_high=0x2200,
        )
        is None
    )
    # Active syscall saved-tcb and first-start-saved paths.
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "saved-tcb",
            "old",
            read=reader,
            task_top=0x2000,
            psp=0x20005080,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x200050A0,
            live_psplim=0x20005000,
            context_in_tcb=True,
            context_low=0x1F00,
            context_high=0x2200,
            syscall=_SYSCALL,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "saved-tcb",
            "new",
            read=reader,
            task_top=0x2000,
            psp=0x20005080,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x200050A0,
            live_psplim=0x28000000,
            context_in_tcb=True,
            context_low=0x1F00,
            context_high=0x2200,
            syscall=_SYSCALL,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "first-start-saved",
            "new",
            read=lambda _a, _s: None,
            task_top=0x2000,
            psp=0x20005080,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x200050A0,
            live_psplim=0x28000000,
            context_in_tcb=True,
            context_low=0x1F00,
            context_high=0x2200,
            syscall=_SYSCALL,
        )
        == "scheduler-context-unreadable"
    )


def test_compose_mpu_syscall_bridge_detector_and_all_hook_gates():
    task_seg = _syscall_task_segment()
    syscall_seg = StackSegment(
        "task-syscall",
        "worker:syscall",
        0x20005000,
        0x20005200,
        "mpu-syscall-buffer",
        "process",
        "task",
    )
    elf = type(
        "Elf", (), {"is_code": staticmethod(lambda pc: pc == _SYSCALL.entry_lr & ~1)}
    )()
    detector, hook = compose_mpu_syscall_bridge(
        syscall=_SYSCALL,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
    )
    assert detector(0x10002000) is True
    assert detector(0x10002002) is False
    assert hook(_syscall_context(segment=syscall_seg)) is None
    transition = hook(_syscall_context(value=0x10002001, segment=syscall_seg))
    assert transition is not None and not isinstance(transition, str)
    assert transition.segment == task_seg
    assert transition.pc == _SYSCALL.entry_lr & ~1
    assert transition.sp == 0x28000C00
    assert transition.registers[13] == 0x28000C00
    assert transition.registers[14] == _SYSCALL.entry_lr
    assert transition.registers[15] == _SYSCALL.entry_lr & ~1
    assert transition.method == "exception"
    assert transition.source == "syscall-exit"
    assert transition.value == 0x10002001
    assert "syscall-exit" in transition.evidence

    base_detector = lambda _pc: True  # noqa: E731
    base_hook = lambda _ctx: "base-hook"  # noqa: E731
    detector_with_base, hook_with_base = compose_mpu_syscall_bridge(
        syscall=_SYSCALL,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
        base_detector=base_detector,
        base_hook=base_hook,
    )
    assert detector_with_base(0) is True
    assert hook_with_base(_syscall_context(value=0, segment=syscall_seg)) == "base-hook"
    assert hook_with_base(_syscall_context(segment=task_seg)) == "base-hook"
    _, hook_no_exit = compose_mpu_syscall_bridge(
        syscall=_SYSCALL,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=None,
        elf=elf,
        base_hook=base_hook,
    )
    assert (
        hook_no_exit(_syscall_context(value=0x10002000, segment=syscall_seg))
        == "base-hook"
    )

    assert (
        hook(_syscall_context(value=0x10002001, segment=task_seg))
        == "syscall-bridge-context-unproven"
    )
    _, hook_no_syscall = compose_mpu_syscall_bridge(
        syscall=None,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
    )
    assert (
        hook_no_syscall(_syscall_context(value=0x10002001, segment=syscall_seg))
        == "syscall-bridge-context-unproven"
    )
    bad_stack = replace(_SYSCALL, pul_task_stack=0x30000000)
    _, hook_bad_stack = compose_mpu_syscall_bridge(
        syscall=bad_stack,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
    )
    assert (
        hook_bad_stack(_syscall_context(value=0x10002001, segment=syscall_seg))
        == "syscall-bridge-stack-outside-bounds"
    )
    bad_psplim = replace(_SYSCALL, entry_psplim=0x28000004)
    _, hook_bad_psplim = compose_mpu_syscall_bridge(
        syscall=bad_psplim,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
    )
    assert (
        hook_bad_psplim(_syscall_context(value=0x10002001, segment=syscall_seg))
        == "syscall-bridge-psplim-invalid"
    )
    bad_lr = replace(_SYSCALL, entry_lr=0x10009999)
    _, hook_bad_lr = compose_mpu_syscall_bridge(
        syscall=bad_lr,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
    )
    assert (
        hook_bad_lr(_syscall_context(value=0x10002001, segment=syscall_seg))
        == "syscall-bridge-entry-not-code"
    )
    _, hook_no_elf = compose_mpu_syscall_bridge(
        syscall=_SYSCALL,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=None,
    )
    assert (
        hook_no_elf(_syscall_context(value=0x10002001, segment=syscall_seg))
        == "syscall-bridge-entry-not-code"
    )


def test_validate_mpu_syscall_boundaries_and_arming_forwarding(monkeypatch):
    import freertos.backtrace.unwind as unwind_mod

    # Syscall stack membership is inclusive at both endpoints.
    assert mpu_syscall_active(_SYSCALL, 0x20005000) is True
    assert mpu_syscall_active(_SYSCALL, 0x20005200) is True
    assert mpu_syscall_active(_SYSCALL, 0x20004FFC) is False
    assert mpu_syscall_active(_SYSCALL, 0x20005204) is False

    # A syscall metadata argument with a seed outside the syscall stack is inactive.
    assert (
        validate_mpu_syscall_seed(
            _SYSCALL,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20004F00,
            psplim=0x20005000,
        )
        is None
    )
    for pul_task_stack in (0x28000000, 0x28001000):
        syscall = replace(_SYSCALL, pul_task_stack=pul_task_stack)
        assert (
            validate_mpu_syscall_seed(
                syscall,
                task_low=0x28000000,
                task_high=0x28001000,
                seed_sp=0x20005080,
                psplim=0x20005000,
            )
            is None
        )

    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []
    real_slot = unwind_mod.read_slot

    def slot_spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real_slot(*args, **kwargs)

    monkeypatch.setattr(unwind_mod, "read_slot", slot_spy)
    memory = _Memory()
    memory.word(0x3000 - 12, 0x20005000)
    assert (
        validate_saved_mpu_syscall_seed(
            _SYSCALL,
            top=0x3000,
            read=memory,
            context_low=0x1000,
            context_high=0x4000,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x20005080,
        )
        is None
    )
    assert calls and calls[-1][1]["stack_low"] == 0x1000
    assert calls[-1][1]["stack_high"] == 0x4000


def test_validate_cm33_stage_psplim_all_mpu_syscall_branches(monkeypatch):
    import freertos.backtrace.unwind as unwind_mod

    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []
    real_slot = unwind_mod.read_slot

    def slot_spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real_slot(*args, **kwargs)

    monkeypatch.setattr(unwind_mod, "read_slot", slot_spy)
    invalid_reader = _Memory()
    invalid_reader.word(0x2000 - 12, 0x20004F00)

    # Each in-TCB live seed kind validates the live PSPLIM against task bounds.
    for seed_kind in (
        "live-frame",
        "live-frame-new",
        "saved-tcb-partial",
        "first-start-live",
    ):
        assert (
            validate_cm33_stage_psplim(
                "arm-cm33-mpu",
                seed_kind,
                "old",
                read=invalid_reader,
                task_top=0x4000,
                psp=0x28000E00,
                sw_size=0,
                task_low=0x28000000,
                task_high=0x28001000,
                seed_sp=0x28000E20,
                live_psplim=0x28000E28,
                context_in_tcb=True,
                context_low=0x2000,
                context_high=0x2200,
            )
            == "unsupported-extension-context"
        ), seed_kind

    # Active-syscall live paths validate through the MPU syscall metadata.
    syscall = _SYSCALL
    for seed_kind in (
        "live-frame",
        "live-frame-new",
        "saved-tcb-partial",
        "first-start-live",
    ):
        assert (
            validate_cm33_stage_psplim(
                "arm-cm33-mpu",
                seed_kind,
                "old",
                read=invalid_reader,
                task_top=0x4000,
                psp=0x20005080,
                sw_size=0,
                task_low=0x28000000,
                task_high=0x28001000,
                seed_sp=0x200050A0,
                live_psplim=0x20004F00,
                context_in_tcb=True,
                context_low=0x2000,
                context_high=0x2200,
                syscall=syscall,
            )
            == "unsupported-extension-context"
        ), seed_kind
        assert (
            validate_cm33_stage_psplim(
                "arm-cm33-mpu",
                seed_kind,
                "old",
                read=invalid_reader,
                task_top=0x4000,
                psp=0x20005080,
                sw_size=0,
                task_low=0x28000000,
                task_high=0x28001000,
                seed_sp=0x200050A0,
                live_psplim=0x20004F00,
                context_in_tcb=True,
                context_low=0x2000,
                context_high=0x2200,
                syscall=None,
            )
            == "unsupported-extension-context"
        ), seed_kind

    # Old-owner saved-tcb active syscall path validates live PSPLIM metadata and
    # the new-owner path reads the saved PSPLIM slot with context bounds.
    for owner in ("old", "new"):
        assert (
            validate_cm33_stage_psplim(
                "arm-cm33-mpu",
                "saved-tcb",
                owner,
                read=invalid_reader,
                task_top=0x2000,
                psp=0x20005080,
                sw_size=0,
                task_low=0x28000000,
                task_high=0x28001000,
                seed_sp=0x200050A0,
                live_psplim=0x20004F00,
                context_in_tcb=True,
                context_low=0x1F00,
                context_high=0x2200,
                syscall=syscall,
            )
            == "unsupported-extension-context"
        ), owner
    calls.clear()
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "saved-tcb",
            "old",
            read=invalid_reader,
            task_top=0x2000,
            psp=0x20005080,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x200050A0,
            live_psplim=0x20004F00,
            context_in_tcb=True,
            context_low=0x1F00,
            context_high=0x2200,
            syscall=syscall,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "saved-tcb",
            "old",
            read=invalid_reader,
            task_top=0x2000,
            psp=0x20005080,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x200050A0,
            live_psplim=0,
            context_in_tcb=True,
            context_low=0x1F00,
            context_high=0x2200,
            syscall=None,
        )
        is None
    )
    assert (
        validate_cm33_stage_psplim(
            "arm-cm33-mpu",
            "first-start-saved",
            "new",
            read=invalid_reader,
            task_top=0x2000,
            psp=0x20005080,
            sw_size=0,
            task_low=0x28000000,
            task_high=0x28001000,
            seed_sp=0x200050A0,
            live_psplim=0x20005000,
            context_in_tcb=True,
            context_low=0x1F00,
            context_high=0x2200,
            syscall=syscall,
        )
        == "unsupported-extension-context"
    )
    assert calls and calls[-1][0][1] == 0x2000 - 12
    assert calls[-1][0][2] == 4
    assert calls[-1][1]["stack_low"] == 0x1F00
    assert calls[-1][1]["stack_high"] == 0x2200

    for seed_kind in ("saved-buffer", "restore-buffer", "first-start-buffer"):
        assert (
            validate_cm33_stage_psplim(
                "arm-cm33-mpu",
                seed_kind,
                "new",
                read=invalid_reader,
                task_top=0x4000,
                psp=0x28000E00,
                sw_size=40,
                task_low=0x28000000,
                task_high=0x28001000,
                seed_sp=0x28000E20,
                live_psplim=0x28000000,
                context_in_tcb=True,
                context_low=0x2000,
                context_high=0x2200,
            )
            == "scheduler-frame-layout-unproven"
        ), seed_kind


def test_validate_armv8m_live_register_masks_and_syscall_boolean_gates():
    common = {
        "exception_number": 0,
        "sp": 0x20005080,
        "process_sp": None,
        "stack_low": 0x28000000,
        "stack_high": 0x28001000,
    }

    # Default fpu=False rejects SFPA bit 3 in CONTROL.
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x0A,
            mpu=False,
            **common,
        )
        == "unsupported-extension-context"
    )
    # fpu=True rejects nPRIV bit 0 for a non-MPU thread task.
    assert (
        validate_armv8m_live_registers(
            0x1000,
            0x0F,
            mpu=False,
            fpu=True,
            **common,
        )
        == "unsupported-extension-context"
    )

    # Thread-mode syscall gate: every operand must be present for the syscall
    # PSPLIM check; disabling any guard falls back to ordinary stack checks.
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=False,
            sp=0x20005080,
            process_sp=None,
            stack_low=0x28000000,
            stack_high=0x28001000,
            exception_number=0,
            syscall=_SYSCALL,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=True,
            sp=0x20005080,
            process_sp=None,
            stack_low=None,
            stack_high=0x28001000,
            exception_number=0,
            syscall=_SYSCALL,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=True,
            sp=0x20005080,
            process_sp=None,
            stack_low=0x28000000,
            stack_high=None,
            exception_number=0,
            syscall=_SYSCALL,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x3000,
            0x02,
            mpu=True,
            sp=0x2000,
            process_sp=None,
            stack_low=0x1000,
            stack_high=0x2000,
            exception_number=0,
            syscall=None,
        )
        == "unsupported-extension-context"
    )

    # Handler-mode syscall gate mirrors the same conjunction.
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=False,
            process_sp=0x20005080,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
            sp=0x3000,
            exception_number=16,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x20004F00,
            0x02,
            mpu=False,
            process_sp=0x20005080,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
            sp=0x3000,
            exception_number=16,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x0800,
            0x02,
            mpu=True,
            process_sp=0x2000,
            stack_low=0x1000,
            stack_high=0x3000,
            syscall=None,
            sp=0x3000,
            exception_number=16,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=True,
            process_sp=0x20005080,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=None,
            sp=0x3000,
            exception_number=16,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=True,
            process_sp=None,
            stack_low=0x28000000,
            stack_high=0x28001000,
            syscall=_SYSCALL,
            sp=0x3000,
            exception_number=16,
        )
        is None
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=True,
            process_sp=0x20005080,
            stack_low=None,
            stack_high=0x28001000,
            syscall=_SYSCALL,
            sp=0x3000,
            exception_number=16,
        )
        == "unsupported-extension-context"
    )
    assert (
        validate_armv8m_live_registers(
            0x20005000,
            0x02,
            mpu=True,
            process_sp=0x20005080,
            stack_low=0x28000000,
            stack_high=None,
            syscall=_SYSCALL,
            sp=0x3000,
            exception_number=16,
        )
        == "unsupported-extension-context"
    )


def test_compose_mpu_syscall_bridge_boundaries_and_base_hook_context():
    task_seg = _syscall_task_segment()
    syscall_seg = StackSegment(
        "task-syscall",
        "worker:syscall",
        0x20005000,
        0x20005200,
        "mpu-syscall-buffer",
        "process",
        "task",
    )
    elf = type(
        "Elf",
        (),
        {"is_code": staticmethod(lambda pc: pc in {_SYSCALL.entry_lr & ~1, 0})},
    )()
    for restored in (0x28000000, 0x28001000):
        syscall = replace(_SYSCALL, pul_task_stack=restored)
        _, hook = compose_mpu_syscall_bridge(
            syscall=syscall,
            task_segment=task_seg,
            task_low=0x28000000,
            task_high=0x28001000,
            exit_symbol=0x10002001,
            elf=elf,
        )
        transition = hook(_syscall_context(value=0x10002001, segment=syscall_seg))
        assert not isinstance(transition, str)
        assert transition.sp == restored
        assert transition.bytes_read == 0

    marker = _syscall_context(segment=syscall_seg)
    seen = []

    def base_hook(ctx):
        seen.append(ctx)
        return "fallback"

    _, hook = compose_mpu_syscall_bridge(
        syscall=_SYSCALL,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
        base_hook=base_hook,
    )
    assert hook(marker) == "fallback"
    assert seen == [marker]
    zero_entry = replace(_SYSCALL, entry_lr=1)
    _, zero_hook = compose_mpu_syscall_bridge(
        syscall=zero_entry,
        task_segment=task_seg,
        task_low=0x28000000,
        task_high=0x28001000,
        exit_symbol=0x10002001,
        elf=elf,
    )
    assert (
        zero_hook(_syscall_context(value=0x10002001, segment=syscall_seg))
        == "syscall-bridge-entry-not-code"
    )
