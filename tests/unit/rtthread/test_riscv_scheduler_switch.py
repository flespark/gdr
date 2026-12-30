"""Unit tests for RT-Thread RISC-V scheduler and trap stage classification."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from core.elf import EM_RISCV, SHF_EXECINSTR, ElfImage, ElfSection
from rtthread.backtrace.riscv_scheduler_switch import (
    RV32_PROFILE_ID,
    RV64_PROFILE_ID,
    RiscvSchedulerStage,
    build_riscv_profile,
    classify_riscv_stage,
)
from tests.support.loader import cached_elfs, fixture_cache_root
from tests.unit.core.oracle_support import attributes_blob

_TEXT_BASE = 0x80000000
_FLAG_ADDR = 0x80013000
_FROM_ADDR = 0x80013004
_TO_ADDR = 0x80013008
_CUR_ADDR = 0x8001300C
_IRQ_STACK_ADDR = 0x80014000
_ENTER_ADDR = 0x80000800
_HANDLE_ADDR = 0x80000840
_LEAVE_ADDR = 0x80000880


def _encode_i(opcode: int, rd: int, fn3: int, rs1: int, imm: int) -> int:
    return (
        ((imm & 0xFFF) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((rd & 31) << 7)
        | (opcode & 0x7F)
    )


def _encode_s(opcode: int, fn3: int, rs1: int, rs2: int, imm: int) -> int:
    uimm = imm & 0xFFF
    return (
        (((uimm >> 5) & 0x7F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((uimm & 0x1F) << 7)
        | (opcode & 0x7F)
    )


def _encode_r(fn7: int, rs2: int, rs1: int, fn3: int, rd: int, opcode: int) -> int:
    return (
        ((fn7 & 0x7F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((rd & 31) << 7)
        | (opcode & 0x7F)
    )


def _encode_u(opcode: int, rd: int, imm20_shifted: int) -> int:
    return (imm20_shifted & 0xFFFFF000) | ((rd & 31) << 7) | (opcode & 0x7F)


def _encode_b(fn3: int, rs1: int, rs2: int, offset: int) -> int:
    return (
        (((offset >> 12) & 1) << 31)
        | (((offset >> 5) & 0x3F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | (((offset >> 1) & 0xF) << 8)
        | (((offset >> 11) & 1) << 7)
        | 99
    )


def _encode_j(rd: int, offset: int) -> int:
    return (
        (((offset >> 20) & 1) << 31)
        | (((offset >> 1) & 0x3FF) << 21)
        | (((offset >> 11) & 1) << 20)
        | (((offset >> 12) & 0xFF) << 12)
        | ((rd & 31) << 7)
        | 111
    )


def _asm_la(words: list[int], base: int, reg: int, target: int) -> None:
    pc = base + len(words) * 4
    delta = target - pc
    hi = (delta + 0x800) & ~0xFFF
    lo = delta - hi
    words.append(_encode_u(23, reg, hi))
    words.append(_encode_i(19, reg, 0, reg, lo))


def _riscv_attributes(xlen: int, extensions: str = "") -> bytes:
    return attributes_blob(
        b"riscv",
        ((4, 16), (5, f"rv{xlen}i2p1_m2p0_a2p1{extensions}_zicsr2p0")),
    )


def _fpu_save_words(width: int) -> list[int]:
    if not width:
        return []
    return [
        _encode_i(19, 2, 0, 2, -32 * width),
        *(
            _encode_s(39, 3 if width == 8 else 2, 2, index, index * width)
            for index in range(32)
        ),
    ]


def _fpu_restore_words(width: int) -> list[int]:
    if not width:
        return []
    return [
        *(
            _encode_i(7, index, 3 if width == 8 else 2, 2, index * width)
            for index in range(32)
        ),
        _encode_i(19, 2, 0, 2, 32 * width),
    ]


def _synthetic_rtthread_elf(
    *,
    xlen: int = 32,
    epc_mode: str = "deferred-mepc",
    smp_symbol: str | None = None,
    smp_call_in_switch_to: bool = False,
    clobber_s1_before_save: bool = False,
    missing_epc_store: bool = False,
    missing_flag_clear: bool = False,
    bad_spurious_tail: bool = False,
    bad_opcode: bool = False,
    switch_fpu_reg_size: int = 0,
    exit_fpu_reg_size: int | None = None,
    trap_fpu_reg_size: int | None = None,
    spurious_fpu_reg_size: int | None = None,
    attributes_extensions: str | None = None,
) -> ElfImage:
    word = xlen // 8
    load_fn = 3 if word == 8 else 2
    store_fn = 3 if word == 8 else 2
    exit_fpu = switch_fpu_reg_size if exit_fpu_reg_size is None else exit_fpu_reg_size
    trap_fpu = switch_fpu_reg_size if trap_fpu_reg_size is None else trap_fpu_reg_size
    spurious_fpu = trap_fpu if spurious_fpu_reg_size is None else spurious_fpu_reg_size
    frame_bytes = 32 * word
    if attributes_extensions is None:
        widths = (switch_fpu_reg_size, exit_fpu, trap_fpu, spurious_fpu)
        features = (
            "_f2p2" + ("_d2p2" if 8 in widths else "")
            if 4 in widths or 8 in widths
            else ""
        )
    else:
        features = attributes_extensions

    text = bytearray(0x2000)

    def _emit(offset: int, words: list[int]) -> None:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")

    exit_off = 0x200
    exit_base = _TEXT_BASE + exit_off

    # 1. rt_hw_context_switch_to at +0x040
    st_off = 0x040
    st_base = _TEXT_BASE + st_off
    st: list[int] = [
        _encode_i(3, 2, load_fn, 10, 0),  # LOAD sp, (a0)
        _encode_i(3, 10, load_fn, 2, 2 * word),
    ]
    if smp_call_in_switch_to:
        st.append(_encode_j(1, _ENTER_ADDR - (st_base + len(st) * 4)))
    else:
        st.append(_encode_i(115, 0, 1, 10, 0x300))  # csrw mstatus, a0
    st.append(_encode_j(0, exit_base - (st_base + 3 * 4)))
    _emit(st_off, st)

    # 2. rt_hw_context_switch at +0x080
    sw_off = 0x080
    sw_base = _TEXT_BASE + sw_off
    sw: list[int] = [
        *_fpu_save_words(switch_fpu_reg_size),
        _encode_i(19, 2, 0, 2, -frame_bytes),
        _encode_s(35, store_fn, 10, 2, 0),  # STORE sp, (a0)
        _encode_s(35, store_fn, 2, 1, 0),
    ]
    sw.append(_encode_s(35, store_fn, 2, 1, word))
    sw.append(_encode_i(115, 10, 2, 0, 0x300))  # csrr a0, mstatus
    sw.append(_encode_i(19, 10, 7, 10, 8))  # andi a0, a0, 8
    beq_idx = len(sw)
    sw.append(0)
    sw.append(_encode_i(19, 10, 0, 0, 0x80))
    save_mpie_pc = sw_base + len(sw) * 4
    sw[beq_idx] = _encode_b(0, 10, 0, save_mpie_pc - (sw_base + beq_idx * 4))
    sw.append(_encode_s(35, store_fn, 2, 10, 2 * word))
    sw.extend(_encode_s(35, store_fn, 2, reg, reg * word) for reg in range(4, 32))
    sw.append(_encode_i(3, 2, load_fn, 11, 0))  # LOAD sp, (a1)
    sw.append(_encode_j(0, exit_base - (sw_base + len(sw) * 4)))
    _emit(sw_off, sw)

    # 3. rt_hw_context_switch_exit at +0x200
    ex: list[int] = [
        _encode_i(3, 10, load_fn, 2, 0),
        _encode_i(115, 0, 1, 10, 0x341),  # csrw mepc, a0
        _encode_i(3, 1, load_fn, 2, word),
        _encode_i(3, 10, load_fn, 2, 2 * word),
        _encode_i(115, 0, 2, 10, 0x300),  # csrs mstatus, a0
    ]
    ex.extend(_encode_i(3, reg, load_fn, 2, reg * word) for reg in range(4, 32))
    ex.append(_encode_i(19, 2, 0, 2, frame_bytes))
    ex.extend(_fpu_restore_words(exit_fpu))
    ex.append(0x30200073)  # mret
    _emit(exit_off, ex)

    # 4. trap_entry at +0x400
    tr_off = 0x400
    tr_base = _TEXT_BASE + tr_off
    tr: list[int] = [
        *_fpu_save_words(trap_fpu),
        _encode_i(19, 2, 0, 2, -frame_bytes),
    ]
    if bad_opcode:
        tr.append(0x00000000)
    if clobber_s1_before_save:
        tr.append(_encode_i(19, 9, 0, 0, 1))
    tr.append(_encode_s(35, store_fn, 2, 1, word))
    if epc_mode == "stacked-epc" and not missing_epc_store:
        tr.append(_encode_i(115, 1, 2, 0, 0x300))
        tr.append(_encode_s(35, store_fn, 2, 1, 2 * word))
        tr.append(_encode_i(115, 1, 2, 0, 0x341))
        tr.append(_encode_s(35, store_fn, 2, 1, 0))
    else:
        tr.append(_encode_i(19, 5, 0, 0, 0x80))
        tr.append(_encode_s(35, store_fn, 2, 5, 2 * word))
    tr.extend(_encode_s(35, store_fn, 2, reg, reg * word) for reg in range(4, 32))
    tr.append(_encode_r(0, 2, 0, 0, 8, 51))  # add s0, x0, sp
    _asm_la(tr, tr_base, 2, _IRQ_STACK_ADDR)
    tr.append(_encode_j(1, _ENTER_ADDR - (tr_base + len(tr) * 4)))
    tr.append(_encode_j(1, _HANDLE_ADDR - (tr_base + len(tr) * 4)))
    tr.append(_encode_j(1, _LEAVE_ADDR - (tr_base + len(tr) * 4)))
    tr.append(_encode_r(0, 8, 0, 0, 2, 51))  # add sp, x0, s0
    _asm_la(tr, tr_base, 8, _FLAG_ADDR)
    tr.append(_encode_i(3, 18, 2, 8, 0))  # lw s2, 0(s0)
    beq_spur_idx = len(tr)
    tr.append(0)
    if not missing_flag_clear:
        tr.append(_encode_s(35, 2, 8, 0, 0))  # sw zero, 0(s0)
    if epc_mode == "deferred-mepc" and not missing_epc_store:
        tr.append(_encode_i(115, 10, 2, 0, 0x341))
        tr.append(_encode_s(35, store_fn, 2, 10, 0))
    _asm_la(tr, tr_base, 8, _FROM_ADDR)
    tr.append(_encode_i(3, 9, load_fn, 8, 0))
    tr.append(_encode_s(35, store_fn, 9, 2, 0))
    _asm_la(tr, tr_base, 8, _TO_ADDR)
    tr.append(_encode_i(3, 9, load_fn, 8, 0))
    tr.append(_encode_i(3, 2, load_fn, 9, 0))
    if epc_mode == "deferred-mepc":
        tr.append(_encode_i(3, 10, load_fn, 2, 0))
        tr.append(_encode_i(115, 0, 1, 10, 0x341))

    spurious_idx = len(tr)
    spurious_pc = tr_base + spurious_idx * 4
    tr[beq_spur_idx] = _encode_b(0, 18, 0, spurious_pc - (tr_base + beq_spur_idx * 4))
    if epc_mode == "stacked-epc":
        target = _TEXT_BASE if bad_spurious_tail else exit_base
        tr.append(_encode_j(0, target - (tr_base + len(tr) * 4)))
    else:
        tr.append(_encode_i(3, 1, load_fn, 2, word))
        tr.append(_encode_i(3, 5, load_fn, 2, 2 * word))
        tr.append(_encode_i(115, 0, 2, 5, 0x300))
        tr.extend(_encode_i(3, reg, load_fn, 2, reg * word) for reg in range(4, 32))
        tr.append(_encode_i(19, 2, 0, 2, frame_bytes))
        tr.extend(_fpu_restore_words(spurious_fpu))
        tr.append(0x30200073)  # mret
    _emit(tr_off, tr)

    anchors = [
        ("rt_hw_context_switch_to", st_base),
        ("rt_hw_context_switch", sw_base),
        ("save_mpie", save_mpie_pc),
        ("rt_hw_context_switch_exit", exit_base),
        ("trap_entry", tr_base),
        ("spurious_interrupt", spurious_pc),
        ("rt_thread_switch_interrupt_flag", _FLAG_ADDR),
        ("rt_interrupt_from_thread", _FROM_ADDR),
        ("rt_interrupt_to_thread", _TO_ADDR),
        ("rt_current_thread", _CUR_ADDR),
    ]
    if smp_symbol is not None:
        anchors.append((smp_symbol, _TEXT_BASE + 0x900))

    return ElfImage(
        pointer_size=word,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(text), SHF_EXECINSTR, 1),
            ElfSection(
                ".riscv.attributes", 0, _riscv_attributes(xlen, features), 0, 0x70000003
            ),
        ),
        symbols=(),
        anchors=tuple(anchors),
    )


@pytest.mark.parametrize(
    ("xlen", "epc_mode", "expected_id"),
    [
        (32, "deferred-mepc", RV32_PROFILE_ID),
        (64, "stacked-epc", RV64_PROFILE_ID),
    ],
)
def test_synthetic_rtthread_riscv_profile_classifies_all_stages(
    xlen, epc_mode, expected_id
):
    elf = _synthetic_rtthread_elf(xlen=xlen, epc_mode=epc_mode)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.profile_id == expected_id
    assert profile.epc_mode == epc_mode

    expected = {
        "switch-to-entry",
        "switch-to-sp-loaded",
        "context-switch-entry",
        "context-switch-saving",
        "context-switch-sp-loaded",
        "restore-window",
        "restore-sp-popped",
        "trap-entry",
        "trap-prologue-saving",
        "trap-dispatch",
        "trap-epilogue-before-switch-store",
        "trap-epilogue-before-switch-load",
    }
    if epc_mode == "deferred-mepc":
        expected.add("trap-epilogue-after-switch-load")
    assert {stage.name for stage in profile.stages.values()} == expected

    # Verify key stage boundaries.
    assert (
        classify_riscv_stage(profile, profile.switch_to_start).name  # type: ignore[union-attr]
        == "switch-to-entry"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_to_start + 4).name  # type: ignore[union-attr]
        == "switch-to-sp-loaded"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_start).name  # type: ignore[union-attr]
        == "context-switch-entry"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_store_from_pc).name  # type: ignore[union-attr]
        == "context-switch-saving"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_load_to_pc).name  # type: ignore[union-attr]
        == "context-switch-saving"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_load_to_pc + 4).name  # type: ignore[union-attr]
        == "context-switch-sp-loaded"
    )
    assert (
        classify_riscv_stage(profile, profile.exit_pop_sp_pc).name  # type: ignore[union-attr]
        == "restore-window"
    )
    assert (
        classify_riscv_stage(profile, profile.exit_mret_pc).name  # type: ignore[union-attr]
        == "restore-sp-popped"
    )
    assert (
        classify_riscv_stage(profile, profile.trap_start).name  # type: ignore[union-attr]
        == "trap-entry"
    )
    assert (
        classify_riscv_stage(profile, profile.trap_mv_s0_pc).name  # type: ignore[union-attr]
        == "trap-prologue-saving"
    )
    assert (
        classify_riscv_stage(profile, profile.trap_call_start).name  # type: ignore[union-attr]
        == "trap-dispatch"
    )
    assert (
        classify_riscv_stage(profile, profile.trap_store_from_pc).name  # type: ignore[union-attr]
        == "trap-epilogue-before-switch-store"
    )
    assert (
        classify_riscv_stage(profile, profile.trap_load_to_pc).name  # type: ignore[union-attr]
        == "trap-epilogue-before-switch-load"
    )
    if epc_mode == "deferred-mepc":
        assert (
            classify_riscv_stage(profile, profile.trap_load_to_pc + 4).name  # type: ignore[union-attr]
            == "trap-epilogue-after-switch-load"
        )
        assert profile.spurious_mret_pc is not None
        assert (
            classify_riscv_stage(profile, profile.spurious_mret_pc).name  # type: ignore[union-attr]
            == "restore-sp-popped"
        )
    else:
        assert (
            classify_riscv_stage(profile, profile.spurious_start).name  # type: ignore[union-attr]
            == "restore-window"
        )

    assert (
        classify_riscv_stage(profile, profile.trap_start + 2)
        == "scheduler-stage-ambiguous:trap_entry"
    )
    assert isinstance(
        classify_riscv_stage(profile, profile.trap_start), RiscvSchedulerStage
    )
    assert classify_riscv_stage(profile, profile.trap_end) is None
    assert (
        classify_riscv_stage(replace(profile, stages={}), profile.trap_start)
        == "scheduler-stage-ambiguous:trap_entry"
    )
    assert classify_riscv_stage(replace(profile, stages={}), profile.trap_end) is None
    assert (
        classify_riscv_stage(profile, profile.switch_start + 2)
        == "scheduler-stage-ambiguous:rt_hw_context_switch"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_to_start + 2)
        == "scheduler-stage-ambiguous:rt_hw_context_switch_to"
    )
    assert (
        classify_riscv_stage(profile, profile.exit_start + 2)
        == "scheduler-stage-ambiguous:rt_hw_context_switch_exit"
    )
    assert classify_riscv_stage(profile, _TEXT_BASE) is None

    # Verify every stage dataclass field (owner, seed, pc, function, detail) and profile fields.
    assert profile.xlen == xlen and profile.word_size == xlen // 8
    assert profile.frame_bytes == 32 * (xlen // 8)
    assert profile.fpu_bytes == 0
    assert profile.switch_int_alloc_pc is None
    assert profile.trap_int_alloc_pc is None
    assert profile.exit_int_pop_pc is None
    assert profile.exit_fpu_pop_pc is None
    assert (
        profile.flag_symbol,
        profile.from_symbol,
        profile.to_symbol,
        profile.current_thread_symbol,
    ) == (
        _FLAG_ADDR,
        _FROM_ADDR,
        _TO_ADDR,
        _CUR_ADDR,
    )
    assert len(profile.fingerprint) == 16
    assert len(profile.switch_saved_slots) == 14 and len(profile.trap_saved_slots) == 14
    assert profile.switch_to_end == profile.switch_to_start + 16
    assert profile.switch_end == profile.switch_load_to_pc + 8
    assert profile.exit_end == profile.exit_mret_pc + 4
    assert profile.trap_end == profile.spurious_end
    assert profile.switch_a0_clobber_pc > profile.switch_store_from_pc
    assert profile.trap_mv_s0_pc < profile.trap_call_start < profile.trap_mv_sp_pc
    assert (
        profile.trap_mv_sp_pc
        < profile.trap_clear_flag_pc
        < profile.trap_store_from_pc
        < profile.trap_load_to_pc
    )
    if epc_mode == "deferred-mepc":
        assert profile.trap_epc_store_pc is not None
        assert (
            profile.trap_clear_flag_pc
            < profile.trap_epc_store_pc
            < profile.trap_store_from_pc
        )
    else:
        assert profile.trap_epc_store_pc is None

    def _assert_stage(
        pc: int, name: str, owner: str, seed: str, function: str, detail: str
    ) -> None:
        st = profile.stages[pc]
        assert (st.name, st.owner, st.seed, st.pc, st.function, st.detail) == (
            name,
            owner,
            seed,
            pc,
            function,
            detail,
        )

    _assert_stage(
        profile.switch_to_start,
        "switch-to-entry",
        "new",
        "unstarted",
        "rt_hw_context_switch_to",
        "rt_hw_context_switch_to before loading first thread sp from a0",
    )
    _assert_stage(
        profile.switch_to_start + 4,
        "switch-to-sp-loaded",
        "new",
        "unstarted",
        "rt_hw_context_switch_to",
        "rt_hw_context_switch_to with sp pointing to initial thread frame",
    )
    _assert_stage(
        profile.switch_start,
        "context-switch-entry",
        "old",
        "live-current",
        "rt_hw_context_switch",
        "rt_hw_context_switch entry on outgoing thread stack (rt_current_thread already updated)",
    )
    _assert_stage(
        profile.switch_store_from_pc,
        "context-switch-saving",
        "old",
        "live-prologue",
        "rt_hw_context_switch",
        "rt_hw_context_switch saving outgoing GPRs prior to loading incoming sp",
    )
    _assert_stage(
        profile.switch_load_to_pc + 4,
        "context-switch-sp-loaded",
        "new",
        "restore-frame",
        "rt_hw_context_switch",
        "rt_hw_context_switch loaded incoming sp prior to rt_hw_context_switch_exit",
    )
    _assert_stage(
        profile.exit_pop_sp_pc,
        "restore-window",
        "new",
        "restore-frame",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit restoring context from intact stack frame",
    )
    _assert_stage(
        profile.exit_mret_pc,
        "restore-sp-popped",
        "new",
        "live-restore",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit at mret with incoming GPRs and mepc restored",
    )
    _assert_stage(
        profile.trap_start,
        "trap-entry",
        "old",
        "trap-entry-live",
        "trap_entry",
        "trap_entry before saving context or decrementing sp",
    )
    _assert_stage(
        profile.trap_start + 4,
        "trap-prologue-saving",
        "old",
        "live-prologue",
        "trap_entry",
        "trap_entry prologue saving GPRs and switching to IRQ stack",
    )
    _assert_stage(
        profile.trap_call_start,
        "trap-dispatch",
        "old",
        "exception-isr",
        "trap_entry",
        "trap_entry ISR C dispatch on IRQ stack",
    )
    _assert_stage(
        profile.trap_mv_sp_pc,
        "trap-epilogue-before-switch-store",
        "old",
        "epilogue-from",
        "trap_entry",
        "trap_entry epilogue on outgoing frame before *rt_interrupt_from_thread store",
    )
    _assert_stage(
        profile.trap_store_from_pc + 4,
        "trap-epilogue-before-switch-load",
        "old",
        "epilogue-from",
        "trap_entry",
        "trap_entry epilogue after *rt_interrupt_from_thread store and before loading incoming sp",
    )
    if epc_mode == "deferred-mepc":
        _assert_stage(
            profile.trap_load_to_pc + 4,
            "trap-epilogue-after-switch-load",
            "new",
            "restore-frame",
            "trap_entry",
            "trap_entry epilogue with incoming thread sp loaded",
        )
        assert profile.spurious_mret_pc is not None
        _assert_stage(
            profile.spurious_start,
            "restore-window",
            "new",
            "restore-frame:deferred-mepc",
            "spurious_interrupt",
            "spurious_interrupt restoring frame (deferred-mepc)",
        )
        _assert_stage(
            profile.spurious_mret_pc,
            "restore-sp-popped",
            "new",
            "live-restore",
            "spurious_interrupt",
            "spurious_interrupt at mret with GPRs and mepc restored",
        )
    else:
        assert profile.spurious_mret_pc is None
        _assert_stage(
            profile.spurious_start,
            "restore-window",
            "new",
            "restore-frame:stacked-epc",
            "spurious_interrupt",
            "spurious_interrupt restoring frame (stacked-epc)",
        )


def test_rtthread_riscv_profile_fails_closed_on_smp_fpu_and_mutations():
    base = _synthetic_rtthread_elf(xlen=32, epc_mode="deferred-mepc")
    assert build_riscv_profile(None)[1] == "scheduler-profile-unavailable"
    assert build_riscv_profile(replace(base, machine=40))[1] == (
        "scheduler-profile-unsupported-image"
    )
    assert build_riscv_profile(replace(base, endian="big"))[1] == (
        "scheduler-profile-unsupported-endian"
    )
    assert build_riscv_profile(replace(base, anchors=()))[1] == (
        "scheduler-profile-symbol-missing:kernel-globals"
    )

    for sym in (
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_signal_check",
    ):
        assert build_riscv_profile(_synthetic_rtthread_elf(smp_symbol=sym))[1] == (
            "scheduler-profile-unsupported-smp"
        )

    assert (
        build_riscv_profile(_synthetic_rtthread_elf(smp_call_in_switch_to=True))[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch_to:call"
    )
    assert (
        build_riscv_profile(_synthetic_rtthread_elf(clobber_s1_before_save=True))[1]
        == "scheduler-profile-mismatch:trap_entry:preserved-slots"
    )
    assert (
        build_riscv_profile(_synthetic_rtthread_elf(missing_epc_store=True))[1]
        == "scheduler-profile-mismatch:trap_entry:epc-policy"
    )
    assert (
        build_riscv_profile(_synthetic_rtthread_elf(missing_flag_clear=True))[1]
        == "scheduler-profile-mismatch:trap_entry:epilogue"
    )
    assert (
        build_riscv_profile(
            _synthetic_rtthread_elf(
                xlen=64, epc_mode="stacked-epc", bad_spurious_tail=True
            )
        )[1]
        == "scheduler-profile-mismatch:spurious_interrupt:tail"
    )
    assert (
        build_riscv_profile(_synthetic_rtthread_elf(bad_opcode=True))[1]
        == "scheduler-profile-mismatch:trap_entry:decode"
    )


def test_rtthread_riscv_profile_exhaustive_verifier_rejections_and_64bit_deferred():
    """Cover every verifier mismatch path, 64-bit deferred-mepc, overlap, and symbol helper."""
    from rtthread.backtrace.riscv_scheduler_switch import riscv_pc_in_scheduler_symbol

    assert not riscv_pc_in_scheduler_symbol(None, _TEXT_BASE)

    # 64-bit deferred-mepc covers post_call ld non-sp path.
    elf64_def = _synthetic_rtthread_elf(xlen=64, epc_mode="deferred-mepc")
    p64_def, r64_def = build_riscv_profile(elf64_def)
    assert r64_def == "ok" and p64_def is not None

    base = _synthetic_rtthread_elf(xlen=32, epc_mode="deferred-mepc")

    def _patch_text(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
        text_sec = elf.sections[0]
        buf = bytearray(text_sec.data)
        for i, insn in enumerate(words):
            buf[offset + i * 4 : offset + (i + 1) * 4] = (insn & 0xFFFFFFFF).to_bytes(
                4, "little"
            )
        return replace(
            elf,
            sections=(replace(text_sec, data=bytes(buf)), *elf.sections[1:]),
        )

    # Malformed .riscv.attributes -> cpu.reason != "ok"
    bad_attr = replace(
        base,
        sections=(
            base.sections[0],
            ElfSection(".riscv.attributes", 0, b"\x00", 0, 0x70000003),
        ),
    )
    assert build_riscv_profile(bad_attr)[1] == "scheduler-profile-unsupported-image"

    # Helper to replace an anchor
    def _with_anchor(elf: ElfImage, name: str, addr: int | None) -> ElfImage:
        anchors = tuple((n, a) for n, a in elf.anchors if n != name)
        if addr is not None:
            anchors = (*anchors, (name, addr))
        return replace(elf, anchors=anchors)

    # Overlap between trap_entry (0x400..0x6xx) and rt_hw_context_switch_exit placed inside trap_entry's dispatch window.
    # Build a synthetic ELF where exit instructions sit right inside trap_entry between dispatch_jals and mv_sp_pc.
    word = 4
    frame_bytes = 32 * word
    ov_text = bytearray(0x2000)

    def _emit_at(off: int, words: list[int]) -> None:
        for i, insn in enumerate(words):
            ov_text[off + i * 4 : off + (i + 1) * 4] = (insn & 0xFFFFFFFF).to_bytes(
                4, "little"
            )

    ex_words: list[int] = [
        _encode_i(3, 10, 2, 2, 0),
        _encode_i(115, 0, 1, 10, 0x341),
        _encode_i(3, 1, 2, 2, word),
        _encode_i(3, 10, 2, 2, 2 * word),
        _encode_i(115, 0, 2, 10, 0x300),
        *(_encode_i(3, reg, 2, 2, reg * word) for reg in range(4, 32)),
        _encode_i(19, 2, 0, 2, frame_bytes),
        0x30200073,
    ]
    tr_base_ov = _TEXT_BASE + 0x400
    tr_ov: list[int] = [
        _encode_i(19, 2, 0, 2, -frame_bytes),
        _encode_s(35, 2, 2, 1, word),
        _encode_i(115, 1, 2, 0, 0x300),
        _encode_s(35, 2, 2, 1, 2 * word),
        _encode_i(115, 1, 2, 0, 0x341),
        _encode_s(35, 2, 2, 1, 0),
        *(_encode_s(35, 2, 2, reg, reg * word) for reg in range(4, 32)),
        _encode_r(0, 2, 0, 0, 8, 51),
    ]
    _asm_la(tr_ov, tr_base_ov, 2, _IRQ_STACK_ADDR)
    tr_ov.append(_encode_j(1, _ENTER_ADDR - (tr_base_ov + len(tr_ov) * 4)))
    exit_off_ov = 0x400 + len(tr_ov) * 4
    exit_base_ov = _TEXT_BASE + exit_off_ov
    tr_ov.extend(ex_words)
    tr_ov.append(_encode_r(0, 8, 0, 0, 2, 51))
    _asm_la(tr_ov, tr_base_ov, 8, _FLAG_ADDR)
    tr_ov.append(_encode_i(3, 18, 2, 8, 0))
    beq_idx_ov = len(tr_ov)
    tr_ov.append(0)
    tr_ov.append(_encode_s(35, 2, 8, 0, 0))
    _asm_la(tr_ov, tr_base_ov, 8, _FROM_ADDR)
    tr_ov.append(_encode_i(3, 9, 2, 8, 0))
    tr_ov.append(_encode_s(35, 2, 9, 2, 0))
    _asm_la(tr_ov, tr_base_ov, 8, _TO_ADDR)
    tr_ov.append(_encode_i(3, 9, 2, 8, 0))
    tr_ov.append(_encode_i(3, 2, 2, 9, 0))
    spur_ov = tr_base_ov + len(tr_ov) * 4
    tr_ov[beq_idx_ov] = _encode_b(0, 18, 0, spur_ov - (tr_base_ov + beq_idx_ov * 4))
    tr_ov.append(_encode_j(0, exit_base_ov - (tr_base_ov + len(tr_ov) * 4)))
    _emit_at(0x400, tr_ov)
    # Copy switch_to and switch from base_stacked, retargeting their tail jal to exit_base_ov.
    st_ov = [
        _encode_i(3, 2, 2, 10, 0),
        _encode_i(3, 10, 2, 2, 2 * word),
        _encode_i(115, 0, 1, 10, 0x300),
        _encode_j(0, exit_base_ov - (_TEXT_BASE + 0x040 + 12)),
    ]
    _emit_at(0x040, st_ov)
    sw_ov = [
        _encode_i(19, 2, 0, 2, -frame_bytes),
        _encode_s(35, 2, 10, 2, 0),
        _encode_s(35, 2, 2, 1, 0),
        _encode_s(35, 2, 2, 1, word),
        _encode_i(115, 10, 2, 0, 0x300),
        _encode_i(19, 10, 7, 10, 8),
        _encode_i(19, 10, 0, 0, 0x80),
        _encode_s(35, 2, 2, 10, 2 * word),
        *(_encode_s(35, 2, 2, reg, reg * word) for reg in range(4, 32)),
        _encode_i(3, 2, 2, 11, 0),
    ]
    sw_ov.append(_encode_j(0, exit_base_ov - (_TEXT_BASE + 0x080 + len(sw_ov) * 4)))
    _emit_at(0x080, sw_ov)
    overlap_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(ov_text), SHF_EXECINSTR, 1),
            ElfSection(".riscv.attributes", 0, _riscv_attributes(32), 0, 0x70000003),
        ),
        symbols=(),
        anchors=(
            ("rt_hw_context_switch_to", _TEXT_BASE + 0x040),
            ("rt_hw_context_switch", _TEXT_BASE + 0x080),
            ("rt_hw_context_switch_exit", exit_base_ov),
            ("trap_entry", tr_base_ov),
            ("spurious_interrupt", spur_ov),
            ("rt_thread_switch_interrupt_flag", _FLAG_ADDR),
            ("rt_interrupt_from_thread", _FROM_ADDR),
            ("rt_interrupt_to_thread", _TO_ADDR),
            ("rt_current_thread", _CUR_ADDR),
        ),
    )
    assert build_riscv_profile(overlap_elf) == (
        None,
        "scheduler-profile-symbol-overlap:trap_entry:rt_hw_context_switch_exit",
    )

    nop = _encode_i(19, 0, 0, 0, 0)
    exit_base = _TEXT_BASE + 0x200

    # --- _verify_switch_to rejections ---
    # 1. decode (bad opcode)
    assert build_riscv_profile(_patch_text(base, 0x040, [0x00000000]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_to:decode"
    )
    # 2. length (< 3)
    assert (
        build_riscv_profile(
            _patch_text(
                base, 0x040, [nop, _encode_j(0, exit_base - (_TEXT_BASE + 0x044))]
            )
        )[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch_to:length"
    )
    # 3. entry (first insn != ld/lw sp, 0(a0))
    assert build_riscv_profile(_patch_text(base, 0x040, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_to:entry"
    )
    # 4. tail (jal x0 target != exit_start)
    assert (
        build_riscv_profile(_patch_text(base, 0x04C, [_encode_j(0, 0)]))[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch_to:tail"
    )
    # 5. mstatus-load (missing ld/lw ?, 2*word(sp))
    assert build_riscv_profile(_patch_text(base, 0x044, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-load"
    )
    # 6. mstatus-csr (missing csrw mstatus)
    assert build_riscv_profile(_patch_text(base, 0x048, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-csr"
    )

    # --- _verify_context_switch rejections ---
    # 1. decode
    assert build_riscv_profile(_patch_text(base, 0x084, [0x00000000]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:decode"
    )
    # 2. length (< 10)
    assert (
        build_riscv_profile(
            _patch_text(base, 0x084, [_encode_j(0, exit_base - (_TEXT_BASE + 0x084))])
        )[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch:length"
    )
    # 3. entry (first insn != addi sp, sp, -128)
    assert build_riscv_profile(_patch_text(base, 0x080, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:entry"
    )
    # 4. frame-size (extra sp adjust inside rt_hw_context_switch)
    assert build_riscv_profile(_patch_text(base, 0x098, [_encode_i(19, 2, 0, 2, -4)]))[
        1
    ] == ("scheduler-profile-mismatch:rt_hw_context_switch:frame-size")
    # 5. call (jal ra, ... after >=10 insns so terminal=("jal",) leaves len >= 10)
    assert build_riscv_profile(_patch_text(base, 0x0B0, [_encode_j(1, 0)]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:call"
    )
    # 6. sequence (missing sw sp, 0(a0) or load_to_pc wrong)
    assert build_riscv_profile(_patch_text(base, 0x084, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:sequence"
    )
    # 7. slots (missing sw s0, ...)
    assert build_riscv_profile(_patch_text(base, 0x08C, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:slots"
    )
    # 8. mstatus-slot (missing sw ?, 8(sp) at 0x0A0)
    assert build_riscv_profile(_patch_text(base, 0x0A0, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:mstatus-slot"
    )
    # 9. preserved-slots (clobber s1 before saving it in rt_hw_context_switch)
    # Insert `addi s1, zero, 1` over `addi a0, zero, 0x80`? Wait: save of s1 (reg 9) is at 0x0A8 + 5*4 = 0x0BC!
    # Replace insn at 0x09C (sw x0? no, ori a0, 0x80 is at 0x09C, before reg 9 save at 0x0BC) with addi s1, zero, 1!
    assert (
        build_riscv_profile(_patch_text(base, 0x09C, [_encode_i(19, 9, 0, 0, 1)]))[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch:preserved-slots"
    )

    # --- _verify_context_switch_exit rejections ---
    # 1. decode
    assert build_riscv_profile(_patch_text(base, 0x200, [0x00000000]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:decode"
    )
    # 2. terminal (early mret -> len < 10)
    assert build_riscv_profile(_patch_text(base, 0x200, [0x30200073]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:terminal"
    )
    # 3. sp-pop (wrong addi before mret: exit has 33 insns? 5 + 28 + 2 = 35 insns -> pop at +33*4 = +0x84 = 0x284!)
    assert build_riscv_profile(_patch_text(base, 0x284, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:sp-pop"
    )
    # 4. call (jal inside exit)
    assert build_riscv_profile(_patch_text(base, 0x208, [_encode_j(1, 0)]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:call"
    )
    # 5. slots (missing lw ra, 4(sp) at 0x208)
    assert build_riscv_profile(_patch_text(base, 0x208, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:slots"
    )
    # 6. mepc (missing csrw mepc, a0 at 0x204)
    assert build_riscv_profile(_patch_text(base, 0x204, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:mepc"
    )
    # 7. mstatus (missing lw a0, 8(sp) at 0x20C)
    assert build_riscv_profile(_patch_text(base, 0x20C, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:mstatus"
    )

    # --- _verify_trap_and_spurious rejections ---
    # 1. missing trap_entry
    assert build_riscv_profile(_with_anchor(base, "trap_entry", None))[1] == (
        "scheduler-profile-symbol-missing:trap_entry"
    )
    # 2. length (< 12 in trap_entry)
    assert (
        build_riscv_profile(
            _with_anchor(base, "spurious_interrupt", _TEXT_BASE + 0x410)
        )[1]
        == "scheduler-profile-mismatch:trap_entry:length"
    )
    # 3. entry (trap_entry[0] != addi sp, sp, -128)
    assert build_riscv_profile(_patch_text(base, 0x400, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:entry"
    )
    # 4. mv-s0 (missing add s0, x0, sp)
    tr_mv_s0 = next(
        off
        for off in range(0x400, 0x500, 4)
        if int.from_bytes(base.sections[0].data[off - 0x0 : off + 4], "little")
        == (_encode_r(0, 2, 0, 0, 8, 51) & 0xFFFFFFFF)
    )
    assert build_riscv_profile(_patch_text(base, tr_mv_s0, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:mv-s0"
    )
    # 5. mv-sp (missing add sp, x0, s0)
    tr_mv_sp = next(
        off
        for off in range(tr_mv_s0 + 4, 0x540, 4)
        if int.from_bytes(base.sections[0].data[off : off + 4], "little")
        == (_encode_r(0, 8, 0, 0, 2, 51) & 0xFFFFFFFF)
    )
    assert build_riscv_profile(_patch_text(base, tr_mv_sp, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:mv-sp"
    )
    # 6. dispatch (replace all 3 dispatch jals with nops)
    no_disp = _patch_text(base, tr_mv_s0 + 12, [nop, nop, nop])
    assert build_riscv_profile(no_disp)[1] == (
        "scheduler-profile-mismatch:trap_entry:dispatch"
    )
    # 7. pre_s0 frame-size (insert addi sp, sp, -4 in pre_s0)
    assert (
        build_riscv_profile(_patch_text(base, 0x408, [_encode_i(19, 2, 0, 2, -4)]))[1]
        == "scheduler-profile-mismatch:trap_entry:frame-size"
    )
    # 8. pre_s0 gpr-slots (remove sw ra, 4(sp) at 0x404)
    assert build_riscv_profile(_patch_text(base, 0x404, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:gpr-slots"
    )
    # 9. pre_s0 mstatus-slot (remove sw t0, 8(sp) at 0x40C)
    assert build_riscv_profile(_patch_text(base, 0x40C, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:mstatus-slot"
    )

    # 10. sw zero, 0(reg) targeting _CUR_ADDR instead of _FLAG_ADDR covers 419->421,
    # and deferred-epc-order when csrr+sw mepc precedes sw zero, 0(flag)!
    # Look at trap_entry post_call: right after tr_mv_sp:
    #   +4,+8: la s0, _FLAG_ADDR
    #   +12: lw s2, 0(s0)
    #   +16: beq s2, zero, spurious
    #   +20: sw zero, 0(s0)  <-- clear_flag_pc
    #   +24: csrr a0, mepc
    #   +28: sw a0, 0(sp)    <-- epc_store_pc
    # Swap (+20) and (+24,+28) so epc_store_pc < clear_flag_pc -> deferred-epc-order!
    bad_epc_order = _patch_text(
        base,
        tr_mv_sp + 20,
        [
            _encode_i(115, 10, 2, 0, 0x341),
            _encode_s(35, 2, 2, 10, 0),
            _encode_s(35, 2, 8, 0, 0),
        ],
    )
    assert build_riscv_profile(bad_epc_order)[1] == (
        "scheduler-profile-mismatch:trap_entry:deferred-epc-order"
    )

    # Also test sw zero, 0(s0) to non-flag addr (_CUR_ADDR) after clear_flag_pc
    # Overwrite the 2-insn `csrr a0, mepc; sw a0, 0(sp)`? No, we need epc_store_pc valid!
    # We can put `la s1, _CUR_ADDR; sw zero, 0(s1)` in place of `la s0, ...`? Wait: overwrite +28..+40? No, keep structure valid:
    # In `test_synthetic_rtthread_riscv_profile_classifies_all_stages`, `stacked-epc` or `deferred-mepc` has room after `load_to_pc`!
    # Find the exact offset of `csrw mepc, a0` (csrrw x0, mepc, a0 = 0x34151073) in trap_entry:
    csrw_mepc_off = next(
        off
        for off in range(tr_mv_sp, 0x600, 4)
        if int.from_bytes(base.sections[0].data[off : off + 4], "little")
        == (_encode_i(115, 0, 1, 10, 0x341) & 0xFFFFFFFF)
    )
    sw_non_flag_elf = _patch_text(base, csrw_mepc_off, [_encode_s(35, 2, 8, 0, 4)])
    assert build_riscv_profile(sw_non_flag_elf)[1] == "ok"

    # 11. spurious_interrupt rejections (deferred-mepc)
    spur_off = (
        next(a for n, a in base.anchors if n == "spurious_interrupt") - _TEXT_BASE
    )
    # terminal (< 6 insns)
    assert build_riscv_profile(_patch_text(base, spur_off, [0x30200073]))[1] == (
        "scheduler-profile-mismatch:spurious_interrupt:terminal"
    )
    # sp-pop (wrong addi before mret: spurious has 3 + 28 + 2 = 33 insns -> pop at spur_off + 31*4)
    assert build_riscv_profile(_patch_text(base, spur_off + 31 * 4, [nop]))[1] == (
        "scheduler-profile-mismatch:spurious_interrupt:sp-pop"
    )
    # slots (missing lw ra, 4(sp) at spur_off)
    assert build_riscv_profile(_patch_text(base, spur_off, [nop]))[1] == (
        "scheduler-profile-mismatch:spurious_interrupt:slots"
    )
    # mstatus (missing lw t0, 8(sp) at spur_off + 4)
    assert build_riscv_profile(_patch_text(base, spur_off + 4, [nop]))[1] == (
        "scheduler-profile-mismatch:spurious_interrupt:mstatus"
    )

    # _insn_end, addi mv-s0/mv-sp variant, mepc clobber in pre_call, and riscv_pc_in_scheduler_symbol
    from core.elf import CodeSymbol
    from rtthread.backtrace.riscv_scheduler_switch import _insn_end

    assert _insn_end(base, _TEXT_BASE + 0x40) == _TEXT_BASE + 0x44
    c_elf = _patch_text(base, 0x40, [0x00010001])  # c.nop (2-byte compressed insn)
    assert _insn_end(c_elf, _TEXT_BASE + 0x40) == _TEXT_BASE + 0x42
    assert _insn_end(base, _TEXT_BASE + 0x9000) == _TEXT_BASE + 0x9002

    # mv_s0 and mv_sp via addi instead of add
    addi_mv = _patch_text(
        _patch_text(base, tr_mv_s0, [_encode_i(19, 8, 0, 2, 0)]),
        tr_mv_sp,
        [_encode_i(19, 2, 0, 8, 0)],
    )
    assert build_riscv_profile(addi_mv)[1] == "ok"

    # Clobber mepc reg in pre_call (`csrr a0, mepc; addi a0, zero, 0; sw a0, 0(sp)`) -> epc-policy
    stacked32 = _synthetic_rtthread_elf(xlen=32, epc_mode="stacked-epc")
    stacked_mv_s0 = next(
        off
        for off in range(0x400, 0x500, 4)
        if int.from_bytes(stacked32.sections[0].data[off : off + 4], "little")
        == (_encode_r(0, 2, 0, 0, 8, 51) & 0xFFFFFFFF)
    )
    clobber_mepc = _patch_text(
        _patch_text(stacked32, 0x410, [nop, nop]),
        stacked_mv_s0 + 4,
        [
            _encode_i(115, 10, 2, 0, 0x341),
            _encode_i(19, 10, 0, 0, 0),
            _encode_s(35, 2, 2, 10, 0),
        ],
    )
    assert (
        build_riscv_profile(clobber_mepc)[1]
        == "scheduler-profile-mismatch:trap_entry:epc-policy"
    )

    # riscv_pc_in_scheduler_symbol with CodeSymbol and fallback analyze_riscv_trap_profile
    buf_sym = bytearray(base.sections[0].data)
    for off in range(0x080, 0x200, 4):
        if int.from_bytes(buf_sym[off : off + 4], "little") == 0:
            buf_sym[off : off + 4] = nop.to_bytes(4, "little")
    elf_sym = replace(
        base,
        sections=(replace(base.sections[0], data=bytes(buf_sym)), *base.sections[1:]),
        symbols=(
            CodeSymbol("rt_hw_context_switch", _TEXT_BASE + 0x080, 0x100),
            CodeSymbol("unrelated_fn", _TEXT_BASE + 0x1000, 0x20),
        ),
    )
    assert riscv_pc_in_scheduler_symbol(elf_sym, _TEXT_BASE + 0x084)
    assert not riscv_pc_in_scheduler_symbol(elf_sym, _TEXT_BASE + 0x1004)
    assert build_riscv_profile(replace(base, pointer_size=2))[1] == (
        "scheduler-profile-unsupported-image"
    )
    # 7. slots (missing sw x4, 16(sp) at 0x0A4)
    assert build_riscv_profile(_patch_text(base, 0x0A4, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch:slots"
    )
    # 10-insn switch -> passes len < 10 and fails entry (kills len <= 10 / < 11)
    assert (
        build_riscv_profile(
            _patch_text(
                base,
                0x080,
                [nop] * 9 + [_encode_j(0, exit_base - (_TEXT_BASE + 0x080 + 36))],
            )
        )[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch:entry"
    )
    # 10-insn exit -> passes len < 10 and fails sp-pop
    assert (
        build_riscv_profile(_patch_text(base, 0x200, [nop] * 9 + [0x30200073]))[1]
        == "scheduler-profile-mismatch:rt_hw_context_switch_exit:sp-pop"
    )
    # Missing x4 restore in exit -> slots
    assert build_riscv_profile(_patch_text(base, 0x214, [nop]))[1] == (
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:slots"
    )
    # 12-insn trap_entry -> passes len < 12 and fails entry
    assert (
        build_riscv_profile(
            _patch_text(base, 0x400, [nop] * 12)
            if False
            else _with_anchor(
                _patch_text(base, 0x400, [nop] * 12),
                "spurious_interrupt",
                _TEXT_BASE + 0x430,
            )
        )[1]
        == "scheduler-profile-mismatch:trap_entry:entry"
    )
    # Missing beq flag branch alone -> epilogue
    beq_off = next(
        off
        for off in range(tr_mv_sp, 0x600, 4)
        if (int.from_bytes(base.sections[0].data[off : off + 4], "little") & 0x707F)
        == 0x0063
    )
    assert build_riscv_profile(_patch_text(base, beq_off, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:epilogue"
    )
    # Non-zero imm offset (+4) on flag lw and sw -> verifies + imm (not - imm)
    la_words: list[int] = []
    _asm_la(la_words, _TEXT_BASE + beq_off - 12, 8, _FLAG_ADDR - 4)
    imm4_elf = _patch_text(
        base,
        beq_off - 12,
        [la_words[0], la_words[1], _encode_i(3, 18, 2, 8, 4)],
    )
    imm4_elf = _patch_text(imm4_elf, beq_off + 4, [_encode_s(35, 2, 8, 0, 4)])
    assert build_riscv_profile(imm4_elf)[1] == "ok"
    # 6-insn spurious_interrupt -> passes len < 6 and fails sp-pop
    assert (
        build_riscv_profile(_patch_text(base, spur_off, [nop] * 5 + [0x30200073]))[1]
        == "scheduler-profile-mismatch:spurious_interrupt:sp-pop"
    )
    # Without symbols -> falls back to analyze_riscv_trap_profile
    elf_nosym = replace(elf_sym, symbols=())
    assert riscv_pc_in_scheduler_symbol(elf_nosym, _TEXT_BASE + 0x400)
    assert not riscv_pc_in_scheduler_symbol(elf_nosym, _TEXT_BASE + 0x3FC)
    assert not riscv_pc_in_scheduler_symbol(
        elf_nosym, next(a for n, a in base.anchors if n == "spurious_interrupt")
    )
    assert not riscv_pc_in_scheduler_symbol(
        replace(base, anchors=()), _TEXT_BASE + 0x400
    )
    # spurious_interrupt == trap_start -> missing trap_entry
    assert build_riscv_profile(
        _with_anchor(base, "spurious_interrupt", _TEXT_BASE + 0x400)
    )[1] == ("scheduler-profile-symbol-missing:trap_entry")
    # Missing sw sp, 0(s1) or lw sp, 0(s1) or wrong imm (!= 0) in trap_entry post-call -> epilogue
    sw_from_off = next(
        off
        for off in range(tr_mv_sp, 0x600, 4)
        if int.from_bytes(base.sections[0].data[off : off + 4], "little")
        == (_encode_s(35, 2, 9, 2, 0) & 0xFFFFFFFF)
    )
    lw_to_off = next(
        off
        for off in range(sw_from_off + 4, 0x600, 4)
        if int.from_bytes(base.sections[0].data[off : off + 4], "little")
        == (_encode_i(3, 2, 2, 9, 0) & 0xFFFFFFFF)
    )
    assert build_riscv_profile(_patch_text(base, sw_from_off, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:epilogue"
    )
    assert build_riscv_profile(_patch_text(base, lw_to_off, [nop]))[1] == (
        "scheduler-profile-mismatch:trap_entry:epilogue"
    )
    assert build_riscv_profile(
        _patch_text(base, lw_to_off, [_encode_i(3, 2, 2, 9, 4)])
    )[1] == ("scheduler-profile-mismatch:trap_entry:epilogue")
    elf64_def = _synthetic_rtthread_elf(xlen=64, epc_mode="deferred-mepc")
    ld_to_off = next(
        off
        for off in range(0x480, 0x640, 4)
        if int.from_bytes(elf64_def.sections[0].data[off : off + 4], "little")
        == (_encode_i(3, 2, 3, 9, 0) & 0xFFFFFFFF)
    )
    assert build_riscv_profile(
        _patch_text(elf64_def, ld_to_off, [_encode_i(3, 2, 3, 9, 8)])
    )[1] == ("scheduler-profile-mismatch:trap_entry:epilogue")


_CACHED_RTTHREAD_RISCV_ELFS = tuple(
    path
    for path in cached_elfs()
    if path.name == "rtthread.elf"
    and path.relative_to(fixture_cache_root()).parts[:2]
    in (("rtthread", "rv32"), ("rtthread", "rv64"))
)


@pytest.mark.skipif(
    not _CACHED_RTTHREAD_RISCV_ELFS, reason="no cached RT-Thread RISC-V fixtures"
)
@pytest.mark.parametrize(
    "path",
    _CACHED_RTTHREAD_RISCV_ELFS,
    ids=lambda p: "/".join(p.relative_to(fixture_cache_root()).parts[1:3]),
)
def test_cached_rtthread_riscv_elfs_build_scheduler_profile(path):
    elf = ElfImage.from_path(path)
    assert elf is not None
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None, reason
    want_mode = "deferred-mepc" if profile.xlen == 32 else "stacked-epc"
    assert profile.epc_mode == want_mode
    assert (
        profile.switch_start < profile.switch_store_from_pc < profile.switch_load_to_pc
    )
    assert profile.trap_start < profile.trap_call_start < profile.trap_load_to_pc
    assert len(profile.switch_saved_slots) == 14
    assert len(profile.trap_saved_slots) == 14


@pytest.mark.parametrize(
    ("xlen", "epc_mode", "fpu_reg_size"),
    [
        (32, "deferred-mepc", 4),
        (32, "stacked-epc", 8),
        (64, "deferred-mepc", 4),
        (64, "stacked-epc", 8),
    ],
)
def test_rtthread_riscv_fpu_profile_classifies_fpu_stages(
    xlen: int, epc_mode: str, fpu_reg_size: int
) -> None:
    elf = _synthetic_rtthread_elf(
        xlen=xlen, epc_mode=epc_mode, switch_fpu_reg_size=fpu_reg_size
    )
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    word = xlen // 8
    assert profile.frame_bytes == 32 * word + 32 * fpu_reg_size
    assert profile.fpu_bytes == 32 * fpu_reg_size
    assert profile.switch_int_alloc_pc is not None
    assert profile.trap_int_alloc_pc is not None
    assert profile.exit_int_pop_pc is not None
    assert profile.exit_fpu_pop_pc is not None

    switch_fpu = [
        pc
        for pc, stage in profile.stages.items()
        if stage.name == "context-switch-fpu-saving"
    ]
    assert min(switch_fpu) == profile.switch_start + 4
    assert max(switch_fpu) == profile.switch_int_alloc_pc
    assert len(switch_fpu) == 33
    assert profile.stages[profile.switch_start].name == "context-switch-entry"
    assert (
        profile.stages[profile.switch_int_alloc_pc].name == "context-switch-fpu-saving"
    )
    assert (
        profile.stages[profile.switch_int_alloc_pc + 4].name == "context-switch-saving"
    )
    fpu_switch_stage = profile.stages[profile.switch_start + 4]
    assert (
        fpu_switch_stage.name,
        fpu_switch_stage.pc,
        fpu_switch_stage.owner,
        fpu_switch_stage.seed,
        fpu_switch_stage.function,
        fpu_switch_stage.detail,
    ) == (
        "context-switch-fpu-saving",
        profile.switch_start + 4,
        "old",
        "live-prologue",
        "rt_hw_context_switch",
        "rt_hw_context_switch saving outgoing FPU registers prior to integer GPR save",
    )

    trap_fpu = [
        pc
        for pc, stage in profile.stages.items()
        if stage.name == "trap-prologue-fpu-saving"
    ]
    assert min(trap_fpu) == profile.trap_start + 4
    assert max(trap_fpu) == profile.trap_int_alloc_pc
    assert len(trap_fpu) == 33
    assert profile.stages[profile.trap_start].name == "trap-entry"
    assert profile.stages[profile.trap_int_alloc_pc].name == "trap-prologue-fpu-saving"
    assert profile.stages[profile.trap_int_alloc_pc + 4].name == "trap-prologue-saving"
    fpu_trap_stage = profile.stages[profile.trap_start + 4]
    assert (
        fpu_trap_stage.name,
        fpu_trap_stage.pc,
        fpu_trap_stage.owner,
        fpu_trap_stage.seed,
        fpu_trap_stage.function,
        fpu_trap_stage.detail,
    ) == (
        "trap-prologue-fpu-saving",
        profile.trap_start + 4,
        "old",
        "live-prologue",
        "trap_entry",
        "trap_entry saving FPU registers prior to integer GPR save",
    )

    exit_fpu = [
        pc
        for pc, stage in profile.stages.items()
        if stage.name == "restore-fpu-window"
        and stage.function == "rt_hw_context_switch_exit"
    ]
    assert min(exit_fpu) == profile.exit_int_pop_pc + 4
    assert max(exit_fpu) == profile.exit_fpu_pop_pc
    assert len(exit_fpu) == 33
    assert profile.stages[profile.exit_start].name == "restore-window"
    assert profile.stages[profile.exit_int_pop_pc].name == "restore-window"
    assert profile.stages[profile.exit_fpu_pop_pc].name == "restore-fpu-window"
    assert profile.stages[profile.exit_mret_pc].name == "restore-sp-popped"
    fpu_exit_stage = profile.stages[profile.exit_fpu_pop_pc]
    assert (
        fpu_exit_stage.name,
        fpu_exit_stage.pc,
        fpu_exit_stage.owner,
        fpu_exit_stage.seed,
        fpu_exit_stage.function,
        fpu_exit_stage.detail,
    ) == (
        "restore-fpu-window",
        profile.exit_fpu_pop_pc,
        "new",
        "restore-frame",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit restoring FPU context after integer GPR pop",
    )

    if epc_mode == "deferred-mepc":
        spurious_fpu = [
            pc
            for pc, stage in profile.stages.items()
            if stage.name == "restore-fpu-window"
            and stage.function == "spurious_interrupt"
        ]
        assert len(spurious_fpu) == 33
        assert profile.stages[profile.spurious_start].name == "restore-window"
        assert profile.stages[min(spurious_fpu)].name == "restore-fpu-window"
        assert profile.spurious_mret_pc is not None
        assert profile.stages[profile.spurious_mret_pc].name == "restore-sp-popped"
        spurious_stage = profile.stages[min(spurious_fpu)]
        assert (
            spurious_stage.name,
            spurious_stage.owner,
            spurious_stage.seed,
            spurious_stage.pc,
            spurious_stage.function,
            spurious_stage.detail,
        ) == (
            "restore-fpu-window",
            "new",
            "restore-frame",
            min(spurious_fpu),
            "spurious_interrupt",
            "spurious_interrupt restoring FPU context after integer GPR pop",
        )
    else:
        assert profile.spurious_mret_pc is None


def test_rtthread_riscv_fpu_stacking_mismatch_and_mutations_fail_closed() -> None:
    def _patch_text(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
        text_sec = elf.sections[0]
        buf = bytearray(text_sec.data)
        for index, insn in enumerate(words):
            buf[offset + index * 4 : offset + (index + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return replace(
            elf,
            sections=(replace(text_sec, data=bytes(buf)), *elf.sections[1:]),
        )

    nop = _encode_i(19, 0, 0, 0, 0)
    mismatch_cases: tuple[dict[str, Any], ...] = (
        {"switch_fpu_reg_size": 8, "exit_fpu_reg_size": 0},
        {"switch_fpu_reg_size": 0, "exit_fpu_reg_size": 8, "trap_fpu_reg_size": 8},
        {"switch_fpu_reg_size": 4, "exit_fpu_reg_size": 8},
        {"switch_fpu_reg_size": 8, "trap_fpu_reg_size": 4},
        {"switch_fpu_reg_size": 8, "trap_fpu_reg_size": 0},
    )
    for kwargs in mismatch_cases:
        elf = _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc", **kwargs)
        assert build_riscv_profile(elf) == (
            None,
            "scheduler-profile-mismatch:fpu-stacking",
        ), kwargs

    fpu = _synthetic_rtthread_elf(
        xlen=64, epc_mode="stacked-epc", switch_fpu_reg_size=8
    )
    assert build_riscv_profile(_patch_text(fpu, 0x80, [nop])) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch:entry",
    )
    assert build_riscv_profile(
        _patch_text(fpu, 0x80, [_encode_i(19, 2, 0, 0, -256)])
    ) == (None, "scheduler-profile-mismatch:rt_hw_context_switch:entry")
    assert build_riscv_profile(
        _patch_text(fpu, 0x80, [_encode_i(19, 2, 0, 2, 256)])
    ) == (None, "scheduler-profile-mismatch:rt_hw_context_switch:entry")
    assert build_riscv_profile(_patch_text(fpu, 0x80, [_encode_i(19, 2, 0, 2, 0)])) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch:entry",
    )
    integer_only = _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc")
    assert build_riscv_profile(
        _patch_text(integer_only, 0x80, [_encode_i(19, 2, 0, 2, -64)])
    ) == (None, "scheduler-profile-mismatch:rt_hw_context_switch:entry")
    assert build_riscv_profile(_patch_text(fpu, 0x84, [nop])) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch:fpu-stacking",
    )

    assert build_riscv_profile(_patch_text(fpu, 0x288, [nop])) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:fpu-stacking",
    )

    assert build_riscv_profile(_patch_text(fpu, 0x400, [nop])) == (
        None,
        "scheduler-profile-mismatch:trap_entry:entry",
    )
    assert build_riscv_profile(
        _patch_text(fpu, 0x400, [_encode_i(19, 2, 0, 0, -256)])
    ) == (None, "scheduler-profile-mismatch:trap_entry:entry")
    assert build_riscv_profile(
        _patch_text(fpu, 0x400, [_encode_i(19, 2, 0, 2, 256)])
    ) == (None, "scheduler-profile-mismatch:trap_entry:entry")
    assert build_riscv_profile(
        _patch_text(fpu, 0x400, [_encode_i(19, 2, 0, 2, 0)])
    ) == (None, "scheduler-profile-mismatch:trap_entry:entry")
    assert build_riscv_profile(
        _patch_text(integer_only, 0x400, [_encode_i(19, 2, 0, 2, -64)])
    ) == (None, "scheduler-profile-mismatch:trap_entry:entry")
    assert build_riscv_profile(_patch_text(fpu, 0x404, [nop])) == (
        None,
        "scheduler-profile-mismatch:trap_entry:fpu-stacking",
    )

    unsupported_cpu = _synthetic_rtthread_elf(
        xlen=64, epc_mode="stacked-epc", attributes_extensions="_v2p1"
    )
    assert build_riscv_profile(unsupported_cpu) == (
        None,
        "scheduler-profile-unsupported-image",
    )

    deferred_fpu = _synthetic_rtthread_elf(
        xlen=32, epc_mode="deferred-mepc", switch_fpu_reg_size=4
    )
    deferred_profile, reason = build_riscv_profile(deferred_fpu)
    assert reason == "ok" and deferred_profile is not None
    spurious_fpu_pcs = [
        pc
        for pc, stage in deferred_profile.stages.items()
        if stage.name == "restore-fpu-window" and stage.function == "spurious_interrupt"
    ]
    assert build_riscv_profile(
        _patch_text(deferred_fpu, min(spurious_fpu_pcs) - _TEXT_BASE, [nop])
    ) == (None, "scheduler-profile-mismatch:spurious_interrupt:fpu-stacking")

    spurious_mismatch = _synthetic_rtthread_elf(
        xlen=32,
        epc_mode="deferred-mepc",
        switch_fpu_reg_size=4,
        spurious_fpu_reg_size=0,
    )
    assert build_riscv_profile(spurious_mismatch) == (
        None,
        "scheduler-profile-mismatch:spurious_interrupt:fpu-stacking",
    )
