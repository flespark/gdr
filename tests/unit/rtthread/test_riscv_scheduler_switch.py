"""Unit tests for RT-Thread RISC-V scheduler and trap stage classification."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, cast

import pytest

from core.elf import EM_RISCV, SHF_EXECINSTR, CodeSymbol, ElfImage, ElfSection
from rtthread.backtrace.riscv_scheduler_switch import (
    RV32_PROFILE_ID,
    RV64_PROFILE_ID,
    RiscvSchedulerStage,
    _build_riscv_profile_smp,
    _riscv_build_mode,
    build_riscv_profile,
    classify_riscv_stage,
    riscv_pc_in_scheduler_symbol,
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
    assert len(profile.switch_saved_slots) == 14
    assert len(profile.trap_saved_slots) == 14
    if profile.smp:
        assert profile.has_signal_check
        assert profile.switch_interrupt_start is not None
        assert profile.trap_irq_switch_call_pc is not None
        assert profile.cpus_lock_restore_span is not None
        assert profile.irq_switch_span is not None
        assert profile.signal_check_span is not None
        return
    assert (
        profile.switch_start < profile.switch_store_from_pc < profile.switch_load_to_pc
    )
    assert profile.trap_start < profile.trap_call_start < profile.trap_load_to_pc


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


# ---------------------------------------------------------------------------
# Synthesized RT-Thread RISC-V SMP profiles
# ---------------------------------------------------------------------------

_SMP_GP_ADDR = 0x80004400
_SMP_STACK_START = 0x80004000
_SMP_ENTER_ADDR = 0x80002000
_SMP_HANDLE_ADDR = 0x80002040
_SMP_LEAVE_ADDR = 0x80002080
_SMP_ST_OFF = 0x40
_SMP_SW_OFF = 0x100
_SMP_INTR_OFF = 0x400
_SMP_EXIT_OFF = 0x500
_SMP_TRAP_OFF = 0x800
_SMP_SPUR_OFF = 0xC00
_SMP_LOCK_OFF = 0x1000
_SMP_IRQ_OFF = 0x1100
_SMP_SIG_OFF = 0x1200
_SMP_SIG_ENTRY_OFF = 0x1600
_SMP_RESTORE_ADDR = _TEXT_BASE + _SMP_LOCK_OFF
_SMP_IRQ_SWITCH_ADDR = _TEXT_BASE + _SMP_IRQ_OFF
_SMP_SIGNAL_ADDR = _TEXT_BASE + _SMP_SIG_OFF
_SMP_SIG_ENTRY_ADDR = _TEXT_BASE + _SMP_SIG_ENTRY_OFF
_SMP_EXIT_ADDR = _TEXT_BASE + _SMP_EXIT_OFF


def _smp_stack_words(
    *,
    la_pair: bool,
    li_two: bool,
    base_offset: int,
    stack_size: int = 0x4000,
) -> list[int]:
    words: list[int] = [_encode_i(115, 5, 2, 0, 0xF14)]  # csrr t0, mhartid
    if la_pair:
        pc = _TEXT_BASE + base_offset + len(words) * 4
        delta = _SMP_STACK_START - pc
        hi = (delta + 0x800) & ~0xFFF
        lo = delta - hi
        words.append(_encode_u(23, 2, hi))
        words.append(_encode_i(19, 2, 0, 2, lo))
    else:
        words.append(_encode_i(19, 2, 0, 3, _SMP_STACK_START - _SMP_GP_ADDR))
    words.append(_encode_i(19, 6, 0, 5, 1))
    if li_two:
        words.append(_encode_u(55, 7, stack_size))
        words.append(_encode_i(19, 7, 0, 7, 0))
    else:
        words.append(_encode_u(55, 7, stack_size))
    words.append(_encode_r(1, 7, 6, 0, 6, 51))  # mul t1,t1,t2
    words.append(_encode_r(0, 6, 2, 0, 2, 51))  # add sp,sp,t1
    return words


def _synthetic_rtthread_smp_elf(
    *,
    xlen: int = 64,
    signals: bool = True,
    fpu_reg_size: int = 0,
    la_pair: bool = False,
    li_two: bool = False,
    helper_sized: bool = True,
    spurious: bool = True,
    exit_fpu_reg_size: int | None = None,
    trap_fpu_reg_size: int | None = None,
) -> ElfImage:
    word = xlen // 8
    load_fn = 3 if word == 8 else 2
    store_fn = 3 if word == 8 else 2
    frame_bytes = 32 * word
    exit_fpu = fpu_reg_size if exit_fpu_reg_size is None else exit_fpu_reg_size
    trap_fpu = fpu_reg_size if trap_fpu_reg_size is None else trap_fpu_reg_size
    nop_word = _encode_i(19, 0, 0, 0, 0).to_bytes(4, "little")
    text = bytearray(nop_word * (0x1800 // 4))

    def _emit(offset: int, words: list[int]) -> None:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")

    for off in (_SMP_LOCK_OFF, _SMP_IRQ_OFF, _SMP_SIG_OFF, _SMP_SIG_ENTRY_OFF):
        _emit(off, [_encode_i(19, 0, 0, 0, 0)] * 8)

    # rt_hw_context_switch_to
    st_base = _TEXT_BASE + _SMP_ST_OFF
    st = [
        _encode_i(3, 2, load_fn, 10, 0),
        _encode_r(0, 11, 0, 0, 10, 51),
        _encode_j(1, _SMP_RESTORE_ADDR - (st_base + 2 * 4)),
        _encode_i(3, 10, load_fn, 2, 2 * word),
        _encode_i(115, 0, 1, 10, 0x300),
        _encode_j(0, _SMP_EXIT_ADDR - (st_base + 5 * 4)),
    ]
    _emit(_SMP_ST_OFF, st)

    # rt_hw_context_switch
    sw_base = _TEXT_BASE + _SMP_SW_OFF
    sw = [
        *_fpu_save_words(fpu_reg_size),
        _encode_i(19, 2, 0, 2, -frame_bytes),
        _encode_s(35, store_fn, 10, 2, 0),
        _encode_s(35, store_fn, 2, 1, 0),
        _encode_s(35, store_fn, 2, 1, word),
        _encode_i(115, 10, 2, 0, 0x300),
        _encode_i(19, 10, 7, 10, 8),
    ]
    beq_idx = len(sw)
    sw.append(0)
    sw.append(_encode_i(19, 10, 0, 0, 0x80))
    save_mpie_pc = sw_base + len(sw) * 4
    sw[beq_idx] = _encode_b(0, 10, 0, save_mpie_pc - (sw_base + beq_idx * 4))
    sw.append(_encode_s(35, store_fn, 2, 10, 2 * word))
    sw.extend(_encode_s(35, store_fn, 2, reg, reg * word) for reg in range(4, 32))
    sw.append(_encode_i(3, 2, load_fn, 11, 0))
    sw.append(_encode_r(0, 12, 0, 0, 10, 51))
    sw.append(_encode_j(1, _SMP_RESTORE_ADDR - (sw_base + len(sw) * 4)))
    sw.append(_encode_j(0, _SMP_EXIT_ADDR - (sw_base + len(sw) * 4)))
    _emit(_SMP_SW_OFF, sw)

    # rt_hw_context_switch_interrupt
    intr_base = _TEXT_BASE + _SMP_INTR_OFF
    intr = [
        _encode_s(35, store_fn, 11, 10, 0),
        _encode_i(3, 2, load_fn, 12, 0),
        _encode_r(0, 13, 0, 0, 10, 51),
        _encode_j(1, _SMP_RESTORE_ADDR - (intr_base + 3 * 4)),
        _encode_j(0, _SMP_EXIT_ADDR - (intr_base + 4 * 4)),
    ]
    _emit(_SMP_INTR_OFF, intr)

    # rt_hw_context_switch_exit
    exit_base = _SMP_EXIT_ADDR
    ex: list[int] = []
    if signals:
        ex.append(_encode_r(0, 2, 0, 0, 10, 51))
        ex.extend(
            _smp_stack_words(
                la_pair=la_pair,
                li_two=li_two,
                base_offset=_SMP_EXIT_OFF + len(ex) * 4,
            )
        )
        ex.append(_encode_j(1, _SMP_SIGNAL_ADDR - (exit_base + len(ex) * 4)))
        ex.append(_encode_r(0, 10, 0, 0, 2, 51))
    ex.extend(
        [
            _encode_i(3, 10, load_fn, 2, 0),
            _encode_i(115, 0, 1, 10, 0x341),
            _encode_i(3, 1, load_fn, 2, word),
            _encode_i(19, 0, 0, 0, 0),
            _encode_i(115, 0, 1, 0, 0x300),
            _encode_i(3, 10, load_fn, 2, 2 * word),
            _encode_i(115, 0, 2, 10, 0x300),
        ]
    )
    ex.extend(_encode_i(3, reg, load_fn, 2, reg * word) for reg in range(4, 32))
    ex.append(_encode_i(19, 2, 0, 2, frame_bytes))
    ex.extend(_fpu_restore_words(exit_fpu))
    ex.append(0x30200073)
    _emit(_SMP_EXIT_OFF, ex)

    # trap_entry
    trap_base = _TEXT_BASE + _SMP_TRAP_OFF
    tr: list[int] = [
        *_fpu_save_words(trap_fpu),
        _encode_i(19, 2, 0, 2, -frame_bytes),
        _encode_s(35, store_fn, 2, 1, word),
        _encode_i(115, 1, 2, 0, 0x300),
        _encode_s(35, store_fn, 2, 1, 2 * word),
        _encode_i(115, 1, 2, 0, 0x341),
        _encode_s(35, store_fn, 2, 1, 0),
    ]
    tr.extend(_encode_s(35, store_fn, 2, reg, reg * word) for reg in range(4, 32))
    tr.append(_encode_r(0, 2, 0, 0, 8, 51))
    tr.extend(
        _smp_stack_words(
            la_pair=la_pair,
            li_two=li_two,
            base_offset=_SMP_TRAP_OFF + len(tr) * 4,
        )
    )
    tr.append(_encode_j(1, _SMP_ENTER_ADDR - (trap_base + len(tr) * 4)))
    tr.append(_encode_i(115, 10, 2, 0, 0x342))
    tr.append(_encode_i(115, 11, 2, 0, 0x343))
    tr.append(_encode_i(115, 12, 2, 0, 0x341))
    tr.append(_encode_r(0, 8, 0, 0, 13, 51))
    tr.append(_encode_j(1, _SMP_HANDLE_ADDR - (trap_base + len(tr) * 4)))
    tr.append(_encode_j(1, _SMP_LEAVE_ADDR - (trap_base + len(tr) * 4)))
    tr.append(_encode_r(0, 8, 0, 0, 2, 51))
    tr.append(_encode_r(0, 8, 0, 0, 10, 51))
    tr.append(_encode_j(1, _SMP_IRQ_SWITCH_ADDR - (trap_base + len(tr) * 4)))
    tr.append(_encode_j(0, _SMP_EXIT_ADDR - (trap_base + len(tr) * 4)))
    _emit(_SMP_TRAP_OFF, tr)

    # spurious_interrupt
    spur_base = _TEXT_BASE + _SMP_SPUR_OFF
    if spurious:
        _emit(
            _SMP_SPUR_OFF,
            [_encode_j(0, _SMP_EXIT_ADDR - spur_base)],
        )

    anchors: list[tuple[str, int]] = [
        ("rt_hw_context_switch_to", st_base),
        ("rt_hw_context_switch", sw_base),
        ("rt_hw_context_switch_interrupt", intr_base),
        ("rt_hw_context_switch_exit", exit_base),
        ("trap_entry", trap_base),
        ("rt_interrupt_enter", _SMP_ENTER_ADDR),
        ("handle_trap", _SMP_HANDLE_ADDR),
        ("rt_interrupt_leave", _SMP_LEAVE_ADDR),
        ("rt_cpus_lock_status_restore", _SMP_RESTORE_ADDR),
        ("rt_scheduler_do_irq_switch", _SMP_IRQ_SWITCH_ADDR),
        ("_signal_entry", _SMP_SIG_ENTRY_ADDR),
        ("_cpus", _TEXT_BASE + 0x1700),
        ("__stack_start__", _SMP_STACK_START),
        ("__global_pointer$", _SMP_GP_ADDR),
    ]
    if spurious:
        anchors.append(("spurious_interrupt", spur_base))
    if signals:
        anchors.append(("rt_signal_check", _SMP_SIGNAL_ADDR))
    symbols: tuple = ()
    if helper_sized:
        sized_entries = [
            ("rt_cpus_lock_status_restore", _SMP_RESTORE_ADDR),
            ("rt_scheduler_do_irq_switch", _SMP_IRQ_SWITCH_ADDR),
        ]
        if signals:
            sized_entries.append(("rt_signal_check", _SMP_SIGNAL_ADDR))
        symbols = tuple(CodeSymbol(name, addr, 0x20) for name, addr in sized_entries)
    widths = (fpu_reg_size, exit_fpu, trap_fpu)
    attr_ext = ""
    if any(widths):
        attr_ext = "_f2p2" + ("_d2p2" if 8 in widths else "")
    return ElfImage(
        pointer_size=word,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(text), SHF_EXECINSTR, 1),
            ElfSection(
                ".riscv.attributes", 0, _riscv_attributes(xlen, attr_ext), 0, 0x70000003
            ),
        ),
        symbols=symbols,
        anchors=tuple(anchors),
    )


def _smp_patch_text(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
    sec = elf.sections[0]
    buf = bytearray(sec.data)
    for idx, insn in enumerate(words):
        buf[offset + idx * 4 : offset + (idx + 1) * 4] = (insn & 0xFFFFFFFF).to_bytes(
            4, "little"
        )
    return replace(elf, sections=(replace(sec, data=bytes(buf)), *elf.sections[1:]))


@pytest.mark.parametrize(
    ("xlen", "signals", "fpu_reg_size", "la_pair", "li_two"),
    [
        (64, True, 0, False, False),
        (64, True, 0, True, True),
        (64, False, 0, False, False),
        (32, True, 0, False, False),
        (64, True, 8, False, False),
        (32, True, 4, False, False),
    ],
)
def test_rtthread_riscv_smp_profile_classifies_variants(
    xlen: int,
    signals: bool,
    fpu_reg_size: int,
    la_pair: bool,
    li_two: bool,
):
    elf = _synthetic_rtthread_smp_elf(
        xlen=xlen,
        signals=signals,
        fpu_reg_size=fpu_reg_size,
        la_pair=la_pair,
        li_two=li_two,
    )
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None, reason
    assert profile.smp is True
    assert profile.has_signal_check is signals
    assert profile.fpu_bytes == 32 * fpu_reg_size
    assert profile.frame_bytes == 32 * (xlen // 8) + 32 * fpu_reg_size
    assert profile.epc_mode == "stacked-epc"
    assert profile.flag_symbol == 0
    assert len(profile.cpus_lock_return_pcs) == 3
    assert profile.cpus_lock_restore_span is not None
    assert profile.irq_switch_span is not None
    assert (profile.signal_check_span is not None) is signals
    assert profile.signal_entry_symbol == _SMP_SIG_ENTRY_ADDR
    assert profile.switch_interrupt_start == _TEXT_BASE + _SMP_INTR_OFF
    assert profile.trap_irq_switch_call_pc is not None
    assert profile.trap_irq_switch_return_pc is not None
    names = {stage.name for stage in profile.stages.values()}
    assert {
        "switch-to-entry",
        "context-switch-entry",
        "switch-interrupt-before-load",
        "trap-entry",
        "trap-epilogue-irq-switch",
        "restore-window",
        "restore-sp-popped",
    }.issubset(names)
    if signals:
        assert {"signal-check-preamble", "signal-check-return"}.issubset(names)
        assert profile.signal_mv_sp_pc is not None
        assert profile.signal_check_call_pc is not None
        assert profile.signal_check_return_pc is not None
    else:
        assert not {"signal-check-preamble", "signal-check-return"} & names
    if fpu_reg_size:
        assert "context-switch-fpu-saving" in names
        assert "trap-prologue-fpu-saving" in names
        assert "restore-fpu-window" in names

    helper = classify_riscv_stage(profile, profile.cpus_lock_restore_span[0])
    assert isinstance(helper, RiscvSchedulerStage)
    assert (helper.name, helper.owner, helper.function) == (
        "cpus-lock-restore",
        "new",
        "rt_cpus_lock_status_restore",
    )
    irq = classify_riscv_stage(profile, profile.irq_switch_span[0] + 4)
    assert isinstance(irq, RiscvSchedulerStage)
    assert (irq.name, irq.owner, irq.function) == (
        "irq-switch-dispatch",
        "old",
        "rt_scheduler_do_irq_switch",
    )
    if signals:
        assert profile.signal_check_span is not None
        sig = classify_riscv_stage(profile, profile.signal_check_span[0] + 4)
        assert isinstance(sig, RiscvSchedulerStage)
        assert (sig.name, sig.owner, sig.function) == (
            "signal-check-running",
            "new",
            "rt_signal_check",
        )
    assert (
        classify_riscv_stage(profile, profile.switch_interrupt_start + 2)
        == "scheduler-stage-ambiguous:rt_hw_context_switch_interrupt"
    )
    assert classify_riscv_stage(profile, _TEXT_BASE) is None


def _req(value: int | None) -> int:
    assert value is not None
    return value


def _smp_profile_base(**kwargs):
    elf = _synthetic_rtthread_smp_elf(**kwargs)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None, reason
    return elf, profile


def _smp_patch_pc(elf: ElfImage, address: int, words: list[int]) -> ElfImage:
    return _smp_patch_text(elf, address - _TEXT_BASE, words)


def _smp_patch_instruction(elf: ElfImage, address: int, word: int) -> ElfImage:
    return _smp_patch_pc(elf, address, [word])


def _smp_tail_jal(pc: int, target: int) -> int:
    return _encode_j(0, target - pc)


def _smp_jal_call(pc: int, target: int) -> int:
    return _encode_j(1, target - pc)


def _smp_nop() -> int:
    return _encode_i(19, 0, 0, 0, 0)


def test_rtthread_riscv_smp_mismatched_context_switch_sequences():
    elf, p = _smp_profile_base()
    nop = _smp_nop()
    st = p.switch_to_start
    sw = p.switch_start
    frame = 32 * p.word_size

    cases = [
        # rt_hw_context_switch_to
        (
            _smp_patch_instruction(elf, st, 0),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:decode",
        ),
        (
            _smp_patch_instruction(elf, st, _smp_tail_jal(st, p.exit_start)),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:length",
        ),
        (
            _smp_patch_instruction(elf, st, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:entry",
        ),
        (
            _smp_patch_instruction(elf, st + 4, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:sequence",
        ),
        (
            _smp_patch_instruction(elf, st + 8, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:restore-call",
        ),
        (
            _smp_patch_instruction(elf, st + 12, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-load",
        ),
        (
            _smp_patch_instruction(elf, st + 16, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-csr",
        ),
        (
            _smp_patch_instruction(elf, st + 20, _smp_tail_jal(st + 20, 0)),
            "scheduler-profile-mismatch:rt_hw_context_switch_to:tail",
        ),
        # rt_hw_context_switch
        (
            _smp_patch_instruction(elf, sw, 0),
            "scheduler-profile-mismatch:rt_hw_context_switch:decode",
        ),
        (
            _smp_patch_instruction(elf, sw, _smp_tail_jal(sw, p.exit_start)),
            "scheduler-profile-mismatch:rt_hw_context_switch:length",
        ),
        (
            _smp_patch_instruction(elf, sw, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:entry",
        ),
        (
            _smp_patch_instruction(elf, sw, _encode_i(19, 2, 0, 2, -(frame - 4))),
            "scheduler-profile-mismatch:rt_hw_context_switch:entry",
        ),
        (
            _smp_patch_instruction(elf, p.switch_store_from_pc, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:sequence",
        ),
        (
            _smp_patch_instruction(elf, p.switch_a0_clobber_pc, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:sequence",
        ),
        (
            _smp_patch_instruction(elf, p.switch_load_to_pc, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:sequence",
        ),
        (
            _smp_patch_instruction(elf, p.switch_load_to_pc + 4, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:sequence",
        ),
        (
            _smp_patch_pc(
                elf,
                p.switch_load_to_pc,
                [
                    _encode_i(3, 2, 3, 11, 0),
                    _encode_r(0, 12, 0, 0, 10, 51),
                    nop,
                    _smp_jal_call(p.switch_load_to_pc + 12, _SMP_RESTORE_ADDR),
                    _smp_tail_jal(p.switch_load_to_pc + 16, p.exit_start),
                ],
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch:sequence",
        ),
        (
            _smp_patch_instruction(elf, _req(p.switch_restore_call_pc), nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:restore-call",
        ),
        (
            _smp_patch_instruction(
                elf, p.switch_a0_clobber_pc, _smp_jal_call(p.switch_a0_clobber_pc, 0)
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch:call",
        ),
        (
            _smp_patch_instruction(
                elf,
                p.switch_load_to_pc + 12,
                _smp_tail_jal(p.switch_load_to_pc + 12, 0),
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch:tail",
        ),
        (
            _smp_patch_instruction(elf, p.switch_start + 12, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:slots",
        ),
        (
            _smp_patch_instruction(elf, p.switch_start + 8 * 4, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch:mstatus-slot",
        ),
        (
            _smp_patch_instruction(
                elf, p.switch_start + 5 * 4, _encode_i(19, 9, 0, 0, 1)
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch:preserved-slots",
        ),
    ]
    for mutated, expected in cases:
        profile, reason = build_riscv_profile(mutated)
        assert (profile, reason) == (None, expected), expected


def test_rtthread_riscv_smp_context_switch_frame_size_and_fpu_errors():
    elf, p = _smp_profile_base()
    nop = _smp_nop()
    # Extra sp decrement inside rt_hw_context_switch -> frame-size.
    mutated = _smp_patch_instruction(
        elf, p.switch_start + 4, _encode_i(19, 2, 0, 2, -8)
    )
    assert build_riscv_profile(mutated) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch:frame-size",
    )
    # FPU prologue with a missing FPU store -> fpu-stacking.
    fpu_elf, fpu_prof = _smp_profile_base(fpu_reg_size=8)
    assert fpu_prof.fpu_bytes == 256
    mutated_fpu = _smp_patch_instruction(fpu_elf, fpu_prof.switch_start + 4, nop)
    assert build_riscv_profile(mutated_fpu) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch:fpu-stacking",
    )


def test_rtthread_riscv_smp_mismatched_irq_switch_sequences():
    elf, p = _smp_profile_base()
    nop = _smp_nop()
    intr = _req(p.switch_interrupt_start)
    cases = [
        (
            _smp_patch_instruction(elf, intr, 0),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:decode",
        ),
        (
            _smp_patch_instruction(elf, intr, _smp_tail_jal(intr, p.exit_start)),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:length",
        ),
        (
            _smp_patch_pc(
                elf,
                intr,
                [
                    _encode_s(35, 3, 11, 10, 0),
                    _encode_i(3, 2, 3, 12, 0),
                    _encode_r(0, 13, 0, 0, 10, 51),
                    _smp_tail_jal(intr + 12, p.exit_start),
                ],
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:load-to",
        ),
        (
            _smp_patch_instruction(elf, intr, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:store-from",
        ),
        (
            _smp_patch_instruction(elf, intr + 4, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:load-to",
        ),
        (
            _smp_patch_instruction(elf, intr + 8, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:sequence",
        ),
        (
            _smp_patch_instruction(elf, _req(p.switch_interrupt_restore_call_pc), nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:restore-call",
        ),
        (
            _smp_patch_pc(
                elf,
                intr,
                [
                    _encode_s(35, 3, 11, 10, 0),
                    _encode_i(3, 2, 3, 12, 0),
                    _encode_r(0, 13, 0, 0, 10, 51),
                    nop,
                    _smp_jal_call(intr + 16, _SMP_RESTORE_ADDR),
                    _smp_tail_jal(intr + 20, p.exit_start),
                ],
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:restore-call",
        ),
        (
            _smp_patch_pc(
                elf,
                intr,
                [
                    _encode_s(35, 3, 11, 10, 0),
                    _encode_i(3, 2, 3, 12, 0),
                    _encode_r(0, 13, 0, 0, 10, 51),
                    _smp_jal_call(intr + 12, _SMP_RESTORE_ADDR),
                    _smp_jal_call(intr + 16, 0),
                    _smp_tail_jal(intr + 20, p.exit_start),
                ],
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:call",
        ),
        (
            _smp_patch_instruction(elf, intr + 16, _smp_tail_jal(intr + 16, 0)),
            "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:tail",
        ),
    ]
    for mutated, expected in cases:
        profile, reason = build_riscv_profile(mutated)
        assert (profile, reason) == (None, expected), expected


def test_rtthread_riscv_smp_signal_preamble_mutations():
    elf, p = _smp_profile_base()
    nop = _smp_nop()
    call = p.signal_check_call_pc
    assert call is not None and p.signal_mv_sp_pc is not None
    cases = [
        (
            _smp_patch_instruction(elf, p.signal_mv_sp_pc, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_exit:signal-preamble",
        ),
        (
            _smp_patch_instruction(elf, call, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_exit:signal-preamble",
        ),
        (
            _smp_patch_instruction(elf, p.signal_mv_sp_pc + 4, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_exit:signal-preamble",
        ),
        (
            _smp_patch_instruction(elf, p.signal_check_return_pc or 0, nop),
            "scheduler-profile-mismatch:rt_hw_context_switch_exit:signal-preamble",
        ),
        (
            _smp_patch_pc(
                elf,
                call,
                [
                    nop,
                    _smp_jal_call(call + 4, _SMP_SIGNAL_ADDR),
                    _encode_r(0, 10, 0, 0, 2, 51),
                ],
            ),
            "scheduler-profile-mismatch:rt_hw_context_switch_exit:signal-preamble",
        ),
    ]
    for mutated, expected in cases:
        profile, reason = build_riscv_profile(mutated)
        assert (profile, reason) == (None, expected), expected
    # A call inside the epilogue after the signal preamble is refused.
    epilogue_call = _smp_patch_instruction(
        elf,
        (p.signal_check_return_pc or 0) + 4,
        _smp_jal_call((p.signal_check_return_pc or 0) + 4, 0),
    )
    assert build_riscv_profile(epilogue_call) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:call",
    )
    # An epilogue truncated to mret alone fails the terminal-length check.
    short_epilogue = _smp_patch_instruction(
        elf, (p.signal_check_return_pc or 0) + 4, 0x30200073
    )
    assert build_riscv_profile(short_epilogue) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:terminal",
    )
    # SMP without signal-check symbols refuses an exit with a call.
    no_sig = _synthetic_rtthread_smp_elf(signals=False)
    no_sig_prof, reason = build_riscv_profile(no_sig)
    assert reason == "ok" and no_sig_prof is not None
    assert build_riscv_profile(
        _smp_patch_instruction(
            no_sig, no_sig_prof.exit_start, _smp_jal_call(no_sig_prof.exit_start, 0)
        )
    ) == (
        None,
        "scheduler-profile-mismatch:rt_hw_context_switch_exit:call",
    )


def test_rtthread_riscv_smp_trap_sequence_mutations():
    elf, p = _smp_profile_base()
    nop = _smp_nop()
    tr = p.trap_start
    mv_s0 = p.trap_mv_s0_pc
    call_start = p.trap_call_start
    mv_sp = p.trap_mv_sp_pc
    irq_call = p.trap_irq_switch_call_pc
    tail = p.trap_irq_switch_return_pc
    assert irq_call is not None and tail is not None
    cases = [
        (
            _smp_patch_instruction(elf, tr, 0),
            "scheduler-profile-mismatch:trap_entry:decode",
        ),
        (
            _smp_patch_instruction(elf, tr, _smp_tail_jal(tr, p.exit_start)),
            "scheduler-profile-mismatch:trap_entry:length",
        ),
        (
            _smp_patch_instruction(elf, tr, nop),
            "scheduler-profile-mismatch:trap_entry:entry",
        ),
        (
            _smp_patch_instruction(
                elf, tr, _encode_i(19, 2, 0, 2, -(32 * p.word_size - 4))
            ),
            "scheduler-profile-mismatch:trap_entry:entry",
        ),
        (
            _smp_patch_instruction(elf, tr + 4, _encode_i(19, 2, 0, 2, -8)),
            "scheduler-profile-mismatch:trap_entry:frame-size",
        ),
        (
            _smp_patch_instruction(elf, mv_s0, nop),
            "scheduler-profile-mismatch:trap_entry:mv-s0",
        ),
        (
            _smp_patch_instruction(elf, mv_sp, nop),
            "scheduler-profile-mismatch:trap_entry:mv-sp",
        ),
        (
            _smp_patch_instruction(elf, tr + 4, nop),
            "scheduler-profile-mismatch:trap_entry:gpr-slots",
        ),
        (
            _smp_patch_instruction(elf, tr + 12, nop),
            "scheduler-profile-mismatch:trap_entry:mstatus-slot",
        ),
        (
            _smp_patch_instruction(elf, tr + 8, _encode_i(19, 4, 0, 0, 1)),
            "scheduler-profile-mismatch:trap_entry:preserved-slots",
        ),
        (
            _smp_patch_instruction(elf, tr + 20, nop),
            "scheduler-profile-mismatch:trap_entry:epc-policy",
        ),
        (
            _smp_patch_instruction(elf, mv_s0 + 4, nop),
            "scheduler-profile-mismatch:trap_entry:irq-stack",
        ),
        (
            _smp_patch_instruction(elf, call_start, nop),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_pc(
                elf,
                call_start + 4,
                [_encode_r(0, 8, 0, 0, 2, 51), 0x30200073],
            ),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_instruction(elf, call_start + 4, nop),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_instruction(elf, call_start + 16, nop),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_instruction(elf, call_start + 20, nop),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_instruction(elf, call_start + 24, nop),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_pc(
                elf,
                call_start + 24,
                [
                    _smp_jal_call(call_start + 24, _SMP_LEAVE_ADDR),
                    nop,
                    _encode_r(0, 8, 0, 0, 2, 51),
                    _encode_r(0, 8, 0, 0, 10, 51),
                    _smp_jal_call(call_start + 40, _SMP_IRQ_SWITCH_ADDR),
                    _smp_tail_jal(call_start + 44, p.exit_start),
                ],
            ),
            "scheduler-profile-mismatch:trap_entry:dispatch",
        ),
        (
            _smp_patch_instruction(elf, mv_sp + 4, nop),
            "scheduler-profile-mismatch:trap_entry:irq-switch",
        ),
        (
            _smp_patch_instruction(elf, irq_call, nop),
            "scheduler-profile-mismatch:trap_entry:irq-switch",
        ),
        (
            _smp_patch_instruction(elf, tail, _smp_tail_jal(tail, 0)),
            "scheduler-profile-mismatch:trap_entry:irq-switch",
        ),
        (
            _smp_patch_instruction(elf, p.spurious_start, 0),
            "scheduler-profile-mismatch:spurious_interrupt:decode",
        ),
        (
            _smp_patch_instruction(
                elf, p.spurious_start, _smp_tail_jal(p.spurious_start, 0)
            ),
            "scheduler-profile-mismatch:spurious_interrupt:tail",
        ),
    ]
    for mutated, expected in cases:
        profile, reason = build_riscv_profile(mutated)
        assert (profile, reason) == (None, expected), expected
    # FPU trap prologue with a missing FPU store.
    fpu, fp = _smp_profile_base(fpu_reg_size=8)
    assert build_riscv_profile(_smp_patch_instruction(fpu, fp.trap_start + 4, nop)) == (
        None,
        "scheduler-profile-mismatch:trap_entry:fpu-stacking",
    )
    # Post-switch elision (only the tail remains after mv sp, s0).
    short_post = _smp_patch_pc(
        elf,
        mv_sp + 4,
        [_smp_tail_jal(mv_sp + 4, p.exit_start)],
    )
    assert build_riscv_profile(short_post) == (
        None,
        "scheduler-profile-mismatch:trap_entry:irq-switch",
    )
    # Extra instruction between call and tail makes the tail start mismatch.
    extra_post = _smp_patch_pc(
        elf,
        irq_call + 4,
        [
            nop,
            _encode_r(0, 10, 0, 0, 2, 51),
            _smp_tail_jal(irq_call + 12, p.exit_start),
        ],
    )
    assert build_riscv_profile(extra_post) == (
        None,
        "scheduler-profile-mismatch:trap_entry:irq-switch",
    )


def test_rtthread_riscv_smp_mode_detection_and_symbol_requirements():
    elf, _p = _smp_profile_base()
    base_up = _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc")
    # UP selection remains UP, hybrid symbols fail closed.
    assert build_riscv_profile(base_up)[1] == "ok"
    for name in (
        "_cpus",
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_hw_context_switch_interrupt",
        "rt_hw_context_switch_exit",
        "rt_interrupt_enter",
        "handle_trap",
        "rt_interrupt_leave",
        "__stack_start__",
        "spurious_interrupt",
        "rt_signal_check",
    ):
        anchors = tuple((n, a) for n, a in elf.anchors if n != name)
        # Keep SM P markers partially present for the hybrid check.
        mutated = replace(elf, anchors=anchors)
        profile, reason = build_riscv_profile(mutated)
        assert profile is None
        if name in (
            "_cpus",
            "rt_cpus_lock_status_restore",
            "rt_scheduler_do_irq_switch",
        ):
            assert reason in (
                "scheduler-profile-symbol-missing:kernel-globals",
                "scheduler-profile-unsupported-smp",
            ) or reason.startswith("scheduler-profile-symbol-missing:")
        elif name == "rt_signal_check":
            assert reason == "scheduler-profile-mismatch:rt_hw_context_switch_exit:call"
        else:
            assert reason.startswith(
                (
                    "scheduler-profile-symbol-missing:",
                    "scheduler-profile-unsupported-smp",
                )
            ), (name, reason)
    hybrid = replace(
        elf,
        anchors=(*elf.anchors, ("rt_thread_switch_interrupt_flag", _TEXT_BASE)),
    )
    assert build_riscv_profile(hybrid) == (None, "scheduler-profile-unsupported-smp")
    # Missing individual required symbols produce explicit names.
    for name in (
        "rt_hw_context_switch_exit",
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_interrupt_enter",
        "handle_trap",
        "rt_interrupt_leave",
        "__stack_start__",
        "spurious_interrupt",
    ):
        anchors = tuple((n, a) for n, a in elf.anchors if n != name)
        assert build_riscv_profile(replace(elf, anchors=anchors)) == (
            None,
            f"scheduler-profile-symbol-missing:{name}",
        ) or build_riscv_profile(replace(elf, anchors=anchors))[1] in (
            "scheduler-profile-unsupported-smp",
            "scheduler-profile-symbol-missing:kernel-globals",
        )


def test_rtthread_riscv_smp_build_rejects_fpu_mismatch_and_bad_spans():
    # Exit FPU width differing from switch/trap width.
    elf = _synthetic_rtthread_smp_elf(xlen=64, fpu_reg_size=8, exit_fpu_reg_size=4)
    assert build_riscv_profile(elf) == (
        None,
        "scheduler-profile-mismatch:fpu-stacking",
    )
    elf, p = _smp_profile_base()
    calls = [
        p.switch_to_restore_call_pc,
        p.switch_restore_call_pc,
        p.switch_interrupt_restore_call_pc,
    ]
    assert all(pc is not None for pc in calls)
    outside = _TEXT_BASE + 0x3000
    # Moving a helper symbol outside code yields explicit span errors while
    # patching the corresponding call targets keeps sequence checks valid.
    moved_cpus = _smp_patch_pc(
        elf,
        p.switch_to_start + 8,
        [_smp_jal_call(p.switch_to_start + 8, outside)],
    )
    moved_cpus = _smp_patch_pc(
        moved_cpus,
        p.switch_load_to_pc + 8,
        [_smp_jal_call(p.switch_load_to_pc + 8, outside)],
    )
    intr_start = _req(p.switch_interrupt_start)
    moved_cpus = _smp_patch_pc(
        moved_cpus,
        intr_start + 12,
        [_smp_jal_call(intr_start + 12, outside)],
    )
    moved_cpus = replace(
        moved_cpus,
        anchors=tuple(
            (n, outside if n == "rt_cpus_lock_status_restore" else a)
            for n, a in moved_cpus.anchors
        )
        + (("rt_interrupt_enter", _SMP_ENTER_ADDR),),
    )
    assert build_riscv_profile(moved_cpus) == (
        None,
        "scheduler-profile-mismatch:rt_cpus_lock_status_restore:span",
    )
    irq_call = _req(p.trap_irq_switch_call_pc)
    moved_irq = _smp_patch_pc(
        elf,
        irq_call,
        [_smp_jal_call(irq_call, outside)],
    )
    moved_irq = replace(
        moved_irq,
        anchors=tuple(
            (n, outside if n == "rt_scheduler_do_irq_switch" else a)
            for n, a in moved_irq.anchors
        ),
    )
    assert build_riscv_profile(moved_irq) == (
        None,
        "scheduler-profile-mismatch:rt_scheduler_do_irq_switch:span",
    )
    sig_call = _req(p.signal_check_call_pc)
    moved_sig = _smp_patch_pc(
        elf,
        sig_call,
        [_smp_jal_call(sig_call, outside)],
    )
    moved_sig = replace(
        moved_sig,
        anchors=tuple(
            (n, outside if n == "rt_signal_check" else a) for n, a in moved_sig.anchors
        ),
    )
    assert build_riscv_profile(moved_sig) == (
        None,
        "scheduler-profile-mismatch:rt_signal_check:span",
    )


def test_rtthread_riscv_smp_build_monkeypatched_call_sites_and_overlap(monkeypatch):
    from rtthread.backtrace import riscv_scheduler_switch as switch

    elf, p = _smp_profile_base()
    # A verified function with no restore call fails the 3-call-site gate.
    monkeypatch.setattr(
        switch,
        "_verify_switch_to_smp",
        lambda *_a, **_kw: ({p.switch_to_start: ("nop",)}, p.switch_to_start, 0),
    )
    assert build_riscv_profile(elf) == (
        None,
        "scheduler-profile-mismatch:rt_cpus_lock_status_restore:call-sites",
    )
    # An overlapping span from rt_hw_context_switch_to into switch is refused.
    call_pc = p.switch_to_start
    monkeypatch.setattr(
        switch,
        "_verify_switch_to_smp",
        lambda *_a, **_kw: (
            {
                call_pc: ("jal", 1, _SMP_RESTORE_ADDR),
                p.switch_start: ("nop",),
            },
            call_pc,
            call_pc,
        ),
    )
    # Fake code dict key order: sorted puts call first and switch_start second,
    # so the second instruction is the return PC and the span ends at its end
    # (one instruction after switch_start), which still overlaps switch only if
    # an extra instruction sits past switch_start; use an arbitrary far address.
    far = _TEXT_BASE + 0x1200
    monkeypatch.setattr(
        switch,
        "_verify_switch_to_smp",
        lambda *_a, **_kw: (
            {
                call_pc: ("jal", 1, _SMP_RESTORE_ADDR),
                far: ("nop",),
            },
            call_pc,
            call_pc,
        ),
    )
    assert build_riscv_profile(elf) == (
        None,
        "scheduler-profile-symbol-overlap:rt_hw_context_switch_to:rt_hw_context_switch",
    )


def test_rtthread_riscv_smp_helper_spans_and_low_level_helpers():
    from rtthread.backtrace import riscv_smp_verify as smp_verify
    from rtthread.backtrace.riscv_smp_verify import (
        _call_sites,
        _match_jump_len,
        _match_li_value,
        _match_load_symbol,
        _match_per_hart_stack,
        _mv_reg,
        verify_helper_span,
    )

    elf, p = _smp_profile_base()
    assert _mv_reg(("add", 10, 0, 11), 10, 11)
    assert _mv_reg(("addi", 10, 11, 0), 10, 11)
    assert not _mv_reg(("nop",), 10, 11)

    assert verify_helper_span(elf, "missing_symbol") is None
    assert verify_helper_span(elf, "rt_cpus_lock_status_restore") == (
        _SMP_RESTORE_ADDR,
        _SMP_RESTORE_ADDR + 0x20,
    )
    unsized = _synthetic_rtthread_smp_elf(helper_sized=False)
    assert verify_helper_span(unsized, "rt_cpus_lock_status_restore") == (
        _SMP_RESTORE_ADDR,
        _SMP_IRQ_SWITCH_ADDR,
    )
    # Anchor with no following symbol in range -> None; out-of-code start -> None.
    tail_elf = replace(
        elf,
        anchors=tuple((n, a) for n, a in elf.anchors if a <= _SMP_RESTORE_ADDR),
        symbols=(),
    )
    assert verify_helper_span(tail_elf, "rt_cpus_lock_status_restore") is None
    outside = replace(
        elf,
        anchors=tuple(
            (n, a)
            for n, a in elf.anchors
            if n not in ("rt_cpus_lock_status_restore", "rt_scheduler_do_irq_switch")
        )
        + (
            ("rt_cpus_lock_status_restore", _TEXT_BASE + 0x2000),
            ("rt_scheduler_do_irq_switch", _TEXT_BASE + 0x2100),
        ),
        symbols=(),
    )
    assert verify_helper_span(outside, "rt_cpus_lock_status_restore") is None
    # Anchor start outside text with a following anchor in range: is_code(start) fails.
    outside2 = replace(
        outside,
        anchors=tuple(
            (n, a) for n, a in outside.anchors if n != "rt_cpus_lock_status_restore"
        )
        + (("rt_cpus_lock_status_restore", _TEXT_BASE + 0x1900),),
    )
    assert verify_helper_span(outside2, "rt_cpus_lock_status_restore") is None
    # Anchor end-1 outside text: is_code(end - 1) fails.
    gap = replace(
        elf,
        anchors=tuple(
            (n, a)
            for n, a in elf.anchors
            if n not in ("rt_signal_check", "_signal_entry")
        )
        + (
            ("rt_signal_check", _TEXT_BASE + 0x1700),
            ("_signal_entry", _TEXT_BASE + 0x1801),
        ),
        symbols=(),
    )
    assert verify_helper_span(gap, "rt_signal_check") is None

    # _match_jump_len covers out-of-range, jal, and auipc+jalr pairs.
    jal_pc = _TEXT_BASE + 0x40
    pair_pc = _TEXT_BASE + 0x50
    code = {
        jal_pc: ("jal", 0, 0x80000100),
        pair_pc: ("auipc", 6, 0x10),
        pair_pc + 4: ("jalr", 0, 6, 0),
    }
    pcs = sorted(code)
    assert _match_jump_len(code, pcs, 2, {}, (0, 0x80000100)) == 0
    assert _match_jump_len(code, pcs, 3, {}, (0, 0x80000100)) == 0
    assert (
        _match_jump_len(code, pcs, 0, {jal_pc: (0, 0x80000100)}, (0, 0x80000100)) == 1
    )
    assert (
        _match_jump_len(
            code,
            pcs,
            1,
            {pair_pc + 4: (0, 0x80000104)},
            (0, 0x80000104),
        )
        == 2
    )
    assert _match_jump_len(code, pcs, 1, {}, (1, 0x80000100)) == 0

    # _call_sites covers jal, auipc+jalr, and a call at the last instruction.
    call_jal = _TEXT_BASE + 0x80
    call_pair = _TEXT_BASE + 0x90
    ret_pc = _TEXT_BASE + 0xA0
    delta = _SMP_RESTORE_ADDR - call_pair
    hi = (delta + 0x800) & ~0xFFF
    calls = {
        call_jal: ("jal", 1, _SMP_RESTORE_ADDR),
        call_pair: ("auipc", 1, hi),
        call_pair + 4: ("jalr", 1, 1, delta - hi),
        ret_pc: ("nop",),
    }
    sites = _call_sites(elf, calls, _SMP_RESTORE_ADDR)
    assert sites == [(call_jal, call_pair), (call_pair, ret_pc)]
    assert _call_sites(elf, {ret_pc: ("jal", 1, 0x1234)}, 0x1234) == []
    # Sequence of only an indirect jalr (not auipc pair) starts at itself.
    indirect = {call_jal: ("jalr", 1, 10, 0)}
    assert _call_sites(elf, indirect, 0) == []
    # _match_load_symbol variants.
    m = (1 << 64) - 1
    gp_off = _SMP_STACK_START - _SMP_GP_ADDR
    assert (
        _match_load_symbol(
            elf,
            {0x40: ("addi", 2, 3, gp_off)},
            [0x40],
            0,
            2,
            _SMP_STACK_START,
        )
        == 1
    )
    assert (
        _match_load_symbol(
            elf, {0x40: ("addi", 2, 3, 0)}, [0x40], 0, 2, _SMP_STACK_START
        )
        == 0
    )
    no_gp = replace(
        elf, anchors=tuple((n, a) for n, a in elf.anchors if n != "__global_pointer$")
    )
    assert (
        _match_load_symbol(
            no_gp, {0x40: ("addi", 2, 3, gp_off)}, [0x40], 0, 2, _SMP_STACK_START
        )
        == 0
    )
    auipc_pc = 0x80000000
    lo = _SMP_STACK_START - auipc_pc
    hi = (lo + 0x800) & ~0xFFF
    pair_code = {auipc_pc: ("auipc", 2, hi), auipc_pc + 4: ("addi", 2, 2, lo - hi)}
    assert (
        _match_load_symbol(
            elf, pair_code, [auipc_pc, auipc_pc + 4], 0, 2, _SMP_STACK_START
        )
        == 2
    )
    assert _match_load_symbol(elf, pair_code, [auipc_pc], 0, 2, _SMP_STACK_START) == 0
    assert (
        _match_load_symbol(
            elf, {auipc_pc: ("nop",)}, [auipc_pc], 0, 2, _SMP_STACK_START
        )
        == 0
    )
    assert _match_load_symbol(elf, {}, [], 0, 2, _SMP_STACK_START) == 0

    # _match_li_value variants.
    assert _match_li_value({0x40: ("addi", 7, 0, 0x4000)}, [0x40], 0, 7, m) == (
        0x4000,
        1,
    )
    assert _match_li_value({0x40: ("lui", 7, 0x4000)}, [0x40], 0, 7, m) == (0x4000, 1)
    assert _match_li_value(
        {0x40: ("lui", 7, 0x4000), 0x44: ("addi", 7, 7, 4)},
        [0x40, 0x44],
        0,
        7,
        m,
    ) == (0x4004, 2)
    assert _match_li_value({0x40: ("nop",)}, [0x40], 0, 7, m) is None
    assert _match_li_value({}, [], 0, 7, m) is None

    # _match_per_hart_stack error variants.
    good_stack = {
        0x80000000: ("csrr", 5, 0xF14),
        0x80000004: ("addi", 2, 3, gp_off),
        0x80000008: ("addi", 6, 5, 1),
        0x8000000C: ("lui", 7, 0x4000),
        0x80000010: ("mul", 6, 6, 7),
        0x80000014: ("add", 2, 2, 6),
    }
    good_pcs = sorted(good_stack)
    assert _match_per_hart_stack(elf, good_stack, good_pcs, 0, _SMP_STACK_START) == 6
    assert _match_per_hart_stack(elf, good_stack, good_pcs, 6, _SMP_STACK_START) is None
    wrong = dict(good_stack)
    wrong[0x80000000] = ("nop",)
    assert _match_per_hart_stack(elf, wrong, good_pcs, 0, _SMP_STACK_START) is None
    for idx, patch in (
        (0x80000004, ("nop",)),
        (0x80000008, ("nop",)),
        (0x8000000C, ("nop",)),
        (0x8000000C, ("addi", 7, 0, 0)),
        (0x8000000C, ("addi", 7, 0, 0x4002)),
        (0x80000010, ("nop",)),
        (0x80000014, ("nop",)),
    ):
        bad = dict(good_stack)
        old_key = idx
        bad[old_key] = patch
        if idx == 0x80000004:
            bad[old_key] = ("addi", 2, 3, 0)
        assert _match_per_hart_stack(elf, bad, good_pcs, 0, _SMP_STACK_START) is None

    # _verify_signal_preamble direct edge cases.
    assert smp_verify._verify_signal_preamble(elf, {}, _SMP_SIGNAL_ADDR) is None
    no_stack = replace(
        elf, anchors=tuple((n, a) for n, a in elf.anchors if n != "__stack_start__")
    )
    assert (
        smp_verify._verify_signal_preamble(no_stack, {0x40: ("nop",)}, _SMP_SIGNAL_ADDR)
        is None
    )

    # Direct _verify_trap_smp without a spurious_interrupt symbol covers the
    # optional-spurious branch.
    no_spur = replace(
        elf, anchors=tuple((n, a) for n, a in elf.anchors if n != "spurious_interrupt")
    )
    info, pcs = smp_verify._verify_trap_smp(
        no_spur,
        8,
        p.exit_start,
        irq_switch_addr=_SMP_IRQ_SWITCH_ADDR,
        enter_addr=_SMP_ENTER_ADDR,
        handle_addr=_SMP_HANDLE_ADDR,
        leave_addr=_SMP_LEAVE_ADDR,
        stack_start=_SMP_STACK_START,
    )
    assert isinstance(info, dict) and info["spurious_pcs"] == ()


_SMP_STAGE_METADATA = {
    (
        "context-switch-entry",
        "old",
        "live-current",
        "rt_hw_context_switch",
        "rt_hw_context_switch entry on outgoing thread stack (selected CPU current_thread still outgoing)",
    ),
    (
        "context-switch-fpu-saving",
        "old",
        "live-prologue",
        "rt_hw_context_switch",
        "rt_hw_context_switch saving outgoing FPU registers prior to integer GPR save",
    ),
    (
        "context-switch-saving",
        "old",
        "live-prologue",
        "rt_hw_context_switch",
        "rt_hw_context_switch saving outgoing GPRs prior to loading incoming sp",
    ),
    (
        "context-switch-sp-loaded",
        "new",
        "restore-frame",
        "rt_hw_context_switch",
        "rt_hw_context_switch loaded incoming sp prior to rt_cpus_lock_status_restore",
    ),
    (
        "restore-fpu-window",
        "new",
        "restore-frame",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit restoring FPU context after integer GPR pop",
    ),
    (
        "restore-sp-popped",
        "new",
        "live-restore",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit at mret with incoming GPRs and mepc restored",
    ),
    (
        "restore-window",
        "new",
        "restore-frame",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit restoring context from intact stack frame",
    ),
    (
        "restore-window",
        "new",
        "restore-frame:stacked-epc",
        "spurious_interrupt",
        "spurious_interrupt restoring frame (stacked-epc)",
    ),
    (
        "signal-check-preamble",
        "new",
        "restore-frame",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit checking pending signals before restoring incoming context",
    ),
    (
        "signal-check-return",
        "new",
        "restore-frame",
        "rt_hw_context_switch_exit",
        "rt_hw_context_switch_exit restoring frame returned by rt_signal_check",
    ),
    (
        "switch-interrupt-before-load",
        "old",
        "epilogue-from",
        "rt_hw_context_switch_interrupt",
        "rt_hw_context_switch_interrupt storing interrupted frame before loading incoming sp",
    ),
    (
        "switch-interrupt-sp-loaded",
        "new",
        "restore-frame",
        "rt_hw_context_switch_interrupt",
        "rt_hw_context_switch_interrupt loaded incoming sp prior to rt_cpus_lock_status_restore",
    ),
    (
        "switch-to-entry",
        "new",
        "unstarted",
        "rt_hw_context_switch_to",
        "rt_hw_context_switch_to before loading first thread sp from a0",
    ),
    (
        "switch-to-sp-loaded",
        "new",
        "unstarted",
        "rt_hw_context_switch_to",
        "rt_hw_context_switch_to with sp pointing to initial thread frame",
    ),
    (
        "trap-dispatch",
        "old",
        "exception-isr",
        "trap_entry",
        "trap_entry ISR C dispatch on IRQ stack",
    ),
    (
        "trap-entry",
        "old",
        "trap-entry-live",
        "trap_entry",
        "trap_entry before saving context or decrementing sp",
    ),
    (
        "trap-epilogue-irq-switch",
        "old",
        "epilogue-from",
        "trap_entry",
        "trap_entry post-handler epilogue proving interrupted frame via s0 before IRQ scheduler dispatch",
    ),
    (
        "trap-prologue-fpu-saving",
        "old",
        "live-prologue",
        "trap_entry",
        "trap_entry saving FPU registers prior to integer GPR save",
    ),
    (
        "trap-prologue-saving",
        "old",
        "live-prologue",
        "trap_entry",
        "trap_entry prologue saving GPRs and switching to IRQ stack",
    ),
}

_SMP_INTERIOR_STAGES = {
    "cpus-lock-restore": (
        "rt_cpus_lock_status_restore",
        "new",
        "restore-frame",
        "rt_cpus_lock_status_restore proving incoming thread ownership via CFI linkage",
    ),
    "irq-switch-dispatch": (
        "rt_scheduler_do_irq_switch",
        "old",
        "epilogue-from",
        "rt_scheduler_do_irq_switch proving interrupted thread frame via CFI linkage",
    ),
    "signal-check-running": (
        "rt_signal_check",
        "new",
        "restore-frame",
        "rt_signal_check proving exit preamble linkage on the IRQ stack",
    ),
}


def test_rtthread_riscv_smp_stage_metadata_and_profile_fields():
    zero_fields = (
        "flag_symbol",
        "from_symbol",
        "to_symbol",
        "current_thread_symbol",
        "trap_clear_flag_pc",
        "trap_store_from_pc",
        "trap_load_to_pc",
    )
    for kwargs in (
        {},
        {"xlen": 32},
        {"signals": False},
        {"fpu_reg_size": 8},
        {"fpu_reg_size": 4},
        {"signals": False, "fpu_reg_size": 8},
    ):
        elf, profile = _smp_profile_base(**kwargs)
        expected = set(_SMP_STAGE_METADATA)
        if profile.fpu_bytes == 0:
            expected = {item for item in expected if "fpu" not in item[0]}
        if not profile.has_signal_check:
            expected = {item for item in expected if not item[0].startswith("signal-")}
        actual = {
            (stage.name, stage.owner, stage.seed, stage.function, stage.detail)
            for stage in profile.stages.values()
        }
        assert actual == expected, kwargs
        assert profile.smp is True
        assert profile.profile_id == (
            RV64_PROFILE_ID if profile.xlen == 64 else RV32_PROFILE_ID
        )
        assert profile.epc_mode == "stacked-epc"
        for field in zero_fields:
            assert getattr(profile, field) == 0, (field, kwargs)
        assert profile.exit_pop_sp_pc is not None
        assert profile.exit_end is not None
        assert profile.switch_interrupt_start is not None
        assert profile.switch_interrupt_end is not None
        assert profile.switch_interrupt_store_from_pc is not None
        assert profile.switch_interrupt_load_to_pc is not None
        assert profile.switch_interrupt_restore_call_pc is not None
        assert profile.switch_to_restore_call_pc is not None
        assert profile.switch_restore_call_pc is not None
        assert profile.trap_irq_switch_call_pc is not None
        assert profile.trap_irq_switch_return_pc is not None
        assert profile.cpus_lock_restore_span is not None
        assert profile.irq_switch_span is not None
        assert profile.cpus_lock_return_pcs
        if profile.fpu_bytes:
            assert profile.switch_int_alloc_pc is not None
            assert profile.trap_int_alloc_pc is not None
            assert profile.exit_int_pop_pc is not None
            assert profile.exit_fpu_pop_pc is not None
        else:
            assert profile.switch_int_alloc_pc is None
            assert profile.trap_int_alloc_pc is None
            assert profile.exit_int_pop_pc is None
            assert profile.exit_fpu_pop_pc is None
        # Interior helper stages classify with exact metadata.
        for span, name in (
            (profile.cpus_lock_restore_span, "cpus-lock-restore"),
            (profile.irq_switch_span, "irq-switch-dispatch"),
        ):
            assert span is not None
            stage = classify_riscv_stage(profile, span[0])
            assert not isinstance(stage, str) and stage is not None
            function, owner, seed, detail = _SMP_INTERIOR_STAGES[name]
            assert (
                stage.name,
                stage.owner,
                stage.seed,
                stage.function,
                stage.detail,
            ) == (name, owner, seed, function, detail)
        if profile.signal_check_span is not None:
            stage = classify_riscv_stage(profile, profile.signal_check_span[0])
            assert not isinstance(stage, str) and stage is not None
            function, owner, seed, detail = _SMP_INTERIOR_STAGES["signal-check-running"]
            assert (
                stage.name,
                stage.owner,
                stage.seed,
                stage.function,
                stage.detail,
            ) == ("signal-check-running", owner, seed, function, detail)
        elif profile.has_signal_check:
            pytest.fail("signal-check span missing")
        # Ambiguous ranges name each verified function explicitly.
        for start, name in (
            (profile.switch_to_start, "rt_hw_context_switch_to"),
            (profile.switch_start, "rt_hw_context_switch"),
            (profile.exit_start, "rt_hw_context_switch_exit"),
            (profile.trap_start, "trap_entry"),
        ):
            assert (
                classify_riscv_stage(profile, start + 2)
                == f"scheduler-stage-ambiguous:{name}"
            )
        assert profile.switch_interrupt_start is not None
        assert (
            classify_riscv_stage(profile, profile.switch_interrupt_start + 2)
            == "scheduler-stage-ambiguous:rt_hw_context_switch_interrupt"
        )
        assert riscv_pc_in_scheduler_symbol(elf, profile.trap_start)
        assert not riscv_pc_in_scheduler_symbol(elf, profile.trap_end + 0x100)


_EXPECTED_SMP_FINGERPRINTS = {
    (): "1fbe48e0fb678b84",
    ("xlen", 32): "1fbe48e0fb678b84",
    ("signals", False): "ce1c07f769e0a8bf",
    ("fpu_reg_size", 8): "1f13fc398bf40d1b",
    ("fpu_reg_size", 4): "5eafc620371791fc",
    ("signals", False, "fpu_reg_size", 8): "6352964513fb7cd8",
}


def test_rtthread_riscv_smp_fingerprint_mode_and_required_symbols():
    for key, expected in _EXPECTED_SMP_FINGERPRINTS.items():
        kwargs = dict(zip(key[::2], key[1::2], strict=True))
        _elf, profile = _smp_profile_base(**kwargs)
        assert profile.fingerprint == expected, kwargs
    elf, profile = _smp_profile_base()
    assert _riscv_build_mode(elf) == ("smp", None)
    up_elf = _synthetic_rtthread_elf(xlen=64, epc_mode="stacked-epc")
    assert _riscv_build_mode(up_elf) == ("up", None)
    missing_up = replace(
        up_elf,
        anchors=tuple(
            (name, addr)
            for name, addr in up_elf.anchors
            if name != "rt_thread_switch_interrupt_flag"
        ),
    )
    assert _riscv_build_mode(missing_up) == (
        "invalid",
        "scheduler-profile-symbol-missing:kernel-globals",
    )
    hybrid = replace(
        up_elf,
        anchors=(*up_elf.anchors, ("_cpus", _TEXT_BASE)),
    )
    assert _riscv_build_mode(hybrid) == (
        "invalid",
        "scheduler-profile-unsupported-smp",
    )
    required = (
        "rt_hw_context_switch_exit",
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_interrupt_enter",
        "handle_trap",
        "rt_interrupt_leave",
        "__stack_start__",
        "spurious_interrupt",
    )
    for name in required:
        broken = replace(
            elf,
            anchors=tuple(
                (anchor, addr) for anchor, addr in elf.anchors if anchor != name
            ),
        )
        assert _build_riscv_profile_smp(broken, 8, 64) == (
            None,
            f"scheduler-profile-symbol-missing:{name}",
        )


def test_rtthread_riscv_smp_verify_boundaries_and_exact_results():
    from types import SimpleNamespace

    from rtthread.backtrace import riscv_smp_verify as smp_verify
    from rtthread.backtrace.riscv_smp_verify import (
        _expected_gpr_slots,
        _insn_end,
        _match_load_symbol,
        _match_per_hart_stack,
        _preserved_gpr_slots,
        _verify_signal_preamble,
        _verify_trap_smp,
        verify_helper_span,
    )
    from rtthread.stack_frame_profile import riscv_decode_routine

    elf, p = _smp_profile_base()
    assert _expected_gpr_slots(8) == {1: 8, **{reg: reg * 8 for reg in range(4, 32)}}
    assert _preserved_gpr_slots(8) == {
        1: 8,
        4: 32,
        8: 64,
        9: 72,
        **{reg: reg * 8 for reg in range(18, 28)},
    }

    # _insn_end distinguishes 32-bit/compressed instructions, read size, and
    # missing bytes.
    raw32 = b"\x13\x00"
    fake32 = SimpleNamespace(
        read_at=lambda address, size: raw32 if address == 0x1000 and size == 2 else None
    )
    assert _insn_end(cast(ElfImage, fake32), 0x1000) == 0x1004
    fake_none = SimpleNamespace(read_at=lambda _address, _size: None)
    assert _insn_end(cast(ElfImage, fake_none), 0x1000) == 0x1002
    fake16 = SimpleNamespace(
        read_at=lambda address, size: (
            b"\x01\x00" if address == 0x1000 and size == 2 else None
        )
    )
    assert _insn_end(cast(ElfImage, fake16), 0x1000) == 0x1002

    def _code_elf(base, length, symbols=(), anchors=()):
        return ElfImage(
            8,
            "little",
            EM_RISCV,
            sections=(
                ElfSection(".text", base, bytes(max(length, 4)), SHF_EXECINSTR, 1),
            ),
            symbols=symbols,
            anchors=anchors,
        )

    name = "rt_cpus_lock_status_restore"
    base = 0x80010000
    for size, expected in (
        (1, (base, base + 1)),
        (16, (base, base + 16)),
        (4096, (base, base + 4096)),
    ):
        code_len = max(size, 32)
        sized = _code_elf(
            base,
            code_len,
            symbols=(CodeSymbol(name, base, size),),
            anchors=((name, base),),
        )
        assert verify_helper_span(sized, name) == expected
    wrong_name = _code_elf(
        base,
        0x40,
        symbols=(CodeSymbol("other", base, 16),),
        anchors=((name, base), ("next", base + 24)),
    )
    assert verify_helper_span(wrong_name, name) == (base, base + 24)
    for end, expected in (
        (base + 1, (base, base + 1)),
        (base + 4096, (base, base + 4096)),
        (base + 4097, None),
    ):
        anchored = _code_elf(
            base,
            0x2000,
            anchors=((name, base), ("next", end)),
        )
        assert verify_helper_span(anchored, name) == expected
    end_boundary = _code_elf(
        base,
        0x20,
        anchors=((name, base), ("next", base + 0x20)),
    )
    assert verify_helper_span(end_boundary, name) == (base, base + 0x20)
    zero_base = _code_elf(0, 0x20, anchors=((name, 0),))
    assert verify_helper_span(zero_base, name) is None

    # Mask boundary values for symbol/li matching.
    high_gp = (1 << 64) - 3
    elf64 = replace(
        elf,
        anchors=tuple(
            (anchor, high_gp if anchor == "__global_pointer$" else addr)
            for anchor, addr in elf.anchors
        ),
    )
    assert _match_load_symbol(elf64, {0x40: ("addi", 2, 3, 8)}, [0x40], 0, 2, 5) == 1
    auipc_pc = 0x1000
    wrap_pair = {
        auipc_pc: ("auipc", 2, 1 << 64),
        auipc_pc + 4: ("addi", 2, 2, 1),
    }
    assert (
        _match_load_symbol(
            elf64, wrap_pair, [auipc_pc, auipc_pc + 4], 0, 2, auipc_pc + 1
        )
        == 2
    )
    # Pair boundary: auipc as the final instruction cannot form a pair.
    assert (
        _match_load_symbol(elf64, {auipc_pc: ("auipc", 2, 0)}, [auipc_pc], 0, 2, 0) == 0
    )

    # Per-hart stack li masking boundaries.
    stack_start = _SMP_STACK_START
    gp_off = stack_start - _SMP_GP_ADDR
    good_stack = {
        0x80000000: ("csrr", 5, 0xF14),
        0x80000004: ("addi", 2, 3, gp_off),
        0x80000008: ("addi", 6, 5, 1),
        0x8000000C: ("addi", 7, 0, 0x4000),
        0x80000010: ("mul", 6, 6, 7),
        0x80000014: ("add", 2, 2, 6),
    }
    good_pcs = sorted(good_stack)
    for imm, expected in (
        (-16, 6),
        (1 << 64, None),
        (17, None),
    ):
        candidate = {**good_stack, 0x8000000C: ("addi", 7, 0, imm)}
        assert (
            _match_per_hart_stack(elf, candidate, good_pcs, 0, stack_start) == expected
        )

    # Exact helper verifier results.
    assert _match_load_symbol(elf, {0x40: ("nop",)}, [0x40], 0, 2, stack_start) == 0
    restore_addr = _SMP_RESTORE_ADDR
    switch_to = smp_verify._verify_switch_to_smp(elf, 8, _SMP_EXIT_ADDR, restore_addr)
    assert not isinstance(switch_to, str)
    assert switch_to[1] == _TEXT_BASE + _SMP_ST_OFF
    assert switch_to[2] == _TEXT_BASE + _SMP_ST_OFF + 8
    ctx = smp_verify._verify_context_switch_smp(elf, 8, _SMP_EXIT_ADDR, restore_addr)
    assert not isinstance(ctx, str)
    assert ctx[1:] == (
        p.switch_store_from_pc,
        p.switch_a0_clobber_pc,
        p.switch_load_to_pc,
        p.switch_saved_slots,
        0,
        _TEXT_BASE + _SMP_SW_OFF,
        p.switch_restore_call_pc,
        p.cpus_lock_return_pcs[1],
    )
    intr = smp_verify._verify_switch_interrupt_smp(elf, 8, _SMP_EXIT_ADDR, restore_addr)
    assert not isinstance(intr, str)
    assert intr[1:] == (
        p.switch_interrupt_store_from_pc,
        p.switch_interrupt_load_to_pc,
        p.switch_interrupt_restore_call_pc,
    )
    exit_insns = riscv_decode_routine(
        elf, "rt_hw_context_switch_exit", terminal=("mret",)
    )
    assert _verify_signal_preamble(elf, exit_insns, _SMP_SIGNAL_ADDR) == (
        p.signal_mv_sp_pc,
        p.signal_check_call_pc,
        p.signal_check_return_pc,
        sorted(exit_insns).index(_req(p.signal_check_return_pc)) + 1,
    )

    info, pcs = _verify_trap_smp(
        elf,
        8,
        _SMP_EXIT_ADDR,
        irq_switch_addr=_SMP_IRQ_SWITCH_ADDR,
        enter_addr=_SMP_ENTER_ADDR,
        handle_addr=_SMP_HANDLE_ADDR,
        leave_addr=_SMP_LEAVE_ADDR,
        stack_start=stack_start,
    )
    assert isinstance(info, dict)
    info = cast(dict[str, Any], info)
    assert set(info) == {
        "trap_start",
        "trap_end",
        "mv_s0_pc",
        "call_start",
        "mv_sp_pc",
        "epc_mode",
        "epc_store_pc",
        "store_from_pc",
        "load_to_pc",
        "spurious_pc",
        "spurious_end",
        "spurious_mret_pc",
        "trap_pcs",
        "spurious_pcs",
        "saved_slots",
        "trap_fpu_reg_size",
        "trap_int_alloc_pc",
        "trap_irq_switch_call_pc",
        "trap_irq_switch_return_pc",
        "trap_tail_end",
    }
    assert info["trap_start"] == p.trap_start
    assert info["mv_s0_pc"] == p.trap_mv_s0_pc
    assert info["call_start"] == p.trap_call_start
    assert info["mv_sp_pc"] == p.trap_mv_sp_pc
    assert info["epc_mode"] == "stacked-epc"
    assert info["epc_store_pc"] is None
    assert info["store_from_pc"] == 0
    assert info["load_to_pc"] == 0
    assert info["spurious_pc"] == _TEXT_BASE + _SMP_SPUR_OFF
    assert info["spurious_end"] == _TEXT_BASE + _SMP_SPUR_OFF + 4
    assert info["spurious_mret_pc"] is None
    assert info["trap_pcs"] == sorted(info["trap_pcs"])
    assert info["spurious_pcs"] == (_TEXT_BASE + _SMP_SPUR_OFF,)
    assert info["saved_slots"] == p.trap_saved_slots
    assert info["trap_fpu_reg_size"] == 0
    assert info["trap_int_alloc_pc"] == _TEXT_BASE + _SMP_TRAP_OFF
    assert info["trap_irq_switch_call_pc"] == p.trap_irq_switch_call_pc
    assert info["trap_irq_switch_return_pc"] == p.trap_irq_switch_return_pc
    assert info["trap_tail_end"] == info["trap_pcs"][-1] + 4
    assert info["trap_end"] == info["spurious_end"]
    assert len(pcs) == len(info["trap_pcs"]) + 1

    # Stage map boundary classifications.
    def stage_name(profile, pc):
        stage = classify_riscv_stage(profile, pc)
        return stage.name if isinstance(stage, RiscvSchedulerStage) else stage

    for kwargs in ({}, {"fpu_reg_size": 8}, {"signals": False}):
        _e, prof = _smp_profile_base(**kwargs)
        assert stage_name(prof, prof.switch_to_start) == "switch-to-entry"
        assert stage_name(prof, prof.switch_to_start + 4) == "switch-to-sp-loaded"
        assert stage_name(prof, prof.switch_start) == "context-switch-entry"
        assert stage_name(prof, prof.switch_start + 4) in {
            "context-switch-saving",
            "context-switch-fpu-saving",
        }
        assert stage_name(prof, prof.switch_load_to_pc) == "context-switch-saving"
        assert (
            stage_name(prof, prof.switch_load_to_pc + 4) == "context-switch-sp-loaded"
        )
        assert (
            stage_name(prof, prof.switch_interrupt_load_to_pc)
            == "switch-interrupt-before-load"
        )
        assert (
            stage_name(prof, _req(prof.switch_interrupt_load_to_pc) + 4)
            == "switch-interrupt-sp-loaded"
        )
        assert stage_name(prof, prof.exit_pop_sp_pc) == "restore-window"
        assert stage_name(prof, prof.exit_pop_sp_pc + 4) in {
            "restore-sp-popped",
            "restore-fpu-window",
        }
        assert stage_name(prof, prof.trap_start) == "trap-entry"
        assert stage_name(prof, prof.trap_start + 4) in {
            "trap-prologue-saving",
            "trap-prologue-fpu-saving",
        }
        assert stage_name(prof, prof.trap_call_start - 4) == "trap-prologue-saving"
        assert stage_name(prof, prof.trap_call_start) == "trap-dispatch"
        assert stage_name(prof, prof.trap_mv_sp_pc - 4) == "trap-dispatch"
        assert stage_name(prof, prof.trap_mv_sp_pc) == "trap-epilogue-irq-switch"
        if prof.fpu_bytes:
            assert prof.switch_int_alloc_pc is not None
            assert prof.trap_int_alloc_pc is not None
            assert (
                stage_name(prof, prof.switch_int_alloc_pc)
                == "context-switch-fpu-saving"
            )
            assert (
                stage_name(prof, prof.switch_int_alloc_pc + 4)
                == "context-switch-saving"
            )
            assert (
                stage_name(prof, prof.trap_int_alloc_pc) == "trap-prologue-fpu-saving"
            )
            assert (
                stage_name(prof, prof.trap_int_alloc_pc + 4) == "trap-prologue-saving"
            )
            assert prof.exit_int_pop_pc is not None and prof.exit_fpu_pop_pc is not None
            assert stage_name(prof, prof.exit_int_pop_pc) == "restore-window"
            assert stage_name(prof, prof.exit_int_pop_pc + 4) == "restore-fpu-window"
            assert stage_name(prof, prof.exit_fpu_pop_pc) == "restore-fpu-window"
            assert stage_name(prof, prof.exit_fpu_pop_pc + 4) == "restore-sp-popped"
        if prof.has_signal_check:
            assert prof.signal_mv_sp_pc is not None
            assert prof.signal_check_call_pc is not None
            assert prof.signal_check_return_pc is not None
            assert stage_name(prof, prof.signal_mv_sp_pc) == "signal-check-preamble"
            assert (
                stage_name(prof, prof.signal_check_call_pc) == "signal-check-preamble"
            )
            assert (
                stage_name(prof, prof.signal_check_return_pc) == "signal-check-return"
            )
