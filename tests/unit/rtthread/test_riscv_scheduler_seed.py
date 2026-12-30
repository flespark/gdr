"""Unit tests for RT-Thread RISC-V scheduler/trap seeds and GDB bridge."""

from __future__ import annotations

import struct
from dataclasses import replace
from types import SimpleNamespace

import pytest

import rtthread.backtrace.unwind_context as unwind_context
import rtthread.backtrace.unwind_gdb as bridge
from core.backtrace.scheduler_seed import SchedulerSeed
from core.backtrace.unwind import UnwindMetadata
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.backtrace.unwind_riscv import MSTATUS_MPP_MACHINE, RiscvSnapshot
from core.elf import (
    EM_RISCV,
    RISCV_CONVENTION,
    SHF_EXECINSTR,
    CodeSymbol,
    ElfImage,
    ElfSection,
)
from core.stack_frame_parser import StackContextSelection
from rtthread.adapter import Thread
from rtthread.backtrace.riscv_scheduler_switch import (
    RiscvSchedulerStage,
    build_riscv_profile,
    classify_riscv_stage,
)
from rtthread.backtrace.scheduler_seed_riscv import (
    build_riscv_stage_seed,
)
from rtthread.backtrace.unwind import (
    RISCV32_FPU_S,
    RISCV32_INTEGER,
    RISCV64_FPU_D,
    RISCV64_INTEGER,
)
from rtthread.layout import RT_THREAD_STACK_FILL, RtConfig, build_layouts
from tests.unit.core.oracle_support import attributes_blob

_TEXT_BASE = 0x80000000
_FLAG_ADDR = 0x80013000
_FROM_ADDR = 0x80013004
_TO_ADDR = 0x80013008
_CUR_ADDR = 0x8001300C
_IRQ_LOW = 0x8001E000
_IRQ_HIGH = 0x8001F000
_IRQ_SP = 0x8001EFE0

_ENTER_ADDR = 0x80000800
_HANDLE_ADDR = 0x80000840
_LEAVE_ADDR = 0x80000880
_THREAD_EXIT = 0x80000900

_OLD_ENTRY = 0x80001000
_OLD_LEAF = 0x80001100
_NEW_ENTRY = 0x80001200
_NEW_LEAF = 0x80001300
_OTHER_ENTRY = 0x80001400

_SP_OFFSET = 12
_OLD_ADDR = 0x80010000
_OLD_LOW = 0x80010100
_OLD_HIGH = 0x80010900
_OLD_SP = 0x80010700

_NEW_ADDR = 0x80011000
_NEW_LOW = 0x80011100
_NEW_HIGH = 0x80011900
_NEW_SP = 0x80011700

_OTHER_ADDR = 0x80012000
_OTHER_LOW = 0x80012100
_OTHER_HIGH = 0x80012900
_OTHER_SP = 0x80012700


def _patch_gdb_read(monkeypatch, name, value):
    monkeypatch.setattr(bridge, name, value)
    monkeypatch.setattr(unwind_context, name, value)


def _enc_i(opcode: int, rd: int, fn3: int, rs1: int, imm: int) -> int:
    return (
        ((imm & 0xFFF) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((rd & 31) << 7)
        | (opcode & 0x7F)
    )


def _enc_s(opcode: int, fn3: int, rs1: int, rs2: int, imm: int) -> int:
    uimm = imm & 0xFFF
    return (
        (((uimm >> 5) & 0x7F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((uimm & 0x1F) << 7)
        | (opcode & 0x7F)
    )


def _enc_r(fn7: int, rs2: int, rs1: int, fn3: int, rd: int, opcode: int) -> int:
    return (
        ((fn7 & 0x7F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((rd & 31) << 7)
        | (opcode & 0x7F)
    )


def _enc_u(opcode: int, rd: int, imm20_shifted: int) -> int:
    return (imm20_shifted & 0xFFFFF000) | ((rd & 31) << 7) | (opcode & 0x7F)


def _enc_b(fn3: int, rs1: int, rs2: int, offset: int) -> int:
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


def _enc_j(rd: int, offset: int) -> int:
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
    words.append(_enc_u(23, reg, hi))
    words.append(_enc_i(19, reg, 0, reg, lo))


def _fpu_save_words(width: int) -> list[int]:
    if not width:
        return []
    return [
        _enc_i(19, 2, 0, 2, -32 * width),
        *(
            _enc_s(39, 3 if width == 8 else 2, 2, index, index * width)
            for index in range(32)
        ),
    ]


def _fpu_restore_words(width: int) -> list[int]:
    if not width:
        return []
    return [
        *(
            _enc_i(7, index, 3 if width == 8 else 2, 2, index * width)
            for index in range(32)
        ),
        _enc_i(19, 2, 0, 2, 32 * width),
    ]


def _build_rtt_elf(*, xlen: int, epc_mode: str, fpu_reg_size: int = 0) -> ElfImage:
    word = xlen // 8
    load_fn = 3 if word == 8 else 2
    store_fn = 3 if word == 8 else 2
    frame_bytes = 32 * word
    text = bytearray(0x2000)

    def _emit(offset: int, words: list[int]) -> None:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")

    sw_off = 0x080
    sw_base = _TEXT_BASE + sw_off
    sw = [
        *_fpu_save_words(fpu_reg_size),
        _enc_i(19, 2, 0, 2, -frame_bytes),
        _enc_s(35, store_fn, 10, 2, 0),
        _enc_s(35, store_fn, 2, 1, 0),
        _enc_s(35, store_fn, 2, 1, word),
        _enc_i(115, 10, 2, 0, 0x300),
        _enc_i(19, 10, 7, 10, 8),
    ]
    beq_idx = len(sw)
    sw.append(0)
    sw.append(_enc_i(19, 10, 0, 0, 0x80))
    save_mpie_pc = sw_base + len(sw) * 4
    sw[beq_idx] = _enc_b(0, 10, 0, save_mpie_pc - (sw_base + beq_idx * 4))
    sw.append(_enc_s(35, store_fn, 2, 10, 2 * word))
    sw.extend(_enc_s(35, store_fn, 2, reg, reg * word) for reg in range(4, 32))
    sw.append(_enc_i(3, 2, load_fn, 11, 0))
    exit_off = sw_off + (len(sw) + 1) * 4
    exit_base = _TEXT_BASE + exit_off
    sw.append(_enc_j(0, exit_base - (sw_base + len(sw) * 4)))
    _emit(sw_off, sw)

    st_off = 0x040
    st_base = _TEXT_BASE + st_off
    st = [
        _enc_i(3, 2, load_fn, 10, 0),
        _enc_i(3, 10, load_fn, 2, 2 * word),
        _enc_i(115, 0, 1, 10, 0x300),
        _enc_j(0, exit_base - (st_base + 3 * 4)),
    ]
    _emit(st_off, st)

    ex = [
        _enc_i(3, 10, load_fn, 2, 0),
        _enc_i(115, 0, 1, 10, 0x341),
        _enc_i(3, 1, load_fn, 2, word),
        _enc_i(3, 10, load_fn, 2, 2 * word),
        _enc_i(115, 0, 2, 10, 0x300),
    ]
    ex.extend(_enc_i(3, reg, load_fn, 2, reg * word) for reg in range(4, 32))
    ex.append(_enc_i(19, 2, 0, 2, frame_bytes))
    ex.extend(_fpu_restore_words(fpu_reg_size))
    ex.append(0x30200073)
    _emit(exit_off, ex)

    tr_off = 0x400
    tr_base = _TEXT_BASE + tr_off
    tr = [
        *_fpu_save_words(fpu_reg_size),
        _enc_i(19, 2, 0, 2, -frame_bytes),
        _enc_s(35, store_fn, 2, 1, word),
    ]
    if epc_mode == "stacked-epc":
        tr.extend(
            (
                _enc_i(115, 1, 2, 0, 0x300),
                _enc_s(35, store_fn, 2, 1, 2 * word),
                _enc_i(115, 1, 2, 0, 0x341),
                _enc_s(35, store_fn, 2, 1, 0),
            )
        )
    else:
        tr.extend(
            (
                _enc_i(19, 5, 0, 0, 0x80),
                _enc_s(35, store_fn, 2, 5, 2 * word),
            )
        )
    tr.extend(_enc_s(35, store_fn, 2, reg, reg * word) for reg in range(4, 32))
    tr.append(_enc_r(0, 2, 0, 0, 8, 51))
    _asm_la(tr, tr_base, 2, _IRQ_HIGH)
    tr.append(_enc_j(1, _ENTER_ADDR - (tr_base + len(tr) * 4)))
    tr.append(_enc_j(1, _HANDLE_ADDR - (tr_base + len(tr) * 4)))
    tr.append(_enc_j(1, _LEAVE_ADDR - (tr_base + len(tr) * 4)))
    tr.append(_enc_r(0, 8, 0, 0, 2, 51))
    _asm_la(tr, tr_base, 8, _FLAG_ADDR)
    tr.append(_enc_i(3, 18, 2, 8, 0))
    beq_spur_idx = len(tr)
    tr.append(0)
    tr.append(_enc_s(35, 2, 8, 0, 0))
    if epc_mode == "deferred-mepc":
        tr.append(_enc_i(115, 10, 2, 0, 0x341))
        tr.append(_enc_s(35, store_fn, 2, 10, 0))
    _asm_la(tr, tr_base, 8, _FROM_ADDR)
    tr.append(_enc_i(3, 9, load_fn, 8, 0))
    tr.append(_enc_s(35, store_fn, 9, 2, 0))
    _asm_la(tr, tr_base, 8, _TO_ADDR)
    tr.append(_enc_i(3, 9, load_fn, 8, 0))
    tr.append(_enc_i(3, 2, load_fn, 9, 0))
    if epc_mode == "deferred-mepc":
        tr.append(_enc_i(3, 10, load_fn, 2, 0))
        tr.append(_enc_i(115, 0, 1, 10, 0x341))

    spurious_pc = tr_base + len(tr) * 4
    tr[beq_spur_idx] = _enc_b(0, 18, 0, spurious_pc - (tr_base + beq_spur_idx * 4))
    if epc_mode == "stacked-epc":
        tr.append(_enc_j(0, exit_base - (tr_base + len(tr) * 4)))
    else:
        tr.append(_enc_i(3, 1, load_fn, 2, word))
        tr.append(_enc_i(3, 5, load_fn, 2, 2 * word))
        tr.append(_enc_i(115, 0, 2, 5, 0x300))
        tr.extend(_enc_i(3, reg, load_fn, 2, reg * word) for reg in range(4, 32))
        tr.append(_enc_i(19, 2, 0, 2, frame_bytes))
        tr.extend(_fpu_restore_words(fpu_reg_size))
        tr.append(0x30200073)
    _emit(tr_off, tr)

    return ElfImage(
        pointer_size=word,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(text), SHF_EXECINSTR, 1),
            ElfSection(
                ".riscv.attributes",
                0,
                attributes_blob(
                    b"riscv",
                    (
                        (4, 16),
                        (
                            5,
                            f"rv{xlen}i2p1_m2p0_a2p1"
                            + (
                                "_f2p2" + ("_d2p2" if fpu_reg_size == 8 else "")
                                if fpu_reg_size
                                else ""
                            )
                            + "_zicsr2p0",
                        ),
                    ),
                ),
                0,
                0x70000003,
            ),
        ),
        symbols=(
            CodeSymbol("trap_entry", tr_base, len(tr) * 4),
            CodeSymbol("handle_trap", _HANDLE_ADDR, 0x40),
            CodeSymbol("old_entry", _OLD_ENTRY, 0x40),
            CodeSymbol("old_leaf", _OLD_LEAF, 0x40),
            CodeSymbol("new_entry", _NEW_ENTRY, 0x40),
            CodeSymbol("new_leaf", _NEW_LEAF, 0x40),
            CodeSymbol("other_entry", _OTHER_ENTRY, 0x40),
            CodeSymbol("rt_thread_exit", _THREAD_EXIT, 0x20),
        ),
        anchors=(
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
        ),
    )


class _Mem:
    def __init__(self, word: int) -> None:
        self.word = word
        self.fmt = "<Q" if word == 8 else "<I"
        self.words: dict[int, int] = {}

    def write_frame(
        self,
        top: int,
        *,
        epc: int | None,
        ra: int,
        fill: int,
        unstarted: bool = False,
    ) -> None:
        vals = [fill] * 32
        if epc is not None:
            vals[0] = epc
        vals[1] = ra
        vals[2] = MSTATUS_MPP_MACHINE | 0x80
        if not unstarted:
            for reg in range(4, 32):
                vals[reg] = 0x1000 + reg
        for idx, val in enumerate(vals):
            self.words[top + idx * self.word] = val

    def write_stack_growth(self, low: int, high: int) -> None:
        fill = RT_THREAD_STACK_FILL
        fill_word = int.from_bytes(bytes([fill]) * self.word, "little")
        for off in range(0, 16, self.word):
            self.words[low + off] = fill_word
            self.words[high - 16 + off] = 0x1234

    def read(self, addr: int, size: int) -> bytes | None:
        out = bytearray()
        cursor = addr
        while len(out) < size:
            aligned = cursor & ~(self.word - 1)
            val = self.words.get(aligned)
            if val is None:
                return None
            raw = struct.pack(self.fmt, val & ((1 << (self.word * 8)) - 1))
            off = cursor - aligned
            take = min(size - len(out), self.word - off)
            out.extend(raw[off : off + take])
            cursor += take
        return bytes(out)


def _snap(
    profile,
    pc: int,
    *,
    sp: int,
    mepc: int = _OLD_LEAF + 8,
    mcause: int | None = None,
    mstatus: int = MSTATUS_MPP_MACHINE | 0x80,
    regs: dict[int, int] | None = None,
    subset_only: bool = False,
) -> RiscvSnapshot:
    allowed = {reg for reg, _ in RISCV_CONVENTION.live_registers}
    base = {reg: 0x2000 + reg for reg in (allowed if subset_only else range(1, 32))}
    base[2] = sp
    if regs:
        base.update(regs)
    return RiscvSnapshot(
        xlen=profile.xlen,
        pc=pc,
        sp=sp,
        mstatus=mstatus,
        mcause=((1 << (profile.xlen - 1)) | 7) if mcause is None else mcause,
        mepc=mepc,
        mtvec=profile.trap_start,
        registers=base,
    )


def _selection(xlen: int) -> StackContextSelection:
    if xlen == 64:
        return StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok")
    return StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")


@pytest.mark.parametrize(
    ("xlen", "epc_mode"),
    [
        (32, "deferred-mepc"),
        (64, "stacked-epc"),
    ],
)
def test_build_riscv_stage_seed_covers_all_rtthread_stages(xlen, epc_mode):
    elf = _build_rtt_elf(xlen=xlen, epc_mode=epc_mode)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    sel = _selection(xlen)
    ctx = sel.context
    assert ctx is not None
    mem = _Mem(xlen // 8)
    mem.write_frame(_OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=ctx.fill_word)
    mem.write_frame(
        _NEW_SP, epc=_NEW_ENTRY, ra=_THREAD_EXIT, fill=ctx.fill_word, unstarted=True
    )
    mem.write_frame(
        _OTHER_SP, epc=_OTHER_ENTRY + 8, ra=_THREAD_EXIT, fill=ctx.fill_word
    )

    # 1. rt_hw_context_switch_to
    for pc, sp_val in (
        (profile.switch_to_start, _IRQ_SP),
        (profile.switch_to_start + 4, _NEW_SP),
    ):
        st = classify_riscv_stage(profile, pc)
        assert not isinstance(st, str) and st is not None
        out = build_riscv_stage_seed(
            profile,
            sel,
            st,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=_NEW_ENTRY,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, pc, sp=sp_val, regs={10: _NEW_ADDR + _SP_OFFSET}),
        )
        assert isinstance(out, SchedulerSeed), out
        assert out.owner == "new" and out.seed.source == "unstarted"
        assert out.seed.pc == _NEW_ENTRY

    # 2. rt_hw_context_switch (rt_current_thread == _NEW_ADDR throughout)
    # 2a. context-switch-entry: old uses live ra/sp, new reads saved _NEW_SP.
    st_entry = classify_riscv_stage(profile, profile.switch_start)
    assert not isinstance(st_entry, str) and st_entry is not None
    entry_snap = _snap(
        profile,
        profile.switch_start,
        sp=_OLD_SP + profile.frame_bytes,
        regs={1: _OLD_LEAF + 8, 10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
    )
    res_old = build_riscv_stage_seed(
        profile,
        sel,
        st_entry,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP + profile.frame_bytes,
        thread_entry=_OLD_ENTRY,
        current_addr=_NEW_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=entry_snap,
    )
    assert isinstance(res_old, SchedulerSeed)
    assert res_old.owner == "old" and res_old.seed.pc == _OLD_LEAF + 8
    assert res_old.seed.sp == _OLD_SP + profile.frame_bytes

    res_new = build_riscv_stage_seed(
        profile,
        sel,
        st_entry,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        endian="little",
        read=mem.read,
        snapshot=entry_snap,
    )
    assert isinstance(res_new, SchedulerSeed)
    assert res_new.owner == "new" and res_new.seed.source == "unstarted"
    assert res_new.seed.pc == _NEW_ENTRY

    # 2b. context-switch-saving after a0 clobber (csrr a0, mstatus), tp absent live
    st_sav = classify_riscv_stage(profile, profile.switch_load_to_pc)
    assert not isinstance(st_sav, str) and st_sav is not None
    res_sav = build_riscv_stage_seed(
        profile,
        sel,
        st_sav,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY,
        current_addr=_NEW_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile, profile.switch_load_to_pc, sp=_OLD_SP, subset_only=True
        ),
        live_a0=0x80,
        live_a1=_NEW_ADDR + _SP_OFFSET,
    )
    assert isinstance(res_sav, SchedulerSeed), res_sav
    assert res_sav.owner == "old" and res_sav.seed.pc == _OLD_ENTRY + 12

    # 2c. context-switch-sp-loaded -> new owns cpu, old reads saved frame
    st_loaded = classify_riscv_stage(profile, profile.switch_load_to_pc + 4)
    assert not isinstance(st_loaded, str) and st_loaded is not None
    res_loaded_new = build_riscv_stage_seed(
        profile,
        sel,
        st_loaded,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(profile, profile.switch_load_to_pc + 4, sp=_NEW_SP),
    )
    assert isinstance(res_loaded_new, SchedulerSeed)
    assert res_loaded_new.owner == "new" and res_loaded_new.seed.pc == _NEW_ENTRY

    # 3. trap-prologue-saving before and after mv s0, sp (tp missing live OK)
    for pc, sp_val, extra in (
        (profile.trap_start + 8, _OLD_SP, None),
        (profile.trap_call_start - 4, _IRQ_HIGH, {8: _OLD_SP}),
    ):
        st_pr = classify_riscv_stage(profile, pc)
        assert not isinstance(st_pr, str) and st_pr is not None
        res_pr = build_riscv_stage_seed(
            profile,
            sel,
            st_pr,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP + profile.frame_bytes,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, pc, sp=sp_val, regs=extra, subset_only=True),
            nest_count=0,
        )
        assert isinstance(res_pr, SchedulerSeed), res_pr
        assert res_pr.owner == "old" and res_pr.seed.pc == _OLD_LEAF + 8
        assert res_pr.seed.sp == _OLD_SP + profile.frame_bytes

    # 4. trap-epilogue switch before store, after flag clear, and before load
    for pc, flag_v, sp_v, s0_v in (
        (profile.trap_mv_sp_pc, 1, _IRQ_HIGH, _OLD_SP),
        (profile.trap_store_from_pc, 0, _OLD_SP, _FLAG_ADDR),
        (profile.trap_load_to_pc, 0, _OLD_SP, _TO_ADDR),
    ):
        st_ep = classify_riscv_stage(profile, pc)
        assert not isinstance(st_ep, str) and st_ep is not None
        res_ep_old = build_riscv_stage_seed(
            profile,
            sel,
            st_ep,
            flag_value=flag_v,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_NEW_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, pc, sp=sp_v, regs={8: s0_v}),
            nest_count=0,
        )
        assert isinstance(res_ep_old, SchedulerSeed), res_ep_old
        assert res_ep_old.owner == "old" and res_ep_old.seed.pc == _OLD_LEAF + 8
        res_ep_new = build_riscv_stage_seed(
            profile,
            sel,
            st_ep,
            flag_value=flag_v,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=_NEW_ENTRY,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, pc, sp=sp_v, regs={8: s0_v}),
            nest_count=0,
        )
        assert isinstance(res_ep_new, SchedulerSeed)
        assert res_ep_new.owner == "new" and res_ep_new.seed.pc == _NEW_ENTRY

    # 5. trap-epilogue-after-switch-load / restore-window / restore-sp-popped
    popped_pc = (
        profile.spurious_mret_pc
        if epc_mode == "deferred-mepc"
        else profile.exit_mret_pc
    )
    assert popped_pc is not None
    restore_cases = [
        (profile.trap_load_to_pc + 4, _NEW_SP, True),
        (profile.exit_start + 4, _NEW_SP, True),
        (profile.spurious_start, _NEW_SP, True),
        (popped_pc, _NEW_SP + profile.frame_bytes, True),
    ]
    for pc, sp_val, is_unstarted in restore_cases:
        st_rst = classify_riscv_stage(profile, pc)
        assert not isinstance(st_rst, str) and st_rst is not None
        res_rst = build_riscv_stage_seed(
            profile,
            sel,
            st_rst,
            flag_value=0,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=_NEW_ENTRY,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(
                profile,
                pc,
                sp=sp_val,
                mepc=_NEW_ENTRY,
                regs=dict.fromkeys((5, 6, 7, 8, 9, *range(18, 28)), ctx.fill_word)
                if is_unstarted
                else None,
            ),
            nest_count=0,
        )
        assert isinstance(res_rst, SchedulerSeed), res_rst
        assert res_rst.owner == "new" and res_rst.seed.source == "unstarted"
        assert res_rst.seed.pc == _NEW_ENTRY
        assert res_rst.seed.root_pc == _NEW_ENTRY


def test_build_riscv_stage_seed_fails_closed_on_conflicts():
    elf = _build_rtt_elf(xlen=32, epc_mode="deferred-mepc")
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    sel = _selection(32)
    mem = _Mem(4)
    mem.write_frame(_OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=0x23)

    st_ep = classify_riscv_stage(profile, profile.trap_store_from_pc)
    assert not isinstance(st_ep, str) and st_ep is not None
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            st_ep,
            flag_value=0,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_NEW_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, profile.trap_store_from_pc, sp=_OLD_SP),
            nest_count=1,
        )
        == "nested-trap-epc-unproven"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            st_ep,
            flag_value=0,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_NEW_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, profile.trap_store_from_pc, sp=_OLD_SP),
            nest_count=None,
        )
        == "exception-context-unproven"
    )

    st_pop = classify_riscv_stage(profile, profile.exit_mret_pc)
    assert not isinstance(st_pop, str) and st_pop is not None
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            st_pop,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, profile.exit_mret_pc, sp=_OLD_SP + 128, mstatus=0),
            nest_count=0,
        )
        == "unsupported-exception-model"
    )

    st_pr = classify_riscv_stage(profile, profile.trap_start + 8)
    assert not isinstance(st_pr, str) and st_pr is not None
    snap_missing_s2 = _snap(profile, st_pr.pc, sp=_OLD_SP, subset_only=True)
    snap_missing_s2.registers.pop(18)
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            st_pr,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP + profile.frame_bytes,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=snap_missing_s2,
            nest_count=0,
        )
        == "live-registers-unavailable"
    )

    assert profile.spurious_start is not None
    st_spur = classify_riscv_stage(profile, profile.spurious_start)
    assert not isinstance(st_spur, str) and st_spur is not None
    mem_zero_epc = _Mem(4)
    mem_zero_epc.write_frame(_OLD_SP, epc=0, ra=_OLD_ENTRY + 12, fill=0x23)
    res_zero_epc = build_riscv_stage_seed(
        profile,
        sel,
        st_spur,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem_zero_epc.read,
        snapshot=_snap(profile, profile.spurious_start, sp=_OLD_SP, mepc=_OLD_LEAF + 8),
        nest_count=0,
    )
    assert isinstance(res_zero_epc, SchedulerSeed), res_zero_epc
    assert res_zero_epc.seed.pc == _OLD_LEAF + 8
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            st_spur,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem_zero_epc.read,
            snapshot=_snap(profile, profile.spurious_start, sp=_OLD_SP, mepc=0),
            nest_count=0,
        )
        == "exception-context-unproven"
    )


def test_rtthread_riscv_bridge_routes_current_and_pending_trap_owner(monkeypatch):
    elf = _build_rtt_elf(xlen=64, epc_mode="stacked-epc")
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    mem = _Mem(8)
    mem.write_stack_growth(_OLD_LOW, _OLD_HIGH)
    mem.write_stack_growth(_NEW_LOW, _NEW_HIGH)
    old_call_sp = _OLD_SP + profile.frame_bytes
    # Old thread trap frame at _OLD_SP: leaf -> old_entry + 12 -> _THREAD_EXIT
    mem.write_frame(_OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=0x23)
    mem.words[old_call_sp + 32 - 8] = _OLD_ENTRY + 12
    mem.words[old_call_sp + 32 + 32 - 8] = _THREAD_EXIT
    # New thread saved frame at _NEW_SP: _NEW_LEAF + 8 -> _NEW_ENTRY + 12 -> _THREAD_EXIT
    mem.write_frame(_NEW_SP, epc=_NEW_LEAF + 8, ra=_NEW_ENTRY + 12, fill=0x23)
    mem.words[_NEW_SP + profile.frame_bytes + 32 - 8] = _NEW_ENTRY + 12
    mem.words[_NEW_SP + profile.frame_bytes + 32 + 32 - 8] = _THREAD_EXIT
    # Active ISR C frame on IRQ stack for handle_trap -> epilogue inside trap_entry
    mem.words[_IRQ_SP + 16 - 8] = profile.trap_mv_sp_pc - 4

    cfi = CfiTable.from_rows(
        [
            (
                _HANDLE_ADDR,
                _HANDLE_ADDR + 0x40,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -8)}),
            ),
            (
                _OLD_LEAF,
                _OLD_LEAF + 0x40,
                CfiRow(CfaRule(2, 32), {1: RegisterRule("offset", -8)}),
            ),
            (
                _OLD_ENTRY,
                _OLD_ENTRY + 0x40,
                CfiRow(CfaRule(2, 32), {1: RegisterRule("offset", -8)}),
            ),
            (
                _NEW_LEAF,
                _NEW_LEAF + 0x40,
                CfiRow(CfaRule(2, 32), {1: RegisterRule("offset", -8)}),
            ),
            (
                _NEW_ENTRY,
                _NEW_ENTRY + 0x40,
                CfiRow(CfaRule(2, 32), {1: RegisterRule("offset", -8)}),
            ),
        ],
        return_register=1,
        address_size=8,
    )
    meta = UnwindMetadata(
        elf=elf,
        arch="riscv",
        cfi_tables=(cfi,),
        ehabi=None,
        return_register=1,
        frame_pointer_register=8,
    )
    threads = {
        _OLD_ADDR: Thread(
            name="old_t",
            address=_OLD_ADDR,
            sp=_OLD_SP,
            stack_addr=_OLD_LOW,
            stack_size=_OLD_HIGH - _OLD_LOW,
            stack_grows_up=False,
            entry=_OLD_ENTRY,
            oncpu=0,
        ),
        _NEW_ADDR: Thread(
            name="new_t",
            address=_NEW_ADDR,
            sp=_NEW_SP,
            stack_addr=_NEW_LOW,
            stack_size=_NEW_HIGH - _NEW_LOW,
            stack_grows_up=False,
            entry=_NEW_ENTRY,
            oncpu=None,
        ),
    }
    tokens = {_OLD_ADDR: object(), _NEW_ADDR: object()}
    state = {
        "flag": 0,
        "from_ptr": _OLD_ADDR + _SP_OFFSET,
        "to_ptr": _NEW_ADDR + _SP_OFFSET,
        "current": _NEW_ADDR,
        "nest": 0,
        "snap": _snap(
            profile,
            profile.switch_start,
            sp=old_call_sp,
            regs={
                1: _OLD_LEAF + 8,
                10: _OLD_ADDR + _SP_OFFSET,
                11: _NEW_ADDR + _SP_OFFSET,
            },
        ),
        "a0": _OLD_ADDR + _SP_OFFSET,
        "a1": _NEW_ADDR + _SP_OFFSET,
    }
    adapter = SimpleNamespace(layout=build_layouts(RtConfig()), version=(4, 0, 5))

    def _find(spec, _layout):
        key = str(spec)
        if key in ("old_t", f"{_OLD_ADDR:#x}"):
            return tokens[_OLD_ADDR]
        if key in ("new_t", f"{_NEW_ADDR:#x}"):
            return tokens[_NEW_ADDR]
        return None

    monkeypatch.setattr(bridge, "find_thread", _find)
    monkeypatch.setattr(bridge, "iter_threads", lambda _layout: list(tokens.values()))
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda val, _layout, **_kwargs: threads[
            _OLD_ADDR if val is tokens[_OLD_ADDR] else _NEW_ADDR
        ],
    )
    monkeypatch.setattr(
        bridge,
        "get_current_thread",
        lambda: None if state["current"] is None else tokens[state["current"]],
    )
    _patch_gdb_read(
        monkeypatch,
        "value_address",
        lambda val: (
            _THREAD_EXIT
            if val == "rt_thread_exit"
            else (_OLD_ADDR if val is tokens[_OLD_ADDR] else _NEW_ADDR)
        ),
    )
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: _selection(64))
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: meta)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (8, "little"))
    _patch_gdb_read(monkeypatch, "member_offset", lambda *_args: _SP_OFFSET)
    _patch_gdb_read(monkeypatch, "eval_identifier", lambda name: name)
    _patch_gdb_read(
        monkeypatch,
        "read_int",
        lambda expr: {
            "rt_thread_switch_interrupt_flag": state["flag"],
            "rt_interrupt_from_thread": state["from_ptr"],
            "rt_interrupt_to_thread": state["to_ptr"],
            "rt_interrupt_nest": state["nest"],
        }.get(expr),
    )
    _patch_gdb_read(monkeypatch, "read_bytes", mem.read)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda addr: f"sym_{addr:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _addr: None)
    monkeypatch.setattr(
        unwind_context,
        "_riscv_irq_stack_bounds",
        lambda _elf, *, hart_id=0: (_IRQ_LOW, _IRQ_HIGH, "symbol:irq"),  # noqa: ARG005
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen=64: (state["snap"], "ok"),  # noqa: ARG005
    )
    monkeypatch.setattr(
        unwind_context, "riscv_call_args", lambda _xlen: (state["a0"], state["a1"])
    )

    # 1. rtt bt inside rt_hw_context_switch entry picks old_t despite rt_current_thread == new_t.
    rep_sw = bridge.backtrace(adapter)
    assert rep_sw.complete and rep_sw.task == "old_t"
    assert [f.pc for f in rep_sw.frames] == [
        _OLD_LEAF + 8,
        _OLD_ENTRY + 12,
        _THREAD_EXIT,
    ]
    rep_sw_new = bridge.backtrace(adapter, "new_t")
    assert rep_sw_new.complete and rep_sw_new.task == "new_t"
    assert [f.pc for f in rep_sw_new.frames] == [
        _NEW_LEAF + 8,
        _NEW_ENTRY + 12,
        _THREAD_EXIT,
    ]

    # 2. rtt bt inside handle_trap while flag=1 routes from_thread across ISR stack!
    state["flag"] = 1
    state["nest"] = 1
    state["snap"] = _snap(
        profile,
        _HANDLE_ADDR + 8,
        sp=_IRQ_SP,
        regs={1: profile.trap_mv_sp_pc - 4, 8: _OLD_SP},
    )
    rep_isr = bridge.backtrace(adapter)
    assert rep_isr.complete and rep_isr.task == "old_t"
    assert any(
        f.method == "exception" and f.pc == _OLD_LEAF + 8 for f in rep_isr.frames
    )
    rep_isr_new = bridge.backtrace(adapter, "new_t")
    assert rep_isr_new.complete and rep_isr_new.source == "saved"

    # 3. rtt bt past clear_flag_pc (flag=0, still pre-load) keeps picking old_t!
    state["flag"] = 0
    state["nest"] = 0
    state["snap"] = _snap(profile, profile.trap_store_from_pc, sp=_OLD_SP)
    rep_ep = bridge.backtrace(adapter)
    assert rep_ep.complete and rep_ep.task == "old_t"
    assert [f.pc for f in rep_ep.frames] == [
        _OLD_LEAF + 8,
        _OLD_ENTRY + 12,
        _THREAD_EXIT,
    ]

    # 4. rtt bt after LOAD sp, (to_thread) picks new_t!
    state["snap"] = _snap(profile, profile.trap_load_to_pc + 4, sp=_NEW_SP)
    rep_to = bridge.backtrace(adapter)
    assert rep_to.complete and rep_to.task == "new_t"
    assert [f.pc for f in rep_to.frames] == [
        _NEW_LEAF + 8,
        _NEW_ENTRY + 12,
        _THREAD_EXIT,
    ]

    # 5. rt_current_thread is None inside trap_entry refuses scheduler-current-tcb-unavailable.
    state["current"] = None
    rep_boot = bridge.backtrace(adapter)
    assert not rep_boot.complete
    assert rep_boot.stop_reason == "scheduler-current-tcb-unavailable"


def test_rtthread_riscv_sync_fault_in_trap_prologue_saving_attaches_fault():
    elf = _build_rtt_elf(xlen=32, epc_mode="deferred-mepc")
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    sel = _selection(32)
    assert sel.context is not None
    mem = _Mem(4)
    saving_sp = _OLD_SP - profile.frame_bytes
    mem.write_frame(
        saving_sp,
        epc=_OLD_LEAF + 8,
        ra=_OLD_ENTRY + 12,
        fill=sel.context.fill_word,
    )
    st = classify_riscv_stage(profile, profile.trap_start + 8)
    assert not isinstance(st, str) and st is not None
    assert st.name == "trap-prologue-saving"

    out = build_riscv_stage_seed(
        profile,
        sel,
        st,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile,
            profile.trap_start + 8,
            sp=saving_sp,
            mcause=2,
            regs={8: saving_sp},
        ),
        nest_count=0,
    )
    assert isinstance(out, SchedulerSeed)
    assert out.seed.pc == _OLD_LEAF + 8
    assert out.fault is not None and out.fault.fault == "Exception:IllegalInstruction"

    bad = build_riscv_stage_seed(
        profile,
        sel,
        st,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile,
            profile.trap_start + 8,
            sp=saving_sp,
            mcause=24,
            regs={8: saving_sp},
        ),
        nest_count=0,
    )
    assert bad == "exception-frame-type-unproven"


def test_build_riscv_stage_seed_covers_all_fail_closed_and_edge_paths():
    elf32 = _build_rtt_elf(xlen=32, epc_mode="deferred-mepc")
    p32, _ = build_riscv_profile(elf32)
    assert p32 is not None
    sel32 = _selection(32)
    ctx32 = sel32.context
    assert ctx32 is not None
    mem32 = _Mem(4)
    mem32.write_frame(
        _OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=ctx32.fill_word
    )
    mem32.write_frame(
        _NEW_SP, epc=_NEW_ENTRY, ra=_THREAD_EXIT, fill=ctx32.fill_word, unstarted=True
    )
    mem32.write_frame(
        _OTHER_SP, epc=_OTHER_ENTRY + 8, ra=_THREAD_EXIT, fill=ctx32.fill_word
    )

    elf64 = _build_rtt_elf(xlen=64, epc_mode="stacked-epc")
    p64, _ = build_riscv_profile(elf64)
    assert p64 is not None
    sel64 = _selection(64)
    ctx64 = sel64.context
    assert ctx64 is not None
    mem64 = _Mem(8)
    mem64.write_frame(
        _OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=ctx64.fill_word
    )
    mem64.write_frame(
        _NEW_SP, epc=_NEW_ENTRY, ra=_THREAD_EXIT, fill=ctx64.fill_word, unstarted=True
    )
    mem64.write_frame(
        _OTHER_SP, epc=_OTHER_ENTRY + 8, ra=_THREAD_EXIT, fill=ctx64.fill_word
    )

    def call32(
        st,
        *,
        sel=sel32,
        flag: int | None = 0,
        from_ptr: int | None = _OLD_ADDR + _SP_OFFSET,
        to_ptr: int | None = _NEW_ADDR + _SP_OFFSET,
        tcb=_OLD_ADDR,
        t_sp=_OLD_SP,
        entry: int | None = _OLD_ENTRY,
        current: int | None = _NEW_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        sp_off: int | None = _SP_OFFSET,
        read=mem32.read,
        snap=None,
        nest=0,
        irq_bounds=(_IRQ_LOW, _IRQ_HIGH),
        live_a0=None,
        live_a1=None,
    ):
        return build_riscv_stage_seed(
            p32,
            sel,
            st,
            flag_value=flag,
            from_ptr=from_ptr,
            to_ptr=to_ptr,
            sp_offset=sp_off,
            thread_addr=tcb,
            thread_sp=t_sp,
            thread_entry=entry,
            current_addr=current,
            low=low,
            high=high,
            endian="little",
            read=read,
            snapshot=_snap(
                p32,
                st.pc if isinstance(st, RiscvSchedulerStage) else _OLD_LEAF,
                sp=t_sp,
            )
            if snap is None
            else snap,
            nest_count=nest,
            irq_bounds=irq_bounds,
            live_a0=live_a0,
            live_a1=live_a1,
        )

    # 1. Top-level validation, flag=0 & stage=None, ambiguous string stage, unknown stage fallback
    st_entry = classify_riscv_stage(p32, p32.trap_start)
    assert isinstance(st_entry, RiscvSchedulerStage)
    assert (
        call32(st_entry, sel=StackContextSelection("riscv32", "riscv", None, "bad"))
        == "scheduler-profile-unsupported-image"
    )
    assert (
        call32(
            st_entry,
            sel=StackContextSelection(
                "riscv32", "riscv", replace(ctx32, validation="synthetic"), "bad"
            ),
        )
        == "scheduler-profile-unsupported-image"
    )
    assert call32(st_entry, sel=sel64) == "scheduler-profile-unsupported-image"
    assert (
        call32(st_entry, snap=_snap(p64, st_entry.pc, sp=_OLD_SP))
        == "scheduler-profile-unsupported-image"
    )
    assert call32(st_entry, flag=None) == "scheduler-state-unavailable"
    assert call32(st_entry, from_ptr=None) == "scheduler-state-unavailable"
    assert call32(st_entry, to_ptr=None) == "scheduler-state-unavailable"
    assert call32(st_entry, sp_off=None) == "scheduler-state-unavailable"
    assert call32(None, flag=0) is None
    ambiguous = classify_riscv_stage(p32, p32.switch_to_start + 2)
    assert isinstance(ambiguous, str)
    assert call32(ambiguous, flag=1) == ambiguous  # type: ignore[arg-type]
    assert (
        call32(
            RiscvSchedulerStage(
                "unknown-stage", "old", "current", p32.trap_start, "trap_entry", "u"
            )
        )
        == "scheduler-transition-unproven"
    )

    # 2. _riscv_saved_seed error via "other" thread with OOB sp
    assert (
        call32(
            st_entry,
            flag=0,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_LOW - 4,
            low=_OTHER_LOW,
            high=_OTHER_HIGH,
            current=_OLD_ADDR,
        )
        == "no-saved-context"
    )

    # 3. trap-entry / trap-dispatch / stage=None
    st_disp = RiscvSchedulerStage(
        "trap-dispatch", "old", "current", _HANDLE_ADDR, "handle_trap", "dispatch"
    )
    assert call32(st_disp, irq_bounds=None) == "exception-stack-bounds-unavailable"
    assert (
        call32(
            st_disp,
            irq_bounds=(_IRQ_LOW, _IRQ_HIGH),
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_LOW - 4),
        )
        == "exception-stack-outside-bounds"
    )
    assert (
        call32(st_disp, nest=2, snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP))
        == "nested-trap-epc-unproven"
    )
    assert (
        call32(st_disp, snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP, mcause=11))
        == "scheduler-transition-unproven"
    )
    # flag != 0 bad owners and valid "new" / "other"
    for bad_kw in (
        {"from_ptr": 0},
        {"to_ptr": 0},
        {"to_ptr": _OLD_ADDR + _SP_OFFSET},
        {"current": None},
        {"current": _OLD_ADDR},
    ):
        assert call32(None, flag=1, **bad_kw) == "scheduler-owner-inconsistent"  # type: ignore[arg-type]
    seed_disp_other = call32(
        None, flag=1, tcb=_OTHER_ADDR, t_sp=_OTHER_SP, low=_OTHER_LOW, high=_OTHER_HIGH
    )
    assert (
        isinstance(seed_disp_other, SchedulerSeed) and seed_disp_other.owner == "other"
    )
    # flag == 0 in trap-entry / trap-dispatch
    assert call32(st_entry, flag=0, current=None) == "scheduler-owner-inconsistent"
    other_disp = call32(
        st_disp,
        flag=0,
        current=_OLD_ADDR,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP),
    )
    assert isinstance(other_disp, SchedulerSeed) and other_disp.owner == "other"
    snap_missing_ra = _snap(p32, _HANDLE_ADDR, sp=_IRQ_SP)
    snap_missing_ra.registers.pop(1)
    assert (
        call32(st_disp, flag=0, current=_OLD_ADDR, snap=snap_missing_ra)
        == "live-registers-unavailable"
    )
    assert (
        call32(
            st_disp,
            flag=0,
            current=_OLD_ADDR,
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP, mepc=0),
        )
        == "exception-context-unproven"
    )
    assert (
        call32(
            st_disp,
            flag=0,
            current=_OLD_ADDR,
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP, mepc=_OLD_LEAF | 1),
        )
        == "exception-context-unproven"
    )
    ok_disp = call32(
        st_disp,
        flag=0,
        current=_OLD_ADDR,
        entry=None,
        snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP),
    )
    assert (
        isinstance(ok_disp, SchedulerSeed)
        and ok_disp.owner == "old"
        and ok_disp.seed.root_pc is None
    )

    # 4. switch-to-entry / switch-to-sp-loaded failures
    st_to_entry = classify_riscv_stage(p32, p32.switch_to_start)
    st_to_sp = classify_riscv_stage(p32, p32.switch_to_start + 4)
    assert isinstance(st_to_entry, RiscvSchedulerStage) and isinstance(
        st_to_sp, RiscvSchedulerStage
    )
    assert call32(st_to_entry, flag=1) == "scheduler-transition-unproven"
    assert call32(st_to_entry, current=None) == "scheduler-owner-inconsistent"
    res_to_other = call32(
        st_to_entry,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        entry=_OTHER_ENTRY | 1,
    )
    assert isinstance(res_to_other, SchedulerSeed) and res_to_other.owner == "other"
    assert (
        call32(
            st_to_entry,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_to_entry.pc, sp=_IRQ_SP, regs={10: _OLD_ADDR}),
        )
        == "scheduler-owner-inconsistent"
    )
    assert (
        call32(
            st_to_sp,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_to_sp.pc, sp=_NEW_SP + 4),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        call32(
            st_to_sp,
            tcb=_NEW_ADDR,
            t_sp=_NEW_LOW - 4,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_to_sp.pc, sp=_NEW_LOW - 4),
        )
        == "no-saved-context"
    )
    assert (
        call32(
            st_to_sp,
            tcb=_OLD_ADDR,
            t_sp=_OLD_SP,
            current=_OLD_ADDR,
            snap=_snap(p32, st_to_sp.pc, sp=_OLD_SP),
        )
        == "scheduler-first-start-context-unproven"
    )

    # 5. _riscv_resolve_context_switch failures and edge branches
    st_sw_entry = classify_riscv_stage(p32, p32.switch_start)
    st_sw_post_store = classify_riscv_stage(p32, p32.switch_store_from_pc + 4)
    st_sw_sav = classify_riscv_stage(p32, p32.switch_load_to_pc)
    st_sw_loaded = classify_riscv_stage(p32, p32.switch_load_to_pc + 4)
    assert isinstance(st_sw_entry, RiscvSchedulerStage)
    assert isinstance(st_sw_post_store, RiscvSchedulerStage)
    assert isinstance(st_sw_sav, RiscvSchedulerStage)
    assert isinstance(st_sw_loaded, RiscvSchedulerStage)
    assert call32(st_sw_entry, flag=1) == "scheduler-transition-unproven"
    assert call32(st_sw_entry, current=None) == "scheduler-owner-inconsistent"
    assert (
        call32(
            st_sw_loaded,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_sw_loaded.pc, sp=_NEW_SP + 4),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_NEW_ADDR,
            t_sp=_NEW_LOW - 4,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_sw_loaded.pc, sp=_NEW_LOW - 4),
        )
        == "no-saved-context"
    )
    ok_loaded_other = call32(
        st_sw_loaded, tcb=_OTHER_ADDR, t_sp=_OTHER_SP, low=_OTHER_LOW, high=_OTHER_HIGH
    )
    assert (
        isinstance(ok_loaded_other, SchedulerSeed) and ok_loaded_other.owner == "other"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_LOW - 4,
            low=_OTHER_LOW,
            high=_OTHER_HIGH,
        )
        == "no-saved-context"
    )
    assert (
        call32(st_sw_entry, live_a1=_OLD_ADDR + _SP_OFFSET)
        == "scheduler-owner-inconsistent"
    )
    assert (
        call32(
            st_sw_entry, live_a0=_NEW_ADDR + _SP_OFFSET, live_a1=_NEW_ADDR + _SP_OFFSET
        )
        == "scheduler-owner-inconsistent"
    )
    assert (
        call32(
            st_sw_post_store,
            tcb=_OLD_ADDR,
            t_sp=_OLD_SP,
            snap=_snap(p32, st_sw_post_store.pc, sp=_OLD_SP),
            live_a0=_OTHER_ADDR + _SP_OFFSET,
            live_a1=_NEW_ADDR + _SP_OFFSET,
        )
        == "scheduler-owner-inconsistent"
    )

    # stage.pc <= switch_store_from_pc with live a0 missing -> falls back to stack_ok and thread_addr != current_addr
    st_sw_at_store = classify_riscv_stage(p32, p32.switch_store_from_pc)
    assert isinstance(st_sw_at_store, RiscvSchedulerStage)
    snap_no_a0 = _snap(
        p32,
        st_sw_at_store.pc,
        sp=_OLD_SP,
        regs={1: _OLD_LEAF + 8, 11: _NEW_ADDR + _SP_OFFSET},
    )
    snap_no_a0.registers.pop(10)
    ok_no_a0 = call32(st_sw_at_store, t_sp=_OLD_SP, snap=snap_no_a0)
    assert isinstance(ok_no_a0, SchedulerSeed) and ok_no_a0.owner == "old"
    assert (
        call32(
            st_sw_entry,
            t_sp=_OLD_LOW - 4,
            snap=_snap(
                p32,
                st_sw_entry.pc,
                sp=_OLD_LOW - 4,
                regs={10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
            ),
        )
        == "scheduler-frame-outside-task-stack"
    )
    snap_sw_missing_reg = _snap(
        p32,
        st_sw_entry.pc,
        sp=_OLD_SP + p32.frame_bytes,
        regs={10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
    )
    snap_sw_missing_reg.registers.pop(5)
    assert call32(st_sw_entry, snap=snap_sw_missing_reg) == "live-registers-unavailable"
    assert (
        call32(
            st_sw_entry,
            snap=_snap(
                p32,
                st_sw_entry.pc,
                sp=_OLD_SP + p32.frame_bytes,
                regs={1: 0, 10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
            ),
        )
        == "scheduler-save-window-inconsistent"
    )

    # context-switch-saving _riscv_read_slots failure and ra==0 failure + other decode error
    assert (
        call32(
            st_sw_sav,
            snap=_snap(
                p32, st_sw_sav.pc, sp=_OLD_SP, regs={11: _NEW_ADDR + _SP_OFFSET}
            ),
            read=lambda _a, _s: None,
        )
        == "saved-context-unreadable"
    )
    mem32_zero_ra = _Mem(4)
    mem32_zero_ra.write_frame(_OLD_SP, epc=_OLD_LEAF + 8, ra=0, fill=ctx32.fill_word)
    assert (
        call32(
            st_sw_sav,
            snap=_snap(
                p32, st_sw_sav.pc, sp=_OLD_SP, regs={11: _NEW_ADDR + _SP_OFFSET}
            ),
            read=mem32_zero_ra.read,
        )
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call32(
            st_sw_entry,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_LOW - 4,
            low=_OTHER_LOW,
            high=_OTHER_HIGH,
            snap=_snap(
                p32,
                st_sw_entry.pc,
                sp=_OLD_SP + p32.frame_bytes,
                regs={10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
            ),
        )
        == "no-saved-context"
    )

    # 6. trap-prologue-saving failures
    st_pr_pre = classify_riscv_stage(p32, p32.trap_start + 8)
    st_pr_post = classify_riscv_stage(p32, p32.trap_call_start - 4)
    assert isinstance(st_pr_pre, RiscvSchedulerStage) and isinstance(
        st_pr_post, RiscvSchedulerStage
    )
    assert call32(st_pr_pre, flag=1) == "scheduler-transition-unproven"
    assert call32(st_pr_pre, current=None) == "scheduler-owner-inconsistent"
    assert call32(st_pr_pre, nest=1) == "nested-trap-epc-unproven"
    ok_pr_other = call32(
        st_pr_pre,
        current=_OLD_ADDR,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
    )
    assert isinstance(ok_pr_other, SchedulerSeed) and ok_pr_other.owner == "other"
    snap_no_s0 = _snap(p32, st_pr_post.pc, sp=_IRQ_HIGH)
    snap_no_s0.registers.pop(8)
    assert (
        call32(st_pr_post, current=_OLD_ADDR, snap=snap_no_s0)
        == "live-registers-unavailable"
    )
    assert (
        call32(
            st_pr_pre, current=_OLD_ADDR, snap=_snap(p32, st_pr_pre.pc, sp=_OLD_LOW - 4)
        )
        == "scheduler-frame-outside-task-stack"
    )
    assert (
        call32(
            st_pr_pre,
            current=_OLD_ADDR,
            snap=_snap(p32, st_pr_pre.pc, sp=_OLD_SP, mepc=0),
        )
        == "exception-context-unproven"
    )

    # 7. trap-epilogue-before-switch-store / load failures & inactive-switch path
    st_ep_clear = classify_riscv_stage(p32, p32.trap_clear_flag_pc)
    st_ep_mv = classify_riscv_stage(p32, p32.trap_mv_sp_pc)
    st_ep_store = classify_riscv_stage(p32, p32.trap_store_from_pc)
    st_ep_load = classify_riscv_stage(p32, p32.trap_load_to_pc)
    assert isinstance(st_ep_clear, RiscvSchedulerStage)
    assert isinstance(st_ep_mv, RiscvSchedulerStage)
    assert isinstance(st_ep_store, RiscvSchedulerStage)
    assert isinstance(st_ep_load, RiscvSchedulerStage)
    assert call32(st_ep_store, flag=1) == "scheduler-transition-unproven"
    snap_mv_no_s0 = _snap(p32, st_ep_mv.pc, sp=_IRQ_HIGH)
    snap_mv_no_s0.registers.pop(8)
    assert call32(st_ep_mv, flag=1, snap=snap_mv_no_s0) == "live-registers-unavailable"
    # switch_active == False at trap_clear_flag_pc with flag=0
    assert call32(st_ep_clear, flag=0, current=None) == "scheduler-owner-inconsistent"
    ok_ep_inactive_other = call32(
        st_ep_clear,
        flag=0,
        current=_OLD_ADDR,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
    )
    assert (
        isinstance(ok_ep_inactive_other, SchedulerSeed)
        and ok_ep_inactive_other.owner == "other"
    )
    ok_ep_inactive_cur = call32(
        st_ep_clear,
        flag=0,
        current=_OLD_ADDR,
        snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_ep_inactive_cur, SchedulerSeed)
        and ok_ep_inactive_cur.owner == "old"
    )
    assert (
        call32(
            st_ep_clear,
            flag=0,
            current=_OLD_ADDR,
            snap=_snap(p32, st_ep_clear.pc, sp=_OLD_LOW - 4),
        )
        == "scheduler-frame-outside-task-stack"
    )
    # switch_active == True owner/sp/restore errors
    assert call32(st_ep_store, flag=0, current=None) == "scheduler-owner-inconsistent"
    assert (
        call32(
            st_ep_load,
            flag=0,
            t_sp=_OLD_SP + 4,
            snap=_snap(p32, st_ep_load.pc, sp=_OLD_SP),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        call32(st_ep_store, flag=0, snap=_snap(p32, st_ep_store.pc, sp=_OLD_LOW - 4))
        == "scheduler-frame-outside-task-stack"
    )

    # 8. trap-epilogue-after-switch-load / restore-window / restore-sp-popped
    assert p32.spurious_mret_pc is not None
    st_after_load = classify_riscv_stage(p32, p32.trap_load_to_pc + 4)
    st_spur = classify_riscv_stage(p32, p32.spurious_start)
    st_pop = classify_riscv_stage(p32, p32.spurious_mret_pc)
    assert isinstance(st_after_load, RiscvSchedulerStage)
    assert isinstance(st_spur, RiscvSchedulerStage)
    assert isinstance(st_pop, RiscvSchedulerStage)
    assert call32(st_spur, nest=1) == "nested-trap-epc-unproven"
    assert call32(st_spur, current=None) == "scheduler-owner-inconsistent"
    ok_spur_other = call32(
        st_spur, tcb=_OTHER_ADDR, t_sp=_OTHER_SP, low=_OTHER_LOW, high=_OTHER_HIGH
    )
    assert isinstance(ok_spur_other, SchedulerSeed) and ok_spur_other.owner == "other"
    assert (
        call32(
            st_after_load,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_after_load.pc, sp=_NEW_SP + 4),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        call32(
            st_spur,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_spur.pc, sp=_NEW_LOW - 4),
        )
        == "scheduler-frame-outside-task-stack"
    )
    assert (
        call32(
            st_spur,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            read=lambda _a, _s: None,
            snap=_snap(p32, st_spur.pc, sp=_NEW_SP),
        )
        == "saved-context-unreadable"
    )

    assert call32(st_pop, nest=1) == "nested-trap-epc-unproven"
    assert call32(st_pop, current=None) == "scheduler-owner-inconsistent"
    ok_pop_other = call32(
        st_pop, tcb=_OTHER_ADDR, t_sp=_OTHER_SP, low=_OTHER_LOW, high=_OTHER_HIGH
    )
    assert isinstance(ok_pop_other, SchedulerSeed) and ok_pop_other.owner == "other"
    assert (
        call32(
            st_pop,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_pop.pc, sp=_NEW_LOW - 4),
        )
        == "scheduler-psp-inconsistent"
    )
    assert (
        call32(
            st_pop,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_pop.pc, sp=_NEW_SP + p32.frame_bytes, mepc=0),
        )
        == "exception-context-unproven"
    )
    snap_pop_missing = _snap(
        p32, st_pop.pc, sp=_NEW_SP + p32.frame_bytes, mepc=_NEW_ENTRY
    )
    snap_pop_missing.registers.pop(10)
    assert (
        call32(
            st_pop,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=snap_pop_missing,
        )
        == "live-registers-unavailable"
    )

    # 9. 64-bit stacked-epc _riscv_restore_from_frame decoded pc <= 0 / odd check + switch_saved_slots read_slot fail
    st64_exit = classify_riscv_stage(p64, p64.exit_start + 4)
    assert isinstance(st64_exit, RiscvSchedulerStage)
    mem64_bad_epc = _Mem(8)
    mem64_bad_epc.write_frame(_NEW_SP, epc=0, ra=_THREAD_EXIT, fill=ctx64.fill_word)
    assert (
        build_riscv_stage_seed(
            p64,
            sel64,
            st64_exit,
            flag_value=0,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=_NEW_ENTRY,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            endian="little",
            read=mem64_bad_epc.read,
            snapshot=_snap(p64, st64_exit.pc, sp=_NEW_SP),
        )
        == "no-saved-context"
    )
    mem64_odd_epc = _Mem(8)
    mem64_odd_epc.write_frame(
        _NEW_SP, epc=_NEW_ENTRY | 1, ra=_THREAD_EXIT, fill=ctx64.fill_word
    )
    assert (
        build_riscv_stage_seed(
            p64,
            sel64,
            st64_exit,
            flag_value=0,
            from_ptr=_OLD_ADDR + _SP_OFFSET,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=_NEW_ENTRY,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            endian="little",
            read=mem64_odd_epc.read,
            snapshot=_snap(p64, st64_exit.pc, sp=_NEW_SP),
        )
        == "exception-context-unproven"
    )

    # 10. Mutant-killer invariants: strict [low, high] backing-memory enforcement, exact boundaries, masks, evidence, fault
    # 10a. Bounded backing memory where words exist outside [sub_low, sub_high]
    sub_low, sub_high = _OLD_LOW + 0x80, _OLD_LOW + 0x280
    oob_sp_below = sub_low - 4  # in backing mem32? write_frame into mem_bound:
    mem_bound = _Mem(4)
    for sp_b in (oob_sp_below, sub_high - p32.frame_bytes + 4, sub_low + 0x20):
        mem_bound.write_frame(
            sp_b, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=ctx32.fill_word
        )

    assert (
        call32(
            st_disp,
            flag=1,
            tcb=_OTHER_ADDR,
            t_sp=oob_sp_below,
            low=sub_low,
            high=sub_high,
            read=mem_bound.read,
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP),
        )
        == "no-saved-context"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_NEW_ADDR,
            t_sp=oob_sp_below,
            low=sub_low,
            high=sub_high,
            read=mem_bound.read,
            snap=_snap(p32, st_sw_loaded.pc, sp=oob_sp_below),
        )
        == "no-saved-context"
    )
    # _riscv_read_slots must reject OOB frame slots inside sub_low..sub_high even when readable in backing store
    st_sw_sav_mid = classify_riscv_stage(p32, p32.switch_load_to_pc)
    assert isinstance(st_sw_sav_mid, RiscvSchedulerStage)
    # _riscv_restore_from_frame must enforce [low, high] via decode_profile_slots even when frame fits in backing store
    assert (
        call32(
            st_spur,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=sub_low,
            high=sub_high,
            read=mem_bound.read,
            snap=_snap(p32, st_spur.pc, sp=oob_sp_below),
        )
        == "scheduler-frame-outside-task-stack"
    )

    # 10b. _riscv_read_slots exact done_pc boundary (>= vs >) + XLEN bitmasking on live_regs
    done_reg, _done_off, done_pc = p32.trap_saved_slots[0]
    st_at_done = classify_riscv_stage(p32, done_pc)
    assert isinstance(st_at_done, RiscvSchedulerStage)
    assert st_at_done.name == "trap-prologue-saving"
    snap_done = _snap(
        p32,
        done_pc,
        sp=_OLD_SP,
        mcause=2,
        regs={done_reg: 0xDEAD0000, 18: (1 << 33) | 0xCAFE},
    )
    snap_done = replace(snap_done, mtval=0x1234)
    res_done = call32(
        st_at_done,
        current=_OLD_ADDR,
        entry=_OLD_ENTRY | 1,
        snap=snap_done,
    )
    assert isinstance(res_done, SchedulerSeed)
    assert (
        res_done.seed.regs[done_reg] == _OLD_ENTRY + 12
    )  # read from mem at exact done_pc
    assert res_done.seed.regs[18] == 0xCAFE  # masked to 32-bit
    assert res_done.seed.regs[2] == _OLD_SP + p32.frame_bytes
    assert res_done.seed.root_pc == _OLD_ENTRY and res_done.seed.source == "current"
    assert (
        res_done.fault is not None
        and res_done.fault.fault == "Exception:IllegalInstruction"
    )
    assert res_done.fault.evidence == f"mcause=0x2 mepc={_OLD_LEAF + 8:#x} mtval=0x1234"

    # 10c. trap-dispatch exact irq_bounds [low, high] inclusive, evidence formatting, stage=None evidence
    for edge_irq in (_IRQ_LOW, _IRQ_HIGH):
        ok_irq = call32(
            st_disp,
            flag=0,
            current=_OLD_ADDR,
            entry=_OLD_ENTRY | 1,
            irq_bounds=(_IRQ_LOW, _IRQ_HIGH),
            snap=_snap(
                p32,
                _HANDLE_ADDR,
                sp=edge_irq,
                mcause=2,
                mepc=_OLD_LEAF + 8,
                regs={5: (1 << 32) | 0x55},
            ),
        )
        assert isinstance(ok_irq, SchedulerSeed)
        assert ok_irq.owner == "old" and ok_irq.stage == "trap-dispatch"
        assert ok_irq.seed.sp == edge_irq and ok_irq.seed.regs[2] == edge_irq
        assert ok_irq.seed.regs[5] == 0x55 and ok_irq.seed.root_pc == _OLD_ENTRY
        assert (
            ok_irq.fault is not None
            and ok_irq.fault.fault == "Exception:IllegalInstruction"
        )
        assert "stage=trap-dispatch seed=current" in ok_irq.evidence
        assert (
            f"pc={_HANDLE_ADDR:#x} profile={p32.profile_id}@{p32.fingerprint}"
            in ok_irq.evidence
        )
        assert f"sp={edge_irq:#x} mcause=0x2 mepc={_OLD_LEAF + 8:#x}" in ok_irq.evidence
    assert (
        call32(
            st_disp,
            irq_bounds=(_IRQ_LOW, _IRQ_HIGH),
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_HIGH + 4),
        )
        == "exception-stack-outside-bounds"
    )

    ok_none_stage = call32(
        None,
        flag=1,
        tcb=_OLD_ADDR,
        entry=_OLD_ENTRY | 1,
        snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP),
    )
    assert isinstance(ok_none_stage, SchedulerSeed)
    assert ok_none_stage.stage == "pending-before-trap-epilogue"
    assert ok_none_stage.owner == "old"
    assert "seed=exception-isr" in ok_none_stage.evidence
    assert ok_none_stage.seed.root_pc == _OLD_ENTRY

    # 10d. context-switch exact boundaries: entry sp == high, saving need_bytes = frame_bytes, exact switch_a0_clobber_pc, wait live_a0=None
    ok_sw_edge = call32(
        st_sw_entry,
        snap=_snap(
            p32,
            st_sw_entry.pc,
            sp=_OLD_HIGH,
            regs={
                1: _OLD_LEAF + 8,
                5: (1 << 33) | 0x77,
                10: _OLD_ADDR + _SP_OFFSET,
                11: _NEW_ADDR + _SP_OFFSET,
            },
        ),
        entry=_OLD_ENTRY | 1,
    )
    assert isinstance(ok_sw_edge, SchedulerSeed)
    assert ok_sw_edge.seed.sp == _OLD_HIGH and ok_sw_edge.seed.regs[2] == _OLD_HIGH
    assert ok_sw_edge.seed.regs[5] == 0x77 and ok_sw_edge.seed.root_pc == _OLD_ENTRY
    assert (
        ok_sw_edge.stage == "context-switch-entry"
        and "seed=live-current" in ok_sw_edge.evidence
    )

    assert (
        call32(
            st_sw_at_store,
            snap=_snap(
                p32,
                st_sw_at_store.pc,
                sp=_OLD_HIGH - 4,
                regs={10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
            ),
        )
        == "scheduler-frame-outside-task-stack"
    )
    st_clobber = classify_riscv_stage(p32, p32.switch_a0_clobber_pc)
    assert isinstance(st_clobber, RiscvSchedulerStage)
    assert (
        call32(
            st_clobber,
            snap=_snap(
                p32,
                st_clobber.pc,
                sp=_OLD_SP,
                regs={10: _NEW_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
            ),
        )
        == "scheduler-owner-inconsistent"
    )

    # 10e. trap-prologue-saving exact trap_mv_s0_pc (without s0 ok vs +4 missing s0 fail), trap-epilogue clear_flag_pc & epc_store_pc
    st_mv_s0 = classify_riscv_stage(p32, p32.trap_mv_s0_pc)
    assert isinstance(st_mv_s0, RiscvSchedulerStage)
    snap_at_mv_s0 = _snap(p32, st_mv_s0.pc, sp=_OLD_SP)
    snap_at_mv_s0.registers.pop(8)
    ok_at_mv_s0 = call32(st_mv_s0, current=_OLD_ADDR, snap=snap_at_mv_s0)
    assert (
        isinstance(ok_at_mv_s0, SchedulerSeed)
        and ok_at_mv_s0.seed.sp == _OLD_SP + p32.frame_bytes
    )

    ep_clear_old = call32(
        st_ep_clear, flag=1, snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP)
    )
    assert isinstance(ep_clear_old, SchedulerSeed) and ep_clear_old.owner == "old"
    assert p32.trap_epc_store_pc is not None
    mem32_epc_split = _Mem(4)
    mem32_epc_split.write_frame(
        _OLD_SP, epc=_OLD_LEAF + 4, ra=_OLD_ENTRY + 12, fill=ctx32.fill_word
    )
    st_epc_store = classify_riscv_stage(p32, p32.trap_epc_store_pc)
    st_after_epc_store = classify_riscv_stage(p32, p32.trap_epc_store_pc + 4)
    assert isinstance(st_epc_store, RiscvSchedulerStage) and isinstance(
        st_after_epc_store, RiscvSchedulerStage
    )
    seed_at_epc_store = call32(
        st_epc_store,
        flag=0,
        read=mem32_epc_split.read,
        snap=_snap(p32, st_epc_store.pc, sp=_OLD_SP, mepc=_OLD_LEAF + 16),
    )
    assert (
        isinstance(seed_at_epc_store, SchedulerSeed)
        and seed_at_epc_store.seed.pc == _OLD_LEAF + 16
    )
    seed_after_epc_store = call32(
        st_after_epc_store,
        flag=0,
        read=mem32_epc_split.read,
        snap=_snap(p32, st_after_epc_store.pc, sp=_OLD_SP, mepc=_OLD_LEAF + 16),
    )
    assert (
        isinstance(seed_after_epc_store, SchedulerSeed)
        and seed_after_epc_store.seed.pc == _OLD_LEAF + 4
    )

    # 10f. epc=2 threshold + _riscv_restore_from_frame / restore-sp-popped unstarted/entry=None/partial-fill checks
    ok_epc2 = call32(
        st_spur,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=None,
        snap=_snap(p32, st_spur.pc, sp=_NEW_SP, mepc=2),
    )
    assert isinstance(ok_epc2, SchedulerSeed)
    assert (
        ok_epc2.seed.pc == 2
        and ok_epc2.seed.root_pc is None
        and ok_epc2.seed.source == "saved"
    )
    assert ok_epc2.seed.sp == _NEW_SP + p32.frame_bytes

    ok_64_epc2 = build_riscv_stage_seed(
        p64,
        sel64,
        st64_exit,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=None,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        endian="little",
        read=lambda a, s: (
            (2).to_bytes(8, "little") if a == _NEW_SP else mem64.read(a, s)
        ),
        snapshot=_snap(p64, st64_exit.pc, sp=_NEW_SP),
    )
    assert (
        isinstance(ok_64_epc2, SchedulerSeed)
        and ok_64_epc2.seed.pc == 2
        and ok_64_epc2.seed.root_pc is None
    )

    # restore-sp-popped: partial fill (one callee fill reg overwritten) -> current, not unstarted; entry=None -> root_pc=None
    pop_regs_partial = dict.fromkeys((5, 6, 7, 8, 9, *range(18, 28)), ctx32.fill_word)
    pop_regs_partial[27] = 0x1234
    seed_pop_partial = call32(
        st_pop,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY | 1,
        snap=_snap(
            p32,
            st_pop.pc,
            sp=_NEW_SP + p32.frame_bytes,
            mepc=_NEW_ENTRY,
            regs=pop_regs_partial,
        ),
    )
    assert isinstance(seed_pop_partial, SchedulerSeed)
    assert (
        seed_pop_partial.seed.source == "current"
        and seed_pop_partial.seed.root_pc == _NEW_ENTRY
    )
    seed_pop_no_entry = call32(
        st_pop,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=None,
        snap=_snap(
            p32,
            st_pop.pc,
            sp=_NEW_SP + p32.frame_bytes,
            mepc=_NEW_ENTRY,
            regs=pop_regs_partial,
        ),
    )
    assert (
        isinstance(seed_pop_no_entry, SchedulerSeed)
        and seed_pop_no_entry.seed.root_pc is None
    )

    # 10g. Second RISC-V mutant sweep: high bounds on all readers, stacked-epc trap_epilogue, trap_mv_s0+4,
    # to_ptr==1, switch "other" / "new" + a0/a1 exact boundaries, restore-sp-popped sp==high & mepc=2
    oob_top_high = sub_high - 12
    assert (
        call32(
            st_disp,
            flag=1,
            tcb=_OTHER_ADDR,
            t_sp=oob_top_high,
            low=sub_low,
            high=sub_high,
            read=mem_bound.read,
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP),
        )
        == "saved-context-unreadable"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_NEW_ADDR,
            t_sp=oob_top_high,
            low=sub_low,
            high=sub_high,
            read=mem_bound.read,
            snap=_snap(p32, st_sw_loaded.pc, sp=oob_top_high),
        )
        == "saved-context-unreadable"
    )
    # _riscv_read_slots inside bounded mem (low=sub_low, high=sub_high) with frame overlapping below sub_low / above sub_high
    # Wait: frame_in_bounds guards switch & trap_prologue, whereas trap-dispatch/"other" use _riscv_saved_seed/_riscv_decode_saved
    # to check low/high directly. Assert exact stage/evidence/root_pc on all "new"/"other"/trap paths!
    ok_sw_entry_new = call32(
        st_sw_entry,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY | 1,
        snap=_snap(
            p32,
            st_sw_entry.pc,
            sp=_OLD_SP + p32.frame_bytes,
            regs={10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
        ),
    )
    assert isinstance(ok_sw_entry_new, SchedulerSeed)
    assert (
        ok_sw_entry_new.owner == "new"
        and ok_sw_entry_new.stage == "context-switch-entry"
    )
    assert "stage=context-switch-entry" in ok_sw_entry_new.evidence
    assert ok_sw_entry_new.seed.root_pc == _NEW_ENTRY

    ok_sw_entry_other = call32(
        st_sw_entry,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        entry=_OTHER_ENTRY | 1,
        snap=_snap(
            p32,
            st_sw_entry.pc,
            sp=_OLD_SP + p32.frame_bytes,
            regs={10: _OLD_ADDR + _SP_OFFSET, 11: _NEW_ADDR + _SP_OFFSET},
        ),
    )
    assert isinstance(ok_sw_entry_other, SchedulerSeed)
    assert (
        ok_sw_entry_other.owner == "other"
        and ok_sw_entry_other.stage == "context-switch-entry"
    )
    assert "stage=context-switch-entry" in ok_sw_entry_other.evidence
    assert ok_sw_entry_other.seed.root_pc == _OTHER_ENTRY

    ok_sw_loaded_new = call32(
        st_sw_loaded,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY | 1,
        snap=_snap(p32, st_sw_loaded.pc, sp=_NEW_SP),
    )
    assert isinstance(ok_sw_loaded_new, SchedulerSeed)
    assert (
        ok_sw_loaded_new.owner == "new"
        and ok_sw_loaded_new.stage == "context-switch-sp-loaded"
    )
    assert "stage=context-switch-sp-loaded" in ok_sw_loaded_new.evidence
    assert ok_sw_loaded_new.seed.root_pc == _NEW_ENTRY
    assert (
        ok_loaded_other.stage == "context-switch-sp-loaded"
        and "stage=context-switch-sp-loaded" in ok_loaded_other.evidence
    )

    # _riscv_resolve_context_switch exact a0/a1 & clobber PC boundaries & live_a1=None & ra=2 & stage_pc done check
    snap_bad_a1 = _snap(
        p32,
        st_sw_entry.pc,
        sp=_OLD_SP + p32.frame_bytes,
        regs={1: _OLD_LEAF + 8, 10: _OLD_ADDR + _SP_OFFSET, 11: _OTHER_ADDR},
    )
    assert (
        call32(st_sw_entry, snap=snap_bad_a1, live_a1=None)
        == "scheduler-owner-inconsistent"
    )
    # Kill switch_a0_clobber_pc <= -> < on both line 962 (new thread a0==a1) and line 980 (old thread a0 != target_sp_ptr)
    assert (
        call32(
            st_clobber,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snap=_snap(p32, st_clobber.pc, sp=_OLD_SP),
            live_a0=_NEW_ADDR + _SP_OFFSET,
            live_a1=_NEW_ADDR + _SP_OFFSET,
        )
        == "scheduler-owner-inconsistent"
    )
    assert (
        call32(
            st_clobber,
            tcb=_OLD_ADDR,
            t_sp=_OLD_SP,
            snap=_snap(p32, st_clobber.pc, sp=_OLD_SP),
            live_a0=_OTHER_ADDR,
            live_a1=_NEW_ADDR + _SP_OFFSET,
        )
        == "scheduler-owner-inconsistent"
    )
    # context-switch-saving exact done_pc read + ra=2 + entry=None + full seed assertions
    sw_done_reg, _sw_off, sw_done_pc = p32.switch_saved_slots[0]
    st_sw_at_done = classify_riscv_stage(p32, sw_done_pc)
    assert isinstance(st_sw_at_done, RiscvSchedulerStage)
    mem32_ra2 = _Mem(4)
    mem32_ra2.write_frame(_OLD_SP, epc=_OLD_LEAF + 8, ra=2, fill=ctx32.fill_word)
    res_sw_ra2 = call32(
        st_sw_at_done,
        entry=None,
        read=mem32_ra2.read,
        snap=_snap(
            p32,
            sw_done_pc,
            sp=_OLD_SP,
            regs={
                sw_done_reg: 0xDEAD0000,
                18: (1 << 32) | 0x22,
                10: _OLD_ADDR + _SP_OFFSET,
                11: _NEW_ADDR + _SP_OFFSET,
            },
        ),
    )
    assert isinstance(res_sw_ra2, SchedulerSeed)
    assert res_sw_ra2.seed.pc == 2 and res_sw_ra2.seed.sp == _OLD_SP + p32.frame_bytes
    assert (
        res_sw_ra2.seed.regs[2] == res_sw_ra2.seed.sp
        and res_sw_ra2.seed.regs[18] == 0x22
    )
    assert res_sw_ra2.seed.source == "current" and res_sw_ra2.seed.root_pc is None
    assert (
        res_sw_ra2.stage == "context-switch-saving"
        and "stage=context-switch-saving" in res_sw_ra2.evidence
    )

    # trap-dispatch with mepc=2 & entry=_OLD_ENTRY | 1 & stage=None with fault + root_pc=None
    ok_disp_mepc2 = call32(
        st_disp,
        flag=0,
        current=_OLD_ADDR,
        entry=None,
        snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP, mcause=2, mepc=2),
    )
    assert isinstance(ok_disp_mepc2, SchedulerSeed)
    assert (
        ok_disp_mepc2.seed.pc == 2
        and ok_disp_mepc2.seed.source == "current"
        and ok_disp_mepc2.seed.root_pc is None
    )

    ok_none_no_entry = call32(
        None,
        flag=1,
        tcb=_OLD_ADDR,
        entry=None,
        snap=replace(
            _snap(p32, _HANDLE_ADDR, sp=_IRQ_SP, mcause=2, mepc=_OLD_LEAF + 8),
            mtval=0x5678,
        ),
    )
    assert isinstance(ok_none_no_entry, SchedulerSeed)
    assert (
        ok_none_no_entry.seed.root_pc is None
        and ok_none_no_entry.seed.source == "current"
    )
    assert (
        ok_none_no_entry.fault is not None
        and ok_none_no_entry.fault.evidence
        == f"mcause=0x2 mepc={_OLD_LEAF + 8:#x} mtval=0x5678"
    )
    ok_none_new = call32(
        None,
        flag=1,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY | 1,
    )
    assert (
        isinstance(ok_none_new, SchedulerSeed)
        and ok_none_new.owner == "new"
        and ok_none_new.seed.root_pc == _NEW_ENTRY
    )

    # Valid to_ptr == 1 / from_ptr == 1 when sp_offset=0 (kills in (1, from_ptr) / == 1 mutants)
    ok_ptr1 = call32(
        None,
        flag=1,
        from_ptr=2,
        to_ptr=1,
        sp_off=0,
        tcb=1,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        current=1,
    )
    assert isinstance(ok_ptr1, SchedulerSeed) and ok_ptr1.owner == "new"
    ok_ep_ptr1 = call32(
        st_ep_clear,
        flag=1,
        from_ptr=1,
        to_ptr=2,
        sp_off=0,
        tcb=1,
        current=2,
        snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP),
    )
    assert isinstance(ok_ep_ptr1, SchedulerSeed) and ok_ep_ptr1.owner == "old"

    # switch-to-entry live_a0=None fallback uses snapshot.registers[10]
    assert (
        call32(
            st_to_entry,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            live_a0=None,
            snap=_snap(p32, st_to_entry.pc, sp=_IRQ_SP, regs={10: _OLD_ADDR}),
        )
        == "scheduler-owner-inconsistent"
    )
    assert (
        res_to_other.stage == "switch-to-entry"
        and "stage=switch-to-entry" in res_to_other.evidence
        and res_to_other.seed.root_pc == _OTHER_ENTRY
    )

    # trap-prologue-saving mcause=11 (allow_ecall=False -> True mutant) & mepc=2 & entry=None & other evidence
    assert (
        call32(
            st_pr_pre,
            current=_OLD_ADDR,
            snap=_snap(p32, st_pr_pre.pc, sp=_OLD_SP, mcause=11),
        )
        == "scheduler-transition-unproven"
    )
    ok_pr_mepc2 = call32(
        st_pr_pre,
        current=_OLD_ADDR,
        entry=None,
        snap=_snap(p32, st_pr_pre.pc, sp=_OLD_SP, mcause=2, mepc=2),
    )
    assert (
        isinstance(ok_pr_mepc2, SchedulerSeed)
        and ok_pr_mepc2.seed.pc == 2
        and ok_pr_mepc2.seed.root_pc is None
    )
    assert (
        ok_pr_other.stage == "trap-prologue-saving"
        and "stage=trap-prologue-saving" in ok_pr_other.evidence
    )
    assert (
        ok_at_mv_s0.stage == "trap-prologue-saving"
        and "stage=trap-prologue-saving" in ok_at_mv_s0.evidence
    )

    # trap-epilogue stacked-epc (64-bit) vs deferred-mepc (32-bit) at clear_flag_pc (flag=0) & store_from_pc (flag=0)
    st64_ep_clear = classify_riscv_stage(p64, p64.trap_clear_flag_pc)
    st64_ep_store = classify_riscv_stage(p64, p64.trap_store_from_pc)
    assert isinstance(st64_ep_clear, RiscvSchedulerStage) and isinstance(
        st64_ep_store, RiscvSchedulerStage
    )
    ok64_inactive = build_riscv_stage_seed(
        p64,
        sel64,
        st64_ep_clear,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY | 1,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem64.read,
        snapshot=_snap(p64, st64_ep_clear.pc, sp=_OLD_SP, mepc=0xDEAD0000),
        nest_count=0,
    )
    assert isinstance(ok64_inactive, SchedulerSeed)
    assert (
        ok64_inactive.seed.pc == _OLD_LEAF + 8
        and ok64_inactive.seed.root_pc == _OLD_ENTRY
    )
    assert (
        ok64_inactive.stage == st64_ep_clear.name
        and f"stage={st64_ep_clear.name}" in ok64_inactive.evidence
    )

    ok64_active_old = build_riscv_stage_seed(
        p64,
        sel64,
        st64_ep_store,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY | 1,
        current_addr=_NEW_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem64.read,
        snapshot=_snap(p64, st64_ep_store.pc, sp=_OLD_SP, mepc=0xDEAD0000),
        nest_count=0,
    )
    assert (
        isinstance(ok64_active_old, SchedulerSeed)
        and ok64_active_old.seed.pc == _OLD_LEAF + 8
    )

    # trap-epilogue-before-switch-store active other/new & restore/pop evidence/sp==high/mepc=2
    ok_ep_active_other = call32(
        st_ep_store,
        flag=0,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        snap=_snap(p32, st_ep_store.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_ep_active_other, SchedulerSeed)
        and ok_ep_active_other.owner == "other"
        and f"stage={st_ep_store.name}" in ok_ep_active_other.evidence
    )
    ok_ep_active_new = call32(
        st_ep_store,
        flag=0,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snap=_snap(p32, st_ep_store.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_ep_active_new, SchedulerSeed)
        and ok_ep_active_new.owner == "new"
        and f"stage={st_ep_store.name}" in ok_ep_active_new.evidence
    )
    assert (
        ok_ep_inactive_other.stage == st_ep_clear.name
        and f"stage={st_ep_clear.name}" in ok_ep_inactive_other.evidence
    )
    assert (
        ok_spur_other.stage == st_spur.name
        and f"stage={st_spur.name}" in ok_spur_other.evidence
    )
    assert ok_epc2.stage == st_spur.name and f"stage={st_spur.name}" in ok_epc2.evidence
    assert (
        ok_pop_other.stage == st_pop.name
        and f"stage={st_pop.name}" in ok_pop_other.evidence
    )

    ok_pop_mepc2_high = call32(
        st_pop,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY | 1,
        snap=_snap(p32, st_pop.pc, sp=_NEW_HIGH, mepc=2, regs={5: (1 << 32) | 0x33}),
    )
    assert isinstance(ok_pop_mepc2_high, SchedulerSeed)
    assert ok_pop_mepc2_high.seed.pc == 2 and ok_pop_mepc2_high.seed.sp == _NEW_HIGH
    assert (
        ok_pop_mepc2_high.seed.regs[2] == _NEW_HIGH
        and ok_pop_mepc2_high.seed.regs[5] == 0x33
    )
    assert (
        ok_pop_mepc2_high.stage == st_pop.name
        and f"stage={st_pop.name}" in ok_pop_mepc2_high.evidence
    )
    assert (
        seed_pop_partial.stage == st_pop.name
        and f"stage={st_pop.name}" in seed_pop_partial.evidence
    )
    assert (
        seed_pop_partial.seed.sp == _NEW_SP + p32.frame_bytes
        and seed_pop_partial.seed.regs[2] == _NEW_SP + p32.frame_bytes
    )

    # 10h. Final mutant killers for build_riscv_stage_seed & _riscv_resolve_context_switch
    # trap-entry/dispatch: other high bound, from_ptr full SeedFrame fields, flag=0 regs[2]=sp, guard args
    assert (
        call32(
            st_disp,
            flag=1,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_SP,
            low=_OTHER_LOW,
            high=_OTHER_SP + 8,
            snap=_snap(p32, _HANDLE_ADDR, sp=_IRQ_SP),
        )
        == "saved-context-unreadable"
    )
    ok_trap_from = call32(
        st_entry,
        flag=1,
        tcb=_OLD_ADDR,
        entry=_OLD_ENTRY | 1,
        snap=_snap(p32, st_entry.pc, sp=_OLD_SP, regs={4: 0x4444}),
    )
    assert (
        isinstance(ok_trap_from, SchedulerSeed)
        and ok_trap_from.seed.regs[4] == 0x4444
        and ok_trap_from.seed.root_pc == _OLD_ENTRY
    )
    ok_trap_flag0 = call32(
        st_entry,
        flag=0,
        current=_OLD_ADDR,
        entry=_OLD_ENTRY | 1,
        snap=_snap(
            p32,
            st_entry.pc,
            sp=_OLD_SP,
            mepc=_OLD_LEAF + 8,
            regs={2: _OLD_SP + 8, 4: 0x5555},
        ),
    )
    assert (
        isinstance(ok_trap_flag0, SchedulerSeed)
        and ok_trap_flag0.seed.regs[2] == _OLD_SP
        and ok_trap_flag0.seed.sp == _OLD_SP
    )
    st64_entry = classify_riscv_stage(p64, p64.trap_start)
    st64_pr_pre = classify_riscv_stage(p64, p64.trap_start + 4)
    assert isinstance(st64_entry, RiscvSchedulerStage) and isinstance(
        st64_pr_pre, RiscvSchedulerStage
    )
    ok64_entry = build_riscv_stage_seed(
        p64,
        sel64,
        st64_entry,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem64.read,
        snapshot=_snap(p64, st64_entry.pc, sp=_OLD_SP, mcause=(1 << 63) | 7),
        nest_count=0,
    )
    assert isinstance(ok64_entry, SchedulerSeed) and ok64_entry.owner == "old"
    assert (
        call32(
            st_entry,
            flag=0,
            current=_OLD_ADDR,
            snap=_snap(p32, st_entry.pc, sp=_OLD_SP, mcause=11),
        )
        == "scheduler-transition-unproven"
    )

    # switch-to-entry / switch-to-sp-loaded: other stage, live_a0!=None override, low/high bounds, sp-loaded stage/evidence
    other_to = call32(
        st_to_entry, tcb=_OTHER_ADDR, t_sp=_OTHER_SP, low=_OTHER_LOW, high=_OTHER_HIGH
    )
    assert isinstance(other_to, SchedulerSeed) and other_to.stage == "switch-to-entry"
    ok_live_a0 = call32(
        st_to_entry,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY,
        live_a0=_NEW_ADDR + _SP_OFFSET,
        snap=_snap(p32, st_to_entry.pc, sp=_IRQ_SP, regs={10: _OLD_ADDR}),
    )
    assert (
        isinstance(ok_live_a0, SchedulerSeed) and ok_live_a0.stage == "switch-to-entry"
    )
    assert (
        call32(
            st_to_entry,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_SP + 4,
            high=_NEW_HIGH,
            entry=_NEW_ENTRY,
            live_a0=_NEW_ADDR + _SP_OFFSET,
        )
        == "no-saved-context"
    )
    assert (
        call32(
            st_to_entry,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_SP + 8,
            entry=_NEW_ENTRY,
            live_a0=_NEW_ADDR + _SP_OFFSET,
        )
        == "saved-context-unreadable"
    )
    ok_to_loaded = call32(
        st_to_sp,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        entry=_NEW_ENTRY,
        snap=_snap(p32, st_to_sp.pc, sp=_NEW_SP),
    )
    assert (
        isinstance(ok_to_loaded, SchedulerSeed)
        and ok_to_loaded.stage == "switch-to-sp-loaded"
        and "stage=switch-to-sp-loaded" in ok_to_loaded.evidence
    )

    # trap-prologue-saving: other stage & 64-bit interrupt guard (kills xlen=snapshot.xlen)
    ok_pr_other_chk = call32(
        st_pr_pre,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        current=_OLD_ADDR,
        snap=_snap(p32, st_pr_pre.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_pr_other_chk, SchedulerSeed)
        and ok_pr_other_chk.stage == "trap-prologue-saving"
    )
    ok64_pr_pre = build_riscv_stage_seed(
        p64,
        sel64,
        st64_pr_pre,
        flag_value=0,
        from_ptr=_OLD_ADDR + _SP_OFFSET,
        to_ptr=_NEW_ADDR + _SP_OFFSET,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=_OLD_SP,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem64.read,
        snapshot=_snap(p64, st64_pr_pre.pc, sp=_OLD_SP, mcause=(1 << 63) | 7),
        nest_count=0,
    )
    assert (
        isinstance(ok64_pr_pre, SchedulerSeed)
        and ok64_pr_pre.stage == "trap-prologue-saving"
    )

    # trap-epilogue-before-switch-store / after-switch-load / restore-sp-popped:
    # other stage, p32 deferred-mepc on flag=0 & flag=1 (with entry & bit 1), ptr=1 with to_ptr=1 vs from_ptr=1, sp-popped regs[2], unstarted bit 1
    ok_ep_inact_other = call32(
        st_ep_clear,
        flag=0,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_ep_inact_other, SchedulerSeed)
        and ok_ep_inact_other.stage == st_ep_clear.name
    )
    ok_ep_inact_mepc = call32(
        st_ep_clear,
        flag=0,
        current=_OLD_ADDR,
        entry=_OLD_ENTRY | 1,
        snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP, mepc=0x80003335),
    )
    assert (
        isinstance(ok_ep_inact_mepc, SchedulerSeed)
        and ok_ep_inact_mepc.seed.pc == 0x80003334
        and ok_ep_inact_mepc.seed.root_pc == _OLD_ENTRY
    )
    ok_ep_act_mepc = call32(
        st_ep_clear,
        flag=1,
        entry=_OLD_ENTRY | 1,
        snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP, mepc=0x80003337),
    )
    assert (
        isinstance(ok_ep_act_mepc, SchedulerSeed)
        and ok_ep_act_mepc.seed.pc == 0x80003336
        and ok_ep_act_mepc.seed.root_pc == _OLD_ENTRY
    )
    assert (
        ok_ep_act_mepc.stage == st_ep_clear.name
        and f"stage={st_ep_clear.name}" in ok_ep_act_mepc.evidence
    )
    assert (
        call32(
            st_ep_clear,
            flag=1,
            from_ptr=1,
            to_ptr=0,
            sp_off=0,
            tcb=1,
            current=None,
            snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP),
        )
        == "scheduler-owner-inconsistent"
    )
    ok_ep_to1 = call32(
        st_ep_clear,
        flag=1,
        from_ptr=2,
        to_ptr=1,
        sp_off=0,
        tcb=1,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        current=1,
        snap=_snap(p32, st_ep_clear.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_ep_to1, SchedulerSeed)
        and ok_ep_to1.owner == "new"
        and ok_ep_to1.stage == st_ep_clear.name
    )
    ok_after_other = call32(
        st_after_load,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        snap=_snap(p32, st_after_load.pc, sp=_OLD_SP),
    )
    assert (
        isinstance(ok_after_other, SchedulerSeed)
        and ok_after_other.stage == st_after_load.name
    )
    ok_pop_other2 = call32(
        st_pop,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        snap=_snap(p32, st_pop.pc, sp=_NEW_SP),
    )
    assert (
        isinstance(ok_pop_other2, SchedulerSeed) and ok_pop_other2.stage == st_pop.name
    )

    # _riscv_resolve_context_switch: missing a0/a1 triggers is_from edge booleans, other/new high bounds & entry, full SeedFrame fields in entry & saving
    snap_sw_new_in = _snap(p32, st_sw_entry.pc, sp=_NEW_SP, regs={2: _NEW_SP + 8})
    snap_sw_new_in.registers.pop(10, None)
    snap_sw_new_in.registers.pop(11, None)
    ok_sw_new_no_a0 = call32(
        st_sw_entry,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        current=_NEW_ADDR,
        live_a0=None,
        live_a1=None,
        entry=_NEW_ENTRY | 1,
        snap=snap_sw_new_in,
    )
    assert (
        isinstance(ok_sw_new_no_a0, SchedulerSeed)
        and ok_sw_new_no_a0.owner == "new"
        and ok_sw_new_no_a0.seed.root_pc == _NEW_ENTRY
    )

    snap_post_new_in = _snap(
        p32, st_sw_post_store.pc, sp=_NEW_SP, regs={2: _NEW_SP + 8}
    )
    snap_post_new_in.registers.pop(10, None)
    snap_post_new_in.registers.pop(11, None)
    ok_post_new = call32(
        st_sw_post_store,
        tcb=_NEW_ADDR,
        t_sp=_NEW_SP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        current=_NEW_ADDR,
        live_a0=None,
        live_a1=None,
        entry=_NEW_ENTRY,
        snap=snap_post_new_in,
    )
    assert isinstance(ok_post_new, SchedulerSeed) and ok_post_new.owner == "new"

    snap_post_other = _snap(p32, st_sw_post_store.pc, sp=_OTHER_SP + 4)
    snap_post_other.registers.pop(10, None)
    snap_post_other.registers.pop(11, None)
    ok_post_other = call32(
        st_sw_post_store,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        current=_NEW_ADDR,
        live_a0=None,
        live_a1=None,
        snap=snap_post_other,
    )
    assert isinstance(ok_post_other, SchedulerSeed) and ok_post_other.owner == "other"

    assert (
        call32(
            st_sw_entry,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_SP,
            low=_OTHER_LOW,
            high=_OTHER_SP + 8,
            live_a0=_OLD_ADDR + _SP_OFFSET,
            live_a1=_NEW_ADDR + _SP_OFFSET,
        )
        == "saved-context-unreadable"
    )
    assert (
        call32(
            st_sw_post_store,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_SP,
            low=_OTHER_LOW,
            high=_OTHER_SP + 8,
            live_a0=_OLD_ADDR + _SP_OFFSET,
            live_a1=_NEW_ADDR + _SP_OFFSET,
            snap=_snap(p32, st_sw_post_store.pc, sp=_OLD_SP),
        )
        == "saved-context-unreadable"
    )
    assert (
        call32(
            st_sw_entry,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_SP + 4,
            high=_NEW_HIGH,
            entry=_NEW_ENTRY,
            live_a0=_OLD_ADDR + _SP_OFFSET,
            live_a1=_NEW_ADDR + _SP_OFFSET,
        )
        == "no-saved-context"
    )
    assert (
        call32(
            st_sw_entry,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_SP + 8,
            entry=_NEW_ENTRY,
            live_a0=_OLD_ADDR + _SP_OFFSET,
            live_a1=_NEW_ADDR + _SP_OFFSET,
        )
        == "saved-context-unreadable"
    )

    sw_loaded_pc = p32.switch_load_to_pc + 4
    st_sw_loaded = classify_riscv_stage(p32, sw_loaded_pc)
    assert (
        isinstance(st_sw_loaded, RiscvSchedulerStage)
        and st_sw_loaded.name == "context-switch-sp-loaded"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_SP,
            low=_OTHER_LOW,
            high=_OTHER_SP + 8,
            snap=_snap(p32, sw_loaded_pc, sp=_NEW_SP),
        )
        == "saved-context-unreadable"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_SP + 8,
            entry=_NEW_ENTRY,
            snap=_snap(p32, sw_loaded_pc, sp=_NEW_SP),
        )
        == "saved-context-unreadable"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_SP + 4,
            high=_NEW_HIGH,
            entry=_NEW_ENTRY,
            snap=_snap(p32, sw_loaded_pc, sp=_NEW_SP),
        )
        == "no-saved-context"
    )
    assert (
        call32(
            st_sw_loaded,
            tcb=_OTHER_ADDR,
            t_sp=_OTHER_SP,
            low=_OTHER_SP + 4,
            high=_OTHER_HIGH,
            snap=_snap(p32, sw_loaded_pc, sp=_NEW_SP),
        )
        == "no-saved-context"
    )

    ok_sw_entry_old = call32(
        st_sw_entry,
        entry=(_OLD_ENTRY | 2) | 1,
        live_a0=_OLD_ADDR + _SP_OFFSET,
        live_a1=_NEW_ADDR + _SP_OFFSET,
        snap=_snap(
            p32, st_sw_entry.pc, sp=_OLD_SP, regs={1: _OLD_LEAF + 3, 2: _OLD_SP + 12}
        ),
    )
    assert isinstance(ok_sw_entry_old, SchedulerSeed)
    assert (
        ok_sw_entry_old.seed.pc == _OLD_LEAF + 2
        and ok_sw_entry_old.seed.regs[2] == _OLD_SP
    )
    assert (
        ok_sw_entry_old.seed.source == "current"
        and ok_sw_entry_old.seed.root_pc == (_OLD_ENTRY | 2)
    )

    ok_sw_sav_old = call32(
        st_sw_sav,
        entry=(_OLD_ENTRY | 2) | 1,
        live_a0=_OLD_ADDR + _SP_OFFSET,
        live_a1=_NEW_ADDR + _SP_OFFSET,
        snap=_snap(
            p32, st_sw_sav.pc, sp=_OLD_SP, regs={1: _OLD_LEAF + 3, 2: _OLD_SP + 12}
        ),
    )
    assert isinstance(ok_sw_sav_old, SchedulerSeed)
    assert (
        ok_sw_sav_old.seed.root_pc == (_OLD_ENTRY | 2)
        and ok_sw_sav_old.seed.regs[2] == _OLD_SP + p32.frame_bytes
    )
    sw_sav_no_entry = call32(
        st_sw_sav,
        entry=None,
        live_a0=_OLD_ADDR + _SP_OFFSET,
        live_a1=_NEW_ADDR + _SP_OFFSET,
        snap=_snap(p32, st_sw_sav.pc, sp=_OLD_SP),
    )
    assert isinstance(sw_sav_no_entry, SchedulerSeed)
    assert sw_sav_no_entry.seed.root_pc is None

    # context-switch-sp-loaded valid other + entry & restore-window high bound
    ok_sw_loaded_other = call32(
        st_sw_loaded,
        tcb=_OTHER_ADDR,
        t_sp=_OTHER_SP,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        entry=_OTHER_ENTRY | 1,
        snap=_snap(p32, sw_loaded_pc, sp=_NEW_SP),
    )
    assert (
        isinstance(ok_sw_loaded_other, SchedulerSeed)
        and ok_sw_loaded_other.owner == "other"
        and ok_sw_loaded_other.seed.root_pc == _OTHER_ENTRY
    )
    assert (
        call32(
            st_after_load,
            tcb=_NEW_ADDR,
            t_sp=_NEW_SP,
            low=_NEW_LOW,
            high=_NEW_SP + 8,
            snap=_snap(p32, st_after_load.pc, sp=_NEW_SP),
        )
        == "scheduler-frame-outside-task-stack"
    )


def test_build_riscv_stage_seed_supports_riscv64_fpu_stages():
    elf = _build_rtt_elf(xlen=64, epc_mode="stacked-epc", fpu_reg_size=8)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.frame_bytes == 512 and profile.fpu_bytes == 256
    assert profile.switch_int_alloc_pc is not None
    assert profile.trap_int_alloc_pc is not None
    assert profile.exit_int_pop_pc is not None
    assert profile.exit_fpu_pop_pc is not None
    switch_int_alloc_pc = profile.switch_int_alloc_pc
    trap_int_alloc_pc = profile.trap_int_alloc_pc
    exit_int_pop_pc = profile.exit_int_pop_pc
    exit_fpu_pop_pc = profile.exit_fpu_pop_pc
    sel = StackContextSelection("riscv64", "riscv", RISCV64_FPU_D, "ok")
    ctx = sel.context
    assert ctx is not None
    mem = _Mem(8)
    mem.write_frame(_OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=ctx.fill_word)
    mem.write_frame(
        _NEW_SP, epc=_NEW_ENTRY, ra=_THREAD_EXIT, fill=ctx.fill_word, unstarted=True
    )
    mem.write_frame(
        _OTHER_SP, epc=_OTHER_ENTRY + 8, ra=_THREAD_EXIT, fill=ctx.fill_word
    )

    def _seed(pc, **overrides):
        stage = classify_riscv_stage(profile, pc)
        assert not isinstance(stage, str) and stage is not None
        args = {
            "flag_value": 0,
            "from_ptr": 0,
            "to_ptr": 0,
            "sp_offset": _SP_OFFSET,
            "thread_addr": _OLD_ADDR,
            "thread_sp": _OLD_SP,
            "thread_entry": _OLD_ENTRY,
            "current_addr": _NEW_ADDR,
            "low": _OLD_LOW,
            "high": _OLD_HIGH,
            "endian": "little",
            "read": mem.read,
            "snapshot": _snap(profile, pc, sp=_OLD_SP),
            "nest_count": 0,
        }
        args.update(overrides)
        return stage, build_riscv_stage_seed(profile, sel, stage, **args)

    old_caller_sp = _OLD_SP + profile.frame_bytes
    fpu_live_sp = old_caller_sp - profile.fpu_bytes

    # switch-to-entry / switch-to-sp-loaded
    for pc, sp_val in (
        (profile.switch_to_start, _IRQ_SP),
        (profile.switch_to_start + 4, _NEW_SP),
    ):
        _stage, out = _seed(
            pc,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=_NEW_ENTRY,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snapshot=_snap(
                profile,
                pc,
                sp=sp_val,
                regs={10: _NEW_ADDR + _SP_OFFSET},
            ),
        )
        assert isinstance(out, SchedulerSeed), out
        assert out.owner == "new" and out.seed.source == "unstarted"
        assert out.stage == _stage.name
        assert out.seed.pc == _NEW_ENTRY
        assert out.seed.sp == _NEW_SP + profile.frame_bytes
        assert out.seed.root_pc == _NEW_ENTRY

    # context-switch-entry and context-switch-fpu-saving
    entry_regs = {
        1: _OLD_LEAF + 8,
        10: _OLD_ADDR + _SP_OFFSET,
        11: _NEW_ADDR + _SP_OFFSET,
    }
    stage, res_entry = _seed(
        profile.switch_start,
        snapshot=_snap(
            profile, profile.switch_start, sp=old_caller_sp, regs=entry_regs
        ),
        thread_sp=old_caller_sp,
    )
    assert stage.name == "context-switch-entry"
    assert isinstance(res_entry, SchedulerSeed), res_entry
    assert res_entry.owner == "old" and res_entry.seed.pc == _OLD_LEAF + 8
    assert res_entry.seed.sp == old_caller_sp
    assert res_entry.stage == "context-switch-entry"
    assert res_entry.seed.root_pc == _OLD_ENTRY

    fpu_old_snap = _snap(
        profile, profile.switch_start + 4, sp=fpu_live_sp, regs=entry_regs
    )
    for pc in (profile.switch_start + 4, switch_int_alloc_pc):
        stage, res_fpu_old = _seed(
            pc,
            snapshot=fpu_old_snap,
            thread_sp=old_caller_sp,
        )
        assert stage.name == "context-switch-fpu-saving"
        assert isinstance(res_fpu_old, SchedulerSeed), res_fpu_old
        assert res_fpu_old.owner == "old"
        assert res_fpu_old.stage == "context-switch-fpu-saving"
        assert res_fpu_old.seed.pc == _OLD_LEAF + 8
        assert res_fpu_old.seed.sp == old_caller_sp
        assert res_fpu_old.seed.regs[2] == old_caller_sp
        assert res_fpu_old.seed.regs[5] == fpu_old_snap.registers[5]
        assert res_fpu_old.seed.root_pc == _OLD_ENTRY
        assert res_fpu_old.seed.source == "current"

    _stage, res_fpu_no_entry = _seed(
        profile.switch_start + 4,
        thread_entry=None,
        snapshot=fpu_old_snap,
        thread_sp=old_caller_sp,
    )
    assert isinstance(res_fpu_no_entry, SchedulerSeed)
    assert res_fpu_no_entry.seed.root_pc is None

    _stage, res_fpu_odd_entry = _seed(
        profile.switch_start + 4,
        thread_entry=_OLD_ENTRY + 2,
        snapshot=fpu_old_snap,
        thread_sp=old_caller_sp,
    )
    assert isinstance(res_fpu_odd_entry, SchedulerSeed)
    assert res_fpu_odd_entry.seed.root_pc == _OLD_ENTRY + 2

    stage_new, res_fpu_new = _seed(
        profile.switch_start + 4,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(
            profile,
            profile.switch_start + 4,
            sp=fpu_live_sp,
            regs=entry_regs,
        ),
    )
    assert stage_new.name == "context-switch-fpu-saving"
    assert isinstance(res_fpu_new, SchedulerSeed)
    assert res_fpu_new.owner == "new" and res_fpu_new.seed.source == "unstarted"
    assert res_fpu_new.seed.pc == _NEW_ENTRY
    assert res_fpu_new.seed.sp == _NEW_SP + profile.frame_bytes

    stage_other, res_fpu_other = _seed(
        profile.switch_start + 4,
        thread_addr=_OTHER_ADDR,
        thread_sp=_OTHER_SP,
        thread_entry=_OTHER_ENTRY,
        current_addr=_NEW_ADDR,
        low=_OTHER_LOW,
        high=_OTHER_HIGH,
        snapshot=_snap(
            profile,
            profile.switch_start + 4,
            sp=fpu_live_sp,
            regs=entry_regs,
        ),
    )
    assert stage_other.name == "context-switch-fpu-saving"
    assert isinstance(res_fpu_other, SchedulerSeed)
    assert res_fpu_other.owner == "other"
    assert res_fpu_other.stage == "context-switch-fpu-saving"
    assert res_fpu_other.seed.pc == _OTHER_ENTRY + 8
    assert res_fpu_other.seed.sp == _OTHER_SP + profile.frame_bytes

    # context-switch-saving and context-switch-sp-loaded
    stage_sav, res_sav = _seed(
        profile.switch_load_to_pc,
        thread_sp=_OLD_SP,
        snapshot=_snap(
            profile, profile.switch_load_to_pc, sp=_OLD_SP, subset_only=True
        ),
        live_a0=0x80,
        live_a1=_NEW_ADDR + _SP_OFFSET,
    )
    assert stage_sav.name == "context-switch-saving"
    assert isinstance(res_sav, SchedulerSeed), res_sav
    assert res_sav.owner == "old" and res_sav.seed.pc == _OLD_ENTRY + 12
    assert res_sav.seed.sp == old_caller_sp

    stage_loaded, res_loaded = _seed(
        profile.switch_load_to_pc + 4,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(profile, profile.switch_load_to_pc + 4, sp=_NEW_SP),
    )
    assert stage_loaded.name == "context-switch-sp-loaded"
    assert isinstance(res_loaded, SchedulerSeed)
    assert res_loaded.owner == "new" and res_loaded.seed.source == "unstarted"
    assert res_loaded.seed.sp == _NEW_SP + profile.frame_bytes

    # trap-prologue-fpu-saving and trap-prologue-saving
    fpu_mepc = _OLD_LEAF + 0xA
    trap_fpu_snap = _snap(
        profile,
        profile.trap_start + 4,
        sp=fpu_live_sp,
        mepc=fpu_mepc,
    )
    for pc in (profile.trap_start + 4, trap_int_alloc_pc):
        stage_tr, res_tr = _seed(
            pc,
            current_addr=_OLD_ADDR,
            snapshot=trap_fpu_snap,
        )
        assert stage_tr.name == "trap-prologue-fpu-saving"
        assert isinstance(res_tr, SchedulerSeed), res_tr
        assert res_tr.owner == "old" and res_tr.stage == "trap-prologue-fpu-saving"
        assert res_tr.seed.pc == fpu_mepc
        assert res_tr.seed.sp == old_caller_sp
        assert res_tr.seed.regs[2] == old_caller_sp
        assert res_tr.seed.regs[5] == trap_fpu_snap.registers[5]
        assert res_tr.seed.root_pc == _OLD_ENTRY
        assert res_tr.seed.source == "current"
        assert "stage=trap-prologue-fpu-saving" in res_tr.evidence
        assert res_tr.fault is None

    _stage, res_tr_no_entry = _seed(
        profile.trap_start + 4,
        current_addr=_OLD_ADDR,
        thread_entry=None,
        snapshot=trap_fpu_snap,
    )
    assert isinstance(res_tr_no_entry, SchedulerSeed)
    assert res_tr_no_entry.seed.root_pc is None
    _stage, res_tr_odd_entry = _seed(
        profile.trap_start + 4,
        current_addr=_OLD_ADDR,
        thread_entry=_OLD_ENTRY + 2,
        snapshot=trap_fpu_snap,
    )
    assert isinstance(res_tr_odd_entry, SchedulerSeed)
    assert res_tr_odd_entry.seed.root_pc == _OLD_ENTRY + 2

    sync_snap = replace(
        _snap(
            profile,
            profile.trap_start + 4,
            sp=fpu_live_sp,
            mepc=fpu_mepc,
            mcause=2,
        ),
        mtval=0x1234,
    )
    sync_stage, sync_seed = _seed(
        profile.trap_start + 4,
        current_addr=_OLD_ADDR,
        snapshot=sync_snap,
    )
    assert sync_stage.name == "trap-prologue-fpu-saving"
    assert isinstance(sync_seed, SchedulerSeed), sync_seed
    assert sync_seed.fault is not None
    assert sync_seed.fault.fault == "Exception:IllegalInstruction"
    assert f"mepc={fpu_mepc & ((1 << 64) - 1):#x}" in sync_seed.fault.evidence
    assert "mtval=0x1234" in sync_seed.fault.evidence

    # 64-bit interrupt cause code >= 16 requires xlen=64 in the guard call.
    stage_xlen, res_xlen = _seed(
        profile.trap_start + 4,
        current_addr=_OLD_ADDR,
        snapshot=_snap(
            profile,
            profile.trap_start + 4,
            sp=fpu_live_sp,
            mepc=fpu_mepc,
            mcause=(1 << 63) | 24,
        ),
    )
    assert stage_xlen.name == "trap-prologue-fpu-saving"
    assert isinstance(res_xlen, SchedulerSeed), res_xlen

    stage_tr_entry, res_tr_entry = _seed(
        profile.trap_start,
        current_addr=_OLD_ADDR,
        snapshot=_snap(
            profile,
            profile.trap_start,
            sp=_OLD_SP,
            mepc=fpu_mepc,
            mcause=(1 << 63) | 24,
        ),
    )
    assert stage_tr_entry.name == "trap-entry"
    assert isinstance(res_tr_entry, SchedulerSeed), res_tr_entry

    stage_sav_tr, res_sav_tr = _seed(
        trap_int_alloc_pc + 4,
        current_addr=_OLD_ADDR,
        snapshot=_snap(
            profile,
            trap_int_alloc_pc + 4,
            sp=_OLD_SP,
            mepc=_OLD_LEAF + 8,
            mcause=(1 << 63) | 24,
        ),
    )
    assert stage_sav_tr.name == "trap-prologue-saving"
    assert isinstance(res_sav_tr, SchedulerSeed), res_sav_tr
    assert res_sav_tr.owner == "old" and res_sav_tr.seed.sp == old_caller_sp
    assert res_sav_tr.seed.pc == _OLD_LEAF + 8
    assert res_sav_tr.stage == "trap-prologue-saving"

    # trap epilogue restore and restore-window
    stage_ep, res_ep = _seed(
        profile.trap_mv_sp_pc,
        current_addr=_OLD_ADDR,
        snapshot=_snap(
            profile,
            profile.trap_mv_sp_pc,
            sp=_IRQ_SP,
            mepc=_OLD_LEAF + 8,
            regs={8: _OLD_SP},
        ),
    )
    assert stage_ep.name == "trap-epilogue-before-switch-store"
    assert isinstance(res_ep, SchedulerSeed), res_ep
    assert res_ep.owner == "old" and res_ep.seed.pc == _OLD_LEAF + 8
    assert res_ep.seed.sp == old_caller_sp

    stage_win, res_win = _seed(
        profile.exit_start + 4,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(
            profile,
            profile.exit_start + 4,
            sp=_NEW_SP,
            mepc=_NEW_ENTRY,
        ),
    )
    assert stage_win.name == "restore-window"
    assert isinstance(res_win, SchedulerSeed), res_win
    assert res_win.owner == "new" and res_win.seed.source == "unstarted"
    assert res_win.seed.sp == _NEW_SP + profile.frame_bytes

    # restore-fpu-window (unstarted, current, and entry-less roots)
    restored_sp = _NEW_SP + profile.frame_bytes
    fpu_restore_sp = restored_sp - profile.fpu_bytes
    fill_regs = dict.fromkeys((5, 6, 7, 8, 9, *range(18, 28)), ctx.fill_word)
    restore_mepc = _NEW_ENTRY + 0xA
    for pc in (exit_int_pop_pc + 4, exit_fpu_pop_pc):
        stage_rf, res_rf = _seed(
            pc,
            thread_addr=_NEW_ADDR,
            thread_sp=_NEW_SP,
            thread_entry=restore_mepc,
            current_addr=_NEW_ADDR,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            snapshot=_snap(
                profile,
                pc,
                sp=fpu_restore_sp,
                mepc=restore_mepc,
                regs=fill_regs,
            ),
        )
        assert stage_rf.name == "restore-fpu-window"
        assert isinstance(res_rf, SchedulerSeed), res_rf
        assert res_rf.owner == "new" and res_rf.stage == "restore-fpu-window"
        assert res_rf.seed.source == "unstarted"
        assert res_rf.seed.pc == restore_mepc
        assert res_rf.seed.sp == restored_sp
        assert res_rf.seed.regs[2] == restored_sp
        assert res_rf.seed.root_pc == restore_mepc
        assert "stage=restore-fpu-window" in res_rf.evidence

    # Entry with a set bit 1 must not be cleared by the alignment mask.
    stage_rf_bit1, res_rf_bit1 = _seed(
        exit_fpu_pop_pc,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY + 2,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(
            profile,
            exit_fpu_pop_pc,
            sp=fpu_restore_sp,
            mepc=_NEW_ENTRY,
            regs=fill_regs,
        ),
    )
    assert stage_rf_bit1.name == "restore-fpu-window"
    assert isinstance(res_rf_bit1, SchedulerSeed)
    assert res_rf_bit1.seed.source == "current"
    assert res_rf_bit1.seed.root_pc == _NEW_ENTRY + 2

    stage_rf_cur, res_rf_cur = _seed(
        exit_fpu_pop_pc,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(
            profile,
            exit_fpu_pop_pc,
            sp=fpu_restore_sp,
            mepc=_NEW_LEAF + 8,
        ),
    )
    assert stage_rf_cur.name == "restore-fpu-window"
    assert isinstance(res_rf_cur, SchedulerSeed)
    assert res_rf_cur.seed.source == "current"
    assert res_rf_cur.seed.pc == _NEW_LEAF + 8
    assert res_rf_cur.seed.root_pc == _NEW_ENTRY

    stage_no_entry, res_no_entry = _seed(
        exit_fpu_pop_pc,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=None,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(
            profile,
            exit_fpu_pop_pc,
            sp=fpu_restore_sp,
            mepc=_NEW_LEAF + 8,
        ),
    )
    assert stage_no_entry.name == "restore-fpu-window"
    assert isinstance(res_no_entry, SchedulerSeed)
    assert res_no_entry.seed.source == "current"
    assert res_no_entry.seed.root_pc is None

    # restore-sp-popped on the FPU profile
    stage_pop, res_pop = _seed(
        profile.exit_mret_pc,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        snapshot=_snap(
            profile,
            profile.exit_mret_pc,
            sp=restored_sp,
            mepc=_NEW_ENTRY,
            regs=fill_regs,
        ),
    )
    assert stage_pop.name == "restore-sp-popped"
    assert isinstance(res_pop, SchedulerSeed)
    assert res_pop.owner == "new" and res_pop.seed.source == "unstarted"
    assert res_pop.seed.pc == _NEW_ENTRY and res_pop.seed.sp == restored_sp

    # Fine-grained fail-closed branches for the new FPU stages.
    fpu_pc = profile.switch_start + 4
    assert _seed(fpu_pc, flag_value=1)[1] == "scheduler-transition-unproven"
    assert _seed(fpu_pc, current_addr=None)[1] == "scheduler-owner-inconsistent"
    assert (
        _seed(
            fpu_pc,
            snapshot=_snap(
                profile,
                fpu_pc,
                sp=fpu_live_sp,
                regs={**entry_regs, 10: _OLD_ADDR + _SP_OFFSET, 11: _OLD_ADDR},
            ),
        )[1]
        == "scheduler-owner-inconsistent"
    )
    same_ptrs = {**entry_regs, 10: _NEW_ADDR + _SP_OFFSET}
    assert (
        _seed(
            fpu_pc,
            snapshot=_snap(profile, fpu_pc, sp=fpu_live_sp, regs=same_ptrs),
        )[1]
        == "scheduler-owner-inconsistent"
    )
    assert (
        _seed(
            fpu_pc,
            snapshot=_snap(
                profile,
                fpu_pc,
                sp=_OLD_HIGH,
                regs=entry_regs,
            ),
        )[1]
        == "scheduler-frame-outside-task-stack"
    )
    missing_regs = _snap(profile, fpu_pc, sp=fpu_live_sp, regs=entry_regs)
    missing_regs.registers.pop(18)
    assert _seed(fpu_pc, snapshot=missing_regs)[1] == "live-registers-unavailable"
    zero_ra = _snap(profile, fpu_pc, sp=fpu_live_sp, regs={**entry_regs, 1: 0})
    assert _seed(fpu_pc, snapshot=zero_ra)[1] == "scheduler-save-window-inconsistent"
    no_a0 = _snap(
        profile,
        fpu_pc,
        sp=fpu_live_sp,
        regs={1: _OLD_LEAF + 8, 11: _NEW_ADDR + _SP_OFFSET},
    )
    no_a0.registers.pop(10)
    assert _seed(fpu_pc, snapshot=no_a0)[1] == "live-registers-unavailable"

    tr_pc = profile.trap_start + 4
    assert _seed(tr_pc, flag_value=1)[1] == "scheduler-transition-unproven"
    assert _seed(tr_pc, current_addr=None)[1] == "scheduler-owner-inconsistent"
    _stage, other_tr = _seed(
        tr_pc,
        current_addr=_NEW_ADDR,
        thread_sp=_OLD_SP,
        snapshot=_snap(profile, tr_pc, sp=fpu_live_sp, mepc=_OLD_LEAF + 8),
    )
    assert isinstance(other_tr, SchedulerSeed) and other_tr.owner == "other"
    assert other_tr.seed.pc == _OLD_LEAF + 8
    assert (
        _seed(
            tr_pc,
            current_addr=_OLD_ADDR,
            snapshot=_snap(profile, tr_pc, sp=_OLD_HIGH, mepc=_OLD_LEAF + 8),
        )[1]
        == "scheduler-frame-outside-task-stack"
    )
    assert (
        _seed(
            tr_pc,
            current_addr=_OLD_ADDR,
            snapshot=_snap(profile, tr_pc, sp=fpu_live_sp, mepc=0),
        )[1]
        == "exception-context-unproven"
    )
    assert (
        _seed(
            tr_pc,
            current_addr=_OLD_ADDR,
            snapshot=_snap(profile, tr_pc, sp=fpu_live_sp, mepc=_OLD_LEAF + 9),
        )[1]
        == "exception-context-unproven"
    )
    assert (
        _seed(
            tr_pc,
            current_addr=_OLD_ADDR,
            snapshot=_snap(
                profile,
                tr_pc,
                sp=fpu_live_sp,
                mepc=_OLD_LEAF + 8,
                mcause=11,
            ),
        )[1]
        == "scheduler-transition-unproven"
    )
    tr_missing = _snap(profile, tr_pc, sp=fpu_live_sp, mepc=_OLD_LEAF + 8)
    tr_missing.registers.pop(18)
    assert (
        _seed(tr_pc, current_addr=_OLD_ADDR, snapshot=tr_missing)[1]
        == "live-registers-unavailable"
    )

    rf_pc = exit_fpu_pop_pc
    rf_defaults = {
        "thread_addr": _NEW_ADDR,
        "thread_sp": _NEW_SP,
        "thread_entry": _NEW_ENTRY,
        "current_addr": _NEW_ADDR,
        "low": _NEW_LOW,
        "high": _NEW_HIGH,
    }
    assert (
        _seed(
            rf_pc,
            **{**rf_defaults, "current_addr": None},
            snapshot=_snap(profile, rf_pc, sp=fpu_restore_sp, mepc=_NEW_ENTRY),
        )[1]
        == "scheduler-owner-inconsistent"
    )
    _stage, rf_other = _seed(
        rf_pc,
        **{
            **rf_defaults,
            "thread_addr": _OTHER_ADDR,
            "thread_sp": _OTHER_SP,
            "low": _OTHER_LOW,
            "high": _OTHER_HIGH,
        },
        snapshot=_snap(
            profile,
            rf_pc,
            sp=_OTHER_SP,
            mepc=_OTHER_ENTRY + 8,
            mstatus=MSTATUS_MPP_MACHINE,
        ),
    )
    assert isinstance(rf_other, SchedulerSeed) and rf_other.owner == "other"
    assert rf_other.seed.pc == _OTHER_ENTRY + 8
    assert (
        _seed(
            rf_pc,
            **rf_defaults,
            snapshot=_snap(
                profile, rf_pc, sp=fpu_restore_sp, mepc=_NEW_ENTRY, mstatus=0
            ),
        )[1]
        == "unsupported-exception-model"
    )
    assert (
        _seed(
            rf_pc,
            **rf_defaults,
            snapshot=_snap(profile, rf_pc, sp=_NEW_HIGH, mepc=_NEW_ENTRY),
        )[1]
        == "scheduler-psp-inconsistent"
    )
    assert (
        _seed(
            rf_pc,
            **rf_defaults,
            snapshot=_snap(profile, rf_pc, sp=fpu_restore_sp, mepc=0),
        )[1]
        == "exception-context-unproven"
    )
    assert (
        _seed(
            rf_pc,
            **rf_defaults,
            snapshot=_snap(profile, rf_pc, sp=fpu_restore_sp, mepc=_NEW_ENTRY + 1),
        )[1]
        == "exception-context-unproven"
    )
    rf_missing = _snap(profile, rf_pc, sp=fpu_restore_sp, mepc=_NEW_ENTRY)
    rf_missing.registers.pop(18)
    assert (
        _seed(rf_pc, **rf_defaults, snapshot=rf_missing)[1]
        == "live-registers-unavailable"
    )

    # Trap epilogue with flag=1 requires nonzero from_ptr matching the current thread.
    ep_stage = classify_riscv_stage(profile, profile.trap_mv_sp_pc)
    assert isinstance(ep_stage, RiscvSchedulerStage)
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            ep_stage,
            flag_value=1,
            from_ptr=0,
            to_ptr=_NEW_ADDR + _SP_OFFSET,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, profile.trap_mv_sp_pc, sp=_IRQ_SP),
            nest_count=0,
        )
        == "scheduler-owner-inconsistent"
    )

    # FPU profile and context must agree.
    assert (
        _seed(
            fpu_pc,
            snapshot=_snap(profile, fpu_pc, sp=fpu_live_sp, regs=entry_regs),
        )[0].name
        == "context-switch-fpu-saving"
    )
    integer_stage = classify_riscv_stage(profile, fpu_pc)
    assert isinstance(integer_stage, RiscvSchedulerStage)
    integer_sel = StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok")
    assert (
        build_riscv_stage_seed(
            profile,
            integer_sel,
            integer_stage,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=_OLD_SP,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(profile, fpu_pc, sp=fpu_live_sp, regs=entry_regs),
        )
        == "scheduler-profile-unsupported-image"
    )


def test_build_riscv_stage_seed_deferred_mepc_fpu_nest_limits():
    elf = _build_rtt_elf(xlen=32, epc_mode="deferred-mepc", fpu_reg_size=4)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.frame_bytes == 256 and profile.fpu_bytes == 128
    live_context = replace(RISCV32_FPU_S, validation="live")
    sel = StackContextSelection("riscv32", "riscv", live_context, "ok")
    mem = _Mem(4)
    mem.write_frame(
        _OLD_SP, epc=_OLD_LEAF + 8, ra=_OLD_ENTRY + 12, fill=live_context.fill_word
    )
    mem.write_frame(
        _NEW_SP,
        epc=_NEW_ENTRY,
        ra=_THREAD_EXIT,
        fill=live_context.fill_word,
        unstarted=True,
    )

    trap_pc = profile.trap_start + 4
    trap_stage = classify_riscv_stage(profile, trap_pc)
    assert not isinstance(trap_stage, str) and trap_stage is not None
    assert trap_stage.name == "trap-prologue-fpu-saving"
    old_caller = _OLD_SP + profile.frame_bytes
    trap_snap = _snap(
        profile, trap_pc, sp=old_caller - profile.fpu_bytes, mepc=_OLD_LEAF + 8
    )
    common = {
        "flag_value": 0,
        "from_ptr": 0,
        "to_ptr": 0,
        "sp_offset": _SP_OFFSET,
        "thread_addr": _OLD_ADDR,
        "thread_sp": old_caller,
        "thread_entry": _OLD_ENTRY,
        "current_addr": _OLD_ADDR,
        "low": _OLD_LOW,
        "high": _OLD_HIGH,
        "endian": "little",
        "read": mem.read,
        "snapshot": trap_snap,
    }
    assert (
        build_riscv_stage_seed(profile, sel, trap_stage, **common, nest_count=None)
        == "exception-context-unproven"
    )
    assert (
        build_riscv_stage_seed(profile, sel, trap_stage, **common, nest_count=1)
        == "nested-trap-epc-unproven"
    )
    nested_ok = build_riscv_stage_seed(profile, sel, trap_stage, **common, nest_count=0)
    assert isinstance(nested_ok, SchedulerSeed)
    assert nested_ok.seed.sp == old_caller and nested_ok.seed.pc == _OLD_LEAF + 8

    spurious_pcs = sorted(
        pc
        for pc, stage in profile.stages.items()
        if stage.name == "restore-fpu-window" and stage.function == "spurious_interrupt"
    )
    assert spurious_pcs
    spurious_pc = spurious_pcs[0]
    spurious_stage = classify_riscv_stage(profile, spurious_pc)
    assert not isinstance(spurious_stage, str) and spurious_stage is not None
    restored_sp = _NEW_SP + profile.frame_bytes
    spurious_snap = _snap(
        profile,
        spurious_pc,
        sp=restored_sp - profile.fpu_bytes,
        mepc=_NEW_ENTRY,
        regs=dict.fromkeys((5, 6, 7, 8, 9, *range(18, 28)), live_context.fill_word),
    )
    spurious_common = {
        "flag_value": 0,
        "from_ptr": 0,
        "to_ptr": 0,
        "sp_offset": _SP_OFFSET,
        "thread_addr": _NEW_ADDR,
        "thread_sp": _NEW_SP,
        "thread_entry": _NEW_ENTRY,
        "current_addr": _NEW_ADDR,
        "low": _NEW_LOW,
        "high": _NEW_HIGH,
        "endian": "little",
        "read": mem.read,
        "snapshot": spurious_snap,
    }
    assert (
        build_riscv_stage_seed(
            profile, sel, spurious_stage, **spurious_common, nest_count=None
        )
        == "exception-context-unproven"
    )
    assert (
        build_riscv_stage_seed(
            profile, sel, spurious_stage, **spurious_common, nest_count=1
        )
        == "nested-trap-epc-unproven"
    )
    spurious_seed = build_riscv_stage_seed(
        profile, sel, spurious_stage, **spurious_common, nest_count=0
    )
    assert isinstance(spurious_seed, SchedulerSeed)
    assert spurious_seed.owner == "new"
    assert spurious_seed.seed.source == "unstarted"
    assert spurious_seed.seed.sp == restored_sp
    assert spurious_seed.seed.pc == _NEW_ENTRY

    # trap-entry/dispatch nest handling and xlen64 guard
    trap_entry_stage = classify_riscv_stage(profile, profile.trap_start)
    assert not isinstance(trap_entry_stage, str) and trap_entry_stage is not None
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            trap_entry_stage,
            **{**common, "current_addr": _OLD_ADDR},
            nest_count=1,
        )
        == "nested-trap-epc-unproven"
    )
    dispatch_pc = profile.trap_call_start
    dispatch_stage = classify_riscv_stage(profile, dispatch_pc)
    assert not isinstance(dispatch_stage, str) and dispatch_stage is not None
    dispatch_seed = build_riscv_stage_seed(
        profile,
        sel,
        dispatch_stage,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=old_caller,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(profile, dispatch_pc, sp=_IRQ_SP, mepc=_OLD_LEAF + 8),
        nest_count=1,
        irq_bounds=(_IRQ_LOW, _IRQ_HIGH),
    )
    assert isinstance(dispatch_seed, SchedulerSeed), dispatch_seed

    # epc_override wins over the frame's saved epc; zero override fails closed.
    epilogue_pc = profile.trap_mv_sp_pc
    epilogue_stage = classify_riscv_stage(profile, epilogue_pc)
    assert not isinstance(epilogue_stage, str) and epilogue_stage is not None
    override_mepc = _OLD_LEAF + 0x24
    epilogue_seed = build_riscv_stage_seed(
        profile,
        sel,
        epilogue_stage,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=old_caller,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile,
            epilogue_pc,
            sp=_IRQ_SP,
            mepc=override_mepc,
            regs={8: _OLD_SP},
        ),
        nest_count=0,
    )
    assert isinstance(epilogue_seed, SchedulerSeed), epilogue_seed
    assert epilogue_seed.seed.pc == override_mepc
    assert (
        build_riscv_stage_seed(
            profile,
            sel,
            epilogue_stage,
            flag_value=0,
            from_ptr=0,
            to_ptr=0,
            sp_offset=_SP_OFFSET,
            thread_addr=_OLD_ADDR,
            thread_sp=old_caller,
            thread_entry=_OLD_ENTRY,
            current_addr=_OLD_ADDR,
            low=_OLD_LOW,
            high=_OLD_HIGH,
            endian="little",
            read=mem.read,
            snapshot=_snap(
                profile,
                epilogue_pc,
                sp=_IRQ_SP,
                mepc=0,
                regs={8: _OLD_SP},
            ),
            nest_count=0,
        )
        == "exception-context-unproven"
    )

    # Optionally-1-bit-mismatched epc must not be classified as unstarted.
    bit1_frame = _OLD_SP + 0x80
    mem.write_frame(
        bit1_frame,
        epc=_OLD_ENTRY + 2,
        ra=_THREAD_EXIT,
        fill=live_context.fill_word,
        unstarted=True,
    )
    bit1_seed = build_riscv_stage_seed(
        profile,
        sel,
        epilogue_stage,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=old_caller,
        thread_entry=_OLD_ENTRY,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile,
            epilogue_pc,
            sp=_IRQ_SP,
            mepc=_OLD_ENTRY + 2,
            regs={8: bit1_frame},
        ),
        nest_count=0,
    )
    assert isinstance(bit1_seed, SchedulerSeed), bit1_seed
    assert bit1_seed.seed.source == "saved"
    assert bit1_seed.seed.pc == _OLD_ENTRY + 2

    # Unstarted match with a set bit 1 entry keeps its aligned root PC.
    bit1_entry = _OLD_ENTRY + 2
    mem.write_frame(
        bit1_frame,
        epc=bit1_entry,
        ra=_THREAD_EXIT,
        fill=live_context.fill_word,
        unstarted=True,
    )
    bit1_unstarted = build_riscv_stage_seed(
        profile,
        sel,
        epilogue_stage,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_OLD_ADDR,
        thread_sp=old_caller,
        thread_entry=bit1_entry,
        current_addr=_OLD_ADDR,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile,
            epilogue_pc,
            sp=_IRQ_SP,
            mepc=bit1_entry,
            regs={8: bit1_frame},
        ),
        nest_count=0,
    )
    assert isinstance(bit1_unstarted, SchedulerSeed)
    assert bit1_unstarted.seed.source == "unstarted"
    assert bit1_unstarted.seed.root_pc == bit1_entry

    assert profile.spurious_mret_pc is not None
    mret_stage = classify_riscv_stage(profile, profile.spurious_mret_pc)
    assert not isinstance(mret_stage, str) and mret_stage is not None
    mret_seed = build_riscv_stage_seed(
        profile,
        sel,
        mret_stage,
        flag_value=0,
        from_ptr=0,
        to_ptr=0,
        sp_offset=_SP_OFFSET,
        thread_addr=_NEW_ADDR,
        thread_sp=_NEW_SP,
        thread_entry=_NEW_ENTRY,
        current_addr=_NEW_ADDR,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        endian="little",
        read=mem.read,
        snapshot=_snap(
            profile,
            profile.spurious_mret_pc,
            sp=restored_sp,
            mepc=_NEW_ENTRY,
            regs=dict.fromkeys((5, 6, 7, 8, 9, *range(18, 28)), live_context.fill_word),
        ),
        nest_count=0,
    )
    assert isinstance(mret_seed, SchedulerSeed)
    assert mret_seed.owner == "new" and mret_seed.seed.source == "unstarted"
    assert mret_seed.seed.sp == restored_sp
