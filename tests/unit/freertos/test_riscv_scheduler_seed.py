"""Unit tests for FreeRTOS RISC-V scheduler/trap seed construction and GDB bridge."""

from __future__ import annotations

import struct
from types import SimpleNamespace

import pytest

import freertos.backtrace.unwind_context as unwind_context
import freertos.backtrace.unwind_gdb as bridge
from core.backtrace.scheduler_seed import SchedulerSeed
from core.backtrace.unwind import SeedFrame, UnwindMetadata
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.backtrace.unwind_riscv import (
    MCAUSE_EXC_ECALL_M,
    MSTATUS_MPP_MACHINE,
    RiscvSnapshot,
)
from core.elf import EM_RISCV, SHF_EXECINSTR, CodeSymbol, ElfImage, ElfSection
from core.stack_frame_parser import StackContextSelection
from freertos.adapter import FreeRtosTask
from freertos.backtrace.riscv_scheduler_switch import (
    build_riscv_profile,
    classify_riscv_stage,
)
from freertos.backtrace.scheduler_seed_riscv import (
    build_riscv_stage_seed,
)
from freertos.backtrace.unwind import RISCV32_INTEGER, RISCV64_INTEGER
from freertos.layout import FreeRtosConfig, build_layout
from tests.unit.core.oracle_support import attributes_blob

_TEXT_BASE = 0x80001000
_TCB_PTR = 0x80010000
_CRIT_PTR = 0x80010004
_ISR_TOP = 0x80010008
_CRIT_VAL = 0x8001000C
_READY_LISTS = 0x80010020
_APP_EXC_ADDR = 0x80000F00
_TASK_ENTRY_PC = 0x80001020
_TASK_LEAF_PC = 0x80001060
_EXIT_PC = 0x800010A0

_OLD_TCB = 0x80011000
_OLD_LOW = 0x80011100
_OLD_HIGH = 0x80011900
_OLD_TOP = 0x80011500

_NEW_TCB = 0x80012000
_NEW_LOW = 0x80012100
_NEW_HIGH = 0x80012900
_NEW_TOP = 0x80012500

_ISR_LOW = 0x8001E000
_ISR_HIGH = 0x8001F000
_ISR_SP = 0x8001EFE0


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


def _la(
    words: list[int], base: int, reg: int, target: int, load_fn: int | None
) -> None:
    pc = base + len(words) * 4
    delta = target - pc
    hi = (delta + 0x800) & ~0xFFF
    lo = delta - hi
    words.append(_enc_u(23, reg, hi))
    if load_fn is None:
        words.append(_enc_i(19, reg, 0, reg, lo))
    else:
        words.append(_enc_i(3, reg, load_fn, reg, lo))


def _build_rv_elf(xlen: int = 32) -> ElfImage:
    word = xlen // 8
    fn = 3 if word == 8 else 2
    frame_bytes = 31 * word
    text = bytearray(0x2000)

    def _emit(offset: int, words: list[int]) -> int:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return offset + len(words) * 4

    sf_off = 0x100
    sf_base = _TEXT_BASE + sf_off
    sf: list[int] = []
    _la(sf, sf_base, 2, _TCB_PTR, fn)
    sf.append(_enc_i(3, 2, fn, 2, 0))
    sf.append(_enc_i(3, 1, fn, 2, 0))
    sf.extend(_enc_i(3, reg, fn, 2, (reg - 3) * word) for reg in range(7, 32))
    sf.append(_enc_i(3, 5, fn, 2, 29 * word))
    _la(sf, sf_base, 6, _CRIT_PTR, fn)
    sf.append(_enc_s(35, fn, 6, 5, 0))
    sf.append(_enc_i(3, 5, fn, 2, 30 * word))
    sf.append(_enc_i(19, 5, 0, 5, 8))
    sf.append(_enc_i(115, 0, 1, 5, 0x300))
    sf.append(_enc_i(3, 5, fn, 2, 2 * word))
    sf.append(_enc_i(3, 6, fn, 2, 3 * word))
    sf.append(_enc_i(19, 2, 0, 2, frame_bytes))
    sf.append(_enc_i(103, 0, 0, 1, 0))
    _emit(sf_off, sf)

    sw_off = 0x400
    sw_base = _TEXT_BASE + sw_off
    sw: list[int] = [_enc_i(19, 2, 0, 2, -16), _enc_s(35, fn, 2, 1, 8)]
    _la(sw, sw_base, 14, _READY_LISTS, None)
    sw.append(_enc_i(3, 15, fn, 14, 8))
    sw.append(_enc_i(3, 14, fn, 15, 24))
    _la(sw, sw_base, 15, _TCB_PTR, None)
    sw.append(_enc_s(35, fn, 15, 14, 0))
    sw.append(_enc_i(3, 1, fn, 2, 8))
    sw.append(_enc_i(19, 2, 0, 2, 16))
    sw.append(_enc_i(103, 0, 0, 1, 0))
    sw_end = _emit(sw_off, sw)

    tr_off = 0x800
    tr_base = _TEXT_BASE + tr_off
    tr: list[int] = [_enc_i(19, 2, 0, 2, -frame_bytes), _enc_s(35, fn, 2, 1, word)]
    tr.extend(_enc_s(35, fn, 2, reg, (reg - 3) * word) for reg in range(5, 32))
    _la(tr, tr_base, 5, _CRIT_VAL, fn)
    tr.append(_enc_s(35, fn, 2, 5, 29 * word))
    tr.append(_enc_i(115, 5, 2, 0, 0x300))
    tr.append(_enc_s(35, fn, 2, 5, 30 * word))
    _la(tr, tr_base, 5, _TCB_PTR, fn)
    tr.append(_enc_s(35, fn, 5, 2, 0))
    tr.append(_enc_i(115, 10, 2, 0, 0x342))
    tr.append(_enc_i(115, 11, 2, 0, 0x341))
    bge_idx = len(tr)
    tr.append(0)
    async_pc = tr_base + len(tr) * 4
    tr.append(_enc_s(35, fn, 2, 11, 0))
    _la(tr, tr_base, 2, _ISR_TOP, fn)
    j_int_idx = len(tr)
    tr.append(0)
    sync_pc = tr_base + len(tr) * 4
    tr[bge_idx] = _enc_b(5, 10, 0, sync_pc - (tr_base + bge_idx * 4))
    tr.append(_enc_i(19, 11, 0, 11, 4))
    tr.append(_enc_s(35, fn, 2, 11, 0))
    _la(tr, tr_base, 2, _ISR_TOP, fn)
    j_exc_idx = len(tr)
    tr.append(0)
    idle_pc = tr_base + len(tr) * 4
    tr[j_int_idx] = _enc_j(0, idle_pc - (tr_base + j_int_idx * 4))
    tr.append(_enc_j(1, sw_base - (tr_base + len(tr) * 4)))
    j_proc1 = len(tr)
    tr.append(0)
    exc_pc = tr_base + len(tr) * 4
    tr[j_exc_idx] = _enc_j(0, exc_pc - (tr_base + j_exc_idx * 4))
    tr.append(_enc_i(19, 5, 0, 0, 11))
    bne_idx = len(tr)
    tr.append(0)
    tr.append(_enc_j(1, sw_base - (tr_base + len(tr) * 4)))
    j_proc2 = len(tr)
    tr.append(0)
    app_pc = tr_base + len(tr) * 4
    tr[bne_idx] = _enc_b(1, 10, 5, app_pc - (tr_base + bne_idx * 4))
    tr.append(_enc_j(1, _APP_EXC_ADDR - (tr_base + len(tr) * 4)))
    j_proc3 = len(tr)
    tr.append(0)
    proc_pc = tr_base + len(tr) * 4
    tr[j_proc1] = _enc_j(0, proc_pc - (tr_base + j_proc1 * 4))
    tr[j_proc2] = _enc_j(0, proc_pc - (tr_base + j_proc2 * 4))
    tr[j_proc3] = _enc_j(0, proc_pc - (tr_base + j_proc3 * 4))
    _la(tr, tr_base, 6, _TCB_PTR, fn)
    tr.append(_enc_i(3, 2, fn, 6, 0))
    tr.append(_enc_i(3, 5, fn, 2, 0))
    tr.append(_enc_i(115, 0, 1, 5, 0x341))
    tr.append(_enc_i(3, 5, fn, 2, 30 * word))
    tr.append(_enc_i(115, 0, 1, 5, 0x300))
    tr.append(_enc_i(3, 5, fn, 2, 29 * word))
    _la(tr, tr_base, 6, _CRIT_PTR, fn)
    tr.append(_enc_s(35, fn, 6, 5, 0))
    tr.append(_enc_i(3, 1, fn, 2, word))
    tr.extend(_enc_i(3, reg, fn, 2, (reg - 3) * word) for reg in range(5, 32))
    tr.append(_enc_i(19, 2, 0, 2, frame_bytes))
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
                    b"riscv", ((4, 16), (5, f"rv{xlen}i2p1_m2p0_a2p1_zicsr2p0"))
                ),
                0,
                0x70000003,
            ),
        ),
        symbols=(
            CodeSymbol(
                "freertos_risc_v_application_exception_handler", _APP_EXC_ADDR, 16
            ),
            CodeSymbol("task_entry", _TASK_ENTRY_PC, 0x40),
            CodeSymbol("task_leaf", _TASK_LEAF_PC, 0x40),
            CodeSymbol("vTaskSwitchContext", sw_base, sw_end - sw_off),
        ),
        anchors=(
            ("xPortStartFirstTask", sf_base),
            ("vTaskSwitchContext", sw_base),
            ("freertos_risc_v_trap_handler", tr_base),
            ("asynchronous_interrupt", async_pc),
            ("synchronous_exception", sync_pc),
            ("handle_interrupt", idle_pc),
            ("handle_exception", exc_pc),
            ("application_exception_handler", app_pc),
            ("processed_source", proc_pc),
            ("pxCurrentTCB", _TCB_PTR),
            ("pxCriticalNesting", _CRIT_PTR),
            ("xCriticalNesting", _CRIT_VAL),
            ("xISRStackTop", _ISR_TOP),
            ("pxReadyTasksLists", _READY_LISTS),
        ),
    )


class _Mem:
    def __init__(self, word: int = 4) -> None:
        self.word = word
        self.fmt = "<Q" if word == 8 else "<I"
        self.words: dict[int, int] = {}

    def write_frame(
        self,
        top: int,
        *,
        epc: int,
        ra: int,
        fill: int,
        unstarted: bool = False,
    ) -> None:
        vals = [fill] * 31
        vals[0] = epc
        vals[1] = ra
        vals[29] = 0
        vals[30] = MSTATUS_MPP_MACHINE | 0x80
        if not unstarted:
            for reg in range(5, 32):
                vals[reg - 3] = 0x1000 + reg
        for idx, val in enumerate(vals):
            self.words[top + idx * self.word] = val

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
    mcause: int | None = None,
    mepc: int = _TASK_LEAF_PC,
    mtvec: int | None = None,
    mstatus: int = MSTATUS_MPP_MACHINE | 0x80,
    regs: dict[int, int] | None = None,
) -> RiscvSnapshot:
    base = {reg: 0x2000 + reg for reg in range(1, 32)}
    base[0] = 0
    base[1] = _TASK_ENTRY_PC + 8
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
        mtvec=profile.trap_start if mtvec is None else mtvec,
        registers=base,
    )


@pytest.mark.parametrize("xlen", [32, 64])
def test_build_riscv_stage_seed_covers_all_stages(xlen):
    elf = _build_rv_elf(xlen)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    word = xlen // 8
    ctx = RISCV64_INTEGER if xlen == 64 else RISCV32_INTEGER
    fill = ctx.fill_word
    mem = _Mem(word)
    mem.write_frame(_OLD_TOP, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=fill)
    mem.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=fill, unstarted=True
    )

    def _is_entry(addr: int) -> bool:
        sym = elf.function_containing(addr)
        return sym is not None and sym.start == addr

    # 1. start-first-*
    for pc, sp_val, extra_regs in (
        (profile.start_first_start, _ISR_SP, None),
        (profile.start_first_sp_load_pc + 4, _NEW_TOP, None),
        (
            profile.start_first_ret_pc,
            _NEW_TOP + profile.frame_bytes,
            {1: _TASK_ENTRY_PC},
        ),
    ):
        stage = classify_riscv_stage(profile, pc)
        assert not isinstance(stage, str)
        assert stage is not None
        out = build_riscv_stage_seed(
            profile,
            stage,
            snapshot=_snap(profile, pc, sp=sp_val, regs=extra_regs),
            read=mem.read,
            context=ctx,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
        )
        out = _assert_seed_common(out, stage, "unstarted")
        assert out.seed.pc == _TASK_ENTRY_PC
        assert out.seed.root_reason == "task-entry"

    # 2. trap-entry with ecall -> mepc + 4
    ecall_stage = classify_riscv_stage(profile, profile.trap_start)
    assert not isinstance(ecall_stage, str)
    assert ecall_stage is not None
    ecall_seed = build_riscv_stage_seed(
        profile,
        ecall_stage,
        snapshot=_snap(
            profile,
            profile.trap_start,
            sp=_OLD_TOP + profile.frame_bytes,
            mcause=MCAUSE_EXC_ECALL_M,
            mepc=_TASK_LEAF_PC,
        ),
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=_is_entry,
    )
    ecall_seed = _assert_seed_common(
        ecall_seed, ecall_stage, "current", pc=_TASK_LEAF_PC + 4
    )

    # 3. trap-prologue-saving: t0 (reg 5) read from stack once saved, even if live t0 is clobbered
    t0_done_pc = next(done for reg, _off, done in profile.trap_saved_slots if reg == 5)
    saving_stage = classify_riscv_stage(profile, t0_done_pc)
    assert not isinstance(saving_stage, str)
    assert saving_stage is not None
    assert saving_stage.name == "trap-prologue-saving"
    saving_out = build_riscv_stage_seed(
        profile,
        saving_stage,
        snapshot=_snap(
            profile,
            t0_done_pc,
            sp=_OLD_TOP,
            mcause=(1 << (xlen - 1)) | 7,
            mepc=_TASK_LEAF_PC,
            regs={5: 0xDEAD, 8: 0xBEEF},
        ),
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=_is_entry,
    )
    saving_out = _assert_seed_common(saving_out, saving_stage, "current")
    assert saving_out.seed.regs[5] == 0x1005  # stacked, not clobbered 0xDEAD
    assert saving_out.seed.regs[8] == 0xBEEF  # not yet saved, read from live GPR

    # 4. trap-prologue-tcb-written (sync branch with ecall)
    tcb_written = classify_riscv_stage(profile, profile.sync_epc_store_pc)
    assert not isinstance(tcb_written, str)
    assert tcb_written is not None
    assert tcb_written.name == "trap-prologue-tcb-written"
    written_out = build_riscv_stage_seed(
        profile,
        tcb_written,
        snapshot=_snap(
            profile,
            profile.sync_epc_store_pc,
            sp=_OLD_TOP,
            mcause=MCAUSE_EXC_ECALL_M,
            mepc=_TASK_LEAF_PC,
        ),
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=_is_entry,
    )
    written_out = _assert_seed_common(
        written_out, tcb_written, "current", pc=_TASK_LEAF_PC + 4
    )

    assert (
        profile.switch_update_pc is not None
        and profile.switch_after_update_pc is not None
    )
    # 5. trap-prologue-epc-saved & switch-before-update
    for pc, expected_name in (
        (profile.async_epc_store_pc + 4, "trap-prologue-epc-saved"),
        (profile.switch_update_pc, "switch-before-update"),
    ):
        st = classify_riscv_stage(profile, pc)
        assert not isinstance(st, str)
        assert st is not None
        assert st.name == expected_name
        res = build_riscv_stage_seed(
            profile,
            st,
            snapshot=_snap(profile, pc, sp=_ISR_SP, mepc=_TASK_LEAF_PC),
            read=mem.read,
            context=ctx,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        res = _assert_seed_common(res, st, "saved", pc=_TASK_LEAF_PC)
        assert res.owner == "old"

    # 6. switch-after-update, restore-sp-loaded, restore-sp-popped (unstarted incoming task)
    for pc, sp_val, extra in (
        (profile.switch_after_update_pc, _ISR_SP, None),
        (profile.restore_load_sp_pc, _ISR_SP, None),
        (profile.restore_pop_sp_pc, _NEW_TOP, None),
        (
            profile.restore_mret_pc,
            _NEW_TOP + profile.frame_bytes,
            {1: _EXIT_PC},
        ),
    ):
        st = classify_riscv_stage(profile, pc)
        assert not isinstance(st, str)
        assert st is not None
        res = build_riscv_stage_seed(
            profile,
            st,
            snapshot=_snap(profile, pc, sp=sp_val, mepc=_TASK_ENTRY_PC, regs=extra),
            read=mem.read,
            context=ctx,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        res = _assert_seed_common(res, st, "unstarted", pc=_TASK_ENTRY_PC)
        assert res.owner == "new"


def test_build_riscv_stage_seed_fails_closed_on_conflicts():
    elf = _build_rv_elf(32)
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    assert profile.switch_update_pc is not None
    mem = _Mem(4)
    mem.write_frame(_OLD_TOP, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=0xA5A5A5A5)

    st_switch = classify_riscv_stage(profile, profile.switch_update_pc)
    assert not isinstance(st_switch, str)
    assert st_switch is not None

    # Non-ecall synchronous exception is refused.
    assert (
        build_riscv_stage_seed(
            profile,
            st_switch,
            snapshot=_snap(profile, profile.switch_update_pc, sp=_ISR_SP, mcause=2),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda addr: addr == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        == "exception-frame-type-unproven"
    )

    # Wrong mtvec, non-Machine MPP, TCB mismatch, missing/bad irq bounds.
    assert (
        build_riscv_stage_seed(
            profile,
            st_switch,
            snapshot=_snap(
                profile, profile.switch_update_pc, sp=_ISR_SP, mtvec=_TEXT_BASE
            ),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        == "exception-vector-unproven"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            st_switch,
            snapshot=_snap(profile, profile.switch_update_pc, sp=_ISR_SP, mstatus=0),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        == "unsupported-exception-model"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            st_switch,
            snapshot=_snap(profile, profile.switch_update_pc, sp=_ISR_SP),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        == "scheduler-current-tcb-mismatch"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            st_switch,
            snapshot=_snap(profile, profile.switch_update_pc, sp=_ISR_SP),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            irq_bounds=None,
        )
        == "exception-stack-bounds-unavailable"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            st_switch,
            snapshot=_snap(profile, profile.switch_update_pc, sp=_OLD_TOP),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        == "exception-stack-outside-bounds"
    )


def test_gdb_bridge_current_pc_tracks_old_and_new_tasks_across_riscv_switch(
    monkeypatch,
):
    elf = _build_rv_elf(32)
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    assert (
        profile.switch_update_pc is not None
        and profile.switch_after_update_pc is not None
    )

    cfi = CfiTable.from_rows(
        [
            (
                _TASK_LEAF_PC,
                _TASK_LEAF_PC + 0x40,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -4)}),
            ),
            (
                _TASK_ENTRY_PC,
                _TASK_ENTRY_PC + 0x40,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -4)}),
            ),
        ],
        return_register=1,
        address_size=4,
    )
    meta = UnwindMetadata(
        elf=elf,
        arch="riscv",
        cfi_tables=(cfi,),
        ehabi=None,
        return_register=1,
        frame_pointer_register=8,
    )

    mem = _Mem(4)
    old_caller_sp = _OLD_TOP + profile.frame_bytes
    mem.write_frame(
        _OLD_TOP, epc=_TASK_LEAF_PC + 8, ra=_TASK_ENTRY_PC + 12, fill=0xA5A5A5A5
    )
    mem.words[old_caller_sp + 12] = _TASK_ENTRY_PC + 12
    mem.words[old_caller_sp + 16 + 12] = _EXIT_PC

    new_caller_sp = _NEW_TOP + profile.frame_bytes
    mem.write_frame(
        _NEW_TOP, epc=_TASK_LEAF_PC + 16, ra=_TASK_ENTRY_PC + 20, fill=0xA5A5A5A5
    )
    mem.words[new_caller_sp + 12] = _TASK_ENTRY_PC + 20
    mem.words[new_caller_sp + 16 + 12] = _EXIT_PC

    old_task = FreeRtosTask(
        name="old_t",
        address=_OLD_TCB,
        top_of_stack=_OLD_TOP,
        stack_base=_OLD_LOW,
        stack_size=_OLD_HIGH - _OLD_LOW,
    )
    new_task = FreeRtosTask(
        name="new_t",
        address=_NEW_TCB,
        top_of_stack=_NEW_TOP,
        stack_base=_NEW_LOW,
        stack_size=_NEW_HIGH - _NEW_LOW,
    )
    tasks_by_addr = {_OLD_TCB: old_task, _NEW_TCB: new_task}
    state = {
        "current": _OLD_TCB,
        "running": True,
        "snap": _snap(
            profile,
            profile.switch_update_pc,
            sp=_ISR_SP,
            mepc=_TASK_LEAF_PC + 8,
        ),
    }

    layout = build_layout(FreeRtosConfig())
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    adapter = SimpleNamespace(
        layout=layout, _context_selection=lambda: selection, _unwind_cache=None
    )

    monkeypatch.setattr(unwind_context, "active", lambda: adapter)
    monkeypatch.setattr(bridge, "_task_value_by_address", lambda _adapter, addr: addr)
    monkeypatch.setattr(bridge, "task_state", lambda _val, _layout: ("Running", 0))
    monkeypatch.setattr(
        bridge,
        "value_to_task",
        lambda val, *_args, **_kwargs: tasks_by_addr[val],
    )
    monkeypatch.setattr(
        bridge,
        "current_tasks",
        lambda _layout: [(0, state["current"])] if state["current"] else [],
    )
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: meta)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: state["running"])
    monkeypatch.setattr(
        unwind_context,
        "read_int",
        lambda expr: state["current"] if expr == "pxCurrentTCB" else None,
    )
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda name: name)
    _patch_gdb_read(monkeypatch, "read_bytes", mem.read)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: _EXIT_PC)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda addr: f"sym_{addr:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _addr: None)
    monkeypatch.setattr(
        unwind_context,
        "riscv_isr_stack_bounds",
        lambda _elf: (_ISR_LOW, _ISR_HIGH, "symbol:isr_stack"),
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen=32: (state["snap"], "ok"),  # noqa: ARG005
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda _arch, _isa: (
            SeedFrame(
                state["snap"].pc,
                state["snap"].sp,
                dict(state["snap"].registers),
                source="current",
            ),
            "ok",
        ),
    )

    # 1. frt bt before pxCurrentTCB update traces old_t.
    rep_before = bridge.backtrace(adapter)
    assert rep_before.complete and rep_before.stop_reason == "task-exit"
    assert rep_before.task == "old_t"
    assert [f.pc for f in rep_before.frames] == [
        _TASK_LEAF_PC + 8,
        _TASK_ENTRY_PC + 12,
        _EXIT_PC,
    ]
    assert "stage=switch-before-update" in " ".join(rep_before.messages)

    # 2. frt bt after pxCurrentTCB update traces new_t (not old_t!).
    state["current"] = _NEW_TCB
    state["snap"] = _snap(
        profile,
        profile.switch_after_update_pc,
        sp=_ISR_SP,
        mepc=_TASK_LEAF_PC + 8,
    )
    rep_after = bridge.backtrace(adapter)
    assert rep_after.complete and rep_after.stop_reason == "task-exit"
    assert rep_after.task == "new_t"
    assert [f.pc for f in rep_after.frames] == [
        _TASK_LEAF_PC + 16,
        _TASK_ENTRY_PC + 20,
        _EXIT_PC,
    ]
    assert "stage=switch-after-update" in " ".join(rep_after.messages)

    # 3. Precise sync fault inside trap-sync-dispatch succeeds; unmodeled mcause fails closed.
    state["current"] = _OLD_TCB
    mem.write_frame(
        _OLD_TOP, epc=_TASK_LEAF_PC + 8, ra=_TASK_ENTRY_PC + 12, fill=0xA5A5A5A5
    )
    app_exc_pc = next(
        pc for pc, st in profile.stages.items() if st.name == "trap-sync-dispatch"
    )
    state["snap"] = _snap(
        profile,
        app_exc_pc,
        sp=_ISR_SP,
        mcause=2,
        mepc=_TASK_LEAF_PC + 4,
    )
    rep_sync = bridge.backtrace(adapter)
    assert rep_sync.complete and rep_sync.stop_reason == "synchronous-fault"
    assert [f.pc for f in rep_sync.frames] == [
        _TASK_LEAF_PC + 4,
        _TASK_ENTRY_PC + 12,
        _EXIT_PC,
    ]
    assert any("Exception:IllegalInstruction" in m for m in rep_sync.messages)

    state["snap"] = _snap(
        profile,
        _APP_EXC_ADDR + 4,
        sp=_ISR_SP,
        mcause=24,
        mepc=_TASK_LEAF_PC + 8,
    )
    rep_fault = bridge.backtrace(adapter)
    assert not rep_fault.complete
    assert rep_fault.stop_reason == "exception-frame-type-unproven"

    # 4. Halted in scheduler symbol before xSchedulerRunning fails closed.
    state["current"] = 0
    state["running"] = False
    state["snap"] = _snap(profile, profile.start_first_start, sp=_ISR_SP)
    rep_boot = bridge.backtrace(adapter)
    assert not rep_boot.complete
    assert rep_boot.stop_reason == "scheduler-not-running"


def test_riscv_prologue_saving_live_reg_subset_and_popped_strict_top():
    from core.elf import RISCV_CONVENTION

    elf = _build_rv_elf(32)
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    assert profile.switch_update_pc is not None
    mem = _Mem(4)
    saving_sp = _OLD_TOP - profile.frame_bytes
    mem.write_frame(
        saving_sp, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=0xA5A5A5A5
    )

    def _is_entry(addr: int) -> bool:
        sym = elf.function_containing(addr)
        return sym is not None and sym.start == addr

    required_regs = {
        reg: (0x3000 + reg if reg != 2 else saving_sp)
        for reg, _name in RISCV_CONVENTION.live_registers
    }
    saving_stage = classify_riscv_stage(profile, profile.trap_start + 8)
    assert not isinstance(saving_stage, str)
    assert saving_stage is not None
    assert saving_stage.name == "trap-prologue-saving"
    # All 31 integer GPRs are captured in live RISC-V snapshots.
    snap_subset = RiscvSnapshot(
        xlen=32,
        pc=saving_stage.pc,
        sp=saving_sp,
        mstatus=MSTATUS_MPP_MACHINE | 0x80,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC,
        mtvec=profile.trap_start,
        registers=required_regs,
    )
    out = build_riscv_stage_seed(
        profile,
        saving_stage,
        snapshot=snap_subset,
        read=mem.read,
        context=RISCV32_INTEGER,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=_is_entry,
    )
    assert isinstance(out, SchedulerSeed), out

    # Missing a required ABI unwind register before its save slot fails closed.
    missing_abi = dict(required_regs)
    missing_abi.pop(18)
    # Also construct snapshot without s2 (x18) directly:
    snap_missing_abi = RiscvSnapshot(
        xlen=32,
        pc=saving_stage.pc,
        sp=saving_sp,
        mstatus=MSTATUS_MPP_MACHINE | 0x80,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC,
        mtvec=profile.trap_start,
        registers=missing_abi,
    )
    assert (
        build_riscv_stage_seed(
            profile,
            saving_stage,
            snapshot=snap_missing_abi,
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
        )
        == "live-registers-unavailable"
    )

    # Strict contract: if an interrupt overwrites pxTopOfStack before start-first ret,
    # start-first-sp-popped fails closed with scheduler-first-start-entry-unproven.
    preempted_top = _NEW_TOP - profile.frame_bytes
    mem.write_frame(
        preempted_top,
        epc=profile.start_first_ret_pc - 4,
        ra=_TASK_ENTRY_PC,
        fill=0xA5A5A5A5,
    )
    popped_stage = classify_riscv_stage(profile, profile.start_first_ret_pc)
    assert not isinstance(popped_stage, str)
    assert popped_stage is not None
    assert (
        build_riscv_stage_seed(
            profile,
            popped_stage,
            snapshot=_snap(
                profile,
                profile.start_first_ret_pc,
                sp=_NEW_TOP + profile.frame_bytes,
                regs={1: _TASK_ENTRY_PC},
            ),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=preempted_top,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
        )
        == "scheduler-first-start-entry-unproven"
    )


def test_riscv_sync_fault_stages_recover_mepc_and_attach_fault():
    elf = _build_rv_elf(32)
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    assert profile.switch_update_pc is not None
    mem = _Mem(4)
    fault_pc = _TASK_LEAF_PC + 8
    mem.write_frame(_OLD_TOP, epc=fault_pc + 4, ra=_TASK_ENTRY_PC + 12, fill=0xA5A5A5A5)

    def _is_entry(addr: int) -> bool:
        sym = elf.function_containing(addr)
        return sym is not None and sym.start == addr

    sync_stage_pcs = [
        ("trap-entry", profile.trap_start, _OLD_TOP + profile.frame_bytes),
        ("trap-prologue-saving", profile.trap_start + 4, _OLD_TOP),
        ("trap-prologue-tcb-written", profile.sync_epc_store_pc, _OLD_TOP),
        ("trap-prologue-epc-saved", profile.sync_epc_store_pc + 4, _OLD_TOP),
        (
            "trap-sync-dispatch",
            next(
                pc
                for pc, st in profile.stages.items()
                if st.name == "trap-sync-dispatch"
            ),
            _ISR_SP,
        ),
        (
            "trap-sync-unhandled",
            next(
                pc
                for pc, st in profile.stages.items()
                if st.name == "trap-sync-unhandled"
            ),
            _ISR_SP,
        ),
    ]
    for stage_name, stage_pc, live_sp in sync_stage_pcs:
        st = classify_riscv_stage(profile, stage_pc)
        assert not isinstance(st, str)
        assert st is not None
        assert st.name == stage_name
        snap = _snap(profile, stage_pc, sp=live_sp, mcause=2, mepc=fault_pc)
        res = build_riscv_stage_seed(
            profile,
            st,
            snapshot=snap,
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        assert isinstance(res, SchedulerSeed), (stage_name, res)
        assert res.seed.pc == fault_pc, stage_name
        assert (
            res.fault is not None and res.fault.fault == "Exception:IllegalInstruction"
        )

    # Unmodeled sync causes (ebreak=3, reserved=24) still fail closed.
    sync_disp_pc = sync_stage_pcs[4][1]
    sync_disp = classify_riscv_stage(profile, sync_disp_pc)
    assert not isinstance(sync_disp, str)
    assert sync_disp is not None
    for bad_mcause in (3, 24):
        bad_res = build_riscv_stage_seed(
            profile,
            sync_disp,
            snapshot=_snap(
                profile, sync_disp_pc, sp=_ISR_SP, mcause=bad_mcause, mepc=fault_pc
            ),
            read=mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
        )
        assert bad_res == "exception-frame-type-unproven"


def test_riscv_historical_unhandled_sync_fault_uses_saved_tcb_frame():
    from freertos.backtrace.scheduler_seed_riscv import (
        riscv_interrupted_frame_matches,
    )
    from freertos.stack_frame_profile import riscv_zero_lr_sentinel, select_context
    from tests.unit.freertos.test_riscv_scheduler_switch import (
        _synthetic_variant_freertos_elf,
    )

    elf = _synthetic_variant_freertos_elf(xlen=32, variant="v10_3")
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    ctx = select_context(elf).context
    assert ctx is not None
    assert riscv_zero_lr_sentinel(elf) is True

    fault_pc = _TASK_LEAF_PC + 8
    mem = _Mem(4)
    words = [0xA5A5A5A5] * 30
    words[0] = fault_pc + 4
    words[1] = _TASK_ENTRY_PC + 12
    for reg in range(5, 32):
        words[reg - 3] = 0x1000 + reg
    words[29] = MSTATUS_MPP_MACHINE | 0x80
    for idx, val in enumerate(words):
        mem.words[_OLD_TOP + idx * 4] = val

    unhandled_pc = next(
        pc for pc, st in profile.stages.items() if st.name == "trap-sync-unhandled"
    )
    unhandled = classify_riscv_stage(profile, unhandled_pc)
    assert not isinstance(unhandled, str)
    assert unhandled is not None
    assert unhandled.seed == "saved-tcb"

    snap = _snap(profile, unhandled_pc, sp=_OLD_TOP, mcause=2, mepc=fault_pc)
    res = build_riscv_stage_seed(
        profile,
        unhandled,
        snapshot=snap,
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=0,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
    )
    assert isinstance(res, SchedulerSeed), res
    assert res.seed.pc == fault_pc
    assert res.fault is not None and res.fault.fault == "Exception:IllegalInstruction"
    assert riscv_interrupted_frame_matches(
        _OLD_TOP,
        _OLD_LOW,
        _OLD_HIGH,
        snap,
        ctx,
        read=mem.read,
        endian="little",
        expected_epc=fault_pc + 4,
        mstatus_offset=profile.mstatus_offset,
        exit_pc=0,
    )

    for bad_mcause in (3, 24):
        assert (
            build_riscv_stage_seed(
                profile,
                unhandled,
                snapshot=_snap(
                    profile, unhandled_pc, sp=_OLD_TOP, mcause=bad_mcause, mepc=fault_pc
                ),
                read=mem.read,
                context=ctx,
                endian="little",
                task_tcb=_OLD_TCB,
                task_top=_OLD_TOP,
                task_low=_OLD_LOW,
                task_high=_OLD_HIGH,
                current_tcb=_OLD_TCB,
                exit_pc=0,
                is_entry=lambda addr: addr == _TASK_ENTRY_PC,
                irq_bounds=(_ISR_LOW, _ISR_HIGH),
            )
            == "exception-frame-type-unproven"
        )


def test_riscv_11_3_swapped_header_seed_and_frame_match():
    from freertos.backtrace.scheduler_seed_riscv import (
        riscv_interrupted_frame_matches,
    )
    from freertos.stack_frame_profile import select_context
    from tests.unit.freertos.test_riscv_scheduler_switch import (
        _synthetic_variant_freertos_elf,
    )

    elf = _synthetic_variant_freertos_elf(xlen=32, variant="v11_3")
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.mstatus_offset == 4
    ctx = select_context(elf).context
    assert ctx is not None

    mem = _Mem(4)
    words = [0xA5A5A5A5] * 31
    words[0] = _TASK_LEAF_PC
    words[1] = MSTATUS_MPP_MACHINE | 0x80
    words[2] = _TASK_ENTRY_PC + 12
    for reg in range(5, 32):
        words[reg - 2] = 0x1000 + reg
    words[30] = 0
    for idx, val in enumerate(words):
        mem.words[_OLD_TOP + idx * 4] = val

    epc_saved_pc = profile.async_epc_store_pc + 4
    epc_stage = classify_riscv_stage(profile, epc_saved_pc)
    assert not isinstance(epc_stage, str)
    assert epc_stage is not None
    snap = _snap(
        profile,
        epc_saved_pc,
        sp=_OLD_TOP,
        mepc=_TASK_LEAF_PC,
        regs={reg: 0x1000 + reg for reg in range(5, 32)} | {1: words[2]},
    )
    res = build_riscv_stage_seed(
        profile,
        epc_stage,
        snapshot=snap,
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
    )
    assert isinstance(res, SchedulerSeed), res
    assert res.seed.pc == _TASK_LEAF_PC
    assert res.seed.regs[1] == words[2]
    assert riscv_interrupted_frame_matches(
        _OLD_TOP,
        _OLD_LOW,
        _OLD_HIGH,
        snap,
        ctx,
        read=mem.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        exit_pc=_EXIT_PC,
    )


def test_riscv_runtime_switch_classification():
    from dataclasses import replace

    from freertos.backtrace.riscv_scheduler_switch import RiscvSchedulerStage
    from freertos.backtrace.switch_runtime import resolve_riscv_switch_runtime_stage

    elf = _build_rv_elf(32)
    profile, _ = build_riscv_profile(elf)
    assert profile is not None
    runtime_profile = replace(
        profile,
        switch_update_pc=None,
        switch_after_update_pc=None,
        switch_static_reason="scheduler-profile-mismatch:vTaskSwitchContext:update-count",
        stages={
            pc: st
            for pc, st in profile.stages.items()
            if st.function != "vTaskSwitchContext"
        },
    )
    ctx = RISCV32_INTEGER
    pending = classify_riscv_stage(runtime_profile, runtime_profile.switch_start + 4)
    assert not isinstance(pending, str)
    assert pending is not None
    assert pending.name == "switch-runtime-pending"

    mem = _Mem(4)
    mem.write_frame(
        _OLD_TOP, epc=_TASK_LEAF_PC + 8, ra=_TASK_ENTRY_PC + 12, fill=0xA5A5A5A5
    )
    mem.write_frame(
        _NEW_TOP, epc=_TASK_LEAF_PC + 16, ra=_TASK_ENTRY_PC + 20, fill=0xA5A5A5A5
    )

    # 1. Interrupt before pxCurrentTCB update: current_tcb == _OLD_TCB holds expected_epc.
    snap_irq = _snap(
        runtime_profile,
        pending.pc,
        sp=_ISR_SP,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC + 8,
    )
    before_res = resolve_riscv_switch_runtime_stage(
        runtime_profile,
        pending,
        snapshot=snap_irq,
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda a: a == _TASK_ENTRY_PC,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
        elf=elf,
        find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
    )
    assert before_res == RiscvSchedulerStage(
        "switch-before-update",
        "old",
        "saved-tcb",
        pending.pc,
        "vTaskSwitchContext",
        "vTaskSwitchContext before pxCurrentTCB update (runtime CSR/frame match)",
    )

    # 2. ECALL after pxCurrentTCB update: current_tcb == _NEW_TCB, distinct outgoing _OLD_TCB holds mepc + 4.
    snap_ecall = _snap(
        runtime_profile,
        pending.pc,
        sp=_ISR_SP,
        mcause=11,
        mepc=_TASK_LEAF_PC + 4,
    )
    after_res = resolve_riscv_switch_runtime_stage(
        runtime_profile,
        pending,
        snapshot=snap_ecall,
        read=mem.read,
        context=ctx,
        endian="little",
        task_tcb=_NEW_TCB,
        task_top=_NEW_TOP,
        task_low=_NEW_LOW,
        task_high=_NEW_HIGH,
        current_tcb=_NEW_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda a: a == _TASK_ENTRY_PC,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
        elf=elf,
        find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
    )
    assert after_res == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        pending.pc,
        "vTaskSwitchContext",
        "vTaskSwitchContext after pxCurrentTCB update (distinct outgoing task matched)",
    )

    # 3. Conflicting/ambiguous outgoing owner and guard clauses fail closed.
    def _call_rv(**overrides):
        kwargs = {
            "snapshot": snap_ecall,
            "read": mem.read,
            "context": ctx,
            "endian": "little",
            "task_tcb": _NEW_TCB,
            "task_top": _NEW_TOP,
            "task_low": _NEW_LOW,
            "task_high": _NEW_HIGH,
            "current_tcb": _NEW_TCB,
            "exit_pc": _EXIT_PC,
            "is_entry": lambda a: a == _TASK_ENTRY_PC,
            "irq_bounds": (_ISR_LOW, _ISR_HIGH),
            "elf": elf,
            "find_interrupted_task": lambda *_a: (_OLD_TCB, _OLD_TOP),
        }
        kwargs.update(overrides)
        return resolve_riscv_switch_runtime_stage(runtime_profile, pending, **kwargs)

    assert _call_rv(
        find_interrupted_task=lambda *_a: "exception-task-context-conflict"
    ) == ("scheduler-stage-ambiguous:vTaskSwitchContext")
    assert _call_rv(find_interrupted_task=None) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_rv(find_interrupted_task=lambda *_a: (_NEW_TCB, _NEW_TOP)) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_rv(task_top=_NEW_HIGH + 0x10) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert (
        _call_rv(
            snapshot=replace(
                _snap(
                    runtime_profile,
                    pending.pc,
                    sp=_ISR_SP,
                    mcause=11,
                    mepc=_TASK_LEAF_PC + 4,
                ),
                xlen=64,
            )
        )
        == "scheduler-profile-unsupported-image"
    )
    assert _call_rv(context=RISCV64_INTEGER) == "scheduler-profile-unsupported-image"
    assert _call_rv(current_tcb=_OLD_TCB) == "scheduler-current-tcb-mismatch"
    assert _call_rv(task_top=0) == "scheduler-saved-context-unavailable"
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile,
                pending.pc,
                sp=_ISR_SP,
                mcause=0,
                mepc=_TASK_LEAF_PC + 4,
            )
        )
        == "exception-frame-type-unproven"
    )
    assert _call_rv(irq_bounds=None) == "exception-stack-bounds-unavailable"
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile,
                pending.pc,
                sp=_ISR_LOW - 4,
                mcause=11,
                mepc=_TASK_LEAF_PC + 4,
            )
        )
        == "exception-stack-outside-bounds"
    )
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile,
                pending.pc,
                sp=_ISR_HIGH + 4,
                mcause=11,
                mepc=_TASK_LEAF_PC + 4,
            )
        )
        == "exception-stack-outside-bounds"
    )
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile,
                pending.pc,
                sp=_ISR_LOW,
                mcause=11,
                mepc=_TASK_LEAF_PC + 4,
            )
        )
        == after_res
    )
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile,
                pending.pc,
                sp=_ISR_HIGH,
                mcause=11,
                mepc=_TASK_LEAF_PC + 4,
            )
        )
        == after_res
    )
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile, pending.pc, sp=_ISR_SP, mcause=(1 << 31) | 7, mepc=0
            )
        )
        == "exception-context-unproven"
    )
    assert _call_rv(task_top=1, task_low=1, task_high=0x100) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    # An EPC that resumes at a null address is refused before any frame compare.
    assert (
        _call_rv(
            snapshot=_snap(
                runtime_profile, pending.pc, sp=_ISR_SP, mcause=11, mepc=0xFFFFFFFC
            )
        )
        == "exception-context-unproven"
    )

    # Interrupt cause 11 vs synchronous ECALL 11 verifies is_interrupt and cause_code forwarding.
    snap_irq11 = _snap(
        runtime_profile,
        pending.pc,
        sp=_ISR_SP,
        mcause=(1 << 31) | 11,
        mepc=_TASK_LEAF_PC + 8,
    )
    assert (
        resolve_riscv_switch_runtime_stage(
            runtime_profile,
            pending,
            snapshot=snap_irq11,
            read=mem.read,
            context=ctx,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
            find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
        )
        == before_res
    )
    snap_ecall_before = _snap(
        runtime_profile,
        pending.pc,
        sp=_ISR_SP,
        mcause=11,
        mepc=_TASK_LEAF_PC + 4,
    )
    assert (
        resolve_riscv_switch_runtime_stage(
            runtime_profile,
            pending,
            snapshot=snap_ecall_before,
            read=mem.read,
            context=ctx,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
            find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
        )
        == before_res
    )

    # Unstarted _NEW_TOP requires allow_unstarted=True, is_entry, exit_pc, and valid stack bounds;
    # find_interrupted_task receives exact (snapshot, context, mstatus_offset, exit_pc).
    unstarted_mem = _Mem(4)
    unstarted_mem.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=0xA5A5A5A5, unstarted=True
    )
    seen_args: list[tuple[object, ...]] = []

    def _check_find_args(s, c, fc, mo, ep):
        seen_args.append((s, c, fc, mo, ep))
        return (_OLD_TCB, _OLD_TOP)

    assert (
        resolve_riscv_switch_runtime_stage(
            runtime_profile,
            pending,
            snapshot=snap_ecall,
            read=unstarted_mem.read,
            context=ctx,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
            find_interrupted_task=_check_find_args,
        )
        == after_res
    )
    assert seen_args == [
        (snap_ecall, ctx, None, runtime_profile.mstatus_offset, _EXIT_PC)
    ]
    assert (
        resolve_riscv_switch_runtime_stage(
            runtime_profile,
            pending,
            snapshot=snap_ecall,
            read=unstarted_mem.read,
            context=ctx,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
            find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
        )
        == after_res
    )
    assert _call_rv(task_low=_NEW_TOP + 4) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_rv(task_high=_NEW_TOP + 4) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    # Vectored mtvec trampoline in ELF .text verifies elf forwarding to _riscv_trap_csrs_ok.
    vec_elf_base = _TEXT_BASE + 0x2000
    vec_elf_bytes = bytearray(0x40)
    vec_slot = vec_elf_base + 4 * 7
    vec_elf_bytes[4 * 7 : 4 * 7 + 4] = _enc_j(
        0, profile.trap_start - vec_slot
    ).to_bytes(4, "little")
    vec_elf = ElfImage(
        pointer_size=elf.pointer_size,
        endian=elf.endian,
        machine=elf.machine,
        sections=(
            *elf.sections,
            ElfSection(".vec", vec_elf_base, bytes(vec_elf_bytes), SHF_EXECINSTR, 1),
        ),
        symbols=elf.symbols,
        anchors=elf.anchors,
    )
    assert (
        resolve_riscv_switch_runtime_stage(
            runtime_profile,
            pending,
            snapshot=replace(snap_irq, mtvec=vec_elf_base | 1),
            read=mem.read,
            context=ctx,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=vec_elf,
            find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
        )
        == before_res
    )

    # Vectored mtvec trampoline in RAM verifies read forwarding to _riscv_trap_csrs_ok,
    # and v11_3 mstatus_offset=4 verifies mstatus_offset forwarding.
    from tests.unit.freertos.test_riscv_scheduler_switch import (
        _synthetic_variant_freertos_elf,
    )

    v11_3_elf = _synthetic_variant_freertos_elf(xlen=32, variant="v11_3")
    v11_3_prof, _ = build_riscv_profile(v11_3_elf)
    assert v11_3_prof is not None and v11_3_prof.mstatus_offset == 4
    v11_3_ctx = RISCV32_INTEGER
    v11_3_mem = _Mem(4)
    for idx in range(31):
        v11_3_mem.words[_OLD_TOP + idx * 4] = 0x1000 + idx
    v11_3_mem.words[_OLD_TOP] = _TASK_LEAF_PC + 8
    v11_3_mem.words[_OLD_TOP + 4] = 0  # invalid mstatus at offset 4!
    v11_3_mem.words[_OLD_TOP + 8] = _TASK_ENTRY_PC + 12
    v11_3_mem.words[_OLD_TOP + 30 * 4] = MSTATUS_MPP_MACHINE | 0x80
    vec_base = _ISR_LOW
    slot_addr = vec_base + 4 * 7
    v11_3_mem.words[slot_addr] = _enc_j(0, v11_3_prof.trap_start - slot_addr)
    v11_3_snap = _snap(
        v11_3_prof,
        v11_3_prof.switch_start + 4,
        sp=_ISR_SP,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC + 8,
        mtvec=vec_base | 1,
    )
    assert (
        resolve_riscv_switch_runtime_stage(
            v11_3_prof,
            pending,
            snapshot=v11_3_snap,
            read=v11_3_mem.read,
            context=v11_3_ctx,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=None,
            find_interrupted_task=lambda *_a: "none",
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )


def test_riscv_scheduler_seed_edge_guards_and_all_branches() -> None:
    from dataclasses import replace

    from freertos.backtrace.riscv_scheduler_switch import RiscvSchedulerStage
    from freertos.backtrace.scheduler_seed_riscv import (
        _riscv_decode_task_frame,
        _riscv_entry_candidate,
        _riscv_trap_csrs_ok,
        riscv_interrupted_frame_matches,
    )

    elf = _build_rv_elf(32)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    ctx = RISCV32_INTEGER
    fill = ctx.fill_word
    mem = _Mem(4)
    mem.write_frame(_OLD_TOP, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=fill)
    mem.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=fill, unstarted=True
    )

    def _is_entry(addr: int) -> bool:
        return addr == _TASK_ENTRY_PC

    # Helper unit checks.
    assert (
        _riscv_entry_candidate(
            mem.read,
            top=0x100,
            word=4,
            endian="little",
            low=_OLD_LOW,
            high=_OLD_HIGH,
            is_entry=_is_entry,
        )
        is None
    )
    assert (
        _riscv_entry_candidate(
            mem.read,
            top=_NEW_TOP,
            word=4,
            endian="little",
            low=_NEW_LOW,
            high=_NEW_HIGH,
            is_entry=None,
        )
        is None
    )
    assert _riscv_decode_task_frame(
        ctx,
        top=0x100,
        read=mem.read,
        endian="little",
        low=_OLD_LOW,
        high=_OLD_HIGH,
        exit_pc=_EXIT_PC,
        is_entry=_is_entry,
        allow_unstarted=False,
    ) == (None, "no-saved-context")

    irq_mcause = (1 << 31) | 7
    sync_mcause = 2

    def _stage(
        name: str,
        pc: int,
        owner: str = "old",
        seed: str = "saved-tcb",
        fn: str = "trap",
    ) -> RiscvSchedulerStage:
        return RiscvSchedulerStage(name, owner, seed, pc, fn, name)

    # _riscv_trap_csrs_ok stage/cause cross-checks.
    assert (
        _riscv_trap_csrs_ok(
            profile,
            _stage("trap-sync-unhandled", profile.handle_exception_pc, seed="runtime"),
            _snap(profile, profile.handle_exception_pc, sp=_ISR_SP, mcause=irq_mcause),
        )
        == "exception-context-unproven"
    )
    assert (
        _riscv_trap_csrs_ok(
            profile,
            _stage("trap-sync-unhandled", profile.handle_exception_pc, seed="runtime"),
            _snap(
                profile,
                profile.handle_exception_pc,
                sp=_ISR_SP,
                mcause=MCAUSE_EXC_ECALL_M,
            ),
        )
        == "exception-context-unproven"
    )
    assert (
        _riscv_trap_csrs_ok(
            profile,
            _stage("trap-dispatch", profile.handle_interrupt_pc),
            _snap(profile, profile.handle_interrupt_pc, sp=_ISR_SP, mcause=sync_mcause),
        )
        == "exception-context-unproven"
    )
    assert (
        _riscv_trap_csrs_ok(
            profile,
            _stage("trap-sync-dispatch", profile.handle_exception_pc),
            _snap(profile, profile.handle_exception_pc, sp=_ISR_SP, mcause=irq_mcause),
        )
        == "exception-context-unproven"
    )
    assert (
        _riscv_trap_csrs_ok(
            profile,
            _stage(
                "trap-prologue-tcb-written",
                profile.sync_epc_store_pc - 4,
                fn="synchronous_exception",
            ),
            _snap(
                profile, profile.sync_epc_store_pc - 4, sp=_OLD_TOP, mcause=irq_mcause
            ),
        )
        == "exception-context-unproven"
    )
    assert (
        _riscv_trap_csrs_ok(
            profile,
            _stage(
                "trap-prologue-epc-saved",
                profile.async_epc_store_pc,
                fn="asynchronous_interrupt",
            ),
            _snap(profile, profile.async_epc_store_pc, sp=_OLD_TOP, mcause=sync_mcause),
        )
        == "exception-context-unproven"
    )

    def _seed(
        stage: RiscvSchedulerStage,
        snap: RiscvSnapshot,
        *,
        prof=profile,
        m=mem,
        tcb=_OLD_TCB,
        top=_OLD_TOP,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        cur_tcb=None,
        c=ctx,
        irq_b=(_ISR_LOW, _ISR_HIGH),
    ):
        return build_riscv_stage_seed(
            prof,
            stage,
            snapshot=snap,
            read=m.read,
            context=c,
            endian="little",
            task_tcb=tcb,
            task_top=top,
            task_low=low,
            task_high=high,
            current_tcb=tcb if cur_tcb is None else cur_tcb,
            exit_pc=_EXIT_PC,
            is_entry=_is_entry,
            irq_bounds=irq_b,
            elf=elf,
        )

    # Top-level image / TCB / start-first guards.
    sf0 = classify_riscv_stage(profile, profile.start_first_start)
    sf1 = classify_riscv_stage(profile, profile.start_first_sp_load_pc + 4)
    sf2 = classify_riscv_stage(profile, profile.start_first_ret_pc)
    assert (
        isinstance(sf0, RiscvSchedulerStage)
        and isinstance(sf1, RiscvSchedulerStage)
        and isinstance(sf2, RiscvSchedulerStage)
    )
    assert (
        _seed(
            sf0,
            replace(_snap(profile, sf0.pc, sp=_ISR_SP), xlen=64),
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "scheduler-profile-unsupported-image"
    )
    assert (
        _seed(
            sf0,
            _snap(profile, sf0.pc, sp=_ISR_SP),
            tcb=_NEW_TCB,
            top=0,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "scheduler-saved-context-unavailable"
    )
    # decode_saved_context failure (bad status at offset mstatus) inside start-first.
    bad_mstatus_mem = _Mem(4)
    bad_mstatus_mem.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=fill, unstarted=True
    )
    bad_mstatus_mem.words[_NEW_TOP + 30 * 4] = 0  # MPP=0 -> invalid
    # Also wrong fill makes source="saved" -> scheduler-first-start-context-unproven.
    started_new_mem = _Mem(4)
    started_new_mem.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=fill, unstarted=False
    )
    assert (
        _seed(
            sf0,
            _snap(profile, sf0.pc, sp=_ISR_SP),
            m=started_new_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
            cur_tcb=_NEW_TCB,
        )
        == "scheduler-first-start-context-unproven"
    )
    bad_sf_mem = _Mem(4)
    bad_sf_mem.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=fill, unstarted=True
    )
    del bad_sf_mem.words[_NEW_TOP + 4]
    assert (
        _seed(
            sf0,
            _snap(profile, sf0.pc, sp=_ISR_SP),
            m=bad_sf_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "saved-context-unreadable"
    )
    assert (
        _seed(
            sf1,
            _snap(profile, sf1.pc, sp=_NEW_TOP + 4),
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        _seed(
            sf2,
            _snap(profile, sf2.pc, sp=_NEW_TOP, regs={1: _TASK_ENTRY_PC}),
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "scheduler-psp-inconsistent"
    )
    assert (
        _seed(
            sf2,
            _snap(
                profile,
                sf2.pc,
                sp=_NEW_TOP + profile.frame_bytes,
                regs={1: _TASK_LEAF_PC},
            ),
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "scheduler-restore-window-inconsistent"
    )

    # resume_pc invalid / trap-entry out of bounds.
    trap0 = classify_riscv_stage(profile, profile.trap_start)
    assert isinstance(trap0, RiscvSchedulerStage)
    assert (
        _seed(
            trap0,
            _snap(
                profile,
                trap0.pc,
                sp=_OLD_TOP + profile.frame_bytes,
                mepc=_TASK_LEAF_PC | 1,
            ),
        )
        == "exception-context-unproven"
    )
    assert (
        _seed(trap0, _snap(profile, trap0.pc, sp=_OLD_LOW - 4, mepc=_TASK_LEAF_PC))
        == "scheduler-psp-outside-task-stack"
    )

    # trap-prologue-saving: out-of-bounds, slot read failure, and non-required reg absent from snapshot.registers.
    t0_done_pc = next(done for reg, _off, done in profile.trap_saved_slots if reg == 5)
    saving = classify_riscv_stage(profile, t0_done_pc)
    assert isinstance(saving, RiscvSchedulerStage)
    assert (
        _seed(saving, _snap(profile, saving.pc, sp=_OLD_HIGH - 8, mcause=irq_mcause))
        == "scheduler-frame-outside-task-stack"
    )
    hole_mem = _Mem(4)
    hole_mem.write_frame(_OLD_TOP, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=fill)
    del hole_mem.words[
        _OLD_TOP + next(off for reg, off, _d in profile.trap_saved_slots if reg == 5)
    ]
    assert (
        _seed(
            saving,
            _snap(profile, saving.pc, sp=_OLD_TOP, mcause=irq_mcause),
            m=hole_mem,
        )
        == "scheduler-context-unreadable"
    )

    prof_with_x0 = replace(
        profile,
        trap_saved_slots=((0, 0, t0_done_pc + 4), *profile.trap_saved_slots),
    )
    snap_no_x0 = _snap(profile, t0_done_pc, sp=_OLD_TOP, mcause=irq_mcause)
    regs_no_x0 = {k: v for k, v in snap_no_x0.registers.items() if k != 0}
    res_no_x0 = _seed(
        saving, replace(snap_no_x0, registers=regs_no_x0), prof=prof_with_x0
    )
    assert isinstance(res_no_x0, SchedulerSeed)

    # trap-prologue-tcb-written: bad sp, frame out of stack, slot read failure.
    tcb_written = classify_riscv_stage(profile, profile.trap_tcb_store_pc + 4)
    assert isinstance(tcb_written, RiscvSchedulerStage)
    assert (
        _seed(
            tcb_written,
            _snap(profile, tcb_written.pc, sp=_OLD_TOP + 4, mcause=irq_mcause),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        _seed(
            tcb_written,
            _snap(profile, tcb_written.pc, sp=_OLD_TOP, mcause=irq_mcause),
            high=_OLD_TOP + 16,
        )
        == "scheduler-frame-outside-task-stack"
    )
    assert (
        _seed(
            tcb_written,
            _snap(profile, tcb_written.pc, sp=_OLD_TOP, mcause=irq_mcause),
            m=hole_mem,
        )
        == "scheduler-context-unreadable"
    )

    # trap-sync-unhandled (saved-tcb) bad sp, trap-prologue-epc-saved bad frame/epc.
    unhandled_saved = _stage(
        "trap-sync-unhandled", profile.handle_exception_pc, seed="saved-tcb"
    )
    assert (
        _seed(
            unhandled_saved,
            _snap(profile, unhandled_saved.pc, sp=_OLD_TOP + 4, mcause=sync_mcause),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    epc_saved = _stage(
        "trap-prologue-epc-saved",
        profile.async_epc_store_pc,
        fn="asynchronous_interrupt",
    )
    assert (
        _seed(
            epc_saved,
            _snap(profile, epc_saved.pc, sp=_OLD_TOP, mcause=irq_mcause),
            m=bad_sf_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "saved-context-unreadable"
    )
    assert (
        _seed(
            epc_saved,
            _snap(
                profile,
                epc_saved.pc,
                sp=_OLD_TOP,
                mcause=irq_mcause,
                mepc=_TASK_ENTRY_PC,
            ),
        )
        == "exception-context-unproven"
    )

    # switch-before-update / switch-after-update error paths.
    sw_before = classify_riscv_stage(profile, profile.switch_start)
    sw_after_pc = profile.switch_after_update_pc
    assert sw_after_pc is not None
    sw_after = classify_riscv_stage(profile, sw_after_pc)
    assert isinstance(sw_before, RiscvSchedulerStage) and isinstance(
        sw_after, RiscvSchedulerStage
    )
    assert (
        _seed(
            sw_before,
            _snap(profile, sw_before.pc, sp=_ISR_SP, mcause=irq_mcause),
            m=bad_sf_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "saved-context-unreadable"
    )
    assert (
        _seed(
            sw_before,
            _snap(
                profile,
                sw_before.pc,
                sp=_ISR_SP,
                mcause=irq_mcause,
                mepc=_TASK_ENTRY_PC,
            ),
        )
        == "exception-context-unproven"
    )
    assert (
        _seed(
            sw_after,
            _snap(profile, sw_after.pc, sp=_ISR_SP, mcause=irq_mcause),
            irq_b=None,
        )
        == "exception-stack-bounds-unavailable"
    )
    assert (
        _seed(sw_after, _snap(profile, sw_after.pc, sp=_ISR_LOW - 4, mcause=irq_mcause))
        == "exception-stack-outside-bounds"
    )
    assert (
        _seed(
            sw_after,
            _snap(profile, sw_after.pc, sp=_ISR_SP, mcause=irq_mcause),
            m=bad_sf_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "saved-context-unreadable"
    )

    # restore-sp-loaded and restore-sp-popped on both unstarted and running tasks + guards.
    rest_loaded = classify_riscv_stage(profile, profile.restore_load_sp_pc + 4)
    rest_popped = classify_riscv_stage(profile, profile.restore_mret_pc)
    assert isinstance(rest_loaded, RiscvSchedulerStage) and isinstance(
        rest_popped, RiscvSchedulerStage
    )
    assert (
        _seed(
            rest_loaded,
            _snap(profile, rest_loaded.pc, sp=_OLD_TOP + 4, mcause=irq_mcause),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        _seed(
            rest_loaded,
            _snap(profile, rest_loaded.pc, sp=_NEW_TOP, mcause=irq_mcause),
            m=bad_sf_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "saved-context-unreadable"
    )
    cur_loaded = _seed(
        rest_loaded, _snap(profile, rest_loaded.pc, sp=_OLD_TOP, mcause=irq_mcause)
    )
    assert isinstance(cur_loaded, SchedulerSeed) and cur_loaded.seed.source == "current"

    assert (
        _seed(
            rest_popped, _snap(profile, rest_popped.pc, sp=_OLD_TOP, mcause=irq_mcause)
        )
        == "scheduler-psp-inconsistent"
    )
    assert (
        _seed(
            rest_popped,
            _snap(
                profile,
                rest_popped.pc,
                sp=_NEW_TOP + profile.frame_bytes,
                mcause=irq_mcause,
            ),
            m=bad_sf_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "saved-context-unreadable"
    )
    assert (
        _seed(
            rest_popped,
            _snap(
                profile,
                rest_popped.pc,
                sp=_OLD_TOP + profile.frame_bytes,
                mcause=irq_mcause,
                mepc=_TASK_ENTRY_PC,
            ),
        )
        == "scheduler-restore-window-inconsistent"
    )
    cur_popped = _seed(
        rest_popped,
        _snap(
            profile,
            rest_popped.pc,
            sp=_OLD_TOP + profile.frame_bytes,
            mcause=irq_mcause,
            mepc=_TASK_LEAF_PC,
        ),
    )
    assert isinstance(cur_popped, SchedulerSeed) and cur_popped.seed.source == "current"

    # Unknown stage name at valid CSRs -> scheduler-stage-ambiguous.
    assert (
        _seed(
            _stage("unknown-stage", profile.handle_interrupt_pc),
            _snap(profile, profile.handle_interrupt_pc, sp=_ISR_SP, mcause=irq_mcause),
        )
        == "scheduler-stage-ambiguous"
    )

    # riscv_interrupted_frame_matches short-read guard.
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            _snap(profile, sw_before.pc, sp=_ISR_SP, mcause=irq_mcause),
            ctx,
            read=lambda _a, _n: b"\x00\x01",
            endian="little",
            expected_epc=_TASK_LEAF_PC,
        )
        is False
    )

    # Filled outside-stack memory, odd-halfword PCs, upper-32 masking, exact SchedulerSeed fields,
    # irq_bounds inclusive endpoints, and riscv_interrupted_frame_matches invariants.
    class _FilledRvMem(_Mem):
        def __init__(self, src: _Mem, *, default: int = 0x5A5A5A5A) -> None:
            super().__init__(src.word)
            self.words = dict(src.words)
            self.default = default

        def read(self, addr: int, size: int) -> bytes | None:
            out = bytearray()
            cursor = addr
            while len(out) < size:
                aligned = cursor & ~(self.word - 1)
                val = self.words.get(aligned, self.default)
                raw = struct.pack(self.fmt, val & ((1 << (self.word * 8)) - 1))
                off = cursor - aligned
                take = min(size - len(out), self.word - off)
                out.extend(raw[off : off + take])
                cursor += take
            return bytes(out)

    odd_entry = _TASK_ENTRY_PC | 2
    odd_leaf = _TASK_LEAF_PC | 2
    odd_mem = _Mem(4)
    odd_mem.write_frame(_OLD_TOP, epc=odd_leaf, ra=odd_entry + 4, fill=fill)
    odd_mem.write_frame(_NEW_TOP, epc=odd_entry, ra=_EXIT_PC, fill=fill, unstarted=True)
    filled_odd_mem = _FilledRvMem(odd_mem)

    # start-first-* exact SeedFrame, evidence, and _riscv_entry_candidate bounds with filled memory.
    assert (
        _riscv_entry_candidate(
            filled_odd_mem.read,
            top=_NEW_TOP,
            word=4,
            endian="little",
            low=_NEW_TOP + 4,
            high=_NEW_HIGH,
            is_entry=lambda a: a == odd_entry,
        )
        is None
    )
    assert (
        _riscv_entry_candidate(
            filled_odd_mem.read,
            top=_NEW_TOP,
            word=4,
            endian="little",
            low=_NEW_LOW,
            high=_NEW_TOP + 2,
            is_entry=lambda a: a == odd_entry,
        )
        is None
    )
    assert (
        _riscv_entry_candidate(
            filled_odd_mem.read,
            top=_NEW_TOP,
            word=4,
            endian="little",
            low=_NEW_LOW,
            high=_NEW_HIGH,
            is_entry=lambda a: a == odd_entry,
        )
        == odd_entry
    )
    sf_seed = build_riscv_stage_seed(
        profile,
        sf2,
        snapshot=_snap(
            profile, sf2.pc, sp=_NEW_TOP + profile.frame_bytes, regs={1: odd_entry | 1}
        ),
        read=filled_odd_mem.read,
        context=ctx,
        endian="little",
        task_tcb=_NEW_TCB,
        task_top=_NEW_TOP,
        task_low=_NEW_LOW,
        task_high=_NEW_HIGH,
        current_tcb=_NEW_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda a: a == odd_entry,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
        elf=elf,
    )
    assert isinstance(sf_seed, SchedulerSeed)
    assert sf_seed.stage == sf2.name and sf_seed.owner == sf2.owner
    assert f"stage={sf2.name}" in sf_seed.evidence and sf_seed.seed.root_pc == odd_entry
    assert (
        sf_seed.seed.root_reason == "task-entry"
        and sf_seed.seed.sp == _NEW_TOP + ctx.sp_offset
    )
    assert sf_seed.seed.regs[5] == fill

    # Omitting reg 1 from start-first-sp-popped uses .get(1, 0) cleanly (refusal, not TypeError/KeyError).
    sf2_no_ra = _snap(profile, sf2.pc, sp=_NEW_TOP + profile.frame_bytes)
    assert (
        build_riscv_stage_seed(
            profile,
            sf2,
            snapshot=replace(
                sf2_no_ra,
                registers={k: v for k, v in sf2_no_ra.registers.items() if k != 1},
            ),
            read=odd_mem.read,
            context=ctx,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == odd_entry,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
        )
        == "scheduler-restore-window-inconsistent"
    )
    assert (
        _seed(
            sf0,
            _snap(profile, sf0.pc, sp=_ISR_SP),
            tcb=_NEW_TCB,
            top=-4,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        == "scheduler-saved-context-unavailable"
    )
    assert (
        _seed(
            sf0,
            _snap(profile, sf0.pc, sp=_ISR_SP),
            m=odd_mem,
            tcb=_NEW_TCB,
            top=1,
            low=0,
            high=0x2000,
        )
        != "scheduler-saved-context-unavailable"
    )

    # trap-entry, trap-prologue-saving, trap-prologue-tcb-written exact upper-32 masking & sp.
    high_regs = {reg: (1 << 40) | (0x300 + reg) for reg in range(1, 32)}
    te_seed = _seed(
        trap0,
        _snap(
            profile,
            trap0.pc,
            sp=_OLD_TOP + profile.frame_bytes,
            mcause=MCAUSE_EXC_ECALL_M,
            mepc=odd_leaf,
            regs=high_regs,
        ),
    )
    assert isinstance(te_seed, SchedulerSeed)
    assert (
        te_seed.stage == "trap-entry"
        and te_seed.owner == trap0.owner
        and f"mcause={MCAUSE_EXC_ECALL_M:#x}" in te_seed.evidence
    )
    assert (
        te_seed.seed.pc == odd_leaf + 4
        and te_seed.seed.sp == _OLD_TOP + profile.frame_bytes
    )
    assert (
        te_seed.seed.regs[2] == _OLD_TOP + profile.frame_bytes
        and te_seed.seed.regs[5] == 0x305
    )
    # ECALL_M resumes at mepc+4 and carries no precise fault diagnostics.
    assert te_seed.fault is None
    te_fault_seed = _seed(
        trap0,
        _snap(
            profile,
            trap0.pc,
            sp=_OLD_TOP + profile.frame_bytes,
            mcause=sync_mcause,
            mepc=odd_leaf,
            regs=high_regs,
        ),
    )
    assert isinstance(te_fault_seed, SchedulerSeed)
    assert (
        te_fault_seed.seed.pc == odd_leaf
        and f"mcause={sync_mcause:#x}" in te_fault_seed.evidence
    )
    assert (
        te_fault_seed.fault is not None
        and te_fault_seed.fault.fault == "Exception:IllegalInstruction"
    )

    sav_seed = _seed(
        saving,
        _snap(
            profile,
            saving.pc,
            sp=_OLD_TOP,
            mcause=irq_mcause,
            mepc=odd_leaf,
            regs=high_regs,
        ),
        m=filled_odd_mem,
    )
    assert isinstance(sav_seed, SchedulerSeed)
    assert (
        sav_seed.stage == "trap-prologue-saving"
        and sav_seed.owner == saving.owner
        and sav_seed.evidence
    )
    assert (
        sav_seed.seed.sp == _OLD_TOP + profile.frame_bytes
        and sav_seed.seed.regs[2] == _OLD_TOP + profile.frame_bytes
    )
    assert (
        sav_seed.seed.regs[5]
        == odd_mem.words[
            _OLD_TOP + next(o for r, o, _d in profile.trap_saved_slots if r == 5)
        ]
    )
    assert sav_seed.seed.source == "current" and sav_seed.fault is None
    sav_fault_seed = _seed(
        saving,
        _snap(
            profile,
            saving.pc,
            sp=_OLD_TOP,
            mcause=sync_mcause,
            mepc=odd_leaf,
            regs=high_regs,
        ),
        m=filled_odd_mem,
    )
    assert isinstance(sav_fault_seed, SchedulerSeed)
    assert sav_fault_seed.fault is not None and sav_fault_seed.fault.precise

    tw_seed = _seed(
        tcb_written,
        _snap(profile, tcb_written.pc, sp=_OLD_TOP, mcause=irq_mcause, mepc=odd_leaf),
        m=filled_odd_mem,
    )
    assert isinstance(tw_seed, SchedulerSeed)
    assert (
        tw_seed.stage == "trap-prologue-tcb-written"
        and tw_seed.owner == tcb_written.owner
        and tw_seed.evidence
    )
    assert (
        tw_seed.seed.sp == _OLD_TOP + profile.frame_bytes
        and tw_seed.seed.regs[2] == _OLD_TOP + profile.frame_bytes
    )
    assert (
        tw_seed.seed.source == "current"
        and tw_seed.seed.regs[5] == odd_mem.words[_OLD_TOP + 2 * 4]
    )
    tw_fault_seed = _seed(
        tcb_written,
        _snap(profile, tcb_written.pc, sp=_OLD_TOP, mcause=sync_mcause, mepc=odd_leaf),
        m=filled_odd_mem,
    )
    assert isinstance(tw_fault_seed, SchedulerSeed)
    assert tw_fault_seed.fault is not None and tw_fault_seed.fault.precise

    # trap-prologue-epc-saved and switch-before-update decode with entry_pc unproven, so an
    # unstarted-looking frame stays a saved (running) context, and irq_bounds must accept exact endpoints.
    unstarted_cur = _Mem(4)
    unstarted_cur.write_frame(
        _OLD_TOP, epc=odd_entry, ra=_EXIT_PC, fill=fill, unstarted=True
    )
    for st_obj, sp_val in (
        (epc_saved, _OLD_TOP),
        (sw_before, _ISR_LOW),
        (sw_before, _ISR_HIGH),
    ):
        r_cur = build_riscv_stage_seed(
            profile,
            st_obj,
            snapshot=_snap(
                profile, st_obj.pc, sp=sp_val, mcause=irq_mcause, mepc=odd_entry
            ),
            read=_FilledRvMem(unstarted_cur).read,
            context=ctx,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == odd_entry,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
        )
        assert isinstance(r_cur, SchedulerSeed)
        assert (
            r_cur.seed.source == "saved"
            and r_cur.stage == st_obj.name
            and r_cur.evidence
        )
        assert r_cur.seed.pc == odd_entry

    # switch-after-update accepts exact _ISR_LOW/_ISR_HIGH irq_bounds; restore stages check sync non-ecall refusal.
    for sp_edge in (_ISR_LOW, _ISR_HIGH):
        r_sw_after = _seed(
            sw_after,
            _snap(profile, sw_after.pc, sp=sp_edge, mcause=irq_mcause),
            m=filled_odd_mem,
            tcb=_NEW_TCB,
            top=_NEW_TOP,
            low=_NEW_LOW,
            high=_NEW_HIGH,
        )
        assert (
            isinstance(r_sw_after, SchedulerSeed)
            and r_sw_after.stage == "switch-after-update"
            and r_sw_after.evidence
        )
    for st_obj, sp_val in (
        (sw_after, _ISR_SP),
        (rest_loaded, _OLD_TOP),
        (rest_popped, _OLD_TOP + profile.frame_bytes),
    ):
        assert (
            _seed(st_obj, _snap(profile, st_obj.pc, sp=sp_val, mcause=sync_mcause))
            == "exception-frame-type-unproven"
        )

    # restore-sp-popped exact fields (unstarted + current) and bad-mepc odd/bit1 checks + upper mask.
    r_pop_cur = _seed(
        rest_popped,
        _snap(
            profile,
            rest_popped.pc,
            sp=_OLD_TOP + profile.frame_bytes,
            mcause=irq_mcause,
            mepc=odd_leaf,
            regs=high_regs,
        ),
        m=filled_odd_mem,
    )
    assert (
        isinstance(r_pop_cur, SchedulerSeed)
        and r_pop_cur.stage == "restore-sp-popped"
        and r_pop_cur.evidence
    )
    assert (
        r_pop_cur.seed.sp == _OLD_TOP + profile.frame_bytes
        and r_pop_cur.seed.regs[2] == _OLD_TOP + profile.frame_bytes
    )
    assert r_pop_cur.seed.regs[5] == 0x305 and r_pop_cur.seed.source == "current"

    _unstarted_pop = _Mem(4)
    _unstarted_pop.write_frame(
        _NEW_TOP, epc=_TASK_ENTRY_PC, ra=_EXIT_PC, fill=fill, unstarted=True
    )
    r_pop_unstarted = _seed(
        rest_popped,
        _snap(
            profile,
            rest_popped.pc,
            sp=_NEW_TOP + profile.frame_bytes,
            mcause=irq_mcause,
            mepc=_TASK_ENTRY_PC,
            regs=high_regs,
        ),
        m=_FilledRvMem(_unstarted_pop),
        tcb=_NEW_TCB,
        top=_NEW_TOP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
    )
    assert isinstance(r_pop_unstarted, SchedulerSeed)
    assert (
        r_pop_unstarted.seed.source == "unstarted"
        and r_pop_unstarted.seed.root_pc == _TASK_ENTRY_PC
    )
    assert (
        r_pop_unstarted.seed.root_reason == "task-entry"
        and r_pop_unstarted.seed.sp == _NEW_TOP + profile.frame_bytes
    )
    assert (
        r_pop_unstarted.seed.regs[2] == _NEW_TOP + profile.frame_bytes
        and r_pop_unstarted.seed.regs[5] == 0x305
    )
    assert (
        _seed(
            rest_popped,
            _snap(
                profile,
                rest_popped.pc,
                sp=_OLD_TOP + profile.frame_bytes,
                mcause=irq_mcause,
                mepc=_TASK_LEAF_PC,
            ),
            m=filled_odd_mem,
        )
        == "scheduler-restore-window-inconsistent"
    )

    # riscv_interrupted_frame_matches: boundaries, populated out-of-range, big-endian, sp_offset=None, mstatus_offset=None, unstarted=False.
    frame_sz = 31 * 4
    exact_low = _OLD_TOP
    exact_high = _OLD_TOP + frame_sz
    snap_sw = _snap(profile, sw_before.pc, sp=_ISR_SP, mcause=irq_mcause)
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
            mstatus_offset=frame_sz - 4,
            exit_pc=_EXIT_PC,
        )
        is True
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
            mstatus_offset=None,
            exit_pc=_EXIT_PC,
        )
        is True
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
            mstatus_offset=0,
        )
        is False
    )  # status=epc fails MPP check safely
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low + 4,
            exact_high + 4,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
        )
        is False
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high - 4,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
        )
        is False
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
            mstatus_offset=-4,
        )
        is False
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_leaf,
            mstatus_offset=frame_sz,
        )
        is False
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            exact_low,
            exact_high,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=_TASK_LEAF_PC,
        )
        is False
    )  # catches & ~2!
    assert (
        riscv_interrupted_frame_matches(
            _NEW_TOP,
            _NEW_LOW,
            _NEW_HIGH,
            snap_sw,
            ctx,
            read=filled_odd_mem.read,
            endian="little",
            expected_epc=odd_entry,
            exit_pc=_EXIT_PC,
        )
        is False
    )  # unstarted returns False!

    # Big-endian frame and top_of_stack=0 / sp_offset=None.
    be_bytes = bytearray(frame_sz)
    be_bytes[0:4] = odd_leaf.to_bytes(4, "big")
    for reg in range(5, 32):
        be_bytes[(reg - 3) * 4 : (reg - 2) * 4] = (0x1000 + reg).to_bytes(4, "big")
    be_bytes[4:8] = (odd_entry + 4).to_bytes(4, "big")
    be_bytes[frame_sz - 4 :] = (MSTATUS_MPP_MACHINE | 0x80).to_bytes(4, "big")

    class _BeMem:
        def read(self, addr: int, size: int) -> bytes | None:
            if addr >= _OLD_TOP and addr + size <= _OLD_TOP + frame_sz:
                off = addr - _OLD_TOP
                return bytes(be_bytes[off : off + size])
            if addr >= 0 and addr + size <= frame_sz:
                return bytes(be_bytes[addr : addr + size])
            return None

    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_TOP,
            _OLD_TOP + frame_sz,
            snap_sw,
            ctx,
            read=_BeMem().read,
            endian="big",
            expected_epc=odd_leaf,
        )
        is True
    )
    assert (
        riscv_interrupted_frame_matches(
            0,
            -0x100,
            0x200,
            snap_sw,
            ctx,
            read=_BeMem().read,
            endian="big",
            expected_epc=odd_leaf,
        )
        is False
    )


def test_riscv_decode_task_frame_returns_ok_reason() -> None:
    from freertos.backtrace.scheduler_seed_riscv import _riscv_decode_task_frame

    mem = _Mem(4)
    mem.write_frame(
        _OLD_TOP,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        fill=RISCV32_INTEGER.fill_word,
    )
    seed, reason = _riscv_decode_task_frame(
        RISCV32_INTEGER,
        top=_OLD_TOP,
        read=mem.read,
        endian="little",
        low=_OLD_LOW,
        high=_OLD_HIGH,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: address == _TASK_ENTRY_PC,
        allow_unstarted=False,
    )
    assert reason == "ok"
    assert seed is not None
    assert seed.pc == _TASK_LEAF_PC


def _classified_fpu(profile, pc: int):
    stage = classify_riscv_stage(profile, pc)
    assert not isinstance(stage, str)
    assert stage is not None
    return stage


def _int_attr_fpu(value: int | None) -> int:
    assert value is not None
    return value


# --- RISC-V FPU clean/dirty stage seeds and runtime switch -------------------


def _riscv_fpu_fixture(xlen: int = 32):
    from freertos.stack_frame_profile import select_context
    from tests.unit.freertos.test_riscv_scheduler_switch import (
        _synthetic_freertos_riscv_fpu_elf,
    )

    word = xlen // 8
    fpu_size = 8 if word == 8 else 4
    fpu_bytes = 33 * fpu_size
    elf = _synthetic_freertos_riscv_fpu_elf(xlen=xlen, fpu_reg_size=fpu_size)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    selection = select_context(elf)
    assert selection.reason == "ok"
    assert selection.context is not None and selection.alt_context is not None
    return (
        elf,
        profile,
        selection.context,
        selection.alt_context,
        word,
        fpu_bytes,
    )


def _write_riscv_fpu_frame(
    mem: _Mem,
    word: int,
    fpu_bytes: int,
    top: int,
    *,
    epc: int,
    ra: int,
    dirty: bool,
    fill: int,
    unstarted: bool = False,
    gpr_values: dict[int, int] | None = None,
) -> None:
    mstatus = MSTATUS_MPP_MACHINE | 0x80 | (0x6000 if dirty else 0x4000)
    total = 31 * word + (fpu_bytes if dirty else 0)
    for offset in range(0, total, word):
        mem.words[top + offset] = fill
    mem.words[top] = epc
    mem.words[top + word] = mstatus
    shift = fpu_bytes if dirty else 0
    mem.words[top + shift + 2 * word] = ra
    for reg in range(5, 32):
        if unstarted:
            value = fill
        elif gpr_values is not None and reg in gpr_values:
            value = gpr_values[reg]
        else:
            value = 0x1000 + reg
        mem.words[top + shift + (reg - 2) * word] = value
    mem.words[top + shift + 30 * word] = 0


def _assert_seed_common(
    out: SchedulerSeed | str,
    stage,
    source,
    *,
    sp=None,
    pc=None,
) -> SchedulerSeed:
    assert isinstance(out, SchedulerSeed), out
    assert out.stage == stage.name
    assert out.owner == stage.owner
    assert isinstance(out.evidence, str) and out.evidence.startswith(
        f"stage={stage.name} seed={stage.seed} pc={stage.pc:#x} "
    )
    assert out.seed.source == source
    assert out.seed.regs[2] == out.seed.sp
    if sp is not None:
        assert out.seed.sp == sp
    if pc is not None:
        assert out.seed.pc == pc
    return out


def test_riscv_fpu_prologue_saving_stages_clean_and_dirty():
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed

    _elf, profile, basic, fpu, word, fpu_bytes = _riscv_fpu_fixture(32)
    assert (
        _int_attr_fpu(profile.fpu_alloc_pc) is not None
        and _int_attr_fpu(profile.fpu_join_pc) is not None
    )
    assert _int_attr_fpu(profile.mstatus_store_pc) is not None
    mask = 0xFFFFFFFF
    mem = _Mem(word)
    gpr_values = {reg: 0x3000 + reg for reg in range(5, 32)}
    # Basic prologue before any FPU allocation: sp shifted by 31 * W only.
    live_sp = _OLD_TOP
    _write_riscv_fpu_frame(
        mem,
        word,
        fpu_bytes,
        live_sp,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=False,
        fill=0xA5A5A5A5,
        gpr_values=gpr_values,
    )
    stage_before = _classified_fpu(profile, _int_attr_fpu(profile.fpu_alloc_pc))
    assert not isinstance(stage_before, str) and stage_before.name == (
        "trap-prologue-saving"
    )
    snap = _snap(
        profile,
        _int_attr_fpu(profile.fpu_alloc_pc),
        sp=live_sp,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC,
        mstatus=MSTATUS_MPP_MACHINE | 0x80,
    )
    out = build_riscv_stage_seed(
        profile,
        stage_before,
        snapshot=snap,
        read=mem.read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=live_sp,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        fpu_context=fpu,
    )
    out = _assert_seed_common(out, stage_before, "current", sp=live_sp + 31 * word)
    assert 3 not in out.seed.regs
    assert out.seed.regs[5] == gpr_values[5]

    # Interior FPU save block: sp already decremented by 31 * W + 33 * F.
    fpu_pc = next(
        pc for pc, st in profile.stages.items() if st.name == "trap-prologue-fpu-saving"
    )
    stage_fpu = _classified_fpu(profile, fpu_pc)
    assert not isinstance(stage_fpu, str)
    assert stage_fpu is not None
    fpu_live = _OLD_TOP
    fpu_mem = _Mem(word)
    _write_riscv_fpu_frame(
        fpu_mem,
        word,
        fpu_bytes,
        fpu_live + fpu_bytes,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=False,
        fill=0xA5A5A5A5,
        gpr_values=gpr_values,
    )
    snap_fpu = _snap(
        profile,
        fpu_pc,
        sp=fpu_live,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC,
    )
    out_fpu = build_riscv_stage_seed(
        profile,
        stage_fpu,
        snapshot=snap_fpu,
        read=fpu_mem.read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=fpu_live,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        fpu_context=fpu,
    )
    out_fpu = _assert_seed_common(
        out_fpu,
        stage_fpu,
        "current",
        sp=(fpu_live + 31 * word + fpu_bytes) & mask,
    )
    assert 3 not in out_fpu.seed.regs
    assert out_fpu.seed.regs[5] == gpr_values[5]
    assert out_fpu.seed.regs[8] == 0x3008
    # Bounds and unreadable stack failures in the FPU save stage.
    bad_bounds = build_riscv_stage_seed(
        profile,
        stage_fpu,
        snapshot=_snap(profile, fpu_pc, sp=_OLD_HIGH - 10, mepc=_TASK_LEAF_PC),
        read=fpu_mem.read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=None,
        fpu_context=fpu,
    )
    assert bad_bounds == "scheduler-frame-outside-task-stack"
    unreadable = build_riscv_stage_seed(
        profile,
        stage_fpu,
        snapshot=_snap(profile, fpu_pc, sp=fpu_live, mepc=_TASK_LEAF_PC),
        read=_Mem(word).read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=fpu_live,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=None,
        fpu_context=fpu,
    )
    assert unreadable == "scheduler-context-unreadable"

    # At fpu_join_pc (before mstatus store): live mstatus.FS selects layout.
    stage_join = _classified_fpu(profile, _int_attr_fpu(profile.fpu_join_pc))
    assert not isinstance(stage_join, str) and stage_join.name == (
        "trap-prologue-saving"
    )
    for dirty, live_sp in ((True, _OLD_TOP), (False, _OLD_TOP)):
        join_mem = _Mem(word)
        _write_riscv_fpu_frame(
            join_mem,
            word,
            fpu_bytes,
            live_sp + (fpu_bytes if dirty else 0),
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=False,
            fill=0xA5A5A5A5,
            gpr_values=gpr_values,
        )
        live_mstatus = MSTATUS_MPP_MACHINE | 0x80 | (0x6000 if dirty else 0x4000)
        res = build_riscv_stage_seed(
            profile,
            stage_join,
            snapshot=_snap(
                profile,
                _int_attr_fpu(profile.fpu_join_pc),
                sp=live_sp,
                mepc=_TASK_LEAF_PC,
                mstatus=live_mstatus,
            ),
            read=join_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=live_sp,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res,
            stage_join,
            "current",
            sp=live_sp + 31 * word + (fpu_bytes if dirty else 0),
        )
        assert res.seed.regs[5] == gpr_values[5]

    # After the mstatus store: stacked mstatus.FS selects the layout, not live FS.
    post_store_pc = _int_attr_fpu(profile.mstatus_store_pc) + 4
    stage_post = _classified_fpu(profile, post_store_pc)
    assert not isinstance(stage_post, str) and stage_post.name == (
        "trap-prologue-saving"
    )
    for dirty in (True, False):
        stacked_mem = _Mem(word)
        live_sp = _OLD_TOP
        _write_riscv_fpu_frame(
            stacked_mem,
            word,
            fpu_bytes,
            live_sp + (fpu_bytes if dirty else 0),
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=False,
            fill=0xA5A5A5A5,
            gpr_values=gpr_values,
        )
        stacked_mstatus = MSTATUS_MPP_MACHINE | 0x80 | (0x6000 if dirty else 0x4000)
        stacked_mem.words[live_sp + word] = stacked_mstatus
        live_mstatus = MSTATUS_MPP_MACHINE | 0x80 | (0x4000 if dirty else 0x6000)
        res = build_riscv_stage_seed(
            profile,
            stage_post,
            snapshot=_snap(
                profile,
                post_store_pc,
                sp=live_sp,
                mepc=_TASK_LEAF_PC,
                mstatus=live_mstatus,
            ),
            read=stacked_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=live_sp,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res,
            stage_post,
            "current",
            sp=live_sp + 31 * word + (fpu_bytes if dirty else 0),
        )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_post,
            snapshot=_snap(
                profile,
                post_store_pc,
                sp=_OLD_TOP,
                mepc=_TASK_LEAF_PC,
            ),
            read=_Mem(word).read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-context-unreadable"
    )
    slotless_mem = _Mem(word)
    slotless_mem.words[_OLD_TOP + word] = MSTATUS_MPP_MACHINE | 0x80 | 0x4000
    assert (
        build_riscv_stage_seed(
            profile,
            stage_post,
            snapshot=_snap(
                profile,
                post_store_pc,
                sp=_OLD_TOP,
                mepc=_TASK_LEAF_PC,
            ),
            read=slotless_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-context-unreadable"
    )
    bounds_mem = _Mem(word)
    bounds_sp = _OLD_HIGH - 8
    bounds_mem.words[bounds_sp + word] = MSTATUS_MPP_MACHINE | 0x80 | 0x4000
    assert (
        build_riscv_stage_seed(
            profile,
            stage_post,
            snapshot=_snap(
                profile,
                post_store_pc,
                sp=bounds_sp,
                mepc=_TASK_LEAF_PC,
            ),
            read=bounds_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-frame-outside-task-stack"
    )


def test_riscv_fpu_tcb_written_and_saved_decode_stages():
    from freertos.backtrace.riscv_scheduler_switch import RiscvSchedulerStage
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed

    _elf, profile, basic, fpu, word, fpu_bytes = _riscv_fpu_fixture(32)
    mask = 0xFFFFFFFF
    gpr_values = {reg: 0x4000 + reg for reg in range(5, 32)}
    written_pc = profile.trap_tcb_store_pc + 4
    stage_written = _classified_fpu(profile, written_pc)
    assert not isinstance(stage_written, str) and stage_written.name == (
        "trap-prologue-tcb-written"
    )
    for dirty, top in ((True, _OLD_TOP), (False, _OLD_TOP)):
        mem = _Mem(word)
        _write_riscv_fpu_frame(
            mem,
            word,
            fpu_bytes,
            top,
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=dirty,
            fill=0xA5A5A5A5,
            gpr_values=gpr_values,
        )
        res = build_riscv_stage_seed(
            profile,
            stage_written,
            snapshot=_snap(
                profile,
                written_pc,
                sp=top,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=top,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res,
            stage_written,
            "current",
            sp=(top + 31 * word + (fpu_bytes if dirty else 0)) & mask,
        )
        assert 3 not in res.seed.regs
        assert res.seed.regs[5] == gpr_values[5]
        assert res.seed.regs[8] == 0x4008
    assert (
        build_riscv_stage_seed(
            profile,
            stage_written,
            snapshot=_snap(profile, written_pc, sp=_OLD_TOP, mepc=_TASK_LEAF_PC),
            read=_Mem(word).read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-context-unreadable"
    )
    # A dirty frame overflowing the recorded task stack fails bounds.
    tight_top = _OLD_HIGH - 31 * word
    tight_mem = _Mem(word)
    _write_riscv_fpu_frame(
        tight_mem,
        word,
        fpu_bytes,
        tight_top,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=True,
        fill=0xA5A5A5A5,
    )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_written,
            snapshot=_snap(
                profile,
                written_pc,
                sp=tight_top,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=tight_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=tight_top,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-frame-outside-task-stack"
    )

    # Saved-tcb decode selects dirty FPU vs clean basic layouts.
    epc_pc = profile.async_epc_store_pc + 4
    stage_epc = _classified_fpu(profile, epc_pc)
    assert not isinstance(stage_epc, str) and stage_epc.name == (
        "trap-prologue-epc-saved"
    )
    for dirty in (True, False):
        mem = _Mem(word)
        _write_riscv_fpu_frame(
            mem,
            word,
            fpu_bytes,
            _OLD_TOP,
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=dirty,
            fill=0xA5A5A5A5,
        )
        res = build_riscv_stage_seed(
            profile,
            stage_epc,
            snapshot=_snap(
                profile,
                epc_pc,
                sp=_ISR_SP,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res,
            stage_epc,
            "saved",
            sp=(_OLD_TOP + 31 * word + (fpu_bytes if dirty else 0)) & mask,
            pc=_TASK_LEAF_PC,
        )
        assert res.seed.regs[5] == 0x1005

    # start-first stages decode clean initial frames through the FPU selection.
    unstarted_start_mem = _Mem(word)
    _write_riscv_fpu_frame(
        unstarted_start_mem,
        word,
        fpu_bytes,
        _NEW_TOP,
        epc=_TASK_ENTRY_PC,
        ra=_EXIT_PC,
        dirty=False,
        fill=basic.fill_word,
        unstarted=True,
    )
    for pc, sp_value, extra_regs in (
        (profile.start_first_start, _ISR_SP, None),
        (profile.start_first_sp_load_pc + 4, _NEW_TOP, None),
        (
            profile.start_first_ret_pc,
            _NEW_TOP + profile.frame_bytes,
            {1: _TASK_ENTRY_PC},
        ),
    ):
        stage_start = _classified_fpu(profile, pc)
        assert not isinstance(stage_start, str)
        assert stage_start is not None
        res = build_riscv_stage_seed(
            profile,
            stage_start,
            snapshot=_snap(profile, pc, sp=sp_value, regs=extra_regs),
            read=unstarted_start_mem.read,
            context=basic,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda addr: addr == _TASK_ENTRY_PC,
            fpu_context=fpu,
        )
        res = _assert_seed_common(res, stage_start, "unstarted")
        assert res.seed.root_reason == "task-entry"

    # switch-before-update decodes the dirty saved frame with the FPU context.
    pending = _classified_fpu(profile, _int_attr_fpu(profile.switch_update_pc))
    assert not isinstance(pending, str) and pending.name == "switch-before-update"
    dirty_mem = _Mem(word)
    _write_riscv_fpu_frame(
        dirty_mem,
        word,
        fpu_bytes,
        _OLD_TOP,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=True,
        fill=0xA5A5A5A5,
    )
    switch_out = build_riscv_stage_seed(
        profile,
        pending,
        snapshot=_snap(
            profile,
            _int_attr_fpu(profile.switch_update_pc),
            sp=_ISR_SP,
            mcause=(1 << 31) | 7,
            mepc=_TASK_LEAF_PC,
        ),
        read=dirty_mem.read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=None,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
        fpu_context=fpu,
    )
    switch_out = _assert_seed_common(
        switch_out, pending, "saved", sp=_OLD_TOP + 31 * word + fpu_bytes
    )

    # restore-sp-loaded decodes clean/dirty frames and rejects sp mismatches.
    stage_loaded = _classified_fpu(profile, profile.restore_load_sp_pc + 4)
    assert not isinstance(stage_loaded, str)
    assert stage_loaded.name == "restore-sp-loaded"
    for dirty in (True, False):
        mem = _Mem(word)
        _write_riscv_fpu_frame(
            mem,
            word,
            fpu_bytes,
            _OLD_TOP,
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=dirty,
            fill=0xA5A5A5A5,
        )
        res = build_riscv_stage_seed(
            profile,
            stage_loaded,
            snapshot=_snap(
                profile,
                stage_loaded.pc,
                sp=_OLD_TOP,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res,
            stage_loaded,
            "current",
            sp=(_OLD_TOP + 31 * word + (fpu_bytes if dirty else 0)) & mask,
            pc=_TASK_LEAF_PC,
        )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_loaded,
            snapshot=_snap(
                profile,
                stage_loaded.pc,
                sp=_OLD_TOP + 4,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=dirty_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-saved-sp-inconsistent"
    )
    # restore-fpu-popped handles dirty/clean frames and unstarted tasks.
    stage_popped_fpu = _classified_fpu(
        profile, _int_attr_fpu(profile.restore_fpu_join_pc)
    )
    assert not isinstance(stage_popped_fpu, str)
    assert stage_popped_fpu.name == "restore-fpu-popped"
    for dirty in (True, False):
        mem = _Mem(word)
        _write_riscv_fpu_frame(
            mem,
            word,
            fpu_bytes,
            _OLD_TOP,
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=dirty,
            fill=0xA5A5A5A5,
        )
        expected_sp = _OLD_TOP + (fpu_bytes if dirty else 0)
        res = build_riscv_stage_seed(
            profile,
            stage_popped_fpu,
            snapshot=_snap(
                profile,
                stage_popped_fpu.pc,
                sp=expected_sp,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda addr: addr == _TASK_ENTRY_PC,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res,
            stage_popped_fpu,
            "current",
            sp=(_OLD_TOP + 31 * word + (fpu_bytes if dirty else 0)) & mask,
            pc=_TASK_LEAF_PC,
        )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_popped_fpu,
            snapshot=_snap(
                profile,
                stage_popped_fpu.pc,
                sp=_OLD_TOP + 4,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=dirty_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-psp-inconsistent"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_popped_fpu,
            snapshot=_snap(
                profile,
                stage_popped_fpu.pc,
                sp=_OLD_TOP + fpu_bytes,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=_Mem(word).read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-context-unreadable"
    )
    unstarted_mem = _Mem(word)
    _write_riscv_fpu_frame(
        unstarted_mem,
        word,
        fpu_bytes,
        _NEW_TOP,
        epc=_TASK_ENTRY_PC,
        ra=_EXIT_PC,
        dirty=False,
        fill=basic.fill_word,
        unstarted=True,
    )
    unstarted = build_riscv_stage_seed(
        profile,
        stage_popped_fpu,
        snapshot=_snap(
            profile,
            stage_popped_fpu.pc,
            sp=_NEW_TOP,
            mcause=(1 << 31) | 7,
            mepc=_TASK_ENTRY_PC,
        ),
        read=unstarted_mem.read,
        context=basic,
        endian="little",
        task_tcb=_NEW_TCB,
        task_top=_NEW_TOP,
        task_low=_NEW_LOW,
        task_high=_NEW_HIGH,
        current_tcb=_NEW_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        fpu_context=fpu,
    )
    unstarted = _assert_seed_common(
        unstarted, stage_popped_fpu, "unstarted", pc=_TASK_ENTRY_PC
    )
    assert unstarted.seed.root_reason == "task-entry"

    # Restore-fpu-popped decode failure returns the decoder reason.
    header_only = _Mem(word)
    header_only.words[_OLD_TOP + word] = MSTATUS_MPP_MACHINE | 0x80 | 0x4000
    assert (
        build_riscv_stage_seed(
            profile,
            stage_popped_fpu,
            snapshot=_snap(
                profile,
                stage_popped_fpu.pc,
                sp=_OLD_TOP,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=header_only.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "no-saved-context"
    )
    # A stage classification without an FPU block uses the basic frame.
    base_elf = _build_rv_elf(32)
    base_profile, base_reason = build_riscv_profile(base_elf)
    assert base_reason == "ok" and base_profile is not None
    base_mem = _Mem(4)
    base_mem.write_frame(
        _OLD_TOP,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        fill=RISCV32_INTEGER.fill_word,
    )
    plain_stage = RiscvSchedulerStage(
        "restore-fpu-popped",
        "new",
        "restore-frame",
        base_profile.restore_mret_pc,
        "processed_source",
        "detail",
    )
    plain = build_riscv_stage_seed(
        base_profile,
        plain_stage,
        snapshot=_snap(
            base_profile,
            base_profile.restore_mret_pc,
            sp=_OLD_TOP,
            mcause=(1 << 31) | 7,
            mepc=_TASK_LEAF_PC,
        ),
        read=base_mem.read,
        context=RISCV32_INTEGER,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
    )
    plain = _assert_seed_common(
        plain, plain_stage, "current", sp=_OLD_TOP + base_profile.frame_bytes
    )

    # restore-sp-popped enforces exact clean/dirty frame sizes and unstarted roots.
    stage_mret = _classified_fpu(profile, profile.restore_mret_pc)
    assert not isinstance(stage_mret, str)
    assert stage_mret.name == "restore-sp-popped"
    for dirty in (True, False):
        mem = _Mem(word)
        _write_riscv_fpu_frame(
            mem,
            word,
            fpu_bytes,
            _OLD_TOP,
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=dirty,
            fill=0xA5A5A5A5,
        )
        expected_sp = _OLD_TOP + 31 * word + (fpu_bytes if dirty else 0)
        res = build_riscv_stage_seed(
            profile,
            stage_mret,
            snapshot=_snap(
                profile,
                profile.restore_mret_pc,
                sp=expected_sp,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda addr: addr == _TASK_ENTRY_PC,
            fpu_context=fpu,
        )
        res = _assert_seed_common(
            res, stage_mret, "current", sp=expected_sp & mask, pc=_TASK_LEAF_PC
        )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_mret,
            snapshot=_snap(
                profile,
                profile.restore_mret_pc,
                sp=_OLD_TOP + 4,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=dirty_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-psp-inconsistent"
    )
    assert (
        build_riscv_stage_seed(
            profile,
            stage_mret,
            snapshot=_snap(
                profile,
                profile.restore_mret_pc,
                sp=_OLD_TOP + 31 * word + fpu_bytes,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=_Mem(word).read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "scheduler-context-unreadable"
    )
    unstarted = build_riscv_stage_seed(
        profile,
        stage_mret,
        snapshot=_snap(
            profile,
            profile.restore_mret_pc,
            sp=_NEW_TOP + 31 * word,
            mcause=(1 << 31) | 7,
            mepc=_TASK_ENTRY_PC,
        ),
        read=unstarted_mem.read,
        context=basic,
        endian="little",
        task_tcb=_NEW_TCB,
        task_top=_NEW_TOP,
        task_low=_NEW_LOW,
        task_high=_NEW_HIGH,
        current_tcb=_NEW_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        fpu_context=fpu,
    )
    unstarted = _assert_seed_common(unstarted, stage_mret, "unstarted")
    assert unstarted.seed.root_pc == _TASK_ENTRY_PC


def test_riscv_fpu_trap_csr_and_interrupted_frame_matching():
    from freertos.backtrace.riscv_scheduler_switch import RiscvSchedulerStage
    from freertos.backtrace.scheduler_seed_riscv import (
        _riscv_dirty_at,
        _riscv_trap_csrs_ok,
        riscv_interrupted_frame_matches,
    )

    _elf, profile, basic, fpu, word, fpu_bytes = _riscv_fpu_fixture(32)
    mem = _Mem(word)
    gpr_mstatus = MSTATUS_MPP_MACHINE | 0x80
    snap = _snap(
        profile,
        profile.trap_start,
        sp=_OLD_TOP,
        mcause=2,
        mepc=_TASK_LEAF_PC,
    )
    stage = RiscvSchedulerStage(
        "restore-fpu-popped",
        "new",
        "restore-frame",
        _int_attr_fpu(profile.restore_fpu_join_pc),
        "processed_source",
        "detail",
    )
    assert _riscv_trap_csrs_ok(profile, stage, snap) == (
        "exception-frame-type-unproven"
    )
    assert (
        _riscv_trap_csrs_ok(
            profile,
            stage,
            _snap(
                profile,
                profile.trap_start,
                sp=_OLD_TOP,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
        )[0]
        is True
    )
    assert (
        _riscv_dirty_at(
            mem.read,
            _OLD_TOP,
            profile.mstatus_offset,
            word=word,
            endian="little",
            low=_OLD_LOW,
            high=_OLD_HIGH,
        )
        is None
    )
    for dirty in (True, False):
        frame_mem = _Mem(word)
        _write_riscv_fpu_frame(
            frame_mem,
            word,
            fpu_bytes,
            _OLD_TOP,
            epc=_TASK_LEAF_PC,
            ra=_TASK_ENTRY_PC + 8,
            dirty=dirty,
            fill=0xA5A5A5A5,
        )
        assert riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            snap,
            basic,
            read=frame_mem.read,
            endian="little",
            expected_epc=_TASK_LEAF_PC,
            mstatus_offset=profile.mstatus_offset,
            exit_pc=_EXIT_PC,
            fpu_context=fpu,
        )
        assert not riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            snap,
            basic,
            read=frame_mem.read,
            endian="little",
            expected_epc=_TASK_LEAF_PC + 4,
            mstatus_offset=profile.mstatus_offset,
            exit_pc=_EXIT_PC,
            fpu_context=fpu,
        )
        # Out-of-range status offset, bounds overflow, and unreadable raw frame.
        assert not riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            snap,
            basic,
            read=frame_mem.read,
            endian="little",
            expected_epc=_TASK_LEAF_PC,
            mstatus_offset=fpu.sp_offset,
            fpu_context=fpu,
        )
        assert not riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_TOP + 31 * word - word,
            snap,
            basic,
            read=frame_mem.read,
            endian="little",
            expected_epc=_TASK_LEAF_PC,
            mstatus_offset=profile.mstatus_offset,
            fpu_context=fpu,
        )
        assert not riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            snap,
            basic,
            read=_Mem(word).read,
            endian="little",
            expected_epc=_TASK_LEAF_PC,
            mstatus_offset=profile.mstatus_offset,
            fpu_context=fpu,
        )
    # Non-Machine MPP, null bounds, short header, and unstarted frames fail.
    bad_mpp = _Mem(word)
    _write_riscv_fpu_frame(
        bad_mpp,
        word,
        fpu_bytes,
        _OLD_TOP,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=False,
        fill=0xA5A5A5A5,
    )
    bad_mpp.words[_OLD_TOP + word] = 0x80
    assert not riscv_interrupted_frame_matches(
        _OLD_TOP,
        _OLD_LOW,
        _OLD_HIGH,
        snap,
        basic,
        read=bad_mpp.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        fpu_context=fpu,
    )
    assert not riscv_interrupted_frame_matches(
        _OLD_TOP,
        None,
        _OLD_HIGH,
        snap,
        basic,
        read=bad_mpp.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        fpu_context=fpu,
    )
    header_only = _Mem(word)
    header_only.words[_OLD_TOP + word] = gpr_mstatus | 0x4000
    assert not riscv_interrupted_frame_matches(
        _OLD_TOP,
        _OLD_LOW,
        _OLD_HIGH,
        snap,
        basic,
        read=header_only.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        fpu_context=fpu,
    )


def test_riscv_fpu_runtime_switch_classification_with_fpu_context():
    from dataclasses import replace

    from freertos.backtrace.riscv_scheduler_switch import RiscvSchedulerStage
    from freertos.backtrace.switch_runtime import (
        resolve_riscv_switch_runtime_stage,
    )

    elf, profile, basic, fpu, word, fpu_bytes = _riscv_fpu_fixture(32)
    runtime_profile = replace(
        profile,
        switch_update_pc=None,
        switch_after_update_pc=None,
        switch_static_reason="scheduler-profile-mismatch:vTaskSwitchContext:update-count",
        stages={
            pc: st
            for pc, st in profile.stages.items()
            if st.function != "vTaskSwitchContext"
        },
    )
    pending = _classified_fpu(runtime_profile, runtime_profile.switch_start + 4)
    assert not isinstance(pending, str) and pending.name == "switch-runtime-pending"
    dirty_old = _Mem(word)
    _write_riscv_fpu_frame(
        dirty_old,
        word,
        fpu_bytes,
        _OLD_TOP,
        epc=_TASK_LEAF_PC + 8,
        ra=_TASK_ENTRY_PC + 12,
        dirty=True,
        fill=0xA5A5A5A5,
    )
    snap_irq = _snap(
        runtime_profile,
        pending.pc,
        sp=_ISR_SP,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC + 8,
    )
    before = resolve_riscv_switch_runtime_stage(
        runtime_profile,
        pending,
        snapshot=snap_irq,
        read=dirty_old.read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda a: a == _TASK_ENTRY_PC,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
        elf=elf,
        find_interrupted_task=lambda *_a: (_OLD_TCB, _OLD_TOP),
        fpu_context=fpu,
    )
    assert before == RiscvSchedulerStage(
        "switch-before-update",
        "old",
        "saved-tcb",
        pending.pc,
        "vTaskSwitchContext",
        "vTaskSwitchContext before pxCurrentTCB update (runtime CSR/frame match)",
    )
    dirty_new = _Mem(word)
    _write_riscv_fpu_frame(
        dirty_new,
        word,
        fpu_bytes,
        _NEW_TOP,
        epc=_TASK_LEAF_PC + 16,
        ra=_TASK_ENTRY_PC + 20,
        dirty=True,
        fill=0xA5A5A5A5,
    )
    seen_args: list[tuple[object, ...]] = []

    def _finder(snp, ctx, fpu_ctx, mstatus_off, exit_pc):
        seen_args.append((snp, ctx, fpu_ctx, mstatus_off, exit_pc))
        return (_OLD_TCB, _OLD_TOP)

    snap_ecall = _snap(
        runtime_profile,
        pending.pc,
        sp=_ISR_SP,
        mcause=11,
        mepc=_TASK_LEAF_PC + 4,
    )
    after = resolve_riscv_switch_runtime_stage(
        runtime_profile,
        pending,
        snapshot=snap_ecall,
        read=dirty_new.read,
        context=basic,
        endian="little",
        task_tcb=_NEW_TCB,
        task_top=_NEW_TOP,
        task_low=_NEW_LOW,
        task_high=_NEW_HIGH,
        current_tcb=_NEW_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda a: a == _TASK_ENTRY_PC,
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
        elf=elf,
        find_interrupted_task=_finder,
        fpu_context=fpu,
    )
    assert after == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        pending.pc,
        "vTaskSwitchContext",
        "vTaskSwitchContext after pxCurrentTCB update (distinct outgoing task matched)",
    )
    assert seen_args == [
        (snap_ecall, basic, fpu, runtime_profile.mstatus_offset, _EXIT_PC)
    ]
    # A dirty target frame without a matching finder fails closed.
    assert (
        resolve_riscv_switch_runtime_stage(
            runtime_profile,
            pending,
            snapshot=snap_ecall,
            read=dirty_new.read,
            context=basic,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda a: a == _TASK_ENTRY_PC,
            irq_bounds=(_ISR_LOW, _ISR_HIGH),
            elf=elf,
            find_interrupted_task=None,
            fpu_context=fpu,
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )


def test_riscv_seed_helpers_forward_stack_bounds(monkeypatch):
    import freertos.backtrace.scheduler_seed_riscv as seeds

    orig_read_slot = seeds.read_slot

    def checked_read_slot(
        read, address, width, endian, *, stack_low=None, stack_high=None
    ):
        assert stack_low is not None and stack_high is not None
        return orig_read_slot(
            read,
            address,
            width,
            endian,
            stack_low=stack_low,
            stack_high=stack_high,
        )

    def checked_decode(func):
        def _wrapped(*args, **kwargs):
            assert kwargs.get("stack_low") is not None
            assert kwargs.get("stack_high") is not None
            return func(*args, **kwargs)

        return _wrapped

    orig_entry = seeds._riscv_entry_candidate

    def checked_entry(read, **kwargs):
        assert kwargs.get("low") is not None
        assert kwargs.get("high") is not None
        return orig_entry(read, **kwargs)

    monkeypatch.setattr(seeds, "read_slot", checked_read_slot)
    monkeypatch.setattr(
        seeds, "decode_saved_context", checked_decode(seeds.decode_saved_context)
    )
    monkeypatch.setattr(
        seeds,
        "decode_riscv_saved_context",
        checked_decode(seeds.decode_riscv_saved_context),
    )
    monkeypatch.setattr(seeds, "_riscv_entry_candidate", checked_entry)

    test_riscv_fpu_prologue_saving_stages_clean_and_dirty()
    test_riscv_fpu_tcb_written_and_saved_decode_stages()
    test_riscv_fpu_trap_csr_and_interrupted_frame_matching()
    test_riscv_fpu_runtime_switch_classification_with_fpu_context()
    test_build_riscv_stage_seed_covers_all_stages(32)
    test_build_riscv_stage_seed_covers_all_stages(64)
    test_riscv_scheduler_seed_edge_guards_and_all_branches()


def test_riscv_interrupted_frame_boundaries_and_selection_edge():
    from freertos.backtrace.scheduler_seed_riscv import (
        _riscv_decode_task_frame,
        _riscv_dirty_at,
        _riscv_trap_csrs_ok,
        build_riscv_stage_seed,
        riscv_interrupted_frame_matches,
    )

    _elf, profile, basic, fpu, word, fpu_bytes = _riscv_fpu_fixture(32)
    total = 31 * word + fpu_bytes
    top = _OLD_TOP
    frame_mem = _Mem(word)
    _write_riscv_fpu_frame(
        frame_mem,
        word,
        fpu_bytes,
        top,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=True,
        fill=0xA5A5A5A5,
        unstarted=True,
    )
    # Make the basic-layout view look unstarted while the dirty FPU frame is saved.
    frame_mem.words[top + 2 * word] = 0
    snap = _snap(
        profile,
        _int_attr_fpu(profile.switch_update_pc),
        sp=_ISR_SP,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC,
    )
    assert riscv_interrupted_frame_matches(
        top,
        top,
        top + total,
        snap,
        basic,
        read=frame_mem.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        exit_pc=_EXIT_PC,
        fpu_context=fpu,
    )
    assert not riscv_interrupted_frame_matches(
        top,
        top,
        top + total,
        snap,
        basic,
        read=frame_mem.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        exit_pc=_EXIT_PC,
        fpu_context=None,
    )
    # The dirty branch must use the FS mask rather than OR-ing it into the header.
    clean_mem = _Mem(word)
    _write_riscv_fpu_frame(
        clean_mem,
        word,
        fpu_bytes,
        top,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=False,
        fill=0xA5A5A5A5,
    )
    assert riscv_interrupted_frame_matches(
        top,
        top,
        top + 31 * word,
        snap,
        basic,
        read=clean_mem.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=profile.mstatus_offset,
        exit_pc=_EXIT_PC,
        fpu_context=fpu,
    )
    # Header at status offset zero exercises the inclusive lower status bound.
    zero_mem = _Mem(word)
    header = 0x80007810
    _write_riscv_fpu_frame(
        zero_mem,
        word,
        fpu_bytes,
        top,
        epc=header,
        ra=_TASK_ENTRY_PC + 8,
        dirty=True,
        fill=0xA5A5A5A5,
    )
    assert riscv_interrupted_frame_matches(
        top,
        top,
        top + total,
        snap,
        basic,
        read=zero_mem.read,
        endian="little",
        expected_epc=header,
        mstatus_offset=0,
        exit_pc=_EXIT_PC,
        fpu_context=fpu,
    )
    # Header at the inclusive upper status bound (last frame word).
    upper_mem = _Mem(word)
    _write_riscv_fpu_frame(
        upper_mem,
        word,
        fpu_bytes,
        top,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=True,
        fill=0xA5A5A5A5,
    )
    upper_status_off = total - word
    upper_mem.words[top + upper_status_off] = header
    assert riscv_interrupted_frame_matches(
        top,
        top,
        top + total,
        snap,
        basic,
        read=upper_mem.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=upper_status_off,
        exit_pc=_EXIT_PC,
        fpu_context=fpu,
    )
    # A status offset past the frame is refused when the header read is bounded.
    assert not riscv_interrupted_frame_matches(
        top,
        top,
        top + total + word,
        snap,
        basic,
        read=frame_mem.read,
        endian="little",
        expected_epc=_TASK_LEAF_PC,
        mstatus_offset=total - word + 1,
        exit_pc=_EXIT_PC,
        fpu_context=fpu,
    )
    # _riscv_dirty_at rejects reads outside the explicit stack span.
    assert (
        _riscv_dirty_at(
            frame_mem.read,
            top,
            profile.mstatus_offset,
            word=word,
            endian="little",
            low=top + 2 * word,
            high=top + total,
        )
        is None
    )
    assert (
        _riscv_dirty_at(
            frame_mem.read,
            top,
            profile.mstatus_offset,
            word=word,
            endian="little",
            low=top,
            high=top + word,
        )
        is None
    )
    assert (
        _riscv_dirty_at(
            frame_mem.read,
            top,
            profile.mstatus_offset,
            word=word,
            endian="little",
            low=top,
            high=top + total,
        )
        is True
    )

    # Sync trap-entry status and CSR guards.
    from freertos.backtrace.riscv_scheduler_switch import RiscvSchedulerStage

    entry_stage = RiscvSchedulerStage(
        "trap-entry",
        "old",
        "trap-entry-live",
        profile.trap_start,
        "freertos_risc_v_trap_handler",
        "detail",
    )
    sync_snap = _snap(
        profile, profile.trap_start, sp=_OLD_TOP, mcause=2, mepc=_TASK_LEAF_PC
    )
    assert _riscv_trap_csrs_ok(profile, entry_stage, sync_snap) == (False, 2)
    # Zero/odd mepc and interrupt cause 11 resume edge cases.
    snapshot_zero = _snap(profile, profile.trap_start, sp=_OLD_TOP, mcause=11, mepc=0)
    assert (
        build_riscv_stage_seed(
            profile,
            entry_stage,
            snapshot=snapshot_zero,
            read=frame_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=top,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        )
        == "exception-context-unproven"
    )
    interrupt_seed = _assert_seed_common(
        build_riscv_stage_seed(
            profile,
            entry_stage,
            snapshot=_snap(
                profile,
                profile.trap_start,
                sp=_OLD_TOP,
                mcause=(1 << 31) | 11,
                mepc=_TASK_LEAF_PC,
            ),
            read=frame_mem.read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=top,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
        ),
        entry_stage,
        "current",
    )
    assert interrupt_seed.seed.pc == _TASK_LEAF_PC
    # Default mstatus offset zero decodes a word that carries both PC and Dirty bits.
    default_mem = _Mem(word)
    default_code = 0x80006010
    for register, offset in fpu.registers:
        default_mem.words[top + offset] = 0x500 + register
    default_mem.words[top] = default_code
    seed, reason = _riscv_decode_task_frame(
        basic,
        top=top,
        read=default_mem.read,
        endian="little",
        low=_OLD_LOW,
        high=_OLD_HIGH,
        exit_pc=_EXIT_PC,
        is_entry=None,
        allow_unstarted=False,
        fpu_context=fpu,
    )
    assert reason == "ok" and seed is not None
    assert seed.pc == default_code
    assert seed.sp == top + fpu.sp_offset
    # A non-FPU profile stage without an mstatus slot still succeeds on basic decode.
    base_elf = _build_rv_elf(32)
    base_profile, base_reason = build_riscv_profile(base_elf)
    assert base_reason == "ok" and base_profile is not None
    base_mem = _Mem(4)
    base_mem.write_frame(
        _OLD_TOP,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        fill=RISCV32_INTEGER.fill_word,
    )
    base_mem.words.pop(_OLD_TOP + base_profile.mstatus_offset)
    plain_stage = RiscvSchedulerStage(
        "restore-fpu-popped",
        "new",
        "restore-frame",
        base_profile.restore_mret_pc,
        "processed_source",
        "detail",
    )
    assert isinstance(
        build_riscv_stage_seed(
            base_profile,
            plain_stage,
            snapshot=_snap(
                base_profile,
                base_profile.restore_mret_pc,
                sp=_OLD_TOP,
                mcause=(1 << 31) | 7,
                mepc=_TASK_LEAF_PC,
            ),
            read=base_mem.read,
            context=RISCV32_INTEGER,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda addr: addr == _TASK_ENTRY_PC,
        ),
        SchedulerSeed,
    )


def test_riscv_fpu_saving_stage_mstatus_store_boundary_and_vectored_seed():
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed

    elf, profile, basic, fpu, word, fpu_bytes = _riscv_fpu_fixture(32)
    assert _int_attr_fpu(profile.mstatus_store_pc) is not None
    mem = _Mem(word)
    gpr_values = {reg: 0x6000 + reg for reg in range(5, 32)}
    # At pc == mstatus_store_pc, live mstatus.FS still decides the layout.
    _write_riscv_fpu_frame(
        mem,
        word,
        fpu_bytes,
        _OLD_TOP + fpu_bytes,
        epc=_TASK_LEAF_PC,
        ra=_TASK_ENTRY_PC + 8,
        dirty=False,
        fill=0xA5A5A5A5,
        gpr_values=gpr_values,
    )
    # Stacked mstatus slot deliberately says Clean while live mstatus says Dirty.
    mem.words[_OLD_TOP + word] = MSTATUS_MPP_MACHINE | 0x80 | 0x4000
    stage = _classified_fpu(profile, _int_attr_fpu(profile.mstatus_store_pc))
    assert not isinstance(stage, str) and stage.name == "trap-prologue-saving"
    live_dirty = _snap(
        profile,
        _int_attr_fpu(profile.mstatus_store_pc),
        sp=_OLD_TOP,
        mepc=_TASK_LEAF_PC,
        mstatus=MSTATUS_MPP_MACHINE | 0x80 | 0x6000,
    )
    res = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=live_dirty,
        read=mem.read,
        context=basic,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=None,
        fpu_context=fpu,
    )
    res = _assert_seed_common(
        res,
        stage,
        "current",
        sp=_OLD_TOP + 31 * word + fpu_bytes,
    )
    assert res.seed.regs[5] == gpr_values[5]

    # A vectored mtvec slot resolves through the ELF passed to stage seeding.
    vec_base = 0x80040000
    slot_pc = vec_base + 4 * 7
    from tests.support.freertos_backtrace_oracles import encode_riscv_jal

    vec_elf = ElfImage(
        pointer_size=elf.pointer_size,
        endian=elf.endian,
        machine=elf.machine,
        sections=(
            *elf.sections,
            ElfSection(
                ".vec",
                vec_base,
                (
                    b"\x00" * (4 * 7) + encode_riscv_jal(slot_pc, profile.trap_start)
                ).ljust(4 * 8, b"\x00"),
                SHF_EXECINSTR,
                1,
            ),
        ),
        symbols=elf.symbols,
        anchors=elf.anchors,
    )
    vectored_snap = _snap(
        profile,
        profile.trap_start,
        sp=_OLD_TOP,
        mcause=(1 << 31) | 7,
        mepc=_TASK_LEAF_PC,
        mtvec=vec_base | 1,
    )
    entry_stage = _classified_fpu(profile, profile.trap_start)
    assert not isinstance(entry_stage, str)
    assert entry_stage is not None
    assert isinstance(
        build_riscv_stage_seed(
            profile,
            entry_stage,
            snapshot=vectored_snap,
            read=_Mem(word).read,
            context=basic,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=None,
            fpu_context=fpu,
            elf=vec_elf,
        ),
        SchedulerSeed,
    )
