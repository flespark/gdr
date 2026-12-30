"""Unit tests for generic RISC-V live seed, CSR validation, and trap transitions."""

from __future__ import annotations

import struct
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from core.backtrace.unwind import UnwindMetadata, unwind_chain
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.backtrace.unwind_gdb import live_seed_detail
from core.backtrace.unwind_riscv import (
    MCAUSE_EXC_ECALL_M,
    MSTATUS_FS_CLEAN,
    MSTATUS_FS_DIRTY,
    MSTATUS_FS_MASK,
    MSTATUS_MPP_MACHINE,
    RiscvSnapshot,
    RiscvTrapFrameLayout,
    RiscvTrapSetup,
    RiscvTrapSpan,
    decode_riscv_mcause,
    prepare_riscv_handler_unwind,
    resolve_riscv_irq_stack_bounds_detail,
    riscv_exception_guard,
    riscv_fault_precision,
    riscv_live_seed_detail,
    riscv_mtvec_targets_entry,
    riscv_snapshot,
    riscv_trap_transition_factory,
    u_xlen_mask,
)
from core.backtrace.unwind_segments import (
    MAX_EXCEPTION_READ_BYTES,
    ExceptionTransitionContext,
    StackSegment,
)
from core.elf import CodeSymbol, ElfImage, ElfSection


class _Memory:
    def __init__(self, chunks: dict[int, bytes]) -> None:
        self.chunks = dict(chunks)

    def __call__(self, address: int, size: int) -> bytes | None:
        out = bytearray()
        cursor = address
        while len(out) < size:
            matched = None
            for base, blob in self.chunks.items():
                if base <= cursor < base + len(blob):
                    offset = cursor - base
                    take = min(size - len(out), len(blob) - offset)
                    out.extend(blob[offset : offset + take])
                    cursor += take
                    matched = take
                    break
            if matched is None:
                return None
        return bytes(out)


class _FakeGdbError(Exception):
    pass


def _fake_gdb(regs: dict[str, int], *, fail_on: set[str] | None = None):
    fail = fail_on or set()

    class _Frame:
        def pc(self):
            if "pc" in fail:
                raise _FakeGdbError("pc unavailable")
            return regs["pc"]

        def read_register(self, name: str):
            if name in fail or name not in regs:
                raise _FakeGdbError(f"{name} unavailable")
            return regs[name]

    return SimpleNamespace(error=_FakeGdbError, newest_frame=lambda: _Frame())


def _base_rv32_regs() -> dict[str, int]:
    return {
        "pc": 0x80001010,
        "sp": 0x8001FFE0,
        "ra": 0x80001008,
        "gp": 0x80008000,
        "tp": 0,
        "t0": 1,
        "t1": 2,
        "t2": 3,
        "s0": 0x80020000,
        "s1": 0x11,
        "a0": 0,
        "a1": 1,
        "a2": 2,
        "a3": 3,
        "a4": 4,
        "a5": 5,
        "a6": 6,
        "a7": 7,
        "s2": 0x22,
        "s3": 0x33,
        "s4": 0x44,
        "s5": 0x55,
        "s6": 0x66,
        "s7": 0x77,
        "s8": 0x88,
        "s9": 0x99,
        "s10": 0xAA,
        "s11": 0xBB,
        "t3": 4,
        "t4": 5,
        "t5": 6,
        "t6": 7,
        "mstatus": MSTATUS_MPP_MACHINE | 0x80,
        "mcause": -0x7FFFFFF9,  # signed 0x80000007
        "mepc": -0x7FFFEFE0,  # signed 0x80001020
        "mtvec": -0x7FFFF000,  # signed 0x80001000
    }


def _pack_words(base: int, values: list[int], *, word: int = 4) -> dict[int, bytes]:
    fmt = "<I" if word == 4 else "<Q"
    return {
        base + index * word: struct.pack(fmt, value & ((1 << (word * 8)) - 1))
        for index, value in enumerate(values)
    }


def _span_with_layout(
    *, epc_offset: int | None = 0, sync_addend: int = 4
) -> RiscvTrapSpan:
    layout = RiscvTrapFrameLayout(
        frame_bytes=128,
        total_frame_bytes=128,
        reg_offsets={1: 4, 8: 32, 9: 36},
        epc_offset=epc_offset,
        mstatus_offset=120,
        epc_sync_addend=sync_addend,
        frame_pointer_register=8 if epc_offset is None else None,
    )
    return RiscvTrapSpan(
        entry=0x80001000,
        save_complete=0x80001040,
        call_start=0x80001040,
        call_end=0x80001050,
        exit_end=0x80001090,
        layout=layout,
        refused_spans=(
            (0x80001004, 0x80001040, "exception-frame-incomplete"),
            (0x80001050, 0x80001090, "scheduler-transition-unproven"),
        ),
        evidence=("test-span",),
    )


def test_mcause_decode_and_guard():
    assert u_xlen_mask(32) == 0xFFFFFFFF
    assert decode_riscv_mcause(-0x7FFFFFF9, 32) == (True, 7)
    assert decode_riscv_mcause(MCAUSE_EXC_ECALL_M, 32) == (False, 11)
    assert riscv_exception_guard(0x80000007, 0x80001000, xlen=32) is None
    assert riscv_exception_guard((1 << 63) | 16, 0x80001000, xlen=64) is None
    assert (
        riscv_exception_guard(0x80000002, 0x80001000, xlen=32)
        == "exception-number-unverified"
    )
    assert (
        riscv_exception_guard(MCAUSE_EXC_ECALL_M, 0x80001000, xlen=32)
        == "scheduler-transition-unproven"
    )
    assert (
        riscv_exception_guard(MCAUSE_EXC_ECALL_M, 0x80001000, xlen=32, allow_ecall=True)
        is None
    )
    assert (
        riscv_exception_guard(2, 0x80001000, xlen=32, allow_sync=False)
        == "exception-frame-type-unproven"
    )
    assert riscv_exception_guard(64, 0x80001000, xlen=32) == "exception-number-invalid"
    assert riscv_exception_guard(2, 0x80001000, xlen=32) is None
    for code in (0, 1, 2, 4, 5, 6, 7):
        assert riscv_exception_guard(code, 0x80001000, xlen=32) is None
    for unmodeled in (3, 8, 9, 10, 12, 13, 15, 24):
        assert (
            riscv_exception_guard(unmodeled, 0x80001000, xlen=32)
            == "exception-frame-type-unproven"
        )

    assert riscv_fault_precision(0x80000007, 32, mepc=0x80001020) is None
    assert riscv_fault_precision(MCAUSE_EXC_ECALL_M, 32, mepc=0x80001020) is None
    assert riscv_fault_precision(24, 32, mepc=0x80001020) is None
    ill = riscv_fault_precision(2, 32, mepc=0x80001020, mtval=0x1234)
    assert ill is not None
    assert ill.precise is True
    assert ill.fault == "Exception:IllegalInstruction"
    assert "mcause=0x2" in ill.evidence
    assert "mepc=0x80001020" in ill.evidence
    assert "mtval=0x1234" in ill.evidence
    load_fault = riscv_fault_precision(5, 64, mepc=0x80001020, mtval=None)
    assert load_fault is not None
    assert load_fault.fault == "Exception:LoadAccessFault"
    assert "mtval=" not in load_fault.evidence


def test_riscv_snapshot_and_live_seed_mask_signed_gdb_ints():
    regs = _base_rv32_regs()
    fake_gdb = _fake_gdb(regs)
    snap, reason = riscv_snapshot(xlen=32, gdb_module=fake_gdb)
    assert reason == "ok"
    assert snap is not None
    assert snap.mcause == 0x80000007
    assert snap.mepc == 0x80001020
    assert snap.mtvec == 0x80001000
    assert snap.mtval is None
    assert snap.registers[2] == 0x8001FFE0

    snap_mtval, reason_mtval = riscv_snapshot(
        xlen=32, gdb_module=_fake_gdb({**regs, "mtval": 0xDEAD0001})
    )
    assert reason_mtval == "ok"
    assert snap_mtval is not None and snap_mtval.mtval == 0xDEAD0001

    seed_no_csr, reason = riscv_live_seed_detail(
        "riscv32", gdb_module=_fake_gdb(regs, fail_on={"mcause"})
    )
    assert reason == "ok"
    assert seed_no_csr is not None
    assert seed_no_csr.exception_number is None

    seed_with_csr, reason = riscv_live_seed_detail(
        "riscv32", require_exception_registers=True, gdb_module=fake_gdb
    )
    assert reason == "ok"
    assert seed_with_csr is not None
    assert seed_with_csr.exception_number == 0x80000007

    _, fail_gpr = riscv_snapshot(xlen=32, gdb_module=_fake_gdb(regs, fail_on={"sp"}))
    assert fail_gpr == "live-registers-unavailable"
    _, fail_csr = riscv_snapshot(xlen=32, gdb_module=_fake_gdb(regs, fail_on={"mtvec"}))
    assert fail_csr == "exception-registers-unavailable"
    assert (
        riscv_live_seed_detail("riscv32", gdb_module=None)[1]
        == "live-registers-unavailable"
    )


@pytest.mark.parametrize("isa,bits", [("riscv32", 32), ("riscv64", 64), (None, None)])
def test_gdb_live_riscv_seed_preserves_xlen_and_skips_csrs(isa, bits):
    regs = {**_base_rv32_regs(), "pc": -8, "sp": -16, "ra": -4}
    active_gdb = _fake_gdb(regs, fail_on={"mstatus", "mcause", "mepc", "mtvec"})
    seed, reason = live_seed_detail("riscv", isa, root_pc=0x1000, gdb_module=active_gdb)
    assert reason == "ok" and seed is not None
    limit = (1 << bits) if bits is not None else 0
    assert (seed.pc, seed.sp, seed.regs[1], seed.regs[2]) == (
        limit - 8,
        limit - 16,
        limit - 4,
        limit - 16,
    )
    assert seed.root_pc == 0x1000 and seed.exception_number is None


def test_resolve_irq_stack_bounds_precedence():
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x80000000, b"\x00" * 0x100, 0x4, 1),),
        nobits_sections=((".irq_stack", 0x80020000, 0x1000),),
    )
    assert resolve_riscv_irq_stack_bounds_detail(
        stack_object_bounds=lambda: (0x80030000, 0x80031000),
        elf=elf,
    ) == (0x80030000, 0x80031000, "symbol:isr_stack")
    assert resolve_riscv_irq_stack_bounds_detail(
        symbol_lookup={"__StackLimit": 0x8001E000, "_sp": 0x80020000}.get,
        elf=elf,
    ) == (0x8001E000, 0x80020000, "linker:__StackLimit.._sp")
    assert resolve_riscv_irq_stack_bounds_detail(
        symbol_lookup={"__stack_start__": 0x80040000, "__STACKSIZE__": 0x1000}.get,
        hart_id=1,
    ) == (0x80041000, 0x80042000, "linker:__stack_start__+__STACKSIZE__")
    assert resolve_riscv_irq_stack_bounds_detail(elf=elf) == (
        0x80020000,
        0x80021000,
        "section:.irq_stack",
    )
    assert resolve_riscv_irq_stack_bounds_detail() is None


def test_prepare_handler_refuses_bad_csrs_bounds_and_regions():
    span = _span_with_layout()
    task_seg = StackSegment(
        ident="task:0x80010000",
        owner="task:0x80010000",
        low=0x80011000,
        high=0x80012000,
        source="task-stack",
        stack="process",
        kind="task",
    )

    def irq_bounds():
        return (0x8001F000, 0x80020000, "symbol:isr_stack")

    base_regs = {2: 0x8001FFE0, 8: 0x80011E00, 1: 0x80001048}

    def _snap(**overrides) -> RiscvSnapshot:
        defaults: dict[str, Any] = {
            "xlen": 32,
            "pc": 0x80002000,
            "sp": 0x8001FFE0,
            "mstatus": MSTATUS_MPP_MACHINE,
            "mcause": 0x80000007,
            "mepc": 0x80003000,
            "mtvec": 0x80001000,
            "registers": base_regs,
        }
        defaults.update(overrides)
        return RiscvSnapshot(**defaults)

    def _reject_reason(snap: RiscvSnapshot, target_span=span) -> str:
        res = prepare_riscv_handler_unwind(
            snap,
            root_pc=snap.pc,
            span=target_span,
            task_segment=task_seg,
            irq_stack_bounds=irq_bounds,
            nest_count=1,
            endian="little",
            task_frame_resolver=lambda _ctx: 0x80011E00,
        )
        assert isinstance(res, tuple)
        return res[0]

    assert _reject_reason(_snap(pc=0x80001010)) == "exception-frame-incomplete"
    assert _reject_reason(_snap(pc=0x80001054)) == "scheduler-transition-unproven"
    assert _reject_reason(_snap(mtvec=0x80009001)) == "exception-vector-unproven"
    assert _reject_reason(_snap(mstatus=0)) == "unsupported-exception-model"
    assert _reject_reason(_snap(sp=0x80011E00)) == "exception-stack-outside-bounds"
    assert (
        _reject_reason(_snap(pc=span.entry, sp=0x8001FFE0))
        == "exception-task-context-conflict"
    )
    deferred_span = _span_with_layout(epc_offset=None)
    res_nested = prepare_riscv_handler_unwind(
        _snap(),
        root_pc=0x80002000,
        span=deferred_span,
        task_segment=task_seg,
        irq_stack_bounds=irq_bounds,
        nest_count=2,
        endian="little",
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    assert isinstance(res_nested, tuple) and res_nested[0] == "nested-trap-epc-unproven"


@pytest.mark.parametrize(
    "at_entry,live_mstatus,saved_mstatus,has_status_slot,accepted",
    [
        pytest.param(False, 0, 0x1880, True, True, id="saved-machine-mpp"),
        pytest.param(False, 0, 0, True, False, id="saved-user-mpp"),
        pytest.param(False, 0x880, 0x1880, True, False, id="live-supervisor-mpp"),
        pytest.param(False, 0, 0x1880, False, False, id="no-saved-status-slot"),
        pytest.param(True, 0, 0x1880, True, False, id="raw-entry"),
    ],
)
def test_rv64_trap_dispatch_uses_saved_mpp_when_live_mstatus_is_clear(
    at_entry, live_mstatus, saved_mstatus, has_status_slot, accepted
):
    span = _span_with_layout()
    span = replace(
        span,
        layout=RiscvTrapFrameLayout(
            frame_bytes=256,
            total_frame_bytes=256,
            reg_offsets={1: 8},
            epc_offset=0,
            mstatus_offset=16 if has_status_slot else None,
        ),
    )
    task = StackSegment(
        ident="task",
        owner="task",
        low=0x80011000,
        high=0x80012000,
        source="task-stack",
        stack="process",
        kind="task",
    )
    frame_addr, task_pc = 0x80011E00, 0x80003000
    mem = _Memory(
        _pack_words(frame_addr, [task_pc, 0, saved_mstatus] + [0] * 29, word=8)
    )
    pc = span.entry if at_entry else span.call_start
    sp = frame_addr if at_entry else 0x8001FFE0
    setup = prepare_riscv_handler_unwind(
        RiscvSnapshot(
            xlen=64,
            pc=pc,
            sp=sp,
            mstatus=live_mstatus,
            mcause=0x8000000000000007,
            mepc=task_pc,
            mtvec=span.entry,
            registers={2: sp, 8: frame_addr},
        ),
        root_pc=task_pc,
        span=span,
        task_segment=task,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:isr_stack"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda ctx: ctx.registers[8],
        read=mem,
    )
    if accepted:
        assert isinstance(setup, RiscvTrapSetup)
        assert setup.seed.at_exception_entry
    else:
        assert isinstance(setup, tuple) and setup[0] == "unsupported-exception-model"


def _make_riscv_cross_stack_env(
    *, epc_offset: int | None = 0, mcause: int = 0x80000007
):
    span = _span_with_layout(epc_offset=epc_offset, sync_addend=4)
    # Functions:
    # - trap dispatch: 0x80001040..0x80001050 (ra = caller inside trap call)
    # - tick_isr:      0x80002000..0x80002040 (uses CFI sp+16, ra at cfa-4)
    # - task_leaf:     0x80003000..0x80003040 (uses CFI sp+32, ra at cfa-4)
    # - task_root:     0x80004000..0x80004040 (stops at task-exit)
    cfi = CfiTable.from_rows(
        [
            (
                0x80002000,
                0x80002040,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -4)}),
            ),
            (
                0x80003000,
                0x80003040,
                CfiRow(CfaRule(2, 32), {1: RegisterRule("offset", -4)}),
            ),
        ],
        return_register=1,
        address_size=4,
    )
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x80001000, b"\x00" * 0x4000, 0x4, 1),),
        symbols=(
            CodeSymbol("trap_entry", 0x80001000, 0x90),
            CodeSymbol("tick_isr", 0x80002000, 0x40),
            CodeSymbol("task_leaf", 0x80003000, 0x40),
            CodeSymbol("task_root", 0x80004000, 0x40),
        ),
    )
    meta = UnwindMetadata(
        elf=elf,
        arch="riscv",
        cfi_tables=(cfi,),
        ehabi=None,
        return_register=1,
        frame_pointer_register=8,
    )
    task_seg = StackSegment(
        ident="task:0x80010000",
        owner="task:0x80010000",
        low=0x80011000,
        high=0x80012000,
        source="task-stack",
        stack="process",
        kind="task",
    )
    frame_addr = 0x80011E00
    interrupted_sp = frame_addr + 128  # 0x80011E80
    # ISR stack at 0x8001FFE0: tick_isr frame size 16 -> return ra at 0x8001FFEC = 0x80001044
    # Task stack at frame_addr: 128-byte trap frame
    # Task interrupted frame at 0x80011E80: task_leaf size 32 -> return ra at 0x80011E9C = 0x80004010
    mem_map = {}
    mem_map.update(_pack_words(0x8001FFE0 + 12, [0x80001044]))
    trap_words = [0] * 32
    if epc_offset is not None:
        trap_words[0] = 0x80003014 if (mcause & 0x80000000) == 0 else 0x80003010
    trap_words[1] = 0x80003888
    trap_words[8] = 0x12345678  # interrupted s0
    trap_words[9] = 0x87654321
    trap_words[30] = MSTATUS_MPP_MACHINE | 0x80
    mem_map.update(_pack_words(frame_addr, trap_words))
    mem_map.update(_pack_words(interrupted_sp + 28, [0x80004010]))
    return span, meta, task_seg, frame_addr, _Memory(mem_map)


@pytest.mark.parametrize(
    "epc_offset,mcause,expect_source",
    [
        (0, 0x80000007, "riscv-trap-frame:stacked-epc"),
        (0, 2, "riscv-trap-frame:stacked-epc"),
        (None, 0x80000007, "riscv-trap-frame:mepc-csr"),
    ],
)
def test_unwind_chain_crosses_isr_to_task_stack(epc_offset, mcause, expect_source):
    span, meta, task_seg, frame_addr, mem = _make_riscv_cross_stack_env(
        epc_offset=epc_offset, mcause=mcause
    )
    snap = RiscvSnapshot(
        xlen=32,
        pc=0x80002010,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=mcause,
        mepc=0x80003010,
        mtvec=0x80001000,
        registers={1: 0x80001044, 2: 0x8001FFE0, 8: frame_addr},
    )
    setup = prepare_riscv_handler_unwind(
        snap,
        root_pc=0x80004010,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:isr_stack"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda ctx: ctx.registers[8],
    )
    assert not isinstance(setup, tuple)
    result = unwind_chain(
        setup.seed,
        meta,
        read=mem,
        stack_low=setup.exception_segment.low,
        stack_high=setup.exception_segment.high,
        segments=(setup.exception_segment, task_seg),
        current_segment=setup.exception_segment.ident,
        exception_detector=setup.exception_detector,
        exception_hook=setup.exception_hook,
        exception_guard=setup.exception_guard,
    )
    assert [frame.pc for frame in result.frames] == [0x80002010, 0x80003010, 0x80004010]
    assert result.frames[0].segment == setup.exception_segment.ident
    assert result.frames[1].segment == task_seg.ident
    assert result.frames[2].segment == task_seg.ident
    assert result.stop_reason == "task-entry"
    assert result.complete
    assert len(result.transitions) == 1
    assert result.transitions[0].method == "exception"
    assert result.transitions[0].source == expect_source
    assert result.transitions[0].exact_pc is True
    assert result.transitions[0].sp == frame_addr + 128


def test_unwind_chain_at_raw_trap_entry():
    span, meta, task_seg, frame_addr, mem = _make_riscv_cross_stack_env(epc_offset=0)
    interrupted_sp = frame_addr + 128
    snap = RiscvSnapshot(
        xlen=32,
        pc=span.entry,
        sp=interrupted_sp,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=0x80000007,
        mepc=0x80003010,
        mtvec=0x80001000,
        registers={1: 0x80004010, 2: interrupted_sp, 8: 0x11111111},
    )
    setup = prepare_riscv_handler_unwind(
        snap,
        root_pc=0x80004010,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:isr_stack"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _ctx: frame_addr,
    )
    assert not isinstance(setup, tuple)
    result = unwind_chain(
        setup.seed,
        meta,
        read=mem,
        stack_low=setup.exception_segment.low,
        stack_high=setup.exception_segment.high,
        segments=(setup.exception_segment, task_seg),
        current_segment=setup.exception_segment.ident,
        exception_detector=setup.exception_detector,
        exception_hook=setup.exception_hook,
        exception_guard=setup.exception_guard,
    )
    assert [frame.pc for frame in result.frames] == [span.entry, 0x80003010, 0x80004010]
    assert result.transitions[0].source == "riscv-trap-entry-live"
    assert result.stop_reason == "task-entry"
    assert result.complete


def test_transition_factory_edge_failures():
    span, _meta, task_seg, frame_addr, mem = _make_riscv_cross_stack_env(epc_offset=0)
    # Corrupt mstatus.MPP inside stacked trap frame
    bad_mstatus_mem = _Memory({**mem.chunks, frame_addr + 120: struct.pack("<I", 0)})
    setup = prepare_riscv_handler_unwind(
        RiscvSnapshot(
            xlen=32,
            pc=0x80002010,
            sp=0x8001FFE0,
            mstatus=MSTATUS_MPP_MACHINE,
            mcause=0x80000007,
            mepc=0x80003010,
            mtvec=0x80001000,
            registers={1: 0x80001044, 2: 0x8001FFE0, 8: frame_addr},
        ),
        root_pc=0x80004010,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:isr_stack"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _ctx: frame_addr,
    )
    assert not isinstance(setup, tuple)
    ctx = ExceptionTransitionContext(
        value=0x80001044,
        registers={8: frame_addr},
        frame_sp=0x8001FFE0,
        current_segment=setup.exception_segment,
        segments={
            setup.exception_segment.ident: setup.exception_segment,
            task_seg.ident: task_seg,
        },
        process_sp=None,
        read=bad_mstatus_mem,
        stkalign=True,
        remaining_exception_bytes=512,
        guard=setup.exception_guard,
    )
    assert setup.exception_hook(ctx) == "unsupported-exception-model"
    assert (
        setup.exception_hook(replace(ctx, remaining_exception_bytes=16))
        == "exception-read-budget-exceeded"
    )
    assert (
        setup.exception_hook(replace(ctx, read=_Memory({})))
        == "exception-frame-unreadable"
    )
    assert setup.exception_hook(replace(ctx, current_segment=task_seg)) is None
    hook_missing_seg = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _c: frame_addr,
    )
    assert (
        hook_missing_seg(replace(ctx, segments={}))
        == "exception-target-segment-missing"
    )
    hook_resolver_err = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _c: "exception-frame-missing",
    )
    assert hook_resolver_err(ctx) == "exception-frame-missing"
    hook_oob = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _c: 0x80000100,
    )
    assert hook_oob(ctx) == "exception-frame-outside-bounds"


def test_prepare_riscv_handler_unwind_attaches_fault_only_on_sync_faults():
    span = _span_with_layout(epc_offset=0, sync_addend=4)
    task_seg = StackSegment(
        ident="task:1",
        owner="spin",
        low=0x80010000,
        high=0x80012000,
        source="task-recorded",
        stack="process",
        kind="task",
    )
    snap_irq = RiscvSnapshot(
        xlen=32,
        pc=0x80002010,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=0x80000007,
        mepc=0x80003010,
        mtvec=0x80001000,
        registers={1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80011E00},
    )
    setup_irq = prepare_riscv_handler_unwind(
        snap_irq,
        root_pc=0x80004000,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:irq"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _c: 0x80011E00,
    )
    assert not isinstance(setup_irq, tuple)
    assert setup_irq.fault is None

    snap_fault = RiscvSnapshot(
        xlen=32,
        pc=0x80002010,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=2,
        mepc=0x80003010,
        mtvec=0x80001000,
        registers={1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80011E00},
        mtval=0x1337,
    )
    setup_fault = prepare_riscv_handler_unwind(
        snap_fault,
        root_pc=0x80004000,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:irq"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _c: 0x80011E00,
    )
    assert not isinstance(setup_fault, tuple)
    assert setup_fault.fault is not None
    assert setup_fault.fault.fault == "Exception:IllegalInstruction"
    assert "mtval=0x1337" in setup_fault.fault.evidence

    snap_bad = RiscvSnapshot(
        xlen=32,
        pc=0x80002010,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=24,
        mepc=0x80003010,
        mtvec=0x80001000,
        registers={1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80011E00},
    )
    refused = prepare_riscv_handler_unwind(
        snap_bad,
        root_pc=0x80004000,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:irq"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _c: 0x80011E00,
    )
    assert isinstance(refused, tuple) and refused[0] == "exception-frame-type-unproven"


def test_riscv_mtvec_targets_entry_direct_and_vectored():
    from core.backtrace.unwind_riscv import MTVEC_MODE_VECTORED

    def _jal(rd: int, pc: int, target: int) -> bytes:
        offset = target - pc
        word = (
            (((offset >> 20) & 1) << 31)
            | (((offset >> 1) & 0x3FF) << 21)
            | (((offset >> 11) & 1) << 20)
            | (((offset >> 12) & 0xFF) << 12)
            | ((rd & 31) << 7)
            | 111
        )
        return struct.pack("<I", word & 0xFFFFFFFF)

    trap_entry = 0x80001000
    vec_base = 0x80000800
    # Vector slot 0 (sync/base) and slot 7 (machine timer IRQ) jump via `j trap_entry`.
    slot7 = vec_base + 4 * 7
    slot3 = vec_base + 4 * 3
    vec_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", vec_base, b"\x00" * 0x100, 0x6, 4),),
        symbols=(),
    )
    mem = _Memory(
        {
            vec_base: _jal(0, vec_base, trap_entry),
            slot7: _jal(0, slot7, trap_entry),
            slot3: _jal(1, slot3, trap_entry),  # jal x1 (wrong rd) is refused
        }
    )

    assert riscv_mtvec_targets_entry(trap_entry, 0x80000007, 32, trap_entry) is True
    assert (
        riscv_mtvec_targets_entry(
            vec_base | MTVEC_MODE_VECTORED,
            0x80000007,
            32,
            trap_entry,
            read=mem,
        )
        is True
    )
    assert (
        riscv_mtvec_targets_entry(
            vec_base | MTVEC_MODE_VECTORED,
            2,
            32,
            trap_entry,
            read=mem,
        )
        is True
    )
    assert (
        riscv_mtvec_targets_entry(
            vec_base | MTVEC_MODE_VECTORED,
            0x80000003,
            32,
            trap_entry,
            read=mem,
        )
        is False
    )
    assert (
        riscv_mtvec_targets_entry(
            vec_base | MTVEC_MODE_VECTORED,
            0x80000007,
            32,
            trap_entry,
            elf=vec_elf,
            read=None,
        )
        is False
    )

    # prepare_riscv_handler_unwind admits vectored mtvec targeting span.entry
    span = _span_with_layout(epc_offset=0, sync_addend=4)
    task_seg = StackSegment(
        "task:1", "spin", 0x80010000, 0x80012000, "t", "process", "task"
    )
    snap_vec = RiscvSnapshot(
        xlen=32,
        pc=0x80002010,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=0x80000007,
        mepc=0x80003010,
        mtvec=vec_base | MTVEC_MODE_VECTORED,
        registers={1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80011E00},
    )
    ok_vec = prepare_riscv_handler_unwind(
        snap_vec,
        root_pc=0x80004000,
        span=span,
        task_segment=task_seg,
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:irq"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _c: 0x80011E00,
        read=mem,
    )
    assert not isinstance(ok_vec, tuple)


def test_riscv_live_seed_unwinds_t0_return_column_and_caller_saved_cfi(monkeypatch):
    from core.elf import EM_RISCV
    from tests.unit.core.test_unwind import _elf, _Memory

    regs = {**_base_rv32_regs(), "pc": 0x1010, "t0": 0x1040, "a0": 0x1040}
    seed, reason = live_seed_detail(
        "riscv", "riscv32", root_pc=0x1040, gdb_module=_fake_gdb(regs)
    )
    assert reason == "ok" and seed is not None
    assert seed.regs[5] == 0x1040 and seed.regs[10] == 0x1040

    elf = ElfImage.from_bytes(
        _elf(
            is_64=False,
            endian="little",
            machine=EM_RISCV,
            sections=[(".text", 0x1000, b"\x00" * 0x100, 1, 0x4)],
        )
    )
    assert elf is not None
    table = CfiTable((), address_size=4, endian="little")
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(
            CfaRule(2, 16),
            {5: RegisterRule("register", register=10)},
            return_register=5,
        ),
    )
    meta = UnwindMetadata(
        elf=elf,
        arch="riscv",
        cfi_tables=(table,),
        ehabi=None,
        return_register=1,
        frame_pointer_register=8,
    )
    result = unwind_chain(
        seed,
        meta,
        read=_Memory({}),
        stack_low=0x80010000,
        stack_high=0x80030000,
    )
    assert result.complete is True and result.stop_reason == "task-entry"
    assert [f.pc for f in result.frames] == [0x1010, 0x1040]


def _exception_segment() -> StackSegment:
    return StackSegment(
        ident="exception:0x80000007",
        owner="exception:0x80000007",
        low=0x8001F000,
        high=0x80020000,
        source="symbol:isr_stack",
        stack="main",
        kind="exception",
    )


def _task_segment() -> StackSegment:
    return StackSegment(
        ident="task:0x80010000",
        owner="task:0x80010000",
        low=0x80011000,
        high=0x80012000,
        source="task-stack",
        stack="process",
        kind="task",
    )


def _trap_frame(stored_epc: int, *, mstatus: int = MSTATUS_MPP_MACHINE) -> _Memory:
    words = [0] * 32
    words[0] = stored_epc
    words[30] = mstatus
    return _Memory(_pack_words(0x80011E00, words))


def _transition_context(
    *,
    value: int = 0x80001044,
    read: Any = None,
    guard: Any = None,
    remaining_exception_bytes: int = MAX_EXCEPTION_READ_BYTES,
) -> ExceptionTransitionContext:
    exc_seg = _exception_segment()
    task_seg = _task_segment()
    return ExceptionTransitionContext(
        value=value,
        registers={8: 0x80011E00},
        frame_sp=0x80011E00,
        current_segment=exc_seg,
        segments={exc_seg.ident: exc_seg, task_seg.ident: task_seg},
        process_sp=None,
        read=read if read is not None else _Memory({}),
        stkalign=True,
        remaining_exception_bytes=remaining_exception_bytes,
        guard=guard,
    )


def test_riscv_mtvec_rejects_unknown_vector_mode():
    assert riscv_mtvec_targets_entry(0x80000802, 0x80000007, 32, 0x80001000) is False


def test_riscv_fault_precision_without_optional_csrs_reports_mcause_only():
    fault = riscv_fault_precision(0, 32)
    assert fault is not None
    assert fault.fault == "Exception:InstAddrMisaligned"
    assert fault.evidence == "mcause=0x0"


def test_riscv_snapshot_requires_a_live_gdb_and_every_live_gpr():
    assert riscv_snapshot(xlen=32) == (None, "live-registers-unavailable")
    _, reason = riscv_snapshot(
        xlen=32, gdb_module=_fake_gdb(_base_rv32_regs(), fail_on={"t0"})
    )
    assert reason == "live-registers-unavailable"


def test_riscv_live_seed_detail_reports_snapshot_and_gpr_failures():
    assert riscv_live_seed_detail(
        "riscv32", snapshot_reader=lambda: (None, "snapshot-unavailable")
    ) == (None, "snapshot-unavailable")
    regs = _base_rv32_regs()
    assert riscv_live_seed_detail(
        "riscv32", gdb_module=_fake_gdb(regs, fail_on={"pc"})
    ) == (None, "live-registers-unavailable")
    assert riscv_live_seed_detail(
        "riscv32", gdb_module=_fake_gdb(regs, fail_on={"t1"})
    ) == (None, "live-registers-unavailable")


def test_transition_factory_consults_guard_before_the_refused_span():
    span = _span_with_layout()
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    ctx = _transition_context()
    guarded = replace(ctx, guard=lambda _mcause, _pc: "exception-number-unverified")
    assert hook(guarded) == "exception-number-unverified"
    assert hook(replace(ctx, value=0x80001004)) == "exception-frame-incomplete"


def test_transition_factory_raw_entry_requires_a_usable_mepc():
    span = _span_with_layout()
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=None,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    assert hook(_transition_context(value=span.entry)) == "exception-context-unproven"


@pytest.mark.parametrize(
    "stored_epc,expected_pc,expected_reason",
    [
        pytest.param(0x80005000, 0x80004FFC, None, id="stored-epc-wins"),
        pytest.param(4, None, "exception-context-unproven", id="stored-epc-at-addend"),
    ],
)
def test_transition_factory_sync_addend_disambiguation(
    stored_epc, expected_pc, expected_reason
):
    span = _span_with_layout(epc_offset=0, sync_addend=4)
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=MCAUSE_EXC_ECALL_M,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    ctx = _transition_context(read=_trap_frame(stored_epc))
    result = hook(ctx)
    if expected_reason is not None:
        assert result == expected_reason
        return
    assert not isinstance(result, str)
    assert result is not None
    assert result.pc == expected_pc


def test_transition_factory_refuses_deferred_epc_without_a_csr_or_single_level_trap():
    span = _span_with_layout(epc_offset=None)
    nested = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=2,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    assert nested(_transition_context(read=_trap_frame(0x80003010))) == (
        "nested-trap-epc-unproven"
    )
    unproven = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    assert unproven(_transition_context(read=_trap_frame(0x80003010))) == (
        "exception-context-unproven"
    )


@pytest.mark.parametrize("stored_epc", [0, 0x80003011])
def test_transition_factory_refuses_an_invalid_interrupted_pc(stored_epc):
    span = _span_with_layout(epc_offset=0, sync_addend=0)
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    ctx = _transition_context(read=_trap_frame(stored_epc))
    assert hook(ctx) == "exception-frame-pc-invalid"


def test_prepare_riscv_handler_unwind_requires_irq_stack_bounds():
    span = _span_with_layout()
    refused = prepare_riscv_handler_unwind(
        RiscvSnapshot(
            xlen=32,
            pc=span.call_start,
            sp=0x8001FFE0,
            mstatus=MSTATUS_MPP_MACHINE,
            mcause=0x80000007,
            mepc=0x80003010,
            mtvec=span.entry,
            registers={2: 0x8001FFE0, 8: 0x80011E00},
        ),
        root_pc=0x80004000,
        span=span,
        task_segment=_task_segment(),
        irq_stack_bounds=lambda: None,
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    assert isinstance(refused, tuple)
    assert refused[0] == "exception-stack-bounds-unavailable"


def test_prepare_riscv_handler_unwind_reports_an_unproven_saved_transition(
    monkeypatch: pytest.MonkeyPatch,
):
    from core.backtrace import unwind_riscv

    span = _span_with_layout()
    monkeypatch.setattr(
        unwind_riscv, "riscv_trap_transition_factory", lambda **_kwargs: lambda _c: None
    )
    refused = prepare_riscv_handler_unwind(
        RiscvSnapshot(
            xlen=32,
            pc=span.call_start,
            sp=0x8001FFE0,
            mstatus=0,
            mcause=0x80000007,
            mepc=0x80003010,
            mtvec=span.entry,
            registers={2: 0x8001FFE0, 8: 0x80011E00},
        ),
        root_pc=0x80004000,
        span=span,
        task_segment=_task_segment(),
        irq_stack_bounds=lambda: (0x8001F000, 0x80020000, "symbol:isr_stack"),
        nest_count=1,
        endian="little",
        task_frame_resolver=lambda _ctx: 0x80011E00,
        read=_Memory({}),
    )
    assert isinstance(refused, tuple)
    assert refused[0] == "exception-context-unproven"


def test_resolve_irq_stack_bounds_skips_unusable_evidence():
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x80000000, b"\x00" * 0x100, 0x4, 1),),
        nobits_sections=((".timer_heap", 0x80020000, 0x1000),),
    )
    assert (
        resolve_riscv_irq_stack_bounds_detail(
            stack_object_bounds=lambda: (0x80030000, 0x80020000), elf=elf
        )
        is None
    )


def test_transition_factory_accepts_a_layout_without_a_saved_mstatus_slot():
    span = replace(
        _span_with_layout(epc_offset=0, sync_addend=0),
        layout=replace(_span_with_layout().layout, mstatus_offset=None),
    )
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    result = hook(_transition_context(read=_trap_frame(0x80003010)))
    assert not isinstance(result, str)
    assert result is not None
    assert result.pc == 0x80003010


def _fpu_trap_span() -> RiscvTrapSpan:
    base = RiscvTrapFrameLayout(
        frame_bytes=124,
        total_frame_bytes=124,
        reg_offsets={1: 8, 8: 24, 9: 28},
        epc_offset=0,
        mstatus_offset=4,
        epc_sync_addend=4,
    )
    fpu = RiscvTrapFrameLayout(
        frame_bytes=256,
        total_frame_bytes=256,
        reg_offsets={1: 140, 8: 156, 9: 160},
        epc_offset=0,
        mstatus_offset=4,
        epc_sync_addend=4,
    )
    return RiscvTrapSpan(
        entry=0x80001000,
        save_complete=0x80001040,
        call_start=0x80001040,
        call_end=0x80001050,
        exit_end=0x80001090,
        layout=replace(base, fpu_layout=fpu),
        evidence=("test-fpu-span",),
    )


def _fpu_frame_memory(
    frame_addr: int,
    *,
    mstatus: int,
    size: int,
    regs: dict[int, int] | None = None,
    epc: int = 0x80003010,
) -> _Memory:
    buf = bytearray(size)
    struct.pack_into("<I", buf, 0, epc)
    struct.pack_into("<I", buf, 4, mstatus)
    for offset, value in (regs or {}).items():
        struct.pack_into("<I", buf, offset, value & 0xFFFFFFFF)
    return _Memory({frame_addr: bytes(buf)})


def _fpu_context(
    read: Any,
    *,
    remaining: int = MAX_EXCEPTION_READ_BYTES,
    task: StackSegment | None = None,
) -> ExceptionTransitionContext:
    exc_seg = _exception_segment()
    task_seg = task or _task_segment()
    return ExceptionTransitionContext(
        value=0x80001044,
        registers={8: 0x80011E00},
        frame_sp=0x80011E00,
        current_segment=exc_seg,
        segments={exc_seg.ident: exc_seg, task_seg.ident: task_seg},
        process_sp=None,
        read=read,
        stkalign=True,
        remaining_exception_bytes=remaining,
    )


def test_riscv_trap_transition_selects_fpu_layout_from_dirty_mstatus_fs():
    assert MSTATUS_FS_MASK == 0x3 << 13
    assert MSTATUS_FS_CLEAN == 0x2 << 13
    assert MSTATUS_FS_DIRTY == 0x3 << 13
    frame_addr = 0x80011E00
    span = _fpu_trap_span()
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: frame_addr,
    )
    for fs_value, frame_size, layout_offsets in (
        (0, 124, {1: 8, 8: 24, 9: 28}),
        (1 << 13, 124, {1: 8, 8: 24, 9: 28}),
        (MSTATUS_FS_CLEAN, 124, {1: 8, 8: 24, 9: 28}),
        (MSTATUS_FS_DIRTY, 256, {1: 140, 8: 156, 9: 160}),
    ):
        values = {reg: 0x100 + index for index, reg in enumerate(layout_offsets)}
        mem = _fpu_frame_memory(
            frame_addr,
            mstatus=MSTATUS_MPP_MACHINE | fs_value,
            size=frame_size,
            regs={layout_offsets[reg]: value for reg, value in values.items()},
        )
        result = hook(_fpu_context(mem))
        assert not isinstance(result, str)
        assert result is not None
        assert result.pc == 0x80003010
        assert result.sp == frame_addr + frame_size
        assert result.bytes_read == frame_size
        assert result.registers == {**values, 2: frame_addr + frame_size}
        assert result.source == "riscv-trap-frame:stacked-epc"


def test_riscv_trap_transition_fpu_layout_fail_closed_paths():
    frame_addr = 0x80011E00
    span = _fpu_trap_span()
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: frame_addr,
    )
    dirty_mem = _fpu_frame_memory(
        frame_addr, mstatus=MSTATUS_MPP_MACHINE | MSTATUS_FS_DIRTY, size=256
    )
    clean_mem = _fpu_frame_memory(
        frame_addr, mstatus=MSTATUS_MPP_MACHINE | MSTATUS_FS_CLEAN, size=124
    )

    bounded_task = replace(_task_segment(), high=frame_addr + 200)
    assert hook(_fpu_context(dirty_mem, task=bounded_task)) == (
        "exception-frame-outside-bounds"
    )
    assert not isinstance(hook(_fpu_context(clean_mem, task=bounded_task)), str)

    tiny_task = replace(_task_segment(), high=frame_addr + 6)
    assert hook(_fpu_context(dirty_mem, task=tiny_task)) == (
        "exception-frame-outside-bounds"
    )

    assert hook(_fpu_context(dirty_mem, remaining=3)) == (
        "exception-read-budget-exceeded"
    )
    assert hook(_fpu_context(clean_mem, remaining=123)) == (
        "exception-read-budget-exceeded"
    )
    assert hook(_fpu_context(dirty_mem, remaining=255)) == (
        "exception-read-budget-exceeded"
    )
    assert not isinstance(hook(_fpu_context(clean_mem, remaining=124)), str)
    assert not isinstance(hook(_fpu_context(dirty_mem, remaining=256)), str)

    assert hook(_fpu_context(_Memory({}))) == "exception-frame-unreadable"
    dirty_header_only = _Memory(
        {frame_addr + 4: struct.pack("<I", MSTATUS_MPP_MACHINE | MSTATUS_FS_DIRTY)}
    )
    clean_header_only = _Memory(
        {frame_addr + 4: struct.pack("<I", MSTATUS_MPP_MACHINE | MSTATUS_FS_CLEAN)}
    )
    assert hook(_fpu_context(dirty_header_only)) == "exception-frame-unreadable"
    assert hook(_fpu_context(clean_header_only)) == "exception-frame-unreadable"

    bad_mpp_dirty = _fpu_frame_memory(frame_addr, mstatus=MSTATUS_FS_DIRTY, size=256)
    assert hook(_fpu_context(bad_mpp_dirty)) == "unsupported-exception-model"


def test_riscv_trap_transition_without_fpu_layout_or_mstatus_slot_uses_base_layout():
    base_span = _span_with_layout(epc_offset=0, sync_addend=4)
    hook = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=base_span,
        task_frame_resolver=lambda _ctx: 0x80011E00,
    )
    dirty_mstatus = MSTATUS_MPP_MACHINE | MSTATUS_FS_DIRTY
    result = hook(
        _transition_context(read=_trap_frame(0x80003010, mstatus=dirty_mstatus))
    )
    assert not isinstance(result, str)
    assert result is not None
    assert result.bytes_read == 128
    assert result.sp == 0x80011E00 + 128
    assert result.pc == 0x80003010

    span = _fpu_trap_span()
    base = span.layout
    assert base.fpu_layout is not None
    no_status = replace(span, layout=replace(base, mstatus_offset=None))
    frame_addr = 0x80011E00
    hook_no_status = riscv_trap_transition_factory(
        xlen=32,
        endian="little",
        mcause=0x80000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=no_status,
        task_frame_resolver=lambda _ctx: frame_addr,
    )
    frame = _fpu_frame_memory(frame_addr, mstatus=0, size=124, epc=0x80003010)
    result_no_status = hook_no_status(_fpu_context(frame))
    assert not isinstance(result_no_status, str)
    assert result_no_status is not None
    assert result_no_status.bytes_read == 124
    assert result_no_status.sp == frame_addr + 124
    assert result_no_status.pc == 0x80003010


def _rv64_fpu_trap_span() -> RiscvTrapSpan:
    base = RiscvTrapFrameLayout(
        frame_bytes=248,
        total_frame_bytes=248,
        reg_offsets={1: 16, 8: 48, 9: 56},
        epc_offset=0,
        mstatus_offset=8,
        epc_sync_addend=4,
    )
    fpu = RiscvTrapFrameLayout(
        frame_bytes=512,
        total_frame_bytes=512,
        reg_offsets={1: 280, 8: 312, 9: 320},
        epc_offset=0,
        mstatus_offset=8,
        epc_sync_addend=4,
    )
    return RiscvTrapSpan(
        entry=0x80001000,
        save_complete=0x80001040,
        call_start=0x80001040,
        call_end=0x80001050,
        exit_end=0x80001090,
        layout=replace(base, fpu_layout=fpu),
        evidence=("test-rv64-fpu-span",),
    )


def _rv64_fpu_frame_memory(
    frame_addr: int,
    *,
    mstatus: int,
    size: int,
    regs: dict[int, int] | None = None,
    epc: int = 0x80003010,
) -> _Memory:
    buf = bytearray(size)
    struct.pack_into("<Q", buf, 0, epc)
    struct.pack_into("<Q", buf, 8, mstatus)
    for offset, value in (regs or {}).items():
        struct.pack_into("<Q", buf, offset, value & 0xFFFFFFFFFFFFFFFF)
    return _Memory({frame_addr: bytes(buf)})


def test_rv64_dirty_fpu_trap_frame_fits_default_exception_read_budget():
    assert MAX_EXCEPTION_READ_BYTES == 1024
    frame_addr = 0x80011E00
    span = _rv64_fpu_trap_span()
    hook = riscv_trap_transition_factory(
        xlen=64,
        endian="little",
        mcause=0x8000000000000007,
        mepc_csr=0x80003010,
        nest_count=1,
        span=span,
        task_frame_resolver=lambda _ctx: frame_addr,
    )
    for fs_value, frame_size, layout_offsets in (
        (MSTATUS_FS_CLEAN, 248, {1: 16, 8: 48, 9: 56}),
        (MSTATUS_FS_DIRTY, 512, {1: 280, 8: 312, 9: 320}),
    ):
        values = {reg: 0x1000 + index for index, reg in enumerate(layout_offsets)}
        mem = _rv64_fpu_frame_memory(
            frame_addr,
            mstatus=MSTATUS_MPP_MACHINE | fs_value,
            size=frame_size,
            regs={layout_offsets[reg]: value for reg, value in values.items()},
        )
        result = hook(
            _fpu_context(
                mem,
                remaining=MAX_EXCEPTION_READ_BYTES,
            )
        )
        assert not isinstance(result, str)
        assert result is not None
        assert result.pc == 0x80003010
        assert result.sp == frame_addr + frame_size
        assert result.bytes_read == frame_size
        assert result.registers == {**values, 2: frame_addr + frame_size}
        assert result.source == "riscv-trap-frame:stacked-epc"

    dirty_mem = _rv64_fpu_frame_memory(
        frame_addr,
        mstatus=MSTATUS_MPP_MACHINE | MSTATUS_FS_DIRTY,
        size=512,
    )
    assert (
        hook(_fpu_context(dirty_mem, remaining=511)) == "exception-read-budget-exceeded"
    )
