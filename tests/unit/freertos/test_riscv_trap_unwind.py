"""Unit tests for FreeRTOS RISC-V trap profile and GDB backtrace orchestration."""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

import freertos.backtrace.unwind_context as unwind_context
import freertos.backtrace.unwind_gdb as bridge
from core import gdb_bridge
from core.backtrace.unwind import SeedFrame, UnwindMetadata
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.backtrace.unwind_riscv import (
    MCAUSE_EXC_ECALL_M,
    MSTATUS_MPP_MACHINE,
    RiscvSnapshot,
    RiscvTrapFrameLayout,
    RiscvTrapSpan,
)
from core.elf import CodeSymbol, ElfImage, ElfSection
from core.stack_frame_parser import StackContextSelection
from freertos.adapter import FreeRtosTask
from freertos.backtrace.riscv_trap_profile import (
    RiscvTrapPrologue,
    analyze_riscv_trap_profile,
)
from freertos.backtrace.unwind import RISCV32_INTEGER
from freertos.layout import FreeRtosConfig, build_layout


def _patch_gdb_read(monkeypatch, name, value):
    monkeypatch.setattr(bridge, name, value)
    monkeypatch.setattr(unwind_context, name, value)


def _trap_span() -> RiscvTrapSpan:
    layout = RiscvTrapFrameLayout(
        frame_bytes=124,
        total_frame_bytes=124,
        reg_offsets={1: 4, **{reg: (reg - 3) * 4 for reg in range(5, 32)}},
        epc_offset=0,
        mstatus_offset=120,
        epc_sync_addend=4,
    )
    return RiscvTrapSpan(
        entry=0x80001000,
        save_complete=0x80001080,
        call_start=0x80001080,
        call_end=0x800010E0,
        exit_end=0x80001160,
        layout=layout,
        refused_spans=(
            (0x80001004, 0x80001080, "exception-frame-incomplete"),
            (0x800010E0, 0x80001160, "scheduler-transition-unproven"),
            (0x80002800, 0x80002880, "scheduler-transition-unproven"),
            (0x800010C4, 0x800010C8, "scheduler-transition-unproven"),
        ),
        evidence=("trap=freertos_risc_v_trap_handler@0x80001000",),
    )


def _setup_frt_session(
    monkeypatch, *, seed_pc=0x80002010, mcause=0x80000007, ra=0x800010C0
):
    layout = build_layout(FreeRtosConfig())
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    adapter = SimpleNamespace(
        layout=layout, _context_selection=lambda: selection, _unwind_cache=None
    )
    task = FreeRtosTask(
        name="spin",
        address=0x80010000,
        top_of_stack=0x80011E00,
        stack_base=0x80011000,
        stack_size=0x1000,
    )
    cfi = CfiTable.from_rows(
        [
            (
                0x80002000,
                0x80002040,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -4)}),
            ),
            (
                0x80002800,
                0x80002880,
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
            CodeSymbol("freertos_risc_v_trap_handler", 0x80001000, 0x160),
            CodeSymbol("xTaskIncrementTick", 0x80002000, 0x40),
            CodeSymbol("vTaskSwitchContext", 0x80002800, 0x80),
            CodeSymbol("spin_leaf", 0x80003000, 0x40),
            CodeSymbol("prvTaskExitError", 0x80004000, 0x20),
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
    frame_addr = 0x80011E00
    trap_words = [0] * 31
    trap_words[0] = 0x80003010 if (mcause & 0x80000000) else 0x80003014
    trap_words[1] = 0x80003999
    trap_words[30] = MSTATUS_MPP_MACHINE | 0x80
    mem: dict[int, bytes] = {}
    for idx, val in enumerate(trap_words):
        mem[frame_addr + idx * 4] = struct.pack("<I", val)
    mem[0x80010000] = struct.pack("<I", frame_addr)  # pxTopOfStack
    mem[0x8001FFE0 + 12] = struct.pack("<I", ra)  # C ISR ra -> handle_interrupt
    mem[frame_addr + 124 + 28] = struct.pack(
        "<I", 0x80004000
    )  # spin_leaf ra -> prvTaskExitError

    def _read_bytes(addr: int, size: int) -> bytes | None:
        out = bytearray()
        cursor = addr
        while len(out) < size:
            chunk = mem.get(cursor)
            if chunk is None:
                return None
            take = min(size - len(out), len(chunk))
            out.extend(chunk[:take])
            cursor += take
        return bytes(out)

    snap = RiscvSnapshot(
        xlen=32,
        pc=seed_pc,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=mcause,
        mepc=0x80003010,
        mtvec=0x80001000,
        registers={1: ra, 2: 0x8001FFE0, 8: 0x80020000},
    )
    state = {"tcb": 0x80010000, "running": True}
    monkeypatch.setattr(unwind_context, "active", lambda: adapter)
    monkeypatch.setattr(bridge, "find_task", lambda _target, _layout: object())
    monkeypatch.setattr(bridge, "task_state", lambda _value, _layout: ("Running", None))
    monkeypatch.setattr(bridge, "value_to_task", lambda *_args, **_kwargs: task)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, 0x80010000)])
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: meta)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: state["running"])
    monkeypatch.setattr(
        unwind_context,
        "read_int",
        lambda expr: state["tcb"] if expr == "pxCurrentTCB" else None,
    )
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda name: name)
    _patch_gdb_read(monkeypatch, "read_bytes", _read_bytes)
    monkeypatch.setattr(gdb_bridge, "read_bytes", _read_bytes)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x80004000)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda addr: f"sym_{addr:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _addr: None)
    monkeypatch.setattr(
        unwind_context,
        "riscv_isr_stack_bounds",
        lambda _elf: (0x8001F000, 0x80020000, "symbol:isr_stack"),
    )
    _patch_gdb_read(
        monkeypatch, "analyze_riscv_trap_profile", lambda _elf: _trap_span()
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda _arch, _isa: (
            SeedFrame(
                seed_pc,
                0x8001FFE0,
                {1: ra, 2: 0x8001FFE0, 8: 0x80020000},
                source="current",
            ),
            "ok",
        ),
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen=32: (snap, "ok"),  # noqa: ARG005
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda _arch, _isa: (
            SeedFrame(
                0x80002010,
                0x8001FFE0,
                {1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80020000},
                source="current",
            ),
            "ok",
        ),
    )
    return adapter, state


def test_freertos_riscv_isr_unwinds_to_task_stack(monkeypatch):
    adapter, _state = _setup_frt_session(monkeypatch)
    report = bridge.backtrace(adapter, "spin")
    assert report.complete is True
    assert report.stop_reason == "task-exit"
    assert [f.pc for f in report.frames] == [0x80002010, 0x80003010, 0x80004000]
    assert report.frames[0].segment.startswith("exception:")
    assert report.frames[1].segment == "task:0x80010000"
    assert report.frames[2].segment == "task:0x80010000"


def test_freertos_riscv_precise_sync_fault_and_unmodeled_refusal(monkeypatch):
    adapter, _ = _setup_frt_session(monkeypatch, seed_pc=0x80002010, mcause=2)
    report = bridge.backtrace(adapter, "spin")
    assert report.complete is True
    assert report.stop_reason == "synchronous-fault"
    assert [f.pc for f in report.frames] == [0x80002010, 0x80003010, 0x80004000]
    assert report.frames[1].method == "exception"
    assert any("Exception:IllegalInstruction" in msg for msg in report.messages)

    adapter_bad, _ = _setup_frt_session(monkeypatch, seed_pc=0x80002010, mcause=24)
    refused = bridge.backtrace(adapter_bad, "spin")
    assert refused.complete is False
    assert refused.stop_reason == "exception-frame-type-unproven"

    adapter_ebreak, _ = _setup_frt_session(monkeypatch, seed_pc=0x80002010, mcause=3)
    refused_ebreak = bridge.backtrace(adapter_ebreak, "spin")
    assert refused_ebreak.complete is False
    assert refused_ebreak.stop_reason == "exception-frame-type-unproven"


def test_freertos_riscv_refuses_unverified_vtaskswitchcontext_and_ecall(monkeypatch):
    adapter, _ = _setup_frt_session(monkeypatch, seed_pc=0x80002810, ra=0x800010C4)
    report_direct = bridge.backtrace(adapter, "spin")
    assert not report_direct.complete
    assert report_direct.stop_reason == "scheduler-profile-unsupported-image"

    adapter, _ = _setup_frt_session(monkeypatch, seed_pc=0x80002010, ra=0x800010C4)
    report_callee = bridge.backtrace(adapter, "spin")
    assert not report_callee.complete
    assert report_callee.stop_reason == "scheduler-transition-unproven"

    adapter, _ = _setup_frt_session(
        monkeypatch, seed_pc=0x80002010, mcause=MCAUSE_EXC_ECALL_M
    )
    report_ecall = bridge.backtrace(adapter, "spin")
    assert not report_ecall.complete
    assert report_ecall.stop_reason == "scheduler-transition-unproven"


def test_freertos_riscv_refuses_tcb_mismatch_and_unverified_span(monkeypatch):
    adapter, state = _setup_frt_session(monkeypatch)
    state["tcb"] = 0x80099999
    report = bridge.backtrace(adapter, "spin")
    assert not report.complete
    assert report.stop_reason == "exception-task-context-conflict"

    adapter, state = _setup_frt_session(monkeypatch)
    state["running"] = False
    assert bridge.backtrace(adapter, "spin").stop_reason == "scheduler-not-running"

    adapter, _ = _setup_frt_session(monkeypatch)
    _patch_gdb_read(monkeypatch, "analyze_riscv_trap_profile", lambda _elf: None)
    assert bridge.backtrace(adapter, "spin").stop_reason == "exception-model-unverified"


@pytest.mark.parametrize(
    "elf_path",
    [
        "ci/.cache/fixtures/freertos/qemu-virt-rv32/11.1.0/base/freertos.elf",
        "ci/.cache/fixtures/freertos/qemu-virt-rv64/11.1.0/rv64/freertos.elf",
    ],
)
def test_cached_freertos_riscv_elfs_produce_verified_trap_span(elf_path):
    path = Path(elf_path)
    if not path.is_file():
        pytest.skip(f"{elf_path} not cached")
    elf = ElfImage.from_bytes(path.read_bytes())
    assert elf is not None
    span = analyze_riscv_trap_profile(elf)
    assert span is not None
    assert span.call_start < span.call_end < span.exit_end
    assert span.layout.epc_offset == 0
    assert span.layout.epc_sync_addend == 4
    app_exc_pc = elf.symbol_address("application_exception_handler")
    if app_exc_pc is not None:
        assert span.call_start <= app_exc_pc < span.call_end
        assert span.refused_reason(app_exc_pc) is None


def test_freertos_riscv_port_yield_from_isr_separates_old_and_new_tasks(monkeypatch):
    cfi = CfiTable.from_rows(
        [
            (
                0x80002000,
                0x80002040,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -4)}),
            ),
            (
                0x80001080,
                0x80001100,
                CfiRow(CfaRule(2, 16), {1: RegisterRule("offset", -4)}),
            ),
            (
                0x80003000,
                0x80003040,
                CfiRow(CfaRule(2, 32), {1: RegisterRule("offset", -4)}),
            ),
            (
                0x80003800,
                0x80003840,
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
        sections=(ElfSection(".text", 0x80001000, b"\x00" * 0x3100, 0x6, 4),),
        symbols=(
            CodeSymbol("freertos_risc_v_trap_handler", 0x80001000, 0x100),
            CodeSymbol("isr_callee", 0x80002000, 0x40),
            CodeSymbol("old_leaf", 0x80003000, 0x40),
            CodeSymbol("new_leaf", 0x80003800, 0x40),
            CodeSymbol("prvTaskExitError", 0x80004000, 0x20),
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
    old_task = FreeRtosTask(
        name="old_t",
        address=0x80010000,
        top_of_stack=0x80011E00,
        stack_base=0x80011000,
        stack_size=0x1000,
    )
    new_task = FreeRtosTask(
        name="new_t",
        address=0x80020000,
        top_of_stack=0x80021E00,
        stack_base=0x80021000,
        stack_size=0x1000,
    )
    tasks_by_token = {"tok_old": old_task, "tok_new": new_task}
    tokens_by_name = {
        "old_t": "tok_old",
        "new_t": "tok_new",
        "0x80010000": "tok_old",
        "0x80020000": "tok_new",
    }
    addr_by_token = {"tok_old": old_task.address, "tok_new": new_task.address}

    mem: dict[int, bytes] = {}
    old_words = [0] * 31
    old_words[0] = 0x80003010
    old_words[1] = 0x80003999
    old_words[30] = MSTATUS_MPP_MACHINE | 0x80
    for idx, val in enumerate(old_words):
        mem[old_task.top_of_stack + idx * 4] = struct.pack("<I", val)
    mem[old_task.top_of_stack + 124 + 28] = struct.pack("<I", 0x80004000)

    new_words = [0] * 31
    new_words[0] = 0x80003810
    new_words[1] = 0x80003777
    new_words[30] = MSTATUS_MPP_MACHINE | 0x80
    for idx, val in enumerate(new_words):
        mem[new_task.top_of_stack + idx * 4] = struct.pack("<I", val)
    mem[new_task.top_of_stack + 124 + 28] = struct.pack("<I", 0x80004000)
    # Peripheral ISR frame on xISRStack returns to 0x800010C0 (inside trap_span)
    mem[0x8001FFE0 + 12] = struct.pack("<I", 0x800010C0)

    def _read(addr: int, size: int) -> bytes | None:
        out = bytearray()
        cursor = addr
        while len(out) < size:
            chunk = mem.get(cursor)
            if chunk is None:
                return None
            take = min(size - len(out), len(chunk))
            out.extend(chunk[:take])
            cursor += take
        return bytes(out)

    snap = RiscvSnapshot(
        xlen=32,
        pc=0x80002010,
        sp=0x8001FFE0,
        mstatus=MSTATUS_MPP_MACHINE,
        mcause=0x80000018,  # peripheral external IRQ
        mepc=0x80003010,  # interrupted old_t at old_leaf
        mtvec=0x80001000,
        registers={1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80020000},
    )
    layout = build_layout(FreeRtosConfig())
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    adapter = SimpleNamespace(
        layout=layout, _context_selection=lambda: selection, _unwind_cache=None
    )

    monkeypatch.setattr(unwind_context, "active", lambda: adapter)
    monkeypatch.setattr(bridge, "find_task", lambda key, _l: tokens_by_name.get(key))
    monkeypatch.setattr(
        bridge,
        "iter_tasks",
        lambda _l: [("tok_old", "Ready", None), ("tok_new", "Running", 0)],
    )
    _patch_gdb_read(monkeypatch, "value_address", lambda tok: addr_by_token[tok])
    monkeypatch.setattr(
        bridge,
        "task_state",
        lambda tok, _l: ("Running", 0) if tok == "tok_new" else ("Ready", None),
    )
    monkeypatch.setattr(
        bridge, "value_to_task", lambda tok, *_a, **_kw: tasks_by_token[tok]
    )
    monkeypatch.setattr(bridge, "current_tasks", lambda _l: [(0, new_task.address)])
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _a: meta)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(
        unwind_context,
        "read_int",
        lambda expr: new_task.address if expr == "pxCurrentTCB" else None,
    )
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda name: name)
    _patch_gdb_read(monkeypatch, "read_bytes", _read)
    monkeypatch.setattr(gdb_bridge, "read_bytes", _read)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x80004000)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda addr: f"sym_{addr:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _addr: None)
    monkeypatch.setattr(
        unwind_context,
        "riscv_isr_stack_bounds",
        lambda _elf: (0x8001F000, 0x80020000, "symbol:isr_stack"),
    )
    _patch_gdb_read(
        monkeypatch, "analyze_riscv_trap_profile", lambda _elf: _trap_span()
    )
    _patch_gdb_read(
        monkeypatch, "build_riscv_scheduler_profile", lambda _elf: (None, "none")
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen=32: (snap, "ok"),  # noqa: ARG005
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda _arch, _isa: (
            SeedFrame(
                0x80002010,
                0x8001FFE0,
                {1: 0x800010C0, 2: 0x8001FFE0, 8: 0x80020000},
                source="current",
            ),
            "ok",
        ),
    )

    # 1. Default `frt bt` tracks interrupted old_t across ISR stack -> old_leaf -> prvTaskExitError.
    cur_rep = bridge.backtrace(adapter)
    assert cur_rep.complete is True
    assert cur_rep.task == "old_t"
    assert cur_rep.source == "current"
    assert [f.pc for f in cur_rep.frames] == [0x80002010, 0x80003010, 0x80004000]

    # 2. Explicit `frt bt old_t` also crosses ISR -> old_t.
    old_rep = bridge.backtrace(adapter, "old_t")
    assert old_rep.complete is True
    assert old_rep.source == "current"
    assert [f.pc for f in old_rep.frames] == [0x80002010, 0x80003010, 0x80004000]

    # 3. Explicit `frt bt new_t` uses saved context, NEVER attaching the active ISR!
    new_rep = bridge.backtrace(adapter, "new_t")
    assert new_rep.complete is True
    assert new_rep.source == "saved"
    assert [f.pc for f in new_rep.frames] == [0x80003810, 0x80004000]

    # 4. Two tasks matching snap.mepc refuse with exception-task-context-conflict.
    mem[new_task.top_of_stack] = struct.pack("<I", 0x80003010)
    conflict_rep = bridge.backtrace(adapter)
    assert conflict_rep.complete is False
    assert conflict_rep.stop_reason == "exception-task-context-conflict"


# --- stack_frame_profile: RISC-V port-image internals ------------------------

_IMAGE_BASE = 0x2000
_PROLOGUE_BASE = 0x80001000
_GP = 0x80002000
_TCB = 0x80002008
_CRIT_VAL = 0x80002010
_GPR_SLOTS = {1: 4, **{register: (register - 3) * 4 for register in range(5, 32)}}
_RET = 0x00008067


def _enc_i(opcode, rd, fn3, rs1, imm):
    return (
        ((imm & 0xFFF) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((rd & 31) << 7)
        | (opcode & 0x7F)
    )


def _enc_s(rs1, rs2, imm):
    uimm = imm & 0xFFF
    return (
        (((uimm >> 5) & 0x7F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | (2 << 12)
        | ((uimm & 0x1F) << 7)
        | 35
    )


def _addi(target, base, imm):
    return _enc_i(19, target, 0, base, imm)


def _store(source, base, offset):
    return _enc_s(base, source, offset)


def _load(target, base, offset):
    return _enc_i(3, target, 2, base, offset)


def _branch(fn3, left, right, offset):
    return (
        (((offset >> 12) & 1) << 31)
        | (((offset >> 5) & 0x3F) << 25)
        | ((right & 31) << 20)
        | ((left & 31) << 15)
        | ((fn3 & 7) << 12)
        | (((offset >> 1) & 0xF) << 8)
        | (((offset >> 11) & 1) << 7)
        | 99
    )


def _jump(rd, offset):
    return (
        (((offset >> 20) & 1) << 31)
        | (((offset >> 1) & 0x3FF) << 21)
        | (((offset >> 11) & 1) << 20)
        | (((offset >> 12) & 0xFF) << 12)
        | ((rd & 31) << 7)
        | 111
    )


def _port_image(program, *, base=_IMAGE_BASE, xlen=32, symbols=()):
    from tests.unit.core.oracle_support import SectionSpec, build_elf

    data = b"".join((word & 0xFFFFFFFF).to_bytes(4, "little") for word in program)
    raw = build_elf(
        is_64=xlen == 64,
        endian="little",
        machine=243,
        sections=(SectionSpec(".text", base, data, 1, 6),),
        symbols=symbols,
    )
    elf = ElfImage.from_bytes(raw)
    assert elf is not None
    return elf


def _initializer_image(program, *, xlen=32, sized=True):
    from tests.unit.core.oracle_support import SymbolSpec

    size = len(program) * 4 if sized else 0
    return _port_image(
        program,
        xlen=xlen,
        symbols=(SymbolSpec("pxPortInitialiseStack", _IMAGE_BASE, size, 2),),
    )


def _anchored_elf(**anchors):
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(),
        anchors=tuple(anchors.items()),
    )


def test_riscv_initial_alu_sign_extends_addiw_within_the_mask() -> None:
    from freertos.stack_frame_profile import (
        _InitialStackAddress,
        _riscv_initial_alu,
    )

    mask32, mask64 = 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF
    stack = _InitialStackAddress("task", -8)
    assert _riscv_initial_alu("add", 0, ("arg", 1), mask32) == ("arg", 1)
    assert _riscv_initial_alu("add", stack, 4, mask32) == _InitialStackAddress(
        "task", -4
    )
    assert _riscv_initial_alu("sub", stack, 4, mask32) == _InitialStackAddress(
        "task", -12
    )
    assert _riscv_initial_alu("addiw", 1, 2, mask64) == 3
    assert _riscv_initial_alu("addiw", 0x80000000, 1, mask64) == 0xFFFFFFFF80000001


def _initializer_result(program, *, xlen=32, word=4):
    from freertos.stack_frame_profile import _riscv_initial_stack

    return _riscv_initial_stack(_initializer_image(program, xlen=xlen), word)


def test_riscv_initial_stack_proves_task_slots_and_register_values() -> None:
    program = [
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _store(11, 10, 4),
        _store(12, 10, 8),
        _addi(5, 0, 0),
        _store(5, 10, 12),
        _RET,
    ]
    assert _initializer_result(program) == (
        16,
        {0: ("register", 1), 4: ("arg", 1), 8: ("arg", 2), 12: 0},
    )
    # A repeated store of the same proven value keeps the slot legal.
    repeated = [program[0], program[1], program[4], program[5], program[6]]
    assert _initializer_result(repeated) == (
        16,
        {0: ("register", 1), 12: 0},
    )


def test_riscv_initial_stack_rejects_unproven_or_conflicting_task_slots() -> None:
    # A register with no proven value cannot be spilled into the task frame.
    assert _initializer_result([_addi(10, 10, -16), _store(7, 10, 0), _RET]) is None
    # One slot cannot hold two different proven sources.
    assert (
        _initializer_result(
            [_addi(10, 10, -16), _store(11, 10, 0), _store(12, 10, 0), _RET]
        )
        is None
    )
    # A task slot at offset zero lies at or above the task stack top.
    assert (
        _initializer_result(
            [_addi(10, 10, -16), _addi(5, 0, 0), _store(5, 10, 16), _RET]
        )
        is None
    )
    # A slot below the final task stack top is not part of the initial frame.
    assert (
        _initializer_result(
            [
                _addi(10, 10, -16),
                _store(1, 10, 0),
                _addi(10, 10, 4),
                _RET,
            ]
        )
        is None
    )


def test_riscv_initial_stack_tracks_caller_frame_slots_across_local_sp_moves() -> None:
    program = [
        _addi(2, 2, -8),
        _store(11, 2, 0),
        _load(5, 2, 0),
        _addi(2, 2, 8),
        _addi(10, 10, -16),
        _store(5, 10, 0),
        _RET,
    ]
    assert _initializer_result(program) == (16, {0: ("arg", 1)})
    # A zero-distance sp update keeps a slot stored at the current local sp.
    assert _initializer_result(
        [
            _addi(2, 2, -8),
            _store(11, 2, 0),
            _addi(2, 2, 0),
            _load(5, 2, 0),
            _addi(2, 2, 8),
            _addi(10, 10, -16),
            _store(5, 10, 0),
            _RET,
        ]
    ) == (16, {0: ("arg", 1)})
    # Moving sp back up drops the caller slots above the new local sp.
    assert (
        _initializer_result(
            [
                _addi(2, 2, -8),
                _store(11, 2, 0),
                _addi(2, 2, 8),
                _load(5, 2, 0),
                _RET,
            ]
        )
        is None
    )


def test_riscv_initial_stack_follows_branches_and_jumps() -> None:
    taken_beq = [
        _addi(5, 0, 0),
        _branch(0, 5, 0, 8),
        _addi(2, 0, 0),
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _RET,
    ]
    assert _initializer_result(taken_beq) == (16, {0: ("register", 1)})
    taken_bne = [
        _addi(5, 0, 4),
        _branch(1, 5, 0, 8),
        _addi(2, 0, 0),
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _RET,
    ]
    assert _initializer_result(taken_bne) == (16, {0: ("register", 1)})
    taken_jal = [
        _jump(0, 8),
        _addi(2, 0, 0),
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _RET,
    ]
    assert _initializer_result(taken_jal) == (16, {0: ("register", 1)})
    # An untaken beq falls through, so the branch target never runs.
    untaken = [
        _addi(5, 0, 0),
        _branch(0, 5, 4, 8),
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _RET,
    ]
    assert _initializer_result(untaken) is None
    # A role-swapped compare against a proven address is not a proven integer.
    mixed = [
        _addi(5, 0, 0),
        _branch(0, 5, 10, 8),
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _RET,
    ]
    assert _initializer_result(mixed) is None


def test_riscv_initial_stack_rejects_unprovable_return_state() -> None:
    # A slot below the final task stack top is outside the initial frame.
    assert (
        _initializer_result(
            [_addi(10, 10, -20), _store(1, 10, 0), _addi(10, 10, 4), _RET]
        )
        is None
    )
    # The task stack pointer must be restored to the caller value before ret.
    assert (
        _initializer_result(
            [_addi(2, 2, -8), _addi(10, 10, -16), _store(1, 10, 0), _RET]
        )
        is None
    )
    # A task region is required for the returned frame pointer.
    assert _initializer_result([_addi(10, 2, -16), _RET]) is None
    # sp may only move downward within the caller frame.
    assert (
        _initializer_result(
            [
                _addi(2, 2, 4),
                _addi(2, 2, -4),
                _addi(10, 10, -16),
                _store(1, 10, 0),
                _RET,
            ]
        )
        is None
    )
    # Writing a non-stack value to gp stays a plain register update.
    assert _initializer_result(
        [_addi(3, 0, 0), _addi(10, 10, -16), _store(1, 10, 0), _RET]
    ) == (16, {0: ("register", 1)})


def test_riscv_initial_stack_uses_register_alu_and_constant_addresses() -> None:
    from freertos.stack_frame_profile import _riscv_initial_stack
    from tests.unit.core.oracle_support import SymbolSpec

    add = (5 << 15) | (7 << 7) | 51
    sub = (0x20 << 25) | (5 << 15) | (7 << 7) | 51
    assert _initializer_result(
        [_addi(5, 0, 3), add, _addi(10, 10, -16), _store(7, 10, 0), _RET]
    ) == (16, {0: 3})
    assert _initializer_result(
        [_addi(5, 0, 3), sub, _addi(10, 10, -16), _store(7, 10, 0), _RET]
    ) == (16, {0: 3})
    # A gp-relative addi proves the global pointer address as a constant value.
    elf = _port_image(
        [_addi(5, 3, 0), _addi(10, 10, -16), _store(5, 10, 0), _RET],
        symbols=(
            SymbolSpec("pxPortInitialiseStack", _IMAGE_BASE, 16, 2),
            SymbolSpec("__global_pointer$", 0x100, 0, 2),
        ),
    )
    assert _riscv_initial_stack(elf, 4) == (16, {0: 0x100})


def test_riscv_initial_stack_bounds_its_evaluation_budget() -> None:
    countdown = [
        _addi(5, 0, 5),
        _addi(5, 5, -1),
        _branch(1, 5, 0, -4),
        _addi(10, 10, -16),
        _store(1, 10, 0),
        _RET,
    ]
    assert _initializer_result(countdown) is None


def test_riscv_initial_stack_requires_the_adjacent_function_boundary() -> None:
    from tests.unit.core.oracle_support import SymbolSpec

    program = [_addi(10, 10, -16), _store(1, 10, 0), _RET]
    bounded = _port_image(
        program,
        symbols=(
            SymbolSpec("pxPortInitialiseStack", _IMAGE_BASE, 0, 2),
            SymbolSpec("xPortStartFirstTask", _IMAGE_BASE + 8, 0, 2),
        ),
    )
    from freertos.stack_frame_profile import _riscv_initial_stack

    assert _riscv_initial_stack(bounded, 4) is None
    self_anchored = _port_image(
        program,
        symbols=(
            SymbolSpec("pxPortInitialiseStack", _IMAGE_BASE, 0, 2),
            SymbolSpec("xPortStartFirstTask", _IMAGE_BASE, 0, 2),
        ),
    )
    assert _riscv_initial_stack(self_anchored, 4) == (16, {0: ("register", 1)})


def test_riscv_find_prologue_branch_matches_shifted_mcause_forms() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        _find_prologue_branch,
    )

    assert _find_prologue_branch(
        {0x1000: ("blt", 10, 0, 0x1040)}, mcause_reg=10, xlen=32
    ) == (0x1000, 0x1040)
    assert _find_prologue_branch(
        {0x1000: ("srli", 5, 10, 31), 0x1004: ("beq", 5, 0, 0x1040)},
        mcause_reg=10,
        xlen=32,
    ) == (0x1004, 0x1040)
    assert _find_prologue_branch(
        {0x1000: ("srli", 5, 10, 31), 0x1004: ("beq", 0, 5, 0x1040)},
        mcause_reg=10,
        xlen=32,
    ) == (0x1004, 0x1040)
    # Only registers proven to hold mcause >> (xlen - 1) select the beq form.
    assert _find_prologue_branch(
        {0x1000: ("beq", 6, 0, 0x2000), 0x1004: ("bge", 10, 0, 0x1040)},
        mcause_reg=10,
        xlen=32,
    ) == (0x1004, 0x1040)
    assert _find_prologue_branch(
        {0x1000: ("beq", 0, 6, 0x2000), 0x1004: ("bge", 10, 0, 0x1040)},
        mcause_reg=10,
        xlen=32,
    ) == (0x1004, 0x1040)
    # Writing a shifted register removes its mcause proof.
    assert _find_prologue_branch(
        {
            0x1000: ("srli", 5, 10, 31),
            0x1004: ("addi", 5, 0, 1),
            0x1008: ("beq", 5, 0, 0x2000),
            0x100C: ("bge", 10, 0, 0x1040),
        },
        mcause_reg=10,
        xlen=32,
    ) == (0x100C, 0x1040)
    assert _find_prologue_branch({}, mcause_reg=10, xlen=32) is None


def _prologue_code(*, crit=False, gap_after_first=False, tail_gap=False):
    """Return a decoded 28-register save prologue with optional crit slots."""
    stores = [(1, 4), *((register, (register - 3) * 4) for register in range(5, 32))]
    entries: list[tuple | None] = [("addi", 2, 2, -(124 if crit else 120))]
    for register, offset in stores:
        if tail_gap and register == 31:
            continue
        entries.append(("sw", register, 2, offset))
        if gap_after_first and register == 1:
            entries.append(None)
    if crit:
        entries += [("lw", 6, 3, 16), ("sw", 6, 2, 120)]
    entries += [
        ("csrr", 5, 0x300),
        ("sw", 5, 2, 116),
        ("lw", 7, 3, 8),
        ("sw", 2, 7, 0),
    ]
    if tail_gap:
        entries += [("sw", 31, 2, _GPR_SLOTS[31]), None, ("nop",)]
    code: dict[int, tuple] = {}
    pc = _PROLOGUE_BASE
    for entry in entries:
        if entry is None:
            pc += 4
            continue
        code[pc] = entry
        pc += 4
    return code


def _prologue_slots(
    code: dict[int, tuple],
    *,
    crit: bool = False,
    gp_addr: int | None = _GP,
    tcb_ptr: int | None = _TCB,
) -> RiscvTrapPrologue | str:
    from freertos.backtrace.riscv_trap_profile import (
        _derive_prologue_slots,
    )

    return _derive_prologue_slots(
        code,
        word=4,
        mask=0xFFFFFFFF,
        tcb_ptr=tcb_ptr,
        crit_val_ptr=_CRIT_VAL,
        has_crit_globals=crit,
        gp_addr=gp_addr,
    )


def _prologue_offsets(prologue: RiscvTrapPrologue) -> dict[int, tuple[int, int]]:
    return {
        register: (offset, next_pc)
        for register, offset, next_pc in prologue.saved_slots
    }


def test_riscv_derive_prologue_slots_reports_exact_frame_geometry() -> None:
    code = _prologue_code()
    expected_slots = tuple(
        (register, _GPR_SLOTS[register], _PROLOGUE_BASE + 8 + 4 * index)
        for index, register in enumerate(sorted(_GPR_SLOTS))
    )
    assert _prologue_slots(code) == RiscvTrapPrologue(
        frame_bytes=120,
        gpr_offsets=_GPR_SLOTS,
        saved_slots=expected_slots,
        mstatus_offset=116,
        critical_nesting_offset=None,
        tcb_store_pc=_PROLOGUE_BASE + 0x80,
        pcs=tuple(sorted(code)),
    )
    crit = _prologue_slots(_prologue_code(crit=True), crit=True)
    assert isinstance(crit, RiscvTrapPrologue)
    assert crit.frame_bytes == 124
    assert crit.critical_nesting_offset == 120
    assert crit.mstatus_offset == 116
    assert crit.tcb_store_pc == _PROLOGUE_BASE + 0x88


def test_riscv_derive_prologue_slots_follows_decoded_next_pc() -> None:
    gapped = _prologue_slots(_prologue_code(gap_after_first=True))
    assert isinstance(gapped, RiscvTrapPrologue)
    saved = _prologue_offsets(gapped)
    assert saved[1] == (4, _PROLOGUE_BASE + 0x0C)
    assert saved[31] == (_GPR_SLOTS[31], _PROLOGUE_BASE + 0x78)
    tail = _prologue_slots(_prologue_code(tail_gap=True))
    assert isinstance(tail, RiscvTrapPrologue)
    assert tail.saved_slots[-1] == (31, _GPR_SLOTS[31], _PROLOGUE_BASE + 0x88)
    closing = _prologue_code()
    closing.pop(_PROLOGUE_BASE + 0x70)
    closing[_PROLOGUE_BASE + 0x84] = ("sw", 31, 2, _GPR_SLOTS[31])
    last = _prologue_slots(closing)
    assert isinstance(last, RiscvTrapPrologue)
    assert last.saved_slots[-1] == (31, _GPR_SLOTS[31], _PROLOGUE_BASE + 0x88)


def test_riscv_derive_prologue_slots_classifies_csr_and_tcb_sources() -> None:
    crit = _prologue_code(crit=True)
    assert isinstance(_prologue_slots(crit, crit=True), RiscvTrapPrologue)
    # A clobbered register does not prove the mstatus value.
    status_clobbered = {
        pc: op for pc, op in _prologue_code().items() if pc < _PROLOGUE_BASE + 0x74
    }
    status_clobbered[_PROLOGUE_BASE + 0x74] = ("csrr", 6, 0x300)
    status_clobbered[_PROLOGUE_BASE + 0x78] = ("addi", 6, 6, 0)
    status_clobbered[_PROLOGUE_BASE + 0x7C] = ("sw", 6, 2, 116)
    status_clobbered[_PROLOGUE_BASE + 0x80] = ("lw", 7, 3, 8)
    status_clobbered[_PROLOGUE_BASE + 0x84] = ("sw", 2, 7, 0)
    assert _prologue_slots(status_clobbered) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # A clobbered register does not prove the TCB address.
    clobbered = {
        pc: op for pc, op in _prologue_code().items() if pc < _PROLOGUE_BASE + 0x7C
    }
    clobbered[_PROLOGUE_BASE + 0x7C] = ("lw", 7, 3, 8)
    clobbered[_PROLOGUE_BASE + 0x80] = ("addi", 7, 7, 0)
    clobbered[_PROLOGUE_BASE + 0x84] = ("sw", 2, 7, 0)
    assert _prologue_slots(clobbered) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    # A store through a register that never held pxCurrentTCB is not the TCB store.
    stray = dict(crit)
    stray[_PROLOGUE_BASE + 0x8C] = ("sw", 2, 6, 0)
    stray[_PROLOGUE_BASE + 0x90] = ("lw", 8, 2, 4)
    stray[_PROLOGUE_BASE + 0x94] = ("sw", 8, 2, 108)
    prologue = _prologue_slots(stray, crit=True)
    assert isinstance(prologue, RiscvTrapPrologue)
    assert prologue.tcb_store_pc == _PROLOGUE_BASE + 0x88


def test_riscv_derive_prologue_slots_ignores_out_of_frame_offsets() -> None:
    shifted = {
        (pc + 4 if pc > _PROLOGUE_BASE else pc): op
        for pc, op in _prologue_code().items()
    }
    shifted[_PROLOGUE_BASE + 0x04] = ("sw", 6, 2, 0)
    assert isinstance(_prologue_slots(shifted), RiscvTrapPrologue)
    oversized = dict(shifted)
    oversized[_PROLOGUE_BASE + 0x04] = ("sw", 6, 2, 120)
    assert isinstance(_prologue_slots(oversized), RiscvTrapPrologue)


def test_riscv_derive_prologue_slots_rejects_misshapen_slot_sets() -> None:
    # Two registers cannot share one saved frame slot.
    shared = _prologue_code()
    shared[_PROLOGUE_BASE + 0x24] = ("sw", 12, 2, _GPR_SLOTS[11])
    assert _prologue_slots(shared) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:gpr-slots"
    )
    # A 31-word frame whose saved slots miss one word is not a verified layout.
    missing_crit = _prologue_code(crit=True)
    missing_crit[_PROLOGUE_BASE + 0x80] = ("sw", 5, 2, 112)
    assert _prologue_slots(missing_crit, crit=True) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # A 30-word frame with the same slot mismatch is refused as well.
    missing_status = _prologue_code()
    missing_status[_PROLOGUE_BASE + 0x78] = ("sw", 5, 2, 112)
    assert _prologue_slots(missing_status) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # Without pxCurrentTCB there is no provable prologue hand-off.
    assert _prologue_slots(_prologue_code(crit=True), crit=True, tcb_ptr=None) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    # A 31-word frame needs the critical-nesting globals to resolve their slot.
    assert _prologue_slots(_prologue_code(crit=True), crit=True, gp_addr=None) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # A 30-word frame rejects an extra critical-nesting slot.
    assert _prologue_slots(_prologue_code(), crit=True) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )


def _prologue_pre_proc(*, crit=False):
    code = _prologue_code(crit=crit)
    pc = max(code) + 4
    entries = [("csrr", 10, 0x342), ("csrr", 11, 0x341)]
    for offset, entry in enumerate(entries):
        code[pc + 4 * offset] = entry
    branch_pc = pc + 8
    async_pc, sync_pc = branch_pc + 4, branch_pc + 0x54
    code[branch_pc] = ("bge", 10, 0, sync_pc)
    code[async_pc] = ("sw", 11, 2, 0)
    code[0x80001200] = ("sw", 11, 2, 0)
    return code, async_pc, sync_pc


def _trap_prologue(code, *, crit=False, **overrides):
    from freertos.backtrace.riscv_trap_profile import (
        _analyze_trap_prologue,
    )

    kwargs = {
        "trap_start": _PROLOGUE_BASE,
        "proc_pc": 0x80002000,
        "async_sym": None,
        "sync_sym": None,
        "word": 4,
        "mask": 0xFFFFFFFF,
        "tcb_ptr": _TCB,
        "crit_val_ptr": _CRIT_VAL,
        "has_crit_globals": crit,
        "gp_addr": _GP,
    }
    kwargs.update(overrides)
    return _analyze_trap_prologue(code, **kwargs)


def test_riscv_analyze_trap_prologue_returns_verified_stage_bounds() -> None:
    code, async_pc, sync_pc = _prologue_pre_proc()
    expected = _prologue_slots(_prologue_code())
    assert isinstance(expected, RiscvTrapPrologue)
    result = _trap_prologue(code, async_sym=async_pc, sync_sym=sync_pc)
    assert isinstance(result, tuple)
    prologue, mcause_reg, mepc_reg, async_value, sync_value = result
    assert (mcause_reg, mepc_reg, async_value, sync_value) == (
        10,
        11,
        async_pc,
        sync_pc,
    )
    assert prologue.frame_bytes == expected.frame_bytes
    assert prologue.gpr_offsets == expected.gpr_offsets
    assert prologue.saved_slots == expected.saved_slots
    assert prologue.mstatus_offset == expected.mstatus_offset
    assert prologue.tcb_store_pc == expected.tcb_store_pc
    assert prologue.pcs == tuple(sorted(pc for pc in code if pc < async_pc))
    crit_code, crit_async, crit_sync = _prologue_pre_proc(crit=True)
    crit = _trap_prologue(
        crit_code,
        crit=True,
        async_sym=crit_async,
        sync_sym=crit_sync,
    )
    assert isinstance(crit, tuple)
    crit_prologue = crit[0]
    expected_crit = _prologue_slots(_prologue_code(crit=True), crit=True)
    assert isinstance(crit_prologue, RiscvTrapPrologue)
    assert isinstance(expected_crit, RiscvTrapPrologue)
    assert crit_prologue.frame_bytes == expected_crit.frame_bytes
    assert crit_prologue.critical_nesting_offset == 120
    assert crit_prologue.tcb_store_pc == expected_crit.tcb_store_pc


def test_riscv_analyze_trap_prologue_requires_both_csr_reads() -> None:
    code, async_pc, sync_pc = _prologue_pre_proc()
    without_mepc = {
        pc: op
        for pc, op in code.items()
        if not (op[:2] == ("csrr", 11) and op[2] == 0x341)
    }
    assert _trap_prologue(without_mepc) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    assert _trap_prologue(code, async_sym=async_pc, sync_sym=sync_pc + 4) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )


def test_riscv_analyze_trap_prologue_enforces_strict_stage_ordering() -> None:
    def _branch_case(target: int) -> dict[int, tuple]:
        pc = _PROLOGUE_BASE + 4
        return {
            pc - 8: ("csrr", 10, 0x342),
            pc - 4: ("csrr", 11, 0x341),
            pc: ("bge", 10, 0, target),
            pc + 4: ("nop",),
        }

    at_start = {
        _PROLOGUE_BASE - 12: ("csrr", 10, 0x342),
        _PROLOGUE_BASE - 8: ("csrr", 11, 0x341),
        _PROLOGUE_BASE - 4: ("bge", 10, 0, 0x80001200),
        _PROLOGUE_BASE: ("nop",),
    }
    assert _trap_prologue(at_start) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    assert _trap_prologue(_branch_case(_PROLOGUE_BASE + 8)) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    assert _trap_prologue(_branch_case(0x80002000)) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )


def _restore_prologue(*, critical_nesting_offset=None, gpr_offsets=None):
    return RiscvTrapPrologue(
        frame_bytes=120,
        gpr_offsets={5: 4} if gpr_offsets is None else gpr_offsets,
        saved_slots=(),
        mstatus_offset=116,
        critical_nesting_offset=critical_nesting_offset,
        tcb_store_pc=0x80001080,
        pcs=(),
    )


def _restore_code():
    return {
        0x100: ("lw", 6, 3, 8),
        0x104: ("lw", 2, 6, 0),
        0x108: ("lw", 5, 2, 4),
        0x10C: ("lw", 7, 2, 0),
        0x110: ("csrw", 0x341, 7),
        0x114: ("lw", 5, 2, 116),
        0x118: ("csrw", 0x300, 5),
        0x11C: ("addi", 2, 2, 120),
        0x120: ("mret",),
    }


def _trap_restore(
    code, *, prologue=None, tcb_ptr: int | None = _TCB, gp_addr: int | None = _GP
):
    from freertos.backtrace.riscv_trap_profile import (
        _analyze_trap_restore,
    )

    return _analyze_trap_restore(
        code,
        proc_pc=0x1000,
        word=4,
        mask=0xFFFFFFFF,
        prologue=_restore_prologue() if prologue is None else prologue,
        tcb_ptr=tcb_ptr,
        gp_addr=gp_addr,
    )


def test_riscv_analyze_trap_restore_reports_exact_epilogue_bounds() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapRestore,
    )

    assert _trap_restore(_restore_code()) == RiscvTrapRestore(
        proc_pc=0x1000,
        load_sp_pc=0x104,
        pop_pc=0x11C,
        mret_pc=0x120,
        pcs=tuple(sorted(_restore_code())),
    )
    # A verified EPC restore may take its value from any register loaded at slot zero.
    swapped = dict(_restore_code())
    swapped[0x10C] = ("lw", 9, 2, 0)
    swapped[0x110] = ("csrw", 0x341, 9)
    assert isinstance(_trap_restore(swapped), RiscvTrapRestore)


def test_riscv_analyze_trap_restore_requires_csr_and_slot_evidence() -> None:
    without_epc = dict(_restore_code())
    without_epc.pop(0x110)
    assert _trap_restore(without_epc) == (
        "scheduler-profile-mismatch:processed_source:csr-slots"
    )
    without_status = dict(_restore_code())
    without_status.pop(0x118)
    assert _trap_restore(without_status) == (
        "scheduler-profile-mismatch:processed_source:csr-slots"
    )
    missing_slot = dict(_restore_code())
    missing_slot.pop(0x108)
    assert _trap_restore(missing_slot) == (
        "scheduler-profile-mismatch:processed_source:slots"
    )
    # A critical-nesting slot must be restored when the prologue saved it.
    crit_prologue = _restore_prologue(critical_nesting_offset=8)
    assert _trap_restore(_restore_code(), prologue=crit_prologue) == (
        "scheduler-profile-mismatch:processed_source:csr-slots"
    )


def test_riscv_analyze_trap_restore_requires_a_proven_sp_reload() -> None:
    # A load that does not resolve to pxCurrentTCB cannot prove the reload base.
    wrong_base = dict(_restore_code())
    wrong_base[0x100] = ("lui", 6, 0x80003000)
    assert _trap_restore(wrong_base) == (
        "scheduler-profile-mismatch:processed_source:sp-load"
    )
    # A register clobbered after the TCB load does not prove the reload base.
    clobbered = dict(_restore_code())
    clobbered[0x0F8] = _restore_code()[0x100]
    clobbered[0x100] = ("addi", 6, 6, 4)
    assert _trap_restore(clobbered) == (
        "scheduler-profile-mismatch:processed_source:sp-load"
    )
    # A later load through sp replaces the proven TCB base.
    reloaded = dict(_restore_code())
    reloaded[0x0F8] = _restore_code()[0x100]
    reloaded[0x100] = ("lw", 6, 2, 4)
    assert _trap_restore(reloaded) == (
        "scheduler-profile-mismatch:processed_source:sp-load"
    )
    # Without gp the TCB address cannot be resolved at all.
    assert _trap_restore(_restore_code(), gp_addr=None) == (
        "scheduler-profile-mismatch:processed_source:sp-load"
    )


def test_riscv_analyze_trap_restore_resolves_pc_relative_tcb_bases() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapRestore,
    )

    pc_relative = {
        0x100: ("auipc", 8, 0),
        0x104: ("lw", 6, 8, 0x40),
        0x108: ("lw", 2, 6, 0),
        0x10C: ("lw", 5, 2, 4),
        0x110: ("lw", 7, 2, 0),
        0x114: ("csrw", 0x341, 7),
        0x118: ("lw", 5, 2, 116),
        0x11C: ("csrw", 0x300, 5),
        0x120: ("addi", 2, 2, 120),
        0x124: ("mret",),
    }
    restore = _trap_restore(pc_relative, tcb_ptr=0x140)
    assert isinstance(restore, RiscvTrapRestore)
    assert restore.load_sp_pc == 0x108


_SWITCH_START = 0x80003000
_REFUSED = "scheduler-transition-unproven"
_APP_EXCEPTION = 0x80000F00


def _dispatch_elf(**extra):
    anchors = {
        "__global_pointer$": _GP,
        "xISRStackTop": 0x80002008,
        "pxCurrentTCB": 0x80002010,
        "freertos_risc_v_application_exception_handler": _APP_EXCEPTION,
    }
    anchors.update(extra)
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(),
        anchors=tuple(anchors.items()),
    )


def _dispatch(
    pre_proc,
    *,
    split_syms=(None, None, None, None),
    proc_pc=0x800010A0,
    async_pc=0x80001020,
    sync_pc=0x80001040,
    isr_top_ptr: int | None = 0x80002008,
    elf=None,
):
    from freertos.backtrace.riscv_trap_profile import (
        _analyze_trap_dispatch,
    )

    return _analyze_trap_dispatch(
        _dispatch_elf() if elf is None else elf,
        pre_proc,
        split_syms=split_syms,
        proc_pc=proc_pc,
        async_pc=async_pc,
        sync_pc=sync_pc,
        mcause_reg=10,
        mepc_reg=11,
        switch_start=_SWITCH_START,
        isr_top_ptr=isr_top_ptr,
        word=4,
        mask=0xFFFFFFFF,
    )


def _split_pre_proc(*, trailing=False, app_gap=False, last_switch=False):
    code = {
        0x80001020: ("sw", 11, 2, 0),
        0x80001024: ("jal", 1, 0x80003100),
        0x80001028: ("jal", 0, _SWITCH_START),
        0x80001040: ("addi", 11, 11, 4),
        0x80001044: ("sw", 11, 2, 0),
        0x80001060: ("jal", 1, _SWITCH_START),
        0x80001064: ("jal", 0, 0x800010A0),
        0x80001080: ("addi", 5, 0, 11),
        0x80001084: ("jal", 1, _SWITCH_START),
        0x80001088: ("nop",),
        0x8000108C: ("jal", 1, _APP_EXCEPTION),
    }
    if trailing:
        code[0x80001090] = ("jal", 1, 0x80003200)
    if app_gap:
        code[0x8000108C] = ("nop",)
        code[0x80001090] = ("jal", 1, _APP_EXCEPTION)
    if last_switch:
        code[0x8000108C] = ("jal", 1, _SWITCH_START)
    return code


def test_riscv_analyze_trap_dispatch_partitions_split_symbol_blocks() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapDispatch,
    )

    split = (0x80001020, 0x80001040, 0x80001060, 0x80001080)
    result = _dispatch(_split_pre_proc(), split_syms=split)
    assert isinstance(result, tuple)
    dispatch, refused = result
    assert dispatch == RiscvTrapDispatch(
        async_pc=0x80001020,
        async_epc_store_pc=0x80001020,
        async_pre_sp_pcs=(0x80001020, 0x80001024, 0x80001028),
        async_dispatch_pcs=(0x80001060, 0x80001064),
        intr_dispatch_start=0x80001060,
        after_switch_async_pcs=frozenset({0x80001064}),
        sync_pc=0x80001040,
        sync_epc_store_pc=0x80001044,
        sync_pre_sp_pcs=(0x80001040, 0x80001044),
        sync_dispatch_pcs=(0x80001080, 0x80001084, 0x80001088),
        sync_dispatch_start=0x80001080,
        switch_call_sync_pc=0x80001084,
        after_switch_sync_pc=0x80001088,
        unhandled_sync_pcs=(0x8000108C,),
        unhandled_sync_on_isr_stack=True,
        app_exc_call_pc=0x8000108C,
    )
    assert refused == (
        (0x80001064, 0x80001080, _REFUSED),
        (0x80001088, 0x8000108C, _REFUSED),
    )


def test_riscv_analyze_trap_dispatch_requires_the_app_handler_adjacency() -> None:
    split = (0x80001020, 0x80001040, 0x80001060, 0x80001080)
    trailing = _dispatch(_split_pre_proc(trailing=True), split_syms=split)
    assert isinstance(trailing, tuple)
    dispatch, refused = trailing
    assert dispatch.app_exc_call_pc == 0x8000108C
    assert dispatch.unhandled_sync_pcs == (0x8000108C, 0x80001090)
    assert refused == (
        (0x80001064, 0x80001080, _REFUSED),
        (0x80001088, 0x8000108C, _REFUSED),
    )
    assert _dispatch(_split_pre_proc(app_gap=True), split_syms=split) == (
        "scheduler-profile-mismatch:handle_exception:app-handler"
    )
    assert _dispatch(_split_pre_proc(last_switch=True), split_syms=split) == (
        "scheduler-profile-mismatch:handle_exception:switch-call"
    )


def test_riscv_analyze_trap_dispatch_reads_exactly_one_dispatch_span() -> None:
    split = (0x80001020, 0x80001040, 0x80001060, 0x80001080)
    code = _split_pre_proc()
    code[0x800010A0] = ("jal", 1, _SWITCH_START)
    result = _dispatch(code, split_syms=split)
    assert isinstance(result, tuple)
    dispatch, refused = result
    assert dispatch.switch_call_sync_pc == 0x80001084
    assert refused[-1] == (0x800010A4, 0x800010A0, _REFUSED)


def _unsplit_pre_proc(*, switch_before_sp=False, proc_pc=0x800010A0):
    code = {
        0x80001020: ("sw", 11, 2, 0),
        0x80001024: ("lw", 2, 3, 8),
        0x80001028: ("addi", 5, 0, 0),
        0x80001040: ("addi", 11, 11, 4),
        0x80001044: ("sw", 11, 2, 0),
        0x80001048: ("addi", 5, 0, 11),
        0x8000104C: ("beq", 10, 0, 0x80001058),
        0x80001050: ("lw", 2, 3, 8),
        0x80001054: ("jal", 1, _SWITCH_START),
        0x80001058: ("addi", 6, 0, 0),
        0x8000105C: ("ret",),
    }
    if switch_before_sp:
        code[0x8000104C] = ("addi", 5, 0, 11)
        code[0x80001050] = ("jal", 1, _SWITCH_START)
        code[0x80001054] = ("lw", 2, 3, 8)
        code[0x80001058] = ("beq", 10, 0, 0x80001060)
        code[0x8000105C] = ("addi", 6, 0, 0)
        code[0x80001060] = ("ret",)
    if proc_pc != 0x800010A0:
        code[proc_pc] = ("jal", 1, _SWITCH_START)
    return {pc: op for pc, op in code.items() if pc < proc_pc or pc == proc_pc}


def test_riscv_analyze_trap_dispatch_proves_isr_stack_partition() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapDispatch,
    )

    result = _dispatch(_unsplit_pre_proc())
    assert isinstance(result, tuple)
    dispatch, refused = result
    assert dispatch == RiscvTrapDispatch(
        async_pc=0x80001020,
        async_epc_store_pc=0x80001020,
        async_pre_sp_pcs=(0x80001020, 0x80001024),
        async_dispatch_pcs=(0x80001028,),
        intr_dispatch_start=0x80001028,
        after_switch_async_pcs=frozenset(),
        sync_pc=0x80001040,
        sync_epc_store_pc=0x80001044,
        sync_pre_sp_pcs=(
            0x80001040,
            0x80001044,
            0x80001048,
            0x8000104C,
            0x80001050,
        ),
        sync_dispatch_pcs=(0x80001054,),
        sync_dispatch_start=0x80001054,
        switch_call_sync_pc=0x80001054,
        after_switch_sync_pc=0x80001058,
        unhandled_sync_pcs=(0x80001058, 0x8000105C),
        unhandled_sync_on_isr_stack=False,
        app_exc_call_pc=None,
    )
    assert refused == ((0x80001058, 0x8000105C, _REFUSED),)
    # The scheduler call must follow the ISR stack switch.
    assert _dispatch(_unsplit_pre_proc(switch_before_sp=True)) == (
        "scheduler-profile-mismatch:handle_exception:structure"
    )


def test_riscv_analyze_trap_dispatch_requires_kernel_globals() -> None:
    assert _dispatch({}, isr_top_ptr=None) == (
        "scheduler-profile-symbol-missing:kernel-globals"
    )
    # Without the ISR stack pointer no async sp reload can be proven.
    assert _dispatch(_unsplit_pre_proc(), isr_top_ptr=0x80003000) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
    )
    # The synchronous partition needs its own ISR stack reload.
    code = _unsplit_pre_proc()
    code[0x80001050] = ("addi", 2, 2, 0)
    assert _dispatch(code) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
    )


def test_riscv_analyze_trap_dispatch_ignores_non_switch_interrupt_calls() -> None:
    split = (0x80001020, 0x80001040, 0x80001060, 0x80001080)
    code = _split_pre_proc()
    code[0x80001068] = ("jal", 1, 0x80003100)
    code[0x8000106C] = ("jal", 0, _SWITCH_START)
    result = _dispatch(code, split_syms=split)
    assert isinstance(result, tuple)
    dispatch, refused = result
    assert dispatch.async_dispatch_pcs == (
        0x80001060,
        0x80001064,
        0x80001068,
        0x8000106C,
    )
    assert dispatch.after_switch_async_pcs == frozenset({0x80001064})
    assert refused == (
        (0x80001064, 0x80001068, _REFUSED),
        (0x80001080, 0x80001084, _REFUSED),
        (0x80001088, 0x8000108C, _REFUSED),
    )


def test_riscv_analyze_trap_dispatch_rejects_a_second_switch_call() -> None:
    split = (0x80001020, 0x80001040, 0x80001060, 0x80001080)
    last = {
        0x80001020: ("sw", 11, 2, 0),
        0x80001040: ("addi", 11, 11, 4),
        0x80001044: ("sw", 11, 2, 0),
        0x80001060: ("jal", 1, _SWITCH_START),
        0x80001064: ("nop",),
        0x80001080: ("addi", 5, 0, 11),
        0x80001084: ("jal", 1, _SWITCH_START),
    }
    assert _dispatch(last, split_syms=split, proc_pc=0x80001088) == (
        "scheduler-profile-mismatch:handle_exception:switch-call"
    )
    second_last = dict(last)
    second_last[0x80001088] = ("nop",)
    assert _dispatch(second_last, split_syms=split, proc_pc=0x8000108C) == (
        "scheduler-profile-mismatch:handle_exception:app-handler"
    )


def test_riscv_analyze_trap_dispatch_requires_an_ecall_signal() -> None:
    split = (0x80001020, 0x80001040, 0x80001060, 0x80001080)
    no_signal = {
        0x80001020: ("sw", 11, 2, 0),
        0x80001040: ("addi", 11, 11, 4),
        0x80001044: ("sw", 11, 2, 0),
        0x80001060: ("jal", 1, _SWITCH_START),
        0x80001064: ("nop",),
        0x80001080: ("sw", 5, 0, 11),
        0x80001084: ("jal", 1, _SWITCH_START),
        0x80001088: ("nop",),
        0x8000108C: ("jal", 1, _APP_EXCEPTION),
    }
    assert _dispatch(no_signal, split_syms=split) == (
        "scheduler-profile-mismatch:handle_exception:structure"
    )


def test_riscv_analyze_trap_dispatch_bounds_refused_transition_spans() -> None:
    code = _unsplit_pre_proc()
    for target in (0x800010C0, 0x800010C8, 0x800010D0):
        code[target] = ("jal", 0, _SWITCH_START)
    result = _dispatch(code, proc_pc=0x80001200)
    assert isinstance(result, tuple)
    _, refused = result
    assert refused == (
        (0x80001058, 0x8000105C, _REFUSED),
        (0x800010C8, 0x800010D0, _REFUSED),
        (0x800010D0, 0x800010D4, _REFUSED),
        (0x800010D4, 0x800010D8, _REFUSED),
    )
    clamped = _dispatch(code)
    assert isinstance(clamped, tuple)
    assert clamped[1] == (
        (0x80001058, 0x8000105C, _REFUSED),
        (0x800010C8, 0x800010A0, _REFUSED),
        (0x800010D0, 0x800010A0, _REFUSED),
        (0x800010D4, 0x800010A0, _REFUSED),
    )


def test_riscv_analyze_trap_dispatch_excludes_the_restore_span() -> None:
    code = _unsplit_pre_proc()
    code[0x800010A0] = ("jal", 1, _SWITCH_START)
    result = _dispatch(code)
    assert isinstance(result, tuple)
    dispatch, refused = result
    assert dispatch.switch_call_sync_pc == 0x80001054
    assert refused == (
        (0x80001058, 0x8000105C, _REFUSED),
        (0x800010A4, 0x800010A0, _REFUSED),
    )
