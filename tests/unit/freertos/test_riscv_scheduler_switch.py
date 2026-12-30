"""Unit tests for FreeRTOS RISC-V scheduler and trap stage classification."""

from __future__ import annotations

from dataclasses import replace

import pytest

from core.elf import EM_RISCV, SHF_EXECINSTR, CodeSymbol, ElfImage, ElfSection
from freertos.backtrace.riscv_scheduler_switch import (
    RV32_PROFILE_ID,
    RV64_PROFILE_ID,
    RiscvSchedulerProfile,
    RiscvSchedulerStage,
    build_riscv_profile,
    classify_riscv_stage,
)
from freertos.stack_frame_profile import _unique_port_span, select_context
from tests.support.loader import (
    cached_elfs,
    fixture_cache_root,
    parse_cached_fixture_path,
)
from tests.unit.core.oracle_support import attributes_blob

_TEXT_BASE = 0x80001000
_TCB_PTR = 0x80010000
_CRIT_PTR = 0x80010004
_ISR_TOP = 0x80010008
_CRIT_VAL = 0x8001000C
_READY_LISTS = 0x80010020
_APP_EXC_ADDR = 0x80000F00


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


def _split_pcrel(pc: int, target: int) -> tuple[int, int]:
    delta = target - pc
    hi = (delta + 0x800) & ~0xFFF
    lo = delta - hi
    return hi, lo


def _asm_load_sym(
    words: list[int], base: int, reg: int, target: int, load_fn: int
) -> None:
    pc = base + len(words) * 4
    hi, lo = _split_pcrel(pc, target)
    words.append(_encode_u(23, reg, hi))
    words.append(_encode_i(3, reg, load_fn, reg, lo))


def _asm_la(words: list[int], base: int, reg: int, target: int) -> None:
    pc = base + len(words) * 4
    hi, lo = _split_pcrel(pc, target)
    words.append(_encode_u(23, reg, hi))
    words.append(_encode_i(19, reg, 0, reg, lo))


def _riscv_attributes(
    xlen: int, *, compressed: bool = False, extensions: tuple[str, ...] = ()
) -> bytes:
    extension = "_c2p0" if compressed else ""
    extra = "".join(f"_{name}2p2" for name in extensions)
    return attributes_blob(
        b"riscv",
        ((4, 16), (5, f"rv{xlen}i2p1_m2p0_a2p1{extension}{extra}_zicsr2p0")),
    )


def _synthetic_freertos_elf(
    *,
    xlen: int = 32,
    nop_switch_entry: bool = False,
    double_tcb_store: bool = False,
    zero_tcb_store: bool = False,
    bad_source_tcb_store: bool = False,
    clobber_t0_early: bool = False,
    missing_ecall_branch: bool = False,
    cycle_across_store: bool = False,
    shared_switch_epilogue: bool = False,
    bad_insn_in_switch: bool = False,
) -> ElfImage:
    word = xlen // 8
    load_fn = 3 if word == 8 else 2
    store_fn = 3 if word == 8 else 2
    frame_bytes = 31 * word

    text = bytearray(0x2000)

    def _emit(offset: int, words: list[int]) -> int:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return offset + len(words) * 4

    # 1. xPortStartFirstTask at _TEXT_BASE + 0x100
    sf_off = 0x100
    sf_base = _TEXT_BASE + sf_off
    sf: list[int] = []
    _asm_load_sym(sf, sf_base, 2, _TCB_PTR, load_fn)
    sf.append(_encode_i(3, 2, load_fn, 2, 0))  # load_x sp, 0(sp)
    sf.append(_encode_i(3, 1, load_fn, 2, 0))  # load_x x1, 0(sp)
    sf.extend(_encode_i(3, reg, load_fn, 2, (reg - 3) * word) for reg in range(7, 32))
    sf.append(_encode_i(3, 5, load_fn, 2, 29 * word))
    _asm_load_sym(sf, sf_base, 6, _CRIT_PTR, load_fn)
    sf.append(_encode_s(35, store_fn, 6, 5, 0))
    sf.append(_encode_i(3, 5, load_fn, 2, 30 * word))
    sf.append(_encode_i(19, 5, 0, 5, 8))
    sf.append(_encode_i(115, 0, 1, 5, 0x300))  # csrw mstatus, x5
    sf.append(_encode_i(3, 5, load_fn, 2, 2 * word))
    sf.append(_encode_i(3, 6, load_fn, 2, 3 * word))
    sf.append(_encode_i(19, 2, 0, 2, frame_bytes))
    sf.append(_encode_i(103, 0, 0, 1, 0))  # ret
    _emit(sf_off, sf)

    # 2. vTaskSwitchContext at _TEXT_BASE + 0x400
    sw_off = 0x400
    sw_base = _TEXT_BASE + sw_off
    sw: list[int] = []
    if nop_switch_entry:
        sw.append(0x00000013)
    else:
        sw.append(_encode_i(19, 2, 0, 2, -16))
    sw.append(_encode_s(35, store_fn, 2, 1, 8))
    shared_branch_idx: int | None = None
    if shared_switch_epilogue:
        shared_branch_idx = len(sw)
        sw.append(0)  # placeholder: beq t0, zero, shared epilogue
    if bad_insn_in_switch:
        sw.append(0x00000000)  # illegal
    _asm_la(sw, sw_base, 14, _READY_LISTS)
    sw.append(_encode_i(3, 15, load_fn, 14, 8))  # list_item
    sw.append(_encode_i(3, 14, load_fn, 15, 24))  # owner
    _asm_la(sw, sw_base, 15, _TCB_PTR)
    if not zero_tcb_store:
        src_reg = 2 if bad_source_tcb_store else 14
        sw.append(_encode_s(35, store_fn, 15, src_reg, 0))
    if double_tcb_store:
        sw.append(_encode_s(35, store_fn, 15, 14, 0))
    if cycle_across_store:
        # Branch back across the store from post-store to entry!
        cur_pc = sw_base + len(sw) * 4
        sw.append(_encode_b(0, 14, 0, sw_base - cur_pc))
    if shared_switch_epilogue:
        assert shared_branch_idx is not None
        # One post-store exclusive reload before the shared return epilogue.
        sw.append(_encode_i(3, 10, load_fn, 15, 0))
        epilogue_pc = sw_base + len(sw) * 4
        sw[shared_branch_idx] = _encode_b(
            0, 5, 0, epilogue_pc - (sw_base + shared_branch_idx * 4)
        )
    sw.append(_encode_i(3, 1, load_fn, 2, 8))
    sw.append(_encode_i(19, 2, 0, 2, 16))
    sw.append(_encode_i(103, 0, 0, 1, 0))  # ret
    sw_end_off = _emit(sw_off, sw)

    # 3. freertos_risc_v_trap_handler at _TEXT_BASE + 0x800
    tr_off = 0x800
    tr_base = _TEXT_BASE + tr_off
    tr: list[int] = []
    tr.append(_encode_i(19, 2, 0, 2, -frame_bytes))
    if clobber_t0_early:
        tr.append(_encode_i(19, 5, 0, 0, 1))
    tr.append(_encode_s(35, store_fn, 2, 1, word))
    tr.extend(_encode_s(35, store_fn, 2, reg, (reg - 3) * word) for reg in range(5, 32))
    _asm_load_sym(tr, tr_base, 5, _CRIT_VAL, load_fn)
    tr.append(_encode_s(35, store_fn, 2, 5, 29 * word))
    tr.append(_encode_i(115, 5, 2, 0, 0x300))  # csrr t0, mstatus
    tr.append(_encode_s(35, store_fn, 2, 5, 30 * word))
    _asm_load_sym(tr, tr_base, 5, _TCB_PTR, load_fn)
    tr.append(_encode_s(35, store_fn, 5, 2, 0))  # store sp, 0(t0)
    tr.append(_encode_i(115, 10, 2, 0, 0x342))  # csrr a0, mcause
    tr.append(_encode_i(115, 11, 2, 0, 0x341))  # csrr a1, mepc
    bge_idx = len(tr)
    tr.append(0)  # placeholder bge a0, x0, synchronous_exception
    async_idx = len(tr)
    async_pc = tr_base + async_idx * 4
    tr.append(_encode_s(35, store_fn, 2, 11, 0))
    _asm_load_sym(tr, tr_base, 2, _ISR_TOP, load_fn)
    j_handle_int_idx = len(tr)
    tr.append(0)  # jal x0, handle_interrupt
    sync_idx = len(tr)
    sync_pc = tr_base + sync_idx * 4
    tr[bge_idx] = _encode_b(5, 10, 0, sync_pc - (tr_base + bge_idx * 4))
    tr.append(_encode_i(19, 11, 0, 11, 4))
    tr.append(_encode_s(35, store_fn, 2, 11, 0))
    _asm_load_sym(tr, tr_base, 2, _ISR_TOP, load_fn)
    j_handle_exc_idx = len(tr)
    tr.append(0)  # jal x0, handle_exception

    idle_idx = len(tr)
    idle_pc = tr_base + idle_idx * 4
    tr[j_handle_int_idx] = _encode_j(0, idle_pc - (tr_base + j_handle_int_idx * 4))
    tr.append(
        _encode_j(1, sw_base - (tr_base + len(tr) * 4))
    )  # jal ra, vTaskSwitchContext
    j_proc_from_int_idx = len(tr)
    tr.append(0)  # jal x0, processed_source

    exc_idx = len(tr)
    exc_pc = tr_base + exc_idx * 4
    tr[j_handle_exc_idx] = _encode_j(0, exc_pc - (tr_base + j_handle_exc_idx * 4))
    if not missing_ecall_branch:
        tr.append(_encode_i(19, 5, 0, 0, 11))
        bne_app_idx = len(tr)
        tr.append(0)  # bne a0, t0, app_exc
    else:
        bne_app_idx = None
    tr.append(_encode_j(1, sw_base - (tr_base + len(tr) * 4)))
    j_proc_from_exc_idx = len(tr)
    tr.append(0)  # jal x0, processed_source
    app_exc_idx = len(tr)
    app_exc_pc = tr_base + app_exc_idx * 4
    if bne_app_idx is not None:
        tr[bne_app_idx] = _encode_b(1, 10, 5, app_exc_pc - (tr_base + bne_app_idx * 4))
    tr.append(_encode_j(1, _APP_EXC_ADDR - (tr_base + len(tr) * 4)))
    j_proc_from_app_idx = len(tr)
    tr.append(0)

    proc_idx = len(tr)
    proc_pc = tr_base + proc_idx * 4
    tr[j_proc_from_int_idx] = _encode_j(
        0, proc_pc - (tr_base + j_proc_from_int_idx * 4)
    )
    tr[j_proc_from_exc_idx] = _encode_j(
        0, proc_pc - (tr_base + j_proc_from_exc_idx * 4)
    )
    tr[j_proc_from_app_idx] = _encode_j(
        0, proc_pc - (tr_base + j_proc_from_app_idx * 4)
    )
    _asm_load_sym(tr, tr_base, 6, _TCB_PTR, load_fn)
    tr.append(_encode_i(3, 2, load_fn, 6, 0))  # load_x sp, 0(t1)
    tr.append(_encode_i(3, 5, load_fn, 2, 0))
    tr.append(_encode_i(115, 0, 1, 5, 0x341))  # csrw mepc, t0
    tr.append(_encode_i(3, 5, load_fn, 2, 30 * word))
    tr.append(_encode_i(115, 0, 1, 5, 0x300))  # csrw mstatus, t0
    tr.append(_encode_i(3, 5, load_fn, 2, 29 * word))
    _asm_load_sym(tr, tr_base, 6, _CRIT_PTR, load_fn)
    tr.append(_encode_s(35, store_fn, 6, 5, 0))
    tr.append(_encode_i(3, 1, load_fn, 2, word))
    tr.extend(_encode_i(3, reg, load_fn, 2, (reg - 3) * word) for reg in range(5, 32))
    tr.append(_encode_i(19, 2, 0, 2, frame_bytes))
    tr.append(0x30200073)  # mret
    _emit(tr_off, tr)

    return ElfImage(
        pointer_size=word,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(text), SHF_EXECINSTR, 1),
            ElfSection(".riscv.attributes", 0, _riscv_attributes(xlen), 0, 0x70000003),
        ),
        symbols=(
            CodeSymbol(
                "freertos_risc_v_application_exception_handler", _APP_EXC_ADDR, 16
            ),
            CodeSymbol("vTaskSwitchContext", sw_base, sw_end_off - sw_off),
        ),
        anchors=(
            ("xPortStartFirstTask", sf_base),
            ("vTaskSwitchContext", sw_base),
            ("freertos_risc_v_trap_handler", tr_base),
            ("asynchronous_interrupt", async_pc),
            ("synchronous_exception", sync_pc),
            ("handle_interrupt", idle_pc),
            ("handle_exception", exc_pc),
            ("processed_source", proc_pc),
            ("pxCurrentTCB", _TCB_PTR),
            ("pxCriticalNesting", _CRIT_PTR),
            ("xCriticalNesting", _CRIT_VAL),
            ("xISRStackTop", _ISR_TOP),
            ("pxReadyTasksLists", _READY_LISTS),
        ),
    )


_COMPILED_INITIALIZERS = {
    (32, "optimized"): """
        300027f3 76f9 77768693 6709 8ff5 88070713 8fd9 fe052c23
        fac52023 f8052423 f8b52223 fef52e23 f8450513 8082
    """,
    (64, "optimized"): """
        300027f3 76f9 77768693 6709 8ff5 88070713 8fd9 fe053823
        f4c53023 f0053823 f0b53423 fef53c23 f0850513 8082
    """,
    (32, "spill"): """
        7179 d606 d422 1800 fca42e23 fcb42c23 fcc42a23 300027f3
        fef42623 fdc42783 f8478793 fef42423 fec42703 77f9 77778793
        00f776b3 fe842783 07878793 6709 88070713 8f55 c398 fe842783
        07478793 0007a023 fe842783 07f1 fd442703 c398 fe842783 0791
        0007a023 fd842703 fe842783 c398 fe842783 853e 50b2 5422 6145 8082
    """,
    (64, "spill"): """
        7139 fc06 f822 0080 fca43c23 fcb43823 fcc43423 300027f3
        fef43423 fd843783 f0878793 fef43023 fe843703 77f9 77778793
        00f776b3 fe043783 0f078793 6709 88070713 8f55 e398 fe043783
        0e878793 0007b023 fe043783 03878793 fc843703 e398 fe043783 07a1
        0007b023 fd043703 fe043783 e398 fe043783 853e 70e2 7442 6121 8082
    """,
}


def _compiled_initializer_elf(xlen: int, instructions: str) -> ElfImage:
    elf = _synthetic_freertos_elf(xlen=xlen)
    text, attributes = elf.sections
    init = b"".join(
        int(word, 16).to_bytes(len(word) // 2, "little")
        for word in instructions.split()
    )
    offset = 0x1F00
    return replace(
        elf,
        flags=1,
        sections=(
            replace(
                text, data=text.data[:offset] + init + text.data[offset + len(init) :]
            ),
            replace(attributes, data=_riscv_attributes(xlen, compressed=True)),
        ),
        anchors=(*elf.anchors, ("pxPortInitialiseStack", text.address + offset)),
    )


@pytest.mark.parametrize(("xlen", "form"), _COMPILED_INITIALIZERS)
def test_freertos_riscv_proves_compiled_initializer(xlen: int, form: str) -> None:
    instructions = _COMPILED_INITIALIZERS[xlen, form]
    elf = _compiled_initializer_elf(xlen, instructions)
    selection = select_context(elf)
    assert selection.reason == "ok" and selection.context is not None
    assert selection.context.sp_offset == 31 * (xlen // 8)


@pytest.mark.parametrize(
    ("original", "changed"),
    (
        ("f8450513", "f8050513"),  # Return a 32-word frame.
        ("f8b52223", "00000013"),  # Omit the PC store.
        ("f8b52223", "f8c52223"),  # Store the parameter in the PC slot.
        ("fac52023", "fab52023"),  # Store the PC in the parameter slot.
        ("f8052423", "f8b52423"),  # Store the PC in the LR slot.
        ("300027f3", "341027f3"),  # Read mepc instead of mstatus.
        ("88070713", "80070713"),  # Leave MPIE unset.
        ("fe052c23", "00052023"),  # Store beyond the task frame.
    ),
)
def test_freertos_riscv_refuses_wrong_initializer(original: str, changed: str) -> None:
    instructions = _COMPILED_INITIALIZERS[32, "optimized"].replace(original, changed)
    elf = _compiled_initializer_elf(32, instructions)
    selection = select_context(elf)
    assert selection.reason == "unrecognizable-stack-frame-layout"
    assert selection.context is None


@pytest.mark.parametrize(
    ("xlen", "expected_id"),
    [(32, RV32_PROFILE_ID), (64, RV64_PROFILE_ID)],
)
def test_synthetic_freertos_riscv_profile_classifies_all_stages(xlen, expected_id):
    elf = _synthetic_freertos_elf(xlen=xlen)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.profile_id == expected_id
    assert profile.xlen == xlen
    assert profile.word_size == xlen // 8
    word = xlen // 8
    assert len(profile.fingerprint) == 16 and int(profile.fingerprint, 16) >= 0
    assert profile.px_current_tcb == _TCB_PTR
    assert profile.frame_bytes == 31 * word
    assert profile.mstatus_offset == word * 30
    assert profile.start_first_start == _TEXT_BASE + 0x100
    assert profile.start_first_end == profile.start_first_ret_pc + 4
    assert profile.start_first_sp_pop_pc == profile.start_first_ret_pc - 4
    assert profile.trap_start == _TEXT_BASE + 0x800
    assert profile.trap_end == profile.restore_mret_pc + 4
    assert profile.restore_pop_sp_pc == profile.restore_mret_pc - 4
    assert profile.switch_start == _TEXT_BASE + 0x400
    assert profile.switch_static_reason == "ok"
    assert profile.switch_update_pc is not None
    assert profile.switch_after_update_pc == profile.switch_update_pc + 4
    anchors = dict(elf.anchors)
    assert profile.sync_entry == anchors["synchronous_exception"]
    assert profile.handle_interrupt_pc == anchors["handle_interrupt"]
    assert profile.handle_exception_pc == anchors["handle_exception"]
    assert profile.processed_source_pc == anchors["processed_source"]

    expected_stages = {
        "start-first-entry",
        "start-first-sp-loaded",
        "start-first-sp-popped",
        "trap-entry",
        "trap-prologue-saving",
        "trap-prologue-tcb-written",
        "trap-prologue-epc-saved",
        "trap-dispatch",
        "trap-sync-dispatch",
        "trap-sync-unhandled",
        "switch-before-update",
        "switch-after-update",
        "restore-sp-loaded",
        "restore-sp-popped",
    }
    assert {stage.name for stage in profile.stages.values()} == expected_stages
    for pc, stage in profile.stages.items():
        assert stage.pc == pc and stage.detail and stage.function
        assert classify_riscv_stage(profile, pc) == stage

    # Verify exact boundary transitions and stage metadata.
    assert classify_riscv_stage(
        profile, profile.start_first_start
    ) == RiscvSchedulerStage(
        "start-first-entry",
        "pending",
        "unstarted",
        profile.start_first_start,
        "xPortStartFirstTask",
        "xPortStartFirstTask before loading first task sp",
    )
    assert classify_riscv_stage(
        profile, profile.start_first_sp_load_pc
    ) == RiscvSchedulerStage(
        "start-first-entry",
        "pending",
        "unstarted",
        profile.start_first_sp_load_pc,
        "xPortStartFirstTask",
        "xPortStartFirstTask before loading first task sp",
    )
    assert classify_riscv_stage(
        profile, profile.start_first_sp_load_pc + 4
    ) == RiscvSchedulerStage(
        "start-first-sp-loaded",
        "new",
        "unstarted",
        profile.start_first_sp_load_pc + 4,
        "xPortStartFirstTask",
        "xPortStartFirstTask with sp pointing to initial saved frame",
    )
    assert classify_riscv_stage(
        profile, profile.start_first_sp_pop_pc
    ) == RiscvSchedulerStage(
        "start-first-sp-loaded",
        "new",
        "unstarted",
        profile.start_first_sp_pop_pc,
        "xPortStartFirstTask",
        "xPortStartFirstTask with sp pointing to initial saved frame",
    )
    assert classify_riscv_stage(
        profile, profile.start_first_ret_pc
    ) == RiscvSchedulerStage(
        "start-first-sp-popped",
        "new",
        "unstarted",
        profile.start_first_ret_pc,
        "xPortStartFirstTask",
        "xPortStartFirstTask at ret with first task registers restored",
    )
    assert classify_riscv_stage(profile, profile.trap_start) == RiscvSchedulerStage(
        "trap-entry",
        "old",
        "trap-entry-live",
        profile.trap_start,
        "freertos_risc_v_trap_handler",
        "trap entry before saving context or decrementing sp",
    )
    assert classify_riscv_stage(
        profile, profile.trap_tcb_store_pc
    ) == RiscvSchedulerStage(
        "trap-prologue-saving",
        "old",
        "live-prologue",
        profile.trap_tcb_store_pc,
        "freertos_risc_v_trap_handler",
        "trap prologue saving interrupted task GPRs prior to TCB writeback",
    )
    assert classify_riscv_stage(
        profile, profile.trap_tcb_store_pc + 4
    ) == RiscvSchedulerStage(
        "trap-prologue-tcb-written",
        "old",
        "tcb-live-epc",
        profile.trap_tcb_store_pc + 4,
        "freertos_risc_v_trap_handler",
        "trap prologue with GPR frame on task stack and epc still in mepc CSR",
    )
    assert classify_riscv_stage(
        profile, profile.async_epc_store_pc
    ) == RiscvSchedulerStage(
        "trap-prologue-tcb-written",
        "old",
        "tcb-live-epc",
        profile.async_epc_store_pc,
        "asynchronous_interrupt",
        "asynchronous trap prologue prior to storing mepc into 0(sp)",
    )
    assert classify_riscv_stage(
        profile, profile.async_epc_store_pc + 4
    ) == RiscvSchedulerStage(
        "trap-prologue-epc-saved",
        "old",
        "saved-tcb",
        profile.async_epc_store_pc + 4,
        "asynchronous_interrupt",
        "asynchronous trap frame complete on task stack before ISR dispatch",
    )
    assert classify_riscv_stage(profile, profile.sync_entry) == RiscvSchedulerStage(
        "trap-prologue-tcb-written",
        "old",
        "tcb-live-epc",
        profile.sync_entry,
        "synchronous_exception",
        "synchronous trap prologue prior to storing epc into 0(sp)",
    )
    assert classify_riscv_stage(
        profile, profile.sync_epc_store_pc
    ) == RiscvSchedulerStage(
        "trap-prologue-tcb-written",
        "old",
        "tcb-live-epc",
        profile.sync_epc_store_pc,
        "synchronous_exception",
        "synchronous trap prologue prior to storing epc into 0(sp)",
    )
    assert classify_riscv_stage(
        profile, profile.sync_epc_store_pc + 4
    ) == RiscvSchedulerStage(
        "trap-prologue-epc-saved",
        "old",
        "saved-tcb",
        profile.sync_epc_store_pc + 4,
        "synchronous_exception",
        "synchronous trap frame complete on task stack before exception dispatch",
    )
    assert classify_riscv_stage(
        profile, profile.handle_interrupt_pc
    ) == RiscvSchedulerStage(
        "trap-dispatch",
        "old",
        "exception-isr",
        profile.handle_interrupt_pc,
        "handle_interrupt",
        "interrupt handler dispatch on ISR stack before context switch",
    )
    assert classify_riscv_stage(
        profile, profile.handle_interrupt_pc + 4
    ) == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        profile.handle_interrupt_pc + 4,
        "handle_interrupt",
        "returned from vTaskSwitchContext in interrupt dispatch",
    )
    assert classify_riscv_stage(
        profile, profile.handle_exception_pc
    ) == RiscvSchedulerStage(
        "trap-sync-dispatch",
        "old",
        "saved-tcb-if-ecall",
        profile.handle_exception_pc,
        "handle_exception",
        "synchronous exception dispatch prior to vTaskSwitchContext return",
    )
    assert classify_riscv_stage(
        profile, profile.handle_exception_pc + 12
    ) == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        profile.handle_exception_pc + 12,
        "handle_exception",
        "returned from vTaskSwitchContext in ecall yield dispatch",
    )
    assert classify_riscv_stage(
        profile, profile.switch_update_pc
    ) == RiscvSchedulerStage(
        "switch-before-update",
        "old",
        "saved-tcb",
        profile.switch_update_pc,
        "vTaskSwitchContext",
        "vTaskSwitchContext before storing new pxCurrentTCB",
    )
    switch_after_update_pc = profile.switch_after_update_pc
    assert switch_after_update_pc is not None
    assert classify_riscv_stage(profile, switch_after_update_pc) == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        switch_after_update_pc,
        "vTaskSwitchContext",
        "vTaskSwitchContext after storing new pxCurrentTCB",
    )
    assert classify_riscv_stage(
        profile, profile.processed_source_pc
    ) == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        profile.processed_source_pc,
        "processed_source",
        "processed_source prior to loading incoming task sp",
    )
    assert classify_riscv_stage(
        profile, profile.restore_load_sp_pc
    ) == RiscvSchedulerStage(
        "switch-after-update",
        "new",
        "saved-tcb",
        profile.restore_load_sp_pc,
        "processed_source",
        "processed_source prior to loading incoming task sp",
    )
    assert classify_riscv_stage(
        profile, profile.restore_pop_sp_pc
    ) == RiscvSchedulerStage(
        "restore-sp-loaded",
        "new",
        "restore-frame",
        profile.restore_pop_sp_pc,
        "processed_source",
        "processed_source restoring incoming task context from intact stack frame",
    )
    assert classify_riscv_stage(
        profile, profile.restore_mret_pc
    ) == RiscvSchedulerStage(
        "restore-sp-popped",
        "new",
        "live-restore",
        profile.restore_mret_pc,
        "processed_source",
        "processed_source at mret with incoming GPRs and mepc restored",
    )
    assert any(
        s
        == RiscvSchedulerStage(
            "trap-sync-unhandled",
            "old",
            "refused",
            s.pc,
            "application_exception_handler",
            "non-ecall synchronous exception handler path",
        )
        for s in profile.stages.values()
        if s.name == "trap-sync-unhandled"
    )

    # Exact range boundaries for ambiguous and out-of-range PCs.
    assert (
        classify_riscv_stage(profile, profile.trap_start + 2)
        == "scheduler-stage-ambiguous:freertos_risc_v_trap_handler"
    )
    assert (
        classify_riscv_stage(profile, profile.trap_end - 2)
        == "scheduler-stage-ambiguous:freertos_risc_v_trap_handler"
    )
    assert classify_riscv_stage(profile, profile.trap_end) is None
    assert (
        classify_riscv_stage(profile, profile.switch_start + 2)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert (
        classify_riscv_stage(profile, profile.switch_end - 2)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert classify_riscv_stage(profile, profile.switch_end) is None
    assert (
        classify_riscv_stage(profile, profile.start_first_start + 2)
        == "scheduler-stage-ambiguous:xPortStartFirstTask"
    )
    assert (
        classify_riscv_stage(profile, profile.start_first_end - 2)
        == "scheduler-stage-ambiguous:xPortStartFirstTask"
    )
    assert classify_riscv_stage(profile, profile.start_first_end) is None
    # Empty stages triggers ambiguous start boundaries (`start <= pc < end`).
    empty_stages = replace(profile, stages={}, switch_update_pc=0x1)
    assert (
        classify_riscv_stage(empty_stages, profile.start_first_start)
        == "scheduler-stage-ambiguous:xPortStartFirstTask"
    )
    assert (
        classify_riscv_stage(empty_stages, profile.trap_start)
        == "scheduler-stage-ambiguous:freertos_risc_v_trap_handler"
    )
    assert (
        classify_riscv_stage(empty_stages, profile.switch_start)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    # Unrelated task code returns None.
    assert classify_riscv_stage(profile, _TEXT_BASE) is None


def test_freertos_riscv_profile_fails_closed_on_mutations():
    base = _synthetic_freertos_elf(xlen=32)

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
    assert build_riscv_profile(replace(base, symbols=()))[1] == (
        "scheduler-profile-symbol-missing:vTaskSwitchContext"
    )

    for kwargs, fragment in (
        ({"nop_switch_entry": True}, "entry"),
        ({"double_tcb_store": True}, "update-count"),
        ({"zero_tcb_store": True}, "update-count"),
        ({"bad_source_tcb_store": True}, "update-source"),
        ({"cycle_across_store": True}, "cfg-partition"),
        ({"bad_insn_in_switch": True}, "decode"),
    ):
        prof, reason = build_riscv_profile(_synthetic_freertos_elf(**kwargs))
        assert reason == "ok" and prof is not None
        assert prof.switch_update_pc is None and prof.switch_after_update_pc is None
        assert (
            prof.switch_static_reason
            == f"scheduler-profile-mismatch:vTaskSwitchContext:{fragment}"
        )
        assert classify_riscv_stage(prof, prof.trap_start) is not None
        pending = classify_riscv_stage(prof, prof.switch_start)
        assert pending == RiscvSchedulerStage(
            "switch-runtime-pending",
            "runtime",
            "saved-tcb",
            prof.switch_start,
            "vTaskSwitchContext",
            "vTaskSwitchContext pending runtime TCB classification",
        )
        assert classify_riscv_stage(prof, prof.switch_end) is None
    base_prof, base_reason = build_riscv_profile(base)
    assert base_reason == "ok" and base_prof is not None
    assert base_prof.fingerprint == "6525349d52bb2bfc"
    nop_prof, _ = build_riscv_profile(_synthetic_freertos_elf(nop_switch_entry=True))
    assert nop_prof is not None and nop_prof.fingerprint == "57d877188f51144f"
    assert (
        "gpr-slots"
        in build_riscv_profile(_synthetic_freertos_elf(clobber_t0_early=True))[1]
    )
    assert (
        "structure"
        in build_riscv_profile(_synthetic_freertos_elf(missing_ecall_branch=True))[1]
    )


def test_freertos_riscv_shared_switch_epilogue_keeps_static_partition() -> None:
    """An optimized shared return epilogue keeps exclusive static stages."""
    profile, reason = build_riscv_profile(
        _synthetic_freertos_elf(xlen=32, shared_switch_epilogue=True)
    )
    assert reason == "ok" and profile is not None
    assert profile.switch_static_reason == "ok"
    assert profile.switch_update_pc is not None
    assert profile.switch_after_update_pc is not None

    after_pc = profile.switch_after_update_pc
    shared = frozenset((after_pc + 4, after_pc + 8, after_pc + 12))
    assert profile.switch_shared_pcs == shared
    assert not shared & set(profile.stages)

    before = classify_riscv_stage(profile, profile.switch_start)
    assert isinstance(before, RiscvSchedulerStage)
    assert before.name == "switch-before-update"
    post = classify_riscv_stage(profile, after_pc)
    assert isinstance(post, RiscvSchedulerStage)
    assert post.name == "switch-after-update"
    for pc in sorted(shared):
        pending = classify_riscv_stage(profile, pc)
        assert pending == RiscvSchedulerStage(
            "switch-runtime-pending",
            "runtime",
            "saved-tcb",
            pc,
            "vTaskSwitchContext",
            "vTaskSwitchContext shared epilogue pending runtime TCB classification",
        )


def test_freertos_riscv_sized_initializer_bounds_the_decode_span() -> None:
    """A unique sized pxPortInitialiseStack ignores reordered neighbours."""
    instructions = _COMPILED_INITIALIZERS[32, "optimized"]
    elf = _synthetic_freertos_elf(xlen=32)
    text, attributes = elf.sections
    init = b"".join(
        int(word, 16).to_bytes(len(word) // 2, "little")
        for word in instructions.split()
    )
    offset = 0x40
    bystander = (0x00008067).to_bytes(4, "little")
    init_addr = _TEXT_BASE + offset
    moved = (
        text.data[:offset]
        + init
        + bystander
        + text.data[offset + len(init) + len(bystander) :]
    )
    sized = replace(
        elf,
        sections=(replace(text, data=moved), attributes),
        anchors=(*elf.anchors, ("pxPortInitialiseStack", init_addr)),
        symbols=(
            *elf.symbols,
            CodeSymbol("pxPortInitialiseStack", init_addr, len(init)),
            CodeSymbol("unrelated_bystander", init_addr + len(init), 4),
        ),
    )
    assert _unique_port_span(sized, "pxPortInitialiseStack", init_addr) == len(init)
    selection = select_context(sized)
    assert selection.reason == "ok" and selection.context is not None
    assert selection.context.sp_offset == 31 * 4


_CACHED_FREERTOS_RISCV_ELFS = tuple(
    path
    for path in cached_elfs()
    if path.name == "freertos.elf"
    and path.relative_to(fixture_cache_root()).parts[:2]
    in (
        ("freertos", "qemu-virt-rv32"),
        ("freertos", "qemu-virt-rv64"),
    )
)


@pytest.mark.skipif(
    not _CACHED_FREERTOS_RISCV_ELFS, reason="no cached FreeRTOS RISC-V fixtures"
)
@pytest.mark.parametrize(
    "path",
    _CACHED_FREERTOS_RISCV_ELFS,
    ids=lambda p: "/".join(p.relative_to(fixture_cache_root()).parts[1:-1]),
)
def test_cached_freertos_riscv_elfs_build_scheduler_profile(path):
    elf = ElfImage.from_path(path)
    assert elf is not None
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None, reason
    parsed = parse_cached_fixture_path(path)
    variant = parsed[3] if parsed is not None else ""
    opt_level = parsed[4] if parsed is not None else ""
    if profile.switch_update_pc is not None:
        assert profile.in_switch_span(profile.switch_update_pc)
        allowed_switch = (
            "switch-before-update",
            "switch-after-update",
            "switch-runtime-pending",
        )
    else:
        assert opt_level or variant.endswith(("-os", "-o2")), (
            profile.switch_static_reason
        )
        assert "vTaskSwitchContext" in profile.switch_static_reason
        allowed_switch = ("switch-runtime-pending",)
    assert profile.trap_start < profile.async_epc_store_pc < profile.trap_end
    assert (
        profile.start_first_start
        < profile.start_first_sp_pop_pc
        < profile.start_first_ret_pc
    )
    assert len(profile.trap_saved_slots) == 28
    for pc in range(profile.switch_start, profile.switch_end, 2):
        stage = classify_riscv_stage(profile, pc)
        if isinstance(stage, RiscvSchedulerStage):
            assert stage.name in allowed_switch


def _synthetic_variant_freertos_elf(
    *, xlen: int = 32, variant: str = "v11_3"
) -> ElfImage:
    """Build synthetic FreeRTOS 11.3.1-style or 10.3.x-style RISC-V ELF images."""
    from freertos.stack_frame_profile import (
        select_context as _,
    )  # keep import validated

    assert callable(_)
    word = xlen // 8
    load_fn = 3 if word == 8 else 2
    store_fn = 3 if word == 8 else 2
    is_v10 = variant == "v10_3"
    frame_words = 30 if is_v10 else 31
    frame_bytes = frame_words * word
    mstatus_off = 29 * word if is_v10 else word
    ra_off = word if is_v10 else 2 * word
    crit_off = None if is_v10 else 30 * word
    gpr_base_shift = 3 if is_v10 else 2

    text = bytearray(0x2000)

    def _emit_words(offset: int, words: list[int]) -> int:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return offset + len(words) * 4

    def _emit_bytes(offset: int, chunks: list[tuple[int, int]]) -> int:
        cursor = offset
        for val, size in chunks:
            mask = (1 << (size * 8)) - 1
            text[cursor : cursor + size] = (val & mask).to_bytes(size, "little")
            cursor += size
        return cursor

    # In v10_3, xPortStartFirstTask sits BEFORE pxPortInitialiseStack and prvTaskExitError exists unused.
    sf_off = 0x100 if is_v10 else 0x200
    init_off = 0x200 if is_v10 else 0x100
    ret_stub_off = 0x080
    ret_stub_addr = _TEXT_BASE + ret_stub_off
    _emit_words(ret_stub_off, [_encode_i(103, 0, 0, 1, 0)])

    # pxPortInitialiseStack
    init_base = _TEXT_BASE + init_off
    init: list[int] = [_encode_i(19, 10, 0, 10, -frame_bytes)]
    init.append(_encode_s(35, store_fn, 10, 11, 0))  # epc arg1
    init.append(
        _encode_s(35, store_fn, 10, 12, (10 - gpr_base_shift) * word)
    )  # a0 arg2
    init.append(_encode_i(115, 5, 2, 0, 0x300))  # csrr t0, mstatus
    init.append(_encode_i(19, 5, 7, 5, -9))
    init.append(_encode_u(55, 6, 0x2000))
    init.append(_encode_i(19, 6, 0, 6, -1920))
    init.append(0x0062E2B3)  # or t0, t0, t1
    init.append(_encode_s(35, store_fn, 10, 5, mstatus_off))
    if is_v10:
        init.append(_encode_s(35, store_fn, 10, 0, ra_off))  # ra = 0
    else:
        _asm_load_sym(init, init_base, 5, ret_stub_addr, load_fn)
        init.append(_encode_s(35, store_fn, 10, 5, ra_off))  # ra = xTaskReturnAddress
        assert crit_off is not None
        init.append(_encode_s(35, store_fn, 10, 0, crit_off))
    init.append(_encode_i(103, 0, 0, 1, 0))  # ret
    init_end = _emit_words(init_off, init)
    if not is_v10:
        # pxPortInitialiseStack precedes xPortStartFirstTask contiguously with no zero gap.
        sf_off = init_end

    # xPortStartFirstTask
    sf_base = _TEXT_BASE + sf_off
    sf: list[int] = []
    _asm_load_sym(sf, sf_base, 2, _TCB_PTR, load_fn)
    sf.append(_encode_i(3, 2, load_fn, 2, 0))  # sp = pxCurrentTCB
    sf.append(_encode_i(3, 1, load_fn, 2, 0))  # x1 = epc (start PC)
    sf.extend(
        _encode_i(3, reg, load_fn, 2, (reg - gpr_base_shift) * word)
        for reg in range(7, 32)
    )
    if not is_v10:
        assert crit_off is not None
        sf.append(_encode_i(3, 5, load_fn, 2, crit_off))
        _asm_load_sym(sf, sf_base, 6, _CRIT_PTR, load_fn)
        sf.append(_encode_s(35, store_fn, 6, 5, 0))
    sf.append(_encode_i(3, 5, load_fn, 2, mstatus_off))
    sf.append(_encode_i(19, 5, 0, 5, 8))
    sf.append(_encode_i(115, 0, 1, 5, 0x300))
    sf.append(_encode_i(3, 5, load_fn, 2, (5 - gpr_base_shift) * word))
    sf.append(_encode_i(3, 6, load_fn, 2, (6 - gpr_base_shift) * word))
    sf.append(_encode_i(19, 2, 0, 2, frame_bytes))
    sf.append(_encode_i(103, 0, 0, 1, 0))
    _emit_words(sf_off, sf)

    # vTaskSwitchContext
    sw_off = 0x400
    sw_base = _TEXT_BASE + sw_off
    sw: list[int] = [
        _encode_i(19, 2, 0, 2, -16),
        _encode_s(35, store_fn, 2, 1, 8),
    ]
    _asm_la(sw, sw_base, 14, _READY_LISTS)
    sw.append(_encode_i(3, 15, load_fn, 14, 8))
    sw.append(_encode_i(3, 14, load_fn, 15, 24))
    _asm_la(sw, sw_base, 15, _TCB_PTR)
    sw.append(_encode_s(35, store_fn, 15, 14, 0))
    sw.append(_encode_i(3, 1, load_fn, 2, 8))
    sw.append(_encode_i(19, 2, 0, 2, 16))
    sw.append(_encode_i(103, 0, 0, 1, 0))
    sw_end_off = _emit_words(sw_off, sw)

    # freertos_risc_v_trap_handler
    tr_off = 0x800
    tr_base = _TEXT_BASE + tr_off
    anchors: list[tuple[str, int]] = [
        ("xPortStartFirstTask", sf_base),
        ("pxPortInitialiseStack", init_base),
        ("vTaskSwitchContext", sw_base),
        ("freertos_risc_v_trap_handler", tr_base),
        ("pxCurrentTCB", _TCB_PTR),
        ("xISRStackTop", _ISR_TOP),
        ("pxReadyTasksLists", _READY_LISTS),
    ]
    symbols: list[CodeSymbol] = [
        CodeSymbol("vTaskSwitchContext", sw_base, sw_end_off - sw_off),
    ]
    if is_v10:
        anchors.append(("prvTaskExitError", ret_stub_addr))
        # Single-block historical portASM layout with compressed c.beqz and is_exception self-loop.
        pre: list[tuple[int, int]] = [
            (_encode_i(19, 2, 0, 2, -frame_bytes), 4),
            (_encode_s(35, store_fn, 2, 1, ra_off), 4),
            *(
                (_encode_s(35, store_fn, 2, reg, (reg - 3) * word), 4)
                for reg in range(5, 32)
            ),
        ]
        pre.append((_encode_i(115, 5, 2, 0, 0x300), 4))  # csrr t0, mstatus
        pre.append((_encode_s(35, store_fn, 2, 5, mstatus_off), 4))
        cur = tr_base + len(pre) * 4
        hi, lo = _split_pcrel(cur, _TCB_PTR)
        pre.extend(
            [
                (_encode_u(23, 5, hi), 4),
                (_encode_i(3, 5, load_fn, 5, lo), 4),
                (_encode_s(35, store_fn, 5, 2, 0), 4),
                (_encode_i(115, 10, 2, 0, 0x342), 4),  # csrr a0, mcause
                (_encode_i(115, 11, 2, 0, 0x341), 4),  # csrr a1, mepc
                # test_if_asynchronous: srli a2, a0, xlen-1; c.beqz a2, handle_synchronous; c.nop
                (_encode_i(0x13, 12, 5, 10, xlen - 1), 4),
                (0xCE01, 2),  # c.beqz a2, +24 (2 + 2 + 20 = 24 bytes)
                (0x0001, 2),  # c.nop
            ]
        )
        # Asynchronous branch (20 bytes): store mepc, load xISRStackTop, call switch, j processed_source
        async_pc = tr_base + sum(sz for _, sz in pre)
        pre.append((_encode_s(35, store_fn, 2, 11, 0), 4))
        cur = async_pc + 4
        hi, lo = _split_pcrel(cur, _ISR_TOP)
        pre.extend(
            [
                (_encode_u(23, 2, hi), 4),
                (_encode_i(3, 2, load_fn, 2, lo), 4),
            ]
        )
        cur = tr_base + sum(sz for _, sz in pre)
        pre.append((_encode_j(1, sw_base - cur), 4))  # jal ra, vTaskSwitchContext
        j_proc1_pos = len(pre)
        pre.append((0, 4))  # jal x0, processed_source
        sync_pc = tr_base + sum(sz for _, sz in pre)
        assert sync_pc == async_pc - 4 + 24
        pre.append((_encode_i(19, 11, 0, 11, 4), 4))  # addi a1, a1, 4
        pre.append((_encode_s(35, store_fn, 2, 11, 0), 4))
        pre.append((_encode_i(19, 5, 0, 0, 11), 4))  # li t0, 11
        bne_unh_pos = len(pre)
        pre.append((0, 4))  # bne a0, t0, as_yet_unhandled
        cur = tr_base + sum(sz for _, sz in pre)
        hi, lo = _split_pcrel(cur, _ISR_TOP)
        pre.extend(
            [
                (_encode_u(23, 2, hi), 4),
                (_encode_i(3, 2, load_fn, 2, lo), 4),
            ]
        )
        cur = tr_base + sum(sz for _, sz in pre)
        pre.append((_encode_j(1, sw_base - cur), 4))  # jal ra, vTaskSwitchContext
        j_proc2_pos = len(pre)
        pre.append((0, 4))  # jal x0, processed_source

        is_exc_pc = tr_base + sum(sz for _, sz in pre)
        pre.append((_encode_j(0, 0), 4))  # j is_exception (self-loop on task_top)

        unh_pc = tr_base + sum(sz for _, sz in pre)
        bne_pc = tr_base + sum(sz for _, sz in pre[:bne_unh_pos])
        pre[bne_unh_pos] = (_encode_b(1, 10, 5, unh_pc - bne_pc), 4)
        j_is_exc_pc = tr_base + sum(sz for _, sz in pre)
        pre.append((_encode_j(0, is_exc_pc - j_is_exc_pc), 4))

        proc_pc = tr_base + sum(sz for _, sz in pre)
        for jpos in (j_proc1_pos, j_proc2_pos):
            jpc = tr_base + sum(sz for _, sz in pre[:jpos])
            pre[jpos] = (_encode_j(0, proc_pc - jpc), 4)
        hi, lo = _split_pcrel(proc_pc, _TCB_PTR)
        pre.extend(
            [
                (_encode_u(23, 6, hi), 4),
                (_encode_i(3, 6, load_fn, 6, lo), 4),
                (_encode_i(3, 2, load_fn, 6, 0), 4),
                (_encode_i(3, 5, load_fn, 2, 0), 4),
                (_encode_i(115, 0, 1, 5, 0x341), 4),
                (_encode_i(3, 5, load_fn, 2, mstatus_off), 4),
                (_encode_i(115, 0, 1, 5, 0x300), 4),
                (_encode_i(3, 1, load_fn, 2, ra_off), 4),
                *(
                    (_encode_i(3, reg, load_fn, 2, (reg - 3) * word), 4)
                    for reg in range(5, 32)
                ),
            ]
        )
        pre.append((_encode_i(19, 2, 0, 2, frame_bytes), 4))
        pre.append((0x30200073, 4))  # mret
        tr_end_off = _emit_bytes(tr_off, pre)
        anchors.append(("processed_source", proc_pc))
        symbols.append(
            CodeSymbol("freertos_risc_v_trap_handler", tr_base, tr_end_off - tr_off)
        )
    else:
        anchors.extend(
            [
                ("xTaskReturnAddress", ret_stub_addr),
                ("pxCriticalNesting", _CRIT_PTR),
                ("xCriticalNesting", _CRIT_VAL),
            ]
        )
        symbols.append(
            CodeSymbol(
                "freertos_risc_v_application_exception_handler", _APP_EXC_ADDR, 16
            )
        )
        tr: list[int] = [
            _encode_i(19, 2, 0, 2, -frame_bytes),
            _encode_s(35, store_fn, 2, 1, ra_off),
            *(
                _encode_s(35, store_fn, 2, reg, (reg - 2) * word)
                for reg in range(5, 32)
            ),
        ]
        tr.append(_encode_i(115, 5, 2, 0, 0x300))  # csrr t0, mstatus
        tr.append(_encode_s(35, store_fn, 2, 5, mstatus_off))
        assert crit_off is not None
        _asm_load_sym(tr, tr_base, 5, _CRIT_VAL, load_fn)
        tr.append(_encode_s(35, store_fn, 2, 5, crit_off))
        _asm_load_sym(tr, tr_base, 5, _TCB_PTR, load_fn)
        tr.append(_encode_s(35, store_fn, 5, 2, 0))
        tr.append(_encode_i(115, 10, 2, 0, 0x342))
        tr.append(_encode_i(115, 11, 2, 0, 0x341))
        bge_idx = len(tr)
        tr.append(0)
        async_pc = tr_base + len(tr) * 4
        tr.append(_encode_s(35, store_fn, 2, 11, 0))
        _asm_load_sym(tr, tr_base, 2, _ISR_TOP, load_fn)
        j_int_idx = len(tr)
        tr.append(0)
        sync_pc = tr_base + len(tr) * 4
        tr[bge_idx] = _encode_b(5, 10, 0, sync_pc - (tr_base + bge_idx * 4))
        tr.append(_encode_i(19, 11, 0, 11, 4))
        tr.append(_encode_s(35, store_fn, 2, 11, 0))
        _asm_load_sym(tr, tr_base, 2, _ISR_TOP, load_fn)
        j_exc_idx = len(tr)
        tr.append(0)
        idle_pc = tr_base + len(tr) * 4
        tr[j_int_idx] = _encode_j(0, idle_pc - (tr_base + j_int_idx * 4))
        tr.append(_encode_j(1, sw_base - (tr_base + len(tr) * 4)))
        j_proc1 = len(tr)
        tr.append(0)
        exc_pc = tr_base + len(tr) * 4
        tr[j_exc_idx] = _encode_j(0, exc_pc - (tr_base + j_exc_idx * 4))
        tr.append(_encode_i(19, 5, 0, 0, 11))
        bne_app = len(tr)
        tr.append(0)
        tr.append(_encode_j(1, sw_base - (tr_base + len(tr) * 4)))
        j_proc2 = len(tr)
        tr.append(0)
        app_pc = tr_base + len(tr) * 4
        tr[bne_app] = _encode_b(1, 10, 5, app_pc - (tr_base + bne_app * 4))
        tr.append(_encode_j(1, _APP_EXC_ADDR - (tr_base + len(tr) * 4)))
        j_proc3 = len(tr)
        tr.append(0)
        proc_pc = tr_base + len(tr) * 4
        for idx in (j_proc1, j_proc2, j_proc3):
            tr[idx] = _encode_j(0, proc_pc - (tr_base + idx * 4))
        _asm_load_sym(tr, tr_base, 6, _TCB_PTR, load_fn)
        tr.append(_encode_i(3, 2, load_fn, 6, 0))
        tr.append(_encode_i(3, 5, load_fn, 2, 0))
        tr.append(_encode_i(115, 0, 1, 5, 0x341))
        tr.append(_encode_i(3, 5, load_fn, 2, mstatus_off))
        tr.append(_encode_i(115, 0, 1, 5, 0x300))
        tr.append(_encode_i(3, 5, load_fn, 2, crit_off))
        _asm_load_sym(tr, tr_base, 6, _CRIT_PTR, load_fn)
        tr.append(_encode_s(35, store_fn, 6, 5, 0))
        tr.append(_encode_i(3, 1, load_fn, 2, ra_off))
        tr.extend(
            _encode_i(3, reg, load_fn, 2, (reg - 2) * word) for reg in range(5, 32)
        )
        tr.append(_encode_i(19, 2, 0, 2, frame_bytes))
        tr.append(0x30200073)
        _emit_words(tr_off, tr)
        anchors.extend(
            [
                ("asynchronous_interrupt", async_pc),
                ("synchronous_exception", sync_pc),
                ("handle_interrupt", idle_pc),
                ("handle_exception", exc_pc),
                ("application_exception_handler", app_pc),
                ("processed_source", proc_pc),
            ]
        )

    return ElfImage(
        pointer_size=word,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(text), SHF_EXECINSTR, 1),
            ElfSection(".riscv.attributes", 0, _riscv_attributes(xlen), 0, 0x70000003),
        ),
        symbols=tuple(symbols),
        anchors=tuple(anchors),
    )


def _encode_r(fn3: int, fn7: int, rd: int, rs1: int, rs2: int) -> int:
    return (
        ((fn7 & 0x7F) << 25)
        | ((rs2 & 31) << 20)
        | ((rs1 & 31) << 15)
        | ((fn3 & 7) << 12)
        | ((rd & 31) << 7)
        | 51
    )


def _synthetic_freertos_riscv_fpu_elf(
    *, xlen: int = 32, fpu_reg_size: int | None = None
) -> ElfImage:
    """Build a V11.3.1-style synthetic RISC-V ELF with configENABLE_FPU 1."""
    word = xlen // 8
    fpu_size = fpu_reg_size if fpu_reg_size is not None else (8 if word == 8 else 4)
    fpu_bytes = 33 * fpu_size
    frame_bytes = 31 * word
    load_fn = 3 if word == 8 else 2
    store_fn = 3 if word == 8 else 2
    fp_load_fn = 3 if fpu_size == 8 else 2
    fp_store_fn = 3 if fpu_size == 8 else 2
    text = bytearray(0x2400)

    def _emit(offset: int, words: list[int]) -> int:
        for idx, insn in enumerate(words):
            text[offset + idx * 4 : offset + (idx + 1) * 4] = (
                insn & 0xFFFFFFFF
            ).to_bytes(4, "little")
        return offset + len(words) * 4

    ret_stub_addr = _TEXT_BASE + 0x080
    text[0x080:0x084] = _encode_i(103, 0, 0, 1, 0).to_bytes(4, "little")

    # pxPortInitialiseStack
    init_off = 0x100
    init_base = _TEXT_BASE + init_off
    init: list[int] = [
        _encode_i(19, 10, 0, 10, -frame_bytes),
        _encode_s(35, store_fn, 10, 11, 0),
        _encode_s(35, store_fn, 10, 12, (10 - 2) * word),
        _encode_i(115, 5, 2, 0, 0x300),  # csrr t0, mstatus
        _encode_i(19, 5, 7, 5, -9),  # andi t0, t0, ~MIE
        _encode_i(19, 6, 0, 0, 392),
        _encode_i(19, 6, 1, 6, 4),  # slli t1, t1, 4 -> 0x1880
        _encode_r(6, 0, 5, 5, 6),  # or t0, t0, t1
        _encode_u(55, 6, 0xFFFFA000),  # lui t1, ~MSTATUS_FS_MASK >> 12
        _encode_i(19, 6, 0, 6, -1),  # addi t1, t1, -1
        _encode_r(7, 0, 5, 5, 6),  # and t0, t0, t1
        _encode_u(55, 6, 0x4000),  # lui t1, MSTATUS_FS_CLEAN
        _encode_r(6, 0, 5, 5, 6),  # or t0, t0, t1
        _encode_s(35, store_fn, 10, 5, word),  # mstatus at 1 * W
    ]
    _asm_load_sym(init, init_base, 5, ret_stub_addr, load_fn)
    init.append(_encode_s(35, store_fn, 10, 5, 2 * word))
    init.append(_encode_s(35, store_fn, 10, 0, 30 * word))
    init.append(_encode_i(103, 0, 0, 1, 0))  # ret
    init_end = _emit(init_off, init)

    # xPortStartFirstTask
    sf_off = init_end
    sf_base = _TEXT_BASE + sf_off
    sf: list[int] = []
    _asm_load_sym(sf, sf_base, 2, _TCB_PTR, load_fn)
    sf.append(_encode_i(3, 2, load_fn, 2, 0))
    sf.append(_encode_i(3, 1, load_fn, 2, 0))
    sf.extend(_encode_i(3, reg, load_fn, 2, (reg - 2) * word) for reg in range(7, 32))
    sf.append(_encode_i(3, 5, load_fn, 2, 30 * word))
    _asm_load_sym(sf, sf_base, 6, _CRIT_PTR, load_fn)
    sf.append(_encode_s(35, store_fn, 6, 5, 0))
    sf.append(_encode_i(3, 5, load_fn, 2, word))
    sf.append(_encode_i(19, 5, 0, 5, 8))
    sf.append(_encode_i(115, 0, 1, 5, 0x300))
    sf.append(_encode_i(3, 5, load_fn, 2, 3 * word))
    sf.append(_encode_i(3, 6, load_fn, 2, 4 * word))
    sf.append(_encode_i(19, 2, 0, 2, frame_bytes))
    sf.append(_encode_i(103, 0, 0, 1, 0))
    _emit(sf_off, sf)

    # vTaskSwitchContext
    sw_off = 0x400
    sw_base = _TEXT_BASE + sw_off
    sw: list[int] = [
        _encode_i(19, 2, 0, 2, -16),
        _encode_s(35, store_fn, 2, 1, 8),
    ]
    _asm_la(sw, sw_base, 14, _READY_LISTS)
    sw.append(_encode_i(3, 15, load_fn, 14, 8))
    sw.append(_encode_i(3, 14, load_fn, 15, 24))
    _asm_la(sw, sw_base, 15, _TCB_PTR)
    sw.append(_encode_s(35, store_fn, 15, 14, 0))
    sw.append(_encode_i(3, 1, load_fn, 2, 8))
    sw.append(_encode_i(19, 2, 0, 2, 16))
    sw.append(_encode_i(103, 0, 0, 1, 0))
    sw_end_off = _emit(sw_off, sw)

    # freertos_risc_v_trap_handler
    tr_off = 0x800
    tr_base = _TEXT_BASE + tr_off
    tr: list[int] = [_encode_i(19, 2, 0, 2, -frame_bytes)]
    tr.append(_encode_s(35, store_fn, 2, 1, 2 * word))
    tr.extend(_encode_s(35, store_fn, 2, reg, (reg - 2) * word) for reg in range(5, 32))
    _asm_load_sym(tr, tr_base, 5, _CRIT_VAL, load_fn)
    tr.append(_encode_s(35, store_fn, 2, 5, 30 * word))
    # Conditional FPU save branch.
    tr.append(_encode_i(115, 5, 2, 0, 0x300))  # csrr t0, mstatus
    tr.append(_encode_i(19, 6, 5, 5, 13))  # srli t1, t0, 13
    tr.append(_encode_i(19, 6, 7, 6, 3))  # andi t1, t1, 3
    tr.append(_encode_i(19, 7, 0, 0, 3))  # addi t2, x0, 3
    fpu_branch_idx = len(tr)
    tr.append(0)
    tr.append(_encode_i(19, 2, 0, 2, -fpu_bytes))
    tr.extend(
        _encode_s(39, fp_store_fn, 2, reg, 2 * word + reg * fpu_size)
        for reg in range(32)
    )
    tr.append(_encode_i(115, 5, 2, 0, 0x003))  # csrr t0, fcsr
    tr.append(_encode_s(35, store_fn, 2, 5, 2 * word + 32 * fpu_size))
    fpu_join_pc = tr_base + len(tr) * 4
    tr[fpu_branch_idx] = _encode_b(
        1, 6, 7, fpu_join_pc - (tr_base + fpu_branch_idx * 4)
    )
    tr.append(_encode_i(115, 5, 2, 0, 0x300))  # csrr t0, mstatus
    tr.append(_encode_s(35, store_fn, 2, 5, word))
    # Mark live mstatus.FS clean when it was dirty.
    tr.append(_encode_i(19, 6, 5, 5, 13))
    tr.append(_encode_i(19, 6, 7, 6, 3))
    tr.append(_encode_i(19, 7, 0, 0, 3))
    clean_branch_idx = len(tr)
    tr.append(0)
    tr.append(_encode_u(55, 6, 0xFFFFA000))
    tr.append(_encode_i(19, 6, 0, 6, -1))
    tr.append(_encode_r(7, 0, 5, 5, 6))
    tr.append(_encode_u(55, 6, 0x4000))
    tr.append(_encode_r(6, 0, 5, 5, 6))
    tr.append(_encode_i(115, 0, 1, 5, 0x300))
    clean_join_pc = tr_base + len(tr) * 4
    tr[clean_branch_idx] = _encode_b(
        1, 6, 7, clean_join_pc - (tr_base + clean_branch_idx * 4)
    )
    _asm_load_sym(tr, tr_base, 5, _TCB_PTR, load_fn)
    tr.append(_encode_s(35, store_fn, 5, 2, 0))
    tr.append(_encode_i(115, 10, 2, 0, 0x342))  # csrr a0, mcause
    tr.append(_encode_i(115, 11, 2, 0, 0x341))  # csrr a1, mepc
    bge_idx = len(tr)
    tr.append(0)
    async_pc = tr_base + len(tr) * 4
    tr.append(_encode_s(35, store_fn, 2, 11, 0))
    _asm_load_sym(tr, tr_base, 2, _ISR_TOP, load_fn)
    j_int_idx = len(tr)
    tr.append(0)
    sync_pc = tr_base + len(tr) * 4
    tr[bge_idx] = _encode_b(5, 10, 0, sync_pc - (tr_base + bge_idx * 4))
    tr.append(_encode_i(19, 11, 0, 11, 4))
    tr.append(_encode_s(35, store_fn, 2, 11, 0))
    _asm_load_sym(tr, tr_base, 2, _ISR_TOP, load_fn)
    j_exc_idx = len(tr)
    tr.append(0)
    idle_pc = tr_base + len(tr) * 4
    tr[j_int_idx] = _encode_j(0, idle_pc - (tr_base + j_int_idx * 4))
    tr.append(_encode_j(1, sw_base - (tr_base + len(tr) * 4)))
    j_proc1 = len(tr)
    tr.append(0)
    exc_pc = tr_base + len(tr) * 4
    tr[j_exc_idx] = _encode_j(0, exc_pc - (tr_base + j_exc_idx * 4))
    tr.append(_encode_i(19, 5, 0, 0, 11))
    bne_app = len(tr)
    tr.append(0)
    tr.append(_encode_j(1, sw_base - (tr_base + len(tr) * 4)))
    j_proc2 = len(tr)
    tr.append(0)
    app_pc = tr_base + len(tr) * 4
    tr[bne_app] = _encode_b(1, 10, 5, app_pc - (tr_base + bne_app * 4))
    tr.append(_encode_j(1, _APP_EXC_ADDR - (tr_base + len(tr) * 4)))
    j_proc3 = len(tr)
    tr.append(0)
    proc_pc = tr_base + len(tr) * 4
    for idx in (j_proc1, j_proc2, j_proc3):
        tr[idx] = _encode_j(0, proc_pc - (tr_base + idx * 4))
    _asm_load_sym(tr, tr_base, 6, _TCB_PTR, load_fn)
    tr.append(_encode_i(3, 2, load_fn, 6, 0))
    tr.append(_encode_i(3, 5, load_fn, 2, 0))
    tr.append(_encode_i(115, 0, 1, 5, 0x341))
    tr.append(_encode_i(3, 28, load_fn, 2, word))
    tr.append(_encode_i(115, 0, 1, 28, 0x300))
    tr.append(_encode_i(19, 6, 5, 28, 13))
    tr.append(_encode_i(19, 6, 7, 6, 3))
    tr.append(_encode_i(19, 7, 0, 0, 3))
    restore_branch_idx = len(tr)
    tr.append(0)
    tr.extend(
        _encode_i(7, reg, fp_load_fn, 2, 2 * word + reg * fpu_size) for reg in range(32)
    )
    tr.append(_encode_i(3, 5, load_fn, 2, 2 * word + 32 * fpu_size))
    tr.append(_encode_i(115, 0, 1, 5, 0x003))
    tr.append(_encode_i(19, 2, 0, 2, fpu_bytes))
    restore_join_pc = tr_base + len(tr) * 4
    tr[restore_branch_idx] = _encode_b(
        1, 6, 7, restore_join_pc - (tr_base + restore_branch_idx * 4)
    )
    tr.append(_encode_i(3, 5, load_fn, 2, 30 * word))
    _asm_load_sym(tr, tr_base, 6, _CRIT_PTR, load_fn)
    tr.append(_encode_s(35, store_fn, 6, 5, 0))
    tr.append(_encode_i(3, 1, load_fn, 2, 2 * word))
    tr.extend(_encode_i(3, reg, load_fn, 2, (reg - 2) * word) for reg in range(5, 32))
    tr.append(_encode_i(19, 2, 0, 2, frame_bytes))
    tr.append(0x30200073)
    _emit(tr_off, tr)

    extensions = (
        ("f",)
        if fpu_size == 4 and word == 8
        else (("f", "d") if fpu_size == 8 else ("f",))
    )
    flags = 1 | (2 if fpu_size == 4 and word == 8 else 4 if fpu_size == 8 else 2)
    return ElfImage(
        pointer_size=word,
        endian="little",
        machine=EM_RISCV,
        flags=flags,
        sections=(
            ElfSection(".text", _TEXT_BASE, bytes(text), SHF_EXECINSTR, 1),
            ElfSection(
                ".riscv.attributes",
                0,
                _riscv_attributes(xlen, compressed=True, extensions=extensions),
                0,
                0x70000003,
            ),
        ),
        symbols=(
            CodeSymbol(
                "freertos_risc_v_application_exception_handler", _APP_EXC_ADDR, 16
            ),
            CodeSymbol("vTaskSwitchContext", sw_base, sw_end_off - sw_off),
        ),
        anchors=(
            ("xPortStartFirstTask", sf_base),
            ("pxPortInitialiseStack", init_base),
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
            ("xTaskReturnAddress", ret_stub_addr),
        ),
    )


@pytest.mark.parametrize("xlen", [32, 64])
def test_synthetic_freertos_riscv_11_3_swapped_header_profile_and_context(xlen):
    from freertos.backtrace.riscv_trap_profile import (
        analyze_riscv_trap_profile,
    )
    from freertos.stack_frame_profile import (
        riscv_zero_lr_sentinel,
        select_context,
    )

    elf = _synthetic_variant_freertos_elf(xlen=xlen, variant="v11_3")
    word = xlen // 8
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.frame_bytes == 31 * word
    assert profile.mstatus_offset == word
    slots = {reg: off for reg, off, _pc in profile.trap_saved_slots}
    assert slots[1] == 2 * word
    assert slots[31] == 29 * word

    ctx = select_context(elf)
    assert ctx.context is not None and ctx.reason == "ok"
    regs = dict(ctx.context.registers)
    assert ctx.context.sp_offset == 31 * word
    assert ctx.context.lr_offset == 2 * word
    assert regs[1] == 2 * word
    assert regs[5] == 3 * word

    span = analyze_riscv_trap_profile(elf)
    assert span is not None and span.layout.mstatus_offset == word
    assert riscv_zero_lr_sentinel(elf) is False


@pytest.mark.parametrize("xlen", [32, 64])
def test_synthetic_freertos_riscv_historical_10_3_30w_profile_and_context(xlen):
    from freertos.backtrace.riscv_trap_profile import (
        analyze_riscv_trap_profile,
    )
    from freertos.stack_frame_profile import (
        riscv_zero_lr_sentinel,
        select_context,
    )

    elf = _synthetic_variant_freertos_elf(xlen=xlen, variant="v10_3")
    word = xlen // 8
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.frame_bytes == 30 * word
    assert profile.mstatus_offset == 29 * word
    slots = {reg: off for reg, off, _pc in profile.trap_saved_slots}
    assert slots[1] == word
    assert slots[31] == 28 * word
    unhandled = [s for s in profile.stages.values() if s.name == "trap-sync-unhandled"]
    assert unhandled and all(
        stage
        == RiscvSchedulerStage(
            "trap-sync-unhandled",
            "old",
            "saved-tcb",
            stage.pc,
            "is_exception",
            "non-ecall synchronous exception handler path",
        )
        for stage in unhandled
    )

    ctx = select_context(elf)
    assert ctx.context is not None and ctx.reason == "ok"
    assert ctx.context.sp_offset == 30 * word
    assert ctx.context.lr_offset == word
    assert len(ctx.context.registers) == 28

    span = analyze_riscv_trap_profile(elf)
    assert span is not None and span.layout.frame_bytes == 30 * word
    assert riscv_zero_lr_sentinel(elf) is True


def _patch_text(elf: ElfImage, offset: int, words: list[int]) -> ElfImage:
    text, attrs = elf.sections
    buf = bytearray(text.data)
    for idx, word_val in enumerate(words):
        pos = offset + idx * 4
        buf[pos : pos + 4] = (word_val & 0xFFFFFFFF).to_bytes(4, "little")
    return replace(elf, sections=(replace(text, data=bytes(buf)), attrs))


def _with_switch_body(elf: ElfImage, body_fn) -> ElfImage:
    sw_off = 0x400
    sw_base = _TEXT_BASE + sw_off
    words: list[int] = body_fn(sw_base)
    patched = _patch_text(elf, sw_off, words)
    syms = tuple(
        CodeSymbol("vTaskSwitchContext", sw_base, len(words) * 4)
        if s.name == "vTaskSwitchContext"
        else s
        for s in patched.symbols
    )
    return replace(patched, symbols=syms)


def test_riscv_switch_profile_start_first_and_symbol_refusals() -> None:
    from freertos.backtrace.riscv_scheduler_switch import riscv_pc_in_scheduler_symbol

    base = _synthetic_freertos_elf(xlen=32)

    # Ambiguous vTaskSwitchContext symbol.
    dup_sym = replace(
        base,
        symbols=(
            *base.symbols,
            CodeSymbol("vTaskSwitchContext", _TEXT_BASE + 0x400, 12),
        ),
    )
    assert build_riscv_profile(dup_sym) == (
        None,
        "scheduler-profile-symbol-ambiguous:vTaskSwitchContext",
    )

    # Overlapping symbol span (switch_end extends past trap_start).
    overlap_syms = tuple(
        CodeSymbol("vTaskSwitchContext", _TEXT_BASE + 0x400, 0x408)
        if s.name == "vTaskSwitchContext"
        else s
        for s in base.symbols
    )
    assert build_riscv_profile(replace(base, symbols=overlap_syms)) == (
        None,
        "scheduler-profile-symbol-overlap:vTaskSwitchContext:freertos_risc_v_trap_handler",
    )

    # xPortStartFirstTask failure modes: decode, terminal, sp-pop, slots, csr-slots, sequence.
    sf_off = 0x100
    assert build_riscv_profile(_patch_text(base, sf_off, [0x00000000])) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:decode",
    )
    assert build_riscv_profile(
        _patch_text(base, sf_off, [_encode_i(103, 0, 0, 1, 0)])
    ) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:terminal",
    )
    assert build_riscv_profile(
        _patch_text(base, sf_off + 38 * 4, [_encode_i(19, 2, 0, 2, 16)])
    ) == (None, "scheduler-profile-mismatch:xPortStartFirstTask:sp-pop")
    assert build_riscv_profile(_patch_text(base, sf_off + 28 * 4, [0x00000013])) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:slots",
    )
    assert build_riscv_profile(_patch_text(base, sf_off + 33 * 4, [0x00000013])) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:csr-slots",
    )
    # Sequence failures: missing csrw mstatus, missing critical-nesting store, missing sp load.
    assert build_riscv_profile(_patch_text(base, sf_off + 35 * 4, [0x00000013])) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:sequence",
    )
    assert build_riscv_profile(_patch_text(base, sf_off + 32 * 4, [0x00000013])) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:sequence",
    )
    assert build_riscv_profile(
        _patch_text(base, sf_off + 2 * 4, [_encode_i(3, 2, 2, 2, 4)])
    ) == (None, "scheduler-profile-mismatch:xPortStartFirstTask:sequence")

    # riscv_pc_in_scheduler_symbol hits sized symbol, trap span fallback, and unrelated PC.
    trap_pc = dict(base.anchors)["freertos_risc_v_trap_handler"]
    sf_pc = dict(base.anchors)["xPortStartFirstTask"]
    assert riscv_pc_in_scheduler_symbol(base, _TEXT_BASE + 0x400) is True
    assert riscv_pc_in_scheduler_symbol(base, _APP_EXC_ADDR) is False
    assert riscv_pc_in_scheduler_symbol(base, trap_pc) is True
    assert riscv_pc_in_scheduler_symbol(base, trap_pc + 8) is True
    assert riscv_pc_in_scheduler_symbol(base, _TEXT_BASE + 0x10) is False
    # When analyze_riscv_trap_profile returns None, fallback bounds on xPortStartFirstTask and trap apply.
    broken_trap = _patch_text(base, 0x800, [0x00000000])
    assert riscv_pc_in_scheduler_symbol(broken_trap, sf_pc) is True
    assert riscv_pc_in_scheduler_symbol(broken_trap, sf_pc + 0xFF) is True
    assert riscv_pc_in_scheduler_symbol(broken_trap, sf_pc + 0x100) is False
    assert riscv_pc_in_scheduler_symbol(broken_trap, trap_pc) is True
    assert riscv_pc_in_scheduler_symbol(broken_trap, trap_pc + 0x1FF) is True
    assert riscv_pc_in_scheduler_symbol(broken_trap, trap_pc + 0x200) is False

    # _symbol_span ignores size=0 and accepts size=1.
    zero_sw = tuple(
        CodeSymbol("vTaskSwitchContext", _TEXT_BASE + 0x400, 0)
        if s.name == "vTaskSwitchContext"
        else s
        for s in base.symbols
    )
    assert build_riscv_profile(replace(base, symbols=zero_sw)) == (
        None,
        "scheduler-profile-symbol-missing:vTaskSwitchContext",
    )
    one_sw = tuple(
        CodeSymbol("vTaskSwitchContext", _TEXT_BASE + 0x400, 1)
        if s.name == "vTaskSwitchContext"
        else s
        for s in base.symbols
    )
    one_prof, one_reason = build_riscv_profile(replace(base, symbols=one_sw))
    assert one_reason == "ok" and one_prof is not None
    assert "decode" in one_prof.switch_static_reason

    # Compressed c.jr ra (0x8082) at end of xPortStartFirstTask computes start_first_end = ret_pc + 2.
    comp_sf = _patch_text(
        replace(
            base,
            sections=(
                base.sections[0],
                replace(base.sections[1], data=_riscv_attributes(32, compressed=True)),
            ),
            flags=1,
        ),
        sf_off + 39 * 4,
        [0x00008082],
    )
    comp_prof, comp_reason = build_riscv_profile(comp_sf)
    assert comp_reason == "ok" and comp_prof is not None
    assert comp_prof.start_first_end == comp_prof.start_first_ret_pc + 2

    # Missing .riscv.attributes triggers cpu_of failure in build_riscv_profile.
    assert build_riscv_profile(replace(base, sections=(base.sections[0],))) == (
        None,
        "scheduler-profile-unsupported-image",
    )


def test_riscv_vtask_switch_copy_propagation_and_cfg_edges() -> None:
    base64 = _synthetic_freertos_elf(xlen=64)
    load_fn = 3
    store_fn = 3

    def _encode_r(fn7: int, rs2: int, rs1: int, fn3: int, rd: int, op: int) -> int:
        return (
            ((fn7 & 0x7F) << 25)
            | ((rs2 & 31) << 20)
            | ((rs1 & 31) << 15)
            | ((fn3 & 7) << 12)
            | ((rd & 31) << 7)
            | (op & 0x7F)
        )

    def _add(rd: int, rs1: int, rs2: int) -> int:
        return _encode_r(0, rs2, rs1, 0, rd, 51)

    def _complex_switch(sw_base: int) -> list[int]:
        w: list[int] = [
            _encode_i(19, 2, 0, 2, -16),  # addi sp, sp, -16
            _encode_s(35, store_fn, 2, 1, 8),  # sd ra, 8(sp)
            _encode_s(35, 2, 2, 10, 0),  # sw a0, 0(sp) -> non-store_op on RV64
            _encode_j(1, _APP_EXC_ADDR - (sw_base + 3 * 4)),  # jal ra, external_helper
            _add(11, 10, 0),  # add a1, a0, x0 (unrelated reg, src1 != 0)
            _encode_i(19, 12, 0, 11, 0),  # addi a2, a1, 0 (unrelated reg)
        ]
        # Diamond CFG before TCB store where fallthrough and branch target coincide in queue.
        beq_idx = len(w)
        w.append(0)
        jal_idx = len(w)
        w.append(0)
        join_pc = sw_base + len(w) * 4
        w[beq_idx] = _encode_b(0, 10, 0, join_pc - (sw_base + beq_idx * 4))
        w[jal_idx] = _encode_j(0, join_pc - (sw_base + jal_idx * 4))
        # Load list_item and copy via both `add` (x0 + src) and `addi ..., 0`.
        _asm_la(w, sw_base, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))  # a5 = list_item
        w.append(_add(16, 0, 15))  # add a6, x0, a5 (copy list_item via add)
        w.append(
            _encode_i(19, 17, 0, 16, 0)
        )  # addi a7, a6, 0 (copy list_item via addi)
        # Load owner from copied list_item, copy owner via both `add` and `addi ..., 0`.
        w.append(_encode_i(3, 14, load_fn, 17, 24))  # a4 = owner
        w.append(_add(18, 14, 0))  # add s2, a4, x0 (copy owner via add)
        w.append(_encode_i(19, 19, 0, 18, 0))  # addi s3, s2, 0 (copy owner via addi)
        # Load _TCB_PTR, copy via both `add` and `addi ..., 0`, then store owner.
        _asm_la(w, sw_base, 15, _TCB_PTR)
        w.append(
            _add(20, 15, 0)
        )  # add s4, a5, x0 (copy const_addr + tcb_addr_reg via add)
        w.append(_encode_i(19, 21, 0, 20, 0))  # addi s5, s4, 0 (copy via addi)
        w.append(_encode_s(35, store_fn, 21, 19, 0))  # sd s3, 0(s5)
        w.append(_encode_i(3, 1, load_fn, 2, 8))
        w.append(_encode_i(19, 2, 0, 2, 16))
        w.append(_encode_i(103, 0, 0, 1, 0))  # ret
        return w

    prof, reason = build_riscv_profile(_with_switch_body(base64, _complex_switch))
    assert reason == "ok" and prof is not None
    assert prof.switch_static_reason == "ok"
    assert prof.switch_update_pc is not None

    # Refusal paths inside _verify_vtask_switch: indirect-jump, external-tail, external-branch, update-boundary.
    def _build_refusal(tail_fn) -> str:
        def _body(sw_base: int) -> list[int]:
            w: list[int] = [_encode_i(19, 2, 0, 2, -16)]
            _asm_la(w, sw_base, 14, _READY_LISTS)
            w.append(_encode_i(3, 15, load_fn, 14, 8))
            w.append(_encode_i(3, 14, load_fn, 15, 24))
            _asm_la(w, sw_base, 15, _TCB_PTR)
            w.append(_encode_s(35, store_fn, 15, 14, 0))
            tail_fn(sw_base, w)
            return w

        p, r = build_riscv_profile(_with_switch_body(base64, _body))
        assert r == "ok" and p is not None and p.switch_update_pc is None
        return p.switch_static_reason

    # jal ra, external_helper must clear caller-saved owner_regs (a5/x15) so store loses provenance.
    def _jal_clobber_owner(sw_base: int) -> list[int]:
        w: list[int] = [_encode_i(19, 2, 0, 2, -16)]
        _asm_la(w, sw_base, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))  # a5 = list_item
        w.append(_encode_i(3, 15, load_fn, 15, 24))  # a5 = owner (caller-saved x15)
        w.append(_encode_j(1, _APP_EXC_ADDR - (sw_base + len(w) * 4)))  # jal ra, helper
        _asm_la(w, sw_base, 14, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 14, 15, 0))
        w.append(_encode_i(19, 2, 0, 2, 16))
        w.append(_encode_i(103, 0, 0, 1, 0))
        return w

    clobber_prof, clobber_reason = build_riscv_profile(
        _with_switch_body(base64, _jal_clobber_owner)
    )
    assert clobber_reason == "ok" and clobber_prof is not None
    assert (
        clobber_prof.switch_static_reason
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    assert (
        _build_refusal(
            lambda _b, w: w.extend(
                [_encode_i(103, 1, 0, 5, 0), _encode_i(103, 0, 0, 1, 0)]
            )
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:indirect-jump"
    )
    assert (
        _build_refusal(
            lambda b, w: w.append(_encode_j(0, _APP_EXC_ADDR - (b + len(w) * 4)))
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:external-tail"
    )
    assert (
        _build_refusal(
            lambda b, w: w.extend(
                [
                    _encode_b(0, 10, 0, _APP_EXC_ADDR - (b + len(w) * 4)),
                    _encode_i(103, 0, 0, 1, 0),
                ]
            )
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:external-branch"
    )
    assert (
        _build_refusal(lambda _b, _w: None)
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-boundary"
    )


def test_riscv_switch_edge_guards_gp_const_and_padded_trap_bounds() -> None:
    from freertos.backtrace.riscv_scheduler_switch import riscv_pc_in_scheduler_symbol

    base = _synthetic_freertos_elf(xlen=32)
    base64 = _synthetic_freertos_elf(xlen=64)
    base_prof, _ = build_riscv_profile(base)
    assert base_prof is not None
    load_fn = 3
    store_fn = 3
    sf_off = 0x100

    # xPortStartFirstTask: 5 insns fails terminal while 6 insns passes terminal to slots.
    assert build_riscv_profile(
        _patch_text(
            base,
            sf_off,
            [
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 31 * 4),
                _encode_i(103, 0, 0, 1, 0),
            ],
        )
    ) == (None, "scheduler-profile-mismatch:xPortStartFirstTask:terminal")
    assert build_riscv_profile(
        _patch_text(
            base,
            sf_off,
            [
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 0),
                _encode_i(19, 2, 0, 2, 31 * 4),
                _encode_i(103, 0, 0, 1, 0),
            ],
        )
    ) == (None, "scheduler-profile-mismatch:xPortStartFirstTask:slots")

    # Overwrite x2 (tcb_reg) with non-tcb load before lw sp, 0(sp) -> tcb_regs.discard(rd).
    # Overwrite crit_reg (x6) with addi before sw x5, 0(x6) -> written discard clears crit_regs.
    def _custom_sf(
        *,
        clobber_sp_load: bool = False,
        clobber_crit: bool = False,
        base_off: int = sf_off,
    ) -> list[int]:
        sf_base = _TEXT_BASE + base_off
        w: list[int] = []
        _asm_load_sym(w, sf_base, 2, _TCB_PTR, 2)
        if clobber_sp_load:
            w.append(_encode_i(3, 2, 2, 0, 0))  # non-tcb lw discards x2 from tcb_regs
        w.append(_encode_i(3, 2, 2, 2, 0))
        w.append(_encode_i(3, 1, 2, 2, 0))
        w.extend(_encode_i(3, reg, 2, 2, (reg - 3) * 4) for reg in range(7, 32))
        w.append(_encode_i(3, 5, 2, 2, 29 * 4))
        _asm_load_sym(w, sf_base, 6, _CRIT_PTR, 2)
        if clobber_crit:
            w.append(_encode_i(19, 6, 0, 6, 4))  # addi x6 clears x6 from crit_regs
        w.append(_encode_s(35, 2, 6, 5, 0))
        w.append(_encode_i(3, 5, 2, 2, 30 * 4))
        w.append(_encode_i(19, 5, 0, 5, 8))
        w.append(_encode_i(115, 0, 1, 5, 0x300))
        w.append(_encode_i(3, 5, 2, 2, 2 * 4))
        w.append(_encode_i(3, 6, 2, 2, 3 * 4))
        w.append(_encode_i(19, 2, 0, 2, 31 * 4))
        w.append(_encode_i(103, 0, 0, 1, 0))
        return w

    assert build_riscv_profile(
        _patch_text(base, sf_off, _custom_sf(clobber_sp_load=True))
    ) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:sequence",
    )
    assert build_riscv_profile(
        _patch_text(base, sf_off, _custom_sf(clobber_crit=True))
    ) == (
        None,
        "scheduler-profile-mismatch:xPortStartFirstTask:sequence",
    )

    # GP-relative addressing via __global_pointer$ for xPortStartFirstTask and vTaskSwitchContext.
    gp_addr = _TCB_PTR + 0x100
    tcb_gp_off = _TCB_PTR - gp_addr
    crit_gp_off = _CRIT_PTR - gp_addr
    ready_gp_off = _READY_LISTS - gp_addr

    sf_gp = [
        _encode_i(3, 2, 2, 3, tcb_gp_off),
        _encode_i(3, 2, 2, 2, 0),
        _encode_i(3, 1, 2, 2, 0),
        *(_encode_i(3, reg, 2, 2, (reg - 3) * 4) for reg in range(7, 32)),
        _encode_i(3, 5, 2, 2, 29 * 4),
        _encode_i(3, 6, 2, 3, crit_gp_off),
        _encode_s(35, 2, 6, 5, 0),
        _encode_i(3, 5, 2, 2, 30 * 4),
        _encode_i(19, 5, 0, 5, 8),
        _encode_i(115, 0, 1, 5, 0x300),
        _encode_i(3, 5, 2, 2, 2 * 4),
        _encode_i(3, 6, 2, 2, 3 * 4),
        _encode_i(19, 2, 0, 2, 31 * 4),
        _encode_i(103, 0, 0, 1, 0),
    ]
    gp_elf = _patch_text(
        replace(base, anchors=(*base.anchors, ("__global_pointer$", gp_addr))),
        sf_off,
        [*sf_gp, *([0x00000013] * (40 - len(sf_gp)))],
    )

    def _gp_switch(_sw_base: int) -> list[int]:
        w: list[int] = [
            _encode_i(19, 2, 0, 2, -16),
            _encode_i(19, 14, 0, 3, ready_gp_off),
            _encode_i(3, 15, 2, 14, 8),
            _encode_i(3, 14, 2, 15, 24),
            _encode_i(19, 13, 0, 3, tcb_gp_off - 4),
            _encode_i(19, 15, 0, 13, 4),  # const_addrs[a5] == _TCB_PTR via addi!
            _encode_s(35, 2, 15, 14, 0),
            _encode_i(19, 2, 0, 2, 16),
            _encode_i(103, 0, 0, 1, 0),
        ]
        return w

    gp_prof, gp_reason = build_riscv_profile(_with_switch_body(gp_elf, _gp_switch))
    assert gp_reason == "ok" and gp_prof is not None
    assert gp_prof.switch_static_reason == "ok"

    def _expect_sw_reason(body_fn, expected: str) -> RiscvSchedulerProfile:
        p, r = build_riscv_profile(_with_switch_body(base64, body_fn))
        assert r == "ok" and p is not None
        assert p.switch_static_reason == expected
        return p

    # Negative provenance checks inside _verify_vtask_switch:
    # 1. jalr clears all provenance -> update-source rather than indirect-jump.
    _expect_sw_reason(
        lambda b: [
            _encode_i(19, 2, 0, 2, -16),
            *(
                _la_pair := [
                    _encode_u(23, 14, ((_READY_LISTS - (b + 4)) + 0x800) & ~0xFFF),
                    _encode_i(
                        19,
                        14,
                        0,
                        14,
                        (_READY_LISTS - (b + 4))
                        - (((_READY_LISTS - (b + 4)) + 0x800) & ~0xFFF),
                    ),
                ]
            ),
            _encode_i(3, 15, load_fn, 14, 8),
            _encode_i(3, 14, load_fn, 15, 24),
            _encode_i(103, 1, 0, 5, 0),  # jalr ra, t0 clears provenance!
            _encode_u(23, 15, ((_TCB_PTR - (b + 24)) + 0x800) & ~0xFFF),
            _encode_i(
                19,
                15,
                0,
                15,
                (_TCB_PTR - (b + 24)) - (((_TCB_PTR - (b + 24)) + 0x800) & ~0xFFF),
            ),
            _encode_s(35, store_fn, 15, 14, 0),
            _encode_i(19, 2, 0, 2, 16),
            _encode_i(103, 0, 0, 1, 0),
        ],
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source",
    )

    def _switch_with_provenance_break(mutator) -> str:
        def _body(sw_base: int) -> list[int]:
            w: list[int] = [_encode_i(19, 2, 0, 2, -16)]
            mutator(sw_base, w)
            w.extend([_encode_i(19, 2, 0, 2, 16), _encode_i(103, 0, 0, 1, 0)])
            return w

        p, r = build_riscv_profile(_with_switch_body(base64, _body))
        assert r == "ok" and p is not None
        return p.switch_static_reason

    # 2. Load with imm == 0 or rn == 2 (sp) or base_is_tcb or rt == x0 fails update-source.
    def _imm_zero_or_bad(imm_val: int, rn_val: int):
        def _m(b: int, w: list[int]) -> None:
            _asm_la(w, b, 14, _READY_LISTS)
            w.append(_encode_i(3, 15, load_fn, 14 if rn_val != 2 else 2, imm_val))
            w.append(_encode_i(3, 14, load_fn, 15, 24))
            _asm_la(w, b, 15, _TCB_PTR)
            w.append(_encode_s(35, store_fn, 15, 14, 0))

        return _m

    assert _switch_with_provenance_break(_imm_zero_or_bad(0, 14)) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )
    assert _switch_with_provenance_break(_imm_zero_or_bad(8, 2)) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # 3. Loading from gp (x3) when gp is NOT a const addr works (proves rn != 2, not rn != 3),
    # whereas imm == 1 works (proves imm > 0, not imm > 1).
    def _gp_and_imm1(b: int, w: list[int]) -> None:
        w.append(_encode_i(3, 15, load_fn, 3, 1))
        w.append(_encode_i(3, 14, load_fn, 15, 1))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_gp_and_imm1) == "ok"

    # 4. Loading from base_is_tcb (via tcb_addr_regs AND const_addrs + imm == tcb_ptr) fails update-source.
    def _base_tcb(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _TCB_PTR - 8)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 14, load_fn, 15, 24))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_base_tcb) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # 5. Storing x0 to _TCB_PTR fails update-source (rt != 0), even though _owner check ignores x0.
    def _store_x0(b: int, w: list[int]) -> None:
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 0, 0))

    assert _switch_with_provenance_break(_store_x0) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # 6. Branch target (`jal x0`) clears owner provenance -> update-source.
    def _branch_target_clears(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 9, load_fn, 15, 24))  # s1 = owner (callee-saved)
        w.append(
            _encode_j(0, 4)
        )  # jal x0, next insn clears owner_regs at branch target
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 9, 0))

    assert _switch_with_provenance_break(_branch_target_clears) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # Callee-saved `s1` survives `jal ra, external`, whereas `jal s1, external` clears `op[1]` (s1)!
    def _jal_s1_clobber(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 9, load_fn, 15, 24))
        w.append(
            _encode_j(9, _APP_EXC_ADDR - (b + len(w) * 4))
        )  # jal s1, helper clears s1
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 9, 0))

    assert _switch_with_provenance_break(_jal_s1_clobber) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    def _with_extra_nops(
        b: int, *, pre_nop: bool = False, post_nop: bool = False
    ) -> list[int]:
        w: list[int] = [_encode_i(19, 2, 0, 2, -16)]
        if pre_nop:
            w.append(_encode_i(19, 5, 0, 0, 1))
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, 3, 14, 8))
        w.append(_encode_i(3, 14, 3, 15, 24))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, 3, 15, 14, 0))
        if post_nop:
            w.append(_encode_i(19, 5, 0, 0, 1))
        w.append(_encode_i(19, 2, 0, 2, 16))
        w.append(_encode_i(103, 0, 0, 1, 0))
        return w

    pre_nop_prof = _expect_sw_reason(lambda b: _with_extra_nops(b, pre_nop=True), "ok")
    post_nop_prof = _expect_sw_reason(
        lambda b: _with_extra_nops(b, post_nop=True), "ok"
    )
    assert pre_nop_prof.fingerprint != post_nop_prof.fingerprint

    # Padded trap handler > 0x200 bytes tests trap_span range in riscv_pc_in_scheduler_symbol.
    text_sec, attr_sec = base.sections
    buf = bytearray(text_sec.data)
    restore_pop_pc = base_prof.restore_pop_sp_pc
    extra_nops = 96
    tail_start = restore_pop_pc - _TEXT_BASE
    tail_bytes = buf[tail_start : base_prof.trap_end - _TEXT_BASE]
    buf[tail_start : tail_start + extra_nops * 4] = (0x00000013).to_bytes(
        4, "little"
    ) * extra_nops
    buf[tail_start + extra_nops * 4 : tail_start + extra_nops * 4 + len(tail_bytes)] = (
        tail_bytes
    )
    padded_elf = replace(base, sections=(replace(text_sec, data=bytes(buf)), attr_sec))
    padded_prof, padded_reason = build_riscv_profile(padded_elf)
    assert padded_reason == "ok" and padded_prof is not None
    assert padded_prof.trap_end > padded_prof.trap_start + 0x200
    assert (
        riscv_pc_in_scheduler_symbol(padded_elf, padded_prof.trap_start + 0x204) is True
    )
    assert riscv_pc_in_scheduler_symbol(padded_elf, padded_prof.trap_end) is False
    assert padded_prof.fingerprint != base_prof.fingerprint

    # Additional build_riscv_profile guards: bad pointer size, missing pxCurrentTCB alone,
    # exact adjacent switch_end == trap_start, and overlap with xPortStartFirstTask first.
    assert build_riscv_profile(replace(base, pointer_size=2)) == (
        None,
        "scheduler-profile-unsupported-image",
    )
    assert build_riscv_profile(
        replace(
            base,
            anchors=tuple(a for a in base.anchors if a[0] != "pxCurrentTCB"),
        )
    ) == (None, "scheduler-profile-symbol-missing:kernel-globals")
    adj_syms = tuple(
        CodeSymbol("vTaskSwitchContext", _TEXT_BASE + 0x400, 0x400)
        if s.name == "vTaskSwitchContext"
        else s
        for s in base.symbols
    )
    adj_prof, adj_reason = build_riscv_profile(replace(base, symbols=adj_syms))
    assert (
        adj_reason == "ok"
        and adj_prof is not None
        and adj_prof.switch_end == adj_prof.trap_start
    )

    # Extend vTaskSwitchContext span into [0x400, 0x580) (falling back to runtime)
    # and place xPortStartFirstTask at 0x500 so ordered checks overlap with xPortStartFirstTask.
    sf_overlap_start = 0x500
    sf_words = _custom_sf(base_off=sf_overlap_start)
    overlap_sf_elf = _patch_text(
        replace(
            base,
            symbols=tuple(
                CodeSymbol("vTaskSwitchContext", _TEXT_BASE + 0x400, 0x180)
                if s.name == "vTaskSwitchContext"
                else s
                for s in base.symbols
            ),
            anchors=tuple(
                ("xPortStartFirstTask", _TEXT_BASE + sf_overlap_start)
                if a[0] == "xPortStartFirstTask"
                else a
                for a in base.anchors
            ),
        ),
        sf_overlap_start,
        sf_words,
    )
    assert build_riscv_profile(overlap_sf_elf) == (
        None,
        "scheduler-profile-symbol-overlap:vTaskSwitchContext:xPortStartFirstTask",
    )

    # CFG dead tail after ret fails cfg-partition (proves ret closes CFG edges).
    def _dead_tail_after_ret(sw_base: int) -> list[int]:
        w = _with_extra_nops(sw_base)
        w.append(0x00000013)
        return w

    _expect_sw_reason(
        _dead_tail_after_ret,
        "scheduler-profile-mismatch:vTaskSwitchContext:cfg-partition",
    )

    # beq branch target and internal jal x1 target reset provenance before store.
    def _beq_clears(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 9, load_fn, 15, 24))
        w.append(_encode_b(0, 10, 0, 4))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 9, 0))

    assert _switch_with_provenance_break(_beq_clears) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    def _internal_jal_ra_clears(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 9, load_fn, 15, 24))
        w.append(_encode_j(1, 4))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 9, 0))

    assert _switch_with_provenance_break(_internal_jal_ra_clears) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # Register x1 (rd/dst == 1) works as owner and copy source/destination.
    _expect_sw_reason(
        lambda b: (
            ((w := [_encode_i(19, 2, 0, 2, -16)]) or True)
            and (
                _asm_la(w, b, 14, _READY_LISTS)
                or w.extend(
                    [
                        _encode_i(3, 15, load_fn, 14, 8),
                        _encode_i(3, 1, load_fn, 15, 24),  # owner in ra (x1): rd=1
                        _encode_i(19, 1, 0, 1, 0),  # addi x1, x1, 0: src=1
                        _encode_r_add(1, 1, 0),  # add x1, x1, x0: dst=1
                    ]
                )
                or _asm_la(w, b, 15, _TCB_PTR)
                or w.extend(
                    [
                        _encode_s(35, store_fn, 15, 1, 0),
                        _encode_i(19, 2, 0, 2, 16),
                        _encode_i(103, 0, 0, 1, 0),
                    ]
                )
                or w
            )
        ),
        "ok",
    )

    # Copy tcb_addr_reg via add and addi ..., 0 so load_op sees base_is_tcb; also clear via ori/addi.
    def _copy_tcb_via_add(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _TCB_PTR)
        w.append(_encode_r_add(16, 14, 0))
        w.append(_encode_i(19, 17, 0, 16, 0))
        w.append(_encode_i(3, 15, load_fn, 17, 8))  # base_is_tcb via tcb_addr_regs
        w.append(_encode_i(3, 14, load_fn, 15, 24))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_copy_tcb_via_add) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # Overwriting list_item / owner / tcb_addr with non-zero addi and ori clears provenance.
    def _ori_clears_owner(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 14, load_fn, 15, 24))
        w.append(
            _encode_i(19, 14, 6, 14, 1)
        )  # ori a4, a4, 1 clears owner_regs via written
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_ori_clears_owner) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    def _ori_clears_list(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(
            _encode_i(19, 15, 6, 15, 1)
        )  # ori a5, a5, 1 clears list_item_regs via written
        w.append(_encode_i(3, 14, load_fn, 15, 24))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_ori_clears_list) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    def _addi_clears_owner(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(3, 14, load_fn, 15, 24))
        w.append(_encode_i(19, 14, 0, 14, 4))  # addi a4, a4, 4 clears owner_regs
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_addi_clears_owner) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    def _addi_clears_list(b: int, w: list[int]) -> None:
        _asm_la(w, b, 14, _READY_LISTS)
        w.append(_encode_i(3, 15, load_fn, 14, 8))
        w.append(_encode_i(19, 15, 0, 15, 4))  # addi a5, a5, 4 clears list_item_regs
        w.append(_encode_i(3, 14, load_fn, 15, 24))
        _asm_la(w, b, 15, _TCB_PTR)
        w.append(_encode_s(35, store_fn, 15, 14, 0))

    assert _switch_with_provenance_break(_addi_clears_list) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )


def _encode_r_add(rd: int, rs1: int, rs2: int) -> int:
    return ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((rd & 31) << 7) | 51


# --- stack_frame_profile: initializer evaluation and trap analysis edges -----

_INIT_ADDR_OFFSET = 0x1F00


def _initializer_elf(
    program: list[int],
    *,
    xlen: int = 32,
    anchors_extra: tuple[tuple[str, int], ...] = (),
    symbols_extra: tuple[CodeSymbol, ...] = (),
    drop_init_anchor: bool = False,
    drop_start_first_anchor: bool = False,
) -> ElfImage:
    """Build a synthetic port image whose pxPortInitialiseStack is *program*."""
    base = _synthetic_freertos_elf(xlen=xlen)
    text, attributes = base.sections
    init_addr = text.address + _INIT_ADDR_OFFSET
    blob = b"".join((word & 0xFFFFFFFF).to_bytes(4, "little") for word in program)
    moved = (
        text.data[:_INIT_ADDR_OFFSET]
        + blob
        + text.data[_INIT_ADDR_OFFSET + len(blob) :]
    )
    anchors = tuple(
        anchor
        for anchor in base.anchors
        if not (drop_start_first_anchor and anchor[0] == "xPortStartFirstTask")
    )
    if not drop_init_anchor:
        anchors = (*anchors, ("pxPortInitialiseStack", init_addr))
    symbols = (
        *base.symbols,
        CodeSymbol("pxPortInitialiseStack", init_addr, len(blob)),
        *symbols_extra,
    )
    return replace(
        base,
        sections=(replace(text, data=moved), attributes),
        symbols=symbols,
        anchors=(*anchors, *anchors_extra),
    )


def test_riscv_initial_alu_evaluates_every_value_shape() -> None:
    from freertos.stack_frame_profile import (
        MAX_FRAME_READ,
        _InitialMstatus,
        _InitialStackAddress,
        _riscv_initial_alu,
    )

    mask = 0xFFFFFFFF
    stack = _InitialStackAddress("task", -8)
    assert _riscv_initial_alu("add", 5, stack, mask) == _InitialStackAddress("task", -3)
    assert _riscv_initial_alu("sub", stack, 4, mask) == _InitialStackAddress(
        "task", -12
    )
    assert _riscv_initial_alu("add", stack, -MAX_FRAME_READ - 8, mask) is None
    assert _riscv_initial_alu("add", 3, 4, mask) == 7
    assert _riscv_initial_alu("addiw", 0x7FFFFFFF, 1, mask) == 0x80000000
    assert _riscv_initial_alu("sub", 3, 4, mask) == 0xFFFFFFFF
    assert _riscv_initial_alu("and", 0b1100, 0b1010, mask) == 0b1000
    assert _riscv_initial_alu("or", 0b1100, 0b1010, mask) == 0b1110
    assert _riscv_initial_alu("xor", 0b1100, 0b1010, mask) == 0b0110
    assert _riscv_initial_alu("slli", 1, 3, mask) == 8
    assert _riscv_initial_alu("mul", 1, 2, mask) is None
    assert _riscv_initial_alu("add", 1, None, mask) is None
    status = _InitialMstatus(0b0110, 0b1001)
    assert _riscv_initial_alu("xor", status, 0b0001, mask) == _InitialMstatus(
        0b0110, 0b1000
    )
    assert _riscv_initial_alu("xor", status, 0b0101, mask) is None


def test_riscv_initial_stack_fails_closed_on_malformed_initializers() -> None:
    from freertos.stack_frame_profile import _riscv_initial_stack

    def _stack(program: list[int]) -> object:
        return _riscv_initial_stack(_initializer_elf(program), 4)

    ret = _encode_i(103, 0, 0, 1, 0)
    # A jump outside the decoded initializer leaves the evaluator without code.
    assert _stack([_encode_j(0, 0x400)]) is None
    # Caller-region access below the current local sp.
    assert (
        _stack(
            [
                _encode_i(19, 2, 0, 2, -16),
                _encode_i(3, 5, 2, 2, -20),
                ret,
            ]
        )
        is None
    )
    # Caller-region load of a slot the initializer never stored.
    assert (
        _stack(
            [
                _encode_i(19, 2, 0, 2, -16),
                _encode_s(35, 2, 2, 11, 0),
                _encode_i(19, 2, 0, 2, -16),
                _encode_i(3, 5, 2, 2, 0),
                ret,
            ]
        )
        is None
    )
    # Task-region store from a register with no proven value.
    assert _stack([_encode_s(35, 2, 10, 20, -4), ret]) is None
    # Two different sources for one task slot.
    assert (
        _stack(
            [
                _encode_s(35, 2, 10, 11, -4),
                _encode_s(35, 2, 10, 12, -4),
                ret,
            ]
        )
        is None
    )
    # Task-region load.
    assert _stack([_encode_i(3, 5, 2, 10, -4), ret]) is None
    # Load from an address that is neither a stack slot nor xTaskReturnAddress.
    assert _stack([_encode_i(3, 5, 2, 0, 0), ret]) is None
    # Taken bne between two proven integers jumps to a load that fails closed.
    assert (
        _stack(
            [
                _encode_i(19, 5, 0, 0, 1),
                _encode_b(1, 5, 0, 8),
                _encode_i(19, 5, 0, 5, 0),
                _encode_i(3, 5, 2, 0, 0),
            ]
        )
        is None
    )
    # Untaken beq falls through to a ret without a stack decrement.
    assert (
        _stack(
            [
                _encode_i(19, 5, 0, 0, 1),
                _encode_b(0, 5, 0, 8),
                ret,
            ]
        )
        is None
    )
    # Branch operands that are not proven integers.
    assert _stack([_encode_b(0, 10, 0, 8), ret]) is None
    # Instructions the evaluator refuses outright.
    assert _stack([0x30200073]) is None
    # Writing sp from a non-stack value.
    assert _stack([_encode_i(19, 2, 0, 0, 0), ret]) is None
    # A bounded initializer whose decoded stream ends without ret.
    assert _stack([_encode_i(19, 2, 0, 2, -124)]) is None
    # A pure quiescent stream falls through to the end of the decoded block.
    assert _stack([_encode_i(19, 5, 0, 5, 0)]) is None
    # A self-loop exhausts the bounded evaluation budget.
    assert _stack([_encode_i(19, 0, 0, 0, 0), _encode_j(0, -4)]) is None


_TRAP_BASE = _TEXT_BASE + 0x800
_TRAP_KEEP_PC = (
    _TRAP_BASE + 0x74
)  # auipc x5, __global_pointer$ target of xCriticalNesting
_TRAP_TCB_LOAD_PC = _TRAP_BASE + 0x88  # auipc x5, pxCurrentTCB
_TRAP_TCB_STORE_PC = _TRAP_BASE + 0x90  # sw x2, 0(x5)
_TRAP_MCAUSE_PC = _TRAP_BASE + 0x94  # csrr a0, mcause
_TRAP_MSTATUS_PC = _TRAP_BASE + 0x80  # csrr x5, mstatus
_TRAP_MSTATUS_STORE_PC = _TRAP_BASE + 0x84  # sw x5, 120(sp)
_TRAP_BRANCH_PC = _TRAP_BASE + 0x9C  # bge a0, x0, synchronous_exception


def _trap_pre_proc(elf: ElfImage) -> dict[int, tuple]:
    from core.insn_riscv import RiscvCodeParser

    return RiscvCodeParser(
        elf, "freertos_risc_v_trap_handler", "processed_source"
    ).instructions()


def _trap_restore_code(elf: ElfImage) -> dict[int, tuple]:
    from core.insn_riscv import RiscvCodeParser

    return RiscvCodeParser(elf, "processed_source").instructions(terminal=("mret",))


def _prologue_kwargs(elf: ElfImage) -> dict[str, object]:
    anchors = dict(elf.anchors)
    return {
        "trap_start": anchors["freertos_risc_v_trap_handler"],
        "proc_pc": anchors["processed_source"],
        "async_sym": anchors["asynchronous_interrupt"],
        "sync_sym": anchors["synchronous_exception"],
        "word": 4,
        "mask": 0xFFFFFFFF,
        "tcb_ptr": _TCB_PTR,
        "crit_val_ptr": _CRIT_VAL,
        "has_crit_globals": True,
    }


def test_riscv_derive_prologue_slots_refusal_paths() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapAnalysis,
        RiscvTrapPrologue,
        _derive_prologue_slots,
        analyze_riscv_trap_blocks,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    prologue_code = _trap_pre_proc(elf)
    async_pc = dict(elf.anchors)["asynchronous_interrupt"]
    trap = {pc: op for pc, op in prologue_code.items() if pc < async_pc}

    def _derive(code: dict[int, tuple], *, has_crit: bool = True) -> object:
        return _derive_prologue_slots(
            code,
            word=4,
            mask=0xFFFFFFFF,
            tcb_ptr=_TCB_PTR,
            crit_val_ptr=_CRIT_VAL,
            has_crit_globals=has_crit,
        )

    assert isinstance(_derive(trap), RiscvTrapPrologue)
    # Frame size outside the 30/31-word layouts.
    bad_frame = dict(trap)
    bad_frame[_TRAP_BASE] = ("addi", 2, 2, -112)
    assert _derive(bad_frame) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:frame-size"
    )
    # A leading instruction that is not the frame decrement.
    bad_entry = dict(trap)
    bad_entry[_TRAP_BASE - 4] = ("nop",)
    assert _derive(bad_entry) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:entry"
    )
    # Critical-nesting register stored at two offsets.
    crit_conflict = dict(trap)
    crit_conflict[_TRAP_KEEP_PC] = ("auipc", 6, prologue_code[_TRAP_KEEP_PC][2])
    crit_conflict[_TRAP_KEEP_PC + 4] = ("lw", 6, 6, prologue_code[_TRAP_KEEP_PC + 4][3])
    crit_conflict[_TRAP_KEEP_PC + 8] = ("sw", 6, 2, 116)
    crit_conflict[_TRAP_MSTATUS_PC] = ("sw", 6, 2, 112)
    assert _derive(crit_conflict) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # mstatus register stored at two offsets.
    mstatus_conflict = dict(trap)
    mstatus_conflict[_TRAP_TCB_LOAD_PC] = ("sw", 5, 2, 112)
    assert _derive(mstatus_conflict) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # A GPR is stored twice (clobbered before its first save).
    clobbered = dict(trap)
    clobbered[_TRAP_BASE + 4] = ("addi", 5, 0, 1)
    clobbered[_TRAP_BASE + 0x74] = ("sw", 5, 2, 72)
    clobbered[_TRAP_BASE + 0x78] = ("sw", 5, 2, 76)
    assert _derive(clobbered) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:gpr-slots"
    )
    # A missing GPR save leaves 27 of the 28 expected slots.
    missing_gpr = dict(trap)
    del missing_gpr[_TRAP_BASE + 8]
    assert _derive(missing_gpr) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:gpr-slots"
    )
    # No mstatus save slot at all.
    no_mstatus = dict(trap)
    no_mstatus[_TRAP_MSTATUS_PC] = ("nop",)
    no_mstatus[_TRAP_MSTATUS_STORE_PC] = ("nop",)
    assert _derive(no_mstatus) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # A 31-word frame needs the critical-nesting globals proved.
    assert _derive(trap, has_crit=False) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )
    # A 30-word frame refuses a critical-nesting save slot.
    old_elf = _synthetic_variant_freertos_elf(xlen=32, variant="v10_3")
    old_analysis = analyze_riscv_trap_blocks(old_elf)
    assert isinstance(old_analysis, RiscvTrapAnalysis)
    old_trap = {
        pc: op
        for pc, op in _trap_pre_proc(old_elf).items()
        if pc < old_analysis.prologue.tcb_store_pc + 4
    }
    assert _derive_prologue_slots(
        old_trap,
        word=4,
        mask=0xFFFFFFFF,
        tcb_ptr=_TCB_PTR,
        crit_val_ptr=None,
        has_crit_globals=True,
    ) == ("scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots")
    # Nothing writes the running task's SP into pxCurrentTCB.
    no_tcb_store = dict(trap)
    no_tcb_store[_TRAP_TCB_STORE_PC] = ("nop",)
    assert _derive(no_tcb_store) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )


def test_riscv_analyze_trap_prologue_refusal_paths() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        _analyze_trap_prologue,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    pre_proc = _trap_pre_proc(elf)
    kwargs = _prologue_kwargs(elf)

    # Missing mcause/mepc CSR reads.
    no_mcause = dict(pre_proc)
    no_mcause[_TRAP_MCAUSE_PC] = ("nop",)
    assert _analyze_trap_prologue(no_mcause, **kwargs) == (  # type: ignore[arg-type]
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    # No async-vs-sync branch.
    no_branch = dict(pre_proc)
    no_branch[_TRAP_BRANCH_PC] = ("nop",)
    assert _analyze_trap_prologue(no_branch, **kwargs) == (  # type: ignore[arg-type]
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    # Branch target past the processed_source anchor.
    assert (
        _analyze_trap_prologue(  # type: ignore[arg-type]
            pre_proc,
            **{**kwargs, "proc_pc": kwargs["async_sym"]},  # type: ignore[dict-item]
        )
        == "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    # Split symbols that disagree with the decoded branch targets.
    assert (
        _analyze_trap_prologue(  # type: ignore[arg-type]
            pre_proc,
            **{**kwargs, "async_sym": kwargs["async_sym"] + 4},  # type: ignore[operator, dict-item]
        )
        == "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    )
    assert isinstance(_analyze_trap_prologue(pre_proc, **kwargs), tuple)  # type: ignore[arg-type]


_DISP_ASYNC_PC = 0x1000
_DISP_SYNC_PC = 0x1100
_DISP_PROC_PC = 0x1200
_DISP_SWITCH_PC = 0x1400
_DISP_ISR_TOP = 0x2000


def _dispatch_code() -> dict[int, tuple]:
    """Decoded trap dispatch blocks with a provable async/sync EPC store pair."""
    return {
        0x1000: ("lui", 6, 0x2000),
        0x1004: ("lw", 2, 6, 0),
        0x1008: ("sw", 11, 2, 0),
        0x100C: ("jal", 1, _DISP_SWITCH_PC),
        0x1010: ("jal", 0, _DISP_PROC_PC),
        0x1100: ("addi", 11, 11, 4),
        0x1104: ("sw", 11, 2, 0),
        0x1108: ("lui", 6, 0x2000),
        0x110C: ("lw", 2, 6, 0),
        0x1110: ("addi", 5, 0, 11),
        0x1114: ("bne", 10, 5, 0x1120),
        0x1118: ("jal", 1, _DISP_SWITCH_PC),
        0x111C: ("jal", 0, _DISP_PROC_PC),
        0x1120: ("nop",),
        0x1124: ("jal", 0, 0x1120),
    }


def _dispatch(
    code: dict[int, tuple],
    *,
    split_syms: tuple[int | None, ...] = (None, None, None, None),
    isr_top: int | None = _DISP_ISR_TOP,
) -> object:
    from freertos.backtrace.riscv_trap_profile import (
        _analyze_trap_dispatch,
    )

    elf = replace(
        _synthetic_freertos_elf(xlen=32),
        anchors=(
            *_synthetic_freertos_elf(xlen=32).anchors,
            ("freertos_risc_v_application_exception_handler", _APP_EXC_ADDR),
        ),
    )
    return _analyze_trap_dispatch(
        elf,
        code,
        split_syms=split_syms,
        proc_pc=_DISP_PROC_PC,
        async_pc=_DISP_ASYNC_PC,
        sync_pc=_DISP_SYNC_PC,
        mcause_reg=10,
        mepc_reg=11,
        switch_start=_DISP_SWITCH_PC,
        isr_top_ptr=isr_top,
        word=4,
        mask=0xFFFFFFFF,
    )


def test_riscv_analyze_trap_dispatch_refusal_paths() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapDispatch,
    )

    base = _dispatch_code()
    resolved = _dispatch(base)
    assert isinstance(resolved, tuple)
    dispatch, refused = resolved
    assert isinstance(dispatch, RiscvTrapDispatch)
    assert dispatch.async_epc_store_pc == 0x1008
    assert dispatch.sync_epc_store_pc == 0x1104
    assert dispatch.unhandled_sync_pcs == (0x1120, 0x1124)
    assert dispatch.unhandled_sync_on_isr_stack is False
    assert dispatch.app_exc_call_pc is None
    assert dispatch.after_switch_async_pcs == frozenset({0x1010})
    assert refused == (
        (0x1010, 0x1100, "scheduler-transition-unproven"),
        (0x111C, 0x1120, "scheduler-transition-unproven"),
    )

    # The non-split dispatch needs xISRStackTop to locate the ISR stack switch.
    assert _dispatch(base, isr_top=None) == (
        "scheduler-profile-symbol-missing:kernel-globals"
    )
    no_async_sp_load = dict(base)
    del no_async_sp_load[0x1004]
    assert _dispatch(no_async_sp_load) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
    )
    # Nothing follows the asynchronous ISR stack load.
    no_post_async = {pc: op for pc, op in base.items() if pc < 0x1008}
    assert _dispatch(no_post_async) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
    )
    # A missing asynchronous EPC store cannot be routed.
    no_async_epc = dict(base)
    del no_async_epc[0x1008]
    assert _dispatch(no_async_epc) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:epc-store"
    )
    # The switch call is the last instruction of the interrupt dispatch block.
    trailing_call = dict(base)
    del trailing_call[0x1010]
    assert _dispatch(trailing_call) == (
        "scheduler-profile-mismatch:handle_interrupt:switch-ret"
    )
    # A second synchronous switch call is ambiguous.
    duplicate_switch = dict(base)
    duplicate_switch[0x1120] = ("jal", 1, _DISP_SWITCH_PC)
    assert _dispatch(duplicate_switch) == (
        "scheduler-profile-mismatch:handle_exception:switch-call"
    )
    # No ecall branch and no ecall immediate.
    no_ecall = dict(base)
    no_ecall[0x1110] = ("nop",)
    no_ecall[0x1114] = ("nop",)
    assert _dispatch(no_ecall) == (
        "scheduler-profile-mismatch:handle_exception:structure"
    )
    # No ecall branch but the ecall immediate survives: the non-split path needs the branch.
    branch_elsewhere = dict(base)
    branch_elsewhere[0x1114] = ("beq", 12, 5, 0x1120)
    assert _dispatch(branch_elsewhere) == (
        "scheduler-profile-mismatch:handle_exception:structure"
    )
    # The unhandled synchronous target lies outside the exception block.
    far_target = dict(base)
    far_target[0x1114] = ("bne", 10, 5, 0x2000)
    assert _dispatch(far_target) == (
        "scheduler-profile-mismatch:handle_exception:structure"
    )
    # No synchronous ISR stack load to partition on.
    no_sync_sp_load = {pc: op for pc, op in base.items() if pc not in (0x1108, 0x110C)}
    assert _dispatch(no_sync_sp_load) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
    )
    # The synchronous switch call runs before the ISR stack load.
    early_switch = dict(base)
    early_switch[0x1108] = ("jal", 1, _DISP_SWITCH_PC)
    early_switch[0x110C] = ("jal", 0, _DISP_PROC_PC)
    early_switch[0x1118] = ("lui", 6, 0x2000)
    early_switch[0x111C] = ("lw", 2, 6, 0)
    assert _dispatch(early_switch) == (
        "scheduler-profile-mismatch:handle_exception:structure"
    )
    # Split-symbol layout without a trailing application-exception call.
    split_code = {
        0x1000: ("lui", 6, 0x2000),
        0x1004: ("lw", 2, 6, 0),
        0x1008: ("sw", 11, 2, 0),
        0x1100: ("addi", 11, 11, 4),
        0x1104: ("sw", 11, 2, 0),
        0x1120: ("jal", 1, _DISP_SWITCH_PC),
        0x1124: ("jal", 0, _DISP_PROC_PC),
        0x1140: ("addi", 5, 0, 11),
        0x1144: ("bne", 10, 5, 0x1150),
        0x1148: ("jal", 1, _DISP_SWITCH_PC),
        0x114C: ("jal", 0, _DISP_PROC_PC),
        0x1150: ("nop",),
    }
    assert _dispatch(split_code, split_syms=(0x1000, 0x1100, 0x1120, 0x1140)) == (
        "scheduler-profile-mismatch:handle_exception:app-handler"
    )
    # A split-symbol layout whose exception block calls the application handler.
    app_code = dict(split_code)
    app_code[0x1144] = ("bne", 10, 5, 0x1160)
    app_code[0x1150] = ("jal", 1, _APP_EXC_ADDR)
    app_code[0x1154] = ("jal", 0, _DISP_PROC_PC)
    app_code[0x1160] = ("nop",)
    split_prof = _dispatch(app_code, split_syms=(0x1000, 0x1100, 0x1120, 0x1140))
    assert isinstance(split_prof, tuple)
    split_dispatch, _refused = split_prof
    assert split_dispatch.unhandled_sync_on_isr_stack is True
    assert split_dispatch.sync_dispatch_start == 0x1140
    assert split_dispatch.app_exc_call_pc == 0x1150


def test_riscv_analyze_trap_restore_refusal_paths() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapAnalysis,
        RiscvTrapRestore,
        _analyze_trap_restore,
        analyze_riscv_trap_blocks,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    analysis = analyze_riscv_trap_blocks(elf)
    assert isinstance(analysis, RiscvTrapAnalysis)
    restore = _trap_restore_code(elf)
    restore_pcs = sorted(restore)

    def _restore(code: dict[int, tuple], *, tcb_ptr: int | None = _TCB_PTR) -> object:
        return _analyze_trap_restore(
            code,
            proc_pc=analysis.restore.proc_pc,
            word=4,
            mask=0xFFFFFFFF,
            prologue=analysis.prologue,
            tcb_ptr=tcb_ptr,
        )

    resolved = _restore(restore)
    assert isinstance(resolved, RiscvTrapRestore)
    assert resolved.pop_pc == restore_pcs[-2]
    # A stream that does not terminate in mret is refused.
    assert _restore({pc: op for pc, op in restore.items() if op[0] != "mret"}) == (
        "scheduler-profile-mismatch:processed_source:terminal"
    )
    # The SP pop must add exactly the prologue frame size.
    bad_pop = dict(restore)
    bad_pop[restore_pcs[-2]] = ("addi", 2, 2, analysis.prologue.frame_bytes - 4)
    assert _restore(bad_pop) == ("scheduler-profile-mismatch:processed_source:sp-pop")
    # Every saved GPR must be restored from its own slot.
    missing_gpr_slot = {pc: op for pc, op in restore.items() if op != ("lw", 5, 2, 8)}
    assert _restore(missing_gpr_slot) == (
        "scheduler-profile-mismatch:processed_source:slots"
    )
    # The mstatus slot must be reloaded.
    no_mstatus_reload = {
        pc: op
        for pc, op in restore.items()
        if op != ("lw", 5, 2, analysis.prologue.mstatus_offset)
    }
    assert _restore(no_mstatus_reload) == (
        "scheduler-profile-mismatch:processed_source:csr-slots"
    )
    # The mstatus value must be written back to the CSR.
    no_mstatus_write = {
        pc: op for pc, op in restore.items() if op != ("csrw", 0x300, 5)
    }
    assert _restore(no_mstatus_write) == (
        "scheduler-profile-mismatch:processed_source:csr-slots"
    )
    # Without a proven TCB load the incoming task SP cannot be identified.
    assert _restore(restore, tcb_ptr=None) == (
        "scheduler-profile-mismatch:processed_source:sp-load"
    )


def test_riscv_analyze_trap_blocks_and_switch_verification_edges() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapAnalysis,
        analyze_riscv_trap_blocks,
    )
    from freertos.stack_frame_profile import (
        _riscv_verify_context_switch,
        _riscv_verify_switch_parts,
        riscv_zero_lr_sentinel,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    assert analyze_riscv_trap_blocks(replace(elf, machine=40)) == (
        "scheduler-profile-unsupported-image"
    )
    analysis = analyze_riscv_trap_blocks(elf)
    assert isinstance(analysis, RiscvTrapAnalysis)
    # Without pxPortInitialiseStack the initializer proof fails closed.
    assert _riscv_verify_switch_parts(elf, analysis) is False
    assert _riscv_verify_context_switch(elf) is False
    assert riscv_zero_lr_sentinel(elf) is False
    ok_elf = _compiled_initializer_elf(32, _COMPILED_INITIALIZERS[32, "optimized"])
    ok_analysis = analyze_riscv_trap_blocks(ok_elf)
    assert isinstance(ok_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(ok_elf, ok_analysis) is True
    assert _riscv_verify_context_switch(ok_elf) is True

    # A trap handler whose epilogue lost its mret cannot decode the restore block.
    no_mret = _patch_text(elf, analysis.restore.mret_pc - _TEXT_BASE, [0x00000013])
    assert analyze_riscv_trap_blocks(no_mret) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:decode"
    )
    assert _riscv_verify_context_switch(no_mret) is False
    # A wrong SP pop in the epilogue refuses the whole trap analysis.
    bad_pop = _patch_text(
        elf,
        analysis.restore.pop_pc - _TEXT_BASE,
        [_encode_i(19, 2, 0, 2, analysis.prologue.frame_bytes - 4)],
    )
    assert analyze_riscv_trap_blocks(bad_pop) == (
        "scheduler-profile-mismatch:processed_source:sp-pop"
    )

    # A port image whose initializer frame does not match the trap layout is refused.
    no_initializer = replace(
        ok_elf,
        anchors=tuple(a for a in ok_elf.anchors if a[0] != "pxPortInitialiseStack"),
    )
    assert _riscv_verify_switch_parts(no_initializer, ok_analysis) is False

    # An initializer that returns a different frame size is refused.
    wrong_size = _initializer_elf(
        [
            _encode_i(19, 10, 0, 10, -120),
            _encode_i(103, 0, 0, 1, 0),
        ]
    )
    wrong_size_analysis = analyze_riscv_trap_blocks(wrong_size)
    assert isinstance(wrong_size_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(wrong_size, wrong_size_analysis) is False

    # Storing a wrong initial argument slot is refused.
    wrong_slots = _initializer_elf(
        [
            _encode_i(19, 10, 0, 10, -124),
            _encode_s(35, 2, 10, 13, 0),
            ret := _encode_i(103, 0, 0, 1, 0),
        ]
    )
    wrong_slots_analysis = analyze_riscv_trap_blocks(wrong_slots)
    assert isinstance(wrong_slots_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(wrong_slots, wrong_slots_analysis) is False
    del ret

    # The initial mstatus must propagate the documented bits.
    wrong_status = _initializer_elf(
        [
            _encode_i(19, 10, 0, 10, -124),
            _encode_s(35, 2, 10, 11, 0),
            _encode_s(35, 2, 10, 0, 4),
            _encode_s(35, 2, 10, 12, 28),
            _encode_i(115, 5, 2, 0, 0x300),
            _encode_s(35, 2, 10, 5, 120),
            _encode_s(35, 2, 10, 0, 116),
            _encode_i(103, 0, 0, 1, 0),
        ]
    )
    wrong_status_analysis = analyze_riscv_trap_blocks(wrong_status)
    assert isinstance(wrong_status_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(wrong_status, wrong_status_analysis) is False

    # A valid initializer without the xPortStartFirstTask anchor raises inside the proof.
    valid_initializer = _compiled_initializer_elf(
        32, _COMPILED_INITIALIZERS[32, "optimized"]
    )
    no_start_first = replace(
        valid_initializer,
        anchors=tuple(
            a for a in valid_initializer.anchors if a[0] != "xPortStartFirstTask"
        ),
    )
    no_start_first_analysis = analyze_riscv_trap_blocks(no_start_first)
    assert isinstance(no_start_first_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(no_start_first, no_start_first_analysis) is False

    # An unwritable code anchor makes the zero-LR sentinel proof fail closed.
    assert riscv_zero_lr_sentinel(None) is False
    assert riscv_zero_lr_sentinel(replace(elf, machine=40)) is False
    bad_anchor = replace(elf, anchors=(*elf.anchors, ("pxPortInitialiseStack", 0)))
    assert riscv_zero_lr_sentinel(bad_anchor) is False


def test_riscv_decode_trap_sections_and_selection_edges() -> None:
    from core.elf import Cpu
    from freertos.backtrace.riscv_trap_profile import (
        _decode_trap_sections,
        analyze_riscv_trap_blocks,
    )
    from freertos.stack_frame_profile import (
        _select_riscv_context,
        select_context,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    anchors = dict(elf.anchors)
    assert _decode_trap_sections(
        replace(
            elf,
            anchors=tuple(a for a in elf.anchors if a[0] != "processed_source"),
        ),
        None,
    ) == ("scheduler-profile-symbol-missing:freertos_risc_v_trap_handler")
    # Split symbols must stay ordered between the trap entry and processed_source.
    swapped = tuple(
        ("asynchronous_interrupt", anchors["processed_source"] + 8)
        if name == "asynchronous_interrupt"
        else (name, value)
        for name, value in elf.anchors
    )
    assert _decode_trap_sections(replace(elf, anchors=swapped), None) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:order"
    )
    # Partially present split symbols are refused.
    partial = tuple(a for a in elf.anchors if a[0] != "handle_exception")
    assert _decode_trap_sections(replace(elf, anchors=partial), None) == (
        "scheduler-profile-symbol-missing:freertos_risc_v_trap_handler"
    )
    # Without a vTaskSwitchContext symbol the static switch entry is unresolvable.
    assert _decode_trap_sections(replace(elf, symbols=()), None) == (
        "scheduler-profile-symbol-missing:vTaskSwitchContext"
    )
    assert analyze_riscv_trap_blocks(replace(elf, symbols=()), switch_start=None) == (
        "scheduler-profile-symbol-missing:vTaskSwitchContext"
    )

    # RISC-V context selection refuses unsupported extension modes and non-RISC-V CPUs.
    riscv_cpu = Cpu("riscv32", "riscv", "ok")
    assert (
        _select_riscv_context(
            elf, Cpu(None, "riscv", "ok"), smp=False, mpu=False
        ).reason
        == "unverified-port"
    )
    assert (
        _select_riscv_context(elf, riscv_cpu, smp=True, mpu=False).reason
        == "unsupported-extension-context"
    )
    assert select_context(elf, smp=True).reason == "unsupported-extension-context"
    assert select_context(elf, mpu=True).reason == "unsupported-extension-context"


def test_riscv_initial_stack_accepts_compressed_nop() -> None:
    from freertos.stack_frame_profile import _riscv_initial_stack

    elf = _compiled_initializer_elf(32, "f8450513 0001 8082")
    assert _riscv_initial_stack(elf, 4) == (124, {})


def test_riscv_derive_prologue_slots_store_classification() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        _derive_prologue_slots,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    async_pc = dict(elf.anchors)["asynchronous_interrupt"]
    trap = {pc: op for pc, op in _trap_pre_proc(elf).items() if pc < async_pc}

    def _derive(code: dict[int, tuple]) -> object:
        return _derive_prologue_slots(
            code,
            word=4,
            mask=0xFFFFFFFF,
            tcb_ptr=_TCB_PTR,
            crit_val_ptr=_CRIT_VAL,
            has_crit_globals=True,
        )

    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapPrologue,
    )

    # Stores outside the frame, of non-saved registers, and duplicates are ignored.
    extra = dict(trap)
    extra[_TRAP_BASE + 2] = ("sw", 7, 2, 200)
    assert isinstance(_derive(extra), RiscvTrapPrologue)
    non_gpr = dict(trap)
    non_gpr[_TRAP_BASE + 6] = ("sw", 4, 2, 8)
    assert isinstance(_derive(non_gpr), RiscvTrapPrologue)
    duplicate = dict(trap)
    duplicate[_TRAP_BASE + 0xA] = ("sw", 5, 2, 8)
    assert isinstance(_derive(duplicate), RiscvTrapPrologue)


def test_riscv_verify_switch_parts_start_first_refusals() -> None:
    from core.insn_riscv import RiscvCodeParser
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapAnalysis,
        analyze_riscv_trap_blocks,
    )
    from freertos.stack_frame_profile import (
        _riscv_verify_switch_parts,
    )

    elf = _compiled_initializer_elf(32, _COMPILED_INITIALIZERS[32, "optimized"])
    analysis = analyze_riscv_trap_blocks(elf)
    assert isinstance(analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(elf, analysis) is True
    first = RiscvCodeParser(elf, "xPortStartFirstTask").instructions(terminal=("ret",))

    def _patched(match: tuple, replacement: tuple) -> ElfImage:
        pc = next(pc for pc, op in first.items() if op == match)
        words = {
            "lw": lambda op: _encode_i(3, op[1], 2, op[2], op[3]),
            "addi": lambda op: _encode_i(19, op[1], 0, op[2], op[3]),
            "sw": lambda op: _encode_s(35, 2, op[2], op[1], op[3]),
        }
        return _patch_text(elf, pc - _TEXT_BASE, [words[replacement[0]](replacement)])

    ra_load = next(op for op in first.values() if op[0] == "lw" and op[1] == 1)
    gpr_load = next(op for op in first.values() if op[0] == "lw" and op[1] == 7)
    status_load = next(
        op
        for op in first.values()
        if op[0] == "lw" and op[1] == 5 and op[3] == analysis.prologue.mstatus_offset
    )
    sp_pop = next(
        op
        for op in first.values()
        if op[0] == "addi" and op[1] == 2 and op[3] == analysis.prologue.frame_bytes
    )
    # A saved GPR without its restore load.
    missing_gpr = _patched(gpr_load, ("addi", 7, 7, 0))
    missing_gpr_analysis = analyze_riscv_trap_blocks(missing_gpr)
    assert isinstance(missing_gpr_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(missing_gpr, missing_gpr_analysis) is False
    # A missing return-address restore load.
    missing_ra = _patched(ra_load, ("addi", 1, 1, 0))
    missing_ra_analysis = analyze_riscv_trap_blocks(missing_ra)
    assert isinstance(missing_ra_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(missing_ra, missing_ra_analysis) is False
    # A missing mstatus restore load.
    missing_status = _patched(status_load, ("addi", 5, 5, 0))
    missing_status_analysis = analyze_riscv_trap_blocks(missing_status)
    assert isinstance(missing_status_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(missing_status, missing_status_analysis) is False
    # The first-task restore must pop the frame it loaded.
    wrong_pop = _patched(sp_pop, ("addi", 2, 2, analysis.prologue.frame_bytes - 4))
    wrong_pop_analysis = analyze_riscv_trap_blocks(wrong_pop)
    assert isinstance(wrong_pop_analysis, RiscvTrapAnalysis)
    assert _riscv_verify_switch_parts(wrong_pop, wrong_pop_analysis) is False


def test_riscv_dispatch_follows_other_app_exception_calls() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapDispatch,
    )

    code = {
        0x1000: ("lui", 6, 0x2000),
        0x1004: ("lw", 2, 6, 0),
        0x1008: ("sw", 11, 2, 0),
        0x1100: ("addi", 11, 11, 4),
        0x1104: ("sw", 11, 2, 0),
        0x1120: ("jal", 1, _DISP_SWITCH_PC),
        0x1124: ("jal", 0, _DISP_PROC_PC),
        0x1140: ("addi", 5, 0, 11),
        0x1144: ("bne", 10, 5, 0x1160),
        0x1148: ("jal", 1, 0x1500),
        0x114C: ("jal", 1, _DISP_SWITCH_PC),
        0x1150: ("jal", 0, _DISP_PROC_PC),
        0x1160: ("jal", 1, _APP_EXC_ADDR),
        0x1164: ("jal", 0, _DISP_PROC_PC),
    }
    resolved = _dispatch(code, split_syms=(0x1000, 0x1100, 0x1120, 0x1140))
    assert isinstance(resolved, tuple)
    dispatch, _refused = resolved
    assert isinstance(dispatch, RiscvTrapDispatch)
    assert dispatch.app_exc_call_pc == 0x1160
    assert dispatch.unhandled_sync_pcs == (0x1160, 0x1164)


def test_riscv_analyze_trap_profile_exact_span() -> None:
    from core.backtrace.unwind_riscv import (
        RiscvTrapFrameLayout,
        RiscvTrapSpan,
    )
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapAnalysis,
        analyze_riscv_trap_blocks,
        analyze_riscv_trap_profile,
    )

    elf = _synthetic_variant_freertos_elf(xlen=32, variant="v11_3")
    analysis = analyze_riscv_trap_blocks(elf)
    assert isinstance(analysis, RiscvTrapAnalysis)
    span = analyze_riscv_trap_profile(elf)
    assert span == RiscvTrapSpan(
        entry=analysis.trap_start,
        save_complete=analysis.dispatch.intr_dispatch_start,
        call_start=analysis.dispatch.intr_dispatch_start,
        call_end=analysis.restore.proc_pc,
        exit_end=analysis.trap_end,
        layout=RiscvTrapFrameLayout(
            frame_bytes=analysis.prologue.frame_bytes,
            total_frame_bytes=analysis.prologue.frame_bytes,
            reg_offsets=analysis.prologue.gpr_offsets,
            epc_offset=0,
            mstatus_offset=analysis.prologue.mstatus_offset,
            epc_sync_addend=4,
        ),
        refused_spans=analysis.refused_spans,
        evidence=(
            f"trap=freertos_risc_v_trap_handler@{analysis.trap_start:#x}",
            f"dispatch={analysis.dispatch.intr_dispatch_start:#x}..{analysis.restore.proc_pc:#x}",
        ),
    )
    assert analyze_riscv_trap_profile(replace(elf, machine=40)) is None


def test_riscv_select_context_exact_evidence() -> None:
    from freertos.stack_frame_profile import select_context

    riscv = select_context(_synthetic_variant_freertos_elf(xlen=32, variant="v11_3"))
    assert riscv.reason == "ok"
    assert riscv.evidence == (
        ".riscv.attributes",
        "ELF e_flags",
        "compiled save/restore/initial context",
    )
    assert riscv.abi == "ilp32"


def test_riscv_trap_sections_symbol_boundaries() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        _decode_trap_sections,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    anchors = dict(elf.anchors)
    # trap_start must strictly precede processed_source.
    level = tuple(
        ("processed_source", anchors["freertos_risc_v_trap_handler"])
        if name == "processed_source"
        else (name, value)
        for name, value in elf.anchors
    )
    assert _decode_trap_sections(replace(elf, anchors=level), None) == (
        "scheduler-profile-symbol-missing:freertos_risc_v_trap_handler"
    )
    # Adjacent split symbols are not strictly ordered.
    for left, right in (
        ("asynchronous_interrupt", "synchronous_exception"),
        ("synchronous_exception", "handle_interrupt"),
        ("handle_interrupt", "handle_exception"),
        ("handle_exception", "processed_source"),
    ):
        collapsed = tuple(
            (name, anchors[left]) if name == right else (name, value)
            for name, value in elf.anchors
        )
        assert _decode_trap_sections(replace(elf, anchors=collapsed), None) == (
            "scheduler-profile-mismatch:freertos_risc_v_trap_handler:order"
        )


def test_riscv_initial_stack_alu_operations() -> None:
    from freertos.stack_frame_profile import _InitialValue, _riscv_initial_stack

    def _slots(program: list[int]) -> tuple[int, dict[int, _InitialValue]] | None:
        return _riscv_initial_stack(_initializer_elf(program), 4)

    ret = _encode_i(103, 0, 0, 1, 0)
    # Each ALU form stores its own result into the initial frame.
    for fn3, expected in (
        (0, 9),  # add x5, x6, x7
        (4, 5),  # xor x5, x6, x7
        (6, 7),  # or x5, x6, x7
        (7, 2),  # and x5, x6, x7
    ):
        program = [
            _encode_i(19, 6, 0, 0, 6),
            _encode_i(19, 7, 0, 0, 3),
            _encode_i(51, 5, fn3, 6, 7),
            _encode_i(19, 10, 0, 10, -124),
            _encode_s(35, 2, 10, 5, 0),
            ret,
        ]
        slots = _slots(program)
        assert slots is not None and slots[1][0] == expected
    # The evaluator refuses an ALU form it cannot model.
    assert (
        _slots(
            [
                _encode_i(19, 6, 0, 0, 6),
                _encode_i(19, 7, 0, 0, 3),
                _encode_i(51, 5, 3, 6, 7),  # sltu x5, x6, x7
                ret,
            ]
        )
        is None
    )


def test_riscv_initial_stack_rejects_clobbered_return_register() -> None:
    from freertos.stack_frame_profile import _riscv_initial_stack

    elf = _initializer_elf(
        [
            _encode_i(19, 10, 0, 10, -124),
            _encode_j(1, 8),  # jal ra, +8 rewrites the link register
            _encode_i(19, 0, 0, 0, 0),
            _encode_i(103, 0, 0, 1, 0),
        ]
    )
    assert _riscv_initial_stack(elf, 4) is None


def test_riscv_initial_alu_boundaries() -> None:
    from freertos.stack_frame_profile import (
        MAX_FRAME_READ,
        _InitialMstatus,
        _InitialStackAddress,
        _riscv_initial_alu,
    )

    mask = 0xFFFFFFFF
    # `add x, x0, src` returns the source unchanged.
    assert _riscv_initial_alu("add", 0, 7, mask) == 7
    assert _riscv_initial_alu(
        "add", 0, _InitialStackAddress("task", -8), mask
    ) == _InitialStackAddress("task", -8)
    # Both frame-read limits are inclusive.
    assert _riscv_initial_alu(
        "add", _InitialStackAddress("task", 0), -MAX_FRAME_READ, mask
    ) == _InitialStackAddress("task", -MAX_FRAME_READ)
    assert _riscv_initial_alu(
        "add", _InitialStackAddress("task", 0), MAX_FRAME_READ, mask
    ) == _InitialStackAddress("task", MAX_FRAME_READ)
    assert (
        _riscv_initial_alu(
            "add", _InitialStackAddress("task", 0), MAX_FRAME_READ + 4, mask
        )
        is None
    )
    # mstatus propagation accepts the status on either side of `and`/`or`/`xor`.
    status = _InitialMstatus(0b0110, 0b1001)
    assert _riscv_initial_alu("and", 0b1100, status, mask) == _InitialMstatus(
        0b0100, 0b1000
    )
    assert _riscv_initial_alu("or", 0b0001, status, mask) == _InitialMstatus(
        0b0110, 0b1001
    )
    assert _riscv_initial_alu("xor", 0b0001, status, mask) == _InitialMstatus(
        0b0110, 0b1000
    )


def test_riscv_unique_port_span_size_boundaries() -> None:
    from freertos.stack_frame_profile import _MAX_PORT_SPAN_BYTES, _unique_port_span

    elf = _synthetic_freertos_elf(xlen=32)
    start = _TEXT_BASE + 0x400

    def _sized(size: int) -> ElfImage:
        return replace(
            elf,
            symbols=tuple(
                CodeSymbol("vTaskSwitchContext", start, size)
                if symbol.name == "vTaskSwitchContext"
                else symbol
                for symbol in elf.symbols
            ),
        )

    assert _unique_port_span(elf, "vTaskSwitchContext", start) == 48
    assert _unique_port_span(_sized(0), "vTaskSwitchContext", start) is None
    assert _unique_port_span(_sized(1), "vTaskSwitchContext", start) == 1
    assert (
        _unique_port_span(_sized(_MAX_PORT_SPAN_BYTES), "vTaskSwitchContext", start)
        == _MAX_PORT_SPAN_BYTES
    )
    assert (
        _unique_port_span(_sized(_MAX_PORT_SPAN_BYTES + 1), "vTaskSwitchContext", start)
        is None
    )
    assert _unique_port_span(_sized(4), "vTaskSwitchContext", start + 4) is None


def test_riscv_trap_blocks_kernel_global_evidence() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        analyze_riscv_trap_blocks,
    )

    elf = _synthetic_freertos_elf(xlen=32)
    # An explicit static switch entry bypasses the vTaskSwitchContext symbol lookup.
    anchored = replace(
        elf,
        anchors=tuple(a for a in elf.anchors if a[0] != "vTaskSwitchContext"),
    )
    no_switch_symbol = replace(anchored, symbols=())
    assert analyze_riscv_trap_blocks(no_switch_symbol) == (
        "scheduler-profile-symbol-missing:vTaskSwitchContext"
    )
    switch_start = dict(elf.anchors)["vTaskSwitchContext"]
    assert not isinstance(
        analyze_riscv_trap_blocks(no_switch_symbol, switch_start=switch_start), str
    )
    # A 31-word frame needs both critical-nesting symbols to be present.
    no_crit_ptr = replace(
        elf, anchors=tuple(a for a in elf.anchors if a[0] != "pxCriticalNesting")
    )
    assert analyze_riscv_trap_blocks(no_crit_ptr) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )


def test_riscv_split_vtask_switch_clones_tail_call_and_discovery() -> None:
    from freertos.backtrace.riscv_scheduler_switch import (
        _MAX_SWITCH_PARTS,
        _collect_riscv_switch_parts,
        _verify_vtask_switch,
        riscv_pc_in_scheduler_symbol,
    )

    base_elf = _synthetic_freertos_elf(xlen=32)
    text_sec = base_elf.section(".text")
    assert text_sec is not None
    switch_start = dict(base_elf.anchors)["vTaskSwitchContext"]
    part_start = _TEXT_BASE + 0x700

    # Build a split vTaskSwitchContext wrapper (non-companion branch + tail jump
    # `j .part.0` + pre-only fast return) and `.part.0` holding the unique TCB
    # store plus a pre-store cold branch queued alongside the store PC.
    wrapper_words = [
        _encode_b(0, 5, 0, 8),  # +0: beq t0, zero, +8 (non-companion fast return)
        _encode_j(
            0, part_start - (switch_start + 4)
        ),  # +4: j vTaskSwitchContext.part.0
        _encode_i(103, 0, 0, 1, 0),  # +8: ret (strictly pre-store; NOT a call return!)
    ]
    part_words: list[int] = []
    _asm_load_sym(part_words, part_start, 5, _READY_LISTS, 2)  # lw t0, _READY_LISTS
    part_words.append(_encode_i(3, 6, 2, 5, 4))  # lw t1, 4(t0) -> list_item
    part_words.append(_encode_i(3, 7, 2, 6, 12))  # lw t2, 12(t1) -> owner
    pc_tcb = part_start + len(part_words) * 4
    hi, lo = _split_pcrel(pc_tcb, _TCB_PTR)
    part_words.append(_encode_u(23, 10, hi))  # auipc a0, hi
    # Branch right before store: fallthrough is store_pc, target is cold pre block.
    part_words.append(_encode_b(0, 5, 0, 16))  # +20: beq t0, zero, +16 (-> +36 cold)
    part_words.append(_encode_s(35, 2, 10, 7, lo))  # +24: sw t2, lo(a0) -> store!
    part_words.append(_encode_i(19, 5, 0, 0, 0))  # +28: addi t0, zero, 0 (post-store)
    part_words.append(_encode_i(103, 0, 0, 1, 0))  # +32: ret
    part_words.append(_encode_i(19, 5, 0, 0, 2))  # +36: addi t0, zero, 2 (pre cold)
    part_words.append(_encode_i(103, 0, 0, 1, 0))  # +40: ret (pre cold exit)

    blob = bytearray(text_sec.data)
    need_len = (part_start - text_sec.address) + len(part_words) * 4 + 0x100
    if len(blob) < need_len:
        blob.extend(b"\x00" * (need_len - len(blob)))
    w_off = switch_start - text_sec.address
    blob[w_off : w_off + len(wrapper_words) * 4] = b"".join(
        w.to_bytes(4, "little") for w in wrapper_words
    )
    p_off = part_start - text_sec.address
    blob[p_off : p_off + len(part_words) * 4] = b"".join(
        w.to_bytes(4, "little") for w in part_words
    )

    split_elf = replace(
        base_elf,
        sections=tuple(
            ElfSection(text_sec.name, text_sec.address, bytes(blob), text_sec.flags, 1)
            if s.name == ".text"
            else s
            for s in base_elf.sections
        ),
        symbols=tuple(
            CodeSymbol("vTaskSwitchContext", switch_start, len(wrapper_words) * 4)
            if s.name == "vTaskSwitchContext"
            else s
            for s in base_elf.symbols
        )
        + (
            CodeSymbol("vTaskSwitchContext.part.0", part_start, len(part_words) * 4),
            CodeSymbol("vTaskSwitchContext.part.unused", part_start + 0x80, 8),
        ),
        anchors=base_elf.anchors + (("vTaskSwitchContext.part.0", part_start),),
    )

    parts = _collect_riscv_switch_parts(
        split_elf, switch_start, switch_start + len(wrapper_words) * 4
    )
    assert parts == (
        ("vTaskSwitchContext", switch_start, switch_start + len(wrapper_words) * 4),
        ("vTaskSwitchContext.part.0", part_start, part_start + len(part_words) * 4),
    )
    profile, reason = build_riscv_profile(split_elf)
    assert reason == "ok" and profile is not None
    assert profile.all_switch_spans == (
        (switch_start, switch_start + len(wrapper_words) * 4),
        (part_start, part_start + len(part_words) * 4),
    )
    assert profile.in_switch_span(part_start)
    assert not profile.in_switch_span(part_start + 0x80)
    assert profile.switch_update_pc == part_start + 6 * 4
    assert (switch_start + 8) not in profile.switch_shared_pcs
    st_fast_ret = classify_riscv_stage(profile, switch_start + 8)
    assert (
        isinstance(st_fast_ret, RiscvSchedulerStage)
        and st_fast_ret.name == "switch-before-update"
    )
    assert riscv_pc_in_scheduler_symbol(split_elf, part_start + 4)
    st_pre = classify_riscv_stage(profile, part_start)
    st_post = classify_riscv_stage(profile, part_start + 7 * 4)
    assert (
        isinstance(st_pre, RiscvSchedulerStage)
        and st_pre.name == "switch-before-update"
    )
    assert (
        isinstance(st_post, RiscvSchedulerStage)
        and st_post.name == "switch-after-update"
    )
    # Unclassified PC inside .part.0 fails closed as ambiguous; runtime fallback accepts it.
    assert (
        classify_riscv_stage(profile, part_start + 2)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    rt_profile = replace(profile, switch_update_pc=None, stages={})
    rt_stage = classify_riscv_stage(rt_profile, part_start + 4)
    assert isinstance(rt_stage, RiscvSchedulerStage)
    assert rt_stage.name == "switch-runtime-pending"

    # 2. Non-tail `jal ra, .part.0` + shared epilogue `ret` + adjacent 1-insn
    #    `.part.2` (`ret` at exact `part0_end` boundary, called pre-store).
    part0_call_words: list[int] = []
    part2_start = part_start + 9 * 4  # exact exclusive end of part0_call_words
    part0_call_words.append(
        _encode_j(1, part2_start - part_start)
    )  # +0: jal ra, .part.2 (pre-store)
    _asm_load_sym(part0_call_words, part_start, 5, _READY_LISTS, 2)  # +4,+8
    part0_call_words.append(_encode_i(3, 6, 2, 5, 4))  # +12: lw t1, 4(t0)
    part0_call_words.append(_encode_i(3, 7, 2, 6, 12))  # +16: lw t2, 12(t1)
    pc_tcb2 = part_start + len(part0_call_words) * 4
    hi2, lo2 = _split_pcrel(pc_tcb2, _TCB_PTR)
    part0_call_words.append(_encode_u(23, 10, hi2))  # +20: auipc a0, hi
    part0_call_words.append(_encode_s(35, 2, 10, 7, lo2))  # +24: sw t2, lo(a0)
    part0_call_words.append(_encode_i(19, 5, 0, 0, 0))  # +28: addi t0, zero, 0
    part0_call_words.append(_encode_i(103, 0, 0, 1, 0))  # +32: ret
    assert part_start + len(part0_call_words) * 4 == part2_start

    call_wrapper = [
        _encode_b(0, 5, 0, 12),  # +0: beq t0, zero, +12 (-> +12 jal ra)
        _encode_i(19, 5, 0, 0, 1),  # +4: addi t0, zero, 1 (fast path)
        _encode_i(103, 0, 0, 1, 0),  # +8: ret (shared epilogue!)
        _encode_j(1, part_start - (switch_start + 12)),  # +12: jal ra, .part.0
        _encode_j(0, -8),  # +16: j +8 (strictly post-store -> shared ret!)
    ]
    call_blob = bytearray(blob)
    call_blob[w_off : w_off + len(call_wrapper) * 4] = b"".join(
        w.to_bytes(4, "little") for w in call_wrapper
    )
    call_blob[p_off : p_off + len(part0_call_words) * 4] = b"".join(
        w.to_bytes(4, "little") for w in part0_call_words
    )
    part2_words = [_encode_i(103, 0, 0, 1, 0)]  # single `ret` at part2_start
    p2_off = part2_start - text_sec.address
    call_blob[p2_off : p2_off + 4] = part2_words[0].to_bytes(4, "little")
    call_elf = replace(
        split_elf,
        sections=tuple(
            ElfSection(
                text_sec.name, text_sec.address, bytes(call_blob), text_sec.flags, 1
            )
            if s.name == ".text"
            else s
            for s in split_elf.sections
        ),
        symbols=tuple(
            CodeSymbol("vTaskSwitchContext", switch_start, len(call_wrapper) * 4)
            if s.name == "vTaskSwitchContext"
            else (
                CodeSymbol(
                    "vTaskSwitchContext.part.0", part_start, len(part0_call_words) * 4
                )
                if s.name == "vTaskSwitchContext.part.0"
                else s
            )
            for s in split_elf.symbols
        )
        + (CodeSymbol("vTaskSwitchContext.part.2", part2_start, 4),),
        anchors=split_elf.anchors + (("vTaskSwitchContext.part.2", part2_start),),
    )
    res = _verify_vtask_switch(
        call_elf,
        switch_start,
        4,
        _TCB_PTR,
        (
            ("vTaskSwitchContext", switch_start, switch_start + len(call_wrapper) * 4),
            (
                "vTaskSwitchContext.part.0",
                part_start,
                part_start + len(part0_call_words) * 4,
            ),
            ("vTaskSwitchContext.part.2", part2_start, part2_start + 4),
        ),
    )
    assert not isinstance(res, str)
    _insns, _upd, _after, pre_pcs, post_pcs, shared_pcs, _sig = res
    assert (switch_start + 12) in pre_pcs
    assert (switch_start + 16) in post_pcs
    assert (switch_start + 16) not in shared_pcs
    assert shared_pcs == frozenset({switch_start + 8})

    # Tail `jal ra` as last instruction of wrapper (next_pc[pc] is None).
    tail_call_wrapper = [
        _encode_i(19, 5, 0, 0, 1),
        _encode_j(1, part_start - (switch_start + 4)),
    ]
    tc_blob = bytearray(blob)
    tc_blob[w_off : w_off + len(tail_call_wrapper) * 4] = b"".join(
        w.to_bytes(4, "little") for w in tail_call_wrapper
    )
    tc_elf = replace(
        split_elf,
        sections=tuple(
            ElfSection(
                text_sec.name, text_sec.address, bytes(tc_blob), text_sec.flags, 1
            )
            if s.name == ".text"
            else s
            for s in split_elf.sections
        ),
        symbols=tuple(
            CodeSymbol("vTaskSwitchContext", switch_start, len(tail_call_wrapper) * 4)
            if s.name == "vTaskSwitchContext"
            else s
            for s in split_elf.symbols
        ),
    )
    tc_res = _verify_vtask_switch(
        tc_elf,
        switch_start,
        4,
        _TCB_PTR,
        (
            (
                "vTaskSwitchContext",
                switch_start,
                switch_start + len(tail_call_wrapper) * 4,
            ),
            ("vTaskSwitchContext.part.0", part_start, part_start + len(part_words) * 4),
        ),
    )
    assert not isinstance(tc_res, str)

    # 3. _collect_riscv_switch_parts: 2-part self-cycle stops at 2 without hitting cap.
    cyc_base = 0x80005000
    cyc_words = [
        _encode_j(0, 8),  # +0: vTaskSwitchContext -> .part.0 (+8)
        _encode_i(103, 0, 0, 1, 0),  # +4: ret
        _encode_j(0, 0),  # +8: .part.0 -> .part.0 (self-loop!)
        _encode_j(0, -12),  # +12: .part.0 -> vTaskSwitchContext (+0)
    ]
    cyc_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(
                ".text",
                cyc_base,
                b"".join(w.to_bytes(4, "little") for w in cyc_words),
                SHF_EXECINSTR,
                1,
            ),
        ),
        symbols=(
            CodeSymbol("vTaskSwitchContext", cyc_base, 8),
            CodeSymbol("vTaskSwitchContext.part.0", cyc_base + 8, 8),
        ),
        anchors=(
            ("vTaskSwitchContext", cyc_base),
            ("vTaskSwitchContext.part.0", cyc_base + 8),
        ),
    )
    assert _collect_riscv_switch_parts(cyc_elf, cyc_base, cyc_base + 8) == (
        ("vTaskSwitchContext", cyc_base, cyc_base + 8),
        ("vTaskSwitchContext.part.0", cyc_base + 8, cyc_base + 16),
    )

    # 4. Contained-span overlap: companion strictly inside trap handler sorts by start.
    trap_addr = dict(base_elf.anchors)["freertos_risc_v_trap_handler"]
    contained_wrapper = [
        _encode_i(19, 5, 0, 0, 1),
        _encode_j(0, (trap_addr + 8) - (switch_start + 4)),
    ]
    ov_blob = bytearray(blob)
    ov_blob[w_off : w_off + len(contained_wrapper) * 4] = b"".join(
        w.to_bytes(4, "little") for w in contained_wrapper
    )
    ov_elf = replace(
        base_elf,
        sections=tuple(
            ElfSection(
                text_sec.name, text_sec.address, bytes(ov_blob), text_sec.flags, 1
            )
            if s.name == ".text"
            else s
            for s in base_elf.sections
        ),
        symbols=tuple(
            CodeSymbol("vTaskSwitchContext", switch_start, len(contained_wrapper) * 4)
            if s.name == "vTaskSwitchContext"
            else s
            for s in base_elf.symbols
        )
        + (CodeSymbol("vTaskSwitchContext.part.0", trap_addr + 8, 8),),
        anchors=base_elf.anchors + (("vTaskSwitchContext.part.0", trap_addr + 8),),
    )
    assert build_riscv_profile(ov_elf) == (
        None,
        "scheduler-profile-symbol-overlap:freertos_risc_v_trap_handler:vTaskSwitchContext.part.0",
    )

    # 5. _collect_riscv_switch_parts edge cases: beq edge, cycle, EvidenceError, dup, cap.
    chain_base = 0x80002000
    chain_words: list[int] = []
    chain_syms: list[CodeSymbol] = []
    chain_anchors: list[tuple[str, int]] = []
    for idx in range(_MAX_SWITCH_PARTS + 2):
        addr = chain_base + idx * 8
        nxt = chain_base + (idx + 1) * 8
        if idx == 0:
            # First uses conditional branch to part 1 and jump to bad (unmapped) part.
            chain_words.append(_encode_b(0, 5, 0, nxt - addr))
            chain_words.append(_encode_j(0, 0x80003000 - (addr + 4)))
            name = "vTaskSwitchContext"
        else:
            chain_words.append(_encode_j(0, nxt - addr))
            chain_words.append(
                _encode_j(0, (chain_base + 8) - (addr + 4))
            )  # already seen companion
            name = f"vTaskSwitchContext.part.{idx}"
        chain_syms.append(CodeSymbol(name, addr, 8))
        chain_anchors.append((name, addr))
    # Bad companion (outside .text -> EvidenceError) + ambiguous duplicate start.
    chain_syms.extend(
        (
            CodeSymbol("vTaskSwitchContext.part.bad", 0x80003000, 4),
            CodeSymbol("vTaskSwitchContext.part.dup1", 0x80004000, 4),
            CodeSymbol("vTaskSwitchContext.part.dup2", 0x80004000, 8),
        )
    )
    chain_anchors.append(("vTaskSwitchContext.part.bad", 0x80003000))
    chain_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_RISCV,
        sections=(
            ElfSection(
                ".text",
                chain_base,
                b"".join(w.to_bytes(4, "little") for w in chain_words),
                SHF_EXECINSTR,
                1,
            ),
        ),
        symbols=tuple(chain_syms),
        anchors=tuple(chain_anchors),
    )
    capped = _collect_riscv_switch_parts(chain_elf, chain_base, chain_base + 8)
    assert len(capped) == _MAX_SWITCH_PARTS
    assert any(name == "vTaskSwitchContext.part.bad" for name, _, _ in capped)
    assert not any(s == 0x80004000 for _, s, _ in capped)


def _classified_switch(profile, pc: int):
    stage = classify_riscv_stage(profile, pc)
    assert not isinstance(stage, str)
    assert stage is not None
    return stage


# --- RISC-V FPU profiles, stage boundaries, and refusal paths ----------------


def _fpu_trap_code(elf: ElfImage) -> dict[int, tuple]:
    from core.insn_riscv import RiscvCodeParser

    pre = RiscvCodeParser(
        elf, "freertos_risc_v_trap_handler", "processed_source"
    ).instructions()
    async_pc = dict(elf.anchors)["asynchronous_interrupt"]
    return {pc: op for pc, op in pre.items() if pc < async_pc}


@pytest.mark.parametrize(
    ("xlen", "fpu_reg_size", "fpu_bytes"),
    [(32, 4, 132), (32, 8, 264), (64, 8, 264)],
)
def test_synthetic_freertos_riscv_fpu_profiles_and_stages(
    xlen, fpu_reg_size, fpu_bytes
):
    from freertos.backtrace.riscv_trap_profile import (
        analyze_riscv_trap_profile,
    )
    from freertos.stack_frame_profile import (
        select_context,
    )

    elf = _synthetic_freertos_riscv_fpu_elf(xlen=xlen, fpu_reg_size=fpu_reg_size)
    word = xlen // 8
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    assert profile.fpu_context_bytes == fpu_bytes
    assert profile.fpu_alloc_pc is not None
    assert profile.fpu_join_pc is not None
    assert profile.mstatus_store_pc is not None
    assert profile.restore_fpu_pop_pc is not None
    assert profile.restore_fpu_join_pc is not None
    assert profile.fpu_alloc_pc < profile.fpu_join_pc < profile.mstatus_store_pc
    assert profile.restore_fpu_pop_pc < profile.restore_fpu_join_pc
    assert _classified_switch(profile, profile.fpu_alloc_pc) == RiscvSchedulerStage(
        "trap-prologue-saving",
        "old",
        "live-prologue",
        profile.fpu_alloc_pc,
        "freertos_risc_v_trap_handler",
        "trap prologue saving interrupted task GPRs prior to TCB writeback",
    )
    interior = next(
        pc
        for pc, stage in profile.stages.items()
        if stage.name == "trap-prologue-fpu-saving"
    )
    assert profile.fpu_alloc_pc < interior < profile.fpu_join_pc
    assert _classified_switch(profile, interior) == RiscvSchedulerStage(
        "trap-prologue-fpu-saving",
        "old",
        "live-prologue",
        interior,
        "freertos_risc_v_trap_handler",
        "trap prologue saving interrupted task FPU state prior to TCB writeback",
    )
    assert _classified_switch(profile, profile.fpu_join_pc).name == (
        "trap-prologue-saving"
    )
    assert _classified_switch(profile, profile.mstatus_store_pc).name == (
        "trap-prologue-saving"
    )
    assert _classified_switch(profile, profile.restore_fpu_pop_pc).name == (
        "restore-sp-loaded"
    )
    assert _classified_switch(profile, profile.restore_fpu_join_pc) == (
        RiscvSchedulerStage(
            "restore-fpu-popped",
            "new",
            "restore-frame",
            profile.restore_fpu_join_pc,
            "processed_source",
            "processed_source restoring incoming FPU task context after conditional FPU pop",
        )
    )
    assert _classified_switch(profile, profile.restore_pop_sp_pc).name == (
        "restore-fpu-popped"
    )
    assert _classified_switch(profile, profile.restore_mret_pc).name == (
        "restore-sp-popped"
    )

    selection = select_context(elf)
    assert selection.reason == "ok"
    assert selection.context is not None and selection.alt_context is not None
    basic, fpu = selection.context, selection.alt_context
    assert basic.fpu is False and fpu.fpu is True
    assert basic.profile_id == f"freertos/{selection.isa}/integer-gpr"
    assert fpu.profile_id == f"freertos/{selection.isa}/fpu-dirty"
    assert basic.sp_offset == 31 * word
    assert fpu.sp_offset == 31 * word + fpu_bytes
    assert fpu.context_span == (0, 31 * word + fpu_bytes)
    assert fpu.pc_offset == 0
    for reg, offset in basic.registers:
        assert dict(fpu.registers)[reg] == offset + fpu_bytes
    assert fpu.lr_offset == basic.lr_offset + fpu_bytes

    span = analyze_riscv_trap_profile(elf)
    assert span is not None and span.layout.fpu_layout is not None
    fpu_layout = span.layout.fpu_layout
    assert fpu_layout.frame_bytes == 31 * word + fpu_bytes
    assert fpu_layout.total_frame_bytes == 31 * word + fpu_bytes
    assert fpu_layout.reg_offsets == {
        reg: offset + fpu_bytes for reg, offset in basic.registers
    }
    assert fpu_layout.epc_offset == 0
    assert fpu_layout.mstatus_offset == word
    assert fpu_layout.epc_sync_addend == 4
    assert span.layout.frame_bytes == 31 * word
    assert span.layout.total_frame_bytes == 31 * word


def test_riscv_fpu_selection_refuses_vpu_conflicts_and_missing_extensions():
    from freertos.stack_frame_profile import select_context

    elf = _synthetic_freertos_riscv_fpu_elf(xlen=32, fpu_reg_size=4)
    assert (
        select_context(
            elf, macros={"configENABLE_FPU": "1", "configENABLE_VPU": "0"}
        ).alt_context
        is not None
    )
    vpu = select_context(elf, macros={"configENABLE_VPU": "1"})
    assert vpu.reason == "unsupported-extension-context"
    assert vpu.context is None
    disabled = select_context(elf, macros={"configENABLE_FPU": "0"})
    assert disabled.reason == "port-configuration-conflict"
    assert disabled.context is None

    text, attrs = elf.sections
    no_f = replace(
        elf,
        flags=1,
        sections=(
            text,
            replace(attrs, data=_riscv_attributes(32, compressed=True)),
        ),
    )
    missing_f = select_context(no_f)
    assert missing_f.reason == "unsupported-extension-context"
    assert missing_f.alt_context is None

    rv64 = _synthetic_freertos_riscv_fpu_elf(xlen=64, fpu_reg_size=8)
    text64, attrs64 = rv64.sections
    only_f = replace(
        rv64,
        flags=3,
        sections=(
            text64,
            replace(
                attrs64,
                data=_riscv_attributes(64, compressed=True, extensions=("f",)),
            ),
        ),
    )
    missing_d = select_context(only_f)
    assert missing_d.reason == "unsupported-extension-context"

    rv64if = _synthetic_freertos_riscv_fpu_elf(xlen=64, fpu_reg_size=4)
    assert build_riscv_profile(rv64if) == (
        None,
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:fpu-context",
    )
    assert select_context(rv64if).reason == "unrecognizable-stack-frame-layout"


def test_riscv_prologue_sp_layout_and_special_instruction_guards():
    from freertos.backtrace.riscv_trap_profile import (
        _FPU_CONTEXT_REASON,
        _check_prologue_special_instructions,
        _prologue_sp_layout,
    )

    def _trap(*ops):
        return {
            0x1000 + 4 * index: op for index, op in enumerate(ops) if op is not None
        }

    assert _check_prologue_special_instructions(_trap(("nop",)), [0x1000]) is None
    assert (
        _check_prologue_special_instructions(_trap(("vsetvl", 5, 6, 7)), [0x1000])
        == _FPU_CONTEXT_REASON
    )
    for bad in (
        ("csrr", 5, 0xC22),
        ("csrw", 0x008, 5),
        ("csrs", 0xC20, 5),
    ):
        assert (
            _check_prologue_special_instructions(_trap(bad), [0x1000])
            == _FPU_CONTEXT_REASON
        )
    assert (
        _check_prologue_special_instructions(
            _trap(("csrr", 5, 0x342), ("csrw", 0x300, 5), ("csrw", 0x003, 5)),
            [0x1000, 0x1004, 0x1008],
        )
        is None
    )

    frame_size = "scheduler-profile-mismatch:freertos_risc_v_trap_handler:frame-size"
    entry = "scheduler-profile-mismatch:freertos_risc_v_trap_handler:entry"
    assert _prologue_sp_layout({}, [], 4) == frame_size
    assert (
        _prologue_sp_layout(
            _trap(
                ("addi", 2, 2, -124),
                ("addi", 2, 2, -132),
                ("addi", 2, 2, 124),
            ),
            [0x1000, 0x1004, 0x1008],
            4,
        )
        == frame_size
    )
    assert (
        _prologue_sp_layout(
            _trap(("nop",), ("addi", 2, 2, -124)),
            [0x1000, 0x1004],
            4,
        )
        == entry
    )
    assert _prologue_sp_layout(_trap(("addi", 2, 2, -112)), [0x1000], 4) == frame_size
    assert (
        _prologue_sp_layout(
            _trap(("addi", 2, 2, -120), ("addi", 2, 2, -132)),
            [0x1000, 0x1004],
            4,
        )
        == frame_size
    )
    for second in (132, -100, -33 * 16):
        assert (
            _prologue_sp_layout(
                _trap(("addi", 2, 2, -124), ("addi", 2, 2, second)),
                [0x1000, 0x1004],
                4,
            )
            == _FPU_CONTEXT_REASON
        )
    assert (
        _prologue_sp_layout(
            _trap(("addi", 2, 2, -248), ("addi", 2, 2, -132)),
            [0x1000, 0x1004],
            8,
        )
        == _FPU_CONTEXT_REASON
    )
    assert _prologue_sp_layout(
        _trap(("addi", 2, 2, -124), ("addi", 2, 2, -132)),
        [0x1000, 0x1004],
        4,
    ) == (124, 4, 0x1004)
    assert _prologue_sp_layout(
        _trap(("addi", 2, 2, -248), ("addi", 2, 2, -264)),
        [0x1000, 0x1004],
        8,
    ) == (248, 8, 0x1004)


def _unit_fpu_prologue(
    word: int, fpu_reg_size: int
) -> tuple[dict[int, tuple], list[int], int, int]:
    code: dict[int, tuple] = {}
    pcs: list[int] = []

    def emit(op: tuple) -> int:
        pc = 0x2000 + 4 * len(pcs)
        pcs.append(pc)
        code[pc] = op
        return pc

    emit(("csrr", 5, 0x300))
    emit(("srli", 6, 5, 13))
    emit(("andi", 6, 6, 3))
    emit(("addi", 7, 0, 3))
    branch_pc = emit(("bne", 6, 7, 0))
    alloc_pc = emit(("addi", 2, 2, -33 * fpu_reg_size))
    for index in range(32):
        emit(
            (
                "fsw" if fpu_reg_size == 4 else "fsd",
                index,
                2,
                2 * word + index * fpu_reg_size,
            )
        )
    emit(("csrr", 5, 0x003))
    emit(
        (
            "sd" if word == 8 else "sw",
            5,
            2,
            2 * word + 32 * fpu_reg_size,
        )
    )
    join_pc = emit(("nop",))
    code[branch_pc] = ("bne", 6, 7, join_pc)
    return code, pcs, alloc_pc, join_pc


def test_riscv_fpu_prologue_verifier_positive_and_refusals():
    from freertos.backtrace.riscv_trap_profile import (
        _FPU_CONTEXT_REASON,
        _verify_fpu_prologue,
    )

    valid, pcs, alloc, join = _unit_fpu_prologue(4, 4)
    assert (
        _verify_fpu_prologue(valid, pcs, word=4, fpu_reg_size=4, fpu_alloc_pc=alloc)
        == join
    )

    def _check(code: dict[int, tuple], *, word: int = 4, size: int = 4):
        ordered = sorted(code)
        return _verify_fpu_prologue(
            code,
            ordered,
            word=word,
            fpu_reg_size=size,
            fpu_alloc_pc=alloc,
        )

    # Too few instructions before the FPU allocation.
    assert _check({alloc: ("addi", 2, 2, -132)}) == _FPU_CONTEXT_REASON
    # Every operand of the mstatus.FS == Dirty branch must match.
    mutations = [
        (0, ("csrr", 5, 0x342)),
        (0, ("nop",)),
        (1, ("srli", 6, 7, 13)),
        (1, ("srli", 6, 5, 12)),
        (1, ("slli", 6, 5, 13)),
        (2, ("andi", 5, 6, 3)),
        (2, ("andi", 6, 5, 3)),
        (2, ("andi", 6, 6, 2)),
        (2, ("nop",)),
        (3, ("addi", 7, 0, 2)),
        (3, ("nop",)),
        (4, ("beq", 6, 7, join)),
        (4, ("bne", 5, 7, join)),
        (4, ("bne", 6, 5, join)),
    ]
    for index, replacement in mutations:
        mutated = dict(valid)
        mutated[pcs[index]] = replacement
        assert _check(mutated) == _FPU_CONTEXT_REASON
    # The branch target must exist and lie after the allocation.
    for target in (0xDEAD, pcs[5]):
        mutated = dict(valid)
        mutated[pcs[4]] = ("bne", 6, 7, target)
        assert _check(mutated) == _FPU_CONTEXT_REASON
    # Missing or mis-offset FP stores fail the frame access proof.
    missing = dict(valid)
    missing.pop(pcs[6])
    assert _check(missing) == _FPU_CONTEXT_REASON
    wrong_offset = dict(valid)
    wrong_offset[pcs[6]] = ("fsw", 0, 2, 12)
    assert _check(wrong_offset) == _FPU_CONTEXT_REASON
    # A wrong FP store mnemonic, duplicate store, and unexpected op all fail.
    wrong_op = dict(valid)
    wrong_op[pcs[6]] = ("fsd", 0, 2, 8)
    assert _check(wrong_op) == _FPU_CONTEXT_REASON
    duplicate = dict(valid)
    duplicate[pcs[39] + 2] = ("fsw", 0, 2, 8)
    assert _check(duplicate) == _FPU_CONTEXT_REASON
    extra = dict(valid)
    extra[pcs[39] + 2] = ("nop",)
    assert _check(extra) == _FPU_CONTEXT_REASON
    # fcsr read/store order, register, offset, and base are verified.
    wrong_fcsr_csr = dict(valid)
    wrong_fcsr_csr[pcs[38]] = ("csrr", 5, 0x004)
    assert _check(wrong_fcsr_csr) == _FPU_CONTEXT_REASON
    early_fcsr = dict(valid)
    early_fcsr[pcs[6] - 1] = ("csrr", 5, 0x003)
    assert _check(early_fcsr) == _FPU_CONTEXT_REASON
    double_fcsr = dict(valid)
    double_fcsr[pcs[39] + 2] = ("csrr", 5, 0x003)
    assert _check(double_fcsr) == _FPU_CONTEXT_REASON
    for replacement in (
        ("sd", 5, 2, 136),
        ("sw", 6, 2, 136),
        ("sw", 5, 3, 136),
        ("sw", 5, 2, 140),
    ):
        mutated = dict(valid)
        mutated[pcs[39]] = replacement
        assert _check(mutated) == _FPU_CONTEXT_REASON
    double_store = dict(valid)
    double_store[pcs[39] + 2] = ("sw", 5, 2, 136)
    assert _check(double_store) == _FPU_CONTEXT_REASON
    # A complete register block with no fcsr read or store is refused.
    no_fcsr = {pc: op for pc, op in valid.items() if pc not in (pcs[38], pcs[39])}
    assert _check(no_fcsr) == _FPU_CONTEXT_REASON
    no_fcsr_store = {pc: op for pc, op in valid.items() if pc != pcs[39]}
    assert _check(no_fcsr_store) == _FPU_CONTEXT_REASON
    # Word 8 uses fsd/sd; word 4 uses fsw/sw.
    valid64, pcs64, alloc64, join64 = _unit_fpu_prologue(8, 8)
    assert (
        _verify_fpu_prologue(
            valid64, pcs64, word=8, fpu_reg_size=8, fpu_alloc_pc=alloc64
        )
        == join64
    )


def _unit_fpu_restore(
    word: int, fpu_reg_size: int
) -> tuple[dict[int, tuple], list[int], int, int]:
    code: dict[int, tuple] = {}
    pcs: list[int] = []

    def emit(op: tuple) -> int:
        pc = 0x3000 + 4 * len(pcs)
        pcs.append(pc)
        code[pc] = op
        return pc

    emit(("csrw", 0x300, 28))
    emit(("srli", 6, 28, 13))
    emit(("andi", 6, 6, 3))
    emit(("addi", 7, 0, 3))
    branch_pc = emit(("bne", 6, 7, 0))
    for index in range(32):
        emit(
            (
                "flw" if fpu_reg_size == 4 else "fld",
                index,
                2,
                2 * word + index * fpu_reg_size,
            )
        )
    emit(
        (
            "ld" if word == 8 else "lw",
            5,
            2,
            2 * word + 32 * fpu_reg_size,
        )
    )
    emit(("csrw", 0x003, 5))
    emit(("addi", 2, 2, 33 * fpu_reg_size))
    join_pc = emit(("nop",))
    emit(("nop",))
    pop_pc = emit(("addi", 2, 2, 31 * word))
    emit(("mret",))
    code[branch_pc] = ("bne", 6, 7, join_pc)
    return code, pcs, join_pc, pop_pc


def test_riscv_fpu_restore_verifier_positive_and_refusals():
    from freertos.backtrace.riscv_trap_profile import (
        _FPU_CONTEXT_REASON,
        _verify_fpu_restore,
    )

    valid, pcs, join, pop = _unit_fpu_restore(4, 4)
    assert _verify_fpu_restore(
        valid,
        pcs,
        word=4,
        fpu_reg_size=4,
        mstatus_restore_regs={28},
        restore_pop_pc=pop,
    ) == (pcs[39], join)

    def _check(
        code: dict[int, tuple],
        *,
        word: int = 4,
        size: int = 4,
        regs: set[int] | None = None,
        pop_pc: int | None = None,
    ):
        return _verify_fpu_restore(
            code,
            sorted(code),
            word=word,
            fpu_reg_size=size,
            mstatus_restore_regs={28} if regs is None else regs,
            restore_pop_pc=pop if pop_pc is None else pop_pc,
        )

    # Wrong number of SP adjustments or a non-context pop delta is refused.
    missing_pop = {pc: op for pc, op in valid.items() if pc != pcs[42]}
    assert _check(missing_pop, pop_pc=pcs[40]) == _FPU_CONTEXT_REASON
    wrong_delta = dict(valid)
    wrong_delta[pcs[39]] = ("addi", 2, 2, 132 + 4)
    assert _check(wrong_delta) == _FPU_CONTEXT_REASON
    # A compact restore where the FPU pop precedes the final pop directly.
    compact: dict[int, tuple] = {}
    compact_pcs: list[int] = []

    def _emit(op: tuple) -> int:
        addr = 0x4000 + 4 * len(compact_pcs)
        compact_pcs.append(addr)
        compact[addr] = op
        return addr

    _emit(("csrw", 0x300, 28))
    _emit(("srli", 6, 28, 13))
    _emit(("andi", 6, 6, 3))
    _emit(("addi", 7, 0, 3))
    cbranch = _emit(("bne", 6, 7, 0))
    for index in range(32):
        _emit(("flw", index, 2, 8 + index * 4))
    _emit(("lw", 5, 2, 136))
    _emit(("csrw", 0x003, 5))
    _emit(("addi", 2, 2, 132))
    cjoin = _emit(("addi", 2, 2, 124))
    compact[cbranch] = ("bne", 6, 7, cjoin)
    assert _check(compact, pop_pc=cjoin) == _FPU_CONTEXT_REASON

    # Missing or duplicated branch to the join PC is refused.
    no_branch = dict(valid)
    no_branch[pcs[4]] = ("nop",)
    assert _check(no_branch) == _FPU_CONTEXT_REASON
    double_branch = dict(valid)
    double_branch[pcs[4] + 1] = ("bne", 6, 7, join)
    assert _check(double_branch) == _FPU_CONTEXT_REASON
    early_branch = {pc: op for pc, op in valid.items() if pc not in pcs[:4]}
    assert _check(early_branch) == _FPU_CONTEXT_REASON
    # Branch operand and CSR mutations.
    mutations = [
        (0, ("csrw", 0x341, 28)),
        (0, ("csrw", 0x300, 29)),
        (1, ("srli", 6, 29, 13)),
        (1, ("srli", 6, 28, 12)),
        (1, ("slli", 6, 28, 13)),
        (2, ("andi", 6, 5, 3)),
        (2, ("andi", 5, 6, 3)),
        (2, ("andi", 6, 6, 2)),
        (2, ("nop",)),
        (3, ("addi", 7, 0, 2)),
        (3, ("nop",)),
        (4, ("beq", 6, 7, join)),
        (4, ("bne", 5, 7, join)),
        (4, ("bne", 6, 5, join)),
    ]
    for index, replacement in mutations:
        mutated = dict(valid)
        mutated[pcs[index]] = replacement
        assert _check(mutated) == _FPU_CONTEXT_REASON
    # FP load map and per-instruction checks.
    missing_load = dict(valid)
    missing_load.pop(pcs[6])
    assert _check(missing_load) == _FPU_CONTEXT_REASON
    wrong_offset = dict(valid)
    wrong_offset[pcs[6]] = ("flw", 0, 2, 12)
    assert _check(wrong_offset) == _FPU_CONTEXT_REASON
    wrong_mnemonic = dict(valid)
    wrong_mnemonic[pcs[6]] = ("fld", 0, 2, 8)
    assert _check(wrong_mnemonic) == _FPU_CONTEXT_REASON
    duplicate_load = dict(valid)
    duplicate_load[pcs[39] - 1] = ("flw", 0, 2, 8)
    assert _check(duplicate_load) == _FPU_CONTEXT_REASON
    # fcsr load and restore state machine.
    early_fcsr = dict(valid)
    early_fcsr[pcs[5] - 1] = ("lw", 5, 2, 136)
    assert _check(early_fcsr) == _FPU_CONTEXT_REASON
    duplicate_fcsr_load = dict(valid)
    duplicate_fcsr_load[pcs[39] - 1] = ("lw", 5, 2, 136)
    assert _check(duplicate_fcsr_load) == _FPU_CONTEXT_REASON
    no_fcsr_load = {pc: op for pc, op in valid.items() if pc != pcs[37]}
    assert _check(no_fcsr_load) == _FPU_CONTEXT_REASON
    wrong_fcsr_reg = dict(valid)
    wrong_fcsr_reg[pcs[38]] = ("csrw", 0x003, 6)
    assert _check(wrong_fcsr_reg) == _FPU_CONTEXT_REASON
    before_load = dict(valid)
    before_load[pcs[37]] = ("csrw", 0x003, 5)
    assert _check(before_load) == _FPU_CONTEXT_REASON
    double_csrw = dict(valid)
    double_csrw[pcs[39] - 1] = ("csrw", 0x003, 5)
    assert _check(double_csrw) == _FPU_CONTEXT_REASON
    # SP pop without a prior fcsr restore is refused.
    no_csrw = {pc: op for pc, op in valid.items() if pc != pcs[38]}
    assert _check(no_csrw) == _FPU_CONTEXT_REASON
    # Unexpected instruction inside the restore block.
    extra = dict(valid)
    extra[pcs[39] - 1] = ("nop",)
    assert _check(extra) == _FPU_CONTEXT_REASON
    # Word 8 uses fld/ld.
    valid64, pcs64, join64, pop64 = _unit_fpu_restore(8, 8)
    assert _verify_fpu_restore(
        valid64,
        pcs64,
        word=8,
        fpu_reg_size=8,
        mstatus_restore_regs={28},
        restore_pop_pc=pop64,
    ) == (pcs64[39], join64)


def test_riscv_fpu_prologue_derivation_rejects_invalid_code() -> None:
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapPrologue,
        _derive_prologue_slots,
        analyze_riscv_trap_blocks,
    )

    elf = _synthetic_freertos_riscv_fpu_elf(xlen=32, fpu_reg_size=4)
    word = 4
    mask = 0xFFFFFFFF
    anchors = dict(elf.anchors)
    analysis = analyze_riscv_trap_blocks(elf)
    assert not isinstance(analysis, str)
    trap = _fpu_trap_code(elf)

    def _derive(code: dict[int, tuple]):
        return _derive_prologue_slots(
            code,
            word=word,
            mask=mask,
            tcb_ptr=anchors["pxCurrentTCB"],
            crit_val_ptr=anchors["xCriticalNesting"],
            has_crit_globals=True,
        )

    assert isinstance(_derive(trap), RiscvTrapPrologue)
    # Special-instruction and FPU-block refusals propagate through derivation.
    special = dict(trap)
    special[min(trap) + 1] = ("vsetvl", 5, 6, 7)
    assert _derive(special) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:fpu-context"
    )
    bad_fpu = dict(trap)
    fpu_store = next(pc for pc, op in trap.items() if op[0] == "fsw" and op[2] == 2)
    bad_fpu[fpu_store] = ("fsw", 0, 2, 12)
    assert _derive(bad_fpu) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:fpu-context"
    )
    # Duplicate or mis-ordered mstatus stores fail the FPU slot proof.
    mstatus_pc = analysis.prologue.mstatus_store_pc
    assert mstatus_pc is not None
    duplicate = dict(trap)
    duplicate[mstatus_pc + 1] = ("sw", 5, 2, word)
    assert _derive(duplicate) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"
    )


def test_riscv_fpu_restore_analysis_rejects_invalid_code() -> None:
    from core.insn_riscv import RiscvCodeParser
    from freertos.backtrace.riscv_trap_profile import (
        RiscvTrapRestore,
        _analyze_trap_restore,
        analyze_riscv_trap_blocks,
    )

    elf = _synthetic_freertos_riscv_fpu_elf(xlen=32, fpu_reg_size=4)
    word = 4
    mask = 0xFFFFFFFF
    anchors = dict(elf.anchors)
    analysis = analyze_riscv_trap_blocks(elf)
    assert not isinstance(analysis, str)
    restore = RiscvCodeParser(elf, "processed_source").instructions(terminal=("mret",))

    def _analyze(code: dict[int, tuple]):
        return _analyze_trap_restore(
            code,
            proc_pc=anchors["processed_source"],
            word=word,
            mask=mask,
            prologue=analysis.prologue,
            tcb_ptr=anchors["pxCurrentTCB"],
            gp_addr=anchors.get("__global_pointer$"),
        )

    valid = _analyze(restore)
    assert isinstance(valid, RiscvTrapRestore)
    assert valid.fpu_pop_pc is not None and valid.fpu_join_pc is not None
    # A mis-offset FP load fails the FPU restore proof.
    bad = dict(restore)
    fp_load = next(pc for pc, op in restore.items() if op[0] == "flw" and op[2] == 2)
    bad[fp_load] = ("flw", 0, 2, 12)
    assert _analyze(bad) == (
        "scheduler-profile-mismatch:freertos_risc_v_trap_handler:fpu-context"
    )
    # An SP reload after the FPU pop is refused as an inconsistent restore.
    late_sp = dict(restore)
    sp_load = next(
        pc
        for pc, op in restore.items()
        if op[0] == "lw" and op[1] == 2 and op[2] == 6 and op[3] == 0
    )
    late_sp[sp_load] = ("lw", 5, 6, 0)
    pop_pc = valid.pop_pc
    pc_a = pop_pc - 3
    hi = (anchors["pxCurrentTCB"] - pc_a) & mask
    late_sp[pc_a] = ("auipc", 7, hi)
    late_sp[pc_a + 1] = ("lw", 7, 7, 0)
    late_sp[pc_a + 2] = ("lw", 2, 7, 0)
    assert _analyze(late_sp) == ("scheduler-profile-mismatch:processed_source:sp-load")


def test_riscv_fpu_verify_switch_parts_rejects_wrong_initializer_size(monkeypatch):
    import freertos.stack_frame_profile as ports
    from freertos.backtrace.riscv_trap_profile import (
        analyze_riscv_trap_blocks,
    )
    from freertos.stack_frame_profile import (
        _riscv_verify_switch_parts,
    )

    elf = _synthetic_freertos_riscv_fpu_elf(xlen=32, fpu_reg_size=4)
    analysis = analyze_riscv_trap_blocks(elf)
    assert not isinstance(analysis, str)
    monkeypatch.setattr(ports, "_riscv_initial_stack", lambda _elf, _word: (112, {}))
    assert _riscv_verify_switch_parts(elf, analysis) is False
    monkeypatch.setattr(ports, "_riscv_initial_stack", lambda _elf, _word: (124, {}))
    assert _riscv_verify_switch_parts(elf, analysis) is False
