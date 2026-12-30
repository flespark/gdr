"""Pure FreeRTOS RISC-V trap prologue, dispatch, and restore verification.

This module verifies ``freertos_risc_v_trap_handler``, the split
``asynchronous_interrupt``/``synchronous_exception`` dispatch blocks, and
``processed_source`` from decoded ELF instructions, including the V11.3.1
conditional ``mstatus.FS == Dirty`` FPU save/restore blocks.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.backtrace.unwind_riscv import (
    RiscvTrapFrameLayout,
    RiscvTrapSpan,
)
from core.elf import EM_RISCV, ElfImage
from core.insn_riscv import (
    EvidenceError,
    RiscvCodeParser,
    riscv_find_sp_loads_from_symbol,
    riscv_fp_frame_accesses,
    riscv_frame_accesses,
    riscv_next_pc,
    riscv_partition_by_sp_loads,
    riscv_reachable_pcs,
    riscv_route_epc_store,
    riscv_slot_map,
    riscv_update_const_addr,
    riscv_written_register,
)

_CSR_MSTATUS = 0x300
_CSR_MEPC = 0x341
_CSR_MCAUSE = 0x342
_CSR_FCSR = 0x003
_VPU_CSRS = frozenset({0x008, 0x009, 0x00A, 0x00F, 0xC20, 0xC21, 0xC22})
_INITIAL_MSTATUS_SET = 0x1880
_MSTATUS_MIE = 1 << 3
_ECALL_M_CAUSE = 11
_EXPECTED_RISCV_GPRS = frozenset({1, *range(5, 32)})
_FPU_CONTEXT_REASON = (
    "scheduler-profile-mismatch:freertos_risc_v_trap_handler:fpu-context"
)
_CSR_SLOTS_REASON = "scheduler-profile-mismatch:freertos_risc_v_trap_handler:csr-slots"


@dataclass(frozen=True)
class RiscvTrapPrologue:
    """Derived trap prologue frame geometry and register save slots."""

    frame_bytes: int
    gpr_offsets: dict[int, int]
    saved_slots: tuple[tuple[int, int, int], ...]
    mstatus_offset: int
    critical_nesting_offset: int | None
    tcb_store_pc: int
    pcs: tuple[int, ...]
    fpu_reg_size: int = 0
    fpu_context_bytes: int = 0
    fpu_alloc_pc: int | None = None
    fpu_join_pc: int | None = None
    mstatus_store_pc: int | None = None


@dataclass(frozen=True)
class RiscvTrapDispatch:
    """Verified async/sync trap dispatch blocks and EPC/ISR transition boundaries."""

    async_pc: int
    async_epc_store_pc: int
    async_pre_sp_pcs: tuple[int, ...]
    async_dispatch_pcs: tuple[int, ...]
    intr_dispatch_start: int
    after_switch_async_pcs: frozenset[int]
    sync_pc: int
    sync_epc_store_pc: int
    sync_pre_sp_pcs: tuple[int, ...]
    sync_dispatch_pcs: tuple[int, ...]
    sync_dispatch_start: int
    switch_call_sync_pc: int
    after_switch_sync_pc: int
    unhandled_sync_pcs: tuple[int, ...]
    unhandled_sync_on_isr_stack: bool
    app_exc_call_pc: int | None


@dataclass(frozen=True)
class RiscvTrapRestore:
    """Verified ``processed_source`` epilogue boundaries and restore PCs."""

    proc_pc: int
    load_sp_pc: int
    pop_pc: int
    mret_pc: int
    pcs: tuple[int, ...]
    fpu_pop_pc: int | None = None
    fpu_join_pc: int | None = None


@dataclass(frozen=True)
class RiscvTrapAnalysis:
    """Verified FreeRTOS RISC-V trap layout and stage breakdown."""

    trap_start: int
    trap_end: int
    prologue: RiscvTrapPrologue
    dispatch: RiscvTrapDispatch
    restore: RiscvTrapRestore
    refused_spans: tuple[tuple[int, int, str], ...]


def _find_prologue_branch(
    code: dict[int, tuple], *, mcause_reg: int, xlen: int
) -> tuple[int, int] | None:
    """Locate the async-vs-sync trap branch and its synchronous target PC."""
    shift_regs: set[int] = set()
    for pc in sorted(code):
        op = code[pc]
        if op[0] in ("bge", "blt") and op[1] == mcause_reg and op[2] == 0:
            return pc, op[3]
        if op[0] == "beq" and (
            (op[1] in shift_regs and op[2] == 0) or (op[2] in shift_regs and op[1] == 0)
        ):
            return pc, op[3]
        written = riscv_written_register(op)
        if written is not None:
            shift_regs.discard(written)
        if op[0] == "srli" and op[2] == mcause_reg and op[3] == xlen - 1:
            shift_regs.add(op[1])
    return None


def _check_prologue_special_instructions(
    trap: dict[int, tuple], trap_pcs: list[int]
) -> str | None:
    """Refuse VPU CSR reads and vector instructions in the trap prologue."""
    for pc in trap_pcs:
        op = trap[pc]
        if op[0].startswith("v"):
            return _FPU_CONTEXT_REASON
        if op[0] == "csrr" and op[2] in _VPU_CSRS:
            return _FPU_CONTEXT_REASON
        if op[0] in ("csrw", "csrs") and op[1] in _VPU_CSRS:
            return _FPU_CONTEXT_REASON
    return None


def _prologue_sp_layout(
    trap: dict[int, tuple], trap_pcs: list[int], word: int
) -> tuple[int, int, int | None] | str:
    """Derive ``(frame_bytes, fpu_reg_size, fpu_alloc_pc)`` from SP adjustments."""
    adjusts = [
        (pc, trap[pc][3])
        for pc in trap_pcs
        if trap[pc][0] == "addi" and trap[pc][1:3] == (2, 2)
    ]
    if len(adjusts) not in (1, 2):
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:frame-size"
    entry_pc, entry_delta = adjusts[0]
    if entry_pc != trap_pcs[0]:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:entry"
    if len(adjusts) == 1:
        frame_bytes = -entry_delta
        if frame_bytes not in (30 * word, 31 * word):
            return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:frame-size"
        return frame_bytes, 0, None
    if entry_delta != -31 * word:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:frame-size"
    fpu_alloc_pc, alloc_delta = adjusts[1]
    context_bytes = -alloc_delta
    if (
        context_bytes <= 0
        or context_bytes % 33
        or (context_bytes // 33) not in (4, 8)
        or (context_bytes // 33) < word
    ):
        return _FPU_CONTEXT_REASON
    return 31 * word, context_bytes // 33, fpu_alloc_pc


def _verify_fpu_prologue(
    trap: dict[int, tuple],
    trap_pcs: list[int],
    *,
    word: int,
    fpu_reg_size: int,
    fpu_alloc_pc: int,
) -> int | str:
    """Verify the conditional FPU save branch and block; return its join PC."""
    alloc_index = trap_pcs.index(fpu_alloc_pc)
    if alloc_index < 5:
        return _FPU_CONTEXT_REASON
    csrr, srli, andi, li, branch = (
        trap[trap_pcs[index]] for index in range(alloc_index - 5, alloc_index)
    )
    if (
        csrr[0] != "csrr"
        or csrr[2] != _CSR_MSTATUS
        or srli[0] != "srli"
        or srli[2] != csrr[1]
        or srli[3] != 13
        or andi[0] != "andi"
        or andi[1] != srli[1]
        or andi[2] != srli[1]
        or andi[3] != 3
        or li[0] != "addi"
        or li[2] != 0
        or li[3] != 3
        or branch[0] != "bne"
        or branch[1] != srli[1]
        or branch[2] != li[1]
    ):
        return _FPU_CONTEXT_REASON
    fpu_join_pc = branch[3]
    if fpu_join_pc not in trap or fpu_join_pc <= fpu_alloc_pc:
        return _FPU_CONTEXT_REASON
    join_index = trap_pcs.index(fpu_join_pc)
    interior = {pc: trap[pc] for pc in trap_pcs[alloc_index + 1 : join_index]}
    expected_fp = {2 * word + index * fpu_reg_size: index for index in range(32)}
    if riscv_fp_frame_accesses(interior, "store", 2) != {
        offset: {reg} for offset, reg in expected_fp.items()
    }:
        return _FPU_CONTEXT_REASON
    fp_op = "fsw" if fpu_reg_size == 4 else "fsd"
    store_op = "sd" if word == 8 else "sw"
    fcsr_offset = 2 * word + 32 * fpu_reg_size
    seen_regs: set[int] = set()
    fcsr_reg: int | None = None
    fcsr_stored = False
    for op in interior.values():
        if op[0] == fp_op and op[2] == 2:
            reg, offset = op[1], op[3]
            if reg in seen_regs or expected_fp.get(offset) != reg:
                return _FPU_CONTEXT_REASON
            seen_regs.add(reg)
        elif op[0] == "csrr" and op[2] == _CSR_FCSR:
            if len(seen_regs) != 32 or fcsr_reg is not None:
                return _FPU_CONTEXT_REASON
            fcsr_reg = op[1]
        elif (
            op[0] == store_op
            and fcsr_reg is not None
            and op[1] == fcsr_reg
            and op[2] == 2
            and op[3] == fcsr_offset
        ):
            if fcsr_stored:
                return _FPU_CONTEXT_REASON
            fcsr_stored = True
        else:
            return _FPU_CONTEXT_REASON
    if len(seen_regs) != 32 or fcsr_reg is None or not fcsr_stored:
        return _FPU_CONTEXT_REASON
    return fpu_join_pc


def _derive_prologue_slots(
    trap: dict[int, tuple],
    *,
    word: int,
    mask: int,
    tcb_ptr: int | None,
    crit_val_ptr: int | None,
    has_crit_globals: bool,
    gp_addr: int | None = None,
) -> RiscvTrapPrologue | str:
    """Derive exact GPR, mstatus, and optional FPU/critical-nesting slots."""
    trap_pcs = sorted(trap)
    special_reason = _check_prologue_special_instructions(trap, trap_pcs)
    if special_reason is not None:
        return special_reason
    sp_layout = _prologue_sp_layout(trap, trap_pcs, word)
    if isinstance(sp_layout, str):
        return sp_layout
    frame_bytes, fpu_reg_size, fpu_alloc_pc = sp_layout
    fpu_context_bytes = 33 * fpu_reg_size
    fpu_join_pc: int | None = None
    if fpu_alloc_pc is not None:
        fpu_result = _verify_fpu_prologue(
            trap,
            trap_pcs,
            word=word,
            fpu_reg_size=fpu_reg_size,
            fpu_alloc_pc=fpu_alloc_pc,
        )
        if isinstance(fpu_result, str):
            return fpu_result
        fpu_join_pc = fpu_result

    load_op = "ld" if word == 8 else "lw"
    store_op = "sd" if word == 8 else "sw"
    const_addrs: dict[int, int] = {3: gp_addr & mask} if gp_addr is not None else {}
    clobbered: set[int] = set()
    mstatus_regs: set[int] = set()
    crit_regs: set[int] = set()
    tcb_regs: set[int] = set()
    gpr_offsets: dict[int, int] = {}
    gpr_done: dict[int, int] = {}
    mstatus_offset: int | None = None
    mstatus_store_pcs: list[int] = []
    crit_offset: int | None = None
    tcb_store_pc: int | None = None

    for idx, pc in enumerate(trap_pcs):
        op = trap[pc]
        next_pc = trap_pcs[idx + 1] if idx + 1 < len(trap_pcs) else pc + 4
        if op[0] == store_op and op[2] == 2:
            reg, offset = op[1], op[3]
            if 0 < offset < frame_bytes and offset % word == 0:
                if reg in crit_regs:
                    if crit_offset is not None and crit_offset != offset:
                        return _CSR_SLOTS_REASON
                    crit_offset = offset
                elif reg in mstatus_regs:
                    if mstatus_offset is not None and mstatus_offset != offset:
                        return _CSR_SLOTS_REASON
                    mstatus_offset = offset
                    mstatus_store_pcs.append(pc)
                elif reg in _EXPECTED_RISCV_GPRS:
                    if reg in clobbered and reg not in gpr_offsets:
                        return (
                            "scheduler-profile-mismatch:"
                            "freertos_risc_v_trap_handler:gpr-slots"
                        )
                    if reg not in gpr_offsets:
                        gpr_offsets[reg] = offset
                        gpr_done[reg] = next_pc
        elif (
            tcb_ptr is not None
            and op[0] == store_op
            and op[1] == 2
            and op[2] in tcb_regs
            and op[3] == 0
        ):
            tcb_store_pc = pc

        written = riscv_written_register(op)
        if written is not None:
            if written in _EXPECTED_RISCV_GPRS:
                clobbered.add(written)
            mstatus_regs.discard(written)
            crit_regs.discard(written)
            tcb_regs.discard(written)
        if op[0] == "csrr" and op[2] == _CSR_MSTATUS:
            mstatus_regs.add(op[1])
        elif op[0] == load_op:
            rd, rn, imm = op[1], op[2], op[3]
            addr = (const_addrs[rn] + imm) & mask if rn in const_addrs else None
            if crit_val_ptr is not None and addr == crit_val_ptr:
                crit_regs.add(rd)
            if tcb_ptr is not None and addr == tcb_ptr:
                tcb_regs.add(rd)
        riscv_update_const_addr(op, pc, mask, const_addrs)

    if len(gpr_offsets) != len(_EXPECTED_RISCV_GPRS) or len(
        set(gpr_offsets.values())
    ) != len(_EXPECTED_RISCV_GPRS):
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:gpr-slots"

    frame_words = frame_bytes // word
    expected_slots = {i * word for i in range(frame_words)}
    if mstatus_offset is None:
        return _CSR_SLOTS_REASON
    if frame_words == 31:
        if (
            not has_crit_globals
            or crit_offset is None
            or {0, mstatus_offset, crit_offset, *gpr_offsets.values()} != expected_slots
        ):
            return _CSR_SLOTS_REASON
    elif (
        has_crit_globals
        or crit_offset is not None
        or {0, mstatus_offset, *gpr_offsets.values()} != expected_slots
    ):
        return _CSR_SLOTS_REASON

    if tcb_store_pc is None:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    if fpu_context_bytes > 0 and (
        mstatus_offset != word
        or len(mstatus_store_pcs) != 1
        or fpu_join_pc is None
        or not fpu_join_pc < mstatus_store_pcs[0] < tcb_store_pc
    ):
        return _CSR_SLOTS_REASON

    saved_slots = tuple(
        (reg, gpr_offsets[reg], gpr_done[reg]) for reg in sorted(gpr_offsets)
    )
    return RiscvTrapPrologue(
        frame_bytes=frame_bytes,
        gpr_offsets=gpr_offsets,
        saved_slots=saved_slots,
        mstatus_offset=mstatus_offset,
        critical_nesting_offset=crit_offset,
        tcb_store_pc=tcb_store_pc,
        pcs=tuple(trap_pcs),
        fpu_reg_size=fpu_reg_size,
        fpu_context_bytes=fpu_context_bytes,
        fpu_alloc_pc=fpu_alloc_pc,
        fpu_join_pc=fpu_join_pc,
        mstatus_store_pc=mstatus_store_pcs[0] if fpu_context_bytes > 0 else None,
    )


def _decode_trap_sections(
    elf: ElfImage,
    switch_start: int | None,
) -> (
    tuple[int, int, tuple[int | None, ...], int, dict[int, tuple], dict[int, tuple]]
    | str
):
    """Resolve trap handler bounds, split symbols, switch target, and decoded instructions."""
    trap_start = elf.symbol_address("freertos_risc_v_trap_handler")
    proc_pc = elf.symbol_address("processed_source")
    if trap_start is None or proc_pc is None or not trap_start < proc_pc:
        return "scheduler-profile-symbol-missing:freertos_risc_v_trap_handler"

    split_syms = (
        elf.symbol_address("asynchronous_interrupt"),
        elf.symbol_address("synchronous_exception"),
        elf.symbol_address("handle_interrupt"),
        elf.symbol_address("handle_exception"),
    )
    has_split_syms = all(sym is not None for sym in split_syms)
    if any(sym is not None for sym in split_syms) and not has_split_syms:
        return "scheduler-profile-symbol-missing:freertos_risc_v_trap_handler"
    if has_split_syms:
        async_sym, sync_sym, idle_sym, exc_sym = split_syms
        assert (
            async_sym is not None
            and sync_sym is not None
            and idle_sym is not None
            and exc_sym is not None
        )
        if not (trap_start < async_sym < sync_sym < idle_sym < exc_sym < proc_pc):
            return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:order"

    if switch_start is None:
        switch_sym = next(
            (sym for sym in elf.symbols if sym.name == "vTaskSwitchContext"), None
        )
        if switch_sym is None:
            return "scheduler-profile-symbol-missing:vTaskSwitchContext"
        switch_start = switch_sym.start

    try:
        pre_proc = RiscvCodeParser(
            elf, "freertos_risc_v_trap_handler", "processed_source"
        ).instructions()
        restore = RiscvCodeParser(elf, "processed_source").instructions(
            terminal=("mret",)
        )
    except EvidenceError:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:decode"
    return trap_start, proc_pc, split_syms, switch_start, pre_proc, restore


def _analyze_trap_prologue(
    pre_proc: dict[int, tuple],
    *,
    trap_start: int,
    proc_pc: int,
    async_sym: int | None,
    sync_sym: int | None,
    word: int,
    mask: int,
    tcb_ptr: int | None,
    crit_val_ptr: int | None,
    has_crit_globals: bool,
    gp_addr: int | None = None,
) -> tuple[RiscvTrapPrologue, int, int, int, int] | str:
    """Validate prologue branch and CSR/GPR save slots."""
    mcause_reg = next(
        (op[1] for op in pre_proc.values() if op[0] == "csrr" and op[2] == _CSR_MCAUSE),
        None,
    )
    mepc_reg = next(
        (op[1] for op in pre_proc.values() if op[0] == "csrr" and op[2] == _CSR_MEPC),
        None,
    )
    if mcause_reg is None or mepc_reg is None:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"

    pre_branch_slice = (
        {pc: op for pc, op in pre_proc.items() if pc < async_sym}
        if async_sym is not None
        else pre_proc
    )
    branch_info = _find_prologue_branch(
        pre_branch_slice, mcause_reg=mcause_reg, xlen=word * 8
    )
    if branch_info is None:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    branch_pc, sync_pc = branch_info
    async_pc = riscv_next_pc(pre_proc, branch_pc)
    if async_pc is None or not (trap_start < async_pc < sync_pc < proc_pc):
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"
    if async_sym is not None and (async_pc != async_sym or sync_pc != sync_sym):
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:prologue"

    trap = {pc: op for pc, op in pre_proc.items() if pc < async_pc}
    prologue = _derive_prologue_slots(
        trap,
        word=word,
        mask=mask,
        tcb_ptr=tcb_ptr,
        crit_val_ptr=crit_val_ptr,
        has_crit_globals=has_crit_globals,
        gp_addr=gp_addr,
    )
    if isinstance(prologue, str):
        return prologue
    return prologue, mcause_reg, mepc_reg, async_pc, sync_pc


def _analyze_trap_dispatch(
    elf: ElfImage,
    pre_proc: dict[int, tuple],
    *,
    split_syms: tuple[int | None, ...],
    proc_pc: int,
    async_pc: int,
    sync_pc: int,
    mcause_reg: int,
    mepc_reg: int,
    switch_start: int,
    isr_top_ptr: int | None,
    word: int,
    mask: int,
) -> tuple[RiscvTrapDispatch, tuple[tuple[int, int, str], ...]] | str:
    """Partition async/sync dispatch blocks, prove EPC stores, and compute refused spans."""
    store_op = "sd" if word == 8 else "sw"
    _async_sym, _sync_sym, idle_sym, exc_sym = split_syms
    has_split_syms = all(sym is not None for sym in split_syms)

    if has_split_syms:
        assert idle_sym is not None and exc_sym is not None
        async_code = {pc: op for pc, op in pre_proc.items() if async_pc <= pc < sync_pc}
        sync_code = {pc: op for pc, op in pre_proc.items() if sync_pc <= pc < idle_sym}
        intr_code = {pc: op for pc, op in pre_proc.items() if idle_sym <= pc < exc_sym}
        exc_code = {pc: op for pc, op in pre_proc.items() if exc_sym <= pc < proc_pc}
        async_pre_sp_pcs = tuple(sorted(async_code))
        async_dispatch_pcs = tuple(sorted(intr_code))
        intr_dispatch_start = idle_sym
    else:
        if isr_top_ptr is None:
            return "scheduler-profile-symbol-missing:kernel-globals"
        async_slice = {
            pc: op for pc, op in pre_proc.items() if async_pc <= pc < sync_pc
        }
        sync_code = {pc: op for pc, op in pre_proc.items() if sync_pc <= pc < proc_pc}
        async_code = async_slice
        sp_loads_async = riscv_find_sp_loads_from_symbol(
            async_slice,
            symbol_addr=isr_top_ptr,
            word=word,
            mask=mask,
            gp_addr=elf.symbol_address("__global_pointer$"),
        )
        if not sp_loads_async:
            return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
        pre_async, post_async = riscv_partition_by_sp_loads(
            async_slice, async_pc, sp_loads_async
        )
        if not post_async:
            return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
        async_pre_sp_pcs = tuple(sorted(pre_async))
        async_dispatch_pcs = tuple(sorted(post_async))
        intr_code = {pc: async_slice[pc] for pc in async_dispatch_pcs}
        intr_dispatch_start = async_dispatch_pcs[0]
        exc_code = sync_code

    async_epc_store_pc = riscv_route_epc_store(
        async_code, mepc_register=mepc_reg, addend=0, store_ops=(store_op,)
    )
    sync_epc_store_pc = riscv_route_epc_store(
        sync_code, mepc_register=mepc_reg, addend=4, store_ops=(store_op,)
    )
    if async_epc_store_pc is None or sync_epc_store_pc is None:
        return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:epc-store"

    intr_pcs = sorted(intr_code)
    after_switch_async_pcs: set[int] = set()
    for idx, pc in enumerate(intr_pcs):
        op = intr_code[pc]
        if op[0] == "jal" and op[1] == 1 and op[2] == switch_start:
            if idx + 1 >= len(intr_pcs):
                return "scheduler-profile-mismatch:handle_interrupt:switch-ret"
            after_switch_async_pcs.add(intr_pcs[idx + 1])

    exc_pcs = sorted(exc_code)
    app_exc_sym = elf.symbol_address("freertos_risc_v_application_exception_handler")
    switch_call_sync_pc: int | None = None
    after_switch_sync_pc: int | None = None
    app_exc_call_pc: int | None = None
    ecall_branch_op = next(
        (
            (pc, op)
            for pc, op in sorted(exc_code.items())
            if op[0] in ("bne", "beq") and op[1] == mcause_reg
        ),
        None,
    )
    has_ecall_imm = any(
        op[0] == "addi" and op[2] == 0 and op[3] == _ECALL_M_CAUSE
        for op in exc_code.values()
    )
    for idx, pc in enumerate(exc_pcs):
        op = exc_code[pc]
        if op[0] == "jal" and op[1] == 1:
            if op[2] == switch_start:
                if switch_call_sync_pc is not None or idx + 1 >= len(exc_pcs):
                    return "scheduler-profile-mismatch:handle_exception:switch-call"
                switch_call_sync_pc = pc
                after_switch_sync_pc = exc_pcs[idx + 1]
            elif app_exc_sym is None or op[2] == app_exc_sym:
                app_exc_call_pc = pc

    if (
        (ecall_branch_op is None and not has_ecall_imm)
        or switch_call_sync_pc is None
        or after_switch_sync_pc is None
    ):
        return "scheduler-profile-mismatch:handle_exception:structure"

    if has_split_syms:
        if app_exc_call_pc is None or app_exc_call_pc != riscv_next_pc(
            exc_code, after_switch_sync_pc
        ):
            return "scheduler-profile-mismatch:handle_exception:app-handler"
        assert exc_sym is not None
        sync_pre_sp_pcs = tuple(sorted(sync_code))
        sync_dispatch_pcs = tuple(pc for pc in exc_pcs if pc < app_exc_call_pc)
        unhandled_sync_pcs = tuple(pc for pc in exc_pcs if pc >= app_exc_call_pc)
        sync_dispatch_start = exc_sym
        unhandled_sync_on_isr_stack = True
    else:
        if isr_top_ptr is None or ecall_branch_op is None:
            return "scheduler-profile-mismatch:handle_exception:structure"
        unhandled_sync_start = ecall_branch_op[1][3]
        if unhandled_sync_start not in exc_code:
            return "scheduler-profile-mismatch:handle_exception:structure"
        unhandled_set = riscv_reachable_pcs(exc_code, unhandled_sync_start)
        ecall_only = {pc: op for pc, op in exc_code.items() if pc not in unhandled_set}
        sp_loads_sync = riscv_find_sp_loads_from_symbol(
            ecall_only,
            symbol_addr=isr_top_ptr,
            word=word,
            mask=mask,
            gp_addr=elf.symbol_address("__global_pointer$"),
        )
        if not sp_loads_sync or unhandled_set & sp_loads_sync:
            return "scheduler-profile-mismatch:freertos_risc_v_trap_handler:isr-sp"
        pre_sync, post_sync = riscv_partition_by_sp_loads(
            ecall_only, sync_pc, sp_loads_sync
        )
        if not post_sync or switch_call_sync_pc not in post_sync:
            return "scheduler-profile-mismatch:handle_exception:structure"
        sync_pre_sp_pcs = tuple(sorted(pre_sync))
        sync_dispatch_pcs = tuple(sorted(post_sync))
        unhandled_sync_pcs = tuple(sorted(unhandled_set))
        sync_dispatch_start = sync_dispatch_pcs[0]
        unhandled_sync_on_isr_stack = False
        app_exc_call_pc = None

    refused: list[tuple[int, int, str]] = []
    dispatch_floor = min(intr_dispatch_start, sync_dispatch_start)
    dispatch_combined = sorted(pc for pc in pre_proc if pc >= dispatch_floor)
    for index, pc in enumerate(dispatch_combined):
        op = pre_proc[pc]
        if op[0] == "jal" and op[2] == switch_start:
            ret_pc = (
                dispatch_combined[index + 1]
                if index + 1 < len(dispatch_combined)
                else pc + 4
            )
            ret_end = (
                min(dispatch_combined[index + 2], proc_pc)
                if index + 2 < len(dispatch_combined)
                else min(ret_pc + 4, proc_pc)
            )
            refused.append((ret_pc, ret_end, "scheduler-transition-unproven"))

    return (
        RiscvTrapDispatch(
            async_pc=async_pc,
            async_epc_store_pc=async_epc_store_pc,
            async_pre_sp_pcs=async_pre_sp_pcs,
            async_dispatch_pcs=async_dispatch_pcs,
            intr_dispatch_start=intr_dispatch_start,
            after_switch_async_pcs=frozenset(after_switch_async_pcs),
            sync_pc=sync_pc,
            sync_epc_store_pc=sync_epc_store_pc,
            sync_pre_sp_pcs=sync_pre_sp_pcs,
            sync_dispatch_pcs=sync_dispatch_pcs,
            sync_dispatch_start=sync_dispatch_start,
            switch_call_sync_pc=switch_call_sync_pc,
            after_switch_sync_pc=after_switch_sync_pc,
            unhandled_sync_pcs=unhandled_sync_pcs,
            unhandled_sync_on_isr_stack=unhandled_sync_on_isr_stack,
            app_exc_call_pc=app_exc_call_pc,
        ),
        tuple(refused),
    )


def _verify_fpu_restore(
    restore: dict[int, tuple],
    restore_pcs: list[int],
    *,
    word: int,
    fpu_reg_size: int,
    mstatus_restore_regs: set[int],
    restore_pop_pc: int,
) -> tuple[int, int] | str:
    """Verify the conditional FPU restore branch and block; return pop/join PCs."""
    restore_pop_index = restore_pcs.index(restore_pop_pc)
    sp_adjusts = [
        (index, pc)
        for index, pc in enumerate(restore_pcs)
        if restore[pc][0] == "addi" and restore[pc][1:3] == (2, 2)
    ]
    context_bytes = 33 * fpu_reg_size
    other = [
        (index, pc)
        for index, pc in sp_adjusts
        if pc != restore_pop_pc and restore[pc][3] == context_bytes
    ]
    if len(sp_adjusts) != 2 or len(other) != 1:
        return _FPU_CONTEXT_REASON
    pop_index, fpu_pop_pc = other[0]
    join_index = pop_index + 1
    if join_index >= restore_pop_index:
        return _FPU_CONTEXT_REASON
    fpu_join_pc = restore_pcs[join_index]
    branches = [
        (index, pc)
        for index, pc in enumerate(restore_pcs)
        if index < pop_index
        and restore[pc][0] == "bne"
        and restore[pc][3] == fpu_join_pc
    ]
    if len(branches) != 1:
        return _FPU_CONTEXT_REASON
    branch_index, branch_pc = branches[0]
    if branch_index < 4:
        return _FPU_CONTEXT_REASON
    csrw, srli, andi, li = (
        restore[restore_pcs[index]] for index in range(branch_index - 4, branch_index)
    )
    branch = restore[branch_pc]
    if (
        csrw[0] != "csrw"
        or csrw[1] != _CSR_MSTATUS
        or csrw[2] not in mstatus_restore_regs
        or srli[0] != "srli"
        or srli[2] != csrw[2]
        or srli[3] != 13
        or andi[0] != "andi"
        or andi[1] != srli[1]
        or andi[2] != srli[1]
        or andi[3] != 3
        or li[0] != "addi"
        or li[2] != 0
        or li[3] != 3
        or branch[1] != srli[1]
        or branch[2] != li[1]
    ):
        return _FPU_CONTEXT_REASON
    fp_op = "flw" if fpu_reg_size == 4 else "fld"
    load_op = "ld" if word == 8 else "lw"
    expected_fp = {2 * word + index * fpu_reg_size: index for index in range(32)}
    interior = {pc: restore[pc] for pc in restore_pcs[branch_index + 1 : join_index]}
    if riscv_fp_frame_accesses(interior, "load", 2) != {
        offset: {reg} for offset, reg in expected_fp.items()
    }:
        return _FPU_CONTEXT_REASON
    fcsr_offset = 2 * word + 32 * fpu_reg_size
    seen_regs: set[int] = set()
    fcsr_reg: int | None = None
    fcsr_loaded = False
    fcsr_restored = False
    for op in interior.values():
        if op[0] == fp_op and op[2] == 2:
            reg, offset = op[1], op[3]
            if reg in seen_regs or expected_fp.get(offset) != reg:
                return _FPU_CONTEXT_REASON
            seen_regs.add(reg)
        elif op[0] == load_op and op[2] == 2 and op[3] == fcsr_offset:
            if len(seen_regs) != 32 or fcsr_loaded or fcsr_restored:
                return _FPU_CONTEXT_REASON
            fcsr_reg = op[1]
            fcsr_loaded = True
        elif op[0] == "csrw" and op[1] == _CSR_FCSR:
            if not fcsr_loaded or fcsr_restored or op[2] != fcsr_reg:
                return _FPU_CONTEXT_REASON
            fcsr_restored = True
        elif op == ("addi", 2, 2, context_bytes):
            if not fcsr_restored:
                return _FPU_CONTEXT_REASON
        else:
            return _FPU_CONTEXT_REASON
    return fpu_pop_pc, fpu_join_pc


def _analyze_trap_restore(
    restore: dict[int, tuple],
    *,
    proc_pc: int,
    word: int,
    mask: int,
    prologue: RiscvTrapPrologue,
    tcb_ptr: int | None,
    gp_addr: int | None = None,
) -> RiscvTrapRestore | str:
    """Validate ``processed_source`` SP reload, CSR/GPR restore, SP pop, and ``mret``."""
    load_op = "ld" if word == 8 else "lw"
    restore_pcs = sorted(restore)
    if len(restore_pcs) < 6 or restore[restore_pcs[-1]] != ("mret",):
        return "scheduler-profile-mismatch:processed_source:terminal"
    restore_pop_pc = restore_pcs[-2]
    if restore[restore_pop_pc] != ("addi", 2, 2, prologue.frame_bytes):
        return "scheduler-profile-mismatch:processed_source:sp-pop"
    restore_loads = riscv_frame_accesses(restore, "load", 2)
    restore_slot_map = riscv_slot_map(restore_loads)
    if not _riscv_slots_include(restore_slot_map, prologue.gpr_offsets):
        return "scheduler-profile-mismatch:processed_source:slots"
    if prologue.mstatus_offset not in restore_loads or (
        prologue.critical_nesting_offset is not None
        and prologue.critical_nesting_offset not in restore_loads
    ):
        return "scheduler-profile-mismatch:processed_source:csr-slots"

    epc_restore_regs = {reg for reg, offs in restore_slot_map.items() if 0 in offs}
    mstatus_restore_regs = {
        reg for reg, offs in restore_slot_map.items() if prologue.mstatus_offset in offs
    }
    if not any(
        op[0] == "csrw" and op[1] == _CSR_MEPC and op[2] in epc_restore_regs
        for op in restore.values()
    ) or not any(
        op[0] == "csrw" and op[1] == _CSR_MSTATUS and op[2] in mstatus_restore_regs
        for op in restore.values()
    ):
        return "scheduler-profile-mismatch:processed_source:csr-slots"

    const_addrs: dict[int, int] = {3: gp_addr & mask} if gp_addr is not None else {}
    restore_tcb_regs: set[int] = set()
    restore_load_sp_pc: int | None = None
    for pc in restore_pcs:
        op = restore[pc]
        if op[0] == load_op:
            rd, rn, imm = op[1], op[2], op[3]
            if (
                rd == 2
                and imm == 0
                and rn in restore_tcb_regs
                and restore_load_sp_pc is None
            ):
                restore_load_sp_pc = pc
            addr = (const_addrs[rn] + imm) & mask if rn in const_addrs else None
            riscv_update_const_addr(op, pc, mask, const_addrs)
            if tcb_ptr is not None and addr == tcb_ptr:
                restore_tcb_regs.add(rd)
            else:
                restore_tcb_regs.discard(rd)
            continue
        written = riscv_written_register(op)
        if written is not None:
            restore_tcb_regs.discard(written)
        riscv_update_const_addr(op, pc, mask, const_addrs)
    if restore_load_sp_pc is None or restore_load_sp_pc >= restore_pop_pc:
        return "scheduler-profile-mismatch:processed_source:sp-load"

    fpu_pop_pc: int | None = None
    fpu_join_pc: int | None = None
    if prologue.fpu_context_bytes > 0:
        fpu_result = _verify_fpu_restore(
            restore,
            restore_pcs,
            word=word,
            fpu_reg_size=prologue.fpu_reg_size,
            mstatus_restore_regs=mstatus_restore_regs,
            restore_pop_pc=restore_pop_pc,
        )
        if isinstance(fpu_result, str):
            return fpu_result
        fpu_pop_pc, fpu_join_pc = fpu_result
        if restore_load_sp_pc >= fpu_pop_pc:
            return "scheduler-profile-mismatch:processed_source:sp-load"

    return RiscvTrapRestore(
        proc_pc=proc_pc,
        load_sp_pc=restore_load_sp_pc,
        pop_pc=restore_pop_pc,
        mret_pc=restore_pcs[-1],
        pcs=tuple(restore_pcs),
        fpu_pop_pc=fpu_pop_pc,
        fpu_join_pc=fpu_join_pc,
    )


def analyze_riscv_trap_blocks(
    elf: ElfImage,
    *,
    switch_start: int | None = None,
    crit_ptr: int | None = None,
) -> RiscvTrapAnalysis | str:
    """Analyze compiled FreeRTOS RISC-V trap entry, dispatch, and restore code."""
    if elf.machine != EM_RISCV or elf.pointer_size not in (4, 8):
        return "scheduler-profile-unsupported-image"
    word = elf.pointer_size
    mask = (1 << (word * 8)) - 1

    decoded = _decode_trap_sections(elf, switch_start)
    if isinstance(decoded, str):
        return decoded
    trap_start, proc_pc, split_syms, switch_start, pre_proc, restore = decoded

    tcb_ptr = elf.symbol_address("pxCurrentTCB")
    isr_top_ptr = elf.symbol_address("xISRStackTop")
    crit_val_ptr = elf.symbol_address("xCriticalNesting")
    gp_addr = elf.symbol_address("__global_pointer$")
    if crit_ptr is None:
        crit_ptr = elf.symbol_address("pxCriticalNesting")
    has_crit_globals = crit_val_ptr is not None and crit_ptr is not None

    pro_res = _analyze_trap_prologue(
        pre_proc,
        trap_start=trap_start,
        proc_pc=proc_pc,
        async_sym=split_syms[0],
        sync_sym=split_syms[1],
        word=word,
        mask=mask,
        tcb_ptr=tcb_ptr,
        crit_val_ptr=crit_val_ptr,
        has_crit_globals=has_crit_globals,
        gp_addr=gp_addr,
    )
    if isinstance(pro_res, str):
        return pro_res
    prologue, mcause_reg, mepc_reg, async_pc, sync_pc = pro_res

    disp_res = _analyze_trap_dispatch(
        elf,
        pre_proc,
        split_syms=split_syms,
        proc_pc=proc_pc,
        async_pc=async_pc,
        sync_pc=sync_pc,
        mcause_reg=mcause_reg,
        mepc_reg=mepc_reg,
        switch_start=switch_start,
        isr_top_ptr=isr_top_ptr,
        word=word,
        mask=mask,
    )
    if isinstance(disp_res, str):
        return disp_res
    dispatch, refused_spans = disp_res

    restore_res = _analyze_trap_restore(
        restore,
        proc_pc=proc_pc,
        word=word,
        mask=mask,
        prologue=prologue,
        tcb_ptr=tcb_ptr,
        gp_addr=gp_addr,
    )
    if isinstance(restore_res, str):
        return restore_res

    return RiscvTrapAnalysis(
        trap_start=trap_start,
        trap_end=restore_res.mret_pc + 4,
        prologue=prologue,
        dispatch=dispatch,
        restore=restore_res,
        refused_spans=refused_spans,
    )


def analyze_riscv_trap_profile(elf: ElfImage) -> RiscvTrapSpan | None:
    """Extract a verified M-mode trap handler span from FreeRTOS port code."""
    analysis = analyze_riscv_trap_blocks(elf)
    if isinstance(analysis, str):
        return None
    prologue = analysis.prologue
    fpu_layout: RiscvTrapFrameLayout | None = None
    if prologue.fpu_context_bytes > 0:
        total_bytes = prologue.frame_bytes + prologue.fpu_context_bytes
        fpu_layout = RiscvTrapFrameLayout(
            frame_bytes=total_bytes,
            total_frame_bytes=total_bytes,
            reg_offsets={
                reg: offset + prologue.fpu_context_bytes
                for reg, offset in prologue.gpr_offsets.items()
            },
            epc_offset=0,
            mstatus_offset=prologue.mstatus_offset,
            epc_sync_addend=4,
        )
    layout = RiscvTrapFrameLayout(
        frame_bytes=prologue.frame_bytes,
        total_frame_bytes=prologue.frame_bytes,
        reg_offsets=prologue.gpr_offsets,
        epc_offset=0,
        mstatus_offset=prologue.mstatus_offset,
        epc_sync_addend=4,
        fpu_layout=fpu_layout,
    )
    return RiscvTrapSpan(
        entry=analysis.trap_start,
        save_complete=analysis.dispatch.intr_dispatch_start,
        call_start=analysis.dispatch.intr_dispatch_start,
        call_end=analysis.restore.proc_pc,
        exit_end=analysis.trap_end,
        layout=layout,
        refused_spans=analysis.refused_spans,
        evidence=(
            f"trap=freertos_risc_v_trap_handler@{analysis.trap_start:#x}",
            f"dispatch={analysis.dispatch.intr_dispatch_start:#x}..{analysis.restore.proc_pc:#x}",
        ),
    )


def _riscv_slots_include(slots: dict[int, set[int]], expected: dict[int, int]) -> bool:
    """Return whether every expected register slot was stored or loaded."""
    return all(
        offset in slots.get(register, set()) for register, offset in expected.items()
    )


__all__ = [
    "RiscvTrapAnalysis",
    "RiscvTrapDispatch",
    "RiscvTrapPrologue",
    "RiscvTrapRestore",
    "analyze_riscv_trap_blocks",
    "analyze_riscv_trap_profile",
]
