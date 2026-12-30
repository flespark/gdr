"""Compiled RT-Thread RISC-V scheduler and trap stage verification (pure).

The module verifies ``rt_hw_context_switch_to``, ``rt_hw_context_switch``,
``rt_hw_context_switch_interrupt``, ``rt_hw_context_switch_exit``,
``trap_entry``, and ``spurious_interrupt`` from the loaded ELF via
:mod:`core.insn_riscv`, distinguishing ``virt64`` (``stacked-epc``) from
``e310`` (``deferred-mepc``), proving the optional ``ARCH_RISCV_FPU``
two-segment FPU stacking, and verifying ``RT_USING_SMP`` switch/IRQ paths and
the optional ``RT_USING_SIGNALS`` exit preamble.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from core.elf import EM_RISCV, ElfImage, cpu_of
from core.insn_riscv import (
    EvidenceError,
    RiscvCodeParser,
    riscv_frame_accesses,
    riscv_initial_const_addrs,
    riscv_instruction_size,
    riscv_slot_map,
    riscv_stack_frame_size,
    riscv_store_completion_slots,
    riscv_update_const_addr,
    riscv_written_register,
)

from ..stack_frame_profile import (
    analyze_riscv_trap_profile,
    riscv_fpu_restore_epilogue,
    riscv_fpu_save_prologue,
)
from .riscv_smp_verify import (
    RiscvSchedulerStage,
    _build_smp_stage_map,
    _call_sites,
    _verify_context_switch_smp,
    _verify_signal_preamble,
    _verify_switch_interrupt_smp,
    _verify_switch_to_smp,
    _verify_trap_smp,
    verify_helper_span,
)

RV32_PROFILE_ID = "rtthread/rv32/riscv-mtvec-v1"
RV64_PROFILE_ID = "rtthread/rv64/riscv-mtvec-v1"

_FRAME_WORDS = 32
_CSR_MSTATUS = 0x300
_CSR_MEPC = 0x341
_CSR_MCAUSE = 0x342
_CSR_MTVAL = 0x343
_CSR_MHARTID = 0xF14
_UP_GLOBAL_SYMBOLS = (
    "rt_current_thread",
    "rt_thread_switch_interrupt_flag",
    "rt_interrupt_from_thread",
    "rt_interrupt_to_thread",
)
_CPU_TABLE_SYMBOLS = ("_cpus", "rt_cpus", "rt_cpu_table", "_rt_cpus")
_SMP_MARKER_SYMBOLS = (
    "rt_cpus_lock_status_restore",
    "rt_scheduler_do_irq_switch",
    "rt_signal_check",
)
RISCV_SCHEDULER_SYMBOLS = frozenset(
    (
        "rt_hw_context_switch_to",
        "rt_hw_context_switch",
        "rt_hw_context_switch_interrupt",
        "rt_hw_context_switch_exit",
        "trap_entry",
        "spurious_interrupt",
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_signal_check",
    )
)


@dataclass(frozen=True)
class RiscvSchedulerProfile:
    """Verified symbol-relative boundaries and stages of RT-Thread RISC-V code."""

    profile_id: str
    fingerprint: str
    xlen: int
    word_size: int
    frame_bytes: int
    epc_mode: str  # "stacked-epc" | "deferred-mepc"
    flag_symbol: int
    from_symbol: int
    to_symbol: int
    current_thread_symbol: int
    switch_to_start: int
    switch_to_end: int
    switch_start: int
    switch_end: int
    switch_store_from_pc: int
    switch_a0_clobber_pc: int
    switch_load_to_pc: int
    exit_start: int
    exit_end: int
    exit_pop_sp_pc: int
    exit_mret_pc: int
    trap_start: int
    trap_end: int
    trap_mv_s0_pc: int
    trap_call_start: int
    trap_mv_sp_pc: int
    trap_clear_flag_pc: int
    trap_epc_store_pc: int | None
    trap_store_from_pc: int
    trap_load_to_pc: int
    spurious_start: int
    spurious_end: int
    spurious_mret_pc: int | None
    switch_saved_slots: tuple[tuple[int, int, int], ...]
    trap_saved_slots: tuple[tuple[int, int, int], ...]
    stages: dict[int, RiscvSchedulerStage]
    fpu_bytes: int = 0
    switch_int_alloc_pc: int | None = None
    trap_int_alloc_pc: int | None = None
    exit_int_pop_pc: int | None = None
    exit_fpu_pop_pc: int | None = None
    smp: bool = False
    switch_interrupt_start: int | None = None
    switch_interrupt_end: int | None = None
    switch_interrupt_store_from_pc: int | None = None
    switch_interrupt_load_to_pc: int | None = None
    switch_interrupt_restore_call_pc: int | None = None
    switch_to_restore_call_pc: int | None = None
    switch_restore_call_pc: int | None = None
    trap_irq_switch_call_pc: int | None = None
    trap_irq_switch_return_pc: int | None = None
    has_signal_check: bool = False
    signal_check_call_pc: int | None = None
    signal_check_return_pc: int | None = None
    signal_mv_sp_pc: int | None = None
    signal_entry_symbol: int | None = None
    cpus_lock_restore_span: tuple[int, int] | None = None
    irq_switch_span: tuple[int, int] | None = None
    signal_check_span: tuple[int, int] | None = None
    cpus_lock_return_pcs: tuple[int, ...] = ()


def _expected_gpr_slots(word: int) -> dict[int, int]:
    return {
        1: word,
        **{reg: reg * word for reg in range(4, 32)},
    }


def _preserved_gpr_slots(word: int) -> dict[int, int]:
    """Return ABI callee-saved + link/thread slots that must not be clobbered before save."""
    return {
        1: word,
        4: 4 * word,
        8: 8 * word,
        9: 9 * word,
        **{reg: reg * word for reg in range(18, 28)},
    }


def _insn_end(elf: ElfImage, last_pc: int) -> int:
    raw = elf.read_at(last_pc, 2)
    size = riscv_instruction_size(raw) if raw is not None else 2
    return last_pc + size


def _verify_switch_to(
    elf: ElfImage, word: int, exit_start: int
) -> tuple[dict[int, tuple], int] | str:
    try:
        insns = RiscvCodeParser(
            elf, "rt_hw_context_switch_to", "rt_hw_context_switch"
        ).instructions(terminal=("jal",))
    except EvidenceError:
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:decode"
    pcs = sorted(insns)
    load_op = "ld" if word == 8 else "lw"
    if len(pcs) < 3:
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:length"
    if insns[pcs[0]] != (load_op, 2, 10, 0):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:entry"
    if any(op[0] == "jal" and op[1] == 1 for op in insns.values()):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:call"
    if insns[pcs[-1]] != ("jal", 0, exit_start):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:tail"
    if not any(
        op[0] == load_op and op[2] == 2 and op[3] == 2 * word for op in insns.values()
    ):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-load"
    if not any(op[0] == "csrw" and op[1] == _CSR_MSTATUS for op in insns.values()):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-csr"
    return insns, pcs[0]


def _verify_context_switch(
    elf: ElfImage, word: int, exit_start: int
) -> (
    tuple[
        dict[int, tuple],
        int,
        int,
        int,
        tuple[tuple[int, int, int], ...],
        int,
        int,
    ]
    | str
):
    try:
        insns = RiscvCodeParser(
            elf, "rt_hw_context_switch", "rt_hw_context_switch_exit"
        ).instructions(terminal=("jal",))
    except EvidenceError:
        return "scheduler-profile-mismatch:rt_hw_context_switch:decode"
    pcs = sorted(insns)
    if len(pcs) < 10:
        return "scheduler-profile-mismatch:rt_hw_context_switch:length"
    load_op = "ld" if word == 8 else "lw"
    store_op = "sd" if word == 8 else "sw"
    first = insns[pcs[0]]
    if first[0] != "addi" or first[1:3] != (2, 2) or first[3] >= 0:
        return "scheduler-profile-mismatch:rt_hw_context_switch:entry"
    prologue = riscv_fpu_save_prologue(insns, word=word)
    if prologue is None:
        return "scheduler-profile-mismatch:rt_hw_context_switch:fpu-stacking"
    fpu_reg_size, int_alloc_pc = prologue
    if fpu_reg_size == 0:
        if first != ("addi", 2, 2, -_FRAME_WORDS * word):
            return "scheduler-profile-mismatch:rt_hw_context_switch:entry"
        if riscv_stack_frame_size(insns) != _FRAME_WORDS * word:
            return "scheduler-profile-mismatch:rt_hw_context_switch:frame-size"
    if any(op[0] == "jal" and op[1] == 1 for op in insns.values()):
        return "scheduler-profile-mismatch:rt_hw_context_switch:call"

    store_from_pc = next(
        (pc for pc, op in insns.items() if op == (store_op, 2, 10, 0)), None
    )
    a0_clobber_pc = next(
        (
            pc
            for pc, op in insns.items()
            if op[0] == "csrr" and op[1] == 10 and op[2] == _CSR_MSTATUS
        ),
        None,
    )
    load_to_pc = pcs[-2]
    if (
        store_from_pc is None
        or a0_clobber_pc is None
        or store_from_pc >= a0_clobber_pc
        or insns[load_to_pc] != (load_op, 2, 11, 0)
        or insns[pcs[-1]] != ("jal", 0, exit_start)
    ):
        return "scheduler-profile-mismatch:rt_hw_context_switch:sequence"

    saves = riscv_slot_map(riscv_frame_accesses(insns, "store", 2))
    expected_saves = {
        1: {0, word},
        **{reg: {reg * word} for reg in range(4, 32)},
    }
    if any(
        not offsets.issubset(saves.get(reg, set()))
        for reg, offsets in expected_saves.items()
    ):
        return "scheduler-profile-mismatch:rt_hw_context_switch:slots"
    if not any(
        op[0] == store_op and op[2] == 2 and op[3] == 2 * word for op in insns.values()
    ):
        return "scheduler-profile-mismatch:rt_hw_context_switch:mstatus-slot"

    saved_slots = riscv_store_completion_slots(
        insns, store_op, base=2, expected_offsets=_preserved_gpr_slots(word)
    )
    if saved_slots is None:
        return "scheduler-profile-mismatch:rt_hw_context_switch:preserved-slots"
    return (
        insns,
        store_from_pc,
        a0_clobber_pc,
        load_to_pc,
        saved_slots,
        fpu_reg_size,
        int_alloc_pc,
    )


def _verify_context_switch_exit(
    elf: ElfImage, word: int, *, smp: bool = False
) -> (
    tuple[
        dict[int, tuple],
        int,
        int,
        int,
        int | None,
        int | None,
        bool,
        int | None,
        int | None,
        int | None,
    ]
    | str
):
    try:
        insns = RiscvCodeParser(elf, "rt_hw_context_switch_exit").instructions(
            terminal=("mret",)
        )
    except EvidenceError:
        return "scheduler-profile-mismatch:rt_hw_context_switch_exit:decode"
    pcs = sorted(insns)
    if len(pcs) < 10 or insns[pcs[-1]] != ("mret",):
        return "scheduler-profile-mismatch:rt_hw_context_switch_exit:terminal"
    has_signal_check = False
    signal_mv_sp_pc: int | None = None
    signal_call_pc: int | None = None
    signal_return_pc: int | None = None
    epilogue_insns = insns
    if smp:
        signal_addr = elf.symbol_address("rt_signal_check")
        if signal_addr is not None:
            preamble = _verify_signal_preamble(elf, insns, signal_addr)
            if preamble is None:
                return "scheduler-profile-mismatch:rt_hw_context_switch_exit:signal-preamble"
            signal_mv_sp_pc, signal_call_pc, signal_return_pc, start = preamble
            epilogue_pcs = pcs[start:]
            epilogue_insns = {pc: insns[pc] for pc in epilogue_pcs}
            if any(op[0] in ("jal", "jalr") for op in epilogue_insns.values()):
                return "scheduler-profile-mismatch:rt_hw_context_switch_exit:call"
            has_signal_check = True
        elif any(op[0] in ("jal", "jalr") for op in insns.values()):
            return "scheduler-profile-mismatch:rt_hw_context_switch_exit:call"
    epilogue = riscv_fpu_restore_epilogue(epilogue_insns, word=word)
    if epilogue is None:
        return "scheduler-profile-mismatch:rt_hw_context_switch_exit:fpu-stacking"
    fpu_reg_size, int_pop_pc, fpu_pop_pc = epilogue
    epilogue_pcs = sorted(epilogue_insns)
    if fpu_reg_size == 0:
        if len(epilogue_pcs) < 2:
            return "scheduler-profile-mismatch:rt_hw_context_switch_exit:terminal"
        pop_pc = epilogue_pcs[-2]
        if epilogue_insns[pop_pc] != ("addi", 2, 2, _FRAME_WORDS * word):
            return "scheduler-profile-mismatch:rt_hw_context_switch_exit:sp-pop"
    else:
        assert int_pop_pc is not None and fpu_pop_pc is not None
        pop_pc = int_pop_pc
    if any(op[0] == "jal" for op in insns.values()) and not has_signal_check:
        return "scheduler-profile-mismatch:rt_hw_context_switch_exit:call"
    load_op = "ld" if word == 8 else "lw"
    loads = riscv_frame_accesses(epilogue_insns, "load", 2)
    restored = riscv_slot_map(loads)
    for reg, offset in _expected_gpr_slots(word).items():
        if offset not in restored.get(reg, set()):
            return "scheduler-profile-mismatch:rt_hw_context_switch_exit:slots"
    epc_load_reg = next(
        (
            op[1]
            for op in epilogue_insns.values()
            if op[0] == load_op and op[2] == 2 and op[3] == 0
        ),
        None,
    )
    if epc_load_reg is None or not any(
        op[0] == "csrw" and op[1] == _CSR_MEPC and op[2] == epc_load_reg
        for op in epilogue_insns.values()
    ):
        return "scheduler-profile-mismatch:rt_hw_context_switch_exit:mepc"
    if 2 * word not in loads:
        return "scheduler-profile-mismatch:rt_hw_context_switch_exit:mstatus"
    return (
        insns,
        pop_pc,
        epilogue_pcs[-1],
        fpu_reg_size,
        int_pop_pc if fpu_reg_size else None,
        fpu_pop_pc if fpu_reg_size else None,
        has_signal_check,
        signal_mv_sp_pc,
        signal_call_pc,
        signal_return_pc,
    )


def _verify_trap_and_spurious(
    elf: ElfImage,
    word: int,
    exit_start: int,
    *,
    flag_addr: int,
    from_addr: int,
    to_addr: int,
) -> tuple[dict[str, object], tuple[int, ...]] | str:
    trap_start = elf.symbol_address("trap_entry")
    spurious_pc = elf.symbol_address("spurious_interrupt")
    if trap_start is None or spurious_pc is None or spurious_pc <= trap_start:
        return "scheduler-profile-symbol-missing:trap_entry"
    try:
        trap_insns = RiscvCodeParser(
            elf, "trap_entry", "spurious_interrupt"
        ).instructions()
        spurious_insns = RiscvCodeParser(elf, "spurious_interrupt").instructions(
            terminal=("mret", "jal", "jalr")
        )
    except EvidenceError:
        return "scheduler-profile-mismatch:trap_entry:decode"

    trap_pcs = sorted(trap_insns)
    spurious_pcs = sorted(spurious_insns)
    if len(trap_pcs) < 12 or not spurious_pcs:
        return "scheduler-profile-mismatch:trap_entry:length"
    store_op = "sd" if word == 8 else "sw"
    first_trap = trap_insns[trap_pcs[0]]
    if first_trap[0] != "addi" or first_trap[1:3] != (2, 2) or first_trap[3] >= 0:
        return "scheduler-profile-mismatch:trap_entry:entry"

    mv_s0_pc = next(
        (
            pc
            for pc in trap_pcs
            if trap_insns[pc] in (("add", 8, 0, 2), ("addi", 8, 2, 0))
        ),
        None,
    )
    if mv_s0_pc is None:
        return "scheduler-profile-mismatch:trap_entry:mv-s0"
    mv_sp_pc = next(
        (
            pc
            for pc in trap_pcs
            if pc > mv_s0_pc and trap_insns[pc] in (("add", 2, 0, 8), ("addi", 2, 8, 0))
        ),
        None,
    )
    if mv_sp_pc is None:
        return "scheduler-profile-mismatch:trap_entry:mv-sp"

    dispatch_jals = [
        pc for pc in trap_pcs if mv_s0_pc < pc < mv_sp_pc and trap_insns[pc][0] == "jal"
    ]
    if not dispatch_jals:
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    call_start = dispatch_jals[0]
    call_end = mv_sp_pc

    pre_s0 = {pc: trap_insns[pc] for pc in trap_pcs if pc <= mv_s0_pc}
    prologue = riscv_fpu_save_prologue(pre_s0, word=word)
    if prologue is None:
        return "scheduler-profile-mismatch:trap_entry:fpu-stacking"
    trap_fpu_reg_size, trap_int_alloc_pc = prologue
    if trap_fpu_reg_size == 0:
        if first_trap != ("addi", 2, 2, -_FRAME_WORDS * word):
            return "scheduler-profile-mismatch:trap_entry:entry"
        if riscv_stack_frame_size(pre_s0) != _FRAME_WORDS * word:
            return "scheduler-profile-mismatch:trap_entry:frame-size"
    pre_saves = riscv_slot_map(riscv_frame_accesses(pre_s0, "store", 2))
    for reg, offset in _expected_gpr_slots(word).items():
        if offset not in pre_saves.get(reg, set()):
            return "scheduler-profile-mismatch:trap_entry:gpr-slots"
    if not any(
        op[0] == store_op and op[2] == 2 and op[3] == 2 * word for op in pre_s0.values()
    ):
        return "scheduler-profile-mismatch:trap_entry:mstatus-slot"
    saved_slots = riscv_store_completion_slots(
        pre_s0, store_op, base=2, expected_offsets=_preserved_gpr_slots(word)
    )
    if saved_slots is None:
        return "scheduler-profile-mismatch:trap_entry:preserved-slots"

    def _mepc_store_pc(window: dict[int, tuple]) -> int | None:
        mepc_regs: set[int] = set()
        for pc in sorted(window):
            op = window[pc]
            if op[0] == "csrr" and op[2] == _CSR_MEPC:
                mepc_regs.add(op[1])
            elif op[0] == store_op and op[1] in mepc_regs and op[2] == 2 and op[3] == 0:
                return pc
            else:
                written = riscv_written_register(op)
                if written is not None:
                    mepc_regs.discard(written)
        return None

    pre_call = {pc: trap_insns[pc] for pc in trap_pcs if pc < call_start}
    post_call = {pc: trap_insns[pc] for pc in trap_pcs if pc >= call_end}
    pre_epc_store = _mepc_store_pc(pre_call)
    post_epc_store = _mepc_store_pc(post_call)
    if pre_epc_store is not None:
        epc_mode = "stacked-epc"
        epc_store_pc: int | None = None
    elif post_epc_store is not None:
        epc_mode = "deferred-mepc"
        epc_store_pc = post_epc_store
    else:
        return "scheduler-profile-mismatch:trap_entry:epc-policy"

    # Verify post-call epilogue: flag check/clear, from_thread store, to_thread load.
    mask = (1 << (word * 8)) - 1
    const_addrs: dict[int, int] = riscv_initial_const_addrs(elf)
    ptr_source: dict[int, str] = {}
    flag_regs: set[int] = set()
    flag_branch_ok = False
    clear_flag_pc: int | None = None
    store_from_pc: int | None = None
    load_to_pc: int | None = None
    for pc in sorted(post_call):
        op = post_call[pc]
        mnemonic = op[0]
        if mnemonic == "lw":
            rd, rn, imm = op[1], op[2], op[3]
            addr = (const_addrs[rn] + imm) & mask if rn in const_addrs else None
            riscv_update_const_addr(op, pc, mask, const_addrs)
            ptr_source.pop(rd, None)
            if addr == flag_addr:
                flag_regs.add(rd)
            else:
                flag_regs.discard(rd)
                if word == 4 and addr == from_addr:
                    ptr_source[rd] = "from"
                elif word == 4 and addr == to_addr:
                    ptr_source[rd] = "to"
                elif rd == 2 and imm == 0 and ptr_source.get(rn) == "to":
                    load_to_pc = pc
            continue
        if mnemonic == "ld" and word == 8:
            rd, rn, imm = op[1], op[2], op[3]
            addr = (const_addrs[rn] + imm) & mask if rn in const_addrs else None
            riscv_update_const_addr(op, pc, mask, const_addrs)
            flag_regs.discard(rd)
            ptr_source.pop(rd, None)
            if addr == from_addr:
                ptr_source[rd] = "from"
            elif addr == to_addr:
                ptr_source[rd] = "to"
            elif rd == 2 and imm == 0 and ptr_source.get(rn) == "to":
                load_to_pc = pc
            continue
        if (
            mnemonic == "beq"
            and op[1] in flag_regs
            and op[2] == 0
            and op[3] == spurious_pc
        ):
            flag_branch_ok = True
            continue
        if mnemonic == "sw" and op[1] == 0 and op[2] in const_addrs:
            if ((const_addrs[op[2]] + op[3]) & mask) == flag_addr:
                clear_flag_pc = pc
            continue
        if (
            mnemonic == store_op
            and op[1] == 2
            and op[3] == 0
            and ptr_source.get(op[2]) == "from"
        ):
            store_from_pc = pc
            continue
        written = riscv_written_register(op)
        if written is not None:
            flag_regs.discard(written)
            ptr_source.pop(written, None)
        riscv_update_const_addr(op, pc, mask, const_addrs)

    if (
        not flag_branch_ok
        or clear_flag_pc is None
        or store_from_pc is None
        or load_to_pc is None
        or not (mv_sp_pc < clear_flag_pc < store_from_pc < load_to_pc)
    ):
        return "scheduler-profile-mismatch:trap_entry:epilogue"
    if epc_store_pc is not None and not (clear_flag_pc < epc_store_pc < store_from_pc):
        return "scheduler-profile-mismatch:trap_entry:deferred-epc-order"

    # Verify spurious_interrupt matches stacked-epc tail or deferred-mepc restore.
    spurious_mret_pc: int | None = None
    spurious_fpu_reg_size = 0
    spurious_int_pop_pc: int | None = None
    spurious_fpu_pop_pc: int | None = None
    if epc_mode == "stacked-epc":
        if spurious_insns[spurious_pcs[-1]] != ("jal", 0, exit_start):
            return "scheduler-profile-mismatch:spurious_interrupt:tail"
    else:
        if len(spurious_pcs) < 6 or spurious_insns[spurious_pcs[-1]] != ("mret",):
            return "scheduler-profile-mismatch:spurious_interrupt:terminal"
        spurious_epilogue = riscv_fpu_restore_epilogue(spurious_insns, word=word)
        if spurious_epilogue is None:
            return "scheduler-profile-mismatch:spurious_interrupt:fpu-stacking"
        (
            spurious_fpu_reg_size,
            spurious_int_pop_pc,
            spurious_fpu_pop_pc,
        ) = spurious_epilogue
        if spurious_fpu_reg_size != trap_fpu_reg_size:
            return "scheduler-profile-mismatch:spurious_interrupt:fpu-stacking"
        if spurious_fpu_reg_size == 0 and spurious_insns[spurious_pcs[-2]] != (
            "addi",
            2,
            2,
            _FRAME_WORDS * word,
        ):
            return "scheduler-profile-mismatch:spurious_interrupt:sp-pop"
        spurious_loads = riscv_frame_accesses(spurious_insns, "load", 2)
        spurious_restored = riscv_slot_map(spurious_loads)
        if any(
            offset not in spurious_restored.get(reg, set())
            for reg, offset in _expected_gpr_slots(word).items()
        ):
            return "scheduler-profile-mismatch:spurious_interrupt:slots"
        if 2 * word not in spurious_loads:
            return "scheduler-profile-mismatch:spurious_interrupt:mstatus"
        spurious_mret_pc = spurious_pcs[-1]

    info: dict[str, object] = {
        "trap_start": trap_start,
        "trap_end": _insn_end(elf, spurious_pcs[-1]),
        "mv_s0_pc": mv_s0_pc,
        "call_start": call_start,
        "mv_sp_pc": mv_sp_pc,
        "clear_flag_pc": clear_flag_pc,
        "epc_mode": epc_mode,
        "epc_store_pc": epc_store_pc,
        "store_from_pc": store_from_pc,
        "load_to_pc": load_to_pc,
        "spurious_pc": spurious_pc,
        "spurious_end": _insn_end(elf, spurious_pcs[-1]),
        "spurious_mret_pc": spurious_mret_pc,
        "spurious_fpu_reg_size": spurious_fpu_reg_size,
        "spurious_int_pop_pc": spurious_int_pop_pc,
        "spurious_fpu_pop_pc": spurious_fpu_pop_pc,
        "trap_pcs": trap_pcs,
        "spurious_pcs": spurious_pcs,
        "saved_slots": saved_slots,
        "trap_fpu_reg_size": trap_fpu_reg_size,
        "trap_int_alloc_pc": trap_int_alloc_pc,
    }
    return info, tuple(trap_pcs + spurious_pcs)


def _build_stage_map(
    *,
    switch_to_insns: dict[int, tuple],
    switch_to_entry_pc: int,
    switch_insns: dict[int, tuple],
    switch_load_to_pc: int,
    switch_fpu_limit: int | None,
    exit_insns: dict[int, tuple],
    exit_pop_pc: int,
    exit_fpu_window: tuple[int, int] | None,
    trap_info: dict[str, object],
) -> dict[int, RiscvSchedulerStage]:
    stages: dict[int, RiscvSchedulerStage] = {}

    for pc in sorted(switch_to_insns):
        if pc == switch_to_entry_pc:
            stages[pc] = RiscvSchedulerStage(
                name="switch-to-entry",
                owner="new",
                seed="unstarted",
                pc=pc,
                function="rt_hw_context_switch_to",
                detail="rt_hw_context_switch_to before loading first thread sp from a0",
            )
        else:
            stages[pc] = RiscvSchedulerStage(
                name="switch-to-sp-loaded",
                owner="new",
                seed="unstarted",
                pc=pc,
                function="rt_hw_context_switch_to",
                detail="rt_hw_context_switch_to with sp pointing to initial thread frame",
            )

    switch_pcs = sorted(switch_insns)
    for pc in switch_pcs:
        if pc == switch_pcs[0]:
            stages[pc] = RiscvSchedulerStage(
                name="context-switch-entry",
                owner="old",
                seed="live-current",
                pc=pc,
                function="rt_hw_context_switch",
                detail="rt_hw_context_switch entry on outgoing thread stack (rt_current_thread already updated)",
            )
        elif switch_fpu_limit is not None and pc <= switch_fpu_limit:
            stages[pc] = RiscvSchedulerStage(
                name="context-switch-fpu-saving",
                owner="old",
                seed="live-prologue",
                pc=pc,
                function="rt_hw_context_switch",
                detail="rt_hw_context_switch saving outgoing FPU registers prior to integer GPR save",
            )
        elif pc <= switch_load_to_pc:
            stages[pc] = RiscvSchedulerStage(
                name="context-switch-saving",
                owner="old",
                seed="live-prologue",
                pc=pc,
                function="rt_hw_context_switch",
                detail="rt_hw_context_switch saving outgoing GPRs prior to loading incoming sp",
            )
        else:
            stages[pc] = RiscvSchedulerStage(
                name="context-switch-sp-loaded",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="rt_hw_context_switch",
                detail="rt_hw_context_switch loaded incoming sp prior to rt_hw_context_switch_exit",
            )

    for pc in sorted(exit_insns):
        if (
            exit_fpu_window is not None
            and exit_fpu_window[0] < pc <= exit_fpu_window[1]
        ):
            stages[pc] = RiscvSchedulerStage(
                name="restore-fpu-window",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="rt_hw_context_switch_exit",
                detail="rt_hw_context_switch_exit restoring FPU context after integer GPR pop",
            )
        elif pc <= exit_pop_pc:
            stages[pc] = RiscvSchedulerStage(
                name="restore-window",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="rt_hw_context_switch_exit",
                detail="rt_hw_context_switch_exit restoring context from intact stack frame",
            )
        else:
            stages[pc] = RiscvSchedulerStage(
                name="restore-sp-popped",
                owner="new",
                seed="live-restore",
                pc=pc,
                function="rt_hw_context_switch_exit",
                detail="rt_hw_context_switch_exit at mret with incoming GPRs and mepc restored",
            )

    trap_pcs: list[int] = trap_info["trap_pcs"]  # type: ignore[assignment]
    call_start: int = trap_info["call_start"]  # type: ignore[assignment]
    mv_sp_pc: int = trap_info["mv_sp_pc"]  # type: ignore[assignment]
    store_from_pc: int = trap_info["store_from_pc"]  # type: ignore[assignment]
    load_to_pc: int = trap_info["load_to_pc"]  # type: ignore[assignment]
    trap_fpu_limit: int | None = (
        trap_info["trap_int_alloc_pc"]  # type: ignore[assignment]
        if trap_info["trap_fpu_reg_size"]
        else None
    )
    for pc in trap_pcs:
        if pc == trap_pcs[0]:
            stages[pc] = RiscvSchedulerStage(
                name="trap-entry",
                owner="old",
                seed="trap-entry-live",
                pc=pc,
                function="trap_entry",
                detail="trap_entry before saving context or decrementing sp",
            )
        elif trap_fpu_limit is not None and pc <= trap_fpu_limit:
            stages[pc] = RiscvSchedulerStage(
                name="trap-prologue-fpu-saving",
                owner="old",
                seed="live-prologue",
                pc=pc,
                function="trap_entry",
                detail="trap_entry saving FPU registers prior to integer GPR save",
            )
        elif pc < call_start:
            stages[pc] = RiscvSchedulerStage(
                name="trap-prologue-saving",
                owner="old",
                seed="live-prologue",
                pc=pc,
                function="trap_entry",
                detail="trap_entry prologue saving GPRs and switching to IRQ stack",
            )
        elif pc < mv_sp_pc:
            stages[pc] = RiscvSchedulerStage(
                name="trap-dispatch",
                owner="old",
                seed="exception-isr",
                pc=pc,
                function="trap_entry",
                detail="trap_entry ISR C dispatch on IRQ stack",
            )
        elif pc <= store_from_pc:
            stages[pc] = RiscvSchedulerStage(
                name="trap-epilogue-before-switch-store",
                owner="old",
                seed="epilogue-from",
                pc=pc,
                function="trap_entry",
                detail="trap_entry epilogue on outgoing frame before *rt_interrupt_from_thread store",
            )
        elif pc <= load_to_pc:
            stages[pc] = RiscvSchedulerStage(
                name="trap-epilogue-before-switch-load",
                owner="old",
                seed="epilogue-from",
                pc=pc,
                function="trap_entry",
                detail="trap_entry epilogue after *rt_interrupt_from_thread store and before loading incoming sp",
            )
        else:
            stages[pc] = RiscvSchedulerStage(
                name="trap-epilogue-after-switch-load",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="trap_entry",
                detail="trap_entry epilogue with incoming thread sp loaded",
            )

    spurious_mret_pc: int | None = trap_info["spurious_mret_pc"]  # type: ignore[assignment]
    epc_mode: str = trap_info["epc_mode"]  # type: ignore[assignment]
    spurious_fpu_window: tuple[int, int] | None = (
        (
            trap_info["spurious_int_pop_pc"],  # type: ignore[assignment]
            trap_info["spurious_fpu_pop_pc"],  # type: ignore[assignment]
        )
        if trap_info["spurious_fpu_reg_size"]
        else None
    )
    for pc in trap_info["spurious_pcs"]:  # type: ignore[attr-defined]
        if spurious_mret_pc is not None and pc == spurious_mret_pc:
            stages[pc] = RiscvSchedulerStage(
                name="restore-sp-popped",
                owner="new",
                seed="live-restore",
                pc=pc,
                function="spurious_interrupt",
                detail="spurious_interrupt at mret with GPRs and mepc restored",
            )
        elif (
            spurious_fpu_window is not None
            and spurious_fpu_window[0] < pc <= spurious_fpu_window[1]
        ):
            stages[pc] = RiscvSchedulerStage(
                name="restore-fpu-window",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="spurious_interrupt",
                detail="spurious_interrupt restoring FPU context after integer GPR pop",
            )
        else:
            stages[pc] = RiscvSchedulerStage(
                name="restore-window",
                owner="new",
                seed=f"restore-frame:{epc_mode}",
                pc=pc,
                function="spurious_interrupt",
                detail=f"spurious_interrupt restoring frame ({epc_mode})",
            )

    return stages


def _riscv_build_mode(elf: ElfImage) -> tuple[str, str | None]:
    """Classify UP, SMP, or a refused partial/hybrid symbol combination."""
    up_present = [
        name for name in _UP_GLOBAL_SYMBOLS if elf.symbol_address(name) is not None
    ]
    smp_present = [
        name for name in _SMP_MARKER_SYMBOLS if elf.symbol_address(name) is not None
    ]
    cpu_table = next(
        (name for name in _CPU_TABLE_SYMBOLS if elf.symbol_address(name) is not None),
        None,
    )
    if not smp_present and cpu_table is None:
        if len(up_present) == len(_UP_GLOBAL_SYMBOLS):
            return "up", None
        return "invalid", "scheduler-profile-symbol-missing:kernel-globals"
    if up_present:
        return "invalid", "scheduler-profile-unsupported-smp"
    required = (
        "rt_cpus_lock_status_restore",
        "rt_scheduler_do_irq_switch",
        "rt_hw_context_switch_interrupt",
    )
    if any(elf.symbol_address(name) is None for name in required) or cpu_table is None:
        return "invalid", "scheduler-profile-unsupported-smp"
    return "smp", None


def _build_riscv_profile_smp(
    elf: ElfImage, word: int, xlen: int
) -> tuple[RiscvSchedulerProfile | None, str]:
    exit_start = elf.symbol_address("rt_hw_context_switch_exit")
    restore_addr = elf.symbol_address("rt_cpus_lock_status_restore")
    irq_switch_addr = elf.symbol_address("rt_scheduler_do_irq_switch")
    enter_addr = elf.symbol_address("rt_interrupt_enter")
    handle_addr = elf.symbol_address("handle_trap")
    leave_addr = elf.symbol_address("rt_interrupt_leave")
    stack_start = elf.symbol_address("__stack_start__")
    spurious_addr = elf.symbol_address("spurious_interrupt")
    required = (
        ("rt_hw_context_switch_exit", exit_start),
        ("rt_cpus_lock_status_restore", restore_addr),
        ("rt_scheduler_do_irq_switch", irq_switch_addr),
        ("rt_interrupt_enter", enter_addr),
        ("handle_trap", handle_addr),
        ("rt_interrupt_leave", leave_addr),
        ("__stack_start__", stack_start),
        ("spurious_interrupt", spurious_addr),
    )
    for name, addr in required:
        if addr is None:
            return None, f"scheduler-profile-symbol-missing:{name}"
    assert (
        exit_start is not None
        and restore_addr is not None
        and irq_switch_addr is not None
        and enter_addr is not None
        and handle_addr is not None
        and leave_addr is not None
        and stack_start is not None
        and spurious_addr is not None
    )
    switch_to_res = _verify_switch_to_smp(elf, word, exit_start, restore_addr)
    if isinstance(switch_to_res, str):
        return None, switch_to_res
    switch_to_insns, _switch_to_entry, switch_to_call = switch_to_res
    switch_res = _verify_context_switch_smp(elf, word, exit_start, restore_addr)
    if isinstance(switch_res, str):
        return None, switch_res
    (
        switch_insns,
        store_from_pc,
        a0_clobber_pc,
        load_to_pc,
        switch_saved_slots,
        switch_fpu_reg_size,
        switch_int_alloc_pc,
        switch_restore_call_pc,
        _switch_restore_return_pc,
    ) = switch_res
    interrupt_res = _verify_switch_interrupt_smp(elf, word, exit_start, restore_addr)
    if isinstance(interrupt_res, str):
        return None, interrupt_res
    (
        switch_interrupt_insns,
        interrupt_store_pc,
        interrupt_load_pc,
        interrupt_call_pc,
    ) = interrupt_res
    exit_res = _verify_context_switch_exit(elf, word, smp=True)
    if isinstance(exit_res, str):
        return None, exit_res
    (
        exit_insns,
        exit_pop_pc,
        exit_mret_pc,
        exit_fpu_reg_size,
        exit_int_pop_pc,
        exit_fpu_pop_pc,
        has_signal_check,
        signal_mv_sp_pc,
        signal_call_pc,
        signal_return_pc,
    ) = exit_res
    trap_res = _verify_trap_smp(
        elf,
        word,
        exit_start,
        irq_switch_addr=irq_switch_addr,
        enter_addr=enter_addr,
        handle_addr=handle_addr,
        leave_addr=leave_addr,
        stack_start=stack_start,
    )
    if isinstance(trap_res, str):
        return None, trap_res
    trap_info, trap_all_pcs = trap_res
    trap_fpu_reg_size: int = trap_info["trap_fpu_reg_size"]  # type: ignore[assignment]
    trap_int_alloc_pc: int = trap_info["trap_int_alloc_pc"]  # type: ignore[assignment]
    if not (switch_fpu_reg_size == exit_fpu_reg_size == trap_fpu_reg_size):
        return None, "scheduler-profile-mismatch:fpu-stacking"
    cpus_lock_span = verify_helper_span(elf, "rt_cpus_lock_status_restore")
    irq_switch_span = verify_helper_span(elf, "rt_scheduler_do_irq_switch")
    signal_check_span = (
        verify_helper_span(elf, "rt_signal_check") if has_signal_check else None
    )
    if cpus_lock_span is None:
        return None, "scheduler-profile-mismatch:rt_cpus_lock_status_restore:span"
    if irq_switch_span is None:
        return None, "scheduler-profile-mismatch:rt_scheduler_do_irq_switch:span"
    if has_signal_check and signal_check_span is None:
        return None, "scheduler-profile-mismatch:rt_signal_check:span"
    cpus_lock_return_pcs = tuple(
        return_pc
        for insns in (switch_to_insns, switch_insns, switch_interrupt_insns)
        for _start, return_pc in _call_sites(elf, insns, restore_addr)
    )
    if len(cpus_lock_return_pcs) != 3:
        return None, "scheduler-profile-mismatch:rt_cpus_lock_status_restore:call-sites"
    exit_fpu_window: tuple[int, int] | None = None
    if exit_fpu_reg_size:
        assert exit_int_pop_pc is not None and exit_fpu_pop_pc is not None
        exit_fpu_window = (exit_int_pop_pc, exit_fpu_pop_pc)
    switch_to_start = min(switch_to_insns)
    switch_to_end = _insn_end(elf, max(switch_to_insns))
    switch_start = min(switch_insns)
    switch_end = _insn_end(elf, max(switch_insns))
    switch_interrupt_start = min(switch_interrupt_insns)
    switch_interrupt_end = _insn_end(elf, max(switch_interrupt_insns))
    exit_end = _insn_end(elf, exit_mret_pc)
    trap_start: int = trap_info["trap_start"]  # type: ignore[assignment]
    trap_end: int = trap_info["trap_end"]  # type: ignore[assignment]
    ordered = sorted(
        (
            ("rt_hw_context_switch_to", switch_to_start, switch_to_end),
            ("rt_hw_context_switch", switch_start, switch_end),
            (
                "rt_hw_context_switch_interrupt",
                switch_interrupt_start,
                switch_interrupt_end,
            ),
            ("rt_hw_context_switch_exit", exit_start, exit_end),
            ("trap_entry", trap_start, trap_end),
        ),
        key=lambda item: item[1],
    )
    for (prev_name, _ps, prev_end), (cur_name, cur_start, _ce) in zip(
        ordered, ordered[1:], strict=False
    ):
        if cur_start < prev_end:
            return None, f"scheduler-profile-symbol-overlap:{prev_name}:{cur_name}"
    stages = _build_smp_stage_map(
        switch_to_insns=switch_to_insns,
        switch_insns=switch_insns,
        switch_load_to_pc=load_to_pc,
        switch_fpu_limit=switch_int_alloc_pc if switch_fpu_reg_size else None,
        switch_interrupt_insns=switch_interrupt_insns,
        switch_interrupt_load_to_pc=interrupt_load_pc,
        exit_insns=exit_insns,
        exit_pop_pc=exit_pop_pc,
        exit_fpu_window=exit_fpu_window,
        has_signal_check=has_signal_check,
        signal_check_call_pc=signal_call_pc,
        signal_check_return_pc=signal_return_pc,
        trap_info=trap_info,
    )
    tokens = [
        f"switch_to:{len(switch_to_insns)}",
        f"switch:{len(switch_insns)}",
        f"irq:{len(switch_interrupt_insns)}",
        f"exit:{len(exit_insns)}",
        f"trap:{len(trap_all_pcs)}:{trap_info['epc_mode']}",
        f"fpu:{switch_fpu_reg_size}",
        "smp:1",
        f"signal:{int(has_signal_check)}",
    ]
    fingerprint = hashlib.sha256("\n".join(tokens).encode("utf-8")).hexdigest()[:16]
    return (
        RiscvSchedulerProfile(
            profile_id=RV64_PROFILE_ID if xlen == 64 else RV32_PROFILE_ID,
            fingerprint=fingerprint,
            xlen=xlen,
            word_size=word,
            frame_bytes=_FRAME_WORDS * word + _FRAME_WORDS * switch_fpu_reg_size,
            fpu_bytes=_FRAME_WORDS * switch_fpu_reg_size,
            epc_mode=trap_info["epc_mode"],  # type: ignore[arg-type]
            flag_symbol=0,
            from_symbol=0,
            to_symbol=0,
            current_thread_symbol=0,
            switch_to_start=switch_to_start,
            switch_to_end=switch_to_end,
            switch_start=switch_start,
            switch_end=switch_end,
            switch_store_from_pc=store_from_pc,
            switch_a0_clobber_pc=a0_clobber_pc,
            switch_load_to_pc=load_to_pc,
            exit_start=exit_start,
            exit_end=exit_end,
            exit_pop_sp_pc=exit_pop_pc,
            exit_mret_pc=exit_mret_pc,
            trap_start=trap_start,
            trap_end=trap_end,
            trap_mv_s0_pc=trap_info["mv_s0_pc"],  # type: ignore[arg-type]
            trap_call_start=trap_info["call_start"],  # type: ignore[arg-type]
            trap_mv_sp_pc=trap_info["mv_sp_pc"],  # type: ignore[arg-type]
            trap_clear_flag_pc=0,
            trap_epc_store_pc=None,
            trap_store_from_pc=0,
            trap_load_to_pc=0,
            spurious_start=spurious_addr,
            spurious_end=trap_info["spurious_end"],  # type: ignore[arg-type]
            spurious_mret_pc=None,
            switch_saved_slots=switch_saved_slots,
            trap_saved_slots=trap_info["saved_slots"],  # type: ignore[arg-type]
            stages=stages,
            switch_int_alloc_pc=(switch_int_alloc_pc if switch_fpu_reg_size else None),
            trap_int_alloc_pc=trap_int_alloc_pc if switch_fpu_reg_size else None,
            exit_int_pop_pc=exit_int_pop_pc,
            exit_fpu_pop_pc=exit_fpu_pop_pc,
            smp=True,
            switch_interrupt_start=switch_interrupt_start,
            switch_interrupt_end=switch_interrupt_end,
            switch_interrupt_store_from_pc=interrupt_store_pc,
            switch_interrupt_load_to_pc=interrupt_load_pc,
            switch_interrupt_restore_call_pc=interrupt_call_pc,
            switch_to_restore_call_pc=switch_to_call,
            switch_restore_call_pc=switch_restore_call_pc,
            trap_irq_switch_call_pc=trap_info["trap_irq_switch_call_pc"],  # type: ignore[arg-type]
            trap_irq_switch_return_pc=trap_info["trap_irq_switch_return_pc"],  # type: ignore[arg-type]
            has_signal_check=has_signal_check,
            signal_check_call_pc=signal_call_pc,
            signal_check_return_pc=signal_return_pc,
            signal_mv_sp_pc=signal_mv_sp_pc,
            signal_entry_symbol=elf.resolve_static_symbol("_signal_entry"),
            cpus_lock_restore_span=cpus_lock_span,
            irq_switch_span=irq_switch_span,
            signal_check_span=signal_check_span,
            cpus_lock_return_pcs=cpus_lock_return_pcs,
        ),
        "ok",
    )


def build_riscv_profile(
    elf: ElfImage | None,
) -> tuple[RiscvSchedulerProfile | None, str]:
    """Verify RT-Thread RISC-V scheduler/trap code in *elf* and build its stage map."""
    if elf is None:
        return None, "scheduler-profile-unavailable"
    if elf.machine != EM_RISCV or elf.pointer_size not in (4, 8):
        return None, "scheduler-profile-unsupported-image"
    if elf.endian != "little":
        return None, "scheduler-profile-unsupported-endian"
    cpu = cpu_of(elf)
    if cpu.reason != "ok" or cpu.isa not in ("riscv32", "riscv64"):
        return None, "scheduler-profile-unsupported-image"
    mode, mode_error = _riscv_build_mode(elf)
    if mode_error is not None:
        return None, mode_error
    if mode == "smp":
        return _build_riscv_profile_smp(elf, elf.pointer_size, elf.pointer_size * 8)

    flag_addr = elf.symbol_address("rt_thread_switch_interrupt_flag")
    from_addr = elf.symbol_address("rt_interrupt_from_thread")
    to_addr = elf.symbol_address("rt_interrupt_to_thread")
    cur_addr = elf.symbol_address("rt_current_thread")
    exit_start = elf.symbol_address("rt_hw_context_switch_exit")
    assert (
        flag_addr is not None
        and from_addr is not None
        and to_addr is not None
        and cur_addr is not None
        and exit_start is not None
    )

    word = elf.pointer_size
    xlen = word * 8

    switch_to_res = _verify_switch_to(elf, word, exit_start)
    if isinstance(switch_to_res, str):
        return None, switch_to_res
    switch_to_insns, switch_to_entry_pc = switch_to_res

    switch_res = _verify_context_switch(elf, word, exit_start)
    if isinstance(switch_res, str):
        return None, switch_res
    (
        switch_insns,
        store_from_pc,
        a0_clobber_pc,
        load_to_pc,
        switch_saved_slots,
        switch_fpu_reg_size,
        switch_int_alloc_pc,
    ) = switch_res

    exit_res = _verify_context_switch_exit(elf, word)
    if isinstance(exit_res, str):
        return None, exit_res
    (
        exit_insns,
        exit_pop_pc,
        exit_mret_pc,
        exit_fpu_reg_size,
        exit_int_pop_pc,
        exit_fpu_pop_pc,
        _has_signal_check,
        _signal_mv_sp_pc,
        _signal_call_pc,
        _signal_return_pc,
    ) = exit_res

    trap_res = _verify_trap_and_spurious(
        elf,
        word,
        exit_start,
        flag_addr=flag_addr,
        from_addr=from_addr,
        to_addr=to_addr,
    )
    if isinstance(trap_res, str):
        return None, trap_res
    trap_info, trap_all_pcs = trap_res
    trap_fpu_reg_size: int = trap_info["trap_fpu_reg_size"]  # type: ignore[assignment]
    trap_int_alloc_pc: int = trap_info["trap_int_alloc_pc"]  # type: ignore[assignment]
    if not (switch_fpu_reg_size == exit_fpu_reg_size == trap_fpu_reg_size):
        return None, "scheduler-profile-mismatch:fpu-stacking"
    exit_fpu_window: tuple[int, int] | None = None
    if exit_fpu_reg_size:
        assert exit_int_pop_pc is not None and exit_fpu_pop_pc is not None
        exit_fpu_window = (exit_int_pop_pc, exit_fpu_pop_pc)

    switch_to_start = min(switch_to_insns)
    switch_to_end = _insn_end(elf, max(switch_to_insns))
    switch_start = min(switch_insns)
    switch_end = _insn_end(elf, max(switch_insns))
    exit_end = _insn_end(elf, exit_mret_pc)
    trap_start: int = trap_info["trap_start"]  # type: ignore[assignment]
    trap_end: int = trap_info["trap_end"]  # type: ignore[assignment]

    ordered = sorted(
        (
            ("rt_hw_context_switch_to", switch_to_start, switch_to_end),
            ("rt_hw_context_switch", switch_start, switch_end),
            ("rt_hw_context_switch_exit", exit_start, exit_end),
            ("trap_entry", trap_start, trap_end),
        ),
        key=lambda item: item[1],
    )
    for (prev_name, _ps, prev_end), (cur_name, cur_start, _ce) in zip(
        ordered, ordered[1:], strict=False
    ):
        if cur_start < prev_end:
            return None, f"scheduler-profile-symbol-overlap:{prev_name}:{cur_name}"

    stages = _build_stage_map(
        switch_to_insns=switch_to_insns,
        switch_to_entry_pc=switch_to_entry_pc,
        switch_insns=switch_insns,
        switch_load_to_pc=load_to_pc,
        switch_fpu_limit=switch_int_alloc_pc if switch_fpu_reg_size else None,
        exit_insns=exit_insns,
        exit_pop_pc=exit_pop_pc,
        exit_fpu_window=exit_fpu_window,
        trap_info=trap_info,
    )

    tokens = [
        f"switch_to:{len(switch_to_insns)}",
        f"switch:{len(switch_insns)}",
        f"exit:{len(exit_insns)}",
        f"trap:{len(trap_all_pcs)}:{trap_info['epc_mode']}",
        f"fpu:{switch_fpu_reg_size}",
    ]
    fingerprint = hashlib.sha256("\n".join(tokens).encode("utf-8")).hexdigest()[:16]

    return (
        RiscvSchedulerProfile(
            profile_id=RV64_PROFILE_ID if xlen == 64 else RV32_PROFILE_ID,
            fingerprint=fingerprint,
            xlen=xlen,
            word_size=word,
            frame_bytes=_FRAME_WORDS * word + _FRAME_WORDS * switch_fpu_reg_size,
            fpu_bytes=_FRAME_WORDS * switch_fpu_reg_size,
            epc_mode=trap_info["epc_mode"],  # type: ignore[arg-type]
            flag_symbol=flag_addr,
            from_symbol=from_addr,
            to_symbol=to_addr,
            current_thread_symbol=cur_addr,
            switch_to_start=switch_to_start,
            switch_to_end=switch_to_end,
            switch_start=switch_start,
            switch_end=switch_end,
            switch_store_from_pc=store_from_pc,
            switch_a0_clobber_pc=a0_clobber_pc,
            switch_load_to_pc=load_to_pc,
            exit_start=exit_start,
            exit_end=exit_end,
            exit_pop_sp_pc=exit_pop_pc,
            exit_mret_pc=exit_mret_pc,
            trap_start=trap_start,
            trap_end=trap_end,
            trap_mv_s0_pc=trap_info["mv_s0_pc"],  # type: ignore[arg-type]
            trap_call_start=trap_info["call_start"],  # type: ignore[arg-type]
            trap_mv_sp_pc=trap_info["mv_sp_pc"],  # type: ignore[arg-type]
            trap_clear_flag_pc=trap_info["clear_flag_pc"],  # type: ignore[arg-type]
            trap_epc_store_pc=trap_info["epc_store_pc"],  # type: ignore[arg-type]
            trap_store_from_pc=trap_info["store_from_pc"],  # type: ignore[arg-type]
            trap_load_to_pc=trap_info["load_to_pc"],  # type: ignore[arg-type]
            spurious_start=trap_info["spurious_pc"],  # type: ignore[arg-type]
            spurious_end=trap_info["spurious_end"],  # type: ignore[arg-type]
            spurious_mret_pc=trap_info["spurious_mret_pc"],  # type: ignore[arg-type]
            switch_saved_slots=switch_saved_slots,
            trap_saved_slots=trap_info["saved_slots"],  # type: ignore[arg-type]
            stages=stages,
            switch_int_alloc_pc=(switch_int_alloc_pc if switch_fpu_reg_size else None),
            trap_int_alloc_pc=trap_int_alloc_pc if switch_fpu_reg_size else None,
            exit_int_pop_pc=exit_int_pop_pc,
            exit_fpu_pop_pc=exit_fpu_pop_pc,
        ),
        "ok",
    )


def classify_riscv_stage(
    profile: RiscvSchedulerProfile, pc: int
) -> RiscvSchedulerStage | str | None:
    """Classify one exact PC; unknown PCs inside a verified range are refused."""
    stage = profile.stages.get(pc)
    if stage is not None:
        return stage
    for span, name, function, owner, seed, detail in (
        (
            profile.cpus_lock_restore_span,
            "cpus-lock-restore",
            "rt_cpus_lock_status_restore",
            "new",
            "restore-frame",
            "rt_cpus_lock_status_restore proving incoming thread ownership via CFI linkage",
        ),
        (
            profile.irq_switch_span,
            "irq-switch-dispatch",
            "rt_scheduler_do_irq_switch",
            "old",
            "epilogue-from",
            "rt_scheduler_do_irq_switch proving interrupted thread frame via CFI linkage",
        ),
        (
            profile.signal_check_span,
            "signal-check-running",
            "rt_signal_check",
            "new",
            "restore-frame",
            "rt_signal_check proving exit preamble linkage on the IRQ stack",
        ),
    ):
        if span is not None and span[0] <= pc < span[1]:
            return RiscvSchedulerStage(name, owner, seed, pc, function, detail)
    ranges = [
        (profile.switch_to_start, profile.switch_to_end, "rt_hw_context_switch_to"),
        (profile.switch_start, profile.switch_end, "rt_hw_context_switch"),
        (profile.exit_start, profile.exit_end, "rt_hw_context_switch_exit"),
        (profile.trap_start, profile.trap_end, "trap_entry"),
    ]
    if (
        profile.switch_interrupt_start is not None
        and profile.switch_interrupt_end is not None
    ):
        ranges.append(
            (
                profile.switch_interrupt_start,
                profile.switch_interrupt_end,
                "rt_hw_context_switch_interrupt",
            )
        )
    for start, end, name in ranges:
        if start <= pc < end:
            return f"scheduler-stage-ambiguous:{name}"
    return None


def riscv_pc_in_scheduler_symbol(elf: ElfImage | None, pc: int) -> bool:
    """Return True if ``pc`` lies in a known RISC-V switch or trap routine."""
    if elf is None:
        return False
    sym = elf.function_containing(pc)
    if sym is not None and sym.name in RISCV_SCHEDULER_SYMBOLS:
        return True
    trap_span = analyze_riscv_trap_profile(elf)
    return trap_span is not None and trap_span.entry <= pc < trap_span.exit_end
