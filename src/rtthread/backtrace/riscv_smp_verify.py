"""Pure compiled RT-Thread RISC-V SMP scheduler/trap sequence verification.

Verifies the ``RT_USING_SMP`` switch and trap assembly sequences and the
optional ``RT_USING_SIGNALS`` exit preamble from the loaded ELF without
performing any target reads.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.elf import ElfImage
from core.insn_riscv import (
    EvidenceError,
    riscv_frame_accesses,
    riscv_instruction_size,
    riscv_slot_map,
    riscv_stack_frame_size,
    riscv_store_completion_slots,
    riscv_written_register,
)

from ..stack_frame_profile import (
    riscv_control_flow_targets,
    riscv_decode_routine,
    riscv_fpu_save_prologue,
)

_FRAME_WORDS = 32
_CSR_MSTATUS = 0x300
_CSR_MEPC = 0x341
_CSR_MCAUSE = 0x342
_CSR_MTVAL = 0x343
_CSR_MHARTID = 0xF14


@dataclass(frozen=True)
class RiscvSchedulerStage:
    """One classified PC inside RT-Thread's RISC-V scheduler or trap code."""

    name: str
    owner: str
    seed: str
    pc: int
    function: str
    detail: str


def _insn_end(elf: ElfImage, last_pc: int) -> int:
    raw = elf.read_at(last_pc, 2)
    return last_pc + (riscv_instruction_size(raw) if raw is not None else 2)


def _expected_gpr_slots(word: int) -> dict[int, int]:
    return {
        1: word,
        **{reg: reg * word for reg in range(4, 32)},
    }


def _preserved_gpr_slots(word: int) -> dict[int, int]:
    return {
        1: word,
        4: 4 * word,
        8: 8 * word,
        9: 9 * word,
        **{reg: reg * word for reg in range(18, 28)},
    }


def verify_helper_span(elf: ElfImage, name: str) -> tuple[int, int] | None:
    """Resolve one bounded C helper function span from sized/adjacent symbols."""
    start = elf.symbol_address(name)
    if start is None:
        return None
    sized = [
        symbol
        for symbol in elf.symbols
        if symbol.name == name and symbol.start == start and 0 < symbol.size <= 4096
    ]
    if len(sized) == 1:
        end = sized[0].end
    else:
        end = min(
            (
                address
                for _name, address in elf.anchors
                if start < address <= start + 4096
            ),
            default=0,
        )
    if not 0 < end - start <= 4096:
        return None
    if not elf.is_code(start) or not elf.is_code(end - 1):
        return None
    return start, end


def _mv_reg(op: tuple, rd: int, rs: int) -> bool:
    return op in (("add", rd, 0, rs), ("addi", rd, rs, 0))


def _match_jump_len(
    code: dict[int, tuple],
    pcs: list[int],
    index: int,
    targets: dict[int, tuple[int, int]],
    expected: tuple[int, int],
) -> int:
    """Return the instruction count (1 or 2) of a matching jump at *index*."""
    if index >= len(pcs):
        return 0
    pc = pcs[index]
    if targets.get(pc) == expected:
        return 1
    if (
        index + 1 < len(pcs)
        and code[pc][0] == "auipc"
        and code[pcs[index + 1]][0] == "jalr"
        and targets.get(pcs[index + 1]) == expected
    ):
        return 2
    return 0


def _call_sites(
    elf: ElfImage, code: dict[int, tuple], target: int
) -> list[tuple[int, int]]:
    """Return ``(call_start_pc, return_pc)`` for calls to *target*."""
    pcs = sorted(code)
    targets = riscv_control_flow_targets(elf, code)
    sites: list[tuple[int, int]] = []
    for index, pc in enumerate(pcs):
        if targets.get(pc) != (1, target):
            continue
        if index + 1 >= len(pcs):
            return []
        start = pc
        if (
            code[pc][0] == "jalr"
            and index > 0
            and code[pcs[index - 1]][0] == "auipc"
            and code[pcs[index - 1]][1] == code[pc][2]
        ):
            start = pcs[index - 1]
        sites.append((start, pcs[index + 1]))
    return sites


def _match_load_symbol(
    elf: ElfImage,
    code: dict[int, tuple],
    pcs: list[int],
    index: int,
    reg: int,
    target: int,
) -> int:
    """Match a 1- or 2-instruction ``la reg, symbol`` sequence."""
    word = elf.pointer_size
    mask = (1 << (word * 8)) - 1
    if index >= len(pcs):
        return 0
    pc = pcs[index]
    op = code[pc]
    if op[0] == "addi" and op[1] == reg and op[2] == 3:
        gp = elf.symbol_address("__global_pointer$")
        if gp is not None and (gp + op[3]) & mask == target:
            return 1
    if (
        index + 1 < len(pcs)
        and op[0] == "auipc"
        and op[1] == reg
        and code[pcs[index + 1]][0] == "addi"
        and code[pcs[index + 1]][1:3] == (reg, reg)
        and (pc + op[2] + code[pcs[index + 1]][3]) & mask == target
    ):
        return 2
    return 0


def _match_li_value(
    code: dict[int, tuple],
    pcs: list[int],
    index: int,
    reg: int,
    mask: int,
) -> tuple[int, int] | None:
    """Match a 1- or 2-instruction ``li reg, value``; return ``(value, count)``."""
    if index >= len(pcs):
        return None
    op = code[pcs[index]]
    if op[0] == "addi" and op[1] == reg and op[2] == 0:
        return op[3] & mask, 1
    if op[0] == "lui" and op[1] == reg:
        value = op[2] & mask
        if (
            index + 1 < len(pcs)
            and code[pcs[index + 1]][0] == "addi"
            and code[pcs[index + 1]][1:3] == (reg, reg)
        ):
            return (op[2] + code[pcs[index + 1]][3]) & mask, 2
        return value, 1
    return None


def _match_per_hart_stack(
    elf: ElfImage,
    code: dict[int, tuple],
    pcs: list[int],
    index: int,
    stack_start: int,
) -> int | None:
    """Match the per-hart M-mode IRQ stack setup; return the next index."""
    mask = (1 << (elf.pointer_size * 8)) - 1
    if index >= len(pcs) or code[pcs[index]] != ("csrr", 5, _CSR_MHARTID):
        return None
    index += 1
    count = _match_load_symbol(elf, code, pcs, index, 2, stack_start)
    if not count:
        return None
    index += count
    if index >= len(pcs) or code[pcs[index]] != ("addi", 6, 5, 1):
        return None
    index += 1
    matched = _match_li_value(code, pcs, index, 7, mask)
    if matched is None:
        return None
    stack_size, count = matched
    if stack_size <= 0 or stack_size & 0xF:
        return None
    index += count
    if index >= len(pcs) or code[pcs[index]] != ("mul", 6, 6, 7):
        return None
    index += 1
    if index >= len(pcs) or code[pcs[index]] != ("add", 2, 2, 6):
        return None
    return index + 1


def _verify_switch_to_smp(
    elf: ElfImage, word: int, exit_start: int, restore_addr: int
) -> tuple[dict[int, tuple], int, int] | str:
    load_op = "ld" if word == 8 else "lw"
    try:
        insns = riscv_decode_routine(
            elf, "rt_hw_context_switch_to", terminal=("ret",), stop_at_tail=True
        )
    except EvidenceError:
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:decode"
    pcs = sorted(insns)
    if len(pcs) < 5:
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:length"
    if insns[pcs[0]] != (load_op, 2, 10, 0):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:entry"
    if not _mv_reg(insns[pcs[1]], 10, 11):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:sequence"
    targets = riscv_control_flow_targets(elf, insns)
    call_start = pcs[2]
    call_len = _match_jump_len(insns, pcs, 2, targets, (1, restore_addr))
    if not call_len:
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:restore-call"
    index = 2 + call_len
    if index >= len(pcs) or insns[pcs[index]] != (load_op, 10, 2, 2 * word):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-load"
    index += 1
    csr = insns[pcs[index]]
    if csr[0] != "csrw" or csr[1] != _CSR_MSTATUS or csr[2] != 10:
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:mstatus-csr"
    index += 1
    tail_len = _match_jump_len(insns, pcs, index, targets, (0, exit_start))
    if not tail_len or index + tail_len != len(pcs):
        return "scheduler-profile-mismatch:rt_hw_context_switch_to:tail"
    return insns, pcs[0], call_start


def _verify_context_switch_smp(
    elf: ElfImage, word: int, exit_start: int, restore_addr: int
) -> (
    tuple[
        dict[int, tuple],
        int,
        int,
        int,
        tuple[tuple[int, int, int], ...],
        int,
        int,
        int,
        int,
    ]
    | str
):
    load_op = "ld" if word == 8 else "lw"
    store_op = "sd" if word == 8 else "sw"
    try:
        insns = riscv_decode_routine(
            elf, "rt_hw_context_switch", terminal=("ret",), stop_at_tail=True
        )
    except EvidenceError:
        return "scheduler-profile-mismatch:rt_hw_context_switch:decode"
    pcs = sorted(insns)
    if len(pcs) < 10:
        return "scheduler-profile-mismatch:rt_hw_context_switch:length"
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
    targets = riscv_control_flow_targets(elf, insns)
    call_sites = _call_sites(elf, insns, restore_addr)
    if len(call_sites) != 1:
        return "scheduler-profile-mismatch:rt_hw_context_switch:restore-call"
    restore_call_pc, restore_return_pc = call_sites[0]
    if any(link == 1 and target != restore_addr for link, target in targets.values()):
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
    load_to_pc = next(
        (pc for pc, op in insns.items() if op == (load_op, 2, 11, 0)), None
    )
    if (
        store_from_pc is None
        or a0_clobber_pc is None
        or load_to_pc is None
        or not (store_from_pc < a0_clobber_pc < load_to_pc < restore_call_pc)
    ):
        return "scheduler-profile-mismatch:rt_hw_context_switch:sequence"
    load_index = pcs.index(load_to_pc)
    index = load_index + 1
    if index >= len(pcs) or not _mv_reg(insns[pcs[index]], 10, 12):
        return "scheduler-profile-mismatch:rt_hw_context_switch:sequence"
    index += 1
    if pcs[index] != restore_call_pc:
        return "scheduler-profile-mismatch:rt_hw_context_switch:sequence"
    return_index = pcs.index(restore_return_pc)
    tail_len = _match_jump_len(insns, pcs, return_index, targets, (0, exit_start))
    if not tail_len or return_index + tail_len != len(pcs):
        return "scheduler-profile-mismatch:rt_hw_context_switch:tail"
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
        restore_call_pc,
        restore_return_pc,
    )


def _verify_switch_interrupt_smp(
    elf: ElfImage, word: int, exit_start: int, restore_addr: int
) -> tuple[dict[int, tuple], int, int, int] | str:
    load_op = "ld" if word == 8 else "lw"
    store_op = "sd" if word == 8 else "sw"
    try:
        insns = riscv_decode_routine(
            elf,
            "rt_hw_context_switch_interrupt",
            terminal=("ret",),
            stop_at_tail=True,
        )
    except EvidenceError:
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:decode"
    pcs = sorted(insns)
    if len(pcs) < 4:
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:length"
    if insns[pcs[0]] != (store_op, 10, 11, 0):
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:store-from"
    if len(pcs) < 5 or insns[pcs[1]] != (load_op, 2, 12, 0):
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:load-to"
    if not _mv_reg(insns[pcs[2]], 10, 13):
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:sequence"
    targets = riscv_control_flow_targets(elf, insns)
    call_sites = _call_sites(elf, insns, restore_addr)
    if len(call_sites) != 1:
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:restore-call"
    call_pc, ret_pc = call_sites[0]
    if pcs[3] != call_pc:
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:restore-call"
    if any(link == 1 and target != restore_addr for link, target in targets.values()):
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:call"
    ret_index = pcs.index(ret_pc)
    tail_len = _match_jump_len(insns, pcs, ret_index, targets, (0, exit_start))
    if not tail_len or ret_index + tail_len != len(pcs):
        return "scheduler-profile-mismatch:rt_hw_context_switch_interrupt:tail"
    return insns, pcs[0], pcs[1], call_pc


def _verify_signal_preamble(
    elf: ElfImage, insns: dict[int, tuple], signal_addr: int
) -> tuple[int, int, int, int] | None:
    """Verify the SMP ``RT_USING_SIGNALS`` preamble; return PCs and epilogue index."""
    pcs = sorted(insns)
    stack_start = elf.symbol_address("__stack_start__")
    if len(pcs) < 3 or stack_start is None:
        return None
    if not _mv_reg(insns[pcs[0]], 10, 2):
        return None
    call_sites = _call_sites(elf, insns, signal_addr)
    if len(call_sites) != 1:
        return None
    call_pc, ret_pc = call_sites[0]
    call_index = pcs.index(call_pc)
    ret_index = pcs.index(ret_pc)
    after_stack = _match_per_hart_stack(elf, insns, pcs, 1, stack_start)
    if after_stack is None or after_stack != call_index:
        return None
    if not _mv_reg(insns[pcs[ret_index]], 2, 10):
        return None
    return pcs[0], call_pc, pcs[ret_index], ret_index + 1


def _verify_trap_smp(
    elf: ElfImage,
    word: int,
    exit_start: int,
    *,
    irq_switch_addr: int,
    enter_addr: int,
    handle_addr: int,
    leave_addr: int,
    stack_start: int,
) -> tuple[dict[str, object], tuple[int, ...]] | str:
    store_op = "sd" if word == 8 else "sw"
    try:
        insns = riscv_decode_routine(elf, "trap_entry", terminal=("mret",))
    except EvidenceError:
        return "scheduler-profile-mismatch:trap_entry:decode"
    pcs = sorted(insns)
    if len(pcs) < 12:
        return "scheduler-profile-mismatch:trap_entry:length"
    first = insns[pcs[0]]
    if first[0] != "addi" or first[1:3] != (2, 2) or first[3] >= 0:
        return "scheduler-profile-mismatch:trap_entry:entry"
    mv_s0_pc = next((pc for pc in pcs if _mv_reg(insns[pc], 8, 2)), None)
    if mv_s0_pc is None:
        return "scheduler-profile-mismatch:trap_entry:mv-s0"
    mv_sp_pc = next(
        (pc for pc in pcs if pc > mv_s0_pc and _mv_reg(insns[pc], 2, 8)), None
    )
    if mv_sp_pc is None:
        return "scheduler-profile-mismatch:trap_entry:mv-sp"
    pre_s0 = {pc: insns[pc] for pc in pcs if pc <= mv_s0_pc}
    prologue = riscv_fpu_save_prologue(pre_s0, word=word)
    if prologue is None:
        return "scheduler-profile-mismatch:trap_entry:fpu-stacking"
    trap_fpu_reg_size, trap_int_alloc_pc = prologue
    if trap_fpu_reg_size == 0:
        if first != ("addi", 2, 2, -_FRAME_WORDS * word):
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
    mepc_regs: set[int] = set()
    epc_store_pc: int | None = None
    for pc in sorted(pre_s0):
        op = pre_s0[pc]
        if op[0] == "csrr" and op[2] == _CSR_MEPC:
            mepc_regs.add(op[1])
        elif op[0] == store_op and op[1] in mepc_regs and op[2] == 2 and op[3] == 0:
            epc_store_pc = pc
        else:
            written = riscv_written_register(op)
            if written is not None:
                mepc_regs.discard(written)
    if epc_store_pc is None:
        return "scheduler-profile-mismatch:trap_entry:epc-policy"
    targets = riscv_control_flow_targets(elf, insns)
    index = pcs.index(mv_s0_pc) + 1
    after_stack = _match_per_hart_stack(elf, insns, pcs, index, stack_start)
    if after_stack is None:
        return "scheduler-profile-mismatch:trap_entry:irq-stack"
    index = after_stack
    call_len = _match_jump_len(insns, pcs, index, targets, (1, enter_addr))
    if not call_len:
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    call_start = pcs[index]
    index += call_len
    if index + 4 >= len(pcs):
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    expected_args = (
        ("csrr", 10, _CSR_MCAUSE),
        ("csrr", 11, _CSR_MTVAL),
        ("csrr", 12, _CSR_MEPC),
    )
    if any(
        insns[pcs[index + offset]] != op for offset, op in enumerate(expected_args)
    ) or not _mv_reg(insns[pcs[index + 3]], 13, 8):
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    index += 4
    call_len = _match_jump_len(insns, pcs, index, targets, (1, handle_addr))
    if not call_len:
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    index += call_len
    call_len = _match_jump_len(insns, pcs, index, targets, (1, leave_addr))
    if not call_len:
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    index += call_len
    if index >= len(pcs) or pcs[index] != mv_sp_pc:
        return "scheduler-profile-mismatch:trap_entry:dispatch"
    post = pcs[index + 1 :]
    if len(post) < 3 or not _mv_reg(insns[post[0]], 10, 8):
        return "scheduler-profile-mismatch:trap_entry:irq-switch"
    call_len = _match_jump_len(insns, post, 1, targets, (1, irq_switch_addr))
    if not call_len:
        return "scheduler-profile-mismatch:trap_entry:irq-switch"
    tail_index = 1 + call_len
    tail_len = _match_jump_len(insns, post, tail_index, targets, (0, exit_start))
    if not tail_len:
        return "scheduler-profile-mismatch:trap_entry:irq-switch"
    trap_irq_switch_call_pc = post[1]
    trap_irq_switch_return_pc = post[tail_index]
    tail_pc = post[-1]
    trap_tail_end = _insn_end(elf, tail_pc)
    spurious_start = elf.symbol_address("spurious_interrupt")
    spurious_end = spurious_start
    spurious_pcs: tuple[int, ...] = ()
    if spurious_start is not None:
        try:
            spurious_insns = riscv_decode_routine(
                elf, "spurious_interrupt", terminal=("mret",), stop_at_tail=True
            )
        except EvidenceError:
            return "scheduler-profile-mismatch:spurious_interrupt:decode"
        spcs = sorted(spurious_insns)
        stargets = riscv_control_flow_targets(elf, spurious_insns)
        tlen = _match_jump_len(spurious_insns, spcs, 0, stargets, (0, exit_start))
        if tlen != len(spcs):
            return "scheduler-profile-mismatch:spurious_interrupt:tail"
        spurious_end = _insn_end(elf, spcs[-1])
        spurious_pcs = tuple(spcs)
    info: dict[str, object] = {
        "trap_start": pcs[0],
        "trap_end": spurious_end if spurious_end is not None else trap_tail_end,
        "mv_s0_pc": mv_s0_pc,
        "call_start": call_start,
        "mv_sp_pc": mv_sp_pc,
        "epc_mode": "stacked-epc",
        "epc_store_pc": None,
        "store_from_pc": 0,
        "load_to_pc": 0,
        "spurious_pc": spurious_start,
        "spurious_end": spurious_end,
        "spurious_mret_pc": None,
        "trap_pcs": pcs,
        "spurious_pcs": spurious_pcs,
        "saved_slots": saved_slots,
        "trap_fpu_reg_size": trap_fpu_reg_size,
        "trap_int_alloc_pc": trap_int_alloc_pc,
        "trap_irq_switch_call_pc": trap_irq_switch_call_pc,
        "trap_irq_switch_return_pc": trap_irq_switch_return_pc,
        "trap_tail_end": trap_tail_end,
    }
    return info, tuple(pcs + list(spurious_pcs))


def _build_smp_stage_map(
    *,
    switch_to_insns: dict[int, tuple],
    switch_insns: dict[int, tuple],
    switch_load_to_pc: int,
    switch_fpu_limit: int | None,
    switch_interrupt_insns: dict[int, tuple],
    switch_interrupt_load_to_pc: int,
    exit_insns: dict[int, tuple],
    exit_pop_pc: int,
    exit_fpu_window: tuple[int, int] | None,
    has_signal_check: bool,
    signal_check_call_pc: int | None,
    signal_check_return_pc: int | None,
    trap_info: dict[str, object],
) -> dict[int, RiscvSchedulerStage]:
    stages: dict[int, RiscvSchedulerStage] = {}
    switch_to_entry = min(switch_to_insns)
    for pc in sorted(switch_to_insns):
        if pc == switch_to_entry:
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
                detail="rt_hw_context_switch entry on outgoing thread stack (selected CPU current_thread still outgoing)",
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
                detail="rt_hw_context_switch loaded incoming sp prior to rt_cpus_lock_status_restore",
            )
    for pc in sorted(switch_interrupt_insns):
        if pc <= switch_interrupt_load_to_pc:
            stages[pc] = RiscvSchedulerStage(
                name="switch-interrupt-before-load",
                owner="old",
                seed="epilogue-from",
                pc=pc,
                function="rt_hw_context_switch_interrupt",
                detail="rt_hw_context_switch_interrupt storing interrupted frame before loading incoming sp",
            )
        else:
            stages[pc] = RiscvSchedulerStage(
                name="switch-interrupt-sp-loaded",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="rt_hw_context_switch_interrupt",
                detail="rt_hw_context_switch_interrupt loaded incoming sp prior to rt_cpus_lock_status_restore",
            )
    for pc in sorted(exit_insns):
        if (
            has_signal_check
            and signal_check_call_pc is not None
            and pc <= signal_check_call_pc
        ):
            stages[pc] = RiscvSchedulerStage(
                name="signal-check-preamble",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="rt_hw_context_switch_exit",
                detail="rt_hw_context_switch_exit checking pending signals before restoring incoming context",
            )
        elif has_signal_check and pc == signal_check_return_pc:
            stages[pc] = RiscvSchedulerStage(
                name="signal-check-return",
                owner="new",
                seed="restore-frame",
                pc=pc,
                function="rt_hw_context_switch_exit",
                detail="rt_hw_context_switch_exit restoring frame returned by rt_signal_check",
            )
        elif (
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
        else:
            stages[pc] = RiscvSchedulerStage(
                name="trap-epilogue-irq-switch",
                owner="old",
                seed="epilogue-from",
                pc=pc,
                function="trap_entry",
                detail="trap_entry post-handler epilogue proving interrupted frame via s0 before IRQ scheduler dispatch",
            )
    for pc in trap_info["spurious_pcs"]:  # type: ignore[attr-defined]
        stages[pc] = RiscvSchedulerStage(
            name="restore-window",
            owner="new",
            seed="restore-frame:stacked-epc",
            pc=pc,
            function="spurious_interrupt",
            detail="spurious_interrupt restoring frame (stacked-epc)",
        )
    return stages
