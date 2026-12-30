"""RT-Thread saved-frame profile selection from ELF evidence."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal, TypeVar

from core.backtrace.unwind_riscv import RiscvTrapFrameLayout, RiscvTrapSpan
from core.elf import Cpu, ElfImage, cpu_of
from core.insn_arm import ArmInstruction, decode_arm
from core.insn_riscv import (
    EvidenceError,
    RiscvCodeParser,
    riscv_code_decoder,
    riscv_fp_frame_accesses,
    riscv_frame_accesses,
    riscv_initial_const_addrs,
    riscv_instruction_size,
    riscv_slot_map,
    riscv_stack_frame_size,
    riscv_update_const_addr,
)
from core.insn_thumb import ThumbInstruction, decode_thumb, resolved_literal
from core.stack_frame_parser import (
    SavedStackContext,
    StackContextSelection,
)

from .backtrace.unwind import (
    ARMV6M_INTEGER,
    ARMV7A_INTEGER,
    ARMV7A_LWP_INTEGER,
    ARMV7EM_FPU,
    ARMV7EM_INTEGER,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    RISCV32_FPU_D,
    RISCV32_FPU_S,
    RISCV32_INTEGER,
    RISCV64_FPU_D,
    RISCV64_FPU_S,
    RISCV64_INTEGER,
)

# --- Common -----------------------------------------------------------------


def select_context(elf: ElfImage) -> StackContextSelection:
    """Recognize ISA separately from layout proof and closed-loop verification."""
    cpu = cpu_of(elf)
    if cpu.reason != "ok":
        return StackContextSelection.from_cpu(cpu, None, cpu.reason)
    if cpu.family == "riscv":
        return _select_riscv_context(elf, cpu)
    return _select_arm_context(elf, cpu)


# --- RISC-V -----------------------------------------------------------------


_RISCV_FRAME_WORDS = 32
_RISCV_FPU_WIDTHS = (4, 8)
_CSR_MHARTID = 0xF14
_CSR_MSTATUS = 0x300
_CSR_MEPC = 0x341


def _riscv_smp_build(elf: ElfImage) -> bool | None:
    """Return UP/SMP mode, or ``None`` for a hybrid symbol combination."""
    lock = elf.symbol_address("rt_cpus_lock_status_restore") is not None
    irq_switch = elf.symbol_address("rt_scheduler_do_irq_switch") is not None
    signal = elf.symbol_address("rt_signal_check") is not None
    if lock and irq_switch:
        return True
    if lock or irq_switch or signal:
        return None
    return False


def riscv_decode_routine(
    elf: ElfImage,
    symbol: str,
    *,
    terminal: tuple[str, ...] = ("mret",),
    stop_at_tail: bool = True,
    max_instructions: int = 256,
) -> dict[int, tuple]:
    """Decode one routine from its symbol until a terminal control transfer.

    With *stop_at_tail*, decoding stops after an unconditional ``jal x0`` or
    ``jalr x0`` so trailing functions or padding are never decoded.  Raises
    :class:`EvidenceError` for a missing anchor, unknown encoding, or budget
    exhaustion.
    """
    start = elf.symbol_address(symbol)
    if start is None or elf.pointer_size not in (4, 8):
        raise EvidenceError("symbol unavailable")
    xlen = elf.pointer_size * 8
    result: dict[int, tuple] = {}
    pc = start
    while len(result) < max_instructions:
        raw = elf.read_at(pc, 2)
        if raw is None:
            raise EvidenceError("instruction unavailable")
        size = riscv_instruction_size(raw)
        word_raw = raw if size == 2 else elf.read_at(pc, 4)
        if word_raw is None:
            raise EvidenceError("instruction unavailable")
        op = riscv_code_decoder(int.from_bytes(word_raw, "little"), size, pc, xlen)
        result[pc] = op
        if op[0] in terminal:
            return result
        if stop_at_tail and op[0] in ("jal", "jalr") and op[1] == 0:
            return result
        pc += size
    raise EvidenceError("instruction budget exceeded")


def riscv_control_flow_targets(
    elf: ElfImage, code: dict[int, tuple]
) -> dict[int, tuple[int, int]]:
    """Map each ``jal``/``jalr`` PC to ``(link_register, target_or_zero)``.

    ``auipc`` + ``addi``/``lui``/``add`` constant tracking resolves direct
    tail/call sequences; an indirect target with no constant base maps to
    ``(link, 0)`` so callers cannot mistake it for a verified address.
    """
    xlen = elf.pointer_size * 8
    mask = (1 << xlen) - 1
    const_addrs = riscv_initial_const_addrs(elf)
    targets: dict[int, tuple[int, int]] = {}
    for pc in sorted(code):
        op = code[pc]
        if op[0] == "jal":
            targets[pc] = (op[1], op[2] & mask)
        elif op[0] == "jalr":
            target = (const_addrs[op[2]] + op[3]) & mask if op[2] in const_addrs else 0
            targets[pc] = (op[1], target)
        riscv_update_const_addr(op, pc, mask, const_addrs)
    return targets


def _riscv_strip_signal_preamble(
    elf: ElfImage, restore: dict[int, tuple]
) -> dict[int, tuple] | None:
    """Return *restore* without the verified SMP ``rt_signal_check`` preamble."""
    pcs = sorted(restore)
    if len(pcs) < 3 or restore[pcs[0]] not in (
        ("add", 10, 0, 2),
        ("addi", 10, 2, 0),
    ):
        return None
    signal_addr = elf.symbol_address("rt_signal_check")
    if signal_addr is None:
        return None
    targets = riscv_control_flow_targets(elf, restore)
    call_pcs = [pc for pc in pcs if targets.get(pc) == (1, signal_addr)]
    if len(call_pcs) != 1:
        return None
    call_pc = call_pcs[0]
    call_index = pcs.index(call_pc)
    call_start_index = call_index
    if (
        restore[call_pc][0] == "jalr"
        and call_index > 0
        and restore[pcs[call_index - 1]][0] == "auipc"
        and restore[pcs[call_index - 1]][1] == restore[call_pc][2]
    ):
        call_start_index -= 1
    next_index = call_index + 1
    if next_index >= len(pcs):
        return None
    next_pc = pcs[next_index]
    if restore[next_pc] not in (("add", 2, 0, 10), ("addi", 2, 10, 0)):
        return None
    preamble = [restore[pc] for pc in pcs[:call_start_index]]
    if not any(op == ("csrr", 5, _CSR_MHARTID) for op in preamble):
        return None
    return {pc: restore[pc] for pc in pcs[next_index + 1 :]}


def _riscv_fp_block_matches(
    interior: dict[int, tuple], *, width: int, operation: str
) -> bool:
    """Prove exactly 32 FP transfers of one width at ``0..31 * width(sp)``."""
    mnemonic = (
        ("fsw" if width == 4 else "fsd")
        if operation == "store"
        else ("flw" if width == 4 else "fld")
    )
    if len(interior) != _RISCV_FRAME_WORDS or any(
        op[0] != mnemonic or op[2] != 2 for op in interior.values()
    ):
        return False
    accesses = riscv_fp_frame_accesses(interior, operation, 2)
    return accesses == {index * width: {index} for index in range(_RISCV_FRAME_WORDS)}


def riscv_fpu_save_prologue(
    insns: dict[int, tuple], *, word: int
) -> tuple[int, int] | None:
    """Verify the optional FPU-first save block; return ``(fpu_reg_size, int_alloc_pc)``.

    Integer-only prologues return ``(0, entry_pc)`` and leave the 32-word
    integer frame-size check to the caller.  FPU prologues require an entry
    ``addi sp, sp, -32 * F`` (``F in (4, 8)``), all 32 ``fsw``/``fsd`` stores
    of ``f0..f31`` at ``0..31 * F(sp)``, and the immediately following
    ``addi sp, sp, -32 * W`` integer allocation.
    """
    pcs = sorted(insns)
    if not pcs:
        return None
    first = insns[pcs[0]]
    if first[0] != "addi" or first[1:3] != (2, 2) or first[3] >= 0:
        return None
    fp_stores = {
        pc for pc, op in insns.items() if op[0] in ("fsw", "fsd") and op[2] == 2
    }
    if not fp_stores:
        return 0, pcs[0]
    fpu_bytes = -first[3]
    if fpu_bytes % _RISCV_FRAME_WORDS:
        return None
    fpu_reg_size = fpu_bytes // _RISCV_FRAME_WORDS
    if fpu_reg_size not in _RISCV_FPU_WIDTHS:
        return None
    expected_int = ("addi", 2, 2, -_RISCV_FRAME_WORDS * word)
    int_alloc_pc = next((pc for pc in pcs[1:] if insns[pc] == expected_int), None)
    if int_alloc_pc is None:
        return None
    interior = {pc: insns[pc] for pc in pcs[1:] if pc < int_alloc_pc}
    if not _riscv_fp_block_matches(interior, width=fpu_reg_size, operation="store"):
        return None
    if any(pc > int_alloc_pc for pc in fp_stores):
        return None
    if any(
        pc not in (pcs[0], int_alloc_pc) and op[0] == "addi" and op[1:3] == (2, 2)
        for pc, op in insns.items()
    ):
        return None
    return fpu_reg_size, int_alloc_pc


def riscv_fpu_restore_epilogue(
    insns: dict[int, tuple], *, word: int
) -> tuple[int, int | None, int | None] | None:
    """Verify the optional FPU restore block; return ``(fpu_reg_size, int_pop_pc, fpu_pop_pc)``.

    Integer-only epilogues return ``(0, None, None)`` and leave the single
    32-word integer pop check to the caller.  FPU epilogues require the
    32-word integer pop, all 32 ``flw``/``fld`` loads of ``f0..f31`` at
    ``0..31 * F(sp)``, the matching ``addi sp, sp, +32 * F``, and ``mret``.
    """
    pcs = sorted(insns)
    if not pcs:
        return None
    fp_loads = {
        pc for pc, op in insns.items() if op[0] in ("flw", "fld") and op[2] == 2
    }
    if not fp_loads:
        return 0, None, None
    if len(pcs) < 35 or insns[pcs[-1]] != ("mret",):
        return None
    fpu_pop = insns[pcs[-2]]
    if fpu_pop[0] != "addi" or fpu_pop[1:3] != (2, 2):
        return None
    fpu_bytes = fpu_pop[3]
    if fpu_bytes % _RISCV_FRAME_WORDS:
        return None
    fpu_reg_size = fpu_bytes // _RISCV_FRAME_WORDS
    if fpu_reg_size not in _RISCV_FPU_WIDTHS:
        return None
    int_pop_pc = pcs[-35]
    if insns[int_pop_pc] != ("addi", 2, 2, _RISCV_FRAME_WORDS * word):
        return None
    interior = {pc: insns[pc] for pc in pcs[-34:-2]}
    if not _riscv_fp_block_matches(interior, width=fpu_reg_size, operation="load"):
        return None
    if any(pc < int_pop_pc for pc in fp_loads):
        return None
    if any(
        pc not in (int_pop_pc, pcs[-2]) and op[0] == "addi" and op[1:3] == (2, 2)
        for pc, op in insns.items()
    ):
        return None
    return fpu_reg_size, int_pop_pc, pcs[-2]


def _select_riscv_context(elf: ElfImage, cpu: Cpu) -> StackContextSelection:
    """Select and verify the RISC-V integer or FPU profile from compiled libcpu code."""
    context = _riscv_profile(cpu.isa)
    if context is None or not context.verified:
        return StackContextSelection.from_cpu(cpu, None, "unverified-port")
    fpu_reg_size = _riscv_verify_context_switch(elf)
    if fpu_reg_size is None:
        return StackContextSelection.from_cpu(
            cpu, None, "unrecognizable-stack-frame-layout"
        )
    if fpu_reg_size > 0:
        required = "d" if fpu_reg_size == 8 else "f"
        if required not in cpu.extensions:
            return StackContextSelection.from_cpu(
                cpu, None, "unsupported-extension-context"
            )
        fpu_context = _riscv_fpu_profile(cpu.isa, fpu_reg_size)
        if fpu_context is None or not fpu_context.verified:
            return StackContextSelection.from_cpu(cpu, None, "unverified-port")
        return StackContextSelection.from_cpu(
            cpu,
            fpu_context,
            "ok",
            (".riscv.attributes", "ELF e_flags", "compiled libcpu FPU save/restore"),
        )
    return StackContextSelection.from_cpu(
        cpu,
        context,
        "ok",
        (".riscv.attributes", "ELF e_flags", "compiled libcpu integer save/restore"),
    )


def _riscv_profile(isa: str | None) -> SavedStackContext | None:
    """Return the integer profile for one canonical RISC-V ISA."""
    return {
        "riscv32": RISCV32_INTEGER,
        "riscv64": RISCV64_INTEGER,
    }.get(isa or "")


def _riscv_fpu_profile(isa: str | None, reg_size: int) -> SavedStackContext | None:
    """Return the FPU saved-context profile for one ISA and FP register width."""
    return {
        ("riscv32", 4): RISCV32_FPU_S,
        ("riscv32", 8): RISCV32_FPU_D,
        ("riscv64", 4): RISCV64_FPU_S,
        ("riscv64", 8): RISCV64_FPU_D,
    }.get((isa or "", reg_size))


def _riscv_verify_context_switch(elf: ElfImage) -> int | None:
    """Compare context-switch frame effects and restore flow; return FP register width."""
    if elf.pointer_size not in (4, 8):
        return None
    smp = _riscv_smp_build(elf)
    if smp is None:
        return None
    word = elf.pointer_size
    try:
        switch_start = elf.symbol_address("rt_hw_context_switch")
        exit_address = elf.symbol_address("rt_hw_context_switch_exit")
        interrupt_address = elf.symbol_address("rt_hw_context_switch_interrupt")
        if smp:
            if (
                switch_start is None
                or exit_address is None
                or interrupt_address is None
                or not switch_start < interrupt_address < exit_address
            ):
                return None
            switch = RiscvCodeParser(
                elf, "rt_hw_context_switch", "rt_hw_context_switch_interrupt"
            ).instructions()
            restore_addr = elf.symbol_address("rt_cpus_lock_status_restore")
            switch_targets = riscv_control_flow_targets(elf, switch)
            if restore_addr is None or not any(
                target == (1, restore_addr) for target in switch_targets.values()
            ):
                return None
        else:
            switch = RiscvCodeParser(
                elf, "rt_hw_context_switch", "rt_hw_context_switch_exit"
            ).instructions()
        prologue = riscv_fpu_save_prologue(switch, word=word)
        if prologue is None:
            return None
        switch_fpu_reg_size, _switch_int_alloc_pc = prologue
        if switch_fpu_reg_size == 0 and riscv_stack_frame_size(switch) != 32 * word:
            return None
        saves = riscv_slot_map(riscv_frame_accesses(switch, "store", 2))
        expected_saves = {
            1: {word, 0},
            **{register: {register * word} for register in range(4, 32)},
        }
        if any(
            not offsets.issubset(saves.get(register, set()))
            for register, offsets in expected_saves.items()
        ):
            return None
        store, load = ("sd", "ld") if word == 8 else ("sw", "lw")
        old_sp = any(op == (store, 2, 10, 0) for op in switch.values())
        new_sp = {
            op[3]
            for op in switch.values()
            if op[0] == load and op[1] == 2 and op[2] == 11
        }
        # rt_hw_context_switch(from, to): the old SP is stored through a0 and
        # the next SP is loaded through a1; no current-thread symbol is read.
        if not old_sp or 0 not in new_sp:
            return None
        exit_address = elf.symbol_address("rt_hw_context_switch_exit")
        if exit_address is None or not any(
            op[0] == "jal" and op[1] == 0 and op[2] == exit_address
            for op in switch.values()
        ):
            return None
        restore = RiscvCodeParser(elf, "rt_hw_context_switch_exit").instructions(
            terminal=("mret",)
        )
        if smp and elf.symbol_address("rt_signal_check") is not None:
            stripped = _riscv_strip_signal_preamble(elf, restore)
            if stripped is None:
                return None
            restore = stripped
        elif smp and any(op[0] in ("jal", "jalr") for op in restore.values()):
            return None
        epilogue = riscv_fpu_restore_epilogue(restore, word=word)
        if epilogue is None:
            return None
        exit_fpu_reg_size, _exit_int_pop_pc, _exit_fpu_pop_pc = epilogue
        if exit_fpu_reg_size != switch_fpu_reg_size:
            return None
        loads = riscv_frame_accesses(restore, "load", 2)
        restored = riscv_slot_map(loads)
        # The restore path reloads LR from slot word; slot 0 is mepc and is
        # consumed by the csrw below, not written back to x1.
        restored_expected = {
            1: {word},
            **{register: {register * word} for register in range(4, 32)},
        }
        if any(
            not offsets.issubset(restored.get(register, set()))
            for register, offsets in restored_expected.items()
        ):
            return None
        # The restore path reads mepc from slot 0, then restores x1 from slot 8.
        pc_load = next(
            (
                op[1]
                for op in restore.values()
                if op[0] == load and op[2] == 2 and op[3] == 0
            ),
            None,
        )
        proven = (
            pc_load is not None
            and any(
                op[0] == "csrw" and op[1] == 0x341 and op[2] == pc_load
                for op in restore.values()
            )
            and any(op[0] == "mret" for op in restore.values())
            and any(op == ("addi", 2, 2, 32 * word) for op in restore.values())
        )
        return switch_fpu_reg_size if proven else None
    except (EvidenceError, StopIteration, ValueError, TypeError):
        return None


def analyze_riscv_trap_profile(elf: ElfImage) -> RiscvTrapSpan | None:
    """Extract a verified M-mode ``trap_entry`` span and epc policy for RT-Thread."""
    if elf.pointer_size not in (4, 8):
        return None
    smp = _riscv_smp_build(elf)
    if smp is None:
        return None
    switch_fpu_reg_size = _riscv_verify_context_switch(elf)
    if switch_fpu_reg_size is None:
        return None
    word = elf.pointer_size
    switch_fpu_bytes = _RISCV_FRAME_WORDS * switch_fpu_reg_size
    trap_start = elf.symbol_address("trap_entry")
    if trap_start is None:
        return None
    try:
        if smp:
            insns = riscv_decode_routine(elf, "trap_entry", terminal=("mret",))
        else:
            insns = RiscvCodeParser(elf, "trap_entry").instructions(terminal=("mret",))
    except (EvidenceError, ValueError, TypeError):
        return None
    pcs = sorted(insns)
    if len(pcs) < 4:
        return None
    mv_s0_pc = next(
        (pc for pc, op in insns.items() if op in (("add", 8, 0, 2), ("addi", 8, 2, 0))),
        None,
    )
    if mv_s0_pc is None:
        return None
    mv_sp_pc = next(
        (
            pc
            for pc, op in insns.items()
            if pc > mv_s0_pc and op in (("add", 2, 0, 8), ("addi", 2, 8, 0))
        ),
        None,
    )
    if mv_sp_pc is None:
        return None
    dispatch_jals = [
        pc for pc, op in insns.items() if mv_s0_pc < pc < mv_sp_pc and op[0] == "jal"
    ]
    if not dispatch_jals:
        return None

    pre_s0 = {pc: op for pc, op in insns.items() if pc <= mv_s0_pc}
    prologue = riscv_fpu_save_prologue(pre_s0, word=word)
    if prologue is None:
        return None
    trap_fpu_reg_size, _trap_int_alloc_pc = prologue
    trap_fpu_bytes = _RISCV_FRAME_WORDS * trap_fpu_reg_size
    if trap_fpu_bytes != switch_fpu_bytes:
        return None
    if trap_fpu_reg_size > 0:
        total_frame_bytes = 32 * word + trap_fpu_bytes
    else:
        frame_size = riscv_stack_frame_size(pre_s0)
        if frame_size is None or frame_size < 32 * word or frame_size % 16 != 0:
            return None
        total_frame_bytes = frame_size
    saves = riscv_slot_map(riscv_frame_accesses(pre_s0, "store", 2))
    expected_gprs: dict[int, int] = {
        1: word,
        **{reg: reg * word for reg in range(4, 32)},
    }
    if any(offset not in saves.get(reg, ()) for reg, offset in expected_gprs.items()):
        return None
    store_op = "sd" if word == 8 else "sw"
    if not any(
        op[0] == store_op and op[2] == 2 and op[3] == 2 * word for op in pre_s0.values()
    ):
        return None

    call_start = dispatch_jals[0]
    call_end = mv_sp_pc
    if smp:
        exit_start = elf.symbol_address("rt_hw_context_switch_exit")
        irq_switch_addr = elf.symbol_address("rt_scheduler_do_irq_switch")
        targets = riscv_control_flow_targets(elf, insns)
        post = pcs[pcs.index(mv_sp_pc) + 1 :]

        def _match_jump(index: int, expected: tuple[int, int]) -> int:
            pc = post[index]
            if targets.get(pc) == expected:
                return 1
            if (
                index + 1 < len(post)
                and insns[pc][0] == "auipc"
                and targets.get(post[index + 1]) == expected
            ):
                return 2
            return 0

        assert exit_start is not None and irq_switch_addr is not None
        if len(post) < 3 or insns[post[0]] not in (
            ("add", 10, 0, 8),
            ("addi", 10, 8, 0),
        ):
            return None
        call_len = _match_jump(1, (1, irq_switch_addr))
        tail_len = _match_jump(1 + call_len, (0, exit_start)) if call_len else 0
        if not call_len or not tail_len:
            return None
        exit_end = post[-1] + (2 if insns[post[-1]][0] == "jalr" else 4)
    else:
        spurious_pc = elf.symbol_address("spurious_interrupt")
        exit_end = (
            spurious_pc
            if spurious_pc is not None and spurious_pc > pcs[-1]
            else pcs[-1] + 4
        )

    def _stores_mepc_at_zero(window: dict[int, tuple[object, ...]]) -> bool:
        mepc_regs = {
            op[1] for op in window.values() if op[0] == "csrr" and op[2] == 0x341
        }
        return bool(
            mepc_regs
            and any(
                op[0] == store_op and op[1] in mepc_regs and op[2] == 2 and op[3] == 0
                for op in window.values()
            )
        )

    pre_call = {pc: op for pc, op in insns.items() if pc < call_start}
    post_call = {pc: op for pc, op in insns.items() if pc >= call_end}
    if _stores_mepc_at_zero(pre_call):
        epc_offset: int | None = 0
    elif smp:
        return None
    elif _stores_mepc_at_zero(post_call):
        epc_offset = None
    else:
        return None

    mstatus_regs = {
        op[1] for op in pre_s0.values() if op[0] == "csrr" and op[2] == 0x300
    }
    mstatus_offset = (
        2 * word
        if mstatus_regs
        and any(
            op[0] == store_op
            and op[1] in mstatus_regs
            and op[2] == 2
            and op[3] == 2 * word
            for op in pre_s0.values()
        )
        else None
    )

    layout = RiscvTrapFrameLayout(
        frame_bytes=32 * word,
        total_frame_bytes=total_frame_bytes,
        reg_offsets=expected_gprs,
        epc_offset=epc_offset,
        mstatus_offset=mstatus_offset,
        epc_sync_addend=0,
        frame_pointer_register=8,
    )
    epc_tag = "epc=stacked" if epc_offset is not None else "epc=deferred-mepc"
    return RiscvTrapSpan(
        entry=trap_start,
        save_complete=call_start,
        call_start=call_start,
        call_end=call_end,
        exit_end=exit_end,
        layout=layout,
        refused_spans=(
            (pcs[1], call_start, "exception-frame-incomplete"),
            (call_end, exit_end, "scheduler-transition-unproven"),
        ),
        evidence=(
            f"trap=trap_entry@{trap_start:#x}",
            f"dispatch={call_start:#x}..{call_end:#x}",
            epc_tag,
        ),
    )


# --- Arm --------------------------------------------------------------------


def _select_arm_context(elf: ElfImage, cpu: Cpu) -> StackContextSelection:
    """Select an integer Arm profile only with matching compiled port evidence."""
    isa = cpu.isa
    if isa is None:
        return StackContextSelection.from_cpu(cpu, None, "unverified-port")
    if isa == "armv7e-m":
        if _armv7em_fpu_verify_context(elf):
            return StackContextSelection.from_cpu(
                cpu,
                ARMV7EM_INTEGER,
                "ok",
                (".ARM.attributes", "compiled libcpu FPU save/restore"),
                alt_context=ARMV7EM_FPU,
            )
        if cpu.abi == "aapcs32-vfp":
            return StackContextSelection.from_cpu(
                cpu, None, "unrecognizable-stack-frame-layout", ("aapcs32-vfp ABI",)
            )
    if isa == "armv7-m" and cpu.abi == "aapcs32-vfp":
        return StackContextSelection.from_cpu(
            cpu, None, "unsupported-extension-context", ("aapcs32-vfp ABI",)
        )
    if isa == "armv8-m.mainline":
        if _armv8m_mainline_fpu_verify_context(elf):
            return StackContextSelection.from_cpu(
                cpu,
                ARMV8M_MAINLINE_INTEGER,
                "ok",
                (".ARM.attributes", "compiled libcpu FPU save/restore"),
                alt_context=ARMV8M_MAINLINE_FPU,
            )
        if cpu.abi == "aapcs32-vfp":
            return StackContextSelection.from_cpu(
                cpu, None, "unrecognizable-stack-frame-layout", ("aapcs32-vfp ABI",)
            )
    if isa == "armv7-a":
        variant = _armv7a_context_variant(elf)
        if variant == "lwp":
            return StackContextSelection.from_cpu(
                cpu,
                ARMV7A_LWP_INTEGER,
                "ok",
                (".ARM.attributes", "compiled libcpu save/restore (LWP)"),
            )
        if variant == "plain":
            return StackContextSelection.from_cpu(
                cpu,
                ARMV7A_INTEGER,
                "ok",
                (".ARM.attributes", "compiled libcpu save/restore"),
            )
        return StackContextSelection.from_cpu(
            cpu, None, "unrecognizable-stack-frame-layout"
        )
    context = {
        "armv6-m": ARMV6M_INTEGER,
        "armv7-m": ARMV7M_INTEGER,
        "armv7e-m": ARMV7M_INTEGER,
        "armv8-m.mainline": ARMV8M_MAINLINE_INTEGER,
    }.get(isa)
    if context is None or not context.verified:
        return StackContextSelection.from_cpu(cpu, None, "unverified-port")
    matcher = {
        "armv6-m": _armv6m_verify_context,
        "armv7-m": _armv7m_verify_context,
        "armv7e-m": _armv7m_verify_context,
        "armv8-m.mainline": _armv8m_mainline_verify_context,
    }[isa]
    proven = matcher(elf)
    if not proven:
        return StackContextSelection.from_cpu(
            cpu, None, "unrecognizable-stack-frame-layout"
        )
    return StackContextSelection.from_cpu(
        cpu,
        context,
        "ok",
        (".ARM.attributes", "compiled libcpu save/restore/initial context"),
    )


def _armv8m_mainline_fpu_verify_context(elf: ElfImage) -> bool:
    """Prove the FPU Armv8-M Mainline frame, PSP switch and symbol presence."""
    if elf.symbol_address("rt_hw_stack_init") is None:
        return False
    request = _port_instructions(
        elf, "rt_hw_context_switch", "PendSV_Handler", decode_thumb
    )
    pend = _port_instructions(
        elf, "PendSV_Handler", "rt_hw_context_switch_to", decode_thumb
    )
    if request is None or pend is None:
        return False
    save = (
        ("mrs", {"rd": 1, "sysm": 9}),
        ("tst_imm", {"rn": 14, "imm": 16}),
        ("it", {"firstcond": 0, "mask": 8}),
        ("vstmdb", {"rn": 1, "first": 8, "count": 8}),
        ("stmdb", {"rn": 1, "wback": True, "reglist": 0xFF0}),
        ("ldr_literal", {"rt": 2}),
        ("ldr_imm", {"rt": 2, "rn": 2, "imm": 0}),
        ("mov", {"rd": 3, "rm": 14}),
        ("mrs", {"rd": 4, "sysm": 11}),
        ("mrs", {"rd": 5, "sysm": 20}),
        ("stmdb", {"rn": 1, "wback": True, "reglist": 0x3C}),
        ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
        ("str_imm", {"rt": 1, "rn": 0, "imm": 0}),
    )
    restore = (
        ("ldmia", {"rn": 1, "wback": True, "reglist": 0xFF0}),
        ("tst_imm", {"rn": 14, "imm": 16}),
        ("it", {"firstcond": 0, "mask": 8}),
        ("vldmia", {"rn": 1, "first": 8, "count": 8}),
        ("msr", {"rn": 1, "sysm": 9}),
    )
    saved = _instruction_sequence(pend, save)
    restored = _instruction_sequence(pend, restore)
    if saved is None or restored is None:
        return False
    tz = elf.symbol_address("rt_trustzone_current_context")
    if tz is None or any(
        not isinstance(instruction, ThumbInstruction)
        or resolved_literal(elf, instruction) != tz
        for instruction in (saved[5],)
    ):
        return False
    return any(instruction.mnemonic == "str_imm" for instruction in request)


def _code_span(
    elf: ElfImage, name: str, end_name: str | None = None
) -> tuple[int, int] | None:
    """Resolve a bounded executable span using unique named ELF symbols.

    A unique sized function symbol bounds the span to its own bytes so section
    reordering under ``-ffunction-sections`` never decodes an intervening
    function; adjacent assembly labels keep the boundary-symbol fallback.
    """
    start = elf.symbol_address(name)
    if start is None:
        return None
    sized = [
        symbol
        for symbol in elf.symbols
        if symbol.name == name and symbol.start == start and 0 < symbol.size <= 1024
    ]
    if len(sized) == 1:
        end = sized[0].end
    else:
        end = elf.symbol_address(end_name) if end_name is not None else None
    if end is None or not 0 < end - start <= 1024:
        return None
    if not elf.is_code(start) or not elf.is_code(end - 1):
        return None
    return start, end


_MAX_PORT_INSTRUCTIONS = 256
_M_PROFILE_CORE = 0xFF0
_M_PROFILE_LOW = 0xF0
_PSP_SYSM = 9

_PortInstruction = ThumbInstruction | ArmInstruction
_InsnT = TypeVar("_InsnT", ThumbInstruction, ArmInstruction)
_PortDecoder = Callable[[ElfImage, int, int], _InsnT | str]


def _is_return(instruction: _PortInstruction) -> bool:
    if instruction.mnemonic == "bx":
        return instruction.operands.get("rm") == 14
    if instruction.mnemonic == "pop":
        return bool(int(instruction.operands.get("reglist", 0)) & 0x100)
    return False


def _port_instructions(
    elf: ElfImage,
    name: str,
    end_name: str | None,
    decoder: _PortDecoder[_InsnT],
    *,
    stop_at_return: bool = False,
) -> tuple[_InsnT, ...] | None:
    """Decode one bounded port function, refusing unknown or unreadable bytes."""
    span = _code_span(elf, name, end_name)
    if span is None or elf.endian != "little":
        return None
    instructions: list[_InsnT] = []
    address = span[0]
    while address < span[1]:
        if len(instructions) >= _MAX_PORT_INSTRUCTIONS:
            return None
        decoded = decoder(elf, address, span[1])
        if isinstance(decoded, str) or decoded.mnemonic == "other":
            return None
        instructions.append(decoded)
        if stop_at_return and _is_return(decoded):
            return tuple(instructions)
        address += decoded.size
    if stop_at_return or address != span[1] or not instructions:
        return None
    return tuple(instructions)


def _reglists(
    instructions: tuple[_PortInstruction, ...], mnemonics: tuple[str, ...]
) -> list[int]:
    return [
        int(instruction.operands["reglist"])
        for instruction in instructions
        if instruction.mnemonic in mnemonics
        and isinstance(instruction.operands.get("reglist"), int)
    ]


def _operand(instruction: _PortInstruction, name: str) -> int | None:
    value = instruction.operands.get(name)
    return int(value) if isinstance(value, int) else None


def _armv7m_psp_geometry(pend: tuple[ThumbInstruction, ...]) -> bool:
    """Prove one writeback transfer in each direction for the basic PSP frame."""
    reads = [
        (i, insn.operands.get("rd"))
        for i, insn in enumerate(pend)
        if insn.mnemonic == "mrs" and insn.operands.get("sysm") == _PSP_SYSM
    ]
    writes = [
        (i, insn.operands.get("rn"))
        for i, insn in enumerate(pend)
        if insn.mnemonic == "msr" and insn.operands.get("sysm") == _PSP_SYSM
    ]
    if len(reads) != 1 or len(writes) != 1:
        return False
    ((read_index, saved),), ((write_index, restored),) = reads, writes
    if saved is None or restored is None:
        return False

    transfers = [
        (
            i,
            insn.mnemonic,
            insn.operands.get("rn"),
            insn.operands.get("reglist"),
            insn.operands.get("wback"),
        )
        for i, insn in enumerate(pend)
        if insn.operands.get("rn") in (saved, restored)
        and insn.mnemonic.startswith(("stm", "ldm", "vstm", "vldm"))
    ]
    if (
        transfers
        != [
            (read_index + 1, "stmdb", saved, _M_PROFILE_CORE, True),
            (write_index - 1, "ldmia", restored, _M_PROFILE_CORE, True),
        ]
        or write_index <= read_index + 3
    ):
        return False
    load = pend[write_index - 2]
    if (
        load.mnemonic != "ldr_imm"
        or load.operands.get("rt") != restored
        or load.operands.get("imm") != 0
    ):
        return False
    if any(
        (
            insn.operands.get("rn") in (saved, restored)
            and insn.mnemonic.endswith(("_pre", "_post"))
        )
        or (
            insn.operands.get("rd") in (saved, restored)
            and insn.mnemonic.startswith(("add", "sub"))
        )
        for insn in pend
    ):
        return False
    for insn in pend[read_index + 2 : write_index - 2]:
        ops = insn.operands
        if (
            insn.mnemonic == "str_imm"
            and ops.get("rt") == saved
            and ops.get("imm") == 0
        ):
            return ops.get("rn") != saved
        if ops.get("rd") == saved or (
            insn.mnemonic.startswith("ldr") and ops.get("rt") == saved
        ):
            return False
    return False


def _m_profile_verify_context(elf: ElfImage, isa: str) -> bool:
    """Prove the compiled PendSV save/restore, PSP switch and symbol presence."""
    if elf.symbol_address("rt_hw_stack_init") is None:
        return False
    request = _port_instructions(
        elf, "rt_hw_context_switch", "PendSV_Handler", decode_thumb
    )
    pend = _port_instructions(
        elf, "PendSV_Handler", "rt_hw_context_switch_to", decode_thumb
    )
    if (
        request is None
        or pend is None
        or not any(insn.mnemonic == "str_imm" for insn in request)
    ):
        return False
    if isa == "armv7-m":
        return _armv7m_psp_geometry(pend)
    psp_registers = {
        _operand(instruction, "rd")
        for instruction in pend
        if instruction.mnemonic == "mrs"
        and instruction.operands.get("sysm") == _PSP_SYSM
    }
    psp_registers.discard(None)
    if not psp_registers or not any(
        instruction.mnemonic == "msr" and instruction.operands.get("sysm") == _PSP_SYSM
        for instruction in pend
    ):
        return False
    saves = _reglists(pend, ("stmdb", "stmia", "stm"))
    restores = _reglists(pend, ("ldmia", "ldmdb", "ldm"))
    if saves.count(_M_PROFILE_LOW) < 2 or restores.count(_M_PROFILE_LOW) < 2:
        return False
    high_moves = sum(
        1
        for instruction in pend
        if instruction.mnemonic == "mov"
        and _operand(instruction, "rd") in (4, 5, 6, 7)
        and _operand(instruction, "rm") in (8, 9, 10, 11)
    )
    if high_moves < 4:
        return False
    # rt_thread::sp is written once through a PSP-derived register.
    return any(
        instruction.mnemonic == "str_imm"
        and instruction.operands.get("rt") in psp_registers
        and instruction.operands.get("imm") == 0
        for instruction in pend
    )


def _armv7m_verify_context(elf: ElfImage) -> bool:
    """Prove the Armv7-M integer PendSV, switch request and initializer paths."""
    return _m_profile_verify_context(elf, "armv7-m")


def _armv7em_fpu_verify_context(elf: ElfImage) -> bool:
    """Prove the FPU Armv7E-M frame, PSP switch and symbol presence."""
    if elf.symbol_address("rt_hw_stack_init") is None:
        return False
    request = _port_instructions(
        elf, "rt_hw_context_switch", "PendSV_Handler", decode_thumb
    )
    pend = _port_instructions(
        elf, "PendSV_Handler", "rt_hw_context_switch_to", decode_thumb
    )
    if request is None or pend is None:
        return False
    save = (
        ("mrs", {"rd": 1, "sysm": 9}),
        ("tst_imm", {"rn": 14, "imm": 16}),
        ("it", {"firstcond": 0, "mask": 8}),
        ("vstmdb", {"rn": 1, "first": 8, "count": 8}),
        ("stmdb", {"rn": 1, "wback": True, "reglist": 0xFF0}),
        ("mov_imm", {"rd": 4, "imm": 0}),
        ("tst_imm", {"rn": 14, "imm": 16}),
        ("it", {"firstcond": 0, "mask": 8}),
        ("mov_imm", {"rd": 4, "imm": 1}),
        ("str_pre", {"rn": 1, "rt": 4, "imm": -4}),
        ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
        ("str_imm", {"rt": 1, "rn": 0, "imm": 0}),
    )
    restore = (
        ("ldmia", {"rn": 1, "wback": True, "reglist": 0x8}),
        ("ldmia", {"rn": 1, "wback": True, "reglist": 0xFF0}),
        ("cmp", {"rn": 3, "imm": 0}),
        ("it", {"firstcond": 1, "mask": 8}),
        ("vldmia", {"rn": 1, "first": 8, "count": 8}),
        ("msr", {"rn": 1, "sysm": 9}),
    )
    fixup = (
        ("orr_imm", {"rd": 14, "rn": 14, "imm": 16}),
        ("cmp", {"rn": 3, "imm": 0}),
        ("it", {"firstcond": 1, "mask": 8}),
    )
    if (
        _instruction_sequence(pend, save) is None
        or _instruction_sequence(pend, restore) is None
        or _instruction_sequence(pend, fixup) is None
    ):
        return False
    return any(instruction.mnemonic == "str_imm" for instruction in request)


def _armv8m_mainline_verify_context(elf: ElfImage) -> bool:
    """Prove the integer Armv8-M Mainline frame, PSP switch and symbol presence."""
    if elf.symbol_address("rt_hw_stack_init") is None:
        return False
    request = _port_instructions(
        elf, "rt_hw_context_switch", "PendSV_Handler", decode_thumb
    )
    pend = _port_instructions(
        elf, "PendSV_Handler", "rt_hw_context_switch_to", decode_thumb
    )
    if request is None or pend is None:
        return False
    save = (
        ("mrs", {"rd": 1, "sysm": 9}),
        ("stmdb", {"rn": 1, "wback": True, "reglist": 0xFF0}),
        ("ldr_literal", {"rt": 2}),
        ("ldr_imm", {"rt": 2, "rn": 2, "imm": 0}),
        ("mov", {"rd": 3, "rm": 14}),
        ("mrs", {"rd": 4, "sysm": 11}),
        ("mrs", {"rd": 5, "sysm": 20}),
        ("stmdb", {"rn": 1, "wback": True, "reglist": 0x3C}),
        ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
        ("str_imm", {"rt": 1, "rn": 0, "imm": 0}),
    )
    restore = (
        ("ldmia", {"rn": 1, "wback": True, "reglist": 0x3C}),
        ("msr", {"rn": 4, "sysm": 11}),
        ("msr", {"rn": 5, "sysm": 20}),
        ("mov", {"rd": 14, "rm": 3}),
        ("ldr_literal", {"rt": 6}),
        ("str_imm", {"rt": 2, "rn": 6, "imm": 0}),
    )
    tail = (
        ("ldmia", {"rn": 1, "wback": True, "reglist": 0xFF0}),
        ("msr", {"rn": 1, "sysm": 9}),
    )
    saved = _instruction_sequence(pend, save)
    restored = _instruction_sequence(pend, restore)
    if saved is None or restored is None or _instruction_sequence(pend, tail) is None:
        return False
    tz = elf.symbol_address("rt_trustzone_current_context")
    if tz is None or any(
        not isinstance(instruction, ThumbInstruction)
        or resolved_literal(elf, instruction) != tz
        for instruction in (saved[2], restored[4])
    ):
        return False
    return any(instruction.mnemonic == "str_imm" for instruction in request)


def _instruction_sequence(
    instructions: tuple[_PortInstruction, ...],
    expected: tuple[tuple[str, Mapping[str, int | bool]], ...],
) -> tuple[_PortInstruction, ...] | None:
    """Find a contiguous decoded layout effect, without link-address matching."""
    for offset in range(len(instructions) - len(expected) + 1):
        candidate = instructions[offset : offset + len(expected)]
        if all(
            instruction.mnemonic == mnemonic
            and all(
                instruction.operands.get(key) == value
                for key, value in operands.items()
            )
            for instruction, (mnemonic, operands) in zip(
                candidate, expected, strict=True
            )
        ):
            return candidate
    return None


def _armv6m_verify_context(elf: ElfImage) -> bool:
    """Prove Thumb-1 low/high-register saves and a basic Thread/PSP return."""
    return _m_profile_verify_context(elf, "armv6-m")


_A32_LWP_HEADER = 8
_A32_LR_BITMAP = 0x4000
_A32_CORE_BITMAP = 0x5FFF


def _armv7a_context_variant(elf: ElfImage) -> Literal["lwp", "plain"] | None:
    """Prove the Armv7-A integer port layout (72B LWP vs. 64B plain) from save code."""
    if elf.symbol_address("rt_hw_stack_init") is None:
        return None
    switch = _port_instructions(
        elf, "rt_hw_context_switch", "rt_hw_context_switch_interrupt", decode_arm
    )
    if switch is None:
        return None
    if any(
        instruction.mnemonic == "sub"
        and instruction.operands.get("rn") == 13
        and instruction.operands.get("rd") != 13
        for instruction in switch
    ):
        return None
    # rt_hw_context_switch(from=r0, to=r1) stores the old SP through r0 and
    # loads the new SP through r1 at offset zero of the thread control block.
    if not any(
        instruction.mnemonic == "str"
        and instruction.operands.get("rd") == 13
        and instruction.operands.get("rn") == 0
        and instruction.operands.get("offset") == 0
        for instruction in switch
    ) or not any(
        instruction.mnemonic == "ldr"
        and instruction.operands.get("rd") == 13
        and instruction.operands.get("rn") == 1
        and instruction.operands.get("offset") == 0
        for instruction in switch
    ):
        return None
    saves = _reglists(switch, ("stmdb", "stm"))
    if _A32_LR_BITMAP not in saves or _A32_CORE_BITMAP not in saves:
        return None
    if not any(
        instruction.mnemonic == "mrs" and instruction.operands.get("psr") == "cpsr"
        for instruction in switch
    ):
        return None
    sp_subs = [
        instruction.operands.get("immediate")
        for instruction in switch
        if instruction.mnemonic == "sub"
        and instruction.operands.get("rd") == 13
        and instruction.operands.get("rn") == 13
    ]
    has_user_bank = any(
        instruction.mnemonic in ("stmdb", "stm")
        and instruction.operands.get("user_bank")
        for instruction in switch
    )
    if sp_subs == [_A32_LWP_HEADER]:
        return "lwp"
    if not sp_subs and not has_user_bank:
        return "plain"
    return None


def _armv7a_verify_context(elf: ElfImage) -> bool:
    """Prove the integer LWP-header port from decoded save/restore effects."""
    return _armv7a_context_variant(elf) == "lwp"


@dataclass(frozen=True)
class HardFaultTrampolineProfile:
    """Verified instruction boundaries and PSP software-frame geometry for ``HardFault_Handler``."""

    start: int
    end: int
    msr_psp_after_pc: int
    push_lr_after_pc: int
    pop_lr_after_pc: int
    software_bytes: int
    r4_offset: int


def analyze_hardfault_trampoline(elf: ElfImage) -> HardFaultTrampolineProfile | None:
    """Decode RT-Thread's ARM M-profile ``HardFault_Handler`` assembly trampoline."""
    start = elf.symbol_address("HardFault_Handler")
    if start is None or elf.endian != "little" or not elf.is_code(start):
        return None
    limit = start + 128
    address = start
    instructions: list[ThumbInstruction] = []
    while address < limit and elf.is_code(address):
        decoded = decode_thumb(elf, address, limit)
        if isinstance(decoded, str) or decoded.mnemonic == "other":
            return None
        instructions.append(decoded)
        address += decoded.size
        if decoded.mnemonic == "bx" and decoded.operands.get("rm") == 14:
            break
    else:
        return None
    saw_mrs_psp = False
    r4_pushed = False
    software_bytes = 0
    r4_offset = 0
    last_r0_store_rt: int | None = None
    msr_psp_after_pc: int | None = None
    push_lr_after_pc: int | None = None
    saw_call = False
    pop_lr_after_pc: int | None = None
    for instruction in instructions:
        mnemonic = instruction.mnemonic
        operands = instruction.operands
        if (
            mnemonic == "mrs"
            and operands.get("rd") == 0
            and operands.get("sysm") == _PSP_SYSM
        ):
            saw_mrs_psp = True
        elif saw_mrs_psp and msr_psp_after_pc is None:
            if (
                mnemonic == "stmdb"
                and operands.get("rn") == 0
                and operands.get("wback") is True
            ):
                reglist = int(operands.get("reglist", 0))
                size = reglist.bit_count() * 4
                software_bytes += size
                if reglist == _M_PROFILE_CORE:
                    r4_pushed = True
                    r4_offset = 0
                elif r4_pushed:
                    r4_offset += size
            elif (
                mnemonic == "str_pre"
                and operands.get("rn") == 0
                and operands.get("imm") == -4
            ):
                software_bytes += 4
                if r4_pushed:
                    r4_offset += 4
                last_r0_store_rt = _operand(instruction, "rt")
            elif (
                mnemonic == "msr"
                and operands.get("rn") == 0
                and operands.get("sysm") == _PSP_SYSM
            ):
                if not r4_pushed or last_r0_store_rt != 14 or software_bytes < 36:
                    return None
                msr_psp_after_pc = instruction.address + instruction.size
        elif msr_psp_after_pc is not None:
            if (
                mnemonic == "push"
                and operands.get("reglist") == 0x100
                and push_lr_after_pc is None
            ):
                push_lr_after_pc = instruction.address + instruction.size
            elif mnemonic == "bl" and push_lr_after_pc is not None:
                saw_call = True
            elif (
                mnemonic == "ldr_post"
                and operands.get("rn") == 13
                and operands.get("rt") == 14
                and operands.get("imm") == 4
                and saw_call
                and pop_lr_after_pc is None
            ):
                pop_lr_after_pc = instruction.address + instruction.size
    if (
        msr_psp_after_pc is None
        or push_lr_after_pc is None
        or not saw_call
        or pop_lr_after_pc is None
        or not (msr_psp_after_pc <= push_lr_after_pc < pop_lr_after_pc <= address)
    ):
        return None
    return HardFaultTrampolineProfile(
        start=start,
        end=address,
        msr_psp_after_pc=msr_psp_after_pc,
        push_lr_after_pc=push_lr_after_pc,
        pop_lr_after_pc=pop_lr_after_pc,
        software_bytes=software_bytes,
        r4_offset=r4_offset,
    )
