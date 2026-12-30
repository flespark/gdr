"""Shared and SMP RISC-V scheduler/trap-stage seed helpers for RT-Thread (pure).

Holds the shared saved-context decoders plus RT-Thread ``RT_USING_SMP`` stage
seeding (deferred per-hart ``current_thread`` ownership, CFI linkage into C
helpers, and controlled ``_signal_entry`` frames). The UP scheduler seed driver
lives in :mod:`rtthread.backtrace.scheduler_seed_riscv`.
"""

from __future__ import annotations

from collections.abc import Mapping

from core.backtrace.scheduler_seed import (
    SchedulerSeed,
    frame_in_bounds,
)
from core.backtrace.unwind import SeedFrame, UnwindMetadata
from core.backtrace.unwind_riscv import (
    MSTATUS_MPP_MACHINE,
    MSTATUS_MPP_MASK,
    RiscvSnapshot,
    riscv_exception_guard,
    riscv_fault_precision,
    u_xlen_mask,
)
from core.elf import RISCV_CONVENTION, Endian, Reader
from core.stack_frame_parser import (
    SavedStackContext,
    decode_profile_slots,
    read_slot,
)

from .riscv_scheduler_switch import (
    RiscvSchedulerProfile,
    RiscvSchedulerStage,
)
from .unwind import decode_saved_context

_REQUIRED_RISCV_LIVE_REGS = frozenset(
    reg for reg, _name in RISCV_CONVENTION.live_registers
)
_RISCV_CALLEE_FILL_REGS = (5, 6, 7, 8, 9, *range(18, 28))
_FRAME_WORDS = 32


def _riscv_saved_seed(
    context: SavedStackContext,
    *,
    top: int,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    entry: int | None,
    stage: str,
    owner: str,
    evidence: str,
) -> SchedulerSeed | str:
    seed, reason = decode_saved_context(
        context,
        top,
        read,
        endian=endian,
        entry=entry or None,
        stack_low=low,
        stack_high=high,
    )
    if seed is None:
        return reason
    return SchedulerSeed(seed, stage, owner, evidence)


def _riscv_decode_saved(
    context: SavedStackContext,
    *,
    top: int,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    entry: int | None,
) -> tuple[SeedFrame | None, str]:
    return decode_saved_context(
        context,
        top,
        read,
        endian=endian,
        entry=entry or None,
        stack_low=low,
        stack_high=high,
    )


def _riscv_read_slots(
    slots: tuple[tuple[int, int, int], ...],
    *,
    frame_base: int,
    stage_pc: int | None,
    word: int,
    mask: int,
    low: int,
    high: int,
    endian: Endian,
    read: Reader,
    live_regs: Mapping[int, int],
) -> dict[int, int] | str:
    regs: dict[int, int] = {}
    for reg, offset, done_pc in slots:
        if stage_pc is None or stage_pc >= done_pc:
            val = read_slot(
                read,
                frame_base + offset,
                word,
                endian,
                stack_low=low,
                stack_high=high,
            )
            if val is None:
                return "saved-context-unreadable"
            regs[reg] = val & mask
        elif reg in live_regs:
            regs[reg] = live_regs[reg] & mask
        else:
            return "live-registers-unavailable"
    return regs


def _riscv_restore_from_frame(
    profile: RiscvSchedulerProfile,
    context: SavedStackContext,
    *,
    frame_base: int,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    entry: int | None,
    epc_override: int | None = None,
) -> tuple[SeedFrame | None, str]:
    mask = u_xlen_mask(profile.xlen)
    if not frame_in_bounds(low, high, frame_base, profile.frame_bytes):
        return None, "scheduler-frame-outside-task-stack"
    if epc_override is not None and (epc_override == 0 or (epc_override & 1)):
        return None, "exception-context-unproven"
    decoded, reason = decode_profile_slots(
        context,
        frame_base,
        read,
        endian=endian,
        stack_low=low,
        stack_high=high,
        pc_override=epc_override,
    )
    if decoded is None:
        return None, reason
    pc = epc_override if epc_override is not None else decoded.code_pc
    if pc == 0 or (pc & 1):
        return None, "exception-context-unproven"
    registers = decoded.registers
    unstarted = bool(
        entry
        and (pc & ~1) == (entry & ~1)
        and all(
            registers.get(reg, 0) == context.fill_word
            for reg in _RISCV_CALLEE_FILL_REGS
        )
    )
    return (
        SeedFrame(
            pc=pc & ~1,
            sp=(frame_base + profile.frame_bytes) & mask,
            regs=registers,
            source="unstarted" if unstarted else "saved",
            root_pc=(pc & ~1) if unstarted else ((entry & ~1) if entry else None),
        ),
        "ok",
    )


def _riscv_cfi_caller(
    metadata: UnwindMetadata | None,
    snapshot: RiscvSnapshot,
    *,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    word: int,
    mask: int,
) -> tuple[int, int, dict[int, int]] | None:
    """Unwind one CFI row to the caller, returning ``(pc, sp, registers)``."""
    if metadata is None:
        return None
    row = None
    for table in metadata.cfi_tables:
        row = table.row_for(snapshot.pc)
        if row is not None:
            break
    if row is None or row.error is not None:
        return None
    cfa = row.cfa
    if cfa.error is not None or cfa.expression is not None or cfa.register is None:
        return None
    base = snapshot.registers.get(cfa.register)
    if base is None:
        return None
    cfa_value = (base + cfa.offset) & mask
    if not low <= cfa_value <= high:
        return None
    regs = dict(snapshot.registers)
    for register, rule in row.registers.items():
        if rule.kind == "offset":
            raw = read_slot(
                read,
                (cfa_value + rule.value) & mask,
                word,
                endian,
                stack_low=low,
                stack_high=high,
            )
            if raw is None:
                return None
            regs[register] = raw & mask
        elif rule.kind == "same":
            if register not in regs:
                return None
        elif rule.kind == "register":
            if rule.register is None or rule.register not in regs:
                return None
            regs[register] = regs[rule.register] & mask
        elif rule.kind == "undefined":
            regs.pop(register, None)
        else:
            return None
    regs[2] = cfa_value
    return_pc = regs.get(metadata.return_register)
    if return_pc is None:
        return None
    return return_pc & mask, cfa_value, regs


def _riscv_signal_seed(
    profile: RiscvSchedulerProfile,
    context: SavedStackContext,
    *,
    frame_base: int,
    read: Reader,
    low: int,
    high: int,
    endian: Endian,
    stage_name: str,
    evidence: str,
) -> SchedulerSeed | str:
    """Validate a controlled ``_signal_entry`` frame and emit its root seed."""
    if not profile.has_signal_check or profile.signal_entry_symbol is None:
        return "scheduler-signal-context-unproven"
    if not frame_in_bounds(low, high, frame_base, profile.frame_bytes):
        return "scheduler-signal-context-unproven"
    decoded, _reason = decode_profile_slots(
        context,
        frame_base,
        read,
        endian=endian,
        stack_low=low,
        stack_high=high,
    )
    if decoded is None:
        return "scheduler-signal-context-unproven"
    entry = profile.signal_entry_symbol & ~1
    if (decoded.code_pc & ~1) != entry:
        return "scheduler-signal-context-unproven"
    regs = dict(decoded.registers)
    if regs.get(1) != 0:
        return "scheduler-signal-context-unproven"
    saved_a0 = regs.get(10)
    if saved_a0 is None or not frame_in_bounds(
        low, high, saved_a0, profile.frame_bytes
    ):
        return "scheduler-signal-context-unproven"
    if (
        read_slot(
            read,
            saved_a0,
            profile.word_size,
            endian,
            stack_low=low,
            stack_high=high,
        )
        is None
    ):
        return "scheduler-signal-context-unproven"
    seed = SeedFrame(
        pc=entry,
        sp=decoded.sp,
        regs=regs,
        source="saved",
        root_pc=entry,
        root_reason="signal-entry",
    )
    return SchedulerSeed(seed, stage_name, "new", evidence)


def _build_smp_riscv_stage_seed(
    profile: RiscvSchedulerProfile,
    context: SavedStackContext,
    stage: RiscvSchedulerStage | None,
    *,
    sp_offset: int,
    thread_addr: int,
    thread_sp: int,
    thread_entry: int | None,
    current_addr: int | None,
    low: int,
    high: int,
    endian: Endian,
    read: Reader,
    snapshot: RiscvSnapshot,
    irq_bounds: tuple[int, int] | None,
    live_a0: int | None,
    live_a1: int | None,
    metadata: UnwindMetadata | None,
    thread_oncpu: int | None,
    selected_hart: int,
) -> SchedulerSeed | None | str:
    """Resolve one RT-Thread RISC-V SMP stage seed or fail closed."""
    if stage is None:
        return None
    mask = u_xlen_mask(profile.xlen)
    word = profile.word_size
    stage_name = stage.name
    evidence = (
        f"stage={stage_name} seed={stage.seed} pc={snapshot.pc:#x}"
        f" profile={profile.profile_id}@{profile.fingerprint}"
        f" sp={snapshot.sp:#x} mcause={snapshot.mcause:#x} mepc={snapshot.mepc:#x}"
    )

    def saved(owner: str, stage_key: str = stage_name) -> SchedulerSeed | str:
        return _riscv_saved_seed(
            context,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
            stage=stage_key,
            owner=owner,
            evidence=evidence,
        )

    def restore(frame_base: int, owner: str = "new") -> SchedulerSeed | str:
        seed, reason = _riscv_restore_from_frame(
            profile,
            context,
            frame_base=frame_base,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if seed is None:
            return reason
        return SchedulerSeed(seed, stage_name, owner, evidence)

    def masked(value: int | None) -> int | None:
        return None if value is None else value & mask

    a0 = masked(snapshot.registers.get(10) if live_a0 is None else live_a0)
    a1 = masked(snapshot.registers.get(11) if live_a1 is None else live_a1)
    a2 = masked(snapshot.registers.get(12))
    a3 = masked(snapshot.registers.get(13))
    s0 = masked(snapshot.registers.get(8))
    oncpu_ok = thread_oncpu is not None and thread_oncpu == selected_hart

    if stage_name in ("trap-entry", "trap-dispatch"):
        if stage_name == "trap-dispatch":
            if irq_bounds is None:
                return "exception-stack-bounds-unavailable"
            if not irq_bounds[0] <= snapshot.sp <= irq_bounds[1]:
                return "exception-stack-outside-bounds"
        guard_err = riscv_exception_guard(
            snapshot.mcause,
            snapshot.pc,
            xlen=snapshot.xlen,
            allow_sync=True,
            allow_ecall=False,
        )
        if guard_err is not None:
            return guard_err
        fault = riscv_fault_precision(
            snapshot.mcause, snapshot.xlen, mepc=snapshot.mepc, mtval=snapshot.mtval
        )
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if not _REQUIRED_RISCV_LIVE_REGS.issubset(snapshot.registers):
            return "live-registers-unavailable"
        if snapshot.mepc == 0 or (snapshot.mepc & 1):
            return "exception-context-unproven"
        regs = {reg: val & mask for reg, val in snapshot.registers.items()}
        regs[2] = snapshot.sp & mask
        seed = SeedFrame(
            pc=snapshot.mepc & ~1,
            sp=regs[2],
            regs=regs,
            source="current",
            root_pc=(thread_entry & ~1) if thread_entry else None,
        )
        return SchedulerSeed(seed, stage_name, "old", evidence, fault=fault)

    if stage_name == "trap-prologue-fpu-saving":
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if not frame_in_bounds(low, high, snapshot.sp, profile.fpu_bytes):
            return "scheduler-frame-outside-task-stack"
        if snapshot.mepc == 0 or (snapshot.mepc & 1):
            return "exception-context-unproven"
        guard_err = riscv_exception_guard(
            snapshot.mcause,
            snapshot.pc,
            xlen=snapshot.xlen,
            allow_sync=True,
            allow_ecall=False,
        )
        if guard_err is not None:
            return guard_err
        if not _REQUIRED_RISCV_LIVE_REGS.issubset(snapshot.registers):
            return "live-registers-unavailable"
        fault = riscv_fault_precision(
            snapshot.mcause, snapshot.xlen, mepc=snapshot.mepc, mtval=snapshot.mtval
        )
        caller_sp = (snapshot.sp + profile.fpu_bytes) & mask
        regs = {reg: val & mask for reg, val in snapshot.registers.items()}
        regs[2] = caller_sp
        seed = SeedFrame(
            pc=snapshot.mepc & ~1,
            sp=caller_sp,
            regs=regs,
            source="current",
            root_pc=(thread_entry & ~1) if thread_entry else None,
        )
        return SchedulerSeed(seed, stage_name, "old", evidence, fault=fault)

    if stage_name == "trap-prologue-saving":
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if stage.pc <= profile.trap_mv_s0_pc:
            frame_base = snapshot.sp & mask
        else:
            if s0 is None:
                return "live-registers-unavailable"
            frame_base = s0
        if not frame_in_bounds(low, high, frame_base, profile.frame_bytes):
            return "scheduler-frame-outside-task-stack"
        read_res = _riscv_read_slots(
            profile.trap_saved_slots,
            frame_base=frame_base,
            stage_pc=stage.pc,
            word=word,
            mask=mask,
            low=low,
            high=high,
            endian=endian,
            read=read,
            live_regs=snapshot.registers,
        )
        if isinstance(read_res, str):
            return read_res
        if snapshot.mepc == 0 or (snapshot.mepc & 1):
            return "exception-context-unproven"
        guard_err = riscv_exception_guard(
            snapshot.mcause,
            snapshot.pc,
            xlen=snapshot.xlen,
            allow_sync=True,
            allow_ecall=False,
        )
        if guard_err is not None:
            return guard_err
        fault = riscv_fault_precision(
            snapshot.mcause, snapshot.xlen, mepc=snapshot.mepc, mtval=snapshot.mtval
        )
        caller_sp = (frame_base + profile.frame_bytes) & mask
        read_res[2] = caller_sp
        seed = SeedFrame(
            pc=snapshot.mepc & ~1,
            sp=caller_sp,
            regs=read_res,
            source="current",
            root_pc=(thread_entry & ~1) if thread_entry else None,
        )
        return SchedulerSeed(seed, stage_name, "old", evidence, fault=fault)

    if stage_name == "trap-epilogue-irq-switch":
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if s0 is None:
            return "live-registers-unavailable"
        if stage.pc > profile.trap_mv_sp_pc and snapshot.sp != s0:
            return "scheduler-saved-sp-inconsistent"
        if not frame_in_bounds(low, high, s0, profile.frame_bytes):
            return "scheduler-frame-outside-task-stack"
        return restore(s0, "old")

    if stage_name == "irq-switch-dispatch":
        ambiguous = "scheduler-stage-ambiguous:rt_scheduler_do_irq_switch"
        if current_addr is None:
            return ambiguous
        if thread_addr != current_addr:
            return saved("other")
        if not low <= snapshot.sp <= high:
            return ambiguous
        linkage = _riscv_cfi_caller(
            metadata,
            snapshot,
            read=read,
            low=low,
            high=high,
            endian=endian,
            word=word,
            mask=mask,
        )
        if linkage is None:
            return ambiguous
        return_pc, caller_sp, caller_regs = linkage
        expected = profile.trap_irq_switch_return_pc
        if expected is None or (return_pc & ~1) != (expected & ~1):
            return ambiguous
        rec_s0 = caller_regs.get(8)
        if rec_s0 is None or caller_sp != (rec_s0 & mask):
            return ambiguous
        if not frame_in_bounds(low, high, rec_s0 & mask, profile.frame_bytes):
            return ambiguous
        seed, _reason = _riscv_restore_from_frame(
            profile,
            context,
            frame_base=rec_s0 & mask,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if seed is None:
            return ambiguous
        return SchedulerSeed(seed, stage_name, "old", evidence)

    if stage_name in ("switch-to-entry", "switch-to-sp-loaded"):
        pointer = thread_addr + sp_offset
        if stage_name == "switch-to-entry":
            if a0 != pointer and a1 != thread_addr:
                return saved("other")
            if a0 != pointer or (a1 is not None and a1 != thread_addr) or not oncpu_ok:
                return "scheduler-owner-inconsistent"
        else:
            identity = (
                snapshot.sp == thread_sp
                or a0 in (pointer, thread_addr)
                or a1 == thread_addr
            )
            if not identity:
                return saved("other")
            if snapshot.sp != thread_sp:
                return "scheduler-saved-sp-inconsistent"
            if not oncpu_ok:
                return "scheduler-owner-inconsistent"
            if not (a0 in (pointer, thread_addr) or a1 in (thread_addr, pointer)):
                return "scheduler-owner-inconsistent"
        decoded, reason = _riscv_decode_saved(
            context,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if decoded is None:
            return reason
        return SchedulerSeed(decoded, stage_name, "new", evidence)

    if stage_name in (
        "context-switch-entry",
        "context-switch-fpu-saving",
        "context-switch-saving",
        "context-switch-sp-loaded",
    ):
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if stage_name != "context-switch-sp-loaded":
            pointer = thread_addr + sp_offset
            if thread_addr == current_addr:
                if a1 is not None and a1 == pointer:
                    return "scheduler-owner-inconsistent"
                if (
                    stage.pc <= profile.switch_a0_clobber_pc
                    and a0 is not None
                    and a0 != pointer
                ):
                    return "scheduler-owner-inconsistent"
                need_bytes = (
                    0
                    if stage_name == "context-switch-entry"
                    else profile.fpu_bytes
                    if stage_name == "context-switch-fpu-saving"
                    else profile.frame_bytes
                )
                if not frame_in_bounds(low, high, snapshot.sp, need_bytes):
                    return "scheduler-frame-outside-task-stack"
                if stage_name in (
                    "context-switch-entry",
                    "context-switch-fpu-saving",
                ):
                    if not _REQUIRED_RISCV_LIVE_REGS.issubset(snapshot.registers):
                        return "live-registers-unavailable"
                    ret_pc = snapshot.registers[1] & ~1
                    if ret_pc == 0:
                        return "scheduler-save-window-inconsistent"
                    caller_sp = (
                        (snapshot.sp + profile.fpu_bytes) & mask
                        if stage_name == "context-switch-fpu-saving"
                        else snapshot.sp & mask
                    )
                    regs = {reg: val & mask for reg, val in snapshot.registers.items()}
                    regs[2] = caller_sp
                    seed = SeedFrame(
                        pc=ret_pc,
                        sp=caller_sp,
                        regs=regs,
                        source="current",
                        root_pc=(thread_entry & ~1) if thread_entry else None,
                    )
                    return SchedulerSeed(seed, stage_name, "old", evidence)
                read_res = _riscv_read_slots(
                    profile.switch_saved_slots,
                    frame_base=snapshot.sp,
                    stage_pc=stage.pc,
                    word=word,
                    mask=mask,
                    low=low,
                    high=high,
                    endian=endian,
                    read=read,
                    live_regs=snapshot.registers,
                )
                if isinstance(read_res, str):
                    return read_res
                ret_pc = read_res.get(1, 0) & ~1
                if ret_pc == 0:
                    return "scheduler-save-window-inconsistent"
                caller_sp = (snapshot.sp + profile.frame_bytes) & mask
                read_res[2] = caller_sp
                seed = SeedFrame(
                    pc=ret_pc,
                    sp=caller_sp,
                    regs=read_res,
                    source="current",
                    root_pc=(thread_entry & ~1) if thread_entry else None,
                )
                return SchedulerSeed(seed, stage_name, "old", evidence)
            if a2 is None:
                return "live-registers-unavailable"
            if a2 != thread_addr:
                return saved("other")
            if not oncpu_ok:
                return "scheduler-owner-inconsistent"
            return saved("new")
        if thread_addr == current_addr:
            return saved("other")
        addr_hit = (a2 is not None and a2 == thread_addr) or (
            a0 is not None and a0 == thread_addr
        )
        sp_hit = snapshot.sp == thread_sp
        if not (addr_hit or (oncpu_ok and sp_hit)):
            return saved("other")
        if not sp_hit:
            return "scheduler-saved-sp-inconsistent"
        if not oncpu_ok:
            return "scheduler-owner-inconsistent"
        decoded, reason = _riscv_decode_saved(
            context,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if decoded is None:
            return reason
        return SchedulerSeed(decoded, stage_name, "new", evidence)

    if stage_name in (
        "switch-interrupt-before-load",
        "switch-interrupt-sp-loaded",
    ):
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if stage_name == "switch-interrupt-before-load":
            if thread_addr == current_addr:
                if a0 is None or a1 is None:
                    return "live-registers-unavailable"
                if a1 != thread_addr + sp_offset:
                    return "scheduler-owner-inconsistent"
                if a3 is not None and a3 == thread_addr:
                    return "scheduler-owner-inconsistent"
                if not frame_in_bounds(low, high, a0, profile.frame_bytes):
                    return "scheduler-frame-outside-task-stack"
                return restore(a0, "old")
            if a3 is None:
                return "live-registers-unavailable"
            if a3 != thread_addr:
                return saved("other")
            if not oncpu_ok:
                return "scheduler-owner-inconsistent"
            return saved("new")
        if thread_addr == current_addr:
            return saved("other")
        addr_hit = (a3 is not None and a3 == thread_addr) or (
            a0 is not None and a0 == thread_addr
        )
        sp_hit = snapshot.sp == thread_sp
        if not (addr_hit or (oncpu_ok and sp_hit)):
            return saved("other")
        if not sp_hit:
            return "scheduler-saved-sp-inconsistent"
        if not oncpu_ok:
            return "scheduler-owner-inconsistent"
        decoded, reason = _riscv_decode_saved(
            context,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if decoded is None:
            return reason
        return SchedulerSeed(decoded, stage_name, "new", evidence)

    if stage_name == "cpus-lock-restore":
        ambiguous = "scheduler-stage-ambiguous:rt_cpus_lock_status_restore"
        if not low <= snapshot.sp <= high:
            return saved("other")
        linkage = _riscv_cfi_caller(
            metadata,
            snapshot,
            read=read,
            low=low,
            high=high,
            endian=endian,
            word=word,
            mask=mask,
        )
        if linkage is None:
            return ambiguous
        return_pc, caller_sp, _caller_regs = linkage
        expected_returns = {pc & ~1 for pc in profile.cpus_lock_return_pcs}
        if (return_pc & ~1) not in expected_returns:
            return ambiguous
        if caller_sp != thread_sp:
            return ambiguous
        decoded, reason = _riscv_decode_saved(
            context,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if decoded is None:
            return reason
        return SchedulerSeed(decoded, stage_name, "new", evidence)

    if stage_name == "signal-check-preamble":
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if stage.pc == profile.signal_mv_sp_pc:
            if not low <= snapshot.sp <= high:
                return "scheduler-saved-sp-inconsistent"
            frame_base = snapshot.sp & mask
        else:
            if a0 is None:
                return "live-registers-unavailable"
            on_thread = low <= snapshot.sp <= high
            on_irq = (
                irq_bounds is not None and irq_bounds[0] <= snapshot.sp <= irq_bounds[1]
            )
            if not on_thread and not on_irq:
                if irq_bounds is None:
                    return "exception-stack-bounds-unavailable"
                if stage.pc == profile.signal_check_call_pc:
                    return "exception-stack-outside-bounds"
            frame_base = a0
        return restore(frame_base, "new")

    if stage_name == "signal-check-return":
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if a0 is None:
            return "scheduler-signal-context-unproven"
        if a0 == thread_sp:
            return restore(a0, "new")
        return _riscv_signal_seed(
            profile,
            context,
            frame_base=a0,
            read=read,
            low=low,
            high=high,
            endian=endian,
            stage_name=stage_name,
            evidence=evidence,
        )

    if stage_name == "signal-check-running":
        ambiguous = "scheduler-stage-ambiguous:rt_signal_check"
        if current_addr is None:
            return ambiguous
        if thread_addr != current_addr:
            return saved("other")
        if irq_bounds is None:
            return ambiguous
        if not irq_bounds[0] <= snapshot.sp <= irq_bounds[1]:
            return ambiguous
        linkage = _riscv_cfi_caller(
            metadata,
            snapshot,
            read=read,
            low=irq_bounds[0],
            high=irq_bounds[1],
            endian=endian,
            word=word,
            mask=mask,
        )
        if linkage is None:
            return ambiguous
        return_pc, _caller_sp, _caller_regs = linkage
        expected = profile.signal_check_return_pc
        if expected is None or (return_pc & ~1) != (expected & ~1):
            return ambiguous
        if not frame_in_bounds(low, high, thread_sp, profile.frame_bytes):
            return ambiguous
        decoded, _reason = _riscv_decode_saved(
            context,
            top=thread_sp,
            read=read,
            low=low,
            high=high,
            endian=endian,
            entry=thread_entry,
        )
        if decoded is None:
            return ambiguous
        return SchedulerSeed(decoded, stage_name, "new", evidence)

    if stage_name in (
        "restore-window",
        "restore-fpu-window",
        "restore-sp-popped",
    ):
        if current_addr is None:
            return "scheduler-owner-inconsistent"
        if thread_addr != current_addr:
            return saved("other")
        if stage_name == "restore-window":
            frame_base = snapshot.sp & mask
            if profile.has_signal_check and frame_base != thread_sp:
                return _riscv_signal_seed(
                    profile,
                    context,
                    frame_base=frame_base,
                    read=read,
                    low=low,
                    high=high,
                    endian=endian,
                    stage_name=stage_name,
                    evidence=evidence,
                )
            return restore(frame_base, "new")
        if (snapshot.mstatus & MSTATUS_MPP_MASK) != MSTATUS_MPP_MACHINE:
            return "unsupported-exception-model"
        if stage_name == "restore-fpu-window":
            if not frame_in_bounds(low, high, snapshot.sp, profile.fpu_bytes):
                return "scheduler-psp-inconsistent"
            if snapshot.mepc == 0 or (snapshot.mepc & 1):
                return "exception-context-unproven"
            if profile.has_signal_check:
                frame_base = (snapshot.sp - _FRAME_WORDS * word) & mask
                if frame_base != thread_sp:
                    return _riscv_signal_seed(
                        profile,
                        context,
                        frame_base=frame_base,
                        read=read,
                        low=low,
                        high=high,
                        endian=endian,
                        stage_name=stage_name,
                        evidence=evidence,
                    )
            if not _REQUIRED_RISCV_LIVE_REGS.issubset(snapshot.registers):
                return "live-registers-unavailable"
            resume_pc = snapshot.mepc & ~1
            caller_sp = (snapshot.sp + profile.fpu_bytes) & mask
            regs = {reg: val & mask for reg, val in snapshot.registers.items()}
            regs[2] = caller_sp
            unstarted = bool(
                thread_entry
                and resume_pc == (thread_entry & ~1)
                and all(
                    regs.get(reg) == context.fill_word
                    for reg in _RISCV_CALLEE_FILL_REGS
                )
            )
            seed = SeedFrame(
                pc=resume_pc,
                sp=caller_sp,
                regs=regs,
                source="unstarted" if unstarted else "current",
                root_pc=resume_pc
                if unstarted
                else ((thread_entry & ~1) if thread_entry else None),
            )
            return SchedulerSeed(seed, stage_name, "new", evidence)
        if not frame_in_bounds(low, high, snapshot.sp, 0):
            return "scheduler-psp-inconsistent"
        if snapshot.mepc == 0 or (snapshot.mepc & 1):
            return "exception-context-unproven"
        if profile.has_signal_check:
            frame_base = (snapshot.sp - profile.frame_bytes) & mask
            if frame_base != thread_sp:
                return _riscv_signal_seed(
                    profile,
                    context,
                    frame_base=frame_base,
                    read=read,
                    low=low,
                    high=high,
                    endian=endian,
                    stage_name=stage_name,
                    evidence=evidence,
                )
        if not _REQUIRED_RISCV_LIVE_REGS.issubset(snapshot.registers):
            return "live-registers-unavailable"
        resume_pc = snapshot.mepc & ~1
        regs = {reg: val & mask for reg, val in snapshot.registers.items()}
        regs[2] = snapshot.sp & mask
        unstarted = bool(
            thread_entry
            and resume_pc == (thread_entry & ~1)
            and all(
                regs.get(reg) == context.fill_word for reg in _RISCV_CALLEE_FILL_REGS
            )
        )
        seed = SeedFrame(
            pc=resume_pc,
            sp=regs[2],
            regs=regs,
            source="unstarted" if unstarted else "current",
            root_pc=resume_pc
            if unstarted
            else ((thread_entry & ~1) if thread_entry else None),
        )
        return SchedulerSeed(seed, stage_name, "new", evidence)

    return "scheduler-transition-unproven"
