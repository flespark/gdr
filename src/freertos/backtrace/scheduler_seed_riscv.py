"""RISC-V owner-consistent scheduler and trap seeds (pure).

The Arm seed builder lives in :mod:`freertos.backtrace.scheduler_seed_arm`; this
sibling module owns the RISC-V trap-stage decoding.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from core.backtrace.scheduler_seed import SchedulerSeed, frame_in_bounds
from core.backtrace.unwind import SeedFrame
from core.backtrace.unwind_riscv import (
    MCAUSE_EXC_ECALL_M,
    MSTATUS_FS_DIRTY,
    MSTATUS_FS_MASK,
    MSTATUS_MPP_MACHINE,
    MSTATUS_MPP_MASK,
    RiscvSnapshot,
    decode_riscv_mcause,
    riscv_exception_guard,
    riscv_fault_precision,
    riscv_mtvec_targets_entry,
    u_xlen_mask,
)
from core.elf import RISCV_CONVENTION, ElfImage, Endian, Reader
from core.stack_frame_parser import SavedStackContext, read_slot

from .riscv_scheduler_switch import RiscvSchedulerProfile, RiscvSchedulerStage
from .unwind import decode_riscv_saved_context, decode_saved_context

_REQUIRED_RISCV_LIVE_REGS = frozenset(
    reg for reg, _name in RISCV_CONVENTION.live_registers
)


def _riscv_entry_candidate(
    read: Reader,
    *,
    top: int,
    word: int,
    endian: Endian,
    low: int,
    high: int,
    is_entry: Callable[[int], bool] | None,
) -> int | None:
    entry = read_slot(read, top, word, endian, stack_low=low, stack_high=high)
    if entry is None or is_entry is None:
        return None
    code_pc = entry & ~1
    return code_pc if code_pc > 0 and is_entry(code_pc) else None


def _riscv_dirty_at(
    read: Reader,
    base: int,
    mstatus_offset: int,
    *,
    word: int,
    endian: Endian,
    low: int,
    high: int,
) -> bool | None:
    """Read one stacked mstatus word and return whether mstatus.FS is Dirty."""
    mstatus = read_slot(
        read,
        base + mstatus_offset,
        word,
        endian,
        stack_low=low,
        stack_high=high,
    )
    if mstatus is None:
        return None
    return (mstatus & MSTATUS_FS_MASK) == MSTATUS_FS_DIRTY


def _riscv_decode_task_frame(
    context: SavedStackContext,
    *,
    top: int,
    read: Reader,
    endian: Endian,
    low: int,
    high: int,
    exit_pc: int | None,
    is_entry: Callable[[int], bool] | None,
    allow_unstarted: bool,
    fpu_context: SavedStackContext | None = None,
    mstatus_offset: int = 0,
) -> tuple[SeedFrame | None, str]:
    entry_pc = (
        _riscv_entry_candidate(
            read,
            top=top,
            word=context.pointer_size,
            endian=endian,
            low=low,
            high=high,
            is_entry=is_entry,
        )
        if allow_unstarted
        else None
    )
    if fpu_context is not None:
        seed, reason = decode_riscv_saved_context(
            top,
            read,
            basic=context,
            fpu=fpu_context,
            mstatus_offset=mstatus_offset,
            endian=endian,
            stack_low=low,
            stack_high=high,
            exit_pc=exit_pc,
            entry_pc=entry_pc,
        )
    else:
        seed, reason = decode_saved_context(
            context,
            top,
            read,
            endian=endian,
            stack_low=low,
            stack_high=high,
            exit_pc=exit_pc,
            entry_pc=entry_pc,
        )
    if seed is None:
        return None, reason
    return seed, "ok"


def _riscv_trap_csrs_ok(
    profile: RiscvSchedulerProfile,
    stage: RiscvSchedulerStage,
    snapshot: RiscvSnapshot,
    *,
    elf: ElfImage | None = None,
    read: Reader | None = None,
) -> tuple[bool, int] | str:
    if not riscv_mtvec_targets_entry(
        snapshot.mtvec,
        snapshot.mcause,
        snapshot.xlen,
        profile.trap_start,
        elf=elf,
        read=read,
    ):
        return "exception-vector-unproven"
    if (snapshot.mstatus & MSTATUS_MPP_MASK) != MSTATUS_MPP_MACHINE:
        return "unsupported-exception-model"
    guard_reason = riscv_exception_guard(
        snapshot.mcause,
        stage.pc,
        xlen=snapshot.xlen,
        allow_sync=True,
        allow_ecall=True,
    )
    if guard_reason is not None:
        return guard_reason
    is_interrupt, cause_code = decode_riscv_mcause(snapshot.mcause, snapshot.xlen)
    if (
        stage.name
        in (
            "switch-before-update",
            "switch-after-update",
            "restore-sp-loaded",
            "restore-fpu-popped",
            "restore-sp-popped",
        )
        and not is_interrupt
        and cause_code != MCAUSE_EXC_ECALL_M
    ):
        return "exception-frame-type-unproven"
    if stage.name == "trap-sync-unhandled" and (
        is_interrupt or cause_code == MCAUSE_EXC_ECALL_M
    ):
        return "exception-context-unproven"
    if stage.name == "trap-dispatch" and not is_interrupt:
        return "exception-context-unproven"
    if stage.name == "trap-sync-dispatch" and is_interrupt:
        return "exception-context-unproven"
    if stage.name in ("trap-prologue-tcb-written", "trap-prologue-epc-saved"):
        if stage.function == "synchronous_exception" and is_interrupt:
            return "exception-context-unproven"
        if (
            stage.function == "asynchronous_interrupt"
            and stage.pc >= profile.async_epc_store_pc
            and not is_interrupt
        ):
            return "exception-context-unproven"
    return is_interrupt, cause_code


def _riscv_resume_pc(
    snapshot: RiscvSnapshot, *, is_interrupt: bool, cause_code: int, mask: int
) -> int | None:
    if snapshot.mepc <= 0 or (snapshot.mepc & 1):
        return None
    if not is_interrupt and cause_code == MCAUSE_EXC_ECALL_M:
        return (snapshot.mepc + 4) & mask & ~1
    return snapshot.mepc & mask & ~1


def build_riscv_stage_seed(
    profile: RiscvSchedulerProfile,
    stage: RiscvSchedulerStage,
    *,
    snapshot: RiscvSnapshot,
    read: Reader,
    context: SavedStackContext,
    endian: Endian,
    task_tcb: int,
    task_top: int,
    task_low: int,
    task_high: int,
    current_tcb: int,
    exit_pc: int | None,
    is_entry: Callable[[int], bool] | None,
    irq_bounds: tuple[int, int] | None = None,
    elf: ElfImage | None = None,
    fpu_context: SavedStackContext | None = None,
) -> SchedulerSeed | str:
    """Build one owner-consistent RISC-V seed from a classified scheduler/trap stage."""
    if snapshot.xlen != profile.xlen or context.pointer_size != profile.word_size:
        return "scheduler-profile-unsupported-image"
    if current_tcb != task_tcb:
        return "scheduler-current-tcb-mismatch"
    if task_top <= 0:
        return "scheduler-saved-context-unavailable"

    word = profile.word_size
    mask = u_xlen_mask(profile.xlen)
    fpu_bytes = profile.fpu_context_bytes
    evidence = (
        f"stage={stage.name} seed={stage.seed} pc={stage.pc:#x}"
        f" profile={profile.profile_id}@{profile.fingerprint}"
        f" owner={stage.owner} current={current_tcb:#x} tcb={task_tcb:#x}"
        f" sp={snapshot.sp:#x} mcause={snapshot.mcause:#x} mepc={snapshot.mepc:#x}"
    )

    if stage.name.startswith("start-first-"):
        entry_pc = _riscv_entry_candidate(
            read,
            top=task_top,
            word=word,
            endian=endian,
            low=task_low,
            high=task_high,
            is_entry=is_entry,
        )
        if entry_pc is None:
            return "scheduler-first-start-entry-unproven"
        if fpu_context is not None:
            seed, reason = decode_riscv_saved_context(
                task_top,
                read,
                basic=context,
                fpu=fpu_context,
                mstatus_offset=profile.mstatus_offset,
                endian=endian,
                stack_low=task_low,
                stack_high=task_high,
                exit_pc=exit_pc,
                entry_pc=entry_pc,
            )
        else:
            seed, reason = decode_saved_context(
                context,
                task_top,
                read,
                endian=endian,
                stack_low=task_low,
                stack_high=task_high,
                exit_pc=exit_pc,
                entry_pc=entry_pc,
            )
        if seed is None:
            return reason
        if seed.source != "unstarted":
            return "scheduler-first-start-context-unproven"
        if stage.name == "start-first-sp-loaded" and snapshot.sp != task_top:
            return "scheduler-saved-sp-inconsistent"
        if stage.name == "start-first-sp-popped":
            expected_sp = (task_top + profile.frame_bytes) & mask
            if snapshot.sp != expected_sp:
                return "scheduler-psp-inconsistent"
            if (snapshot.registers.get(1, 0) & ~1) != seed.pc:
                return "scheduler-restore-window-inconsistent"
        return SchedulerSeed(
            SeedFrame(
                pc=seed.pc,
                sp=seed.sp,
                regs=seed.regs,
                source="unstarted",
                root_pc=seed.pc,
                root_reason="task-entry",
            ),
            stage.name,
            stage.owner,
            evidence,
        )

    csr_state = _riscv_trap_csrs_ok(profile, stage, snapshot, elf=elf, read=read)
    if isinstance(csr_state, str):
        return csr_state
    is_interrupt, cause_code = csr_state
    fault = riscv_fault_precision(
        snapshot.mcause,
        snapshot.xlen,
        mepc=snapshot.mepc,
        mtval=snapshot.mtval,
    )
    resume_pc = _riscv_resume_pc(
        snapshot, is_interrupt=is_interrupt, cause_code=cause_code, mask=mask
    )
    if resume_pc is None or resume_pc <= 0:
        return "exception-context-unproven"

    if stage.name == "trap-entry":
        if not frame_in_bounds(task_low, task_high, snapshot.sp, 0):
            return "scheduler-psp-outside-task-stack"
        regs = {reg: val & mask for reg, val in snapshot.registers.items()}
        regs[2] = snapshot.sp & mask
        return SchedulerSeed(
            SeedFrame(pc=resume_pc, sp=regs[2], regs=regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
            fault=fault,
        )

    if stage.name == "trap-prologue-fpu-saving":
        live_sp = snapshot.sp & mask
        active_bytes = profile.frame_bytes + fpu_bytes
        if not frame_in_bounds(task_low, task_high, live_sp, active_bytes):
            return "scheduler-frame-outside-task-stack"
        restored_sp = (live_sp + active_bytes) & mask
        regs: dict[int, int] = {}
        for reg, offset, _done_pc in profile.trap_saved_slots:
            val = read_slot(
                read,
                live_sp + fpu_bytes + offset,
                word,
                endian,
                stack_low=task_low,
                stack_high=task_high,
            )
            if val is None:
                return "scheduler-context-unreadable"
            regs[reg] = val
        regs[2] = restored_sp
        return SchedulerSeed(
            SeedFrame(pc=resume_pc, sp=restored_sp, regs=regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
            fault=fault,
        )

    if stage.name == "trap-prologue-saving":
        live_sp = snapshot.sp & mask
        if (
            fpu_bytes > 0
            and profile.fpu_join_pc is not None
            and stage.pc >= profile.fpu_join_pc
        ):
            if (
                profile.mstatus_store_pc is not None
                and stage.pc <= profile.mstatus_store_pc
            ):
                dirty = (snapshot.mstatus & MSTATUS_FS_MASK) == MSTATUS_FS_DIRTY
            else:
                stacked_dirty = _riscv_dirty_at(
                    read,
                    live_sp,
                    profile.mstatus_offset,
                    word=word,
                    endian=endian,
                    low=task_low,
                    high=task_high,
                )
                if stacked_dirty is None:
                    return "scheduler-context-unreadable"
                dirty = stacked_dirty
            shift = fpu_bytes if dirty else 0
            active_bytes = profile.frame_bytes + shift
            if not frame_in_bounds(task_low, task_high, live_sp, active_bytes):
                return "scheduler-frame-outside-task-stack"
            restored_sp = (live_sp + active_bytes) & mask
            regs = {}
            for reg, offset, _done_pc in profile.trap_saved_slots:
                val = read_slot(
                    read,
                    live_sp + shift + offset,
                    word,
                    endian,
                    stack_low=task_low,
                    stack_high=task_high,
                )
                if val is None:
                    return "scheduler-context-unreadable"
                regs[reg] = val
            regs[2] = restored_sp
            return SchedulerSeed(
                SeedFrame(pc=resume_pc, sp=restored_sp, regs=regs, source="current"),
                stage.name,
                stage.owner,
                evidence,
                fault=fault,
            )
        if not frame_in_bounds(task_low, task_high, live_sp, profile.frame_bytes):
            return "scheduler-frame-outside-task-stack"
        restored_sp = (live_sp + profile.frame_bytes) & mask
        regs = {}
        for reg, offset, done_pc in profile.trap_saved_slots:
            if stage.pc >= done_pc:
                val = read_slot(
                    read,
                    live_sp + offset,
                    word,
                    endian,
                    stack_low=task_low,
                    stack_high=task_high,
                )
                if val is None:
                    return "scheduler-context-unreadable"
                regs[reg] = val
            elif reg in snapshot.registers:
                regs[reg] = snapshot.registers[reg] & mask
            elif reg in _REQUIRED_RISCV_LIVE_REGS:
                return "live-registers-unavailable"
        regs[2] = restored_sp
        return SchedulerSeed(
            SeedFrame(pc=resume_pc, sp=restored_sp, regs=regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
            fault=fault,
        )

    if stage.name == "trap-prologue-tcb-written":
        if snapshot.sp != task_top:
            return "scheduler-saved-sp-inconsistent"
        dirty = False
        if fpu_bytes > 0:
            dirty_state = _riscv_dirty_at(
                read,
                task_top,
                profile.mstatus_offset,
                word=word,
                endian=endian,
                low=task_low,
                high=task_high,
            )
            if dirty_state is None:
                return "scheduler-context-unreadable"
            dirty = dirty_state
        shift = fpu_bytes if dirty else 0
        active_bytes = profile.frame_bytes + shift
        if not frame_in_bounds(task_low, task_high, task_top, active_bytes):
            return "scheduler-frame-outside-task-stack"
        regs = {}
        for reg, offset, _done_pc in profile.trap_saved_slots:
            val = read_slot(
                read,
                task_top + shift + offset,
                word,
                endian,
                stack_low=task_low,
                stack_high=task_high,
            )
            if val is None:
                return "scheduler-context-unreadable"
            regs[reg] = val
        restored_sp = (task_top + active_bytes) & mask
        regs[2] = restored_sp
        return SchedulerSeed(
            SeedFrame(pc=resume_pc, sp=restored_sp, regs=regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
            fault=fault,
        )

    expected_stacked_pc = (
        (resume_pc + 4) & mask & ~1
        if not is_interrupt and cause_code != MCAUSE_EXC_ECALL_M
        else resume_pc
    )

    if stage.name == "trap-prologue-epc-saved" or (
        stage.name == "trap-sync-unhandled" and stage.seed == "saved-tcb"
    ):
        if stage.name == "trap-sync-unhandled" and snapshot.sp != task_top:
            return "scheduler-saved-sp-inconsistent"
        seed, reason = _riscv_decode_task_frame(
            context,
            top=task_top,
            read=read,
            endian=endian,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            is_entry=is_entry,
            allow_unstarted=False,
            fpu_context=fpu_context,
            mstatus_offset=profile.mstatus_offset,
        )
        if seed is None:
            return reason
        if (seed.pc & ~1) != expected_stacked_pc:
            return "exception-context-unproven"
        if seed.pc != resume_pc:
            seed = replace(seed, pc=resume_pc)
        return SchedulerSeed(seed, stage.name, stage.owner, evidence, fault=fault)

    if stage.name in (
        "trap-sync-dispatch",
        "trap-sync-unhandled",
        "switch-before-update",
    ):
        if irq_bounds is None:
            return "exception-stack-bounds-unavailable"
        if not irq_bounds[0] <= snapshot.sp <= irq_bounds[1]:
            return "exception-stack-outside-bounds"
        seed, reason = _riscv_decode_task_frame(
            context,
            top=task_top,
            read=read,
            endian=endian,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            is_entry=is_entry,
            allow_unstarted=False,
            fpu_context=fpu_context,
            mstatus_offset=profile.mstatus_offset,
        )
        if seed is None:
            return reason
        if (seed.pc & ~1) != expected_stacked_pc:
            return "exception-context-unproven"
        if seed.pc != resume_pc:
            seed = replace(seed, pc=resume_pc)
        return SchedulerSeed(seed, stage.name, stage.owner, evidence, fault=fault)

    if stage.name == "switch-after-update":
        if irq_bounds is None:
            return "exception-stack-bounds-unavailable"
        if not irq_bounds[0] <= snapshot.sp <= irq_bounds[1]:
            return "exception-stack-outside-bounds"
        seed, reason = _riscv_decode_task_frame(
            context,
            top=task_top,
            read=read,
            endian=endian,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            is_entry=is_entry,
            allow_unstarted=True,
            fpu_context=fpu_context,
            mstatus_offset=profile.mstatus_offset,
        )
        if seed is None:
            return reason
        return SchedulerSeed(seed, stage.name, stage.owner, evidence)

    if stage.name == "restore-sp-loaded":
        if snapshot.sp != task_top:
            return "scheduler-saved-sp-inconsistent"
        seed, reason = _riscv_decode_task_frame(
            context,
            top=task_top,
            read=read,
            endian=endian,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            is_entry=is_entry,
            allow_unstarted=True,
            fpu_context=fpu_context,
            mstatus_offset=profile.mstatus_offset,
        )
        if seed is None:
            return reason
        if seed.source == "unstarted":
            return SchedulerSeed(seed, stage.name, stage.owner, evidence)
        return SchedulerSeed(
            SeedFrame(pc=seed.pc, sp=seed.sp, regs=seed.regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
        )

    if stage.name == "restore-fpu-popped":
        dirty = False
        if fpu_bytes > 0:
            dirty_state = _riscv_dirty_at(
                read,
                task_top,
                profile.mstatus_offset,
                word=word,
                endian=endian,
                low=task_low,
                high=task_high,
            )
            if dirty_state is None:
                return "scheduler-context-unreadable"
            dirty = dirty_state
        shift = fpu_bytes if dirty else 0
        if snapshot.sp != ((task_top + shift) & mask):
            return "scheduler-psp-inconsistent"
        seed, reason = _riscv_decode_task_frame(
            context,
            top=task_top,
            read=read,
            endian=endian,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            is_entry=is_entry,
            allow_unstarted=True,
            fpu_context=fpu_context,
            mstatus_offset=profile.mstatus_offset,
        )
        if seed is None:
            return reason
        if seed.source == "unstarted":
            return SchedulerSeed(seed, stage.name, stage.owner, evidence)
        return SchedulerSeed(
            SeedFrame(pc=seed.pc, sp=seed.sp, regs=seed.regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
        )

    if stage.name == "restore-sp-popped":
        dirty = False
        if fpu_bytes > 0:
            dirty_state = _riscv_dirty_at(
                read,
                task_top,
                profile.mstatus_offset,
                word=word,
                endian=endian,
                low=task_low,
                high=task_high,
            )
            if dirty_state is None:
                return "scheduler-context-unreadable"
            dirty = dirty_state
        expected_sp = (
            task_top + profile.frame_bytes + (fpu_bytes if dirty else 0)
        ) & mask
        if snapshot.sp != expected_sp:
            return "scheduler-psp-inconsistent"
        seed, reason = _riscv_decode_task_frame(
            context,
            top=task_top,
            read=read,
            endian=endian,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            is_entry=is_entry,
            allow_unstarted=True,
            fpu_context=fpu_context,
            mstatus_offset=profile.mstatus_offset,
        )
        if seed is None:
            return reason
        if (snapshot.mepc & 1) or (snapshot.mepc & mask & ~1) != (seed.pc & ~1):
            return "scheduler-restore-window-inconsistent"
        live_regs = {reg: val & mask for reg, val in snapshot.registers.items()}
        live_regs[2] = expected_sp
        if seed.source == "unstarted":
            return SchedulerSeed(
                SeedFrame(
                    pc=seed.pc,
                    sp=expected_sp,
                    regs=live_regs,
                    source="unstarted",
                    root_pc=seed.pc,
                    root_reason="task-entry",
                ),
                stage.name,
                stage.owner,
                evidence,
            )
        return SchedulerSeed(
            SeedFrame(pc=seed.pc, sp=expected_sp, regs=live_regs, source="current"),
            stage.name,
            stage.owner,
            evidence,
        )

    return "scheduler-stage-ambiguous"


def riscv_interrupted_frame_matches(
    top_of_stack: int,
    low: int | None,
    high: int | None,
    snap: RiscvSnapshot,
    context: SavedStackContext,
    *,
    read: Reader,
    endian: Endian,
    expected_epc: int,
    mstatus_offset: int | None = None,
    exit_pc: int | None = None,
    fpu_context: SavedStackContext | None = None,
) -> bool:
    """Return whether one saved RISC-V task frame matches the interrupted CSR state."""
    word = snap.xlen // 8
    frame_size = context.sp_offset
    status_off = frame_size - word if mstatus_offset is None else mstatus_offset
    if low is None or high is None or top_of_stack <= 0 or top_of_stack % word != 0:
        return False
    effective = context
    if fpu_context is None:
        if not low <= top_of_stack <= high - frame_size or not (
            0 <= status_off <= frame_size - word
        ):
            return False
    else:
        if not 0 <= status_off <= fpu_context.sp_offset - word:
            return False
        header = read_slot(
            read,
            top_of_stack + status_off,
            word,
            endian,
            stack_low=low,
            stack_high=high,
        )
        if header is None:
            return False
        if (header & MSTATUS_FS_MASK) == MSTATUS_FS_DIRTY:
            effective = fpu_context
        frame_size = effective.sp_offset
        if not low <= top_of_stack <= high - frame_size:
            return False
    mask = u_xlen_mask(snap.xlen)
    byteorder = "little" if endian == "little" else "big"
    raw = read(top_of_stack, frame_size)
    if raw is None or len(raw) != frame_size:
        return False
    stored_epc = int.from_bytes(raw[0:word], byteorder) & mask
    if (stored_epc & ~1) != expected_epc:
        return False
    stored_mstatus = (
        int.from_bytes(raw[status_off : status_off + word], byteorder) & mask
    )
    if (stored_mstatus & MSTATUS_MPP_MASK) != MSTATUS_MPP_MACHINE:
        return False
    seed, _reason = decode_saved_context(
        effective,
        top_of_stack,
        read,
        endian=endian,
        stack_low=low,
        stack_high=high,
        entry_pc=stored_epc,
        exit_pc=exit_pc,
    )
    return seed is not None and seed.source != "unstarted"
