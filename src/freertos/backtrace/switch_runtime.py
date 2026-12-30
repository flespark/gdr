"""Runtime stage classification inside compiled FreeRTOS ``vTaskSwitchContext``."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import cast

from core.backtrace.scheduler_seed import frame_in_bounds
from core.backtrace.unwind import ElfImage, SeedFrame, UnwindMetadata, unwind_chain
from core.backtrace.unwind_riscv import RiscvSnapshot, u_xlen_mask
from core.elf import Endian, Reader
from core.stack_frame_parser import SavedStackContext, read_slot

from .arm_scheduler_switch import SchedulerProfile, SchedulerStage
from .riscv_scheduler_switch import RiscvSchedulerProfile, RiscvSchedulerStage
from .scheduler_seed_arm import (
    _EXTENDED_HARDWARE_FRAME_SIZE,
    _HARDWARE_FRAME_SIZE,
    _HARDWARE_XPSR_OFFSET,
    XPSR_ALIGN_BIT,
    XPSR_T_BIT,
    _resolve_pair_profile,
    _saved_seed,
    _saved_slot_extended,
)
from .scheduler_seed_riscv import (
    _riscv_resume_pc,
    _riscv_trap_csrs_ok,
    riscv_interrupted_frame_matches,
)
from .unwind import (
    CM4F_EXC_RETURN_SLOT,
    CM33_EXC_RETURN_SLOT,
    CM33_MPU_EXC_RETURN_SLOT,
    MpuSyscallContext,
    decode_riscv_saved_context,
    decode_saved_context,
    mpu_syscall_active,
)

_AMBIGUOUS_SWITCH_REASON = "scheduler-stage-ambiguous:vTaskSwitchContext"


def resolve_arm_switch_runtime_stage(
    profile: SchedulerProfile,
    pc: int,
    *,
    elf: ElfImage,
    metadata: UnwindMetadata | None,
    read: Reader,
    context: SavedStackContext,
    fpu_context: SavedStackContext | None,
    task_tcb: int,
    task_top: int,
    task_low: int,
    task_high: int,
    psp: int,
    msp: int,
    registers: Mapping[int, int],
    xpsr: int,
    stkalign: bool,
    current_tcb: int,
    irq_low: int,
    irq_high: int,
    exit_pc: int | None,
    is_entry: Callable[[int], bool] | None,
    context_low: int | None = None,
    context_high: int | None = None,
    syscall: MpuSyscallContext | None = None,
) -> SchedulerStage | str:
    """Classify an Arm ``vTaskSwitchContext`` stop from MSP linkage and PSP/TCB state."""
    ipsr = xpsr & 0x1FF
    if ipsr != 14 or registers.get(13) != msp:
        return "scheduler-handler-mode-unproven"
    if not xpsr & XPSR_T_BIT:
        return "scheduler-frame-not-thumb"
    if xpsr & XPSR_ALIGN_BIT and not stkalign:
        return "exception-frame-alignment-invalid"
    if current_tcb != task_tcb:
        return "scheduler-current-tcb-mismatch"

    expected_return = profile.pendsv_after_switch & ~1
    if pc == profile.switch_entry:
        if (registers.get(14, 0) & ~1) != expected_return:
            return "scheduler-switch-call-unproven"
    else:
        active_metadata = (
            metadata if metadata is not None else UnwindMetadata.from_elf(elf)
        )
        linkage = unwind_chain(
            SeedFrame(
                pc=pc,
                sp=msp,
                regs=dict(registers),
                root_pc=expected_return,
            ),
            active_metadata,
            read=read,
            stack_low=irq_low,
            stack_high=irq_high,
            allow_frame_pointer=False,
        )
        if (
            not linkage.complete
            or not linkage.frames
            or (linkage.frames[-1].pc & ~1) != expected_return
        ):
            return _AMBIGUOUS_SWITCH_REASON

    if psp <= 0 or (psp & 3) != 0 or task_top <= 0:
        return _AMBIGUOUS_SWITCH_REASON
    is_cm33 = profile.port.startswith("arm-cm33")
    in_tcb = context.context_in_tcb
    if in_tcb:
        if context_low is None or context_high is None:
            return _AMBIGUOUS_SWITCH_REASON
        evidenced = _saved_slot_extended(
            top=task_top,
            read=read,
            low=context_low,
            high=context_high,
            fpu=context.fpu,
            slot=CM33_MPU_EXC_RETURN_SLOT,
            strict=True,
        )
        if isinstance(evidenced, str):
            return _AMBIGUOUS_SWITCH_REASON
        effective = _resolve_pair_profile(context, evidenced, fpu_context)
        if isinstance(effective, str) or effective.status_offset is None:
            return _AMBIGUOUS_SWITCH_REASON
        sp_slot = cast(int, effective.sp_slot_offset)
        raw_psp = read_slot(
            read,
            task_top + sp_slot,
            4,
            "little",
            stack_low=context_low,
            stack_high=context_high,
        )
        if raw_psp is None:
            return _AMBIGUOUS_SWITCH_REASON
        active_low, active_high = task_low, task_high
        if mpu_syscall_active(syscall, raw_psp):
            assert syscall is not None
            active_low, active_high = syscall.syscall_low, syscall.syscall_high
        if raw_psp == psp:
            before_seed, _reason = _saved_seed(
                context=effective,
                top=task_top,
                read=read,
                low=active_low,
                high=active_high,
                exit_pc=exit_pc,
                first_start=False,
                is_entry=None,
                stkalign=stkalign,
                context_low=context_low,
                context_high=context_high,
            )
            if before_seed is not None:
                return SchedulerStage("switch-before-update", "old", "saved-tcb", pc)
            return _AMBIGUOUS_SWITCH_REASON
        after_seed, _reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=active_low,
            high=active_high,
            exit_pc=exit_pc,
            first_start=False,
            is_entry=is_entry,
            stkalign=stkalign,
            allow_unstarted=True,
            context_low=context_low,
            context_high=context_high,
        )
        if after_seed is not None:
            return SchedulerStage("switch-after-update", "new", "saved-tcb", pc)
        return _AMBIGUOUS_SWITCH_REASON
    if not context.fpu and fpu_context is None:
        evidenced: bool | str = False
    else:
        slot = CM33_EXC_RETURN_SLOT if is_cm33 else CM4F_EXC_RETURN_SLOT
        evidenced = _saved_slot_extended(
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            fpu=context.fpu,
            slot=slot,
        )
        if isinstance(evidenced, str):
            return _AMBIGUOUS_SWITCH_REASON
    effective = _resolve_pair_profile(context, evidenced, fpu_context)
    if isinstance(effective, str) or effective.status_offset is None:
        return _AMBIGUOUS_SWITCH_REASON
    sw_size = effective.status_offset - _HARDWARE_XPSR_OFFSET
    hw_size = _EXTENDED_HARDWARE_FRAME_SIZE if effective.fpu else _HARDWARE_FRAME_SIZE

    if (
        task_low <= task_top < psp <= task_high
        and task_top + sw_size == psp
        and frame_in_bounds(task_low, task_high, psp, hw_size)
    ):
        before_seed, _reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            first_start=False,
            is_entry=None,
            stkalign=stkalign,
        )
        if before_seed is not None:
            return SchedulerStage("switch-before-update", "old", "saved-tcb", pc)
        return _AMBIGUOUS_SWITCH_REASON

    if not (task_low <= psp <= task_high) and frame_in_bounds(
        task_low, task_high, task_top, sw_size
    ):
        after_seed, _reason = _saved_seed(
            context=effective,
            top=task_top,
            read=read,
            low=task_low,
            high=task_high,
            exit_pc=exit_pc,
            first_start=False,
            is_entry=is_entry,
            stkalign=stkalign,
            allow_unstarted=True,
        )
        if after_seed is not None:
            return SchedulerStage("switch-after-update", "new", "saved-tcb", pc)
    return _AMBIGUOUS_SWITCH_REASON


def resolve_riscv_switch_runtime_stage(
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
    is_entry: Callable[[int], bool] | None,  # noqa: ARG001 - Arm/RISC-V resolver API symmetry
    irq_bounds: tuple[int, int] | None,
    elf: ElfImage | None,
    find_interrupted_task: Callable[
        [
            RiscvSnapshot,
            SavedStackContext,
            SavedStackContext | None,
            int | None,
            int | None,
        ],
        tuple[int, int] | str,
    ]
    | None,
    fpu_context: SavedStackContext | None = None,
) -> RiscvSchedulerStage | str:
    """Classify a RISC-V ``vTaskSwitchContext`` stop from trap CSRs and TCB frames."""
    if snapshot.xlen != profile.xlen or context.pointer_size != profile.word_size:
        return "scheduler-profile-unsupported-image"
    if current_tcb != task_tcb:
        return "scheduler-current-tcb-mismatch"
    if task_top <= 0:
        return "scheduler-saved-context-unavailable"
    probe_stage = replace(stage, name="switch-before-update")
    csr_state = _riscv_trap_csrs_ok(profile, probe_stage, snapshot, elf=elf, read=read)
    if isinstance(csr_state, str):
        return csr_state
    if irq_bounds is None:
        return "exception-stack-bounds-unavailable"
    if not irq_bounds[0] <= snapshot.sp <= irq_bounds[1]:
        return "exception-stack-outside-bounds"
    is_interrupt, cause_code = csr_state
    expected_epc = _riscv_resume_pc(
        snapshot,
        is_interrupt=is_interrupt,
        cause_code=cause_code,
        mask=u_xlen_mask(profile.xlen),
    )
    if expected_epc is None or expected_epc <= 0:
        return "exception-context-unproven"

    if riscv_interrupted_frame_matches(
        task_top,
        task_low,
        task_high,
        snapshot,
        context,
        read=read,
        endian=endian,
        expected_epc=expected_epc,
        mstatus_offset=profile.mstatus_offset,
        fpu_context=fpu_context,
    ):
        return RiscvSchedulerStage(
            "switch-before-update",
            "old",
            "saved-tcb",
            stage.pc,
            "vTaskSwitchContext",
            "vTaskSwitchContext before pxCurrentTCB update (runtime CSR/frame match)",
        )

    if fpu_context is not None:
        seed, _reason = decode_riscv_saved_context(
            task_top,
            read,
            basic=context,
            fpu=fpu_context,
            mstatus_offset=profile.mstatus_offset,
            endian=endian,
            stack_low=task_low,
            stack_high=task_high,
        )
    else:
        seed, _reason = decode_saved_context(
            context,
            task_top,
            read,
            endian=endian,
            stack_low=task_low,
            stack_high=task_high,
        )
    if seed is not None and find_interrupted_task is not None:
        owner = find_interrupted_task(
            snapshot,
            context,
            fpu_context,
            profile.mstatus_offset,
            exit_pc,
        )
        if isinstance(owner, tuple) and owner[0] != current_tcb:
            return RiscvSchedulerStage(
                "switch-after-update",
                "new",
                "saved-tcb",
                stage.pc,
                "vTaskSwitchContext",
                "vTaskSwitchContext after pxCurrentTCB update (distinct outgoing task matched)",
            )
    return _AMBIGUOUS_SWITCH_REASON
