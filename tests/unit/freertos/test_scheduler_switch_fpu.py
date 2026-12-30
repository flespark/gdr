"""FreeRTOS scheduler-transition seeds for FPU task layouts (synthetic)."""

from __future__ import annotations

from freertos.backtrace.arm_scheduler_switch import (
    SchedulerProfile,
    SchedulerStage,
)
from freertos.backtrace.scheduler_seed_arm import build_stage_seed
from freertos.backtrace.unwind import (
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV7M_INTEGER,
)

TASK_TCB = 0x20001000
TASK_TOP = 0x20002004
TASK_LOW = 0x20001000
TASK_HIGH = 0x20003000
EXIT_PC = 0x2000
ENTRY_PC = 0x3000
FD = 0xFFFFFFFD
ED = 0xFFFFFFED


class _Memory:
    """Sparse word memory; unmapped reads fail closed."""

    def __init__(self) -> None:
        self.words: dict[int, bytes] = {}

    def word(self, address: int, value: int) -> None:
        self.words[address] = value.to_bytes(4, "little")

    def __call__(self, address: int, size: int) -> bytes | None:
        if size == 4 and address in self.words:
            return self.words[address]
        return None


def _profile() -> SchedulerProfile:
    return SchedulerProfile(
        profile_id="test-fpu",
        fingerprint="test",
        port="arm-cm4f",
        pendsv_start=0x1000,
        pendsv_end=0x1100,
        svc_start=0x1200,
        svc_end=0x1300,
        start_first_start=0x1400,
        start_first_end=0x1500,
        switch_start=0x1600,
        switch_end=0x1700,
        pendsv_entry=0x1000,
        pendsv_save_pending=0x1020,
        pendsv_save_written=0x1040,
        pendsv_writeback=0x1060,
        pendsv_switch_call=0x1080,
        pendsv_after_switch=0x1090,
        pendsv_select=0x10A0,
        pendsv_saved_sp=0x10B0,
        pendsv_restored_pending_psp=0x10C0,
        pendsv_psp_written=0x10D0,
        pendsv_exception_return=0x10E0,
        svc_entry=0x1200,
        svc_saved_sp=0x1220,
        svc_restored_pending_psp=0x1240,
        svc_psp_written=0x1260,
        svc_exception_return=0x1280,
        start_first_svc=0x1400,
        switch_entry=0x1600,
        switch_update=0x1620,
        switch_after_update=0x1640,
        switch_return=0x1650,
        px_current_tcb=0x2000,
    )


def _registers(overrides: dict[int, int] | None = None) -> dict[int, int]:
    registers = {register: 0x40 + register - 4 for register in range(4, 12)}
    registers.update({13: TASK_HIGH, 14: FD, 15: 0x1000})
    if overrides:
        registers.update(overrides)
    return registers


def _write_fpu_block(
    memory: _Memory, top: int, *, pc: int = 0x1000, lr: int = EXIT_PC
) -> None:
    for index in range(8):
        memory.word(top + index * 4, 0x40 + index)
    memory.word(top + 32, ED)
    for index in range(16):
        memory.word(top + 36 + index * 4, 0xFFFFFFFF)
    memory.word(top + 100, 1)
    memory.word(top + 104, 2)
    memory.word(top + 108, 3)
    memory.word(top + 112, 4)
    memory.word(top + 116, 12)
    memory.word(top + 120, lr)
    memory.word(top + 124, pc)
    memory.word(top + 128, 0x61000000)


def _write_cm4f_basic_block(
    memory: _Memory, top: int, *, pc: int = 0x1000, lr: int = EXIT_PC
) -> None:
    for index in range(8):
        memory.word(top + index * 4, 0x40 + index)
    memory.word(top + 32, FD)
    memory.word(top + 36, 0)
    memory.word(top + 40, 0x2000)
    memory.word(top + 44, 0x100)
    memory.word(top + 48, 0x200)
    memory.word(top + 52, 0x300)
    memory.word(top + 56, lr)
    memory.word(top + 60, pc)
    memory.word(top + 64, 0x61000000)


def _write_cm4f_initial(
    memory: _Memory, top: int, *, pc: int = ENTRY_PC, lr: int = EXIT_PC
) -> None:
    for index in range(8):
        memory.word(top + index * 4, 0xA5A5A5A5)
    memory.word(top + 32, FD)
    memory.word(top + 36, 0)
    memory.word(top + 40, 0)
    memory.word(top + 44, 0)
    memory.word(top + 48, 0)
    memory.word(top + 52, 0)
    memory.word(top + 56, lr)
    memory.word(top + 60, pc)
    memory.word(top + 64, 0x01000000)


def _build(
    profile,
    stage,
    memory,
    registers,
    *,
    psp,
    xpsr,
    context,
    task_top=TASK_TOP,
    fpu_context=None,
):
    return build_stage_seed(
        profile,
        stage,
        read=memory,
        context=context,
        task_tcb=TASK_TCB,
        task_top=task_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=psp,
        msp=TASK_HIGH,
        registers=registers,
        xpsr=xpsr,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda address: address == ENTRY_PC,
        fpu_context=fpu_context,
    )


def test_basic_context_upgrades_through_supplied_fpu_pair():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000)
    seed = _build(
        profile,
        stage,
        memory,
        _registers({14: ED}),
        psp=TASK_TOP + 100,
        xpsr=0x0100000E,
        context=ARMV7M_CM4F_BASIC,
        fpu_context=ARMV7M_CM4F_FPU,
    )
    assert not isinstance(seed, str)
    assert seed.seed.sp == TASK_TOP + 204


def test_basic_context_without_pair_refuses_extended_frame():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000)
    assert (
        _build(
            profile,
            stage,
            memory,
            _registers({14: ED}),
            psp=TASK_TOP + 100,
            xpsr=0x0100000E,
            context=ARMV7M_CM4F_BASIC,
        )
        == "scheduler-fpu-context-unproven"
    )


def test_fpu_pendsv_entry_live_frame_restores_caller_sp():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000)
    seed = _build(
        profile,
        stage,
        memory,
        _registers({14: ED}),
        psp=TASK_TOP + 100,
        xpsr=0x0100000E,
        context=ARMV7M_CM4F_FPU,
    )
    assert not isinstance(seed, str)
    assert seed.seed.pc == 0x1000
    assert seed.seed.sp == TASK_TOP + 204


def test_fpu_context_refuses_basic_live_frame():
    profile = _profile()
    memory = _Memory()
    _write_cm4f_basic_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000)
    assert (
        _build(
            profile,
            stage,
            memory,
            _registers({14: FD}),
            psp=TASK_TOP + 36,
            xpsr=0x0100000E,
            context=ARMV7M_CM4F_FPU,
        )
        == "scheduler-fpu-context-unproven"
    )


def test_saved_tcb_decodes_fpu_target_after_basic_interrupt():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP, lr=EXIT_PC)
    stage = SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1060)
    seed = _build(
        profile,
        stage,
        memory,
        _registers({14: FD}),
        psp=TASK_TOP + 100,
        xpsr=0x0100000E,
        context=ARMV7M_CM4F_FPU,
    )
    assert not isinstance(seed, str)
    assert seed.seed.sp == TASK_TOP + 204


def test_basic_context_refuses_fpu_saved_slot():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1060)
    assert (
        _build(
            profile,
            stage,
            memory,
            _registers({14: FD}),
            psp=TASK_TOP + 100,
            xpsr=0x0100000E,
            context=ARMV7M_INTEGER,
        )
        == "scheduler-fpu-context-unproven"
    )


def test_fpu_exception_return_accepts_extended_lr():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-exception-return", "new", "live-frame-new", 0x10E0)
    seed = _build(
        profile,
        stage,
        memory,
        _registers({14: ED}),
        psp=TASK_TOP + 100,
        xpsr=0x0100000E,
        context=ARMV7M_CM4F_FPU,
    )
    assert not isinstance(seed, str)
    assert seed.seed.sp == TASK_TOP + 204


def test_cm4f_basic_geometry_uses_36_byte_software_block():
    profile = _profile()
    memory = _Memory()
    _write_cm4f_basic_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000)
    seed = _build(
        profile,
        stage,
        memory,
        _registers({14: FD}),
        psp=TASK_TOP + 36,
        xpsr=0x0100000E,
        context=ARMV7M_CM4F_BASIC,
    )
    assert not isinstance(seed, str)
    assert seed.seed.sp == TASK_TOP + 68


def test_first_start_with_fpu_context_is_refused():
    profile = _profile()
    memory = _Memory()
    _write_cm4f_initial(memory, TASK_TOP)
    stage = SchedulerStage("svc-entry", "new", "first-start-saved", 0x1200)
    assert (
        _build(
            profile,
            stage,
            memory,
            _registers({14: 0xFFFFFFF9}),
            psp=TASK_TOP + 68,
            xpsr=0x0100000B,
            context=ARMV7M_CM4F_FPU,
        )
        == "scheduler-fpu-context-unproven"
    )


def test_switch_stage_with_fpu_slot_decodes_saved_tcb():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP, lr=EXIT_PC)
    stage = SchedulerStage("switch-entry", "old", "saved-tcb", 0x1600)
    seed = _build(
        profile,
        stage,
        memory,
        _registers({14: 0x1650}),
        psp=TASK_TOP + 100,
        xpsr=0x0100000E,
        context=ARMV7M_CM4F_FPU,
    )
    assert not isinstance(seed, str)
    assert seed.seed.sp == TASK_TOP + 204


def test_cm4f_pendsv_admits_unstarted_basic_task_and_refuses_unproven():
    profile = _profile()
    memory = _Memory()
    _write_cm4f_initial(memory, TASK_TOP)
    fill_regs = dict.fromkeys(range(4, 12), 0xA5A5A5A5)
    for stage_name, psp, extra in (
        ("pendsv-saved-sp", TASK_LOW + 0x100, {0: TASK_TOP}),
        ("pendsv-restored-pending-psp", TASK_LOW + 0x100, {0: TASK_TOP + 36}),
        ("pendsv-exception-return", TASK_TOP + 36, {14: FD}),
    ):
        seed_kind = (
            "saved-tcb"
            if stage_name == "pendsv-saved-sp"
            else "restore-buffer"
            if stage_name == "pendsv-restored-pending-psp"
            else "live-frame-new"
        )
        stage = SchedulerStage(stage_name, "new", seed_kind, 0x10B0)
        seed = _build(
            profile,
            stage,
            memory,
            _registers({**fill_regs, **extra}),
            psp=psp,
            xpsr=0x0100000E,
            context=ARMV7M_CM4F_BASIC,
        )
        assert not isinstance(seed, str), (stage_name, seed)
        assert seed.seed.source == "unstarted"
        assert seed.seed.pc == ENTRY_PC
        assert seed.seed.root_pc == ENTRY_PC
        assert seed.seed.root_reason == "task-entry"

        refusal = build_stage_seed(
            profile,
            stage,
            read=memory,
            context=ARMV7M_CM4F_BASIC,
            task_tcb=TASK_TCB,
            task_top=TASK_TOP,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp,
            msp=TASK_HIGH,
            registers=_registers({**fill_regs, **extra}),
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda _pc: False,
            fpu_context=ARMV7M_CM4F_FPU,
        )
        assert refusal == "scheduler-unstarted-selection-unproven"


def test_saved_slot_read_is_bounded_by_the_task_stack():
    profile = _profile()
    memory = _Memory()
    _write_cm4f_basic_block(memory, TASK_TOP)
    memory.word(TASK_TOP + 32, ED)
    stage = SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1060)
    refusal = build_stage_seed(
        profile,
        stage,
        read=memory,
        context=ARMV7M_CM4F_BASIC,
        task_tcb=TASK_TCB,
        task_top=TASK_TOP,
        task_low=TASK_LOW,
        task_high=TASK_TOP + 34,
        psp=TASK_TOP + 36,
        msp=TASK_HIGH,
        registers=_registers({14: FD}),
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda address: address == ENTRY_PC,
    )
    assert refusal == "scheduler-context-unreadable"


def test_fpu_live_frame_requires_the_extended_frame_inside_the_stack():
    profile = _profile()
    memory = _Memory()
    _write_fpu_block(memory, TASK_TOP)
    stage = SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000)
    psp = TASK_HIGH - 0x40

    def _build(context, lr):
        return build_stage_seed(
            profile,
            stage,
            read=memory,
            context=context,
            task_tcb=TASK_TCB,
            task_top=TASK_TOP,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp,
            msp=TASK_HIGH,
            registers=_registers({14: lr}),
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda address: address == ENTRY_PC,
        )

    assert _build(ARMV7M_CM4F_FPU, ED) == "scheduler-psp-outside-task-stack"
    assert _build(ARMV7M_CM4F_BASIC, FD) == "scheduler-context-unreadable"


# --- Armv8-M Mainline MPU v2 FPU states --------------------------------------

from freertos.backtrace.unwind import (  # noqa: E402
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
)

_MPU_CTX_LOW = 0x20001000
_MPU_CTX_HIGH = _MPU_CTX_LOW + 216
_MPU_TOP = _MPU_CTX_LOW + 212
_MPU_TASK_LOW = 0x28000000
_MPU_TASK_HIGH = 0x28001000
_MPU_PSP = _MPU_TASK_HIGH - 0x200
_MPU_TCB = 0x20002000
_MPU_ENTRY = 0x10001234
_MPU_EXIT = 0x10009999
_MPU_MSP = 0x20004000


class _MpuFpuMemory(_Memory):
    def __call__(self, address: int, size: int) -> bytes | None:
        if size != 4 or address not in self.words:
            return None
        return self.words[address]


def _mpu_fpu_profile() -> SchedulerProfile:
    return SchedulerProfile(
        profile_id="test-mpu-fpu",
        fingerprint="mpufpu",
        port="arm-cm33-mpu-fpu",
        pendsv_start=0x1000,
        pendsv_end=0x1100,
        svc_start=0x2000,
        svc_end=0x2100,
        start_first_start=0x3000,
        start_first_end=0x3100,
        switch_start=0x4000,
        switch_end=0x4100,
        pendsv_entry=0x1000,
        pendsv_save_pending=0x1010,
        pendsv_save_written=None,
        pendsv_writeback=0x1040,
        pendsv_switch_call=0x1050,
        pendsv_after_switch=0x1060,
        pendsv_select=0x1090,
        pendsv_saved_sp=0x10A0,
        pendsv_restored_pending_psp=0x10B0,
        pendsv_psp_written=None,
        pendsv_exception_return=0x10D0,
        svc_entry=0x2000,
        svc_saved_sp=0x2020,
        svc_restored_pending_psp=0x2030,
        svc_psp_written=0x2050,
        svc_exception_return=0x2060,
        start_first_svc=0x3000,
        switch_entry=0x4000,
        switch_update=0x4020,
        switch_after_update=0x4024,
        switch_return=0x1060,
        px_current_tcb=0x28000114,
        context_in_tcb=True,
        mpu_regions=8,
        pendsv_save_partial=0x1020,
        pendsv_program_mpu=0x1070,
        pendsv_restore_context=0x1080,
        pendsv_restore_context_done=0x10C0,
        svc_restore_context_done=0x2040,
        switch_spans=((0x4000, 0x4100),),
    )


def _mpu_fpu_saved_memory(
    memory: _MpuFpuMemory,
    *,
    top: int = _MPU_TOP,
    r4vals: tuple[int, ...] = tuple(0x40 + index for index in range(8)),
    psp: int = _MPU_PSP,
    psplim: int = _MPU_TASK_LOW,
    exc: int = 0xFFFFFFED,
    pc: int = _MPU_ENTRY,
    lr: int = _MPU_EXIT,
    xpsr: int = 0x01000000,
) -> None:
    for index, value in enumerate(r4vals):
        memory.word(top - 80 + index * 4, value)
    for index in range(5):
        memory.word(top - 48 + index * 4, 0x100 + index)
    memory.word(top - 28, lr)
    memory.word(top - 24, pc)
    memory.word(top - 20, xpsr)
    memory.word(top - 16, psp)
    memory.word(top - 12, psplim)
    memory.word(top - 4, exc)


def _mpu_fpu_frame(
    memory: _MpuFpuMemory,
    *,
    base: int = _MPU_PSP,
    pc: int = _MPU_ENTRY,
    lr: int = _MPU_EXIT,
    xpsr: int = 0x01000000,
) -> None:
    for index, value in enumerate((0x200, 0x201, 0x202, 0x203, 0x212)):
        memory.word(base + index * 4, value)
    memory.word(base + 20, lr)
    memory.word(base + 24, pc)
    memory.word(base + 28, xpsr)


def _mpu_fpu_registers(
    r4vals: tuple[int, ...] = tuple(0x40 + index for index in range(8)),
    *,
    lr: int = 0xFFFFFFED,
    overrides: dict[int, int] | None = None,
) -> dict[int, int]:
    registers = {register: r4vals[register - 4] for register in range(4, 12)}
    registers.update(
        {0: 0, 1: 0, 2: _MPU_PSP, 3: 0, 12: 0, 13: _MPU_MSP, 14: lr, 15: _MPU_ENTRY}
    )
    if overrides:
        registers.update(overrides)
    return registers


def _mpu_fpu_build(
    profile,
    stage,
    memory,
    registers,
    *,
    context=ARMV8M_MAINLINE_MPU_FPU,
    fpu_context=None,
    task_top=_MPU_TOP,
    psp=_MPU_PSP,
    source_context_low=_MPU_CTX_LOW,
    source_context_high=_MPU_CTX_HIGH,
    live_psplim=_MPU_TASK_LOW,
    xpsr: int = 0x0100000E,
):
    from freertos.backtrace.scheduler_seed_arm import build_stage_seed

    return build_stage_seed(
        profile,
        stage,
        read=memory,
        context=context,
        task_tcb=_MPU_TCB,
        task_top=task_top,
        task_low=_MPU_TASK_LOW,
        task_high=_MPU_TASK_HIGH,
        psp=psp,
        msp=_MPU_MSP,
        registers=registers,
        xpsr=xpsr,
        stkalign=True,
        current_tcb=_MPU_TCB,
        exit_pc=_MPU_EXIT,
        is_entry=lambda address: address == _MPU_ENTRY,
        fpu_context=fpu_context,
        live_psplim=live_psplim,
        context_low=source_context_low,
        context_high=source_context_high,
    )


def test_cm33_mpu_fpu_saved_extended_context_and_restore_stages():
    profile = _mpu_fpu_profile()
    memory = _MpuFpuMemory()
    _mpu_fpu_saved_memory(memory)
    _mpu_fpu_frame(memory)
    for stage in (
        SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
        SchedulerStage("pendsv-program-mpu", "new", "saved-tcb", 0x1070),
        SchedulerStage("pendsv-restore-context", "new", "saved-tcb", 0x1080),
        SchedulerStage("pendsv-select", "new", "saved-tcb", 0x1090),
        SchedulerStage("pendsv-saved-sp", "new", "saved-tcb", 0x10A0),
        SchedulerStage("pendsv-restore-general-regs", "new", "saved-tcb", 0x10B0),
        SchedulerStage("pendsv-restore-context-done", "new", "saved-tcb", 0x10C0),
    ):
        overrides: dict[int, int] = {}
        if stage.name == "pendsv-select":
            overrides[0] = _MPU_TCB
        if stage.name == "pendsv-saved-sp":
            overrides[1] = _MPU_TOP
        seed = _mpu_fpu_build(
            profile,
            stage,
            memory,
            _mpu_fpu_registers(overrides=overrides),
        )
        assert not isinstance(seed, str), (stage.name, seed)
        assert seed.seed.source == "saved"
        assert seed.seed.sp == _MPU_PSP + 104
        assert [seed.seed.regs[register] for register in range(4, 12)] == [
            0x40 + index for index in range(8)
        ]

    for stage in (
        SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
        SchedulerStage("pendsv-save-pending", "old", "live-frame", 0x1010),
        SchedulerStage("pendsv-exception-return", "new", "live-frame-new", 0x10D0),
    ):
        seed = _mpu_fpu_build(profile, stage, memory, _mpu_fpu_registers())
        assert not isinstance(seed, str), (stage.name, seed)
        assert seed.seed.source == "current"
        assert seed.seed.sp == _MPU_PSP + 104


def test_cm33_mpu_fpu_save_partial_and_unstarted_proofs():
    profile = _mpu_fpu_profile()
    memory = _MpuFpuMemory()
    initial = (
        0x04040404,
        0x05050505,
        0x06060606,
        0x07070707,
        0x08080808,
        0x09090909,
        0x10101010,
        0x11111111,
    )
    for index, value in enumerate(initial):
        memory.word(_MPU_CTX_LOW + 132 + index * 4, value)
    _mpu_fpu_frame(memory)
    partial = _mpu_fpu_build(
        profile,
        SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
        memory,
        _mpu_fpu_registers(tuple(0xDEAD0000 + index for index in range(8))),
        task_top=_MPU_CTX_LOW,
    )
    assert not isinstance(partial, str), partial
    assert [partial.seed.regs[register] for register in range(4, 12)] == list(initial)
    assert partial.seed.sp == _MPU_PSP + 104

    initial_memory = _MpuFpuMemory()
    _mpu_fpu_saved_memory(
        initial_memory,
        top=_MPU_CTX_LOW + 80,
        r4vals=initial,
        exc=0xFFFFFFFD,
        pc=_MPU_ENTRY | 1,
        lr=_MPU_EXIT | 1,
    )
    _mpu_fpu_frame(initial_memory, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT | 1)
    incoming = _mpu_fpu_build(
        profile,
        SchedulerStage("pendsv-exception-return", "new", "live-frame-new", 0x10D0),
        initial_memory,
        _mpu_fpu_registers(initial, lr=0xFFFFFFFD),
        context=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu_context=ARMV8M_MAINLINE_MPU_FPU,
        task_top=_MPU_CTX_LOW + 80,
    )
    assert not isinstance(incoming, str), incoming
    assert incoming.seed.source == "unstarted"
    assert incoming.seed.root_reason == "task-entry"

    saved_incoming = _mpu_fpu_build(
        profile,
        SchedulerStage("pendsv-after-switch", "new", "saved-tcb", 0x1060),
        initial_memory,
        _mpu_fpu_registers(initial, lr=0xFFFFFFFD),
        context=ARMV8M_MAINLINE_MPU_INTEGER,
        fpu_context=ARMV8M_MAINLINE_MPU_FPU,
        task_top=_MPU_CTX_LOW + 80,
    )
    assert not isinstance(saved_incoming, str), saved_incoming
    assert saved_incoming.seed.source == "unstarted"

    # First-start FPU context is always built basic; an extended initial context
    # is refused.
    first_start = _mpu_fpu_build(
        profile,
        SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
        initial_memory,
        _mpu_fpu_registers(initial, lr=0x10001235),
        task_top=_MPU_CTX_LOW + 80,
        xpsr=0x0100000B,
    )
    assert first_start == "scheduler-fpu-context-unproven"

    # Fail-closed FPU proof gaps.
    assert (
        _mpu_fpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
            memory,
            _mpu_fpu_registers(),
            context=ARMV8M_MAINLINE_MPU_INTEGER,
        )
        == "scheduler-fpu-context-unproven"
    )
    assert (
        _mpu_fpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            initial_memory,
            _mpu_fpu_registers(tuple(range(8)), lr=0xFFFFFFFD),
            context=ARMV8M_MAINLINE_MPU_FPU,
            task_top=_MPU_CTX_LOW + 80,
        )
        == "scheduler-fpu-context-unproven"
    )
    assert (
        _mpu_fpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
            memory,
            _mpu_fpu_registers(),
            psp=_MPU_PSP + 4,
        )
        == "exception-frame-alignment-invalid"
    )
