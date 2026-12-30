"""Arm Cortex-M3 scheduler-transition profile and stage-seed regression.

The byte sequences are the compiled V10.3.1 ``portable/GCC/ARM_CM3`` bodies
captured from the fixture; the synthetic image only makes them independent of
the cache and lets every malformed variant be constructed.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import cast

import pytest

from core.backtrace.unwind import SeedFrame
from core.elf import SHF_EXECINSTR, CodeSymbol, ElfImage, ElfSection, Endian
from core.insn_thumb import (
    decode_thumb32 as _decode_thumb32,
)
from core.insn_thumb import (
    semantic_token as _semantic_token,
)
from core.stack_frame_parser import SavedStackContext
from freertos.backtrace.arm_scheduler_switch import (
    SchedulerProfile,
    SchedulerStage,
    build_profile,
    classify_stage,
)
from freertos.backtrace.scheduler_seed_arm import build_stage_seed
from freertos.backtrace.unwind import ARMV7M_INTEGER
from tests.support.loader import (
    cached_elfs,
    parse_cached_fixture_path,
)

PENDSV = bytes.fromhex(
    "eff30980bff36f8f0d4b1a6820e9f00f106008b54ff0040080f31188fef7ccfb4ff000"
    "0080f31188bde8084019680868b0e8f00f80f30988bff36f8f704700bfb8010020"
)
SVC = bytes.fromhex(
    "074b19680868b0e8f00f80f30988bff36f8f4ff0000080f311884ef00d0e7047b8010020"
)
START_FIRST = bytes.fromhex("06480068006880f3088862b661b6bff34f8fbff36f8f00df00bf")
SWITCH = bytes.fromhex(
    "334b1b681bb1334b01221a60704710b5304b00221a60fff733fc2f4b18602f4b1b6898"
    "4205d92e4a11680a6ec31a1a440a662a4b18602a4b1b681b6b1a68b2f1a53f03d15a68"
    "b2f1a53f2bd0244b186819683431fff718f9224b1c68b4fa84f4e4b2c4f11f0404eb84"
    "039b001e4ad3580bb31d4904eb840301eb83035a6852685a6004eb84039b0008330b44"
    "9a4217d004eb8404144b03eb84035b68da68104b1a6010bd9a68b2f1a53fcfd1db68b3"
    "f1a53fcbd1d0e740f6e130fff77df8d8e7516804eb8402084b03eb82035960dfe7a400"
    "0020b80000209c000020a0000020b8010020c400002040010020"
)

PENDSV_START = 0x2850
SVC_START = 0x27C0
START_START = 0x2744
SWITCH_START = 0x1008
TCB_POINTER = 0x200001B8
EXIT_PC = 0x2000
ENTRY_PC = 0x3000
TASK_TCB = 0x20001000
TASK_TOP = 0x20002000
TASK_LOW = 0x20001000
TASK_HIGH = 0x20003000

_STAGE_NAMES = {
    "pendsv-entry": "pendsv_entry",
    "pendsv-save-pending": "pendsv_save_pending",
    "pendsv-save-written": "pendsv_save_written",
    "pendsv-writeback": "pendsv_writeback",
    "pendsv-switch-call": "pendsv_switch_call",
    "pendsv-after-switch": "pendsv_after_switch",
    "pendsv-select": "pendsv_select",
    "pendsv-saved-sp": "pendsv_saved_sp",
    "pendsv-restored-pending-psp": "pendsv_restored_pending_psp",
    "pendsv-psp-written": "pendsv_psp_written",
    "pendsv-exception-return": "pendsv_exception_return",
    "svc-entry": "svc_entry",
    "svc-saved-sp": "svc_saved_sp",
    "svc-restored-pending-psp": "svc_restored_pending_psp",
    "svc-psp-written": "svc_psp_written",
    "svc-exception-return": "svc_exception_return",
    "switch-entry": "switch_entry",
    "switch-before-update": "switch_update",
    "switch-after-update": "switch_after_update",
}


def _image(
    *,
    pendsv: bytes = PENDSV,
    svc: bytes = SVC,
    start_first: bytes = START_FIRST,
    switch: bytes = SWITCH,
    symbols: tuple | None = None,
    offset: int = 0,
    data_offset: int = 0,
    endian: Endian = "little",
) -> ElfImage:
    data = bytearray(0x5000)
    for start, body in (
        (PENDSV_START + offset, pendsv),
        (SVC_START + offset, svc),
        (START_START + offset, start_first),
        (SWITCH_START + offset, switch),
    ):
        data[start : start + len(body)] = body
    data[START_START + offset + 0x1C : START_START + offset + 0x20] = (
        0xE000ED08
    ).to_bytes(4, "little")
    if symbols is None:
        symbols = (
            ("PendSV_Handler", PENDSV_START + offset, len(PENDSV)),
            ("SVC_Handler", SVC_START + offset, len(SVC)),
            ("prvPortStartFirstTask", START_START + offset, len(START_FIRST)),
            ("vTaskSwitchContext", SWITCH_START + offset, len(SWITCH)),
        )
    return ElfImage(
        pointer_size=4,
        endian=endian,
        machine=40,
        sections=(ElfSection(".text", 0, bytes(data), SHF_EXECINSTR, 1),),
        symbols=tuple(
            CodeSymbol(name, start, size)
            for name, start, size in (
                *symbols,
                ("gdr_runtime_timer_value", 0x888 + offset, 12),
                ("vApplicationStackOverflowHook", 0x290 + offset, 10),
                ("gdr_fixture_assert_failed", 0x1C0 + offset, 18),
            )
        ),
        anchors=(
            ("pxCurrentTCB", TCB_POINTER + data_offset),
            ("uxSchedulerSuspended", 0x200000A4 + data_offset),
            ("xYieldPending", 0x200000B8 + data_offset),
            ("ulTotalRunTime", 0x2000009C + data_offset),
            ("ulTaskSwitchedInTime", 0x200000A0 + data_offset),
            ("uxTopReadyPriority", 0x200000C4 + data_offset),
            ("pxReadyTasksLists", 0x20000140 + data_offset),
        ),
    )


def _profile():
    profile, reason = build_profile(_image())
    assert reason == "ok", reason
    assert profile is not None
    return profile


class _Memory(dict[int, int]):
    def read(self, address: int, size: int) -> bytes | None:
        values = []
        for offset in range(0, size, 4):
            value = self.get(address + offset)
            if value is None:
                return None
            values.append(value.to_bytes(4, "little"))
        return b"".join(values)


def _write_context(
    memory: _Memory,
    top: int,
    *,
    core: tuple[int, ...],
    pc: int = 0x1000,
    lr: int = EXIT_PC,
    xpsr: int = 0x01000000,
) -> None:
    words = list(core) + [0, 0, 0, 0, 0, lr, pc, xpsr]
    for index, value in enumerate(words):
        memory[top + index * 4] = value


def _registers(overrides: dict[int, int] | None = None) -> dict[int, int]:
    registers = {register: 0x4000 + register for register in range(13)}
    registers.update({13: TASK_HIGH, 14: 0xFFFFFFFD, 15: 0x1000})
    if overrides:
        registers.update(overrides)
    return registers


def _stage(profile, name: str) -> SchedulerStage:
    stage = classify_stage(profile, getattr(profile, _STAGE_NAMES[name]))
    assert isinstance(stage, SchedulerStage), stage
    assert stage.name == name, stage
    return stage


def _build(
    profile,
    stage,
    memory,
    registers,
    *,
    psp,
    xpsr,
    current=TASK_TCB,
    context: SavedStackContext = ARMV7M_INTEGER,
    is_entry=lambda address: address == ENTRY_PC,
    stkalign=True,
    task_top=TASK_TOP,
):
    return build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=context,
        task_tcb=TASK_TCB,
        task_top=task_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=psp,
        msp=TASK_HIGH,
        registers=registers,
        xpsr=xpsr,
        stkalign=stkalign,
        current_tcb=current,
        exit_pc=EXIT_PC,
        is_entry=is_entry,
    )


def _saved_memory(core: tuple[int, ...] = tuple(0x40 + i for i in range(8))):
    memory = _Memory()
    _write_context(memory, TASK_TOP, core=core)
    return memory


def _matching_registers():
    return _registers({register: 0x40 + register - 4 for register in range(4, 12)})


def test_compiled_sequences_yield_every_exact_stage():
    profile = _profile()
    assert profile.port == "arm-cm3"
    assert profile.profile_id == "freertos/armv7-m/arm-cm3-pendsv-v1"
    assert profile.switch_return == profile.pendsv_after_switch
    expected_meta = {
        "pendsv-entry": ("old", "live-frame"),
        "pendsv-save-pending": ("old", "live-frame"),
        "pendsv-save-written": ("old", "saved-buffer"),
        "pendsv-writeback": ("old", "saved-tcb"),
        "pendsv-switch-call": ("old", "saved-tcb"),
        "pendsv-after-switch": ("new", "saved-tcb"),
        "pendsv-select": ("new", "saved-tcb"),
        "pendsv-saved-sp": ("new", "saved-tcb"),
        "pendsv-restored-pending-psp": ("new", "restore-buffer"),
        "pendsv-psp-written": ("new", "live-frame-new"),
        "pendsv-exception-return": ("new", "live-frame-new"),
        "svc-entry": ("new", "first-start-saved"),
        "svc-saved-sp": ("new", "first-start-saved"),
        "svc-restored-pending-psp": ("new", "first-start-buffer"),
        "svc-psp-written": ("new", "first-start-live"),
        "svc-exception-return": ("new", "first-start-live"),
        "switch-entry": ("old", "saved-tcb"),
        "switch-before-update": ("old", "saved-tcb"),
        "switch-after-update": ("new", "saved-tcb"),
    }
    for name in _STAGE_NAMES:
        st = _stage(profile, name)
        owner, seed = expected_meta[name]
        pc = getattr(profile, _STAGE_NAMES[name])
        assert st == SchedulerStage(name, owner, seed, pc)
    pending = classify_stage(profile, profile.start_first_svc)
    assert pending == SchedulerStage(
        "start-first-svc-pending", "pending", "none", profile.start_first_svc
    )
    assert profile.switch_post_pcs
    for post_pc in profile.switch_post_pcs:
        if post_pc != profile.switch_after_update:
            assert classify_stage(profile, post_pc) == SchedulerStage(
                "switch-after-update", "new", "saved-tcb", post_pc
            )
            break
    synthetic_post = profile.switch_end - 2
    assert classify_stage(
        replace(profile, switch_post_pcs=profile.switch_post_pcs | {synthetic_post}),
        synthetic_post,
    ) == SchedulerStage("switch-after-update", "new", "saved-tcb", synthetic_post)
    # Exact range boundaries for ambiguous stage reports.
    assert (
        classify_stage(profile, profile.pendsv_end - 2)
        == "scheduler-stage-ambiguous:PendSV_Handler"
    )
    assert classify_stage(profile, profile.pendsv_end) is None
    assert (
        classify_stage(profile, profile.svc_start + 2)
        == f"scheduler-stage-ambiguous:{profile.svc_symbol}"
    )
    assert (
        classify_stage(profile, profile.start_first_start)
        == f"scheduler-stage-ambiguous:{profile.start_first_symbol}"
    )
    assert classify_stage(profile, profile.start_first_end) is None


def test_mismatched_truncated_or_unsupported_profiles_are_refused():
    profile, reason = build_profile(replace(_image(), machine=243))
    assert profile is None and reason == "scheduler-profile-unsupported-image"

    profile, reason = build_profile(
        _image(
            symbols=(
                ("SVC_Handler", SVC_START, len(SVC)),
                ("prvPortStartFirstTask", START_START, len(START_FIRST)),
                ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
            )
        )
    )
    assert profile is None and "symbol-missing" in reason

    profile, reason = build_profile(
        _image(
            symbols=(
                ("PendSV_Handler", PENDSV_START, 30),
                ("SVC_Handler", SVC_START, len(SVC)),
                ("prvPortStartFirstTask", START_START, len(START_FIRST)),
                ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
            )
        )
    )
    assert profile is None and "PendSV_Handler" in reason

    broken = bytearray(PENDSV)
    broken[2:4] = (0x8008).to_bytes(2, "little")
    profile, reason = build_profile(_image(pendsv=bytes(broken)))
    assert profile is None and "PendSV_Handler" in reason

    broken = bytearray(SWITCH)
    broken[0xE0:0xE2] = (0x0000).to_bytes(2, "little")
    profile, reason = build_profile(_image(switch=bytes(broken)))
    assert reason == "ok" and profile is not None
    assert profile.switch_update is None and profile.switch_after_update is None
    assert "vTaskSwitchContext" in profile.switch_static_reason
    pending = classify_stage(profile, profile.switch_start + 2)
    assert pending == SchedulerStage(
        "switch-runtime-pending", "runtime", "saved-tcb", profile.switch_start + 2
    )
    assert classify_stage(profile, profile.switch_end) is None


def test_ambiguous_instruction_inside_a_verified_range_is_refused():
    profile = _profile()
    pendsv_hit = classify_stage(profile, profile.pendsv_start + 2)
    assert isinstance(pendsv_hit, str) and pendsv_hit.startswith(
        "scheduler-stage-ambiguous"
    )
    switch_mid = classify_stage(profile, profile.switch_start + 2)
    assert isinstance(switch_mid, SchedulerStage)
    assert switch_mid.name == "switch-before-update" and switch_mid.owner == "old"
    # Cold block immediately after `pop {r4, pc}` in V10.3.1 branches back before store.
    assert profile.switch_after_update is not None
    switch_cold = classify_stage(profile, profile.switch_after_update + 2)
    assert isinstance(switch_cold, SchedulerStage)
    assert switch_cold.name == "switch-before-update" and switch_cold.owner == "old"
    switch_after = classify_stage(profile, profile.switch_after_update)
    assert isinstance(switch_after, SchedulerStage)
    assert switch_after.name == "switch-after-update" and switch_after.owner == "new"
    switch_hit = classify_stage(profile, profile.switch_end - 2)
    assert isinstance(switch_hit, str) and switch_hit == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert classify_stage(profile, 0xDEAD) is None


def test_new_task_seed_from_saved_tcb_and_restore_window():
    profile = _profile()
    memory = _saved_memory()
    registers = _registers({0: TASK_TOP})
    seed = _build(
        profile,
        _stage(profile, "pendsv-saved-sp"),
        memory,
        registers,
        psp=TASK_LOW + 0x100,
        xpsr=0x0100000E,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "saved"
    assert seed.seed.sp == TASK_TOP + 64

    memory = _saved_memory()
    registers = _matching_registers()
    registers[0] = TASK_TOP + 0x20
    stage = _stage(profile, "pendsv-restored-pending-psp")
    seed = _build(
        profile, stage, memory, registers, psp=TASK_LOW + 0x100, xpsr=0x0100000E
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.pc == 0x1000
    assert seed.seed.sp == TASK_TOP + 64

    registers[0] = TASK_TOP
    refusal = _build(
        profile, stage, memory, registers, psp=TASK_LOW + 0x100, xpsr=0x0100000E
    )
    assert refusal == "scheduler-restore-window-inconsistent"

    stage = _stage(profile, "pendsv-exception-return")
    registers[0] = 0
    registers[14] = 0xFFFFFFFD
    seed = _build(
        profile, stage, memory, registers, psp=TASK_TOP + 0x20, xpsr=0x0100000E
    )
    assert not isinstance(seed, str), seed
    registers[14] = 0xFFFFFFF9
    refusal = _build(
        profile, stage, memory, registers, psp=TASK_TOP + 0x20, xpsr=0x0100000E
    )
    assert refusal == "scheduler-stack-selection-unproven"


def test_old_task_seed_before_and_after_the_save_boundary():
    profile = _profile()
    memory = _saved_memory()
    psp = TASK_TOP + 0x20
    registers = _registers()
    seed = _build(
        profile,
        _stage(profile, "pendsv-entry"),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000E,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "current"
    assert seed.seed.sp == TASK_TOP + 64

    stage = _stage(profile, "pendsv-writeback")
    seed = _build(profile, stage, memory, registers, psp=psp, xpsr=0x0100000E)
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "saved"
    refusal = _build(profile, stage, memory, registers, psp=psp + 4, xpsr=0x0100000E)
    assert refusal == "scheduler-saved-sp-inconsistent"


@pytest.mark.parametrize(
    "stage_name,regs_override",
    [
        ("switch-after-update", {}),
        ("pendsv-after-switch", {}),
        ("pendsv-select", {1: TASK_TCB}),
        ("pendsv-saved-sp", {0: TASK_TOP}),
    ],
)
def test_unstarted_context_selected_by_pendsv_proves_entry_and_refuses_unproven(
    stage_name, regs_override
):
    profile = _profile()
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, TASK_TOP, core=fill, pc=ENTRY_PC)
    regs = _registers(regs_override)
    seed = _build(
        profile,
        _stage(profile, stage_name),
        memory,
        regs,
        psp=TASK_LOW + 0x100,
        xpsr=0x0100000E,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted"
    assert seed.seed.pc == ENTRY_PC
    assert seed.seed.root_pc == ENTRY_PC
    assert seed.seed.root_reason == "task-entry"

    for bad_entry in (None, lambda _addr: False):
        refusal = _build(
            profile,
            _stage(profile, stage_name),
            memory,
            regs,
            psp=TASK_LOW + 0x100,
            xpsr=0x0100000E,
            is_entry=bad_entry,
        )
        assert refusal == "scheduler-unstarted-selection-unproven"


@pytest.mark.parametrize(
    "stage_name,extra_regs",
    [
        ("switch-entry", {}),
        ("switch-before-update", {}),
        ("pendsv-writeback", {}),
        ("pendsv-switch-call", {}),
    ],
)
def test_outgoing_task_with_initial_pattern_is_still_refused(stage_name, extra_regs):
    profile = _profile()
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, TASK_TOP, core=fill, pc=ENTRY_PC)
    regs = _registers(extra_regs)
    if stage_name == "switch-entry":
        regs[14] = profile.switch_return | 1
    refusal = _build(
        profile,
        _stage(profile, stage_name),
        memory,
        regs,
        psp=TASK_TOP + 0x20,
        xpsr=0x0100000E,
    )
    assert refusal == "scheduler-unstarted-selection-unproven"


def test_switch_entry_and_update_build_old_and_new_task_seeds():
    profile = _profile()
    memory = _saved_memory()
    registers = _registers()
    registers[14] = profile.switch_return | 1

    old = _build(
        profile,
        _stage(profile, "switch-entry"),
        memory,
        registers,
        psp=TASK_TOP + 0x20,
        xpsr=0x0100000E,
    )
    assert not isinstance(old, str), old
    assert old.seed.source == "saved" and old.owner == "old"
    assert old.seed.pc == 0x1000

    registers[14] = 0x2000
    refusal = _build(
        profile,
        _stage(profile, "switch-entry"),
        memory,
        registers,
        psp=TASK_TOP + 0x20,
        xpsr=0x0100000E,
    )
    assert refusal == "scheduler-switch-call-unproven"

    registers[14] = profile.switch_return
    new = _build(
        profile,
        _stage(profile, "switch-after-update"),
        memory,
        registers,
        psp=TASK_LOW + 0x100,
        xpsr=0x0100000E,
    )
    assert not isinstance(new, str), new
    assert new.seed.source == "saved" and new.owner == "new"


def test_first_start_requires_the_port_initial_context():
    profile = _profile()
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, TASK_TOP, core=fill, pc=ENTRY_PC)
    registers = _registers({**dict.fromkeys(range(4, 12), 0xA5A5A5A5), 14: 0xFFFFFFF9})
    stage = _stage(profile, "svc-psp-written")
    seed = _build(
        profile, stage, memory, registers, psp=TASK_TOP + 0x20, xpsr=0x0100000B
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted"
    assert seed.seed.root_pc == ENTRY_PC and seed.seed.root_reason == "task-entry"

    memory[TASK_TOP + 4 * 4] = 0x11111111
    refusal = _build(
        profile, stage, memory, registers, psp=TASK_TOP + 0x20, xpsr=0x0100000B
    )
    assert refusal == "scheduler-saved-buffer-inconsistent"

    memory = _Memory()
    _write_context(memory, TASK_TOP, core=fill, pc=ENTRY_PC)
    seed = _build(
        profile,
        _stage(profile, "svc-entry"),
        memory,
        registers,
        psp=0,
        xpsr=0x0100000B,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted"


def test_handler_mode_mismatch_is_refused():
    profile = _profile()
    memory = _saved_memory()
    registers = _matching_registers()
    stage = _stage(profile, "pendsv-psp-written")
    registers[13] = TASK_LOW
    refusal = _build(
        profile, stage, memory, registers, psp=TASK_TOP + 0x20, xpsr=0x0100000E
    )
    assert refusal == "scheduler-handler-mode-unproven"
    registers[13] = TASK_HIGH
    refusal = _build(
        profile, stage, memory, registers, psp=TASK_TOP + 0x20, xpsr=0x01000000
    )
    assert refusal == "scheduler-handler-mode-unproven"


def test_current_tcb_and_missing_buffer_are_refused():
    profile = _profile()
    memory = _saved_memory()
    registers = _matching_registers()
    registers[0] = TASK_TOP + 0x20
    stage = _stage(profile, "pendsv-restored-pending-psp")
    refusal = _build(
        profile,
        stage,
        memory,
        registers,
        psp=TASK_LOW + 0x100,
        xpsr=0x0100000E,
        current=TASK_TCB + 4,
    )
    assert refusal == "scheduler-current-tcb-mismatch"

    memory.clear()
    refusal = _build(
        profile,
        _stage(profile, "pendsv-saved-sp"),
        memory,
        _registers({0: TASK_TOP}),
        psp=TASK_LOW + 0x100,
        xpsr=0x0100000E,
    )
    assert refusal in {
        "no-saved-context",
        "saved-context-unreadable",
        "scheduler-context-unreadable",
    }


def _first_start_inputs(stage_name):
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, TASK_TOP, core=fill, pc=ENTRY_PC)
    registers = _registers({**dict.fromkeys(range(4, 12), 0xA5A5A5A5), 14: 0xFFFFFFF9})
    psp = 0
    if stage_name in {"svc-restored-pending-psp", "svc-psp-written"}:
        registers[0] = TASK_TOP + 0x20
    if stage_name in {"svc-psp-written", "svc-exception-return"}:
        psp = TASK_TOP + 0x20
    if stage_name == "svc-exception-return":
        registers[14] = 0xFFFFFFFD
    return memory, registers, psp


@pytest.mark.parametrize(
    "stage_name",
    [
        "svc-entry",
        "svc-saved-sp",
        "svc-restored-pending-psp",
        "svc-psp-written",
        "svc-exception-return",
    ],
)
@pytest.mark.parametrize("pc", [ENTRY_PC + 2, 0x1000])
def test_every_first_start_stage_rejects_a_nonentry_pc(stage_name, pc):
    profile = _profile()
    memory, registers, psp = _first_start_inputs(stage_name)
    _write_context(memory, TASK_TOP, core=(0xA5A5A5A5,) * 8, pc=pc)
    refusal = _build(
        profile,
        _stage(profile, stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000B,
    )
    assert refusal == "scheduler-first-start-entry-unproven", refusal


@pytest.mark.parametrize(
    "stage_name",
    [
        "svc-entry",
        "svc-saved-sp",
        "svc-restored-pending-psp",
        "svc-psp-written",
        "svc-exception-return",
    ],
)
def test_every_first_start_stage_requires_entry_evidence(stage_name):
    profile = _profile()
    memory, registers, psp = _first_start_inputs(stage_name)
    refusal = _build(
        profile,
        _stage(profile, stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000B,
        is_entry=None,
    )
    assert refusal == "scheduler-first-start-entry-unproven", refusal


@pytest.mark.parametrize(
    "stage_name",
    [
        "pendsv-restored-pending-psp",
        "pendsv-psp-written",
        "pendsv-exception-return",
    ],
)
def test_pendsv_restore_proves_unstarted_entry_and_refuses_unproven(stage_name):
    profile = _profile()
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, TASK_TOP, core=fill, pc=ENTRY_PC)
    registers = _registers({**dict.fromkeys(range(4, 12), 0xA5A5A5A5)})
    if stage_name == "pendsv-restored-pending-psp":
        registers[0] = TASK_TOP + 0x20
        psp = TASK_LOW + 0x100
    elif stage_name == "pendsv-psp-written":
        psp = TASK_TOP + 0x20
    else:
        psp = TASK_TOP + 0x20
        registers[14] = 0xFFFFFFFD
    seed = _build(
        profile,
        _stage(profile, stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000E,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted"
    assert seed.seed.pc == ENTRY_PC
    assert seed.seed.root_pc == ENTRY_PC
    assert seed.seed.root_reason == "task-entry"

    for bad_entry in (None, lambda _addr: False):
        refusal = _build(
            profile,
            _stage(profile, stage_name),
            memory,
            registers,
            psp=psp,
            xpsr=0x0100000E,
            is_entry=bad_entry,
        )
        assert refusal == "scheduler-unstarted-selection-unproven", refusal


@pytest.mark.parametrize(
    "xpsr,lr,stkalign,reason",
    [
        (0x0000000E, 0xFFFFFFFD, True, "scheduler-frame-not-thumb"),
        (0x0100000E, 0xFFFFFFF9, True, "scheduler-stack-selection-unproven"),
        (0x0100000E, 0xFFFFFFED, True, "scheduler-fpu-context-unproven"),
        (0x0100020E, 0xFFFFFFFD, False, "exception-frame-alignment-invalid"),
    ],
)
def test_pendsv_entry_requires_thumb_and_process_exc_return(xpsr, lr, stkalign, reason):
    profile = _profile()
    memory = _saved_memory()
    registers = _registers({14: lr})
    refusal = _build(
        profile,
        _stage(profile, "pendsv-entry"),
        memory,
        registers,
        psp=TASK_TOP + 0x20,
        xpsr=xpsr,
        stkalign=stkalign,
    )
    assert refusal == reason, refusal


def test_svc_stages_require_the_thread_main_return_before_orr():
    profile = _profile()
    memory, registers, psp = _first_start_inputs("svc-psp-written")
    registers[14] = 0xFFFFFFFD
    refusal = _build(
        profile,
        _stage(profile, "svc-psp-written"),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000B,
    )
    assert refusal == "scheduler-stack-selection-unproven", refusal
    memory, registers, psp = _first_start_inputs("svc-exception-return")
    registers[14] = 0xFFFFFFF9
    refusal = _build(
        profile,
        _stage(profile, "svc-exception-return"),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000B,
    )
    assert refusal == "scheduler-stack-selection-unproven", refusal


def test_profile_rejects_big_endian_and_mid_instruction_end():
    profile, reason = build_profile(_image(endian="big"))
    assert profile is None and reason == "scheduler-profile-unsupported-endian"
    profile, reason = build_profile(
        _image(
            symbols=(
                ("PendSV_Handler", PENDSV_START, 0x3D),
                ("SVC_Handler", SVC_START, len(SVC)),
                ("prvPortStartFirstTask", START_START, len(START_FIRST)),
                ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
            )
        )
    )
    assert profile is None and "PendSV_Handler" in reason


def test_profile_rejects_store_source_nop_entry_and_missing_literal():
    for patch, frag in (
        ((0xA0, (0x601B).to_bytes(2, "little")), "update-source"),
        ((0x00, (0xBF00).to_bytes(2, "little")), "entry"),
        ((0x9C, (0x2201).to_bytes(2, "little")), "update-source"),
    ):
        broken = bytearray(SWITCH)
        off, raw = patch
        broken[off : off + len(raw)] = raw
        profile, reason = build_profile(_image(switch=bytes(broken)))
        assert reason == "ok" and profile is not None
        assert profile.switch_update is None and profile.switch_after_update is None
        assert (
            "vTaskSwitchContext" in profile.switch_static_reason
            and frag in profile.switch_static_reason
        )
        assert isinstance(classify_stage(profile, profile.pendsv_entry), SchedulerStage)
        pending = classify_stage(profile, profile.switch_start + 2)
        assert (
            isinstance(pending, SchedulerStage)
            and pending.name == "switch-runtime-pending"
        )


def test_profile_rejects_zero_size_duplicate_and_overlapping_symbols():
    profile, reason = build_profile(
        _image(
            symbols=(
                ("PendSV_Handler", PENDSV_START, 0),
                ("SVC_Handler", SVC_START, len(SVC)),
                ("prvPortStartFirstTask", START_START, len(START_FIRST)),
                ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
            )
        )
    )
    assert profile is None and "PendSV_Handler" in reason

    profile, reason = build_profile(
        _image(
            symbols=(
                ("PendSV_Handler", PENDSV_START, len(PENDSV)),
                ("PendSV_Handler", PENDSV_START + 2, len(PENDSV)),
                ("SVC_Handler", SVC_START, len(SVC)),
                ("prvPortStartFirstTask", START_START, len(START_FIRST)),
                ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
            )
        )
    )
    assert profile is None and "PendSV_Handler" in reason

    profile, reason = build_profile(
        _image(
            symbols=(
                ("PendSV_Handler", SVC_START, 0x30),
                ("SVC_Handler", SVC_START, len(SVC)),
                ("prvPortStartFirstTask", START_START, len(START_FIRST)),
                ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
            )
        )
    )
    assert profile is None and "overlap" in reason


_DATA_VALUES = (
    0x200000A4,
    0x200000B8,
    0x2000009C,
    0x200000A0,
    0x200001B8,
    0x200000C4,
    0x20000140,
)


def _relocate_data(body: bytes, delta: int) -> bytes:
    data = bytearray(body)
    for offset in range(0, len(data) - 3, 4):
        value = int.from_bytes(data[offset : offset + 4], "little")
        if value in _DATA_VALUES:
            data[offset : offset + 4] = (value + delta).to_bytes(4, "little")
    return bytes(data)


def test_profile_is_independent_of_linked_code_addresses():
    base = _profile()
    relocated, reason = build_profile(_image(offset=0x1000))
    assert reason == "ok" and relocated is not None
    assert base.switch_update is not None and relocated.switch_update is not None
    assert relocated.pendsv_entry == base.pendsv_entry + 0x1000
    assert relocated.switch_update == base.switch_update + 0x1000
    assert relocated.fingerprint == base.fingerprint


def test_profile_is_independent_of_linked_data_addresses():
    base = _profile()
    relocated, reason = build_profile(
        _image(
            pendsv=_relocate_data(PENDSV, 0x1000),
            svc=_relocate_data(SVC, 0x1000),
            switch=_relocate_data(SWITCH, 0x1000),
            data_offset=0x1000,
        )
    )
    assert reason == "ok" and relocated is not None
    assert relocated.fingerprint == base.fingerprint
    assert relocated.switch_update == base.switch_update


@pytest.mark.parametrize(
    "first,mnemonic,load,direction,wback",
    [
        (0xE920, "stmdb", False, "db", True),
        (0xE930, "ldmdb", True, "db", True),
        (0xE900, "stmdb", False, "db", False),
        (0xE910, "ldmdb", True, "db", False),
        (0xE8A0, "stmia", False, "ia", True),
        (0xE8B0, "ldmia", True, "ia", True),
        (0xE880, "stmia", False, "ia", False),
        (0xE890, "ldmia", True, "ia", False),
    ],
)
def test_block_transfer_decoder_exposes_operation_direction_and_writeback(
    first, mnemonic, load, direction, wback
):
    instruction = _decode_thumb32(0x1000, first, 0x0FF0)
    assert instruction.mnemonic == mnemonic
    assert instruction.operands == {
        "rn": 0,
        "wback": wback,
        "load": load,
        "direction": direction,
        "reglist": 0x0FF0,
    }


@pytest.mark.parametrize("first", [0xE8C0, 0xE9C0, 0xE800])
def test_block_transfer_decoder_refuses_non_transfer_encodings(first):
    assert _decode_thumb32(0x1000, first, 0x0FF0).mnemonic == "other"


def test_block_transfer_semantic_tokens_distinguish_direction_and_writeback():
    elf = _image()
    original = _semantic_token(elf, _decode_thumb32(0x1000, 0xE920, 0x0FF0))
    assert original != _semantic_token(elf, _decode_thumb32(0x1000, 0xE930, 0x0FF0))
    assert original != _semantic_token(elf, _decode_thumb32(0x1000, 0xE900, 0x0FF0))
    assert original != _semantic_token(elf, _decode_thumb32(0x1000, 0xE920, 0x0FE0))


def test_msr_mrs_and_bl_decoders_require_exact_encodings():
    assert _decode_thumb32(0x1000, 0xF380, 0x8811).mnemonic == "msr"
    assert _decode_thumb32(0x1000, 0xF380, 0x8011).mnemonic == "other"
    assert _decode_thumb32(0x1000, 0xF380, 0x9811).mnemonic == "b"
    assert _decode_thumb32(0x1000, 0xF3EF, 0x8009).mnemonic == "mrs"
    assert _decode_thumb32(0x1000, 0xF3EF, 0xC009).mnemonic == "other"
    assert _decode_thumb32(0x1000, 0xF3EF, 0x9009).mnemonic == "b"
    branch = _decode_thumb32(0x1000, 0xF7FE, 0xFBCC)
    other_target = _decode_thumb32(0x1000, 0xF7FE, 0xDBCC)
    tail_branch = _decode_thumb32(0x1000, 0xF7FE, 0xBBCC)
    assert branch.mnemonic == "bl" and other_target.mnemonic == "bl"
    assert tail_branch.mnemonic == "b"
    assert tail_branch.operands["target"] == branch.operands["target"]
    assert branch.operands["target"] != other_target.operands["target"]
    assert _decode_thumb32(0x1000, 0xF7FE, 0xEBCC).mnemonic == "other"
    assert _decode_thumb32(0x1000, 0xF7FE, 0x1BCC).mnemonic == "other"


def _mutate_halfword(body: bytes, offset: int, xor: int) -> bytes:
    changed = bytearray(body)
    value = int.from_bytes(changed[offset : offset + 2], "little") ^ xor
    changed[offset : offset + 2] = value.to_bytes(2, "little")
    return bytes(changed)


@pytest.mark.parametrize(
    "function,offset",
    [
        ("PendSV_Handler", 0x0C),
        ("PendSV_Handler", 0x28),
        ("PendSV_Handler", 0x30),
        ("SVC_Handler", 0x06),
    ],
)
@pytest.mark.parametrize(
    "xor,second_halfword",
    [(0x0010, False), (0x0020, False), (0x0001, False), (0x0010, True)],
)
def test_profile_refuses_block_transfer_direction_writeback_base_and_list_changes(
    function, offset, xor, second_halfword
):
    body = PENDSV if function == "PendSV_Handler" else SVC
    changed = _mutate_halfword(body, offset + (2 if second_halfword else 0), xor)
    image = (
        _image(pendsv=changed) if function == "PendSV_Handler" else _image(svc=changed)
    )
    profile, reason = build_profile(image)
    assert profile is None and function in reason


def test_profile_refuses_msr_mask_and_branch_target_encoding_changes():
    profile, reason = build_profile(
        _image(pendsv=_mutate_halfword(PENDSV, 0x1A, 0x0800))
    )
    assert profile is None and "PendSV_Handler" in reason
    profile, reason = build_profile(_image(svc=_mutate_halfword(SVC, 0x18, 0x0800)))
    assert profile is None and "SVC_Handler" in reason
    profile, reason = build_profile(
        _image(pendsv=_mutate_halfword(PENDSV, 0x1E, 0x1000))
    )
    assert profile is None and "PendSV_Handler" in reason
    profile, reason = build_profile(
        _image(pendsv=_mutate_halfword(PENDSV, 0x1C, 0x0400))
    )
    assert profile is None and "PendSV_Handler" in reason
    profile, reason = build_profile(
        _image(pendsv=_mutate_halfword(PENDSV, 0x02, 0x1000))
    )
    assert profile is None and "PendSV_Handler" in reason


_HARDWARE_STAGES = (
    "pendsv-entry",
    "pendsv-save-written",
    "pendsv-writeback",
    "pendsv-saved-sp",
    "pendsv-restored-pending-psp",
    "pendsv-psp-written",
)


def _hardware_frame_inputs(stage_name, top, *, xpsr):
    memory = _Memory()
    _write_context(
        memory,
        top,
        core=tuple(0x40 + index for index in range(8)),
        xpsr=xpsr,
    )
    registers = _matching_registers()
    psp = top + 0x20
    if stage_name == "pendsv-save-written":
        registers[0] = top
    elif stage_name == "pendsv-saved-sp":
        registers[0] = top
        psp = top + 0x40
    elif stage_name == "pendsv-restored-pending-psp":
        registers[0] = top + 0x20
        psp = top + 0x40
    return memory, registers, psp


@pytest.mark.parametrize("stage_name", _HARDWARE_STAGES)
@pytest.mark.parametrize(
    "stkalign,padding,top_offset,expected_offset",
    [
        (True, False, 0, 0),
        (True, True, 0, 4),
        (False, False, 0, 0),
        (False, False, 4, 0),
    ],
)
def test_hardware_stages_accept_consistent_alignment_combinations(
    stage_name, stkalign, padding, top_offset, expected_offset
):
    top = TASK_TOP + top_offset
    frame_xpsr = 0x01000200 if padding else 0x01000000
    memory, registers, psp = _hardware_frame_inputs(stage_name, top, xpsr=frame_xpsr)
    outcome = _build(
        _profile(),
        _stage(_profile(), stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000E,
        stkalign=stkalign,
        task_top=top,
    )
    assert not isinstance(outcome, str), outcome
    assert outcome.seed.sp == top + 64 + expected_offset


@pytest.mark.parametrize("stage_name", _HARDWARE_STAGES)
@pytest.mark.parametrize(
    "stkalign,padding,top_offset",
    [
        (True, False, 4),
        (True, True, 4),
        (False, True, 0),
        (False, True, 4),
    ],
)
def test_hardware_stages_refuse_inconsistent_alignment_combinations(
    stage_name, stkalign, padding, top_offset
):
    top = TASK_TOP + top_offset
    frame_xpsr = 0x01000200 if padding else 0x01000000
    memory, registers, psp = _hardware_frame_inputs(stage_name, top, xpsr=frame_xpsr)
    outcome = _build(
        _profile(),
        _stage(_profile(), stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000E,
        stkalign=stkalign,
        task_top=top,
    )
    assert outcome == "exception-frame-alignment-invalid", outcome


_FIRST_START_STAGES = (
    "svc-entry",
    "svc-saved-sp",
    "svc-restored-pending-psp",
    "svc-psp-written",
    "svc-exception-return",
)


@pytest.mark.parametrize("stage_name", _FIRST_START_STAGES)
@pytest.mark.parametrize("stkalign", [True, False])
@pytest.mark.parametrize("top_offset", [0, 4])
def test_first_start_software_frame_ignores_ccr_and_has_no_padding(
    stage_name, stkalign, top_offset
):
    top = TASK_TOP + top_offset
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, top, core=fill, pc=ENTRY_PC)
    registers = _registers({**dict.fromkeys(range(4, 12), 0xA5A5A5A5), 14: 0xFFFFFFF9})
    psp = 0
    if stage_name in {"svc-restored-pending-psp", "svc-psp-written"}:
        registers[0] = top + 0x20
    if stage_name in {"svc-psp-written", "svc-exception-return"}:
        psp = top + 0x20
    if stage_name == "svc-exception-return":
        registers[14] = 0xFFFFFFFD
    outcome = _build(
        _profile(),
        _stage(_profile(), stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000B,
        stkalign=stkalign,
        task_top=top,
    )
    assert not isinstance(outcome, str), outcome
    assert outcome.seed.source == "unstarted"
    assert outcome.seed.sp == top + 64


@pytest.mark.parametrize("stage_name", _FIRST_START_STAGES)
def test_first_start_software_frame_refuses_a_stacked_padding_flag(stage_name):
    top = TASK_TOP
    memory = _Memory()
    fill = (0xA5A5A5A5,) * 8
    _write_context(memory, top, core=fill, pc=ENTRY_PC, xpsr=0x01000200)
    registers = _registers({**dict.fromkeys(range(4, 12), 0xA5A5A5A5), 14: 0xFFFFFFF9})
    psp = 0
    if stage_name in {"svc-restored-pending-psp", "svc-psp-written"}:
        registers[0] = top + 0x20
    if stage_name in {"svc-psp-written", "svc-exception-return"}:
        psp = top + 0x20
    if stage_name == "svc-exception-return":
        registers[14] = 0xFFFFFFFD
    outcome = _build(
        _profile(),
        _stage(_profile(), stage_name),
        memory,
        registers,
        psp=psp,
        xpsr=0x0100000B,
        stkalign=True,
        task_top=top,
    )
    assert outcome == "exception-frame-alignment-invalid", outcome


# ---------------------------------------------------------------------------
# Compile-shape-independent vTaskSwitchContext evidence: synthetic streams
# prove one globally unique pxCurrentTCB owner store rather than matching a
# fixed version's C instruction list.
# ---------------------------------------------------------------------------


def _switch_stream(
    *,
    list_offset: int = 4,
    owner_offset: int = 12,
    with_hook: bool = False,
    double_store: bool = False,
    owner_from_constant: bool = False,
    owner_from_stack: bool = False,
    entry_store: bool = False,
    opaque_before_store: bool = False,
) -> bytes:
    """Assemble one minimal switch function with a proven list-owner store."""
    pool = SWITCH_START + 0x10
    tcb_literal = SWITCH_START + 0x14
    body = bytearray()

    def emit(halfword: int) -> None:
        body.extend(halfword.to_bytes(2, "little"))

    def emit_word(word: int) -> None:
        body.extend(word.to_bytes(4, "little"))

    def emit_ldr_literal(rt: int, target: int) -> None:
        address = SWITCH_START + len(body)
        base = (address + 4) & ~3
        imm8 = (target - base) // 4
        assert (target - base) % 4 == 0 and 0 <= imm8 < 256
        emit(0x4800 | (rt << 8) | imm8)

    def emit_ldr_imm(rt: int, rn: int, imm: int) -> None:
        assert imm % 4 == 0 and 0 <= imm // 4 < 32
        emit(0x6800 | ((imm // 4) << 6) | (rn << 3) | rt)

    if entry_store:
        emit(0x601A)
    emit_ldr_literal(3, pool)
    emit_ldr_imm(3, 3, list_offset)
    if owner_from_constant:
        emit(0x2201)
    elif owner_from_stack:
        emit_word(0x2000F8DD)
    else:
        emit_ldr_imm(2, 3, owner_offset)
    emit_ldr_literal(3, tcb_literal)
    if opaque_before_store:
        emit(0xBE00)
    emit(0x601A)
    if double_store:
        emit(0x601A)
    if with_hook:
        emit(0x681B)
    emit(0xBD10)
    while len(body) < 0x10:
        emit(0xBF00)
    body.extend((0x200000A4).to_bytes(4, "little"))
    body.extend(TCB_POINTER.to_bytes(4, "little"))
    return bytes(body)


def _switch_image(stream: bytes, *, offset: int = 0, data_offset: int = 0) -> ElfImage:
    if data_offset:
        pendsv = _relocate_data(PENDSV, data_offset)
        svc = _relocate_data(SVC, data_offset)
        body = _relocate_data(stream, data_offset)
    else:
        pendsv, svc, body = PENDSV, SVC, stream
    return _image(
        pendsv=pendsv,
        svc=svc,
        switch=body,
        offset=offset,
        data_offset=data_offset,
        symbols=(
            ("PendSV_Handler", PENDSV_START + offset, len(PENDSV)),
            ("SVC_Handler", SVC_START + offset, len(SVC)),
            ("prvPortStartFirstTask", START_START + offset, len(START_FIRST)),
            ("vTaskSwitchContext", SWITCH_START + offset, len(body)),
        ),
    )


@pytest.mark.parametrize(
    "options",
    [
        pytest.param({}, id="no-runtime-stats-no-stack-overflow-check"),
        pytest.param({"with_hook": True}, id="11-1-0-volatile-owner-hook"),
        pytest.param(
            {"list_offset": 8, "owner_offset": 16},
            id="list-integrity-check-bytes",
        ),
    ],
)
def test_synthetic_switch_streams_prove_one_owner_store(options):
    profile, reason = build_profile(_switch_image(_switch_stream(**options)))
    assert reason == "ok" and profile is not None, reason
    assert profile.switch_update == SWITCH_START + 0x08
    assert profile.switch_after_update == SWITCH_START + 0x0A
    assert isinstance(classify_stage(profile, profile.switch_update), SchedulerStage)
    assert isinstance(
        classify_stage(profile, profile.switch_after_update), SchedulerStage
    )


def test_synthetic_switch_fingerprint_ignores_link_and_data_addresses():
    stream = _switch_stream()
    base, reason = build_profile(_switch_image(stream))
    assert reason == "ok" and base is not None
    moved, reason = build_profile(_switch_image(stream, offset=0x1000))
    assert reason == "ok" and moved is not None
    assert moved.fingerprint == base.fingerprint
    assert base.switch_update is not None and moved.switch_update is not None
    assert moved.switch_update == base.switch_update + 0x1000
    relocated_data, reason = build_profile(_switch_image(stream, data_offset=0x1000))
    assert reason == "ok" and relocated_data is not None
    assert relocated_data.fingerprint == base.fingerprint


@pytest.mark.parametrize(
    "options,fragment",
    [
        pytest.param({"double_store": True}, "update-count", id="double-store"),
        pytest.param(
            {"owner_from_constant": True}, "update-source", id="constant-source"
        ),
        pytest.param({"owner_from_stack": True}, "update-source", id="stack-source"),
        pytest.param({"entry_store": True}, "entry", id="entry-store"),
        pytest.param(
            {"opaque_before_store": True},
            "vTaskSwitchContext",
            id="opaque-write",
        ),
    ],
)
def test_synthetic_switch_streams_refuse_unproven_stores(options, fragment):
    profile, reason = build_profile(_switch_image(_switch_stream(**options)))
    assert reason == "ok" and profile is not None
    assert profile.switch_update is None and profile.switch_after_update is None
    assert (
        "vTaskSwitchContext" in profile.switch_static_reason
        and fragment in profile.switch_static_reason
    ), profile.switch_static_reason
    assert isinstance(classify_stage(profile, profile.pendsv_entry), SchedulerStage)
    pending = classify_stage(profile, profile.switch_start + 2)
    assert pending == SchedulerStage(
        "switch-runtime-pending", "runtime", "saved-tcb", profile.switch_start + 2
    )
    assert classify_stage(profile, profile.switch_end) is None


@pytest.mark.parametrize(
    "patch",
    [
        pytest.param({0x16: b"\x01\x00"}, id="mov-imm-0x01"),
        pytest.param({0x16: b"\x20\x00"}, id="mov-imm-0x20"),
        pytest.param({0x16: b"\xff\x00"}, id="mov-imm-0xff"),
        pytest.param({0x14: bytes.fromhex("40f22000")}, id="movw-0x20"),
    ],
)
def test_pendsv_accepts_any_nonzero_basepri_mask(patch):
    pendsv = bytearray(PENDSV)
    for offset, value in patch.items():
        pendsv[offset : offset + len(value)] = value
    profile, reason = build_profile(_image(pendsv=bytes(pendsv)))
    assert reason == "ok" and profile is not None, reason
    assert isinstance(classify_stage(profile, profile.pendsv_entry), SchedulerStage)


@pytest.mark.parametrize(
    "patch",
    [
        pytest.param({0x16: b"\x00\x00"}, id="zero-mask"),
        pytest.param({0x14: bytes.fromhex("40f20000")}, id="zero-movw"),
        pytest.param({0x14: bytes.fromhex("40f20010")}, id="mask-above-0xff"),
        pytest.param({0x14: bytes.fromhex("502100bf")}, id="mov-wrong-rd"),
        pytest.param({0x14: bytes.fromhex("00bf00bf")}, id="nop-not-mask"),
    ],
)
def test_pendsv_refuses_an_illegal_basepri_mask(patch):
    pendsv = bytearray(PENDSV)
    for offset, value in patch.items():
        pendsv[offset : offset + len(value)] = value
    profile, reason = build_profile(_image(pendsv=bytes(pendsv)))
    assert (
        profile is None
        and reason == "scheduler-profile-mismatch:PendSV_Handler:7:basepri-mask"
    ), reason


def test_start_first_task_trailing_ltorg_pool_is_excluded():
    symbols = (
        ("PendSV_Handler", PENDSV_START, len(PENDSV)),
        ("SVC_Handler", SVC_START, len(SVC)),
        ("prvPortStartFirstTask", START_START, 0x20),
        ("vTaskSwitchContext", SWITCH_START, len(SWITCH)),
    )
    image = _image(symbols=symbols)
    image = replace(
        image,
        anchors=image.anchors
        + (("$d", START_START + 0x1A), ("$d", START_START + 0x1C)),
    )
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    base, reason = build_profile(_image())
    assert reason == "ok" and base is not None
    assert profile.fingerprint == base.fingerprint


def _segmented_switch_stream() -> bytes:
    """A switch with a compiler-emitted inline literal pool between code spans."""
    body = bytearray()

    def emit(halfword: int) -> None:
        body.extend(halfword.to_bytes(2, "little"))

    emit(0x4B01)
    emit(0x685B)
    emit(0x68DA)
    emit(0xBF00)
    body.extend((0x200000A4).to_bytes(4, "little"))
    emit(0x4B02)
    emit(0x601A)
    emit(0xBD10)
    emit(0xBF00)
    emit(0xBF00)
    emit(0xBF00)
    body.extend(TCB_POINTER.to_bytes(4, "little"))
    return bytes(body)


def test_inline_data_gap_is_skipped_and_code_resumes():
    stream = _segmented_switch_stream()
    image = _switch_image(stream)
    image = replace(
        image,
        anchors=image.anchors
        + (("$d", SWITCH_START + 0x08), ("$t", SWITCH_START + 0x0C)),
    )
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    assert profile.switch_update == SWITCH_START + 0x0E
    assert profile.switch_after_update == SWITCH_START + 0x10


_CACHED_ELFS = tuple(
    path
    for path in cached_elfs()
    if path.name == "freertos.elf"
    and (parsed := parse_cached_fixture_path(path)) is not None
    and parsed[:2] == ("freertos", "mps2-an385")
    # NOTE: Optimization builds legitimately fail static switch partitioning
    # and verify the runtime stage path on their own closed-loop lane instead.
    and not parsed[4]
)


@pytest.mark.skipif(not _CACHED_ELFS, reason="no cached ARM_CM3 fixtures")
@pytest.mark.parametrize(
    "path", _CACHED_ELFS, ids=lambda p: f"{p.parent.parent.name}/{p.parent.name}"
)
def test_cached_arm_cm3_fixtures_prove_one_switch_store(path):
    image = ElfImage.from_path(path)
    assert image is not None
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    assert profile.switch_update is not None and profile.switch_after_update is not None
    assert profile.switch_start <= profile.switch_update < profile.switch_end
    assert profile.switch_after_update <= profile.switch_end
    again_image = ElfImage.from_path(path)
    assert again_image is not None
    again, reason = build_profile(again_image)
    assert reason == "ok" and again is not None
    assert again.fingerprint == profile.fingerprint


@pytest.mark.skipif(
    len(_CACHED_ELFS) < 2, reason="need at least 2 cached ARM_CM3 fixtures"
)
def test_cached_fixture_fingerprints_ignore_link_addresses():
    by_fingerprint: dict[str, set[int]] = defaultdict(set)
    for path in _CACHED_ELFS:
        image = ElfImage.from_path(path)
        assert image is not None
        profile, reason = build_profile(image)
        assert reason == "ok" and profile is not None, reason
        by_fingerprint[profile.fingerprint].add(profile.switch_start)
    assert any(len(starts) > 1 for starts in by_fingerprint.values())


def test_arm_switch_static_spans_written_registers_and_decode_errors():
    """Exercise mapping spans, literal-pool shrinking, decode limits, and _written_registers."""
    from core.insn_thumb import ThumbInstruction
    from freertos.backtrace.arm_switch_static import (
        _code_spans,
        _mapping_code_spans,
        _written_registers,
        code_stream_end,
        decode_switch_instructions,
    )

    def _mk_elf(body: bytes, anchors: tuple[tuple[str, int], ...] = ()) -> ElfImage:
        return ElfImage(
            pointer_size=4,
            endian="little",
            machine=40,
            sections=(ElfSection(".text", SWITCH_START, body, SHF_EXECINSTR, 1),),
            symbols=(CodeSymbol("vTaskSwitchContext", SWITCH_START, len(body)),),
            anchors=anchors,
        )

    # Empty code spans when $d covers the entire function (and repeated $d / $a / $x anchors).
    d_only = _mk_elf(
        b"\x00" * 16,
        anchors=(
            ("$d", SWITCH_START),
            ("$d", SWITCH_START + 4),
            ("$d", SWITCH_START + 8),
        ),
    )
    # _mapping_code_spans ignores anchors at start/end; a $d at start+2 leaves (start, start+2)
    assert _mapping_code_spans(d_only, SWITCH_START, SWITCH_START + 16) == (
        (SWITCH_START, SWITCH_START + 4),
    )
    # $d right after start+0 is excluded; $t while in_code=True and $a resuming code are handled.
    all_data = _mk_elf(
        b"\x00" * 16,
        anchors=(
            ("$t", SWITCH_START + 2),
            ("$d", SWITCH_START + 4),
            ("$a", SWITCH_START + 8),
            ("$t", SWITCH_START + 16),
        ),
    )
    assert _mapping_code_spans(all_data, SWITCH_START, SWITCH_START + 16) == (
        (SWITCH_START, SWITCH_START + 4),
        (SWITCH_START + 8, SWITCH_START + 16),
    )
    ad_same = _mk_elf(
        b"\x00" * 16,
        anchors=(
            ("$d", SWITCH_START + 4),
            ("$a", SWITCH_START + 8),
            ("$d", SWITCH_START + 8),
        ),
    )
    assert _mapping_code_spans(ad_same, SWITCH_START, SWITCH_START + 16) == (
        (SWITCH_START, SWITCH_START + 4),
    )
    # Pure data via $d at start+0 with no resume leaves no spans when start == cursor:
    # simulate by starting with $d inside an already-empty leading gap via start+2/$t/$d.
    empty_tail_elf = _mk_elf(
        b"\x00\xbf\x00\xbf\x00\x00\x00\x00",
        anchors=(("$d", SWITCH_START + 4), ("$a", SWITCH_START + 8)),
    )
    assert _mapping_code_spans(empty_tail_elf, SWITCH_START + 4, SWITCH_START + 8) == (
        (SWITCH_START + 4, SWITCH_START + 8),
    )

    # Multi-span with $a and $x resume anchors, trailing $d pop when code_end <= last_start,
    # and ldr_literal shrinking code_end.
    span_body = bytearray()
    span_body.extend(b"\x00\xbf\x00\xbf")  # +0..+4: code
    span_body.extend(b"\x00\x00\x00\x00")  # +4..+8: $d gap
    # +8: ldr r3, [pc, #4] -> base = (8+4)&~3 = 12, target = 12 + 4 = 16
    span_body.extend(b"\x01\x4b\x70\x47")  # +8..+12: ldr r3, [pc, #4]; bx lr
    span_body.extend(b"\x00\xbf\x00\xbf")  # +12..+16: nop; nop
    span_body.extend(TCB_POINTER.to_bytes(4, "little"))  # +16..+20: literal pool
    span_elf = _mk_elf(
        bytes(span_body),
        anchors=(
            ("$d", SWITCH_START + 4),
            ("$x", SWITCH_START + 8),
            ("$d", SWITCH_START + 16),
        ),
    )
    assert _mapping_code_spans(span_elf, SWITCH_START, SWITCH_START + 20) == (
        (SWITCH_START, SWITCH_START + 4),
        (SWITCH_START + 8, SWITCH_START + 16),
    )
    assert (
        code_stream_end(span_elf, SWITCH_START, SWITCH_START + 20) == SWITCH_START + 16
    )
    assert _code_spans(span_elf, SWITCH_START, SWITCH_START + 20) == (
        (SWITCH_START, SWITCH_START + 4),
        (SWITCH_START + 8, SWITCH_START + 16),
    )

    # ldr_literal targeting within last span shrinks code_end even without $d (after leading nop).
    lit_no_anchor = _mk_elf(b"\x00\xbf" + bytes(span_body[8:20]))
    # +2: ldr r3, [pc, #4] -> base = (2+4)&~3 = 4, target = +4+4 = +8? Wait: base = 0x100c, target = 0x1010 (+8) < +14
    assert code_stream_end(lit_no_anchor, SWITCH_START, SWITCH_START + 14) == (
        SWITCH_START + 8
    )
    assert (
        decode_switch_instructions(lit_no_anchor, SWITCH_START, SWITCH_START + 8)[1]
        == "ok"
    )
    # Broken trailing halfword in last span breaks out of code_stream_end cleanly.
    broken_tail_elf = _mk_elf(b"\x00\xbf\x80\xf3")
    assert code_stream_end(broken_tail_elf, SWITCH_START, SWITCH_START + 4) == (
        SWITCH_START + 4
    )
    assert decode_switch_instructions(
        broken_tail_elf, SWITCH_START, SWITCH_START + 4
    ) == (None, "scheduler-profile-mismatch:vTaskSwitchContext:unreadable")

    # _code_spans pops last span when trailing literal pool covers all of last span.
    # +0: ldr r3, [pc, #4] -> base = 4, target = 8 (start of second span), so code_end == last_start.
    pop_span_body = b"\x01\x4b\x00\xbf\x00\x00\x00\x00" + TCB_POINTER.to_bytes(
        4, "little"
    )
    pop_span_elf = _mk_elf(
        pop_span_body,
        anchors=(
            ("$d", SWITCH_START + 4),
            ("$t", SWITCH_START + 8),
            ("pxCurrentTCB", TCB_POINTER),
        ),
    )
    assert _code_spans(pop_span_elf, SWITCH_START, SWITCH_START + 12) == (
        (SWITCH_START, SWITCH_START + 4),
    )
    assert (
        code_stream_end(
            _mk_elf(b"\x00\x00", anchors=(("$d", SWITCH_START + 1),)),
            SWITCH_START + 2,
            SWITCH_START + 2,
        )
        == SWITCH_START + 2
    )
    assert _code_spans(_mk_elf(b""), SWITCH_START, SWITCH_START) == ()
    assert decode_switch_instructions(_mk_elf(b""), SWITCH_START, SWITCH_START) == (
        None,
        "scheduler-profile-mismatch:vTaskSwitchContext:no-code",
    )

    # Instruction budget limit (> 512 instructions) is refused.
    many_nops = b"\x00\xbf" * 513
    assert decode_switch_instructions(
        _mk_elf(many_nops), SWITCH_START, SWITCH_START + len(many_nops)
    ) == (None, "scheduler-profile-mismatch:vTaskSwitchContext:budget")

    # _written_registers across all instruction classes.
    assert _written_registers(ThumbInstruction(0, 2, "other", {})) is None
    assert _written_registers(
        ThumbInstruction(0, 2, "pop", {"reglist": (1 << 4) | (1 << 8)})
    ) == {4, 8, 13}
    assert _written_registers(
        ThumbInstruction(0, 4, "ldmia", {"reglist": 1 << 5, "rn": 3, "wback": True})
    ) == {3, 5, 13}
    assert _written_registers(
        ThumbInstruction(0, 4, "ldmdb", {"reglist": 1 << 6, "rn": 3, "wback": False})
    ) == {6, 13}
    assert _written_registers(ThumbInstruction(0, 2, "push", {"reglist": 1 << 4})) == {
        13
    }
    assert _written_registers(
        ThumbInstruction(0, 2, "stmia", {"reglist": 1 << 2, "rn": 3, "wback": True})
    ) == {3}
    assert (
        _written_registers(
            ThumbInstruction(
                0, 4, "stmdb", {"reglist": 1 << 2, "rn": 3, "wback": False}
            )
        )
        == set()
    )
    assert _written_registers(ThumbInstruction(0, 2, "ldr_reg", {"rt": 7})) == {7}
    assert _written_registers(ThumbInstruction(0, 2, "ldr_reg", {})) == set()
    assert _written_registers(ThumbInstruction(0, 2, "pop", {})) == {13}
    assert _written_registers(ThumbInstruction(0, 2, "str_reg", {"rt": 7})) == set()
    assert _written_registers(ThumbInstruction(0, 2, "mov", {"rd": 4})) == {4}
    assert _written_registers(ThumbInstruction(0, 2, "nop", {})) == set()


def test_arm_switch_static_dataflow_movw_mov_calls_and_cfg_partition():
    """Exercise movw/movt, mov propagation, call clobbers, ambiguous stores, and Thumb CFG edges."""
    from core.insn_thumb import ThumbInstruction
    from freertos.backtrace.arm_switch_static import (
        find_switch_update,
        switch_cfg_partition,
    )

    def _elf(body: bytes) -> ElfImage:
        return ElfImage(
            pointer_size=4,
            endian="little",
            machine=40,
            sections=(ElfSection(".text", SWITCH_START, body, SHF_EXECINSTR, 1),),
            symbols=(CodeSymbol("vTaskSwitchContext", SWITCH_START, len(body)),),
            anchors=(),
        )

    # 1. movw/movt base + mov propagation (tcb_addr, list_item, owner) + bl preserves r4..r11.
    body = bytearray()
    body.extend(b"\x10\xb5")  # +0: push {r4, lr}
    body.extend(b"\x08\x48")  # +2: ldr r0, [pc, #32] -> pxReadyTasksLists at +36
    body.extend(b"\x40\x68")  # +4: ldr r0, [r0, #4] -> list_item in r0
    body.extend(b"\x04\x46")  # +6: mov r4, r0 -> list_item propagated to r4
    body.extend(b"\xe2\x68")  # +8: ldr r2, [r4, #12] -> owner in r2
    body.extend(b"\x15\x46")  # +10: mov r5, r2 -> owner propagated to r5
    body.extend(b"\x40\xf2\xb8\x13")  # +12: movw r3, #0x01B8
    body.extend(b"\xc2\xf2\x00\x03")  # +16: movt r3, #0x2000 -> tcb_pointer in r3
    body.extend(b"\x1e\x46")  # +20: mov r6, r3 -> tcb_addr propagated to r6
    body.extend(
        b"\x00\xf0\x00\xf8"
    )  # +22: bl +4 -> clobbers r0..r3, r12, r14; keeps r4..r6
    body.extend(b"\x35\x60")  # +26: str r5, [r6, #0] -> proven!
    body.extend(b"\x10\xbd")  # +28: pop {r4, pc}
    while len(body) < 36:
        body.extend(b"\x00\xbf")
    body.extend((0x200000A4).to_bytes(4, "little"))
    res = find_switch_update(
        _elf(bytes(body)), SWITCH_START, SWITCH_START + len(body), TCB_POINTER
    )
    assert isinstance(res, tuple)
    assert res[0].address == SWITCH_START + 26
    assert ":base=movw-movt:source=list-item-owner:after=pop" in res[1]

    # 2. Clobbered caller-saved owner (r2 across bl) fails update-source.
    clobbered = bytearray(body)
    clobbered[26:28] = b"\x32\x60"  # str r2, [r6, #0] (r2 was cleared by bl)
    assert (
        find_switch_update(
            _elf(bytes(clobbered)),
            SWITCH_START,
            SWITCH_START + len(clobbered),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # 3. Ambiguous store (non-zero offset str or stmia on tcb_addr_reg), source == base,
    #    update-boundary (store at last instruction), and bx lr clearing all.
    ambig_off = bytearray(body)
    ambig_off[26:28] = b"\x75\x60"  # str r5, [r6, #4]
    assert (
        find_switch_update(
            _elf(bytes(ambig_off)),
            SWITCH_START,
            SWITCH_START + len(ambig_off),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:ambiguous-store"
    )
    ambig_stm = bytearray()
    ambig_stm.extend(b"\x10\xb5\x40\xf2\xb8\x13\xc2\xf2\x00\x03")
    ambig_stm.extend(b"\x04\xc3")  # stmia r3!, {r2}
    ambig_stm.extend(b"\x10\xbd")
    assert (
        find_switch_update(
            _elf(bytes(ambig_stm)),
            SWITCH_START,
            SWITCH_START + len(ambig_stm),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:ambiguous-store"
    )

    # source == base (`str r6, [r6, #0]` where r6 is both tcb_addr and (impossible) or r3=owner)
    same_reg = bytearray()
    same_reg.extend(b"\x10\xb5\x40\xf2\xb8\x13\xc2\xf2\x00\x03")  # r3 = tcb_pointer
    same_reg.extend(b"\x1b\x60\x10\xbd")  # str r3, [r3, #0]
    assert (
        find_switch_update(
            _elf(bytes(same_reg)),
            SWITCH_START,
            SWITCH_START + len(same_reg),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # update-boundary: proven store is the final instruction in the span.
    no_follow = bytearray(body[:28])
    assert (
        find_switch_update(
            _elf(bytes(no_follow)),
            SWITCH_START,
            SWITCH_START + len(no_follow),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-boundary"
    )

    # bx lr clears all tracked state (so store has 0 tcb_addr candidates -> update-count;
    # reloading tcb_addr after bx lr hits update-source because owner was also cleared).
    bx_clear = bytearray(body)
    bx_clear[22:26] = b"\x70\x47\x00\xbf"  # bx lr; nop instead of bl
    assert (
        find_switch_update(
            _elf(bytes(bx_clear)),
            SWITCH_START,
            SWITCH_START + len(bx_clear),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    )
    bx_reload = bytearray()
    bx_reload.extend(body[:22])
    bx_reload.extend(b"\x70\x47")  # bx lr -> clears r4..r6
    bx_reload.extend(b"\x40\xf2\xb8\x13\xc2\xf2\x00\x03")  # reload r3 = tcb_pointer
    bx_reload.extend(b"\x1d\x60\x10\xbd")  # str r5, [r3, #0] -> r5 owner was cleared
    assert (
        find_switch_update(
            _elf(bytes(bx_reload)),
            SWITCH_START,
            SWITCH_START + len(bx_reload),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # ldr_imm with imm==0 (`ldr r2, [r3, #0]`) and base_is_tcb (`ldr r2, [r6, #4]`) don't promote owner/list.
    imm0 = bytearray()
    imm0.extend(b"\x10\xb5\x40\xf2\xb8\x13\xc2\xf2\x00\x03")  # r3 = tcb_pointer
    imm0.extend(
        b"\x1a\x68\x52\x68\x1a\x60\x10\xbd"
    )  # ldr r2,[r3,#0]; ldr r2,[r2,#4]; str r2,[r3,#0]
    assert (
        find_switch_update(
            _elf(bytes(imm0)), SWITCH_START, SWITCH_START + len(imm0), TCB_POINTER
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # 4. switch_cfg_partition: IT block fallthrough on b/bx, b_cond/cbz/cbnz, cycles, pop.w, ldmia.
    insns = (
        ThumbInstruction(0x100, 2, "push", {"reglist": 1 << 4}),
        ThumbInstruction(0x102, 2, "it", {"count": 1}),
        ThumbInstruction(0x104, 2, "b", {"target": 0x108}),
        ThumbInstruction(
            0x106, 2, "b", {"target": 0x999}
        ),  # external unconditional b (not in IT)
        ThumbInstruction(
            0x108, 2, "cbz", {"rn": 0, "target": 0x11A}
        ),  # shared tail epilogue
        ThumbInstruction(0x10A, 2, "cbnz", {"rn": 0, "target": 0x102}),  # cycle in pre
        ThumbInstruction(0x10C, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),  # store
        ThumbInstruction(0x10E, 2, "it", {"count": 1}),
        ThumbInstruction(
            0x110, 2, "bx", {"rm": 14}
        ),  # conditional return in IT -> falls through
        ThumbInstruction(0x112, 2, "b_cond", {"target": 0x10E}),  # cycle in post
        ThumbInstruction(
            0x114, 2, "b_cond", {"target": 0x999}
        ),  # external b_cond target
        ThumbInstruction(0x116, 4, "pop", {"reglist": 1 << 15}),  # 32-bit pop {pc}
        ThumbInstruction(
            0x11A, 2, "bx", {"rm": 3}
        ),  # unconditional bx r3 (reached from pre and post? no, pop ends)
    )
    pre, post, _shared = switch_cfg_partition(insns, 0x10C)
    assert 0x100 in pre and 0x102 in pre and 0x104 in pre and 0x106 in pre
    assert 0x10C in pre and 0x10C not in post
    assert (
        0x10E in post
        and 0x110 in post
        and 0x112 in post
        and 0x114 in post
        and 0x116 in post
    )
    assert 0x11A in pre and 0x11A not in post
    # Shared epilogue via fallthrough from both pre and post:
    shared_insns = (
        ThumbInstruction(0x180, 2, "cbz", {"rn": 0, "target": 0x186}),
        ThumbInstruction(0x182, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),
        ThumbInstruction(0x184, 2, "nop", {}),
        ThumbInstruction(0x186, 2, "bx", {"rm": 14}),
    )
    s_pre, s_post, s_shared = switch_cfg_partition(shared_insns, 0x182)
    assert s_pre == frozenset({0x180, 0x182})
    assert s_post == frozenset({0x184})
    assert s_shared == frozenset({0x186})

    # Additional dataflow/CFG/error cases to reach full branch and mutation coverage.
    broken_elf = _elf(b"\x10\xb5\x80\xf3")
    assert (
        find_switch_update(broken_elf, SWITCH_START, SWITCH_START + 4, TCB_POINTER)
        == "scheduler-profile-mismatch:vTaskSwitchContext:unreadable"
    )
    assert (
        find_switch_update(
            _elf(b"\x00\xbf\x10\xbd"), SWITCH_START, SWITCH_START + 4, TCB_POINTER
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:entry"
    )
    lit_res = find_switch_update(
        _elf(_switch_stream()),
        SWITCH_START,
        SWITCH_START + len(_switch_stream()),
        TCB_POINTER,
    )
    assert isinstance(lit_res, tuple) and ":base=literal:" in lit_res[1]

    # movt without movw, wrong movt upper bits, and clobbering movw/tcb_addr/list_item/owner.
    movt_only = bytearray()
    movt_only.extend(b"\x10\xb5\xc2\xf2\x00\x03\x1d\x60\x10\xbd")
    assert (
        find_switch_update(
            _elf(bytes(movt_only)),
            SWITCH_START,
            SWITCH_START + len(movt_only),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    )

    clobber_low16 = bytearray(body)
    clobber_low16[16:18] = b"\x00\x23"  # movs r3, #0 clears const_low16[3]
    clobber_low16[18:20] = b"\x00\xbf"
    # Followed by movt r3, #0x2000 -> must NOT match TCB_POINTER!
    clobber_low16_full = bytearray(clobber_low16[:20])
    clobber_low16_full.extend(b"\xc2\xf2\x00\x03")  # movt r3, #0x2000
    clobber_low16_full.extend(b"\x1d\x60\x10\xbd")  # str r5, [r3, #0]; pop
    assert (
        find_switch_update(
            _elf(bytes(clobber_low16_full)),
            SWITCH_START,
            SWITCH_START + len(clobber_low16_full),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    )

    # bx r3 (rm != 14) only clobbers caller-saved r0..r3, preserving r4..r6!
    bx_r3 = bytearray(body)
    bx_r3[22:26] = b"\x18\x47\x00\xbf"  # bx r3; nop instead of bl
    assert isinstance(
        find_switch_update(
            _elf(bytes(bx_r3)), SWITCH_START, SWITCH_START + len(bx_r3), TCB_POINTER
        ),
        tuple,
    )

    # Clear r3 (tcb_addr) after movw/movt via movs r3, #0 -> update-count.
    clear_tcb = bytearray(body)
    clear_tcb[20:22] = b"\x00\x23"  # movs r3, #0 instead of mov r6, r3
    clear_tcb[26:28] = b"\x1d\x60"  # str r5, [r3, #0]
    assert (
        find_switch_update(
            _elf(bytes(clear_tcb)),
            SWITCH_START,
            SWITCH_START + len(clear_tcb),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    )

    # Clear r4 (list_item) after ldr r4 -> update-source.
    clear_list = bytearray(body)
    clear_list[8:12] = b"\x00\x24\xe5\x68"  # movs r4, #0; ldr r5, [r4, #12]
    assert (
        find_switch_update(
            _elf(bytes(clear_list)),
            SWITCH_START,
            SWITCH_START + len(clear_list),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # Clear r5 (owner) via movs r5, #1 after mov r5, r2 -> update-source.
    clear_owner = bytearray(body)
    clear_owner[22:26] = b"\x01\x25\x00\xbf"  # movs r5, #1; nop
    assert (
        find_switch_update(
            _elf(bytes(clear_owner)),
            SWITCH_START,
            SWITCH_START + len(clear_owner),
            TCB_POINTER,
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    )

    # ldr_imm with imm==1 (accepted), imm==0 (rejected), base_is_tcb (rejected), rn==13 (rejected).
    imm1_body = bytearray(body)
    imm1_body[4:6] = (
        b"\xd0\xf8"  # use 32-bit ldr.w r0, [r0, #1] -> 4 bytes, so build clean stream
    )
    imm1_stream = bytearray()
    imm1_stream.extend(b"\x10\xb5")  # +0: push
    imm1_stream.extend(b"\x07\x48")  # +2: ldr r0, [pc, #28] -> +32
    imm1_stream.extend(
        b"\xd0\xf8\x01\x00"
    )  # +4: ldr.w r0, [r0, #1] -> imm=1 > 0 -> list_item!
    imm1_stream.extend(
        b"\xd0\xf8\x01\x50"
    )  # +8: ldr.w r5, [r0, #1] -> imm=1 > 0 -> owner!
    imm1_stream.extend(b"\x40\xf2\xb8\x13\xc2\xf2\x00\x03")  # +12..+20: r3 = TCB
    imm1_stream.extend(b"\x1d\x60\x10\xbd")  # +20..+24: str r5, [r3, #0]; pop
    while len(imm1_stream) < 32:
        imm1_stream.extend(b"\x00\xbf")
    imm1_stream.extend((0x200000A4).to_bytes(4, "little"))
    assert isinstance(
        find_switch_update(
            _elf(bytes(imm1_stream)),
            SWITCH_START,
            SWITCH_START + len(imm1_stream),
            TCB_POINTER,
        ),
        tuple,
    )

    # base_is_tcb (`ldr r2, [r3, #4]`), rn == 13 (`ldr.w r2, [sp, #4]`), imm==0 (`ldr r2, [r0, #0]`),
    # and str (`str r2, [r0, #4]`) do not enter list_item_regs.
    for insn_bytes in (
        b"\x5a\x68\x00\xbf",  # ldr r2, [r3, #4]; nop (base_is_tcb=True)
        b"\xdd\xf8\x04\x20",  # ldr.w r2, [sp, #4] (rn == 13)
        b"\x02\x68\x00\xbf",  # ldr r2, [r0, #0]; nop (imm == 0)
        b"\x42\x60\x00\xbf",  # str r2, [r0, #4]; nop (not ldr_imm)
    ):
        non_list = bytearray()
        non_list.extend(b"\x10\xb5\x40\xf2\xb8\x13\xc2\xf2\x00\x03")  # r3 = TCB
        non_list.extend(insn_bytes)
        non_list.extend(
            b"\x55\x68\x1d\x60\x10\xbd"
        )  # ldr r5, [r2, #4]; str r5, [r3, #0]; pop
        assert (
            find_switch_update(
                _elf(bytes(non_list)),
                SWITCH_START,
                SWITCH_START + len(non_list),
                TCB_POINTER,
            )
            == "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
        )

    # push with SP holding TCB_POINTER (`mov sp, r3; push {r4}`) triggers ambiguous-store via base=13.
    sp_tcb = bytearray()
    sp_tcb.extend(b"\x10\xb5\x40\xf2\xb8\x13\xc2\xf2\x00\x03")  # r3 = TCB
    sp_tcb.extend(b"\x9d\x46")  # mov sp (r13), r3 -> 13 in tcb_addr_regs
    sp_tcb.extend(b"\x10\xb4\x10\xbd")  # push {r4}; pop
    assert (
        find_switch_update(
            _elf(bytes(sp_tcb)), SWITCH_START, SWITCH_START + len(sp_tcb), TCB_POINTER
        )
        == "scheduler-profile-mismatch:vTaskSwitchContext:ambiguous-store"
    )

    # CFG diamonds in pre and post, IT block count/default, non-PC pop/ldmia, bx r3 non-fallthrough, cbnz.
    diamond_insns = (
        ThumbInstruction(
            0x100, 2, "b", {"target": 0x106}
        ),  # insns[0] outside IT must NOT fall through
        ThumbInstruction(
            0x102, 2, "nop", {}
        ),  # unreachable from insns[0] if it_remaining starts at 0
        ThumbInstruction(
            0x106, 2, "cbz", {"rn": 0, "target": 0x10A}
        ),  # A -> B(0x108) and D(0x10A)
        ThumbInstruction(
            0x108, 2, "cbz", {"rn": 0, "target": 0x112}
        ),  # B -> D(0x10A) and 0x112!
        ThumbInstruction(0x10A, 2, "it", {}),  # default count=1
        ThumbInstruction(0x10C, 2, "bx", {"rm": 14}),  # in IT -> falls through to 0x10E
        ThumbInstruction(
            0x10E, 2, "bx", {"rm": 3}
        ),  # NOT in IT -> must NOT fall through to 0x110
        ThumbInstruction(0x110, 2, "nop", {}),  # unreachable if default count==1
        ThumbInstruction(0x112, 2, "it", {"count": 2}),
        ThumbInstruction(0x114, 2, "nop", {}),  # slot 1
        ThumbInstruction(
            0x116, 2, "b", {"target": 0x999}
        ),  # slot 2 in IT -> falls through to 0x118
        ThumbInstruction(
            0x118, 2, "pop", {"reglist": 1 << 4}
        ),  # 16-bit non-PC pop -> falls through
        ThumbInstruction(
            0x11A, 4, "ldmia", {"reglist": 1 << 4}
        ),  # non-PC ldmia -> falls through
        ThumbInstruction(0x11E, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),  # store
        ThumbInstruction(
            0x120, 2, "cbnz", {"rn": 0, "target": 0x124}
        ),  # post diamond A -> B(0x122) & D(0x124)
        ThumbInstruction(0x122, 2, "nop", {}),  # B -> D(0x124)
        ThumbInstruction(0x124, 2, "cbnz", {"rn": 0, "target": 0x128}),
        ThumbInstruction(0x126, 2, "bx", {"rm": 14}),
        ThumbInstruction(0x128, 2, "bx", {"rm": 14}),
    )
    d_pre, d_post, d_shared = switch_cfg_partition(diamond_insns, 0x11E)
    assert 0x102 not in d_pre and 0x110 not in d_pre
    assert 0x10C in d_pre and 0x10E in d_pre and 0x118 in d_pre and 0x11A in d_pre
    assert d_post == frozenset({0x120, 0x122, 0x124, 0x126, 0x128})
    assert d_shared == frozenset()
    # Store address absent from instructions yields empty post.
    _, absent_post, _ = switch_cfg_partition(diamond_insns, 0x999)
    assert absent_post == frozenset()

    # ldmia and ldmdb with pc (bit 15) terminate CFG without falling through.
    for mnem in ("ldmia", "ldmdb"):
        ret_insns = (
            ThumbInstruction(0x200, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),
            ThumbInstruction(0x202, 4, mnem, {"reglist": 1 << 15}),
            ThumbInstruction(0x206, 2, "nop", {}),
        )
        _, r_post, _ = switch_cfg_partition(ret_insns, 0x200)
        assert r_post == frozenset({0x202})

    # Unconditional b without target and b_cond at end of stream (fallthrough is None).
    tail_insns = (
        ThumbInstruction(0x200, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),
        ThumbInstruction(0x202, 2, "b", {"target": 0x999}),
        ThumbInstruction(0x204, 2, "b_cond", {"target": 0x200}),
    )
    pre2, post2, shared2 = switch_cfg_partition(tail_insns, 0x200)
    assert (
        pre2 == frozenset({0x200})
        and post2 == frozenset({0x202})
        and shared2 == frozenset()
    )
    end_bcond = (
        ThumbInstruction(0x300, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),
        ThumbInstruction(0x302, 2, "b_cond", {"target": 0x302}),
    )
    assert switch_cfg_partition(end_bcond, 0x300) == (
        frozenset({0x300}),
        frozenset({0x302}),
        frozenset(),
    )


def test_exception_return_helpers_use_zero_for_absent_registers():
    from freertos.backtrace.scheduler_seed_arm import (
        _check_pendsv_exc_return,
        _check_svc_exc_return,
    )

    read = _saved_memory().read
    for port, stage_name in (
        ("arm-cm3", "pendsv-entry"),
        ("arm-cm33", "pendsv-restored-pending-psp"),
        ("arm-cm4f", "pendsv-exception-return"),
    ):
        assert (
            _check_pendsv_exc_return(
                port,
                stage_name,
                {},
                read=read,
                task_top=TASK_TOP,
                task_low=TASK_LOW,
                task_high=TASK_HIGH,
            )
            == "exception-return-illegal"
        )
    assert (
        _check_svc_exc_return("arm-cm0", "svc-restored-pending-psp", {})
        == "exception-return-illegal"
    )
    assert (
        _check_svc_exc_return("arm-cm4f", "svc-entry", {14: 0xFFFFFFFD})
        == "scheduler-stack-selection-unproven"
    )


def test_pendsv_restore_stages_validate_the_thread_process_return():
    from freertos.backtrace.scheduler_seed_arm import _check_pendsv_exc_return

    read = _saved_memory().read
    for stage_name in ("pendsv-restored-pending-psp", "pendsv-psp-written"):
        for registers, expected in (
            ({}, "exception-return-illegal"),
            ({14: 0xFFFFFFF9}, "scheduler-stack-selection-unproven"),
            ({14: 0xFFFFFFFD}, None),
        ):
            assert (
                _check_pendsv_exc_return(
                    "arm-cm3",
                    stage_name,
                    registers,
                    read=read,
                    task_top=TASK_TOP,
                    task_low=TASK_LOW,
                    task_high=TASK_HIGH,
                )
                == expected
            )


def test_svc_restore_stages_require_the_process_stack_before_the_orr():
    from freertos.backtrace.scheduler_seed_arm import _check_svc_exc_return

    for stage_name in ("svc-restored-pending-psp", "svc-psp-written"):
        assert _check_svc_exc_return("arm-cm4f", stage_name, {14: 0xFFFFFFFD}) is None
        assert (
            _check_svc_exc_return("arm-cm4f", stage_name, {14: 0xFFFFFFF9})
            == "scheduler-stack-selection-unproven"
        )
    for port in ("arm-cm0", "arm-cm33"):
        assert _check_svc_exc_return(port, "svc-psp-written", {2: 0xFFFFFFFD}) is None
        assert (
            _check_svc_exc_return(port, "svc-psp-written", {2: 0xFFFFFFF9})
            == "scheduler-stack-selection-unproven"
        )
    for port in ("arm-cm3", "arm-cm4f"):
        assert (
            _check_svc_exc_return(port, "svc-exception-return", {14: 0xFFFFFFFD})
            is None
        )
        assert (
            _check_svc_exc_return(port, "svc-exception-return", {14: 0xFFFFFFF9})
            == "scheduler-stack-selection-unproven"
        )


def test_initial_pattern_derives_absent_core_registers_from_the_fill_word():
    from freertos.backtrace.scheduler_seed_arm import _initial_pattern

    core_regs = tuple(range(4, 12))
    seed = SeedFrame(
        pc=ENTRY_PC,
        sp=TASK_TOP,
        regs=dict.fromkeys((*core_regs, 14), 0),
        source="current",
    )
    assert _initial_pattern(seed, frame_xpsr=0x01000000, exit_pc=0, fill_word=0) is True
    bare = SeedFrame(pc=ENTRY_PC, sp=TASK_TOP, regs={}, source="current")
    assert _initial_pattern(bare, frame_xpsr=0x01000000, exit_pc=0, fill_word=0) is True
    filled = SeedFrame(
        pc=ENTRY_PC,
        sp=TASK_TOP,
        regs=dict.fromkeys(core_regs, 0xA5A5A5A5),
        source="current",
    )
    assert (
        _initial_pattern(
            filled, frame_xpsr=0x01000000, exit_pc=None, fill_word=0xA5A5A5A5
        )
        is False
    )
    assert (
        _initial_pattern(
            replace(filled, regs={5: 0xA5A5A5A5}),
            frame_xpsr=0x01000000,
            exit_pc=None,
            fill_word=0xA5A5A5A5,
        )
        is False
    )


def test_decode_frame_defaults_skip_the_initial_scan():
    from freertos.backtrace.scheduler_seed_arm import _decode_frame

    memory = _Memory()
    _write_context(memory, TASK_TOP, core=(0xA5A5A5A5,) * 8, pc=ENTRY_PC, lr=EXIT_PC)
    seed, frame_xpsr, reason = _decode_frame(
        top=TASK_TOP,
        core={},
        context=ARMV7M_INTEGER,
        read=memory.read,
        low=TASK_LOW,
        high=TASK_HIGH,
        source="current",
        stkalign=True,
        hardware_frame=True,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert reason == "ok" and frame_xpsr == 0x01000000
    assert isinstance(seed, SeedFrame) and seed.source == "current"
    assert seed.regs[4] == 0xA5A5A5A5 and seed.regs[14] == EXIT_PC

    unstarted, _, unstarted_reason = _decode_frame(
        top=TASK_TOP,
        core={},
        context=ARMV7M_INTEGER,
        read=memory.read,
        low=TASK_LOW,
        high=TASK_HIGH,
        source="current",
        stkalign=True,
        hardware_frame=True,
        check_initial=True,
        allow_unstarted=True,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert unstarted_reason == "ok"
    assert isinstance(unstarted, SeedFrame)
    assert unstarted.source == "unstarted" and unstarted.root_pc == ENTRY_PC
    assert unstarted.root_reason == "task-entry"
    assert unstarted.regs[4] == 0xA5A5A5A5 and unstarted.regs[13] == TASK_TOP + 0x40

    low_pc_memory = _Memory()
    _write_context(low_pc_memory, TASK_TOP, core=(0,) * 8, pc=2, lr=EXIT_PC)
    low_pc, _, low_pc_reason = _decode_frame(
        top=TASK_TOP,
        core={},
        context=ARMV7M_INTEGER,
        read=low_pc_memory.read,
        low=TASK_LOW,
        high=TASK_HIGH,
        source="current",
        stkalign=True,
        hardware_frame=True,
    )
    assert low_pc_reason == "ok" and isinstance(low_pc, SeedFrame) and low_pc.pc == 2


def test_stage_seed_falls_back_to_arm_cm3_for_a_portless_profile():
    profile = _profile()

    class _PortlessProfile:
        def __getattr__(self, name):
            if name == "port":
                raise AttributeError(name)
            return getattr(profile, name)

    memory = _saved_memory()
    registers = _registers({1: TASK_TCB, 14: 0x1234})
    refusal = build_stage_seed(
        cast(SchedulerProfile, _PortlessProfile()),
        _stage(profile, "pendsv-select"),
        read=memory.read,
        context=ARMV7M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=TASK_TOP,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=TASK_LOW + 0x100,
        msp=TASK_HIGH,
        registers=registers,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert refusal == "exception-return-illegal"

    below_svc = build_stage_seed(
        profile,
        SchedulerStage("svc-entry", "new", "first-start-saved", 0x100),
        read=memory.read,
        context=ARMV7M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=TASK_TOP,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=TASK_TOP + 0x20,
        msp=TASK_HIGH,
        registers=registers,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert below_svc == "scheduler-stage-ambiguous"


def test_switch_entry_compares_only_the_low_pc_bit():
    profile = replace(_profile(), switch_return=_profile().switch_return | 2)
    memory = _saved_memory()
    for lr_value, expected in (
        (profile.switch_return | 1, "seed"),
        (profile.switch_return ^ 2, "scheduler-switch-call-unproven"),
    ):
        result = _build(
            profile,
            _stage(profile, "switch-entry"),
            memory,
            _registers({14: lr_value}),
            psp=TASK_TOP + 0x20,
            xpsr=0x0100000E,
        )
        if expected == "seed":
            assert not isinstance(result, str), result
            assert result.seed.source == "saved"
        else:
            assert result == expected


def test_saved_buffer_and_restore_window_seeds_report_exact_metadata():
    profile = _profile()
    saved_stage = _stage(profile, "pendsv-save-written")
    saved_registers = _matching_registers()
    saved_registers[0] = TASK_TOP
    saved = _build(
        profile,
        saved_stage,
        _saved_memory(),
        saved_registers,
        psp=TASK_TOP + 0x20,
        xpsr=0x0100000E,
    )
    assert not isinstance(saved, str), saved
    assert (saved.stage, saved.owner, saved.seed.source) == (
        "pendsv-save-written",
        "old",
        "current",
    )
    assert saved.evidence == (
        f"stage=pendsv-save-written seed=saved-buffer pc={saved_stage.pc:#x}"
        f" profile={profile.profile_id}@{profile.fingerprint}"
        f" owner=old current={TASK_TCB:#x} tcb={TASK_TCB:#x}"
        f" psp={TASK_TOP + 0x20:#x} msp={TASK_HIGH:#x} xpsr={0x0100000E:#010x}"
    )

    for stage_name in ("pendsv-restored-pending-psp", "pendsv-psp-written"):
        registers = _matching_registers()
        if stage_name == "pendsv-restored-pending-psp":
            registers[0] = TASK_TOP + 0x20
            psp = TASK_LOW + 0x100
        else:
            psp = TASK_TOP + 0x20
        seed = _build(
            profile,
            _stage(profile, stage_name),
            _saved_memory(),
            registers,
            psp=psp,
            xpsr=0x0100000E,
        )
        assert not isinstance(seed, str), seed
        assert (seed.stage, seed.owner, seed.seed.source) == (
            stage_name,
            "new",
            "current",
        )
        assert seed.seed.pc == 0x1000


def test_first_start_seeds_carry_entry_root_and_exact_metadata():
    profile = _profile()
    for stage_name in ("svc-entry", "svc-saved-sp"):
        memory = _Memory()
        _write_context(memory, TASK_TOP, core=(0xA5A5A5A5,) * 8, pc=ENTRY_PC)
        registers = _registers(
            {**dict.fromkeys(range(4, 12), 0xA5A5A5A5), 14: 0xFFFFFFF9}
        )
        seed = _build(
            profile,
            _stage(profile, stage_name),
            memory,
            registers,
            psp=0,
            xpsr=0x0100000B,
        )
        assert not isinstance(seed, str), seed
        assert (seed.stage, seed.owner) == (stage_name, "new")
        assert seed.seed.source == "unstarted"
        assert seed.seed.pc == ENTRY_PC and seed.seed.sp == TASK_TOP + 0x40
        assert seed.seed.regs[4] == 0xA5A5A5A5
        assert seed.seed.root_pc == ENTRY_PC and seed.seed.root_reason == "task-entry"
        assert seed.evidence.startswith(f"stage={stage_name} seed=first-start-saved")

    for stage_name in ("svc-restored-pending-psp", "svc-psp-written"):
        memory, registers, psp = _first_start_inputs(stage_name)
        seed = _build(
            profile,
            _stage(profile, stage_name),
            memory,
            registers,
            psp=psp,
            xpsr=0x0100000B,
        )
        assert not isinstance(seed, str), seed
        assert seed.seed.source == "unstarted"
        assert seed.seed.pc == ENTRY_PC
        assert seed.seed.root_pc == ENTRY_PC
        assert seed.seed.root_reason == "task-entry"


def test_unstarted_saved_tcb_seed_keeps_its_stack_pointer_and_registers():
    profile = _profile()
    memory = _Memory()
    _write_context(memory, TASK_TOP, core=(0xA5A5A5A5,) * 8, pc=ENTRY_PC)
    seed = _build(
        profile,
        _stage(profile, "pendsv-select"),
        memory,
        _registers({1: TASK_TCB}),
        psp=TASK_LOW + 0x100,
        xpsr=0x0100000E,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted"
    assert seed.seed.sp == TASK_TOP + 0x40
    assert seed.seed.regs[4] == 0xA5A5A5A5 and seed.seed.regs[11] == 0xA5A5A5A5
    assert seed.seed.root_pc == ENTRY_PC and seed.seed.root_reason == "task-entry"


class _FillMemory(_Memory):
    def __init__(self, fill: int = 0x11111111) -> None:
        super().__init__()
        self.fill = fill

    def read(self, address: int, size: int) -> bytes | None:
        out = bytearray()
        for offset in range(0, size, 4):
            out.extend(self.get(address + offset, self.fill).to_bytes(4, "little"))
        return bytes(out)


@pytest.mark.parametrize(
    ("stage_name", "r0", "lr", "expected"),
    [
        (
            "pendsv-save-written",
            TASK_TOP,
            0xFFFFFFFD,
            "scheduler-saved-buffer-inconsistent",
        ),
        (
            "pendsv-restored-pending-psp",
            TASK_TOP + 0x20,
            0xFFFFFFFD,
            "scheduler-restore-window-inconsistent",
        ),
        (
            "pendsv-psp-written",
            TASK_TOP,
            0xFFFFFFFD,
            "scheduler-restore-window-inconsistent",
        ),
        (
            "svc-restored-pending-psp",
            TASK_TOP + 0x20,
            0xFFFFFFF9,
            "scheduler-saved-buffer-inconsistent",
        ),
        (
            "svc-psp-written",
            TASK_TOP,
            0xFFFFFFF9,
            "scheduler-saved-buffer-inconsistent",
        ),
    ],
)
@pytest.mark.parametrize("side", ["below-low", "above-high"])
def test_saved_core_matches_bounds_every_checked_register(
    stage_name, r0, lr, expected, side
):
    profile = _profile()
    fill = 0x11111111
    memory = _FillMemory(fill)
    registers = dict.fromkeys(range(4, 12), fill)
    registers.update({0: r0, 13: TASK_HIGH, 14: lr})
    low, high = TASK_LOW, TASK_HIGH
    if side == "below-low":
        low = TASK_TOP + 8
    else:
        high = TASK_TOP + 8
    xpsr = 0x0100000B if stage_name.startswith("svc-") else 0x0100000E
    refusal = build_stage_seed(
        profile,
        _stage(profile, stage_name),
        read=memory.read,
        context=ARMV7M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=TASK_TOP,
        task_low=low,
        task_high=high,
        psp=TASK_TOP + 0x20,
        msp=TASK_HIGH,
        registers=registers,
        xpsr=xpsr,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert refusal == expected


def test_saved_seed_bounds_the_status_slot_before_layout_proof():
    from freertos.backtrace.scheduler_seed_arm import _saved_seed

    assert _saved_seed(
        context=ARMV7M_INTEGER,
        top=TASK_TOP,
        read=_FillMemory().read,
        low=TASK_TOP + 0x40,
        high=TASK_HIGH,
        exit_pc=EXIT_PC,
        first_start=False,
        is_entry=None,
        stkalign=True,
    ) == (None, "scheduler-context-unreadable")


def test_pendsv_cm0_exc_return_slot_read_is_bounded():
    from freertos.backtrace.scheduler_seed_arm import _check_pendsv_exc_return

    read = _FillMemory(0xFFFFFFFD).read
    assert (
        _check_pendsv_exc_return(
            "arm-cm0",
            "pendsv-restored-pending-psp",
            {},
            read=read,
            task_top=TASK_TOP,
            task_low=TASK_LOW,
            task_high=TASK_TOP + 2,
        )
        == "scheduler-context-unreadable"
    )


def test_saved_buffer_without_extended_evidence_requires_the_fpu_pair():
    profile = _profile()
    registers = _matching_registers()
    registers[0] = TASK_TOP
    registers[14] = 0x1234
    assert profile.switch_after_update is not None
    refusal = _build(
        profile,
        SchedulerStage(
            "switch-after-update",
            "new",
            "saved-buffer",
            profile.switch_after_update,
        ),
        _saved_memory(),
        registers,
        psp=TASK_TOP + 0x20,
        xpsr=0x0100000E,
    )
    assert refusal == "scheduler-fpu-context-unproven"


def test_live_frame_requires_the_basic_hardware_frame_inside_the_stack():
    profile = _profile()
    refusal = _build(
        profile,
        _stage(profile, "pendsv-entry"),
        _saved_memory(),
        _registers(),
        psp=TASK_HIGH - 0x40,
        xpsr=0x0100000E,
    )
    assert refusal == "scheduler-context-unreadable"


def _encode_thumb32_branch(pc: int, target: int, *, link: bool) -> bytes:
    offset = target - (pc + 4)
    s = 1 if offset < 0 else 0
    u = offset & ((1 << 25) - 1)
    i1 = (u >> 23) & 1
    i2 = (u >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (u >> 12) & 0x3FF
    imm11 = (u >> 1) & 0x7FF
    first = 0xF000 | (s << 10) | imm10
    second = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return first.to_bytes(2, "little") + second.to_bytes(2, "little")


def test_split_vtask_switch_tail_branch_bl_call_and_discovery():
    from core.backtrace.unwind import UnwindMetadata
    from core.backtrace.unwind_gdb import arm_boot_state
    from core.insn_thumb import ThumbInstruction
    from freertos.backtrace.arm_scheduler_switch import ARM_SCHEDULER_SYMBOLS
    from freertos.backtrace.arm_switch_static import (
        _MAX_SWITCH_PARTS,
        collect_switch_spans,
        find_switch_update,
        switch_cfg_partition,
    )

    # 1. Tail-branch (b.w) split: vTaskSwitchContext at SWITCH_START -> .part.0 at 0x6000.
    part_addr = 0x6000
    part_body = bytearray()
    part_body.extend(b"\x10\xb5")  # +0: push {r4, lr}
    part_body.extend(b"\x04\x48")  # +2: ldr r0, [pc, #16] -> +20 ready list
    part_body.extend(b"\x40\x68")  # +4: ldr r0, [r0, #4] -> list_item
    part_body.extend(b"\xc2\x68")  # +6: ldr r2, [r0, #12] -> owner
    part_body.extend(b"\x03\x4b")  # +8: ldr r3, [pc, #12] -> +24 TCB_POINTER
    part_body.extend(b"\x1a\x60")  # +10: str r2, [r3, #0] -> store_address
    part_body.extend(b"\x00\xbf")  # +12: nop (post-store)
    part_body.extend(b"\x10\xbd")  # +14: pop {r4, pc}
    while len(part_body) < 20:
        part_body.extend(b"\x00\xbf")
    part_body.extend((0x200000A4).to_bytes(4, "little"))
    part_body.extend(TCB_POINTER.to_bytes(4, "little"))

    wrapper = bytearray()
    wrapper.extend(b"\x01\xb1")  # +0: cbz r1, +4 (internal non-companion branch)
    wrapper.extend(
        _encode_thumb32_branch(SWITCH_START + 2, part_addr, link=False)
    )  # +2: b.w .part.0
    wrapper.extend(b"\x70\x47")  # +6: bx lr (fast-return)

    base_img = _switch_image(bytes(wrapper))
    split_elf = replace(
        base_img,
        sections=base_img.sections
        + (ElfSection(".text.part", part_addr, bytes(part_body), SHF_EXECINSTR, 1),),
        symbols=base_img.symbols
        + (
            CodeSymbol("vTaskSwitchContext.part.0", part_addr, len(part_body)),
            CodeSymbol("vTaskSwitchContext.part.9", 0x6900, 8),
        ),
    )
    spans = collect_switch_spans(split_elf, SWITCH_START, SWITCH_START + len(wrapper))
    assert spans == (
        (SWITCH_START, SWITCH_START + len(wrapper)),
        (part_addr, part_addr + len(part_body)),
    )
    profile, reason = build_profile(split_elf)
    assert reason == "ok" and profile is not None
    assert profile.all_switch_spans == spans
    assert profile.in_switch_span(part_addr + 10)
    assert not profile.in_switch_span(0x6900)
    assert profile.switch_update == part_addr + 10
    assert profile.switch_after_update == part_addr + 12
    before_stage = classify_stage(profile, part_addr + 2)
    after_stage = classify_stage(profile, part_addr + 12)
    assert isinstance(before_stage, SchedulerStage)
    assert before_stage.name == "switch-before-update"
    assert isinstance(after_stage, SchedulerStage)
    assert after_stage.name == "switch-after-update"
    # Verify ambiguous PC inside .part.0 literal pool and build_stage_seed inside .part.0.
    assert (
        classify_stage(profile, part_addr + 20)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    seeded = _build(
        profile,
        after_stage,
        _saved_memory(),
        _registers(),
        psp=TASK_TOP + 0x20,
        xpsr=0x0100000E,
    )
    assert not isinstance(seeded, str)

    # Runtime-fallback classification also covers split companion spans.
    runtime_profile = replace(
        profile,
        switch_update=None,
        switch_after_update=None,
        switch_pre_pcs=frozenset(),
        switch_post_pcs=frozenset(),
    )
    rt_stage = classify_stage(runtime_profile, part_addr + 2)
    assert isinstance(rt_stage, SchedulerStage)
    assert rt_stage.name == "switch-runtime-pending"

    # arm_boot_state recognizes GCC split-clone scheduler symbols.
    from core.backtrace.unwind_arm import ArmSnapshot

    snap = ArmSnapshot(
        pc=part_addr + 2,
        sp=0x20008000,
        msp=0x20008000,
        psp=0,
        xpsr=0x01000000,
        registers={},
    )
    assert (
        arm_boot_state(
            "armv7-m",
            metadata=UnwindMetadata.from_elf(split_elf),
            scheduler_symbols=ARM_SCHEDULER_SYMBOLS,
            snapshot_reader=lambda: (snap, "ok"),
        )
        == "scheduler-symbol"
    )

    # 2. Non-tail bl call into companion + shared epilogue + tail bl at span end.
    insns = (
        ThumbInstruction(0x1000, 2, "cbz", {"rn": 3, "target": 0x1006}),
        ThumbInstruction(0x1002, 2, "mov_imm", {"rd": 2, "imm": 1}),
        ThumbInstruction(0x1004, 2, "pop", {"reglist": 0x110}),  # shared epilogue!
        ThumbInstruction(0x1006, 4, "bl", {"target": 0x2000}),
        ThumbInstruction(0x100A, 2, "b", {"target": 0x1004}),
        ThumbInstruction(0x2000, 2, "mov_imm", {"rd": 0, "imm": 0}),
        ThumbInstruction(0x2002, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),
        ThumbInstruction(0x2004, 2, "pop", {"reglist": 0x110}),
        ThumbInstruction(0x2006, 2, "bx", {"rm": 14}),
    )
    pre, post, shared = switch_cfg_partition(
        insns, 0x2002, extra_spans=((0x2000, 0x2008),)
    )
    assert 0x1006 in pre and 0x2000 in pre and 0x2002 in pre
    assert 0x2004 in post and 0x100A in post
    assert shared == frozenset({0x1004})

    # Companion bl at end of span (ret_addr not in by_addr) and external bl.
    tail_bl_insns = (
        ThumbInstruction(0x1000, 4, "bl", {"target": 0x9999}),
        ThumbInstruction(0x1004, 4, "bl", {"target": 0x2000}),
        ThumbInstruction(0x2000, 2, "str_imm", {"rt": 2, "rn": 3, "imm": 0}),
        ThumbInstruction(0x2002, 2, "bx", {"rm": 14}),
    )
    pre2, post2, shared2 = switch_cfg_partition(
        tail_bl_insns, 0x2000, extra_spans=((0x2000, 0x2004),)
    )
    assert 0x1000 in pre2 and 0x1004 in pre2 and 0x2000 in pre2
    assert 0x2002 in post2 and not shared2

    # 3. collect_switch_spans edge cases: ambiguous start, unreadable part, cycle, cap.
    chain_base = 0x4000
    chain_bytes = bytearray()
    chain_syms = []
    for idx in range(_MAX_SWITCH_PARTS + 2):
        addr = chain_base + idx * 8
        nxt = chain_base + (idx + 1) * 8
        if idx == 0:
            # First part also jumps to itself (already seen) and an unreadable part.
            chain_bytes.extend(_encode_thumb32_branch(addr, nxt, link=False))
            chain_bytes.extend(_encode_thumb32_branch(addr + 4, 0x5000, link=False))
            chain_syms.append(CodeSymbol("vTaskSwitchContext", addr, 8))
        else:
            chain_bytes.extend(_encode_thumb32_branch(addr, nxt, link=False))
            chain_bytes.extend(
                _encode_thumb32_branch(addr + 4, chain_base + 8, link=False)
            )
            chain_syms.append(CodeSymbol(f"vTaskSwitchContext.part.{idx}", addr, 8))
    # Unreadable companion (outside section) + ambiguous duplicate start address.
    chain_syms.extend(
        (
            CodeSymbol("vTaskSwitchContext.part.bad", 0x5000, 4),
            CodeSymbol("vTaskSwitchContext.part.dup1", 0x6000, 4),
            CodeSymbol("vTaskSwitchContext.part.dup2", 0x6000, 8),
        )
    )
    chain_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(
            ElfSection(".text", chain_base, bytes(chain_bytes), SHF_EXECINSTR, 1),
        ),
        symbols=tuple(chain_syms),
        anchors=(),
    )
    capped = collect_switch_spans(chain_elf, chain_base, chain_base + 8)
    assert len(capped) == _MAX_SWITCH_PARTS
    assert (0x5000, 0x5004) in capped
    assert (0x6000, 0x6004) not in capped
    assert find_switch_update(chain_elf, 0x5000, 0x5004, TCB_POINTER) == (
        "scheduler-profile-mismatch:vTaskSwitchContext:unreadable"
    )

    # 4. Companion overlapping PendSV_Handler is refused cleanly.
    overlap_wrapper = bytearray()
    overlap_wrapper.extend(b"\x00\x20")
    overlap_wrapper.extend(
        _encode_thumb32_branch(SWITCH_START + 2, PENDSV_START + 4, link=False)
    )
    overlap_wrapper.extend(b"\x70\x47")
    overlap_base = _switch_image(bytes(overlap_wrapper))
    overlap_elf = replace(
        overlap_base,
        symbols=overlap_base.symbols
        + (CodeSymbol("vTaskSwitchContext.part.0", PENDSV_START + 4, 8),),
    )
    overlap_prof, overlap_reason = build_profile(overlap_elf)
    assert overlap_prof is None and overlap_reason.startswith(
        "scheduler-profile-symbol-overlap:"
    )


def test_smp_switch_partitions_out_of_line_and_inlined_indexed_stores():
    from tests.unit.freertos.test_scheduler_switch_ports import (
        _cm33_smp_image,
        _smp_inlined_switch,
        _smp_switch_address,
    )

    out_of_line, reason = build_profile(_cm33_smp_image())
    assert reason == "ok" and out_of_line is not None
    assert out_of_line.is_smp and out_of_line.port == "arm-cm33-smp"
    out_update = out_of_line.switch_update
    assert out_update is not None
    assert out_update == out_of_line.switch_start + 0x5A
    assert classify_stage(out_of_line, out_update) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", out_update
    )

    inlined, reason = build_profile(
        _cm33_smp_image(switch=_smp_inlined_switch("valid"))
    )
    assert reason == "ok" and inlined is not None
    assert inlined.switch_update is not None
    inlined_update = inlined.switch_update
    inlined_after = inlined.switch_after_update
    assert inlined_update == _smp_switch_address() + 4
    assert inlined_after is not None
    assert classify_stage(inlined, inlined_update) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", inlined_update
    )
    assert classify_stage(inlined, inlined_after) == SchedulerStage(
        "switch-after-update", "new", "saved-tcb", inlined_after
    )

    ambiguous, reason = build_profile(
        _cm33_smp_image(switch=_smp_inlined_switch("shift_one"))
    )
    assert reason == "ok" and ambiguous is not None
    assert ambiguous.switch_update is None
    assert "ambiguous-store" in ambiguous.switch_static_reason
    pending = classify_stage(ambiguous, ambiguous.switch_entry + 2)
    assert isinstance(pending, SchedulerStage)
    assert pending.name == "switch-runtime-pending"
    assert pending.owner == "runtime"
