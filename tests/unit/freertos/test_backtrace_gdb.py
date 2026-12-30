"""FreeRTOS orchestration contracts without a live GDB process."""

import struct
from dataclasses import replace
from types import SimpleNamespace
from typing import Any, cast

import pytest

import freertos.backtrace.unwind_context as unwind_context
import freertos.backtrace.unwind_gdb as bridge
import freertos.stack_frame_profile as ports
from core.backtrace import unwind_gdb as core_unwind_gdb
from core.backtrace.unwind import SeedFrame, UnwindFrame, UnwindResult, unwind_chain
from core.backtrace.unwind_arm import (
    armv7m_exception_return_candidate,
    armv7m_exception_transition,
)
from core.backtrace.unwind_cfi import CfiTable
from core.backtrace.unwind_gdb import HandlerSetup
from core.backtrace.unwind_segments import StackSegment
from core.elf import Cpu
from core.presentation import BacktraceReport
from core.stack_frame_parser import StackContextSelection
from freertos.adapter import FreeRtosTask
from freertos.backtrace.arm_scheduler_switch import SchedulerProfile
from freertos.backtrace.unwind import (
    ARMV6M_INTEGER,
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
    ARMV8M_MAINLINE_SMP_FPU,
    ARMV8M_MAINLINE_SMP_INTEGER,
    RISCV32_INTEGER,
)
from freertos.layout import FreeRtosConfig, build_layout


def _patch_gdb_read(monkeypatch, name, value):
    monkeypatch.setattr(bridge, name, value)
    monkeypatch.setattr(unwind_context, name, value)


def _elf(symbols=lambda name: None if name == "vPortEnableVFP" else 0x1000):
    """Untyped ELF double; selection tests stub ``cpu_of`` above it."""
    return cast(Any, SimpleNamespace(symbol_address=symbols))


def _session(monkeypatch, *, isa="armv7-m", smp=False, mpu=False):
    layout = build_layout(FreeRtosConfig(smp=smp, mpu_context=mpu))
    context = {
        ("armv6-m", False, False): ARMV6M_INTEGER,
        ("armv7-m", False, False): ARMV7M_INTEGER,
        ("armv8-m.mainline", False, False): ARMV8M_MAINLINE_INTEGER,
        ("armv8-m.mainline", False, True): ARMV8M_MAINLINE_MPU_INTEGER,
        ("armv8-m.mainline", True, False): ARMV8M_MAINLINE_SMP_INTEGER,
    }.get((isa, smp, mpu))
    selection = StackContextSelection(
        isa,
        "riscv" if isa.startswith("riscv") else "arm",
        context,
        "ok" if context is not None else "unverified-port",
    )
    adapter = SimpleNamespace(
        layout=layout, _context_selection=lambda: selection, _unwind_cache=None
    )
    task = FreeRtosTask(
        name="worker",
        address=0x4000,
        top_of_stack=0x2080,
        stack_base=0x2000,
        stack_size=0x200,
    )
    value = object()
    monkeypatch.setattr(bridge, "find_task", lambda _target, _layout: value)
    monkeypatch.setattr(bridge, "task_state", lambda _value, _layout: ("Blocked", None))
    monkeypatch.setattr(bridge, "value_to_task", lambda *_args, **_kwargs: task)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x1200)
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: None)
    return adapter, task


class _LiveFrame:
    """Minimal ``gdb.Frame`` stand-in with one optional failing register."""

    def __init__(
        self,
        *,
        missing: str | None = None,
        pc: int = 0x1004,
        sp: int = 0x20004000,
        xpsr: int = 0x01000000,
        msp: int = 0x203FF000,
        psp: int = 0x20004000,
    ) -> None:
        self.missing = missing
        self._pc = pc
        self._registers = {f"r{index}": index for index in range(13)}
        self._registers.update(
            {
                "sp": sp,
                "lr": 0x1001,
                "xpsr": xpsr,
                "msp": msp,
                "psp": psp,
                "psplim": 0,
                "control": 2,
            }
        )

    def pc(self) -> int:
        return self._pc

    def read_register(self, name: str) -> int:
        if name == self.missing:
            raise RuntimeError(f"{name} is unavailable")
        return self._registers[name]


def _live_gdb(frame):
    return SimpleNamespace(
        newest_frame=lambda: frame,
        selected_thread=lambda: SimpleNamespace(num=1),
        error=RuntimeError,
    )


@pytest.mark.parametrize("missing", ["xpsr", "msp", "psp"])
def test_live_arm_seed_refuses_incomplete_exception_registers(monkeypatch, missing):
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(_LiveFrame(missing=missing)))
    seed, reason = unwind_context._live_seed_detail("arm")
    assert seed is None
    assert reason == "exception-registers-unavailable"


@pytest.mark.parametrize("missing", ["xpsr", "msp", "psp"])
def test_incomplete_live_exception_state_reaches_the_report_gate(monkeypatch, missing):
    adapter, task = _session(monkeypatch)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(_LiveFrame(missing=missing)))
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_args, **_kwargs: pytest.fail("unsafe unwind")
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "exception-registers-unavailable"
    assert report.frames == [] and report.source == "current"
    assert not report.complete and not report.truncated


def test_live_arm_thread_seed_reads_every_register(monkeypatch):
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(_LiveFrame()))
    seed, reason = unwind_context._live_seed_detail("arm")
    assert reason == "ok" and seed is not None
    assert seed.pc == 0x1004 and seed.sp == 0x20004000
    assert seed.exception_number == 0 and seed.process_sp == 0x20004000
    assert seed.source == "current"
    assert seed.regs == {
        **{index: index for index in range(13)},
        13: 0x20004000,
        14: 0x1001,
        15: 0x1004,
    }


@pytest.mark.parametrize("ipsr", [24, 25, 511])
def test_live_arm_handler_seed_keeps_a_valid_exception_state(monkeypatch, ipsr):
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000000 | ipsr, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    seed, reason = unwind_context._live_seed_detail("arm", "armv7-m")
    assert reason == "ok" and seed is not None
    assert seed.exception_number == ipsr and seed.process_sp == 0x20004000


@pytest.mark.parametrize("ipsr", [1, 7, 8, 9, 10, 13])
def test_live_arm_seed_refuses_an_architecturally_invalid_ipsr(monkeypatch, ipsr):
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000000 | ipsr, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    seed, reason = unwind_context._live_seed_detail("arm", "armv7-m")
    assert seed is None and reason == "exception-number-invalid"


@pytest.mark.parametrize("ipsr", [1, 7, 8, 9, 10, 13])
def test_live_invalid_ipsr_reaches_the_report_gate(monkeypatch, ipsr):
    adapter, task = _session(monkeypatch)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000000 | ipsr, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_args, **_kwargs: pytest.fail("unsafe unwind")
    )
    monkeypatch.setattr(
        unwind_context,
        "_exception_guard",
        lambda *_args: pytest.fail("invalid IPSR reached the exception guard"),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "exception-number-invalid"
    assert report.frames == [] and report.source == "current"
    assert not report.complete and not report.truncated


@pytest.mark.parametrize("ipsr", [2, 12])
def test_live_system_exceptions_nmi_and_debugmon_are_admitted(monkeypatch, ipsr):
    adapter, task = _session(monkeypatch)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000000 | ipsr, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(
        unwind_context, "_irq_stack_bounds", lambda: (0x203FC000, 0x20400000)
    )
    monkeypatch.setattr(unwind_context, "_external_exception_limit", lambda: 47)
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: True)
    monkeypatch.setattr(unwind_context, "_vector_entry", lambda _number: 0x1004)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _meta, **_kwargs: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "no-unwind-info",
            False,
            False,
            "current",
            "seed",
        ),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "no-unwind-info"
    assert report.source == "current" and len(report.frames) == 1


def test_live_handler_seed_requires_profile_evidence(monkeypatch):
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000018, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    seed, reason = unwind_context._live_seed_detail("arm")
    assert seed is None and reason == "unsupported-exception-model"


def test_live_armv8_seed_does_not_apply_armv7_reserved_numbers(monkeypatch):
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000007, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    seed, reason = unwind_context._live_seed_detail("arm", "armv8-m.mainline")
    assert reason == "ok" and seed is not None
    assert seed.exception_number == 7


def test_armv8_live_handler_seed_keeps_the_unsupported_profile_gate(monkeypatch):
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", smp=True)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000007, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_args, **_kwargs: pytest.fail("unsafe unwind")
    )
    monkeypatch.setattr(
        unwind_context,
        "_external_exception_limit",
        lambda: pytest.fail("Armv8-M seed read the Armv7-M ICTR gate"),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "unsupported-exception-model"
    assert report.frames == [] and report.source == "current"


def _live_handler_report(monkeypatch, ipsr, *, ictr_raw=b"\x00\x00\x00\x00"):
    adapter, task = _session(monkeypatch)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    frame = _LiveFrame(sp=0x203FFFD0, xpsr=0x01000000 | ipsr, msp=0x203FFFD0)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(
        unwind_context, "_irq_stack_bounds", lambda: (0x203FC000, 0x20400000)
    )
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: True)
    monkeypatch.setattr(unwind_context, "_vector_entry", lambda _number: None)
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        lambda address, _size: ictr_raw if address == 0xE000E004 else None,
    )
    reached = []

    def unwind(seed, _metadata, **_kwargs):
        reached.append(seed.exception_number)
        return UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "task-exit",
            True,
            False,
            seed.source,
            "seed",
        )

    monkeypatch.setattr(bridge, "unwind_chain", unwind)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    return bridge.backtrace(adapter, "worker"), reached


@pytest.mark.parametrize("ipsr", [24, 25, 47])
def test_live_implemented_external_ipsr_reaches_unwind(monkeypatch, ipsr):
    report, reached = _live_handler_report(monkeypatch, ipsr)
    assert report.stop_reason == "task-exit"
    assert report.frames and reached == [ipsr]


@pytest.mark.parametrize("ipsr", [48, 511])
def test_live_unimplemented_external_ipsr_stops_before_unwind(monkeypatch, ipsr):
    report, reached = _live_handler_report(monkeypatch, ipsr)
    assert report.stop_reason == "exception-number-unimplemented"
    assert report.frames == [] and reached == []
    assert report.source == "current"


@pytest.mark.parametrize(
    "ictr_raw",
    [None, b"\x10\x00\x00\x00", b"\x00\x00"],
)
def test_live_unusable_ictr_fails_closed(monkeypatch, ictr_raw):
    report, reached = _live_handler_report(monkeypatch, 24, ictr_raw=ictr_raw)
    assert report.stop_reason == "exception-capacity-unavailable"
    assert report.frames == [] and reached == []


@pytest.mark.parametrize(
    "raw,limit",
    [
        (b"\x00\x00\x00\x00", 47),
        (b"\x0f\x00\x00\x00", 511),
        (b"\x10\x00\x00\x00", None),
        (b"\x00\x00", None),
        (None, None),
    ],
)
def test_external_exception_limit_reads_only_ictr(monkeypatch, raw, limit):
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        lambda address, _size: (
            raw if address == 0xE000E004 else pytest.fail("unexpected target read")
        ),
    )
    assert unwind_context._external_exception_limit() == limit


@pytest.mark.parametrize("ipsr", [24, 25, 47])
def test_capacity_guard_admits_implemented_external_numbers(ipsr):
    assert unwind_context._capacity_exception_guard(47)(ipsr, 0x1000) is None


@pytest.mark.parametrize("ipsr", [48, 511])
def test_capacity_guard_refuses_unimplemented_external_numbers(ipsr):
    assert (
        unwind_context._capacity_exception_guard(47)(ipsr, 0x1000)
        == "exception-number-unimplemented"
    )


def test_capacity_guard_uses_the_supplied_target_limit():
    assert unwind_context._capacity_exception_guard(79)(79, 0x1000) is None
    assert (
        unwind_context._capacity_exception_guard(79)(80, 0x1000)
        == "exception-number-unimplemented"
    )


@pytest.mark.parametrize("ipsr", [48, 511])
def test_restored_unimplemented_external_ipsr_stops_before_transition(ipsr):
    task = StackSegment(
        "task:test", "test", 0x2000, 0x2200, "task-recorded", "process", "task"
    )
    irq = StackSegment(
        "exception:24", "exception:24", 0x3000, 0x4000, "linker", "main", "exception"
    )
    frame = struct.pack("<8I", 0, 0, 0, 0, 0, 0xFFFFFFF1, 0x1008, 0x01000000 | ipsr)
    memory = {0x3010: frame}

    def read(address, size):
        raw = memory.get(address)
        return raw[:size] if raw is not None and len(raw) >= size else None

    seed = SeedFrame(
        0x1004,
        0x3010,
        {13: 0x3010, 14: 0xFFFFFFF1},
        source="current",
        process_sp=0x2100,
        at_exception_entry=True,
    )
    result = unwind_chain(
        seed,
        None,
        read=read,
        max_depth=4,
        segments=(task, irq),
        current_segment=irq.ident,
        exception_detector=armv7m_exception_return_candidate,
        exception_hook=armv7m_exception_transition,
        exception_guard=unwind_context._capacity_exception_guard(47),
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "exception-number-unimplemented"


@pytest.mark.parametrize(
    "msp,psp",
    [(0, 0x20004000), (0x203FF000, 0)],
)
def test_live_arm_handler_seed_rejects_an_empty_stack_pointer(monkeypatch, msp, psp):
    frame = _LiveFrame(sp=msp, xpsr=0x01000018, msp=msp, psp=psp)
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    seed, reason = unwind_context._live_seed_detail("arm")
    assert seed is None and reason == "live-registers-unavailable"


@pytest.mark.parametrize(
    "case,reason",
    [
        ("missing", "task-not-found"),
        ("port", "port-undetermined"),
        ("bounds", "stack-bounds-unavailable"),
        ("m23", "unverified-port"),
    ],
)
def test_unavailable_inputs_never_reach_the_unwinder(monkeypatch, case, reason):
    adapter, task = _session(
        monkeypatch, isa="armv8-m.baseline" if case == "m23" else "armv7-m"
    )
    if case == "missing":
        monkeypatch.setattr(bridge, "find_task", lambda *_args: None)
    elif case == "port":
        adapter._context_selection = lambda: StackContextSelection(
            None, "unknown", None, "port-undetermined"
        )
    elif case == "bounds":
        task.stack_size = None
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_a, **_k: pytest.fail("unsafe unwind")
    )
    report = bridge.backtrace(adapter, "worker", 3)
    assert report.stop_reason == reason and report.frames == []
    assert not report.complete and not report.truncated


def test_m33_fpu_profile_and_live_saved_gates(monkeypatch):
    for abi in ("aapcs32-vfp", "aapcs32"):
        monkeypatch.setattr(
            ports,
            "cpu_of",
            lambda _elf, _abi=abi: Cpu("armv8-m.mainline", "arm", "ok", abi=_abi),
        )
        macros = {
            "configENABLE_FPU": "1",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MPU": "0",
            "configENABLE_MVE": "0",
        }
        selected = ports.select_context(_elf(), macros=macros)
        assert selected.reason == "ok"
        assert selected.context == ARMV8M_MAINLINE_INTEGER
        assert selected.alt_context == ARMV8M_MAINLINE_FPU

        missing_sym = ports.select_context(
            _elf(
                lambda name: (
                    None if name in ("vPortEnableVFP", "prvSetupFPU") else 0x1000
                )
            ),
            macros=macros,
        )
        assert missing_sym.context is None
        assert missing_sym.reason == "unrecognizable-stack-frame-layout"

    adapter, task = _session(monkeypatch, isa="armv8-m.mainline")
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    _patch_gdb_read(
        monkeypatch,
        "gdb",
        _live_gdb(
            _LiveFrame(
                pc=0x1004, sp=0x2080, xpsr=0x01000000, msp=0x203FF000, psp=0x2080
            )
        ),
    )
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_a, **_k: pytest.fail("unsafe unwind")
    )

    monkeypatch.setattr(unwind_context, "read_armv8m_regs", lambda _gdb: (0x2004, 0x02))
    bad_psplim = bridge.backtrace(adapter, "worker")
    assert bad_psplim.stop_reason == "unsupported-extension-context"

    monkeypatch.setattr(unwind_context, "read_armv8m_regs", lambda _gdb: (0x2000, 0x03))
    unpriv = bridge.backtrace(adapter, "worker")
    assert unpriv.stop_reason == "unsupported-extension-context"

    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    adapter._context_selection = lambda: StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_FPU,
    )
    called: dict[str, Any] = {}

    def fake_cm33(top, _read, **kwargs):
        called["top"] = top
        called["basic"] = kwargs["basic"]
        called["fpu"] = kwargs["fpu"]
        return SeedFrame(0x1004, 0x2150, {13: 0x2150}), "ok"

    monkeypatch.setattr(unwind_context, "decode_cm33_saved_context", fake_cm33)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"fn_{pc:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _meta, **_kwargs: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "task-exit",
            True,
            False,
            "saved",
            "cfi",
        ),
    )
    saved = bridge.backtrace(adapter, "worker")
    assert saved.complete and saved.source == "saved"
    assert called == {
        "top": task.top_of_stack,
        "basic": ARMV8M_MAINLINE_INTEGER,
        "fpu": ARMV8M_MAINLINE_FPU,
    }


def test_m33_profile_requires_explicit_configuration(monkeypatch):
    monkeypatch.setattr(
        ports,
        "cpu_of",
        lambda _elf: Cpu("armv8-m.mainline", "arm", "ok"),
    )
    elf = _elf()

    missing_macros = ports.select_context(elf)
    macros = {"configENABLE_FPU": "0", "configENABLE_TRUSTZONE": "0"}
    single_core = ports.select_context(elf, macros=macros | {"configENABLE_MPU": "0"})
    smp = ports.select_context(elf, smp=True, macros=macros | {"configENABLE_MPU": "0"})
    mpu = ports.select_context(
        elf,
        mpu=True,
        macros=macros | {"configENABLE_MPU": "1", "configUSE_MPU_WRAPPERS_V1": "0"},
    )

    assert (
        missing_macros.context is None
        and missing_macros.reason == "port-configuration-unavailable"
    )
    assert single_core.context is ARMV8M_MAINLINE_INTEGER and single_core.reason == "ok"
    assert smp.context is ARMV8M_MAINLINE_SMP_INTEGER and smp.reason == "ok"
    assert mpu.context is ARMV8M_MAINLINE_MPU_INTEGER and mpu.reason == "ok"
    assert single_core.evidence == (
        ".ARM.attributes Tag_CPU_arch/profile",
        "port symbols",
        "kernel configuration",
    )


@pytest.mark.parametrize(
    "mpu,missing",
    [
        (mpu, name)
        for mpu in (False, True)
        for name in ("configENABLE_FPU", "configENABLE_TRUSTZONE", "configENABLE_MPU")
    ]
    + [(True, "configUSE_MPU_WRAPPERS_V1")],
)
def test_m33_missing_required_configuration_never_selects_a_profile(
    monkeypatch, mpu, missing
):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu("armv8-m.mainline", "arm", "ok", "aapcs32")
    )
    macros = {
        "configENABLE_FPU": "0",
        "configENABLE_TRUSTZONE": "0",
        "configENABLE_MPU": str(int(mpu)),
        "configUSE_MPU_WRAPPERS_V1": "0",
    }
    del macros[missing]
    selected = ports.select_context(
        _elf(),
        smp=not mpu,
        mpu=mpu,
        macros=macros,
    )
    assert (
        selected.context is None and selected.reason == "port-configuration-unavailable"
    )
    assert selected.isa == "armv8-m.mainline" and selected.abi == "aapcs32"


@pytest.mark.parametrize(
    "name,value,reason",
    [
        ("configENABLE_MVE", "1", "unsupported-extension-context"),
        ("configENABLE_TRUSTZONE", "1", "port-configuration-unavailable"),
        ("configENABLE_MPU", "1", "port-configuration-conflict"),
    ],
)
def test_m33_conflicting_configuration_remains_rejected(
    monkeypatch, name, value, reason
):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu("armv8-m.mainline", "arm", "ok")
    )
    macros = {
        "configENABLE_FPU": "0",
        "configENABLE_TRUSTZONE": "0",
        "configENABLE_MPU": "0",
        name: value,
    }
    selected = ports.select_context(_elf(), smp=True, macros=macros)
    assert selected.context is None and selected.reason == reason


@pytest.mark.parametrize("validation", ["synthetic", "file-only"])
def test_nonlive_profiles_are_rejected_before_port_evidence(monkeypatch, validation):
    monkeypatch.setattr(ports, "cpu_of", lambda _elf: Cpu("armv7-m", "arm", "ok"))
    monkeypatch.setattr(
        ports, "ARMV7M_INTEGER", replace(ARMV7M_INTEGER, validation=validation)
    )
    elf = _elf(lambda _name: pytest.fail("nonlive port read"))
    result = ports.select_context(elf)
    assert result.context is None and result.reason == "unverified-port"


@pytest.mark.parametrize("missing", ["PendSV_Handler", "pxPortInitialiseStack"])
def test_arm_profile_requires_each_port_symbol(monkeypatch, missing):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu("armv7-m", "arm", "ok", "aapcs32")
    )
    selected = ports.select_context(
        _elf(lambda name: None if name in (missing, "vPortEnableVFP") else 0x1000)
    )
    assert (
        selected.context is None
        and selected.reason == "unrecognizable-stack-frame-layout"
    )
    assert selected.isa == "armv7-m" and selected.abi == "aapcs32"


def test_baseline_without_lane_is_refused(monkeypatch):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu("armv8-m.baseline", "arm", "ok")
    )
    selected = ports.select_context(_elf(), macros={})
    assert selected.context is None
    assert selected.reason == "unverified-port"


def test_arm_evidence_does_not_claim_compiled_riscv_proof(monkeypatch):
    monkeypatch.setattr(ports, "cpu_of", lambda _elf: Cpu("armv7-m", "arm", "ok"))
    selected = ports.select_context(_elf())
    assert selected.evidence == (".ARM.attributes Tag_CPU_arch/profile", "port symbols")


@pytest.mark.parametrize("isa", ["armv7-m", "armv7e-m"])
def test_cm4f_fpu_port_selects_the_live_pair(monkeypatch, isa):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu(isa, "arm", "ok", abi="aapcs32-vfp")
    )
    selected = ports.select_context(
        _elf(lambda name: 0x1000 if name == "vPortEnableVFP" else None),
        macros={},
    )
    assert selected.reason == "ok"
    assert selected.context is not None and selected.context.profile_id.endswith(
        "/basic"
    )
    assert selected.alt_context is not None and selected.alt_context.fpu
    assert selected.evidence == ("aapcs32-vfp ABI", "port symbols")


@pytest.mark.parametrize("isa", ["armv7-m", "armv7e-m"])
def test_soft_abi_with_fpu_macro_does_not_select_cm4f(monkeypatch, isa):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu(isa, "arm", "ok", abi="aapcs32")
    )
    selected = ports.select_context(_elf(), macros={"configENABLE_FPU": "1"})
    assert selected.alt_context is None
    assert selected.context is None or "cm4f" not in selected.context.profile_id


def test_cm4f_on_mainline_selects_the_live_pair(monkeypatch):
    monkeypatch.setattr(
        ports,
        "cpu_of",
        lambda _elf: Cpu("armv8-m.mainline", "arm", "ok", abi="aapcs32-vfp"),
    )
    selected = ports.select_context(
        _elf(
            lambda name: (
                0x1000 if name in ("vPortEnableVFP", "xPortSysTickHandler") else None
            )
        ),
        macros={},
    )
    assert selected.reason == "ok"
    assert selected.context is not None and selected.alt_context is not None


@pytest.mark.parametrize("isa", ["armv7-m", "armv7e-m"])
def test_softfp_cm4f_port_selects_the_live_pair(monkeypatch, isa):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu(isa, "arm", "ok", abi="aapcs32")
    )
    selected = ports.select_context(
        _elf(lambda name: 0x1000 if name == "vPortEnableVFP" else None),
        macros={},
    )
    assert selected.reason == "ok"
    assert selected.context is ARMV7M_CM4F_BASIC
    assert selected.alt_context is ARMV7M_CM4F_FPU
    assert selected.evidence == ("aapcs32 ABI", "port symbols")


def test_armv7em_soft_cm3_port_selects_integer_profile(monkeypatch):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu("armv7e-m", "arm", "ok", abi="aapcs32")
    )
    selected = ports.select_context(_elf(), macros={})
    assert selected.reason == "ok"
    assert selected.context is ARMV7M_INTEGER
    assert selected.alt_context is None


def test_mainline_vfp_without_cm4f_port_symbol_is_refused(monkeypatch):
    monkeypatch.setattr(
        ports,
        "cpu_of",
        lambda _elf: Cpu("armv8-m.mainline", "arm", "ok", abi="aapcs32-vfp"),
    )
    selected = ports.select_context(_elf(lambda _name: None), macros={})
    assert selected.context is None
    assert selected.reason == "unsupported-extension-context"


def _cm4f_live_selection():
    basic = replace(ARMV7M_CM4F_BASIC, validation="live")
    fpu = replace(ARMV7M_CM4F_FPU, validation="live")
    return StackContextSelection(
        "armv7-m", "arm", basic, "ok", ("test",), "aapcs32", fpu
    )


def _cm4f_saved_report(monkeypatch, *, fpu_frame: bool):
    adapter, task = _session(monkeypatch)
    adapter._context_selection = lambda: _cm4f_live_selection()
    top = task.top_of_stack
    memory = _WordMemory()
    for index in range(8):
        memory[top + index * 4] = 0x40 + index
    memory[top + 32] = 0xFFFFFFED if fpu_frame else 0xFFFFFFFD
    base = top + (100 if fpu_frame else 36)
    if fpu_frame:
        for index in range(16):
            memory[top + 36 + index * 4] = 0x55000000 + index
    memory[base] = 0
    memory[base + 4] = 0x2000
    memory[base + 8] = 0x100
    memory[base + 12] = 0x200
    memory[base + 16] = 0x300
    memory[base + 20] = 0x1200
    memory[base + 24] = 0x1000
    memory[base + 28] = 0x01000000
    _patch_gdb_read(monkeypatch, "read_bytes", memory.read)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    seeds = []

    def unwind(seed, _metadata, **_kwargs):
        seeds.append(seed)
        return UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "max-depth",
            False,
            False,
            seed.source,
            "seed",
        )

    monkeypatch.setattr(bridge, "unwind_chain", unwind)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    return bridge.backtrace(adapter, "worker"), seeds


@pytest.mark.parametrize("fpu_frame,sp_offset", [(False, 68), (True, 204)])
def test_cm4f_wiring_dispatches_saved_tasks_by_exc_return_slot(
    monkeypatch, fpu_frame, sp_offset
):
    report, seeds = _cm4f_saved_report(monkeypatch, fpu_frame=fpu_frame)
    assert len(seeds) == 1
    assert seeds[0].sp == 0x2080 + sp_offset
    assert seeds[0].source == "saved"
    assert [frame.pc for frame in report.frames] == [0x1000]
    assert report.stop_reason == "max-depth" and not report.complete


def test_cm4f_wiring_refuses_foreign_exc_return_slot(monkeypatch):
    adapter, task = _session(monkeypatch)
    adapter._context_selection = lambda: _cm4f_live_selection()
    memory = _WordMemory()
    memory[task.top_of_stack + 32] = 0x12345678
    _patch_gdb_read(monkeypatch, "read_bytes", memory.read)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_args, **_kwargs: pytest.fail("unsafe unwind")
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "saved-context-exc-return-unproven"
    assert report.frames == [] and not report.complete


def test_mpu_wrapper_conflict_is_not_a_valid_context(monkeypatch):
    monkeypatch.setattr(
        ports, "cpu_of", lambda _elf: Cpu("armv8-m.mainline", "arm", "ok")
    )
    macros = {
        "configENABLE_FPU": "0",
        "configENABLE_TRUSTZONE": "0",
        "configENABLE_MPU": "1",
        "configUSE_MPU_WRAPPERS_V1": "1",
    }
    selected = ports.select_context(_elf(), mpu=True, macros=macros)
    assert selected.context is None and selected.reason == "port-configuration-conflict"


def test_unverified_profile_selection_precedes_stack_watermark_reads(monkeypatch):
    adapter, _task = _session(monkeypatch, isa="armv8-m.mainline")
    adapter._context_selection = lambda: StackContextSelection(
        "armv8-m.mainline", "arm", None, "unsupported-extension-context"
    )
    monkeypatch.setattr(
        bridge,
        "value_to_task",
        lambda *_args, **kwargs: (
            pytest.fail("task stack metrics were read")
            if kwargs.get("collect_stack_metrics")
            else FreeRtosTask(name="worker", address=0x4000)
        ),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "unsupported-extension-context"


def test_mpu_decode_receives_context_and_task_bounds_without_entry_evidence(
    monkeypatch,
):
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", mpu=True)
    task.top_of_stack = 0x3080
    monkeypatch.setattr(
        unwind_context, "saved_context_bounds", lambda *_args: (0x3000, 0x3100)
    )
    seen = {}

    def decode(context, top, read, **kwargs):
        assert context.context_in_tcb and top == 0x3080
        assert read is bridge.read_bytes
        seen.update(kwargs)
        return SeedFrame(0x1004, 0x2100, {13: 0x2100}), "ok"

    def unwind(seed, metadata, **kwargs):
        assert metadata is None
        assert seed.root_pc == 0x1200 and seed.root_reason == "task-exit"
        assert kwargs["stack_low"] == 0x2000 and kwargs["stack_high"] == 0x2200
        assert kwargs["max_depth"] == 3
        return UnwindResult(
            (UnwindFrame(0, 0x1004, "seed"), UnwindFrame(1, 0x1200, "cfi", 0x11FF)),
            "task-exit",
            True,
            False,
            "saved",
            "cfi",
        )

    monkeypatch.setattr(unwind_context, "decode_backtrace_context", decode)
    monkeypatch.setattr(bridge, "unwind_chain", unwind)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"function_{pc:x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda pc: f"source_{pc:x}")
    report = bridge.backtrace(adapter, "worker", 3)
    assert seen["context_low"] == 0x3000 and seen["context_high"] == 0x3100
    assert seen["stack_low"] == 0x2000 and seen["stack_high"] == 0x2200
    assert "entry_pc" not in seen
    assert report.source == "saved" and report.method == "cfi" and report.complete
    assert [frame.index for frame in report.frames] == [0, 1]
    assert [frame.pc for frame in report.frames] == [0x1004, 0x1200]
    assert [frame.symbol for frame in report.frames] == [
        "function_1004",
        "function_11ff",
    ]
    assert [frame.source for frame in report.frames] == ["source_1004", "source_11ff"]


def test_mpu_fpu_saved_decode_forwards_tcb_bounds(monkeypatch):
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", mpu=True)
    task.top_of_stack = 0x3100
    adapter._context_selection = lambda: StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_MPU_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_MPU_FPU,
    )
    monkeypatch.setattr(
        unwind_context, "saved_context_bounds", lambda *_args: (0x3000, 0x3100)
    )
    seen = {}

    def decode_cm33(top, read, **kwargs):
        assert top == 0x3100 and read is bridge.read_bytes
        seen.update(kwargs)
        return SeedFrame(0x1004, 0x2100, {13: 0x2100}), "ok"

    monkeypatch.setattr(unwind_context, "decode_cm33_saved_context", decode_cm33)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _metadata, **_kw: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "task-exit",
            True,
            False,
            "saved",
            "cfi",
        ),
    )
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"fn_{pc:x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    report = bridge.backtrace(adapter, "worker", 3)
    assert report.complete
    assert seen["basic"] == ARMV8M_MAINLINE_MPU_INTEGER
    assert seen["fpu"] == ARMV8M_MAINLINE_MPU_FPU
    assert seen["context_low"] == 0x3000 and seen["context_high"] == 0x3100


def test_armv8m_fpu_live_seed_forwards_fpu_flag(monkeypatch):
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", smp=True)
    adapter._context_selection = lambda: StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_SMP_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_SMP_FPU,
    )
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    _patch_gdb_read(
        monkeypatch,
        "gdb",
        SimpleNamespace(selected_thread=lambda: SimpleNamespace(num=1)),
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda *_args: (
            SeedFrame(0x1004, 0x2100, {13: 0x2100}, source="current"),
            "ok",
        ),
    )
    monkeypatch.setattr(unwind_context, "read_armv8m_regs", lambda _g: (0x2000, 0x0E))
    seen = {}

    def validate(psplim, control, **kwargs):
        seen["psplim"] = psplim
        seen["control"] = control
        seen.update(kwargs)

    monkeypatch.setattr(unwind_context, "validate_armv8m_live_registers", validate)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _metadata, **_kw: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "task-exit",
            True,
            False,
            "current",
            "cfi",
        ),
    )
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"fn_{pc:x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    report = bridge.backtrace(adapter, "worker", 3)
    assert report.complete
    assert seen["control"] == 0x0E and seen["fpu"] is True and seen["mpu"] is False


def test_other_running_core_never_uses_selected_core_registers(monkeypatch):
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", smp=True)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(1, task.address)])
    _patch_gdb_read(
        monkeypatch,
        "gdb",
        SimpleNamespace(selected_thread=lambda: SimpleNamespace(num=1)),
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda *_args: pytest.fail("wrong core registers"),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "smp-no-context" and report.frames == []
    assert report.architecture == "armv8-m.mainline" and not report.complete


def test_riscv_pre_scheduler_backtrace_accepts_freertos_linker_stack_top(monkeypatch):
    adapter, _ = _session(monkeypatch, isa="riscv32")
    adapter._context_selection = lambda: StackContextSelection(
        "riscv32", "riscv", RISCV32_INTEGER, "ok"
    )
    frame = SimpleNamespace(
        pc=lambda: 0x1004, read_register=lambda name: 0x2000 if name == "sp" else 0
    )
    gdb = _live_gdb(frame)
    _patch_gdb_read(monkeypatch, "gdb", gdb)
    monkeypatch.setattr(core_unwind_gdb, "gdb", gdb)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: False)
    monkeypatch.setattr(bridge, "lookup_symbol_at", {0x1004: "boot"}.get)
    monkeypatch.setattr(bridge, "source_location_at", lambda _address: None)
    _patch_gdb_read(monkeypatch, "read_bytes", lambda _address, _size: None)
    _patch_gdb_read(
        monkeypatch, "linker_symbol_address", {"__freertos_irq_stack_top": 0x2100}.get
    )
    report = bridge.backtrace(adapter, max_depth=1)
    assert (report.task, report.source, report.bounds) == (
        "<current>",
        "current",
        "recorded",
    )
    assert [(frame.pc, frame.symbol) for frame in report.frames] == [(0x1004, "boot")]

    _patch_gdb_read(monkeypatch, "linker_symbol_address", lambda _name: None)
    unavailable = bridge.backtrace(adapter, max_depth=1)
    assert unavailable.stop_reason == "stack-bounds-unavailable"
    assert unavailable.frames == []


@pytest.mark.parametrize("value", [0, 0x1234, None])
def test_exit_variable_uses_its_value_not_its_storage_address(monkeypatch, value):
    monkeypatch.setattr(
        unwind_context,
        "eval_identifier",
        lambda name: value if name == "xTaskReturnAddress" else None,
    )
    _patch_gdb_read(
        monkeypatch,
        "value_address",
        lambda _value: pytest.fail("variable storage is not code"),
    )
    assert unwind_context.exit_pc() == value


def test_exit_function_uses_its_code_address(monkeypatch):
    function = object()
    monkeypatch.setattr(
        unwind_context,
        "eval_identifier",
        lambda name: function if name == "prvTaskExitError" else None,
    )
    _patch_gdb_read(
        monkeypatch, "value_address", lambda value: 0x1234 if value is function else 0
    )
    assert unwind_context.exit_pc() == 0x1234


def test_irq_bounds_require_both_explicit_linker_symbols(monkeypatch):
    values = {
        "__gdr_irq_stack_low": 0x203FC000,
        "__gdr_irq_stack_top": 0x20400000,
    }
    _patch_gdb_read(monkeypatch, "linker_symbol_address", lambda name: values.get(name))
    assert unwind_context._irq_stack_bounds() == (0x203FC000, 0x20400000)
    del values["__gdr_irq_stack_top"]
    assert unwind_context._irq_stack_bounds() is None


def test_irq_bounds_agnostic_tiers_resolve_cmsis_sections_and_vector_msp(monkeypatch):
    # Tier 2: CMSIS / GCC standard stack symbols (__StackLimit..__StackTop).
    symbols = {"__StackLimit": 0x2001C000, "__StackTop": 0x20020000}
    _patch_gdb_read(
        monkeypatch, "linker_symbol_address", lambda name: symbols.get(name)
    )
    assert unwind_context._irq_stack_bounds() == (0x2001C000, 0x20020000)

    # Tier 3: Dedicated ELF stack section (.stack) when only _estack is exported.
    symbols = {"_estack": 0x20020000}
    elf = _elf(None)
    elf.symbol_address = lambda _name: None
    elf.section_bounds = lambda name: (
        (0x2001E000, 0x20020000) if name == ".stack" else None
    )
    assert unwind_context._irq_stack_bounds(elf=elf) == (0x2001E000, 0x20020000)

    # Tier 4a: Vector-table word 0 (via VTOR) + standard low symbol (_sstack).
    symbols = {"_sstack": 0x2001F000}
    memory = _WordMemory({0xE000ED08: 0x08000000, 0x08000000: 0x20020000})
    _patch_gdb_read(monkeypatch, "read_bytes", memory.read)
    assert unwind_context._irq_stack_bounds(isa="armv7-m") == (0x2001F000, 0x20020000)

    # Tier 4b: Vector-table word 0 + halted live_msp with non-overlapping task stack.
    symbols = {}
    assert unwind_context._irq_stack_bounds(
        isa="armv7-m",
        live_msp=0x2001FF80,
        task_bounds=(0x20001000, 0x20002000),
    ) == (0x2001FF80, 0x20020000)

    # Armv6-M vector word 0 at 0x0 + halted live_msp.
    memory_v6m = _WordMemory({0x0: 0x20008000})
    _patch_gdb_read(monkeypatch, "read_bytes", memory_v6m.read)
    assert unwind_context._irq_stack_bounds(
        isa="armv6-m",
        live_msp=0x20007F00,
        task_bounds=(0x20001000, 0x20002000),
    ) == (0x20007F00, 0x20008000)

    # Overlap with task_bounds must fail closed.
    assert (
        unwind_context._irq_stack_bounds(
            isa="armv7-m",
            live_msp=0x2001FF80,
            task_bounds=(0x2001F000, 0x20020000),
        )
        is None
    )


def _handler_session(monkeypatch, *, exception_number=24, isa="armv7-m"):
    adapter, task = _session(monkeypatch, isa=isa, smp=isa == "armv8-m.mainline")
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    seed = SeedFrame(
        0x1004,
        0x203FFFD0,
        {13: 0x203FFFD0, 14: 0xFFFFFFFD},
        source="current",
        process_sp=0x20004000,
        exception_number=exception_number,
    )
    monkeypatch.setattr(
        unwind_context, "_live_seed_detail", lambda _arch, _isa=None: (seed, "ok")
    )
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_a, **_k: pytest.fail("unproven")
    )
    return adapter, task


@pytest.mark.parametrize(
    "isa,reason",
    [
        ("armv8-m.baseline", "unverified-port"),
    ],
)
def test_handler_mode_refuses_unverified_isa_profiles(monkeypatch, isa, reason):
    adapter, _task = _handler_session(monkeypatch, isa=isa)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == reason and report.frames == []


def test_handler_mode_refuses_missing_interrupt_bounds(monkeypatch):
    adapter, _task = _handler_session(monkeypatch)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(unwind_context, "_irq_stack_bounds", lambda: None)
    monkeypatch.setattr(
        unwind_context,
        "_external_exception_limit",
        lambda: pytest.fail("capacity read without an IRQ stack span"),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "exception-stack-bounds-unavailable"
    assert report.frames == []


def test_handler_mode_refuses_svc_and_pendsv_ownership(monkeypatch):
    adapter, _task = _handler_session(monkeypatch, exception_number=14)
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "scheduler-transition-unproven"
    assert report.frames == []


def test_handler_mode_refuses_synchronous_fault_ownership(monkeypatch):
    adapter, _task = _handler_session(monkeypatch, exception_number=3)
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "fault-frame-imprecise"
    assert report.frames == []


@pytest.mark.parametrize(
    "complete,raw_reason,expected_reason",
    [
        (True, "task-exit", "synchronous-fault"),
        (False, "max-depth", "max-depth"),
    ],
)
def test_handler_mode_precise_fault_preserves_failure_or_marks_synchronous_fault(
    monkeypatch, complete, raw_reason, expected_reason
):
    adapter, _task = _handler_session(monkeypatch, exception_number=6)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(
        unwind_context, "_irq_stack_bounds", lambda: (0x203FC000, 0x20400000)
    )
    monkeypatch.setattr(unwind_context, "_external_exception_limit", lambda: 47)
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: True)
    monkeypatch.setattr(unwind_context, "_vector_entry", lambda _n: None)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    words = {0xE000ED28: 0x00010000, 0xE000ED2C: 0}
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        lambda address, size: words.get(address, 0).to_bytes(size, "little"),
    )
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, *_a, **_k: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            raw_reason,
            complete,
            not complete,
            "current",
            "seed",
        ),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.complete is complete
    assert report.stop_reason == expected_reason
    assert any("synchronous fault UsageFault:UNDEFINSTR" in m for m in report.messages)


@pytest.mark.parametrize("ipsr", [1, 7, 8, 9, 10, 13])
def test_exception_guard_refuses_architecturally_invalid_numbers(ipsr):
    assert unwind_context._exception_guard(ipsr, 0x1000) == "exception-number-invalid"


@pytest.mark.parametrize("ipsr", [2, 12, 15, 16, 24, 25, 511])
def test_exception_guard_admits_system_and_the_architectural_external_range(ipsr):
    assert unwind_context._exception_guard(ipsr, 0x1000) is None


def test_exception_guard_refuses_debugmon_on_armv6m():
    assert unwind_context._exception_guard(2, 0x1000, "armv6-m") is None
    assert (
        unwind_context._exception_guard(12, 0x1000, "armv6-m")
        == "exception-number-invalid"
    )


def test_exception_guard_preserves_scheduler_and_fault_refusals():
    assert (
        unwind_context._exception_guard(14, 0x1000) == "scheduler-transition-unproven"
    )
    assert (
        unwind_context._exception_guard(11, 0x1000) == "scheduler-transition-unproven"
    )
    assert unwind_context._exception_guard(3, 0x1000) == "exception-frame-type-unproven"
    assert unwind_context._exception_guard(6, 0x1000) == "exception-frame-type-unproven"
    assert unwind_context._exception_guard(0, 0x1000) is None


def test_handler_mode_refuses_an_unreadable_scheduler_state(monkeypatch):
    adapter, _task = _handler_session(monkeypatch)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: None)
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "scheduler-state-unavailable"
    assert report.frames == []


def test_handler_mode_refuses_a_stopped_scheduler(monkeypatch):
    adapter, _task = _handler_session(monkeypatch)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: False)
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "scheduler-not-running"
    assert report.frames == []


def test_handler_mode_refuses_an_msp_outside_the_linker_span(monkeypatch):
    adapter, _task = _handler_session(monkeypatch)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(unwind_context, "_irq_stack_bounds", lambda: (0x1000, 0x2000))
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "exception-stack-outside-bounds"
    assert report.frames == []


def test_handler_mode_refuses_unreadable_stkalign(monkeypatch):
    adapter, _task = _handler_session(monkeypatch)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(
        unwind_context, "_irq_stack_bounds", lambda: (0x203FC000, 0x20400000)
    )
    monkeypatch.setattr(unwind_context, "_external_exception_limit", lambda: 47)
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: None)
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "exception-alignment-unavailable"
    assert report.frames == []


class _WordMemory(dict[int, int]):
    def read(self, address: int, size: int) -> bytes | None:
        values = []
        for offset in range(0, size, 4):
            value = self.get(address + offset)
            if value is None:
                return None
            values.append(value.to_bytes(4, "little"))
        return b"".join(values)


def _scheduler_profile() -> SchedulerProfile:
    return SchedulerProfile(
        profile_id="test/profile",
        fingerprint="test",
        pendsv_start=0x3000,
        pendsv_end=0x3100,
        svc_start=0x4000,
        svc_end=0x4100,
        start_first_start=0x5000,
        start_first_end=0x5100,
        switch_start=0x6000,
        switch_end=0x6100,
        pendsv_entry=0x3000,
        pendsv_save_pending=0x3004,
        pendsv_save_written=0x3008,
        pendsv_writeback=0x300C,
        pendsv_switch_call=0x3010,
        pendsv_after_switch=0x3014,
        pendsv_select=0x3018,
        pendsv_saved_sp=0x301C,
        pendsv_restored_pending_psp=0x3020,
        pendsv_psp_written=0x3024,
        pendsv_exception_return=0x3028,
        svc_entry=0x4000,
        svc_saved_sp=0x4004,
        svc_restored_pending_psp=0x4008,
        svc_psp_written=0x400C,
        svc_exception_return=0x4010,
        start_first_svc=0x5000,
        switch_entry=0x6000,
        switch_update=0x6004,
        switch_after_update=0x6008,
        switch_return=0x3014,
        px_current_tcb=0x7000,
    )


def _scheduler_snapshot(pc, *, xpsr=0x0100000E, lr=0xFFFFFFFD, psp=0x2080, r0=None):
    registers = {index: 0x5000 + index for index in range(13)}
    registers.update({13: 0x203FF000, 14: lr, 15: pc})
    if r0 is not None:
        registers[0] = r0
    return unwind_context._ArmSnapshot(
        pc=pc,
        sp=0x203FF000,
        msp=0x203FF000,
        psp=psp,
        xpsr=xpsr,
        registers=registers,
    )


def _scheduler_report(
    monkeypatch,
    *,
    pc,
    snapshot,
    memory=None,
    entry_pc=0x1000,
    running=True,
    bounds=(0x203FC000, 0x20400000),
    stkalign=True,
    task_top=0x2080,
):
    del pc
    adapter, task = _session(monkeypatch)
    task.top_of_stack = task_top
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    monkeypatch.setattr(
        unwind_context,
        "build_scheduler_profile",
        lambda _elf: (_scheduler_profile(), "ok"),
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            (snapshot, "ok")
            if snapshot is not None
            else (
                None,
                "live-registers-unavailable",
            )
        ),
    )
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: running)
    monkeypatch.setattr(unwind_context, "_irq_stack_bounds", lambda: bounds)
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: stkalign)
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        memory.read if memory is not None else lambda *_a: None,
    )
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: 1)
    monkeypatch.setattr(unwind_context, "read_int", lambda _value: task.address)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x1200)
    elf = SimpleNamespace(
        function_containing=lambda address: (
            SimpleNamespace(start=entry_pc) if address == entry_pc else None
        )
    )
    monkeypatch.setattr(
        unwind_context, "unwind_metadata", lambda _adapter: SimpleNamespace(elf=elf)
    )
    monkeypatch.setattr(
        bridge, "unwind_chain", lambda *_args, **_kwargs: pytest.fail("unsafe unwind")
    )
    return bridge.backtrace(adapter, "worker"), task


def test_scheduler_report_refuses_missing_live_registers_before_unwind(monkeypatch):
    report, _task = _scheduler_report(monkeypatch, pc=0x3000, snapshot=None)
    assert report.stop_reason == "live-registers-unavailable", report
    assert report.frames == [] and not report.complete


def test_scheduler_report_refuses_nonthumb_before_unwind(monkeypatch):
    pc = 0x3000
    report, _task = _scheduler_report(
        monkeypatch,
        pc=pc,
        snapshot=_scheduler_snapshot(pc, xpsr=0x0000000E),
    )
    assert report.stop_reason == "scheduler-frame-not-thumb", report
    assert report.frames == [] and not report.complete


def test_scheduler_report_refuses_f9_at_pendsv_entry(monkeypatch):
    pc = 0x3000
    report, _task = _scheduler_report(
        monkeypatch,
        pc=pc,
        snapshot=_scheduler_snapshot(pc, lr=0xFFFFFFF9),
    )
    assert report.stop_reason == "scheduler-stack-selection-unproven", report
    assert report.frames == [] and not report.complete


@pytest.mark.parametrize("running", [None, False])
def test_scheduler_report_refuses_missing_or_stopped_scheduler(monkeypatch, running):
    pc = 0x3000
    report, _task = _scheduler_report(
        monkeypatch,
        pc=pc,
        snapshot=_scheduler_snapshot(pc),
        running=running,
    )
    assert report.stop_reason == (
        "scheduler-state-unavailable" if running is None else "scheduler-not-running"
    ), report
    assert report.frames == []


@pytest.mark.parametrize(
    "bounds,stkalign,reason",
    [
        (None, True, "exception-stack-bounds-unavailable"),
        ((0x20400000, 0x20500000), True, "exception-stack-outside-bounds"),
        ((0x203FC000, 0x20400000), None, "exception-alignment-unavailable"),
    ],
)
def test_scheduler_report_refuses_missing_stack_or_alignment(
    monkeypatch, bounds, stkalign, reason
):
    pc = 0x3000
    report, _task = _scheduler_report(
        monkeypatch,
        pc=pc,
        snapshot=_scheduler_snapshot(pc),
        bounds=bounds,
        stkalign=stkalign,
    )
    assert report.stop_reason == reason, report
    assert report.frames == []


@pytest.mark.parametrize(
    "stage_name,stage_pc",
    [
        ("svc-entry", 0x4000),
        ("svc-restored-pending-psp", 0x4008),
        ("svc-psp-written", 0x400C),
        ("svc-exception-return", 0x4010),
    ],
)
def test_scheduler_report_refuses_first_start_without_entry_evidence(
    monkeypatch, stage_name, stage_pc
):
    memory = _WordMemory()
    top = 0x2080
    for index, value in enumerate(
        [0xA5A5A5A5] * 8 + [0, 0, 0, 0, 0, 0x1200, 0x1002, 0x01000000]
    ):
        memory[top + index * 4] = value
    registers = {index: 0x5000 + index for index in range(13)}
    registers.update({13: 0x203FF000, 14: 0xFFFFFFF9, 15: stage_pc})
    registers.update(dict.fromkeys(range(4, 12), 0xA5A5A5A5))
    psp = 0
    if stage_name in {"svc-restored-pending-psp", "svc-psp-written"}:
        registers[0] = top + 0x20
    if stage_name in {"svc-psp-written", "svc-exception-return"}:
        psp = top + 0x20
    if stage_name == "svc-exception-return":
        registers[14] = 0xFFFFFFFD
    snapshot = unwind_context._ArmSnapshot(
        pc=stage_pc,
        sp=0x203FF000,
        msp=0x203FF000,
        psp=psp,
        xpsr=0x0100000B,
        registers=registers,
    )
    report, _task = _scheduler_report(
        monkeypatch,
        pc=stage_pc,
        snapshot=snapshot,
        memory=memory,
        entry_pc=0x1000,
    )
    assert report.stop_reason == "scheduler-first-start-entry-unproven", report
    assert report.frames == [] and not report.complete


def _scheduler_frame_memory(top, *, xpsr, core):
    memory = _WordMemory()
    words = list(core) + [0, 0, 0, 0, 0, 0x1200, 0x1002, xpsr]
    for index, value in enumerate(words):
        memory[top + index * 4] = value
    return memory


@pytest.mark.parametrize(
    "stage_pc,task_top,psp,frame_xpsr,stkalign,r0",
    [
        (0x3000, 0x2084, 0x20A4, 0x01000000, True, None),
        (0x3000, 0x2080, 0x20A0, 0x01000200, False, None),
        (0x300C, 0x2084, 0x20A4, 0x01000000, True, None),
        (0x300C, 0x2080, 0x20A0, 0x01000200, False, None),
        (0x3020, 0x2084, 0x20A4, 0x01000000, True, 0x20A4),
        (0x3020, 0x2080, 0x20A0, 0x01000200, False, 0x20A0),
        (0x3024, 0x2084, 0x20A4, 0x01000000, True, None),
        (0x3024, 0x2080, 0x20A0, 0x01000200, False, None),
    ],
)
def test_scheduler_report_refuses_inconsistent_frame_alignment_before_unwind(
    monkeypatch, stage_pc, task_top, psp, frame_xpsr, stkalign, r0
):
    core = tuple(0x5000 + index for index in range(4, 12))
    memory = _scheduler_frame_memory(task_top, xpsr=frame_xpsr, core=core)
    snapshot = _scheduler_snapshot(stage_pc, psp=psp, r0=r0)
    report, _task = _scheduler_report(
        monkeypatch,
        pc=stage_pc,
        snapshot=snapshot,
        memory=memory,
        stkalign=stkalign,
        task_top=task_top,
    )
    assert report.stop_reason == "exception-frame-alignment-invalid", report
    assert report.frames == [] and not report.complete


def test_current_pc_backtrace_delegates_to_running_task_and_handles_boot(monkeypatch):
    from core.backtrace.unwind import UnwindFrame, UnwindMetadata, UnwindResult
    from core.backtrace.unwind_arm import ArmSnapshot

    adapter, task = _session(monkeypatch)
    current_val = object()
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    monkeypatch.setattr(
        bridge, "iter_tasks", lambda _layout: [(current_val, "Running", 0)]
    )
    _patch_gdb_read(monkeypatch, "value_address", lambda _val: task.address)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"fn_{pc:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    frame = _LiveFrame(
        pc=0x1004, sp=0x20004000, xpsr=0x01000000, msp=0x203FF000, psp=0x20004000
    )
    _patch_gdb_read(monkeypatch, "gdb", _live_gdb(frame))
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _meta, **_kwargs: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "task-exit",
            True,
            False,
            "current",
            "seed",
        ),
    )
    report = bridge.backtrace(adapter)
    assert report.task == "worker" and report.address == task.address
    assert report.source == "current" and report.complete is True

    # Running scheduler with NULL current TCB fails closed.
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    null_tcb = bridge.backtrace(adapter)
    assert not null_tcb.complete
    assert null_tcb.stop_reason == "scheduler-current-tcb-unavailable"

    # Pre-scheduler boot unwinds current MSP within boot stack bounds.
    from core.backtrace.unwind_cfi import CfaRule, CfiRow, RegisterRule
    from core.elf import EM_ARM, CodeSymbol, ElfImage, ElfSection

    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: False)
    boot_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_ARM,
        sections=(
            ElfSection(
                name=".text",
                address=0x1000,
                data=b"\x70\x47\x00\x00\x70\x47",
                flags=0x6,
                section_type=1,
            ),
        ),
        symbols=(CodeSymbol("boot_leaf", 0x1004, 2),),
    )
    boot_row = CfiRow(
        cfa=CfaRule(13, 4),
        registers={14: RegisterRule("offset", -4)},
        return_register=14,
    )
    meta = UnwindMetadata(
        elf=boot_elf,
        arch="arm",
        cfi_tables=(
            cast(CfiTable, SimpleNamespace(row_for=lambda _pc: boot_row, error=None)),
        ),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: meta)
    boot_regs = {index: index for index in range(13)} | {
        13: 0x20001FE0,
        14: 0x0,
        15: 0x1004,
    }
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        lambda address, size: (
            b"\x00\x00\x00\x00" if address == 0x20001FE0 and size == 4 else None
        ),
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x1004, 0x20001FE0, 0x20001FE0, 0, 0x01000000, boot_regs),
            "ok",
        ),
    )
    _patch_gdb_read(
        monkeypatch,
        "linker_symbol_address",
        lambda name: {"_sstack": 0x20001000, "_estack": 0x20002000}.get(name),
    )
    boot_report = bridge.backtrace(adapter)
    assert boot_report.task == "<current>"
    assert boot_report.source == "current"
    assert boot_report.bounds == "recorded"
    assert [frame.pc for frame in boot_report.frames] == [0x1004]
    assert boot_report.stop_reason == "return-address-zero"

    # Pre-scheduler active handler refuses rather than guessing an exception boundary.
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x1004, 0x20001FE0, 0x20001FE0, 0, 0x01000003, boot_regs),
            "ok",
        ),
    )
    irq_boot = bridge.backtrace(adapter)
    assert not irq_boot.complete and irq_boot.stop_reason == "scheduler-not-running"

    # Pre-scheduler boot unwinds MSP even when xTaskCreate already populated pxCurrentTCB.
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, task.address)])
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x1004, 0x20001FE0, 0x20001FE0, 0, 0x01000000, boot_regs),
            "ok",
        ),
    )
    boot_with_tcb = bridge.backtrace(adapter)
    assert boot_with_tcb.task == "<current>"
    assert boot_with_tcb.source == "current"
    assert boot_with_tcb.bounds == "recorded"
    assert [frame.pc for frame in boot_with_tcb.frames] == [0x1004]
    assert boot_with_tcb.stop_reason == "return-address-zero"

    # Early vTaskStartScheduler window (xSchedulerRunning=True, PSP still 0 on Thread MSP).
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    boot_before_svc = bridge.backtrace(adapter)
    assert boot_before_svc.task == "<current>"
    assert [frame.pc for frame in boot_before_svc.frames] == [0x1004]
    assert boot_before_svc.stop_reason == "return-address-zero"


def test_scheduler_switch_stages_include_pendsv_svc_and_switch_frames(monkeypatch):
    from core.backtrace.unwind import UnwindFrame, UnwindResult

    core = tuple(0x5000 + index for index in range(4, 12))
    task_top = 0x2080
    psp = task_top + 0x20
    memory = _scheduler_frame_memory(task_top, xpsr=0x01000000, core=core)

    def _run_stage(pc, *, xpsr=0x0100000E, lr=0xFFFFFFFD, mem=memory):
        adapter, task = _session(monkeypatch)
        task.top_of_stack = task_top
        snapshot = _scheduler_snapshot(pc, xpsr=xpsr, lr=lr, psp=psp)
        monkeypatch.setattr(
            bridge, "current_tasks", lambda _layout: [(0, task.address)]
        )
        monkeypatch.setattr(
            unwind_context,
            "build_scheduler_profile",
            lambda _elf: (_scheduler_profile(), "ok"),
        )
        monkeypatch.setattr(unwind_context, "arm_snapshot", lambda: (snapshot, "ok"))
        monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
        monkeypatch.setattr(
            unwind_context, "_irq_stack_bounds", lambda: (0x203FC000, 0x20400000)
        )
        monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: True)
        _patch_gdb_read(monkeypatch, "read_bytes", mem.read)
        monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: 1)
        monkeypatch.setattr(unwind_context, "read_int", lambda _value: task.address)
        monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x1200)
        symbols = {
            0x1000: "worker",
            0x1002: "worker_fn",
            0x3000: "PendSV_Handler",
            0x3014: "PendSV_Handler+0x14",
            0x4000: "SVC_Handler",
            0x6004: "vTaskSwitchContext+4",
        }
        monkeypatch.setattr(
            bridge, "lookup_symbol_at", lambda addr: symbols.get(addr, f"fn_{addr:#x}")
        )
        monkeypatch.setattr(bridge, "source_location_at", lambda _addr: None)
        elf = SimpleNamespace(
            function_containing=lambda addr: (
                SimpleNamespace(start=0x1000) if addr == 0x1000 else None
            ),
            is_code=lambda addr: (
                addr in {0x1002, 0x1100, 0x3000, 0x3014, 0x4000, 0x6004}
            ),
        )
        monkeypatch.setattr(
            unwind_context, "unwind_metadata", lambda _adapter: SimpleNamespace(elf=elf)
        )

        def _fake_unwind(seed, _meta, **_kwargs):
            if seed.root_reason == "scheduler-switch-return":
                return UnwindResult(
                    (
                        UnwindFrame(0, seed.pc, "seed", segment="exception:14"),
                        UnwindFrame(
                            1,
                            0x3014,
                            "cfi",
                            lookup_pc=0x3013,
                            segment="exception:14",
                        ),
                    ),
                    "scheduler-switch-return",
                    True,
                    False,
                    "current",
                    "cfi",
                )
            if seed.source == "unstarted":
                return UnwindResult(
                    (UnwindFrame(0, seed.pc, "seed", segment="task:1"),),
                    "task-entry",
                    True,
                    False,
                    "unstarted",
                    "unstarted",
                )
            return UnwindResult(
                (
                    UnwindFrame(0, seed.pc, "seed", segment="task:1"),
                    UnwindFrame(1, 0x1100, "cfi", lookup_pc=0x10FF, segment="task:1"),
                ),
                "task-exit",
                True,
                False,
                seed.source,
                "cfi",
            )

        task_val = object()
        monkeypatch.setattr(
            bridge, "iter_tasks", lambda _layout: [(task_val, "Running", 0)]
        )
        _patch_gdb_read(monkeypatch, "value_address", lambda _val: task.address)
        monkeypatch.setattr(bridge, "unwind_chain", _fake_unwind)
        return bridge.backtrace(adapter)

    # 1. PendSV_Handler entry -> PendSV_Handler (seed) -> task (exception) -> callers
    pendsv_rep = _run_stage(0x3000)
    assert pendsv_rep.complete and pendsv_rep.stop_reason == "task-exit"
    assert pendsv_rep.source == "current" and pendsv_rep.method == "exception"
    assert [(f.pc, f.method) for f in pendsv_rep.frames] == [
        (0x3000, "seed"),
        (0x1002, "exception"),
        (0x1100, "cfi"),
    ]
    assert len(pendsv_rep.transitions) == 1
    assert pendsv_rep.transitions[0].from_segment == "exception:14"

    # 2. vTaskSwitchContext -> vTaskSwitchContext (seed) -> PendSV_Handler (cfi) -> task (exception)
    sw_rep = _run_stage(0x6004)
    assert sw_rep.complete and sw_rep.stop_reason == "task-exit"
    assert sw_rep.source == "saved" and sw_rep.method == "cfi"
    assert [(f.pc, f.method) for f in sw_rep.frames] == [
        (0x6004, "seed"),
        (0x3014, "cfi"),
        (0x1002, "exception"),
        (0x1100, "cfi"),
    ]

    # 3. SVC_Handler unstarted first-task -> SVC_Handler (seed) -> entry (exception), task-entry
    svc_words = [0xA5A5A5A5] * 8 + [0, 0, 0, 0, 0, 0x1200, 0x1000, 0x01000000]
    svc_mem = _WordMemory()
    for idx, val in enumerate(svc_words):
        svc_mem[task_top + idx * 4] = val
    svc_rep = _run_stage(0x4000, xpsr=0x0100000B, lr=0xFFFFFFF9, mem=svc_mem)
    assert svc_rep.complete and svc_rep.stop_reason == "task-entry"
    assert svc_rep.source == "unstarted" and svc_rep.method == "exception"
    assert [(f.pc, f.method) for f in svc_rep.frames] == [
        (0x4000, "seed"),
        (0x1000, "exception"),
    ]


def test_scheduler_switch_handler_unwind_failure_and_depth_limit():
    from core.backtrace.unwind import UnwindFrame, UnwindResult
    from core.backtrace.unwind_gdb import unwind_scheduler_stage
    from core.backtrace.unwind_segments import StackSegment

    handler = unwind_context.build_arm_scheduler_handler(
        _scheduler_snapshot(0x6004),
        stage_name="switch-before-update",
        bounds=(0x203FC000, 0x20400000),
        return_pc=0x3014,
    )
    task_seed = unwind_context.SeedFrame(
        pc=0x1002, sp=0x20A0, regs={13: 0x20A0}, source="saved"
    )
    task_seg = StackSegment(
        "task:1", "worker", 0x2000, 0x2200, "task-recorded", "process", "task"
    )

    failing = unwind_scheduler_stage(
        handler,
        task_seed=task_seed,
        task_segment=task_seg,
        metadata=None,
        read=lambda *_args: None,
        max_depth=8,
        unwinder=lambda *_a, **_kw: UnwindResult(
            (UnwindFrame(0, 0x6004, "seed", segment="exception:14"),),
            "no-unwind-info",
            False,
            False,
            "current",
            "seed",
        ),
    )
    assert not failing.complete and failing.stop_reason == "no-unwind-info"
    assert len(failing.frames) == 1 and failing.transitions == ()

    pendsv_handler = unwind_context.build_arm_scheduler_handler(
        _scheduler_snapshot(0x3000),
        stage_name="pendsv-entry",
        bounds=(0x203FC000, 0x20400000),
        return_pc=None,
    )
    truncated = unwind_scheduler_stage(
        pendsv_handler,
        task_seed=task_seed,
        task_segment=task_seg,
        metadata=None,
        read=lambda *_args: None,
        max_depth=1,
    )
    assert not truncated.complete and truncated.truncated
    assert truncated.stop_reason == "max-depth"
    assert [f.pc for f in truncated.frames] == [0x3000]


def test_arm_runtime_switch_classification(monkeypatch):
    import struct

    from core.backtrace.unwind import UnwindMetadata
    from core.backtrace.unwind_cfi import parse_cfi_section
    from core.elf import CodeSymbol, ElfImage
    from freertos.backtrace.arm_scheduler_switch import classify_stage
    from tests.unit.core.test_unwind import _cfi_bytes, _elf

    profile = SchedulerProfile(
        profile_id="freertos/armv7-m/arm-cm3-pendsv-v1",
        fingerprint="runtime-switch",
        pendsv_start=0x3000,
        pendsv_end=0x3040,
        svc_start=0x4000,
        svc_end=0x4040,
        start_first_start=0x5000,
        start_first_end=0x5040,
        switch_start=0x6000,
        switch_end=0x6080,
        pendsv_entry=0x3000,
        pendsv_save_pending=0x3004,
        pendsv_save_written=0x3008,
        pendsv_writeback=0x300C,
        pendsv_switch_call=0x3010,
        pendsv_after_switch=0x3014,
        pendsv_select=0x3018,
        pendsv_saved_sp=0x301C,
        pendsv_restored_pending_psp=0x3020,
        pendsv_psp_written=0x3024,
        pendsv_exception_return=0x3028,
        svc_entry=0x4000,
        svc_saved_sp=0x4004,
        svc_restored_pending_psp=0x4008,
        svc_psp_written=0x400C,
        svc_exception_return=0x4010,
        start_first_svc=0x5000,
        switch_entry=0x6000,
        switch_update=None,
        switch_after_update=None,
        switch_return=0x3014,
        px_current_tcb=0x7000,
        switch_static_reason="scheduler-profile-mismatch:vTaskSwitchContext:update-count",
    )
    pending = classify_stage(profile, 0x6010)
    assert pending is not None and not isinstance(pending, str)
    assert pending.name == "switch-runtime-pending"

    cfi_blob = _cfi_bytes(start=0x6000, length=0x80, instructions=b"\x0e\x08\x8e\x01")
    elf = ElfImage.from_bytes(
        _elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=[
                (".text", 0x1000, b"\x00" * 0x6000, 1, 0x4),
                (".debug_frame", 0, cfi_blob, 1, 0),
            ],
        )
    )
    assert elf is not None
    elf = replace(elf, symbols=(CodeSymbol("task_entry", 0x1000, 0x100, True),))
    cfi_table = parse_cfi_section(
        cfi_blob, section_address=0, address_size=4, endian="little", is_eh_frame=False
    )
    metadata = UnwindMetadata(
        elf=elf,
        arch="arm",
        cfi_tables=(cfi_table,),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )

    old_low, old_high = 0x2000, 0x2200
    old_psp = 0x20A0
    old_top = old_psp - 32  # 0x2080 (sw_size = 32 for ARMV7M_INTEGER)
    new_low, new_high = 0x30000, 0x30200
    new_top = 0x30100
    msp = 0x203FF000
    irq_bounds = (0x203FC000, 0x20400000)

    mem = bytearray(0x40000)
    # MSP frame at msp + 4 -> pendsv_after_switch | 1 (0x3015)
    struct.pack_into("<I", mem, msp - 0x203FC000 + 4, 0x3015)
    # Old saved frame at old_top: r4-r11 + hardware frame (r0-r3,r12,lr,pc,xpsr)
    for idx in range(8):
        struct.pack_into("<I", mem, old_top + idx * 4, 0x4400 + idx)
    struct.pack_into("<8I", mem, old_psp, 0, 1, 2, 3, 12, 0x1021, 0x1040, 0x01000000)
    # New saved frame at new_top
    for idx in range(8):
        struct.pack_into("<I", mem, new_top + idx * 4, 0x5500 + idx)
    struct.pack_into(
        "<8I", mem, new_top + 32, 0, 1, 2, 3, 12, 0x1021, 0x1060, 0x01000000
    )

    msp_block = bytes(mem[:0x4000])

    def _read(addr: int, size: int) -> bytes | None:
        if addr >= 0x203FC000 and addr + size <= 0x20400000:
            off = addr - 0x203FC000
            return msp_block[off : off + size]
        if addr >= 0 and addr + size <= len(mem):
            return bytes(mem[addr : addr + size])
        return None

    _patch_gdb_read(monkeypatch, "read_bytes", _read)
    monkeypatch.setattr(
        unwind_context, "build_scheduler_profile", lambda _e: (profile, "ok")
    )
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(unwind_context, "_irq_stack_bounds", lambda: irq_bounds)
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: True)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x1200)
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            _scheduler_snapshot(0x6010, psp=old_psp),
            "ok",
        ),
    )

    # 1. Before pxCurrentTCB update: current_tcb == old_tcb, old_top + 32 == old_psp
    old_task = FreeRtosTask(
        name="old",
        address=0x4000,
        top_of_stack=old_top,
        stack_base=old_low,
        stack_end=old_high,
        stack_size=old_high - old_low,
    )
    monkeypatch.setattr(unwind_context, "current_tcb_address", lambda: old_task.address)
    dec_before = unwind_context._scheduler_live_decision(
        elf, ARMV7M_INTEGER, old_task, old_low, old_high, metadata=metadata
    )
    assert dec_before is not None and dec_before.seed is not None
    assert (
        dec_before.seed.pc == 0x1040
        and "stage=switch-before-update" in dec_before.message
    )

    # 2. After pxCurrentTCB update: current_tcb == new_tcb, live PSP stays on old's stack
    new_task = FreeRtosTask(
        name="new",
        address=0x5000,
        top_of_stack=new_top,
        stack_base=new_low,
        stack_end=new_high,
        stack_size=new_high - new_low,
    )
    monkeypatch.setattr(unwind_context, "current_tcb_address", lambda: new_task.address)
    dec_after = unwind_context._scheduler_live_decision(
        elf, ARMV7M_INTEGER, new_task, new_low, new_high, metadata=metadata
    )
    assert dec_after is not None and dec_after.seed is not None
    assert (
        dec_after.seed.pc == 0x1060 and "stage=switch-after-update" in dec_after.message
    )

    # 2b. Integer arm-cm3 with saved R0 == 0xFFFFFFED (old_psp + 0 == old_top + 32)
    # must never misinterpret R0 as an extended EXC_RETURN slot.
    struct.pack_into("<I", mem, old_psp, 0xFFFFFFED)
    monkeypatch.setattr(unwind_context, "current_tcb_address", lambda: old_task.address)
    dec_r0_magic = unwind_context._scheduler_live_decision(
        elf, ARMV7M_INTEGER, old_task, old_low, old_high, metadata=metadata
    )
    assert dec_r0_magic is not None and dec_r0_magic.seed is not None
    assert dec_r0_magic.seed.regs[0] == 0xFFFFFFED
    assert (
        dec_r0_magic.seed.pc == 0x1040
        and "stage=switch-before-update" in dec_r0_magic.message
    )

    # 3. Wrong MSP return linkage fails closed with scheduler-stage-ambiguous:vTaskSwitchContext
    monkeypatch.setattr(unwind_context, "current_tcb_address", lambda: new_task.address)
    struct.pack_into("<I", mem, msp - 0x203FC000 + 4, 0x1235)
    msp_block = bytes(mem[:0x4000])
    dec_bad = unwind_context._scheduler_live_decision(
        elf, ARMV7M_INTEGER, new_task, new_low, new_high, metadata=metadata
    )
    assert dec_bad is not None and dec_bad.seed is None
    assert dec_bad.reason == "scheduler-stage-ambiguous:vTaskSwitchContext"


# ---------------------------------------------------------------------------
# RISC-V interrupted-frame ownership and current-PC dispatch
# ---------------------------------------------------------------------------


def _riscv_snap(*, pc=0x1000, sp=0x2000, mcause=0x80000007, mepc=0x1000, xlen=32):
    from core.backtrace.unwind_riscv import RiscvSnapshot

    return RiscvSnapshot(
        xlen=xlen,
        pc=pc,
        sp=sp,
        mstatus=0,
        mcause=mcause,
        mepc=mepc,
        mtvec=0,
        registers={},
    )


def _riscv_selection(*, verified=True):
    context = RISCV32_INTEGER if verified else None
    return StackContextSelection(
        "riscv32",
        "riscv",
        context,
        "ok" if verified else "unverified-port",
    )


def test_task_value_by_address_falls_back_to_the_named_object(monkeypatch):
    """A TCB outside the scheduler lists resolves through the object API."""
    live, found = object(), object()
    monkeypatch.setattr(bridge, "iter_tasks", lambda _layout: [(live, "Running", 0)])
    _patch_gdb_read(monkeypatch, "value_address", lambda _value: 0x4000)
    adapter = SimpleNamespace(
        layout=build_layout(FreeRtosConfig()),
        find_object=lambda kind, target: (
            found if (kind, target) == ("task", "0x5000") else None
        ),
    )

    assert bridge._task_value_by_address(adapter, 0x5000) is found
    assert bridge._task_value_by_address(adapter, 0x4000) is live


def test_task_value_by_address_falls_back_to_symbol_lookup(monkeypatch):
    """Without a struct layout or a named object the symbol lookup decides."""
    monkeypatch.setattr(bridge, "iter_tasks", lambda _layout: [])
    resolved = object()
    monkeypatch.setattr(bridge, "find_task", lambda _target, _layout: resolved)
    adapter = SimpleNamespace(
        layout=SimpleNamespace(structs=None), find_object=lambda *_args: None
    )

    assert bridge._task_value_by_address(adapter, 0x5000) is resolved


def _interrupted_frames(monkeypatch, *, tops, current_tcb, tasks):
    """Wire the interrupted-frame search; *tops* decides which frames match."""
    layout = build_layout(FreeRtosConfig())
    adapter = SimpleNamespace(layout=layout)
    seen: list[tuple[int, int, str]] = []
    monkeypatch.setattr(
        bridge, "_decode_riscv_mcause", lambda mcause, _xlen: (mcause >> 31 == 1, 7)
    )
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "current_tcb_address", lambda: current_tcb)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x1200)
    monkeypatch.setattr(
        bridge,
        "iter_tasks",
        lambda _layout: (
            [(task, "Ready", None) for task in tasks if not isinstance(task, type)]
            if not isinstance(tasks, type)
            else (_ for _ in ()).throw(tasks())
        ),
    )

    def converted(value, _state, _core, _layout, **_kwargs):
        return value

    monkeypatch.setattr(bridge, "value_to_task", converted)
    monkeypatch.setattr(bridge, "task_state", lambda *_args: ("Ready", None))

    def frame_matches(
        top,
        _low,
        _high,
        _snap,
        _context,
        *,
        read,
        endian,
        expected_epc,
        mstatus_offset=None,
        exit_pc=None,
        fpu_context=None,
    ):
        seen.append((top, expected_epc, endian))
        assert read is bridge.read_bytes
        assert mstatus_offset is None
        assert exit_pc == 0x1200
        assert fpu_context is None
        return top in tops

    monkeypatch.setattr(bridge, "riscv_interrupted_frame_matches", frame_matches)
    return adapter, seen


def test_interrupted_task_returns_the_single_matching_candidate(monkeypatch):
    """One clean frame match names the interrupted task and its stack top."""
    from freertos.backtrace import unwind_context as module

    first = FreeRtosTask(
        name="first", address=0x4000, top_of_stack=0x2080, stack_base=0x2000
    )
    second = FreeRtosTask(
        name="second", address=0x5000, top_of_stack=0x3080, stack_base=0x3000
    )
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x3080}, current_tcb=None, tasks=[first, second]
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x4000, "recorded")
    )

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter,
        _riscv_snap(mcause=0x80000007, mepc=0x1000),
        object(),
        exit_pc=0x1200,
    )

    assert resolved == (0x5000, 0x3080)
    assert seen == [(0x2080, 0x1000, "little"), (0x3080, 0x1000, "little")]


def test_interrupted_task_conflicts_on_two_matching_candidates(monkeypatch):
    """Two matching frames mean the interrupt boundary cannot be attributed."""
    from freertos.backtrace import unwind_context as module

    tasks = [
        FreeRtosTask(name="a", address=0x4000, top_of_stack=0x2080, stack_base=0x2000),
        FreeRtosTask(name="b", address=0x5000, top_of_stack=0x3080, stack_base=0x3000),
    ]
    adapter, _seen = _interrupted_frames(
        monkeypatch, tops={0x2080, 0x3080}, current_tcb=None, tasks=tasks
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x4000, "recorded")
    )

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter, _riscv_snap(mcause=0x80000007, mepc=0x1000), object()
    )

    assert resolved == "exception-task-context-conflict"


def test_interrupted_task_conflicts_without_a_matching_candidate(monkeypatch):
    """No matching frame is an honest conflict, never a guessed task."""
    from freertos.backtrace import unwind_context as module

    tasks = [
        FreeRtosTask(name="a", address=0x4000, top_of_stack=0x2080, stack_base=0x2000)
    ]
    adapter, _seen = _interrupted_frames(
        monkeypatch, tops=set(), current_tcb=None, tasks=tasks
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x4000, "recorded")
    )

    assert (
        bridge._resolve_riscv_interrupted_task(
            adapter, _riscv_snap(mcause=0x80000007, mepc=0x1000), object()
        )
        == "exception-task-context-conflict"
    )


def test_interrupted_task_refuses_a_degenerate_expected_pc(monkeypatch):
    """mepc == 0 has no return address to compare, so no frame is inspected."""
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x2080}, current_tcb=None, tasks=[]
    )

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter, _riscv_snap(mcause=0x80000007, mepc=0), object()
    )

    assert resolved == "exception-task-context-conflict"
    assert seen == []


def test_interrupted_task_uses_the_known_task_for_the_current_tcb(monkeypatch):
    """A known task already owning pxCurrentTCB is never re-resolved."""
    from freertos.backtrace import unwind_context as module

    known = FreeRtosTask(
        name="current", address=0x6000, top_of_stack=0x4080, stack_base=0x4000
    )
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x4080}, current_tcb=known.address, tasks=[]
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x5000, "recorded")
    )
    monkeypatch.setattr(
        bridge,
        "_task_value_by_address",
        lambda *_args: (_ for _ in ()).throw(AssertionError("must not resolve")),
    )

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter,
        _riscv_snap(mcause=0x80000007, mepc=0x1000),
        object(),
        known_task=known,
    )

    assert resolved == (0x6000, 0x4080)
    assert seen == [(0x4080, 0x1000, "little")]


def test_interrupted_task_skips_an_unresolvable_current_tcb(monkeypatch):
    """An unreadable pxCurrentTCB leaves the candidate scan to decide."""
    from freertos.backtrace import unwind_context as module

    other = FreeRtosTask(
        name="other", address=0x6000, top_of_stack=0x4080, stack_base=0x4000
    )
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x4080}, current_tcb=0x9000, tasks=[other]
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x5000, "recorded")
    )

    def unresolvable(*_args):
        raise RuntimeError("cannot read pxCurrentTCB")

    monkeypatch.setattr(bridge, "_task_value_by_address", unresolvable)

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter, _riscv_snap(mcause=0x80000007, mepc=0x1000), object()
    )

    assert resolved == (0x6000, 0x4080)
    assert seen == [(0x4080, 0x1000, "little")]


def test_interrupted_task_resolves_the_current_tcb_and_survives_a_broken_scan(
    monkeypatch,
):
    """The current TCB is decoded once; a failing list scan still decides."""
    from freertos.backtrace import unwind_context as module

    current = FreeRtosTask(
        name="halted", address=0x6000, top_of_stack=0x4080, stack_base=0x4000
    )
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x4080}, current_tcb=current.address, tasks=RuntimeError
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x5000, "recorded")
    )
    monkeypatch.setattr(bridge, "_task_value_by_address", lambda *_args: current)

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter, _riscv_snap(mcause=0x00000007, mepc=0x1000), object()
    )

    assert resolved == (0x6000, 0x4080)
    assert seen == [(0x4080, 0x1004, "little")]


def test_interrupted_task_skips_the_current_tcb_candidate(monkeypatch):
    """The pxCurrentTCB task is never also scanned as a candidate."""
    from freertos.backtrace import unwind_context as module

    current = FreeRtosTask(
        name="halted", address=0x6000, top_of_stack=0x4080, stack_base=0x4000
    )
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x4080}, current_tcb=current.address, tasks=[current]
    )
    monkeypatch.setattr(
        module, "task_bounds", lambda task: (task.stack_base, 0x5000, "recorded")
    )
    monkeypatch.setattr(bridge, "_task_value_by_address", lambda *_args: None)

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter, _riscv_snap(mcause=0x80000007, mepc=0x1000), object()
    )

    assert resolved == "exception-task-context-conflict"
    assert seen == []


def _isr_owner_env(monkeypatch, *, isr_bounds=(0x1000, 0x2000), snap=None, elf=None):
    """Wire the ISR-owner gates for one RISC-V selection."""
    selection = _riscv_selection()
    adapter = SimpleNamespace(layout=build_layout(FreeRtosConfig()))
    monkeypatch.setattr(
        unwind_context, "riscv_isr_stack_bounds", lambda _elf: isr_bounds
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen: (snap if xlen in (32, 64) else None, "ok"),
    )
    monkeypatch.setattr(unwind_context, "target_exit_pc", lambda _elf: 0x1300)
    monkeypatch.setattr(
        bridge, "_decode_riscv_mcause", lambda mcause, _xlen: (mcause >> 31 == 1, 7)
    )
    metadata = cast(
        Any,
        SimpleNamespace(
            elf=elf
            if elf is not None
            else SimpleNamespace(function_containing=lambda _pc: None)
        ),
    )
    return adapter, selection, metadata


def test_isr_owner_requires_linker_stack_bounds(monkeypatch):
    """Without a linker-owned ISR span no frame can be attributed."""
    adapter, selection, metadata = _isr_owner_env(monkeypatch, isr_bounds=None)

    assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None


def test_isr_owner_requires_a_clean_snapshot_inside_the_span(monkeypatch):
    """A missing snapshot or an SP outside xISRStack belongs to no ISR frame."""
    adapter, selection, metadata = _isr_owner_env(monkeypatch, snap=None)

    assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None

    adapter, selection, metadata = _isr_owner_env(
        monkeypatch, snap=_riscv_snap(sp=0x8000)
    )
    assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None


def test_isr_owner_requires_an_interrupt_exception(monkeypatch):
    """A synchronous exception on the ISR span is not a yield-from-ISR."""
    adapter, selection, metadata = _isr_owner_env(
        monkeypatch, snap=_riscv_snap(sp=0x1800, mcause=0x00000007)
    )

    assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None


def test_isr_owner_refuses_scheduler_symbols(monkeypatch):
    """A PC inside the scheduler switch is a transition, not an ISR owner."""
    for name in ("vTaskSwitchContext", "processed_source", "xPortStartFirstTask"):
        adapter, selection, metadata = _isr_owner_env(
            monkeypatch,
            snap=_riscv_snap(pc=0x1010, sp=0x1800),
            elf=SimpleNamespace(
                function_containing=lambda _pc, _name=name: SimpleNamespace(name=_name)
            ),
        )

        assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None


def test_isr_owner_refuses_scheduler_restore_and_trap_stages(monkeypatch):
    """A verified stage that restores or traps owns no interrupted task."""
    for stage_name in ("restore-sp-popped", "trap-prologue-entry", "trap-sync-save"):
        adapter, selection, metadata = _isr_owner_env(
            monkeypatch, snap=_riscv_snap(pc=0x1010, sp=0x1800)
        )
        monkeypatch.setattr(
            bridge,
            "build_riscv_scheduler_profile",
            lambda _elf: (SimpleNamespace(mstatus_offset=16), "ok"),
        )
        monkeypatch.setattr(
            bridge,
            "classify_riscv_stage",
            lambda _profile, _pc, _name=stage_name: SimpleNamespace(name=_name),
        )
        monkeypatch.setattr(
            bridge,
            "_resolve_riscv_interrupted_task",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                AssertionError("must not resolve")
            ),
        )

        assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None


def test_isr_owner_uses_the_verified_profile_mstatus_offset(monkeypatch):
    """A verified scheduler profile supplies the mstatus slot to the search."""
    adapter, selection, metadata = _isr_owner_env(
        monkeypatch, snap=_riscv_snap(pc=0x1010, sp=0x1800)
    )
    monkeypatch.setattr(
        bridge,
        "build_riscv_scheduler_profile",
        lambda _elf: (SimpleNamespace(mstatus_offset=16), "ok"),
    )
    monkeypatch.setattr(bridge, "classify_riscv_stage", lambda _profile, _pc: None)
    monkeypatch.setattr(bridge, "analyze_riscv_trap_profile", lambda _elf: None)
    captured: dict[str, object] = {}

    def resolve(*_args, **kwargs):
        captured.update(kwargs)
        return (0x4000, 0x2080)

    monkeypatch.setattr(bridge, "_resolve_riscv_interrupted_task", resolve)

    owner = bridge._riscv_active_isr_owner(adapter, selection, metadata)

    assert owner == (0x4000, 0x2080)
    assert captured["mstatus_offset"] == 16
    assert captured["exit_pc"] == 0x1300


def test_isr_owner_falls_back_to_the_trap_profile_offset(monkeypatch):
    """Without a scheduler profile the trap prologue's offset is authoritative."""
    adapter, selection, metadata = _isr_owner_env(
        monkeypatch, snap=_riscv_snap(pc=0x1010, sp=0x1800)
    )
    monkeypatch.setattr(
        bridge, "build_riscv_scheduler_profile", lambda _elf: (None, "unavailable")
    )
    monkeypatch.setattr(
        bridge,
        "analyze_riscv_trap_profile",
        lambda _elf: SimpleNamespace(layout=SimpleNamespace(mstatus_offset=28)),
    )
    captured: dict[str, object] = {}

    def resolve(*_args, **kwargs):
        captured.update(kwargs)
        return "exception-task-context-conflict"

    monkeypatch.setattr(bridge, "_resolve_riscv_interrupted_task", resolve)

    owner = bridge._riscv_active_isr_owner(adapter, selection, metadata)

    assert owner == "exception-task-context-conflict"
    assert captured["mstatus_offset"] == 28


def test_isr_owner_without_any_profile_passes_no_mstatus_offset(monkeypatch):
    """Neither profile shape available still searches with the default slot."""
    adapter, selection, metadata = _isr_owner_env(
        monkeypatch, snap=_riscv_snap(pc=0x1010, sp=0x1800)
    )
    monkeypatch.setattr(
        bridge, "build_riscv_scheduler_profile", lambda _elf: (None, "unavailable")
    )
    monkeypatch.setattr(bridge, "analyze_riscv_trap_profile", lambda _elf: None)
    captured: dict[str, object] = {}

    def resolve(*_args, **kwargs):
        captured.update(kwargs)
        return

    monkeypatch.setattr(bridge, "_resolve_riscv_interrupted_task", resolve)

    assert bridge._riscv_active_isr_owner(adapter, selection, metadata) is None
    assert captured["mstatus_offset"] is None


def test_current_pc_backtrace_requires_a_verified_profile(monkeypatch):
    """An unusable current TCB and an unverified context fail closed."""
    adapter = SimpleNamespace(
        layout=build_layout(FreeRtosConfig()),
        _context_selection=lambda: StackContextSelection(
            "armv7-m", "arm", None, "unverified-port"
        ),
    )
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bridge, "arm_boot_state", lambda *_args, **_kwargs: "other")
    _patch_gdb_read(monkeypatch, "gdb", _core_stub_gdb())

    report = bridge._current_pc_backtrace(adapter, 16)

    assert report.complete is False
    assert report.stop_reason == "unverified-port"
    assert report.task == "<current>"
    assert report.bounds == "unknown"


def test_current_pc_backtrace_ignores_an_unresolvable_current_tcb(monkeypatch):
    """A TCB address without a live value still reaches the report gates."""
    adapter = SimpleNamespace(
        layout=build_layout(FreeRtosConfig()),
        _context_selection=lambda: StackContextSelection(
            "armv7-m", "arm", None, "unverified-port"
        ),
    )
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(0, 0x4000)])
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bridge, "arm_boot_state", lambda *_args, **_kwargs: "other")
    monkeypatch.setattr(bridge, "_task_value_by_address", lambda *_args: None)
    _patch_gdb_read(monkeypatch, "gdb", _core_stub_gdb())

    report = bridge._current_pc_backtrace(adapter, 16)

    assert report.complete is False
    assert report.stop_reason == "unverified-port"


def test_current_pc_backtrace_refuses_a_halted_riscv_scheduler_transition(monkeypatch):
    """A halted scheduler PC on RISC-V stops before any live unwinder runs."""
    adapter = SimpleNamespace(
        layout=build_layout(FreeRtosConfig()),
        _context_selection=_riscv_selection,
    )
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [])
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: False)
    monkeypatch.setattr(
        unwind_context,
        "unwind_metadata",
        lambda _adapter: SimpleNamespace(elf=object()),
    )
    monkeypatch.setattr(bridge, "arm_boot_state", lambda *_args, **_kwargs: "other")
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen: (_riscv_snap(pc=0x1010) if xlen == 32 else None, "ok"),
    )
    monkeypatch.setattr(
        bridge, "riscv_pc_in_scheduler_symbol", lambda _elf, pc: pc == 0x1010
    )
    _patch_gdb_read(monkeypatch, "gdb", _core_stub_gdb())

    report = bridge._current_pc_backtrace(adapter, 16)

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "scheduler-not-running"
    assert report.task == "<current>"


def _core_stub_gdb():
    """A GDB double with no selected core and no readable frames."""
    return SimpleNamespace(
        selected_thread=lambda: None,
        error=RuntimeError,
        newest_frame=lambda: None,
    )


def _task_value_session(monkeypatch, *, current=()):
    """One task-value backtrace session over a bounded RISC-V task."""
    task = FreeRtosTask(
        name="worker",
        address=0x4000,
        top_of_stack=0x2080,
        stack_base=0x2000,
        stack_size=0x200,
    )
    adapter = SimpleNamespace(
        layout=build_layout(FreeRtosConfig()),
        _context_selection=_riscv_selection,
    )
    monkeypatch.setattr(bridge, "task_state", lambda *_args: ("Ready", None))
    monkeypatch.setattr(bridge, "value_to_task", lambda *_args, **_kwargs: task)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: list(current))
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: None)
    return adapter, task


def test_task_value_backtrace_adopts_the_interrupted_trap_top(monkeypatch):
    """The interrupted task's own frame supplies the seed's stack top."""
    adapter, task = _task_value_session(monkeypatch, current=[])
    monkeypatch.setattr(
        bridge,
        "_riscv_active_isr_owner",
        lambda *_args, **_kwargs: (task.address, 0x2090),
    )
    captured: dict[str, object] = {}

    def resolve(ctx):
        captured["live_owner"] = ctx.live_owner
        captured["trap_top_override"] = ctx.trap_top_override
        return bridge.stop_report(None, "riscv32", None, 16, "seed", "stopped")

    monkeypatch.setattr(unwind_context, "resolve_target_seed", resolve)

    report = bridge._backtrace_task_value(adapter, object(), "worker")

    assert report.stop_reason == "seed"
    assert captured == {"live_owner": True, "trap_top_override": 0x2090}


def test_task_value_backtrace_demotes_a_foreign_isr_owner(monkeypatch):
    """Another task owning the ISR frame means this task is not live."""
    adapter, _task = _task_value_session(monkeypatch, current=[(0, 0x9000)])
    monkeypatch.setattr(
        bridge, "_riscv_active_isr_owner", lambda *_args, **_kwargs: (0x9000, 0x2090)
    )
    captured: dict[str, object] = {}

    def resolve(ctx):
        captured["live_owner"] = ctx.live_owner
        captured["trap_top_override"] = ctx.trap_top_override
        return bridge.stop_report(None, "riscv32", None, 16, "seed", "stopped")

    monkeypatch.setattr(unwind_context, "resolve_target_seed", resolve)

    bridge._backtrace_task_value(adapter, object(), "worker")

    assert captured == {"live_owner": False, "trap_top_override": None}


def test_task_value_backtrace_refuses_an_ambiguous_isr_frame(monkeypatch):
    """An unattributable ISR frame stops the backtrace instead of guessing."""
    adapter, _task = _task_value_session(monkeypatch, current=[(0, 0x4000)])
    monkeypatch.setattr(
        bridge,
        "_riscv_active_isr_owner",
        lambda *_args, **_kwargs: "exception-task-context-conflict",
    )

    report = bridge._backtrace_task_value(adapter, object(), "worker")

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "exception-task-context-conflict"
    assert report.task == "worker"


def test_task_value_by_address_without_a_named_object_uses_the_symbol(monkeypatch):
    """An adapter without the object API falls back to the symbol lookup."""
    resolved = object()
    monkeypatch.setattr(bridge, "iter_tasks", lambda _layout: [])
    monkeypatch.setattr(bridge, "find_task", lambda _target, _layout: resolved)
    adapter = SimpleNamespace(layout=build_layout(FreeRtosConfig()))

    assert bridge._task_value_by_address(adapter, 0x5000) is resolved


def test_interrupted_task_scans_candidates_when_the_current_frame_misses(
    monkeypatch,
):
    """A current task whose saved frame mismatches leaves the scan to decide."""
    from freertos.backtrace import unwind_context as module

    current = FreeRtosTask(
        name="halted", address=0x6000, top_of_stack=0x4080, stack_base=0x4000
    )
    other = FreeRtosTask(
        name="victim", address=0x7000, top_of_stack=0x5080, stack_base=0x5000
    )
    adapter, seen = _interrupted_frames(
        monkeypatch, tops={0x5080}, current_tcb=current.address, tasks=[other]
    )
    monkeypatch.setattr(
        module,
        "task_bounds",
        lambda task: (task.stack_base, task.stack_base + 0x1000, "recorded"),
    )
    monkeypatch.setattr(bridge, "_task_value_by_address", lambda *_args: current)

    resolved = bridge._resolve_riscv_interrupted_task(
        adapter, _riscv_snap(mcause=0x80000007, mepc=0x1000), object()
    )

    assert resolved == (0x7000, 0x5080)
    assert seen == [(0x4080, 0x1000, "little"), (0x5080, 0x1000, "little")]


# ---------------------------------------------------------------------------
# unwind_context direct contracts
# ---------------------------------------------------------------------------


def _ctx(
    *,
    live_owner: bool = False,
    trap_top_override: int | None = None,
    selection=None,
    metadata=None,
    task=None,
) -> unwind_context.TargetContext:
    """One backtrace context over a bounded task, without a live target."""
    return unwind_context.TargetContext(
        adapter=SimpleNamespace(layout=build_layout(FreeRtosConfig())),
        value=object(),
        current_core=None,
        live_owner=live_owner,
        trap_top_override=trap_top_override,
        task=task
        or FreeRtosTask(
            name="worker",
            address=0x4000,
            top_of_stack=0x2080,
            stack_base=0x2000,
            stack_size=0x200,
        ),
        target="worker",
        selection=selection or _riscv_selection(),
        low=0x2000,
        high=0x2200,
        metadata=metadata,
        max_depth=16,
    )


def test_unwind_metadata_passes_the_loaded_object_path(monkeypatch):
    """The metadata cache is keyed by the path the live ELF reports."""
    sentinel = object()
    captured: dict[str, Any] = {}

    def cached(adapter, *, path_reader):
        captured["adapter"] = adapter
        captured["path"] = path_reader()
        return sentinel

    monkeypatch.setattr(unwind_context, "cached_unwind_metadata", cached)
    monkeypatch.setattr(unwind_context, "loaded_object_path", lambda: "/tmp/fw.elf")
    adapter = object()

    assert unwind_context.unwind_metadata(adapter) is sentinel
    assert captured == {"adapter": adapter, "path": "/tmp/fw.elf"}


def test_target_exit_pc_prefers_the_zero_lr_sentinel(monkeypatch):
    """A link-register-zero port returns to 0, not to a symbol."""
    monkeypatch.setattr(unwind_context, "riscv_zero_lr_sentinel", lambda _elf: True)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: 0x1234)

    assert unwind_context.target_exit_pc(cast(Any, object())) == 0


def test_target_exit_pc_falls_back_to_the_static_symbol(monkeypatch):
    """Without a live identifier the ELF's static symbol is the sentinel."""
    elf = cast(
        Any,
        SimpleNamespace(
            resolve_static_symbol=lambda name: (
                0x2000 if name == "prvTaskExitError" else None
            )
        ),
    )
    monkeypatch.setattr(unwind_context, "riscv_zero_lr_sentinel", lambda _elf: False)
    monkeypatch.setattr(unwind_context, "exit_pc", lambda: None)

    assert unwind_context.target_exit_pc(elf) == 0x2000
    assert unwind_context.target_exit_pc(None) is None


def test_riscv_snapshot_forwards_the_width_and_module(monkeypatch):
    """The live snapshot is read at the requested XLEN through the bridge."""
    gdb_stub = object()
    captured: dict[str, Any] = {}

    def snapshot(*, xlen, gdb_module):
        captured.update({"xlen": xlen, "gdb": gdb_module})
        return None, "live-registers-unavailable"

    monkeypatch.setattr(unwind_context, "_core_riscv_snapshot", snapshot)
    monkeypatch.setattr(unwind_context, "gdb", gdb_stub)

    assert unwind_context.riscv_snapshot(xlen=64) == (
        None,
        "live-registers-unavailable",
    )
    assert captured == {"xlen": 64, "gdb": gdb_stub}


def test_riscv_isr_stack_bounds_reads_the_stack_object(monkeypatch):
    """xISRStack's live value and type size give the M-mode ISR span."""
    captured: dict[str, Any] = {}

    def resolve(**kwargs):
        captured.update(kwargs)
        return kwargs["stack_object_bounds"]()

    monkeypatch.setattr(
        unwind_context, "resolve_riscv_irq_stack_bounds_detail", resolve
    )
    monkeypatch.setattr(unwind_context, "linker_symbol_address", lambda _name: 1)
    monkeypatch.setattr(unwind_context, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(unwind_context, "type_size", lambda _type: 0x100)
    stack = SimpleNamespace(type=object())
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: stack)

    assert unwind_context.riscv_isr_stack_bounds(None) == (0x2000, 0x2100)
    assert captured["section_names"] == (".irq_stack", ".isr_stack")

    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: None)
    assert unwind_context.riscv_isr_stack_bounds(None) is None

    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: stack)
    monkeypatch.setattr(unwind_context, "type_size", lambda _type: 0)
    assert unwind_context.riscv_isr_stack_bounds(None) is None


def test_task_bounds_report_unknown_without_a_stack_base():
    """A TCB with no recorded pxStack base has no usable span."""
    task = FreeRtosTask(
        name="t", address=0x4000, top_of_stack=0x2080, stack_base=0, stack_size=0x200
    )

    assert unwind_context.task_bounds(task) == (None, None, "unknown")


def test_ccr_stkalign_reads_the_register_through_the_bridge(monkeypatch):
    """CCR.STKALIGN is read via the shared raw-memory reader."""
    monkeypatch.setattr(
        unwind_context,
        "_core_ccr_stkalign",
        lambda *, read: read is unwind_context.read_bytes or None,
    )

    assert unwind_context._ccr_stkalign() is True

    def unreadable(*, read):
        assert read is unwind_context.read_bytes

    monkeypatch.setattr(unwind_context, "_core_ccr_stkalign", unreadable)
    assert unwind_context._ccr_stkalign() is None


def test_armv6m_port_limit_resolves_the_elf_from_the_active_adapter(monkeypatch):
    """The fixed-zero vector map is read from the active image when unset."""
    captured: list[dict[str, Any]] = []
    monkeypatch.setattr(
        unwind_context,
        "resolve_armv6m_vector_limit",
        lambda **kwargs: captured.append(kwargs) or len(captured),
    )
    monkeypatch.setattr(unwind_context, "linker_symbol_address", lambda _name: None)
    monkeypatch.setattr(unwind_context, "read_bytes", lambda *_args: None)

    monkeypatch.setattr(unwind_context, "active", lambda: None)
    assert unwind_context._armv6m_port_limit() == 1
    assert captured[0]["elf"] is None

    monkeypatch.setattr(unwind_context, "active", lambda: object())
    monkeypatch.setattr(unwind_context, "unwind_metadata", lambda _adapter: None)
    assert unwind_context._armv6m_port_limit() == 2
    assert captured[1]["elf"] is None

    elf = object()
    monkeypatch.setattr(
        unwind_context, "unwind_metadata", lambda _adapter: SimpleNamespace(elf=elf)
    )
    assert unwind_context._armv6m_port_limit() == 3
    assert captured[2]["elf"] is elf

    direct = cast(Any, "direct")
    assert unwind_context._armv6m_port_limit(elf=direct) == 4
    assert captured[3]["elf"] == direct


def test_vector_entry_readers_forward_their_options(monkeypatch):
    """Both fixed-map readers pass the shared readers and the ELF image."""
    captured: list[dict[str, Any]] = []
    monkeypatch.setattr(unwind_context, "linker_symbol_address", lambda _name: 0x10)
    monkeypatch.setattr(unwind_context, "read_bytes", lambda *_args: b"\x01")

    def armv6m(number, **kwargs):
        captured.append(kwargs)
        return number + 1

    def armv7m(number, **kwargs):
        captured.append(kwargs)
        return number + 2

    monkeypatch.setattr(unwind_context, "_core_armv6m_vector_entry", armv6m)
    monkeypatch.setattr(unwind_context, "_core_armv7m_vector_entry", armv7m)

    elf = cast(Any, "elf")
    assert unwind_context._armv6m_vector_entry(3, elf=elf) == 4
    assert unwind_context._vector_entry(3, elf=elf) == 5
    assert captured == [
        {
            "read": unwind_context.read_bytes,
            "elf": elf,
            "symbol_lookup": unwind_context.linker_symbol_address,
        },
        {
            "read": unwind_context.read_bytes,
            "elf": elf,
            "symbol_lookup": unwind_context.linker_symbol_address,
        },
    ]


def test_scheduler_running_and_tcb_address_read_their_identifiers(monkeypatch):
    """xSchedulerRunning and pxCurrentTCB stay identifier-only reads."""
    identifiers = {"xSchedulerRunning": 1, "pxCurrentTCB": 0x2000}
    monkeypatch.setattr(
        unwind_context, "eval_identifier", lambda name: identifiers.get(name)
    )
    monkeypatch.setattr(unwind_context, "read_int", lambda value: value)

    assert unwind_context.scheduler_running() is True
    assert unwind_context.current_tcb_address() == 0x2000

    identifiers["xSchedulerRunning"] = 0
    assert unwind_context.scheduler_running() is False

    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: None)
    assert unwind_context.scheduler_running() is None
    assert unwind_context.current_tcb_address() is None


def _riscv_decision_env(monkeypatch, **overrides):
    """Wire the RISC-V scheduler decision's leaf dependencies."""
    env = {
        "snapshot": (_riscv_snap(pc=0x1010), "ok"),
        "profile": (SimpleNamespace(mstatus_offset=16), "ok"),
        "stage": None,
        "interrupt": (True, 7),
        "fault": None,
        "running": True,
        "current": 0x4000,
        "isr_bounds": (0x2000, 0x3000),
        "in_scheduler_symbol": False,
        "live": (None, "unavailable"),
        "runtime_stage": None,
        "seed": None,
    }
    env.update(overrides)
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen: env["snapshot"] if xlen in (32, 64) else (None, "bad-xlen"),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_scheduler_profile",
        lambda _elf: env["profile"],
    )
    monkeypatch.setattr(
        unwind_context, "classify_riscv_stage", lambda _profile, _pc: env["stage"]
    )
    monkeypatch.setattr(
        unwind_context,
        "_decode_riscv_mcause",
        lambda _mcause, _xlen: env["interrupt"],
    )
    monkeypatch.setattr(
        unwind_context, "riscv_fault_precision", lambda *_args, **_kwargs: env["fault"]
    )
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: env["running"])
    monkeypatch.setattr(unwind_context, "current_tcb_address", lambda: env["current"])
    monkeypatch.setattr(
        unwind_context, "riscv_isr_stack_bounds", lambda _elf: env["isr_bounds"]
    )
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "target_exit_pc", lambda _elf: 0x1300)
    monkeypatch.setattr(
        unwind_context,
        "riscv_pc_in_scheduler_symbol",
        lambda _elf, _pc: env["in_scheduler_symbol"],
    )
    monkeypatch.setattr(unwind_context, "_live_seed_detail", lambda *_a: env["live"])
    monkeypatch.setattr(
        unwind_context,
        "resolve_riscv_switch_runtime_stage",
        lambda *_args, **_kwargs: env["runtime_stage"],
    )
    monkeypatch.setattr(
        unwind_context, "build_riscv_stage_seed", lambda *_args, **_kwargs: env["seed"]
    )
    return env


def _riscv_decision(*, isa="riscv32"):
    task = FreeRtosTask(
        name="worker", address=0x4000, top_of_stack=0x2080, stack_base=0x2000
    )
    return unwind_context._riscv_scheduler_live_decision(
        cast(Any, object()), object(), task, 0x2000, 0x2200, isa=isa
    )


def test_riscv_decision_reports_unreadable_exception_csrs(monkeypatch):
    """A scheduler PC with unreadable CSRs refuses with the CSR reason."""
    _riscv_decision_env(
        monkeypatch,
        snapshot=(None, "exception-registers-unavailable"),
        live=(SeedFrame(0x6004, 0x2080, {13: 0x2080}), "ok"),
        in_scheduler_symbol=True,
    )

    decision = _riscv_decision()

    assert decision is not None and decision.seed is None
    assert decision.reason == "exception-registers-unavailable"
    assert "CSRs" in decision.message


def test_riscv_decision_ignores_missing_registers_off_the_scheduler(monkeypatch):
    """Unreadable CSRs outside the scheduler are an ordinary stop."""
    _riscv_decision_env(monkeypatch, snapshot=(None, "exception-registers-unavailable"))

    assert _riscv_decision() is None

    _riscv_decision_env(
        monkeypatch,
        snapshot=(None, "exception-registers-unavailable"),
        live=(SeedFrame(0x6004, 0x2080, {13: 0x2080}), "ok"),
        in_scheduler_symbol=False,
    )
    assert _riscv_decision() is None

    _riscv_decision_env(monkeypatch, snapshot=(None, "live-registers-unavailable"))
    assert _riscv_decision() is None


def test_riscv_decision_refuses_an_unverified_profile_on_scheduler_code(monkeypatch):
    """A scheduler PC without a verified profile names the profile reason."""
    _riscv_decision_env(
        monkeypatch,
        profile=(None, "scheduler-profile-unavailable"),
        in_scheduler_symbol=True,
    )

    decision = _riscv_decision()

    assert decision is not None and decision.seed is None
    assert decision.reason == "scheduler-profile-unavailable"
    assert "does not match" in decision.message

    _riscv_decision_env(
        monkeypatch,
        profile=(None, "scheduler-profile-unavailable"),
        in_scheduler_symbol=False,
    )
    assert _riscv_decision() is None


def test_riscv_decision_requires_a_proven_stage(monkeypatch):
    """An unrecognised PC and a shared runtime PC both decide explicitly."""
    _riscv_decision_env(monkeypatch, stage=None)
    assert _riscv_decision() is None

    _riscv_decision_env(monkeypatch, stage="switch-runtime-pending")
    decision = _riscv_decision()

    assert decision is not None and decision.reason == "switch-runtime-pending"
    assert "not a proven stage" in decision.message


def test_riscv_decision_ignores_interrupt_trap_dispatch(monkeypatch):
    """An asynchronous trap entry continues to the ordinary live path."""
    for stage_name in ("trap-entry", "trap-dispatch"):
        _riscv_decision_env(
            monkeypatch, stage=SimpleNamespace(name=stage_name), interrupt=(True, 7)
        )
        assert _riscv_decision() is None


def test_riscv_decision_ignores_a_precise_synchronous_trap(monkeypatch):
    """A precise fault inside the trap entry is handled by the fault path."""
    _riscv_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="trap-entry", seed="saved"),
        interrupt=(False, 5),
        fault=SimpleNamespace(),
    )

    assert _riscv_decision() is None

    outcome = SimpleNamespace(
        seed=SeedFrame(0x1004, 0x2080, {13: 0x2080}), evidence="trap", fault=None
    )
    _riscv_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="trap-sync-unhandled", seed="refused"),
        interrupt=(False, 5),
        fault=None,
        seed=outcome,
    )
    decision = _riscv_decision()

    assert decision is not None and decision.seed is outcome.seed


def test_riscv_decision_refuses_unreadable_stopped_and_ownerless_schedulers(
    monkeypatch,
):
    """Each missing scheduler fact refuses with its own reason."""
    stage = SimpleNamespace(name="switch-before-update", seed="saved")

    _riscv_decision_env(monkeypatch, stage=stage, running=None)
    assert _riscv_decision().reason == "scheduler-state-unavailable"

    _riscv_decision_env(monkeypatch, stage=stage, running=False)
    assert _riscv_decision().reason == "scheduler-not-running"

    _riscv_decision_env(monkeypatch, stage=stage, current=None)
    assert _riscv_decision().reason == "scheduler-current-tcb-unavailable"


def test_riscv_decision_refuses_a_runtime_stage_without_a_owner(monkeypatch):
    """An unresolved runtime stage cannot name the interrupted task."""
    _riscv_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-runtime-pending", seed="saved"),
        runtime_stage="switch-runtime-unproven",
    )

    decision = _riscv_decision()

    assert decision is not None and decision.seed is None
    assert decision.reason == "switch-runtime-unproven"
    assert "does not prove" in decision.message


def test_riscv_decision_reports_an_inconsistent_stage_seed(monkeypatch):
    """A visible stage whose registers disagree is a refusal with its reason."""
    _riscv_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-before-update", seed="saved"),
        seed="seed-context-mismatch",
    )

    decision = _riscv_decision()

    assert decision is not None and decision.seed is None
    assert decision.reason == "seed-context-mismatch"
    assert "do not form one task's consistent seed" in decision.message


def test_riscv_decision_returns_the_verified_stage_seed(monkeypatch):
    """A consistent stage returns its seed, evidence and fault precision."""
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})
    fault = SimpleNamespace()
    outcome = SimpleNamespace(seed=seed, evidence="stage=switch", fault=fault)
    _riscv_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-runtime-pending", seed="saved"),
        runtime_stage=SimpleNamespace(name="restore-sp-loaded", seed="saved"),
        seed=outcome,
    )

    decision = _riscv_decision()

    assert decision is not None
    assert decision.seed is seed
    assert decision.message == "stage=switch"
    assert decision.fault is fault


def _arm_decision_env(monkeypatch, **overrides):
    """Wire the Arm scheduler decision's leaf dependencies."""
    env = {
        "snapshot": SimpleNamespace(
            pc=0x3001,
            sp=0x203FF000,
            msp=0x203FF000,
            psp=0x2080,
            xpsr=0x0100000E,
            registers={13: 0x203FF000},
        ),
        "profile": (
            SimpleNamespace(pendsv_after_switch=0x3014, mstatus_offset=16),
            "ok",
        ),
        "stage": None,
        "running": True,
        "irq_bounds": (0x203FC000, 0x20400000),
        "stkalign": True,
        "current": 0x4000,
        "psplim": 0x2000,
        "symbol": None,
        "runtime_stage": None,
        "seed": None,
        "exit": 0x1200,
    }
    env.update(overrides)
    for name, value in (
        ("arm_snapshot", lambda: (env["snapshot"], "ok")),
        ("build_scheduler_profile", lambda _elf: env["profile"]),
        ("classify_stage", lambda _profile, _pc: env["stage"]),
        ("scheduler_running", lambda: env["running"]),
        ("_irq_stack_bounds", lambda **_kwargs: env["irq_bounds"]),
        ("_ccr_stkalign", lambda: env["stkalign"]),
        ("current_tcb_address", lambda: env["current"]),
        ("read_armv8m_regs", lambda _gdb: (env["psplim"], 0)),
        ("exit_pc", lambda: env["exit"]),
        ("resolve_arm_switch_runtime_stage", lambda *_a, **_kw: env["runtime_stage"]),
        ("build_stage_seed", lambda *_a, **_kw: env["seed"]),
        ("build_arm_scheduler_handler", lambda *_a, **_kw: "handler"),
    ):
        monkeypatch.setattr(unwind_context, name, value)
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(error=RuntimeError),
    )
    return env


def _arm_decision(env, *, isa="armv7-m"):
    fallback = SimpleNamespace(name="worker", start=0x3000)
    elf = cast(
        Any,
        SimpleNamespace(
            function_containing=lambda _pc: (
                env["symbol"] if env["symbol"] is not None else fallback
            )
        ),
    )
    task = FreeRtosTask(
        name="worker", address=0x4000, top_of_stack=0x2080, stack_base=0x2000
    )
    return unwind_context._scheduler_live_decision(
        elf, object(), task, 0x2000, 0x2200, isa=isa, metadata=None
    )


def test_arm_decision_returns_none_without_a_live_snapshot(monkeypatch):
    """Without a readable register set the ordinary live path continues."""
    env = _arm_decision_env(monkeypatch, snapshot=None)

    assert _arm_decision(env) is None


def test_arm_decision_refuses_scheduler_code_without_a_profile(monkeypatch):
    """Scheduler code without a verified profile states the profile reason."""
    env = _arm_decision_env(
        monkeypatch,
        profile=(None, "scheduler-profile-mismatch"),
        symbol=SimpleNamespace(name="PendSV_Handler", start=0x3000),
    )

    decision = _arm_decision(env)

    assert decision is not None and decision.seed is None
    assert decision.reason == "scheduler-profile-mismatch"
    assert "ARM M-profile" in decision.message


def test_arm_decision_ignores_ordinary_code_without_a_profile(monkeypatch):
    """Ordinary code without a profile is not a scheduler stop."""
    env = _arm_decision_env(monkeypatch, profile=(None, "scheduler-profile-mismatch"))

    assert _arm_decision(env) is None


def test_arm_decision_requires_a_proven_stage(monkeypatch):
    """An unknown PC continues; a shared runtime PC refuses explicitly."""
    env = _arm_decision_env(monkeypatch, stage=None)
    assert _arm_decision(env) is None

    env = _arm_decision_env(monkeypatch, stage="switch-runtime-pending")
    decision = _arm_decision(env)

    assert decision is not None and decision.reason == "switch-runtime-pending"


def test_arm_decision_refuses_the_pending_first_start(monkeypatch):
    """The pre-SVC initial context is not a running task seed."""
    env = _arm_decision_env(
        monkeypatch, stage=SimpleNamespace(name="start-first-svc-pending")
    )

    decision = _arm_decision(env)

    assert decision is not None and decision.seed is None
    assert decision.reason == "scheduler-first-start-pending"
    assert "SVC" in decision.message


def test_arm_decision_refuses_unreadable_handler_state(monkeypatch):
    """Each unproven handler fact refuses with its own reason."""
    stage = SimpleNamespace(name="switch-before-update")

    env = _arm_decision_env(monkeypatch, stage=stage, running=None)
    assert _arm_decision(env).reason == "scheduler-state-unavailable"

    env = _arm_decision_env(monkeypatch, stage=stage, running=False)
    assert _arm_decision(env).reason == "scheduler-not-running"

    env = _arm_decision_env(
        monkeypatch,
        stage=stage,
        snapshot=SimpleNamespace(
            pc=0x3000,
            sp=0x2080,
            msp=0x203FF000,
            psp=0x2080,
            xpsr=0x0100000E,
            registers={},
        ),
    )
    assert _arm_decision(env).reason == "scheduler-handler-mode-unproven"

    env = _arm_decision_env(monkeypatch, stage=stage, irq_bounds=None)
    assert _arm_decision(env).reason == "exception-stack-bounds-unavailable"

    env = _arm_decision_env(monkeypatch, stage=stage, irq_bounds=(0x1000, 0x2000))
    assert _arm_decision(env).reason == "exception-stack-outside-bounds"

    env = _arm_decision_env(monkeypatch, stage=stage, stkalign=None)
    assert _arm_decision(env).reason == "exception-alignment-unavailable"

    env = _arm_decision_env(monkeypatch, stage=stage, current=None)
    assert _arm_decision(env).reason == "scheduler-current-tcb-unavailable"


def test_arm_decision_refuses_unreadable_mainline_registers(monkeypatch):
    """Armv8-M Mainline PSPLIM must be readable before the stage is seeded."""
    env = _arm_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-before-update"),
        psplim=None,
    )

    decision = _arm_decision(env, isa="armv8-m.mainline")

    assert decision is not None and decision.seed is None
    assert decision.reason == "live-registers-unavailable"
    assert "PSPLIM" in decision.message


def test_arm_decision_refuses_a_runtime_stage_without_an_owner(monkeypatch):
    """An unresolved vTaskSwitchContext stage cannot name the active task."""
    env = _arm_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-runtime-pending"),
        runtime_stage="scheduler-stage-ambiguous:vTaskSwitchContext",
    )

    decision = _arm_decision(env)

    assert decision is not None and decision.seed is None
    assert decision.reason == "scheduler-stage-ambiguous:vTaskSwitchContext"
    assert "does not prove" in decision.message


def test_arm_decision_reports_an_inconsistent_stage_seed(monkeypatch):
    """A visible stage whose saved context disagrees is a refusal."""
    env = _arm_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-before-update"),
        seed="seed-context-mismatch",
    )

    decision = _arm_decision(env)

    assert decision is not None and decision.seed is None
    assert decision.reason == "seed-context-mismatch"
    assert "do not form one task's consistent seed" in decision.message


def test_arm_decision_returns_the_verified_stage_seed(monkeypatch):
    """A consistent stage keeps its seed, evidence, fault and handler frame."""
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})
    fault = SimpleNamespace()
    outcome = SimpleNamespace(seed=seed, evidence="stage=switch", fault=fault)
    env = _arm_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-before-update"),
        seed=outcome,
    )

    decision = _arm_decision(env)

    assert decision is not None
    assert decision.seed is seed
    assert decision.message == "stage=switch"
    assert decision.fault is fault
    assert decision.handler == "handler"


def _trap_span(
    *, entry=0x1004, exit_end=0x1100, refused=lambda _pc: None, layout_offset=16
):
    return SimpleNamespace(
        entry=entry,
        exit_end=exit_end,
        refused_reason=refused,
        layout=SimpleNamespace(mstatus_offset=layout_offset),
    )


def _trap_setup(seed, *, fault=None):
    exception = StackSegment(
        ident="exception:7",
        owner="M-mode trap",
        low=0x2000,
        high=0x3000,
        source="linker",
        stack="main",
        kind="exception",
    )
    return SimpleNamespace(
        seed=seed,
        fault=fault,
        exception_segment=exception,
        exception_detector=None,
        exception_hook=None,
        exception_guard=None,
        stkalign=True,
    )


def _riscv_handler_env(monkeypatch, **env):
    """Wire the RISC-V handler preparation's leaf dependencies."""
    values = {
        "span": _trap_span(),
        "isr_bounds": (0x2000, 0x3000),
        "snapshot": (_riscv_snap(sp=0x2100), "ok"),
        "running": True,
        "current": 0x4000,
        "setup": None,
    }
    values.update(env)
    monkeypatch.setattr(
        unwind_context, "analyze_riscv_trap_profile", lambda _elf: values["span"]
    )
    monkeypatch.setattr(
        unwind_context, "riscv_isr_stack_bounds", lambda _elf: values["isr_bounds"]
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda *, xlen: values["snapshot"] if xlen in (32, 64) else (None, "bad-xlen"),
    )
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: values["running"])
    monkeypatch.setattr(
        unwind_context, "current_tcb_address", lambda: values["current"]
    )
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "read_uint_at", lambda *_a, **_kw: 0x2080)
    monkeypatch.setattr(unwind_context, "target_exit_pc", lambda _elf: 0x1300)
    monkeypatch.setattr(
        unwind_context,
        "prepare_riscv_handler_unwind",
        lambda *_args, **_kwargs: values["setup"],
    )
    return values


def _riscv_ctx(*, live_owner=True, trap_top_override=None, metadata=None):
    return _ctx(
        live_owner=live_owner,
        trap_top_override=trap_top_override,
        metadata=metadata if metadata is not None else SimpleNamespace(elf=object()),
    )


def test_riscv_handler_keeps_a_saved_task_on_its_own_stack(monkeypatch):
    """A saved (not live) task needs no exception-stack transition."""
    _riscv_handler_env(monkeypatch)
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    setup = unwind_context._prepare_riscv_handler(
        _riscv_ctx(live_owner=False), seed, None, scheduler_note=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is seed
    assert setup.segments is None


def test_riscv_handler_keeps_a_scheduler_stage_on_the_process_stack(monkeypatch):
    """A scheduler-note seed already names the active task's own stack."""
    _riscv_handler_env(monkeypatch)
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    setup = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note="stage=switch-before-update"
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.segments is not None
    assert setup.current_segment == "task:0x4000"
    assert setup.scheduler_handler is None


def test_riscv_handler_ignores_a_frame_outside_the_trap_span(monkeypatch):
    """A process-stack frame at an ordinary PC keeps the default setup."""
    _riscv_handler_env(
        monkeypatch, span=_trap_span(entry=0x9000, exit_end=0x9100), isr_bounds=None
    )
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    setup = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.segments is not None
    assert setup.current_segment == "task:0x4000"


def test_riscv_handler_requires_the_trap_profile_for_an_isr_frame(monkeypatch):
    """An ISR-stack frame without a verified trap profile refuses."""
    _riscv_handler_env(monkeypatch, span=None)
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "exception-model-unverified"


def test_riscv_handler_ignores_an_unreadable_trap_profile_off_the_isr_stack(
    monkeypatch,
):
    """Without ISR-stack evidence a missing profile is not a trap frame."""
    _riscv_handler_env(monkeypatch, span=None, isr_bounds=(0x4000, 0x5000))
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    setup = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.segments is not None


def test_riscv_handler_requires_live_csrs(monkeypatch):
    """A trap frame needs readable M-mode CSRs to prove its ownership."""
    _riscv_handler_env(monkeypatch, snapshot=(None, "exception-registers-unavailable"))
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "exception-registers-unavailable"


def test_riscv_handler_refuses_a_stopped_scheduler(monkeypatch):
    """No trap handler can be active before the scheduler starts."""
    _riscv_handler_env(monkeypatch, running=False)
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "scheduler-not-running"


def test_riscv_handler_requires_a_current_tcb(monkeypatch):
    """Without pxCurrentTCB the interrupted frame cannot be located."""
    _riscv_handler_env(monkeypatch, current=None)
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "scheduler-current-tcb-unavailable"


def test_riscv_handler_reports_an_unproven_trap_frame(monkeypatch):
    """A refused trap-frame analysis stops with its own reason."""
    _riscv_handler_env(monkeypatch, setup=("exception-frame-unproven", "no frame"))
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "exception-frame-unproven"


def test_riscv_handler_refuses_an_unproven_ecall_transition(monkeypatch):
    """An ECALL trap is only a scheduler transition when a stage proves it."""
    _riscv_handler_env(
        monkeypatch,
        snapshot=(_riscv_snap(sp=0x2100, mcause=11), "ok"),
        setup=_trap_setup(SeedFrame(0x1004, 0x2100, {13: 0x2100})),
    )
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "scheduler-transition-unproven"


def test_riscv_handler_refuses_a_foreign_current_tcb(monkeypatch):
    """A trap frame owned by another TCB never becomes this task's frames."""
    _riscv_handler_env(
        monkeypatch, current=0x9000, setup=_trap_setup(SeedFrame(0, 0, {}))
    )
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    report = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "exception-task-context-conflict"


def test_riscv_handler_builds_the_exception_stack_for_its_own_frame(monkeypatch):
    """An interrupted frame's own task becomes the exception-stack owner."""
    trap_seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})
    _riscv_handler_env(monkeypatch, current=0x4000, setup=_trap_setup(trap_seed))
    seed = SeedFrame(0x1004, 0x2100, {13: 0x2100})

    setup = unwind_context._prepare_riscv_handler(
        _riscv_ctx(), seed, None, scheduler_note=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is trap_seed
    assert setup.current_segment == "exception:7"
    assert [segment.kind for segment in setup.segments or ()] == ["task", "exception"]


def test_riscv_handler_uses_the_trap_top_override(monkeypatch):
    """A resolved ISR owner supplies its own trap-frame stack top."""
    captured: dict[str, Any] = {}
    trap_seed = SeedFrame(0x1004, 0x2090, {13: 0x2090})
    _riscv_handler_env(monkeypatch, setup=_trap_setup(trap_seed))

    def prepare(*_args, **kwargs):
        captured.update(kwargs)
        return _trap_setup(trap_seed)

    monkeypatch.setattr(unwind_context, "prepare_riscv_handler_unwind", prepare)
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    setup = unwind_context._prepare_riscv_handler(
        _riscv_ctx(trap_top_override=0x2090), seed, None, scheduler_note=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is trap_seed
    resolved = captured["task_frame_resolver"](None)
    assert resolved == 0x2090


def test_riscv_handler_reads_the_trap_top_from_the_current_tcb(monkeypatch):
    """Without an override the TCB's saved stack pointer is the frame top."""
    captured: dict[str, Any] = {}
    trap_seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    def prepare(*_args, **kwargs):
        captured.update(kwargs)
        return _trap_setup(trap_seed)

    _riscv_handler_env(monkeypatch)
    monkeypatch.setattr(unwind_context, "prepare_riscv_handler_unwind", prepare)
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})

    unwind_context._prepare_riscv_handler(_riscv_ctx(), seed, None, scheduler_note=None)

    assert captured["task_frame_resolver"](None) == 0x2080

    monkeypatch.setattr(unwind_context, "read_uint_at", lambda *_a, **_kw: None)
    assert captured["task_frame_resolver"](None) == "exception-frame-unreadable"


def test_prepare_handler_setup_dispatches_by_family(monkeypatch):
    """Each family keeps its own handler preparation, others stay default."""
    arm_seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})
    monkeypatch.setattr(
        unwind_context, "_prepare_arm_handler", lambda *_args: "arm-handler"
    )
    monkeypatch.setattr(
        unwind_context, "_prepare_riscv_handler", lambda *_a, **_kw: "riscv-handler"
    )
    arm = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    riscv = _riscv_selection()
    other = StackContextSelection(None, "unknown", None, "unported")

    def ctx_for(selection):
        return _ctx(selection=selection, live_owner=True)

    assert (
        unwind_context.prepare_handler_setup(
            ctx_for(arm), arm_seed, None, scheduler_note=None
        )
        == "arm-handler"
    )
    assert (
        unwind_context.prepare_handler_setup(
            ctx_for(riscv), arm_seed, None, scheduler_note=None
        )
        == "riscv-handler"
    )
    default = unwind_context.prepare_handler_setup(
        ctx_for(other), arm_seed, None, scheduler_note=None
    )
    assert isinstance(default, HandlerSetup)
    assert default.seed is arm_seed
    assert default.segments is None


def test_riscv_decision_uses_the_elf_entry_evidence(monkeypatch):
    """The stage helpers receive an exact-entry predicate over the ELF."""
    captured: list[bool] = []

    def runtime_stage(*_args, **kwargs):
        captured.append(kwargs["is_entry"](0x3000))
        captured.append(kwargs["is_entry"](0x3010))
        return SimpleNamespace(name="restore-sp-loaded", seed="saved")

    outcome = SimpleNamespace(
        seed=SeedFrame(0x1004, 0x2080, {13: 0x2080}), evidence="stage", fault=None
    )
    _riscv_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-runtime-pending", seed="saved"),
        runtime_stage=None,
        seed=outcome,
    )
    monkeypatch.setattr(
        unwind_context, "resolve_riscv_switch_runtime_stage", runtime_stage
    )
    elf = cast(
        Any,
        SimpleNamespace(
            function_containing=lambda pc: (
                SimpleNamespace(start=0x3000) if pc == 0x3000 else None
            )
        ),
    )
    task = FreeRtosTask(
        name="worker", address=0x4000, top_of_stack=0x2080, stack_base=0x2000
    )

    unwind_context._riscv_scheduler_live_decision(
        elf, object(), task, 0x2000, 0x2200, isa="riscv32"
    )

    assert captured == [True, False]


def test_live_seed_survives_an_unreadable_selected_thread(monkeypatch):
    """A GDB thread read failure leaves the core index unknown."""
    _riscv_handler_env(monkeypatch)
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})
    monkeypatch.setattr(
        unwind_context, "_live_seed_detail", lambda *_args: (seed, "ok")
    )
    monkeypatch.setattr(
        unwind_context, "_riscv_scheduler_live_decision", lambda *_a, **_kw: None
    )
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(
            error=RuntimeError,
            selected_thread=lambda: (_ for _ in ()).throw(RuntimeError("no thread")),
        ),
    )

    resolved = unwind_context._resolve_live_seed(_riscv_ctx(live_owner=True))

    assert resolved == (seed, None, None, None)


def test_live_seed_takes_the_riscv_scheduler_decision(monkeypatch):
    """A verified RISC-V stage supplies the seed, note and handler."""
    seed = SeedFrame(0x6004, 0x2080, {13: 0x2080})
    fault = SimpleNamespace()
    handler = cast(Any, "handler")
    decision = unwind_context._SchedulerDecision(
        seed=seed,
        message="stage=restore-sp-popped",
        fault=cast(Any, fault),
        handler=handler,
    )
    monkeypatch.setattr(unwind_context, "gdb", None)
    monkeypatch.setattr(
        unwind_context, "_riscv_scheduler_live_decision", lambda *_a, **_kw: decision
    )

    resolved = unwind_context._resolve_live_seed(_riscv_ctx(live_owner=True))

    assert resolved == (seed, "stage=restore-sp-popped", fault, handler)


def test_live_seed_requires_mainline_extension_registers(monkeypatch):
    """Armv8-M Mainline seeds need both PSPLIM and CONTROL."""
    _riscv_handler_env(monkeypatch)
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080}, source="current")
    monkeypatch.setattr(unwind_context, "gdb", None)
    monkeypatch.setattr(
        unwind_context, "_live_seed_detail", lambda *_args: (seed, "ok")
    )
    monkeypatch.setattr(unwind_context, "read_armv8m_regs", lambda _gdb: (None, 2))
    selection = StackContextSelection(
        "armv8-m.mainline", "arm", ARMV8M_MAINLINE_INTEGER, "ok"
    )

    report = unwind_context._resolve_live_seed(
        _ctx(selection=selection, live_owner=True)
    )

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "live-registers-unavailable"
    assert "PSPLIM" in report.messages[0]


def test_saved_seed_requires_a_verified_profile():
    """Without a save profile the saved path refuses with its reason."""
    selection = StackContextSelection("armv7-m", "arm", None, "unverified-port")
    ctx = _ctx(selection=selection, live_owner=False)

    report = unwind_context.resolve_target_seed(ctx)

    assert isinstance(report, BacktraceReport)
    assert report.complete is False
    assert report.stop_reason == "unverified-port"
    assert report.source == "saved"


def test_arm_decision_seeds_a_mainline_stage_with_readable_registers(monkeypatch):
    """A readable PSPLIM lets an Armv8-M Mainline stage seed normally."""
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})
    outcome = SimpleNamespace(seed=seed, evidence="stage=switch", fault=None)
    env = _arm_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-before-update"),
        seed=outcome,
        psplim=0x2000,
    )

    decision = _arm_decision(env, isa="armv8-m.mainline")

    assert decision is not None
    assert decision.seed is seed
    assert decision.message == "stage=switch"
    assert decision.handler == "handler"


def test_current_tcb_address_reads_selected_smp_core_and_explicit_core(monkeypatch):
    """SMP images read pxCurrentTCBs[] for the selected or explicit core."""

    class _Array:
        def __init__(self, values):
            self.values = values

        def __getitem__(self, index):
            if index < 0 or index >= len(self.values):
                raise IndexError(index)
            return self.values[index]

    array = _Array([0xA000, 0xB000])
    identifiers: dict[str, Any] = {"pxCurrentTCBs": array}
    monkeypatch.setattr(unwind_context, "eval_identifier", identifiers.get)
    monkeypatch.setattr(unwind_context, "read_int", lambda value: value)
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(selected_thread=lambda: SimpleNamespace(num=2)),
    )
    assert unwind_context.current_tcb_address() == 0xB000
    assert unwind_context.current_tcb_address(0) == 0xA000
    assert unwind_context.current_tcb_address(1) == 0xB000
    assert unwind_context.current_tcb_address(2) is None

    identifiers["pxCurrentTCB"] = 0xC000
    identifiers["pxCurrentTCBs"] = "pxCurrentTCBs"
    assert unwind_context.current_tcb_address() == 0xC000
    del identifiers["pxCurrentTCBs"]
    assert unwind_context.current_tcb_address() == 0xC000


def test_arm_scheduler_decision_forwards_core_id_to_msp_bounds(monkeypatch):
    """A non-zero selected core forwards its id into MSP bound resolution."""
    seed = SeedFrame(0x1004, 0x2080, {13: 0x2080})
    outcome = SimpleNamespace(seed=seed, evidence="stage=switch", fault=None)
    env = _arm_decision_env(
        monkeypatch,
        stage=SimpleNamespace(name="switch-before-update"),
        seed=outcome,
        psplim=0x2000,
    )
    captured: dict[str, Any] = {}

    def bounds(**kwargs):
        captured.update(kwargs)
        return env["irq_bounds"]

    monkeypatch.setattr(unwind_context, "_irq_stack_bounds", bounds)
    monkeypatch.setattr(unwind_context, "_DEFAULT_IRQ_STACK_BOUNDS", bounds)
    monkeypatch.setattr(
        unwind_context,
        "current_tcb_address",
        lambda core_id=None: 0x4000 if core_id == 1 else 0x5000,
    )
    elf = cast(
        Any,
        SimpleNamespace(function_containing=lambda _pc: SimpleNamespace(name="x")),
    )
    task = FreeRtosTask(
        name="worker", address=0x4000, top_of_stack=0x2080, stack_base=0x2000
    )
    decision = unwind_context._scheduler_live_decision(
        elf,
        object(),
        task,
        0x2000,
        0x2200,
        isa="armv8-m.mainline",
        metadata=None,
        core_id=1,
    )
    assert decision is not None and decision.seed is seed
    assert captured["core_id"] == 1


def test_prepare_arm_handler_forwards_core_id_to_msp_resolver(monkeypatch):
    """Handler-mode MSP resolution receives the task's selected core."""
    from dataclasses import replace

    captured: dict[str, Any] = {}
    seed = SeedFrame(
        0x1004,
        0x203FFFD0,
        {13: 0x203FFFD0, 14: 0xFFFFFFFD},
        source="current",
        process_sp=0x20004000,
        exception_number=24,
    )

    def detail(**kwargs):
        captured.update(kwargs)
        return (0x203FC000, 0x20400000, "linker:test")

    def prepare(_seed, _isa, **kwargs):
        kwargs["irq_stack_bounds"]()
        return ("exception-stack-bounds-unavailable", "stop")

    monkeypatch.setattr(unwind_context, "resolve_arm_irq_stack_bounds_detail", detail)
    monkeypatch.setattr(unwind_context, "prepare_arm_handler_unwind", prepare)
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    ctx = replace(_ctx(live_owner=True), current_core=1)
    report = unwind_context._prepare_arm_handler(ctx, seed, None)
    assert isinstance(report, BacktraceReport)
    assert captured["core_id"] == 1
    assert captured["live_msp"] == seed.sp


def test_live_core_one_uses_its_own_scheduler_context(monkeypatch):
    """A live stop on selected core 1 reads pxCurrentTCBs[1] and CPU1 bounds."""
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", smp=True)
    monkeypatch.setattr(bridge, "current_tasks", lambda _layout: [(1, task.address)])
    _patch_gdb_read(
        monkeypatch,
        "gdb",
        SimpleNamespace(
            selected_thread=lambda: SimpleNamespace(num=2),
            error=RuntimeError,
        ),
    )
    monkeypatch.setattr(
        unwind_context,
        "unwind_metadata",
        lambda _adapter: SimpleNamespace(elf=object()),
    )
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda *_args: pytest.fail("generic live seed must not run"),
    )
    monkeypatch.setattr(
        unwind_context,
        "_scheduler_live_decision",
        lambda *_a, **kwargs: (
            seen.update(kwargs)
            or unwind_context._SchedulerDecision(
                reason="scheduler-stage-ambiguous:vTaskSwitchContext",
                message="unproven",
            )
        ),
    )
    seen: dict[str, Any] = {}
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == "scheduler-stage-ambiguous:vTaskSwitchContext"
    assert seen["core_id"] == 1
    assert report.source == "current"


# ---------------------------------------------------------------------------
# MPU v2 dual-segment and syscall-exit bridge orchestration
# ---------------------------------------------------------------------------

from freertos.backtrace.unwind import MpuSyscallContext  # noqa: E402

_MPU_SYSCALL = MpuSyscallContext(
    syscall_low=0x30004000,
    syscall_high=0x30004200,
    pul_task_stack=0x2100,
    entry_lr=0x10001235,
    entry_psplim=0x2000,
    has_padding=False,
)


def _mpu_target_context(monkeypatch, *, syscall=_MPU_SYSCALL):
    adapter, task = _session(monkeypatch, isa="armv8-m.mainline", mpu=True)
    selection = adapter._context_selection()
    ctx = unwind_context.TargetContext(
        adapter=adapter,
        value=object(),
        task=task,
        target="worker",
        selection=selection,
        low=0x2000,
        high=0x2200,
        bounds="recorded",
        current_core=None,
        metadata=None,
        max_depth=8,
        syscall=syscall,
    )
    return ctx, adapter, task


def test_mpu_process_segments_and_bridge_hooks(monkeypatch):
    ctx, _adapter, _task = _mpu_target_context(monkeypatch)
    assert [seg.ident for seg in ctx.process_segments()] == [
        "task:0x4000",
        "task-syscall",
    ]
    no_syscall = replace(ctx, syscall=replace(_MPU_SYSCALL, pul_task_stack=0))
    assert [seg.ident for seg in no_syscall.process_segments()] == ["task:0x4000"]
    none_syscall = replace(ctx, syscall=None)
    assert [seg.ident for seg in none_syscall.process_segments()] == ["task:0x4000"]

    base_detector = lambda pc: pc == 0x1234  # noqa: E731
    base_hook = lambda _ctx: None  # noqa: E731
    assert unwind_context._bridge_hooks(
        none_syscall,
        SeedFrame(0x1004, 0x2000, {}),
        ctx.process_segments(),
        base_detector,
        base_hook,
    ) == (base_detector, base_hook)
    assert unwind_context._bridge_hooks(
        no_syscall,
        SeedFrame(0x1004, 0x2000, {}),
        ctx.process_segments(),
        base_detector,
        base_hook,
    ) == (base_detector, base_hook)
    inactive_seed = SeedFrame(0x1004, 0x1000, {})
    assert unwind_context._bridge_hooks(
        ctx,
        inactive_seed,
        ctx.process_segments(),
        base_detector,
        base_hook,
    ) == (base_detector, base_hook)

    missing = unwind_context._bridge_hooks(
        ctx,
        SeedFrame(0x1004, 0x300040A0, {13: 0x300040A0}),
        ctx.process_segments(),
    )
    assert isinstance(missing, BacktraceReport)
    assert missing.stop_reason == "syscall-bridge-symbol-missing"

    class _Elf:
        def symbol_address(self, name):
            return 0x10002001 if name == "vRequestSystemCallExit" else None

        def is_code(self, address):
            return address == 0x10001234

    elf = _Elf()
    ctx_with_metadata = replace(ctx, metadata=SimpleNamespace(elf=elf, arch="arm"))
    bridged = unwind_context._bridge_hooks(
        ctx_with_metadata,
        SeedFrame(0x1004, 0x300040A0, {13: 0x300040A0}),
        ctx.process_segments(),
        base_detector,
        base_hook,
    )
    assert isinstance(bridged, tuple)
    detector, hook = bridged
    detector_fn: Any = detector
    assert detector_fn(0x1234) is True
    assert detector_fn(0x10002001) is True
    assert hook is not None and callable(hook)


def test_mpu_prepare_arm_handler_process_and_handler_syscall_paths(monkeypatch):
    ctx, _adapter, _task = _mpu_target_context(monkeypatch)
    seed = SeedFrame(
        0x1004,
        0x300040A0,
        {13: 0x300040A0},
        source="current",
    )
    # Process-mode setup with active syscall and no metadata (missing symbol).
    report = unwind_context._prepare_arm_handler(
        replace(ctx, metadata=None), seed, None
    )
    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "syscall-bridge-symbol-missing"

    class _Elf:
        def __init__(self, exit_symbol):
            self.exit_symbol = exit_symbol

        def symbol_address(self, name):
            return self.exit_symbol if name == "vRequestSystemCallExit" else None

        def is_code(self, address):
            return address == 0x10001234

    metadata = SimpleNamespace(elf=_Elf(0x10002001), arch="arm")
    setup = unwind_context._prepare_arm_handler(
        replace(ctx, metadata=metadata), seed, None
    )
    assert isinstance(setup, HandlerSetup)
    assert [segment.ident for segment in setup.segments or ()] == [
        "task:0x4000",
        "task-syscall",
    ]
    assert setup.current_segment == "task-syscall"
    assert callable(setup.detector) and callable(setup.hook)
    assert setup.detector(0x10002001) is True

    # Handler-mode setup with active syscall and missing exit symbol.
    handler_seed = SeedFrame(
        0x1004,
        0x203FFFD0,
        {13: 0x203FFFD0, 14: 0xFFFFFFFD},
        source="current",
        process_sp=0x30004080,
        exception_number=24,
    )
    monkeypatch.setattr(unwind_context, "scheduler_running", lambda: True)
    monkeypatch.setattr(
        unwind_context, "_irq_stack_bounds", lambda: (0x203FC000, 0x20400000)
    )
    monkeypatch.setattr(unwind_context, "_external_exception_limit", lambda: 47)
    monkeypatch.setattr(unwind_context, "_ccr_stkalign", lambda: True)
    monkeypatch.setattr(unwind_context, "_vector_entry", lambda _n: None)
    missing_handler = unwind_context._prepare_arm_handler(
        replace(ctx, metadata=None), handler_seed, None
    )
    assert isinstance(missing_handler, BacktraceReport)
    assert missing_handler.stop_reason == "syscall-bridge-symbol-missing"

    no_exit = replace(ctx, metadata=SimpleNamespace(elf=_Elf(None), arch="arm"))
    missing_handler2 = unwind_context._prepare_arm_handler(no_exit, handler_seed, None)
    assert isinstance(missing_handler2, BacktraceReport)
    assert missing_handler2.stop_reason == "syscall-bridge-symbol-missing"

    handler_setup = unwind_context._prepare_arm_handler(
        replace(ctx, metadata=metadata), handler_seed, None
    )
    assert isinstance(handler_setup, HandlerSetup)
    assert [segment.ident for segment in handler_setup.segments or ()] == [
        "task:0x4000",
        "task-syscall",
        "exception:24",
    ]
    assert handler_setup.current_segment == "exception:24"
    assert callable(handler_setup.hook)


def test_mpu_resolve_saved_seed_uses_syscall_bounds_and_validates_metadata(
    monkeypatch,
):
    syscall = MpuSyscallContext(
        syscall_low=0x30004000,
        syscall_high=0x30004200,
        pul_task_stack=0x2100,
        entry_lr=0x10001235,
        entry_psplim=0x2000,
        has_padding=False,
    )
    ctx, _adapter, task = _mpu_target_context(monkeypatch, syscall=syscall)
    task.top_of_stack = 0x2080
    monkeypatch.setattr(
        unwind_context, "saved_context_bounds", lambda *_args: (0x1F00, 0x2100)
    )
    memory = _WordMemory()
    memory[0x2070] = 0x30004080
    memory[0x2074] = 0x30004000
    monkeypatch.setattr(unwind_context, "read_bytes", memory.read)
    seen: dict[str, Any] = {}

    def _decode(_context, _top, _read, **kwargs):
        seen.update(kwargs)
        return SeedFrame(
            0x1004,
            kwargs["stack_low"] + 0xA0,
            {13: kwargs["stack_low"] + 0xA0},
        ), "ok"

    monkeypatch.setattr(unwind_context, "decode_backtrace_context", _decode)
    seed = unwind_context._resolve_saved_seed(ctx)
    assert isinstance(seed, SeedFrame)
    assert seen["stack_low"] == 0x30004000
    assert seen["stack_high"] == 0x30004200

    # Invalid syscall entry PSPLIM stops with the metadata validation reason.
    memory[0x2074] = 0x30003F00
    report = unwind_context._resolve_saved_seed(ctx)
    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "unsupported-extension-context"

    # Raw PSP outside the syscall buffer falls back to the task stack bounds.
    memory[0x2070] = 0x2100
    memory[0x2074] = 0x2000
    seen.clear()
    seed2 = unwind_context._resolve_saved_seed(ctx)
    assert isinstance(seed2, SeedFrame)
    assert seen["stack_low"] == 0x2000
    assert seen["stack_high"] == 0x2200

    # Unreadable raw PSP read still keeps task bounds and decodes.
    monkeypatch.setattr(unwind_context, "read_bytes", lambda *_a: None)
    seen.clear()
    seed3 = unwind_context._resolve_saved_seed(ctx)
    assert isinstance(seed3, SeedFrame)
    assert seen["stack_low"] == 0x2000
