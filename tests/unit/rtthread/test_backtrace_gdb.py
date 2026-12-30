"""RT-Thread orchestration rejects unverified ports and missing bounds."""

from dataclasses import replace
from types import SimpleNamespace
from typing import cast

import pytest

import rtthread.backtrace.unwind_context as unwind_context
import rtthread.backtrace.unwind_gdb as bridge
from core.backtrace.scheduler_seed import SchedulerSeed
from core.backtrace.unwind import SeedFrame, UnwindFrame, UnwindMetadata, UnwindResult
from core.backtrace.unwind_cfi import CfiTable
from core.backtrace.unwind_gdb import HandlerSetup, SchedulerHandlerContext
from core.elf import ElfImage
from core.object_ref import ObjectResolution
from core.presentation import BacktraceReport
from core.stack_frame_parser import StackContextSelection
from rtthread.adapter import Thread
from rtthread.backtrace.arm_scheduler_switch import ARM_SCHEDULER_SYMBOLS
from rtthread.backtrace.unwind import (
    ARMV7EM_FPU,
    ARMV7EM_INTEGER,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    RISCV32_INTEGER,
    RISCV64_INTEGER,
)
from rtthread.layout import RT_THREAD_STACK_FILL


@pytest.mark.parametrize(
    "isa,context",
    [
        ("armv8-m.mainline", ARMV8M_MAINLINE_INTEGER),
        ("riscv32", RISCV32_INTEGER),
    ],
)
def test_unverified_context_never_reads_target_stack(monkeypatch, isa, context):
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda *_args, **_kwargs: Thread(name="worker", address=0x4000),
    )
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection(
            isa,
            "riscv" if isa.startswith("riscv") else "arm",
            replace(context, validation="file-only"),
            "unverified-port",
        ),
    )
    _patch_gdb_read(
        monkeypatch, "read_bytes", lambda *_args: pytest.fail("unverified context read")
    )
    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")
    assert report.architecture == isa and report.stop_reason == "unverified-port"
    assert report.frames == [] and not report.complete


@pytest.mark.parametrize("base,size", [(0, 1024), (0x2000, 0)])
def test_verified_port_still_needs_task_bounds(monkeypatch, base, size):
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda *_args, **_kwargs: Thread(
            name="worker", address=0x4000, stack_addr=base, stack_size=size
        ),
    )
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok"),
    )
    _patch_gdb_read(
        monkeypatch, "read_bytes", lambda *_args: pytest.fail("unbounded read")
    )
    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")
    assert report.stop_reason == "stack-bounds-unavailable"
    assert report.frames == [] and not report.complete


def _patch_gdb_read(monkeypatch, name, value):
    monkeypatch.setattr(bridge, name, value)
    monkeypatch.setattr(unwind_context, name, value)


def test_unverified_port_selection_precedes_stack_watermark_reads(monkeypatch):
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda *_args, **_kwargs: Thread(name="worker", address=0x4000),
    )
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection("armv7-m", "arm", None, "unverified-port"),
    )
    _patch_gdb_read(
        monkeypatch, "read_bytes", lambda *_args: pytest.fail("unverified stack read")
    )
    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")
    assert report.stop_reason == "unverified-port"


def test_verified_arm_port_selection_precedes_stack_watermark_reads(monkeypatch):
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda *_args, **_kwargs: Thread(name="worker", address=0x4000),
    )
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection(
            "armv8-m.mainline", "arm", None, "unverified-port"
        ),
    )
    _patch_gdb_read(
        monkeypatch, "read_bytes", lambda *_args: pytest.fail("stack watermark read")
    )
    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")
    assert report.stop_reason == "unverified-port"


@pytest.mark.parametrize(
    "low_edge,high_edge,expected",
    [
        (bytes([RT_THREAD_STACK_FILL]) * 16, b"\0" * 16, False),
        (b"\0" * 16, bytes([RT_THREAD_STACK_FILL]) * 16, True),
        (b"\0" * 16, b"\0" * 16, None),
    ],
)
def test_stack_direction_inference_reads_only_recorded_edges(
    monkeypatch, low_edge, high_edge, expected
):
    reads = []

    def read(address, size):
        reads.append((address, size))
        return low_edge if address == 0x2000 else high_edge

    _patch_gdb_read(monkeypatch, "read_bytes", read)
    assert bridge._stack_growth(0x2000, 0x2100) is expected
    assert reads == [(0x2000, 16), (0x20F0, 16)]


def test_symbols_and_source_use_lookup_pc_without_changing_resume_pc(monkeypatch):
    thread = Thread(
        name="worker",
        address=0x4000,
        stack_addr=0x2000,
        stack_size=0x200,
        stack_grows_up=False,
    )
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(bridge, "value_to_thread", lambda *_args, **_kwargs: thread)
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok"),
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    _patch_gdb_read(monkeypatch, "eval_identifier", lambda _name: None)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (8, "little"))
    monkeypatch.setattr(
        unwind_context,
        "decode_backtrace_context",
        lambda *_args, **_kwargs: (SeedFrame(0x1004, 0x2040, {2: 0x2040}), "ok"),
    )
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda *_args, **_kwargs: UnwindResult(
            (UnwindFrame(0, 0x1004, "seed"), UnwindFrame(1, 0x1100, "cfi", 0x10FF)),
            "cfi-return-address-undefined",
            False,
            False,
            "saved",
            "cfi",
        ),
    )
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"function_{pc:x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda pc: f"source_{pc:x}")
    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")
    assert [frame.pc for frame in report.frames] == [0x1004, 0x1100]
    assert [frame.symbol for frame in report.frames] == [
        "function_1004",
        "function_10ff",
    ]
    assert [frame.source for frame in report.frames] == ["source_1004", "source_10ff"]


def test_saved_pc_setup_reset_and_live_riscv_seed(monkeypatch):
    from core.backtrace.unwind_arm import (
        arm_ccr_stkalign,
        arm_cpuid,
        arm_external_exception_limit,
        armv6m_vector_entry,
        armv7m_vector_entry,
    )
    from core.backtrace.unwind_gdb import (
        cached_unwind_metadata,
        live_seed_detail,
    )

    adapter = SimpleNamespace(version="4.0.5")
    bridge.reset_adapter(adapter)
    monkeypatch.setattr(bridge, "loaded_object_path", lambda: None)
    assert bridge._backtrace_context().reason == "port-undetermined"
    assert bridge.saved_pc_setup(adapter, False) is None
    assert bridge.saved_pc_setup(adapter, True) is None
    assert bridge._unwind_metadata(adapter) is None

    from core.elf import RISCV_CONVENTION

    regs = {name: reg for reg, name in RISCV_CONVENTION.live_registers}
    regs.update({"sp": 0x2080, "ra": 0x1004, "s0": 0x2090})
    for index in range(1, 12):
        regs[f"s{index}"] = 0x2000 + index
    frame = SimpleNamespace(
        pc=lambda: 0x1000,
        read_register=lambda name: regs[name],
    )
    fake_gdb = SimpleNamespace(error=RuntimeError, newest_frame=lambda: frame)
    seed, reason = live_seed_detail(
        "riscv", "riscv64", root_pc=0x900, gdb_module=fake_gdb
    )
    assert reason == "ok"
    assert seed is not None and seed.pc == 0x1000 and seed.sp == 0x2080

    arm_regs = {f"r{i}": i for i in range(13)} | {
        "sp": 0x2000,
        "lr": 0x1005,
    }
    arm_frame = SimpleNamespace(
        pc=lambda: 0x1001,
        read_register=lambda name: arm_regs[name],
    )
    fake_arm_gdb = SimpleNamespace(error=RuntimeError, newest_frame=lambda: arm_frame)
    arm_seed, arm_reason = live_seed_detail(
        "arm",
        "armv7-a",
        root_pc=0x800,
        require_exception_registers=False,
        gdb_module=fake_arm_gdb,
    )
    assert arm_reason == "ok"
    assert arm_seed is not None and arm_seed.pc == 0x1000 and arm_seed.sp == 0x2000

    mem = {
        0xE000ED14: (1 << 9).to_bytes(4, "little"),
        0xE000E004: (1).to_bytes(4, "little"),
        0xE000ED00: (0x410CC200).to_bytes(4, "little"),
        0xE000ED08: (0x08000000).to_bytes(4, "little"),
        0x08000000 + 4 * 15: (0x08000101).to_bytes(4, "little"),
        4 * 15: (0x00000201).to_bytes(4, "little"),
    }

    def reader(addr: int, _size: int) -> bytes | None:
        return mem.get(addr)

    assert arm_ccr_stkalign(read=reader) is True
    assert arm_external_exception_limit(read=reader) == 79
    assert arm_cpuid(read=reader) == 0x410CC200
    assert armv6m_vector_entry(15, read=reader) == 0x200
    assert armv7m_vector_entry(15, read=reader) == 0x08000100
    adapter = SimpleNamespace()
    assert cached_unwind_metadata(adapter, path_reader=lambda: None) is None


def _arm_current(monkeypatch, *, pending=0, exception=24, psp=0x2080):
    thread = Thread(
        name="worker",
        address=0x4000,
        entry=0x1200,
        stack_addr=0x2000,
        stack_size=0x400,
        stack_grows_up=False,
    )
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(bridge, "value_to_thread", lambda *_args, **_kwargs: thread)
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok"),
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: 0x4000)
    _patch_gdb_read(monkeypatch, "value_address", lambda value: value)
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: pending if name == "rt_thread_switch_interrupt_flag" else None,
    )
    _patch_gdb_read(monkeypatch, "read_int", lambda value: value)
    seed = SeedFrame(
        0x1100,
        0x3080,
        {13: 0x3080, 14: 0xFFFFFFFD},
        source="current",
        process_sp=psp,
        exception_number=exception,
    )
    monkeypatch.setattr(
        unwind_context, "_live_seed_detail", lambda *_args: (seed, "ok")
    )
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: None)
    symbols = {"__StackLimit": 0x3000, "__StackTop": 0x3400}
    words = {0xE000ED08: 0x1000, 0xE000E004: 0, 0xE000ED14: 1 << 9, 0x1060: 0x1101}
    _patch_gdb_read(monkeypatch, "linker_symbol_address", symbols.get)
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        lambda address, size: words.get(address, 0).to_bytes(size, "little"),
    )
    return SimpleNamespace(layout=object())


@pytest.mark.parametrize(
    "pending,reason",
    [(None, "scheduler-state-unavailable"), (1, "scheduler-profile-unverified")],
)
def test_pending_arm_switch_cannot_select_a_task_seed(monkeypatch, pending, reason):
    adapter = _arm_current(monkeypatch, pending=pending)
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda *_args: pytest.fail("unstable owner read"),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == reason and report.frames == []


@pytest.mark.parametrize(
    "exception,psp,reason",
    [
        (24, 0x2500, "exception-task-context-conflict"),
        (1, 0x2080, "exception-number-invalid"),
        (14, 0x2080, "scheduler-transition-unproven"),
    ],
)
def test_arm_irq_ownership_and_exception_policy_precede_unwinding(
    monkeypatch, exception, psp, reason
):
    adapter = _arm_current(monkeypatch, exception=exception, psp=psp)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda *_args, **_kwargs: pytest.fail("unproven exception unwind"),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.stop_reason == reason and report.frames == []


def test_arm_irq_supplies_shared_segments_hooks_and_vector_entry_proof(monkeypatch):
    adapter = _arm_current(monkeypatch)
    seen = {}

    def unwind(seed, metadata, **kwargs):
        assert metadata is None and seed.at_exception_entry
        seen.update(kwargs)
        return UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "max-depth",
            False,
            True,
            "current",
            "seed",
        )

    monkeypatch.setattr(bridge, "unwind_chain", unwind)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    report = bridge.backtrace(adapter, "worker")
    assert report.truncated and seen["current_segment"] == "exception:24"
    assert [
        (segment.kind, segment.low, segment.high) for segment in seen["segments"]
    ] == [
        ("task", 0x2000, 0x2400),
        ("exception", 0x3000, 0x3400),
    ]
    assert seen["exception_detector"](0xFFFFFFFD)
    assert callable(seen["exception_hook"]) and callable(seen["exception_guard"])
    assert seen["stkalign"] is True


def test_arm_systick_tick_is_admitted_as_a_proven_periodic_interrupt(monkeypatch):
    adapter = _arm_current(monkeypatch, exception=15)
    seen = {}

    def unwind(seed, _metadata, **kwargs):
        seen.update(kwargs)
        return UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "max-depth",
            False,
            True,
            "current",
            "seed",
        )

    monkeypatch.setattr(bridge, "unwind_chain", unwind)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    report = bridge.backtrace(adapter, "worker")
    assert report.truncated and seen["current_segment"] == "exception:15"
    assert callable(seen["exception_guard"])
    assert seen["exception_guard"](15, 0x1000) is None
    assert seen["exception_guard"](11, 0x1000) == "scheduler-transition-unproven"
    assert seen["exception_guard"](4, 0x1000) == "exception-frame-type-unproven"


@pytest.mark.parametrize(
    "control,psplim,tz,reason",
    [
        (2, 0, 0, "ok"),
        (6, 0, 0, "unsupported-extension-context"),
        (3, 0, 0, "unsupported-extension-context"),
        (2, 0x2000, 0, "unsupported-extension-context"),
        (2, 0, 1, "unsupported-extension-context"),
        (2, 0, None, "port-configuration-unavailable"),
    ],
)
def test_armv8m_current_seed_requires_integer_single_security_context(
    monkeypatch, control, psplim, tz, reason
):
    seed = SeedFrame(0x1000, 0x2080, {13: 0x2080}, source="current", process_sp=0x2080)
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kwargs: (seed, "ok")
    )
    frame = SimpleNamespace(
        read_register=lambda name: {"control": control, "psplim": psplim}[name]
    )
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(newest_frame=lambda: frame, error=RuntimeError),
    )
    _patch_gdb_read(monkeypatch, "eval_identifier", lambda name: name)
    _patch_gdb_read(monkeypatch, "read_int", lambda _value: tz)
    result, actual = unwind_context._live_seed_detail("arm", "armv8-m.mainline", None)
    assert actual == reason
    assert (result is not None) == (reason == "ok")


@pytest.mark.parametrize(
    "control,reason",
    [
        (2, "ok"),
        (6, "ok"),
        (14, "ok"),
        (3, "unsupported-extension-context"),
        (10, "unsupported-extension-context"),
        (16, "unsupported-extension-context"),
    ],
)
def test_armv8m_current_seed_admits_active_fpu_control_bits_when_fpu_enabled(
    monkeypatch, control, reason
):
    seed = SeedFrame(0x1000, 0x2080, {13: 0x2080}, source="current", process_sp=0x2080)
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kwargs: (seed, "ok")
    )
    frame = SimpleNamespace(
        read_register=lambda name: {"control": control, "psplim": 0}[name]
    )
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(newest_frame=lambda: frame, error=RuntimeError),
    )
    _patch_gdb_read(monkeypatch, "eval_identifier", lambda name: name)
    _patch_gdb_read(monkeypatch, "read_int", lambda _value: 0)
    result, actual = unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", None, 0x2000, 0x2100, True
    )
    assert actual == reason
    assert (result is not None) == (reason == "ok")


@pytest.mark.parametrize(
    "exc,sp,psp,psplim,reason",
    [
        (0, 0x2080, 0x2080, 0x2000, "ok"),
        (0, 0x2080, 0x2080, 0x2080, "ok"),
        (0, 0x2080, 0x2080, 0x2004, "unsupported-extension-context"),
        (0, 0x2080, 0x2080, 0x1FF8, "unsupported-extension-context"),
        (0, 0x2080, 0x2080, 0x2088, "unsupported-extension-context"),
        (19, 0x3000, 0x2080, 0x2000, "ok"),
        (19, 0x3000, 0x2080, 0x2088, "unsupported-extension-context"),
        (19, 0x3000, 0x2080, 0x2004, "unsupported-extension-context"),
    ],
)
def test_armv8m_current_seed_admits_in_bounds_aligned_psplim(
    monkeypatch, exc, sp, psp, psplim, reason
):
    seed = SeedFrame(
        0x1000,
        sp,
        {13: sp},
        source="current",
        exception_number=exc,
        process_sp=psp,
    )
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kwargs: (seed, "ok")
    )
    frame = SimpleNamespace(
        read_register=lambda name: {"control": 2, "psplim": psplim}[name]
    )
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(newest_frame=lambda: frame, error=RuntimeError),
    )
    _patch_gdb_read(monkeypatch, "eval_identifier", lambda name: name)
    _patch_gdb_read(monkeypatch, "read_int", lambda _value: 0)
    result, actual = unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", None, 0x2000, 0x2400
    )
    assert actual == reason
    assert (result is not None) == (reason == "ok")


def test_armv8m_missing_extension_registers_refuse_the_live_seed(monkeypatch):
    seed = SeedFrame(0x1000, 0x2080, {13: 0x2080}, source="current", process_sp=0x2080)
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kwargs: (seed, "ok")
    )

    def read(_name):
        raise RuntimeError("unavailable")

    frame = SimpleNamespace(read_register=read)
    monkeypatch.setattr(
        unwind_context,
        "gdb",
        SimpleNamespace(newest_frame=lambda: frame, error=RuntimeError),
    )
    assert unwind_context._live_seed_detail("arm", "armv8-m.mainline", None) == (
        None,
        "live-registers-unavailable",
    )


class _Words(dict):
    def read(self, address: int, size: int) -> bytes | None:
        values = []
        for offset in range(0, size, 4):
            value = self.get(address + offset)
            if value is None:
                return None
            values.append(value.to_bytes(4, "little"))
        return b"".join(values)


def _armv7em_pair_selection():
    basic = replace(ARMV7EM_INTEGER, validation="live")
    fpu = replace(ARMV7EM_FPU, validation="live")
    return StackContextSelection(
        "armv7e-m", "arm", basic, "ok", ("test",), "aapcs32", fpu
    )


def _armv8m_mainline_pair_selection():
    basic = replace(ARMV8M_MAINLINE_INTEGER, validation="live")
    fpu = replace(ARMV8M_MAINLINE_FPU, validation="live")
    return StackContextSelection(
        "armv8-m.mainline", "arm", basic, "ok", ("test",), "aapcs32", fpu
    )


def _saved_report(monkeypatch, thread, selection, memory):
    monkeypatch.setattr(bridge, "find_thread", lambda *_args: object())
    monkeypatch.setattr(bridge, "value_to_thread", lambda *_args, **_kwargs: thread)
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: 0 if name == "rt_thread_switch_interrupt_flag" else None,
    )
    _patch_gdb_read(monkeypatch, "read_int", lambda value: value)
    _patch_gdb_read(monkeypatch, "read_bytes", memory.read)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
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
    return bridge.backtrace(SimpleNamespace(layout=object()), "worker"), seeds


def _thread_at(top):
    return Thread(
        name="worker",
        address=0x4000,
        entry=0x1000,
        stack_addr=0x2000,
        stack_size=0x2000,
        stack_grows_up=False,
        sp=top,
    )


def test_armv7em_wiring_dispatches_fpu_by_flag(monkeypatch):
    top = 0x3000
    memory = _Words()
    memory[top] = 1
    for index in range(8):
        memory[top + 4 + index * 4] = 0x40 + index
    for index in range(16):
        memory[top + 36 + index * 4] = 0x55000000 + index
    memory[top + 100] = 0x123
    memory[top + 104] = 0
    memory[top + 108] = 0
    memory[top + 112] = 0
    memory[top + 116] = 0
    memory[top + 120] = 0x1331
    memory[top + 124] = 0x1235
    memory[top + 128] = 0x01000000
    thread = _thread_at(top)
    report, seeds = _saved_report(
        monkeypatch, thread, _armv7em_pair_selection(), memory
    )
    assert len(seeds) == 1
    assert seeds[0].sp == top + 204
    assert seeds[0].source == "saved"
    assert [frame.pc for frame in report.frames] == [0x1234]


def test_armv7em_wiring_refuses_foreign_flag(monkeypatch):
    top = 0x3000
    memory = _Words()
    memory[top] = 2
    thread = _thread_at(top)
    report, seeds = _saved_report(
        monkeypatch, thread, _armv7em_pair_selection(), memory
    )
    assert seeds == []
    assert report.stop_reason == "unsupported-extension-context"
    assert report.frames == []


def test_armv8m_mainline_wiring_dispatches_fpu_by_exc_return(monkeypatch):
    top = 0x3000
    memory = _Words()
    memory[top] = 0
    memory[top + 4] = 0xFFFFFFED
    memory[top + 8] = 0
    memory[top + 12] = 0
    for index in range(8):
        memory[top + 16 + index * 4] = 0x40 + index
    for index in range(16):
        memory[top + 48 + index * 4] = 0x55000000 + index
    memory[top + 112] = 0x123
    memory[top + 116] = 0
    memory[top + 120] = 0
    memory[top + 124] = 0
    memory[top + 128] = 0
    memory[top + 132] = 0x1331
    memory[top + 136] = 0x1235
    memory[top + 140] = 0x01000000
    thread = _thread_at(top)
    report, seeds = _saved_report(
        monkeypatch, thread, _armv8m_mainline_pair_selection(), memory
    )
    assert len(seeds) == 1
    assert seeds[0].sp == top + 216
    assert seeds[0].source == "saved"
    assert [frame.pc for frame in report.frames] == [0x1234]


def test_armv8m_mainline_wiring_refuses_secure_header(monkeypatch):
    top = 0x3000
    memory = _Words()
    memory[top] = 0
    memory[top + 4] = 0xFFFFFFBC
    memory[top + 8] = 0
    memory[top + 12] = 0
    thread = _thread_at(top)
    report, seeds = _saved_report(
        monkeypatch, thread, _armv8m_mainline_pair_selection(), memory
    )
    assert seeds == []
    assert report.stop_reason == "unsupported-extension-context"
    assert report.frames == []


@pytest.mark.parametrize(
    "complete,raw_reason,expected_reason",
    [
        (True, "task-exit", "synchronous-fault"),
        (False, "max-depth", "max-depth"),
    ],
)
def test_arm_precise_fault_preserves_failure_or_marks_synchronous_fault(
    monkeypatch, complete, raw_reason, expected_reason
):
    adapter = _arm_current(monkeypatch, exception=6)
    words = {
        0xE000ED08: 0x1000,
        0xE000E004: 0,
        0xE000ED14: 1 << 9,
        0xE000ED28: 0x00010000,
        0xE000ED2C: 0,
    }
    _patch_gdb_read(
        monkeypatch,
        "read_bytes",
        lambda address, size: words.get(address, 0).to_bytes(size, "little"),
    )
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _metadata, **kwargs: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            raw_reason,
            complete,
            not complete,
            "current",
            "seed",
            segments=kwargs["segments"],
        ),
    )
    report = bridge.backtrace(adapter, "worker")
    assert report.complete is complete
    assert report.stop_reason == expected_reason
    assert len(report.segments) == 2
    assert any("synchronous fault UsageFault:UNDEFINSTR" in m for m in report.messages)


def test_apply_hardfault_trampoline_recovers_psp_software_frame_and_refuses_bad_marker(
    monkeypatch,
):
    from core.backtrace.unwind import UnwindMetadata
    from core.backtrace.unwind_segments import (
        ExceptionTransitionContext,
        ExceptionTransitionResult,
        StackSegment,
    )
    from rtthread.stack_frame_profile import HardFaultTrampolineProfile

    profile = HardFaultTrampolineProfile(
        start=0x5ADC,
        end=0x5B12,
        msr_psp_after_pc=0x5AFC,
        push_lr_after_pc=0x5B04,
        pop_lr_after_pc=0x5B0C,
        software_bytes=36,
        r4_offset=4,
    )
    monkeypatch.setattr(
        unwind_context, "analyze_hardfault_trampoline", lambda _elf: profile
    )
    meta = UnwindMetadata(
        elf=cast(ElfImage, SimpleNamespace(pointer_size=4, endian="little")),
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    seed = SeedFrame(
        0x58D8,
        0x20003FD0,
        {13: 0x20003FD0, 14: 0x5B09},
        source="current",
        process_sp=0x20001000,
        exception_number=3,
    )
    task_seg = StackSegment(
        ident="task:0x100",
        owner="worker",
        low=0x20000800,
        high=0x20001800,
        source="task-recorded",
        stack="process",
        kind="task",
    )
    exc_seg = StackSegment(
        ident="exception:3",
        owner="exception:3",
        low=0x20003000,
        high=0x20004000,
        source="linker",
        stack="main",
        kind="exception",
    )
    captured = []

    def base_hook(ctx: ExceptionTransitionContext):
        captured.append(ctx)
        assert ctx.process_sp is not None
        return ExceptionTransitionResult(
            segment=task_seg,
            pc=0x1234,
            sp=ctx.process_sp + 32,
            registers=ctx.registers,
            method="exception",
            source="armv7m-exception-frame",
            value=ctx.value,
            bytes_read=32,
            evidence="basic",
        )

    updated_meta, wrapped = unwind_context._apply_hardfault_trampoline(
        seed, meta, "exception:3", base_hook
    )
    assert updated_meta is not None and len(updated_meta.cfi_tables) == 1
    row_pushed = updated_meta.cfi_tables[0].row_for(0x5B07)
    assert row_pushed is not None and row_pushed.cfa.offset == 4
    row_unpushed = updated_meta.cfi_tables[0].row_for(0x5AE0)
    assert row_unpushed is not None and row_unpushed.cfa.offset == 0

    sw_words = [0xFFFFFFFD, *(0x40 + i for i in range(8))]
    sw_bytes = b"".join(w.to_bytes(4, "little") for w in sw_words)
    ctx = ExceptionTransitionContext(
        value=0xFFFFFFFD,
        registers={14: 0xFFFFFFFD},
        frame_sp=0x20003FE0,
        current_segment=exc_seg,
        segments={"task:0x100": task_seg, "exception:3": exc_seg},
        process_sp=0x20001000,
        read=lambda addr, size: sw_bytes if addr == 0x20001000 and size == 36 else None,
        stkalign=True,
        remaining_exception_bytes=256,
    )
    res = wrapped(ctx)
    assert isinstance(res, ExceptionTransitionResult)
    assert res.bytes_read == 68
    assert res.sp == 0x20001000 + 36 + 32
    assert res.registers[4] == 0x40 and res.registers[11] == 0x47
    assert "rtthread-hardfault-software-frame=36B" in res.evidence

    bad_marker = b"\x00\x00\x00\x00" + sw_bytes[4:]
    assert (
        wrapped(replace(ctx, read=lambda _a, _n: bad_marker))
        == "exception-context-unproven"
    )
    assert (
        wrapped(replace(ctx, remaining_exception_bytes=16))
        == "exception-read-budget-exceeded"
    )
    assert (
        wrapped(replace(ctx, process_sp=0x200007F0)) == "exception-frame-outside-bounds"
    )


def test_apply_switch_return_cfi_adds_lr_return_only_for_switch_return():
    meta = UnwindMetadata(
        elf=cast(ElfImage, SimpleNamespace(pointer_size=4, endian="little")),
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    seed = SeedFrame(0x5B2B, 0x20001000, {13: 0x20001000, 14: 0x1235}, source="current")
    switch_dec = cast(
        SchedulerSeed, SimpleNamespace(stage="switch-return", owner="old", seed=seed)
    )
    updated = bridge._apply_switch_return_cfi(meta, switch_dec)
    assert updated is not None and len(updated.cfi_tables) == 1
    row = updated.cfi_tables[0].row_for(0x5B2A)
    assert row is not None and row.cfa.register == 13 and row.cfa.offset == 0
    assert row.return_register == 14

    new_dec = cast(
        SchedulerSeed, SimpleNamespace(stage="switch-return", owner="new", seed=seed)
    )
    assert bridge._apply_switch_return_cfi(meta, new_dec) is meta

    other_dec = cast(
        SchedulerSeed, SimpleNamespace(stage="pendsv-entry", owner="old", seed=seed)
    )
    assert bridge._apply_switch_return_cfi(meta, other_dec) is meta


def test_current_pc_backtrace_tracks_outgoing_pendsv_and_boot(monkeypatch):
    from core.backtrace.unwind import UnwindFrame, UnwindResult
    from core.backtrace.unwind_arm import ArmSnapshot
    from rtthread.backtrace.arm_scheduler_switch import (
        SchedulerProfile,
        SchedulerStage,
    )

    adapter = _arm_current(monkeypatch, exception=0)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"fn_{pc:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _metadata, **_kwargs: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),),
            "task-exit",
            True,
            False,
            seed.source,
            "seed",
        ),
    )
    # Normal current thread.
    report = bridge.backtrace(adapter)
    assert report.task == "worker" and report.source == "current" and report.complete

    # During PendSV early save window, omitted target picks rt_interrupt_from_thread (old).
    old_val = object()
    old_thread = SimpleNamespace(
        name="outgoing",
        address=0x5000,
        sp=0x20005000,
        entry=0x1100,
        stack_addr=0x20005000,
        stack_size=0x400,
        stack_grows_up=False,
        oncpu=None,
    )
    from core.backtrace.unwind_cfi import CfaRule, CfiRow, RegisterRule
    from core.elf import EM_ARM, CodeSymbol, ElfImage, ElfSection

    boot_row = CfiRow(
        cfa=CfaRule(13, 4),
        registers={14: RegisterRule("offset", -4)},
        return_register=14,
    )
    meta = UnwindMetadata(
        elf=ElfImage(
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
        ),
        arch="arm",
        cfi_tables=(
            cast(CfiTable, SimpleNamespace(row_for=lambda _pc: boot_row, error=None)),
        ),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    profile = SchedulerProfile(
        port="armv7-m",
        isa="armv7-m",
        fpu=False,
        switch_start=0x3000,
        switch_end=0x3010,
        switch_return=0x300E,
        pendsv_start=0x3100,
        pendsv_end=0x3140,
        switch_to_start=0x3140,
        switch_to_end=0x3160,
        pendsv_entry=0x3100,
        pendsv_save_pending=0x3110,
        pendsv_save_written=0x3120,
        pendsv_switch_to=0x3124,
        pendsv_saved_sp=0x3128,
        pendsv_restored_pending_psp=0x3130,
        pendsv_psp_written=0x3134,
        pendsv_exception_return=0x313C,
        flag_symbol=0x20000100,
        from_symbol=0x20000104,
        to_symbol=0x20000108,
        trustzone_symbol=None,
        stages={0x3100: SchedulerStage("pendsv-entry", "PendSV_Handler", "entry")},
    )
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: meta)
    _patch_gdb_read(monkeypatch, "build_scheduler_profile", lambda _elf: profile)
    _patch_gdb_read(monkeypatch, "member_offset", lambda _t, _f: 8)
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": 1,
            "rt_interrupt_from_thread": 0x5008,
        }.get(name),
    )
    _patch_gdb_read(monkeypatch, "read_int", lambda val: val)
    monkeypatch.setattr(
        bridge,
        "find_thread",
        lambda target, _layout: old_val if target == "0x5000" else None,
    )
    orig_v2t = bridge.value_to_thread
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda v, *args, **kwargs: (
            old_thread if v is old_val else orig_v2t(v, *args, **kwargs)
        ),
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(
                0x3100,
                0x203FF000,
                0x203FF000,
                0x20004000,
                0x0100000E,
                {index: index for index in range(16)},
            ),
            "ok",
        ),
    )
    monkeypatch.setattr(
        unwind_context,
        "_scheduler_decision",
        lambda **_kwargs: SchedulerSeed(
            SeedFrame(0x1234, 0x20005100, {}, source="current"),
            "pendsv-entry",
            "old",
            "entry",
        ),
    )
    pendsv_report = bridge.backtrace(adapter)
    assert pendsv_report.task == "outgoing"
    assert any(
        "scheduler stage pendsv-entry (old)" in m for m in pendsv_report.messages
    )

    # Pre-scheduler boot unwind when rt_current_thread is None.
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: 0 if name == "rt_thread_switch_interrupt_flag" else None,
    )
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
    boot = bridge.backtrace(adapter)
    assert boot.task == "<current>"
    assert [frame.pc for frame in boot.frames] == [0x1004]
    assert boot.stop_reason == "return-address-zero"


def test_pendsv_scheduler_stages_bridge_only_active_owner(monkeypatch):
    from core.backtrace.unwind import UnwindFrame, UnwindResult
    from core.backtrace.unwind_arm import ArmSnapshot
    from core.elf import EM_ARM, CodeSymbol, ElfImage, ElfSection
    from rtthread.backtrace.arm_scheduler_switch import (
        SchedulerProfile,
        SchedulerStage,
    )

    core = [0x5000 + i for i in range(4, 12)]
    mem = _Words()

    def _write_saved(sp: int, *, pc: int, lr: int = 0x1201, fill: int | None = None):
        regs = [fill if fill is not None else v for v in core]
        words = regs + [0, 0, 0, 0, 0, lr, pc, 0x01000000]
        for idx, val in enumerate(words):
            mem[sp + idx * 4] = val

    _write_saved(0x2080, pc=0x1102)  # new saved (Thumb bit clear on hw PC)
    _write_saved(0x2480, pc=0x1300)  # other saved
    _write_saved(0x2880, pc=0x1020)  # old saved software+hw frame (0x28A0)

    old_val, new_val, other_val = object(), object(), object()
    old_t = Thread(
        name="old",
        address=0x4000,
        entry=0x1000,
        stack_addr=0x2800,
        stack_size=0x400,
        stack_grows_up=False,
        sp=0x2880,
    )
    new_t = Thread(
        name="new",
        address=0x5000,
        entry=0x1100,
        stack_addr=0x2000,
        stack_size=0x400,
        stack_grows_up=False,
        sp=0x2080,
    )
    other_t = Thread(
        name="other",
        address=0x6000,
        entry=0x1300,
        stack_addr=0x2400,
        stack_size=0x400,
        stack_grows_up=False,
        sp=0x2480,
    )
    threads = {
        "old": (old_val, old_t),
        "new": (new_val, new_t),
        "other": (other_val, other_t),
    }
    addr_map = {f"{t.address:#x}": val for val, t in threads.values()}

    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_ARM,
        sections=(ElfSection(".text", 0x1000, b"\x00" * 0x2300, 0x6, 1),),
        symbols=(
            CodeSymbol("PendSV_Handler", 0x3100, 0x40),
            CodeSymbol("old_fn", 0x1020, 0x20),
            CodeSymbol("new_fn", 0x1100, 0x20),
            CodeSymbol("other_fn", 0x1300, 0x20),
        ),
    )
    meta = UnwindMetadata(
        elf=elf,
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    profile = SchedulerProfile(
        port="armv7-m",
        isa="armv7-m",
        fpu=False,
        switch_start=0x3000,
        switch_end=0x3010,
        switch_return=0x300E,
        pendsv_start=0x3100,
        pendsv_end=0x3140,
        switch_to_start=0x3140,
        switch_to_end=0x3160,
        pendsv_entry=0x3100,
        pendsv_save_pending=0x3110,
        pendsv_save_written=0x3120,
        pendsv_switch_to=0x3124,
        pendsv_saved_sp=0x3128,
        pendsv_restored_pending_psp=0x3130,
        pendsv_psp_written=0x3134,
        pendsv_exception_return=0x313C,
        flag_symbol=0x20000100,
        from_symbol=0x20000104,
        to_symbol=0x20000108,
        trustzone_symbol=None,
        stages={
            0x3100: SchedulerStage("pendsv-entry", "PendSV_Handler", "entry"),
            0x3134: SchedulerStage("pendsv-psp-written", "PendSV_Handler", "written"),
        },
    )
    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok"),
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: new_val)
    _patch_gdb_read(
        monkeypatch,
        "value_address",
        lambda v: (
            v
            if isinstance(v, int)
            else next(t.address for val, t in threads.values() if val is v)
        ),
    )
    monkeypatch.setattr(
        bridge,
        "find_thread",
        lambda target, _layout: (
            threads[target][0] if target in threads else addr_map.get(target)
        ),
    )
    monkeypatch.setattr(
        bridge, "iter_threads", lambda _layout: [old_val, new_val, other_val]
    )
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda v, *_args, **_kwargs: next(t for val, t in threads.values() if val is v),
    )
    _patch_gdb_read(monkeypatch, "member_offset", lambda _t, _f: 8)
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: meta)
    _patch_gdb_read(monkeypatch, "build_scheduler_profile", lambda _elf: profile)
    _patch_gdb_read(
        monkeypatch,
        "linker_symbol_address",
        {"__StackLimit": 0x203FC000, "__StackTop": 0x20400000}.get,
    )
    monkeypatch.setattr(unwind_context, "arm_ccr_stkalign", lambda **_kw: True)
    _patch_gdb_read(monkeypatch, "member_offset", lambda _t, _f: 8)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    _patch_gdb_read(monkeypatch, "read_bytes", mem.read)
    _patch_gdb_read(monkeypatch, "read_int", lambda val: val)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"sym_{pc:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda seed, _m, **_kw: UnwindResult(
            (UnwindFrame(0, seed.pc, "seed"),)
            if seed.source == "unstarted"
            else (
                UnwindFrame(0, seed.pc, "seed"),
                UnwindFrame(1, 0x1200, "cfi", lookup_pc=0x11FF),
            ),
            "task-entry" if seed.source == "unstarted" else "task-exit",
            True,
            False,
            seed.source,
            seed.source if seed.source == "unstarted" else "cfi",
        ),
    )

    # 1. pendsv-entry: current (old) bridges PendSV_Handler -> old_pc; new/other stay pure saved.
    regs = {i: 0x5000 + i for i in range(4, 12)} | {
        13: 0x203FF000,
        14: 0xFFFFFFFD,
        15: 0x3100,
    }
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": 1,
            "rt_interrupt_from_thread": old_t.address + 8,
            "rt_interrupt_to_thread": new_t.address + 8,
            "rt_thread_exit": 0x1200,
        }.get(name),
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x3100, 0x203FF000, 0x203FF000, 0x28A0, 0x0100000E, regs),
            "ok",
        ),
    )
    adapter = SimpleNamespace(layout=object())
    cur = bridge.backtrace(adapter)
    assert cur.task == "old" and cur.source == "current" and cur.complete
    assert [(f.pc, f.method) for f in cur.frames] == [
        (0x3100, "seed"),
        (0x1020, "exception"),
        (0x1200, "cfi"),
    ]
    assert [f.pc for f in bridge.backtrace(adapter, "new").frames] == [0x1102, 0x1200]
    assert [f.pc for f in bridge.backtrace(adapter, "other").frames] == [0x1300, 0x1200]

    # 2. pendsv-psp-written: current (new) bridges PendSV_Handler -> new_pc; old stays saved.
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": 0,
            "rt_interrupt_from_thread": old_t.address + 8,
            "rt_interrupt_to_thread": new_t.address + 8,
            "rt_thread_exit": 0x1200,
        }.get(name),
    )
    written_regs = dict(regs) | {15: 0x3134}
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(
                0x3134, 0x203FF000, 0x203FF000, 0x20A0, 0x0100000E, written_regs
            ),
            "ok",
        ),
    )
    cur_new = bridge.backtrace(adapter)
    assert cur_new.task == "new" and cur_new.source == "current" and cur_new.complete
    assert [(f.pc, f.method) for f in cur_new.frames] == [
        (0x3134, "seed"),
        (0x1102, "exception"),
        (0x1200, "cfi"),
    ]
    assert [f.pc for f in bridge.backtrace(adapter, "old").frames] == [0x1020, 0x1200]

    # 3. pendsv-entry first start (from_ptr == 0, unstarted new): bridges PendSV_Handler -> entry.
    _write_saved(0x2080, pc=0x1100, fill=0xDEADBEEF)
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": 1,
            "rt_interrupt_from_thread": 0,
            "rt_interrupt_to_thread": new_t.address + 8,
            "rt_thread_exit": 0x1200,
        }.get(name),
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x3100, 0x203FF000, 0x203FF000, 0, 0x0100000E, regs),
            "ok",
        ),
    )
    first_rep = bridge.backtrace(adapter)
    assert first_rep.task == "new" and first_rep.source == "unstarted"
    assert first_rep.complete and first_rep.stop_reason == "task-entry"
    assert [(f.pc, f.method) for f in first_rep.frames] == [
        (0x3100, "seed"),
        (0x1100, "exception"),
    ]


def test_pre_first_task_boot_msp_and_rt_schedule_c_window(monkeypatch):
    from core.backtrace.unwind_arm import ArmSnapshot
    from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
    from core.elf import EM_ARM, CodeSymbol, ElfImage, ElfSection
    from rtthread.backtrace.arm_scheduler_switch import SchedulerProfile

    class _Mem:
        def __init__(self) -> None:
            self.data = bytearray(0x6000)

        def write32(self, addr: int, val: int) -> None:
            off = addr - 0x20000000
            self.data[off : off + 4] = (val & 0xFFFFFFFF).to_bytes(4, "little")

        def read(self, addr: int, size: int) -> bytes | None:
            off = addr - 0x20000000
            if off >= 0 and off + size <= len(self.data):
                return bytes(self.data[off : off + size])
            return None

    mem = _Mem()
    old_t = Thread(
        name="old",
        address=0x20004000,
        sp=0x20002880,
        entry=0x1020,
        stack_addr=0x20002800,
        stack_size=0x400,
        stack_grows_up=False,
    )
    new_t = Thread(
        name="new",
        address=0x20004100,
        sp=0x20002080,
        entry=0x1100,
        stack_addr=0x20002000,
        stack_size=0x400,
        stack_grows_up=False,
    )
    old_val, new_val = object(), object()
    threads = {"old": (old_val, old_t), "new": (new_val, new_t)}
    addr_map = {f"{t.address:#x}": val for val, t in threads.values()}

    def _write_saved(sp: int, *, pc: int, fill: int = 0x11223344) -> None:
        for i in range(8):
            mem.write32(sp + 4 * i, fill)
        mem.write32(sp + 52, 0x1200)
        mem.write32(sp + 56, pc)
        mem.write32(sp + 60, 0x01000000)

    _write_saved(new_t.sp, pc=0x1100, fill=0xDEADBEEF)
    mem.write32(0x20001FE0, 0x00000000)

    leaf_row = CfiRow(cfa=CfaRule(13, 0), return_register=14)
    meta = UnwindMetadata(
        elf=ElfImage(
            pointer_size=4,
            endian="little",
            machine=EM_ARM,
            sections=(
                ElfSection(
                    name=".text",
                    address=0x1000,
                    data=b"\x70\x47" * 0x300,
                    flags=0x6,
                    section_type=1,
                ),
            ),
            symbols=(
                CodeSymbol("rt_system_scheduler_start", 0x1004, 0x20),
                CodeSymbol("rt_hw_context_switch_to", 0x1080, 0x20),
                CodeSymbol("rt_schedule_remove_thread", 0x1480, 0x20),
                CodeSymbol("worker_fn", 0x1500, 0x20),
                CodeSymbol("rt_thread_exit", 0x1200, 4),
            ),
        ),
        arch="arm",
        cfi_tables=(
            CfiTable.from_rows(
                (
                    (
                        0x1004,
                        0x1024,
                        CfiRow(
                            CfaRule(13, 4),
                            {14: RegisterRule("offset", -4)},
                            return_register=14,
                        ),
                    ),
                    (0x1100, 0x1104, leaf_row),
                    (0x1480, 0x14A0, leaf_row),
                    (0x1500, 0x1520, leaf_row),
                ),
                address_size=4,
                endian="little",
            ),
        ),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    profile = SchedulerProfile(
        port="armv7-m",
        isa="armv7-m",
        fpu=False,
        switch_start=0x3000,
        switch_end=0x3010,
        switch_return=0x300E,
        pendsv_start=0x3100,
        pendsv_end=0x3140,
        switch_to_start=0x1080,
        switch_to_end=0x10A0,
        pendsv_entry=0x3100,
        pendsv_save_pending=0x3110,
        pendsv_save_written=0x3120,
        pendsv_switch_to=0x3124,
        pendsv_saved_sp=0x3128,
        pendsv_restored_pending_psp=0x3130,
        pendsv_psp_written=0x3134,
        pendsv_exception_return=0x313C,
        flag_symbol=0x20000100,
        from_symbol=0x20000104,
        to_symbol=0x20000108,
        trustzone_symbol=None,
        stages={},
    )

    monkeypatch.setattr(
        bridge,
        "_backtrace_context",
        lambda: StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok"),
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: new_val)
    _patch_gdb_read(
        monkeypatch,
        "value_address",
        lambda v: (
            v
            if isinstance(v, int)
            else next(t.address for val, t in threads.values() if val is v)
        ),
    )
    monkeypatch.setattr(
        bridge,
        "find_thread",
        lambda target, _layout: (
            threads[target][0] if target in threads else addr_map.get(target)
        ),
    )
    monkeypatch.setattr(bridge, "iter_threads", lambda _layout: [old_val, new_val])
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda v, *_args, **_kwargs: next(t for val, t in threads.values() if val is v),
    )
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: meta)
    _patch_gdb_read(monkeypatch, "build_scheduler_profile", lambda _elf: profile)
    _patch_gdb_read(
        monkeypatch,
        "linker_symbol_address",
        lambda name: {"_sstack": 0x20001000, "_estack": 0x20002000}.get(name),
    )
    monkeypatch.setattr(unwind_context, "arm_ccr_stkalign", lambda **_kw: True)
    _patch_gdb_read(monkeypatch, "member_offset", lambda _t, _f: 8)
    _patch_gdb_read(monkeypatch, "arch_or_default", lambda: (4, "little"))
    _patch_gdb_read(monkeypatch, "read_bytes", mem.read)
    _patch_gdb_read(monkeypatch, "read_int", lambda val: val)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda pc: f"sym_{pc:#x}")
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    _patch_gdb_read(
        monkeypatch,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": 0,
            "rt_interrupt_from_thread": 0,
            "rt_interrupt_to_thread": new_t.address + 8,
            "rt_thread_exit": 0x1200,
        }.get(name),
    )
    adapter = SimpleNamespace(layout=object())

    # 1. Pre-first-task Boot MSP when rt_current_thread already points to new_t.
    boot_regs = {i: i for i in range(13)} | {13: 0x20001FE0, 14: 0x0, 15: 0x1014}
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x1014, 0x20001FE0, 0x20001FE0, 0, 0x01000000, boot_regs),
            "ok",
        ),
    )
    boot_report = bridge.backtrace(adapter)
    assert boot_report.task == "<current>"
    assert [f.pc for f in boot_report.frames] == [0x1014]
    assert boot_report.stop_reason == "return-address-zero"
    unstarted_new = bridge.backtrace(adapter, "new")
    assert unstarted_new.complete and unstarted_new.source == "unstarted"

    # Inside rt_hw_context_switch_to keeps scheduler-stage-ambiguous contract.
    sw_regs = boot_regs | {15: 0x1080}
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(0x1080, 0x20001FE0, 0x20001FE0, 0, 0x01000000, sw_regs),
            "ok",
        ),
    )
    sw_report = bridge.backtrace(adapter)
    assert sw_report.complete is False
    assert sw_report.stop_reason == "scheduler-stage-ambiguous:rt_hw_context_switch_to"

    # 2. Mid-rt_schedule() window after rt_current_thread = new_t with flag == 0.
    _write_saved(new_t.sp, pc=0x1102, fill=0x11223344)
    old_live_seed = SeedFrame(
        0x1490,
        0x200028A0,
        {i: i for i in range(13)} | {13: 0x200028A0, 14: 0x1200},
        source="current",
        process_sp=0x200028A0,
        exception_number=0,
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(
                0x1490,
                0x200028A0,
                0x20001F00,
                0x200028A0,
                0x01000000,
                {i: i for i in range(13)} | {13: 0x200028A0, 14: 0x1200, 15: 0x1490},
            ),
            "ok",
        ),
    )
    monkeypatch.setattr(
        unwind_context, "_live_seed_detail", lambda *_args: (old_live_seed, "ok")
    )
    sched_cur = bridge.backtrace(adapter)
    assert sched_cur.task == "old" and sched_cur.source == "current"
    assert sched_cur.complete and [f.pc for f in sched_cur.frames] == [0x1490, 0x1200]
    assert bridge.backtrace(adapter, "old").source == "current"
    new_saved = bridge.backtrace(adapter, "new")
    assert new_saved.complete and new_saved.source == "saved"
    assert [f.pc for f in new_saved.frames] == [0x1102, 0x1200]

    # Outside _RT_SCHEDULE_ACTIVE_SYMBOLS, mismatched SP still fails closed.
    bad_live_seed = SeedFrame(
        0x1510,
        0x200028A0,
        {i: i for i in range(13)} | {13: 0x200028A0, 14: 0x1200},
        source="current",
        process_sp=0x200028A0,
        exception_number=0,
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(
                0x1510,
                0x200028A0,
                0x20001F00,
                0x200028A0,
                0x01000000,
                {i: i for i in range(13)} | {13: 0x200028A0, 14: 0x1200, 15: 0x1510},
            ),
            "ok",
        ),
    )
    monkeypatch.setattr(
        unwind_context, "_live_seed_detail", lambda *_args: (bad_live_seed, "ok")
    )
    overflow = bridge.backtrace(adapter)
    assert overflow.complete is False and overflow.task == "new"
    assert overflow.stop_reason == "seed-stack-overflow"


def test_suffixed_scheduler_stack_check_resolves_live_owner(monkeypatch):
    from core.backtrace.unwind_arm import ArmSnapshot
    from core.elf import CodeSymbol, ElfImage, ElfSection
    from core.stack_frame_parser import StackContextSelection
    from rtthread.adapter import Thread
    from rtthread.backtrace.unwind import ARMV7M_INTEGER

    meta = UnwindMetadata(
        elf=ElfImage(
            4,
            "little",
            40,
            (ElfSection(".text", 0x1000, b"\x00" * 0x100, 4, 1),),
            (CodeSymbol("_rt_scheduler_stack_check.part.0", 0x1040, 0x20, True),),
        ),
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    old_t = Thread(
        name="old",
        address=0x20001000,
        sp=0x200028A0,
        stack_addr=0x20002800,
        stack_size=0x200,
    )
    new_t = Thread(
        name="new",
        address=0x20001100,
        sp=0x200038A0,
        stack_addr=0x20003800,
        stack_size=0x200,
    )
    monkeypatch.setattr(bridge, "iter_threads", lambda _l: ["old_v", "new_v"])
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda val, _l, **_kw: old_t if val == "old_v" else new_t,
    )
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (
            ArmSnapshot(
                0x1044,
                0x200028A0,
                0x20001F00,
                0x200028A0,
                0x01000000,
                {i: i for i in range(13)} | {13: 0x200028A0, 14: 0x1000, 15: 0x1044},
            ),
            "ok",
        ),
    )
    sel = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    owner = bridge._resolve_live_owner(
        SimpleNamespace(layout=object()), "new_v", meta, sel, flag=0
    )
    assert owner == "old_v"


def _arm_snapshot(**overrides):
    from core.backtrace.unwind_arm import ArmSnapshot

    base = {
        "pc": 0x1000,
        "sp": 0x3080,
        "msp": 0x3080,
        "psp": 0x2080,
        "xpsr": 0x01000000,
        "registers": {13: 0x3080, 14: 0xFFFFFFFD},
    }
    base.update(overrides)
    return ArmSnapshot(**base)


def _scheduler_seed(**overrides):
    base = {
        "seed": SeedFrame(0x1100, 0x2080, {}, source="current"),
        "stage": "pendsv-entry",
        "owner": "old",
        "evidence": "proven",
    }
    base.update(overrides)
    return SchedulerSeed(**base)


def test_live_seed_detail_refuses_unsupported_armv7a_exception_models(monkeypatch):
    """An A-profile live seed needs a privileged or user CPSR mode."""
    seed = SeedFrame(0x1000, 0x2000, {}, source="current")
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kw: (seed, "ok")
    )

    class _Frame:
        def __init__(self, cpsr: int) -> None:
            self._cpsr = cpsr

        def read_register(self, name: str) -> int:
            assert name == "cpsr"
            return self._cpsr

    def gdb_with(cpsr: int | None):
        class _Gdb:
            error = RuntimeError

            @staticmethod
            def newest_frame():
                if cpsr is None:
                    raise RuntimeError("no frame")
                return _Frame(cpsr)

        return _Gdb

    monkeypatch.setattr(unwind_context, "gdb", gdb_with(0x13))
    assert unwind_context._live_seed_detail("arm", "armv7-a", 0x1000)[0] is seed

    monkeypatch.setattr(unwind_context, "gdb", gdb_with(None))
    assert unwind_context._live_seed_detail("arm", "armv7-a", 0x1000) == (
        None,
        "live-registers-unavailable",
    )

    monkeypatch.setattr(unwind_context, "gdb", gdb_with(0x10))
    assert unwind_context._live_seed_detail("arm", "armv7-a", 0x1000) == (
        None,
        "unsupported-exception-model",
    )


def test_live_seed_detail_rejects_a_mismatched_m_profile_stack(monkeypatch):
    """A thread seed whose SP is not the selected process stack is refused."""
    seed = SeedFrame(
        0x1000,
        0x2100,
        {},
        source="current",
        process_sp=0x2200,
        exception_number=0,
    )
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kw: (seed, "ok")
    )

    assert unwind_context._live_seed_detail("arm", "armv7-m", 0x1000) == (
        None,
        "live-stack-selection-invalid",
    )


def _armv8m_gdb(*, control=2, psplim=0x2000, fail=False):
    class _Frame:
        def read_register(self, name: str) -> int:
            if fail:
                raise RuntimeError(f"no register {name}")
            return {"control": control, "psplim": psplim}[name]

    class _Gdb:
        error = RuntimeError

        @staticmethod
        def newest_frame():
            return _Frame()

    return _Gdb


def test_live_seed_detail_gates_the_armv8m_trustzone_context(monkeypatch):
    """Armv8-M live seeds require a non-secure, aligned extension context."""
    seed = SeedFrame(
        0x1000,
        0x2080,
        {},
        source="current",
        process_sp=0x2080,
        exception_number=0,
    )
    monkeypatch.setattr(
        unwind_context, "_core_live_seed_detail", lambda *_args, **_kw: (seed, "ok")
    )
    monkeypatch.setattr(unwind_context, "gdb", _armv8m_gdb())

    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(unwind_context, "read_int", lambda _value: None)
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (None, "port-configuration-unavailable")

    monkeypatch.setattr(unwind_context, "read_int", lambda _value: 1)
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (None, "unsupported-extension-context")

    monkeypatch.setattr(unwind_context, "read_int", lambda _value: 0)
    monkeypatch.setattr(unwind_context, "gdb", _armv8m_gdb(psplim=0x2001))
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (None, "unsupported-extension-context")

    monkeypatch.setattr(unwind_context, "gdb", _armv8m_gdb(control=1))
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (None, "unsupported-extension-context")

    monkeypatch.setattr(unwind_context, "gdb", _armv8m_gdb(psplim=0x1000))
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (None, "unsupported-extension-context")

    monkeypatch.setattr(unwind_context, "gdb", _armv8m_gdb(fail=True))
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (None, "live-registers-unavailable")

    monkeypatch.setattr(unwind_context, "gdb", _armv8m_gdb())
    assert unwind_context._live_seed_detail(
        "arm", "armv8-m.mainline", 0x1000, 0x2000, 0x3000
    ) == (seed, "ok")


def test_riscv_snapshot_forwards_the_requested_xlen(monkeypatch):
    """The wrapper passes the caller's XLEN and the live GDB module through."""
    captured: dict[str, object] = {}

    def fake_snapshot(*, xlen: int, gdb_module):
        captured.update({"xlen": xlen, "gdb": gdb_module})
        return None, "unreadable"

    monkeypatch.setattr(unwind_context, "_core_riscv_snapshot", fake_snapshot)
    monkeypatch.setattr(unwind_context, "gdb", "gdb-module")

    assert unwind_context.riscv_snapshot(xlen=64) == (None, "unreadable")
    assert captured == {"xlen": 64, "gdb": "gdb-module"}


def test_riscv_call_args_masks_the_argument_registers(monkeypatch):
    """a0/a1 are masked to the target XLEN so a 32-bit read stays 32-bit."""

    class _Frame:
        @staticmethod
        def read_register(name: str) -> int:
            return {"a0": 0xFFFFFFFF_DEADBEEF, "a1": 0x1_0000_0002}[name]

    class _Gdb:
        error = RuntimeError

        @staticmethod
        def newest_frame():
            return _Frame()

    monkeypatch.setattr(unwind_context, "gdb", _Gdb)

    assert unwind_context.riscv_call_args(32) == (0xDEADBEEF, 0x2)
    assert unwind_context.riscv_call_args(64) == (0xFFFFFFFF_DEADBEEF, 0x1_0000_0002)

    class _BrokenGdb:
        error = RuntimeError

        @staticmethod
        def newest_frame():
            raise RuntimeError("no frame")

    monkeypatch.setattr(unwind_context, "gdb", _BrokenGdb)
    assert unwind_context.riscv_call_args(32) == (None, None)

    monkeypatch.setattr(unwind_context, "gdb", None)
    assert unwind_context.riscv_call_args(32) == (None, None)


def _riscv_live_snapshot(*, pc=0x1000, registers=None):
    from core.backtrace.unwind_riscv import RiscvSnapshot

    return RiscvSnapshot(
        xlen=32,
        pc=pc,
        sp=0x2080,
        mstatus=0,
        mcause=0,
        mepc=0,
        mtvec=0,
        registers={} if registers is None else registers,
    )


def _riscv_decision_kwargs(**overrides):
    base = {
        "architecture": "riscv32",
        "selection": StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok"),
        "elf": object(),
        "thread": Thread(name="worker", address=0x4000, sp=0x2080, entry=0x1200),
        "current": None,
        "low": 0x2000,
        "high": 0x3000,
    }
    base.update(overrides)
    return base


_UNSET = object()


def _patch_riscv_decision(
    monkeypatch,
    *,
    flag: object = 0,
    snapshot: object = _UNSET,
    snapshot_reason: str = "ok",
    profile: object = _UNSET,
    profile_reason: str = "riscv-profile-unverified",
    stage: object = None,
    in_scheduler_symbol: bool = False,
    outcome: object = "outcome",
    irq_bounds: object = None,
):
    """Install a fully specified RISC-V scheduler environment for one call."""
    snapshot_value = _riscv_live_snapshot() if snapshot is _UNSET else snapshot
    profile_value = object() if profile is _UNSET else profile
    identifiers = {
        "rt_thread_switch_interrupt_flag": "flag",
        "rt_interrupt_from_thread": "from",
        "rt_interrupt_to_thread": "to",
        "rt_interrupt_nest": "nest",
    }
    values = {"flag": flag, "from": 0x4000, "to": 0x5000, "nest": 1}
    monkeypatch.setattr(unwind_context, "eval_identifier", identifiers.get)
    monkeypatch.setattr(unwind_context, "read_int", lambda value: values.get(value))
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kwargs: (snapshot_value, snapshot_reason),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_scheduler_profile",
        lambda _elf: (profile_value, profile_reason),
    )
    monkeypatch.setattr(
        unwind_context, "classify_riscv_stage", lambda _profile, _pc: stage
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_pc_in_scheduler_symbol",
        lambda _elf, _pc: in_scheduler_symbol,
    )
    monkeypatch.setattr(unwind_context, "member_offset", lambda *_args: 0x10)
    monkeypatch.setattr(
        unwind_context, "_riscv_irq_stack_bounds", lambda *_a, **_kw: irq_bounds
    )
    monkeypatch.setattr(
        unwind_context, "build_riscv_stage_seed", lambda *_a, **_kw: outcome
    )
    monkeypatch.setattr(unwind_context, "read_irq_switch_flag", lambda: flag)
    monkeypatch.setattr(unwind_context, "read_irq_nest", lambda: values["nest"])
    monkeypatch.setattr(unwind_context, "selected_cpu_id", lambda: 0)
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "read_bytes", lambda *_args: None)
    monkeypatch.setattr(unwind_context, "value_address", lambda _value: 0x4000)
    monkeypatch.setattr(unwind_context, "riscv_call_args", lambda _xlen: (1, 2))


def test_riscv_scheduler_decision_needs_the_elf_image(monkeypatch):
    """Without ELF image evidence no RISC-V transition can be proven."""
    _patch_riscv_decision(monkeypatch)

    assert (
        unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs(elf=None))
        is None
    )


def test_riscv_scheduler_decision_reports_an_unreadable_pending_snapshot(monkeypatch):
    """A pending switch with unreadable registers fails with the snapshot reason."""
    _patch_riscv_decision(
        monkeypatch, flag=1, snapshot=None, snapshot_reason="live-registers-unavailable"
    )

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "live-registers-unavailable",
        "live RISC-V registers are unavailable while a context switch is pending",
    )


def test_riscv_scheduler_decision_reports_an_unreadable_switch_flag(monkeypatch):
    """A verified profile with no readable flag cannot be classified."""
    _patch_riscv_decision(monkeypatch, flag=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "scheduler-state-unavailable",
        "rt_thread_switch_interrupt_flag is not readable",
    )


def test_riscv_scheduler_decision_ignores_an_idle_unproven_profile(monkeypatch):
    """No switch pending and no profile means nothing to prove."""
    _patch_riscv_decision(monkeypatch, flag=0, snapshot=None, profile=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) is None


def test_riscv_scheduler_decision_refuses_an_unverified_profile(monkeypatch):
    """A pending switch under an unverified profile fails closed."""
    _patch_riscv_decision(monkeypatch, flag=1, profile=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "riscv-profile-unverified",
        "compiled RISC-V switch/trap code does not match a verified profile",
    )


def test_riscv_scheduler_decision_refuses_a_scheduler_pc_without_profile(monkeypatch):
    """A live PC inside scheduler code still needs a verified profile."""
    _patch_riscv_decision(monkeypatch, flag=0, profile=None, in_scheduler_symbol=True)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "riscv-profile-unverified",
        "compiled RISC-V switch/trap code does not match a verified profile",
    )


def test_riscv_scheduler_decision_ignores_an_idle_task_without_profile(monkeypatch):
    """An idle task outside scheduler code needs no profile at all."""
    _patch_riscv_decision(monkeypatch, flag=0, profile=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) is None


def test_riscv_scheduler_decision_requires_the_switch_flag(monkeypatch):
    """A verified profile still needs the flag to name a stage."""
    _patch_riscv_decision(monkeypatch, flag=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "scheduler-state-unavailable",
        "rt_thread_switch_interrupt_flag is not readable",
    )


def test_riscv_scheduler_decision_ignores_an_idle_pc_outside_a_stage(monkeypatch):
    """No flag and no classified stage is an ordinary task stop."""
    _patch_riscv_decision(monkeypatch, flag=0, stage=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) is None


def test_riscv_scheduler_decision_refuses_a_named_transition_gap(monkeypatch):
    """A stop inside a transition function but off-stage is refused by name."""
    _patch_riscv_decision(monkeypatch, flag=1, stage="switch-mid-flight")

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "switch-mid-flight",
        "the stop is inside a transition function but not a proven stage",
    )


def test_riscv_scheduler_decision_keeps_the_isr_chain_at_unswitched_trap(
    monkeypatch,
):
    """Trap entry on the same thread still unwinds through the ISR handler."""
    current = SimpleNamespace(address=0x4000)
    kwargs = _riscv_decision_kwargs(current=current)
    _patch_riscv_decision(monkeypatch, flag=0, stage=SimpleNamespace(name="trap-entry"))

    assert unwind_context._riscv_scheduler_decision(**kwargs) is None


def test_riscv_scheduler_decision_names_a_refused_stage_state(monkeypatch):
    """A stage seed that refuses the state reports the refusal verbatim."""
    _patch_riscv_decision(
        monkeypatch, flag=1, stage=SimpleNamespace(name="switch-entry")
    )

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "outcome",
        "the pending RISC-V switch state refused unwind (outcome)",
    )


def test_riscv_scheduler_decision_returns_the_proven_seed(monkeypatch):
    """A proven stage seed is returned as the unwind seed."""
    seed = _scheduler_seed(stage="switch-entry")
    _patch_riscv_decision(
        monkeypatch, flag=1, stage=SimpleNamespace(name="switch-entry"), outcome=seed
    )

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) is seed


def test_riscv_scheduler_decision_masks_a_64_bit_architecture(monkeypatch):
    """riscv64 selects 64-bit pointer and register masks."""
    captured: dict[str, object] = {}
    seed = _scheduler_seed(stage="switch-entry")
    _patch_riscv_decision(
        monkeypatch, flag=1, stage=SimpleNamespace(name="switch-entry"), outcome=seed
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **kwargs: captured.update(kwargs) or (_riscv_live_snapshot(), "ok"),
    )
    kwargs = _riscv_decision_kwargs(architecture="riscv64")

    assert unwind_context._riscv_scheduler_decision(**kwargs) is seed
    assert captured == {"xlen": 64}


def _arm_decision_kwargs(**overrides):
    base = {
        "architecture": "armv7-m",
        "selection": StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok"),
        "elf": object(),
        "thread": Thread(name="worker", address=0x4000, sp=0x2080, entry=0x1200),
        "current": None,
        "low": 0x2000,
        "high": 0x3000,
    }
    base.update(overrides)
    return base


def _patch_arm_decision(
    monkeypatch,
    *,
    flag: object = 0,
    profile: object = _UNSET,
    snapshot: object = _UNSET,
    snapshot_reason: str = "live-registers-unavailable",
    stage: object = None,
    containing_symbol: object = None,
    irq_bounds: object = (0x3000, 0x3400),
    stkalign: object = True,
    outcome: object = "outcome",
    from_ptr: int = 0x4000,
):
    """Install a fully specified ARM M-profile scheduler environment."""
    profile_value = object() if profile is _UNSET else profile
    snapshot_value = _arm_snapshot() if snapshot is _UNSET else snapshot
    values = {"flag": flag, "from": from_ptr, "to": 0x5000}
    monkeypatch.setattr(
        unwind_context,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": "flag",
            "rt_interrupt_from_thread": "from",
            "rt_interrupt_to_thread": "to",
        }.get(name),
    )
    monkeypatch.setattr(unwind_context, "read_int", lambda value: values.get(value))
    monkeypatch.setattr(
        unwind_context, "build_scheduler_profile", lambda _elf: profile_value
    )
    monkeypatch.setattr(
        unwind_context, "arm_snapshot", lambda: (snapshot_value, snapshot_reason)
    )
    monkeypatch.setattr(
        unwind_context, "classify_scheduler_stage", lambda _p, _pc: stage
    )
    monkeypatch.setattr(
        unwind_context, "resolve_arm_irq_stack_bounds", lambda **_kw: irq_bounds
    )
    monkeypatch.setattr(unwind_context, "arm_ccr_stkalign", lambda **_kw: stkalign)
    monkeypatch.setattr(unwind_context, "member_offset", lambda *_a: 0x10)
    monkeypatch.setattr(unwind_context, "build_stage_seed", lambda *_a, **_kw: outcome)
    monkeypatch.setattr(
        unwind_context, "build_arm_scheduler_handler", lambda *_a, **_kw: "handler"
    )
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "read_bytes", lambda *_a: None)
    monkeypatch.setattr(unwind_context, "linker_symbol_address", lambda _n: None)
    monkeypatch.setattr(unwind_context, "value_address", lambda _v: 0x4100)
    monkeypatch.setattr(unwind_context, "read_armv8m_regs", lambda _gdb: (0x2000, 2))
    return SimpleNamespace(function_containing=lambda _pc: containing_symbol)


def test_scheduler_decision_ignores_architectures_without_a_transition_model(
    monkeypatch,
):
    """An unknown ISA has no scheduler transition to prove."""
    monkeypatch.setattr(
        unwind_context,
        "eval_identifier",
        lambda _name: pytest.fail("no scheduler symbol read"),
    )

    assert (
        unwind_context._scheduler_decision(
            **_arm_decision_kwargs(architecture="armv7-a")
        )
        is None
    )


def test_scheduler_decision_requires_the_switch_flag(monkeypatch):
    """An unreadable switch flag cannot be classified as pending or idle."""
    _patch_arm_decision(monkeypatch, flag=None)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "scheduler-state-unavailable",
        "rt_thread_switch_interrupt_flag is not readable",
    )


def test_scheduler_decision_reports_an_unreadable_snapshot(monkeypatch):
    """A pending switch without live registers fails with the snapshot reason."""
    _patch_arm_decision(monkeypatch, flag=1, snapshot=None)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "live-registers-unavailable",
        "live registers are unavailable while a context switch is pending",
    )


def test_scheduler_decision_ignores_an_idle_unreadable_snapshot(monkeypatch):
    """An idle core with unreadable registers has no transition to prove."""
    _patch_arm_decision(monkeypatch, flag=0, snapshot=None)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) is None


def test_scheduler_decision_refuses_scheduler_code_without_a_profile(monkeypatch):
    """A live PC in a known switch handler still needs a verified profile."""
    symbol = SimpleNamespace(name=sorted(ARM_SCHEDULER_SYMBOLS)[0])
    elf = _patch_arm_decision(monkeypatch, profile=None, containing_symbol=symbol)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs(elf=elf)) == (
        "scheduler-profile-unverified",
        "compiled ARM M-profile switch handlers do not match a verified profile",
    )


def test_scheduler_decision_ignores_an_idle_task_without_a_profile(monkeypatch):
    """An idle task outside scheduler code needs no profile at all."""
    elf = _patch_arm_decision(monkeypatch, profile=None)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs(elf=elf)) is None


def test_scheduler_decision_ignores_a_missing_elf_without_a_profile(monkeypatch):
    """No ELF image cannot place the PC, so no scheduler claim is made."""
    _patch_arm_decision(monkeypatch, profile=None)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs(elf=None)) is None


def test_scheduler_decision_ignores_an_idle_core_off_stage(monkeypatch):
    """No flag and no classified stage is an ordinary task stop."""
    _patch_arm_decision(monkeypatch, flag=0, stage=None)

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) is None


def test_scheduler_decision_requires_the_handler_msp(monkeypatch):
    """PendSV_Handler on a non-handler SP is refused as unproven mode."""
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="PendSV_Handler", name="pendsv-entry"),
        snapshot=_arm_snapshot(sp=0x2080, msp=0x3080),
    )

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "scheduler-handler-mode-unproven",
        "the live SP is not the handler MSP inside PendSV_Handler",
    )


def test_scheduler_decision_requires_irq_stack_bounds_at_pendsv(monkeypatch):
    """PendSV_Handler needs a resolvable interrupt stack span."""
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="PendSV_Handler", name="pendsv-entry"),
        irq_bounds=None,
    )

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "exception-stack-bounds-unavailable",
        "the interrupt stack span could not be resolved at PendSV_Handler",
    )


def test_scheduler_decision_requires_the_msp_inside_the_irq_stack(monkeypatch):
    """A handler MSP outside the resolved interrupt stack is refused."""
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="PendSV_Handler", name="pendsv-entry"),
        irq_bounds=(0x3000, 0x3040),
    )

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "exception-stack-outside-bounds",
        "the live MSP is outside the resolved interrupt stack span",
    )


def test_scheduler_decision_requires_a_readable_stkalign(monkeypatch):
    """An unreadable CCR.STKALIGN cannot prove the exception frame layout."""
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="SVC_Handler", name="svc-entry"),
        stkalign=None,
    )

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "exception-alignment-unavailable",
        "CCR.STKALIGN is not readable at a scheduler transition",
    )


def test_scheduler_decision_names_a_refused_stage_state(monkeypatch):
    """A stage seed that refuses the state reports the refusal verbatim."""
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="SVC_Handler", name="svc-entry"),
    )

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) == (
        "outcome",
        "the pending switch state refused unwind (outcome)",
    )


def test_scheduler_decision_pairs_a_pendsv_seed_with_its_handler(monkeypatch):
    """A PendSV stage owner gets the handler context that owns the IRQ stack."""
    seed = _scheduler_seed(stage="pendsv-entry")
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="PendSV_Handler", name="pendsv-entry"),
        outcome=seed,
        from_ptr=0x4000,
    )

    decision = unwind_context._scheduler_decision(**_arm_decision_kwargs())

    assert decision == (seed, "handler")


def test_scheduler_decision_returns_a_bare_seed_for_another_owner(monkeypatch):
    """A seed whose owner differs from the stage owner carries no handler."""
    seed = _scheduler_seed(stage="pendsv-entry", owner="new")
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="PendSV_Handler", name="pendsv-entry"),
        outcome=seed,
        from_ptr=0x4000,
    )

    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) is seed


def test_live_seed_detail_passes_the_core_refusal_through(monkeypatch):
    """The core refusal reason is returned verbatim, never reshaped."""
    monkeypatch.setattr(
        unwind_context,
        "_core_live_seed_detail",
        lambda *_args, **_kwargs: (None, "live-registers-unavailable"),
    )

    assert unwind_context._live_seed_detail("arm", "armv7-m", 0x1000) == (
        None,
        "live-registers-unavailable",
    )


def test_riscv_irq_stack_bounds_forwards_the_hart_id(monkeypatch):
    """The hart id selects the per-core interrupt stack."""
    captured: dict[str, object] = {}

    def fake_resolve(*, symbol_lookup, elf, hart_id):
        captured.update({"lookup": symbol_lookup, "elf": elf, "hart_id": hart_id})
        return (0x3000, 0x3400, "linker")

    monkeypatch.setattr(
        unwind_context, "resolve_riscv_irq_stack_bounds_detail", fake_resolve
    )
    monkeypatch.setattr(unwind_context, "linker_symbol_address", "lookup")

    assert unwind_context._riscv_irq_stack_bounds(None, hart_id=2) == (
        0x3000,
        0x3400,
        "linker",
    )
    assert captured == {"lookup": "lookup", "elf": None, "hart_id": 2}


def test_riscv_scheduler_decision_reports_an_unreadable_flag_under_a_profile(
    monkeypatch,
):
    """A verified profile with an unreadable pending flag fails closed."""
    _patch_riscv_decision(monkeypatch, flag=None, snapshot=None)

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) == (
        "scheduler-state-unavailable",
        "rt_thread_switch_interrupt_flag is not readable",
    )


def test_riscv_scheduler_decision_falls_back_to_live_call_arguments(monkeypatch):
    """A snapshot without a0/a1 falls back to the live argument registers."""
    seed = _scheduler_seed(stage="switch-entry")
    captured: dict[str, object] = {}
    _patch_riscv_decision(
        monkeypatch, flag=1, stage=SimpleNamespace(name="switch-entry"), outcome=seed
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kwargs: (_riscv_live_snapshot(registers={}), "ok"),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_stage_seed",
        lambda *_args, **kwargs: captured.update(kwargs) or seed,
    )

    assert unwind_context._riscv_scheduler_decision(**_riscv_decision_kwargs()) is seed
    assert (captured["live_a0"], captured["live_a1"]) == (1, 2)


def test_riscv_scheduler_decision_reads_the_irq_stack_for_the_selected_hart(
    monkeypatch,
):
    """The IRQ stack span is resolved for the selected hart's mhartid."""
    seed = _scheduler_seed(stage="switch-entry")
    captured: dict[str, object] = {}
    _patch_riscv_decision(
        monkeypatch, flag=1, stage=SimpleNamespace(name="switch-entry"), outcome=seed
    )
    monkeypatch.setattr(unwind_context, "selected_cpu_id", lambda: 3)
    monkeypatch.setattr(
        unwind_context,
        "_riscv_irq_stack_bounds",
        lambda _elf, *, hart_id: (
            captured.update({"hart_id": hart_id}) or (0x3000, 0x3400, "linker")
        ),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_stage_seed",
        lambda *_args, **kwargs: captured.update(kwargs) or seed,
    )
    kwargs = _riscv_decision_kwargs()
    kwargs["thread"] = Thread(name="worker", address=0x4000, sp=0x2080, oncpu=3)

    assert unwind_context._riscv_scheduler_decision(**kwargs) is seed
    assert captured["hart_id"] == 3
    assert captured["irq_bounds"] == (0x3000, 0x3400)
    assert captured["selected_hart"] == 3


def _target_context(**overrides):
    base = {
        "task": Thread(name="worker", address=0x4000, sp=0x2080, entry=0x1200),
        "target": "worker",
        "selection": StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok"),
        "low": 0x2000,
        "high": 0x3000,
        "metadata": None,
        "max_depth": 32,
        "current": None,
        "is_current": False,
    }
    base.update(overrides)
    return unwind_context.TargetContext(**base)


def test_resolve_live_seed_refuses_a_thread_on_another_core(monkeypatch):
    """A thread pinned to another core has no live context in this selection."""
    monkeypatch.setattr(unwind_context, "selected_core", lambda _gdb: 0)
    ctx = _target_context(
        task=Thread(name="worker", address=0x4000, oncpu=1), is_current=True
    )

    report = unwind_context._resolve_live_seed(ctx)

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "smp-no-context"
    assert "runs on core 1" in report.messages[0]


def test_resolve_live_seed_reports_unreadable_registers(monkeypatch):
    """An unreadable live seed stops with the diagnostic reason."""
    monkeypatch.setattr(unwind_context, "selected_core", lambda _gdb: 0)
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda *_args: (None, "live-registers-unavailable"),
    )
    ctx = _target_context(is_current=True)

    report = unwind_context._resolve_live_seed(ctx)

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "live-registers-unavailable"
    assert report.source == "current"


def test_resolve_live_seed_passes_the_bounds_only_for_armv8m(monkeypatch):
    """Armv8-M passes the stack span so PSPLIM can be validated."""
    captured: list[tuple[object, ...]] = []
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    monkeypatch.setattr(unwind_context, "selected_core", lambda _gdb: 0)
    monkeypatch.setattr(
        unwind_context,
        "_live_seed_detail",
        lambda *args: captured.append(args) or (seed, "ok"),
    )

    armv8m = _target_context(
        selection=StackContextSelection(
            "armv8-m.mainline", "arm", ARMV8M_MAINLINE_INTEGER, "ok"
        ),
        is_current=True,
    )
    assert unwind_context._resolve_live_seed(armv8m) is seed
    assert captured[-1] == ("arm", "armv8-m.mainline", 0x1200, 0x2000, 0x3000, False)

    armv8m_fpu = _target_context(
        selection=StackContextSelection(
            "armv8-m.mainline",
            "arm",
            ARMV8M_MAINLINE_INTEGER,
            "ok",
            alt_context=ARMV8M_MAINLINE_FPU,
        ),
        is_current=True,
    )
    assert unwind_context._resolve_live_seed(armv8m_fpu) is seed
    assert captured[-1] == ("arm", "armv8-m.mainline", 0x1200, 0x2000, 0x3000, True)

    plain = _target_context(is_current=True)
    assert unwind_context._resolve_live_seed(plain) is seed
    assert captured[-1] == ("arm", "armv7-m", 0x1200)


def test_resolve_saved_seed_requires_a_verified_save_profile():
    """An unverified port has no saved layout to decode."""
    ctx = _target_context(
        selection=StackContextSelection("armv7-m", "arm", None, "unverified-port")
    )

    report = unwind_context._resolve_saved_seed(ctx)

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "unverified-port"
    assert report.source == "saved"


def test_resolve_saved_seed_refuses_a_thread_running_on_another_core():
    """A thread with a live core has no saved context to decode."""
    ctx = _target_context(
        task=Thread(name="worker", address=0x4000, oncpu=2, sp=0x2080)
    )

    report = unwind_context._resolve_saved_seed(ctx)

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "smp-no-context"
    assert "core 2" in report.messages[0]


@pytest.mark.parametrize(
    ("isa", "context", "decoder"),
    [
        ("armv7e-m", ARMV7EM_INTEGER, "decode_armv7em_saved_context"),
        (
            "armv8-m.mainline",
            ARMV8M_MAINLINE_INTEGER,
            "decode_armv8m_mainline_saved_context",
        ),
    ],
)
def test_resolve_saved_seed_dispatches_the_fpu_pair_decoder(
    monkeypatch, isa, context, decoder
):
    """Armv7e-m and Armv8-M split integer and FPU halves across two layouts."""
    captured: dict[str, object] = {}
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")

    def fake_decode(_sp, _read, *, basic, fpu, **kwargs):
        captured.update({"basic": basic, "fpu": fpu, **kwargs})
        return seed, "ok"

    monkeypatch.setattr(unwind_context, decoder, fake_decode)
    monkeypatch.setattr(
        unwind_context,
        "decode_backtrace_context",
        lambda *_a, **_kw: pytest.fail("single-layout decoder used"),
    )
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: None)
    selection = StackContextSelection(
        isa,
        "arm",
        replace(context, validation="live"),
        "ok",
        ("test",),
        "aapcs32",
        replace(context, validation="live"),
    )
    ctx = _target_context(selection=selection)

    assert unwind_context._resolve_saved_seed(ctx) is seed
    assert captured["basic"] is selection.context
    assert captured["fpu"] is selection.alt_context
    assert captured["stack_low"] == 0x2000
    assert captured["stack_high"] == 0x3000


def test_resolve_saved_seed_uses_the_single_layout_decoder(monkeypatch):
    """A freshly started thread decodes through the shared saved-context reader."""
    captured: dict[str, object] = {}
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(
        unwind_context,
        "decode_backtrace_context",
        lambda _context, sp, _read, **kwargs: (
            captured.update({"sp": sp, **kwargs}) or (seed, "ok")
        ),
    )
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    ctx = _target_context(selection=selection)

    assert unwind_context._resolve_saved_seed(ctx) is seed
    assert captured["sp"] == 0x2080
    assert captured["endian"] == "little"


def test_resolve_saved_seed_names_the_task_exit_pc_on_failure(monkeypatch):
    """A failed saved decode names the task-exit PC when the image exports one."""
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "eval_identifier", lambda name: name)
    monkeypatch.setattr(unwind_context, "value_address", lambda _value: 0x1300)
    monkeypatch.setattr(
        unwind_context,
        "decode_backtrace_context",
        lambda *_a, **_kw: (None, "saved-context-unproven"),
    )
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    ctx = _target_context(selection=selection)

    report = unwind_context._resolve_saved_seed(ctx)

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "saved-context-unproven"
    assert "exit 0x1300" in report.messages[0]


class _TrapSpan:
    """Verified RISC-V trap span stand-in."""

    def __init__(
        self,
        *,
        entry: int = 0x5000,
        exit_end: int = 0x5040,
        epc_offset: int | None = 8,
    ) -> None:
        self.entry = entry
        self.exit_end = exit_end
        self.layout = SimpleNamespace(epc_offset=epc_offset)

    def refused_reason(self, pc: int) -> str | None:
        del pc
        return None


def _riscv_handler_context(**overrides):
    base = {
        "selection": StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok"),
        "is_current": True,
        "metadata": SimpleNamespace(elf=object()),
    }
    base.update(overrides)
    return _target_context(**base)


def _patch_riscv_handler(
    monkeypatch,
    *,
    switch_flag: object = 0,
    span: object = None,
    irq_bounds: object = None,
    nest: object = 0,
    snapshot: object = _UNSET,
    snapshot_reason: str = "live-registers-unavailable",
    setup: object = "setup",
    sp_offset: object = 0x10,
    from_thread: object = None,
):
    """Install a fully specified RISC-V handler environment."""
    snap = _riscv_live_snapshot() if snapshot is _UNSET else snapshot
    values = {"flag": switch_flag, "nest": nest, "from": from_thread}
    monkeypatch.setattr(
        unwind_context,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": "flag",
            "rt_interrupt_nest": "nest",
            "rt_interrupt_from_thread": "from",
        }.get(name),
    )
    monkeypatch.setattr(unwind_context, "read_int", lambda value: values.get(value))
    monkeypatch.setattr(unwind_context, "read_irq_switch_flag", lambda: switch_flag)
    monkeypatch.setattr(unwind_context, "read_irq_nest", lambda: nest)
    monkeypatch.setattr(unwind_context, "selected_cpu_id", lambda: 0)
    monkeypatch.setattr(unwind_context, "analyze_riscv_trap_profile", lambda _elf: span)
    monkeypatch.setattr(
        unwind_context, "_riscv_irq_stack_bounds", lambda *_a, **_kw: irq_bounds
    )
    monkeypatch.setattr(
        unwind_context, "riscv_snapshot", lambda **_kw: (snap, snapshot_reason)
    )
    monkeypatch.setattr(unwind_context, "member_offset", lambda *_a: sp_offset)
    monkeypatch.setattr(unwind_context, "u_xlen_mask", lambda _xlen: 0xFFFFFFFF)
    monkeypatch.setattr(unwind_context, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(unwind_context, "read_bytes", lambda *_a: None)
    monkeypatch.setattr(
        unwind_context, "prepare_riscv_handler_unwind", lambda *_a, **_kw: setup
    )


def test_prepare_handler_setup_uses_the_scheduler_handler_segment(monkeypatch):
    """A bridged scheduler owner supplies its own process-stack handler setup."""
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    monkeypatch.setattr(
        unwind_context.HandlerSetup,
        "process_stack",
        staticmethod(lambda *args: ("process", args)),
    )
    ctx = _target_context()
    handler = SimpleNamespace()

    setup = unwind_context.prepare_handler_setup(
        ctx,
        seed,
        None,
        scheduler_decision=None,
        exit_pc=None,
        scheduler_handler=cast(SchedulerHandlerContext, handler),
    )

    label, args = cast(tuple, setup)
    assert label == "process"
    assert args[0] is seed
    assert args[1] is None
    assert args[4] is handler


def test_prepare_handler_setup_leaves_a_plain_task_untouched():
    """A non-exception task with no scheduler transition keeps its seed."""
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")
    ctx = _target_context()

    setup = unwind_context.prepare_handler_setup(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is seed
    assert setup.segments is None


def test_riscv_handler_keeps_a_plain_task_seed(monkeypatch):
    """A non-current thread without a pending switch is a plain task stop."""
    _patch_riscv_handler(monkeypatch)
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")
    ctx = _riscv_handler_context(is_current=False)

    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is seed


def test_riscv_handler_needs_a_trap_profile_inside_the_isr(monkeypatch):
    """A current RISC-V thread on the ISR stack needs a verified trap span."""
    _patch_riscv_handler(monkeypatch, irq_bounds=(0x2000, 0x3000))
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    report = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "exception-model-unverified"


def test_riscv_handler_ignores_a_current_thread_outside_the_isr(monkeypatch):
    """A current thread whose SP and nesting prove no ISR stays a task seed."""
    _patch_riscv_handler(monkeypatch, irq_bounds=None, nest=0)
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is seed


def test_riscv_handler_refuses_a_pending_switch_inside_a_trap(monkeypatch):
    """A pending context switch inside a trap has no proven unwind."""
    _patch_riscv_handler(
        monkeypatch,
        switch_flag=1,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(),
        nest=1,
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    report = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "scheduler-transition-unproven"
    assert "switch_interrupt_flag is active" in report.messages[0]


def test_riscv_handler_requires_readable_exception_csrs(monkeypatch):
    """An unreadable CSR snapshot stops the ISR unwind with its reason."""
    _patch_riscv_handler(
        monkeypatch,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(),
        nest=1,
        snapshot=None,
        snapshot_reason="exception-csrs-unavailable",
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    report = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "exception-csrs-unavailable"
    assert "exception CSRs are not readable" in report.messages[0]


def test_riscv_handler_requires_the_nest_count_for_a_deferred_epc(monkeypatch):
    """Deferred mepc storage without a nest count cannot be proven."""
    _patch_riscv_handler(
        monkeypatch,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(epc_offset=None),
        nest=None,
        snapshot=_riscv_live_snapshot(),
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    report = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "exception-context-unproven"


def test_riscv_handler_reports_a_refused_trap_setup(monkeypatch):
    """A trap setup that refuses the frame is reported, not wrapped."""
    _patch_riscv_handler(
        monkeypatch,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(),
        nest=1,
        setup=("exception-frame-missing", "the trap frame is missing"),
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    report = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "exception-frame-missing"


def test_riscv_handler_wraps_a_proven_trap_setup(monkeypatch):
    """A proven trap setup becomes the exception-stack handler setup."""
    trap_setup = SimpleNamespace(proven=True)
    captured: dict[str, object] = {}
    _patch_riscv_handler(
        monkeypatch,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(),
        nest=1,
        setup=trap_setup,
    )
    monkeypatch.setattr(
        unwind_context.HandlerSetup,
        "exception_stack",
        staticmethod(lambda *args: captured.update({"args": args}) or "wrapped"),
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()

    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=0x1300
    )

    assert setup == "wrapped"
    assert cast(tuple, captured["args"])[0] is trap_setup


def test_riscv_handler_refuses_a_pending_switch_before_the_trap(monkeypatch):
    """A pending switch owned by this thread without a stage fails closed."""
    _patch_riscv_handler(monkeypatch, switch_flag=1, sp_offset=0x10, from_thread=0x4010)
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")
    ctx = _riscv_handler_context(is_current=False)

    report = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(report, BacktraceReport)
    assert report.stop_reason == "scheduler-transition-unproven"
    assert "pending RISC-V interrupt context switch" in report.messages[0]


def test_riscv_handler_admits_a_pending_switch_owned_by_another_thread(monkeypatch):
    """A switch away from a different thread does not implicate this one."""
    _patch_riscv_handler(monkeypatch, switch_flag=1, sp_offset=0x10, from_thread=0x5010)
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")
    ctx = _riscv_handler_context(is_current=False)

    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is seed


def test_riscv_handler_admits_a_pending_switch_without_a_known_offset(monkeypatch):
    """An unmeasurable sp offset cannot implicate the thread."""
    _patch_riscv_handler(monkeypatch, switch_flag=1, sp_offset=None, from_thread=0x4010)
    seed = SeedFrame(0x1000, 0x2080, {}, source="saved")
    ctx = _riscv_handler_context(is_current=False)

    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )

    assert isinstance(setup, HandlerSetup)
    assert setup.seed is seed


def test_riscv_handler_treats_a_pending_trap_owner_as_current(monkeypatch):
    """A trap owned by the outgoing thread is inspected as a live context."""
    trap_setup = SimpleNamespace(proven=True)
    _patch_riscv_handler(
        monkeypatch,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(),
        nest=1,
        setup=trap_setup,
    )
    monkeypatch.setattr(
        unwind_context.HandlerSetup,
        "exception_stack",
        staticmethod(lambda *_args: "wrapped"),
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context(is_current=False)
    decision = _scheduler_seed(stage="trap-entry", owner="old")

    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=decision, exit_pc=None
    )

    assert setup == "wrapped"


def test_backtrace_context_caches_the_selected_profile(monkeypatch):
    """The image-derived save profile is resolved once per ELF path."""
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    bridge.reset_context_cache()
    monkeypatch.setattr(bridge, "loaded_object_path", lambda: "/tmp/fw.elf")
    monkeypatch.setattr(bridge.ElfImage, "from_path", staticmethod(lambda _p: "elf"))
    calls = []
    monkeypatch.setattr(
        bridge, "select_context", lambda elf: calls.append(elf) or selection
    )

    assert bridge._backtrace_context() is selection
    assert bridge._backtrace_context() is selection
    assert calls == ["elf"]

    bridge.reset_context_cache()


def test_backtrace_context_is_undetermined_without_an_image(monkeypatch):
    """A missing or unparsable object file leaves the port undetermined."""
    bridge.reset_context_cache()
    monkeypatch.setattr(bridge, "loaded_object_path", lambda: "/tmp/fw.elf")
    monkeypatch.setattr(bridge.ElfImage, "from_path", staticmethod(lambda _p: None))

    result = bridge._backtrace_context()

    assert result.reason == "port-undetermined"
    assert result.isa is None and result.family == "unknown"


def test_saved_pc_setup_reads_the_riscv64_switch_symbol(monkeypatch):
    """A 64-bit RISC-V profile reads the switch symbol with 8-byte pointers."""
    captured: dict[str, object] = {}
    selection = StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge,
        "eval_identifier",
        lambda name: name if name == "rt_hw_context_switch" else None,
    )
    monkeypatch.setattr(bridge, "value_address", lambda _value: 0x1000)
    monkeypatch.setattr(bridge, "arch_or_default", lambda: (8, "little"))
    monkeypatch.setattr(
        bridge,
        "selected_saved_pc_layout",
        lambda _sel, _ver, size, addr, *, has_exit_path: (
            captured.update({"size": size, "addr": addr, "exit": has_exit_path})
            or ("layout", 0x2000)
        ),
    )
    adapter = SimpleNamespace(
        version=(4, 0, 5), _saved_pc=None, _saved_pc_resolved=False
    )

    assert bridge.saved_pc_setup(adapter, True) == ("layout", 0x2000)
    assert captured == {"size": 8, "addr": 0x1000, "exit": False}
    assert adapter._saved_pc_resolved is True
    monkeypatch.setattr(
        bridge,
        "eval_identifier",
        lambda _name: pytest.fail("the resolved session is cached"),
    )
    assert bridge.saved_pc_setup(adapter, True) == ("layout", 0x2000)


def test_saved_pc_setup_reads_the_armv7a_exit_path(monkeypatch):
    """A Cortex-A profile also needs the exit-path symbol and pointer width."""
    captured: dict[str, object] = {}
    selection = StackContextSelection("armv7-a", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge,
        "eval_identifier",
        lambda name: None if name == "rt_hw_context_switch" else name,
    )
    monkeypatch.setattr(bridge, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        bridge,
        "selected_saved_pc_layout",
        lambda _sel, _ver, size, addr, *, has_exit_path: (
            captured.update({"size": size, "addr": addr, "exit": has_exit_path}) or None
        ),
    )
    adapter = SimpleNamespace(
        version=(3, 1, 3), _saved_pc=None, _saved_pc_resolved=False
    )

    assert bridge.saved_pc_setup(adapter, True) is None
    assert captured == {"size": 4, "addr": None, "exit": True}


def test_is_arm_pre_first_task_needs_an_arm_profile(monkeypatch):
    """A non-ARM profile is never a pre-first-task boot state."""
    selection = StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge,
        "arm_boot_state",
        lambda *_a, **_kw: pytest.fail("no ARM boot probe for RISC-V"),
    )

    assert bridge.is_arm_pre_first_task(object()) is False


def test_is_arm_pre_first_task_reads_the_arm_boot_state(monkeypatch):
    """An ARM M-profile profile defers to the boot-state probe."""
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "arm_boot_state", lambda *_a, **_kw: "pre-first-task")

    assert bridge.is_arm_pre_first_task(object()) is True


def test_verified_thread_pc_decodes_through_the_selected_profile(monkeypatch):
    """A verified saved slot yields its PC, and an unproven one yields ``None``."""
    captured: dict[str, object] = {}
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "read_bytes", lambda *_a: None)
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda addr: f"sym_{addr:x}")
    monkeypatch.setattr(
        bridge,
        "decode_verified_saved_pc",
        lambda sp, entry, _sel, **kwargs: (
            captured.update({"sp": sp, "entry": entry, "endian": kwargs["endian"]})
            or SimpleNamespace(pc=0x1234)
        ),
    )

    assert bridge.verified_thread_pc(0x2000, 0x1000, endian="little") == 0x1234
    assert captured == {"sp": 0x2000, "entry": 0x1000, "endian": "little"}

    monkeypatch.setattr(bridge, "decode_verified_saved_pc", lambda *_a, **_kw: None)

    assert bridge.verified_thread_pc(0x2000, 0x1000, endian="little") is None


def test_stack_growth_refuses_an_empty_or_unreadable_span(monkeypatch):
    """A zero-length or unreadable stack edge proves no direction."""
    monkeypatch.setattr(
        bridge,
        "read_bytes",
        lambda *_a: pytest.fail("no read for a zero-length span"),
    )
    assert bridge._stack_growth(0x2000, 0x2000) is None

    monkeypatch.setattr(bridge, "read_bytes", lambda *_a: None)
    assert bridge._stack_growth(0x2000, 0x2100) is None

    monkeypatch.setattr(bridge, "read_bytes", lambda _addr, size: b"\x00" * (size - 1))
    assert bridge._stack_growth(0x2000, 0x2100) is None


def test_thread_owning_sp_needs_a_positive_stack_pointer():
    """A null or negative SP belongs to no thread."""
    assert bridge._thread_owning_sp(object(), 0) is None
    assert bridge._thread_owning_sp(object(), -1) is None


def test_thread_owning_sp_refuses_an_ambiguous_owner(monkeypatch):
    """Two threads claiming one SP is not evidence for either."""

    def fake_thread(addr, size):
        return Thread(name=f"t{addr:x}", address=addr, stack_addr=addr, stack_size=size)

    monkeypatch.setattr(
        bridge,
        "iter_threads",
        lambda _layout: iter([object(), object()]),
    )
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda value, _layout, **_kw: fake_thread(0x2000 + id(value) % 2, 0x1000),
    )

    assert bridge._thread_owning_sp(object(), 0x2100) is None


class _FakeElf:
    """ELF stand-in that answers symbol containment by name."""

    def __init__(self, symbol_name: str | None = None) -> None:
        self.symbol_name = symbol_name

    def function_containing(self, _pc: int):
        if self.symbol_name is None:
            return None
        return SimpleNamespace(name=self.symbol_name)


def _fake_metadata(symbol_name: str | None = None) -> UnwindMetadata:
    """Unwind tables whose ELF answers symbol containment by name."""
    return UnwindMetadata(
        elf=cast(ElfImage, _FakeElf(symbol_name)),
        arch="riscv",
        cfi_tables=(),
        ehabi=None,
        return_register=1,
        frame_pointer_register=8,
    )


def _riscv_backtrace_env(
    monkeypatch,
    *,
    thread=None,
    snapshot_reason="ok",
    snapshot=None,
    nest=0,
    symbol_name=None,
    in_scheduler_symbol=False,
    flag=0,
    current=None,
):
    """Install a verified RISC-V target for ``bridge.backtrace``."""
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    target = thread or Thread(
        name="worker",
        address=0x4000,
        sp=0x2080,
        entry=0x1200,
        stack_addr=0x2000,
        stack_size=0x1000,
        stack_grows_up=False,
    )
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "value_to_thread", lambda *_a, **_kw: target)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: current)
    monkeypatch.setattr(
        bridge,
        "_unwind_metadata",
        lambda _adapter: SimpleNamespace(elf=_FakeElf(symbol_name)),
    )
    values = {"flag": flag, "nest": nest, "from": 0x4090}
    monkeypatch.setattr(
        bridge,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": "flag",
            "rt_interrupt_nest": "nest",
            "rt_interrupt_from_thread": "from",
        }.get(name),
    )
    monkeypatch.setattr(bridge, "read_int", lambda value: values.get(value))
    monkeypatch.setattr(bridge, "read_irq_switch_flag", lambda: flag)
    monkeypatch.setattr(bridge, "read_irq_nest", lambda: nest)
    monkeypatch.setattr(unwind_context, "read_irq_switch_flag", lambda: flag)
    monkeypatch.setattr(unwind_context, "read_irq_nest", lambda: nest)
    monkeypatch.setattr(unwind_context, "selected_cpu_id", lambda: 0)
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (
            _riscv_live_snapshot() if snapshot is None else snapshot,
            snapshot_reason,
        ),
    )
    monkeypatch.setattr(
        bridge, "riscv_pc_in_scheduler_symbol", lambda _elf, _pc: in_scheduler_symbol
    )
    monkeypatch.setattr(bridge, "member_offset", lambda *_a: 0x10)
    monkeypatch.setattr(unwind_context, "riscv_call_args", lambda _xlen: (0x4090, 0))
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _pc: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _pc: None)
    monkeypatch.setattr(
        bridge,
        "unwind_chain",
        lambda *_a, **_kw: UnwindResult(
            (UnwindFrame(0, target.entry, "seed"),),
            "task-exit",
            True,
            False,
            "saved",
            "seed",
        ),
    )
    return SimpleNamespace(layout=object())


def test_live_owner_ignores_a_pending_riscv_switch(monkeypatch):
    """A pending context switch keeps the registered current thread."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, flag=1, current=sentinel)
    monkeypatch.setattr(
        unwind_context, "riscv_snapshot", lambda **_kw: pytest.fail("no snapshot")
    )

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata(),
            bridge._backtrace_context(),
            flag=1,
        )
        is sentinel
    )


def test_live_owner_ignores_an_unreadable_riscv_snapshot(monkeypatch):
    """An unreadable CSR snapshot cannot reassign the live owner."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel)
    monkeypatch.setattr(unwind_context, "riscv_snapshot", lambda **_kw: (None, "x"))

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata(),
            bridge._backtrace_context(),
            flag=0,
        )
        is sentinel
    )


def test_live_owner_keeps_the_thread_inside_a_riscv_isr(monkeypatch):
    """An interrupt nest count keeps the live owner on the current thread."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel, nest=1)

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata(),
            bridge._backtrace_context(),
            flag=0,
        )
        is sentinel
    )


def test_live_owner_reports_boot_for_an_unowned_riscv_scheduler_start(monkeypatch):
    """A scheduler start PC whose SP owns no thread is the boot context."""
    sentinel = object()
    adapter = _riscv_backtrace_env(
        monkeypatch, current=sentinel, symbol_name="rt_system_scheduler_start"
    )
    monkeypatch.setattr(bridge, "_thread_owning_sp", lambda *_args: None)

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata("rt_system_scheduler_start"),
            bridge._backtrace_context(),
            flag=0,
        )
        is None
    )


def test_live_owner_keeps_the_thread_at_a_riscv_scheduler_start_with_an_owner(
    monkeypatch,
):
    """A scheduler start PC whose SP has an owner keeps that owner."""
    sentinel = object()
    adapter = _riscv_backtrace_env(
        monkeypatch, current=sentinel, symbol_name="rt_system_scheduler_start"
    )
    owner = Thread(name="other", address=0x5000, stack_addr=0x2000, stack_size=0x1000)
    monkeypatch.setattr(bridge, "_thread_owning_sp", lambda *_args: owner)

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata("rt_system_scheduler_start"),
            bridge._backtrace_context(),
            flag=0,
        )
        is sentinel
    )


def test_live_owner_ignores_a_non_scheduler_riscv_frame(monkeypatch):
    """A PC outside the scheduler keeps the registered current thread."""
    sentinel = object()
    adapter = _riscv_backtrace_env(
        monkeypatch, current=sentinel, symbol_name="app_main"
    )

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata("app_main"),
            bridge._backtrace_context(),
            flag=0,
        )
        is sentinel
    )


def test_live_owner_ignores_a_riscv_frame_without_symbols(monkeypatch):
    """A PC that resolves no symbol keeps the registered current thread."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel)

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata(),
            bridge._backtrace_context(),
            flag=0,
        )
        is sentinel
    )


def test_live_owner_keeps_the_thread_inside_its_own_stack(monkeypatch):
    """A live SP inside the current thread's stack keeps that thread."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel)
    current = Thread(
        name="worker",
        address=0x4000,
        sp=0x2080,
        stack_addr=0x2000,
        stack_size=0x1000,
    )
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda *_a, **_kw: current,
    )

    assert (
        bridge._resolve_live_owner(
            adapter,
            sentinel,
            _fake_metadata("rt_schedule"),
            bridge._backtrace_context(),
            flag=0,
        )
        is sentinel
    )


def test_live_owner_follows_the_riscv_outgoing_thread(monkeypatch):
    """A live SP outside the current stack names the outgoing thread."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel)
    current = Thread(
        name="worker",
        address=0x4000,
        sp=0x2080,
        stack_addr=0x3000,
        stack_size=0x1000,
    )
    outgoing = Thread(
        name="outgoing", address=0x6000, stack_addr=0x7000, stack_size=0x1000
    )
    monkeypatch.setattr(
        bridge,
        "value_to_thread",
        lambda _value, _layout, **_kw: current,
    )
    monkeypatch.setattr(bridge, "_thread_owning_sp", lambda *_args: outgoing)

    owner = bridge._resolve_live_owner(
        adapter,
        sentinel,
        _fake_metadata("rt_schedule"),
        bridge._backtrace_context(),
        flag=0,
    )

    assert owner is outgoing


def test_live_owner_keeps_the_thread_for_an_unknown_family(monkeypatch):
    """A family with no register model cannot reassign the live owner."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel)
    selection = StackContextSelection(None, "unknown", None, "port-undetermined")

    assert (
        bridge._resolve_live_owner(adapter, sentinel, None, selection, flag=0)
        is sentinel
    )


def test_live_owner_keeps_the_thread_without_image_metadata(monkeypatch):
    """Control-flow ownership needs ELF evidence to place the live PC."""
    sentinel = object()
    adapter = _riscv_backtrace_env(monkeypatch, current=sentinel)
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (_arm_snapshot(pc=0x3100, sp=0x3080, msp=0x3080), "ok"),
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (_riscv_live_snapshot(), "ok"),
    )

    assert (
        bridge._resolve_live_owner(adapter, sentinel, None, selection, flag=0)
        is sentinel
    )


class _RiscvProfile:
    """RISC-V scheduler profile stand-in with the two PC boundaries."""

    def __init__(self, switch_a0_clobber_pc=0x2000, trap_clear_flag_pc=0x2000):
        self.switch_a0_clobber_pc = switch_a0_clobber_pc
        self.trap_clear_flag_pc = trap_clear_flag_pc


def _riscv_current_pc_env(
    monkeypatch,
    *,
    stage=None,
    flag=0,
    live_a0=None,
    profile=None,
    owning=None,
    from_thread_owner=None,
):
    """Install a RISC-V current-context backtrace with a chosen stage."""
    profile = profile or _RiscvProfile()
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge, "_unwind_metadata", lambda _adapter: _fake_metadata("rt_schedule")
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: "current")
    monkeypatch.setattr(bridge, "_resolve_live_owner", lambda *_a, **_kw: "current")
    monkeypatch.setattr(
        bridge, "build_riscv_scheduler_profile", lambda _elf: (profile, "ok")
    )
    monkeypatch.setattr(
        bridge,
        "classify_riscv_stage",
        lambda _profile, _pc: stage,
    )
    monkeypatch.setattr(bridge, "member_offset", lambda *_a: 0x10)
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (
            _riscv_live_snapshot(registers={} if live_a0 is None else {10: live_a0}),
            "ok",
        ),
    )
    monkeypatch.setattr(unwind_context, "riscv_call_args", lambda _xlen: (live_a0, 0))
    monkeypatch.setattr(bridge, "find_thread", lambda *_a: from_thread_owner)
    monkeypatch.setattr(bridge, "_thread_owning_sp", lambda *_a: owning)
    values = {"flag": flag, "from": 0x4090}
    monkeypatch.setattr(
        bridge,
        "eval_identifier",
        lambda name: {
            "rt_thread_switch_interrupt_flag": "flag",
            "rt_interrupt_from_thread": "from",
        }.get(name),
    )
    monkeypatch.setattr(bridge, "read_int", lambda value: values.get(value))
    monkeypatch.setattr(bridge, "read_irq_switch_flag", lambda: flag)
    monkeypatch.setattr(bridge, "read_irq_nest", lambda: 0)
    monkeypatch.setattr(unwind_context, "read_irq_switch_flag", lambda: flag)
    monkeypatch.setattr(unwind_context, "read_irq_nest", lambda: 0)
    monkeypatch.setattr(unwind_context, "selected_cpu_id", lambda: 0)
    monkeypatch.setattr(bridge, "value_address", lambda value: 0x4090 if value else 0)
    captured: dict[str, object] = {}

    def fake_thread(_adapter, value, target, _max_depth):
        captured["value"] = value
        captured["target"] = target
        return BacktraceReport(
            task=target,
            address=0,
            architecture="riscv32",
            method="none",
            source="none",
            complete=True,
            stop_reason="task-exit",
            truncated=False,
            max_depth=32,
            bounds="recorded",
            frames=[],
            messages=[],
        )

    monkeypatch.setattr(bridge, "_backtrace_thread", fake_thread)
    return SimpleNamespace(layout=object()), captured


def test_current_pc_backtrace_follows_the_riscv_a0_owner(monkeypatch):
    """Before the a0 clobber the outgoing TCB is derivable from the live a0."""
    owner = Thread(name="outgoing", address=0x6000)
    adapter, captured = _riscv_current_pc_env(
        monkeypatch,
        stage=SimpleNamespace(name="context-switch-entry", pc=0x1000),
        flag=1,
        live_a0=0x6100,
        from_thread_owner=owner,
    )

    bridge.backtrace(adapter)

    assert captured["value"] is owner


def test_current_pc_backtrace_falls_back_to_the_owning_stack(monkeypatch):
    """After the a0 clobber the owning stack names the outgoing thread."""
    owner = Thread(name="outgoing", address=0x6000)
    adapter, captured = _riscv_current_pc_env(
        monkeypatch,
        stage=SimpleNamespace(name="context-switch-saving", pc=0x3000),
        flag=1,
        live_a0=None,
        owning=owner,
    )

    bridge.backtrace(adapter)

    assert captured["value"] is owner


def test_current_pc_backtrace_follows_the_riscv_trap_owner(monkeypatch):
    """A trap entry with a pending switch reads rt_interrupt_from_thread."""
    owner = Thread(name="outgoing", address=0x6000)
    adapter, captured = _riscv_current_pc_env(
        monkeypatch,
        stage=SimpleNamespace(name="trap-entry", pc=0x3000),
        flag=1,
        from_thread_owner=owner,
    )

    bridge.backtrace(adapter)

    assert captured["value"] is owner


def test_current_pc_backtrace_labels_the_boot_context(monkeypatch):
    """An unaddressable owner is labelled ``<current>``, not ``0x0``."""
    adapter, captured = _riscv_current_pc_env(monkeypatch, flag=0)
    monkeypatch.setattr(bridge, "value_address", lambda _value: 0)

    bridge.backtrace(adapter)

    assert captured["target"] == "<current>"


def test_current_pc_backtrace_needs_a_verified_save_profile(monkeypatch):
    """No verified libcpu profile stops the current-context unwind."""
    selection = StackContextSelection("armv7-m", "arm", None, "unverified-port")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)

    report = bridge.backtrace(SimpleNamespace(layout=object()))

    assert report.stop_reason == "unverified-port"
    assert report.bounds == "unknown"


def test_current_pc_backtrace_requires_the_current_tcb_when_a_switch_pends(
    monkeypatch,
):
    """A pending switch without ``rt_current_thread`` is reported, not guessed."""
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: "flag")
    monkeypatch.setattr(bridge, "read_int", lambda _value: 1)

    report = bridge.backtrace(SimpleNamespace(layout=object()))

    assert report.stop_reason == "scheduler-current-tcb-unavailable"
    assert "while a switch is pending" in report.messages[0]


def test_current_pc_backtrace_reports_an_arm_scheduler_handler(monkeypatch):
    """An ARM halt inside a switch handler has no current TCB to read."""
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    symbol = sorted(ARM_SCHEDULER_SYMBOLS)[0]
    metadata = UnwindMetadata(
        elf=cast(ElfImage, _FakeElf(symbol)),
        arch="arm",
        cfi_tables=(),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: metadata)
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)
    monkeypatch.setattr(
        unwind_context,
        "arm_snapshot",
        lambda: (_arm_snapshot(pc=0x3100, sp=0x3080, msp=0x3080), "ok"),
    )

    report = bridge.backtrace(SimpleNamespace(layout=object()))

    assert report.stop_reason == "scheduler-current-tcb-unavailable"
    assert "inside a scheduler handler" in report.messages[0]


def test_current_pc_backtrace_reports_a_riscv_scheduler_handler(monkeypatch):
    """A RISC-V halt inside scheduler code has no current TCB to read."""
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(
        bridge, "_unwind_metadata", lambda _adapter: _fake_metadata("rt_schedule")
    )
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (_riscv_live_snapshot(pc=0x3000), "ok"),
    )
    monkeypatch.setattr(bridge, "riscv_pc_in_scheduler_symbol", lambda _elf, _pc: True)

    report = bridge.backtrace(SimpleNamespace(layout=object()))

    assert report.stop_reason == "scheduler-current-tcb-unavailable"
    assert "RISC-V scheduler handler" in report.messages[0]


def test_current_pc_backtrace_falls_back_to_the_boot_report(monkeypatch):
    """With no owner, no pending switch, and no CLI symbol the boot path runs."""
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    captured: dict[str, object] = {}
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(bridge, "_unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)
    monkeypatch.setattr(
        bridge,
        "live_boot_backtrace_report",
        lambda **kwargs: captured.update(kwargs) or "boot",
    )

    assert bridge.backtrace(SimpleNamespace(layout=object())) == "boot"
    assert captured["architecture"] == "riscv32"
    assert captured["family"] == "riscv"


def test_backtrace_reports_a_missing_thread(monkeypatch):
    """A thread that is not in the registry is reported, never unwound."""
    monkeypatch.setattr(
        bridge,
        "resolve_thread",
        lambda _target, _layout: ObjectResolution("not_found"),
    )

    report = bridge.backtrace(SimpleNamespace(layout=object()), "ghost")

    assert report.stop_reason == "task-not-found"
    assert report.task == "ghost"
    assert report.frames == []
    assert "ghost" in report.messages[0]


def test_backtrace_reports_an_ambiguous_thread(monkeypatch):
    """An ambiguous thread reference keeps its resolution message."""
    monkeypatch.setattr(
        bridge,
        "resolve_thread",
        lambda _target, _layout: ObjectResolution(
            "ambiguous", message="two threads are named worker"
        ),
    )

    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")

    assert report.stop_reason == "ambiguous-target"
    assert report.messages == ["two threads are named worker"]


def test_backtrace_thread_refuses_an_upward_stack(monkeypatch):
    """Only downward stacks are supported by the recorded-frame unwinder."""
    thread = Thread(
        name="worker",
        address=0x4000,
        sp=0x2080,
        entry=0x1200,
        stack_addr=0x2000,
        stack_size=0x1000,
    )
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "value_to_thread", lambda *_a, **_kw: thread)
    monkeypatch.setattr(bridge, "_stack_growth", lambda *_a: True)
    monkeypatch.setattr(bridge, "find_thread", lambda *_a: "thread-value")

    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")

    assert report.stop_reason == "unsupported-stack-direction"
    assert "only downward stacks are supported" in report.messages[0]


def test_backtrace_thread_refuses_an_unproven_stack_direction(monkeypatch):
    """A direction that neither the config nor the sentinels prove is refused."""
    thread = Thread(
        name="worker",
        address=0x4000,
        sp=0x2080,
        entry=0x1200,
        stack_addr=0x2000,
        stack_size=0x1000,
    )
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(bridge, "value_to_thread", lambda *_a, **_kw: thread)
    monkeypatch.setattr(bridge, "_stack_growth", lambda *_a: None)
    monkeypatch.setattr(bridge, "find_thread", lambda *_a: "thread-value")

    report = bridge.backtrace(SimpleNamespace(layout=object()), "worker")

    assert report.stop_reason == "stack-direction-unavailable"
    assert "cannot be proven" in report.messages[0]


def test_current_pc_backtrace_keeps_the_owner_off_a_scheduler_stage(monkeypatch):
    """A live PC outside every ARM scheduler stage keeps the resolved owner."""
    captured: dict[str, object] = {}
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge, "_unwind_metadata", lambda _adapter: _fake_metadata("app_main")
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: "current")
    monkeypatch.setattr(bridge, "_resolve_live_owner", lambda *_a, **_kw: "current")
    monkeypatch.setattr(bridge, "build_scheduler_profile", lambda _elf: "profile")
    monkeypatch.setattr(
        unwind_context, "arm_snapshot", lambda: (_arm_snapshot(pc=0x1200), "ok")
    )
    monkeypatch.setattr(bridge, "classify_scheduler_stage", lambda *_a: None)
    monkeypatch.setattr(
        bridge,
        "eval_identifier",
        lambda name: "flag" if name == "rt_thread_switch_interrupt_flag" else None,
    )
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)
    monkeypatch.setattr(bridge, "value_address", lambda _value: 0x4000)
    monkeypatch.setattr(
        bridge,
        "_backtrace_thread",
        lambda _adapter, value, _target, _depth: captured.update({"value": value}),
    )

    bridge.backtrace(SimpleNamespace(layout=object()))

    assert captured["value"] == "current"


def test_current_pc_backtrace_keeps_the_owner_without_a_riscv_profile(monkeypatch):
    """An unverified RISC-V profile leaves the resolved owner untouched."""
    adapter, captured = _riscv_current_pc_env(monkeypatch, flag=1)
    monkeypatch.setattr(
        bridge, "build_riscv_scheduler_profile", lambda _elf: (None, "unverified")
    )

    bridge.backtrace(adapter)

    assert captured["value"] == "current"


def test_current_pc_backtrace_keeps_the_owner_without_a_riscv_snapshot(monkeypatch):
    """An unreadable live RISC-V snapshot leaves the resolved owner untouched."""
    adapter, captured = _riscv_current_pc_env(monkeypatch, flag=1)
    monkeypatch.setattr(
        unwind_context, "riscv_snapshot", lambda **_kw: (None, "unreadable")
    )

    bridge.backtrace(adapter)

    assert captured["value"] == "current"


def test_current_pc_backtrace_keeps_the_owner_without_an_outgoing_a0(monkeypatch):
    """An unowned live a0 leaves the resolved owner in place."""
    adapter, captured = _riscv_current_pc_env(
        monkeypatch,
        stage=SimpleNamespace(name="context-switch-entry", pc=0x1000),
        flag=1,
        live_a0=None,
        owning=None,
        from_thread_owner=None,
    )

    bridge.backtrace(adapter)

    assert captured["value"] == "current"


def test_current_pc_backtrace_keeps_the_owner_without_a_trap_owner(monkeypatch):
    """A trap entry whose from-pointer resolves nothing keeps the owner."""
    adapter, captured = _riscv_current_pc_env(
        monkeypatch,
        stage=SimpleNamespace(name="trap-entry", pc=0x3000),
        flag=1,
        from_thread_owner=None,
    )

    bridge.backtrace(adapter)

    assert captured["value"] == "current"


def test_current_pc_backtrace_reports_boot_outside_a_scheduler_symbol(monkeypatch):
    """An ARM live PC outside the switch handlers is the boot context."""
    captured: dict[str, object] = {}
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge, "_unwind_metadata", lambda _adapter: _fake_metadata("app_main")
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)
    monkeypatch.setattr(
        unwind_context, "arm_snapshot", lambda: (_arm_snapshot(pc=0x1200), "ok")
    )
    monkeypatch.setattr(
        bridge,
        "live_boot_backtrace_report",
        lambda **kwargs: captured.update(kwargs) or "boot",
    )

    assert bridge.backtrace(SimpleNamespace(layout=object())) == "boot"


def test_current_pc_backtrace_reports_riscv_boot_outside_a_scheduler_symbol(
    monkeypatch,
):
    """A RISC-V live PC outside scheduler code is the boot context."""
    captured: dict[str, object] = {}
    selection = StackContextSelection("riscv32", "riscv", RISCV32_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge, "_unwind_metadata", lambda _adapter: _fake_metadata("app_main")
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: None)
    monkeypatch.setattr(bridge, "eval_identifier", lambda _name: None)
    monkeypatch.setattr(bridge, "read_int", lambda _value: 0)
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (_riscv_live_snapshot(pc=0x1200), "ok"),
    )
    monkeypatch.setattr(bridge, "riscv_pc_in_scheduler_symbol", lambda _elf, _pc: False)
    monkeypatch.setattr(
        bridge,
        "live_boot_backtrace_report",
        lambda **kwargs: captured.update(kwargs) or "boot",
    )

    assert bridge.backtrace(SimpleNamespace(layout=object())) == "boot"


def test_riscv_scheduler_decision_smp_trap_and_idle_paths(monkeypatch):
    """SMP trap-entry for the current thread and unknown stages defer cleanly."""

    class _SmpProfile:
        smp = True

    current = SimpleNamespace(address=0x4000)
    kwargs = _riscv_decision_kwargs(current=current)
    _patch_riscv_decision(
        monkeypatch,
        flag=0,
        stage=SimpleNamespace(name="trap-entry"),
        profile=_SmpProfile(),
    )
    assert unwind_context._riscv_scheduler_decision(**kwargs) is None
    # Unclassified PC inside SMP defers to the trap handler path.
    _patch_riscv_decision(
        monkeypatch,
        flag=1,
        stage=None,
        snapshot=_riscv_live_snapshot(registers={10: 1, 11: 2}),
        profile=_SmpProfile(),
    )
    assert unwind_context._riscv_scheduler_decision(**kwargs) is None
    # Snapshot with only a0/a1 supplied exercises each live-argument fallback branch.
    seed = _scheduler_seed(stage="switch-entry")
    captured: dict[str, object] = {}
    _patch_riscv_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(name="switch-entry"),
        outcome=seed,
        snapshot=_riscv_live_snapshot(registers={10: 7}),
        profile=_SmpProfile(),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_stage_seed",
        lambda *_args, **kw: captured.update(kw) or seed,
    )
    assert unwind_context._riscv_scheduler_decision(**kwargs) is seed
    assert captured["live_a0"] == 7 and captured["live_a1"] == 2

    _patch_riscv_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(name="switch-entry"),
        outcome=seed,
        snapshot=_riscv_live_snapshot(registers={11: 8}),
        profile=_SmpProfile(),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_stage_seed",
        lambda *_args, **kw: captured.update(kw) or seed,
    )
    assert unwind_context._riscv_scheduler_decision(**kwargs) is seed
    assert captured["live_a0"] == 1 and captured["live_a1"] == 8


def test_riscv_handler_smp_profile_allows_irq_switch_during_trap(monkeypatch):
    from core.elf import ElfImage as _Elf

    class _SmpProfile:
        smp = True

    trap_setup = SimpleNamespace(proven=True)
    _patch_riscv_handler(
        monkeypatch,
        switch_flag=1,
        irq_bounds=(0x2000, 0x3000),
        span=_TrapSpan(),
        nest=1,
        setup=trap_setup,
        snapshot=_riscv_live_snapshot(),
    )
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_scheduler_profile",
        lambda _elf: (_SmpProfile(), "ok"),
    )
    monkeypatch.setattr(
        unwind_context.HandlerSetup,
        "exception_stack",
        staticmethod(lambda *_args: "wrapped"),
    )
    seed = SeedFrame(0x1000, 0x2080, {}, source="current")
    ctx = _riscv_handler_context()
    ctx = replace(ctx, metadata=SimpleNamespace(elf=_Elf(4, "little", 243, (), ())))
    setup = unwind_context._prepare_riscv_handler(
        ctx, seed, None, scheduler_decision=None, exit_pc=None
    )
    assert setup == "wrapped"

    # Non-trap pending switch with an SMP profile falls through to a plain seed.
    _patch_riscv_handler(monkeypatch, switch_flag=1, sp_offset=0x10, from_thread=0x4010)
    monkeypatch.setattr(
        unwind_context,
        "build_riscv_scheduler_profile",
        lambda _elf: (_SmpProfile(), "ok"),
    )
    plain = SeedFrame(0x1000, 0x2080, {}, source="saved")
    ctx2 = _riscv_handler_context(is_current=False)
    ctx2 = replace(ctx2, metadata=SimpleNamespace(elf=_Elf(4, "little", 243, (), ())))
    setup2 = unwind_context._prepare_riscv_handler(
        ctx2, plain, None, scheduler_decision=None, exit_pc=None
    )
    assert isinstance(setup2, HandlerSetup)
    assert setup2.seed is plain


def test_riscv_smp_live_stage_thread_resolves_owner_variants(monkeypatch):
    from rtthread.backtrace import unwind_gdb as bt

    adapter = SimpleNamespace(layout=object())
    owner = Thread(name="owner", address=0x6000)
    monkeypatch.setattr(bt, "_thread_owning_sp", lambda *_a: owner)
    monkeypatch.setattr(bt, "find_thread", lambda *_a: None)
    profile = SimpleNamespace(smp=True)

    def _stage(name):
        return SimpleNamespace(name=name)

    snap = _riscv_live_snapshot(registers={10: 0x6000})
    for name in (
        "context-switch-sp-loaded",
        "switch-interrupt-sp-loaded",
        "cpus-lock-restore",
    ):
        assert (
            bt._riscv_smp_live_stage_thread(adapter, profile, _stage(name), snap, 0x10)
            is owner
        )
    # Fallback register lookup resolves a thread when stack ownership is unknown.
    monkeypatch.setattr(bt, "_thread_owning_sp", lambda *_a: None)
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("cpus-lock-restore"), snap, 0x10
        )
        is None
    )
    monkeypatch.setattr(
        bt, "find_thread", lambda spec, _l: owner if spec == "0x6000" else None
    )
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("cpus-lock-restore"), snap, 0x10
        )
        is owner
    )
    # Switch-to entry/sp-loaded identity resolution paths.
    snap_entry = _riscv_live_snapshot(registers={10: 0x6010})
    found: list[str] = []
    monkeypatch.setattr(
        bt,
        "find_thread",
        lambda spec, _l: found.append(spec) or owner if spec == "0x6000" else None,
    )
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("switch-to-entry"), snap_entry, 0x10
        )
        is owner
    )
    assert found == ["0x6000"]
    snap_sp = _riscv_live_snapshot(registers={11: 0x6000})
    found.clear()
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("switch-to-sp-loaded"), snap_sp, 0x10
        )
        is owner
    )
    assert found and found[0] == "0x6000"
    # switch-to-sp-loaded falls back to stack ownership.
    monkeypatch.setattr(bt, "find_thread", lambda *_a: None)
    monkeypatch.setattr(bt, "_thread_owning_sp", lambda *_a: owner)
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("switch-to-sp-loaded"), snap_sp, 0x10
        )
        is owner
    )
    # switch-to-entry with an unresolvable a0 falls through to the a1/a0 loop,
    # and a zero register reaches the final switch-to-sp-loaded check.
    monkeypatch.setattr(bt, "find_thread", lambda *_a: None)
    monkeypatch.setattr(bt, "_thread_owning_sp", lambda *_a: owner)
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter,
            profile,
            _stage("switch-to-entry"),
            _riscv_live_snapshot(registers={10: 0x6000, 11: 0}),
            0x10,
        )
        is None
    )
    monkeypatch.setattr(bt, "find_thread", lambda *_a: None)
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter,
            profile,
            _stage("switch-to-entry"),
            _riscv_live_snapshot(registers={10: 0, 11: 0}),
            0x10,
        )
        is None
    )
    # Non-SMP / unknown stage returns None.
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, SimpleNamespace(smp=False), _stage("cpus-lock-restore"), snap, 0x10
        )
        is None
    )
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("other-stage"), snap, 0x10
        )
        is None
    )
    assert (
        bt._riscv_smp_live_stage_thread(
            adapter, profile, _stage("cpus-lock-restore"), snap, None
        )
        is None
    )


def test_riscv_smp_incoming_thread_resolves_first_start(monkeypatch):
    from rtthread.backtrace import unwind_gdb as bt

    adapter = SimpleNamespace(layout=object())
    selection = StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok")
    fake_meta = SimpleNamespace(elf=object())
    assert bt._riscv_smp_incoming_thread(adapter, fake_meta, selection) is None
    # Use a real minimal ElfImage dummy subclass recognised by isinstance.
    from core.elf import ElfImage as _Elf

    class _ElfStub(_Elf):
        pass

    meta = SimpleNamespace(elf=_ElfStub(8, "little", 243, (), ()))
    profile = SimpleNamespace(smp=True)
    monkeypatch.setattr(
        bt, "build_riscv_scheduler_profile", lambda _elf: (profile, "ok")
    )
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (None, "unreadable"),
    )
    assert bt._riscv_smp_incoming_thread(adapter, meta, selection) is None
    monkeypatch.setattr(
        unwind_context,
        "riscv_snapshot",
        lambda **_kw: (_riscv_live_snapshot(), "ok"),
    )
    monkeypatch.setattr(bt, "classify_riscv_stage", lambda *_a: None)
    assert bt._riscv_smp_incoming_thread(adapter, meta, selection) is None
    monkeypatch.setattr(
        bt, "classify_riscv_stage", lambda *_a: SimpleNamespace(name="restore-window")
    )
    assert bt._riscv_smp_incoming_thread(adapter, meta, selection) is None
    # Non-SMP profile is refused.
    monkeypatch.setattr(
        bt,
        "build_riscv_scheduler_profile",
        lambda _elf: (SimpleNamespace(smp=False), "ok"),
    )
    assert bt._riscv_smp_incoming_thread(adapter, meta, selection) is None
    # Valid first-start stage resolves through the helper.
    monkeypatch.setattr(
        bt, "build_riscv_scheduler_profile", lambda _elf: (profile, "ok")
    )
    monkeypatch.setattr(
        bt, "classify_riscv_stage", lambda *_a: SimpleNamespace(name="switch-to-entry")
    )
    monkeypatch.setattr(bt, "member_offset", lambda *_a: 0x10)
    owner = Thread(name="owner", address=0x6000)
    monkeypatch.setattr(
        bt,
        "_riscv_smp_live_stage_thread",
        lambda *_a: owner,
    )
    assert bt._riscv_smp_incoming_thread(adapter, meta, selection) is owner


def test_riscv_smp_current_pc_stage_override_and_live_owner_gate(monkeypatch):
    from rtthread.backtrace import unwind_gdb as bt

    # _riscv_smp_live_stage_thread path inside _current_pc_backtrace.
    class _SmpProfile:
        smp = True

    owner = Thread(name="owner", address=0x6000)
    adapter, captured = _riscv_current_pc_env(
        monkeypatch,
        stage=SimpleNamespace(name="context-switch-sp-loaded", pc=0x3000),
        flag=0,
        profile=_SmpProfile(),
        owning=owner,
    )
    monkeypatch.setattr(bt, "member_offset", lambda *_a: 0x10)
    bridge.backtrace(adapter)
    assert captured["value"] is owner

    # ARM live-owner branch where snapshot is None retains the owner.
    selection = StackContextSelection("armv7-m", "arm", ARMV7M_INTEGER, "ok")
    monkeypatch.setattr(bridge, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bridge, "_unwind_metadata", lambda _adapter: _fake_metadata("app_main")
    )
    monkeypatch.setattr(bridge, "get_current_thread", lambda: "current")
    monkeypatch.setattr(bridge, "_resolve_live_owner", lambda *_a, **_kw: "current")
    monkeypatch.setattr(bridge, "build_scheduler_profile", lambda _elf: "profile")
    monkeypatch.setattr(bridge, "classify_scheduler_stage", lambda *_a: None)
    monkeypatch.setattr(unwind_context, "arm_snapshot", lambda: (None, "unavailable"))
    monkeypatch.setattr(bridge, "eval_identifier", lambda _n: None)
    monkeypatch.setattr(bridge, "read_int", lambda _v: 0)
    monkeypatch.setattr(bridge, "value_address", lambda _v: 0x4000)
    monkeypatch.setattr(
        bridge,
        "_backtrace_thread",
        lambda _a, value, _t, _d: captured.update({"value": value}),
    )
    bridge.backtrace(SimpleNamespace(layout=object()))
    assert captured["value"] == "current"

    # RISC-V boot path with scheduler symbol check false/true branches covered by existing tests;
    # also cover ARM live handler snapshot branch where snapshot exists but symbol matches.
    monkeypatch.setattr(
        unwind_context, "arm_snapshot", lambda: (_arm_snapshot(pc=0x1200), "ok")
    )
    monkeypatch.setattr(bridge, "riscv_pc_in_scheduler_symbol", lambda *_a: False)
    bridge.backtrace(SimpleNamespace(layout=object()))
    assert captured["value"] == "current"


def test_riscv_smp_signal_seed_root_survives_task_exit_root(monkeypatch):
    from core.backtrace.unwind_gdb import HandlerSetup
    from rtthread.backtrace import unwind_gdb as bt

    thread = Thread(
        name="gdr_sig",
        address=0x4000,
        sp=0x2080,
        entry=0x1200,
        stack_addr=0x2000,
        stack_size=0x1000,
        stack_grows_up=False,
    )
    seed = SeedFrame(
        0x2000, 0x2080, {}, source="saved", root_pc=0x2000, root_reason="signal-entry"
    )
    monkeypatch.setattr(bt, "value_to_thread", lambda *_a, **_kw: thread)
    monkeypatch.setattr(
        bt,
        "_backtrace_context",
        lambda: StackContextSelection("riscv64", "riscv", RISCV64_INTEGER, "ok"),
    )
    monkeypatch.setattr(bt, "_stack_growth", lambda *_a: False)
    monkeypatch.setattr(bt, "get_current_thread", lambda: None)
    monkeypatch.setattr(bt, "_unwind_metadata", lambda _adapter: None)
    monkeypatch.setattr(bt, "read_irq_switch_flag", lambda: 0)
    monkeypatch.setattr(bt, "_resolve_live_owner", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        bt.unwind_context,
        "resolve_target_seed",
        lambda _ctx: (seed, None, None, None, None),
    )
    monkeypatch.setattr(bt.unwind_context, "exit_pc", lambda: 0x9000)
    captured: dict[str, SeedFrame] = {}
    monkeypatch.setattr(
        bt.unwind_context,
        "prepare_handler_setup",
        lambda _ctx, seed, *_a, **_kw: (
            captured.update({"seed": seed}) or HandlerSetup(seed=seed, fault=None)
        ),
    )
    monkeypatch.setattr(bt, "unwind_task_report", lambda *_a, **_kw: "report")
    assert (
        bt._backtrace_thread(SimpleNamespace(layout=object()), "value", "gdr_sig", 8)
        == "report"
    )
    assert captured["seed"].root_reason == "signal-entry"
    assert captured["seed"].root_pc == 0x2000


def test_arm_current_pc_boot_path_tolerates_an_unreadable_snapshot(monkeypatch):
    from typing import cast

    from core.stack_frame_parser import SavedStackContext
    from rtthread.backtrace import unwind_gdb as bt

    selection = StackContextSelection(
        "armv7-m",
        "arm",
        cast(SavedStackContext, SimpleNamespace(verified=True)),
        "ok",
    )
    sentinel = object()
    monkeypatch.setattr(bt, "get_current_thread", lambda: None)
    monkeypatch.setattr(bt, "_backtrace_context", lambda: selection)
    monkeypatch.setattr(
        bt, "_unwind_metadata", lambda _a: SimpleNamespace(elf=object())
    )
    monkeypatch.setattr(bt, "read_int", lambda _v: 0)
    monkeypatch.setattr(bt, "eval_identifier", lambda _n: None)
    monkeypatch.setattr(bt, "_resolve_live_owner", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        bt.unwind_context, "arm_snapshot", lambda: (None, "live-registers-unavailable")
    )
    monkeypatch.setattr(bt, "live_boot_backtrace_report", lambda **_kw: sentinel)
    assert bt._current_pc_backtrace(SimpleNamespace(layout=object()), 8) is sentinel


def test_scheduler_decision_returns_non_pendsv_seed_unchanged(monkeypatch):
    seed = _scheduler_seed(stage="svc-entry")
    _patch_arm_decision(
        monkeypatch,
        flag=1,
        stage=SimpleNamespace(function="SVC_Handler", name="svc-entry"),
        outcome=seed,
    )
    assert unwind_context._scheduler_decision(**_arm_decision_kwargs()) is seed
