"""Armv7-M synchronous-fault precision and handler setup (synthetic)."""

from __future__ import annotations

import struct

import pytest

from core.backtrace.unwind import SeedFrame
from core.backtrace.unwind_arm import (
    arm_fault_precision,
    armv7m_exception_return_candidate,
    armv7m_exception_transition,
    prepare_arm_handler_unwind,
    resolve_arm_irq_stack_bounds,
    resolve_arm_irq_stack_bounds_detail,
)
from core.backtrace.unwind_segments import StackSegment
from tests.unit.core.test_unwind import _Memory

CFSR = 0xE000ED28
HFSR = 0xE000ED2C
MMFAR = 0xE000ED34
BFAR = 0xE000ED38

TASK = StackSegment(
    "task:worker", "worker", 0x2000, 0x2200, "task-recorded", "process", "task"
)
IRQ = StackSegment(
    "exception:3",
    "exception:3",
    0x3000,
    0x4000,
    "linker:irq-stack",
    "main",
    "exception",
)


def _regs(cfsr: int, hfsr: int, mmfar: int = 0, bfar: int = 0):
    return _Memory(
        {
            CFSR: struct.pack("<I", cfsr),
            HFSR: struct.pack("<I", hfsr),
            MMFAR: struct.pack("<I", mmfar),
            BFAR: struct.pack("<I", bfar),
        }
    )


def test_m0_fault_is_imprecise_without_target_reads():
    precision = arm_fault_precision(3, "armv6-m", read=_Memory({}))
    assert not precision.precise
    assert precision.fault == "HardFault"


def test_unreadable_scB_registers_fail_closed():
    precision = arm_fault_precision(3, "armv7-m", read=_Memory({}))
    assert not precision.precise
    assert precision.fault == "unknown"


@pytest.mark.parametrize("number", [3, 4, 5, 6])
def test_vector_fetch_and_debug_event_are_imprecise(number):
    for hfsr, name in ((0x02, "VECTTBL"), (0x80000000, "DEBUGEVT")):
        precision = arm_fault_precision(number, "armv7-m", read=_regs(0, hfsr))
        assert not precision.precise
        assert name in precision.fault


@pytest.mark.parametrize(
    "cfsr",
    [0x10, 0x08, 0x20, 0x1000, 0x0800, 0x2000, 0x0400],
)
def test_stacking_and_async_bus_faults_are_imprecise(cfsr):
    precision = arm_fault_precision(5, "armv7-m", read=_regs(cfsr, 0x40000000))
    assert not precision.precise
    assert precision.fault.startswith("imprecise:")


@pytest.mark.parametrize(
    "cfsr",
    [0x00010000, 0x00020000, 0x00040000, 0x00080000, 0x01000000, 0x02000000],
)
def test_usage_fault_bits_are_precise(cfsr):
    precision = arm_fault_precision(6, "armv7-m", read=_regs(cfsr, 0))
    assert precision.precise
    assert precision.fault.startswith("UsageFault:")


def test_usage_fault_without_cause_is_imprecise():
    precision = arm_fault_precision(6, "armv7-m", read=_regs(0, 0))
    assert not precision.precise


@pytest.mark.parametrize("cfsr", [0x01, 0x02, 0x81, 0x82])
def test_memmanage_access_violations_are_precise(cfsr):
    precision = arm_fault_precision(4, "armv7-m", read=_regs(cfsr, 0, mmfar=0x20001000))
    assert precision.precise
    assert precision.fault.startswith("MemManage:")
    if cfsr & 0x80:
        assert "MMFAR=" in precision.evidence


def test_memmanage_without_cause_is_imprecise():
    precision = arm_fault_precision(4, "armv7-m", read=_regs(0, 0))
    assert not precision.precise


def test_precise_bus_fault_requires_preciserr_and_bfarvalid():
    precise = arm_fault_precision(
        5, "armv7-m", read=_regs(0x0200 | 0x8000, 0, bfar=0x20002000)
    )
    assert precise.precise
    assert "BFAR=" in precise.evidence
    for cfsr in (0x0200, 0x8000, 0):
        imprecise = arm_fault_precision(5, "armv7-m", read=_regs(cfsr, 0))
        assert not imprecise.precise


def test_instruction_bus_fault_is_precise_without_bfar():
    precision = arm_fault_precision(5, "armv7-m", read=_regs(0x0100, 0))
    assert precision.precise
    assert precision.fault == "BusFault:IBUSERR"


def test_escalated_hardfault_requires_forced_and_precise_cfsr():
    assert not arm_fault_precision(3, "armv7-m", read=_regs(0x00010000, 0)).precise
    assert not arm_fault_precision(3, "armv7-m", read=_regs(0, 0x40000000)).precise
    precise = arm_fault_precision(3, "armv7-m", read=_regs(0x00010000, 0x40000000))
    assert precise.precise
    assert precise.fault.startswith("HardFault:escalated-UsageFault:")
    mem = arm_fault_precision(3, "armv7-m", read=_regs(0x02, 0x40000000))
    assert mem.precise
    bus = arm_fault_precision(
        3, "armv7-m", read=_regs(0x0200 | 0x8000, 0x40000000, bfar=0x20002000)
    )
    assert bus.precise
    ibus = arm_fault_precision(3, "armv7-m", read=_regs(0x0100, 0x40000000))
    assert ibus.precise


def _fault_seed(number: int = 6):
    return SeedFrame(
        0x1004,
        0x3010,
        {13: 0x3010, 14: 0xFFFFFFFD},
        source="current",
        process_sp=0x2100,
        exception_number=number,
    )


def test_prepare_refuses_imprecise_fault_before_bounds():
    seed = _fault_seed(6)
    result = prepare_arm_handler_unwind(
        seed,
        "armv7-m",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=_Memory({}),
    )
    assert isinstance(result, tuple) and result[0] == "fault-frame-imprecise"


def test_prepare_admits_precise_usage_fault_with_evidence():
    seed = _fault_seed(6)
    read = _regs(0x00010000, 0)
    setup = prepare_arm_handler_unwind(
        seed,
        "armv7-m",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=read,
    )
    assert not isinstance(setup, tuple)
    assert setup.fault is not None and setup.fault.precise
    assert setup.fault.fault.startswith("UsageFault:")
    assert setup.exception_detector is armv7m_exception_return_candidate
    assert setup.exception_hook is armv7m_exception_transition


def test_prepare_refuses_m0_fault_without_cfsr():
    seed = _fault_seed(3)
    result = prepare_arm_handler_unwind(
        seed,
        "armv6-m",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=_Memory({}),
    )
    assert isinstance(result, tuple) and result[0] == "fault-frame-imprecise"


def test_prepare_admits_mainline_fault_only():
    seed = _fault_seed(6)
    setup = prepare_arm_handler_unwind(
        seed,
        "armv8-m.mainline",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=_regs(0x00010000, 0),
    )
    assert not isinstance(setup, tuple)
    assert setup.fault is not None and setup.fault.precise


def test_prepare_admits_mainline_external_irq():
    seed = _fault_seed(24)
    setup = prepare_arm_handler_unwind(
        seed,
        "armv8-m.mainline",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=_Memory({}),
    )
    assert not isinstance(setup, tuple)
    assert setup.fault is None


def test_prepare_refuses_mainline_secure_fault_as_unsupported():
    seed = _fault_seed(7)
    result = prepare_arm_handler_unwind(
        seed,
        "armv8-m.mainline",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 511,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=_regs(0, 0),
    )
    assert isinstance(result, tuple) and result[0] == "unsupported-exception-model"
    assert "SecureFault" in result[1]


def _systick_seed(number: int = 15):
    return SeedFrame(
        0x1004,
        0x3010,
        {13: 0x3010, 14: 0xFFFFFFFD},
        source="current",
        process_sp=0x2100,
        exception_number=number,
    )


def test_prepare_admits_mainline_systick_with_default_guard():
    from core.backtrace.unwind_arm import arm_exception_guard

    setup = prepare_arm_handler_unwind(
        _systick_seed(),
        "armv8-m.mainline",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        guard_fn=arm_exception_guard,
        read=_Memory({}),
    )
    assert not isinstance(setup, tuple)
    assert setup.fault is None
    assert setup.exception_detector is armv7m_exception_return_candidate


def test_prepare_refuses_mainline_systick_when_guard_rejects():
    result = prepare_arm_handler_unwind(
        _systick_seed(),
        "armv8-m.mainline",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: (0x3000, 0x4000),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        guard_fn=lambda *_a: "unsupported-exception-model",
        read=_Memory({}),
    )
    assert isinstance(result, tuple) and result[0] == "unsupported-exception-model"


def test_baseline_table_has_no_configurable_faults():
    from core.backtrace.unwind_arm import armv8m_baseline_exception_number_kind as kind

    assert kind(0) == "thread"
    assert kind(2) == "system" and kind(15) == "system"
    assert kind(3) == "fault"
    assert kind(11) == "scheduler" and kind(14) == "scheduler"
    for number in (1, 4, 5, 6, 7, 8, 9, 10, 12, 13, 48, 511):
        assert kind(number) == "invalid", number
    for number in (16, 24, 47):
        assert kind(number) == "external", number


def test_mainline_table_keeps_secure_fault_as_fault_for_seed_validity():
    from core.backtrace.unwind_arm import armv8m_mainline_exception_number_kind as kind

    assert kind(0) == "thread"
    assert kind(7) == "fault"
    for number in (3, 4, 5, 6):
        assert kind(number) == "fault", number
    assert kind(2) == "system" and kind(12) == "system" and kind(15) == "system"
    assert kind(11) == "scheduler" and kind(14) == "scheduler"
    for number in (1, 8, 9, 10, 13, 512):
        assert kind(number) == "invalid", number
    for number in (16, 24, 511):
        assert kind(number) == "external", number


def test_dispatcher_routes_each_isa_to_its_own_table():
    from core.backtrace.unwind_arm import arm_exception_number_kind as dispatch

    assert dispatch("armv6-m", 4) == "invalid"
    assert dispatch("armv7-m", 4) == "fault"
    assert dispatch("armv7e-m", 6) == "fault"
    assert dispatch("armv8-m.baseline", 4) == "invalid"
    assert dispatch("armv8-m.baseline", 3) == "fault"
    assert dispatch("armv8-m.mainline", 7) == "fault"
    assert dispatch("armv8-m.mainline", 13) == "invalid"
    assert dispatch(None, 24) == "invalid"
    assert dispatch("armv7-a", 24) == "invalid"
    assert dispatch("riscv", 24) == "invalid"


def test_exception_guard_refuses_nested_fault_and_admits_system_and_external_irq():
    from core.backtrace.unwind_arm import arm_exception_guard

    assert arm_exception_guard(3, 0x1000, "armv7-m") == "exception-frame-type-unproven"
    assert (
        arm_exception_guard(7, 0x1000, "armv8-m.mainline")
        == "exception-frame-type-unproven"
    )
    assert arm_exception_guard(2, 0x1000, "armv6-m") is None
    assert arm_exception_guard(2, 0x1000, "armv7-m") is None
    assert arm_exception_guard(2, 0x1000, "armv7e-m") is None
    assert arm_exception_guard(2, 0x1000, "armv8-m.mainline") is None
    assert arm_exception_guard(12, 0x1000, "armv6-m") == "exception-number-invalid"
    assert arm_exception_guard(12, 0x1000, "armv7-m") is None
    assert arm_exception_guard(12, 0x1000, "armv7e-m") is None
    assert arm_exception_guard(12, 0x1000, "armv8-m.mainline") is None
    assert arm_exception_guard(15, 0x1000, "armv7-m") is None
    assert arm_exception_guard(15, 0x1000, "armv8-m.mainline") is None
    assert arm_exception_guard(24, 0x1000, "armv8-m.mainline") is None
    assert arm_exception_guard(24, 0x1000, "armv7-m") is None


@pytest.mark.parametrize(
    "number,reason",
    [
        (2, None),
        (12, None),
        (15, None),
        (24, None),
        (11, "scheduler-transition-unproven"),
        (14, "scheduler-transition-unproven"),
        (3, "exception-frame-type-unproven"),
        (1, "exception-number-invalid"),
    ],
)
def test_arm_exception_guard_admits_system_and_external_exceptions(number, reason):
    from core.backtrace.unwind_arm import arm_exception_guard

    assert arm_exception_guard(number, 0x1000) == reason
    assert arm_exception_guard(12, 0x1000, "armv6-m") == ("exception-number-invalid")
    assert arm_exception_guard(2, 0x1000, "armv6-m") is None


@pytest.mark.parametrize(
    "number,limit,reason",
    [
        (15, 15, None),
        (24, 47, None),
        (48, 47, "exception-number-unimplemented"),
        (11, 47, "scheduler-transition-unproven"),
    ],
)
def test_arm_capacity_guard_keeps_external_bounds(number, limit, reason):
    from core.backtrace.unwind_arm import arm_capacity_exception_guard

    assert arm_capacity_exception_guard(limit, "armv7-m")(number, 0x1000) == reason


def test_non_fault_exception_numbers_are_not_precise():
    calls: list[int] = []

    def read(address: int, _size: int) -> bytes:
        calls.append(address)
        return bytes(4)

    verdict = arm_fault_precision(11, "armv7-m", read=read)

    assert verdict.precise is False
    assert verdict.fault == "non-fault"
    assert "11" in verdict.evidence
    assert calls == []


def test_unreadable_fault_registers_via_runtime_error_fail_closed():
    def read(_address: int, _size: int) -> bytes:
        raise RuntimeError("no target memory")

    verdict = arm_fault_precision(6, "armv7-m", read=read)

    assert verdict.precise is False
    assert verdict.fault == "unknown"


def test_fault_address_registers_report_unreadable_evidence():
    from core.backtrace.unwind_arm import CFSR_BFARVALID, CFSR_DACCVIOL, CFSR_MMARVALID

    def read(address: int, _size: int) -> bytes | None:
        if address == CFSR:
            return struct.pack("<I", CFSR_MMARVALID | CFSR_BFARVALID | CFSR_DACCVIOL)
        if address == HFSR:
            return struct.pack("<I", 0)
        return None

    verdict = arm_fault_precision(4, "armv7-m", read=read)

    assert verdict.precise is True
    assert "MMFAR-unreadable" in verdict.evidence
    assert "BFAR-unreadable" in verdict.evidence


def _single_bit_regs(bit: int):
    def read(address: int, _size: int) -> bytes | None:
        if address == CFSR:
            return struct.pack("<I", bit)
        if address == HFSR:
            return struct.pack("<I", 0)
        return None

    return read


def test_memmanage_escalated_usage_fault_is_precise():
    from core.backtrace.unwind_arm import CFSR_UNDEFINSTR

    verdict = arm_fault_precision(4, "armv7-m", read=_single_bit_regs(CFSR_UNDEFINSTR))

    assert verdict.precise is True
    assert verdict.fault == "MemManage:escalated-UsageFault:UNDEFINSTR"


def test_busfault_escalated_usage_fault_is_precise():
    from core.backtrace.unwind_arm import CFSR_INVSTATE

    verdict = arm_fault_precision(5, "armv7-m", read=_single_bit_regs(CFSR_INVSTATE))

    assert verdict.precise is True
    assert verdict.fault == "BusFault:escalated-UsageFault:INVSTATE"


def test_armv8m_mainline_transition_decodes_the_shared_frame():
    from core.backtrace.unwind_arm import armv8m_mainline_exception_transition
    from core.backtrace.unwind_segments import ExceptionTransitionContext

    frame = struct.pack("<8I", 1, 2, 3, 4, 12, 0x1101, 0x1010, 0x01000019)
    context = ExceptionTransitionContext(
        value=0xFFFFFFF1,
        registers={13: 0x3010, 14: 0xFFFFFFF1},
        frame_sp=0x3010,
        current_segment=IRQ,
        segments={TASK.ident: TASK, IRQ.ident: IRQ},
        process_sp=0x2100,
        read=_Memory({0x3010: frame}),
        stkalign=True,
        remaining_exception_bytes=256,
    )

    result = armv8m_mainline_exception_transition(context)

    assert not isinstance(result, str) and result is not None
    assert result.pc == 0x1010
    assert result.evidence.startswith("EXC_RETURN=0xfffffff1 handler/main")
    assert result.source == "armv7m-basic-exception-frame"


class _BoundsElf:
    """ELF stand-in exposing stack and vector sections without symbol access."""

    def __init__(self, sections: dict[str, tuple[int, bytes]]) -> None:
        self._sections = dict(sections)

    def section_bounds(self, name: str) -> tuple[int, int] | None:
        entry = self._sections.get(name)
        return None if entry is None else (entry[0], entry[0] + len(entry[1]))


def _fallback_bounds(**overrides: int):
    symbols = {
        "__gdr_irq_stack_low": 0x3000,
        "__gdr_irq_stack_top": 0x4000,
        "__StackLimit": 0x3000,
        "__StackTop": 0x4000,
        **overrides,
    }
    elf = _BoundsElf(
        {
            ".irq_stack": (0x5000, bytes(0x1000)),
            ".isr_vector": (0, struct.pack("<I", 0x7000)),
        }
    )
    read = _Memory({0xE000ED08: struct.pack("<I", 0), 0: struct.pack("<I", 0x7000)})
    return symbols.get, elf, read


@pytest.mark.parametrize("core_id", [None, 0])
def test_core_zero_and_none_keep_four_tier_resolution(core_id):
    assert resolve_arm_irq_stack_bounds_detail(
        symbol_lookup={
            "__gdr_irq_stack_low": 0x3000,
            "__gdr_irq_stack_top": 0x4000,
        }.get,
        read=lambda _a, _s: None,
        elf=None,
        core_id=core_id,
    ) == (0x3000, 0x4000, "linker:__gdr_irq_stack_low..__gdr_irq_stack_top")
    assert resolve_arm_irq_stack_bounds_detail(
        symbol_lookup={"__StackLimit": 0x3100, "__StackTop": 0x4100}.get,
        read=lambda _a, _s: None,
        elf=None,
        core_id=core_id,
    ) == (0x3100, 0x4100, "linker:__StackLimit..__StackTop")
    assert resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=lambda _name: None,
        read=lambda _a, _s: None,
        elf=_BoundsElf({".irq_stack": (0x5000, bytes(0x1000))}),
        core_id=core_id,
    ) == (0x5000, 0x6000, "section:.irq_stack")
    assert resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=lambda _name: None,
        read=_Memory({0xE000ED08: struct.pack("<I", 0), 0: struct.pack("<I", 0x7000)}),
        elf=None,
        live_msp=0x6FC0,
        core_id=core_id,
    ) == (0x6FC0, 0x7000, "msp:live..vector[0]")


@pytest.mark.parametrize("core_id", [1, 2])
def test_nonzero_core_resolves_only_its_explicit_symbol_pair(core_id):
    low_name = f"__gdr_irq_stack_low_cpu{core_id}"
    top_name = f"__gdr_irq_stack_top_cpu{core_id}"
    symbol_lookup, elf, read = _fallback_bounds(**{low_name: 0x5100, top_name: 0x6100})
    assert resolve_arm_irq_stack_bounds_detail(
        symbol_lookup=symbol_lookup,
        read=read,
        elf=elf,
        live_msp=0x6FC0,
        core_id=core_id,
    ) == (0x5100, 0x6100, f"linker:{low_name}..{top_name}")
    assert resolve_arm_irq_stack_bounds(
        symbol_lookup=symbol_lookup,
        read=read,
        elf=elf,
        live_msp=0x6FC0,
        core_id=core_id,
    ) == (0x5100, 0x6100)


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"__gdr_irq_stack_low_cpu1": 0x5100},
        {"__gdr_irq_stack_top_cpu1": 0x6100},
        {"__gdr_irq_stack_low_cpu1": 0, "__gdr_irq_stack_top_cpu1": 0x6100},
        {"__gdr_irq_stack_low_cpu1": 0x5100, "__gdr_irq_stack_top_cpu1": 0},
        {"__gdr_irq_stack_low_cpu1": 0x5101, "__gdr_irq_stack_top_cpu1": 0x6100},
        {"__gdr_irq_stack_low_cpu1": 0x5100, "__gdr_irq_stack_top_cpu1": 0x6102},
        {"__gdr_irq_stack_low_cpu1": 0x6100, "__gdr_irq_stack_top_cpu1": 0x6100},
        {"__gdr_irq_stack_low_cpu1": 0x6200, "__gdr_irq_stack_top_cpu1": 0x6100},
    ],
)
def test_nonzero_core_invalid_bounds_fail_closed_without_cpu0_fallback(overrides):
    symbol_lookup, elf, read = _fallback_bounds(**overrides)
    assert (
        resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=symbol_lookup,
            read=read,
            elf=elf,
            live_msp=0x6FC0,
            task_bounds=(0x2000, 0x2200),
            core_id=1,
        )
        is None
    )
    assert (
        resolve_arm_irq_stack_bounds(
            symbol_lookup=symbol_lookup,
            read=read,
            elf=elf,
            live_msp=0x6FC0,
            task_bounds=(0x2000, 0x2200),
            core_id=1,
        )
        is None
    )


@pytest.mark.parametrize("core_id", [-1, -2])
def test_negative_core_id_fails_closed_even_with_signed_symbol_names(core_id):
    symbol_lookup, elf, read = _fallback_bounds(
        **{
            f"__gdr_irq_stack_low_cpu{core_id}": 0x5100,
            f"__gdr_irq_stack_top_cpu{core_id}": 0x6100,
        }
    )
    assert (
        resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=symbol_lookup,
            read=read,
            elf=elf,
            live_msp=0x6FC0,
            core_id=core_id,
        )
        is None
    )
    assert (
        resolve_arm_irq_stack_bounds(
            symbol_lookup=symbol_lookup,
            read=read,
            elf=elf,
            live_msp=0x6FC0,
            core_id=core_id,
        )
        is None
    )


def test_handler_prepare_reports_unavailable_nonzero_core_bounds():
    symbol_lookup, elf, read = _fallback_bounds()
    result = prepare_arm_handler_unwind(
        _systick_seed(),
        "armv8-m.mainline",
        scheduler_running=lambda: True,
        irq_stack_bounds=lambda: resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=symbol_lookup,
            read=read,
            elf=elf,
            live_msp=0x3010,
            core_id=1,
        ),
        capacity_reader=lambda: 47,
        stkalign_reader=lambda: True,
        vector_entry_reader=lambda _number: None,
        read=read,
    )
    assert isinstance(result, tuple)
    assert result[0] == "exception-stack-bounds-unavailable"
