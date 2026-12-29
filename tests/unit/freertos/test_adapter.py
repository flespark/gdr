"""Unit tests for FreeRTOS adapter summaries."""

from __future__ import annotations

import pytest

import freertos.adapter as adapter_module
import freertos.navigation as navigation
from core.stack_frame_parser import StackContextSelection
from freertos.backtrace.unwind import (
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
)
from freertos.layout import (
    FreeRtosConfig,
    FreeRtosLayout,
    build_layout,
)
from freertos.navigation import DiscoveredObject


def test_value_to_task_preserves_the_complete_intermediate_model(monkeypatch):
    """TCB conversion retains RTOS-specific fields even if a table hides them."""
    config = FreeRtosConfig(
        smp=True,
        stack_end_field="pxEndOfStack",
        tcb_fields=frozenset(
            {
                "uxBasePriority",
                "ulRunTimeCounter",
                "xTaskRunState",
                "uxCoreAffinityMask",
            }
        ),
    )
    layout = build_layout(config, (10, 5, 1))
    raw = object()
    values = {
        "name": "worker",
        "top_of_stack": 0x1180,
        "stack_base": 0x1000,
        "stack_end": 0x1200,
        "current_priority": 4,
        "base_priority": 3,
        "runtime_counter": 0,
        "core_affinity": 3,
    }
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _value, _layout, field_name: values.get(field_name),
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda value: value)
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    # Stack is readable but never filled with the watermark byte.
    monkeypatch.setattr(
        adapter_module, "read_bytes", lambda _addr, _size: b"\x00" * 512
    )
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)

    task = adapter_module.value_to_task(raw, "Running", 0, layout)

    assert task == adapter_module.FreeRtosTask(
        name="worker",
        address=0x2000,
        state="Running",
        current_priority=4,
        base_priority=3,
        top_of_stack=0x1180,
        stack_base=0x1000,
        stack_end=0x1200,
        stack_size=0x204,
        stack_used=0x84,
        high_water_mark=None,
        runtime_counter=0,
        core=0,
        core_affinity=3,
    )


@pytest.mark.parametrize("fill_bytes", [128, 472, None])
@pytest.mark.parametrize("word_bytes", [4, 8])
@pytest.mark.parametrize("read_delta", [0, -4])
def test_value_to_task_computes_high_water_from_the_stack_bytes(
    monkeypatch, fill_bytes, word_bytes, read_delta
):
    """Historical fill usage wins unless saved SP proves greater occupancy."""
    layout = build_layout(FreeRtosConfig(stack_end_field="pxEndOfStack"), (10, 3, 1))
    raw = object()
    values = {
        "top_of_stack": 0x1180,
        "stack_base": 0x1000,
        "stack_end": 0x1200,
        "current_priority": 2,
    }
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _value, _layout, field_name: values.get(field_name),
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "w")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(
        adapter_module,
        "read_bytes",
        lambda _addr, size: (
            b"\xa5" * (size if fill_bytes is None else fill_bytes)
            + b"\x00" * (0 if fill_bytes is None else size - fill_bytes)
        )[: size + read_delta],
    )
    monkeypatch.setattr(adapter_module, "_stack_type_size", lambda _layout: word_bytes)
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)

    task = adapter_module.value_to_task(raw, "Ready", None, layout)

    assert task.stack_size == 512 + word_bytes
    assert task.stack_used == 128 + word_bytes
    if read_delta:
        assert task.high_water_mark is None
        return
    assert task.high_water_mark is not None
    assert task.stack_used is not None and task.stack_size is not None
    assert task.stack_used <= task.high_water_mark <= task.stack_size
    if fill_bytes == 128:
        assert task.high_water_mark == 512 + word_bytes - fill_bytes
    else:
        # Partly or entirely untouched reserved slots are still occupied.
        assert task.high_water_mark == task.stack_used


def test_high_water_unavailable_without_recorded_stack_end(monkeypatch):
    """Saved SP is not stack capacity: no maximum-used estimate without bounds."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))  # no stack_end_field
    values = {
        "top_of_stack": 0x1180,
        "stack_base": 0x1000,
        "current_priority": 2,
    }
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _value, _layout, field_name: values.get(field_name),
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "w")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    read_bytes_calls: list[tuple[int, int]] = []

    def spy_read_bytes(addr: int, size: int) -> bytes:
        read_bytes_calls.append((addr, size))
        return b"\xa5" * size  # whole window is untouched fill

    monkeypatch.setattr(adapter_module, "read_bytes", spy_read_bytes)
    monkeypatch.setattr(adapter_module, "_stack_type_size", lambda _layout: 4)
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)

    task = adapter_module.value_to_task(object(), "Ready", None, layout)

    assert read_bytes_calls == []
    assert task.high_water_mark is None
    # All used-byte measures need the recorded capacity.
    assert task.stack_size is None
    assert task.stack_used is None


# --- high-water mark --------------------------------------------------------


@pytest.mark.parametrize("failure", [None, "bounds", "overflow", "unreadable"])
def test_mpu_stack_usage_decodes_task_sp_separately_from_tcb_context(
    monkeypatch, failure
):
    from tests.unit.freertos.test_backtrace import _Memory

    layout = build_layout(
        FreeRtosConfig(mpu_context=True, stack_end_field="pxEndOfStack")
    )
    memory = _Memory()
    context = ARMV8M_MAINLINE_MPU_INTEGER
    monkeypatch.setattr(
        adapter_module,
        "_loaded_context",
        lambda _layout: StackContextSelection("armv8-m.mainline", "arm", context, "ok"),
    )
    top = 0x3000
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register)
    memory.word(top - 24, 0x1235)
    memory.word(top - 20, 0x61000000)
    memory.word(top - 28, 0x222)
    memory.word(top - 16, 0x1200 if failure == "overflow" else 0x1160)
    values = {"top_of_stack": top, "stack_base": 0x1000, "stack_end": 0x11FC}
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _l, key: values.get(key)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _v: "mpu")
    monkeypatch.setattr(adapter_module, "value_address", lambda _v: 0x3100)
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        adapter_module,
        "saved_context_bounds",
        lambda _v, _l: (None, None) if failure == "bounds" else (top - 80, top + 4),
    )
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _v, _l: False)
    reads = []

    def read(address, size):
        reads.append((address, size))
        if address == 0x1000:
            return b"\xa5" * 0x100 + b"\x00" * (size - 0x100)
        return None if failure == "unreadable" else memory(address, size)

    monkeypatch.setattr(adapter_module, "read_bytes", read)
    task = adapter_module.value_to_task(object(), "Blocked", None, layout)
    assert task.top_of_stack == top and task.stack_size == 512
    assert task.stack_used == (128 if failure is None else None)
    assert task.high_water_mark == 256
    assert all(
        address == 0x1000 or top - 80 <= address < top + 4 for address, _size in reads
    )
    if failure == "bounds":
        assert reads == [(0x1000, 512)]


@pytest.mark.parametrize(
    ("exc_return", "expected_used"),
    [(0xFFFFFFED, 56), (0xFFFFFFFD, 128)],
)
def test_mpu_fpu_stack_usage_selects_extended_or_basic_bias(
    monkeypatch, exc_return, expected_used
):
    from tests.unit.freertos.test_backtrace import _Memory

    layout = build_layout(
        FreeRtosConfig(mpu_context=True, stack_end_field="pxEndOfStack")
    )
    memory = _Memory()
    context = ARMV8M_MAINLINE_MPU_INTEGER
    monkeypatch.setattr(
        adapter_module,
        "_loaded_context",
        lambda _layout: StackContextSelection(
            "armv8-m.mainline",
            "arm",
            context,
            "ok",
            alt_context=ARMV8M_MAINLINE_MPU_FPU,
        ),
    )
    top = 0x3100
    for register, offset in context.registers:
        memory.word(top + offset, 0x100 + register)
    memory.word(top - 24, 0x1235)
    memory.word(top - 20, 0x61000000)
    memory.word(top - 28, 0x222)
    memory.word(top - 16, 0x1160)
    memory.word(top - 12, 0x1000)
    memory.word(top - 4, exc_return)
    values = {"top_of_stack": top, "stack_base": 0x1000, "stack_end": 0x11FC}
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _l, key: values.get(key)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _v: "mpu_fpu")
    monkeypatch.setattr(adapter_module, "value_address", lambda _v: 0x3200)
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        adapter_module,
        "saved_context_bounds",
        lambda _v, _l: (top - 216, top),
    )
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _v, _l: False)

    def read(address, size):
        if address == 0x1000:
            return b"\xa5" * 0x100 + b"\x00" * (size - 0x100)
        return memory(address, size)

    monkeypatch.setattr(adapter_module, "read_bytes", read)
    task = adapter_module.value_to_task(object(), "Blocked", None, layout)
    assert task.stack_used == expected_used


def test_high_water_unavailable_when_stack_not_filled(monkeypatch):
    """A stack whose first byte is not 0xa5 was never watermark-filled."""
    monkeypatch.setattr(adapter_module, "_stack_type_size", lambda _layout: 4)

    assert adapter_module._high_water_mark(b"\x00" * 128, 4) is None
    assert adapter_module._high_water_mark(None, 4) is None


def test_high_water_counts_words_when_partially_filled(monkeypatch):
    """Untouched fill bytes are counted and divided by StackType_t size."""
    monkeypatch.setattr(adapter_module, "_stack_type_size", lambda _layout: 4)
    stack = b"\xa5" * 32 + b"\x00" * 96

    assert adapter_module._high_water_mark(stack, 4) == 8


# --- task table column gating ------------------------------------------------


def test_system_summary_uses_one_scheduler_snapshot(monkeypatch):
    """System rendering converts every task from one scheduler-list traversal."""
    traversals = 0
    source = [
        (object(), "Running", 0),
        (object(), "Blocked", None),
    ]

    def iter_scheduler_tasks(_layout):
        nonlocal traversals
        traversals += 1
        yield from source

    def convert(_value, state, core, _layout):
        return adapter_module.FreeRtosTask(
            name=f"task-{state.lower()}",
            state=state,
            current_priority=2,
            core=core,
        )

    values = {
        "task_count": 2,
        "tick": 123,
        "scheduler_running": 1,
    }
    monkeypatch.setattr(adapter_module, "iter_tasks", iter_scheduler_tasks)
    monkeypatch.setattr(adapter_module, "value_to_task", convert)
    monkeypatch.setattr(adapter_module, "list_count", lambda _key, _layout: 0)
    monkeypatch.setattr(
        adapter_module, "system_value", lambda key, _layout: values.get(key)
    )
    # Heap snapshot and system checks read scheduler globals / dwarf types
    # that cannot run outside GDB; they are exercised by test_diagnostics
    # and test_heap, so this scheduler-focus test stubs them.
    monkeypatch.setattr(
        adapter_module.heap_module,
        "heap_snapshot",
        lambda _layout: (_ for _ in ()).throw(ValueError("no gdb")),
    )
    monkeypatch.setattr(adapter_module, "system_checks", lambda _layout: [])
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))

    summary = adapter.system_summary()

    assert traversals == 1
    assert summary.current_task == "task-running"
    assert summary.task_count == 2
    assert summary.task_count_label == "Task number (kernel)"
    assert summary.object_counts == {"task (walked)": 2}
    assert summary.heap_allocator is None
    assert summary.heap_status is None


def test_object_counts_uses_the_converted_task_snapshot(monkeypatch):
    """object_counts counts through the same conversion path as the summary."""
    traversals = 0

    def converted(_layout):
        nonlocal traversals
        traversals += 1
        yield object()

    monkeypatch.setattr(adapter_module, "iter_converted_tasks", converted)
    # Reason: outside GDB the kind probes cannot look up DWARF types; the
    # task row is the contract under test here, other kinds are covered by
    # the discovery unit tests.
    monkeypatch.setattr(adapter_module, "_kind_enabled", lambda _kind, _layout: False)
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))

    assert adapter.object_counts() == {"task": 1}
    assert traversals == 1


def test_task_table_uses_freertos_capability_columns(monkeypatch):
    """FreeRTOS owns its task columns and preserves runtime/SMP information."""
    config = FreeRtosConfig(
        smp=True,
        number_of_cores=2,
        stack_end_field="pxEndOfStack",
        tcb_fields=frozenset(
            {
                "uxBasePriority",
                "ulRunTimeCounter",
                "xTaskRunState",
                "uxCoreAffinityMask",
            }
        ),
    )
    layout = build_layout(config, (10, 5, 1))
    task = adapter_module.FreeRtosTask(
        name="worker",
        address=0x2000,
        state="Running",
        current_priority=4,
        base_priority=3,
        top_of_stack=0x3000,
        stack_size=512,
        stack_used=64,
        runtime_counter=0,
        core=0,
        core_affinity=3,
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([task])
    )

    table = adapter_module.FreeRtosAdapter(layout).task_table()

    assert table.headers == [
        "Name",
        "State",
        "Prio",
        "BasePrio",
        "PC",
        "SP",
        "Stack",
        "Used",
        "Runtime",
        "CPU",
        "Affinity",
        "Addr",
    ]
    assert table.rows == [
        [
            "worker *",
            "Running",
            "4",
            "3",
            "N/A",
            "0x00003000",
            "512",
            "64",
            "0",
            "0",
            "3",
            "0x00002000",
        ]
    ]
    assert "Entry" not in table.headers
    assert "HighWater" not in table.headers


def test_task_table_hides_unavailable_capability_columns(monkeypatch):
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([])
    )

    table = adapter_module.FreeRtosAdapter(layout).task_table()

    assert table.headers == ["Name", "State", "Prio", "PC", "SP", "Addr"]


@pytest.mark.parametrize(
    ("config", "task_kwargs", "expected_headers"),
    (
        (FreeRtosConfig(), {}, ["Name", "State", "Prio", "PC", "SP", "Addr"]),
        (
            FreeRtosConfig(tcb_fields=frozenset({"uxBasePriority"})),
            {},
            ["Name", "State", "Prio", "BasePrio", "PC", "SP", "Addr"],
        ),
        (
            FreeRtosConfig(
                stack_end_field="pxEndOfStack",
                tcb_fields=frozenset({"ulRunTimeCounter"}),
            ),
            {},
            ["Name", "State", "Prio", "PC", "SP", "Stack", "Used", "Runtime", "Addr"],
        ),
        (
            FreeRtosConfig(
                smp=True,
                number_of_cores=2,
                tcb_fields=frozenset({"uxCoreAffinityMask", "xTaskRunState"}),
            ),
            {},
            ["Name", "State", "Prio", "PC", "SP", "CPU", "Affinity", "Addr"],
        ),
        (
            FreeRtosConfig(stack_end_field="pxEndOfStack"),
            {"high_water_mark": 64},
            [
                "Name",
                "State",
                "Prio",
                "PC",
                "SP",
                "Stack",
                "Used",
                "HighWater",
                "Addr",
            ],
        ),
        (
            FreeRtosConfig(
                smp=True,
                number_of_cores=2,
                stack_end_field="pxEndOfStack",
                tcb_fields=frozenset(
                    {
                        "uxBasePriority",
                        "ulRunTimeCounter",
                        "xTaskRunState",
                        "uxCoreAffinityMask",
                    }
                ),
            ),
            {"high_water_mark": 64},
            [
                "Name",
                "State",
                "Prio",
                "BasePrio",
                "PC",
                "SP",
                "Stack",
                "Used",
                "HighWater",
                "Runtime",
                "CPU",
                "Affinity",
                "Addr",
            ],
        ),
    ),
)
def test_task_table_gates_columns_by_config_combination(
    config, task_kwargs, expected_headers, monkeypatch
):
    """Column presence follows the probed config capability set."""
    layout = build_layout(config, (10, 3, 1))
    task = adapter_module.FreeRtosTask(
        name="t", address=0x10, current_priority=1, **task_kwargs
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([task])
    )

    table = adapter_module.FreeRtosAdapter(layout).task_table()

    assert table.headers == expected_headers
    assert "Entry" not in table.headers


def test_task_table_reports_unavailable_high_water_cell(monkeypatch):
    """A visible HighWater column renders every unfilled stack as-unavailable."""
    layout = build_layout(FreeRtosConfig(stack_end_field="pxEndOfStack"), (10, 3, 1))
    task = adapter_module.FreeRtosTask(
        name="t",
        address=0x10,
        state="Ready",
        current_priority=1,
        stack_size=256,
        stack_used=32,
        high_water_mark=None,
    )
    filled = adapter_module.FreeRtosTask(
        name="u",
        address=0x20,
        state="Ready",
        current_priority=1,
        stack_size=256,
        high_water_mark=8,
    )
    monkeypatch.setattr(
        adapter_module,
        "iter_converted_tasks",
        lambda _layout: iter([task, filled]),
    )

    table = adapter_module.FreeRtosAdapter(layout).task_table()

    assert "HighWater" in table.headers
    assert table.rows[0] == [
        "t",
        "Ready",
        "1",
        "N/A",
        "N/A",
        "256",
        "32",
        "N/A",
        "0x00000010",
    ]
    assert table.rows[1][7] == "8"


# --- object detail routing ---------------------------------------------------


def test_object_detail_reports_missing_task(monkeypatch):
    monkeypatch.setattr(adapter_module, "find_task", lambda _name, _layout: None)
    monkeypatch.setattr(adapter_module, "resolve_object", lambda *_args: None)
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))

    detail = adapter.object_detail("task", "nope")

    assert detail is not None
    assert detail.found is False


def test_object_detail_task_routes_via_task_state_and_builder(monkeypatch):
    raw = object()
    task = adapter_module.FreeRtosTask(
        name="worker", address=0x2000, state="Running", current_priority=3
    )
    monkeypatch.setattr(adapter_module, "find_task", lambda _name, _layout: raw)
    monkeypatch.setattr(
        adapter_module,
        "task_state",
        lambda _value, _layout: ("Running", 0),
    )
    monkeypatch.setattr(
        adapter_module,
        "value_to_task",
        lambda _value, _state, _core, _layout: task,
    )
    monkeypatch.setattr(
        adapter_module,
        "task_detail",
        lambda converted, _layout, **_kwargs: [("Name", converted.name)],
    )
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))

    detail = adapter.object_detail("task", "worker")

    assert detail is not None
    assert detail.pairs == [("Name", "worker")]
    # Event groups and stream buffers route through the discovery channels
    # like the queue family: an unknown name reports not-found instead of
    # bubbling the old "not enumerable at this depth" None.
    monkeypatch.setattr(
        adapter_module.FreeRtosAdapter,
        "_find_named_object",
        lambda _self, _kind, _name: (None, None),
    )
    eg = adapter.object_detail("eventgroup", "q")
    assert eg is not None and eg.found is False
    sb = adapter.object_detail("streambuffer", "q")
    assert sb is not None and sb.found is False


def test_task_table_high_water_header_matches_the_cell_position(monkeypatch):
    """HighWater's header sits where its cell does, with no stack bounds.

    A config with runtime stats but no pxEndOfStack (configRECORD_STACK_HIGH_
    ADDRESS defaults to 0) has no Stack/Used columns, so the HighWater cell is
    emitted right after SP; inserting the header anywhere else would print the
    Runtime value under the HighWater heading.
    """
    config = FreeRtosConfig(tcb_fields=frozenset({"ulRunTimeCounter"}))
    layout = build_layout(config, (10, 3, 1))
    task = adapter_module.FreeRtosTask(
        name="t",
        address=0x10,
        state="Ready",
        current_priority=1,
        top_of_stack=0x1180,
        high_water_mark=105,
        runtime_counter=42,
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([task])
    )

    table = adapter_module.FreeRtosAdapter(layout).task_table()

    assert table.headers == [
        "Name",
        "State",
        "Prio",
        "PC",
        "SP",
        "HighWater",
        "Runtime",
        "Addr",
    ]
    assert dict(zip(table.headers, table.rows[0], strict=True)) == {
        "Name": "t",
        "State": "Ready",
        "Prio": "1",
        "PC": "N/A",
        "SP": "0x00001180",
        "HighWater": "105",
        "Runtime": "42",
        "Addr": "0x00000010",
    }


def test_value_to_task_skips_the_watermark_scan_on_an_inverted_window(monkeypatch):
    """A pxTopOfStack below pxStack must not reach read_bytes.

    gdb's read_memory converts the length to unsigned, so a negative size
    raises OverflowError -- which read_bytes does not degrade from -- and would
    abort the whole task table instead of leaving one cell unavailable.
    """
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    values = {"top_of_stack": 0x1000, "stack_base": 0x1180, "current_priority": 1}
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _value, _layout, field_name: values.get(field_name),
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "t")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)

    def forbidden(addr, size):
        raise AssertionError(f"read_bytes must not be called with {addr:#x}/{size}")

    monkeypatch.setattr(adapter_module, "read_bytes", forbidden)

    task = adapter_module.value_to_task(object(), "Ready", None, layout)

    assert task.high_water_mark is None


# Global scheduler-list addresses used by the fake symbol table.
PENDING = 0x0100
DELAYED = 0x0200
OVERFLOW = 0x0300
SUSPENDED = 0x0400
TERMINATION = 0x0500
CURRENT_TCB = 0x0600


class _Addr:
    def __init__(self, value: int):
        self.value = value

    def __int__(self) -> int:
        return self.value


class _Target:
    """A list/TCB value: ``.address`` feeds value_address, ``int()`` the pointer."""

    def __init__(self, value: int):
        self._value = value
        self.address = _Addr(value)

    def __int__(self) -> int:
        return self._value


class _Ptr:
    """A pointer to a _Target; dereference() yields the pointee."""

    def __init__(self, target: _Target):
        self.target = target

    def __int__(self) -> int:
        return int(self.target)

    def dereference(self) -> _Target:
        return self.target


class _Array:
    """Indexable fake for pxCurrentTCBs (list of _Ptr)."""

    def __init__(self, pointers: list[_Ptr]):
        self.pointers = pointers

    def __getitem__(self, index: int) -> _Ptr:
        return self.pointers[index]


class _Slots:
    """Indexable fake for the ucNotifyState array member."""

    def __init__(self, values: list[int]):
        self.values = values

    def __getitem__(self, index: int) -> int:
        return self.values[index]


def _task_state(
    monkeypatch,
    *,
    smp: bool = False,
    cores: int = 2,
    tcb_addr: int = CURRENT_TCB,
    current: int | None = None,
    state_container: int | None = None,
    event_container: int | None = None,
    run_state: int | None = None,
    notify_state: _Slots | int | None = None,
    notification_array: bool = False,
    current_tcbs: _Array | None = None,
    has_termination_list: bool = True,
):
    """Drive task_state() against a controlled TCB/list world."""
    config = FreeRtosConfig(
        smp=smp,
        number_of_cores=cores,
        notifications=True,
        # Reason: the notification member is a scalar before V10.4.0 and an
        # array from V10.4.0 on; the fake must carry the shape the config
        # declares or the scalar branch never gets exercised.
        notification_array=notification_array,
        notification_count=(
            len(notify_state.values)
            if notification_array and isinstance(notify_state, _Slots)
            else 1
        ),
        tcb_fields=frozenset({"xTaskRunState"} if smp else ()),
    )
    layout = build_layout(config, (10, 5, 1))
    tcb = _Target(tcb_addr)
    state_item = object()
    event_item = object()

    def read_field(value, _struct_layout, field_name):
        if value is tcb:
            return {
                "state_list_item": state_item,
                "event_list_item": event_item,
                "run_state": run_state,
                "notify_state": notify_state,
            }.get(field_name)
        if value is state_item and field_name == "container":
            return state_container
        if value is event_item and field_name == "container":
            return event_container
        return None

    def lookup_symbol(name):
        plain = {
            "xPendingReadyList": PENDING,
            "xSuspendedTaskList": SUSPENDED,
        }
        if has_termination_list:
            plain["xTasksWaitingTermination"] = TERMINATION
        if name in plain:
            return _Target(plain[name])
        if name == "pxDelayedTaskList":
            return _Ptr(_Target(DELAYED))
        if name == "pxOverflowDelayedTaskList":
            return _Ptr(_Target(OVERFLOW))
        if name == "pxCurrentTCB":
            return _Ptr(_Target(current)) if current is not None else None
        if name == "pxCurrentTCBs":
            return current_tcbs
        return None

    monkeypatch.setattr(navigation, "read_field", read_field)
    monkeypatch.setattr(navigation, "lookup_symbol", lookup_symbol)
    return navigation.task_state(tcb, layout)


# --- the six main branches ---------------------------------------------------


def test_single_core_current_tcb_is_running(monkeypatch):
    """The task behind pxCurrentTCB reports Running on core 0."""
    assert _task_state(monkeypatch, current=CURRENT_TCB) == ("Running", 0)


def test_event_list_on_pending_ready_is_ready(monkeypatch):
    """xEventListItem on xPendingReadyList wins over any state-list position."""
    assert _task_state(monkeypatch, event_container=PENDING) == ("Ready", None)


def test_state_list_on_delayed_is_blocked(monkeypatch):
    """The active delayed list classifies the task as Blocked."""
    assert _task_state(monkeypatch, state_container=DELAYED) == ("Blocked", None)


def test_state_list_on_overflow_delayed_is_blocked(monkeypatch):
    """The overflow delayed list also classifies the task as Blocked."""
    assert _task_state(monkeypatch, state_container=OVERFLOW) == ("Blocked", None)


def test_termination_list_is_deleted(monkeypatch):
    """xTasksWaitingTermination yields Deleted."""
    assert _task_state(monkeypatch, state_container=TERMINATION) == (
        "Deleted",
        None,
    )


def test_state_list_null_is_deleted(monkeypatch):
    """A NULL state-list container means the task object is gone (eDeleted)."""
    # Reason: a real NULL container is a pointer value of 0, distinct from an
    # unreadable container (None). The fake maps container=0 to safe_int=0.
    assert _task_state(monkeypatch, state_container=0) == ("Deleted", None)


def test_unreadable_container_is_not_reported_deleted(monkeypatch):
    """An unreadable container is unknown, never a definite Deleted.

    If the DWARF spelling of the container member is wrong (e.g. the layout
    probes pxContainer while the build emits pvContainer), reads return None.
    Rendering that as Deleted would label every non-running task as deleted;
    it must instead fall through to the default state instead of inventing a
    confident wrong answer.
    """
    # container=None models the field being absent/unreadable from the value.
    assert _task_state(monkeypatch, state_container=None) == ("Ready", None)


def test_unreadable_container_without_termination_list_is_not_deleted(monkeypatch):
    """Without xTasksWaitingTermination (INCLUDE_vTaskDelete == 0), None == None must not report Deleted."""
    assert _task_state(
        monkeypatch, state_container=None, has_termination_list=False
    ) == ("Ready", None)


# --- suspended-list three-way split ------------------------------------------


def test_suspended_with_event_container_is_blocked(monkeypatch):
    """On xSuspendedTaskList with an event item => Blocked (IPC wait)."""
    assert _task_state(
        monkeypatch, state_container=SUSPENDED, event_container=0x10
    ) == ("Blocked", None)


def test_suspended_no_event_notify_waiting_is_blocked(monkeypatch):
    """Suspended with a pending notification wait is Blocked, not Suspended."""
    assert _task_state(
        monkeypatch,
        state_container=SUSPENDED,
        event_container=None,
        notify_state=_Slots([0, 1]),
        notification_array=True,
    ) == ("Blocked", None)


def test_suspended_scalar_notify_waiting_is_blocked(monkeypatch):
    """Pre-V10.4.0 kernels keep ucNotifyState as a scalar member.

    The 10.3.1 `base` fixture is exactly this shape, so subscripting
    the member would raise and silently downgrade Blocked to Suspended.
    """
    assert _task_state(
        monkeypatch,
        state_container=SUSPENDED,
        event_container=None,
        notify_state=1,
    ) == ("Blocked", None)


def test_suspended_scalar_notify_idle_is_suspended(monkeypatch):
    """A scalar ucNotifyState of NOT_WAITING leaves the task Suspended."""
    assert _task_state(
        monkeypatch,
        state_container=SUSPENDED,
        event_container=None,
        notify_state=0,
    ) == ("Suspended", None)


def test_suspended_no_event_no_notify_is_suspended(monkeypatch):
    """Fully suspended: no event item and nothing waiting on a notification."""
    assert _task_state(
        monkeypatch,
        state_container=SUSPENDED,
        event_container=None,
        notify_state=_Slots([0, 0]),
        notification_array=True,
    ) == ("Suspended", None)


# --- SMP run state -----------------------------------------------------------


def test_smp_run_state_0_is_running(monkeypatch):
    """A valid core index in xTaskRunState means Running on that core."""
    assert _task_state(monkeypatch, smp=True, run_state=0) == ("Running", 0)


def test_smp_run_state_minus2_is_running_yielding(monkeypatch):
    """xTaskRunState == -2 (scheduled to yield) still occupies core 1."""
    tcbs = _Array([_Ptr(_Target(0x100)), _Ptr(_Target(CURRENT_TCB))])
    assert _task_state(monkeypatch, smp=True, run_state=-2, current_tcbs=tcbs) == (
        "Running(yielding)",
        1,
    )


def test_smp_run_state_minus1_on_ready_list_is_ready(monkeypatch):
    """xTaskRunState == -1 with no other match falls through to Ready."""
    assert _task_state(monkeypatch, smp=True, run_state=-1, state_container=0x777) == (
        "Ready",
        None,
    )


def test_smp_run_state_minus2_without_core_falls_through_to_blocked(monkeypatch):
    """-2 with no pxCurrentTCBs match must not invent Ready.

    The task still occupies a delayed list, so Step 3 reports Blocked.
    """
    assert _task_state(
        monkeypatch,
        smp=True,
        run_state=-2,
        current_tcbs=_Array([]),
        state_container=DELAYED,
    ) == ("Blocked", None)


def test_smp_run_state_minus2_without_core_defaults_to_ready(monkeypatch):
    """-2 with no core and no other list match falls through to Ready."""
    assert _task_state(
        monkeypatch,
        smp=True,
        run_state=-2,
        current_tcbs=_Array([]),
        state_container=0x777,
    ) == ("Ready", None)


# --- core_of back-reference --------------------------------------------------


def test_core_of_yielding_task_scans_px_current_tcbs(monkeypatch):
    """core_of() resolves a -2 run state against the per-core pointers."""
    tcbs = _Array([_Ptr(_Target(0x100)), _Ptr(_Target(CURRENT_TCB))])
    config = FreeRtosConfig(
        smp=True,
        number_of_cores=2,
        tcb_fields=frozenset({"xTaskRunState"}),
    )
    layout = build_layout(config, (10, 5, 1))
    tcb = _Target(CURRENT_TCB)

    def lookup_symbol(name):
        if name == "pxCurrentTCBs":
            return tcbs
        return None

    monkeypatch.setattr(navigation, "lookup_symbol", lookup_symbol)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda value, _sl, field: (
            (-2 if field == "run_state" else None) if value is tcb else None
        ),
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.core_of(tcb, layout) == 1


def test_core_of_yielding_task_without_a_matching_core(monkeypatch):
    """A scheduled-to-yield task absent from pxCurrentTCBs has no core."""
    config = FreeRtosConfig(
        smp=True,
        number_of_cores=2,
        tcb_fields=frozenset({"xTaskRunState"}),
    )
    layout = build_layout(config, (10, 5, 1))
    monkeypatch.setattr(navigation, "read_field", lambda *_args: -2)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "tcbs")
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: "ptr")
    monkeypatch.setattr(navigation, "safe_dereference", lambda _value: None)

    assert navigation.core_of(_Target(CURRENT_TCB), layout) is None


def test_core_of_returns_none_for_an_unknown_run_state(monkeypatch):
    """A run state that is neither a core index nor -2 has no core."""
    layout = build_layout(
        FreeRtosConfig(
            smp=True,
            number_of_cores=2,
            tcb_fields=frozenset({"xTaskRunState"}),
        ),
        (10, 5, 1),
    )
    monkeypatch.setattr(navigation, "read_field", lambda *_args: -1)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.core_of(_Target(CURRENT_TCB), layout) is None


def test_core_of_returns_none_outside_smp():
    """Single-core targets never report a core index."""
    config = FreeRtosConfig(number_of_cores=1)
    layout = build_layout(config, (10, 5, 1))
    assert navigation.core_of(_Target(CURRENT_TCB), layout) is None


def test_pc_cell_decodes_running_live_pc_and_fpu_saved_frame(monkeypatch):
    """Running task uses live PC on its core; FPU-blocked task uses extended frame."""
    import struct
    from types import SimpleNamespace

    from core.stack_frame_parser import StackContextSelection
    from freertos.backtrace.unwind import (
        ARMV8M_MAINLINE_FPU,
        ARMV8M_MAINLINE_INTEGER,
    )

    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    selection = StackContextSelection(
        "armv8-m.mainline",
        "arm",
        ARMV8M_MAINLINE_INTEGER,
        "ok",
        alt_context=ARMV8M_MAINLINE_FPU,
    )
    monkeypatch.setattr(adapter, "_context_selection", lambda: selection)
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(adapter_module, "source_location_at", lambda _pc: None)
    symbols = {
        0x1000_0400: "gdr_recm_task+12",
        0x1000_28BC: "vPortYield+12",
        0x1000_0500: "gdr_sched_first",
    }
    monkeypatch.setattr(adapter_module, "lookup_symbol_at", symbols.get)
    monkeypatch.setattr(
        adapter_module,
        "system_value",
        lambda key, _layout: 1 if key == "scheduler_running" else None,
    )
    monkeypatch.setattr(adapter_module, "arm_boot_state", lambda *_a, **_kw: "other")

    class _FakeGdb:
        error = RuntimeError

        @staticmethod
        def selected_thread():
            return SimpleNamespace(num=1)

        @staticmethod
        def newest_frame():
            return SimpleNamespace(pc=lambda: 0x1000_0401)

    monkeypatch.setattr(adapter_module, "gdb", _FakeGdb)

    # 1. Running task on selected core (core 0) reads live PC, not stale top_of_stack.
    running = adapter_module.FreeRtosTask(
        name="gdr_recm",
        address=0x2800_2CC0,
        state="Running",
        top_of_stack=0x2800_2C00,
        core=0,
    )
    monkeypatch.setattr(adapter_module, "read_bytes", lambda *_a: None)
    cell_running = adapter._pc_cell(running)
    assert (
        cell_running.value == 0x1000_0400 and cell_running.text == "<gdr_recm_task+12>"
    )

    # 2. Task running on another SMP core renders N/A instead of stale stack.
    other_core = adapter_module.FreeRtosTask(
        name="peer",
        address=0x2800_2D00,
        state="Running",
        top_of_stack=0x2800_2C00,
        core=1,
    )
    assert adapter._pc_cell(other_core).text == "N/A"

    # 3. Blocked FPU task decodes extended frame PC via EXC_RETURN = 0xFFFFFFED.
    fpu_top = 0x2800_0E00
    fpu_mem = {
        (fpu_top + 4, 4): struct.pack("<I", 0xFFFFFFED),
        (fpu_top + 128, 4): struct.pack("<I", 0x1000_28BC),
        (fpu_top + 132, 4): struct.pack("<I", 0x6100_0000),
    }
    monkeypatch.setattr(
        adapter_module, "read_bytes", lambda addr, size: fpu_mem.get((addr, size))
    )
    blocked_fpu = adapter_module.FreeRtosTask(
        name="gdr_fpu",
        address=0x2800_0F80,
        state="Blocked",
        top_of_stack=fpu_top,
        core=None,
    )
    cell_fpu = adapter._pc_cell(blocked_fpu)
    assert cell_fpu.value == 0x1000_28BC and cell_fpu.text == "<vPortYield+12>"

    # 4. Pre-first-task stop falls back to the unstarted saved frame instead of boot PC.
    monkeypatch.setattr(
        adapter_module, "arm_boot_state", lambda *_a, **_kw: "pre-first-task"
    )
    init_top = 0x2800_4000
    init_mem = {
        (init_top + 4, 4): struct.pack("<I", 0xFFFFFFFD),
        (init_top + 64, 4): struct.pack("<I", 0x1000_0500),
        (init_top + 68, 4): struct.pack("<I", 0x0100_0000),
    }
    monkeypatch.setattr(
        adapter_module, "read_bytes", lambda addr, size: init_mem.get((addr, size))
    )
    first_task = adapter_module.FreeRtosTask(
        name="gdr_sched_first",
        address=0x2800_4060,
        state="Running",
        top_of_stack=init_top,
        core=0,
    )
    cell_first = adapter._pc_cell(first_task)
    assert cell_first.value == 0x1000_0500 and cell_first.text == "<gdr_sched_first>"


def test_find_task_matches_name_hex_and_decimal_tcb_address(monkeypatch):
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    tcb_recm = {"pcTaskName": "gdr_recm", "_addr": 0x2800_2CC0}
    tcb_fpu = {"pcTaskName": "gdr_fpu", "_addr": 0x2800_0F80}

    monkeypatch.setattr(
        adapter_module,
        "iter_tasks",
        lambda _layout: [(tcb_recm, "Running", 0), (tcb_fpu, "Blocked", None)],
    )
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda value, _sl, _field: value["pcTaskName"],
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda value: value)
    monkeypatch.setattr(adapter_module, "value_address", lambda value: value["_addr"])

    assert adapter_module.find_task("gdr_recm", layout) is tcb_recm
    assert adapter_module.find_task("0x28002cc0", layout) is tcb_recm
    assert adapter_module.find_task("0X28000F80", layout) is tcb_fpu
    assert adapter_module.find_task(str(0x2800_0F80), layout) is tcb_fpu
    assert adapter_module.find_task("0xdeadbeef", layout) is None


def test_resolve_task_accepts_symbols_and_flags_duplicate_names_or_symbols(monkeypatch):
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    t1 = {"pcTaskName": "worker", "_addr": 0x2800_1000}
    t2 = {"pcTaskName": "worker", "_addr": 0x2800_2000}
    t3 = {"pcTaskName": "solo", "_addr": 0x2800_3000}

    monkeypatch.setattr(
        adapter_module,
        "iter_tasks",
        lambda _layout: [
            (t1, "Ready", None),
            (t2, "Blocked", None),
            (t3, "Running", 0),
        ],
    )
    monkeypatch.setattr(
        adapter_module, "read_field", lambda value, _sl, _field: value["pcTaskName"]
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda value: value)
    monkeypatch.setattr(adapter_module, "value_address", lambda value: value["_addr"])
    monkeypatch.setattr(
        adapter_module,
        "symbol_object_addresses",
        lambda kind, name, _l: {
            ("task", "g_worker1"): [0x2800_1000],
            ("task", "dup_static_tcb"): [0x2800_1000, 0x2800_2000],
        }.get((kind, name), []),
    )

    # Duplicate task name returns ambiguous with disambiguation hint.
    dup = adapter_module.resolve_task("worker", layout)
    assert dup.status == "ambiguous"
    assert dup.message is not None
    assert "0x28001000" in dup.message and "0x28002000" in dup.message
    assert "unique symbol or address" in dup.message
    assert adapter_module.find_task("worker", layout) is None

    # Static/dynamic symbol disambiguates duplicate task name cleanly.
    by_sym = adapter_module.resolve_task("g_worker1", layout)
    assert by_sym.status == "found" and by_sym.value is t1

    # Duplicate file-static symbol returns ambiguous and suggests explicit address.
    dup_sym = adapter_module.resolve_task("dup_static_tcb", layout)
    assert dup_sym.status == "ambiguous"
    assert dup_sym.message is not None
    assert "explicit address" in dup_sym.message

    # Adapter object_detail surfaces the ambiguity message directly.
    adapter = adapter_module.FreeRtosAdapter(layout)
    detail = adapter.object_detail("task", "worker")
    assert detail is not None and detail.found is False
    assert detail.message is not None and "ambiguous task name" in detail.message


# --- task model probes -------------------------------------------------------


def test_stack_type_size_falls_back_to_four_bytes_without_a_layout():
    """No probed layout keeps the 4-byte ARM stack word."""
    assert adapter_module._stack_type_size() == 4
    assert adapter_module._stack_type_size(FreeRtosLayout()) == 4


def test_read_notifications_decodes_scalar_and_array_shapes(monkeypatch):
    """A scalar member yields one pair; a gated array yields every slot."""
    scalar = build_layout(FreeRtosConfig(notifications=True), (10, 3, 1))
    monkeypatch.setattr(adapter_module, "read_field", lambda _v, _sl, field: field)
    monkeypatch.setattr(
        adapter_module,
        "read_int",
        lambda value: {"notify_value": 7, "notify_state": 1}[value],
    )
    scalar_layout = scalar.structs["struct tskTaskControlBlock"]
    assert adapter_module._read_notifications(object(), scalar_layout, scalar) == [
        (7, 1)
    ]

    array = build_layout(
        FreeRtosConfig(
            notifications=True, notification_array=True, notification_count=2
        ),
        (10, 4, 0),
    )

    class _Slots:
        def __init__(self, values: list[int]):
            self.values = values

        def __getitem__(self, index: int) -> int:
            return self.values[index]

    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _v, _sl, field: (
            _Slots([1, 2]) if field == "notify_value" else _Slots([1, 0])
        ),
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    array_layout = array.structs["struct tskTaskControlBlock"]
    assert adapter_module._read_notifications(object(), array_layout, array) == [
        (1, 1),
        (2, 0),
    ]


def test_value_to_task_reads_the_state_list_wake_tick(monkeypatch):
    """A present state list item carries the task's absolute wake tick."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    item = object()
    values = {
        "top_of_stack": 0x1180,
        "stack_base": 0x1000,
        "state_list_item": item,
    }

    def read_field(value, _struct_layout, field):
        if value is item:
            return 99 if field == "value" else None
        return values.get(field)

    monkeypatch.setattr(adapter_module, "read_field", read_field)
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "w")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)

    task = adapter_module.value_to_task(object(), "Blocked", None, layout)

    assert task.wake_tick == 99
    assert task.state == "Blocked"


def test_value_to_task_keeps_high_water_unavailable_on_an_unfilled_stack(monkeypatch):
    """Recorded bounds with a never-filled stack leave the watermark unknown."""
    layout = build_layout(FreeRtosConfig(stack_end_field="pxEndOfStack"), (10, 3, 1))
    values = {"top_of_stack": 0x1180, "stack_base": 0x1000, "stack_end": 0x1200}
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _sl, field: values.get(field)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "w")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(adapter_module, "read_bytes", lambda _a, size: b"\x00" * size)
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)

    task = adapter_module.value_to_task(object(), "Ready", None, layout)

    assert task.stack_size == 0x204
    assert task.high_water_mark is None


def test_value_to_task_skips_context_decode_for_stack_saved_contexts(monkeypatch):
    """A stack-saved MPU context keeps the recorded SP instead of decoding."""
    from freertos.backtrace.unwind import ARMV8M_MAINLINE_INTEGER

    layout = build_layout(
        FreeRtosConfig(mpu_context=True, stack_end_field="pxEndOfStack")
    )
    values = {"top_of_stack": 0x1180, "stack_base": 0x1000, "stack_end": 0x1200}
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _sl, field: values.get(field)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "w")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(adapter_module, "read_bytes", lambda _a, size: b"\xa5" * size)
    monkeypatch.setattr(adapter_module, "is_idle_task", lambda _value, _layout: False)
    monkeypatch.setattr(
        adapter_module,
        "_loaded_context",
        lambda _layout: StackContextSelection(
            "armv8-m.mainline", "arm", ARMV8M_MAINLINE_INTEGER, "ok"
        ),
    )

    task = adapter_module.value_to_task(object(), "Blocked", None, layout)

    assert task.stack_size == 0x204
    assert task.stack_used is None
    assert task.high_water_mark == 0


def test_iter_task_names_skips_unnamed_tasks(monkeypatch):
    """Completion offers only non-empty task names."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    raw = object()
    names = iter(["worker", None, ""])
    monkeypatch.setattr(
        adapter_module, "iter_tasks", lambda _layout: iter([(raw, "Ready", None)] * 3)
    )
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _sl, _field: next(names)
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda value: value)

    assert list(adapter_module.iter_task_names(layout)) == ["worker"]


# --- casting / kind gating ---------------------------------------------------


def test_cast_object_requires_gdb_and_a_known_layout(monkeypatch):
    """Casting needs a GDB session, a known kind and the kind's struct layout."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    assert adapter_module._cast_object(0x2000, "queue", layout) is None

    monkeypatch.setattr(adapter_module, "gdb", object())
    assert adapter_module._cast_object(0x2000, "bogus", layout) is None
    assert adapter_module._cast_object(0x2000, "queue", FreeRtosLayout()) is None

    monkeypatch.setattr(
        adapter_module,
        "value_at",
        lambda address, struct_layout: (address, struct_layout),
    )
    assert adapter_module._cast_object(0x2000, "Queue", layout) == (
        0x2000,
        layout.structs["struct QueueDefinition"],
    )


def test_kind_enabled_gates_on_the_probed_config():
    """Only kinds whose DWARF type or config toggle exists are reportable."""
    layout = build_layout(FreeRtosConfig(queue_support=True, timers=True), (10, 3, 1))
    assert adapter_module._queue_type_present(layout) is True
    assert adapter_module._kind_enabled("task", layout) is True
    assert adapter_module._kind_enabled("queue", layout) is True
    assert adapter_module._kind_enabled("semaphore", layout) is True
    assert adapter_module._kind_enabled("mutex", layout) is True
    assert adapter_module._kind_enabled("timer", layout) is True
    assert adapter_module._kind_enabled("eventgroup", layout) is False
    assert adapter_module._kind_enabled("streambuffer", layout) is False
    assert adapter_module._kind_enabled("bogus", layout) is False


def test_waiter_names_without_a_list_head_is_unavailable(monkeypatch):
    """An unreadable wait-list head reports no waiters, not an empty list."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    monkeypatch.setattr(adapter_module, "read_field", lambda *_args: None)

    assert adapter_module.waiter_names(object(), layout, "send") is None


def test_queue_object_without_a_readable_length_leaves_free_unset(monkeypatch):
    """An unreadable uxLength cannot produce a free-slot count."""
    layout = build_layout(FreeRtosConfig(queue_support=True), (11, 1, 0))
    monkeypatch.setattr(adapter_module, "read_field", lambda *_args: None)
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "waiter_names", lambda *_args: [])
    found = navigation.DiscoveredObject(
        kind="queue", address=0x2000, name="gdr_q", source="registry"
    )

    obj = adapter_module.value_to_queue_object(object(), found, layout)

    assert obj.length is None
    assert obj.count is None
    assert obj.free is None


def test_normalize_lock_maps_the_unsigned_unlocked_sentinel():
    """255 is the same byte as -1 (queueUNLOCKED) and decodes as unlocked."""
    assert adapter_module._normalize_lock(None) is None
    assert adapter_module._normalize_lock(255) == -1
    assert adapter_module._normalize_lock(3) == 3


def test_queue_object_reads_the_set_container_and_optional_type(monkeypatch):
    """Queue sets expose the Set cell; a build without trace has no type code."""
    values = {"length": 4, "count": 1, "item_size": 2, "set_container": 0x4000}
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _sl, field: values.get(field)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "waiter_names", lambda *_args: [])
    found = navigation.DiscoveredObject(
        kind="queue", address=0x2000, name="gdr_q", source="registry"
    )

    with_sets = build_layout(
        FreeRtosConfig(queue_support=True, queue_sets=True), (11, 1, 0)
    )
    obj = adapter_module.value_to_queue_object(object(), found, with_sets)
    assert obj.set_container == 0x4000
    table = adapter_module.FreeRtosAdapter(with_sets)._queue_table([obj])
    assert "Set" in table.headers
    assert table.rows[0][table.headers.index("Set")] == "0x00004000"

    plain = build_layout(FreeRtosConfig(queue_support=True), (11, 1, 0))
    obj = adapter_module.value_to_queue_object(object(), found, plain)
    assert obj.type_code is None
    assert obj.set_container is None


def test_mutex_object_without_a_holder_keeps_the_recursive_count(monkeypatch):
    """An unlocked mutex has no holder name but still reports its nesting."""
    layout = build_layout(FreeRtosConfig(queue_support=True), (11, 1, 0))
    values = {"length": 1, "count": 1, "item_size": 0, "recursive_count": 0}
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _v, _sl, field: values.get(field)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "waiter_names", lambda *_args: [])
    found = navigation.DiscoveredObject(
        kind="mutex", address=0x2000, name="gdr_m", source="symbol"
    )

    obj = adapter_module.value_to_queue_object(object(), found, layout)

    assert obj.holder is None
    assert obj.holder_address is None or obj.holder_address == 0
    assert obj.recursive_count == 0


# --- image context cache / selected core -------------------------------------


def test_loaded_context_caches_the_image_profile(monkeypatch):
    """The profile is read from the ELF once per image and config key."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    selection = StackContextSelection("armv8-m.mainline", "arm", None, "ok")
    loads: list[str] = []
    monkeypatch.setattr(adapter_module, "_context_cache", None)
    monkeypatch.setattr(adapter_module, "loaded_object_path", lambda: "/tmp/gdr_fw.elf")
    monkeypatch.setattr(adapter_module, "macro_definitions_from_elf", lambda _p: {})
    monkeypatch.setattr(
        adapter_module.ElfImage,
        "from_path",
        staticmethod(lambda path: loads.append(path) or object()),
    )
    monkeypatch.setattr(adapter_module, "select_context", lambda *_a, **_k: selection)

    assert adapter_module._loaded_context(layout) is selection
    assert adapter_module._loaded_context(layout) is selection
    assert loads == ["/tmp/gdr_fw.elf"]


def test_loaded_context_degrades_without_an_image_path_or_elf(monkeypatch):
    """No loaded image, or an unreadable one, yields the unknown profile."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(adapter_module, "_context_cache", None)
    monkeypatch.setattr(adapter_module, "loaded_object_path", lambda: None)
    unknown = adapter_module._loaded_context(layout)
    assert unknown.context is None
    assert unknown.reason == "port-undetermined"

    monkeypatch.setattr(adapter_module, "_context_cache", None)
    monkeypatch.setattr(adapter_module, "loaded_object_path", lambda: "/tmp/gdr_fw.elf")
    monkeypatch.setattr(
        adapter_module.ElfImage, "from_path", staticmethod(lambda _p: None)
    )
    unknown = adapter_module._loaded_context(layout)
    assert unknown.context is None
    assert unknown.reason == "port-undetermined"


def test_selected_core_follows_the_gdb_thread_and_degrades(monkeypatch):
    """The selected GDB thread maps to its core; failures select core 0."""
    import types

    adapter = adapter_module.FreeRtosAdapter(build_layout(FreeRtosConfig(), (11, 1, 0)))
    assert adapter._selected_core() == 0

    class _NoThread:
        error = RuntimeError

        @staticmethod
        def selected_thread():
            return None

    monkeypatch.setattr(adapter_module, "gdb", _NoThread)
    assert adapter._selected_core() == 0

    class _SecondThread:
        error = RuntimeError

        @staticmethod
        def selected_thread():
            return types.SimpleNamespace(num=2)

    monkeypatch.setattr(adapter_module, "gdb", _SecondThread)
    assert adapter._selected_core() == 1

    class _Broken:
        error = RuntimeError

        @staticmethod
        def selected_thread():
            raise RuntimeError("no selected thread")

    monkeypatch.setattr(adapter_module, "gdb", _Broken)
    assert adapter._selected_core() == 0


def test_pc_cell_reports_na_when_the_live_pc_is_unreadable(monkeypatch):
    """A failing newest-frame read and a zero PC both render N/A."""
    import types

    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    monkeypatch.setattr(
        adapter,
        "_context_selection",
        lambda: StackContextSelection("armv8-m.mainline", "arm", None, "ok"),
    )
    monkeypatch.setattr(adapter_module, "system_value", lambda *_args: 1)
    monkeypatch.setattr(adapter_module, "arm_boot_state", lambda *_a, **_kw: "other")
    task = adapter_module.FreeRtosTask(core=0, top_of_stack=0x2000)

    class _Broken:
        error = RuntimeError

        @staticmethod
        def selected_thread():
            return types.SimpleNamespace(num=1)

        @staticmethod
        def newest_frame():
            raise RuntimeError("no frame")

    monkeypatch.setattr(adapter_module, "gdb", _Broken)
    assert adapter._pc_cell(task).text == "N/A"

    class _ZeroPc:
        error = RuntimeError

        @staticmethod
        def selected_thread():
            return types.SimpleNamespace(num=1)

        @staticmethod
        def newest_frame():
            return types.SimpleNamespace(pc=lambda: 0)

    monkeypatch.setattr(adapter_module, "gdb", _ZeroPc)
    assert adapter._pc_cell(task).text == "N/A"


def test_pc_cell_reports_na_without_a_saved_pc_layout_or_decode(monkeypatch):
    """A refused saved-frame layout or decode renders N/A instead of a guess."""
    from freertos.backtrace.unwind import ARMV8M_MAINLINE_INTEGER

    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    monkeypatch.setattr(
        adapter,
        "_context_selection",
        lambda: StackContextSelection(
            "armv8-m.mainline", "arm", ARMV8M_MAINLINE_INTEGER, "ok"
        ),
    )
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        adapter_module, "saved_pc_layout_for_task", lambda *_a, **_kw: None
    )
    task = adapter_module.FreeRtosTask(top_of_stack=0x2000)
    assert adapter._pc_cell(task).text == "N/A"

    monkeypatch.setattr(
        adapter_module, "saved_pc_layout_for_task", lambda *_a, **_kw: object()
    )
    monkeypatch.setattr(adapter_module, "decode_saved_pc", lambda *_a, **_kw: None)
    assert adapter._pc_cell(task).text == "N/A"


def test_backtrace_delegates_to_the_gdb_unwinder(monkeypatch):
    """The adapter passes itself, the target and the depth to the unwinder."""
    import freertos.backtrace.unwind_gdb as unwind_gdb

    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(11, 1, 0)))
    calls: list[tuple[object, str | None, int]] = []
    monkeypatch.setattr(
        unwind_gdb,
        "backtrace",
        lambda owner, target, depth: calls.append((owner, target, depth)) or "report",
    )

    assert adapter.backtrace("worker", 8) == "report"
    assert calls == [(adapter, "worker", 8)]


def test_reset_drops_the_session_caches(monkeypatch):
    """A re-init drops the symbol scan, image profile and cached unwind tables."""
    import freertos.symbol_channel as symbol_channel

    resets: list[bool] = []
    monkeypatch.setattr(
        symbol_channel, "reset_symbol_object_cache", lambda: resets.append(True)
    )
    monkeypatch.setattr(
        adapter_module,
        "_context_cache",
        (("p", False, False), StackContextSelection(None, "unknown", None, "x")),
    )
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(11, 1, 0)))
    adapter._unwind_cache = ("p", None)

    adapter.reset()

    assert resets == [True]
    assert adapter_module._context_cache is None
    assert adapter._unwind_cache is None


# --- resolution routing ------------------------------------------------------


def test_resolve_target_routes_tasks_and_reports_missing_kinds(monkeypatch):
    """The task branch wins when it resolves; otherwise discovery answers."""
    from core.object_ref import ObjectResolution

    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    raw = object()
    monkeypatch.setattr(
        adapter_module.FreeRtosAdapter,
        "_resolve_task",
        lambda _self, _target: ObjectResolution("found", raw, 0x2000),
    )
    assert adapter.resolve_target("task", "worker").value is raw

    monkeypatch.setattr(
        adapter_module.FreeRtosAdapter,
        "_resolve_task",
        lambda _self, _target: ObjectResolution("not_found"),
    )
    monkeypatch.setattr(
        adapter_module.FreeRtosAdapter,
        "_resolve_discovered",
        lambda _self, _kind, _target: ObjectResolution("not_found"),
    )
    assert adapter.resolve_target("task", "worker").status == "not_found"
    assert adapter.find_object("task", "worker") is None


def test_adapter_find_task_uses_the_scheduler_walk(monkeypatch):
    """The adapter method is the module resolver bound to its layout."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    monkeypatch.setattr(
        adapter_module, "find_task", lambda target, _layout: ("tcb", target)
    )

    assert adapter.find_task("worker") == ("tcb", "worker")


def test_object_table_returns_none_for_unknown_kinds():
    """Kinds outside the FreeRTOS object model have no table."""
    adapter = adapter_module.FreeRtosAdapter(build_layout(FreeRtosConfig(), (11, 1, 0)))
    assert adapter.object_table("bogus") is None


def test_object_summary_table_with_a_registry_has_no_disable_note(monkeypatch):
    """An enabled queue registry never renders the disabled-channel note."""
    layout = build_layout(
        FreeRtosConfig(queue_registry=True, queue_registry_size=4), (11, 1, 0)
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter(())
    )
    monkeypatch.setattr(adapter_module, "_kind_enabled", lambda _kind, _layout: False)

    table = adapter_module.FreeRtosAdapter(layout).object_summary_table()

    assert table.rows == [["task", "0", "scheduler=0"]]
    assert not any("queue registry" in message for message in table.messages)


def test_adapter_iter_tasks_yields_the_scheduler_values(monkeypatch):
    """The adapter iterator is the raw scheduler-list walk."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    raw = object()
    monkeypatch.setattr(
        adapter_module, "iter_tasks", lambda _layout: iter([(raw, "Ready", 0)])
    )

    assert list(adapter.iter_tasks()) == [raw]


# --- object detail routing through discovery ---------------------------------


def test_object_detail_task_fallback_reports_ambiguity(monkeypatch):
    """A scheduler-list miss can still be ambiguous through the user channel."""
    from core.object_ref import ObjectResolution

    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    monkeypatch.setattr(
        adapter_module.FreeRtosAdapter,
        "_resolve_task",
        lambda _self, _target: ObjectResolution("not_found"),
    )
    monkeypatch.setattr(
        adapter_module,
        "resolve_or_legacy",
        lambda *_args: ObjectResolution("ambiguous", message="duplicate task symbol"),
    )

    detail = adapter.object_detail("task", "dup")

    assert detail is not None
    assert detail.found is False
    assert detail.message == "duplicate task symbol"


def test_object_detail_uses_discovery_for_the_default_resolver(monkeypatch):
    """Timers resolve through the shared discovery path, not the legacy hook."""
    from core.object_ref import ObjectResolution

    layout = build_layout(FreeRtosConfig(timers=True), (11, 1, 0))
    adapter = adapter_module.FreeRtosAdapter(layout)
    found = navigation.DiscoveredObject(
        kind="timer", address=0x2000, name="gdr_timer", source="active"
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        adapter_module,
        "value_to_timer_object",
        lambda *_args: adapter_module.FreeRtosTimerObject(name="gdr_timer"),
    )
    monkeypatch.setattr(
        adapter_module,
        "timer_detail",
        lambda converted, _value, _layout: [("Name", converted.name)],
    )
    monkeypatch.setattr(
        adapter_module,
        "resolve_discovered_object",
        lambda *_a, **_k: ObjectResolution("found", found, found.address),
    )
    detail = adapter.object_detail("timer", "gdr_timer")
    assert detail is not None
    assert detail.pairs == [("Name", "gdr_timer")]

    monkeypatch.setattr(
        adapter_module,
        "resolve_discovered_object",
        lambda *_a, **_k: ObjectResolution("ambiguous", message="duplicate timer"),
    )
    detail = adapter.object_detail("timer", "gdr_timer")
    assert detail is not None
    assert detail.found is False
    assert detail.message == "duplicate timer"

    monkeypatch.setattr(
        adapter_module,
        "resolve_discovered_object",
        lambda *_a, **_k: ObjectResolution("not_found"),
    )
    detail = adapter.object_detail("timer", "gdr_timer")
    assert detail is not None
    assert detail.found is False
    assert detail.message is None


def test_timer_table_without_timers_omits_the_provenance_message(monkeypatch):
    """An empty timer list still states the tick and the enumeration limits."""
    layout = build_layout(FreeRtosConfig(timers=True), (10, 3, 1))
    monkeypatch.setattr(adapter_module, "timer_subsystem_ready", lambda: True)
    monkeypatch.setattr(adapter_module, "discover", lambda _kind, _layout: [])
    monkeypatch.setattr(adapter_module, "system_value", lambda _key, _layout: 1000)
    monkeypatch.setattr(adapter_module, "daemon_is_current", lambda _layout: False)

    table = adapter_module.FreeRtosAdapter(layout)._timer_table()

    assert table.rows == []
    assert table.messages[0] == "Kernel tick: 1000"
    assert not any(message.startswith("provenance:") for message in table.messages)


def test_capability_notes_without_gaps():
    """A fully featured build reports no gaps but the watermark caveat."""
    layout = build_layout(
        FreeRtosConfig(
            smp=True,
            number_of_cores=2,
            stack_end_field="pxEndOfStack",
            trace_facility=True,
            queue_registry=True,
            queue_registry_size=4,
            queue_sets=True,
            tcb_fields=frozenset({"uxBasePriority", "ulRunTimeCounter"}),
        ),
        (11, 1, 0),
    )
    adapter = adapter_module.FreeRtosAdapter(layout)
    flags = {
        "base_priority": True,
        "stack": True,
        "runtime": True,
        "smp": True,
        "affinity": True,
    }

    assert adapter._build_hints(flags) == []
    note = adapter._task_note(flags)
    assert note is not None
    assert "HighWater" in note
    assert adapter._queue_note() is None


def test_check_report_and_scoped_api_entries(monkeypatch):
    """The adapter delegates silently and the API accepts scoped requests."""
    from core import api
    from core.presentation import CheckFinding, CheckReport

    selected = adapter_module.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    calls = []

    def collect(adapter, scope, target, *, on_progress=None):
        calls.append((adapter, scope, target, on_progress))
        return CheckReport([CheckFinding("TaskCount", "ok", scope="system")])

    real_collect = adapter_module.diagnostics.collect_check_report
    monkeypatch.setattr(adapter_module.diagnostics, "collect_check_report", collect)
    monkeypatch.setattr(api, "active", lambda: selected)
    response = api.api_call("check", "all")
    assert response["ok"] is True
    assert calls == [(selected, "all", None, None)]
    response = api.api_call("check", "streambuffer", "sb0")
    assert response["ok"] is True
    assert calls[-1] == (selected, "streambuffer", "sb0", None)
    monkeypatch.setattr(
        adapter_module.diagnostics, "collect_check_report", real_collect
    )
    for args in (("unknown",), ("all", "extra"), ("all", "extra", "third")):
        response = api.api_call("check", *args)
        assert response["ok"] is False
        error = response["error"]
        assert isinstance(error, dict) and error["code"] == "bad_args"


def test_api_check_all_returns_full_sweep_without_progress(monkeypatch, capsys):
    """Scoped API all returns object findings and emits no CLI output."""
    from core import api

    selected = adapter_module.FreeRtosAdapter(
        build_layout(FreeRtosConfig(stream_buffers=True))
    )
    diagnostics = adapter_module.diagnostics
    monkeypatch.setattr(
        diagnostics, "system_checks", lambda _layout: [("HeapCrossCheck", "ok")]
    )
    monkeypatch.setattr(diagnostics, "iter_tasks", lambda _layout: [])
    obj = DiscoveredObject("streambuffer", 0x2000, "sb0", "symbol")
    monkeypatch.setattr(
        diagnostics, "discover_all", lambda _layout: {"streambuffer": [obj]}
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        diagnostics, "streambuffer_checks", lambda *_args: [("BoundsCheck", "ok")]
    )
    monkeypatch.setattr(
        diagnostics, "ProgressReporter", lambda: pytest.fail("API progress")
    )
    monkeypatch.setattr(api, "active", lambda: selected)

    response = api.api_call("check", "all")

    assert response["ok"] is True
    data = response["data"]
    assert isinstance(data, dict)
    assert data["counts"] == {"ok": 2}
    assert [finding["scope"] for finding in data["findings"]] == [
        "system",
        "sb0@0x2000",
    ]
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""
