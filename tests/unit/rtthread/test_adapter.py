"""Unit tests for RT-Thread adapter summaries and tables."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

import rtthread.adapter as adapter_module
from core.layout import KernelLayout, StructField, StructLayout
from core.stack_frame_parser import StackContextSelection
from rtthread.adapter import (
    Event,
    Mailbox,
    MemoryPool,
    MessageQueue,
    Mutex,
    Semaphore,
    Timer,
)
from rtthread.diagnostics import HeapInfo
from rtthread.stackpc import SavedPc, SavedPcLayout, selected_saved_pc_layout


def _type_info(code: int, struct_name: str, name: str, *, enabled: bool = True):
    """Build an ObjectTypeInfo with the registry-path fields these tests ignore."""
    from core.layout import ObjectTypeInfo

    return ObjectTypeInfo(
        type_code=code,
        struct_name=struct_name,
        list_path=("parent", "list"),
        next_path=("next",),
        enabled=enabled,
        name=name,
    )


def test_task_table_entry_cell_carries_the_entry_source(monkeypatch):
    """The Entry cell names the source line its thread entry starts at."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    thread = adapter_module.Thread(name="tshell", entry=0x600BCC00)
    monkeypatch.setattr(adapter_module, "get_current_thread", lambda: None)
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x1234)
    monkeypatch.setattr(
        adapter_module, "iter_threads", lambda _layout: iter([object()])
    )
    monkeypatch.setattr(
        adapter, "_task_view", lambda _value, _cur: (thread, "Ready", None)
    )
    monkeypatch.setattr(
        adapter_module, "lookup_symbol_at", lambda _addr: "finsh_thread_entry"
    )
    monkeypatch.setattr(
        adapter_module,
        "source_location_at",
        lambda addr: ("/src/shell.c", 1700) if addr == 0x600BCC00 else None,
    )

    table = adapter.task_table()

    assert table.rows[0][table.headers.index("Entry")] == "<finsh_thread_entry>"
    assert table.source_rows is not None
    assert table.source_rows[0][table.headers.index("Entry")] == ("/src/shell.c", 1700)


@pytest.mark.parametrize(
    "marks, hint", [([], False), ([None], True), ([128], False), ([None, 128], False)]
)
def test_high_water_build_advice_only_when_all_tasks_are_unavailable(
    monkeypatch, marks, hint
):
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    threads = [
        adapter_module.Thread(name="worker", max_stack_used=value) for value in marks
    ]
    monkeypatch.setattr(
        adapter,
        "_task_views",
        lambda: iter((thread, "Ready", None) for thread in threads),
    )
    table = adapter.task_table()
    assert bool(table.build_hints) is hint
    if hint:
        assert "HighWater" in table.build_hints[0]


def test_task_table_reads_current_task_once(monkeypatch):
    """RT-Thread does not re-read the current task for every rendered row."""
    current_reads = 0
    converted: list[tuple[object, int]] = []
    values = [object(), object(), object()]
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    def current_task():
        nonlocal current_reads
        current_reads += 1
        return object()

    def summarize(value, current_address):
        converted.append((value, current_address))
        return (
            adapter_module.Thread(name=f"task-{len(converted)}"),
            "Ready",
            None,
        )

    monkeypatch.setattr(adapter_module, "get_current_thread", current_task)
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x1234)
    monkeypatch.setattr(adapter_module, "iter_threads", lambda _layout: iter(values))
    monkeypatch.setattr(adapter, "_task_view", summarize)

    table = adapter.task_table()

    assert current_reads == 1
    assert [row[0] for row in table.rows] == ["task-1", "task-2", "task-3"]
    assert converted == [(value, 0x1234) for value in values]


def test_smp_task_summary_uses_real_oncpu(monkeypatch):
    """The current task reports its actual CPU, not a hardcoded core 0."""
    from rtthread.adapter import Thread

    current_value = object()
    current_thread = Thread(
        name="worker",
        address=0x2000,
        current_priority=20,
        init_priority=20,
        oncpu=1,
        bind_cpu=0,
    )
    adapter = adapter_module.RtThreadAdapter(KernelLayout(cpu_count=2))
    monkeypatch.setattr(
        adapter_module, "value_to_thread", lambda _value, _layout: current_thread
    )

    thread, _state, current_core = adapter._task_view(current_value, 0x2000)

    assert current_core == 1
    assert thread.oncpu == 1
    assert thread.bind_cpu == 0


def test_up_task_summary_keeps_core_zero_marker(monkeypatch):
    """UP targets keep the current marker on core 0 without SMP fields."""
    from rtthread.adapter import Thread

    current_thread = Thread(name="main", address=0x3000, oncpu=None, bind_cpu=None)
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter_module, "value_to_thread", lambda _value, _layout: current_thread
    )

    _thread, _state, current_core = adapter._task_view(object(), 0x3000)

    assert current_core == 0


def test_timer_table_symbolizes_and_falls_back_to_addresses(monkeypatch):
    """Timer callbacks preserve symbol, address, and null boundary behavior."""
    timers = [
        Timer(name="symbolized", callback=0x1000),
        Timer(name="unknown", callback=0x2000),
        Timer(name="null", callback=0),
    ]
    looked_up: list[int] = []
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter_module, "iter_timers", lambda _layout: iter(timers))
    monkeypatch.setattr(adapter_module, "value_to_timer", lambda value, _layout: value)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: 123)
    monkeypatch.setattr(
        adapter_module,
        "lookup_symbol_at",
        lambda address: (
            looked_up.append(address)
            or ("test_timer_timeout+0" if address == 0x1000 else None)
        ),
    )

    table = adapter.object_table("timer")

    assert table is not None
    callback_idx = table.headers.index("Callback")
    assert [row[callback_idx] for row in table.rows] == [
        "<test_timer_timeout+0>",
        "0x00002000",
        "0x00000000",
    ]
    assert table.messages == ["Kernel tick: 123"]
    assert looked_up == [0x1000, 0x2000]


@pytest.mark.parametrize(
    ("kind", "struct_name", "converted", "headers", "expected_row"),
    (
        (
            "semaphore",
            "struct rt_semaphore",
            Semaphore(name="lock", value=2, address=0x5000),
            ["Name", "Value", "Policy", "Waiters", "Addr"],
            ["lock", "2", "N/A", "0", "0x00005000"],
        ),
        (
            "mutex",
            "struct rt_mutex",
            Mutex(
                name="guard",
                value=0,
                hold=1,
                owner="worker",
                original_priority=12,
                address=0x6000,
            ),
            [
                "Name",
                "Value",
                "Hold",
                "OrigPrio",
                "Owner",
                "Policy",
                "Waiters",
                "Addr",
            ],
            ["guard", "0", "1", "12", "worker", "N/A", "0", "0x00006000"],
        ),
        (
            "event",
            "struct rt_event",
            Event(name="ready", set=0x3, address=0x1000),
            ["Name", "Set", "Policy", "Waiters", "Addr"],
            ["ready", "0x3", "N/A", "0", "0x00001000"],
        ),
        (
            "mailbox",
            "struct rt_mailbox",
            Mailbox(
                name="input",
                entry=2,
                size=8,
                in_offset=3,
                out_offset=1,
                address=0x2000,
            ),
            [
                "Name",
                "Entry",
                "Size",
                "Free",
                "In",
                "Out",
                "Policy",
                "RecvWait",
                "SendWait",
                "Addr",
            ],
            ["input", "2", "8", "6", "3", "1", "N/A", "0", "0", "0x00002000"],
        ),
        (
            "msgqueue",
            "struct rt_messagequeue",
            MessageQueue(name="work", entry=3, msg_size=16, max_msgs=8, address=0x3000),
            [
                "Name",
                "Entry",
                "MsgSize",
                "MaxMsgs",
                "Free",
                "Policy",
                "RecvWait",
                "SendWait",
                "Addr",
            ],
            ["work", "3", "16", "8", "5", "N/A", "0", "N/A", "0x00003000"],
        ),
        (
            "mempool",
            "struct rt_mempool",
            MemoryPool(
                name="blocks",
                block_size=32,
                block_total_count=10,
                block_free_count=4,
                address=0x4000,
            ),
            ["Name", "BlockSize", "Total", "Free", "Used", "Waiters", "Addr"],
            ["blocks", "32", "10", "4", "6", "0", "0x00004000"],
        ),
    ),
)
def test_ipc_object_tables_use_their_own_registry_route(
    kind, struct_name, converted, headers, expected_row, monkeypatch
):
    """Each IPC command converts only its own registered object type."""
    value = object()
    type_code = 7
    layout = KernelLayout(
        structs={struct_name: StructLayout(struct_name)},
        object_codes={kind: type_code},
    )
    calls: list[tuple[int, KernelLayout]] = []
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda code, selected: calls.append((code, selected)) or iter((value,)),
    )
    converter_name = {
        "semaphore": "value_to_semaphore",
        "mutex": "value_to_mutex",
        "event": "value_to_event",
        "mailbox": "value_to_mailbox",
        "msgqueue": "value_to_messagequeue",
        "mempool": "value_to_mempool",
    }[kind]
    monkeypatch.setattr(
        adapter_module,
        converter_name,
        lambda raw, selected: (
            converted if raw is value and selected is layout else None
        ),
    )

    table = adapter_module.RtThreadAdapter(layout).object_table(kind)

    assert table is not None
    assert table.headers == headers
    assert table.rows == [expected_row]
    assert calls == [(type_code, layout)]


def test_object_detail_returns_none_for_unknown_kind():
    """A kind outside the adapter's tables is reported as not enumerable."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    assert adapter.object_detail("device", "whatever") is None


def test_object_detail_reports_not_found(monkeypatch):
    """A missing object yields an explicit ``found=False`` result."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter_module, "find_thread", lambda _name, _layout: None)

    detail = adapter.object_detail("task", "missing")

    assert detail is not None
    assert detail.found is False


def test_object_detail_task_uses_thread_builder(monkeypatch):
    """Thread detail includes the public thread fields at one shared address width."""
    thread = object()
    detail_pairs = [("Name", "worker1"), ("Address", "0x1000")]
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter_module, "find_thread", lambda _name, _layout: thread)
    monkeypatch.setattr(
        adapter_module, "value_to_thread", lambda _value, _layout: thread
    )
    monkeypatch.setattr(
        adapter_module.views, "thread_detail", lambda _thread: detail_pairs
    )

    detail = adapter.object_detail("task", "worker1")

    assert detail is not None
    assert detail.found is True
    assert detail.pairs == [("Name", "worker1"), ("Address", "0x00001000")]


@pytest.mark.parametrize(
    ("kind", "expected_pairs"),
    (
        ("semaphore", [("Value", "3")]),
        ("mutex", [("Owner", "main")]),
        ("mailbox", [("Entry", "2")]),
        ("msgqueue", [("MaxMsgs", "8")]),
        ("mempool", [("Free", "4")]),
    ),
)
def test_object_detail_ipc_kinds_use_their_converter_and_builder(
    kind, expected_pairs, monkeypatch
):
    """Every IPC kind converts its value then builds its own detail pairs."""
    layout = KernelLayout()
    adapter = adapter_module.RtThreadAdapter(layout)
    value = object()
    converted = object()
    type_code = 7
    monkeypatch.setattr(
        adapter_module,
        "resolve_object_type_code",
        lambda _kind, _layout: type_code,
    )
    monkeypatch.setattr(
        adapter_module,
        "find_rt_object",
        lambda code, _name, _layout: value if code == type_code else None,
    )
    monkeypatch.setattr(
        adapter_module,
        "_DETAIL_BUILDERS",
        {
            kind: (
                lambda _value, _layout: converted,
                lambda _converted, *_raw, **_kw: expected_pairs,
            )
        },
    )
    monkeypatch.setattr(adapter_module, "_ipc_detail_pairs", lambda *_args: [])
    monkeypatch.setattr(adapter_module, "_waiter_detail_pairs", lambda *_args: [])

    detail = adapter.object_detail(kind, "obj")

    assert detail is not None
    assert detail.found is True
    assert detail.pairs == expected_pairs


def test_event_detail_appends_waiter_conditions(monkeypatch):
    """Event detail pairs each waiter with its mask and AND/OR/CLEAR mode."""
    layout = KernelLayout()
    adapter = adapter_module.RtThreadAdapter(layout)
    event = object()
    type_code = 7
    base_pairs = [("Name", "ready"), ("Set", "0x3")]

    def fake_waiter_detail(_value, _layout):
        return base_pairs + [
            ("Waiter: t1", "set=0x3 mode=AND"),
            ("Waiter: t2", "set=0x1 mode=OR|CLEAR"),
        ]

    monkeypatch.setattr(
        adapter_module,
        "resolve_object_type_code",
        lambda _kind, _layout: type_code,
    )
    monkeypatch.setattr(
        adapter_module,
        "find_rt_object",
        lambda code, _name, _layout: event if code == type_code else None,
    )
    monkeypatch.setattr(
        adapter_module, "_event_detail_with_waiters", fake_waiter_detail
    )

    detail = adapter.object_detail("event", "ready")

    assert detail is not None
    assert detail.found is True
    assert detail.pairs == base_pairs + [
        ("Waiter: t1", "set=0x3 mode=AND"),
        ("Waiter: t2", "set=0x1 mode=OR|CLEAR"),
    ]


def test_ipc_detail_pairs_include_policy_and_waiters(monkeypatch):
    """Singular IPC detail reuses table policy and waiter diagnostics."""
    layout = KernelLayout(
        structs={
            "struct rt_semaphore": StructLayout(
                "struct rt_semaphore",
                fields={
                    "flag": StructField("flag", ("flag",)),
                    "suspend_thread": StructField(
                        "suspend_thread", ("suspend_thread",)
                    ),
                },
            )
        }
    )
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _value, _layout, field: 1 if field == "flag" else None,
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(
        adapter_module,
        "suspend_thread_names",
        lambda _value, _layout, _struct, _field: ["worker4"],
    )

    pairs = dict(
        adapter_module._ipc_detail_pairs(
            object(),
            layout,
            "struct rt_semaphore",
            (("Waiters", "suspend_thread"),),
        )
    )

    assert pairs == {"Policy": "PRIO", "Waiters": "1@worker4"}


def test_timer_detail_includes_tick_detail(monkeypatch):
    """Timer detail reports the tick snapshot used for its expiry calculation."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    value = object()
    timer = Timer(name="heartbeat", active=True, timeout_tick=125)
    monkeypatch.setattr(
        adapter_module, "find_timer_by_target", lambda _target, _layout: value
    )
    monkeypatch.setattr(adapter_module, "value_to_timer", lambda _v, _l: timer)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: 100)
    monkeypatch.setattr(
        adapter_module.views,
        "timer_detail",
        lambda _timer: [("Name", "heartbeat")],
    )

    detail = adapter.object_detail("timer", "heartbeat")

    assert detail is not None
    assert dict(detail.pairs)["KernelTick"] == "100"
    assert dict(detail.pairs)["ExpiresIn"] == "25"


def test_event_mode_decodes_and_or_clear_bits():
    """Event wait-mode decoding covers AND/OR/CLEAR and unknown values."""
    assert adapter_module._event_mode(0x1) == "AND"
    assert adapter_module._event_mode(0x2) == "OR"
    assert adapter_module._event_mode(0x4) == "CLEAR"
    assert adapter_module._event_mode(0x7) == "AND|OR|CLEAR"
    assert adapter_module._event_mode(0x8) == "0x8"


def test_waiter_summary_leads_with_count(monkeypatch):
    """The ``count@names`` summary keeps the count first for truncation."""
    layout = KernelLayout()
    value = object()
    monkeypatch.setattr(
        adapter_module,
        "suspend_thread_names",
        lambda _v, _l, _s, _f: ["worker1", "worker2"],
    )

    summary = adapter_module._waiter_summary(
        value, layout, "struct rt_semaphore", "suspend_thread"
    )

    assert summary == "2@worker1,worker2"


def test_waiter_summary_shows_zero_for_an_empty_list(monkeypatch):
    """An empty wait list renders as ``0``, never a fabricated N/A."""
    layout = KernelLayout()
    monkeypatch.setattr(
        adapter_module, "suspend_thread_names", lambda _v, _l, _s, _f: []
    )

    summary = adapter_module._waiter_summary(
        object(), layout, "struct rt_semaphore", "suspend_thread"
    )

    assert summary == "0"


def test_waiter_summary_shows_na_when_field_is_unavailable():
    """A missing field (e.g. old MQ sender list) is N/A, not a fake 0."""
    layout = KernelLayout()
    summary = adapter_module._waiter_summary(
        object(),
        layout,
        "struct rt_messagequeue",
        "suspend_sender_thread",
        available=False,
    )

    assert summary == "N/A"


def test_mailbox_table_splits_receiver_and_sender_waiters(monkeypatch):
    """Mailbox waiters distinguish receiver and sender suspend lists."""
    layout = KernelLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")},
        object_codes={"mailbox": 5},
    )
    adapter = adapter_module.RtThreadAdapter(layout)
    value = object()
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda _code, _layout: iter((value,)),
    )
    monkeypatch.setattr(
        adapter_module,
        "value_to_mailbox",
        lambda _v, _l: Mailbox(name="input", address=0x2000),
    )
    monkeypatch.setattr(
        adapter_module,
        "suspend_thread_names",
        lambda _v, _l, _struct, field: (
            ["recv1"] if field == "suspend_thread" else ["send1", "send2"]
        ),
    )

    table = adapter.object_table("mailbox")

    assert table is not None
    assert table.headers == [
        "Name",
        "Entry",
        "Size",
        "Free",
        "In",
        "Out",
        "Policy",
        "RecvWait",
        "SendWait",
        "Addr",
    ]
    assert table.rows == [
        [
            "input",
            "0",
            "0",
            "0",
            "0",
            "0",
            "N/A",
            "1@recv1",
            "2@send1,send2",
            "0x00002000",
        ]
    ]


def test_messagequeue_table_honors_sender_list_availability(monkeypatch):
    """MQ sender waiters render as N/A when the field is absent by version."""
    layout = KernelLayout(
        structs={"struct rt_messagequeue": StructLayout("struct rt_messagequeue")},
        object_codes={"msgqueue": 6},
    )
    adapter = adapter_module.RtThreadAdapter(layout)
    value = object()
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda _code, _layout: iter((value,)),
    )
    monkeypatch.setattr(
        adapter_module,
        "value_to_messagequeue",
        lambda _v, _l: MessageQueue(name="work", address=0x3000),
    )
    monkeypatch.setattr(
        adapter_module,
        "suspend_thread_names",
        lambda _v, _l, _s, _f: ["recv1"],
    )

    table = adapter.object_table("msgqueue")

    assert table is not None
    assert table.rows == [
        ["work", "0", "0", "0", "0", "N/A", "1@recv1", "N/A", "0x00003000"]
    ]


def test_cpu_or_none_preserves_cpu_zero():
    """A legal CPU 0 must never be coerced to -1."""
    assert adapter_module._cpu_or_none(0, 2) == 0
    assert adapter_module._cpu_or_none(1, 2) == 1
    assert adapter_module._cpu_or_none(None, 2) is None
    assert adapter_module._cpu_or_none(2, 2) is None
    assert adapter_module._cpu_or_none(-1, 2) is None
    assert adapter_module._cpu_or_none(0, None) == 0


def test_ipc_policy_decodes_fifo_and_prio():
    """IPC policy decoding covers FIFO/PRIO and unknown flag values."""
    assert adapter_module._ipc_policy(0) == "FIFO"
    assert adapter_module._ipc_policy(0x01) == "PRIO"
    assert adapter_module._ipc_policy(None) == "N/A"
    assert adapter_module._ipc_policy(0x40) == "0x40"


def test_timer_expires_in_wraps_safely():
    """Timer remaining time survives 32-bit tick wraparound."""
    assert adapter_module._timer_expires_in(100, 90) == "10"
    assert adapter_module._timer_expires_in(0xFFFFFFF5, 0xFFFFFFF0) == "5"
    assert adapter_module._timer_expires_in(0x00000005, 0xFFFFFFF0) == "21"
    assert adapter_module._timer_expires_in(100, None) is None


def test_system_summary_copies_heap_snapshot_fields(monkeypatch):
    """System summary carries structured heap snapshot fields, not a display line."""
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(
            algorithm="small_mem", used=4096, total=65536
        ),
    )
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics, "walk_system_heap", lambda _t, _kl: None
    )

    summary = adapter.system_summary()
    assert summary.heap_allocator == "small_mem"
    assert summary.heap_used == 4096
    assert summary.heap_total == 65536
    assert summary.heap_status is None


def test_system_summary_keeps_missing_heap_counters(monkeypatch):
    """Missing heap symbols do not fall back to calling ``rt_memory_info``."""
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics, "walk_system_heap", lambda _t, _kl: None
    )

    summary = adapter.system_summary()
    assert summary.heap_allocator == "small_mem"
    assert summary.heap_used is None
    assert summary.heap_total is None
    assert summary.heap_status is None


def test_system_summary_keeps_partial_heap_counters(monkeypatch):
    """A one-sided snapshot still exposes the known counter as an int."""
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics, "walk_system_heap", lambda _t, _kl: None
    )
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem", total=65536),
    )
    summary = adapter.system_summary()
    assert summary.heap_allocator == "small_mem"
    assert summary.heap_used is None
    assert summary.heap_total == 65536
    assert summary.heap_status is None
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem", used=0),
    )
    summary = adapter.system_summary()
    assert summary.heap_used == 0
    assert summary.heap_total is None


def test_system_summary_omits_none_heap_allocator(monkeypatch):
    """``heap_type=none`` reports allocator unavailable and omits heap_status."""
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="none")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="none"),
    )
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics, "walk_system_heap", lambda _t, _kl: None
    )

    summary = adapter.system_summary()
    assert summary.heap_allocator is None
    assert summary.heap_used is None
    assert summary.heap_total is None
    assert summary.heap_status is None


def test_system_summary_falls_back_to_a_closed_heap_walk(monkeypatch):
    """A complete small_mem/memheap walk fills missing used/total and is marked."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=2,
            free_blocks=1,
            hole_sizes=[64],
            used_bytes=160,
            total_bytes=256,
        ),
    )

    summary = adapter.system_summary()
    assert summary.heap_used == 160
    assert summary.heap_total == 256
    assert summary.heap_status == "good"


def test_system_summary_does_not_use_truncated_or_slab_estimates(monkeypatch):
    """Truncated walks must not invent used/total or become heap_status."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=2,
            free_blocks=1,
            hole_sizes=[64],
            truncated=True,
            used_bytes=160,
            total_bytes=256,
        ),
    )

    summary = adapter.system_summary()
    assert summary.heap_used is None
    assert summary.heap_total is None
    assert summary.heap_status == "good"


def test_system_summary_reports_a_corrupt_heap_walk(monkeypatch):
    """Corrupt walks surface on the system summary without filling counters."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(
            algorithm="small_mem", used=4096, total=65536
        ),
    )
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=1,
            free_blocks=0,
            hole_sizes=[],
            corrupt=True,
        ),
    )

    summary = adapter.system_summary()
    assert summary.heap_used == 4096
    assert summary.heap_total == 65536
    assert summary.heap_status == "corrupt"


def test_system_summary_reports_overrun_when_used_exceeds_total(monkeypatch):
    """Used exceeding total is overrun, independent of walk truncation."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(
            algorithm="small_mem", used=70000, total=65536
        ),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=3,
            free_blocks=0,
            hole_sizes=[],
            used_bytes=70000,
            total_bytes=65536,
        ),
    )

    summary = adapter.system_summary()
    assert summary.heap_used == 70000
    assert summary.heap_total == 65536
    assert summary.heap_status == "overrun"

    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=3,
            free_blocks=0,
            hole_sizes=[],
            truncated=True,
        ),
    )
    summary = adapter.system_summary()
    assert summary.heap_status == "overrun"


def test_heap_basic_pairs_report_na_missing_values(monkeypatch):
    """Basics render missing counters as N/A and MEMTRACE status explicitly."""
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="none")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="none"),
    )
    monkeypatch.setattr(
        adapter_module.RtThreadAdapter, "_memtrace_enabled", lambda _s: False
    )

    pairs = dict(adapter.heap_basic_pairs())

    assert pairs == {
        "Algorithm": "none",
        "TotalSize": "N/A",
        "UsedSize": "N/A",
        "MaxUsed": "N/A",
        "MemTrace": "N/A",
    }


def test_heap_basic_pairs_report_enabled_memtrace(monkeypatch):
    """MEMTRACE renders ``enabled`` when a block header carries owner names."""
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem", total=100),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics, "walk_system_heap", lambda _t, _kl: None
    )
    monkeypatch.setattr(
        adapter_module.RtThreadAdapter, "_memtrace_enabled", lambda _s: True
    )

    pairs = dict(adapter.heap_basic_pairs())

    assert pairs["MemTrace"] == "enabled"
    assert pairs["TotalSize"] == "100 B"
    assert pairs["UsedSize"] == "N/A"
    assert "Source" not in pairs


def test_a9_stackpc_fallback_requires_arm_application_isa_and_version(monkeypatch):
    adapter = adapter_module.RtThreadAdapter(KernelLayout(), version=(3, 1, 2))
    monkeypatch.setattr(adapter_module, "gdb", object())

    class _Address:
        address = 0x8000

    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb.eval_identifier",
        lambda name: (
            _Address()
            if name in {"rt_hw_context_switch", "rt_hw_context_switch_exit"}
            else None
        ),
    )
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb.arch_or_default",
        lambda: (4, "little"),
    )
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb._backtrace_context",
        lambda: StackContextSelection("armv7-a", "arm", None, "unverified-port"),
    )
    assert adapter._saved_pc_setup() == (SavedPcLayout(60, 4, "arm_bl"), 0x8000)


def test_a9_saved_pc_layout_requires_arm_application_isa_and_exit_path():
    selection = StackContextSelection("armv7-a", "arm", None, "unverified-port")
    assert selected_saved_pc_layout(
        selection, (3, 1, 2), 4, 0x8000, has_exit_path=True
    ) == (SavedPcLayout(60, 4, "arm_bl"), 0x8000)
    assert (
        selected_saved_pc_layout(
            StackContextSelection(None, "unknown", None, "cpu-evidence-unavailable"),
            (3, 1, 2),
            4,
            0x8000,
            has_exit_path=True,
        )
        is None
    )
    assert (
        selected_saved_pc_layout(selection, (3, 1, 2), 4, 0x8000, has_exit_path=False)
        is None
    )


def test_unverified_m_profile_does_not_use_version_width_saved_pc_guess(monkeypatch):
    adapter = adapter_module.RtThreadAdapter(KernelLayout(), version=(4, 0, 5))
    monkeypatch.setattr(adapter_module, "gdb", object())
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb.eval_identifier",
        lambda name: (
            0x8000
            if name in {"rt_hw_context_switch", "rt_hw_context_switch_exit"}
            else None
        ),
    )
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb.arch_or_default", lambda: (4, "little")
    )
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb._backtrace_context",
        lambda: StackContextSelection("armv7-m", "arm", None, "unverified-port"),
    )
    assert adapter._saved_pc_setup() is None


def test_unknown_isa_does_not_use_version_based_saved_pc_guess(monkeypatch):
    adapter = adapter_module.RtThreadAdapter(KernelLayout(), version=(3, 1, 2))
    monkeypatch.setattr(adapter_module, "gdb", object())
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb._backtrace_context",
        lambda: StackContextSelection(
            None, "unknown", None, "cpu-evidence-unavailable"
        ),
    )
    monkeypatch.setattr(
        "rtthread.backtrace.unwind_gdb.eval_identifier",
        lambda _name: pytest.fail("unknown ISA must not probe saved-PC symbols"),
    )
    assert adapter._saved_pc_setup() is None


def test_heap_basic_pairs_fall_back_to_a_closed_walk(monkeypatch):
    """Missing snapshot counters take exact walk bytes and mark Source=walk."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem", max_used=200),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=2,
            free_blocks=1,
            hole_sizes=[64],
            used_bytes=160,
            total_bytes=256,
        ),
    )
    monkeypatch.setattr(
        adapter_module.RtThreadAdapter, "_memtrace_enabled", lambda _s: False
    )

    pairs = dict(adapter.heap_basic_pairs())

    assert pairs["TotalSize"] == "256 B"
    assert pairs["UsedSize"] == "160 B"
    assert pairs["MaxUsed"] == "200 B"
    assert pairs["Source"] == "walk"


def test_heap_basic_pairs_do_not_use_truncated_walk_sizes(monkeypatch):
    """Truncated walks must not fill ``rtt heap`` TotalSize/UsedSize."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=2,
            free_blocks=1,
            hole_sizes=[64],
            truncated=True,
            used_bytes=160,
            total_bytes=256,
        ),
    )
    monkeypatch.setattr(
        adapter_module.RtThreadAdapter, "_memtrace_enabled", lambda _s: False
    )

    pairs = dict(adapter.heap_basic_pairs())

    assert pairs["TotalSize"] == "N/A"
    assert pairs["UsedSize"] == "N/A"
    assert "Source" not in pairs


def test_heap_report_walks_the_heap_once(monkeypatch):
    """One snapshot+walk feeds the basics, the Blocks line and the verdicts."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    walks = {"count": 0}

    def walk(_heap_type, _kl):
        walks["count"] += 1
        return HeapWalk(
            used_blocks=2,
            free_blocks=1,
            hole_sizes=[64],
            used_bytes=160,
            total_bytes=256,
        )

    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(adapter_module.diagnostics, "walk_system_heap", walk)
    monkeypatch.setattr(
        adapter_module.RtThreadAdapter, "_memtrace_enabled", lambda _s: False
    )

    report = adapter.heap_report()
    by_label = dict(report.pairs)

    assert walks["count"] == 1
    assert by_label["TotalSize"] == "256 B"
    assert by_label["UsedSize"] == "160 B"
    assert by_label["Source"] == "walk"
    assert by_label["Blocks"] == "2 used, 1 free, 3 total"
    assert "Holes" not in by_label
    assert "Thread occupancy" not in by_label
    assert report.table is None
    assert [section.title for section in report.sections] == ["Checks"]
    assert {row.key: row.severity for row in report.sections[0].rows} == {
        "HeapChain": "ok",
        "HeapAccounting": "ok",
    }


def test_heap_detail_formats_the_blocks_line(monkeypatch):
    """The walk assembly keeps the Blocks pair; holes and owners live elsewhere."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    layout = KernelLayout()
    adapter = adapter_module.RtThreadAdapter(layout, heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _heap_type, _kl: HeapWalk(
            used_blocks=12,
            free_blocks=5,
            hole_sizes=[2048, 4, 16, 16, 8],
        ),
    )

    result = adapter.heap_detail()

    assert result is not None
    assert result.status == "good"
    assert result.pairs == [("Blocks", "12 used, 5 free, 17 total")]


def test_heap_detail_is_none_when_walk_unresolvable(monkeypatch):
    """An unresolvable block chain keeps the snapshot but no walk result."""
    from rtthread.navigation import HeapSnapshot

    layout = KernelLayout()
    adapter = adapter_module.RtThreadAdapter(layout, heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="small_mem"),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics, "walk_system_heap", lambda _t, _kl: None
    )

    assert adapter.heap_detail() is None


def test_heap_detail_marks_corrupt_walks(monkeypatch):
    """Corrupt walks report the corrupt suffix on the Blocks line."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="memheap")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(algorithm="memheap"),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=1, free_blocks=0, hole_sizes=[], corrupt=True
        ),
    )

    result = adapter.heap_detail()

    assert result is not None
    assert result.status == "corrupt"
    assert result.pairs[0][1] == "1 used, 0 free, 1 total (corrupt)"


def test_heap_detail_marks_truncated_walks_without_changing_status(monkeypatch):
    """A length-limited walk annotates Blocks, not heap_status."""
    from rtthread.diagnostics import HeapWalk
    from rtthread.navigation import HeapSnapshot

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter_module,
        "get_heap_snapshot",
        lambda _type, _layout: HeapSnapshot(
            algorithm="small_mem", used=4096, total=65536
        ),
    )
    monkeypatch.setattr(
        adapter_module.diagnostics,
        "walk_system_heap",
        lambda _t, _kl: HeapWalk(
            used_blocks=2,
            free_blocks=1,
            hole_sizes=[64],
            truncated=True,
        ),
    )

    result = adapter.heap_detail()

    assert result is not None
    assert result.status == "good"
    assert result.pairs[0][1] == "2 used, 1 free, 3 total (truncated)"


# ---------------------------------------------------------------------------
# stack-direction inference and watermark helpers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stack", "expected"),
    [
        (b"", None),  # nothing read
        (bytes([0x23]) * 32, None),  # both edges untouched: undecidable
        (bytes([0x23]) * 16 + b"\x01" * 16, False),  # low end untouched: grows down
        (b"\x01" * 16 + bytes([0x23]) * 16, True),  # high end untouched: grows up
    ],
)
def test_infer_stack_grows_up_needs_exactly_one_untouched_edge(stack, expected):
    """Direction is only claimed when one boundary still carries the fill.

    Both edges filled means the thread has barely run; guessing a direction
    there would silently pick a watermark end and report a fabricated number.
    """
    assert adapter_module._infer_stack_grows_up(stack) is expected


def test_max_stack_used_requires_a_known_direction():
    """Without a direction the watermark stays unknown rather than assumed."""
    fill = bytes([adapter_module.RT_THREAD_STACK_FILL])
    stack = fill * 8 + b"\xaa" * 4 + fill * 8

    assert adapter_module._max_stack_used(stack, None) is None
    # Grows down: used bytes reach from the first non-fill byte to the top.
    assert adapter_module._max_stack_used(stack, False) == 12
    # Grows up: used bytes reach from the bottom to the last non-fill byte.
    assert adapter_module._max_stack_used(stack, True) == 12


def test_event_detail_pairs_each_waiter_with_its_wait_condition(monkeypatch):
    """A waiter's mask/mode lives on the thread, so detail must pair them.

    Without this the reader sees the event's current set and a waiter list but
    cannot tell which bits that waiter is still missing.
    """
    layout = KernelLayout(
        structs={
            "struct rt_event": StructLayout(
                "struct rt_event",
                {"suspend_thread": StructField("suspend_thread", ("suspend_thread",))},
            ),
            "struct rt_thread": StructLayout(
                "struct rt_thread",
                {
                    "name": StructField("name", ("name",)),
                    "event_set": StructField("event_set", ("event_set",)),
                    "event_info": StructField("event_info", ("event_info",)),
                },
            ),
        }
    )
    value, head, thread = object(), object(), object()
    fields = {("name",): "waiter1", ("event_set",): 0x5, ("event_info",): 0x02}

    monkeypatch.setattr(
        adapter_module.views, "event_detail", lambda _event: [("Set", "0x1")]
    )
    monkeypatch.setattr(adapter_module, "value_to_event", lambda _v, _l: object())
    monkeypatch.setattr(adapter_module, "_ipc_detail_pairs", lambda *_a, **_k: [])
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda owner, _sl, field: head if owner is value else fields.get((field,)),
    )
    monkeypatch.setattr(
        adapter_module, "iter_suspend_threads", lambda _head: iter((thread,))
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda raw: raw)
    monkeypatch.setattr(
        adapter_module, "read_int", lambda raw: raw if isinstance(raw, int) else None
    )
    monkeypatch.setattr(adapter_module, "_event_mode", lambda info: f"mode{info}")

    pairs = adapter_module._event_detail_with_waiters(value, layout)

    assert ("Set", "0x1") in pairs
    assert ("Waiter: waiter1", "set=0x5 mode=mode2") in pairs


def test_event_detail_without_thread_layout_keeps_the_base_pairs(monkeypatch):
    """A build with no rt_thread layout still renders the event itself."""
    layout = KernelLayout(structs={"struct rt_event": StructLayout("struct rt_event")})
    monkeypatch.setattr(
        adapter_module.views, "event_detail", lambda _event: [("Set", "0x1")]
    )
    monkeypatch.setattr(adapter_module, "value_to_event", lambda _v, _l: object())
    monkeypatch.setattr(adapter_module, "_ipc_detail_pairs", lambda *_a, **_k: [])

    pairs = adapter_module._event_detail_with_waiters(object(), layout)

    assert pairs == [("Set", "0x1")]


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({}, False),
        ({"thread": StructField("thread", ("thread",))}, True),
        (
            {
                "owner_thread_name": StructField(
                    "owner_thread_name", ("owner_thread_name",)
                )
            },
            True,
        ),
    ],
)
def test_memtrace_enabled_follows_the_probed_block_header(fields, expected):
    """MEMTRACE owner names are reported from the header layout, not a guess."""
    layout = KernelLayout(
        structs={"struct rt_small_mem_item": StructLayout("item", fields)}
    )

    adapter = adapter_module.RtThreadAdapter(layout)

    assert adapter._memtrace_enabled() is expected


def test_object_counts_skips_disabled_object_types(monkeypatch):
    """A disabled kernel component must not report a zero row.

    Zero would read as "none exist" when the truth is "this build cannot have
    any", which is the distinction the object summary exists to preserve.
    """
    layout = KernelLayout(
        object_types={
            0: _type_info(0, "struct rt_thread", "thread"),
            1: _type_info(1, "struct rt_semaphore", "semaphore"),
            2: _type_info(2, "struct rt_mutex", "mutex", enabled=False),
        }
    )
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda code, _layout: iter((object(),) * (code + 1)),
    )

    counts = adapter_module.RtThreadAdapter(layout).object_counts()

    assert counts == {"task": 1, "semaphore": 2}
    assert "mutex" not in counts


def test_registered_objects_returns_none_without_a_route():
    """A missing struct or type code means "not enumerable", not an empty list."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    assert adapter._registered_objects("semaphore", "struct rt_semaphore") is None
    assert adapter.object_table("semaphore") is None


def _converter_layout(struct_name: str, *, stack_grows_up=None, cpu_count=None):
    return KernelLayout(
        structs={struct_name: StructLayout(struct_name)},
        stack_grows_up=stack_grows_up,
        cpu_count=cpu_count,
    )


def _patch_field_reads(monkeypatch, fields: Mapping[str, object]) -> None:
    monkeypatch.setattr(
        adapter_module, "read_field", lambda _value, _sl, name: fields.get(name)
    )
    monkeypatch.setattr(adapter_module, "read_int", lambda value: value)
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x3000)


def test_value_to_thread_collects_stack_metrics_and_cpu_placement(monkeypatch):
    """A thread conversion reads every layout field once, including SMP CPUs."""
    fields = {
        "name": 0x5000,
        "stat": int(adapter_module.ThreadState.READY),
        "stack_addr": 0x1000,
        "stack_size": 0x40,
        "current_priority": 10,
        "init_priority": 12,
        "sp": 0x1020,
        "entry": 0x2000,
        "error": 0,
        "remaining_tick": 7,
        "bind_cpu": 1,
        "oncpu": 0,
    }
    _patch_field_reads(monkeypatch, fields)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "worker")
    monkeypatch.setattr(
        adapter_module, "read_bytes", lambda _address, size: b"\xff" * size
    )

    thread = adapter_module.value_to_thread(
        object(), _converter_layout("struct rt_thread", cpu_count=2)
    )

    assert thread.name == "worker"
    assert thread.state == int(adapter_module.ThreadState.READY)
    assert (thread.current_priority, thread.init_priority) == (10, 12)
    assert (thread.stack_addr, thread.stack_size, thread.sp) == (0x1000, 0x40, 0x1020)
    assert (thread.entry, thread.error, thread.remaining_tick) == (0x2000, 0, 7)
    assert (thread.bind_cpu, thread.oncpu) == (1, 0)
    assert thread.stack_grows_up is None
    assert thread.max_stack_used is None


def test_value_to_thread_keeps_the_probed_stack_direction(monkeypatch):
    """A probed direction skips sentinel inference and measures the watermark."""
    fields = {
        "stack_addr": 0x1000,
        "stack_size": 0x20,
        "sp": 0x1010,
    }
    _patch_field_reads(monkeypatch, fields)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: None)
    monkeypatch.setattr(
        adapter_module,
        "read_bytes",
        lambda _address, size: bytes([adapter_module.RT_THREAD_STACK_FILL]) * size,
    )

    thread = adapter_module.value_to_thread(
        object(), _converter_layout("struct rt_thread", stack_grows_up=True)
    )

    assert thread.name == ""
    assert thread.stack_grows_up is True
    assert thread.max_stack_used == 0


def test_value_to_thread_skips_the_stack_read_when_metrics_are_off(monkeypatch):
    """Callers that only need identity never read target stack bytes."""
    fields = {"stack_addr": 0x1000, "stack_size": 0x20}
    _patch_field_reads(monkeypatch, fields)
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: None)

    def unexpected(_address, _size):
        raise AssertionError("the stack must not be read")

    monkeypatch.setattr(adapter_module, "read_bytes", unexpected)

    thread = adapter_module.value_to_thread(
        object(),
        _converter_layout("struct rt_thread", stack_grows_up=True),
        collect_stack_metrics=False,
    )

    assert thread.max_stack_used is None


def test_value_to_semaphore_reads_the_count(monkeypatch):
    """A semaphore conversion carries name, address and value."""
    _patch_field_reads(monkeypatch, {"name": None, "value": 3})
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "work")

    semaphore = adapter_module.value_to_semaphore(
        object(), _converter_layout("struct rt_semaphore")
    )

    assert (semaphore.name, semaphore.address, semaphore.value) == ("work", 0x3000, 3)


class _OwnerThread:
    """``struct rt_thread *`` owner stand-in whose name is a marker value."""

    def __init__(self) -> None:
        self.name_marker = object()

    def __int__(self) -> int:
        return 0x9000

    def dereference(self) -> dict[str, object]:
        return {"name": self.name_marker}


def test_value_to_mutex_reads_the_owner_thread_name(monkeypatch):
    """A held mutex names the owner thread through the parent object pointer."""
    owner = _OwnerThread()
    _patch_field_reads(
        monkeypatch,
        {
            "name": None,
            "value": 1,
            "hold": 1,
            "original_priority": 8,
            "owner": owner,
        },
    )
    monkeypatch.setattr(
        adapter_module,
        "read_cstring",
        lambda value: "owner1" if value is owner.name_marker else "work",
    )
    monkeypatch.setattr(
        adapter_module,
        "read_int",
        lambda value: value if isinstance(value, int) else 1,
    )

    mutex = adapter_module.value_to_mutex(
        object(), _converter_layout("struct rt_mutex")
    )

    assert (mutex.name, mutex.value, mutex.hold) == ("work", 1, 1)
    assert mutex.original_priority == 8
    assert mutex.owner == "owner1"


def test_value_to_mutex_leaves_an_unheld_mutex_without_an_owner(monkeypatch):
    """A null owner pointer is no owner name, not an invalid one."""
    _patch_field_reads(monkeypatch, {"owner": None, "value": 0})
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "work")

    mutex = adapter_module.value_to_mutex(
        object(), _converter_layout("struct rt_mutex")
    )

    assert mutex.owner == ""
    assert mutex.name == "work"


def test_value_to_mutex_reports_an_unreadable_owner_as_invalid(monkeypatch):
    """An owner pointer that cannot be dereferenced is flagged, never guessed."""

    class _UnreadableOwner:
        def __int__(self) -> int:
            return 0x9000

        def dereference(self):
            raise RuntimeError("unreadable")

    class _Gdb:
        error = RuntimeError
        MemoryError = RuntimeError

    monkeypatch.setattr(adapter_module, "gdb", _Gdb)
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _value, _sl, name: _UnreadableOwner() if name == "owner" else None,
    )
    monkeypatch.setattr(
        adapter_module,
        "read_int",
        lambda value: value if isinstance(value, int) else 1,
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "work")
    monkeypatch.setattr(adapter_module, "value_address", lambda _value: 0x3000)

    mutex = adapter_module.value_to_mutex(
        object(), _converter_layout("struct rt_mutex")
    )

    assert mutex.owner == "<invalid>"
    assert mutex.name == "work"


def test_value_to_timer_decodes_the_flag_bits(monkeypatch):
    """Timer flags drive the active/periodic/soft fields of the model."""
    flag = (
        adapter_module.RT_TIMER_FLAG_ACTIVATED
        | adapter_module.RT_TIMER_FLAG_PERIODIC
        | adapter_module.RT_TIMER_FLAG_SOFT_TIMER
    )
    _patch_field_reads(
        monkeypatch,
        {
            "name": None,
            "flag": flag,
            "init_tick": 10,
            "timeout_tick": 20,
            "timeout_func": 0x2000,
            "parameter": 0x2100,
        },
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "heartbeat")

    timer = adapter_module.value_to_timer(
        object(), _converter_layout("struct rt_timer")
    )

    assert (timer.name, timer.address) == ("heartbeat", 0x3000)
    assert (timer.active, timer.periodic, timer.soft_timer) == (True, True, True)
    assert (timer.init_tick, timer.timeout_tick) == (10, 20)
    assert (timer.callback, timer.parameter) == (0x2000, 0x2100)


def test_value_to_timer_defaults_an_unreadable_flag_to_inactive(monkeypatch):
    """A missing flag field is an inactive timer, never an exception."""
    _patch_field_reads(monkeypatch, {"flag": None})
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: None)

    timer = adapter_module.value_to_timer(
        object(), _converter_layout("struct rt_timer")
    )

    assert (timer.active, timer.periodic, timer.soft_timer) == (False, False, False)
    assert timer.init_tick == 0


def test_value_to_event_reads_the_bit_set(monkeypatch):
    """An event conversion carries the current bit mask."""
    _patch_field_reads(monkeypatch, {"name": None, "set": 0x12})
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "evt")

    event = adapter_module.value_to_event(
        object(), _converter_layout("struct rt_event")
    )

    assert (event.name, event.address, event.set) == ("evt", 0x3000, 0x12)


def test_value_to_mailbox_reads_the_ring_offsets(monkeypatch):
    """A mailbox conversion carries capacity, occupancy and both offsets."""
    _patch_field_reads(
        monkeypatch,
        {"name": None, "size": 8, "entry": 2, "in_offset": 3, "out_offset": 1},
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "input")

    mailbox = adapter_module.value_to_mailbox(
        object(), _converter_layout("struct rt_mailbox")
    )

    assert (mailbox.name, mailbox.size, mailbox.entry) == ("input", 8, 2)
    assert (mailbox.in_offset, mailbox.out_offset) == (3, 1)


def test_value_to_messagequeue_reads_the_message_geometry(monkeypatch):
    """A message queue conversion carries message size, slots and occupancy."""
    _patch_field_reads(
        monkeypatch,
        {"name": None, "msg_size": 16, "max_msgs": 8, "entry": 3},
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "work")

    msgqueue = adapter_module.value_to_messagequeue(
        object(), _converter_layout("struct rt_messagequeue")
    )

    assert (msgqueue.name, msgqueue.msg_size) == ("work", 16)
    assert (msgqueue.max_msgs, msgqueue.entry) == (8, 3)


def test_value_to_mempool_reads_the_block_counts(monkeypatch):
    """A memory pool conversion carries block size and both block counts."""
    _patch_field_reads(
        monkeypatch,
        {
            "name": None,
            "block_size": 32,
            "block_total_count": 10,
            "block_free_count": 4,
        },
    )
    monkeypatch.setattr(adapter_module, "read_cstring", lambda _value: "blocks")

    pool = adapter_module.value_to_mempool(
        object(), _converter_layout("struct rt_mempool")
    )

    assert (pool.name, pool.block_size) == ("blocks", 32)
    assert (pool.block_total_count, pool.block_free_count) == (10, 4)


def test_event_detail_without_a_wait_list_head_keeps_the_base_pairs(monkeypatch):
    """An unreadable event wait-list head is not an empty waiter list."""
    layout = KernelLayout(
        structs={
            "struct rt_event": StructLayout("struct rt_event"),
            "struct rt_thread": StructLayout("struct rt_thread"),
        }
    )
    monkeypatch.setattr(adapter_module, "read_field", lambda *_args: None)
    monkeypatch.setattr(
        adapter_module, "value_to_event", lambda _v, _l: Event(name="evt")
    )

    pairs = dict(adapter_module._event_detail_with_waiters(object(), layout))

    assert pairs["Name"] == "evt"
    assert not any(key.startswith("Waiter:") for key in pairs)


def test_adapter_installs_the_ipc_policy_formatter_on_layout_fields():
    """The IPC policy decoder reaches the pretty-printer through the layout."""
    policy = StructField("policy", ("policy",))
    layout = KernelLayout(
        structs={
            "struct rt_semaphore": StructLayout(
                "struct rt_semaphore", fields={"policy": policy}
            )
        }
    )

    adapter_module.RtThreadAdapter(layout)

    assert policy.formatter is adapter_module._ipc_policy


def test_find_task_and_find_object_return_only_found_values(monkeypatch):
    """Both finders report ``None`` for anything but an unambiguous match."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter,
        "resolve_target",
        lambda kind, target: adapter_module.ObjectResolution("found", (kind, target)),
    )

    assert adapter.find_task("worker") == ("task", "worker")
    assert adapter.find_object("semaphore", "work") == ("semaphore", "work")

    monkeypatch.setattr(
        adapter,
        "resolve_target",
        lambda _kind, _target: adapter_module.ObjectResolution("ambiguous"),
    )

    assert adapter.find_task("worker") is None
    assert adapter.find_object("semaphore", "work") is None


def test_object_summary_table_counts_every_enabled_kind(monkeypatch):
    """Counts come from the registry with an explicit provenance column."""
    layout = KernelLayout(
        object_types={
            1: _type_info(1, "struct rt_thread", "thread"),
            2: _type_info(2, "struct rt_semaphore", "semaphore"),
            3: _type_info(3, "struct rt_mutex", "mutex", enabled=False),
        }
    )
    adapter = adapter_module.RtThreadAdapter(layout)
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda code, _layout: iter([object()] * (2 if code == 2 else 1)),
    )

    table = adapter.object_summary_table()

    assert table is not None
    assert table.rows == [
        ["semaphore", "2", "registry=2"],
        ["task", "1", "registry=1"],
    ]


@pytest.mark.parametrize(
    "kind",
    ("mutex", "event", "mailbox", "msgqueue", "mempool"),
)
def test_object_table_is_none_without_a_registry_route(kind):
    """A kind the layout does not register has no table to print."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    assert adapter.object_table(kind) is None


def test_object_table_is_none_for_an_unknown_kind():
    """An unrecognized kind falls through every table branch."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    assert adapter.object_table("device") is None


class _TimerValue:
    """Raw timer stand-in carrying the address the provenance sets compare."""

    def __init__(self, address: int) -> None:
        self.address = address


def test_timer_table_records_registry_and_active_list_provenance(monkeypatch):
    """Registry-only, active-only and unproven timers each say so in ``Src``."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout(object_codes={"timer": 9}))
    registered_only, active_only, unproven = (
        _TimerValue(0x1000),
        _TimerValue(0x2000),
        _TimerValue(0x3000),
    )
    timers = {
        0x1000: Timer(
            name="registered",
            address=0x1000,
            active=True,
            init_tick=10,
            timeout_tick=190,
        ),
        0x2000: Timer(name="active", address=0x2000, periodic=True),
        0x3000: Timer(name="lost", address=0x3000),
    }
    monkeypatch.setattr(adapter_module, "get_tick", lambda: 100)
    monkeypatch.setattr(
        adapter_module, "active_timer_addresses", lambda _layout: {0x2000}
    )
    monkeypatch.setattr(
        adapter_module, "iter_objects", lambda _code, _layout: iter([registered_only])
    )
    monkeypatch.setattr(
        adapter_module,
        "iter_timers",
        lambda _layout: iter([registered_only, active_only, unproven]),
    )
    monkeypatch.setattr(adapter_module, "value_address", lambda value: value.address)
    monkeypatch.setattr(
        adapter_module,
        "value_to_timer",
        lambda value, _layout: timers[value.address],
    )
    monkeypatch.setattr(adapter_module, "lookup_symbol_at", lambda _address: None)

    table = adapter.object_table("timer")

    assert table is not None
    assert [row[0] for row in table.rows] == ["registered", "active", "lost"]
    assert [row[8] for row in table.rows] == ["registry", "active-list", "?"]
    assert [row[1] for row in table.rows] == ["active", "inactive", "inactive"]
    assert [row[2] for row in table.rows] == ["one-shot", "periodic", "one-shot"]
    assert [row[6] for row in table.rows] == ["90", "N/A", "N/A"]
    assert table.messages == ["Kernel tick: 100"]


def test_timer_table_without_a_timer_object_code_has_no_registry_evidence(
    monkeypatch,
):
    """A layout without a timer code proves only the active skip-lists."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    timer = _TimerValue(0x2000)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(
        adapter_module, "active_timer_addresses", lambda _layout: {0x2000}
    )
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda *_args: (_ for _ in ()).throw(AssertionError("no registry route")),
    )
    monkeypatch.setattr(adapter_module, "iter_timers", lambda _layout: iter([timer]))
    monkeypatch.setattr(adapter_module, "value_address", lambda value: value.address)
    monkeypatch.setattr(
        adapter_module,
        "value_to_timer",
        lambda value, _layout: Timer(
            name="tick", address=value.address, soft_timer=True, callback=0x2200
        ),
    )
    monkeypatch.setattr(adapter_module, "lookup_symbol_at", lambda _address: None)

    table = adapter.object_table("timer")

    assert table is not None
    assert table.rows[0][3] == "soft"
    assert table.rows[0][8] == "active-list"
    assert table.messages == ["Kernel tick: N/A"]


def test_object_detail_carries_the_ambiguity_message(monkeypatch):
    """An ambiguous reference keeps its explanation instead of a bare miss."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter,
        "resolve_target",
        lambda _kind, _target: adapter_module.ObjectResolution(
            "ambiguous", message="two threads are named worker"
        ),
    )

    detail = adapter.object_detail("task", "worker")

    assert detail is not None
    assert detail.found is False
    assert detail.message == "two threads are named worker"


def test_object_detail_is_none_for_a_kind_without_a_builder(monkeypatch):
    """A resolved object of a non-detail kind has no property list."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout(object_codes={"device": 4}))
    monkeypatch.setattr(
        adapter,
        "resolve_target",
        lambda _kind, _target: adapter_module.ObjectResolution("found", object()),
    )

    assert adapter.object_detail("device", "uart0") is None


def test_iter_tasks_yields_the_registry_threads(monkeypatch):
    """Task iteration is the registry walk, in registry order."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter_module, "iter_threads", lambda _layout: iter([1, 2]))

    assert list(adapter.iter_tasks()) == [1, 2]


def test_task_view_names_an_unknown_thread_state(monkeypatch):
    """An out-of-range stat byte renders as Unknown rather than a real state."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter_module,
        "value_to_thread",
        lambda _value, _layout: adapter_module.Thread(
            name="worker", address=0x1000, state=99
        ),
    )
    monkeypatch.setattr(adapter, "_thread_pc", lambda _thread, _current: None)

    thread, state, current_core = adapter._task_view(object(), 0)

    assert thread.name == "worker"
    assert state == "Unknown"
    assert current_core is None


def test_reset_drops_the_image_derived_decisions():
    """Reset clears the cached saved-PC layout and unwind tables."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    adapter._saved_pc_resolved = True
    adapter._unwind_cache = ("key", None)

    adapter.reset()

    assert adapter._saved_pc is None
    assert adapter._saved_pc_resolved is False
    assert adapter._unwind_cache is None


def test_backtrace_delegates_to_the_rtthread_driver(monkeypatch):
    """The adapter's backtrace is the RT-Thread driver, not a second unwinder."""
    import rtthread.backtrace.unwind_gdb as unwind_gdb

    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        unwind_gdb,
        "backtrace",
        lambda target, name, depth: (target, name, depth),
    )

    assert adapter.backtrace("worker", 8) == (adapter, "worker", 8)


def test_detail_table_merges_every_object_of_a_kind(monkeypatch):
    """One row per object; repeated per-entry keys collapse into one column."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter_module, "iter_threads", lambda _layout: iter([object(), object()])
    )
    monkeypatch.setattr(
        adapter,
        "_detail_pairs_for",
        lambda _kind, _value: [
            ("Name", "worker"),
            ("Type", "Thread"),
            ("KernelTick", "5"),
            ("Waiter: worker", "set=0x1 mode=OR"),
        ],
    )

    table = adapter.detail_table("task")

    assert table is not None
    assert table.headers[:3] == ["Name", "Type", "KernelTick"]
    assert len(table.rows) == 2
    assert table.rows[0][:3] == ["worker", "Thread", "5"]


def test_detail_table_drops_the_kind_and_tick_columns_for_ipc_kinds(monkeypatch):
    """``Type`` and ``KernelTick`` repeat the table and System rows."""
    adapter = adapter_module.RtThreadAdapter(
        KernelLayout(object_codes={"semaphore": 2})
    )
    monkeypatch.setattr(
        adapter_module, "iter_objects", lambda _code, _layout: iter([object()])
    )
    monkeypatch.setattr(
        adapter,
        "_detail_pairs_for",
        lambda _kind, _value: [("Name", "work"), ("Type", "Semaphore"), ("Value", "2")],
    )

    table = adapter.detail_table("semaphore")

    assert table is not None
    assert "Type" not in table.headers
    assert table.rows[0] == ["work", "2"]


def test_detail_table_is_none_for_a_kind_that_is_not_enumerable():
    """A kind with no registry route produces no table at all."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    assert adapter.detail_table("device") is None


def test_detail_table_is_none_when_a_row_has_no_builder(monkeypatch):
    """A single unbuildable row drops the whole table rather than half of it."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter_module, "iter_threads", lambda _layout: iter([object()])
    )
    monkeypatch.setattr(adapter, "_detail_pairs_for", lambda _kind, _value: None)

    assert adapter.detail_table("task") is None


def test_detail_table_iterates_timers_for_the_timer_kind(monkeypatch):
    """The timer kind reads the timer traversal, not the object registry."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter_module, "iter_timers", lambda _layout: iter(()))
    monkeypatch.setattr(
        adapter_module,
        "iter_objects",
        lambda *_args: (_ for _ in ()).throw(AssertionError("no registry route")),
    )

    table = adapter.detail_table("timer")

    assert table is not None
    assert table.rows == []


def test_ipc_detail_dispatch_ignores_a_kind_outside_the_wait_list_map(
    monkeypatch,
):
    """A builder kind without a wait-list struct appends no waiter pairs."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setitem(
        adapter_module._DETAIL_BUILDERS,
        "device",
        (
            lambda _value, _layout: adapter_module.Event(name="dev"),
            lambda *_args: [("A", "1")],
        ),
    )

    pairs = adapter._detail_pairs_for("device", object())

    assert pairs == [("A", "1")]


class _BacktraceGdb:
    """GDB stand-in whose newest frame carries a chosen PC or fails."""

    error = RuntimeError

    class MemoryError(Exception):
        pass

    def __init__(self, pc: int | None = None) -> None:
        self._pc = pc

    def newest_frame(self):
        if self._pc is None:
            raise RuntimeError("no frame")
        pc = self._pc

        class _Frame:
            def pc(self):
                return pc

        return _Frame()


def test_thread_pc_degrades_when_the_newest_frame_cannot_be_read(monkeypatch):
    """An unreadable halted frame leaves the PC unknown, not zero."""
    import rtthread.backtrace.unwind_gdb as unwind_gdb

    monkeypatch.setattr(adapter_module, "gdb", _BacktraceGdb())
    monkeypatch.setattr(unwind_gdb, "is_arm_pre_first_task", lambda _gdb: False)
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    assert adapter._thread_pc(adapter_module.Thread(sp=0x1000), is_current=True) is (
        None
    )


def test_thread_pc_skips_the_running_frame_before_the_first_task(monkeypatch):
    """A halted ARM boot MSP has no thread frame, so the saved slot is decoded."""
    import rtthread.backtrace.unwind_gdb as unwind_gdb

    monkeypatch.setattr(adapter_module, "gdb", _BacktraceGdb(0x9999))
    monkeypatch.setattr(unwind_gdb, "is_arm_pre_first_task", lambda _gdb: True)
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        unwind_gdb,
        "verified_thread_pc",
        lambda _sp, _entry, endian=None: 0x1234 if endian == "little" else None,
    )
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter, "_saved_pc_setup", lambda: None)

    assert (
        adapter._thread_pc(
            adapter_module.Thread(sp=0x1000, entry=0x2000), is_current=True
        )
        == 0x1234
    )


def test_thread_pc_is_none_without_a_saved_stack_pointer(monkeypatch):
    """A thread that has never run has no saved frame to decode."""
    monkeypatch.setattr(adapter_module, "gdb", _BacktraceGdb())
    adapter = adapter_module.RtThreadAdapter(KernelLayout())

    assert adapter._thread_pc(adapter_module.Thread(sp=0), is_current=False) is None


def test_thread_pc_decodes_the_switch_frame_through_the_proven_layout(monkeypatch):
    """An image-proven switch layout decodes the saved return address."""
    monkeypatch.setattr(adapter_module, "gdb", _BacktraceGdb())
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(adapter_module, "read_bytes", lambda _address, _size: None)
    monkeypatch.setattr(adapter_module, "lookup_symbol_at", lambda _address: None)
    layout = SavedPcLayout(offset=68, width=4, call="arm_bl")
    captured: dict[str, object] = {}

    def fake_decode(sp, entry, layout_arg, **kwargs):
        captured.update({"sp": sp, "entry": entry, "layout": layout_arg, **kwargs})
        return SavedPc(0x4444, "switch")

    monkeypatch.setattr(adapter_module, "decode_saved_pc", fake_decode)
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(adapter, "_saved_pc_setup", lambda: (layout, 0x3000))

    pc = adapter._thread_pc(
        adapter_module.Thread(sp=0x1000, entry=0x2000), is_current=False
    )

    assert pc == 0x4444
    assert captured["layout"] is layout
    assert captured["switch_addr"] == 0x3000
    assert captured["endian"] == "little"


def test_thread_pc_is_none_when_the_switch_frame_is_unproven(monkeypatch):
    """An undecodable switch slot is an unknown PC, not a guess."""
    monkeypatch.setattr(adapter_module, "gdb", _BacktraceGdb())
    monkeypatch.setattr(adapter_module, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(adapter_module, "decode_saved_pc", lambda *_a, **_k: None)
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    monkeypatch.setattr(
        adapter, "_saved_pc_setup", lambda: (SavedPcLayout(0, 4, "arm_bl"), 0x3000)
    )

    assert adapter._thread_pc(adapter_module.Thread(sp=0x1000), is_current=False) is (
        None
    )


def test_smp_task_table_adds_the_cpu_affinity_columns(monkeypatch):
    """An SMP thread struct widens the table with CPU and Bind."""
    layout = KernelLayout(
        structs={
            "struct rt_thread": StructLayout(
                "struct rt_thread",
                fields={
                    "oncpu": StructField("oncpu", ("oncpu",)),
                    "bind_cpu": StructField("bind_cpu", ("bind_cpu",)),
                },
            )
        }
    )
    adapter = adapter_module.RtThreadAdapter(layout)
    thread = adapter_module.Thread(
        name="worker",
        address=0x1000,
        oncpu=1,
        bind_cpu=0,
        stack_addr=0x2000,
        stack_size=0x100,
        sp=0x2080,
        stack_grows_up=False,
    )
    monkeypatch.setattr(adapter, "_task_views", lambda: iter([(thread, "Running", 1)]))
    monkeypatch.setattr(adapter_module, "lookup_symbol_at", lambda _address: None)
    monkeypatch.setattr(adapter_module, "source_location_at", lambda _address: None)

    table = adapter.task_table()

    assert table.headers[-3:] == ["CPU", "Bind", "Addr"]
    assert table.rows[0][-3:] == ["1", "0", "0x00001000"]
    assert table.rows[0][0] == "worker *"


def test_system_summary_counts_states_and_names_the_current_thread(monkeypatch):
    """State counts and the current-task name come from the same task walk."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout())
    tasks = [
        (adapter_module.Thread(name="main", address=0x1000), "Running", 0),
        (adapter_module.Thread(name="worker", address=0x2000), "Ready", None),
        (adapter_module.Thread(name="idle", address=0x3000), "Ready", None),
    ]
    monkeypatch.setattr(adapter, "_task_views", lambda: iter(tasks))
    monkeypatch.setattr(adapter, "scheduler_state", lambda: "Unlocked")
    monkeypatch.setattr(adapter_module, "get_tick", lambda: 7)
    monkeypatch.setattr(adapter, "object_counts", lambda: {"task": 3})
    monkeypatch.setattr(adapter, "heap_info", lambda: HeapInfo(algorithm="none"))

    summary = adapter.system_summary()

    assert summary.current_task == "main"
    assert summary.task_count == 3
    assert summary.state_counts == {"Running": 1, "Ready": 2}
    assert summary.tick_count == 7
    assert summary.heap_allocator is None


def test_diagnostics_report_degrades_when_the_system_checks_raise(monkeypatch):
    """An unreadable target yields one skipped finding, not a failure."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="none")

    def unreadable(_layout):
        raise TypeError("unreadable target")

    monkeypatch.setattr(adapter_module.diagnostics, "system_checks", unreadable)

    findings = adapter.diagnostics_report()

    assert findings[0].name == "SystemChecks"
    assert findings[0].verdict == "skipped"
    assert findings[0].detail == "unreadable target"
    assert findings[1].verdict == "skipped"
    assert "no system heap" in findings[1].detail


def test_heap_map_names_a_truncated_walk(monkeypatch):
    """A bounded walk still draws what it read and says why it stopped."""
    from rtthread.diagnostics import HeapWalk, WalkBlock

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    walk = HeapWalk(
        used_blocks=1,
        free_blocks=0,
        hole_sizes=[],
        blocks=[WalkBlock(0x1000, 0x40, True, None)],
        base=0x1000,
        end=0x1040,
        truncated=True,
    )
    monkeypatch.setattr(
        adapter, "heap_info", lambda: HeapInfo(algorithm="small_mem", walk=walk)
    )

    heap = adapter.heap_map()

    assert heap is not None
    assert heap.truncated is True
    assert heap.messages == [
        "the walk hit the traversal bound; later blocks are not drawn"
    ]


def test_heap_report_marks_blocks_unavailable_without_a_walk(monkeypatch):
    """An unresolvable block chain leaves Blocks as N/A beside the basics."""
    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="small_mem")
    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(algorithm="small_mem", used=16, total=64, walk=None),
    )

    report = adapter.heap_report()

    assert dict(report.pairs)["Blocks"] == "N/A"
    assert dict(report.pairs)["UsedSize"] == "16 B"
    assert report.table is None


def test_check_report_and_scoped_api_entries(monkeypatch):
    """The adapter delegates silently and the API accepts scoped requests."""
    from core import api
    from core.presentation import CheckFinding, CheckReport

    adapter = adapter_module.RtThreadAdapter(KernelLayout(), heap_type="none")
    calls = []

    def collect(selected, scope, target, *, on_progress=None):
        calls.append((selected, scope, target, on_progress))
        return CheckReport([CheckFinding("Tick", "ok", scope="system")])

    real_collect = adapter_module.diagnostics.collect_check_report
    monkeypatch.setattr(adapter_module.diagnostics, "collect_check_report", collect)
    monkeypatch.setattr(api, "active", lambda: adapter)
    response = api.api_call("check", "all")
    assert response["ok"] is True
    assert calls == [(adapter, "all", None, None)]
    response = api.api_call("check", "messagequeue")
    assert response["ok"] is True
    assert calls[-1] == (adapter, "messagequeue", None, None)
    monkeypatch.setattr(
        adapter_module.diagnostics, "collect_check_report", real_collect
    )
    for args in (("unknown",), ("all", "extra"), ("all", "extra", "third")):
        response = api.api_call("check", *args)
        assert response["ok"] is False
        error = response["error"]
        assert isinstance(error, dict) and error["code"] == "bad_args"


def test_check_mempool_healthy_free_count_is_ok(monkeypatch):
    """Explicit and full-path checks never fail a healthy mempool count."""
    from rtthread import diagnostics, views
    from tests.unit.rtthread.test_diagnostics import _check_layout

    adapter = adapter_module.RtThreadAdapter(_check_layout("mempool"), heap_type="none")
    value = object()
    pool = MemoryPool(
        name="pool", block_size=16, block_total_count=2, block_free_count=2
    )
    monkeypatch.setattr(diagnostics, "iter_objects", lambda *_a: [value])
    monkeypatch.setattr(diagnostics, "value_address", lambda _v: 0x1000)
    monkeypatch.setattr(diagnostics, "read_cstring", lambda _v: "pool")
    monkeypatch.setattr(diagnostics, "system_checks", lambda _l: [("Tick", "ok")])
    monkeypatch.setattr(diagnostics, "_thread_findings", lambda *_a: ([], []))
    monkeypatch.setattr(diagnostics, "_timer_findings", lambda *_a: ([], []))
    monkeypatch.setattr(
        diagnostics, "object_identity_checks", lambda *_a: [("ObjectType", "ok")]
    )
    monkeypatch.setattr(views, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(views, "read_int", lambda raw: raw)
    monkeypatch.setattr(
        views,
        "read_field",
        lambda _v, _sl, field: {
            "start_address": 0x8000,
            "size": 32,
            "block_list": 0x9000,
            "name": "pool",
        }.get(field),
    )
    monkeypatch.setattr(
        diagnostics, "walk_linked_addresses", lambda *_a: [0x9000, 0x9010]
    )
    monkeypatch.setattr(
        adapter_module,
        "_DETAIL_BUILDERS",
        {"mempool": (lambda *_a: pool, views.memorypool_detail)},
    )
    monkeypatch.setattr(adapter_module, "_waiter_detail_pairs", lambda *_a: [])
    for scope in ("mempool", "all"):
        report = adapter.check_report(scope)
        free = [f for f in report.findings if f.name == "FreeCountCheck"]
        assert len(free) == 1 and free[0].verdict == "ok"
