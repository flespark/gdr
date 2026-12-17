"""Unit tests for adapter registry, protocol defaults, and adapter integration."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

import core.adapter as adapter_api
from core.formatting import SourceLoc
from core.object_ref import parse_user_address
from core.presentation import Cell


def test_heap_dump_command_writes_a_file_or_inlines_by_terminal(monkeypatch, tmp_path):
    """``render_heap_dump`` writes the PNG to a file, or inlines it in iTerm2/Kitty."""
    from core import commands
    from core.presentation import HeapMap, HeapMapBlock

    heap = HeapMap(
        algorithm="small_mem",
        base=0,
        end=256,
        blocks=[HeapMapBlock(0, 64, True, "main"), HeapMapBlock(64, 192, False)],
    )

    class _Adapter:
        def heap_map(self):
            return heap

    infos: list[str] = []
    written: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: _Adapter())
    monkeypatch.setattr(commands, "info", infos.append)
    monkeypatch.setattr(commands, "write_stdout", written.append)

    target = tmp_path / "heap.png"
    monkeypatch.setenv("GDR_HEAP_IMAGE", "file")
    commands.render_heap_dump("rtthread", str(target))
    assert target.read_bytes().startswith(b"\x89PNG")
    assert any("heap map written to" in line for line in infos)
    assert written == []

    monkeypatch.setenv("GDR_HEAP_IMAGE", "iterm")
    commands.render_heap_dump("rtthread", "")
    assert written and written[-1].startswith("\n\x1b]1337;File=inline=1;")
    # Reason: the file path wins when the caller names one, even on iTerm2.
    commands.render_heap_dump("rtthread", str(tmp_path / "again.png"))
    assert (tmp_path / "again.png").exists()


def test_heap_dump_reports_an_unwritable_path_without_raising(monkeypatch, tmp_path):
    """A bad path is a warning; the dump never raises into the GDB session."""
    from core import commands
    from core.presentation import HeapMap, HeapMapBlock

    class _Adapter:
        def heap_map(self):
            return HeapMap(
                algorithm="small_mem",
                base=0,
                end=64,
                blocks=[HeapMapBlock(0, 64, True)],
            )

    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: _Adapter())
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(commands, "info", lambda _line: None)

    commands.render_heap_dump("rtthread", str(tmp_path / "missing-dir" / "heap.png"))

    assert warnings and "could not write the heap map" in warnings[0]


def test_data_symbol_definition_and_code_fallback(monkeypatch):
    from core import gdb_bridge as bridge

    monkeypatch.setattr(bridge, "gdb", SimpleNamespace(error=RuntimeError))
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _addr: "payload+4")
    symtab = SimpleNamespace(fullname=lambda: "/src/main.c", filename="main.c")
    monkeypatch.setattr(
        bridge,
        "_lookup_gdb_symbol",
        lambda name: (
            SimpleNamespace(symtab=symtab, line=12) if name == "payload" else None
        ),
    )
    assert bridge.source_definition_at(0x1004) == SourceLoc("/src/main.c", 12, "main.c")
    monkeypatch.setattr(bridge, "lookup_symbol_at", lambda _addr: None)
    monkeypatch.setattr(bridge, "source_location_at", lambda _addr: None)
    assert bridge.source_definition_at(0x9000) is None


def test_rtthread_waiter_slot_and_parameter_cells(monkeypatch):
    from core.layout import StructLayout
    from rtthread import adapter
    from rtthread import views as tableviews
    from rtthread.layout import RtThreadLayout

    location = SourceLoc("/src/main.c", 9, "main.c")
    monkeypatch.setattr(tableviews, "find_thread", lambda _name, _layout: object())
    monkeypatch.setattr(tableviews, "read_field", lambda *_args: 0x2000)
    monkeypatch.setattr(tableviews, "read_int", lambda value: value)
    monkeypatch.setattr(tableviews, "source_location_at", lambda _addr: location)
    monkeypatch.setattr(tableviews, "source_definition_at", lambda _addr: location)
    monkeypatch.setattr(tableviews, "lookup_symbol_at", lambda _addr: "cb")
    monkeypatch.setattr(
        adapter,
        "value_to_timer",
        lambda *_args: SimpleNamespace(callback=0x2000, parameter=0x3000),
    )
    layout = RtThreadLayout(
        structs={"struct rt_thread": StructLayout("struct rt_thread")}
    )
    cells = cast(
        Any,
        tableviews.detail_cells(
            "timer",
            object(),
            layout,
            [
                ("Waiters", "1@worker"),
                ("SendWait", "N/A"),
                ("Slot[0]", "0x4000"),
                ("Slot[1]", "<invalid>"),
            ],
        ),
    )
    assert cells["Waiters"].value[0]["name"] == "worker"
    assert cells["Waiters"].value[0]["source"]["line"] == 9
    assert cells["SendWait"].value is None
    assert cells["Slot"].value[0]["address"] == 0x4000
    assert cells["Slot"].value[1]["address"] is None
    assert cells["Parameter"].value == 0x3000
    assert cells["Parameter"].source == location


def test_rtthread_table_omits_redundant_type_and_tick_but_keeps_cli(monkeypatch):
    from rtthread.adapter import RtThreadAdapter
    from rtthread.layout import RtThreadLayout

    adapter = RtThreadAdapter(RtThreadLayout())
    pairs = [
        ("Name", "t"),
        ("Address", "0x1000"),
        ("Type", "Timer"),
        ("KernelTick", "3"),
        ("ExpiresIn", "5"),
    ]
    monkeypatch.setattr(adapter, "_raw_objects", lambda _kind: iter([object()]))
    monkeypatch.setattr(adapter, "_detail_pairs_for", lambda *_args: pairs)
    import rtthread.adapter as module

    monkeypatch.setattr(module, "detail_cells", lambda *_args: {})
    table = adapter.detail_table("timer")
    assert table is not None
    assert table.headers == ["Name", "Address", "ExpiresIn"]
    assert dict(pairs)["KernelTick"] == "3"


def test_freertos_merged_queue_preserves_waiters_and_item_addresses(monkeypatch):
    from freertos import adapter as module
    from freertos import navigation
    from freertos import views as details
    from freertos import views as tableviews
    from freertos.layout import FreeRtosConfig, build_layout

    layout = build_layout(FreeRtosConfig(queue_sets=True))
    adapter = module.FreeRtosAdapter(layout)
    monkeypatch.setattr(module, "iter_converted_tasks", lambda _layout: iter([]))
    found = SimpleNamespace(address=0x1000)
    monkeypatch.setattr(
        tableviews,
        "read_field",
        lambda _value, _layout, field: {
            "head": 0x2100,
            "tail": 0x2200,
            "write_to": 0x2104,
            "read_from": 0x2100,
            "set_container": 0,
        }.get(field),
    )
    monkeypatch.setattr(tableviews, "read_int", lambda value: value)
    monkeypatch.setattr(
        tableviews, "lookup_symbol_at", lambda address: f"storage+{address - 0x2100}"
    )
    monkeypatch.setattr(navigation, "discover", lambda *_args: [found])
    monkeypatch.setattr(module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        module,
        "value_to_queue_object",
        lambda *_args: SimpleNamespace(send_waiters=["sender"], recv_waiters=[]),
    )
    monkeypatch.setattr(
        details,
        "queue_detail",
        lambda *_args: [
            ("Name", "q"),
            ("Address", "0x1000"),
            ("Type", "queue"),
            ("SendWait", "1@sender"),
            ("RecvWait", "0"),
            ("Item[0]", "0x2000"),
            ("Head", "0x2100"),
            ("Tail", "0x2200"),
            ("WriteTo", "0x2104"),
            ("ReadFrom", "0x2100"),
            ("Set", "-"),
        ],
    )
    table = cast(Any, adapter.detail_table("queue"))
    assert "Type" not in table.headers
    assert "Subtype" in table.headers
    assert table.value_rows[0][table.headers.index("SendWait")] == [
        {"name": "sender", "address": None, "source": None}
    ]
    assert table.value_rows[0][table.headers.index("Item")][0]["address"] == 0x2000
    for key, address in (
        ("Head", 0x2100),
        ("Tail", 0x2200),
        ("WriteTo", 0x2104),
        ("ReadFrom", 0x2100),
    ):
        index = table.headers.index(key)
        assert table.column_specs[index].kind == "symbol"
        assert table.value_rows[0][index] == address
        assert table.rows[0][index].startswith("<storage+")
    assert table.value_rows[0][table.headers.index("Set")] is None
    assert adapter.detail_table("unknown") is None


def test_freertos_waiters_use_proven_pc_or_tcb_without_guessing_entries(monkeypatch):
    from freertos import adapter as module
    from freertos import views as tableviews

    tasks = [
        SimpleNamespace(name="sender", address=0x3000),
        SimpleNamespace(name="receiver", address=0x4000),
        SimpleNamespace(name="duplicate", address=0x5000),
        SimpleNamespace(name="duplicate", address=0x6000),
    ]
    walks = []

    def converted(_layout):
        walks.append(1)
        return iter(tasks)

    monkeypatch.setattr(module, "iter_converted_tasks", converted)
    source = SourceLoc("/src/tasks.c", 27, "tasks.c")
    adapter = SimpleNamespace(
        layout=None,
        _pc_cell=lambda task: (
            Cell("<send>", 0x1100, source) if task.name == "sender" else Cell("N/A")
        ),
    )
    cache = {}
    assert tableviews.waiter_records(None, adapter, cache) is None
    assert tableviews.waiter_records([], adapter, cache) == []
    records = tableviews.waiter_records(
        ["sender", "receiver", "missing", "duplicate"], adapter, cache
    )
    assert records == [
        {
            "name": "sender",
            "address": 0x1100,
            "source": {"file": "/src/tasks.c", "name": "tasks.c", "line": 27},
        },
        {"name": "receiver", "address": 0x4000, "source": None},
        {"name": "missing", "address": None, "source": None},
        {"name": "duplicate", "address": None, "source": None},
    ]
    tableviews.waiter_records(["sender"], adapter, cache)
    assert len(walks) == 1


def test_freertos_timer_event_and_stream_typed_details(monkeypatch):
    from freertos import adapter as module
    from freertos import navigation
    from freertos import objects as events
    from freertos import objects as streams
    from freertos import views as details
    from freertos import views as tableviews
    from freertos.layout import FreeRtosConfig, build_layout

    adapter = module.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    monkeypatch.setattr(module, "iter_converted_tasks", lambda _layout: iter([]))
    monkeypatch.setattr(
        navigation, "discover", lambda *_args: [SimpleNamespace(address=0x1000)]
    )
    monkeypatch.setattr(module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        module,
        "value_to_timer_object",
        lambda *_args: SimpleNamespace(callback=0x2000, id=0x3000),
    )
    monkeypatch.setattr(
        details,
        "timer_detail",
        lambda *_args: [
            ("Name", "t"),
            ("Address", "0x1000"),
            ("Callback", "cb"),
            ("ID", "id"),
        ],
    )
    location = SourceLoc("/src/main.c", 9, "main.c")
    monkeypatch.setattr(tableviews, "lookup_symbol_at", lambda _addr: "resolved")
    monkeypatch.setattr(tableviews, "source_location_at", lambda _addr: location)
    monkeypatch.setattr(tableviews, "source_definition_at", lambda _addr: location)
    table = cast(Any, adapter.detail_table("timer"))
    assert table.value_rows[0][2:] == [0x2000, 0x3000]
    assert table.source_rows[0][3] == location
    monkeypatch.setattr(
        events,
        "value_to_event_group_object",
        lambda *_args: SimpleNamespace(waiters=[SimpleNamespace(task="waiter")]),
    )
    monkeypatch.setattr(
        details, "event_group_detail", lambda *_args: [("Name", "eg"), ("Waiters", "1")]
    )
    table = cast(Any, adapter.detail_table("eventgroup"))
    assert table.value_rows[0][1] == [
        {"name": "waiter", "address": None, "source": None}
    ]
    monkeypatch.setattr(
        streams,
        "value_to_stream_buffer_object",
        lambda *_args: SimpleNamespace(recv_waiter="receiver", send_waiter=None),
    )
    monkeypatch.setattr(
        details,
        "stream_buffer_detail",
        lambda *_args: [
            ("Name", "sb"),
            ("Type", "stream"),
            ("RecvWait", "receiver"),
            ("SendWait", "-"),
        ],
    )
    table = cast(Any, adapter.detail_table("streambuffer"))
    assert table.value_rows[0][2:] == [
        [{"name": "receiver", "address": None, "source": None}],
        [],
    ]
    assert "Subtype" in table.headers


def test_parse_user_address_accepts_hex_and_decimal():
    assert parse_user_address("0x20000100") == 0x20000100
    assert parse_user_address("0X20000100") == 0x20000100
    assert parse_user_address("  536874000  ") == 536874000


def test_parse_user_address_rejects_names_zero_and_garbage():
    assert parse_user_address("work_sem") is None
    assert parse_user_address("Tmr Svc") is None
    assert parse_user_address("") is None
    assert parse_user_address("   ") is None
    assert parse_user_address("0x0") is None
    assert parse_user_address("0") is None
    assert parse_user_address("0xZZ") is None
    assert parse_user_address("12px") is None


def test_register_keeps_the_first_adapter_and_rejects_a_replacement():
    """One session owns one adapter; a second adapter cannot take over silently."""
    first = cast(Any, SimpleNamespace())
    second = cast(Any, SimpleNamespace())
    adapter_api.reset()
    try:
        adapter_api.register(
            first, rtos="freertos", version="11.1.0", verification_note="probe-limited"
        )
        assert adapter_api.active() is first
        assert adapter_api.session_meta() == ("freertos", "11.1.0")
        assert adapter_api.verification_note() == "probe-limited"
        assert adapter_api.is_initialized() is True

        adapter_api.register(first)
        assert adapter_api.session_meta() == ("freertos", "11.1.0")

        with pytest.raises(RuntimeError, match="already initialized"):
            adapter_api.register(second)
    finally:
        adapter_api.reset()

    assert adapter_api.active() is None
    assert adapter_api.session_meta() == (None, None)
    assert adapter_api.verification_note() is None
    assert adapter_api.is_initialized() is False


def test_rtos_adapter_protocol_defaults_stay_neutral():
    """Optional adapter capabilities default to absent, never to fabricated data."""
    stub = cast(Any, object())
    protocol = adapter_api.RtosAdapter

    assert protocol.object_summary_table(stub) is None
    assert protocol.heap_report(stub) is None
    assert protocol.capabilities(stub) is None
    assert protocol.detail_table(stub, "task") is None
    assert protocol.heap_map(stub) is None
    assert protocol.reset(stub) is None
    assert protocol.diagnostics_report(stub) is None
    assert protocol.check_report(stub, "all") is None
    assert protocol.check_report(stub, "thread", "worker") is None
    assert protocol.backtrace(stub, "worker", 8) is None
    assert protocol.backtrace(stub) is None
