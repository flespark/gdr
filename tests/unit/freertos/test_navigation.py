"""Unit tests for layout-driven FreeRTOS scheduler navigation."""

from __future__ import annotations

import types

import pytest

import freertos.adapter as adapter_module
import freertos.navigation as navigation
import freertos.symbol_channel as symbol_channel
import freertos.views as details_module
from freertos.layout import (
    FreeRtosConfig,
    FreeRtosLayout,
    build_layout,
)


class _Pointer:
    def __init__(self, address: int):
        self.address = address

    def __int__(self) -> int:
        return self.address


def _list_walk(monkeypatch, next_nodes: list[_Pointer], *, dereference=True):
    layout = build_layout(FreeRtosConfig())
    head = object()
    end = object()
    item = object()
    owner_pointer = object()
    task = object()
    calls: list[tuple[object, str]] = []
    nodes = iter(next_nodes)

    def read_field(value, struct_layout, field_name):
        calls.append((struct_layout, field_name))
        if value is head and field_name == "end":
            return end
        if value is end and field_name == "next":
            return next(nodes)
        if value is item and field_name == "owner":
            return owner_pointer
        if value is item and field_name == "next":
            return next(nodes)
        raise AssertionError(f"unexpected logical field read: {field_name}")

    monkeypatch.setattr(navigation, "read_field", read_field)
    monkeypatch.setattr(
        navigation, "value_address", lambda value: 0xFF if value is end else 0
    )
    monkeypatch.setattr(
        navigation,
        "safe_dereference",
        lambda _pointer: item if dereference else None,
    )
    monkeypatch.setattr(
        navigation,
        "_owner_task",
        lambda pointer, _layout: task if pointer is owner_pointer else None,
    )
    return layout, head, task, calls


def test_iter_list_reads_only_logical_layout_fields(monkeypatch):
    layout, head, task, calls = _list_walk(monkeypatch, [_Pointer(1), _Pointer(0xFF)])

    assert list(navigation._iter_list(head, layout)) == [task]
    assert calls == [
        (layout.structs["struct xLIST"], "end"),
        (layout.structs["struct xMINI_LIST_ITEM"], "next"),
        (layout.structs["struct xLIST_ITEM"], "owner"),
        (layout.structs["struct xLIST_ITEM"], "next"),
    ]


def test_iter_list_stops_on_repeated_node(monkeypatch):
    layout, head, task, _calls = _list_walk(monkeypatch, [_Pointer(1), _Pointer(1)])
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)

    assert list(navigation._iter_list(head, layout)) == [task]
    assert warnings == ["FreeRTOS list traversal stopped at repeated node 0x1"]


def test_iter_list_stops_on_invalid_pointer(monkeypatch):
    layout, head, _task, _calls = _list_walk(
        monkeypatch, [_Pointer(1)], dereference=False
    )
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)

    assert list(navigation._iter_list(head, layout)) == []
    assert warnings == ["FreeRTOS list traversal stopped at invalid node 0x1"]


def test_iter_list_stops_on_out_of_range_node(monkeypatch):
    """A next pointer outside every mapped section ends the walk."""
    layout, head, _task, _calls = _list_walk(monkeypatch, [_Pointer(1)])
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)
    monkeypatch.setattr(
        navigation, "mapped_ranges", lambda: ((0x20000000, 0x20010000),)
    )

    assert list(navigation._iter_list(head, layout)) == []
    assert warnings == ["FreeRTOS list traversal stopped at out-of-range node 0x1"]


def test_iter_list_warns_when_truncated(monkeypatch):
    layout, head, task, _calls = _list_walk(monkeypatch, [_Pointer(1), _Pointer(2)])
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)

    assert list(navigation._iter_list(head, layout, max_count=1)) == [task]
    assert warnings == ["FreeRTOS list traversal truncated after 1 nodes"]


def test_iter_list_propagates_unexpected_errors(monkeypatch):
    """Only expected traversal failures are contained; others bubble to a guard."""
    layout = build_layout(FreeRtosConfig())
    head = object()

    def boom(_value):
        raise RuntimeError("unexpected traversal failure")

    monkeypatch.setattr(navigation, "value_address", boom)

    with pytest.raises(RuntimeError, match="unexpected traversal failure"):
        list(navigation._iter_list(head, layout))

    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)
    assert warnings == []


def test_list_count_reads_the_layout_count_field(monkeypatch):
    layout = build_layout(FreeRtosConfig())
    head = object()
    calls: list[tuple[object, str]] = []
    monkeypatch.setattr(navigation, "_head", lambda _name, _layout: head)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, struct_layout, field_name: (
            calls.append((struct_layout, field_name)) or 3
        ),
    )
    monkeypatch.setattr(navigation, "read_int", int)

    assert navigation.list_count("suspended", layout) == 3
    assert calls == [(layout.structs["struct xLIST"], "count")]


def test_list_count_sums_every_ready_priority_list(monkeypatch):
    """pxReadyTasksLists is an array: the count must cover all priorities.

    GDB resolves a struct-member access on an array value to element 0, so
    reading the ready table like a plain ``List_t`` reports only the
    priority-0 count and silently under-reports every higher-priority ready
    task in ``frt system``.
    """
    layout = build_layout(FreeRtosConfig(max_priorities=4))
    counts = {0: 1, 1: 0, 2: 2, 3: 1}
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: counts)
    monkeypatch.setattr(navigation, "_array_item", lambda table, index: table[index])
    monkeypatch.setattr(
        navigation, "read_field", lambda value, _struct_layout, _field: value
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.list_count("ready", layout) == 4


def test_list_count_ready_is_unknown_without_a_priority_count(monkeypatch):
    """An unknown priority count degrades to None, never a partial sum."""
    layout = build_layout(FreeRtosConfig(max_priorities=None))
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: {0: 3})
    monkeypatch.setattr(navigation, "warn", lambda _message: None)

    assert navigation.list_count("ready", layout) is None


def test_tcb_field_at_is_the_single_holder_read_implementation():
    """adapter and details share navigation's TCB cast, not private copies."""
    assert adapter_module.task_name_at is navigation.task_name_at
    assert details_module.task_priority_at is navigation.task_priority_at
    for module in (adapter_module, details_module):
        assert not hasattr(module, "_task_name_at")
        assert not hasattr(module, "_holder_priority")


def test_tcb_field_at_returns_none_without_gdb_or_address():
    """A null holder address and a GDB-less host both degrade to None."""
    layout = build_layout(FreeRtosConfig())
    assert navigation.tcb_field_at(0, layout, "name") is None
    assert navigation.task_name_at(0, layout) is None
    assert navigation.task_priority_at(0, layout, "current_priority") is None


def test_tcb_field_at_contains_expected_probe_errors(monkeypatch):
    """A missing struct/type degrades to None instead of raising."""
    layout = build_layout(FreeRtosConfig())

    class _Gdb:
        error = RuntimeError
        MemoryError = MemoryError

        @staticmethod
        def lookup_type(_name):
            raise KeyError("no such type")

    monkeypatch.setattr(navigation, "gdb", _Gdb)
    assert navigation.tcb_field_at(0x2000, layout, "name") is None


def test_tcb_field_at_propagates_unexpected_errors(monkeypatch):
    """Anything outside the expected set bubbles to a command guard."""
    import core.gdb_bridge as gdb_bridge
    import core.gdb_layout as gdr_layout

    layout = build_layout(FreeRtosConfig())

    class _Gdb:
        error = RuntimeError
        MemoryError = MemoryError

        @staticmethod
        def lookup_type(_name):
            raise ZeroDivisionError("unexpected probe failure")

    monkeypatch.setattr(navigation, "gdb", _Gdb)
    monkeypatch.setattr(gdr_layout, "gdb", _Gdb)
    monkeypatch.setattr(gdb_bridge, "gdb", _Gdb)
    with pytest.raises(ZeroDivisionError, match="unexpected probe failure"):
        navigation.tcb_field_at(0x2000, layout, "name")


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------


class _FakeValue:
    """Minimal gdb.Value stand-in: a typedef name, an address, a scalar."""

    def __init__(self, type_name: str, address: int, value: int):
        self.type = types.SimpleNamespace(name=type_name)
        self.address = address
        self.value = value

    def __int__(self) -> int:
        return self.value


class _FakeArrayType:
    def __init__(self, count: int):
        self._count = count

    def strip_typedefs(self):
        return self

    def range(self):
        return (0, self._count - 1)


class _FakePool:
    """xKernelObjectPool stand-in exposing a decodable array bound."""

    def __init__(self, slots):
        self.slots = slots
        self.type = _FakeArrayType(len(slots))

    def __getitem__(self, index):
        return self.slots[index]


@pytest.fixture(autouse=True)
def _fresh_symbol_cache():
    """The symbol-channel cache is module-global; keep tests isolated."""
    symbol_channel.reset_symbol_object_cache()
    yield
    symbol_channel.reset_symbol_object_cache()


# ---------------------------------------------------------------------------
# registry channel
# ---------------------------------------------------------------------------


def _patch_host_reads(monkeypatch, paths: dict):
    """Wire ``navigation.read_field`` for a waiter-host plausibility test.

    ``paths`` keys are raw member-path tuples (the layout resolves logical
    names to those paths); the sibling sentinel paths are reached through
    the List/Mini-list read sequence.
    """

    def fake_read_field(_value, struct_layout, field):
        f = struct_layout.fields.get(field)
        return paths.get(f.path) if f is not None else None

    monkeypatch.setattr(navigation, "read_field", fake_read_field)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)


def _registry_channel(monkeypatch, slots, layout=None):
    """Wire the registry channel against a list of fake slot objects.

    Each slot provides ``name`` (raw windowed string or None) and ``handle``.
    """
    layout = layout or build_layout(
        FreeRtosConfig(queue_registry=True, queue_registry_size=len(slots))
    )
    names = {slot: slot.name for slot in slots}
    handles = {slot: slot.handle for slot in slots}
    table = list(slots)

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: table)
    monkeypatch.setattr(navigation, "_array_item", lambda value, index: value[index])
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda item, _sl, field: names[item] if field == "name" else handles[item],
    )
    monkeypatch.setattr(navigation, "read_cstring", lambda value, _max_len=256: value)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    return layout


class _Slot:
    def __init__(self, name, handle):
        self.name = name
        self.handle = handle


def test_iter_registry_entries_scans_holes_after_empty_slot(monkeypatch):
    """A hole in front of a filled slot must not stop the scan.

    vQueueUnregisterQueue can null out an early slot while later slots stay
    registered; stopping at the hole would silently drop those objects.
    """
    slots = [_Slot(None, 0), _Slot("gdr_queue", 0x20001000)]
    layout = _registry_channel(monkeypatch, slots)

    found = list(navigation.iter_registry_entries(layout))

    assert len(found) == 1
    assert found[0].name == "gdr_queue"
    assert found[0].address == 0x20001000
    assert found[0].source == "registry"
    # Registry handles are type-erased: semaphores/mutexes are queues here.
    assert found[0].inferred_kind is True


def test_iter_registry_entries_bounds_name_read(monkeypatch):
    """A windowed name read reaches the consumer NUL-free.

    The truncation contract lives in :func:`core.gdb_bridge.read_cstring`
    (covered by the bridge unit tests); the registry consumer only needs to
    pass the bridge result through unchanged.  The injected mock below
    plays the bridge's role -- clamping the 256-byte window at the first
    NUL -- and the registry channel must not widen or re-taint it.
    """
    window = ("TmrQ" + "\x00" + "z" * 300)[:256]
    slots = [_Slot(window, 0x20001000)]
    layout = _registry_channel(monkeypatch, slots)

    found = list(navigation.iter_registry_entries(layout))

    assert len(found) == 1
    assert found[0].name is not None
    assert found[0].name == window
    assert len(found[0].name) <= 256


def test_iter_registry_entries_skips_when_disabled(monkeypatch):
    """configQUEUE_REGISTRY_SIZE 0 means no registry symbol at all."""
    layout = build_layout(FreeRtosConfig(queue_registry=False, queue_registry_size=0))
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda _name: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_registry_entries(layout)) == []


def test_resolve_object_resolves_mpu_handle_via_pool(monkeypatch):
    """The user channel (frt queue <name>) translates an MPU handle too."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True))
    pool = _FakePool(
        [
            types.SimpleNamespace(handle=0xFFFFFFFF, type_code=1),
            types.SimpleNamespace(handle=0xFFFFFFFF, type_code=1),
            types.SimpleNamespace(handle=0x280005E0, type_code=1),
        ]
    )
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: (
            pool
            if name == "xKernelObjectPool"
            else _FakeValue("QueueHandle_t", 0x20001000, 3)
        ),
    )
    monkeypatch.setattr(navigation, "_array_item", lambda value, index: value[index])
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda item, _sl, field: (
            item.handle if field == "internal_handle" else item.type_code
        ),
    )
    monkeypatch.setattr(navigation, "_pointer_size", lambda: 4)

    obj = navigation.resolve_object("queue", "gdr_empty_queue", layout)

    assert obj is not None
    assert obj.address == 0x280005E0
    assert obj.source == "user"


# ---------------------------------------------------------------------------
# MPU pool channel
# ---------------------------------------------------------------------------


def test_iter_mpu_pool_objects_skips_empty_and_reserved(monkeypatch):
    """Empty (0) and reserved (~0) handles are skipped; type 5 is a timer."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True))
    slots = [
        types.SimpleNamespace(handle=0, type_code=1),
        types.SimpleNamespace(handle=0xFFFFFFFF, type_code=1),
        types.SimpleNamespace(handle=0x20003000, type_code=5),
        types.SimpleNamespace(handle=0x20003004, type_code=0),
    ]
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: _FakePool(slots))
    monkeypatch.setattr(navigation, "_array_item", lambda value, index: value[index])
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda item, _sl, field: item.type_code if field == "type" else item.handle,
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(navigation, "_pointer_size", lambda: 4)

    found = list(navigation.iter_mpu_pool_objects(layout))

    assert len(found) == 1
    assert found[0].address == 0x20003000
    assert found[0].kind == "timer"
    assert found[0].source == "mpu-pool"
    assert found[0].inferred_kind is False


def test_iter_mpu_pool_objects_marks_queue_kind_inferred(monkeypatch):
    """KERNEL_OBJECT_TYPE_QUEUE also covers semaphores and queue sets."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True))
    slots = [types.SimpleNamespace(handle=0x20004000, type_code=1)]
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: _FakePool(slots))
    monkeypatch.setattr(navigation, "_array_item", lambda value, index: value[index])
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda item, _sl, field: item.type_code if field == "type" else item.handle,
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(navigation, "_pointer_size", lambda: 4)

    found = list(navigation.iter_mpu_pool_objects(layout))

    assert found[0].kind == "queue"
    assert found[0].inferred_kind is True


def test_iter_mpu_pool_objects_disabled_by_config(monkeypatch):
    layout = build_layout(FreeRtosConfig(mpu_object_pool=False))
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda _name: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_mpu_pool_objects(layout)) == []


# ---------------------------------------------------------------------------
# waiter channel
# ---------------------------------------------------------------------------


def test_iter_waiter_hosts_rejects_scheduler_lists(monkeypatch):
    """A container pointing at a scheduler list is not an object host.

    xPendingReadyList holds the xEventListItems of unblocked-but-not-yet-
    ready tasks; reading it as a queue host would fabricate objects.
    """
    layout = build_layout(FreeRtosConfig())
    tcb = object()
    event_item = object()
    scheduler_addr = 0x2000F000
    monkeypatch.setattr(
        navigation, "iter_tasks", lambda _layout: iter([(tcb, "Ready", None)])
    )
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _struct_layout, field_name: (
            event_item if field_name == "event_list_item" else scheduler_addr
        ),
    )
    monkeypatch.setattr(navigation, "safe_int", lambda value: int(value))
    monkeypatch.setattr(
        navigation,
        "_next_global",
        lambda name, deref=False: 0x2000F000 if name == "xPendingReadyList" else None,  # noqa: ARG005 (deref keyword kept for the call shape)
    )
    monkeypatch.setattr(
        navigation,
        "_host_from_container",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_waiter_hosts(layout)) == []


def test_waiter_host_rejects_implausible_queue_fields(monkeypatch):
    """A candidate whose waiting count exceeds the length is not a host."""
    layout = build_layout(FreeRtosConfig())
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingToReceive",): member_list,
        ("uxLength",): 2,
        ("uxMessagesWaiting",): 5,  # more waiting than the queue can hold
        ("uxItemSize",): 4,
        ("pcHead",): 0x20000D38,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20001000)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct QueueDefinition", "recv_waiters", "queue"),
        0x20001000,
        0x20002000,
        layout,
    )

    assert plausible is False


def test_waiter_host_accepts_consistent_queue_fields(monkeypatch):
    """A real queue host passes membership and field consistency checks."""
    layout = build_layout(FreeRtosConfig())
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingToReceive",): member_list,
        ("xTasksWaitingToSend",): member_list,
        ("uxLength",): 2,
        ("uxMessagesWaiting",): 0,
        ("uxItemSize",): 4,
        ("pcHead",): 0x20000D38,
        ("xListEnd",): object(),
        ("xItemValue",): 0xFFFFFFFF,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20001000)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct QueueDefinition", "recv_waiters", "queue"),
        0x20001000,
        0x20002000,
        layout,
    )

    assert plausible is True


def test_waiter_host_rejects_pointer_like_event_group_bits(monkeypatch):
    """EventBits_t keeps the high byte for control bits; a pointer-looking
    value means the "host" is really memory inside another object."""
    layout = build_layout(FreeRtosConfig())
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingForBits",): member_list,
        ("uxEventBits",): 0x20001000,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20001000)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct EventGroupDef_t", "waiting", "eventgroup"),
        0x20001000,
        0x20002000,
        layout,
    )

    assert plausible is False


def test_waiter_host_rejects_address_in_map_on_64_bit_tick(monkeypatch):
    """On a 64-bit tick the (1 << 56) control-byte threshold admits every RAM
    pointer, so the loadable-section test must do the rejection: a
    pointer-looking uxEventBits inside a mapped range is not a bit field."""
    layout = build_layout(FreeRtosConfig(tick_bits=64))
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingForBits",): member_list,
        ("uxEventBits",): 0x80009BF0,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x80009DE0)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(
        navigation, "mapped_ranges", lambda: ((0x80000000, 0x80010000),)
    )

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec(
            "struct EventGroupDef_t", "xTasksWaitingForBits", "eventgroup"
        ),
        # Reason: the container must equal the stubbed value_address so the
        # flow passes the identity guard and actually reaches the event-bits
        # branch -- an earlier revision passed the ghost address here and the
        # test passed vacuously at the first guard (verified by deleting the
        # mapped-ranges rejection and seeing it stay green).
        0x80009DE0,
        0x80009E00,
        layout,
    )

    assert plausible is False


def test_waiter_host_accepts_small_bits_on_64_bit_tick(monkeypatch):
    """A genuine bit field (small value, outside every loadable section)
    still confirms the host on a 64-bit tick."""
    layout = build_layout(FreeRtosConfig(tick_bits=64))
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingForBits",): member_list,
        ("uxEventBits",): 0x5,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x80009DE0)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(
        navigation, "mapped_ranges", lambda: ((0x80000000, 0x80010000),)
    )

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct EventGroupDef_t", "waiting", "eventgroup"),
        0x80009DE0,
        0x80009E00,
        layout,
    )

    assert plausible is True


def test_waiter_host_accepts_zero_bits_even_when_flash_maps_low(monkeypatch):
    """mps2 boards load flash at 0x00000000, so a quiescent event group
    (uxEventBits == 0) lies inside the first mapped range; the address test
    must not reject values below the 24 user event bits: 0 means 'no bits
    set', never an address."""
    layout = build_layout(FreeRtosConfig())
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingForBits",): member_list,
        ("uxEventBits",): 0x0,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20001000)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(
        navigation, "mapped_ranges", lambda: ((0x00000000, 0x00040000),)
    )

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct EventGroupDef_t", "waiting", "eventgroup"),
        0x20001000,
        0x20002000,
        layout,
    )

    assert plausible is True


def test_waiter_host_rejects_null_head_with_items(monkeypatch):
    """A queue with items must own a storage buffer (non-null pcHead).

    A null pcHead next to a non-zero item size means the "host" is really
    memory inside a neighbour object (observed for the event-group waiter's
    send-list candidate).
    """
    layout = build_layout(FreeRtosConfig())
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingToSend",): member_list,
        ("uxLength",): 33,
        ("uxMessagesWaiting",): 0,
        ("uxItemSize",): 1,
        ("pcHead",): 0,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20001000)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct QueueDefinition", "send_waiters", "queue"),
        0x20001000,
        0x20002000,
        layout,
    )

    assert plausible is False


def test_waiter_host_accepts_null_head_without_items(monkeypatch):
    """Zero-size queues (semaphores/mutexes) legitimately have a null pcHead."""
    layout = build_layout(FreeRtosConfig())
    host = object()
    member_list = object()
    paths = {
        ("xTasksWaitingToReceive",): member_list,
        ("xTasksWaitingToSend",): member_list,
        ("uxLength",): 1,
        ("uxMessagesWaiting",): 0,
        ("uxItemSize",): 0,
        ("pcHead",): 0,
        ("xListEnd",): object(),
        ("xItemValue",): 0xFFFFFFFF,
    }
    _patch_host_reads(monkeypatch, paths)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20001000)
    monkeypatch.setattr(
        navigation, "_list_contains_item", lambda *_args, **_kwargs: True
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    plausible = navigation._plausible_waiter_host(
        host,
        navigation._WaiterSpec("struct QueueDefinition", "recv_waiters", "queue"),
        0x20001000,
        0x20002000,
        layout,
    )

    assert plausible is True


def test_iter_waiter_hosts_yields_confirmed_host(monkeypatch):
    """A confirmed host is yielded with kind/source provenance."""
    layout = build_layout(FreeRtosConfig())
    tcb = object()
    event_item = object()
    host = object()
    container = 0x2000102C
    monkeypatch.setattr(
        navigation, "iter_tasks", lambda _layout: iter([(tcb, "Blocked", None)])
    )
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _struct_layout, field_name: (
            event_item if field_name == "event_list_item" else container
        ),
    )
    monkeypatch.setattr(navigation, "safe_int", lambda value: value)
    monkeypatch.setattr(
        navigation,
        "value_address",
        lambda value: 0x20002000 if value is event_item else 0x20001000,
    )
    monkeypatch.setattr(
        navigation,
        "_host_from_container",
        # Only the receive-list candidate resolves to a host; the send and
        # event-group candidates fail the probe for this container.
        lambda _c, _s, member, _l: host if member == "recv_waiters" else None,
    )
    monkeypatch.setattr(navigation, "_plausible_waiter_host", lambda *_a, **_k: True)
    monkeypatch.setattr(navigation, "_scheduler_list_addresses", lambda _l: set())

    found = list(navigation.iter_waiter_hosts(layout))

    assert len(found) == 1
    assert found[0].address == 0x20001000
    assert found[0].source == "waiter"
    assert found[0].kind == "queue"
    assert found[0].inferred_kind is True
    assert found[0].name is None


# ---------------------------------------------------------------------------
# aggregation: discover / resolve_object
# ---------------------------------------------------------------------------


def test_discover_dedups_by_priority(monkeypatch):
    """The first channel to find an address keeps its name and source."""
    layout = build_layout(FreeRtosConfig())
    symbol_obj = navigation.DiscoveredObject(
        kind="queue", address=0x20001000, name="gdr_queue", source="symbol"
    )
    waiter_obj = navigation.DiscoveredObject(
        kind="queue", address=0x20001000, name=None, source="waiter"
    )
    monkeypatch.setattr(navigation, "iter_mpu_pool_objects", lambda _l: iter(()))
    monkeypatch.setattr(navigation, "iter_registry_entries", lambda _l: iter(()))
    monkeypatch.setattr(navigation, "iter_active_timer_hosts", lambda _l: iter(()))
    monkeypatch.setattr(
        symbol_channel, "iter_static_symbol_objects", lambda _l: iter([symbol_obj])
    )
    monkeypatch.setattr(navigation, "iter_waiter_hosts", lambda _l: iter([waiter_obj]))

    found = navigation.discover("queue", layout)

    assert len(found) == 1
    assert found[0].address == symbol_obj.address
    assert found[0].source == "symbol"
    assert found[0].name == "gdr_queue"
    # The later channel is corroboration, not a duplicate: it is recorded as
    # an extra source so provenance can render "symbol+waiter".
    assert found[0].extra_sources == ("waiter",)
    assert navigation.source_label(found[0].source, found[0].extra_sources) == (
        "symbol+waiter"
    )


def test_discover_registry_beats_symbol(monkeypatch):
    """A registry-named queue keeps its name over the same symbol entry."""
    layout = build_layout(FreeRtosConfig())
    registry_obj = navigation.DiscoveredObject(
        kind="queue", address=0x20001000, name="gdr_queue", source="registry"
    )
    symbol_obj = navigation.DiscoveredObject(
        kind="queue", address=0x20001000, name="gdr_registered_queue", source="symbol"
    )
    monkeypatch.setattr(navigation, "iter_mpu_pool_objects", lambda _l: iter(()))
    monkeypatch.setattr(
        navigation, "iter_registry_entries", lambda _l: iter([registry_obj])
    )
    monkeypatch.setattr(navigation, "iter_active_timer_hosts", lambda _l: iter(()))
    monkeypatch.setattr(
        symbol_channel, "iter_static_symbol_objects", lambda _l: iter([symbol_obj])
    )
    monkeypatch.setattr(navigation, "iter_waiter_hosts", lambda _l: iter(()))

    found = navigation.discover("queue", layout)

    assert len(found) == 1
    assert found[0].source == "registry"
    assert found[0].name == "gdr_queue"


def test_discover_filters_by_kind(monkeypatch):
    """Channels yield every kind; discover keeps only the requested one."""
    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(navigation, "iter_mpu_pool_objects", lambda _l: iter(()))
    monkeypatch.setattr(navigation, "iter_registry_entries", lambda _l: iter(()))
    monkeypatch.setattr(navigation, "iter_active_timer_hosts", lambda _l: iter(()))
    monkeypatch.setattr(
        symbol_channel,
        "iter_static_symbol_objects",
        lambda _l: iter(
            [
                navigation.DiscoveredObject(
                    kind="queue", address=0x1, name="q", source="symbol"
                ),
                navigation.DiscoveredObject(
                    kind="timer", address=0x2, name="t", source="symbol"
                ),
            ]
        ),
    )
    monkeypatch.setattr(navigation, "iter_waiter_hosts", lambda _l: iter(()))

    found = navigation.discover("timer", layout)

    assert len(found) == 1
    assert found[0].kind == "timer"
    assert found[0].address == 0x2


def test_resolve_object_accepts_addresses_and_symbols(monkeypatch):
    """Hex, decimal and symbol forms resolve; garbage forms return None."""
    layout = build_layout(FreeRtosConfig())
    by_name = {
        "gdr_queue_handle": _FakeValue("QueueHandle_t", 0x20001000, 0x20002000),
        "gdr_task_buf": _FakeValue("StaticTask_t", 0x20003000, 0x20003000),
    }
    monkeypatch.setattr(navigation, "lookup_symbol", by_name.get)

    hex_obj = navigation.resolve_object("queue", "0x20001000", layout)
    dec_obj = navigation.resolve_object("queue", "536874000", layout)
    handle_obj = navigation.resolve_object("queue", "gdr_queue_handle", layout)
    static_obj = navigation.resolve_object("task", "gdr_task_buf", layout)

    assert hex_obj is not None and hex_obj.address == 0x20001000
    assert hex_obj.source == "user"
    assert dec_obj is not None and dec_obj.address == 536874000
    assert handle_obj is not None and handle_obj.address == 0x20002000
    assert static_obj is not None and static_obj.address == 0x20003000
    assert navigation.resolve_object("queue", "0xZZ", layout) is None
    assert navigation.resolve_object("queue", "", layout) is None
    assert navigation.resolve_object("queue", "not an identifier", layout) is None


# ---------------------------------------------------------------------------
# adapter protocol: find_object / object_counts / summary
# ---------------------------------------------------------------------------


def test_find_object_matches_a_discovered_name(monkeypatch):
    """A registry name found by discover() is cast and returned."""
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))
    monkeypatch.setattr(
        adapter_module,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="queue", address=0x1000, name="gdr_queue", source="registry"
            )
        ],
    )
    cast_calls: list[tuple[int, str]] = []
    monkeypatch.setattr(
        adapter_module,
        "_cast_object",
        lambda address, kind, _layout: cast_calls.append((address, kind)) or object(),
    )
    monkeypatch.setattr(
        adapter_module,
        "resolve_object",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unused")),
    )

    result = adapter.find_object("queue", "gdr_queue")

    assert result is not None
    assert cast_calls == [(0x1000, "queue")]


def test_find_object_accepts_name_hex_and_symbol(monkeypatch):
    """Name, ``0x`` address and symbol inputs each return a native value."""
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))
    monkeypatch.setattr(adapter_module, "discover", lambda _kind, _layout: [])
    monkeypatch.setattr(
        adapter_module,
        "resolve_object",
        lambda kind, text, _layout: (
            navigation.DiscoveredObject(kind=kind, address=int(text, 0), source="user")
            if not text.startswith("gdr_")
            else navigation.DiscoveredObject(
                kind=kind, address=0x20003000, source="user"
            )
        ),
    )
    monkeypatch.setattr(
        adapter_module, "_cast_object", lambda _address, _kind, _layout: object()
    )

    assert adapter.find_object("queue", "gdr_registered_queue") is not None
    assert adapter.find_object("queue", "0x20001000") is not None
    assert adapter.find_object("queue", "536874000") is not None


def test_find_object_task_routes_via_scheduler_lists(monkeypatch):
    """$gdr_object("task", name) agrees with the task table lookup."""
    adapter = adapter_module.FreeRtosAdapter(FreeRtosLayout(version=(10, 3, 1)))
    raw = object()
    monkeypatch.setattr(adapter_module, "find_task", lambda _name, _layout: raw)
    monkeypatch.setattr(
        adapter_module,
        "discover",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert adapter.find_object("task", "IDLE") is raw


def test_object_counts_only_includes_present_types(monkeypatch):
    """Kinds whose DWARF type is absent never appear in the counts."""
    layout = build_layout(
        FreeRtosConfig(timers=True, event_groups=False, stream_buffers=False)
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter(())
    )
    monkeypatch.setattr(adapter_module, "_queue_type_present", lambda _layout: True)
    monkeypatch.setattr(adapter_module, "discover_all", lambda _layout: {})

    counts = adapter_module.FreeRtosAdapter(layout).object_counts()

    assert set(counts) == {"task", "queue", "semaphore", "mutex", "timer"}
    assert "eventgroup" not in counts
    assert "streambuffer" not in counts


def test_object_summary_rows_break_down_sources(monkeypatch):
    """Rows carry a per-channel ``source=count`` breakdown."""
    layout = build_layout(FreeRtosConfig(timers=True))
    monkeypatch.setattr(
        adapter_module,
        "iter_converted_tasks",
        lambda _layout: iter([object(), object()]),
    )
    monkeypatch.setattr(adapter_module, "_queue_type_present", lambda _layout: True)
    monkeypatch.setattr(
        adapter_module,
        "discover_all",
        lambda _layout: {
            "queue": [
                navigation.DiscoveredObject(
                    kind="queue", address=0x1, name="a", source="registry"
                ),
                navigation.DiscoveredObject(
                    kind="queue", address=0x2, name="b", source="symbol"
                ),
                navigation.DiscoveredObject(
                    kind="queue", address=0x3, name=None, source="symbol"
                ),
            ],
            "timer": [
                navigation.DiscoveredObject(
                    kind="timer", address=0x4, name="t", source="active"
                )
            ],
        },
    )

    rows = adapter_module.FreeRtosAdapter(layout).object_summary_rows()
    row_map = {kind: (count, sources) for kind, count, sources in rows}

    assert row_map["task"] == (2, "scheduler=2")
    assert row_map["queue"] == (3, "registry=1 symbol=2")
    assert row_map["timer"] == (1, "active=1")


def test_object_summary_table_reports_disabled_registry(monkeypatch):
    """A build without a queue registry explains it in the messages."""
    layout = build_layout(FreeRtosConfig(queue_registry=False))
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter(())
    )
    monkeypatch.setattr(adapter_module, "_kind_enabled", lambda _kind, _layout: False)

    table = adapter_module.FreeRtosAdapter(layout).object_summary_table()

    assert table.headers == ["Kind", "Count", "Sources"]
    assert any("queue registry" in message for message in table.messages)


# ---------------------------------------------------------------------------
# active timer channel
# ---------------------------------------------------------------------------


def test_iter_active_timer_hosts_yields_timers(monkeypatch):
    """The active channel walks the timer lists with the timer owner cast."""
    layout = build_layout(FreeRtosConfig(timers=True))
    timer = object()
    timer_name = object()
    received: dict[str, object] = {}

    def fake_lookup(name):
        received["lookup"] = name
        return object() if name == "pxCurrentTimerList" else None

    def fake_iter_list(_head, _layout, _max_count=..., owner_converter=None):
        received["owner_converter"] = owner_converter
        return iter([timer])

    monkeypatch.setattr(navigation, "lookup_symbol", fake_lookup)
    monkeypatch.setattr(
        navigation,
        "safe_dereference",
        lambda value: None if value is None else object(),
    )
    monkeypatch.setattr(navigation, "_iter_list", fake_iter_list)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _timer, _sl, field_name: timer_name if field_name == "name" else None,
    )
    monkeypatch.setattr(
        navigation,
        "read_cstring",
        lambda value: "gdr_active" if value is timer_name else None,
    )
    monkeypatch.setattr(navigation, "value_address", lambda _timer: 0x20005000)

    found = list(navigation.iter_active_timer_hosts(layout))

    assert len(found) == 1
    assert found[0].kind == "timer"
    assert found[0].name == "gdr_active"
    assert found[0].source == "active"
    assert found[0].address == 0x20005000
    assert received["owner_converter"] is navigation._owner_timer


def test_iter_active_timer_hosts_skipped_without_timers(monkeypatch):
    layout = build_layout(FreeRtosConfig(timers=False))
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda _name: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_active_timer_hosts(layout)) == []


# ---------------------------------------------------------------------------
# list membership walk
# ---------------------------------------------------------------------------


def test_list_contains_item_finds_and_misses(monkeypatch):
    """The membership walk finds the item and stops at the list end."""
    layout = build_layout(FreeRtosConfig())
    head, end = object(), object()
    end_address = 0xFF00

    def make_walk(nodes):
        it = iter(nodes)

        def read_field(value, _struct_layout, field_name):
            if value is head and field_name == "end":
                return end
            return next(it)

        monkeypatch.setattr(navigation, "read_field", read_field)
        monkeypatch.setattr(navigation, "value_address", lambda _value: end_address)
        monkeypatch.setattr(navigation, "safe_int", lambda value: int(value))

    make_walk([0x2000, 0x3000, end_address])
    assert navigation._list_contains_item(head, 0x2000, layout) is True

    make_walk([0x2000, 0x3000, end_address])
    assert navigation._list_contains_item(head, 0x9999, layout) is False


def test_task_detail_falls_back_to_an_explicit_address(monkeypatch):
    raw = object()
    task = adapter_module.FreeRtosTask(
        name="worker", address=0x2000, state="Running", current_priority=3
    )
    monkeypatch.setattr(adapter_module, "find_task", lambda _target, _layout: None)
    monkeypatch.setattr(
        adapter_module,
        "resolve_object",
        lambda kind, text, _layout: (
            adapter_module.DiscoveredObject(kind=kind, address=0x2000, source="user")
            if (kind, text) == ("task", "0x2000")
            else None
        ),
    )
    monkeypatch.setattr(
        adapter_module, "_cast_object", lambda _address, _kind, _layout: raw
    )
    monkeypatch.setattr(
        adapter_module, "task_state", lambda _value, _layout: ("Running", 0)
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

    detail = adapter.object_detail("task", "0x2000")

    assert detail is not None
    assert detail.pairs == [("Name", "worker")]


# --- list and scheduler plumbing ---------------------------------------------


def test_iter_list_without_a_head_yields_nothing():
    """A missing list head is an empty walk, never a probe."""
    assert list(navigation._iter_list(None, build_layout(FreeRtosConfig()))) == []


def test_iter_list_contains_unreadable_list_data(monkeypatch):
    """An expected read failure ends the walk with the documented warning."""
    layout = build_layout(FreeRtosConfig())
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda *_args: (_ for _ in ()).throw(TypeError("unreadable list")),
    )

    assert list(navigation._iter_list(object(), layout)) == []
    assert warnings == [
        "FreeRTOS list traversal stopped because list data is unreadable"
    ]


def test_iter_list_skips_items_without_an_owner(monkeypatch):
    """A list item whose owner cannot be cast yields no object."""
    layout, head, _task, _calls = _list_walk(monkeypatch, [_Pointer(1), _Pointer(0xFF)])
    monkeypatch.setattr(navigation, "_owner_task", lambda *_args: None)

    assert list(navigation._iter_list(head, layout)) == []


def test_ready_heads_require_a_table_and_a_priority_count(monkeypatch):
    """A missing symbol or an unknown priority count yields no ready heads."""
    layout = build_layout(FreeRtosConfig(max_priorities=None), (11, 1, 0))
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert list(navigation._ready_heads(layout)) == []

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: object())
    assert list(navigation._ready_heads(layout)) == []
    assert warnings == [
        "FreeRTOS ready-queue priority count is unknown; skipping ready list"
    ]


def test_ready_heads_stop_at_an_unreadable_slot(monkeypatch):
    """An undecodable array element ends the ready-table scan."""
    layout = build_layout(FreeRtosConfig(max_priorities=4), (11, 1, 0))
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: object())
    items = iter([object(), None])
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: next(items))

    assert len(list(navigation._ready_heads(layout))) == 1


def test_head_dereferences_only_pointer_lists(monkeypatch):
    """pxDelayedTaskList is a pointer; the other lists are List_t symbols."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    plain, pointer = object(), object()
    values = {"xSuspendedTaskList": plain, "pxDelayedTaskList": pointer}
    monkeypatch.setattr(navigation, "lookup_symbol", lambda name: values.get(name))
    monkeypatch.setattr(
        navigation,
        "safe_dereference",
        lambda value: ("deref", value) if value is pointer else value,
    )

    assert navigation._head("suspended", layout) is plain
    assert navigation._head("delayed_current", layout) == ("deref", pointer)


def test_iter_tasks_dedups_and_classifies_each_tcb(monkeypatch):
    """Every unique TCB is yielded once with the precise per-TCB state."""
    layout = build_layout(FreeRtosConfig(max_priorities=2), (11, 1, 0))
    ready_a, ready_b, suspended_only, unmapped = (
        object(),
        object(),
        object(),
        object(),
    )
    monkeypatch.setattr(
        navigation, "_ready_heads", lambda _layout: iter(["ready-head"])
    )
    monkeypatch.setattr(
        navigation,
        "_head",
        lambda name, _layout: "suspended-head" if name == "suspended" else None,
    )

    def fake_iter_list(head, _layout, **_kwargs):
        if head == "ready-head":
            return iter([ready_a, ready_b])
        return iter([ready_a, suspended_only, unmapped])

    monkeypatch.setattr(navigation, "_iter_list", fake_iter_list)
    addresses = {
        id(ready_a): 0x2000,
        id(ready_b): 0x2008,
        id(suspended_only): 0x2010,
        id(unmapped): 0,
    }
    monkeypatch.setattr(navigation, "value_address", lambda value: addresses[id(value)])
    monkeypatch.setattr(
        navigation,
        "task_state",
        lambda value, _layout: (
            ("Running", 0) if value in (ready_a, suspended_only) else ("Ready", None)
        ),
    )

    found = list(navigation.iter_tasks(layout))

    assert [task for task, _state, _core in found] == [
        ready_a,
        ready_b,
        suspended_only,
    ]
    assert [state for _task, state, _core in found] == [
        "Running",
        "Ready",
        "Running",
    ]


def test_next_global_without_a_dereference_target(monkeypatch):
    """A delayed-list pointer that dereferences to nothing has no address."""
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: object())
    monkeypatch.setattr(navigation, "safe_dereference", lambda _value: None)

    assert navigation._next_global("pxDelayedTaskList", deref=True) is None


def test_waiting_notification_handles_absent_and_unreadable_state(monkeypatch):
    """No notification member and a broken array both answer "not waiting"."""
    layout = build_layout(
        FreeRtosConfig(
            notifications=True, notification_array=True, notification_count=2
        ),
        (11, 1, 0),
    )
    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)
    assert navigation._waiting_notification(object(), layout) is False

    class _Broken:
        def __getitem__(self, _index: int):
            raise TypeError("not an array member")

    monkeypatch.setattr(navigation, "read_field", lambda *_args: _Broken())
    assert navigation._waiting_notification(object(), layout) is False


def test_core_of_handles_unreadable_and_valid_run_states(monkeypatch):
    """An unknown run state has no core; a valid one is its own core index."""
    layout = build_layout(
        FreeRtosConfig(
            smp=True,
            number_of_cores=2,
            tcb_fields=frozenset({"xTaskRunState"}),
        ),
        (11, 1, 0),
    )
    states = iter([None, 1])
    monkeypatch.setattr(navigation, "read_field", lambda *_args: next(states))

    assert navigation.core_of(object(), layout) is None
    assert navigation.core_of(object(), layout) == 1


def test_is_idle_task_reads_attributes_and_both_handle_spellings(monkeypatch):
    """Attributes, xIdleTaskHandles[0] and the V10 scalar all identify IDLE."""
    layout = build_layout(FreeRtosConfig(task_attributes=True), (11, 1, 0))
    tcb = object()
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    idle = object()
    monkeypatch.setattr(
        navigation,
        "value_address",
        lambda value: 0x2000 if value in (tcb, idle) else 0x3000,
    )
    monkeypatch.setattr(navigation, "read_field", lambda *_args: 1)
    assert navigation.is_idle_task(tcb, layout) is True

    monkeypatch.setattr(navigation, "read_field", lambda *_args: 0)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: "handles" if name == "xIdleTaskHandles" else None,
    )
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: "handle0")
    monkeypatch.setattr(
        navigation,
        "safe_dereference",
        lambda value: idle if value == "handle0" else None,
    )
    assert navigation.is_idle_task(tcb, layout) is True

    monkeypatch.setattr(navigation, "safe_dereference", lambda _value: object())
    assert navigation.is_idle_task(tcb, layout) is False

    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: "handle" if name == "xIdleTaskHandle" else None,
    )
    monkeypatch.setattr(navigation, "safe_dereference", lambda _value: idle)
    assert navigation.is_idle_task(tcb, layout) is True

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    assert navigation.is_idle_task(tcb, layout) is False


def test_current_tasks_reads_smp_and_single_core_pointers(monkeypatch):
    """The SMP path skips empty cores; the single-core path follows pxCurrentTCB."""
    smp = build_layout(FreeRtosConfig(smp=True, number_of_cores=2), (11, 1, 0))
    pointers = iter(["p0", "p1"])
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "tcbs")
    monkeypatch.setattr(
        navigation, "_array_item", lambda _table, _index: next(pointers)
    )
    monkeypatch.setattr(
        navigation,
        "safe_dereference",
        lambda value: value if value == "p0" else None,
    )
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    assert navigation.current_tasks(smp) == [(0, 0x2000)]

    single = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "current")
    monkeypatch.setattr(navigation, "safe_dereference", lambda _value: "task")
    assert navigation.current_tasks(single) == [(0, 0x2000)]

    monkeypatch.setattr(navigation, "safe_dereference", lambda _value: None)
    assert navigation.current_tasks(single) == []


def test_system_value_reads_through_the_symbol_table(monkeypatch):
    """A logical key resolves to its kernel symbol; unknown keys are None."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    assert navigation.system_value("no_such_key", layout) is None

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: 7)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    assert navigation.system_value("tick", layout) == 7


def test_list_count_degrades_when_a_head_or_count_is_unreadable(monkeypatch):
    """Ready-list and plain-list counts report unknown instead of guessing."""
    layout = build_layout(FreeRtosConfig(max_priorities=2), (11, 1, 0))
    assert navigation._list_count_of(object(), FreeRtosLayout()) is None
    monkeypatch.setattr(navigation, "_ready_heads", lambda _layout: iter([object()]))
    monkeypatch.setattr(navigation, "_list_count_of", lambda _head, _l: None)
    assert navigation.list_count("ready", layout) is None

    monkeypatch.setattr(navigation, "_head", lambda _name, _layout: None)
    assert navigation.list_count("suspended", layout) is None

    assert navigation._list_count_of(object(), FreeRtosLayout()) is None


# --- context bounds / queue classification -----------------------------------


def test_owner_task_casts_through_the_layout(monkeypatch):
    """List owners are cast to the TCB struct named by the layout."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    calls: list[tuple[object, str]] = []
    monkeypatch.setattr(
        navigation,
        "_cast_owner",
        lambda pointer, _layout, key: calls.append((pointer, key)) or "owner",
    )

    assert navigation._owner_task(0x2000, layout) == "owner"
    assert calls == [(0x2000, "struct tskTaskControlBlock")]


def test_saved_context_bounds_requires_an_address_and_a_size(monkeypatch):
    """The MPU context span needs a readable value with a positive width."""
    layout = build_layout(FreeRtosConfig(mpu_context=True), (11, 1, 0))
    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)
    assert navigation.saved_context_bounds(object(), layout) == (None, None)

    context = types.SimpleNamespace(type=object())
    monkeypatch.setattr(navigation, "read_field", lambda *_args: context)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(navigation, "type_size", lambda _type: 0)
    assert navigation.saved_context_bounds(object(), layout) == (None, None)

    monkeypatch.setattr(navigation, "type_size", lambda _type: 0x40)
    assert navigation.saved_context_bounds(object(), layout) == (0x2000, 0x2040)

    monkeypatch.setattr(navigation, "value_address", lambda _value: 0)
    assert navigation.saved_context_bounds(object(), layout) == (None, None)


def test_mpu_syscall_context_reads_buffer_and_flags(monkeypatch):
    """The MPU v2 syscall reader decodes the buffer span and padding flag."""
    layout = build_layout(FreeRtosConfig(mpu_context=True), (11, 3, 1))
    buffer = types.SimpleNamespace(type="array")
    values = {
        "syscall_stack_buffer": buffer,
        "syscall_task_stack": 0x20001020,
        "syscall_entry_lr": 0x10001235,
        "syscall_entry_psplim": 0x20000800,
        "mpu_task_flags": 1,
    }
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _sl, field: values[field],
    )
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x20002000)
    monkeypatch.setattr(navigation, "type_size", lambda _type: 0x200)
    context = navigation.mpu_syscall_context(object(), layout)
    assert context == navigation.MpuSyscallContext(
        syscall_low=0x20002000,
        syscall_high=0x20002200,
        pul_task_stack=0x20001020,
        entry_lr=0x10001235,
        entry_psplim=0x20000800,
        has_padding=True,
    )
    values["mpu_task_flags"] = 2
    cleared = navigation.mpu_syscall_context(object(), layout)
    assert cleared is not None and cleared.has_padding is False


def test_mpu_syscall_context_guards(monkeypatch):
    """Non-MPU layouts and unreadable fields fail closed."""
    non_mpu = build_layout(FreeRtosConfig(), (11, 3, 1))
    assert navigation.mpu_syscall_context(object(), non_mpu) is None

    layout = build_layout(FreeRtosConfig(mpu_context=True), (11, 3, 1))
    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)
    assert navigation.mpu_syscall_context(object(), layout) is None

    buffer = types.SimpleNamespace(type="array")
    values = {
        "syscall_stack_buffer": buffer,
        "syscall_task_stack": 1,
        "syscall_entry_lr": 2,
        "syscall_entry_psplim": 3,
        "mpu_task_flags": 0,
    }
    monkeypatch.setattr(navigation, "read_field", lambda _v, _sl, field: values[field])
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0)
    monkeypatch.setattr(navigation, "type_size", lambda _type: 0x20)
    assert navigation.mpu_syscall_context(object(), layout) is None
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    for field in (
        "syscall_task_stack",
        "syscall_entry_lr",
        "syscall_entry_psplim",
        "mpu_task_flags",
    ):
        original = values[field]
        values[field] = None
        assert navigation.mpu_syscall_context(object(), layout) is None
        values[field] = original


def test_queue_value_requires_gdb_and_the_queue_layout(monkeypatch):
    """Casting a Queue_t needs a GDB session and the DWARF struct layout."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    assert navigation._queue_value(0x2000, layout) is None

    monkeypatch.setattr(navigation, "gdb", object())
    assert navigation._queue_value(0x2000, FreeRtosLayout()) is None

    monkeypatch.setattr(navigation, "value_at", lambda address, sl: (address, sl))
    assert navigation._queue_value(0x2000, layout) == (
        0x2000,
        layout.structs["struct QueueDefinition"],
    )


def test_classify_queue_requires_a_readable_item_size(monkeypatch):
    """A non-mutex queue whose item size is unreadable cannot be classified."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _sl, field: 0x2000 if field == "head" else None,
    )

    assert navigation.classify_queue(object(), layout) is None


def test_refine_queue_object_keeps_non_queue_kinds():
    """Timers and event groups never pass through the queue discriminator."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    timer = navigation.DiscoveredObject(
        kind="timer", address=0x2000, name="t", source="symbol"
    )

    assert navigation._refine_queue_object(timer, layout) is timer


def test_merge_source_ignores_empty_and_already_recorded_channels():
    """Only a genuinely new channel is appended to extra_sources."""
    obj = navigation.DiscoveredObject(kind="queue", address=0x2000, source="registry")
    assert navigation._merge_source(obj, "") is obj
    assert navigation._merge_source(obj, "registry") is obj

    with_extra = navigation.DiscoveredObject(
        kind="queue", address=0x2000, source="registry", extra_sources=("symbol",)
    )
    assert navigation._merge_source(with_extra, "symbol") is with_extra
    assert navigation._merge_source(with_extra, "waiter").extra_sources == (
        "symbol",
        "waiter",
    )


def test_merge_corroboration_adopts_a_later_channel_name():
    """A name found later fills the record-holder's missing display name."""
    record = navigation.DiscoveredObject(
        kind="queue", address=0x2000, source="mpu-pool"
    )
    later = navigation.DiscoveredObject(
        kind="queue", address=0x2000, name="gdr_q", source="registry"
    )

    merged = navigation._merge_corroboration(record, later)

    assert merged.name == "gdr_q"
    assert merged.source == "mpu-pool"
    assert merged.extra_sources == ("registry",)


# --- registry / MPU channel guards -------------------------------------------


def test_iter_registry_entries_guards(monkeypatch):
    """Disabled, unbounded, unreadable and unnamed slots are all skipped."""
    sized = build_layout(
        FreeRtosConfig(queue_registry=True, queue_registry_size=2), (11, 1, 0)
    )
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: object())
    empty_size = build_layout(
        FreeRtosConfig(queue_registry=True, queue_registry_size=0), (11, 1, 0)
    )
    assert list(navigation.iter_registry_entries(empty_size)) == []

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    assert list(navigation.iter_registry_entries(sized)) == []

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "table")
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: None)
    assert list(navigation.iter_registry_entries(sized)) == []

    without_item_type = FreeRtosLayout(config=sized.config, symbols=sized.symbols)
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: object())
    assert list(navigation.iter_registry_entries(without_item_type)) == []

    slots = [_Slot("", 0x2000), _Slot(None, 0)]
    assert (
        list(navigation.iter_registry_entries(_registry_channel(monkeypatch, slots)))
        == []
    )


def test_pointer_size_falls_back_to_32_bits(monkeypatch):
    """An undecodable architecture assumes the 32-bit MPU pool width."""
    monkeypatch.setattr(navigation, "get_arch_info", lambda: None)
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)

    assert navigation._pointer_size() == 4
    assert warnings == [
        "target pointer width unknown; assuming 32-bit for MPU object pool"
    ]

    monkeypatch.setattr(
        navigation, "get_arch_info", lambda: types.SimpleNamespace(ptrsize=8)
    )
    assert navigation._pointer_size() == 8


def test_mpu_pool_count_guards(monkeypatch):
    """A missing pool symbol or an undecodable bound hides the pool."""
    without_pool = build_layout(FreeRtosConfig(mpu_object_pool=False), (11, 1, 0))
    assert navigation._mpu_pool_count(without_pool) is None

    layout = build_layout(FreeRtosConfig(mpu_object_pool=True), (11, 1, 0))
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    assert navigation._mpu_pool_count(layout) is None

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "pool")
    monkeypatch.setattr(navigation, "_value_array_bound", lambda _value: 0)
    assert navigation._mpu_pool_count(layout) is None

    monkeypatch.setattr(navigation, "_value_array_bound", lambda _value: 3)
    assert navigation._mpu_pool_count(layout) == 3


def test_opaque_mpu_symbol_address_guards(monkeypatch):
    """An index with no pool slot or no slot layout cannot be translated."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True), (11, 1, 0))
    assert navigation._opaque_mpu_symbol_address(0, layout) is None

    monkeypatch.setattr(navigation, "_mpu_pool_count", lambda _layout: 4)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    assert navigation._opaque_mpu_symbol_address(2, layout) is None

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "pool")
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: "item")
    without_slot_layout = FreeRtosLayout(config=layout.config, symbols=layout.symbols)
    assert navigation._opaque_mpu_symbol_address(2, without_slot_layout) is None

    monkeypatch.setattr(navigation, "read_field", lambda *_args: 0)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    monkeypatch.setattr(navigation, "_pointer_size", lambda: 4)
    assert navigation._opaque_mpu_symbol_address(2, layout) is None


def test_iter_mpu_pool_objects_skips_unreadable_slots(monkeypatch):
    """Empty slots, unreadable types and unknown type codes are all skipped."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True), (11, 1, 0))
    monkeypatch.setattr(navigation, "_pointer_size", lambda: 4)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    assert list(navigation.iter_mpu_pool_objects(layout)) == []

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: "pool")
    monkeypatch.setattr(navigation, "_value_array_bound", lambda _value: None)
    warnings: list[str] = []
    monkeypatch.setattr(navigation, "warn", warnings.append)
    assert list(navigation.iter_mpu_pool_objects(layout)) == []
    assert warnings == [
        "xKernelObjectPool has no decodable array bound; skipping MPU pool"
    ]

    without_slot_layout = FreeRtosLayout(config=layout.config, symbols=layout.symbols)
    monkeypatch.setattr(navigation, "_value_array_bound", lambda _value: 1)
    monkeypatch.setattr(navigation, "_array_item", lambda _table, _index: "item")
    assert list(navigation.iter_mpu_pool_objects(without_slot_layout)) == []

    slots = [None, "slot1", "slot2", "slot3", "slot4"]
    reads = {
        ("slot1", "internal_handle"): 0x2000,
        ("slot1", "type"): None,
        ("slot2", "internal_handle"): 0,
        ("slot3", "internal_handle"): 0x2008,
        ("slot3", "type"): 99,
        ("slot4", "internal_handle"): 0xFFFFFFFF,
        ("slot4", "type"): 1,
    }
    monkeypatch.setattr(navigation, "_value_array_bound", lambda _value: len(slots))
    monkeypatch.setattr(navigation, "_array_item", lambda _table, index: slots[index])
    monkeypatch.setattr(
        navigation, "read_field", lambda item, _sl, field: reads[(item, field)]
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    assert list(navigation.iter_mpu_pool_objects(layout)) == []


# --- owner casting / container_of --------------------------------------------


def test_cast_owner_requires_a_pointer_gdb_and_layout(monkeypatch):
    """Owners degrade to None without a pointer, GDB session or struct layout."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    assert navigation._cast_owner(None, layout, "struct tskTaskControlBlock") is None
    assert navigation._cast_owner(0x2000, layout, "struct tskTaskControlBlock") is None

    monkeypatch.setattr(navigation, "gdb", object())
    assert navigation._cast_owner(0, layout, "struct tskTaskControlBlock") is None
    assert navigation._cast_owner(0x2000, layout, "struct Missing") is None

    monkeypatch.setattr(navigation, "value_at", lambda address, sl: (address, sl))
    assert navigation._cast_owner(0x2000, layout, "struct tskTaskControlBlock") == (
        0x2000,
        layout.structs["struct tskTaskControlBlock"],
    )

    monkeypatch.setattr(
        navigation,
        "value_at",
        lambda *_args: (_ for _ in ()).throw(TypeError("bad cast")),
    )
    assert navigation._cast_owner(0x2000, layout, "struct tskTaskControlBlock") is None


def test_owner_timer_casts_through_the_timer_layout(monkeypatch):
    """Timer-list owners are cast to struct tmrTimerControl."""
    layout = build_layout(FreeRtosConfig(timers=True), (11, 1, 0))
    monkeypatch.setattr(navigation, "gdb", object())
    monkeypatch.setattr(navigation, "value_at", lambda address, sl: (address, sl))

    assert navigation._owner_timer(0x2000, layout) == (
        0x2000,
        layout.structs["struct tmrTimerControl"],
    )


def test_host_from_container_guards(monkeypatch):
    """A missing member, offset, host address or map entry rejects the host."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    assert (
        navigation._host_from_container(
            0x2000, "struct Missing", "send_waiters", layout
        )
        is None
    )
    assert (
        navigation._host_from_container(
            0x2000, "struct QueueDefinition", "bogus", layout
        )
        is None
    )

    monkeypatch.setattr(navigation, "member_offset", lambda *_args: None)
    assert (
        navigation._host_from_container(
            0x2000, "struct QueueDefinition", "send_waiters", layout
        )
        is None
    )

    monkeypatch.setattr(navigation, "member_offset", lambda *_args: 0x100)
    assert (
        navigation._host_from_container(
            0x100, "struct QueueDefinition", "send_waiters", layout
        )
        is None
    )

    monkeypatch.setattr(navigation, "gdb", object())
    monkeypatch.setattr(navigation, "mapped_ranges", lambda: ((0x3000, 0x4000),))
    assert (
        navigation._host_from_container(
            0x2000, "struct QueueDefinition", "send_waiters", layout
        )
        is None
    )

    monkeypatch.setattr(navigation, "mapped_ranges", lambda: ())
    monkeypatch.setattr(navigation, "value_at", lambda address, sl: (address, sl))
    assert navigation._host_from_container(
        0x3100, "struct QueueDefinition", "send_waiters", layout
    ) == (0x3000, layout.structs["struct QueueDefinition"])


def test_tcb_field_at_reads_the_layout_field(monkeypatch):
    """A castable TCB exposes the requested logical field."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(navigation, "gdb", object())
    monkeypatch.setattr(navigation, "value_at", lambda address, _sl: address)
    monkeypatch.setattr(
        navigation, "read_field", lambda value, _sl, field: f"{value:#x}:{field}"
    )

    assert navigation.tcb_field_at(0x2000, layout, "name") == "0x2000:name"

    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda *_args: (_ for _ in ()).throw(TypeError("unreadable field")),
    )
    assert navigation.tcb_field_at(0x2000, layout, "name") is None


def test_list_contains_item_contains_unreadable_list_data(monkeypatch):
    """An expected read failure answers "not contained" instead of raising."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda *_args: (_ for _ in ()).throw(TypeError("unreadable list")),
    )

    assert navigation._list_contains_item(object(), 0x2000, layout) is False


def test_list_contains_item_reports_a_miss_after_the_bound(monkeypatch):
    """A membership walk that never meets the item answers False at the bound."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    counter = {"node": 0}

    def fake_read_field(_value, _sl, _field):
        counter["node"] += 1
        return counter["node"]

    monkeypatch.setattr(navigation, "read_field", fake_read_field)
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0xFFFF)
    monkeypatch.setattr(navigation, "safe_int", lambda value: value)

    assert (
        navigation._list_contains_item(object(), 0x9999, layout, max_count=2) is False
    )


def test_waiter_host_rejects_inconsistent_container_data(monkeypatch):
    """Each plausibility guard rejects a container_of candidate on its own."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    host = object()
    spec = navigation._WaiterSpec("struct QueueDefinition", "recv_waiters", "queue")

    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    member = object()
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _sl, field: member if field == "recv_waiters" else None,
    )
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x9999)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(navigation, "_list_contains_item", lambda *_args: False)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    monkeypatch.setattr(navigation, "_list_contains_item", lambda *_args: True)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    event_spec = navigation._WaiterSpec(
        "struct EventGroupDef_t", "waiting", "eventgroup"
    )
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _sl, field: member if field == "waiting" else None,
    )
    assert (
        navigation._plausible_waiter_host(host, event_spec, 0x2000, 0x3000, layout)
        is False
    )


def test_waiter_host_rejects_broken_list_sentinels(monkeypatch):
    """A missing waiting list, list end or non-PORT_MAX_DELAY sentinel fails."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    host = object()
    member = object()
    spec = navigation._WaiterSpec("struct QueueDefinition", "recv_waiters", "queue")
    base_paths = {
        ("xTasksWaitingToReceive",): member,
        ("uxLength",): 2,
        ("uxMessagesWaiting",): 0,
        ("uxItemSize",): 4,
        ("pcHead",): 0x2000,
    }
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(navigation, "_list_contains_item", lambda *_args: True)

    _patch_host_reads(monkeypatch, base_paths)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    paths = dict(base_paths)
    paths[("xTasksWaitingToSend",)] = member
    _patch_host_reads(monkeypatch, paths)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    paths[("xListEnd",)] = object()
    _patch_host_reads(monkeypatch, paths)
    assert (
        navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is False
    )

    paths[("xItemValue",)] = 0xFFFFFFFF
    _patch_host_reads(monkeypatch, paths)
    assert navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is True


def test_waiter_host_tolerates_a_single_waiting_list(monkeypatch):
    """A host struct with only one waiting list checks the list it has."""
    from dataclasses import replace

    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    queue_layout = layout.structs["struct QueueDefinition"]
    layout.structs["struct QueueDefinition"] = replace(
        queue_layout,
        fields={
            name: field
            for name, field in queue_layout.fields.items()
            if name != "send_waiters"
        },
    )
    host = object()
    member = object()
    spec = navigation._WaiterSpec("struct QueueDefinition", "recv_waiters", "queue")
    _patch_host_reads(
        monkeypatch,
        {
            ("xTasksWaitingToReceive",): member,
            ("uxLength",): 2,
            ("uxMessagesWaiting",): 0,
            ("uxItemSize",): 4,
            ("pcHead",): 0x2000,
            ("xListEnd",): object(),
            ("xItemValue",): 0xFFFFFFFF,
        },
    )
    monkeypatch.setattr(navigation, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(navigation, "_list_contains_item", lambda *_args: True)

    assert navigation._plausible_waiter_host(host, spec, 0x2000, 0x3000, layout) is True


def test_iter_waiter_hosts_skips_tasks_without_an_event_item_or_host(monkeypatch):
    """A task with no event item, and an implausible host, are both skipped."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    tcb = object()
    monkeypatch.setattr(
        navigation, "iter_tasks", lambda _layout: iter([(tcb, "Ready", None)])
    )
    monkeypatch.setattr(navigation, "_scheduler_list_addresses", lambda _layout: set())
    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)

    assert list(navigation.iter_waiter_hosts(layout)) == []

    event_item = object()
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _sl, field: event_item if field == "event_list_item" else 0x2000,
    )
    monkeypatch.setattr(navigation, "safe_int", lambda value: value)
    monkeypatch.setattr(navigation, "_host_from_container", lambda *_args: "host")
    monkeypatch.setattr(navigation, "_plausible_waiter_host", lambda *_args: False)

    assert list(navigation.iter_waiter_hosts(layout)) == []


# --- discovery guards --------------------------------------------------------


def test_discover_skips_addressless_objects_and_shares_waiter_hosts(monkeypatch):
    """An addressless channel entry is dropped; shared waiter hosts are reused."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(
        navigation,
        "iter_mpu_pool_objects",
        lambda _layout: iter([navigation.DiscoveredObject(kind="queue", address=0)]),
    )
    monkeypatch.setattr(navigation, "iter_registry_entries", lambda _layout: iter(()))
    monkeypatch.setattr(navigation, "iter_active_timer_hosts", lambda _layout: iter(()))
    monkeypatch.setattr(
        symbol_channel, "iter_static_symbol_objects", lambda _layout: iter(())
    )
    called: list[bool] = []
    monkeypatch.setattr(
        navigation,
        "iter_waiter_hosts",
        lambda _layout: called.append(True) or iter(()),
    )
    shared = [
        navigation.DiscoveredObject(
            kind="queue", address=0x2000, name="q", source="waiter"
        )
    ]

    found = navigation.discover("queue", layout, waiter_hosts=shared)

    assert [obj.address for obj in found] == [0x2000]
    assert called == []


def test_discover_all_skips_addressless_objects(monkeypatch):
    """One pass over every channel never registers a zero address."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(
        navigation,
        "iter_mpu_pool_objects",
        lambda _layout: iter(
            [
                navigation.DiscoveredObject(kind="queue", address=0),
                navigation.DiscoveredObject(kind="timer", address=0x2000),
            ]
        ),
    )
    monkeypatch.setattr(navigation, "iter_registry_entries", lambda _layout: iter(()))
    monkeypatch.setattr(navigation, "iter_active_timer_hosts", lambda _layout: iter(()))
    monkeypatch.setattr(
        symbol_channel, "iter_static_symbol_objects", lambda _layout: iter(())
    )
    monkeypatch.setattr(navigation, "iter_waiter_hosts", lambda _layout: iter(()))

    groups = navigation.discover_all(layout)

    assert list(groups) == ["timer"]
    assert [obj.address for obj in groups["timer"]] == [0x2000]


def test_kind_compatible_accepts_the_queue_family():
    """Queue/semaphore/mutex are interchangeable; other kinds are not."""
    assert navigation._kind_compatible(None, "timer") is True
    assert navigation._kind_compatible("semaphore", "mutex") is True
    assert navigation._kind_compatible("queue", "timer") is False


# --- static symbol address classification ------------------------------------


class _FakeGdbTypes:
    TYPE_CODE_STRUCT = 1
    TYPE_CODE_PTR = 2


class _GdbType:
    """Minimal gdb.Type stand-in with a code, tag and pointer target."""

    name = None

    def __init__(self, code: int, tag: str | None = None, target_type=None):
        self.code = code
        self.tag = tag
        self._target = target_type

    def unqualified(self):
        return self

    def strip_typedefs(self):
        return self

    def target(self):
        return self._target


class _StructValue:
    """A symbol value whose type carries a struct tag or a pointer target."""

    def __init__(self, gdb_type, address: int = 0x2000):
        self.type = gdb_type
        self.address = address

    def __int__(self) -> int:
        return self.address


def test_address_from_symbol_rejects_kind_mismatches():
    """Static structs and handles must match the kind being resolved."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    assert (
        navigation._address_from_symbol(
            _FakeValue("StaticTask_t", 0x2000, 0x2000), layout, expected_kind="timer"
        )
        is None
    )
    assert (
        navigation._address_from_symbol(
            _FakeValue("TaskHandle_t", 0x2000, 0x2000), layout, expected_kind="queue"
        )
        is None
    )


def test_address_from_symbol_translates_mpu_handles(monkeypatch):
    """A handle on an MPU build is an opaque index, resolved through the pool."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True), (11, 1, 0))
    monkeypatch.setattr(
        navigation,
        "_opaque_mpu_symbol_address",
        lambda handle, _layout: ("slot", handle),
    )

    assert navigation._address_from_symbol(
        _FakeValue("QueueHandle_t", 3, 3), layout
    ) == ("slot", 3)


def test_address_from_symbol_recognises_struct_and_pointer_tags(monkeypatch):
    """Untyped struct/pointer symbols identify their kind through the DWARF tag."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    monkeypatch.setattr(navigation, "gdb", _FakeGdbTypes)
    monkeypatch.setattr(navigation, "value_address", lambda value: value.address)

    struct_value = _StructValue(
        _GdbType(_FakeGdbTypes.TYPE_CODE_STRUCT, "QueueDefinition")
    )
    assert navigation._address_from_symbol(struct_value, layout) == 0x2000
    assert (
        navigation._address_from_symbol(struct_value, layout, expected_kind="timer")
        is None
    )

    unknown_struct = _StructValue(_GdbType(_FakeGdbTypes.TYPE_CODE_STRUCT, "Other"))
    assert navigation._address_from_symbol(unknown_struct, layout) is None

    pointer_value = _StructValue(
        _GdbType(
            _FakeGdbTypes.TYPE_CODE_PTR,
            target_type=_GdbType(_FakeGdbTypes.TYPE_CODE_STRUCT, "EventGroupDef_t"),
        )
    )
    assert navigation._address_from_symbol(pointer_value, layout) == 0x2000

    unknown_pointer = _StructValue(
        _GdbType(
            _FakeGdbTypes.TYPE_CODE_PTR,
            target_type=_GdbType(_FakeGdbTypes.TYPE_CODE_STRUCT, "Other"),
        )
    )
    assert navigation._address_from_symbol(unknown_pointer, layout) is None

    class _BrokenType:
        name = None

        def strip_typedefs(self):
            raise TypeError("unreadable type")

    assert navigation._address_from_symbol(_StructValue(_BrokenType()), layout) is None

    mpu_layout = build_layout(FreeRtosConfig(mpu_object_pool=True), (11, 1, 0))
    monkeypatch.setattr(
        navigation,
        "_opaque_mpu_symbol_address",
        lambda address, _layout: ("slot", address),
    )
    assert navigation._address_from_symbol(pointer_value, mpu_layout) == (
        "slot",
        0x2000,
    )

    untyped = types.SimpleNamespace(type=types.SimpleNamespace(name="weird"))
    assert navigation._address_from_symbol(untyped, layout) is None

    unrelated_code = _StructValue(_GdbType(3))
    assert navigation._address_from_symbol(unrelated_code, layout) is None

    class _BrokenTarget:
        name = None
        code = _FakeGdbTypes.TYPE_CODE_PTR

        def strip_typedefs(self):
            return self

        def unqualified(self):
            return self

        def target(self):
            raise TypeError("unreadable pointer target")

    assert (
        navigation._address_from_symbol(_StructValue(_BrokenTarget()), layout) is None
    )


def test_iter_queue_items_rejects_zero_sizes_and_degenerate_spans(monkeypatch):
    """An empty queue and a non-positive span yield no items."""
    layout = build_layout(FreeRtosConfig(queue_support=True), (11, 1, 0))
    values = {
        "head": 0x2000,
        "tail": 0x2010,
        "read_from": 0x2000,
        "length": 1,
        "count": 1,
        "item_size": 0,
    }
    monkeypatch.setattr(
        navigation, "read_field", lambda _value, _sl, field: values.get(field)
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    assert list(navigation.iter_queue_items(object(), layout)) == []

    values.update(item_size=4, tail=0x2000)
    assert list(navigation.iter_queue_items(object(), layout)) == []
