"""Unit tests for the queue-family (queue / semaphore / mutex) model.

Classification, discovery refinement, table/detail rendering and the
consistency checks are driven through module-level helpers (``read_path``,
``read_int``, ...) so every GDB entry point stays monkeypatchable outside a
GDB session, following the pattern of ``test_discovery.py``.
"""

from __future__ import annotations

import types
from dataclasses import replace

import pytest

import freertos.adapter as adapter_module
import freertos.diagnostics as diagnostics
import freertos.navigation as navigation
import freertos.objects as objects_module
import freertos.symbol_channel as symbol_channel
import freertos.views as details_module
from core.formatting import SourceLoc
from core.gdb_bridge import TARGET_ACCESS_ERRORS
from core.presentation import Cell
from freertos.adapter import (
    FreeRtosAdapter,
    FreeRtosQueueObject,
    FreeRtosTask,
    FreeRtosTimerObject,
)
from freertos.layout import (
    FreeRtosConfig,
    build_layout,
)
from freertos.objects import (
    EventWaiter,
    FreeRtosEventGroupObject,
    FreeRtosStreamBufferObject,
)


class _FakeValue:
    """Minimal gdb.Value stand-in for symbol-channel tests."""

    def __init__(self, type_name: str, address: int, value: int):
        self.type = types.SimpleNamespace(name=type_name)
        self.address = address
        self.value = value

    def __int__(self) -> int:
        return self.value


def _patch_reads(monkeypatch, module, paths: dict, read_int=None):
    """Wire *module*'s read_path/read_field against a path -> value dict.

    ``paths`` keys are raw member-path tuples (``("uxLength",)``).  The
    ``read_field`` mock resolves the logical name through the layout's
    field path so both read styles hit the same data.
    """
    if hasattr(module, "read_path"):
        monkeypatch.setattr(module, "read_path", lambda _value, path: paths.get(path))

    def fake_read_field(_value, struct_layout, field):
        f = struct_layout.fields.get(field)
        return paths.get(f.path) if f is not None else None

    if hasattr(module, "read_field"):
        monkeypatch.setattr(module, "read_field", fake_read_field)
    monkeypatch.setattr(
        module, "read_int", (lambda value: value) if read_int is None else read_int
    )


# ---------------------------------------------------------------------------
# classify_queue
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected_kind", "recursive", "is_set"),
    [
        (0, "queue", False, False),  # BASE
        (1, "mutex", False, False),  # MUTEX
        (2, "semaphore", False, False),  # COUNTING_SEMAPHORE
        (3, "semaphore", False, False),  # BINARY_SEMAPHORE
        (4, "mutex", True, False),  # RECURSIVE_MUTEX
        (5, "queue", False, True),  # SET
    ],
)
def test_classify_queue_with_trace_facility_covers_six_type_codes(
    monkeypatch, code, expected_kind, recursive, is_set
):
    """ucQueueType is definitive when configUSE_TRACE_FACILITY is on."""
    layout = build_layout(FreeRtosConfig(trace_facility=True))
    monkeypatch.setattr(
        navigation, "read_field", lambda _v, _sl, field: code if field == "type" else 0
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    result = navigation.classify_queue(object(), layout)

    assert result is not None
    assert result.kind == expected_kind
    assert result.type_code == code
    assert result.inferred is False
    assert result.recursive is recursive
    assert result.is_set is is_set


def test_classify_queue_without_trace_facility_infers_three_kinds(monkeypatch):
    """Without ucQueueType the pcHead/itemSize chain discriminates the family."""
    layout = build_layout(FreeRtosConfig(trace_facility=False))
    cases = [
        # pcHead == NULL marks a mutex (queueQUEUE_IS_MUTEX).
        ({("pcHead",): 0}, "mutex"),
        # Semaphores carry no storage; pcHead is the object address.
        ({("pcHead",): 0x2000, ("uxItemSize",): 0}, "semaphore"),
        # Anything else is a data queue.
        ({("pcHead",): 0x2000, ("uxItemSize",): 4}, "queue"),
    ]
    for paths, expected in cases:
        _patch_reads(monkeypatch, navigation, paths)
        result = navigation.classify_queue(object(), layout)
        assert result is not None
        assert result.kind == expected
        assert result.type_code is None
        assert result.inferred is True
        assert result.recursive is None
        assert result.is_set is None


def test_classify_queue_treats_unreadable_pc_head_as_mutex(monkeypatch):
    """An unreadable pcHead cannot prove a data queue or a semaphore.

    The discrimination chain terminates on the mutex alternative -- NULL is
    the mutex marker itself (queue.h) and ucQueueType is absent here -- so
    the classification stays decidable rather than unknown.
    """
    layout = build_layout(FreeRtosConfig(trace_facility=True))
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _v, _sl, _field: None,  # ucQueueType and pcHead both unreadable
    )

    result = navigation.classify_queue(object(), layout)

    assert result is not None
    assert result.kind == "mutex"
    assert result.inferred is True


# ---------------------------------------------------------------------------
# discovery refinement and shared waiter scan
# ---------------------------------------------------------------------------


def _wire_discovery_channels(monkeypatch, **channels):
    """Patch each channel; bare lists are wrapped as one-shot iterators."""
    owners = {
        "mpu": (navigation, "iter_mpu_pool_objects"),
        "registry": (navigation, "iter_registry_entries"),
        "active": (navigation, "iter_active_timer_hosts"),
        "symbol": (symbol_channel, "iter_static_symbol_objects"),
        "waiter": (navigation, "iter_waiter_hosts"),
    }

    def empty(_layout):
        return iter(())

    for key, (module, attribute) in owners.items():
        value = channels.get(key)
        if value is None:
            monkeypatch.setattr(module, attribute, empty)
        elif callable(value):
            monkeypatch.setattr(module, attribute, value)
        else:
            monkeypatch.setattr(
                module, attribute, lambda _layout, value=value: iter(value)
            )


def _refine_with_type_code(monkeypatch, code: int):
    """Make classification definitive via a fake ucQueueType read."""
    layout = build_layout(FreeRtosConfig(trace_facility=True))
    monkeypatch.setattr(navigation, "_queue_value", lambda _address, _l: object())
    monkeypatch.setattr(
        navigation, "read_field", lambda _v, _sl, field: code if field == "type" else 0
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    return layout


def test_discover_refines_registry_queue_into_mutex(monkeypatch):
    """A registry slot whose Queue_t is really a mutex lands in frt mutexes.

    Registry handles are type-erased QueueHandle_t, so the slot starts as
    kind=queue with inferred_kind=True; the refinement must both change the
    kind and clear the inferred flag (ucQueueType is definitive).
    """
    registry_obj = navigation.DiscoveredObject(
        kind="queue",
        address=0x2000,
        name="gdr_mutex",
        source="registry",
        inferred_kind=True,
    )
    _wire_discovery_channels(monkeypatch, registry=[registry_obj])
    layout = _refine_with_type_code(monkeypatch, code=1)

    mutexes = navigation.discover("mutex", layout)
    assert len(mutexes) == 1
    assert mutexes[0].name == "gdr_mutex"
    assert mutexes[0].kind == "mutex"
    assert mutexes[0].inferred_kind is False
    assert navigation.discover("queue", layout) == []


def test_discover_dedups_queue_family_across_kinds(monkeypatch):
    """The same address found by registry and symbol channels counts once.

    Before refinement the registry slot (kind=queue) and the
    SemaphoreHandle_t symbol (kind=semaphore) described the *same* mutex,
    so a naive per-kind dedup double-counted it; the cross-family dedup
    keeps the earlier channel's name and the refined kind.
    """
    registry_obj = navigation.DiscoveredObject(
        kind="queue",
        address=0x2000,
        name="gdr_mutex",
        source="registry",
        inferred_kind=True,
    )
    symbol_obj = navigation.DiscoveredObject(
        kind="semaphore",
        address=0x2000,
        name="gdr_mutex",
        source="symbol",
    )
    _wire_discovery_channels(monkeypatch, registry=[registry_obj], symbol=[symbol_obj])
    layout = _refine_with_type_code(monkeypatch, code=1)

    found = navigation.discover("mutex", layout)
    assert len(found) == 1
    assert found[0].source == "registry"
    assert navigation.discover("queue", layout) == []
    assert navigation.discover("semaphore", layout) == []

    groups = navigation.discover_all(layout)
    family_total = sum(
        len(groups.get(kind, [])) for kind in ("queue", "semaphore", "mutex")
    )
    assert family_total == 1


def test_discover_all_scans_waiter_channel_once(monkeypatch):
    """frt objects must not re-walk task lists once per kind."""
    layout = build_layout(FreeRtosConfig(trace_facility=True))
    calls = {"count": 0}

    def counting_waiter(_layout):
        calls["count"] += 1
        return iter(())

    _wire_discovery_channels(monkeypatch, waiter=counting_waiter)
    monkeypatch.setattr(navigation, "_queue_value", lambda _a, _l: object())
    monkeypatch.setattr(adapter_module, "_kind_enabled", lambda _kind, _layout: True)
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter(())
    )

    adapter_module.FreeRtosAdapter(layout).object_summary_rows()

    assert calls["count"] == 1


def test_resolve_object_prefers_name_over_decimal_address(monkeypatch):
    """A numeric object name resolves as a symbol before digits are an address."""
    layout = build_layout(FreeRtosConfig())
    by_name = {
        "42": _FakeValue("QueueHandle_t", 0x2000, 0x20002000),
    }
    monkeypatch.setattr(navigation, "lookup_symbol", by_name.get)

    named = navigation.resolve_object("queue", "42", layout)
    assert named is not None
    assert named.name == "42"
    assert named.address == 0x20002000
    assert named.source == "user"

    # The lookup failing (or the number not being a symbol) falls back to a
    # plain decimal address.
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    decimal = navigation.resolve_object("queue", "536874000", layout)
    assert decimal is not None
    assert decimal.address == 536874000
    assert decimal.name is None


# ---------------------------------------------------------------------------
# value_to_queue_object: mutex-only decoding of the xSemaphore arm
# ---------------------------------------------------------------------------


def test_value_to_queue_object_decodes_mutex_semaphore_arm(monkeypatch):
    """Only a mutex may decode u.xSemaphore; holders and recursion land in the
    model while the queue arm stays untouched."""
    layout = build_layout(FreeRtosConfig(trace_facility=True), (10, 3, 1))
    found = navigation.DiscoveredObject(
        kind="mutex", address=0x2000, name="gdr_mutex", source="registry"
    )
    paths = {
        ("uxLength",): 1,
        ("uxMessagesWaiting",): 0,
        ("uxItemSize",): 0,
        ("ucQueueType",): 1,
        ("cRxLock",): -1,
        ("cTxLock",): -1,
        ("u", "xSemaphore", "xMutexHolder"): 0x3000,
        ("u", "xSemaphore", "uxRecursiveCallCount"): 2,
    }
    _patch_reads(monkeypatch, adapter_module, paths)
    monkeypatch.setattr(adapter_module, "task_name_at", lambda _address, _l: "main")

    obj = adapter_module.value_to_queue_object(object(), found, layout)

    assert obj.kind == "mutex"
    assert obj.holder_address == 0x3000
    assert obj.holder == "main"
    assert obj.recursive_count == 2
    assert obj.type_code == 1
    assert obj.free == 1  # length 1 - count 0


def test_semaphore_detail_never_reads_semaphore_union_arm(monkeypatch):
    """Semaphore rendering never decodes the u.xSemaphore union arm.

    A semaphore's ``u`` member is QueuePointers_t (pcTail/pcReadFrom); read
    as SemaphoreData_t it would fabricate a holder whose address happens to
    be the object itself and a huge recursive count.  The u.xSemaphore paths
    are seeded with sentinels so any wrong read shows up in the rendered
    text and in the recorded read paths.
    """
    layout = build_layout(FreeRtosConfig(trace_facility=True), (10, 3, 1))
    found = navigation.DiscoveredObject(
        kind="semaphore", address=0x2000, name="gdr_semaphore", source="registry"
    )
    paths = {
        ("uxLength",): 3,
        ("uxMessagesWaiting",): 0,
        ("uxItemSize",): 0,
        ("ucQueueType",): 2,
        ("cRxLock",): -1,
        ("cTxLock",): -1,
        ("pcHead",): 0x2000,
        # Seeds that would expose a wrongful xSemaphore read as a holder.
        ("u", "xSemaphore", "xMutexHolder"): 0xDEADBEEF,
        ("u", "xSemaphore", "uxRecursiveCallCount"): 0xDEADBEEF,
    }
    recorded: list[str] = []

    def spy_read_field(_value, struct_layout, field):
        recorded.append(field)
        f = struct_layout.fields.get(field)
        return paths.get(f.path) if f is not None else None

    for module in (adapter_module, details_module, diagnostics):
        if hasattr(module, "read_field"):
            monkeypatch.setattr(module, "read_field", spy_read_field)
        monkeypatch.setattr(module, "read_int", lambda value: value)
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda _name: None
    )  # scheduler state unknown outside GDB
    monkeypatch.setattr(
        adapter_module, "task_name_at", lambda address, _l: f"0x{address:x}"
    )

    obj = adapter_module.value_to_queue_object(object(), found, layout)
    pairs = details_module.semaphore_detail(obj, object(), layout)

    keys = {key for key, _value in pairs}
    assert "Owner" not in keys
    assert "RecursiveCallCount" not in keys
    text = "\n".join(f"{key}: {value}" for key, value in pairs).lower()
    assert "deadbeef" not in text
    # The pipeline must never have touched the xSemaphore union arm at all:
    # the mutex-only fields are decoded strictly for mutexes (queue.c).
    assert "mutex_holder" not in recorded
    assert "recursive_count" not in recorded


# ---------------------------------------------------------------------------
# FIFO item dump
# ---------------------------------------------------------------------------


def test_queue_items_follow_fifo_order_and_wrap(monkeypatch):
    """The Item[i] dump starts past pcReadFrom and wraps.

    pcReadFrom marks the last *consumed* item, so with it on the last slot of
    a 4-slot queue the next unread item sits at pcHead (wraparound at
    pcTail with the kernel's >= comparison).
    """
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    head, tail = 0x2000, 0x2010  # uxLength=4, uxItemSize=4
    paths = {
        ("pcHead",): head,
        ("u", "xQueue", "pcTail"): tail,
        ("u", "xQueue", "pcReadFrom"): tail - 4,  # last slot
        ("uxLength",): 4,
        ("uxMessagesWaiting",): 3,
        ("uxItemSize",): 4,
    }
    _patch_reads(monkeypatch, navigation, paths)
    read_sites: list[int] = []

    def read_bytes(address, size):
        read_sites.append(address)
        return bytes([address & 0xFF] * size)

    monkeypatch.setattr(navigation, "read_bytes", read_bytes)

    items = list(navigation.iter_queue_items(object(), layout))

    assert [address for _index, address, _payload in items] == [0x2000, 0x2004, 0x2008]
    assert read_sites == [0x2000, 0x2004, 0x2008]


def test_queue_item_only_reports_address_without_reading_payload(monkeypatch):
    """Payload bytes belong to the memory viewer, not command output."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    paths = {
        ("pcHead",): 0x2000,
        ("u", "xQueue", "pcTail"): 0x2080,
        ("u", "xQueue", "pcReadFrom"): 0x2000,  # single-slot queue reset state
        ("pcWriteTo",): 0x2000,
        ("uxLength",): 1,
        ("uxMessagesWaiting",): 1,
        ("uxItemSize",): 128,
    }
    _patch_reads(monkeypatch, navigation, paths)
    _patch_reads(monkeypatch, diagnostics, paths)

    def unexpected_payload_read(*_args):
        raise AssertionError("queue presentation must not read payload bytes")

    monkeypatch.setattr(navigation, "read_bytes", unexpected_payload_read)
    obj = FreeRtosQueueObject(
        name="big",
        address=0x2000,
        kind="queue",
        type_code=0,
        count=1,
        length=1,
        item_size=128,
        free=0,
    )

    pairs = details_module.queue_detail(obj, object(), layout)
    item = next((value for key, value in pairs if key.startswith("Item[")), None)

    assert item == "0x00002000"


# ---------------------------------------------------------------------------
# consistency checks
# ---------------------------------------------------------------------------


L = ("uxLength",)
W = ("uxMessagesWaiting",)
ITEM = ("uxItemSize",)
H = ("pcHead",)
TAIL = ("u", "xQueue", "pcTail")
READ = ("u", "xQueue", "pcReadFrom")
WRITE = ("pcWriteTo",)
HOLDER = ("u", "xSemaphore", "xMutexHolder")


@pytest.mark.parametrize(
    ("kind", "obj_address", "paths", "check", "expect_ok"),
    [
        (  # Count: queued <= length
            "queue",
            0x2000,
            {L: 4, W: 2, ITEM: 4, H: 0x2000},
            "Count",
            True,
        ),
        (
            "queue",
            0x2000,
            {L: 4, W: 5, ITEM: 4, H: 0x2000},
            "Count",
            False,
        ),
        (  # Storage: pcTail - pcHead == uxLength * uxItemSize
            "queue",
            0x2000,
            {L: 2, W: 0, ITEM: 4, H: 0x2000, WRITE: 0x2004, TAIL: 0x2008, READ: 0x2004},
            "Storage",
            True,
        ),
        (
            "queue",
            0x2000,
            {L: 2, W: 0, ITEM: 4, H: 0x2000, WRITE: 0x2004, TAIL: 0x2010, READ: 0x2004},
            "Storage",
            False,
        ),
        (  # WritePtr: pcHead <= pcWriteTo < pcTail
            "queue",
            0x2000,
            {L: 2, W: 0, ITEM: 4, H: 0x2000, WRITE: 0x2004, TAIL: 0x2008, READ: 0x2004},
            "WritePtr",
            True,
        ),
        (
            "queue",
            0x2000,
            {L: 2, W: 0, ITEM: 4, H: 0x2000, WRITE: 0x2008, TAIL: 0x2008, READ: 0x2004},
            "WritePtr",
            False,
        ),
        (  # ReadPtr: pcHead <= pcReadFrom < pcTail
            "queue",
            0x2000,
            {L: 2, W: 0, ITEM: 4, H: 0x2000, WRITE: 0x2004, TAIL: 0x2008, READ: 0x2004},
            "ReadPtr",
            True,
        ),
        (
            "queue",
            0x2000,
            {L: 4, W: 0, ITEM: 4, H: 0x2000, WRITE: 0x2000, TAIL: 0x2010, READ: 0x2010},
            "ReadPtr",
            False,
        ),
        (  # MutexAccounting: count + (holder != NULL) == 1
            "mutex",
            0x2000,
            {L: 1, W: 0, ITEM: 0, H: 0, HOLDER: 0x3000},  # held
            "MutexAccounting",
            True,
        ),
        (
            "mutex",
            0x2000,
            {L: 1, W: 0, ITEM: 0, H: 0, HOLDER: 0},  # free -> count must be 1
            "MutexAccounting",
            False,
        ),
        (  # SemaphoreSelfHead: pcHead == object address, item size 0
            "semaphore",
            0x2000,
            {L: 3, W: 0, ITEM: 0, H: 0x2000},
            "SemaphoreSelfHead",
            True,
        ),
        (
            "semaphore",
            0x2000,
            {L: 3, W: 0, ITEM: 0, H: 0x3000},
            "SemaphoreSelfHead",
            False,
        ),
        (
            "semaphore",
            0x2000,
            {L: 3, W: 0, ITEM: 4, H: 0x2000},
            "SemaphoreSelfHead",
            False,
        ),
    ],
)
def test_queue_checks_pass_and_fail(
    monkeypatch, kind, obj_address, paths, check, expect_ok
):
    """Each consistency check has one passing and one failing case."""
    _patch_reads(monkeypatch, diagnostics, paths)
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: obj_address)
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda _name: None
    )  # scheduler state unknown outside GDB

    results = dict(
        diagnostics.queue_checks(object(), kind, build_layout(FreeRtosConfig()))
    )

    assert check in results
    if expect_ok:
        assert results[check] == "ok", results
    else:
        assert results[check].startswith("fail:"), results


def test_queue_checks_skip_pointer_bounds_for_mutex_and_semaphore(monkeypatch):
    """The pointer invariants only exist for real data queues.

    Applying them to a mutex (pcWriteTo keeps its reset value behind a NULL
    pcHead) or a semaphore (pcReadFrom == pcTail == pcHead) would fabricate
    failures that look like target corruption; they must be stated as
    skipped instead.
    """
    _patch_reads(
        monkeypatch,
        diagnostics,
        {L: 1, W: 1, ITEM: 0, H: 0, HOLDER: 0},  # free mutex: count 1, no holder
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda _name: None
    )  # scheduler state unknown outside GDB
    mutex_results = dict(
        diagnostics.queue_checks(object(), "mutex", build_layout(FreeRtosConfig()))
    )
    for name in ("Storage", "WritePtr", "ReadPtr"):
        assert mutex_results[name].startswith("skipped: not a data queue"), (
            mutex_results
        )
    assert mutex_results["MutexAccounting"] == "ok"

    _patch_reads(
        monkeypatch,
        diagnostics,
        {L: 3, W: 0, ITEM: 0, H: 0x2000},
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    sem_results = dict(
        diagnostics.queue_checks(object(), "semaphore", build_layout(FreeRtosConfig()))
    )
    # pcReadFrom == pcTail would make ReadPtr permanently fail; it is skipped.
    assert sem_results["ReadPtr"].startswith("skipped: not a data queue"), sem_results
    assert sem_results["SemaphoreSelfHead"] == "ok"
    assert sem_results["MutexAccounting"].startswith("skipped: not a mutex")


RX = ("cRxLock",)
TX = ("cTxLock",)


@pytest.mark.parametrize(
    ("paths", "expect_ok"),
    [
        ({RX: -1, TX: -1}, True),  # queueUNLOCKED on both ends
        ({RX: 255, TX: 255}, True),  # int8_t -1 read back unsigned
        ({RX: 1, TX: 0}, False),  # stale locks while the scheduler runs
        ({RX: 2, TX: 3}, False),
    ],
)
def test_queue_lock_check_flags_stale_lock_counts(monkeypatch, paths, expect_ok):
    """A non-queueUNLOCKED lock with the scheduler running is stale."""
    _patch_reads(
        monkeypatch,
        diagnostics,
        {L: 2, W: 0, ITEM: 4, H: 0x2000, **paths},
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda _name: None
    )  # scheduler state unknown outside GDB

    results = dict(
        diagnostics.queue_checks(object(), "queue", build_layout(FreeRtosConfig()))
    )

    if expect_ok:
        assert results["QueueLock"] == "ok", results
    else:
        assert results["QueueLock"].startswith("fail:"), results
        assert "rx=" in results["QueueLock"] and "tx=" in results["QueueLock"]


def test_queue_lock_is_ok_while_scheduler_suspended(monkeypatch):
    """Non-(-1) locks are the normal state while the scheduler is suspended."""
    _patch_reads(
        monkeypatch,
        diagnostics,
        {L: 2, W: 0, ITEM: 4, H: 0x2000, RX: 1, TX: 0},
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(diagnostics, "lookup_symbol", lambda _name: 1)

    results = dict(
        diagnostics.queue_checks(object(), "queue", build_layout(FreeRtosConfig()))
    )

    assert results["QueueLock"] == "ok", results


def test_queue_lock_skips_when_unreadable(monkeypatch):
    """Unreadable lock counters degrade to skipped, not a failure."""
    _patch_reads(
        monkeypatch,
        diagnostics,
        {L: 2, W: 0, ITEM: 4, H: 0x2000, RX: None, TX: None},
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda _name: None
    )  # scheduler state unknown outside GDB

    results = dict(
        diagnostics.queue_checks(object(), "queue", build_layout(FreeRtosConfig()))
    )

    assert results["QueueLock"] == "skipped: unreadable", results


# ---------------------------------------------------------------------------
# shared cells
# ---------------------------------------------------------------------------


def test_waiter_summary_keeps_the_count_first():
    """count@names: truncation drops names, never the diagnostic count."""
    assert details_module.waiter_summary(None) == "N/A"
    assert details_module.waiter_summary([]) == "0"
    assert details_module.waiter_summary(["gdr_qsend"]) == "1@gdr_qsend"
    assert details_module.waiter_summary(["a", "b"]) == "2@a,b"


def test_locks_cell_renders_unlocked_dash_and_counts():
    """queueUNLOCKED (-1, or 255 read unsigned) is '-'; other values count."""
    assert details_module.locks_cell(-1, -1) == "-"
    assert details_module.locks_cell(2, 5) == "rx=2 tx=5"
    assert details_module.locks_cell(None, -1) == "N/A"
    assert adapter_module._normalize_lock(-1) == -1
    assert adapter_module._normalize_lock(255) == -1
    assert adapter_module._normalize_lock(3) == 3


def test_held_cell_reflects_the_taken_count():
    """A mutex is held when its count is 0; the holder pointer may lag a
    pre-scheduler take, so the count is the objective state."""
    assert details_module.held_cell(FreeRtosQueueObject(count=0)) == "yes"
    assert details_module.held_cell(FreeRtosQueueObject(count=1)) == "no"
    assert details_module.held_cell(FreeRtosQueueObject(count=None)) == "N/A"


# ---------------------------------------------------------------------------
# converter edge branches and detail routing
# ---------------------------------------------------------------------------


def test_value_to_queue_object_with_unreadable_value_keeps_found_fields():
    """A cast failure must not fabricate scalars: the model carries the
    discovery provenance only."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    found = navigation.DiscoveredObject(
        kind="semaphore", address=0x2000, name="gdr_semaphore", source="registry"
    )

    obj = adapter_module.value_to_queue_object(None, found, layout)

    assert obj.name == "gdr_semaphore"
    assert obj.address == 0x2000
    assert obj.kind == "semaphore"
    assert obj.source == "registry"
    assert obj.length is None
    assert obj.count is None
    assert obj.free is None


def test_value_to_queue_object_inferred_config_leaves_type_code_none(monkeypatch):
    """Without the trace facility or queue sets neither optional field reads."""
    layout = build_layout(
        FreeRtosConfig(trace_facility=False, queue_sets=False), (10, 3, 1)
    )
    found = navigation.DiscoveredObject(
        kind="queue",
        address=0x2000,
        name="gdr_queue",
        source="registry",
        inferred_kind=True,
    )
    _patch_reads(
        monkeypatch,
        adapter_module,
        {
            ("uxLength",): 4,
            ("uxMessagesWaiting",): 2,
            ("uxItemSize",): 4,
            ("cRxLock",): -1,
            ("cTxLock",): -1,
        },
    )

    obj = adapter_module.value_to_queue_object(object(), found, layout)

    assert obj.free == 2
    assert obj.type_code is None
    assert obj.set_container is None
    assert obj.holder is None
    assert obj.recursive_count is None


def test_waiter_names_reads_task_names_from_wait_list(monkeypatch):
    """Send/receive wait lists are walked like scheduler lists for names."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    value, head = object(), object()
    task_a, task_b = object(), object()
    monkeypatch.setattr(
        adapter_module,
        "read_field",
        lambda _v, _sl, f: head if f == "recv_waiters" else _v if f == "name" else None,
    )
    monkeypatch.setattr(
        adapter_module, "_iter_list", lambda _head, _l: iter([task_a, task_b])
    )
    names_by_id = {id(task_a): "gdr_qrecv", id(task_b): ""}
    monkeypatch.setattr(
        adapter_module, "read_cstring", lambda v: names_by_id.get(id(v)) or "-"
    )

    names = adapter_module.waiter_names(value, layout, "receive")
    send = adapter_module.waiter_names(value, layout, "send")

    assert names == ["gdr_qrecv", "-"]
    assert send is None  # unreadable head


def test_object_detail_routes_queue_family_kinds(monkeypatch):
    """frt queue/semaphore/mutex each reach their own detail builder."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    adapter = adapter_module.FreeRtosAdapter(layout)
    found = navigation.DiscoveredObject(
        kind="queue", address=0x2000, name="gdr_queue", source="registry"
    )

    def fake_find_named_object(kind, name):
        if name == "no_such_queue":
            return None, None
        # Reason: the real lookup returns an object of the resolved kind, and
        # object_detail refuses to render a mismatched kind, so the stub must
        # mirror that instead of always claiming "queue".
        return replace(found, kind=kind), object()

    monkeypatch.setattr(adapter, "_find_named_object", fake_find_named_object)
    monkeypatch.setattr(
        adapter_module,
        "value_to_queue_object",
        lambda _v, found_obj, _l: adapter_module.FreeRtosQueueObject(
            name=found_obj.name
        ),
    )
    monkeypatch.setattr(
        adapter_module,
        "queue_detail",
        lambda _o, _v, _l: [("Name", _o.name), ("Items", "0")],
    )
    monkeypatch.setattr(
        adapter_module, "semaphore_detail", lambda _o, _v, _l: [("Count", "0")]
    )
    monkeypatch.setattr(
        adapter_module, "mutex_detail", lambda _o, _v, _l: [("Owner", "main")]
    )
    monkeypatch.setattr(
        adapter_module,
        "value_to_stream_buffer_object",
        lambda _v, found_obj, _l: FreeRtosStreamBufferObject(name=found_obj.name),
    )
    monkeypatch.setattr(
        adapter_module,
        "stream_buffer_detail",
        lambda _o, _v, _l: [("Capacity", "31")],
    )

    queue_pairs = adapter.object_detail("queue", "gdr_queue")
    sem_pairs = adapter.object_detail("semaphore", "gdr_semaphore")
    mtx_pairs = adapter.object_detail("mutex", "gdr_mutex")
    missing = adapter.object_detail("queue", "no_such_queue")

    assert queue_pairs.pairs == [("Name", "gdr_queue"), ("Items", "0")]
    assert sem_pairs.pairs == [("Count", "0")]
    assert mtx_pairs.pairs == [("Owner", "main")]
    assert missing.found is False
    # Event groups and stream buffers reach their own detail builders now;
    # only an unknown kind degrades to the not-enumerable None.
    eg_pairs = adapter.object_detail("eventgroup", "gdr_evw")
    assert eg_pairs is not None
    assert eg_pairs.pairs[0] == ("Name", "gdr_queue")
    sb_pairs = adapter.object_detail("streambuffer", "gdr_sb")
    assert sb_pairs is not None
    assert sb_pairs.pairs == [("Capacity", "31")]
    assert adapter.object_detail("bogus", "x") is None


def test_check_streambuffer_command_routes_alias_to_native_verdict(monkeypatch):
    """The command route and diagnostics collector share the stream-buffer scope."""
    from freertos import commands

    selected = FreeRtosAdapter(build_layout(FreeRtosConfig(stream_buffers=True)))
    found = navigation.DiscoveredObject("streambuffer", 0x2000, "sb0", "symbol")
    monkeypatch.setattr(diagnostics, "active", lambda: selected)
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [found])
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        diagnostics, "streambuffer_checks", lambda *_args: [("BoundsCheck", "ok")]
    )
    monkeypatch.setattr(diagnostics, "info", lambda _message: None)
    rows = []
    monkeypatch.setattr(
        diagnostics, "print_table", lambda value, _headers: rows.extend(value)
    )

    commands._RUNTIME.invoke("check sb sb0")

    assert rows == [["sb0@0x2000", "BoundsCheck", "ok", "-"]]


def test_find_named_object_falls_back_to_resolve_object(monkeypatch):
    """Name match first, then the explicit resolve fallback; neither -> None."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    adapter = adapter_module.FreeRtosAdapter(layout)
    resolved = navigation.DiscoveredObject(
        kind="mutex", address=0x6000, name=None, source="user"
    )
    monkeypatch.setattr(adapter_module, "discover", lambda _k, _l: [])
    monkeypatch.setattr(adapter_module, "resolve_object", lambda _k, _n, _l: resolved)
    monkeypatch.setattr(adapter_module, "_cast_object", lambda _a, _k, _l: object())

    found, value = adapter._find_named_object("mutex", "0x6000")
    assert found is resolved
    assert value is not None

    monkeypatch.setattr(adapter_module, "resolve_object", lambda _k, _n, _l: None)
    assert adapter._find_named_object("mutex", "nope") == (None, None)


def test_kind_enabled_uses_config_capabilities():
    """timer/eventgroup/streambuffer gates follow their config probes."""
    layout = build_layout(
        FreeRtosConfig(timers=True, event_groups=True, stream_buffers=True)
    )
    assert adapter_module._kind_enabled("task", layout) is True
    assert adapter_module._kind_enabled("timer", layout) is True
    assert adapter_module._kind_enabled("eventgroup", layout) is True
    assert adapter_module._kind_enabled("streambuffer", layout) is True


def test_queue_table_reports_inferred_kind_message():
    """The trace-off build says why the Type cells carry '?'."""
    layout = build_layout(FreeRtosConfig(trace_facility=False), (10, 3, 1))
    table = adapter_module.FreeRtosAdapter(layout)._queue_table([])

    assert any("configUSE_TRACE_FACILITY" in message for message in table.messages)


def test_queue_type_label_marks_inferred_kinds():
    from freertos.layout import queue_type_label

    assert queue_type_label("mutex", 1, False) == "mutex"
    assert queue_type_label("mutex", 4, False) == "recursive-mutex"
    assert queue_type_label("queue", 5, False) == "queue-set"
    assert queue_type_label("semaphore", 2, False) == "counting-sem"
    # No trace facility: only the family name with the inference marker.
    assert queue_type_label("mutex", None, True) == "mutex?"
    assert queue_type_label("semaphore", None, True) == "semaphore?"
    assert queue_type_label("queue", None, True) == "queue?"


def test_checks_pairs_summarises_a_healthy_object():
    """All-ok checks collapse to one verdict row with no problem rows."""
    pairs = details_module.checks_pairs(
        [("Count", "ok"), ("Storage", "ok"), ("WritePtr", "ok")]
    )

    assert pairs == []


def test_checks_pairs_counts_inapplicable_checks_without_naming_them():
    """Structural skips stay counted so 'not checked' is never read as 'ok'."""
    pairs = details_module.checks_pairs(
        [
            ("Count", "ok"),
            ("Storage", "skipped: not a data queue"),
            ("WritePtr", "skipped: not a data queue"),
        ]
    )

    assert pairs == []


def test_checks_pairs_promotes_failures_to_their_own_row():
    """A failure is the actionable output, so it gets a row of its own."""
    pairs = details_module.checks_pairs(
        [
            ("Count", "ok"),
            ("MutexAccounting", "fail: 0 + holder(False) != 1 accounting"),
            ("SemaphoreSelfHead", "skipped: not a semaphore"),
        ]
    )

    assert pairs == [
        ("Check[MutexAccounting]", "fail: 0 + holder(False) != 1 accounting"),
    ]


def test_checks_pairs_reports_unreadable_separately_from_inapplicable():
    """An unreadable field means the check could not run, not that it passed."""
    pairs = details_module.checks_pairs(
        [("Count", "skipped: unreadable"), ("Storage", "skipped: not a data queue")]
    )

    assert pairs == [
        ("Check[Count]", "skipped: unreadable"),
    ]


def test_checks_pairs_keeps_verdict_row_shape():
    """A mixed ok/fail/skipped set keeps the aggregate verdict row shape.

    The list diagnostics emit one verdict row (``Checks: <n> failed (...)`)
    plus one ``Check[<name>]`` row per failure or unreadable check; a
    structural skip (``skipped: ...`` without ``unreadable``) is only
    counted, never spelled out -- so the reader sees actionable output on
    its own rows without a wall of text.
    """
    pairs = details_module.checks_pairs(
        [
            ("ListCount", "ok"),
            ("ListIndex", "fail: pxIndex 0x4 != &xListEnd 0x8"),
            ("ListIntegrity", "skipped: traversal bound reached"),
            (
                "ListIntegrityBytes",
                "skipped: configUSE_LIST_DATA_INTEGRITY_CHECK_BYTES off",
            ),
            ("ItemOwner", "skipped: unreadable"),
        ]
    )

    assert pairs == [
        ("Check[ListIndex]", "fail: pxIndex 0x4 != &xListEnd 0x8"),
        ("Check[ListIntegrity]", "skipped: traversal bound reached"),
        ("Check[ItemOwner]", "skipped: unreadable"),
    ]


def test_object_detail_redirects_when_the_name_is_another_kind(monkeypatch):
    """`frt semaphore <a mutex>` points at the right command, not a bad table.

    The address/symbol fallback stamps the requested kind on whatever it
    resolved, so without this check the semaphore detail rendered with every
    consistency check failing.
    """
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    adapter = adapter_module.FreeRtosAdapter(layout)
    resolved = navigation.DiscoveredObject(
        kind="semaphore", address=0x2000, name="gdr_mutex", source="user"
    )
    monkeypatch.setattr(
        adapter, "_find_named_object", lambda _k, _n: (resolved, object())
    )
    monkeypatch.setattr(
        adapter_module,
        "_refine_queue_object",
        lambda obj, _l: replace(obj, kind="mutex", inferred_kind=False),
    )

    detail = adapter.object_detail("semaphore", "gdr_mutex")

    assert detail.found is False
    assert detail.message == (
        "'gdr_mutex' is a mutex, not a semaphore; try `freertos mutex gdr_mutex`"
    )


def test_object_detail_renders_an_inferred_kind_instead_of_refusing(monkeypatch):
    """Without configUSE_TRACE_FACILITY a guessed kind must not block the view.

    The pointer-chain discriminator cannot tell a binary semaphore from a
    counting one, so refusing on an inferred mismatch would hide readable
    state behind a wrong-kind error.
    """
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    adapter = adapter_module.FreeRtosAdapter(layout)
    resolved = navigation.DiscoveredObject(
        kind="semaphore", address=0x2000, name="gdr_thing", source="user"
    )
    monkeypatch.setattr(
        adapter, "_find_named_object", lambda _k, _n: (resolved, object())
    )
    monkeypatch.setattr(
        adapter_module,
        "_refine_queue_object",
        lambda obj, _l: replace(obj, kind="mutex", inferred_kind=True),
    )
    monkeypatch.setattr(
        adapter_module,
        "value_to_queue_object",
        lambda _v, found_obj, _l: adapter_module.FreeRtosQueueObject(
            name=found_obj.name
        ),
    )
    monkeypatch.setattr(
        adapter_module, "semaphore_detail", lambda _o, _v, _l: [("Count", "0")]
    )

    detail = adapter.object_detail("semaphore", "gdr_thing")

    assert detail.found is True
    assert detail.pairs == [("Count", "0")]


# Documented ``frt task <name>`` detail key order. Conditional keys appear only
# when the matching TCB member exists in DWARF.
_FULL_ORDER = [
    "Name",
    "Address",
    "Type",
    "State",
    "Priority",
    "BasePriority",
    "SP",
    "Stack",
    "StackSize",
    "Used",
    "HighWater",
    "MutexesHeld",
    "WakeTick",
    "BlockedOn",
    "Notify[0]",
    "Runtime",
    "CoreAffinity",
    "RunState",
    "PreemptionDisable",
    "CriticalNesting",
    "Errno",
    "DelayAborted",
    "StaticallyAllocated",
    "TLS",
]


def _full_layout():
    return build_layout(
        FreeRtosConfig(
            smp=True,
            number_of_cores=2,
            notifications=True,
            tls_field="xTLSBlock",
            stack_end_field="pxEndOfStack",
            task_attributes=True,
            preemption_disable=True,
            critical_nesting_in_tcb=True,
            tcb_fields=frozenset(
                {
                    "uxBasePriority",
                    "uxMutexesHeld",
                    "ulRunTimeCounter",
                    "uxCoreAffinityMask",
                    "xTaskRunState",
                    "ucStaticallyAllocated",
                    "ucDelayAborted",
                    "iTaskErrno",
                    "xPreemptionDisable",
                    "uxCriticalNesting",
                }
            ),
        ),
        (11, 1, 0),
    )


def _full_task():
    return FreeRtosTask(
        name="worker",
        address=0x2000,
        state="Blocked",
        current_priority=4,
        base_priority=3,
        top_of_stack=0x1180,
        stack_base=0x1000,
        stack_end=0x1200,
        stack_size=0x200,
        stack_used=0x80,
        high_water_mark=12,
        runtime_counter=500,
        core=None,
        core_affinity=3,
        mutexes_held=1,
        wake_tick=4242,
        notify=[(7, 1)],
        run_state=-1,
        preemption_disable=0,
        critical_nesting=0,
        errno=0,
        delay_aborted=0,
        statically_allocated=1,
        tls_present=True,
    )


def test_task_detail_follows_the_documented_key_order(monkeypatch):
    """Every available key appears exactly once, in the documented order."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: None)

    pairs = details_module.task_detail(_full_task(), _full_layout())

    assert [key for key, _value in pairs] == _FULL_ORDER


def test_task_detail_reports_runtime_percent_against_total(monkeypatch):
    """Runtime% follows Runtime and divides by ulTotalRunTime."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: 2000)
    monkeypatch.setattr(details_module, "read_int", lambda value: value)

    pairs = dict(details_module.task_detail(_full_task(), _full_layout()))
    keys = [
        key for key, _value in details_module.task_detail(_full_task(), _full_layout())
    ]

    assert pairs["Runtime%"] == "25.0%"
    assert keys.index("Runtime%") == keys.index("Runtime") + 1


def test_runtime_percent_sums_v11_array_total(monkeypatch):
    """V11 ulTotalRunTime is an array even on a uniprocessor build."""
    array_code = object()

    class _FakeType:
        code = array_code

        def strip_typedefs(self):
            return self

    class _Array:
        def __init__(self, values):
            self._values = values
            self.type = _FakeType()

        def __getitem__(self, index):
            return self._values[index]

    fake = _Array([400, 1600])
    monkeypatch.setattr(
        details_module, "gdb", type("G", (), {"TYPE_CODE_ARRAY": array_code})
    )
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: fake)
    monkeypatch.setattr(details_module, "read_int", lambda value: value)

    percent = details_module._runtime_percent(_full_task(), _full_layout())

    assert percent == "25.0%"


def _runtime_array_total(values):
    """V11 ulTotalRunTime stand-in: an array type over *values*."""
    array_code = object()

    class _FakeType:
        code = array_code

        def strip_typedefs(self):
            return self

    class _Array:
        def __init__(self, items):
            self._items = items
            self.type = _FakeType()

        def __getitem__(self, index):
            return self._items[index]

    gdb_stub = type("G", (), {"TYPE_CODE_ARRAY": array_code})
    return gdb_stub, _Array(values)


def test_runtime_percent_skips_unreadable_array_elements(monkeypatch):
    """A core whose counter is unreadable contributes nothing, not a zero."""
    gdb_stub, total = _runtime_array_total([None, 1200])
    monkeypatch.setattr(details_module, "gdb", gdb_stub)
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: total)
    monkeypatch.setattr(details_module, "read_int", lambda value: value)

    assert details_module._runtime_percent(_full_task(), _full_layout()) == "41.7%"


def test_runtime_percent_is_none_when_no_array_element_is_readable(monkeypatch):
    """Without one readable core counter the share stays unavailable."""
    gdb_stub, total = _runtime_array_total([None, None])
    monkeypatch.setattr(details_module, "gdb", gdb_stub)
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: total)
    monkeypatch.setattr(details_module, "read_int", lambda value: value)

    assert details_module._runtime_percent(_full_task(), _full_layout()) is None


def test_runtime_percent_reads_a_scalar_total_without_gdb(monkeypatch):
    """Outside GDB the array branch is unreachable and the scalar read decides."""
    _gdb_stub, total = _runtime_array_total([400, 1600])
    monkeypatch.setattr(details_module, "gdb", None)
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: total)
    monkeypatch.setattr(details_module, "read_int", lambda _value: 2000)

    assert details_module._runtime_percent(_full_task(), _full_layout()) == "25.0%"


def test_task_detail_omits_absent_members_and_never_shows_entry():
    """A minimal V10.3 config yields only unconditional keys."""
    layout = build_layout(FreeRtosConfig(notifications=False), (10, 3, 0))
    task = FreeRtosTask(name="idle", address=0x10, state="Running", is_idle=True)

    pairs = details_module.task_detail(task, layout)

    assert [key for key, _value in pairs] == [
        "Name",
        "Address",
        "Type",
        "State",
        "Priority",
        "SP",
        "Stack",
        "StackSize",
        "Used",
        "BlockedOn",
    ]
    assert dict(pairs)["Type"] == "Idle"
    assert "Entry" not in dict(pairs)


def test_task_detail_wake_tick_only_when_blocked(monkeypatch):
    """WakeTick is meaningful only while the task sits on a delayed list."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: None)
    layout = _full_layout()
    blocked = _full_task()
    ready = _full_task()
    ready.state = "Ready"

    assert "WakeTick" in dict(details_module.task_detail(blocked, layout))
    assert "WakeTick" not in dict(details_module.task_detail(ready, layout))


def test_task_detail_renders_unfilled_high_water_as_unavailable(monkeypatch):
    """A readable stack that was never watermarked reports unavailable."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: None)
    task = _full_task()
    task.high_water_mark = None

    pairs = dict(details_module.task_detail(task, _full_layout()))

    assert pairs["HighWater"] == "N/A"


def test_task_detail_reports_unreadable_optional_members_as_na(monkeypatch):
    """A present-but-unreadable member is N/A, never the string 'None'."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: None)
    task = _full_task()
    task.mutexes_held = None
    task.errno = None
    task.statically_allocated = None

    pairs = dict(details_module.task_detail(task, _full_layout()))

    assert pairs["MutexesHeld"] == "N/A"
    assert pairs["Errno"] == "N/A"
    assert pairs["StaticallyAllocated"] == "N/A"
    assert "None" not in pairs.values()


def test_task_detail_shows_high_water_without_a_known_stack_size(monkeypatch):
    """HighWater must appear whenever it was computed, size known or not.

    The default build has no pxEndOfStack, so StackSize/Used stay N/A while the
    watermark window is still scannable. ``frt tasks`` shows the HighWater
    column in exactly that configuration, so the detail view must not hide it.
    """
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: None)
    task = _full_task()
    task.stack_size = None
    task.stack_used = None
    task.high_water_mark = 105

    pairs = dict(details_module.task_detail(task, _full_layout()))

    assert pairs["StackSize"] == "N/A"
    assert pairs["HighWater"] == "105 B"


def _adapter(**overrides) -> FreeRtosAdapter:
    """Adapter over a layout whose config is the documented default plus overrides."""
    return FreeRtosAdapter(build_layout(FreeRtosConfig(**overrides), (11, 1, 0)))


def test_capabilities_declare_every_kind_and_its_columns():
    """Each kind claims the columns its table actually prints."""
    claims = _adapter(
        trace_facility=True,
        queue_registry=True,
        queue_sets=True,
        timers=True,
        event_groups=True,
        stream_buffers=True,
    ).capabilities()

    assert set(claims.kinds) == {
        "task",
        "queue",
        "semaphore",
        "mutex",
        "timer",
        "eventgroup",
        "streambuffer",
    }
    queue_columns = claims.kinds["queue"].columns
    assert "Set" in queue_columns
    assert claims.kinds["queue"].note is None
    assert claims.kinds["timer"].enumerable is True
    assert claims.kinds["streambuffer"].enumerable is True


def test_capabilities_explain_each_gated_kind_and_column():
    """A missing column or kind carries the config that would enable it."""
    claims = _adapter().capabilities()

    assert claims.kinds["timer"].enumerable is False
    assert "configUSE_TIMERS" in (claims.kinds["timer"].note or "")
    assert "configUSE_EVENT_GROUPS" in (claims.kinds["eventgroup"].note or "")
    assert "Set needs configUSE_QUEUE_SETS" in (claims.kinds["queue"].note or "")
    assert "configUSE_TRACE_FACILITY" in (claims.kinds["queue"].note or "")
    assert "configQUEUE_REGISTRY_SIZE" in (claims.kinds["queue"].note or "")
    assert "Set" not in claims.kinds["queue"].columns
    assert "wait lists" in (claims.kinds["streambuffer"].note or "")


def test_capabilities_track_the_task_columns_and_report_config_facts():
    """Task columns follow the TCB fields; extra carries the probed config."""
    claims = _adapter().capabilities()

    task_columns = claims.kinds["task"].columns
    assert task_columns[:3] == ("Name", "State", "Prio")
    assert "CPU" not in task_columns
    assert "HighWater" not in task_columns
    bounded = _adapter(stack_end_field="pxEndOfStack").capabilities()
    assert "HighWater" in bounded.kinds["task"].columns
    assert "configNUMBER_OF_CORES" in (claims.kinds["task"].note or "")
    assert claims.extra["smp"] is False
    assert claims.extra["cores"] == 1


def test_capabilities_add_the_smp_columns_on_a_multicore_build():
    """A multicore build declares CPU and its affinity without a gap note."""
    claims = _adapter(smp=True, number_of_cores=2).capabilities()

    assert "CPU" in claims.kinds["task"].columns
    assert claims.extra["smp"] is True
    assert "configNUMBER_OF_CORES" not in (claims.kinds["task"].note or "")


def test_diagnostics_report_structures_the_system_checks(monkeypatch):
    """The checks operation mirrors the verdicts ``frt system`` renders."""
    monkeypatch.setattr(
        adapter_module,
        "system_checks",
        lambda _layout: [
            ("TaskCount", "ok"),
            ("HeapCrossCheck", "fail: free list disagrees"),
        ],
    )

    findings = _adapter().diagnostics_report()

    assert [(finding.name, finding.verdict) for finding in findings] == [
        ("TaskCount", "ok"),
        ("HeapCrossCheck", "fail"),
    ]
    assert findings[1].detail == "free list disagrees"
    assert findings[0].scope == "system"


def test_diagnostics_report_degrades_to_one_skipped_finding(monkeypatch):
    """An unreadable target must not fail the operation that reports on it."""

    def explode(_layout):
        raise TARGET_ACCESS_ERRORS[0]("cannot access memory")

    monkeypatch.setattr(adapter_module, "system_checks", explode)

    findings = _adapter().diagnostics_report()

    assert len(findings) == 1
    assert findings[0].name == "SystemChecks"
    assert findings[0].verdict == "skipped"
    assert findings[0].detail


# ---------------------------------------------------------------------------
# Task column contract and runtime share
# ---------------------------------------------------------------------------


def test_task_specs_adds_each_optional_column_in_documented_order():
    """Every optional column appears when its capability and config allow it."""
    specs = details_module.task_specs(
        base_priority=True,
        stack=True,
        high_water=True,
        runtime=True,
        smp=True,
        affinity=True,
    )

    assert [spec.key for spec in specs] == [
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
    ]
    assert {spec.key: spec for spec in specs}["Affinity"].kind == "hex"


def test_task_specs_omits_disabled_optional_columns():
    """A minimal build keeps only the unconditional columns."""
    specs = details_module.task_specs(
        base_priority=False,
        stack=False,
        high_water=False,
        runtime=False,
        smp=False,
        affinity=False,
    )

    assert [spec.key for spec in specs] == ["Name", "State", "Prio", "PC", "SP", "Addr"]


def test_runtime_percent_is_none_without_a_runtime_counter():
    """A task whose runtime was never read has no share to report."""
    task = _full_task()
    task.runtime_counter = None

    assert details_module._runtime_percent(task, _full_layout()) is None


def test_runtime_percent_is_none_when_the_total_is_unreadable(monkeypatch):
    """Without a readable ulTotalRunTime the cell stays N/A, never 0.0%."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: object())
    monkeypatch.setattr(details_module, "read_int", lambda _value: None)

    assert details_module._runtime_percent(_full_task(), _full_layout()) is None


def test_runtime_percent_is_none_when_the_total_is_zero(monkeypatch):
    """A zero total precedes the first tick: dividing by it would be undefined."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: object())
    monkeypatch.setattr(details_module, "read_int", lambda _value: 0)

    assert details_module._runtime_percent(_full_task(), _full_layout()) is None


def test_task_detail_appends_consistency_checks_for_a_raw_tcb(monkeypatch):
    """With the native TCB the checks section lands after every optional row."""
    monkeypatch.setattr(details_module, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(
        diagnostics,
        "task_checks",
        lambda _value, _address, _layout: [("StateListSync", "fail: waiting list")],
    )

    pairs = details_module.task_detail(_full_task(), _full_layout(), tcb_value=object())

    assert pairs[-1] == ("Check[StateListSync]", "fail: waiting list")
    assert [key for key, _value in pairs[:-1]] == _FULL_ORDER


# ---------------------------------------------------------------------------
# queue/mutex/timer/event/stream detail builders
# ---------------------------------------------------------------------------


def _queue_object(**overrides) -> FreeRtosQueueObject:
    fields = {
        "name": "gdr_queue",
        "address": 0x2000,
        "kind": "queue",
        "type_code": 0,
        "source": "registry",
        "length": 4,
        "item_size": 4,
        "count": 1,
        "free": 3,
        "send_waiters": None,
        "recv_waiters": None,
        "rx_lock": -1,
        "tx_lock": -1,
    }
    fields.update(overrides)
    return FreeRtosQueueObject(**fields)


def _patch_checks(monkeypatch, checks: list[tuple[str, str]]):
    """Route every diagnostics ``*_checks`` entry point to one verdict list."""
    for name in ("queue_checks", "task_checks", "timer_checks", "event_checks"):
        monkeypatch.setattr(
            diagnostics, name, lambda *_args, _checks=checks, **_kwargs: list(_checks)
        )


def test_queue_detail_shows_the_queue_set_container_when_gated(monkeypatch):
    """The Set row exists only on a queue-sets build, and never invents 0."""
    monkeypatch.setattr(
        details_module, "iter_queue_items", lambda *_args, **_kwargs: ()
    )
    _patch_checks(monkeypatch, [("Length", "ok")])
    layout = build_layout(FreeRtosConfig(queue_sets=True), (10, 3, 1))

    attached = dict(
        details_module.queue_detail(
            _queue_object(set_container=0x4000), object(), layout
        )
    )
    detached = dict(
        details_module.queue_detail(_queue_object(set_container=None), object(), layout)
    )

    assert attached["Set"] == "0x00004000"
    assert detached["Set"] == "-"
    assert "Set" not in dict(
        details_module.queue_detail(
            _queue_object(), object(), build_layout(FreeRtosConfig(), (10, 3, 1))
        )
    )


def test_mutex_detail_renders_holder_priorities_and_recursion(monkeypatch):
    """A held mutex names its holder, its priorities and the nest count."""
    layout = build_layout(
        FreeRtosConfig(tcb_fields=frozenset({"uxBasePriority"})), (10, 3, 1)
    )
    priorities = {"current_priority": 7, "base_priority": 5}
    queried: list[tuple[int, str]] = []
    monkeypatch.setattr(
        details_module,
        "task_priority_at",
        lambda address, _layout, field: (
            queried.append((address, field)) or priorities[field]
        ),
    )
    _patch_checks(monkeypatch, [("LockCount", "ok")])
    obj = _queue_object(
        kind="mutex",
        type_code=1,
        count=0,
        holder="gdr_owner",
        holder_address=0x3000,
        recursive_count=2,
        recv_waiters=["gdr_waiter"],
    )

    pairs = details_module.mutex_detail(obj, object(), layout)
    cells = dict(pairs)

    assert [key for key, _value in pairs] == [
        "Name",
        "Address",
        "Type",
        "Held",
        "Owner",
        "OwnerPriority",
        "OwnerBasePriority",
        "RecursiveCallCount",
        "Waiters",
        "Locks",
        "Src",
    ]
    assert cells["Type"] == "mutex"
    assert cells["Held"] == "yes"
    assert cells["Owner"] == "gdr_owner"
    assert cells["OwnerPriority"] == "7"
    assert cells["OwnerBasePriority"] == "5"
    assert cells["RecursiveCallCount"] == "2"
    assert cells["Waiters"] == "1@gdr_waiter"
    assert cells["Locks"] == "-"
    assert queried == [(0x3000, "current_priority"), (0x3000, "base_priority")]


def test_mutex_detail_omits_the_base_priority_row_without_trace_facility(monkeypatch):
    """A TCB without uxBasePriority cannot report the holder's base priority."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    monkeypatch.setattr(
        details_module, "task_priority_at", lambda _address, _layout, _field: None
    )
    _patch_checks(monkeypatch, [("LockCount", "fail: one stale lock")])
    obj = _queue_object(kind="mutex", type_code=None, inferred_kind=True, count=1)

    pairs = details_module.mutex_detail(obj, object(), layout)
    cells = dict(pairs)

    assert "OwnerBasePriority" not in cells
    assert cells["Type"] == "mutex?"
    assert cells["Held"] == "no"
    assert cells["Owner"] == "-"
    assert cells["OwnerPriority"] == "N/A"
    assert cells["RecursiveCallCount"] == "N/A"
    assert cells["Waiters"] == "N/A"
    assert cells["Check[LockCount]"] == "fail: one stale lock"


def _timer_layout():
    return build_layout(FreeRtosConfig(timers=True), (10, 3, 1))


def _patch_timer_reads(monkeypatch, *, epoch, tick, messages, daemon_current):
    """Wire the timer detail's GDB-facing seams to fixed values."""
    monkeypatch.setattr(details_module, "system_value", lambda _key, _layout: tick)
    monkeypatch.setattr(objects_module, "timer_epoch", lambda _container: epoch)
    monkeypatch.setattr(
        objects_module, "iter_timer_commands", lambda _layout: (messages, [])
    )
    monkeypatch.setattr(
        objects_module, "daemon_is_current", lambda _layout: daemon_current
    )
    monkeypatch.setattr(objects_module, "lookup_symbol_at", lambda _addr: "gdr_cb")
    monkeypatch.setattr(objects_module, "lookup_symbol", lambda _name: None)
    _patch_checks(monkeypatch, [("StatusListSync", "ok")])


def test_timer_detail_renders_a_dormant_timer_without_stale_cells(monkeypatch):
    """A dormant timer renders N/A expiry cells instead of a stale deadline."""
    _patch_timer_reads(
        monkeypatch,
        epoch=None,
        tick=1000,
        messages=["no pending timer commands"],
        daemon_current=True,
    )
    obj = FreeRtosTimerObject(
        name="gdr_timer",
        address=0x2000,
        source="symbol",
        period=100,
        status=0x00,
        expiry=0x1111,
        callback=0x80001000,
        id=0x80002000,
        owner=None,
        container=None,
    )

    pairs = details_module.timer_detail(obj, object(), _timer_layout())
    cells = dict(pairs)

    assert [key for key, _value in pairs][:12] == [
        "Name",
        "Address",
        "State",
        "Mode",
        "Period",
        "Expiry",
        "ExpiresIn",
        "Callback",
        "ID",
        "List",
        "OwnerCheck",
        "Src",
    ]
    assert cells["State"] == "dormant"
    assert cells["Mode"] == "one-shot"
    assert cells["Period"] == "100"
    assert cells["Expiry"] == "N/A"
    assert cells["ExpiresIn"] == "N/A"
    assert cells["Callback"] == "<gdr_cb>"
    assert cells["ID"] == "0x80002000"
    assert cells["List"] == "none"
    assert cells["OwnerCheck"] == "uninitialised"
    assert cells["Commands"].startswith("the timer daemon task is the current task")
    assert "no pending timer commands" in cells["Commands"]
    assert "Check[StatusListSync]" not in cells


def test_timer_detail_computes_the_wrap_safe_overdue_epoch(monkeypatch):
    """An overflow-list item expires in the next tick epoch."""
    _patch_timer_reads(
        monkeypatch,
        epoch="overflow",
        tick=(1 << 32) - 10,
        messages=[],
        daemon_current=False,
    )
    obj = FreeRtosTimerObject(
        name="gdr_timer",
        address=0x2000,
        source="active",
        period=100,
        status=0x05,
        expiry=50,
        callback=0,
        id=0,
        owner=0x2000,
        container=0x4000,
    )

    cells = dict(details_module.timer_detail(obj, object(), _timer_layout()))

    assert cells["State"] == "active"
    assert cells["Mode"] == "auto"
    assert cells["Expiry"] == "50"
    assert cells["ExpiresIn"] == str(10 + 50)
    assert cells["Callback"] == "-"
    assert cells["ID"] == "-"
    assert cells["List"] == "overflow"
    assert cells["OwnerCheck"] == "ok"
    assert cells["Commands"] == "no pending timer commands"


def test_event_group_detail_names_each_waiter_and_static_origin(monkeypatch):
    """Each waiter renders its own row; static-ness only when the build reads it."""
    _patch_checks(monkeypatch, [("EventWaiterSatisfied", "ok")])
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    waiters = [
        EventWaiter(
            task="gdr_evw",
            raw=0x80000003,
            wants=0x3,
            wait_all=True,
            clear_on_exit=True,
            satisfied=True,
            missing=0x0,
            in_use=True,
        ),
        EventWaiter(task="-", raw=0x1, wants=0x1, in_use=True),
    ]
    obj = FreeRtosEventGroupObject(
        name="gdr_eg",
        address=0x10,
        bits=0x3,
        waiters=waiters,
        source="symbol",
        statically_allocated=False,
    )

    pairs = details_module.event_group_detail(obj, object(), layout)
    cells = dict(pairs)

    assert [key for key, _value in pairs] == [
        "Name",
        "Address",
        "Bits",
        "Waiters",
        "StaticallyAllocated",
        "Waiter[0]",
        "Waiter[1]",
        "Src",
    ]
    assert cells["Bits"] == "0x3"
    assert cells["Waiters"] == "2"
    assert cells["StaticallyAllocated"] == "no"
    assert cells["Waiter[0]"].startswith("gdr_evw wants=0x3 mode=ALL")
    assert cells["Waiter[1]"].startswith("wants=0x1 mode=ANY")


def test_event_group_detail_hides_static_origin_when_unprobed(monkeypatch):
    """A build that cannot read ucStaticallyAllocated shows no such row."""
    _patch_checks(monkeypatch, [])
    obj = FreeRtosEventGroupObject(name="gdr_eg", address=0x10, bits=None)

    pairs = details_module.event_group_detail(
        obj, object(), build_layout(FreeRtosConfig(), (10, 3, 1))
    )

    assert [key for key, _value in pairs] == [
        "Name",
        "Address",
        "Bits",
        "Waiters",
        "Src",
    ]
    assert dict(pairs)["Bits"] == "-"


def _stream_object(**overrides) -> FreeRtosStreamBufferObject:
    fields = {
        "name": "gdr_sb",
        "address": 0x2000,
        "kind": "stream",
        "flags": 0,
        "length": 32,
        "capacity": 32,
        "bytes_used": 0,
        "space": 32,
        "trigger": 1,
        "trigger_met": False,
        "recv_waiter": "gdr_recv",
        "send_waiter": None,
        "source": "symbol",
        "message_length_bytes": 4,
        "message_length_assumed": False,
    }
    fields.update(overrides)
    return FreeRtosStreamBufferObject(**fields)


def test_stream_buffer_detail_explains_a_deleted_buffer(monkeypatch):
    """A deleted buffer short-circuits before any geometry is computed."""
    monkeypatch.setattr(
        objects_module,
        "bounds_check",
        lambda *_args: (_ for _ in ()).throw(AssertionError("must not check")),
    )
    obj = _stream_object(deleted=True, length=0)

    pairs = details_module.stream_buffer_detail(
        obj, object(), build_layout(FreeRtosConfig(), (10, 3, 1))
    )
    cells = dict(pairs)

    assert [key for key, _value in pairs] == ["Name", "Address", "Type", "Note", "Src"]
    assert cells["Type"] == "deleted"
    assert "vStreamBufferDeleteStatic" in cells["Note"]


def test_stream_buffer_detail_renders_stream_geometry(monkeypatch):
    """A plain stream buffer reports its ring and no message length prefix."""
    monkeypatch.setattr(objects_module, "bounds_check", lambda *_args: "ok")
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    obj = _stream_object(trigger_met=None, send_waiter="-")

    pairs = details_module.stream_buffer_detail(obj, object(), layout)
    cells = dict(pairs)

    assert [key for key, _value in pairs] == [
        "Name",
        "Address",
        "Type",
        "Capacity",
        "Bytes",
        "Space",
        "Trigger",
        "TriggerMet",
        "NextMsg",
        "MsgLenBytes",
        "RecvWait",
        "SendWait",
        "NotificationIndex",
        "BoundsCheck",
        "Src",
    ]
    assert cells["Type"] == "stream"
    assert cells["TriggerMet"] == "N/A"
    assert cells["NextMsg"] == "N/A"
    assert cells["MsgLenBytes"] == "4"
    assert cells["RecvWait"] == "gdr_recv"
    assert cells["SendWait"] == "-"
    assert cells["NotificationIndex"] == "N/A (kernel < 11.1.0)"
    assert cells["BoundsCheck"] == "ok"


def test_stream_buffer_detail_renders_message_prefix_and_assumed_width(monkeypatch):
    """A message buffer shows the stored prefix and flags an assumed width."""
    monkeypatch.setattr(objects_module, "bounds_check", lambda *_args: "ok")
    layout = build_layout(
        FreeRtosConfig(stream_buffer_notification_index=True), (11, 1, 0)
    )
    obj = _stream_object(
        kind="message",
        flags=0b011,
        trigger_met=True,
        next_message=0x2000,
        notification_index=None,
        message_length_assumed=True,
    )

    cells = dict(details_module.stream_buffer_detail(obj, object(), layout))
    expected_type = dict(details_module.stream_buffer_detail(obj, object(), layout))[
        "Type"
    ]

    assert expected_type == "message+static"
    assert cells["TriggerMet"] == "yes"
    assert cells["NextMsg"] == "0x2000"
    assert cells["MsgLenBytes"] == "4 (assumed size_t)"
    assert cells["NotificationIndex"] == "-"

    empty = dict(
        details_module.stream_buffer_detail(
            _stream_object(
                kind="message", flags=1, next_message=None, trigger_met=False
            ),
            object(),
            layout,
        )
    )
    assert empty["NextMsg"] == "-"
    assert empty["Type"] == "message"


# ---------------------------------------------------------------------------
# Typed waiter navigation and the merged detail table
# ---------------------------------------------------------------------------


def _waiter_adapter(pc_cells: dict[str, Cell]):
    return types.SimpleNamespace(
        layout=build_layout(FreeRtosConfig(), (10, 3, 1)),
        _pc_cell=lambda task: pc_cells.get(task.name, Cell("N/A")),
    )


def test_waiter_records_carry_proven_pc_sources(monkeypatch):
    """A single name match contributes its own address and code source."""
    monkeypatch.setattr(
        adapter_module,
        "iter_converted_tasks",
        lambda _layout: (_ for _ in ()).throw(AssertionError("cache is warm")),
    )
    source = SourceLoc("/src/tasks.c", 27, "tasks.c")
    adapter = _waiter_adapter({"gdr_send": Cell("<send>", 0x1100, source)})
    cache = {"gdr_send": [FreeRtosTask(name="gdr_send", address=0x2000)]}

    assert details_module.waiter_records(["gdr_send"], adapter, cache) == [
        {
            "name": "gdr_send",
            "address": 0x1100,
            "source": {"file": "/src/tasks.c", "name": "tasks.c", "line": 27},
        }
    ]


def test_waiter_records_fall_back_to_the_tcb_address(monkeypatch):
    """An unproven PC keeps the TCB address so the row stays navigable."""
    monkeypatch.setattr(
        adapter_module,
        "iter_converted_tasks",
        lambda _layout: iter([FreeRtosTask(name="gdr_recv", address=0x3000)]),
    )
    adapter = _waiter_adapter({})
    cache: dict[str, list[FreeRtosTask]] = {}

    records = details_module.waiter_records(["gdr_recv", "gdr_gone"], adapter, cache)

    assert records == [
        {"name": "gdr_recv", "address": 0x3000, "source": None},
        {"name": "gdr_gone", "address": None, "source": None},
    ]
    assert list(cache) == ["gdr_recv"]


def test_waiter_records_leave_duplicate_names_unnavigable():
    """Two tasks sharing a name must never select one of them."""
    adapter = _waiter_adapter({})
    cache = {
        "dup": [
            FreeRtosTask(name="dup", address=0x2000),
            FreeRtosTask(name="dup", address=0x3000),
        ]
    }

    assert details_module.waiter_records(["dup"], adapter, cache) == [
        {"name": "dup", "address": None, "source": None}
    ]


def test_waiter_records_ignore_empty_name_lists():
    adapter = _waiter_adapter({})

    assert details_module.waiter_records(None, adapter, {}) is None
    assert details_module.waiter_records([], adapter, {}) == []


def test_detail_table_rejects_an_unknown_kind():
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))

    assert details_module.detail_table(adapter, "task") is None


def _wire_detail_discovery(monkeypatch, kind: str, obj):
    """One discovered object per kind, decoded into *obj* without a target."""
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind=kind, address=0x2000, name=obj.name, source="symbol"
            )
        ],
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        adapter_module, "value_to_queue_object", lambda *_args: _queue_object()
    )
    monkeypatch.setattr(adapter_module, "value_to_timer_object", lambda *_args: obj)


def _queue_detail_pairs() -> list[tuple[str, str]]:
    """The row contract ``queue_detail`` renders, without any target reads."""
    return [
        ("Name", "gdr_queue"),
        ("Address", "0x2000"),
        ("Type", "queue"),
        ("Head", "placeholder"),
        ("Tail", "placeholder"),
        ("WriteTo", "placeholder"),
        ("ReadFrom", "placeholder"),
        ("Set", "placeholder"),
        ("Item[0]", "0x2030"),
        ("Item[1]", "unreadable"),
    ]


def test_detail_table_turns_queue_pairs_into_typed_cells(monkeypatch):
    """Queue pointer columns keep their machine address next to the text."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    _wire_detail_discovery(monkeypatch, "queue", _queue_object())
    monkeypatch.setattr(
        details_module, "queue_detail", lambda *_args: _queue_detail_pairs()
    )
    field_values = {"head": 0x2010, "tail": 0x2020}
    monkeypatch.setattr(
        details_module,
        "read_field",
        lambda _value, _sl, field: field_values.get(field),
    )
    monkeypatch.setattr(details_module, "read_int", lambda value: value)
    monkeypatch.setattr(details_module, "lookup_symbol_at", lambda addr: f"sym{addr}")

    table = details_module.detail_table(adapter, "queue")

    assert table is not None
    values = dict(zip(table.headers, table.value_rows[0], strict=True))
    text = dict(zip(table.headers, table.rows[0], strict=True))
    assert values["Head"] == 0x2010
    assert values["Tail"] == 0x2020
    assert text["Head"] == "<sym8208>"
    assert values["WriteTo"] is None
    assert values["ReadFrom"] is None
    assert text["WriteTo"] == "N/A"
    assert text["Set"] == "placeholder"
    assert values["Set"] == "placeholder"
    assert values["Item"] == [
        {"text": "Item[0]: 0x00002030", "address": 0x2030},
        {"text": "Item[1]: unreadable", "address": None},
    ]
    assert text["Subtype"] == "queue"


def test_detail_table_marks_unlinked_queue_pointers(monkeypatch):
    """A zero pointer renders '-' and a failed read N/A, both without a value."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    _wire_detail_discovery(monkeypatch, "queue", _queue_object())
    monkeypatch.setattr(
        details_module, "queue_detail", lambda *_args: _queue_detail_pairs()
    )
    monkeypatch.setattr(
        details_module,
        "read_field",
        lambda _value, _sl, field: 0 if field == "head" else None,
    )
    monkeypatch.setattr(details_module, "read_int", lambda value: value)

    table = details_module.detail_table(adapter, "queue")

    assert table is not None
    values = dict(zip(table.headers, table.value_rows[0], strict=True))
    text = dict(zip(table.headers, table.rows[0], strict=True))
    assert text["Head"] == "-"
    assert text["Tail"] == "N/A"
    assert values["Head"] is None
    assert values["Tail"] is None


def test_detail_table_resolves_a_mutex_holder(monkeypatch):
    """A held mutex carries the holder address on its Owner cell."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    held = _queue_object(
        kind="mutex", type_code=1, count=0, holder="gdr_owner", holder_address=0x3000
    )
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="mutex", address=0x2000, name="gdr_mutex", source="symbol"
            )
        ],
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(adapter_module, "value_to_queue_object", lambda *_args: held)
    monkeypatch.setattr(
        details_module,
        "mutex_detail",
        lambda *_args: [
            ("Name", "gdr_mutex"),
            ("Address", "0x2000"),
            ("Owner", "gdr_owner"),
        ],
    )

    table = details_module.detail_table(adapter, "mutex")

    assert table is not None
    assert table.headers == ["Name", "Address", "Owner"]
    assert table.value_rows[0][2] == 0x3000


def test_detail_table_resolves_timer_callback_and_id_symbols(monkeypatch):
    """A timer's Callback opens its line while its ID uses the definition."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    timer = FreeRtosTimerObject(
        name="gdr_timer", address=0x2000, callback=0x2010, id=0x2020
    )
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="timer", address=0x2000, name="gdr_timer", source="symbol"
            )
        ],
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(adapter_module, "value_to_timer_object", lambda *_args: timer)
    monkeypatch.setattr(
        details_module,
        "timer_detail",
        lambda *_args: [
            ("Name", "gdr_timer"),
            ("Address", "0x2000"),
            ("Callback", "0x2010"),
            ("ID", "0x2020"),
        ],
    )
    location = SourceLoc("/src/timers.c", 42, "timers.c")
    monkeypatch.setattr(details_module, "lookup_symbol_at", lambda addr: f"sym{addr}")
    monkeypatch.setattr(details_module, "source_location_at", lambda _addr: location)
    monkeypatch.setattr(details_module, "source_definition_at", lambda _addr: location)

    table = details_module.detail_table(adapter, "timer")

    assert table is not None
    assert dict(zip(table.headers, table.value_rows[0], strict=True)) == {
        "Name": "gdr_timer",
        "Address": "0x00002000",
        "Callback": 0x2010,
        "ID": 0x2020,
    }
    assert table.source_rows is not None
    assert table.source_rows[0][2] == location
    assert table.source_rows[0][3] == location


def test_detail_table_skips_null_timer_symbols(monkeypatch):
    """A NULL callback or ID contributes no typed cell at all."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    timer = FreeRtosTimerObject(name="gdr_timer", address=0x2000, callback=0, id=None)
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="timer", address=0x2000, name="gdr_timer", source="symbol"
            )
        ],
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(adapter_module, "value_to_timer_object", lambda *_args: timer)
    monkeypatch.setattr(
        details_module,
        "timer_detail",
        lambda *_args: [
            ("Name", "gdr_timer"),
            ("Address", "0x2000"),
            ("Callback", "-"),
            ("ID", "-"),
        ],
    )

    table = details_module.detail_table(adapter, "timer")

    assert table is not None
    text = dict(zip(table.headers, table.rows[0], strict=True))
    assert text["Callback"] == "-"
    assert text["ID"] == "-"
    assert table.value_rows[0][2:] == ["-", "-"]
    assert table.source_rows is None


def test_detail_table_links_event_group_waiters(monkeypatch):
    """The Waiters cell carries one navigable record per waiting task."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    group = FreeRtosEventGroupObject(name="gdr_eg", address=0x2000)
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="eventgroup", address=0x2000, name="gdr_eg", source="symbol"
            )
        ],
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        objects_module, "value_to_event_group_object", lambda *_args: group
    )
    monkeypatch.setattr(
        details_module,
        "event_group_detail",
        lambda *_args: [("Name", "gdr_eg"), ("Address", "0x2000"), ("Waiters", "1")],
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([])
    )
    waiters = [EventWaiter(task="gdr_evw", raw=0x1, wants=0x1)]
    monkeypatch.setattr(
        details_module,
        "event_group_detail",
        lambda obj, *_args: [
            ("Name", obj.name),
            ("Address", "0x2000"),
            ("Waiters", str(len(waiters))),
        ],
    )
    group.waiters = waiters

    table = details_module.detail_table(adapter, "eventgroup")

    assert table is not None
    assert table.value_rows[0][2] == [
        {"name": "gdr_evw", "address": None, "source": None}
    ]


def test_detail_table_links_stream_buffer_waiters(monkeypatch):
    """Single-task stream waiters become navigable records; '-' stays empty."""
    adapter = FreeRtosAdapter(build_layout(FreeRtosConfig(), (10, 3, 1)))
    buffer = FreeRtosStreamBufferObject(name="gdr_sb", address=0x2000)
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="streambuffer", address=0x2000, name="gdr_sb", source="symbol"
            )
        ],
    )
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        objects_module, "value_to_stream_buffer_object", lambda *_args: buffer
    )
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([])
    )
    buffers = [
        FreeRtosStreamBufferObject(
            name="gdr_sb", address=0x2000, recv_waiter="gdr_recv", send_waiter="-"
        ),
        FreeRtosStreamBufferObject(name="gdr_idle", address=0x3000),
    ]
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda _kind, _layout: [
            navigation.DiscoveredObject(
                kind="streambuffer",
                address=obj.address,
                name=obj.name,
                source="symbol",
            )
            for obj in buffers
        ],
    )
    queue = iter(buffers)
    monkeypatch.setattr(
        objects_module, "value_to_stream_buffer_object", lambda *_args: next(queue)
    )
    monkeypatch.setattr(
        details_module,
        "stream_buffer_detail",
        lambda obj, *_args: [
            ("Name", obj.name),
            ("Address", hex(obj.address)),
            ("RecvWait", obj.recv_waiter or "-"),
            ("SendWait", obj.send_waiter or "-"),
        ],
    )

    table = details_module.detail_table(adapter, "streambuffer")

    assert table is not None
    assert table.value_rows[0][2] == [
        {"name": "gdr_recv", "address": None, "source": None}
    ]
    assert table.value_rows[0][3] == []


def test_detail_table_summarises_queue_waiter_channels(monkeypatch):
    """A queue summarises both waiter channels, a semaphore only one."""
    layout = build_layout(FreeRtosConfig(), (10, 3, 1))
    adapter = FreeRtosAdapter(layout)
    queued = _queue_object(send_waiters=["gdr_a"], recv_waiters=["gdr_b", "gdr_c"])
    monkeypatch.setattr(adapter_module, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(adapter_module, "value_to_queue_object", lambda *_args: queued)
    monkeypatch.setattr(
        adapter_module, "iter_converted_tasks", lambda _layout: iter([])
    )
    monkeypatch.setattr(
        details_module,
        "queue_detail",
        lambda *_args: [
            ("Name", "gdr_queue"),
            ("Address", "0x2000"),
            ("Type", "queue"),
            ("SendWait", "1@gdr_a"),
            ("RecvWait", "2@gdr_b,gdr_c"),
        ],
    )
    monkeypatch.setattr(
        navigation,
        "discover",
        lambda kind, _layout: [
            navigation.DiscoveredObject(
                kind=kind, address=0x2000, name="gdr_queue", source="symbol"
            )
        ],
    )

    table = details_module.detail_table(adapter, "queue")

    assert table is not None
    text = dict(zip(table.headers, table.rows[0], strict=True))
    values = dict(zip(table.headers, table.value_rows[0], strict=True))
    assert text["SendWait"] == "1@gdr_a"
    assert text["RecvWait"] == "2@gdr_b,gdr_c"
    assert values["SendWait"] == [{"name": "gdr_a", "address": None, "source": None}]
    assert text["Subtype"] == "queue"

    counting = _queue_object(
        kind="semaphore", type_code=2, recv_waiters=["gdr_b", "gdr_c"]
    )
    monkeypatch.setattr(
        adapter_module, "value_to_queue_object", lambda *_args: counting
    )
    monkeypatch.setattr(
        details_module,
        "semaphore_detail",
        lambda *_args: [
            ("Name", "gdr_sem"),
            ("Address", "0x2000"),
            ("Type", "counting-sem"),
            ("Waiters", "2@gdr_b,gdr_c"),
        ],
    )

    table = details_module.detail_table(adapter, "semaphore")

    assert table is not None
    text = dict(zip(table.headers, table.rows[0], strict=True))
    assert text["Subtype"] == "counting-sem"
    assert text["Waiters"] == "2@gdr_b,gdr_c"
    assert "SendWait" not in text


def test_detail_object_aligns_64bit_addresses_to_highest_significant_digit():
    """The one funnel widens a whole block, including keys a builder added later."""
    layout = build_layout(FreeRtosConfig(), (11, 1, 0))
    task = adapter_module.FreeRtosTask(
        name="rv64",
        address=0x1000008000,
        state="Ready",
        current_priority=2,
        top_of_stack=0x80201400,
        stack_base=0x1D98,
    )
    detail_block = details_module.detail_object(
        details_module.task_detail(task, layout)
    )
    pairs = dict(detail_block.pairs)
    assert pairs["Address"] == "0x1000008000"
    assert pairs["SP"] == "0x0080201400"
    assert pairs["Stack"] == "0x0000001d98"
    assert pairs["Name"] == "rv64"


def test_aligned_detail_leaves_non_address_keys_untouched():
    """Event bits are a mask, not an address, so they keep their own width."""
    pairs = dict(
        details_module.aligned_detail(
            [
                ("Name", "gdr_evg"),
                ("Address", "0x2000"),
                ("Bits", "0x3"),
            ]
        )
    )

    assert pairs == {"Name": "gdr_evg", "Address": "0x00002000", "Bits": "0x3"}
