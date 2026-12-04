"""Symbol-channel tests: DWARF declaration scans resolve objects safely.

Layer 1 wires fake ``info variables`` output and fake symbol values so the
channel runs without a live target. Array declarations must iterate bounded
elements instead of fabricating one object at the array's own address.
"""

from __future__ import annotations

import types

import pytest

import freertos.navigation as navigation
import freertos.symbol_channel as symbol_channel
from freertos.layout import FreeRtosConfig, build_layout

_INFO_VARIABLES_SAMPLE = """\
All defined variables:

File /fixture/main.c:
50:\tstatic StaticTask_t gdr_idle_tcb;
79:\tstatic SemaphoreHandle_t gdr_mutex;
162:\tQueueRegistryItem_t xQueueRegistry[8];
51:\tstatic StackType_t gdr_idle_stack[128];

Non-debugging symbols:
0x08001234  gdr_stripped_thing
50:\tstatic TaskHandle_t gdr_after_marker;
"""

_MPU_INFO_VARIABLES = """\
All defined variables:

File /fixture/main.c:
60:\tstatic QueueHandle_t gdr_empty_queue;
"""

_ARRAY_INFO_VARIABLES = """\
All defined variables:

File /fixture/main.c:
50:\tstatic QueueHandle_t gdr_pool_queues[2];
79:\tstatic StaticQueue_t gdr_pool_bufs[2];
"""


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


class _ArrayGdb:
    """GDB stand-in exposing the array type code to the symbol channel."""

    error = RuntimeError
    MemoryError = MemoryError
    TYPE_CODE_ARRAY = 3


class _FakeArrayElementType:
    def __init__(self, count: int, code: int = _ArrayGdb.TYPE_CODE_ARRAY):
        self.code = code
        self._count = count

    def range(self):
        return (0, self._count - 1)


class _FakeArrayValue:
    """gdb.Value stand-in for a declared array with per-element values."""

    def __init__(self, elements, address: int = 0):
        self._elements = elements
        self.address = address
        self.type = types.SimpleNamespace(
            strip_typedefs=lambda: _FakeArrayElementType(len(elements))
        )

    def __getitem__(self, index):
        return self._elements[index]


@pytest.fixture(autouse=True)
def _fresh_symbol_cache():
    """The symbol-channel cache is module-global; keep tests isolated."""
    symbol_channel.reset_symbol_object_cache()
    yield
    symbol_channel.reset_symbol_object_cache()


def _mpu_pool_of(slots: dict[int, int]) -> list[types.SimpleNamespace]:
    """48-slot pool stub where *slots* maps internal index to handle."""
    return [
        types.SimpleNamespace(handle=slots.get(i, 0xFFFFFFFF), type_code=1)
        for i in range(48)
    ]


def _mpu_symbol_channel(monkeypatch, handle_value, pool_slots, ranges=()):
    """Wire the symbol channel against an MPU build's opaque handles.

    The wrappers v2 external index in a *Handle_t variable is translated
    through xKernelObjectPool[value - 1].xInternalObjectHandle (see
    _opaque_mpu_symbol_address); pool slots expose ``handle`` and
    ``type_code`` attributes read through the same read_path wire the
    mpu-pool channel tests use.
    """
    layout = build_layout(FreeRtosConfig(mpu_object_pool=True))
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _MPU_INFO_VARIABLES
    )
    by_name = {
        "gdr_empty_queue": _FakeValue("QueueHandle_t", 0x20001000, handle_value),
        "xKernelObjectPool": _FakePool(pool_slots),
    }
    monkeypatch.setattr(symbol_channel, "lookup_symbol", by_name.get)
    monkeypatch.setattr(navigation, "lookup_symbol", by_name.get)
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
    monkeypatch.setattr(navigation, "mapped_ranges", lambda: ranges)
    return layout


def test_iter_static_symbol_objects_maps_typedef_names(monkeypatch):
    """Static buffers use their symbol address; handles use their value.

    Mixing the two up would turn .bss pointer slots into fake objects.
    """
    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _INFO_VARIABLES_SAMPLE
    )
    by_name = {
        "gdr_idle_tcb": _FakeValue("StaticTask_t", 0x20001000, 0x20001000),
        "gdr_mutex": _FakeValue("SemaphoreHandle_t", 0x20001004, 0x20002000),
        "xQueueRegistry": _FakeValue("QueueRegistryItem_t", 0x20001008, 0),
        "gdr_idle_stack": _FakeValue("StackType_t", 0x2000100C, 0),
    }
    monkeypatch.setattr(symbol_channel, "lookup_symbol", by_name.get)

    found = {obj.name: obj for obj in symbol_channel.iter_static_symbol_objects(layout)}

    assert set(found) == {"gdr_idle_tcb", "gdr_mutex"}
    assert found["gdr_idle_tcb"].kind == "task"
    assert found["gdr_idle_tcb"].address == 0x20001000
    assert found["gdr_mutex"].kind == "semaphore"
    assert found["gdr_mutex"].address == 0x20002000
    assert all(obj.source == "symbol" for obj in found.values())


def test_iter_static_symbol_objects_ignores_non_debugging_section():
    """Entries after ``Non-debugging symbols:`` have no types to classify."""
    declared = list(symbol_channel._iter_declared_variables(_INFO_VARIABLES_SAMPLE))

    assert ("TaskHandle_t", "gdr_after_marker") not in declared
    assert ("StaticTask_t", "gdr_idle_tcb") in declared
    assert ("QueueRegistryItem_t", "xQueueRegistry") in declared


def test_iter_static_symbol_objects_caches_scan(monkeypatch):
    """The DWARF scan runs once per session, not once per kind/command."""
    layout = build_layout(FreeRtosConfig())
    calls = {"count": 0}

    def scan() -> str:
        calls["count"] += 1
        return ""

    monkeypatch.setattr(symbol_channel, "_info_variables_text", scan)

    list(symbol_channel.iter_static_symbol_objects(layout))
    list(symbol_channel.iter_static_symbol_objects(layout))
    assert calls["count"] == 1

    symbol_channel.reset_symbol_object_cache()
    list(symbol_channel.iter_static_symbol_objects(layout))
    assert calls["count"] == 2


def test_iter_static_symbol_objects_refreshes_dynamic_handles_without_rescanning(
    monkeypatch,
):
    """Dynamic handles initially NULL are discovered on later stops without re-running info variables."""
    layout = build_layout(FreeRtosConfig())
    scan_calls = {"count": 0}

    def scan() -> str:
        scan_calls["count"] += 1
        return _INFO_VARIABLES_SAMPLE

    monkeypatch.setattr(symbol_channel, "_info_variables_text", scan)
    mutex_handle = _FakeValue("SemaphoreHandle_t", 0x20001004, 0)
    by_name = {
        "gdr_idle_tcb": _FakeValue("StaticTask_t", 0x20001000, 0x20001000),
        "gdr_mutex": mutex_handle,
    }
    monkeypatch.setattr(symbol_channel, "lookup_symbol", by_name.get)

    first = {obj.name: obj for obj in symbol_channel.iter_static_symbol_objects(layout)}
    assert set(first) == {"gdr_idle_tcb"}
    assert scan_calls["count"] == 1

    # Simulate xSemaphoreCreateMutex() populating the global handle before the next stop.
    mutex_handle.value = 0x20002000
    second = {
        obj.name: obj for obj in symbol_channel.iter_static_symbol_objects(layout)
    }
    assert set(second) == {"gdr_idle_tcb", "gdr_mutex"}
    assert second["gdr_mutex"].address == 0x20002000
    assert scan_calls["count"] == 1


def test_iter_static_symbol_objects_degrades_on_scan_failure(monkeypatch):
    """An unusable scan caches an empty result instead of raising."""
    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(symbol_channel, "_info_variables_text", lambda: "")

    assert list(symbol_channel.iter_static_symbol_objects(layout)) == []
    # The empty result is cached, so a second call does not re-scan.
    monkeypatch.setattr(
        symbol_channel,
        "_info_variables_text",
        lambda: (_ for _ in ()).throw(AssertionError("must not re-scan")),
    )
    assert list(symbol_channel.iter_static_symbol_objects(layout)) == []


def test_symbol_channel_resolves_mpu_external_index(monkeypatch):
    """A wrappers-v2 handle (pool index + 1) resolves to the slot's internal
    object address instead of being read as a raw address."""
    layout = _mpu_symbol_channel(
        monkeypatch, handle_value=3, pool_slots=_mpu_pool_of({2: 0x280005E0})
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert len(found) == 1
    assert found[0].address == 0x280005E0
    assert found[0].kind == "queue"
    assert found[0].source == "symbol"


def test_symbol_channel_skips_unresolvable_mpu_index(monkeypatch):
    """An index whose slot carries no object is an honest skip, never an
    address-looking row."""
    layout = _mpu_symbol_channel(
        monkeypatch,
        handle_value=7,
        pool_slots=_mpu_pool_of({}),  # slot 6 is empty (0)
        ranges=((0x10000000, 0x10040000), (0x28000000, 0x28200000)),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert found == []


def test_symbol_channel_skips_pointer_outside_sections_on_mpu_build(monkeypatch):
    """A handle value that is neither a valid index nor inside a mapped
    section cannot be trusted on an MPU build either."""
    layout = _mpu_symbol_channel(
        monkeypatch,
        handle_value=0x20002000,
        pool_slots=_mpu_pool_of({2: 0x280005E0}),
        ranges=((0x28000000, 0x28200000), (0x10000000, 0x10040000)),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert found == []


def test_symbol_channel_keeps_pointer_values_on_mpu_build(monkeypatch):
    """A pointer-sized value inside the mapped sections stays an address."""
    layout = _mpu_symbol_channel(
        monkeypatch,
        handle_value=0x28002000,
        pool_slots=_mpu_pool_of({2: 0x280005E0}),
        ranges=((0x28000000, 0x28200000), (0x10000000, 0x10040000)),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert len(found) == 1
    assert found[0].address == 0x28002000


def test_symbol_channel_unaffected_without_mpu_pool(monkeypatch):
    """On a non-MPU build the pool is never consulted and the existing
    pointer-value semantics stay untouched."""
    layout = build_layout(FreeRtosConfig(mpu_object_pool=False))
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _MPU_INFO_VARIABLES
    )
    monkeypatch.setattr(
        symbol_channel,
        "lookup_symbol",
        lambda name: {
            "gdr_empty_queue": _FakeValue("QueueHandle_t", 0x20001000, 0x20002000)
        }.get(name),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert len(found) == 1
    assert found[0].address == 0x20002000


def test_symbol_channel_iterates_handle_array_elements(monkeypatch):
    """A handle array yields one object per element, never its own address."""
    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(symbol_channel, "gdb", _ArrayGdb)
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _ARRAY_INFO_VARIABLES
    )
    monkeypatch.setattr(
        symbol_channel,
        "lookup_symbol",
        lambda name: {
            "gdr_pool_queues": _FakeArrayValue(
                [
                    _FakeValue("QueueHandle_t", 0x20001000, 0x20003000),
                    _FakeValue("QueueHandle_t", 0x20001004, 0),
                ]
            )
        }.get(name),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert [(obj.name, obj.address, obj.kind) for obj in found] == [
        ("gdr_pool_queues[0]", 0x20003000, "queue"),
    ]


def test_symbol_channel_iterates_static_buffer_array_elements(monkeypatch):
    """A static-buffer array resolves each element's own address."""
    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(symbol_channel, "gdb", _ArrayGdb)
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _ARRAY_INFO_VARIABLES
    )
    monkeypatch.setattr(
        symbol_channel,
        "lookup_symbol",
        lambda name: {
            "gdr_pool_bufs": _FakeArrayValue(
                [
                    _FakeValue("StaticQueue_t", 0x20001000, 0x20001000),
                    _FakeValue("StaticQueue_t", 0x20001080, 0x20001080),
                ]
            )
        }.get(name),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert [(obj.name, obj.address, obj.kind) for obj in found] == [
        ("gdr_pool_bufs[0]", 0x20001000, "queue"),
        ("gdr_pool_bufs[1]", 0x20001080, "queue"),
    ]


def test_symbol_channel_skips_unreadable_and_optimized_out_elements(monkeypatch):
    """Broken or optimized-out pool slots degrade per element, not per pool."""

    class _Unreadable:
        def __int__(self):
            raise TypeError("unreadable element")

    class _OptimizedOut:
        is_optimized_out = True

    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(symbol_channel, "gdb", _ArrayGdb)
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _ARRAY_INFO_VARIABLES
    )
    monkeypatch.setattr(
        symbol_channel,
        "lookup_symbol",
        lambda name: {
            "gdr_pool_queues": _FakeArrayValue(
                [
                    _FakeValue("QueueHandle_t", 0x20001000, 0x20003000),
                    _Unreadable(),
                    _OptimizedOut(),
                ]
            )
        }.get(name),
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert [(obj.name, obj.address) for obj in found] == [
        ("gdr_pool_queues[0]", 0x20003000)
    ]


def test_symbol_channel_cap_falls_back_to_the_whole_value(monkeypatch):
    """Pools above the iteration cap keep the single-object reference resolution path."""
    layout = build_layout(FreeRtosConfig())
    monkeypatch.setattr(symbol_channel, "gdb", _ArrayGdb)
    monkeypatch.setattr(
        symbol_channel, "_info_variables_text", lambda: _ARRAY_INFO_VARIABLES
    )
    huge = _FakeArrayValue(
        [_FakeValue("StaticQueue_t", 0x20001000, 0x20001000)] * 300,
        address=0x20001000,
    )
    monkeypatch.setattr(
        symbol_channel, "lookup_symbol", lambda name: {"gdr_pool_bufs": huge}.get(name)
    )

    found = list(symbol_channel.iter_static_symbol_objects(layout))

    assert [(obj.name, obj.address) for obj in found] == [("gdr_pool_bufs", 0x20001000)]
