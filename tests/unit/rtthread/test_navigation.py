"""Unit tests for RT-Thread navigation fallbacks."""

from __future__ import annotations

import rtthread.navigation as navigation
from core.layout import (
    ListHook,
    StructField,
    StructLayout,
)
from rtthread.layout import ObjectTypeInfo, RtThreadLayout


class _FakeType:
    """Minimal GDB type stand-in for CPU table shape tests."""

    def __init__(self, code: int):
        self.code = code

    def strip_typedefs(self):
        """Return the unaliased type used by navigation."""
        return self


class _FakeValue:
    """Minimal GDB value stand-in with array-style indexing."""

    def __init__(self, type_code: int, entries: list[object], address: int = 1):
        self.type = _FakeType(type_code)
        self._entries = entries
        self._address = address

    def __getitem__(self, index: int) -> object:
        return self._entries[index]

    def __int__(self) -> int:
        return self._address


class _FakeGdb:
    """GDB constants and exceptions used by ``_cpu_from_table``."""

    TYPE_CODE_ARRAY = 1
    TYPE_CODE_PTR = 2

    class error(Exception):
        pass

    class MemoryError(Exception):
        pass


def test_cpu_table_fallback_accepts_array_and_pointer_shapes(monkeypatch):
    """RT-Thread branches may expose either CPU table representation."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)

    array_entries = [object(), object()]
    pointer_entries = [object(), object()]
    array_table = _FakeValue(_FakeGdb.TYPE_CODE_ARRAY, array_entries)
    pointer_table = _FakeValue(_FakeGdb.TYPE_CODE_PTR, pointer_entries)

    assert navigation._cpu_from_table(array_table, 1) is array_entries[1]
    assert navigation._cpu_from_table(pointer_table, 1) is pointer_entries[1]
    assert navigation._cpu_from_table(None, 0) is None


def test_find_thread_uses_the_active_layout_object_code(monkeypatch):
    """3.1.0's thread code is resolved from the selected version profile."""
    calls: list[tuple[int, str]] = []
    layout = navigation.RtThreadLayout(object_codes={"thread": 0})

    def find_object(type_code, name, _layout):
        calls.append((type_code, name))
        return "thread-value"

    monkeypatch.setattr(navigation, "find_object", find_object)

    assert navigation.find_thread("worker1", layout) == "thread-value"
    assert calls == [(0, "worker1")]


def test_suspend_thread_names_recovers_thread_names_via_tlist(monkeypatch):
    """Waiters are recovered through ``struct rt_thread.tlist`` nodes."""
    layout = navigation.RtThreadLayout(
        structs={
            "struct rt_semaphore": StructLayout("struct rt_semaphore"),
            "struct rt_thread": StructLayout("struct rt_thread"),
        }
    )
    head = object()
    waiter_values = [object(), object()]
    read_calls: list[str] = []

    def fake_read_field(value, sl, field_name):
        read_calls.append(field_name)
        if sl is layout.structs["struct rt_semaphore"]:
            return head
        return value

    monkeypatch.setattr(navigation, "read_field", fake_read_field)
    monkeypatch.setattr(
        navigation,
        "iter_suspend_threads",
        lambda _head: iter(waiter_values),
    )
    monkeypatch.setattr(
        navigation,
        "read_cstring",
        lambda value: f"name-{id(value)}",
    )

    names = navigation.suspend_thread_names(
        object(), layout, "struct rt_semaphore", "suspend_thread"
    )

    assert names == [f"name-{id(value)}" for value in waiter_values]
    assert read_calls == ["suspend_thread", "name", "name"]


def test_suspend_thread_names_renders_invalid_for_unreadable_names(monkeypatch):
    """An unreadable waiter name renders as ``<invalid>``, never crashes."""
    layout = navigation.RtThreadLayout(
        structs={
            "struct rt_semaphore": StructLayout("struct rt_semaphore"),
            "struct rt_thread": StructLayout("struct rt_thread"),
        }
    )
    monkeypatch.setattr(navigation, "read_field", lambda _v, _sl, _f: object())
    monkeypatch.setattr(
        navigation, "iter_suspend_threads", lambda _head: iter([object()])
    )
    monkeypatch.setattr(navigation, "read_cstring", lambda _value: None)

    names = navigation.suspend_thread_names(
        object(), layout, "struct rt_semaphore", "suspend_thread"
    )

    assert names == ["<invalid>"]


def test_suspend_thread_names_returns_empty_when_layout_missing():
    """A missing struct or head field degrades to an empty waiter list."""
    layout = navigation.RtThreadLayout()
    assert (
        navigation.suspend_thread_names(
            object(), layout, "struct rt_semaphore", "suspend_thread"
        )
        == []
    )


def test_iter_suspend_threads_uses_tlist_container_hook(monkeypatch):
    """The suspend hook recovers threads from their embedded ``tlist`` node."""
    head = object()
    captured: list[tuple[object, object]] = []

    def fake_iter_list(head_value, hook, max_count):
        captured.append((head_value, hook))
        assert hook.node_path == ("tlist",)
        assert hook.container_type == "struct rt_thread"
        assert hook.next_path == ("next",)
        assert max_count == navigation.MAX_SUSPEND_THREADS
        return iter([object()])

    monkeypatch.setattr(navigation, "iter_list", fake_iter_list)

    result = list(navigation.iter_suspend_threads(head))

    assert len(result) == 1
    assert captured == [(head, object())] or len(captured) == 1


def test_iter_object_names_skips_missing_type_code():
    """An unknown semantic kind yields no names."""
    layout = navigation.RtThreadLayout()

    assert list(navigation.iter_object_names("device", layout)) == []


def test_iter_object_names_disabled_type_yields_nothing(monkeypatch):
    """A type the target does not compile is skipped for completion."""

    layout = navigation.RtThreadLayout(
        object_codes={"semaphore": 2},
        object_types={
            2: ObjectTypeInfo(
                2,
                "struct rt_semaphore",
                ("parent", "parent", "list"),
                ("next",),
                enabled=False,
                name="semaphore",
            )
        },
    )
    monkeypatch.setattr(
        navigation,
        "iter_objects",
        lambda _code, _layout: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_object_names("semaphore", layout)) == []


def test_iter_object_names_walks_the_object_registry(monkeypatch):
    """Completion names come from a live kernel-registry traversal."""

    layout = navigation.RtThreadLayout(
        object_codes={"semaphore": 2},
        structs={"struct rt_semaphore": StructLayout("struct rt_semaphore")},
        object_types={
            2: ObjectTypeInfo(
                2,
                "struct rt_semaphore",
                ("parent", "parent", "list"),
                ("next",),
                enabled=True,
                name="semaphore",
            )
        },
    )
    values = [object(), object(), object()]
    names_by_id = {
        id(v): n for v, n in zip(values, ["test_sem", "other", "third"], strict=False)
    }
    monkeypatch.setattr(navigation, "iter_objects", lambda _code, _layout: iter(values))
    monkeypatch.setattr(navigation, "read_field", lambda value, _sl, _f: value)
    monkeypatch.setattr(
        navigation, "read_cstring", lambda value: names_by_id.get(id(value))
    )

    assert list(navigation.iter_object_names("semaphore", layout)) == [
        "test_sem",
        "other",
        "third",
    ]


def test_iter_object_names_filters_unreadable_and_task_mapping(monkeypatch):
    """Task maps to thread and unreadable names are dropped."""

    layout = navigation.RtThreadLayout(
        object_codes={"thread": 1},
        structs={"struct rt_thread": StructLayout("struct rt_thread")},
        object_types={
            1: ObjectTypeInfo(
                1, "struct rt_thread", ("list",), ("next",), enabled=True, name="thread"
            )
        },
    )
    values = [object()]
    monkeypatch.setattr(navigation, "iter_objects", lambda _code, _layout: iter(values))
    monkeypatch.setattr(navigation, "read_field", lambda _value, _sl, _f: _value)
    monkeypatch.setattr(navigation, "read_cstring", lambda _value: None)

    assert list(navigation.iter_object_names("task", layout)) == []


def test_iter_object_names_uses_timer_traversal(monkeypatch):
    """Timers complete from the live timer list, not the object registry."""
    layout = navigation.RtThreadLayout(
        structs={"struct rt_timer": StructLayout("struct rt_timer")}
    )
    timers = [object(), object()]
    names_by_id = {
        id(v): n for v, n in zip(timers, ["heartbeat", "watchdog"], strict=False)
    }
    monkeypatch.setattr(navigation, "iter_timers", lambda _layout: iter(timers))
    monkeypatch.setattr(navigation, "read_field", lambda value, _sl, _f: value)
    monkeypatch.setattr(
        navigation, "read_cstring", lambda value: names_by_id.get(id(value))
    )

    assert list(navigation.iter_object_names("timer", layout)) == [
        "heartbeat",
        "watchdog",
    ]


class _Ptr:
    """Minimal GDB pointer stand-in for current-thread and tick tests."""

    def __init__(self, address: int, value=None):
        self._address = address
        self._value = value

    def __int__(self) -> int:
        return self._address

    def dereference(self):
        return self._value


class _Cpu:
    """Minimal ``struct rt_cpu`` stand-in."""

    def __init__(self, *, tick=None, current_thread=None, type_code: int = 0):
        self.type = _FakeType(type_code)
        self._tick = tick
        self._current_thread = current_thread

    def __getitem__(self, key: str):
        if key == "tick":
            return self._tick
        if key == "current_thread":
            return self._current_thread
        raise KeyError(key)


class _CpuGdb(_FakeGdb):
    """GDB stand-in exposing a selected frame and thread."""

    def __init__(self, frame=None, thread=None):
        self._frame = frame
        self._thread = thread

    def selected_frame(self):
        if self._frame is None:
            raise self.error("no frame")
        return self._frame

    def selected_thread(self):
        return self._thread


class _Frame:
    def __init__(self, registers: dict[str, int]):
        self._registers = registers

    def read_register(self, name: str) -> int:
        if name not in self._registers:
            raise _FakeGdb.error(f"no register {name}")
        return self._registers[name]


class _Thread:
    def __init__(self, num: int):
        self.num = num


def test_get_object_information_scans_the_static_container(monkeypatch):
    """Object registry lookup never calls ``rt_object_get_information()``."""

    class _Entry:
        def __init__(self, type_code: int):
            self.type_code = type_code

    class _Container:
        def __getitem__(self, index: int) -> _Entry:
            if index >= 3:
                raise IndexError
            return _Entry(index)

    layout = RtThreadLayout(
        structs={
            "struct rt_object_information": StructLayout(
                "struct rt_object_information",
                fields={"type": StructField(("type",))},
            )
        }
    )
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: _Container() if name == "_object_container" else None,
    )
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda entry, _layout, field: entry.type_code if field == "type" else None,
    )

    found = navigation.get_object_information(2, layout)

    assert found is not None
    assert found.type_code == 2


def test_get_object_information_falls_back_to_31_container_symbol(monkeypatch):
    """3.1.x keeps the historical ``rt_object_container`` registry spelling."""

    class _Entry:
        def __init__(self, type_code: int):
            self.type_code = type_code

    class _Container:
        def __getitem__(self, index: int) -> _Entry:
            if index >= 2:
                raise IndexError
            return _Entry(index)

    layout = RtThreadLayout(
        structs={
            "struct rt_object_information": StructLayout(
                "struct rt_object_information",
                fields={"type": StructField(("type",))},
            )
        }
    )
    calls: list[str] = []

    def _lookup(name: str):
        calls.append(name)
        return _Container() if name == "rt_object_container" else None

    monkeypatch.setattr(navigation, "lookup_symbol", _lookup)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda entry, _layout, field: entry.type_code if field == "type" else None,
    )

    found = navigation.get_object_information(1, layout)

    assert found is not None
    assert found.type_code == 1
    assert calls == ["_object_container", "rt_object_container"]


def test_get_tick_reads_the_up_tick_symbol(monkeypatch):
    """Uniprocessor ``rt_tick`` is a static global, not ``rt_tick_get()``."""
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: 42 if name == "rt_tick" else None
    )

    assert navigation.get_tick() == 42


def test_get_tick_reads_cpu0_when_rt_tick_is_absent(monkeypatch):
    """SMP builds expose the tick on ``_cpus[0].tick``."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    table = _FakeValue(_FakeGdb.TYPE_CODE_ARRAY, [_Cpu(tick=77)])
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: table if name == "_cpus" else None
    )

    assert navigation.get_tick() == 77


def test_selected_cpu_id_prefers_halted_mpidr(monkeypatch):
    """Cortex-A affinity is the Aff0 field of the halted ``mpidr``."""
    monkeypatch.setattr(navigation, "gdb", _CpuGdb(frame=_Frame({"mpidr": 0x80000001})))

    assert navigation._selected_cpu_id() == 1


def test_selected_cpu_id_uses_mhartid(monkeypatch):
    """RISC-V current hart is the halted ``mhartid`` register."""
    monkeypatch.setattr(navigation, "gdb", _CpuGdb(frame=_Frame({"mhartid": 3})))

    assert navigation._selected_cpu_id() == 3


def test_selected_cpu_id_falls_back_to_gdb_thread(monkeypatch):
    """J-Link-style thread views map GDB thread numbers onto CPU indices."""
    monkeypatch.setattr(navigation, "gdb", _CpuGdb(thread=_Thread(2)))

    assert navigation._selected_cpu_id() == 1


def test_get_current_thread_uses_the_global_symbol(monkeypatch):
    """UP kernels export ``rt_current_thread`` as a global pointer."""
    current = object()
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: _Ptr(0x2000, current) if name == "rt_current_thread" else None,
    )

    assert navigation.get_current_thread() is current


def test_get_current_thread_reads_selected_cpu_from_table(monkeypatch):
    """SMP current thread is ``_cpus[cpu_id].current_thread``, not a helper call."""
    current = object()
    table = _FakeValue(
        _FakeGdb.TYPE_CODE_ARRAY, [None, _Cpu(current_thread=_Ptr(0x10, current))]
    )
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 1)

    def lookup(name: str):
        if name == "_cpus":
            return table
        return None

    monkeypatch.setattr(navigation, "lookup_symbol", lookup)

    assert navigation.get_current_thread() is current


def test_iter_timers_uses_resolved_list_heads(monkeypatch):
    """Active timer walks look up the array symbol, then index in Python."""

    hook = ListHook(
        head_symbol="_timer_list",
        node_path=("row", 0),
        container_type="struct rt_timer",
        next_path=("next",),
        head_index=0,
    )
    layout = RtThreadLayout(list_hooks={"timer_list": hook})
    head = object()
    timer = type("Timer", (), {"address": 0x100})()
    monkeypatch.setattr(
        navigation, "resolve_list_head", lambda item: head if item is hook else None
    )
    monkeypatch.setattr(
        navigation,
        "iter_list",
        lambda head_value, _hook: iter([timer]) if head_value is head else iter(()),
    )
    monkeypatch.setattr(navigation, "iter_objects", lambda *_args: iter(()))

    assert list(navigation.iter_timers(layout)) == [timer]


def test_get_heap_snapshot_reads_40_small_mem_globals(monkeypatch):
    """4.0 small_mem usage comes from ``used_mem``/``mem_size_aligned``."""

    def lookup(name: str):
        return {
            "used_mem": 4096,
            "mem_size_aligned": 65536,
            "max_mem": 8192,
        }.get(name)

    monkeypatch.setattr(navigation, "lookup_symbol", lookup)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    snap = navigation.get_heap_snapshot("small_mem", RtThreadLayout())

    assert snap.algorithm == "small_mem"
    assert snap.used == 4096
    assert snap.total == 65536
    assert snap.max_used == 8192


def test_get_heap_snapshot_reads_slab_total_from_heap_bounds(monkeypatch):
    """slab total falls back to ``heap_end - heap_start`` when unaligned."""

    def lookup(name: str):
        return {
            "used_mem": 2048,
            "max_mem": 4096,
            "heap_start": 0x1000,
            "heap_end": 0x5000,
        }.get(name)

    monkeypatch.setattr(navigation, "lookup_symbol", lookup)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    snap = navigation.get_heap_snapshot("slab", RtThreadLayout())

    assert snap.algorithm == "slab"
    assert snap.used == 2048
    assert snap.total == 0x4000
    assert snap.max_used == 4096


def test_get_heap_snapshot_reads_40_memheap_pool_fields(monkeypatch):
    """4.0 memheap-as-heap usage is ``pool_size - available_size`` on ``_heap``."""

    heap = object()
    layout = RtThreadLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={
                    "pool_size": StructField(("pool_size",)),
                    "available_size": StructField(("available_size",)),
                    "max_used_size": StructField(("max_used_size",)),
                },
            )
        }
    )
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda value, _layout, field: (
            {"pool_size": 1024, "available_size": 24, "max_used_size": 100}[field]
            if value is heap
            else None
        ),
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    snap = navigation.get_heap_snapshot("memheap", layout)

    assert snap.algorithm == "memheap"
    assert snap.used == 1000
    assert snap.total == 1024
    assert snap.max_used == 100


def test_get_heap_snapshot_reads_41_system_heap_rt_memory(monkeypatch):
    """4.1 small_mem/slab read ``system_heap->total/used/max``."""

    class _FakeSystemHeap:
        def __getitem__(self, key: str):
            return {"total": 65536, "used": 4096, "max": 8192}[key]

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(navigation, "_deref_system_heap", lambda: _FakeSystemHeap())
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    snap = navigation.get_heap_snapshot("small_mem", RtThreadLayout())

    assert snap.algorithm == "small_mem"
    assert snap.used == 4096
    assert snap.total == 65536
    assert snap.max_used == 8192


def test_get_heap_snapshot_reads_41_system_heap_memheap(monkeypatch):
    """4.1 memheap-as-heap reads ``system_heap`` as a ``struct rt_memheap``."""

    heap = object()
    layout = RtThreadLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={
                    "pool_size": StructField(("pool_size",)),
                    "available_size": StructField(("available_size",)),
                    "max_used_size": StructField(("max_used_size",)),
                },
            )
        }
    )
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(navigation, "_deref_system_heap", lambda: heap)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _layout, field: {
            "pool_size": 2048,
            "available_size": 48,
            "max_used_size": 200,
        }.get(field),
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    snap = navigation.get_heap_snapshot("memheap", layout)

    assert snap.algorithm == "memheap"
    assert snap.used == 2000
    assert snap.total == 2048
    assert snap.max_used == 200


def test_get_heap_snapshot_degrades_without_memheap_layout(monkeypatch):
    """A memheap handle without ``struct rt_memheap`` layout is not a crash."""

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: object())
    monkeypatch.setattr(navigation, "_deref_system_heap", lambda: object())

    snap = navigation.get_heap_snapshot("memheap", RtThreadLayout())

    assert snap.algorithm == "memheap"
    assert snap.used is None
    assert snap.total is None
    assert snap.max_used is None


def test_get_heap_snapshot_is_unavailable_without_target_state(monkeypatch):
    """Missing heap symbols do not fall back to calling ``rt_memory_info``."""

    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(navigation, "_deref_system_heap", lambda: None)

    snap = navigation.get_heap_snapshot("small_mem", RtThreadLayout())

    assert snap.algorithm == "small_mem"
    assert snap.used is None
    assert snap.total is None
    assert snap.max_used is None


def _registry_layout() -> RtThreadLayout:
    return RtThreadLayout(
        structs={"struct rt_semaphore": StructLayout("struct rt_semaphore")},
        object_types={
            1: ObjectTypeInfo(
                type_code=1,
                struct_name="struct rt_semaphore",
                list_path=("parent", "list"),
                next_path=("next",),
                name="semaphore",
            )
        },
        object_codes={"semaphore": 1, "thread": 1},
    )


class _Obj:
    def __init__(self, address: int):
        self._address = address


def _install_registry(monkeypatch, names: dict[int, str]):
    objects = [_Obj(address) for address in names]

    def fake_iter_objects(_type_code, _kl):
        return iter(objects)

    def fake_read_field(value, _layout, field_name):
        assert field_name == "name"
        return names[value._address]

    def fake_read_cstring(value):
        return value

    monkeypatch.setattr(navigation, "iter_objects", fake_iter_objects)
    monkeypatch.setattr(navigation, "read_field", fake_read_field)
    monkeypatch.setattr(navigation, "read_cstring", fake_read_cstring)
    monkeypatch.setattr(navigation, "value_address", lambda value: value._address)
    return objects


def test_find_object_prefers_registry_name(monkeypatch):
    layout = _registry_layout()
    _install_registry(monkeypatch, {0x1000: "work_sem", 0x2000: "other"})
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    found = navigation.find_object(1, "work_sem", layout)

    assert found is not None and found._address == 0x1000


def test_find_object_matches_explicit_hex_address(monkeypatch):
    layout = _registry_layout()
    _install_registry(monkeypatch, {0x1000: "work_sem", 0x2000: "other"})
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    found = navigation.find_object(1, "0x2000", layout)

    assert found is not None and found._address == 0x2000


def test_find_object_matches_symbol_address(monkeypatch):
    layout = _registry_layout()
    objects = _install_registry(monkeypatch, {0x1000: "work_sem"})

    class _Sym:
        pass

    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: _Sym() if name == "work_sem_sym" else None,
    )
    monkeypatch.setattr(navigation, "safe_int", lambda _value: None)
    monkeypatch.setattr(
        navigation,
        "value_address",
        lambda value: 0x1000 if isinstance(value, _Sym) else value._address,
    )

    found = navigation.find_object(1, "work_sem_sym", layout)

    assert found is objects[0]


def test_find_object_rejects_unknown_name_and_null_address(monkeypatch):
    layout = _registry_layout()
    _install_registry(monkeypatch, {0x1000: "work_sem"})
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation.find_object(1, "missing", layout) is None
    assert navigation.find_object(1, "0x0", layout) is None
    assert navigation.find_object(1, "   ", layout) is None


def test_find_timer_by_target_matches_name_then_address(monkeypatch):
    layout = RtThreadLayout(
        structs={"struct rt_timer": StructLayout("struct rt_timer")}
    )
    first, second = _Obj(0x1000), _Obj(0x2000)

    monkeypatch.setattr(navigation, "iter_timers", lambda _kl: iter([first, second]))
    monkeypatch.setattr(navigation, "read_field", lambda value, _l, _f: value)
    names = {id(first): "heartbeat", id(second): "other"}
    monkeypatch.setattr(
        navigation,
        "read_cstring",
        lambda value: names.get(id(value)),
    )
    monkeypatch.setattr(navigation, "value_address", lambda value: value._address)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation.find_timer_by_target("heartbeat", layout) is first
    assert navigation.find_timer_by_target("0x2000", layout) is second
    assert navigation.find_timer_by_target("missing", layout) is None


def test_resolve_object_reports_duplicate_name_and_duplicate_symbol(monkeypatch):
    layout = _registry_layout()
    _install_registry(monkeypatch, {0x1000: "dup_sem", 0x2000: "dup_sem"})
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    ambiguous = navigation.resolve_object(1, "dup_sem", layout)
    assert ambiguous.status == "ambiguous"
    assert ambiguous.message is not None
    assert "0x1000" in ambiguous.message and "0x2000" in ambiguous.message
    assert "unique symbol or address" in ambiguous.message
    assert navigation.find_object(1, "dup_sem", layout) is None

    monkeypatch.setattr(
        navigation,
        "_symbol_object_addresses",
        lambda name: [0x1000, 0x2000] if name == "static_sem" else [],
    )

    ambiguous_sym = navigation.resolve_object(1, "static_sem", layout)
    assert ambiguous_sym.status == "ambiguous"
    assert ambiguous_sym.message is not None
    assert "explicit address" in ambiguous_sym.message


def _registry_struct() -> StructLayout:
    return StructLayout(
        "struct rt_object_information",
        fields={
            "type": StructField(("type",)),
            "object_list": StructField(("object_list",)),
        },
    )


def _semaphore_type(enabled: bool = True) -> ObjectTypeInfo:
    return ObjectTypeInfo(
        9,
        "struct rt_semaphore",
        ("parent", "list"),
        ("next",),
        enabled=enabled,
        name="semaphore",
    )


def _registered_layout(
    *,
    structs: dict[str, StructLayout] | None = None,
    object_types: dict[int, ObjectTypeInfo] | None = None,
) -> RtThreadLayout:
    return RtThreadLayout(
        structs=structs
        if structs is not None
        else {"struct rt_object_information": _registry_struct()},
        object_types=object_types
        if object_types is not None
        else {9: _semaphore_type()},
        object_codes={"semaphore": 9},
    )


def test_object_container_is_none_without_a_registry_symbol(monkeypatch):
    """Neither container spelling present means the target has no registry."""
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation._object_container() is None


def test_get_object_information_is_none_without_the_information_layout(monkeypatch):
    """A layout without the registry struct cannot read the container."""

    def unexpected(_name):
        raise AssertionError("no symbol is read without a registry layout")

    monkeypatch.setattr(navigation, "lookup_symbol", unexpected)

    assert navigation.get_object_information(1, RtThreadLayout()) is None


def test_get_object_information_is_none_without_the_container(monkeypatch):
    """A layout with no reachable container array yields no information."""
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    info_layout = _registered_layout().structs["struct rt_object_information"]

    assert (
        navigation.get_object_information(
            1, RtThreadLayout(structs={"struct rt_object_information": info_layout})
        )
        is None
    )


def test_get_object_information_tolerates_an_unreadable_container(monkeypatch):
    """A container whose indexing fails degrades to ``None``, not a crash."""

    class _UnreadableContainer:
        def __getitem__(self, index: int):
            raise TypeError(f"unreadable at {index}")

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: _UnreadableContainer() if name == "_object_container" else None,
    )

    layout = _registered_layout()

    assert navigation.get_object_information(1, layout) is None


def test_get_object_information_is_none_when_no_entry_matches(monkeypatch):
    """An unknown type code walks the whole container and finds nothing."""

    class _Container:
        def __init__(self) -> None:
            self.reads = 0

        def __getitem__(self, index: int):
            self.reads += 1
            return index

    container = _Container()
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: container if name == "_object_container" else None,
    )
    monkeypatch.setattr(navigation, "read_field", lambda entry, _layout, _field: entry)

    assert navigation.get_object_information(99, _registered_layout()) is None
    assert container.reads == 16


def test_iter_objects_skips_an_unknown_type_code(monkeypatch):
    """An unregistered type code never reaches the container scan."""
    monkeypatch.setattr(
        navigation,
        "get_object_information",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_objects(99, RtThreadLayout())) == []


def test_iter_objects_skips_a_disabled_type(monkeypatch):
    """A type the kernel does not compile yields no objects."""
    layout = _registered_layout(object_types={9: _semaphore_type(enabled=False)})
    monkeypatch.setattr(
        navigation,
        "get_object_information",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation.iter_objects(9, layout)) == []


def test_iter_objects_requires_registry_information(monkeypatch):
    """No container entry for the type means no traversal."""
    monkeypatch.setattr(navigation, "get_object_information", lambda *_args: None)

    assert list(navigation.iter_objects(9, _registered_layout())) == []


def test_iter_objects_requires_the_information_layout(monkeypatch):
    """Without the registry struct layout the list head cannot be located."""
    layout = _registered_layout(structs={})
    monkeypatch.setattr(navigation, "get_object_information", lambda *_args: object())

    assert list(navigation.iter_objects(9, layout)) == []


def test_iter_objects_requires_an_object_list_head(monkeypatch):
    """A container entry without an object list yields no objects."""
    monkeypatch.setattr(navigation, "get_object_information", lambda *_args: object())
    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)

    assert list(navigation.iter_objects(9, _registered_layout())) == []


def test_iter_objects_walks_the_registry_list(monkeypatch):
    """The registry is traversed through the type's embedded list node."""

    info, head = object(), object()
    values = [object(), object()]
    captured: list[tuple[object, ListHook]] = []

    def fake_iter_list(head_value, hook):
        captured.append((head_value, hook))
        return iter(values)

    monkeypatch.setattr(navigation, "get_object_information", lambda *_args: info)
    monkeypatch.setattr(
        navigation,
        "read_field",
        lambda _value, _layout, field: head if field == "object_list" else None,
    )
    monkeypatch.setattr(navigation, "iter_list", fake_iter_list)

    assert list(navigation.iter_objects(9, _registered_layout())) == values
    head_value, hook = captured[0]
    assert head_value is head
    assert hook.node_path == ("parent", "list")
    assert hook.container_type == "struct rt_semaphore"
    assert hook.next_path == ("next",)


def test_resolve_object_rejects_an_unknown_type_code():
    """An unregistered type code resolves to nothing."""
    resolution = navigation.resolve_object(42, "work_sem", RtThreadLayout())

    assert resolution.status == "not_found"
    assert resolution.value is None


def test_resolve_object_requires_the_object_struct_layout():
    """A registered type whose struct is absent cannot be resolved by name."""
    layout = _registered_layout(structs={})

    resolution = navigation.resolve_object(9, "work_sem", layout)

    assert resolution.status == "not_found"
    assert resolution.value is None


def test_suspend_thread_names_returns_empty_without_a_wait_list_head(monkeypatch):
    """An unreadable wait-list field yields no waiters rather than a crash."""
    layout = RtThreadLayout(
        structs={
            "struct rt_semaphore": StructLayout("struct rt_semaphore"),
            "struct rt_thread": StructLayout("struct rt_thread"),
        }
    )
    monkeypatch.setattr(navigation, "read_field", lambda *_args: None)

    names = navigation.suspend_thread_names(
        object(), layout, "struct rt_semaphore", "suspend_thread"
    )

    assert names == []


def test_iter_threads_walks_the_thread_object_code(monkeypatch):
    """Thread iteration follows the layout's thread type code."""
    values = [object(), object()]
    monkeypatch.setattr(
        navigation,
        "iter_objects",
        lambda code, _layout: iter(values) if code == 1 else iter(()),
    )

    threads = list(navigation.iter_threads(RtThreadLayout(object_codes={"thread": 1})))

    assert threads == values


def test_iter_threads_is_empty_without_a_thread_object_code():
    """A layout without a thread code yields no threads instead of failing."""
    assert list(navigation.iter_threads(RtThreadLayout())) == []


def test_resolve_thread_requires_the_thread_object_code():
    """Without a thread type code a thread reference cannot be resolved."""
    resolution = navigation.resolve_thread("worker1", RtThreadLayout())

    assert resolution.status == "not_found"
    assert resolution.value is None


def test_resolve_thread_resolves_as_the_thread_kind(monkeypatch):
    """Thread resolution reports its kind so ambiguity advice reads as a thread."""
    captured: list[tuple[int, str, str | None]] = []

    def fake_resolve(type_code, name, _layout, *, kind=None):
        captured.append((type_code, name, kind))
        return navigation.ObjectResolution("found", "thread-value")

    monkeypatch.setattr(navigation, "resolve_object", fake_resolve)

    resolution = navigation.resolve_thread(
        "worker1", RtThreadLayout(object_codes={"thread": 1})
    )

    assert resolution.value == "thread-value"
    assert captured == [(1, "worker1", "thread")]


def test_resolve_timer_requires_the_timer_struct_layout():
    """Timers resolve by name only when the timer struct is in the layout."""
    resolution = navigation.resolve_timer("heartbeat", RtThreadLayout())

    assert resolution.status == "not_found"
    assert resolution.value is None


def test_resolve_adapter_target_rejects_a_kind_without_a_type_code():
    """An IPC kind the kernel does not compile resolves to nothing."""
    resolution = navigation.resolve_adapter_target("device", "uart0", RtThreadLayout())

    assert resolution.status == "not_found"
    assert resolution.value is None


def test_iter_object_names_skips_a_kind_without_its_struct_layout():
    """A registered IPC kind whose struct is absent completes to nothing."""
    layout = _registered_layout()

    assert list(navigation.iter_object_names("semaphore", layout)) == []


def test_current_thread_from_cpu_dereferences_a_pointer_descriptor(monkeypatch):
    """A per-CPU table of pointers is dereferenced before the field read."""
    current = object()

    class _PointerCpu:
        type = _FakeType(_FakeGdb.TYPE_CODE_PTR)

        def __init__(self, inner: object) -> None:
            self._inner = inner

        def __int__(self) -> int:
            return 0x3000

        def dereference(self) -> object:
            return self._inner

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)

    assert (
        navigation._current_thread_from_cpu(
            _PointerCpu(_Cpu(current_thread=_Ptr(0x10, current)))
        )
        is current
    )
    assert navigation._current_thread_from_cpu(None) is None


def test_current_thread_from_cpu_degrades_on_an_unreadable_descriptor(monkeypatch):
    """A descriptor without a current-thread field yields ``None``."""

    class _UnreadableCpu:
        type = _FakeType(0)

        def __getitem__(self, key: str):
            raise TypeError(key)

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)

    assert navigation._current_thread_from_cpu(_UnreadableCpu()) is None


def test_cpu_from_table_rejects_an_unknown_table_shape(monkeypatch):
    """A table that is neither an array nor a non-null pointer has no CPU."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)

    scalar_table = _FakeValue(0, [object()])
    null_pointer_table = _FakeValue(_FakeGdb.TYPE_CODE_PTR, [object()], address=0)

    assert navigation._cpu_from_table(scalar_table, 0) is None
    assert navigation._cpu_from_table(null_pointer_table, 0) is None


def test_cpu_from_table_degrades_on_an_unreadable_table(monkeypatch):
    """A table whose type cannot be inspected yields no CPU."""

    class _UnreadableTable:
        @property
        def type(self):
            raise TypeError("no type")

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)

    assert navigation._cpu_from_table(_UnreadableTable(), 0) is None


def test_selected_cpu_id_defaults_to_zero_without_gdb(monkeypatch):
    """Absent GDB, the selected CPU cannot be anything but CPU 0."""
    monkeypatch.setattr(navigation, "gdb", None)

    assert navigation._selected_cpu_id() == 0


def test_selected_cpu_id_falls_back_when_nothing_is_readable(monkeypatch):
    """No affinity register and no GDB thread view means CPU 0."""
    monkeypatch.setattr(navigation, "gdb", _CpuGdb(frame=_Frame({}), thread=None))

    assert navigation._selected_cpu_id() == 0


def test_selected_cpu_id_skips_a_negative_hart_id(monkeypatch):
    """A negative hart id is not a CPU index, so the thread fallback wins."""
    monkeypatch.setattr(
        navigation, "gdb", _CpuGdb(frame=_Frame({"mhartid": -1}), thread=_Thread(3))
    )

    assert navigation._selected_cpu_id() == 2


def test_selected_cpu_id_tolerates_an_unreadable_thread_view(monkeypatch):
    """A failing thread query leaves the CPU at the CPU 0 default."""

    class _BrokenThreadGdb(_CpuGdb):
        def selected_thread(self):
            raise self.error("no thread view")

    monkeypatch.setattr(navigation, "gdb", _BrokenThreadGdb())

    assert navigation._selected_cpu_id() == 0


def test_selected_cpu_id_masks_the_cortex_a_affinity(monkeypatch):
    """``mpidr_el1`` carries Aff0 in its low byte only."""
    monkeypatch.setattr(
        navigation, "gdb", _CpuGdb(frame=_Frame({"mpidr_el1": 0x81000002}))
    )

    assert navigation._selected_cpu_id() == 2


def test_smp_current_thread_is_none_without_a_selected_cpu(monkeypatch):
    """A negative CPU index cannot name a per-CPU descriptor."""
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: -1)

    assert navigation._smp_current_thread() is None


def test_smp_current_thread_is_none_when_no_cpu_table_resolves(monkeypatch):
    """Every candidate table spelling absent means no current thread."""
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 0)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation._smp_current_thread() is None


def test_iter_active_timers_skips_a_list_that_cannot_be_resolved(monkeypatch):
    """An unresolved timer-list symbol is skipped, not treated as empty."""

    hook = ListHook(
        head_symbol="_timer_list",
        node_path=("row", 0),
        container_type="struct rt_timer",
        next_path=("next",),
    )
    layout = RtThreadLayout(list_hooks={"timer_list": hook})
    monkeypatch.setattr(navigation, "resolve_list_head", lambda _hook: None)
    monkeypatch.setattr(
        navigation,
        "iter_list",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert list(navigation._iter_active_timers(layout)) == []


def test_active_timer_addresses_collects_only_addressable_timers(monkeypatch):
    """A null timer address is not provenance and is dropped."""
    timers = [_Obj(0x1000), _Obj(0), _Obj(0x2000)]
    monkeypatch.setattr(navigation, "_iter_active_timers", lambda _layout: iter(timers))
    monkeypatch.setattr(navigation, "value_address", lambda value: value._address)

    assert navigation.active_timer_addresses(RtThreadLayout()) == {0x1000, 0x2000}


def test_iter_timers_adds_registry_timers_once(monkeypatch):
    """Registry timers extend the active lists without repeating an address."""
    on_list = _Obj(0x1000)
    registered = [_Obj(0x1000), _Obj(0), _Obj(0x2000)]
    monkeypatch.setattr(
        navigation, "_iter_active_timers", lambda _layout: iter([on_list])
    )
    monkeypatch.setattr(
        navigation,
        "iter_objects",
        lambda code, _layout: iter(registered) if code == 5 else iter(()),
    )
    monkeypatch.setattr(navigation, "value_address", lambda value: value._address)

    timers = list(navigation.iter_timers(RtThreadLayout(object_codes={"timer": 5})))

    assert timers == [on_list, registered[2]]


def test_iter_timers_stops_after_the_active_lists_without_a_timer_code(monkeypatch):
    """A layout without a timer code reports only the active lists."""
    timers = [_Obj(0x1000), _Obj(0)]
    monkeypatch.setattr(navigation, "_iter_active_timers", lambda _layout: iter(timers))
    monkeypatch.setattr(navigation, "iter_objects", lambda *_args: iter([_Obj(0x9000)]))

    assert list(navigation.iter_timers(RtThreadLayout())) == timers


class _IrqCpu:
    """``struct rt_cpu`` stand-in exposing only ``irq_nest``."""

    def __init__(self, nest: object) -> None:
        self._nest = nest

    def __getitem__(self, key: str) -> object:
        if key != "irq_nest":
            raise TypeError(key)
        return self._nest


def test_read_irq_nest_reads_the_up_global(monkeypatch):
    """Uniprocessor kernels keep ``rt_interrupt_nest`` as a global."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: 3 if name == "rt_interrupt_nest" else None,
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.read_irq_nest() == 3


def test_read_irq_nest_reads_the_selected_cpu_field(monkeypatch):
    """SMP kernels keep the nest depth in the selected CPU descriptor."""
    table = _FakeValue(_FakeGdb.TYPE_CODE_ARRAY, [_IrqCpu(2)])
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: table if name == "_cpus" else None
    )
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 0)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.read_irq_nest() == 2


def test_read_irq_nest_is_none_without_gdb(monkeypatch):
    """No GDB interpreter means no interrupt state to report."""
    monkeypatch.setattr(navigation, "gdb", None)

    assert navigation.read_irq_nest() is None


def test_read_irq_nest_is_none_when_no_cpu_table_holds_the_counter(monkeypatch):
    """No global and no per-CPU table yields ``None``, never a guessed zero."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation.read_irq_nest() is None


def test_read_irq_nest_is_none_when_the_cpu_field_is_unreadable(monkeypatch):
    """A descriptor without ``irq_nest`` stops the search with ``None``."""

    class _UnreadableCpu:
        def __getitem__(self, key: str):
            raise TypeError(key)

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: None if name == "rt_interrupt_nest" else object(),
    )
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 0)
    monkeypatch.setattr(
        navigation, "_cpu_from_table", lambda _table, _cpu_id: _UnreadableCpu()
    )

    assert navigation.read_irq_nest() is None


def test_read_scheduler_lock_nest_reads_the_up_global(monkeypatch):
    """Uniprocessor kernels keep ``rt_scheduler_lock_nest`` as a global."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: 1 if name == "rt_scheduler_lock_nest" else None,
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.read_scheduler_lock_nest(None) == 1


def test_read_scheduler_lock_nest_reads_the_current_thread_field(monkeypatch):
    """SMP kernels keep the lock depth on the current thread."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.read_scheduler_lock_nest({"scheduler_lock_nest": 2}) == 2


def test_read_scheduler_lock_nest_is_none_without_a_readable_counter(monkeypatch):
    """A missing global and a missing thread field both degrade to ``None``."""

    class _ThreadWithoutCounter:
        def __getitem__(self, key: str):
            raise TypeError(key)

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation.read_scheduler_lock_nest(None) is None
    assert navigation.read_scheduler_lock_nest(_ThreadWithoutCounter()) is None

    monkeypatch.setattr(navigation, "gdb", None)

    assert navigation.read_scheduler_lock_nest(_ThreadWithoutCounter()) is None


def test_get_tick_falls_through_an_unreadable_rt_tick_symbol(monkeypatch):
    """A non-numeric ``rt_tick`` symbol falls back to CPU0's tick field."""

    class _UnreadableTick:
        def __int__(self):
            raise TypeError("not numeric")

    table = _FakeValue(_FakeGdb.TYPE_CODE_ARRAY, [_Cpu(tick=11)])
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: (
            _UnreadableTick()
            if name == "rt_tick"
            else table
            if name == "_cpus"
            else None
        ),
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.get_tick() == 11


def test_get_tick_is_none_when_no_cpu_table_resolves(monkeypatch):
    """No tick symbol and no per-CPU table means the tick is unavailable."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation.get_tick() is None


def test_get_tick_dereferences_a_pointer_cpu_entry(monkeypatch):
    """A per-CPU table of pointers is dereferenced before reading ``tick``."""

    class _PointerCpu:
        type = _FakeType(_FakeGdb.TYPE_CODE_PTR)

        def __init__(self, inner: object) -> None:
            self._inner = inner

        def __int__(self) -> int:
            return 0x4000

        def dereference(self) -> object:
            return self._inner

    table = _FakeValue(_FakeGdb.TYPE_CODE_ARRAY, [_PointerCpu(_Cpu(tick=5))])
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: table if name == "_cpus" else None
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.get_tick() == 5


def test_get_tick_skips_a_cpu_whose_tick_is_unreadable(monkeypatch):
    """A descriptor that cannot be inspected does not stop the table search."""

    class _UnreadableCpu:
        @property
        def type(self):
            raise TypeError("no type")

    second = _Cpu(tick=8)
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: object() if name == "rt_cpus" else None,
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    entries = iter([_UnreadableCpu(), second])
    monkeypatch.setattr(
        navigation, "_cpu_from_table", lambda _table, _cpu_id: next(entries, None)
    )

    assert navigation.get_tick() == 8


def test_get_tick_is_none_when_every_cpu_tick_is_unreadable(monkeypatch):
    """Unreadable tick fields leave the tick unavailable, not zero."""

    class _UnreadableCpu:
        @property
        def type(self):
            raise TypeError("no type")

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: object() if name == "_cpus" else None
    )
    monkeypatch.setattr(
        navigation, "_cpu_from_table", lambda _table, _cpu_id: _UnreadableCpu()
    )

    assert navigation.get_tick() is None


class _HeapHandle:
    """``system_heap`` stand-in with a GDB-like type and address."""

    def __init__(self, code: int, address: int = 0, inner: object = None) -> None:
        self.type = _FakeType(code)
        self._address = address
        self._inner = inner

    def __int__(self) -> int:
        return self._address

    def dereference(self) -> object:
        return self._inner


def test_deref_system_heap_resolves_pointer_and_plain_handles(monkeypatch):
    """4.1 declares the handle as either a pointer typedef or a plain struct."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)

    assert navigation._deref_system_heap() is None

    inner = object()
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: (
            _HeapHandle(_FakeGdb.TYPE_CODE_PTR, 0x1000, inner)
            if name == "system_heap"
            else None
        ),
    )

    assert navigation._deref_system_heap() is inner

    plain = _HeapHandle(0, 0x2000)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: plain if name == "system_heap" else None,
    )

    assert navigation._deref_system_heap() is plain


def test_deref_system_heap_is_none_when_the_handle_is_unreadable(monkeypatch):
    """A handle whose address cannot be converted is not dereferenced."""

    class _UnreadableHeap:
        type = _FakeType(_FakeGdb.TYPE_CODE_PTR)

        def __int__(self):
            raise TypeError("no address")

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: _UnreadableHeap() if name == "system_heap" else None,
    )

    assert navigation._deref_system_heap() is None


def test_system_heap_snapshot_degrades_when_the_memory_fields_are_unreadable(
    monkeypatch,
):
    """A ``system_heap`` without ``total``/``used``/``max`` has no counters."""

    class _UnreadableMemory:
        def __getitem__(self, key: str):
            raise KeyError(key)

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "_deref_system_heap", lambda: _UnreadableMemory())

    snapshot = navigation._system_heap_snapshot("slab", RtThreadLayout())

    assert snapshot == navigation.HeapSnapshot(algorithm="slab")


def test_get_heap_snapshot_reports_a_heap_less_build(monkeypatch):
    """``none`` is a probe result, not a heap to size."""
    monkeypatch.setattr(
        navigation,
        "_system_heap_snapshot",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unused")),
    )

    snapshot = navigation.get_heap_snapshot("none", RtThreadLayout())

    assert snapshot == navigation.HeapSnapshot(algorithm="none")


def test_resolve_adapter_target_routes_task_and_thread_aliases(monkeypatch):
    """Task and thread names share the thread resolution path."""
    monkeypatch.setattr(
        navigation,
        "resolve_thread",
        lambda target, _layout: navigation.ObjectResolution(
            "found", f"thread:{target}"
        ),
    )

    layout = RtThreadLayout()

    assert (
        navigation.resolve_adapter_target("task", "worker", layout).value
        == "thread:worker"
    )
    assert (
        navigation.resolve_adapter_target(" Thread ", "worker", layout).value
        == "thread:worker"
    )


def test_resolve_adapter_target_routes_timer_targets(monkeypatch):
    """A timer target never falls through to the IPC type-code path."""
    monkeypatch.setattr(
        navigation,
        "resolve_timer",
        lambda target, _layout: navigation.ObjectResolution("found", f"timer:{target}"),
    )

    resolution = navigation.resolve_adapter_target(
        "timer", "heartbeat", RtThreadLayout()
    )

    assert resolution.value == "timer:heartbeat"


def test_resolve_adapter_target_routes_ipc_kinds_through_the_type_code(monkeypatch):
    """An IPC kind resolves through its probed object type code."""
    monkeypatch.setattr(
        navigation,
        "resolve_object",
        lambda code, target, _layout, *, kind=None: navigation.ObjectResolution(
            "found", (code, target, kind)
        ),
    )

    resolution = navigation.resolve_adapter_target(
        "semaphore",
        "work",
        RtThreadLayout(),
        type_code_resolver=lambda name, _layout: {"semaphore": 2}.get(name),
    )

    assert resolution.value == (2, "work", "semaphore")


def test_current_thread_from_cpu_degrades_on_an_uninspectable_descriptor(monkeypatch):
    """A descriptor whose type cannot be inspected yields ``None``."""

    class _UninspectableCpu:
        @property
        def type(self):
            raise TypeError("no type")

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)

    assert navigation._current_thread_from_cpu(_UninspectableCpu()) is None


def test_iter_object_names_drops_an_unreadable_timer_name(monkeypatch):
    """Timers without a readable name are not offered as completions."""
    layout = RtThreadLayout(
        structs={"struct rt_timer": StructLayout("struct rt_timer")}
    )
    timers = [object(), object()]
    names = {id(timers[0]): None, id(timers[1]): "watchdog"}
    monkeypatch.setattr(navigation, "iter_timers", lambda _layout: iter(timers))
    monkeypatch.setattr(navigation, "read_field", lambda value, _sl, _f: value)
    monkeypatch.setattr(navigation, "read_cstring", lambda value: names.get(id(value)))

    assert list(navigation.iter_object_names("timer", layout)) == ["watchdog"]


def test_infer_stack_growth_needs_two_equally_sized_samples():
    """Samples of different lengths cannot be compared, so direction is unknown."""
    assert navigation.infer_stack_growth(b"", b"") is None
    assert navigation.infer_stack_growth(b"\xef", b"\xef\xef") is None


def test_infer_stack_growth_reads_the_untouched_boundary():
    """Only a single untouched edge proves the direction of growth."""
    fill = bytes([navigation.RT_THREAD_STACK_FILL]) * 8
    used = bytes(range(1, 9))

    assert navigation.infer_stack_growth(fill, used) is False
    assert navigation.infer_stack_growth(used, fill) is True
    assert navigation.infer_stack_growth(fill, fill) is None
    assert navigation.infer_stack_growth(used, used) is None


def test_get_tick_continues_past_a_cpu_without_a_tick_field(monkeypatch):
    """An unreadable tick on one CPU does not stop the remaining lookups."""
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: object() if name == "_cpus" else None
    )
    entries = iter([_Cpu(tick=None), _Cpu(tick=9)])
    monkeypatch.setattr(
        navigation, "_cpu_from_table", lambda _table, _cpu_id: next(entries, None)
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)

    assert navigation.get_tick() == 9


class _SwitchCpu:
    def __init__(self, value: object) -> None:
        self._value = value

    def __getitem__(self, key: str) -> object:
        if key != "irq_switch_flag":
            raise TypeError(key)
        return self._value


def test_selected_cpu_id_delegates_to_the_halted_core(monkeypatch):
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 2)
    assert navigation.selected_cpu_id() == 2


def test_read_irq_switch_flag_reads_the_up_global(monkeypatch):
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: 5 if name == "rt_thread_switch_interrupt_flag" else None,
    )
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    assert navigation.read_irq_switch_flag() == 5


def test_read_irq_switch_flag_reads_the_selected_cpu_field(monkeypatch):
    table = _FakeValue(_FakeGdb.TYPE_CODE_ARRAY, [_SwitchCpu(2)])
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation, "lookup_symbol", lambda name: table if name == "_cpus" else None
    )
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 0)
    monkeypatch.setattr(navigation, "read_int", lambda value: value)
    assert navigation.read_irq_switch_flag() == 2


def test_read_irq_switch_flag_is_none_without_gdb_or_tables(monkeypatch):
    monkeypatch.setattr(navigation, "gdb", None)
    assert navigation.read_irq_switch_flag() is None
    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(navigation, "lookup_symbol", lambda _name: None)
    assert navigation.read_irq_switch_flag() is None


def test_read_irq_switch_flag_is_none_when_the_cpu_field_is_unreadable(monkeypatch):
    class _UnreadableCpu:
        def __getitem__(self, key: str):
            raise TypeError(key)

    monkeypatch.setattr(navigation, "gdb", _FakeGdb)
    monkeypatch.setattr(
        navigation,
        "lookup_symbol",
        lambda name: None if name == "rt_thread_switch_interrupt_flag" else object(),
    )
    monkeypatch.setattr(navigation, "_selected_cpu_id", lambda: 0)
    monkeypatch.setattr(
        navigation,
        "_cpu_from_table",
        lambda _table, _cpu_id: _UnreadableCpu(),
    )
    assert navigation.read_irq_switch_flag() is None
