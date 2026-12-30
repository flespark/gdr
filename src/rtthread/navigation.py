"""RT-Thread kernel object navigation.

This module owns RT-Thread's global symbols, object registry, traversal
policy, and the halted system-heap snapshot. It returns raw ``gdb.Value``
objects so callers can continue with native GDB expressions and
layout-driven pretty-printers.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from core.gdb_bridge import (
    array_item,
    lookup_symbol,
    read_cstring,
    read_int,
    safe_dereference,
    safe_int,
    value_address,
)
from core.gdb_layout import iter_list, read_field, resolve_list_head
from core.layout import ListHook, StructLayout
from core.object_ref import (
    ObjectCandidate,
    ObjectResolution,
    resolve_object_ref,
    symbol_addresses_for,
    symbol_value_address,
)
from rtthread.layout import (
    RT_THREAD_STACK_FILL,
    RtThreadLayout,
    object_information_layout,
)


def _object_code(kl: RtThreadLayout, name: str) -> int | None:
    """Return an active target's numeric code for a semantic object name."""
    return kl.object_codes.get(name)


def _object_container() -> gdb.Value | None:
    """Return the object-registry table, tolerating the 3.1.x symbol name.

    RT-Thread 4.x declares ``static _object_container`` while the 3.1 series
    kept the historical ``static rt_object_container`` spelling. Both are
    looked up as identifiers so ``rt_object_get_information()`` (an inferior
    call) is never needed.
    """
    for name in ("_object_container", "rt_object_container"):
        container = lookup_symbol(name)
        if container is not None:
            return container
    return None


def get_object_information(type_code: int, kl: RtThreadLayout) -> gdb.Value | None:
    """Obtain RT-Thread object registry information for an object type code.

    Reads the static ``_object_container`` / ``rt_object_container`` array.
    The kernel helper ``rt_object_get_information()`` is not called: that
    would resume the inferior.
    """
    info_layout = object_information_layout(kl)
    if info_layout is None:
        return None

    container = _object_container()
    if container is None:
        return None
    try:
        # NOTE: the array length is config-dependent (conditional enum), so
        # iterate until an unknown type or the end of the array is reached.
        for index in range(16):
            entry = container[index]
            entry_type = read_field(entry, info_layout, "type")
            if entry_type is not None and int(entry_type) == type_code:
                return entry
    except (gdb.error, gdb.MemoryError, IndexError, TypeError, ValueError):
        pass

    return None


def iter_objects(type_code: int, kl: RtThreadLayout) -> Iterator[gdb.Value]:
    """Iterate all RT-Thread objects of a given type."""
    type_info = kl.object_types.get(type_code)
    if type_info is None or not type_info.enabled:
        return

    info = get_object_information(type_code, kl)
    info_layout = object_information_layout(kl)
    if info is None or info_layout is None:
        return

    object_list = read_field(info, info_layout, "object_list")
    if object_list is None:
        return
    hook = ListHook(
        head_symbol="",
        node_path=type_info.list_path,
        container_type=type_info.struct_name,
        next_path=type_info.next_path,
    )
    yield from iter_list(object_list, hook)


def _symbol_object_addresses(name: str) -> list[int]:
    """Return every non-zero object address resolved from symbol *name*."""
    return symbol_addresses_for(
        name,
        address_of=lambda v: symbol_value_address(
            v, safe_int_fn=safe_int, value_address_fn=value_address
        ),
        single_lookup=lookup_symbol,
    )


def resolve_object(
    type_code: int, name: str, kl: RtThreadLayout, *, kind: str | None = None
) -> ObjectResolution[gdb.Value]:
    """Resolve an RT-Thread object by name, symbol, or address."""
    type_info = kl.object_types.get(type_code)
    if type_info is None:
        return ObjectResolution(status="not_found")
    layout = kl.structs.get(type_info.struct_name)
    if layout is None:
        return ObjectResolution(status="not_found")
    candidates = [
        ObjectCandidate(
            address=value_address(obj),
            value=obj,
            name=read_cstring(read_field(obj, layout, "name")) or None,
        )
        for obj in iter_objects(type_code, kl)
    ]
    return resolve_object_ref(
        kind or type_info.name,
        name,
        candidates,
        symbol_addresses=_symbol_object_addresses,
    )


def find_object(type_code: int, name: str, kl: RtThreadLayout) -> gdb.Value | None:
    """Find an RT-Thread object by name, symbol, or address."""
    resolution = resolve_object(type_code, name, kl)
    return resolution.value if resolution.status == "found" else None


MAX_SUSPEND_THREADS = 256


def iter_suspend_threads(
    head_value: gdb.Value,
) -> Iterator[gdb.Value]:
    """Iterate threads linked through one wait-list head.

    Each wait-list node is a ``struct rt_thread.tlist`` embedded node, so
    ``container_of`` recovers the containing thread. Traversal is bounded by
    :data:`MAX_SUSPEND_THREADS` and inherits cycle / bad-pointer / node-limit
    protection from :func:`core.gdb_layout.iter_list`.
    """
    hook = ListHook(
        head_symbol="",
        node_path=("tlist",),
        container_type="struct rt_thread",
        next_path=("next",),
    )
    yield from iter_list(head_value, hook, max_count=MAX_SUSPEND_THREADS)


def suspend_thread_names(
    value: gdb.Value, kl: RtThreadLayout, struct_name: str, field_name: str
) -> list[str]:
    """Return a stable waiter-name list for one object's wait list.

    Args:
        value: The object whose wait list is inspected.
        kl: Active kernel layout.
        struct_name: Struct name of the object (e.g. ``struct rt_semaphore``).
        field_name: Layout field holding the wait-list head.

    Returns:
        Thread names in list order; unreadable names render as ``<invalid>``.
        An empty list means the list is empty or the struct/field is absent
        (callers distinguish those cases from the layout).
    """
    sl = kl.structs.get(struct_name)
    thread_layout = kl.structs.get("struct rt_thread")
    if sl is None or thread_layout is None:
        return []
    head = read_field(value, sl, field_name)
    if head is None:
        return []
    names: list[str] = []
    for thread in iter_suspend_threads(head):
        name = read_cstring(read_field(thread, thread_layout, "name"))
        names.append(name or "<invalid>")
    return names


def iter_threads(kl: RtThreadLayout) -> Iterator[gdb.Value]:
    """Iterate all RT-Thread thread objects."""
    type_code = _object_code(kl, "thread")
    if type_code is not None:
        yield from iter_objects(type_code, kl)


def resolve_thread(name: str, kl: RtThreadLayout) -> ObjectResolution[gdb.Value]:
    """Resolve an RT-Thread thread by name, symbol, or address."""
    type_code = _object_code(kl, "thread")
    if type_code is None:
        return ObjectResolution(status="not_found")
    return resolve_object(type_code, name, kl, kind="thread")


def find_thread(name: str, kl: RtThreadLayout) -> gdb.Value | None:
    """Find an RT-Thread thread by name, symbol, or address."""
    type_code = _object_code(kl, "thread")
    return find_object(type_code, name, kl) if type_code is not None else None


def resolve_timer(text: str, kl: RtThreadLayout) -> ObjectResolution[gdb.Value]:
    """Resolve an RT-Thread timer by name, symbol, or address."""
    timer_layout = kl.structs.get("struct rt_timer")
    if timer_layout is None:
        return ObjectResolution(status="not_found")
    candidates = [
        ObjectCandidate(
            address=value_address(value),
            value=value,
            name=read_cstring(read_field(value, timer_layout, "name")) or None,
        )
        for value in iter_timers(kl)
    ]
    return resolve_object_ref(
        "timer", text, candidates, symbol_addresses=_symbol_object_addresses
    )


def find_timer_by_target(text: str, kl: RtThreadLayout) -> gdb.Value | None:
    """Find an RT-Thread timer by name, symbol, or address."""
    resolution = resolve_timer(text, kl)
    return resolution.value if resolution.status == "found" else None


def resolve_adapter_target(
    kind: str,
    target: str,
    kl: RtThreadLayout,
    *,
    find_thread_fn=find_thread,
    find_timer_fn=find_timer_by_target,
    find_object_fn=find_object,
    type_code_resolver=None,
) -> ObjectResolution[gdb.Value]:
    """Resolve one RT-Thread target across task/timer/IPC kinds."""
    from core.object_ref import resolve_or_legacy

    requested = kind.strip().lower()
    if requested in ("task", "thread"):
        return resolve_or_legacy(
            lambda: resolve_thread(target, kl),
            lambda: find_thread_fn(target, kl),
            find_thread_fn is not find_thread,
        )
    if requested == "timer":
        return resolve_or_legacy(
            lambda: resolve_timer(target, kl),
            lambda: find_timer_fn(target, kl),
            find_timer_fn is not find_timer_by_target,
        )
    type_code = type_code_resolver(requested, kl) if type_code_resolver else None
    if type_code is None:
        return ObjectResolution("not_found")
    return resolve_or_legacy(
        lambda: resolve_object(type_code, target, kl, kind=requested),
        lambda: find_object_fn(type_code, target, kl),
        find_object_fn is not find_object,
    )


def iter_object_names(kind: str, kl: RtThreadLayout) -> Iterator[str]:
    """Yield object names of a semantic kind for command completion.

    Args:
        kind: Semantic kind (``task``, ``semaphore``, ``mutex``, ``event``,
            ``mailbox``, ``msgqueue``, ``mempool``, ``timer``).
        kl: Active kernel layout.

    Traverses the live kernel registry so tab-completion reflects objects that
    exist right now, including version/config-conditional ones.
    """
    if kind == "task":
        kind = "thread"
    if kind == "timer":
        for value in iter_timers(kl):
            name = read_cstring(
                read_field(value, kl.structs["struct rt_timer"], "name")
            )
            if name:
                yield name
        return

    type_code = kl.object_codes.get(kind)
    if type_code is None:
        return
    type_info = kl.object_types.get(type_code)
    if type_info is None or not type_info.enabled:
        return
    layout = kl.structs.get(type_info.struct_name)
    if layout is None:
        return
    for value in iter_objects(type_code, kl):
        name = read_cstring(read_field(value, layout, "name"))
        if name:
            yield name


def _current_thread_from_cpu(cpu: gdb.Value | None) -> gdb.Value | None:
    """Read ``current_thread`` from an RT-Thread per-CPU descriptor."""
    if cpu is None:
        return None
    try:
        if cpu.type.strip_typedefs().code == gdb.TYPE_CODE_PTR:
            cpu = safe_dereference(cpu)
        return safe_dereference(array_item(cpu, "current_thread"))
    except (gdb.error, gdb.MemoryError, IndexError, TypeError, ValueError):
        return None


def _cpu_from_table(table: gdb.Value | None, cpu_id: int) -> gdb.Value | None:
    """Return a per-CPU descriptor from an array or pointer table."""
    if table is None:
        return None
    try:
        table_type = table.type.strip_typedefs()
        if table_type.code == gdb.TYPE_CODE_ARRAY:
            return array_item(table, cpu_id)
        if table_type.code == gdb.TYPE_CODE_PTR and int(table) != 0:
            return array_item(table, cpu_id)
    except (gdb.error, gdb.MemoryError, IndexError, TypeError, ValueError):
        pass
    return None


def _selected_cpu_id() -> int:
    """Return GDB's selected CPU index without resuming the inferior.

    Prefers the halted core's affinity register (Cortex-A ``mpidr`` /
    ``mpidr_el1``, RISC-V ``mhartid``), then GDB's selected thread number.
    Falls back to CPU 0 when neither is available.
    """
    if gdb is None:
        return 0
    try:
        frame = gdb.selected_frame()
    except (gdb.error, AttributeError, RuntimeError):
        frame = None
    if frame is not None:
        for name, mask in (("mhartid", None), ("mpidr", 0xFF), ("mpidr_el1", 0xFF)):
            try:
                raw = int(frame.read_register(name))
            except (gdb.error, AttributeError, TypeError, ValueError):
                continue
            cpu_id = raw if mask is None else raw & mask
            if cpu_id >= 0:
                return cpu_id
    try:
        thread = gdb.selected_thread()
        if thread is not None and int(thread.num) >= 1:
            return int(thread.num) - 1
    except (gdb.error, AttributeError, TypeError, ValueError):
        pass
    return 0


def selected_cpu_id() -> int:
    """Return GDB's selected CPU index without resuming the inferior.

    Prefers the halted core's affinity register (Cortex-A ``mpidr`` /
    ``mpidr_el1``, RISC-V ``mhartid``), then GDB's selected thread number.
    Falls back to CPU 0 when neither is available.
    """
    return _selected_cpu_id()


def _smp_current_thread() -> gdb.Value | None:
    """Return the current thread for GDB's selected RT-Thread CPU."""
    cpu_id = _selected_cpu_id()
    if cpu_id < 0:
        return None

    # NOTE: backing storage changed from rt_cpus[] / rt_cpu_table to _cpus[]
    # across 3.1 and 4.x; rt_cpu_index() is not called because that would
    # resume the inferior.
    for symbol in ("_cpus", "rt_cpus", "rt_cpu_table", "_rt_cpus"):
        cpu = _cpu_from_table(lookup_symbol(symbol), cpu_id)
        current = _current_thread_from_cpu(cpu)
        if current is not None:
            return current
    return None


def get_current_thread() -> gdb.Value | None:
    """Return the thread executing on GDB's selected RT-Thread CPU.

    Non-SMP kernels expose the scalar ``rt_current_thread``. SMP kernels keep
    the handle in the selected CPU's ``struct rt_cpu.current_thread``.
    """
    current = safe_dereference(lookup_symbol("rt_current_thread"))
    if current is not None:
        return current

    return _smp_current_thread()


def _iter_active_timers(kl: RtThreadLayout) -> Iterator[gdb.Value]:
    """Yield timers linked on the hard/soft active timer lists only."""
    for hook_name in ("timer_list", "soft_timer_list"):
        hook = kl.list_hooks.get(hook_name)
        if hook is None:
            continue
        head = resolve_list_head(hook)
        if head is None:
            continue
        yield from iter_list(head, hook)


def active_timer_addresses(kl: RtThreadLayout) -> set[int]:
    """Addresses on the active timer lists, for provenance and checks.

    An empty set means no active timer was reachable -- either none is
    started or the layout carries no timer-list hooks -- so callers treat
    it as evidence, never as an error.
    """
    addresses: set[int] = set()
    for timer in _iter_active_timers(kl):
        address = value_address(timer)
        if address:
            addresses.add(address)
    return addresses


def iter_timers(kl: RtThreadLayout) -> Iterator[gdb.Value]:
    """Iterate RT-Thread timers via active lists and the object registry."""
    seen: set[int] = set()

    for timer in _iter_active_timers(kl):
        address = value_address(timer)
        if address:
            seen.add(address)
        yield timer

    # NOTE: some RT-Thread 4.0.x builds register timers in the object
    # container before they appear in active timer lists at our breakpoint.
    timer_type = _object_code(kl, "timer")
    if timer_type is None:
        return
    for timer in iter_objects(timer_type, kl):
        address = value_address(timer)
        if address and address not in seen:
            yield timer


# NOTE: ``gdr probe`` runs before any adapter is initialized, so the markers
# it checks live here with the scheduler and tick symbols this module already
# owns rather than being re-spelled by a consumer (one lookup table per domain).
PROBE_MARKERS: tuple[str, ...] = (
    "rt_thread_self",
    "rt_tick",
    "_object_container",
    "rt_object_container",
)


# NOTE: RT-Thread names its per-CPU table differently across ports and
# releases; the tick and the interrupt nest read the same candidate list.
_CPU_TABLE_SYMBOLS: tuple[str, ...] = ("_cpus", "rt_cpus", "rt_cpu_table", "_rt_cpus")


def read_irq_nest() -> int | None:
    """Interrupt nesting depth of the selected CPU, or ``None`` when unreadable.

    UP kernels keep ``rt_interrupt_nest`` as a global; SMP kernels keep it in
    the selected CPU's ``struct rt_cpu.irq_nest``.
    """
    if gdb is None:
        return None
    nest = lookup_symbol("rt_interrupt_nest")
    if nest is not None:
        return read_int(nest)
    for symbol in _CPU_TABLE_SYMBOLS:
        cpu = _cpu_from_table(lookup_symbol(symbol), _selected_cpu_id())
        if cpu is None:
            continue
        try:
            return read_int(cpu["irq_nest"])
        except (gdb.error, gdb.MemoryError, TypeError, ValueError):
            return None
    return None


def read_irq_switch_flag() -> int | None:
    """Pending IRQ context-switch flag of the selected CPU, or ``None``.

    UP kernels keep ``rt_thread_switch_interrupt_flag`` as a global; SMP
    kernels keep it in the selected CPU's ``struct rt_cpu.irq_switch_flag``.
    """
    if gdb is None:
        return None
    flag = lookup_symbol("rt_thread_switch_interrupt_flag")
    if flag is not None:
        return read_int(flag)
    for symbol in _CPU_TABLE_SYMBOLS:
        cpu = _cpu_from_table(lookup_symbol(symbol), _selected_cpu_id())
        if cpu is None:
            continue
        try:
            return read_int(cpu["irq_switch_flag"])
        except (gdb.error, gdb.MemoryError, TypeError, ValueError):
            return None
    return None


def read_scheduler_lock_nest(current: gdb.Value | None) -> int | None:
    """Scheduler lock nesting depth, or ``None`` when no counter is readable.

    UP kernels (3.1.x and some 4.0.x) keep ``rt_scheduler_lock_nest`` as a
    global. SMP kernels keep it per thread, so the field is read from the
    current thread by name: a missing field (a layout without the counter)
    raises inside GDB and yields ``None`` rather than a guessed zero.
    """
    if gdb is None:
        return None
    nest = lookup_symbol("rt_scheduler_lock_nest")
    if nest is not None:
        return read_int(nest)
    if current is None:
        return None
    try:
        return read_int(current["scheduler_lock_nest"])
    except (gdb.error, gdb.MemoryError, TypeError, ValueError):
        return None


def infer_stack_growth(low_edge: bytes, high_edge: bytes) -> bool | None:
    """Infer stack growth from equally sized initialized boundary samples."""
    if not low_edge or len(low_edge) != len(high_edge):
        return None
    fill = bytes([RT_THREAD_STACK_FILL]) * len(low_edge)
    low_untouched = low_edge == fill
    high_untouched = high_edge == fill
    return high_untouched if low_untouched != high_untouched else None


def get_tick() -> int | None:
    """Read the current RT-Thread kernel tick without resuming the inferior."""
    tick = lookup_symbol("rt_tick")
    if tick is not None:
        try:
            return int(tick)
        except (gdb.error, TypeError, ValueError):
            pass

    # NOTE: SMP builds alias rt_tick to rt_cpu_index(0)->tick; the UP
    # symbol is absent, so read CPU0's tick field from the per-CPU table.
    for symbol in _CPU_TABLE_SYMBOLS:
        cpu = _cpu_from_table(lookup_symbol(symbol), 0)
        if cpu is None:
            continue
        try:
            if cpu.type.strip_typedefs().code == gdb.TYPE_CODE_PTR:
                cpu = safe_dereference(cpu)
            tick = read_int(array_item(cpu, "tick"))
            if tick is not None:
                return tick
        except (gdb.error, gdb.MemoryError, IndexError, TypeError, ValueError):
            continue
    return None


@dataclass
class HeapSnapshot:
    """Halted-state system-heap summary for ``rtt system`` and ``rtt heap``.

    ``algorithm`` is the probed allocator name; ``used``/``total``/``max_used``
    are ``None`` when the target does not expose the corresponding counter.
    """

    algorithm: str  # "small_mem", "slab", "memheap", "none"
    used: int | None = None
    total: int | None = None
    max_used: int | None = None


def _deref_system_heap() -> gdb.Value | None:
    """Return the dereferenced ``system_heap`` handle, or the value itself.

    4.1 small_mem/slab declare ``system_heap`` as a pointer typedef while
    memheap-as-heap declares it as a plain ``struct rt_memheap`` value.
    """
    heap = lookup_symbol("system_heap")
    if heap is None:
        return None
    try:
        if heap.type.strip_typedefs().code == gdb.TYPE_CODE_PTR and int(heap) != 0:
            return safe_dereference(heap)
        return heap
    except (gdb.error, gdb.MemoryError, TypeError, ValueError):
        return None


def _memheap_snapshot(
    heap: gdb.Value | None, layout: StructLayout | None
) -> HeapSnapshot | None:
    """Read pool/available/max from a memheap object, or ``None`` if unreadable.

    A missing ``struct rt_memheap`` layout must not reach ``read_field``: that
    accessor assumes a concrete ``StructLayout`` and would raise
    ``AttributeError`` instead of degrading.
    """
    if heap is None or layout is None:
        return None
    pool = read_int(read_field(heap, layout, "pool_size"))
    available = read_int(read_field(heap, layout, "available_size"))
    max_used = read_int(read_field(heap, layout, "max_used_size"))
    used = (
        max(pool - available, 0) if pool is not None and available is not None else None
    )
    return HeapSnapshot(algorithm="memheap", used=used, total=pool, max_used=max_used)


def _system_heap_snapshot(heap_type: str, kl: RtThreadLayout) -> HeapSnapshot | None:
    """Snapshot the 4.1 ``system_heap`` handle (rt_memory or rt_memheap)."""
    heap = _deref_system_heap()
    if heap is None:
        return None
    if heap_type == "memheap":
        return _memheap_snapshot(heap, kl.structs.get("struct rt_memheap"))
    # small_mem/slab embed ``struct rt_memory`` at offset 0, so the totals read
    # through the handle's declared ``struct rt_memory`` type.
    try:
        total = read_int(heap["total"])
        used = read_int(heap["used"])
        max_used = read_int(heap["max"])
    except (gdb.error, gdb.MemoryError, TypeError, KeyError, IndexError, ValueError):
        return HeapSnapshot(algorithm=heap_type)
    return HeapSnapshot(algorithm=heap_type, used=used, total=total, max_used=max_used)


def _globals_small_mem_snapshot(algorithm: str) -> HeapSnapshot | None:
    """Snapshot the 4.0 small_mem / slab static globals.

    small_mem exposes ``mem_size_aligned`` for the total; slab stores only
    ``heap_start``/``heap_end`` (both are ``rt_ubase_t`` globals), so the total
    degrades to ``heap_end - heap_start`` when the aligned size is absent.
    """
    used = read_int(lookup_symbol("used_mem"))
    max_used = read_int(lookup_symbol("max_mem"))
    total = read_int(lookup_symbol("mem_size_aligned"))
    if total is None:
        heap_end = read_int(lookup_symbol("heap_end"))
        heap_start = read_int(lookup_symbol("heap_start"))
        if heap_end is not None and heap_start is not None:
            total = heap_end - heap_start
    if used is None and total is None and max_used is None:
        return None
    return HeapSnapshot(algorithm=algorithm, used=used, total=total, max_used=max_used)


def _globals_memheap_snapshot(kl: RtThreadLayout) -> HeapSnapshot | None:
    """Snapshot the 4.0 ``_heap`` memheap-as-heap static object."""
    return _memheap_snapshot(
        lookup_symbol("_heap"), kl.structs.get("struct rt_memheap")
    )


def get_heap_snapshot(heap_type: str, kl: RtThreadLayout) -> HeapSnapshot:
    """Read a halted-state system-heap snapshot without inferior calls.

    Prefers the 4.1 ``system_heap`` handle, then 4.0 static globals, mirroring
    the kernel's ``rt_memory_info`` / ``rt_memheap_info`` formulas. Only the
    system heap is reported; ``struct rt_memory`` objects that are not the
    system allocator are deliberately excluded.
    """
    if heap_type != "none":
        snap = _system_heap_snapshot(heap_type, kl)
        if snap is not None:
            return snap
        if heap_type == "memheap":
            snap = _globals_memheap_snapshot(kl)
        else:
            snap = _globals_small_mem_snapshot(heap_type)
        if snap is not None:
            return snap
    return HeapSnapshot(algorithm=heap_type)
