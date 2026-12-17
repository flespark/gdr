"""RT-Thread single-object detail builders.

Produces vertical ``(key, value)`` pairs for the ``rtt <object> <name>``
detail commands. It consumes intermediate models owned by ``adapter.py``;
field names and version conditionals stay in the RT-Thread package, while the
generic renderer in ``core.commands`` only prints the pairs.

The advanced builders (mailbox slots, message-queue nodes, memory-pool free
list) take the raw ``gdb.Value`` plus the active ``RtThreadLayout`` so they can
walk kernel memory with bounded, corruption-guarded traversal and report
consistency checks alongside the readable summary.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, TypeVar

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from core.adapter import active
from core.constants import GDR_MAX_TRAVERSAL_COUNT
from core.gdb_bridge import (
    TARGET_ACCESS_ERRORS,
    arch_or_default,
    gdb_command_guard,
    info,
    lookup_symbol,
    lookup_type,
    read_bytes,
    read_cstring,
    read_int,
    read_uint_at,
    type_size,
    value_address,
    warn,
)
from core.gdb_layout import member_offset, read_field, read_field_at
from core.gdb_macros import read_macro_int
from core.layout import StructLayout
from core.object_ref import ObjectCandidate, resolve_object_ref
from core.presentation import (
    CheckFinding,
    CheckReport,
    CheckScopeError,
    check_findings,
    verdict_severity,
)
from core.printers import ProgressReporter, print_table
from rtthread.layout import RT_TIMER_FLAG_ACTIVATED, RtThreadLayout
from rtthread.navigation import (
    _symbol_object_addresses,
    active_timer_addresses,
    get_current_thread,
    get_tick,
    iter_objects,
    iter_threads,
    iter_timers,
)

if TYPE_CHECKING:
    from rtthread.adapter import RtThreadAdapter


def walk_linked_addresses(
    head: int | None, ptrsize: int, endian: Literal["little", "big"], max_count: int
) -> list[int]:
    """Walk a singly/doubly linked list of raw pointers, bounded and cycle-safe.

    Returns the visited node addresses in order. Stops on a null pointer, a
    repeated address (cycle), or after ``max_count`` entries.
    """
    nodes: list[int] = []
    seen: set[int] = set()
    node = head
    while node is not None and node != 0 and len(nodes) < max_count:
        if node in seen:
            break
        seen.add(node)
        nodes.append(node)
        node = read_uint_at(node, ptrsize, endian=endian)
    return nodes


def messagequeue_consistency(
    entry: int, active_count: int, free_count: int, max_msgs: int
) -> str:
    """Return a human-readable consistency verdict for a message queue."""
    problems: list[str] = []
    if entry != active_count:
        problems.append(f"entry {entry} != active nodes {active_count}")
    if max_msgs > 0 and free_count + active_count != max_msgs:
        problems.append(
            f"free {free_count} + active {active_count} != max_msgs {max_msgs}"
        )
    if not problems:
        return f"ok (entry={entry}, free={free_count}, max={max_msgs})"
    return "mismatch: " + "; ".join(problems)


# ---
# System-heap block walks (``rtt heap``)
# ---------------------------------------------------------------------------
#
# These walks mirror the kernel's own ``memtrace``/``memcheck`` loops but run on
# halted memory only: they cast item addresses to the heap block-header DWARF
# type (via ``member_offset``) and read raw bytes. Missing DWARF types or
# unreadable memory degrade to ``None`` so the caller keeps the snapshot and
# marks Blocks/Holes unavailable.

# struct heap_mem / struct rt_memheap_item magic constants (mem.c / memheap.c).
HEAP_MAGIC = 0x1EA0
MEMHEAP_MAGIC = 0x1EA01EA0

# slab page types (slab.c).
PAGE_TYPE_FREE = 0x00

# Kernel MEMTRACE owner names are ``rt_uint8_t thread[4]`` /
# ``owner_thread_name[4]`` (mem.c / memheap.c), not pointer-width fields.
_MEMTRACE_NAME_WIDTH = 4


@dataclass(frozen=True)
class WalkBlock:
    """One block of the bounded walk, in address order.

    ``span`` is the block's full extent including its header, the unit the
    kernel counts; ``owner`` is the MEMTRACE thread name of a used block, or
    ``None`` when the allocator keeps no owner.
    """

    address: int
    span: int
    used: bool
    owner: str | None = None


@dataclass
class HeapWalk:
    """Bounded system-heap block walk result for ``rtt heap`` diagnostics.

    All sizes are bytes. ``used_bytes`` / ``total_bytes`` follow the kernel's
    snapshot counters: a used block counts its full span including its header,
    and ``total_bytes`` is the arena capacity without the end sentinel. They are
    set only when the walk closed without truncation or corruption. ``hole_sizes``
    are the usable payload bytes of each free block. ``blocks`` lists every
    walked block (the heap-dump bitmap draws them) and ``base``/``end`` bound the
    arena they cover. Slab page walks leave the byte counts unset.
    """

    used_blocks: int
    free_blocks: int
    hole_sizes: list[int]
    truncated: bool = False
    corrupt: bool = False
    used_bytes: int | None = None
    total_bytes: int | None = None
    blocks: list[WalkBlock] = field(default_factory=list)
    base: int = 0
    end: int = 0


def _read_name_at(
    addr: int,
    type_name: str,
    layout: StructLayout,
    field: str,
    width: int,
    _endian: Literal["little", "big"],
) -> str | None:
    """Read a fixed-width MEMTRACE owner name from a raw struct address.

    Kernel MEMTRACE pads names with spaces (``rt_mem_setname``), so the decoded
    name is stripped; a blank name (freed block) returns ``None``.
    """
    f = layout.fields.get(field)
    if f is None:
        return None
    offset = member_offset(type_name, f.path)
    if offset is None:
        return None
    raw = read_bytes(addr + offset, width)
    if raw is None:
        return None
    name = raw.split(b"\x00", 1)[0].decode("latin-1", "replace").strip()
    return name or None


def _header_size(type_name: str) -> int | None:
    """Return ``RT_ALIGN(sizeof(type_name), RT_ALIGN_SIZE)``.

    The kernel rounds the header size for ``SIZEOF_STRUCT_MEM`` /
    ``RT_MEMHEAP_SIZE``; replicating the alignment keeps block sizes in sync
    with ``rt_malloc``/``rt_memheap_alloc`` accounting. Missing ``RT_ALIGN_SIZE``
    falls back to the target pointer width.
    """
    t = lookup_type(type_name)
    if t is None:
        return None
    align = read_macro_int("RT_ALIGN_SIZE")
    if align is None or align <= 0:
        # NOTE: ``-g`` without ``-g3`` omits macros. RT_ALIGN_SIZE matches
        # the ABI pointer width (4 on 32-bit, 8 on 64-bit), not a fixed 8.
        align = arch_or_default()[0]
    size = type_size(t)
    if size is None:
        return None
    return (size + align - 1) & ~(align - 1)


def _exact_byte_counts(
    *, truncated: bool, corrupt: bool, used_bytes: int, total_bytes: int
) -> tuple[int | None, int | None]:
    """Return used/total only when a walk closed over a consistent arena."""
    if truncated or corrupt or used_bytes < 0 or total_bytes < used_bytes:
        return None, None
    return used_bytes, total_bytes


def _walk_small_mem_chain(
    heap_ptr: int,
    heap_end: int,
    item_type: str,
    item_layout: StructLayout,
    header_size: int,
    *,
    used_from_pool_ptr: bool,
    ptrsize: int,
    endian: Literal["little", "big"],
) -> HeapWalk | None:
    """Walk small_mem blocks via ``next`` offsets from ``heap_ptr``.

    4.0 ``struct heap_mem`` marks used via the ``used`` field; 4.1
    ``struct rt_small_mem_item`` marks used via the LSB of ``pool_ptr``. Both
    store the next block as an offset relative to ``heap_ptr``.
    """
    seen: set[int] = set()
    items = 0
    used = 0
    used_bytes = 0
    holes: list[int] = []
    blocks: list[WalkBlock] = []
    truncated = False
    corrupt = False
    memtrace = "thread" in item_layout.fields
    addr = heap_ptr
    while addr != heap_end:
        if addr < heap_ptr or addr > heap_end:
            corrupt = True
            break
        if addr in seen:
            truncated = True
            break
        if len(seen) >= GDR_MAX_TRAVERSAL_COUNT:
            truncated = True
            break
        seen.add(addr)
        offset = addr - heap_ptr
        if used_from_pool_ptr:
            pool_ptr = read_field_at(addr, item_layout, "pool_ptr", ptrsize, endian)
            next_off = read_field_at(addr, item_layout, "next", ptrsize, endian)
            is_used = pool_ptr is not None and bool(pool_ptr & 0x1)
        else:
            magic = read_field_at(addr, item_layout, "magic", 2, endian)
            used_raw = read_field_at(addr, item_layout, "used", 2, endian)
            next_off = read_field_at(addr, item_layout, "next", ptrsize, endian)
            is_used = used_raw is not None and bool(used_raw)
            if magic is not None and magic != HEAP_MAGIC:
                corrupt = True
                break
        # NOTE: kernel memcheck rejects ``position > mem_size_aligned``. A
        # next offset that lands past ``heap_end`` must not keep walking.
        if next_off is None or next_off <= offset or heap_ptr + next_off > heap_end:
            corrupt = True
            break
        # NOTE: the kernel's ``used_mem`` counts each used block's full span,
        # header included (mem.c ``used_mem += size + SIZEOF_STRUCT_MEM``), so
        # the walk counts the same span to be comparable with the snapshot.
        # Holes stay payload-only: that is the allocatable size of a free block.
        size = next_off - offset - header_size
        span = next_off - offset
        items += 1
        owner: str | None = None
        if is_used:
            used += 1
            used_bytes += span
            if memtrace:
                owner = (
                    _read_name_at(
                        addr,
                        item_type,
                        item_layout,
                        "thread",
                        _MEMTRACE_NAME_WIDTH,
                        endian,
                    )
                    or None
                )
        else:
            holes.append(max(size, 0))
        blocks.append(WalkBlock(address=addr, span=span, used=is_used, owner=owner))
        addr = heap_ptr + next_off
    if items == 0:
        return None
    # NOTE: ``heap_end`` is the end sentinel, which the kernel's ``total``
    # excludes (mem.c: ``mem_size_aligned`` is ``heap_end - heap_ptr - header``).
    exact_used, exact_total = _exact_byte_counts(
        truncated=truncated,
        corrupt=corrupt,
        used_bytes=used_bytes,
        total_bytes=heap_end - heap_ptr - header_size,
    )
    return HeapWalk(
        used_blocks=used,
        free_blocks=items - used,
        hole_sizes=holes,
        truncated=truncated,
        corrupt=corrupt,
        used_bytes=exact_used,
        total_bytes=exact_total,
        blocks=blocks,
        base=heap_ptr,
        end=heap_end,
    )


def _walk_small_mem(kl: RtThreadLayout) -> HeapWalk | None:
    """Resolve small_mem bounds and dispatch the block-chain walk."""
    ptrsize, endian = arch_or_default()
    system_heap = lookup_symbol("system_heap")
    if system_heap is not None:
        obj_layout = kl.structs.get("struct rt_small_mem")
        if obj_layout is None:
            return None
        item_layout = kl.structs.get("struct rt_small_mem_item")
        if item_layout is None:
            return None
        try:
            base = int(system_heap)
        except (gdb.error, TypeError, ValueError):
            return None
        heap_ptr = read_field_at(base, obj_layout, "heap_ptr", ptrsize, endian)
        heap_end = read_field_at(base, obj_layout, "heap_end", ptrsize, endian)
        header_size = _header_size("struct rt_small_mem_item")
        item_type = "struct rt_small_mem_item"
        used_from_pool_ptr = True
    else:
        item_layout = kl.structs.get("struct heap_mem")
        if item_layout is None:
            return None
        heap_ptr = read_int(lookup_symbol("heap_ptr"))
        heap_end = read_int(lookup_symbol("heap_end"))
        header_size = _header_size("struct heap_mem")
        item_type = "struct heap_mem"
        used_from_pool_ptr = False
    if (
        heap_ptr is None
        or heap_end is None
        or header_size is None
        or heap_ptr >= heap_end
    ):
        return None
    return _walk_small_mem_chain(
        heap_ptr,
        heap_end,
        item_type,
        item_layout,
        header_size,
        used_from_pool_ptr=used_from_pool_ptr,
        ptrsize=ptrsize,
        endian=endian,
    )


def _walk_memheap(kl: RtThreadLayout) -> HeapWalk | None:
    """Walk the memheap ``block_list`` circular item chain (used+free blocks).

    The 0-size tailer whose ``next`` points back at ``block_list`` is skipped,
    matching kernel ``list_memheap`` / memtrace.
    """
    heap_obj = lookup_symbol("system_heap")
    if heap_obj is None:
        heap_obj = lookup_symbol("_heap")
    if heap_obj is None:
        return None
    heap_layout = kl.structs.get("struct rt_memheap")
    if heap_layout is None:
        return None
    head = read_int(read_field(heap_obj, heap_layout, "block_list"))
    if head is None or head == 0:
        return None
    item_layout = kl.structs.get("struct rt_memheap_item")
    if item_layout is None:
        return None
    header_size = _header_size("struct rt_memheap_item")
    if header_size is None:
        return None
    ptrsize, endian = arch_or_default()
    seen: set[int] = set()
    items = 0
    used = 0
    holes: list[int] = []
    blocks: list[WalkBlock] = []
    truncated = False
    corrupt = False
    memtrace = "owner_thread_name" in item_layout.fields
    addr = head
    closed = False
    while True:
        if addr in seen:
            truncated = True
            break
        if len(seen) >= GDR_MAX_TRAVERSAL_COUNT:
            truncated = True
            break
        seen.add(addr)
        magic = read_field_at(addr, item_layout, "magic", 4, endian)
        next_addr = read_field_at(addr, item_layout, "next", ptrsize, endian)
        if magic is None or next_addr is None:
            corrupt = True
            break
        if magic & ~0x1 != MEMHEAP_MAGIC:
            corrupt = True
            break
        # NOTE: kernel list_memheap/memtrace stop before the tailer, whose
        # ``next`` points back at ``block_list``. Counting it inflates used
        # by one (typically a 0-size used sentinel).
        if next_addr == head:
            closed = True
            break
        is_used = bool(magic & 0x1)
        size = next_addr - addr - header_size
        items += 1
        owner: str | None = None
        if is_used:
            used += 1
            if memtrace:
                owner = (
                    _read_name_at(
                        addr,
                        "struct rt_memheap_item",
                        item_layout,
                        "owner_thread_name",
                        _MEMTRACE_NAME_WIDTH,
                        endian,
                    )
                    or None
                )
        else:
            holes.append(max(size, 0))
        blocks.append(
            WalkBlock(address=addr, span=next_addr - addr, used=is_used, owner=owner)
        )
        addr = next_addr
    exact_used = exact_total = None
    if closed:
        exact_used, exact_total = _exact_byte_counts(
            truncated=truncated,
            corrupt=corrupt,
            used_bytes=addr + header_size - head - sum(holes),
            total_bytes=addr + header_size - head,
        )
    if items == 0:
        if corrupt or truncated:
            return None
        return HeapWalk(
            used_blocks=0,
            free_blocks=0,
            hole_sizes=[],
            used_bytes=exact_used,
            total_bytes=exact_total,
            base=head,
            end=addr,
        )
    return HeapWalk(
        used_blocks=used,
        free_blocks=items - used,
        hole_sizes=holes,
        truncated=truncated,
        corrupt=corrupt,
        used_bytes=exact_used,
        total_bytes=exact_total,
        blocks=blocks,
        base=head,
        end=addr,
    )


def _walk_slab_pages(kl: RtThreadLayout) -> HeapWalk | None:
    """Walk slab ``memusage`` page descriptors for a page/zone summary.

    Slab has no chunk-owner ABI, so its blocks carry no owner. Contiguous
    ``PAGE_TYPE_FREE`` pages form the free runs reported as holes.
    """
    ptrsize, endian = arch_or_default()
    system_heap = lookup_symbol("system_heap")
    if system_heap is not None:
        slab_layout = kl.structs.get("struct rt_slab")
        if slab_layout is None:
            return None
        try:
            base = int(system_heap)
        except (gdb.error, TypeError, ValueError):
            return None
        heap_start = read_field_at(base, slab_layout, "heap_start", ptrsize, endian)
        heap_end = read_field_at(base, slab_layout, "heap_end", ptrsize, endian)
        memusage = read_field_at(base, slab_layout, "memusage", ptrsize, endian)
    else:
        heap_start = read_int(lookup_symbol("heap_start"))
        heap_end = read_int(lookup_symbol("heap_end"))
        memusage = read_int(lookup_symbol("memusage"))
    page_size = read_macro_int("RT_MM_PAGE_SIZE")
    if page_size is None or page_size <= 0:
        page_size = 4096  # RT-Thread default page size
    if (
        heap_start is None
        or heap_end is None
        or memusage is None
        or heap_end <= heap_start
    ):
        return None
    npages = (heap_end - heap_start) // page_size
    if npages <= 0:
        return None
    truncated = False
    limit = npages
    if npages > GDR_MAX_TRAVERSAL_COUNT:
        truncated = True
        limit = GDR_MAX_TRAVERSAL_COUNT
    free_pages = 0
    used_pages = 0
    runs: list[int] = []
    run = 0
    corrupt = False
    for index in range(limit):
        usage = read_uint_at(memusage + index * 4, 4, endian=endian)
        if usage is None:
            corrupt = True
            break
        page_type = usage & 0x3
        if page_type == PAGE_TYPE_FREE:
            free_pages += 1
            run += 1
        else:
            if run:
                runs.append(run)
                run = 0
            used_pages += 1
    if run:
        runs.append(run)
    if free_pages == 0 and used_pages == 0:
        return None
    return HeapWalk(
        used_blocks=used_pages,
        free_blocks=free_pages,
        hole_sizes=[run_length * page_size for run_length in runs],
        truncated=truncated,
        corrupt=corrupt,
    )


def walk_system_heap(heap_type: str, kl: RtThreadLayout) -> HeapWalk | None:
    """Walk the active system-heap allocator with bounded, guarded reads.

    Returns ``None`` when the allocator's block chain is not resolvable so the
    caller keeps the snapshot and marks Blocks/Holes unavailable.
    """
    if heap_type == "small_mem":
        return _walk_small_mem(kl)
    if heap_type == "memheap":
        return _walk_memheap(kl)
    if heap_type == "slab":
        return _walk_slab_pages(kl)
    return None


# ---------------------------------------------------------------------------
# Explicit consistency checks (``rtt check``).
#
# Each check returns ``(name, status)`` with status ``ok``, ``fail: reason``
# or ``skipped: reason`` -- the same convention as the FreeRTOS checks, so
# the renderer and the JSON API share one severity mapping. A check that
# cannot run names the missing symbol, field or config macro instead of
# guessing, which keeps the output trustworthy on builds that did not enable
# every debug aid (SMP, CPU usage, event IPC, full DWARF).
# ---------------------------------------------------------------------------

# The static-object bit OR-ed into ``rt_object.type`` (see ``object.c``
# ``rt_object_init``); the low 7 bits carry the class code.
_STATIC_OBJECT_FLAG = 0x80


def object_identity_checks(
    value, layout: RtThreadLayout, struct_name: str, expected_code: int | None
) -> list[tuple[str, str]]:
    """Type-byte and static/dynamic lifetime checks for one raw object."""
    sl = layout.structs.get(struct_name)
    if sl is None or "type" not in sl.fields:
        return [("ObjectType", "skipped: type field not in debug info")]
    if expected_code is None:
        return [("ObjectType", "skipped: object type code unknown")]
    raw = read_int(read_field(value, sl, "type"))
    if raw is None:
        return [("ObjectType", "skipped: type byte unreadable")]
    if raw & 0x7F != expected_code:
        return [
            (
                "ObjectType",
                f"fail: type byte {raw:#x}, expected class {expected_code:#x}",
            )
        ]
    if raw & _STATIC_OBJECT_FLAG:
        return [
            ("ObjectType", "ok"),
            ("Lifetime", "ok: static object; confirm it outlives its scope"),
        ]
    return [("ObjectType", "ok"), ("Lifetime", "ok: dynamic object")]


def thread_checks(value, layout: RtThreadLayout) -> list[tuple[str, str]]:
    """Stack-pointer and priority checks for one raw thread value."""
    sl = layout.structs.get("struct rt_thread")
    if sl is None:
        return [("ThreadFields", "skipped: struct rt_thread not in debug info")]
    results: list[tuple[str, str]] = []
    sp = read_int(read_field(value, sl, "sp"))
    base = read_int(read_field(value, sl, "stack_addr"))
    size = read_int(read_field(value, sl, "stack_size"))
    if sp is None or base is None or size is None or not size:
        results.append(("SpBounds", "skipped: sp/stack geometry unreadable"))
    elif not base <= sp <= base + size:
        results.append(
            (
                "SpBounds",
                f"fail: sp {sp:#x} outside stack [{base:#x}, {base + size:#x})",
            )
        )
    else:
        results.append(("SpBounds", "ok"))
    prio = read_int(read_field(value, sl, "current_priority"))
    prio_max = read_macro_int("RT_THREAD_PRIORITY_MAX")
    if prio is None:
        results.append(("PriorityRange", "skipped: priority unreadable"))
    elif prio_max is None:
        results.append(
            ("PriorityRange", "skipped: RT_THREAD_PRIORITY_MAX not in debug info")
        )
    elif prio >= prio_max:
        results.append(
            (
                "PriorityRange",
                f"fail: current priority {prio} >= max {prio_max}",
            )
        )
    else:
        results.append(("PriorityRange", "ok"))
    return results


def timer_checks(
    value, layout: RtThreadLayout, in_active_list: bool | None
) -> list[tuple[str, str]]:
    """Active-flag against active-list membership for one raw timer value."""
    sl = layout.structs.get("struct rt_timer")
    if sl is None:
        return [("TimerFields", "skipped: struct rt_timer not in debug info")]
    flag = read_int(read_field(value, sl, "flag"))
    if flag is None:
        return [("ListMembership", "skipped: timer flag unreadable")]
    if in_active_list is None:
        return [("ListMembership", "skipped: active timer lists not walkable")]
    active = bool(flag & RT_TIMER_FLAG_ACTIVATED)
    if active and in_active_list:
        return [("ListMembership", "ok")]
    if active:
        return [
            (
                "ListMembership",
                "fail: flag ACTIVATED but absent from timer lists "
                "(detached without stopping?)",
            )
        ]
    if in_active_list:
        return [("ListMembership", "fail: deactivated but still linked")]
    return [("ListMembership", "ok")]


def system_checks(layout: RtThreadLayout) -> list[tuple[str, str]]:
    """Scheduler identity, tick and registry type-byte checks."""
    results: list[tuple[str, str]] = []
    current = get_current_thread()
    if current is None:
        results.append(
            (
                "CurrentThread",
                "fail: no current thread "
                "(before scheduler start or a corrupt current pointer)",
            )
        )
    else:
        thread_layout = layout.structs.get("struct rt_thread")
        name = (
            read_cstring(read_field(current, thread_layout, "name"))
            if thread_layout is not None
            else None
        )
        registered = {value_address(thread) for thread in iter_threads(layout)} - {0}
        address = value_address(current)
        if address in registered:
            results.append(("CurrentThread", f"ok: {name or '?'}@{address:#x}"))
        else:
            results.append(
                (
                    "CurrentThread",
                    f"fail: current thread {address:#x} not in the registry",
                )
            )
    tick = get_tick()
    if tick is None:
        results.append(
            (
                "Tick",
                "skipped: rt_tick unreadable (symbols stripped or pre-kernel halt)",
            )
        )
    else:
        results.append(("Tick", f"ok: {tick}"))
    results.extend(_registry_type_checks(layout))
    return results


def _registry_type_checks(layout: RtThreadLayout) -> list[tuple[str, str]]:
    """Every registered object's type byte against its container's class."""
    total = 0
    for type_code, type_info in layout.object_types.items():
        if not type_info.enabled:
            continue
        sl = layout.structs.get(type_info.struct_name)
        if sl is None or "type" not in sl.fields:
            continue
        for value in iter_objects(type_code, layout):
            total += 1
            raw = read_int(read_field(value, sl, "type"))
            if raw is not None and raw & 0x7F != type_code:
                return [
                    (
                        "RegistryTypes",
                        f"fail: {type_info.name} {value_address(value):#x} "
                        f"has type byte {raw:#x}",
                    )
                ]
    if not total:
        return [("RegistryTypes", "skipped: object registry unreadable (no objects)")]
    return [("RegistryTypes", f"ok: {total} objects")]


# ---------------------------------------------------------------------------
# On-demand exhaustive checks.
# ---------------------------------------------------------------------------
_IPC_STRUCTS = {
    "semaphore": "struct rt_semaphore",
    "mutex": "struct rt_mutex",
    "event": "struct rt_event",
    "mailbox": "struct rt_mailbox",
    "msgqueue": "struct rt_messagequeue",
    "mempool": "struct rt_mempool",
}
_SCOPE_ALIASES = {
    "task": "thread",
    "sem": "semaphore",
    "mtx": "mutex",
    "mbox": "mailbox",
    "messagequeue": "msgqueue",
    "mq": "msgqueue",
    "msg": "msgqueue",
    "mp": "mempool",
}
_CHECK_SCOPES = (
    "semaphore",
    "mutex",
    "event",
    "mailbox",
    "messagequeue",
    "mempool",
)


def _normalize_check_scope(scope: str) -> str:
    """Return the canonical spelling for a check scope."""
    normalized = scope.strip().lower()
    return _SCOPE_ALIASES.get(normalized, normalized)


def _verdict_statuses(
    pairs: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Keep only verdict rows, normalized to ``ok``/``fail:``/``skipped:``.

    Detail builders render failures as bare reasons (``OffsetCheck``) or
    verdict-prefixed values; both are normalized here so the table's Verdict
    column always carries the bare verdict word.
    """
    statuses: list[tuple[str, str]] = []
    for key, text in pairs:
        severity = verdict_severity(key, text)
        if severity == "info":
            continue
        if severity == "ok":
            statuses.append((key, "ok"))
            continue
        head = text.partition(":")[0].strip().lower()
        if head in ("fail", "skipped"):
            statuses.append((key, text))
        else:
            statuses.append((key, f"{severity}: {text}"))
    return statuses


def _name_uniqueness(
    names: dict[int, str], address: int, name: str
) -> tuple[str, str] | None:
    """One ``NameUnique`` row flagging truncated-name collisions, if any.

    ``RT_NAME_MAX`` truncates (8 by default), so two live objects can share
    one name; the check names every address so the ``<name-or-address>``
    selector stays usable. Nameless rows carry no name to collide on.
    """
    if not name:
        return None
    dupes = sorted(
        addr for addr, other in names.items() if other == name and addr != address
    )
    if not dupes:
        return ("NameUnique", "ok")
    shared = ", ".join(f"{addr:#x}" for addr in [address, *dupes])
    return (
        "NameUnique",
        f"fail: {len(dupes) + 1} objects share name {name!r}: {shared}",
    )


_T = TypeVar("_T")


def _resolve_check_objects(
    scope: str,
    target: str | None,
    objects: list[_T],
    names: dict[int, str],
) -> tuple[list[_T], list[str]]:
    """Apply one object selector, returning objects and an ambiguity warning."""
    if not target:
        return objects, []
    res = resolve_object_ref(
        scope,
        target,
        [
            ObjectCandidate(
                value_address(value), value, names.get(value_address(value)) or None
            )
            for value in objects
        ],
        symbol_addresses=_symbol_object_addresses,
    )
    if res.status == "ambiguous":
        return [], [res.message or f"ambiguous {scope} reference {target!r}"]
    return ([res.value] if res.status == "found" and res.value is not None else []), []


def _thread_findings(
    selected: RtThreadAdapter, target: str | None
) -> tuple[list[CheckFinding], list[str]]:
    """Collect thread stack, identity and name-uniqueness findings."""
    layout = selected.layout
    thread_code = layout.object_codes.get("thread")
    threads = list(iter_threads(layout))
    names = {value_address(value): name for value, name in _thread_names(layout)}
    threads, warnings = _resolve_check_objects("thread", target, threads, names)
    if warnings:
        return [], warnings
    findings: list[CheckFinding] = []
    for value in threads:
        address = value_address(value)
        name = names.get(address, "")
        results = thread_checks(value, layout)
        results += object_identity_checks(
            value, layout, "struct rt_thread", thread_code
        )
        unique = _name_uniqueness(names, address, name)
        if unique is not None:
            results.append(unique)
        findings += check_findings(results, scope=f"{name or '-'}@{address:#x}")
    return findings, []


def _timer_findings(
    selected: RtThreadAdapter, target: str | None
) -> tuple[list[CheckFinding], list[str]]:
    """Collect timer membership, identity and name-uniqueness findings."""
    from rtthread.adapter import value_to_timer

    layout = selected.layout
    active_addrs = active_timer_addresses(layout)
    timer_code = layout.object_codes.get("timer")
    registered_addrs = (
        {value_address(value) for value in iter_objects(timer_code, layout)}
        if timer_code is not None
        else set()
    )
    timers = list(iter_timers(layout))
    names = {
        value_address(value): value_to_timer(value, layout).name for value in timers
    }
    timers, warnings = _resolve_check_objects("timer", target, timers, names)
    if warnings:
        return [], warnings
    findings: list[CheckFinding] = []
    for value in timers:
        address = value_address(value)
        name = names.get(address, "")
        in_active: bool | None = address in active_addrs
        if address not in active_addrs and address not in registered_addrs:
            # NOTE: a detach between the two walks is transient, not evidence
            # that the timer membership is corrupt.
            in_active = None
        results = timer_checks(value, layout, in_active)
        results += object_identity_checks(value, layout, "struct rt_timer", timer_code)
        unique = _name_uniqueness(names, address, name)
        if unique is not None:
            results.append(unique)
        findings += check_findings(results, scope=f"{name or '-'}@{address:#x}")
    return findings, []


def _ipc_findings(
    selected: RtThreadAdapter, scope: str, target: str | None
) -> tuple[list[CheckFinding], list[str], bool]:
    """Collect IPC findings, returning warnings and whether the kind resolved."""
    from rtthread.layout import resolve_object_type_code

    layout = selected.layout
    type_code = resolve_object_type_code(scope, layout)
    if type_code is None:
        return [], [f"object kind {scope!r} is not reliably enumerable"], False
    struct_name = _IPC_STRUCTS[scope]
    sl = layout.structs.get(struct_name)
    objects = list(iter_objects(type_code, layout))
    names: dict[int, str] = {}
    if sl is not None:
        for value in objects:
            names[value_address(value)] = (
                read_cstring(read_field(value, sl, "name")) or ""
            )
    objects, warnings = _resolve_check_objects(scope, target, objects, names)
    findings: list[CheckFinding] = []
    for obj in objects:
        address = value_address(obj)
        name = names.get(address, "")
        if scope in ("mailbox", "msgqueue"):
            pairs = selected._detail_pairs_for(scope, obj, read_payloads=False) or []
        else:
            pairs = selected._detail_pairs_for(scope, obj) or []
        results = _verdict_statuses(pairs)
        results += object_identity_checks(obj, layout, struct_name, type_code)
        unique = _name_uniqueness(names, address, name)
        if unique is not None:
            results.append(unique)
        findings += check_findings(results, scope=f"{name or '-'}@{address:#x}")
    return findings, warnings, True


def collect_check_report(
    selected: RtThreadAdapter,
    scope: str,
    target: str | None = None,
    *,
    on_progress: Callable[[int, int, str], None] | None = None,
) -> CheckReport:
    """Collect consistency findings for one scope or the ordered full sweep.

    Invalid scopes and targets on non-object scopes raise :class:`CheckScopeError`.
    Full-sweep target-access failures become skipped findings so later stages
    still run. ``on_progress`` receives the one-based stage index, total and
    label immediately before each stage.
    """
    scope = _normalize_check_scope(scope)
    supported = {"all", "system", "heap", "thread", "timer", *_CHECK_SCOPES, "msgqueue"}
    if scope not in supported:
        raise CheckScopeError(f"unknown check scope {scope!r}")
    if target is not None and scope in ("all", "system", "heap"):
        raise CheckScopeError(f"check scope {scope!r} does not accept a target")
    if scope != "all":
        if scope == "system":
            return CheckReport(
                check_findings(system_checks(selected.layout), scope="system")
            )
        if scope == "heap":
            info = selected.heap_info() if selected.heap_type != "none" else None
            return CheckReport(
                [
                    CheckFinding(f.name, f.verdict, f.detail, "heap")
                    for f in selected._heap_findings(info)
                ]
            )
        if scope == "thread":
            findings, warnings = _thread_findings(selected, target)
            empty = (
                f"no thread objects matched {target!r}"
                if not findings and not warnings
                else None
            )
            return CheckReport(findings, warnings, empty)
        if scope == "timer":
            findings, warnings = _timer_findings(selected, target)
            empty = (
                f"no timer objects matched {target!r}"
                if not findings and not warnings
                else None
            )
            return CheckReport(findings, warnings, empty)
        findings, warnings, resolved = _ipc_findings(selected, scope, target)
        label = "messagequeue" if scope == "msgqueue" else scope
        empty = (
            f"no {label} objects matched {target!r}"
            if resolved and not findings and not warnings
            else None
        )
        return CheckReport(findings, warnings, empty)

    stages: list[tuple[str, Callable[[], tuple[list[CheckFinding], list[str]]]]] = []
    stages.append(
        (
            "system",
            lambda: (
                check_findings(system_checks(selected.layout), scope="system"),
                [],
            ),
        )
    )

    def heap_stage():
        info = selected.heap_info() if selected.heap_type != "none" else None
        return (
            [
                CheckFinding(f.name, f.verdict, f.detail, "heap")
                for f in selected._heap_findings(info)
            ],
            [],
        )

    stages.append(("heap", heap_stage))
    stages.append(("thread", lambda: _thread_findings(selected, None)))
    for label in _CHECK_SCOPES:
        canonical = "msgqueue" if label == "messagequeue" else label
        code = selected.layout.object_codes.get(canonical)
        type_info = selected.layout.object_types.get(code) if code is not None else None
        if type_info is None or not type_info.enabled:
            continue

        def ipc_stage(kind=canonical):
            findings, warnings, _resolved = _ipc_findings(selected, kind, None)
            return findings, warnings

        stages.append((label, ipc_stage))
    stages.append(("timer", lambda: _timer_findings(selected, None)))
    findings: list[CheckFinding] = []
    warnings: list[str] = []
    for index, (label, run) in enumerate(stages, 1):
        if on_progress is not None:
            on_progress(index, len(stages), label)
        try:
            stage_findings, stage_warnings = run()
        except TARGET_ACCESS_ERRORS as exc:
            findings.append(
                CheckFinding(f"{label.capitalize()}Checks", "skipped", str(exc), label)
            )
            continue
        findings += stage_findings
        warnings += stage_warnings
    return CheckReport(findings, warnings)


@gdb_command_guard
def render_check(scope: str, target: str | None) -> None:
    """Print every result for the requested scope, including skips and passes."""
    from rtthread.adapter import RtThreadAdapter

    selected = active()
    if not isinstance(selected, RtThreadAdapter):
        warn("run `gdr init rtthread <version>` first")
        return
    try:
        if _normalize_check_scope(scope) == "all":
            with ProgressReporter() as progress:
                report = collect_check_report(
                    selected, scope, target, on_progress=progress.update
                )
        else:
            report = collect_check_report(selected, scope, target, on_progress=None)
    except CheckScopeError as exc:
        warn(str(exc))
        return
    for warning in report.warnings:
        warn(warning)
    if not report.findings:
        if not report.warnings and report.empty_message:
            info(report.empty_message)
        return
    info(
        "check inspects one halted snapshot; an in-progress kernel update can be transient"
    )
    rows = [[f.scope, f.name, f.verdict, f.detail or "-"] for f in report.findings]
    print_table(rows, ["Object", "Check", "Verdict", "Evidence"])


def _thread_names(layout) -> list[tuple[object, str]]:
    """Pairs of raw thread values with their registry names."""
    thread_layout = layout.structs.get("struct rt_thread")
    if thread_layout is None:
        return []
    return [
        (value, read_cstring(read_field(value, thread_layout, "name")) or "")
        for value in iter_threads(layout)
    ]


@dataclass
class HeapInfo:
    """One snapshot+walk collection shared by ``rtt system`` and ``rtt heap``.

    ``used``/``total`` are the snapshot counters, replaced by exact walk
    bytes only when a closed small_mem/memheap walk is allowed to fill a
    missing value. ``max_used`` stays snapshot-only. ``walk`` is the bounded
    block walk, or ``None`` when the chain is unresolvable.
    """

    algorithm: str
    used: int | None = None
    total: int | None = None
    max_used: int | None = None
    from_walk: bool = False
    walk: HeapWalk | None = None


def heap_status(
    walk: HeapWalk | None,
    used: int | None = None,
    total: int | None = None,
) -> str | None:
    """Classify heap health; a truncated walk is not a status value.

    ``truncated`` only means the bounded walk hit ``GDR_MAX_TRAVERSAL_COUNT``.
    ``overrun`` is used exceeding total. Corrupt walks win over overrun.
    ``None`` means the system command should omit Heap status.
    """
    if walk is not None and walk.corrupt:
        return "corrupt"
    if used is not None and total is not None and used > total:
        return "overrun"
    if walk is None:
        return None
    return "good"


def heap_accounting_finding(info: HeapInfo) -> CheckFinding:
    """Cross-check the heap snapshot counters against exact chain accounting.

    The walk reports exact chain bytes only when it closed cleanly, so this is
    a real cross-check rather than a restated snapshot: a disagreement means
    one of the two sources is stale or the chain is not the whole heap.

    An overrun (used above total) is caught first because it needs no walk.
    """
    used, total = info.used, info.total
    if used is not None and total is not None and used > total:
        return CheckFinding(
            "HeapAccounting", "fail", f"used {used} B exceeds total {total} B", "system"
        )
    walk = info.walk
    if walk is None or walk.used_bytes is None or walk.total_bytes is None:
        return CheckFinding(
            "HeapAccounting", "skipped", "exact chain accounting unavailable", "system"
        )
    if used is None or total is None:
        return CheckFinding(
            "HeapAccounting", "skipped", "snapshot counters unavailable", "system"
        )
    if walk.used_bytes == used and walk.total_bytes == total:
        return CheckFinding("HeapAccounting", "ok", scope="system")
    return CheckFinding(
        "HeapAccounting",
        "fail",
        f"snapshot used {used} B of {total} B != walk used {walk.used_bytes} B "
        f"of {walk.total_bytes} B",
        "system",
    )


def heap_chain_finding(walk: HeapWalk | None) -> CheckFinding:
    """Verdict for the bounded block-chain walk."""
    if walk is None:
        return CheckFinding(
            "HeapChain", "skipped", "block chain not resolvable", "system"
        )
    if walk.corrupt:
        return CheckFinding("HeapChain", "fail", "the block chain is corrupt", "system")
    if walk.truncated:
        return CheckFinding(
            "HeapChain", "skipped", "the walk hit the traversal bound", "system"
        )
    return CheckFinding("HeapChain", "ok", scope="system")
