"""RT-Thread column contracts: the shape of every table this adapter prints.

Headers, machine-value semantics, shrink priority and the capability claims all
come from these tuples, so a table and the columns it advertises cannot
disagree.  ``adapter.py`` builds the rows; this module declares the columns.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from core.adapter import (
    Cell,
    ColumnSpec,
    symbol_cell,
)
from core.constants import GDR_MAX_TRAVERSAL_COUNT
from core.formatting import (
    align_detail_addresses,
    format_address,
    format_optional_bytes,
)
from core.gdb_bridge import (
    arch_or_default,
    format_code_address,
    lookup_symbol_at,
    read_bytes,
    read_int,
    read_uint_at,
    source_definition_at,
    source_location_at,
)
from core.layout import KernelLayout, read_field
from rtthread import diagnostics
from rtthread.layout import ThreadState
from rtthread.navigation import find_thread

if TYPE_CHECKING:
    from rtthread.adapter import (
        Event,
        Mailbox,
        MemoryPool,
        MessageQueue,
        Mutex,
        Semaphore,
        Thread,
        Timer,
    )

# NOTE: The payload starts after the message queue node's next pointer.
_MQ_HEADER_POINTERS = 1

# Detail keys whose value is one target address, or carries one inside a longer
# string (``Msg[i]`` names its node address next to the payload prefix). Every
# builder below returns raw values; the adapter aligns one whole block through
# :func:`aligned_detail`, so no builder can leave a key unaligned.
DETAIL_ADDR_KEYS = frozenset(
    {
        "Address",
        "SP",
        "Stack",
        "Entry",
        "Callback",
        "Parameter",
        "MsgPool",
        "StartAddress",
        "BlockList",
    }
)
DETAIL_ADDR_PREFIXES = ("Slot[",)
DETAIL_EMBEDDED_PREFIXES = ("Msg[",)

# ---------------------------------------------------------------------------
# Column contracts. Each table's headers, spec metadata and machine values come
# from one place, so the table and the capability claim it makes cannot
# disagree about a column's name or position.
# ---------------------------------------------------------------------------

SEMAPHORE_SPECS = (
    ColumnSpec("Name", elastic="left", doc="object name"),
    ColumnSpec("Value", kind="int", align="right"),
    ColumnSpec("Policy", kind="enum"),
    ColumnSpec("Waiters", kind="waiters", elastic="left"),
    ColumnSpec("Addr", kind="addr"),
)

MUTEX_SPECS = (
    ColumnSpec("Name", elastic="left", doc="object name"),
    ColumnSpec("Value", kind="int", align="right"),
    ColumnSpec("Hold", kind="int", align="right"),
    ColumnSpec("OrigPrio", kind="int", align="right"),
    ColumnSpec("Owner", elastic="left"),
    ColumnSpec("Policy", kind="enum"),
    ColumnSpec("Waiters", kind="waiters", elastic="left"),
    ColumnSpec("Addr", kind="addr"),
)

EVENT_SPECS = (
    ColumnSpec("Name", elastic="left", doc="object name"),
    ColumnSpec("Set", kind="hex", doc="current bit set"),
    ColumnSpec("Policy", kind="enum"),
    ColumnSpec("Waiters", kind="waiters", elastic="left"),
    ColumnSpec("Addr", kind="addr"),
)

MAILBOX_SPECS = (
    ColumnSpec("Name", elastic="left", doc="object name"),
    ColumnSpec("Entry", kind="int", align="right", doc="entry count"),
    ColumnSpec("Size", kind="int", align="right", doc="slot count"),
    ColumnSpec("Free", kind="int", align="right"),
    ColumnSpec("In", kind="int", align="right"),
    ColumnSpec("Out", kind="int", align="right"),
    ColumnSpec("Policy", kind="enum"),
    ColumnSpec("RecvWait", kind="waiters", elastic="left"),
    ColumnSpec("SendWait", kind="waiters", elastic="left"),
    ColumnSpec("Addr", kind="addr"),
)

MSGQUEUE_SPECS = (
    ColumnSpec("Name", elastic="left", doc="object name"),
    ColumnSpec("Entry", kind="int", align="right", doc="entry count"),
    ColumnSpec("MsgSize", kind="int", align="right", doc="message bytes"),
    ColumnSpec("MaxMsgs", kind="int", align="right", doc="message slots"),
    ColumnSpec("Free", kind="int", align="right"),
    ColumnSpec("Policy", kind="enum"),
    ColumnSpec("RecvWait", kind="waiters", elastic="left"),
    ColumnSpec("SendWait", kind="waiters", elastic="left"),
    ColumnSpec("Addr", kind="addr"),
)

MEMPOOL_SPECS = (
    ColumnSpec("Name", elastic="left", doc="object name"),
    ColumnSpec("BlockSize", kind="int", align="right", doc="block size in bytes"),
    ColumnSpec("Total", kind="int", align="right", doc="block count"),
    ColumnSpec("Free", kind="int", align="right"),
    ColumnSpec("Used", kind="int", align="right"),
    ColumnSpec("Waiters", kind="waiters", elastic="left"),
    ColumnSpec("Addr", kind="addr"),
)

TIMER_SPECS = (
    ColumnSpec("Name", elastic="left", doc="timer name"),
    ColumnSpec("State"),
    ColumnSpec("Mode"),
    ColumnSpec("TimerType", doc="soft timer thread vs hard interrupt callback"),
    ColumnSpec("InitTick", kind="int", align="right"),
    ColumnSpec("TimeoutTick", kind="int", align="right"),
    ColumnSpec("ExpiresIn", kind="int", align="right"),
    ColumnSpec("Callback", kind="symbol", elastic="left"),
    ColumnSpec("Src", doc="registry and/or active-list evidence"),
    ColumnSpec("Addr", kind="addr"),
)

KIND_SPECS: dict[str, tuple[ColumnSpec, ...]] = {
    "semaphore": SEMAPHORE_SPECS,
    "mutex": MUTEX_SPECS,
    "event": EVENT_SPECS,
    "mailbox": MAILBOX_SPECS,
    "msgqueue": MSGQUEUE_SPECS,
    "mempool": MEMPOOL_SPECS,
    "timer": TIMER_SPECS,
}


def smp_columns_present(layout: KernelLayout) -> bool:
    """Whether the thread struct carries SMP-only fields in this build."""
    thread_layout = layout.structs.get("struct rt_thread")
    return bool(
        thread_layout
        and ("oncpu" in thread_layout.fields or "bind_cpu" in thread_layout.fields)
    )


def task_specs(smp: bool) -> tuple[ColumnSpec, ...]:
    """The task table contract; SMP adds the CPU affinity pair.

    ``PC`` is the thread's last program counter (``pc`` kind: a source link when
    the line resolves, the memory view otherwise). ``Addr`` is the thread control
    block address and the row identity; it has no property meaning to a reader.
    """
    specs = [
        ColumnSpec(
            "Name", elastic="left", doc="thread name; '*' marks the running one"
        ),
        ColumnSpec("State"),
        ColumnSpec("Prio", kind="int", align="right"),
        ColumnSpec("BasePrio", kind="int", align="right"),
        ColumnSpec(
            "PC",
            kind="pc",
            doc="last PC: the running PC, or the return address on the saved switch frame",
        ),
        ColumnSpec("SP", kind="addr", doc="stack pointer"),
        ColumnSpec("Stack", kind="int", align="right", doc="stack size in bytes"),
        ColumnSpec("Used", kind="int", align="right", doc="stack bytes in use"),
        ColumnSpec(
            "HighWater", kind="int", align="right", doc="peak stack bytes in use"
        ),
        ColumnSpec("Entry", kind="symbol", elastic="left"),
    ]
    if smp:
        specs += [
            ColumnSpec("CPU", kind="int", align="right"),
            ColumnSpec("Bind", kind="int", align="right"),
        ]
    specs.append(ColumnSpec("Addr", kind="addr", doc="thread control block address"))
    return tuple(specs)


# ---------------------------------------------------------------------------
# Typed detail-table navigation cells.
# ---------------------------------------------------------------------------
DETAIL_SPECS = (
    ColumnSpec("Callback", kind="symbol"),
    ColumnSpec("Parameter", kind="symbol"),
    ColumnSpec("Waiters", kind="waiters"),
    ColumnSpec("RecvWait", kind="waiters"),
    ColumnSpec("SendWait", kind="waiters"),
    ColumnSpec("Slot", kind="addresses"),
)


def detail_cells(kind: str, value, layout: KernelLayout, pairs) -> dict[str, Cell]:
    """Keep typed waiter/slot values and timer navigation alongside CLI text."""
    from rtthread.adapter import value_to_timer

    cells: dict[str, Cell] = {}
    for key, text in pairs:
        if key in ("Waiters", "RecvWait", "SendWait"):
            # NOTE: N/A (no wait list) must stay distinct from an empty list.
            names = text.partition("@")[2].split(",") if "@" in text else []
            records = []
            for name in names:
                thread = find_thread(name, layout)
                entry = (
                    read_int(
                        read_field(thread, layout.structs["struct rt_thread"], "entry")
                    )
                    if thread is not None and "struct rt_thread" in layout.structs
                    else None
                )
                source = source_location_at(entry) if entry else None
                records.append(
                    {
                        "name": name,
                        "address": entry,
                        "source": source.to_dict() if source is not None else None,
                    }
                )
            cells[key] = Cell(text, None if text == "N/A" else records)
    slots = []
    for key, text in pairs:
        if key.startswith("Slot["):
            try:
                address = int(text, 16)
            except ValueError:
                address = None
            slots.append({"text": f"{key}: {text}", "address": address})
    if slots:
        cells["Slot"] = Cell(
            text="; ".join(slot["text"] for slot in slots), value=slots
        )
    if kind == "timer":
        timer = value_to_timer(value, layout)
        for key, address in (
            ("Callback", timer.callback),
            ("Parameter", timer.parameter),
        ):
            cells[key] = symbol_cell(
                address,
                lookup_symbol_at(address) if address else None,
                (
                    source_location_at(address)
                    if key == "Callback"
                    else source_definition_at(address)
                )
                if address
                else None,
            )
    return cells


# ---------------------------------------------------------------------------
# Heap snapshot views and verdicts.
# ---------------------------------------------------------------------------


@dataclass
class HeapDetail:
    """Formatted heap block line from a bounded system-heap walk.

    ``pairs`` holds the Blocks line; ``status`` is heap health
    (``good`` / ``corrupt`` / ``overrun``), copied onto
    ``SystemSummary.heap_status``; a truncated walk is only a Blocks suffix.
    """

    pairs: list[tuple[str, str]]
    status: str | None = "good"


def heap_detail_from_walk(
    walk: diagnostics.HeapWalk | None,
    used: int | None = None,
    total: int | None = None,
) -> HeapDetail | None:
    """Assemble the Blocks line from one bounded walk result."""
    if walk is None:
        return None
    status = diagnostics.heap_status(walk, used, total)
    if walk.corrupt:
        suffix = " (corrupt)"
    elif walk.truncated:
        suffix = " (truncated)"
    else:
        suffix = ""
    return HeapDetail(
        pairs=[
            (
                "Blocks",
                f"{walk.used_blocks} used, {walk.free_blocks} free, "
                f"{walk.used_blocks + walk.free_blocks} total{suffix}",
            ),
        ],
        status=status,
    )


def _common_pairs(obj) -> list[tuple[str, str]]:
    """Name, address, and semantic object type for any kernel object."""
    return [
        ("Name", obj.name),
        ("Address", format_address(obj.address, show_zero=True)),
        ("Type", type(obj).__name__),
    ]


def _read_ptr(value, layout, struct_name, field_name) -> int | None:
    """Read a pointer-typed layout field from a raw object value."""
    sl = layout.structs.get(struct_name)
    if sl is None:
        return None
    return read_int(read_field(value, sl, field_name))


def _read_slot(addr: int, ptrsize: int, endian: Literal["little", "big"]) -> str:
    """Render one pointer-sized mailbox slot / pool link at *addr*."""
    value = read_uint_at(addr, ptrsize, endian=endian)
    return format_address(value, show_zero=True) if value is not None else "<invalid>"


def aligned_detail(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Apply the adapter's one address-width contract to a whole detail block."""
    return align_detail_addresses(
        pairs,
        DETAIL_ADDR_KEYS,
        addr_prefixes=DETAIL_ADDR_PREFIXES,
        embedded_prefixes=DETAIL_EMBEDDED_PREFIXES,
    )


def thread_detail(thread: Thread) -> list[tuple[str, str]]:
    """Detail pairs for a thread, including SMP CPU placement when known."""
    try:
        state = ThreadState(thread.state).name
    except ValueError:
        state = "Unknown"
    pairs = _common_pairs(thread) + [
        ("State", state),
        ("Priority", str(thread.current_priority)),
        ("BasePriority", str(thread.init_priority)),
        ("SP", format_address(thread.sp, show_zero=True)),
        ("Stack", format_address(thread.stack_addr, show_zero=True)),
        ("StackSize", format_optional_bytes(thread.stack_size)),
        ("Used", format_optional_bytes(thread.stack_used)),
        ("HighWater", format_optional_bytes(thread.max_stack_used)),
        ("Entry", format_code_address(thread.entry, symbol_lookup=lookup_symbol_at)),
        # Error/remaining tick stay in detail; they must not widen the shared
        # task table.
        ("Error", str(thread.error)),
        ("RemainingTick", str(thread.remaining_tick)),
    ]
    if thread.bind_cpu is not None:
        pairs.append(("BindCPU", str(thread.bind_cpu)))
    if thread.oncpu is not None:
        pairs.append(("OnCPU", str(thread.oncpu)))
    return pairs


def timer_detail(timer: Timer) -> list[tuple[str, str]]:
    """Detail pairs for a timer with its flag-derived state."""
    return _common_pairs(timer) + [
        ("State", "active" if timer.active else "inactive"),
        ("Mode", "periodic" if timer.periodic else "one-shot"),
        ("TimerType", "soft" if timer.soft_timer else "hard"),
        ("InitTick", str(timer.init_tick)),
        ("TimeoutTick", str(timer.timeout_tick)),
        (
            "Callback",
            format_code_address(timer.callback, symbol_lookup=lookup_symbol_at),
        ),
        (
            "Parameter",
            format_code_address(timer.parameter, symbol_lookup=lookup_symbol_at),
        ),
    ]


def semaphore_detail(semaphore: Semaphore) -> list[tuple[str, str]]:
    """Detail pairs for a semaphore."""
    return _common_pairs(semaphore) + [("Value", str(semaphore.value))]


def mutex_detail(mutex: Mutex) -> list[tuple[str, str]]:
    """Detail pairs for a mutex, including owner and priority inheritance."""
    return _common_pairs(mutex) + [
        ("Value", str(mutex.value)),
        ("Hold", str(mutex.hold)),
        ("Owner", mutex.owner or "N/A"),
        ("OriginalPriority", str(mutex.original_priority)),
    ]


def event_detail(event: Event) -> list[tuple[str, str]]:
    """Detail pairs for an event set."""
    return _common_pairs(event) + [("Set", hex(event.set))]


def mailbox_detail(
    mailbox: Mailbox,
    value=None,
    layout: KernelLayout | None = None,
    *,
    read_payloads: bool = True,
) -> list[tuple[str, str]]:
    """Mailbox detail pairs, optionally omitting per-slot payload reads."""
    pairs = _common_pairs(mailbox) + [
        ("Entry", str(mailbox.entry)),
        ("Size", str(mailbox.size)),
        ("InOffset", str(mailbox.in_offset)),
        ("OutOffset", str(mailbox.out_offset)),
    ]
    if value is not None and layout is not None:
        pairs += _mailbox_slot_pairs(
            mailbox, value, layout, read_payloads=read_payloads
        )
    return pairs


def _mailbox_slot_pairs(
    mailbox: Mailbox,
    value,
    layout: KernelLayout,
    *,
    read_payloads: bool = True,
) -> list[tuple[str, str]]:
    """Validate ring offsets and optionally read mailbox slots in FIFO order."""
    msg_pool = _read_ptr(value, layout, "struct rt_mailbox", "msg_pool")
    checks: list[str] = []
    if mailbox.size <= 0:
        checks.append(f"size {mailbox.size} must be positive")
    if mailbox.in_offset >= mailbox.size:
        checks.append(f"in_offset {mailbox.in_offset} >= size {mailbox.size}")
    if mailbox.out_offset >= mailbox.size:
        checks.append(f"out_offset {mailbox.out_offset} >= size {mailbox.size}")
    if mailbox.entry > mailbox.size:
        checks.append(f"entry {mailbox.entry} > size {mailbox.size}")
    pairs: list[tuple[str, str]] = [
        ("OffsetCheck", "; ".join(checks) if checks else "ok")
    ]
    pairs.append(("MsgPool", format_address(msg_pool, show_zero=True)))
    if msg_pool is None:
        pairs.append(("SlotCheck", "N/A"))
        return pairs
    if not read_payloads:
        return pairs
    ptrsize, endian = arch_or_default()
    for i in range(mailbox.entry if mailbox.size > 0 else 0):
        slot = (mailbox.out_offset + i) % mailbox.size
        pairs.append(
            (f"Slot[{slot}]", _read_slot(msg_pool + slot * ptrsize, ptrsize, endian))
        )
    return pairs


def messagequeue_detail(
    msgqueue: MessageQueue,
    value=None,
    layout: KernelLayout | None = None,
    *,
    read_payloads: bool = True,
) -> list[tuple[str, str]]:
    """Message queue detail pairs, optionally omitting payload reads."""
    pairs = _common_pairs(msgqueue) + [
        ("Entry", str(msgqueue.entry)),
        ("MsgSize", str(msgqueue.msg_size)),
        ("MaxMsgs", str(msgqueue.max_msgs)),
    ]
    if value is not None and layout is not None:
        pairs += _messagequeue_node_pairs(
            msgqueue, value, layout, read_payloads=read_payloads
        )
    return pairs


def _messagequeue_node_pairs(
    msgqueue: MessageQueue,
    value,
    layout: KernelLayout,
    *,
    read_payloads: bool = True,
) -> list[tuple[str, str]]:
    """Validate active/free node counts, optionally reading payload prefixes.

    Nodes are ``struct rt_mq_message`` whose ``parent.next`` (the first
    pointer) links to the next node; the payload follows the one-pointer
    header. Active nodes form the head→tail chain, free nodes the free chain.
    """
    ptrsize, endian = arch_or_default()
    head = _read_ptr(value, layout, "struct rt_messagequeue", "msg_queue_head")
    free = _read_ptr(value, layout, "struct rt_messagequeue", "msg_queue_free")
    pool = _read_ptr(value, layout, "struct rt_messagequeue", "msg_pool")

    if head is not None:
        active = diagnostics.walk_linked_addresses(
            head, ptrsize, endian, GDR_MAX_TRAVERSAL_COUNT
        )
    else:
        active = []
    pairs: list[tuple[str, str]] = [("MsgPool", format_address(pool, show_zero=True))]

    if read_payloads and active:
        header_bytes = ptrsize * _MQ_HEADER_POINTERS
        payload_size = min(msgqueue.msg_size, 64)
        for index, node in enumerate(active[: max(msgqueue.max_msgs, 1)]):
            raw = read_bytes(node + header_bytes, payload_size)
            payload = raw.hex() if raw is not None else "<invalid>"
            pairs.append(
                (
                    f"Msg[{index}]",
                    f"@{format_address(node, show_zero=True)} payload={payload}",
                )
            )
    pairs.append(("ActiveNodes", str(len(active)) if head is not None else "N/A"))

    if free is not None:
        free_nodes = diagnostics.walk_linked_addresses(
            free, ptrsize, endian, GDR_MAX_TRAVERSAL_COUNT
        )
        pairs.append(("FreeNodes", str(len(free_nodes))))
    else:
        free_nodes = []
        pairs.append(("FreeNodes", "N/A"))

    consistency = (
        diagnostics.messagequeue_consistency(
            msgqueue.entry, len(active), len(free_nodes), msgqueue.max_msgs
        )
        if head is not None and free is not None
        else "N/A (message-list pointers unavailable)"
    )
    pairs.append(("Consistency", consistency))
    return pairs


def memorypool_detail(
    pool: MemoryPool, value=None, layout: KernelLayout | None = None
) -> list[tuple[str, str]]:
    """Detail pairs for a memory pool, including free-list validation."""
    pairs = _common_pairs(pool) + [
        ("BlockSize", str(pool.block_size)),
        ("Total", str(pool.block_total_count)),
        ("Free", str(pool.block_free_count)),
    ]
    if value is not None and layout is not None:
        pairs += _memorypool_block_pairs(pool, value, layout)
    return pairs


def _memorypool_block_pairs(
    pool: MemoryPool, value, layout: KernelLayout
) -> list[tuple[str, str]]:
    """Show the pool range and validate block alignment and free count."""
    ptrsize, _endian = arch_or_default()
    start = _read_ptr(value, layout, "struct rt_mempool", "start_address")
    pool_size = read_int(read_field(value, layout.structs["struct rt_mempool"], "size"))
    block_list = _read_ptr(value, layout, "struct rt_mempool", "block_list")
    pairs: list[tuple[str, str]] = [
        ("StartAddress", format_address(start, show_zero=True)),
        ("PoolSize", str(pool_size) if pool_size is not None else "N/A"),
        ("BlockList", format_address(block_list, show_zero=True)),
    ]

    checks: list[str] = []
    if pool.block_size <= 0 or pool.block_size % ptrsize != 0:
        checks.append(f"block_size {pool.block_size} not {ptrsize}-aligned")
    if start is not None and pool_size is not None and start + pool_size < start:
        checks.append("pool size overflow")
    pairs.append(("AlignmentCheck", "; ".join(checks) if checks else "ok"))

    free_count = (
        len(
            diagnostics.walk_linked_addresses(
                block_list, ptrsize, _endian, pool.block_total_count or 1
            )
        )
        if block_list
        else 0
    )
    if free_count != pool.block_free_count:
        pairs.append(
            (
                "FreeCountCheck",
                f"listed {free_count} != cached {pool.block_free_count}",
            )
        )
    else:
        pairs.append(("FreeCountCheck", f"ok ({free_count})"))
    return pairs
