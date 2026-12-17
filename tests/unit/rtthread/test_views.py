"""Unit tests for the RT-Thread capability claims and system-check report."""

from __future__ import annotations

import pytest

import rtthread.adapter as adapter_module
from core import gdb_bridge
from core.formatting import SourceLoc
from core.layout import (
    StructField,
    StructLayout,
)
from rtthread import diagnostics
from rtthread import views as detail
from rtthread.adapter import (
    Event,
    Mailbox,
    MemoryPool,
    MessageQueue,
    Mutex,
    RtThreadAdapter,
    Semaphore,
    Thread,
    Timer,
)
from rtthread.diagnostics import (
    HeapInfo,
    HeapWalk,
    WalkBlock,
)
from rtthread.layout import RtThreadLayout, ThreadState
from rtthread.navigation import HeapSnapshot
from rtthread.views import task_specs


def _adapter(*, smp: bool = False, heap_type: str = "small_mem") -> RtThreadAdapter:
    """Adapter whose layout carries (or omits) the SMP thread fields."""
    layout = RtThreadLayout()
    fields = (
        {
            "oncpu": StructField(("oncpu",)),
            "bind_cpu": StructField(("bind_cpu",)),
        }
        if smp
        else {}
    )
    layout.structs["struct rt_thread"] = StructLayout("struct rt_thread", fields=fields)
    return RtThreadAdapter(layout, heap_type=heap_type)


def test_capabilities_claim_columns_from_the_table_contracts(monkeypatch):
    """Kind columns come from the same specs the tables print."""
    adapter = _adapter()
    monkeypatch.setattr(adapter, "object_counts", lambda: {"task": 2, "semaphore": 1})

    claims = adapter.capabilities()

    assert claims.kinds["task"].columns[:3] == ("Name", "State", "Prio")
    assert claims.kinds["semaphore"].columns == (
        "Name",
        "Value",
        "Policy",
        "Waiters",
        "Addr",
    )
    assert claims.kinds["task"].enumerable is True
    assert claims.kinds["mutex"].enumerable is False
    assert claims.kinds["timer"].detail is True


def test_capabilities_gate_the_smp_columns_and_name_the_reason(monkeypatch):
    """A missing SMP column carries a note a UI can turn into advice."""
    plain = _adapter()
    monkeypatch.setattr(plain, "object_counts", lambda: {"task": 1})
    smp = _adapter(smp=True)
    monkeypatch.setattr(smp, "object_counts", lambda: {"task": 1})

    assert "CPU" not in plain.capabilities().kinds["task"].columns
    assert "CPU" in smp.capabilities().kinds["task"].columns
    assert "SMP" in (smp.capabilities().kinds["task"].note or "")
    assert smp.capabilities().extra["smp"] is True


def test_capabilities_report_the_heap_and_message_queue_limits(monkeypatch):
    """Adapter-owned limitations are structured, not only baked into text."""
    adapter = _adapter(heap_type="none")
    monkeypatch.setattr(adapter, "object_counts", lambda: {"msgqueue": 1})

    claims = adapter.capabilities()

    assert claims.extra["heap_type"] == "none"
    assert "v3.1.4" in (claims.kinds["msgqueue"].note or "")


def _walk(**overrides) -> diagnostics.HeapWalk:
    base = {
        "used_blocks": 2,
        "free_blocks": 1,
        "hole_sizes": [],
    }
    base.update(overrides)
    return diagnostics.HeapWalk(**base)


def test_build_advice_gates_smp_and_does_not_repeat_release_notes(monkeypatch):
    plain = _adapter()
    smp = _adapter(smp=True)
    for adapter in (plain, smp):
        monkeypatch.setattr(adapter, "object_counts", lambda: {"task": 1})
    assert "RT_USING_SMP" in " ".join(plain.capabilities().build_hints)
    assert smp.capabilities().build_hints == []
    assert not any("SendWait" in hint for hint in plain.capabilities().build_hints)


def test_diagnostics_report_flags_a_corrupt_or_truncated_chain(monkeypatch):
    """A corrupt chain is a failure; a bounded walk is explicitly skipped."""
    adapter = _adapter()
    monkeypatch.setattr(diagnostics, "system_checks", lambda _layout: [])
    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(
            algorithm="small_mem", used=5, total=9, walk=_walk(corrupt=True)
        ),
    )

    findings = adapter.diagnostics_report()

    assert [finding.verdict for finding in findings] == ["fail", "skipped"]
    assert "corrupt" in findings[0].detail

    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(
            algorithm="small_mem",
            used=5,
            total=9,
            walk=_walk(truncated=True, used_bytes=5, total_bytes=9),
        ),
    )
    truncated = adapter.diagnostics_report()
    assert [finding.verdict for finding in truncated] == ["skipped", "ok"]


def test_diagnostics_report_cross_checks_the_snapshot_counters(monkeypatch):
    """Exact walk accounting is compared against the snapshot, not restated."""
    adapter = _adapter()
    monkeypatch.setattr(diagnostics, "system_checks", lambda _layout: [])

    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(
            algorithm="small_mem",
            used=5,
            total=9,
            walk=_walk(used_bytes=5, total_bytes=9),
        ),
    )
    assert [f.verdict for f in adapter.diagnostics_report()] == ["ok", "ok"]

    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(
            algorithm="small_mem",
            used=6,
            total=9,
            walk=_walk(used_bytes=5, total_bytes=9),
        ),
    )
    mismatch = adapter.diagnostics_report()
    assert mismatch[1].verdict == "fail"
    assert "used 6 B of 9 B" in mismatch[1].detail
    assert "walk used 5 B" in mismatch[1].detail

    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(algorithm="small_mem", used=10, total=9, walk=None),
    )
    overrun = adapter.diagnostics_report()
    assert overrun[1].verdict == "fail"
    assert "exceeds total" in overrun[1].detail


def test_diagnostics_report_skips_a_build_without_a_heap(monkeypatch):
    """No heap is reported as skipped rather than silently clean."""
    adapter = _adapter(heap_type="none")
    monkeypatch.setattr(diagnostics, "system_checks", lambda _layout: [])

    findings = adapter.diagnostics_report()

    assert len(findings) == 1
    assert findings[0].verdict == "skipped"
    assert "no system heap" in findings[0].detail


def test_diagnostics_report_leads_with_system_verdicts(monkeypatch):
    """System identity checks ride the report ahead of the heap verdicts."""
    adapter = _adapter()
    monkeypatch.setattr(
        diagnostics, "system_checks", lambda _layout: [("Tick", "ok: 100")]
    )
    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(
            algorithm="small_mem", used=5, total=9, walk=_walk(used_bytes=5)
        ),
    )

    findings = adapter.diagnostics_report()

    assert findings[0].name == "Tick"
    assert findings[0].scope == "system"


def test_thread_stack_used_uses_a_valid_downward_stack_pointer():
    """Stack consumption is derived only from a saved SP inside the stack."""
    assert (
        Thread(
            stack_addr=0x1000, stack_size=0x100, sp=0x1080, stack_grows_up=False
        ).stack_used
        == 0x80
    )
    assert (
        Thread(
            stack_addr=0x1000, stack_size=0x100, sp=0x0FFF, stack_grows_up=False
        ).stack_used
        is None
    )
    assert (
        Thread(
            stack_addr=0x1000, stack_size=0x100, sp=0x1101, stack_grows_up=False
        ).stack_used
        is None
    )


def test_thread_stack_used_supports_upward_stack_growth():
    """Upward stacks measure consumed space from the low stack address."""
    thread = Thread(stack_addr=0x1000, stack_size=0x100, sp=0x1080, stack_grows_up=True)

    assert thread.stack_used == 0x80


def test_thread_stack_used_is_unavailable_without_a_known_direction():
    """An unknown direction must not be guessed from the saved stack pointer."""
    assert Thread(stack_addr=0x1000, stack_size=0x100, sp=0x1080).stack_used is None


def _heap_adapter(**kwargs) -> RtThreadAdapter:
    return RtThreadAdapter(RtThreadLayout(), **kwargs)


@pytest.mark.parametrize(
    ("irq", "lock", "expected"),
    [
        (1, 0, "In ISR (nest 1)"),
        (2, 3, "In ISR (nest 2)"),  # an ISR wins over a lock held inside it
        (0, 2, "Locked (nest 2)"),
        (0, 0, "Unlocked"),
        (None, 0, "Unlocked"),
        (0, None, None),  # no lock counter readable: never a fabricated state
        (None, None, None),
    ],
)
def test_scheduler_state_reports_the_nest_counters(monkeypatch, irq, lock, expected):
    """Scheduler state comes from the interrupt and lock counters, not a constant."""
    monkeypatch.setattr(adapter_module, "read_irq_nest", lambda: irq)
    monkeypatch.setattr(
        adapter_module, "read_scheduler_lock_nest", lambda _thread: lock
    )
    monkeypatch.setattr(adapter_module, "get_current_thread", lambda: None)

    assert _heap_adapter().scheduler_state() == expected


def test_system_summary_omits_scheduler_state_when_unreadable(monkeypatch):
    """A None state reaches the summary as None, so the row is not printed."""
    adapter = _heap_adapter()
    monkeypatch.setattr(adapter, "_task_views", list)
    monkeypatch.setattr(adapter, "scheduler_state", lambda: None)
    monkeypatch.setattr(adapter_module, "get_tick", lambda: None)
    monkeypatch.setattr(adapter, "object_counts", dict)
    monkeypatch.setattr(adapter, "heap_info", lambda: HeapInfo(algorithm="none"))

    assert adapter.system_summary().scheduler_state is None


def test_task_columns_put_pc_after_baseprio_with_addr_last():
    """The contract order: last PC before SP, the thread address as final column."""
    headers = [spec.key for spec in task_specs(smp=False)]
    assert headers[:6] == ["Name", "State", "Prio", "BasePrio", "PC", "SP"]
    assert headers[-1] == "Addr"
    assert "TCB" not in headers
    pc = next(spec for spec in task_specs(smp=False) if spec.key == "PC")
    assert pc.kind == "pc"


def test_thread_pc_of_the_running_thread_is_the_newest_frame(monkeypatch):
    """The halted CPU's running thread reports the newest frame's PC."""

    class _Frame:
        def pc(self):
            return 0x6002_0100

    class _Gdb:
        error = RuntimeError

        @staticmethod
        def newest_frame():
            return _Frame()

    monkeypatch.setattr(adapter_module, "gdb", _Gdb)
    thread = Thread(name="main", address=0x2000)

    assert _heap_adapter()._thread_pc(thread, is_current=True) == 0x6002_0100


def test_thread_pc_is_none_for_a_thread_running_on_another_cpu(monkeypatch):
    """Its saved frame is stale; the PC is unknown rather than decoded from it."""
    monkeypatch.setattr(adapter_module, "gdb", object())
    thread = Thread(name="worker", address=0x2000, sp=0x600A_0000, oncpu=1)

    assert _heap_adapter(version=(4, 0, 5))._thread_pc(thread, is_current=False) is None


def _heap_walk(blocks: list[WalkBlock], **overrides: object) -> HeapWalk:
    """A walk over *blocks* at 0x1000..0x1100; keyword overrides set flags and totals."""
    used = sum(1 for block in blocks if block.used)
    walk = HeapWalk(
        used_blocks=used,
        free_blocks=len(blocks) - used,
        hole_sizes=[],
        blocks=list(blocks),
        base=0x1000,
        end=0x1100,
    )
    for name, value in overrides.items():
        setattr(walk, name, value)
    return walk


def test_heap_map_lists_the_walked_blocks_with_their_owners(monkeypatch):
    """The map carries every block's span and owner, and flags MEMTRACE availability."""
    blocks = [
        WalkBlock(0x1000, 0x40, True, "main"),
        WalkBlock(0x1040, 0x40, False, None),
        WalkBlock(0x1080, 0x80, True, None),
    ]
    adapter = _heap_adapter(heap_type="small_mem")
    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(algorithm="small_mem", walk=_heap_walk(blocks)),
    )
    monkeypatch.setattr(adapter, "_memtrace_enabled", lambda: True)

    heap = adapter.heap_map()

    assert heap is not None
    assert (heap.algorithm, heap.base, heap.end) == ("small_mem", 0x1000, 0x1100)
    assert [(b.address, b.size, b.used, b.owner) for b in heap.blocks] == [
        (0x1000, 0x40, True, "main"),
        (0x1040, 0x40, False, None),
        (0x1080, 0x80, True, None),
    ]
    assert heap.owners is True
    assert heap.truncated is False
    assert heap.messages == []


def test_heap_map_flags_a_truncated_or_corrupt_walk(monkeypatch):
    """A partial walk still draws what it read, and says why the rest is missing."""
    adapter = _heap_adapter(heap_type="small_mem")
    monkeypatch.setattr(
        adapter,
        "heap_info",
        lambda: HeapInfo(
            algorithm="small_mem",
            walk=_heap_walk([WalkBlock(0x1000, 0x40, True, None)], corrupt=True),
        ),
    )
    heap = adapter.heap_map()
    assert heap is not None
    assert heap.truncated is True
    assert "corrupt" in heap.messages[0]


def test_heap_map_is_none_without_a_heap_or_a_walk(monkeypatch):
    """No heap, or a chain that cannot be resolved, leaves nothing to draw."""
    assert _heap_adapter(heap_type="none").heap_map() is None

    adapter = _heap_adapter(heap_type="small_mem")
    monkeypatch.setattr(
        adapter, "heap_info", lambda: HeapInfo(algorithm="small_mem", walk=None)
    )
    assert adapter.heap_map() is None


def test_heap_map_reads_the_snapshot_once_through_heap_info(monkeypatch):
    """heap_map reuses heap_info's collection; it never walks the heap on its own."""
    calls = {"count": 0}

    def fake_info(_adapter):
        calls["count"] += 1
        return HeapInfo(algorithm="small_mem", walk=None)

    monkeypatch.setattr(RtThreadAdapter, "heap_info", fake_info)
    monkeypatch.setattr(
        adapter_module, "get_heap_snapshot", lambda _t, _l: HeapSnapshot(algorithm="x")
    )
    _heap_adapter(heap_type="small_mem").heap_map()

    assert calls["count"] == 1


def test_thread_detail_keeps_error_and_remaining_tick_in_detail(monkeypatch):
    """Thread diagnostics stay in detail and never widen the shared task table."""
    monkeypatch.setattr(detail, "lookup_symbol_at", lambda _address: None)
    thread = Thread(
        name="worker1",
        address=0x1000,
        state=int(ThreadState.READY),
        current_priority=20,
        init_priority=20,
        error=5,
        remaining_tick=123,
    )

    pairs = detail.thread_detail(thread)
    pairs_dict = dict(pairs)

    assert pairs_dict["Error"] == "5"
    assert pairs_dict["RemainingTick"] == "123"


def test_timer_detail_shows_parameter(monkeypatch):
    """Timer detail exposes the callback parameter pointer."""
    monkeypatch.setattr(detail, "lookup_symbol_at", lambda _address: None)
    timer = Timer(name="heartbeat", callback=0x2000, parameter=0x3000, active=True)

    pairs = dict(detail.timer_detail(timer))

    assert pairs["Parameter"] == "0x00003000"
    assert pairs["Callback"] == "0x00002000"
    assert pairs["TimerType"] == "hard"


def test_mailbox_detail_without_raw_value_omits_slots():
    """The raw slot walk only runs when the value and layout are provided."""
    mailbox = Mailbox(name="input", entry=2, size=8, address=0x1000)

    pairs = dict(detail.mailbox_detail(mailbox))

    assert pairs["Entry"] == "2"
    assert "SlotCheck" not in pairs


def test_mailbox_detail_validates_offsets_and_walks_slots(monkeypatch):
    """FIFO slot walk reports invalid offsets and reads pool slots."""
    mailbox = Mailbox(
        name="input", entry=2, size=8, in_offset=3, out_offset=1, address=0x1000
    )
    layout = RtThreadLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")}
    )
    value = object()
    read_calls: list[tuple[int, int]] = []

    def fake_read_field(_value, _sl, field_name):
        return {
            "msg_pool": 0x8000,
        }.get(field_name)

    def fake_read_int(field):
        return field

    def fake_read_bytes(_addr, size):
        read_calls.append((_addr, size))
        return (1).to_bytes(size, "little")

    monkeypatch.setattr(detail, "read_field", fake_read_field)
    monkeypatch.setattr(detail, "read_int", fake_read_int)
    monkeypatch.setattr(detail, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(gdb_bridge, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.mailbox_detail(mailbox, value, layout))

    assert pairs["MsgPool"] == "0x00008000"
    assert pairs["Slot[1]"] == "0x00000001"
    assert pairs["Slot[2]"] == "0x00000001"
    assert pairs["OffsetCheck"] == "ok"
    assert read_calls == [(0x8000 + 1 * 4, 4), (0x8000 + 2 * 4, 4)]


def test_mailbox_detail_reports_out_of_range_offsets(monkeypatch):
    """Offsets outside the ring capacity are flagged as invalid."""
    mailbox = Mailbox(
        name="input", entry=8, size=4, in_offset=2, out_offset=4, address=0x1000
    )
    layout = RtThreadLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")}
    )
    monkeypatch.setattr(detail, "read_field", lambda _v, _sl, _f: 0x8000)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(detail, "read_bytes", lambda _addr, _size: b"\x00\x00\x00\x00")
    monkeypatch.setattr(
        gdb_bridge, "read_bytes", lambda _addr, _size: b"\x00\x00\x00\x00"
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.mailbox_detail(mailbox, object(), layout))

    assert "OffsetCheck" in pairs
    assert "out_offset 4 >= size 4" in pairs["OffsetCheck"]
    assert "entry 8 > size 4" in pairs["OffsetCheck"]


def test_mailbox_detail_reports_unavailable_slot_memory(monkeypatch):
    """An unreadable message pool preserves the offset verdict and slot status."""
    mailbox = Mailbox(name="input", entry=1, size=4, address=0x1000)
    layout = RtThreadLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")}
    )
    monkeypatch.setattr(detail, "read_field", lambda _v, _sl, _f: None)
    monkeypatch.setattr(detail, "read_int", lambda field: field)

    pairs = dict(detail.mailbox_detail(mailbox, object(), layout))

    assert pairs["OffsetCheck"] == "ok"
    assert pairs["MsgPool"] == "N/A"
    assert pairs["SlotCheck"] == "N/A"


def test_messagequeue_detail_validates_node_counts(monkeypatch):
    """MQ node walk compares active/free nodes against entry and max_msgs."""
    msgqueue = MessageQueue(
        name="work", entry=2, msg_size=16, max_msgs=8, address=0x2000
    )
    layout = RtThreadLayout(
        structs={"struct rt_messagequeue": StructLayout("struct rt_messagequeue")}
    )
    node_addrs = [0x9000, 0x9010]
    free_addrs = [0x9100 + 0x10 * i for i in range(6)]

    def fake_read_field(_value, _sl, field_name):
        return {
            "msg_queue_head": node_addrs[0],
            "msg_queue_free": free_addrs[0],
            "msg_pool": 0x8000,
        }.get(field_name)

    def fake_read_int(field):
        return field

    def fake_read_bytes(_addr, size):
        # At a node address the first pointer is the next node; elsewhere
        # payload bytes.
        if _addr in node_addrs:
            nxt = (
                node_addrs[node_addrs.index(_addr) + 1]
                if _addr != node_addrs[-1]
                else 0
            )
            return nxt.to_bytes(size, "little")
        if _addr in free_addrs:
            nxt = (
                free_addrs[free_addrs.index(_addr) + 1]
                if _addr != free_addrs[-1]
                else 0
            )
            return nxt.to_bytes(size, "little")
        return b"\xaa\xbb\xcc\xdd"

    monkeypatch.setattr(detail, "read_field", fake_read_field)
    monkeypatch.setattr(detail, "read_int", fake_read_int)
    monkeypatch.setattr(detail, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(gdb_bridge, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.messagequeue_detail(msgqueue, object(), layout))

    assert pairs["Consistency"] == "ok (entry=2, free=6, max=8)"
    assert pairs["ActiveNodes"] == "2"
    assert pairs["FreeNodes"] == "6"
    assert "Msg[0]" in pairs
    assert "Msg[1]" in pairs
    assert pairs["Msg[0]"].startswith("@0x00009000 payload=")


def test_messagequeue_detail_flags_entry_mismatch(monkeypatch):
    """A corrupted entry count is reported instead of silently trusted."""
    msgqueue = MessageQueue(
        name="work", entry=5, msg_size=16, max_msgs=8, address=0x2000
    )
    layout = RtThreadLayout(
        structs={"struct rt_messagequeue": StructLayout("struct rt_messagequeue")}
    )

    def fake_read_field(_value, _sl, field_name):
        return {"msg_queue_head": 0x9000, "msg_queue_free": 0x9100}.get(field_name)

    def fake_read_int(field):
        return field

    def fake_read_bytes(_addr, size):
        return (0).to_bytes(size, "little")

    monkeypatch.setattr(detail, "read_field", fake_read_field)
    monkeypatch.setattr(detail, "read_int", fake_read_int)
    monkeypatch.setattr(detail, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(gdb_bridge, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.messagequeue_detail(msgqueue, object(), layout))

    assert pairs["Consistency"].startswith("mismatch:")
    assert "entry 5 != active nodes 1" in pairs["Consistency"]


def test_messagequeue_detail_reports_unavailable_list_pointers(monkeypatch):
    """Unreadable active/free heads are not misreported as empty lists."""
    msgqueue = MessageQueue(name="work", entry=0, max_msgs=8, address=0x2000)
    layout = RtThreadLayout(
        structs={"struct rt_messagequeue": StructLayout("struct rt_messagequeue")}
    )
    monkeypatch.setattr(detail, "read_field", lambda _v, _sl, _f: None)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.messagequeue_detail(msgqueue, object(), layout))

    assert pairs["ActiveNodes"] == "N/A"
    assert pairs["FreeNodes"] == "N/A"
    assert pairs["Consistency"] == "N/A (message-list pointers unavailable)"


def test_memorypool_detail_validates_alignment_and_free_count(monkeypatch):
    """Pool detail checks block alignment and the free-list count."""
    pool = MemoryPool(
        name="blocks",
        block_size=32,
        block_total_count=10,
        block_free_count=3,
        address=0x3000,
    )
    layout = RtThreadLayout(
        structs={"struct rt_mempool": StructLayout("struct rt_mempool")}
    )
    free_addrs = [0xA000, 0xA020, 0xA040]

    def fake_read_field(_value, _sl, field_name):
        return {
            "start_address": 0x9F00,
            "size": 0x100,
            "block_list": free_addrs[0],
        }.get(field_name)

    def fake_read_int(field):
        return field

    def fake_read_bytes(_addr, size):
        if _addr in free_addrs:
            nxt = (
                free_addrs[free_addrs.index(_addr) + 1]
                if _addr != free_addrs[-1]
                else 0
            )
            return nxt.to_bytes(size, "little")
        return b"\x00" * size

    monkeypatch.setattr(detail, "read_field", fake_read_field)
    monkeypatch.setattr(detail, "read_int", fake_read_int)
    monkeypatch.setattr(detail, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(gdb_bridge, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.memorypool_detail(pool, object(), layout))

    assert pairs["StartAddress"] == "0x00009f00"
    assert pairs["PoolSize"] == "256"
    assert pairs["BlockList"] == "0x0000a000"
    assert pairs["AlignmentCheck"] == "ok"
    assert pairs["FreeCountCheck"] == "ok (3)"


def test_memorypool_detail_flags_alignment_and_count(monkeypatch):
    """Misaligned block sizes and stale cached free counts are reported."""
    pool = MemoryPool(
        name="blocks",
        block_size=6,
        block_total_count=10,
        block_free_count=5,
        address=0x3000,
    )
    layout = RtThreadLayout(
        structs={"struct rt_mempool": StructLayout("struct rt_mempool")}
    )
    monkeypatch.setattr(detail, "read_field", lambda _v, _sl, _f: 0xA000)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(detail, "read_bytes", lambda _addr, _size: b"\x00" * 4)
    monkeypatch.setattr(gdb_bridge, "read_bytes", lambda _addr, _size: b"\x00" * 4)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.memorypool_detail(pool, object(), layout))

    assert "not 4-aligned" in pairs["AlignmentCheck"]
    assert pairs["FreeCountCheck"].startswith("listed 1 != cached 5")


def test_detail_cells_records_each_waiter_with_its_thread_source(monkeypatch):
    """A waiter cell carries the thread entry address and its source line."""
    layout = RtThreadLayout(
        structs={"struct rt_thread": StructLayout("struct rt_thread")}
    )
    thread = Thread(name="worker", address=0x2000)
    monkeypatch.setattr(detail, "find_thread", lambda _name, _layout: thread)
    monkeypatch.setattr(detail, "read_field", lambda _value, _sl, _field: 0x4000)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(
        detail,
        "source_location_at",
        lambda address: (
            SourceLoc("/src/thread.c", 42, "thread.c") if address == 0x4000 else None
        ),
    )

    cells = detail.detail_cells(
        "semaphore",
        object(),
        layout,
        [("Name", "sem"), ("Waiters", "2 @worker,idle"), ("Slot[0]", "0x8000")],
    )

    assert cells["Waiters"].value == [
        {
            "name": "worker",
            "address": 0x4000,
            "source": {"file": "/src/thread.c", "name": "thread.c", "line": 42},
        },
        {
            "name": "idle",
            "address": 0x4000,
            "source": {"file": "/src/thread.c", "name": "thread.c", "line": 42},
        },
    ]
    assert cells["Slot"].value == [{"text": "Slot[0]: 0x8000", "address": 0x8000}]
    assert "Callback" not in cells


def test_detail_cells_keeps_a_waiter_whose_thread_cannot_be_found(monkeypatch):
    """An unresolvable waiter name is reported without a fabricated address."""
    monkeypatch.setattr(detail, "find_thread", lambda _name, _layout: None)

    cells = detail.detail_cells(
        "mutex", object(), RtThreadLayout(), [("RecvWait", "1 @worker")]
    )

    assert cells["RecvWait"].value == [
        {"name": "worker", "address": None, "source": None}
    ]


def test_detail_cells_keeps_na_waiters_distinct_from_an_empty_list():
    """A missing wait list stays ``None`` instead of an empty record list."""
    cells = detail.detail_cells(
        "mempool", object(), RtThreadLayout(), [("Waiters", "N/A")]
    )

    assert cells["Waiters"].text == "N/A"
    assert cells["Waiters"].value is None


def test_detail_cells_keeps_an_unparsable_slot_address():
    """A slot whose value is not an address keeps its text and a ``None`` value."""
    cells = detail.detail_cells(
        "mailbox", object(), RtThreadLayout(), [("Slot[1]", "<invalid>")]
    )

    assert cells["Slot"].text == "Slot[1]: <invalid>"
    assert cells["Slot"].value == [{"text": "Slot[1]: <invalid>", "address": None}]


def test_detail_cells_resolves_the_timer_callback_and_parameter(monkeypatch):
    """Timer navigation cells resolve both pointers through the symbol table."""
    timer = Timer(name="heartbeat", callback=0x1000, parameter=0x2000)
    monkeypatch.setattr(adapter_module, "value_to_timer", lambda _value, _layout: timer)
    monkeypatch.setattr(
        detail,
        "lookup_symbol_at",
        lambda address: {0x1000: "heartbeat_cb", 0x2000: "g_tick"}[address],
    )
    monkeypatch.setattr(
        detail, "source_location_at", lambda _address: SourceLoc("/s/t.c", 7, "t.c")
    )
    monkeypatch.setattr(
        detail, "source_definition_at", lambda _address: SourceLoc("/s/t.c", 3, "t.c")
    )

    cells = detail.detail_cells("timer", object(), RtThreadLayout(), [("Name", "hb")])

    assert cells["Callback"].text == "<heartbeat_cb>"
    assert cells["Callback"].value == 0x1000
    assert cells["Callback"].source == SourceLoc("/s/t.c", 7, "t.c")
    assert cells["Parameter"].text == "<g_tick>"
    assert cells["Parameter"].value == 0x2000
    assert cells["Parameter"].source == SourceLoc("/s/t.c", 3, "t.c")


def test_detail_cells_leaves_a_timer_without_pointers_unresolved(monkeypatch):
    """A timer with no callback or parameter never reaches the symbol table."""
    timer = Timer(name="idle_timer")
    monkeypatch.setattr(adapter_module, "value_to_timer", lambda _value, _layout: timer)
    looked_up: list[int] = []
    monkeypatch.setattr(detail, "lookup_symbol_at", looked_up.append)

    cells = detail.detail_cells("timer", object(), RtThreadLayout(), [("Name", "t")])

    assert cells["Callback"].text == "N/A"
    assert cells["Callback"].source is None
    assert looked_up == []


def test_thread_detail_names_an_unknown_state_and_the_smp_placement():
    """An out-of-range stat byte is reported as Unknown, never as a real state."""
    thread = Thread(name="worker", address=0x1000, state=99, bind_cpu=1, oncpu=2)

    pairs = dict(detail.thread_detail(thread))

    assert pairs["State"] == "Unknown"
    assert pairs["BindCPU"] == "1"
    assert pairs["OnCPU"] == "2"


def test_semaphore_mutex_and_event_detail_share_the_common_pairs():
    """Each object detail starts from name/address/type and adds its own fields."""
    semaphore = Semaphore(name="sem", address=0x1000, value=2)
    mutex = Mutex(
        name="mtx",
        address=0x2000,
        value=1,
        hold=1,
        owner="",
        original_priority=8,
    )
    event = Event(name="evt", address=0x3000, set=0x10)

    semaphore_pairs = dict(detail.semaphore_detail(semaphore))
    mutex_pairs = dict(detail.mutex_detail(mutex))
    event_pairs = dict(detail.event_detail(event))

    assert semaphore_pairs["Type"] == "Semaphore"
    assert semaphore_pairs["Value"] == "2"
    assert mutex_pairs["Owner"] == "N/A"
    assert mutex_pairs["Hold"] == "1"
    assert mutex_pairs["OriginalPriority"] == "8"
    assert event_pairs["Set"] == "0x10"


def test_mailbox_detail_flags_a_zero_capacity_ring(monkeypatch):
    """A zero-size ring is reported rather than read as an empty slot list."""
    mailbox = Mailbox(name="input", entry=0, size=0, address=0x1000)
    layout = RtThreadLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")}
    )
    monkeypatch.setattr(detail, "read_field", lambda _v, _sl, _f: 0x8000)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.mailbox_detail(mailbox, object(), layout))

    assert "size 0 must be positive" in pairs["OffsetCheck"]
    assert "in_offset 0 >= size 0" in pairs["OffsetCheck"]
    assert "out_offset 0 >= size 0" in pairs["OffsetCheck"]
    assert "Slot[0]" not in pairs


def test_mailbox_detail_without_the_struct_layout_reports_no_pool(monkeypatch):
    """A layout without the mailbox struct cannot resolve the slot pool."""
    mailbox = Mailbox(name="input", entry=1, size=4, address=0x1000)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.mailbox_detail(mailbox, object(), RtThreadLayout()))

    assert pairs["MsgPool"] == "N/A"
    assert pairs["SlotCheck"] == "N/A"


def test_messagequeue_detail_without_raw_value_omits_the_node_walk():
    """The active/free node walk only runs when the raw value and layout exist."""
    msgqueue = MessageQueue(name="work", entry=0, msg_size=16, max_msgs=8)

    pairs = dict(detail.messagequeue_detail(msgqueue))

    assert pairs["Entry"] == "0"
    assert "Consistency" not in pairs


def test_memorypool_detail_without_raw_value_omits_the_block_walk():
    """The pool range and free-list checks need the raw mempool value."""
    pool = MemoryPool(name="blocks", block_size=32, block_total_count=4)

    pairs = dict(detail.memorypool_detail(pool))

    assert pairs["Total"] == "4"
    assert "AlignmentCheck" not in pairs


def test_memorypool_detail_flags_a_negative_pool_size(monkeypatch):
    """A pool whose size field reads back negative is an overflow, not a range."""
    pool = MemoryPool(
        name="blocks", block_size=32, block_total_count=1, block_free_count=0
    )
    layout = RtThreadLayout(
        structs={"struct rt_mempool": StructLayout("struct rt_mempool")}
    )
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda _v, _sl, field: {
            "start_address": 0x9F00,
            "size": -1,
            "block_list": None,
        }.get(field),
    )
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    pairs = dict(detail.memorypool_detail(pool, object(), layout))

    assert pairs["AlignmentCheck"] == "pool size overflow"
    assert pairs["FreeCountCheck"] == "ok (0)"


@pytest.mark.parametrize(
    ("overrides", "suffix"),
    [
        ({}, ""),
        ({"corrupt": True}, " (corrupt)"),
        ({"truncated": True}, " (truncated)"),
    ],
)
def test_heap_detail_from_walk_summarises_the_block_count(overrides, suffix):
    """The Blocks line counts used, free and total blocks and names the cut."""
    blocks = detail.heap_detail_from_walk(_walk(**overrides))

    assert blocks is not None
    assert dict(blocks.pairs)["Blocks"] == f"2 used, 1 free, 3 total{suffix}"
    assert blocks.status == ("corrupt" if overrides.get("corrupt") else "good")


def test_heap_detail_from_walk_is_none_without_a_walk():
    """No walk means no Blocks line rather than a zeroed one."""
    assert detail.heap_detail_from_walk(None) is None


def test_mailbox_check_only_skips_slot_reads_and_keeps_offsets(monkeypatch):
    """Check-only mailbox detail reads no slots while retaining OffsetCheck."""
    mailbox = Mailbox(name="input", entry=2, size=8, address=0x1000)
    layout = RtThreadLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")}
    )
    monkeypatch.setattr(detail, "read_field", lambda *_a: 0x8000)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    monkeypatch.setattr(
        detail,
        "_read_slot",
        lambda *_a: (_ for _ in ()).throw(AssertionError("slot read")),
    )
    pairs = detail.mailbox_detail(mailbox, object(), layout, read_payloads=False)
    assert dict(pairs)["OffsetCheck"] == "ok"
    assert not any(key.startswith("Slot[") for key, _value in pairs)


def test_mailbox_check_only_without_pool_marks_slot_check_na(monkeypatch):
    """An unavailable message pool skips SlotCheck without a payload read."""
    mailbox = Mailbox(name="input", entry=2, size=8, address=0x1000)
    layout = RtThreadLayout(
        structs={"struct rt_mailbox": StructLayout("struct rt_mailbox")}
    )
    monkeypatch.setattr(detail, "read_field", lambda *_a: None)
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    pairs = detail.mailbox_detail(mailbox, object(), layout, read_payloads=False)
    assert dict(pairs)["SlotCheck"] == "N/A"


def test_messagequeue_check_only_skips_payload_reads(monkeypatch):
    """Check-only queue detail walks both chains but reads no payload bytes."""
    msgqueue = MessageQueue(name="work", entry=1, msg_size=16, max_msgs=2)
    layout = RtThreadLayout(
        structs={"struct rt_messagequeue": StructLayout("struct rt_messagequeue")}
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda *_a: {
            "msg_queue_head": 0x9000,
            "msg_queue_free": 0x9100,
            "msg_pool": 0x8000,
        }[_a[-1]],
    )
    monkeypatch.setattr(detail, "read_int", lambda field: field)
    visited = []

    def walk(head, _ptrsize, _endian, _limit):
        visited.append(head)
        return [head]

    monkeypatch.setattr(detail.diagnostics, "walk_linked_addresses", walk)
    monkeypatch.setattr(
        detail,
        "read_bytes",
        lambda *_a: (_ for _ in ()).throw(AssertionError("payload read")),
    )
    pairs = dict(
        detail.messagequeue_detail(msgqueue, object(), layout, read_payloads=False)
    )
    assert visited == [0x9000, 0x9100]
    assert pairs["Consistency"] == "ok (entry=1, free=1, max=2)"
    assert "Msg[0]" not in pairs


def test_aligned_detail_widens_one_whole_thread_block(monkeypatch):
    """The one funnel widens a whole block, including keys a builder added later."""
    monkeypatch.setattr(detail, "lookup_symbol_at", lambda _address: None)
    thread = Thread(
        name="rv64",
        address=0x1000008000,
        sp=0x80201400,
        stack_addr=0x1D98,
        entry=0x5A6C,
    )
    pairs = dict(detail.aligned_detail(detail.thread_detail(thread)))
    assert pairs["Address"] == "0x1000008000"
    assert pairs["SP"] == "0x0080201400"
    assert pairs["Stack"] == "0x0000001d98"
    assert pairs["Entry"] == "0x0000005a6c"
    assert pairs["Name"] == "rv64"


def test_aligned_detail_widens_embedded_message_queue_nodes():
    """A node address inside its payload line shares the block width; masks do not."""
    pairs = dict(
        detail.aligned_detail(
            [
                ("Address", "0x1000008000"),
                ("MsgPool", "0x8000"),
                ("Msg[0]", "@0x9000 payload=00ff"),
                ("Set", "0x3"),
            ]
        )
    )

    assert pairs == {
        "Address": "0x1000008000",
        "MsgPool": "0x0000008000",
        "Msg[0]": "@0x0000009000 payload=00ff",
        "Set": "0x3",
    }
