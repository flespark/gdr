"""Unit tests for RT-Thread single-object diagnostics."""

from __future__ import annotations

import pytest

import rtthread.commands as commands
import rtthread.diagnostics as checks_module
import rtthread.diagnostics as detail
import rtthread.layout as layout_module
from core import gdb_bridge
from core.layout import (
    KernelLayout,
    StructField,
    StructLayout,
)
from core.object_ref import ObjectResolution
from core.presentation import CheckFinding, CheckReport
from rtthread import diagnostics
from rtthread.adapter import (
    RtThreadAdapter,
    Timer,
)


def test_messagequeue_consistency_verdict():
    """Consistency verdicts cover matching, mismatched, and empty cases."""
    assert detail.messagequeue_consistency(0, 0, 8, 8) == "ok (entry=0, free=8, max=8)"
    assert "entry 2 != active nodes 1" in detail.messagequeue_consistency(2, 1, 7, 8)
    assert "free 0 + active 2 != max_msgs 4" in detail.messagequeue_consistency(
        2, 2, 0, 4
    )


def test_small_mem_chain_walk_counts_blocks_and_holes(monkeypatch):
    """The 4.0 small_mem chain produces used/free counts and free-block holes."""
    item_layout = StructLayout("struct heap_mem")
    items = {
        0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x40},
        0x1040: {"magic": 0x1EA0, "used": 0, "next": 0x90},
        0x1090: {"magic": 0x1EA0, "used": 1, "next": 0x100},
    }

    def fake_read_field_at(addr, _layout, field, _width, _endian):
        return items.get(addr, {}).get(field)

    monkeypatch.setattr(detail, "read_field_at", fake_read_field_at)

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.used_blocks == 2
    assert walk.free_blocks == 1
    assert walk.hole_sizes == [64]
    assert walk.corrupt is False
    assert walk.truncated is False
    # Reason: used/occupancy bytes are full block spans (header included) and
    # total is the kernel's mem_size_aligned, which excludes the end sentinel's
    # header. Chain spans therefore add to total + header; each free block's
    # span is its payload plus one header.
    assert walk.used_bytes == 176
    assert walk.total_bytes == 240
    header = 16
    assert walk.used_bytes + sum(walk.hole_sizes) + header * walk.free_blocks == (
        walk.total_bytes + header
    )


def test_small_mem_chain_walk_uses_pool_ptr_lsb_for_41(monkeypatch):
    """4.1 ``rt_small_mem_item`` marks used via the pool_ptr LSB."""
    item_layout = StructLayout("struct rt_small_mem_item")
    items = {
        0x2000: {"pool_ptr": 0x1001, "next": 0x30},
        0x2030: {"pool_ptr": 0x1000, "next": 0x60},
        0x2060: {"pool_ptr": 0x1001, "next": 0x100},
    }

    def fake_read_field_at(addr, _layout, field, _width, _endian):
        return items.get(addr, {}).get(field)

    monkeypatch.setattr(detail, "read_field_at", fake_read_field_at)

    walk = detail._walk_small_mem_chain(
        0x2000,
        0x2100,
        "struct rt_small_mem_item",
        item_layout,
        16,
        used_from_pool_ptr=True,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.used_blocks == 2
    assert walk.free_blocks == 1


def test_small_mem_chain_walk_lists_memtrace_owners_per_block(monkeypatch):
    """MEMTRACE names are kept per block, with each block's full span."""
    item_layout = StructLayout(
        "struct heap_mem",
        fields={"thread": StructField("thread", ("thread",), kind="string")},
    )
    items = {
        0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x40},
        0x1040: {"magic": 0x1EA0, "used": 1, "next": 0x80},
        0x1080: {"magic": 0x1EA0, "used": 1, "next": 0x100},
    }

    def fake_read_field_at(addr, _layout, field, _width, _endian):
        return items.get(addr, {}).get(field)

    def fake_read_name_at(addr, _type_name, _layout, _field, _width, _endian):
        return {0x1000: "main", 0x1040: "main", 0x1080: "worker1"}.get(addr)

    monkeypatch.setattr(detail, "read_field_at", fake_read_field_at)
    monkeypatch.setattr(detail, "_read_name_at", fake_read_name_at)

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert [(block.address, block.span, block.owner) for block in walk.blocks] == [
        (0x1000, 64, "main"),
        (0x1040, 64, "main"),
        (0x1080, 128, "worker1"),
    ]


def test_small_mem_chain_walk_reads_memtrace_name_as_four_bytes(monkeypatch):
    """MEMTRACE ``thread[4]`` is not pointer-width; 64-bit must still read 4."""
    item_layout = StructLayout(
        "struct heap_mem",
        fields={"thread": StructField("thread", ("thread",), kind="string")},
    )
    widths: list[int] = []
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x100},
        }.get(addr, {}).get(field),
    )

    def fake_read_name_at(_addr, _type_name, _layout, _field, width, _endian):
        widths.append(width)
        return "main"

    monkeypatch.setattr(detail, "_read_name_at", fake_read_name_at)

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=8,
        endian="little",
    )

    assert walk is not None
    assert widths == [detail._MEMTRACE_NAME_WIDTH]
    assert [(block.span, block.owner) for block in walk.blocks] == [(256, "main")]


def test_small_mem_chain_walk_omits_occupancy_without_memtrace(monkeypatch):
    """Without a ``thread`` field the walk records no block owners."""
    item_layout = StructLayout("struct heap_mem")
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x100},
        }[addr][field],
    )

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert all(block.owner is None for block in walk.blocks)


def test_small_mem_chain_walk_reports_corrupt_magic(monkeypatch):
    """A bad magic value after valid blocks stops the walk and flags corruption."""
    item_layout = StructLayout("struct heap_mem")

    def fake_read_field_at(addr, _layout, field, _width, _endian):
        return {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x40},
            0x1040: {"magic": 0xDEAD, "used": 1, "next": 0x80},
        }.get(addr, {}).get(field)

    monkeypatch.setattr(detail, "read_field_at", fake_read_field_at)

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.corrupt is True
    assert walk.used_blocks == 1
    assert walk.used_bytes is None
    assert walk.total_bytes is None


def test_small_mem_chain_walk_reports_truncated_beyond_bound(monkeypatch):
    """Exceeding the traversal bound stops the walk and reports truncation."""
    item_layout = StructLayout("struct heap_mem")

    def fake_read_field_at(addr, _layout, field, _width, _endian):
        return {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x40},
            0x1040: {"magic": 0x1EA0, "used": 1, "next": 0x80},
            0x1080: {"magic": 0x1EA0, "used": 1, "next": 0x100},
        }.get(addr, {}).get(field)

    monkeypatch.setattr(detail, "GDR_MAX_TRAVERSAL_COUNT", 2)
    monkeypatch.setattr(detail, "read_field_at", fake_read_field_at)

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.truncated is True
    assert walk.used_blocks == 2
    assert walk.used_bytes is None
    assert walk.total_bytes is None


def test_memheap_walk_counts_circular_block_list(monkeypatch):
    """The memheap block_list is circular; free blocks form the holes."""
    heap = object()
    heap_layout = StructLayout(
        "struct rt_memheap",
        fields={"block_list": StructField("block_list", ("block_list",))},
    )
    layout = KernelLayout(
        structs={
            "struct rt_memheap": heap_layout,
            "struct rt_memheap_item": StructLayout("struct rt_memheap_item"),
        }
    )
    head_addr = 0x8000
    blocks = {
        0x8000: {"magic": 0x1EA01EA0, "next": 0x8028},
        0x8028: {"magic": 0x1EA01EA1, "next": 0x8050},
        0x8050: {"magic": 0x1EA01EA1, "next": 0x8078},
        0x8078: {"magic": 0x1EA01EA1, "next": 0x8000},  # tailer, not counted
    }
    monkeypatch.setattr(
        detail, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda value, _layout, field: (
            object() if value is heap and field == "block_list" else None
        ),
    )
    monkeypatch.setattr(detail, "read_int", lambda _value: head_addr)
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: blocks.get(addr, {}).get(field),
    )
    monkeypatch.setattr(detail, "_header_size", lambda _type_name: 24)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    walk = detail._walk_memheap(layout)

    assert walk is not None
    assert walk.used_blocks == 2
    assert walk.free_blocks == 1
    assert walk.hole_sizes == [16]
    assert walk.corrupt is False
    assert walk.used_bytes == 128
    assert walk.total_bytes == 144


def test_memheap_walk_aggregates_owner_thread_names(monkeypatch):
    """MEMTRACE owner names on ``rt_memheap_item`` are kept on each block."""
    heap = object()
    heap_layout = StructLayout(
        "struct rt_memheap",
        fields={"block_list": StructField("block_list", ("block_list",))},
    )
    item_layout = StructLayout(
        "struct rt_memheap_item",
        fields={
            "owner_thread_name": StructField(
                "owner_thread_name", ("owner_thread_name",)
            )
        },
    )
    layout = KernelLayout(
        structs={
            "struct rt_memheap": heap_layout,
            "struct rt_memheap_item": item_layout,
        }
    )
    head_addr = 0x8000
    blocks = {
        0x8000: {"magic": 0x1EA01EA1, "next": 0x8028},
        0x8028: {"magic": 0x1EA01EA1, "next": 0x8050},
        0x8050: {"magic": 0x1EA01EA1, "next": 0x8078},
        0x8078: {"magic": 0x1EA01EA1, "next": 0x8000},  # tailer, not counted
    }
    owners = {0x8000: "main", 0x8028: "worker1", 0x8050: "main", 0x8078: "idle"}
    monkeypatch.setattr(
        detail, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda value, _layout, field: (
            object() if value is heap and field == "block_list" else None
        ),
    )
    monkeypatch.setattr(detail, "read_int", lambda _value: head_addr)
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: blocks.get(addr, {}).get(field),
    )
    monkeypatch.setattr(
        detail,
        "_read_name_at",
        lambda addr, _t, _l, _f, _w, _e: owners.get(addr),
    )
    monkeypatch.setattr(detail, "_header_size", lambda _type_name: 24)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    walk = detail._walk_memheap(layout)

    assert walk is not None
    assert [(block.address, block.span, block.owner) for block in walk.blocks] == [
        (0x8000, 40, "main"),
        (0x8028, 40, "worker1"),
        (0x8050, 40, "main"),
    ]


def test_memheap_walk_skips_the_circular_tailer(monkeypatch):
    """The tailer whose next points at ``block_list`` is not a used block."""
    heap = object()
    layout = KernelLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={"block_list": StructField("block_list", ("block_list",))},
            ),
            "struct rt_memheap_item": StructLayout("struct rt_memheap_item"),
        }
    )
    monkeypatch.setattr(
        detail, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda value, _layout, field: (
            object() if value is heap and field == "block_list" else None
        ),
    )
    monkeypatch.setattr(detail, "read_int", lambda _value: 0x8000)
    monkeypatch.setattr(detail, "_header_size", lambda _type_name: 24)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x8000: {"magic": 0x1EA01EA1, "next": 0x8000},
        }.get(addr, {}).get(field),
    )

    walk = detail._walk_memheap(layout)

    assert walk is not None
    assert walk.used_blocks == 0
    assert walk.free_blocks == 0
    assert walk.hole_sizes == []
    assert walk.used_bytes == 24
    assert walk.total_bytes == 24


def test_slab_walk_counts_free_and_used_pages(monkeypatch):
    """Slab free-page runs become hole sizes; pages lack a chunk owner ABI."""
    layout = KernelLayout()
    pages = [
        b"\x00\x00\x00\x00",  # FREE
        b"\x01\x00\x00\x00",  # SMALL
        b"\x00\x00\x00\x00",  # FREE
        b"\x02\x00\x00\x00",  # LARGE
    ]
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: {
            "heap_start": 0x1000,
            "heap_end": 0x5000,
            "memusage": 0x6000,
        }.get(name),
    )
    monkeypatch.setattr(detail, "read_int", lambda value: value)
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: 4096)
    monkeypatch.setattr(
        gdb_bridge,
        "read_bytes",
        lambda addr, _size: pages[(addr - 0x6000) // 4],
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    walk = detail._walk_slab_pages(layout)

    assert walk is not None
    assert walk.used_blocks == 2
    assert walk.free_blocks == 2
    assert walk.hole_sizes == [4096, 4096]
    assert all(block.owner is None for block in walk.blocks)


def test_walk_system_heap_dispatches_by_algorithm(monkeypatch):
    """The public walk route covers every heap algorithm and ``none``."""
    layout = KernelLayout()
    monkeypatch.setattr(detail, "_walk_small_mem", lambda _kl: "small")
    monkeypatch.setattr(detail, "_walk_memheap", lambda _kl: "mem")
    monkeypatch.setattr(detail, "_walk_slab_pages", lambda _kl: "slab")

    assert detail.walk_system_heap("small_mem", layout) == "small"
    assert detail.walk_system_heap("memheap", layout) == "mem"
    assert detail.walk_system_heap("slab", layout) == "slab"
    assert detail.walk_system_heap("none", layout) is None


def test_read_name_at_decodes_strips_and_degrades(monkeypatch):
    """MEMTRACE names decode, strip padding, and degrade on blank/unreadable."""
    layout = StructLayout(
        "struct heap_mem",
        fields={"thread": StructField("thread", ("thread",))},
    )
    monkeypatch.setattr(detail, "member_offset", lambda _t, _p: 12)
    monkeypatch.setattr(
        detail,
        "read_bytes",
        lambda _addr, _size: b"main\x00xx",
    )
    assert (
        detail._read_name_at(0x1000, "struct heap_mem", layout, "thread", 4, "little")
        == "main"
    )
    assert (
        detail._read_name_at(0x1000, "struct heap_mem", layout, "absent", 4, "little")
        is None
    )
    monkeypatch.setattr(detail, "read_bytes", lambda _addr, _size: b"    ")
    assert (
        detail._read_name_at(0x1000, "struct heap_mem", layout, "thread", 4, "little")
        is None
    )
    monkeypatch.setattr(detail, "member_offset", lambda _t, _p: None)
    assert (
        detail._read_name_at(0x1000, "struct heap_mem", layout, "thread", 4, "little")
        is None
    )
    monkeypatch.setattr(detail, "member_offset", lambda _t, _p: 12)
    monkeypatch.setattr(detail, "read_bytes", lambda _addr, _size: None)
    assert (
        detail._read_name_at(0x1000, "struct heap_mem", layout, "thread", 4, "little")
        is None
    )


def test_header_size_computes_aligned_size(monkeypatch):
    """Header size mirrors RT_ALIGN(sizeof, RT_ALIGN_SIZE) with fallbacks."""
    monkeypatch.setattr(
        detail, "lookup_type", lambda _name: type("_T", (), {"sizeof": 12})()
    )
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: 8)
    assert detail._header_size("struct heap_mem") == 16
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    assert detail._header_size("struct heap_mem") == 12
    monkeypatch.setattr(detail, "arch_or_default", lambda: (8, "little"))
    assert detail._header_size("struct heap_mem") == 16
    monkeypatch.setattr(
        detail, "lookup_type", lambda _name: type("_T", (), {"sizeof": "bad"})()
    )
    assert detail._header_size("struct heap_mem") is None
    monkeypatch.setattr(detail, "lookup_type", lambda _name: None)
    assert detail._header_size("struct heap_mem") is None


def test_small_mem_chain_walk_reports_range_corruption(monkeypatch):
    """A backward next offset is a range error reported as corruption."""
    item_layout = StructLayout("struct heap_mem")
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x40},
            0x1040: {"magic": 0x1EA0, "used": 1, "next": 0x20},
        }.get(addr, {}).get(field),
    )

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.corrupt is True
    assert walk.used_blocks == 1


def test_small_mem_chain_walk_reports_next_past_heap_end(monkeypatch):
    """A next offset that lands past ``heap_end`` is corruption, not a walk."""
    item_layout = StructLayout("struct heap_mem")
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x40},
            0x1040: {"magic": 0x1EA0, "used": 1, "next": 0x200},
        }.get(addr, {}).get(field),
    )

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.corrupt is True
    assert walk.used_blocks == 1


def test_small_mem_chain_walk_returns_none_when_empty():
    """A zero-length chain (heap_ptr == heap_end) yields no walk."""
    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1000,
        "struct heap_mem",
        StructLayout("struct heap_mem"),
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is None


def test_small_mem_chain_walk_skips_blank_owners(monkeypatch):
    """Blank MEMTRACE names never become a block owner."""
    item_layout = StructLayout(
        "struct heap_mem",
        fields={"thread": StructField("thread", ("thread",), kind="string")},
    )
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x1000: {"magic": 0x1EA0, "used": 1, "next": 0x100},
        }.get(addr, {}).get(field),
    )
    monkeypatch.setattr(detail, "_read_name_at", lambda *_args: None)

    walk = detail._walk_small_mem_chain(
        0x1000,
        0x1100,
        "struct heap_mem",
        item_layout,
        16,
        used_from_pool_ptr=False,
        ptrsize=4,
        endian="little",
    )

    assert walk is not None
    assert walk.used_blocks == 1
    assert all(block.owner is None for block in walk.blocks)


class _AddrHandle:
    def __init__(self, address: int):
        self._address = address

    def __int__(self) -> int:
        return self._address


def test_walk_small_mem_41_reads_system_heap_bounds(monkeypatch):
    """4.1 small_mem resolves bounds from the ``system_heap`` object."""
    layout = KernelLayout(
        structs={
            "struct rt_small_mem": StructLayout("struct rt_small_mem"),
            "struct rt_small_mem_item": StructLayout("struct rt_small_mem_item"),
        }
    )
    calls: list[tuple] = []
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: _AddrHandle(0x2000) if name == "system_heap" else None,
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda _addr, _l, field, _w, _e: {
            "heap_ptr": 0x1000,
            "heap_end": 0x2000,
        }.get(field),
    )
    monkeypatch.setattr(detail, "_header_size", lambda _t: 16)
    monkeypatch.setattr(
        detail,
        "_walk_small_mem_chain",
        lambda *args, **kwargs: calls.append((args, kwargs)) or "chain-result",
    )

    assert detail._walk_small_mem(layout) == "chain-result"
    args, kwargs = calls[0]
    assert args[0] == 0x1000
    assert args[1] == 0x2000
    assert args[2] == "struct rt_small_mem_item"
    assert args[4] == 16
    assert kwargs["used_from_pool_ptr"] is True


def test_walk_small_mem_40_reads_globals(monkeypatch):
    """4.0 small_mem resolves bounds from the ``heap_ptr``/``heap_end`` globals."""
    layout = KernelLayout(structs={"struct heap_mem": StructLayout("struct heap_mem")})
    calls: list[tuple] = []
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: (
            0x1000 if name == "heap_ptr" else 0x2000 if name == "heap_end" else None
        ),
    )
    monkeypatch.setattr(detail, "read_int", lambda value: value)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(detail, "_header_size", lambda _t: 16)
    monkeypatch.setattr(
        detail,
        "_walk_small_mem_chain",
        lambda *args, **kwargs: calls.append((args, kwargs)) or "chain-result",
    )

    assert detail._walk_small_mem(layout) == "chain-result"
    args, kwargs = calls[0]
    assert args[0] == 0x1000
    assert args[1] == 0x2000
    assert args[2] == "struct heap_mem"
    assert kwargs["used_from_pool_ptr"] is False


def test_walk_small_mem_degrades_when_unresolvable(monkeypatch):
    """Missing layouts or bounds make the small_mem walk unavailable."""
    monkeypatch.setattr(detail, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    assert detail._walk_small_mem(KernelLayout()) is None
    layout = KernelLayout(structs={"struct heap_mem": StructLayout("struct heap_mem")})
    monkeypatch.setattr(detail, "read_int", lambda _value: None)
    monkeypatch.setattr(detail, "_header_size", lambda _t: 16)
    assert detail._walk_small_mem(layout) is None


def test_walk_memheap_degrades_when_unresolvable(monkeypatch):
    """Missing heap objects, layouts, or a null block list yield no walk."""
    layout = KernelLayout(
        structs={"struct rt_memheap": StructLayout("struct rt_memheap")}
    )
    monkeypatch.setattr(detail, "lookup_symbol", lambda _name: None)
    assert detail._walk_memheap(layout) is None

    heap = object()
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: heap if name == "_heap" else None,
    )
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda _value, _layout, _field: object(),
    )
    monkeypatch.setattr(detail, "read_int", lambda _value: None)
    assert detail._walk_memheap(layout) is None


def test_walk_memheap_reports_truncated_and_corrupt(monkeypatch):
    """Memheap walks stop and report truncation/corruption at the chain edge."""
    heap = object()
    layout = KernelLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={"block_list": StructField("block_list", ("block_list",))},
            ),
            "struct rt_memheap_item": StructLayout("struct rt_memheap_item"),
        }
    )
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: heap if name == "_heap" else None,
    )
    monkeypatch.setattr(
        detail,
        "read_field",
        lambda _value, _layout, _field: object(),
    )
    monkeypatch.setattr(detail, "read_int", lambda _value: 0x8000)
    monkeypatch.setattr(detail, "_header_size", lambda _t: 24)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    # A self-looping next pointer reports truncation via the seen-set.
    monkeypatch.setattr(
        detail,
        "GDR_MAX_TRAVERSAL_COUNT",
        4096,
    )
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x8000: {"magic": 0x1EA01EA0, "next": 0x8040},
            0x8040: {"magic": 0x1EA01EA0, "next": 0x8040},
        }.get(addr, {}).get(field),
    )
    walk = detail._walk_memheap(layout)
    assert walk is not None
    assert walk.truncated is True

    # A bad magic value on a later block reports corruption with partial data.
    monkeypatch.setattr(detail, "GDR_MAX_TRAVERSAL_COUNT", 4096)
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda addr, _l, field, _w, _e: {
            0x8000: {"magic": 0x1EA01EA0, "next": 0x8028},
            0x8028: {"magic": 0xBAD, "next": 0x8050},
        }.get(addr, {}).get(field),
    )
    walk = detail._walk_memheap(layout)
    assert walk is not None
    assert walk.corrupt is True
    assert walk.free_blocks == 1

    # A chain with no readable items returns no walk at all.
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda _addr, _l, _field, _w, _e: None,
    )
    assert detail._walk_memheap(layout) is None


def test_walk_slab_pages_41_reads_system_heap(monkeypatch):
    """4.1 slab reads bounds from the ``system_heap`` object fields."""
    layout = KernelLayout(structs={"struct rt_slab": StructLayout("struct rt_slab")})
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: _AddrHandle(0x5000) if name == "system_heap" else None,
    )
    monkeypatch.setattr(
        detail,
        "read_field_at",
        lambda _addr, _l, field, _w, _e: {
            "heap_start": 0x1000,
            "heap_end": 0x3000,
            "memusage": 0x7000,
        }.get(field),
    )
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: 4096)
    monkeypatch.setattr(
        gdb_bridge,
        "read_bytes",
        lambda addr, _size: (
            b"\x00\x00\x00\x00" if addr < 0x7004 else b"\x01\x00\x00\x00"
        ),
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    walk = detail._walk_slab_pages(layout)

    assert walk is not None
    assert walk.free_blocks == 1
    assert walk.used_blocks == 1
    assert walk.hole_sizes == [4096]


def test_walk_slab_pages_degrades_when_unresolvable(monkeypatch):
    """Missing slab bounds, page size fallback, or no pages yield no walk."""
    layout = KernelLayout()
    monkeypatch.setattr(detail, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(detail, "read_int", lambda _value: None)
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    assert detail._walk_slab_pages(layout) is None

    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: {  # 4.0 globals with a zero-length heap
            "heap_start": 0x1000,
            "heap_end": 0x1000,
            "memusage": 0x6000,
        }.get(name),
    )
    monkeypatch.setattr(detail, "read_int", lambda value: value)
    assert detail._walk_slab_pages(layout) is None


def test_walk_slab_pages_reports_corrupt_on_unreadable_pages(monkeypatch):
    """An unreadable memusage descriptor flags corruption on the walk."""
    layout = KernelLayout()
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: {
            "heap_start": 0x1000,
            "heap_end": 0x3000,
            "memusage": 0x6000,
        }.get(name),
    )
    monkeypatch.setattr(detail, "read_int", lambda value: value)
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: 4096)
    monkeypatch.setattr(
        gdb_bridge,
        "read_bytes",
        lambda addr, _size: b"\x00\x00\x00\x00" if addr < 0x6004 else None,
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))

    walk = detail._walk_slab_pages(layout)

    assert walk is not None
    assert walk.corrupt is True
    assert walk.free_blocks == 1
    assert walk.used_blocks == 0


def test_walk_slab_pages_truncates_beyond_bound(monkeypatch):
    """A huge or corrupt page table stops at the shared traversal bound."""
    layout = KernelLayout()
    monkeypatch.setattr(
        detail,
        "lookup_symbol",
        lambda name: {
            "heap_start": 0x1000,
            "heap_end": 0x5000,
            "memusage": 0x6000,
        }.get(name),
    )
    monkeypatch.setattr(detail, "read_int", lambda value: value)
    monkeypatch.setattr(detail, "read_macro_int", lambda _name: 4096)
    monkeypatch.setattr(
        gdb_bridge, "read_bytes", lambda _addr, _size: b"\x01\x00\x00\x00"
    )
    monkeypatch.setattr(detail, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(detail, "GDR_MAX_TRAVERSAL_COUNT", 2)

    walk = detail._walk_slab_pages(layout)

    assert walk is not None
    assert walk.truncated is True
    assert walk.used_blocks == 2
    assert walk.free_blocks == 0


def _thread_layout() -> KernelLayout:
    layout = KernelLayout()
    layout.structs["struct rt_thread"] = StructLayout(
        "struct rt_thread",
        fields={
            name: StructField(name, (name,))
            for name in (
                "name",
                "type",
                "sp",
                "stack_addr",
                "stack_size",
                "current_priority",
            )
        },
    )
    return layout


def _adapter() -> RtThreadAdapter:
    return RtThreadAdapter(_thread_layout(), heap_type="none")


def test_verdict_statuses_keep_only_checks_and_normalize():
    pairs = [
        ("Name", "work_sem"),
        ("Value", "3"),
        ("OffsetCheck", "ok"),
        ("SlotCheck", "fail: slot unreadable"),
        ("FreeCountCheck", "walked 4, cached 5"),
        ("AlignmentCheck", "N/A"),
    ]
    assert checks_module._verdict_statuses(pairs) == [
        ("OffsetCheck", "ok"),
        ("SlotCheck", "fail: slot unreadable"),
        ("FreeCountCheck", "fail: walked 4, cached 5"),
        ("AlignmentCheck", "skipped: N/A"),
    ]


def test_name_uniqueness_flags_truncated_collisions():
    unique = checks_module._name_uniqueness({0x1000: "a", 0x2000: "b"}, 0x1000, "a")
    assert unique == ("NameUnique", "ok")
    assert checks_module._name_uniqueness({}, 0x1000, "") is None
    collision = checks_module._name_uniqueness(
        {0x1000: "dup", 0x2000: "dup"}, 0x1000, "dup"
    )
    assert collision is not None
    assert collision[0] == "NameUnique"
    assert collision[1].startswith("fail: 2 objects share name 'dup'")
    assert "0x1000" in collision[1] and "0x2000" in collision[1]


def test_thread_checks_cover_sp_bounds_and_priority(monkeypatch):
    layout = _thread_layout()
    fields = {
        "sp": 0x1500,
        "stack_addr": 0x1000,
        "stack_size": 0x1000,
        "current_priority": 5,
    }
    monkeypatch.setattr(
        diagnostics, "read_field", lambda _v, _l, name: fields.get(name)
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)
    monkeypatch.setattr(diagnostics, "read_macro_int", lambda _name: 32)

    assert diagnostics.thread_checks(object(), layout) == [
        ("SpBounds", "ok"),
        ("PriorityRange", "ok"),
    ]

    fields["sp"] = 0x5000
    assert diagnostics.thread_checks(object(), layout)[0][1].startswith("fail:")

    fields["sp"] = 0x1500
    fields["current_priority"] = 40
    assert diagnostics.thread_checks(object(), layout)[1][1].startswith("fail:")

    monkeypatch.setattr(diagnostics, "read_macro_int", lambda _name: None)
    assert diagnostics.thread_checks(object(), layout)[1][1].startswith("skipped:")


def test_object_identity_checks_type_and_lifetime(monkeypatch):
    layout = _thread_layout()
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x01)
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)

    assert diagnostics.object_identity_checks(
        object(), layout, "struct rt_thread", 1
    ) == [("ObjectType", "ok"), ("Lifetime", "ok: dynamic object")]

    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x81)
    assert diagnostics.object_identity_checks(object(), layout, "struct rt_thread", 1)[
        1
    ] == ("Lifetime", "ok: static object; confirm it outlives its scope")

    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x02)
    assert diagnostics.object_identity_checks(
        object(), layout, "struct rt_thread", 1
    ) == [("ObjectType", "fail: type byte 0x2, expected class 0x1")]

    assert diagnostics.object_identity_checks(
        object(), KernelLayout(), "struct rt_thread", 1
    ) == [("ObjectType", "skipped: type field not in debug info")]


def test_timer_checks_flag_against_list_membership(monkeypatch):
    layout = KernelLayout()
    layout.structs["struct rt_timer"] = StructLayout(
        "struct rt_timer", fields={"flag": StructField("flag", ("flag",))}
    )
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x1)
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)

    assert diagnostics.timer_checks(object(), layout, True) == [
        ("ListMembership", "ok")
    ]
    assert diagnostics.timer_checks(object(), layout, False)[0][1].startswith("fail:")
    assert diagnostics.timer_checks(object(), layout, None)[0][1].startswith("skipped:")


def test_render_check_needs_an_rtthread_adapter(monkeypatch):
    warnings: list[str] = []
    monkeypatch.setattr(checks_module, "active", lambda: None)
    monkeypatch.setattr(checks_module, "warn", warnings.append)

    checks_module.render_check("system", None)

    assert warnings == ["run `gdr init rtthread <version>` first"]


def test_render_check_system_reports_passes_and_skips(monkeypatch):
    adapter = _adapter()
    captured: list[tuple[list[list[str]], list[str]]] = []
    monkeypatch.setattr(checks_module, "active", lambda: adapter)
    monkeypatch.setattr(checks_module, "info", lambda _message: None)
    monkeypatch.setattr(
        checks_module,
        "print_table",
        lambda rows, headers: captured.append((rows, headers)),
    )
    monkeypatch.setattr(
        diagnostics, "system_checks", lambda _layout: [("Tick", "ok: 100")]
    )

    checks_module.render_check("system", None)

    assert captured[0][1] == ["Object", "Check", "Verdict", "Evidence"]
    assert captured[0][0] == [["system", "Tick", "ok", "100"]]


def test_render_check_thread_reports_thread_checks(monkeypatch):
    adapter = _adapter()
    captured: list[tuple[list[list[str]], list[str]]] = []
    value = object()
    monkeypatch.setattr(checks_module, "active", lambda: adapter)
    monkeypatch.setattr(checks_module, "info", lambda _message: None)
    monkeypatch.setattr(
        checks_module,
        "print_table",
        lambda rows, headers: captured.append((rows, headers)),
    )
    monkeypatch.setattr(checks_module, "iter_threads", lambda _layout: iter([value]))
    monkeypatch.setattr(
        checks_module, "_thread_names", lambda _layout: [(value, "worker")]
    )
    monkeypatch.setattr(checks_module, "value_address", lambda _value: 0x1000)
    monkeypatch.setattr(
        diagnostics, "thread_checks", lambda _value, _layout: [("SpBounds", "ok")]
    )
    monkeypatch.setattr(
        diagnostics,
        "object_identity_checks",
        lambda _v, _l, _s, _c: [("ObjectType", "ok")],
    )

    checks_module.render_check("thread", None)

    assert captured[0][0][0][:3] == ["worker@0x1000", "SpBounds", "ok"]


def test_render_check_heap_reuses_adapter_findings(monkeypatch):
    adapter = _adapter()
    captured: list[tuple[list[list[str]], list[str]]] = []
    monkeypatch.setattr(checks_module, "active", lambda: adapter)
    monkeypatch.setattr(checks_module, "info", lambda _message: None)
    monkeypatch.setattr(
        checks_module,
        "print_table",
        lambda rows, headers: captured.append((rows, headers)),
    )
    monkeypatch.setattr(
        adapter,
        "_heap_findings",
        lambda _info: [CheckFinding("HeapChain", "fail", "corrupt", "system")],
    )

    checks_module.render_check("heap", None)

    assert captured[0][0] == [["heap", "HeapChain", "fail", "corrupt"]]


def test_check_command_reaches_the_renderer(monkeypatch):
    calls = []
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *args: calls.append(args)
    )

    commands._RUNTIME.invoke("check thread worker")

    assert calls == [("thread", "worker")]


def test_check_help_topic_documents_usage(capsys):
    commands._RUNTIME.invoke("help check")
    output = capsys.readouterr().out
    assert "rtt check [all|system|heap|thread|" in output


def test_render_check_thread_accepts_symbol_and_warns_on_duplicate_name(monkeypatch):
    adapter = _adapter()
    captured: list[tuple[list[list[str]], list[str]]] = []
    warnings: list[str] = []
    t1, t2 = object(), object()
    addrs = {id(t1): 0x1000, id(t2): 0x2000}
    monkeypatch.setattr(checks_module, "active", lambda: adapter)
    monkeypatch.setattr(checks_module, "info", lambda _message: None)
    monkeypatch.setattr(checks_module, "warn", warnings.append)
    monkeypatch.setattr(
        checks_module,
        "print_table",
        lambda rows, headers: captured.append((rows, headers)),
    )
    monkeypatch.setattr(checks_module, "iter_threads", lambda _l: [t1, t2])
    monkeypatch.setattr(
        checks_module, "_thread_names", lambda _l: [(t1, "worker"), (t2, "worker")]
    )
    monkeypatch.setattr(checks_module, "value_address", lambda v: addrs[id(v)])
    monkeypatch.setattr(
        checks_module,
        "_symbol_object_addresses",
        lambda name: [0x2000] if name == "g_worker2" else [],
    )
    monkeypatch.setattr(
        checks_module, "thread_checks", lambda _v, _l: [("SpBounds", "ok")]
    )
    monkeypatch.setattr(
        checks_module,
        "object_identity_checks",
        lambda _v, _l, _s, _c: [("ObjectType", "ok")],
    )

    checks_module.render_check("thread", "worker")
    assert not captured
    assert len(warnings) == 1 and "ambiguous thread name 'worker'" in warnings[0]

    checks_module.render_check("thread", "g_worker2")
    assert captured[0][0][0][:3] == ["worker@0x2000", "SpBounds", "ok"]


def test_walk_linked_addresses_stops_on_a_cycle(monkeypatch):
    """A closed pointer loop is reported once per node, never spun on."""
    links = {0x1000: 0x2000, 0x2000: 0x1000}
    monkeypatch.setattr(
        diagnostics,
        "read_uint_at",
        lambda address, _size, endian=None: (
            links.get(address) if endian == "little" else None
        ),
    )

    assert diagnostics.walk_linked_addresses(0x1000, 4, "little", 8) == [0x1000, 0x2000]


class _FakeGdb:
    """GDB exception types used by the guarded transcript reads."""

    class error(Exception):
        pass

    class MemoryError(Exception):
        pass


def test_walk_small_mem_41_requires_both_small_mem_layouts(monkeypatch):
    """The 4.1 route needs the pool object and its item header described."""
    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: _AddrHandle(0x5000) if name == "system_heap" else None,
    )

    assert diagnostics._walk_small_mem(KernelLayout()) is None

    object_only = KernelLayout(
        structs={"struct rt_small_mem": StructLayout("struct rt_small_mem")}
    )
    assert diagnostics._walk_small_mem(object_only) is None


def test_walk_small_mem_41_degrades_on_an_unreadable_handle(monkeypatch):
    monkeypatch.setattr(diagnostics, "gdb", _FakeGdb)
    """A ``system_heap`` whose address cannot be read bounds no arena."""

    class _UnreadableHandle:
        def __int__(self):
            raise TypeError("no address")

    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: _UnreadableHandle() if name == "system_heap" else None,
    )
    layout = KernelLayout(
        structs={
            "struct rt_small_mem": StructLayout("struct rt_small_mem"),
            "struct rt_small_mem_item": StructLayout("struct rt_small_mem_item"),
        }
    )

    assert diagnostics._walk_small_mem(layout) is None


def test_walk_memheap_requires_the_heap_and_item_layouts(monkeypatch):
    """A heap object without its struct descriptions has no block list."""
    heap = object()
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )

    assert diagnostics._walk_memheap(KernelLayout()) is None

    heap_only = KernelLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={"block_list": StructField("block_list", ("block_list",))},
            )
        }
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda _value: 0x9000)

    assert diagnostics._walk_memheap(heap_only) is None


def test_walk_memheap_requires_a_known_item_header_size(monkeypatch):
    """An unmeasurable item header leaves the block sizes unknown."""
    heap = object()
    layout = KernelLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={"block_list": StructField("block_list", ("block_list",))},
            ),
            "struct rt_memheap_item": StructLayout("struct rt_memheap_item"),
        }
    )
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda _value: 0x9000)
    monkeypatch.setattr(diagnostics, "_header_size", lambda _name: None)

    assert diagnostics._walk_memheap(layout) is None


def test_walk_memheap_truncates_at_the_traversal_bound(monkeypatch):
    """A chain longer than the bound stops early and reports truncation."""
    heap = object()
    layout = KernelLayout(
        structs={
            "struct rt_memheap": StructLayout(
                "struct rt_memheap",
                fields={"block_list": StructField("block_list", ("block_list",))},
            ),
            "struct rt_memheap_item": StructLayout("struct rt_memheap_item"),
        }
    )
    monkeypatch.setattr(
        diagnostics, "lookup_symbol", lambda name: heap if name == "_heap" else None
    )
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x9000)
    monkeypatch.setattr(diagnostics, "read_int", lambda _value: 0x9000)
    monkeypatch.setattr(diagnostics, "_header_size", lambda _name: 16)
    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(diagnostics, "GDR_MAX_TRAVERSAL_COUNT", 1)
    monkeypatch.setattr(
        diagnostics,
        "read_field_at",
        lambda addr, _layout, field, _width, _endian: (
            {
                "magic": diagnostics.MEMHEAP_MAGIC | 0x1,
                "next": 0x9100,
            }.get(field)
            if addr == 0x9000
            else None
        ),
    )

    walk = diagnostics._walk_memheap(layout)

    assert walk is not None
    assert walk.truncated is True
    assert walk.used_blocks == 1


def test_walk_slab_pages_41_requires_the_slab_layout(monkeypatch):
    """The 4.1 slab route needs ``struct rt_slab`` to locate its page table."""
    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: _AddrHandle(0x5000) if name == "system_heap" else None,
    )

    assert diagnostics._walk_slab_pages(KernelLayout()) is None


def test_walk_slab_pages_41_degrades_on_an_unreadable_handle(monkeypatch):
    monkeypatch.setattr(diagnostics, "gdb", _FakeGdb)
    """A ``system_heap`` whose address cannot be read bounds no slab."""

    class _UnreadableHandle:
        def __int__(self):
            raise TypeError("no address")

    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: _UnreadableHandle() if name == "system_heap" else None,
    )
    layout = KernelLayout(structs={"struct rt_slab": StructLayout("struct rt_slab")})

    assert diagnostics._walk_slab_pages(layout) is None


def test_walk_slab_pages_needs_at_least_one_page(monkeypatch):
    """An arena smaller than one page has no page table to summarise."""
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: {
            "heap_start": 0x1000,
            "heap_end": 0x1001,
            "memusage": 0x6000,
        }.get(name),
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)
    monkeypatch.setattr(diagnostics, "read_macro_int", lambda _name: 4096)
    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))

    assert diagnostics._walk_slab_pages(KernelLayout()) is None


def test_walk_slab_pages_reports_none_when_no_page_is_classified(monkeypatch):
    """An unreadable first descriptor leaves nothing to count."""
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: {
            "heap_start": 0x1000,
            "heap_end": 0x2000,
            "memusage": 0x6000,
        }.get(name),
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)
    monkeypatch.setattr(diagnostics, "read_macro_int", lambda _name: 4096)
    monkeypatch.setattr(diagnostics, "read_uint_at", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))

    assert diagnostics._walk_slab_pages(KernelLayout()) is None


def test_object_identity_checks_skip_an_unknown_expected_code(monkeypatch):
    """Without a probed class code the type byte cannot be checked."""
    layout = _thread_layout()
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x01)

    assert diagnostics.object_identity_checks(
        object(), layout, "struct rt_thread", None
    ) == [("ObjectType", "skipped: object type code unknown")]


def test_object_identity_checks_skip_an_unreadable_type_byte(monkeypatch):
    """An unreadable type byte is skipped, not reported as a mismatch."""
    layout = _thread_layout()
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: None)
    monkeypatch.setattr(diagnostics, "read_int", lambda _value: None)

    assert diagnostics.object_identity_checks(
        object(), layout, "struct rt_thread", 1
    ) == [("ObjectType", "skipped: type byte unreadable")]


def test_thread_checks_skip_without_the_thread_layout():
    """A layout without ``struct rt_thread`` yields a skipped row."""
    assert diagnostics.thread_checks(object(), KernelLayout()) == [
        ("ThreadFields", "skipped: struct rt_thread not in debug info")
    ]


def test_thread_checks_skip_unreadable_stack_geometry(monkeypatch):
    """Unreadable sp or stack bounds skip the bounds verdict."""
    geometry = {"sp": 0x1500, "stack_addr": 0x1000, "current_priority": 5}
    monkeypatch.setattr(
        diagnostics, "read_field", lambda _v, _l, name: geometry.get(name)
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)
    monkeypatch.setattr(diagnostics, "read_macro_int", lambda _name: 32)

    assert diagnostics.thread_checks(object(), _thread_layout()) == [
        ("SpBounds", "skipped: sp/stack geometry unreadable"),
        ("PriorityRange", "ok"),
    ]


def test_thread_checks_skip_an_unreadable_priority(monkeypatch):
    """An unreadable priority skips the range verdict instead of guessing."""
    monkeypatch.setattr(
        diagnostics,
        "read_field",
        lambda _v, _l, name: None if name == "current_priority" else 0x1500,
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)
    monkeypatch.setattr(diagnostics, "read_macro_int", lambda _name: 32)

    assert diagnostics.thread_checks(object(), _thread_layout()) == [
        ("SpBounds", "ok"),
        ("PriorityRange", "skipped: priority unreadable"),
    ]


def test_timer_checks_skip_without_the_timer_layout():
    """A layout without ``struct rt_timer`` yields a skipped row."""
    assert diagnostics.timer_checks(object(), KernelLayout(), True) == [
        ("TimerFields", "skipped: struct rt_timer not in debug info")
    ]


def test_timer_checks_skip_an_unreadable_flag(monkeypatch):
    """An unreadable flag cannot prove list membership either way."""
    layout = KernelLayout(structs={"struct rt_timer": StructLayout("struct rt_timer")})
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: None)
    monkeypatch.setattr(diagnostics, "read_int", lambda _value: None)

    assert diagnostics.timer_checks(object(), layout, True) == [
        ("ListMembership", "skipped: timer flag unreadable")
    ]


def test_system_checks_report_a_missing_current_thread(monkeypatch):
    """A pre-scheduler halt reports no current thread, not a fake pass."""
    monkeypatch.setattr(diagnostics, "get_current_thread", lambda: None)
    monkeypatch.setattr(diagnostics, "get_tick", lambda: 0)
    monkeypatch.setattr(diagnostics, "iter_objects", lambda *_args: iter(()))

    results = dict(diagnostics.system_checks(KernelLayout()))

    assert results["CurrentThread"].startswith("fail: no current thread")
    assert results["Tick"] == "ok: 0"
    assert results["RegistryTypes"].startswith("skipped:")


def test_system_checks_confirm_the_current_thread_is_registered(monkeypatch):
    """The current pointer is checked against the registry, not trusted."""
    current, registered_only = _AddrHandle(0x1000), _AddrHandle(0x2000)
    layout = KernelLayout(
        structs={
            "struct rt_thread": StructLayout(
                "struct rt_thread",
                fields={"name": StructField("name", ("name",))},
            )
        }
    )
    monkeypatch.setattr(diagnostics, "get_current_thread", lambda: current)
    monkeypatch.setattr(diagnostics, "get_tick", lambda: 100)
    monkeypatch.setattr(
        diagnostics, "iter_threads", lambda _layout: iter([current, registered_only])
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda value: value._address)
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: "worker")
    monkeypatch.setattr(diagnostics, "read_cstring", lambda value: value)
    monkeypatch.setattr(diagnostics, "iter_objects", lambda *_args: iter(()))

    results = dict(diagnostics.system_checks(layout))

    assert results["CurrentThread"] == "ok: worker@0x1000"
    assert results["Tick"] == "ok: 100"

    monkeypatch.setattr(diagnostics, "get_current_thread", lambda: _AddrHandle(0x3000))

    assert dict(diagnostics.system_checks(layout))["CurrentThread"].startswith(
        "fail: current thread 0x3000 not in the registry"
    )


def test_system_checks_report_an_unreadable_tick(monkeypatch):
    """A stripped or pre-kernel tick symbol is reported as skipped."""
    monkeypatch.setattr(diagnostics, "get_current_thread", lambda: None)
    monkeypatch.setattr(diagnostics, "get_tick", lambda: None)
    monkeypatch.setattr(diagnostics, "iter_objects", lambda *_args: iter(()))

    assert dict(diagnostics.system_checks(KernelLayout()))["Tick"].startswith(
        "skipped: rt_tick unreadable"
    )


def _object_type(code: int, struct_name: str, name: str):
    from core.layout import ObjectTypeInfo

    return ObjectTypeInfo(
        type_code=code,
        struct_name=struct_name,
        list_path=("parent", "list"),
        next_path=("next",),
        name=name,
    )


def test_registry_type_checks_the_type_byte_of_every_object(monkeypatch):
    """A type byte that disagrees with its container is a hard failure."""
    layout = KernelLayout(
        object_types={4: _object_type(4, "struct rt_semaphore", "semaphore")},
        structs={
            "struct rt_semaphore": StructLayout(
                "struct rt_semaphore",
                fields={"type": StructField("type", ("type",))},
            )
        },
    )
    value = _AddrHandle(0x1000)
    monkeypatch.setattr(diagnostics, "iter_objects", lambda *_args: iter([value]))
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x09)
    monkeypatch.setattr(diagnostics, "read_int", lambda raw: raw)
    monkeypatch.setattr(diagnostics, "value_address", lambda v: v._address)

    assert diagnostics._registry_type_checks(layout) == [
        ("RegistryTypes", "fail: semaphore 0x1000 has type byte 0x9")
    ]

    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0x04)

    assert diagnostics._registry_type_checks(layout) == [
        ("RegistryTypes", "ok: 1 objects")
    ]


def test_registry_type_checks_skip_unreadable_types(monkeypatch):
    """An unreadable type byte and a missing struct layout both count as no data."""
    layout = KernelLayout(
        object_types={
            4: _object_type(4, "struct rt_semaphore", "semaphore"),
            5: _object_type(5, "struct rt_mutex", "mutex"),
        },
        structs={
            "struct rt_semaphore": StructLayout(
                "struct rt_semaphore",
                fields={"type": StructField("type", ("type",))},
            )
        },
    )
    monkeypatch.setattr(
        diagnostics,
        "iter_objects",
        lambda code, _l: iter([_AddrHandle(0x1000)]) if code else iter(()),
    )
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: None)
    monkeypatch.setattr(diagnostics, "read_int", lambda _raw: None)

    assert diagnostics._registry_type_checks(layout) == [
        ("RegistryTypes", "ok: 1 objects")
    ]

    monkeypatch.setattr(diagnostics, "iter_objects", lambda *_args: iter(()))

    assert diagnostics._registry_type_checks(layout) == [
        ("RegistryTypes", "skipped: object registry unreadable (no objects)")
    ]


def test_timer_checks_flag_a_linked_but_deactivated_timer(monkeypatch):
    """A timer still on an active list after stopping is a real defect."""
    layout = KernelLayout(structs={"struct rt_timer": StructLayout("struct rt_timer")})
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: 0)
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)

    assert diagnostics.timer_checks(object(), layout, False) == [
        ("ListMembership", "ok")
    ]
    assert diagnostics.timer_checks(object(), layout, True) == [
        ("ListMembership", "fail: deactivated but still linked")
    ]


def test_registry_type_checks_skip_a_disabled_object_type(monkeypatch):
    """A type the kernel does not compile contributes no objects."""
    layout = KernelLayout(
        object_types={4: _object_type(4, "struct rt_semaphore", "semaphore")},
        structs={
            "struct rt_semaphore": StructLayout(
                "struct rt_semaphore",
                fields={"type": StructField("type", ("type",))},
            )
        },
    )
    layout.object_types[4].enabled = False
    monkeypatch.setattr(
        diagnostics,
        "iter_objects",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert diagnostics._registry_type_checks(layout) == [
        ("RegistryTypes", "skipped: object registry unreadable (no objects)")
    ]


def _timer_scope_adapter(**layout_kwargs) -> RtThreadAdapter:
    layout = KernelLayout(
        object_codes={"timer": 9},
        structs={"struct rt_timer": StructLayout("struct rt_timer")},
        **layout_kwargs,
    )
    return RtThreadAdapter(layout, heap_type="none")


def _capture_check(monkeypatch, adapter, *, warnings=None):
    captured: list[tuple[list[list[str]], list[str]]] = []
    infos: list[str] = []
    sink = warnings if warnings is not None else []
    monkeypatch.setattr(checks_module, "active", lambda: adapter)
    monkeypatch.setattr(checks_module, "info", infos.append)
    monkeypatch.setattr(checks_module, "warn", sink.append)
    monkeypatch.setattr(
        checks_module,
        "print_table",
        lambda rows, headers: captured.append((rows, headers)),
    )
    return captured, infos


def test_render_check_timer_reports_each_timer_with_its_checks(monkeypatch):
    """Timer checks run against both evidence sources for every timer."""
    import rtthread.adapter as adapter_module

    adapter = _timer_scope_adapter()
    active, unproven = _AddrHandle(0x1000), _AddrHandle(0x2000)
    captured, infos = _capture_check(monkeypatch, adapter)
    monkeypatch.setattr(
        checks_module, "active_timer_addresses", lambda _layout: {0x1000}
    )
    monkeypatch.setattr(
        checks_module, "iter_objects", lambda _code, _layout: iter([active])
    )
    monkeypatch.setattr(
        checks_module, "iter_timers", lambda _layout: iter([active, unproven])
    )
    monkeypatch.setattr(checks_module, "value_address", lambda value: value._address)
    monkeypatch.setattr(
        adapter_module,
        "value_to_timer",
        lambda value, _layout: Timer(name=f"t{value._address:x}"),
    )
    seen_membership: list[bool | None] = []
    monkeypatch.setattr(
        checks_module,
        "timer_checks",
        lambda _v, _l, in_active_list: (
            seen_membership.append(in_active_list) or [("ListMembership", "ok")]
        ),
    )
    monkeypatch.setattr(
        checks_module,
        "object_identity_checks",
        lambda _v, _l, _s, _c: [("ObjectType", "ok")],
    )
    monkeypatch.setattr(
        checks_module,
        "_name_uniqueness",
        lambda _names, address, _name: (
            ("NameUnique", "ok") if address == 0x1000 else None
        ),
    )

    checks_module.render_check("timer", None)

    assert seen_membership == [True, None]
    assert [row[0] for row in captured[0][0]] == [
        "t1000@0x1000",
        "t1000@0x1000",
        "t1000@0x1000",
        "t2000@0x2000",
        "t2000@0x2000",
    ]
    assert [row[1] for row in captured[0][0]] == [
        "ListMembership",
        "ObjectType",
        "NameUnique",
        "ListMembership",
        "ObjectType",
    ]
    assert infos and infos[0].startswith("check inspects one halted snapshot")


def test_render_check_timer_honors_a_named_target(monkeypatch):
    """A named timer target narrows the rows to the resolved timer."""
    import rtthread.adapter as adapter_module

    adapter = _timer_scope_adapter()
    wanted = _AddrHandle(0x1000)
    captured, _infos = _capture_check(monkeypatch, adapter)
    monkeypatch.setattr(
        checks_module, "active_timer_addresses", lambda _layout: {0x1000}
    )
    monkeypatch.setattr(
        checks_module, "iter_objects", lambda _code, _layout: iter([wanted])
    )
    monkeypatch.setattr(checks_module, "iter_timers", lambda _layout: iter([wanted]))
    monkeypatch.setattr(checks_module, "value_address", lambda value: value._address)
    monkeypatch.setattr(
        adapter_module,
        "value_to_timer",
        lambda _value, _layout: Timer(name="heartbeat"),
    )
    monkeypatch.setattr(
        checks_module,
        "resolve_object_ref",
        lambda *_args, **_kwargs: ObjectResolution("found", wanted),
    )
    monkeypatch.setattr(
        checks_module,
        "timer_checks",
        lambda _v, _l, _a: [("ListMembership", "ok")],
    )
    monkeypatch.setattr(
        checks_module,
        "object_identity_checks",
        lambda _v, _l, _s, _c: [("ObjectType", "ok")],
    )

    checks_module.render_check("timer", "heartbeat")

    assert [row[0] for row in captured[0][0]] == ["heartbeat@0x1000"] * 3


def test_render_check_timer_warns_on_an_ambiguous_target(monkeypatch):
    """Two timers with the same name are reported instead of silently split."""
    adapter = _timer_scope_adapter()
    warnings: list[str] = []
    captured, _infos = _capture_check(monkeypatch, adapter, warnings=warnings)
    monkeypatch.setattr(checks_module, "active_timer_addresses", lambda _layout: set())
    monkeypatch.setattr(checks_module, "iter_objects", lambda _code, _layout: iter(()))
    monkeypatch.setattr(
        checks_module,
        "iter_timers",
        lambda _layout: iter([_AddrHandle(0x1000), _AddrHandle(0x2000)]),
    )
    monkeypatch.setattr(checks_module, "value_address", lambda value: value._address)
    monkeypatch.setattr(
        checks_module,
        "resolve_object_ref",
        lambda *_args, **_kwargs: ObjectResolution(
            "ambiguous", message="ambiguous timer name 'tick'"
        ),
    )

    checks_module.render_check("timer", "tick")

    assert captured == []
    assert warnings == ["ambiguous timer name 'tick'"]


def test_render_check_ipc_scope_reports_every_object(monkeypatch):
    """An IPC scope renders the verdict rows of each object's detail pairs."""
    adapter = RtThreadAdapter(
        KernelLayout(
            object_codes={"semaphore": 2},
            structs={
                "struct rt_semaphore": StructLayout(
                    "struct rt_semaphore",
                    fields={"name": StructField("name", ("name",))},
                )
            },
        ),
        heap_type="none",
    )
    value = _AddrHandle(0x1000)
    captured, _infos = _capture_check(monkeypatch, adapter)
    monkeypatch.setattr(
        checks_module, "iter_objects", lambda _code, _layout: iter([value])
    )
    monkeypatch.setattr(checks_module, "value_address", lambda v: v._address)
    monkeypatch.setattr(checks_module, "read_field", lambda _v, _l, _f: value)
    monkeypatch.setattr(checks_module, "read_cstring", lambda _value: "work")
    monkeypatch.setattr(
        adapter,
        "_detail_pairs_for",
        lambda _scope, _value: [("Value", "3"), ("OffsetCheck", "ok")],
    )
    monkeypatch.setattr(
        checks_module,
        "object_identity_checks",
        lambda _v, _l, _s, _c: [("ObjectType", "ok")],
    )

    checks_module.render_check("semaphore", None)

    assert [row[1] for row in captured[0][0]] == [
        "OffsetCheck",
        "ObjectType",
        "NameUnique",
    ]
    assert {row[0] for row in captured[0][0]} == {"work@0x1000"}


def test_render_check_ipc_scope_honors_a_named_target(monkeypatch):
    """A named IPC target narrows the rows to the resolved object."""
    adapter = RtThreadAdapter(
        KernelLayout(
            object_codes={"semaphore": 2},
            structs={"struct rt_semaphore": StructLayout("struct rt_semaphore")},
        ),
        heap_type="none",
    )
    wanted = _AddrHandle(0x1000)
    captured, _infos = _capture_check(monkeypatch, adapter)
    monkeypatch.setattr(
        checks_module, "iter_objects", lambda _code, _layout: iter([wanted])
    )
    monkeypatch.setattr(checks_module, "value_address", lambda v: v._address)
    monkeypatch.setattr(
        checks_module,
        "resolve_object_ref",
        lambda *_args, **_kwargs: ObjectResolution("found", wanted),
    )
    monkeypatch.setattr(adapter, "_detail_pairs_for", lambda _scope, _value: [])
    monkeypatch.setattr(
        checks_module,
        "object_identity_checks",
        lambda _v, _l, _s, _c: [("ObjectType", "ok")],
    )

    checks_module.render_check("semaphore", "work")

    assert [row[0] for row in captured[0][0]] == ["-@0x1000"]


def test_render_check_ipc_scope_warns_on_an_ambiguous_target(monkeypatch):
    """An ambiguous IPC reference stops the render with its own message."""
    adapter = RtThreadAdapter(
        KernelLayout(
            object_codes={"semaphore": 2},
            structs={"struct rt_semaphore": StructLayout("struct rt_semaphore")},
        ),
        heap_type="none",
    )
    warnings: list[str] = []
    captured, _infos = _capture_check(monkeypatch, adapter, warnings=warnings)
    monkeypatch.setattr(
        checks_module,
        "iter_objects",
        lambda _code, _layout: iter([_AddrHandle(0x1000), _AddrHandle(0x2000)]),
    )
    monkeypatch.setattr(checks_module, "value_address", lambda v: v._address)
    monkeypatch.setattr(
        checks_module,
        "resolve_object_ref",
        lambda *_args, **_kwargs: ObjectResolution("ambiguous"),
    )

    checks_module.render_check("semaphore", "work")

    assert captured == []
    assert warnings == ["ambiguous semaphore reference 'work'"]


def test_render_check_rejects_an_unknown_object_kind(monkeypatch):
    """A supported IPC kind the layout cannot resolve is reported, not guessed."""
    adapter = RtThreadAdapter(KernelLayout(), heap_type="none")
    warnings: list[str] = []
    _captured, infos = _capture_check(monkeypatch, adapter, warnings=warnings)
    monkeypatch.setattr(layout_module, "resolve_object_type_code", lambda *_a: None)

    checks_module.render_check("semaphore", None)

    assert warnings == ["object kind 'semaphore' is not reliably enumerable"]
    assert infos == []


def test_render_check_reports_an_empty_match_set(monkeypatch):
    """No matching objects is reported instead of an empty table."""
    adapter = RtThreadAdapter(
        KernelLayout(
            object_codes={"semaphore": 2},
            structs={"struct rt_semaphore": StructLayout("struct rt_semaphore")},
        ),
        heap_type="none",
    )
    captured, infos = _capture_check(monkeypatch, adapter)
    monkeypatch.setattr(checks_module, "iter_objects", lambda _code, _layout: iter(()))

    checks_module.render_check("semaphore", None)

    assert captured == []
    assert infos == ["no semaphore objects matched None"]


def test_walk_linked_addresses_stops_on_an_absent_head(monkeypatch):
    """A null or absent head is an empty walk, not an error."""
    monkeypatch.setattr(
        diagnostics,
        "read_uint_at",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert diagnostics.walk_linked_addresses(None, 4, "little", 4) == []
    assert diagnostics.walk_linked_addresses(0, 4, "little", 4) == []


def test_thread_names_requires_the_thread_struct_layout():
    """Without ``struct rt_thread`` there are no names to pair."""
    assert diagnostics._thread_names(KernelLayout()) == []


def test_thread_names_pairs_the_registry_values_with_their_names(monkeypatch):
    """Thread names are read once per registry value, in registry order."""
    values = [_AddrHandle(0x1000), _AddrHandle(0x2000)]
    monkeypatch.setattr(diagnostics, "iter_threads", lambda _layout: iter(values))
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _l, _f: "worker")
    monkeypatch.setattr(diagnostics, "read_cstring", lambda name: name)

    assert diagnostics._thread_names(_thread_layout()) == [
        (values[0], "worker"),
        (values[1], "worker"),
    ]


def test_heap_accounting_skips_when_snapshot_counters_are_absent():
    """Exact walk bytes without snapshot counters cannot be cross-checked."""
    walk = checks_module.HeapWalk(
        used_blocks=1,
        free_blocks=0,
        hole_sizes=[],
        used_bytes=64,
        total_bytes=256,
    )

    finding = diagnostics.heap_accounting_finding(
        checks_module.HeapInfo(algorithm="small_mem", walk=walk)
    )

    assert finding.verdict == "skipped"
    assert finding.detail == "snapshot counters unavailable"


def test_verdict_statuses_normalizes_consistency_and_free_count():
    """Named check verdicts retain severity without prose in the Verdict column."""
    assert detail._verdict_statuses(
        [
            ("Consistency", "ok (entry=1)"),
            ("Consistency", "mismatch: entry 2 != active nodes 1"),
            ("Consistency", "N/A (list pointers unavailable)"),
            ("FreeCountCheck", "ok (4)"),
            ("FreeCountCheck", "listed 3 != cached 4"),
            ("Entry", "4"),
        ]
    ) == [
        ("Consistency", "ok"),
        ("Consistency", "fail: mismatch: entry 2 != active nodes 1"),
        ("Consistency", "skipped: N/A (list pointers unavailable)"),
        ("FreeCountCheck", "ok"),
        ("FreeCountCheck", "fail: listed 3 != cached 4"),
    ]


def _check_layout(*enabled: str) -> KernelLayout:
    object_types = {}
    object_codes = {}
    kinds = ("semaphore", "mutex", "event", "mailbox", "msgqueue", "mempool")
    for code, kind in enumerate(kinds, 1):
        object_codes[kind] = code
        object_types[code] = _object_type(code, detail._IPC_STRUCTS[kind], kind)
        object_types[code].enabled = kind in enabled
    return KernelLayout(
        object_codes=object_codes,
        object_types=object_types,
        structs={name: StructLayout(name) for name in detail._IPC_STRUCTS.values()},
    )


def test_collect_check_all_orders_enabled_stages_and_reports_progress(monkeypatch):
    """The full sweep follows scope order and omits disabled or empty IPC."""
    adapter = RtThreadAdapter(
        _check_layout("mailbox", "msgqueue", "mempool"), heap_type="none"
    )
    visits: list[str] = []
    progress: list[tuple[int, int, str]] = []
    monkeypatch.setattr(
        detail, "system_checks", lambda _l: visits.append("system") or [("Tick", "ok")]
    )
    monkeypatch.setattr(adapter, "heap_info", lambda: visits.append("heap"))
    monkeypatch.setattr(
        detail, "_thread_findings", lambda *_a: (visits.append("thread") or [], [])
    )
    monkeypatch.setattr(
        detail, "_timer_findings", lambda *_a: (visits.append("timer") or [], [])
    )

    def ipc(_selected, scope, _target):
        visits.append(scope)
        return [], [], True

    monkeypatch.setattr(detail, "_ipc_findings", ipc)
    report = detail.collect_check_report(
        adapter,
        " ALL ",
        on_progress=lambda *args: progress.append(args),
    )
    assert visits == ["system", "thread", "mailbox", "msgqueue", "mempool", "timer"]
    assert [p[2] for p in progress] == [
        "system",
        "heap",
        "thread",
        "mailbox",
        "messagequeue",
        "mempool",
        "timer",
    ]
    assert all(p[0] == i and p[1] == len(progress) for i, p in enumerate(progress, 1))
    assert report.warnings == [] and report.empty_message is None
    assert [(f.name, f.scope) for f in report.findings] == [
        ("Tick", "system"),
        ("HeapChain", "heap"),
    ]


def test_collect_check_all_isolates_target_access_errors(monkeypatch):
    """One unreadable stage becomes skipped and later stages still execute."""
    adapter = RtThreadAdapter(_check_layout("semaphore"), heap_type="none")
    visited: list[str] = []

    def broken_system(_layout):
        raise TypeError("system unreadable")

    monkeypatch.setattr(detail, "system_checks", broken_system)
    monkeypatch.setattr(adapter, "heap_info", lambda: visited.append("heap"))
    monkeypatch.setattr(
        detail, "_thread_findings", lambda *_a: (visited.append("thread") or [], [])
    )
    monkeypatch.setattr(
        detail, "_timer_findings", lambda *_a: (visited.append("timer") or [], [])
    )
    monkeypatch.setattr(
        detail,
        "_ipc_findings",
        lambda *_a: (visited.append("semaphore") or [], [], True),
    )
    report = detail.collect_check_report(adapter, "all")
    assert report.findings[0] == CheckFinding(
        "SystemChecks", "skipped", "system unreadable", "system"
    )
    assert visited == ["thread", "semaphore", "timer"]


def test_collect_check_rejects_invalid_scopes_and_non_object_targets():
    """Invalid names and targets on non-object scopes raise CheckScopeError."""
    from core.presentation import CheckScopeError

    adapter = RtThreadAdapter(KernelLayout(), heap_type="none")
    for scope, target in (
        ("unknown", None),
        ("all", "x"),
        ("system", "x"),
        ("heap", "x"),
    ):
        with pytest.raises(CheckScopeError):
            detail.collect_check_report(adapter, scope, target)


def test_collect_check_messagequeue_skips_payload_reads(monkeypatch):
    """Queue aliases resolve msgqueue and preserve all three verdict classes."""
    adapter = RtThreadAdapter(_check_layout("msgqueue"), heap_type="none")
    obj = _AddrHandle(0x1000)
    calls = []
    monkeypatch.setattr(detail, "iter_objects", lambda *_a: [obj])
    monkeypatch.setattr(detail, "value_address", lambda value: value._address)
    monkeypatch.setattr(
        detail, "resolve_object_ref", lambda *_a, **_kw: ObjectResolution("found", obj)
    )
    monkeypatch.setattr(
        detail, "object_identity_checks", lambda *_a: [("ObjectType", "ok")]
    )
    current = [""]

    def pairs(kind, _value, *, read_payloads=True):
        calls.append((kind, read_payloads))
        return [("Consistency", current[0])]

    monkeypatch.setattr(adapter, "_detail_pairs_for", pairs)
    cases = (
        ("ok (entry=1)", "ok"),
        ("mismatch: bad", "fail"),
        ("N/A (absent)", "skipped"),
    )
    for text, verdict in cases:
        current[0] = text
        report = detail.collect_check_report(adapter, " MsgQueue ", "mq")
        assert [(f.name, f.verdict) for f in report.findings] == [
            ("Consistency", verdict),
            ("ObjectType", "ok"),
        ]
    assert calls == [("msgqueue", False)] * 3
    assert detail.collect_check_report(adapter, "messagequeue").empty_message is None


def test_collect_check_mailbox_skips_slot_reads(monkeypatch):
    """Check-only mailbox detail retains offset and unavailable-slot verdicts."""
    adapter = RtThreadAdapter(_check_layout("mailbox"), heap_type="none")
    obj = _AddrHandle(0x1000)
    monkeypatch.setattr(detail, "iter_objects", lambda *_a: [obj])
    monkeypatch.setattr(detail, "value_address", lambda value: value._address)
    monkeypatch.setattr(
        detail, "object_identity_checks", lambda *_a: [("ObjectType", "ok")]
    )

    def pairs(kind, _value, *, read_payloads=True):
        assert kind == "mailbox" and read_payloads is False
        return [("OffsetCheck", "ok"), ("SlotCheck", "N/A")]

    monkeypatch.setattr(adapter, "_detail_pairs_for", pairs)
    report = detail.collect_check_report(adapter, "mailbox")
    assert [(f.name, f.verdict) for f in report.findings] == [
        ("OffsetCheck", "ok"),
        ("SlotCheck", "skipped"),
        ("ObjectType", "ok"),
    ]


def test_collect_check_warns_for_unresolved_and_empty_scopes(monkeypatch):
    """Explicit IPC requests distinguish unavailable kinds from empty results."""
    adapter = RtThreadAdapter(KernelLayout(), heap_type="none")
    report = detail.collect_check_report(adapter, "semaphore")
    assert report.warnings == ["object kind 'semaphore' is not reliably enumerable"]
    assert report.empty_message is None
    monkeypatch.setattr(detail, "_ipc_findings", lambda *_a: ([], [], True))
    report = detail.collect_check_report(adapter, "msgqueue", "missing")
    assert report.empty_message == "no messagequeue objects matched 'missing'"
    monkeypatch.setattr(
        detail,
        "_ipc_findings",
        lambda *_a: ([], ["ambiguous msgqueue reference 'x'"], True),
    )
    assert detail.collect_check_report(adapter, "msgqueue", "x").empty_message is None


def test_render_check_all_uses_progress_only_for_all(monkeypatch):
    """Only the full sweep constructs a reporter; invalid scopes just warn."""
    adapter = RtThreadAdapter(KernelLayout(), heap_type="none")
    captured, _infos = _capture_check(monkeypatch, adapter)
    callbacks = []

    class Reporter:
        def __init__(self):
            callbacks.append("reporter")

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def update(self, *_args):
            callbacks.append("update")

    collect_report = detail.collect_check_report
    monkeypatch.setattr(detail, "ProgressReporter", Reporter)
    monkeypatch.setattr(
        detail,
        "collect_check_report",
        lambda *_a, **_kw: CheckReport([CheckFinding("Tick", "ok", scope="system")]),
    )
    detail.render_check(" ALL ", None)
    detail.render_check("system", None)
    assert callbacks == ["reporter"]
    assert len(captured) == 2
    monkeypatch.setattr(
        detail,
        "collect_check_report",
        collect_report,
    )
    warnings = []
    monkeypatch.setattr(detail, "warn", warnings.append)
    detail.render_check("unknown", None)
    assert "unknown check scope" in warnings[-1]


def test_render_check_empty_and_warning_reports_do_not_print_tables(monkeypatch):
    """Empty results print info only when no warning explains them."""
    adapter = RtThreadAdapter(KernelLayout(), heap_type="none")
    captured, infos = _capture_check(monkeypatch, adapter)
    monkeypatch.setattr(
        detail,
        "collect_check_report",
        lambda *_a, **_kw: CheckReport(empty_message="nothing matched"),
    )
    detail.render_check("system", None)
    monkeypatch.setattr(
        detail,
        "collect_check_report",
        lambda *_a, **_kw: CheckReport(
            warnings=["unavailable"], empty_message="hidden"
        ),
    )
    detail.render_check("system", None)
    assert captured == [] and infos == ["nothing matched"]


@pytest.mark.parametrize(
    ("alias", "expected"),
    (
        ("task", "thread"),
        ("sem", "semaphore"),
        ("mtx", "mutex"),
        ("mbox", "mailbox"),
        ("messagequeue", "msgqueue"),
        ("mq", "msgqueue"),
        ("msg", "msgqueue"),
        ("mp", "mempool"),
    ),
)
def test_normalize_check_scope_maps_short_aliases(alias, expected):
    """Short CLI and API scope aliases normalize to canonical RT-Thread scopes."""
    assert detail._normalize_check_scope(f" {alias.upper()} ") == expected
