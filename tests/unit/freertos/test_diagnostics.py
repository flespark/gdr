"""Unit tests for the bounded raw list walks and consistency checks.

The checks are driven through module-level helpers (``read_bytes``,
``member_offset``, ``_mapped_ranges``, ``lookup_symbol``, ...) so every GDB
entry point stays monkeypatchable outside a GDB session, following the
pattern of ``test_heap.py``.
"""

from __future__ import annotations

import struct
import types
from types import SimpleNamespace
from typing import Literal
from unittest.mock import Mock

import pytest

import freertos.diagnostics as diagnostics
from core import gdb_bridge
from core.gdb_bridge import TARGET_ACCESS_ERRORS
from core.presentation import CheckReport, merged_detail_table
from freertos import adapter, commands, heap
from freertos.layout import (
    FreeRtosConfig,
    build_layout,
)
from freertos.navigation import DiscoveredObject

# 32-bit little-endian standard layout (mini list items, no integrity bytes):
#   List_t:        uxNumberOfItems@0, pxIndex@4, xListEnd@8
#   MiniListItem:  xItemValue@0, pxNext@4, pxPrevious@8   (xListEnd member)
#   ListItem_t:    xItemValue@0, pxNext@4, pxPrevious@8, pvOwner@12
_END_OFFSET = 8
_END_NEXT_OFFSET = 4
_ITEM_OWNER_OFFSET = 12
_ITEM_NEXT_OFFSET = 4
_ITEM_VALUE_OFFSET = 0


def _offsets(type_name: str, path: tuple[str | int, ...]) -> int | None:
    first = path[0]
    if not isinstance(first, str):
        return None
    mapping = {
        ("struct xLIST", "uxNumberOfItems"): 0,
        ("struct xLIST", "pxIndex"): 4,
        ("struct xLIST", "xListEnd"): _END_OFFSET,
        ("struct xMINI_LIST_ITEM", "xItemValue"): 0,
        ("struct xMINI_LIST_ITEM", "pxNext"): _END_NEXT_OFFSET,
        ("struct xLIST_ITEM", "xItemValue"): _ITEM_VALUE_OFFSET,
        ("struct xLIST_ITEM", "pxNext"): _ITEM_NEXT_OFFSET,
        ("struct xLIST_ITEM", "pvOwner"): _ITEM_OWNER_OFFSET,
    }
    return mapping.get((type_name, first))


def _layout(monkeypatch, **config):
    monkeypatch.setattr(diagnostics, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(diagnostics, "mapped_ranges", lambda: ())
    monkeypatch.setattr(diagnostics, "member_offset", _offsets)
    return build_layout(FreeRtosConfig(**config), (11, 1, 0))


def _patch_mem(monkeypatch, mem: dict[int, bytes]):
    spans = [(addr, addr + len(data), data) for addr, data in sorted(mem.items())]

    def fake_read_bytes(addr: int, size: int) -> bytes | None:
        for low, high, data in spans:
            if low <= addr and addr + size <= high:
                return data[addr - low : addr - low + size]
        return None

    monkeypatch.setattr(diagnostics, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(gdb_bridge, "read_bytes", fake_read_bytes)


def _list_mem(
    head: int,
    count: int,
    items: list[int],
    *,
    end_value: int = 0xFFFFFFFF,
    index: int | None = None,
    item_values: list[int] | None = None,
    item_nexts: list[int] | None = None,
    item_prevs: list[int] | None = None,
    item_owners: list[int] | None = None,
) -> dict[int, bytes]:
    """Memory image of a List_t + item chain on 32-bit little-endian."""
    end = head + _END_OFFSET
    index = end if index is None else index
    first = items[0] if items else end
    mem = {
        head: struct.pack("<II", count, index),
        end: struct.pack("<III", end_value, first, end),
    }
    values = item_values or [0] * len(items)
    if items:
        nexts = item_nexts if item_nexts is not None else items[1:] + [end]
        prevs = item_prevs if item_prevs is not None else [end] + items[:-1]
    else:
        nexts = item_nexts or []
        prevs = item_prevs or []
    owners = item_owners or [0] * len(items)
    for item, value, nxt, prv, owner in zip(
        items, values, nexts, prevs, owners, strict=True
    ):
        mem[item] = struct.pack("<IIII", value, nxt, prv, owner)
    return mem


# ---------------------------------------------------------------------------
def _list_mem16(
    head: int,
    count: int,
    items: list[int],
    *,
    end_value: int = 0xFFFF,
    pad: int = 0,
    index: int | None = None,
    item_values: list[int] | None = None,
    item_nexts: list[int] | None = None,
    item_prevs: list[int] | None = None,
    item_owners: list[int] | None = None,
) -> dict[int, bytes]:
    """Memory image of a List_t + item chain on a 32-bit target with a
    16-bit TickType_t: every xItemValue is 1 halfword followed by 2 padding
    bytes (pointer alignment), so a pointer-width read at offset 0 would
    fold the padding into the value -- exactly the corruption the 16-bit
    tick lane must ignore.
    """
    end = head + _END_OFFSET
    index = end if index is None else index
    first = items[0] if items else end
    mem = {
        head: struct.pack("<II", count, index),
        end: struct.pack("<HHII", end_value, pad, first, end),
    }
    values = item_values or [0] * len(items)
    if items:
        nexts = item_nexts if item_nexts is not None else items[1:] + [end]
        prevs = item_prevs if item_prevs is not None else [end] + items[:-1]
    else:
        nexts = item_nexts or []
        prevs = item_prevs or []
    owners = item_owners or [0] * len(items)
    for item, value, nxt, prv, owner in zip(
        items, values, nexts, prevs, owners, strict=True
    ):
        mem[item] = struct.pack("<HHIII", value, pad, nxt, prv, owner)
    return mem


# walk_list_raw
# ---------------------------------------------------------------------------


def test_walk_list_raw_reports_cycle_not_silent_truncation(monkeypatch):
    """A cyclic chain is corrupt with the node address, never a clean stop."""
    head = 0x20000000
    item_a, item_b = 0x20000020, 0x20000030
    _patch_mem(
        monkeypatch,
        _list_mem(
            head,
            count=2,
            items=[item_a, item_b],
            item_nexts=[item_b, item_a],  # a -> b -> a closes the cycle
            item_owners=[0x1000, 0x2000],
        ),
    )
    layout = _layout(monkeypatch)

    walk = diagnostics.walk_list_raw(head, layout)

    assert walk.corrupt is True
    assert walk.truncated is False
    assert walk.corrupt_reason is not None
    assert "cycle" in walk.corrupt_reason
    assert f"{item_a:#x}" in walk.corrupt_reason
    assert walk.items == [item_a, item_b]


def test_walk_list_raw_truncates_at_traversal_bound(monkeypatch):
    """Hitting the bound is truncated, never a corrupt or clean short list."""
    head = 0x20000000
    items = [0x20000020 + i * 16 for i in range(6)]
    _patch_mem(
        monkeypatch,
        _list_mem(
            head,
            count=6,
            items=items,
            item_nexts=items[1:] + [head + _END_OFFSET],
        ),
    )
    layout = _layout(monkeypatch)
    arch_info = Mock(return_value=(4, "little"))
    monkeypatch.setattr(diagnostics, "arch_or_default", arch_info)
    monkeypatch.setattr(gdb_bridge, "arch_or_default", arch_info)

    walk = diagnostics.walk_list_raw(head, layout, max_count=5)

    assert walk.truncated is True
    assert walk.corrupt is False
    assert len(walk.items) == 5
    arch_info.assert_called_once_with()


def test_walk_list_raw_out_of_range_node_is_corrupt(monkeypatch):
    """A next pointer outside every loadable section stops the walk."""
    head = 0x20000000
    bogus = 0x10000000  # outside every mapped range
    _patch_mem(monkeypatch, _list_mem(head, count=1, items=[bogus]))
    layout = _layout(monkeypatch)
    monkeypatch.setattr(
        diagnostics, "mapped_ranges", lambda: ((0x20000000, 0x20010000),)
    )

    walk = diagnostics.walk_list_raw(head, layout)

    assert walk.corrupt is True
    assert "outside every loadable section" in (walk.corrupt_reason or "")
    assert walk.items == []


def test_walk_list_raw_unreadable_head_is_corrupt(monkeypatch):
    """A list whose xListEnd.pxNext cannot be read is corrupt, not empty."""
    _patch_mem(monkeypatch, {})
    layout = _layout(monkeypatch)

    walk = diagnostics.walk_list_raw(0x20000000, layout)

    assert walk.corrupt is True
    assert "unreadable list head" in (walk.corrupt_reason or "")


def test_walk_list_raw_null_next_is_corrupt_not_a_clean_end(monkeypatch):
    """A NULL pxNext cuts the chain: corrupt, never a clean short list.

    A healthy chain only ever terminates at xListEnd (vListInsert links
    back toward the sentinel), so a zero pxNext is a cut chain.  Before the
    null guard the loop exited on the falsy node and the walk reported the
    partial chain as clean -- letting ListCount fabricate an "ok" verdict
    when uxNumberOfItems happened to match the walked length.
    """
    head = 0x20000000
    item_a = 0x20000020
    _patch_mem(
        monkeypatch,
        _list_mem(
            head,
            count=1,
            items=[item_a],
            item_nexts=[0],  # chain cut: pxNext == NULL instead of xListEnd
        ),
    )
    layout = _layout(monkeypatch)

    walk = diagnostics.walk_list_raw(head, layout)

    assert walk.corrupt is True
    assert walk.truncated is False
    assert (walk.corrupt_reason or "").startswith("null pxNext")
    assert f"{item_a:#x}" in (walk.corrupt_reason or "")
    # The cut must surface as a failure, not a clean comparison.
    results = dict(diagnostics.list_checks(head, layout))
    assert results["ListIntegrity"].startswith("fail:")
    assert results["ListCount"].startswith("fail:")


def test_walk_list_raw_null_head_next_is_corrupt(monkeypatch):
    """A NULL xListEnd.pxNext is a cut head, not an empty list."""
    head = 0x20000000
    mem = _list_mem(head, count=0, items=[])
    end = head + _END_OFFSET
    # Overwrite xListEnd.pxNext with a readable zero.
    mem[end] = struct.pack("<III", 0xFFFFFFFF, 0, end)
    _patch_mem(monkeypatch, mem)
    layout = _layout(monkeypatch)

    walk = diagnostics.walk_list_raw(head, layout)

    assert walk.corrupt is True
    assert (walk.corrupt_reason or "").startswith("null pxNext")
    assert walk.items == []


def test_walk_list_raw_no_head_is_incomplete(monkeypatch):
    """A missing head address is an incomplete reason, not corruption."""
    layout = _layout(monkeypatch)

    walk = diagnostics.walk_list_raw(None, layout)

    assert walk.incomplete_reason == "no list head address"
    assert walk.corrupt is False


# ---------------------------------------------------------------------------
# list_checks
# ---------------------------------------------------------------------------


def test_list_count_mismatch_reports_both_numbers(monkeypatch):
    """uxNumberOfItems and the walked length both appear in the failure."""
    head = 0x20000000
    items = [0x20000020, 0x20000030]
    _patch_mem(
        monkeypatch,
        _list_mem(
            head,
            count=3,  # three declared, only two walkable
            items=items,
        ),
    )
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    status = results["ListCount"]
    assert status.startswith("fail:")
    assert "3" in status and "2" in status
    assert results["ListIntegrity"] == "ok"
    assert results["ListIndex"] == "ok"
    assert results["ListInit"] == "ok"


def test_list_checks_pass_on_a_healthy_list(monkeypatch):
    """A consistent list yields every check ok (SMP, integrity bytes off)."""
    head = 0x20000000
    items = [0x20000020, 0x20000030]
    _patch_mem(monkeypatch, _list_mem(head, count=2, items=items))
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results == {
        "ListInit": "ok",
        "ListCount": "ok",
        "ListIndex": "ok",
        "ListIntegrity": "ok",
        "ListIntegrityBytes": (
            "skipped: configUSE_LIST_DATA_INTEGRITY_CHECK_BYTES off"
        ),
    }


def test_list_index_check_is_skipped_on_single_core(monkeypatch):
    """On a single core pxIndex legitimately parks on a rotation cursor."""
    head = 0x20000000
    _patch_mem(
        monkeypatch,
        _list_mem(
            head,
            count=1,
            items=[0x20000020],
            index=0x20000020,  # parked on the item, not xListEnd
        ),
    )
    layout = _layout(monkeypatch, smp=False)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIndex"].startswith("skipped:")
    assert "single core" in results["ListIndex"]


def test_list_index_mismatch_is_fail_on_smp(monkeypatch):
    """pxIndex != &xListEnd on SMP violates the rotation invariant."""
    head = 0x20000000
    item = 0x20000020
    _patch_mem(
        monkeypatch,
        _list_mem(head, count=1, items=[item], index=item),
    )
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIndex"].startswith("fail:")
    assert f"{item:#x}" in results["ListIndex"]
    assert f"{head + _END_OFFSET:#x}" in results["ListIndex"]


def test_list_init_failure_reports_sentinel_mismatch(monkeypatch):
    """A xListEnd that lost its portMAX_DELAY sentinel is a failure."""
    head = 0x20000000
    _patch_mem(
        monkeypatch,
        _list_mem(head, count=0, items=[], end_value=0x1234),
    )
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListInit"].startswith("fail:")
    assert "0x1234" in results["ListInit"]
    assert "0xffffffff" in results["ListInit"]


def test_list_init_reads_end_value_at_tick_width(monkeypatch):
    """A 16-bit tick reads xListEnd.xItemValue as 2 bytes, never 4.

    Live padding bytes behind the sentinel (the kernel never reads them) are
    arbitrary; the old pointer-width read folded them into the comparison
    and fabricated a ListInit failure on a clean list.
    """
    head = 0x20000000
    _patch_mem(
        monkeypatch,
        _list_mem16(head, count=0, items=[], end_value=0xFFFF, pad=0xDEAD),
    )
    layout = _layout(monkeypatch, tick_bits=16, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListInit"] == "ok"


def test_list_init_reports_16bit_value_failure(monkeypatch):
    """A genuinely wrong 16-bit sentinel reports the 2-byte value."""
    head = 0x20000000
    _patch_mem(
        monkeypatch,
        _list_mem16(head, count=0, items=[], end_value=0x1234, pad=0xDEAD),
    )
    layout = _layout(monkeypatch, tick_bits=16, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    status = results["ListInit"]
    assert status.startswith("fail:")
    assert "0x1234" in status
    assert "0xffff" in status
    assert "0xdead" not in status


def test_list_count_skips_on_truncated_walk(monkeypatch):
    """A truncated walk never produces a fabricated count comparison."""
    head = 0x20000000
    items = [0x20000020 + i * 16 for i in range(6)]
    _patch_mem(
        monkeypatch,
        _list_mem(
            head,
            count=3,
            items=items,
            item_nexts=items[1:] + [head + _END_OFFSET],
        ),
    )
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout, max_count=5))

    assert results["ListCount"].startswith("skipped: traversal bound reached")
    assert results["ListIntegrity"].startswith("skipped: traversal bound reached")
    assert "5" not in results["ListCount"] or "3" not in results["ListCount"]


def test_list_integrity_bytes_follows_tick_width():
    """The magic value follows TickType_t width (projdefs.h)."""
    assert diagnostics._integrity_magic(16) == 0x5A5A
    assert diagnostics._integrity_magic(32) == 0x5A5A5A5A
    assert diagnostics._integrity_magic(64) == 0x5A5A5A5A5A5A5A5A


def _integrity_offsets(type_name: str, path: tuple[str | int, ...]) -> int | None:
    """Offsets with the integrity-check members present (list.h order).

    With ``configUSE_LIST_DATA_INTEGRITY_CHECK_BYTES`` the List_t gains
    ``xListIntegrityValue1`` before ``uxNumberOfItems`` and
    ``xListIntegrityValue2`` after ``xListEnd``; this stub mirrors a layout
    where the pair sits behind ``xListEnd`` (any consistent placement
    exercises the same read path).
    """
    base = _offsets(type_name, path)
    if base is not None:
        return base
    first = path[0] if path and isinstance(path[0], str) else ""
    return {
        ("struct xLIST", "xListIntegrityValue1"): 24,
        ("struct xLIST", "xListIntegrityValue2"): 28,
    }.get((type_name, first))


def _add_integrity_bytes(mem: dict[int, bytes], head: int, v1: int, v2: int) -> None:
    mem[head + 24] = struct.pack("<I", v1)
    mem[head + 28] = struct.pack("<I", v2)


def test_list_integrity_bytes_ok_when_magic_matches(monkeypatch):
    """A list carrying both pdINTEGRITY_CHECK_VALUE fields verifies ok."""
    head = 0x20000000
    items = [0x20000020]
    mem = _list_mem(head, count=1, items=items)
    _add_integrity_bytes(mem, head, 0x5A5A5A5A, 0x5A5A5A5A)
    _patch_mem(monkeypatch, mem)
    layout = _layout(monkeypatch, smp=True, list_integrity_check=True)
    # Reason: _layout installs the base offset table; the integrity offsets
    # must be patched afterwards or they clobber each other.
    monkeypatch.setattr(diagnostics, "member_offset", _integrity_offsets)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIntegrityBytes"] == "ok"
    assert results["ListCount"] == "ok"


def test_list_integrity_bytes_fail_reports_both_values(monkeypatch):
    """A wrong magic value is a failure spelling out both read values."""
    head = 0x20000000
    mem = _list_mem(head, count=0, items=[])
    _add_integrity_bytes(mem, head, 0x5A5A5A5A, 0xDEADBEEF)
    _patch_mem(monkeypatch, mem)
    layout = _layout(monkeypatch, smp=True, list_integrity_check=True)
    # Reason: _layout installs the base offset table; the integrity offsets
    # must be patched afterwards or they clobber each other.
    monkeypatch.setattr(diagnostics, "member_offset", _integrity_offsets)

    results = dict(diagnostics.list_checks(head, layout))

    status = results["ListIntegrityBytes"]
    assert status.startswith("fail:")
    assert "0x5a5a5a5a" in status
    assert "0xdeadbeef" in status


# ---------------------------------------------------------------------------
# task_checks
# ---------------------------------------------------------------------------


class _FakeItem:
    def __init__(self, owner, container=None, address=0):
        self.owner = owner
        self.container = container
        self.address = address


class _FakeTcb:
    def __init__(self, state_item, event_item, stack_base, top, stack_end=None):
        self.state_item = state_item
        self.event_item = event_item
        self.stack_base = stack_base
        self.top_of_stack = top
        self.stack_end = stack_end


def _patch_task(
    monkeypatch,
    tcb,
    mem: dict[int, bytes],
    **config,
):
    def fake_read_field(obj, _sl, field):
        if obj is tcb:
            return {
                "state_list_item": tcb.state_item,
                "event_list_item": tcb.event_item,
                "stack_base": tcb.stack_base,
                "top_of_stack": tcb.top_of_stack,
                "stack_end": tcb.stack_end,
            }.get(field)
        if obj is tcb.state_item:
            return {
                "owner": tcb.state_item.owner,
                "container": tcb.state_item.container,
            }.get(field)
        if obj is tcb.event_item:
            return {"owner": tcb.event_item.owner}.get(field)
        return None

    monkeypatch.setattr(diagnostics, "read_field", fake_read_field)
    _patch_mem(monkeypatch, mem)
    return _layout(monkeypatch, **config)


def test_item_owner_mismatch_reports_pvowner(monkeypatch):
    """A wrong pvOwner is reported with the concrete owner address."""
    head = 0x20000000
    item_a = 0x20000020
    mem = _list_mem(head, count=1, items=[item_a])
    mem[0x1000] = b"\xa5" * 128
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x20000040, container=head, address=item_a),
        event_item=_FakeItem(owner=0x20000050, address=0x20000030),
        stack_base=0x1000,
        top=0x1080,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x20000040, layout))

    status = results["ItemOwner"]
    assert status.startswith("fail:")
    assert "event item pvOwner=0x20000050" in status
    assert "0x20000050" in status
    assert results["ItemContainer"] == "ok"
    assert results["StackFillPresent"] == "ok"


def test_item_container_not_reachable_is_fail(monkeypatch):
    """A linked item whose container walk never reaches it is a failure.

    Covers the ``not reachable`` branch: the claimed container is a healthy
    list, but the item is not on it (the item was moved or the container
    pointer is stale).
    """
    head = 0x20000000
    other_item = 0x20000020  # the list holds this item, not ours
    mem = _list_mem(head, count=1, items=[other_item])
    mem[0x1000] = b"\xa5" * 64
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=head, address=0x20000040),
        event_item=_FakeItem(owner=0x400, address=0x20000030),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    status = results["ItemContainer"]
    assert status.startswith("fail:")
    assert "not reachable" in status
    assert "0x20000040" in status


def test_item_owner_ok_when_both_items_stamped(monkeypatch):
    """Both list items carrying the task address pass the owner check."""
    head = 0x20000000
    item_a = 0x20000020
    mem = _list_mem(head, count=1, items=[item_a])
    mem[0x1000] = b"\xa5" * 128
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=head, address=item_a),
        event_item=_FakeItem(owner=0x400, address=0x20000030),
        stack_base=0x1000,
        top=0x1080,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    assert results["ItemOwner"] == "ok"
    assert results["ItemContainer"] == "ok"
    assert results["StackFillPresent"] == "ok"


def test_stack_fill_present_fails_on_zero_window(monkeypatch):
    """A zeroed stack window is a corruption, not a config choice."""
    head = 0x20000000
    item_a = 0x20000020
    mem = _list_mem(head, count=1, items=[item_a])
    mem[0x1000] = b"\x00" * 64
    monkeypatch.setattr(diagnostics, "_build_prefills_stacks", lambda _layout: True)
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=0, address=item_a),
        event_item=_FakeItem(owner=0x400, address=0x20000030),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    assert results["StackFillPresent"].startswith("fail:")
    assert "0xa5" in results["StackFillPresent"]
    assert results["ItemContainer"] == "skipped: not linked"


def test_stack_fill_present_skips_when_prefill_off(monkeypatch):
    """A non-prefilled build is skipped, never a false corruption."""
    head = 0x20000000
    item_a = 0x20000020
    mem = _list_mem(head, count=1, items=[item_a])
    mem[0x1000] = b"\x00" * 64
    monkeypatch.setattr(diagnostics, "_build_prefills_stacks", lambda _layout: False)
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=head, address=item_a),
        event_item=_FakeItem(owner=0x400, address=0x20000030),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    assert results["StackFillPresent"].startswith("skipped: stacks not prefilled")


def test_build_prefills_stacks_probes_the_population(monkeypatch):
    """The prefill probe follows the data: any filled task proves the build."""
    filled = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=0, address=0x20000020),
        event_item=_FakeItem(owner=0x400, address=0x20000030),
        stack_base=0x1000,
        top=0x1040,
    )
    plain = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=0, address=0x20000040),
        event_item=_FakeItem(owner=0x400, address=0x20000050),
        stack_base=0x2000,
        top=0x2040,
    )

    def fake_read_field(obj, _sl, field):
        return (
            getattr(
                obj,
                {
                    "stack_base": "stack_base",
                    "top_of_stack": "top_of_stack",
                    "stack_end": "stack_end",
                }.get(field, ""),
                None,
            )
            if field in ("stack_base", "top_of_stack", "stack_end")
            else None
        )

    monkeypatch.setattr(diagnostics, "read_field", fake_read_field)
    monkeypatch.setattr(
        diagnostics,
        "read_bytes",
        lambda addr, _size: b"\xa5" * 64 if addr == 0x1000 else b"\x00" * 64,
    )
    layout = _layout(monkeypatch)

    monkeypatch.setattr(
        diagnostics, "iter_tasks", lambda _l: iter([(plain, "Ready", None)])
    )
    assert diagnostics._build_prefills_stacks(layout) is False

    monkeypatch.setattr(
        diagnostics,
        "iter_tasks",
        lambda _l: iter([(plain, "Ready", None), (filled, "Ready", None)]),
    )
    assert diagnostics._build_prefills_stacks(layout) is True


# ---------------------------------------------------------------------------
# system_checks
# ---------------------------------------------------------------------------


def _patch_system(
    monkeypatch, symbols: dict, task_count: int | None, mem, delayed_head, **config
):
    symbols = {"xSchedulerRunning": 1, **symbols}
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: symbols.get(name),
    )
    if task_count is None:
        monkeypatch.setattr(diagnostics, "iter_tasks", lambda _layout: (_ for _ in ()))
    else:
        monkeypatch.setattr(
            diagnostics,
            "iter_tasks",
            lambda _layout: [object() for _ in range(task_count)],
        )
    if delayed_head is not None:
        delayed = types.SimpleNamespace()
        monkeypatch.setattr(
            diagnostics,
            "safe_dereference",
            lambda value: (
                delayed if value is symbols.get("pxDelayedTaskList") else None
            ),
        )
        monkeypatch.setattr(
            diagnostics,
            "value_address",
            lambda value: delayed_head if value is delayed else 0,
        )
        _patch_mem(monkeypatch, mem)
        monkeypatch.setattr(diagnostics, "member_offset", _offsets)
    else:
        monkeypatch.setattr(diagnostics, "safe_dereference", lambda _value: None)
    return _layout(monkeypatch, **config)


def test_system_checks_pass_on_a_healthy_snapshot(monkeypatch):
    """A consistent system yields TaskCount/SchedulerSuspended/NextUnblockTime ok."""
    delayed_head = 0x3000
    delayed_values = [10]
    mem = _list_mem(
        delayed_head,
        count=1,
        items=[0x3200],
        item_values=delayed_values,
        item_owners=[0x1000],
    )
    heap = types.SimpleNamespace(cross_check="ok")
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 4,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 10,
            "pxDelayedTaskList": object(),
        },
        task_count=4,
        mem=mem,
        delayed_head=delayed_head,
    )

    results = dict(diagnostics.system_checks(layout))

    assert results["TaskCount"] == "ok"
    assert results["SchedulerSuspended"] == "ok"
    assert results["NextUnblockTime"] == "ok"
    assert results["HeapCrossCheck"] == "ok"


def test_system_task_count_mismatch_reports_both_numbers(monkeypatch):
    """The counter and the discovered count both appear on a mismatch."""
    heap = types.SimpleNamespace(cross_check="ok")
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 8,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 10,
            "pxDelayedTaskList": object(),
        },
        task_count=7,
        mem={},
        delayed_head=None,
    )

    results = dict(diagnostics.system_checks(layout))

    status = results["TaskCount"]
    assert status.startswith("fail:")
    assert "8" in status and "7" in status


def test_system_scheduler_suspended_nonzero_skips_transient_checks(monkeypatch):
    """A nonzero suspend counter is surfaced with its value."""
    heap = types.SimpleNamespace(cross_check="ok")
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 4,
            "uxSchedulerSuspended": 2,
            "xNextTaskUnblockTime": 10,
            "pxDelayedTaskList": object(),
        },
        task_count=4,
        mem={},
        delayed_head=None,
    )

    results = dict(diagnostics.system_checks(layout))

    status = results["SchedulerSuspended"]
    assert status.startswith("skipped:")
    assert "2" in status
    assert results["NextUnblockTime"].startswith("skipped:")


def test_system_next_unblock_time_mismatch_reports_both_numbers(monkeypatch):
    """xNextTaskUnblockTime vs the delayed-list front value."""
    delayed_head = 0x3000
    mem = _list_mem(
        delayed_head,
        count=1,
        items=[0x3200],
        item_values=[10],
        item_owners=[0x1000],
    )
    heap = types.SimpleNamespace(cross_check="ok")
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 4,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 42,
            "pxDelayedTaskList": object(),
        },
        task_count=4,
        mem=mem,
        delayed_head=delayed_head,
    )

    results = dict(diagnostics.system_checks(layout))

    status = results["NextUnblockTime"]
    assert status.startswith("fail:")
    assert "42" in status and "10" in status


def test_next_unblock_time_reads_item_value_at_tick_width(monkeypatch):
    """The delayed-list minimum is read at the tick width on a 16-bit build.

    Poison padding behind each item value must not participate in the
    minimum; the old pointer-width read made the front compare against
    ``0xdead000a``-style values and failed a healthy kernel.
    """
    delayed_head = 0x3000
    mem = _list_mem16(
        delayed_head,
        count=1,
        items=[0x3200],
        item_values=[10],
        pad=0xDEAD,
        item_owners=[0x1000],
    )
    heap = types.SimpleNamespace(cross_check="ok")
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 4,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 10,
            "pxDelayedTaskList": object(),
        },
        task_count=4,
        mem=mem,
        delayed_head=delayed_head,
        tick_bits=16,
    )

    results = dict(diagnostics.system_checks(layout))

    assert results["NextUnblockTime"] == "ok"


def test_system_heap_cross_check_reports_mismatch(monkeypatch):
    """A heap mismatch becomes a fail with the three concrete numbers."""
    heap = types.SimpleNamespace(
        cross_check="mismatch: free-list 16 vs linear 48 vs counter 64"
    )
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 4,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 10,
            "pxDelayedTaskList": object(),
        },
        task_count=4,
        mem={},
        delayed_head=None,
    )

    results = dict(diagnostics.system_checks(layout))

    status = results["HeapCrossCheck"]
    assert status.startswith("fail:")
    assert "16" in status and "48" in status and "64" in status


def test_system_heap_cross_check_unavailable_is_skipped(monkeypatch):
    """An unavailable heap verdict is a structural skip, not a failure."""
    heap = types.SimpleNamespace(cross_check="unavailable: heap not initialised")
    monkeypatch.setattr(diagnostics, "heap_snapshot", lambda _layout: heap)
    layout = _patch_system(
        monkeypatch,
        symbols={
            "uxCurrentNumberOfTasks": 4,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 10,
            "pxDelayedTaskList": object(),
        },
        task_count=4,
        mem={},
        delayed_head=None,
    )

    results = dict(diagnostics.system_checks(layout))

    assert results["HeapCrossCheck"] == "skipped: heap not initialised"


# ---------------------------------------------------------------------------
# event_checks
# ---------------------------------------------------------------------------


def test_event_waiter_satisfied_ok_when_nobody_ready(monkeypatch):
    """Unsatisfied waiters are fine: the check reports ok."""
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _sl, _f: 0x1)
    waiter = types.SimpleNamespace(satisfied=False, task="gdr_evw")
    monkeypatch.setattr(diagnostics, "iter_waiters", lambda _v, _l, _b: [waiter])
    layout = _layout(monkeypatch)

    results = dict(diagnostics.event_checks(object(), layout))

    assert results["EventWaiterSatisfied"] == "ok"


def test_event_waiter_satisfied_fail_on_mid_unblock(monkeypatch):
    """A satisfied waiter still listed is the mid-unblock transient."""
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _sl, _f: 0x3)
    waiter = types.SimpleNamespace(satisfied=True, task="gdr_evw")
    monkeypatch.setattr(diagnostics, "iter_waiters", lambda _v, _l, _b: [waiter])
    layout = _layout(monkeypatch)

    results = dict(diagnostics.event_checks(object(), layout))

    status = results["EventWaiterSatisfied"]
    assert status.startswith("fail:")
    assert "gdr_evw" in status


def test_event_waiter_satisfied_skips_on_unreadable_bits(monkeypatch):
    """An unreadable event group is skipped, not a failure."""
    monkeypatch.setattr(diagnostics, "read_field", lambda _v, _sl, _f: None)
    layout = _layout(monkeypatch)

    results = dict(diagnostics.event_checks(object(), layout))

    assert results["EventWaiterSatisfied"] == "skipped: unreadable"


def _selected(monkeypatch):
    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    monkeypatch.setattr(diagnostics, "active", lambda: selected)
    monkeypatch.setattr(diagnostics, "info", lambda _message: None)
    captured = []
    monkeypatch.setattr(
        diagnostics,
        "print_table",
        lambda rows, headers: captured.append((rows, headers)),
    )
    return captured


def test_checks_route_preserves_scope_and_space_name(monkeypatch):
    captured = []
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *args: captured.append(args)
    )
    commands._RUNTIME.invoke('check task "Tmr  Svc"')
    assert captured == [("task", "Tmr  Svc")]


def test_legacy_checks_alias_shares_the_check_route(monkeypatch):
    """The pre-rename `checks` spelling still reaches the check renderer."""
    captured = []
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *args: captured.append(args)
    )
    commands._RUNTIME.invoke("checks heap")
    assert captured == [("heap", None)]


def test_checks_system_keeps_passes_and_skips(monkeypatch):
    captured = _selected(monkeypatch)
    monkeypatch.setattr(
        diagnostics,
        "system_checks",
        lambda _layout: [
            ("TaskCount", "ok"),
            ("NextUnblockTime", "skipped: scheduler not started"),
        ],
    )
    diagnostics.render_checks("system", None)
    assert captured[0][0] == [
        ["system", "TaskCount", "ok", "-"],
        ["system", "NextUnblockTime", "skipped", "scheduler not started"],
    ]


def test_checks_task_unpacks_scheduler_records_and_keeps_address(monkeypatch):
    captured = _selected(monkeypatch)
    monkeypatch.setattr(
        diagnostics, "iter_tasks", lambda _layout: [(object(), "Ready", None)]
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(diagnostics, "task_name_at", lambda *_args: "Tmr Svc")
    monkeypatch.setattr(
        diagnostics,
        "task_checks",
        lambda *_args: [("ItemOwner", "fail: owner=0x3000, expected 0x2000")],
    )
    diagnostics.render_checks("task", "Tmr Svc")
    assert captured[0][0][0][0] == "Tmr Svc@0x2000"
    assert captured[0][0][0][2] == "fail"


def test_checks_queue_names_and_pointer_evidence(monkeypatch):
    captured = _selected(monkeypatch)
    found = SimpleNamespace(name="q", address=0x2000, kind="queue", inferred_kind=False)
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [found])
    monkeypatch.setattr(diagnostics, "_refine_queue_object", lambda obj, _layout: obj)
    monkeypatch.setattr(adapter, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(
        diagnostics,
        "queue_checks",
        lambda *_args: [
            ("WritePtr", "fail: pcWriteTo=0x3000 outside [0x2100, 0x2200)")
        ],
    )
    diagnostics.render_checks("queue", "q")
    assert captured[0][0][0][0] == "q@0x2000"
    assert "0x3000" in captured[0][0][0][3]


def test_checks_heap_ok_remains_explicit(monkeypatch):
    captured = _selected(monkeypatch)
    monkeypatch.setattr(
        diagnostics, "heap_snapshot", lambda _layout: SimpleNamespace(cross_check="ok")
    )
    diagnostics.render_checks("heap", None)
    assert captured[0][0] == [["heap", "CrossCheck", "ok", "-"]]


def test_checks_wrong_kind_refuses_union_decode(monkeypatch):
    captured = _selected(monkeypatch)
    found = SimpleNamespace(name="m", address=0x2000, kind="mutex", inferred_kind=False)
    warnings = []
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [])
    monkeypatch.setattr(diagnostics, "resolve_object", lambda *_args: found)
    monkeypatch.setattr(diagnostics, "_refine_queue_object", lambda obj, _layout: obj)
    diagnostics.render_checks("semaphore", "m")
    assert warnings == ["'m' is a mutex, not a semaphore"]
    assert not captured


def test_next_unblock_is_not_checked_before_scheduler_start(monkeypatch):
    layout = _patch_system(
        monkeypatch, {"xSchedulerRunning": 0, "xNextTaskUnblockTime": 0}, 0, {}, None
    )
    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "skipped: scheduler not started",
    )


def test_earlier_next_unblock_cache_is_legitimate(monkeypatch):
    mem = _list_mem(0x3000, 1, [0x3200], item_values=[10])
    layout = _patch_system(
        monkeypatch,
        {
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 5,
            "pxDelayedTaskList": object(),
        },
        1,
        mem,
        0x3000,
    )
    assert diagnostics._next_unblock_check(layout) == ("NextUnblockTime", "ok")


def test_late_next_unblock_locates_the_delayed_item(monkeypatch):
    mem = _list_mem(0x3000, 1, [0x3200], item_values=[10])
    layout = _patch_system(
        monkeypatch,
        {
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 42,
            "pxDelayedTaskList": object(),
        },
        1,
        mem,
        0x3000,
    )
    result = diagnostics._next_unblock_check(layout)[1]
    assert "42 ticks" in result and "10 ticks" in result and "0x3200" in result
    assert "miss this deadline" in result


def test_problem_columns_keep_diagnostic_group():
    table = merged_detail_table(
        "queue", [[("Name", "q"), ("Check[WritePtr]", "fail: pcWriteTo=0x2000")]]
    )
    assert table.column_specs[-1].group == "diag"


def test_heap_address_mismatch_names_missing_blocks():
    geom = heap.HeapGeometry(kind=4, algorithm="heap_4", allocated_bitmask=0x80000000)
    free_list = heap.HeapWalk(
        blocks=[heap.HeapBlock(0x2000, 16, False)], free_bytes=16, free_blocks=1
    )
    linear = heap.HeapWalk(
        blocks=[heap.HeapBlock(0x2100, 16, False)], free_bytes=16, free_blocks=1
    )
    result = heap.cross_validate(free_list, linear, 16, geom)
    assert "missing from free-list=0x2100" in result
    assert "unexpected on free-list=0x2000" in result


def test_heap_corrupt_reason_survives_cross_validation():
    geom = heap.HeapGeometry(kind=4, algorithm="heap_4")
    free_list = heap.HeapWalk(corrupt=True, corrupt_reason="free-list cycle at 0x2000")
    result = heap.cross_validate(free_list, heap.HeapWalk(), 0, geom)
    assert "free-list cycle at 0x2000" in result


def test_checks_task_accepts_symbol_and_warns_on_duplicate_name(monkeypatch):
    captured = _selected(monkeypatch)
    warnings: list[str] = []
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    t1, t2 = object(), object()
    addrs = {id(t1): 0x2000, id(t2): 0x3000}
    monkeypatch.setattr(
        diagnostics,
        "iter_tasks",
        lambda _layout: [(t1, "Ready", None), (t2, "Blocked", None)],
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda v: addrs[id(v)])
    monkeypatch.setattr(diagnostics, "task_name_at", lambda *_args: "worker")
    monkeypatch.setattr(
        diagnostics,
        "symbol_object_addresses",
        lambda kind, name, _l: (
            [0x3000] if (kind, name) == ("task", "g_worker2") else []
        ),
    )
    monkeypatch.setattr(diagnostics, "task_checks", lambda *_args: [("SpBounds", "ok")])

    diagnostics.render_checks("task", "worker")
    assert not captured
    assert len(warnings) == 1 and "ambiguous task name 'worker'" in warnings[0]

    diagnostics.render_checks("task", "g_worker2")
    assert captured[0][0] == [["worker@0x3000", "SpBounds", "ok", "-"]]


# ---------------------------------------------------------------------------
# Degraded reads: offsets, walk steps, list_checks and stack-fill probes
# ---------------------------------------------------------------------------


def _offsets_missing(missing: tuple[str, ...]):
    """Offset table with selected member names unresolvable."""

    def lookup(type_name: str, path: tuple[str | int, ...]) -> int | None:
        first = path[0] if path and isinstance(path[0], str) else ""
        if first in missing or type_name in missing:
            return None
        return _offsets(type_name, path)

    return lookup


def test_list_offsets_refuse_each_missing_member_group(monkeypatch):
    """Every offset group is required before a raw walk can run."""
    layout = _layout(monkeypatch)

    monkeypatch.setattr(diagnostics, "member_offset", _offsets_missing(("pxIndex",)))
    assert diagnostics._list_offsets(layout) is None

    monkeypatch.setattr(
        diagnostics, "member_offset", _offsets_missing(("struct xMINI_LIST_ITEM",))
    )
    assert diagnostics._list_offsets(layout) is None

    monkeypatch.setattr(
        diagnostics, "member_offset", _offsets_missing(("struct xLIST_ITEM",))
    )
    assert diagnostics._list_offsets(layout) is None


def test_walk_list_raw_reports_unavailable_offsets(monkeypatch):
    """Without DWARF member offsets the walk states why it cannot run."""
    layout = _layout(monkeypatch)
    monkeypatch.setattr(diagnostics, "member_offset", _offsets_missing(("pxNext",)))

    walk = diagnostics.walk_list_raw(0x20000000, layout)

    assert walk.incomplete_reason == "list member offsets unavailable"
    assert walk.items == [] and not walk.corrupt


def test_walk_list_raw_reports_an_unreadable_item(monkeypatch):
    """A cut item block stops the walk with the item address."""
    head, item = 0x20000000, 0x20000020
    end = head + _END_OFFSET
    mem = {
        head: struct.pack("<II", 1, end),
        end: struct.pack("<III", 0xFFFFFFFF, item, end),
        item: struct.pack("<I", 0),
    }
    _patch_mem(monkeypatch, mem)
    layout = _layout(monkeypatch)

    walk = diagnostics.walk_list_raw(head, layout)

    assert walk.corrupt
    assert walk.corrupt_reason == f"unreadable list item at {item:#x}"
    assert walk.items == [item]


def test_list_checks_skip_without_a_container(monkeypatch):
    """An unlinked task has no list, so every list check is skipped."""
    layout = _layout(monkeypatch)

    results = diagnostics.list_checks(None, layout)

    assert [check for check, _status in results] == list(diagnostics._LIST_CHECK_NAMES)
    assert {status for _check, status in results} == {"skipped: no container list"}


def test_list_checks_skip_without_offsets(monkeypatch):
    """A layout whose list members are unresolved skips, never fails."""
    layout = _layout(monkeypatch)
    monkeypatch.setattr(diagnostics, "member_offset", _offsets_missing(("pxNext",)))

    results = diagnostics.list_checks(0x20000000, layout)

    assert {status for _check, status in results} == {
        "skipped: list offsets unavailable"
    }


def test_list_checks_skip_unreadable_sentinel_and_count(monkeypatch):
    """Unreadable List_t fields are stated skips, not fabricated values."""
    _patch_mem(monkeypatch, {})
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(0x20000000, layout))

    assert results["ListInit"] == "skipped: unreadable"
    assert results["ListCount"] == "skipped: unreadable"
    assert results["ListIntegrity"].startswith("fail: unreadable list head")


def test_list_checks_skip_an_unreadable_smp_index(monkeypatch):
    """pxIndex is verified only on SMP builds, and only when readable."""
    head = 0x20000000
    mem = {head: struct.pack("<I", 0)}
    _patch_mem(monkeypatch, mem)
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIndex"] == "skipped: unreadable"


def test_list_checks_report_a_corrupt_walk_on_every_cursor_check(monkeypatch):
    """One corrupt walk fails integrity, count and index together."""
    head = 0x20000000
    _patch_mem(monkeypatch, {head: struct.pack("<II", 3, head + _END_OFFSET)})
    layout = _layout(monkeypatch, smp=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIntegrity"].startswith("fail: unreadable list head")
    assert results["ListCount"].startswith("fail: walk corrupt")
    assert results["ListIndex"].startswith("fail: walk corrupt")


def test_list_integrity_bytes_skip_without_the_member_offsets(monkeypatch):
    """The gated integrity members must resolve before they are compared."""
    head = 0x20000000
    _patch_mem(monkeypatch, _list_mem(head, count=0, items=[]))
    layout = _layout(monkeypatch, list_integrity_check=True)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIntegrityBytes"] == "skipped: unreadable"


def test_list_integrity_bytes_skip_when_the_values_are_unreadable(monkeypatch):
    """A resolved offset with an unreadable value is a skip, not a mismatch."""
    head = 0x20000000
    _patch_mem(monkeypatch, _list_mem(head, count=0, items=[]))
    layout = _layout(monkeypatch, list_integrity_check=True)
    monkeypatch.setattr(diagnostics, "member_offset", _integrity_offsets)

    results = dict(diagnostics.list_checks(head, layout))

    assert results["ListIntegrityBytes"] == "skipped: unreadable"


def test_task_checks_skip_both_items_when_the_state_item_is_unreadable(monkeypatch):
    """A TCB whose state item cannot be read skips its item checks."""
    mem = {0x1000: b"\xa5" * 64}
    tcb = _FakeTcb(
        state_item=None,
        event_item=_FakeItem(owner=0x400),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    assert results["ItemOwner"] == "skipped: unreadable"
    assert results["ItemContainer"] == "skipped: unreadable"
    assert results["StackFillPresent"] == "ok"


def test_task_checks_report_both_item_owner_mismatches(monkeypatch):
    """Both list items are stamped by the kernel, so both are verified."""
    mem = {0x1000: b"\xa5" * 64}
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x20000040, container=0),
        event_item=_FakeItem(owner=0x20000050),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    status = dict(diagnostics.task_checks(tcb, 0x400, layout))["ItemOwner"]

    assert "state item pvOwner=0x20000040" in status
    assert "event item pvOwner=0x20000050" in status


def test_task_checks_skip_item_owner_when_both_owners_are_unreadable(monkeypatch):
    """Neither item carrying a readable owner is a skip, not a pass."""
    mem = {0x1000: b"\xa5" * 64}
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=None, container=0),
        event_item=_FakeItem(owner=None),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    assert results["ItemOwner"] == "skipped: unreadable"


def test_task_checks_skip_an_unreadable_container(monkeypatch):
    """A linked item with no readable pxContainer cannot be verified."""
    mem = {0x1000: b"\xa5" * 64}
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=None),
        event_item=_FakeItem(owner=0x400),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, mem, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout))

    assert results["ItemContainer"] == "skipped: unreadable"


def test_task_checks_report_a_corrupt_container_walk(monkeypatch):
    """A container whose chain is corrupt fails instead of claiming a match."""
    head = 0x20000000
    _patch_mem(monkeypatch, {head: struct.pack("<II", 1, head + _END_OFFSET)})
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=head, address=0x20000040),
        event_item=_FakeItem(owner=0x400),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, {0x1000: b"\xa5" * 64}, smp=True)

    status = dict(diagnostics.task_checks(tcb, 0x400, layout))["ItemContainer"]

    assert status.startswith("fail: container walk corrupt")


def test_task_checks_skip_a_truncated_container_walk(monkeypatch):
    """Reaching the traversal bound is a skip, never a missing-item failure."""
    head = 0x20000000
    first, second = 0x20000020, 0x20000040
    mem = _list_mem(head, count=2, items=[first, second])
    _patch_mem(monkeypatch, mem)
    tcb = _FakeTcb(
        state_item=_FakeItem(owner=0x400, container=head, address=second),
        event_item=_FakeItem(owner=0x400),
        stack_base=0x1000,
        top=0x1040,
    )
    layout = _patch_task(monkeypatch, tcb, {**mem, 0x1000: b"\xa5" * 64}, smp=True)

    results = dict(diagnostics.task_checks(tcb, 0x400, layout, max_count=1))

    assert results["ItemContainer"] == "skipped: traversal bound reached"
    assert results["ListIntegrity"] == "skipped: traversal bound reached"


def test_build_prefills_stacks_degrades_on_unreadable_populations(monkeypatch):
    """Unreadable members are skipped; a readable fill anywhere proves the build."""
    layout = _layout(monkeypatch)

    def unreadable(_layout):
        raise TARGET_ACCESS_ERRORS[0]("cannot read the task lists")

    monkeypatch.setattr(diagnostics, "iter_tasks", unreadable)
    assert diagnostics._build_prefills_stacks(layout) is False

    tasks = [
        _FakeTcb(_FakeItem(0x400), _FakeItem(0x400), None, 0x1040),
        _FakeTcb(_FakeItem(0x400), _FakeItem(0x400), 0x2000, None),
        _FakeTcb(_FakeItem(0x400), _FakeItem(0x400), 0x3000, 0x3000),
        _FakeTcb(_FakeItem(0x400), _FakeItem(0x400), 0x5000, 0x5040),
        _FakeTcb(_FakeItem(0x400), _FakeItem(0x400), 0x4000, 0x4040),
    ]
    _patch_mem(monkeypatch, {0x4000: b"\xa5" * 64})
    monkeypatch.setattr(
        diagnostics,
        "read_field",
        lambda value, _sl, field: {
            "stack_base": value.stack_base,
            "top_of_stack": value.top_of_stack,
            "stack_end": value.stack_end,
        }.get(field),
    )
    values = iter(tasks)
    monkeypatch.setattr(
        diagnostics,
        "iter_tasks",
        lambda _layout: [(value, "Ready", 0) for value in values],
    )

    assert diagnostics._build_prefills_stacks(layout) is True


def test_stack_fill_present_skips_unreadable_and_empty_windows(monkeypatch):
    """A TCB without a readable stack span is skipped with its reason."""
    sl = object()

    def fill(base, top, stack_end=None):
        def fake_read_field(_value, _sl, field):
            return {
                "stack_base": base,
                "top_of_stack": top,
                "stack_end": stack_end,
            }.get(field)

        monkeypatch.setattr(diagnostics, "read_field", fake_read_field)
        return diagnostics._stack_fill_present(object(), sl, layout)

    layout = _layout(monkeypatch, smp=True)
    _patch_mem(monkeypatch, {})

    assert fill(None, 0x1040) == ("StackFillPresent", "skipped: unreadable")
    assert fill(0x1000, None) == ("StackFillPresent", "skipped: unreadable")
    assert fill(0x1000, 0x1000) == ("StackFillPresent", "skipped: empty window")
    assert fill(0x1000, 0x1040) == ("StackFillPresent", "skipped: unreadable")


# ---------------------------------------------------------------------------
# NextUnblockTime, HeapCrossCheck and the suspended counter
# ---------------------------------------------------------------------------


def _patch_next_unblock(monkeypatch, *, symbols, walk, values=None, **config):
    """Wire the delayed-list front: symbols, raw walk and item values."""
    layout = _layout(monkeypatch, **config)
    monkeypatch.setattr(diagnostics, "lookup_symbol", lambda name: symbols.get(name))
    monkeypatch.setattr(diagnostics, "walk_list_raw", lambda *_args, **_kw: walk)
    monkeypatch.setattr(
        diagnostics,
        "safe_dereference",
        lambda value: object() if value is symbols.get("pxDelayedTaskList") else None,
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x3000)
    reads = dict(values or {})
    monkeypatch.setattr(
        diagnostics,
        "read_uint_at",
        lambda address, _size, **_kw: reads.get(address),
    )
    return layout


def test_next_unblock_skips_an_unreadable_scheduler_state(monkeypatch):
    """An unreadable xSchedulerRunning cannot be treated as running."""
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={"xSchedulerRunning": None},
        walk=diagnostics.ListWalk(items=[], owners=[]),
    )

    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "skipped: scheduler state unreadable",
    )


def test_next_unblock_reports_a_corrupt_delayed_list(monkeypatch):
    """A corrupt delayed chain fails with the walk's own reason."""
    walk = diagnostics.ListWalk(corrupt=True, corrupt_reason="list cycle at 0x3000")
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={"xSchedulerRunning": 1, "uxSchedulerSuspended": 0},
        walk=walk,
    )

    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "fail: delayed list corrupt (list cycle at 0x3000)",
    )


def test_next_unblock_skips_a_truncated_delayed_list(monkeypatch):
    """A bounded walk cannot prove the earliest wake time."""
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={"xSchedulerRunning": 1, "uxSchedulerSuspended": 0},
        walk=diagnostics.ListWalk(items=[], owners=[], truncated=True),
    )

    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "skipped: traversal bound reached",
    )


def test_next_unblock_skips_without_list_offsets(monkeypatch):
    """The tick-width read needs the item-value offset."""
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={"xSchedulerRunning": 1, "uxSchedulerSuspended": 0},
        walk=diagnostics.ListWalk(items=[0x3100], owners=[0]),
    )
    monkeypatch.setattr(diagnostics, "member_offset", _offsets_missing(("pxNext",)))

    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "skipped: list offsets unavailable",
    )


def test_next_unblock_skips_an_unreadable_item_value(monkeypatch):
    """An unreadable xItemValue on the delayed front is a skip."""
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={"xSchedulerRunning": 1, "uxSchedulerSuspended": 0},
        walk=diagnostics.ListWalk(items=[0x3100], owners=[0]),
    )

    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "skipped: unreadable",
    )


def test_next_unblock_skips_an_unreadable_cached_deadline(monkeypatch):
    """An unreadable xNextTaskUnblockTime cannot be compared."""
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={"xSchedulerRunning": 1, "uxSchedulerSuspended": 0},
        walk=diagnostics.ListWalk(items=[], owners=[]),
    )

    assert diagnostics._next_unblock_check(layout) == (
        "NextUnblockTime",
        "skipped: unreadable",
    )


def test_next_unblock_accepts_an_empty_delayed_list(monkeypatch):
    """An empty delayed list means portMAX_DELAY, so any cache is in time."""
    layout = _patch_next_unblock(
        monkeypatch,
        symbols={
            "xSchedulerRunning": 1,
            "uxSchedulerSuspended": 0,
            "xNextTaskUnblockTime": 0xFFFFFFFF,
        },
        walk=diagnostics.ListWalk(items=[], owners=[]),
    )

    assert diagnostics._next_unblock_check(layout) == ("NextUnblockTime", "ok")


def test_heap_cross_check_maps_each_verdict(monkeypatch):
    """ok/mismatch/unavailable/corrupt each map onto their own verdict."""
    layout = _layout(monkeypatch)

    def snapshot(verdict):
        monkeypatch.setattr(
            diagnostics,
            "heap_snapshot",
            lambda _layout: types.SimpleNamespace(cross_check=verdict),
        )
        return diagnostics._heap_cross_check(layout)

    assert snapshot("ok") == ("HeapCrossCheck", "ok")
    assert snapshot("mismatch: free=1 linear=2") == (
        "HeapCrossCheck",
        "fail: mismatch: free=1 linear=2",
    )
    assert snapshot("unavailable: heap not initialised") == (
        "HeapCrossCheck",
        "skipped: heap not initialised",
    )
    assert snapshot("corrupt: heap walk cycle") == (
        "HeapCrossCheck",
        "fail: corrupt: heap walk cycle",
    )

    def unreadable(_layout):
        raise TARGET_ACCESS_ERRORS[0]("cannot read the heap")

    monkeypatch.setattr(diagnostics, "heap_snapshot", unreadable)
    assert diagnostics._heap_cross_check(layout) == (
        "HeapCrossCheck",
        "skipped: unreadable",
    )


def test_system_checks_skip_unreadable_task_lists_and_suspend_counter(monkeypatch):
    """Unreadable system inputs degrade to explicit skips."""
    monkeypatch.setattr(
        diagnostics, "heap_snapshot", lambda _layout: SimpleNamespace(cross_check="ok")
    )
    layout = _patch_system(
        monkeypatch,
        symbols={"uxCurrentNumberOfTasks": 2, "uxSchedulerSuspended": None},
        task_count=2,
        mem={},
        delayed_head=None,
    )

    results = dict(diagnostics.system_checks(layout))

    assert results["TaskCount"] == "ok"
    assert results["SchedulerSuspended"] == "skipped: unreadable"

    def unreadable(_layout):
        raise TARGET_ACCESS_ERRORS[0]("cannot read the task lists")

    monkeypatch.setattr(diagnostics, "iter_tasks", unreadable)
    results = dict(diagnostics.system_checks(layout))

    assert results["TaskCount"] == "skipped: task lists unreadable"


# ---------------------------------------------------------------------------
# timer_checks
# ---------------------------------------------------------------------------


_PRESENT = object()


def _patch_timer_checks(
    monkeypatch,
    fields: dict,
    *,
    queue=_PRESENT,
    message_type=_PRESENT,
    item_size=_PRESENT,
    expected_size: int | None = 32,
):
    """Wire one timer's raw reads and the daemon queue comparison."""
    layout = _layout(monkeypatch)
    active_queue = object() if queue is _PRESENT else queue
    active_type = object() if message_type is _PRESENT else message_type
    queue_fields = dict(fields)
    if item_size is not _PRESENT:
        queue_fields.setdefault("item_size", item_size)
    monkeypatch.setattr(
        diagnostics,
        "read_field",
        lambda value, _sl, field: (
            queue_fields.get(field) if value is active_queue else fields.get(field)
        ),
    )
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)
    monkeypatch.setattr(
        diagnostics,
        "lookup_symbol",
        lambda name: active_queue if name == layout.symbols["timer_queue"] else None,
    )
    monkeypatch.setattr(
        diagnostics,
        "safe_dereference",
        lambda value: value if value is active_queue else None,
    )
    monkeypatch.setattr(diagnostics, "lookup_type", lambda _name: active_type)
    monkeypatch.setattr(diagnostics, "type_size", lambda _type: expected_size)
    return layout


def test_timer_checks_pass_on_a_consistent_timer(monkeypatch):
    """An active, linked timer with a live callback and queue passes."""
    layout = _patch_timer_checks(
        monkeypatch,
        {"status": 0x01, "container": 0x4000, "period": 100, "callback": 0x8000},
        item_size=32,
    )

    results = dict(diagnostics.timer_checks(object(), layout))

    assert results == {
        "StatusListSync": "ok",
        "Period": "ok",
        "Callback": "ok",
        "TimerQueueItemSize": "ok",
    }


def test_timer_checks_report_a_queued_command_and_bad_cells(monkeypatch):
    """Status/list disagreement, a zero period and a NULL callback all fail."""
    layout = _patch_timer_checks(
        monkeypatch,
        {"status": 0x01, "container": 0, "period": 0, "callback": 0},
        item_size=16,
    )

    results = dict(diagnostics.timer_checks(object(), layout))

    assert results["StatusListSync"].startswith("fail: ucStatus and the active list")
    assert results["Period"] == "fail: period is 0 ticks"
    assert results["Callback"] == "fail: callback is NULL"
    assert results["TimerQueueItemSize"] == (
        "fail: queue item size 16 != sizeof(DaemonTaskMessage_t) 32"
    )


def test_timer_checks_skip_unreadable_cells(monkeypatch):
    """Unreadable ucStatus/container/period/callback are stated skips."""
    layout = _patch_timer_checks(monkeypatch, {})

    results = dict(diagnostics.timer_checks(object(), layout))

    assert results["StatusListSync"] == "skipped: unreadable"
    assert results["Period"] == "skipped: unreadable"
    assert results["Callback"] == "skipped: unreadable"


def test_timer_checks_skip_an_unavailable_queue(monkeypatch):
    """Without the daemon queue or its message type nothing is compared."""
    layout = _patch_timer_checks(monkeypatch, {"status": 0, "container": 0}, queue=None)

    result = dict(diagnostics.timer_checks(object(), layout))["TimerQueueItemSize"]

    assert result == "skipped: unreadable"

    layout = _patch_timer_checks(monkeypatch, {}, message_type=None)
    assert (
        dict(diagnostics.timer_checks(object(), layout))["TimerQueueItemSize"]
        == "skipped: unreadable"
    )


def test_timer_checks_skip_an_unsized_message_type(monkeypatch):
    """A message type without a size ends the comparison early."""
    layout = _patch_timer_checks(monkeypatch, {}, expected_size=None)

    results = diagnostics.timer_checks(object(), layout)

    assert dict(results)["TimerQueueItemSize"] == "skipped: unreadable"
    assert len(results) == 4


def test_timer_checks_skip_an_unreadable_queue_item_size(monkeypatch):
    """A queue whose uxItemSize cannot be read is skipped, not compared."""
    layout = _patch_timer_checks(
        monkeypatch, {"status": 0, "container": 0}, item_size=None
    )

    assert (
        dict(diagnostics.timer_checks(object(), layout))["TimerQueueItemSize"]
        == "skipped: unreadable"
    )


# ---------------------------------------------------------------------------
# render_checks resolution branches
# ---------------------------------------------------------------------------


def test_checks_route_warns_on_an_ambiguous_legacy_resolution(monkeypatch):
    """A patched resolver that finds two matches must refuse to pick one."""
    captured = _selected(monkeypatch)
    warnings = []
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [])
    monkeypatch.setattr(diagnostics, "resolve_object", lambda *_args: None)
    monkeypatch.setattr(
        diagnostics,
        "resolve_object_ref",
        lambda *_args, **_kwargs: SimpleNamespace(
            status="ambiguous", message="'q' matches 2 queues", value=None
        ),
    )

    diagnostics.render_checks("queue", "q")

    assert warnings == ["'q' matches 2 queues"]
    assert not captured


def test_checks_route_uses_a_resolved_legacy_object(monkeypatch):
    """A unique legacy resolution renders only the resolved object."""
    captured = _selected(monkeypatch)
    found = SimpleNamespace(name="q", address=0x2000, kind="queue", inferred_kind=False)
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [found])
    monkeypatch.setattr(diagnostics, "resolve_object", lambda *_args: found)
    monkeypatch.setattr(
        diagnostics,
        "resolve_object_ref",
        lambda *_args, **_kwargs: SimpleNamespace(
            status="found", message="", value=found
        ),
    )
    monkeypatch.setattr(diagnostics, "_refine_queue_object", lambda obj, _layout: obj)
    monkeypatch.setattr(adapter, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(diagnostics, "queue_checks", lambda *_args: [("Count", "ok")])

    diagnostics.render_checks("queue", "q")

    assert captured[0][0] == [["q@0x2000", "Count", "ok", "-"]]


def test_checks_route_warns_on_an_ambiguous_discovered_kind(monkeypatch):
    """Ambiguity among discovered objects is refused for every other kind."""
    captured = _selected(monkeypatch)
    warnings = []
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [])
    monkeypatch.setattr(
        diagnostics,
        "resolve_object_ref",
        lambda *_args, **_kwargs: SimpleNamespace(
            status="ambiguous", message=None, value=None
        ),
    )

    diagnostics.render_checks("timer", "t")

    assert warnings == ["ambiguous timer reference 't'"]
    assert not captured


def test_queue_checks_skip_unreadable_fields(monkeypatch):
    """Unreadable queue scalars are stated skips, never silent passes."""
    layout = _layout(monkeypatch)
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x2000)
    monkeypatch.setattr(diagnostics, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(diagnostics, "read_int", lambda value: value)

    def check(kind: str, fields: dict) -> dict[str, str]:
        monkeypatch.setattr(
            diagnostics,
            "read_field",
            lambda _value, _sl, field, _fields=fields: _fields.get(field),
        )
        return dict(diagnostics.queue_checks(object(), kind, layout))

    mutex = check(
        "mutex",
        {
            "head": 0x2000,
            "item_size": 4,
            "length": None,
            "count": None,
            "mutex_holder": None,
            "rx_lock": None,
            "tx_lock": None,
        },
    )
    assert mutex["Count"] == "skipped: unreadable"
    assert mutex["MutexAccounting"] == "skipped: unreadable"
    assert mutex["QueueLock"] == "skipped: unreadable"

    semaphore = check(
        "semaphore",
        {"head": None, "item_size": 4, "length": 1, "count": 0, "rx_lock": -1},
    )
    assert semaphore["SemaphoreSelfHead"] == "skipped: unreadable"
    assert semaphore["Storage"] == "skipped: not a data queue"


def test_system_task_count_skips_an_unreadable_counter(monkeypatch):
    """An unreadable uxCurrentNumberOfTasks cannot be compared."""
    monkeypatch.setattr(
        diagnostics, "heap_snapshot", lambda _layout: SimpleNamespace(cross_check="ok")
    )
    layout = _patch_system(
        monkeypatch,
        symbols={"uxCurrentNumberOfTasks": None, "uxSchedulerSuspended": None},
        task_count=1,
        mem={},
        delayed_head=None,
    )

    results = dict(diagnostics.system_checks(layout))

    assert results["TaskCount"] == "skipped: unreadable"


def test_checks_refuse_to_run_before_init(monkeypatch):
    """Without an active FreeRTOS adapter the route states what to run."""
    warnings: list[str] = []
    monkeypatch.setattr(diagnostics, "active", lambda: object())
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    monkeypatch.setattr(
        diagnostics,
        "print_table",
        lambda *_args: (_ for _ in ()).throw(AssertionError("must not render")),
    )

    diagnostics.render_checks("system", None)

    assert warnings == ["run `gdr init freertos <version>` first"]


def _found(kind: str, address: int, name: str) -> DiscoveredObject:
    return DiscoveredObject(kind=kind, address=address, name=name, source="symbol")


def test_streambuffer_checks_delegate_to_bounds_check(monkeypatch):
    """The native value and discovered identity reach the shared bounds check."""
    layout = _layout(monkeypatch)
    obj = _found("streambuffer", 0x2000, "sb0")
    value = object()
    converted = object()
    calls = []
    monkeypatch.setattr(
        diagnostics,
        "value_to_stream_buffer_object",
        lambda raw, found, active_layout: (
            calls.append((raw, found, active_layout)) or converted
        ),
    )
    monkeypatch.setattr(
        diagnostics,
        "bounds_check",
        lambda model, raw, active_layout: (
            calls.append((model, raw, active_layout)) or "ok"
        ),
    )

    assert diagnostics.streambuffer_checks(obj, value, layout) == [
        ("BoundsCheck", "ok")
    ]
    assert calls == [(value, obj, layout), (converted, value, layout)]
    assert diagnostics.streambuffer_checks(obj, None, layout) == [
        ("BoundsCheck", "skipped: unreadable")
    ]


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"size": 16, "buffer": 0x3000, "head": 2, "tail": 8}, "ok"),
        (
            {"size": 16, "buffer": 0x3000, "head": 16, "tail": 8},
            "fail: xHead/xTail outside [0, xLength)",
        ),
        (
            {"size": 16, "buffer": 0, "head": 2, "tail": 8},
            "fail: pucBuffer is NULL on a live buffer",
        ),
        ({"size": 0, "buffer": 0}, "skipped: deleted buffer"),
        (
            {"size": None, "buffer": None, "head": None, "tail": None},
            "skipped: unreadable",
        ),
    ],
)
def test_streambuffer_scope_reports_native_verdicts(monkeypatch, fields, expected):
    """Healthy, corrupt, deleted and unreadable buffers use native BoundsCheck."""
    from freertos import objects

    selected = adapter.FreeRtosAdapter(
        build_layout(FreeRtosConfig(stream_buffers=True))
    )
    monkeypatch.setattr(diagnostics, "active", lambda: selected)
    obj = _found("streambuffer", 0x2000, "sb0")
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [obj])
    monkeypatch.setattr(adapter, "_cast_object", lambda *_args: object())
    monkeypatch.setattr(objects, "read_int", lambda raw: raw)
    monkeypatch.setattr(objects, "message_length_size", lambda: (4, True))
    monkeypatch.setattr(
        objects, "read_field", lambda _value, _layout, field: fields.get(field)
    )
    monkeypatch.setattr(
        diagnostics, "warn", lambda _message: pytest.fail("unexpected warning")
    )
    monkeypatch.setattr(diagnostics, "info", lambda _message: None)
    rows = []
    monkeypatch.setattr(
        diagnostics, "print_table", lambda value, _headers: rows.extend(value)
    )

    diagnostics.render_checks(" SB ", "sb0")

    assert len(rows) == 1
    assert rows[0][:3] == ["sb0@0x2000", "BoundsCheck", expected.partition(":")[0]]
    assert rows[0][3] == (expected.partition(":")[2].strip() or "-")


def test_collect_check_rejects_unknown_scopes_and_non_object_targets():
    """Scope spelling is stripped and case-folded; non-object targets are illegal."""
    from core.presentation import CheckScopeError

    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    for scope, target in (
        ("unknown", None),
        ("all", "x"),
        ("system", "x"),
        ("heap", "x"),
    ):
        with pytest.raises(CheckScopeError):
            diagnostics.collect_check_report(selected, scope, target)


def test_collect_check_heap_preserves_verdict_classes(monkeypatch):
    """Explicit heap keeps its dedicated CrossCheck under the heap scope."""
    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    cases: list[tuple[str, Literal["ok", "fail", "skipped"], str]] = [
        ("ok", "ok", ""),
        ("mismatch: free-list differs", "fail", "mismatch: free-list differs"),
        ("unavailable: heap_3 wraps libc", "skipped", "unavailable: heap_3 wraps libc"),
        ("corrupt", "fail", "corrupt"),
    ]
    for verdict, expected, detail in cases:
        monkeypatch.setattr(
            diagnostics,
            "heap_snapshot",
            lambda _layout, value=verdict: SimpleNamespace(cross_check=value),
        )
        report = diagnostics.collect_check_report(selected, "heap")
        assert report.findings == [
            diagnostics.CheckFinding("CrossCheck", expected, detail, "heap")
        ]


def test_collect_check_empty_and_warning_reports(monkeypatch):
    """Explicit empty scopes explain the selector; warnings suppress empty output."""
    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    monkeypatch.setattr(diagnostics, "discover", lambda *_args: [])
    monkeypatch.setattr(diagnostics, "symbol_object_addresses", lambda *_args: [])
    report = diagnostics.collect_check_report(selected, "streambuffer", "missing")
    assert isinstance(report, CheckReport)
    assert report.empty_message == "no streambuffer objects matched 'missing'"
    assert not report.findings and not report.warnings
    monkeypatch.setattr(diagnostics, "iter_tasks", lambda _layout: [])
    assert diagnostics.collect_check_report(selected, "task").empty_message == (
        "no task objects matched None"
    )
    monkeypatch.setattr(
        diagnostics,
        "resolve_object_ref",
        lambda *_args, **_kwargs: SimpleNamespace(
            status="ambiguous", message="two sb0", value=None
        ),
    )
    report = diagnostics.collect_check_report(selected, "sb", "sb0")
    assert report.warnings == ["two sb0"] and report.empty_message is None


def test_collect_check_all_orders_stages_and_uses_one_discovery(monkeypatch):
    """The full sweep runs system once, tasks once and each enabled object stage."""
    selected = adapter.FreeRtosAdapter(
        build_layout(
            FreeRtosConfig(
                queue_support=True,
                timers=True,
                event_groups=True,
                stream_buffers=True,
            )
        )
    )
    calls = []
    progress = []
    heap_calls = []
    monkeypatch.setattr(
        diagnostics,
        "system_checks",
        lambda _layout: calls.append("system") or [("HeapCrossCheck", "ok")],
    )
    monkeypatch.setattr(
        diagnostics,
        "heap_snapshot",
        lambda _layout: heap_calls.append(1) or SimpleNamespace(cross_check="ok"),
    )
    monkeypatch.setattr(
        diagnostics,
        "iter_tasks",
        lambda _layout: calls.append("task") or [(object(), "Ready", None)],
    )
    monkeypatch.setattr(diagnostics, "value_address", lambda _value: 0x1000)
    monkeypatch.setattr(diagnostics, "task_name_at", lambda *_args: "worker")
    monkeypatch.setattr(
        diagnostics, "task_checks", lambda *_args: [("ItemOwner", "ok")]
    )
    buckets = {
        kind: [_found(kind, 0x2000 + index * 0x100, kind)]
        for index, kind in enumerate(diagnostics._OBJECT_CHECK_SCOPES)
    }

    def discover(_layout):
        pytest.fail("all must not call per-kind discover")

    def discover_all(_layout):
        calls.append("discover")
        return buckets

    monkeypatch.setattr(diagnostics, "discover", discover)
    monkeypatch.setattr(diagnostics, "discover_all", discover_all)
    monkeypatch.setattr(diagnostics, "_refine_queue_object", lambda obj, _layout: obj)
    monkeypatch.setattr(
        adapter, "_cast_object", lambda address, kind, _layout: (address, kind)
    )
    checkers = {
        "queue": ("queue_checks", "Count"),
        "semaphore": ("queue_checks", "Count"),
        "mutex": ("queue_checks", "Count"),
        "timer": ("timer_checks", "Period"),
        "eventgroup": ("event_checks", "EventWaiterSatisfied"),
        "streambuffer": ("streambuffer_checks", "BoundsCheck"),
    }
    for checker, name in checkers.values():
        monkeypatch.setattr(
            diagnostics,
            checker,
            lambda *_args, name=name: [(name, "ok")],
        )

    report = diagnostics.collect_check_report(
        selected,
        " ALL ",
        on_progress=lambda *args: progress.append(args),
    )

    assert calls == ["system", "task", "discover"]
    assert heap_calls == []
    assert progress == [
        (index, 8, label)
        for index, label in enumerate(
            ("system", "task", *diagnostics._OBJECT_CHECK_SCOPES), 1
        )
    ]
    assert [finding.scope for finding in report.findings] == [
        "system",
        "worker@0x1000",
        *(
            f"{kind}@{0x2000 + index * 0x100:#x}"
            for index, kind in enumerate(diagnostics._OBJECT_CHECK_SCOPES)
        ),
    ]
    assert not report.warnings and report.empty_message is None


def test_collect_check_all_omits_disabled_and_empty_subsystems(monkeypatch):
    """Disabled buckets stay omitted; enabled empty buckets add no rows or notes."""
    selected = adapter.FreeRtosAdapter(
        build_layout(FreeRtosConfig(queue_support=True, timers=True))
    )
    monkeypatch.setattr(
        diagnostics, "system_checks", lambda _layout: [("TaskCount", "ok")]
    )
    monkeypatch.setattr(diagnostics, "iter_tasks", lambda _layout: [])
    discovery_calls = []
    monkeypatch.setattr(
        diagnostics,
        "discover_all",
        lambda _layout: discovery_calls.append(1) or {},
    )
    monkeypatch.setattr(diagnostics, "_object_findings", lambda *_args: ([], []))
    progress = []

    report = diagnostics.collect_check_report(
        selected, "all", on_progress=lambda *args: progress.append(args)
    )

    assert [stage[2] for stage in progress] == [
        "system",
        "task",
        "queue",
        "semaphore",
        "mutex",
        "timer",
    ]
    assert len(report.findings) == 1 and not report.warnings
    assert report.empty_message is None and discovery_calls == [1]


def test_collect_check_all_includes_nonempty_disabled_bucket(monkeypatch):
    """Discovery evidence wins over a stale disabled config probe."""
    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    monkeypatch.setattr(diagnostics, "system_checks", lambda _layout: [])
    monkeypatch.setattr(diagnostics, "iter_tasks", lambda _layout: [])
    monkeypatch.setattr(
        diagnostics,
        "discover_all",
        lambda _layout: {"streambuffer": [_found("streambuffer", 0x2000, "sb0")]},
    )
    monkeypatch.setattr(
        diagnostics,
        "_object_findings",
        lambda *_args: (
            [diagnostics.CheckFinding("BoundsCheck", "ok", scope="sb0@0x2000")],
            [],
        ),
    )

    report = diagnostics.collect_check_report(selected, "all")

    assert [finding.name for finding in report.findings] == ["BoundsCheck"]


@pytest.mark.parametrize(
    "broken", ["system", "task", *diagnostics._OBJECT_CHECK_SCOPES]
)
def test_collect_check_all_isolates_each_stage(monkeypatch, broken):
    """An unreadable subsystem becomes skipped without aborting later stages."""
    selected = adapter.FreeRtosAdapter(
        build_layout(
            FreeRtosConfig(
                queue_support=True,
                timers=True,
                event_groups=True,
                stream_buffers=True,
            )
        )
    )
    visited = []

    def system(_layout):
        visited.append("system")
        if broken == "system":
            raise TypeError("system unreadable")
        return [("TaskCount", "ok")]

    def tasks(_layout):
        visited.append("task")
        if broken == "task":
            raise TypeError("task unreadable")
        return []

    def object_findings(kind, *_args):
        visited.append(kind)
        if kind == broken:
            raise TypeError(f"{kind} unreadable")
        return [], []

    monkeypatch.setattr(diagnostics, "system_checks", system)
    monkeypatch.setattr(diagnostics, "iter_tasks", tasks)
    monkeypatch.setattr(diagnostics, "discover_all", lambda _layout: {})
    monkeypatch.setattr(diagnostics, "_object_findings", object_findings)

    report = diagnostics.collect_check_report(selected, "all")

    skipped = [finding for finding in report.findings if finding.verdict == "skipped"]
    assert skipped == [
        diagnostics.CheckFinding(
            f"{broken.capitalize()}Checks", "skipped", f"{broken} unreadable", broken
        )
    ]
    assert visited[-1] == "streambuffer"


def test_collect_check_all_isolates_discovery_failure(monkeypatch):
    """Discovery failure is reported separately and object stages are omitted."""
    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig(queue_support=True)))
    visited = []
    monkeypatch.setattr(
        diagnostics, "system_checks", lambda _layout: visited.append("system") or []
    )
    monkeypatch.setattr(
        diagnostics, "iter_tasks", lambda _layout: visited.append("task") or []
    )

    def broken(_layout):
        raise TypeError("discovery unreadable")

    monkeypatch.setattr(diagnostics, "discover_all", broken)
    progress = []

    report = diagnostics.collect_check_report(
        selected, "all", on_progress=lambda *args: progress.append(args)
    )

    assert visited == ["system", "task"]
    assert [stage[2] for stage in progress] == [
        "system",
        "task",
        "queue",
        "semaphore",
        "mutex",
    ]
    assert report.findings == [
        diagnostics.CheckFinding(
            "DiscoveryChecks", "skipped", "discovery unreadable", "objects"
        )
    ]


@pytest.mark.parametrize("running,suspended", [(0, 0), (1, 3)])
def test_collect_check_all_pre_scheduler_and_suspend_are_skips(
    monkeypatch, running, suspended
):
    """Startup and vTaskSuspendAll halts do not fail or abort the full sweep."""
    selected = adapter.FreeRtosAdapter(build_layout(FreeRtosConfig()))
    monkeypatch.setattr(diagnostics, "active", lambda: selected)
    layout = _patch_system(
        monkeypatch,
        symbols={"uxSchedulerSuspended": suspended, "xNextTaskUnblockTime": 0},
        task_count=0,
        mem={},
        delayed_head=None,
    )
    selected.layout = layout
    if running == 0:
        symbols = {
            "xSchedulerRunning": 0,
            "uxSchedulerSuspended": suspended,
            "xNextTaskUnblockTime": 0,
        }
        monkeypatch.setattr(
            diagnostics, "lookup_symbol", lambda name: symbols.get(name)
        )
    heap_calls = []
    monkeypatch.setattr(
        diagnostics,
        "heap_snapshot",
        lambda _layout: heap_calls.append(1) or SimpleNamespace(cross_check="ok"),
    )
    monkeypatch.setattr(diagnostics, "discover_all", lambda _layout: {})
    monkeypatch.setattr(diagnostics, "info", lambda _message: None)
    monkeypatch.setattr(diagnostics, "print_table", lambda *_args: None)
    monkeypatch.setattr(
        diagnostics,
        "ProgressReporter",
        lambda: type(
            "Reporter",
            (),
            {
                "__enter__": lambda self: self,
                "__exit__": lambda *_: None,
                "update": lambda *_: None,
            },
        )(),
    )

    diagnostics.render_checks("all", None)

    report = diagnostics.collect_check_report(selected, "all")
    statuses = {finding.name: finding for finding in report.findings}
    assert statuses["HeapCrossCheck"].verdict == "ok"
    if running == 0:
        assert statuses["NextUnblockTime"].verdict == "skipped"
        assert statuses["NextUnblockTime"].detail == "scheduler not started"
    else:
        assert statuses["SchedulerSuspended"].verdict == "skipped"
        assert statuses["NextUnblockTime"].verdict == "skipped"
    assert len(heap_calls) == 2


def test_render_check_all_uses_progress_only_for_all(monkeypatch):
    """Only CLI all constructs a reporter; invalid scopes warn without a table."""
    captured = _selected(monkeypatch)
    callbacks = []
    real_collect = diagnostics.collect_check_report

    class Reporter:
        def __init__(self):
            callbacks.append("reporter")

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def update(self, *_args):
            callbacks.append("update")

    monkeypatch.setattr(diagnostics, "ProgressReporter", Reporter)
    monkeypatch.setattr(
        diagnostics,
        "collect_check_report",
        lambda *_args, **_kwargs: CheckReport(
            [diagnostics.CheckFinding("TaskCount", "ok", scope="system")]
        ),
    )
    diagnostics.render_checks(" ALL ", None)
    diagnostics.render_checks("system", None)
    assert callbacks == ["reporter"] and len(captured) == 2
    warnings = []
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    monkeypatch.setattr(diagnostics, "collect_check_report", real_collect)
    diagnostics.render_checks("unknown", None)
    assert warnings == ["unknown check scope 'unknown'"]


def test_render_check_empty_and_warning_reports_do_not_print_tables(monkeypatch):
    """Empty results print info only when no warning explains them."""
    _selected(monkeypatch)
    infos = []
    warnings = []
    monkeypatch.setattr(diagnostics, "info", infos.append)
    monkeypatch.setattr(diagnostics, "warn", warnings.append)
    monkeypatch.setattr(
        diagnostics,
        "collect_check_report",
        lambda *_args, **_kwargs: CheckReport(empty_message="nothing matched"),
    )
    diagnostics.render_checks("system", None)
    monkeypatch.setattr(
        diagnostics,
        "collect_check_report",
        lambda *_args, **_kwargs: CheckReport(
            warnings=["unavailable"], empty_message="hidden"
        ),
    )
    diagnostics.render_checks("system", None)
    diagnostics.render_checks("system", None)
    assert infos == ["nothing matched"]
    assert warnings == ["unavailable", "unavailable"]


@pytest.mark.parametrize(
    ("alias", "expected"),
    (
        ("thread", "task"),
        ("q", "queue"),
        ("sem", "semaphore"),
        ("mtx", "mutex"),
        ("eg", "eventgroup"),
        ("sb", "streambuffer"),
    ),
)
def test_normalize_check_scope_maps_short_aliases(alias, expected):
    """Short CLI and API scope aliases normalize to canonical FreeRTOS scopes."""
    assert diagnostics._normalize_check_scope(f" {alias.upper()} ") == expected
