"""Unit tests for shared kernel object reference resolution (name/symbol/address)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

import core.commands as commands_module
import core.gdb_bridge as gdb_bridge
import core.object_ref as object_ref
from core.gdb_bridge import lookup_symbols
from core.object_ref import (
    ObjectCandidate,
    ObjectResolution,
    resolve_object_ref,
    symbol_value_address,
)
from core.presentation import BacktraceReport, ObjectDetail


def test_resolve_object_ref_follows_name_symbol_address_tiers():
    first = ObjectCandidate(0x20001000, "obj1", "worker")
    second = ObjectCandidate(0x20002000, "obj2", None)
    symbols = {"g_worker": [0x20001000], "g_anon_handle": [0x20002000]}

    by_name = resolve_object_ref(
        "task", "worker", [first, second], symbol_addresses=lambda s: symbols.get(s, [])
    )
    assert by_name.status == "found"
    assert by_name.value == "obj1"
    assert by_name.matched_by == "name"

    by_sym = resolve_object_ref(
        "task",
        "g_anon_handle",
        [first, second],
        symbol_addresses=lambda s: symbols.get(s, []),
    )
    assert by_sym.status == "found"
    assert by_sym.value == "obj2"
    assert by_sym.matched_by == "symbol"

    by_hex = resolve_object_ref("task", "0x20002000", [first, second])
    assert by_hex.status == "found"
    assert by_hex.value == "obj2"
    assert by_hex.matched_by == "address"

    by_dec = resolve_object_ref("task", str(0x20002000), [first, second])
    assert by_dec.status == "found"
    assert by_dec.value == "obj2"
    assert by_dec.matched_by == "address"


def test_resolve_object_ref_reports_duplicate_name_and_duplicate_symbol():
    dup1 = ObjectCandidate(0x20001000, "a", "worker")
    dup2 = ObjectCandidate(0x20002000, "b", "worker")
    res_name = resolve_object_ref("task", "worker", [dup1, dup2])
    assert res_name.status == "ambiguous"
    assert res_name.ambiguous is True
    assert res_name.matched_by == "name"
    assert res_name.message is not None
    assert "0x20001000" in res_name.message
    assert "0x20002000" in res_name.message
    assert "unique symbol or address" in res_name.message

    a = ObjectCandidate(0x20003000, "a", "t1")
    b = ObjectCandidate(0x20004000, "b", "t2")
    res_sym = resolve_object_ref(
        "semaphore",
        "lock",
        [a, b],
        symbol_addresses=lambda s: [0x20003000, 0x20004000] if s == "lock" else [],
    )
    assert res_sym.status == "ambiguous"
    assert res_sym.matched_by == "symbol"
    assert res_sym.message is not None
    assert "0x20003000" in res_sym.message
    assert "0x20004000" in res_sym.message
    assert "explicit address" in res_sym.message


def test_symbol_value_address_distinguishes_null_pointer_struct_and_scalar(monkeypatch):
    fake_gdb = SimpleNamespace(
        TYPE_CODE_PTR=1,
        TYPE_CODE_STRUCT=2,
        TYPE_CODE_UNION=3,
        TYPE_CODE_INT=4,
        error=RuntimeError,
    )
    monkeypatch.setattr(gdb_bridge, "gdb", fake_gdb)

    def _val(code: int, int_val: int | None, addr: int):
        vtype = SimpleNamespace(
            code=code, strip_typedefs=lambda: SimpleNamespace(code=code)
        )
        return SimpleNamespace(type=vtype, _int=int_val, _addr=addr)

    null_ptr = _val(1, 0, 0x20009000)
    live_ptr = _val(1, 0x20001000, 0x20009000)
    static_struct = _val(2, None, 0x20002000)
    plain_int = _val(4, 0x20001000, 0x20009000)

    def _get_int(v: Any) -> int | None:
        return v._int

    def _get_addr(v: Any) -> int:
        return v._addr

    assert (
        symbol_value_address(null_ptr, safe_int_fn=_get_int, value_address_fn=_get_addr)
        is None
    )
    assert (
        symbol_value_address(live_ptr, safe_int_fn=_get_int, value_address_fn=_get_addr)
        == 0x20001000
    )
    assert (
        symbol_value_address(
            static_struct, safe_int_fn=_get_int, value_address_fn=_get_addr
        )
        == 0x20002000
    )
    assert (
        symbol_value_address(
            plain_int, safe_int_fn=_get_int, value_address_fn=_get_addr
        )
        is None
    )


def test_lookup_symbols_collects_multiple_file_static_symbols(monkeypatch):
    sym1 = SimpleNamespace(value=lambda: "v1")
    sym2 = SimpleNamespace(value=lambda: "v2")
    fake_gdb = SimpleNamespace(
        error=RuntimeError,
        lookup_global_symbol=lambda _name: None,
        lookup_static_symbols=lambda name: [sym1, sym2] if name == "lock" else [],
    )
    monkeypatch.setattr(gdb_bridge, "gdb", fake_gdb)
    assert lookup_symbols("lock") == ["v1", "v2"]
    assert lookup_symbols("bad()") == []


def test_commands_surface_ambiguity_in_backtrace_watch_and_render(monkeypatch):
    warnings: list[str] = []
    infos: list[str] = []
    monkeypatch.setattr(commands_module, "warn", warnings.append)
    monkeypatch.setattr(commands_module, "info", infos.append)
    monkeypatch.setattr(commands_module, "is_debug", lambda: False)

    ambiguous_msg = (
        "ambiguous task name 'worker' matches 2 objects (0x20001000, 0x20002000); "
        "specify a unique symbol or address"
    )
    report = BacktraceReport(
        task="worker",
        address=0,
        architecture="unknown",
        method="none",
        source="none",
        complete=False,
        stop_reason="ambiguous-target",
        truncated=False,
        max_depth=32,
        bounds="unknown",
        frames=[],
        messages=[ambiguous_msg],
    )
    commands_module.render_backtrace_report(report)
    assert warnings == [ambiguous_msg]

    class _Adapter:
        def object_counts(self):
            return {"task": 2}

        def resolve_target(self, _kind: str, _target: str):
            return ObjectResolution(status="ambiguous", message=ambiguous_msg)

        def object_detail(self, _kind: str, _target: str):
            return ObjectDetail(found=False, message=ambiguous_msg)

    monkeypatch.setattr(commands_module, "active", lambda: _Adapter())
    commands_module.clear()
    refusal = commands_module.add_watch("frt task worker", "task", "worker")
    assert refusal == ambiguous_msg

    commands_module._render_entry(
        _Adapter(), commands_module.Watch("task", "worker", "frt task worker")
    )
    assert infos[-1] == f"[gdr watch: frt task worker] {ambiguous_msg}"


def test_resolve_or_legacy_prefers_a_patched_legacy_lookup():
    calls: list[str] = []
    resolved = ObjectResolution("found", "object", 0x20001000, "name")

    def resolve_fn() -> ObjectResolution[str]:
        calls.append("resolve")
        return resolved

    def legacy_fn_ok() -> str | None:
        calls.append("legacy")
        return "legacy-object"

    def legacy_fn_missing() -> str | None:
        calls.append("legacy")
        return None

    patched = object_ref.resolve_or_legacy(resolve_fn, legacy_fn_ok, True)
    assert (patched.status, patched.value) == ("found", "legacy-object")
    missing = object_ref.resolve_or_legacy(resolve_fn, legacy_fn_missing, True)
    assert (missing.status, missing.value) == ("not_found", None)
    unpatched = object_ref.resolve_or_legacy(resolve_fn, legacy_fn_ok, False)
    assert unpatched is resolved
    assert calls == ["legacy", "legacy", "resolve"]


def test_symbol_addresses_for_extracts_non_zero_addresses(monkeypatch):
    seen: list[tuple[str, object]] = []
    addresses = {"struct": 0x20002000, "handle": 0x20001000, "null": None}

    def fake_lookup(name: str, *, single_lookup=None):
        seen.append((name, single_lookup))
        return list(addresses)

    def address_of(value: object) -> int | None:
        return addresses[value] if isinstance(value, str) else None

    monkeypatch.setattr(object_ref, "lookup_symbols", fake_lookup)

    assert object_ref.symbol_addresses_for("lock", address_of=address_of) == [
        0x20002000,
        0x20001000,
    ]
    assert seen == [("lock", None)]


def test_symbol_value_address_without_gdb_type_metadata(monkeypatch):
    monkeypatch.setattr(gdb_bridge, "gdb", None)

    def _get_int(v: Any) -> int | None:
        return v._int

    def _get_addr(v: Any) -> int:
        return v._addr

    pointerish = SimpleNamespace(type=SimpleNamespace(), _int=0x20001000, _addr=0)
    addressable = SimpleNamespace(type=SimpleNamespace(), _int=None, _addr=0x20003000)
    opaque = SimpleNamespace()

    assert object_ref.symbol_value_address(None) is None
    assert (
        object_ref.symbol_value_address(
            pointerish, safe_int_fn=_get_int, value_address_fn=_get_addr
        )
        == 0x20001000
    )
    assert (
        object_ref.symbol_value_address(
            addressable, safe_int_fn=_get_int, value_address_fn=_get_addr
        )
        == 0x20003000
    )
    assert object_ref.symbol_value_address(opaque) is None


def test_symbol_value_address_degrades_when_the_type_cannot_be_stripped(monkeypatch):
    fake_gdb = SimpleNamespace(
        TYPE_CODE_PTR=1, TYPE_CODE_STRUCT=2, TYPE_CODE_UNION=3, error=RuntimeError
    )
    monkeypatch.setattr(gdb_bridge, "gdb", fake_gdb)

    def _explode():
        raise ValueError("no type information")

    def int_of(value: object) -> int | None:
        return getattr(value, "_int", None)

    value = SimpleNamespace(
        type=SimpleNamespace(strip_typedefs=_explode), _int=0x20001000
    )
    assert (
        object_ref.symbol_value_address(
            value, safe_int_fn=int_of, value_address_fn=lambda _v: 0
        )
        == 0x20001000
    )


def test_resolve_object_ref_skips_unusable_candidates_and_empty_targets():
    blank = ObjectCandidate(0, "zero", None)
    first = ObjectCandidate(0x20001000, "obj1", "worker")
    duplicate = ObjectCandidate(0x20001000, "obj1-copy", None)

    assert resolve_object_ref("task", "   ", [first]).status == "not_found"
    deduped = resolve_object_ref("task", "0x20001000", [blank, first, duplicate])
    assert deduped.status == "found"
    assert deduped.value == "obj1"


def test_resolve_object_ref_synthesizes_and_reports_symbol_and_address_misses():
    def synthesize(addr: int, name: str | None) -> str:
        return f"{addr:#x}:{name}"

    synthesized = resolve_object_ref(
        "task",
        "g_static_task",
        [],
        symbol_addresses=lambda _s: [0x20003000, 0x20003000, 0],
        synthesize_address=synthesize,
    )
    assert synthesized.status == "found"
    assert synthesized.value == "0x20003000:g_static_task"
    assert synthesized.matched_by == "symbol"

    rejected = resolve_object_ref(
        "task",
        "g_static_task",
        [],
        symbol_addresses=lambda _s: [0x20003000],
        synthesize_address=lambda *_args: None,
    )
    assert rejected.status == "not_found"

    by_address = resolve_object_ref(
        "task", "0x20004000", [], synthesize_address=synthesize
    )
    assert by_address.status == "found"
    assert by_address.value == "0x20004000:None"
    assert by_address.matched_by == "address"

    unresolved = resolve_object_ref(
        "task",
        "0x20005000",
        [],
        symbol_addresses=lambda _s: [],
        synthesize_address=lambda *_args: None,
    )
    assert unresolved.status == "not_found"

    numeric = resolve_object_ref(
        "task",
        str(0x20001000),
        [],
        symbol_addresses=lambda s: [0x20001000] if s.isdecimal() else [],
        allow_numeric_symbol=True,
    )
    assert numeric.status == "not_found"
    numeric_hit = resolve_object_ref(
        "task",
        str(0x20001000),
        [ObjectCandidate(0x20001000, "obj1")],
        symbol_addresses=lambda s: [0x20001000] if s.isdecimal() else [],
        allow_numeric_symbol=True,
    )
    assert numeric_hit.matched_by == "symbol"
    ignored_numeric = resolve_object_ref(
        "task",
        str(0x20001000),
        [ObjectCandidate(0x20001000, "obj1")],
        symbol_addresses=lambda s: [0x20001000] if s.isdecimal() else [],
    )
    assert ignored_numeric.matched_by == "address"


@pytest.mark.parametrize(
    "text,expected",
    [
        pytest.param("", None, id="empty"),
        pytest.param("   ", None, id="blank"),
        pytest.param("0x20001000", 0x20001000, id="hex"),
        pytest.param("0X20001000", 0x20001000, id="upper-hex"),
        pytest.param("536875008", 536875008, id="decimal"),
        pytest.param("0x0", None, id="null-hex"),
        pytest.param("0", None, id="null-decimal"),
        pytest.param("worker", None, id="name"),
        pytest.param("0xzz", None, id="malformed-hex"),
    ],
)
def test_parse_user_address_accepts_only_address_literals(text, expected):
    assert object_ref.parse_user_address(text) == expected
