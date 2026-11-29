"""Unit tests for layout-driven GDB pretty-printers."""

from __future__ import annotations

from unittest.mock import patch

import core.printers as printers
from core.layout import KernelLayout, StructLayout


class _PrinterGdb:
    """Minimal GDB stand-in with a global printer registry."""

    def __init__(self):
        self.pretty_printers: list[object] = []


class _FakeType:
    """``gdb.Type`` stand-in modelling the alias/qualifier layers.

    A typedef'd or cv-qualified type reports ``tag is None`` in GDB; only the
    stripped, unqualified type carries the struct tag.  Mirroring that here
    keeps the stand-in as unfriendly as the real debugger.
    """

    def __init__(self, tag, stripped=None):
        self.tag = tag
        self.name = "Alias_t" if tag is None else None
        self._stripped = stripped or self

    def strip_typedefs(self):
        return self._stripped

    def unqualified(self):
        return self


class _FakeValue:
    """``gdb.Value`` stand-in that only exposes a type."""

    def __init__(self, type_):
        self.type = type_


def test_register_printers_is_idempotent(monkeypatch):
    fake_gdb = _PrinterGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)
    printers.register_printers(KernelLayout())
    printers.register_printers(KernelLayout())
    assert len(fake_gdb.pretty_printers) == 1


def test_unregister_printers_preserves_non_gdr_lookups(monkeypatch):
    fake_gdb = _PrinterGdb()
    external_lookup = object()
    fake_gdb.pretty_printers.append(external_lookup)
    monkeypatch.setattr(printers, "gdb", fake_gdb)
    printers.register_printers(KernelLayout())
    printers.unregister_printers()
    assert fake_gdb.pretty_printers == [external_lookup]


def test_printer_lookup_folds_values_reached_through_a_typedef():
    """A typedef'd struct value must still resolve to its layout.

    Users type ``p *some_pointer`` where the pointee is a typedef alias, so
    ``value.type.tag`` is ``None`` and only the stripped type carries the tag.
    Reading the tag off the alias layer would silently disable every fold
    outside an explicit ``struct`` cast.
    """
    layout = KernelLayout()
    layout.structs["struct kernel_object"] = StructLayout(
        "struct kernel_object", display_name="Object"
    )
    lookup = printers._make_lookup_function(layout)

    aliased = _FakeValue(_FakeType(None, _FakeType("kernel_object")))
    direct = _FakeValue(_FakeType("kernel_object"))
    unrelated = _FakeValue(_FakeType(None, _FakeType("other_struct")))

    assert lookup(aliased) is not None
    assert lookup(direct) is not None
    assert lookup(unrelated) is None


def test_printer_lookup_ignores_values_without_a_resolvable_type():
    """A value whose type cannot be inspected degrades to no printer."""
    layout = KernelLayout()
    layout.structs["struct kernel_object"] = StructLayout("struct kernel_object")
    lookup = printers._make_lookup_function(layout)

    assert lookup(object()) is None


class _TableGdb:
    """Minimal GDB stand-in that records complete writes."""

    STDERR = object()

    def __init__(self):
        self.writes: list[str] = []

    def write(self, text: str, stream=None):  # noqa: ARG002
        self.writes.append(text)


def test_print_table_writes_complete_table_once(monkeypatch):
    """A table is formatted before one GDB write to avoid row interleaving."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.print_table([["worker", "20"], ["idle", "3"]], ["Name", "Prio"])

    assert fake_gdb.writes == [
        "Name    Prio\n------  ----\nworker  20  \nidle    3   \n"
    ]


def test_print_table_writes_empty_table_once(monkeypatch):
    """The empty-table path uses the same single-write isolation."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.print_table([], ["Name"])

    assert fake_gdb.writes == ["(empty)\n"]


class _WidthGdb:
    """GDB stand-in exposing a mutable ``width`` parameter."""

    class error(Exception):
        pass

    def __init__(self, width):
        self.width = width

    def parameter(self, name: str):
        assert name == "width"
        return self.width


class _TerminalSize:
    def __init__(self, columns: int):
        self.columns = columns


def test_terminal_width_uses_explicit_gdb_width(monkeypatch):
    """``set width N`` beats terminal probing (priority 1)."""
    monkeypatch.setattr(printers, "gdb", _WidthGdb(100))

    def unused_terminal():
        raise AssertionError("terminal unused")

    # Reason: patch the local helper, not stdlib shutil. pytest -v probes
    # shutil.get_terminal_size while reporting, and a leaked mock crashes CI.
    monkeypatch.setattr(printers, "_system_columns", unused_terminal)

    assert printers.terminal_width() == 100


def test_terminal_width_falls_back_to_terminal_columns_when_gdb_width_unlimited(
    monkeypatch,
):
    """Unlimited GDB width delegates to the detected terminal columns."""
    monkeypatch.setattr(printers, "gdb", _WidthGdb(0))
    monkeypatch.setattr(printers, "_system_columns", lambda: 80)

    assert printers.terminal_width() == 80


def test_terminal_width_falls_back_to_terminal_columns_when_gdb_width_missing(
    monkeypatch,
):
    """An unavailable width parameter is treated like ``unlimited``."""
    monkeypatch.setattr(printers, "gdb", _WidthGdb(None))
    monkeypatch.setattr(printers, "_system_columns", lambda: 120)

    assert printers.terminal_width() == 120


def test_terminal_width_defaults_to_120_when_everything_is_unavailable(monkeypatch):
    """Terminal probing failures never crash list rendering (fallback 120)."""
    monkeypatch.setattr(printers, "gdb", _WidthGdb(0))
    monkeypatch.setattr(printers, "_system_columns", lambda: None)

    assert printers.terminal_width() == 120


def test_system_columns_reads_detected_terminal_width():
    """``_system_columns`` forwards a positive shutil column count."""
    with patch.object(
        printers.shutil, "get_terminal_size", return_value=_TerminalSize(80)
    ):
        assert printers._system_columns() == 80


def test_system_columns_returns_none_when_terminal_probe_fails():
    """OSError from shutil is contained so list rendering can fall back."""
    with patch.object(
        printers.shutil, "get_terminal_size", side_effect=OSError("no terminal")
    ):
        assert printers._system_columns() is None


def test_configure_non_tty_width_clears_pipe_fallback(monkeypatch):
    """Non-TTY MI sessions clear GDB's 80-column pipe fallback."""
    executed: list[str] = []
    monkeypatch.setattr(printers, "gdb", _WidthGdb(80))
    monkeypatch.setattr(printers, "_has_tty", lambda: False)
    monkeypatch.setattr(printers, "_gdb_execute", executed.append)
    monkeypatch.setenv("COLUMNS", "80")

    printers.configure_non_tty_width()

    assert executed == ["set width 0"]
    assert "COLUMNS" not in printers.os.environ
    assert printers._gdb_width() is None

    monkeypatch.setenv("COLUMNS", "160")
    monkeypatch.setattr(printers, "gdb", _WidthGdb(100))
    assert printers._gdb_width() == 100

    executed.clear()
    monkeypatch.setattr(printers, "gdb", _WidthGdb(80))
    monkeypatch.setattr(printers, "_has_tty", lambda: True)
    printers.configure_non_tty_width()
    assert executed == []
    assert printers._gdb_width() == 80
    assert printers.os.environ.get("COLUMNS") == "160"


def test_print_table_honors_explicit_width_with_elastic_columns(monkeypatch):
    """Elastic columns shrink and truncate when the natural width exceeds."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.print_table(
        [["2@worker,logger", "3"]],
        ["Waiters", "Value"],
        elastic=("Waiters",),
        width=14,
    )

    assert fake_gdb.writes == ["Waiters  Value\n-------  -----\n2@wor..  3    \n"]


def test_print_detail_writes_key_value_pairs_once(monkeypatch):
    """Detail output is one write with a colon-aligned ``Key: Value`` layout."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.print_detail([("Name", "worker1"), ("Value", "3")])

    assert fake_gdb.writes == [" Name: worker1\nValue: 3\n"]
