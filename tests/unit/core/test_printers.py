"""Unit tests for layout-driven GDB pretty-printers."""

from __future__ import annotations

from unittest.mock import patch

import pytest

import core.printers as printers
from core.layout import KernelLayout, StructLayout


class _ProgressGdb:
    """GDB stand-in recording stderr writes and flushes."""

    STDERR = object()

    def __init__(self):
        self.writes: list[tuple[str, object]] = []
        self.flushes: list[object] = []

    def write(self, text: str, stream=None):
        self.writes.append((text, stream))

    def flush(self, stream):
        self.flushes.append(stream)


class _Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value


def test_progress_reporter_stays_silent_before_the_delay(monkeypatch):
    """Fast checks produce no progress and no TTY cleanup."""
    fake_gdb = _ProgressGdb()
    clock = _Clock()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    with printers.ProgressReporter(clock=clock, is_tty=True) as progress:
        progress.update(1, 4, "system")
        clock.value = 0.499
        progress.update(2, 4, "heap")

    assert fake_gdb.writes == [] and fake_gdb.flushes == []


def test_progress_reporter_overwrites_and_clears_tty_line(monkeypatch):
    """TTY updates erase longer previous lines and finish clears the row."""
    fake_gdb = _ProgressGdb()
    clock = _Clock()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    with printers.ProgressReporter(delay_s=0.5, clock=clock, is_tty=True) as progress:
        clock.value = 0.5
        progress.update(1, 4, "long-subsystem")
        clock.value = 0.6
        progress.update(2, 4, "heap")

    first = "\r[gdr] checking (1/4) long-subsystem..."
    second = "\r[gdr] checking (2/4) heap..."
    assert fake_gdb.writes == [
        (first, fake_gdb.STDERR),
        (second.ljust(len(first)), fake_gdb.STDERR),
        ("\r" + " " * (len(first) - 1) + "\r", fake_gdb.STDERR),
    ]
    assert fake_gdb.flushes == [fake_gdb.STDERR] * 3


def test_progress_reporter_uses_plain_lines_on_non_tty(monkeypatch):
    """Non-TTY progress is newline-terminated and finish adds no cleanup."""
    fake_gdb = _ProgressGdb()
    clock = _Clock()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    with printers.ProgressReporter(clock=clock, is_tty=False) as progress:
        clock.value = 1.0
        progress.update(1, 2, "system")
        progress.update(2, 2, "heap")

    assert fake_gdb.writes == [
        ("[gdr] checking (1/2) system...\n", fake_gdb.STDERR),
        ("[gdr] checking (2/2) heap...\n", fake_gdb.STDERR),
    ]
    assert all("\r" not in text for text, _stream in fake_gdb.writes)
    assert fake_gdb.flushes == [fake_gdb.STDERR] * 2


def test_progress_reporter_finishes_after_an_exception(monkeypatch):
    """Leaving through an exception clears progress without suppressing the failure."""
    fake_gdb = _ProgressGdb()
    clock = _Clock()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    with (
        pytest.raises(RuntimeError, match="check failed"),
        printers.ProgressReporter(clock=clock, is_tty=True) as progress,
    ):
        clock.value = 1.0
        progress.update(1, 1, "heap")
        raise RuntimeError("check failed")

    width = len("[gdr] checking (1/1) heap...")
    assert fake_gdb.writes[-1] == ("\r" + " " * width + "\r", fake_gdb.STDERR)


def test_progress_reporter_defaults_probe_stderr_and_ignore_late_updates(monkeypatch):
    """Default TTY detection probes stderr and explicit finish is idempotent."""
    fake_gdb = _ProgressGdb()
    clock = _Clock()
    monkeypatch.setattr(printers, "gdb", fake_gdb)
    monkeypatch.setattr(printers.sys.stderr, "isatty", lambda: False)

    progress = printers.ProgressReporter(clock=clock)
    clock.value = 1.0
    progress.update(1, 1, "heap")
    progress.finish()
    progress.finish()
    progress.update(2, 2, "timer")

    assert len(fake_gdb.writes) == 1


def test_progress_reporter_tolerates_gdb_without_flush(monkeypatch):
    """Minimal GDB stubs can still receive progress without a flush method."""
    fake_gdb = _TableGdb()
    clock = _Clock()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    with printers.ProgressReporter(clock=clock, is_tty=False) as progress:
        clock.value = 1.0
        progress.update(1, 1, "heap")

    assert fake_gdb.writes == ["[gdr] checking (1/1) heap...\n"]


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


def test_print_table_forwards_right_align(monkeypatch):
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.print_table(
        [["0", "0x00005a6c"], ["1", "N/A"]],
        ["#", "PC"],
        right_align=("PC",),
        width=80,
    )

    assert fake_gdb.writes == [
        "#  PC        \n-  ----------\n0  0x00005a6c\n1         N/A\n"
    ]


def test_print_detail_writes_key_value_pairs_once(monkeypatch):
    """Detail output is one write with a colon-aligned ``Key: Value`` layout."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.print_detail([("Name", "worker1"), ("Value", "3")])

    assert fake_gdb.writes == [" Name: worker1\nValue: 3\n"]


class _FieldGdb:
    """GDB exceptions needed by the pointer field hint error guard."""

    class error(Exception):
        pass

    class MemoryError(Exception):
        pass


class _RawValue:
    """Value stand-in: the raw integer readers see plus a pointee."""

    def __init__(self, raw: int, pointee: _RawValue | None = None):
        self.raw = raw
        self._pointee = pointee

    def dereference(self):
        return self._pointee


def _install_field_io(monkeypatch, *, strings=None, symbols=None) -> None:
    strings = strings or {}
    symbols = symbols or {}
    monkeypatch.setattr(printers, "gdb", _FieldGdb)
    monkeypatch.setattr(printers, "read_int", lambda value: value.raw)
    monkeypatch.setattr(printers, "read_cstring", lambda value: strings.get(value.raw))
    monkeypatch.setattr(
        printers, "lookup_symbol_at", lambda address: symbols.get(address)
    )


def _spec(kind: str = "", **kwargs) -> printers.StructField:
    return printers.StructField("f", ("f",), kind=kind, **kwargs)


def test_format_field_reports_missing_values(monkeypatch):
    _install_field_io(monkeypatch)

    assert printers._format_field(None, _spec("string")) == "N/A"


def test_format_field_prefers_an_adapter_formatter(monkeypatch):
    _install_field_io(monkeypatch)

    def formatter(raw: int | None) -> str:
        return "UNKNOWN" if raw is None else f"code:{raw}"

    assert printers._format_field(_RawValue(3), _spec(formatter=formatter)) == "code:3"


def test_format_field_quotes_a_readable_string(monkeypatch):
    _install_field_io(monkeypatch, strings={1: "worker1", 2: ""})

    assert printers._format_field(_RawValue(1), _spec("string")) == '"worker1"'
    assert printers._format_field(_RawValue(2), _spec("string")) == "N/A"
    assert printers._format_field(_RawValue(3), _spec("string")) == "N/A"


def test_format_field_renders_pointer_targets(monkeypatch):
    _install_field_io(
        monkeypatch, strings={5: "task-a"}, symbols={0x20001000: "worker1"}
    )
    described = _spec("ptr", pointee_string_path=("name",))
    monkeypatch.setattr(printers, "read_path", lambda _value, _path: _RawValue(5))

    assert (
        printers._format_field(_RawValue(0x20001000, _RawValue(0)), described)
        == '"task-a"'
    )

    monkeypatch.setattr(printers, "read_path", lambda _value, _path: _RawValue(9))
    assert (
        printers._format_field(_RawValue(0x20001000, _RawValue(0)), described)
        == "<worker1>"
    )
    assert (
        printers._format_field(_RawValue(0x20003000, _RawValue(0)), described)
        == "0x20003000"
    )
    assert printers._format_field(_RawValue(0x20001000), _spec("ptr")) == "<worker1>"


def test_format_field_renders_null_pointers(monkeypatch):
    _install_field_io(monkeypatch)

    assert printers._format_field(_RawValue(0), _spec("ptr")) == "NULL"


def test_format_field_survives_a_broken_pointee_path(monkeypatch):
    _install_field_io(monkeypatch, symbols={0x20001000: "worker1"})

    def broken(_value: object, _path: object) -> _RawValue:
        raise TypeError("no member")

    monkeypatch.setattr(printers, "read_path", broken)
    described = _spec("ptr", pointee_string_path=("name",))

    assert (
        printers._format_field(_RawValue(0x20001000, _RawValue(0)), described)
        == "<worker1>"
    )


def test_format_field_renders_enum_names_and_raw_fallbacks(monkeypatch):
    _install_field_io(monkeypatch)
    mapped = _spec("enum", enum_map={3: "READY"})

    assert printers._format_field(_RawValue(3), mapped) == "READY"
    assert printers._format_field(_RawValue(4), mapped) == "4"
    assert printers._format_field(_RawValue(3), _spec("enum")) == "3"


def test_format_field_renders_flag_bits(monkeypatch):
    _install_field_io(monkeypatch)
    mapped = _spec("flags", enum_map={1: "STATIC", 2: "FPU", 8: "IDLE"})

    assert printers._format_field(_RawValue(3), mapped) == "STATIC|FPU"
    assert printers._format_field(_RawValue(4), mapped) == "0x4"
    assert printers._format_field(_RawValue(4), _spec("flags")) == "0x4"


def test_format_field_renders_hex_and_plain_integers(monkeypatch):
    _install_field_io(monkeypatch)

    assert printers._format_field(_RawValue(0x24), _spec("hex")) == "0x24"
    assert printers._format_field(_RawValue(7), _spec()) == "7"


def test_format_field_reports_unreadable_scalars(monkeypatch):
    _install_field_io(monkeypatch)
    monkeypatch.setattr(printers, "read_int", lambda _value: None)

    for kind in ("ptr", "enum", "flags", "hex", ""):
        assert printers._format_field(_RawValue(1), _spec(kind)) == "N/A"


def test_layout_printer_folds_only_summary_fields(monkeypatch):
    layout = StructLayout(
        "struct item",
        fields={
            "name": printers.StructField(
                "name", ("name",), kind="string", summary=True
            ),
            "stat": printers.StructField("stat", ("stat",), kind="enum", summary=True),
            "hidden": printers.StructField("hidden", ("hidden",), summary=False),
        },
        display_name="Item",
    )
    values = {
        "name": _RawValue(1),
        "stat": _RawValue(3),
        "hidden": _RawValue(9),
    }
    monkeypatch.setattr(printers, "read_field", lambda _v, _l, name: values[name])
    _install_field_io(monkeypatch, strings={1: "worker1"})

    printer = printers.LayoutPrinter(object(), layout)

    assert printer.to_string() == 'Item(name="worker1", stat=3)'
    assert printer.display_hint() is None


def test_layout_printer_names_unlabelled_layouts_by_struct_name():
    printer = printers.LayoutPrinter(
        object(), StructLayout("struct kernel_object", fields={})
    )

    assert printer.display_name == "struct kernel_object"
    assert printer.to_string() == "struct kernel_object()"


def test_lookup_function_ignores_non_struct_layout_keys():
    layout = KernelLayout()
    layout.structs["kernel_object"] = StructLayout("kernel_object")
    lookup = printers._make_lookup_function(layout)

    assert lookup(_FakeValue(_FakeType("kernel_object"))) is None


def test_register_and_unregister_printers_require_gdb(monkeypatch):
    monkeypatch.setattr(printers, "gdb", None)

    with pytest.raises(RuntimeError, match="not running inside GDB"):
        printers.register_printers(KernelLayout())
    assert printers.unregister_printers() is None


def test_output_helpers_require_gdb(monkeypatch):
    monkeypatch.setattr(printers, "gdb", None)

    for action in (
        lambda: printers.write_stdout("text"),
        lambda: printers.print_detail([]),
        lambda: printers.warn("w"),
        lambda: printers.err("e"),
        lambda: printers.info("i"),
    ):
        with pytest.raises(RuntimeError, match="not running inside GDB"):
            action()


def test_output_helpers_write_prefixed_and_raw_text(monkeypatch):
    fake_gdb = _TableGdb()
    monkeypatch.setattr(printers, "gdb", fake_gdb)

    printers.warn("list degraded")
    printers.err("command failed")
    printers.info("session ready")
    printers.write_stdout("raw text")
    printers.print_detail([])

    assert fake_gdb.writes == [
        "[gdr] warning: list degraded\n",
        "[gdr] error: command failed\n",
        "[gdr] session ready\n",
        "raw text",
        "",
    ]


def test_output_helpers_route_warnings_and_errors_to_stderr(monkeypatch):
    streams: list[tuple[str, object]] = []

    class _StreamGdb:
        STDERR = object()

        def write(self, text: str, stream=None):
            streams.append((text, stream))

    monkeypatch.setattr(printers, "gdb", _StreamGdb())

    printers.warn("careful")
    printers.err("broken")
    printers.info("ready")

    assert streams == [
        ("[gdr] warning: careful\n", _StreamGdb.STDERR),
        ("[gdr] error: broken\n", _StreamGdb.STDERR),
        ("[gdr] ready\n", None),
    ]


def test_has_tty_tolerates_a_missing_controlling_terminal(monkeypatch):
    monkeypatch.setattr(printers.os, "isatty", lambda _fd: True)
    assert printers._has_tty() is True

    monkeypatch.setattr(printers.os, "isatty", lambda _fd: False)
    assert printers._has_tty() is False

    def _no_terminal(_fd: int) -> bool:
        raise OSError("no terminal")

    monkeypatch.setattr(printers.os, "isatty", _no_terminal)
    assert printers._has_tty() is False


def test_gdb_width_requires_gdb(monkeypatch):
    monkeypatch.setattr(printers, "gdb", None)
    assert printers._gdb_width() is None


def test_configure_non_tty_width_keeps_an_explicit_width(monkeypatch):
    executed: list[str] = []
    monkeypatch.setattr(printers, "gdb", _WidthGdb(100))
    monkeypatch.setattr(printers, "_has_tty", lambda: False)
    monkeypatch.setattr(printers, "_gdb_execute", executed.append)
    monkeypatch.delenv("COLUMNS", raising=False)

    printers.configure_non_tty_width()

    assert executed == []
    assert "COLUMNS" not in printers.os.environ
