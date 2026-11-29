"""Unit tests for GDB bridge helpers that do not require a target."""

from __future__ import annotations

import struct
import types
from pathlib import Path
from unittest.mock import patch

import pytest

import core.gdb_bridge as bridge
from core.gdb_bridge import (
    macro_definitions_from_elf,
    parse_integer_literal,
    scan_definitions,
    section_payloads,
)


class _FakeGdb:
    class error(Exception):
        pass

    def __init__(self, output: str):
        self._output = output

    def execute(self, command: str, *, to_string: bool):
        assert command == "info macro ARCH_CPU_STACK_GROWS_UPWARD"
        assert to_string is True
        return self._output


class _Pointer:
    def __init__(self, address: int, value=None, *, broken: bool = False):
        self.address = address
        self.value = value
        self.broken = broken

    def __int__(self) -> int:
        if self.broken:
            raise RuntimeError("unreadable pointer")
        return self.address

    def dereference(self):
        if self.broken:
            raise RuntimeError("invalid memory")
        return self.value


def test_safe_value_helpers_contain_unreadable_gdb_values():
    value = object()
    pointer = _Pointer(0x1000, value)

    assert bridge.safe_int(pointer) == 0x1000
    assert bridge.safe_int(_Pointer(1, broken=True)) is None
    assert bridge.value_address(type("Value", (), {"address": pointer})()) == 0x1000
    assert bridge.value_address(object()) == 0
    assert bridge.safe_dereference(pointer) is value
    assert bridge.safe_dereference(_Pointer(0)) is None
    assert bridge.safe_dereference(_Pointer(1, broken=True)) is None


def test_read_int_degrades_for_target_errors_and_propagates_unexpected_errors(
    monkeypatch,
):
    class TargetError(Exception):
        pass

    class Unreadable:
        def __int__(self):
            raise TargetError("unmapped memory")

    monkeypatch.setattr(
        bridge, "TARGET_ACCESS_ERRORS", (*bridge.TARGET_ACCESS_ERRORS, TargetError)
    )
    assert bridge.read_int(None) is None
    assert bridge.read_int(0) == 0
    assert bridge.read_int(Unreadable()) is None
    with pytest.raises(RuntimeError, match="unreadable pointer"):
        bridge.read_int(_Pointer(1, broken=True))


@pytest.mark.parametrize("name", ["", "MACRO[0]", "MACRO other", "MACRO\n"])
def test_macro_defined_rejects_non_identifiers_without_calling_gdb(monkeypatch, name):
    monkeypatch.setattr(bridge, "gdb", _FakeGdb("#define MACRO 1"))
    assert bridge.macro_defined(name) is False


class _TableGdb:
    """Minimal GDB stand-in that records complete writes."""

    STDERR = object()

    def __init__(self):
        self.writes: list[str] = []

    def write(self, text: str, stream=None):  # noqa: ARG002
        self.writes.append(text)


class _FakeArchGdb:
    """GDB stand-in with mutable target architecture metadata."""

    class error(Exception):
        pass

    class MemoryError(Exception):
        pass

    def __init__(
        self,
        ptrsize: int,
        endian_output: str,
        *,
        architecture_available: bool = True,
        memory: bytes = b"",
    ):
        self.ptrsize = ptrsize
        self.endian_output = endian_output
        self.architecture_available = architecture_available
        self.memory = memory
        self.memory_reads: list[tuple[int, int]] = []

    def selected_inferior(self):
        return self

    def architecture(self):
        if not self.architecture_available:
            raise AttributeError("architecture unavailable")
        return self

    def void_type(self):
        return self

    def pointer(self):
        return self

    @property
    def sizeof(self) -> int:
        return self.ptrsize

    def lookup_type(self, name: str):
        assert name == "void"
        return self

    def read_memory(self, addr: int, size: int) -> bytes:
        self.memory_reads.append((addr, size))
        return self.memory[:size]

    def execute(self, command: str, *, to_string: bool) -> str:
        assert command == "show endian"
        assert to_string is True
        return self.endian_output


def test_macro_defined_recognizes_gdb_macro_output(monkeypatch):
    """A GDB macro definition marks an architecture-specific config as enabled."""
    monkeypatch.setattr(
        bridge,
        "gdb",
        _FakeGdb("Defined at rtconfig.h:47:\n#define ARCH_CPU_STACK_GROWS_UPWARD\n"),
    )

    assert bridge.macro_defined("ARCH_CPU_STACK_GROWS_UPWARD")


def test_macro_defined_returns_false_when_gdb_has_no_definition(monkeypatch):
    """Unavailable macro debug information does not imply an upward stack."""
    monkeypatch.setattr(
        bridge,
        "gdb",
        _FakeGdb("The symbol has no definition as a C/C++ preprocessor macro.\n"),
    )

    assert not bridge.macro_defined("ARCH_CPU_STACK_GROWS_UPWARD")


class _MacroTextGdb:
    """GDB stand-in that returns canned ``info macro`` output."""

    class error(Exception):
        pass

    def __init__(self, output: str):
        self.command = ""
        self.output = output

    def execute(self, command: str, *, to_string: bool):
        assert to_string is True
        self.command = command
        return self.output


def test_read_macro_text_strips_string_macro_quotes(monkeypatch):
    """A quoted string macro returns its bare expansion text."""
    fake = _MacroTextGdb(
        'Defined at task.h:57\n#define tskKERNEL_VERSION_NUMBER "V11.1.0+"\n'
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.read_macro_text("tskKERNEL_VERSION_NUMBER") == "V11.1.0+"
    assert fake.command == "info macro tskKERNEL_VERSION_NUMBER"


def test_read_macro_text_is_scoped_to_the_current_source_context(monkeypatch):
    """The bridge does not pretend that ``info macro -a`` crosses CUs."""
    fake = _MacroTextGdb(
        'Defined at task.h:57\n#define tskKERNEL_VERSION_NUMBER "V10.3.1"\n'
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.read_macro_text("tskKERNEL_VERSION_NUMBER") == "V10.3.1"
    assert fake.command == "info macro tskKERNEL_VERSION_NUMBER"


def test_read_macro_text_returns_numeric_expansion_verbatim(monkeypatch):
    """An unquoted (numeric) macro expansion is returned without quote logic."""
    fake = _MacroTextGdb("Defined at task.h:58\n#define tskKERNEL_VERSION_MAJOR 10\n")
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.read_macro_text("tskKERNEL_VERSION_MAJOR") == "10"


def test_read_macro_text_rejects_call_syntax_and_missing_macros(monkeypatch):
    """Non-identifier inputs and undefined macros yield ``None``."""
    fake = _MacroTextGdb(
        "The symbol has no definition as a C/C++ preprocessor macro.\n"
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.read_macro_text("foo()") is None
    # Missing macro: the output never contains ``#define tskKERNEL_VERSION_NUMBER``.
    assert bridge.read_macro_text("tskKERNEL_VERSION_NUMBER") is None


def test_print_table_writes_complete_table_once(monkeypatch):
    """A table is formatted before one GDB write to avoid row interleaving."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    bridge.print_table([["worker", "20"], ["idle", "3"]], ["Name", "Prio"])

    assert fake_gdb.writes == [
        "Name    Prio\n------  ----\nworker  20  \nidle    3   \n"
    ]


def test_print_table_writes_empty_table_once(monkeypatch):
    """The empty-table path uses the same single-write isolation."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    bridge.print_table([], ["Name"])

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
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(100))

    def unused_terminal():
        raise AssertionError("terminal unused")

    # Reason: patch the local helper, not stdlib shutil. pytest -v probes
    # shutil.get_terminal_size while reporting, and a leaked mock crashes CI.
    monkeypatch.setattr(bridge, "_system_columns", unused_terminal)

    assert bridge.terminal_width() == 100


def test_terminal_width_falls_back_to_terminal_columns_when_gdb_width_unlimited(
    monkeypatch,
):
    """Unlimited GDB width delegates to the detected terminal columns."""
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(0))
    monkeypatch.setattr(bridge, "_system_columns", lambda: 80)

    assert bridge.terminal_width() == 80


def test_terminal_width_falls_back_to_terminal_columns_when_gdb_width_missing(
    monkeypatch,
):
    """An unavailable width parameter is treated like ``unlimited``."""
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(None))
    monkeypatch.setattr(bridge, "_system_columns", lambda: 120)

    assert bridge.terminal_width() == 120


def test_terminal_width_defaults_to_120_when_everything_is_unavailable(monkeypatch):
    """Terminal probing failures never crash list rendering (fallback 120)."""
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(0))
    monkeypatch.setattr(bridge, "_system_columns", lambda: None)

    assert bridge.terminal_width() == 120


def test_system_columns_reads_detected_terminal_width():
    """``_system_columns`` forwards a positive shutil column count."""
    with patch.object(
        bridge.shutil, "get_terminal_size", return_value=_TerminalSize(80)
    ):
        assert bridge._system_columns() == 80


def test_system_columns_returns_none_when_terminal_probe_fails():
    """OSError from shutil is contained so list rendering can fall back."""
    with patch.object(
        bridge.shutil, "get_terminal_size", side_effect=OSError("no terminal")
    ):
        assert bridge._system_columns() is None


def test_configure_non_tty_width_clears_pipe_fallback(monkeypatch):
    """Non-TTY MI sessions clear GDB's 80-column pipe fallback."""
    executed: list[str] = []
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(80))
    monkeypatch.setattr(bridge, "_has_tty", lambda: False)
    monkeypatch.setattr(bridge, "_gdb_execute", executed.append)
    monkeypatch.setenv("COLUMNS", "80")

    bridge.configure_non_tty_width()

    assert executed == ["set width 0"]
    assert "COLUMNS" not in bridge.os.environ
    assert bridge._gdb_width() is None

    monkeypatch.setenv("COLUMNS", "160")
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(100))
    assert bridge._gdb_width() == 100

    executed.clear()
    monkeypatch.setattr(bridge, "gdb", _WidthGdb(80))
    monkeypatch.setattr(bridge, "_has_tty", lambda: True)
    bridge.configure_non_tty_width()
    assert executed == []
    assert bridge._gdb_width() == 80
    assert bridge.os.environ.get("COLUMNS") == "160"


def test_source_roots_extract_launch_json_cwd_and_gdb_cwd(monkeypatch, tmp_path):
    """Relative path resolution prefers ELF-matched ``launch.json`` cwd, then GDB cwd."""
    ws = tmp_path / "FreeRTOS-Kernel"
    elf = ws / "build" / "an505" / "app.elf"
    sub_cwd = ws / "app"
    src_in_ws = ws / "portable" / "port.c"
    src_in_cwd = sub_cwd / "main.c"
    for folder in (ws / ".vscode", elf.parent, sub_cwd, src_in_ws.parent):
        folder.mkdir(parents=True, exist_ok=True)
    elf.write_bytes(b"")
    src_in_ws.write_text("", encoding="utf-8")
    src_in_cwd.write_text("", encoding="utf-8")
    (ws / ".vscode" / "launch.json").write_text(
        """
        {
          // JSONC comment should be tolerated
          "version": "0.2.0",
          "configurations": [
            {
              "name": "other",
              "executable": "${workspaceFolder}/other.elf",
              "cwd": "${workspaceFolder}/other_dir",
            },
            {
              "name": "an505",
              "executable": "${workspaceFolder}/build/an505/app.elf",
              "cwd": "${workspaceFolder}/app", /* trailing comma below */
            },
          ],
        }
        """,
        encoding="utf-8",
    )
    other_dir = tmp_path / "unrelated"
    other_dir.mkdir()
    monkeypatch.setattr(bridge, "loaded_object_path", lambda: str(elf))
    monkeypatch.setattr(bridge, "_current_cwd", lambda: str(other_dir))
    monkeypatch.setattr(bridge, "_STARTUP_CWD", str(other_dir))
    bridge._source_roots_cache.clear()

    assert bridge.display_path(str(src_in_cwd)) == "main.c"
    assert bridge.display_path(str(src_in_ws)) == "portable/port.c"
    assert (
        bridge.format_source_loc(bridge.SourceLoc(str(src_in_ws), 42, str(src_in_ws)))
        == "portable/port.c:42"
    )


def test_print_table_honors_explicit_width_with_elastic_columns(monkeypatch):
    """Elastic columns shrink and truncate when the natural width exceeds."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    bridge.print_table(
        [["2@worker,logger", "3"]],
        ["Waiters", "Value"],
        elastic=("Waiters",),
        width=14,
    )

    assert fake_gdb.writes == ["Waiters  Value\n-------  -----\n2@wor..  3    \n"]


def test_print_detail_writes_key_value_pairs_once(monkeypatch):
    """Detail output is one write with a colon-aligned ``Key: Value`` layout."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    bridge.print_detail([("Name", "worker1"), ("Value", "3")])

    assert fake_gdb.writes == [" Name: worker1\nValue: 3\n"]


def test_gdb_command_guard_warns_for_target_errors(monkeypatch):
    """Expected target failures are downgraded to concise warnings."""
    fake_gdb = _FakeArchGdb(4, "The target is set to little endian.")
    warnings: list[str] = []
    errors: list[str] = []
    monkeypatch.setattr(bridge, "gdb", fake_gdb)
    monkeypatch.setattr(bridge, "warn", warnings.append)
    monkeypatch.setattr(bridge, "err", errors.append)
    monkeypatch.setattr(bridge, "is_debug", lambda: False)

    @bridge.gdb_command_guard
    def read_target(error: Exception):
        raise error

    assert read_target(fake_gdb.error("target unavailable")) is None
    assert read_target(fake_gdb.MemoryError("unmapped memory")) is None
    assert warnings == [
        "read_target: error: target unavailable",
        "read_target: MemoryError: unmapped memory",
    ]
    assert errors == []


def test_gdb_command_guard_reports_unexpected_errors(monkeypatch):
    """Unexpected command failures use the error channel without escaping."""
    errors: list[str] = []
    monkeypatch.setattr(bridge, "gdb", _FakeArchGdb(4, "little endian"))
    monkeypatch.setattr(bridge, "err", errors.append)
    monkeypatch.setattr(bridge, "is_debug", lambda: False)

    @bridge.gdb_command_guard
    def render_command():
        raise ValueError("invalid task state")

    assert render_command() is None
    assert errors == ["render_command: ValueError: invalid task state"]


def test_gdb_command_guard_preserves_successful_results(monkeypatch):
    """The guard is transparent when a command body succeeds."""
    monkeypatch.setattr(bridge, "gdb", _FakeArchGdb(4, "little endian"))

    @bridge.gdb_command_guard
    def command(value: int) -> int:
        return value + 1

    assert command(41) == 42
    assert command.__name__ == "command"


def test_gdb_command_guard_debug_uses_show_last_exception(monkeypatch):
    """In debug mode an unexpected error prints the full diagnostic, not a one-liner."""
    monkeypatch.setattr(bridge, "gdb", _FakeArchGdb(4, "little endian"))
    monkeypatch.setattr(bridge, "is_debug", lambda: True)
    shown: list[bool] = []
    monkeypatch.setattr(bridge, "show_last_exception", lambda: shown.append(True))
    monkeypatch.setattr(bridge, "propagate_exception", lambda: False)
    errors: list[str] = []
    monkeypatch.setattr(bridge, "err", errors.append)

    @bridge.gdb_command_guard
    def command():
        raise ValueError("boom")

    assert command() is None
    assert shown == [True]
    assert errors == []


def test_gdb_command_guard_debug_propagates_when_configured(monkeypatch):
    """``GDR_PROPAGATE_EXCEPTION`` re-raises after a debug diagnostic."""
    monkeypatch.setattr(bridge, "gdb", _FakeArchGdb(4, "little endian"))
    monkeypatch.setattr(bridge, "is_debug", lambda: True)
    monkeypatch.setattr(bridge, "show_last_exception", lambda: None)
    monkeypatch.setattr(bridge, "propagate_exception", lambda: True)

    @bridge.gdb_command_guard
    def command():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        command()


def test_is_debug_reflects_the_config_constant(monkeypatch):
    """Verbose diagnostics mirror the ``GDR_DEBUG`` setting in constants."""
    monkeypatch.setattr(bridge, "GDR_DEBUG", True)
    assert bridge.is_debug() is True

    monkeypatch.setattr(bridge, "GDR_DEBUG", False)
    assert bridge.is_debug() is False


def test_propagate_exception_reflects_the_config_constant(monkeypatch):
    """The re-raise toggle mirrors ``GDR_PROPAGATE_EXCEPTION`` in constants."""
    monkeypatch.setattr(bridge, "GDR_PROPAGATE_EXCEPTION", True)
    assert bridge.propagate_exception() is True

    monkeypatch.setattr(bridge, "GDR_PROPAGATE_EXCEPTION", False)
    assert bridge.propagate_exception() is False


class _FunctionGdb:
    """Minimal GDB stand-in exposing the error types ``gdb.Function`` relies on."""

    class error(Exception):
        pass

    class MemoryError(Exception):
        pass

    class GdbError(Exception):
        pass


def test_gdb_function_guard_preserves_success(monkeypatch):
    """The function guard is transparent on a successful lookup."""
    monkeypatch.setattr(bridge, "gdb", _FunctionGdb())

    @bridge.gdb_function_guard
    def function():
        return 42

    assert function() == 42


def test_gdb_function_guard_converts_target_errors(monkeypatch):
    """Target failures become ``gdb.GdbError`` instead of raw Python noise."""
    monkeypatch.setattr(bridge, "gdb", _FunctionGdb())
    monkeypatch.setattr(bridge, "is_debug", lambda: False)

    @bridge.gdb_function_guard
    def function():
        raise _FunctionGdb.MemoryError("unmapped memory")

    with pytest.raises(_FunctionGdb.GdbError) as excinfo:
        function()
    assert "function: MemoryError: unmapped memory" in str(excinfo.value)


def test_gdb_function_guard_converts_unexpected_errors(monkeypatch):
    """An unexpected exception surfaces as ``gdb.GdbError`` with a clean message."""
    monkeypatch.setattr(bridge, "gdb", _FunctionGdb())
    monkeypatch.setattr(bridge, "is_debug", lambda: False)

    @bridge.gdb_function_guard
    def function():
        raise ValueError("corrupt task list")

    with pytest.raises(_FunctionGdb.GdbError) as excinfo:
        function()
    assert "function: ValueError: corrupt task list" in str(excinfo.value)


def test_gdb_function_guard_passes_through_user_gdberror(monkeypatch):
    """An explicit ``gdb.GdbError`` from the body is re-raised unchanged."""
    fake_gdb = _FunctionGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    @bridge.gdb_function_guard
    def function():
        raise fake_gdb.GdbError("explicit user-facing message")

    with pytest.raises(fake_gdb.GdbError) as excinfo:
        function()
    assert "explicit user-facing message" in str(excinfo.value)


def test_show_last_exception_renders_a_full_diagnostic(monkeypatch):
    """The debug diagnostic shows banner, stacktrace, and runtime environment."""
    fake_gdb = _TableGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    def explode():
        raise ValueError("bad value")

    try:
        explode()
    except ValueError:
        bridge.show_last_exception()

    output = "".join(fake_gdb.writes)
    assert " Exception raised " in output
    assert "ValueError: bad value" in output
    assert " Detailed stacktrace " in output
    assert "test_show_last_exception_renders_a_full_diagnostic" in output
    assert " Runtime environment " in output
    assert "GDB: unknown" in output
    assert "Python:" in output


def test_format_exception_returns_a_one_line_diagnostic():
    """The one-liner keeps message-only output stable regardless of debug state."""
    error = ValueError("boom")
    assert bridge.format_exception(error) == "ValueError: boom"
    assert "\n" not in bridge.format_exception(error)


def test_get_arch_info_reports_a_fresh_target_snapshot(monkeypatch):
    """Architecture changes must not reuse stale pointer or endian metadata."""
    fake_gdb = _FakeArchGdb(
        4,
        "The target endianness is set automatically (currently little endian).",
    )
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    assert bridge.get_arch_info() == bridge.ArchInfo(ptrsize=4, endian="little")

    fake_gdb.ptrsize = 8
    fake_gdb.endian_output = "The target is set to big endian."

    assert bridge.get_arch_info() == bridge.ArchInfo(ptrsize=8, endian="big")


def test_get_arch_info_falls_back_when_inferior_architecture_is_unavailable(
    monkeypatch,
):
    """Older GDB bindings can still supply the pointer width through ``void``."""
    fake_gdb = _FakeArchGdb(
        8,
        "The target is set to big endian.",
        architecture_available=False,
    )
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    assert bridge.get_arch_info() == bridge.ArchInfo(ptrsize=8, endian="big")


def test_get_arch_info_returns_none_for_ambiguous_endian(monkeypatch):
    """Unrecognized GDB output must not silently assume a byte order."""
    fake_gdb = _FakeArchGdb(4, "Target might be little endian or big endian.")
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    assert bridge.get_arch_info() is None


def test_read_bytes_preserves_target_memory_order(monkeypatch):
    """Raw memory is not reversed when the target is big-endian."""
    fake_gdb = _FakeArchGdb(
        8,
        "The target is set to big endian.",
        memory=b"\x12\x34",
    )
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    assert bridge.read_bytes(0x1000, 2) == b"\x12\x34"
    assert fake_gdb.memory_reads == [(0x1000, 2)]


class _Symbol:
    """Minimal ``gdb.Symbol`` that records whether ``value()`` was read."""

    def __init__(self, value, *, fail: bool = False, needs_frame: bool = False):
        self._value = value
        self.fail = fail
        self.needs_frame = needs_frame
        self.value_reads = 0

    def value(self):
        self.value_reads += 1
        if self.fail:
            raise RuntimeError("no selected frame")
        return self._value


class _LookupGdb:
    """GDB stand-in for identifier-only symbol lookup."""

    class error(Exception):
        pass

    def __init__(
        self,
        *,
        block=None,
        globals_=None,
        static=None,
        block_raises: bool = False,
    ):
        self.block = block or {}
        self.globals_ = globals_ or {}
        self.static = static or {}
        self.block_raises = block_raises
        self.lookups: list[tuple[str, str]] = []

    def lookup_symbol(self, name: str):
        self.lookups.append(("block", name))
        if self.block_raises:
            raise self.error("no frame")
        symbol = self.block.get(name)
        return symbol, False

    def lookup_global_symbol(self, name: str):
        self.lookups.append(("global", name))
        return self.globals_.get(name)

    def lookup_static_symbol(self, name: str):
        self.lookups.append(("static", name))
        return self.static.get(name)


class _EvalGdb:
    """GDB stand-in for identifier-only ``parse_and_eval``."""

    class error(Exception):
        pass

    def __init__(self, values: dict[str, object]):
        self.values = values
        self.parsed: list[str] = []

    def parse_and_eval(self, expression: str):
        self.parsed.append(expression)
        if expression not in self.values:
            raise self.error(f'No symbol "{expression}"')
        return self.values[expression]


def test_eval_identifier_rejects_call_and_index_expressions(monkeypatch):
    """The wrap checker never forwards ``foo()`` to ``parse_and_eval``."""
    fake = _EvalGdb({"rt_tick": 1})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.eval_identifier("rt_tick_get()") is None
    assert bridge.eval_identifier("_timer_list[0]") is None
    assert bridge.eval_identifier("$pc") is None
    assert fake.parsed == []


def test_linker_symbol_address_uses_identifier_only_address_of(monkeypatch):
    """Untyped linker labels are resolved without evaluating arbitrary C."""
    fake = _EvalGdb({"&_estack": 0x20400000})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.linker_symbol_address("_estack") == 0x20400000
    assert bridge.linker_symbol_address("_estack + 4") is None
    assert bridge.linker_symbol_address("foo()") is None
    assert fake.parsed == ["&_estack"]


def test_read_macro_int_uses_checked_parse_and_eval(monkeypatch):
    """GDB expands identifier macros, including packed version arithmetic."""
    fake = _EvalGdb(
        {
            "RT_CPUS_NR": 2,
            "configNUMBER_OF_CORES": 4,
            "RT_VER_NUM": 40005,
        }
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.read_macro_int("RT_CPUS_NR") == 2
    assert bridge.read_macro_int("configNUMBER_OF_CORES") == 4
    assert bridge.read_macro_int("RT_VER_NUM") == 40005
    assert bridge.read_macro_int("MISSING") is None
    assert bridge.read_macro_int("foo()") is None
    assert fake.parsed == [
        "RT_CPUS_NR",
        "configNUMBER_OF_CORES",
        "RT_VER_NUM",
        "MISSING",
    ]


def test_production_code_does_not_evaluate_gdb_expressions():
    """Only the checked bridge helpers may evaluate GDB expressions."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    paths = [
        root / "gdr.py",
        *root.glob("core/*.py"),
        *root.glob("rtthread/*.py"),
        *root.glob("freertos/*.py"),
    ]
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert "eval_safe" not in text, path
        if path.name == "gdb_bridge.py":
            assert "gdb.parse_and_eval(name)" in text
            assert 'gdb.parse_and_eval(f"&{name}")' in text
            continue
        assert "parse_and_eval" not in text, path


def test_lookup_symbol_rejects_call_and_index_expressions(monkeypatch):
    """Kernel collection must not evaluate expressions that can resume the MCU."""
    fake = _LookupGdb()
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbol("rt_tick_get()") is None
    assert bridge.lookup_symbol("_timer_list[0]") is None
    assert bridge.lookup_symbol("rt_cpu_index(0)") is None
    assert bridge.lookup_symbol("$pc") is None
    assert not bridge.symbol_exists("rt_sem_init()")
    assert fake.lookups == []


def test_lookup_symbol_falls_back_to_file_static(monkeypatch):
    """File-static heap counters are visible through ``lookup_static_symbol``."""
    symbol = _Symbol(4096)
    fake = _LookupGdb(static={"used_mem": symbol})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbol("used_mem") == 4096
    assert fake.lookups == [
        ("block", "used_mem"),
        ("global", "used_mem"),
        ("static", "used_mem"),
    ]


def test_symbol_exists_does_not_read_function_values(monkeypatch):
    """Config probes detect ``rt_sem_init`` without requiring a selected frame."""
    symbol = _Symbol(None, fail=True)
    fake = _LookupGdb(globals_={"rt_sem_init": symbol}, block_raises=True)
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.symbol_exists("rt_sem_init") is True
    assert symbol.value_reads == 0
    assert bridge.lookup_symbol("rt_sem_init") is None
    assert symbol.value_reads == 1


def test_lookup_symbol_caches_descriptor_but_reads_live_value(monkeypatch):
    """Global/static descriptors are cached per session; values stay live."""
    symbol = _Symbol(0)
    fake = _LookupGdb(static={"g_sem": symbol})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbol("g_sem") == 0
    assert len(fake.lookups) == 3

    # Target memory changes between stops: cached descriptor must read live RAM.
    symbol._value = 0x20001000
    assert bridge.lookup_symbol("g_sem") == 0x20001000
    assert len(fake.lookups) == 3
    assert symbol.value_reads == 2

    # Missing symbols are also cached until reset.
    assert bridge.lookup_symbol("absent_sym") is None
    after_miss = len(fake.lookups)
    assert bridge.lookup_symbol("absent_sym") is None
    assert len(fake.lookups) == after_miss

    bridge.reset_loadable_ranges()
    assert bridge.lookup_symbol("g_sem") == 0x20001000
    assert len(fake.lookups) == after_miss + 3


def test_lookup_symbol_never_caches_frame_local_symbols(monkeypatch):
    """Frame-dependent symbols bypass the session cache."""
    local_sym = _Symbol(123, needs_frame=True)
    fake = _LookupGdb(block={"tmp": local_sym})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbol("tmp") == 123
    assert bridge.lookup_symbol("tmp") == 123
    assert fake.lookups == [("block", "tmp"), ("block", "tmp")]


def test_lookup_symbols_caches_descriptors_and_reads_live_values(monkeypatch):
    """lookup_symbols caches global/static symbols while rereading live values."""
    s1 = _Symbol(0)
    s2 = _Symbol(0x20002000)

    class _MultiLookupGdb(_LookupGdb):
        def lookup_static_symbols(self, name: str):
            self.lookups.append(("static_all", name))
            return [s1, s2] if name == "lock" else []

    fake = _MultiLookupGdb()
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbols("lock") == [0, 0x20002000]
    assert fake.lookups == [("global", "lock"), ("static_all", "lock")]

    s1._value = 0x20001000
    assert bridge.lookup_symbols("lock") == [0x20001000, 0x20002000]
    assert fake.lookups == [("global", "lock"), ("static_all", "lock")]

    bridge.reset_symbol_caches()
    assert bridge.lookup_symbols("lock") == [0x20001000, 0x20002000]
    assert len(fake.lookups) == 4


def test_lookup_symbol_at_caches_hits_and_misses_but_not_errors(monkeypatch):
    """lookup_symbol_at caches info-symbol responses and resets cleanly."""
    responses = {
        "info symbol 0x1000": "worker + 12 in section .text\n",
        "info symbol 0x2000": "No symbol matches 0x2000.\n",
        "info symbol 0x3000": "",
    }
    calls: list[str] = []

    class _InfoSymGdb:
        class error(Exception):
            pass

        def execute(self, command: str, *, to_string: bool):
            assert to_string is True
            calls.append(command)
            return responses[command]

    monkeypatch.setattr(bridge, "gdb", _InfoSymGdb())
    monkeypatch.setattr(bridge, "_SYMBOL_AT_CACHE_LIMIT", 2)

    assert bridge.lookup_symbol_at(0x1000) == "worker+12"
    assert bridge.lookup_symbol_at(0x1000) == "worker+12"
    assert bridge.lookup_symbol_at(0x2000) is None
    assert bridge.lookup_symbol_at(0x2000) is None
    assert calls == ["info symbol 0x1000", "info symbol 0x2000"]

    # Empty output (transient failure) must not be cached.
    assert bridge.lookup_symbol_at(0x3000) is None
    responses["info symbol 0x3000"] = "late_sym in section .text\n"
    assert bridge.lookup_symbol_at(0x3000) == "late_sym"
    # Limit=2 evicted 0x1000 when 0x3000 was inserted.
    assert bridge.lookup_symbol_at(0x1000) == "worker+12"
    assert calls.count("info symbol 0x1000") == 2

    bridge.reset_loadable_ranges()
    assert bridge.lookup_symbol_at(0x2000) is None
    assert calls.count("info symbol 0x2000") == 2


class _StringGdb:
    """GDB stand-in exposing the type codes and errors read_cstring needs."""

    class error(Exception):
        pass

    class MemoryError(Exception):
        pass

    TYPE_CODE_PTR = 1
    TYPE_CODE_ARRAY = 2


class _StringValue:
    """Value stand-in for a ``char*`` or ``char[]`` with a canned .string()."""

    def __init__(
        self,
        window: str = "",
        *,
        code: int = _StringGdb.TYPE_CODE_PTR,
        address: int = 0x1000,
        broken: bool = False,
    ):
        self.type = types.SimpleNamespace(code=code)
        self._window = window
        self._address = address
        self._broken = broken
        self.string_calls: list[dict] = []

    def __int__(self) -> int:
        return self._address

    def string(self, length=None, errors=None) -> str:
        self.string_calls.append({"length": length, "errors": errors})
        if self._broken:
            raise _StringGdb.error("unmapped memory")
        return self._window


def test_read_cstring_truncates_pointer_reads_at_first_nul(monkeypatch):
    """A bounded ``char*`` read keeps embedded NULs and trailing bytes.

    ``Value.string(length=N)`` returns a full N-byte window (GDB manual), so
    a name shorter than the bound arrives with filler after its NUL; without
    truncation, name matching and table width are poisoned by 256-char
    strings.
    """
    monkeypatch.setattr(bridge, "gdb", _StringGdb())
    value = _StringValue("TmrQ\x00\x00garbage")

    assert bridge.read_cstring(value) == "TmrQ"
    assert value.string_calls == [
        {"length": bridge.GDR_MAX_CSTRING_LENGTH, "errors": "replace"}
    ]


def test_read_cstring_pointer_paths_degrade(monkeypatch):
    """Null pointers and unreadable pointers yield ``None``, not exceptions."""
    monkeypatch.setattr(bridge, "gdb", _StringGdb())

    assert bridge.read_cstring(_StringValue(address=0)) is None
    assert bridge.read_cstring(_StringValue(broken=True)) is None
    assert bridge.read_cstring(None) is None


def test_read_cstring_array_reads_to_terminator(monkeypatch):
    """``char[]`` values keep GDB's auto-terminating read (no length arg)."""
    monkeypatch.setattr(bridge, "gdb", _StringGdb())
    value = _StringValue("main", code=_StringGdb.TYPE_CODE_ARRAY)

    assert bridge.read_cstring(value) == "main"
    assert value.string_calls == [{"length": None, "errors": None}]


# ---------------------------------------------------------------------------
# arch_or_default / read_uint_at / loadable_ranges
# ---------------------------------------------------------------------------


def test_arch_or_default_uses_probed_arch(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", object())
    monkeypatch.setattr(
        bridge, "get_arch_info", lambda: bridge.ArchInfo(ptrsize=8, endian="big")
    )
    assert bridge.arch_or_default() == (8, "big")


def test_arch_or_default_falls_back_safely(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", object())
    for info in (None, bridge.ArchInfo(ptrsize=2, endian="little")):
        monkeypatch.setattr(bridge, "get_arch_info", lambda info=info: info)
        assert bridge.arch_or_default() == (4, "little")


def test_arch_or_default_without_gdb(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", None)
    assert bridge.arch_or_default() == (4, "little")


def test_read_uint_at_decodes_with_target_endian(monkeypatch):
    monkeypatch.setattr(bridge, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(bridge, "read_bytes", lambda _addr, _size: bytes([0xEF, 0xBE]))
    assert bridge.read_uint_at(0x1000, 2) == 0xBEEF

    monkeypatch.setattr(bridge, "arch_or_default", lambda: (4, "big"))
    assert bridge.read_uint_at(0x1000, 2) == 0xEFBE


def test_read_uint_at_returns_none_on_unreadable_memory(monkeypatch):
    monkeypatch.setattr(bridge, "arch_or_default", lambda: (4, "little"))
    monkeypatch.setattr(bridge, "read_bytes", lambda _addr, _size: None)
    assert bridge.read_uint_at(0x1000, 4) is None


def test_read_uint_at_uses_explicit_endian_without_probing(monkeypatch):
    monkeypatch.setattr(
        bridge, "arch_or_default", lambda: pytest.fail("target byte order queried")
    )
    monkeypatch.setattr(bridge, "read_bytes", lambda _addr, _size: b"\xbe\xef")
    assert bridge.read_uint_at(0x1000, 2, endian="big") == 0xBEEF


class _FilesGdb:
    """GDB stand-in returning ``info files`` section output."""

    class error(Exception):
        pass

    def __init__(self, output: str, error: bool = False):
        self._output = output
        self._error = error

    def execute(self, _command: str, *, to_string: bool):
        assert to_string is True
        if self._error:
            raise _FilesGdb.error("no target")
        return self._output


def _reset_ranges(monkeypatch):
    monkeypatch.setattr(bridge, "_loadable_ranges_cache", None)


def test_loadable_ranges_parses_info_files_sections(monkeypatch):
    _reset_ranges(monkeypatch)
    monkeypatch.setattr(bridge, "gdb", _FilesGdb(_INFO_FILES_OUTPUT))
    monkeypatch.setattr(bridge, "_loadable_ranges_cache", None)
    assert bridge.loadable_ranges() == (
        (0x08000000, 0x08020000),
        (0x20000000, 0x20010000),
    )


def test_loadable_ranges_is_cached_and_resettable(monkeypatch):
    _reset_ranges(monkeypatch)
    execute_calls: list[str] = []

    class _CountingFilesGdb(_FilesGdb):
        def execute(self, command: str, *, to_string: bool):
            execute_calls.append(command)
            # pi-lens-ignore: python-sql-injection
            return super().execute(command, to_string=to_string)

    monkeypatch.setattr(bridge, "gdb", _CountingFilesGdb(_INFO_FILES_OUTPUT))
    monkeypatch.setattr(bridge, "_loadable_ranges_cache", None)

    assert bridge.loadable_ranges() == bridge.loadable_ranges()
    assert len(execute_calls) == 1  # second call served from the cache

    bridge.reset_loadable_ranges()
    bridge.loadable_ranges()
    assert len(execute_calls) == 2


def test_loadable_ranges_degrades_to_empty(monkeypatch):
    _reset_ranges(monkeypatch)
    monkeypatch.setattr(bridge, "gdb", _FilesGdb("", error=True))
    assert bridge.loadable_ranges() == ()


_INFO_FILES_OUTPUT = """\
    Entry point: 0x8000000
    .text   0x08000000 - 0x08020000 is .text
    .data   0x20000000 - 0x20010000 is .data
"""


# ---------------------------------------------------------------------------
# read_macro_int_in_source / array_item / format_code_address
# ---------------------------------------------------------------------------


def test_read_macro_int_in_source_uses_current_cu_first(monkeypatch):
    monkeypatch.setattr(bridge, "read_macro_int", lambda _name: 42)
    monkeypatch.setattr(bridge, "read_macro_text_in_source", lambda _n, _s: None)
    assert bridge.read_macro_int_in_source("PORT_BYTE", "pvPortMalloc") == 42


def test_read_macro_int_in_source_selects_the_source_cu(monkeypatch):
    monkeypatch.setattr(bridge, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(
        bridge, "read_macro_text_in_source", lambda _name, _source: "64"
    )
    assert bridge.read_macro_int_in_source("PORT_BYTE", "pvPortMalloc") == 64


def test_read_macro_int_in_source_degrades_on_non_integer_text(monkeypatch):
    monkeypatch.setattr(bridge, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(
        bridge, "read_macro_text_in_source", lambda _n, _s: "not a number"
    )
    assert bridge.read_macro_int_in_source("PORT_BYTE", "pvPortMalloc") is None


def test_array_item_returns_index_or_none():
    value = [10, 20, 30]
    assert bridge.array_item(value, 1) == 20
    assert bridge.array_item(value, 9) is None


def test_format_code_address_resolves_symbols(monkeypatch):
    monkeypatch.setattr(
        bridge, "lookup_symbol_at", lambda _addr: "worker+12" if _addr else None
    )
    assert bridge.format_code_address(0x1234) == "<worker+12>"
    # Zero / unknown follow the shared formatter: N/A (see format_address).
    assert bridge.format_code_address(0) == "N/A"
    assert bridge.format_code_address(None) == "N/A"


class _FakeDwarfType:
    """Stand-in for ``gdb.Type`` exposing sizeof / range / fields."""

    def __init__(self, *, sizeof=None, fields=(), range_=None):
        self.sizeof = sizeof
        self._fields = fields
        self._range = range_

    def strip_typedefs(self):
        return self

    def fields(self):
        return [type("F", (), {"name": n})() for n in self._fields]

    def range(self):
        if self._range is None:
            raise IndexError("not an array")
        return self._range

    @property
    def type(self):
        return self


def test_type_size_reads_dwarf_sizeof_and_degrades():
    assert bridge.type_size(_FakeDwarfType(sizeof=4)) == 4
    assert bridge.type_size(_FakeDwarfType(sizeof=8)) == 8
    # Missing DWARF / unreadable type -> None, never a crash.
    assert bridge.type_size(None) is None
    assert bridge.type_size(_FakeDwarfType(sizeof=None)) is None


def test_type_size_accepts_a_type_name(monkeypatch):
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: _FakeDwarfType(sizeof=2))
    assert bridge.type_size("uint16_t") == 2


def test_array_bound_reads_the_dwarf_range():
    assert bridge.array_bound(_FakeDwarfType(range_=(0, 7))) == 8
    assert bridge.array_bound(_FakeDwarfType(range_=(0, 0))) == 1
    # Unbounded extern declaration reports (0, -1) -> unknown, not 0.
    assert bridge.array_bound(_FakeDwarfType(range_=(0, -1))) is None
    # Non-array / unreadable type -> None.
    assert bridge.array_bound(_FakeDwarfType()) is None
    assert bridge.array_bound(None) is None


def test_type_field_names_reads_member_names():
    typ = _FakeDwarfType(fields=("a", "b", None, "c"))
    assert bridge.type_field_names(typ) == frozenset({"a", "b", "c"})
    assert bridge.type_field_names(None) == frozenset()
    assert bridge.type_field_names(_FakeDwarfType()) == frozenset()


class _PcLineGdb:
    """GDB stand-in whose line-table lookup returns a canned location."""

    error = RuntimeError

    def __init__(self, sal):
        self.sal = sal
        self.queries: list[int] = []

    def find_pc_line(self, addr):
        self.queries.append(addr)
        return self.sal


def test_source_location_at_clears_the_thumb_bit(monkeypatch):
    """A Thumb entry pointer resolves through its even instruction address."""
    symtab = types.SimpleNamespace(fullname=lambda: "/src/shell.c", filename="shell.c")
    fake = _PcLineGdb(types.SimpleNamespace(symtab=symtab, line=1700))
    monkeypatch.setattr(bridge, "gdb", fake)

    located = bridge.source_location_at(0x600BCC01)
    assert located == ("/src/shell.c", 1700, "shell.c")
    assert located is not None and located.name == "shell.c"
    assert fake.queries == [0x600BCC00]


def test_source_location_at_is_none_without_line_info(monkeypatch):
    """No symtab, or a zero line, means there is no source to open."""
    monkeypatch.setattr(
        bridge, "gdb", _PcLineGdb(types.SimpleNamespace(symtab=None, line=0))
    )
    assert bridge.source_location_at(0x1000) is None

    symtab = types.SimpleNamespace(fullname=lambda: "/src/shell.c")
    monkeypatch.setattr(
        bridge, "gdb", _PcLineGdb(types.SimpleNamespace(symtab=symtab, line=0))
    )
    assert bridge.source_location_at(0x1000) is None


def test_target_access_errors_excludes_keyerror():
    """A layout dict miss (a real bug) must bubble to the guard, not degrade."""
    assert KeyError not in bridge.TARGET_ACCESS_ERRORS
    assert IndexError in bridge.TARGET_ACCESS_ERRORS
    assert AttributeError in bridge.TARGET_ACCESS_ERRORS


def _elf64(sections: dict[str, bytes]) -> bytes:
    """A minimal little-endian ELF64 carrying *sections*."""
    shstr = b""
    name_offsets: dict[str, int] = {}
    for name in [*sections, ".shstrtab"]:
        name_offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"

    payload = b""
    data_offsets: dict[str, int] = {}
    for name, blob in sections.items():
        data_offsets[name] = 64 + len(payload)
        payload += blob
    shstr_offset = 64 + len(payload)
    payload += shstr
    shoff = 64 + len(payload)

    entries = [b"\x00" * 64]
    for name, blob in sections.items():
        entries.append(
            struct.pack(
                "<IIQQQQIIQQ",
                name_offsets[name],
                1,
                0,
                0,
                data_offsets[name],
                len(blob),
                0,
                0,
                1,
                0,
            )
        )
    entries.append(
        struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[".shstrtab"],
            3,
            0,
            0,
            shstr_offset,
            len(shstr),
            0,
            0,
            1,
            0,
        )
    )
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header += struct.pack("<HHI", 1, 0x28, 1)
    header += struct.pack("<QQQ", 0, 0, shoff)
    header += struct.pack("<IHHHHHH", 0, 64, 0, 0, 64, len(entries), len(entries) - 1)
    assert len(header) == 64
    return header + payload + b"".join(entries)


def test_definition_strings_are_recognised_with_their_suffix():
    """A macro definition is a ``NAME VALUE`` string, suffix included."""
    blob = b"RT_VERSION 4L\x00RT_VER_NUM 0x40005\x00RT_SUBVERSION 0\x00"

    assert scan_definitions(blob) == {
        "RT_VERSION": "4L",
        "RT_VER_NUM": "0x40005",
        "RT_SUBVERSION": "0",
    }


def test_ordinary_debug_strings_are_not_mistaken_for_definitions():
    """Types, paths and producers must not leak into the definition map."""
    blob = (
        b"struct tskTaskControlBlock\x00"
        b"/tmp/build/src/thread.c\x00"
        b"GNU C17 15.2.1 -g3 -gdwarf-4\x00"
        b"RT_VERSION 4L\x00"
        b"RT_VERSION 4L extra words\x00"
    )

    assert scan_definitions(blob) == {"RT_VERSION": "4L"}


def test_integer_literals_accept_c_suffixes_and_reject_junk():
    """The image stores C literals; a suffix is not a parse failure."""
    assert parse_integer_literal("4L") == 4
    assert parse_integer_literal("0x40005") == 0x40005
    assert parse_integer_literal("8UL") == 8
    assert parse_integer_literal("n/a") is None
    assert parse_integer_literal("") is None


def test_section_walk_finds_the_debug_sections():
    """The section-header walk is what makes the file scan usable."""
    payloads = {".debug_macro": b"inline text\x00", ".debug_str": b"RT_VERSION 4L\x00"}
    sections = section_payloads(_elf64(payloads))

    assert sections[".debug_str"] == b"RT_VERSION 4L\x00"
    assert sections[".debug_macro"] == b"inline text\x00"


def test_definitions_come_from_the_macro_and_string_sections():
    """Inline and indirect definitions are both recovered from the image."""
    image = _elf64(
        {
            # Inline form: the definition text sits in .debug_macro itself.
            ".debug_macro": b"\x01RT_REVISION 5L\x00",
            # Indirect form: the text is in .debug_str.
            ".debug_str": b"RT_VERSION 4L\x00RT_SUBVERSION 0L\x00",
        }
    )
    tmp = Path(__file__).with_name("synthetic-macros.elf")
    tmp.write_bytes(image)
    try:
        assert macro_definitions_from_elf(tmp) == {
            "RT_REVISION": "5L",
            "RT_VERSION": "4L",
            "RT_SUBVERSION": "0L",
        }
    finally:
        tmp.unlink()


def test_non_elf_and_missing_files_degrade_to_no_definitions():
    """An unreadable image is an empty map, never an exception."""
    tmp = Path(__file__).with_name("not-an-elf.bin")
    tmp.write_bytes(b"not an elf at all")
    try:
        assert macro_definitions_from_elf(tmp) == {}
        assert macro_definitions_from_elf(tmp.with_name("missing-file.bin")) == {}
        assert section_payloads(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8) == {}
    finally:
        tmp.unlink()
