"""Unit tests for GDB and ELF macro queries."""

from __future__ import annotations

import pytest

import core.gdb_bridge as bridge
import core.gdb_macros as macros
from tests.unit.core.test_gdb_bridge import _EvalGdb


class _FakeGdb:
    class error(Exception):
        pass

    def __init__(self, output: str):
        self._output = output

    def execute(self, command: str, *, to_string: bool):
        assert command == "info macro ARCH_CPU_STACK_GROWS_UPWARD"
        assert to_string is True
        return self._output


@pytest.mark.parametrize("name", ["", "MACRO[0]", "MACRO other", "MACRO\n"])
def test_macro_defined_rejects_non_identifiers_without_calling_gdb(monkeypatch, name):
    monkeypatch.setattr(bridge, "gdb", _FakeGdb("#define MACRO 1"))
    assert macros.macro_defined(name) is False


def test_macro_defined_recognizes_gdb_macro_output(monkeypatch):
    """A GDB macro definition marks an architecture-specific config as enabled."""
    monkeypatch.setattr(
        bridge,
        "gdb",
        _FakeGdb("Defined at rtconfig.h:47:\n#define ARCH_CPU_STACK_GROWS_UPWARD\n"),
    )

    assert macros.macro_defined("ARCH_CPU_STACK_GROWS_UPWARD")


def test_macro_defined_returns_false_when_gdb_has_no_definition(monkeypatch):
    """Unavailable macro debug information does not imply an upward stack."""
    monkeypatch.setattr(
        bridge,
        "gdb",
        _FakeGdb("The symbol has no definition as a C/C++ preprocessor macro.\n"),
    )

    assert not macros.macro_defined("ARCH_CPU_STACK_GROWS_UPWARD")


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

    assert macros.read_macro_text("tskKERNEL_VERSION_NUMBER") == "V11.1.0+"
    assert fake.command == "info macro tskKERNEL_VERSION_NUMBER"


def test_read_macro_text_is_scoped_to_the_current_source_context(monkeypatch):
    """Macro text comes from the current compilation unit."""
    fake = _MacroTextGdb(
        'Defined at task.h:57\n#define tskKERNEL_VERSION_NUMBER "V10.3.1"\n'
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert macros.read_macro_text("tskKERNEL_VERSION_NUMBER") == "V10.3.1"
    assert fake.command == "info macro tskKERNEL_VERSION_NUMBER"


def test_read_macro_text_returns_numeric_expansion_verbatim(monkeypatch):
    """An unquoted (numeric) macro expansion is returned without quote logic."""
    fake = _MacroTextGdb("Defined at task.h:58\n#define tskKERNEL_VERSION_MAJOR 10\n")
    monkeypatch.setattr(bridge, "gdb", fake)

    assert macros.read_macro_text("tskKERNEL_VERSION_MAJOR") == "10"


def test_read_macro_text_rejects_call_syntax_and_missing_macros(monkeypatch):
    """Non-identifier inputs and undefined macros yield ``None``."""
    fake = _MacroTextGdb(
        "The symbol has no definition as a C/C++ preprocessor macro.\n"
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert macros.read_macro_text("foo()") is None
    # Missing macro: the output never contains ``#define tskKERNEL_VERSION_NUMBER``.
    assert macros.read_macro_text("tskKERNEL_VERSION_NUMBER") is None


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

    assert macros.read_macro_int("RT_CPUS_NR") == 2
    assert macros.read_macro_int("configNUMBER_OF_CORES") == 4
    assert macros.read_macro_int("RT_VER_NUM") == 40005
    assert macros.read_macro_int("MISSING") is None
    assert macros.read_macro_int("foo()") is None
    assert fake.parsed == [
        "RT_CPUS_NR",
        "configNUMBER_OF_CORES",
        "RT_VER_NUM",
        "MISSING",
    ]


def test_read_macro_int_in_source_uses_current_cu_first(monkeypatch):
    monkeypatch.setattr(macros, "read_macro_int", lambda _name: 42)
    monkeypatch.setattr(macros, "_read_in_source", lambda *_args: None)
    assert macros.read_macro_int_in_source("PORT_BYTE", "pvPortMalloc") == 42


@pytest.mark.parametrize(
    "evaluated,expansion,expected",
    [(64, "(32 * 2)", 64), (None, "0x20UL", 32), (None, "not a number", None)],
)
def test_read_macro_int_in_source_restores_selection(
    monkeypatch, evaluated, expansion, expected
):
    class SourceGdb:
        class error(Exception):
            pass

        def __init__(self):
            self.source = "main.c"
            self.listsize = 41

        def parse_and_eval(self, name):
            assert name == "PORT_BYTE"
            if self.source != "heap.c" or evaluated is None:
                raise self.error("not evaluable in this source")
            return evaluated

        def execute(self, command, *, to_string):
            assert to_string
            if command == "info source":
                return f"Current source file is {self.source}."
            if command == "show listsize":
                return f"Number of source lines gdb will list by default is {self.listsize}."
            if command.startswith("set listsize "):
                self.listsize = int(command.split()[-1])
            elif command == "list pvPortMalloc":
                self.source = "heap.c"
            elif command == "list main.c:1":
                self.source = "main.c"
            elif command == "info macro PORT_BYTE":
                assert self.source == "heap.c"
                return f"#define PORT_BYTE {expansion}"
            else:
                pytest.fail(command)
            return ""

    gdb = SourceGdb()
    monkeypatch.setattr(bridge, "gdb", gdb)
    monkeypatch.setattr(macros, "loaded_object_path", lambda: None)

    assert macros.read_macro_int_in_source("PORT_BYTE", "pvPortMalloc") == expected
    assert (gdb.source, gdb.listsize) == ("main.c", 41)
