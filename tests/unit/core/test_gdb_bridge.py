"""Unit tests for GDB bridge helpers that do not require a target."""

from __future__ import annotations

import types
from collections import namedtuple
from pathlib import Path

import pytest

import core.gdb_bridge as bridge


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


def test_production_code_does_not_evaluate_gdb_expressions():
    """Only the checked bridge helpers may evaluate GDB expressions."""

    src_root = Path(__file__).resolve().parents[3] / "src"
    paths = [
        src_root / "gdr.py",
        *src_root.glob("core/*.py"),
        *src_root.glob("rtthread/*.py"),
        *src_root.glob("freertos/*.py"),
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

    bridge.reset_target_caches()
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


class _OptimizedOut:
    """GDB-like value reported for a variable the compiler optimized away."""

    is_optimized_out = True


@pytest.mark.parametrize(
    "local",
    [
        _Symbol(_OptimizedOut(), needs_frame=True),
        _Symbol(None, fail=True, needs_frame=True),
    ],
    ids=["optimized-out", "unreadable"],
)
def test_lookup_symbol_never_shadows_globals_with_dead_locals(local, monkeypatch):
    """An unreadable or optimized-out frame-local never hides the global."""
    global_sym = _Symbol(0x2000ABCD)
    fake = _LookupGdb(
        block={"system_heap": local}, globals_={"system_heap": global_sym}
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbol("system_heap") == 0x2000ABCD


def test_lookup_symbol_keeps_live_frame_local_values(monkeypatch):
    """A readable frame-local still wins over the same-named global."""
    local_sym = _Symbol(123, needs_frame=True)
    global_sym = _Symbol(0x2000ABCD)
    fake = _LookupGdb(block={"heap_ptr": local_sym}, globals_={"heap_ptr": global_sym})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbol("heap_ptr") == 123
    assert fake.lookups == [("block", "heap_ptr")]


def test_lookup_symbols_skips_optimized_out_values(monkeypatch):
    """The multi-site lookup drops optimized-out values before resolution."""
    global_sym = _Symbol(_OptimizedOut())
    fake = _LookupGdb(globals_={"_heap": global_sym})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbols("_heap") == []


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

    bridge.reset_target_caches()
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

    bridge.reset_target_caches()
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

    bridge.reset_target_caches()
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


class _DefinitionGdb:
    """GDB stand-in mapping one ``info symbol`` name to one declaration."""

    error = RuntimeError

    def __init__(self, symbol_text: str, descriptor):
        self.symbol_text = symbol_text
        self.descriptor = descriptor
        self.resolved: list[str] = []

    def execute(self, command: str, *, to_string: bool) -> str:
        assert to_string is True
        assert command.startswith("info symbol ")
        return self.symbol_text

    def lookup_symbol(self, name: str):
        self.resolved.append(name)
        return self.descriptor, False

    def lookup_global_symbol(self, _name: str):
        return None

    def lookup_static_symbol(self, _name: str):
        return None

    def find_pc_line(self, _addr):
        raise self.error("no line info")


@pytest.mark.parametrize(
    ("symbol_text", "base", "addr"),
    (
        ("timer_cb.constprop.0 in section .text", "timer_cb", 0x80004000),
        ("fn.isra.12 in section .text", "fn", 0x80004004),
        ("x.cold in section .text", "x", 0x80004008),
        ("local_buf.0 in section .rodata", "local_buf", 0x8000400C),
        ("g_var+4 in section .data", "g_var", 0x20001000),
    ),
)
def test_source_definition_at_strips_gcc_local_suffixes(
    symbol_text, base, addr, monkeypatch
):
    """Clone and local-static symbols resolve their base identifier's line."""
    symtab = types.SimpleNamespace(
        fullname=lambda: "/src/timers.c", filename="timers.c"
    )
    descriptor = types.SimpleNamespace(symtab=symtab, line=42, needs_frame=False)
    fake = _DefinitionGdb(symbol_text, descriptor)
    monkeypatch.setattr(bridge, "gdb", fake)

    located = bridge.source_definition_at(addr)

    assert located == ("/src/timers.c", 42, "timers.c")
    assert fake.resolved == [base]


def test_source_definition_at_keeps_plain_identifiers(monkeypatch):
    """A symbol without a suffix resolves unchanged."""
    symtab = types.SimpleNamespace(
        fullname=lambda: "/src/queues.c", filename="queues.c"
    )
    descriptor = types.SimpleNamespace(symtab=symtab, line=7, needs_frame=False)
    fake = _DefinitionGdb("xQueueRegistry in section .bss", descriptor)
    monkeypatch.setattr(bridge, "gdb", fake)

    located = bridge.source_definition_at(0x20001004)

    assert located == ("/src/queues.c", 7, "queues.c")
    assert fake.resolved == ["xQueueRegistry"]


def test_target_access_errors_excludes_keyerror():
    """A layout dict miss (a real bug) must bubble to the guard, not degrade."""
    assert KeyError not in bridge.TARGET_ACCESS_ERRORS
    assert IndexError in bridge.TARGET_ACCESS_ERRORS
    assert AttributeError in bridge.TARGET_ACCESS_ERRORS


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
    writes: list[str] = []
    fake_gdb = types.SimpleNamespace(write=writes.append)
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    def explode():
        raise ValueError("bad value")

    try:
        explode()
    except ValueError:
        bridge.show_last_exception()

    output = "".join(writes)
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


# ---------------------------------------------------------------------------
# Session guards, allowlist, arch probe degradation
# ---------------------------------------------------------------------------


def test_ensure_gdb_and_execute_degrade_outside_a_session(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", None)

    assert bridge._gdb_execute("info symbol 0x1000") == ""
    with pytest.raises(RuntimeError, match="not running inside GDB"):
        bridge._ensure_gdb()


def test_gdb_execute_refuses_commands_outside_the_allowlist(monkeypatch):
    executed: list[str] = []
    messages: list[str] = []

    class _CommandGdb:
        error = RuntimeError

        def execute(self, command: str, *, to_string: bool):  # noqa: ARG002
            executed.append(command)
            return ""

    monkeypatch.setattr(bridge, "gdb", _CommandGdb())
    monkeypatch.setattr(bridge, "err", messages.append)

    assert bridge._gdb_execute("shell rm -rf /") == ""
    assert executed == []
    assert messages == ["refusing a GDB command outside the allowlist: 'shell'"]

    assert bridge._gdb_execute("info symbol 0x1000") == ""
    assert executed == ["info symbol 0x1000"]


class _OutputGdb:
    """GDB stand-in recording stream writes and flushes."""

    STDERR = object()

    def __init__(self):
        self.writes: list[tuple[str, object]] = []
        self.flushes: list[object] = []

    def write(self, text: str, stream=None):
        self.writes.append((text, stream))

    def flush(self, stream):
        self.flushes.append(stream)


def test_output_helpers_require_gdb(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", None)

    for action in (
        lambda: bridge.write_stdout("text"),
        lambda: bridge.write_stderr("trace"),
        lambda: bridge.warn("w"),
        lambda: bridge.err("e"),
        lambda: bridge.info("i"),
    ):
        with pytest.raises(RuntimeError, match="not running inside GDB"):
            action()


def test_output_helpers_write_prefixed_and_raw_text(monkeypatch):
    fake_gdb = _OutputGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)

    bridge.warn("list degraded")
    bridge.err("command failed")
    bridge.info("session ready")
    bridge.write_stdout("raw text")
    bridge.write_stderr("trace\n")

    assert fake_gdb.writes == [
        ("[gdr] warning: list degraded\n", fake_gdb.STDERR),
        ("[gdr] error: command failed\n", fake_gdb.STDERR),
        ("[gdr] session ready\n", None),
        ("raw text", None),
        ("trace\n", fake_gdb.STDERR),
    ]
    assert fake_gdb.flushes == []


def test_output_helpers_route_warnings_and_errors_to_stderr(monkeypatch):
    streams: list[tuple[str, object]] = []

    class _StreamGdb:
        STDERR = object()

        def write(self, text: str, stream=None):
            streams.append((text, stream))

    monkeypatch.setattr(bridge, "gdb", _StreamGdb())

    bridge.warn("careful")
    bridge.err("broken")
    bridge.info("ready")

    assert streams == [
        ("[gdr] warning: careful\n", _StreamGdb.STDERR),
        ("[gdr] error: broken\n", _StreamGdb.STDERR),
        ("[gdr] ready\n", None),
    ]


def test_write_stderr_flushes_when_requested_and_tolerates_missing_flush(monkeypatch):
    fake_gdb = _OutputGdb()
    monkeypatch.setattr(bridge, "gdb", fake_gdb)
    bridge.write_stderr("line\n", flush=True)
    assert fake_gdb.writes == [("line\n", fake_gdb.STDERR)]
    assert fake_gdb.flushes == [fake_gdb.STDERR]

    class _NoFlush:
        STDERR = object()

        def __init__(self):
            self.writes: list[str] = []

        def write(self, text: str, stream=None):  # noqa: ARG002
            self.writes.append(text)

    minimal = _NoFlush()
    monkeypatch.setattr(bridge, "gdb", minimal)
    bridge.write_stderr("next\n", flush=True)
    assert minimal.writes == ["next\n"]


def test_classify_value_type_classifies_pointer_composite_other_and_unavailable(
    monkeypatch,
):
    fake_gdb = types.SimpleNamespace(
        TYPE_CODE_PTR=1,
        TYPE_CODE_STRUCT=2,
        TYPE_CODE_UNION=3,
        error=RuntimeError,
    )

    def _value(code, *, broken=False):
        def strip():
            if broken:
                raise fake_gdb.error("unreadable type")
            return types.SimpleNamespace(code=code)

        return types.SimpleNamespace(type=types.SimpleNamespace(strip_typedefs=strip))

    monkeypatch.setattr(bridge, "gdb", fake_gdb)
    assert bridge.classify_value_type(_value(1)) == "ptr"
    assert bridge.classify_value_type(_value(2)) == "composite"
    assert bridge.classify_value_type(_value(3)) == "composite"
    assert bridge.classify_value_type(_value(4)) == "other"
    assert bridge.classify_value_type(_value(None)) is None
    assert bridge.classify_value_type(_value(1, broken=True)) is None
    assert bridge.classify_value_type(None) is None
    assert bridge.classify_value_type(types.SimpleNamespace(type=None)) is None
    monkeypatch.setattr(bridge, "gdb", None)
    assert bridge.classify_value_type(_value(1)) is None


class _BrokenDeref:
    def __int__(self) -> int:
        return 1

    def dereference(self):
        raise RuntimeError("invalid memory")


def test_safe_dereference_contains_a_failing_dereference():
    assert bridge.safe_dereference(_BrokenDeref()) is None


class _BrokenArchGdb:
    class error(Exception):
        pass

    class MemoryError(Exception):
        pass

    def selected_inferior(self):
        raise AttributeError("no inferior")

    def lookup_type(self, _name: str):
        raise AttributeError("no void")


def test_get_arch_info_returns_none_when_both_width_probes_fail(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", _BrokenArchGdb())

    assert bridge.get_arch_info() is None


def test_get_arch_info_rejects_a_non_positive_pointer_width(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", _FakeArchGdb(0, "little endian"))

    assert bridge.get_arch_info() is None


def test_get_arch_info_returns_none_when_the_endian_probe_fails(monkeypatch):
    fake = _FakeArchGdb(4, "little endian")
    monkeypatch.setattr(bridge, "gdb", fake)

    def boom(_command: str) -> str:
        raise fake.error("cannot query endianness")

    monkeypatch.setattr(bridge, "_gdb_execute", boom)

    assert bridge.get_arch_info() is None


# ---------------------------------------------------------------------------
# Symbol table lookups
# ---------------------------------------------------------------------------


def test_global_symbol_lookup_is_cached_and_contains_lookup_errors(monkeypatch):
    symbol = _Symbol(0x20001000)
    fake = _LookupGdb(static={"cached": symbol})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge._lookup_global_or_static_symbol("cached") is symbol
    assert bridge._lookup_global_or_static_symbol("cached") is symbol
    assert fake.lookups == [("global", "cached"), ("static", "cached")]


class _ExplodingSymbolGdb:
    error = RuntimeError

    def lookup_global_symbol(self, _name: str):
        raise RuntimeError("global table unreadable")

    def lookup_static_symbol(self, _name: str):
        raise RuntimeError("static table unreadable")


def test_global_symbol_lookup_degrades_when_both_tables_raise(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", _ExplodingSymbolGdb())

    assert bridge._lookup_global_or_static_symbol("missing") is None


def test_lookup_symbols_honors_a_custom_single_lookup(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", None)

    def single_lookup(name: str):
        return f"value:{name}" if name == "found" else None

    found = bridge.lookup_symbols("found", single_lookup=single_lookup)
    assert found == ["value:found"]
    assert bridge.lookup_symbols("absent", single_lookup=single_lookup) == []


def test_lookup_symbols_degrades_when_the_global_table_raises(monkeypatch):
    class _GlobalRaises(_LookupGdb):
        def lookup_global_symbol(self, name: str):
            self.lookups.append(("global", name))
            raise self.error("global table unreadable")

    monkeypatch.setattr(bridge, "gdb", _GlobalRaises())

    assert bridge.lookup_symbols("g_var") == []


def test_lookup_symbols_degrades_when_the_static_table_raises(monkeypatch):
    class _StaticAllRaises(_LookupGdb):
        def lookup_static_symbols(self, name: str):
            self.lookups.append(("static_all", name))
            raise self.error("static table unreadable")

    monkeypatch.setattr(bridge, "gdb", _StaticAllRaises())

    assert bridge.lookup_symbols("s_var") == []


def test_lookup_symbols_ignores_a_non_iterable_static_result(monkeypatch):
    class _StaticAllScalar(_LookupGdb):
        def lookup_static_symbols(self, name: str):
            self.lookups.append(("static_all", name))
            return 7

    monkeypatch.setattr(bridge, "gdb", _StaticAllScalar())

    assert bridge.lookup_symbols("s_var") == []


def test_lookup_symbols_falls_back_to_the_frame_aware_lookup(monkeypatch):
    symbol = _Symbol(0x20001000)
    fake = _LookupGdb(block={"frame_sym": symbol})
    monkeypatch.setattr(bridge, "gdb", fake)
    bridge._sync_symbol_cache_owner()
    bridge._symbols_cache["frame_sym"] = ()

    assert bridge.lookup_symbols("frame_sym") == [0x20001000]


def test_lookup_symbol_at_returns_none_when_the_query_fails(monkeypatch):
    class _InfoGdb:
        error = RuntimeError

    monkeypatch.setattr(bridge, "gdb", _InfoGdb())
    monkeypatch.setattr(bridge, "_symbol_at_cache", {})

    def boom(_command: str) -> str:
        raise _InfoGdb.error("symbol table unavailable")

    monkeypatch.setattr(bridge, "_gdb_execute", boom)

    assert bridge.lookup_symbol_at(0x1000) is None


# ---------------------------------------------------------------------------
# Source lookups
# ---------------------------------------------------------------------------


def test_source_location_at_returns_none_on_a_line_table_error(monkeypatch):
    class _LineGdb:
        error = RuntimeError

        def find_pc_line(self, _addr: int):
            raise RuntimeError("no line table")

    monkeypatch.setattr(bridge, "gdb", _LineGdb())

    assert bridge.source_location_at(0x1000) is None


def test_source_definition_at_falls_back_when_no_symbol_matches(monkeypatch):
    fake = _DefinitionGdb("No symbol matches 0x1000.\n", None)
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.source_definition_at(0x1000) is None
    assert fake.resolved == []


def test_source_definition_at_skips_names_that_are_not_identifiers(monkeypatch):
    fake = _DefinitionGdb("odd name+4 in section .text\n", None)
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.source_definition_at(0x1000) is None
    assert fake.resolved == []


def test_source_definition_at_falls_back_when_the_symbol_is_unresolved(monkeypatch):
    fake = _DefinitionGdb("ghost_var in section .bss\n", None)
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.source_definition_at(0x2000) is None


def test_source_definition_at_falls_back_for_a_descriptor_without_a_line(monkeypatch):
    descriptor = types.SimpleNamespace(symtab=None, line=0, needs_frame=False)
    fake = _DefinitionGdb("g_var in section .data\n", descriptor)
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.source_definition_at(0x20001000) is None


class _RaisingSymtab:
    @property
    def symtab(self):
        raise ValueError("no symtab")

    @property
    def line(self) -> int:
        return 42

    needs_frame = False


def test_source_definition_at_ignores_an_unreadable_descriptor(monkeypatch):
    fake = _DefinitionGdb("g_var in section .data\n", _RaisingSymtab())
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.source_definition_at(0x20001000) is None


# ---------------------------------------------------------------------------
# Loaded image, type, and memo helpers
# ---------------------------------------------------------------------------


def test_loaded_object_path_requires_gdb(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", None)

    assert bridge.loaded_object_path() is None


def test_loaded_object_path_reads_the_current_progspace(monkeypatch):
    fake = types.SimpleNamespace(
        current_progspace=lambda: types.SimpleNamespace(filename="/fw/app.elf")
    )
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.loaded_object_path() == "/fw/app.elf"


def test_loaded_object_path_degrades_without_a_usable_filename(monkeypatch):
    class _ProgspaceRaises:
        error = RuntimeError

        def current_progspace(self):
            raise RuntimeError("no progspace")

    monkeypatch.setattr(bridge, "gdb", _ProgspaceRaises())
    assert bridge.loaded_object_path() is None

    for filename in (None, "", 42):
        monkeypatch.setattr(
            bridge,
            "gdb",
            types.SimpleNamespace(
                current_progspace=lambda name=filename: types.SimpleNamespace(
                    filename=name
                )
            ),
        )
        assert bridge.loaded_object_path() is None


def test_type_size_and_field_names_degrade_for_unknown_type_names(monkeypatch):
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    assert bridge.type_size("struct gone") is None
    assert bridge.type_field_names("struct gone") == frozenset()

    monkeypatch.setattr(
        bridge, "lookup_type", lambda _name: _FakeDwarfType(fields=("node",))
    )
    assert bridge.type_field_names("struct item") == frozenset({"node"})


def test_linker_symbol_address_degrades_when_gdb_rejects_the_label(monkeypatch):
    class _AddressGdb:
        error = RuntimeError

        def parse_and_eval(self, _expr: str):
            raise RuntimeError("no such symbol")

    monkeypatch.setattr(bridge, "gdb", _AddressGdb())

    assert bridge.linker_symbol_address("_estack") is None


def test_list_variables_forwards_info_variables(monkeypatch):
    monkeypatch.setattr(bridge, "_gdb_execute", lambda command: f"out:{command}")

    assert bridge.list_variables() == "out:info variables"


def test_loadable_ranges_requires_gdb(monkeypatch):
    monkeypatch.setattr(bridge, "_loadable_ranges_cache", None)
    monkeypatch.setattr(bridge, "gdb", None)

    assert bridge.loadable_ranges() == ()


def test_loadable_ranges_degrades_when_the_section_map_is_unreadable(monkeypatch):
    class _NoFilesGdb:
        error = RuntimeError

    monkeypatch.setattr(bridge, "_loadable_ranges_cache", None)
    monkeypatch.setattr(bridge, "gdb", _NoFilesGdb())

    def boom(_command: str) -> str:
        raise AttributeError("no info files")

    monkeypatch.setattr(bridge, "_gdb_execute", boom)

    assert bridge.loadable_ranges() == ()


def test_loadable_ranges_skips_reversed_section_bounds(monkeypatch):
    monkeypatch.setattr(bridge, "_loadable_ranges_cache", None)
    monkeypatch.setattr(bridge, "gdb", _FilesGdb("0x2000 - 0x1000 is .data\n"))

    assert bridge.loadable_ranges() == ()


def test_read_bytes_degrades_when_memory_is_unreadable(monkeypatch):
    class _MemoryFails(_FakeArchGdb):
        def read_memory(self, _addr: int, _size: int) -> bytes:
            raise self.MemoryError("unmapped")

    monkeypatch.setattr(bridge, "gdb", _MemoryFails(4, "little endian"))

    assert bridge.read_bytes(0x1000, 4) is None


def test_source_line_reads_existing_lines_and_degrades(tmp_path):
    source = tmp_path / "app.c"
    source.write_text("int main() {\n    return 0;\n}\n", encoding="utf-8")

    assert bridge._source_line(str(source), 2) == "return 0;"
    assert bridge._source_line(str(source), 0) == ""
    assert bridge._source_line(str(source), 99) == ""
    assert bridge._source_line(str(tmp_path / "missing.c"), 1) == ""


def test_show_last_exception_outside_a_handler_reports_the_misuse(monkeypatch):
    messages: list[str] = []
    monkeypatch.setattr(
        bridge, "gdb", types.SimpleNamespace(write=lambda *_a, **_k: None)
    )
    monkeypatch.setattr(bridge, "err", messages.append)

    bridge.show_last_exception()

    assert messages == ["show_last_exception() called outside of an exception handler"]


_Frame = namedtuple("_Frame", "filename lineno method code")


def test_show_last_exception_omits_unavailable_source_lines(monkeypatch):
    writes: list[str] = []
    shared = types.SimpleNamespace(write=writes.append, VERSION="13.2")
    monkeypatch.setattr(bridge, "gdb", shared)
    monkeypatch.setattr(
        bridge,
        "_traceback",
        types.SimpleNamespace(
            extract_tb=lambda _tb: [_Frame("/fw/app.c", 12, "run", None)]
        ),
    )
    monkeypatch.setattr(bridge, "_source_line", lambda _file, _line: "")

    try:
        raise ValueError("bad value")
    except ValueError:
        bridge.show_last_exception()

    output = "".join(writes)
    assert '  File "/fw/app.c", line 12, in run()' in output
    assert "    " not in output
    assert "GDB: 13.2" in output


def test_gdb_function_guard_debug_reports_and_converts_unexpected_errors(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", _FunctionGdb())
    monkeypatch.setattr(bridge, "is_debug", lambda: True)
    shown: list[bool] = []
    monkeypatch.setattr(bridge, "show_last_exception", lambda: shown.append(True))
    monkeypatch.setattr(bridge, "propagate_exception", lambda: False)

    @bridge.gdb_function_guard
    def function():
        raise ValueError("boom")

    with pytest.raises(_FunctionGdb.GdbError, match="function: ValueError: boom"):
        function()
    assert shown == [True]

    monkeypatch.setattr(bridge, "propagate_exception", lambda: True)

    @bridge.gdb_function_guard
    def propagating():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        propagating()


def test_gdb_function_guard_without_gdb_passes_the_exception_through(monkeypatch):
    monkeypatch.setattr(bridge, "gdb", None)

    @bridge.gdb_function_guard
    def function():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        function()


def test_lookup_symbols_rejects_call_syntax_before_querying_gdb(monkeypatch):
    fake = _LookupGdb()
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.lookup_symbols("bad()") == []
    assert fake.lookups == []


def test_lookup_type_returns_the_type_or_none(monkeypatch):
    marker = object()
    monkeypatch.setattr(
        bridge, "gdb", types.SimpleNamespace(error=RuntimeError, lookup_type={}.get)
    )
    assert bridge.lookup_type("void") is None

    monkeypatch.setattr(
        bridge,
        "gdb",
        types.SimpleNamespace(
            error=RuntimeError,
            lookup_type=lambda name: marker if name == "void" else None,
        ),
    )
    assert bridge.lookup_type("void") is marker
    assert bridge.lookup_type("missing") is None

    class _Raises:
        error = RuntimeError

        def lookup_type(self, _name: str):
            raise RuntimeError("type table unreadable")

    monkeypatch.setattr(bridge, "gdb", _Raises())
    assert bridge.lookup_type("void") is None


def test_eval_identifier_evaluates_only_plain_identifiers(monkeypatch):
    fake = _EvalGdb({"RT_VER_NUM": 40005})
    monkeypatch.setattr(bridge, "gdb", fake)

    assert bridge.eval_identifier("RT_VER_NUM") == 40005
    assert bridge.eval_identifier("missing") is None
    assert bridge.eval_identifier("foo()") is None
    assert fake.parsed == ["RT_VER_NUM", "missing"]
