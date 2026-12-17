"""GDB Python API wrappers.

Reads symbols, types, and memory from the halted inferior and guards GDB invocations.

The module is importable outside GDB. Helpers requiring a live session
raise ``RuntimeError`` when GDB is unavailable unless their contract
specifies a fallback.
"""

from __future__ import annotations

import functools
import platform
import re
import sys
import traceback as _traceback
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Literal

from .constants import GDR_DEBUG, GDR_MAX_CSTRING_LENGTH, GDR_PROPAGATE_EXCEPTION
from .formatting import SourceLoc

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ArchInfo:
    """Target architecture properties needed for raw memory decoding.

    Attributes:
        ptrsize: Pointer width in target bytes.
        endian: Target byte order, either ``"little"`` or ``"big"``.
    """

    ptrsize: int
    endian: str


def _ensure_gdb() -> None:
    """Raise RuntimeError if not running inside GDB."""
    if gdb is None:
        raise RuntimeError("not running inside GDB")


def write_stdout(text: str) -> None:
    """Write raw text to GDB stdout without any prefix or wrapping."""
    _ensure_gdb()
    gdb.write(text)


def write_stderr(text: str, *, flush: bool = False) -> None:
    """Write raw text to GDB stderr, optionally flushing the stream."""
    _ensure_gdb()
    gdb.write(text, stream=gdb.STDERR)
    if flush:
        flush_fn = getattr(gdb, "flush", None)
        if flush_fn is not None:
            flush_fn(gdb.STDERR)


def warn(msg: str) -> None:
    """Print a warning-prefixed message to GDB stderr."""
    _ensure_gdb()
    gdb.write(f"[gdr] warning: {msg}\n", stream=gdb.STDERR)


def err(msg: str) -> None:
    """Print an error-prefixed message to GDB stderr.

    Distinct from :func:`warn` in severity: ``warn`` is for recoverable
    degradation (e.g. symbol not found), ``err`` is for a command that
    failed outright.
    """
    _ensure_gdb()
    gdb.write(f"[gdr] error: {msg}\n", stream=gdb.STDERR)


def info(msg: str) -> None:
    """Print an info-prefixed message to GDB stdout."""
    _ensure_gdb()
    gdb.write(f"[gdr] {msg}\n")


# The GDB CLI commands GDR issues through the single execution helper below.
# NOTE: every command is internally constructed from one of these command names
# plus identifiers, addresses or source paths GDB itself reported, so an
# allowlist keeps a malformed name from becoming an arbitrary command.
_ALLOWED_GDB_COMMANDS = frozenset({"info", "list", "set", "show"})


def _gdb_execute(command: str) -> str:
    """Run one GDB console command and return its captured output.

    All ``gdb.execute`` calls in the project funnel through this single
    name so command execution stays in the bridge (adapters never touch
    ``gdb.execute`` directly) and error handling is uniform: a failed
    command returns ``""`` and lets the caller decide, exactly like the
    old per-site ``except gdb.error: return None`` shapes.
    """
    if gdb is None:
        return ""
    command_name = command.strip().split(" ", 1)[0]
    if command_name not in _ALLOWED_GDB_COMMANDS:
        err(f"refusing a GDB command outside the allowlist: {command_name!r}")
        return ""
    try:
        # NOTE: GDR's single GDB CLI choke point.  Every command is built from
        # an allowlist of command names plus identifiers, addresses and source paths GDB
        # itself reported, so no query language is involved; the bare marker also
        # covers analysers that report this call under a different rule id.
        # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query
        return gdb.execute(command, to_string=True)  # nosemgrep
    except gdb.error:
        return ""


# Expected target/kernel-data access errors shared by every adapter.
# Probing kernel structures degrades on these and returns a safe default
# (None/0/[]); anything outside the set bubbles to a command guard for a
# full diagnostic.  Kept in exactly one place (with the gdb-None fallback
# spelled once) so adapters never re-declare near-identical tuples.
if gdb is not None:
    TARGET_ACCESS_ERRORS: tuple[type[BaseException], ...] = (
        gdb.error,
        gdb.MemoryError,
        IndexError,
        TypeError,
        ValueError,
        AttributeError,
    )
else:
    TARGET_ACCESS_ERRORS = (IndexError, TypeError, ValueError, AttributeError)


def classify_value_type(value) -> Literal["ptr", "composite", "other"] | None:
    """Classify a GDB value's type as pointer, composite, other, or unavailable."""
    if gdb is None or value is None:
        return None
    vtype = getattr(value, "type", None)
    if vtype is None:
        return None
    error_types: tuple[type[BaseException], ...] = (
        AttributeError,
        TypeError,
        ValueError,
    )
    gdb_error = getattr(gdb, "error", None)
    if isinstance(gdb_error, type) and issubclass(gdb_error, BaseException):
        error_types = (gdb_error, *error_types)
    try:
        code = vtype.strip_typedefs().code
    except error_types:
        return None
    if code == gdb.TYPE_CODE_PTR:
        return "ptr"
    if code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        return "composite"
    if code is not None:
        return "other"
    return None


def safe_int(value) -> int | None:
    """Best-effort scalar conversion, returning ``None`` on any exception.

    Use :func:`read_int` for target values when unexpected conversion
    exceptions must propagate to the command guard.
    """
    try:
        return int(value)
    except Exception:
        return None


def value_address(value) -> int:
    """Return a GDB-like value's address, or zero when it is unavailable."""
    try:
        return safe_int(value.address) or 0
    except Exception:
        return 0


def safe_dereference(pointer):
    """Dereference a non-null GDB-like pointer without propagating errors."""
    try:
        return pointer.dereference() if safe_int(pointer) else None
    except Exception:
        return None


def get_arch_info() -> ArchInfo | None:
    """Return a fresh pointer-width and byte-order snapshot for the target.

    Returns ``None`` when GDB cannot resolve either property. The result is
    intentionally not cached because reconnecting or changing GDB's target
    architecture or endianness can invalidate it.
    """
    _ensure_gdb()
    try:
        # type: ignore[attr-defined] - Architecture.void_type() exists at runtime
        # but is missing from the bundled gdb type stub; the AttributeError
        # branch below already covers GDB builds that lack it.
        ptrsize = gdb.selected_inferior().architecture().void_type().pointer().sizeof  # type: ignore[attr-defined]
    except (AttributeError, TypeError, gdb.error):
        try:
            ptrsize = gdb.lookup_type("void").pointer().sizeof
        except (AttributeError, TypeError, gdb.error):
            return None

    if not isinstance(ptrsize, int) or ptrsize <= 0:
        return None

    try:
        endian_output = _gdb_execute("show endian").lower()
    except gdb.error:
        return None

    is_little_endian = "little endian" in endian_output
    is_big_endian = "big endian" in endian_output
    if is_little_endian == is_big_endian:
        return None
    endian = "little" if is_little_endian else "big"
    return ArchInfo(ptrsize=ptrsize, endian=endian)


def arch_or_default() -> tuple[int, Literal["little", "big"]]:
    """Return ``(pointer width in bytes, target byte order)`` for raw reads.

    Degrades to ``(4, "little")`` when the architecture is unknown or the
    pointer width is not 4/8, so raw-memory decoders outside a GDB session or
    against an exotic target never crash on a ``None``.
    """
    info = get_arch_info() if gdb is not None else None
    if info is None or info.ptrsize not in (4, 8):
        return (4, "little")
    endian: Literal["little", "big"] = "little" if info.endian == "little" else "big"
    return (info.ptrsize, endian)


def read_uint_at(
    address: int, size: int, *, endian: Literal["little", "big"] | None = None
) -> int | None:
    """Read a `size`-byte unsigned integer at `address`, or ``None``.

    When `endian` is omitted, resolve it from the current target. Pass the
    byte order from :func:`arch_or_default` when reading a series of values.
    """
    if endian is None:
        _, endian = arch_or_default()
    raw = read_bytes(address, size)
    if raw is None or len(raw) != size:
        return None
    return int.from_bytes(raw, byteorder=endian)


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SYMBOL_LOOKUP_ERRORS = (TypeError, ValueError, RuntimeError, AttributeError)


def is_plain_identifier(name: str) -> bool:
    """Return whether *name* is a single C identifier with no call or index."""
    return bool(_IDENTIFIER.fullmatch(name))


_SYMBOL_AT_CACHE_LIMIT = 4096
_symbol_cache_owner: tuple[int, int] | None = None
_symbol_cache: dict[str, Any] = {}
_symbols_cache: dict[str, tuple[Any, ...]] = {}
_symbol_at_cache: dict[int, str | None] = {}


def _clear_symbol_caches() -> None:
    _symbol_cache.clear()
    _symbols_cache.clear()
    _symbol_at_cache.clear()


def _sync_symbol_cache_owner() -> None:
    global _symbol_cache_owner
    owner = (id(gdb), id(_gdb_execute))
    if _symbol_cache_owner != owner:
        _clear_symbol_caches()
        _symbol_cache_owner = owner


def _lookup_global_or_static_symbol(name: str):
    """Return the cached global or file-static descriptor for *name*, if any."""
    _sync_symbol_cache_owner()
    if name in _symbol_cache:
        return _symbol_cache[name]
    symbol = None
    try:
        symbol = gdb.lookup_global_symbol(name)
    except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
        symbol = None
    if symbol is None:
        try:
            symbol = gdb.lookup_static_symbol(name)
        except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
            symbol = None
    _symbol_cache[name] = symbol
    return symbol


def _lookup_gdb_symbol(name: str):
    """Return a ``gdb.Symbol`` for *name*, or ``None``.

    Searches the selected block, then globals, then file-static symbols.
    Global/static descriptors (and misses) are cached per session; frame-local
    symbols (``needs_frame``) bypass the cache so another stop's frame never
    reuses them. Does not evaluate expressions or call inferior functions.
    """
    _sync_symbol_cache_owner()
    if name in _symbol_cache:
        return _symbol_cache[name]
    symbol = None
    try:
        found, _is_field = gdb.lookup_symbol(name)
        symbol = found
    except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
        symbol = None
    if symbol is not None and getattr(symbol, "needs_frame", False):
        return symbol
    if symbol is None:
        return _lookup_global_or_static_symbol(name)
    _symbol_cache[name] = symbol
    return symbol


def _read_symbol_value(symbol) -> gdb.Value | None:
    try:
        value = symbol.value()
    except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
        return None
    if getattr(value, "is_optimized_out", False):
        return None
    return value


def lookup_symbol(name: str) -> gdb.Value | None:
    """Look up a global or file-static data symbol by identifier.

    A live frame-local value is returned when the current frame provides one;
    an unreadable or optimized-out frame-local never shadows the global or
    file-static symbol carrying the same identifier.
    """
    if not is_plain_identifier(name):
        return None
    _ensure_gdb()
    symbol = _lookup_gdb_symbol(name)
    value = _read_symbol_value(symbol) if symbol is not None else None
    if value is None and getattr(symbol, "needs_frame", False):
        fallback = _lookup_global_or_static_symbol(name)
        value = _read_symbol_value(fallback) if fallback is not None else None
    return value


def lookup_symbols(name: str, *, single_lookup=None) -> list[gdb.Value]:
    """Return every global and file-static data symbol matching *name*.

    Global and file-static ``gdb.Symbol`` descriptors are cached per session;
    each call still reads ``symbol.value()`` live so dynamic pointers stay
    current across target stops.
    """
    if single_lookup is not None and single_lookup is not lookup_symbol:
        value = single_lookup(name)
        return [value] if value is not None else []
    if not is_plain_identifier(name):
        return []
    _ensure_gdb()
    _sync_symbol_cache_owner()
    cached = _symbols_cache.get(name)
    if cached is None:
        found_syms: list[Any] = []
        try:
            global_sym = gdb.lookup_global_symbol(name)
        except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
            global_sym = None
        if global_sym is not None:
            found_syms.append(global_sym)
        static_all = getattr(gdb, "lookup_static_symbols", None)
        if callable(static_all):
            try:
                found = static_all(name)
            except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
                found = None
            if isinstance(found, Iterable):
                found_syms.extend(found)
        cached = tuple(found_syms)
        _symbols_cache[name] = cached
    values = [v for sym in cached if (v := _read_symbol_value(sym)) is not None]
    if not values:
        fallback = _lookup_gdb_symbol(name)
        val = _read_symbol_value(fallback) if fallback is not None else None
        if val is not None:
            values.append(val)
    return values


def lookup_symbol_at(addr: int) -> str | None:
    """Look up the symbol and offset at a target address.

    Returns a display-ready ``"symbol+offset"`` string without enclosing
    brackets, or ``None`` when no symbol covers ``addr``. Results are cached
    per session (bounded) because symbol addresses are static for a loaded
    objfile; transient GDB errors are never cached.
    """
    _ensure_gdb()
    _sync_symbol_cache_owner()
    if addr in _symbol_at_cache:
        return _symbol_at_cache[addr]
    try:
        symbol = _gdb_execute(f"info symbol {addr:#x}").strip()
    except gdb.error:
        return None
    if not symbol:
        return None
    if symbol.startswith("No symbol matches"):
        result: str | None = None
    else:
        cleaned = symbol.partition(" in section ")[0]
        result = cleaned.replace(" + ", "+").replace(" - ", "-")
    if len(_symbol_at_cache) >= _SYMBOL_AT_CACHE_LIMIT:
        _symbol_at_cache.pop(next(iter(_symbol_at_cache)))
    _symbol_at_cache[addr] = result
    return result


def source_location_at(addr: int) -> SourceLoc | None:
    """Return the source line covering ``addr`` as a :class:`SourceLoc`.

    Reads only the debug line table through ``gdb.find_pc_line``, never the
    target memory, so it is safe on a halted target. ``None`` when the address
    carries no line info. An ARM Thumb function pointer has bit 0 set, but the
    line table is keyed on the even instruction address, so that bit is
    cleared first.
    """
    _ensure_gdb()
    try:
        sal = gdb.find_pc_line(addr & ~1)
    except gdb.error:
        return None
    if sal.symtab is None or sal.line <= 0:
        return None
    return SourceLoc(sal.symtab.fullname(), int(sal.line), sal.symtab.filename)


# GCC appends clone/local-static suffixes (`.constprop.0`, `.isra.3`,
# `.cold`, `.part.1`, `.lto_priv.2`, or a bare local `.<digits>`) to emitted
# symbols; the base identifier is what GDB's symbol tables can resolve.
_GCC_LOCAL_SUFFIX = re.compile(
    r"(?:\.(?:constprop|isra|part|cold|lto_priv)(?:\.\d+)?|\.\d+)+$"
)


def source_definition_at(addr: int) -> SourceLoc | None:
    """Resolve a data symbol's declaration, falling back to its code line.

    Symbol lookup is identifier-only; offsets never become GDB expressions and
    GCC clone/local-static suffixes are stripped before resolution.
    """
    _ensure_gdb()
    name = lookup_symbol_at(addr)
    if name:
        name = re.split(r"[+-]", name, maxsplit=1)[0]
        name = _GCC_LOCAL_SUFFIX.sub("", name)
        if is_plain_identifier(name):
            symbol = _lookup_gdb_symbol(name)
            if symbol is not None:
                try:
                    if symbol.symtab is not None and symbol.line > 0:
                        return SourceLoc(
                            symbol.symtab.fullname(),
                            int(symbol.line),
                            symbol.symtab.filename,
                        )
                except (gdb.error, AttributeError, TypeError, ValueError):
                    pass
    return source_location_at(addr)


def format_code_address(
    address: int | None,
    *,
    symbol_lookup: Callable[[int], str | None] | None = None,
    show_zero: bool = False,
) -> str:
    """Render a target code address as a resolved symbol or hexadecimal."""
    from .formatting import format_symbol_or_address

    lookup = lookup_symbol_at if symbol_lookup is None else symbol_lookup
    return format_symbol_or_address(
        address,
        lookup(address) if address else None,
        show_zero=show_zero,
    )


def loaded_object_path() -> str | None:
    """Path of the loaded object file, or ``None`` when GDB has none."""
    if gdb is None:
        return None
    gdb_error = getattr(gdb, "error", None)
    caught: tuple[type[BaseException], ...] = (
        (gdb_error, AttributeError, RuntimeError)
        if isinstance(gdb_error, type) and issubclass(gdb_error, BaseException)
        else (AttributeError, RuntimeError)
    )
    try:
        filename = getattr(gdb.current_progspace(), "filename", None)
    except caught:
        return None
    return filename if isinstance(filename, str) and filename else None


def symbol_exists(name: str) -> bool:
    """Return whether a DWARF/ELF symbol named *name* is visible.

    Function symbols used as config probes are detected without reading
    ``symbol.value()``, so a missing selected frame cannot hide them.
    """
    if not is_plain_identifier(name):
        return False
    _ensure_gdb()
    return _lookup_gdb_symbol(name) is not None


def lookup_type(name: str) -> gdb.Type | None:
    """Look up a type by its GDB name."""
    _ensure_gdb()
    try:
        return gdb.lookup_type(name)
    except gdb.error:
        return None


def type_size(type_or_name) -> int | None:
    """Return ``sizeof`` of a GDB type (or type name) in bytes, or ``None``.

    The width is used for raw-memory reads and width-adaptive decode; an
    unresolvable type (missing DWARF, ``gdb.Type`` without ``sizeof``)
    degrades to ``None`` so callers render ``N/A`` instead of crashing.
    ``int()`` around the size normalises GDB pointer sizes on some ports.
    Duck-typed on ``sizeof`` so it also works on stand-in fake types in
    unit tests (no ``gdb.Type`` in scope).
    """
    try:
        if isinstance(type_or_name, str):
            typ = lookup_type(type_or_name)
            if typ is None:
                return None
            return int(typ.sizeof)
        return int(type_or_name.sizeof)
    except TARGET_ACCESS_ERRORS:
        return None


def array_bound(value_or_type) -> int | None:
    """Return the element count of an array type/value, or ``None``.

    ``gdb.Type`` reports the bound as a ``range``; a declaration without a
    bound (``extern T sym[]``) reports ``(0, -1)`` i.e. count 0, which is
    unknown, not a real zero-length array -- ``None`` says so.  Accepts a
    ``gdb.Type``, a ``gdb.Value`` (via its ``.type``) or a type name.
    """
    try:
        typ = (
            lookup_type(value_or_type)
            if isinstance(value_or_type, str)
            else getattr(value_or_type, "type", value_or_type)
        )
        if typ is None:
            return None
        count = typ.strip_typedefs().range()[1] + 1
        return count if count > 0 else None
    except TARGET_ACCESS_ERRORS:
        return None


def type_field_names(type_or_name) -> frozenset[str]:
    """Return the DWARF member names of a struct type, or an empty set.

    ``strip_typedefs`` is applied so a typedef spelling of a struct exposes
    the same members as the tagged spelling.  Unreadable or absent types
    degrade to an empty set (``None`` would force every caller into a
    ``or set()`` dance).
    """
    try:
        if isinstance(type_or_name, str):
            typ = lookup_type(type_or_name)
            if typ is None:
                return frozenset()
        else:
            typ = type_or_name
        return frozenset(f.name for f in typ.strip_typedefs().fields() if f.name)
    except TARGET_ACCESS_ERRORS:
        return frozenset()


def eval_identifier(name: str) -> gdb.Value | None:
    """Evaluate one C identifier on the host after rejecting call syntax.

    GDB expands preprocessor macros and constant expressions without
    resuming the inferior. ``foo()``, ``_timer_list[0]``, and convenience
    variables are rejected so this cannot become an inferior function call.
    """
    if not is_plain_identifier(name):
        return None
    _ensure_gdb()
    try:
        return gdb.parse_and_eval(name)
    except (gdb.error, *_SYMBOL_LOOKUP_ERRORS):
        return None


def linker_symbol_address(name: str) -> int | None:
    """Return one linker-defined symbol's address without resuming the target.

    Absolute labels such as ``_estack`` have no DWARF type, so a bare
    ``parse_and_eval`` rejects them.  Taking the address is an address
    computation only; the name is still restricted to one plain identifier.
    """
    if not is_plain_identifier(name):
        return None
    _ensure_gdb()
    try:
        return int(gdb.parse_and_eval(f"&{name}"))
    except (gdb.error, *_SYMBOL_LOOKUP_ERRORS, TypeError, ValueError):
        return None


_SECTION_RANGE_RE = re.compile(r"0x([0-9a-fA-F]+)\s*-\s*0x([0-9a-fA-F]+)")
_loadable_ranges_cache: tuple[tuple[int, int], ...] | None = None


def list_variables() -> str:
    """Return GDB's variable declarations, or an empty string if unavailable."""
    return _gdb_execute("info variables")


def loadable_ranges() -> tuple[tuple[int, int], ...]:
    """Return loadable ELF section ranges from ``info files``, or empty.

    An empty result means the map is unknown (unit tests, or GDB not ready),
    so callers skip the range check rather than inventing a RAM window.  The
    section map is static once a target is loaded, so the result is cached
    per session; :func:`reset_target_caches` forces a fresh read (e.g.
    after reconnecting GDB to a different image).
    """
    global _loadable_ranges_cache
    if _loadable_ranges_cache is not None:
        return _loadable_ranges_cache
    if gdb is None:
        return ()
    try:
        output = _gdb_execute("info files")
    except (gdb.error, AttributeError):
        return ()
    ranges: list[tuple[int, int]] = []
    for match in _SECTION_RANGE_RE.finditer(output or ""):
        low = int(match.group(1), 16)
        high = int(match.group(2), 16)
        if high > low:
            ranges.append((low, high))
    _loadable_ranges_cache = tuple(ranges)
    return _loadable_ranges_cache


def reset_target_caches() -> None:
    """Drop loadable ranges and cached symbols when the image changes."""
    global _loadable_ranges_cache, _symbol_cache_owner
    _loadable_ranges_cache = None
    _symbol_cache_owner = None
    _clear_symbol_caches()


def array_item(value, index):
    """Return ``value[index]`` safely, or ``None`` on any access error."""
    try:
        return value[index]
    except TARGET_ACCESS_ERRORS:
        return None


def read_int(value: gdb.Value | None) -> int | None:
    """Convert a target value to ``int`` using GDB's target byte order.

    Return ``None`` for an absent value or a :data:`TARGET_ACCESS_ERRORS`
    failure during conversion. Other exceptions propagate to the caller.
    """
    if value is None:
        return None
    try:
        return int(value)
    except TARGET_ACCESS_ERRORS:
        return None


def read_cstring(
    value: gdb.Value | None, max_len: int = GDR_MAX_CSTRING_LENGTH
) -> str | None:
    """Read a C string (``char*`` or ``char[]``) from a ``gdb.Value``.

    For ``char[]`` arrays, GDB auto-detects the null terminator; for
    ``char*`` pointers the read is bounded to ``max_len`` because GDB cannot
    size the buffer.  A bounded pointer read may carry embedded NULs and
    arbitrary following bytes, so the result is truncated at the first NUL;
    array reads are truncated the same way so the caller never sees NUL
    filler from either path.
    """
    if value is None:
        return None
    _ensure_gdb()
    try:
        is_ptr = value.type.code == gdb.TYPE_CODE_PTR
        if is_ptr:
            if int(value) == 0:
                return None
            # NOTE: Value.string(length=N) fetches a full N-byte window
            # (GDB manual) that includes embedded NULs; ``errors="replace"``
            # keeps a stray non-UTF-8 byte in the window from aborting the
            # whole read.  Dereferencing the pointer first would yield a
            # scalar ``char`` whose .string() raises instead of reading the
            # pointed-to string, so the pointer is passed to .string() as-is.
            return value.string(length=max_len, errors="replace").split("\x00", 1)[0]
        return value.string().split("\x00", 1)[0]
    except (gdb.error, gdb.MemoryError, ValueError):
        return None


def read_bytes(addr: int, size: int) -> bytes | None:
    """Read raw memory from the target inferior without byte reordering.

    Callers decoding the returned bytes as an integer must use
    :func:`get_arch_info` to select the target byte order.
    """
    _ensure_gdb()
    try:
        inferior = gdb.selected_inferior()
        return bytes(inferior.read_memory(addr, size))
    except (gdb.MemoryError, gdb.error):
        return None


def is_debug() -> bool:
    """Whether verbose diagnostics are enabled.

    Reflects :data:`core.constants.GDR_DEBUG`.  When true, :func:`core.gdb_bridge.err`
    formatting and the guards use the full :func:`show_last_exception`
    diagnostic instead of a one-line message.
    """
    return GDR_DEBUG


def propagate_exception() -> bool:
    """Whether a debug-mode diagnostic should re-raise after printing.

    Reflects :data:`core.constants.GDR_PROPAGATE_EXCEPTION`.  Only meaningful
    together with :func:`is_debug`; lets a reported bug be re-raised for GDB
    to surface.
    """
    return GDR_PROPAGATE_EXCEPTION


def format_exception(e: BaseException) -> str:
    """Format an exception for a one-line diagnostic.

    Returns a ``"Type: message"`` string.  Debug-mode stacktraces are left to
    :func:`show_last_exception`; keeping this a one-liner means command and
    function guards can embed it directly even when :data:`core.constants.GDR_DEBUG`
    is disabled.
    """
    return f"{type(e).__name__}: {e}"


def _source_line(filename: str, lineno: int) -> str:
    """Return the source line at *lineno* in *filename*, or ``""``.

    Best-effort and never allowed to raise: source trees may be missing,
    moved, or exceed the pyc cache after a binary is flashed.
    """
    try:
        with open(filename, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        return lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
    except OSError:
        return ""


def show_last_exception() -> None:
    """Print the active exception, reversed stacktrace, and runtime versions.

    Call from an exception handler so ``sys.exc_info()`` supplies the traceback.
    """
    _ensure_gdb()
    _exc_type, exc_value, exc_traceback = sys.exc_info()
    # NOTE: test exc_value (not the type) so the value is narrowed to a real
    # exception for format_exception below; the triple is all-or-nothing.
    if exc_value is None:
        err("show_last_exception() called outside of an exception handler")
        return

    lines: list[str] = [""]
    lines.append(" Exception raised ".center(72, "="))
    lines.append(format_exception(exc_value))
    lines.append(" Detailed stacktrace ".center(72, "="))
    for frame in _traceback.extract_tb(exc_traceback)[::-1]:
        filename, lineno, method, code = frame
        source = code if code and code.strip() else _source_line(filename, lineno)
        lines.append(f'  File "{filename}", line {lineno:d}, in {method}()')
        if source:
            lines.append(f"    {source}")
    lines.append(" Runtime environment ".center(72, "="))
    gdb_version = getattr(gdb, "VERSION", "unknown")
    lines.append(f"GDB: {gdb_version}")
    lines.append(
        f"Python: {sys.version_info.major:d}.{sys.version_info.minor:d}."
        f"{sys.version_info.micro:d}"
    )
    lines.append(f"OS: {platform.system()} {platform.release()} ({platform.machine()})")
    write_stdout("\n".join(lines) + "\n")


def gdb_command_guard(func):
    """Decorator for GDB command bodies: catch target/runtime errors.

    RTOS debugging routinely hits ``gdb.error`` / ``gdb.MemoryError``
    (target halted, unmapped memory, remote link dropped).  Without this
    guard such errors bubble up as GDB "Python Exception" noise and abort
    the rest of the command.  With it:

    * ``gdb.error`` / ``gdb.MemoryError`` → :func:`core.gdb_bridge.warn` (recoverable).
    * any other ``Exception`` → :func:`core.gdb_bridge.err` one-liner, or
      :func:`show_last_exception` plus an optional re-raise when
      :data:`core.constants.GDR_DEBUG` is set (see :func:`is_debug` /
      :func:`propagate_exception`).

    The wrapped function's return value is preserved on success and
    discarded on error (commands are void-returning by convention).
    """
    target_errors: tuple[type[BaseException], ...] = tuple(
        exc
        for name in ("error", "MemoryError")
        if isinstance((exc := getattr(gdb, name, None)), type)
        and issubclass(exc, BaseException)
    )

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except target_errors as e:
            warn(f"{func.__name__}: {format_exception(e)}")
            return None
        except Exception as e:
            if is_debug():
                show_last_exception()
                if propagate_exception():
                    raise
            else:
                err(f"{func.__name__}: {format_exception(e)}")
            return None

    return wrapper


def gdb_function_guard(func):
    """Decorator for GDB convenience-function bodies (return ``gdb.Value``).

    GDB requires ``gdb.Function.invoke`` to return a ``gdb.Value``; the
    command guard's ``None`` fallback would itself raise ``TypeError``.  This
    guard therefore converts errors into ``gdb.GdbError``, whose message GDB
    prints cleanly without raw "Python Exception" noise.

    * ``gdb.GdbError`` → re-raised unchanged (explicit user-facing messages).
    * ``gdb.error`` / ``gdb.MemoryError`` → ``gdb.GdbError`` (recoverable).
    * any other ``Exception`` → debug: :func:`show_last_exception` (+ optional
      re-raise); otherwise ``gdb.GdbError``.
    Not finding a requested object is *not* an error: adapters return a null
    ``gdb.Value`` for that, and this guard leaves successful results intact.
    """
    target_errors: tuple[type[BaseException], ...] = ()
    user_error: type[BaseException] = Exception
    if gdb is not None:
        target_errors = (gdb.error, gdb.MemoryError)
        user_error = gdb.GdbError

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except user_error:
            raise
        except target_errors as e:
            raise user_error(f"{func.__name__}: {format_exception(e)}") from e
        except Exception as e:
            if is_debug():
                show_last_exception()
                if propagate_exception():
                    raise
            raise user_error(f"{func.__name__}: {format_exception(e)}") from e

    return wrapper
