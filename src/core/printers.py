"""GDB terminal output and layout-driven pretty-printers."""

from __future__ import annotations

import contextlib
import os
import shutil
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from io import StringIO

from .constants import GDR_DEFAULT_TERMINAL_WIDTH
from .formatting import ElasticMode, format_address, format_table
from .gdb_bridge import (
    TARGET_ACCESS_ERRORS,
    _gdb_execute,
    lookup_symbol_at,
    read_cstring,
    read_int,
)
from .layout import StructField, StructLayout, SupportsStructs, read_field, read_path

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


_PRINTER_MARKER = "_gdr_layout_printer"


class ProgressReporter:
    """Write delayed check progress to GDB stderr until leaving the context.

    ``is_tty`` selects a single overwritten line or newline-terminated lines;
    ``None`` probes standard error. TTY output is cleared on ``finish`` so the
    result table starts on a clean line.
    """

    def __init__(
        self,
        delay_s: float = 0.5,
        clock: Callable[[], float] = time.monotonic,
        is_tty: bool | None = None,
    ) -> None:
        self._delay_s = delay_s
        self._clock = clock
        self._is_tty = sys.stderr.isatty() if is_tty is None else is_tty
        self._started = clock()
        self._width = 0
        self._finished = False

    def __enter__(self) -> ProgressReporter:
        return self

    def __exit__(self, _exc_type, _exc, _traceback) -> None:
        self.finish()

    def update(self, index: int, total: int, label: str) -> None:
        """Report one stage once the delay threshold has elapsed."""
        if self._finished or self._clock() - self._started < self._delay_s:
            return
        _ensure_gdb()
        text = f"[gdr] checking ({index}/{total}) {label}..."
        self._width = max(self._width, len(text))
        output = f"\r{text.ljust(self._width)}" if self._is_tty else f"{text}\n"
        gdb.write(output, stream=gdb.STDERR)
        flush = getattr(gdb, "flush", None)
        if flush is not None:
            flush(gdb.STDERR)

    def finish(self) -> None:
        """Clear a reported TTY line once; non-TTY output needs no cleanup."""
        if self._finished:
            return
        self._finished = True
        if not self._is_tty or not self._width:
            return
        _ensure_gdb()
        gdb.write("\r" + " " * self._width + "\r", stream=gdb.STDERR)
        flush = getattr(gdb, "flush", None)
        if flush is not None:
            flush(gdb.STDERR)


def _struct_tag(value) -> str | None:
    """Return the underlying struct tag of a ``gdb.Value``, or ``None``.

    Kernel APIs hand out struct values through typedef aliases, and a
    typedef'd or cv-qualified ``gdb.Type`` reports ``tag is None`` even
    though the value is a struct.  Resolving the tag through
    ``strip_typedefs().unqualified()`` makes the fold trigger on the
    spellings users actually type (``p *some_current_pointer``), not only on
    an explicit ``struct`` cast.
    """
    try:
        basic = value.type.strip_typedefs()
        return basic.unqualified().tag
    except TARGET_ACCESS_ERRORS:
        return None


def _format_field(value, field: StructField) -> str:
    """Format a ``gdb.Value`` for one-line display based on its field hint.

    Args:
        value: ``gdb.Value`` or ``None``.
        field: ``StructField`` carrying ``kind`` and optional ``enum_map``.

    Returns:
        Human-readable string.  ``"N/A"`` for inaccessible values.
    """
    if value is None:
        return "N/A"

    kind = field.kind

    if field.formatter is not None:
        return field.formatter(read_int(value))

    if kind == "string":
        s = read_cstring(value)
        return f'"{s}"' if s else "N/A"

    if kind == "ptr":
        addr = read_int(value)
        if addr is None:
            return "N/A"
        if addr == 0:
            return "NULL"
        if field.pointee_string_path is not None:
            try:
                pointee = read_path(value.dereference(), field.pointee_string_path)
                text = read_cstring(pointee)
                if text:
                    return f'"{text}"'
            except (gdb.error, gdb.MemoryError, IndexError, TypeError):
                pass
        symbol = lookup_symbol_at(addr)
        if symbol is not None:
            return f"<{symbol}>"
        return format_address(addr)

    if kind == "enum":
        val = read_int(value)
        if val is None:
            return "N/A"
        # NOTE: symbolic state names ("READY") beat raw ints ("3") at a
        # glance when an adapter supplies an enum map.
        if field.enum_map is not None:
            name = field.enum_map.get(val)
            if name is not None:
                return name
        return str(val)

    if kind == "flags":
        val = read_int(value)
        if val is None:
            return "N/A"
        if field.enum_map is not None:
            names = [n for bit, n in field.enum_map.items() if val & bit]
            if names:
                return "|".join(names)
        return hex(val)

    if kind == "hex":
        val = read_int(value)
        if val is None:
            return "N/A"
        return hex(val)

    # Default: plain integer
    val = read_int(value)
    if val is None:
        return "N/A"
    return str(val)


class LayoutPrinter:
    """Pretty-printer that folds a struct into a one-line summary.

    Only fields with ``summary=True`` are shown; GDB's default display
    handles the rest when the user drills down.
    """

    def __init__(self, val: gdb.Value, layout: StructLayout):
        self.val = val
        self.layout = layout
        self.display_name = layout.display_name or layout.struct_name

    def to_string(self) -> str:
        """Return the one-line folded representation."""
        parts = []
        for f_name, spec in self.layout.fields.items():
            if not spec.summary:
                continue
            value = read_field(self.val, self.layout, f_name)
            formatted = _format_field(value, spec)
            parts.append(f"{f_name}={formatted}")
        return f"{self.display_name}({', '.join(parts)})"

    def display_hint(self) -> None:
        """Return no hint so GDB prints the fold directly, unquoted.

        A ``"string"`` hint would make GDB print ``to_string()`` as a quoted
        string literal, escaping every inner quote (``name=\\"worker1\\"``).
        Returning ``None`` keeps the fold readable: ``name="worker1"``.
        """


def _make_lookup_function(kl: SupportsStructs):
    """Create a pretty-printer lookup function for GDB.

    The returned function is registered with ``gdb.pretty_printers``.  GDB
    calls it for every value it needs to display; it returns a
    ``LayoutPrinter`` if the value's type matches a known struct, else
    ``None``.
    """

    # Build a mapping from type tag to StructLayout for quick lookup
    type_map: dict[str, StructLayout] = {}
    for struct_name, layout in kl.structs.items():
        if struct_name.startswith("struct "):
            tag = struct_name[len("struct ") :]
            type_map[tag] = layout

    def lookup_function(val: gdb.Value) -> LayoutPrinter | None:
        type_tag = _struct_tag(val)
        if type_tag is None:
            return None
        layout = type_map.get(type_tag)
        if layout is None:
            return None
        return LayoutPrinter(val, layout)

    return lookup_function


def register_printers(kl: SupportsStructs) -> None:
    """Register layout-driven pretty-printers with GDB once.

    Args:
        kl: Layout exposing a ``structs`` map; satisfies
            :class:`SupportsStructs`.
    """
    if gdb is None:
        raise RuntimeError("not running inside GDB")
    # NOTE: GDB retains global printer lookups across repeated `source gdr.py`.
    if any(_is_gdr_printer(printer) for printer in gdb.pretty_printers):
        return
    lookup_fn = _make_lookup_function(kl)
    setattr(lookup_fn, _PRINTER_MARKER, True)
    gdb.pretty_printers.append(lookup_fn)


def unregister_printers() -> None:
    """Remove GDR printers for an explicit development reload."""
    if gdb is None:
        return
    gdb.pretty_printers[:] = [
        printer for printer in gdb.pretty_printers if not _is_gdr_printer(printer)
    ]


def _is_gdr_printer(printer: object) -> bool:
    """Return whether a lookup function was created by GDR."""
    return getattr(printer, _PRINTER_MARKER, False) is True


def _ensure_gdb() -> None:
    """Raise RuntimeError if not running inside GDB."""
    if gdb is None:
        raise RuntimeError("not running inside GDB")


def _has_tty() -> bool:
    """Return whether standard output is attached to a controlling TTY."""
    with contextlib.suppress(OSError):
        return os.isatty(1)
    return False


def configure_non_tty_width() -> None:
    """Clear GDB's 80-column non-TTY fallback on MI/pipe sessions."""
    if gdb is None or _has_tty():
        return
    if os.environ.get("COLUMNS") == "80":
        os.environ.pop("COLUMNS", None)
    with contextlib.suppress(Exception):
        if gdb.parameter("width") == 80:
            _gdb_execute("set width 0")


def _gdb_width() -> int | None:
    """Return GDB's ``width`` parameter when it is a positive int.

    ``gdb.parameter("width")`` reports ``0`` for ``unlimited``; ``None`` or a
    non-positive value means "no explicit width", so callers fall through to
    terminal probing. On non-TTY pipes (such as VS Code MI sessions), GDB
    pins ``width`` to ``80`` even after ``set width 0``; ignore that pipe
    default so :func:`terminal_width` uses ``COLUMNS`` or the 120-column
    default instead.
    """
    if gdb is None:
        return None
    try:
        value = gdb.parameter("width")
    except Exception:
        return None
    if not isinstance(value, int) or value <= 0:
        return None
    if value == 80 and not _has_tty():
        return None
    return value


def _system_columns() -> int | None:
    """Return the detected terminal column count, or ``None`` when unknown."""
    try:
        size = shutil.get_terminal_size(fallback=(GDR_DEFAULT_TERMINAL_WIDTH, 24))
    except (OSError, ValueError):
        return None
    columns = size.columns
    return columns if isinstance(columns, int) and columns > 0 else None


def terminal_width() -> int:
    """Return the effective terminal width for list rendering.

    Priority:
    1. ``gdb.parameter("width")`` when it is a positive int (``set width N``);
    2. ``shutil.get_terminal_size`` columns when GDB width is unlimited/None;
    3. fallback to 120.

    Terminal probing is separate from pure formatting (:func:`format_table`)
    so unit tests can pin 80/100/120/160-character behavior.
    """
    gdb_width = _gdb_width()
    if gdb_width is not None:
        return gdb_width
    return _system_columns() or GDR_DEFAULT_TERMINAL_WIDTH


def print_table(
    rows: list[list[str]],
    headers: list[str],
    *,
    elastic: Sequence[str] | Mapping[str, ElasticMode] = (),
    elastic_modes: Mapping[str, ElasticMode] | None = None,
    right_align: Sequence[str] = (),
    width: int | None = None,
) -> None:
    """Print a formatted ASCII table to GDB stdout in one write.

    Args:
        rows: List of row lists; each row should have ``len(headers)`` cells.
        headers: Column header strings.
        elastic: Elastic headers or priority mapping from header to mode
            (``full`` / ``left`` / ``right``).
        elastic_modes: Optional per-header modes overriding ``elastic``'s
            default ``left`` mode when ``elastic`` is a sequence.
        right_align: Headers whose data cells render right-aligned.
        width: Explicit terminal width; ``None`` probes the active width.
    """
    _ensure_gdb()
    if width is None:
        width = terminal_width()
    # NOTE: one write prevents asynchronous GDB output from splitting rows.
    gdb.write(
        format_table(
            rows,
            headers,
            elastic=elastic,
            elastic_modes=elastic_modes,
            right_align=right_align,
            width=width,
        )
    )


def print_detail(pairs: Sequence[tuple[str, str]]) -> None:
    """Print a vertical ``Key: Value`` detail block to GDB stdout in one write.

    Keys are right-aligned to a shared column so the colons line up vertically,
    which makes values easier to scan.  Args:
        pairs: Ordered ``(key, value)`` pairs describing one object.
    """
    _ensure_gdb()
    output = StringIO()
    if pairs:
        width = max(len(key) for key, _value in pairs)
        for key, value in pairs:
            output.write(f"{key:>{width}}: {value}\n")
    gdb.write(output.getvalue())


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


def write_stdout(text: str) -> None:
    """Write raw text to GDB stdout without any prefix or wrapping.

    Preserves terminal escape sequences used by inline images.
    """
    _ensure_gdb()
    gdb.write(text)
