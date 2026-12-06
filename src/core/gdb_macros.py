"""GDB and ELF preprocessor macro queries."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable
from typing import TypeVar

from .elf import macro_definitions_from_elf, parse_integer_literal
from .gdb_bridge import (
    TARGET_ACCESS_ERRORS,
    _ensure_gdb,
    _gdb_execute,
    eval_identifier,
    is_plain_identifier,
    loaded_object_path,
    read_int,
)


def macro_defined(name: str) -> bool:
    """Return whether GDB defines the macro named by a single C identifier."""
    if not is_plain_identifier(name):
        return False
    _ensure_gdb()
    try:
        output = _gdb_execute(f"info macro {name}")
    except TARGET_ACCESS_ERRORS:
        return False
    return "#define" in output


def read_macro_text(name: str) -> str | None:
    """Read a preprocessor macro's expansion text, or ``None``.

    Parses GDB's ``info macro NAME`` output. Returns the raw expansion with
    surrounding double quotes stripped, so a string-valued macro (which
    ``info macro`` prints as a quoted literal, ``#define NAME "text"``) yields
    the bare text a caller can parse. ``None`` when the macro is not defined
    in the current source context or *name* is not a plain identifier.

    Args:
        name: A single C identifier naming the macro.
        The macro is read from the current source context. Use
            :func:`read_macro_text_in_source` when a specific compilation unit
            must be selected first.
    """
    if not is_plain_identifier(name):
        return None
    _ensure_gdb()
    command = f"info macro {name}"
    try:
        output = _gdb_execute(command)
    except TARGET_ACCESS_ERRORS:
        return None
    marker = f"#define {name}"
    for line in output.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith(marker):
            continue
        expansion = stripped[len(marker) :].strip()
        # NOTE: string-valued macros print as a quoted literal; strip the
        # outer quotes so callers get bare text to parse.
        if len(expansion) >= 2 and expansion[0] == '"' and expansion[-1] == '"':
            return expansion[1:-1]
        return expansion
    return None


_MacroValue = TypeVar("_MacroValue")

_elf_macro_cache: dict[str, dict[str, str]] = {}


def reset_macro_cache() -> None:
    """Drop macro definitions when the loaded image changes."""
    _elf_macro_cache.clear()


def _read_macro_int_from_elf(name: str) -> int | None:
    """Read an integer macro from the loaded ELF's macro table, or ``None``.

    The table is parsed once per session: the macro definitions of one image
    cannot change while it stays loaded. Session reset clears the cache.
    """
    path = loaded_object_path()
    if path is None:
        return None
    table = _elf_macro_cache.get(path)
    if table is None:
        table = macro_definitions_from_elf(path)
        _elf_macro_cache[path] = table
    text = table.get(name)
    if text is None:
        return None
    return parse_integer_literal(text)


def _read_in_source(
    name: str, source: str, reader: Callable[[str], _MacroValue | None]
) -> _MacroValue | None:
    if not is_plain_identifier(name) or not is_plain_identifier(source):
        return None
    _ensure_gdb()
    saved_source: str | None = None
    saved_listsize: str | None = None
    try:
        source_info = _gdb_execute("info source")
        # NOTE: GDB prints ``Current source file is <path>.`` with a
        # trailing sentence period; the path itself usually contains dots
        # (``main.c``), so a non-greedy stop-at-dot capture would truncate it.
        match = re.search(r"Current source file is (.+)$", source_info, re.MULTILINE)
        if match:
            saved_source = match.group(1).strip().removesuffix(".")
        saved_listsize = _gdb_execute("show listsize")
        _gdb_execute("set listsize 1")
        _gdb_execute(f"list {source}")
        return reader(name)
    except TARGET_ACCESS_ERRORS:
        return None
    finally:
        if saved_listsize:
            try:
                match = re.search(r"(?:listsize is|default is) (.+?)\.", saved_listsize)
                if match:
                    _gdb_execute(f"set listsize {match.group(1)}")
            except TARGET_ACCESS_ERRORS:
                pass
        if saved_source:
            with contextlib.suppress(*TARGET_ACCESS_ERRORS):
                _gdb_execute(f"list {saved_source}:1")


def read_macro_text_in_source(name: str, source: str) -> str | None:
    """Read macro text in the compilation unit owning the named function."""
    return _read_in_source(name, source, read_macro_text)


def _eval_macro_or_literal(name: str) -> int | None:
    value = read_macro_int(name)
    if value is not None:
        return value
    text = read_macro_text(name)
    return parse_integer_literal(text) if text is not None else None


def read_macro_int(name: str) -> int | None:
    """Read a preprocessor macro or integer constant as ``int``.

    Uses :func:`eval_identifier` so GDB performs the expansion, including
    nested arithmetic such as packed version macros.
    """
    return read_int(eval_identifier(name))


def read_macro_int_in_source(name: str, source: str) -> int | None:
    """Read an integer macro after selecting a known GDB source location.

    Try GDB's current source context and the loaded ELF macro table first.
    For the source-scoped lookup, pass a function in a compilation unit
    that includes the macro definition. GDB's source view is restored
    after the lookup. Return ``None`` if no integer value is available.
    """
    value = read_macro_int(name)
    if value is not None:
        return value
    # NOTE: ELF macro lookup works even when the DWARF source paths are absent.
    from_elf = _read_macro_int_from_elf(name)
    if from_elf is not None:
        return from_elf
    return _read_in_source(name, source, _eval_macro_or_literal)
