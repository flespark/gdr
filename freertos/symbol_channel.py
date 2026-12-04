"""FreeRTOS symbol-channel object discovery from DWARF declarations.

The channel scans ``info variables`` once per session, classifies FreeRTOS
typedef declarations, and resolves each declared symbol or bounded array
element against current target memory. It never walks scheduler lists or the
MPU pool; those channels live in :mod:`freertos.navigation`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from core.gdb_bridge import (
    array_bound,
    array_item,
    list_variables,
    lookup_symbol,
    lookup_symbols,
    read_cstring,
    safe_int,
    value_address,
)
from core.layout import read_field, value_at
from core.printers import warn
from freertos.layout import (
    KIND_BY_HANDLE_TYPE,
    KIND_BY_STATIC_TYPE,
    FreeRtosLayout,
)
from freertos.navigation import DiscoveredObject, _opaque_mpu_symbol_address


def _info_variables_text() -> str:
    """Return ``info variables`` output, or ``""`` when unavailable."""
    if gdb is None:
        return ""
    output = list_variables()
    if not output:
        warn("symbol object scan failed: 'info variables' is unavailable")
    return output


# GDB's ``info variables`` prints one declaration per line as
# ``<line>:	[static ][const ]<type> <name>[<dim>];``.  The type is the
# typedef spelling used at the declaration site.
_DECLARATION_RE = re.compile(
    r"^\s*(?:[0-9]+:\s*)?(?:static\s+)?(?:const\s+)?(?:volatile\s+)?"
    r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*;"
)

# A declared pool larger than any sane firmware static-pool declaration is
# treated as unbounded and refused rather than iterated.
_MAX_SYMBOL_ARRAY_ELEMENTS = 256


def _declared_array_count(value) -> int | None:
    """Return the bounded element count of an array symbol value, or ``None``.

    Scalar values, unknown bounds, and pools above the iteration cap stay
    ``None`` so they keep the single-object reference resolution path.
    """
    if gdb is None:
        return None
    try:
        stripped = value.type.strip_typedefs()
        if stripped.code != gdb.TYPE_CODE_ARRAY:
            return None
    except (IndexError, TypeError, ValueError, AttributeError):
        return None
    count = array_bound(value)
    return count if count is not None and count <= _MAX_SYMBOL_ARRAY_ELEMENTS else None


def _iter_declared_variables(text: str) -> Iterator[tuple[str, str]]:
    """Yield ``(type_name, symbol_name)`` pairs from ``info variables``.

    Stops at the ``Non-debugging symbols:`` section: those entries carry no
    type information and cannot be classified by typedef name.
    """
    for line in text.splitlines():
        if line.strip().startswith("Non-debugging symbols:"):
            return
        match = _DECLARATION_RE.match(line)
        if match is None:
            continue
        yield match.group(1), match.group(2)


def _timer_name_at(address: int, layout: FreeRtosLayout) -> str | None:
    """Read a timer object's ``pcTimerName`` cast from a bare address."""
    if gdb is None or not address:
        return None
    sl = layout.structs.get("struct tmrTimerControl")
    if sl is None:
        return None
    value = value_at(address, sl)
    if value is None:
        return None
    return read_cstring(read_field(value, sl, "name"))


def _scan_symbol_declarations() -> tuple[tuple[str, str, str], ...]:
    """Scan ``info variables`` once and return ``(kind, type_name, symbol_name)``."""
    decls: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for type_name, symbol_name in _iter_declared_variables(_info_variables_text()):
        kind = KIND_BY_STATIC_TYPE.get(type_name)
        if kind is None:
            kind = KIND_BY_HANDLE_TYPE.get(type_name)
        if kind is None or (type_name, symbol_name) in seen:
            continue
        seen.add((type_name, symbol_name))
        decls.append((kind, type_name, symbol_name))
    return tuple(decls)


def _declared_object(
    kind: str,
    type_name: str,
    name: str,
    value,
    layout: FreeRtosLayout,
    seen: set[tuple[str, int]],
) -> Iterator[DiscoveredObject]:
    """Yield one declared symbol or array element as a discovered object.

    Static buffer types resolve to the object's own address; handle types read
    the pointer value, translated through the MPU pool when one is active.
    """
    if type_name in KIND_BY_STATIC_TYPE:
        address = value_address(value)
    else:
        address = safe_int(value)
        if address and layout.config.mpu_object_pool:
            address = _opaque_mpu_symbol_address(address, layout)
            if address is None:
                return
    if not address or (name, address) in seen:
        return
    seen.add((name, address))
    if kind == "timer":
        timer_name = _timer_name_at(address, layout)
        if timer_name:
            yield DiscoveredObject(
                kind=kind, address=address, name=timer_name, source="symbol"
            )
            return
    yield DiscoveredObject(kind=kind, address=address, name=name, source="symbol")


def _resolve_symbol_objects(
    decls: tuple[tuple[str, str, str], ...], layout: FreeRtosLayout
) -> Iterator[DiscoveredObject]:
    """Resolve cached symbol declarations against current target memory."""
    seen: set[tuple[str, int]] = set()
    for kind, type_name, symbol_name in decls:
        for value in lookup_symbols(symbol_name, single_lookup=lookup_symbol):
            count = _declared_array_count(value)
            if count is None:
                yield from _declared_object(
                    kind, type_name, symbol_name, value, layout, seen
                )
                continue
            # NOTE: an array declaration is a pool of objects, not one object
            # at the array's own address; iterating bounded elements keeps a
            # handle array from fabricating an object from its base address.
            for index in range(count):
                element = array_item(value, index)
                if element is None or getattr(element, "is_optimized_out", False):
                    continue
                yield from _declared_object(
                    kind, type_name, f"{symbol_name}[{index}]", element, layout, seen
                )


_SYMBOL_DECL_CACHE: tuple[tuple[str, str, str], ...] | None = None


def reset_symbol_object_cache() -> None:
    """Drop the cached symbol-channel declaration scan (tests and repeated init)."""
    global _SYMBOL_DECL_CACHE
    _SYMBOL_DECL_CACHE = None


def iter_static_symbol_objects(layout: FreeRtosLayout) -> Iterator[DiscoveredObject]:
    """Yield symbol-channel objects, scanning DWARF declarations once per session.

    The first call runs ``info variables`` and caches the filtered FreeRTOS
    variable declarations because the session's ELF symbol table cannot change
    while attached. Each call still reads handle values from live memory so
    dynamic handles created after the first stop are discovered without needing
    ``gdr reset``. ``reset_symbol_object_cache()`` forces a fresh scan.
    """
    global _SYMBOL_DECL_CACHE
    if _SYMBOL_DECL_CACHE is None:
        _SYMBOL_DECL_CACHE = _scan_symbol_declarations()
    yield from _resolve_symbol_objects(_SYMBOL_DECL_CACHE, layout)
