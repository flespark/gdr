"""GDB-backed layout accessors for RTOS kernel struct descriptions."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Literal

from . import gdb_bridge
from .constants import GDR_MAX_TRAVERSAL_COUNT
from .gdb_bridge import (
    TARGET_ACCESS_ERRORS,
    lookup_symbol,
    lookup_type,
    read_bytes,
    type_size,
)
from .layout import ListHook, StructLayout

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Accessors (require GDB)
# ---------------------------------------------------------------------------


def member_offset(type_name: str, path: tuple[str | int, ...]) -> int | None:
    """Calculate the byte offset of a (possibly nested) struct member.

    Args:
        type_name: GDB type name.
        path: Member access path; string elements are field names,
            int elements are array indices.

    Returns:
        Byte offset, or ``None`` if the type or path is not found.
    """
    if gdb is None:
        raise RuntimeError("not running inside GDB")
    t = lookup_type(type_name)
    if t is None:
        return None

    offset_bits = 0
    for part in path:
        if isinstance(part, int):
            if t.code != gdb.TYPE_CODE_ARRAY:
                return None
            target_size = type_size(t.target())
            if target_size is None:
                return None
            offset_bits += part * target_size * 8
            t = t.target()
        else:
            found = False
            for f in t.fields():
                if f.name == part:
                    bitpos = f.bitpos
                    if bitpos is None:
                        return None
                    offset_bits += bitpos
                    t = f.type
                    found = True
                    break
            if not found:
                return None
    return offset_bits // 8


def container_of(
    node_ptr: gdb.Value, container_type: str, member_path: tuple[str | int, ...]
) -> gdb.Value:
    """Recover the containing struct from an embedded list-node pointer.

    Mirrors the common C ``container_of(ptr, type, member)`` idiom.

    Args:
        node_ptr: ``gdb.Value`` pointing to the embedded list node.
        container_type: GDB type name of the containing struct.
        member_path: Path from the container to the list-node member.

    Returns:
        A dereferenced ``gdb.Value`` of the containing struct.

    Raises:
        ValueError: The type, member offset, or node address is unavailable.
    """
    if gdb is None:
        raise RuntimeError("not running inside GDB")
    offset = member_offset(container_type, member_path)
    if offset is None:
        raise ValueError(f"cannot compute offset of {member_path} in {container_type}")
    try:
        addr = int(node_ptr) - offset
    except TARGET_ACCESS_ERRORS as exc:
        raise ValueError(
            f"cannot resolve node pointer {node_ptr!r} to an address"
        ) from exc
    container = lookup_type(container_type)
    if container is None:
        raise ValueError(f"cannot resolve type {container_type}")
    return gdb.Value(addr).cast(container.pointer()).dereference()


def value_at(address: int, struct_layout: StructLayout) -> gdb.Value | None:
    """Cast a raw address to the layout's struct type and dereference it.

    The cast uses ``struct_layout.struct_name`` to recover a native value
    for field access. Returns ``None`` when GDB is unavailable, the address
    is zero, the type is missing, or a target access error occurs.
    """
    if gdb is None or not address:
        return None
    try:
        struct_type = lookup_type(struct_layout.struct_name)
        if struct_type is None:
            return None
        return gdb.Value(address).cast(struct_type.pointer()).dereference()
    except TARGET_ACCESS_ERRORS:
        return None


def read_field_at(
    addr: int,
    struct_layout: StructLayout,
    field: str,
    width: int,
    endian: Literal["little", "big"],
) -> int | None:
    """Read one fixed-width layout field from a raw struct address.

    The member offset comes from the DWARF type via :func:`member_offset`,
    never from a hard-coded literal, so config-conditional or renamed fields
    degrade to ``None`` instead of reading a stale offset.  Raw bytes are
    decoded with the caller-supplied *endian* (target order).
    """
    f = struct_layout.fields.get(field)
    if f is None:
        return None
    offset = member_offset(struct_layout.struct_name, f.path)
    if offset is None:
        return None
    raw = read_bytes(addr + offset, width)
    if raw is None:
        return None
    return int.from_bytes(raw, byteorder=endian)


def read_path(value: gdb.Value, path: tuple[str | int, ...]) -> gdb.Value | None:
    """Read a nested field path from a ``gdb.Value`` safely."""
    try:
        current = value
        for part in path:
            current = current[part]
        return current
    except TARGET_ACCESS_ERRORS:
        return None


def read_field(
    value: gdb.Value, layout: StructLayout, field_name: str
) -> gdb.Value | None:
    """Read a field from a ``gdb.Value`` using a ``StructLayout`` description.

    Returns ``None`` if the field is not in the layout, not present in the
    value (config-conditional), or if GDB raises an error during access.
    """
    f = layout.fields.get(field_name)
    if f is None:
        return None
    return read_path(value, f.path)


def resolve_list_head(hook: ListHook):
    """Return the list-head ``gdb.Value`` for *hook*, or ``None``.

    Looks up ``head_symbol`` as a DWARF/ELF identifier and applies
    ``head_index`` with ``gdb.Value`` indexing. Never evaluates a GDB
    expression, so the inferior stays halted.
    """
    if not hook.head_symbol:
        return None
    value = lookup_symbol(hook.head_symbol)
    if value is None:
        return None
    if hook.head_index is None:
        return value
    try:
        return value[hook.head_index]
    except TARGET_ACCESS_ERRORS:
        return None


def iter_list(
    head_value: gdb.Value,
    hook: ListHook,
    max_count: int = GDR_MAX_TRAVERSAL_COUNT,
) -> Iterator[gdb.Value]:
    """Iterate a doubly-linked list, yielding container ``gdb.Value`` objects.

    Args:
        head_value: ``gdb.Value`` of the list head.
        hook: ``ListHook`` describing the container type and node path.
        max_count: Safety limit to prevent infinite loops on corrupted lists.
            Emits a warning if traversal reaches the limit before the list head.

    Yields:
        Dereferenced ``gdb.Value`` of each container struct.
    """
    if gdb is None:
        raise RuntimeError("not running inside GDB")
    try:
        head_int = int(head_value.address)
        node = read_path(head_value, hook.next_path)
        count = 0
        seen_addrs: set[int] = set()
        while node is not None:
            node_int = int(node)
            if node_int == head_int:
                return
            if node_int == 0:
                # NOTE: before kernel startup a list head can still be zero;
                # GDB lazily dereferences container_of(NULL - offset), so the
                # invalid value otherwise escapes this generator's error guard.
                gdb_bridge.warn(
                    "list traversal stopped at NULL node "
                    "(list not initialized or corrupted)"
                )
                return
            if node_int in seen_addrs:
                gdb_bridge.warn(
                    f"list traversal stopped at repeated node {node_int:#x} "
                    "(corrupted cycle)"
                )
                return
            if count >= max_count:
                gdb_bridge.warn(f"list traversal truncated after {max_count} nodes")
                return
            seen_addrs.add(node_int)
            yield container_of(node, hook.container_type, hook.node_path)
            node = read_path(node, hook.next_path)
            count += 1
    except TARGET_ACCESS_ERRORS:
        return
