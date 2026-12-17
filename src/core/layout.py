"""Generic kernel struct layout descriptions (pure metadata).

Defines dataclasses for describing kernel struct fields and intrusive
linked-list hooks in an RTOS-agnostic way. Concrete platform adapters assemble
their own top-level layout objects exposing ``structs`` (:class:`SupportsStructs`).

The declarations are pure Python and importable without GDB; the GDB-backed
accessors live in :mod:`core.gdb_layout`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal, Protocol

FieldKind = Literal["", "string", "ptr", "enum", "flags", "hex"]


@dataclass
class StructField:
    """A logical field within a kernel struct, with its GDB access path.

    The field's logical name is the key in :attr:`StructLayout.fields`.

    Attributes:
        path: Tuple of field names and/or array indices that GDB traverses
            to reach the value.  E.g. ``("parent", "name")`` for a field
            inherited via an embedded ``parent`` struct, or ``("row", 0)``
            for the first element of an array member.
        kind: Display hint for the pretty-printer and help generator:
            ``"string"``, ``"ptr"``, ``"enum"``, ``"flags"``, ``"hex"``,
            or ``""`` (default, rendered as a plain integer).
        summary: ``True`` if this field should appear in the one-line
            pretty-printer fold.  Selecting 2-4 key fields per struct keeps
            ``p`` output readable.
        enum_map: Optional mapping from raw integer value to symbolic name,
            used by the pretty-printer when ``kind == "enum"`` or
            ``kind == "flags"``.  Renders ``stat=READY`` instead of
            ``stat=3``.  ``None`` falls back to raw numeric display.
        pointee_string_path: Optional path to a C string in the dereferenced
            value. This lets an adapter opt into useful pointer summaries
            without teaching the generic printer a target's struct layout.
        formatter: Optional callable that maps the field's raw integer value
            to a display string.  Adapters attach their own decoding functions
            here (for example an IPC policy decode) so the RTOS-neutral
            printer can reuse existing adapter logic instead of duplicating it
            as an ``enum_map``.
    """

    path: tuple[str | int, ...]
    kind: FieldKind = ""
    summary: bool = False
    enum_map: dict[int, str] | None = None
    pointee_string_path: tuple[str | int, ...] | None = None
    formatter: Callable[[int | None], str] | None = None


@dataclass
class StructLayout:
    """Describes the layout of a kernel struct for GDB access.

    Attributes:
        struct_name: GDB type name (e.g. ``"struct kernel_thread"``).
        fields: Mapping of logical field name to ``StructField``.
        display_name: Optional short label for folded output. The target
            adapter supplies this label when the GDB type name is unsuitable.
    """

    struct_name: str
    fields: dict[str, StructField] = field(default_factory=dict)
    display_name: str | None = None


class SupportsStructs(Protocol):
    """Static structural protocol for any adapter layout exposing a struct map.

    Each RTOS adapter owns its own top-level layout dataclass and satisfies
    this protocol structurally by exposing a ``structs`` mapping from GDB type
    name to :class:`StructLayout`. Pretty-printer registration accepts this
    protocol so the RTOS-neutral printer can fold adapter structs without
    requiring a shared concrete base class.
    """

    structs: dict[str, StructLayout]


@dataclass
class ListHook:
    """Describes how to iterate an intrusive doubly-linked list.

    Attributes:
        head_symbol: Identifier of the list-head symbol. Empty when the
            caller already holds the head ``gdb.Value``.
        node_path: Path from the container struct to its embedded list node
            (used with ``container_of``).
        container_type: GDB type name to cast the container to.
        next_path: Path from a list node to its next node. This is layout
            metadata because intrusive-list implementations vary by target.
        head_index: Optional array index applied after looking up
            ``head_symbol`` (for example skip-list slot 0). ``None`` means
            the symbol itself is the head.
    """

    head_symbol: str
    node_path: tuple[str | int, ...]
    container_type: str
    next_path: tuple[str | int, ...]
    head_index: int | None = None
