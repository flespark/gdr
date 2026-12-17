"""Generic kernel struct layout descriptions (pure metadata).

Defines dataclasses for describing kernel struct fields, linked-list hooks,
and object-container mappings in an RTOS-agnostic way. Concrete platform
adapters use these to build a ``KernelLayout`` at startup.

The declarations are pure Python and importable without GDB; the GDB-backed
accessors live in :mod:`core.gdb_layout`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@runtime_checkable
class SupportsStructs(Protocol):
    """Structural protocol for any adapter layout exposing a struct map.

    ``KernelLayout`` and the adapter layouts produced by the RTOS packages
    both satisfy this protocol structurally: they expose a ``structs``
    mapping from GDB type name to :class:`StructLayout`. Pretty-printer
    registration accepts this protocol (instead of the concrete
    :class:`KernelLayout`) so the neutral printer can fold adapter structs
    without those layouts inheriting from ``KernelLayout``.

    ``@runtime_checkable`` stays meaningful here because ``register_printers``
    is called from adapter setup code that runs inside GDB; a structural
    ``isinstance`` check gives a clear diagnostic if a layout ever loses its
    ``structs`` attribute.
    """

    structs: dict[str, StructLayout]


@dataclass
class StructField:
    """A logical field within a kernel struct, with its GDB access path.

    Attributes:
        name: Logical field name (e.g. ``"name"``, ``"stat"``).
        path: Tuple of field names and/or array indices that GDB traverses
            to reach the value.  E.g. ``("parent", "name")`` for a field
            inherited via an embedded ``parent`` struct, or ``("row", 0)``
            for the first element of an array member.
        kind: Hint for the adapter layer: ``"string"``, ``"ptr"``, ``"list"``,
            ``"enum"``, ``"flags"``, or ``""`` (default, treated as int).
        summary: ``True`` if this field should appear in the one-line
            pretty-printer fold.  Selecting 2-4 key fields per struct keeps
            ``p`` output readable.
        enum_map: Optional mapping from raw integer value to symbolic name,
            used by the pretty-printer when ``kind == "enum"``.  Renders
            ``stat=READY`` instead of ``stat=3``.  ``None`` falls back to
            the raw integer display.
        pointee_string_path: Optional path to a C string in the dereferenced
            value. This lets an adapter opt into useful pointer summaries
            without teaching the generic printer a target's struct layout.
        formatter: Optional callable that maps the field's raw integer value
            to a display string.  Adapters attach their own decoding functions
            here (for example an IPC policy decode) so the RTOS-neutral
            printer can reuse existing adapter logic instead of duplicating it
            as an ``enum_map``.
    """

    name: str
    path: tuple[str | int, ...]
    kind: str = ""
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


@dataclass
class ObjectTypeInfo:
    """Maps a kernel object type code to its struct and list member path.

    Attributes:
        type_code: Numeric object type (e.g. ``0x01`` for Thread).
        struct_name: GDB type name of the container struct.
        list_path: Path from the container to its object-registry list node.
        next_path: Path from that list node to its next node.
        enabled: Whether this object type is present in the current config.
        name: Adapter-supplied human-readable object type name.
    """

    type_code: int
    struct_name: str
    list_path: tuple[str | int, ...]
    next_path: tuple[str | int, ...]
    enabled: bool = True
    name: str = ""


@dataclass
class KernelLayout:
    """Complete layout description for a kernel.

    Attributes:
        structs: Mapping of struct name to ``StructLayout``.
        list_hooks: Mapping of hook name to ``ListHook``.
        object_types: Mapping of type code to ``ObjectTypeInfo``.
        object_codes: Adapter-supplied mapping from stable semantic object
            names to target-specific numeric type codes.
        stack_grows_up: Whether thread stacks grow toward higher addresses, or
            ``None`` when the target direction cannot be determined.
        cpu_count: Number of configured CPUs for SMP kernels, or ``None`` for
            UP targets or when the count cannot be probed. SMP capability
            fields (e.g. ``oncpu``/``bind_cpu``) are only meaningful relative
            to this bound.
    """

    structs: dict[str, StructLayout] = field(default_factory=dict)
    list_hooks: dict[str, ListHook] = field(default_factory=dict)
    object_types: dict[int, ObjectTypeInfo] = field(default_factory=dict)
    object_codes: dict[str, int] = field(default_factory=dict)
    stack_grows_up: bool | None = None
    cpu_count: int | None = None
