"""Shared RTOS command dispatch, completion, and renderers."""

from __future__ import annotations

import os
import struct
from argparse import ArgumentTypeError, Namespace
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, cast

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from core import heapmap
from core.adapter import RtosAdapter, active, current_generation
from core.cli import (
    BACKTRACE_DEPTH,
    DEFAULT_BACKTRACE_DEPTH,
    Argument,
    Command,
    CommandError,
    CommandParser,
    quote_argument,
    register_gdb_command,
    validate_backtrace_depth,
)
from core.formatting import align_hex_addresses
from core.gdb_bridge import (
    TARGET_ACCESS_ERRORS,
    gdb_command_guard,
    gdb_function_guard,
    get_arch_info,
    info,
    is_debug,
    read_cstring,
    warn,
    write_stdout,
)
from core.help import CommandHelp, HelpTree, command_topics
from core.object_ref import ObjectResolution
from core.presentation import (
    BacktraceReport,
    ColumnSpec,
    HeapReport,
    ObjectDetail,
    ObjectTable,
    right_aligned_keys,
    system_summary_pairs,
)
from core.printers import print_detail, print_table
from core.source_paths import (
    display_path,
    format_source_loc,
)

BACKTRACE_COLUMN_SPECS: tuple[ColumnSpec, ...] = (
    ColumnSpec("#", align="right"),
    ColumnSpec("PC", kind="addr"),
    ColumnSpec("Function", kind="symbol"),
    ColumnSpec("Source", kind="file", elastic="right"),
    ColumnSpec("Method"),
)


def _render_object_table(table: ObjectTable) -> None:
    """Render one :class:`ObjectTable`, shortening file-path columns."""
    for message in table.messages:
        info(message)
    rows = table.rows
    file_indexes = [
        index for index, spec in enumerate(table.column_specs) if spec.kind == "file"
    ]
    if file_indexes:
        rows = [
            [
                display_path(cell) if index in file_indexes and cell else cell
                for index, cell in enumerate(row)
            ]
            for row in rows
        ]
    print_table(
        rows,
        table.headers,
        elastic=table.elastic,
        elastic_modes=table.elastic_modes(),
        right_align=table.right_align_keys(),
    )


@gdb_command_guard
def render_tasks() -> None:
    """Render the active adapter's task table."""
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    _render_object_table(collect_task_table(adapter))


def render_backtrace_report(report: BacktraceReport) -> None:
    """Format and print one bounded :class:`BacktraceReport` as a frame table."""
    if report.stop_reason == "ambiguous-target" and report.messages:
        warn(report.messages[0])
        return
    if is_debug():
        for message in report.messages:
            info(message)
    headers = [spec.key for spec in BACKTRACE_COLUMN_SPECS]
    pcs = align_hex_addresses([hex(frame.pc) for frame in report.frames])
    rows = [
        [
            str(frame.index),
            pc_text,
            frame.symbol or pc_text,
            format_source_loc(frame.source),
            frame.method,
        ]
        for frame, pc_text in zip(report.frames, pcs, strict=True)
    ]
    print_table(
        rows,
        headers,
        elastic={"Source": "right"},
        right_align=right_aligned_keys(BACKTRACE_COLUMN_SPECS),
    )
    state = "complete" if report.complete else "partial"
    print(
        f"{report.task}: {report.architecture}, "
        f"{report.source}, {report.method}, {state} ({report.stop_reason})"
    )


@gdb_command_guard
def render_backtrace(target: str | None = None, max_depth: int = 32) -> None:
    """Render one bounded task or current-PC backtrace as a compact frame table.

    ``target=None`` selects the halted core's current running task or pre-
    scheduler live context.  Each row names the frame index, PC, resolved
    symbol and source line.
    """
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    if target is not None and not target.strip():
        warn("task name or address must not be empty")
        return
    normalized = target.strip() if target is not None else None
    report = adapter.backtrace(normalized, max_depth)
    if report is None:
        warn("this adapter cannot unwind task stacks")
        return
    render_backtrace_report(report)


class BacktraceArgumentError(ValueError):
    """A backtrace argument failure with an API error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse_backtrace_args(args: Sequence[str]) -> tuple[str | None, int]:
    """Parse a tokenized backtrace target and depth without GDB side effects."""
    target: str | None = None
    max_depth = DEFAULT_BACKTRACE_DEPTH
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--max-depth":
            index += 1
            if index >= len(args):
                raise BacktraceArgumentError("bad_args", "--max-depth requires a value")
            value = diagnostic = args[index]
        elif arg.startswith("--max-depth="):
            value = arg.split("=", 1)[1]
            diagnostic = arg
        else:
            if arg.startswith("--"):
                raise BacktraceArgumentError(
                    "bad_args", f"unknown backtrace option: {arg}"
                )
            if target is not None:
                raise BacktraceArgumentError(
                    "bad_args", "backtrace takes at most one task name"
                )
            target = arg
            index += 1
            continue
        try:
            max_depth = int(value)
        except ValueError as exc:
            raise BacktraceArgumentError(
                "bad_args", f"invalid --max-depth: {diagnostic}"
            ) from exc
        index += 1
    if target is not None and not target.strip():
        raise BacktraceArgumentError("empty_name", "task name must not be empty")
    try:
        validate_backtrace_depth(max_depth)
    except ValueError as exc:
        raise BacktraceArgumentError("bad_args", str(exc)) from exc
    return (target.strip() if target is not None else None), max_depth


@gdb_command_guard
def render_object_detail(kind: str, target: str) -> None:
    """Render one object's complete detail as a Key: Value block.

    *target* is a registry name, an explicit ``0x``-hex or decimal address,
    or a plain C identifier naming the object's static symbol or handle.
    """
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    requested = _canonical_kind(kind)
    if not target.strip():
        warn("object name or address must not be empty")
        return
    detail = collect_object_detail(adapter, requested, target)
    if detail is None:
        warn(f"object kind {requested!r} is not reliably enumerable")
        return
    if not detail.found:
        warn(detail.message or f"{requested} {target!r}: not found or type not enabled")
        return
    print_detail(detail.pairs)


@gdb_command_guard
def render_system() -> None:
    """Render the normalized system summary as a vertical key/value block."""
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    print_detail(system_summary_pairs(adapter.system_summary()))


@gdb_command_guard
def render_objects(kind: str = "") -> None:
    """Render reliably enumerable object counts from the active adapter.

    A count is an adapter capability claim: an absent kind means the adapter
    cannot enumerate it reliably, not that the target necessarily has none.
    """
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    requested = _canonical_kind(kind)
    if requested == "task":
        render_tasks()
        return
    if requested:
        table = collect_object_listing(adapter, requested)
        if table is None:
            warn(f"object kind {requested!r} is not reliably enumerable")
            return
    else:
        # The provenance summary wins when the adapter provides one (its
        # per-object source channels); otherwise fall back to the plain
        # Kind/Count table so every RTOS shares one renderer.
        table = collect_object_overview(adapter)
    _render_object_table(table)


@gdb_command_guard
def render_heap_dump(
    rtos: str,
    path: str = "",
    cell_px: int | None = None,
    max_px: int | None = None,
    row_bytes: int | None = None,
) -> None:
    """Draw the heap-occupancy bitmap, inline when the terminal can show it.

    The bitmap goes to ``path`` (default ``gdr-heap-<rtos>-gen<N>.png`` in the
    working directory) whenever the terminal cannot show images or ``path`` is
    given. Otherwise the terminal's inline-image sequence is written to stdout.
    """
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    heap = adapter.heap_map()
    if heap is None:
        warn("no heap block chain to draw (no heap, or the chain is not resolvable)")
        return
    for message in heap.messages:
        info(message)
    palette = heapmap.build_palette(heap)
    try:
        png = heapmap.render_png(
            heap,
            palette,
            cell_px if cell_px is not None else heapmap.SCALE,
            max_px if max_px is not None else heapmap.MAX_PIXEL_WIDTH,
            row_bytes=row_bytes,
        )
    except ValueError as exc:
        warn(str(exc))
        return
    for line in heapmap.summary_lines(heap, palette):
        info(line)
    mode = heapmap.output_mode(os.environ)
    if path or mode == "file":
        target = path or _default_heap_image(rtos)
        try:
            with open(target, "wb") as handle:
                handle.write(png)
        except OSError as exc:
            warn(f"could not write the heap map to {target}: {exc.strerror or exc}")
            return
        info(f"heap map written to {target} ({len(png)} bytes)")
        return
    write_stdout("\n" + heapmap.inline_sequence(png, mode) + "\n")


def _default_heap_image(rtos: str) -> str:
    """The default bitmap path: the generation keeps successive dumps apart."""
    return os.path.join(os.getcwd(), f"gdr-heap-{rtos}-gen{current_generation()}.png")


@gdb_command_guard
def render_heap() -> None:
    """Render the active adapter's heap snapshot via :class:`HeapReport`.

    The adapter returns the vertical basics, an optional block/occupancy
    table and capability messages; printing order is detail, then messages,
    then the table -- one neutral path for the RTOS heap command.
    """
    adapter = active()
    if adapter is None:
        warn("run `gdr init <rtos> <version>` first")
        return
    report = collect_heap_report(adapter)
    if report is None:
        return
    print_detail(report.pairs)
    for message in report.messages:
        info(message)
    if report.table is not None:
        _render_object_table(report.table)


def collect_task_table(adapter) -> ObjectTable:
    """The adapter-owned task table, without printing."""
    return adapter.task_table()


def collect_detail_table(adapter, kind: str) -> ObjectTable | None:
    """One kind's merged detail table, or ``None`` when the adapter has none."""
    return adapter.detail_table(_canonical_kind(kind))


def collect_object_listing(adapter, kind: str) -> ObjectTable | None:
    """One kind's object table, or the Kind/Count fallback.

    ``None`` means the kind is not reliably enumerable (the renderer warns).
    """
    requested = _canonical_kind(kind)
    table = adapter.object_table(requested)
    if table is not None:
        return table
    counts = adapter.object_counts()
    if requested not in counts:
        return None
    return ObjectTable(
        headers=["Kind", "Count"], rows=[[requested, str(counts[requested])]]
    )


def collect_object_overview(adapter) -> ObjectTable:
    """The per-kind overview, provenance summary when the adapter has one."""
    summary = adapter.object_summary_table()
    if summary is not None:
        return summary
    counts = adapter.object_counts()
    return ObjectTable(
        headers=["Kind", "Count"],
        rows=[[name, str(count)] for name, count in sorted(counts.items())],
    )


def collect_object_detail(adapter, kind: str, target: str) -> ObjectDetail | None:
    """One object's vertical detail, or ``None`` when the kind is unknown."""
    return adapter.object_detail(_canonical_kind(kind), target)


def collect_heap_report(adapter) -> HeapReport | None:
    """The adapter's heap snapshot, or ``None`` when it has no heap."""
    return adapter.heap_report()


def _canonical_kind(kind: str) -> str:
    """Normalize only the adapter-neutral semantic kind spelling."""
    return kind.strip().lower()


@dataclass(frozen=True)
class Watch:
    """One watched kind (``target`` is ``None``), singleton object, or backtrace."""

    kind: str
    target: str | None
    label: str
    max_depth: int | None = None


@dataclass(frozen=True)
class CheckScope:
    """An adapter check and its optional selector kind and aliases."""

    name: str
    kind: str | None = None
    aliases: tuple[str, ...] = ()


def with_inspection_help(tree: HelpTree, scopes: tuple[CheckScope, ...]) -> HelpTree:
    """Attach the check and watch subtopics used by the adapter CLI."""
    watched = tuple(
        topic
        for topic in command_topics(tree)
        if topic.action in ("tasks", "detail", "backtrace")
        or (topic.action == "objects" and topic.kind)
    )
    topics = []
    for topic in tree.topics:
        children = topic.children
        if isinstance(topic, CommandHelp) and topic.action == "check":
            children = tuple(
                CommandHelp(
                    scope.name,
                    f"Check {scope.name} consistency",
                    f"Report consistency checks for the {scope.name} scope.",
                    usage=(
                        f"{tree.program} check {scope.name}"
                        + (" [target]" if scope.kind else ""),
                    ),
                    aliases=scope.aliases,
                    action="check_scope",
                    kind=scope.kind or "",
                )
                for scope in scopes
            )
        elif isinstance(topic, CommandHelp) and topic.action in ("watch", "unwatch"):
            children = tuple(
                _watch_help(tree.program, topic.action, child) for child in watched
            )
        topics.append(replace(topic, children=children))
    return replace(tree, topics=tuple(topics))


def _watch_help(program: str, action: str, topic: CommandHelp) -> CommandHelp:
    action_label = "Watch" if action == "watch" else "Stop watching"
    usage = f"{program} {action} {topic.name}"
    if topic.action == "backtrace":
        usage += " [target] [--max-depth N]"
    elif topic.action == "detail":
        usage += " <target>"
    subject = "backtrace" if topic.action == "backtrace" else topic.name
    return replace(
        topic,
        summary=f"{action_label} {subject}",
        description=(
            f"Print a {subject} report at each stop."
            if action == "watch"
            else f"Remove the matching {subject} watch."
        ),
        usage=(usage,),
        fields=(),
        tips=(),
        configuration=(),
        limitations=(),
        children=(),
    )


def _object_target(value: str) -> str:
    if not value.strip():
        raise ArgumentTypeError("object selector must not be empty")
    return value


def _positive_dimension(value: str) -> int:
    dimension = int(value)
    if dimension < 1:
        raise ArgumentTypeError("must be a positive integer")
    return dimension


def _cell_dimension(value: str) -> int:
    dimension = int(value)
    if not 1 <= dimension <= 64:
        raise ArgumentTypeError("must be between 1 and 64")
    return dimension


class RtosCommandRuntime:
    """Register an adapter command tree and bind its inspection handlers."""

    def __init__(
        self,
        name: str,
        alias: str,
        tree: HelpTree,
        *,
        gdb_help: str,
        help_tree: Callable[[], HelpTree],
        object_names: Callable[[str], list[str]],
        render_check: Callable[[str, str | None], None],
        usage: str,
        watch_usage: str,
        unwatch_usage: str,
        backtrace_usage: str,
    ) -> None:
        self.name = name
        self.alias = alias
        self.gdb_help = gdb_help
        self.render_check = render_check
        self._command_registered = False
        self._alias_registered = False
        self._object_names = object_names

        topics = command_topics(tree)
        routes = tuple(
            self._watch_command(topic, watch_usage, unwatch_usage)
            if topic.action in ("watch", "unwatch")
            else self._command(topic, usage, backtrace_usage)
            for topic in topics
        )
        self._parser = CommandParser(
            Command(name, children=routes, usage=usage),
            tree,
            help_tree=help_tree,
            help_usage=usage,
        )

    def _name_argument(self, kind: str, *, optional: bool = False) -> Argument:
        return Argument(
            "target",
            converter=_object_target,
            optional=optional,
            candidates=lambda: self._object_names(kind),
            object_selector=True,
        )

    def _command(
        self,
        topic: CommandHelp,
        usage: str,
        backtrace_usage: str,
    ) -> Command:
        options: tuple[Argument, ...] = ()
        children: tuple[Command, ...] = ()
        handler: Callable[[Namespace], None]
        if topic.action == "detail":

            def detail(args: Namespace) -> None:
                render_object_detail(topic.kind, args.target)

            handler = detail
            options = (self._name_argument(topic.kind),)
        elif topic.action == "backtrace":

            def backtrace(args: Namespace) -> None:
                render_backtrace(args.target, args.max_depth)

            handler = backtrace
            options = (self._name_argument("task", optional=True), BACKTRACE_DEPTH)
            usage = backtrace_usage
        elif topic.action == "heap":

            def heap(_args: Namespace) -> None:
                render_heap()

            handler = heap
            children = (
                Command(
                    "dump",
                    self._dump_heap,
                    (
                        Argument("path", default="", optional=True),
                        Argument("--cell-pixel", converter=_cell_dimension),
                        Argument("--width", converter=_positive_dimension),
                        Argument("--row-bytes", converter=_positive_dimension),
                    ),
                    usage=f"usage: {topic.children[0].usage[0]}",
                ),
            )
        elif topic.action == "check":

            def check(_args: Namespace) -> None:
                self.render_check("all", None)

            handler = check
            children = tuple(
                self._check_child(child)
                for child in topic.children
                if isinstance(child, CommandHelp)
            )
            usage = f"usage: {topic.usage[0]}"
        else:

            def listing(_args: Namespace) -> None:
                if topic.action == "objects":
                    render_objects(topic.kind)
                elif topic.action == "tasks":
                    render_tasks()
                else:
                    render_system()

            handler = listing
        return Command(topic.name, handler, options, children, topic.aliases, usage)

    def _check_child(self, scope: CommandHelp) -> Command:
        def check(args: Namespace) -> None:
            self.render_check(scope.name, getattr(args, "target", None))

        arguments = (
            (self._name_argument(scope.kind, optional=True),) if scope.kind else ()
        )
        return Command(
            scope.name,
            check,
            arguments,
            aliases=scope.aliases,
            usage=f"usage: {scope.usage[0]}",
        )

    def _dump_heap(self, args: Namespace) -> None:
        cell_px, max_px, row_bytes = args.cell_pixel, args.width, args.row_bytes
        effective_cell = cell_px if cell_px is not None else heapmap.SCALE
        effective_width = max_px if max_px is not None else heapmap.MAX_PIXEL_WIDTH
        if effective_width < effective_cell:
            raise CommandError(
                f"heap bitmap width {effective_width} is narrower than one {effective_cell}-pixel cell"
            )
        render_heap_dump(
            self.name,
            args.path,
            cell_px=cell_px,
            max_px=max_px,
            row_bytes=row_bytes,
        )

    def _watch_command(
        self,
        topic: CommandHelp,
        watch_usage: str,
        unwatch_usage: str,
    ) -> Command:
        add = topic.action == "watch"
        usage = watch_usage if add else unwatch_usage
        children = tuple(
            self._watch_child(child, add=add)
            for child in topic.children
            if isinstance(child, CommandHelp)
        )
        arguments = () if add else (Argument("--all", action="count"),)
        return Command(
            topic.name,
            (lambda _args: render_watch_list()) if add else self._clear_watches,
            arguments,
            children,
            topic.aliases,
            usage,
        )

    def _watch_child(self, topic: CommandHelp, *, add: bool) -> Command:
        arguments: tuple[Argument, ...] = ()
        kind = "task" if topic.action == "tasks" else topic.kind
        if topic.action == "backtrace":
            kind = "backtrace"
            arguments = (self._name_argument("task", optional=True), BACKTRACE_DEPTH)
        elif topic.action == "detail":
            arguments = (self._name_argument(kind),)
        return Command(
            topic.name,
            lambda args: self._update_watch(args, kind=kind, add=add),
            arguments,
            aliases=topic.aliases,
            usage=f"usage: {topic.usage[0]}",
        )

    @staticmethod
    def _clear_watches(args: Namespace) -> None:
        if args.all != 1:
            raise CommandError("provide a watch target or --all")
        clear()
        info("all watches cleared")

    def _update_watch(self, args: Namespace, *, kind: str, add: bool) -> None:
        target = getattr(args, "target", None)
        max_depth = args.max_depth if kind == "backtrace" else None
        label = args.command_word
        if max_depth is not None:
            label = format_backtrace_watch_label(
                "", label, target, max_depth if add else DEFAULT_BACKTRACE_DEPTH
            )
        elif target is not None:
            label = f"{label} {quote_argument(target)}"
        if add:
            full_label = f"{self.alias} {label}"
            refusal = (
                add_watch(full_label, kind, target, max_depth=max_depth)
                if max_depth is not None
                else add_watch(full_label, kind, target)
            )
            if refusal is None:
                info(f"watching {label}")
            else:
                warn(refusal)
        elif remove_watch(kind, target):
            info(f"unwatched {label}")
        else:
            warn(f"no such watch: {label}")

    def invoke(self, argument: str) -> None:
        """Run a command on this adapter's registered tree."""
        self._parser.invoke(argument, warn)

    def complete(self, text: str, word: str | None) -> list[str]:
        """Complete the current command path and its operands."""
        return self._parser.complete(text, word)

    def register(self) -> None:
        """Register the command and alias, resuming after partial failure."""
        if self._alias_registered:
            return
        if gdb is None:
            raise RuntimeError("not running inside GDB")
        if not self._command_registered:
            self._register_command()
            self._command_registered = True
        gdb.execute(f"alias {self.alias} = {self.name}")
        self._alias_registered = True
        info(f"{self.name} commands registered (alias: {self.alias})")

    def _register_command(self) -> None:
        register_gdb_command(gdb, self.name, self.gdb_help, self.invoke, self.complete)


def format_backtrace_watch_label(
    prefix: str, word: str, target: str | None, max_depth: int = DEFAULT_BACKTRACE_DEPTH
) -> str:
    """Format a compact, stable display label for a backtrace watch."""
    parts = [prefix, word.lower()] if prefix else [word.lower()]
    if target is not None:
        parts.append(quote_argument(target))
    if max_depth != DEFAULT_BACKTRACE_DEPTH:
        parts.append(f"--max-depth {max_depth}")
    return " ".join(parts)


def _supports_backtrace(adapter: object) -> bool:
    """Return whether *adapter* provides a concrete ``backtrace`` implementation."""
    fn = getattr(adapter, "backtrace", None)
    if not callable(fn):
        return False
    return getattr(type(adapter), "backtrace", None) is not RtosAdapter.backtrace


_watches: list[Watch] = []


def list_watches() -> list[Watch]:
    """The active watch set, in the order it was added."""
    return list(_watches)


def clear() -> None:
    """Drop every watch (session reset and adapter replacement)."""
    _watches.clear()


def _resolve_adapter_target(
    adapter: object, kind: str, target: str
) -> ObjectResolution[Any] | None:
    """Call ``adapter.resolve_target`` when the adapter implements it."""
    resolver = getattr(adapter, "resolve_target", None)
    if not callable(resolver):
        return None
    return cast(ObjectResolution[Any], resolver(kind, target))


def _validate_target(adapter: object, kind: str, target: str) -> str | None:
    """Validate that a singleton *kind*/*target* resolves on the live target."""
    try:
        resolution = _resolve_adapter_target(adapter, kind, target)
        if resolution is not None:
            if resolution.status == "ambiguous":
                return (
                    resolution.message
                    or f"{kind} {target!r}: ambiguous reference; specify a unique symbol or address"
                )
            if resolution.status != "found":
                return f"{kind} {target!r}: not found or type not enabled"
            return None
        found = (
            adapter.find_task(target)  # type: ignore[attr-defined]
            if kind == "task"
            else adapter.find_object(kind, target)  # type: ignore[attr-defined]
        )
        if found is None:
            return f"{kind} {target!r}: not found or type not enabled"
    except TARGET_ACCESS_ERRORS:
        return f"{kind} {target!r}: unreadable (target halted?)"
    return None


def add_watch(
    label: str,
    kind: str,
    target: str | None,
    *,
    max_depth: int | None = None,
) -> str | None:
    """Record one watch after validating it against the live target.

    Returns ``None`` when the watch was added, else the reason it was
    refused (unknown kind, missing object, ambiguous target, unreadable
    target). A singleton or named backtrace target must exist now; it is
    re-resolved on every stop, so a later detach renders as ``gone`` instead
    of a stale address.
    """
    adapter = active()
    if adapter is None:
        return "run `gdr init <rtos> <version>` first"
    if kind == "backtrace":
        if not _supports_backtrace(adapter):
            return "this adapter cannot unwind task stacks"
        if max_depth is not None and (max_depth < 1 or max_depth > 64):
            return "--max-depth must be between 1 and 64"
        if target is not None:
            normalized = target.strip()
            if not normalized:
                return "task name or address must not be empty"
            target = normalized
            failure = _validate_target(adapter, "task", target)
            if failure is not None:
                return failure
    else:
        if kind not in adapter.object_counts():
            return f"object kind {kind!r} is not reliably enumerable"
        if target is not None:
            failure = _validate_target(adapter, kind, target)
            if failure is not None:
                return failure
    for existing in _watches:
        if existing.kind == kind and existing.target == target:
            return f"already watching {existing.label}"
    _watches.append(Watch(kind=kind, target=target, label=label, max_depth=max_depth))
    return None


def remove_watch(kind: str, target: str | None) -> bool:
    """Drop one watch; ``False`` when the set never held it."""
    for index, entry in enumerate(_watches):
        if entry.kind == kind and entry.target == target:
            del _watches[index]
            return True
    return False


def render_watch_list() -> None:
    """List the active watch set, or note that it is empty."""
    if not _watches:
        info("no watches (add one with `<rtos> watch <kind>`)")
        return
    for index, entry in enumerate(_watches):
        info(f"[watch {index}] {entry.label}")


def render_watches() -> None:
    """Print every watched kind/object; the stop-hook entry point.

    Never raises: this runs inside GDB's event loop, where a raise would
    surface as raw noise mid-session (the same discipline as the generation
    bump beside it). One unreadable entry must not silence the rest, and an
    empty set costs a single length check.
    """
    try:
        watches = list(_watches)
        if not watches:
            return
        adapter = active()
        if adapter is None:
            return
        for entry in watches:
            # NOTE: _render_one never raises (see its guard), so one
            # unreadable entry cannot silence the rest; the entry stays
            # watched and retries on the next stop.
            _render_one(adapter, entry)
    except Exception:  # pragma: no cover -- defensive event-loop guard
        return


def _render_one(adapter, entry: Watch) -> None:
    """Print one watch entry's fresh snapshot with a greppable header.

    Never raises: a stop-time read can fail for reasons the next stop heals
    (transient kernel update, dropped remote link).
    """
    try:
        _render_entry(adapter, entry)
    except Exception:  # pragma: no cover -- defensive event-loop guard
        return


def _render_entry(adapter, entry: Watch) -> None:
    """One watch entry's fresh snapshot; raises on unreadable target."""
    if entry.kind == "backtrace":
        if not _supports_backtrace(adapter):
            info(
                f"[gdr watch: {entry.label}] skipped: this adapter cannot unwind task stacks"
            )
            return
        depth = entry.max_depth if entry.max_depth is not None else 32
        report = adapter.backtrace(entry.target, depth)
        if report is None:
            info(
                f"[gdr watch: {entry.label}] skipped: this adapter cannot unwind task stacks"
            )
            return
        if report.stop_reason == "task-not-found" and not report.frames:
            info(
                f"[gdr watch: {entry.label}] "
                f"{report.messages[0] if report.messages else 'gone (detached?)'}"
            )
            return
        if report.stop_reason == "ambiguous-target" and report.messages:
            info(f"[gdr watch: {entry.label}] {report.messages[0]}")
            return
        info(f"[gdr watch: {entry.label}]")
        render_backtrace_report(report)
        return
    if entry.kind not in adapter.object_counts():
        info(f"[gdr watch: {entry.label}] skipped: kind not enumerable now")
        return
    if entry.target is None:
        table = (
            collect_task_table(adapter)
            if entry.kind == "task"
            else collect_object_listing(adapter, entry.kind)
        )
        if table is None:
            info(f"[gdr watch: {entry.label}] skipped: kind not enumerable now")
            return
        info(f"[gdr watch: {entry.label}]")
        _render_object_table(table)
        return
    detail = collect_object_detail(adapter, entry.kind, entry.target)
    if detail is None:
        info(f"[gdr watch: {entry.label}] skipped: kind not enumerable now")
        return
    if not detail.found:
        info(f"[gdr watch: {entry.label}] {detail.message or 'gone (detached?)'}")
        return
    info(f"[gdr watch: {entry.label}]")
    print_detail(detail.pairs)


# ---------------------------------------------------------------------------
# GDB convenience functions.
# ---------------------------------------------------------------------------


_registered_functions: set[str] = set()


if gdb is not None:  # pragma: no cover -- gdb.Function exists only in GDB

    class GdrTaskFunction(gdb.Function):
        """Return a target-native task value by name, address or symbol.

        Usage: ``p $gdr_task("worker")`` or ``p $gdr_task("0x20000000")``.
        """

        def __init__(self) -> None:
            super().__init__("gdr_task")

        @gdb_function_guard
        def invoke(self, name):
            adapter = active()
            if adapter is None:
                return gdb.Value(0)
            target = read_cstring(name) or ""
            resolution = _resolve_adapter_target(adapter, "task", target)
            if resolution is not None:
                if resolution.status == "ambiguous" and resolution.message:
                    warn(resolution.message)
                return (
                    resolution.value
                    if resolution.status == "found" and resolution.value is not None
                    else gdb.Value(0)
                )
            return adapter.find_task(target) or gdb.Value(0)

    class GdrTasksFunction(gdb.Function):
        """Return a target-native pointer array for all task values.

        Usage: ``p $gdr_tasks()[0]``.
        """

        def __init__(self) -> None:
            super().__init__("gdr_tasks")

        @gdb_function_guard
        def invoke(self):
            adapter = active()
            return (
                _make_pointer_array(list(adapter.iter_tasks()))
                if adapter
                else gdb.Value(0)
            )

    class GdrObjectFunction(gdb.Function):
        """Return a target-native object by semantic kind and target.

        Usage: ``p $gdr_object("semaphore", "work_sem")`` or
        ``p $gdr_object("semaphore", "0x20000000")``. An adapter
        returns zero when that kind is not reliably enumerable on its RTOS.
        """

        def __init__(self) -> None:
            super().__init__("gdr_object")

        @gdb_function_guard
        def invoke(self, kind, name):
            adapter = active()
            if adapter is None:
                return gdb.Value(0)
            kind_text = read_cstring(kind) or ""
            target = read_cstring(name) or ""
            resolution = _resolve_adapter_target(adapter, kind_text, target)
            if resolution is not None:
                if resolution.status == "ambiguous" and resolution.message:
                    warn(resolution.message)
                return (
                    resolution.value
                    if resolution.status == "found" and resolution.value is not None
                    else gdb.Value(0)
                )
            result = adapter.find_object(kind_text, target)
            return result if result is not None else gdb.Value(0)


def register_functions() -> None:
    """Register generic function names, resuming after a partial failure."""
    if gdb is None:
        raise RuntimeError("not running inside GDB")
    functions = (
        ("gdr_task", GdrTaskFunction),
        ("gdr_tasks", GdrTasksFunction),
        ("gdr_object", GdrObjectFunction),
    )
    for name, function_type in functions:
        if name in _registered_functions:
            continue
        function_type()
        _registered_functions.add(name)


def _make_pointer_array(values: list[gdb.Value]) -> gdb.Value:
    """Build a host-side ``gdb.Value`` array of pointers to *values*.

    Convenience functions can only return a ``gdb.Value``. Packing target
    addresses into a typed pointer array lets ``$gdr_tasks()`` expose every
    thread while remaining usable from native GDB expressions
    (``$gdr_tasks()[i]``, ``*$gdr_tasks()[i]``).

    Args:
        values: Struct values or pointers from the inferior.

    Returns:
        A ``T *[]`` array value, or ``0`` when *values* is empty / unusable.
    """
    if not values:
        return gdb.Value(0)

    arch = get_arch_info()
    if arch is None or arch.ptrsize not in (4, 8):
        return gdb.Value(0)

    pointers: list[int] = []
    elem_type: gdb.Type | None = None
    for val in values:
        vtype = val.type.strip_typedefs()
        try:
            if vtype.code == gdb.TYPE_CODE_PTR:
                pointers.append(int(val))
                if elem_type is None:
                    elem_type = vtype
            else:
                addr = val.address
                if addr is None:
                    continue
                pointers.append(int(addr))
                if elem_type is None:
                    elem_type = vtype.pointer()
        except (TypeError, ValueError, gdb.error):
            continue

    if not pointers or elem_type is None:
        return gdb.Value(0)

    # NOTE: gdb.Value(buffer, type) builds a host-side value without writing
    # inferior memory — required for read-only embedded targets.
    endian = "<" if arch.endian == "little" else ">"
    fmt = "I" if arch.ptrsize == 4 else "Q"
    mask = (1 << (arch.ptrsize * 8)) - 1
    buf = b"".join(struct.pack(f"{endian}{fmt}", ptr & mask) for ptr in pointers)
    # type: ignore[arg-type] - gdb.Value accepts a buffer plus an array type;
    # the stub only declares the scalar overloads.
    return gdb.Value(buf, elem_type.array(len(pointers) - 1))  # type: ignore[arg-type]
