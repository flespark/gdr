"""GDR JSON schema and transport through GDB convenience functions.

GDR API responses carry a JSON schema version independent of the GDR
release version, so a client can reject an incompatible GDR without
parsing release strings.

The chunk protocol lets the ``$gdr_json_chunk`` transport push arbitrary
payload sizes through DAP ``evaluate`` results, which are otherwise
bounded by GDB's print-element limit and MI varobj truncation rules.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from argparse import Namespace
from collections.abc import Callable, Sequence

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from core import __version__ as GDR_VERSION
from core.adapter import (
    RtosAdapter,
    active,
    current_generation,
    default_capabilities,
    session_meta,
    verification_note,
)
from core.cli import CommandError
from core.commands import (
    BacktraceArgumentError,
    collect_detail_table,
    collect_heap_report,
    collect_object_detail,
    collect_object_listing,
    collect_object_overview,
    collect_task_table,
    parse_backtrace_args,
)
from core.constants import (
    GDR_API_CHUNK_SIZE,
    GDR_API_INLINE_LIMIT,
    GDR_API_SCHEMA_VERSION,
)
from core.formatting import SourceLoc
from core.gdb_bridge import (
    TARGET_ACCESS_ERRORS,
    format_exception,
    gdb_function_guard,
    info,
    is_debug,
    loaded_object_path,
    propagate_exception,
    read_cstring,
    show_last_exception,
)
from core.heapmap import build_palette, grid_layout
from core.presentation import (
    BacktraceReport,
    Capabilities,
    CheckFinding,
    CheckScopeError,
    DetailSection,
    HeapMap,
    HeapReport,
    ObjectDetail,
    ObjectTable,
    SystemSummary,
    system_summary_pairs,
)
from core.version import ProbeCandidate, collect_candidates, resolve_candidate

# Transport thresholds live in core.constants; this module only consumes them.


def build_response(
    data: object,
    *,
    ok: bool = True,
    error: dict[str, object] | None = None,
    rtos: str | None = None,
    rtos_version: str | None = None,
    gdr_version: str | None = None,
    generation: int = 0,
    warnings: Sequence[str] = (),
    elapsed_ms: float | None = None,
) -> dict[str, object]:
    """Build a response that follows GDR's JSON schema.

    Args:
        data: Result of the requested operation (usually a ``*_to_dict`` render).
        error: Structured failure ``{"code", "message"}``; ``ok`` is then
            ``False``. Plugins never scrape GDB stderr, so every failure
            mode the text renderers warn about has a code here.
        rtos: Session RTOS identity registered at init time.
        rtos_version: Session version identity registered at init time.
        gdr_version: GDR release version that produced the response.
        generation: Session-generation counter; a client drops responses
            that raced a newer stop or objfile event (see ``core.api``).
        warnings: Capability notes corresponding to text-renderer ``info``
            lines; plugins display them as non-fatal hints.
        elapsed_ms: Wall time of the API operation, so a client can self-throttle.
    """
    response: dict[str, object] = {
        "schema_version": GDR_API_SCHEMA_VERSION,
        "ok": ok,
        "data": data,
        "rtos": rtos,
        "rtos_version": rtos_version,
        "gdr_version": gdr_version,
        "generation": generation,
        "elapsed_ms": elapsed_ms,
    }
    if warnings:
        response["warnings"] = list(warnings)
    if error is not None:
        response["error"] = error
    return response


def object_table_to_dict(
    table: ObjectTable, *, kind: str | None = None
) -> dict[str, object]:
    """Serialize a list table; typed metadata only when the adapter set it.

    ``ids`` are the rows' stable identities (the ``id_key`` column's machine
    value) and ``kind`` names the object family they belong to, so a client
    can keep a selection or expansion state across refreshes.  Both are
    omitted when the adapter declares no identity column.
    """
    result: dict[str, object] = {
        "headers": list(table.headers),
        "rows": [list(row) for row in table.rows],
        "messages": list(table.messages),
        "elastic": list(table.elastic),
    }
    if table.build_hints:
        result["build_hints"] = list(table.build_hints)
    if kind is not None:
        result["kind"] = kind
    if table.column_specs:
        result["columns"] = [
            {
                "key": spec.key,
                "kind": spec.kind,
                "align": spec.align,
                "elastic": spec.elastic,
                "doc": spec.doc,
                "group": spec.group,
            }
            for spec in table.column_specs
        ]
    if table.value_rows is not None:
        result["value_rows"] = table.value_rows
        if table.id_key in table.headers:
            index = table.headers.index(table.id_key)
            result["ids"] = [row[index] for row in table.value_rows]
    if table.source_rows is not None:
        result["source_rows"] = [
            [_source_to_dict(source) for source in row] for row in table.source_rows
        ]
    return result


def _source_to_dict(source: SourceLoc | None) -> dict[str, object] | None:
    """One cell's source location, or null.

    ``file`` is GDB's resolved path, ``name`` the file as recorded in the debug
    information; the client resolves a missing ``file`` through ``name``.
    """
    if source is None:
        return None
    return source.to_dict()


def object_detail_to_dict(detail: ObjectDetail) -> dict[str, object]:
    """Serialize one vertical detail block.

    ``pairs`` stays the complete flat view the text renderer prints;
    ``sections`` adds the grouped verdict rows with per-row severity.
    """
    result: dict[str, object] = {
        "pairs": [[key, value] for key, value in detail.pairs],
        "found": detail.found,
        "message": detail.message,
    }
    if detail.sections:
        result["sections"] = _sections_to_list(detail.sections)
    return result


def _sections_to_list(sections: Sequence[DetailSection]) -> list[dict[str, object]]:
    """Serialize verdict sections: title plus per-row key, value and severity."""
    return [
        {
            "title": section.title,
            "rows": [
                {"key": row.key, "value": row.value, "severity": row.severity}
                for row in section.rows
            ],
        }
        for section in sections
    ]


def backtrace_to_dict(report: BacktraceReport) -> dict[str, object]:
    """Serialize one bounded task backtrace.

    The frame list is the stable contract a client walks; ``complete`` is true
    only when the unwinder reached the task entry or a zero return address.
    ``stop_reason`` names the exact bound that ended the walk.
    """
    return {
        "task": report.task,
        "address": report.address,
        "architecture": report.architecture,
        "abi": report.abi,
        "method": report.method,
        "source": report.source,
        "complete": report.complete,
        "stop_reason": report.stop_reason,
        "truncated": report.truncated,
        "max_depth": report.max_depth,
        "bounds": report.bounds,
        "frames": [
            {
                "index": frame.index,
                "pc": frame.pc,
                "symbol": frame.symbol,
                "source": _source_to_dict(frame.source),
                "method": frame.method,
            }
            for frame in report.frames
        ],
        "messages": list(report.messages),
    }


def system_summary_to_dict(summary: SystemSummary) -> dict[str, object]:
    """Serialize a system summary as the same pairs the text renderer shows."""
    return {"pairs": [[key, value] for key, value in system_summary_pairs(summary)]}


def heap_report_to_dict(report: HeapReport) -> dict[str, object]:
    """Serialize one heap snapshot, with its verdict rows as ``sections``."""
    table = None
    if report.table is not None:
        table = object_table_to_dict(report.table)
    result: dict[str, object] = {
        "pairs": [[key, value] for key, value in report.pairs],
        "messages": list(report.messages),
        "table": table,
        "table_title": report.table_title,
    }
    if report.sections:
        result["sections"] = _sections_to_list(report.sections)
    return result


def heap_map_to_dict(heap: HeapMap) -> dict[str, object]:
    """Serialize the heap block layout the bitmap and the panel draw from.

    Blocks are ``[address, size, used, owner]`` rows in address order; ``owner``
    is ``null`` when the allocator keeps no owner names (see ``owners``).
    """
    return {
        "algorithm": heap.algorithm,
        "base": heap.base,
        "end": heap.end,
        "owners": heap.owners,
        "truncated": heap.truncated,
        "messages": list(heap.messages),
        "blocks": [
            [block.address, block.size, block.used, block.owner]
            for block in heap.blocks
        ],
        # The colours the bitmap uses, so the panel's drawing matches the PNG.
        "palette": build_palette(heap).as_json(),
        "grid": grid_layout(heap),
    }


def capabilities_to_dict(capabilities: Capabilities) -> dict[str, object]:
    """Serialize adapter capability claims (structured missing-column reasons)."""
    return {
        "kinds": {
            kind: {
                "enumerable": claim.enumerable,
                "detail": claim.detail,
                "columns": list(claim.columns),
                "note": claim.note,
            }
            for kind, claim in sorted(capabilities.kinds.items())
        },
        "extra": capabilities.extra,
        "build_hints": list(capabilities.build_hints),
    }


def probe_to_dict(candidates: Sequence[ProbeCandidate]) -> dict[str, object]:
    """Serialize probe candidates plus the one safe to initialize from.

    ``resolved`` is the single ``exact`` candidate, and ``None`` whenever the
    evidence is ambiguous, missing or only a range: a client must treat that as
    "ask the user", never as "take the first row".
    """
    resolved = resolve_candidate(candidates)
    return {
        "candidates": [
            {
                "rtos": candidate.rtos,
                "version": candidate.version,
                "confidence": candidate.confidence,
                "evidence": list(candidate.evidence),
                "detail": candidate.detail,
            }
            for candidate in candidates
        ],
        "resolved": (
            {"rtos": resolved.rtos, "version": resolved.version}
            if resolved is not None
            else None
        ),
    }


def checks_to_dict(findings: Sequence[CheckFinding]) -> dict[str, object]:
    """Serialize system check findings plus their per-severity counts."""
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.verdict] = counts.get(finding.verdict, 0) + 1
    return {
        "findings": [
            {
                "name": finding.name,
                "verdict": finding.verdict,
                "detail": finding.detail,
                "scope": finding.scope,
            }
            for finding in findings
        ],
        "counts": dict(sorted(counts.items())),
    }


# ---------------------------------------------------------------------------
# Chunked transport: DAP evaluate results are strings bounded by GDB's
# print/varobj limits, so oversized JSON responses travel as base64 frames.
# Base64 keeps every frame printable ASCII with no quotes or control bytes,
# which no evaluate-result escaping can mangle.
# ---------------------------------------------------------------------------


def chunk_payload(payload: str, chunk_size: int = GDR_API_CHUNK_SIZE) -> list[str]:
    """Split *payload* into chunked-transport frames.

    Frame 0 is a meta JSON frame (schema, total, chunk size, sha256);
    frames 1..total are base64 slices of the UTF-8 payload.
    """
    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    slices = [encoded[i : i + chunk_size] for i in range(0, len(encoded), chunk_size)]
    meta = json.dumps(
        {
            "kind": "chunks",
            "schema_version": GDR_API_SCHEMA_VERSION,
            "total": len(slices),
            "chunk_size": chunk_size,
            "sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        }
    )
    return [meta, *slices]


def reassemble_chunks(meta_frame: str, slices: Sequence[str]) -> str:
    """Inverse of :func:`chunk_payload`; verifies the sha256 frame.

    Raises:
        ValueError: The meta frame is not JSON, or the checksum disagrees.
    """
    try:
        meta = json.loads(meta_frame)
    except json.JSONDecodeError as exc:
        raise ValueError(f"chunk meta frame is not JSON: {exc}") from exc
    payload = base64.b64decode("".join(slices)).decode("utf-8")
    expected = meta["sha256"]
    actual = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    if actual != expected:
        raise ValueError(f"chunk reassembly checksum mismatch: {actual} != {expected}")
    return payload


def transport_plan(
    payload: str, inline_limit: int = GDR_API_INLINE_LIMIT
) -> tuple[str, str]:
    """Decide how a payload should cross the DAP evaluate channel.

    Returns ``("inline", payload)`` when it fits in one evaluate result,
    else ``("chunked", meta_frame)``; the caller then drives
    ``$gdr_json_chunk`` for frames 1..total.
    """
    if len(payload) <= inline_limit:
        return "inline", payload
    return "chunked", chunk_payload(payload)[0]


# ---------------------------------------------------------------------------
# API request dispatch (``gdr api <subcommand>`` and the ``$gdr_json`` /
# ``$gdr_json_chunk`` transports).
# ---------------------------------------------------------------------------


_OperationResult = tuple[object, list[str]]
_OperationHandler = Callable[[RtosAdapter, Sequence[str]], _OperationResult]
_PreInitOperationHandler = Callable[[Sequence[str]], _OperationResult]


class ApiError(Exception):
    """A structured failure reported in the API response."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _tasks_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    if args:
        raise ApiError("bad_args", "tasks takes no arguments")
    table = collect_task_table(adapter)
    return object_table_to_dict(table, kind="task"), list(table.messages)


def _objects_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    if len(args) > 1:
        raise ApiError("bad_args", "objects takes at most one kind argument")
    if not args:
        table = collect_object_overview(adapter)
        return object_table_to_dict(table), list(table.messages)
    requested = args[0].strip().lower()
    if requested == "task":
        return _tasks_operation(adapter, ())
    table = collect_object_listing(adapter, requested)
    if table is None:
        raise ApiError(
            "kind_not_enumerable",
            f"object kind {args[0]!r} is not reliably enumerable",
        )
    return object_table_to_dict(table, kind=requested), list(table.messages)


def _detail_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    if len(args) != 2:
        raise ApiError("bad_args", "detail requires <kind> <name-or-address>")
    if not args[1].strip():
        raise ApiError("empty_name", "object name or address must not be empty")
    detail = collect_object_detail(adapter, args[0], args[1])
    if detail is None:
        raise ApiError(
            "kind_not_enumerable",
            f"object kind {args[0]!r} is not reliably enumerable",
        )
    return object_detail_to_dict(detail), []


def _table_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    """Every object of one kind as a merged detail table (one row each)."""
    if len(args) != 1:
        raise ApiError("bad_args", "table requires <kind>")
    table = collect_detail_table(adapter, args[0])
    if table is None:
        raise ApiError(
            "kind_not_enumerable",
            f"object kind {args[0]!r} has no merged detail table",
        )
    return object_table_to_dict(table, kind=args[0].strip().lower()), list(
        table.messages
    )


def _pre_init_backtrace_operation(args: Sequence[str]) -> _OperationResult:
    """Adaptive non-RTOS current-PC backtrace before any RTOS adapter is active."""
    from .backtrace.unwind_gdb import live_backtrace

    target, max_depth = parse_backtrace_args(args)
    if target is not None:
        raise ApiError(
            "not_initialized",
            "task backtrace requires an active RTOS adapter; "
            "run `gdr init <rtos> <version>` first",
        )
    report = live_backtrace(max_depth)
    return backtrace_to_dict(report), list(report.messages)


def live_backtrace_response(
    max_depth: int = 32,
    *,
    rtos_command: str | None = None,
) -> dict[str, object]:
    """Run a live bare-metal backtrace and return its API response."""
    from .backtrace.unwind_gdb import live_backtrace

    start = time.monotonic()
    rtos, rtos_version = session_meta()
    if active() is not None:
        target_cmd = rtos_command or (f"{rtos} bt" if rtos else "<rtos> bt")
        return _error_response(
            "bare_metal_only",
            f"`gdr bt` is for bare-metal targets only; use `{target_cmd}` in RTOS sessions",
            _elapsed_ms(start),
        )
    note = verification_note()
    try:
        report = live_backtrace(max_depth)
    except TARGET_ACCESS_ERRORS as exc:
        return _error_response(
            "target_unavailable", format_exception(exc), _elapsed_ms(start)
        )
    except Exception as exc:
        if is_debug():
            show_last_exception()
            if propagate_exception():
                raise
        return _error_response(
            "internal", f"{type(exc).__name__}: {exc}", _elapsed_ms(start)
        )
    warnings = list(report.messages)
    if note is not None:
        warnings.insert(0, note)
    return build_response(
        backtrace_to_dict(report),
        rtos=rtos,
        rtos_version=rtos_version,
        gdr_version=GDR_VERSION,
        warnings=warnings,
        generation=current_generation(),
        elapsed_ms=_elapsed_ms(start),
    )


def _backtrace_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    """One task's or current PC's bounded backtrace; ``backtrace [<task>] [--max-depth N]``."""
    target, max_depth = parse_backtrace_args(args)
    report = adapter.backtrace(target, max_depth)
    if report is None:
        raise ApiError(
            "backtrace_unavailable", "this adapter cannot unwind task stacks"
        )
    return backtrace_to_dict(report), list(report.messages)


def _heap_dump_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    """The heap block layout and palette ``<rtos> heap dump`` draws."""
    if args:
        raise ApiError("bad_args", "heap-dump takes no arguments")
    heap = adapter.heap_map()
    if heap is None:
        raise ApiError(
            "no_heap",
            "no heap block chain to draw (no heap, or the chain is not resolvable)",
        )
    return heap_map_to_dict(heap), list(heap.messages)


def _system_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    if args:
        raise ApiError("bad_args", "system takes no arguments")
    return system_summary_to_dict(adapter.system_summary()), []


def _heap_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    if args:
        raise ApiError("bad_args", "heap takes no arguments")
    report = collect_heap_report(adapter)
    if report is None:
        return {"pairs": [], "messages": [], "table": None}, []
    return heap_report_to_dict(report), list(report.messages)


def _capabilities_operation(
    adapter: RtosAdapter, args: Sequence[str]
) -> _OperationResult:
    if args:
        raise ApiError("bad_args", "capabilities takes no arguments")
    claims = adapter.capabilities()
    if claims is None:
        claims = default_capabilities(adapter)
    return capabilities_to_dict(claims), []


def _check_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    """System-level or explicitly scoped consistency findings, structured."""
    if not args:
        findings = adapter.diagnostics_report()
        if findings is None:
            return checks_to_dict([]), [
                "this adapter reports no system-level checks. "
                "Use detail reports for per-object verdicts."
            ]
        return checks_to_dict(findings), []
    if len(args) > 2:
        raise ApiError("bad_args", "check takes at most <scope> [target]")
    scope = args[0]
    target = args[1] if len(args) == 2 else None
    if not scope.strip():
        raise ApiError("bad_args", "check scope must not be empty")
    if target is not None and not target.strip():
        raise ApiError("bad_args", "check target must not be empty")
    try:
        report = adapter.check_report(scope, target)
    except CheckScopeError as exc:
        raise ApiError("bad_args", str(exc)) from exc
    if report is None:
        return checks_to_dict([]), [
            "this adapter reports no scoped checks. "
            "Use detail reports for per-object verdicts."
        ]
    warnings = list(report.warnings)
    if not report.findings and not warnings and report.empty_message is not None:
        warnings.append(report.empty_message)
    return checks_to_dict(report.findings), warnings


_SNAPSHOT_FLAGS = ("--no-heap", "--no-details")


def _detail_tables(adapter: RtosAdapter) -> dict[str, object]:
    """One merged detail table per enumerable kind except tasks (their table is ``tasks``)."""
    tables: dict[str, object] = {}
    for kind in sorted(adapter.object_counts()):
        if kind == "task":
            continue
        table = adapter.detail_table(kind)
        if table is not None:
            tables[kind] = object_table_to_dict(table, kind=kind)
    return tables


def _snapshot_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    """Collect the panel's data in one snapshot response.

    ``--no-heap`` drops the snapshot's only full-memory traversal, the heap
    walk, when a refresh only needs tasks, objects or system data.
    ``--no-details`` drops the per-kind
    detail tables, the other per-object cost (mailbox, message queue and pool
    walk their entries). The panel's cost switches map onto these flags.
    Diagnostics ride inside the table they belong to, so the snapshot carries
    no separate checks section.
    """
    no_heap = False
    no_details = False
    for arg in args:
        if arg == "--no-heap":
            no_heap = True
        elif arg == "--no-details":
            no_details = True
        else:
            raise ApiError(
                "bad_args",
                f"snapshot takes only {', '.join(_SNAPSHOT_FLAGS)} (got {arg!r})",
            )
    tasks, task_warnings = _tasks_operation(adapter, ())
    objects, object_warnings = _objects_operation(adapter, ())
    system, _system_warnings = _system_operation(adapter, ())
    heap: object | None = None
    heap_warnings: list[str] = []
    if not no_heap:
        heap, heap_warnings = _heap_operation(adapter, ())
    capabilities, _capability_warnings = _capabilities_operation(adapter, ())
    tables: dict[str, object] | None = None
    if not no_details:
        tables = _detail_tables(adapter)
    warnings = task_warnings + object_warnings + heap_warnings
    build_hints: list[str] = []
    for payload in (tasks, capabilities):
        if isinstance(payload, dict):
            build_hints.extend(payload.get("build_hints", []))
    data = {
        "tasks": tasks,
        "objects": objects,
        "system": system,
        "heap": heap,
        "capabilities": capabilities,
        "tables": tables,
        # NOTE: general messages and version notes are not build advice.
        "build_hints": list(dict.fromkeys(build_hints)),
    }
    return data, warnings


def _probe_payload(args: Sequence[str]) -> _OperationResult:
    """The probe report, with no session needed.

    Probing reads target evidence without an active adapter so a client can
    decide which adapter to initialize.
    """
    if args:
        raise ApiError("bad_args", "probe takes no arguments")
    candidates = collect_candidates()
    warnings: list[str] = []
    if not candidates:
        warnings.append("no supported RTOS was detected on this target")
        if loaded_object_path() is None:
            warnings.append(
                "GDB has no symbol file loaded; run `file <elf>` first "
                "(`load` only writes the target memory)"
            )
    return probe_to_dict(candidates), warnings


def _probe_operation(adapter: RtosAdapter, args: Sequence[str]) -> _OperationResult:
    """Serve the same probe report once a session exists."""
    del adapter
    return _probe_payload(args)


_OPERATIONS: dict[str, _OperationHandler] = {
    "tasks": _tasks_operation,
    "objects": _objects_operation,
    "list": _objects_operation,
    "detail": _detail_operation,
    "system": _system_operation,
    "heap": _heap_operation,
    "capabilities": _capabilities_operation,
    "check": _check_operation,
    # NOTE: ``checks`` stays an alias for earlier clients; the shape is
    # unchanged, so no schema bump is owed.
    "checks": _check_operation,
    "backtrace": _backtrace_operation,
    "bt": _backtrace_operation,
    "table": _table_operation,
    "heap-dump": _heap_dump_operation,
    "probe": _probe_operation,
    "snapshot": _snapshot_operation,
}

# Operations an uninitialized session can still answer (see _dispatch).
_PRE_INIT_OPERATIONS: dict[str, _PreInitOperationHandler] = {
    "probe": _probe_payload,
    "backtrace": _pre_init_backtrace_operation,
    "bt": _pre_init_backtrace_operation,
}


def _error_response(code: str, message: str, elapsed_ms: float) -> dict[str, object]:
    return build_response(
        None,
        ok=False,
        error={"code": code, "message": message},
        gdr_version=GDR_VERSION,
        generation=current_generation(),
        elapsed_ms=elapsed_ms,
    )


def _dispatch(
    operation: str, adapter: RtosAdapter | None, args: Sequence[str]
) -> _OperationResult:
    """Resolve and run one API operation, or raise the coded error for its failure.

    Before initialization, operations outside the pre-init set return
    ``not_initialized`` so the client can initialize before retrying. An
    unknown operation returns ``unknown_verb`` after initialization.
    """
    if adapter is None:
        pre_init = _PRE_INIT_OPERATIONS.get(operation)
        if pre_init is None:
            raise ApiError("not_initialized", "run `gdr init <rtos> <version>` first")
        return pre_init(args)
    handler = _OPERATIONS.get(operation)
    if handler is None:
        available = ", ".join(sorted(_OPERATIONS))
        raise ApiError(
            "unknown_verb", f"unknown operation {operation!r}; available: {available}"
        )
    return handler(adapter, args)


def api_call(operation: str, *args: str) -> dict[str, object]:
    """Run one API operation and return its response without printing."""
    start = time.monotonic()
    adapter = active()
    try:
        data, warnings = _dispatch(operation, adapter, args)
    except (ApiError, BacktraceArgumentError) as exc:
        return _error_response(exc.code, str(exc), _elapsed_ms(start))
    except TARGET_ACCESS_ERRORS as exc:
        # NOTE: clients can retry a target read after the next stop without
        # parsing console output. The response is the only diagnostic.
        return _error_response(
            "target_unavailable", format_exception(exc), _elapsed_ms(start)
        )
    except Exception as exc:
        # NOTE: an unexpected failure is a defect, so the API boundary
        # mirrors the command guard: a debug build prints the full diagnostic
        # and honours GDR_PROPAGATE_EXCEPTION. Unlike the guard it does not
        # also print an err() one-liner, because the response carries the same
        # message and every caller already renders it.
        if is_debug():
            show_last_exception()
            if propagate_exception():
                raise
        return _error_response(
            "internal", f"{type(exc).__name__}: {exc}", _elapsed_ms(start)
        )
    rtos, rtos_version = session_meta()
    # NOTE: a plugin cannot read the `gdr init` warning when the target could
    # not confirm the adapter. Carry the session note in `warnings`.
    note = verification_note()
    session_warnings = [note, *warnings] if note is not None else list(warnings)
    return build_response(
        data,
        rtos=rtos,
        rtos_version=rtos_version,
        gdr_version=GDR_VERSION,
        warnings=session_warnings,
        generation=current_generation(),
        elapsed_ms=_elapsed_ms(start),
    )


def response_json(operation: str, *args: str) -> str:
    """Serialize one API response as compact JSON."""
    return json.dumps(api_call(operation, *args), default=str, separators=(",", ":"))


def run_api_command(args: Namespace, warn: Callable[[str], None]) -> None:
    """Run one ``gdr api`` invocation and print or write its JSON response."""
    if not args.argv:
        raise CommandError("an API subcommand is required")
    subcommand, *operands = args.argv
    document = response_json(subcommand, *operands)
    if args.out is not None:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(document)
        except OSError as exc:
            warn(f"gdr api --out {args.out}: {exc}")
            return
        info(f"gdr api {subcommand}: wrote {len(document)} bytes to {args.out}")
        return
    if not args.json:
        try:
            parsed = json.loads(document)
        except json.JSONDecodeError:
            pass
        else:
            document = json.dumps(parsed, indent=2)
    print(document)


def dump_response(path: str, operation: str, *args: str) -> int:
    """Write one JSON response to *path* and return its byte count, or -1.

    The plugin's file transport calls this through ``$gdr_dump`` instead of
    typing a console command: a convenience function's scalar result survives
    every adapter's ``evaluate`` rendering, while a command typed at the GDB
    console does not reach GDB through all of them.
    """
    payload = response_json(operation, *args)
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(payload)
    except OSError:
        return -1
    return len(payload.encode("utf-8"))


def transport_response(operation: str, *args: str) -> str:
    """One ``$gdr_json`` result: inline payload or the chunked meta frame.

    A chunked answer caches the serialized response (see
    :func:`_chunk_snapshot`) so every later frame matches the checksum
    in the metadata frame.
    """
    payload = response_json(operation, *args)
    kind, body = transport_plan(payload)
    if kind == "chunked":
        _remember_chunk_snapshot(operation, args, payload)
    return body


def chunk_response(index: int, operation: str, *args: str) -> str:
    """One ``$gdr_json_chunk`` result: frame 0 is meta, 1..total are slices.

    Frames must come from one serialized response: recomputing per frame would
    embed a new ``elapsed_ms`` each time, so the checksum could never match
    and, worse, a target that moved between two frame requests would
    reassemble into a mix of two different snapshots.
    """
    frames = chunk_payload(_chunk_snapshot(operation, args))
    if index < 0 or index >= len(frames):
        return json.dumps(
            {"error": "chunk_out_of_range", "index": index, "total": len(frames) - 1}
        )
    return frames[index]


# NOTE: the cache keeps the serialized response across DAP round trips for
# the same operation and arguments. A target stop or objfile load invalidates
# the response's generation.
_CHUNK_SNAPSHOTS: dict[tuple[str, tuple[str, ...]], tuple[int, str]] = {}
_CHUNK_SNAPSHOT_LIMIT = 8


def _remember_chunk_snapshot(operation: str, args: Sequence[str], payload: str) -> None:
    """Freeze *payload* as the frame source for a subsequent frame pull."""
    if len(_CHUNK_SNAPSHOTS) >= _CHUNK_SNAPSHOT_LIMIT:
        _CHUNK_SNAPSHOTS.clear()
    _CHUNK_SNAPSHOTS[(operation, tuple(args))] = (current_generation(), payload)


def _chunk_snapshot(operation: str, args: Sequence[str]) -> str:
    """Return the cached response or serialize a fresh one for a new pull."""
    cached = _CHUNK_SNAPSHOTS.get((operation, tuple(args)))
    if cached is not None and cached[0] == current_generation():
        return cached[1]
    payload = response_json(operation, *args)
    _remember_chunk_snapshot(operation, args, payload)
    return payload


def _elapsed_ms(start: float) -> float:
    return round((time.monotonic() - start) * 1000.0, 3)


_registered_api_functions: set[str] = set()

if gdb is not None:

    class GdrJsonFunction(gdb.Function):
        """Return a JSON response or chunk metadata as a string.

        Usage: ``p $gdr_json("tasks")``. Responses within the inline limit
        arrive intact. For larger responses, the metadata frame tells callers
        how many chunks to fetch with ``$gdr_json_chunk``.
        """

        def __init__(self) -> None:
            super().__init__("gdr_json")

        @gdb_function_guard
        def invoke(self, operation, *rest):
            args = [read_cstring(arg) or "" for arg in rest]
            return gdb.Value(transport_response(read_cstring(operation) or "", *args))

    class GdrJsonChunkFunction(gdb.Function):
        """Return chunk metadata at index 0 or a base64 slice of the JSON response.

        Usage: ``p $gdr_json_chunk(0, "tasks")`` for the meta frame, then
        ``p $gdr_json_chunk(1, ...)`` up to the meta's ``total``.
        """

        def __init__(self) -> None:
            super().__init__("gdr_json_chunk")

        @gdb_function_guard
        def invoke(self, index, operation, *rest):
            args = [read_cstring(arg) or "" for arg in rest]
            try:
                chunk_index = int(index)
            except (TypeError, ValueError):
                chunk_index = -1
            return gdb.Value(
                chunk_response(chunk_index, read_cstring(operation) or "", *args)
            )

    class GdrDumpFunction(gdb.Function):
        """Write one JSON response to a file.

        Usage: ``p $gdr_dump("/tmp/gdr-probe.json", "probe")``. Returns the
        number of bytes written, or -1 when the file could not be written: a
        scalar result is what a plugin's file transport needs, because a plugin
        that cannot carry a string through ``evaluate`` can still read a file.
        """

        def __init__(self) -> None:
            super().__init__("gdr_dump")

        @gdb_function_guard
        def invoke(self, path, operation, *rest):
            args = [read_cstring(arg) or "" for arg in rest]
            return gdb.Value(
                dump_response(
                    read_cstring(path) or "", read_cstring(operation) or "", *args
                )
            )


def register_api_functions() -> None:
    """Register the machine-readable API transport functions.

    Registration resumes after a partial failure.
    """
    if gdb is None:
        raise RuntimeError("not running inside GDB")
    functions = (
        ("gdr_json", GdrJsonFunction),
        ("gdr_json_chunk", GdrJsonChunkFunction),
        ("gdr_dump", GdrDumpFunction),
    )
    for name, function_type in functions:
        if name in _registered_api_functions:
            continue
        function_type()
        _registered_api_functions.add(name)
