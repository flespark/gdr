"""RTOS-neutral semantic adapter contract and active session registry."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Protocol

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from . import presentation

_active: RtosAdapter | None = None
_active_rtos: str | None = None
_active_version: str | None = None
_active_verification_note: str | None = None


def register(
    adapter: RtosAdapter,
    *,
    rtos: str | None = None,
    version: str | None = None,
    verification_note: str | None = None,
) -> None:
    """Register one session adapter and reject replacement by another.

    Args:
        adapter: The initialized semantic adapter.
        rtos / version: Session identity reported on successful JSON responses
            for clients that cannot read the init output. ``gdr reset`` clears both.
        verification_note: Why the target could not confirm this adapter.
            Successful API responses include the session note in ``warnings``.
            ``None`` means the target confirmed the request.
    """
    global _active, _active_rtos, _active_version, _active_verification_note
    if _active is None:
        _active = adapter
        _active_rtos = rtos
        _active_version = version
        _active_verification_note = verification_note
    elif _active is not adapter:
        raise RuntimeError("an RTOS adapter is already initialized")


def active() -> RtosAdapter | None:
    return _active


def session_meta() -> tuple[str | None, str | None]:
    """The ``(rtos, version)`` identity registered at init time."""
    return _active_rtos, _active_version


def verification_note() -> str | None:
    """Why the target could not confirm the registered adapter, if it could not.

    ``None`` means the target's evidence agreed with the request. The API puts
    the note first in ``warnings`` on successful responses so a client can
    display the warning from initialization.
    """
    return _active_verification_note


def is_initialized() -> bool:
    return _active is not None


def reset() -> None:
    """Drop the semantic session so ``gdr init`` can select a new adapter.

    Composition-root code is responsible for also clearing adapter-owned
    caches (``RtosAdapter.reset``) and the bridge's loadable-ranges cache;
    this only resets the semantic session itself.
    """
    global _active, _active_rtos, _active_version, _active_verification_note
    _active = None
    _active_rtos = None
    _active_version = None
    _active_verification_note = None


def default_capabilities(adapter: RtosAdapter) -> presentation.Capabilities:
    """Introspect a protocol adapter into a truthful, plain capability claim.

    Adapters override :meth:`RtosAdapter.capabilities` when they want to
    describe gated columns and reason text; the default derives enumerable
    kinds from ``object_counts`` and leaves detail/columns unclaimed.
    """
    kinds = {
        kind: presentation.KindCapability(enumerable=True)
        for kind in adapter.object_counts()
    }
    return presentation.Capabilities(kinds=kinds)


class RtosAdapter(Protocol):
    """Operations required by the stable generic GDB API."""

    def find_task(self, target: str) -> gdb.Value | None: ...

    def find_object(self, kind: str, target: str) -> gdb.Value | None: ...

    def object_counts(self) -> dict[str, int]: ...

    def object_table(self, kind: str) -> presentation.ObjectTable | None: ...

    def object_detail(
        self, kind: str, target: str
    ) -> presentation.ObjectDetail | None: ...

    def iter_tasks(self) -> Iterator[gdb.Value]: ...

    def task_table(self) -> presentation.ObjectTable: ...

    def system_summary(self) -> presentation.SystemSummary: ...

    def object_summary_table(self) -> presentation.ObjectTable | None:
        """Per-kind provenance summary for the objects command, or ``None``.

        ``None`` (the default) makes the neutral renderer fall back to the
        plain Kind/Count table from :meth:`object_counts`; an adapter that
        can show where each object came from (provenance channels) returns
        its own table.
        """
        return None

    def heap_report(self) -> presentation.HeapReport | None:
        """One heap snapshot formatted for the neutral ``render_heap``.

        ``None`` means the RTOS has no heap to report; adapters without a
        heap command return it so the neutral renderer prints nothing.
        """
        return None

    def capabilities(self) -> presentation.Capabilities | None:
        """Structured capability claims, or ``None`` for introspection.

        ``None`` makes ``gdr api capabilities`` fall back to
        :func:`default_capabilities`; adapters override this to describe
        gated columns and the config macros that unlock them.
        """
        return None

    def detail_table(self, kind: str) -> presentation.ObjectTable | None:
        """Every object of one kind as a merged detail table, or ``None``.

        Rows are the objects' full detail blocks (one row each), columns the
        union of their properties, with diagnostic verdict columns grouped as
        ``diag``. ``None`` means the adapter has no detail table for the kind;
        callers fall back to :meth:`object_table`.
        """
        del kind
        return None

    def heap_map(self) -> presentation.HeapMap | None:
        """The heap's block layout for ``<rtos> heap dump``, or ``None``.

        ``None`` means the adapter has no heap to draw.
        """
        return None

    def reset(self) -> None:
        """Clear session-scoped caches (symbol scans, snapshots).

        Called by ``gdr reset`` and the ``new_objfile`` event hook when a
        reflash/reset changed the symbol set.  No-op by default.
        """
        return

    def diagnostics_report(self) -> list[presentation.CheckFinding] | None:
        """System-wide consistency findings for the ``check`` API operation.

        ``None`` means the adapter has no system-level checks; otherwise it
        returns the same conclusions its system view renders, structured so a
        plugin can badge them through the JSON API.
        """
        return None

    def check_report(
        self, scope: str, target: str | None = None
    ) -> presentation.CheckReport | None:
        """Collect findings for one scope and optional target selector.

        ``None`` means scoped checks are unsupported. Invalid scopes or
        selectors raise :class:`CheckScopeError`.
        """
        del scope, target
        return None

    def backtrace(
        self, target: str | None = None, max_depth: int = 32
    ) -> presentation.BacktraceReport | None:
        """Return one task's or the current context's bounded backtrace.

        ``target=None`` unwinds from the selected core's current stopped
        context.  ``None`` return means the adapter cannot decode this port at
        all; a task that exists but has no saved context returns a report whose
        ``stop_reason`` says why.  Implementations must never call an inferior
        function or write target memory.
        """
        del target, max_depth
        return None


_generation = 0


def next_generation() -> int:
    """Bump and return the session generation counter.

    Bumped on target stop, objfile load and session reset (see the
    ``gdr.py`` event hooks); JSON responses carry the value so a plugin can
    drop responses that raced a newer stop.
    """
    global _generation
    _generation += 1
    return _generation


def current_generation() -> int:
    """The generation counter of the current session."""
    return _generation
