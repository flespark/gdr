#!/usr/bin/env python3
"""GDR — GDB helper framework for debugging RTOS-based embedded firmware.

Usage in GDB::

    (gdb) source gdr.py
    (gdb) gdr init rtthread 4.0.5
    (gdb) rtt threads
    (gdb) p $gdr_task("main")

This entry point loads the requested RTOS adapter package, probes kernel
configuration by symbol presence, builds the layout, and registers
pretty-printers, convenience functions and the selected RTOS command tree.
No RTOS auto-detection is performed.
"""

from __future__ import annotations

import os
import sys
from argparse import Namespace
from collections.abc import Callable
from dataclasses import replace
from functools import cache, partial
from typing import NamedTuple, Protocol

# NOTE: GDB's Python interpreter does not add the script directory to
# sys.path, so `source gdr.py` from an arbitrary cwd would fail on the first
# `import core.*`. Prepend this file's directory so the project packages are
# importable without requiring PYTHONPATH or a cwd change.
_GDR_ROOT = os.path.dirname(os.path.abspath(__file__))
if _GDR_ROOT not in sys.path:
    sys.path.insert(0, _GDR_ROOT)

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

from core.adapter import RtosAdapter  # noqa: E402
from core.cli import (  # noqa: E402
    CommandParser,
    build_bootstrap_cli,
    register_gdb_command,
)
from core.gdb_bridge import info, warn  # noqa: E402
from core.help import (  # noqa: E402
    CommandHelp,
    HelpField,
    HelpTopic,
    HelpTree,
    pretty_printer_topic,
    render_terminal,
)
from core.layout import SupportsStructs  # noqa: E402
from core.printers import (  # noqa: E402
    configure_non_tty_width,
    print_table,
    register_printers,
)
from core.version import TargetVerdict, Version  # noqa: E402


def _root_help_tree() -> HelpTree:
    """Build RTOS-neutral bootstrap and reference help."""
    topics: list[HelpTopic] = [
        CommandHelp(
            "init",
            "Initialize one RTOS adapter",
            "Selects an RTOS/version, probes configuration, builds layouts and registers commands, functions and pretty-printers.",
            usage=("gdr init <rtos> <version> [--force] [--allow-unverified]",),
            fields=(
                HelpField("rtos", "rtthread/rtt or freertos/frt."),
                HelpField(
                    "version",
                    "Exact supported kernel version, or `auto` to use `gdr probe`'s \
unambiguous result.",
                ),
            ),
            tips=(
                "Use `rtt help` or `frt help` after initialization.",
                "`gdr init <rtos> <version> --force` replaces the active adapter without restarting GDB.",
                "`--allow-unverified` registers even when no RTOS symbol matched the target (a modified or stripped kernel). Successful API responses include the override in `warnings`.",
            ),
            configuration=(
                "Kernel features are probed from symbols and DWARF; the RTOS itself is never auto-detected.",
            ),
            limitations=(
                "The target ELF needs debug symbols; GDR never calls inferior functions.",
            ),
            action="init",
            category="Available command",
        ),
        CommandHelp(
            "probe",
            "Report which RTOS adapter this target matches",
            "Runs every adapter's presence probe and prints its evidence; the adapter is never selected for you.",
            usage=("gdr probe [--json]",),
            tips=(
                "`gdr init <rtos> auto` uses this evidence when exactly one version is unambiguous.",
                "A candidate without an exact version needs a manual choice; build with -g3 to export the version constants.",
            ),
            configuration=(
                "Probing reads target symbols and DWARF only; it registers nothing and drives nothing.",
            ),
            action="probe",
            category="Available command",
        ),
        CommandHelp(
            "backtrace",
            "Unwind the halted core from ELF metadata on bare-metal targets",
            "Inspects loaded ELF CPU attributes, unwind tables and live target registers for bare-metal stops (no active RTOS adapter).",
            usage=("gdr backtrace [--max-depth N] [--json]",),
            tips=(
                "Refused once an RTOS adapter is initialized; use `rtt bt` or `frt bt` in RTOS sessions.",
                "`--json` writes one JSON backtrace response.",
            ),
            configuration=(
                "Reads ELF metadata and live target registers; requires explicit stack bounds.",
            ),
            aliases=("bt",),
            action="backtrace",
            category="Available command",
        ),
        CommandHelp(
            "reset",
            "Clear the active GDR session",
            "Clears the active adapter, session caches and watches.",
            usage=("gdr reset",),
            action="reset",
            category="Available command",
        ),
        CommandHelp(
            "api",
            "Run a GDR API subcommand",
            "Prints the JSON response or writes it to a host file.",
            usage=("gdr api <subcommand> [args...] [--json] [--out <path>]",),
            action="api",
            category="Available command",
        ),
        HelpTopic(
            "rtthread",
            "Continue with the registered `rtt` command tree",
            "After RT-Thread initialization, use `rtt help <topic>` for command fields, tips, configuration and limitations.",
            usage=("rtt help", "rtt help <topic>"),
            category="RTOS command tree",
        ),
        HelpTopic(
            "freertos",
            "Continue with the registered `frt` command tree",
            "After FreeRTOS initialization, use `frt help <topic>` for command fields, tips, configuration and limitations.",
            usage=("frt help", "frt help <topic>"),
            category="RTOS command tree",
        ),
        replace(
            pretty_printer_topic(None),
            summary="Explain automatic one-line formatting of kernel structs",
            description=(
                "GDR's core pretty-printer mechanism is RTOS-neutral and uses the "
                "active adapter's layout metadata. For concrete registered types and "
                "fields, run `rtt help pretty-printers` or "
                "`frt help pretty-printers`."
            ),
            tips=(
                "After initialization, use the selected RTOS help tree for concrete printer subtopics.",
            ),
            children=(),
            category="Help topic",
        ),
    ]
    return HelpTree(
        "gdr",
        "GDR help",
        "Bootstrap and documentation entry point for GDR's help trees.",
        tuple(topics),
        category_descriptions=(
            (
                "Available command",
                "Executable `gdr` subcommands. Run one directly at the GDB prompt.",
            ),
            (
                "RTOS command tree",
                "The matching command tree is registered by `gdr init`; run `rtt help` or `frt help` to browse its commands.",
            ),
            (
                "Help topic",
                "Documentation only, not an executable GDB subcommand. Open it with `gdr help <topic>`.",
            ),
        ),
    )


def _environment_options() -> dict[str, str]:
    """Parse automatic initialisation arguments from the environment.

    ``GDR_RTOS`` and ``GDR_VERSION`` allow non-interactive launchers to source
    GDR and initialise its RTOS adapter in one step.  Interactive sessions
    use ``gdr init`` instead.

    Returns:
        Dict with keys ``"rtos"`` and ``"version"``.
    """
    args: dict[str, str] = {}

    env_rtos = os.environ.get("GDR_RTOS", "")
    env_version = os.environ.get("GDR_VERSION", "")
    if env_rtos:
        args["rtos"] = env_rtos
    if env_version:
        args["version"] = env_version

    return args


@cache
def _cli() -> CommandParser:
    from core import api
    from core.adapter import session_meta

    return build_bootstrap_cli(
        _root_help_tree(),
        init=_init_command,
        probe=_probe_command,
        backtrace=_backtrace_command,
        api=lambda args: api.run_api_command(args, warn),
        reset=lambda: _reset_command(),
        adapter_names=lambda: [*_ADAPTER_REGISTRATIONS, *_RTOS_ALIASES],
        session_rtos=lambda: session_meta()[0],
        warn=lambda message: warn(message),
    )


def _init_command(args: Namespace) -> None:
    """Initialize the explicit RTOS version and optionally emit a verdict."""
    from core.adapter import is_initialized
    from core.constants import GDR_API_SCHEMA_VERSION

    rtos, version = args.rtos.lower(), args.version
    json_mode = args.json
    if version == "auto":
        resolved = _resolve_auto(rtos)
        if resolved is None:
            _init_refusal(
                json_mode,
                rtos,
                None,
                "auto_unresolved",
                "cannot resolve `auto`: run `gdr probe` for the evidence and "
                "pass the version explicitly",
            )
            return
        version = resolved
        if not json_mode:
            info(f"resolved {rtos} version {version} from the probe")
    if is_initialized() and not args.force:
        _init_refusal(
            json_mode,
            rtos,
            version,
            "already_initialized",
            "an RTOS adapter is already initialized; add --force to replace it",
        )
        return
    if args.force and is_initialized():
        _reset_command()
    verdict = _setup_rtos(rtos, version, allow_unverified=args.allow_unverified)
    if not json_mode:
        return
    result: dict[str, object] = {
        "schema_version": GDR_API_SCHEMA_VERSION,
        "ok": verdict.accepted,
        "rtos": rtos,
        "version": version,
        "verified": verdict.accepted and verdict.note is None,
        "markers": list(verdict.markers),
    }
    if verdict.note is not None:
        result["warning"] = verdict.note
    if not verdict.accepted:
        result["error"] = {"code": verdict.code, "message": verdict.message}
    _write_json(result)


def _init_refusal(
    json_mode: bool, rtos: str, version: str | None, code: str, message: str
) -> None:
    """Report one refusal: a coded line in ``--json`` mode, else a warning.

    Both ``gdr init --json`` and the JSON response from ``$gdr_json`` use the
    same error fields.
    """
    if not json_mode:
        warn(message)
        return
    from core.constants import GDR_API_SCHEMA_VERSION

    _write_json(
        {
            "schema_version": GDR_API_SCHEMA_VERSION,
            "ok": False,
            "rtos": rtos,
            "version": version,
            "error": {"code": code, "message": message},
        }
    )


def _write_json(document: dict[str, object]) -> None:
    """Print one compact JSON document to GDB stdout."""
    import json

    if gdb is None:
        print(json.dumps(document, separators=(",", ":")))
        return
    gdb.write(json.dumps(document, separators=(",", ":")) + "\n")


def _probe_command(args: Namespace) -> None:
    """Report adapter evidence as a text table or a JSON probe response."""
    from core.api import api_call

    response = api_call("probe")
    if args.json:
        _write_json(response)
        return

    data = response.get("data")
    candidates = data.get("candidates", []) if isinstance(data, dict) else []
    warnings = response.get("warnings")
    if isinstance(warnings, list):
        for note in warnings:
            info(str(note))
    if not candidates:
        return
    rows = [
        [
            str(candidate.get("rtos", "")),
            str(candidate.get("version") or "N/A"),
            str(candidate.get("confidence", "")),
            "; ".join(str(item) for item in candidate.get("evidence", [])),
        ]
        for candidate in candidates
        if isinstance(candidate, dict)
    ]
    print_table(
        rows, ["RTOS", "Version", "Confidence", "Evidence"], elastic=("Evidence",)
    )
    resolved = data.get("resolved") if isinstance(data, dict) else None
    if isinstance(resolved, dict):
        info(
            f"resolved: {resolved.get('rtos')} {resolved.get('version')} -- "
            f"`gdr init {resolved.get('rtos')} {resolved.get('version')}`"
        )
    else:
        warn("no unambiguous version; choose the RTOS and version manually")
    for candidate in candidates:
        if isinstance(candidate, dict) and candidate.get("detail"):
            info(f"{candidate.get('rtos')}: {candidate['detail']}")


_RTOS_CLI_PREFIX = {"rtthread": "rtt", "freertos": "frt"}


def _backtrace_command(args: Namespace) -> None:
    """Inspect a bare-metal stack using the bounded live unwinder."""
    from core.adapter import is_initialized, session_meta
    from core.api import live_backtrace_response
    from core.backtrace.unwind_gdb import live_backtrace
    from core.commands import render_backtrace_report

    max_depth = args.max_depth
    if is_initialized():
        rtos, _version = session_meta()
        cmd = f"{_RTOS_CLI_PREFIX.get(rtos or '', rtos or '<rtos>')} bt"
        if args.json:
            _write_json(live_backtrace_response(rtos_command=cmd))
            return
        warn(f"`gdr bt` is for bare-metal targets only; use `{cmd}` in RTOS sessions")
        return
    if args.json:
        _write_json(live_backtrace_response(max_depth))
        return
    render_backtrace_report(live_backtrace(max_depth))


def _resolve_auto(rtos: str) -> str | None:
    """The probed version for ``gdr init <rtos> auto``, or ``None``.

    Only an unambiguous exact candidate resolves.  A range, an undetected
    version or two matching adapters must reach the user as a question, with
    the probe report carrying the evidence for their answer.
    """
    from core.version import collect_candidates

    wanted = _RTOS_ALIASES.get(rtos, rtos)
    matches = [
        candidate for candidate in collect_candidates() if candidate.rtos == wanted
    ]
    if len(matches) == 1 and matches[0].confidence == "exact" and matches[0].version:
        return matches[0].version
    return None


def _register_probes() -> None:
    """Register every adapter probe so ``gdr probe`` works before ``init``."""
    from core.version import register_probe
    from freertos.layout import probe as freertos_probe
    from rtthread.layout import probe as rtthread_probe

    register_probe(rtthread_probe)
    register_probe(freertos_probe)


def _register_transport_functions() -> None:
    """Register the data-channel functions before any adapter exists.

    ``$gdr_json`` is how a client reads the probe that decides which adapter to
    initialize, so it must exist from ``source gdr.py`` -- registering it in the
    adapter setup would leave a client unable to ask its first question.  The
    human convenience functions (which return target values and need an active
    adapter) stay in the setup path.
    """
    from core.api import register_api_functions

    register_api_functions()


def _reset_session_caches() -> None:
    """Clear image and workspace caches after a session change."""
    from core.gdb_bridge import reset_target_caches
    from core.gdb_macros import reset_macro_cache
    from core.source_paths import reset_source_caches

    reset_target_caches()
    reset_macro_cache()
    reset_source_caches()


def _reset_command() -> None:
    """Drop the active adapter and all session caches (re-init point).

    Printers are unregistered as well: ``register_printers`` keeps one
    layout-derived lookup per session, so a re-init into a different RTOS
    would otherwise fold objects through the previous adapter's layout.
    """
    from core.adapter import active, is_initialized, next_generation, reset
    from core.backtrace.unwind_gdb import reset_boot_metadata_cache
    from core.commands import clear as clear_watches
    from core.printers import unregister_printers

    reset_boot_metadata_cache()
    if not is_initialized():
        warn("no active RTOS adapter to reset")
        return
    adapter = active()
    reset_adapter = getattr(adapter, "reset", None)
    if reset_adapter is not None:
        reset_adapter()
    _reset_session_caches()
    unregister_printers()
    reset()

    clear_watches()
    next_generation()
    info("GDR session reset; run `gdr init <rtos> <version>` to re-initialize")


_EVENTS_REGISTERED = False


def _register_session_events() -> None:
    """Bump the API generation and clear caches on session-changing events.

    ``gdb.events`` handlers must never raise: they run inside GDB's event
    loop and a raise would surface as unexpected Python noise mid-session.
    """
    global _EVENTS_REGISTERED
    if _EVENTS_REGISTERED or gdb is None or not hasattr(gdb, "events"):
        return
    _EVENTS_REGISTERED = True

    def on_stop(_event: object = None) -> None:
        try:
            from core.adapter import next_generation
            from core.commands import render_watches

            next_generation()
            # NOTE: watch printing rides the same guarded hook so a second
            # connection cannot interleave handlers; render_watches never
            # raises itself, and this guard covers the import boundary too.
            render_watches()
        except Exception:  # pragma: no cover -- defensive event-loop guard
            # NOTE: an event hook that raises aborts GDB's event dispatch
            # and prints a raw traceback into the prompt; generation is a
            # cache hint, so losing one bump is preferable to that.
            return

    def on_new_objfile(_event: object = None) -> None:
        try:
            from core.adapter import active, next_generation
            from core.backtrace.unwind_gdb import reset_boot_metadata_cache

            next_generation()
            _reset_session_caches()
            reset_boot_metadata_cache()
            adapter = active()
            reset_adapter = getattr(adapter, "reset", None)
            if reset_adapter is not None:
                reset_adapter()
        except Exception:  # pragma: no cover -- defensive event-loop guard
            # NOTE: same as on_stop; a reflash must not crash the session
            # if one cache clear fails.
            return

    try:
        gdb.events.stop.connect(on_stop)
        gdb.events.new_objfile.connect(on_new_objfile)
    except Exception:  # pragma: no cover -- older GDB event API
        # NOTE: gdb.events exists from GDB 7.9; a build without it still
        # serves every command, it just cannot auto-invalidate caches.
        return


def _on_off(enabled: bool) -> str:
    """Render a probed component toggle in init banners."""
    return "enable" if enabled else "disable"


def _format_rtthread_config(cfg) -> str:
    """One-line probed RT-Thread config: valued options plus component toggles.

    Only options with debugger-visible effects are listed (SMP placement,
    heap shape, the IPC/object toggles gating commands, soft-timer class,
    MEMTRACE ownership); core counts ride the SMP entry and are omitted on
    single-core builds. Pure so unit tests can pin the format without GDB.
    """
    parts = []
    if cfg.smp:
        smp = "smp: enable"
        if cfg.cpu_count:
            smp += f", cores: {cfg.cpu_count}"
        parts.append(smp)
    parts.append(f"heap: {cfg.heap_type}")
    for name, flag in (
        ("semaphore", cfg.using_semaphore),
        ("mutex", cfg.using_mutex),
        ("event", cfg.using_event),
        ("mailbox", cfg.using_mailbox),
        ("messagequeue", cfg.using_messagequeue),
        ("mempool", cfg.using_mempool),
        ("timer-soft", cfg.using_soft_timer),
        ("memtrace", cfg.using_memtrace),
    ):
        parts.append(f"{name}: {_on_off(flag)}")
    return "config: " + ", ".join(parts)


def _format_freertos_config(cfg) -> str:
    """One-line probed FreeRTOS config, aligned with the RT-Thread banner.

    Only options with debugger-visible effects are listed (SMP placement,
    heap shape, the kind-gating toggles, registry/set/trace channels, MPU
    resolution); fine-grained DWARF mechanics such as tick width or
    notification counts stay out. Core counts ride the SMP entry and are
    omitted on single-core builds. Pure so unit tests can pin the format
    without GDB.
    """
    parts = []
    if cfg.smp:
        smp = "smp: enable"
        if cfg.number_of_cores:
            smp += f", cores: {cfg.number_of_cores}"
        parts.append(smp)
    if cfg.heap_kind is None:
        heap = "heap: unknown"
    else:
        heap = f"heap: heap_{cfg.heap_kind}"
        if cfg.heap_protector:
            heap += "+protector"
    parts.append(heap)
    for name, flag in (
        ("timers", cfg.timers),
        ("event-groups", cfg.event_groups),
        ("stream-buffers", cfg.stream_buffers),
        ("queues", cfg.queue_support),
        ("queue-sets", cfg.queue_sets),
        ("trace", cfg.trace_facility),
        ("mpu", cfg.mpu_object_pool),
    ):
        parts.append(f"{name}: {_on_off(flag)}")
    if cfg.queue_registry:
        parts.append(f"queue-registry: enable (size {cfg.queue_registry_size})")
    else:
        parts.append("queue-registry: disable")
    return "config: " + ", ".join(parts)


class _CheckTarget(Protocol):
    def __call__(self, version: str, /, *, allow_unverified: bool) -> TargetVerdict: ...


class _AdapterSetup(NamedTuple):
    check_target: _CheckTarget
    build_adapter: Callable[[Version], tuple[SupportsStructs, RtosAdapter]]
    register_commands: Callable[[], None]


class _AdapterRegistration(NamedTuple):
    name: str
    initialized_message: str
    ready_message: str
    load: Callable[[], _AdapterSetup]


def _rtthread_setup() -> _AdapterSetup:
    from rtthread.adapter import RtThreadAdapter
    from rtthread.commands import register_commands
    from rtthread.layout import build_layouts, check_target, detect_config

    def build_adapter(version: Version) -> tuple[SupportsStructs, RtosAdapter]:
        config = detect_config()
        info(f"  {_format_rtthread_config(config)}")
        layout = build_layouts(config, version)
        info(
            f"  layout: {len(layout.structs)} structs, {len(layout.list_hooks)} list hooks"
        )
        return layout, RtThreadAdapter(
            layout, heap_type=config.heap_type, version=version
        )

    return _AdapterSetup(check_target, build_adapter, register_commands)


def _freertos_setup() -> _AdapterSetup:
    from freertos.adapter import FreeRtosAdapter
    from freertos.commands import register_commands
    from freertos.layout import build_layout, check_target, detect_config

    def build_adapter(version: Version) -> tuple[SupportsStructs, RtosAdapter]:
        config = detect_config()
        info(f"  {_format_freertos_config(config)}")
        layout = build_layout(config, version)
        info(f"  layout: {len(layout.structs)} structs")
        return layout, FreeRtosAdapter(layout)

    return _AdapterSetup(check_target, build_adapter, register_commands)


_RTOS_ALIASES = {"rt-thread": "rtthread", "rtt": "rtthread", "frt": "freertos"}
_ADAPTER_REGISTRATIONS = {
    "rtthread": _AdapterRegistration(
        "RT-Thread",
        "RT-Thread support is already initialized",
        "RT-Thread support ready. Type 'rtt help' for commands.",
        _rtthread_setup,
    ),
    "freertos": _AdapterRegistration(
        "FreeRTOS",
        "an RTOS adapter is already initialized",
        "FreeRTOS support ready. Type 'freertos help' (alias: frt) for commands.",
        _freertos_setup,
    ),
}


def _setup_rtos(
    rtos: str, version: str, *, allow_unverified: bool = False
) -> TargetVerdict:
    """Activate an explicitly selected adapter after verification and registration."""
    from core.adapter import is_initialized, register
    from core.api import register_api_functions
    from core.commands import register_functions

    name = _RTOS_ALIASES.get(rtos, rtos)
    registration = _ADAPTER_REGISTRATIONS.get(name)
    if registration is None:
        supported = ", ".join(_ADAPTER_REGISTRATIONS)
        warn(f"unsupported RTOS: {rtos!r}")
        warn(f"currently supported: {supported}")
        return TargetVerdict(
            code="unsupported_rtos",
            message=f"unsupported RTOS: {rtos!r}; currently supported: {supported}",
        )
    if is_initialized():
        message = (
            f"{registration.initialized_message}; restart GDB before "
            "selecting a different target or version"
        )
        warn(message)
        return TargetVerdict(code="already_initialized", message=message)

    setup = registration.load()
    verdict = setup.check_target(version, allow_unverified=allow_unverified)
    if verdict.version is None:
        return verdict
    info(f"setting up {registration.name} v{version}...")
    layout, adapter = setup.build_adapter(verdict.version)
    register_printers(layout)
    register_functions()
    register_api_functions()
    setup.register_commands()
    register(adapter, rtos=name, version=version, verification_note=verdict.note)
    info(registration.ready_message)
    return verdict


def initialize() -> None:
    """Register GDR with GDB and apply optional environment configuration."""
    if gdb is None:
        print("GDR must be sourced inside GDB.", file=sys.stderr)
        raise SystemExit(1)

    configure_non_tty_width()
    cli = _cli()
    register_gdb_command(
        gdb,
        "gdr",
        "GDR bootstrap commands.",
        partial(cli.invoke, warn=warn),
        cli.complete,
    )
    _register_probes()
    _register_transport_functions()
    _register_session_events()
    args = _environment_options()
    rtos = args.get("rtos", "")
    version = args.get("version", "")

    if not rtos and not version:
        info("GDR loaded. Run `gdr init <rtos> <version>` to initialise support.")
        return
    if not rtos or not version:
        warn("GDR_RTOS and GDR_VERSION are both required for automatic initialisation")
        print(render_terminal(_root_help_tree()))
        return

    from core.adapter import is_initialized

    _setup_rtos(rtos, version)
    if not is_initialized():
        info("GDR loaded without an active adapter; run `gdr init <rtos> <version>`.")


# GDB sources this file as a script, so __name__ is "__main__" when loaded
# via `source gdr.py`.  When imported as a module (for testing), we skip
# auto-initialisation.
if __name__ == "__main__":
    initialize()
