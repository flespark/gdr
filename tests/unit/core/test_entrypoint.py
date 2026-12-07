"""Unit tests for the GDR entry point outside a GDB process."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

import rtthread.layout as version
from core.layout import KernelLayout
from core.version import TargetVerdict
from freertos.layout import FreeRtosConfig, FreeRtosLayout
from rtthread.layout import RtConfig


def _load_entrypoint():
    """Load ``src/gdr.py`` without executing its GDB-only script entry point."""
    path = Path(__file__).resolve().parents[3] / "src" / "gdr.py"
    spec = importlib.util.spec_from_file_location("gdr_entrypoint", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _invoke(entrypoint, argument):
    entrypoint._cli().invoke(argument, entrypoint.warn)


def test_environment_options_configure_initialization(monkeypatch):
    """Non-interactive launchers configure the RTOS through environment vars."""
    monkeypatch.setenv("GDR_RTOS", "rtthread")
    monkeypatch.setenv("GDR_VERSION", "4.0.5")

    assert _load_entrypoint()._environment_options() == {
        "rtos": "rtthread",
        "version": "4.0.5",
    }


def test_setup_rtthread_skips_an_existing_initialization(monkeypatch):
    """A repeated init must not reprobe or replace the active RT-Thread layout."""
    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    version_checks: list[str] = []
    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)
    monkeypatch.setattr(
        version,
        "check_target",
        lambda value, **_kwargs: version_checks.append(value),
    )
    monkeypatch.setattr(entrypoint, "warn", warnings.append)

    entrypoint._setup_rtos("rtthread", "4.1.1")

    assert version_checks == []
    assert warnings == [
        "RT-Thread support is already initialized; restart GDB before "
        "selecting a different target or version"
    ]


def test_setup_rtthread_passes_the_parsed_version_to_layout_builder(monkeypatch):
    """The layout factory receives the selected RT-Thread compatibility profile."""
    entrypoint = _load_entrypoint()
    received: list[tuple[int, int, int]] = []
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        version,
        "check_target",
        lambda _value, **_kwargs: TargetVerdict(version=(3, 1, 3)),
    )
    monkeypatch.setattr(entrypoint, "info", lambda _message: None)
    monkeypatch.setattr("rtthread.layout.detect_config", RtConfig)
    monkeypatch.setattr(
        "rtthread.layout.build_layouts",
        lambda _config, target_version: (
            received.append(target_version) or KernelLayout()
        ),
    )
    monkeypatch.setattr("core.commands.register_functions", lambda: None)
    monkeypatch.setattr("core.api.register_api_functions", lambda: None)
    monkeypatch.setattr("rtthread.commands.register_commands", lambda: None)
    monkeypatch.setattr("core.adapter.register", lambda _adapter, **_kwargs: None)
    monkeypatch.setattr(entrypoint, "register_printers", lambda _layout: None)

    entrypoint._setup_rtos("rtthread", "3.1.3")

    assert received == [(3, 1, 3)]


@pytest.mark.parametrize(
    "failure_stage", ["adapter", "printers", "functions", "api_functions", "commands"]
)
def test_setup_rtthread_commits_only_after_all_registration_steps(
    monkeypatch, failure_stage
):
    """Every failed setup stage leaves the registry empty and can be retried."""
    entrypoint = _load_entrypoint()
    attempts: dict[str, int] = {}
    registrations: list[object] = []
    adapter_instance = object()

    def step(name: str):
        attempts[name] = attempts.get(name, 0) + 1
        if name == failure_stage and attempts[name] == 1:
            raise RuntimeError(f"{name} registration interrupted")

    monkeypatch.setattr("core.adapter.is_initialized", lambda: bool(registrations))
    monkeypatch.setattr(
        "core.adapter.register",
        lambda adapter, **_kwargs: registrations.append(adapter),
    )
    monkeypatch.setattr(
        version,
        "check_target",
        lambda _value, **_kwargs: TargetVerdict(version=(4, 0, 5)),
    )
    monkeypatch.setattr(entrypoint, "info", lambda _message: None)
    monkeypatch.setattr("rtthread.layout.detect_config", RtConfig)
    monkeypatch.setattr(
        "rtthread.layout.build_layouts",
        lambda _config, _version: KernelLayout(),
    )
    monkeypatch.setattr(
        "rtthread.adapter.RtThreadAdapter",
        lambda _layout, **_kwargs: step("adapter") or adapter_instance,
    )
    monkeypatch.setattr(
        entrypoint, "register_printers", lambda _layout: step("printers")
    )
    monkeypatch.setattr("core.commands.register_functions", lambda: step("functions"))
    monkeypatch.setattr(
        "core.api.register_api_functions", lambda: step("api_functions")
    )
    monkeypatch.setattr("rtthread.commands.register_commands", lambda: step("commands"))

    with pytest.raises(RuntimeError, match=f"{failure_stage} registration interrupted"):
        entrypoint._setup_rtos("rtthread", "4.0.5")

    assert registrations == []

    entrypoint._setup_rtos("rtthread", "4.0.5")

    assert registrations == [adapter_instance]


def test_setup_freertos_activates_adapter_last(monkeypatch):
    """FreeRTOS also remains inactive until all GDB registrations succeed."""
    entrypoint = _load_entrypoint()
    events: list[object] = []
    adapter_instance = object()
    layout = FreeRtosLayout(config=FreeRtosConfig(), version=(10, 3, 1))

    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        "core.adapter.register",
        lambda selected, **_kwargs: events.append(("active", selected)),
    )
    monkeypatch.setattr(
        "freertos.layout.check_target",
        lambda _value, **_kwargs: TargetVerdict(version=(10, 3, 1)),
    )
    monkeypatch.setattr("freertos.layout.detect_config", FreeRtosConfig)
    monkeypatch.setattr(
        "freertos.layout.build_layout", lambda _config, _version: layout
    )
    monkeypatch.setattr(
        "freertos.adapter.FreeRtosAdapter",
        lambda _layout: events.append("adapter") or adapter_instance,
    )
    monkeypatch.setattr(
        entrypoint, "register_printers", lambda _layout: events.append("printers")
    )
    monkeypatch.setattr(
        "core.commands.register_functions", lambda: events.append("functions")
    )
    monkeypatch.setattr(
        "core.api.register_api_functions", lambda: events.append("api_functions")
    )
    monkeypatch.setattr(
        "freertos.commands.register_commands", lambda: events.append("commands")
    )
    monkeypatch.setattr(entrypoint, "info", lambda _message: None)

    entrypoint._setup_rtos("freertos", "10.3.1")

    assert events == [
        "adapter",
        "printers",
        "functions",
        "api_functions",
        "commands",
        ("active", adapter_instance),
    ]


def test_invoke_command_guards_setup_errors(monkeypatch):
    """An unexpected ``gdr init`` failure surfaces as an error, never a traceback."""
    entrypoint = _load_entrypoint()
    from core import gdb_bridge as bridge
    from core import printers

    errors: list[str] = []

    def _broken_setup(*_args, **_kwargs):
        raise ValueError("broken layout probe")

    monkeypatch.setattr(entrypoint, "_setup_rtos", _broken_setup)
    monkeypatch.setattr(printers, "err", errors.append)
    monkeypatch.setattr(bridge, "is_debug", lambda: False)

    assert _invoke(entrypoint, "init rtthread 4.0.5") is None
    assert errors == ["invoke: ValueError: broken layout probe"]


def test_invoke_command_passes_unsupported_rtos_to_setup(monkeypatch):
    """The dispatch reaches ``_setup_rtos`` which itself reports unsupported names."""
    entrypoint = _load_entrypoint()
    received: list[list[str]] = []

    def _record(rtos: str, version: str, **_kwargs):
        received.append([rtos, version])

    monkeypatch.setattr(entrypoint, "_setup_rtos", _record)
    _invoke(entrypoint, "init rtthread 4.0.5")
    assert received == [["rtthread", "4.0.5"]]


def test_init_allow_unverified_reaches_the_target_check(monkeypatch):
    """The escape hatch must travel from the flag into the adapter's verdict."""
    entrypoint = _load_entrypoint()
    seen: list[dict[str, object]] = []
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda rtos, version, **kwargs: seen.append(
            {"rtos": rtos, "version": version, **kwargs}
        ),
    )

    _invoke(entrypoint, "init rtthread 4.0.5 --allow-unverified")

    assert seen == [{"rtos": "rtthread", "version": "4.0.5", "allow_unverified": True}]


def test_init_json_reports_an_unverified_registration(monkeypatch, capsys):
    """A client reads the verification state instead of parsing log lines."""
    entrypoint = _load_entrypoint()
    note = (
        "no RT-Thread symbol matched; registration was forced with --allow-unverified"
    )
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda *_args, **_kwargs: TargetVerdict(version=(4, 0, 5), note=note),
    )

    _invoke(entrypoint, "init rtthread 4.0.5 --allow-unverified --json")

    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is True
    assert document["verified"] is False
    assert document["warning"] == note


def test_init_json_reports_a_refusal_with_a_code(monkeypatch, capsys):
    """A refused registration names the reason a client can act on."""
    entrypoint = _load_entrypoint()
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda *_args, **_kwargs: TargetVerdict(
            code="no_target_evidence", message="no RT-Thread symbol matched"
        ),
    )

    _invoke(entrypoint, "init rtthread 4.0.5 --json")

    document = json.loads(capsys.readouterr().out)
    assert document["ok"] is False
    assert document["error"] == {
        "code": "no_target_evidence",
        "message": "no RT-Thread symbol matched",
    }


def test_root_help_supports_topics_and_completion(capsys):
    entrypoint = _load_entrypoint()

    _invoke(entrypoint, "help init")
    output = capsys.readouterr().out

    assert "DESCRIPTION" in output
    assert "CONFIGURATION" in output
    assert "LIMITATIONS" in output

    _invoke(entrypoint, "help")
    overview = capsys.readouterr().out
    assert "AVAILABLE COMMAND" in overview
    assert "Executable `gdr` subcommands" in overview
    assert "RTOS COMMAND TREE" in overview
    assert "run `rtt help` or `frt help`" in overview
    assert "HELP TOPIC" in overview
    assert "not an executable GDB subcommand" in overview
    assert "GUIDES" not in overview
    assert "pretty-printers" in overview

    _invoke(entrypoint, "help pretty-printers")
    printers = capsys.readouterr().out
    assert "RTOS-neutral" in printers
    assert "rtt help pretty-printers" in printers
    assert "frt help pretty-printers" in printers
    assert "SUBTOPICS" not in printers
    assert "tskTaskControlBlock" not in printers

    assert entrypoint._cli().complete("help pre", "pre") == [
        "pretty-printers",
        "pretty-printer",
    ]
    assert "init" in entrypoint._cli().complete("help ", None)
    assert "backtrace" in entrypoint._cli().complete("back", "back")
    assert entrypoint._cli().complete("backtrace --", "--") == [
        "--max-depth",
        "--json",
        "--help",
    ]

    _invoke(entrypoint, "help backtrace")
    bt_help = capsys.readouterr().out
    assert "gdr backtrace" in bt_help
    assert "--json" in bt_help


def test_a_documented_topic_is_reported_as_a_topic_not_a_command(monkeypatch, capsys):
    """A ``gdr help`` topic run as a subcommand names the way to open it."""
    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)

    _invoke(entrypoint, "pretty-printers timer")

    assert warnings == [
        "'pretty-printers' is a help topic, not a command; "
        "run 'gdr help pretty-printers'"
    ]
    assert capsys.readouterr().out == ""


def test_unknown_command_points_at_the_rtos_tree_when_an_adapter_is_active(
    monkeypatch, capsys
):
    """``gdr heap`` must not read as "not initialized" in an initialized session.

    A kernel object spelled as a ``gdr`` subcommand must point to the active
    RTOS command tree instead of printing ``gdr init`` usage, which would
    misdirect users toward a non-existent initialization failure.
    """
    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr("core.adapter.session_meta", lambda: ("freertos", "11.1.0"))

    _invoke(entrypoint, "heap -h")

    assert len(warnings) == 1
    assert "unknown command 'heap'" in warnings[0]
    assert "'freertos heap'" in warnings[0]
    assert "gdr init" not in warnings[0]
    assert capsys.readouterr().out == ""


def test_unknown_command_before_init_says_to_initialize_first(monkeypatch, capsys):
    """With no adapter registered the message says how to get one."""
    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr("core.adapter.session_meta", lambda: (None, None))

    _invoke(entrypoint, "heap")

    assert len(warnings) == 1
    assert "unknown command 'heap'" in warnings[0]
    assert "gdr init <rtos> <version>" in warnings[0]
    assert "<rtos> heap" in warnings[0]
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("quote", ['"', "'"])
def test_api_command_writes_a_json_file(monkeypatch, tmp_path, quote):
    """``gdr api --out`` writes the response a plugin reads back."""
    import json

    entrypoint = _load_entrypoint()
    notes: list[str] = []
    monkeypatch.setattr("core.cli.info", notes.append)
    monkeypatch.setattr(
        "core.api.response_json",
        lambda _operation, *_args: '{"ok":true,"operation":"tasks"}',
    )
    out = tmp_path / "task list.json"

    _invoke(entrypoint, f"api tasks --out {quote}{out}{quote}")

    assert json.loads(out.read_text(encoding="utf-8"))["ok"] is True
    assert notes and "wrote" in notes[0]


def test_init_json_reports_a_failed_setup(monkeypatch, capsys):
    """``gdr init --json`` is one structured line, not log scraping."""
    entrypoint = _load_entrypoint()
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda *_args, **_kwargs: TargetVerdict(
            code="no_target_evidence", message="no RT-Thread symbol matched"
        ),
    )
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)

    _invoke(entrypoint, "init rtthread 4.0.5 --json")

    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False
    assert result["rtos"] == "rtthread"
    assert result["error"]["code"] == "no_target_evidence"


def test_init_force_resets_before_replacing(monkeypatch):
    """``--force`` drops the active adapter instead of refusing."""
    entrypoint = _load_entrypoint()
    calls: list[str] = []
    monkeypatch.setattr(entrypoint, "_reset_command", lambda: calls.append("reset"))
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda _rtos, _version, **_kwargs: calls.append("setup"),
    )
    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)

    _invoke(entrypoint, "init freertos 10.3.1 --force")

    assert calls == ["reset", "setup"]


def test_format_rtthread_config_lists_valued_options_and_toggles():
    """The init banner names valued configs plus enable/disable toggles."""
    entrypoint = _load_entrypoint()
    cfg = RtConfig(
        smp=True,
        cpu_count=2,
        heap_type="small_mem",
        using_semaphore=True,
        using_mutex=True,
        using_event=False,
        using_mailbox=True,
        using_messagequeue=True,
        using_mempool=False,
        using_soft_timer=True,
        using_memtrace=False,
    )

    assert entrypoint._format_rtthread_config(cfg) == (
        "config: smp: enable, cores: 2, heap: small_mem, semaphore: enable, "
        "mutex: enable, event: disable, mailbox: enable, messagequeue: enable, "
        "mempool: disable, timer-soft: enable, memtrace: disable"
    )


def test_format_rtthread_config_omits_cores_on_single_core():
    """Core counts ride the SMP entry and stay out of UP banners."""
    entrypoint = _load_entrypoint()

    assert "cores" not in entrypoint._format_rtthread_config(RtConfig())
    assert "smp" not in entrypoint._format_rtthread_config(RtConfig())


def test_format_freertos_config_aligns_with_rtthread():
    """Same k/v shape; tick width and notification counts stay out."""
    entrypoint = _load_entrypoint()
    cfg = FreeRtosConfig(
        smp=True,
        number_of_cores=2,
        tick_bits=16,
        notification_count=8,
        heap_kind=4,
        heap_protector=True,
        timers=True,
        event_groups=True,
        stream_buffers=False,
        queue_support=True,
        queue_registry=True,
        queue_registry_size=9,
        queue_sets=False,
        trace_facility=True,
        mpu_object_pool=False,
    )

    assert entrypoint._format_freertos_config(cfg) == (
        "config: smp: enable, cores: 2, heap: heap_4+protector, timers: enable, "
        "event-groups: enable, stream-buffers: disable, queues: enable, "
        "queue-sets: disable, trace: enable, mpu: disable, "
        "queue-registry: enable (size 9)"
    )


def test_format_freertos_config_omits_smp_and_names_unknown_heap():
    """Single-core builds skip placement; a symbol-less heap is unknown."""
    entrypoint = _load_entrypoint()
    banner = entrypoint._format_freertos_config(FreeRtosConfig())

    assert "smp" not in banner
    assert "cores" not in banner
    assert "tick" not in banner
    assert "heap: unknown" in banner


def test_stop_hook_and_reset_cover_the_watch_set():
    """Watch printing rides the guarded stop hook; reset drops the set.

    The event loop only exists inside GDB, so the wiring is asserted on the
    module source -- the only artifact that exists in both worlds.
    """
    entrypoint_file = _load_entrypoint().__file__
    assert entrypoint_file is not None
    source = Path(entrypoint_file).read_text()
    assert "render_watches()" in source
    assert "clear_watches()" in source


def test_probe_command_renders_the_evidence_table(monkeypatch):
    """The human view lists each candidate's evidence and what resolved."""
    entrypoint = _load_entrypoint()
    tables: list[tuple[list[list[str]], list[str]]] = []
    notes: list[str] = []
    monkeypatch.setattr(entrypoint, "info", notes.append)
    monkeypatch.setattr(entrypoint, "warn", notes.append)
    monkeypatch.setattr(
        entrypoint,
        "print_table",
        lambda rows, headers, **_kwargs: tables.append((rows, headers)),
    )
    monkeypatch.setattr(
        "core.api.api_call",
        lambda _operation, *_args: {
            "ok": True,
            "data": {
                "candidates": [
                    {
                        "rtos": "rtthread",
                        "version": "4.0.5",
                        "confidence": "exact",
                        "evidence": ["symbol: rt_thread_self"],
                        "detail": "",
                    }
                ],
                "resolved": {"rtos": "rtthread", "version": "4.0.5"},
            },
        },
    )

    _invoke(entrypoint, "probe")

    assert tables == [
        (
            [["rtthread", "4.0.5", "exact", "symbol: rt_thread_self"]],
            ["RTOS", "Version", "Confidence", "Evidence"],
        )
    ]
    assert any("resolved: rtthread 4.0.5" in note for note in notes)


def test_probe_command_json_is_the_api_response(monkeypatch):
    """``--json`` is the same payload a client gets from the operation."""
    entrypoint = _load_entrypoint()
    written: list[dict] = []
    response = {"schema_version": 1, "ok": True, "data": {"candidates": []}}
    monkeypatch.setattr(entrypoint, "_write_json", written.append)
    monkeypatch.setattr(entrypoint, "info", lambda _message: None)
    monkeypatch.setattr("core.api.api_call", lambda _operation, *_args: response)

    _invoke(entrypoint, "probe --json")

    assert written == [response]

    warnings: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    _invoke(entrypoint, "probe surprise")
    assert warnings == ["usage: gdr probe [--json]: unrecognized arguments: surprise"]


def test_resolve_auto_accepts_only_one_exact_candidate(monkeypatch):
    """``auto`` is not a guess: a range or an ambiguity must reach the user."""
    from core.version import ProbeCandidate

    entrypoint = _load_entrypoint()
    cases = {
        "exact": [ProbeCandidate("rtthread", "exact", version="4.0.5")],
        "range": [ProbeCandidate("rtthread", "range")],
        "undetected": [ProbeCandidate("rtthread", "undetected")],
        "ambiguous": [
            ProbeCandidate("rtthread", "exact", version="4.0.5"),
            ProbeCandidate("rtthread", "exact", version="4.1.1"),
        ],
        "other-adapter": [ProbeCandidate("freertos", "exact", version="10.3.1")],
    }
    for name, candidates in cases.items():
        monkeypatch.setattr("core.version.collect_candidates", lambda c=candidates: c)
        resolved = entrypoint._resolve_auto("rtt")
        expected = "4.0.5" if name == "exact" else None
        assert resolved == expected, name


def test_init_auto_resolves_or_reports_a_structured_failure(monkeypatch):
    """``gdr init <rtos> auto`` either initializes or explains itself."""
    entrypoint = _load_entrypoint()
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(entrypoint, "info", lambda _message: None)
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(entrypoint, "_resolve_auto", lambda _rtos: "4.0.5")
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda rtos, version, **_kwargs: calls.append((rtos, version)),
    )

    _invoke(entrypoint, "init rtthread auto")

    assert calls == [("rtthread", "4.0.5")]

    monkeypatch.setattr(entrypoint, "_resolve_auto", lambda _rtos: None)
    warnings: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    _invoke(entrypoint, "init rtthread auto")

    assert calls == [("rtthread", "4.0.5")]
    assert any("cannot resolve" in note for note in warnings)


def test_reset_command_clears_the_semantic_session(monkeypatch):
    """Reset unhooks printers, clears caches, then drops the session.

    Printer unregistration matters for a cross-RTOS re-init: the layout-derived
    lookup is registered once per session, so a stale one would fold new-RTOS
    objects through the previous adapter's layout.
    """
    entrypoint = _load_entrypoint()
    notes: list[str] = []
    resets: list[str] = []

    class _Adapter:
        def reset(self):
            resets.append("adapter")

    monkeypatch.setattr(entrypoint, "info", notes.append)
    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)
    monkeypatch.setattr("core.adapter.active", lambda: _Adapter())
    monkeypatch.setattr("core.adapter.reset", lambda: resets.append("session"))
    monkeypatch.setattr(
        "core.printers.unregister_printers", lambda: resets.append("printers")
    )
    monkeypatch.setattr("core.gdb_bridge.reset_target_caches", lambda: None)
    monkeypatch.setattr("core.adapter.next_generation", lambda: 1)

    entrypoint._reset_command()

    assert resets == ["adapter", "printers", "session"]
    assert notes and "reset" in notes[0]


def test_gdr_backtrace_command_supports_text_json_and_arg_guards(monkeypatch, capsys):
    """``gdr backtrace`` dispatches adaptive unwinding in text and JSON forms."""
    import json
    import sys
    from types import SimpleNamespace

    from core.adapter import BacktraceFrame, BacktraceReport

    entrypoint = _load_entrypoint()
    report = BacktraceReport(
        task="<current>",
        address=0,
        architecture="riscv64",
        abi="lp64",
        method="cfi",
        source="current",
        complete=True,
        stop_reason="task-exit",
        truncated=False,
        max_depth=6,
        bounds="recorded",
        frames=[BacktraceFrame(0, 0x80000100, "seed", "main+0")],
    )
    depths: list[int] = []
    warnings: list[str] = []
    fake_gdb = SimpleNamespace(
        STDERR=2,
        write=lambda text, _stream=None: sys.stdout.write(text),
    )
    monkeypatch.setattr("core.printers.gdb", fake_gdb)
    monkeypatch.setattr("core.printers.terminal_width", lambda: 120)
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr(
        "core.backtrace.unwind_gdb.live_backtrace",
        lambda max_depth=32: depths.append(max_depth) or report,
    )

    _invoke(entrypoint, "backtrace --max-depth 6")
    text = capsys.readouterr().out
    assert depths == [6] and "main+0" in text and "riscv64" in text

    _invoke(entrypoint, "backtrace --json --max-depth=6")
    raw_json = capsys.readouterr().out.strip()
    payload = json.loads(raw_json)
    assert payload["ok"] is True
    assert payload["data"]["frames"][0]["symbol"] == "main+0"
    assert depths == [6, 6]

    _invoke(entrypoint, "backtrace worker1")
    assert warnings == [
        "usage: gdr backtrace [--max-depth N] [--json]: unrecognized arguments: worker1"
    ]


def test_gdr_backtrace_refused_when_rtos_adapter_is_active(monkeypatch, capsys):
    """``gdr bt`` refuses RTOS sessions and directs the user to ``<rtos> bt``."""
    import json
    import sys
    from types import SimpleNamespace
    from typing import Any, cast

    import core.adapter as adapter_api

    entrypoint = _load_entrypoint()
    adapter_api.reset()
    warnings: list[str] = []
    fake_gdb = SimpleNamespace(
        STDERR=2,
        write=lambda text, _stream=None: sys.stdout.write(text),
    )
    monkeypatch.setattr("core.printers.gdb", fake_gdb)
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr(
        "core.backtrace.unwind_gdb.live_backtrace",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("live_backtrace must not run when an RTOS adapter is active")
        ),
    )

    try:
        adapter_api.register(
            cast(Any, SimpleNamespace()), rtos="freertos", version="11.1.0"
        )
        _invoke(entrypoint, "bt")
        assert warnings == [
            "`gdr bt` is for bare-metal targets only; use `frt bt` in RTOS sessions"
        ]
        _invoke(entrypoint, "bt --json")
        payload = json.loads(capsys.readouterr().out.strip())
        assert payload["ok"] is False
        assert payload["error"]["code"] == "bare_metal_only"
        assert "`frt bt`" in payload["error"]["message"]

        adapter_api.reset()
        warnings.clear()
        adapter_api.register(
            cast(Any, SimpleNamespace()), rtos="rtthread", version="4.0.5"
        )
        _invoke(entrypoint, "backtrace")
        assert warnings == [
            "`gdr bt` is for bare-metal targets only; use `rtt bt` in RTOS sessions"
        ]
    finally:
        adapter_api.reset()


def test_rejected_init_force_and_reset_do_not_dispatch(monkeypatch, capsys):
    entrypoint = _load_entrypoint()
    warnings = []
    calls = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr(entrypoint, "_reset_command", lambda: calls.append("reset"))
    monkeypatch.setattr(
        entrypoint, "_setup_rtos", lambda *_args, **_kw: calls.append("init")
    )
    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)

    _invoke(entrypoint, "init rtthread 4.0.5 --force --bad-option")
    _invoke(entrypoint, "reset surplus")
    _invoke(entrypoint, "reset --help")
    assert calls == []
    assert "usage: gdr init" in warnings[0] and "--bad-option" in warnings[0]
    assert "usage: gdr reset" in warnings[1] and "surplus" in warnings[1]
    assert "Clear the active GDR session" in capsys.readouterr().out


def test_api_transport_keeps_operation_argument_order(monkeypatch, capsys):
    entrypoint = _load_entrypoint()
    calls = []

    def response(*argv):
        calls.append(argv)
        return '{"ok":false,"error":{"code":"bad_args"}}'

    monkeypatch.setattr("core.api.response_json", response)
    _invoke(entrypoint, 'api --json backtrace "Tmr  Svc" --max-depth 6 --unknown')
    assert calls == [("backtrace", "Tmr  Svc", "--max-depth", "6", "--unknown")]
    assert capsys.readouterr().out == '{"ok":false,"error":{"code":"bad_args"}}\n'
    _invoke(entrypoint, "api backtrace --json=operation --out=untouched --other")
    assert calls[-1] == ("backtrace", "--json=operation", "--out=untouched", "--other")
    assert capsys.readouterr().out.startswith('{\n  "ok": false')


def test_entrypoint_prepends_its_own_directory_to_sys_path(monkeypatch):
    """GDB does not add the script directory, so the entry point adds it first."""
    import sys

    root = str(Path(__file__).resolve().parents[3] / "src")
    monkeypatch.setattr(sys, "path", [entry for entry in sys.path if entry != root])

    _load_entrypoint()

    assert sys.path[0] == root


def test_init_refusal_reports_an_active_session_in_text_and_json(monkeypatch, capsys):
    """A second init explains itself instead of replacing the live adapter."""
    from core.constants import GDR_API_SCHEMA_VERSION

    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    setups: list[str] = []
    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)
    monkeypatch.setattr(
        entrypoint, "_setup_rtos", lambda *_args, **_kwargs: setups.append("setup")
    )
    monkeypatch.setattr(entrypoint, "warn", warnings.append)

    _invoke(entrypoint, "init rtthread 4.0.5")

    message = "an RTOS adapter is already initialized; add --force to replace it"
    assert warnings == [message]
    assert setups == []

    _invoke(entrypoint, "init rtthread 4.0.5 --json")

    assert json.loads(capsys.readouterr().out) == {
        "schema_version": GDR_API_SCHEMA_VERSION,
        "ok": False,
        "rtos": "rtthread",
        "version": "4.0.5",
        "error": {"code": "already_initialized", "message": message},
    }
    assert setups == []


def test_write_json_prefers_gdb_write_inside_a_session(monkeypatch, capsys):
    """GDB's own stream renders the document; stdout is only the fallback."""
    from types import SimpleNamespace

    entrypoint = _load_entrypoint()
    written: list[str] = []

    monkeypatch.setattr(entrypoint, "gdb", SimpleNamespace(write=written.append))
    entrypoint._write_json({"ok": True, "rtos": "rtthread"})

    assert written == ['{"ok":true,"rtos":"rtthread"}\n']
    assert capsys.readouterr().out == ""


def test_probe_command_reports_warnings_and_unresolved_evidence(monkeypatch):
    """Warnings ride above the table and an ambiguous probe says so."""
    from types import SimpleNamespace

    entrypoint = _load_entrypoint()
    notes: list[str] = []
    tables: list[list[list[str]]] = []
    monkeypatch.setattr(entrypoint, "info", notes.append)
    monkeypatch.setattr(entrypoint, "warn", notes.append)
    monkeypatch.setattr(
        entrypoint,
        "print_table",
        lambda rows, _headers, **_kwargs: tables.append(rows),
    )
    monkeypatch.setattr(
        "core.api.api_call",
        lambda _operation, *_args: {
            "ok": True,
            "warnings": ["adapter probing was skipped"],
            "data": {
                "candidates": [
                    {
                        "rtos": "rtthread",
                        "version": None,
                        "confidence": "range",
                        "evidence": ["symbol: rt_thread_self"],
                        "detail": "two versions share this symbol",
                    }
                ]
            },
        },
    )

    _invoke(entrypoint, "probe")

    assert tables == [[["rtthread", "N/A", "range", "symbol: rt_thread_self"]]]
    assert notes == [
        "adapter probing was skipped",
        "no unambiguous version; choose the RTOS and version manually",
        "rtthread: two versions share this symbol",
    ]
    assert SimpleNamespace is not None

    tables.clear()
    notes.clear()
    monkeypatch.setattr(
        "core.api.api_call", lambda _operation, *_args: {"ok": True, "data": {}}
    )

    _invoke(entrypoint, "probe")

    assert tables == [] and notes == []


def test_registration_helpers_register_probes_and_transport_functions(monkeypatch):
    """``gdr probe`` works before init because its channels register on load."""
    entrypoint = _load_entrypoint()
    probes: list[Any] = []
    registrations: list[str] = []
    monkeypatch.setattr("core.version.register_probe", probes.append)
    monkeypatch.setattr(
        "core.api.register_api_functions", lambda: registrations.append("api")
    )

    entrypoint._register_probes()
    entrypoint._register_transport_functions()

    assert [(probe.__module__, probe.__name__) for probe in probes] == [
        ("rtthread.layout", "probe"),
        ("freertos.layout", "probe"),
    ]
    assert registrations == ["api"]


def test_reset_without_a_session_only_warns(monkeypatch):
    """``gdr reset`` is idempotent: no session means nothing to drop."""
    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    notes: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr(entrypoint, "info", notes.append)
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        "core.backtrace.unwind_gdb.reset_boot_metadata_cache", lambda: None
    )

    entrypoint._reset_command()

    assert warnings == ["no active RTOS adapter to reset"]
    assert notes == []


def test_reset_tolerates_an_adapter_without_a_cache_hook(monkeypatch):
    """An adapter that keeps no caches still resets the session."""
    from types import SimpleNamespace

    entrypoint = _load_entrypoint()
    notes: list[str] = []
    steps: list[str] = []
    monkeypatch.setattr(entrypoint, "info", notes.append)
    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)
    monkeypatch.setattr("core.adapter.active", lambda: SimpleNamespace())
    monkeypatch.setattr("core.adapter.reset", lambda: steps.append("session"))
    monkeypatch.setattr("core.adapter.next_generation", lambda: 1)
    monkeypatch.setattr("core.printers.unregister_printers", lambda: None)
    monkeypatch.setattr("core.commands.clear", lambda: None)
    monkeypatch.setattr(
        "core.backtrace.unwind_gdb.reset_boot_metadata_cache", lambda: None
    )
    monkeypatch.setattr("core.gdb_bridge.reset_target_caches", lambda: None)
    monkeypatch.setattr("core.gdb_macros.reset_macro_cache", lambda: None)
    monkeypatch.setattr("core.source_paths.reset_source_caches", lambda: None)

    entrypoint._reset_command()

    assert steps == ["session"]
    assert notes == [
        "GDR session reset; run `gdr init <rtos> <version>` to re-initialize"
    ]


def test_session_event_hooks_clear_caches_and_bump_the_generation(monkeypatch):
    """Stop and objfile events invalidate caches without touching the target."""
    from types import SimpleNamespace

    entrypoint = _load_entrypoint()
    connected: dict[str, object] = {}
    steps: list[str] = []
    resets: list[str] = []

    class _Adapter:
        def reset(self) -> None:
            resets.append("adapter")

    active_adapters: list[object | None] = [_Adapter()]

    def connect(name: str):
        return lambda handler: connected.setdefault(name, handler)

    events = SimpleNamespace(
        stop=SimpleNamespace(connect=connect("stop")),
        new_objfile=SimpleNamespace(connect=connect("new_objfile")),
    )
    monkeypatch.setattr(entrypoint, "gdb", SimpleNamespace(events=events))
    monkeypatch.setattr(entrypoint, "_EVENTS_REGISTERED", False)
    monkeypatch.setattr(
        entrypoint, "_reset_session_caches", lambda: steps.append("caches")
    )
    monkeypatch.setattr(
        "core.adapter.next_generation", lambda: steps.append("generation")
    )
    monkeypatch.setattr("core.commands.render_watches", lambda: steps.append("watches"))
    monkeypatch.setattr(
        "core.backtrace.unwind_gdb.reset_boot_metadata_cache",
        lambda: steps.append("boot"),
    )
    monkeypatch.setattr("core.adapter.active", lambda: active_adapters[0])

    entrypoint._register_session_events()

    assert entrypoint._EVENTS_REGISTERED is True
    assert sorted(connected) == ["new_objfile", "stop"]

    stop = connected["stop"]
    new_objfile = connected["new_objfile"]
    assert callable(stop) and callable(new_objfile)

    stop()
    new_objfile()
    assert steps == ["generation", "watches", "generation", "caches", "boot"]
    assert resets == ["adapter"]

    active_adapters[0] = None
    new_objfile()
    assert resets == ["adapter"]
    assert steps[-3:] == ["generation", "caches", "boot"]

    entrypoint._register_session_events()
    assert steps[-3:] == ["generation", "caches", "boot"]


def test_initialize_requires_a_gdb_interpreter(monkeypatch, capsys):
    """Sourcing the file outside GDB fails loudly instead of half-registering."""
    entrypoint = _load_entrypoint()
    monkeypatch.setattr(entrypoint, "gdb", None)

    with pytest.raises(SystemExit) as excinfo:
        entrypoint.initialize()

    assert excinfo.value.code == 1
    assert capsys.readouterr().err == "GDR must be sourced inside GDB.\n"


def test_initialize_registers_the_tree_and_never_guesses_an_adapter(
    monkeypatch, capsys
):
    """The bootstrap tree, probes and transport functions register before init."""
    from types import SimpleNamespace

    entrypoint = _load_entrypoint()
    steps: list[str] = []
    notes: list[str] = []
    monkeypatch.setattr(entrypoint, "info", notes.append)
    monkeypatch.setattr(entrypoint, "warn", notes.append)
    monkeypatch.setattr(entrypoint, "gdb", SimpleNamespace())
    monkeypatch.setattr(
        entrypoint,
        "_cli",
        lambda: SimpleNamespace(
            invoke=lambda *_args, **_kwargs: None,
            complete=lambda *_args: [],
        ),
    )
    monkeypatch.setattr(
        entrypoint, "configure_non_tty_width", lambda: steps.append("width")
    )
    monkeypatch.setattr(
        entrypoint, "register_gdb_command", lambda *_args: steps.append("command")
    )
    monkeypatch.setattr(entrypoint, "_register_probes", lambda: steps.append("probes"))
    monkeypatch.setattr(
        entrypoint, "_register_transport_functions", lambda: steps.append("transport")
    )
    monkeypatch.setattr(
        entrypoint, "_register_session_events", lambda: steps.append("events")
    )
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda rtos, version: steps.append(f"setup:{rtos}:{version}"),
    )
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(entrypoint, "_environment_options", dict)

    entrypoint.initialize()

    assert steps == ["width", "command", "probes", "transport", "events"]
    assert notes == [
        "GDR loaded. Run `gdr init <rtos> <version>` to initialise support."
    ]

    monkeypatch.setattr(entrypoint, "_environment_options", lambda: {"rtos": "rtt"})
    entrypoint.initialize()

    assert notes[-1] == (
        "GDR_RTOS and GDR_VERSION are both required for automatic initialisation"
    )
    assert "gdr init" in capsys.readouterr().out

    monkeypatch.setattr(
        entrypoint,
        "_environment_options",
        lambda: {"rtos": "rtt", "version": "4.0.5"},
    )
    entrypoint.initialize()

    assert steps[-1] == "setup:rtt:4.0.5"
    assert notes[-1] == (
        "GDR loaded without an active adapter; run `gdr init <rtos> <version>`."
    )

    monkeypatch.setattr("core.adapter.is_initialized", lambda: True)
    notes.clear()
    entrypoint.initialize()

    assert notes == []


def test_environment_options_accept_a_partial_configuration(monkeypatch):
    """Each variable stands alone; a missing one simply contributes nothing."""
    entrypoint = _load_entrypoint()
    monkeypatch.delenv("GDR_RTOS", raising=False)
    monkeypatch.delenv("GDR_VERSION", raising=False)

    assert entrypoint._environment_options() == {}

    monkeypatch.setenv("GDR_RTOS", "rtthread")

    assert entrypoint._environment_options() == {"rtos": "rtthread"}

    monkeypatch.delenv("GDR_RTOS")
    monkeypatch.setenv("GDR_VERSION", "4.0.5")

    assert entrypoint._environment_options() == {"version": "4.0.5"}


def test_init_auto_json_mode_stays_silent_about_the_resolution(monkeypatch, capsys):
    """``--json`` emits one document, not a log line about the resolution."""
    entrypoint = _load_entrypoint()
    setups: list[tuple[str, str]] = []
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(entrypoint, "_resolve_auto", lambda _rtos: "4.0.5")
    monkeypatch.setattr(
        entrypoint,
        "_setup_rtos",
        lambda rtos, version, **_kwargs: (
            setups.append((rtos, version)) or TargetVerdict(version=(4, 0, 5))
        ),
    )

    _invoke(entrypoint, "init rtthread auto --json")

    assert setups == [("rtthread", "4.0.5")]
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_setup_reports_an_unsupported_rtos_name(monkeypatch):
    """An unknown adapter name names the supported pair instead of importing."""
    entrypoint = _load_entrypoint()
    warnings: list[str] = []
    monkeypatch.setattr(entrypoint, "warn", warnings.append)
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)

    verdict = entrypoint._setup_rtos("zephyr", "3.5.0")

    assert warnings == [
        "unsupported RTOS: 'zephyr'",
        "currently supported: rtthread, freertos",
    ]
    assert verdict.code == "unsupported_rtos"
    assert verdict.message == (
        "unsupported RTOS: 'zephyr'; currently supported: rtthread, freertos"
    )


def test_setup_stops_when_the_target_check_finds_no_version(monkeypatch):
    """A verdict without a version is the refusal: nothing is registered."""
    entrypoint = _load_entrypoint()
    infos: list[str] = []
    monkeypatch.setattr(entrypoint, "info", infos.append)
    monkeypatch.setattr("core.adapter.is_initialized", lambda: False)
    monkeypatch.setattr(
        "rtthread.layout.check_target",
        lambda _value, **_kwargs: TargetVerdict(
            code="no_target_evidence", message="no RT-Thread symbol matched"
        ),
    )

    verdict = entrypoint._setup_rtos("rtthread", "4.0.5")

    assert verdict.code == "no_target_evidence"
    assert infos == []


def test_rtthread_banner_names_smp_without_a_core_count():
    """A single-core SMP build has no placement count to report."""
    entrypoint = _load_entrypoint()

    banner = entrypoint._format_rtthread_config(RtConfig(smp=True, cpu_count=0))

    assert banner.startswith("config: smp: enable, heap: ")
    assert "cores" not in banner


def test_freertos_banner_omits_zero_cores_and_a_plain_heap():
    """Placement counts only appear when the kernel exposes them."""
    entrypoint = _load_entrypoint()

    banner = entrypoint._format_freertos_config(
        FreeRtosConfig(smp=True, number_of_cores=0, heap_kind=4)
    )

    assert banner.startswith("config: smp: enable, heap: heap_4, timers: ")
    assert "cores" not in banner
    assert "protector" not in banner
