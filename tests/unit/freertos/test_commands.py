"""Unit tests for the complete FreeRTOS command route table."""

from __future__ import annotations

import pytest

import freertos.adapter as adapter_module
import freertos.commands as commands
from core import commands as core_commands
from core.help import command_topics, render_terminal
from freertos.layout import (
    FreeRtosConfig,
    build_layout,
)
from freertos.navigation import DiscoveredObject


class _FakeAdapter:
    """Minimal stand-in exposing a layout for completion tests."""

    def __init__(self) -> None:
        self.layout = object()


_PUBLIC_ROUTES = {
    "tasks": ("tasks", None),
    "system": ("system", None),
    "objects": ("objects", ""),
    "heap": ("heap", None),
    "check": ("check", None),
    "queues": ("objects", "queue"),
    "semaphores": ("objects", "semaphore"),
    "mutexes": ("objects", "mutex"),
    "timers": ("objects", "timer"),
    "eventgroups": ("objects", "eventgroup"),
    "streambuffers": ("objects", "streambuffer"),
    "watch": ("watch", None),
    "unwatch": ("unwatch", None),
}


@pytest.mark.parametrize(("command", "expected"), _PUBLIC_ROUTES.items())
def test_public_commands_reach_their_semantic_renderer(command, expected, monkeypatch):
    """Every documented command reaches exactly one normalized renderer."""
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        core_commands, "render_tasks", lambda: calls.append(("tasks", None))
    )
    monkeypatch.setattr(
        core_commands, "render_system", lambda: calls.append(("system", None))
    )

    def render_objects(kind: str = ""):
        # The bare ``objects`` route reaches the neutral renderer with no
        # kind; that renderer asks the adapter for its provenance summary.
        calls.append(("objects", kind))

    monkeypatch.setattr(core_commands, "render_objects", render_objects)
    monkeypatch.setattr(
        core_commands, "render_system", lambda: calls.append(("system", None))
    )
    monkeypatch.setattr(
        core_commands, "render_heap", lambda: calls.append(("heap", None))
    )
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *_args: calls.append(("check", None))
    )
    monkeypatch.setattr(
        core_commands, "render_watch_list", lambda: calls.append(("watch", None))
    )
    # Reason: bare ``unwatch`` has no renderer to reach; it degrades to the
    # usage diagnostic, so the warn path stands in for the route here.
    monkeypatch.setattr(
        core_commands, "warn", lambda _message: calls.append(("unwatch", None))
    )

    commands._RUNTIME.invoke(command)

    assert calls == [expected]


@pytest.mark.parametrize(
    ("alias", "public_command"),
    (
        ("threads", "tasks"),
        ("sems", "semaphores"),
        ("mtxs", "mutexes"),
        ("qs", "queues"),
        ("egs", "eventgroups"),
        ("sbs", "streambuffers"),
    ),
)
def test_command_aliases_share_the_public_route(alias, public_command, monkeypatch):
    """Aliases dispatch through the same semantic route as their long form."""
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        core_commands, "render_tasks", lambda: calls.append(("tasks", None))
    )
    monkeypatch.setattr(
        core_commands,
        "render_objects",
        lambda kind="": calls.append(("objects", kind or None)),
    )

    commands._RUNTIME.invoke(alias)

    assert calls == [_PUBLIC_ROUTES[public_command]]


@pytest.mark.parametrize("argument", ("", "help", "HELP"))
def test_help_lists_every_command_and_alias(argument, capsys):
    """Help is available explicitly and for an empty command line."""
    commands._RUNTIME.invoke(argument)

    tree = commands.build_help_tree()
    output = capsys.readouterr().out
    assert output == render_terminal(tree) + "\n"
    routes = {topic.name: topic for topic in command_topics(tree)}
    assert {name for name, topic in routes.items() if topic.action != "detail"} == {
        "backtrace",
        *_PUBLIC_ROUTES,
    }
    for command, topic in routes.items():
        assert f"frt {command}" in output
        for alias in topic.aliases:
            assert alias in output
            assert f"-> frt {command}" in output
    assert "Run 'frt help <topic>'" in output


def test_help_topic_documents_fields_tips_config_and_limits(capsys):
    """Every command is a detailed topic, including list and detail forms."""
    commands._RUNTIME.invoke("help tasks")
    tasks = capsys.readouterr().out
    commands._RUNTIME.invoke("help task")
    task = capsys.readouterr().out
    commands._RUNTIME.invoke("help heap")
    heap = capsys.readouterr().out

    for output in (tasks, task, heap):
        assert "DESCRIPTION" in output
        assert "FIELDS" in output
        assert "TIPS" in output
        assert "CONFIGURATION" in output
        assert "LIMITATIONS" in output
    assert "Entry column" in tasks
    assert "owner field" in heap


def test_help_extra_args_rejected(monkeypatch):
    """``help extra`` is not a valid detail command and refers to usage."""
    warnings: list[str] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)

    commands._RUNTIME.invoke("help extra")

    assert len(warnings) == 1 and warnings[0].startswith(commands._USAGE)


def test_unknown_or_extra_arguments_refer_to_help(monkeypatch):
    """Rejected input directs users to the complete command reference."""
    warnings: list[str] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)

    commands._RUNTIME.invoke("tasks extra")
    commands._RUNTIME.invoke("unknown")
    commands._RUNTIME.invoke("pretty-printers timer")

    assert len(warnings) == 3 and all(
        note.startswith(commands._USAGE) for note in warnings
    )
    assert "frt help" in commands._USAGE


@pytest.mark.parametrize(
    ("command", "name", "expected_kind"),
    (
        ("task", "worker1", "task"),
        ("queue", "serial", "queue"),
        ("q", "serial", "queue"),
        ("semaphore", "bin", "semaphore"),
        ("sem", "bin", "semaphore"),
        ("mutex", "fw_mutex", "mutex"),
        ("mtx", "fw_mutex", "mutex"),
        ("timer", "watchdog", "timer"),
        ("eventgroup", "events", "eventgroup"),
        ("eg", "events", "eventgroup"),
        ("streambuffer", "stream", "streambuffer"),
        ("sb", "stream", "streambuffer"),
    ),
)
def test_singular_commands_route_to_object_detail(
    command, name, expected_kind, monkeypatch
):
    """``frt <object> <name>`` dispatches to the detail renderer."""
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        core_commands,
        "render_object_detail",
        lambda kind, obj_name: calls.append((kind, obj_name)),
    )

    commands._RUNTIME.invoke(f"{command} {name}")

    assert calls == [(expected_kind, name)]


def test_singular_command_without_name_refers_to_help(monkeypatch):
    """A bare singular object name without a detail argument is rejected."""
    warnings: list[str] = []
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    monkeypatch.setattr(core_commands, "render_object_detail", calls.append)

    commands._RUNTIME.invoke("task")

    assert calls == []
    assert len(warnings) == 1 and warnings[0].startswith(commands._USAGE)


def test_complete_suggests_commands_for_the_first_word():
    """The first argument completes against the command vocabulary."""
    candidates = commands._RUNTIME.complete("ta", "ta")

    assert "tasks" in candidates
    assert "task" in candidates
    assert all(candidate.startswith("ta") for candidate in candidates)


def test_complete_commands_filters_by_prefix():
    """Command completion honours the partial prefix."""
    candidates = commands._RUNTIME.complete("se", "se")

    assert "semaphores" in candidates
    assert "semaphore" in candidates
    assert all(candidate.startswith("se") for candidate in candidates)


def test_complete_singular_second_arg_walks_objects(monkeypatch):
    """The second argument of a detail command completes live task names."""
    adapter = _FakeAdapter()
    monkeypatch.setattr(commands, "FreeRtosAdapter", _FakeAdapter)
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        commands,
        "iter_task_names",
        lambda _layout: ["worker1", "worker2", "main"],
    )

    candidates = commands._RUNTIME.complete("task wor", "wor")

    assert candidates == ["worker1", "worker2"]


def test_complete_object_names_degrade_without_freertos_adapter(monkeypatch):
    """No active FreeRTOS adapter yields no object-name candidates."""
    monkeypatch.setattr(commands, "active", lambda: object())
    monkeypatch.setattr(
        commands,
        "iter_task_names",
        lambda _layout: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert commands._RUNTIME.complete("task tes", "tes") == []


def test_complete_object_names_degrade_on_traversal_failure(monkeypatch):
    """A broken traversal never raises inside GDB completion."""
    adapter = _FakeAdapter()
    monkeypatch.setattr(commands, "FreeRtosAdapter", _FakeAdapter)
    monkeypatch.setattr(commands, "active", lambda: adapter)

    def broken(_layout):
        raise RuntimeError("target unreachable")

    monkeypatch.setattr(commands, "iter_task_names", broken)

    assert commands._RUNTIME.complete("task tes", "tes") == []


def test_complete_plural_list_command_does_not_walk_objects(monkeypatch):
    """Plural list commands never trigger object-name traversal."""
    monkeypatch.setattr(
        commands,
        "active",
        lambda: (_ for _ in ()).throw(AssertionError("unused")),
    )
    monkeypatch.setattr(
        commands,
        "iter_task_names",
        lambda _layout: (_ for _ in ()).throw(AssertionError("unused")),
    )

    candidates = commands._RUNTIME.complete("sema", "sema")

    assert "semaphores" in candidates
    assert "semaphore" in candidates


def test_command_entry_guard_contains_unexpected_renderer_errors(monkeypatch):
    """A broken renderer cannot leak a Python exception out of the command edge."""
    from core import gdb_bridge as bridge
    from core import printers

    errors: list[str] = []
    monkeypatch.setattr(printers, "err", errors.append)
    monkeypatch.setattr(bridge, "is_debug", lambda: False)
    monkeypatch.setattr(
        core_commands,
        "render_tasks",
        lambda: (_ for _ in ()).throw(ValueError("corrupt task list")),
    )

    assert commands._RUNTIME.invoke("tasks") is None
    assert errors == ["invoke: ValueError: corrupt task list"]


def test_thread_detail_and_short_check_scope_aliases_route_symmetrically(monkeypatch):
    """``frt thread`` and short ``frt check`` aliases match their canonical forms."""
    detail_calls: list[tuple[str, str]] = []
    check_calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        core_commands,
        "render_object_detail",
        lambda kind, target: detail_calls.append((kind, target)),
    )
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *args: check_calls.append(args)
    )

    commands._RUNTIME.invoke("thread idle")
    for alias, target in (
        ("thread", "idle"),
        ("q", "cmd_q"),
        ("sem", "s0"),
        ("mtx", "m0"),
        ("eg", "e0"),
        ("sb", "sb0"),
    ):
        commands._RUNTIME.invoke(f"check {alias} {target}")

    assert detail_calls == [("task", "idle")]
    assert check_calls == [
        ("task", "idle"),
        ("queue", "cmd_q"),
        ("semaphore", "s0"),
        ("mutex", "m0"),
        ("eventgroup", "e0"),
        ("streambuffer", "sb0"),
    ]
    assert {"task", "thread", "timer"} <= set(
        commands._RUNTIME.complete("check t", "t")
    )
    assert {"queue", "q"} <= set(commands._RUNTIME.complete("check q", "q"))
    assert {"eventgroup", "eg"} <= set(commands._RUNTIME.complete("check e", "e"))


def test_singular_command_accepts_a_name_containing_spaces(monkeypatch):
    """The timer daemon remains reachable by its double-quoted name."""
    calls: list[tuple[str, str]] = []
    warnings: list[str] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    monkeypatch.setattr(
        core_commands,
        "render_object_detail",
        lambda kind, obj_name: calls.append((kind, obj_name)),
    )

    commands._RUNTIME.invoke('task "Tmr Svc"')

    assert calls == [("task", "Tmr Svc")]
    assert warnings == []


def test_watch_routes_cover_list_add_and_drop(monkeypatch):
    """``frt watch`` lists, adds kinds/singletons and drops them."""
    calls: list = []
    monkeypatch.setattr(
        core_commands, "render_watch_list", lambda: calls.append("list")
    )
    monkeypatch.setattr(
        core_commands,
        "add_watch",
        lambda label, kind, target: calls.append((label, kind, target)) or None,
    )
    monkeypatch.setattr(
        core_commands,
        "remove_watch",
        lambda kind, target: calls.append(("unwatch", kind, target)) or True,
    )
    monkeypatch.setattr(core_commands, "clear", lambda: calls.append("clear"))
    monkeypatch.setattr(core_commands, "info", lambda _message: None)

    commands._RUNTIME.invoke("watch")
    commands._RUNTIME.invoke("watch tasks")
    commands._RUNTIME.invoke('watch task "Tmr Svc"')
    commands._RUNTIME.invoke('unwatch task "Tmr Svc"')
    commands._RUNTIME.invoke("unwatch --all")

    assert calls == [
        "list",
        ("frt tasks", "task", None),
        ('frt task "Tmr Svc"', "task", "Tmr Svc"),
        ("unwatch", "task", "Tmr Svc"),
        "clear",
    ]


def test_watch_completion_uses_registered_groups_and_options():
    candidates = commands._RUNTIME.complete("watch ", "")
    assert "tasks" in candidates and "semaphores" in candidates and "bt" in candidates
    assert commands._RUNTIME.complete("watch bt --m", "--m") == ["--max-depth"]


def test_watch_backtrace_routes_preserve_spaces_and_max_depth(monkeypatch):
    """``frt watch backtrace`` / ``bt`` preserves multi-word task names."""
    calls: list = []
    warnings: list[str] = []
    infos: list[str] = []
    monkeypatch.setattr(
        core_commands,
        "add_watch",
        lambda label, kind, target, **kw: (
            calls.append((label, kind, target, kw.get("max_depth"))) or None
        ),
    )
    monkeypatch.setattr(
        core_commands,
        "remove_watch",
        lambda kind, target: calls.append(("unwatch", kind, target)) or True,
    )

    monkeypatch.setattr(core_commands, "warn", warnings.append)
    monkeypatch.setattr(core_commands, "info", infos.append)

    commands._RUNTIME.invoke("watch backtrace")
    commands._RUNTIME.invoke('watch bt --max-depth 8 "Tmr Svc"')
    commands._RUNTIME.invoke("watch bt --max-depth=12")
    commands._RUNTIME.invoke("unwatch backtrace")
    commands._RUNTIME.invoke('unwatch bt "Tmr Svc"')
    commands._RUNTIME.invoke("watch bt --unknown")
    commands._RUNTIME.invoke('watch bt "Tmr Svc" --max-depth abc')

    assert calls == [
        ("frt backtrace", "backtrace", None, 32),
        ('frt bt "Tmr Svc" --max-depth 8', "backtrace", "Tmr Svc", 8),
        ("frt bt --max-depth 12", "backtrace", None, 12),
        ("unwatch", "backtrace", None),
        ("unwatch", "backtrace", "Tmr Svc"),
    ]
    assert infos[:3] == [
        "watching backtrace",
        'watching bt "Tmr Svc" --max-depth 8',
        "watching bt --max-depth 12",
    ]
    usage = "usage: frt watch backtrace [target] [--max-depth N]"
    assert warnings == [
        f"{usage}: unrecognized arguments: --unknown",
        f"{usage}: argument --max-depth: invalid integer: 'abc'",
    ]


def test_plural_command_with_extra_words_still_rejected(monkeypatch):
    """Only singular detail commands consume trailing words as a name."""
    warnings: list[str] = []
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    monkeypatch.setattr(core_commands, "render_object_detail", calls.append)

    commands._RUNTIME.invoke("tasks Tmr Svc")

    assert calls == []
    assert len(warnings) == 1 and warnings[0].startswith(commands._USAGE)


def test_objects_summary_headers_and_sources(monkeypatch):
    """``frt objects`` renders Kind/Count/Sources with a channel breakdown.

    The core renderer only knows Kind/Count; the FreeRTOS summary owns the
    provenance model, so the table must carry the per-channel source counts.
    """
    from core import commands as gdr_commands
    from core.adapter import ObjectTable

    class _SummaryAdapter:
        def object_summary_table(self) -> ObjectTable:
            return ObjectTable(
                headers=["Kind", "Count", "Sources"],
                rows=[
                    ["task", "16", "scheduler=16"],
                    ["queue", "3", "symbol=3 registry=1"],
                ],
                messages=["limitation note"],
                elastic=("Sources",),
            )

    messages: list[str] = []
    captured: dict[str, object] = {"messages": messages}
    monkeypatch.setattr(commands, "FreeRtosAdapter", _SummaryAdapter)
    # The neutral renderer reads the active adapter itself.
    monkeypatch.setattr(gdr_commands, "active", lambda: _SummaryAdapter())
    # The provenance summary renders through the neutral renderer (C1), so
    # info/print_table live in core.commands.
    monkeypatch.setattr(gdr_commands, "info", messages.append)
    monkeypatch.setattr(
        gdr_commands,
        "print_table",
        lambda rows, headers, **kwargs: captured.update(
            rows=rows, headers=headers, elastic=kwargs.get("elastic", ())
        ),
    )

    gdr_commands.render_objects("")

    assert captured["headers"] == ["Kind", "Count", "Sources"]
    assert captured["rows"] == [
        ["task", "16", "scheduler=16"],
        ["queue", "3", "symbol=3 registry=1"],
    ]
    assert captured["messages"] == ["limitation note"]
    assert captured["elastic"] == ("Sources",)


def test_complete_second_arg_walks_discovered_object_names(monkeypatch):
    """Non-task detail commands complete against discovery-channel names."""
    from freertos.navigation import DiscoveredObject

    adapter = _FakeAdapter()
    monkeypatch.setattr(commands, "FreeRtosAdapter", _FakeAdapter)
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        commands,
        "discover",
        lambda _kind, _layout: [
            DiscoveredObject(
                kind="queue", address=0x1, name="gdr_queue", source="registry"
            ),
            DiscoveredObject(
                kind="queue", address=0x2, name="gdr_other", source="symbol"
            ),
        ],
    )

    candidates = commands._RUNTIME.complete("queue gdr_", "gdr_")

    assert candidates == ["gdr_other", "gdr_queue"]


# ---------------------------------------------------------------------------
# queue-family list tables
# ---------------------------------------------------------------------------


def _queue_adapter(monkeypatch, config, found, objects):
    """Build an adapter whose object_table renders *objects* row cells."""
    adapter = adapter_module.FreeRtosAdapter(build_layout(config, (10, 3, 1)))
    monkeypatch.setattr(adapter_module, "discover", lambda _kind, _layout: found)
    monkeypatch.setattr(adapter_module, "_cast_object", lambda _a, _k, _l: object())
    monkeypatch.setattr(
        adapter_module,
        "value_to_queue_object",
        lambda _value, found_obj, _layout: objects[found.index(found_obj)],
    )
    return adapter


def test_queues_table_headers_and_locks_column(monkeypatch):
    """frt queues owns its verbatim header contract and the Locks cell."""
    found = [
        DiscoveredObject(
            kind="queue", address=0x2000, name="gdr_queue", source="registry"
        ),
        DiscoveredObject(
            kind="queue", address=0x3000, name="gdr_locked", source="symbol"
        ),
    ]
    unlocked = adapter_module.FreeRtosQueueObject(
        name="gdr_queue",
        address=0x2000,
        kind="queue",
        type_code=0,
        source="registry",
        length=4,
        item_size=4,
        count=0,
        free=4,
        send_waiters=[],
        recv_waiters=["gdr_qrecv"],
        rx_lock=-1,
        tx_lock=-1,
    )
    locked = adapter_module.FreeRtosQueueObject(
        name="gdr_locked",
        address=0x3000,
        kind="queue",
        type_code=0,
        source="symbol",
        length=2,
        item_size=4,
        count=1,
        free=1,
        send_waiters=None,
        recv_waiters=None,
        rx_lock=2,
        tx_lock=5,
        set_container=0x4000,
    )
    with_sets = _queue_adapter(
        monkeypatch,
        FreeRtosConfig(queue_sets=True, trace_facility=True),
        found,
        [unlocked, locked],
    )

    table = with_sets.object_table("queue")

    assert table.headers == [
        "Name",
        "Type",
        "Items",
        "Length",
        "ItemSize",
        "Free",
        "SendWait",
        "RecvWait",
        "Locks",
        "Set",
        "Src",
        "Addr",
    ]
    assert table.elastic == ("SendWait", "RecvWait", "Name")
    rows = {row[0]: row for row in table.rows}
    assert rows["gdr_queue"][8] == "-"
    assert rows["gdr_locked"][8] == "rx=2 tx=5"
    assert rows["gdr_queue"][9] == "-"  # not a set member
    assert rows["gdr_locked"][9] == "0x00004000"
    assert rows["gdr_queue"][6] == "0"
    assert rows["gdr_queue"][7] == "1@gdr_qrecv"

    # Without queue sets the Set column is dropped entirely, not N/A-filled.
    without_sets = _queue_adapter(
        monkeypatch,
        FreeRtosConfig(trace_facility=True),
        found,
        [unlocked, locked],
    )
    no_set_table = without_sets.object_table("queue")
    assert no_set_table.headers == [
        "Name",
        "Type",
        "Items",
        "Length",
        "ItemSize",
        "Free",
        "SendWait",
        "RecvWait",
        "Locks",
        "Src",
        "Addr",
    ]


def test_semaphores_and_mutexes_table_headers(monkeypatch):
    """frt semaphores/mutexes own their verbatim header contracts."""
    sem_found = [
        DiscoveredObject(
            kind="semaphore", address=0x5000, name="gdr_semaphore", source="registry"
        )
    ]
    sem_obj = adapter_module.FreeRtosQueueObject(
        name="gdr_semaphore",
        address=0x5000,
        kind="semaphore",
        type_code=2,
        source="registry",
        length=3,
        count=0,
        recv_waiters=["gdr_semw"],
    )
    sem_table = _queue_adapter(
        monkeypatch, FreeRtosConfig(trace_facility=True), sem_found, [sem_obj]
    ).object_table("semaphore")
    assert sem_table.headers == [
        "Name",
        "Type",
        "Count",
        "Max",
        "Waiters",
        "Src",
        "Addr",
    ]
    assert sem_table.rows[0] == [
        "gdr_semaphore",
        "counting-sem",
        "0",
        "3",
        "1@gdr_semw",
        "registry",
        "0x00005000",
    ]

    mtx_found = [
        DiscoveredObject(
            kind="mutex", address=0x6000, name="gdr_mutex", source="registry"
        )
    ]
    mtx_obj = adapter_module.FreeRtosQueueObject(
        name="gdr_mutex",
        address=0x6000,
        kind="mutex",
        type_code=1,
        source="registry",
        count=0,
        holder_address=0x7000,
        holder="main",
        recursive_count=0,
        recv_waiters=["gdr_mtxw"],
    )
    mtx_table = _queue_adapter(
        monkeypatch, FreeRtosConfig(trace_facility=True), mtx_found, [mtx_obj]
    ).object_table("mutex")
    assert mtx_table.headers == [
        "Name",
        "Type",
        "Held",
        "Owner",
        "Recursive",
        "Waiters",
        "Src",
        "Addr",
    ]
    assert mtx_table.rows[0] == [
        "gdr_mutex",
        "mutex",
        "yes",
        "main",
        "0",
        "1@gdr_mtxw",
        "registry",
        "0x00006000",
    ]

    # A build without software timers still answers the command with an
    # explicit capability note instead of "not enumerable".
    timer_table = adapter_module.FreeRtosAdapter(
        build_layout(FreeRtosConfig(), (10, 3, 1))
    ).object_table("timer")
    assert timer_table is not None
    assert timer_table.rows == []
    assert any("no software timers" in message for message in timer_table.messages)
    # Event groups and stream buffers behave the same way: an absent
    # subsystem is a capability note over an empty table, never a silent
    # zero-count or a "not enumerable" None (discovery is stubbed empty so
    # the rows cannot leak other kinds in).
    monkeypatch.setattr(adapter_module, "discover", lambda _kind, _layout: [])
    eg_table = adapter_module.FreeRtosAdapter(
        build_layout(FreeRtosConfig(), (10, 3, 1))
    ).object_table("eventgroup")
    assert eg_table is not None
    assert eg_table.rows == []
    assert any("no event groups" in message for message in eg_table.messages)
    sb_table = adapter_module.FreeRtosAdapter(
        build_layout(FreeRtosConfig(), (10, 3, 1))
    ).object_table("streambuffer")
    assert sb_table is not None
    assert sb_table.rows == []
    assert any("no stream buffers" in message for message in sb_table.messages)


def test_register_commands_resumes_after_alias_failure(monkeypatch):
    calls: list[str] = []
    alias_attempts = 0

    def execute(command: str):
        nonlocal alias_attempts
        alias_attempts += 1
        calls.append(command)
        if alias_attempts == 1:
            raise RuntimeError("alias registration interrupted")

    class FakeCommand:
        def __init__(self, name, command_class):
            assert name == "freertos"
            assert (
                type(self).__doc__
                == "FreeRTOS command tree. Run `frt help` for available commands."
            )
            assert command_class == 0
            assert callable(getattr(self, "complete", None))
            calls.append("command")

    fake_gdb = type(
        "FakeGdb",
        (),
        {
            "execute": staticmethod(execute),
            "Command": FakeCommand,
            "COMMAND_USER": 0,
        },
    )()
    monkeypatch.setattr(core_commands, "gdb", fake_gdb)
    monkeypatch.setattr(core_commands, "info", lambda _message: None)
    monkeypatch.setattr(commands._RUNTIME, "_command_registered", False)
    monkeypatch.setattr(commands._RUNTIME, "_alias_registered", False)

    with pytest.raises(RuntimeError, match="alias registration interrupted"):
        commands.register_commands()
    commands.register_commands()
    commands.register_commands()

    assert calls == [
        "command",
        "alias frt = freertos",
        "alias frt = freertos",
    ]


def test_heap_dump_arguments_are_validated_before_export(monkeypatch):
    calls = []
    warnings = []
    monkeypatch.setattr(
        core_commands,
        "render_heap_dump",
        lambda name, path, **options: calls.append((name, path, options)),
    )
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    for text in (
        "heap dump",
        "heap dump --width=1600 out.png --cell-pixel 20 --row-bytes 1024",
        "heap dump out.png --width 5 --cell-pixel 10",
        "heap dump out.png --row-bytes 0",
        "heap dump out.png --cell-pixel 65",
        "heap dump out.png --cell-pixel 0",
        "heap dump out.png --width bad",
        "heap dump out.png --width",
        "heap dump out.png second.png",
        "heap dump out.png --unknown",
    ):
        commands._RUNTIME.invoke(text)
    assert calls == [
        ("freertos", "", {"cell_px": None, "max_px": None, "row_bytes": None}),
        ("freertos", "out.png", {"cell_px": 20, "max_px": 1600, "row_bytes": 1024}),
    ]
    assert len(warnings) == 8
    assert all(note.startswith("usage: frt heap dump") for note in warnings)


def test_backtrace_carries_quoted_target_and_depth(monkeypatch):
    calls = []
    warnings = []
    monkeypatch.setattr(
        core_commands, "render_backtrace", lambda *args: calls.append(args)
    )
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    for text in (
        "bt",
        "bt --max-depth 8",
        "bt --max-depth=12",
        'bt "Tmr  Svc" --max-depth 1',
        "bt worker --max-depth=64",
        "bt --max-depth",
        "bt --unknown",
        "bt --max-depth abc",
        "bt --max-depth=abc",
        "bt --max-depth=0",
        "bt --max-depth 65",
        "bt --max-depth=12 worker",
    ):
        commands._RUNTIME.invoke(text)
    assert calls == [
        (None, 32),
        (None, 8),
        (None, 12),
        ("Tmr  Svc", 1),
        ("worker", 64),
        ("worker", 12),
    ]
    assert len(warnings) == 6
    assert sum("--max-depth must be between 1 and 64" in note for note in warnings) == 2


def test_check_completion_and_validation_use_all_and_streambuffer(monkeypatch):
    """Check completion offers both scopes and aliases; bare check runs all."""
    monkeypatch.setattr(commands._RUNTIME, "_object_names", lambda _kind: [])
    assert commands._RUNTIME.complete("check a", "a") == ["all"]
    assert {"system", "semaphore", "streambuffer", "sb"} <= set(
        commands._RUNTIME.complete("check s", "s")
    )
    calls = []
    warnings = []
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *args: calls.append(args)
    )
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    commands._RUNTIME.invoke("check")
    commands._RUNTIME.invoke("checks")
    commands._RUNTIME.invoke("check all")
    commands._RUNTIME.invoke("check all idle")
    commands._RUNTIME.invoke("check sb sb0")
    assert calls == [
        ("all", None),
        ("all", None),
        ("all", None),
        ("streambuffer", "sb0"),
    ]
    assert len(warnings) == 1 and "usage: frt check all" in warnings[0]


def test_check_help_lists_all_and_streambuffer(capsys):
    """Help documents the full default and both stream-buffer spellings."""
    commands._RUNTIME.invoke("help check")
    output = capsys.readouterr().out
    assert (
        "all|system|heap|task|queue|semaphore|mutex|timer|eventgroup|streambuffer"
        in output
    )
    assert "Omitting the scope runs the full all sweep" in output
