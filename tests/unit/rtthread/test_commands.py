"""Unit tests for the complete RT-Thread command route table."""

from __future__ import annotations

import pytest

import rtthread.adapter as adapter_module
import rtthread.commands as commands
from core import commands as core_commands
from core.help import command_topics, render_terminal
from core.layout import KernelLayout


class _FakeAdapter:
    """Minimal stand-in exposing a layout for completion tests."""

    def __init__(self) -> None:
        self.layout = object()


_PUBLIC_ROUTES = {
    "threads": ("tasks", None),
    "semaphores": ("objects", "semaphore"),
    "mutexes": ("objects", "mutex"),
    "events": ("objects", "event"),
    "mailboxs": ("objects", "mailbox"),
    "messagequeues": ("objects", "msgqueue"),
    "mempools": ("objects", "mempool"),
    "timers": ("objects", "timer"),
    "objects": ("objects", ""),
    "system": ("system", None),
    "heap": ("heap", None),
    "check": ("check", None),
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
    monkeypatch.setattr(
        core_commands,
        "render_heap",
        lambda: calls.append(("heap", None)),
    )
    monkeypatch.setattr(
        core_commands,
        "render_objects",
        lambda kind: calls.append(("objects", kind)),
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
        ("tasks", "threads"),
        ("sems", "semaphores"),
        ("mtxs", "mutexes"),
        ("msgs", "messagequeues"),
        ("mqs", "messagequeues"),
        ("msgqueues", "messagequeues"),
        ("mboxs", "mailboxs"),
        ("mailboxes", "mailboxs"),
        ("mps", "mempools"),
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
        lambda kind: calls.append(("objects", kind)),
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
        assert f"rtt {command}" in output
        for alias in topic.aliases:
            assert alias in output
            assert f"-> rtt {command}" in output
    assert "Run 'rtt help <topic>'" in output


def test_help_topic_documents_fields_tips_config_and_limits(capsys):
    """List, detail, heap and printer nodes expose structured sections."""
    commands._RUNTIME.invoke("help threads")
    threads = capsys.readouterr().out
    commands._RUNTIME.invoke("help thread")
    thread = capsys.readouterr().out
    commands._RUNTIME.invoke("help heap")
    heap = capsys.readouterr().out

    for output in (threads, thread, heap):
        assert "DESCRIPTION" in output
        assert "FIELDS" in output
        assert "TIPS" in output
        assert "CONFIGURATION" in output
        assert "LIMITATIONS" in output
    assert "Holes" not in heap and "Thread occupancy" not in heap
    assert "dump" in heap


def test_unknown_or_extra_arguments_refer_to_help(monkeypatch):
    """Rejected input directs users to the complete command reference."""
    warnings: list[str] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)

    commands._RUNTIME.invoke("events extra")
    commands._RUNTIME.invoke("help extra")
    commands._RUNTIME.invoke("unknown")
    commands._RUNTIME.invoke("pretty-printers timer")

    assert len(warnings) == 4 and all(
        note.startswith(commands._USAGE) for note in warnings
    )
    assert "rtt help" in commands._USAGE


@pytest.mark.parametrize(
    ("command", "name", "expected_kind"),
    (
        ("thread", "worker1", "task"),
        ("timer", "test_timer", "timer"),
        ("semaphore", "test_sem", "semaphore"),
        ("mutex", "test_mutex", "mutex"),
        ("event", "test_event", "event"),
        ("mailbox", "test_mailbox", "mailbox"),
        ("messagequeue", "test_msgqueue", "msgqueue"),
        ("mempool", "test_mempool", "mempool"),
    ),
)
def test_singular_commands_route_to_object_detail(
    command, name, expected_kind, monkeypatch
):
    """``rtt <object> <name>`` dispatches to the detail renderer."""
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        core_commands,
        "render_object_detail",
        lambda kind, obj_name: calls.append((kind, obj_name)),
    )

    commands._RUNTIME.invoke(f"{command} {name}")

    assert calls == [(expected_kind, name)]


def test_watch_routes_cover_list_add_and_drop(monkeypatch):
    """``rtt watch`` lists, adds kinds/singletons and drops them."""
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
    commands._RUNTIME.invoke("watch threads")
    commands._RUNTIME.invoke("watch semaphore work_sem")
    commands._RUNTIME.invoke("unwatch semaphore work_sem")
    commands._RUNTIME.invoke("unwatch --all")

    assert calls == [
        "list",
        ("rtt threads", "task", None),
        ("rtt semaphore work_sem", "semaphore", "work_sem"),
        ("unwatch", "semaphore", "work_sem"),
        "clear",
    ]


def test_watch_rejections_and_missing_drops_warn(monkeypatch):
    """Bad watch shapes and unknown drops degrade to usage diagnostics."""
    warnings: list[str] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    monkeypatch.setattr(
        core_commands, "add_watch", lambda _label, _kind, _target: "refused"
    )
    monkeypatch.setattr(core_commands, "remove_watch", lambda _kind, _target: False)
    monkeypatch.setattr(core_commands, "info", lambda _message: None)

    commands._RUNTIME.invoke("watch bogus")
    commands._RUNTIME.invoke("watch threads extra")
    commands._RUNTIME.invoke("watch thread")
    commands._RUNTIME.invoke("watch semaphore work_sem")
    commands._RUNTIME.invoke("unwatch")
    commands._RUNTIME.invoke("unwatch threads")

    assert warnings[0].startswith(("usage: rtthread watch", "usage: rtt watch"))
    assert warnings[1].startswith(("usage: rtthread watch", "usage: rtt watch"))
    assert warnings[2].startswith(("usage: rtthread watch", "usage: rtt watch"))
    assert warnings[3] == "refused"
    assert warnings[4].startswith(("usage: rtthread unwatch", "usage: rtt unwatch"))
    assert warnings[5] == "no such watch: threads"


def test_watch_completion_uses_registered_groups_and_options():
    candidates = commands._RUNTIME.complete("watch ", "")
    assert "threads" in candidates and "semaphores" in candidates and "bt" in candidates
    assert commands._RUNTIME.complete("watch bt --m", "--m") == ["--max-depth"]


def test_check_completion_and_validation_use_adapter_scopes(monkeypatch):
    monkeypatch.setattr(
        commands._RUNTIME,
        "_object_names",
        lambda kind: ["worker1"] if kind == "task" else [],
    )
    assert commands._RUNTIME.complete("check t", "t") == ["thread", "task", "timer"]
    assert commands._RUNTIME.complete("check a", "a") == ["all"]
    assert {
        "messagequeue",
        "msgqueue",
        "mq",
        "msg",
        "mempool",
        "mp",
        "mutex",
        "mtx",
        "mailbox",
        "mbox",
    } <= set(commands._RUNTIME.complete("check m", "m"))
    assert {"semaphore", "sem", "system"} <= set(
        commands._RUNTIME.complete("check s", "s")
    )
    assert commands._RUNTIME.complete("check msgqueue m", "m") == []
    assert commands._RUNTIME.complete("check task work", "work") == ["worker1"]
    calls, warnings = [], []
    monkeypatch.setattr(
        commands._RUNTIME, "render_check", lambda *args: calls.append(args)
    )
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    commands._RUNTIME.invoke("check system worker1")
    commands._RUNTIME.invoke("check task worker1")
    commands._RUNTIME.invoke("check")
    commands._RUNTIME.invoke("checks")
    commands._RUNTIME.invoke("check all")
    commands._RUNTIME.invoke("check sem s0")
    commands._RUNTIME.invoke("check mtx m0")
    commands._RUNTIME.invoke("check mbox mb0")
    commands._RUNTIME.invoke("check mq q0")
    commands._RUNTIME.invoke("check msg q1")
    commands._RUNTIME.invoke("check mp p0")
    commands._RUNTIME.invoke("check all worker1")
    assert calls == [
        ("thread", "worker1"),
        ("all", None),
        ("all", None),
        ("all", None),
        ("semaphore", "s0"),
        ("mutex", "m0"),
        ("mailbox", "mb0"),
        ("messagequeue", "q0"),
        ("messagequeue", "q1"),
        ("mempool", "p0"),
    ]
    assert "usage: rtt check system" in warnings[0]
    assert "usage: rtt check all" in warnings[1]


@pytest.mark.parametrize(
    ("alias", "expected_kind"),
    (
        ("task", "task"),
        ("sem", "semaphore"),
        ("mtx", "mutex"),
        ("mbox", "mailbox"),
        ("msgqueue", "msgqueue"),
        ("mq", "msgqueue"),
        ("msg", "msgqueue"),
        ("mp", "mempool"),
    ),
)
def test_singular_detail_aliases_route_to_object_detail(
    alias, expected_kind, monkeypatch
):
    """Short singular aliases dispatch through the detail renderer."""
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        core_commands,
        "render_object_detail",
        lambda kind, target: calls.append((kind, target)),
    )

    commands._RUNTIME.invoke(f"{alias} obj0")

    assert calls == [(expected_kind, "obj0")]


def test_watch_backtrace_routes_add_drop_and_reject(monkeypatch):
    """``rtt watch backtrace`` / ``bt`` forwards target and ``--max-depth``."""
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
    commands._RUNTIME.invoke("watch bt worker1 --max-depth 8")
    commands._RUNTIME.invoke("watch bt --max-depth=12")
    commands._RUNTIME.invoke("unwatch backtrace")
    commands._RUNTIME.invoke("unwatch bt worker1")
    commands._RUNTIME.invoke("watch bt a b")
    commands._RUNTIME.invoke("watch bt --unknown")
    commands._RUNTIME.invoke("unwatch bt a b")

    assert calls == [
        ("rtt backtrace", "backtrace", None, 32),
        ("rtt bt worker1 --max-depth 8", "backtrace", "worker1", 8),
        ("rtt bt --max-depth 12", "backtrace", None, 12),
        ("unwatch", "backtrace", None),
        ("unwatch", "backtrace", "worker1"),
    ]
    assert infos[:3] == [
        "watching backtrace",
        "watching bt worker1 --max-depth 8",
        "watching bt --max-depth 12",
    ]
    assert len(warnings) == 3
    assert warnings[0].startswith(("usage: rtthread watch", "usage: rtt watch"))
    assert warnings[1].startswith(("usage: rtthread watch", "usage: rtt watch"))
    assert warnings[2].startswith(("usage: rtthread unwatch", "usage: rtt unwatch"))


@pytest.mark.parametrize("argument", ["thread", "thread worker idle"])
def test_singular_command_requires_one_name_token(monkeypatch, argument):
    """Detail accepts one object name token."""
    warnings: list[str] = []
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(core_commands, "warn", warnings.append)
    monkeypatch.setattr(core_commands, "render_object_detail", calls.append)

    commands._RUNTIME.invoke(argument)

    assert calls == []
    assert len(warnings) == 1 and warnings[0].startswith(commands._USAGE)


def test_help_documents_singular_detail_syntax(capsys):
    """Help lists every singular detail form and points to topic lookup."""
    commands._RUNTIME.invoke("help")

    help_output = capsys.readouterr().out
    for command in (
        topic.name
        for topic in command_topics(commands.build_help_tree())
        if topic.action == "detail"
    ):
        assert f"rtt {command}" in help_output
    assert "Run 'rtt help <topic>'" in help_output


def test_complete_suggests_commands_for_the_first_word():
    """The first argument completes against the command vocabulary."""
    candidates = commands._RUNTIME.complete("sem", "sem")

    assert "semaphores" in candidates
    assert "semaphore" in candidates
    assert all(candidate.startswith("sem") for candidate in candidates)


def test_complete_commands_filters_by_prefix():
    """Command completion honours the partial prefix."""
    candidates = commands._RUNTIME.complete("ev", "ev")

    assert "events" in candidates
    assert "event" in candidates
    assert all(candidate.startswith("ev") for candidate in candidates)


def test_complete_object_names_walks_live_kernel(monkeypatch):
    """The second argument of a detail command completes real object names."""
    adapter = _FakeAdapter()
    monkeypatch.setattr(commands, "RtThreadAdapter", _FakeAdapter)
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        commands,
        "iter_object_names",
        lambda _kind, _layout: ["worker1", "worker2", "main"],
    )

    candidates = commands._RUNTIME.complete("thread wor", "wor")

    assert candidates == ["worker1", "worker2"]


def test_complete_object_names_uses_the_command_semantic_kind(monkeypatch):
    """The detail command selects the matching kernel object registry."""
    adapter = _FakeAdapter()
    monkeypatch.setattr(commands, "RtThreadAdapter", _FakeAdapter)
    seen_kinds: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        commands,
        "iter_object_names",
        lambda kind, _layout: seen_kinds.append(kind) or [],
    )

    commands._RUNTIME.complete("messagequeue test", "test")

    assert seen_kinds == ["msgqueue"]


def test_complete_object_names_degrades_without_rtthread_adapter(monkeypatch):
    """No active RT-Thread adapter yields no object-name candidates."""
    monkeypatch.setattr(commands, "active", lambda: object())
    monkeypatch.setattr(
        commands,
        "iter_object_names",
        lambda _kind, _layout: (_ for _ in ()).throw(AssertionError("unused")),
    )

    assert commands._RUNTIME.complete("semaphore tes", "tes") == []


def test_complete_object_names_degrades_on_traversal_failure(monkeypatch):
    """A broken registry walk never raises inside GDB completion."""
    adapter = _FakeAdapter()
    monkeypatch.setattr(commands, "active", lambda: adapter)

    def broken(_kind, _layout):
        raise RuntimeError("target unreachable")

    monkeypatch.setattr(commands, "iter_object_names", broken)

    assert commands._RUNTIME.complete("semaphore tes", "tes") == []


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

    assert commands._RUNTIME.invoke("threads") is None
    assert errors == ["invoke: ValueError: corrupt task list"]


def test_complete_plural_list_command_does_not_walk_objects(monkeypatch):
    """Plural list commands never trigger object-name traversal."""
    monkeypatch.setattr(
        commands,
        "active",
        lambda: (_ for _ in ()).throw(AssertionError("unused")),
    )
    monkeypatch.setattr(
        commands,
        "iter_object_names",
        lambda _kind, _layout: (_ for _ in ()).throw(AssertionError("unused")),
    )

    candidates = commands._RUNTIME.complete("sema", "sema")

    assert "semaphores" in candidates
    assert "semaphore" in candidates


class _FakeHeapAdapter(commands.RtThreadAdapter):
    """RtThreadAdapter stand-in that hands back a fixed heap report.

    The report is what the real adapter would return; these tests pin the
    command's output shape, while test_adapter pins how the report is built.
    """

    def __init__(self, report):
        self._report = report

    def heap_report(self):
        return self._report


def test_render_heap_prints_basics_and_verdict_free_of_removed_rows(monkeypatch):
    """``rtt heap`` prints the basics and Blocks line; no Holes or occupancy rows."""
    from core.adapter import HeapReport

    adapter = _FakeHeapAdapter(
        HeapReport(
            pairs=[
                ("Algorithm", "small_mem"),
                ("Blocks", "12 used, 5 free, 17 total"),
            ],
        )
    )
    printed: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(core_commands, "active", lambda: adapter)
    monkeypatch.setattr(core_commands, "print_detail", printed.append)
    monkeypatch.setattr(
        core_commands,
        "print_table",
        lambda *_args, **_kw: (_ for _ in ()).throw(AssertionError("no table")),
    )

    core_commands.render_heap()

    assert printed == [
        [("Algorithm", "small_mem"), ("Blocks", "12 used, 5 free, 17 total")]
    ]


def test_render_heap_degrades_to_na_without_a_walk(monkeypatch):
    """An unresolvable block chain keeps the basics and marks the Blocks line N/A."""
    from core.adapter import HeapReport

    adapter = _FakeHeapAdapter(
        HeapReport(pairs=[("Algorithm", "small_mem"), ("Blocks", "N/A")])
    )
    printed: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(core_commands, "active", lambda: adapter)
    monkeypatch.setattr(core_commands, "print_detail", printed.append)

    core_commands.render_heap()

    assert dict(printed[0])["Blocks"] == "N/A"
    assert "Holes" not in dict(printed[0])


def test_render_heap_degrades_an_adapter_without_heap_report(monkeypatch):
    """The neutral render_heap accepts any adapter implementing heap_report.

    ``rtt heap`` shared the core renderer with ``frt heap`` (C1), so the old
    per-RTOS isinstance guard is gone: an active adapter missing the protocol
    method degrades through the command guard instead of a custom warning.
    """
    from core import gdb_bridge as bridge
    from core import printers

    errors: list[str] = []
    monkeypatch.setattr(printers, "err", errors.append)
    monkeypatch.setattr(bridge, "is_debug", lambda: False)
    monkeypatch.setattr(commands, "active", lambda: object())

    core_commands.render_heap()

    assert errors and "render_heap" in errors[0]


def test_adapter_owns_its_layout():
    layout = KernelLayout()
    selected = adapter_module.RtThreadAdapter(layout)

    assert selected.layout is layout
    assert isinstance(selected, adapter_module.RtThreadAdapter)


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
            assert name == "rtthread"
            assert (
                type(self).__doc__
                == "RT-Thread command tree. Run `rtt help` for available commands."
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
        "alias rtt = rtthread",
        "alias rtt = rtthread",
    ]
