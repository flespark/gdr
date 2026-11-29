"""Shared command validation and completion without a live GDB."""

import pytest

from core.cli import Argument, Command, CommandError, CommandParser
from core.help import HelpTopic, HelpTree


@pytest.fixture
def parser():
    calls = []
    leaf = Command(
        "dump",
        calls.append,
        (Argument("path"), Argument("--width", converter=int)),
        aliases=("d",),
    )
    show = Command(
        "show",
        calls.append,
        (
            Argument(
                "target",
                candidates=lambda: ["Tmr Svc", "Tmr  Name", "worker-one", "worker's"],
                object_selector=True,
            ),
        ),
    )
    tree = HelpTree(
        "test",
        "Test tools",
        "Inspect data",
        (
            HelpTopic(
                "heap",
                "Memory",
                "Inspect memory",
                children=(HelpTopic("dump", "Save image", "Write fixture data"),),
            ),
            HelpTopic("show", "Show object", "Read one object"),
        ),
    )
    root = Command("test", children=(Command("heap", children=(leaf,)), show))
    return CommandParser(root, tree), calls


def test_nested_alias_dispatch_and_parser_reuse(parser):
    runtime, calls = parser
    runtime.run('heap d "a file.png" --width=24')
    runtime.run("heap dump b.png")
    assert [(call.path, call.width) for call in calls] == [
        ("a file.png", 24),
        ("b.png", None),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "heap dump",
        "heap d x --wid 24",
        "heap d x --width bad",
        "wrong",
        'show "Tmr Svc',
        "show Tmr Svc",
        "show 'Tmr Svc'",
        r"show Tmr\ Svc",
    ],
)
def test_argument_errors_do_not_dispatch(parser, text):
    runtime, calls = parser
    with pytest.raises(CommandError):
        runtime.run(text)
    assert calls == []


def test_help_and_tab_completion_do_not_dispatch(parser, capsys):
    runtime, calls = parser
    runtime.run("heap d -h")
    assert "Write fixture data" in capsys.readouterr().out
    assert runtime.complete("heap ", "") == ["dump", "d"]
    assert runtime.complete("heap d path --w", "--w") == ["--width"]
    assert runtime.complete("heap d --width 24 path --w", "--w") == []
    assert runtime.complete("show Tmr S", "S") == []
    assert runtime.complete("show Tmr", "Tmr") == ['"Tmr Svc"', '"Tmr  Name"']
    assert runtime.complete("show worker-", "") == ["one"]
    assert runtime.complete("heap d path --w", "w") == ["width"]
    assert runtime.complete('show "Tmr S', "S") == ['Svc"']
    assert runtime.complete("show Missing", "Missing") == []
    assert capsys.readouterr().out == ""
    assert calls == []


def test_double_quoted_names_keep_spaces_and_can_escape_help(parser):
    runtime, calls = parser
    runtime.run('show "Tmr  Name"')
    runtime.run("show worker's")
    runtime.run("show -- --help")
    assert [call.target for call in calls] == ["Tmr  Name", "worker's", "--help"]
