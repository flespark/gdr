"""Shared command validation and completion without a live GDB."""

import pytest

from core.cli import Argument, Command, CommandError, CommandParser
from core.help import CommandHelp, HelpTopic, HelpTree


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


def test_argument_parser_exit_is_reported_as_a_command_error():
    """argparse must never raise SystemExit inside GDB's command loop."""
    import core.cli as cli

    parser = cli._Parser(prog="test", add_help=False)

    with pytest.raises(CommandError, match="^boom$"):
        parser.exit(2, "boom")

    with pytest.raises(CommandError, match="argument parser exited with status 3"):
        parser.exit(3)


def test_quote_and_option_operand_errors_name_the_offending_word(parser):
    """Each quoting mistake reports the rule it broke, never a traceback."""
    runtime, calls = parser

    with pytest.raises(CommandError, match="quotes must enclose a whole argument"):
        runtime.run("heap d 'a'b")
    with pytest.raises(CommandError, match="double quotes must enclose a whole"):
        runtime.run('heap d --width="24"x')
    with pytest.raises(CommandError, match="use -- before an operand"):
        runtime.run('heap dump "-x"')

    assert calls == []


def test_unknown_help_topic_reports_the_help_usage():
    tree = HelpTree(
        "test",
        "Test tools",
        "Inspect data",
        (HelpTopic("heap", "Memory", "Inspect memory"),),
    )
    runtime = CommandParser(
        Command("test", children=(Command("heap", lambda _args: None),)),
        tree,
        help_usage="usage: test help [topic]",
    )

    with pytest.raises(CommandError, match=r"usage: test help \[topic\]: unknown help"):
        runtime.run("help missing")


def test_empty_input_prints_the_overview(parser, capsys):
    runtime, calls = parser

    runtime.run("")
    runtime.run("   ")

    output = capsys.readouterr().out
    assert output.count("Test tools") == 2
    assert "USAGE" in output
    assert calls == []


def test_missing_handler_reports_the_command_level_defect(parser):
    """A topic without a handler can only be a subcommand menu or unknown word."""
    runtime, calls = parser

    with pytest.raises(CommandError, match="^a subcommand is required$"):
        runtime.run("heap")

    menu = CommandParser(
        Command("test", arguments=(Argument("word", optional=True),)),
        HelpTree("test", "Test tools", "Inspect data", ()),
    )
    with pytest.raises(CommandError, match="^unknown command$"):
        menu.run("bogus")

    assert calls == []


def test_completion_returns_nothing_for_unquoted_or_mismatched_words(parser):
    runtime, calls = parser

    assert runtime.complete("heap d 'a'b", None) == []
    assert runtime.complete("heap dump", "xyz") == []
    assert calls == []


def test_completion_stops_at_a_dash_value_and_unknown_option(parser):
    runtime, calls = parser

    assert runtime.complete("heap d --width -5 x", "x") == []
    assert runtime.complete("heap d -z w", "w") == []
    assert calls == []


def test_completion_counts_operands_after_the_separator(parser):
    runtime, calls = parser

    assert runtime.complete("heap d -- -x w", "w") == []
    assert runtime.complete("heap d a b w", "w") == []
    assert runtime.complete("heap d --width 24 ", None) == []
    assert calls == []


def test_completion_accepts_a_single_quoted_partial_only_without_values(parser):
    runtime, calls = parser

    assert runtime.complete("show 'Tmr S", "'Tmr S") == []
    assert calls == []


def test_a_delegated_command_owns_its_argument_transport():
    """Transport options parse up to ``--`` and keep the rest for the operation."""
    tree = HelpTree(
        "test",
        "Test tools",
        "Inspect data",
        (
            CommandHelp(
                "api",
                "Run one API operation",
                "Runs the JSON API operation named by the remaining words.",
                usage=("test api <operation>",),
            ),
        ),
    )
    calls: list = []
    runtime = CommandParser(
        Command(
            "test",
            children=(
                Command(
                    "api",
                    calls.append,
                    (Argument("--json", action="store_true"), Argument("--out")),
                    usage="usage: test api <operation>",
                    delegated=True,
                ),
            ),
        ),
        tree,
        help_usage="usage: test help [topic]",
    )

    runtime.run("api -- --json")
    runtime.run("api --out report.json tasks")
    runtime.run("api -h")

    assert calls[0].json is False
    assert "--json" in calls[0].argv
    assert calls[1].out == "report.json" and calls[1].argv == ["tasks"]
    assert len(calls) == 2

    with pytest.raises(CommandError, match="--out requires a path"):
        runtime.run("api --out")
    with pytest.raises(CommandError, match="--out requires a path"):
        runtime.run("api --out --json")


def test_register_gdb_command_wires_invoke_and_completion():
    """One registration path keeps GDB dispatch and tab completion in sync."""
    from types import SimpleNamespace

    from core.cli import register_gdb_command

    instances: list = []
    invoked: list[str] = []
    completed: list[tuple[str, str | None]] = []

    class _GdbCommand:
        def __init__(self, name: str, kind: int) -> None:
            self.name = name
            self.kind = kind
            instances.append(self)

    gdb = SimpleNamespace(Command=_GdbCommand, COMMAND_USER=7)

    def complete(text: str, word: str | None) -> list[str]:
        completed.append((text, word))
        return ["tasks"]

    register_gdb_command(
        gdb, "gdr", "GDR bootstrap commands.", invoked.append, complete
    )

    assert [(command.name, command.kind) for command in instances] == [("gdr", 7)]
    command = instances[0]
    assert type(command).__doc__ == "GDR bootstrap commands."

    command.invoke("tasks", False)
    assert invoked == ["tasks"]
    assert command.complete("ta", "ta") == ["tasks"]
    assert completed == [("ta", "ta")]


def test_backtrace_depth_converter_rejects_non_integers_and_out_of_range():
    import argparse

    import core.cli as cli

    assert cli._backtrace_depth("6") == 6
    assert cli.validate_backtrace_depth(64) == 64

    with pytest.raises(argparse.ArgumentTypeError, match=r"invalid integer: 'deep'"):
        cli._backtrace_depth("deep")
    with pytest.raises(argparse.ArgumentTypeError, match="between 1 and 64"):
        cli._backtrace_depth("0")
    with pytest.raises(argparse.ArgumentTypeError, match="between 1 and 64"):
        cli._backtrace_depth("65")


def test_api_command_reports_missing_subcommands_and_write_failures(
    monkeypatch, tmp_path, capsys
):
    """``gdr api`` never raises at the prompt: it warns and prints one document."""
    from argparse import Namespace

    import core.cli as cli

    warnings: list[str] = []

    with pytest.raises(CommandError, match="an API subcommand is required"):
        cli._api_command(Namespace(argv=[], json=False, out=None), warnings.append)

    target = tmp_path / "missing" / "out.json"
    monkeypatch.setattr("core.api.response_json", lambda *_args: '{"ok":true}')
    cli._api_command(
        Namespace(argv=["tasks"], json=False, out=str(target)),
        warnings.append,
    )

    assert len(warnings) == 1
    assert warnings[0].startswith(f"gdr api --out {target}: ")
    assert capsys.readouterr().out == ""

    monkeypatch.setattr("core.api.response_json", lambda *_args: "not json")
    cli._api_command(Namespace(argv=["tasks"], json=False, out=None), warnings.append)

    assert capsys.readouterr().out == "not json\n"
    assert len(warnings) == 1


def test_command_names_fold_case_only_where_the_declaration_allows(parser):
    """Interactive trees accept any case; fixed keyword trees stay exact."""
    runtime, calls = parser

    runtime.run("HEAP DUMP upper.png")

    assert [call.path for call in calls] == ["upper.png"]

    frozen = CommandParser(
        Command("init", lambda _args: None, fold_case=False),
        HelpTree("test", "Test tools", "Inspect data", ()),
    )
    with pytest.raises(CommandError, match="unrecognized arguments: INIT"):
        frozen.run("INIT")


def test_completion_offers_remaining_options_and_waits_on_a_value(parser):
    runtime, calls = parser

    assert runtime.complete("heap d --w", "--w") == ["--width"]
    assert runtime.complete("heap d --width=24 w", "w") == []
    assert runtime.complete("heap d --width ", None) == []
    assert calls == []


def test_completion_accepts_candidates_after_the_separator_and_without_quotes(
    parser, capsys
):
    runtime, calls = parser
    picks = CommandParser(
        Command(
            "test",
            children=(
                Command(
                    "pick",
                    calls.append,
                    (Argument("target", candidates=lambda: ["alpha", "beta"]),),
                ),
            ),
        ),
        HelpTree("test", "Test tools", "Inspect data", ()),
    )

    assert runtime.complete("show -- Tmr", "Tmr") == ['"Tmr Svc"', '"Tmr  Name"']
    assert picks.complete("pick al", "al") == ["alpha"]
    assert capsys.readouterr().out == ""
    assert calls == []


def test_delegated_completion_omits_the_help_flags_after_an_operand():
    """A delegated route owns ``--help`` for its operation once words arrived."""
    tree = HelpTree(
        "test",
        "Test tools",
        "Inspect data",
        (
            CommandHelp(
                "api",
                "Run one API operation",
                "Runs the JSON API operation named by the remaining words.",
                usage=("test api <operation>",),
            ),
        ),
    )
    runtime = CommandParser(
        Command(
            "test",
            children=(
                Command(
                    "api",
                    lambda _args: None,
                    (Argument("--json", action="store_true"), Argument("--out")),
                    usage="usage: test api <operation>",
                    delegated=True,
                ),
            ),
        ),
        tree,
        help_usage="usage: test help [topic]",
    )

    assert runtime.complete("api --", "--") == ["--json", "--out", "--help"]
    assert runtime.complete("api tasks --", "--") == ["--json", "--out"]
