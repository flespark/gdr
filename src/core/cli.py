"""Command declarations, argument parsing, and GDB registration."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Literal, NoReturn

from .gdb_bridge import gdb_command_guard
from .help import HelpTopic, HelpTree, command_topics, find_topic, render_terminal
from .printers import info

_HELP = ("-h", "--help")
_WORD = re.compile(
    r"""'([^']*)(')?|([^\s"]*)(?:"((?:\\["\\]|\\(?!["\\])|[^"\\])*)(")?)?"""
)
_ESCAPE = re.compile(r'\\(["\\])')


class CommandError(ValueError):
    """Invalid arguments for a command registered in GDB."""


class _HelpRequested(Exception):
    pass


class _HelpAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None) -> NoReturn:  # noqa: ARG002
        raise _HelpRequested()


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise CommandError(message)

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        raise CommandError(message or f"argument parser exited with status {status}")


@dataclass(frozen=True)
class _Token:
    value: str
    start: int
    end: int
    quote: str = ""
    closed: bool = True

    @property
    def quoted(self) -> bool:
        return bool(self.quote)


def _tokens(text: str) -> Iterable[_Token]:
    for part in _WORD.finditer(text):
        if part.start() == part.end():
            continue
        single, single_end, bare, quoted, closing = part.groups()
        if single is not None:
            if single_end and text[part.end() : part.end() + 1].strip():
                raise CommandError("quotes must enclose a whole argument")
            yield _Token(single, part.start(), part.end(), "'", bool(single_end))
            continue
        if quoted is None:
            yield _Token(bare, part.start(), part.end())
            continue
        if (closing and bare and not bare.endswith("=")) or (
            closing and text[part.end() : part.end() + 1].strip()
        ):
            raise CommandError(
                "double quotes must enclose a whole argument or option value"
            )
        yield _Token(
            bare + _ESCAPE.sub(r"\1", quoted),
            part.start(),
            part.end(),
            '"' if not bare else "",
            bool(closing),
        )


def quote_argument(value: str) -> str:
    """Return a CLI argument that preserves the value and its whitespace."""
    if (
        value
        and not value.startswith("-")
        and not any(char.isspace() or char == '"' for char in value)
    ):
        return value
    return _quote(value)


@dataclass(frozen=True)
class Argument:
    """A declared operand or option and its optional candidate provider."""

    name: str
    converter: Callable[[str], object] | None = None
    default: object = None
    optional: bool = False
    action: Literal["store", "store_true", "count"] = "store"
    candidates: Callable[[], list[str]] | None = None
    object_selector: bool = False

    @property
    def takes_value(self) -> bool:
        return self.action == "store"

    def add_to(self, parser: _Parser) -> None:
        """Register the argument with the route's parser."""
        if self.takes_value:
            settings: dict[str, Any] = {"type": self.converter, "default": self.default}
            if self.optional:
                settings["nargs"] = "?"
            parser.add_argument(self.name, **settings)
        else:
            parser.add_argument(self.name, action=self.action)


@dataclass(frozen=True)
class Command:
    """A command path, its arguments, and the handler for a validated call."""

    name: str
    handler: Callable[[argparse.Namespace], None] | None = None
    arguments: tuple[Argument, ...] = ()
    children: tuple[Command, ...] = ()
    aliases: tuple[str, ...] = ()
    usage: str = ""
    delegated: bool = False
    fold_case: bool = True


@dataclass
class _Route:
    command: Command
    path: tuple[str, ...]
    parser: _Parser
    children: dict[str, _Route]
    options: dict[str, Argument]
    operands: tuple[Argument, ...]

    def option(self, token: _Token) -> Argument | None:
        if token.quoted:
            return None
        flag = token.value if self.command.delegated else token.value.partition("=")[0]
        return self.options.get(flag)


def _compile(command: Command, path: tuple[str, ...], program: str) -> _Route:
    parser = _Parser(
        prog=" ".join((program, *path)), add_help=False, allow_abbrev=False
    )
    parser.add_argument(*_HELP, nargs=0, action=_HelpAction)
    options = {}
    operands = []
    for arg in command.arguments:
        arg.add_to(parser)
        if arg.name.startswith("-"):
            options[arg.name] = arg
        else:
            operands.append(arg)
    children = {}
    for child in command.children:
        compiled = _compile(child, (*path, child.name), program)
        for name in (child.name, *child.aliases):
            children[name] = compiled
    return _Route(command, path, parser, children, options, tuple(operands))


class CommandParser:
    """Resolve a command path and parse its arguments with a cached parser."""

    def __init__(
        self,
        root: Command,
        tree: HelpTree,
        *,
        help_tree: Callable[[], HelpTree] | None = None,
        unknown_command: Callable[[str], None] | None = None,
        help_usage: str = "",
    ) -> None:
        self._static_help = tree
        self._help_tree = help_tree or (lambda: tree)
        self._unknown = unknown_command
        self._help_usage = help_usage
        self._root = _compile(root, (), root.name)

    def _select(self, words: Iterable[_Token]) -> tuple[_Route, int]:
        route = self._root
        used = 0
        for token in words:
            child = route.children.get(token.value)
            if token.quoted:
                break
            if child is None:
                child = route.children.get(token.value.lower())
                if child is None or not child.command.fold_case:
                    break
            route = child
            used += 1
        return route, used

    def _show_help(self, path: tuple[str, ...]) -> None:
        tree = self._help_tree()
        if path and find_topic(tree, path) is None:
            raise CommandError("unknown help topic")
        print(render_terminal(tree, path))

    @gdb_command_guard
    def invoke(self, text: str, warn: Callable[[str], None]) -> None:
        """Run a GDB command and report argument errors through the warning callback."""
        try:
            self.run(text)
        except CommandError as exc:
            warn(str(exc))

    def run(self, text: str) -> None:
        """Validate the input and call the selected handler."""
        tokens: list[_Token] = []
        try:
            for token in _tokens(text):
                tokens.append(token)
                if not token.closed:
                    quote = "single" if token.quote == "'" else "double"
                    raise CommandError(f"unclosed {quote} quote")
        except CommandError as exc:
            route, _used = self._select(tokens)
            usage = route.command.usage or f"usage: {self._static_help.program}"
            raise CommandError(f"{usage}: {exc}") from exc

        words = [token.value for token in tokens]
        if tokens and not tokens[0].quoted and words[0].lower() == "help":
            route, used = self._select(tokens[1:])
            path = route.path if used == len(tokens) - 1 else tuple(words[1:])
            try:
                self._show_help(path)
            except CommandError as exc:
                raise CommandError(f"{self._help_usage}: {exc}") from exc
            return
        route, used = self._select(tokens)
        command = route.command
        tail = tokens[used:]
        if not tokens:
            self._show_help(())
            return
        if not used and tail[0].value not in _HELP and self._unknown is not None:
            self._unknown(tail[0].value)
            return
        try:
            if command.delegated:
                options, remaining = _transport_arguments(route, tail)
                args = route.parser.parse_args(options)
                args.argv = remaining
            else:
                args = route.parser.parse_args(_parser_arguments(route, tail))
            if command.handler is None:
                raise CommandError(
                    "unknown command" if not used else "a subcommand is required"
                )
            args.command_word = words[used - 1].lower()
            command.handler(args)
        except _HelpRequested:
            self._show_help(route.path)
        except CommandError as exc:
            usage = command.usage
            raise CommandError(f"{usage}: {exc}" if usage else str(exc)) from exc

    def complete(self, text: str, word: str | None) -> list[str]:
        """Return replacements for the current GDB word."""
        try:
            tokens = list(_tokens(text))
        except CommandError:
            return []
        partial = tokens.pop() if tokens and tokens[-1].end == len(text) else None
        prefix = partial.value if partial else ""
        if tokens and tokens[0].value.lower() == "help":
            route, used = self._select(tokens[1:])
            path = (
                route.path
                if used == len(tokens) - 1
                else tuple(token.value for token in tokens[1:])
            )
            parent = find_topic(self._static_help, path) if path else None
            topics = (
                parent.children
                if parent
                else (() if path else self._static_help.topics)
            )
            matches = _matches(prefix, _topic_names(topics))
        else:
            route, used = self._select(tokens)
            tail = tokens[used:]
            matches = _complete_arguments(route, tail, prefix, partial)
            if route is self._root and not tail:
                matches.extend(_matches(prefix, ("help",)))
                matches.extend(
                    _matches(
                        prefix,
                        (
                            topic.name
                            for topic in self._static_help.topics
                            if topic.name not in route.children
                        ),
                    )
                )
        if partial is None or word is None:
            return matches
        entered = text[partial.start :]
        if not entered.endswith(word):
            return []
        kept = entered[: len(entered) - len(word)]
        return [match[len(kept) :] for match in matches if match.startswith(kept)]


def _topic_names(topics: Iterable[HelpTopic]) -> Iterable[str]:
    for topic in topics:
        yield topic.name
        yield from topic.aliases


def _parser_arguments(route: _Route, tokens: list[_Token]) -> list[str]:
    object_selector = any(arg.object_selector for arg in route.operands)
    options = True
    for token in tokens:
        if token.value == "--" and not token.quoted:
            options = False
        elif options and token.quoted and token.value.startswith("-"):
            raise CommandError("use -- before an operand that starts with '-'")
        if object_selector:
            _require_double_quotes(token)
    return [token.value for token in tokens]


def _require_double_quotes(token: _Token) -> None:
    if token.quote == "'" and any(char.isspace() for char in token.value):
        raise CommandError(
            "enclose object names containing whitespace in double quotes"
        )


def _transport_arguments(
    route: _Route, tokens: list[_Token]
) -> tuple[list[str], list[str]]:
    options: list[str] = []
    remaining: list[str] = []
    words = iter(tokens)
    transport = True
    for token in words:
        value = token.value
        if value == "--" and not token.quoted:
            transport = False
        if value in _HELP and not token.quoted and len(tokens) == 1:
            raise _HelpRequested()
        arg = route.option(token) if transport else None
        if arg is None:
            _require_double_quotes(token)
            remaining.append(value)
        elif not arg.takes_value:
            options.append(value)
        else:
            path = next(words, None)
            if (
                path is None
                or not path.value
                or (path.value.startswith("-") and not path.quoted)
            ):
                raise CommandError(f"{value} requires a path")
            options.append(f"{value}={path.value}")
    return options, remaining


def _complete_arguments(
    route: _Route, tail: list[_Token], prefix: str, partial: _Token | None
) -> list[str]:
    used_options: set[str] = set()
    operand_count = 0
    waiting: Argument | None = None
    positional_only = False
    for token in tail:
        value = token.value
        if waiting is not None:
            if value.startswith("-") and not token.quoted:
                return []
            waiting = None
        elif positional_only:
            operand_count += 1
        elif value == "--" and not token.quoted:
            positional_only = True
        elif (arg := route.option(token)) is not None:
            used_options.add(arg.name)
            if value == arg.name and arg.takes_value:
                waiting = arg
        elif route.command.delegated or not value.startswith("-"):
            operand_count += 1
        else:
            return []
    if waiting is not None:
        return _matches(prefix, waiting.candidates()) if waiting.candidates else []
    if not route.command.delegated and operand_count > len(route.operands):
        return []
    quoted = partial is not None and partial.quoted
    if prefix.startswith("-") and not positional_only and not quoted:
        flags = [flag for flag in route.options if flag not in used_options]
        if not tail or not route.command.delegated:
            flags.extend(_HELP)
        return _matches(prefix, flags)
    children = [] if tail or quoted else _matches(prefix, route.children)
    if operand_count >= len(route.operands):
        return children
    arg = route.operands[operand_count]
    if arg.candidates is None:
        return children
    values = _matches(prefix, arg.candidates())
    if not positional_only:
        values = [value for value in values if not value.startswith("-")]
    if partial is not None and partial.quote == "'":
        return children
    if quoted:
        values = [_quote(value) for value in values]
    elif arg.object_selector:
        values = [quote_argument(value) for value in values]
    return [*children, *values]


def _quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _matches(prefix: str, candidates: Iterable[str]) -> list[str]:
    return [candidate for candidate in candidates if candidate.startswith(prefix)]


def register_gdb_command(
    gdb: Any,
    name: str,
    doc: str,
    invoke: Callable[[str], None],
    complete: Callable[[str, str | None], list[str]],
) -> None:
    """Register a GDB command with shared dispatch and completion."""

    class GdbCommand(gdb.Command):
        __doc__ = doc

        def __init__(self) -> None:
            # NOTE: Supplying a completer class disables Python completion.
            super().__init__(name, gdb.COMMAND_USER)

        def invoke(self, argument: str, from_tty: bool) -> None:  # noqa: ARG002
            invoke(argument)

        def complete(self, text: str, word: str | None) -> list[str]:
            return complete(text, word)

    GdbCommand()


DEFAULT_BACKTRACE_DEPTH = 32
BACKTRACE_DEPTH_ERROR = "--max-depth must be between 1 and 64"


def validate_backtrace_depth(value: int) -> int:
    """Return a depth in the supported range or raise ValueError."""
    if not 1 <= value <= 64:
        raise ValueError(BACKTRACE_DEPTH_ERROR)
    return value


def _backtrace_depth(value: str) -> int:
    try:
        depth = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from exc
    try:
        return validate_backtrace_depth(depth)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


BACKTRACE_DEPTH = Argument(
    "--max-depth", converter=_backtrace_depth, default=DEFAULT_BACKTRACE_DEPTH
)


def build_bootstrap_cli(
    tree: HelpTree,
    *,
    init: Callable[[argparse.Namespace], None],
    probe: Callable[[argparse.Namespace], None],
    backtrace: Callable[[argparse.Namespace], None],
    reset: Callable[[], None],
    adapter_names: Callable[[], list[str]],
    session_rtos: Callable[[], str | None],
    warn: Callable[[str], None],
) -> CommandParser:
    """Build the bootstrap tree from its lifecycle handlers and help topics."""
    json_flag = Argument("--json", action="store_true")
    routes = {
        "init": (
            init,
            (
                Argument("rtos", candidates=adapter_names),
                Argument("version"),
                Argument("--force", action="store_true"),
                Argument("--allow-unverified", action="store_true"),
                json_flag,
            ),
        ),
        "probe": (probe, (json_flag,)),
        "backtrace": (backtrace, (BACKTRACE_DEPTH, json_flag)),
        "reset": (lambda _args: reset(), ()),
        "api": (lambda args: _api_command(args, warn), (json_flag, Argument("--out"))),
    }
    commands = tuple(
        Command(
            topic.name,
            routes[topic.name][0],
            routes[topic.name][1],
            aliases=topic.aliases,
            usage=f"usage: {topic.usage[0]}",
            delegated=topic.name == "api",
            fold_case=False,
        )
        for topic in command_topics(tree)
    )
    return CommandParser(
        Command(tree.program, children=commands),
        tree,
        unknown_command=lambda token: _unknown_bootstrap(
            tree, token, session_rtos(), warn
        ),
        help_usage=f"usage: {tree.program} help [topic]",
    )


def _unknown_bootstrap(
    tree: HelpTree, token: str, rtos: str | None, warn: Callable[[str], None]
) -> None:
    program = tree.program
    topic = find_topic(tree, (token,))
    if topic is not None and topic not in command_topics(tree):
        warn(f"'{token}' is a help topic, not a command; run '{program} help {token}'")
        return
    commands = ", ".join([*(topic.name for topic in command_topics(tree)), "help"])
    message = (
        f"unknown command '{token}'; {program} takes {commands} -- kernel state is "
    )
    if rtos is None:
        warn(
            message + f"listed by the RTOS command tree, so initialize an adapter with "
            f"'{program} init <rtos> <version>' and then run '<rtos> {token}'"
        )
    else:
        warn(
            message
            + f"listed by the active RTOS command tree, so try '{rtos} {token}' or '{rtos} help'"
        )


def _api_command(args: argparse.Namespace, warn: Callable[[str], None]) -> None:
    from .api import response_json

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
