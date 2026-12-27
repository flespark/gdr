#!/usr/bin/env python3
"""Deterministic documentation gate for GDR.

Verifies document size budgets, Markdown relative links and heading anchors,
backticked repository paths in live reference documents, CHANGELOG user-facing
scope hygiene, auto-generated documentation checks, per-RTOS adapter
documentation and boundary-test completeness, and `docs/dev/` module layout,
`src/core/` inventory, hub routing, and horizontal RTOS isolation using only
the Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

if sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = None

ALL_CHECKS: tuple[str, ...] = (
    "budgets",
    "links",
    "paths",
    "changelog",
    "generated",
    "adapters",
    "modules",
)

DEFAULT_BUDGETS_REL: str = "docs/budgets.json"
DEFAULT_GENERATED_REL: str = "docs/generated.json"
_RTOS_ADAPTER_HUB_REL: str = "docs/dev/rtos-adapter.md"
_BACKTRACE_HUB_REL: str = "docs/dev/backtrace.md"
_ARCHITECTURE_REL: str = "docs/dev/architecture.md"
_DOCS_AGENTS_REL: str = "docs/AGENTS.md"
_CI_README_REL: str = "ci/README.md"
_BOUNDARY_TEST_REL: str = "tests/unit/core/test_boundary.py"

_DEV_GLOBAL_DOCS: frozenset[str] = frozenset(
    {
        "architecture.md",
        "terminology.md",
        "testing.md",
    }
)

_DEV_MODULE_DOCS: tuple[str, ...] = (
    "rtos-adapter.md",
    "runtime-output.md",
    "gdb-bridge.md",
    "elf-parser.md",
    "instruction-decoders.md",
    "backtrace.md",
    "config-and-debug.md",
)

_DEV_ALLOWED_SUBDIRS: frozenset[str] = frozenset(
    {
        "rtos-adapter",
        "backtrace",
    }
)

_HORIZONTAL_MODULE_DOCS: tuple[str, ...] = (
    "docs/dev/gdb-bridge.md",
    "docs/dev/elf-parser.md",
    "docs/dev/instruction-decoders.md",
    "docs/dev/config-and-debug.md",
)

_HORIZONTAL_RTOS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b_*(?:rt-?thread(?:_[a-z0-9_]*)?|rt_[a-z0-9_]+)\b", re.IGNORECASE),
    re.compile(
        r"\b_*(?:free-?rtos(?:_[a-z0-9_]*)?|frt_[a-z0-9_]+|tsk[a-z0-9_]+|"
        r"Queue_t|TCB_t|List_t|ListItem_t|MiniListItem_t|StreamBuffer_t|"
        r"pvOwner|pvPortMalloc|vTaskStartScheduler|pxCurrentTCB[a-z0-9_]*)\b",
        re.IGNORECASE,
    ),
    re.compile(r"`(?:rtt|frt)\s", re.IGNORECASE),
)

_ADAPTER_REGISTRY_NAMES: frozenset[str] = frozenset(
    {
        "_RTOS_CLI_PREFIX",
        "ADAPTERS",
        "_ADAPTERS",
        "RTOS_ADAPTERS",
    }
)

_ADAPTER_HUB_DOCS: tuple[str, ...] = (
    "docs/dev/architecture.md",
    "docs/dev/testing.md",
    "docs/user/en/reference/support-matrix.md",
    "docs/user/zh/reference/support-matrix.md",
)

_ZENSICAL_LOCALE_CONFIGS: tuple[tuple[str, str], ...] = (
    ("en", "zensical.toml"),
    ("zh", "zensical.zh.toml"),
)

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pi",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "env",
        "node_modules",
        "plans",
        "ref",
        "site",
        "tmp",
        "venv",
    }
)

EXCLUDED_REL_PREFIXES: tuple[str, ...] = (
    "ci/.cache",
    "openspec/changes",
    "vscode/dist",
    "vscode/resources/gdr",
)

EXCLUDED_REL_FILES: frozenset[str] = frozenset()

EXTERNAL_LINK_SCHEMES: tuple[str, ...] = (
    "http://",
    "https://",
    "mailto:",
    "conversation://",
    "file://",
    "ftp://",
    "tel:",
    "data:",
)

KNOWN_REPO_PREFIXES: tuple[str, ...] = (
    "src/",
    "core/",
    "rtthread/",
    "freertos/",
    "tests/",
    "ci/",
    "docs/",
    "vscode/",
    ".github/",
    ".agents/",
    ".vale/",
)

EXPLICIT_ROOT_FILES: frozenset[str] = frozenset(
    {
        ".cnb.yml",
        ".pre-commit-config.yaml",
        ".vale.ini",
        "AGENTS.md",
        "CHANGELOG.md",
        "README.md",
        "README.zh-CN.md",
        "pyproject.toml",
        "zensical.toml",
        "zensical.zh.toml",
    }
)

GENERATED_OR_IGNORED_PATH_PREFIXES: tuple[str, ...] = (
    "ci/.cache",
    "dist",
    "site",
    "vscode/dist",
    "vscode/resources/gdr",
)

PATHS_SKIP_FILES: frozenset[str] = frozenset({"docs/AGENTS.md"})

_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_ATX_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})[ \t]+(.+?)(?:[ \t]+#+[ \t]*)?$")
_SETEXT_UNDERLINE_RE = re.compile(r"^\s{0,3}(=+|-+)[ \t]*$")
_HTML_ANCHOR_RE = re.compile(
    r"""<a\b[^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_REF_LINK_DEF_RE = re.compile(r"^\s{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>\n]+)>|([^\s]+))")
_INLINE_LINK_MD_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->")
_PLACEHOLDER_CHARS_RE = re.compile(r"[*?{}<>\[\]]|\.\.\.")
_VSIX_ARTIFACT_RE = re.compile(r"^vscode/[^/]+\.vsix$")
_CI_LANE_COORD_RE = re.compile(
    r"^(?:freertos|rtthread)/"
    r"(?:microbit|mps2-an\d+|cortex-a9|rv32|rv64|qemu-virt-rv(?:32|64))/"
    r"(?:\d+\.\d+\.\d+(?:/[a-z0-9_-]+)?(?:/opt-(?:O0|Og|O2|O3|Os|Ofast))?|[a-z0-9_-]+)$"
)
_CHANGELOG_SECTION_RE = re.compile(r"^##\s+\[([^\]]+)\]")

_CHANGELOG_NOISE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "fixture path or internal CI directory reference",
        re.compile(
            r"\b(?:ci/fixture|ci/checks|ci/testing|ci/test\.py|"
            r"tests/unit|tests/integration)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "CI pipeline or pre-commit hook change",
        re.compile(
            r"\b(?:pre-commit|github\s+actions|cnb\s+pipeline|ci\s+pipeline|"
            r"ci\s+workflow|ci\s+lane|workflow_dispatch)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "internal linter, gate, or test-fix note",
        re.compile(
            r"\b(?:unit\s+tests?|integration\s+tests?|pytest|ruff|pyright|"
            r"markdownlint|vale|docs_gate|flak(?:e|y|iness)|"
            r"test[- ]?fix(?:es)?|fixture\s+patch(?:es)?|test\s+harness)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class Violation:
    """One deterministic documentation gate failure."""

    path: str
    line: int
    rule: str
    message: str

    def format(self) -> str:
        """Render the violation in ``path:line: [rule] message`` format."""
        return f"{self.path}:{self.line}: [{self.rule}] {self.message}"


@dataclass(frozen=True)
class GateReport:
    """Summary of a completed gate run."""

    checks_run: tuple[str, ...]
    violations: tuple[Violation, ...]
    files_scanned: int
    generated_status: str | None = None

    @property
    def ok(self) -> bool:
        """Return ``True`` when no violations were recorded."""
        return not self.violations


def _is_excluded_rel(rel_posix: str) -> bool:
    if rel_posix in EXCLUDED_REL_FILES:
        return True
    return any(
        rel_posix == prefix or rel_posix.startswith(prefix + "/")
        for prefix in EXCLUDED_REL_PREFIXES
    )


def iter_markdown_files(root: Path) -> list[Path]:
    """Return sorted repository Markdown files under *root*, skipping ignored trees."""
    results: list[Path] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(root_resolved)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in EXCLUDED_DIR_NAMES:
                continue
            rel_sub = (rel_dir / dirname).as_posix()
            if _is_excluded_rel(rel_sub):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if not filename.lower().endswith(".md"):
                continue
            rel_file = (rel_dir / filename).as_posix()
            if _is_excluded_rel(rel_file):
                continue
            results.append(current_dir / filename)
    results.sort()
    return results


def _iter_non_fenced_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(1-based lineno, line)`` outside fenced code blocks."""
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if fence_char:
            stripped = line.lstrip()
            if (
                stripped.startswith(fence_char * fence_len)
                and stripped.strip(fence_char).strip() == ""
            ):
                fence_char = ""
                fence_len = 0
            continue
        match = _FENCE_OPEN_RE.match(line)
        if match is not None:
            marker, info = match.group(1), match.group(2)
            # NOTE: CommonMark forbids backticks in a backtick fence info string;
            # such lines are inline code spans rather than code fence openers.
            if marker[0] == "`" and "`" in info:
                yield lineno, line
                continue
            fence_char = marker[0]
            fence_len = len(marker)
            continue
        yield lineno, line


def _split_inline_code(line: str) -> list[tuple[bool, str]]:
    """Split *line* into ``(is_code_span, segment)`` segments."""
    segments: list[tuple[bool, str]] = []
    plain_start = 0
    pos = 0
    length = len(line)
    while pos < length:
        if line[pos] != "`":
            pos += 1
            continue
        run_end = pos
        while run_end < length and line[run_end] == "`":
            run_end += 1
        tick_count = run_end - pos
        search = run_end
        closing_start = -1
        while search < length:
            next_tick = line.find("`", search)
            if next_tick == -1:
                break
            close_end = next_tick
            while close_end < length and line[close_end] == "`":
                close_end += 1
            if close_end - next_tick == tick_count:
                closing_start = next_tick
                break
            search = close_end
        if closing_start == -1:
            pos = run_end
            continue
        if pos > plain_start:
            segments.append((False, line[plain_start:pos]))
        content = line[run_end:closing_start]
        if (
            len(content) >= 2
            and content.startswith(" ")
            and content.endswith(" ")
            and content.strip(" ")
        ):
            content = content[1:-1]
        segments.append((True, content))
        pos = closing_start + tick_count
        plain_start = pos
    if plain_start < length:
        segments.append((False, line[plain_start:]))
    return segments


def _mask_inline_code(line: str) -> str:
    """Replace inline code spans with underscores of equal length."""
    parts: list[str] = []
    for is_code, segment in _split_inline_code(line):
        if is_code:
            parts.append("_" * (len(segment) + 2))
        else:
            parts.append(segment)
    return "".join(parts)


def _strip_html_comments_by_line(
    lines: Iterable[tuple[int, str]],
) -> Iterator[tuple[int, str]]:
    """Strip single-line and multi-line HTML comments while preserving line numbers."""
    in_comment = False
    for lineno, line in lines:
        current = line
        if in_comment:
            end_idx = current.find("-->")
            if end_idx == -1:
                continue
            current = current[end_idx + 3 :]
            in_comment = False
        current = _HTML_COMMENT_RE.sub("", current)
        start_idx = current.find("<!--")
        if start_idx != -1:
            current = current[:start_idx]
            in_comment = True
        yield lineno, current


def slugify_github_heading(raw_heading: str) -> str:
    """Compute a GitHub-style Markdown anchor slug for *raw_heading*."""
    text = _INLINE_LINK_MD_RE.sub(r"\1", raw_heading)
    text = _HTML_TAG_RE.sub("", text)
    text = text.replace("`", "").replace("*", "").replace("~", "")
    text = text.strip().lower()
    kept = [
        ch
        for ch in text
        if ch in (" ", "-", "_") or unicodedata.category(ch)[0] in ("L", "M", "N")
    ]
    return "".join(kept).replace(" ", "-")


def extract_heading_anchors(text: str) -> set[str]:
    """Return all GitHub-style heading and explicit HTML anchor ids in *text*."""
    anchors: set[str] = set()
    seen_slugs: set[str] = set()
    prev_lineno = -1
    prev_line = ""

    def _register_heading(raw: str) -> None:
        base = slugify_github_heading(raw)
        if not base:
            return
        candidate = base
        suffix = 1
        while candidate in seen_slugs:
            candidate = f"{base}-{suffix}"
            suffix += 1
        seen_slugs.add(candidate)
        anchors.add(candidate)

    for lineno, line in _iter_non_fenced_lines(text):
        for anchor_match in _HTML_ANCHOR_RE.finditer(line):
            anchors.add(anchor_match.group(1).strip().lower())

        atx = _ATX_HEADING_RE.match(line)
        if atx is not None:
            _register_heading(atx.group(2))
            prev_lineno = -1
            prev_line = ""
            continue

        if (
            prev_lineno == lineno - 1
            and prev_line.strip()
            and not prev_line.lstrip().startswith(("-", "*", "+", ">", "|"))
            and _SETEXT_UNDERLINE_RE.match(line) is not None
        ):
            _register_heading(prev_line.strip())
            prev_lineno = -1
            prev_line = ""
            continue

        prev_lineno = lineno
        prev_line = line

    return anchors


def _parse_link_destination(raw_dest: str) -> str:
    dest = raw_dest.strip()
    if not dest:
        return ""
    if dest.startswith("<"):
        close = dest.find(">")
        if close != -1:
            return dest[1:close].strip()
    return dest.split(None, 1)[0]


def _extract_links_from_line(line: str) -> list[str]:
    """Return raw link destinations from inline and reference definitions on *line*."""
    masked = _mask_inline_code(line)
    targets: list[str] = []

    ref_match = _REF_LINK_DEF_RE.match(masked)
    if ref_match is not None:
        ref_target = ref_match.group(2) or ref_match.group(3) or ""
        if ref_target:
            targets.append(ref_target)
        return targets

    pos = 0
    length = len(masked)
    while pos < length:
        bracket_open = masked.find("[", pos)
        if bracket_open == -1:
            break
        depth = 0
        cursor = bracket_open
        bracket_close = -1
        while cursor < length:
            ch = masked[cursor]
            if ch == "\\" and cursor + 1 < length:
                cursor += 2
                continue
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    bracket_close = cursor
                    break
            cursor += 1
        if bracket_close == -1:
            break
        if bracket_close + 1 >= length or masked[bracket_close + 1] != "(":
            pos = bracket_close + 1
            continue

        paren_start = bracket_close + 2
        paren_depth = 1
        p_cursor = paren_start
        while p_cursor < length and paren_depth > 0:
            ch = masked[p_cursor]
            if ch == "\\" and p_cursor + 1 < length:
                p_cursor += 2
                continue
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
            p_cursor += 1
        if paren_depth != 0:
            pos = paren_start
            continue
        raw_dest = line[paren_start : p_cursor - 1]
        dest = _parse_link_destination(raw_dest)
        if dest:
            targets.append(dest)
        pos = p_cursor
    return targets


def check_budgets(root: Path, budgets_path: Path) -> list[Violation]:
    """Verify budgeted hub documents against ``max_words`` ceilings."""
    violations: list[Violation] = []
    root_resolved = root.resolve()
    try:
        budgets_rel = budgets_path.resolve().relative_to(root_resolved).as_posix()
    except ValueError:
        budgets_rel = budgets_path.as_posix()

    if not budgets_path.is_file():
        return [
            Violation(
                budgets_rel,
                1,
                "budgets",
                "budgets manifest is missing",
            )
        ]

    try:
        manifest = json.loads(budgets_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [
            Violation(
                budgets_rel,
                1,
                "budgets",
                f"invalid budgets manifest JSON: {exc}",
            )
        ]

    documents = manifest.get("documents") if isinstance(manifest, dict) else None
    if not isinstance(documents, dict):
        return [
            Violation(
                budgets_rel,
                1,
                "budgets",
                "budgets manifest must define a 'documents' object",
            )
        ]

    for rel_path, spec in documents.items():
        if not isinstance(rel_path, str) or not isinstance(spec, dict):
            violations.append(
                Violation(
                    budgets_rel,
                    1,
                    "budgets",
                    f"invalid budget entry for {rel_path!r}",
                )
            )
            continue

        optional = bool(spec.get("optional", False))
        doc_path = root_resolved / rel_path
        if not doc_path.is_file():
            if not optional:
                violations.append(
                    Violation(
                        rel_path,
                        1,
                        "budgets",
                        "budgeted document is missing at HEAD",
                    )
                )
            continue

        text = doc_path.read_text(encoding="utf-8")
        word_count = len(text.split())

        max_words = spec.get("max_words")
        if (
            isinstance(max_words, bool)
            or not isinstance(max_words, int)
            or max_words <= 0
        ):
            violations.append(
                Violation(
                    budgets_rel,
                    1,
                    "budgets",
                    f"budget entry for '{rel_path}' must define a positive integer 'max_words'",
                )
            )
            continue
        if word_count > max_words:
            violations.append(
                Violation(
                    rel_path,
                    1,
                    "budgets",
                    f"word count {word_count} exceeds budget {max_words}; "
                    "relocate child detail to its owning child doc and link it, "
                    "then condense filler prose without dropping technical propositions",
                )
            )

    return violations


def check_links(root: Path, md_files: Sequence[Path]) -> list[Violation]:
    """Verify every relative Markdown link path and ``#anchor`` resolves at HEAD."""
    violations: list[Violation] = []
    root_resolved = root.resolve()
    anchor_cache: dict[Path, set[str]] = {}

    def _get_anchors(target_file: Path) -> set[str]:
        cached = anchor_cache.get(target_file)
        if cached is not None:
            return cached
        anchors = extract_heading_anchors(target_file.read_text(encoding="utf-8"))
        anchor_cache[target_file] = anchors
        return anchors

    for md_file in md_files:
        rel_md = md_file.resolve().relative_to(root_resolved).as_posix()
        text = md_file.read_text(encoding="utf-8")
        lines = _strip_html_comments_by_line(_iter_non_fenced_lines(text))

        for lineno, line in lines:
            for target in _extract_links_from_line(line):
                lower = target.lower()
                if lower.startswith(EXTERNAL_LINK_SCHEMES):
                    continue

                if "#" in target:
                    raw_path, raw_fragment = target.split("#", 1)
                else:
                    raw_path, raw_fragment = target, None

                path_part = unquote(raw_path.split("?", 1)[0])
                fragment = (
                    unquote(raw_fragment).lower() if raw_fragment is not None else None
                )

                if path_part == "":
                    resolved_target = md_file.resolve()
                elif path_part.startswith("/"):
                    resolved_target = (root_resolved / path_part.lstrip("/")).resolve()
                else:
                    resolved_target = (md_file.parent / path_part).resolve()

                try:
                    target_rel = resolved_target.relative_to(root_resolved).as_posix()
                    inside_root = True
                except ValueError:
                    target_rel = resolved_target.as_posix()
                    inside_root = False

                if not inside_root or not resolved_target.exists():
                    violations.append(
                        Violation(
                            rel_md,
                            lineno,
                            "links",
                            f"broken relative link '{target}' (missing '{target_rel}')",
                        )
                    )
                    continue

                if (
                    fragment
                    and resolved_target.is_file()
                    and resolved_target.suffix.lower() == ".md"
                ):
                    anchors = _get_anchors(resolved_target)
                    if fragment not in anchors:
                        violations.append(
                            Violation(
                                rel_md,
                                lineno,
                                "links",
                                f"broken anchor '#{raw_fragment}' in '{target_rel}'",
                            )
                        )

    return violations


def _iter_paths_check_files(root: Path, md_files: Sequence[Path]) -> list[Path]:
    """Select live reference documents subject to backticked repo-path verification."""
    root_resolved = root.resolve()
    selected: list[Path] = []
    for md_file in md_files:
        rel = md_file.resolve().relative_to(root_resolved).as_posix()
        if rel in PATHS_SKIP_FILES:
            continue
        if (
            rel in ("AGENTS.md", "ci/README.md")
            or rel.startswith("docs/")
            or (rel.startswith("ci/fixture/") and rel.endswith("/README.md"))
        ):
            selected.append(md_file)
    return selected


def _is_checked_repo_path(span: str) -> bool:
    if not span or any(ch.isspace() for ch in span):
        return False
    if _PLACEHOLDER_CHARS_RE.search(span):
        return False
    if _VSIX_ARTIFACT_RE.match(span):
        return False
    if _CI_LANE_COORD_RE.match(span):
        return False
    if any(
        span == prefix or span.startswith(f"{prefix}/")
        for prefix in GENERATED_OR_IGNORED_PATH_PREFIXES
    ):
        return False
    return span in EXPLICIT_ROOT_FILES or span.startswith(KNOWN_REPO_PREFIXES)


def check_paths(root: Path, md_files: Sequence[Path]) -> list[Violation]:
    """Verify concrete backticked repo-relative paths exist at HEAD."""
    violations: list[Violation] = []
    root_resolved = root.resolve()

    for md_file in _iter_paths_check_files(root_resolved, md_files):
        rel_md = md_file.resolve().relative_to(root_resolved).as_posix()
        text = md_file.read_text(encoding="utf-8")
        lines = _strip_html_comments_by_line(_iter_non_fenced_lines(text))

        for lineno, line in lines:
            for is_code, segment in _split_inline_code(line):
                if not is_code:
                    continue
                candidate = segment.strip()
                if "#" in candidate:
                    candidate = candidate.split("#", 1)[0]
                if not _is_checked_repo_path(candidate):
                    continue
                target = root_resolved / candidate.rstrip("/")
                if not target.exists():
                    violations.append(
                        Violation(
                            rel_md,
                            lineno,
                            "paths",
                            f"backticked repo path '{candidate}' does not exist at HEAD",
                        )
                    )

    return violations


def check_changelog(root: Path) -> list[Violation]:
    """Flag internal CI, fixture, or test-fix entries in ``CHANGELOG.md``."""
    changelog_path = root.resolve() / "CHANGELOG.md"
    if not changelog_path.is_file():
        return []

    violations: list[Violation] = []
    text = changelog_path.read_text(encoding="utf-8")
    in_section = False

    for lineno, line in _iter_non_fenced_lines(text):
        section_match = _CHANGELOG_SECTION_RE.match(line)
        if section_match is not None:
            in_section = True
            continue
        if not in_section:
            continue
        if line.lstrip().startswith("<!--"):
            continue
        for reason, pattern in _CHANGELOG_NOISE_PATTERNS:
            match = pattern.search(line)
            if match is not None:
                violations.append(
                    Violation(
                        "CHANGELOG.md",
                        lineno,
                        "changelog",
                        f"non-user-facing entry ({reason}: '{match.group(0)}'); "
                        "keep CHANGELOG.md restricted to user-visible changes",
                    )
                )
                break

    return violations


def check_generated(root: Path) -> tuple[list[Violation], str]:
    """Run configured auto-generated documentation freshness checks when present."""
    root_resolved = root.resolve()
    manifest_path = root_resolved / DEFAULT_GENERATED_REL
    violations: list[Violation] = []

    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return (
                [
                    Violation(
                        DEFAULT_GENERATED_REL,
                        1,
                        "generated",
                        f"invalid generated-docs manifest JSON: {exc}",
                    )
                ],
                "error",
            )
        generators = manifest.get("generators") if isinstance(manifest, dict) else None
        if not isinstance(generators, list):
            return (
                [
                    Violation(
                        DEFAULT_GENERATED_REL,
                        1,
                        "generated",
                        "manifest must define a 'generators' list",
                    )
                ],
                "error",
            )
        for entry in generators:
            if not isinstance(entry, dict):
                violations.append(
                    Violation(
                        DEFAULT_GENERATED_REL,
                        1,
                        "generated",
                        f"invalid generator entry: {entry!r}",
                    )
                )
                continue
            name = str(entry.get("name", "unnamed"))
            command = entry.get("command")
            outputs = entry.get("outputs", [])
            if isinstance(outputs, list):
                violations.extend(
                    Violation(
                        output,
                        1,
                        "generated",
                        f"generated output for '{name}' is missing",
                    )
                    for output in outputs
                    if isinstance(output, str) and not (root_resolved / output).exists()
                )
            if (
                isinstance(command, list)
                and command
                and all(isinstance(part, str) for part in command)
            ):
                resolved_command = (
                    [sys.executable, *command[1:]]
                    if command[0] == "python3"
                    else command
                )
                proc = subprocess.run(
                    resolved_command,
                    cwd=root_resolved,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout).strip().splitlines()
                    summary = detail[0] if detail else f"exit code {proc.returncode}"
                    violations.append(
                        Violation(
                            DEFAULT_GENERATED_REL,
                            1,
                            "generated",
                            f"generator '{name}' check failed: {summary}",
                        )
                    )
        return violations, f"{len(generators)} generator(s)"

    return [], "skipped (0 configured)"


def _adapter_err(path: str, message: str) -> Violation:
    return Violation(path, 1, "adapters", message)


def _normalize_adapter_name(raw: str) -> str | None:
    name = raw.strip().lower()
    if name and name.isidentifier():
        return name
    return None


def _extract_dict_string_keys(node: ast.AST) -> set[str]:
    if not isinstance(node, ast.Dict):
        return set()
    found: set[str] = set()
    for key in node.keys:
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            name = _normalize_adapter_name(key.value)
            if name is not None:
                found.add(name)
    return found


def discover_adapters(root: Path) -> tuple[tuple[str, ...], list[Violation]]:
    """Discover registered RTOS adapter package names statically from ``src/gdr.py``."""
    gdr_path = root.resolve() / "src" / "gdr.py"
    if not gdr_path.is_file():
        return (), [_adapter_err("src/gdr.py", "entry point 'src/gdr.py' is missing")]
    try:
        tree = ast.parse(gdr_path.read_text(encoding="utf-8"), filename=str(gdr_path))
    except (OSError, SyntaxError) as exc:
        return (), [_adapter_err("src/gdr.py", f"unable to parse src/gdr.py: {exc}")]

    found: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id in _ADAPTER_REGISTRY_NAMES
                ):
                    found.update(_extract_dict_string_keys(stmt.value))
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id in _ADAPTER_REGISTRY_NAMES
            and stmt.value is not None
        ):
            found.update(_extract_dict_string_keys(stmt.value))
        elif isinstance(stmt, ast.FunctionDef):
            if stmt.name == "_register_probes":
                for node in ast.walk(stmt):
                    if isinstance(node, ast.ImportFrom) and node.module:
                        parts = node.module.split(".")
                        if (
                            len(parts) >= 2
                            and parts[0] != "core"
                            and parts[-1] == "layout"
                        ):
                            name = _normalize_adapter_name(parts[0])
                            if name is not None:
                                found.add(name)
            elif stmt.name == "_setup_rtos":
                for node in ast.walk(stmt):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id.startswith("_setup_")
                        and node.func.id != "_setup_rtos"
                    ):
                        name = _normalize_adapter_name(
                            node.func.id.removeprefix("_setup_")
                        )
                        if name is not None:
                            found.add(name)

            for node in ast.walk(stmt):
                if not isinstance(node, ast.Call):
                    continue
                callee = node.func
                is_register = (
                    isinstance(callee, ast.Name) and callee.id == "register"
                ) or (isinstance(callee, ast.Attribute) and callee.attr == "register")
                if not is_register:
                    continue
                for kw in node.keywords:
                    if (
                        kw.arg == "rtos"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str)
                    ):
                        name = _normalize_adapter_name(kw.value.value)
                        if name is not None:
                            found.add(name)

    adapters = tuple(sorted(found))
    if not adapters:
        return (
            (),
            [
                _adapter_err(
                    "src/gdr.py",
                    "no registered RTOS adapters discovered in src/gdr.py via AST",
                )
            ],
        )
    return adapters, []


def _extract_markdown_resolved_targets(md_file: Path, root: Path) -> set[Path]:
    """Return resolved local link destinations referenced by *md_file*."""
    root_resolved = root.resolve()
    md_resolved = md_file.resolve()
    text = md_resolved.read_text(encoding="utf-8")
    resolved: set[Path] = set()
    for _lineno, line in _strip_html_comments_by_line(_iter_non_fenced_lines(text)):
        for target in _extract_links_from_line(line):
            if target.lower().startswith(EXTERNAL_LINK_SCHEMES):
                continue
            path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not path_part:
                continue
            base = root_resolved if path_part.startswith("/") else md_resolved.parent
            resolved.add((base / path_part.lstrip("/")).resolve())
    return resolved


def _strip_toml_comments(text: str) -> str:
    """Strip TOML ``#`` comments outside quoted strings."""
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        quote = ""
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if quote:
                if quote == '"' and escaped:
                    escaped = False
                elif quote == '"' and ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = ""
            elif ch in ('"', "'"):
                quote = ch
            elif ch == "#":
                cut = idx
                break
        cleaned_lines.append(line[:cut])
    return "\n".join(cleaned_lines)


def _extract_toml_nav_paths_fallback(text: str) -> set[str] | None:
    """Extract ``project.nav`` target paths from TOML text on Python 3.10."""
    stripped = _strip_toml_comments(text)
    match = re.search(r"\bnav\s*=\s*\[", stripped)
    if match is None:
        return None
    start = match.end() - 1
    depth = 0
    quote = ""
    escaped = False
    end = -1
    for idx in range(start, len(stripped)):
        ch = stripped[idx]
        if quote:
            if quote == '"' and escaped:
                escaped = False
            elif quote == '"' and ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                end = idx
                break
    if end == -1:
        return None
    nav_block = stripped[start : end + 1]
    paths: set[str] = set()
    for val_match in re.finditer(
        r'=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\']*)\')', nav_block
    ):
        raw = (
            val_match.group(1) if val_match.group(1) is not None else val_match.group(2)
        )
        if raw:
            paths.add(Path(raw).as_posix())
    return paths


def _collect_nav_strings(value: object, out: set[str]) -> None:
    if isinstance(value, str):
        out.add(Path(value).as_posix())
    elif isinstance(value, list):
        for item in value:
            _collect_nav_strings(item, out)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_nav_strings(item, out)


def _load_zensical_nav_paths(
    root: Path, config_rel: str
) -> tuple[set[str] | None, list[Violation]]:
    """Return all Markdown target paths listed under ``project.nav`` in *config_rel*."""
    config_path = root.resolve() / config_rel
    if not config_path.is_file():
        return None, [_adapter_err(config_rel, "Zensical config file is missing")]
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, [
            _adapter_err(config_rel, f"unable to read Zensical config: {exc}")
        ]

    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except ValueError as exc:
            return None, [
                _adapter_err(config_rel, f"invalid Zensical config TOML: {exc}")
            ]
        project = data.get("project") if isinstance(data, dict) else None
        nav = project.get("nav") if isinstance(project, dict) else None
        if not isinstance(nav, list):
            return None, [
                _adapter_err(
                    config_rel, "Zensical config must define a 'project.nav' list"
                )
            ]
        paths: set[str] = set()
        _collect_nav_strings(nav, paths)
        return paths, []

    fallback_paths = _extract_toml_nav_paths_fallback(text)
    if fallback_paths is None:
        return None, [
            _adapter_err(config_rel, "Zensical config must define a 'project.nav' list")
        ]
    return fallback_paths, []


def _load_generated_outputs(root: Path) -> tuple[set[str] | None, list[Violation]]:
    """Return normalized output paths declared across ``docs/generated.json``."""
    manifest_path = root.resolve() / DEFAULT_GENERATED_REL
    if not manifest_path.is_file():
        return None, [
            _adapter_err(DEFAULT_GENERATED_REL, "generated-docs manifest is missing")
        ]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [
            _adapter_err(
                DEFAULT_GENERATED_REL, f"invalid generated-docs manifest JSON: {exc}"
            )
        ]
    generators = manifest.get("generators") if isinstance(manifest, dict) else None
    if not isinstance(generators, list):
        return None, [
            _adapter_err(
                DEFAULT_GENERATED_REL, "manifest must define a 'generators' list"
            )
        ]
    outputs = {
        Path(item).as_posix()
        for entry in generators
        if isinstance(entry, dict) and isinstance(entry.get("outputs"), list)
        for item in entry["outputs"]
        if isinstance(item, str) and item.strip()
    }
    return outputs, []


def _text_references_adapter(text: str, rtos: str) -> bool:
    """Return ``True`` when *text* mentions *rtos* outside HTML comments."""
    visible = "\n".join(
        line
        for _lineno, line in _strip_html_comments_by_line(
            enumerate(text.splitlines(), 1)
        )
    ).lower()
    pattern = re.compile(rf"(?<![a-z0-9]){re.escape(rtos)}(?![a-z0-9])")
    if pattern.search(visible) is not None:
        return True
    return pattern.search(re.sub(r"(?<=[a-z])-(?=[a-z])", "", visible)) is not None


def _ast_strings(node: ast.AST) -> set[str]:
    return {
        sub.value
        for sub in ast.walk(node)
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
    }


def _ident_mentions_rtos(ident: str, rtos: str) -> bool:
    normalized = ident.replace("_", " ").lower()
    return (
        re.search(rf"(?<![a-z0-9]){re.escape(rtos)}(?![a-z0-9])", normalized)
        is not None
    )


def _func_mentions_rtos(
    fn: ast.FunctionDef, rtos: str, module_bindings: dict[str, ast.AST]
) -> bool:
    if _ident_mentions_rtos(fn.name, rtos):
        return True
    pattern = re.compile(rf"(?<![a-z0-9]){re.escape(rtos)}(?![a-z0-9])", re.IGNORECASE)
    if any(pattern.search(literal) is not None for literal in _ast_strings(fn)):
        return True
    for name in {sub.id for sub in ast.walk(fn) if isinstance(sub, ast.Name)}:
        if _ident_mentions_rtos(name, rtos):
            return True
        bound = module_bindings.get(name)
        if bound is not None and any(
            pattern.search(literal) is not None for literal in _ast_strings(bound)
        ):
            return True
    return False


def _check_boundary_test_isolation(
    root: Path, adapters: Sequence[str]
) -> list[Violation]:
    """Verify ``tests/unit/core/test_boundary.py`` guards ``core/`` against each adapter."""
    test_path = root.resolve() / _BOUNDARY_TEST_REL
    if not test_path.is_file():
        return [_adapter_err(_BOUNDARY_TEST_REL, "core boundary test file is missing")]
    try:
        tree = ast.parse(test_path.read_text(encoding="utf-8"), filename=str(test_path))
    except (OSError, SyntaxError) as exc:
        return [
            _adapter_err(
                _BOUNDARY_TEST_REL, f"unable to parse core boundary test file: {exc}"
            )
        ]

    module_bindings: dict[str, ast.AST] = {}
    core_source_tests: list[ast.FunctionDef] = []
    core_import_tests: list[ast.FunctionDef] = []

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    module_bindings[target.id] = stmt.value
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            module_bindings[stmt.target.id] = stmt.value
        elif isinstance(stmt, ast.FunctionDef) and stmt.name.startswith("test_"):
            referenced = {sub.id for sub in ast.walk(stmt) if isinstance(sub, ast.Name)}
            if not (stmt.name.startswith("test_core_") or "_CORE_DIR" in referenced):
                continue
            checks_imports = "import" in stmt.name.lower() or any(
                isinstance(sub, ast.Attribute) and sub.attr in ("Import", "ImportFrom")
                for sub in ast.walk(stmt)
            )
            (core_import_tests if checks_imports else core_source_tests).append(stmt)

    violations: list[Violation] = []
    for rtos in adapters:
        for group, desc in (
            (core_source_tests, "core-source coupling"),
            (core_import_tests, "core-import isolation"),
        ):
            if not any(_func_mentions_rtos(fn, rtos, module_bindings) for fn in group):
                violations.append(
                    _adapter_err(
                        _BOUNDARY_TEST_REL, f"missing {desc} guard referencing '{rtos}'"
                    )
                )
    return violations


def check_adapters(root: Path) -> list[Violation]:
    """Verify docs, generated references, nav, and core-isolation tests per registered adapter."""
    root_resolved = root.resolve()
    adapters, discovery_violations = discover_adapters(root_resolved)
    if discovery_violations:
        return discovery_violations

    violations: list[Violation] = []

    def _load_links(rel: str, label: str) -> set[Path] | None:
        path = root_resolved / rel
        if path.is_file():
            return _extract_markdown_resolved_targets(path, root_resolved)
        violations.append(_adapter_err(rel, f"{label} is missing"))
        return None

    rtos_adapter_links = _load_links(_RTOS_ADAPTER_HUB_REL, "RTOS adapter hub document")
    backtrace_links = _load_links(_BACKTRACE_HUB_REL, "backtrace hub document")
    ci_links = _load_links(_CI_README_REL, "CI overview document")

    gen_outputs, gen_violations = _load_generated_outputs(root_resolved)
    violations.extend(gen_violations)

    zensical_navs: dict[str, set[str] | None] = {}
    for _locale, config_rel in _ZENSICAL_LOCALE_CONFIGS:
        nav_paths, nav_violations = _load_zensical_nav_paths(root_resolved, config_rel)
        zensical_navs[config_rel] = nav_paths
        violations.extend(nav_violations)

    hub_texts: dict[str, str | None] = {}
    for hub_rel in _ADAPTER_HUB_DOCS:
        hub_path = root_resolved / hub_rel
        if hub_path.is_file():
            hub_texts[hub_rel] = hub_path.read_text(encoding="utf-8")
        else:
            hub_texts[hub_rel] = None
            violations.append(
                _adapter_err(hub_rel, "adapter reference hub document is missing")
            )

    for rtos in adapters:
        for rel, hub_rel, hub_links, desc in (
            (
                f"docs/dev/rtos-adapter/{rtos}.md",
                _RTOS_ADAPTER_HUB_REL,
                rtos_adapter_links,
                "per-adapter RTOS reference document",
            ),
            (
                f"docs/dev/backtrace/{rtos}.md",
                _BACKTRACE_HUB_REL,
                backtrace_links,
                "per-adapter backtrace reference document",
            ),
            (
                f"ci/fixture/{rtos}/README.md",
                _CI_README_REL,
                ci_links,
                "fixture README",
            ),
        ):
            target = (root_resolved / rel).resolve()
            if not target.is_file():
                violations.append(
                    _adapter_err(rel, f"missing {desc} for adapter '{rtos}'")
                )
            if hub_links is not None and target not in hub_links:
                violations.append(
                    _adapter_err(
                        hub_rel, f"missing link to '{rel}' for adapter '{rtos}'"
                    )
                )

        for locale, config_rel in _ZENSICAL_LOCALE_CONFIGS:
            gen_rel = f"docs/user/{locale}/reference/generated/{rtos}.md"
            if not (root_resolved / gen_rel).is_file():
                violations.append(
                    _adapter_err(
                        gen_rel,
                        f"missing generated {locale.upper()} CLI reference for adapter '{rtos}'",
                    )
                )
            if gen_outputs is not None and gen_rel not in gen_outputs:
                violations.append(
                    _adapter_err(
                        DEFAULT_GENERATED_REL,
                        f"missing generated output '{gen_rel}' for adapter '{rtos}'",
                    )
                )
            nav_rel = f"reference/generated/{rtos}.md"
            nav_paths = zensical_navs.get(config_rel)
            if nav_paths is not None and nav_rel not in nav_paths:
                violations.append(
                    _adapter_err(
                        config_rel,
                        f"missing nav entry '{nav_rel}' for adapter '{rtos}'",
                    )
                )

        for hub_rel in _ADAPTER_HUB_DOCS:
            hub_text = hub_texts[hub_rel]
            if hub_text is not None and not _text_references_adapter(hub_text, rtos):
                violations.append(
                    _adapter_err(hub_rel, f"missing reference to adapter '{rtos}'")
                )

    violations.extend(_check_boundary_test_isolation(root_resolved, adapters))
    return violations


def _module_err(path: str, message: str, *, line: int = 1) -> Violation:
    return Violation(path, line, "modules", message)


def _extract_core_inventory_entries(arch_text: str) -> set[str]:
    """Extract backticked ``src/core/`` file paths from the ``### `src/core/` `` table."""
    entries: set[str] = set()
    in_core_section = False
    for _lineno, line in _iter_non_fenced_lines(arch_text):
        atx = _ATX_HEADING_RE.match(line)
        if atx is not None:
            level = len(atx.group(1))
            heading = atx.group(2)
            if level == 3 and "`src/core/`" in heading:
                in_core_section = True
                continue
            if in_core_section and level <= 3:
                break
            continue
        if not in_core_section:
            continue
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not cells:
            continue
        first_cell = cells[0]
        if first_cell.lower() == "module" or set(first_cell) <= {"-", ":", " "}:
            continue
        for is_code, segment in _split_inline_code(first_cell):
            if is_code and segment.endswith(".py"):
                entries.add(segment.strip())
    return entries


def check_modules(root: Path) -> list[Violation]:
    """Verify ``docs/dev/`` layout, ``src/core/`` inventory, routing, and RTOS isolation."""
    root_resolved = root.resolve()
    violations: list[Violation] = []

    dev_dir = root_resolved / "docs" / "dev"
    if not dev_dir.is_dir():
        return [_module_err("docs/dev", "developer documentation directory is missing")]

    expected_top_files = _DEV_GLOBAL_DOCS | set(_DEV_MODULE_DOCS)
    actual_top_files: set[str] = set()
    actual_subdirs: set[str] = set()

    for entry in sorted(dev_dir.iterdir()):
        if entry.is_dir():
            actual_subdirs.add(entry.name)
            if entry.name not in _DEV_ALLOWED_SUBDIRS:
                violations.append(
                    _module_err(
                        f"docs/dev/{entry.name}",
                        f"disallowed subdirectory under docs/dev/ (allowed: {', '.join(sorted(_DEV_ALLOWED_SUBDIRS))})",
                    )
                )
        elif entry.is_file() and entry.suffix.lower() == ".md":
            actual_top_files.add(entry.name)
            if entry.name not in expected_top_files:
                violations.append(
                    _module_err(
                        f"docs/dev/{entry.name}",
                        "disallowed or legacy top-level Markdown file under docs/dev/",
                    )
                )

    violations.extend(
        _module_err(
            f"docs/dev/{missing_file}",
            "required global or module document is missing under docs/dev/",
        )
        for missing_file in sorted(expected_top_files - actual_top_files)
    )

    violations.extend(
        _module_err(
            f"docs/dev/{missing_dir}",
            "required per-RTOS module subdirectory is missing under docs/dev/",
        )
        for missing_dir in sorted(_DEV_ALLOWED_SUBDIRS - actual_subdirs)
    )

    core_dir = root_resolved / "src" / "core"
    arch_path = root_resolved / _ARCHITECTURE_REL
    if core_dir.is_dir() and arch_path.is_file():
        actual_core_files = {
            path.relative_to(core_dir).as_posix()
            for path in core_dir.rglob("*.py")
            if path.name != "__init__.py"
        }
        documented_core_files = _extract_core_inventory_entries(
            arch_path.read_text(encoding="utf-8")
        )
        violations.extend(
            _module_err(
                _ARCHITECTURE_REL,
                f"src/core/{missing_core} is missing from the ### `src/core/` inventory table",
            )
            for missing_core in sorted(actual_core_files - documented_core_files)
        )
        violations.extend(
            _module_err(
                _ARCHITECTURE_REL,
                f"src/core/{stale_core} in ### `src/core/` inventory table does not exist at HEAD",
            )
            for stale_core in sorted(documented_core_files - actual_core_files)
        )

    for hub_rel in (_ARCHITECTURE_REL, _DOCS_AGENTS_REL):
        hub_path = root_resolved / hub_rel
        if not hub_path.is_file():
            violations.append(
                _module_err(hub_rel, "module routing hub document is missing")
            )
            continue
        hub_links = _extract_markdown_resolved_targets(hub_path, root_resolved)
        for mod_name in _DEV_MODULE_DOCS:
            mod_target = (dev_dir / mod_name).resolve()
            if mod_target not in hub_links:
                violations.append(
                    _module_err(
                        hub_rel,
                        f"missing link to module document 'docs/dev/{mod_name}'",
                    )
                )

    for rel_doc in _HORIZONTAL_MODULE_DOCS:
        doc_path = root_resolved / rel_doc
        if not doc_path.is_file():
            continue
        text = doc_path.read_text(encoding="utf-8")
        for lineno, line in _strip_html_comments_by_line(
            enumerate(text.splitlines(), 1)
        ):
            for pattern in _HORIZONTAL_RTOS_PATTERNS:
                match = pattern.search(line)
                if match is not None:
                    violations.append(
                        _module_err(
                            rel_doc,
                            f"RTOS-specific identifier {match.group(0)!r} is prohibited in strictly horizontal module document",
                            line=lineno,
                        )
                    )
                    break

    return violations


def run_docs_gate(
    root: Path,
    *,
    budgets_path: Path | None = None,
    only: Sequence[str] | None = None,
) -> GateReport:
    """Execute the selected documentation gate checks against *root*."""
    root_resolved = root.resolve()
    checks = tuple(only) if only else ALL_CHECKS
    resolved_budgets = (
        budgets_path
        if budgets_path is not None
        else root_resolved / DEFAULT_BUDGETS_REL
    )

    md_files: list[Path] = []
    if "links" in checks or "paths" in checks:
        md_files = iter_markdown_files(root_resolved)

    violations: list[Violation] = []
    generated_status: str | None = None

    if "budgets" in checks:
        violations.extend(check_budgets(root_resolved, resolved_budgets))
    if "links" in checks:
        violations.extend(check_links(root_resolved, md_files))
    if "paths" in checks:
        violations.extend(check_paths(root_resolved, md_files))
    if "changelog" in checks:
        violations.extend(check_changelog(root_resolved))
    if "generated" in checks:
        gen_violations, generated_status = check_generated(root_resolved)
        violations.extend(gen_violations)
    if "adapters" in checks:
        violations.extend(check_adapters(root_resolved))
    if "modules" in checks:
        violations.extend(check_modules(root_resolved))

    violations.sort(key=lambda item: (item.path, item.line, item.rule, item.message))
    return GateReport(
        checks_run=checks,
        violations=tuple(violations),
        files_scanned=len(md_files),
        generated_status=generated_status,
    )


def _parse_only_args(values: Sequence[str] | None) -> tuple[str, ...]:
    if not values:
        return ALL_CHECKS
    selected: list[str] = []
    for raw in values:
        for token in raw.split(","):
            name = token.strip()
            if not name:
                continue
            if name not in ALL_CHECKS:
                valid = ", ".join(ALL_CHECKS)
                raise ValueError(f"unknown check {name!r}; expected one of: {valid}")
            if name not in selected:
                selected.append(name)
    return tuple(selected) if selected else ALL_CHECKS


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for local, pre-commit, and CI execution."""
    parser = argparse.ArgumentParser(
        description="Run deterministic GDR documentation checks."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root directory (default: repo root containing ci/)",
    )
    parser.add_argument(
        "--budgets",
        type=Path,
        default=None,
        help="Budgets JSON manifest path (default: <root>/docs/budgets.json)",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=None,
        metavar=f"{{{','.join(ALL_CHECKS)}}}",
        help="Run only named check(s); repeatable or comma-separated",
    )
    args = parser.parse_args(argv)

    try:
        checks = _parse_only_args(args.only)
    except ValueError as exc:
        parser.error(str(exc))

    budgets_arg: Path | None = args.budgets
    if budgets_arg is not None and not budgets_arg.is_absolute():
        if budgets_arg.exists():
            budgets_arg = budgets_arg.resolve()
        else:
            budgets_arg = (args.root / budgets_arg).resolve()

    report = run_docs_gate(args.root, budgets_path=budgets_arg, only=checks)
    if report.ok:
        details = [f"checks={','.join(report.checks_run)}"]
        if report.files_scanned:
            details.append(f"markdown_files={report.files_scanned}")
        if report.generated_status is not None:
            details.append(f"generated={report.generated_status}")
        print(f"[gdr-docs] OK ({'; '.join(details)})")
        return 0

    for violation in report.violations:
        print(violation.format(), file=sys.stderr)
    print(
        f"[gdr-docs] FAILED: {len(report.violations)} violation(s)",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
