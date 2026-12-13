"""Fixed-width geometry of GDR's rendered tables, for CLI output assertions.

``core.printers.print_table`` writes a header line, one dashed rule, and rows
whose cells are padded to the column width, so a test can read one column by
character span instead of splitting on whitespace (a name may contain a
space, and an elastic column may hold a truncated cell).
"""

from __future__ import annotations

import re
from collections.abc import Sequence

_ADDRESS_RE = re.compile(r"^0x[0-9a-f]{8,}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_NEUTRAL_CELLS = frozenset({"N/A", "-"})


def _rule_index(lines: Sequence[str]) -> int:
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped and set(stripped) <= {"-", " "}:
            return index
    raise AssertionError(f"no dashed column rule in output:\n{''.join(lines)}")


def column_spans(output: str) -> list[tuple[int, int]]:
    """Return each column's ``(start, end)`` character span from the dashed rule."""
    rule = output.splitlines()[_rule_index(output.splitlines())]
    spans: list[tuple[int, int]] = []
    start: int | None = None
    for index, char in enumerate(f"{rule} "):
        if char == "-":
            start = index if start is None else start
        elif start is not None:
            spans.append((start, index))
            start = None
    return spans


def column_span(output: str, header: str) -> tuple[int, int]:
    """Return the span of the column whose header text is *header*."""
    lines = output.splitlines()
    header_line = lines[_rule_index(lines) - 1]
    for start, end in column_spans(output):
        if header_line[start:end].strip() == header:
            return start, end
    raise AssertionError(f"no column {header!r} in output:\n{output}")


def _cells(output: str, header: str) -> list[str]:
    """Every non-empty cell of *header* below the rule, padded to its width."""
    start, end = column_span(output, header)
    lines = output.splitlines()
    cells = []
    for line in lines[_rule_index(lines) + 1 :]:
        cell = line[start:end].ljust(end - start)
        if cell.strip():
            cells.append(cell)
    return cells


def assert_address_column(output: str, header: str) -> list[str]:
    """Assert the address cells of *header* are zero-padded and right-aligned.

    Returns the addresses. A column that ends the table proves padding only:
    GDB drops the padding that follows the last column.
    """
    spans = column_spans(output)
    last = column_span(output, header) == spans[-1]
    addresses = []
    for cell in _cells(output, header):
        text = cell.strip()
        if text in _NEUTRAL_CELLS or not text.startswith("0x"):
            continue
        assert _ADDRESS_RE.match(text), (
            f"{header} cell {text!r} is not zero-padded to at least 8 hex digits"
        )
        if not last:
            assert cell == cell.rstrip(), f"{header} cell {text!r} is not right-aligned"
        addresses.append(text)
    assert addresses, f"no address cells under {header!r}:\n{output}"
    return addresses


def assert_source_column(
    output: str,
    *,
    header: str = "Source",
    forbidden: Sequence[str] = (),
    allow_truncation: bool = False,
) -> list[str]:
    """Assert every source cell is a shortened ``path:line`` value.

    ``forbidden`` names path fragments (an ELF build directory, say) that must
    not appear: a resolved source path is shortened, never printed verbatim.
    ``allow_truncation`` accepts the elastic column's own left truncation
    (``..tail``), which a narrow width may still force on a shortened path.
    Returns the cells.
    """
    cells = []
    for cell in _cells(output, header):
        text = cell.strip()
        path, _, line = text.rpartition(":")
        if not line.isdigit() or not path:
            continue
        assert not path.startswith(("/", "\\")) and not _DRIVE_RE.match(path), (
            f"{header} path {path!r} is absolute"
        )
        if not allow_truncation:
            assert not path.startswith(".."), (
                f"{header} path {path!r} is left-truncated"
            )
        for fragment in forbidden:
            assert fragment not in path, f"{header} path {path!r} keeps {fragment!r}"
        cells.append(text)
    assert cells, f"no source cells under {header!r}:\n{output}"
    return cells
