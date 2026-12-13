"""Unit tests for shared value and width-aware table formatting."""

from __future__ import annotations

from core.constants import GDR_DEFAULT_TERMINAL_WIDTH as DEFAULT_WIDTH
from core.formatting import (
    _resolve_elastic,
    _truncate_cell,
    align_detail_addresses,
    align_hex_addresses,
    fill_watermark,
    format_address,
    format_optional_bytes,
    format_optional_int,
    format_symbol_or_address,
    format_table,
    format_waiters,
    timer_expires_in,
)


def test_empty_table_renders_as_empty():
    """An empty row set keeps the stable ``(empty)`` placeholder."""
    assert format_table([], ["Name"]) == "(empty)\n"


def test_natural_table_within_width_is_unchanged():
    """A table that fits the target width is rendered untouched."""
    rows = [["worker", "20"], ["idle", "3"]]
    headers = ["Name", "Prio"]
    assert format_table(rows, headers, width=80) == (
        "Name    Prio\n------  ----\nworker  20  \nidle    3   \n"
    )


def test_no_elastic_columns_never_truncate():
    """Without elastic metadata the table keeps its natural widths."""
    rows = [["very-long-name", "123456"]]
    headers = ["Name", "Value"]
    out = format_table(rows, headers, width=10)
    assert "very-long-name" in out
    assert "123456" in out
    assert ".." not in out


def test_single_elastic_column_truncates_with_two_dots():
    """An elastic column shrinks and cells truncate with ``..``."""
    out = format_table(
        [["2:worker,logger", "3"]],
        ["Waiters", "Value"],
        elastic=("Waiters",),
        width=14,
    )
    assert "2:wor.." in out
    assert "3" in out


def test_waiters_count_is_preserved_before_truncation():
    """The leading count of a Waiters cell survives right truncation."""
    out = format_table(
        [["2:worker,logger,idle,main", "3"]],
        ["Waiters", "Value"],
        elastic=("Waiters",),
        width=14,
    )
    waiters_cell = next(
        line for line in out.splitlines() if line.lstrip().startswith("2:")
    ).split()[0]
    assert waiters_cell.startswith("2:")
    assert waiters_cell.endswith("..")


def test_multi_column_priority_truncation_shrinks_waiters_before_name():
    """Waiters shrinks first; Name only shrinks once Waiters hits its floor."""
    rows = [["2:worker,logger", "long-thread-name"]]
    headers = ["Waiters", "Name"]
    out = format_table(rows, headers, elastic=("Waiters", "Name"), width=25)

    # Waiters was already shrunk to its minimum; Name still fits naturally.
    assert "long-thread-name" in out
    assert "2:wor.." in out

    # Tighter budget forces Name to shrink after Waiters reaches its header width.
    tight = format_table(rows, headers, elastic=("Waiters", "Name"), width=23)
    assert "Waiters" in tight
    assert "2:wor.." in tight
    assert "long-thread-.." in tight


def test_elastic_order_defines_adapter_owned_shrink_priority():
    """The adapter-provided order, not a core header map, selects first shrink."""
    rows = [["aaaaaaaaaa", "bbbbbbbbbb"]]
    headers = ["Callback", "Entry"]
    out = format_table(rows, headers, elastic=("Entry", "Callback"), width=20)
    # Entry is first priority and shrinks; the core has no Callback/Entry policy.
    assert "aaaaaaaaaa" in out
    assert "bbbbbb.." in out


def test_elastic_header_is_never_truncated():
    """Elastic columns keep at least the header width (min width rule)."""
    rows = [["worker1", "2:aaa"]]
    headers = ["Waiters", "Name"]
    out = format_table(rows, headers, elastic=("Waiters",), width=14)
    assert "Waiters" in out


def test_elastic_minimum_width_never_below_five():
    """Elastic columns floor at 5 columns even for short headers."""
    rows = [["abcdefghij", "x"]]
    headers = ["Name", "Value"]
    out = format_table(rows, headers, elastic=("Name",), width=9)
    # Name min width = max(len("Name")=4, 5) = 5 -> "ab..x"? 3 chars + "..".
    assert "ab" in out


def test_min_still_too_wide_restores_natural_table():
    """When elastic minimums cannot fit, the natural table is restored."""
    rows = [["2:worker,logger,idle", "1234567890"]]
    headers = ["Waiters", "Value"]
    out = format_table(rows, headers, elastic=("Waiters",), width=10)
    assert "2:worker,logger,idle" in out
    assert "1234567890" in out
    assert ".." not in out


def test_non_elastic_numeric_columns_never_truncate():
    """Numbers and addresses stay untruncated even when width is tight."""
    rows = [["worker1", "0x12345678", "20"]]
    headers = ["Name", "Addr", "Prio"]
    out = format_table(rows, headers, elastic=("Name",), width=20)
    assert "0x12345678" in out
    assert "20" in out


def test_default_width_is_120():
    """The formatting default matches the 120-column fallback."""
    assert DEFAULT_WIDTH == 120


def test_elastic_columns_missing_from_headers_are_ignored():
    """Elastic names that are not headers never affect output."""
    rows = [["worker1", "20"]]
    headers = ["Name", "Prio"]
    out = format_table(rows, headers, elastic=("Waiters", "Name"), width=30)
    assert "worker1" in out
    assert "20" in out


def test_timer_expires_in_freeertos_contract():
    """FreeRTOS: overdue on expiry, wrap for overflow-list items."""
    assert timer_expires_in(None, 10, 0xFFFF) == "N/A"
    assert timer_expires_in(10, None, 0xFFFF) == "N/A"
    # current list, not yet expired
    assert timer_expires_in(100, 90, 0xFFFF) == "10"
    # expired but still linked -> overdue, not a huge wrap
    assert timer_expires_in(90, 100, 0xFFFF) == "overdue"
    # overflow-list epoch: real expiry is 2**bits + expiry
    assert timer_expires_in(10, 65000, 0xFFFF, in_overflow=True) == str(
        (0x10000 - 65000) + 10
    )


def test_timer_expires_in_rtthread_contract():
    """RT-Thread: wrapped unsigned subtraction, no overdue label."""
    assert timer_expires_in(100, 90, 0xFFFFFFFF, overdue=False) == "10"
    # expired: (90 - 100) & mask wraps to a large unsigned value
    assert timer_expires_in(90, 100, 0xFFFFFFFF, overdue=False) == str(
        (90 - 100) & 0xFFFFFFFF
    )
    assert timer_expires_in(100, None, 0xFFFFFFFF, overdue=False) == "N/A"


def test_fill_watermark_counts_from_low_end():
    """FreeRTOS-style: grow-down stacks keep the fill at the low end."""
    window = b"\xa5\xa5\xa5\xa5\xaa\xbb"
    assert fill_watermark(window, from_low=True, word_bytes=1) == 4
    # word-sized watermark divides by the stack word width
    assert fill_watermark(window, from_low=True, word_bytes=4) == 1
    # no fill at the low end -> never prefilled / stack grew past it
    assert fill_watermark(b"\xcc\xdd", from_low=True) is None
    assert fill_watermark(None, from_low=True) is None
    assert fill_watermark(b"", from_low=True) is None


def test_fill_watermark_counts_from_high_end():
    """RT-Thread-style: a grow-up stack keeps the fill at the high end."""
    window = b"\xaa\xbb\xa5\xa5"
    assert fill_watermark(window, from_low=False, word_bytes=1, fill_byte=0xA5) == 2
    assert fill_watermark(b"\xaa\xbb", from_low=False, fill_byte=0xA5) is None


def test_waiter_cell_count_always_leads():
    assert format_waiters(None) == "N/A"
    assert format_waiters([], available=False) == "N/A"
    assert format_waiters([], available=True) == "0"
    assert format_waiters(["a"]) == "1@a"
    assert format_waiters(["a", "b"]) == "2@a,b"
    # unavailable list must not fabricate 0
    assert format_waiters(None, available=False) == "N/A"


def test_right_compressed_and_full_elastic_modes_preserve_file_tails():
    """Right-aligned compression elides leading directories; full mode stays untruncated."""
    rows = [["SysTick_Handler", "portable/GCC/ARM_CM33_NTZ/non_secure/port.c:1078"]]
    out = format_table(
        rows,
        ["Function", "Source"],
        elastic={"Function": "full", "Source": "right"},
        width=40,
    )
    assert "SysTick_Handler" in out
    assert "..on_secure/port.c:1078" in out


def test_scalar_value_and_address_formatters():
    assert format_optional_int(None) == "N/A"
    assert format_optional_int(0) == "0"
    assert format_optional_int(42) == "42"

    assert format_optional_bytes(None) == "N/A"
    assert format_optional_bytes(0) == "0 B"
    assert format_optional_bytes(1024) == "1024 B"

    assert format_address(None) == "N/A"
    assert format_address(None, show_zero=True) == "N/A"
    assert format_address(0) == "N/A"
    assert format_address(0, show_zero=True) == "0x00000000"
    assert format_address(1) == "0x00000001"
    assert format_address(0x1234) == "0x00001234"
    assert format_address(0x1000005A6C) == "0x1000005a6c"
    assert format_address(-1) == "-0x1"

    assert format_symbol_or_address(None) == "N/A"
    assert format_symbol_or_address(0) == "N/A"
    assert format_symbol_or_address(0, show_zero=True) == "0x00000000"
    assert format_symbol_or_address(0x1000) == "0x00001000"
    assert format_symbol_or_address(0x1000, "main") == "<main>"
    assert format_symbol_or_address(None, "main") == "<main>"


def test_address_alignment_helpers_share_one_width_per_call():
    assert align_hex_addresses(["0x5a6c", "0x136", "N/A", "-"]) == [
        "0x00005a6c",
        "0x00000136",
        "N/A",
        "-",
    ]
    assert align_hex_addresses(["0x0000000080201000", "0x136"]) == [
        "0x80201000",
        "0x00000136",
    ]
    assert align_hex_addresses(["0x1000005A6C", "0x80201000", "0x136", "<main>"]) == [
        "0x1000005a6c",
        "0x0080201000",
        "0x0000000136",
        "<main>",
    ]
    assert align_hex_addresses(["0x12", "0x1234"], min_digits=4) == [
        "0x0012",
        "0x1234",
    ]

    pairs = [
        ("Name", "q"),
        ("Address", "0x2000"),
        ("Set", "0x3"),
        ("MsgPool", "0x1000008000"),
        ("Slot[0]", "0x1"),
        ("Slot[1]", "<invalid>"),
    ]
    assert align_detail_addresses(
        pairs, {"Address", "MsgPool"}, addr_prefixes=("Slot[",)
    ) == [
        ("Name", "q"),
        ("Address", "0x0000002000"),
        ("Set", "0x3"),
        ("MsgPool", "0x1000008000"),
        ("Slot[0]", "0x0000000001"),
        ("Slot[1]", "<invalid>"),
    ]
    assert align_detail_addresses([("Name", "q")], {"Address"}) == [("Name", "q")]
    assert align_detail_addresses([("Address", "0x12")], {"Address"}, min_digits=4) == [
        ("Address", "0x0012")
    ]


def test_detail_alignment_widens_an_embedded_address_next_to_its_payload():
    """A composite value shares the block width and keeps symbolized offsets."""
    pairs = [
        ("Address", "0x1000008000"),
        ("MsgPool", "0x8000"),
        ("Msg[0]", "@0x9000 payload=00ff"),
        ("Msg[1]", "@0x1 payload=<invalid>"),
        ("Callback", "<fn+0x10>"),
    ]
    assert align_detail_addresses(
        pairs, {"Address", "MsgPool", "Callback"}, embedded_prefixes=("Msg[",)
    ) == [
        ("Address", "0x1000008000"),
        ("MsgPool", "0x0000008000"),
        ("Msg[0]", "@0x0000009000 payload=00ff"),
        ("Msg[1]", "@0x0000000001 payload=<invalid>"),
        ("Callback", "<fn+0x10>"),
    ]
    assert align_detail_addresses(
        [("Msg[0]", "@0x9000 payload=00ff")],
        set(),
        embedded_prefixes=("Msg[",),
    ) == [("Msg[0]", "@0x00009000 payload=00ff")]


def test_format_table_right_aligns_selected_data_columns():
    rows = [
        ["0", "0x00005a6c", "worker"],
        ["1", "N/A", "idle"],
        ["2", "-", "timer"],
    ]
    out = format_table(
        rows,
        ["#", "PC", "Name"],
        right_align=("PC", "Missing"),
        width=80,
    )
    assert out == (
        "#  PC          Name  \n"
        "-  ----------  ------\n"
        "0  0x00005a6c  worker\n"
        "1         N/A  idle  \n"
        "2           -  timer \n"
    )


def test_rows_shorter_or_longer_than_headers_pad_and_ignore_extra_cells():
    """Short rows pad with empty cells; extra cells beyond headers are ignored."""
    out = format_table(
        [["worker"], ["idle", "3", "ignored-extra-cell"]],
        ["Name", "Prio"],
        width=80,
    )
    assert out == "Name    Prio\n------  ----\nworker      \nidle    3   \n"


def test_duplicate_elastic_headers_shrink_widest_column_first():
    """Tied elastic priorities shrink the widest column before narrower siblings."""
    out = format_table(
        [["123456", "1234567890"]],
        ["Name", "Name"],
        elastic=("Name",),
        width=16,
    )
    assert out == "Name    Name    \n------  --------\n123456  123456..\n"


def test_elastic_modes_with_sequence_and_mapping_overrides():
    """Sequence elastic uses elastic_modes (skipping full); mappings accept overrides."""
    # Sequence + elastic_modes: Name is full (kept untruncated), Note uses default left,
    # Source uses right.
    seq_out = format_table(
        [["long_function_name", "dir/sub/file.c", "long_note_text"]],
        ["Name", "Source", "Note"],
        elastic=("Name", "Source", "Note"),
        elastic_modes={"Name": "full", "Source": "right"},
        width=40,
    )
    assert "long_function_name" in seq_out
    assert "..le.c" in seq_out
    assert "long_note_.." in seq_out

    # Mapping + elastic_modes: non-full entries override matching keys; full and
    # unmapped keys in elastic_modes are ignored.
    map_out = format_table(
        [["dir/sub/file.c", "0123456789abcdef", "untouched_extra"]],
        ["Source", "Detail", "Extra"],
        elastic={"Source": "left", "Detail": "left"},
        elastic_modes={"Source": "right", "Detail": "full", "Extra": "right"},
        width=40,
    )
    assert "..le.c" in map_out
    assert "0123456789abc.." in map_out
    assert "untouched_extra" in map_out


def test_truncate_cell_edge_cases():
    assert _truncate_cell("abcdef", 4) == "ab.."
    assert _truncate_cell("abcdef", 4, "full") == "abcdef"
    assert _truncate_cell("abcdef", 4, "right") == "..ef"
    assert _truncate_cell("abcdef", 1) == ".."
    assert _truncate_cell("abcdef", 1, "right") == ".."


def test_timer_expires_in_equal_expiry_is_zero_not_overdue():
    assert timer_expires_in(100, 100, 0xFFFF) == "0"


def test_fill_watermark_edge_cases_and_integer_return():
    assert fill_watermark(b"\xa5\xa5\x00", from_low=True) == 2
    assert fill_watermark(b"\x00\xa5\xa5", from_low=True) is None
    assert fill_watermark(b"\xa5\x00\x00", from_low=True) == 1
    assert fill_watermark(b"\xa5\xa5\x00", from_low=False) is None
    assert fill_watermark(b"\x00\x00\xa5", from_low=False) == 1
    assert fill_watermark(b"\x00\x00", from_low=True, require_fill=False) == 0
    assert fill_watermark(b"\x00\x00", from_low=False, require_fill=False) == 0
    words = fill_watermark(b"\xa5\xa5\xa5\xa5", from_low=True, word_bytes=4)
    assert words == 1 and type(words) is int


def test_resolve_elastic_returns_explicit_left_modes():
    assert _resolve_elastic(["A", "B"], ("A",), None) == (("A",), {0: "left"})
    assert _resolve_elastic(["A", "B"], ("A", "B"), {"B": "right"}) == (
        ("A", "B"),
        {0: "left", 1: "right"},
    )
