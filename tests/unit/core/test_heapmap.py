"""Unit tests for the heap-occupancy bitmap (pure: no GDB session needed)."""

from __future__ import annotations

import base64
import random
import struct
import zlib

import pytest

from core import heapmap
from core.presentation import HeapMap, HeapMapBlock


def _map(blocks, *, base=0, end=65536, owners=True, truncated=False) -> HeapMap:
    return HeapMap(
        algorithm="small_mem",
        base=base,
        end=end,
        blocks=list(blocks),
        owners=owners,
        truncated=truncated,
    )


def _pixel(rgb: bytes, width: int, x: int, y: int) -> tuple[int, int, int]:
    offset = (y * width + x) * 3
    return (rgb[offset], rgb[offset + 1], rgb[offset + 2])


def _chunks(png: bytes) -> list[tuple[bytes, bytes]]:
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    out = []
    position = 8
    while position < len(png):
        (length,) = struct.unpack(">I", png[position : position + 4])
        kind = png[position + 4 : position + 8]
        data = png[position + 8 : position + 8 + length]
        (crc,) = struct.unpack(
            ">I", png[position + 8 + length : position + 12 + length]
        )
        assert zlib.crc32(kind + data) & 0xFFFFFFFF == crc, "bad chunk CRC"
        out.append((kind, data))
        position += 12 + length
    return out


def test_png_has_a_valid_header_and_zlib_stream():
    """The encoder writes IHDR, one zlib IDAT with a filter byte per row, and IEND."""
    width, height = 3, 2
    rgb = bytes(range(width * height * 3))

    png = heapmap.encode_png(width, height, rgb)

    chunks = _chunks(png)
    assert [kind for kind, _data in chunks] == [b"IHDR", b"IDAT", b"IEND"]
    assert chunks[2][1] == b""
    ihdr = struct.unpack(">IIBBBBB", chunks[0][1])
    assert ihdr == (width, height, 8, 2, 0, 0, 0)
    raw = zlib.decompress(chunks[1][1])
    assert len(raw) == height * (1 + width * 3)
    assert raw[0] == 0 and raw[1 + width * 3] == 0


def test_free_blocks_are_grey_and_owners_take_palette_colours():
    """A block paints the cells it covers; the palette colour follows the owner."""
    heap = _map(
        [
            HeapMapBlock(0, 16, True, "main"),
            HeapMapBlock(16, 1, False),
        ],
        end=65536,
    )
    palette = heapmap.build_palette(heap)
    rgb, width, _height = heapmap.rasterize(heap, palette)

    main = palette.owners["main"]
    assert _pixel(rgb, width, 2, 2) == main
    grid = heapmap.grid_layout(heap)
    for start, _stop, index in grid["runs"]:
        # Reason: run corners carry the outline now; the interior proves colour.
        x = start % grid["width"] * heapmap.SCALE + 2
        y = start // grid["width"] * heapmap.SCALE + 2
        expected = (main, heapmap.FREE_RGB, heapmap.BACKGROUND_RGB)[
            index if index >= 0 else 2
        ]
        assert _pixel(rgb, width, x, y) == expected


def test_a_tiny_block_still_paints_one_cell():
    """A block smaller than one cell is at least one cell wide, so it stays visible."""
    heap = _map([HeapMapBlock(0, 1, True, None)], end=65536 * 1000)
    rgb, width, height = heapmap.rasterize(heap, heapmap.build_palette(heap))

    assert _pixel(rgb, width, 2, 2) == heapmap.UNKNOWN_OWNER_RGB
    assert _pixel(rgb, width, 0, 12) == heapmap.FOLD_HATCH_RGB
    assert _pixel(rgb, width, 4, 10) == heapmap.BACKGROUND_RGB
    grid = heapmap.grid_layout(heap)
    # Reason: rows tile every cell now; the gap stays in the runs and the
    # whole folded tail collapses into one band instead of one band per row.
    assert grid["runs"] == [[0, 1, 0], [1, 16400, -1]]
    assert grid["folds"] == [
        {
            "row": 1,
            "rows": 204,
            "height": 7,
            "bytes": 65220288,
            "kind": "unknown",
            "start": 315712,
            "end": 65536 * 1000,
        }
    ]
    assert grid["folds"][0]["start"] > 1, "the partial head row stays painted"
    assert (width, height) == (80 * heapmap.SCALE, 8 * heapmap.SCALE)


def test_narrow_arena_draws_at_least_200_pixels_wide():
    """Two blocks still span thirty-four cells: pointers can land on them."""
    heap = _map(
        [HeapMapBlock(0, 16, True, "main"), HeapMapBlock(16, 16, False)], end=32
    )
    grid = heapmap.grid_layout(heap)

    assert heapmap.MIN_COLUMNS == 20
    assert grid["width"] == heapmap.MIN_COLUMNS
    assert grid["width"] * heapmap.SCALE >= 200
    assert grid["runs"][-1][1] == grid["width"] * grid["height"]


def test_blocks_outside_the_arena_are_clipped_not_wrapped():
    """A corrupt chain can name addresses past the arena; they clip to its edges."""
    heap = _map([HeapMapBlock(0x100000, 64, True, "main")], base=0, end=1024)
    rgb, width, height = heapmap.rasterize(heap, heapmap.build_palette(heap))

    assert len(rgb) == width * height * 3
    assert _pixel(rgb, width, width - 1, height - 1) == heapmap.BACKGROUND_RGB


def test_palette_orders_owners_by_allocated_bytes_then_name():
    """The largest owner takes the first palette colour; ties sort by name."""
    heap = _map(
        [
            HeapMapBlock(0, 100, True, "worker"),
            HeapMapBlock(100, 300, True, "main"),
            HeapMapBlock(400, 100, True, "aio"),
        ]
    )
    palette = heapmap.build_palette(heap)

    assert palette.owners["main"] == heapmap.PALETTE_RGB[0]
    assert palette.owners["aio"] == heapmap.PALETTE_RGB[1]
    assert palette.owners["worker"] == heapmap.PALETTE_RGB[2]


def test_used_blocks_without_owner_names_take_the_neutral_colour():
    """FreeRTOS and MEMTRACE-less RT-Thread have no owner: one neutral colour."""
    heap = _map([HeapMapBlock(0, 64, True, None)], owners=False)
    palette = heapmap.build_palette(heap)

    assert palette.used_colour(None) == heapmap.UNKNOWN_OWNER_RGB
    assert palette.as_json()["unknown"] == "#4f8fd6"


def test_output_mode_follows_the_terminal_and_the_override():
    """iTerm2 and Kitty are detected from their environment; the rest writes a file."""
    assert heapmap.output_mode({"TERM_PROGRAM": "iTerm.app"}) == "iterm"
    assert heapmap.output_mode({"KITTY_WINDOW_ID": "3"}) == "kitty"
    assert heapmap.output_mode({"TERM": "xterm-kitty"}) == "kitty"
    assert heapmap.output_mode({"TERM_PROGRAM": "vscode"}) == "file"
    assert heapmap.output_mode({}) == "file"
    assert (
        heapmap.output_mode({"TERM_PROGRAM": "iTerm.app", "GDR_HEAP_IMAGE": "file"})
        == "file"
    )
    assert heapmap.output_mode({"GDR_HEAP_IMAGE": "KITTY"}) == "kitty"


def test_iterm_sequence_is_one_osc_with_the_png_inside():
    """iTerm2's inline image is one OSC 1337 File= frame carrying the base64 PNG."""
    png = heapmap.encode_png(2, 2, bytes(12))

    sequence = heapmap.inline_sequence(png, "iterm")

    head = f"\x1b]1337;File=inline=1;size={len(png)};preserveAspectRatio=1:"
    assert sequence.startswith(head)
    assert sequence.endswith("\x07")
    payload = sequence[len(head) : -1]
    assert base64.b64decode(payload) == png


def test_kitty_sequence_chunks_the_payload_and_marks_the_last_frame():
    """Kitty takes 4096-byte chunks; only the first names the format, the last ends it."""
    # Reason: incompressible pixels, so the PNG is large enough to need chunks.
    noise = random.Random(7).randbytes(96 * 96 * 3)
    png = heapmap.encode_png(96, 96, noise)
    encoded = base64.b64encode(png).decode("ascii")

    sequence = heapmap.inline_sequence(png, "kitty")

    frames = [frame for frame in sequence.split("\x1b\\") if frame]
    assert len(frames) == -(-len(encoded) // 4096)
    assert len(frames) > 1, "the payload must span several frames"
    assert frames[0].startswith("\x1b_Ga=T,f=100,m=1;")
    assert frames[-1].startswith("\x1b_Gm=0;")
    assert all(frame.startswith("\x1b_G") for frame in frames)
    rebuilt = "".join(frame.split(";", 1)[1] for frame in frames)
    assert rebuilt == encoded


def test_summary_lists_owner_totals_and_the_unowned_remainder():
    """The printed summary names every owner with its bytes and the N/A remainder."""
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "main"),
            HeapMapBlock(64, 32, True, None),
            HeapMapBlock(96, 16, False),
        ],
        end=112,
    )

    lines = heapmap.summary_lines(heap)

    assert lines[0] == "small_mem: 3 blocks, 96 B used, 16 B free, arena 112 B"
    assert lines[1] == "  #e15e3a owner: main, size: 64 B, start: 0x0, end: 0x40"
    assert lines[2] == (
        "  #4f8fd6 owner: N/A, size: 32 B, start: 0x40, end: 0x60 "
        "(no owner names in this allocator)"
    )
    assert lines[3] == "  #c8c8c8 owner: (free), size: 16 B, start: 0x60, end: 0x70"


def test_grid_has_no_padding_and_reserves_six_pixel_cells_for_tiny_blocks():
    heap = _map(
        [HeapMapBlock(0, 1, True, "tiny"), HeapMapBlock(1, 999999, False)], end=1000000
    )
    grid = heapmap.grid_layout(heap)
    assert grid["scale"] == heapmap.SCALE
    assert all(stop > start for start, stop, _index in grid["runs"])
    assert [index for _start, _stop, index in grid["runs"]] == [0, 1]
    assert grid["runs"][-1][1] == grid["width"] * grid["height"]
    # Reason: every row past the first is fully free, so the whole tail is
    # one folded group stretched to the legend height.
    assert grid["folds"] == [
        {
            "row": 1,
            "rows": 204,
            "height": 7,
            "bytes": 995182,
            "kind": "free",
            "start": 4818,
            "end": 1000000,
        }
    ]
    rgb, width, height = heapmap.rasterize(heap, heapmap.build_palette(heap))
    assert len(rgb) == width * height * 3
    assert _pixel(rgb, width, 2, 2) == heapmap.build_palette(heap).owners["tiny"]
    assert _pixel(rgb, width, 0, 12) == heapmap.FOLD_HATCH_RGB
    assert _pixel(rgb, width, 4, 10) == heapmap.BACKGROUND_RGB


def test_png_contains_swatches_and_legend_text_right_of_the_map():
    from core.heapmap import append_endpoint_labels, append_legend, printable

    heap = _map(
        [HeapMapBlock(0, 16, True, "main"), HeapMapBlock(16, 16, False)], end=32
    )
    palette = heapmap.build_palette(heap)
    entries = heapmap.legend_entries(heap, palette)
    assert entries == [
        (palette.owners["main"], "main: 16B, 0x0-0x10"),
        (palette.free, "(free): 16B, 0x10-0x20"),
    ]
    layout = heapmap.grid_layout(heap)
    rgb, width, height = heapmap.rasterize(heap, palette, layout)
    expanded, out_width, out_height = append_legend(rgb, width, height, entries)
    final, final_width, final_height = append_endpoint_labels(
        expanded, out_width, out_height, "start: 0x0", "end: 0x20"
    )
    base_x = width + 12 + 8
    # Reason: two rows stay in one column below the eight-row wrap floor;
    # the 22-char `(free)` row sets the lane width.
    assert out_width == base_x + 20 + 22 * 12 + 8
    assert out_height > height
    assert _pixel(expanded, out_width, base_x, 8) == palette.owners["main"]
    assert _pixel(expanded, out_width, base_x, 28) == palette.free
    assert (final_width, final_height) == (out_width, out_height + 44)
    assert _pixel(final, final_width, 10, 8) == (32, 32, 32)
    assert _pixel(final, final_width, 10, out_height + 30) == (32, 32, 32)
    png = heapmap.render_png(heap)
    ihdr = struct.unpack(">IIBBBBB", _chunks(png)[0][1])
    assert ihdr[:2] == (final_width, final_height)
    assert printable("任务") == r"\u4efb\u52a1"


def test_wrap_label_breaks_after_commas_then_words():
    from core.heapmap import _wrap_label

    assert _wrap_label("owner:main, size: 16 B, start: 0x0", 24) == [
        "owner:main, size: 16 B",
        "start: 0x0",
    ]
    assert _wrap_label("unknown/unreadable arena span", 24) == [
        "unknown/unreadable arena",
        "span",
    ]
    assert _wrap_label("short", 24) == ["short"]


def test_adjacent_blocks_share_a_two_pixel_divider():
    """Same-owner neighbours stop merging: the shared edge reads dark."""
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "main"),
            HeapMapBlock(64, 64, True, "main"),
            HeapMapBlock(128, 64, True, "main"),
        ],
        end=192,
    )
    palette = heapmap.build_palette(heap)
    grid = heapmap.grid_layout(heap)
    rgb, width, _height = heapmap.rasterize(heap, palette, grid)

    main = palette.owners["main"]
    columns = grid["width"]
    assert columns >= 2, "one column cannot show a vertical divider"
    # Reason: the first run boundary falls inside the first row, so the
    # divider sits on a vertical shared edge, not a row wrap.
    first_stop = grid["runs"][0][1]
    assert first_stop < columns
    # Reason: the shared edge is owned by the right cell alone: its left
    # two pixels read dark while the left cell keeps its own right edge.
    left = (first_stop - 1) * heapmap.SCALE
    right = first_stop * heapmap.SCALE
    assert _pixel(rgb, width, left + 2, 4) == main
    assert _pixel(rgb, width, left + 8, 4) == main
    assert _pixel(rgb, width, left + 9, 4) == main
    assert _pixel(rgb, width, right, 4) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, width, right + 1, 4) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, width, right + 2, 4) == main
    assert _pixel(rgb, width, left + 2, 0) == main
    assert _pixel(rgb, width, left + 2, 9) == main


def test_wrapping_block_inner_corner_closes():
    """A block wrapping rows joins its left bar to the next row's top bar."""
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "a"),
            HeapMapBlock(64, 2048, True, "main"),
            HeapMapBlock(2112, 64, True, "c"),
        ],
        end=2176,
    )
    palette = heapmap.build_palette(heap)
    grid = heapmap.grid_layout(heap)
    rgb, width, _height = heapmap.rasterize(heap, palette, grid)

    main = palette.owners["main"]
    assert grid["width"] == 20
    assert grid["runs"] == [[0, 2, 0], [2, 38, 1], [38, 40, 2]]
    # Reason: the wrap corner is the top-left 2x2 of the cell below the
    # boundary; its neighbours on both sides keep their own bars' pixels.
    for dx in (0, 1):
        for dy in (0, 1):
            assert _pixel(rgb, width, 20 + dx, 10 + dy) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, width, 18, 10) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, width, 22, 12) == main
    assert _pixel(rgb, width, 0, 0) == palette.owners["a"]


def test_gap_and_canvas_sides_draw_no_divider():
    """Canvas edges and gaps draw nothing: only block-to-block edges earn lines."""
    heap = _map([HeapMapBlock(8, 8, True, "main")], end=24)
    palette = heapmap.build_palette(heap)
    grid = heapmap.grid_layout(heap)
    rgb, width, _height = heapmap.rasterize(heap, palette, grid)

    main = palette.owners["main"]
    start, stop, _index = grid["runs"][1]
    first = start * heapmap.SCALE
    last = (stop - 1) * heapmap.SCALE + heapmap.SCALE - 1
    assert _pixel(rgb, width, first + 2, 4) == main
    assert _pixel(rgb, width, first, 4) == main
    assert _pixel(rgb, width, first + 2, 0) == main
    assert _pixel(rgb, width, last - 1, 4) == main
    assert _pixel(rgb, width, last, 4) == main


def test_endpoint_strips_label_the_used_area_start_and_end():
    """The start/end strips span the full width above and below the bitmap."""
    from core.heapmap import append_endpoint_labels

    rgb, width, height = b"\xff\xff\xff" * 10, 10, 1
    out, out_width, out_height = append_endpoint_labels(
        rgb, width, height, "start: 0x0", "end: 0x20"
    )

    # Reason: the 10-pixel bitmap widens to the 10-char `start` label; the
    # ink sits on the third glyph row of each strip's first letter.
    assert (out_width, out_height) == (8 + 10 * 12 + 8, height + 44)
    assert _pixel(out, out_width, 10, 8) == (32, 32, 32)
    assert _pixel(out, out_width, 10, height + 30) == (32, 32, 32)
    assert _pixel(out, out_width, 0, 0) == (255, 255, 255)


def test_legend_wraps_ten_rows_into_two_lanes():
    """Ten owners clear the eight-row floor and the used-height budget."""
    blocks = [HeapMapBlock(i * 64, 64, True, f"owner{i:02d}") for i in range(10)]
    heap = _map(blocks, end=10 * 64)
    layout = heapmap.grid_layout(heap)
    entries = heapmap.legend_entries(heap, heapmap.build_palette(heap))
    rgb, width, height = heapmap.rasterize(heap, heapmap.build_palette(heap), layout)
    from core.heapmap import append_legend

    expanded, out_width, out_height = append_legend(rgb, width, height, entries)
    # Reason: ten rows split five and five; the second lane starts one column
    # past the first.
    assert len(entries) == 10
    assert out_height == 12 + 5 * 20
    first = heapmap.build_palette(heap).owners["owner00"]
    fifth = heapmap.build_palette(heap).owners["owner05"]
    assert _pixel(expanded, out_width, width + 12 + 8, 8) == first
    lane = width + 12 + 36 + max(len(text) for _c, text in entries) * 12 + 12 + 8
    assert _pixel(expanded, out_width, lane, 8) == fifth


def test_legend_wraps_past_twice_used_height():
    """Sixty owners cannot stand in one column; lanes share the used budget."""
    blocks = [HeapMapBlock(i * 64, 64, True, f"owner{i:02d}") for i in range(60)]
    heap = _map(blocks, end=60 * 64)
    png = heapmap.render_png(heap)
    ihdr = struct.unpack(">IIBBBBB", _chunks(png)[0][1])
    layout = heapmap.grid_layout(heap)
    used = layout["height"] * heapmap.SCALE
    one_column = 12 + 60 * 20

    assert one_column > 2 * used
    # Reason: the ranking wraps once into two lanes of thirty, never more.
    assert ihdr[1] == max(layout["height"] * heapmap.SCALE, 12 + 30 * 20) + 44
    assert ihdr[1] < one_column


def test_unknown_gaps_are_not_misrepresented_as_free():
    heap = _map([HeapMapBlock(8, 8, True, "main")], end=24)
    grid = heapmap.grid_layout(heap)
    assert [index for _start, _stop, index in grid["runs"]] == [-1, 0, -1]
    assert any(
        "unknown" in text
        for _colour, text in heapmap.legend_entries(heap, heapmap.build_palette(heap))
    )


def test_divider_width_is_fixed_at_the_extremes_and_a_fifth_between():
    """Small cells keep a visible 2-pixel line; huge cells stop at 4 pixels."""
    assert [heapmap.divider_width(px) for px in (1, 6, 9)] == [2, 2, 2]
    assert [heapmap.divider_width(px) for px in (10, 13, 15, 18, 19)] == [2, 3, 3, 4, 4]
    assert [heapmap.divider_width(px) for px in (20, 40, 64)] == [4, 4, 4]


def test_big_cells_paint_proportional_dividers():
    """A 20-pixel cell draws its 4-pixel shared edge on the owner's side."""
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "main"),
            HeapMapBlock(64, 64, True, "main"),
        ],
        end=128,
    )
    palette = heapmap.build_palette(heap)
    layout = heapmap.grid_layout(heap, palette, cell_px=20)
    rgb, width, _height = heapmap.rasterize(heap, palette, layout)

    assert layout["scale"] == 20
    assert layout["width"] >= 2
    boundary = layout["runs"][1][0] * 20
    assert _pixel(rgb, width, boundary - 1, 2) == palette.owners["main"]
    for dx in range(4):
        assert _pixel(rgb, width, boundary + dx, 2) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, width, boundary + 4, 2) == palette.owners["main"]


def test_narrow_width_budget_clamps_bitmap_columns():
    """A 200-pixel budget on 10-pixel cells keeps twenty columns or fewer."""
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "main"),
            HeapMapBlock(64, 64, True, "main"),
        ],
        end=128,
    )
    layout = heapmap.grid_layout(heap, heapmap.build_palette(heap), max_px=200)

    assert layout["width"] * 10 <= 200 + 10
    assert layout["runs"][-1][1] == layout["width"] * layout["height"]


def test_render_png_honours_cell_and_width_options():
    """Custom sizes flow from the CLI flags into the PNG dimensions."""
    heap = _map(
        [HeapMapBlock(0, 16, True, "main"), HeapMapBlock(16, 16, False)], end=32
    )
    palette = heapmap.build_palette(heap)
    layout = heapmap.grid_layout(heap, palette, cell_px=20, max_px=400)

    assert layout["scale"] == 20
    assert (layout["width"], layout["height"]) == (10, 1)
    png = heapmap.render_png(heap, palette, cell_px=20, max_px=400)
    ihdr = struct.unpack(">IIBBBBB", _chunks(png)[0][1])
    # Reason: 200-pixel bitmap plus one 300-pixel legend lane, then strips.
    assert ihdr[:2] == (512, 96)


def test_row_bytes_tiles_exact_windows_without_folds():
    """Each row covers exactly N arena bytes; spans cut at window edges."""
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "main"),
            HeapMapBlock(64, 32, True, None),
            HeapMapBlock(96, 16, False),
        ],
        end=112,
    )
    palette = heapmap.build_palette(heap)
    layout = heapmap.grid_layout(heap, palette, row_bytes=32)

    assert (layout["width"], layout["height"]) == (20, 4)
    assert layout["folds"] == []
    assert layout["runs"] == [[0, 20, 0], [20, 40, 0], [40, 60, 1], [60, 80, 2]]
    rgb, width, height = heapmap.rasterize(heap, palette, layout)
    assert (width, height) == (200, 40)
    assert _pixel(rgb, width, 2, 2) == palette.owners["main"]
    assert _pixel(rgb, width, 2, 32) == palette.free


def test_row_bytes_too_small_for_the_arena_errors():
    """A row size needing past 4096 rows refuses with a larger-size hint."""
    heap = _map([HeapMapBlock(0, 100000, True, "main")], end=100000)

    try:
        heapmap.grid_layout(heap, heapmap.build_palette(heap), row_bytes=1)
    except ValueError as exc:
        assert "capped at 4096" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_palette_json_unknown_owner_and_multi_block_totals():
    heap = _map(
        [
            HeapMapBlock(0, 64, True, "main"),
            HeapMapBlock(64, 32, True, "main"),
            HeapMapBlock(96, 16, False),
        ],
        end=112,
    )
    palette = heapmap.build_palette(heap)
    assert heapmap.owner_bytes(heap) == {"main": 96}
    assert palette.used_colour("unlisted") == heapmap.UNKNOWN_OWNER_RGB
    assert palette.as_json() == {
        "owners": {"main": "#e15e3a"},
        "free": "#c8c8c8",
        "unknown": "#4f8fd6",
    }
    assert list(heapmap.palette_fields(heap)) == [("main", "#e15e3a")]


def test_output_mode_and_inline_sequence_edge_cases():
    assert heapmap.output_mode({"GDR_HEAP_IMAGE": "iterm"}) == "iterm"

    assert heapmap.inline_sequence(b"", "kitty") == "\x1b_Ga=T,f=100,m=0;\x1b\\"

    # 3+ Kitty chunks so a middle frame carries m=1 without a=T,f=100,.
    noise = random.Random(11).randbytes(96 * 128 * 3)
    png = heapmap.encode_png(96, 128, noise)
    sequence = heapmap.inline_sequence(png, "kitty")
    frames = [frame for frame in sequence.split("\x1b\\") if frame]
    assert len(frames) >= 3
    assert frames[0].startswith("\x1b_Ga=T,f=100,m=1;")
    assert all(frame.startswith("\x1b_Gm=1;") for frame in frames[1:-1])
    assert frames[-1].startswith("\x1b_Gm=0;")

    with pytest.raises(ValueError, match="no inline sequence for mode 'file'"):
        heapmap.inline_sequence(png, "file")


def test_empty_heap_grid_rasterize_and_zero_height_helpers():
    empty = _map([], base=0, end=0)
    layout = heapmap.grid_layout(empty)
    assert layout == {
        "width": 0,
        "height": 0,
        "scale": heapmap.SCALE,
        "runs": [],
        "folds": [],
    }
    rgb, width, height = heapmap.rasterize(empty, heapmap.build_palette(empty), layout)
    assert (width, height) == (heapmap.SCALE, heapmap.SCALE)
    assert rgb == bytes(heapmap.BACKGROUND_RGB) * heapmap.SCALE * heapmap.SCALE

    sample = b"\x01\x02\x03" * 4
    assert heapmap.append_endpoint_labels(sample, 4, 0, "start", "end") == (
        sample,
        4,
        0,
    )
    assert heapmap.append_legend(sample, 4, 1, []) == (sample, 4, 1)


def test_distribute_and_split_cells_boundaries():
    # Single tiny block clamped to 1x1 when max_px=10.
    assert heapmap._distribute([1], 1, cell_px=10, max_px=10) == (1, 1, [1])
    # Very narrow max_px < cell_px clamps max_columns=1 and min_columns=1.
    rows, cols, counts = heapmap._distribute([10, 10], 20, cell_px=10, max_px=5)
    assert cols == 1 and rows == 2 and counts == [1, 1]

    # Boundary columns == max_columns (desired=9, rows=4 -> ceil(9/4)=3 == max_columns).
    rows_max, cols_max, _ = heapmap._distribute([1] * 9, 9, cell_px=10, max_px=30)
    assert (rows_max, cols_max) == (4, 3)

    # Boundary columns == min_columns (desired=730, rows=38 -> ceil(730/38)=20 == min_columns).
    rows_min, cols_min, _ = heapmap._distribute([1] * 730, 730, cell_px=10, max_px=800)
    assert (rows_min, cols_min) == (38, 20)

    # Remainder tie-breaking vs quotient order in _split_cells(reserved=True/False).
    assert heapmap._split_cells([3, 5], 8, 7, reserved=True) == [3, 4]
    assert heapmap._split_cells([3, 5], 8, 5, reserved=False) == [2, 3]


def test_row_exact_layout_boundaries_and_unreserved_splitting():
    # Single row and exact MAX_ROWS boundary (4096 rows must not raise).
    small = _map([HeapMapBlock(0, 16, True, "a")], end=16)
    single = heapmap.grid_layout(small, row_bytes=16)
    assert (single["width"], single["height"]) == (20, 1)

    max_ok = _map([HeapMapBlock(0, 4096, True, "a")], end=4096)
    at_limit = heapmap.grid_layout(max_ok, row_bytes=1)
    assert at_limit["height"] == heapmap.MAX_ROWS

    # 1-byte overlap into the second window.
    edge = _map([HeapMapBlock(0, 17, True, "a"), HeapMapBlock(17, 15, False)], end=32)
    edge_layout = heapmap.grid_layout(edge, row_bytes=16)
    assert edge_layout["runs"] == [[0, 20, 0], [20, 22, 0], [22, 40, 1]]

    # len(pieces) == columns (20 pieces in 20 columns -> reserved=True keeps 1 cell each).
    twenty = _map(
        [HeapMapBlock(0, 100, True, "big")]
        + [HeapMapBlock(100 + i, 1, True, f"t{i}") for i in range(19)],
        end=119,
    )
    twenty_layout = heapmap.grid_layout(twenty, row_bytes=119)
    assert len(twenty_layout["runs"]) == 20
    assert all(stop - start == 1 for start, stop, _ in twenty_layout["runs"])

    # len(pieces) > columns (22 pieces in 20 columns -> reserved=False drops tiny pieces).
    many = _map(
        [HeapMapBlock(0, 1000, True, "big")]
        + [HeapMapBlock(1000 + i, 1, True, f"t{i}") for i in range(21)],
        end=1021,
    )
    many_layout = heapmap.grid_layout(many, row_bytes=1021, max_px=200)
    assert many_layout["runs"] == [[0, 20, 0]]

    # Unreserved remainder distribution across unequal pieces (> 20 pieces).
    varied = _map(
        [HeapMapBlock(i * 10, 10 + (i % 5), True, f"b{i}") for i in range(21)],
        end=210,
    )
    varied_layout = heapmap.grid_layout(varied, row_bytes=210, max_px=200)
    assert varied_layout["runs"][-1][1] == 20
    assert sum(stop - start for start, stop, _ in varied_layout["runs"]) == 20


def test_grid_layout_unsorted_clipped_mixed_folds_and_truncated():
    # Unsorted blocks + out-of-range block before base + gap + mixed fold + truncated.
    # Free block sits at index 0 so fold classification checks index < 0 (not <= 0).
    heap = _map(
        [
            HeapMapBlock(100, 50000, False),
            HeapMapBlock(0, 50, True, "below_base"),
            HeapMapBlock(100, 0, True, "zero_size"),
            HeapMapBlock(99900, 100, True, "tail"),
        ],
        base=100,
        end=100000,
        truncated=True,
    )
    palette = heapmap.build_palette(heap)
    grid = heapmap.grid_layout(heap, palette)
    assert any(fold["kind"] == "mixed" for fold in grid["folds"])
    assert any(index < 0 for _s, _e, index in grid["runs"])

    # Out-of-order blocks must sort by address before building spans.
    unsorted = _map(
        [HeapMapBlock(32, 32, True, "b"), HeapMapBlock(0, 32, True, "a")], end=64
    )
    assert [idx for _s, _e, idx in heapmap.grid_layout(unsorted)["runs"]] == [1, 0]

    # Legend entries reflect both unknown span and truncated walk.
    entries = heapmap.legend_entries(heap, palette)
    assert (heapmap.BACKGROUND_RGB, "unknown/unreadable arena span") in entries
    assert (heapmap.BACKGROUND_RGB, "incomplete block walk") in entries

    # Pure unknown-folded vs pure free-folded height stretch with truncated flag.
    free_fold_only = _map(
        [HeapMapBlock(0, 1000, True, "main"), HeapMapBlock(1000, 99000, False)],
        end=100000,
    )
    free_fold_trunc = _map(
        [HeapMapBlock(0, 1000, True, "main"), HeapMapBlock(1000, 99000, False)],
        end=100000,
        truncated=True,
    )
    h_plain = heapmap.grid_layout(free_fold_only)["folds"][0]["height"]
    h_trunc = heapmap.grid_layout(free_fold_trunc)["folds"][0]["height"]
    assert h_trunc == h_plain + 2

    # Unknown gap only in row 0 (unknown_kept=True, unknown_folded=False) triggers gap note.
    gap_in_head = _map(
        [
            HeapMapBlock(100, 900, True, "main"),
            HeapMapBlock(1000, 99000, False),
        ],
        base=0,
        end=100000,
    )
    assert heapmap.grid_layout(gap_in_head)["folds"][0]["height"] == h_plain + 2

    # Summary lines include folded summary and non-zero base arena arithmetic.
    summary = heapmap.summary_lines(gap_in_head)
    assert summary[0].endswith("arena 100000 B")
    assert summary[-1].startswith("  folded: 1 regions, ")
    assert summary[-1].endswith(" B in hatched bands")

    # Unknown gap only in fold (unknown_kept=False, unknown_folded=True).
    gap_in_fold = _map([HeapMapBlock(0, 1000, True, "main")], end=100000)
    assert any(
        text == "unknown/unreadable arena span"
        for _c, text in heapmap.legend_entries(
            gap_in_fold, heapmap.build_palette(gap_in_fold)
        )
    )


def test_rasterize_dividers_with_block_zero_after_block_one_and_legacy_folds():
    # Block 0 sits after block 1 so block 0 has left and top neighbours (index==0 checks).
    heap = _map(
        [
            HeapMapBlock(16, 16, True, "b"),
            HeapMapBlock(0, 16, True, "a"),
        ],
        end=32,
    )
    palette = heapmap.build_palette(heap)
    # 2x2 grid: row 0 = [1, 0], row 1 = [0, -1]; corner at (r=1, c=1) has left and top.
    layout: heapmap.GridLayout = {
        "width": 2,
        "height": 2,
        "scale": 10,
        "runs": [[0, 1, 1], [1, 2, 0], [2, 3, 0]],
        "folds": [],
    }
    rgb, width, height = heapmap.rasterize(heap, palette, layout)
    assert (width, height) == (20, 20)
    # Vertical divider on cell (0, 1) left edge.
    assert _pixel(rgb, width, 10, 4) == heapmap.BACKGROUND_RGB
    # Horizontal divider on cell (1, 0) top edge (owner 0 below owner 1).
    assert _pixel(rgb, width, 4, 10) == heapmap.BACKGROUND_RGB
    # Cell (1, 1) is gap (-1), so its left edge has no divider.
    assert _pixel(rgb, width, 10, 14) == heapmap.BACKGROUND_RGB
    # Cell (1, 0) left edge (col 0) has no divider; interior is blocks[0] ("b").
    assert _pixel(rgb, width, 0, 14) == palette.owners["b"]

    # Corner closure when row 0 has [1, 0] and row 1 has [1, 1] -> no top bar at (1,0),
    # top bar at (1, 1), left bar at (0, 1) -> inner corner at (10, 10) closes.
    wrap_layout: heapmap.GridLayout = {
        "width": 2,
        "height": 2,
        "scale": 10,
        "runs": [[0, 1, 1], [1, 2, 0], [2, 4, 1]],
        "folds": [],
    }
    w_rgb, w_w, _ = heapmap.rasterize(heap, palette, wrap_layout)
    assert _pixel(w_rgb, w_w, 10, 10) == heapmap.BACKGROUND_RGB
    assert _pixel(w_rgb, w_w, 11, 11) == heapmap.BACKGROUND_RGB

    # Unsorted folds and legacy fold missing "rows" key.
    legacy_layout: heapmap.GridLayout = {
        "width": 2,
        "height": 3,
        "scale": 10,
        "runs": [[0, 2, 1], [2, 6, 0]],
        "folds": [
            {"row": 2, "height": 1, "bytes": 8, "kind": "free", "start": 16, "end": 32},  # type: ignore[typeddict-item]
            {
                "row": 1,
                "rows": 1,
                "height": 1,
                "bytes": 8,
                "kind": "free",
                "start": 8,
                "end": 16,
            },
        ],
    }
    l_rgb, l_w, l_h = heapmap.rasterize(heap, palette, legacy_layout)
    assert (l_w, l_h) == (20, 30)
    # Row 1 hatched band sits below row 0 (at y_abs=10, phase=2: x=0 is dark, x=2 is hatch).
    assert _pixel(l_rgb, l_w, 0, 10) == heapmap.BACKGROUND_RGB
    assert _pixel(l_rgb, l_w, 2, 10) == heapmap.FOLD_HATCH_RGB
    assert _pixel(l_rgb, l_w, 0, 20) == heapmap.FOLD_HATCH_RGB
    assert len(l_rgb) == l_w * l_h * 3


def test_wrap_label_legend_capacity_and_legend_plan_boundaries():
    from core.heapmap import _wrap_label, legend_capacity, legend_plan

    # Exact capacity fit on comma join and on single part.
    assert _wrap_label("aaaa, bbbb", 10) == ["aaaa, bbbb"]
    assert _wrap_label("aaaaaaaaaa", 10) == ["aaaaaaaaaa"]
    # Long word with no space hard-cuts at capacity.
    assert _wrap_label("abcdefghij", 4) == ["abcd", "efgh", "ij"]
    # Space at index 0 triggers fallback to capacity, space at index 1 cuts at 1.
    assert _wrap_label(" abcde", 4) == [" abc", "de"]
    assert _wrap_label("a bcdef", 4) == ["a", "bcde", "f"]
    # Space at exact capacity boundary + multiple spaces stripped.
    assert _wrap_label("abcd   ef", 4) == ["abcd", "ef"]
    # Trailing ", " after full-capacity field leaves current empty.
    assert _wrap_label("aaaa, ", 4) == ["aaaa"]

    assert legend_capacity(100, 40) == 1
    assert legend_capacity(200, 800) == 46
    assert legend_capacity(700, 800) == 24

    assert legend_plan([], 100, 100, 800) == ([], 1, 0, 0, 0, 12)
    # 8 lines never wrap even when taller than 2 * used_height.
    eight = [((1, 2, 3), f"item{i}") for i in range(8)]
    assert legend_plan(eight, 100, 10, 800)[1] == 1
    # 9 lines with one_column == budget stays 1 column (one_column = 12 + 9*20 = 192, budget = 2*96 = 192).
    nine = [((1, 2, 3), f"item{i}") for i in range(9)]
    assert legend_plan(nine, 100, 96, 800)[1] == 1
    # 9 lines with one_column > budget wraps to 2 columns.
    wrapped = legend_plan(nine, 100, 95, 800)
    assert wrapped[1] == 2 and wrapped[2] == 5


def test_append_legend_endpoint_labels_and_render_png_pixel_contracts():
    from core.heapmap import append_endpoint_labels, append_legend

    # Multi-row bitmap copy and exact swatch/text positions.
    rgb = b"\x11\x22\x33" * 20 + b"\x44\x55\x66" * 20
    entries = [((200, 100, 50), "A")]
    expanded, ew, eh = append_legend(rgb, 20, 2, entries, used_height=2, max_px=800)
    assert _pixel(expanded, ew, 0, 0) == (0x11, 0x22, 0x33)
    assert _pixel(expanded, ew, 0, 1) == (0x44, 0x55, 0x66)
    assert _pixel(expanded, ew, 20, 0) == (255, 255, 255)
    # Text "A" starts at base_x + 8 + 20 = 20 + 12 + 8 + 20 = 60, y = 8; bit 0 is blank, bit 1 is ink.
    assert _pixel(expanded, ew, 60, 8) == (255, 255, 255)
    assert _pixel(expanded, ew, 60 + 2, 8) == (32, 32, 32)

    labelled, lw, lh = append_endpoint_labels(expanded, ew, eh, "A", "Z")
    assert _pixel(labelled, lw, 0, 22) == (0x11, 0x22, 0x33)
    assert _pixel(labelled, lw, 0, 23) == (0x44, 0x55, 0x66)
    assert lh == eh + 44

    # render_png respects custom palette, row_bytes, and used_height.
    heap = _map(
        [HeapMapBlock(0, 100, True, "main"), HeapMapBlock(100, 9900, False)],
        end=10000,
    )
    custom_palette = heapmap.HeapPalette(owners={"main": (10, 20, 30)})
    png = heapmap.render_png(
        heap, custom_palette, cell_px=10, max_px=400, row_bytes=5000
    )
    default_png = heapmap.render_png(heap, None, cell_px=10, max_px=400, row_bytes=5000)
    assert png != default_png
    ihdr = struct.unpack(">IIBBBBB", _chunks(png)[0][1])
    # 2 rows of 10px = 20px bitmap, 3 wrapped legend lines = 72px, + 44px strips = 116px.
    assert ihdr[1] == 116

    # When bitmap height exceeds legend height, row_bytes height drives PNG height.
    tall_png = heapmap.render_png(
        heap, custom_palette, cell_px=10, max_px=400, row_bytes=1000
    )
    assert struct.unpack(">IIBBBBB", _chunks(tall_png)[0][1])[1] == 100 + 44

    # used_height = layout["height"] * cell_px prevents wrapping when 9 owners fit 2*height.
    nine_owners = _map(
        [HeapMapBlock(i * 100, 100, True, f"o{i}") for i in range(8)]
        + [HeapMapBlock(800, 20000, True, "big")],
        end=20800,
    )
    nine_png = heapmap.render_png(nine_owners)
    nine_ihdr = struct.unpack(">IIBBBBB", _chunks(nine_png)[0][1])
    # 9 rows in 1 column = 12 + 9*20 = 192px + 44px strips = 236px (would wrap if divided by cell_px).
    assert nine_ihdr[1] == 236


def test_summary_lines_without_free_blocks_and_multi_owner_order():
    heap = _map(
        [
            HeapMapBlock(0x100, 64, True, "a_small"),
            HeapMapBlock(0x140, 256, True, "z_large"),
        ],
        base=0x100,
        end=0x240,
    )
    custom = heapmap.HeapPalette(owners={"a_small": (1, 2, 3), "z_large": (4, 5, 6)})
    lines = heapmap.summary_lines(heap, custom)
    assert lines == [
        "small_mem: 2 blocks, 320 B used, 0 B free, arena 320 B",
        "  #040506 owner: z_large, size: 256 B, start: 0x140, end: 0x240",
        "  #010203 owner: a_small, size: 64 B, start: 0x100, end: 0x140",
    ]


def test_hatch_unit_and_wrap_label_and_pixel_edge_cases():
    from core.heapmap import (
        _hatch_unit,
        _wrap_label,
        append_endpoint_labels,
        append_legend,
    )

    # Non-multiple-of-4 width and py>0 phase progression.
    unit = _hatch_unit(1, 3, 0)
    assert len(unit) == 3 * 3 * 3
    # Row 1 (py=1, phase=1): x=0 -> (0+1)%4=1 < 2 -> FOLD_HATCH_RGB.
    assert _pixel(unit, 3, 0, 1) == heapmap.FOLD_HATCH_RGB

    assert _wrap_label("", 10) == [""]
    assert _wrap_label("aaaa, b bb", 4) == ["aaaa", "b bb"]
    assert _wrap_label("aaaa \tbbb", 5) == ["aaaa", "\tbbb"]
    assert _wrap_label("aaaa Xbbb", 5) == ["aaaa", "Xbbb"]

    cap = heapmap.legend_capacity(200, 805)
    assert cap == 46 and type(cap) is int

    wrapped = heapmap.legend_plan(
        [((1, 2, 3), f"item{i}") for i in range(9)], 100, 95, 800
    )
    assert wrapped[4] == 2 * wrapped[3] + 12

    # append_legend respects explicit used_height=10 (wraps 9 items into 2 columns).
    nine_entries = [((1, 2, 3), f"item{i}") for i in range(9)]
    exp_9, ew_9, eh_9 = append_legend(
        b"\x00" * (20 * 200 * 3), 20, 200, nine_entries, used_height=10
    )
    assert len(exp_9) == ew_9 * eh_9 * 3
    assert eh_9 == 200
    assert ew_9 == 236

    # Swatch bounds and buffer length checks.
    exp, ew, eh = append_legend(b"\x11\x22\x33" * 20, 20, 1, [((200, 100, 50), "A")])
    assert len(exp) == ew * eh * 3
    assert _pixel(exp, ew, 20 + 12 + 8, 8 + 14) == (255, 255, 255)

    # Multi-row endpoint label copy and bottom strip ink checks.
    lbl, lw, lh = append_endpoint_labels(exp, ew, eh, "A", "Z")
    assert len(lbl) == lw * lh * 3
    assert _pixel(lbl, lw, 8, 0) == (255, 255, 255)
    # Bottom strip "Z" bottom row (row 6) starts at _STRIP_H + eh + _STRIP_PAD + 12.
    assert _pixel(lbl, lw, 8, 22 + eh + 4 + 12) == (32, 32, 32)


def test_grid_layout_overlapping_zero_size_and_fold_metrics():
    # Overlapping blocks clip against cursor; zero-size block at cursor is skipped;
    # max_px=200 clamps columns to 20 when default max_px=800 would pick more.
    heap = _map(
        [
            HeapMapBlock(100, 0, True, "zero_at_base"),
            HeapMapBlock(100, 50, True, "first"),
            HeapMapBlock(120, 60, True, "overlap"),
            HeapMapBlock(200, 1000, True, "big"),
            HeapMapBlock(1200, 8800, False),
        ],
        base=100,
        end=10000,
    )
    grid = heapmap.grid_layout(heap, max_px=200)
    assert grid["width"] == 20
    assert grid["runs"][0][2] == 1
    assert grid["folds"] == [
        {
            "row": 3,
            "rows": 22,
            "height": 25,
            "bytes": 8780,
            "kind": "free",
            "start": 1220,
            "end": 10000,
        }
    ]

    # Unknown gap only in fold increases fold height via unknown/unreadable note.
    gap_fold = _map([HeapMapBlock(0, 1000, True, "main")], end=100000)
    gap_grid = heapmap.grid_layout(gap_fold)
    assert gap_grid["folds"][0]["kind"] == "unknown"
    assert gap_grid["folds"][0]["height"] == 5

    # Legend entries include N/A for unowned used blocks.
    unowned = _map([HeapMapBlock(0, 64, True, None)], end=64)
    assert heapmap.legend_entries(unowned, heapmap.build_palette(unowned)) == [
        (heapmap.UNKNOWN_OWNER_RGB, "N/A: 64B, 0x0-0x40")
    ]

    # Exact folded byte count in summary_lines.
    summary = heapmap.summary_lines(heap)
    assert summary[-1] == "  folded: 1 regions, 8780 B in hatched bands"


def test_rasterize_gap_below_and_inner_corners_and_exact_owner_arrays():
    heap = _map(
        [
            HeapMapBlock(0, 32, True, "a"),
            HeapMapBlock(32, 32, True, "b"),
            HeapMapBlock(64, 32, True, "c"),
        ],
        end=96,
    )
    palette = heapmap.build_palette(heap)
    # 3x3 grid:
    # row 0: [ 0,  1,  2]
    # row 1: [ 1,  2, -1]
    # row 2: [-1,  0,  0]
    layout: heapmap.GridLayout = {
        "width": 3,
        "height": 3,
        "scale": 10,
        "runs": [
            [0, 1, 0],
            [1, 2, 1],
            [2, 3, 2],
            [3, 4, 1],
            [4, 5, 2],
            [5, 7, -1],
            [7, 9, 0],
        ],
        "folds": [],
    }
    rgb, w, h = heapmap.rasterize(heap, palette, layout)
    assert (w, h) == (30, 30)
    # Gap at (1,2) above block 0 at (2,2): no top divider on (2,2).
    assert _pixel(rgb, w, 24, 20) == palette.owners["a"]
    # Gap at (2,0) left of block 0 at (2,1): no left divider on (2,1).
    assert _pixel(rgb, w, 10, 24) == palette.owners["a"]
    # Corner at (r=1, c=1): _has_left(0,1)=True (1!=0) and _has_top(1,0)=True (1!=0) -> closed.
    assert _pixel(rgb, w, 10, 10) == heapmap.BACKGROUND_RGB
    # Corner at (r=0, c=1): _has_top(0,0)=False -> top-left of (0,1) keeps vertical bar only
    # at x=10..11, wait at (10,0) vertical bar is drawn, check (r=1, c=2): _has_left(0,2)=True, _has_top(1,1)=True (2!=2? no 2==2 -> False!) -> (20, 10) is gap (-1), stays BACKGROUND_RGB.
    # Check (r=2, c=1): top divider at y=20 (up=2 != 0), interior at (10, 22) is owner "a".
    assert _pixel(rgb, w, 10, 20) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, w, 10, 22) == palette.owners["a"]
    # Check (r=2, c=2): _has_left(1,2)=False (-1), _has_top(2,1)=False -> (20, 20) is owner "a".
    assert _pixel(rgb, w, 20, 20) == palette.owners["a"]


def test_rasterize_inner_corner_closure_zero_dimensions_and_leading_fold():
    # Zero width or zero height alone triggers fallback 1x1 cell.
    empty_palette = heapmap.HeapPalette(owners={})
    for bad_w, bad_h in ((1, 0), (0, 1)):
        z_rgb, z_w, z_h = heapmap.rasterize(
            _map([]),
            empty_palette,
            {"width": bad_w, "height": bad_h, "scale": 10, "runs": [], "folds": []},
        )
        assert (z_w, z_h) == (10, 10)
        assert z_rgb == bytes(heapmap.BACKGROUND_RGB) * 100

    # Inner corner closure when cell (r, c) has SAME owner as (r-1, c) and (r, c-1),
    # while (r-1, c-1) differs; use block index 0 as the wrapping owner.
    heap = _map(
        [
            HeapMapBlock(0, 32, True, "wrap0"),
            HeapMapBlock(32, 32, True, "other1"),
        ],
        end=64,
    )
    palette = heapmap.build_palette(heap)
    # 2x3 grid:
    # row 0: [1, 0, -1]
    # row 1: [0, 0,  0]
    wrap_grid: heapmap.GridLayout = {
        "width": 3,
        "height": 2,
        "scale": 10,
        "runs": [[0, 1, 1], [1, 2, 0], [2, 3, -1], [3, 6, 0]],
        "folds": [],
    }
    rgb, w, h = heapmap.rasterize(heap, palette, wrap_grid)
    assert len(rgb) == w * h * 3
    # At (r=1, c=1): _has_left(0, 1) and _has_top(1, 0) are both True -> corner closes.
    assert _pixel(rgb, w, 10, 10) == heapmap.BACKGROUND_RGB
    assert _pixel(rgb, w, 12, 12) == palette.owners["wrap0"]
    # At (r=1, c=2): _has_left(0, 2) is False (gap -1), _has_top(1, 1) is False -> stays wrap0.
    assert _pixel(rgb, w, 20, 10) == palette.owners["wrap0"]

    # Leading folded region starting at address 0 verifies fold["start"] == 0.
    leading_fold = _map(
        [
            HeapMapBlock(0, 50000, False),
            HeapMapBlock(50000, 1000, True, "tail"),
        ],
        end=51000,
    )
    lead_grid = heapmap.grid_layout(leading_fold)
    assert lead_grid["folds"][0]["row"] == 0
    assert lead_grid["folds"][0]["start"] == 0
