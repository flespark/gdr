"""Unit tests for structured terminal help rendering."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

from core.help import (
    CommandHelp,
    HelpField,
    HelpTopic,
    HelpTree,
    find_topic,
    pretty_printer_topic,
    render_terminal,
)
from freertos.commands import build_help_tree
from freertos.heap import HeapGeometry, HeapSnapshot, heap_pairs
from freertos.layout import FreeRtosConfig, build_layout
from freertos.views import task_specs


def test_nested_pretty_printer_topic_comes_from_layout_metadata():
    layout = build_layout(FreeRtosConfig(trace_facility=True), (10, 3, 1))
    tree = build_help_tree(layout)

    topic = find_topic(tree, ("pretty-printers", "task"))

    assert topic is not None
    assert "struct tskTaskControlBlock" in topic.description
    assert {field.name for field in topic.fields} >= {"name", "current_priority"}
    output = render_terminal(tree, ("pretty-printers", "task"))
    assert "NAME\n    frt help pretty-printers task" in output
    assert "FIELDS" in output
    assert "pcTaskName" in output


def test_terminal_renderer_preserves_structured_help_sections():
    tree = build_help_tree()
    overview = render_terminal(tree)
    tasks = render_terminal(tree, ("tasks",))
    printers = render_terminal(tree, ("pretty-printers",))

    assert overview.startswith("FreeRTOS help")
    assert "frt tasks" in overview
    assert "pretty-printers" in overview
    assert "FIELDS" in tasks
    assert "CONFIGURATION" in tasks
    assert "LIMITATIONS" in tasks
    assert "NAME\n    frt help pretty-printers" in printers


def test_heap_help_matches_summary_and_problem_fields():
    tree = build_help_tree()
    topic = find_topic(tree, ("heap",))
    assert topic is not None
    documented = {name for field in topic.fields for name in field.name.split("/")}
    for verdict in (
        "ok",
        "mismatch: free block 0x2000 missing",
        "unavailable: unreadable",
    ):
        snap = HeapSnapshot(
            geometry=HeapGeometry(kind=4, algorithm="heap_4"),
            allocs=12,
            frees=4,
            cross_check=verdict,
        )
        pairs = dict(heap_pairs(snap))
        assert pairs.keys() <= documented
        assert pairs["Allocated"] == "12" and pairs["Freed"] == "4"
        assert "CrossCheck" not in pairs
        assert ("Check[HeapCrossCheck]" in pairs) == (verdict != "ok")
    output = render_terminal(tree, ("heap",))
    assert "Allocs/Frees" not in output
    assert "operation counts" in output
    assert "frt check heap" in output


def test_free_rtos_detail_help_uses_single_object_problem_and_entry_fields():
    tree = build_help_tree()
    for kind in ("task", "queue", "semaphore", "mutex", "timer", "eventgroup"):
        topic = find_topic(tree, (kind,))
        assert topic is not None
        names = {field.name for field in topic.fields}
        assert "Check[name]" in names
        assert "Checks" not in names and "OwnerCheck/Checks" not in names
        assert "Key: Value" in topic.description
        assert "merged table" not in topic.description
    queue = find_topic(tree, ("queue",))
    assert queue is not None
    assert "Item[n]" in {field.name for field in queue.fields}
    assert "Item" not in {field.name for field in queue.fields}
    event = find_topic(tree, ("eventgroup",))
    assert event is not None
    assert "Waiter[n]" in {field.name for field in event.fields}


def test_high_water_help_and_panel_column_document_peak_used_bytes():
    topic = find_topic(build_help_tree(), ("tasks",))
    assert topic is not None
    description = next(
        field.description for field in topic.fields if field.name == "HighWater"
    )
    assert (
        "Historical maximum" in description
        and "before scheduler startup" in description
    )
    assert "max(Used," in description
    assert any("HighWater >= Used" in note for note in topic.limitations)
    specs = task_specs(
        base_priority=False,
        stack=True,
        high_water=True,
        runtime=False,
        smp=False,
        affinity=False,
    )
    high = next(spec for spec in specs if spec.key == "HighWater")
    assert "historical maximum stack bytes used" in high.doc


def test_overview_omits_the_alias_section_when_no_topic_declares_aliases():
    tree = HelpTree(
        "test",
        "Test tools",
        "Inspect data",
        (
            HelpTopic("heap", "Memory", "Inspect memory"),
            CommandHelp("dump", "Save image", "Write fixture data"),
        ),
    )

    overview = render_terminal(tree)

    assert "GUIDE" in overview and "COMMAND" in overview
    assert "    heap  Memory" in overview
    assert "    test dump  Save image" in overview
    assert "ALIASES" not in overview
    assert overview.endswith("Run 'test help <topic>' for detailed help.")


def test_category_descriptions_and_sectionless_topics_render():
    tree = HelpTree(
        "test",
        "Test tools",
        "Inspect data",
        (HelpTopic("heap", "Memory", "Inspect memory"),),
        category_descriptions=(("Guide", "Guides that read data"),),
    )

    overview = render_terminal(tree)
    detail = render_terminal(tree, ("heap",))

    assert "GUIDE\n    Guides that read data\n\n    heap  Memory" in overview
    assert detail.startswith("NAME\n    test help heap - Memory")
    assert detail.endswith("    Inspect memory")


def test_unknown_topic_renders_an_empty_document():
    tree = build_help_tree()

    assert render_terminal(tree, ("missing",)) == ""
    assert render_terminal(tree, ("tasks", "missing")) == ""


def test_duplicate_display_names_keep_distinct_printer_slugs():
    name_field = SimpleNamespace(
        name="name", path=("name",), kind="string", summary=True
    )
    layout = SimpleNamespace(
        structs={
            "struct a_b": SimpleNamespace(
                display_name="a b", fields={"name": name_field}
            ),
            "struct a.b": SimpleNamespace(display_name="a b", fields={}),
        }
    )

    topic = pretty_printer_topic(cast(Any, layout))

    assert [child.name for child in topic.children] == ["a-b", "struct-a-b"]
    assert [child.summary for child in topic.children] == [
        "a b fold for `struct a_b`",
        "a b fold for `struct a.b`",
    ]
    assert topic.children[0].fields == (
        HelpField("name", "Reads `name` and renders it as a quoted string."),
    )
    assert topic.children[1].fields[0].name == "(none)"


def test_pretty_printer_topic_without_a_layout_documents_initialization():
    topic = pretty_printer_topic(None)

    assert topic.children == ()
    assert "Initialise an RTOS adapter" in topic.description


def test_command_completion_suggests_help_topics_without_target_walk(monkeypatch):
    import freertos.commands as commands

    monkeypatch.setattr(
        commands,
        "active",
        lambda: (_ for _ in ()).throw(AssertionError("target walk")),
    )

    assert commands._RUNTIME.complete("help ta", "ta") == ["tasks", "task"]
    assert "heap" in commands._RUNTIME.complete("help ", None)
