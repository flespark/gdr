"""Unit tests for pure presentation models and builders."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any, cast

import pytest

from core.api import (
    checks_to_dict,
    object_detail_to_dict,
    object_table_to_dict,
)
from core.formatting import SourceLoc
from core.presentation import (
    BacktraceFrame,
    Cell,
    CheckFinding,
    CheckReport,
    CheckScopeError,
    ColumnSpec,
    ObjectDetail,
    ObjectTable,
    SystemSummary,
    address_cell,
    build_backtrace_report,
    check_findings,
    count_cell,
    merged_detail_table,
    number_cell,
    raw_cell,
    right_aligned_keys,
    sections_from_pairs,
    symbol_cell,
    system_summary_pairs,
    text_cell,
    verdict_severity,
    waiters_cell,
)


# --- _dict_list ---
def _dict_list(value: object) -> list[dict[str, object]]:
    """Narrow a serialized list of objects for typed assertions."""
    assert isinstance(value, list)
    result: list[dict[str, object]] = []
    for item in value:
        assert isinstance(item, dict)
        result.append(item)
    return result


# --- test_cell_helpers_pair_text_with_their_machine_value ---
def test_cell_helpers_pair_text_with_their_machine_value():
    """Each column kind carries the value a plugin needs without re-parsing."""
    assert text_cell("worker").value is None
    assert number_cell(7).value == 7
    assert number_cell(None).text == "N/A"
    assert address_cell(0x2000).text == "0x00002000"
    assert symbol_cell(0x1000, "worker_entry").text == "<worker_entry>"
    assert symbol_cell(0x1000, "worker_entry").value == 0x1000
    assert waiters_cell("2@a,b", ["a", "b"]).value == ["a", "b"]
    assert waiters_cell("0", []).value == []
    assert waiters_cell("N/A").value is None
    assert raw_cell("auto", 0x8).value == 0x8
    assert raw_cell("auto", 0x8).text == "auto"
    assert waiters_cell("2@a,b", ["a", "b"]).text == "2@a,b"


# --- test_count_cell_keeps_states_without_a_tick_count_valueless ---
def test_count_cell_keeps_states_without_a_tick_count_valueless():
    """``overdue`` and ``N/A`` are states, not numbers to fabricate."""
    assert count_cell("42").value == 42
    assert count_cell("overdue").value is None
    assert count_cell(None).text == "N/A"
    assert count_cell(None).value is None


# --- test_from_cells_splits_text_and_values_and_omits_untyped_rows ---
def test_from_cells_splits_text_and_values_and_omits_untyped_rows():
    """Text and value come from one path, so they cannot drift apart."""
    table = ObjectTable.from_cells(
        ["Name", "Count"],
        [[text_cell("worker"), number_cell(3)]],
    )

    assert table.rows == [["worker", "3"]]
    assert table.value_rows == [[None, 3]]

    text_only = ObjectTable.from_cells(["Name"], [[text_cell("worker")]])
    assert text_only.value_rows is None


# --- test_from_specs_derives_headers_and_elastic_priority ---
def test_from_specs_derives_headers_and_elastic_priority():
    """The spec list is the single source for headers and shrink flags."""
    specs = (
        ColumnSpec("Name", elastic="left"),
        ColumnSpec("Count", kind="int", align="right"),
        ColumnSpec("Source", kind="file", elastic="right"),
    )
    table = ObjectTable.from_specs(
        specs,
        [[text_cell("w"), number_cell(1), text_cell("src/main.c:10")]],
        elastic=("Source", "Name"),
        id_key="Name",
    )

    assert table.headers == ["Name", "Count", "Source"]
    assert table.elastic == ("Source", "Name")
    assert table.elastic_modes() == {"Name": "left", "Source": "right"}
    assert table.value_rows == [[None, 1, None]]


# --- test_table_assembly_rejects_drift_between_text_and_values ---
def test_table_assembly_rejects_drift_between_text_and_values():
    """A row appended to only one of the two views is a defect, not data."""
    with pytest.raises(RuntimeError) as column_error:
        ObjectTable.from_cells(
            ["Name"],
            [[text_cell("w")]],
            column_specs=(ColumnSpec("Name"), ColumnSpec("Extra")),
        )
    assert str(column_error.value) == "column_specs (2) must match headers (1)"

    with pytest.raises(RuntimeError) as elastic_error:
        ObjectTable.from_specs(
            (ColumnSpec("Name"),),
            [[text_cell("w")]],
            elastic=("Name",),
        )
    assert str(elastic_error.value) == (
        "elastic columns are not flagged in the specs: ['Name']"
    )

    with pytest.raises(RuntimeError) as row_error:
        ObjectTable.from_cells(["Name", "Count"], [[text_cell("w")]])
    assert str(row_error.value) == "row has 1 cells for 2 headers"

    with pytest.raises(RuntimeError) as mirror_error:
        ObjectTable(headers=["Name"], rows=[["w"]], value_rows=[])
    assert str(mirror_error.value) == "ObjectTable value_rows must mirror rows"

    with pytest.raises(RuntimeError) as width_error:
        ObjectTable(headers=["Name"], rows=[["w"]], value_rows=[["w", "x"]])
    assert str(width_error.value) == "ObjectTable value_rows must mirror row width"

    with pytest.raises(RuntimeError) as source_error:
        ObjectTable(headers=["Name"], rows=[["w"]], value_rows=[["w"]], source_rows=[])
    assert str(source_error.value) == "ObjectTable source_rows must mirror rows"


# --- test_check_report_defaults_are_independent_and_frozen ---
def test_from_cells_and_from_specs_preserve_defaults_messages_and_align_symbols():
    table = ObjectTable.from_cells(
        ["Name", "Sym"],
        [
            [text_cell("a"), symbol_cell(0x136)],
            [text_cell("b"), symbol_cell(0x1000005A6C)],
        ],
        messages=("note",),
        column_specs=(ColumnSpec("Name"), ColumnSpec("Sym", kind="symbol")),
    )
    assert table.messages == ["note"]
    assert table.id_key == ""
    assert table.rows == [
        ["a", "0x0000000136"],
        ["b", "0x1000005a6c"],
    ]

    elastic_only = ObjectTable.from_cells(
        ["Name"], [[text_cell("w")]], elastic=("Name",)
    )
    assert elastic_only.elastic == ("Name",)

    from_specs = ObjectTable.from_specs(
        (ColumnSpec("Name"),),
        [[text_cell("w")]],
        messages=("kept",),
    )
    assert from_specs.id_key == ""
    assert from_specs.messages == ["kept"]


def test_check_report_defaults_are_independent_and_frozen():
    """Reports carry empty mutable collections without sharing them between instances."""
    first = CheckReport()
    second = CheckReport()

    assert first.findings == [] and first.warnings == []
    assert first.empty_message is None
    first.findings.append(CheckFinding("BoundsCheck", "ok"))
    first.warnings.append("limited")
    assert second.findings == [] and second.warnings == []
    assert (
        CheckReport(empty_message="nothing matched").empty_message == "nothing matched"
    )
    with pytest.raises(FrozenInstanceError):
        first.empty_message = "changed"  # type: ignore[misc]


# --- test_check_scope_error_is_a_value_error ---
def test_check_scope_error_is_a_value_error():
    error = CheckScopeError("unknown check scope")
    assert isinstance(error, ValueError)
    assert str(error) == "unknown check scope"


# --- test_verdict_severity_classifies_both_documented_conventions ---
def test_verdict_severity_classifies_both_documented_conventions():
    """Verdict-prefixed values and named verdicts both classify."""
    assert verdict_severity("TaskCount", "ok") == "ok"
    assert verdict_severity("ListIntegrity", "fail: chain broken") == "fail"
    assert verdict_severity("HeapCrossCheck", "skipped: unreadable") == "skipped"
    assert verdict_severity("OffsetCheck", "ok") == "ok"
    assert verdict_severity("SlotCheck", "N/A") == "skipped"
    assert verdict_severity("AlignmentCheck", "size 0 must be positive") == "fail"
    assert verdict_severity("Consistency", "ok") == "ok"
    assert verdict_severity("Consistency", "ok (nodes match)") == "ok"
    assert verdict_severity("Consistency", "mismatch: 2 != 3") == "fail"
    assert verdict_severity("Consistency", "N/A (unavailable)") == "skipped"
    assert verdict_severity("FreeCountCheck", "ok (3)") == "ok"
    assert verdict_severity("FreeCountCheck", "unavailable: no counter") == "skipped"
    assert verdict_severity("FreeCountCheck", "invalid count") == "skipped"
    assert verdict_severity("FreeCountCheck", "<invalid> pointer") == "skipped"
    assert verdict_severity("Consistency", "invalid") == "skipped"
    assert verdict_severity("Checks", "ok") == "ok"
    assert verdict_severity("Checks", "2 failed, 3 verified") == "fail"
    assert verdict_severity("Name", "worker1") == "info"
    assert verdict_severity("OffsetCheck", "OK") == "ok"
    assert verdict_severity("OffsetCheck", "OK (aligned)") == "ok"
    assert verdict_severity("Checks", "OK (all verified)") == "ok"
    assert verdict_severity("Checks", "OK") == "ok"


# --- test_sections_from_pairs_groups_only_verdict_rows ---
def test_sections_from_pairs_groups_only_verdict_rows():
    """A detail section highlights the checks, never the plain facts."""
    sections = sections_from_pairs(
        [
            ("Name", "worker1"),
            ("OffsetCheck", "ok"),
            ("SlotCheck", "bad"),
            ("Consistency", "ok (nodes match)"),
            ("FreeCountCheck", "N/A"),
            ("Count", "3"),
        ],
        title="Diagnostics",
    )

    assert len(sections) == 1
    assert sections[0].title == "Diagnostics"
    assert [(row.key, row.severity) for row in sections[0].rows] == [
        ("OffsetCheck", "ok"),
        ("SlotCheck", "fail"),
        ("Consistency", "ok"),
        ("FreeCountCheck", "skipped"),
    ]
    assert sections_from_pairs([("Name", "worker1")]) == []


# --- test_check_findings_parses_verdicts_into_structured_rows ---
def test_check_findings_parses_verdicts_into_structured_rows():
    """The checks operation payload needs no string splitting on the client."""
    findings = check_findings(
        [
            ("TaskCount", "ok"),
            ("Tick", "ok: 100"),
            ("Heap", "fail: blocks disagree"),
        ],
        scope="system",
    )

    assert [finding.verdict for finding in findings] == ["ok", "ok", "fail"]
    assert findings[0].detail == ""
    assert findings[1].detail == "100"
    assert findings[2].detail == "blocks disagree"
    assert findings[2].scope == "system"


# --- test_serialized_table_carries_columns_values_kind_and_ids ---
def test_check_findings_defaults_to_info_and_preserves_name_and_scope():
    findings = check_findings([("Plain", " note : detail "), ("Bad", "ok: fine")])
    assert findings[0] == CheckFinding("Plain", "info", "detail", "")
    assert findings[1] == CheckFinding("Bad", "ok", "fine", "")


def test_serialized_table_carries_columns_values_kind_and_ids():
    """The response carries the columns, cells, and row IDs the UI needs."""
    table = ObjectTable.from_specs(
        (ColumnSpec("Name"), ColumnSpec("Addr", kind="addr")),
        [[text_cell("worker"), address_cell(0x2000)]],
        id_key="Addr",
    )

    rendered = object_table_to_dict(table, kind="task")

    assert rendered["kind"] == "task"
    assert rendered["value_rows"] == [[None, 0x2000]]
    assert rendered["ids"] == [0x2000]
    assert _dict_list(rendered["columns"])[1]["kind"] == "addr"


# --- test_symbol_cell_source_makes_a_located_table_only_when_present ---
def test_symbol_cell_source_makes_a_located_table_only_when_present():
    """Only tables with a located cell carry ``source_rows``; others stay as before."""
    located = ObjectTable.from_specs(
        (ColumnSpec("Name"), ColumnSpec("Entry", kind="symbol")),
        [
            [
                text_cell("tshell"),
                symbol_cell(0x100, "main", SourceLoc("/src/shell.c", 12, "shell.c")),
            ]
        ],
    )
    assert located.source_rows == [[None, SourceLoc("/src/shell.c", 12, "shell.c")]]

    plain = ObjectTable.from_specs(
        (ColumnSpec("Name"), ColumnSpec("Entry", kind="symbol")),
        [[text_cell("tshell"), symbol_cell(0x100, "main")]],
    )
    assert plain.source_rows is None


# --- test_serialized_table_carries_source_rows_as_file_and_line ---
def test_serialized_table_carries_source_rows_as_file_and_line():
    """The response names each located cell's file and line, or null."""
    table = ObjectTable.from_specs(
        (ColumnSpec("Name"), ColumnSpec("Entry", kind="symbol")),
        [
            [
                text_cell("tshell"),
                symbol_cell(0x100, "main", SourceLoc("/src/shell.c", 12, "shell.c")),
            ]
        ],
    )

    rendered = object_table_to_dict(table, kind="task")

    # Reason: "file" is GDB's resolved path; "name" is the path as the debug
    # information recorded it, which the extension falls back to.
    assert rendered["source_rows"] == [
        [
            None,
            {"file": "/src/shell.c", "name": "shell.c", "line": 12},
        ]
    ]


# --- test_serialized_detail_keeps_flat_pairs_and_adds_severity ---
def test_serialized_detail_keeps_flat_pairs_and_adds_severity():
    """pairs stays the text contract; sections adds the grouped verdicts."""
    pairs = [("Name", "worker1"), ("OffsetCheck", "ok")]
    detail = ObjectDetail(pairs=pairs, sections=sections_from_pairs(pairs))

    rendered = object_detail_to_dict(detail)

    assert rendered["pairs"] == [["Name", "worker1"], ["OffsetCheck", "ok"]]
    assert rendered["sections"] == [
        {
            "title": "Checks",
            "rows": [{"key": "OffsetCheck", "value": "ok", "severity": "ok"}],
        }
    ]


# --- test_serialized_checks_report_findings_and_counts ---
def test_serialized_checks_report_findings_and_counts():
    """Counts let a badge render without walking the findings."""
    rendered = checks_to_dict(
        [
            CheckFinding("TaskCount", "ok"),
            CheckFinding("Heap", "fail", "disagree"),
            CheckFinding("TimerList", "fail", "broken"),
        ]
    )

    assert rendered["counts"] == {"fail": 2, "ok": 1}
    assert _dict_list(rendered["findings"])[1]["detail"] == "disagree"


# --- _specs ---
def _specs(table):
    return {spec.key: spec for spec in table.column_specs}


# --- test_rows_are_objects_and_columns_the_union_of_their_properties ---
def test_rows_are_objects_and_columns_the_union_of_their_properties():
    """Each object is one row; a property another object lacks reads N/A."""
    table = merged_detail_table(
        "semaphore",
        [
            [("Name", "sem_a"), ("Address", "0x2000"), ("Value", "1")],
            [
                ("Name", "sem_b"),
                ("Address", "0x2010"),
                ("Value", "0"),
                ("Policy", "PRIO"),
            ],
        ],
    )

    assert table.headers == ["Name", "Address", "Value", "Policy"]
    assert table.rows == [
        ["sem_a", "0x00002000", "1", "N/A"],
        ["sem_b", "0x00002010", "0", "PRIO"],
    ]


# --- test_from_specs_aligns_wide_64bit_addresses_to_highest_significant_digit ---
def test_from_specs_aligns_wide_64bit_addresses_to_highest_significant_digit():
    specs = (
        ColumnSpec("Name"),
        ColumnSpec("PC", kind="pc"),
        ColumnSpec("Addr", kind="addr", align="right"),
    )
    table = ObjectTable.from_specs(
        specs,
        [
            [text_cell("hi"), symbol_cell(0x1000005A6C), address_cell(0x4000002000)],
            [text_cell("lo"), symbol_cell(0x136), address_cell(0x1000)],
        ],
    )
    assert table.rows == [
        ["hi", "0x1000005a6c", "0x4000002000"],
        ["lo", "0x0000000136", "0x0000001000"],
    ]


# --- test_addr_kind_right_aligns_without_an_explicit_declaration ---
def test_addr_kind_right_aligns_without_an_explicit_declaration():
    """One rule drives the plugin contract and the text renderer."""
    specs = (
        ColumnSpec("Name"),
        ColumnSpec("Prio", kind="int", align="right"),
        ColumnSpec("Addr", kind="addr"),
    )
    assert right_aligned_keys(specs) == ("Prio", "Addr")

    table = ObjectTable.from_specs(
        specs, [[text_cell("worker"), number_cell(1), address_cell(0x10)]]
    )
    assert [spec.align for spec in table.column_specs] == ["left", "right", "right"]
    assert table.right_align_keys() == ("Prio", "Addr")

    direct = ObjectTable(
        headers=["Addr"],
        rows=[["0x10"]],
        column_specs=(ColumnSpec("Addr", kind="addr"),),
    )
    assert direct.column_specs[0].align == "right"
    assert direct.right_align_keys() == ("Addr",)


# --- test_address_is_the_row_identity_and_addr_kind ---
def test_address_is_the_row_identity_and_addr_kind():
    """The Address column is the id key and carries the addr kind."""
    table = merged_detail_table("mutex", [[("Name", "m"), ("Address", "0x3000")]])

    assert table.id_key == "Address"
    assert _specs(table)["Address"].kind == "addr"
    assert _specs(table)["Address"].align == "right"
    rendered = object_table_to_dict(table, kind="mutex")
    assert rendered["ids"] == ["0x3000"]


# --- test_repeating_keys_collapse_into_one_entry_column ---
def test_repeating_keys_collapse_into_one_entry_column():
    """``Msg[n]``, ``Slot[n]`` and ``Waiter: <name>`` share a column per stem."""
    table = merged_detail_table(
        "msgqueue",
        [
            [
                ("Name", "q"),
                ("Address", "0x4000"),
                ("Msg[0]", "@0x1 payload=aa"),
                ("Msg[1]", "@0x2 payload=bb"),
            ],
            [("Name", "r"), ("Address", "0x4010")],
        ],
    )

    assert table.headers == ["Name", "Address", "Msg"]
    assert table.rows[0][2] == "Msg[0]: @0x1 payload=aa; Msg[1]: @0x2 payload=bb"
    # Reason: no entries is an empty cell, not N/A; N/A is for an absent property.
    assert table.rows[1][2] == ""


# --- test_a_verdict_value_marks_its_column_diag_and_others_stay_basic ---
def test_a_verdict_value_marks_its_column_diag_and_others_stay_basic():
    """A consistency verdict puts its column in the diagnostic group."""
    table = merged_detail_table(
        "mailbox",
        [
            [("Name", "mb"), ("Address", "0x5000"), ("OffsetCheck", "ok")],
            [
                ("Name", "mc"),
                ("Address", "0x5010"),
                ("OffsetCheck", "fail: in_offset >= size"),
            ],
        ],
    )

    specs = _specs(table)
    assert specs["Name"].group == "basic"
    assert specs["Address"].group == "basic"
    assert specs["OffsetCheck"].group == "diag"


# --- test_name_is_elastic_and_the_table_is_serialized_with_groups ---
def test_name_is_elastic_and_the_table_is_serialized_with_groups():
    """Name may shrink on narrow widths; the serialized columns carry their group."""
    table = merged_detail_table(
        "timer", [[("Name", "t"), ("Address", "0x6000"), ("State", "active")]]
    )

    assert table.elastic == ("Name",)
    rendered = object_table_to_dict(table, kind="timer")
    columns = rendered["columns"]
    assert isinstance(columns, list)
    assert {column["key"]: column["group"] for column in columns} == {
        "Name": "basic",
        "Address": "basic",
        "State": "basic",
    }


# --- test_merge_preserves_typed_overrides_and_source_rows ---
def test_merge_preserves_typed_overrides_and_source_rows():
    source = SourceLoc("/src/main.c", 12, "main.c")
    table = merged_detail_table(
        "timer",
        [[("Name", "t"), ("Address", "0x1000"), ("Callback", "<cb>")]],
        cell_overrides=[{"Callback": Cell("<cb>", 0x2000, source)}],
        column_specs=[ColumnSpec("Callback", kind="symbol")],
    )
    data = cast(Any, object_table_to_dict(table))
    assert data["value_rows"][0][-1] == 0x2000
    assert data["source_rows"][0][-1] == {
        "file": "/src/main.c",
        "name": "main.c",
        "line": 12,
    }
    assert data["columns"][-1]["kind"] == "symbol"


# --- _unwind_frame ---
def test_merged_detail_table_declared_metadata_defaults_and_elastic():
    table = merged_detail_table(
        "item",
        [
            [
                ("Name", "alpha"),
                ("Address", "0x10"),
                ("Path", "/src/a.c"),
                ("Note", "right"),
                ("StateCheck", "ok"),
            ]
        ],
        column_specs=(
            ColumnSpec("Path", kind="file", doc="source path"),
            ColumnSpec("Note", align="right", doc="note doc"),
        ),
    )
    specs = {spec.key: spec for spec in table.column_specs}
    assert specs["Name"].kind == "text"
    assert specs["Name"].align == "left"
    assert specs["Name"].elastic == "left"
    assert specs["Name"].doc == ""
    assert specs["Name"].group == "basic"
    assert specs["Address"].kind == "addr"
    assert specs["Address"].align == "right"
    assert specs["Address"].elastic == "full"
    assert specs["Path"].kind == "file"
    assert specs["Path"].align == "left"
    assert specs["Path"].elastic == "right"
    assert specs["Path"].doc == "source path"
    assert specs["Note"].kind == "text"
    assert specs["Note"].align == "right"
    assert specs["Note"].elastic == "full"
    assert specs["Note"].doc == "note doc"
    assert specs["StateCheck"].group == "diag"
    assert table.elastic == ("Name",)
    assert table.id_key == "Address"

    no_name = merged_detail_table(
        "item",
        [[("Path", "/src/a.c")]],
        column_specs=(ColumnSpec("Path", kind="file"),),
    )
    assert no_name.elastic == ()
    assert no_name.id_key == ""

    missing_id = merged_detail_table("item", [[("Name", "n")]], id_key="Address")
    assert missing_id.id_key == ""


def _unwind_frame(
    index: int, pc: int, method: str, evidence: tuple[str, ...] = ()
) -> Any:
    return SimpleNamespace(
        index=index,
        pc=pc,
        method=method,
        address_in_block=pc,
        segment=None,
        evidence=list(evidence),
    )


# --- _unwind_result ---
def _unwind_result(
    *,
    stop_reason: str = "seed",
    complete: bool = True,
    frames: tuple[Any, ...] = (),
    transitions: tuple[Any, ...] = (),
    truncated: bool = False,
) -> Any:
    return SimpleNamespace(
        frames=list(frames),
        stop_reason=stop_reason,
        complete=complete,
        transitions=list(transitions),
        truncated=truncated,
        segments=[],
    )


# --- _report ---
def _report(result: Any, **overrides: Any):
    kwargs: dict[str, Any] = {
        "task": "worker",
        "address": 0x2000_1000,
        "architecture": "cortex-m",
        "abi": "eabi",
        "source": "tasks.c",
        "bounds": "task",
        "max_depth": 8,
        "result": result,
        "metadata": None,
        "symbol_lookup": lambda *_: None,
        "source_lookup": lambda *_: None,
    }
    kwargs.update(overrides)
    return build_backtrace_report(**kwargs)


# --- test_backtrace_report_notes_missing_metadata_and_the_seed_method ---
def test_backtrace_report_notes_missing_metadata_and_the_seed_method():
    """A report without ELF metadata says so instead of implying a clean unwind."""
    report = _report(_unwind_result(stop_reason="no-unwind-info"))

    assert report.method == "seed"
    assert report.frames == []
    assert report.messages == ["no ELF unwind metadata could be read"]
    assert report.stop_reason == "no-unwind-info"
    assert report.bounds == "task" and report.max_depth == 8
    assert report.abi == "eabi"


# --- test_backtrace_report_labels_a_precise_fault_and_keeps_frame_evidence ---
def test_backtrace_report_labels_a_precise_fault_and_keeps_frame_evidence():
    """A synchronous fault renames the stop reason and every evidence line survives."""
    fault = SimpleNamespace(precise=True, fault="HardFault", evidence="CFSR=0x2")
    result = _unwind_result(
        stop_reason="no-unwind-info",
        complete=True,
        frames=(
            _unwind_frame(0, 0x1000, "seed"),
            _unwind_frame(1, 0x1004, "cfi", ("CFI CFA=sp+16",)),
        ),
        transitions=(
            SimpleNamespace(
                from_segment="handler",
                to_segment="thread",
                pc=0x1008,
                evidence="EXC_RETURN",
            ),
        ),
    )

    report = _report(result, metadata=object(), fault=fault, initial_messages=("note",))

    assert report.method == "cfi"
    assert report.stop_reason == "synchronous-fault"
    assert report.messages == [
        "note",
        "synchronous fault HardFault: CFSR=0x2",
        "no EHABI/CFI entry covers the stop PC and the frame-pointer chain did not validate",
        "exception transition handler -> thread at 0x1008 (EXC_RETURN)",
        "frame 1: CFI CFA=sp+16",
    ]
    assert [(frame.index, frame.pc, frame.method) for frame in report.frames] == [
        (0, 0x1000, "seed"),
        (1, 0x1004, "cfi"),
    ]


# --- test_backtrace_report_keeps_an_incomplete_fault_stop_reason ---
def test_backtrace_report_keeps_an_incomplete_fault_stop_reason():
    """An incomplete unwind keeps its own stop reason even when a fault is precise."""
    fault = SimpleNamespace(precise=True, fault="HardFault", evidence="CFSR=0x2")
    imprecise = SimpleNamespace(precise=False, fault="MemManage", evidence="MMFAR")

    incomplete = _report(
        _unwind_result(stop_reason="depth-limit", complete=False),
        metadata=object(),
        fault=fault,
    )
    imprecise = _report(
        _unwind_result(stop_reason="depth-limit"), metadata=object(), fault=imprecise
    )

    assert incomplete.stop_reason == "depth-limit"
    assert incomplete.messages == ["synchronous fault HardFault: CFSR=0x2"]
    assert imprecise.messages == []


# --- test_object_table_rejects_ragged_typed_and_source_rows ---
def test_backtrace_report_copies_frame_and_report_fields():
    frame = SimpleNamespace(
        index=1,
        pc=0x1004,
        method="cfi",
        address_in_block=0x1002,
        segment="thread",
        evidence=("CFI CFA=sp+16",),
    )
    transition = SimpleNamespace(
        from_segment="handler", to_segment="thread", pc=0x1008, evidence="EXC"
    )
    segment = "handler-segment"
    result = SimpleNamespace(
        frames=[frame],
        stop_reason="done",
        complete=True,
        transitions=[transition],
        truncated=True,
        segments=[segment],
    )
    report = build_backtrace_report(
        task="worker",
        address=0x2000,
        architecture="armv7-m",
        abi="aapcs32",
        source="saved",
        bounds="task",
        max_depth=7,
        result=result,
        metadata=object(),
        symbol_lookup=lambda address: f"sym:{address:#x}",
        source_lookup=lambda _address: SourceLoc("/src/a.c", 12, "a.c"),
        initial_messages=("init",),
    )
    assert report.frames == [
        BacktraceFrame(
            index=1,
            pc=0x1004,
            method="cfi",
            symbol="sym:0x1002",
            source=SourceLoc("/src/a.c", 12, "a.c"),
            segment="thread",
        )
    ]
    assert report.task == "worker"
    assert report.address == 0x2000
    assert report.architecture == "armv7-m"
    assert report.abi == "aapcs32"
    assert report.source == "saved"
    assert report.bounds == "task"
    assert report.max_depth == 7
    assert report.complete is True
    assert report.truncated is True
    assert report.stop_reason == "done"
    assert report.segments == [segment]
    assert report.transitions == [transition]


def test_system_summary_pairs_defaults_keep_na_labels():
    pairs = system_summary_pairs(SystemSummary())
    assert pairs == [
        ("Current task", "N/A"),
        ("Task number", "N/A"),
        ("Tick count", "N/A"),
        ("Heap allocator", "N/A"),
    ]


def test_object_table_rejects_ragged_typed_and_source_rows():
    """A short typed or located row is a construction defect, not display data."""
    with pytest.raises(RuntimeError, match="row width"):
        ObjectTable(
            headers=["Name", "Addr"], rows=[["w", "0x1000"]], value_rows=[["w"]]
        )

    with pytest.raises(RuntimeError, match="source_rows must mirror rows"):
        ObjectTable(headers=["Name"], rows=[["w"]], value_rows=[["w"]], source_rows=[])


# --- test_detail_from_pairs_derives_sections_and_keeps_the_flat_block ---
def test_detail_from_pairs_derives_sections_and_keeps_the_flat_block():
    """Flat pairs stay printable while the grouped view carries verdict severity."""
    detail = ObjectDetail.from_pairs([("Name", "worker"), ("SlotCheck", "fail: gap")])

    assert detail.pairs == [("Name", "worker"), ("SlotCheck", "fail: gap")]
    assert detail.found is True and detail.message is None
    assert [row.key for row in detail.sections[0].rows] == ["SlotCheck"]
    hidden = ObjectDetail.from_pairs([], found=False)
    assert hidden.sections == []
    assert hidden.found is False
