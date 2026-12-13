"""Real QEMU checks for the machine-readable API on the FreeRTOS lanes.

The GDB session verifies that typed cells match rendered text, that ``ids``
are the object addresses, and that the capability claim describes the build's
configuration (queue sets, trace facility, registry, timers).

COUPLED: fixture names and the variant matrix come from
``ci/fixture/freertos/profiles/main.c`` and ``ci/fixture/freertos/profiles/config/<variant>/``.
"""

from __future__ import annotations

import json

import pytest

from core.constants import GDR_API_SCHEMA_VERSION
from tests.support.freertos_fixture_profiles import get_freertos_test_profile
from tests.support.loader import load_integration_spec

SPEC = load_integration_spec()
_PROFILE = (
    get_freertos_test_profile(SPEC.config_variant, SPEC.version, SPEC.target)
    if SPEC.rtos == "freertos" and SPEC.config_variant != "snapshot"
    else None
)

pytestmark = pytest.mark.skipif(
    _PROFILE is None,
    reason="requires a live FreeRTOS QEMU profile",
)


def _response_line(output: str) -> dict:
    """Return the JSON response line of a command's output."""
    for line in output.splitlines():
        candidate = line.strip()
        if candidate.startswith("{") and candidate.endswith("}"):
            parsed = json.loads(candidate)
            assert isinstance(parsed, dict)
            return parsed
    raise AssertionError(f"no JSON response in output:\n{output}")


def test_tasks_response_names_the_session_and_carries_the_contract(gdb):
    """Typed cells mirror the rendered task rows and key them by address."""
    response = _response_line(gdb.run("gdr api tasks --json", timeout=25))

    assert response["schema_version"] == GDR_API_SCHEMA_VERSION
    assert response["ok"] is True
    assert response["rtos"] == "freertos"
    assert response["rtos_version"] == SPEC.version

    data = response["data"]
    assert data["kind"] == "task"
    columns = {column["key"]: column for column in data["columns"]}
    assert list(columns) == data["headers"]
    assert columns["Addr"]["kind"] == "addr"
    assert columns["Addr"]["align"] == "right"
    assert columns["Prio"]["kind"] == "int"

    value_rows = data["value_rows"]
    assert len(value_rows) == len(data["rows"]) >= 1
    assert len(data["ids"]) == len(data["rows"])

    address_index = data["headers"].index("Addr")
    priority_index = data["headers"].index("Prio")
    for text_row, value_row, row_id in zip(
        data["rows"], value_rows, data["ids"], strict=True
    ):
        assert row_id == value_row[address_index]
        assert text_row[address_index].startswith("0x")
        assert len(text_row[address_index]) >= 10
        assert int(text_row[address_index], 16) == row_id
        # The typed value is the number the text renders, not a re-parse of it.
        assert str(value_row[priority_index]) == text_row[priority_index]


def test_capabilities_describe_this_build_configuration(gdb):
    """The claim matches the variant: registry, trace, queue sets, timers."""
    data = _response_line(gdb.run("gdr api capabilities --json", timeout=25))["data"]

    queue = data["kinds"]["queue"]
    assert queue["enumerable"] is True
    assert ("Set" in queue["columns"]) is bool(_PROFILE.queue_sets)
    assert ("configUSE_TRACE_FACILITY" in (queue["note"] or "")) is (
        not _PROFILE.trace_facility
    )
    assert ("configQUEUE_REGISTRY_SIZE" in (queue["note"] or "")) is (
        _PROFILE.registry_size == 0
    )

    assert data["kinds"]["streambuffer"]["enumerable"] is bool(_PROFILE.stream_buffers)
    assert data["extra"]["trace_facility"] is bool(_PROFILE.trace_facility)
    assert data["extra"]["queue_registry"] is (_PROFILE.registry_size > 0)

    task_columns = data["kinds"]["task"]["columns"]
    assert ("CPU" in task_columns) is (_PROFILE.number_of_cores > 1)


def test_probe_answers_before_initialization(gdb):
    """The data channel must exist before an adapter does.

    ``$gdr_json`` is how a client reads the probe that decides which adapter to
    initialize, so registering it only inside the adapter setup would leave the
    client unable to ask its first question. The session is reset and
    re-initialized afterwards to leave the shared fixture as it was found.
    """
    gdb.run("gdr reset", timeout=20)
    try:
        output = gdb.run_python(
            """
import gdb
print("GDR_PREINIT", gdb.parse_and_eval('$gdr_json("probe")').string()[:200])
""",
            timeout=25,
        )
        assert f'GDR_PREINIT {{"schema_version":{GDR_API_SCHEMA_VERSION},' in output
        assert '"rtos":"freertos"' in output
    finally:
        # Reason: a failed assertion must not leave the shared session reset, or
        # every later test in this lane runs against no adapter at all.
        gdb.run(f"gdr init freertos {SPEC.version}", timeout=25)


def test_probe_names_the_adapter_and_its_evidence(gdb):
    """The probe reports FreeRTOS with the proof behind its claim.

    A ``-g2`` fixture yields a layout-era range instead of a version, so an
    exact version is only asserted when the build exports one.
    """
    response = _response_line(gdb.run("gdr api probe --json", timeout=25))
    data = response["data"]

    candidates = data["candidates"]
    assert [item["rtos"] for item in candidates] == ["freertos"]
    candidate = candidates[0]
    assert candidate["evidence"]
    assert any(
        marker in " ".join(candidate["evidence"])
        for marker in ("pxCurrentTCB", "uxCurrentNumberOfTasks")
    )
    if candidate["confidence"] == "exact":
        assert candidate["version"] == SPEC.version
        assert data["resolved"] == {"rtos": "freertos", "version": SPEC.version}
    else:
        assert candidate["confidence"] == "range"
        assert data["resolved"] is None


def test_checks_report_the_system_verdicts(gdb):
    """``gdr api check`` carries the same conclusions ``frt system`` prints."""
    response = _response_line(gdb.run("gdr api check --json", timeout=25))

    assert response["ok"] is True
    findings = response["data"]["findings"]
    assert [finding["name"] for finding in findings][:1] == ["TaskCount"]
    assert all(
        finding["verdict"] in {"ok", "fail", "skipped", "info"} for finding in findings
    )
    expected = {
        verdict: sum(1 for f in findings if f["verdict"] == verdict)
        for verdict in {f["verdict"] for f in findings}
    }
    assert response["data"]["counts"] == expected


def test_scoped_check_api_reports_all_and_rejects_bad_scope(gdb):
    """``gdr api check all`` aggregates system and object verdicts under the same schema."""
    all_checks = _response_line(gdb.run("gdr api check all --json", timeout=30))
    assert all_checks["ok"] is True, all_checks
    assert all_checks["schema_version"] == GDR_API_SCHEMA_VERSION
    findings = all_checks["data"]["findings"]
    scopes = {finding["scope"] for finding in findings}
    assert "system" in scopes, scopes
    assert any("@0x" in scope for scope in scopes), scopes
    expected = {
        verdict: sum(1 for f in findings if f["verdict"] == verdict)
        for verdict in {f["verdict"] for f in findings}
    }
    assert all_checks["data"]["counts"] == expected

    bad_scope = _response_line(
        gdb.run("gdr api check unknown_scope --json", timeout=20)
    )
    assert bad_scope["ok"] is False
    assert bad_scope["error"]["code"] == "bad_args"
    extra_target = _response_line(gdb.run("gdr api check all extra --json", timeout=20))
    assert extra_target["ok"] is False
    assert extra_target["error"]["code"] == "bad_args"


def test_queue_table_declares_the_registry_dependent_columns(gdb):
    """A kind-scoped table answers with its own kind and column contract."""
    response = _response_line(gdb.run("gdr api objects queue --json", timeout=25))

    if response["ok"] is False:
        # Without a registry, no queue may be discoverable at all; that is a
        # coded answer, not a broken operation.
        assert response["error"]["code"] == "kind_not_enumerable"
        return

    data = response["data"]
    assert data["kind"] == "queue"
    assert ("Set" in data["headers"]) is bool(_PROFILE.queue_sets)
    assert "Addr" in data["headers"]
