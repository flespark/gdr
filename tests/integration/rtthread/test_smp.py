"""Live dual-core SMP assertions for RT-Thread Armv7-A and RV64 (QEMU -smp 2)."""

from __future__ import annotations

import json

import pytest

from tests.support.loader import load_integration_spec

SPEC = load_integration_spec()

pytestmark = pytest.mark.skipif(
    SPEC.rtos != "rtthread"
    or SPEC.config_variant != "smp"
    or not (
        SPEC.target == "cortex-a9"
        or (SPEC.target == "rv64" and SPEC.version == "4.1.1")
    ),
    reason="requires the RT-Thread cortex-a9 or rv64 4.1.1 SMP (-smp 2) QEMU lane",
)


def _api(gdb_session, cmd: str) -> dict:
    output = gdb_session.run(f"gdr api {cmd} --json", timeout=30)
    for line in output.splitlines():
        text = line.strip()
        if text.startswith("{"):
            payload = json.loads(text)
            assert payload["ok"] is True, payload
            return payload["data"]
    raise AssertionError(f"no JSON payload in output:\n{output}")


def test_smp_reports_both_cores_running_distinct_threads(gdb_session):
    """Both CPU 0 and CPU 1 are active in _cpus[] with distinct current threads."""
    cpus = json.loads(
        next(
            line.strip()
            for line in gdb_session.run_python(
                """
import gdb, json
cpus = gdb.parse_and_eval("_cpus")
out = []
for idx in range(2):
    cur = cpus[idx]["current_thread"]
    name = cur["name"].string() if int(cur) != 0 else None
    out.append({"cpu": idx, "addr": int(cur), "name": name})
print(json.dumps(out))
"""
            ).splitlines()
            if line.strip().startswith("[")
        )
    )
    assert all(entry["addr"] != 0 and entry["name"] for entry in cpus), cpus
    assert cpus[0]["addr"] != cpus[1]["addr"], cpus

    tasks = _api(gdb_session, "tasks")
    headers = tasks["headers"]
    name_idx = headers.index("Name")
    cpu_idx = headers.index("CPU")
    by_name = {row[name_idx].strip("* "): row for row in tasks["rows"]}
    for entry in cpus:
        assert entry["name"] in by_name, (entry, list(by_name))
        assert by_name[entry["name"]][cpu_idx] == str(entry["cpu"]), (
            entry,
            by_name[entry["name"]],
        )


def test_smp_backtrace_unwinds_selected_core_and_refuses_other_core(gdb_session):
    """Selected-core active thread unwinds live; other-core active thread stops with smp-no-context."""
    state = json.loads(
        next(
            line.strip()
            for line in gdb_session.run_python(
                """
import gdb, json
cpus = gdb.parse_and_eval("_cpus")
print(json.dumps({
    "selected": gdb.selected_thread().num - 1,
    "names": [
        cpus[0]["current_thread"]["name"].string(),
        cpus[1]["current_thread"]["name"].string(),
    ],
}))
"""
            ).splitlines()
            if line.strip().startswith("{")
        )
    )
    selected = state["selected"]
    other = 1 - selected
    sel_name, other_name = state["names"][selected], state["names"][other]

    sel_bt = _api(gdb_session, f"backtrace {sel_name}")
    assert sel_bt["source"] == "current", sel_bt
    assert sel_bt["complete"] is True, sel_bt
    assert sel_bt["frames"], sel_bt

    other_bt = _api(gdb_session, f"backtrace {other_name}")
    assert other_bt["complete"] is False, other_bt
    assert other_bt["stop_reason"] == "smp-no-context", other_bt
    assert other_bt["frames"] == [], other_bt

    saved_bt = _api(gdb_session, "backtrace worker1")
    assert saved_bt["source"] == "saved", saved_bt
    assert saved_bt["complete"] is True, saved_bt
    assert saved_bt["stop_reason"] == "task-exit", saved_bt
