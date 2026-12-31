"""Alignment checks between .cnb.yml, .github/workflows/ci.yml, and ci/testing/."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from ci.testing import matrix, pipelines

_ROOT = Path(__file__).resolve().parents[3]
_NON_VERIFICATION_PIPELINES = frozenset(
    {
        "publish-qemu-matrix-image",
        "publish-gdb12-compat-image",
        "publish-gdb-latest-compat-image",
        "publish-fuzz-image",
        "dispatch-compat-gdb-latest",
        "dispatch-mutation-tier1",
        "release",
    }
)
_MATRIX_CMD_RE = re.compile(r"python3\s+ci/test\.py\s+matrix\s+([a-z0-9-]+)")


def _load_yaml(rel: str) -> dict[str, Any]:
    data = yaml.safe_load((_ROOT / rel).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _iter_cnb_pipelines(doc: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    for branch_key, events in doc.items():
        if branch_key.startswith(".") or not isinstance(events, dict):
            continue
        for event_name, items in events.items():
            if not isinstance(items, list):
                continue
            found.extend(
                (f"{branch_key}.{event_name}", item)
                for item in items
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            )
    return found


def _volume_path(spec: str) -> str:
    """Extract normalized mount path from CNB ``[group:]<path>[:type]``."""
    parts = spec.split(":")
    if len(parts) == 1:
        raw = parts[0]
    elif len(parts) == 2:
        raw = parts[0] if parts[0].startswith(("/", "./")) else parts[1]
    else:
        raw = parts[1]
    return PurePosixPath(raw).as_posix()


def test_cnb_verification_pipelines_match_pipeline_registry_1_to_1():
    doc = _load_yaml(".cnb.yml")
    cnb_names = {
        pipe["name"]
        for _ctx, pipe in _iter_cnb_pipelines(doc)
        if pipe["name"] not in _NON_VERIFICATION_PIPELINES
    }
    assert cnb_names == set(pipelines.PIPELINES)


def test_cnb_verification_stages_delegate_to_unified_cli_and_valid_groups():
    doc = _load_yaml(".cnb.yml")
    seen_groups: dict[str, list[str]] = {}
    for ctx, pipe in _iter_cnb_pipelines(doc):
        name = pipe["name"]
        if name in _NON_VERIFICATION_PIPELINES:
            continue
        for stage in pipe.get("stages", ()):
            script = stage.get("script")
            if not isinstance(script, str):
                continue
            # NOTE: Multi-distro apt stages install gdb-multiarch before invoking ci/test.py.
            if "ci/scripts/gdb-api-apt.sh" in script:
                continue
            assert "python3 ci/test.py " in script, (
                f"{ctx}/{name}/{stage.get('name')} does not invoke ci/test.py: {script!r}"
            )
            for match in _MATRIX_CMD_RE.finditer(script):
                group = match.group(1)
                assert group in matrix.GROUPS, (
                    f"{ctx}/{name} references unknown matrix group {group!r}"
                )
                seen_groups.setdefault(name, []).append(group)
        for end_stage in pipe.get("endStages", ()):
            script = end_stage.get("script")
            if isinstance(script, str):
                assert "python3 ci/test.py bundle " in script, (
                    f"{ctx}/{name} endStage must bundle via ci/test.py: {script!r}"
                )

    for pipeline_name in ("bare-eh-frame", "rtthread", "freertos"):
        expected = [
            st.command[1]
            for st in pipelines.PIPELINES[pipeline_name].stages
            if st.command[0] == "matrix"
        ]
        assert expected == seen_groups[pipeline_name][: len(expected)]

    for pipeline_name in ("rtthread", "freertos"):
        pipe = next(
            p
            for ctx, p in _iter_cnb_pipelines(doc)
            if ctx == "main.push" and p["name"] == pipeline_name
        )
        scripts = [st.get("script", "") for st in pipe.get("stages", ())]
        assert any(
            f"python3 ci/test.py validate --scope cached-elfs --rtos {pipeline_name}"
            in s
            for s in scripts
        ), f"{pipeline_name} must run cached-elfs differential checks: {scripts}"


def test_cnb_volumes_are_non_overlapping_and_never_cache_logs_or_reports():
    doc = _load_yaml(".cnb.yml")
    for ctx, pipe in _iter_cnb_pipelines(doc):
        docker_cfg = pipe.get("docker")
        if not isinstance(docker_cfg, dict):
            continue
        volumes = docker_cfg.get("volumes")
        if not volumes:
            continue
        vol_list = [volumes] if isinstance(volumes, str) else list(volumes)
        paths = [_volume_path(item) for item in vol_list]
        for idx, left in enumerate(paths):
            assert not left.endswith(("/logs", "/reports")), (
                f"{ctx}/{pipe['name']} must not cache transient {left}"
            )
            left_parts = PurePosixPath(left).parts
            for right in paths[idx + 1 :]:
                right_parts = PurePosixPath(right).parts
                shorter = min(len(left_parts), len(right_parts))
                assert left_parts[:shorter] != right_parts[:shorter], (
                    f"{ctx}/{pipe['name']} declares overlapping CNB volumes: "
                    f"{left!r} vs {right!r}"
                )


def test_cnb_validate_reports_lcov_coverage_and_pr_uses_readonly_volumes():
    doc = _load_yaml(".cnb.yml")
    validate_push = next(
        pipe
        for ctx, pipe in _iter_cnb_pipelines(doc)
        if ctx == "main.push" and pipe["name"] == "validate"
    )
    cov_stages = [
        st for st in validate_push["stages"] if st.get("type") == "testing:coverage"
    ]
    assert len(cov_stages) == 1
    assert (
        cov_stages[0]["options"]["pattern"]
        == "ci/.cache/reports/validate/coverage.lcov"
    )
    validate_vols = (validate_push.get("docker") or {}).get("volumes") or []
    assert any(
        _volume_path(entry) == "ci/.cache/downloads" for entry in validate_vols
    ), f"validate pipeline must mount downloads cache: {validate_vols}"

    for ctx, pipe in _iter_cnb_pipelines(doc):
        if ctx != "main.pull_request":
            continue
        volumes = (pipe.get("docker") or {}).get("volumes") or []
        assert volumes, f"PR pipeline {pipe['name']} missing volume cache"
        for entry in volumes:
            assert entry.endswith(":copy-on-write-read-only"), (
                f"PR pipeline {pipe['name']} should use read-only CoW volume: {entry}"
            )


def test_github_actions_ci_delegates_to_unified_cli():
    doc = _load_yaml(".github/workflows/ci.yml")
    jobs = doc["jobs"]
    for job_name in ("extension", "validate", "docs"):
        runs = [
            step["run"]
            for step in jobs[job_name]["steps"]
            if isinstance(step.get("run"), str)
        ]
        assert runs, f"GitHub Actions job {job_name} has no run steps"
        assert all("python3 ci/test.py " in cmd for cmd in runs), (
            f"GitHub Actions job {job_name} contains non-unified run command: {runs}"
        )
