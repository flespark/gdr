"""Unit tests for unified ci/test.py checks, reports, bundles, status, and plan."""

from __future__ import annotations

import json
import tarfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from ci.checks import mutation_gate
from ci.testing import cache, checks, cli, containers, pipelines, reports, runner


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    root = tmp_path / "repository"
    root.mkdir()
    location = root / "ci/.cache"
    for module in (cache, checks, cli, containers, reports, runner):
        monkeypatch.setattr(module, "CACHE", location)
    for module in (cache, checks, containers, reports, runner):
        monkeypatch.setattr(module, "ROOT", root)
    monkeypatch.setattr(runner, "_PROBED", set())
    return location


def test_write_summary_bundle_and_status_round_trip(isolated_cache, tmp_path, capsys):
    cache.initialize()
    run_dir = reports.report_dir("validate", "unit")
    (run_dir / "junit.xml").write_text("<testsuite/>", encoding="utf-8")
    summary = reports.write_summary(
        "validate",
        {"passed": True, "mode": "unit", "duration_s": 1.25},
        run_dir=run_dir,
    )
    assert summary.is_file()
    assert (isolated_cache / "reports/validate/latest.json").is_file()

    archive = tmp_path / "validate-evidence.tar.gz"
    assert cli.main(["bundle", "validate", "--output", str(archive)]) == 0
    with tarfile.open(archive, "r:gz") as tar:
        names = tar.getnames()
    assert "bundle_manifest.json" in names
    assert any(name.endswith("junit.xml") for name in names)

    capsys.readouterr()
    assert cli.main(["status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["cache"]["exists"] is True
    assert payload["reports"]["validate"]["passed"] is True


def test_status_and_plan_have_no_cache_side_effects(isolated_cache, capsys):
    assert cli.main(["status"]) == 0
    assert "uninitialized" in capsys.readouterr().out
    assert (
        cli.main(["plan", "--files", "src/core/backtrace/unwind_ehabi.py", "--json"])
        == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert "src/core/backtrace/unwind_ehabi.py" in plan["mutation_modules"]
    assert "tests/unit/core/test_unwind_ehabi.py" in plan["unit_tests"]
    assert any(
        "ci/test.py mutation --module src/core/backtrace/unwind_ehabi.py" in c
        for c in plan["commands"]
    )
    assert any("ci/test.py fuzz smoke" in c for c in plan["commands"])
    assert any("ci/test.py matrix opt" in c for c in plan["commands"])
    assert not isolated_cache.exists()


def test_plan_covers_docs_extension_and_ci_changes():
    doc_plan = pipelines.recommend_plan(["docs/dev/testing.md"])
    assert "python3 ci/test.py validate --scope docs" in doc_plan["commands"]
    assert "validate" in doc_plan["pipelines"]

    ext_plan = pipelines.recommend_plan(["vscode/src/panel.ts"])
    assert "python3 ci/test.py extension --package" in ext_plan["commands"]
    assert "extension" in ext_plan["pipelines"]

    ci_plan = pipelines.recommend_plan(
        [
            "ci/testing/cli.py",
            ".cnb.yml",
            "tests/unit/fuzz/__init__.py",
            "tests/unit/ci/test_ci_testing.py",
        ]
    )
    assert ".cnb.yml" in ci_plan["changed_files"]
    assert ci_plan["unit_tests"] == ["tests/unit/ci"]


def test_cli_dispatches_validate_mutation_extension_compat_and_fuzz(monkeypatch):
    val = Mock()
    mut = Mock()
    ext = Mock()
    compat = Mock()
    fuzz = Mock()
    monkeypatch.setattr(checks, "run_validate", val)
    monkeypatch.setattr(checks, "run_mutation", mut)
    monkeypatch.setattr(checks, "run_extension", ext)
    monkeypatch.setattr(checks, "run_compat_gdb", compat)
    monkeypatch.setattr(checks, "run_fuzz", fuzz)

    assert cli.main(["validate", "--scope", "unit", "--skip-hooks"]) == 0
    val.assert_called_once_with(
        scope="unit", skip_hooks=True, python_bin=None, rtos="all"
    )
    val.reset_mock()
    assert cli.main(["validate", "--scope", "cached-elfs", "--rtos", "rtthread"]) == 0
    val.assert_called_once_with(
        scope="cached-elfs", skip_hooks=False, python_bin=None, rtos="rtthread"
    )

    assert (
        cli.main(["mutation", "--changed", "--base", "auto", "--show-survivors"]) == 0
    )
    assert mut.call_args.kwargs["changed"] is True
    assert mut.call_args.kwargs["base"] == "auto"
    assert mut.call_args.kwargs["show_survivors"] is True

    assert cli.main(["extension", "--package", "--no-install"]) == 0
    ext.assert_called_once_with(package=True, no_install=True)

    assert cli.main(["compat-gdb", "api", "--expected-major", "12"]) == 0
    assert compat.call_args.args == ("api",)
    assert compat.call_args.kwargs["expected_major"] == 12

    assert cli.main(["fuzz", "smoke", "--no-angr", "--jobs", "2"]) == 0
    fuzz.assert_called_once_with("smoke", ["--no-angr", "--jobs", "2"])


def test_run_fuzz_uses_container_venv_when_present(
    isolated_cache, monkeypatch, tmp_path
):
    fake_py = tmp_path / "fuzz-python"
    fake_py.touch()
    monkeypatch.setattr(checks, "_FUZZ_CONTAINER_PYTHON", fake_py)
    captured: list[list[str]] = []
    monkeypatch.setattr(
        checks, "command", lambda args, **_kw: captured.append(list(args))
    )

    checks.run_fuzz("smoke", ["--jobs", "4"])

    assert captured
    cmd = captured[-1]
    assert cmd[0] == str(fake_py)
    assert cmd[1].endswith("tests/fuzz/run.py")
    assert "--mode" in cmd and "smoke" in cmd
    assert "--cache-dir" in cmd
    assert (isolated_cache / "reports/fuzz/latest.json").is_file()


def test_run_fuzz_campaign_without_afl_explains_container_command(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(checks, "_FUZZ_CONTAINER_PYTHON", tmp_path / "missing-py")
    monkeypatch.setattr(checks.shutil, "which", lambda _name: None)
    with pytest.raises(ValueError, match="container run --profile fuzz"):
        checks.run_fuzz("campaign", ["--duration", "30"])


def test_run_extension_executes_all_steps_and_persists_summary(
    isolated_cache, monkeypatch
):
    commands: list[tuple[list[str], Path | None]] = []
    monkeypatch.setattr(
        checks,
        "command",
        lambda args, *, cwd=None, **_kw: commands.append((list(args), cwd)),
    )
    checks.run_extension(package=True)
    invoked = [args[:3] for args, _cwd in commands]
    assert ["npm", "ci", "--no-audit"] in invoked
    assert ["npm", "run", "vendor"] in invoked
    assert ["npm", "run", "check-types"] in invoked
    assert ["npm", "test"] in invoked
    assert ["npm", "run", "build"] in invoked
    assert any("vsce" in args for args, _cwd in commands)
    assert all(cwd == cache.ROOT / "vscode" for _args, cwd in commands)
    summary = json.loads(
        (isolated_cache / "reports/extension/latest.json").read_text(encoding="utf-8")
    )
    assert summary["passed"] is True
    assert summary["mode"] == "package"


def test_ci_pipeline_runs_stages_in_container_mode(monkeypatch):
    calls: list[tuple[str, str, list[str]]] = []
    monkeypatch.setattr(
        pipelines,
        "container_command",
        lambda action, profile, _plat, _nb, cmd, **_kw: calls.append(
            (action, profile, list(cmd))
        ),
    )
    pipelines.run_pipeline("rtthread", mode="container", no_build=True, no_start=True)
    assert calls == [
        ("run", "qemu", ["matrix", "rtthread-arm-ports"]),
        ("run", "qemu", ["matrix", "rtthread-a9"]),
        ("run", "qemu", ["matrix", "rtthread-riscv"]),
        ("run", "qemu", ["matrix", "rtthread-opt"]),
        ("run", "qemu", ["validate", "--scope", "cached-elfs", "--rtos", "rtthread"]),
    ]


def test_run_validate_cached_elfs_requires_elfs_and_runs_rtos_suite(
    isolated_cache, monkeypatch
):
    with pytest.raises(ValueError, match="--rtos is only valid"):
        checks.run_validate(scope="unit", rtos="rtthread")

    monkeypatch.setattr(
        checks,
        "_sync_uv_env",
        lambda env, **_kw: ("uv", dict(env), isolated_cache / "env/test"),
    )
    with pytest.raises(ValueError, match="no cached rtthread firmware ELFs"):
        checks.run_validate(scope="cached-elfs", rtos="rtthread")

    elf = isolated_cache / "fixtures/rtthread/rv64/4.1.1/rtthread.elf"
    elf.parent.mkdir(parents=True)
    elf.write_bytes(b"\x7fELF")
    captured: list[list[str]] = []
    monkeypatch.setattr(
        checks, "command", lambda args, **_kw: captured.append(list(args))
    )
    checks.run_validate(scope="cached-elfs", rtos="rtthread")
    assert len(captured) == 1
    cmd = captured[0]
    assert "tests/unit/core/test_oracle_decoders.py" in cmd
    assert "tests/unit/core/test_oracle_unwind_tables.py" in cmd
    assert "tests/unit/rtthread/test_stack_frame_profile.py" in cmd
    assert not any("tests/unit/freertos/" in arg for arg in cmd)


def test_mutation_gate_writes_json_report_on_noop_and_execution(tmp_path, monkeypatch):
    src = tmp_path / "src/core/pure.py"
    src.parent.mkdir(parents=True)
    src.write_text("def f(x):\n    return x\n", encoding="utf-8")
    test_file = tmp_path / "tests/unit/core/test_pure.py"
    test_file.parent.mkdir(parents=True)
    test_file.write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    manifest = tmp_path / "tests/coverage_mutation_tiers.json"
    manifest.write_text(
        json.dumps(
            {
                "tier1": {
                    "src/core/pure.py": {"tests": ["tests/unit/core/test_pure.py"]}
                },
                "tier2": {},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mutation_gate, "detect_changed_files", lambda *_a: [])
    out_json = tmp_path / "mutation_report.json"
    rc = mutation_gate.main(
        [
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--changed",
            "--base",
            "origin/main",
            "--json-out",
            str(out_json),
        ]
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["passed"] is True
    assert payload["total_modules"] == 0
    assert payload["skipped_reason"]


def test_sync_uv_env_isolates_explicit_python_versions_and_caches_downloads(
    isolated_cache, monkeypatch
):
    from ci.testing import runner

    env = runner.environment()
    assert env["UV_LINK_MODE"] == "copy"
    assert Path(env["UV_PYTHON_INSTALL_DIR"]).is_relative_to(
        (isolated_cache / "downloads").resolve()
    )

    monkeypatch.setattr(checks, "ensure_uv", lambda _env: "/fake/uv")
    captured: list[tuple[list[str], str]] = []
    monkeypatch.setattr(
        checks,
        "command",
        lambda args, *, env, **_kw: captured.append(
            (list(args), env["UV_PROJECT_ENVIRONMENT"])
        ),
    )

    _uv1, _env1, venv314 = checks._sync_uv_env(env, groups=("dev",), python_bin="3.14")
    _uv2, _env2, venv310 = checks._sync_uv_env(env, groups=("dev",), python_bin="3.10")
    assert venv314 != venv310
    assert venv314.name.endswith("-py314")
    assert venv310.name.endswith("-py310")
    assert captured[0][0][-2:] == ["--python", "3.14"]
    assert captured[1][0][-2:] == ["--python", "3.10"]
