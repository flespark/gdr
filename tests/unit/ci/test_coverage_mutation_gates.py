"""Unit tests for the tiered coverage and mutation quality gates."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from ci.checks import coverage_gate, mutation_gate


def _write_module(root: Path, rel: str, content: str = "x = 1\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _write_manifest(
    root: Path,
    tier1: dict[str, dict[str, object]],
    tier2: dict[str, dict[str, object]],
    *,
    ratchet: dict[str, dict[str, float]] | None = None,
) -> Path:
    payload: dict[str, object] = {
        "thresholds": dict(coverage_gate.DEFAULT_THRESHOLDS),
        "tier1": tier1,
        "tier2": tier2,
    }
    if ratchet is not None:
        payload["ratchet"] = ratchet
    path = root / "tests" / "coverage_mutation_tiers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _write_coverage_json(
    path: Path,
    entries: dict[str, tuple[int, int, int, int]],
) -> Path:
    files = {
        mod: {
            "summary": {
                "num_statements": stmts,
                "missing_lines": miss_s,
                "num_branches": branches,
                "missing_branches": miss_b,
            }
        }
        for mod, (stmts, miss_s, branches, miss_b) in entries.items()
    }
    path.write_text(json.dumps({"files": files}), encoding="utf-8")
    return path


def _make_sample_repo(tmp_path: Path) -> tuple[Path, Path]:
    _write_module(tmp_path, "src/core/__init__.py", "")
    _write_module(tmp_path, "src/core/pure.py", "def f(x: int) -> int:\n    return x\n")
    _write_module(tmp_path, "src/core/const.py", "LIMIT = 1\n")
    _write_module(tmp_path, "src/core/glue.py", "def g(x: int) -> int:\n    return x\n")
    _write_module(
        tmp_path, "tests/unit/core/test_pure.py", "def test_ok():\n    assert True\n"
    )
    manifest = _write_manifest(
        tmp_path,
        tier1={
            "src/core/pure.py": {"tests": ["tests/unit/core/test_pure.py"]},
            "src/core/const.py": {"tests": []},
        },
        tier2={"src/core/glue.py": {"pragma_ceiling": 1}},
    )
    return tmp_path, manifest


def test_real_repo_manifest_and_pragmas_pass():
    """The checked-in manifest covers every src/ module and passes pragma checks."""
    rc = coverage_gate.main(["--check-manifest-only"])
    assert rc == 0


def test_coverage_gate_rejects_unclassified_module(tmp_path: Path, capsys):
    root, manifest = _make_sample_repo(tmp_path)
    _write_module(root, "src/core/untracked.py", "VAL = 2\n")
    cov = _write_coverage_json(
        tmp_path / "cov.json",
        {
            "src/core/pure.py": (10, 0, 4, 0),
            "src/core/const.py": (1, 0, 0, 0),
            "src/core/glue.py": (20, 0, 10, 0),
        },
    )

    rc = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--coverage-json", str(cov)]
    )

    assert rc == 1
    assert "src/core/untracked.py" in capsys.readouterr().err


def test_coverage_gate_rejects_stale_and_duplicate_entries(tmp_path: Path, capsys):
    root, _ = _make_sample_repo(tmp_path)
    manifest = _write_manifest(
        root,
        tier1={
            "src/core/pure.py": {"tests": ["tests/unit/core/test_pure.py"]},
            "src/core/const.py": {"tests": []},
            "src/core/ghost.py": {"tests": []},
        },
        tier2={
            "src/core/glue.py": {"pragma_ceiling": 0},
            "src/core/pure.py": {"pragma_ceiling": 0},
        },
    )

    rc = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--check-manifest-only"]
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "src/core/ghost.py" in err
    assert "src/core/pure.py" in err


def test_coverage_gate_rejects_missing_or_excluded_mapped_tests(tmp_path: Path, capsys):
    root, _ = _make_sample_repo(tmp_path)
    _write_module(root, "tests/unit/core/test_boundary.py", "def test_b(): pass\n")
    _write_module(root, "tests/unit/ci/test_ci.py", "def test_c(): pass\n")
    _write_module(root, "tests/unit/fuzz/test_fz.py", "def test_f(): pass\n")
    manifest = _write_manifest(
        root,
        tier1={
            "src/core/pure.py": {
                "tests": [
                    "tests/unit/core/test_boundary.py",
                    "tests/unit/ci/test_ci.py",
                    "tests/unit/fuzz/test_fz.py",
                    "tests/unit/core/missing.py",
                ]
            },
            "src/core/const.py": {"tests": []},
        },
        tier2={"src/core/glue.py": {"pragma_ceiling": 0}},
    )

    rc = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--check-manifest-only"]
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "test_boundary.py" in err
    assert "test_ci.py" in err
    assert "test_fz.py" in err
    assert "missing.py" in err


def test_coverage_gate_fails_tier1_branch_even_at_100_stmt(tmp_path: Path, capsys):
    root, manifest = _make_sample_repo(tmp_path)
    cov = _write_coverage_json(
        tmp_path / "cov.json",
        {
            "src/core/pure.py": (10, 0, 4, 1),
            "src/core/const.py": (1, 0, 0, 0),
            "src/core/glue.py": (20, 0, 20, 0),
        },
    )

    rc = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--coverage-json", str(cov)]
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "src/core/pure.py" in err
    assert "stmt=100.00%" in err
    assert "branch=75.00%" in err


def test_coverage_gate_fails_tier2_branch_at_96_stmt(tmp_path: Path, capsys):
    root, manifest = _make_sample_repo(tmp_path)
    cov = _write_coverage_json(
        tmp_path / "cov.json",
        {
            "src/core/pure.py": (10, 0, 4, 0),
            "src/core/const.py": (1, 0, 0, 0),
            "src/core/glue.py": (100, 4, 1000, 58),
        },
    )

    rc = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--coverage-json", str(cov)]
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "src/core/glue.py" in err
    assert "stmt=96.00%" in err
    assert "branch=94.20%" in err


def test_coverage_gate_passes_zero_branch_and_ratchet_is_bypassed_by_module_flag(
    tmp_path: Path, capsys
):
    root, _ = _make_sample_repo(tmp_path)
    manifest = _write_manifest(
        root,
        tier1={
            "src/core/pure.py": {"tests": ["tests/unit/core/test_pure.py"]},
            "src/core/const.py": {"tests": []},
        },
        tier2={"src/core/glue.py": {"pragma_ceiling": 0}},
        ratchet={"src/core/pure.py": {"statement": 50.0, "branch": 50.0}},
    )
    cov = _write_coverage_json(
        tmp_path / "cov.json",
        {
            "src/core/pure.py": (10, 2, 4, 1),
            "src/core/const.py": (5, 0, 0, 0),
            "src/core/glue.py": (20, 1, 20, 1),
        },
    )

    rc_all = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--coverage-json", str(cov)]
    )
    assert rc_all == 0

    rc_const = coverage_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--coverage-json",
            str(cov),
            "--module",
            "src/core/const.py",
        ]
    )
    assert rc_const == 0

    rc_pure = coverage_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--coverage-json",
            str(cov),
            "--module",
            "src/core/pure.py",
        ]
    )
    assert rc_pure == 1
    assert "src/core/pure.py" in capsys.readouterr().err


def test_coverage_gate_enforces_pragma_rules(tmp_path: Path, capsys):
    root, manifest = _make_sample_repo(tmp_path)
    _write_module(
        root,
        "src/core/pure.py",
        "def f(x: int) -> int:\n    return x  # pragma: no cover -- not allowed\n",
    )
    _write_module(
        root,
        "src/core/glue.py",
        (
            "MSG = '# pragma: no cover'\n"
            "def g(x: int) -> int:\n"
            "    if x:\n"
            "        return 1  # pragma: no cover - single dash\n"
            "    return 2  # pragma: no cover -- second exceeds ceiling\n"
        ),
    )
    cov = _write_coverage_json(
        tmp_path / "cov.json",
        {
            "src/core/pure.py": (10, 0, 4, 0),
            "src/core/const.py": (1, 0, 0, 0),
            "src/core/glue.py": (20, 0, 20, 0),
        },
    )

    rc = coverage_gate.main(
        ["--root", str(root), "--manifest", str(manifest), "--coverage-json", str(cov)]
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "src/core/pure.py:2" in err
    assert "src/core/glue.py:4" in err
    assert "exceed ceiling 1" in err


def test_mutation_gate_rejects_tier2_and_empty_mapping_with_mutants(
    tmp_path: Path, monkeypatch, capsys
):
    root, manifest = _make_sample_repo(tmp_path)

    rc_tier2 = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--module",
            "src/core/glue.py",
        ]
    )
    assert rc_tier2 == 1
    assert "Tier 2" in capsys.readouterr().err

    manifest_empty = _write_manifest(
        root,
        tier1={
            "src/core/pure.py": {"tests": []},
            "src/core/const.py": {"tests": []},
        },
        tier2={"src/core/glue.py": {"pragma_ceiling": 0}},
    )
    monkeypatch.setattr(mutation_gate, "count_file_mutants", lambda *_args: 3)
    rc_empty = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest_empty),
            "--module",
            "src/core/pure.py",
        ]
    )
    assert rc_empty == 1
    assert "empty 'tests' mapping" in capsys.readouterr().err


def test_mutation_gate_passes_constant_zero_mutants(
    tmp_path: Path, monkeypatch, capsys
):
    root, manifest = _make_sample_repo(tmp_path)
    monkeypatch.setattr(mutation_gate, "count_file_mutants", lambda *_args: 0)

    rc = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--module",
            "src/core/const.py",
        ]
    )

    assert rc == 0
    assert "0/0 mutants" in capsys.readouterr().out


def test_mutation_gate_treats_timeout_and_suspicious_as_non_killed(
    tmp_path: Path, monkeypatch, capsys
):
    root, manifest = _make_sample_repo(tmp_path)
    (root / "pyproject.toml").write_text("[project]\nname = 'gdr'\n", encoding="utf-8")

    # 18 killed, 1 survived (0), 1 timeout (36) => 18/20 = 90% < 95%
    exit_codes_fail = {f"m_{i}": 1 for i in range(18)}
    exit_codes_fail["m_surv"] = 0
    exit_codes_fail["m_to"] = 36

    seen_scratch: list[Path] = []

    def fake_run_fail(scratch: Path) -> subprocess.CompletedProcess[str]:
        seen_scratch.append(scratch)
        toml_text = (scratch / "pyproject.toml").read_text(encoding="utf-8")
        assert 'source_paths = ["src/core/pure.py"]' in toml_text
        assert 'also_copy = ["src", "tests", "ci"]' in toml_text
        assert 'pytest_add_cli_args = ["-q", "--no-cov"]' in toml_text
        assert "mutate_only_covered_lines = true" in toml_text
        meta = scratch / "mutants" / "src" / "core" / "pure.py.meta"
        meta.parent.mkdir(parents=True, exist_ok=True)
        meta.write_text(
            json.dumps({"exit_code_by_key": exit_codes_fail}), encoding="utf-8"
        )
        return subprocess.CompletedProcess(["mutmut", "run"], 0, "", "")

    monkeypatch.setattr(mutation_gate, "run_mutmut_subprocess", fake_run_fail)
    monkeypatch.setattr(
        mutation_gate,
        "read_survivor_diffs",
        lambda _scratch, keys: tuple((k, f"diff for {k}") for k in keys),
    )

    rc_fail = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--module",
            "src/core/pure.py",
            "--only-covered",
            "--show-survivors",
        ]
    )

    captured = capsys.readouterr()
    assert rc_fail == 1
    assert "90.00%" in captured.err
    assert "timeout=1" in captured.err
    assert "m_surv" in captured.err
    assert "diff for m_surv" in captured.out
    assert seen_scratch and not seen_scratch[0].exists()
    assert not (root / "mutants").exists()

    # 19 killed, 1 suspicious (35) => 19/20 = 95% >= 95%
    exit_codes_pass = {f"m_{i}": 1 for i in range(19)}
    exit_codes_pass["m_susp"] = 35

    def fake_run_pass(scratch: Path) -> subprocess.CompletedProcess[str]:
        meta = scratch / "mutants" / "src" / "core" / "pure.py.meta"
        meta.parent.mkdir(parents=True, exist_ok=True)
        meta.write_text(
            json.dumps({"exit_code_by_key": exit_codes_pass}), encoding="utf-8"
        )
        return subprocess.CompletedProcess(["mutmut", "run"], 0, "", "")

    monkeypatch.setattr(mutation_gate, "run_mutmut_subprocess", fake_run_pass)
    rc_pass = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--module",
            "src/core/pure.py",
        ]
    )

    out = capsys.readouterr().out
    assert rc_pass == 0
    assert "95.00%" in out
    assert "suspicious=1" in out


def test_mutation_gate_changed_mode_noop_and_tier1_selection(
    tmp_path: Path, monkeypatch, capsys
):
    root, manifest = _make_sample_repo(tmp_path)
    (root / "pyproject.toml").write_text("[project]\nname = 'gdr'\n", encoding="utf-8")

    monkeypatch.setattr(
        mutation_gate,
        "detect_changed_files",
        lambda _root, _base: ["src/core/glue.py", "docs/dev/testing.md"],
    )
    rc_noop = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--changed",
            "--base",
            "origin/main",
        ]
    )
    assert rc_noop == 0
    assert "no Tier 1 modules changed" in capsys.readouterr().out

    ran_modules: list[str] = []

    def fake_run(scratch: Path) -> subprocess.CompletedProcess[str]:
        toml_text = (scratch / "pyproject.toml").read_text(encoding="utf-8")
        assert 'source_paths = ["src/core/pure.py"]' in toml_text
        ran_modules.append("src/core/pure.py")
        meta = scratch / "mutants" / "src" / "core" / "pure.py.meta"
        meta.parent.mkdir(parents=True, exist_ok=True)
        meta.write_text(json.dumps({"exit_code_by_key": {"m_1": 1}}), encoding="utf-8")
        return subprocess.CompletedProcess(["mutmut", "run"], 0, "", "")

    monkeypatch.setattr(
        mutation_gate,
        "detect_changed_files",
        lambda _root, _base: ["src/core/glue.py", "src/core/pure.py"],
    )
    monkeypatch.setattr(mutation_gate, "run_mutmut_subprocess", fake_run)

    rc_hit = mutation_gate.main(
        [
            "--root",
            str(root),
            "--manifest",
            str(manifest),
            "--changed",
            "--base",
            "origin/main",
        ]
    )
    assert rc_hit == 0
    assert ran_modules == ["src/core/pure.py"]
