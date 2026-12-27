"""Static ownership boundary guards between ci/ framework and tests/ suites."""

from __future__ import annotations

import ast
from pathlib import Path

from ci.checks import gdb_api

_ROOT = Path(__file__).resolve().parents[3]
_CI_FRAMEWORK_DIRS = (_ROOT / "ci" / "testing", _ROOT / "ci" / "checks")
_RUNTIME_TOP_PACKAGES = frozenset({"gdr", "core", "freertos", "rtthread", "src"})


def test_ci_framework_and_checks_never_import_gdr_runtime():
    """Runtime-decoupled CI framework and gate modules must not import src/."""
    violations: list[str] = []
    for directory in _CI_FRAMEWORK_DIRS:
        for path in sorted(directory.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif (
                    isinstance(node, ast.ImportFrom) and node.level == 0 and node.module
                ):
                    names = [node.module]
                else:
                    continue
                for name in names:
                    root_pkg = name.split(".", 1)[0]
                    if root_pkg in _RUNTIME_TOP_PACKAGES:
                        violations.append(
                            f"{path.relative_to(_ROOT)}:{node.lineno}: {name}"
                        )
    assert not violations, "GDR runtime imported inside ci/: " + ", ".join(violations)


def test_runtime_coupled_suites_and_manifest_live_under_tests():
    """Fuzz/Unicorn suites and tier manifest reside under tests/, not ci/."""
    assert not (_ROOT / "ci" / "fuzz").exists()
    assert not (_ROOT / "ci" / "checks" / "coverage_mutation_tiers.json").exists()
    assert (_ROOT / "tests" / "fuzz" / "run.py").is_file()
    assert (_ROOT / "tests" / "coverage_mutation_tiers.json").is_file()
    assert list((_ROOT / "tests" / "unit" / "ci").glob("test_fuzz_*.py")) == []
    assert list((_ROOT / "tests" / "unit" / "fuzz").glob("test_fuzz_*.py"))


def test_gdb_api_discovers_runtime_roots_dynamically(tmp_path: Path):
    """gdb_api.py discovers runtime packages under src/ without hardcoding adapters."""
    (tmp_path / "src" / "core").mkdir(parents=True)
    (tmp_path / "src" / "zephyr").mkdir(parents=True)
    (tmp_path / "src" / "gdr.py").write_text("import gdb\n", encoding="utf-8")
    (tmp_path / "src" / "core" / "bridge.py").write_text(
        "import gdb\n", encoding="utf-8"
    )
    (tmp_path / "src" / "zephyr" / "layout.py").write_text(
        "import gdb\n", encoding="utf-8"
    )

    assert gdb_api.discover_runtime_roots(tmp_path) == (
        "src/gdr.py",
        "src/core",
        "src/zephyr",
    )
    assert set(gdb_api.discover_runtime_roots(_ROOT)) >= {
        "src/gdr.py",
        "src/core",
        "src/freertos",
        "src/rtthread",
    }
