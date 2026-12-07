"""Regression tests for the RTOS-agnostic core boundary."""

from __future__ import annotations

import ast
import re
from pathlib import Path

try:
    import tomllib  # pyright: ignore[reportMissingImports]
except ImportError:  # Python 3.10
    import tomli as tomllib  # type: ignore[import-not-found]  # pyright: ignore[reportMissingImports]

_ROOT = Path(__file__).resolve().parents[3]
_SRC_ROOT = _ROOT / "src"
_CORE_DIR = _SRC_ROOT / "core"
_RTTHREAD_TERMS = re.compile(
    r"\b_*(?:rt-?thread(?:_[a-z0-9_]*)?|rt_[a-z0-9_]+)\b", re.IGNORECASE
)
# FreeRTOS-specific identifiers and symbols must also stay out of the core.
# ``tcb`` alone is excluded: it is too generic to prove coupling, and the
# FreeRTOS adapter already owns the struct by its ``struct tskTaskControlBlock``
# name (matched below via the ``tsk`` prefix term).
# Reason: the ``tsk`` prefix and the kernel ``*_t`` typedefs are matched with an
# identifier tail rather than a bare ``\b``, so long names such as
# ``tskKERNEL_VERSION_NUMBER`` are caught and not only 4-character words.
_FREERTOS_TERMS = re.compile(
    r"\b_*(?:free-?rtos(?:_[a-z0-9_]*)?|frt_[a-z0-9_]+|tsk[a-z0-9_]+"
    r"|Queue_t|TCB_t|List_t|ListItem_t|MiniListItem_t|StreamBuffer_t"
    r"|pvOwner|pvPortMalloc|vTaskStartScheduler)\b",
    re.IGNORECASE,
)


def test_core_source_contains_no_rtthread_coupling():
    """Target names, symbols, and types must remain in the adapter package."""
    violations = []
    for source in _CORE_DIR.rglob("*.py"):
        match = _RTTHREAD_TERMS.search(source.read_text())
        if match is not None:
            violations.append(f"{source.relative_to(_CORE_DIR)}: {match.group(0)}")

    assert not violations, "RT-Thread coupling leaked into core/: " + ", ".join(
        violations
    )


def test_core_source_contains_no_freertos_coupling():
    """FreeRTOS symbol/type names must remain in the adapter package."""
    violations = []
    for source in _CORE_DIR.rglob("*.py"):
        match = _FREERTOS_TERMS.search(source.read_text())
        if match is not None:
            violations.append(f"{source.relative_to(_CORE_DIR)}: {match.group(0)}")

    assert not violations, "FreeRTOS coupling leaked into core/: " + ", ".join(
        violations
    )


def test_freertos_term_pattern_catches_long_identifiers():
    """The FreeRTOS term pattern must not silently match nothing.

    A trailing ``\\b`` after a fixed-width class (``tsk[A-Z]``) only matches
    4-character words, which would let ``tskKERNEL_VERSION_NUMBER`` or
    ``tskTaskControlBlock`` leak into the core unnoticed.
    """
    for term in (
        "tskTaskControlBlock",
        "tskKERNEL_VERSION_NUMBER",
        "FreeRTOS",
        "Queue_t",
        "TCB_t",
        "pvPortMalloc",
        "vTaskStartScheduler",
    ):
        assert _FREERTOS_TERMS.search(f"a {term} b") is not None, term
    for benign in ("task_count", "structs", "list_items"):
        assert _FREERTOS_TERMS.search(benign) is None, benign


def test_freertos_term_pattern_catches_leading_underscore_symbols():
    assert _FREERTOS_TERMS.search('"__freertos_irq_stack_top"') is not None
    assert _FREERTOS_TERMS.search('"__FreeRTOS"') is not None
    assert _FREERTOS_TERMS.search('"__gdr_irq_stack_top"') is None


def test_rtthread_term_pattern_catches_leading_underscore_symbols():
    assert _RTTHREAD_TERMS.search('"__rtthread_irq_stack_top"') is not None
    assert _RTTHREAD_TERMS.search('"__rt_hw_stack_top"') is not None
    assert _RTTHREAD_TERMS.search('"__gdr_irq_stack_top"') is None


def test_core_never_imports_an_rtos_adapter_package():
    """Only the composition root may select an RTOS adapter."""
    violations = []
    for source in _CORE_DIR.rglob("*.py"):
        tree = ast.parse(source.read_text(), filename=str(source))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, (ast.Import or ast.ImportFrom)):
                lineno = node.lineno
            else:
                continue
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif node.module:
                names = [node.module]
            violations.extend(
                f"{source.relative_to(_CORE_DIR)}:{lineno}: {name}"
                for name in names
                if name.split(".", 1)[0] in {"rtthread", "freertos"}
            )
    assert not violations, "RTOS adapter imported by core/: " + ", ".join(violations)


# ---------------------------------------------------------------------------
# Adapter-internal coupling: kernel ABI names live in the layout, and raw
# member traversal is layout-driven (read_field), never inline read_path.
# ---------------------------------------------------------------------------

_FREERTOS_DIR = _SRC_ROOT / "freertos"
_RTTHREAD_DIR = _SRC_ROOT / "rtthread"
# Domain modules that legitimately own their kernel subset's symbol/type
# names (mirroring rtthread.layout's heap probes and freertos.layout's
# object ABI): heap keeps the allocator ABI, timers/streams keep their own
# globals and type probes, version keeps the version policy symbols.
_FREERTOS_DOMAIN_FILES = {
    "layout.py",
    "heap.py",
    "objects.py",
}
# rtthread has no separate heap module: the system-heap symbol subset
# (system_heap/heap_ptr/...) lives in diagnostics.py, which owns its heap
# domain like freertos/heap.py owns the allocator ABI.
_RTTHREAD_DOMAIN_FILES = {
    "layout.py",
    "navigation.py",
    "diagnostics.py",
}
_RAW_SYMBOL_TERMS = re.compile(r'(?:lookup_symbol|lookup_type|symbol_exists)\("')


def _collect_violations(directory: Path, skip: set[str], pattern) -> list[str]:
    violations = []
    for source in directory.rglob("*.py"):
        rel = source.relative_to(directory).as_posix()
        if rel in skip:
            continue
        match = pattern.search(source.read_text())
        if match is not None:
            violations.append(f"{rel}: {match.group(0)}")
    return violations


def test_freertos_consumers_never_use_inline_read_path():
    """Member traversal goes through the layout (read_field), never read_path.

    The 46 inline ``read_path(value, ("uxLength",))`` tuples that duplicated
    layout-declared paths are gone; a regression here would re-introduce raw
    kernel member spellings in consumers.
    """
    violations = _collect_violations(
        _FREERTOS_DIR, {"layout.py"}, re.compile(r"read_path\(")
    )
    assert not violations, "read_path leaked into freertos consumers: " + ", ".join(
        violations
    )


def test_rtthread_consumers_never_use_raw_traversal():
    """RT-Thread adapter code never spells raw member paths either."""
    violations = _collect_violations(_RTTHREAD_DIR, set(), re.compile(r"read_path\("))
    assert not violations, "read_path leaked into rtthread: " + ", ".join(violations)


def test_freertos_domain_modules_own_their_symbols():
    """Cross-domain consumers resolve symbols/types through the layout.

    adapter/details/events/navigation/diagnostics/commands are consumers:
    they must not hard-code ``lookup_symbol("xQueue")``-style spellings (the
    layout owns the object ABI; heap/timers/streams/version own their own
    subset).  This keeps one lookup table per domain instead of a copy per
    consumer.
    """
    violations = _collect_violations(
        _FREERTOS_DIR, _FREERTOS_DOMAIN_FILES, _RAW_SYMBOL_TERMS
    )
    assert not violations, (
        "raw symbol/type literals in cross-domain consumers: " + ", ".join(violations)
    )


def test_rtthread_consumers_own_only_domain_symbols():
    """rtthread layout/navigation/version own their subset; adapter must not."""
    violations = _collect_violations(
        _RTTHREAD_DIR, _RTTHREAD_DOMAIN_FILES, _RAW_SYMBOL_TERMS
    )
    assert not violations, (
        "raw symbol/type literals in rtthread consumers: " + ", ".join(violations)
    )


def test_no_raw_gdb_type_lookup_outside_the_core():
    """Adapter casts go through core.layout.value_at, never gdb.lookup_type.

    The 7 hand-rolled ``gdb.lookup_type(...).pointer()`` casts were
    consolidated into :func:`core.layout.value_at`; a raw cast in an adapter
    would bypass the layout-described type name and its error handling.
    """
    violations = []
    for directory in (_FREERTOS_DIR, _RTTHREAD_DIR):
        for source in directory.rglob("*.py"):
            match = re.search(r"gdb\.lookup_type\(", source.read_text())
            if match is not None:
                violations.append(f"{source.relative_to(_ROOT)}: {match.group(0)}")
    assert not violations, "raw gdb.lookup_type outside core/: " + ", ".join(violations)


# Member-name-lookup needs DWARF type / field objects (not just names), so
# freertos.layout.py does its own .fields() traversal inside detect_config /
# _mini_list_detected, and core.layout.py computes member offsets.
_KEEP_DWARF_ACCESS = {
    "freertos/layout.py",
    "core/layout.py",
}


def test_no_raw_dwarf_attribute_access_outside_whitelist():
    """Raw ``.sizeof`` / ``.range()[1]`` / ``.fields()`` live in the bridge.

    freertos.layout.py's own ``.fields()`` traversal (member-name lookup in
    detect_config / _mini_list_detected) and core.layout.py.s offset math need
    the DWARF field objects, so they are whitelisted; every other adapter
    reads type size / array bounds / member names through the bridge
    primitives ``type_size`` / ``array_bound`` / ``type_field_names``.
    """
    pattern = re.compile(r"\.sizeof\b|\.range\(\)\[1\]|\.fields\(\)")
    for directory in (_FREERTOS_DIR, _RTTHREAD_DIR):
        for source in directory.rglob("*.py"):
            rel = source.as_posix().removeprefix(
                str(_FREERTOS_DIR.parent).rstrip("/") + "/"
            )
            if rel in _KEEP_DWARF_ACCESS:
                continue
            if pattern.search(source.read_text()):
                raise AssertionError(
                    f"{rel}: raw DWARF attribute access; use "
                    "core.gdb_bridge.type_size / array_bound / type_field_names"
                )


# ---------------------------------------------------------------------------
# Dev-only oracle packages: pyelftools and capstone are differential test
# baselines, never runtime dependencies of the GDB Python runtime.
# ---------------------------------------------------------------------------


def test_runtime_dependencies_stay_empty():
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text())
    assert project["project"]["dependencies"] == []
    dev = project["dependency-groups"]["dev"]
    assert any(item.startswith("pyelftools") for item in dev)
    assert any(item.startswith("capstone") for item in dev)
    forbidden_dev = {"angr", "unicorn", "unicornafl", "claripy", "mutmut"}
    for entry in dev:
        pkg = re.split(r"[<>=!~;\[\s]", entry, maxsplit=1)[0].lower()
        assert pkg not in forbidden_dev, (
            f"fuzzing/mutation package leaked into dev: {entry}"
        )
    fuzz_smoke = project["dependency-groups"].get("fuzz-smoke", [])
    fuzz_pkgs = {
        re.split(r"[<>=!~;\[\s]", entry, maxsplit=1)[0].lower() for entry in fuzz_smoke
    }
    assert fuzz_pkgs == {"unicorn"}
    mutation = project["dependency-groups"].get("mutation", [])
    mutation_pkgs = {
        re.split(r"[<>=!~;\[\s]", entry, maxsplit=1)[0].lower() for entry in mutation
    }
    assert mutation_pkgs == {"mutmut"}


def test_production_never_hardcodes_compiled_stream_fingerprints():
    """A fixed hash of a whole instruction stream rejects every other build."""
    pattern = re.compile(r'"[0-9a-f]{64}"')
    roots = (_SRC_ROOT / "core", _SRC_ROOT / "freertos", _SRC_ROOT / "rtthread")
    sources = [
        _SRC_ROOT / "gdr.py",
        *(path for root in roots for path in root.rglob("*.py")),
    ]
    violations = [
        f"{source.relative_to(_ROOT)}:{lineno}"
        for source in sources
        for lineno, line in enumerate(source.read_text().splitlines(), 1)
        if pattern.search(line)
    ]
    assert not violations, "hardcoded stream fingerprint: " + ", ".join(violations)


def test_production_never_imports_oracle_packages():
    roots = (_SRC_ROOT / "core", _SRC_ROOT / "freertos", _SRC_ROOT / "rtthread")
    sources = [
        _SRC_ROOT / "gdr.py",
        *(path for root in roots for path in root.rglob("*.py")),
    ]
    violations = []
    for source in sources:
        tree = ast.parse(source.read_text(), filename=str(source))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            violations.extend(
                f"{source.relative_to(_ROOT)}:{node.lineno}: {name}"
                for name in names
                if name.split(".", 1)[0]
                in {
                    "elftools",
                    "capstone",
                    "angr",
                    "unicorn",
                    "unicornafl",
                    "claripy",
                    "mutmut",
                }
            )
    assert not violations, (
        "oracle/mutation package imported by production: " + ", ".join(violations)
    )
