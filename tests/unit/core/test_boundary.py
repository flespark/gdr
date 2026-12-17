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
# File-level core layering: acyclic import graph and pure-module isolation
# ---------------------------------------------------------------------------

_CORE_MODULE_OWNERS = {
    "constants.py": "config-and-debug",
    "elf.py": "elf-parser",
    "adapter.py": "rtos-adapter",
    "layout.py": "rtos-adapter",
    "version.py": "rtos-adapter",
    "object_ref.py": "rtos-adapter",
    "api.py": "runtime-output",
    "cli.py": "runtime-output",
    "commands.py": "runtime-output",
    "formatting.py": "runtime-output",
    "heapmap.py": "runtime-output",
    "help.py": "runtime-output",
    "presentation.py": "runtime-output",
    "printers.py": "runtime-output",
    "source_paths.py": "runtime-output",
    "gdb_bridge.py": "gdb-bridge",
    "gdb_macros.py": "gdb-bridge",
    "gdb_layout.py": "gdb-bridge",
    "insn_arm.py": "instruction-decoders",
    "insn_thumb.py": "instruction-decoders",
    "insn_riscv.py": "instruction-decoders",
    "stack_frame_parser.py": "stack-backtrace",
    "backtrace/scheduler_seed.py": "stack-backtrace",
    "backtrace/unwind.py": "stack-backtrace",
    "backtrace/unwind_arm.py": "stack-backtrace",
    "backtrace/unwind_cfi.py": "stack-backtrace",
    "backtrace/unwind_ehabi.py": "stack-backtrace",
    "backtrace/unwind_epilogue.py": "stack-backtrace",
    "backtrace/unwind_expr.py": "stack-backtrace",
    "backtrace/unwind_gdb.py": "stack-backtrace",
    "backtrace/unwind_leaf.py": "stack-backtrace",
    "backtrace/unwind_riscv.py": "stack-backtrace",
    "backtrace/unwind_segments.py": "stack-backtrace",
    "backtrace/unwind_types.py": "stack-backtrace",
}

_ALLOWED_CORE_IMPORTS = {
    "core.constants": frozenset(),
    "core.elf": frozenset(),
    "core.layout": frozenset(),
    "core.version": frozenset(),
    "core.help": frozenset(),
    "core.backtrace.unwind_types": frozenset(),
    "core.formatting": frozenset({"core.constants"}),
    "core.insn_arm": frozenset({"core.elf"}),
    "core.insn_thumb": frozenset({"core.elf"}),
    "core.insn_riscv": frozenset({"core.elf"}),
    "core.backtrace.unwind_segments": frozenset(
        {"core.elf", "core.backtrace.unwind_types"}
    ),
    "core.stack_frame_parser": frozenset({"core.elf", "core.backtrace.unwind_types"}),
    "core.backtrace.unwind_expr": frozenset(
        {"core.elf", "core.backtrace.unwind_types"}
    ),
    "core.backtrace.unwind_cfi": frozenset({"core.elf", "core.backtrace.unwind_types"}),
    "core.backtrace.unwind_ehabi": frozenset(
        {"core.elf", "core.backtrace.unwind_types"}
    ),
    "core.backtrace.unwind_leaf": frozenset(
        {"core.elf", "core.insn_arm", "core.insn_thumb", "core.insn_riscv"}
    ),
    "core.backtrace.unwind_epilogue": frozenset(
        {"core.elf", "core.insn_arm", "core.insn_thumb", "core.stack_frame_parser"}
    ),
    "core.backtrace.unwind": frozenset(
        {
            "core.elf",
            "core.backtrace.unwind_types",
            "core.insn_arm",
            "core.insn_thumb",
            "core.stack_frame_parser",
            "core.backtrace.unwind_cfi",
            "core.backtrace.unwind_ehabi",
            "core.backtrace.unwind_epilogue",
            "core.backtrace.unwind_expr",
            "core.backtrace.unwind_leaf",
            "core.backtrace.unwind_segments",
        }
    ),
    "core.presentation": frozenset(
        {"core.formatting", "core.backtrace.unwind_segments"}
    ),
    "core.heapmap": frozenset({"core.constants", "core.presentation"}),
    "core.gdb_bridge": frozenset({"core.constants", "core.formatting"}),
    "core.gdb_macros": frozenset({"core.elf", "core.gdb_bridge"}),
    "core.gdb_layout": frozenset({"core.constants", "core.layout", "core.gdb_bridge"}),
    "core.object_ref": frozenset({"core.gdb_bridge"}),
    "core.adapter": frozenset({"core.presentation"}),
    "core.backtrace.unwind_arm": frozenset(
        {
            "core.elf",
            "core.backtrace.unwind_types",
            "core.gdb_bridge",
            "core.backtrace.unwind",
            "core.backtrace.unwind_segments",
        }
    ),
    "core.backtrace.unwind_riscv": frozenset(
        {
            "core.elf",
            "core.backtrace.unwind_types",
            "core.insn_riscv",
            "core.gdb_bridge",
            "core.backtrace.unwind",
            "core.backtrace.unwind_arm",
            "core.backtrace.unwind_segments",
        }
    ),
    "core.backtrace.scheduler_seed": frozenset(
        {
            "core.elf",
            "core.stack_frame_parser",
            "core.backtrace.unwind",
            "core.backtrace.unwind_arm",
        }
    ),
    "core.backtrace.unwind_gdb": frozenset(
        {
            "core.presentation",
            "core.elf",
            "core.formatting",
            "core.gdb_bridge",
            "core.stack_frame_parser",
            "core.backtrace.unwind",
            "core.backtrace.unwind_arm",
            "core.backtrace.unwind_riscv",
            "core.backtrace.unwind_segments",
        }
    ),
    "core.printers": frozenset(
        {
            "core.constants",
            "core.formatting",
            "core.gdb_bridge",
            "core.gdb_layout",
            "core.layout",
        }
    ),
    "core.source_paths": frozenset({"core.elf", "core.formatting", "core.gdb_bridge"}),
    "core.cli": frozenset({"core.gdb_bridge", "core.help"}),
    "core.commands": frozenset(
        {
            "core.adapter",
            "core.presentation",
            "core.cli",
            "core.formatting",
            "core.gdb_bridge",
            "core.heapmap",
            "core.help",
            "core.object_ref",
            "core.printers",
            "core.source_paths",
        }
    ),
    "core.api": frozenset(
        {
            "core.adapter",
            "core.presentation",
            "core.cli",
            "core.commands",
            "core.constants",
            "core.formatting",
            "core.gdb_bridge",
            "core.heapmap",
            "core.version",
            "core.backtrace.unwind_gdb",
        }
    ),
}

_PURE_CORE_FILES = (
    "constants.py",
    "elf.py",
    "insn_arm.py",
    "insn_thumb.py",
    "insn_riscv.py",
    "layout.py",
    "version.py",
    "object_ref.py",
    "formatting.py",
    "help.py",
    "heapmap.py",
    "presentation.py",
    "stack_frame_parser.py",
    "backtrace/unwind_types.py",
    "backtrace/unwind_segments.py",
    "backtrace/unwind_expr.py",
    "backtrace/unwind_cfi.py",
    "backtrace/unwind_ehabi.py",
    "backtrace/unwind_leaf.py",
    "backtrace/unwind_epilogue.py",
    "backtrace/unwind.py",
    "backtrace/scheduler_seed.py",
)


def _core_module_name(path: Path) -> str:
    rel = path.relative_to(_CORE_DIR).with_suffix("")
    return "core." + ".".join(rel.parts)


def _resolve_core_import(
    source: Path, node: ast.Import | ast.ImportFrom, discovered: set[str]
) -> set[str]:
    if isinstance(node, ast.Import):
        targets = set()
        for alias in node.names:
            if alias.name in discovered:
                targets.add(alias.name)
            elif alias.name == "core":
                continue
            elif alias.name.startswith("core."):
                targets.add(alias.name)
        return targets
    package = _core_module_name(source).split(".")[:-1]
    if node.level:
        keep = len(package) - (node.level - 1)
        base = ".".join(package[:keep])
        if node.module:
            target = f"{base}.{node.module}" if base else node.module
            return {target} if target.startswith("core") else set()
        targets = set()
        for alias in node.names:
            target = f"{base}.{alias.name}" if base else alias.name
            if target in discovered or target.startswith("core."):
                targets.add(target)
        return targets
    if not node.module or not node.module.startswith("core"):
        return set()
    if node.module == "core":
        targets = set()
        for alias in node.names:
            target = f"core.{alias.name}"
            if alias.name == "__version__":
                continue
            if target in discovered:
                targets.add(target)
        return targets
    return {node.module}


def _scan_core_imports() -> dict[str, set[str]]:
    discovered = {
        _core_module_name(path)
        for path in _CORE_DIR.rglob("*.py")
        if path.name != "__init__.py"
    }
    edges: dict[str, set[str]] = {module: set() for module in discovered}
    for path in sorted(_CORE_DIR.rglob("*.py")):
        if path.name == "__init__.py":
            continue
        source = _core_module_name(path)
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                edges[source].update(
                    target
                    for target in _resolve_core_import(path, node, discovered)
                    if target != source
                )
    return edges


def _raw_import_roots() -> dict[str, set[str]]:
    roots: dict[str, set[str]] = {}
    for path in sorted(_CORE_DIR.rglob("*.py")):
        if path.name == "__init__.py":
            continue
        source = _core_module_name(path)
        tree = ast.parse(path.read_text(), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".", 1)[0])
        roots[source] = imported
    return roots


def _find_import_cycle(graph: dict[str, set[str]]) -> list[str] | None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if state.get(nxt) == 1:
                return [*stack[stack.index(nxt) :], nxt]
            if state.get(nxt, 0) == 0:
                cycle = visit(nxt)
                if cycle is not None:
                    return cycle
        stack.pop()
        state[node] = 2
        return None

    for node in sorted(graph):
        if state.get(node, 0) == 0:
            cycle = visit(node)
            if cycle is not None:
                return cycle
    return None


def test_core_import_graph_is_acyclic_and_mapped():
    """Every core file maps to one of seven modules and follows the D1 DAG."""
    discovered = {
        path.relative_to(_CORE_DIR).with_suffix(".py").as_posix()
        for path in _CORE_DIR.rglob("*.py")
        if path.name != "__init__.py"
    }
    mapped = set(_CORE_MODULE_OWNERS)
    missing = sorted(discovered - mapped)
    stale = sorted(mapped - discovered)
    assert not missing, "unmapped core files: " + ", ".join(missing)
    assert not stale, "stale core module map entries: " + ", ".join(stale)
    unknown_owners = sorted(
        set(_CORE_MODULE_OWNERS.values())
        - {
            "rtos-adapter",
            "runtime-output",
            "gdb-bridge",
            "elf-parser",
            "instruction-decoders",
            "stack-backtrace",
            "config-and-debug",
        }
    )
    assert not unknown_owners, f"unknown core module owner(s): {unknown_owners}"

    edges = _scan_core_imports()
    assert set(edges) == set(_ALLOWED_CORE_IMPORTS), (
        "allowed-edge map does not cover every core file: "
        f"{sorted(set(edges) ^ set(_ALLOWED_CORE_IMPORTS))}"
    )
    cycle = _find_import_cycle(edges)
    assert cycle is None, "core import cycle: " + " -> ".join(cycle or ())

    disallowed = [
        f"{source} -> {target}"
        for source, targets in sorted(edges.items())
        for target in sorted(targets)
        if target not in _ALLOWED_CORE_IMPORTS.get(source, frozenset())
    ]
    assert not disallowed, "disallowed core import edge(s): " + ", ".join(disallowed)

    imported_roots = _raw_import_roots()
    for source in ("core.elf", "core.layout", "core.version"):
        assert "gdb" not in imported_roots[source], f"{source} must not import gdb"

    # Concrete D1 layering constraints (also implied by the allowed-edge map).
    assert edges["core.constants"] == set()
    for source, forbidden in (
        (
            "core.elf",
            {
                "core.gdb_bridge",
                "core.gdb_macros",
                "core.gdb_layout",
                "core.insn_arm",
                "core.insn_thumb",
                "core.insn_riscv",
                "core.backtrace.unwind",
                "core.backtrace.unwind_types",
                "core.adapter",
                "core.presentation",
                "core.printers",
                "core.cli",
                "core.commands",
                "core.api",
            },
        ),
        (
            "core.layout",
            {
                "core.gdb_bridge",
                "core.gdb_macros",
                "core.gdb_layout",
                "core.printers",
                "core.cli",
                "core.commands",
                "core.api",
                "core.adapter",
            },
        ),
        (
            "core.version",
            {
                "core.gdb_bridge",
                "core.gdb_macros",
                "core.gdb_layout",
                "core.printers",
                "core.cli",
                "core.commands",
                "core.api",
                "core.adapter",
            },
        ),
        (
            "core.gdb_bridge",
            {
                "core.printers",
                "core.cli",
                "core.commands",
                "core.api",
                "core.adapter",
                "core.help",
                "core.heapmap",
                "core.backtrace.unwind",
                "core.backtrace.unwind_types",
            },
        ),
        (
            "core.gdb_macros",
            {
                "core.printers",
                "core.cli",
                "core.commands",
                "core.api",
                "core.adapter",
                "core.help",
                "core.heapmap",
                "core.backtrace.unwind",
                "core.backtrace.unwind_types",
            },
        ),
        (
            "core.gdb_layout",
            {
                "core.printers",
                "core.cli",
                "core.commands",
                "core.api",
                "core.adapter",
                "core.help",
                "core.heapmap",
                "core.backtrace.unwind",
                "core.backtrace.unwind_types",
            },
        ),
        (
            "core.stack_frame_parser",
            {"core.insn_arm", "core.insn_thumb", "core.insn_riscv"},
        ),
        ("core.heapmap", {"core.adapter"}),
        ("core.cli", {"core.api", "core.commands"}),
    ):
        leaked = sorted(edges[source] & forbidden)
        assert not leaked, f"{source} has forbidden upward import(s): {leaked}"
    for source in edges:
        if source.startswith("core.backtrace."):
            assert "core.adapter" not in edges[source], (
                f"{source} must not import core.adapter"
            )


def test_import_cycle_detector_reports_cycle_path():
    cycle = _find_import_cycle(
        {
            "core.a": {"core.b"},
            "core.b": {"core.c"},
            "core.c": {"core.a"},
        }
    )
    assert cycle == ["core.a", "core.b", "core.c", "core.a"]


def test_pure_core_modules_never_import_gdb():
    """Pure core modules must not import gdb even inside guarded blocks."""
    missing = [rel for rel in _PURE_CORE_FILES if not (_CORE_DIR / rel).is_file()]
    assert not missing, "missing pure core module(s): " + ", ".join(missing)
    violations = []
    for rel in _PURE_CORE_FILES:
        source = _CORE_DIR / rel
        tree = ast.parse(source.read_text(), filename=str(source))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module] if node.module else []
            else:
                continue
            violations.extend(
                f"{rel}:{node.lineno}: {name}"
                for name in names
                if name == "gdb" or name.startswith("gdb.")
            )
    assert not violations, "gdb imported by pure core module(s): " + ", ".join(
        violations
    )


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
    """Adapter casts go through core.gdb_layout.value_at, never gdb.lookup_type.

    The 7 hand-rolled ``gdb.lookup_type(...).pointer()`` casts were
    consolidated into :func:`core.gdb_layout.value_at`; a raw cast in an adapter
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
# _mini_list_detected, and core.gdb_layout.py computes member offsets.
_KEEP_DWARF_ACCESS = {
    "freertos/layout.py",
    "core/gdb_layout.py",
}


def test_no_raw_dwarf_attribute_access_outside_whitelist():
    """Raw ``.sizeof`` / ``.range()[1]`` / ``.fields()`` live in the bridge.

    freertos.layout.py's own ``.fields()`` traversal (member-name lookup in
    detect_config / _mini_list_detected) and core.gdb_layout.py's offset math need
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
