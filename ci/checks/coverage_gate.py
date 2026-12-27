#!/usr/bin/env python3
"""Two-tier per-module statement, pure-branch, and pragma coverage gate."""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tokenize
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_MANIFEST_REL: str = "tests/coverage_mutation_tiers.json"

DEFAULT_THRESHOLDS: dict[str, float] = {
    "tier1_statement": 100.0,
    "tier1_branch": 100.0,
    "tier1_mutation": 95.0,
    "tier2_statement": 95.0,
    "tier2_branch": 95.0,
}

EXCLUDED_MUTATION_TEST_FILES: frozenset[str] = frozenset(
    {
        "tests/unit/core/test_boundary.py",
        "tests/unit/core/test_code_hygiene.py",
    }
)
EXCLUDED_MUTATION_TEST_PREFIXES: tuple[str, ...] = (
    "tests/unit/ci/",
    "tests/unit/fuzz/",
)

_PRAGMA_RE = re.compile(r"#\s*pragma:\s*no\s+cover\b(.*)$", re.IGNORECASE)
_REASON_SUFFIX_RE = re.compile(r"^\s*--\s+\S")


@dataclass(frozen=True)
class TierManifest:
    """Validated two-tier module manifest loaded from JSON."""

    thresholds: dict[str, float]
    tier1: dict[str, list[str]]
    tier2: dict[str, int]
    ratchet: dict[str, dict[str, float]] = field(default_factory=dict)

    def tier_for(self, module: str) -> str | None:
        """Return ``'tier1'``, ``'tier2'``, or ``None`` for ``module``."""
        if module in self.tier1:
            return "tier1"
        if module in self.tier2:
            return "tier2"
        return None

    def all_modules(self) -> list[str]:
        """Return all registered modules sorted lexicographically."""
        return sorted([*self.tier1, *self.tier2])


@dataclass(frozen=True)
class ModuleCoverageResult:
    """Per-module coverage and pragma evaluation outcome."""

    module: str
    tier: str
    num_statements: int
    missing_lines: int
    num_branches: int
    missing_branches: int
    statement_pct: float
    branch_pct: float
    req_statement: float
    req_branch: float
    missing_from_report: bool
    pragma_violations: tuple[str, ...]
    passed: bool


def default_repo_root() -> Path:
    """Return the repository root inferred from this script location."""
    return Path(__file__).resolve().parents[2]


def normalize_repo_path(raw: str, root: Path) -> str:
    """Normalize a file path string to a repo-relative POSIX path."""
    cleaned = raw.replace("\\", "/")
    candidate = Path(cleaned)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return candidate.as_posix()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def discover_src_modules(root: Path) -> set[str]:
    """Return all non-``__init__.py`` production modules under ``src/``."""
    src_dir = root / "src"
    if not src_dir.is_dir():
        return set()
    modules: set[str] = set()
    for path in src_dir.rglob("*.py"):
        if "__pycache__" in path.parts or path.name == "__init__.py":
            continue
        modules.add(path.relative_to(root).as_posix())
    return modules


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _parse_thresholds(raw: Any, errors: list[str]) -> dict[str, float]:
    thresholds = dict(DEFAULT_THRESHOLDS)
    if raw is None:
        return thresholds
    if not isinstance(raw, dict):
        errors.append("manifest 'thresholds' must be a JSON object")
        return thresholds
    for key, default_val in DEFAULT_THRESHOLDS.items():
        if key not in raw:
            continue
        value = raw[key]
        if isinstance(value, bool) or not isinstance(value, int | float):
            errors.append(f"threshold {key!r} must be a number, got {value!r}")
            continue
        thresholds[key] = float(value)
        if not (0.0 <= thresholds[key] <= 100.0):
            errors.append(f"threshold {key!r} out of range [0, 100]: {value}")
            thresholds[key] = default_val
    return thresholds


def is_excluded_mutation_test(test_rel: str) -> bool:
    """Return whether ``test_rel`` is a static or CI-only suite excluded from mutation runs."""
    return test_rel in EXCLUDED_MUTATION_TEST_FILES or test_rel.startswith(
        EXCLUDED_MUTATION_TEST_PREFIXES
    )


def _validate_tier1(
    raw_tier1: Any, root: Path, errors: list[str]
) -> dict[str, list[str]]:
    tier1: dict[str, list[str]] = {}
    if not isinstance(raw_tier1, dict):
        errors.append("manifest 'tier1' must be a JSON object")
        return tier1
    for raw_mod, entry in raw_tier1.items():
        mod = normalize_repo_path(str(raw_mod), root)
        if not isinstance(entry, dict) or not isinstance(entry.get("tests"), list):
            errors.append(f"tier1 entry {mod!r} must contain a 'tests' list")
            tier1[mod] = []
            continue
        tests: list[str] = []
        for raw_test in entry["tests"]:
            if not isinstance(raw_test, str):
                errors.append(
                    f"tier1 {mod!r} test entry must be a string: {raw_test!r}"
                )
                continue
            test_rel = normalize_repo_path(raw_test, root)
            if is_excluded_mutation_test(test_rel):
                errors.append(
                    f"tier1 {mod!r} maps excluded static/CI suite: {test_rel}"
                )
            elif not (root / test_rel).is_file():
                errors.append(f"tier1 {mod!r} references missing test file: {test_rel}")
            tests.append(test_rel)
        tier1[mod] = tests
    return tier1


def _validate_tier2(raw_tier2: Any, root: Path, errors: list[str]) -> dict[str, int]:
    tier2: dict[str, int] = {}
    if not isinstance(raw_tier2, dict):
        errors.append("manifest 'tier2' must be a JSON object")
        return tier2
    for raw_mod, entry in raw_tier2.items():
        mod = normalize_repo_path(str(raw_mod), root)
        ceiling = entry.get("pragma_ceiling") if isinstance(entry, dict) else None
        if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling < 0:
            errors.append(
                f"tier2 entry {mod!r} must declare a non-negative integer 'pragma_ceiling'"
            )
            tier2[mod] = 0
            continue
        tier2[mod] = ceiling
    return tier2


def _validate_ratchet(
    raw_ratchet: Any,
    registered: set[str],
    root: Path,
    errors: list[str],
) -> dict[str, dict[str, float]]:
    ratchet: dict[str, dict[str, float]] = {}
    if raw_ratchet is None:
        return ratchet
    if not isinstance(raw_ratchet, dict):
        errors.append("manifest 'ratchet' must be a JSON object when present")
        return ratchet
    for raw_mod, limits in raw_ratchet.items():
        mod = normalize_repo_path(str(raw_mod), root)
        if mod not in registered:
            errors.append(f"ratchet references unregistered module: {mod}")
            continue
        if not isinstance(limits, dict):
            errors.append(f"ratchet entry {mod!r} must be a JSON object")
            continue
        parsed: dict[str, float] = {}
        for metric in ("statement", "branch"):
            if metric in limits:
                val = limits[metric]
                if isinstance(val, bool) or not isinstance(val, int | float):
                    errors.append(f"ratchet {mod!r}.{metric} must be numeric")
                else:
                    parsed[metric] = float(val)
        ratchet[mod] = parsed
    return ratchet


def load_manifest(manifest_path: Path, root: Path) -> tuple[TierManifest, list[str]]:
    """Load and validate ``coverage_mutation_tiers.json`` against ``src/``."""
    errors: list[str] = []
    if not manifest_path.is_file():
        return TierManifest(dict(DEFAULT_THRESHOLDS), {}, {}), [
            f"manifest file not found: {manifest_path}"
        ]
    try:
        data = json.loads(
            manifest_path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicate_object_pairs,
        )
    except (OSError, ValueError) as exc:
        return TierManifest(dict(DEFAULT_THRESHOLDS), {}, {}), [
            f"invalid manifest JSON ({manifest_path}): {exc}"
        ]
    if not isinstance(data, dict):
        return TierManifest(dict(DEFAULT_THRESHOLDS), {}, {}), [
            "manifest root must be a JSON object"
        ]

    thresholds = _parse_thresholds(data.get("thresholds"), errors)
    tier1 = _validate_tier1(data.get("tier1"), root, errors)
    tier2 = _validate_tier2(data.get("tier2"), root, errors)

    overlap = sorted(set(tier1) & set(tier2))
    errors.extend(
        f"duplicate module listed in both tier1 and tier2: {mod}" for mod in overlap
    )

    disk_modules = discover_src_modules(root)
    manifest_modules = set(tier1) | set(tier2)

    errors.extend(
        f"unclassified production module missing from manifest: {mod}"
        for mod in sorted(disk_modules - manifest_modules)
    )
    errors.extend(
        f"stale manifest entry not found on disk: {mod}"
        for mod in sorted(manifest_modules - disk_modules)
    )

    ratchet = _validate_ratchet(data.get("ratchet"), manifest_modules, root, errors)
    return TierManifest(thresholds, tier1, tier2, ratchet), errors


def _iter_comment_lines(source_text: str) -> list[tuple[int, str]]:
    """Return ``(lineno, comment_text)`` pairs from Python source."""
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source_text).readline)
        return [
            (tok.start[0], tok.string) for tok in tokens if tok.type == tokenize.COMMENT
        ]
    except tokenize.TokenError:
        return [
            (lineno, line[line.index("#") :])
            for lineno, line in enumerate(source_text.splitlines(), 1)
            if "#" in line
        ]


def audit_pragmas(
    module_path: Path, rel_path: str, tier: str, ceiling: int
) -> list[str]:
    """Audit ``# pragma: no cover`` comments in one module."""
    violations: list[str] = []
    source_text = module_path.read_text(encoding="utf-8")
    pragma_count = 0
    for lineno, comment in _iter_comment_lines(source_text):
        match = _PRAGMA_RE.match(comment)
        if match is None:
            continue
        pragma_count += 1
        if tier == "tier1":
            violations.append(
                f"{rel_path}:{lineno}: '# pragma: no cover' is forbidden in Tier 1"
            )
            continue
        suffix = match.group(1)
        if _REASON_SUFFIX_RE.match(suffix) is None:
            violations.append(
                f"{rel_path}:{lineno}: Tier 2 '# pragma: no cover' requires '-- <non-empty reason>'"
            )
    if tier == "tier2" and pragma_count > ceiling:
        violations.append(
            f"{rel_path}: {pragma_count} '# pragma: no cover' markers exceed ceiling {ceiling}"
        )
    return violations


def parse_coverage_json(
    coverage_json_path: Path, root: Path
) -> dict[str, dict[str, int]]:
    """Load per-file statement and branch counters from ``coverage json`` output."""
    payload = json.loads(coverage_json_path.read_text(encoding="utf-8"))
    raw_files = payload.get("files")
    if not isinstance(raw_files, dict):
        raise ValueError(f"coverage JSON missing 'files' object: {coverage_json_path}")
    parsed: dict[str, dict[str, int]] = {}
    for raw_path, entry in raw_files.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("summary"), dict):
            continue
        summary = entry["summary"]
        rel = normalize_repo_path(str(raw_path), root)
        parsed[rel] = {
            "num_statements": int(summary.get("num_statements", 0)),
            "missing_lines": int(summary.get("missing_lines", 0)),
            "num_branches": int(summary.get("num_branches", 0)),
            "missing_branches": int(summary.get("missing_branches", 0)),
        }
    return parsed


def _compute_pct(total: int, missing: int) -> float:
    if total <= 0:
        return 100.0
    return (total - missing) / total * 100.0


def evaluate_modules(
    manifest: TierManifest,
    coverage_files: dict[str, dict[str, int]] | None,
    root: Path,
    selected_modules: Sequence[str] | None = None,
) -> tuple[list[ModuleCoverageResult], list[str]]:
    """Evaluate coverage thresholds and pragma rules across selected modules."""
    errors: list[str] = []
    if selected_modules:
        targets: list[str] = []
        for raw_mod in selected_modules:
            mod = normalize_repo_path(raw_mod, root)
            if manifest.tier_for(mod) is None:
                errors.append(f"module not registered in manifest: {mod}")
            elif mod not in targets:
                targets.append(mod)
        apply_ratchet = False
    else:
        targets = manifest.all_modules()
        apply_ratchet = True

    results: list[ModuleCoverageResult] = []
    for mod in targets:
        tier = manifest.tier_for(mod)
        if tier is None:
            continue
        ceiling = 0 if tier == "tier1" else manifest.tier2[mod]
        mod_path = root / mod
        pragma_violations = (
            audit_pragmas(mod_path, mod, tier, ceiling) if mod_path.is_file() else []
        )

        if tier == "tier1":
            req_stmt = manifest.thresholds["tier1_statement"]
            req_branch = manifest.thresholds["tier1_branch"]
        else:
            req_stmt = manifest.thresholds["tier2_statement"]
            req_branch = manifest.thresholds["tier2_branch"]

        if apply_ratchet and mod in manifest.ratchet:
            req_stmt = manifest.ratchet[mod].get("statement", req_stmt)
            req_branch = manifest.ratchet[mod].get("branch", req_branch)

        if coverage_files is None:
            passed = not pragma_violations
            results.append(
                ModuleCoverageResult(
                    module=mod,
                    tier=tier,
                    num_statements=0,
                    missing_lines=0,
                    num_branches=0,
                    missing_branches=0,
                    statement_pct=100.0,
                    branch_pct=100.0,
                    req_statement=req_stmt,
                    req_branch=req_branch,
                    missing_from_report=False,
                    pragma_violations=tuple(pragma_violations),
                    passed=passed,
                )
            )
            continue

        counters = coverage_files.get(mod)
        if counters is None:
            results.append(
                ModuleCoverageResult(
                    module=mod,
                    tier=tier,
                    num_statements=0,
                    missing_lines=0,
                    num_branches=0,
                    missing_branches=0,
                    statement_pct=0.0,
                    branch_pct=0.0,
                    req_statement=req_stmt,
                    req_branch=req_branch,
                    missing_from_report=True,
                    pragma_violations=tuple(pragma_violations),
                    passed=False,
                )
            )
            continue

        num_stmts = counters["num_statements"]
        miss_lines = counters["missing_lines"]
        num_branches = counters["num_branches"]
        miss_branches = counters["missing_branches"]
        stmt_pct = _compute_pct(num_stmts, miss_lines)
        branch_pct = _compute_pct(num_branches, miss_branches)

        stmt_ok = stmt_pct >= req_stmt and (req_stmt < 100.0 or miss_lines == 0)
        branch_ok = branch_pct >= req_branch and (
            req_branch < 100.0 or miss_branches == 0
        )
        passed = stmt_ok and branch_ok and not pragma_violations
        results.append(
            ModuleCoverageResult(
                module=mod,
                tier=tier,
                num_statements=num_stmts,
                missing_lines=miss_lines,
                num_branches=num_branches,
                missing_branches=miss_branches,
                statement_pct=stmt_pct,
                branch_pct=branch_pct,
                req_statement=req_stmt,
                req_branch=req_branch,
                missing_from_report=False,
                pragma_violations=tuple(pragma_violations),
                passed=passed,
            )
        )
    return results, errors


def _format_failure_report(
    manifest_errors: Sequence[str],
    selection_errors: Sequence[str],
    results: Sequence[ModuleCoverageResult],
    check_manifest_only: bool,
) -> list[str]:
    lines = [f"ERROR: {err}" for err in (*manifest_errors, *selection_errors)]
    for res in results:
        if res.passed:
            continue
        if res.missing_from_report:
            lines.append(
                f"FAIL [{res.tier}] {res.module}: missing from coverage JSON report"
            )
        elif not check_manifest_only:
            lines.append(
                f"FAIL [{res.tier}] {res.module}: "
                f"stmt={res.statement_pct:.2f}% (req {res.req_statement:.2f}%, miss={res.missing_lines}/{res.num_statements}) "
                f"branch={res.branch_pct:.2f}% (req {res.req_branch:.2f}%, miss={res.missing_branches}/{res.num_branches})"
            )
        lines.extend(f"  pragma: {violation}" for violation in res.pragma_violations)
    return lines


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Enforce two-tier statement, pure-branch, and pragma coverage gates."
    )
    parser.add_argument(
        "--coverage-json",
        type=Path,
        default=None,
        help="Path to JSON coverage report generated by coverage.py.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"Path to tier manifest JSON (default: {DEFAULT_MANIFEST_REL}).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Repository root directory (defaults to inferred repository root).",
    )
    parser.add_argument(
        "--module",
        action="append",
        dest="modules",
        default=None,
        help="Check only specific module path(s) (repeatable; ignores ratchet overrides).",
    )
    parser.add_argument(
        "--check-manifest-only",
        action="store_true",
        help="Validate manifest completeness and pragma rules without coverage JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the two-tier coverage gate."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.check_manifest_only and args.coverage_json is None:
        parser.error("--coverage-json is required unless --check-manifest-only is set")

    root = (args.root or default_repo_root()).resolve()
    manifest_path = (
        args.manifest if args.manifest is not None else root / DEFAULT_MANIFEST_REL
    )
    if not manifest_path.is_absolute():
        manifest_path = (root / manifest_path).resolve()

    manifest, manifest_errors = load_manifest(manifest_path, root)

    coverage_files: dict[str, dict[str, int]] | None = None
    if not args.check_manifest_only:
        cov_path = args.coverage_json
        if not cov_path.is_absolute():
            cov_path = Path.cwd() / cov_path
        if not cov_path.is_file():
            print(f"ERROR: coverage JSON not found: {cov_path}", file=sys.stderr)
            return 1
        try:
            coverage_files = parse_coverage_json(cov_path, root)
        except (OSError, ValueError) as exc:
            print(f"ERROR: failed to read coverage JSON: {exc}", file=sys.stderr)
            return 1

    results, selection_errors = evaluate_modules(
        manifest, coverage_files, root, selected_modules=args.modules
    )
    failure_lines = _format_failure_report(
        manifest_errors, selection_errors, results, args.check_manifest_only
    )
    if failure_lines:
        for line in failure_lines:
            print(line, file=sys.stderr)
        return 1

    t1_count = sum(1 for r in results if r.tier == "tier1")
    t2_count = sum(1 for r in results if r.tier == "tier2")
    mode = "manifest+pragma" if args.check_manifest_only else "coverage+pragma"
    print(
        f"coverage_gate: PASS ({mode}: {len(results)} modules checked: "
        f"{t1_count} tier1, {t2_count} tier2)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
