#!/usr/bin/env python3
"""Isolated mutmut mutation testing runner and 95% Tier 1 gate."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

try:
    from ci.checks import coverage_gate
except ImportError:
    # NOTE: Direct script invocation does not place the repository root on sys.path.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from ci.checks import coverage_gate

TIMEOUT_EXIT_CODES: frozenset[int] = frozenset({24, 36, 152, 255, -24})
SUSPICIOUS_EXIT_CODE: int = 35
_COPY_IGNORE = shutil.ignore_patterns("__pycache__", ".cache", ".pytest_cache")


@dataclass(frozen=True)
class ModuleMutationResult:
    """Mutation execution summary for one Tier 1 module."""

    module: str
    total: int
    killed: int
    survived_keys: tuple[str, ...]
    timeout_count: int
    suspicious_count: int
    other_non_killed: int
    score: float
    threshold: float
    passed: bool
    survivor_diffs: tuple[tuple[str, str], ...] = ()
    error: str | None = None


def count_file_mutants(module_path: Path, rel_path: str) -> int:
    """Return the number of mutmut mutants generated for ``module_path``."""
    from mutmut.mutation.file_mutation import (  # type: ignore[import-not-found]
        mutate_file_contents,
    )

    source_text = module_path.read_text(encoding="utf-8")
    mutated = mutate_file_contents(rel_path, source_text)
    return len(mutated.mutant_names)


def evaluate_exit_codes(
    module: str,
    exit_code_by_key: dict[str, int | None],
    threshold: float,
) -> ModuleMutationResult:
    """Compute mutation score and status counts from ``exit_code_by_key``."""
    total = len(exit_code_by_key)
    if total == 0:
        return ModuleMutationResult(
            module=module,
            total=0,
            killed=0,
            survived_keys=(),
            timeout_count=0,
            suspicious_count=0,
            other_non_killed=0,
            score=100.0,
            threshold=threshold,
            passed=True,
        )

    killed = sum(1 for code in exit_code_by_key.values() if code == 1)
    survived_keys = tuple(
        sorted(key for key, code in exit_code_by_key.items() if code == 0)
    )
    timeout_count = sum(
        1 for code in exit_code_by_key.values() if code in TIMEOUT_EXIT_CODES
    )
    suspicious_count = sum(
        1 for code in exit_code_by_key.values() if code == SUSPICIOUS_EXIT_CODE
    )
    other_non_killed = (
        total - killed - len(survived_keys) - timeout_count - suspicious_count
    )
    score = killed / total * 100.0
    return ModuleMutationResult(
        module=module,
        total=total,
        killed=killed,
        survived_keys=survived_keys,
        timeout_count=timeout_count,
        suspicious_count=suspicious_count,
        other_non_killed=other_non_killed,
        score=score,
        threshold=threshold,
        passed=score >= threshold,
    )


def format_mutmut_toml(
    module: str,
    mapped_tests: Sequence[str],
    only_covered: bool,
) -> str:
    """Render the appended ``[tool.mutmut]`` configuration table."""
    lines = [
        "",
        "[tool.mutmut]",
        f"source_paths = [{json.dumps(module)}]",
        'also_copy = ["src", "tests", "ci"]',
        'pytest_add_cli_args = ["-q", "--no-cov"]',
        f"pytest_add_cli_args_test_selection = {json.dumps(list(mapped_tests))}",
    ]
    if only_covered:
        lines.append("mutate_only_covered_lines = true")
    return "\n".join(lines) + "\n"


def prepare_scratch_workspace(
    root: Path,
    scratch: Path,
    module: str,
    mapped_tests: Sequence[str],
    only_covered: bool,
) -> None:
    """Copy repo runtime, tests, checks, and config into ``scratch``."""
    for directory in ("src", "tests", "ci"):
        src_dir = root / directory
        if src_dir.exists():
            shutil.copytree(src_dir, scratch / directory, ignore=_COPY_IGNORE)
    for filename in ("pyproject.toml", "uv.lock"):
        src_file = root / filename
        if src_file.is_file():
            shutil.copy2(src_file, scratch / filename)

    pyproject_path = scratch / "pyproject.toml"
    base_text = (
        pyproject_path.read_text(encoding="utf-8") if pyproject_path.is_file() else ""
    )
    if "[tool.mutmut]" in base_text:
        raise ValueError("pyproject.toml in repository must not define [tool.mutmut]")
    pyproject_path.write_text(
        base_text + format_mutmut_toml(module, mapped_tests, only_covered),
        encoding="utf-8",
    )


def run_mutmut_subprocess(scratch: Path) -> subprocess.CompletedProcess[str]:
    """Execute ``mutmut run`` inside ``scratch`` using the active interpreter."""
    return subprocess.run(
        [sys.executable, "-m", "mutmut", "run"],
        cwd=scratch,
        capture_output=True,
        text=True,
        check=False,
    )


def read_survivor_diffs(
    scratch: Path, survived_keys: Sequence[str]
) -> tuple[tuple[str, str], ...]:
    """Return ``(mutant_key, unified_diff)`` pairs from ``scratch/mutants``."""
    if not survived_keys:
        return ()
    from mutmut.__main__ import get_diff_for_mutant  # type: ignore[import-not-found]
    from mutmut.configuration import reset_config  # type: ignore[import-not-found]

    diffs: list[tuple[str, str]] = []
    previous_cwd = Path.cwd()
    try:
        os.chdir(scratch)
        reset_config()
        for key in survived_keys:
            try:
                diff = get_diff_for_mutant(key)
            except Exception as exc:  # pragma: no cover -- defensive diff formatting
                diff = f"<unable to render diff for {key}: {exc}>"
            diffs.append((key, diff))
    finally:
        os.chdir(previous_cwd)
        reset_config()
    return tuple(diffs)


def run_module_mutation(
    root: Path,
    module: str,
    mapped_tests: Sequence[str],
    threshold: float,
    *,
    show_survivors: bool = False,
    only_covered: bool = False,
    keep_scratch: bool = False,
) -> ModuleMutationResult:
    """Run isolated mutation testing for one Tier 1 module."""
    if not mapped_tests:
        total_mutants = count_file_mutants(root / module, module)
        if total_mutants == 0:
            return evaluate_exit_codes(module, {}, threshold)
        return ModuleMutationResult(
            module=module,
            total=total_mutants,
            killed=0,
            survived_keys=(),
            timeout_count=0,
            suspicious_count=0,
            other_non_killed=total_mutants,
            score=0.0,
            threshold=threshold,
            passed=False,
            error=(
                f"{module}: has {total_mutants} mutants but an empty 'tests' mapping"
            ),
        )

    with ExitStack() as stack:
        if keep_scratch:
            scratch = Path(tempfile.mkdtemp(prefix="gdr-mutmut-"))
            print(f"keeping scratch workspace: {scratch}")
        else:
            scratch = Path(
                stack.enter_context(tempfile.TemporaryDirectory(prefix="gdr-mutmut-"))
            )

        prepare_scratch_workspace(root, scratch, module, mapped_tests, only_covered)
        proc = run_mutmut_subprocess(scratch)
        meta_path = scratch / "mutants" / f"{module}.meta"
        combined_output = f"{proc.stdout}\n{proc.stderr}"

        if meta_path.is_file():
            payload = json.loads(meta_path.read_text(encoding="utf-8"))
            exit_code_by_key = payload.get("exit_code_by_key", {})
        else:
            exit_code_by_key = None

        if (
            exit_code_by_key is not None
            and len(exit_code_by_key) == 0
            and "Failed to run clean test" not in combined_output
            and (
                proc.returncode == 0
                or "Stopping early, because we could not find any test case for any mutant"
                in combined_output
            )
        ):
            return evaluate_exit_codes(module, {}, threshold)

        if proc.returncode != 0 or exit_code_by_key is None:
            tail = "\n".join(combined_output.strip().splitlines()[-25:])
            return ModuleMutationResult(
                module=module,
                total=0,
                killed=0,
                survived_keys=(),
                timeout_count=0,
                suspicious_count=0,
                other_non_killed=0,
                score=0.0,
                threshold=threshold,
                passed=False,
                error=(
                    f"{module}: mutmut run failed (exit={proc.returncode}):\n{tail}"
                ),
            )

        result = evaluate_exit_codes(module, exit_code_by_key, threshold)
        diffs = (
            read_survivor_diffs(scratch, result.survived_keys)
            if show_survivors and result.survived_keys
            else ()
        )
        return ModuleMutationResult(
            module=result.module,
            total=result.total,
            killed=result.killed,
            survived_keys=result.survived_keys,
            timeout_count=result.timeout_count,
            suspicious_count=result.suspicious_count,
            other_non_killed=result.other_non_killed,
            score=result.score,
            threshold=result.threshold,
            passed=result.passed,
            survivor_diffs=diffs,
        )


def detect_changed_files(root: Path, base_ref: str) -> list[str]:
    """Return repo-relative changed paths relative to ``base_ref``."""
    for diff_spec in (f"{base_ref}...HEAD", base_ref):
        proc = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", diff_spec],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return [
                coverage_gate.normalize_repo_path(line.strip(), root)
                for line in proc.stdout.splitlines()
                if line.strip()
            ]
    raise RuntimeError(
        f"git diff failed against {base_ref!r}: {proc.stderr.strip() or proc.stdout.strip()}"
    )


def resolve_target_modules(
    manifest: coverage_gate.TierManifest,
    root: Path,
    *,
    modules: Sequence[str] | None,
    changed: bool,
    base_ref: str,
    run_all: bool,
) -> tuple[list[str], list[str]]:
    """Resolve and validate Tier 1 target modules from CLI flags."""
    errors: list[str] = []
    if run_all:
        return sorted(manifest.tier1), errors

    if changed:
        changed_paths = detect_changed_files(root, base_ref)
        selected = sorted(path for path in set(changed_paths) if path in manifest.tier1)
        return selected, errors

    selected_modules: list[str] = []
    for raw_mod in modules or ():
        mod = coverage_gate.normalize_repo_path(raw_mod, root)
        tier = manifest.tier_for(mod)
        if tier == "tier2":
            errors.append(
                f"{mod} is a Tier 2 module; mutation gating applies exclusively to Tier 1 modules"
            )
        elif tier is None:
            errors.append(f"{mod} is not registered in tier1")
        elif mod not in selected_modules:
            selected_modules.append(mod)
    return selected_modules, errors


def _format_result(result: ModuleMutationResult) -> str:
    if result.error is not None:
        return f"FAIL {result.error}"
    status = "PASS" if result.passed else "FAIL"
    if result.total == 0:
        return f"{status} {result.module}: 0/0 mutants (constant-only module)"
    return (
        f"{status} {result.module}: killed={result.killed}/{result.total} "
        f"({result.score:.2f}%, req >= {result.threshold:.2f}%), "
        f"survived={len(result.survived_keys)}, timeout={result.timeout_count}, "
        f"suspicious={result.suspicious_count}, other={result.other_non_killed}"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run isolated mutmut mutation testing on Tier 1 modules."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--module",
        action="append",
        dest="modules",
        default=None,
        help="Tier 1 module path to mutate (repeatable).",
    )
    mode.add_argument(
        "--changed",
        action="store_true",
        help="Mutate Tier 1 modules modified against --base.",
    )
    mode.add_argument(
        "--all",
        action="store_true",
        dest="run_all",
        help="Mutate all Tier 1 modules in the manifest.",
    )
    parser.add_argument(
        "--base",
        default="origin/main",
        help="Base git ref for --changed (default: origin/main).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"Path to tier manifest JSON (default: {coverage_gate.DEFAULT_MANIFEST_REL}).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Repository root directory (defaults to inferred repository root).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=None,
        help="Minimum required mutation score percentage (defaults to manifest threshold).",
    )
    parser.add_argument(
        "--show-survivors",
        action="store_true",
        help="Print unified diffs for surviving mutants.",
    )
    parser.add_argument(
        "--only-covered",
        action="store_true",
        help="Set mutate_only_covered_lines = true during diagnostic runs.",
    )
    parser.add_argument(
        "--keep-scratch",
        action="store_true",
        help="Preserve the temporary scratch workspace after execution.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write a structured JSON mutation report to this path.",
    )
    return parser


def _write_json_report(
    path: Path,
    *,
    threshold: float,
    results: Sequence[ModuleMutationResult],
    passed: bool,
    skipped_reason: str | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "threshold": threshold,
        "passed": passed,
        "skipped_reason": skipped_reason,
        "total_modules": len(results),
        "passed_modules": sum(1 for r in results if r.passed),
        "results": [
            {
                "module": r.module,
                "total": r.total,
                "killed": r.killed,
                "survived_keys": list(r.survived_keys),
                "timeout_count": r.timeout_count,
                "suspicious_count": r.suspicious_count,
                "other_non_killed": r.other_non_killed,
                "score": round(r.score, 4),
                "threshold": r.threshold,
                "passed": r.passed,
                "survivor_diffs": [
                    {"key": key, "diff": diff} for key, diff in r.survivor_diffs
                ],
                "error": r.error,
            }
            for r in results
        ],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the Tier 1 mutation gate."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    root = (args.root or coverage_gate.default_repo_root()).resolve()
    manifest_path = (
        args.manifest
        if args.manifest is not None
        else root / coverage_gate.DEFAULT_MANIFEST_REL
    )
    if not manifest_path.is_absolute():
        manifest_path = (root / manifest_path).resolve()

    manifest, manifest_errors = coverage_gate.load_manifest(manifest_path, root)
    if manifest_errors:
        for err in manifest_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    try:
        targets, target_errors = resolve_target_modules(
            manifest,
            root,
            modules=args.modules,
            changed=args.changed,
            base_ref=args.base,
            run_all=args.run_all,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if target_errors:
        for err in target_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    threshold = (
        float(args.threshold)
        if args.threshold is not None
        else manifest.thresholds["tier1_mutation"]
    )
    if not targets:
        msg = f"mutation_gate: PASS (no Tier 1 modules changed relative to {args.base}; skipping)"
        print(msg)
        if args.json_out is not None:
            _write_json_report(
                args.json_out,
                threshold=threshold,
                results=(),
                passed=True,
                skipped_reason=f"no Tier 1 modules changed relative to {args.base}",
            )
        return 0

    results: list[ModuleMutationResult] = []
    total_targets = len(targets)
    for idx, mod in enumerate(targets, start=1):
        if total_targets > 1:
            print(f"[{idx}/{total_targets}] mutating {mod} ...", flush=True)
        result = run_module_mutation(
            root,
            mod,
            manifest.tier1[mod],
            threshold,
            show_survivors=args.show_survivors,
            only_covered=args.only_covered,
            keep_scratch=args.keep_scratch,
        )
        results.append(result)
        stream = sys.stdout if result.passed else sys.stderr
        print(_format_result(result), file=stream, flush=True)
        if not result.passed and result.survived_keys:
            print(
                "  survivors: " + ", ".join(result.survived_keys),
                file=sys.stderr,
                flush=True,
            )
        if result.survivor_diffs:
            for key, diff in result.survivor_diffs:
                print(f"--- survivor diff: {key} ---", flush=True)
                print(diff, flush=True)

    passed_count = sum(1 for r in results if r.passed)
    all_passed = passed_count == len(results)
    if len(results) > 1:
        print(
            f"mutation_gate: {passed_count}/{len(results)} Tier 1 modules passed "
            f"(threshold >= {threshold:.2f}%)",
            flush=True,
        )
    if args.json_out is not None:
        _write_json_report(
            args.json_out,
            threshold=threshold,
            results=results,
            passed=all_passed,
        )
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
