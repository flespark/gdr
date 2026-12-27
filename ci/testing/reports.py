"""Structured test report persistence, evidence bundling, and status summaries."""

from __future__ import annotations

import json
import os
import re
import tarfile
import tempfile
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .cache import CACHE, DIRECTORIES, ROOT, host_id

_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_FUZZ_BUNDLE_ITEMS = (
    "telemetry.json",
    "campaign_report.json",
    "smoke_report.json",
    "init_slice_report.json",
    "switch_step_report.json",
    "corpus/summary.json",
    "findings",
)
_INTEGRATION_SCOPES = frozenset(
    {
        "integration",
        "bare-eh-frame",
        "rtthread",
        "freertos",
        "compat-gdb",
        "compat-gdb-latest",
    }
)


def _slug(raw: str) -> str:
    return _SLUG_RE.sub("-", raw.strip()).strip("-") or "run"


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def report_dir(scope: str, label: str = "") -> Path:
    """Create and return a dedicated report directory under ``ci/.cache/reports``."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    prefix = f"{stamp}-{_slug(label)}-" if label else f"{stamp}-"
    base = CACHE / "reports" / _slug(scope)
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=base))


def write_summary(
    scope: str,
    payload: dict[str, Any],
    *,
    run_dir: Path | None = None,
) -> Path:
    """Atomically write ``summary.json`` and update ``<scope>/latest.json``."""
    scope_slug = _slug(scope)
    target_dir = run_dir if run_dir is not None else report_dir(scope_slug)
    target_dir.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "version": 1,
        "scope": scope_slug,
        "host": host_id(),
        "timestamp": utc_now(),
        **payload,
    }
    encoded = json.dumps(record, indent=2, sort_keys=False) + "\n"
    summary_path = target_dir / "summary.json"
    _atomic_write(summary_path, encoded)
    latest_path = CACHE / "reports" / scope_slug / "latest.json"
    _atomic_write(latest_path, encoded)
    return summary_path


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _iter_bundle_entries(scope: str) -> list[tuple[Path, str]]:
    """Collect ``(disk_path, archive_relpath)`` pairs for *scope*."""
    entries: list[tuple[Path, str]] = []
    seen_arc: set[str] = set()

    def _add(path: Path, arcname: str) -> None:
        if not path.exists() or arcname in seen_arc:
            return
        seen_arc.add(arcname)
        entries.append((path, arcname))

    reports_root = CACHE / "reports"
    logs_root = CACHE / "logs"
    fuzz_root = CACHE / "fuzz"

    if scope == "all":
        if reports_root.is_dir():
            _add(reports_root, "reports")
        if logs_root.is_dir():
            _add(logs_root, "logs")
        for rel in _FUZZ_BUNDLE_ITEMS:
            _add(fuzz_root / rel, f"fuzz/{rel}")
        return entries

    if scope in {"fuzz", "fuzz-unwind"}:
        if (reports_root / "fuzz").is_dir():
            _add(reports_root / "fuzz", "reports/fuzz")
        for rel in _FUZZ_BUNDLE_ITEMS:
            _add(fuzz_root / rel, rel)
        return entries

    if scope in _INTEGRATION_SCOPES:
        for report_scope in (scope, "integration", "compat-gdb"):
            if report_scope == "compat-gdb" and scope not in {
                "compat-gdb",
                "compat-gdb-latest",
            }:
                continue
            cand = reports_root / report_scope
            if cand.is_dir():
                _add(cand, f"reports/{report_scope}")
        if logs_root.is_dir():
            _add(logs_root, "logs")
        return entries

    scope_dir = reports_root / _slug(scope)
    if scope_dir.is_dir():
        _add(scope_dir, f"reports/{_slug(scope)}")
    return entries


def bundle_scope(scope: str, output: Path) -> tuple[Path, list[str]]:
    """Archive available verification evidence for *scope* into a ``.tar.gz``."""
    destination = output if output.is_absolute() else (ROOT / output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    entries = _iter_bundle_entries(scope)
    included: list[str] = []

    with tempfile.TemporaryDirectory(prefix="gdr-bundle-") as tmp:
        manifest_path = Path(tmp) / "bundle_manifest.json"
        included.extend(arcname for _disk_path, arcname in entries)
        manifest = {
            "version": 1,
            "scope": scope,
            "host": host_id(),
            "timestamp": utc_now(),
            "items": included,
        }
        manifest_path.write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )

        tmp_archive = destination.with_suffix(
            destination.suffix + f".tmp-{os.getpid()}"
        )
        try:
            with tarfile.open(tmp_archive, "w:gz") as archive:
                archive.add(manifest_path, arcname="bundle_manifest.json")
                for disk_path, arcname in entries:
                    archive.add(disk_path, arcname=arcname)
            tmp_archive.replace(destination)
        finally:
            tmp_archive.unlink(missing_ok=True)

    return destination, included


def _load_json_safe(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _registered_tools() -> dict[str, str]:
    tools_root = CACHE / "tools" / host_id()
    found: dict[str, str] = {}
    if not tools_root.is_dir():
        return found
    for family in ("arm", "riscv", "python2"):
        candidate = tools_root / family
        if candidate.exists():
            found[family] = str(candidate.resolve())
    bin_dir = tools_root / "bin"
    if bin_dir.is_dir():
        for entry in sorted(bin_dir.iterdir()):
            if entry.exists():
                found[entry.name] = str(entry.resolve())
    return found


def _cached_fixture_keys() -> list[str]:
    fixtures_root = CACHE / "fixtures"
    if not fixtures_root.is_dir():
        return []
    keys: list[str] = []
    for manifest in sorted(fixtures_root.rglob("manifest.json")):
        rel = manifest.parent.relative_to(fixtures_root).as_posix()
        keys.append(rel)
    return keys


def collect_status() -> dict[str, Any]:
    """Inspect ``ci/.cache`` readiness and latest verification reports without writes."""
    exists = CACHE.exists()
    broken_link = CACHE.is_symlink() and not exists
    resolved = str(CACHE.resolve()) if exists else None
    present_dirs = (
        [name for name in DIRECTORIES if (CACHE / name).is_dir()] if exists else []
    )
    latest_reports: dict[str, dict[str, Any]] = {}
    reports_root = CACHE / "reports"
    if reports_root.is_dir():
        for latest in sorted(reports_root.glob("*/latest.json")):
            parsed = _load_json_safe(latest)
            if parsed is not None:
                latest_reports[latest.parent.name] = parsed

    fixtures = _cached_fixture_keys()
    return {
        "cache": {
            "path": str(CACHE),
            "exists": exists,
            "symlink": CACHE.is_symlink(),
            "broken_link": broken_link,
            "resolved": resolved,
            "directories": present_dirs,
        },
        "host": host_id(),
        "tools": _registered_tools(),
        "fixtures": {
            "count": len(fixtures),
            "lanes": fixtures,
        },
        "reports": latest_reports,
    }


def format_status_text(status: dict[str, Any]) -> str:
    """Render a concise human-readable summary of :func:`collect_status`."""
    cache_info = status["cache"]
    lines = [
        f"Cache: {cache_info['path']} "
        + (
            f"-> {cache_info['resolved']} (ready)"
            if cache_info["exists"]
            else "(broken symlink)"
            if cache_info["broken_link"]
            else "(uninitialized)"
        ),
        f"Host: {status['host']}",
        f"Registered tools: {len(status['tools'])}"
        + (" (" + ", ".join(sorted(status["tools"])) + ")" if status["tools"] else ""),
        f"Cached fixtures: {status['fixtures']['count']}",
    ]
    reports = status["reports"]
    if not reports:
        lines.append("Latest reports: none")
    else:
        lines.append("Latest reports:")
        for scope, info in sorted(reports.items()):
            state = "PASS" if info.get("passed") else "FAIL"
            ts = info.get("timestamp", "unknown")
            dur = info.get("duration_s")
            dur_str = f" ({dur:.1f}s)" if isinstance(dur, int | float) else ""
            detail = info.get("detail") or info.get("mode") or ""
            suffix = f" - {detail}" if detail else ""
            lines.append(f"  {scope}: {state} @ {ts}{dur_str}{suffix}")
    return "\n".join(lines)


def relative_if_inside(path: Path, base: Path = ROOT) -> str:
    """Return POSIX path relative to *base* when possible, else absolute POSIX."""
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def summarize_steps(steps: Iterable[tuple[str, bool, float]]) -> list[dict[str, Any]]:
    """Serialize ordered ``(name, passed, duration_s)`` step records."""
    return [
        {"name": name, "passed": passed, "duration_s": round(duration, 3)}
        for name, passed, duration in steps
    ]
