"""Run differential unwind fuzzing and deterministic RTOS fixture checks."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _path in (str(_REPO_ROOT / "src"), str(_REPO_ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from core.backtrace.unwind import UnwindMetadata  # noqa: E402
from core.elf import ElfImage  # noqa: E402
from tests.fuzz import slice_init, switch_step  # noqa: E402
from tests.fuzz.corpus.build import (  # noqa: E402
    BuiltArtifact,
    CorpusBuildError,
    CorpusCell,
    build_corpus,
    default_matrix,
    load_manifest,
)
from tests.fuzz.harness.runner import (  # noqa: E402
    DEFAULT_MAX_INSTRUCTIONS,
    ExecutionSnapshot,
    HarnessConfig,
    RunOutcome,
    SnapshotEvaluation,
    UnicornHarness,
    evaluate_snapshot,
)
from tests.fuzz.oracle import (  # noqa: E402
    OracleCellPolicy,
    OracleTelemetry,
    OracleVerdict,
    classify_evaluation,
)
from tests.fuzz.seeds.synthesize import (  # noqa: E402
    SynthesisConfig,
    synthesize_seeds,
)
from tests.fuzz.shadow_stack import ShadowFrame, StaticControlFlowTable  # noqa: E402
from tests.fuzz.triage import (  # noqa: E402
    FindingRecord,
    build_finding_record,
    load_finding,
    minimize_input,
    promote_to_pytest,
    rebuild_elf_from_finding,
    save_finding,
)

DEFAULT_CACHE_DIR = _REPO_ROOT / "ci" / ".cache" / "fuzz"


def _filter_cells(
    targets: Sequence[str] | None,
    cells: Sequence[str] | None,
) -> tuple[CorpusCell, ...]:
    selected = default_matrix()
    if targets:
        wanted_targets = set(targets)
        selected = tuple(c for c in selected if c.target in wanted_targets)
    if cells:
        wanted_cells = set(cells)
        selected = tuple(c for c in selected if c.cell_id in wanted_cells)
    if not selected:
        raise ValueError("no corpus cells match the requested target/cell filter")
    return selected


def _ensure_corpus(
    corpus_dir: Path,
    selected_cells: Sequence[CorpusCell],
    *,
    rebuild: bool = False,
) -> tuple[BuiltArtifact, ...]:
    manifest_path = corpus_dir / "manifest.json"
    wanted_ids = [cell.cell_id for cell in selected_cells]
    if not rebuild and manifest_path.is_file():
        try:
            existing = load_manifest(manifest_path)
            by_id = {item.cell_id: item for item in existing}
            if all(
                cid in by_id and (corpus_dir / by_id[cid].elf_relpath).is_file()
                for cid in wanted_ids
            ):
                return tuple(by_id[cid] for cid in wanted_ids)
        except (OSError, KeyError, TypeError, ValueError):
            pass
    published = build_corpus(corpus_dir, selected_cells)
    return load_manifest(published)


def _validate_corpus_artifacts(
    corpus_dir: Path,
    artifacts: Sequence[BuiltArtifact],
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for artifact in artifacts:
        elf_path = corpus_dir / artifact.elf_relpath
        elf = ElfImage.from_path(elf_path)
        if elf is None:
            raise CorpusBuildError(f"{artifact.cell_id}: ElfImage.from_path failed")
        metadata = UnwindMetadata.from_elf(elf)
        cfg = StaticControlFlowTable.from_elf(elf)
        entries.append(
            {
                "cell_id": artifact.cell_id,
                "target": artifact.target,
                "arch": artifact.arch,
                "sections": list(artifact.sections),
                "text_size": artifact.text_size,
                "cfg_sites": len(cfg.sites),
                "cfi_tables": len(metadata.cfi_tables),
                "has_ehabi": metadata.ehabi is not None,
            }
        )
    return {
        "version": 1,
        "cell_count": len(entries),
        "cells": entries,
    }


def _load_sample_pcs(sites_path: Path) -> frozenset[int]:
    if not sites_path.is_file():
        return frozenset()
    try:
        payload = json.loads(sites_path.read_text())
        return frozenset(int(item["pc"]) for item in payload.get("sites", ()))
    except (OSError, KeyError, TypeError, ValueError):
        return frozenset()


def _record_outcome_defects(
    *,
    artifact: BuiltArtifact,
    policy: OracleCellPolicy,
    harness: UnicornHarness,
    input_bytes: bytes,
    outcome: RunOutcome,
    telemetry: OracleTelemetry,
    findings_dir: Path,
    saved_findings: list[dict[str, str]],
) -> bool:
    found_defect = False
    for evaluation in outcome.evaluations:
        verdict = classify_evaluation(
            evaluation,
            policy,
            metadata=harness.metadata,
            cfg_table=getattr(harness, "cfg_table", None),
        )
        telemetry.record(verdict)
        if verdict.is_defect:
            found_defect = True
            record = build_finding_record(
                elf=harness.elf,
                evaluation=evaluation,
                verdict=verdict,
                policy=policy,
                opt_flags=artifact.cflags,
                input_bytes=input_bytes,
            )
            finding_path, created = save_finding(findings_dir, record)
            saved_findings.append(
                {
                    "finding_id": record.finding_id,
                    "cell_id": artifact.cell_id,
                    "bucket": verdict.bucket,
                    "path": str(finding_path),
                    "created": str(created),
                }
            )
    return found_defect


def _run_corpus_mode(args: argparse.Namespace) -> int:
    cache_dir: Path = args.cache_dir
    corpus_dir = cache_dir / "corpus"
    selected = _filter_cells(args.targets, args.cells)
    manifest_path = build_corpus(corpus_dir, selected)
    artifacts = load_manifest(manifest_path)
    summary = _validate_corpus_artifacts(corpus_dir, artifacts)
    summary_path = corpus_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(
        f"[fuzz-corpus] validated {summary['cell_count']} cells -> {summary_path}",
        flush=True,
    )
    return 0


def _cgroup_cpu_limit() -> int | None:
    v2 = Path("/sys/fs/cgroup/cpu.max")
    if v2.is_file():
        try:
            parts = v2.read_text().strip().split()
            if len(parts) == 2 and parts[0] != "max":
                quota, period = int(parts[0]), int(parts[1])
                if quota > 0 and period > 0:
                    return max(1, quota // period)
        except (OSError, ValueError):
            pass
    v1_quota = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
    v1_period = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    if v1_quota.is_file() and v1_period.is_file():
        try:
            quota = int(v1_quota.read_text().strip())
            period = int(v1_period.read_text().strip())
            if quota > 0 and period > 0:
                return max(1, quota // period)
        except (OSError, ValueError):
            pass
    return None


def _available_cpus() -> int:
    limits: list[int] = []
    get_affinity = getattr(os, "sched_getaffinity", None)
    if get_affinity is not None:
        try:
            aff = len(get_affinity(0))
            if aff > 0:
                limits.append(aff)
        except OSError:
            pass
    count = os.cpu_count()
    if count and count > 0:
        limits.append(count)
    cgroup_limit = _cgroup_cpu_limit()
    if cgroup_limit is not None:
        limits.append(cgroup_limit)
    return max(1, min(limits)) if limits else 1


def _parse_jobs(value: str | int) -> int:
    if isinstance(value, str) and value.strip().lower() == "auto":
        return _available_cpus()
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(
            f"invalid --jobs value {value!r}; expected 'auto' or an integer >= 1"
        ) from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("--jobs must be >= 1")
    return parsed


def _normalize_jobs(jobs: int | str) -> int:
    if isinstance(jobs, str) and jobs.strip().lower() == "auto":
        return _available_cpus()
    parsed = int(jobs)
    if parsed < 1:
        raise ValueError("--jobs must be >= 1")
    return parsed


def _merge_telemetry(target: OracleTelemetry, source: OracleTelemetry) -> None:
    target.total += source.total
    target.passes += source.passes
    target.defects += source.defects
    target.expected_fail_closed += source.expected_fail_closed
    for bucket, count in source.buckets.items():
        target.buckets[bucket] = target.buckets.get(bucket, 0) + count


def _run_smoke_cell(
    artifact: BuiltArtifact,
    *,
    corpus_dir: Path,
    seeds_root: Path,
    findings_dir: Path,
    use_angr: bool,
    max_instructions: int,
    sample_interval: int,
    max_snapshots: int,
    max_seeds: int,
) -> tuple[dict[str, Any], OracleTelemetry, list[dict[str, str]]]:
    elf_path = corpus_dir / artifact.elf_relpath
    synth = synthesize_seeds(
        elf_path,
        seeds_root / artifact.cell_id,
        cell_id=artifact.cell_id,
        config=SynthesisConfig(use_angr=use_angr),
    )
    sample_pcs = _load_sample_pcs(synth.sites_path)
    harness = UnicornHarness(
        elf_path,
        config=HarnessConfig(
            max_instructions=max_instructions,
            sample_interval=sample_interval,
            max_snapshots_per_run=max_snapshots,
            allow_frame_pointer=artifact.allow_frame_pointer,
            sample_pcs=sample_pcs,
        ),
    )
    policy = OracleCellPolicy.from_artifact(artifact)
    cell_tel = OracleTelemetry()
    cell_findings: list[dict[str, str]] = []
    emu_errors = 0

    for seed_path in synth.seed_paths[:max_seeds]:
        payload = seed_path.read_bytes()
        outcome = harness.run_once(payload)
        if outcome.emulation_error is not None:
            emu_errors += 1
        for evaluation in outcome.evaluations:
            verdict = classify_evaluation(
                evaluation,
                policy,
                metadata=harness.metadata,
                cfg_table=getattr(harness, "cfg_table", None),
            )
            cell_tel.record(verdict)
            if verdict.is_defect:
                record = build_finding_record(
                    elf=harness.elf,
                    evaluation=evaluation,
                    verdict=verdict,
                    policy=policy,
                    opt_flags=artifact.cflags,
                    input_bytes=payload,
                )
                finding_path, _created = save_finding(findings_dir, record)
                cell_findings.append(
                    {
                        "finding_id": record.finding_id,
                        "cell_id": artifact.cell_id,
                        "bucket": verdict.bucket,
                        "path": str(finding_path),
                    }
                )

    cell_report: dict[str, Any] = {
        "cell_id": artifact.cell_id,
        "seed_count": len(synth.seed_paths[:max_seeds]),
        "angr_used": synth.angr_used,
        "skipped_sites": synth.skipped_sites,
        "emulation_errors": emu_errors,
        "telemetry": asdict(cell_tel),
    }
    return cell_report, cell_tel, cell_findings


def _parse_fuzzer_stats(stats_path: Path) -> dict[str, int | float]:
    """Extract key numeric counters from an AFL++ ``fuzzer_stats`` file."""
    if not stats_path.is_file():
        return {}
    int_keys = {"execs_done", "corpus_count", "saved_crashes", "cycles_done"}
    float_keys = {"execs_per_sec"}
    parsed: dict[str, int | float] = {}
    try:
        for line in stats_path.read_text(errors="replace").splitlines():
            if ":" not in line:
                continue
            key, raw_val = line.split(":", 1)
            key = key.strip()
            val = raw_val.strip()
            if key in int_keys:
                parsed[key] = int(val)
            elif key in float_keys:
                parsed[key] = round(float(val), 2)
    except (OSError, ValueError):
        return {}
    return parsed


def _format_buckets(buckets: dict[str, int]) -> str:
    if not buckets:
        return "none"
    ordered = sorted(buckets.items(), key=lambda kv: (-kv[1], kv[0]))
    return ", ".join(f"{name}={count}" for name, count in ordered)


def _print_findings_summary(
    prefix: str, saved_findings: Sequence[dict[str, str]]
) -> None:
    seen: set[tuple[str, str]] = set()
    for item in saved_findings:
        key = (item.get("cell_id", ""), item.get("finding_id", ""))
        if key in seen:
            continue
        seen.add(key)
        path_str = item.get("path", "")
        print(
            f"{prefix} DEFECT cell={key[0]} id={key[1]} "
            f"bucket={item.get('bucket', '')} path={path_str}",
            flush=True,
        )
        finding_path = Path(path_str) if path_str else None
        if finding_path is not None and finding_path.is_file():
            try:
                rec = load_finding(finding_path)
            except (OSError, KeyError, TypeError, ValueError):
                continue
            expected = [hex(pc) for pc in rec.expected_callers]
            actual = [(hex(pc), method) for pc, method in rec.actual_frames]
            print(
                f"{prefix}   stop_pc={rec.stop_pc:#x} stop_reason={rec.stop_reason} "
                f"input_hex={rec.input_bytes.hex()} expected={expected} actual={actual}",
                flush=True,
            )


def _print_smoke_console_summary(
    *,
    cell_reports: Sequence[dict[str, Any]],
    telemetry: OracleTelemetry,
    saved_findings: Sequence[dict[str, str]],
    jobs: int,
    telemetry_path: Path,
) -> None:
    print(
        f"[fuzz-smoke] cells={len(cell_reports)} jobs={jobs} total={telemetry.total} "
        f"passes={telemetry.passes} fail_closed={telemetry.expected_fail_closed} "
        f"defects={telemetry.defects} -> {telemetry_path}",
        flush=True,
    )
    print(f"[fuzz-smoke] buckets: {_format_buckets(telemetry.buckets)}", flush=True)
    angr_cells = sum(1 for cell in cell_reports if cell.get("angr_used"))
    skipped_total = sum(int(cell.get("skipped_sites", 0)) for cell in cell_reports)
    emu_err_cells = [
        cell for cell in cell_reports if int(cell.get("emulation_errors", 0)) > 0
    ]
    print(
        f"[fuzz-smoke] angr_cells={angr_cells}/{len(cell_reports)} "
        f"skipped_sites={skipped_total} emu_error_cells={len(emu_err_cells)}",
        flush=True,
    )
    for cell in emu_err_cells:
        print(
            f"[fuzz-smoke]   emu_errors cell={cell['cell_id']} "
            f"count={cell['emulation_errors']}",
            flush=True,
        )
    if saved_findings:
        _print_findings_summary("[fuzz-smoke]", saved_findings)


def _print_campaign_console_summary(
    *,
    cell_reports: Sequence[dict[str, Any]],
    telemetry: OracleTelemetry,
    saved_findings: Sequence[dict[str, str]],
    failed_cells: int,
    jobs: int,
    report_path: Path,
) -> None:
    print(
        f"[fuzz-campaign] cells={len(cell_reports)} jobs={jobs} "
        f"failed_cells={failed_cells} crashes={len(saved_findings)} "
        f"defects={telemetry.defects} -> {report_path}",
        flush=True,
    )
    total_execs = sum(
        int(cell.get("afl_stats", {}).get("execs_done", 0)) for cell in cell_reports
    )
    total_corpus = sum(
        int(cell.get("afl_stats", {}).get("corpus_count", 0)) for cell in cell_reports
    )
    rates = [
        float(cell["afl_stats"]["execs_per_sec"])
        for cell in cell_reports
        if "execs_per_sec" in cell.get("afl_stats", {})
    ]
    avg_rate = round(sum(rates) / len(rates), 1) if rates else 0.0
    print(
        f"[fuzz-campaign] afl: total_execs={total_execs} "
        f"avg_execs_per_sec={avg_rate} corpus_total={total_corpus}",
        flush=True,
    )
    if telemetry.buckets:
        print(
            f"[fuzz-campaign] buckets: {_format_buckets(telemetry.buckets)}",
            flush=True,
        )
    for cell in cell_reports:
        stats = cell.get("afl_stats", {})
        cell_defects = int(cell.get("telemetry", {}).get("defects", 0))
        print(
            f"[fuzz-campaign]   {cell['cell_id']}: exit={cell['afl_exit']} "
            f"elapsed={cell['elapsed_s']}s execs={stats.get('execs_done', 0)} "
            f"rate={stats.get('execs_per_sec', 0)}/s "
            f"corpus={stats.get('corpus_count', 0)} "
            f"crashes={cell['crash_count']} defects={cell_defects}",
            flush=True,
        )
        if cell["afl_exit"] != 0 and cell.get("afl_error_tail"):
            print(
                f"[fuzz-campaign]   ERROR {cell['cell_id']}:\n{cell['afl_error_tail']}",
                flush=True,
            )
    if saved_findings:
        _print_findings_summary("[fuzz-campaign]", saved_findings)


def _run_smoke_mode(args: argparse.Namespace) -> int:
    jobs = _normalize_jobs(getattr(args, "jobs", 1))
    cache_dir: Path = args.cache_dir
    corpus_dir = cache_dir / "corpus"
    seeds_root = cache_dir / "seeds"
    findings_dir = cache_dir / "findings"
    selected = _filter_cells(args.targets, args.cells)
    artifacts = _ensure_corpus(corpus_dir, selected, rebuild=args.rebuild)
    _validate_corpus_artifacts(corpus_dir, artifacts)

    telemetry = OracleTelemetry()
    cell_reports: list[dict[str, Any]] = []
    saved_findings: list[dict[str, str]] = []
    cell_kwargs: dict[str, Any] = {
        "corpus_dir": corpus_dir,
        "seeds_root": seeds_root,
        "findings_dir": findings_dir,
        "use_angr": not args.no_angr,
        "max_instructions": args.max_instructions,
        "sample_interval": args.sample_interval,
        "max_snapshots": args.max_snapshots,
        "max_seeds": args.max_seeds,
    }

    if jobs > 1 and len(artifacts) > 1:
        max_workers = min(jobs, len(artifacts))
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=max_workers
        ) as executor:
            futures = [
                executor.submit(_run_smoke_cell, artifact, **cell_kwargs)
                for artifact in artifacts
            ]
            results = [future.result() for future in futures]
    else:
        results = [_run_smoke_cell(artifact, **cell_kwargs) for artifact in artifacts]

    for cell_report, cell_tel, cell_findings in results:
        cell_reports.append(cell_report)
        _merge_telemetry(telemetry, cell_tel)
        saved_findings.extend(cell_findings)

    telemetry_payload: dict[str, Any] = {
        "version": 1,
        "mode": "smoke",
        "jobs": jobs,
        "cell_count": len(artifacts),
        "summary": asdict(telemetry),
        "findings": saved_findings,
        "cells": cell_reports,
    }
    telemetry_path = cache_dir / "telemetry.json"
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)
    telemetry_path.write_text(json.dumps(telemetry_payload, indent=2) + "\n")
    _print_smoke_console_summary(
        cell_reports=cell_reports,
        telemetry=telemetry,
        saved_findings=saved_findings,
        jobs=jobs,
        telemetry_path=telemetry_path,
    )
    deterministic: dict[str, _CheckSummary] = {}
    if args.include_init_slice:
        deterministic["init_slice"] = _write_init_slice_report(args, targets=None)
    if args.include_switch_step:
        deterministic["switch_step"] = _write_switch_step_report(args, targets=None)
    if deterministic:
        smoke_report = {
            **telemetry_payload,
            **{name: asdict(summary) for name, summary in deterministic.items()},
        }
        (cache_dir / "smoke_report.json").write_text(
            json.dumps(smoke_report, indent=2) + "\n", encoding="utf-8"
        )
    return int(telemetry.defects != 0 or any(s.failed for s in deterministic.values()))


@dataclass(frozen=True)
class _CheckSummary:
    passed: int
    defects: int
    errors: int
    report: str

    @property
    def failed(self) -> bool:
        return bool(self.defects or self.errors)


def _write_check_report(
    path: Path,
    mode: str,
    payload: dict[str, object],
    *,
    passed: int,
    defects: int,
    errors: int,
) -> _CheckSummary:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"[fuzz-{mode}] {passed} passed, {defects} defects, {errors} errors -> {path}",
        flush=True,
    )
    return _CheckSummary(passed, defects, errors, str(path))


def _write_init_slice_report(
    args: argparse.Namespace, *, targets: Sequence[str] | None
) -> _CheckSummary:
    errors: list[str] = []
    try:
        selected = slice_init.select_init_slice_targets(
            args.cache_dir / "rtos_slices",
            args.fixtures_dir,
            source=args.source,
            rtos=args.rtos,
            targets=targets,
            rebuild=args.rebuild,
        )
        if not selected:
            raise ValueError("no initial-stack targets match the requested filters")
        report = slice_init.run_slice_init_suite(selected)
    except (OSError, RuntimeError, ValueError, KeyError, ImportError) as exc:
        errors.append(str(exc))
        report = slice_init.SliceSuiteReport(0, 0, 0, 0, ())
    return _write_check_report(
        args.cache_dir / "init_slice_report.json",
        "init-slice",
        {**report.to_dict(), "errors": errors},
        passed=report.passed,
        defects=report.defects,
        errors=len(errors),
    )


def _write_switch_step_report(
    args: argparse.Namespace, *, targets: Sequence[str] | None
) -> _CheckSummary:
    try:
        report = switch_step.run_switch_suite(
            args.fixtures_dir,
            rtos=args.rtos,
            targets=targets,
            elf=args.elf,
            scenario=args.scenario,
        )
        if not report.summaries and not report.errors:
            raise ValueError("no cached switch-step scenarios match the filters")
    except (OSError, RuntimeError, ValueError, KeyError, ImportError) as exc:
        report = switch_step.SwitchSuiteReport(
            (), ({"elf": "", "scenario": "", "error": str(exc)},)
        )
    return _write_check_report(
        args.cache_dir / "switch_step_report.json",
        "switch-step",
        report.to_dict(),
        passed=report.passed,
        defects=report.defects,
        errors=len(report.errors),
    )


def _run_init_slice_mode(args: argparse.Namespace) -> int:
    return int(_write_init_slice_report(args, targets=args.targets).failed)


def _run_switch_step_mode(args: argparse.Namespace) -> int:
    return int(_write_switch_step_report(args, targets=args.targets).failed)


def _run_afl_worker_mode(args: argparse.Namespace) -> int:
    cells = getattr(args, "cells", None) or []
    if not args.elf or len(cells) != 1 or not args.manifest:
        raise ValueError(
            "--mode afl-worker requires --elf, single --cell, and --manifest"
        )
    cell_id = cells[0]
    manifest_artifacts = {
        item.cell_id: item for item in load_manifest(Path(args.manifest))
    }
    artifact = manifest_artifacts[cell_id]
    policy = OracleCellPolicy.from_artifact(artifact)
    sample_pcs = _load_sample_pcs(args.sites) if args.sites else frozenset()
    harness = UnicornHarness(
        Path(args.elf),
        config=HarnessConfig(
            max_instructions=args.max_instructions,
            sample_interval=args.sample_interval,
            max_snapshots_per_run=args.max_snapshots,
            allow_frame_pointer=artifact.allow_frame_pointer,
            sample_pcs=sample_pcs,
        ),
    )
    findings_dir = Path(args.findings_dir)
    telemetry = OracleTelemetry()
    saved_findings: list[dict[str, str]] = []

    def _on_evaluation(input_bytes: bytes, outcome: RunOutcome) -> bool:
        return _record_outcome_defects(
            artifact=artifact,
            policy=policy,
            harness=harness,
            input_bytes=input_bytes,
            outcome=outcome,
            telemetry=telemetry,
            findings_dir=findings_dir,
            saved_findings=saved_findings,
        )

    harness.fuzz_afl(
        on_evaluation=_on_evaluation,
        input_file=args.input_file,
        persistent_iters=args.persistent_iters,
    )
    return 0


def _split_duration(total_seconds: int, count: int, jobs: int = 1) -> list[int]:
    if count <= 0:
        return []
    effective_jobs = max(1, min(jobs, count))
    batches = math.ceil(count / effective_jobs)
    base = max(1, total_seconds // batches)
    if effective_jobs == 1:
        rem = max(0, total_seconds - base * count) if total_seconds >= count else 0
        return [base + (1 if idx < rem else 0) for idx in range(count)]
    return [base] * count


def _synthesize_cell_seeds(
    artifact: BuiltArtifact,
    *,
    corpus_dir: Path,
    seeds_root: Path,
    use_angr: bool,
) -> tuple[str, Path, tuple[Path, ...]]:
    elf_path = corpus_dir / artifact.elf_relpath
    synth = synthesize_seeds(
        elf_path,
        seeds_root / artifact.cell_id,
        cell_id=artifact.cell_id,
        config=SynthesisConfig(use_angr=use_angr),
    )
    return artifact.cell_id, synth.sites_path, synth.seed_paths


def _run_campaign_cell(
    artifact: BuiltArtifact,
    budget_sec: int,
    *,
    sites_path: Path,
    seed_paths: Sequence[Path],
    corpus_dir: Path,
    campaign_root: Path,
    manifest_path: Path,
    findings_dir: Path,
    afl_fuzz: str,
    afl_tmin: str | None,
    env: dict[str, str],
    max_instructions: int,
    sample_interval: int,
    max_snapshots: int,
) -> tuple[dict[str, Any], OracleTelemetry, list[dict[str, str]], bool]:
    elf_path = corpus_dir / artifact.elf_relpath
    cell_work = campaign_root / artifact.cell_id
    in_dir = cell_work / "in"
    out_dir = cell_work / "out"
    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    default_out = out_dir / "default"
    if default_out.exists() and not (default_out / "queue").is_dir():
        shutil.rmtree(default_out)
    for existing_in in in_dir.glob("*"):
        if existing_in.is_file():
            existing_in.unlink()
    for seed_path in seed_paths:
        shutil.copy2(seed_path, in_dir / seed_path.name)

    worker_cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--mode",
        "afl-worker",
        "--elf",
        str(elf_path),
        "--cell",
        artifact.cell_id,
        "--manifest",
        str(manifest_path),
        "--sites",
        str(sites_path),
        "--findings-dir",
        str(findings_dir),
        "--max-instructions",
        str(max_instructions),
        "--sample-interval",
        str(sample_interval),
        "--max-snapshots",
        str(max_snapshots),
        "@@",
    ]
    afl_cmd = [
        afl_fuzz,
        "-U",
        "-i",
        str(in_dir),
        "-o",
        str(out_dir),
        "-V",
        str(budget_sec),
        "-t",
        "2000",
        "-m",
        "none",
        "--",
        *worker_cmd,
    ]
    started = time.monotonic()
    proc = subprocess.run(
        afl_cmd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = round(time.monotonic() - started, 3)
    failed = proc.returncode != 0

    crashes_dir = out_dir / "default" / "crashes"
    crash_files = (
        sorted(
            p for p in crashes_dir.iterdir() if p.is_file() and p.name != "README.txt"
        )
        if crashes_dir.is_dir()
        else []
    )

    policy = OracleCellPolicy.from_artifact(artifact)
    sample_pcs = _load_sample_pcs(sites_path)
    harness = UnicornHarness(
        elf_path,
        config=HarnessConfig(
            max_instructions=max_instructions,
            sample_interval=sample_interval,
            max_snapshots_per_run=max_snapshots,
            allow_frame_pointer=artifact.allow_frame_pointer,
            sample_pcs=sample_pcs,
        ),
    )
    cell_tel = OracleTelemetry()
    cell_findings: list[dict[str, str]] = []

    def _reproduces(
        candidate: bytes,
        *,
        _harness: UnicornHarness = harness,
        _policy: OracleCellPolicy = policy,
    ) -> bool:
        run = _harness.run_once(candidate)
        return any(
            classify_evaluation(
                ev,
                _policy,
                metadata=_harness.metadata,
                cfg_table=getattr(_harness, "cfg_table", None),
            ).is_defect
            for ev in run.evaluations
        )

    for crash_file in crash_files:
        raw_crash = crash_file.read_bytes()
        minimized = minimize_input(
            raw_crash,
            _reproduces,
            afl_tmin_bin=Path(afl_tmin) if afl_tmin else None,
            work_dir=cell_work / "tmin",
        )
        outcome = harness.run_once(minimized)
        _record_outcome_defects(
            artifact=artifact,
            policy=policy,
            harness=harness,
            input_bytes=minimized,
            outcome=outcome,
            telemetry=cell_tel,
            findings_dir=findings_dir,
            saved_findings=cell_findings,
        )

    afl_stats = _parse_fuzzer_stats(out_dir / "default" / "fuzzer_stats")
    cell_report: dict[str, Any] = {
        "cell_id": artifact.cell_id,
        "duration_budget_s": budget_sec,
        "elapsed_s": elapsed,
        "afl_exit": proc.returncode,
        "crash_count": len(crash_files),
        "afl_stats": afl_stats,
        "telemetry": asdict(cell_tel),
    }
    if proc.returncode != 0:
        diag = (proc.stderr or proc.stdout or "").strip()
        cell_report["afl_error_tail"] = diag[-1000:] if diag else ""
    return cell_report, cell_tel, cell_findings, failed


def _run_campaign_mode(args: argparse.Namespace) -> int:
    jobs = _normalize_jobs(getattr(args, "jobs", 1))
    afl_fuzz = shutil.which("afl-fuzz")
    if afl_fuzz is None:
        raise RuntimeError(
            "afl-fuzz not found in PATH; run inside ci/containers/Dockerfile.fuzz"
        )
    afl_tmin = shutil.which("afl-tmin")

    cache_dir: Path = args.cache_dir
    corpus_dir = cache_dir / "corpus"
    seeds_root = cache_dir / "seeds"
    findings_dir = cache_dir / "findings"
    campaign_root = cache_dir / "campaign"
    manifest_path = corpus_dir / "manifest.json"

    selected = _filter_cells(args.targets, args.cells)
    artifacts = _ensure_corpus(corpus_dir, selected, rebuild=args.rebuild)
    _validate_corpus_artifacts(corpus_dir, artifacts)

    budgets = _split_duration(args.duration, len(artifacts), jobs=jobs)
    use_angr = not args.no_angr

    if jobs > 1 and len(artifacts) > 1 and use_angr:
        max_workers = min(jobs, len(artifacts))
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=max_workers
        ) as executor:
            seed_futures = [
                executor.submit(
                    _synthesize_cell_seeds,
                    artifact,
                    corpus_dir=corpus_dir,
                    seeds_root=seeds_root,
                    use_angr=use_angr,
                )
                for artifact in artifacts
            ]
            seed_results = [future.result() for future in seed_futures]
    else:
        seed_results = [
            _synthesize_cell_seeds(
                artifact,
                corpus_dir=corpus_dir,
                seeds_root=seeds_root,
                use_angr=use_angr,
            )
            for artifact in artifacts
        ]

    env = dict(os.environ)
    env["AFL_SKIP_CPUFREQ"] = "1"
    env["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"] = "1"
    env["AFL_NO_UI"] = "1"
    env["AFL_NO_AFFINITY"] = "1"
    env["AFL_AUTORESUME"] = "1"
    env["AFL_FORKSRV_INIT_TMOUT"] = "30000"

    campaign_kwargs: dict[str, Any] = {
        "corpus_dir": corpus_dir,
        "campaign_root": campaign_root,
        "manifest_path": manifest_path,
        "findings_dir": findings_dir,
        "afl_fuzz": afl_fuzz,
        "afl_tmin": afl_tmin,
        "env": env,
        "max_instructions": args.max_instructions,
        "sample_interval": args.sample_interval,
        "max_snapshots": args.max_snapshots,
    }

    if jobs > 1 and len(artifacts) > 1:
        max_workers = min(jobs, len(artifacts))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [
                executor.submit(
                    _run_campaign_cell,
                    artifact,
                    budget_sec,
                    sites_path=sites_path,
                    seed_paths=seed_paths,
                    **campaign_kwargs,
                )
                for artifact, budget_sec, (_cid, sites_path, seed_paths) in zip(
                    artifacts, budgets, seed_results, strict=True
                )
            ]
            cell_outcomes = [future.result() for future in futures]
    else:
        cell_outcomes = [
            _run_campaign_cell(
                artifact,
                budget_sec,
                sites_path=sites_path,
                seed_paths=seed_paths,
                **campaign_kwargs,
            )
            for artifact, budget_sec, (_cid, sites_path, seed_paths) in zip(
                artifacts, budgets, seed_results, strict=True
            )
        ]

    telemetry = OracleTelemetry()
    saved_findings: list[dict[str, str]] = []
    cell_reports: list[dict[str, Any]] = []
    failed_cells = 0
    for cell_report, cell_tel, cell_findings, failed in cell_outcomes:
        cell_reports.append(cell_report)
        _merge_telemetry(telemetry, cell_tel)
        saved_findings.extend(cell_findings)
        if failed:
            failed_cells += 1

    report_payload: dict[str, Any] = {
        "version": 1,
        "mode": "campaign",
        "jobs": jobs,
        "duration_s": args.duration,
        "cell_count": len(artifacts),
        "failed_cells": failed_cells,
        "summary": asdict(telemetry),
        "findings": saved_findings,
        "cells": cell_reports,
    }
    report_path = cache_dir / "campaign_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report_payload, indent=2) + "\n")
    _print_campaign_console_summary(
        cell_reports=cell_reports,
        telemetry=telemetry,
        saved_findings=saved_findings,
        failed_cells=failed_cells,
        jobs=jobs,
        report_path=report_path,
    )
    return 0 if (telemetry.defects == 0 and failed_cells == 0) else 1


def _policy_for_finding(record: FindingRecord) -> OracleCellPolicy:
    matrix_by_id = {cell.cell_id: cell for cell in default_matrix()}
    cell = matrix_by_id.get(record.cell_id)
    if cell is not None:
        return OracleCellPolicy(
            cell_id=cell.cell_id,
            target=cell.target,
            arch=cell.arch,
            strip_mode=cell.strip_mode,
            exidx_merge=cell.exidx_merge,
            expects_unwind_tables=cell.expects_unwind_tables,
            expects_vfp=cell.expects_vfp,
            expects_save_restore=cell.expects_save_restore,
            allow_frame_pointer=record.allow_frame_pointer,
        )
    return OracleCellPolicy(
        cell_id=record.cell_id,
        target=record.target,
        arch=record.arch,
        allow_frame_pointer=record.allow_frame_pointer,
    )


def _replay_finding_record(
    record: FindingRecord,
) -> tuple[SnapshotEvaluation, OracleVerdict]:
    elf = rebuild_elf_from_finding(record)
    metadata = UnwindMetadata.from_elf(elf)
    policy = _policy_for_finding(record)
    pad_before = record.stack_slice_base - record.stack_low
    pad_after = record.stack_high - (
        record.stack_slice_base + len(record.stack_slice_bytes)
    )
    full_stack = (
        (b"\xa5" * max(0, pad_before))
        + record.stack_slice_bytes
        + (b"\xa5" * max(0, pad_after))
    )
    snapshot = ExecutionSnapshot(
        stop_pc=record.stop_pc,
        sp=record.sp,
        regs=dict(record.regs),
        stack_low=record.stack_low,
        stack_high=record.stack_high,
        stack_bytes=full_stack,
        root_sentinel_pc=record.root_sentinel_pc,
        shadow_frames=(
            ShadowFrame(
                call_pc=0,
                return_pc=record.root_sentinel_pc,
                callee_pc=record.stop_pc,
                link_reg=14 if record.arch == "arm" else 1,
            ),
        ),
        expected_callers=record.expected_callers,
        instruction_count=0,
    )
    evaluation = evaluate_snapshot(
        snapshot,
        metadata,
        allow_frame_pointer=record.allow_frame_pointer,
    )
    verdict = classify_evaluation(evaluation, policy, metadata=metadata)
    return evaluation, verdict


def _run_replay_mode(args: argparse.Namespace) -> int:
    if args.finding is None:
        raise ValueError("--mode replay requires --finding <path>")
    record = load_finding(args.finding)
    evaluation, verdict = _replay_finding_record(record)
    if args.promote is not None:
        promoted = promote_to_pytest(record, args.promote)
        print(f"[fuzz-replay] promoted pytest regression -> {promoted}", flush=True)
    res = evaluation.result
    status = (
        f"complete={res.complete} stop_reason={res.stop_reason}"
        if res is not None
        else f"exception={evaluation.exception!r}"
    )
    print(
        f"[fuzz-replay] finding={record.finding_id} cell={record.cell_id} "
        f"classification={verdict.classification} bucket={verdict.bucket} ({status})",
        flush=True,
    )
    return 1 if verdict.is_defect else 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for ``tests/fuzz/run.py``."""
    parser = argparse.ArgumentParser(
        description="GDR differential unwind fuzzing runner"
    )
    parser.add_argument(
        "--mode",
        choices=(
            "corpus",
            "smoke",
            "campaign",
            "replay",
            "afl-worker",
            "init-slice",
            "switch-step",
        ),
        required=True,
        help="Execution mode",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=DEFAULT_CACHE_DIR,
        help="Root fuzz cache directory (default: ci/.cache/fuzz)",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        help="Target name filter for the selected mode (repeatable)",
    )
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=slice_init.DEFAULT_FIXTURES_DIR,
        help="Cached RTOS fixture directory for init-slice and switch-step",
    )
    parser.add_argument(
        "--rtos",
        choices=("rtthread", "freertos"),
        help="RTOS filter for init-slice and switch-step",
    )
    parser.add_argument(
        "--source",
        choices=("all", "slices", "fixtures"),
        default="all",
        help="ELF source for init-slice (default: all)",
    )
    parser.add_argument("--scenario", help="Scenario name filter for switch-step")
    parser.add_argument(
        "--include-init-slice",
        action="store_true",
        help="Include init-slice in smoke using its RTOS and source filters",
    )
    parser.add_argument(
        "--include-switch-step",
        action="store_true",
        help="Include switch-step in smoke using its RTOS, ELF, and scenario filters",
    )
    parser.add_argument(
        "--cell",
        action="append",
        dest="cells",
        help="Optional cell_id filter (repeatable)",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Recompile the selected mode's corpus or initializer slices",
    )
    parser.add_argument(
        "--no-angr",
        action="store_true",
        help="Skip angr synthesis and use static sites plus fallback seeds",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=60,
        help="Total wall-clock campaign duration in seconds across selected cells",
    )
    parser.add_argument(
        "--jobs",
        type=_parse_jobs,
        default="auto",
        help="Concurrent workers for smoke/campaign modes ('auto' uses available CPU cores)",
    )
    parser.add_argument(
        "--max-instructions",
        type=int,
        default=DEFAULT_MAX_INSTRUCTIONS,
        help="Per-execution Unicorn instruction ceiling",
    )
    parser.add_argument(
        "--sample-interval",
        type=int,
        default=25,
        help="Instruction sampling interval for snapshot evaluation",
    )
    parser.add_argument(
        "--max-snapshots",
        type=int,
        default=16,
        help="Maximum evaluated snapshots per input execution",
    )
    parser.add_argument(
        "--max-seeds",
        type=int,
        default=32,
        help="Maximum seeds per cell executed in smoke mode",
    )
    parser.add_argument(
        "--finding",
        type=Path,
        default=None,
        help="Finding JSON path for --mode replay",
    )
    parser.add_argument(
        "--promote",
        type=Path,
        default=None,
        help="Optional pytest output path when replaying a finding",
    )
    parser.add_argument(
        "--elf",
        type=Path,
        default=None,
        help="Corpus ELF for afl-worker or fixture ELF filter for switch-step",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Corpus manifest JSON path for --mode afl-worker",
    )
    parser.add_argument(
        "--sites",
        type=Path,
        default=None,
        help="Optional sites.json path for --mode afl-worker",
    )
    parser.add_argument(
        "--findings-dir",
        type=Path,
        default=DEFAULT_CACHE_DIR / "findings",
        help="Findings output directory for --mode afl-worker",
    )
    parser.add_argument(
        "--persistent-iters",
        type=int,
        default=1000,
        help="Persistent forkserver iteration count for --mode afl-worker",
    )
    parser.add_argument(
        "input_file",
        nargs="?",
        default="@@",
        help="Input file path passed by afl-fuzz in --mode afl-worker",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``tests/fuzz/run.py``."""
    args = build_parser().parse_args(argv)
    try:
        if args.mode == "corpus":
            return _run_corpus_mode(args)
        if args.mode == "smoke":
            return _run_smoke_mode(args)
        if args.mode == "campaign":
            return _run_campaign_mode(args)
        if args.mode == "afl-worker":
            return _run_afl_worker_mode(args)
        if args.mode == "replay":
            return _run_replay_mode(args)
        if args.mode == "init-slice":
            return _run_init_slice_mode(args)
        if args.mode == "switch-step":
            return _run_switch_step_mode(args)
    except (CorpusBuildError, OSError, RuntimeError, ValueError, KeyError) as exc:
        print(f"[fuzz-run] error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
