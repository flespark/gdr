"""Host-only unit tests for tests/fuzz/run.py (zero angr/unicornafl required)."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from core.backtrace.unwind import UnwindFrame, UnwindMetadata, UnwindResult
from core.elf import ARM_CONVENTION, ElfImage
from tests.fuzz import run as fuzz_run
from tests.fuzz import slice_init, switch_step
from tests.fuzz.corpus.build import BuiltArtifact, CorpusBuildError
from tests.fuzz.harness.runner import (
    ExecutionSnapshot,
    RunOutcome,
    SnapshotEvaluation,
    StackReaderStats,
)
from tests.fuzz.oracle import OracleCellPolicy, classify_evaluation
from tests.fuzz.shadow_stack import ShadowFrame
from tests.fuzz.triage import build_finding_record, save_finding
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_ARM_EXIDX,
    SHT_ATTRIBUTES,
    SHT_PROGBITS,
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)


def _sample_thumb_elf(tmp_path: Path) -> tuple[Path, ElfImage, int]:
    base = 0x08000000
    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M")))
    exidx = struct.pack(
        "<II II",
        (base - (base + 0x100)) & 0x7FFFFFFF,
        0x00000001,
        (base + 4 - (base + 0x108)) & 0x7FFFFFFF,
        0x80A8B0B0,
    )
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", base, b"\x00\xbf" * 8, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
            SectionSpec(
                ".ARM.exidx", base + 0x100, exidx, SHT_ARM_EXIDX, SHF_ALLOC | 0x80
            ),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base, 4, 2, thumb=True),
            SymbolSpec("fuzz_entry", base + 4, 12, 2, thumb=True),
            SymbolSpec("__stack_low", 0x20000000, 0, 2),
            SymbolSpec("__stack_high", 0x20000100, 0, 2),
        ),
    )
    tmp_path.mkdir(parents=True, exist_ok=True)
    elf_path = tmp_path / "armv7m_sample.elf"
    elf_path.write_bytes(elf_bytes)
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    return elf_path, elf, base


def _sample_snapshot(base: int) -> ExecutionSnapshot:
    stack_low, stack_high = 0x20000000, 0x20000100
    sp = stack_high - 8
    stack = bytearray(b"\xa5" * 256)
    struct.pack_into("<II", stack, sp - stack_low, 0x1234, base | 1)
    regs = {r: 0 for r, _ in ARM_CONVENTION.live_registers}
    regs[13] = sp
    regs[14] = base | 1
    regs[15] = base + 8
    return ExecutionSnapshot(
        stop_pc=base + 8,
        sp=sp,
        regs=regs,
        stack_low=stack_low,
        stack_high=stack_high,
        stack_bytes=bytes(stack),
        root_sentinel_pc=base,
        shadow_frames=(ShadowFrame(0, base, base + 4, 14),),
        expected_callers=(base,),
        instruction_count=5,
    )


def test_cli_parser_modes_and_filter_errors():
    args = fuzz_run.build_parser().parse_args(
        ["--mode", "campaign", "--duration", "45", "--target", "armv7m-thumb2"]
    )
    assert args.mode == "campaign"
    assert args.duration == 45
    assert args.targets == ["armv7m-thumb2"]

    with pytest.raises(ValueError, match="no corpus cells match"):
        fuzz_run._filter_cells(["unknown-target"], None)


@pytest.mark.parametrize(
    "source,rebuild,outcome",
    [
        ("fixtures", True, "pass"),
        ("slices", False, "pass"),
        ("slices", True, "defect"),
        ("all", False, "error"),
    ],
)
def test_init_slice_mode_selects_targets_and_persists_report(
    monkeypatch, tmp_path, capsys, source, rebuild, outcome
):
    cache = tmp_path / "cache"
    fixtures = tmp_path / "fixtures"
    elf, _, _ = _sample_thumb_elf(tmp_path)
    for relative in (
        "rtthread/microbit/4.0.5/rtthread.elf",
        "rtthread/mps2-an385/4.0.5/rtthread.elf",
        "freertos/microbit/11.3.1/full/freertos.elf",
    ):
        path = fixtures / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(elf.read_bytes())
    (fixture,) = (
        t
        for t in slice_init.discover_fixture_targets(fixtures)
        if t.rtos == "rtthread" and t.target == "microbit"
    )
    generated = replace(
        fixture,
        target_id="rtthread-microbit-test",
        source_kind="slice",
        elf_path=elf,
        opt_flag="-O2",
        version=None,
    )
    manifest = cache / "rtos_slices" / "manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.touch()
    build = Mock(return_value=manifest)
    manifest_targets = Mock(return_value=(generated,))
    monkeypatch.setattr(slice_init, "build_rtos_slices", build)
    monkeypatch.setattr(slice_init, "targets_from_slice_manifest", manifest_targets)
    report = slice_init.SliceSuiteReport(
        1,
        int(outcome == "pass"),
        int(outcome == "defect"),
        0,
        (
            slice_init.SliceCheckResult(
                fixture.target_id if source == "fixtures" else generated.target_id,
                0,
                "defect" if outcome == "defect" else "pass",
                "initializer",
                "detail",
            ),
        ),
    )
    execute = Mock(
        return_value=report,
        side_effect=RuntimeError("initializer unavailable")
        if outcome == "error"
        else None,
    )
    monkeypatch.setattr(slice_init, "run_slice_init_suite", execute)
    status = fuzz_run.main(
        [
            "--mode",
            "init-slice",
            "--cache-dir",
            str(cache),
            "--fixtures-dir",
            str(fixtures),
            "--rtos",
            "rtthread",
            "--target",
            "microbit",
            "--target",
            "other-board",
            "--source",
            source,
            *(["--rebuild"] if rebuild else []),
        ]
    )
    assert status == int(outcome != "pass")
    if source == "fixtures":
        execute.assert_called_once_with((fixture,))
        manifest_targets.assert_not_called()
    else:
        manifest_targets.assert_called_once_with(manifest)
        execute.assert_called_once_with(
            (generated, fixture) if source == "all" else (generated,)
        )
    if source == "slices" and rebuild:
        build.assert_called_once_with(manifest.parent)
    else:
        build.assert_not_called()
    path = cache / "init_slice_report.json"
    saved = json.loads(path.read_text())
    assert saved["errors"] == (
        ["initializer unavailable"] if outcome == "error" else []
    )
    assert (saved["passed"], saved["defects"]) == (
        int(outcome == "pass"),
        int(outcome == "defect"),
    )
    assert str(path) in capsys.readouterr().out


def _switch_report(outcome: str) -> switch_step.SwitchSuiteReport:
    if outcome == "empty":
        return switch_step.SwitchSuiteReport((), ())
    if outcome == "error":
        return switch_step.SwitchSuiteReport(
            (),
            ({"elf": "fixture.elf", "scenario": "pendsv", "error": "resume failed"},),
        )
    defects = ()
    if outcome == "defect":
        defects = (
            switch_step.SwitchDefect(
                target="fixture/freertos/microbit/test/full",
                elf="fixture.elf",
                scenario="pendsv",
                invariant="classification",
                symbol="PendSV_Handler",
                pc=0x1000,
                instruction="nop",
                stage=None,
                seed_reason="scheduler-stage-unclassified",
                owner=None,
                task=None,
                gprs={},
                sysregs={},
                globals={},
                task_tops=None,
                expected_stack=(),
                actual_stack=(),
                stop_reason="",
            ),
        )
    check = switch_step.SwitchCheckResult(2, 2, 0, {}, {}, 1, defects)
    return switch_step.SwitchSuiteReport((({"scenario": "pendsv"}, check),), ())


@pytest.mark.parametrize("outcome", ["pass", "defect", "error", "empty"])
def test_switch_step_mode_persists_report_and_uses_filters(
    monkeypatch, tmp_path, capsys, outcome
):
    cache = tmp_path / "cache"
    fixtures = tmp_path / "fixtures"
    elf = fixtures / "fixture.elf"
    run = Mock(return_value=_switch_report(outcome))
    monkeypatch.setattr(switch_step, "run_switch_suite", run)
    status = fuzz_run.main(
        [
            "--mode",
            "switch-step",
            "--cache-dir",
            str(cache),
            "--fixtures-dir",
            str(fixtures),
            "--rtos",
            "freertos",
            "--target",
            "microbit",
            "--elf",
            str(elf),
            "--scenario",
            "pendsv",
        ]
    )
    run.assert_called_once_with(
        fixtures, rtos="freertos", targets=["microbit"], elf=elf, scenario="pendsv"
    )
    assert status == int(outcome != "pass")
    report = cache / "switch_step_report.json"
    saved = json.loads(report.read_text())
    assert saved["failed"] == int(outcome != "pass")
    assert saved["defects"] == int(outcome == "defect")
    assert saved["emulation_errors"] == int(outcome in ("error", "empty"))
    assert saved["passed"] == int(outcome == "pass")
    if outcome == "defect":
        assert saved["traces"][0]["defects"][0]["pc"] == 0x1000
    if outcome == "empty":
        assert "no cached switch-step scenarios" in saved["errors"][0]["error"]
    assert str(report) in capsys.readouterr().out


@pytest.mark.parametrize(
    "flags,slice_status,switch_status,expected",
    [
        ((), "pass", "pass", 0),
        (("--include-init-slice",), "defect", "pass", 1),
        (("--include-switch-step",), "pass", "error", 1),
        (("--include-init-slice", "--include-switch-step"), "pass", "pass", 0),
        (("--include-init-slice", "--include-switch-step"), "error", "defect", 1),
    ],
)
def test_smoke_folds_only_opted_in_checks_into_report(
    monkeypatch, tmp_path, flags, slice_status, switch_status, expected
):
    cache = tmp_path / "cache"
    fixtures = tmp_path / "fixtures"
    monkeypatch.setattr(
        fuzz_run, "_ensure_corpus", lambda *_a, **_kw: (Mock(spec=BuiltArtifact),)
    )
    monkeypatch.setattr(fuzz_run, "_validate_corpus_artifacts", lambda *_: None)
    monkeypatch.setattr(
        fuzz_run,
        "_run_smoke_cell",
        lambda *_a, **_kw: (
            {"cell_id": "sample"},
            fuzz_run.OracleTelemetry(total=1, passes=1),
            [],
        ),
    )
    select = Mock(return_value=(object(),))
    run_slice = Mock(
        return_value=slice_init.SliceSuiteReport(
            1, int(slice_status == "pass"), int(slice_status == "defect"), 0, ()
        ),
        side_effect=RuntimeError("slices unavailable")
        if slice_status == "error"
        else None,
    )
    run_switch = Mock(return_value=_switch_report(switch_status))
    monkeypatch.setattr(slice_init, "select_init_slice_targets", select)
    monkeypatch.setattr(slice_init, "run_slice_init_suite", run_slice)
    monkeypatch.setattr(switch_step, "run_switch_suite", run_switch)

    assert (
        fuzz_run.main(
            [
                "--mode",
                "smoke",
                "--cache-dir",
                str(cache),
                "--fixtures-dir",
                str(fixtures),
                "--target",
                "armv7m-thumb2",
                "--rtos",
                "freertos",
                "--source",
                "fixtures",
                "--scenario",
                "pendsv",
                "--jobs",
                "1",
                *flags,
            ]
        )
        == expected
    )
    telemetry = json.loads((cache / "telemetry.json").read_text())
    assert telemetry["summary"]["passes"] == 1
    assert telemetry["cells"] == [{"cell_id": "sample"}]
    path = cache / "smoke_report.json"
    if flags:
        combined = json.loads(path.read_text())
        assert {key: combined[key] for key in telemetry} == telemetry
    else:
        assert not path.exists()
        combined = {}
    if "--include-init-slice" in flags:
        select.assert_called_once_with(
            cache / "rtos_slices",
            fixtures,
            source="fixtures",
            rtos="freertos",
            targets=None,
            rebuild=False,
        )
        assert combined["init_slice"] == {
            "passed": int(slice_status == "pass"),
            "defects": int(slice_status == "defect"),
            "errors": int(slice_status == "error"),
            "report": str(cache / "init_slice_report.json"),
        }
        assert (cache / "init_slice_report.json").is_file()
    else:
        select.assert_not_called()
        run_slice.assert_not_called()
        assert "init_slice" not in combined
    if "--include-switch-step" in flags:
        run_switch.assert_called_once_with(
            fixtures, rtos="freertos", targets=None, elf=None, scenario="pendsv"
        )
        assert combined["switch_step"] == {
            "passed": int(switch_status == "pass"),
            "defects": int(switch_status == "defect"),
            "errors": int(switch_status == "error"),
            "report": str(cache / "switch_step_report.json"),
        }
        assert (cache / "switch_step_report.json").is_file()
    else:
        run_switch.assert_not_called()
        assert "switch_step" not in combined


def test_corpus_mode_validates_elfs_and_writes_summary(monkeypatch, tmp_path):
    cache_dir = tmp_path / "fuzz-cache"
    corpus_dir = cache_dir / "corpus"
    _elf_path, _elf, base = _sample_thumb_elf(corpus_dir / "armv7m-thumb2")

    artifact = BuiltArtifact(
        cell_id="armv7m-thumb2-Os-shrinkwrap",
        target="armv7m-thumb2",
        arch="arm",
        elf_relpath="armv7m-thumb2/armv7m_sample.elf",
        sha256="deadbeef",
        compiler_version="gcc-test",
        cflags=("-Os", "-funwind-tables"),
        ldflags=("-nostdlib",),
        strip_mode="full",
        exidx_merge=True,
        sections=(".ARM.exidx",),
        text_size=16,
        entry_pc=base + 4,
        root_sentinel_pc=base,
        stack_low=0x20000000,
        stack_high=0x20000100,
        expects_unwind_tables=True,
        expects_vfp=False,
        expects_save_restore=False,
        allow_frame_pointer=True,
    )
    manifest_path = corpus_dir / "manifest.json"

    def _fake_build(out_dir: Path, cells):
        assert out_dir == corpus_dir
        assert len(cells) >= 1
        manifest_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "artifacts": [
                        {
                            "cell_id": artifact.cell_id,
                            "target": artifact.target,
                            "arch": artifact.arch,
                            "elf_relpath": artifact.elf_relpath,
                            "sha256": artifact.sha256,
                            "compiler_version": artifact.compiler_version,
                            "cflags": list(artifact.cflags),
                            "ldflags": list(artifact.ldflags),
                            "strip_mode": artifact.strip_mode,
                            "exidx_merge": artifact.exidx_merge,
                            "sections": list(artifact.sections),
                            "text_size": artifact.text_size,
                            "entry_pc": artifact.entry_pc,
                            "root_sentinel_pc": artifact.root_sentinel_pc,
                            "stack_low": artifact.stack_low,
                            "stack_high": artifact.stack_high,
                            "expects_unwind_tables": artifact.expects_unwind_tables,
                            "expects_vfp": artifact.expects_vfp,
                            "expects_save_restore": artifact.expects_save_restore,
                            "allow_frame_pointer": artifact.allow_frame_pointer,
                        }
                    ],
                }
            )
        )
        return manifest_path

    monkeypatch.setattr(fuzz_run, "build_corpus", _fake_build)
    rc = fuzz_run.main(
        [
            "--mode",
            "corpus",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
        ]
    )
    assert rc == 0
    summary = json.loads((corpus_dir / "summary.json").read_text())
    assert summary["cell_count"] == 1
    assert summary["cells"][0]["has_ehabi"] is True
    assert summary["cells"][0]["cell_id"] == "armv7m-thumb2-Os-shrinkwrap"

    monkeypatch.setattr(
        fuzz_run, "build_corpus", Mock(side_effect=CorpusBuildError("compiler boom"))
    )
    assert (
        fuzz_run.main(
            [
                "--mode",
                "corpus",
                "--cache-dir",
                str(cache_dir),
                "--cell",
                "armv7m-thumb2-Os-shrinkwrap",
            ]
        )
        == 1
    )


def test_replay_mode_distinguishes_defect_from_clean_fix_and_promotes(tmp_path):
    _elf_path, elf, base = _sample_thumb_elf(tmp_path)
    metadata = UnwindMetadata.from_elf(elf)
    snap = _sample_snapshot(base)
    policy = OracleCellPolicy("armv7m-thumb2-Os-shrinkwrap", "armv7m-thumb2", "arm")

    clean_eval = fuzz_run.evaluate_snapshot(snap, metadata)
    clean_verdict = classify_evaluation(clean_eval, policy, metadata=metadata)
    assert not clean_verdict.is_defect
    clean_rec = build_finding_record(
        elf=elf,
        evaluation=clean_eval,
        verdict=clean_verdict,
        policy=policy,
        opt_flags=("-Os",),
        input_bytes=b"\x01\x02",
    )
    clean_path, _ = save_finding(tmp_path / "clean_findings", clean_rec)
    promoted_path = tmp_path / "test_promoted_replay.py"
    assert (
        fuzz_run.main(
            [
                "--mode",
                "replay",
                "--finding",
                str(clean_path),
                "--promote",
                str(promoted_path),
            ]
        )
        == 0
    )
    assert promoted_path.is_file()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(promoted_path), "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr

    # A finding whose expected_callers disagrees with the unwinder still reproduces.
    bad_snap = ExecutionSnapshot(
        stop_pc=snap.stop_pc,
        sp=snap.sp,
        regs=snap.regs,
        stack_low=snap.stack_low,
        stack_high=snap.stack_high,
        stack_bytes=snap.stack_bytes,
        root_sentinel_pc=snap.root_sentinel_pc,
        shadow_frames=(ShadowFrame(0, base + 0x100, base + 4, 14),),
        expected_callers=(base + 0x100,),
        instruction_count=5,
    )
    bad_eval = SnapshotEvaluation(
        snapshot=bad_snap,
        result=clean_eval.result,
        exception=None,
        reader_stats=StackReaderStats(),
    )
    bad_verdict = classify_evaluation(bad_eval, policy, metadata=metadata)
    assert bad_verdict.is_defect
    bad_rec = build_finding_record(
        elf=elf,
        evaluation=bad_eval,
        verdict=bad_verdict,
        policy=policy,
        opt_flags=("-Os",),
        input_bytes=b"\x03",
    )
    bad_path, _ = save_finding(tmp_path / "bad_findings", bad_rec)
    assert fuzz_run.main(["--mode", "replay", "--finding", str(bad_path)]) == 1


def test_smoke_mode_pass_and_defect_exit_codes(monkeypatch, tmp_path):
    cache_dir = tmp_path / "fuzz-cache"
    corpus_dir = cache_dir / "corpus"
    elf_dir = corpus_dir / "armv7m-thumb2"
    elf_dir.mkdir(parents=True, exist_ok=True)
    elf_path, elf, base = _sample_thumb_elf(elf_dir)
    target_elf = elf_dir / "armv7m-thumb2-Os-shrinkwrap.elf"
    target_elf.write_bytes(elf_path.read_bytes())
    metadata = UnwindMetadata.from_elf(elf)

    manifest_path = corpus_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "version": 1,
                "artifacts": [
                    {
                        "cell_id": "armv7m-thumb2-Os-shrinkwrap",
                        "target": "armv7m-thumb2",
                        "arch": "arm",
                        "elf_relpath": "armv7m-thumb2/armv7m-thumb2-Os-shrinkwrap.elf",
                        "sha256": "abc",
                        "compiler_version": "gcc-test",
                        "cflags": ["-Os", "-funwind-tables"],
                        "ldflags": ["-nostdlib"],
                        "strip_mode": "full",
                        "exidx_merge": True,
                        "sections": [".ARM.exidx"],
                        "text_size": 16,
                        "entry_pc": base + 4,
                        "root_sentinel_pc": base,
                        "stack_low": 0x20000000,
                        "stack_high": 0x20000100,
                        "expects_unwind_tables": True,
                        "expects_vfp": False,
                        "expects_save_restore": False,
                        "allow_frame_pointer": True,
                    }
                ],
            }
        )
    )

    snap = _sample_snapshot(base)
    good_eval = fuzz_run.evaluate_snapshot(snap, metadata)

    class _FakeHarness:
        def __init__(self, _path: Path, config=None):
            self.elf = elf
            self.metadata = metadata
            self.config = config
            self.mode_defect = False

        def run_once(self, _payload: bytes) -> RunOutcome:
            if not _FakeHarness.inject_defect:
                return RunOutcome(
                    evaluations=(good_eval,),
                    instruction_count=10,
                    halted_reason="completed",
                )
            bad_res = UnwindResult(
                frames=(
                    UnwindFrame(index=0, pc=snap.stop_pc, method="seed"),
                    UnwindFrame(
                        index=1,
                        pc=base + 0x44,
                        method="ehabi",
                        lookup_pc=base + 0x43,
                    ),
                ),
                stop_reason="task-entry",
                complete=True,
                truncated=False,
                seed_source="live",
                method="ehabi",
            )
            bad_eval = SnapshotEvaluation(
                snapshot=snap,
                result=bad_res,
                exception=None,
                reader_stats=StackReaderStats(),
            )
            return RunOutcome(
                evaluations=(bad_eval,),
                instruction_count=10,
                halted_reason="completed",
            )

        inject_defect = False

    monkeypatch.setattr(fuzz_run, "UnicornHarness", _FakeHarness)

    rc_ok = fuzz_run.main(
        [
            "--mode",
            "smoke",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--no-angr",
            "--max-seeds",
            "2",
        ]
    )
    assert rc_ok == 0
    telemetry_ok = json.loads((cache_dir / "telemetry.json").read_text())
    assert telemetry_ok["summary"]["defects"] == 0
    assert telemetry_ok["summary"]["passes"] == 2

    _FakeHarness.inject_defect = True
    rc_fail = fuzz_run.main(
        [
            "--mode",
            "smoke",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--no-angr",
            "--max-seeds",
            "1",
        ]
    )
    assert rc_fail == 1
    telemetry_fail = json.loads((cache_dir / "telemetry.json").read_text())
    assert telemetry_fail["summary"]["defects"] == 1
    assert len(telemetry_fail["findings"]) == 1
    assert Path(telemetry_fail["findings"][0]["path"]).is_file()


def test_campaign_mode_splits_budget_and_collects_crashes(monkeypatch, tmp_path):
    cache_dir = tmp_path / "fuzz-cache"
    corpus_dir = cache_dir / "corpus"
    elf_dir = corpus_dir / "armv7m-thumb2"
    elf_dir.mkdir(parents=True, exist_ok=True)
    elf_path, elf, base = _sample_thumb_elf(elf_dir)
    target_elf = elf_dir / "armv7m-thumb2-Os-shrinkwrap.elf"
    target_elf.write_bytes(elf_path.read_bytes())
    metadata = UnwindMetadata.from_elf(elf)
    snap = _sample_snapshot(base)

    (corpus_dir / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "artifacts": [
                    {
                        "cell_id": "armv7m-thumb2-Os-shrinkwrap",
                        "target": "armv7m-thumb2",
                        "arch": "arm",
                        "elf_relpath": "armv7m-thumb2/armv7m-thumb2-Os-shrinkwrap.elf",
                        "sha256": "abc",
                        "compiler_version": "gcc-test",
                        "cflags": ["-Os", "-funwind-tables"],
                        "ldflags": ["-nostdlib"],
                        "strip_mode": "full",
                        "exidx_merge": True,
                        "sections": [".ARM.exidx"],
                        "text_size": 16,
                        "entry_pc": base + 4,
                        "root_sentinel_pc": base,
                        "stack_low": 0x20000000,
                        "stack_high": 0x20000100,
                        "expects_unwind_tables": True,
                        "expects_vfp": False,
                        "expects_save_restore": False,
                        "allow_frame_pointer": True,
                    }
                ],
            }
        )
    )

    monkeypatch.setattr(
        fuzz_run.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("afl-fuzz", "afl-tmin") else None,
    )

    afl_invocations: list[list[str]] = []

    def _fake_subprocess_run(cmd, **_kwargs):
        afl_invocations.append(cmd)
        out_dir = Path(cmd[cmd.index("-o") + 1])
        crashes_dir = out_dir / "default" / "crashes"
        crashes_dir.mkdir(parents=True, exist_ok=True)
        (crashes_dir / "README.txt").write_text("info\n")
        (crashes_dir / "id:000000,sig:06").write_bytes(b"\xaa\xbb\xcc")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(fuzz_run.subprocess, "run", _fake_subprocess_run)
    monkeypatch.setattr(fuzz_run, "minimize_input", lambda data, *_a, **_kw: data[:1])

    class _CrashHarness:
        def __init__(self, _path: Path, config=None):
            self.elf = elf
            self.metadata = metadata
            self.config = config

        def run_once(self, _payload: bytes) -> RunOutcome:
            bad_res = UnwindResult(
                frames=(
                    UnwindFrame(index=0, pc=snap.stop_pc, method="seed"),
                    UnwindFrame(
                        index=1,
                        pc=base + 0x77,
                        method="ehabi",
                        lookup_pc=base + 0x76,
                    ),
                ),
                stop_reason="task-entry",
                complete=True,
                truncated=False,
                seed_source="live",
                method="ehabi",
            )
            return RunOutcome(
                evaluations=(
                    SnapshotEvaluation(
                        snapshot=snap,
                        result=bad_res,
                        exception=None,
                        reader_stats=StackReaderStats(),
                    ),
                ),
                instruction_count=5,
                halted_reason="completed",
            )

    monkeypatch.setattr(fuzz_run, "UnicornHarness", _CrashHarness)
    rc = fuzz_run.main(
        [
            "--mode",
            "campaign",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--duration",
            "15",
            "--no-angr",
        ]
    )
    assert rc == 1
    assert len(afl_invocations) == 1
    assert "-V" in afl_invocations[0]
    assert "-U" in afl_invocations[0]
    assert afl_invocations[0][afl_invocations[0].index("-V") + 1] == "15"
    report = json.loads((cache_dir / "campaign_report.json").read_text())
    assert report["failed_cells"] == 0
    assert report["summary"]["defects"] == 1
    assert report["cells"][0]["crash_count"] == 1


def test_campaign_mode_fails_on_nonzero_afl_exit_and_worker_reads_cell(
    monkeypatch, tmp_path
):
    cache_dir = tmp_path / "fuzz-cache"
    corpus_dir = cache_dir / "corpus"
    elf_dir = corpus_dir / "armv7m-thumb2"
    elf_dir.mkdir(parents=True, exist_ok=True)
    elf_path, elf, base = _sample_thumb_elf(elf_dir)
    target_elf = elf_dir / "armv7m-thumb2-Os-shrinkwrap.elf"
    target_elf.write_bytes(elf_path.read_bytes())

    manifest_path = corpus_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "version": 1,
                "artifacts": [
                    {
                        "cell_id": "armv7m-thumb2-Os-shrinkwrap",
                        "target": "armv7m-thumb2",
                        "arch": "arm",
                        "elf_relpath": "armv7m-thumb2/armv7m-thumb2-Os-shrinkwrap.elf",
                        "sha256": "abc",
                        "compiler_version": "gcc-test",
                        "cflags": ["-Os", "-funwind-tables"],
                        "ldflags": ["-nostdlib"],
                        "strip_mode": "full",
                        "exidx_merge": True,
                        "sections": [".ARM.exidx"],
                        "text_size": 16,
                        "entry_pc": base + 4,
                        "root_sentinel_pc": base,
                        "stack_low": 0x20000000,
                        "stack_high": 0x20000100,
                        "expects_unwind_tables": True,
                        "expects_vfp": False,
                        "expects_save_restore": False,
                        "allow_frame_pointer": True,
                    }
                ],
            }
        )
    )

    monkeypatch.setattr(
        fuzz_run.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("afl-fuzz", "afl-tmin") else None,
    )
    monkeypatch.setattr(
        fuzz_run.subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(
            cmd, 1, stdout="afl failed", stderr="handshake failed"
        ),
    )

    class _NoopHarness:
        def __init__(self, _path: Path, config=None):
            self.elf = elf
            self.metadata = UnwindMetadata.from_elf(elf)
            self.config = config
            self.called_with = None

        def fuzz_afl(self, *, on_evaluation, input_file, persistent_iters):
            self.called_with = (on_evaluation, input_file, persistent_iters)

    monkeypatch.setattr(fuzz_run, "UnicornHarness", _NoopHarness)
    rc = fuzz_run.main(
        [
            "--mode",
            "campaign",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--duration",
            "5",
            "--no-angr",
        ]
    )
    assert rc == 1
    report = json.loads((cache_dir / "campaign_report.json").read_text())
    assert report["failed_cells"] == 1
    assert report["cells"][0]["afl_exit"] == 1
    assert "handshake failed" in report["cells"][0]["afl_error_tail"]

    rc_worker = fuzz_run.main(
        [
            "--mode",
            "afl-worker",
            "--elf",
            str(target_elf),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--manifest",
            str(manifest_path),
            str(tmp_path / "input.bin"),
        ]
    )
    assert rc_worker == 0

    rc_bad_worker = fuzz_run.main(
        [
            "--mode",
            "afl-worker",
            "--elf",
            str(target_elf),
            "--manifest",
            str(manifest_path),
        ]
    )
    assert rc_bad_worker == 1


def test_jobs_parser_validation_and_split_duration(monkeypatch):
    monkeypatch.setattr(fuzz_run, "_available_cpus", lambda: 12)
    args_auto = fuzz_run.build_parser().parse_args(["--mode", "smoke", "--no-angr"])
    assert args_auto.jobs == 12
    assert args_auto.no_angr is True

    args_explicit = fuzz_run.build_parser().parse_args(
        ["--mode", "smoke", "--jobs", "4"]
    )
    assert args_explicit.jobs == 4

    with pytest.raises(SystemExit):
        fuzz_run.build_parser().parse_args(["--mode", "smoke", "--jobs", "0"])
    with pytest.raises(SystemExit):
        fuzz_run.build_parser().parse_args(["--mode", "smoke", "--jobs", "nope"])

    with pytest.raises(ValueError, match="--jobs must be >= 1"):
        fuzz_run._normalize_jobs(0)
    assert fuzz_run._normalize_jobs("auto") == 12

    assert fuzz_run._split_duration(120, 44, jobs=8) == [20] * 44
    assert fuzz_run._split_duration(120, 44, jobs=16) == [40] * 44
    assert fuzz_run._split_duration(20, 2, jobs=1) == [10, 10]
    assert fuzz_run._split_duration(20, 2, jobs=8) == [20, 20]
    assert fuzz_run._split_duration(10, 0, jobs=4) == []


def test_parallel_smoke_and_campaign_preserve_cell_order_and_merge_telemetry(
    monkeypatch, tmp_path
):
    cache_dir = tmp_path / "fuzz-cache"
    corpus_dir = cache_dir / "corpus"
    elf_a, elf_img, base = _sample_thumb_elf(corpus_dir / "armv7m-thumb2")
    elf_b = corpus_dir / "armv7m-thumb2" / "armv7m_sample_b.elf"
    elf_b.write_bytes(elf_a.read_bytes())

    def _entry(cell_id: str, relpath: str) -> dict[str, object]:
        return {
            "cell_id": cell_id,
            "target": "armv7m-thumb2",
            "arch": "arm",
            "elf_relpath": relpath,
            "sha256": f"sha-{cell_id}",
            "compiler_version": "gcc-test",
            "cflags": ["-Os", "-funwind-tables"],
            "ldflags": ["-nostdlib"],
            "strip_mode": "full",
            "exidx_merge": True,
            "sections": [".ARM.exidx"],
            "text_size": 16,
            "entry_pc": base + 4,
            "root_sentinel_pc": base,
            "stack_low": 0x20000000,
            "stack_high": 0x20000100,
            "expects_unwind_tables": True,
            "expects_vfp": False,
            "expects_save_restore": False,
            "allow_frame_pointer": True,
        }

    manifest_path = corpus_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "version": 1,
                "artifacts": [
                    _entry(
                        "armv7m-thumb2-Os-shrinkwrap", "armv7m-thumb2/armv7m_sample.elf"
                    ),
                    _entry(
                        "armv7m-thumb2-O2-shrinkwrap",
                        "armv7m-thumb2/armv7m_sample_b.elf",
                    ),
                ],
            }
        )
    )

    monkeypatch.setattr(
        fuzz_run.concurrent.futures,
        "ProcessPoolExecutor",
        fuzz_run.concurrent.futures.ThreadPoolExecutor,
    )

    snapshot = _sample_snapshot(base)
    metadata = UnwindMetadata.from_elf(elf_img)
    good_eval = fuzz_run.evaluate_snapshot(snapshot, metadata)

    class _FakeHarness:
        def __init__(self, _path: Path, config=None):
            self.elf = elf_img
            self.metadata = metadata
            self.config = config

        def run_once(self, _payload: bytes) -> RunOutcome:
            return RunOutcome(
                evaluations=(good_eval,),
                instruction_count=5,
                halted_reason="completed",
            )

    monkeypatch.setattr(fuzz_run, "UnicornHarness", _FakeHarness)

    rc_smoke = fuzz_run.main(
        [
            "--mode",
            "smoke",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--cell",
            "armv7m-thumb2-O2-shrinkwrap",
            "--no-angr",
            "--max-seeds",
            "2",
            "--jobs",
            "2",
        ]
    )
    assert rc_smoke == 0
    tel = json.loads((cache_dir / "telemetry.json").read_text())
    assert tel["jobs"] == 2
    assert [c["cell_id"] for c in tel["cells"]] == [
        "armv7m-thumb2-O2-shrinkwrap",
        "armv7m-thumb2-Os-shrinkwrap",
    ]
    assert tel["summary"]["passes"] == 4
    assert tel["summary"]["defects"] == 0

    observed_budgets: list[int] = []
    observed_timeouts: list[str] = []
    observed_envs: list[dict[str, str]] = []

    def _fake_subprocess(cmd, **kw):
        idx = cmd.index("-V")
        observed_budgets.append(int(cmd[idx + 1]))
        t_idx = cmd.index("-t")
        observed_timeouts.append(str(cmd[t_idx + 1]))
        observed_envs.append(dict(kw["env"]))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(
        fuzz_run.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("afl-fuzz", "afl-tmin") else None,
    )
    monkeypatch.setattr(fuzz_run.subprocess, "run", _fake_subprocess)

    rc_camp = fuzz_run.main(
        [
            "--mode",
            "campaign",
            "--cache-dir",
            str(cache_dir),
            "--cell",
            "armv7m-thumb2-Os-shrinkwrap",
            "--cell",
            "armv7m-thumb2-O2-shrinkwrap",
            "--duration",
            "30",
            "--jobs",
            "2",
            "--no-angr",
        ]
    )
    assert rc_camp == 0
    assert observed_budgets == [30, 30]
    assert observed_timeouts == ["2000", "2000"]
    assert len(observed_envs) == 2
    assert all(
        env.get("AFL_NO_AFFINITY") == "1"
        and env.get("AFL_AUTORESUME") == "1"
        and env.get("AFL_FORKSRV_INIT_TMOUT") == "30000"
        for env in observed_envs
    )
    report = json.loads((cache_dir / "campaign_report.json").read_text())
    assert report["jobs"] == 2
    assert [c["cell_id"] for c in report["cells"]] == [
        "armv7m-thumb2-O2-shrinkwrap",
        "armv7m-thumb2-Os-shrinkwrap",
    ]


def test_parse_fuzzer_stats_and_campaign_console_summary(tmp_path, capsys):
    stats_file = tmp_path / "fuzzer_stats"
    stats_file.write_text(
        "start_time        : 1700000000\n"
        "execs_done        : 6904\n"
        "execs_per_sec     : 681.42\n"
        "corpus_count      : 42\n"
        "saved_crashes     : 1\n"
        "cycles_done       : 3\n"
    )
    parsed = fuzz_run._parse_fuzzer_stats(stats_file)
    assert parsed == {
        "execs_done": 6904,
        "execs_per_sec": 681.42,
        "corpus_count": 42,
        "saved_crashes": 1,
        "cycles_done": 3,
    }
    assert fuzz_run._parse_fuzzer_stats(tmp_path / "missing") == {}

    elf_path, elf, base = _sample_thumb_elf(tmp_path)
    del elf_path
    snap = _sample_snapshot(base)
    policy = OracleCellPolicy("armv7m-thumb2-Os-shrinkwrap", "armv7m-thumb2", "arm")
    metadata = UnwindMetadata.from_elf(elf)
    bad_snap = ExecutionSnapshot(
        stop_pc=snap.stop_pc,
        sp=snap.sp,
        regs=snap.regs,
        stack_low=snap.stack_low,
        stack_high=snap.stack_high,
        stack_bytes=snap.stack_bytes,
        root_sentinel_pc=snap.root_sentinel_pc,
        shadow_frames=(ShadowFrame(0, base + 0x100, base + 4, 14),),
        expected_callers=(base + 0x100,),
        instruction_count=5,
    )
    good_eval = fuzz_run.evaluate_snapshot(snap, metadata)
    bad_eval = SnapshotEvaluation(
        snapshot=bad_snap,
        result=good_eval.result,
        exception=None,
        reader_stats=StackReaderStats(),
    )
    verdict = classify_evaluation(bad_eval, policy, metadata=metadata)
    rec = build_finding_record(
        elf=elf,
        evaluation=bad_eval,
        verdict=verdict,
        policy=policy,
        opt_flags=("-Os",),
        input_bytes=b"\xab\xcd",
    )
    finding_path, _ = save_finding(tmp_path / "findings", rec)
    tel = fuzz_run.OracleTelemetry(
        total=1,
        defects=1,
        buckets={"wrong-caller-pc": 1},
    )
    fuzz_run._print_campaign_console_summary(
        cell_reports=[
            {
                "cell_id": "armv7m-thumb2-Os-shrinkwrap",
                "elapsed_s": 10.2,
                "afl_exit": 1,
                "crash_count": 1,
                "afl_stats": parsed,
                "afl_error_tail": "simulated afl abort",
                "telemetry": {"defects": 1},
            }
        ],
        telemetry=tel,
        saved_findings=[
            {
                "finding_id": rec.finding_id,
                "cell_id": rec.cell_id,
                "bucket": verdict.bucket,
                "path": str(finding_path),
            }
        ],
        failed_cells=1,
        jobs=8,
        report_path=tmp_path / "campaign_report.json",
    )
    out = capsys.readouterr().out
    assert "total_execs=6904" in out
    assert "execs=6904" in out
    assert "simulated afl abort" in out
    assert "input_hex=abcd" in out
    assert f"id={rec.finding_id}" in out
