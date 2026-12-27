"""Host and Unicorn checks of the initial-stack differential verifier."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path

import pytest

from core.elf import EM_ARM, EM_RISCV, ElfImage
from core.stack_frame_parser import SavedStackContext, StackContextSelection
from freertos.backtrace import unwind as freertos
from rtthread.backtrace import unwind as rtthread
from tests.fuzz import slice_init
from tests.fuzz.corpus.build import ROOT, CorpusBuildError, resolve_toolchain
from tests.fuzz.corpus.rtos_slices.build import (
    BuiltSliceArtifact,
    Rtos,
    build_rtos_slices,
    default_slice_matrix,
)
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SectionSpec,
    SymbolSpec,
    build_elf,
)

_LO = 0x20000000
_HI = _LO + 4096
_TEXT = 0x08000000
_ENTRY = _TEXT + 0x20
_EXIT = _TEXT + 0x40
_PARAM32 = 0x12345678
_PARAM64 = 0x1122334455667788
_RT_FILL = (0xDEADBEEF,) * 8
_FRT_FILL = (0xA5A5A5A5,) * 8
_FRT_PRELOAD = (
    0x04040404,
    0x05050505,
    0x06060606,
    0x07070707,
    0x08080808,
    0x09090909,
    0x10101010,
    0x11111111,
)
_THUMB_HARDWARE = (_PARAM32, 0, 0, 0, 0, _EXIT | 1, _ENTRY, 0x01000000)


@dataclass(frozen=True)
class _Frame:
    """Profile selection and independently laid out task stack words."""

    rtos: Rtos
    isa: str
    basic: SavedStackContext
    words: tuple[int, ...]
    alt: SavedStackContext | None = None
    extended: bool = False
    legacy: bool = False


_RT_M3 = _Frame(
    "rtthread", "armv7-m", rtthread.ARMV7M_INTEGER, _RT_FILL + _THUMB_HARDWARE
)
_FRT_M3 = _Frame(
    "freertos", "armv7-m", freertos.ARMV7M_INTEGER, _FRT_FILL + _THUMB_HARDWARE
)
_RT_RV64 = _Frame(
    "rtthread",
    "riscv64",
    rtthread.RISCV64_INTEGER,
    (
        _ENTRY,
        _EXIT,
        0x7880,
        0,
        *((0xDEADBEEF,) * 6),
        _PARAM64,
        *((0xDEADBEEF,) * 21),
        _HI,
    ),
)
_LEGACY_A9 = _Frame(
    "rtthread",
    "armv7-a",
    rtthread.ARMV7A_LWP_INTEGER,
    (0, 0, 0x13, _PARAM32, *((0,) * 12), _EXIT, _ENTRY),
    legacy=True,
)


def _fpu_frame(rtos: Rtos, isa: str, extended: bool) -> _Frame:
    high_fp = (0,) * 16 if extended else ()
    hardware = _THUMB_HARDWARE + ((0,) * 18 if extended else ())
    exc_return = 0xFFFFFFED if extended else 0xFFFFFFFD
    if isa == "armv7e-m":
        if rtos == "rtthread":
            basic, alt = rtthread.ARMV7EM_INTEGER, rtthread.ARMV7EM_FPU
            saved = (int(extended),) + _RT_FILL
        else:
            basic, alt = freertos.ARMV7M_CM4F_BASIC, freertos.ARMV7M_CM4F_FPU
            saved = _FRT_FILL + (exc_return,)
    elif rtos == "rtthread":
        basic, alt = rtthread.ARMV8M_MAINLINE_INTEGER, rtthread.ARMV8M_MAINLINE_FPU
        saved = (0, exc_return, 0, 0) + _RT_FILL
    else:
        basic, alt = freertos.ARMV8M_MAINLINE_INTEGER, freertos.ARMV8M_MAINLINE_FPU
        saved = (_LO, exc_return) + _FRT_PRELOAD
    return _Frame(rtos, isa, basic, saved + high_fp + hardware, alt, extended)


def _synthetic_target(path: Path, frame: _Frame) -> slice_init.InitSliceTarget:
    cell = next(
        item
        for item in default_slice_matrix()
        if item.rtos == frame.rtos
        and item.isa == frame.isa
        and item.opt_flag == "-O2"
        and item.fpu == (frame.alt is not None)
    )
    return slice_init.InitSliceTarget(
        target_id=cell.slice_id,
        source_kind="fixture" if frame.legacy else "slice",
        elf_path=path,
        rtos=cell.rtos,
        target=cell.target,
        isa=cell.isa,
        arch=cell.arch,
        variant=cell.variant,
        opt_flag=cell.opt_flag,
        init_symbol=cell.init_symbol,
        arg_convention=cell.arg_convention,
        expected_fill_byte=cell.expected_fill_byte,
        fpu=cell.fpu,
        macros=cell.macros,
        version=(4, 0, 0) if frame.legacy else None,
    )


def _write_elf(target: slice_init.InitSliceTarget) -> ElfImage:
    image = build_elf(
        is_64=target.isa == "riscv64",
        endian="little",
        machine=EM_ARM if target.arch == "arm" else EM_RISCV,
        sections=(
            SectionSpec(".text", _TEXT, bytes(96), flags=SHF_ALLOC | SHF_EXECINSTR),
        ),
        symbols=(
            (SymbolSpec("prvTaskExitError", _EXIT, 4, 2, thumb=True),)
            if target.rtos == "freertos"
            else ()
        ),
    )
    target.elf_path.write_bytes(image)
    elf = ElfImage.from_path(target.elf_path)
    assert elf is not None
    return elf


def _select_frame(
    monkeypatch: pytest.MonkeyPatch,
    target: slice_init.InitSliceTarget,
    frame: _Frame,
    *,
    reject: bool = False,
) -> None:
    def select(
        _elf: ElfImage, *, macros: dict[str, str] | None = None
    ) -> StackContextSelection:
        assert macros == (target.macros if target.rtos == "freertos" else None)
        return StackContextSelection(
            target.isa,
            target.arch,
            None if reject else frame.basic,
            "unrecognizable-stack-frame-layout" if reject else "ok",
            alt_context=frame.alt,
        )

    profiles = (
        slice_init.rtthread_profiles
        if target.rtos == "rtthread"
        else slice_init.freertos_profiles
    )
    monkeypatch.setattr(profiles, "select_context", select)


def _execution(
    target: slice_init.InitSliceTarget,
    frame: _Frame,
    offset: int = 0,
) -> slice_init.InitExecutionResult:
    word = frame.basic.pointer_size
    thumb = target.arch == "arm" and target.isa != "armv7-a"
    end = _HI - offset
    if thumb and target.rtos == "rtthread" and offset == 4:
        end -= 4
    stack_arg = _HI - offset - (word if target.rtos == "rtthread" else 0)
    data = b"".join(value.to_bytes(word, "little") for value in frame.words)
    top = end - len(data)
    fill = bytes([target.expected_fill_byte])
    return slice_init.InitExecutionResult(
        stack_low=_LO,
        stack_high=_HI,
        stack_arg=stack_arg,
        returned_top=top,
        stack_bytes=fill * (top - _LO) + data + fill * (_HI - end),
        canary_entry=_ENTRY | int(thumb),
        canary_param=_PARAM64 if word == 8 else _PARAM32,
        canary_exit=_EXIT | int(thumb),
        insn_count=12,
    )


def _overwrite_words(
    execution: slice_init.InitExecutionResult, changes: dict[int, int], *, word: int = 4
) -> slice_init.InitExecutionResult:
    assert execution.returned_top is not None
    stack = bytearray(execution.stack_bytes)
    for index, value in changes.items():
        start = execution.returned_top - execution.stack_low + index * word
        stack[start : start + word] = value.to_bytes(word, "little")
    return replace(execution, stack_bytes=bytes(stack))


def test_slice_init_imports_in_fresh_python_without_unicorn() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            "import importlib.util, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "assert importlib.util.find_spec('unicorn') is None\n"
            "from tests.fuzz import slice_init\n"
            "assert 'unicorn' not in sys.modules\n",
            str(ROOT),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_slice_execution_explains_missing_unicorn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _synthetic_target(tmp_path / "frame.elf", _RT_M3)
    elf = _write_elf(target)
    monkeypatch.setitem(sys.modules, "unicorn", None)
    with pytest.raises(RuntimeError, match="requires the fuzz-smoke group"):
        slice_init.run_init_in_unicorn(target, elf, 0)


@pytest.mark.parametrize(
    ("frame", "offset"),
    [
        pytest.param(_RT_M3, 0, id="rtthread-arm-integer"),
        pytest.param(_FRT_M3, 0, id="freertos-arm-integer"),
        pytest.param(_RT_RV64, 0, id="rtthread-rv64"),
        pytest.param(_LEGACY_A9, 4, id="rtthread-legacy-a9"),
        *(
            pytest.param(
                _fpu_frame(rtos, isa, extended), 0, id=f"{rtos}-{isa}-{extended}"
            )
            for rtos in ("rtthread", "freertos")
            for isa in ("armv7e-m", "armv8-m.mainline")
            for extended in (False, True)
        ),
    ],
)
def test_verify_initial_stack_images(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    frame: _Frame,
    offset: int,
) -> None:
    target = _synthetic_target(tmp_path / "frame.elf", frame)
    elf = _write_elf(target)
    _select_frame(monkeypatch, target, frame)
    result = slice_init.verify_init_execution(
        target, elf, _execution(target, frame, offset), offset
    )
    expected_context = frame.alt if frame.extended else frame.basic
    assert expected_context is not None
    assert result == slice_init.SliceCheckResult(
        target.target_id,
        offset,
        "pass",
        "ok",
        "",
        selected_profile_id=expected_context.profile_id,
        expected_pc=_ENTRY,
        actual_pc=_ENTRY,
        actual_source="saved" if frame.legacy else "unstarted",
    )


@pytest.mark.parametrize(
    ("frame", "changes", "diagnostic"),
    [
        (_RT_RV64, {32: _HI - 8}, "user_sp_exc_stack="),
        (_LEGACY_A9, {7: 0xDEADBEEF}, "r4="),
        (_LEGACY_A9, {2: 0x10}, "status="),
    ],
    ids=("rv64-user-sp", "legacy-zero-fill", "cpsr"),
)
def test_verify_rejects_port_specific_slot_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    frame: _Frame,
    changes: dict[int, int],
    diagnostic: str,
) -> None:
    target = _synthetic_target(tmp_path / "frame.elf", frame)
    elf = _write_elf(target)
    _select_frame(monkeypatch, target, frame)
    execution = _overwrite_words(
        _execution(target, frame), changes, word=frame.basic.pointer_size
    )
    result = slice_init.verify_init_execution(target, elf, execution)
    assert (result.status, result.bucket) == ("defect", "profile-slot-mismatch")
    assert diagnostic in result.detail


def _write_manifest(directory: Path, target: slice_init.InitSliceTarget) -> None:
    artifact = BuiltSliceArtifact(
        slice_id=target.target_id,
        rtos=target.rtos,
        target=target.target,
        isa=target.isa,
        arch=target.arch,
        variant=target.variant,
        opt_flag="-O2",
        cflags=("-O2",),
        elf_relpath=str(target.elf_path.relative_to(directory)),
        init_symbol=target.init_symbol,
        arg_convention=target.arg_convention,
        expected_fill_byte=target.expected_fill_byte,
        fpu=target.fpu,
        macros=target.macros,
        compiler_version="test",
        sha256=hashlib.sha256(target.elf_path.read_bytes()).hexdigest(),
    )
    (directory / "manifest.json").write_text(
        json.dumps({"version": 1, "artifacts": [asdict(artifact)]}), encoding="utf-8"
    )


@pytest.mark.parametrize(
    ("frame", "fault", "bucket", "diagnostic"),
    [
        pytest.param(_RT_M3, None, "ok", "", id="clean"),
        pytest.param(
            _RT_M3,
            {13: _ENTRY, 14: _EXIT},
            "profile-slot-mismatch",
            "PC=",
            id="pc-offset",
        ),
        pytest.param(
            _FRT_M3,
            {8: 0, 9: _PARAM32},
            "profile-slot-mismatch",
            "argument=",
            id="argument-offset",
        ),
        pytest.param(_RT_M3, {13: _ENTRY | 1}, "profile-slot-mismatch", "LR=", id="lr"),
        pytest.param(
            _RT_M3,
            {15: 0},
            "decode-profile-slots-rejected",
            "saved-frame-not-thumb",
            id="xpsr",
        ),
        pytest.param(
            _fpu_frame("freertos", "armv8-m.mainline", False),
            {0: _LO + 8},
            "profile-slot-mismatch",
            "PSPLIM=",
            id="psplim",
        ),
        pytest.param(
            _RT_M3, "alignment", "profile-slot-mismatch", "SP=", id="alignment"
        ),
        pytest.param(
            _fpu_frame("rtthread", "armv7e-m", False),
            {0: 2},
            "active-context-rejected",
            "invalid saved flag",
            id="flag",
        ),
        pytest.param(
            _RT_M3,
            "recognizer",
            "select-context-rejected",
            "unrecognizable-stack-frame-layout",
            id="overfitting",
        ),
        pytest.param(
            _RT_M3, {0: 0}, "saved-context-mismatch", "source=saved", id="initial-fill"
        ),
        pytest.param(
            _RT_M3, "stackpc", "stackpc-mismatch", "stackpc=None", id="stackpc"
        ),
        pytest.param(
            _RT_M3,
            "top",
            "returned-stack-out-of-bounds",
            "top=0x20001000",
            id="top-out-of-bounds",
        ),
        pytest.param(
            _RT_M3,
            "emulator",
            "emulation-failed",
            "instruction ceiling",
            id="emulation",
        ),
    ],
)
def test_slice_cli_reports_defects_and_sets_exit_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    frame: _Frame,
    fault: dict[int, int] | str | None,
    bucket: str,
    diagnostic: str,
) -> None:
    target = _synthetic_target(tmp_path / "frame.elf", frame)
    _write_elf(target)
    _write_manifest(tmp_path, target)
    _select_frame(monkeypatch, target, frame, reject=fault == "recognizer")
    if fault == "stackpc":
        monkeypatch.setattr(
            slice_init.rtthread_stackpc,
            "decode_verified_saved_pc",
            lambda *_a, **_kw: None,
        )

    def emulate(
        loaded: slice_init.InitSliceTarget,
        elf: ElfImage,
        offset: int,
    ) -> slice_init.InitExecutionResult:
        assert loaded == target
        assert elf.is_code(_ENTRY)
        execution = _execution(loaded, frame, offset)
        if isinstance(fault, dict):
            return _overwrite_words(execution, fault)
        if fault == "alignment":
            return replace(execution, stack_arg=execution.stack_arg - 8)
        if fault == "top":
            return replace(execution, returned_top=execution.stack_high)
        if fault == "emulator":
            return replace(execution, emu_error="instruction ceiling")
        return execution

    monkeypatch.setattr(slice_init, "run_init_in_unicorn", emulate)
    report = tmp_path / "nested" / "results.json"
    status = slice_init.main(
        [
            "--slices-dir",
            str(tmp_path),
            "--fixtures-dir",
            str(tmp_path / "fixtures"),
            "--rtos",
            frame.rtos,
            "--isa",
            frame.isa,
            "--json-out",
            str(report),
        ]
    )
    passed = fault is None
    assert status == (0 if passed else 1)
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert (
        payload["total"],
        payload["passed"],
        payload["defects"],
        payload["deferred"],
    ) == (3, 3 if passed else 0, 0 if passed else 3, 0)
    assert [item["alignment_offset"] for item in payload["results"]] == [0, 4, 8]
    for item in payload["results"]:
        assert item["target_id"] == target.target_id
        assert item["status"] == ("pass" if passed else "defect")
        assert item["bucket"] == bucket
        assert item["expected_pc"] == _ENTRY
        assert diagnostic in item["detail"]
    console = capsys.readouterr()
    assert f"  {bucket}: 3\n" in console.out
    assert console.err == ""
    if not passed:
        assert f"{target.target_id} (-O2, offset 0): {bucket}:" in console.out


def test_fixture_discovery_uses_lane_and_configuration_evidence(tmp_path: Path) -> None:
    supported = {
        "rtthread/microbit/4.0.5/rtthread.elf": "armv6-m",
        "rtthread/mps2-an385/4.0.5/rtthread.elf": "armv7-m",
        "rtthread/mps2-an386/4.0.5/fpu/rtthread.elf": "armv7e-m",
        "rtthread/mps2-an505/4.0.5/rtthread.elf": "armv8-m.mainline",
        "rtthread/cortex-a9/4.0.0/rtthread.elf": "armv7-a",
        "rtthread/rv32/4.0.5/rtthread.elf": "riscv32",
        "rtthread/rv64/4.0.5/rtthread.elf": "riscv64",
        "freertos/microbit/11.1.0/full/freertos.elf": "armv6-m",
        "freertos/mps2-an385/11.1.0/full/freertos.elf": "armv7-m",
        "freertos/mps2-an385/11.1.0/full/opt-Os/freertos.elf": "armv7-m",
        "freertos/mps2-an385/11.1.0/full/tc-custom/freertos.elf": "armv7-m",
        **{
            f"freertos/mps2-an386/11.3.1/{variant}/freertos.elf": "armv7e-m"
            for variant in ("soft", "softfp", "fpu")
        },
        "freertos/mps2-an505/11.3.1/full/freertos.elf": "armv8-m.mainline",
        "freertos/mps2-an505/11.3.1/fpu/freertos.elf": "armv8-m.mainline",
        "freertos/qemu-virt-rv32/11.1.0/base/freertos.elf": "riscv32",
        "freertos/qemu-virt-rv64/11.1.0/rv64/freertos.elf": "riscv64",
    }
    excluded = (
        "rtthread/cortex-a9/3.1.5/rtthread.elf",
        "rtthread/mps2-an385/latest/rtthread.elf",
        "freertos/cortex-a9/11.1.0/base/freertos.elf",
        "freertos/mps2-an521/11.3.1/full/freertos.elf",
        "freertos/mps2-an505/11.3.1/mpu/freertos.elf",
        "freertos/mps2-an505/11.3.1/smp/freertos.elf",
        "freertos/mps2-an385/11.1.0/snapshot/freertos.elf",
        "freertos/mps2-an385/11.1.0/full/snapshot_heap.elf",
        "freertos/mps2-an505/11.3.0/full/freertos.elf",
    )
    for relative in (*supported, *excluded):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        macros = (
            b"configENABLE_MPU 1\x00"
            if relative == excluded[-1]
            else b"configENABLE_FPU 1\x00"
            if path.parent.name == "fpu"
            else b""
        )
        path.write_bytes(
            build_elf(
                is_64=False,
                endian="little",
                machine=EM_ARM,
                sections=(SectionSpec(".debug_str", 0, macros),),
            )
        )

    targets = slice_init.discover_fixture_targets(tmp_path)
    assert {
        target.elf_path.relative_to(tmp_path).as_posix(): target.isa
        for target in targets
    } == supported
    assert all(target.source_kind == "fixture" for target in targets)
    by_id = {target.target_id: target for target in targets}
    cm33 = by_id["fixture/freertos/mps2-an505/11.3.1/fpu"]
    assert cm33.fpu and cm33.macros == {"configENABLE_FPU": "1"}
    assert cm33.arg_convention == (
        "pxTopOfStack",
        "pxEndOfStack",
        "pxCode",
        "pvParameters",
    )
    assert cm33.expected_fill_byte == 0xA5
    a9 = by_id["fixture/rtthread/cortex-a9/4.0.0/default"]
    assert a9.version == (4, 0, 0) and a9.expected_fill_byte == 0x23
    assert a9.arg_convention == ("tentry", "parameter", "stack_addr", "texit")
    assert by_id["fixture/freertos/mps2-an385/11.1.0/full/opt-Os"].opt_flag == "-Os"
    assert by_id["fixture/freertos/mps2-an385/11.1.0/full/tc-custom"].variant == "full"
    assert len(by_id) == len(targets)


@pytest.mark.skipif(
    importlib.util.find_spec("unicorn") is None, reason="requires the fuzz-smoke group"
)
def test_unicorn_initial_stack_smoke_detects_corrupted_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    try:
        resolve_toolchain("arm")
        resolve_toolchain("riscv")
    except CorpusBuildError as exc:
        pytest.skip(str(exc))
    cells = tuple(
        cell
        for cell in default_slice_matrix()
        if cell.slice_id in {"rtthread-armv6-m-basic-O2", "freertos-riscv32-c-O2"}
    )
    assert len(cells) == 2
    manifest = build_rtos_slices(tmp_path, cells)
    targets = slice_init.targets_from_slice_manifest(manifest)
    baseline = slice_init.run_slice_init_suite(targets)
    assert (baseline.total, baseline.passed, baseline.defects, baseline.deferred) == (
        6,
        6,
        0,
        0,
    )
    assert {
        (check.target_id, check.alignment_offset) for check in baseline.results
    } == {(target.target_id, offset) for target in targets for offset in (0, 4, 8)}

    run = slice_init.run_init_in_unicorn

    def corrupt(
        target: slice_init.InitSliceTarget,
        elf: ElfImage,
        offset: int,
    ) -> slice_init.InitExecutionResult:
        execution = run(target, elf, offset)
        if target.rtos == "freertos" and offset == 4:
            return _overwrite_words(execution, {0: execution.canary_exit})
        return execution

    monkeypatch.setattr(slice_init, "run_init_in_unicorn", corrupt)
    report = slice_init.run_slice_init_suite(targets)
    assert (report.total, report.passed, report.defects, report.deferred) == (
        6,
        5,
        1,
        0,
    )
    (defect,) = (item for item in report.results if item.status == "defect")
    assert (defect.target_id, defect.alignment_offset, defect.bucket) == (
        "freertos-riscv32-c-O2",
        4,
        "profile-slot-mismatch",
    )
    assert "PC=" in defect.detail
