"""Host-only unit tests for the differential fuzzing corpus builder."""

from __future__ import annotations

import json
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

from core.elf import ElfImage, cpu_of
from freertos import stack_frame_profile as freertos_profiles
from freertos.backtrace import riscv_trap_profile as freertos_trap_profile
from rtthread import stack_frame_profile as rtthread_profiles
from tests.fuzz.corpus import build
from tests.fuzz.corpus.rtos_slices import build as slices
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_ATTRIBUTES,
    SHT_PROGBITS,
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)


def _toolchains_available() -> bool:
    try:
        build.resolve_toolchain("arm")
        build.resolve_toolchain("riscv")
        return True
    except build.CorpusBuildError:
        return False


def test_default_matrix_covers_required_isas_and_toggles():
    cells = build.default_matrix()
    targets = {cell.target for cell in cells}
    assert targets == {
        "armv6m-thumb1",
        "armv7m-thumb2",
        "armv7em-fpu",
        "armv8m-mainline",
        "armv7a-a32",
        "rv32-ilp32",
        "rv64-lp64",
    }
    opts = {cell.opt_flag for cell in cells}
    assert {"-O0", "-Og", "-O2", "-Os", "-Ofast"}.issubset(opts)
    assert any("-flto" in cell.extra_cflags for cell in cells)
    assert any(cell.exidx_merge is False for cell in cells)
    assert any(cell.strip_mode == "no-debug-frame" for cell in cells)
    assert any(cell.strip_mode == "stripped" for cell in cells)
    assert any(cell.expects_vfp for cell in cells if cell.target == "armv7em-fpu")
    assert any(
        cell.expects_save_restore for cell in cells if cell.target.startswith("rv")
    )
    assert any(cell.inject_eh_frame_hdr for cell in cells if cell.target == "rv64-lp64")


def test_build_corpus_aborts_atomically_on_invalid_flag(tmp_path):
    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")
    bad_cell = build.CorpusCell(
        cell_id="bad-flag-cell",
        target="armv7m-thumb2",
        arch="arm",
        compiler_family="arm",
        target_flags=("-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft"),
        opt_flag="-O2",
        extra_cflags=("-fdefinitely-invalid-gcc-flag-gdr",),
        linker_script="linker_arm.ld",
    )
    out = tmp_path / "corpus"
    with pytest.raises(build.CorpusBuildError):
        build.build_corpus(out, (bad_cell,))
    assert not (out / "manifest.json").exists()


def test_build_corpus_preserves_existing_manifest_on_failure(tmp_path):
    out = tmp_path / "corpus"
    out.mkdir(parents=True)
    manifest = out / "manifest.json"
    manifest.write_text('{"version": 1, "artifacts": []}\n')

    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")
    good_cell = build.CorpusCell(
        cell_id="m3-og",
        target="armv7m-thumb2",
        arch="arm",
        compiler_family="arm",
        target_flags=("-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft"),
        opt_flag="-Og",
        extra_cflags=("-funwind-tables",),
        linker_script="linker_arm.ld",
    )
    bad_cell = build.CorpusCell(
        cell_id="m3-bad",
        target="armv7m-thumb2",
        arch="arm",
        compiler_family="arm",
        target_flags=("-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft"),
        opt_flag="-O2",
        extra_cflags=("-fnot-a-real-flag",),
        linker_script="linker_arm.ld",
    )
    with pytest.raises(build.CorpusBuildError):
        build.build_corpus(out, (good_cell, bad_cell))
    assert json.loads(manifest.read_text()) == {"version": 1, "artifacts": []}
    assert not (out / "armv7m-thumb2" / "m3-og.elf").exists()


def test_build_corpus_real_smoke_across_arm_vfp_and_riscv(tmp_path):
    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")
    selected = tuple(
        cell
        for cell in build.default_matrix()
        if cell.cell_id
        in {
            "armv7em-fpu-Ofast",
            "armv7m-thumb2-Os-nomerge-exidx",
            "armv7a-a32-Os",
            "rv32-ilp32-Os-saverestore",
            "rv64-lp64-Os-eh-frame-hdr",
        }
    )
    manifest_path = build.build_corpus(tmp_path / "corpus", selected)
    assert manifest_path.is_file()
    artifacts = build.load_manifest(manifest_path)
    assert len(artifacts) == len(selected)
    for item in artifacts:
        elf_path = manifest_path.parent / item.elf_relpath
        elf = ElfImage.from_path(elf_path)
        assert elf is not None
        assert cpu_of(elf).reason == "ok"
        assert item.text_size > 0
        assert item.entry_pc > 0
        assert item.root_sentinel_pc > 0
        if item.cell_id == "rv64-lp64-Os-eh-frame-hdr":
            assert ".eh_frame_hdr" in item.sections


def test_validate_elf_rejects_empty_text(tmp_path):
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", 0x08000000, b"", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
        ),
        symbols=(SymbolSpec("fuzz_entry", 0x08000001, 0, 2, thumb=True),),
    )
    bad_elf = tmp_path / "empty.elf"
    bad_elf.write_bytes(elf_bytes)
    cell = build.default_matrix()[0]
    with pytest.raises(build.CorpusBuildError, match="empty .text"):
        build.validate_elf_artifact(bad_elf, cell, "gcc-test", (), (), "empty.elf")


def test_main_returns_nonzero_when_toolchain_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "_CONTAINER_ROOT", tmp_path)
    assert build.main(["--output", str(tmp_path / "out")]) == 1


def test_slice_matrix_covers_every_supported_port_at_each_optimization():
    common = {
        ("armv6-m", "basic"),
        ("armv7-m", "basic"),
        ("armv7e-m", "fpu"),
        ("armv8-m.mainline", "basic"),
        ("armv8-m.mainline", "fpu"),
    }
    ports = {
        "rtthread": common
        | {
            ("armv7e-m", "basic"),
            ("armv7-a", "lwp"),
            ("riscv32", "basic"),
            ("riscv64", "basic"),
        },
        "freertos": common
        | {
            ("armv7e-m", "softfp"),
            ("riscv32", "asm"),
            ("riscv32", "c"),
            ("riscv64", "asm"),
            ("riscv64", "c"),
        },
    }
    cells = slices.default_slice_matrix()
    assert len(cells) == len({cell.slice_id for cell in cells}) == 95
    assert {(cell.rtos, cell.isa, cell.variant, cell.opt_flag) for cell in cells} == {
        (rtos, isa, variant, opt)
        for rtos, variants in ports.items()
        for isa, variant in variants
        for opt in ("-O0", "-Og", "-O2", "-Os", "-Ofast")
    }


@pytest.fixture
def mock_slice_elf() -> bytes:
    return build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", 0x08000000, b"\x70\x47", flags=SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(
                ".ARM.attributes",
                0,
                attributes_blob(b"aeabi", ((6, 12), (7, "M"), (9, 1))),
                SHT_ATTRIBUTES,
            ),
        ),
        symbols=(SymbolSpec("rt_hw_stack_init", 0x08000000, 2, 2, thumb=True),),
    )


def test_slice_manifest_round_trip(tmp_path, monkeypatch, mock_slice_elf):
    toolchain = build.ToolchainPaths("arm", Path("gcc"), Path("objcopy"), "gcc-test")
    monkeypatch.setattr(slices, "resolve_toolchain", lambda _arch: toolchain)

    def compile_elf(cmd, **_kwargs):
        Path(cmd[-1]).write_bytes(mock_slice_elf)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(slices.subprocess, "run", compile_elf)
    cell = next(
        cell for cell in slices.default_slice_matrix() if cell.opt_flag == "-O2"
    )
    manifest = slices.build_rtos_slices(tmp_path, (cell,))
    (item,) = slices.load_slice_manifest(manifest)
    digest = sha256(mock_slice_elf).hexdigest()
    assert item == slices.BuiltSliceArtifact(
        slice_id="rtthread-armv6-m-basic-O2",
        rtos="rtthread",
        target="microbit",
        isa="armv6-m",
        arch="arm",
        variant="basic",
        opt_flag="-O2",
        cflags=(
            "-mcpu=cortex-m0",
            "-mthumb",
            "-mfloat-abi=soft",
            "-O2",
            "-fomit-frame-pointer",
            "-g3",
            "-Wall",
            "-Wextra",
            "-ffreestanding",
            "-ffunction-sections",
        ),
        elf_relpath=f"elf/{digest}.elf",
        init_symbol="rt_hw_stack_init",
        arg_convention=("tentry", "parameter", "stack_addr", "texit"),
        expected_fill_byte=0x23,
        fpu=False,
        macros={},
        compiler_version="gcc-test",
        sha256=digest,
    )
    assert (manifest.parent / item.elf_relpath).read_bytes() == mock_slice_elf


@pytest.mark.parametrize("existing_manifest", [False, True])
@pytest.mark.parametrize("failure", ["compiler", "elf"])
def test_slice_cli_leaves_output_intact_after_build_failure(
    tmp_path, monkeypatch, capsys, mock_slice_elf, existing_manifest, failure
):
    monkeypatch.setattr(
        slices,
        "resolve_toolchain",
        lambda arch: build.ToolchainPaths(
            arch, Path("gcc"), Path("objcopy"), "gcc-test"
        ),
    )
    if existing_manifest:
        (tmp_path / "elf").mkdir()
        (tmp_path / "elf" / "last.elf").write_bytes(b"previous ELF")
        (tmp_path / "manifest.json").write_text(
            '{"version": 1, "artifacts": [{"elf_relpath": "elf/last.elf"}]}\n'
        )
    before = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    attempts = 0

    def compile_elf(cmd, **_kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 2 and failure == "compiler":
            return subprocess.CompletedProcess(cmd, 2, "", "mocked GCC failure")
        Path(cmd[-1]).write_bytes(mock_slice_elf if attempts == 1 else b"invalid")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(slices.subprocess, "run", compile_elf)
    assert slices.main(["--output", str(tmp_path)]) == 1
    assert attempts == 2
    error = (
        "GCC exited 2: mocked GCC failure" if failure == "compiler" else "invalid ELF"
    )
    assert capsys.readouterr().err == f"rtthread-armv6-m-basic-Og: {error}\n"
    after = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    assert after == before
    assert not list(tmp_path.glob(".staging-*"))


@pytest.mark.parametrize("arch", ["arm", "riscv"])
def test_build_rtos_slices_with_real_toolchains(tmp_path, arch):
    try:
        slices.resolve_toolchain(arch)
    except build.CorpusBuildError:
        pytest.skip(f"xPack {arch} cross toolchain unavailable on host")

    cells = [cell for cell in slices.default_slice_matrix() if cell.arch == arch]
    manifest = slices.build_rtos_slices(tmp_path, cells)
    artifacts = slices.load_slice_manifest(manifest)
    assert [item.slice_id for item in artifacts] == [cell.slice_id for cell in cells]
    for item in artifacts:
        path = manifest.parent / item.elf_relpath
        assert sha256(path.read_bytes()).hexdigest() == item.sha256
        elf = ElfImage.from_path(path)
        assert elf is not None, item.slice_id
        assert cpu_of(elf).isa == item.isa
        init = elf.symbol_address(item.init_symbol)
        assert init is not None and elf.is_code(init), item.slice_id
        assert ("-fomit-frame-pointer" in item.cflags) == (
            item.opt_flag in {"-O2", "-Os", "-Ofast"}
        )
        if item.rtos == "rtthread":
            selection = rtthread_profiles.select_context(elf)
        elif arch == "riscv" and item.variant == "c":
            trap = freertos_trap_profile.analyze_riscv_trap_blocks(elf)
            assert not isinstance(trap, str), (item.slice_id, trap)
            assert trap.prologue.frame_bytes == 31 * elf.pointer_size
            continue
        else:
            selection = freertos_profiles.select_context(elf, macros=item.macros)
        assert selection.reason == "ok" and selection.context is not None, item.slice_id
        assert (selection.alt_context is not None) == item.fpu, item.slice_id
