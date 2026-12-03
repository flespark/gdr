"""Host-only unit tests for the differential fuzzing corpus builder."""

from __future__ import annotations

import json
import shutil

import pytest

from ci.fuzz.corpus import build
from core.elf import ElfImage, cpu_of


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
    from tests.unit.core.oracle_support import (
        SHF_ALLOC,
        SHF_EXECINSTR,
        SHT_PROGBITS,
        SectionSpec,
        SymbolSpec,
        build_elf,
    )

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
    assert build.main(["--output", str(tmp_path / "out")]) == 1
