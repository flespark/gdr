"""Multi-ISA optimized compiler corpus builder for unwind differential fuzzing."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from core.backtrace.unwind import UnwindMetadata
from core.elf import (
    DW_EH_PE_DATAREL,
    DW_EH_PE_PCREL,
    DW_EH_PE_SDATA4,
    DW_EH_PE_UDATA4,
    ElfImage,
    cpu_of,
)

CORPUS_DIR = Path(__file__).resolve().parent
TARGETS_DIR = CORPUS_DIR / "targets"
ROOT = CORPUS_DIR.parents[2]

CompilerFamily = Literal["arm", "riscv"]
StripMode = Literal["full", "no-debug-frame", "no-exidx", "no-eh-frame", "stripped"]

C_SOURCES = (
    "entry.c",
    "shrink_wrap.c",
    "vfp_and_vla.c",
    "lto_helper.c",
    "lto_main.c",
    "rtos_slices.c",
)

UNWIND_SECTIONS = (
    ".ARM.exidx",
    ".ARM.extab",
    ".eh_frame",
    ".eh_frame_hdr",
    ".debug_frame",
)


class CorpusBuildError(RuntimeError):
    """Raised when compilation, linking, or ELF validation fails."""


@dataclass(frozen=True)
class ToolchainPaths:
    """Resolved cross-compiler binaries and version string for one ISA family."""

    family: CompilerFamily
    gcc: Path
    objcopy: Path
    version: str


@dataclass(frozen=True)
class CorpusCell:
    """One target-ISA × optimization × unwind-table compilation specification."""

    cell_id: str
    target: str
    arch: Literal["arm", "riscv"]
    compiler_family: CompilerFamily
    target_flags: tuple[str, ...]
    opt_flag: str
    extra_cflags: tuple[str, ...]
    linker_script: str
    extra_ldflags: tuple[str, ...] = ()
    strip_mode: StripMode = "full"
    exidx_merge: bool | None = None
    expects_unwind_tables: bool = True
    expects_vfp: bool = False
    expects_save_restore: bool = False
    allow_frame_pointer: bool = True
    inject_eh_frame_hdr: bool = False


@dataclass(frozen=True)
class BuiltArtifact:
    """Validated compiled corpus ELF metadata emitted into ``manifest.json``."""

    cell_id: str
    target: str
    arch: str
    elf_relpath: str
    sha256: str
    compiler_version: str
    cflags: tuple[str, ...]
    ldflags: tuple[str, ...]
    strip_mode: StripMode
    exidx_merge: bool | None
    sections: tuple[str, ...]
    text_size: int
    entry_pc: int
    root_sentinel_pc: int
    stack_low: int
    stack_high: int
    expects_unwind_tables: bool
    expects_vfp: bool
    expects_save_restore: bool
    allow_frame_pointer: bool


def _host_id() -> str:
    import platform

    return f"{sys.platform}-{platform.machine()}"


_CONTAINER_ROOT = Path("/")


def resolve_toolchain(family: CompilerFamily) -> ToolchainPaths:
    """Locate xPack GCC and objcopy for *family* from cache, container, or PATH."""
    prefix = "arm-none-eabi-" if family == "arm" else "riscv-none-elf-"
    cache_dir = ROOT / "ci" / ".cache" / "tools" / _host_id() / family
    container_glob = (
        "opt/xpack-arm-none-eabi-gcc-*/bin"
        if family == "arm"
        else "opt/xpack-riscv-none-elf-gcc-*/bin"
    )
    candidates: list[Path] = [cache_dir]
    candidates.extend(sorted(_CONTAINER_ROOT.glob(container_glob)))

    gcc_path: Path | None = None
    objcopy_path: Path | None = None
    for directory in candidates:
        gcc_cand = directory / f"{prefix}gcc"
        obj_cand = directory / f"{prefix}objcopy"
        if gcc_cand.is_file() and obj_cand.is_file():
            gcc_path = gcc_cand
            objcopy_path = obj_cand
            break

    if gcc_path is None:
        which_gcc = shutil.which(f"{prefix}gcc")
        which_obj = shutil.which(f"{prefix}objcopy")
        if which_gcc and which_obj:
            gcc_path = Path(which_gcc)
            objcopy_path = Path(which_obj)

    if gcc_path is None or objcopy_path is None:
        raise CorpusBuildError(f"missing {prefix}gcc/{prefix}objcopy toolchain")

    proc = subprocess.run(
        [str(gcc_path), "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise CorpusBuildError(f"{gcc_path} --version failed: {proc.stderr.strip()}")
    version_line = proc.stdout.splitlines()[0].strip() if proc.stdout else "unknown"
    return ToolchainPaths(
        family=family,
        gcc=gcc_path,
        objcopy=objcopy_path,
        version=version_line,
    )


def default_matrix() -> tuple[CorpusCell, ...]:
    """Return the Arm and RISC-V optimization and unwind-metadata matrix."""
    cells: list[CorpusCell] = []

    m0_flags = ("-mcpu=cortex-m0", "-mthumb", "-mfloat-abi=soft")
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv6m-thumb1{opt}-fp",
                target="armv6m-thumb1",
                arch="arm",
                compiler_family="arm",
                target_flags=m0_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables", "-fno-omit-frame-pointer"),
                linker_script="linker_arm.ld",
                exidx_merge=True,
            )
            for opt in ("-O0", "-Og")
        ]
    )
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv6m-thumb1{opt}-omitfp",
                target="armv6m-thumb1",
                arch="arm",
                compiler_family="arm",
                target_flags=m0_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables", "-fomit-frame-pointer"),
                linker_script="linker_arm.ld",
                exidx_merge=True,
            )
            for opt in ("-O2", "-Os", "-Ofast")
        ]
    )
    cells.append(
        CorpusCell(
            cell_id="armv6m-thumb1-Os-nounwind",
            target="armv6m-thumb1",
            arch="arm",
            compiler_family="arm",
            target_flags=m0_flags,
            opt_flag="-Os",
            extra_cflags=("-fno-unwind-tables", "-fomit-frame-pointer"),
            linker_script="linker_arm.ld",
            strip_mode="no-exidx",
            exidx_merge=True,
            expects_unwind_tables=False,
        )
    )

    m3_flags = ("-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft")
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv7m-thumb2{opt}-fp",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables", "-fno-omit-frame-pointer"),
                linker_script="linker_arm.ld",
                exidx_merge=True,
            )
            for opt in ("-O0", "-Og")
        ]
    )
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv7m-thumb2{opt}-shrinkwrap",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag=opt,
                extra_cflags=(
                    "-funwind-tables",
                    "-fomit-frame-pointer",
                    "-fshrink-wrap",
                ),
                linker_script="linker_arm.ld",
                exidx_merge=True,
            )
            for opt in ("-O2", "-Os")
        ]
    )
    cells.extend(
        (
            CorpusCell(
                cell_id="armv7m-thumb2-Os-nomerge-exidx",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag="-Os",
                extra_cflags=(
                    "-funwind-tables",
                    "-fomit-frame-pointer",
                    "-fshrink-wrap",
                ),
                linker_script="linker_arm.ld",
                extra_ldflags=("-Wl,--no-merge-exidx-entries",),
                exidx_merge=False,
            ),
            CorpusCell(
                cell_id="armv7m-thumb2-Ofast-partition",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag="-Ofast",
                extra_cflags=(
                    "-funwind-tables",
                    "-fomit-frame-pointer",
                    "-fshrink-wrap",
                    "-freorder-blocks-and-partition",
                ),
                linker_script="linker_arm.ld",
                exidx_merge=True,
            ),
            CorpusCell(
                cell_id="armv7m-thumb2-Os-lto",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-fomit-frame-pointer", "-flto"),
                linker_script="linker_arm.ld",
                extra_ldflags=("-flto",),
                exidx_merge=True,
            ),
            CorpusCell(
                cell_id="armv7m-thumb2-Os-ehabi-only",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag="-Os",
                extra_cflags=(
                    "-funwind-tables",
                    "-fomit-frame-pointer",
                    "-fshrink-wrap",
                ),
                linker_script="linker_arm.ld",
                strip_mode="no-debug-frame",
                exidx_merge=True,
            ),
            CorpusCell(
                cell_id="armv7m-thumb2-Os-cfi-only",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag="-Os",
                extra_cflags=(
                    "-funwind-tables",
                    "-fomit-frame-pointer",
                    "-fshrink-wrap",
                ),
                linker_script="linker_arm.ld",
                strip_mode="no-exidx",
                exidx_merge=True,
            ),
            CorpusCell(
                cell_id="armv7m-thumb2-Os-stripped",
                target="armv7m-thumb2",
                arch="arm",
                compiler_family="arm",
                target_flags=m3_flags,
                opt_flag="-Os",
                extra_cflags=("-fno-unwind-tables", "-fomit-frame-pointer"),
                linker_script="linker_arm.ld",
                strip_mode="stripped",
                exidx_merge=True,
                expects_unwind_tables=False,
            ),
        )
    )

    m4f_flags = (
        "-mcpu=cortex-m4",
        "-mthumb",
        "-mfpu=fpv4-sp-d16",
        "-mfloat-abi=hard",
    )
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv7em-fpu{opt}",
                target="armv7em-fpu",
                arch="arm",
                compiler_family="arm",
                target_flags=m4f_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables",),
                linker_script="linker_arm.ld",
                exidx_merge=True,
                expects_vfp=True,
            )
            for opt in ("-O0", "-Og", "-Os", "-Ofast")
        ]
    )
    cells.extend(
        (
            CorpusCell(
                cell_id="armv7em-fpu-Os-lto",
                target="armv7em-fpu",
                arch="arm",
                compiler_family="arm",
                target_flags=m4f_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-flto"),
                linker_script="linker_arm.ld",
                extra_ldflags=("-flto",),
                exidx_merge=True,
                expects_vfp=True,
            ),
            CorpusCell(
                cell_id="armv7em-fpu-Os-ehabi-only",
                target="armv7em-fpu",
                arch="arm",
                compiler_family="arm",
                target_flags=m4f_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables",),
                linker_script="linker_arm.ld",
                strip_mode="no-debug-frame",
                exidx_merge=True,
                expects_vfp=True,
            ),
        )
    )

    m33_flags = ("-mcpu=cortex-m33", "-mthumb", "-mfloat-abi=soft")
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv8m-mainline{opt}",
                target="armv8m-mainline",
                arch="arm",
                compiler_family="arm",
                target_flags=m33_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables", "-fshrink-wrap"),
                linker_script="linker_arm.ld",
                exidx_merge=True,
            )
            for opt in ("-Og", "-O2", "-Os", "-Ofast")
        ]
    )

    a9_flags = ("-mcpu=cortex-a9", "-marm", "-mfloat-abi=soft")
    cells.extend(
        [
            CorpusCell(
                cell_id=f"armv7a-a32{opt}",
                target="armv7a-a32",
                arch="arm",
                compiler_family="arm",
                target_flags=a9_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables",),
                linker_script="linker_arm.ld",
                exidx_merge=True,
                allow_frame_pointer=False,
            )
            for opt in ("-O2", "-Os", "-Ofast")
        ]
    )
    cells.append(
        CorpusCell(
            cell_id="armv7a-a32-Os-nomerge-exidx",
            target="armv7a-a32",
            arch="arm",
            compiler_family="arm",
            target_flags=a9_flags,
            opt_flag="-Os",
            extra_cflags=("-funwind-tables",),
            linker_script="linker_arm.ld",
            extra_ldflags=("-Wl,--no-merge-exidx-entries",),
            exidx_merge=False,
            allow_frame_pointer=False,
        )
    )

    rv32_flags = ("-march=rv32imac_zicsr", "-mabi=ilp32")
    cells.extend(
        [
            CorpusCell(
                cell_id=f"rv32-ilp32{opt}",
                target="rv32-ilp32",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv32_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables", "-mno-save-restore"),
                linker_script="linker_riscv.ld",
            )
            for opt in ("-O0", "-Og")
        ]
    )
    cells.extend(
        (
            CorpusCell(
                cell_id="rv32-ilp32-O2-async",
                target="rv32-ilp32",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv32_flags,
                opt_flag="-O2",
                extra_cflags=(
                    "-fasynchronous-unwind-tables",
                    "-mno-save-restore",
                    "-fshrink-wrap",
                ),
                linker_script="linker_riscv.ld",
            ),
            CorpusCell(
                cell_id="rv32-ilp32-Os-saverestore",
                target="rv32-ilp32",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv32_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-msave-restore"),
                linker_script="linker_riscv.ld",
                expects_save_restore=True,
            ),
            CorpusCell(
                cell_id="rv32-ilp32-Ofast-omitfp",
                target="rv32-ilp32",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv32_flags,
                opt_flag="-Ofast",
                extra_cflags=(
                    "-funwind-tables",
                    "-mno-save-restore",
                    "-fomit-frame-pointer",
                ),
                linker_script="linker_riscv.ld",
            ),
            CorpusCell(
                cell_id="rv32-ilp32-Os-lto",
                target="rv32-ilp32",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv32_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-mno-save-restore", "-flto"),
                linker_script="linker_riscv.ld",
                extra_ldflags=("-flto",),
            ),
            CorpusCell(
                cell_id="rv32-ilp32-Os-stripped",
                target="rv32-ilp32",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv32_flags,
                opt_flag="-Os",
                extra_cflags=(
                    "-fno-unwind-tables",
                    "-mno-save-restore",
                    "-fomit-frame-pointer",
                ),
                linker_script="linker_riscv.ld",
                strip_mode="stripped",
                expects_unwind_tables=False,
            ),
        )
    )

    rv64_flags = ("-march=rv64imac_zicsr", "-mabi=lp64", "-mcmodel=medany")
    cells.extend(
        [
            CorpusCell(
                cell_id=f"rv64-lp64{opt}",
                target="rv64-lp64",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv64_flags,
                opt_flag=opt,
                extra_cflags=("-funwind-tables", "-mno-save-restore"),
                linker_script="linker_riscv.ld",
            )
            for opt in ("-O0", "-Og")
        ]
    )
    cells.extend(
        (
            CorpusCell(
                cell_id="rv64-lp64-O2-async",
                target="rv64-lp64",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv64_flags,
                opt_flag="-O2",
                extra_cflags=(
                    "-fasynchronous-unwind-tables",
                    "-mno-save-restore",
                    "-fshrink-wrap",
                ),
                linker_script="linker_riscv.ld",
            ),
            CorpusCell(
                cell_id="rv64-lp64-Os-saverestore",
                target="rv64-lp64",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv64_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-msave-restore"),
                linker_script="linker_riscv.ld",
                expects_save_restore=True,
            ),
            CorpusCell(
                cell_id="rv64-lp64-Ofast-omitfp",
                target="rv64-lp64",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv64_flags,
                opt_flag="-Ofast",
                extra_cflags=(
                    "-funwind-tables",
                    "-mno-save-restore",
                    "-fomit-frame-pointer",
                ),
                linker_script="linker_riscv.ld",
            ),
            CorpusCell(
                cell_id="rv64-lp64-Os-lto",
                target="rv64-lp64",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv64_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-mno-save-restore", "-flto"),
                linker_script="linker_riscv.ld",
                extra_ldflags=("-flto",),
            ),
            CorpusCell(
                cell_id="rv64-lp64-Os-eh-frame-hdr",
                target="rv64-lp64",
                arch="riscv",
                compiler_family="riscv",
                target_flags=rv64_flags,
                opt_flag="-Os",
                extra_cflags=("-funwind-tables", "-mno-save-restore"),
                linker_script="linker_riscv.ld",
                inject_eh_frame_hdr=True,
            ),
        )
    )
    return tuple(cells)


def _run_tool(cmd: Sequence[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "unknown error"
        raise CorpusBuildError(
            f"command failed ({proc.returncode}): {cmd[0]}: {detail}"
        )


def _inject_eh_frame_hdr(
    elf_path: Path, toolchain: ToolchainPaths, scratch: Path
) -> None:
    elf = ElfImage.from_path(elf_path)
    if elf is None:
        raise CorpusBuildError(f"failed to reload ELF for .eh_frame_hdr: {elf_path}")
    max_rom_end = max(
        (
            sec.address + len(sec.data)
            for sec in elf.sections
            if sec.flags & 0x2 and sec.address >= 0x80000000
        ),
        default=0x80010000,
    )
    hdr_addr = (max_rom_end + 15) & ~15
    eh_sec = elf.section(".eh_frame")
    if eh_sec is None or not eh_sec.data:
        raise CorpusBuildError("missing .eh_frame for .eh_frame_hdr injection")
    order = "<" if elf.endian == "little" else ">"
    data = eh_sec.data
    cursor = 0
    cie_encs: dict[int, int] = {}
    pairs: list[tuple[int, int]] = []
    while cursor + 4 <= len(data):
        unit_offset = cursor
        length = struct.unpack_from(f"{order}I", data, cursor)[0]
        if length == 0:
            break
        body = cursor + 4
        if body + length > len(data):
            break
        cie_id = struct.unpack_from(f"{order}I", data, body)[0]
        if cie_id == 0:
            aug_end = data.find(b"\x00", body + 5, body + length)
            enc = DW_EH_PE_PCREL | DW_EH_PE_SDATA4
            if aug_end >= 0:
                aug = data[body + 5 : aug_end].decode("ascii", errors="ignore")
                pos = aug_end + 1
                for _ in range(2):
                    while pos < body + length and data[pos] & 0x80:
                        pos += 1
                    pos += 1
                pos += 1
                if "z" in aug and pos < body + length:
                    aug_len = 0
                    shift = 0
                    while pos < body + length:
                        b = data[pos]
                        pos += 1
                        aug_len |= (b & 0x7F) << shift
                        if not b & 0x80:
                            break
                        shift += 7
                    if "R" in aug and pos < body + length:
                        enc = data[pos + aug_len - 1]
            cie_encs[unit_offset] = enc
        else:
            cie_offset = body - cie_id
            enc = cie_encs.get(cie_offset, DW_EH_PE_PCREL | DW_EH_PE_SDATA4)
            loc_addr = eh_sec.address + body + 4
            fmt = enc & 0x0F
            rel = enc & 0x70
            if fmt == DW_EH_PE_SDATA4:
                raw_val = struct.unpack_from(f"{order}i", data, body + 4)[0]
            elif fmt == DW_EH_PE_UDATA4:
                raw_val = struct.unpack_from(f"{order}I", data, body + 4)[0]
            elif fmt == 0x00 and elf.pointer_size == 8:
                raw_val = struct.unpack_from(f"{order}Q", data, body + 4)[0]
            elif fmt == 0x00:
                raw_val = struct.unpack_from(f"{order}I", data, body + 4)[0]
            else:
                raw_val = struct.unpack_from(f"{order}i", data, body + 4)[0]
            start_pc = (loc_addr + raw_val) if rel == DW_EH_PE_PCREL else raw_val
            if start_pc > 0:
                pairs.append((start_pc, eh_sec.address + unit_offset))
        cursor = body + length
    if not pairs:
        raise CorpusBuildError("no FDE entries parsed for .eh_frame_hdr")
    pairs.sort(key=lambda item: item[0])
    hdr_blob = struct.pack(
        f"{order}BBBBiI",
        1,
        DW_EH_PE_SDATA4 | DW_EH_PE_PCREL,
        DW_EH_PE_UDATA4,
        DW_EH_PE_SDATA4 | DW_EH_PE_DATAREL,
        eh_sec.address - (hdr_addr + 4),
        len(pairs),
    ) + b"".join(
        struct.pack(f"{order}ii", start_pc - hdr_addr, fde_va - hdr_addr)
        for start_pc, fde_va in pairs
    )
    hdr_bin = scratch / f"{elf_path.stem}.eh_frame_hdr.bin"
    hdr_bin.write_bytes(hdr_blob)
    _run_tool(
        [
            str(toolchain.objcopy),
            "--add-section",
            f".eh_frame_hdr={hdr_bin}",
            "--set-section-flags",
            ".eh_frame_hdr=alloc,readonly",
            "--change-section-address",
            f".eh_frame_hdr={hdr_addr:#x}",
            str(elf_path),
        ]
    )


def _apply_strip_mode(
    elf_path: Path, cell: CorpusCell, toolchain: ToolchainPaths
) -> None:
    removals: list[str] = []
    if cell.strip_mode == "no-debug-frame":
        removals = ["--remove-section=.debug_frame"]
    elif cell.strip_mode == "no-exidx":
        removals = ["--remove-section=.ARM.exidx", "--remove-section=.ARM.extab"]
    elif cell.strip_mode == "no-eh-frame":
        removals = ["--remove-section=.eh_frame", "--remove-section=.eh_frame_hdr"]
    elif cell.strip_mode == "stripped":
        removals = [
            "--remove-section=.debug_frame",
            "--remove-section=.eh_frame",
            "--remove-section=.eh_frame_hdr",
            "--remove-section=.ARM.exidx",
            "--remove-section=.ARM.extab",
        ]
    if removals:
        _run_tool([str(toolchain.objcopy), *removals, str(elf_path)])


def validate_elf_artifact(
    elf_path: Path,
    cell: CorpusCell,
    toolchain_version: str,
    cflags: tuple[str, ...],
    ldflags: tuple[str, ...],
    relpath: str,
) -> BuiltArtifact:
    """Validate ELF structure, symbols, unwind tables, and return manifest metadata."""
    data = elf_path.read_bytes()
    elf = ElfImage.from_bytes(data)
    if elf is None:
        raise CorpusBuildError(f"{cell.cell_id}: invalid ELF {elf_path}")
    text = elf.section(".text")
    if text is None or not text.data:
        raise CorpusBuildError(f"{cell.cell_id}: missing or empty .text section")
    cpu = cpu_of(elf)
    if cpu.reason != "ok":
        raise CorpusBuildError(f"{cell.cell_id}: cpu_of rejected ELF: {cpu.reason}")
    entry_pc = elf.symbol_address("fuzz_entry")
    root_pc = elf.symbol_address("fuzz_root_sentinel")
    stack_low = elf.symbol_address("__stack_low")
    stack_high = elf.symbol_address("__stack_high")
    if (
        entry_pc is None
        or root_pc is None
        or stack_low is None
        or stack_high is None
        or stack_high <= stack_low
    ):
        raise CorpusBuildError(f"{cell.cell_id}: missing required entry/stack symbols")

    metadata = UnwindMetadata.from_elf(elf)
    present_unwind = tuple(
        name for name in UNWIND_SECTIONS if elf.section_data(name) is not None
    )
    if cell.strip_mode == "full" and cell.expects_unwind_tables:
        if cell.arch == "arm" and ".ARM.exidx" not in present_unwind:
            raise CorpusBuildError(f"{cell.cell_id}: missing expected .ARM.exidx")
        if cell.arch == "riscv" and not (
            ".eh_frame" in present_unwind or ".debug_frame" in present_unwind
        ):
            raise CorpusBuildError(f"{cell.cell_id}: missing expected RISC-V CFI")
    if cell.inject_eh_frame_hdr:
        if ".eh_frame_hdr" not in present_unwind:
            raise CorpusBuildError(f"{cell.cell_id}: missing .eh_frame_hdr")
        for cfi in metadata.cfi_tables:
            if cfi.index_error is not None:
                raise CorpusBuildError(
                    f"{cell.cell_id}: .eh_frame_hdr rejected: {cfi.index_error}"
                )

    digest = hashlib.sha256(data).hexdigest()
    return BuiltArtifact(
        cell_id=cell.cell_id,
        target=cell.target,
        arch=cell.arch,
        elf_relpath=relpath,
        sha256=digest,
        compiler_version=toolchain_version,
        cflags=cflags,
        ldflags=ldflags,
        strip_mode=cell.strip_mode,
        exidx_merge=cell.exidx_merge,
        sections=present_unwind,
        text_size=len(text.data),
        entry_pc=entry_pc,
        root_sentinel_pc=root_pc,
        stack_low=stack_low,
        stack_high=stack_high,
        expects_unwind_tables=cell.expects_unwind_tables,
        expects_vfp=cell.expects_vfp,
        expects_save_restore=cell.expects_save_restore,
        allow_frame_pointer=cell.allow_frame_pointer,
    )


def build_cell(
    cell: CorpusCell,
    *,
    toolchain: ToolchainPaths,
    out_elf: Path,
    scratch: Path,
) -> BuiltArtifact:
    """Compile, link, optionally strip/index, and validate one corpus cell."""
    out_elf.parent.mkdir(parents=True, exist_ok=True)
    asm_source = TARGETS_DIR / ("leaf_arm.S" if cell.arch == "arm" else "leaf_riscv.S")
    linker_path = CORPUS_DIR / cell.linker_script
    sources = [str(TARGETS_DIR / name) for name in C_SOURCES] + [str(asm_source)]
    cflags = (
        *cell.target_flags,
        cell.opt_flag,
        "-g",
        "-Wall",
        "-Wextra",
        "-ffunction-sections",
        *cell.extra_cflags,
    )
    ldflags = (
        "-nostdlib",
        "-nostartfiles",
        f"-T{linker_path}",
        *cell.extra_ldflags,
        "-lgcc",
    )
    cmd = [
        str(toolchain.gcc),
        *cflags,
        f"-I{TARGETS_DIR}",
        *sources,
        *ldflags,
        "-o",
        str(out_elf),
    ]
    _run_tool(cmd)
    if cell.inject_eh_frame_hdr:
        _inject_eh_frame_hdr(out_elf, toolchain, scratch)
    _apply_strip_mode(out_elf, cell, toolchain)
    return validate_elf_artifact(
        out_elf,
        cell,
        toolchain.version,
        cflags,
        ldflags,
        f"{cell.target}/{out_elf.name}",
    )


def build_corpus(
    output_dir: Path,
    cells: Sequence[CorpusCell] | None = None,
) -> Path:
    """Compile all *cells* atomically and publish ``manifest.json`` on full success."""
    selected = tuple(cells) if cells is not None else default_matrix()
    if not selected:
        raise CorpusBuildError("corpus cell matrix is empty")
    families: set[CompilerFamily] = {cell.compiler_family for cell in selected}
    toolchains: dict[CompilerFamily, ToolchainPaths] = {}
    for family in ("arm", "riscv"):
        if family in families:
            toolchains[family] = resolve_toolchain(family)

    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=output_dir) as tmp:
        stage_dir = Path(tmp)
        scratch = stage_dir / "_scratch"
        scratch.mkdir()
        artifacts: list[BuiltArtifact] = []
        for cell in selected:
            elf_out = stage_dir / cell.target / f"{cell.cell_id}.elf"
            artifact = build_cell(
                cell,
                toolchain=toolchains[cell.compiler_family],
                out_elf=elf_out,
                scratch=scratch,
            )
            artifacts.append(artifact)

        for artifact in artifacts:
            src = stage_dir / artifact.elf_relpath
            dst = output_dir / artifact.elf_relpath
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))

        manifest_payload: dict[str, Any] = {
            "version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "artifacts": [asdict(item) for item in artifacts],
        }
        tmp_manifest = stage_dir / "manifest.json"
        tmp_manifest.write_text(json.dumps(manifest_payload, indent=2) + "\n")
        final_manifest = output_dir / "manifest.json"
        os.replace(tmp_manifest, final_manifest)
        return final_manifest


def load_manifest(manifest_path: Path) -> tuple[BuiltArtifact, ...]:
    """Load validated ``BuiltArtifact`` entries from a ``manifest.json`` file."""
    payload = json.loads(manifest_path.read_text())
    return tuple(
        BuiltArtifact(
            cell_id=item["cell_id"],
            target=item["target"],
            arch=item["arch"],
            elf_relpath=item["elf_relpath"],
            sha256=item["sha256"],
            compiler_version=item["compiler_version"],
            cflags=tuple(item["cflags"]),
            ldflags=tuple(item["ldflags"]),
            strip_mode=item["strip_mode"],
            exidx_merge=item["exidx_merge"],
            sections=tuple(item["sections"]),
            text_size=int(item["text_size"]),
            entry_pc=int(item["entry_pc"]),
            root_sentinel_pc=int(item["root_sentinel_pc"]),
            stack_low=int(item["stack_low"]),
            stack_high=int(item["stack_high"]),
            expects_unwind_tables=bool(item["expects_unwind_tables"]),
            expects_vfp=bool(item["expects_vfp"]),
            expects_save_restore=bool(item["expects_save_restore"]),
            allow_frame_pointer=bool(item["allow_frame_pointer"]),
        )
        for item in payload["artifacts"]
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for building the differential fuzzing corpus."""
    parser = argparse.ArgumentParser(description="Build GDR unwind fuzzing corpus")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "ci" / ".cache" / "fuzz" / "corpus",
        help="Destination directory for compiled ELFs and manifest.json",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        help="Optional target name filter (repeatable)",
    )
    args = parser.parse_args(argv)
    cells = default_matrix()
    if args.targets:
        wanted = set(args.targets)
        cells = tuple(cell for cell in cells if cell.target in wanted)
    try:
        manifest = build_corpus(args.output, cells)
    except CorpusBuildError as exc:
        print(f"[corpus-build] error: {exc}", file=sys.stderr)
        return 1
    print(f"[corpus-build] published {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
