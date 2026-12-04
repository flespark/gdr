"""Build and publish standalone RTOS initial-stack initializer ELFs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Literal

from core.elf import ElfImage, cpu_of

from ..build import (
    CORPUS_DIR,
    ROOT,
    CompilerFamily,
    CorpusBuildError,
    ToolchainPaths,
    resolve_toolchain,
)

SLICE_DIR = Path(__file__).resolve().parent
OPT_FLAGS = ("-O0", "-Og", "-O2", "-Os", "-Ofast")
MANIFEST_VERSION = 1

Rtos = Literal["rtthread", "freertos"]


@dataclass(frozen=True)
class SliceCell:
    """Cross-compilation options for one RTOS port and optimization level."""

    rtos: Rtos
    target: str
    isa: str
    variant: str
    target_flags: tuple[str, ...]
    opt_flag: str = "-O0"
    fpu: bool = False
    macros: dict[str, str] = field(default_factory=dict)

    @property
    def slice_id(self) -> str:
        """Return the unique matrix identifier for this cell."""
        return f"{self.rtos}-{self.isa}-{self.variant}-{self.opt_flag.lstrip('-')}"

    @property
    def arch(self) -> CompilerFamily:
        """Return the cross-compiler family for the target ISA."""
        return "riscv" if self.isa.startswith("riscv") else "arm"

    @property
    def init_symbol(self) -> str:
        """Return the initializer's ELF function name."""
        return (
            "rt_hw_stack_init" if self.rtos == "rtthread" else "pxPortInitialiseStack"
        )

    @property
    def arg_convention(self) -> tuple[str, ...]:
        """Return the ordered initializer ABI parameters."""
        if self.rtos == "rtthread":
            return ("tentry", "parameter", "stack_addr", "texit")
        if self.isa == "armv8-m.mainline":
            return ("pxTopOfStack", "pxEndOfStack", "pxCode", "pvParameters")
        return ("pxTopOfStack", "pxCode", "pvParameters")

    @property
    def expected_fill_byte(self) -> int:
        """Return the byte the RTOS writes before invoking the initializer."""
        return 0x23 if self.rtos == "rtthread" else 0xA5


@dataclass(frozen=True)
class BuiltSliceArtifact:
    """Manifest metadata for a linked and validated initializer ELF."""

    slice_id: str
    rtos: Rtos
    target: str
    isa: str
    arch: CompilerFamily
    variant: str
    opt_flag: str
    cflags: tuple[str, ...]
    elf_relpath: str
    init_symbol: str
    arg_convention: tuple[str, ...]
    expected_fill_byte: int
    fpu: bool
    macros: dict[str, str]
    compiler_version: str
    sha256: str


def _arm_cell(
    rtos: Rtos,
    target: str,
    isa: str,
    cpu: str,
    variant: str = "basic",
    *,
    fpu: str | None = None,
    float_abi: str = "soft",
) -> SliceCell:
    target_flags = (
        f"-mcpu={cpu}",
        "-marm" if isa == "armv7-a" else "-mthumb",
        f"-mfloat-abi={float_abi}",
        *((f"-mfpu={fpu}",) if fpu else ()),
    )
    macros: dict[str, str] = {}
    if rtos == "freertos" and isa == "armv8-m.mainline":
        macros = {
            "configENABLE_FPU": "1" if fpu else "0",
            "configENABLE_MPU": "0",
            "configENABLE_TRUSTZONE": "0",
            "configENABLE_MVE": "0",
        }
    return SliceCell(
        rtos, target, isa, variant, target_flags, fpu=bool(fpu), macros=macros
    )


def default_slice_matrix() -> tuple[SliceCell, ...]:
    """Return the supported standalone ports across all five GCC optimizations."""
    ports: list[SliceCell] = []
    for rtos in ("rtthread", "freertos"):
        ports.extend(
            (
                _arm_cell(rtos, "microbit", "armv6-m", "cortex-m0"),
                _arm_cell(rtos, "mps2-an385", "armv7-m", "cortex-m3"),
                _arm_cell(
                    rtos,
                    "mps2-an386",
                    "armv7e-m",
                    "cortex-m4",
                    "softfp" if rtos == "freertos" else "basic",
                    fpu="fpv4-sp-d16" if rtos == "freertos" else None,
                    float_abi="softfp" if rtos == "freertos" else "soft",
                ),
                _arm_cell(
                    rtos,
                    "mps2-an386",
                    "armv7e-m",
                    "cortex-m4",
                    "fpu",
                    fpu="fpv4-sp-d16",
                    float_abi="hard",
                ),
                _arm_cell(rtos, "mps2-an505", "armv8-m.mainline", "cortex-m33"),
                _arm_cell(
                    rtos,
                    "mps2-an505",
                    "armv8-m.mainline",
                    "cortex-m33",
                    "fpu",
                    fpu="fpv5-sp-d16",
                    float_abi="hard",
                ),
            )
        )
    ports.append(_arm_cell("rtthread", "cortex-a9", "armv7-a", "cortex-a9", "lwp"))
    for xlen, abi in ((32, "ilp32"), (64, "lp64")):
        target = f"rv{xlen}"
        isa = f"riscv{xlen}"
        flags = (
            f"-march={target}imac_zicsr",
            f"-mabi={abi}",
            "-mcmodel=medany",
            "-msmall-data-limit=0",
            "-mno-relax",
        )
        ports.extend(
            (
                SliceCell("rtthread", target, isa, "basic", flags),
                SliceCell("freertos", target, isa, "asm", flags),
                SliceCell(
                    "freertos", target, isa, "c", flags, macros={"SLICE_C_INIT": "1"}
                ),
            )
        )
    return tuple(
        replace(port, opt_flag=opt, macros=dict(port.macros))
        for port in ports
        for opt in OPT_FLAGS
    )


def _build_slice(
    cell: SliceCell, toolchain: ToolchainPaths, out_elf: Path
) -> BuiltSliceArtifact:
    sources = [SLICE_DIR / f"{cell.rtos}_{cell.arch}.S"]
    if cell.variant != "asm":
        sources.append(SLICE_DIR / f"{cell.rtos}_{cell.arch}.c")
    opt_flags = (cell.opt_flag,)
    if cell.opt_flag in ("-O2", "-Os", "-Ofast"):
        opt_flags += ("-fomit-frame-pointer",)
    cflags = (
        *cell.target_flags,
        *opt_flags,
        "-g3",
        "-Wall",
        "-Wextra",
        "-ffreestanding",
        "-ffunction-sections",
        *(f"-D{name}={value}" for name, value in sorted(cell.macros.items())),
    )
    linker_script = CORPUS_DIR / f"linker_{cell.arch}.ld"
    cmd = [
        str(toolchain.gcc),
        *cflags,
        *(str(source) for source in sources),
        "-nostdlib",
        "-nostartfiles",
        f"-T{linker_script}",
        f"-Wl,-e,{cell.init_symbol}",
        "-o",
        str(out_elf),
    ]
    env = {
        name: value
        for name, value in os.environ.items()
        if not any(
            secret in name.upper() for secret in ("KEY", "SECRET", "TOKEN", "PASSWORD")
        )
    }
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise CorpusBuildError(
            f"{cell.slice_id}: GCC exited {proc.returncode}: {detail}"
        )

    data = out_elf.read_bytes()
    elf = ElfImage.from_bytes(data)
    if elf is None:
        raise CorpusBuildError(f"{cell.slice_id}: invalid ELF")
    cpu = cpu_of(elf)
    if (cpu.family, cpu.isa, cpu.reason) != (cell.arch, cell.isa, "ok"):
        raise CorpusBuildError(f"{cell.slice_id}: unexpected ELF CPU {cpu}")
    address = elf.symbol_address(cell.init_symbol)
    if address is None or not elf.is_code(address):
        raise CorpusBuildError(
            f"{cell.slice_id}: missing executable {cell.init_symbol}"
        )
    sha256 = hashlib.sha256(data).hexdigest()
    return BuiltSliceArtifact(
        slice_id=cell.slice_id,
        rtos=cell.rtos,
        target=cell.target,
        isa=cell.isa,
        arch=cell.arch,
        variant=cell.variant,
        opt_flag=cell.opt_flag,
        cflags=cflags,
        elf_relpath=f"elf/{sha256}.elf",
        init_symbol=cell.init_symbol,
        arg_convention=cell.arg_convention,
        expected_fill_byte=cell.expected_fill_byte,
        fpu=cell.fpu,
        macros=dict(cell.macros),
        compiler_version=toolchain.version,
        sha256=sha256,
    )


def build_rtos_slices(
    output_dir: Path, cells: Sequence[SliceCell] | None = None
) -> Path:
    """Publish the manifest after every selected cell links and validates."""
    selected = tuple(cells) if cells is not None else default_slice_matrix()
    if not selected or len({cell.slice_id for cell in selected}) != len(selected):
        raise CorpusBuildError("slice matrix must contain unique cells")
    architectures: set[CompilerFamily] = {cell.arch for cell in selected}
    toolchains = {arch: resolve_toolchain(arch) for arch in sorted(architectures)}

    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=output_dir) as tmp:
        stage_dir = Path(tmp)
        artifacts = [
            _build_slice(cell, toolchains[cell.arch], stage_dir / f"{index}.elf")
            for index, cell in enumerate(selected)
        ]
        staged_manifest = stage_dir / "manifest.json"
        staged_manifest.write_text(
            json.dumps(
                {
                    "version": MANIFEST_VERSION,
                    "artifacts": [asdict(item) for item in artifacts],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        # NOTE: Digest paths preserve the ELFs referenced by older manifests.
        (output_dir / "elf").mkdir(exist_ok=True)
        for index, artifact in enumerate(artifacts):
            os.replace(stage_dir / f"{index}.elf", output_dir / artifact.elf_relpath)
        manifest = output_dir / "manifest.json"
        os.replace(staged_manifest, manifest)
        return manifest


def load_slice_manifest(path: Path) -> tuple[BuiltSliceArtifact, ...]:
    """Read compiled slice metadata from a versioned manifest."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload["version"] != MANIFEST_VERSION:
        raise CorpusBuildError(f"{path}: unsupported slice manifest version")

    artifacts: list[BuiltSliceArtifact] = []
    for item in payload["artifacts"]:
        item["cflags"] = tuple(item["cflags"])
        item["arg_convention"] = tuple(item["arg_convention"])
        artifacts.append(BuiltSliceArtifact(**item))
    return tuple(artifacts)


def main(argv: Sequence[str] | None = None) -> int:
    """Build the full slice matrix and print the published manifest path."""
    parser = argparse.ArgumentParser(description="Build GDR RTOS initial-stack slices")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "ci" / ".cache" / "fuzz" / "rtos_slices",
        help="output directory for ELF files and manifest.json",
    )
    args = parser.parse_args(argv)
    try:
        manifest = build_rtos_slices(args.output)
    except (CorpusBuildError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
