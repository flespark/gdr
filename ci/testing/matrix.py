"""Explicit firmware coordinates shared by local and hosted verification."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .cache import CACHE


@dataclass(frozen=True)
class Lane:
    """One kernel, board and configuration; never a host path."""

    rtos: str
    target: str
    version: str
    variant: str = ""

    @property
    def key(self) -> str:
        return "/".join(
            filter(None, (self.rtos, self.target, self.version, self.variant))
        )

    @property
    def directory(self) -> Path:
        return CACHE / "fixtures" / self.key

    @property
    def architecture(self) -> str:
        if "rv32" in self.target:
            return "riscv:rv32"
        if "rv64" in self.target:
            return "riscv:rv64"
        return "arm"

    @property
    def qemu(self) -> str | None:
        if self.variant == "snapshot":
            return None
        return {
            "arm": "qemu-system-arm",
            "riscv:rv32": "qemu-system-riscv32",
            "riscv:rv64": "qemu-system-riscv64",
        }[self.architecture]

    @property
    def tag(self) -> str:
        if self.rtos == "bare":
            return "bare"
        if self.rtos == "rtthread":
            return f"v{self.version}"
        return "V10.3.1-kernel-only" if self.version == "10.3.1" else f"V{self.version}"

    @property
    def artifacts(self) -> tuple[str, ...]:
        if self.variant == "eh-frame":
            return (
                "unwind.elf",
                "unwind.bin",
                "frames.txt",
                "unwind_hdr.elf",
                "unwind_hdr.bin",
                "hdr_frames.txt",
                "unwind_reloc.elf",
                "unwind_reloc.sym.elf",
                "unwind_reloc.bin",
                "reloc_frames.txt",
            )
        if self.variant == "snapshot":
            return ("freertos.elf", "snapshot_heap.elf")
        if self.rtos == "freertos":
            return ("freertos.elf", "freertos.bin")
        if self.target in {"rv32", "rv64"}:
            return ("rtthread.elf", "rtthread.bin", ".debug-macros")
        return ("rtthread.elf", ".debug-macros")


FREERTOS_CONFIG_VARIANTS = (
    "base",
    "full",
    "static-only",
    "static-dynamic",
    "trace-off",
    "heap-1",
    "heap-2",
    "heap-3",
    "heap-5",
    "heap-protector",
    "registry-0",
    "pend-callback",
    "streams",
    "tick16",
)
RTTHREAD_ARM_PORTS = (
    Lane("rtthread", "microbit", "4.0.5"),
    Lane("rtthread", "mps2-an385", "4.0.5"),
    Lane("rtthread", "mps2-an386", "4.0.5", "soft"),
    Lane("rtthread", "mps2-an386", "4.0.5", "softfp"),
    Lane("rtthread", "mps2-an386", "4.0.5", "fpu"),
    Lane("rtthread", "mps2-an505", "4.0.5"),
    Lane("rtthread", "mps2-an505", "4.0.5", "fpu"),
)
RTTHREAD_A9 = tuple(
    Lane("rtthread", "cortex-a9", v)
    for v in (
        "3.1.0",
        "3.1.1",
        "3.1.2",
        "3.1.3",
        "3.1.4",
        "3.1.5",
        "4.0.0",
        "4.0.5",
        "4.1.1",
    )
)
RTTHREAD_RV32 = (Lane("rtthread", "rv32", "4.0.5"),)
RTTHREAD_RV64 = tuple(
    Lane("rtthread", "rv64", v) for v in ("4.0.4", "4.0.5", "4.1.0", "4.1.1")
)
RTTHREAD_RISCV = RTTHREAD_RV32 + RTTHREAD_RV64
RTTHREAD_PORTS = RTTHREAD_ARM_PORTS + RTTHREAD_RV32

FREERTOS_SNAPSHOT = (Lane("freertos", "mps2-an521", "11.1.0", "snapshot"),)
FREERTOS_CONFIG = tuple(
    Lane("freertos", "mps2-an385", "10.3.1", v) for v in FREERTOS_CONFIG_VARIANTS
)

FREERTOS_ARM_VERSION = (
    *(Lane("freertos", "mps2-an385", v, "base") for v in ("10.4.6", "10.5.1")),
    *(
        Lane("freertos", "mps2-an385", "11.1.0", v)
        for v in (
            "base",
            "full",
            "heap-protector",
            "heap-2",
            "heap-5-protector",
            "streams",
            "pend-callback",
            "tick16",
        )
    ),
)
FREERTOS_ARM_M0 = (Lane("freertos", "microbit", "11.1.0", "full"),)
FREERTOS_ARM_M4 = (
    Lane("freertos", "mps2-an386", "11.3.1", "soft"),
    Lane("freertos", "mps2-an386", "11.3.1", "softfp"),
    Lane("freertos", "mps2-an386", "11.3.1", "fpu"),
)
FREERTOS_ARM_M33 = (
    Lane("freertos", "mps2-an505", "11.3.1", "full"),
    Lane("freertos", "mps2-an505", "11.3.1", "fpu"),
)
FREERTOS_ARM_SMP_MPU = (
    Lane("freertos", "mps2-an521", "11.3.1", "smp"),
    Lane("freertos", "mps2-an521", "11.3.1", "mpu"),
)
FREERTOS_RV32 = (
    Lane("freertos", "qemu-virt-rv32", "10.3.1", "base"),
    Lane("freertos", "qemu-virt-rv32", "10.4.6", "base"),
    Lane("freertos", "qemu-virt-rv32", "11.1.0", "base"),
    Lane("freertos", "qemu-virt-rv32", "11.3.1", "base"),
)
FREERTOS_RV64 = (
    Lane("freertos", "qemu-virt-rv64", "10.4.6", "rv64"),
    Lane("freertos", "qemu-virt-rv64", "11.1.0", "rv64"),
    Lane("freertos", "qemu-virt-rv64", "11.3.1", "rv64"),
)
FREERTOS_VERSION = (
    *FREERTOS_ARM_VERSION[:2],
    Lane("freertos", "qemu-virt-rv32", "10.3.1", "base"),
    Lane("freertos", "qemu-virt-rv32", "10.4.6", "base"),
    Lane("freertos", "qemu-virt-rv64", "10.4.6", "rv64"),
    Lane("freertos", "qemu-virt-rv32", "11.3.1", "base"),
    Lane("freertos", "qemu-virt-rv64", "11.3.1", "rv64"),
    *FREERTOS_ARM_VERSION[2:],
)
FREERTOS_PORTS = (
    *FREERTOS_ARM_M0,
    *FREERTOS_ARM_M4,
    *FREERTOS_ARM_M33,
    *FREERTOS_ARM_SMP_MPU,
    Lane("freertos", "qemu-virt-rv32", "11.1.0", "base"),
    Lane("freertos", "qemu-virt-rv64", "11.1.0", "rv64"),
    *FREERTOS_SNAPSHOT,
)
BARE = (Lane("bare", "qemu-virt-rv64", "none", "eh-frame"),)

# Optimization lanes reuse an existing config variant and append the requested
# optimization level to its name; the builders split the suffix so the config,
# port and patch selection stay byte-identical to the -O0/-Og baselines.
FREERTOS_OPT = (
    Lane("freertos", "mps2-an385", "11.1.0", "full-os"),
    Lane("freertos", "mps2-an505", "11.3.1", "fpu-os"),
    Lane("freertos", "qemu-virt-rv32", "11.1.0", "base-os"),
)
RTTHREAD_OPT = (
    Lane("rtthread", "mps2-an385", "4.0.5", "os"),
    Lane("rtthread", "mps2-an505", "4.0.5", "fpu-os"),
    Lane("rtthread", "rv32", "4.0.5", "o2"),
)
OPT_LANES = FREERTOS_OPT + RTTHREAD_OPT

GROUPS = {
    "rtthread-arm-ports": RTTHREAD_ARM_PORTS,
    "rtthread-a9": RTTHREAD_A9,
    "rtthread-rv32": RTTHREAD_RV32,
    "rtthread-rv64": RTTHREAD_RV64,
    "rtthread-riscv": RTTHREAD_RISCV,
    "rtthread-opt": RTTHREAD_OPT,
    "rtthread-ports": RTTHREAD_PORTS,
    "freertos-snapshot": FREERTOS_SNAPSHOT,
    "freertos-config": FREERTOS_CONFIG,
    "freertos-arm-version": FREERTOS_ARM_VERSION,
    "freertos-arm-m0": FREERTOS_ARM_M0,
    "freertos-arm-m4": FREERTOS_ARM_M4,
    "freertos-arm-m33": FREERTOS_ARM_M33,
    "freertos-arm-smp-mpu": FREERTOS_ARM_SMP_MPU,
    "freertos-rv32": FREERTOS_RV32,
    "freertos-rv64": FREERTOS_RV64,
    "freertos-opt": FREERTOS_OPT,
    "freertos-version": FREERTOS_VERSION,
    "freertos-ports": FREERTOS_PORTS,
    "opt": OPT_LANES,
    "bare": BARE,
    "gdb12": (Lane("rtthread", "cortex-a9", "4.0.5"),),
    "gdb-latest": (Lane("rtthread", "cortex-a9", "4.0.5"),),
}
GROUPS["rtthread"] = RTTHREAD_ARM_PORTS + RTTHREAD_A9 + RTTHREAD_RISCV + RTTHREAD_OPT
GROUPS["freertos"] = (
    FREERTOS_SNAPSHOT
    + FREERTOS_CONFIG
    + FREERTOS_ARM_VERSION
    + FREERTOS_ARM_M0
    + FREERTOS_ARM_M4
    + FREERTOS_ARM_M33
    + FREERTOS_ARM_SMP_MPU
    + FREERTOS_RV32
    + FREERTOS_RV64
    + FREERTOS_OPT
)
GROUPS["all"] = GROUPS["rtthread"] + GROUPS["freertos"] + BARE
GROUPS["smoke"] = (
    Lane("rtthread", "cortex-a9", "4.0.5"),
    Lane("rtthread", "rv64", "4.0.5"),
    *RTTHREAD_PORTS,
    Lane("freertos", "mps2-an385", "11.1.0", "base"),
    *FREERTOS_PORTS,
    *BARE,
)
SUPPORTED = tuple(
    dict.fromkeys(
        (
            *GROUPS["all"],
            *OPT_LANES,
            *(
                Lane("rtthread", "cortex-a9", v)
                for v in ("4.0.1", "4.0.2", "4.0.3", "4.0.4", "4.1.0")
            ),
        )
    )
)

_OPT_SUFFIX_LEVELS = (("-os", "-Os"), ("-o2", "-O2"))
_BARE_OPT_VARIANTS = {"os": ("-Os", ""), "o2": ("-O2", "")}


def opt_level_for(variant: str) -> str:
    """Return the optimization flag a suffixed variant requests, or ``""``."""
    if variant in _BARE_OPT_VARIANTS:
        return _BARE_OPT_VARIANTS[variant][0]
    for suffix, level in _OPT_SUFFIX_LEVELS:
        if variant.endswith(suffix):
            return level
    return ""


def config_name_for(variant: str) -> str:
    """Return the fixture config name; an optimization suffix is not a config."""
    if variant in _BARE_OPT_VARIANTS:
        return _BARE_OPT_VARIANTS[variant][1]
    for suffix, _level in _OPT_SUFFIX_LEVELS:
        if variant.endswith(suffix):
            return variant[: -len(suffix)]
    return variant


def matrix_build_only(lane: Lane) -> bool:
    """Retain the A9 matrix's compile-only releases; explicit run runs tests."""
    return (
        lane.rtos == "rtthread"
        and lane.target == "cortex-a9"
        and lane.version in {"3.1.1", "3.1.2", "3.1.4"}
    )


def select(rtos: str, target: str, version: str, variant: str | None = None) -> Lane:
    """Validate coordinates before creating directories or launching tools."""
    version = version.lstrip("vV")
    matches = [
        lane
        for lane in SUPPORTED
        if (lane.rtos, lane.target, lane.version) == (rtos, target, version)
    ]
    if variant is None:
        defaults = {"qemu-virt-rv64": "rv64", "microbit": "full"}
        variant = "" if rtos == "rtthread" else defaults.get(target, "base")
        if len(matches) == 1:
            variant = matches[0].variant
    for lane in matches:
        if lane.variant == variant:
            return lane
    raise ValueError(
        f"unsupported lane: {rtos}/{target}/{version}/{variant}; run 'list'"
    )
