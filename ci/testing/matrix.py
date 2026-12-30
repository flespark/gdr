"""Explicit firmware coordinates shared by local and hosted verification."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from .cache import CACHE

OPT_LEVELS: tuple[str, ...] = ("O0", "Og", "O2", "O3", "Os", "Ofast")
_OPT_CANONICAL: dict[str, str] = {level.lower(): level for level in OPT_LEVELS}
_SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def normalize_opt(raw: str | None) -> str:
    """Normalize an optimization flag/name to canonical ``O0|Og|O2|O3|Os|Ofast`` or ``""``."""
    if raw is None:
        return ""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    token = cleaned.removeprefix("-")
    canonical = _OPT_CANONICAL.get(token.lower())
    if canonical is None:
        raise ValueError(
            f"unsupported optimization level: {raw!r}; expected one of {', '.join(OPT_LEVELS)}"
        )
    return canonical


def toolchain_slug(toolchain: str) -> str:
    """Return a deterministic cache-safe identifier for an explicit toolchain path."""
    cleaned = toolchain.strip()
    if not cleaned:
        return ""
    resolved = str(Path(cleaned).expanduser().resolve())
    path = Path(resolved)
    label = path.parent.name if path.name == "bin" and path.parent.name else path.name
    safe = _SAFE_SLUG_RE.sub("-", label).strip("-") or "custom"
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:8]
    return f"{safe}-{digest}"


@dataclass(frozen=True)
class Lane:
    """One kernel, board, config variant, and orthogonal build coordinates."""

    rtos: str
    target: str
    version: str
    variant: str = ""
    opt: str = ""
    toolchain: str = ""

    @property
    def opt_flag(self) -> str:
        """Return the GCC ``-O*`` flag when explicitly configured, or ``""``."""
        return f"-{self.opt}" if self.opt else ""

    @property
    def supports_opt(self) -> bool:
        """Return whether this lane compiles a live RTOS image supporting ``--opt``."""
        return self.rtos != "bare" and self.variant != "snapshot"

    @property
    def base_key(self) -> str:
        """Return the baseline cache key without orthogonal opt/toolchain segments."""
        return "/".join(
            filter(None, (self.rtos, self.target, self.version, self.variant))
        )

    @property
    def key(self) -> str:
        parts = [self.rtos, self.target, self.version]
        if self.variant:
            parts.append(self.variant)
        if self.opt:
            parts.append(f"opt-{self.opt}")
        if self.toolchain:
            parts.append(f"tc-{toolchain_slug(self.toolchain)}")
        return "/".join(parts)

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

    def with_overrides(
        self, *, opt: str | None = None, toolchain: str | None = None
    ) -> Lane:
        """Return a copy with validated orthogonal optimization/toolchain overrides."""
        resolved_opt = self.opt if opt is None else normalize_opt(opt)
        if resolved_opt and not self.supports_opt:
            raise ValueError(
                f"--opt is not supported for non-optimizable lane: {self.base_key}"
            )
        resolved_tc = self.toolchain if toolchain is None else toolchain.strip()
        return replace(self, opt=resolved_opt, toolchain=resolved_tc)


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
    Lane("rtthread", "mps2-an505", "4.0.5", "softfp"),
    Lane("rtthread", "mps2-an505", "4.0.5", "fpu"),
)
RTTHREAD_A9 = (
    *tuple(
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
    ),
    Lane("rtthread", "cortex-a9", "4.0.5", "smp"),
)
RTTHREAD_RV32 = (Lane("rtthread", "rv32", "4.0.5"),)
RTTHREAD_RV64 = (
    *tuple(Lane("rtthread", "rv64", v) for v in ("4.0.4", "4.0.5", "4.1.0", "4.1.1")),
    Lane("rtthread", "rv64", "4.1.1", "fpu"),
    Lane("rtthread", "rv64", "4.1.1", "smp"),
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
    Lane("freertos", "mps2-an505", "11.3.1", "mpu-fpu"),
)
FREERTOS_ARM_SMP_MPU = (
    Lane("freertos", "mps2-an521", "11.3.1", "smp"),
    Lane("freertos", "mps2-an521", "11.3.1", "smp-fpu"),
    Lane("freertos", "mps2-an521", "11.3.1", "mpu"),
)
FREERTOS_RV32 = (
    Lane("freertos", "qemu-virt-rv32", "10.3.1", "base"),
    Lane("freertos", "qemu-virt-rv32", "10.4.6", "base"),
    Lane("freertos", "qemu-virt-rv32", "11.1.0", "base"),
    Lane("freertos", "qemu-virt-rv32", "11.3.1", "base"),
    Lane("freertos", "qemu-virt-rv32", "11.3.1", "rv32-fpu"),
)
FREERTOS_RV64 = (
    Lane("freertos", "qemu-virt-rv64", "10.4.6", "rv64"),
    Lane("freertos", "qemu-virt-rv64", "11.1.0", "rv64"),
    Lane("freertos", "qemu-virt-rv64", "11.3.1", "rv64"),
    Lane("freertos", "qemu-virt-rv64", "11.3.1", "rv64-fpu"),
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

FREERTOS_OPT = (
    Lane("freertos", "microbit", "11.1.0", "full", opt="Os"),
    Lane("freertos", "mps2-an385", "11.1.0", "full", opt="Os"),
    Lane("freertos", "mps2-an385", "11.1.0", "full", opt="Ofast"),
    Lane("freertos", "mps2-an386", "11.3.1", "fpu", opt="O2"),
    Lane("freertos", "mps2-an505", "11.3.1", "fpu", opt="Os"),
    Lane("freertos", "qemu-virt-rv32", "11.1.0", "base", opt="Os"),
    Lane("freertos", "qemu-virt-rv64", "11.3.1", "rv64", opt="O2"),
)
RTTHREAD_OPT = (
    Lane("rtthread", "microbit", "4.0.5", opt="Os"),
    Lane("rtthread", "mps2-an385", "4.0.5", opt="Os"),
    Lane("rtthread", "mps2-an385", "4.0.5", opt="Ofast"),
    Lane("rtthread", "mps2-an505", "4.0.5", "fpu", opt="Os"),
    Lane("rtthread", "cortex-a9", "4.0.5", opt="O2"),
    Lane("rtthread", "rv32", "4.0.5", opt="O2"),
    Lane("rtthread", "rv64", "4.1.1", opt="Os"),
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
SUPPORTED_BASE = tuple(
    dict.fromkeys(lane for lane in SUPPORTED if not lane.opt and not lane.toolchain)
)


def matrix_build_only(lane: Lane) -> bool:
    """Retain the A9 matrix's compile-only releases; explicit run runs tests."""
    return (
        lane.rtos == "rtthread"
        and lane.target == "cortex-a9"
        and lane.version in {"3.1.1", "3.1.2", "3.1.4"}
    )


def select(
    rtos: str,
    target: str,
    version: str,
    variant: str | None = None,
    *,
    opt: str | None = None,
    toolchain: str | None = None,
) -> Lane:
    """Validate baseline coordinates and apply optional orthogonal overrides."""
    version = version.lstrip("vV")
    norm_opt = normalize_opt(opt)
    norm_tc = (toolchain or "").strip()
    matches = [
        lane
        for lane in SUPPORTED_BASE
        if (lane.rtos, lane.target, lane.version) == (rtos, target, version)
    ]
    if variant is None:
        defaults = {"qemu-virt-rv64": "rv64", "microbit": "full"}
        variant = "" if rtos == "rtthread" else defaults.get(target, "base")
        if len(matches) == 1:
            variant = matches[0].variant
    for lane in matches:
        if lane.variant == variant:
            return lane.with_overrides(opt=norm_opt, toolchain=norm_tc)
    raise ValueError(
        f"unsupported lane: {rtos}/{target}/{version}/{variant}; run 'list'"
    )


def apply_matrix_overrides(
    lanes: Iterable[Lane],
    *,
    opt: str | None = None,
    toolchain: str | None = None,
) -> tuple[Lane, ...]:
    """Apply optional ``--opt`` and ``--toolchain`` overrides across a matrix group."""
    items = tuple(lanes)
    norm_opt = normalize_opt(opt)
    norm_tc = (toolchain or "").strip()
    if not norm_opt and not norm_tc:
        return items
    if norm_opt and not any(lane.supports_opt for lane in items):
        raise ValueError(
            f"--opt {norm_opt} is not supported by any lane in the selected matrix group"
        )
    result: list[Lane] = []
    for lane in items:
        lane_opt = norm_opt if (norm_opt and lane.supports_opt) else lane.opt
        lane_tc = norm_tc or lane.toolchain
        result.append(lane.with_overrides(opt=lane_opt, toolchain=lane_tc))
    return tuple(dict.fromkeys(result))
