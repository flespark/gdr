"""Single reader of closed-loop integration environment variables.

The shared CLI transports session coordinates through a small set of
``GDR_*`` variables; firmware always uses the repository-owned cache. QEMU
profiles, snapshot tests, and integration modules call
:func:`load_integration_spec` instead of parsing ``os.environ`` themselves.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ci.testing.cache import CACHE

_DEFAULT_FREERTOS_CACHE = CACHE / "fixtures" / "freertos"
_DEFAULT_RTTHREAD_CACHE = CACHE / "fixtures" / "rtthread"
_DEFAULT_BARE_CACHE = CACHE / "fixtures" / "bare"
_DEFAULT_BARE_VERSION = "none"
_DEFAULT_BARE_TARGET = "qemu-virt-rv64"
_DEFAULT_BARE_VARIANT = "eh-frame"


def fixture_cache_root() -> Path:
    """Repository-owned built-firmware cache root (all RTOS lanes)."""
    return CACHE / "fixtures"


def cached_elfs() -> tuple[Path, ...]:
    """Every built fixture ELF in the repository cache, sorted.

    Empty when fixtures were never built; Layer-2 tests skip on empty.
    """
    return tuple(sorted(fixture_cache_root().glob("**/*.elf")))


def parse_cached_fixture_path(
    path: Path, *, root: Path | None = None
) -> tuple[str, str, str, str, str] | None:
    """Parse ``<root>/<rtos>/<target>/<version>[/<variant>][/opt-<L>][/tc-<S>]/<file>``.

    Returns ``(rtos, target, version, variant, opt_flag)`` or ``None`` when
    *path* does not match the fixture cache layout.
    """
    base = fixture_cache_root() if root is None else root
    try:
        rel = path.relative_to(base)
    except ValueError:
        return None
    parts = rel.parts[:-1]
    if len(parts) < 3:
        return None
    rtos, target, version = parts[:3]
    variant = ""
    opt_flag = ""
    for segment in parts[3:]:
        if segment.startswith("opt-"):
            opt_flag = f"-{segment[4:]}"
        elif segment.startswith("tc-"):
            continue
        elif not variant:
            variant = segment
        else:
            return None
    return rtos, target, version, variant, opt_flag


_FREERTOS_DEFAULT_VERSION = "10.3.1"
_FREERTOS_DEFAULT_TARGET = "mps2-an385"
_FREERTOS_DEFAULT_VARIANT = "base"
_RTTHREAD_DEFAULT_VERSION = "4.0.5"
_RTTHREAD_DEFAULT_TARGET = "cortex-a9"
_RAW_BIN_BOOT_TARGETS = frozenset(
    {
        ("freertos", "qemu-virt-rv32"),
        ("freertos", "qemu-virt-rv64"),
        ("rtthread", "rv32"),
        ("rtthread", "rv64"),
        ("bare", "qemu-virt-rv64"),
    }
)


def _env_str(env: Mapping[str, str], name: str, default: str) -> str:
    # Reason: callers (and local env scripts) export blank overrides to mean
    # "use the profile default"; a raw ``env.get`` would return that "" and
    # ``shutil.which("")`` then fails the tool check with an empty name.
    return env.get(name) or default


def _normalize_opt_flag(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    return cleaned if cleaned.startswith("-") else f"-{cleaned}"


@dataclass(frozen=True)
class IntegrationSpec:
    """Closed-loop session selected by the environment.

    Attributes:
        rtos: ``rtthread``, ``freertos`` or ``bare``.
        version: Kernel version string passed to ``gdr init``.
        target: QEMU board / ISA selector.
        variant: Pure fixture config variant (``snapshot`` is the file-only
            lane); RT-Thread lanes are empty except FPU/ABI overlays.
        gdb: GDB binary with an embedded Python interpreter.
        boot_wait: Seconds to wait for the QEMU ready marker.
        fixture_cache: Root of the built-firmware cache for the selected RTOS.
        qemu: Optional QEMU binary override.
        opt_level: Orthogonal GCC optimization flag (for example ``-Os``,
            ``-O2``, ``-Ofast``), or ``""`` for the board baseline.
        toolchain_slug: Optional cache slug for a custom cross-compiler.
    """

    rtos: str
    version: str
    target: str
    variant: str
    gdb: str
    boot_wait: float
    fixture_cache: Path
    qemu: str | None = None
    opt_level: str = ""
    toolchain_slug: str = ""

    @property
    def config_variant(self) -> str:
        """Pure fixture config name (identical to :attr:`variant`)."""
        return self.variant

    def fixture_dir(self) -> Path:
        """Return the cache directory holding this session's built firmware.

        Layout: ``<root>/<target>/<version>[/<variant>][/opt-<L>][/tc-<S>]``.
        """
        path = self.fixture_cache / self.target / self.version
        if self.rtos == "freertos" or self.variant:
            path = path / self.variant
        if self.opt_level:
            path = path / f"opt-{self.opt_level.lstrip('-')}"
        if self.toolchain_slug:
            path = path / f"tc-{self.toolchain_slug}"
        return path

    def elf_path(self) -> Path:
        """Return the DWARF ELF GDB should load."""
        name = (
            "unwind.elf"
            if self.variant == "eh-frame"
            else "freertos.elf"
            if self.rtos == "freertos"
            else "rtthread.elf"
        )
        return self.fixture_dir() / name

    def firmware_path(self) -> Path:
        """Return the image QEMU boots.

        Reason: the RISC-V lanes load a raw binary via ``-bios`` (the ``virt``
        machine maps it at 0x80000000), so QEMU boots the ``.bin`` sibling of
        the DWARF ELF while GDB reads the ELF; every ARM lane boots the ELF
        itself via ``-kernel``. All builders and the cache install the pair
        side by side with the same stem, so the sibling rule needs no
        separate override knob.
        """
        if (self.rtos, self.target) in _RAW_BIN_BOOT_TARGETS:
            return self.elf_path().with_suffix(".bin")
        return self.elf_path()


def load_integration_spec(
    environ: Mapping[str, str] | None = None,
) -> IntegrationSpec:
    """Read the closed-loop session from ``environ`` (default: ``os.environ``).

    Empty values are treated as unset so a blank export means "use the
    default" rather than "use the empty string".
    """
    env = os.environ if environ is None else environ
    rtos = _env_str(env, "GDR_RTOS", "rtthread")
    if rtos == "freertos":
        variant = _env_str(env, "GDR_FIXTURE_VARIANT", _FREERTOS_DEFAULT_VARIANT)
        version = _env_str(env, "GDR_VERSION", _FREERTOS_DEFAULT_VERSION)
        target = _env_str(env, "GDR_QEMU_TARGET", _FREERTOS_DEFAULT_TARGET)
        cache = _DEFAULT_FREERTOS_CACHE
    elif rtos == "rtthread":
        variant = _env_str(env, "GDR_FIXTURE_VARIANT", "")
        version = _env_str(env, "GDR_VERSION", _RTTHREAD_DEFAULT_VERSION)
        target = _env_str(env, "GDR_QEMU_TARGET", _RTTHREAD_DEFAULT_TARGET)
        cache = _DEFAULT_RTTHREAD_CACHE
    elif rtos == "bare":
        variant = _env_str(env, "GDR_FIXTURE_VARIANT", _DEFAULT_BARE_VARIANT)
        version = _env_str(env, "GDR_VERSION", _DEFAULT_BARE_VERSION)
        target = _env_str(env, "GDR_QEMU_TARGET", _DEFAULT_BARE_TARGET)
        cache = _DEFAULT_BARE_CACHE
    else:
        raise RuntimeError(f"unknown GDR_RTOS: {rtos}")
    return IntegrationSpec(
        rtos=rtos,
        version=version,
        target=target,
        variant=variant,
        gdb=_env_str(env, "GDR_GDB", "gdb"),
        boot_wait=float(_env_str(env, "GDR_BOOT_WAIT", "10")),
        fixture_cache=cache,
        qemu=env.get("GDR_QEMU") or None,
        opt_level=_normalize_opt_flag(env.get("GDR_OPT_LEVEL", "")),
        toolchain_slug=(env.get("GDR_TOOLCHAIN_SLUG") or "").strip(),
    )
