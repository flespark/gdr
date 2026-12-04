"""Single reader of closed-loop integration environment variables.

The shared CLI transports session coordinates through a small set of
``GDR_*`` variables; firmware always uses the repository-owned cache. QEMU profiles, snapshot tests
and integration modules call :func:`load_integration_spec` instead of
parsing ``os.environ`` themselves.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ci.testing.cache import CACHE
from ci.testing.matrix import config_name_for, opt_level_for

_DEFAULT_FREERTOS_CACHE = CACHE / "fixtures" / "freertos"
_DEFAULT_RTTHREAD_CACHE = CACHE / "fixtures" / "rtthread"
_DEFAULT_BARE_CACHE = CACHE / "fixtures" / "bare"
_DEFAULT_BARE_VERSION = "none"
_DEFAULT_BARE_TARGET = "qemu-virt-rv64"
_DEFAULT_BARE_VARIANT = "eh-frame"


def fixture_cache_root() -> Path:
    """Repository-owned built-firmware cache root (both RTOS lanes)."""
    return CACHE / "fixtures"


def cached_elfs() -> tuple[Path, ...]:
    """Every built fixture ELF in the repository cache, sorted.

    Empty when fixtures were never built; Layer-2 tests skip on empty.
    """
    return tuple(sorted(fixture_cache_root().glob("**/*.elf")))


_FREERTOS_DEFAULT_VERSION = "10.3.1"
_FREERTOS_DEFAULT_TARGET = "mps2-an385"
_FREERTOS_DEFAULT_VARIANT = "base"
_RTTHREAD_DEFAULT_VERSION = "4.0.5"
_RTTHREAD_DEFAULT_TARGET = "cortex-a9"
# (rtos, target) pairs whose QEMU machine boots a raw BIN via -bios instead
# of the ELF via -kernel.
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


@dataclass(frozen=True)
class IntegrationSpec:
    """Closed-loop session selected by the environment.

    Attributes:
        rtos: ``rtthread``, ``freertos`` or ``bare``.
        version: Kernel version string passed to ``gdr init``.
        target: QEMU board / ISA selector.
        variant: Cache coordinate and lane name. FreeRTOS selects its fixture
            config by variant (``snapshot`` is the file-only lane); RT-Thread
            lanes are empty except FPU-capable ports. An ``-os``/``-o2`` suffix
            requests that optimization level without changing the config.
        gdb: GDB binary with an embedded Python interpreter.
        boot_wait: Seconds to wait for the QEMU ready marker.
        fixture_cache: Root of the built-firmware cache: the compiled fixture
            images the builders install (ELF/BIN/MAP — never checked-out
            kernel sources; sources live under ``ci/.cache/sources``). See :meth:`fixture_dir`
            for the layout.
        qemu: Optional QEMU binary override.
    """

    rtos: str
    version: str
    target: str
    variant: str
    gdb: str
    boot_wait: float
    fixture_cache: Path
    qemu: str | None = None

    @property
    def config_variant(self) -> str:
        """The fixture config name; an optimization suffix is not a config."""
        return config_name_for(self.variant)

    @property
    def opt_level(self) -> str:
        """The optimization flag this lane's variant suffix requests."""
        return opt_level_for(self.variant)

    def fixture_dir(self) -> Path:
        """Return the cache directory holding this session's built firmware.

        Layout: ``<root>/<target>/<version>/<variant>/freertos.elf`` for any
        FreeRTOS variant (the file-only ``snapshot`` cell included, which
        also holds ``snapshot_heap.elf``) and
        ``<root>/<target>/<version>/[variant/]rtthread.elf`` for RT-Thread
        (the FPU lanes carry the variant level).
        """
        if self.rtos == "freertos":
            return self.fixture_cache / self.target / self.version / self.variant
        if self.variant:
            return self.fixture_cache / self.target / self.version / self.variant
        return self.fixture_cache / self.target / self.version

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
    )
