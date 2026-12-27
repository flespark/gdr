"""Differential verification of compiled RTOS initial-stack builders."""

from __future__ import annotations

import argparse
import importlib
import json
import struct
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from types import ModuleType
from typing import Literal, Protocol, TypedDict

from core.backtrace.unwind import SeedFrame
from core.backtrace.unwind_arm import BASIC_EXC_RETURNS, EXTENDED_EXC_RETURNS
from core.elf import (
    EM_ARM,
    MAX_ELF_BYTES,
    MAX_SECTION_COUNT,
    SHF_EXECINSTR,
    SHT_NOBITS,
    ElfImage,
    Endian,
    Reader,
    convention_for_arch,
    cpu_of,
    iter_elf_section_headers,
    macro_definitions_from_elf,
)
from core.stack_frame_parser import (
    SavedStackContext,
    StackContextSelection,
    decode_profile_slots,
    read_slot,
)
from core.version import parse_version
from freertos import stack_frame_profile as freertos_profiles
from freertos import stackpc as freertos_stackpc
from freertos.backtrace import unwind as freertos_unwind
from rtthread import stack_frame_profile as rtthread_profiles
from rtthread import stackpc as rtthread_stackpc
from rtthread.backtrace import unwind as rtthread_unwind

from .corpus.build import ROOT, CompilerFamily
from .corpus.rtos_slices.build import Rtos, build_rtos_slices, load_slice_manifest

PAGE_SIZE = 4096
MAX_INSTRUCTIONS = 4_000
MAX_MAPPED_BYTES = 256 * 1024 * 1024
ARM_CPACR_ADDR = 0xE000ED88
ALIGNMENT_OFFSETS = (0, 4, 8)
DEFAULT_FIXTURES_DIR = ROOT / "ci" / ".cache" / "fixtures"
SHF_ALLOC = 0x2
PT_LOAD = 1

_RTTHREAD_ARGS = ("tentry", "parameter", "stack_addr", "texit")
_FREERTOS_ARGS = ("pxTopOfStack", "pxCode", "pvParameters")
_FREERTOS_CM33_ARGS = ("pxTopOfStack", "pxEndOfStack", "pxCode", "pvParameters")
_FIXTURE_ISAS = {
    "microbit": "armv6-m",
    "mps2-an385": "armv7-m",
    "mps2-an386": "armv7e-m",
    "mps2-an505": "armv8-m.mainline",
    "cortex-a9": "armv7-a",
    "rv32": "riscv32",
    "rv64": "riscv64",
    "qemu-virt-rv32": "riscv32",
    "qemu-virt-rv64": "riscv64",
}
_COMMON_FIXTURE_BOARDS = {"microbit", "mps2-an385", "mps2-an386", "mps2-an505"}
_RTTHREAD_FIXTURE_BOARDS = _COMMON_FIXTURE_BOARDS | {"cortex-a9", "rv32", "rv64"}
_FREERTOS_FIXTURE_BOARDS = _COMMON_FIXTURE_BOARDS | {"qemu-virt-rv32", "qemu-virt-rv64"}


@dataclass(frozen=True)
class InitSliceTarget:
    """ELF source, CPU, and initializer ABI for one verification target."""

    target_id: str
    source_kind: Literal["slice", "fixture"]
    elf_path: Path
    rtos: Rtos
    target: str
    isa: str
    arch: CompilerFamily
    variant: str
    opt_flag: str | None
    init_symbol: str
    arg_convention: tuple[str, ...]
    expected_fill_byte: int
    fpu: bool
    macros: dict[str, str]
    version: tuple[int, int, int] | None = None


@dataclass(frozen=True)
class InitExecutionResult:
    """Returned stack pointer and task stack bytes from one ABI invocation."""

    stack_low: int
    stack_high: int
    stack_arg: int
    returned_top: int | None
    stack_bytes: bytes
    canary_entry: int
    canary_param: int
    canary_exit: int
    insn_count: int
    emu_error: str | None = None


@dataclass(frozen=True)
class SliceCheckResult:
    """Differential verdict and evidence at one stack-top alignment."""

    target_id: str
    alignment_offset: int
    status: Literal["pass", "defect", "deferred"]
    bucket: str
    detail: str
    selected_profile_id: str | None = None
    expected_pc: int | None = None
    actual_pc: int | None = None
    actual_source: str | None = None


@dataclass(frozen=True)
class SliceSuiteReport:
    """Aggregate verdict counts and individual alignment results."""

    total: int
    passed: int
    defects: int
    deferred: int
    results: tuple[SliceCheckResult, ...]

    def to_dict(self) -> dict[str, object]:
        """Return JSON-ready counts and verdicts."""
        return {
            "total": self.total,
            "passed": self.passed,
            "defects": self.defects,
            "deferred": self.deferred,
            "results": [asdict(result) for result in self.results],
        }


def targets_from_slice_manifest(manifest_path: Path) -> tuple[InitSliceTarget, ...]:
    """Resolve compiled initializer ELFs relative to the manifest directory."""
    return tuple(
        InitSliceTarget(
            target_id=item.slice_id,
            source_kind="slice",
            elf_path=manifest_path.parent / item.elf_relpath,
            rtos=item.rtos,
            target=item.target,
            isa=item.isa,
            arch=item.arch,
            variant=item.variant,
            opt_flag=item.opt_flag,
            init_symbol=item.init_symbol,
            arg_convention=item.arg_convention,
            expected_fill_byte=item.expected_fill_byte,
            fpu=item.fpu,
            macros=item.macros,
        )
        for item in load_slice_manifest(manifest_path)
    )


def discover_fixture_targets(fixtures_dir: Path) -> tuple[InitSliceTarget, ...]:
    """Discover firmware for supported ports in the RTOS fixture cache."""
    targets: list[InitSliceTarget] = []
    for rtos in ("rtthread", "freertos"):
        boards = (
            _RTTHREAD_FIXTURE_BOARDS if rtos == "rtthread" else _FREERTOS_FIXTURE_BOARDS
        )
        init = "rt_hw_stack_init" if rtos == "rtthread" else "pxPortInitialiseStack"
        root = fixtures_dir / rtos
        for path in sorted(root.rglob(f"{rtos}.elf")):
            relative = path.relative_to(root)
            dir_parts = relative.parts[:-1]
            if len(dir_parts) < 2:
                continue
            board, version_text = dir_parts[:2]
            version = parse_version(version_text)
            variant = "default"
            opt_flag: str | None = None
            tc_segment: str | None = None
            extra_invalid = False
            for segment in dir_parts[2:]:
                if segment.startswith("opt-"):
                    opt_flag = f"-{segment[4:]}"
                elif segment.startswith("tc-"):
                    tc_segment = segment
                elif variant == "default":
                    variant = segment
                else:
                    extra_invalid = True
                    break
            if extra_invalid or board not in boards or version is None:
                continue
            if board == "cortex-a9" and version[0] != 4:
                continue
            if variant in {"mpu", "smp", "snapshot"}:
                continue
            isa = _FIXTURE_ISAS[board]
            arch = "riscv" if isa.startswith("riscv") else "arm"
            macros = macro_definitions_from_elf(path)
            if (
                rtos == "freertos"
                and isa == "armv8-m.mainline"
                and (
                    macros.get("configENABLE_MPU", "0") != "0"
                    or macros.get("configENABLE_TRUSTZONE", "0") != "0"
                    or macros.get("configENABLE_MVE", "0") != "0"
                    or macros.get("configNUMBER_OF_CORES", "1") != "1"
                )
            ):
                continue
            arg_convention = (
                _RTTHREAD_ARGS
                if rtos == "rtthread"
                else (
                    _FREERTOS_CM33_ARGS if isa == "armv8-m.mainline" else _FREERTOS_ARGS
                )
            )
            fpu = arch == "arm" and (
                variant in ("fpu", "softfp")
                or (
                    rtos == "freertos"
                    and isa in ("armv7e-m", "armv8-m.mainline")
                    and macros.get("configENABLE_FPU") == "1"
                )
            )
            target_id = f"fixture/{rtos}/{board}/{version_text}/{variant}"
            if opt_flag:
                target_id = f"{target_id}/opt-{opt_flag.lstrip('-')}"
            if tc_segment:
                target_id = f"{target_id}/{tc_segment}"
            inferred_opt = opt_flag or (
                "-O0"
                if (macros.get("__NO_INLINE__") == "1" and "__OPTIMIZE__" not in macros)
                else None
            )
            targets.append(
                InitSliceTarget(
                    target_id=target_id,
                    source_kind="fixture",
                    elf_path=path,
                    rtos=rtos,
                    target=board,
                    isa=isa,
                    arch=arch,
                    variant=variant,
                    opt_flag=inferred_opt,
                    init_symbol=init,
                    arg_convention=arg_convention,
                    expected_fill_byte=0x23 if rtos == "rtthread" else 0xA5,
                    fpu=fpu,
                    macros=macros,
                    version=version,
                )
            )
    return tuple(targets)


# --- ELF mapping ------------------------------------------------------------


def _load_segments(data: bytes, elf: ElfImage) -> Iterable[tuple[int, int, bytes]]:
    """Yield the virtual address, memory size, and file bytes of each PT_LOAD."""
    order = "<" if elf.endian == "little" else ">"
    is_64 = elf.pointer_size == 8
    if is_64:
        phoff = struct.unpack_from(f"{order}Q", data, 0x20)[0]
        entry_size, count = struct.unpack_from(f"{order}HH", data, 0x36)
        header = struct.Struct(f"{order}II6Q")
    else:
        phoff = struct.unpack_from(f"{order}I", data, 0x1C)[0]
        entry_size, count = struct.unpack_from(f"{order}HH", data, 0x2A)
        header = struct.Struct(f"{order}8I")
    if count == 0:
        return
    if (
        phoff == 0
        or count > MAX_SECTION_COUNT
        or entry_size < header.size
        or phoff + count * entry_size > len(data)
    ):
        raise ValueError("invalid ELF program header table")
    for index in range(count):
        entry = header.unpack_from(data, phoff + index * entry_size)
        if entry[0] != PT_LOAD:
            continue
        if is_64:
            _, _, offset, address, _, file_size, mem_size, _ = entry
        else:
            _, offset, address, _, file_size, mem_size, _, _ = entry
        if file_size > mem_size or (file_size and offset + file_size > len(data)):
            raise ValueError("invalid ELF PT_LOAD segment")
        if mem_size:
            yield address, mem_size, data[offset : offset + file_size]


def _allocated_sections(data: bytes) -> Iterable[tuple[int, int, bytes]]:
    table = iter_elf_section_headers(data)
    if table is None:
        raise ValueError("invalid ELF section header table")
    for header in table.headers:
        if not header.flags & SHF_ALLOC or not header.size:
            continue
        payload = b""
        if header.section_type != SHT_NOBITS:
            end = header.offset + header.size
            if end > len(data):
                raise ValueError("invalid allocated ELF section")
            payload = data[header.offset : end]
        yield header.address, header.size, payload


def _page_ranges(
    regions: Iterable[tuple[int, int]], pointer_size: int
) -> list[tuple[int, int]]:
    """Round regions to pages and merge reservations before mapping."""
    pages: list[tuple[int, int]] = []
    for address, size in regions:
        end = address + size
        if address < 0 or end > 1 << (pointer_size * 8):
            raise ValueError("ELF load extent exceeds the address space")
        if size:
            pages.append((address & -PAGE_SIZE, (end + PAGE_SIZE - 1) & -PAGE_SIZE))
    merged: list[tuple[int, int]] = []
    for low, high in sorted(pages):
        if merged and low <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    if sum(high - low for low, high in merged) > MAX_MAPPED_BYTES:
        raise ValueError("ELF load extent exceeds the emulation memory budget")
    return merged


def _scratch_base(ranges: Sequence[tuple[int, int]]) -> int:
    """Find six free pages for the two stacks, guard pages, and return address."""
    base = 0x21000000
    extent = 6 * PAGE_SIZE
    for low, high in ranges:
        if base + extent <= low:
            break
        base = max(base, high)
    if base + extent > 0x80000000:
        raise ValueError("no free address range for the emulated stacks")
    return base


def _code_canaries(elf: ElfImage, init: int, *, thumb: bool) -> tuple[int, int]:
    text = elf.section(".text")
    if text is None or not text.flags & SHF_EXECINSTR:
        raise ValueError("missing executable .text for initializer canaries")
    alignment = 4 if elf.machine == EM_ARM and not thumb else 2
    task_exit = elf.resolve_static_symbol("prvTaskExitError")
    addresses = sorted(
        {
            symbol.start
            for symbol in (*elf.symbols, *elf.zero_size_functions)
            if symbol.start > 0
            and symbol.start != init
            and text.address <= symbol.start < text.address + len(text.data)
            and symbol.start % alignment == 0
            and (elf.machine != EM_ARM or (symbol.thumb is True) == thumb)
        },
        key=lambda address: (address == task_exit, address),
    )
    if len(addresses) < 2:
        raise ValueError("initializer requires two distinct executable canaries")
    return addresses[0] | int(thumb), addresses[1] | int(thumb)


# --- Concrete execution -----------------------------------------------------


class _Unicorn(Protocol):
    def ctl_set_cpu_model(self, model: int) -> None: ...
    def reg_read(self, reg: int) -> int: ...
    def reg_write(self, reg: int, value: int) -> None: ...
    def mem_map(self, address: int, size: int) -> None: ...
    def mem_read(self, address: int, size: int) -> bytearray: ...
    def mem_write(self, address: int, data: bytes) -> None: ...
    def mmio_map(
        self,
        address: int,
        size: int,
        read_cb: Callable[..., int],
        read_data: object,
        write_cb: Callable[..., None],
        write_data: object,
    ) -> None: ...
    def hook_add(self, kind: int, callback: Callable[..., object]) -> int: ...
    def hook_del(self, handle: int) -> None: ...
    def emu_start(self, begin: int, until: int, *, count: int) -> None: ...
    def emu_stop(self) -> None: ...


@dataclass(frozen=True)
class _UnicornCpu:
    uc: _Unicorn
    gprs: dict[int, int]
    sysregs: dict[str, int]
    pc: int
    fp: tuple[int, ...] = ()


def _create_unicorn_cpu(
    unicorn: ModuleType, target: InitSliceTarget, elf: ElfImage, *, arm_fpu: bool
) -> _UnicornCpu:
    if target.arch == "arm":
        arm = importlib.import_module("unicorn.arm_const")
        models = {
            "armv6-m": arm.UC_CPU_ARM_CORTEX_M0,
            "armv7-m": arm.UC_CPU_ARM_CORTEX_M3,
            "armv7e-m": arm.UC_CPU_ARM_CORTEX_M4,
            "armv8-m.mainline": arm.UC_CPU_ARM_CORTEX_M33,
            "armv7-a": arm.UC_CPU_ARM_CORTEX_A9,
        }
        mode = (
            unicorn.UC_MODE_ARM
            if target.isa == "armv7-a"
            else unicorn.UC_MODE_THUMB | unicorn.UC_MODE_MCLASS
        )
        uc: _Unicorn = unicorn.Uc(unicorn.UC_ARCH_ARM, mode)
        uc.ctl_set_cpu_model(models[target.isa])
        fp = ()
        if arm_fpu:
            uc.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF << 20)
            uc.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
            fp = tuple(getattr(arm, f"UC_ARM_REG_S{i}") for i in range(32)) + (
                arm.UC_ARM_REG_FPSCR,
            )
        gprs = {i: getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)}
        gprs.update(
            {13: arm.UC_ARM_REG_SP, 14: arm.UC_ARM_REG_LR, 15: arm.UC_ARM_REG_PC}
        )
        sysregs = {
            name: getattr(arm, f"UC_ARM_REG_{name}")
            for name in (
                "PSP",
                "MSP",
                "XPSR",
                "CONTROL",
                "BASEPRI",
                "PRIMASK",
                "IPSR",
                "LR",
            )
        }
        return _UnicornCpu(uc, gprs, sysregs, arm.UC_ARM_REG_PC, fp)

    rv = importlib.import_module("unicorn.riscv_const")
    xlen = elf.pointer_size * 8
    uc = unicorn.Uc(unicorn.UC_ARCH_RISCV, getattr(unicorn, f"UC_MODE_RISCV{xlen}"))
    uc.ctl_set_cpu_model(getattr(rv, f"UC_CPU_RISCV{xlen}_BASE{xlen}"))
    gprs = {i: getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(1, 32)}
    sysregs = {
        name: getattr(rv, f"UC_RISCV_REG_{name}")
        for name in ("MEPC", "MCAUSE", "MSTATUS", "MTVEC")
    }
    return _UnicornCpu(uc, gprs, sysregs, rv.UC_RISCV_REG_PC)


def _initializer_args(
    target: InitSliceTarget,
    *,
    entry: int,
    param: int,
    exit_pc: int,
    stack_arg: int,
    stack_low: int,
) -> tuple[int, ...]:
    values = {
        "tentry": entry,
        "parameter": param,
        "stack_addr": stack_arg,
        "texit": exit_pc,
        "pxTopOfStack": stack_arg,
        "pxEndOfStack": stack_low,
        "pxCode": entry,
        "pvParameters": param,
    }
    return tuple(values[name] for name in target.arg_convention)


def run_init_in_unicorn(
    target: InitSliceTarget, elf: ElfImage, alignment_offset: int
) -> InitExecutionResult:
    """Execute an initializer with bounded, disjoint task and caller stacks."""
    try:
        unicorn = importlib.import_module("unicorn")
    except ImportError as exc:
        raise RuntimeError(
            "initial-stack execution requires the fuzz-smoke group"
        ) from exc

    result = InitExecutionResult(0, 0, 0, None, b"", 0, 0, 0, 0)
    insn_count = 0

    def count_instruction(
        _uc: object, _address: int, _size: int, _data: object
    ) -> None:
        nonlocal insn_count
        insn_count += 1

    try:
        cpu = cpu_of(elf)
        if (cpu.reason, cpu.family, cpu.isa) != ("ok", target.arch, target.isa):
            raise ValueError(f"expected {target.isa} ELF, found {cpu}")
        if elf.endian != "little":
            raise ValueError("initializer emulation requires a little-endian ELF")
        init = elf.resolve_static_symbol(target.init_symbol)
        if init is None or not elf.is_code(init):
            raise ValueError(f"missing executable initializer {target.init_symbol}")

        thumb = target.arch == "arm" and target.isa != "armv7-a"
        entry, exit_address = _code_canaries(elf, init, thumb=thumb)
        param = 0x1122334455667788 if elf.pointer_size == 8 else 0x12345678
        with target.elf_path.open("rb") as elf_file:
            data = elf_file.read(MAX_ELF_BYTES + 1)
        if len(data) > MAX_ELF_BYTES:
            raise ValueError("ELF exceeds the emulation file size limit")
        images = [*_load_segments(data, elf), *_allocated_sections(data)]
        arm_fpu = thumb and (target.fpu or cpu.abi == "aapcs32-vfp")
        regions = [(address, size) for address, size, _ in images]
        if arm_fpu:
            regions.append((ARM_CPACR_ADDR & -PAGE_SIZE, PAGE_SIZE))
        ranges = _page_ranges(regions, elf.pointer_size)
        base = _scratch_base(ranges)
        stack_low = base + PAGE_SIZE
        stack_high = stack_low + PAGE_SIZE
        call_low = base + 3 * PAGE_SIZE
        return_sentinel = base + 5 * PAGE_SIZE
        stack_arg = stack_high - alignment_offset
        if target.rtos == "rtthread":
            stack_arg -= elf.pointer_size
        if not stack_low < stack_arg <= stack_high:
            raise ValueError("initial stack argument is outside the task stack")
        if target.rtos == "freertos" and stack_arg % elf.pointer_size:
            raise ValueError("FreeRTOS initial stack argument is not word-aligned")
        result = InitExecutionResult(
            stack_low, stack_high, stack_arg, None, b"", entry, param, exit_address, 0
        )

        machine = _create_unicorn_cpu(unicorn, target, elf, arm_fpu=arm_fpu)
        uc = machine.uc
        convention = convention_for_arch(target.arch)
        first_arg = 0 if target.arch == "arm" else 10
        sp_reg = machine.gprs[convention.sp_register]
        lr_reg = machine.gprs[convention.return_register]
        pc_reg = machine.pc
        if target.arch == "riscv":
            uc.reg_write(machine.sysregs["MSTATUS"], 0x1880)
            gp = elf.symbol_address("__global_pointer$")
            if gp is not None:
                uc.reg_write(machine.gprs[3], gp)

        for low, high in ranges:
            uc.mem_map(low, high - low)
        for address, _, payload in images:
            if payload:
                uc.mem_write(address, payload)
        if arm_fpu:
            uc.mem_write(ARM_CPACR_ADDR, (0xF << 20).to_bytes(4, "little"))
        uc.mem_map(stack_low, PAGE_SIZE)
        uc.mem_write(stack_low, bytes([target.expected_fill_byte]) * PAGE_SIZE)
        uc.mem_map(call_low, PAGE_SIZE)
        uc.reg_write(sp_reg, call_low + PAGE_SIZE)
        uc.reg_write(lr_reg, return_sentinel | int(thumb))
        args = _initializer_args(
            target,
            entry=entry,
            param=param,
            exit_pc=exit_address,
            stack_arg=stack_arg,
            stack_low=stack_low,
        )
        for i, value in enumerate(args, start=first_arg):
            uc.reg_write(machine.gprs[i], value)

        uc.hook_add(unicorn.UC_HOOK_CODE, count_instruction)
        try:
            uc.emu_start(init | int(thumb), return_sentinel, count=MAX_INSTRUCTIONS)
        except unicorn.UcError as exc:
            # NOTE: RISC-V Unicorn can fetch the unmapped return PC before checking until.
            if (
                target.arch != "riscv"
                or exc.errno != unicorn.UC_ERR_FETCH_UNMAPPED
                or uc.reg_read(pc_reg) != return_sentinel
            ):
                raise ValueError(f"{exc} at {uc.reg_read(pc_reg):#x}") from exc
        pc = uc.reg_read(pc_reg)
        if pc != return_sentinel:
            raise ValueError(
                f"initializer stopped at {pc:#x} after {insn_count} instructions without returning"
            )
        return replace(
            result,
            returned_top=uc.reg_read(machine.gprs[first_arg]),
            stack_bytes=bytes(uc.mem_read(stack_low, PAGE_SIZE)),
            insn_count=insn_count,
        )
    except (unicorn.UcError, OSError, ValueError, KeyError, struct.error) as exc:
        return replace(result, insn_count=insn_count, emu_error=str(exc))


# --- Differential verification ----------------------------------------------


class _DecodeBounds(TypedDict):
    endian: Endian
    stack_low: int
    stack_high: int


def _active_context(
    target: InitSliceTarget,
    selection: StackContextSelection,
    basic: SavedStackContext,
    top: int,
    read: Reader,
    endian: Endian,
) -> SavedStackContext | None:
    if selection.alt_context is None:
        return basic
    if target.rtos == "rtthread":
        if target.isa == "armv7e-m":
            offset = rtthread_unwind.ARMV7EM_EXC_RETURN_SLOT
            basic_values, extended_values = {0}, {1}
        else:
            offset = rtthread_unwind.ARMV8M_MAINLINE_EXC_RETURN_SLOT
            basic_values = {rtthread_unwind.ARMV8M_MAINLINE_BASIC_EXC_RETURN}
            extended_values = {rtthread_unwind.ARMV8M_MAINLINE_EXTENDED_EXC_RETURN}
    else:
        offset = (
            freertos_unwind.CM33_EXC_RETURN_SLOT
            if target.isa == "armv8-m.mainline"
            else freertos_unwind.CM4F_EXC_RETURN_SLOT
        )
        basic_values, extended_values = BASIC_EXC_RETURNS, EXTENDED_EXC_RETURNS
    flag = read_slot(read, top + offset, 4, endian)
    if flag in basic_values:
        return basic
    if flag in extended_values:
        return selection.alt_context
    return None


def _exit_pc(target: InitSliceTarget, elf: ElfImage, canary_exit: int) -> int | None:
    if target.rtos == "rtthread":
        return canary_exit
    if target.arch == "arm":
        exit_address = elf.resolve_static_symbol("prvTaskExitError")
        return exit_address | 1 if exit_address is not None else None
    exit_symbol = elf.symbol_address("xTaskReturnAddress")
    if exit_symbol is None:
        return 0 if freertos_profiles.riscv_zero_lr_sentinel(elf) else None
    value = read_slot(elf.read_at, exit_symbol, elf.pointer_size, elf.endian)
    if value is not None:
        return value
    if any(
        start <= exit_symbol and exit_symbol + elf.pointer_size <= start + size
        for _, start, size in elf.nobits_sections
    ):
        return 0
    return None


def _decode_saved_seed(
    target: InitSliceTarget,
    selection: StackContextSelection,
    basic: SavedStackContext,
    top: int,
    read: Reader,
    bounds: _DecodeBounds,
    entry: int,
    exit_pc: int,
) -> tuple[SeedFrame | None, str]:
    alt = selection.alt_context
    if target.rtos == "rtthread":
        if alt is not None:
            decode = (
                rtthread_unwind.decode_armv7em_saved_context
                if target.isa == "armv7e-m"
                else rtthread_unwind.decode_armv8m_mainline_saved_context
            )
            return decode(top, read, basic=basic, fpu=alt, entry=entry, **bounds)
        return rtthread_unwind.decode_saved_context(
            basic, top, read, entry=entry, **bounds
        )
    if target.isa == "armv8-m.mainline":
        return freertos_unwind.decode_cm33_saved_context(
            top, read, basic=basic, fpu=alt, entry_pc=entry, exit_pc=exit_pc, **bounds
        )
    if basic.profile_id == freertos_unwind.ARMV7M_CM4F_BASIC.profile_id:
        return freertos_unwind.decode_cm4f_saved_context(
            top, read, basic=basic, fpu=alt, entry_pc=entry, exit_pc=exit_pc, **bounds
        )
    return freertos_unwind.decode_saved_context(
        basic, top, read, entry_pc=entry, exit_pc=exit_pc, **bounds
    )


def _saved_pc(
    target: InitSliceTarget,
    selection: StackContextSelection,
    elf: ElfImage,
    top: int,
    entry: int,
    read: Reader,
) -> rtthread_stackpc.SavedPc | freertos_stackpc.SavedPc | None:
    if target.rtos == "rtthread":
        return rtthread_stackpc.decode_verified_saved_pc(
            top, entry, selection, read=read, endian=elf.endian, symbolised=elf.is_code
        )
    layout = freertos_stackpc.saved_pc_layout_for_task(
        top, selection, read=read, endian=elf.endian
    )
    if layout is None:
        return None
    return freertos_stackpc.decode_saved_pc(
        top, entry, layout, read=read, endian=elf.endian, symbolised=elf.is_code
    )


def _is_rtthread_vexpress_a9_4_0_0(target: InitSliceTarget) -> bool:
    return (
        target.source_kind == "fixture"
        and target.rtos == "rtthread"
        and target.target == "cortex-a9"
        and target.version == (4, 0, 0)
    )


def _expected_sp(
    target: InitSliceTarget, execution: InitExecutionResult, word: int
) -> int:
    if target.rtos == "freertos":
        return execution.stack_arg
    # NOTE: The RT-Thread 4.0.0 VExpress-A9 BSP writes PC at the supplied word.
    word_aligned_a9 = _is_rtthread_vexpress_a9_4_0_0(target)
    alignment = 8 if target.arch == "arm" and not word_aligned_a9 else word
    aligned_top = (execution.stack_arg + word) & -alignment
    # NOTE: virt64 appends user_sp_exc_stack above the 32 words restored by mret.
    return aligned_top - word if target.isa == "riscv64" else aligned_top


def _hex(value: int | None) -> str:
    return "unavailable" if value is None else f"{value:#x}"


def verify_init_execution(
    target: InitSliceTarget,
    elf: ElfImage,
    execution: InitExecutionResult,
    alignment_offset: int = 0,
) -> SliceCheckResult:
    """Check compiled initial stack bytes against GDR slot, seed, and PC decoders."""
    expected_pc = convention_for_arch(target.arch).normalize_pc(execution.canary_entry)
    result = SliceCheckResult(
        target.target_id, alignment_offset, "defect", "", "", expected_pc=expected_pc
    )
    if execution.emu_error is not None:
        return replace(result, bucket="emulation-failed", detail=execution.emu_error)

    selection = (
        rtthread_profiles.select_context(elf)
        if target.rtos == "rtthread"
        else freertos_profiles.select_context(elf, macros=target.macros)
    )
    basic = selection.context
    if selection.reason != "ok" or basic is None:
        return replace(
            result, bucket="select-context-rejected", detail=selection.reason
        )
    result = replace(result, selected_profile_id=basic.profile_id)
    top = execution.returned_top
    if top is None or not execution.stack_low <= top < execution.stack_high:
        return replace(
            result, bucket="returned-stack-out-of-bounds", detail=f"top={_hex(top)}"
        )

    def read(address: int, size: int) -> bytes | None:
        offset = address - execution.stack_low
        if (
            offset < 0
            or size <= 0
            or offset + size > len(execution.stack_bytes)
            or address + size > execution.stack_high
        ):
            return None
        return execution.stack_bytes[offset : offset + size]

    active = _active_context(target, selection, basic, top, read, elf.endian)
    if active is None:
        return replace(
            result,
            bucket="active-context-rejected",
            detail="invalid saved flag or EXC_RETURN",
        )
    result = replace(result, selected_profile_id=active.profile_id)
    bounds: _DecodeBounds = {
        "endian": elf.endian,
        "stack_low": execution.stack_low,
        "stack_high": execution.stack_high,
    }
    expected_sp = _expected_sp(target, execution, elf.pointer_size)
    decoded, reason = decode_profile_slots(active, top, read, **bounds)
    if reason != "ok" or decoded is None:
        return replace(
            result,
            bucket="decode-profile-slots-rejected",
            detail=f"{reason} (top={top:#x}, profile SP offset={active.sp_offset}, expected SP={expected_sp:#x})",
        )
    result = replace(result, actual_pc=decoded.code_pc)
    exit_pc = _exit_pc(target, elf, execution.canary_exit)
    if exit_pc is None:
        return replace(
            result,
            bucket="exit-address-unproven",
            detail="missing task-return sentinel",
        )
    arg_reg = 0 if target.arch == "arm" else 10
    slots = [
        ("PC", decoded.code_pc, expected_pc),
        ("argument", decoded.registers.get(arg_reg), execution.canary_param),
        ("SP", decoded.sp, expected_sp),
        ("LR", decoded.lr, exit_pc),
    ]
    if active.status_offset is not None:
        slots.append(
            (
                "status",
                decoded.status,
                0x13 if active.status_kind == "cpsr" else 0x01000000,
            )
        )
    if target.rtos == "freertos" and target.isa == "armv8-m.mainline":
        psplim = read_slot(read, top + freertos_unwind.CM33_PSPLIM_SLOT, 4, elf.endian)
        slots.append(("PSPLIM", psplim, execution.stack_low))
    if target.rtos == "rtthread" and target.isa == "riscv64":
        saved_user_sp = read_slot(read, expected_sp, elf.pointer_size, elf.endian)
        slots.append(
            ("user_sp_exc_stack", saved_user_sp, expected_sp + elf.pointer_size)
        )
    legacy_a9 = _is_rtthread_vexpress_a9_4_0_0(target)
    if legacy_a9:
        # NOTE: The BSP zeroes r1-r12. Zero callee-saved registers do not prove an unstarted task.
        slots.extend((f"r{reg}", decoded.registers.get(reg), 0) for reg in range(1, 13))
    mismatches = [
        f"{name}={_hex(actual)} (expected {expected:#x})"
        for name, actual, expected in slots
        if actual != expected
    ]
    if mismatches:
        return replace(
            result, bucket="profile-slot-mismatch", detail=", ".join(mismatches)
        )

    seed, reason = _decode_saved_seed(
        target, selection, basic, top, read, bounds, expected_pc, exit_pc
    )
    if seed is None or reason != "ok":
        return replace(result, bucket="decode-saved-context-rejected", detail=reason)
    result = replace(result, actual_source=seed.source)
    expected_source = "saved" if legacy_a9 else "unstarted"
    if (seed.source, seed.pc, seed.regs.get(arg_reg), seed.sp) != (
        expected_source,
        expected_pc,
        execution.canary_param,
        decoded.sp,
    ):
        return replace(
            result,
            bucket="saved-context-mismatch",
            actual_pc=seed.pc,
            detail=(
                f"source={seed.source} (expected {expected_source}), PC={seed.pc:#x} "
                f"(expected {expected_pc:#x}), argument={_hex(seed.regs.get(arg_reg))} "
                f"(expected {execution.canary_param:#x}), SP={seed.sp:#x} "
                f"(expected {decoded.sp:#x})"
            ),
        )
    saved_pc = _saved_pc(target, selection, elf, top, expected_pc, read)
    if (
        saved_pc is None
        or saved_pc.pc != expected_pc
        or saved_pc.how not in ("started", "unstarted")
    ):
        return replace(
            result,
            bucket="stackpc-mismatch",
            detail=f"stackpc={saved_pc!r} (expected {expected_pc:#x} with started or unstarted proof)",
            actual_pc=saved_pc.pc if saved_pc is not None else None,
        )
    return replace(result, status="pass", bucket="ok", detail="")


def run_slice_init_suite(targets: Iterable[InitSliceTarget]) -> SliceSuiteReport:
    """Execute and verify the three stack-top alignments of every target."""
    results: list[SliceCheckResult] = []
    for target in targets:
        elf = ElfImage.from_path(target.elf_path)
        # NOTE: FreeRTOS RISC-V writes XLEN-wide words at the supplied address.
        offsets = (
            (0, 8, 16)
            if target.rtos == "freertos" and target.isa == "riscv64"
            else ALIGNMENT_OFFSETS
        )
        for offset in offsets:
            if elf is None:
                results.append(
                    SliceCheckResult(
                        target.target_id,
                        offset,
                        "defect",
                        "invalid-elf",
                        str(target.elf_path),
                    )
                )
                continue
            execution = run_init_in_unicorn(target, elf, offset)
            results.append(verify_init_execution(target, elf, execution, offset))
    counts = Counter(result.status for result in results)
    return SliceSuiteReport(
        len(results),
        counts["pass"],
        counts["defect"],
        counts["deferred"],
        tuple(results),
    )


def select_init_slice_targets(
    slices_dir: Path,
    fixtures_dir: Path,
    *,
    source: Literal["all", "slices", "fixtures"] = "all",
    rtos: Rtos | None = None,
    targets: Sequence[str] | None = None,
    isa: str | None = None,
    rebuild: bool = False,
) -> tuple[InitSliceTarget, ...]:
    """Select initializer ELFs and compile the slices when needed."""
    candidates: list[InitSliceTarget] = []
    if source in ("all", "slices"):
        manifest = slices_dir / "manifest.json"
        if rebuild or not manifest.is_file():
            manifest = build_rtos_slices(slices_dir)
        candidates.extend(targets_from_slice_manifest(manifest))
    if source in ("all", "fixtures"):
        candidates.extend(discover_fixture_targets(fixtures_dir))
    return tuple(
        target
        for target in candidates
        if (rtos is None or target.rtos == rtos)
        and (not targets or target.target in targets)
        and (isa is None or target.isa == isa)
    )


def _print_report(report: SliceSuiteReport, targets: Sequence[InitSliceTarget]) -> None:
    by_id = {target.target_id: target for target in targets}
    print(
        f"Initial stack: {report.total} checks, {report.passed} passed, {report.defects} defects, {report.deferred} deferred"
    )
    for source in ("slice", "fixture"):
        counts = Counter(
            result.status
            for result in report.results
            if by_id[result.target_id].source_kind == source
        )
        print(
            f"  {source}: {counts['pass']} passed, {counts['defect']} defects, {counts['deferred']} deferred"
        )
    buckets = Counter(result.bucket for result in report.results)
    for bucket, count in sorted(buckets.items()):
        print(f"  {bucket}: {count}")
    seen: set[tuple[str, str]] = set()
    for result in report.results:
        key = (result.target_id, result.bucket)
        if result.status == "pass" or key in seen:
            continue
        seen.add(key)
        opt = by_id[result.target_id].opt_flag or "fixture build"
        print(
            f"  {result.target_id} ({opt}, offset {result.alignment_offset}): {result.bucket}: {result.detail}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Build missing slices, run the differential suite, and report all verdicts."""
    parser = argparse.ArgumentParser(
        description="Verify compiled RTOS initial task stacks"
    )
    cache = ROOT / "ci" / ".cache"
    parser.add_argument(
        "--slices-dir", type=Path, default=cache / "fuzz" / "rtos_slices"
    )
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--rtos", choices=("freertos", "rtthread"))
    parser.add_argument("--isa", choices=sorted(set(_FIXTURE_ISAS.values())))
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    try:
        targets = select_init_slice_targets(
            args.slices_dir, args.fixtures_dir, rtos=args.rtos, isa=args.isa
        )
        if not targets:
            parser.error("no initial-stack targets match the requested filters")
        report = run_slice_init_suite(targets)
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
            )
    except (OSError, RuntimeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    _print_report(report, targets)
    return int(report.defects != 0)


if __name__ == "__main__":
    raise SystemExit(main())
