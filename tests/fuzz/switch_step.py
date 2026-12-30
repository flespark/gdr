"""Trace compiled RTOS scheduler switches in Unicorn over two task stacks."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from io import BytesIO
from pathlib import Path
from types import MappingProxyType
from typing import Literal, TypedDict

from core.backtrace.scheduler_seed import SchedulerSeed
from core.backtrace.unwind import SeedFrame, UnwindMetadata, UnwindResult, unwind_chain
from core.backtrace.unwind_arm import (
    BASIC_EXC_RETURNS,
    EXC_RETURN_EXTENDED_THREAD_PROCESS,
    EXC_RETURN_THREAD_MAIN,
    EXC_RETURN_THREAD_PROCESS,
    EXTENDED_EXC_RETURNS,
    SCB_CCR_ADDRESS,
    SCB_VTOR_ADDRESS,
    XPSR_ALIGN_BIT,
    XPSR_IPSR_MAX_MASK,
    XPSR_T_BIT,
)
from core.backtrace.unwind_riscv import (
    RiscvSnapshot,
    RiscvTrapSpan,
    decode_riscv_mcause,
    prepare_riscv_handler_unwind,
    u_xlen_mask,
)
from core.backtrace.unwind_segments import ExceptionTransitionContext, StackSegment
from core.elf import (
    EM_ARM,
    MAX_ELF_BYTES,
    ElfImage,
    Endian,
    Reader,
    convention_for_arch,
    cpu_of,
    is_clone_symbol,
)
from core.insn_riscv import EvidenceError, riscv_code_decoder, riscv_instruction_size
from core.insn_thumb import ThumbInstruction, decode_thumb
from core.stack_frame_parser import (
    SavedStackContext,
    decode_profile_slots,
)
from freertos import stack_frame_profile as freertos_profiles
from freertos.backtrace import arm_scheduler_switch as freertos_arm
from freertos.backtrace import riscv_scheduler_switch as freertos_riscv
from freertos.backtrace import riscv_trap_profile as freertos_trap_profile
from freertos.backtrace import scheduler_seed_arm as freertos_seed
from freertos.backtrace import scheduler_seed_riscv as freertos_riscv_seed
from freertos.backtrace import switch_runtime
from freertos.backtrace import unwind as freertos_unwind
from rtthread import stack_frame_profile as rtthread_profiles
from rtthread.backtrace import arm_scheduler_switch as rtthread_arm
from rtthread.backtrace import riscv_scheduler_switch as rtthread_riscv
from rtthread.backtrace import scheduler_seed_arm as rtthread_seed
from rtthread.backtrace import scheduler_seed_riscv as rtthread_riscv_seed
from rtthread.backtrace import unwind as rtthread_unwind

from .corpus.rtos_slices.build import Rtos
from .slice_init import (
    ARM_CPACR_ADDR,
    DEFAULT_FIXTURES_DIR,
    PAGE_SIZE,
    InitSliceTarget,
    _allocated_sections,
    _create_unicorn_cpu,
    _decode_saved_seed,
    _exit_pc,
    _initializer_args,
    _load_segments,
    _page_ranges,
    _scratch_base,
    _Unicorn,
    discover_fixture_targets,
)

MAX_STEPS = 4096
SCB_BASE = 0xE000E000
SCB_ICSR = 0xE000ED04
SCB_FPCCR = 0xE000EF34
PENDSVSET = 1 << 28
CLINT_BASE = 0x02000000
CLINT_MTIMECMP = 0x02004000
PLIC_BASE = 0x0C000000
MSTATUS_TRAP = 0x1880

_RTTHREAD_TARGETS = {"microbit", "mps2-an385", "mps2-an505", "rv32", "rv64"}
_FREERTOS_TARGETS = {
    "microbit",
    "mps2-an385",
    "mps2-an386",
    "mps2-an505",
    "qemu-virt-rv32",
    "qemu-virt-rv64",
}
_FREERTOS_VARIANTS = {
    "mps2-an386": {"soft", "softfp", "fpu", "sched", "fault"},
    "mps2-an505": {"full", "fpu", "sched", "fault"},
}
_RTTHREAD_GLOBALS = (
    "rt_current_thread",
    "rt_interrupt_nest",
    "rt_interrupt_from_thread",
    "rt_interrupt_to_thread",
    "rt_thread_switch_interrupt_flag",
    "rt_trustzone_current_context",
)
_FREERTOS_GLOBALS = (
    "pxCurrentTCB",
    "pxReadyTasksLists",
    "uxTopReadyPriority",
    "xISRStackTop",
    "xCriticalNesting",
    "uxSchedulerSuspended",
    "xSchedulerRunning",
)

FrameKind = Literal["basic", "extended", "initial"]


@dataclass(frozen=True)
class StackBounds:
    """Half-open byte range for one task or IRQ stack."""

    low: int
    high: int


@dataclass(frozen=True)
class SwitchTask:
    """Task bounds and seed evidence, including the observed outermost return PC."""

    stack: StackBounds
    tcb: int
    sp_slot: int
    saved_top: int
    entry: int
    seed: SeedFrame
    expected_stack: tuple[int, ...]


@dataclass(frozen=True)
class SwitchScenario:
    """One compiled entry path and the incoming task frame kind."""

    name: str
    frame: FrameKind = "basic"


@dataclass(frozen=True)
class SwitchStepSnapshot:
    """Pre-instruction GPRs by DWARF register number and memory by page address."""

    pc: int
    size: int
    symbol: str | None
    gprs: Mapping[int, int]
    sysregs: Mapping[str, int]
    globals: Mapping[str, int]
    task_tops: tuple[int, int]
    ram: Mapping[int, bytes]
    elf: ElfImage

    def read(self, address: int, size: int) -> bytes | None:
        """Read mapped memory at this instruction, including cross-page reads."""
        if size <= 0:
            return None
        parts: list[bytes] = []
        end = address + size
        while address < end:
            page = address & -PAGE_SIZE
            data = self.ram.get(page)
            if data is None:
                return None
            length = min(end, page + PAGE_SIZE) - address
            offset = address - page
            parts.append(data[offset : offset + length])
            address += length
        return b"".join(parts)


@dataclass(frozen=True)
class SwitchScenarioTrace:
    """Preflight evidence, ordered instruction snapshots, and Task B resume state."""

    target: InitSliceTarget
    scenario: SwitchScenario
    task_a: SwitchTask
    task_b: SwitchTask
    irq_stack: StackBounds
    steps: tuple[SwitchStepSnapshot, ...]
    resumed_pc: int
    resumed_gprs: Mapping[int, int]
    resumed_sysregs: Mapping[str, int]

    def summary(self) -> dict[str, object]:
        """Return JSON-ready execution counts and expected and actual PCs."""
        return {
            "target": self.target.target_id,
            "elf": str(self.target.elf_path),
            "scenario": self.scenario.name,
            "frame": self.scenario.frame,
            "expected_stack_a": self.task_a.expected_stack,
            "expected_stack_b": self.task_b.expected_stack,
            "resumed_pc": self.resumed_pc,
            "steps": len(self.steps),
            "symbols": dict(Counter(step.symbol for step in self.steps if step.symbol)),
        }


def discover_switch_fixtures(fixtures_dir: Path) -> tuple[InitSliceTarget, ...]:
    """Return cached fixture ELFs with supported switch-step ports."""

    def supported(target: InitSliceTarget) -> bool:
        if target.rtos == "rtthread":
            return target.target in _RTTHREAD_TARGETS
        variants = _FREERTOS_VARIANTS.get(target.target)
        return target.target in _FREERTOS_TARGETS and (
            variants is None or target.variant in variants
        )

    return tuple(filter(supported, discover_fixture_targets(fixtures_dir)))


def switch_scenarios(target: InitSliceTarget) -> tuple[SwitchScenario, ...]:
    """List the switch and first-start paths applicable to a fixture."""
    if target.arch == "riscv":
        if target.rtos == "rtthread":
            return (
                SwitchScenario("cooperative"),
                SwitchScenario("timer-irq"),
                SwitchScenario("switch-to", "initial"),
            )
        return (
            SwitchScenario("ecall"),
            SwitchScenario("timer-irq"),
            SwitchScenario("start-first", "initial"),
        )
    if target.rtos == "rtthread":
        scenarios = [
            SwitchScenario("cooperative"),
            SwitchScenario("switch-to", "initial"),
        ]
    else:
        scenarios = [SwitchScenario("pendsv"), SwitchScenario("svc", "initial")]
    if target.fpu:
        scenarios.append(SwitchScenario(f"{scenarios[0].name}-fpu", "extended"))
    return tuple(scenarios)


@dataclass(frozen=True)
class _Field:
    offset: int
    size: int


@dataclass(frozen=True)
class _Layout:
    size: int
    fields: Mapping[str, _Field]


@dataclass(frozen=True)
class _Fixture:
    elf: ElfImage
    images: tuple[tuple[int, int, bytes], ...]
    ranges: tuple[tuple[int, int], ...]
    objects: Mapping[str, _Field]
    layouts: Mapping[str, _Layout]
    absolutes: Mapping[str, int]
    metadata: UnwindMetadata
    context: SavedStackContext
    fpu_context: SavedStackContext | None
    riscv_trap: freertos_trap_profile.RiscvTrapAnalysis | None

    def address(self, name: str) -> int:
        address = self.absolutes.get(name, self.elf.resolve_static_symbol(name))
        if address is None:
            raise ValueError(f"missing fixture symbol {name}")
        return address


def _load_fixture(target: InitSliceTarget) -> _Fixture:
    with target.elf_path.open("rb") as stream:
        data = stream.read(MAX_ELF_BYTES + 1)
    if len(data) > MAX_ELF_BYTES:
        raise ValueError("fixture exceeds the ELF file size limit")
    elf = ElfImage.from_bytes(data)
    if elf is None or elf.endian != "little":
        raise ValueError("expected a little-endian fixture ELF")
    cpu = cpu_of(elf)
    if (cpu.reason, cpu.family, cpu.isa) != ("ok", target.arch, target.isa):
        raise ValueError(f"expected {target.isa} fixture, found {cpu}")
    images = (*_load_segments(data, elf), *_allocated_sections(data))
    ranges = _page_ranges(((addr, size) for addr, size, _ in images), elf.pointer_size)
    selection = (
        rtthread_profiles.select_context(elf)
        if target.rtos == "rtthread"
        else freertos_profiles.select_context(elf, macros=target.macros)
    )
    if selection.context is None:
        raise ValueError(f"missing saved profile ({selection.reason})")
    riscv_trap = None
    if target.rtos == "freertos" and target.arch == "riscv":
        riscv_trap = freertos_trap_profile.analyze_riscv_trap_blocks(elf)
        if isinstance(riscv_trap, str):
            raise ValueError(f"missing FreeRTOS trap slots ({riscv_trap})")
    objects, layouts, absolutes = _dwarf_layouts(data, target.rtos)
    return _Fixture(
        elf,
        images,
        tuple(ranges),
        objects,
        layouts,
        absolutes,
        UnwindMetadata.from_elf(elf),
        selection.context,
        selection.alt_context,
        riscv_trap,
    )


def _dwarf_layouts(
    data: bytes, rtos: str
) -> tuple[dict[str, _Field], dict[str, _Layout], dict[str, int]]:
    parser = importlib.import_module("elftools.elf.elffile").ELFFile(BytesIO(data))
    symtab = parser.get_section_by_name(".symtab")
    if symtab is None:
        raise ValueError("missing fixture .symtab")
    objects: dict[str, _Field] = {
        symbol.name: _Field(symbol["st_value"], symbol["st_size"])
        for symbol in symtab.iter_symbols()
        if symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_size"] > 0
    }
    absolutes: dict[str, int] = {
        symbol.name: symbol["st_value"]
        for symbol in symtab.iter_symbols()
        if symbol["st_shndx"] == "SHN_ABS" and symbol.name
    }
    names = (
        {b"rt_thread"}
        if rtos == "rtthread"
        else {b"tskTaskControlBlock", b"xLIST", b"xLIST_ITEM", b"xMINI_LIST_ITEM"}
    )
    layouts: dict[str, _Layout] = {}
    for cu in parser.get_dwarf_info().iter_CUs():
        for die in cu.iter_DIEs():
            if die.tag != "DW_TAG_structure_type":
                continue
            name = die.attributes.get("DW_AT_name")
            size = die.attributes.get("DW_AT_byte_size")
            if name is None or name.value not in names or size is None:
                continue
            fields: dict[str, _Field] = {}
            for member in die.iter_children():
                field_name = member.attributes.get("DW_AT_name")
                location = member.attributes.get("DW_AT_data_member_location")
                if (
                    field_name is None
                    or location is None
                    or not isinstance(location.value, int)
                ):
                    continue
                field_type = member.get_DIE_from_attribute("DW_AT_type")
                while (
                    "DW_AT_byte_size" not in field_type.attributes
                    and "DW_AT_type" in field_type.attributes
                ):
                    field_type = field_type.get_DIE_from_attribute("DW_AT_type")
                field_size = field_type.attributes.get("DW_AT_byte_size")
                fields[field_name.value.decode()] = _Field(
                    location.value, field_size.value if field_size else 0
                )
            layout = _Layout(size.value, fields)
            names.remove(name.value)
            layouts[name.value.decode()] = layout
            if not names:
                return objects, layouts, absolutes
    if names - {b"xMINI_LIST_ITEM"}:
        raise ValueError(f"missing fixture DWARF types {sorted(names)}")
    return objects, layouts, absolutes


class _Machine:
    def __init__(self, target: InitSliceTarget, fixture: _Fixture) -> None:
        self.target = target
        self.fixture = fixture
        try:
            self.unicorn = importlib.import_module("unicorn")
        except ImportError as exc:
            raise RuntimeError(
                "switch-step execution requires the fuzz-smoke group"
            ) from exc
        self.thumb = target.arch == "arm"
        self.word = fixture.elf.pointer_size
        convention = convention_for_arch(target.arch)
        self.sp = convention.sp_register
        self.lr = convention.return_register
        cpu = _create_unicorn_cpu(self.unicorn, target, fixture.elf, arm_fpu=target.fpu)
        self.uc = cpu.uc
        self.gpr_ids = cpu.gprs
        self.sysreg_ids = cpu.sysregs
        self.fp_ids = cpu.fp
        self.pc_id = cpu.pc
        self.psplim = 0
        base = _scratch_base(fixture.ranges)
        self.stack_a = StackBounds(base, base + PAGE_SIZE)
        self.stack_b = StackBounds(base + 2 * PAGE_SIZE, base + 3 * PAGE_SIZE)
        irq_top = self._irq_top(base + 5 * PAGE_SIZE)
        self.irq_stack = StackBounds(irq_top - PAGE_SIZE, irq_top)
        self.storage = base + 5 * PAGE_SIZE
        self.mmio: dict[int, int] = {}
        for low, high in fixture.ranges:
            self.uc.mem_map(low, high - low)
        for address, _, payload in fixture.images:
            if payload:
                self.uc.mem_write(address, payload)
        self.uc.mem_map(self.storage, PAGE_SIZE)
        for stack in (self.stack_a, self.stack_b):
            self.uc.mem_map(stack.low, PAGE_SIZE)
            self.uc.mem_write(stack.low, bytes([target.expected_fill_byte]) * PAGE_SIZE)
        if not self.thumb and target.rtos == "rtthread":
            if not any(
                low <= self.irq_stack.low and irq_top <= high
                for low, high in fixture.ranges
            ):
                raise ValueError("fixture IRQ stack is outside mapped ELF memory")
        else:
            self.uc.mem_map(self.irq_stack.low, PAGE_SIZE)
        ram_ranges = (
            *fixture.ranges,
            (self.stack_a.low, self.stack_a.high),
            (self.stack_b.low, self.stack_b.high),
            (self.irq_stack.low, self.irq_stack.high),
            (self.storage, self.storage + PAGE_SIZE),
        )
        self.ram_pages = {
            page: b""
            for low, high in ram_ranges
            for page in range(low & -PAGE_SIZE, high, PAGE_SIZE)
        }
        self.dirty_pages = set(self.ram_pages)
        self.uc.hook_add(self.unicorn.UC_HOOK_MEM_WRITE, self._memory_write)
        self._map_mmio()

    def _irq_top(self, default: int) -> int:
        if self.thumb or self.target.rtos == "freertos":
            return default
        if self.word == 4:
            return self.fixture.address("_sp")
        return self.fixture.address("__stack_start__") + self.fixture.address(
            "__STACKSIZE__"
        )

    def _map_mmio(self) -> None:
        if self.thumb:
            vector_table = self.fixture.address("g_pfnVectors")
            for address, value in (
                (SCB_VTOR_ADDRESS, vector_table),
                (SCB_CCR_ADDRESS, XPSR_ALIGN_BIT),
                (ARM_CPACR_ADDR, (0xF << 20) if self.target.fpu else 0),
                (SCB_FPCCR, 0),
            ):
                self.write_mmio(address, 4, value)
            self._map_mmio_region(SCB_BASE, PAGE_SIZE)
            self.write(vector_table, self.irq_stack.high, 4)
        else:
            self._map_mmio_region(CLINT_BASE, 0x10000)
            self._map_mmio_region(PLIC_BASE, 0x400000)

    def _map_mmio_region(self, base: int, size: int) -> None:
        def read(_uc: _Unicorn, offset: int, width: int, _data: object) -> int:
            return self.read_mmio(base + offset, width)

        def write(
            _uc: _Unicorn, offset: int, width: int, value: int, _data: object
        ) -> None:
            address = base + offset
            self.write_mmio(address, width, value)

        self.uc.mmio_map(base, size, read, None, write, None)

    def write_mmio(self, address: int, width: int, value: int) -> None:
        for i, byte in enumerate(value.to_bytes(width, "little")):
            self.mmio[address + i] = byte

    def read_mmio(self, address: int, width: int) -> int:
        return sum(self.mmio.get(address + i, 0) << (8 * i) for i in range(width))

    def _dirty(self, address: int, size: int) -> None:
        for page in range(address & -PAGE_SIZE, address + size, PAGE_SIZE):
            if page in self.ram_pages:
                self.dirty_pages.add(page)

    def _memory_write(
        self,
        _uc: _Unicorn,
        _access: int,
        address: int,
        size: int,
        _value: int,
        _data: object,
    ) -> None:
        self._dirty(address, size)

    def snapshot_ram(self) -> Mapping[int, bytes]:
        for page in self.dirty_pages:
            self.ram_pages[page] = self.read(page, PAGE_SIZE)
        self.dirty_pages.clear()
        pages = self.ram_pages.copy()
        if self.thumb:
            scb = bytearray(PAGE_SIZE)
            for address, value in self.mmio.items():
                scb[address - SCB_BASE] = value
            pages[SCB_BASE] = bytes(scb)
        return MappingProxyType(pages)

    def read(self, address: int, size: int) -> bytes:
        return bytes(self.uc.mem_read(address, size))

    def write(self, address: int, value: int, size: int = 0) -> None:
        width = size or self.word
        self.uc.mem_write(address, value.to_bytes(width, "little"))
        self._dirty(address, width)

    def field(self, address: int, layout: _Layout, name: str, value: int) -> None:
        field = layout.fields[name]
        self.write(address + field.offset, value, field.size)

    def global_value(self, name: str) -> int:
        field = self.fixture.objects[name]
        return int.from_bytes(
            self.read(field.offset, min(field.size, self.word)), "little"
        )

    def set_global(self, name: str, value: int, *, optional: bool = False) -> None:
        field = self.fixture.objects.get(name)
        if field is None:
            if optional:
                return
            raise ValueError(f"missing fixture object {name}")
        self.write(field.offset, value, field.size)

    def gprs(self) -> dict[int, int]:
        return {i: self.uc.reg_read(reg) for i, reg in self.gpr_ids.items()}

    def set_gprs(self, values: Mapping[int, int]) -> None:
        for reg, value in values.items():
            if self.gpr_ids[reg] != self.pc_id:
                self.uc.reg_write(self.gpr_ids[reg], value)

    def sysregs(self) -> dict[str, int]:
        regs = {name: self.uc.reg_read(reg) for name, reg in self.sysreg_ids.items()}
        if self.thumb:
            regs["PSPLIM"] = self.psplim
            regs["CCR"] = self.read_mmio(SCB_CCR_ADDRESS, 4)
        return regs

    def sysreg(self, name: str, value: int) -> None:
        self.uc.reg_write(self.sysreg_ids[name], value)

    def start(self, pc: int, callback: Callable[[int, int], None]) -> None:
        def visit(_uc: _Unicorn, address: int, size: int, _data: object) -> None:
            callback(address, size)

        hook = self.uc.hook_add(self.unicorn.UC_HOOK_CODE, visit)
        try:
            self.uc.emu_start(pc | int(self.thumb), 0, count=MAX_STEPS)
        except self.unicorn.UcError as exc:
            raise ValueError(f"{exc} at {self.uc.reg_read(self.pc_id):#x}") from exc
        finally:
            self.uc.hook_del(hook)

    def call(self, pc: int, args: Sequence[int]) -> int:
        first_arg = 0 if self.thumb else 10
        sentinel = self.fixture.address(
            "worker3_entry" if self.target.rtos == "rtthread" else "gdr_ready_spin"
        )
        self.set_gprs(
            {
                self.sp: self.irq_stack.high,
                self.lr: sentinel | int(self.thumb),
                **dict(enumerate(args, start=first_arg)),
            }
        )

        def stop(address: int, _size: int) -> None:
            if address == sentinel:
                self.uc.emu_stop()

        self.start(pc, stop)
        if self.uc.reg_read(self.pc_id) != sentinel:
            raise ValueError(f"fixture call {pc:#x} did not return")
        return self.uc.reg_read(self.gpr_ids[first_arg])


# --- Task stacks and kernel state --------------------------------------------


@dataclass(frozen=True)
class _LiveTask:
    entry: int
    seed: SeedFrame
    expected: tuple[int, ...]
    xpsr: int
    fp: tuple[int, ...] = ()
    ecall_pc: int | None = None


def _fixture_exit_pc(target: InitSliceTarget, elf: ElfImage) -> int | None:
    if target.rtos != "rtthread":
        return _exit_pc(target, elf, 0)
    for name in ("rt_thread_exit", "_thread_exit"):
        address = elf.resolve_static_symbol(name)
        if address is not None:
            return address | int(target.arch == "arm")
    return None


def _task_exit(machine: _Machine) -> int:
    exit_pc = _fixture_exit_pc(machine.target, machine.fixture.elf)
    if exit_pc is None:
        raise ValueError("fixture task return sentinel is unavailable")
    return exit_pc


def _prepare_live_task(
    machine: _Machine,
    stack: StackBounds,
    tag: int,
    *,
    cooperative: bool = False,
    ecall: bool = False,
    incoming: bool = False,
) -> _LiveTask:
    target, fixture = machine.target, machine.fixture
    if target.rtos == "rtthread":
        entry_name, middle_name, leaf_name = (
            "worker3_entry",
            "gdr_bt_live_middle",
            "gdr_bt_live_leaf",
        )
        point = fixture.address("gdr_bt_live_stop")
    else:
        entry_name, middle_name, leaf_name = (
            "gdr_ready_spin",
            "gdr_rv_spin_mid",
            "gdr_rv_spin_leaf",
        )
        point = fixture.elf.resolve_static_symbol(leaf_name)
    if target.rtos == "freertos" and (point is None or ecall or incoming):
        entry_name = "gdr_ready_task" if incoming else "gdr_delay_task"
        middle_name = "vTaskDelay"
        point = None
    decoder = None
    if ecall:
        capstone = importlib.import_module("capstone")
        mode = getattr(capstone, f"CS_MODE_RISCV{machine.word * 8}")
        decoder = capstone.Cs(capstone.CS_ARCH_RISCV, mode | capstone.CS_MODE_RISCVC)
    entry = fixture.address(entry_name)
    middle = fixture.address(middle_name)
    leaf = fixture.elf.resolve_static_symbol(leaf_name)
    arm = machine.thumb
    argument = 0 if arm else 10
    registers = {reg: tag * 0x100 + reg for reg in machine.gpr_ids}
    exit_pc = _task_exit(machine)
    registers.update({machine.sp: stack.high, machine.lr: exit_pc, argument: tag})
    if arm:
        machine.sysreg("CONTROL", 0)
        machine.sysreg("XPSR", XPSR_T_BIT)
    else:
        registers[3] = fixture.elf.symbol_address("__global_pointer$") or 0
        if target.rtos == "freertos":
            registers[4] = 0
        machine.sysreg("MSTATUS", MSTATUS_TRAP)
    machine.set_gprs(registers)
    resumes: list[int] = []
    stopped: int | None = None
    stopped_size = 0
    normalize = convention_for_arch(target.arch).normalize_pc

    def visit(pc: int, size: int) -> None:
        nonlocal stopped, stopped_size
        if pc == middle or (pc == leaf and not ecall):
            resumes.append(normalize(machine.uc.reg_read(machine.gpr_ids[machine.lr])))
            if pc == middle and ecall:
                machine.set_gprs({argument: 0})
        if decoder is not None:
            insn = next(decoder.disasm(machine.read(pc, size), pc, 1), None)
            at_stop = insn is not None and insn.mnemonic == "ecall"
        elif cooperative:
            at_stop = len(resumes) == 2 and pc == resumes[-1]
        else:
            at_stop = pc == (middle if point is None else point)
        if at_stop:
            stopped, stopped_size = pc, size
            machine.uc.emu_stop()

    machine.start(entry, visit)
    if stopped is None or len(resumes) != (1 if ecall or point is None else 2):
        raise ValueError(f"fixture task chain did not reach its stop from {entry_name}")
    resume_pc = stopped + stopped_size if ecall else stopped
    exit_root = normalize(exit_pc)
    callers = tuple(reversed(resumes[:1] if cooperative else resumes))
    expected = (resume_pc, *callers, *((exit_root,) if exit_root else ()))
    regs = machine.gprs()
    xpsr = machine.sysregs().get("XPSR", 0)
    fp = tuple(0x3F800000 + tag * 0x100 + i for i in range(32))
    if machine.fp_ids:
        fp += (0,)
    else:
        fp = ()
    return _LiveTask(
        entry,
        SeedFrame(
            resume_pc,
            regs[machine.sp],
            MappingProxyType(regs),
            "current",
            exit_root,
            "task-exit",
        ),
        expected,
        xpsr,
        fp,
        stopped if ecall else None,
    )


def _arm_hardware_frame(
    machine: _Machine,
    regs: Mapping[int, int],
    sp: int,
    xpsr: int,
    pc: int,
    fp: tuple[int, ...],
) -> int:
    padded = bool(machine.read_mmio(SCB_CCR_ADDRESS, 4) & XPSR_ALIGN_BIT and sp % 8)
    status = (xpsr & ~(XPSR_ALIGN_BIT | XPSR_IPSR_MAX_MASK)) | XPSR_T_BIT
    if padded:
        status |= XPSR_ALIGN_BIT
    words = [*(regs[r] for r in (0, 1, 2, 3, 12, 14)), pc, status]
    if fp:
        words.extend((*fp[:16], fp[32], 0))
    if padded:
        words.append(0)
    base = sp - 4 * len(words)
    for i, value in enumerate(words):
        machine.write(base + 4 * i, value, 4)
    return base


def _save_live_task(
    machine: _Machine,
    target: InitSliceTarget,
    stack: StackBounds,
    task: _LiveTask,
    profile: SavedStackContext,
) -> int:
    seed = task.seed
    hw_start = 0
    if machine.thumb:
        hw_start = _arm_hardware_frame(
            machine,
            seed.regs,
            seed.sp,
            task.xpsr,
            seed.pc,
            task.fp if profile.fpu else (),
        )
        if profile.status_offset is None:
            raise ValueError("missing saved xPSR slot")
        top = hw_start - (profile.status_offset - 7 * machine.word)
    else:
        top = seed.sp - profile.sp_offset
        machine.write(top + profile.pc_offset, seed.pc)
        machine.write(top + profile.lr_offset, seed.regs[machine.lr])
    if not stack.low <= top < seed.sp <= stack.high:
        raise ValueError("compiled saved frame exceeds task stack")
    for reg, off in profile.registers:
        machine.write(top + off, seed.regs[reg])
    if machine.thumb:
        exc_return = (
            EXC_RETURN_EXTENDED_THREAD_PROCESS
            if profile.fpu
            else EXC_RETURN_THREAD_PROCESS
        )
        if profile.fpu:
            for i, value in enumerate(task.fp[16:32]):
                machine.write(hw_start - 64 + i * 4, value, 4)
        if target.isa == "armv8-m.mainline":
            if target.rtos == "rtthread":
                for i, value in enumerate(
                    (0, exc_return, stack.low, 2 | (4 if profile.fpu else 0))
                ):
                    machine.write(top + i * 4, value, 4)
            else:
                machine.write(top + freertos_unwind.CM33_PSPLIM_SLOT, stack.low)
                machine.write(top + freertos_unwind.CM33_EXC_RETURN_SLOT, exc_return)
        elif target.rtos == "freertos":
            if target.target == "microbit":
                machine.write(top, exc_return)
            elif profile.profile_id in (
                freertos_unwind.ARMV7M_CM4F_BASIC.profile_id,
                freertos_unwind.ARMV7M_CM4F_FPU.profile_id,
            ):
                machine.write(top + freertos_unwind.CM4F_EXC_RETURN_SLOT, exc_return)
    elif target.rtos == "rtthread":
        machine.write(top + 2 * machine.word, MSTATUS_TRAP)
    else:
        analysis = machine.fixture.riscv_trap
        if analysis is None:
            raise ValueError("missing FreeRTOS RISC-V trap layout")
        machine.write(top + analysis.prologue.mstatus_offset, MSTATUS_TRAP)
        if analysis.prologue.critical_nesting_offset is not None:
            machine.write(top + analysis.prologue.critical_nesting_offset, 0)
    return top


def _init_task(
    machine: _Machine, stack: StackBounds, profile: SavedStackContext
) -> tuple[_LiveTask, int]:
    target, fixture = machine.target, machine.fixture
    entry = (
        fixture.address("worker3_entry")
        if target.rtos == "rtthread"
        else fixture.elf.resolve_static_symbol("gdr_unstarted")
        or fixture.address("gdr_ready_spin")
    )
    exit_pc = _task_exit(machine)
    param = 0xB001
    stack_arg = stack.high - (machine.word if target.rtos == "rtthread" else 0)
    args = _initializer_args(
        target,
        entry=entry | int(machine.thumb),
        param=param,
        exit_pc=exit_pc,
        stack_arg=stack_arg,
        stack_low=stack.low,
    )
    if machine.thumb:
        machine.sysreg("CONTROL", 0)
    top = machine.call(fixture.address(target.init_symbol), args)
    decoded, reason = decode_profile_slots(
        profile,
        top,
        machine.read,
        endian="little",
        stack_low=stack.low,
        stack_high=stack.high,
    )
    if decoded is None:
        raise ValueError(f"initializer produced an invalid saved frame ({reason})")
    if (
        decoded.code_pc,
        decoded.registers.get(0 if machine.thumb else 10),
        decoded.lr,
    ) != (entry, param, exit_pc):
        raise ValueError(
            "initializer frame differs from the entry, argument, or exit sentinel"
        )
    expected_regs = dict(decoded.registers)
    if machine.thumb:
        expected_regs[15] = entry
        if (
            target.rtos == "freertos"
            and fixture.elf.symbol_address("vRestoreContextOfFirstTask") is not None
        ):
            # NOTE: The bootstrap restores the hardware frame and leaves r4–r11 live.
            expected_regs.update(dict.fromkeys(range(4, 12), 0))
    else:
        expected_regs[3] = fixture.elf.symbol_address("__global_pointer$") or 0
        if target.rtos == "freertos":
            # NOTE: xPortStartFirstTask loads the entry PC into ra and branches through it.
            expected_regs[1] = entry
    seed = SeedFrame(
        entry, decoded.sp, MappingProxyType(expected_regs), "unstarted", entry
    )
    return _LiveTask(entry, seed, (entry,), decoded.status or 0), top


def _verify_stack(machine: _Machine, stack: StackBounds, task: _LiveTask) -> None:
    result = unwind_chain(
        task.seed,
        machine.fixture.metadata,
        read=machine.read,
        allow_frame_pointer=False,
        stack_low=stack.low,
        stack_high=stack.high,
    )
    actual = tuple(frame.pc for frame in result.frames)
    if actual != task.expected or not result.complete:
        raise ValueError(
            f"task preflight expected {tuple(map(hex, task.expected))}, "
            f"got {tuple(map(hex, actual))} ({result.stop_reason})"
        )
    if any(frame.method not in {"ehabi", "cfi", "seed"} for frame in result.frames):
        raise ValueError(
            f"task preflight did not use ELF unwind metadata ({result.method})"
        )


def _set_rtthread_tasks(
    machine: _Machine, scenario: SwitchScenario, tasks: tuple[SwitchTask, SwitchTask]
) -> None:
    old, new = tasks
    layout = machine.fixture.layouts["rt_thread"]
    for task in tasks:
        machine.field(task.tcb, layout, "sp", task.saved_top)
        machine.field(task.tcb, layout, "entry", task.entry | int(machine.thumb))
        machine.field(task.tcb, layout, "stack_addr", task.stack.low)
        machine.field(task.tcb, layout, "stack_size", task.stack.high - task.stack.low)
    timer = scenario.name == "timer-irq"
    machine.set_global("rt_current_thread", old.tcb if timer else new.tcb)
    machine.set_global("rt_trustzone_current_context", 0, optional=True)
    for name in (
        "rt_interrupt_from_thread",
        "rt_interrupt_to_thread",
        "rt_thread_switch_interrupt_flag",
    ):
        machine.set_global(name, 0)
    if timer:
        machine.field(old.tcb, layout, "remaining_tick", 2)
        machine.call(machine.fixture.address("rt_system_timer_init"), ())


def _set_freertos_tasks(
    machine: _Machine, scenario: SwitchScenario, tasks: tuple[SwitchTask, SwitchTask]
) -> None:
    fixture = machine.fixture
    task_layout = fixture.layouts["tskTaskControlBlock"]
    list_layout = fixture.layouts["xLIST"]
    item_layout = fixture.layouts["xLIST_ITEM"]
    mini_layout = fixture.layouts.get("xMINI_LIST_ITEM", item_layout)
    ready = fixture.objects["pxReadyTasksLists"]
    priorities = ready.size // list_layout.size
    if priorities < 2 or ready.size % list_layout.size:
        raise ValueError("invalid FreeRTOS ready-list array")
    priority = 1
    list_end = list_layout.fields["xListEnd"].offset
    item_offset = task_layout.fields["xStateListItem"].offset
    max_tick = (1 << (8 * item_layout.fields["xItemValue"].size)) - 1

    def init_list(address: int, items: Sequence[int] = ()) -> None:
        sentinel = address + list_end
        links = [sentinel, *items, sentinel]
        machine.field(address, list_layout, "uxNumberOfItems", len(items))
        machine.field(address, list_layout, "pxIndex", sentinel)
        machine.field(sentinel, mini_layout, "xItemValue", max_tick)
        machine.field(sentinel, mini_layout, "pxNext", links[1])
        machine.field(sentinel, mini_layout, "pxPrevious", links[-2])
        for before, item, after in zip(links[:-2], links[1:-1], links[2:], strict=True):
            machine.field(item, item_layout, "pxNext", after)
            machine.field(item, item_layout, "pxPrevious", before)
            machine.field(item, item_layout, "pvContainer", address)

    old, new = tasks
    items = [task.tcb + item_offset for task in (new, old)]
    for i in range(priorities):
        init_list(ready.offset + i * list_layout.size, items if i == priority else ())
    for task in tasks:
        for field, value in (
            ("pxTopOfStack", task.saved_top),
            ("pxStack", task.stack.low),
            ("pxEndOfStack", task.stack.high - machine.word),
            ("uxPriority", priority),
        ):
            if field in task_layout.fields:
                machine.field(task.tcb, task_layout, field, value)
        machine.field(task.tcb + item_offset, item_layout, "pvOwner", task.tcb)
    first = scenario.frame == "initial"
    machine.field(
        ready.offset + priority * list_layout.size,
        list_layout,
        "pxIndex",
        items[0 if first else 1],
    )
    machine.set_global("pxCurrentTCB", new.tcb if first else old.tcb)
    bitmap = (
        machine.target.macros.get("configUSE_PORT_OPTIMISED_TASK_SELECTION", "0") == "1"
    )
    machine.set_global("uxTopReadyPriority", 1 << priority if bitmap else priority)
    machine.set_global("uxSchedulerSuspended", 0)
    machine.set_global("xSchedulerRunning", 1)
    machine.set_global("xCriticalNesting", 0, optional=True)
    machine.set_global("xISRStackTop", machine.irq_stack.high, optional=True)

    if scenario.name == "timer-irq":
        for name in ("xDelayedTaskList1", "xDelayedTaskList2"):
            init_list(fixture.address(name))
        machine.set_global("pxDelayedTaskList", fixture.address("xDelayedTaskList1"))
        machine.set_global(
            "pxOverflowDelayedTaskList", fixture.address("xDelayedTaskList2")
        )
        machine.set_global("xNextTaskUnblockTime", max_tick)
        machine.set_global("pullMachineTimerCompareRegister", CLINT_MTIMECMP)
        machine.set_global("ullNextTime", 1)
        machine.set_global("uxTimerIncrementsForOneTick", 1)


def _setup_tasks(
    machine: _Machine, scenario: SwitchScenario
) -> tuple[SwitchTask, SwitchTask, _LiveTask, _LiveTask]:
    target, fixture = machine.target, machine.fixture
    layout = fixture.layouts[
        "rt_thread" if target.rtos == "rtthread" else "tskTaskControlBlock"
    ]
    sp_field = layout.fields["sp" if target.rtos == "rtthread" else "pxTopOfStack"]
    profile = fixture.fpu_context if scenario.frame == "extended" else fixture.context
    if profile is None:
        raise ValueError("fixture has no extended saved profile")
    old = _prepare_live_task(
        machine,
        machine.stack_a,
        0xA,
        cooperative=scenario.name in ("cooperative", "cooperative-fpu"),
        ecall=scenario.name == "ecall",
    )
    if scenario.frame == "initial":
        new, new_top = _init_task(machine, machine.stack_b, profile)
    else:
        new = _prepare_live_task(
            machine,
            machine.stack_b,
            0xB,
            incoming=True,
            cooperative=target.rtos == "rtthread" and scenario.name == "timer-irq",
        )
        new_top = _save_live_task(machine, target, machine.stack_b, new, profile)
    _verify_stack(machine, machine.stack_a, old)
    _verify_stack(machine, machine.stack_b, new)
    tcb_a = machine.storage + 32
    tcb_b = tcb_a + ((layout.size + 15) & -16)
    if tcb_b + layout.size > machine.storage + PAGE_SIZE:
        raise ValueError("fixture TCBs exceed the allocated storage")

    def task(stack: StackBounds, tcb: int, top: int, live: _LiveTask) -> SwitchTask:
        return SwitchTask(
            stack, tcb, tcb + sp_field.offset, top, live.entry, live.seed, live.expected
        )

    # NOTE: The running task's saved SP is stale until the port saves its live stack.
    tasks = (
        task(machine.stack_a, tcb_a, machine.stack_a.low, old),
        task(machine.stack_b, tcb_b, new_top, new),
    )
    if target.rtos == "rtthread":
        _set_rtthread_tasks(machine, scenario, tasks)
    else:
        _set_freertos_tasks(machine, scenario, tasks)
    return tasks[0], tasks[1], old, new


# --- Switch execution --------------------------------------------------------


class _Trace:
    def __init__(self, machine: _Machine, tasks: tuple[SwitchTask, SwitchTask]) -> None:
        self.machine = machine
        self.tasks = tasks
        self.steps: list[SwitchStepSnapshot] = []
        existing = machine.fixture.objects
        names = (
            _RTTHREAD_GLOBALS
            if machine.target.rtos == "rtthread"
            else _FREERTOS_GLOBALS
        )
        self.global_names = tuple(name for name in names if name in existing)
        self.symbols: dict[int, str | None] = {}
        self.ranges = self._assembly_ranges()

    def _assembly_ranges(self) -> tuple[tuple[int, int, str], ...]:
        fixture = self.machine.fixture
        if fixture.riscv_trap is not None:
            trap = fixture.riscv_trap
            first = fixture.address("xPortStartFirstTask")
            return (
                (first, _riscv_return_end(fixture.elf, first), "xPortStartFirstTask"),
                (trap.trap_start, trap.restore.proc_pc, "freertos_risc_v_trap_handler"),
                (trap.restore.proc_pc, trap.trap_end, "processed_source"),
            )
        if self.machine.target.rtos != "rtthread":
            return ()
        switch = "rt_hw_context_switch"
        first = "rt_hw_context_switch_to"
        restore = "rt_hw_context_switch_exit"
        if self.machine.thumb:
            pend = "PendSV_Handler"
            names = (
                (switch, pend),
                (pend, first),
                (first, "rt_hw_interrupt_thread_switch"),
            )
        else:
            names = (
                (first, switch),
                (switch, restore),
                ("trap_entry", "spurious_interrupt"),
            )
        spans = [
            (fixture.address(start), fixture.address(end), start)
            for start, end in names
        ]
        if not self.machine.thumb:
            for name in (restore, "spurious_interrupt"):
                start = fixture.address(name)
                end = _riscv_return_end(fixture.elf, start)
                spans.append((start, end, name))
        return tuple(spans)

    def _symbol(self, pc: int) -> str | None:
        if pc not in self.symbols:
            name = next(
                (name for low, high, name in self.ranges if low <= pc < high), None
            )
            if name is None:
                function = self.machine.fixture.elf.function_containing(pc)
                name = function.name if function else None
            self.symbols[pc] = name
        return self.symbols[pc]

    def capture(self, pc: int, size: int) -> SwitchStepSnapshot:
        machine = self.machine
        if len(self.steps) == MAX_STEPS:
            raise ValueError(f"switch exceeds {MAX_STEPS} instructions")
        a, b = self.tasks
        snapshot = SwitchStepSnapshot(
            pc,
            size,
            self._symbol(pc),
            MappingProxyType(machine.gprs()),
            MappingProxyType(machine.sysregs()),
            MappingProxyType(
                {name: machine.global_value(name) for name in self.global_names}
            ),
            (
                int.from_bytes(machine.read(a.sp_slot, machine.word), "little"),
                int.from_bytes(machine.read(b.sp_slot, machine.word), "little"),
            ),
            machine.snapshot_ram(),
            machine.fixture.elf,
        )
        self.steps.append(snapshot)
        return snapshot


def _riscv_return_end(elf: ElfImage, start: int) -> int:
    pc = start
    while pc < start + 256:
        first = elf.read_at(pc, 2)
        if first is None:
            break
        size = riscv_instruction_size(first)
        raw = elf.read_at(pc, size)
        if raw is None:
            break
        insn = riscv_code_decoder(
            int.from_bytes(raw, "little"), size, pc, elf.pointer_size * 8
        )
        pc += size
        if insn[0] in ("mret", "ret") or insn[:2] in (("jal", 0), ("jalr", 0)):
            return pc
    raise ValueError(f"unbounded RISC-V restore block at {start:#x}")


def _arm_initialize_psplim(machine: _Machine, low: int) -> None:
    elf = machine.fixture.elf
    start = machine.fixture.address("PendSV_Handler")
    function = elf.function_containing(start)
    end = (
        function.end if function else machine.fixture.address("rt_hw_context_switch_to")
    )
    address = start
    while address < end:
        instruction = decode_thumb(elf, address, end)
        if isinstance(instruction, str):
            break
        if instruction.mnemonic == "msr" and instruction.operands.get("sysm") == 0x0B:
            source = int(instruction.operands["rn"])
            machine.set_gprs({source: low})
            after = address + instruction.size

            def stop(pc: int, _size: int, start: int = address) -> None:
                if pc != start:
                    machine.uc.emu_stop()

            machine.start(address, stop)
            if machine.uc.reg_read(machine.pc_id) != after:
                raise ValueError("fixture MSR PSPLIM did not retire")
            machine.psplim = low
            return
        address += instruction.size
    raise ValueError("fixture MSR PSPLIM is unavailable")


def _arm_enter(
    machine: _Machine,
    exception: int,
    resume_pc: int,
    *,
    process_stack: bool,
    fp: tuple[int, ...] = (),
) -> None:
    regs = machine.gprs()
    bank = "PSP" if process_stack else "MSP"
    state = machine.sysregs()
    base = _arm_hardware_frame(machine, regs, state[bank], state["XPSR"], resume_pc, fp)
    machine.sysreg(bank, base)
    machine.sysreg("XPSR", (state["XPSR"] & 0xF8000000) | XPSR_T_BIT | exception)
    machine.sysreg("IPSR", exception)
    if process_stack:
        exc_return = (
            EXC_RETURN_EXTENDED_THREAD_PROCESS if fp else EXC_RETURN_THREAD_PROCESS
        )
    else:
        exc_return = EXC_RETURN_THREAD_MAIN
    machine.sysreg("LR", exc_return)


def _arm_unstack(
    machine: _Machine, exc_return: int, task: SwitchTask, *, initial: bool
) -> tuple[int, dict[int, int], tuple[int, ...]]:
    if exc_return not in (
        EXC_RETURN_THREAD_PROCESS,
        EXC_RETURN_EXTENDED_THREAD_PROCESS,
    ):
        raise ValueError(f"unexpected exception return {exc_return:#x}")
    base = machine.sysregs()["PSP"]
    extended = exc_return == EXC_RETURN_EXTENDED_THREAD_PROCESS
    words = 26 if extended else 8
    if not task.stack.low <= base <= task.stack.high - 4 * words:
        raise ValueError(f"exception return PSP {base:#x} is outside Task B")
    raw = machine.read(base, 4 * words)
    frame = tuple(
        int.from_bytes(raw[i : i + 4], "little") for i in range(0, len(raw), 4)
    )
    status = frame[7]
    padded = bool(status & XPSR_ALIGN_BIT)
    aligned = bool(machine.read_mmio(SCB_CCR_ADDRESS, 4) & XPSR_ALIGN_BIT)
    sp = base + 4 * (words + int(padded))
    if (
        status & XPSR_IPSR_MAX_MASK
        or not status & XPSR_T_BIT
        or (frame[6] % 2 and not initial)
        or base % (8 if aligned else 4)
        or (padded and not aligned)
        or sp > task.stack.high
    ):
        raise ValueError(f"invalid stacked PC/xPSR at PSP {base:#x}")
    machine.sysreg("XPSR", status & ~XPSR_ALIGN_BIT)
    machine.sysreg("IPSR", 0)
    control = machine.sysregs()["CONTROL"] & ~4
    machine.sysreg("CONTROL", control | 2 | (4 if extended else 0))
    machine.sysreg("PSP", sp)
    machine.set_gprs(dict(zip((0, 1, 2, 3, 12, 14), frame[:6], strict=True)))
    machine.uc.reg_write(machine.pc_id, frame[6] | 1)
    if extended:
        for reg, value in zip(
            (*machine.fp_ids[:16], machine.fp_ids[32]), frame[8:25], strict=True
        ):
            machine.uc.reg_write(reg, value)
    fp = tuple(machine.uc.reg_read(reg) for reg in machine.fp_ids) if extended else ()
    return machine.uc.reg_read(machine.pc_id), machine.gprs(), fp


def _run_arm(
    trace: _Trace,
    scenario: SwitchScenario,
    old: _LiveTask,
) -> tuple[int, dict[int, int], tuple[int, ...]]:
    machine = trace.machine
    fixture = machine.fixture
    task_a, task_b = trace.tasks
    first = scenario.frame == "initial"
    extended = scenario.frame == "extended"
    rtt = machine.target.rtos == "rtthread"
    machine.sysreg("IPSR", 0)
    machine.sysreg("XPSR", XPSR_T_BIT)
    machine.sysreg("MSP", machine.irq_stack.high)
    machine.sysreg("PSP", old.seed.sp)
    if machine.target.isa == "armv8-m.mainline":
        _arm_initialize_psplim(machine, task_a.stack.low)
    machine.sysreg("CONTROL", 0 if first else (6 if extended else 2))
    machine.sysreg("XPSR", XPSR_T_BIT if first else old.xpsr)
    machine.sysreg("PRIMASK", int(first and rtt))
    machine.set_gprs(dict.fromkeys(machine.gpr_ids, 0) if first else old.seed.regs)
    if first:
        machine.sysreg("MSP", machine.irq_stack.high)
    if extended:
        for reg, value in zip(machine.fp_ids, old.fp, strict=True):
            machine.uc.reg_write(reg, value)

    pending_psplim: int | None = None
    stop_pc: int | None = None
    svc_return: int | None = None
    exc_return: int | None = None
    entering = True

    def visit(pc: int, size: int) -> None:
        nonlocal pending_psplim, stop_pc, svc_return, exc_return
        if pending_psplim is not None:
            machine.psplim = pending_psplim
            pending_psplim = None
        if (
            entering
            and rtt
            and machine.read_mmio(SCB_ICSR, 4) & PENDSVSET
            and (pc == old.seed.pc or (first and machine.sysregs()["PRIMASK"] == 0))
        ):
            stop_pc = pc
            machine.uc.emu_stop()
            return
        step = trace.capture(pc, size)
        instruction = decode_thumb(fixture.elf, pc, pc + size)
        if not isinstance(instruction, ThumbInstruction):
            raise ValueError(f"{instruction} at {pc:#x}")
        if entering and instruction.mnemonic == "svc":
            svc_return = pc + size
            machine.uc.emu_stop()
        if instruction.mnemonic == "msr" and instruction.operands.get("sysm") == 0x0B:
            pending_psplim = step.gprs[int(instruction.operands["rn"])]
        if not entering and instruction.mnemonic == "bx":
            dest = step.gprs[int(instruction.operands["rm"])]
            if dest in BASIC_EXC_RETURNS or dest in EXTENDED_EXC_RETURNS:
                exc_return = dest
                machine.uc.emu_stop()

    if rtt:
        machine.set_gprs(
            {0: task_b.sp_slot}
            if first
            else {0: task_a.sp_slot, 1: task_b.sp_slot, 14: old.seed.pc | 1}
        )
        entry = fixture.address(
            "rt_hw_context_switch_to" if first else "rt_hw_context_switch"
        )
        machine.start(entry, visit)
        if stop_pc is None:
            raise ValueError("RT-Thread did not pend PendSV and reach exception entry")
        return_pc = stop_pc
    elif first:
        boot = fixture.elf.resolve_static_symbol("vStartFirstTask")
        if boot is None:
            boot = fixture.address("prvPortStartFirstTask")
        machine.start(boot, visit)
        if svc_return is None:
            raise ValueError("FreeRTOS first-task path did not issue SVC")
        return_pc = svc_return
    else:
        return_pc = old.seed.pc

    entering = False
    svc = first and not rtt
    exception = 11 if svc else 14
    machine.write_mmio(SCB_ICSR, 4, machine.read_mmio(SCB_ICSR, 4) & ~PENDSVSET)
    _arm_enter(
        machine,
        exception,
        return_pc,
        process_stack=not first,
        fp=old.fp if extended else (),
    )
    machine.start(fixture.address("SVC_Handler" if svc else "PendSV_Handler"), visit)
    if exc_return is None:
        raise ValueError("handler did not branch to an EXC_RETURN value")
    if (exc_return == EXC_RETURN_EXTENDED_THREAD_PROCESS) != extended:
        raise ValueError(f"unexpected exception frame kind for {exc_return:#x}")
    return _arm_unstack(machine, exc_return, task_b, initial=first)


def _run_riscv(
    trace: _Trace,
    scenario: SwitchScenario,
    old: _LiveTask,
) -> tuple[int, dict[int, int], tuple[int, ...]]:
    machine = trace.machine
    fixture = machine.fixture
    task_a, task_b = trace.tasks
    rtt = machine.target.rtos == "rtthread"
    machine.set_gprs(old.seed.regs)
    machine.sysreg("MSTATUS", MSTATUS_TRAP)
    resume = task_b.seed.pc
    finished = False
    irq_leave = (
        fixture.address("rt_interrupt_leave")
        if rtt and scenario.name == "timer-irq"
        else None
    )

    def visit(pc: int, size: int) -> None:
        nonlocal finished
        if pc == irq_leave:
            # NOTE: The timer dispatch requests a reschedule before the port restores SP.
            machine.set_global("rt_interrupt_from_thread", task_a.sp_slot)
            machine.set_global("rt_interrupt_to_thread", task_b.sp_slot)
            machine.set_global("rt_current_thread", task_b.tcb)
            machine.set_global("rt_thread_switch_interrupt_flag", 1)
        if pc == resume:
            finished = True
            machine.uc.emu_stop()
        else:
            trace.capture(pc, size)

    if scenario.name == "cooperative":
        machine.set_gprs({1: old.seed.pc, 10: task_a.sp_slot, 11: task_b.sp_slot})
        entry = fixture.address("rt_hw_context_switch")
    elif scenario.frame == "initial":
        machine.set_gprs({2: machine.irq_stack.high, 10: task_b.sp_slot})
        entry = fixture.address(
            "rt_hw_context_switch_to" if rtt else "xPortStartFirstTask"
        )
    else:
        entry = fixture.address("trap_entry" if rtt else "freertos_risc_v_trap_handler")
        machine.sysreg("MTVEC", entry)
        if scenario.name == "ecall":

            def ecall(pc: int, size: int) -> None:
                trace.capture(pc, size)
                machine.uc.emu_stop()

            machine.sysreg("MSTATUS", MSTATUS_TRAP | 8)
            if old.ecall_pc is None:
                raise ValueError("fixture task did not reach an ecall")
            machine.start(old.ecall_pc, ecall)
            machine.sysreg("MSTATUS", MSTATUS_TRAP)
        cause = 11 if scenario.name == "ecall" else (1 << (8 * machine.word - 1)) | 7
        machine.sysreg(
            "MEPC", old.ecall_pc if old.ecall_pc is not None else old.seed.pc
        )
        machine.sysreg("MCAUSE", cause)
        entry = machine.sysregs()["MTVEC"]
    machine.start(entry, visit)
    if not finished:
        raise ValueError("RISC-V handler did not resume Task B")
    return machine.uc.reg_read(machine.pc_id), machine.gprs(), ()


def _execute_switch(
    target: InitSliceTarget, fixture: _Fixture, scenario: SwitchScenario
) -> SwitchScenarioTrace:
    machine = _Machine(target, fixture)
    task_a, task_b, old, new = _setup_tasks(machine, scenario)
    trace = _Trace(machine, (task_a, task_b))
    try:
        pc, gprs, fp = (
            _run_arm(trace, scenario, old)
            if machine.thumb
            else _run_riscv(trace, scenario, old)
        )
        if pc != task_b.expected_stack[0]:
            raise ValueError(
                f"resume PC {pc:#x} differs from Task B {task_b.expected_stack[0]:#x}"
            )
        changed = {
            reg: (value, gprs.get(reg))
            for reg, value in task_b.seed.regs.items()
            if gprs.get(reg) != value
        }
        if changed:
            raise ValueError(
                f"resumed Task B registers differ (expected, actual) {changed}"
            )
        if scenario.frame == "extended" and fp != new.fp:
            raise ValueError("resumed Task B VFP registers differ")
        if (
            machine.target.rtos == "freertos"
            and machine.global_value("pxCurrentTCB") != task_b.tcb
        ):
            raise ValueError("FreeRTOS did not select Task B")
        if (
            target.rtos == "freertos"
            and scenario.frame != "initial"
            and not any(
                step.symbol == "vTaskSwitchContext"
                or (
                    step.symbol is not None
                    and is_clone_symbol(step.symbol, "vTaskSwitchContext")
                )
                for step in trace.steps
            )
        ):
            raise ValueError("FreeRTOS did not execute vTaskSwitchContext")
        resumed = replace(new, seed=replace(new.seed, pc=pc, regs=gprs))
        _verify_stack(machine, task_b.stack, resumed)
    except ValueError as exc:
        if not trace.steps:
            raise
        last = trace.steps[-1]
        raise ValueError(
            f"{exc} after {last.symbol or '<unknown>'} at {last.pc:#x}"
        ) from exc
    return SwitchScenarioTrace(
        target,
        scenario,
        task_a,
        task_b,
        machine.irq_stack,
        tuple(trace.steps),
        pc,
        MappingProxyType(gprs),
        MappingProxyType(machine.sysregs()),
    )


def run_switch_scenario(
    target: InitSliceTarget, scenario: SwitchScenario
) -> SwitchScenarioTrace:
    """Run one fixture switch, raising if preflight, tracing, or resume fails."""
    if scenario not in switch_scenarios(target):
        raise ValueError(f"{scenario.name} is unavailable for {target.target_id}")
    return _execute_switch(target, _load_fixture(target), scenario)


# --- Switch invariant checks ------------------------------------------------


Invariant = Literal["classification", "active-stack", "ownership", "inactive-stack"]


@dataclass(frozen=True)
class SwitchDefect:
    """One violated invariant with its exact stopped-instruction evidence."""

    target: str
    elf: str
    scenario: str
    invariant: Invariant
    symbol: str | None
    pc: int
    instruction: str
    stage: str | None
    seed_reason: str
    owner: str | None
    task: str | None
    gprs: dict[int, int]
    sysregs: dict[str, int]
    globals: dict[str, int]
    task_tops: tuple[int, int] | None
    expected_stack: tuple[int, ...]
    actual_stack: tuple[int, ...]
    stop_reason: str


@dataclass(frozen=True)
class SwitchCheckResult:
    """Coverage and invariant verdicts for one complete switch trace."""

    checked_steps: int
    classified_steps: int
    refused_span_steps: int
    refused_reasons: dict[str, int]
    helper_steps: dict[str, int]
    transitions: int
    defects: tuple[SwitchDefect, ...]
    verified_checkpoints: int = 0

    @property
    def passed(self) -> bool:
        """Whether every checked invariant held."""
        return not self.defects


class _SwitchExecutionError(TypedDict):
    elf: str
    scenario: str
    error: str


@dataclass(frozen=True)
class SwitchSuiteReport:
    """Scenario verdicts and execution errors for a fixture selection."""

    summaries: tuple[tuple[dict[str, object], SwitchCheckResult], ...]
    errors: tuple[_SwitchExecutionError, ...]

    @property
    def passed(self) -> int:
        return sum(check.passed for _, check in self.summaries)

    @property
    def failed(self) -> int:
        return len(self.summaries) - self.passed + len(self.errors)

    @property
    def defects(self) -> int:
        return sum(len(check.defects) for _, check in self.summaries)

    def to_dict(self) -> dict[str, object]:
        """Return JSON-ready counts, traces, and execution errors."""
        return {
            "passed": self.passed,
            "failed": self.failed,
            "emulation_errors": len(self.errors),
            "defects": self.defects,
            "traces": [
                {**summary, **asdict(check), "passed": check.passed}
                for summary, check in self.summaries
            ],
            "errors": self.errors,
        }


_Profile = (
    rtthread_arm.SchedulerProfile
    | rtthread_riscv.RiscvSchedulerProfile
    | freertos_arm.SchedulerProfile
    | freertos_riscv.RiscvSchedulerProfile
)
_Stage = (
    rtthread_arm.SchedulerStage
    | rtthread_riscv.RiscvSchedulerStage
    | freertos_arm.SchedulerStage
    | freertos_riscv.RiscvSchedulerStage
)
_SeedOutcome = SchedulerSeed | SeedFrame | str | None
_RTTHREAD_ARM_OLD_STAGES = {
    "switch-return",
    "pendsv-entry",
    "pendsv-save-pending",
    "pendsv-save-written",
}


class _FreeRtosTaskArgs(TypedDict):
    read: Reader
    context: SavedStackContext
    task_tcb: int
    task_top: int
    task_low: int
    task_high: int
    current_tcb: int
    exit_pc: int | None
    is_entry: Callable[[int], bool]


class _RtThreadTaskArgs(TypedDict):
    flag_value: int | None
    from_ptr: int | None
    to_ptr: int | None
    sp_offset: int
    thread_addr: int
    thread_sp: int
    thread_entry: int
    current_addr: int | None
    low: int
    high: int
    endian: Endian
    read: Reader


def _build_scheduler_profile(
    target: InitSliceTarget, elf: ElfImage
) -> tuple[_Profile | None, str]:
    if target.rtos == "rtthread":
        if target.arch == "riscv":
            return rtthread_riscv.build_riscv_profile(elf)
        profile = rtthread_arm.build_profile(elf)
        return profile, "ok" if profile is not None else "scheduler-profile-unverified"
    if target.arch == "riscv":
        return freertos_riscv.build_riscv_profile(elf)
    return freertos_arm.build_profile(elf)


def _riscv_snapshot(step: SwitchStepSnapshot) -> RiscvSnapshot:
    regs = step.sysregs
    return RiscvSnapshot(
        step.elf.pointer_size * 8,
        step.pc,
        step.gprs[2],
        regs["MSTATUS"],
        regs["MCAUSE"],
        regs["MEPC"],
        regs["MTVEC"],
        dict(step.gprs),
    )


def _instruction_text(step: SwitchStepSnapshot) -> str:
    if step.elf.machine == EM_ARM:
        instruction = decode_thumb(step.elf, step.pc, step.pc + step.size)
        if isinstance(instruction, str):
            return instruction
        if instruction.mnemonic == "other":
            raw = step.elf.read_at(step.pc, step.size)
            return f"other ({raw.hex(' ')})" if raw is not None else "other"
        operands = " ".join(
            f"{key}={value}" for key, value in instruction.operands.items()
        )
        return f"{instruction.mnemonic} {operands}".rstrip()
    raw = step.elf.read_at(step.pc, step.size)
    if raw is None:
        return "instruction-unreadable"
    try:
        decoded = riscv_code_decoder(
            int.from_bytes(raw, "little"), step.size, step.pc, step.elf.pointer_size * 8
        )
    except EvidenceError:
        return f"unsupported instruction ({raw.hex(' ')})"
    return " ".join(str(part) for part in decoded)


class _SwitchOracle:
    def __init__(self, trace: SwitchScenarioTrace) -> None:
        self.trace = trace
        self.elf = trace.steps[0].elf
        target, elf = trace.target, self.elf
        self.metadata = UnwindMetadata.from_elf(elf)
        self.rtt = target.rtos == "rtthread"
        self.first = trace.scenario.frame == "initial"
        self.mainline = target.isa == "armv8-m.mainline"
        self.selection = (
            rtthread_profiles.select_context(elf)
            if self.rtt
            else freertos_profiles.select_context(elf, macros=target.macros)
        )
        self.profile, self.profile_reason = _build_scheduler_profile(target, elf)
        self.exit_pc = _fixture_exit_pc(target, elf)
        self.trap_span = self._trap_span()
        self.scope_cache: dict[int, bool] = {}

    def _trap_span(self) -> RiscvTrapSpan | None:
        if self.trace.target.arch != "riscv":
            return None
        if self.rtt:
            return rtthread_profiles.analyze_riscv_trap_profile(self.elf)
        return freertos_trap_profile.analyze_riscv_trap_profile(self.elf)

    def classify(self, pc: int) -> _Stage | str | None:
        profile = self.profile
        if isinstance(profile, rtthread_arm.SchedulerProfile):
            return rtthread_arm.classify_stage(profile, pc)
        if isinstance(profile, rtthread_riscv.RiscvSchedulerProfile):
            return rtthread_riscv.classify_riscv_stage(profile, pc)
        if isinstance(profile, freertos_arm.SchedulerProfile):
            return freertos_arm.classify_stage(profile, pc)
        if isinstance(profile, freertos_riscv.RiscvSchedulerProfile):
            return freertos_riscv.classify_riscv_stage(profile, pc)
        return None

    def in_scheduler(self, step: SwitchStepSnapshot) -> bool:
        if self.trace.target.arch == "arm":
            profile = self.profile
            if self.rtt:
                symbols = rtthread_arm.ARM_SCHEDULER_SYMBOLS
            elif isinstance(profile, freertos_arm.SchedulerProfile):
                symbols = self._freertos_assembly_symbols(profile) | {
                    "vTaskSwitchContext"
                }
            else:
                symbols = freertos_arm.ARM_SCHEDULER_SYMBOLS
            return step.symbol in symbols or (
                step.symbol is not None
                and is_clone_symbol(step.symbol, "vTaskSwitchContext")
            )
        if self.rtt:
            if step.symbol in rtthread_riscv.RISCV_SCHEDULER_SYMBOLS:
                return True
            probe = rtthread_riscv.riscv_pc_in_scheduler_symbol
        else:
            if step.symbol in {
                "xPortStartFirstTask",
                "freertos_risc_v_trap_handler",
                "processed_source",
                "vTaskSwitchContext",
                "asynchronous_interrupt",
                "synchronous_exception",
                "handle_interrupt",
                "handle_exception",
            } or (
                step.symbol is not None
                and is_clone_symbol(step.symbol, "vTaskSwitchContext")
            ):
                return True
            probe = freertos_riscv.riscv_pc_in_scheduler_symbol
        if step.symbol is not None:
            return False
        if step.pc not in self.scope_cache:
            self.scope_cache[step.pc] = probe(self.elf, step.pc)
        return self.scope_cache[step.pc]

    @staticmethod
    def _freertos_assembly_symbols(profile: freertos_arm.SchedulerProfile) -> set[str]:
        return {"PendSV_Handler", profile.svc_symbol, profile.start_first_symbol}

    def arm_refusal(
        self,
        step: SwitchStepSnapshot,
        stage: _Stage | str | None,
    ) -> str | None:
        profile = self.profile
        if (
            isinstance(profile, rtthread_arm.SchedulerProfile)
            and isinstance(stage, rtthread_arm.SchedulerStage)
            and stage.name == "ambiguous"
            and step.symbol == stage.function
            and stage.function
            in {"PendSV_Handler", "rt_hw_context_switch", "rt_hw_context_switch_to"}
        ):
            reason = f"scheduler-stage-ambiguous:{stage.function}"
            if self.seed(step, stage, int(self.first), active=True) == reason:
                return reason
        if isinstance(profile, freertos_arm.SchedulerProfile):
            if (
                isinstance(stage, str)
                and step.symbol in self._freertos_assembly_symbols(profile)
                and stage == f"scheduler-stage-ambiguous:{step.symbol}"
            ):
                return stage
            if (
                self.first
                and step.pc == profile.start_first_svc
                and isinstance(stage, freertos_arm.SchedulerStage)
                and stage.name == "start-first-svc-pending"
            ):
                reason = "scheduler-first-start-pending"
                if self.seed(step, stage, 1, active=True) == reason:
                    return reason
        return None

    def arm_checkpoints(self) -> set[tuple[int, str]]:
        profile = self.profile
        checkpoints: tuple[tuple[int | None, str], ...]
        if isinstance(profile, rtthread_arm.SchedulerProfile):
            checkpoints = (
                (profile.pendsv_entry, "pendsv-entry"),
                (profile.pendsv_switch_to, "pendsv-switch-to"),
                (profile.pendsv_saved_sp, "pendsv-saved-sp"),
                (profile.pendsv_restored_pending_psp, "pendsv-restored-pending-psp"),
                (profile.pendsv_psp_written, "pendsv-psp-written"),
                (profile.pendsv_exception_return, "pendsv-exception-return"),
            )
            if not self.first:
                checkpoints += (
                    (profile.switch_return, "switch-return"),
                    (profile.pendsv_save_pending, "pendsv-save-pending"),
                    (profile.pendsv_save_written, "pendsv-save-written"),
                )
        elif isinstance(profile, freertos_arm.SchedulerProfile):
            if self.first:
                checkpoints = (
                    (profile.start_first_svc, "start-first-svc-pending"),
                    (profile.svc_entry, "svc-entry"),
                    (profile.svc_saved_sp, "svc-saved-sp"),
                    (profile.svc_restored_pending_psp, "svc-restored-pending-psp"),
                    (profile.svc_psp_written, "svc-psp-written"),
                    (profile.svc_exception_return, "svc-exception-return"),
                )
            else:
                checkpoints = (
                    (profile.pendsv_entry, "pendsv-entry"),
                    (profile.pendsv_save_pending, "pendsv-save-pending"),
                    (profile.pendsv_save_written, "pendsv-save-written"),
                    (profile.pendsv_writeback, "pendsv-writeback"),
                    (profile.pendsv_switch_call, "pendsv-switch-call"),
                    (profile.switch_entry, "switch-entry"),
                    (profile.switch_update, "switch-before-update"),
                    (profile.switch_after_update, "switch-after-update"),
                    (profile.pendsv_after_switch, "pendsv-after-switch"),
                    (profile.pendsv_select, "pendsv-select"),
                    (profile.pendsv_saved_sp, "pendsv-saved-sp"),
                    (
                        profile.pendsv_restored_pending_psp,
                        "pendsv-restored-pending-psp",
                    ),
                    (profile.pendsv_psp_written, "pendsv-psp-written"),
                    (profile.pendsv_exception_return, "pendsv-exception-return"),
                )
        else:
            return set()
        return {(pc, stage) for pc, stage in checkpoints if pc is not None}

    def owner(self, step: SwitchStepSnapshot, stage: _Stage) -> str:
        if isinstance(stage, rtthread_arm.SchedulerStage):
            old = bool(step.globals.get("rt_interrupt_from_thread"))
            return "old" if old and stage.name in _RTTHREAD_ARM_OLD_STAGES else "new"
        if self.first and stage.owner == "pending":
            return "new"
        return stage.owner

    def is_entry(self, pc: int) -> bool:
        function = self.elf.function_containing(pc)
        return function is not None and function.start == pc

    def _freertos_args(
        self, step: SwitchStepSnapshot, task_index: int
    ) -> _FreeRtosTaskArgs:
        context = self.selection.context
        assert context is not None
        task = (self.trace.task_a, self.trace.task_b)[task_index]
        return {
            "read": step.read,
            "context": context,
            "task_tcb": task.tcb,
            "task_top": step.task_tops[task_index],
            "task_low": task.stack.low,
            "task_high": task.stack.high,
            "current_tcb": step.globals.get("pxCurrentTCB", 0),
            "exit_pc": self.exit_pc,
            "is_entry": self.is_entry,
        }

    def _rtthread_args(
        self, step: SwitchStepSnapshot, task_index: int
    ) -> _RtThreadTaskArgs:
        task = (self.trace.task_a, self.trace.task_b)[task_index]
        return {
            "flag_value": step.globals.get("rt_thread_switch_interrupt_flag"),
            "from_ptr": step.globals.get("rt_interrupt_from_thread"),
            "to_ptr": step.globals.get("rt_interrupt_to_thread"),
            "sp_offset": task.sp_slot - task.tcb,
            "thread_addr": task.tcb,
            "thread_sp": step.task_tops[task_index],
            "thread_entry": task.entry,
            "current_addr": step.globals.get("rt_current_thread"),
            "low": task.stack.low,
            "high": task.stack.high,
            "endian": self.elf.endian,
            "read": step.read,
        }

    def _interrupted_task(
        self,
        step: SwitchStepSnapshot,
        snapshot: RiscvSnapshot,
        context: SavedStackContext,
        status_offset: int | None,
        exit_pc: int | None,
    ) -> tuple[int, int] | str:
        interrupt, _ = decode_riscv_mcause(snapshot.mcause, snapshot.xlen)
        resume = (
            (snapshot.mepc + (0 if interrupt else 4)) & u_xlen_mask(snapshot.xlen) & ~1
        )
        matches = [
            (task.tcb, top)
            for task, top in zip(
                (self.trace.task_a, self.trace.task_b), step.task_tops, strict=True
            )
            if freertos_riscv_seed.riscv_interrupted_frame_matches(
                top,
                task.stack.low,
                task.stack.high,
                snapshot,
                context,
                read=step.read,
                endian=self.elf.endian,
                expected_epc=resume,
                mstatus_offset=status_offset,
                exit_pc=exit_pc,
            )
        ]
        return matches[0] if len(matches) == 1 else "exception-task-context-conflict"

    @property
    def irq_bounds(self) -> tuple[int, int]:
        return self.trace.irq_stack.low, self.trace.irq_stack.high

    def resolve_runtime(self, step: SwitchStepSnapshot, stage: _Stage) -> _Stage | str:
        if stage.name != "switch-runtime-pending":
            return stage
        if self.selection.context is None:
            return self.selection.reason
        current = step.globals.get("pxCurrentTCB")
        if current == self.trace.task_a.tcb:
            index = 0
        elif current == self.trace.task_b.tcb:
            index = 1
        else:
            return "scheduler-current-tcb-unavailable"
        args = self._freertos_args(step, index)
        profile, regs = self.profile, step.sysregs
        if isinstance(profile, freertos_arm.SchedulerProfile):
            irq_low, irq_high = self.irq_bounds
            return switch_runtime.resolve_arm_switch_runtime_stage(
                profile,
                step.pc,
                **args,
                elf=self.elf,
                metadata=self.metadata,
                fpu_context=self.selection.alt_context,
                psp=regs["PSP"],
                msp=regs["MSP"],
                registers=step.gprs,
                xpsr=regs["XPSR"],
                stkalign=self.stkalign(step),
                irq_low=irq_low,
                irq_high=irq_high,
            )
        assert isinstance(profile, freertos_riscv.RiscvSchedulerProfile)
        assert isinstance(stage, freertos_riscv.RiscvSchedulerStage)
        return switch_runtime.resolve_riscv_switch_runtime_stage(
            profile,
            stage,
            **args,
            snapshot=_riscv_snapshot(step),
            endian=self.elf.endian,
            irq_bounds=self.irq_bounds,
            elf=self.elf,
            find_interrupted_task=lambda snap, context, _fpu, offset, exit_pc: (
                self._interrupted_task(step, snap, context, offset, exit_pc)
            ),
        )

    def stkalign(self, step: SwitchStepSnapshot) -> bool:
        return self.trace.target.isa == "armv6-m" or bool(
            step.sysregs["CCR"] & XPSR_ALIGN_BIT
        )

    def seed(
        self, step: SwitchStepSnapshot, stage: _Stage, index: int, *, active: bool
    ) -> _SeedOutcome:
        profile, regs = self.profile, step.sysregs
        if self.selection.context is None:
            return self.selection.reason
        if isinstance(profile, rtthread_arm.SchedulerProfile):
            return rtthread_seed.build_stage_seed(
                profile,
                self.selection,
                **self._rtthread_args(step, index),
                stkalign=self.stkalign(step),
                live_pc=step.pc,
                live_sp=step.gprs[13],
                live_psp=regs["PSP"],
                live_exc=regs["XPSR"] & XPSR_IPSR_MAX_MASK,
                live_regs=step.gprs,
                live_psplim=regs["PSPLIM"] if self.mainline else None,
                live_control=regs["CONTROL"] if self.mainline else None,
            )
        if isinstance(profile, rtthread_riscv.RiscvSchedulerProfile):
            assert isinstance(stage, rtthread_riscv.RiscvSchedulerStage)
            return rtthread_riscv_seed.build_riscv_stage_seed(
                profile,
                self.selection,
                stage,
                **self._rtthread_args(step, index),
                snapshot=_riscv_snapshot(step),
                nest_count=step.globals.get("rt_interrupt_nest"),
                irq_bounds=self.irq_bounds,
                live_a0=step.gprs.get(10),
                live_a1=step.gprs.get(11),
            )
        running = step.globals.get("xSchedulerRunning")
        if running is None:
            return "scheduler-state-unavailable"
        if running == 0:
            return "scheduler-not-running"
        args = self._freertos_args(step, index)
        if isinstance(profile, freertos_arm.SchedulerProfile):
            assert isinstance(stage, freertos_arm.SchedulerStage)
            result = freertos_seed.build_stage_seed(
                profile,
                stage,
                **args,
                psp=regs["PSP"],
                msp=regs["MSP"],
                registers=step.gprs,
                xpsr=regs["XPSR"],
                stkalign=self.stkalign(step),
                fpu_context=self.selection.alt_context,
                live_psplim=regs["PSPLIM"] if self.mainline else None,
            )
        else:
            assert isinstance(profile, freertos_riscv.RiscvSchedulerProfile)
            assert isinstance(stage, freertos_riscv.RiscvSchedulerStage)
            result = freertos_riscv_seed.build_riscv_stage_seed(
                profile,
                stage,
                **args,
                snapshot=_riscv_snapshot(step),
                endian=self.elf.endian,
                irq_bounds=self.irq_bounds,
                elf=self.elf,
            )
        if not active and args["task_tcb"] != args["current_tcb"]:
            # NOTE: FreeRTOS dispatches a non-current TCB to its saved-context decoder.
            task = (self.trace.task_a, self.trace.task_b)[index]
            saved, reason = _decode_saved_seed(
                self.trace.target,
                self.selection,
                args["context"],
                args["task_top"],
                step.read,
                {
                    "endian": self.elf.endian,
                    "stack_low": task.stack.low,
                    "stack_high": task.stack.high,
                },
                task.entry,
                0 if self.exit_pc is None else self.exit_pc,
            )
            return saved if saved is not None else reason
        return result

    def uses_trap_unwind(self, step: SwitchStepSnapshot, stage: _Stage) -> bool:
        if stage.name not in ("trap-entry", "trap-dispatch"):
            return False
        if isinstance(stage, rtthread_riscv.RiscvSchedulerStage):
            return True
        if isinstance(stage, freertos_riscv.RiscvSchedulerStage):
            snapshot = _riscv_snapshot(step)
            interrupt, _ = decode_riscv_mcause(snapshot.mcause, snapshot.xlen)
            return interrupt
        return False

    def unwind(
        self,
        step: SwitchStepSnapshot,
        outcome: SchedulerSeed | SeedFrame,
        task: SwitchTask,
    ) -> tuple[tuple[int, ...], UnwindResult]:
        seed = outcome.seed if isinstance(outcome, SchedulerSeed) else outcome
        if seed.source != "unstarted" and self.exit_pc is not None:
            seed = replace(seed, root_pc=self.exit_pc, root_reason="task-exit")
        metadata: UnwindMetadata | None = self.metadata
        if (
            self.rtt
            and isinstance(outcome, SchedulerSeed)
            and outcome.stage == "switch-return"
            and outcome.owner == "old"
        ):
            metadata = rtthread_unwind.apply_switch_return_cfi(metadata, outcome)
        result = unwind_chain(
            seed,
            metadata,
            read=step.read,
            stack_low=task.stack.low,
            stack_high=task.stack.high,
        )
        return tuple(frame.pc for frame in result.frames), result

    def unwind_trap(
        self,
        step: SwitchStepSnapshot,
        stage: _Stage,
        task: SwitchTask,
    ) -> tuple[tuple[int, ...], UnwindResult] | str:
        span = self.trap_span
        if span is None:
            return "exception-model-unverified"
        snapshot = _riscv_snapshot(step)
        mask = u_xlen_mask(snapshot.xlen)
        segment = StackSegment(
            "task",
            f"{task.tcb:#x}",
            task.stack.low,
            task.stack.high,
            "recorded",
            stack="process",
            kind="task",
        )
        low, high = self.irq_bounds

        trap_top: int | None = None
        if not self.rtt and stage.name == "trap-dispatch":
            context = self.selection.context
            if context is None:
                return self.selection.reason
            owner = self._interrupted_task(
                step, snapshot, context, span.layout.mstatus_offset, self.exit_pc
            )
            if isinstance(owner, str) or owner[0] != task.tcb:
                return "exception-task-context-conflict"
            trap_top = owner[1]

        def frame_address(exception: ExceptionTransitionContext) -> int | str:
            if trap_top is not None:
                return trap_top
            s0 = exception.registers.get(8)
            return "exception-frame-missing" if s0 is None else s0 & mask

        setup = prepare_riscv_handler_unwind(
            snapshot,
            root_pc=self.exit_pc if self.exit_pc is not None else task.entry,
            root_reason="task-exit" if self.exit_pc is not None else "task-entry",
            span=span,
            task_segment=segment,
            irq_stack_bounds=lambda: (low, high, "fixture"),
            nest_count=step.globals.get("rt_interrupt_nest"),
            endian=self.elf.endian,
            task_frame_resolver=frame_address,
            elf=self.elf,
            read=step.read,
        )
        if isinstance(setup, tuple):
            return setup[0]
        result = unwind_chain(
            setup.seed,
            self.metadata,
            read=step.read,
            segments=(segment, setup.exception_segment),
            current_segment=setup.exception_segment.ident,
            exception_detector=setup.exception_detector,
            exception_hook=setup.exception_hook,
            exception_guard=setup.exception_guard,
        )
        return tuple(
            frame.pc for frame in result.frames if frame.segment == segment.ident
        ), result


def _defect(
    trace: SwitchScenarioTrace,
    step: SwitchStepSnapshot,
    invariant: Invariant,
    reason: str,
    *,
    stage: _Stage | None = None,
    owner: str | None = None,
    index: int | None = None,
    actual: tuple[int, ...] = (),
    expected: tuple[int, ...] | None = None,
    stop_reason: str = "",
) -> SwitchDefect:
    tasks = (trace.task_a, trace.task_b)
    return SwitchDefect(
        trace.target.target_id,
        str(trace.target.elf_path),
        trace.scenario.name,
        invariant,
        step.symbol,
        step.pc,
        _instruction_text(step),
        stage.name if stage is not None else None,
        reason,
        owner,
        ("A", "B")[index] if index is not None else None,
        dict(step.gprs),
        dict(step.sysregs),
        dict(step.globals),
        step.task_tops,
        expected
        if expected is not None
        else (tasks[index].expected_stack if index is not None else ()),
        actual,
        stop_reason,
    )


def _check_stack(
    oracle: _SwitchOracle,
    step: SwitchStepSnapshot,
    stage: _Stage,
    owner: str,
    index: int,
    *,
    active: bool,
) -> SwitchDefect | None:
    invariant: Invariant = "active-stack" if active else "inactive-stack"
    task = (oracle.trace.task_a, oracle.trace.task_b)[index]
    outcome = oracle.seed(step, stage, index, active=active)
    uses_trap = active and oracle.uses_trap_unwind(step, stage)
    if uses_trap and (
        isinstance(outcome, SchedulerSeed) or outcome == "scheduler-stage-ambiguous"
    ):
        # NOTE: The GDB adapters preserve the exception chain at asynchronous dispatch stops.
        unwind = oracle.unwind_trap(step, stage, task)
    elif outcome is None or isinstance(outcome, str):
        return _defect(
            oracle.trace,
            step,
            invariant,
            outcome or "scheduler-seed-unavailable",
            stage=stage,
            owner=owner,
            index=index,
        )
    else:
        if (
            active
            and isinstance(outcome, SchedulerSeed)
            and outcome.owner != owner
            and not (
                oracle.first
                and outcome.owner == "pending"
                and outcome.seed.source == "unstarted"
            )
        ):
            return _defect(
                oracle.trace,
                step,
                "ownership",
                f"scheduler-seed-owner-mismatch:{outcome.owner}",
                stage=stage,
                owner=owner,
                index=index,
            )
        unwind = oracle.unwind(step, outcome, task)
    if isinstance(unwind, str):
        return _defect(
            oracle.trace,
            step,
            invariant,
            "ok",
            stage=stage,
            owner=owner,
            index=index,
            stop_reason=unwind,
        )
    actual, result = unwind
    expected = task.expected_stack
    if active and oracle.rtt and stage.name == "switch-return" and owner == "old":
        expected = (step.pc, *expected)
    if actual == expected and result.complete:
        return None
    return _defect(
        oracle.trace,
        step,
        invariant,
        "ok",
        stage=stage,
        owner=owner,
        index=index,
        actual=actual,
        expected=expected,
        stop_reason=result.stop_reason,
    )


def _missing_checkpoint(
    trace: SwitchScenarioTrace,
    pc: int,
    stage: str,
    recorded: SwitchStepSnapshot | None,
) -> SwitchDefect:
    reason = (
        "scheduler-checkpoint-unverified"
        if recorded
        else "scheduler-checkpoint-unvisited"
    )
    if recorded is not None:
        return replace(_defect(trace, recorded, "classification", reason), stage=stage)
    elf = trace.steps[0].elf
    symbol = elf.function_containing(pc)
    instruction = decode_thumb(elf, pc, pc + 4)
    return SwitchDefect(
        trace.target.target_id,
        str(trace.target.elf_path),
        trace.scenario.name,
        "classification",
        symbol.name if symbol else None,
        pc,
        instruction if isinstance(instruction, str) else instruction.mnemonic,
        stage,
        reason,
        None,
        None,
        {},
        {},
        {},
        None,
        (),
        (),
        "",
    )


def check_switch_trace(trace: SwitchScenarioTrace) -> SwitchCheckResult:
    """Check each scheduler PC using only the recorded fixture state."""
    if not trace.steps:
        raise ValueError("switch trace has no pre-instruction snapshots")
    oracle = _SwitchOracle(trace)
    helpers: Counter[str] = Counter()
    refused: Counter[str] = Counter()
    defects: list[SwitchDefect] = []
    checked = classified = transitions = 0
    previous_owner = None
    checkpoints = oracle.arm_checkpoints()
    checkpoint_pcs = {pc for pc, _ in checkpoints}
    verified: set[tuple[int, str]] = set()
    checkpoint_steps: dict[int, SwitchStepSnapshot] = {}
    for step in trace.steps:
        if step.pc in checkpoint_pcs:
            checkpoint_steps[step.pc] = step
        stage = oracle.classify(step.pc)
        arm_refusal = oracle.arm_refusal(step, stage)
        if arm_refusal is not None:
            refused[arm_refusal] += 1
            checkpoint = (step.pc, "start-first-svc-pending")
            if (
                arm_refusal == "scheduler-first-start-pending"
                and checkpoint in checkpoints
            ):
                verified.add(checkpoint)
            continue
        if stage is None and not oracle.in_scheduler(step):
            helpers[step.symbol or "<unknown>"] += 1
            continue
        refusal = oracle.trap_span.refused_reason(step.pc) if oracle.trap_span else None
        stage_name = None if stage is None or isinstance(stage, str) else stage.name
        if stage is None or isinstance(stage, str) or stage_name == "ambiguous":
            if refusal is not None and oracle.profile is not None:
                refused[refusal] += 1
                continue
            reason = (
                oracle.profile_reason
                if oracle.profile is None
                else stage
                if isinstance(stage, str)
                else "scheduler-stage-ambiguous"
                if stage is not None
                else "scheduler-stage-unclassified"
            )
            checked += 1
            defects.append(
                _defect(
                    trace,
                    step,
                    "classification",
                    reason,
                    stage=stage if not isinstance(stage, str) else None,
                )
            )
            continue
        checked += 1
        resolved = oracle.resolve_runtime(step, stage)
        if isinstance(resolved, str):
            defects.append(
                _defect(trace, step, "classification", resolved, stage=stage)
            )
            continue
        classified += 1
        defects_before_checks = len(defects)
        owner = oracle.owner(step, resolved)
        if owner not in ("old", "new") or (oracle.first and owner != "new"):
            defects.append(
                _defect(
                    trace,
                    step,
                    "ownership",
                    "scheduler-owner-unproven",
                    stage=resolved,
                    owner=owner,
                )
            )
            continue
        if previous_owner == "new" and owner == "old":
            defects.append(
                _defect(
                    trace,
                    step,
                    "ownership",
                    "scheduler-owner-reverted",
                    stage=resolved,
                    owner=owner,
                )
            )
        if previous_owner == "old" and owner == "new":
            transitions += 1
        previous_owner = owner
        index = int(owner == "new")
        defect = _check_stack(oracle, step, resolved, owner, index, active=True)
        if defect is not None:
            defects.append(defect)
        if not oracle.first:
            defect = _check_stack(
                oracle, step, resolved, owner, 1 - index, active=False
            )
            if defect is not None:
                defects.append(defect)
        checkpoint = (step.pc, resolved.name)
        if len(defects) == defects_before_checks and checkpoint in checkpoints:
            verified.add(checkpoint)
    for pc, stage in sorted(checkpoints - verified):
        defects.append(_missing_checkpoint(trace, pc, stage, checkpoint_steps.get(pc)))
    if not checked and not refused:
        defects.append(
            _defect(
                trace, trace.steps[0], "classification", "scheduler-symbol-unproven"
            )
        )
    return SwitchCheckResult(
        checked,
        classified,
        sum(refused.values()),
        dict(refused),
        dict(helpers),
        transitions,
        tuple(defects),
        len(verified),
    )


def run_switch_suite(
    fixtures_dir: Path,
    *,
    rtos: Rtos | None = None,
    targets: Sequence[str] | None = None,
    elf: Path | None = None,
    scenario: str | None = None,
) -> SwitchSuiteReport:
    """Trace and check the selected cached fixture scenarios."""
    summaries: list[tuple[dict[str, object], SwitchCheckResult]] = []
    failures: list[_SwitchExecutionError] = []
    elf_path = elf.resolve() if elf is not None else None
    for target in discover_switch_fixtures(fixtures_dir):
        if (
            (rtos and target.rtos != rtos)
            or (targets and target.target not in targets)
            or (elf_path is not None and target.elf_path.resolve() != elf_path)
        ):
            continue
        scenarios = tuple(
            s for s in switch_scenarios(target) if not scenario or s.name == scenario
        )
        if not scenarios:
            continue
        try:
            fixture = _load_fixture(target)
        except (ValueError, RuntimeError, OSError, KeyError) as exc:
            failures.append(
                {"elf": str(target.elf_path), "scenario": "", "error": str(exc)}
            )
            continue
        for selected in scenarios:
            try:
                trace = _execute_switch(target, fixture, selected)
                summaries.append((trace.summary(), check_switch_trace(trace)))
            except (ValueError, RuntimeError, OSError, KeyError) as exc:  # noqa: PERF203
                failures.append(
                    {
                        "elf": str(target.elf_path),
                        "scenario": selected.name,
                        "error": str(exc),
                    }
                )
    return SwitchSuiteReport(tuple(summaries), tuple(failures))


def main(argv: Sequence[str] | None = None) -> int:
    """Run selected cached fixtures and report their switch trace counts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures-dir", type=Path, default=DEFAULT_FIXTURES_DIR)
    parser.add_argument("--rtos", choices=("rtthread", "freertos"))
    parser.add_argument("--target")
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--scenario")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = run_switch_suite(
        args.fixtures_dir,
        rtos=args.rtos,
        targets=(args.target,) if args.target else None,
        elf=args.elf,
        scenario=args.scenario,
    )
    if not report.summaries and not report.errors:
        parser.error("no cached switch-step scenarios match the filters")
    if args.json:
        print(json.dumps(report.to_dict()))
    else:
        for summary, check in report.summaries:
            print(
                f"{summary['target']} {summary['scenario']} "
                f"{check.checked_steps} checked, {check.classified_steps} classified, "
                f"{check.refused_span_steps} refused, {sum(check.helper_steps.values())} helper, "
                f"{check.verified_checkpoints} Arm checkpoints, "
                f"{check.transitions} transitions, {len(check.defects)} defects"
            )
            for defect in check.defects:
                print(
                    f"  {defect.symbol or '<unknown>'} {defect.pc:#x} {defect.instruction} "
                    f"{defect.invariant} stage={defect.stage} task={defect.task} "
                    f"owner={defect.owner} seed={defect.seed_reason} stop={defect.stop_reason} "
                    f"expected={tuple(map(hex, defect.expected_stack))} "
                    f"actual={tuple(map(hex, defect.actual_stack))} "
                    f"gprs={defect.gprs} sysregs={defect.sysregs} "
                    f"globals={defect.globals} task_tops={defect.task_tops}"
                )
        for failure in report.errors:
            print(
                f"{failure['elf']} {failure['scenario']} {failure['error']}",
                file=sys.stderr,
            )
        print(f"{report.passed} passed, {report.failed} failed")
    return int(report.failed != 0)


if __name__ == "__main__":
    sys.exit(main())
