"""Concrete Unicorn/unicornafl harness invoking pure GDR ``unwind_chain``."""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from core.backtrace.unwind import SeedFrame, UnwindMetadata, UnwindResult, unwind_chain
from core.backtrace.unwind_types import MAX_FRAME_READ, MAX_FRAMES
from core.elf import (
    ARM_CONVENTION,
    RISCV_CONVENTION,
    Cpu,
    ElfImage,
    cpu_of,
)
from tests.fuzz.shadow_stack import (
    ShadowFrame,
    ShadowStackTracker,
    StaticControlFlowTable,
)

DEFAULT_MAX_INSTRUCTIONS = 50_000
INPUT_BUF_ADDR = 0x30000000
INPUT_BUF_SIZE = 4096
MAX_INPUT_BYTES = 1024
STACK_FILL_BYTE = 0xA5
ARM_CPACR_ADDR = 0xE000ED88
PAGE_SIZE = 4096


def _try_import_unicorn() -> Any:
    try:
        return importlib.import_module("unicorn")
    except ImportError as exc:
        raise RuntimeError(
            "unicorn is not installed in this environment; run inside ci/containers/Dockerfile.fuzz"
        ) from exc


def _try_import_unicornafl() -> Any:
    try:
        return importlib.import_module("unicornafl")
    except ImportError as exc:
        raise RuntimeError(
            "unicornafl is not installed in this environment; run inside ci/containers/Dockerfile.fuzz"
        ) from exc


@dataclass
class StackReaderStats:
    """Bounded stack-memory read accounting for budget verification."""

    reads: int = 0
    bytes_read: int = 0
    oob_attempts: int = 0
    oversize_attempts: int = 0


class BoundedMemoryReader:
    """Stack-clamped ``Reader`` tracking read budgets and out-of-bounds attempts."""

    def __init__(self, stack_low: int, stack_high: int, stack_bytes: bytes) -> None:
        self.stack_low = stack_low
        self.stack_high = stack_high
        self.stack_bytes = stack_bytes
        self.stats = StackReaderStats()

    def __call__(self, address: int, size: int) -> bytes | None:
        if size <= 0 or size > MAX_FRAME_READ:
            self.stats.oversize_attempts += 1
            return None
        if address < self.stack_low or address + size > self.stack_high:
            self.stats.oob_attempts += 1
            return None
        offset = address - self.stack_low
        if offset + size > len(self.stack_bytes):
            self.stats.oob_attempts += 1
            return None
        self.stats.reads += 1
        self.stats.bytes_read += size
        return self.stack_bytes[offset : offset + size]


@dataclass(frozen=True)
class ExecutionSnapshot:
    """Captured register, stack, and shadow-stack state at one stop PC."""

    stop_pc: int
    sp: int
    regs: dict[int, int]
    stack_low: int
    stack_high: int
    stack_bytes: bytes
    root_sentinel_pc: int
    shadow_frames: tuple[ShadowFrame, ...]
    expected_callers: tuple[int, ...]
    instruction_count: int


@dataclass(frozen=True)
class SnapshotEvaluation:
    """Pure ``unwind_chain`` result (or escaped exception) for one snapshot."""

    snapshot: ExecutionSnapshot
    result: UnwindResult | None
    exception: BaseException | None
    reader_stats: StackReaderStats


@dataclass(frozen=True)
class RunOutcome:
    """Result of executing one input buffer inside the concrete harness."""

    evaluations: tuple[SnapshotEvaluation, ...]
    instruction_count: int
    halted_reason: str
    emulation_error: str | None = None


def capture_registers(
    arch: Literal["arm", "riscv"], raw_regs: Mapping[int, int]
) -> dict[int, int]:
    """Extract architectural GPRs matching GDR's ``ARM_CONVENTION`` / ``RISCV_CONVENTION``."""
    convention = ARM_CONVENTION if arch == "arm" else RISCV_CONVENTION
    captured: dict[int, int] = {}
    for reg_num, _name in convention.live_registers:
        if reg_num not in raw_regs:
            raise KeyError(f"missing architectural register {reg_num} for {arch}")
        value = int(raw_regs[reg_num])
        if arch == "arm" and reg_num == convention.pc_register:
            value = convention.normalize_pc(value)
        captured[reg_num] = value
    return captured


def evaluate_snapshot(
    snapshot: ExecutionSnapshot,
    metadata: UnwindMetadata,
    *,
    max_depth: int = MAX_FRAMES,
    allow_frame_pointer: bool = True,
) -> SnapshotEvaluation:
    """Invoke pure ``core.backtrace.unwind.unwind_chain`` on *snapshot*."""
    reader = BoundedMemoryReader(
        snapshot.stack_low, snapshot.stack_high, snapshot.stack_bytes
    )
    seed = SeedFrame(
        pc=snapshot.stop_pc,
        sp=snapshot.sp,
        regs=snapshot.regs,
        source="live",
        root_pc=snapshot.root_sentinel_pc,
        root_reason="task-entry",
    )
    try:
        result = unwind_chain(
            seed,
            metadata,
            read=reader,
            max_depth=max_depth,
            stack_low=snapshot.stack_low,
            stack_high=snapshot.stack_high,
            allow_frame_pointer=allow_frame_pointer,
        )
        return SnapshotEvaluation(
            snapshot=snapshot,
            result=result,
            exception=None,
            reader_stats=reader.stats,
        )
    except BaseException as exc:
        return SnapshotEvaluation(
            snapshot=snapshot,
            result=None,
            exception=exc,
            reader_stats=reader.stats,
        )


def _unicorn_cpu_mode(cpu: Cpu, unicorn_mod: Any) -> tuple[int, int]:
    if cpu.family == "arm":
        if cpu.isa == "armv7-a":
            return int(unicorn_mod.UC_ARCH_ARM), int(unicorn_mod.UC_MODE_ARM)
        return int(unicorn_mod.UC_ARCH_ARM), int(
            unicorn_mod.UC_MODE_THUMB | unicorn_mod.UC_MODE_MCLASS
        )
    if cpu.isa == "riscv32":
        return int(unicorn_mod.UC_ARCH_RISCV), int(unicorn_mod.UC_MODE_RISCV32)
    return int(unicorn_mod.UC_ARCH_RISCV), int(unicorn_mod.UC_MODE_RISCV64)


def _arm_unicorn_reg_ids(arm_const: Any) -> dict[int, int]:
    return {
        0: arm_const.UC_ARM_REG_R0,
        1: arm_const.UC_ARM_REG_R1,
        2: arm_const.UC_ARM_REG_R2,
        3: arm_const.UC_ARM_REG_R3,
        4: arm_const.UC_ARM_REG_R4,
        5: arm_const.UC_ARM_REG_R5,
        6: arm_const.UC_ARM_REG_R6,
        7: arm_const.UC_ARM_REG_R7,
        8: arm_const.UC_ARM_REG_R8,
        9: arm_const.UC_ARM_REG_R9,
        10: arm_const.UC_ARM_REG_R10,
        11: arm_const.UC_ARM_REG_R11,
        12: arm_const.UC_ARM_REG_R12,
        13: arm_const.UC_ARM_REG_SP,
        14: arm_const.UC_ARM_REG_LR,
        15: arm_const.UC_ARM_REG_PC,
    }


def _riscv_unicorn_reg_ids(rv_const: Any) -> dict[int, int]:
    return {
        reg_num: getattr(rv_const, f"UC_RISCV_REG_X{reg_num}")
        for reg_num, _name in RISCV_CONVENTION.live_registers
    }


@dataclass
class HarnessConfig:
    """Execution bounds and sampling parameters for ``UnicornHarness``."""

    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS
    sample_interval: int = 25
    max_snapshots_per_run: int = 16
    allow_frame_pointer: bool = True
    sample_pcs: frozenset[int] = field(default_factory=frozenset)


class UnicornHarness:
    """Execute corpus ELFs in Unicorn/unicornafl and evaluate snapshots via GDR."""

    def __init__(
        self,
        elf_path: Path,
        *,
        config: HarnessConfig | None = None,
    ) -> None:
        self.elf_path = elf_path
        self.config = config or HarnessConfig()
        elf = ElfImage.from_path(elf_path)
        if elf is None:
            raise ValueError(f"invalid ELF image: {elf_path}")
        self.elf = elf
        self.cpu = cpu_of(elf)
        if self.cpu.reason != "ok":
            raise ValueError(f"unsupported CPU in {elf_path}: {self.cpu.reason}")
        self.metadata = UnwindMetadata.from_elf(elf)
        self.cfg_table = StaticControlFlowTable.from_elf(elf)
        self.arch: Literal["arm", "riscv"] = self.metadata.arch

        entry_pc = elf.symbol_address("fuzz_entry")
        root_pc = elf.symbol_address("fuzz_root_sentinel")
        stack_low = elf.symbol_address("__stack_low")
        stack_high = elf.symbol_address("__stack_high")
        if (
            entry_pc is None
            or root_pc is None
            or stack_low is None
            or stack_high is None
        ):
            raise ValueError(f"missing required symbols in {elf_path}")
        self.entry_pc = entry_pc
        self.root_sentinel_pc = root_pc
        self.stack_low = stack_low
        self.stack_high = stack_high

    def _page_ranges(self) -> list[tuple[int, int]]:
        ranges: list[tuple[int, int]] = []
        for sec in self.elf.sections:
            if sec.flags & 2 and sec.data:
                lo = sec.address & ~(PAGE_SIZE - 1)
                hi = (sec.address + len(sec.data) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
                ranges.append((lo, hi))
        for _name, addr, size in self.elf.nobits_sections:
            if size > 0:
                lo = addr & ~(PAGE_SIZE - 1)
                hi = (addr + size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
                ranges.append((lo, hi))
        stack_lo = self.stack_low & ~(PAGE_SIZE - 1)
        stack_hi = (self.stack_high + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        ranges.append((stack_lo, stack_hi))
        ranges.append((INPUT_BUF_ADDR, INPUT_BUF_ADDR + INPUT_BUF_SIZE))
        if self.arch == "arm" and self.cpu.isa != "armv7-a":
            scs_lo = ARM_CPACR_ADDR & ~(PAGE_SIZE - 1)
            ranges.append((scs_lo, scs_lo + PAGE_SIZE))

        ranges.sort()
        merged: list[tuple[int, int]] = []
        for lo, hi in ranges:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        return merged

    def _create_uc(self) -> tuple[Any, dict[int, int], int]:
        uc_mod = _try_import_unicorn()
        uc_arch, uc_mode = _unicorn_cpu_mode(self.cpu, uc_mod)
        uc = uc_mod.Uc(uc_arch, uc_mode)
        for lo, hi in self._page_ranges():
            uc.mem_map(lo, hi - lo)
        if self.arch == "arm":
            arm_const = importlib.import_module("unicorn.arm_const")
            reg_ids = _arm_unicorn_reg_ids(arm_const)
            pc_reg = int(arm_const.UC_ARM_REG_PC)
            if self.cpu.isa != "armv7-a":
                uc.mem_write(ARM_CPACR_ADDR, (0xF << 20).to_bytes(4, "little"))
        else:
            rv_const = importlib.import_module("unicorn.riscv_const")
            reg_ids = _riscv_unicorn_reg_ids(rv_const)
            pc_reg = int(rv_const.UC_RISCV_REG_PC)
        return uc, reg_ids, pc_reg

    def _reset_state(self, uc: Any, input_bytes: bytes) -> None:
        uc_mod = _try_import_unicorn()
        for sec in self.elf.sections:
            if sec.flags & 2 and sec.data:
                uc.mem_write(sec.address, sec.data)
        for _name, addr, size in self.elf.nobits_sections:
            if size > 0:
                uc.mem_write(addr, b"\x00" * size)
        stack_size = self.stack_high - self.stack_low
        uc.mem_write(self.stack_low, bytes([STACK_FILL_BYTE]) * stack_size)

        bounded = input_bytes[:MAX_INPUT_BYTES]
        uc.mem_write(INPUT_BUF_ADDR, b"\x00" * INPUT_BUF_SIZE)
        if bounded:
            uc.mem_write(INPUT_BUF_ADDR, bounded)

        if self.arch == "arm":
            arm_const = importlib.import_module("unicorn.arm_const")
            is_thumb = self.cpu.isa != "armv7-a"
            lr_val = self.root_sentinel_pc | (1 if is_thumb else 0)
            for reg_num, reg_id in _arm_unicorn_reg_ids(arm_const).items():
                if reg_num < 13:
                    uc.reg_write(reg_id, 0)
            if is_thumb:
                uc.reg_write(arm_const.UC_ARM_REG_XPSR, 0x01000000)
            else:
                uc.reg_write(arm_const.UC_ARM_REG_CPSR, 0x13)
            uc.reg_write(arm_const.UC_ARM_REG_SP, self.stack_high)
            uc.reg_write(arm_const.UC_ARM_REG_LR, lr_val)
            uc.reg_write(arm_const.UC_ARM_REG_R0, INPUT_BUF_ADDR)
            uc.reg_write(arm_const.UC_ARM_REG_R1, len(bounded))
        else:
            rv_const = importlib.import_module("unicorn.riscv_const")
            for reg_num, reg_id in _riscv_unicorn_reg_ids(rv_const).items():
                if reg_num != 0:
                    uc.reg_write(reg_id, 0)
            uc.reg_write(rv_const.UC_RISCV_REG_SP, self.stack_high)
            uc.reg_write(rv_const.UC_RISCV_REG_RA, self.root_sentinel_pc)
            uc.reg_write(rv_const.UC_RISCV_REG_A0, INPUT_BUF_ADDR)
            uc.reg_write(rv_const.UC_RISCV_REG_A1, len(bounded))
        del uc_mod

    def _attach_execution_hooks(
        self,
        uc: Any,
        uc_mod: Any,
        reg_ids: dict[int, int],
        pc_reg: int,
    ) -> dict[str, Any]:
        """Attach code hooks to *uc* and return mutable per-run execution state."""
        sp_reg_id = reg_ids[13 if self.arch == "arm" else 2]
        state: dict[str, Any] = {
            "tracker": ShadowStackTracker(
                self.cfg_table,
                entry_pc=self.entry_pc,
                root_sentinel_pc=self.root_sentinel_pc,
            ),
            "evaluations": [],
            "insn_count": 0,
        }

        def _capture_and_eval(pc: int) -> None:
            raw_regs = {num: int(uc.reg_read(rid)) for num, rid in reg_ids.items()}
            if self.arch == "riscv":
                stop_pc = int(uc.reg_read(pc_reg))
            else:
                stop_pc = pc & ~1
                raw_regs[15] = stop_pc
            regs = capture_registers(self.arch, raw_regs)
            sp = int(uc.reg_read(sp_reg_id))
            stack_bytes = bytes(
                uc.mem_read(self.stack_low, self.stack_high - self.stack_low)
            )
            tracker: ShadowStackTracker = state["tracker"]
            snapshot = ExecutionSnapshot(
                stop_pc=stop_pc,
                sp=sp,
                regs=regs,
                stack_low=self.stack_low,
                stack_high=self.stack_high,
                stack_bytes=stack_bytes,
                root_sentinel_pc=self.root_sentinel_pc,
                shadow_frames=tracker.snapshot_frames(),
                expected_callers=tracker.expected_caller_pcs(),
                instruction_count=state["insn_count"],
            )
            state["evaluations"].append(
                evaluate_snapshot(
                    snapshot,
                    self.metadata,
                    allow_frame_pointer=self.config.allow_frame_pointer,
                )
            )

        def _hook_code(_uc: Any, address: int, _size: int, _user: Any) -> None:
            state["insn_count"] += 1
            norm = address & ~1 if self.arch == "arm" else address
            sp_val = int(uc.reg_read(sp_reg_id))
            state["tracker"].on_step(norm, sp=sp_val)
            if len(state["evaluations"]) < self.config.max_snapshots_per_run and (
                norm in self.config.sample_pcs
                or (
                    self.config.sample_interval > 0
                    and state["insn_count"] % self.config.sample_interval == 0
                )
            ):
                _capture_and_eval(norm)

        uc.hook_add(uc_mod.UC_HOOK_CODE, _hook_code)
        return state

    def run_once(self, input_bytes: bytes) -> RunOutcome:
        """Execute *input_bytes* concretely and evaluate sampled stops."""
        uc_mod = _try_import_unicorn()
        uc, reg_ids, pc_reg = self._create_uc()
        self._reset_state(uc, input_bytes)
        state = self._attach_execution_hooks(uc, uc_mod, reg_ids, pc_reg)

        start_pc = self.entry_pc | (
            1 if self.arch == "arm" and self.cpu.isa != "armv7-a" else 0
        )
        halted_reason = "completed"
        emulation_error: str | None = None
        try:
            uc.emu_start(
                start_pc,
                self.root_sentinel_pc,
                count=self.config.max_instructions,
            )
            if state["insn_count"] >= self.config.max_instructions:
                halted_reason = "instruction-limit"
        except uc_mod.UcError as exc:
            halted_reason = "unicorn-error"
            emulation_error = str(exc)

        return RunOutcome(
            evaluations=tuple(state["evaluations"]),
            instruction_count=state["insn_count"],
            halted_reason=halted_reason,
            emulation_error=emulation_error,
        )

    def fuzz_afl(
        self,
        *,
        on_evaluation: Any,
        input_file: Path | str = "@@",
        persistent_iters: int = 1000,
    ) -> None:
        """Run the ``unicornafl`` fork-server loop invoking *on_evaluation* per run."""
        uafl = _try_import_unicornafl()
        uc_mod = _try_import_unicorn()
        uc, reg_ids, pc_reg = self._create_uc()
        state = self._attach_execution_hooks(uc, uc_mod, reg_ids, pc_reg)
        start_pc = self.entry_pc | (
            1 if self.arch == "arm" and self.cpu.isa != "armv7-a" else 0
        )
        last_error: list[str | None] = [None]

        def _place_input(
            _uc: Any, raw_bytes: bytes, _persistent: int, _data: Any
        ) -> bool:
            payload = bytes(raw_bytes)
            if len(payload) > MAX_INPUT_BYTES:
                return False
            self._reset_state(uc, payload)
            state["tracker"] = ShadowStackTracker(
                self.cfg_table,
                entry_pc=self.entry_pc,
                root_sentinel_pc=self.root_sentinel_pc,
            )
            state["evaluations"] = []
            state["insn_count"] = 0
            last_error[0] = None
            return True

        def _fuzz_callback(_uc: Any, _data: Any) -> int:
            try:
                uc.emu_start(
                    start_pc,
                    self.root_sentinel_pc,
                    count=self.config.max_instructions,
                )
                return 0
            except uc_mod.UcError as exc:
                last_error[0] = str(exc)
                return int(getattr(exc, "errno", 1))

        def _validate_crash(
            _uc: Any,
            uc_result: int,
            raw_bytes: bytes,
            _persistent: int,
            _data: Any,
        ) -> bool:
            halted_reason = "completed"
            if uc_result != 0:
                halted_reason = "unicorn-error"
            elif state["insn_count"] >= self.config.max_instructions:
                halted_reason = "instruction-limit"
            outcome = RunOutcome(
                evaluations=tuple(state["evaluations"]),
                instruction_count=state["insn_count"],
                halted_reason=halted_reason,
                emulation_error=last_error[0],
            )
            return bool(on_evaluation(bytes(raw_bytes), outcome))

        uafl.uc_afl_fuzz_custom(
            uc=uc,
            input_file=str(input_file),
            place_input_callback=_place_input,
            fuzzing_callback=_fuzz_callback,
            validate_crash_callback=_validate_crash,
            always_validate=True,
            persistent_iters=persistent_iters,
        )
