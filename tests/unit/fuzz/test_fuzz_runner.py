"""Host-only unit tests for the concrete snapshot runner (no Unicorn required)."""

from __future__ import annotations

import builtins
import struct
import sys
from collections.abc import Callable
from typing import Any

import pytest

from core.backtrace.unwind import UnwindMetadata
from core.backtrace.unwind_types import MAX_FRAME_READ
from core.elf import (
    ARM_CONVENTION,
    RISCV_CONVENTION,
    ElfImage,
)
from tests.fuzz.harness import runner
from tests.fuzz.shadow_stack import ShadowFrame
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_ARM_EXIDX,
    SHT_ATTRIBUTES,
    SHT_PROGBITS,
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)


def test_runner_imports_zero_gdb_and_lazy_unicorn(monkeypatch):
    assert "gdb" not in sys.modules
    assert "unicorn" not in sys.modules
    assert "unicornafl" not in sys.modules

    real_import = builtins.__import__

    def _forbid_unicorn(name, *args, **kwargs):
        if name in ("unicorn", "unicornafl"):
            raise ImportError(f"blocked {name}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _forbid_unicorn)
    with pytest.raises(RuntimeError, match="unicorn"):
        runner._try_import_unicorn()
    with pytest.raises(RuntimeError, match="unicornafl"):
        runner._try_import_unicornafl()


def test_capture_registers_enforces_full_arm_and_riscv_sets():
    arm_raw = {reg: 0x1000 + reg for reg, _ in ARM_CONVENTION.live_registers}
    arm_raw[15] = 0x08000011
    captured_arm = runner.capture_registers("arm", arm_raw)
    assert set(captured_arm) == {reg for reg, _ in ARM_CONVENTION.live_registers}
    assert captured_arm[15] == 0x08000010

    rv_raw = {reg: 0x2000 + reg for reg, _ in RISCV_CONVENTION.live_registers}
    captured_rv = runner.capture_registers("riscv", rv_raw)
    assert len(captured_rv) == 31
    assert set(captured_rv) == set(range(1, 32))
    assert captured_rv[5] == 0x2005

    incomplete = dict(rv_raw)
    incomplete.pop(5)
    with pytest.raises(KeyError, match="register 5"):
        runner.capture_registers("riscv", incomplete)


def test_bounded_memory_reader_clamps_stack_and_tracks_oob():
    stack_low = 0x20000000
    stack_high = 0x20000100
    stack = bytes(range(256))
    reader = runner.BoundedMemoryReader(stack_low, stack_high, stack)

    assert reader(stack_low + 4, 4) == stack[4:8]
    assert reader(stack_low - 4, 4) is None
    assert reader(stack_high - 2, 4) is None
    assert reader(stack_low, MAX_FRAME_READ + 1) is None

    assert reader.stats.reads == 1
    assert reader.stats.bytes_read == 4
    assert reader.stats.oob_attempts == 2
    assert reader.stats.oversize_attempts == 1


def test_evaluate_snapshot_invokes_unwind_chain_on_thumb_snapshot():
    base = 0x08000000
    # sentinel (0x00), caller (0x04: bl 0x10 -> ret 0x08), callee (0x10: push {r4, lr})
    code = bytearray(b"\x00\xbf" * 16)
    code[0:2] = struct.pack("<H", 0xE7FE)
    # Minimal EHABI inline table: callee pops {r4, lr} (0x80A8B0B0? use compact 0x80A88000 -> pop r4, r14: 0x80 | A8 | B0)
    # Compact PR0 inline: 0x80 | (count/bytes): 0x80A8B0B0 pops r4, lr (0xA8=r4+lr, 0xB0=finish, 0xB0=finish).
    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M")))
    exidx = struct.pack(
        "<II II II",
        (base + 0x00 - (base + 0x100)) & 0x7FFFFFFF,
        0x00000001,  # cantunwind for sentinel
        (base + 0x04 - (base + 0x108)) & 0x7FFFFFFF,
        0x80A8B0B0,  # caller: pop {r4, lr}; finish
        (base + 0x10 - (base + 0x110)) & 0x7FFFFFFF,
        0x80A8B0B0,  # callee: pop {r4, lr}; finish
    )
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", base, bytes(code), SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
            SectionSpec(
                ".ARM.exidx", base + 0x100, exidx, SHT_ARM_EXIDX, SHF_ALLOC | 0x80
            ),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base + 0x00, 2, 2, thumb=True),
            SymbolSpec("fuzz_entry", base + 0x04, 12, 2, thumb=True),
            SymbolSpec("callee", base + 0x10, 8, 2, thumb=True),
        ),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    metadata = UnwindMetadata.from_elf(elf)

    stack_low = 0x20000000
    stack_high = 0x20000100
    sp = stack_high - 16
    stack = bytearray(b"\xa5" * 256)
    struct.pack_into("<II", stack, sp - stack_low, 0x11223344, base + 0x08 + 1)
    struct.pack_into("<II", stack, sp + 8 - stack_low, 0x55667788, base + 0x00 + 1)

    regs = {reg: 0 for reg, _ in ARM_CONVENTION.live_registers}
    regs[13] = sp
    regs[14] = base + 0x08 + 1
    regs[15] = base + 0x12

    snapshot = runner.ExecutionSnapshot(
        stop_pc=base + 0x12,
        sp=sp,
        regs=regs,
        stack_low=stack_low,
        stack_high=stack_high,
        stack_bytes=bytes(stack),
        root_sentinel_pc=base + 0x00,
        shadow_frames=(
            ShadowFrame(0, base + 0x00, base + 0x04, 14),
            ShadowFrame(base + 0x04, base + 0x08, base + 0x10, 14),
        ),
        expected_callers=(base + 0x08, base + 0x00),
        instruction_count=10,
    )
    evaluation = runner.evaluate_snapshot(snapshot, metadata)
    assert evaluation.exception is None
    assert evaluation.result is not None
    assert evaluation.result.complete is True
    assert evaluation.result.stop_reason == "task-entry"
    assert [frame.pc for frame in evaluation.result.frames] == [
        base + 0x12,
        base + 0x08,
        base + 0x00,
    ]
    assert evaluation.reader_stats.oob_attempts == 0


def test_evaluate_snapshot_captures_exception_from_unwind(monkeypatch):
    base = 0x08000000
    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M")))
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", base, b"\x00\xbf" * 8, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
        ),
        symbols=(SymbolSpec("fuzz_entry", base, 8, 2, thumb=True),),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    metadata = UnwindMetadata.from_elf(elf)
    snapshot = runner.ExecutionSnapshot(
        stop_pc=base,
        sp=0x20000100,
        regs={reg: 0 for reg, _ in ARM_CONVENTION.live_registers},
        stack_low=0x20000000,
        stack_high=0x20000100,
        stack_bytes=b"\xa5" * 256,
        root_sentinel_pc=base,
        shadow_frames=(),
        expected_callers=(),
        instruction_count=1,
    )

    def _boom(*_args, **_kwargs):
        raise AssertionError("injected unwinder crash")

    monkeypatch.setattr(runner, "unwind_chain", _boom)
    evaluation = runner.evaluate_snapshot(snapshot, metadata)
    assert evaluation.result is None
    assert isinstance(evaluation.exception, AssertionError)


def test_unicorn_harness_run_once_with_mocked_unicorn(monkeypatch, tmp_path):
    base = 0x80000000
    rv_attrs = attributes_blob(b"riscv", ((5, "rv32i2p1_m2p0_a2p1_c2p0"), (4, 16)))
    code = b"\x13\x00\x00\x00" * 4 + b"\x67\x80\x00\x00"
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=243,
        sections=(
            SectionSpec(".text", base, code, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR),
            SectionSpec(".riscv.attributes", 0, rv_attrs, SHT_ATTRIBUTES),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base, 4, 2),
            SymbolSpec("fuzz_entry", base + 4, 16, 2),
            SymbolSpec("__stack_low", 0x20000000, 0, 2),
            SymbolSpec("__stack_high", 0x20010000, 0, 2),
        ),
    )
    elf_path = tmp_path / "rv32_mock.elf"
    elf_path.write_bytes(elf_bytes)

    class _FakeUcError(Exception):
        pass

    class _FakeUc:
        def __init__(self, arch, mode):
            self.arch = arch
            self.mode = mode
            self.mapped: list[tuple[int, int]] = []
            self.mem: bytearray | dict[int, int] = {}
            self.regs: dict[int, int] = dict.fromkeys(range(64), 0)
            self.hooks: list[Callable[..., Any]] = []

        def mem_map(self, addr, size):
            self.mapped.append((addr, size))

        def mem_write(self, addr, data):
            assert isinstance(self.mem, dict)
            for offset, byte in enumerate(data):
                self.mem[addr + offset] = byte

        def mem_read(self, addr, size):
            assert isinstance(self.mem, dict)
            return bytes(self.mem.get(addr + offset, 0) for offset in range(size))

        def reg_write(self, reg_id, value):
            self.regs[reg_id] = value

        def reg_read(self, reg_id):
            return self.regs.get(reg_id, 0)

        def hook_add(self, _hook_type, callback):
            self.hooks.append(callback)

        def emu_start(self, begin, _until, count=0):
            for step in range(min(count, 5)):
                pc = begin + step * 4
                self.regs[32] = pc
                for cb in self.hooks:
                    cb(self, pc, 4, None)

    class _FakeUnicornMod:
        UC_ARCH_ARM = 1
        UC_ARCH_RISCV = 2
        UC_MODE_ARM = 0
        UC_MODE_THUMB = 16
        UC_MODE_MCLASS = 32
        UC_MODE_RISCV32 = 1
        UC_MODE_RISCV64 = 2
        UC_HOOK_CODE = 4
        UcError = _FakeUcError
        Uc = _FakeUc

    class _FakeRvConst:
        UC_RISCV_REG_PC = 32
        UC_RISCV_REG_SP = 2
        UC_RISCV_REG_RA = 1
        UC_RISCV_REG_A0 = 10
        UC_RISCV_REG_A1 = 11

    for idx in range(1, 32):
        setattr(_FakeRvConst, f"UC_RISCV_REG_X{idx}", idx)

    monkeypatch.setitem(sys.modules, "unicorn", _FakeUnicornMod)
    monkeypatch.setitem(sys.modules, "unicorn.riscv_const", _FakeRvConst)

    harness = runner.UnicornHarness(
        elf_path,
        config=runner.HarnessConfig(max_instructions=5, sample_interval=2),
    )
    outcome = harness.run_once(b"\x01\x02\x03")
    assert outcome.halted_reason == "instruction-limit"
    assert outcome.instruction_count == 5
    assert len(outcome.evaluations) == 2
    assert outcome.evaluations[0].exception is None
    assert set(outcome.evaluations[0].snapshot.regs) == set(range(1, 32))


def test_unicorn_harness_fuzz_afl_wires_custom_callbacks(monkeypatch, tmp_path):
    base = 0x80000000
    rv_attrs = attributes_blob(b"riscv", ((5, "rv32i2p1_m2p0_a2p1_c2p0"), (4, 16)))
    code = b"\x13\x00\x00\x00" * 4 + b"\x67\x80\x00\x00"
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=243,
        sections=(
            SectionSpec(".text", base, code, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR),
            SectionSpec(".riscv.attributes", 0, rv_attrs, SHT_ATTRIBUTES),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base, 4, 2),
            SymbolSpec("fuzz_entry", base + 4, 16, 2),
            SymbolSpec("__stack_low", 0x20000000, 0, 2),
            SymbolSpec("__stack_high", 0x20010000, 0, 2),
        ),
    )
    elf_path = tmp_path / "rv32_afl.elf"
    elf_path.write_bytes(elf_bytes)

    class _FakeUcError(Exception):
        errno = 1

    class _FakeUc:
        def __init__(self, _arch, _mode):
            self.mem: dict[int, int] = {}
            self.regs: dict[int, int] = dict.fromkeys(range(64), 0)
            self.hooks: list[Callable[..., Any]] = []

        def mem_map(self, _addr, _size):
            pass

        def mem_write(self, addr, data):
            for offset, byte in enumerate(data):
                self.mem[addr + offset] = byte

        def mem_read(self, addr, size):
            return bytes(self.mem.get(addr + offset, 0) for offset in range(size))

        def reg_write(self, reg_id, value):
            self.regs[reg_id] = value

        def reg_read(self, reg_id):
            return self.regs.get(reg_id, 0)

        def hook_add(self, _hook_type, callback):
            self.hooks.append(callback)

        def emu_start(self, begin, _until, count=0):
            for step in range(min(count, 4)):
                pc = begin + step * 4
                self.regs[32] = pc
                for cb in self.hooks:
                    cb(self, pc, 4, None)

    class _FakeUnicornMod:
        UC_ARCH_ARM = 1
        UC_ARCH_RISCV = 2
        UC_MODE_ARM = 0
        UC_MODE_THUMB = 16
        UC_MODE_MCLASS = 32
        UC_MODE_RISCV32 = 1
        UC_MODE_RISCV64 = 2
        UC_HOOK_CODE = 4
        UcError = _FakeUcError
        Uc = _FakeUc

    class _FakeRvConst:
        UC_RISCV_REG_PC = 32
        UC_RISCV_REG_SP = 2
        UC_RISCV_REG_RA = 1
        UC_RISCV_REG_A0 = 10
        UC_RISCV_REG_A1 = 11

    for idx in range(1, 32):
        setattr(_FakeRvConst, f"UC_RISCV_REG_X{idx}", idx)

    captured_calls: list[tuple[bytes, runner.RunOutcome]] = []

    class _FakeUnicornAfl:
        @staticmethod
        def uc_afl_fuzz_custom(
            *,
            uc,
            input_file,
            place_input_callback,
            fuzzing_callback,
            validate_crash_callback,
            always_validate,
            persistent_iters,
        ):
            assert input_file == "/tmp/cur_input"
            assert always_validate is True
            assert persistent_iters == 50
            assert (
                place_input_callback(uc, b"X" * (runner.MAX_INPUT_BYTES + 1), 0, None)
                is False
            )
            assert place_input_callback(uc, b"\x01\x02", 0, None) is True
            assert fuzzing_callback(uc, None) == 0
            assert validate_crash_callback(uc, 0, b"\x01\x02", 0, None) is True

    monkeypatch.setitem(sys.modules, "unicorn", _FakeUnicornMod)
    monkeypatch.setitem(sys.modules, "unicorn.riscv_const", _FakeRvConst)
    monkeypatch.setitem(sys.modules, "unicornafl", _FakeUnicornAfl)

    harness = runner.UnicornHarness(
        elf_path,
        config=runner.HarnessConfig(max_instructions=4, sample_interval=2),
    )

    def _on_eval(payload: bytes, outcome: runner.RunOutcome) -> bool:
        captured_calls.append((payload, outcome))
        return True

    harness.fuzz_afl(
        on_evaluation=_on_eval,
        input_file="/tmp/cur_input",
        persistent_iters=50,
    )
    assert len(captured_calls) == 1
    assert captured_calls[0][0] == b"\x01\x02"
    assert captured_calls[0][1].instruction_count == 4
    assert captured_calls[0][1].halted_reason == "instruction-limit"
