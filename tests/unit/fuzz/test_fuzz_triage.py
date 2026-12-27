"""Host-only unit tests for defect deduplication, minimization, and pytest promotion."""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

from core.backtrace.unwind import SeedFrame, UnwindMetadata, unwind_chain
from core.elf import ARM_CONVENTION, ElfImage
from tests.fuzz.harness.runner import ExecutionSnapshot, evaluate_snapshot
from tests.fuzz.oracle import OracleCellPolicy, classify_evaluation
from tests.fuzz.shadow_stack import ShadowFrame
from tests.fuzz.triage import (
    build_finding_record,
    finding_fingerprint,
    load_finding,
    minimize_input,
    promote_to_pytest,
    rebuild_elf_from_finding,
    save_finding,
)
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


def test_finding_fingerprint_and_dedup_persistence(tmp_path: Path):
    fp1 = finding_fingerprint(
        isa="armv7em-fpu",
        opt_flags=("-Os", "-funwind-tables"),
        defect_kind="unexpected-unwind-refusal",
        failing_symbol_or_stop_reason="vfp_callee_inner",
        opcode_signature="0xc9-0x80",
    )
    fp2 = finding_fingerprint(
        isa="armv7em-fpu",
        opt_flags=("-Os", "-funwind-tables"),
        defect_kind="unexpected-unwind-refusal",
        failing_symbol_or_stop_reason="vfp_callee_inner",
        opcode_signature="0xc9-0x80",
    )
    fp3 = finding_fingerprint(
        isa="armv7em-fpu",
        opt_flags=("-O0", "-funwind-tables"),
        defect_kind="unexpected-unwind-refusal",
        failing_symbol_or_stop_reason="vfp_callee_inner",
        opcode_signature="0xc9-0x80",
    )
    assert fp1 == fp2
    assert len(fp1) == 16
    assert fp1 != fp3

    base = 0x08000000
    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M")))
    exidx = struct.pack(
        "<II II",
        (base - (base + 0x100)) & 0x7FFFFFFF,
        0x00000001,
        (base + 4 - (base + 0x108)) & 0x7FFFFFFF,
        0x80A8B0B0,
    )
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", base, b"\x00\xbf" * 8, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
            SectionSpec(
                ".ARM.exidx", base + 0x100, exidx, SHT_ARM_EXIDX, SHF_ALLOC | 0x80
            ),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base, 4, 2, thumb=True),
            SymbolSpec("fuzz_entry", base + 4, 12, 2, thumb=True),
        ),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    metadata = UnwindMetadata.from_elf(elf)
    stack_low, stack_high = 0x20000000, 0x20000100
    sp = stack_high - 8
    stack = bytearray(b"\xa5" * 256)
    struct.pack_into("<II", stack, sp - stack_low, 0x1234, base | 1)
    regs = {r: 0 for r, _ in ARM_CONVENTION.live_registers}
    regs[13] = sp
    regs[14] = base | 1
    regs[15] = base + 8

    snap = ExecutionSnapshot(
        stop_pc=base + 8,
        sp=sp,
        regs=regs,
        stack_low=stack_low,
        stack_high=stack_high,
        stack_bytes=bytes(stack),
        root_sentinel_pc=base,
        shadow_frames=(ShadowFrame(0, base, base + 4, 14),),
        expected_callers=(base,),
        instruction_count=5,
    )
    ev = evaluate_snapshot(snap, metadata)
    policy = OracleCellPolicy("m3-test", "armv7m-thumb2", "arm")
    verdict = classify_evaluation(ev, policy, metadata=metadata)
    assert not verdict.is_defect

    rec = build_finding_record(
        elf=elf,
        evaluation=ev,
        verdict=verdict,
        policy=policy,
        opt_flags=("-Os",),
        input_bytes=b"\x01\x02\x03",
    )
    path1, created1 = save_finding(tmp_path, rec)
    path2, created2 = save_finding(tmp_path, rec)
    assert created1 is True
    assert created2 is False
    assert path1 == path2

    loaded = load_finding(path1)
    assert loaded.finding_id == rec.finding_id
    assert loaded.input_bytes == b"\x01\x02\x03"
    rebuilt_elf = rebuild_elf_from_finding(loaded)
    rebuilt_md = UnwindMetadata.from_elf(rebuilt_elf)
    seed = SeedFrame(
        pc=loaded.stop_pc,
        sp=loaded.sp,
        regs=loaded.regs,
        source="live",
        root_pc=loaded.root_sentinel_pc,
        root_reason="task-entry",
    )
    replayed = unwind_chain(
        seed,
        rebuilt_md,
        read=lambda a, n: (
            loaded.stack_slice_bytes[
                a - loaded.stack_slice_base : a - loaded.stack_slice_base + n
            ]
            if loaded.stack_slice_base <= a
            and a + n <= loaded.stack_slice_base + len(loaded.stack_slice_bytes)
            else None
        ),
        stack_low=loaded.stack_low,
        stack_high=loaded.stack_high,
    )
    assert replayed.complete is True
    assert tuple(f.pc for f in replayed.frames) == (base + 8, base)


def test_minimize_input_ddmin_shrinks_and_normalizes():
    trigger = b"XXXX\x01\xff\xedYYYYZZZZ"
    minimized = minimize_input(
        trigger,
        lambda data: len(data) >= 2 and b"\x01" in data and b"\xed" in data,
    )
    assert len(minimized) == 2
    assert set(minimized) == {0x01, 0xED}


def test_promote_to_pytest_generates_standalone_passing_test(tmp_path: Path):
    base = 0x08000000
    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M")))
    exidx = struct.pack(
        "<II II",
        (base - (base + 0x100)) & 0x7FFFFFFF,
        0x00000001,
        (base + 4 - (base + 0x108)) & 0x7FFFFFFF,
        0x80A8B0B0,
    )
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", base, b"\x00\xbf" * 8, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
            SectionSpec(
                ".ARM.exidx", base + 0x100, exidx, SHT_ARM_EXIDX, SHF_ALLOC | 0x80
            ),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base, 4, 2, thumb=True),
            SymbolSpec("fuzz_entry", base + 4, 12, 2, thumb=True),
        ),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    metadata = UnwindMetadata.from_elf(elf)
    stack_low, stack_high = 0x20000000, 0x20000100
    sp = stack_high - 8
    stack = bytearray(b"\xa5" * 256)
    struct.pack_into("<II", stack, sp - stack_low, 0x1234, base | 1)
    regs = {r: 0 for r, _ in ARM_CONVENTION.live_registers}
    regs[13] = sp
    regs[14] = base | 1
    regs[15] = base + 8

    snap = ExecutionSnapshot(
        stop_pc=base + 8,
        sp=sp,
        regs=regs,
        stack_low=stack_low,
        stack_high=stack_high,
        stack_bytes=bytes(stack),
        root_sentinel_pc=base,
        shadow_frames=(ShadowFrame(0, base, base + 4, 14),),
        expected_callers=(base,),
        instruction_count=5,
    )
    ev = evaluate_snapshot(snap, metadata)
    policy = OracleCellPolicy("m3-test", "armv7m-thumb2", "arm")
    verdict = classify_evaluation(ev, policy, metadata=metadata)
    rec = build_finding_record(
        elf=elf,
        evaluation=ev,
        verdict=verdict,
        policy=policy,
        opt_flags=("-Os",),
        input_bytes=b"\x01",
    )

    test_file = promote_to_pytest(rec, tmp_path / "test_promoted_case.py")
    source = test_file.read_text()
    assert "angr" not in source
    assert "unicorn" not in source

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(test_file), "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
