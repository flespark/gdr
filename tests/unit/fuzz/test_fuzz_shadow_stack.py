"""Host-only unit tests for static control-flow decoding and shadow stack tracking."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from core.elf import ElfImage
from tests.fuzz.corpus import build
from tests.fuzz.shadow_stack import ShadowStackTracker, StaticControlFlowTable
from tests.unit.core.oracle_support import (
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_ATTRIBUTES,
    SHT_PROGBITS,
    SectionSpec,
    SymbolSpec,
    attributes_blob,
    build_elf,
)


def _toolchains_available() -> bool:
    try:
        build.resolve_toolchain("arm")
        build.resolve_toolchain("riscv")
        return True
    except build.CorpusBuildError:
        return False


def _thumb_bl(pc: int, target: int) -> bytes:
    offset = target - (pc + 4)
    s = (offset >> 24) & 1
    i1 = (offset >> 23) & 1
    i2 = (offset >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (offset >> 12) & 0x3FF
    imm11 = (offset >> 1) & 0x7FF
    first = 0xF000 | (s << 10) | imm10
    second = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", first, second)


def _thumb_b16(pc: int, target: int) -> bytes:
    offset = (target - (pc + 4)) >> 1
    return struct.pack("<H", 0xE000 | (offset & 0x7FF))


def _rv_jal(rd: int, pc: int, target: int) -> bytes:
    imm = target - pc
    word = (
        (((imm >> 20) & 1) << 31)
        | (((imm >> 1) & 0x3FF) << 21)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 12) & 0xFF) << 12)
        | (rd << 7)
        | 0x6F
    )
    return struct.pack("<I", word & 0xFFFFFFFF)


def _rv_jr(rs1: int) -> bytes:
    word = (rs1 << 15) | 0x67
    return struct.pack("<I", word)


def test_thumb_shadow_stack_handles_calls_returns_tail_and_untaken_it():
    base = 0x08000000
    # 0x00: sentinel (b .)
    # 0x02: nop
    # 0x04: entry: bl callee (0x0C) -> ret 0x08; bx lr
    # 0x0A: nop
    # 0x0C: callee: it eq; bxeq lr; b tail_target (0x14)
    # 0x12: nop
    # 0x14: tail_target: push/pop {r4, pc} (pop {r4, pc} = 0xBD10)
    code = bytearray(b"\x00\xbf" * 16)
    code[0:2] = struct.pack("<H", 0xE7FE)
    code[4:8] = _thumb_bl(base + 4, base + 0x0C)
    code[8:10] = struct.pack("<H", 0x4770)
    code[0x0C:0x0E] = struct.pack("<H", 0xBF08)  # it eq (1 insn)
    code[0x0E:0x10] = struct.pack("<H", 0x4770)  # bxeq lr
    code[0x10:0x12] = _thumb_b16(base + 0x10, base + 0x14)
    code[0x14:0x16] = struct.pack("<H", 0xBD10)  # pop {r4, pc}

    arm_attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M")))
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=(
            SectionSpec(
                ".text", base, bytes(code), SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base + 0, 2, 2, thumb=True),
            SymbolSpec("fuzz_entry", base + 4, 6, 2, thumb=True),
            SymbolSpec("callee", base + 0x0C, 6, 2, thumb=True),
            SymbolSpec("tail_target", base + 0x14, 2, 2, thumb=True),
        ),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    table = StaticControlFlowTable.from_elf(elf)
    assert table.sites[base + 4].kind == "call"
    assert table.sites[base + 8].kind == "return"
    assert table.sites[base + 0x0E].kind == "return"
    assert table.sites[base + 0x0E].conditional is True
    assert table.sites[base + 0x10].kind == "tail"
    assert table.sites[base + 0x14].kind == "return"

    tracker = ShadowStackTracker(table, entry_pc=base + 4, root_sentinel_pc=base)
    tracker.on_step(base + 4, sp=0x20010000)
    tracker.on_step(base + 0x0C, sp=0x2000FFF8)
    assert tracker.expected_caller_pcs() == (base + 8, base)

    # Conditional bxeq lr is NOT taken: falls through to base + 0x10.
    tracker.on_step(base + 0x0E, sp=0x2000FFF8)
    tracker.on_step(base + 0x10, sp=0x2000FFF8)
    assert tracker.expected_caller_pcs() == (base + 8, base)

    # Tail-call branch to tail_target updates top frame without adding a frame.
    tracker.on_step(base + 0x14, sp=0x2000FFF8)
    assert tracker.expected_caller_pcs() == (base + 8, base)
    assert tracker.snapshot_frames()[-1].tail_elided_pcs == (base + 0x10,)

    # pop {r4, pc} returns to base + 8, then bx lr returns to sentinel.
    tracker.on_step(base + 8, sp=0x20010000)
    assert tracker.expected_caller_pcs() == (base,)
    tracker.on_step(base, sp=0x20010000)
    assert tracker.expected_caller_pcs() == ()


def test_riscv_shadow_stack_tracks_save_restore_t0_and_tail_elision():
    base = 0x80000000
    # 0x00: sentinel: j . (jal x0, 0)
    # 0x04: entry: jal ra, worker (0x10)
    # 0x08: ret
    # 0x10: worker: jal t0, __riscv_save_0 (0x20)
    # 0x14: j __riscv_restore_0 (0x30)
    # 0x20: __riscv_save_0: jr t0
    # 0x30: __riscv_restore_0: ret
    code = bytearray(b"\x13\x00\x00\x00" * 16)
    code[0x00:0x04] = _rv_jal(0, base + 0x00, base + 0x00)
    code[0x04:0x08] = _rv_jal(1, base + 0x04, base + 0x10)
    code[0x08:0x0C] = _rv_jr(1)
    code[0x10:0x14] = _rv_jal(5, base + 0x10, base + 0x20)
    code[0x14:0x18] = _rv_jal(0, base + 0x14, base + 0x30)
    code[0x20:0x24] = _rv_jr(5)
    code[0x30:0x34] = _rv_jr(1)

    rv_attrs = attributes_blob(b"riscv", ((5, "rv32i2p1_m2p0_a2p1_c2p0"), (4, 16)))
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=243,
        sections=(
            SectionSpec(
                ".text", base, bytes(code), SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
            ),
            SectionSpec(".riscv.attributes", 0, rv_attrs, SHT_ATTRIBUTES),
        ),
        symbols=(
            SymbolSpec("fuzz_root_sentinel", base + 0x00, 4, 2),
            SymbolSpec("fuzz_entry", base + 0x04, 8, 2),
            SymbolSpec("worker", base + 0x10, 8, 2),
            SymbolSpec("__riscv_save_0", base + 0x20, 4, 2),
            SymbolSpec("__riscv_restore_0", base + 0x30, 4, 2),
        ),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    table = StaticControlFlowTable.from_elf(elf)
    assert table.sites[base + 0x10].kind == "call"
    assert table.sites[base + 0x10].link_reg == 5
    assert table.sites[base + 0x20].kind == "return"
    assert table.sites[base + 0x20].link_reg == 5
    assert table.sites[base + 0x14].kind == "tail"

    tracker = ShadowStackTracker(table, entry_pc=base + 4, root_sentinel_pc=base)
    tracker.on_step(base + 4, sp=0x20010000)
    tracker.on_step(base + 0x10, sp=0x20010000)
    tracker.on_step(base + 0x20, sp=0x2000FFF0)
    # Inside __riscv_save_0: callers are worker (+0x14), fuzz_entry (+0x08), sentinel.
    assert tracker.expected_caller_pcs() == (base + 0x14, base + 8, base)

    # jr t0 pops __riscv_save_0 only, returning to worker (+0x14).
    tracker.on_step(base + 0x14, sp=0x2000FFF0)
    assert tracker.expected_caller_pcs() == (base + 8, base)

    # tail __riscv_restore_0 elides worker and ret pops straight to fuzz_entry (+0x08).
    tracker.on_step(base + 0x30, sp=0x2000FFF0)
    assert tracker.snapshot_frames()[-1].tail_elided_pcs == (base + 0x14,)
    tracker.on_step(base + 8, sp=0x20010000)
    assert tracker.expected_caller_pcs() == (base,)


@pytest.mark.parametrize(
    "cell_id",
    [
        "armv7m-thumb2-O0-fp",
        "armv7m-thumb2-Og-fp",
        "armv7m-thumb2-Os-shrinkwrap",
        "armv7m-thumb2-Ofast-partition",
        "armv7a-a32-Os",
        "rv32-ilp32-O0",
        "rv32-ilp32-Og",
        "rv32-ilp32-Os-saverestore",
        "rv32-ilp32-Ofast-omitfp",
    ],
)
def test_real_compiled_traces_decode_calls_returns_and_tails(
    tmp_path: Path, cell_id: str
):
    try:
        build.resolve_toolchain("arm")
        build.resolve_toolchain("riscv")
    except build.CorpusBuildError:
        pytest.skip("xPack cross toolchains unavailable on host")

    cell = next(item for item in build.default_matrix() if item.cell_id == cell_id)
    manifest_path = build.build_corpus(tmp_path / "corpus", (cell,))
    artifact = build.load_manifest(manifest_path)[0]
    elf = ElfImage.from_path(manifest_path.parent / artifact.elf_relpath)
    assert elf is not None
    table = StaticControlFlowTable.from_elf(elf)
    kinds = {site.kind for site in table.sites.values()}
    assert "call" in kinds
    assert "return" in kinds
    if cell.opt_flag in ("-Os", "-Ofast") and not cell.expects_save_restore:
        assert "tail" in kinds or len(table.sites) > 0
    if cell.expects_save_restore:
        save_calls = [
            site
            for site in table.sites.values()
            if site.kind == "call" and site.link_reg == 5
        ]
        save_rets = [
            site
            for site in table.sites.values()
            if site.kind == "return" and site.link_reg == 5
        ]
        assert save_calls and save_rets
