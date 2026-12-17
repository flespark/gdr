"""Driver completion, progress, fallback and memory-bound regressions."""

from __future__ import annotations

import struct
import types
from dataclasses import dataclass, replace
from typing import Any, cast

import pytest

import core.backtrace.unwind as driver
import core.backtrace.unwind_cfi as cfi
import core.backtrace.unwind_gdb as bt_gdb
from core.backtrace.unwind import (
    SeedFrame,
    UnwindFrame,
    UnwindResult,
    unwind_chain,
)
from core.backtrace.unwind_arm import ArmHandlerSetup
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.backtrace.unwind_ehabi import EhabiTable, _ExidxEntry
from core.backtrace.unwind_epilogue import EpilogueProof
from core.backtrace.unwind_segments import (
    MAX_EXCEPTION_READ_BYTES,
    ExceptionTransitionResult,
    SegmentTransition,
    StackSegment,
)
from core.elf import CodeSymbol, Reader
from core.insn_thumb import ThumbInstruction
from core.stack_frame_parser import StackContextSelection
from tests.unit.core.test_unwind import _cfi_bytes, _cfi_metadata, _Memory


@pytest.mark.parametrize(
    "pc,sp,reason",
    [
        (0, 0x2040, "seed-pc-invalid"),
        (0x1004, 0x1FFF, "seed-stack-underflow"),
        (0x1004, 0x2101, "seed-stack-overflow"),
        (0x1800, 0x2040, "seed-pc-outside-code"),
    ],
)
def test_invalid_seeds_return_no_frames(pc, sp, reason):
    result = unwind_chain(
        SeedFrame(pc, sp, {}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert result.frames == () and result.stop_reason == reason
    assert not result.complete and not result.truncated


def test_same_sp_can_reach_a_caller_but_repeating_pc_sp_is_not_a_root():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x0c\x0d\x00"))
    seed = SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1008})
    result = unwind_chain(
        seed, metadata, read=_Memory({}), stack_low=0x2000, stack_high=0x2100
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1008]
    assert result.stop_reason == "loop" and not result.complete


def test_failed_metadata_does_not_fall_back_to_a_plausible_frame_pointer():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x10\x0e\x01\x9c"))
    memory = _Memory(
        {0x2040: (0x2080).to_bytes(4, "little") + (0x1100).to_bytes(4, "little")}
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2040, 13: 0x2000}),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert len(result.frames) == 1
    assert result.stop_reason == "cfi-expression-forbidden"


@pytest.mark.parametrize(
    "instructions",
    [
        b"\x0f\x03\x51\x31\x22",
        b"\x10\x0e\x03\x51\x31\x22",
        b"\x16\x0e\x03\x51\x31\x22",
    ],
)
def test_register_location_expression_failure_does_not_fall_back(instructions):
    metadata = _cfi_metadata(_cfi_bytes(instructions=instructions))
    memory = _Memory(
        {0x2040: (0x2080).to_bytes(4, "little") + (0x1100).to_bytes(4, "little")}
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2040, 13: 0x2000}),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert len(result.frames) == 1
    assert result.stop_reason == "cfi-expression-register-location"


def test_task_root_and_depth_have_distinct_completeness():
    seed = SeedFrame(0x1004, 0x2040, {}, root_pc=0x1004)
    metadata = _cfi_metadata(_cfi_bytes())
    result = unwind_chain(seed, metadata, read=_Memory({}))
    assert result.complete and result.stop_reason == "task-entry"
    result = unwind_chain(
        replace(seed, root_pc=None), metadata, read=_Memory({}), max_depth=0
    )
    assert len(result.frames) == 1 and result.truncated and not result.complete


@pytest.mark.parametrize(
    "root,complete,reason",
    [
        (None, False, "return-address-zero"),
        (0x1100, False, "return-address-zero"),
        (0, True, "task-exit"),
    ],
)
def test_zero_return_requires_an_independently_recorded_exit_sentinel(
    root, complete, reason
):
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x0c\x0d\x00"))
    seed = SeedFrame(
        0x1004, 0x2040, {13: 0x2040, 14: 0}, root_pc=root, root_reason="task-exit"
    )
    result = unwind_chain(
        seed, metadata, read=_Memory({}), stack_low=0x2000, stack_high=0x2100
    )
    assert len(result.frames) == 1
    assert result.complete is complete and result.stop_reason == reason
    assert not result.truncated


def test_missing_return_register_cannot_become_a_zero_exit_sentinel():
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x0c\x0d\x00"))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}, root_pc=0), metadata, read=_Memory({})
    )
    assert not result.complete and result.stop_reason == "cfi-return-address-missing"


@pytest.mark.parametrize(
    "rule,expected",
    [
        (RegisterRule("same"), (None, None)),
        (RegisterRule("undefined"), (None, "cfi-register-undefined")),
        (RegisterRule("register", register=4), (0x1234, None)),
        (RegisterRule("register", register=5), (None, "cfi-register-source-missing")),
        (RegisterRule("val_offset", value=8), (0x2088, None)),
    ],
)
def test_cfi_register_recovery_rules(rule, expected):
    assert (
        driver._rule_value(
            rule,
            cfa=0x2080,
            regs={4: 0x1234},
            read=_Memory({}),
            ptr_size=4,
            endian="little",
            stack_low=0x2000,
            stack_high=0x2100,
        )
        == expected
    )


@pytest.mark.parametrize(
    "row,sp,regs,reason",
    [
        (CfiRow(error="bad-row"), 0x2040, {}, "bad-row"),
        (CfiRow(), 0x2040, {}, "cfi-no-cfa"),
        (CfiRow(CfaRule(7, 0)), 0x2040, {}, "cfi-cfa-register-missing"),
        (CfiRow(CfaRule(13, -4)), 0x2040, {13: 0x2040}, "cfi-no-progress"),
        (CfiRow(CfaRule(13, 0)), 0x1FF0, {13: 0x1FF0}, "cfi-stack-underflow"),
        (CfiRow(CfaRule(13, 0x200)), 0x2040, {13: 0x2040}, "cfi-stack-overflow"),
        (
            CfiRow(CfaRule(13, 8), {14: RegisterRule("undefined")}),
            0x2040,
            {13: 0x2040},
            "cfi-return-address-undefined",
        ),
    ],
)
def test_cfi_failures_do_not_manufacture_caller_registers(row, sp, regs, reason):
    assert (
        driver._unwind_cfi(
            row,
            regs=regs,
            sp=sp,
            read=_Memory({}),
            ptr_size=4,
            endian="little",
            return_register=14,
            sp_register=13,
            stack_low=0x2000,
            stack_high=0x2100,
        )
        == reason
    )


def test_matching_ehabi_frame_updates_sp_for_the_following_cfi_step():
    metadata = _cfi_metadata(_cfi_bytes(start=0x1100, instructions=b"\x0e\x08\x8e\x01"))
    elf = replace(metadata.elf, symbols=(CodeSymbol("callee", 0x1000, 0x100),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000B0B0),), lambda _a, _n: None, 0x1100
    )
    metadata = replace(metadata, elf=elf, ehabi=table)
    memory = _Memory({0x2048: (0x1200).to_bytes(4, "little")})
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}, root_pc=0x1200),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "ehabi"),
        (0x1200, "cfi"),
    ]
    assert result.complete


def test_shrink_wrapped_ehabi_defers_to_per_pc_cfi_when_sp_differs():
    # Pre-prologue PC 0x1004 (after symbol.start 0x1000): CFI says CFA=r13+0
    # while function-wide EHABI assumes a 4-byte pushed frame (vsp+=4).
    metadata = _cfi_metadata(
        _cfi_bytes(start=0x1000, instructions=b"")
        + _cfi_bytes(start=0x1100, instructions=b"\x0e\x08\x8e\x01")
    )
    elf = replace(metadata.elf, symbols=(CodeSymbol("callee", 0x1000, 0x100),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000B0B0),), lambda _a, _n: None, 0x1100
    )
    metadata = replace(metadata, elf=elf, ehabi=table)
    memory = _Memory({0x2044: (0x1200).to_bytes(4, "little")})
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}, root_pc=0x1200),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "cfi"),
        (0x1200, "cfi"),
    ]
    assert result.complete


@pytest.mark.parametrize(
    "address,size,low,high",
    [
        (0, 4, None, None),
        (0x2000, 0, None, None),
        (0x2000, 9, None, None),
        (0x2000, 4, 0x2004, None),
        (0x2000, 4, None, 0x2002),
    ],
)
def test_slot_reader_bounds_precede_memory_access(address, size, low, high):
    reads = []
    assert (
        driver.read_slot(
            lambda a, n: reads.append((a, n)),
            address,
            size,
            "little",
            stack_low=low,
            stack_high=high,
        )
        is None
    )
    assert reads == []


def test_block_reader_checks_size_bounds_and_short_reads():
    for address, size, low, high in [
        (0, 4, None, None),
        (0x2000, 0, None, None),
        (0x2000, 4097, None, None),
        (0x2000, 4, 0x2004, None),
        (0x2000, 4, None, 0x2002),
    ]:
        assert (
            driver.read_block(
                _Memory({}), address, size, stack_low=low, stack_high=high
            )
            is None
        )
    assert driver.read_block(lambda _a, _n: b"x", 0x2000, 4) is None
    assert driver.read_block(lambda _a, _n: b"abcd", 0x2000, 4) == b"abcd"


def test_live_backtrace_handles_missing_symbol_file_and_caches_boot_elf(
    monkeypatch, tmp_path
):
    from core.backtrace import unwind_gdb as bt_gdb
    from core.elf import EM_ARM, SHT_ATTRIBUTES
    from core.presentation import BacktraceReport
    from tests.unit.core.test_cpus import _attributes
    from tests.unit.core.test_unwind import _elf

    bt_gdb.reset_boot_metadata_cache()
    missing = bt_gdb.live_backtrace(8, path_reader=lambda: None)
    assert not missing.complete and missing.stop_reason == "no-unwind-info"
    assert "file <elf>" in missing.messages[0]

    elf_path = tmp_path / "boot.elf"
    elf_path.write_bytes(
        _elf(
            is_64=False,
            endian="little",
            machine=EM_ARM,
            sections=[
                (
                    ".ARM.attributes",
                    0,
                    _attributes(b"aeabi", [(6, 10), (7, "M")]),
                    SHT_ATTRIBUTES,
                    0,
                )
            ],
        )
    )
    calls: list[tuple[str, int]] = []
    monkeypatch.setattr(
        bt_gdb,
        "live_boot_backtrace_report",
        lambda **kwargs: (
            calls.append((kwargs["architecture"], kwargs["max_depth"])),
            BacktraceReport(
                task="<current>",
                address=0,
                architecture=kwargs["architecture"],
                abi=kwargs["abi"],
                method="cfi",
                source="current",
                complete=True,
                stop_reason="task-exit",
                truncated=False,
                max_depth=kwargs["max_depth"],
                bounds="recorded",
                frames=[],
            ),
        )[1],
    )
    first = bt_gdb.live_backtrace(12, path_reader=lambda: str(elf_path))
    second = bt_gdb.live_backtrace(16, path_reader=lambda: str(elf_path))
    assert first.architecture == "armv7-m" and first.abi == "aapcs32"
    assert second.max_depth == 16 and calls == [("armv7-m", 12), ("armv7-m", 16)]
    bt_gdb.reset_boot_metadata_cache()


@pytest.mark.parametrize(
    "rule,reason",
    [
        (RegisterRule("undefined"), "cfi-register-undefined"),
        (RegisterRule("offset", -4), "cfi-memory-error"),
        (RegisterRule("register", register=8), "cfi-register-source-missing"),
    ],
)
def test_unavailable_register_drops_old_value_and_retains_failure(rule, reason):
    options: dict[str, Any] = {
        "read": _Memory({}),
        "ptr_size": 4,
        "endian": "little",
        "return_register": 14,
        "sp_register": 13,
        "stack_low": 0x2000,
        "stack_high": 0x2200,
    }
    original = {7: 0x2080, 13: 0x2040, 14: 0x1104}
    result = driver._unwind_cfi(
        CfiRow(CfaRule(13, 8), {7: rule}), regs=original, sp=0x2040, **options
    )
    assert isinstance(result, tuple)
    regs, sp, _pc = result
    assert 7 not in regs and original[7] == 0x2080
    assert (
        driver._unwind_cfi(CfiRow(CfaRule(7, 8)), regs=regs, sp=sp, **options) == reason
    )
    assert driver._rule_value(
        RegisterRule("register", register=7),
        cfa=sp,
        regs=regs,
        **{
            key: value
            for key, value in options.items()
            if key not in ("return_register", "sp_register")
        },
    ) == (None, reason)
    assert (
        driver._unwind_frame_pointer(
            arch="arm",
            regs=regs,
            sp=sp,
            frame_pointer_register=7,
            **{
                key: value
                for key, value in options.items()
                if key not in ("return_register", "sp_register")
            },
        )
        == reason
    )
    restored = driver._unwind_cfi(
        CfiRow(CfaRule(13, 0), {7: RegisterRule("val_offset", 8)}),
        regs=regs,
        sp=sp,
        **options,
    )
    assert isinstance(restored, tuple)
    assert restored[0][7] == sp + 8
    assert 7 not in restored[0].unavailable


def test_register_failures_survive_multiple_driver_steps(monkeypatch):
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 8),
            {7: RegisterRule("undefined"), 14: RegisterRule("val_offset", -0x1040)},
        ),
        0x1007: CfiRow(CfaRule(13, 8), {14: RegisterRule("val_offset", -0x1044)}),
        0x100B: CfiRow(CfaRule(7, 8)),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {7: 0x2080, 13: 0x2040, 14: 0x1200}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1008, 0x100C]
    assert result.stop_reason == "cfi-register-undefined" and not result.complete


@pytest.mark.parametrize(
    "patch,reason",
    [
        (lambda blob: blob[:13] + b"\x0f" + blob[14:], "cfi-truncated-expression"),
        (lambda blob: blob[:13] + b"\x17" + blob[14:], "cfi-opcode-unsupported"),
        (lambda blob: blob[:8] + b"\x09" + blob[9:], "cfi-cie-version-unsupported"),
        (lambda blob: blob[:20] + b"\xfe\xff\xff\xff" + blob[24:], "cfi-cie-missing"),
        (lambda blob: blob[:-1], "cfi-truncated-unit"),
    ],
)
def test_parse_failures_cannot_enable_frame_pointer(patch, reason):
    metadata = _cfi_metadata(patch(_cfi_bytes()))
    reads = []
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2040, 13: 0x2000}),
        metadata,
        read=lambda a, n: reads.append((a, n)),
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert len(result.frames) == 1 and result.stop_reason == reason
    assert reads == [] and not result.complete


@pytest.mark.parametrize("has_independent_cfi", [False, True])
def test_unknown_coverage_error_allows_only_independent_metadata(has_independent_cfi):
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x0c\x0d\x00"))
    broken = CfiTable((), address_size=4, endian="little", error="cfi-malformed-fde")
    metadata = replace(
        metadata,
        cfi_tables=(broken, *metadata.cfi_tables) if has_independent_cfi else (broken,),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {7: 0x2080, 13: 0x2040, 14: 0x1104}, root_pc=0x1104),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
    )
    if has_independent_cfi:
        assert result.complete and result.frames[-1].method == "cfi"
    else:
        assert result.stop_reason == "cfi-malformed-fde" and len(result.frames) == 1


def test_clean_uncovered_pc_still_allows_bounded_frame_pointer():
    metadata = _cfi_metadata(_cfi_bytes(start=0x1200))
    memory = _Memory(
        {0x2040: (0x2080).to_bytes(4, "little") + (0x1100).to_bytes(4, "little")}
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2040, 13: 0x2000}, root_pc=0x1100),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert result.complete and result.frames[-1].method == "frame-pointer"


@pytest.mark.parametrize(
    "budget,limit,reason",
    [
        ("MAX_CIE_COUNT", 0, "cfi-record-limit"),
        ("MAX_FDE_COUNT", 0, "cfi-record-limit"),
        ("MAX_CFI_OPCODES", 1, "cfi-opcode-limit"),
    ],
)
def test_parser_budget_failures_cannot_enable_frame_pointer(
    monkeypatch, budget, limit, reason
):
    monkeypatch.setattr(cfi, budget, limit)
    metadata = _cfi_metadata(_cfi_bytes())
    assert metadata.cfi_tables[0].error == reason
    reads = []
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2040, 13: 0x2000}),
        metadata,
        read=lambda address, size: reads.append((address, size)),
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert result.stop_reason == reason and len(result.frames) == 1
    assert reads == [] and not result.complete


def test_per_pc_cfi_overrides_ehabi_even_when_ehabi_sp_is_unchanged(monkeypatch):
    metadata = _cfi_metadata(_cfi_bytes(start=0x1100, instructions=b"\x0e\x08\x8e\x01"))
    elf = replace(metadata.elf, symbols=(CodeSymbol("callee", 0x1000, 0x100),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000B0B0),), lambda _a, _n: None, 0x1100
    )
    metadata = replace(metadata, elf=elf, ehabi=table)
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 0),
            {14: RegisterRule("val_offset", 0x1105 - 0x2040)},
        ),
    }
    monkeypatch.setattr(
        type(metadata.cfi_tables[0]), "row_for", lambda _s, pc: rows.get(pc)
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1201}, root_pc=0x1105),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert result.complete is True
    assert [(f.pc, f.method) for f in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "cfi"),
    ]


@pytest.mark.parametrize(
    "ehabi_reason,expected",
    [
        ("ehabi-cantunwind", "ehabi-cantunwind"),
        ("ehabi-opcode-unsupported", "ehabi-opcode-unsupported"),
        ("ehabi-no-matching-function", "no-unwind-info"),
        ("ehabi-prologue-unexecuted", "ehabi-prologue-unexecuted"),
    ],
)
def test_explicit_ehabi_stop_reasons_survive_cfi_no_fde(
    monkeypatch, ehabi_reason, expected
):
    metadata = _cfi_metadata(_cfi_bytes(start=0x1800))
    elf = replace(metadata.elf, symbols=(CodeSymbol("fn", 0x1000, 0x100),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000B0B0),), lambda _a, _n: None, 0x1100
    )
    metadata = replace(metadata, elf=elf, ehabi=table)
    if ehabi_reason == "ehabi-no-matching-function":
        metadata = replace(metadata, elf=replace(elf, symbols=()))
    elif ehabi_reason == "ehabi-prologue-unexecuted":
        table = EhabiTable(
            (_ExidxEntry(0x1000, None, False, 0x800000B0),),
            lambda _a, _n: None,
            0x1100,
        )
        metadata = replace(metadata, ehabi=table)
    else:
        monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: ehabi_reason)
    seed_pc = 0x1000 if ehabi_reason == "ehabi-prologue-unexecuted" else 0x1004
    result = unwind_chain(
        SeedFrame(seed_pc, 0x2040, {13: 0x2040, 14: 0x1201}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == expected


@pytest.mark.parametrize(
    "entry_error", ["eh-memory-error", "ehabi-zero-return-address"]
)
def test_ehabi_entry_error_defers_to_leaf_proof_at_symbol_start(
    monkeypatch, entry_error
):
    from core.backtrace.unwind import UnwindMetadata
    from core.elf import ElfImage
    from tests.unit.core.test_cpus import _attributes
    from tests.unit.core.test_unwind import _elf

    elf = _elf(
        is_64=False,
        endian="little",
        machine=40,
        sections=[
            (".text", 0x1000, b"\x70\x47" + bytes(0x200), 1, 6),
            (
                ".ARM.attributes",
                0,
                _attributes(b"aeabi", [(6, 10), (7, ord("M"))]),
                0x70000003,
                0,
            ),
        ],
    )
    parsed = ElfImage.from_bytes(elf)
    assert parsed is not None
    parsed = replace(
        parsed,
        symbols=(
            CodeSymbol("leaf_fn", 0x1000, 2, True),
            CodeSymbol("caller_fn", 0x1100, 0x20, True),
        ),
    )
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000A0B0),), lambda _a, _n: None, 0x1020
    )
    metadata = replace(UnwindMetadata.from_elf(parsed), ehabi=table)
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: entry_error)

    result = unwind_chain(
        SeedFrame(0x1000, 0x2040, {13: 0x2040, 14: 0x1105}, root_pc=0x1104),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
        allow_frame_pointer=False,
    )
    assert result.complete is True
    assert [(f.pc, f.method) for f in result.frames] == [
        (0x1000, "seed"),
        (0x1104, "leaf"),
    ]


# ---------------------------------------------------------------------------
# Call-frame rule recovery and frame-pointer fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule,expected",
    [
        (RegisterRule("register"), (None, "cfi-register-source-missing")),
        (RegisterRule("expression"), (None, "cfi-expression-missing")),
        (RegisterRule("val_expression"), (None, "cfi-expression-missing")),
        (RegisterRule("val_expression", expression=b"\x31"), (1, None)),
        (RegisterRule("expression", expression=b"\x77\x08"), (0x1104, None)),
    ],
)
def test_rule_value_reports_incomplete_rules_and_expression_results(rule, expected):
    assert (
        driver._rule_value(
            rule,
            cfa=0x2080,
            regs={7: 0x2080},
            read=_Memory({0x2088: (0x1104).to_bytes(4, "little")}),
            ptr_size=4,
            endian="little",
            stack_low=0x2000,
            stack_high=0x2200,
        )
        == expected
    )


def test_rule_value_expression_that_cannot_address_memory_is_a_memory_error():
    assert driver._rule_value(
        RegisterRule("expression", expression=b"\x77\x08"),
        cfa=0x2080,
        regs={7: 0x2080},
        read=_Memory({}),
        ptr_size=4,
        endian="little",
        stack_low=0x2000,
        stack_high=0x2200,
    ) == (None, "cfi-memory-error")


@pytest.mark.parametrize(
    "sp_register,register,expected",
    [
        (13, 63, False),
        (13, 64, True),
        (13, 95, True),
        (13, 96, False),
        (13, 255, False),
        (13, 256, True),
        (13, 287, True),
        (13, 288, False),
        (2, 31, False),
        (2, 32, True),
        (2, 63, True),
        (2, 64, False),
        (0, 32, False),
        (0, 64, False),
    ],
)
def test_architectural_fp_registers_are_ignored_only_for_their_own_sp(
    sp_register, register, expected
):
    assert driver._is_ignored_fp_register(register, sp_register=sp_register) is expected


def _frame_pointer(arch, regs, sp, **overrides):
    options: dict[str, Any] = {
        "arch": arch,
        "regs": regs,
        "sp": sp,
        "read": _Memory({}),
        "ptr_size": 4,
        "endian": "little",
        "frame_pointer_register": 7,
        "stack_low": None,
        "stack_high": None,
    }
    options.update(overrides)
    return driver._unwind_frame_pointer(**options)


def test_frame_pointer_fallback_requires_a_configured_register():
    assert _frame_pointer("arm", {7: 0x2040}, 0x2040, frame_pointer_register=None) == (
        "fp-register-missing"
    )


@pytest.mark.parametrize(
    "regs,sp,bounds,expected",
    [
        ({7: 0x2010}, 0x2000, (0x2020, 0x2200), "fp-stack-underflow"),
        ({7: 0x203C}, 0x2000, (0x2000, 0x2040), "fp-stack-overflow"),
        ({7: 0x1FF8}, 0x2000, (None, None), "fp-below-sp"),
        ({7: 0x2040}, 0x2040, (None, None), "fp-memory-error"),
    ],
)
def test_arm_frame_pointer_fallback_rejects_unusable_records(
    regs, sp, bounds, expected
):
    assert (
        _frame_pointer("arm", regs, sp, stack_low=bounds[0], stack_high=bounds[1])
        == expected
    )


def test_arm_frame_pointer_with_a_zero_return_address_is_a_memory_error():
    memory = _Memory({0x2040: (0x2080).to_bytes(4, "little") + bytes(4)})
    assert _frame_pointer("arm", {7: 0x2040}, 0x2000, read=memory) == "fp-memory-error"


@pytest.mark.parametrize("frame_pointer", [0x1FF0, 0x1FF8, 0x2000])
def test_riscv_frame_pointer_must_move_past_the_current_sp(frame_pointer):
    assert (
        _frame_pointer("riscv", {7: frame_pointer}, 0x2000, ptr_size=8)
        == "fp-no-progress"
    )


def test_frame_pointer_fallback_recovers_caller_state_for_both_abis():
    arm = _frame_pointer(
        "arm",
        {7: 0x2040, 13: 0x2000},
        0x2000,
        read=_Memory(
            {0x2040: (0x2080).to_bytes(4, "little") + (0x1104).to_bytes(4, "little")}
        ),
    )
    assert isinstance(arm, tuple)
    arm_regs, arm_sp, arm_pc = arm
    assert (arm_sp, arm_pc) == (0x2048, 0x1104)
    assert arm_regs[7] == 0x2080 and arm_regs[13] == 0x2048

    riscv = _frame_pointer(
        "riscv",
        {7: 0x2080, 13: 0x2000},
        0x2000,
        ptr_size=8,
        read=_Memory(
            {0x2070: (0x2100).to_bytes(8, "little") + (0x1104).to_bytes(8, "little")}
        ),
    )
    assert isinstance(riscv, tuple)
    riscv_regs, riscv_sp, riscv_pc = riscv
    assert (riscv_sp, riscv_pc) == (0x2080, 0x1104)
    assert riscv_regs[7] == 0x2100 and riscv_regs[2] == 0x2080


def test_cfi_expression_cfa_is_evaluated_before_the_register_rules():
    row = CfiRow(CfaRule(expression=b"\x7d\x10"), {14: RegisterRule("offset", -4)})
    result = driver._unwind_cfi(
        row,
        regs={13: 0x2000},
        sp=0x2000,
        read=_Memory({0x200C: (0x1104).to_bytes(4, "little")}),
        ptr_size=4,
        endian="little",
        return_register=14,
        sp_register=13,
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert isinstance(result, tuple)
    regs, sp, pc = result
    assert (sp, pc) == (0x2010, 0x1104) and regs[13] == 0x2010


@pytest.mark.parametrize(
    "cfa",
    [
        CfaRule(13, 0, expression=b"\x72\x10"),
        CfaRule(None, 8, expression=b"\x72\x10"),
    ],
)
def test_cfa_rule_cannot_mix_register_offset_and_expression(cfa):
    assert (
        driver._unwind_cfi(
            CfiRow(cfa, {14: RegisterRule("same")}),
            regs={13: 0x2040, 14: 0x1104},
            sp=0x2040,
            read=_Memory({}),
            ptr_size=4,
            endian="little",
            return_register=14,
            sp_register=13,
            stack_low=0x2000,
            stack_high=0x2200,
        )
        == "cfi-cfa-rule-invalid"
    )


# ---------------------------------------------------------------------------
# Segment identity, truncation and producer contracts
# ---------------------------------------------------------------------------


_IRQ = StackSegment(
    "exception:1", "exception:1", 0x2000, 0x2100, "fixture", "main", "exception"
)
_TASK = StackSegment("task:1", "task:1", 0x2200, 0x2300, "fixture", "process", "task")


def test_frame_pointer_walk_without_a_code_predicate_refuses_the_caller():
    memory = _Memory(
        {0x2000: (0x2040).to_bytes(4, "little") + (0x1100).to_bytes(4, "little")}
    )
    result = unwind_chain(
        SeedFrame(0x1000, 0x2000, {7: 0x2000, 13: 0x2000}),
        None,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert [frame.pc for frame in result.frames] == [0x1000]
    assert result.stop_reason == "return-address-outside-code"
    assert result.frames[0].segment is None and not result.complete


def test_segments_without_a_current_identity_are_rejected():
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        None,
        read=_Memory({}),
        segments=(_IRQ,),
    )
    assert result.frames == ()
    assert result.stop_reason == "segment-unknown"
    assert not result.complete and not result.truncated


@pytest.mark.parametrize(
    "new_sp,reason",
    [(0x2038, "no-progress"), (0x2104, "stack-overflow")],
)
def test_driver_rejects_a_producer_that_leaves_the_current_step_bounds(
    monkeypatch, new_sp, reason
):
    def step(*_args, **_kwargs):
        return driver._RecoveredRegisters({13: new_sp, 14: 0x1104}), new_sp, 0x1104

    monkeypatch.setattr(driver, "_unwind_cfi", step)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == reason
    assert not result.complete and not result.truncated


def test_truncated_arm_exidx_section_stops_before_any_leaf_proof():
    from core.backtrace.unwind import UnwindMetadata
    from core.elf import EM_ARM, ElfImage
    from tests.unit.core.oracle_support import (
        SHF_ALLOC,
        SHF_EXECINSTR,
        SHT_ARM_EXIDX,
        SHT_ATTRIBUTES,
        SectionSpec,
        SymbolSpec,
        attributes_blob,
        build_elf,
    )

    elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=EM_ARM,
            sections=(
                SectionSpec(
                    ".text", 0x1000, b"\x00\xbf" * 8, flags=SHF_ALLOC | SHF_EXECINSTR
                ),
                SectionSpec(".ARM.exidx", 0x2000, b"\x00" * 12, SHT_ARM_EXIDX),
                SectionSpec(
                    ".ARM.attributes",
                    0,
                    attributes_blob(b"aeabi", ((6, 10), (7, "M"))),
                    SHT_ATTRIBUTES,
                ),
            ),
            symbols=(SymbolSpec("fn", 0x1000, 0x10, 2, thumb=True),),
        )
    )
    assert elf is not None
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        UnwindMetadata.from_elf(elf),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
        allow_frame_pointer=False,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "ehabi-truncated-table"


def test_leaf_proof_without_the_return_register_stops_explicitly(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(14, (), ("instruction leaf fixture",)),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        _cfi_metadata(_cfi_bytes(start=0x1200)),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
        allow_frame_pointer=False,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "leaf-return-address-missing"


# ---------------------------------------------------------------------------
# Exception transitions
# ---------------------------------------------------------------------------


_EXCEPTION_RETURN = 0xFFFFFFFD


def _entry_seed(**overrides):
    values: dict[str, Any] = {
        "pc": 0x1004,
        "sp": 0x2040,
        "regs": {13: 0x2040, 14: _EXCEPTION_RETURN},
        "at_exception_entry": True,
    }
    values.update(overrides)
    return SeedFrame(**values)


def _transition(**overrides):
    values: dict[str, Any] = {
        "segment": _TASK,
        "pc": 0x1104,
        "sp": 0x2200,
        "registers": {13: 0x2200, 14: 0},
        "method": "exception",
        "source": "fixture",
        "value": _EXCEPTION_RETURN,
        "bytes_read": 0,
    }
    values.update(overrides)
    return ExceptionTransitionResult(**values)


def _exception_walk(hook, *, seed=None, metadata=None, **overrides):
    options: dict[str, Any] = {
        "read": _Memory({}),
        "max_depth": 2,
        "segments": (_IRQ, _TASK),
        "current_segment": _IRQ.ident,
        "exception_detector": lambda value: value == _EXCEPTION_RETURN,
        "exception_hook": hook,
        "allow_frame_pointer": False,
    }
    options.update(overrides)
    return unwind_chain(
        _entry_seed() if seed is None else seed,
        _cfi_metadata(_cfi_bytes(start=0x1200)) if metadata is None else metadata,
        **options,
    )


def test_exception_counting_extra_bytes_reports_the_read_budget():
    result = _exception_walk(
        lambda _context: _transition(bytes_read=MAX_EXCEPTION_READ_BYTES + 1),
        max_exception_bytes=MAX_EXCEPTION_READ_BYTES,
    )
    assert result.stop_reason == "exception-read-budget-exceeded"


@pytest.mark.parametrize("bytes_read", [-1, MAX_EXCEPTION_READ_BYTES + 1])
def test_exception_hook_cannot_exceed_the_read_budget(bytes_read):
    result = _exception_walk(lambda _context: _transition(bytes_read=bytes_read))
    assert result.stop_reason == "exception-read-budget-exceeded"


def test_exception_hook_that_proves_nothing_stops_before_crossing():
    result = _exception_walk(lambda _context: None)
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "exception-context-unproven"
    assert not result.complete and not result.truncated and result.transitions == ()


def test_exception_hook_reason_is_used_verbatim():
    result = _exception_walk(lambda _context: "exception-return-illegal")
    assert result.stop_reason == "exception-return-illegal"
    assert result.frames[-1].method == "seed"


@pytest.mark.parametrize(
    "segment",
    [
        StackSegment(_TASK.ident, _TASK.owner, None, _TASK.high, "fixture", "task"),
        StackSegment(_TASK.ident, _TASK.owner, _TASK.low, None, "fixture", "task"),
    ],
)
def test_exception_hook_cannot_target_a_segment_without_bounds(segment):
    result = _exception_walk(lambda _context: _transition(segment=segment))
    assert result.stop_reason == "exception-target-bounds-unavailable"


@pytest.mark.parametrize("sp", [0x21F8, 0x2304])
def test_exception_hook_must_restore_a_stack_pointer_inside_the_target(sp):
    result = _exception_walk(lambda _context: _transition(sp=sp))
    assert result.stop_reason == "exception-target-outside-bounds"


@pytest.mark.parametrize("pc", [0, 0x1500])
def test_exception_hook_must_restore_a_code_address(pc):
    result = _exception_walk(lambda _context: _transition(pc=pc))
    assert result.stop_reason == "exception-frame-pc-outside-code"


@pytest.mark.parametrize(
    "segment",
    [
        StackSegment(
            _IRQ.ident, _IRQ.owner, 0x2000, 0x2080, "fixture", "main", "exception"
        ),
        StackSegment(
            _IRQ.ident, _IRQ.owner, _IRQ.low, 0x2080, "fixture", "main", "exception"
        ),
        StackSegment(
            _IRQ.ident, "other", _IRQ.low, _IRQ.high, "fixture", "main", "exception"
        ),
        StackSegment(
            _IRQ.ident,
            _IRQ.owner,
            _IRQ.low,
            _IRQ.high,
            "fixture",
            "process",
            "exception",
        ),
        StackSegment(
            _IRQ.ident, _IRQ.owner, _IRQ.low, _IRQ.high, "other", "main", "exception"
        ),
        StackSegment(
            _IRQ.ident, _IRQ.owner, _IRQ.low, _IRQ.high, "fixture", "main", "task"
        ),
    ],
)
def test_conflicting_exception_target_segment_is_rejected(segment):
    result = _exception_walk(
        lambda _context: _transition(segment=segment, pc=0x1004, sp=0x2040)
    )
    assert result.stop_reason == "exception-context-conflict"


def test_repeated_identical_exception_target_segment_is_accepted():
    repeated = StackSegment(
        _IRQ.ident, _IRQ.owner, _IRQ.low, _IRQ.high, "fixture", "main", "exception"
    )
    result = _exception_walk(
        lambda _context: _transition(segment=repeated, pc=0x1104, sp=0x2040)
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "exception"),
    ]
    assert result.frames[-1].segment == _IRQ.ident


def test_exception_entry_loop_identity_is_the_segment_pc_and_sp():
    result = _exception_walk(
        lambda _context: _transition(segment=_IRQ, pc=0x1004, sp=0x2040)
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "loop" and result.transitions == ()


def test_exception_entry_reaches_the_task_root_exactly():
    result = _exception_walk(
        lambda _context: _transition(pc=0x1104),
        seed=_entry_seed(root_pc=0x1105, root_reason="task-root"),
        max_depth=4,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "exception"),
    ]
    assert result.complete and result.stop_reason == "task-root"
    assert result.transitions[0].from_segment == _IRQ.ident
    assert result.transitions[0].to_segment == _TASK.ident


def test_ordinary_step_that_repeats_the_segment_pc_and_sp_is_a_loop(monkeypatch):
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(
            CfaRule(13, 0),
            {14: RegisterRule("val_offset", _EXCEPTION_RETURN - 0x2040)},
        ),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        segments=(_IRQ, _TASK),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=lambda _context: _transition(segment=_IRQ, pc=0x1004, sp=0x2040),
        allow_frame_pointer=False,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "loop" and result.transitions == ()


def _transition_then_cfa_from_register(monkeypatch, transition_registers):
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 0),
            {
                7: RegisterRule("undefined"),
                14: RegisterRule("val_offset", _EXCEPTION_RETURN - 0x2040),
            },
        ),
        0x1104: CfiRow(CfaRule(7, 0)),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    return unwind_chain(
        SeedFrame(0x1004, 0x2040, {7: 0x2080, 13: 0x2040}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        segments=(_IRQ, _TASK),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=lambda _context: _transition(registers=transition_registers),
        allow_frame_pointer=False,
        max_depth=3,
    )


def test_ordinary_transition_keeps_earlier_register_failure_reasons(monkeypatch):
    result = _transition_then_cfa_from_register(monkeypatch, {13: 0x2200, 14: 0})
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "exception"),
    ]
    assert result.stop_reason == "cfi-register-undefined"


def test_transition_from_a_bare_register_map_has_no_failure_reasons(monkeypatch):
    real_step = driver._unwind_cfi
    calls: list[int] = []

    def step(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            return {13: 0x2040, 14: _EXCEPTION_RETURN}, 0x2040, _EXCEPTION_RETURN
        return real_step(*args, **kwargs)

    monkeypatch.setattr(driver, "_unwind_cfi", step)
    result = _transition_then_cfa_from_register(monkeypatch, {13: 0x2200, 14: 0})
    assert len(calls) == 2
    assert result.stop_reason == "cfi-cfa-register-missing"


def test_two_invalidated_registers_survive_a_second_driver_step(monkeypatch):
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 8),
            {
                4: RegisterRule("undefined"),
                7: RegisterRule("undefined"),
                14: RegisterRule("val_offset", 0x1108 - 0x2048),
            },
        ),
        0x1107: CfiRow(
            CfaRule(13, 8),
            {
                4: RegisterRule("val_offset", 0),
                14: RegisterRule("val_offset", 0x1110 - 0x2050),
            },
        ),
        0x110F: CfiRow(CfaRule(7, 0)),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {4: 0x44, 7: 0x2080, 13: 0x2040}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=4,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1108, 0x1110]
    assert result.stop_reason == "cfi-register-undefined" and not result.complete


# ---------------------------------------------------------------------------
# Arm epilogue proofs in the driver
# ---------------------------------------------------------------------------


def _epilogue_metadata():
    metadata = _cfi_metadata(_cfi_bytes())
    elf = replace(metadata.elf, symbols=(CodeSymbol("teardown", 0x1000, 0x100, True),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000B0B0),), lambda _a, _n: None, 0x1100
    )
    return replace(metadata, elf=elf, ehabi=table)


def _epilogue_proof(*, pc=0x1108, return_pc=0x1110, sp=0x2050, clobbered=()):
    return EpilogueProof(
        regs={13: sp, 14: pc},
        sp=sp,
        pc=pc,
        return_pc=return_pc,
        insns_scanned=2,
        clobbered=clobbered,
        evidence=("arm-epilogue-lookahead fixture",),
    )


def _epilogue_walk(monkeypatch, *, rows, ehabi_outcome, proof, root_pc, max_depth=4):
    metadata = _epilogue_metadata()
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: ehabi_outcome)
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lambda *_a, **_kw: proof)
    return unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}, root_pc=root_pc),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=max_depth,
    )


@pytest.mark.parametrize(
    "ehabi_outcome",
    [({13: 0x2040, 14: 0x1104}, 0x2048, 0x1104), "eh-memory-error"],
)
def test_epilogue_proof_supplies_the_caller_without_a_cfi_row(
    monkeypatch, ehabi_outcome
):
    proof = _epilogue_proof(clobbered=(4, 5))
    result = _epilogue_walk(
        monkeypatch,
        rows={},
        ehabi_outcome=ehabi_outcome,
        proof=proof,
        root_pc=proof.pc,
    )
    assert [
        (frame.pc, frame.method, frame.address_in_block, frame.evidence)
        for frame in result.frames
    ] == [
        (0x1004, "seed", 0x1004, ()),
        (0x1108, "epilogue", 0x1108, ("arm-epilogue-lookahead fixture",)),
    ]
    assert result.complete and result.stop_reason == "task-entry"


def test_unprovable_epilogue_leaves_the_ehabi_caller_in_place(monkeypatch):
    result = _epilogue_walk(
        monkeypatch,
        rows={},
        ehabi_outcome=({13: 0x2040, 14: 0x1104}, 0x2040, 0x1104),
        proof=None,
        root_pc=0x1104,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "ehabi"),
    ]
    assert result.complete and result.stop_reason == "task-entry"


def test_epilogue_and_cfi_agreement_keeps_the_exact_cfi_return_pc(monkeypatch):
    proof = _epilogue_proof()
    row = CfiRow(
        CfaRule(13, 0x10),
        {14: RegisterRule("val_offset", proof.pc - proof.sp)},
        signal_frame=True,
    )
    result = _epilogue_walk(
        monkeypatch,
        rows={0x1004: row},
        ehabi_outcome=({13: 0x2040, 14: 0x1104}, 0x2040, 0x1104),
        proof=proof,
        root_pc=0x1204,
        max_depth=2,
    )
    assert [
        (frame.pc, frame.method, frame.address_in_block) for frame in result.frames
    ] == [(0x1004, "seed", 0x1004), (0x1108, "cfi", 0x1108)]
    assert result.stop_reason == "max-depth"


def test_async_return_row_keeps_the_cfi_caller(monkeypatch):
    proof = _epilogue_proof(return_pc=0x1120)
    body = CfiRow(CfaRule(13, 8), {14: RegisterRule("val_offset", 0x1108 - 0x2048)})
    return_row = CfiRow(
        CfaRule(13, 0x10), {14: RegisterRule("val_offset", 0x1120 - 0x2050)}
    )
    result = _epilogue_walk(
        monkeypatch,
        rows={0x1004: body, 0x1120: return_row},
        ehabi_outcome=({13: 0x2040, 14: 0x1104}, 0x2040, 0x1104),
        proof=proof,
        root_pc=None,
        max_depth=2,
    )
    assert [
        (frame.pc, frame.method, frame.address_in_block) for frame in result.frames
    ] == [(0x1004, "seed", 0x1004), (0x1108, "cfi", 0x1107)]
    assert result.stop_reason == "max-depth" and result.truncated


@pytest.mark.parametrize("damage", ["row", "table"])
def test_unproven_return_row_does_not_reinterpret_the_epilogue(monkeypatch, damage):
    proof = _epilogue_proof(return_pc=0x1120)
    broken = CfiRow(CfaRule(13, 8), error="cfi-malformed-fde")
    rows = {
        0x1004: CfiRow(CfaRule(13, 0x1000)),
        0x1120: broken if damage == "row" else None,
    }
    metadata = _epilogue_metadata()
    if damage == "table":
        metadata = replace(
            metadata,
            cfi_tables=(
                CfiTable(
                    (), address_size=4, endian="little", error="cfi-malformed-fde"
                ),
            ),
        )
    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lambda *_a, **_kw: proof)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "ehabi"),
    ]
    assert result.stop_reason == "max-depth"


# ---------------------------------------------------------------------------
# CFI expression budgets, register limits and retained failures
# ---------------------------------------------------------------------------


def test_expression_rule_without_a_reader_reports_a_read_error():
    assert driver._rule_value(
        RegisterRule("expression", expression=b"\x7d\x08\x06"),
        cfa=0x2000,
        regs={13: 0x2000},
        read=cast(Reader, None),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (None, "cfi-expression-read-error")


def test_expression_rule_dereference_uses_the_target_byte_order():
    assert driver._rule_value(
        RegisterRule("expression", expression=b"\x7d\x08\x06"),
        cfa=0x2000,
        regs={13: 0x2000},
        read=_Memory(
            {0x2008: b"\x44\x20\x00\x00", 0x2044: (0x0411).to_bytes(4, "little")}
        ),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (0x0411, None)


@pytest.mark.parametrize(
    "stack_low,stack_high",
    [(0x2010, 0x2200), (0x1000, 0x2004)],
)
def test_expression_rule_dereference_stays_inside_the_stack_span(stack_low, stack_high):
    assert driver._rule_value(
        RegisterRule("expression", expression=b"\x7d\x08\x06"),
        cfa=0x2000,
        regs={13: 0x2000},
        read=_Memory({0x2008: b"\x44\x20\x00\x00"}),
        ptr_size=4,
        endian="little",
        stack_low=stack_low,
        stack_high=stack_high,
    ) == (None, "cfi-expression-read-error")


def test_expression_rule_register_use_is_limited_by_the_table_width():
    assert driver._rule_value(
        RegisterRule("expression", expression=b"\x92\x63\x00"),
        cfa=0x2000,
        regs={99: 0x2040},
        read=_Memory({}),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
        register_count=16,
    ) == (None, "cfi-expression-register-unsupported")


def test_expression_rule_retains_an_earlier_register_failure():
    restored = driver._RecoveredRegisters({13: 0x2000})
    restored.unavailable[7] = "cfi-register-undefined"
    rule = RegisterRule("expression", expression=b"\x77\x00")
    assert driver._rule_value(
        rule,
        cfa=0x2000,
        regs=restored,
        read=_Memory({}),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (None, "cfi-register-undefined")
    assert driver._rule_value(
        rule,
        cfa=0x2000,
        regs=driver._RecoveredRegisters({13: 0x2000}),
        read=_Memory({}),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (None, "cfi-expression-register-missing")


def test_expression_rule_starts_from_the_current_cfa():
    assert driver._rule_value(
        RegisterRule("expression", expression=b"\x06"),
        cfa=0x2050,
        regs={},
        read=_Memory(
            {0x2050: b"\x44\x20\x00\x00", 0x2044: (0x1104).to_bytes(4, "little")}
        ),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (0x1104, None)


def test_val_expression_result_is_not_used_as_an_address():
    rule = RegisterRule("val_expression", expression=b"\x31\x9f")
    assert driver._rule_value(
        rule,
        cfa=0x2000,
        regs={},
        read=_Memory({}),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (1, None)


def test_address_expression_cannot_return_a_stack_value():
    rule = RegisterRule("expression", expression=b"\x31\x9f")
    assert driver._rule_value(
        rule,
        cfa=0x2000,
        regs={},
        read=_Memory({}),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (None, "cfi-expression-stack-value-location")


def _cfi_walk(row, *, regs, sp=0x2040, read=None, **overrides):
    options: dict[str, Any] = {
        "regs": regs,
        "sp": sp,
        "read": _Memory({}) if read is None else read,
        "ptr_size": 4,
        "endian": "little",
        "return_register": 14,
        "sp_register": 13,
        "stack_low": None,
        "stack_high": None,
    }
    options.update(overrides)
    return driver._unwind_cfi(row, **options)


def test_cfa_expression_dereference_uses_the_target_context():
    row = CfiRow(CfaRule(expression=b"\x7d\x08\x06"), {14: RegisterRule("offset", -4)})
    memory = _Memory(
        {0x2008: b"\x44\x20\x00\x00", 0x2040: (0x1104).to_bytes(4, "little")}
    )
    result = _cfi_walk(row, regs={13: 0x2000}, sp=0x2000, read=memory)
    assert isinstance(result, tuple)
    regs, sp, pc = result
    assert (sp, pc) == (0x2044, 0x1104) and regs[13] == 0x2044


def test_cfa_expression_without_a_reader_reports_a_read_error():
    row = CfiRow(CfaRule(expression=b"\x7d\x08\x06"), {14: RegisterRule("same")})
    assert (
        _cfi_walk(row, regs={13: 0x2000}, sp=0x2000, read=lambda _a, _n: None)
        == "cfi-expression-read-error"
    )


@pytest.mark.parametrize(
    "stack_low,stack_high",
    [(0x2010, 0x2200), (0x1000, 0x2004)],
)
def test_cfa_expression_dereference_stays_inside_the_stack_span(stack_low, stack_high):
    row = CfiRow(CfaRule(expression=b"\x7d\x08\x06"), {14: RegisterRule("same")})
    assert (
        _cfi_walk(
            row,
            regs={13: 0x2000},
            sp=0x2000,
            read=_Memory({0x2008: b"\x44\x20\x00\x00"}),
            stack_low=stack_low,
            stack_high=stack_high,
        )
        == "cfi-expression-read-error"
    )


def test_cfa_expression_register_use_is_limited_by_the_table_width():
    row = CfiRow(CfaRule(expression=b"\x92\x63\x00"), {14: RegisterRule("same")})
    assert (
        _cfi_walk(row, regs={13: 0x2040, 99: 0x2040})
        == "cfi-expression-register-unsupported"
    )


def test_cfa_expression_retains_an_earlier_register_failure():
    row = CfiRow(CfaRule(expression=b"\x77\x00"), {14: RegisterRule("same")})
    restored = driver._RecoveredRegisters({13: 0x2040, 14: 0x1104})
    restored.unavailable[7] = "cfi-register-undefined"
    assert _cfi_walk(row, regs=restored) == "cfi-register-undefined"
    assert (
        _cfi_walk(row, regs=driver._RecoveredRegisters({13: 0x2040, 14: 0x1104}))
        == "cfi-expression-register-missing"
    )


def test_return_register_boundary_is_the_table_width():
    assert (
        _cfi_walk(CfiRow(CfaRule(13, 0), {16: RegisterRule("same")}), regs={13: 0x2040})
        == "cfi-register-unsupported"
    )
    ok = _cfi_walk(
        CfiRow(CfaRule(13, 0), {15: RegisterRule("same")}),
        regs={13: 0x2040, 14: 0x1104},
    )
    assert isinstance(ok, tuple) and ok[2] == 0x1104


def test_riscv_table_width_allows_registers_up_to_thirty_one():
    ok = _cfi_walk(
        CfiRow(CfaRule(2, 0), {1: RegisterRule("val_offset", 0x1104 - 0x2040)}),
        regs={2: 0x2040},
        ptr_size=4,
        return_register=1,
        sp_register=2,
    )
    assert isinstance(ok, tuple) and ok[2] == 0x1104
    assert (
        _cfi_walk(
            CfiRow(CfaRule(2, 0), {16: RegisterRule("same")}),
            regs={2: 0x2040, 1: 0x1104},
            return_register=1,
            sp_register=2,
        )
        != "cfi-register-unsupported"
    )
    assert (
        _cfi_walk(
            CfiRow(CfaRule(2, 0), {64: RegisterRule("same")}),
            regs={2: 0x2040, 1: 0x1104},
            return_register=1,
            sp_register=2,
        )
        == "cfi-register-unsupported"
    )


def test_return_register_zero_and_the_cfa_register_zero_are_valid_columns():
    row = CfiRow(
        CfaRule(0, 0),
        {0: RegisterRule("val_offset", 0x1104 - 0x2040)},
        return_register=0,
    )
    result = _cfi_walk(row, regs={0: 0x2040})
    assert isinstance(result, tuple)
    assert result[1:] == (0x2040, 0x1104)


def test_virtual_return_column_at_the_table_width_is_not_a_machine_register():
    row = CfiRow(
        CfaRule(13, 0),
        {16: RegisterRule("val_offset", 0x1104 - 0x2040)},
        return_register=16,
    )
    result = _cfi_walk(row, regs={13: 0x2040})
    assert isinstance(result, tuple)
    assert result[1:] == (0x2040, 0x1104) and 16 not in result[0]


def test_ignored_fp_register_does_not_hide_the_return_rule():
    row = CfiRow(
        CfaRule(13, 0),
        {
            64: RegisterRule("undefined"),
            14: RegisterRule("val_offset", 0x1104 - 0x2040),
        },
    )
    result = _cfi_walk(row, regs={13: 0x2040, 64: 0x80})
    assert isinstance(result, tuple)
    assert result[2] == 0x1104 and result[0][64] == 0x80


def test_register_rule_may_read_column_zero():
    row = CfiRow(CfaRule(13, 0), {14: RegisterRule("register", register=0)})
    result = _cfi_walk(row, regs={0: 0x1104, 13: 0x2040})
    assert isinstance(result, tuple) and result[2] == 0x1104


def test_undefined_non_return_register_that_is_absent_needs_no_value():
    row = CfiRow(CfaRule(13, 8), {7: RegisterRule("undefined")})
    result = _cfi_walk(row, regs={13: 0x2040, 14: 0x1104})
    assert isinstance(result, tuple)
    assert 7 not in result[0] and result[0].unavailable[7] == "cfi-register-undefined"


def test_recovered_return_and_stack_registers_clear_their_failure_reasons():
    restored = driver._RecoveredRegisters({13: 0x2040, 14: 0x1104})
    restored.unavailable[14] = "cfi-register-undefined"
    restored.unavailable[13] = "cfi-register-undefined"
    result = _cfi_walk(CfiRow(CfaRule(13, 0), {}), regs=restored)
    assert isinstance(result, tuple)
    assert 13 not in result[0].unavailable and 14 not in result[0].unavailable


def test_same_return_rule_keeps_the_incoming_return_value():
    row = CfiRow(CfaRule(13, 0), {14: RegisterRule("same")})
    result = _cfi_walk(row, regs={13: 0x2040, 14: 0x1104})
    assert isinstance(result, tuple) and result[2] == 0x1104


def test_missing_return_value_retains_an_earlier_failure_reason():
    restored = driver._RecoveredRegisters({13: 0x2040})
    restored.unavailable[14] = "cfi-register-undefined"
    assert (
        _cfi_walk(CfiRow(CfaRule(13, 0), {}), regs=restored) == "cfi-register-undefined"
    )


def test_cfi_return_rules_report_the_effective_return_column():
    rule = RegisterRule("val_offset", 0)
    cfa = CfaRule(13, 8)
    assert driver._cfi_return_rules(
        CfiRow(cfa, {14: rule}, return_register=14), 14
    ) == (cfa, 14, rule)
    assert driver._cfi_return_rules(CfiRow(cfa, {14: rule}), 14) == (cfa, 14, rule)
    assert driver._cfi_return_rules(CfiRow(cfa, {5: rule}, return_register=5), 14) == (
        cfa,
        5,
        rule,
    )
    assert driver._cfi_return_rules(CfiRow(cfa, {14: rule}), 5) == (cfa, 5, None)


def test_cfi_row_lookup_reports_row_errors_and_table_errors(monkeypatch):
    table = _cfi_metadata(_cfi_bytes()).cfi_tables[0]
    invalid = CfiTable((), address_size=4, endian="little", error="cfi-malformed-fde")
    assert driver._lookup_cfi_row((), 0x1004) == (None, [], False)
    assert driver._lookup_cfi_row((invalid,), 0x1004) == (
        None,
        ["cfi-malformed-fde"],
        False,
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: None)
    assert driver._lookup_cfi_row((table,), 0x1004) == (None, [], False)
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(CfaRule(13, 8), error="cfi-malformed-fde"),
    )
    assert driver._lookup_cfi_row((table, invalid), 0x1004) == (
        None,
        ["cfi-malformed-fde", "cfi-malformed-fde"],
        True,
    )
    healthy = CfiRow(CfaRule(13, 8))
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: healthy)
    assert driver._lookup_cfi_row((table,), 0x1004) == (healthy, [], False)


def test_metadata_availability_includes_an_exception_table():
    metadata = _epilogue_metadata()
    assert metadata.cfi_tables and metadata.available()
    table_only = replace(metadata, cfi_tables=())
    assert table_only.ehabi is not None and table_only.available()


# ---------------------------------------------------------------------------
# Exact result contracts
# ---------------------------------------------------------------------------


def _assert_unwind(
    result,
    frames,
    reason,
    *,
    complete=False,
    truncated=False,
    method="saved",
    source="saved",
    segments=(),
    transitions=(),
):
    assert result == UnwindResult(
        tuple(frames),
        reason,
        complete,
        truncated,
        source,
        method,
        tuple(segments),
        tuple(transitions),
    )


def _seed_frame(pc, segment=None):
    return UnwindFrame(0, pc, "seed", segment=segment)


@pytest.mark.parametrize(
    "pc,sp,reason",
    [
        (0, 0x2040, "seed-pc-invalid"),
        (0x1004, 0x1FFF, "seed-stack-underflow"),
        (0x1004, 0x2101, "seed-stack-overflow"),
        (0x1800, 0x2040, "seed-pc-outside-code"),
    ],
)
def test_invalid_seed_results_are_complete_and_explicit(pc, sp, reason):
    _assert_unwind(
        unwind_chain(
            SeedFrame(pc, sp, {}),
            _cfi_metadata(_cfi_bytes()),
            read=_Memory({}),
            stack_low=0x2000,
            stack_high=0x2100,
        ),
        (),
        reason,
    )


def test_segment_identity_failures_return_no_frames():
    seed = SeedFrame(0x1004, 0x2040, {13: 0x2040})
    _assert_unwind(
        unwind_chain(
            seed, None, read=_Memory({}), segments=(_IRQ, _IRQ), current_segment="x"
        ),
        (),
        "segment-duplicate",
    )
    _assert_unwind(
        unwind_chain(seed, None, read=_Memory({}), segments=(_IRQ,)),
        (),
        "segment-unknown",
    )
    _assert_unwind(
        unwind_chain(
            seed, None, read=_Memory({}), segments=(_IRQ,), current_segment="missing"
        ),
        (),
        "segment-unknown",
    )


def test_seed_root_result_is_complete_with_the_seed_method():
    _assert_unwind(
        unwind_chain(
            SeedFrame(0x1004, 0x2040, {}, root_pc=0x1004, root_reason="task-root"),
            _cfi_metadata(_cfi_bytes()),
            read=_Memory({}),
        ),
        (_seed_frame(0x1004),),
        "task-root",
        complete=True,
    )


def test_depth_exhaustion_before_the_first_step_is_truncation():
    _assert_unwind(
        unwind_chain(
            SeedFrame(0x1004, 0x2040, {}),
            _cfi_metadata(_cfi_bytes()),
            read=_Memory({}),
            max_depth=1,
        ),
        (_seed_frame(0x1004),),
        "max-depth",
        truncated=True,
    )


@pytest.mark.parametrize("missing", ["detector", "hook"])
def test_handler_entry_without_a_prover_reports_unproven(missing):
    overrides: dict[str, Any] = {"exception_detector": None}
    if missing == "hook":
        overrides = {"exception_hook": None}
    result = _exception_walk(lambda _context: _transition(), **overrides)
    _assert_unwind(
        result,
        (_seed_frame(0x1004, _IRQ.ident),),
        "exception-return-unproven",
        segments=(_IRQ, _TASK),
    )


@pytest.mark.parametrize(
    "seed",
    [
        _entry_seed(regs={13: 0x2040}),
        _entry_seed(regs={13: 0x2040, 14: 0x1104}),
    ],
)
def test_handler_entry_without_a_candidate_reports_unproven(seed):
    _assert_unwind(
        _exception_walk(lambda _context: _transition(), seed=seed),
        (_seed_frame(0x1004, _IRQ.ident),),
        "exception-return-unproven",
        segments=(_IRQ, _TASK),
    )


def test_handler_entry_transition_reason_is_a_partial_result():
    _assert_unwind(
        _exception_walk(lambda _context: "exception-return-illegal"),
        (_seed_frame(0x1004, _IRQ.ident),),
        "exception-return-illegal",
        segments=(_IRQ, _TASK),
    )


def test_handler_entry_loop_is_a_partial_result():
    _assert_unwind(
        _exception_walk(
            lambda _context: _transition(segment=_IRQ, pc=0x1004, sp=0x2040)
        ),
        (_seed_frame(0x1004, _IRQ.ident),),
        "loop",
        segments=(_IRQ, _TASK),
    )


def test_handler_entry_to_task_root_is_one_exact_transition():
    transition = _transition(pc=0x1104)
    _assert_unwind(
        _exception_walk(
            lambda _context: transition,
            seed=_entry_seed(root_pc=0x1104, root_reason="task-root"),
            max_depth=4,
        ),
        (
            _seed_frame(0x1004, _IRQ.ident),
            UnwindFrame(1, 0x1104, "exception", 0x1104, segment=_TASK.ident),
        ),
        "task-root",
        complete=True,
        method="exception",
        segments=(_IRQ, _TASK),
        transitions=(
            SegmentTransition(
                from_segment=_IRQ.ident,
                to_segment=_TASK.ident,
                method="exception",
                source="fixture",
                pc=0x1104,
                sp=0x2200,
                value=_EXCEPTION_RETURN,
            ),
        ),
    )


def test_seed_pc_is_available_as_the_pc_register():
    metadata = _cfi_metadata(_cfi_bytes())
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(
            CfiTable,
            "row_for",
            lambda _self, _pc: CfiRow(
                CfaRule(13, 8), {14: RegisterRule("register", register=15)}
            ),
        )
        result = unwind_chain(
            SeedFrame(0x1004, 0x2040, {13: 0x2040}),
            metadata,
            read=_Memory({}),
            stack_low=0x2000,
            stack_high=0x2200,
            allow_frame_pointer=False,
            max_depth=2,
        )
    finally:
        monkeypatch.undo()
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1004]
    assert result.stop_reason == "max-depth"


def test_transition_restores_the_pc_register_for_the_next_step(monkeypatch):
    rows = {
        0x1104: CfiRow(CfaRule(13, 8), {14: RegisterRule("register", register=15)}),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        _entry_seed(root_pc=None),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        max_depth=3,
        segments=(_IRQ, _TASK),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=lambda _context: _transition(pc=0x1104),
        allow_frame_pointer=False,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "exception"),
        (0x1104, "cfi"),
    ]
    assert result.frames[-1].address_in_block == 0x1103


def test_ordinary_step_restores_the_pc_register_for_the_next_step(monkeypatch):
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 8), {14: RegisterRule("val_offset", 0x1104 - 0x2048)}
        ),
        0x1103: CfiRow(CfaRule(13, 8), {14: RegisterRule("register", register=15)}),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=3,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1104, 0x1104]
    assert result.stop_reason == "max-depth" and result.truncated


def test_seed_pc_one_and_the_stack_limit_are_valid():
    from core.backtrace.unwind import UnwindMetadata
    from core.elf import EM_RISCV, ElfImage
    from tests.unit.core.test_unwind import _elf

    image = ElfImage.from_bytes(
        _elf(
            is_64=False,
            endian="little",
            machine=EM_RISCV,
            sections=[(".text", 0, b"\x00" * 0x100, 1, 0x4)],
        )
    )
    assert image is not None
    metadata = UnwindMetadata.from_elf(image)
    assert metadata.arch == "riscv"
    _assert_unwind(
        unwind_chain(
            SeedFrame(1, 0x2100, {}),
            metadata,
            read=_Memory({}),
            stack_low=0x2000,
            stack_high=0x2100,
            allow_frame_pointer=False,
        ),
        (UnwindFrame(0, 1, "seed"),),
        "no-unwind-info",
    )


def test_segment_bounds_replace_the_explicit_stack_bounds():
    low = StackSegment("low", "low", 0x2200, 0x2300, "fixture", "main", "exception")
    _assert_unwind(
        unwind_chain(
            SeedFrame(0x1004, 0x2040, {13: 0x2040}),
            None,
            read=_Memory({}),
            stack_low=0x2000,
            stack_high=0x2200,
            segments=(low,),
            current_segment=low.ident,
        ),
        (),
        "seed-stack-underflow",
        segments=(low,),
    )


# ---------------------------------------------------------------------------
# Frame-pointer record bounds and retained failures
# ---------------------------------------------------------------------------


def test_frame_pointer_reason_retains_an_earlier_register_failure():
    restored = driver._RecoveredRegisters({13: 0x2000})
    restored.unavailable[7] = "cfi-register-undefined"
    assert _frame_pointer("arm", restored, 0x2000) == "cfi-register-undefined"


def test_zero_frame_pointer_is_misaligned_not_a_memory_error():
    assert _frame_pointer("arm", {7: 0}, 0x2000) == "fp-misaligned"


def test_frame_pointer_record_may_end_exactly_at_the_stack_limit():
    assert (
        _frame_pointer("arm", {7: 0x2038}, 0x2000, stack_high=0x2040)
        == "fp-memory-error"
    )


def test_riscv_frame_pointer_reads_must_stay_inside_the_stack_low_bound():
    memory = _Memory(
        {0x2000: (0x1104).to_bytes(4, "little"), 0x1FFC: (0x2100).to_bytes(4, "little")}
    )
    assert (
        _frame_pointer("riscv", {7: 0x2004}, 0x2000, read=memory, stack_low=0x2000)
        == "fp-memory-error"
    )
    assert isinstance(_frame_pointer("riscv", {7: 0x2004}, 0x2000, read=memory), tuple)


def test_frame_pointer_recovery_clears_stale_failure_reasons():
    restored = driver._RecoveredRegisters({7: 0x2040, 13: 0x2000})
    restored.unavailable[7] = "cfi-register-undefined"
    restored.unavailable[13] = "cfi-register-undefined"
    result = _frame_pointer(
        "arm",
        restored,
        0x2000,
        read=_Memory(
            {0x2040: (0x2080).to_bytes(4, "little") + (0x1104).to_bytes(4, "little")}
        ),
    )
    assert isinstance(result, tuple)
    assert 7 not in result[0].unavailable and 13 not in result[0].unavailable


@pytest.mark.parametrize(
    "rule,low,high,expected",
    [
        (RegisterRule("offset", -0x1000), 0x2000, 0x2200, "cfi-memory-error"),
        (RegisterRule("offset", 0x1000), 0x2000, 0x2200, "cfi-memory-error"),
        (RegisterRule("offset", -0x1000), None, None, "readable"),
        (RegisterRule("offset", 0x1000), None, None, "readable"),
    ],
)
def test_cfi_offset_reads_are_bounded_by_the_current_segment(rule, low, high, expected):
    memory = _Memory(
        {
            0x1040: (0x1104).to_bytes(4, "little"),
            0x3040: (0x1104).to_bytes(4, "little"),
        }
    )
    result = _cfi_walk(
        CfiRow(CfaRule(13, 0), {14: rule}),
        regs={13: 0x2040},
        read=memory,
        stack_low=low,
        stack_high=high,
    )
    if expected == "readable":
        assert isinstance(result, tuple) and result[1:] == (0x2040, 0x1104)
    else:
        assert result == expected


def test_cfi_expression_rule_honours_the_table_width():
    row = CfiRow(
        CfaRule(13, 0), {14: RegisterRule("expression", expression=b"\x92\x63\x00")}
    )
    result = _cfi_walk(row, regs={13: 0x2040, 99: 0x1104})
    assert result == "cfi-expression-register-unsupported"


def test_cfi_return_column_at_the_table_width_but_without_a_rule_is_unsupported():
    assert (
        _cfi_walk(
            CfiRow(CfaRule(13, 0), {}, return_register=16),
            regs={13: 0x2040, 16: 0x1104},
        )
        == "cfi-return-register-unsupported"
    )


def test_cfi_register_column_zero_is_supported():
    row = CfiRow(CfaRule(13, 0), {0: RegisterRule("same"), 14: RegisterRule("same")})
    result = _cfi_walk(row, regs={0: 0x11, 13: 0x2040, 14: 0x1104})
    assert isinstance(result, tuple) and result[2] == 0x1104


def test_expression_rule_purpose_selects_location_or_value():
    calls: list[str] = []
    real = driver.evaluate_cfi_expression

    def evaluate(expression, **kwargs):
        calls.append(kwargs["purpose"])
        return real(expression, **kwargs)

    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(driver, "evaluate_cfi_expression", evaluate)
        value = driver._rule_value(
            RegisterRule("val_expression", expression=b"\x31"),
            cfa=0x2000,
            regs={},
            read=_Memory({}),
            ptr_size=4,
            endian="little",
            stack_low=None,
            stack_high=None,
        )
        address = driver._rule_value(
            RegisterRule("expression", expression=b"\x77\x08"),
            cfa=0x2000,
            regs={7: 0x2040},
            read=_Memory({0x2048: (0x1104).to_bytes(4, "little")}),
            ptr_size=4,
            endian="little",
            stack_low=None,
            stack_high=None,
        )
        cfa = _cfi_walk(
            CfiRow(CfaRule(expression=b"\x7d\x00"), {14: RegisterRule("same")}),
            regs={13: 0x2040, 14: 0x1104},
        )
    finally:
        monkeypatch.undo()
    assert value == (1, None) and address == (0x1104, None)
    assert isinstance(cfa, tuple) and cfa[1] == 0x2040
    assert calls == ["value", "address", "cfa"]


# ---------------------------------------------------------------------------
# Unwind tables and metadata construction
# ---------------------------------------------------------------------------


def _exidx_image(entries: bytes, text_end: int = 0x1100):
    from core.elf import EM_ARM, ElfImage
    from tests.unit.core.oracle_support import (
        SHF_ALLOC,
        SHF_EXECINSTR,
        SHT_ARM_EXIDX,
        SHT_ATTRIBUTES,
        SectionSpec,
        SymbolSpec,
        attributes_blob,
        build_elf,
    )

    image = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=EM_ARM,
            sections=(
                SectionSpec(
                    ".text",
                    0x1000,
                    b"\x00\x20" * ((text_end - 0x1000) // 2),
                    flags=SHF_ALLOC | SHF_EXECINSTR,
                ),
                SectionSpec(".ARM.exidx", 0x2000, entries, SHT_ARM_EXIDX),
                SectionSpec(
                    ".ARM.attributes",
                    0,
                    attributes_blob(b"aeabi", ((6, 10), (7, "M"))),
                    SHT_ATTRIBUTES,
                ),
            ),
            symbols=(SymbolSpec("fn", 0x1000, 0x10, 2, thumb=True),),
        )
    )
    assert image is not None
    return image


def test_exception_table_targets_outside_the_text_are_rejected():
    from core.backtrace.unwind import UnwindMetadata

    prel = (0x1200 - 0x2000) & 0x7FFFFFFF
    entries = struct.pack("<II", prel, 0x8000A0B0)
    metadata = UnwindMetadata.from_elf(_exidx_image(entries, text_end=0x1100))
    assert metadata.ehabi is not None
    assert metadata.ehabi.entry_for(0x1204) is None


# ---------------------------------------------------------------------------
# Pre-prologue EHABI spans
# ---------------------------------------------------------------------------


def _arm_span_image(blob, anchors):
    from core.elf import EM_ARM, ElfImage
    from tests.unit.core.oracle_support import (
        SHF_ALLOC,
        SHF_EXECINSTR,
        SectionSpec,
        build_elf,
    )

    image = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=EM_ARM,
            sections=(
                SectionSpec(".text", 0x1000, blob, flags=SHF_ALLOC | SHF_EXECINSTR),
            ),
        )
    )
    assert image is not None
    return replace(image, anchors=anchors)


@pytest.mark.parametrize(
    "span,blob,thumb,anchors,expected",
    [
        (1, b"\x00\x20" * 16, True, (("fn", 0x1000),), False),
        (24, b"\x00\x00\xa0\xe1" * 8, False, (("fn", 0x1000),), True),
        (28, b"\x00\x00\xa0\xe1" * 8, False, (("fn", 0x1000),), False),
        (8, b"\x00\x00\xa0\xe1" * 8, False, (("$d.0", 0x1000),), False),
        (8, b"\x00\x00\xa0\xe1" * 8, False, (("$t.0", 0x1004),), False),
        (8, b"\x00\x20" * 16, True, (("$a.0", 0x1004),), False),
    ],
)
def test_pre_prologue_span_budget_and_isa_anchors(span, blob, thumb, anchors, expected):
    symbol = CodeSymbol("fn", 0x1000, 0x40, thumb)
    assert (
        driver._is_arm_ehabi_pre_prologue(
            _arm_span_image(blob, anchors), symbol, 0x1000 + span
        )
        is expected
    )


@pytest.mark.parametrize(
    "instruction,expected",
    [
        (ThumbInstruction(0x1000, 2, "cmp", {"cond": "unconditional", "rn": 0}), True),
        (ThumbInstruction(0x1000, 2, "ldr_imm", {"rt": 4}), True),
        (ThumbInstruction(0x1000, 2, "ldr_imm", {"rt": 13}), False),
        (ThumbInstruction(0x1000, 2, "ldr_imm", {"rd": 4, "rt": 13}), True),
    ],
)
def test_pre_prologue_scalar_accepts_rt_only_loads(instruction, expected):
    assert driver._is_pre_prologue_scalar(instruction) is expected


# ---------------------------------------------------------------------------
# EHABI reasons and exception budgets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("entry_error", ["eh-memory-error", "eh-stack-overflow"])
def test_unexecuted_prologue_errors_report_the_prologue_reason(
    monkeypatch, entry_error
):
    from core.backtrace.unwind import UnwindMetadata
    from core.elf import ElfImage
    from tests.unit.core.test_cpus import _attributes
    from tests.unit.core.test_unwind import _elf

    image = ElfImage.from_bytes(
        _elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=[
                (".text", 0x1000, b"\x00\x20" + bytes(0x200), 1, 6),
                (
                    ".ARM.attributes",
                    0,
                    _attributes(b"aeabi", [(6, 10), (7, ord("M"))]),
                    0x70000003,
                    0,
                ),
            ],
        )
    )
    assert image is not None
    image = replace(image, symbols=(CodeSymbol("fn", 0x1000, 0x100, True),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000A0B0),), lambda _a, _n: None, 0x1100
    )
    metadata = replace(UnwindMetadata.from_elf(image), ehabi=table)
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: entry_error)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2100,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "ehabi-prologue-unexecuted"


def test_ehabi_without_a_covering_function_is_not_a_stop_reason():
    metadata = _epilogue_metadata()
    metadata = replace(metadata, cfi_tables=())
    result = unwind_chain(
        SeedFrame(0x1204, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "no-unwind-info"


def _chain_transition_hook(*, bytes_read=0):
    counter = {"n": 0}

    def hook(_context):
        counter["n"] += 1
        target = StackSegment(
            ident=f"exception:{counter['n'] + 1}",
            owner=f"exception:{counter['n'] + 1}",
            low=0x2400,
            high=0x9000,
            source="fixture",
            stack="main",
            kind="exception",
        )
        return ExceptionTransitionResult(
            segment=target,
            pc=0x1104,
            sp=0x2400 + counter["n"] * 8,
            registers={13: 0x2400 + counter["n"] * 8, 14: _EXCEPTION_RETURN},
            method="exception",
            source="fixture",
            value=_EXCEPTION_RETURN,
            bytes_read=bytes_read,
        )

    return hook


def _chain_walk(monkeypatch, **overrides):
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: CfiRow(CfaRule(13, 0)))
    monkeypatch.setattr(
        driver,
        "_unwind_cfi",
        lambda *_args, **kwargs: (
            driver._RecoveredRegisters({13: kwargs["sp"]}),
            kwargs["sp"],
            _EXCEPTION_RETURN,
        ),
    )
    options: dict[str, Any] = {
        "read": _Memory({}),
        "max_depth": 8,
        "segments": (_IRQ,),
        "current_segment": _IRQ.ident,
        "exception_detector": lambda value: value == _EXCEPTION_RETURN,
        "exception_hook": _chain_transition_hook(),
        "allow_frame_pointer": False,
    }
    options.update(overrides)
    return unwind_chain(
        SeedFrame(
            0x1004, 0x2040, {13: 0x2040, 14: _EXCEPTION_RETURN}, at_exception_entry=True
        ),
        _cfi_metadata(_cfi_bytes(start=0x1200)),
        **options,
    )


@pytest.mark.parametrize(
    "limit,expected_transitions",
    [(1, 1), (2, 2), (3, 3)],
)
def test_exception_depth_counts_every_crossed_frame(
    monkeypatch, limit, expected_transitions
):
    result = _chain_walk(monkeypatch, max_exception_depth=limit)
    assert len(result.transitions) == expected_transitions
    assert result.stop_reason == "exception-depth-exceeded"


@pytest.mark.parametrize("limit", [-1, 0])
def test_negative_exception_depth_is_closed(monkeypatch, limit):
    result = _chain_walk(monkeypatch, max_exception_depth=limit)
    assert result.transitions == ()
    assert result.stop_reason == "exception-depth-exceeded"


@pytest.mark.parametrize("limit", [-1, 0])
def test_negative_exception_bytes_are_closed(monkeypatch, limit):
    result = _chain_walk(
        monkeypatch,
        exception_hook=_chain_transition_hook(bytes_read=1),
        max_exception_bytes=limit,
    )
    assert result.transitions == ()
    assert result.stop_reason == "exception-read-budget-exceeded"


def test_exception_bytes_accumulate_across_frames(monkeypatch):
    result = _chain_walk(
        monkeypatch,
        exception_hook=_chain_transition_hook(bytes_read=16),
        max_exception_bytes=40,
    )
    assert len(result.transitions) == 2
    assert result.stop_reason == "exception-read-budget-exceeded"


def test_exception_target_may_end_exactly_at_the_segment_limit():
    result = _exception_walk(
        lambda _context: _transition(segment=_TASK, pc=0x1104, sp=_TASK.high)
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "exception"),
    ]
    assert result.stop_reason == "max-depth"


def test_exception_target_pc_zero_is_rejected_even_in_code():
    result = _exception_walk(
        lambda _context: _transition(pc=0), is_code=lambda _address: True
    )
    assert result.stop_reason == "exception-frame-pc-outside-code"


def test_exception_target_pc_one_is_not_a_stop_reason():
    result = _exception_walk(
        lambda _context: _transition(pc=1), is_code=lambda _address: True
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 1]
    assert result.stop_reason == "max-depth"


def test_transition_without_a_segment_cannot_cross():
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(
            CfiTable,
            "row_for",
            lambda _self, _pc: CfiRow(
                CfaRule(13, 0),
                {14: RegisterRule("val_offset", _EXCEPTION_RETURN - 0x2040)},
            ),
        )
        result = unwind_chain(
            SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
            _cfi_metadata(_cfi_bytes()),
            read=_Memory({}),
            exception_detector=lambda value: value == _EXCEPTION_RETURN,
            exception_hook=_chain_transition_hook(),
            allow_frame_pointer=False,
        )
    finally:
        monkeypatch.undo()
    assert result.stop_reason == "return-address-outside-code"


def test_transition_without_a_detector_cannot_cross(monkeypatch):
    result = _chain_walk(monkeypatch, exception_detector=None)
    assert result.transitions == ()
    assert result.frames[0].method == "seed"


def test_leaf_registers_are_marked_unavailable_for_the_next_step(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(14, (4,), ("instruction leaf fixture",)),
    )
    rows = {0x1103: CfiRow(CfaRule(4, 0))}
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        _cfi_metadata(_cfi_bytes(start=0x1200)),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1104]
    assert result.stop_reason == "leaf-register-unavailable"


def test_leaf_reason_retains_an_earlier_failure(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(7, (), ("instruction leaf fixture",)),
    )
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 8),
            {
                7: RegisterRule("undefined"),
                14: RegisterRule("val_offset", 0x1104 - 0x2048),
            },
        ),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {7: 0x2080, 13: 0x2040}),
        _cfi_metadata(_cfi_bytes(start=0x1200)),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "cfi-register-undefined"


# ---------------------------------------------------------------------------
# Driver context plumbing and exact intermediate evidence
# ---------------------------------------------------------------------------


def test_frame_pointer_default_reason_is_the_documented_one():
    assert _frame_pointer("arm", {13: 0x2000}, 0x2000) == "fp-register-missing"
    restored = driver._RecoveredRegisters({13: 0x2000})
    restored.unavailable[7] = "fp-register-missing"
    assert _frame_pointer("arm", restored, 0x2000) == "fp-register-missing"


def test_riscv_return_slot_read_must_stay_inside_the_stack_low_bound():
    memory = _Memory(
        {0x2000: (0x1104).to_bytes(8, "little"), 0x1FF8: (0x2100).to_bytes(8, "little")}
    )
    assert (
        _frame_pointer(
            "riscv", {7: 0x2008}, 0x2000, read=memory, ptr_size=8, stack_low=0x2004
        )
        == "fp-memory-error"
    )


@pytest.mark.parametrize(
    "expression,low,high,expected",
    [
        (b"\x77\x08", 0x2000, 0x2044, (None, "cfi-memory-error")),
        (b"\x77\x08", 0x2050, 0x2200, (None, "cfi-memory-error")),
    ],
)
def test_expression_save_address_is_bounded_by_the_stack_span(
    expression, low, high, expected
):
    assert (
        driver._rule_value(
            RegisterRule("expression", expression=expression),
            cfa=0x2040,
            regs={7: 0x2040},
            read=_Memory({0x2048: (0x1104).to_bytes(4, "little")}),
            ptr_size=4,
            endian="little",
            stack_low=low,
            stack_high=high,
        )
        == expected
    )
    assert driver._rule_value(
        RegisterRule("expression", expression=expression),
        cfa=0x2040,
        regs={7: 0x2040},
        read=_Memory({0x2048: (0x1104).to_bytes(4, "little")}),
        ptr_size=4,
        endian="little",
        stack_low=None,
        stack_high=None,
    ) == (0x1104, None)


def test_ignored_fp_register_stays_out_of_the_return_column():
    row = CfiRow(
        CfaRule(13, 0),
        {
            64: RegisterRule("undefined"),
            14: RegisterRule("val_offset", 0x1104 - 0x2040),
        },
    )
    result = _cfi_walk(row, regs={13: 0x2040, 64: 0x80})
    assert isinstance(result, tuple) and result[2] == 0x1104


def test_empty_attempt_list_reports_no_unwind_info():
    _assert_unwind(
        unwind_chain(
            SeedFrame(0x1004, 0x2040, {13: 0x2040}),
            None,
            read=_Memory({}),
            stack_low=0x2000,
            stack_high=0x2200,
            allow_frame_pointer=False,
        ),
        (_seed_frame(0x1004),),
        "no-unwind-info",
    )


def test_cfi_reason_prefix_selects_the_specific_cfi_failure(monkeypatch):
    metadata = _cfi_metadata(_cfi_bytes(start=0x1200))
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(CfaRule(12, 0)),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "cfi-cfa-register-missing"


def test_ehabi_no_matching_function_is_excluded_from_fatal_reasons():
    metadata = _epilogue_metadata()
    metadata = replace(metadata, elf=replace(metadata.elf, symbols=()), cfi_tables=())
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "no-unwind-info"


def test_matching_ehabi_frame_prevents_a_leaf_guess(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    metadata = _epilogue_metadata()
    metadata = replace(metadata, cfi_tables=())
    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(14, (), ("instruction leaf fixture",)),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}, root_pc=0x1104),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "ehabi"),
    ]
    assert result.complete


def test_leaf_proof_requires_the_unexecuted_prologue_spans_without_a_row(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    metadata = _epilogue_metadata()
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: "eh-memory-error")
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(CfaRule(13, 0), {14: RegisterRule("undefined")}),
    )
    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(14, (), ("instruction leaf fixture",)),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "cfi-return-address-undefined"


def test_leaf_proof_needs_metadata_coverage_to_be_absent(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    metadata = _epilogue_metadata()
    metadata = replace(metadata, cfi_tables=())
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: "ehabi-cantunwind")
    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(14, (), ("instruction leaf fixture",)),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [frame.pc for frame in result.frames] == [0x1004]
    assert result.stop_reason == "ehabi-cantunwind"


def test_non_stale_cfi_error_does_not_open_the_epilogue(monkeypatch):
    metadata = _epilogue_metadata()
    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: CfiRow(CfaRule(12, 0)))
    monkeypatch.setattr(
        driver, "unwind_arm_epilogue", lambda *_a, **_kw: _epilogue_proof()
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "ehabi"),
    ]
    assert result.stop_reason == "max-depth"


def test_ordinary_transition_records_exact_frame_and_transition_evidence(monkeypatch):
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 0),
            {14: RegisterRule("val_offset", _EXCEPTION_RETURN - 0x2040)},
        )
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    transition = _transition(
        pc=0x1104, sp=0x2200, exact_pc=False, evidence="exception fixture"
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        segments=(_IRQ, _TASK),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=lambda _context: transition,
        allow_frame_pointer=False,
        max_depth=2,
    )
    _assert_unwind(
        result,
        (
            _seed_frame(0x1004, _IRQ.ident),
            UnwindFrame(1, 0x1104, "exception", 0x1104, segment=_TASK.ident),
        ),
        "max-depth",
        truncated=True,
        method="exception",
        segments=(_IRQ, _TASK),
        transitions=(
            SegmentTransition(
                from_segment=_IRQ.ident,
                to_segment=_TASK.ident,
                method="exception",
                source="fixture",
                pc=0x1104,
                sp=0x2200,
                value=_EXCEPTION_RETURN,
                exact_pc=False,
                evidence="exception fixture",
            ),
        ),
    )


# ---------------------------------------------------------------------------
# Whole-section epilogue gating and exact context hand-off
# ---------------------------------------------------------------------------


def _exidx_epilogue_metadata(entries: bytes):
    from core.backtrace.unwind import UnwindMetadata

    image = _exidx_image(entries, text_end=0x1200)
    metadata = UnwindMetadata.from_elf(image)
    return replace(
        metadata,
        elf=replace(
            metadata.elf, symbols=(CodeSymbol("teardown", 0x1000, 0x100, True),)
        ),
    )


_VALID_EXIDX = struct.pack("<II", (0x1000 - 0x2000) & 0x7FFFFFFF, 0x8000A0B0)


@pytest.mark.parametrize("entries", [_VALID_EXIDX, _VALID_EXIDX + bytes(4)])
def test_epilogue_gating_follows_the_whole_exidx_section(monkeypatch, entries):
    metadata = _exidx_epilogue_metadata(entries)
    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: None)
    monkeypatch.setattr(
        driver,
        "unwind_arm_epilogue",
        lambda *_a, **_kw: _epilogue_proof(pc=0x1108, sp=0x2050),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    expected = "epilogue" if len(entries) % 8 == 0 else "ehabi"
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1108 if expected == "epilogue" else 0x1104, expected),
    ]


def test_epilogue_prover_receives_the_current_frame_context(monkeypatch):
    metadata = _exidx_epilogue_metadata(_VALID_EXIDX)
    memory = _Memory({})
    proof = _epilogue_proof(pc=0x1108, sp=0x2050)

    def strict(_elf, _pc, *, sp, regs, read, stack_low, stack_high, endian):
        if (
            read is not memory
            or stack_low != 0x2000
            or stack_high != 0x2200
            or endian != "little"
            or sp != 0x2040
            or regs[13] != 0x2040
        ):
            return None
        return proof

    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: None)
    monkeypatch.setattr(driver, "unwind_arm_epilogue", strict)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1108, "epilogue"),
    ]


def test_ehabi_program_receives_the_current_frame_context(monkeypatch):
    metadata = _epilogue_metadata()
    metadata = replace(metadata, cfi_tables=())
    memory = _Memory({})

    def strict(_entry, *, table, sp, regs, read, stack_low, stack_high, endian):
        if (
            table.text_end != 0x1100
            or regs[13] != 0x2040
            or read is not memory
            or stack_low != 0x2000
            or stack_high != 0x2200
            or endian != "little"
            or sp != 0x2040
        ):
            return "eh-context-mismatch"
        return {13: 0x2040}, 0x2040, 0x1104

    monkeypatch.setattr(driver, "unwind_ehabi", strict)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}, root_pc=0x1104),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "ehabi"),
    ]
    assert result.complete


def test_cfi_step_receives_the_current_frame_context(monkeypatch):
    metadata = _cfi_metadata(_cfi_bytes(instructions=b"\x0e\x08"))
    memory = _Memory({})
    real = driver._unwind_cfi

    def strict(row, **kwargs):
        if (
            kwargs["read"] is not memory
            or kwargs["endian"] != "little"
            or kwargs["ptr_size"] != 4
            or kwargs["return_register"] != 14
            or kwargs["sp_register"] != 13
            or kwargs["stack_low"] != 0x2000
            or kwargs["stack_high"] != 0x2200
        ):
            return "cfi-context-mismatch"
        return real(row, **kwargs)

    monkeypatch.setattr(driver, "_unwind_cfi", strict)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}, root_pc=0x1104),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "cfi"),
    ]
    assert result.complete


def test_frame_pointer_fallback_receives_the_current_frame_context(monkeypatch):
    memory = _Memory(
        {0x2040: (0x2080).to_bytes(4, "little") + (0x1104).to_bytes(4, "little")}
    )
    real = driver._unwind_frame_pointer

    def strict(**kwargs):
        if (
            kwargs["read"] is not memory
            or kwargs["stack_low"] != 0x2000
            or kwargs["stack_high"] != 0x2200
        ):
            return "fp-context-mismatch"
        return real(**kwargs)

    monkeypatch.setattr(driver, "_unwind_frame_pointer", strict)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2040, 13: 0x2000}, root_pc=0x1104),
        _cfi_metadata(_cfi_bytes(start=0x1200)),
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "frame-pointer"),
    ]
    assert result.complete


def test_epilogue_only_runs_for_a_matching_segment_step(monkeypatch):
    metadata = _epilogue_metadata()
    obtained = _epilogue_proof(pc=0x1108, sp=0x2050)
    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: None)
    monkeypatch.setattr(driver, "unwind_arm_epilogue", lambda *_a, **_kw: obtained)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [
        (frame.pc, frame.method, frame.address_in_block) for frame in result.frames
    ] == [
        (0x1004, "seed", 0x1004),
        (0x1108, "epilogue", 0x1107),
    ]


# ---------------------------------------------------------------------------
# Default depth, byte order and repeated transitions
# ---------------------------------------------------------------------------


def test_default_depth_walks_until_the_frame_cap(monkeypatch):
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: CfiRow(CfaRule(13, 0)))
    monkeypatch.setattr(
        driver,
        "_unwind_cfi",
        lambda *_args, **kwargs: (
            driver._RecoveredRegisters({13: kwargs["sp"]}),
            kwargs["sp"],
            _EXCEPTION_RETURN,
        ),
    )
    result = unwind_chain(
        SeedFrame(
            0x1004, 0x2040, {13: 0x2040, 14: _EXCEPTION_RETURN}, at_exception_entry=True
        ),
        _cfi_metadata(_cfi_bytes(start=0x1200)),
        read=_Memory({}),
        max_exception_depth=64,
        segments=(_IRQ,),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=_chain_transition_hook(),
        allow_frame_pointer=False,
    )
    assert len(result.frames) == 32
    assert result.stop_reason == "max-depth" and result.truncated


def test_big_endian_metadata_controls_frame_pointer_byte_order():
    from core.backtrace.unwind import UnwindMetadata
    from core.elf import EM_ARM, ElfImage
    from tests.unit.core.test_unwind import _elf

    image = ElfImage.from_bytes(
        _elf(
            is_64=False,
            endian="big",
            machine=EM_ARM,
            sections=[(".text", 0x1000, b"\x00" * 0x400, 1, 0x4)],
        )
    )
    assert image is not None
    metadata = UnwindMetadata.from_elf(image)
    assert metadata.elf.endian == "big"
    memory = _Memory(
        {0x2000: (0x2040).to_bytes(4, "big") + (0x1104).to_bytes(4, "big")}
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2000, {7: 0x2000, 13: 0x2000}, root_pc=0x1104),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "frame-pointer"),
    ]
    assert result.complete


def test_repeated_identical_transitions_are_a_loop(monkeypatch):
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: CfiRow(CfaRule(13, 0)))
    monkeypatch.setattr(
        driver,
        "_unwind_cfi",
        lambda *_args, **kwargs: (
            driver._RecoveredRegisters({13: kwargs["sp"]}),
            kwargs["sp"],
            _EXCEPTION_RETURN,
        ),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: _EXCEPTION_RETURN}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        max_depth=4,
        segments=(_IRQ, _TASK),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=lambda _context: _transition(pc=0x1104, sp=0x2200),
        allow_frame_pointer=False,
    )
    assert len(result.transitions) == 1
    assert result.stop_reason == "loop"


def test_ordinary_step_reads_are_bounded_by_the_current_segment_low(monkeypatch):
    metadata = _cfi_metadata(_cfi_bytes())
    memory = _Memory({0x1040: (0x1104).to_bytes(4, "little")})
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(
            CfaRule(13, 0), {14: RegisterRule("offset", -0x1000)}
        ),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=memory,
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "cfi-memory-error"


def test_ordinary_step_cfa_is_bounded_by_the_current_segment_high(monkeypatch):
    metadata = _cfi_metadata(_cfi_bytes())
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(
            CfaRule(13, 0x100), {14: RegisterRule("val_offset", 0)}
        ),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        segments=(_IRQ,),
        current_segment=_IRQ.ident,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "cfi-stack-overflow"


def test_ordinary_step_pc_register_is_restored_without_a_stale_return_value(
    monkeypatch,
):
    rows = {
        0x1004: CfiRow(
            CfaRule(13, 8),
            {
                14: RegisterRule("undefined"),
                5: RegisterRule("val_offset", 0x1104 - 0x2048),
            },
            return_register=5,
        ),
        0x1103: CfiRow(CfaRule(13, 8), {14: RegisterRule("register", register=15)}),
    }
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=3,
    )
    assert [frame.pc for frame in result.frames] == [0x1004, 0x1104, 0x1104]
    assert result.stop_reason == "max-depth"


def test_transition_pc_register_is_restored_without_a_stale_return_value(monkeypatch):
    rows = {0x1104: CfiRow(CfaRule(13, 8), {14: RegisterRule("register", register=15)})}
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, pc: rows.get(pc))
    result = unwind_chain(
        SeedFrame(
            0x1004,
            0x2040,
            {13: 0x2040, 14: _EXCEPTION_RETURN},
            at_exception_entry=True,
        ),
        _cfi_metadata(_cfi_bytes()),
        read=_Memory({}),
        max_depth=3,
        segments=(_IRQ, _TASK),
        current_segment=_IRQ.ident,
        exception_detector=lambda value: value == _EXCEPTION_RETURN,
        exception_hook=lambda _context: _transition(
            pc=0x1104, sp=0x2200, registers={13: 0x2200}
        ),
        allow_frame_pointer=False,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "exception"),
        (0x1104, "cfi"),
    ]
    assert result.stop_reason == "max-depth"


# ---------------------------------------------------------------------------
# Epilogue arbitration between equal callers
# ---------------------------------------------------------------------------


def test_cfi_agreement_overrides_a_matching_ehabi_caller(monkeypatch):
    proof = _epilogue_proof(pc=0x1108, sp=0x2040)
    row = CfiRow(CfaRule(13, 0), {14: RegisterRule("val_offset", proof.pc - proof.sp)})
    result = _epilogue_walk(
        monkeypatch,
        rows={0x1004: row},
        ehabi_outcome=({13: 0x2040}, 0x2040, 0x1108),
        proof=proof,
        root_pc=proof.pc,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1108, "cfi"),
    ]
    assert result.complete


def test_non_async_cfi_caller_yields_to_the_epilogue(monkeypatch):
    proof = _epilogue_proof(pc=0x1108, sp=0x2050, return_pc=0x1110)
    row = CfiRow(CfaRule(13, 8), {14: RegisterRule("val_offset", 0x1104 - 0x2048)})
    result = _epilogue_walk(
        monkeypatch,
        rows={0x1004: row, 0x1110: row},
        ehabi_outcome=({13: 0x2040}, 0x2040, 0x1104),
        proof=proof,
        root_pc=proof.pc,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1108, "epilogue"),
    ]
    assert result.complete


def test_async_caller_comparison_uses_the_effective_return_column(monkeypatch):
    proof = _epilogue_proof(pc=0x1108, sp=0x2050, return_pc=0x1110)
    body = CfiRow(CfaRule(13, 8), {14: RegisterRule("same")})
    return_row = CfiRow(CfaRule(13, 8), {14: RegisterRule("undefined")})
    result = _epilogue_walk(
        monkeypatch,
        rows={0x1004: body, 0x1110: return_row},
        ehabi_outcome=({13: 0x2040, 14: 0x1104}, 0x2040, 0x1104),
        proof=proof,
        root_pc=0x1104,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "cfi"),
    ]
    assert result.complete


def test_ignored_fp_register_does_not_stop_later_register_rules():
    row = CfiRow(
        CfaRule(13, 8),
        {
            7: RegisterRule("undefined"),
            14: RegisterRule("val_offset", 0x1104 - 0x2048),
        },
    )
    result = _cfi_walk(row, regs={13: 0x2040})
    assert isinstance(result, tuple)
    assert result[2] == 0x1104 and 7 not in result[0]


def test_handler_entry_requires_depth_for_a_transition():
    _assert_unwind(
        _exception_walk(lambda _context: _transition(), max_depth=1),
        (_seed_frame(0x1004, _IRQ.ident),),
        "max-depth",
        truncated=True,
        segments=(_IRQ, _TASK),
    )


def test_transition_requires_both_a_segment_and_a_detector(monkeypatch):
    metadata = _cfi_metadata(_cfi_bytes())
    monkeypatch.setattr(
        CfiTable,
        "row_for",
        lambda _self, _pc: CfiRow(
            CfaRule(13, 0),
            {14: RegisterRule("val_offset", _EXCEPTION_RETURN - 0x2040)},
        ),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: _EXCEPTION_RETURN}),
        metadata,
        read=_Memory({}),
        segments=(_IRQ,),
        current_segment=_IRQ.ident,
        exception_detector=None,
        exception_hook=lambda _context: _transition(segment=_IRQ, pc=0x1104, sp=0x2040),
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert result.transitions == ()
    assert result.stop_reason == "return-address-outside-code"


def test_ehabi_no_matching_function_is_not_fatal():
    metadata = replace(_epilogue_metadata(), cfi_tables=())
    metadata = replace(metadata, elf=replace(metadata.elf, symbols=()))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "no-unwind-info"


def test_ehabi_attempt_precedes_a_cfi_specific_reason(monkeypatch):
    metadata = replace(
        _epilogue_metadata(), elf=replace(_epilogue_metadata().elf, symbols=())
    )
    monkeypatch.setattr(CfiTable, "row_for", lambda _self, _pc: CfiRow(CfaRule(12, 0)))
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "cfi-cfa-register-missing"


def test_ehabi_failure_prefix_is_reported_before_a_cfi_no_fde(monkeypatch):
    from core.backtrace.unwind import UnwindMetadata
    from core.elf import ElfImage
    from tests.unit.core.test_cpus import _attributes
    from tests.unit.core.test_unwind import _elf

    image = ElfImage.from_bytes(
        _elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=[
                (".text", 0x1000, b"\x70\x47" + bytes(0x200), 1, 6),
                (
                    ".ARM.attributes",
                    0,
                    _attributes(b"aeabi", [(6, 10), (7, ord("M"))]),
                    0x70000003,
                    0,
                ),
            ],
        )
    )
    assert image is not None
    image = replace(image, symbols=(CodeSymbol("fn", 0x1000, 0x100, True),))
    table = EhabiTable(
        (_ExidxEntry(0x1000, None, False, 0x8000B0B0),), lambda _a, _n: None, 0x1100
    )
    metadata = replace(UnwindMetadata.from_elf(image), ehabi=table, cfi_tables=())
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: "eh-memory-error")
    monkeypatch.setattr(driver, "prove_leaf_return", lambda *_a, **_kw: None)
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
    )
    assert result.stop_reason == "eh-memory-error"


def test_leaf_caller_is_not_replaced_by_the_epilogue(monkeypatch):
    from core.backtrace.unwind_leaf import LeafProof

    metadata = _epilogue_metadata()
    metadata = replace(metadata, cfi_tables=())
    monkeypatch.setattr(driver, "unwind_ehabi", lambda *_a, **_kw: "eh-memory-error")
    monkeypatch.setattr(
        driver,
        "prove_leaf_return",
        lambda _elf, _pc: LeafProof(14, (), ("instruction leaf fixture",)),
    )
    monkeypatch.setattr(
        driver,
        "unwind_arm_epilogue",
        lambda *_a, **_kw: _epilogue_proof(pc=0x1108, sp=0x2050),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040, 14: 0x1104}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1104, "leaf"),
    ]


def test_epilogue_needs_an_unparsed_row_or_no_row_at_all(monkeypatch):
    metadata = _epilogue_metadata()
    broken = CfiTable((), address_size=4, endian="little", error="cfi-malformed-fde")
    metadata = replace(metadata, cfi_tables=(broken, metadata.cfi_tables[0]))
    monkeypatch.setattr(
        driver, "unwind_ehabi", lambda *_a, **_kw: ({13: 0x2040}, 0x2040, 0x1104)
    )
    monkeypatch.setattr(
        CfiTable, "row_for", lambda _self, _pc: CfiRow(CfaRule(13, 0x1000))
    )
    monkeypatch.setattr(
        driver,
        "unwind_arm_epilogue",
        lambda *_a, **_kw: _epilogue_proof(pc=0x1108, sp=0x2050),
    )
    result = unwind_chain(
        SeedFrame(0x1004, 0x2040, {13: 0x2040}),
        metadata,
        read=_Memory({}),
        stack_low=0x2000,
        stack_high=0x2200,
        allow_frame_pointer=False,
        max_depth=2,
    )
    assert [(frame.pc, frame.method) for frame in result.frames] == [
        (0x1004, "seed"),
        (0x1108, "epilogue"),
    ]


def test_metadata_from_elf_forwards_the_pointer_context(monkeypatch):
    from core.backtrace.unwind import UnwindMetadata
    from core.backtrace.unwind_cfi import EncodedPointerContext

    context = EncodedPointerContext(data_base=0x4000, text_base=0x1000)
    seen: list[object] = []
    real = driver.parse_cfi_section

    def parse(data, **kwargs):
        seen.append(kwargs["pointer_context"])
        return real(data, **kwargs)

    elf = _cfi_metadata(_cfi_bytes()).elf
    monkeypatch.setattr(driver, "parse_cfi_section", parse)
    metadata = UnwindMetadata.from_elf(elf, pointer_context=context)
    assert metadata.cfi_tables and seen == [context]


# ---------------------------------------------------------------------------
# GDB-facing task, scheduler-stage, and boot diagnostics
# ---------------------------------------------------------------------------


@dataclass
class _TaskIdentity:
    name: str
    address: int


def _stub_elf_lookup(monkeypatch, *, elf=None, metadata="default"):
    parsed: list[str] = []
    monkeypatch.setattr(
        bt_gdb,
        "ElfImage",
        types.SimpleNamespace(from_path=lambda path: (parsed.append(path), elf)[1]),
    )
    resolved = object() if metadata == "default" else metadata
    monkeypatch.setattr(
        bt_gdb,
        "UnwindMetadata",
        types.SimpleNamespace(from_elf=lambda _elf: resolved),
    )
    return parsed, resolved


def test_cached_unwind_metadata_parses_once_per_path(monkeypatch):
    parsed, resolved = _stub_elf_lookup(monkeypatch, elf=object())
    adapter = types.SimpleNamespace()

    assert bt_gdb.cached_unwind_metadata(adapter, path_reader=lambda: None) is None
    assert (
        bt_gdb.cached_unwind_metadata(adapter, path_reader=lambda: "/fw/app.elf")
        is resolved
    )
    assert (
        bt_gdb.cached_unwind_metadata(adapter, path_reader=lambda: "/fw/app.elf")
        is resolved
    )
    assert parsed == ["/fw/app.elf"]
    assert adapter._unwind_cache == ("/fw/app.elf", resolved)

    adapter._unwind_cache = ("/fw/app.elf", "sentinel")
    assert (
        bt_gdb.cached_unwind_metadata(adapter, path_reader=lambda: "/fw/app.elf")
        == "sentinel"
    )


def test_cached_unwind_metadata_caches_a_missing_elf(monkeypatch):
    parsed, _resolved = _stub_elf_lookup(monkeypatch, elf=None)
    adapter = types.SimpleNamespace()

    assert (
        bt_gdb.cached_unwind_metadata(adapter, path_reader=lambda: "/fw/gone.elf")
        is None
    )
    assert adapter._unwind_cache == ("/fw/gone.elf", None)
    assert parsed == ["/fw/gone.elf"]


def test_boot_image_info_reports_a_missing_elf_and_reuses_the_cache(monkeypatch):
    parsed, resolved = _stub_elf_lookup(monkeypatch, elf=None)
    bt_gdb.reset_boot_metadata_cache()

    assert bt_gdb._boot_image_info(path_reader=lambda: "/fw/gone.elf") == (
        "/fw/gone.elf",
        None,
        None,
    )
    assert parsed == ["/fw/gone.elf"] and resolved is not None

    bt_gdb.reset_boot_metadata_cache()
    elf = object()
    parsed, resolved = _stub_elf_lookup(monkeypatch, elf=elf)
    monkeypatch.setattr(bt_gdb, "cpu_of", lambda _elf: "cpu-sentinel")

    first = bt_gdb._boot_image_info(path_reader=lambda: "/fw/app.elf")
    second = bt_gdb._boot_image_info(path_reader=lambda: "/fw/app.elf")
    assert first == ("/fw/app.elf", "cpu-sentinel", resolved)
    assert second == first
    assert parsed == ["/fw/app.elf"]
    bt_gdb.reset_boot_metadata_cache()


def test_live_seed_detail_dispatches_on_the_architecture_family():
    seed, reason = bt_gdb.live_seed_detail("armv7-m")
    assert seed is None and reason == "live-registers-unavailable"

    seed, reason = bt_gdb.live_seed_detail("riscv32", "riscv32")
    assert seed is None and reason == "live-registers-unavailable"


def test_build_arm_scheduler_handler_captures_handler_state():
    snapshot = types.SimpleNamespace(
        pc=0x80001011,
        sp=0x2000FFE0,
        xpsr=0x01000007,
        registers={14: 0xFFFFFFF9, 13: 0x2000FFE0},
    )

    handler = bt_gdb.build_arm_scheduler_handler(
        snapshot,
        stage_name="switch",
        bounds=(0x2000F000, 0x20010000),
        return_pc=0x80002,
    )

    assert handler.pc == 0x80001010
    assert handler.sp == 0x2000FFE0
    assert handler.exception_number == 7
    assert handler.exception_bounds == (0x2000F000, 0x20010000)
    assert handler.return_pc == 0x80002
    assert handler.stage_name == "switch"
    assert handler.transition_value == 0xFFFFFFF9
    assert handler.registers == {14: 0xFFFFFFF9, 13: 0x2000FFE0}

    plain = bt_gdb.build_arm_scheduler_handler(
        types.SimpleNamespace(pc=0x80002000, sp=0x2000FFE0, xpsr=0, registers={}),
        stage_name="switch",
        bounds=(0x2000F000, 0x20010000),
    )
    assert plain.transition_value == 0xFFFFFFFD


def _handler(**overrides) -> bt_gdb.SchedulerHandlerContext:
    values = {
        "pc": 0x80001010,
        "sp": 0x2000FFF0,
        "registers": {13: 0x2000FFF0, 14: 0xFFFFFFF9},
        "exception_number": 11,
        "exception_bounds": (0x2000F000, 0x20010000),
        "return_pc": 0x80002000,
        "stage_name": "switch",
        "transition_value": 0xFFFFFFF9,
    }
    values.update(overrides)
    return bt_gdb.SchedulerHandlerContext(**values)


def _task_segment() -> StackSegment:
    return StackSegment(
        "task:0x20001000", "worker", 0x20001000, 0x20002000, "t", "process", "task"
    )


def _result(
    frames=(),
    *,
    stop="task-entry",
    complete=True,
    truncated=False,
    method="cfi",
    transitions=(),
):
    return UnwindResult(
        frames, stop, complete, truncated, "saved", method, transitions=transitions
    )


def test_unwind_scheduler_stage_requires_a_positive_depth():
    result = bt_gdb.unwind_scheduler_stage(
        _handler(),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=0,
    )

    assert result.frames == () and result.stop_reason == "max-depth"
    assert result.truncated is True and result.seed_source == "saved"
    assert [segment.ident for segment in result.segments] == [
        "task:0x20001000",
        "exception:11",
    ]


def test_unwind_scheduler_stage_rejects_unusable_handler_seeds():
    def run(handler, metadata=None):
        return bt_gdb.unwind_scheduler_stage(
            handler,
            task_seed=SeedFrame(0x80002000, 0x20001000, {}),
            task_segment=_task_segment(),
            metadata=metadata,
            read=lambda _a, _s: None,
            max_depth=8,
        )

    assert run(_handler(return_pc=None, pc=0)).stop_reason == "seed-pc-outside-code"
    outside_code = types.SimpleNamespace(
        elf=types.SimpleNamespace(is_code=lambda _pc: False)
    )
    assert (
        run(_handler(return_pc=None, pc=0x80001010), outside_code).stop_reason
        == "seed-pc-outside-code"
    )
    assert (
        run(_handler(return_pc=None, sp=0x10000000)).stop_reason
        == "seed-stack-underflow"
    )


def test_unwind_scheduler_stage_seeds_the_handler_frame_directly():
    result = bt_gdb.unwind_scheduler_stage(
        _handler(return_pc=None),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=8,
        unwinder=lambda *_args, **_kwargs: _result(
            (UnwindFrame(0, 0x80002000, "cfi"),)
        ),
    )

    assert [frame.pc for frame in result.frames] == [0x80001010, 0x80002000]
    assert result.frames[0].method == "seed" and result.frames[1].method == "exception"
    assert result.complete is True
    transition = result.transitions[0]
    assert transition.source == "scheduler-switch"
    assert transition.from_segment == "exception:11"
    assert transition.to_segment == "task:0x20001000"
    assert result.method == "exception"


def test_unwind_scheduler_stage_reports_an_incomplete_handler_unwind():
    result = bt_gdb.unwind_scheduler_stage(
        _handler(),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=8,
        unwinder=lambda *_args, **_kwargs: _result(
            (UnwindFrame(0, 0x80001010, "seed"),),
            stop="cfi-no-fde",
            complete=False,
        ),
    )

    assert result.stop_reason == "cfi-no-fde"
    assert result.complete is False
    assert [frame.pc for frame in result.frames] == [0x80001010]
    assert result.transitions == ()


def test_unwind_scheduler_stage_derives_the_method_from_the_handler_result():
    two_frames = _result(
        (
            UnwindFrame(0, 0x80001010, "seed"),
            UnwindFrame(1, 0x80000FF0, "epilogue"),
        )
    )
    derived = bt_gdb.unwind_scheduler_stage(
        _handler(),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=2,
        unwinder=lambda *_args, **_kwargs: two_frames,
    )
    assert derived.stop_reason == "max-depth"
    assert derived.method == "epilogue"
    assert [frame.pc for frame in derived.frames] == [0x80001010, 0x80000FF0]

    single = bt_gdb.unwind_scheduler_stage(
        _handler(),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=1,
        unwinder=lambda *_args, **_kwargs: _result(
            (UnwindFrame(0, 0x80001010, "seed"),), method="cfi"
        ),
    )
    assert single.stop_reason == "max-depth"
    assert single.method == "cfi"


def test_unwind_scheduler_stage_stops_when_the_handler_consumes_the_budget():
    result = bt_gdb.unwind_scheduler_stage(
        _handler(return_pc=None),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=1,
        unwinder=lambda *_args, **_kwargs: pytest.fail("task unwind must not run"),
    )

    assert result.stop_reason == "max-depth"
    assert result.truncated is True
    assert [frame.pc for frame in result.frames] == [0x80001010]


def test_unwind_scheduler_stage_keeps_handler_frames_when_the_task_unwind_is_empty():
    result = bt_gdb.unwind_scheduler_stage(
        _handler(),
        task_seed=SeedFrame(0x80002000, 0x20001000, {}),
        task_segment=_task_segment(),
        metadata=None,
        read=lambda _a, _s: None,
        max_depth=8,
        unwinder=lambda seed, _metadata, **_kwargs: (
            _result((UnwindFrame(0, 0x80001010, "seed"),))
            if seed.root_reason == "scheduler-switch-return"
            else _result((), stop="seed-pc-invalid", complete=False, truncated=True)
        ),
    )

    assert result.stop_reason == "seed-pc-invalid"
    assert result.truncated is True
    assert result.complete is False
    assert [frame.pc for frame in result.frames] == [0x80001010]


def test_unwind_task_or_scheduler_stage_dispatches_and_passes_options():
    recorded: list[dict[str, Any]] = []

    def unwinder(seed, metadata, **kwargs):
        recorded.append({"seed": seed, "metadata": metadata, **kwargs})
        return _result((UnwindFrame(0, seed.pc, "seed"),))

    bt_gdb.unwind_task_or_scheduler_stage(
        SeedFrame(0x80002000, 0x20001000, {}),
        None,
        read=lambda _a, _s: None,
        max_depth=4,
        stack_low=0x20001000,
        stack_high=0x20002000,
        scheduler_handler=None,
        segments=None,
        current_segment=None,
        stkalign=False,
        unwinder=unwinder,
    )
    assert recorded[0]["stack_low"] == 0x20001000
    assert recorded[0]["stkalign"] is False
    assert recorded[0]["segments"] is None

    bridged = bt_gdb.unwind_task_or_scheduler_stage(
        SeedFrame(0x80002000, 0x20001000, {}),
        None,
        read=lambda _a, _s: None,
        max_depth=4,
        stack_low=0x20001000,
        stack_high=0x20002000,
        scheduler_handler=_handler(return_pc=None),
        segments=(_task_segment(),),
        current_segment=None,
        unwinder=lambda *_args, **_kwargs: _result(
            (UnwindFrame(0, 0x80002000, "cfi"),)
        ),
    )
    assert bridged.stop_reason == "task-entry"
    assert bridged.transitions[0].source == "scheduler-switch"


@pytest.mark.parametrize(
    "thread,expected",
    [
        (None, 0),
        (types.SimpleNamespace(num=0), 0),
        (types.SimpleNamespace(num=1), 0),
        (types.SimpleNamespace(num=3), 2),
    ],
)
def test_selected_core_maps_thread_numbers(thread, expected):
    fake = types.SimpleNamespace(error=RuntimeError, selected_thread=lambda: thread)

    assert bt_gdb.selected_core(fake) == expected


def test_selected_core_degrades_without_a_thread():
    assert bt_gdb.selected_core(None) == 0

    def broken():
        raise RuntimeError("thread list unavailable")

    assert (
        bt_gdb.selected_core(
            types.SimpleNamespace(error=RuntimeError, selected_thread=broken)
        )
        == 0
    )


def test_read_armv8m_regs_reads_psplim_and_control():
    frame = types.SimpleNamespace(
        read_register=lambda name: {"psplim": 0x20001000, "control": 0x2}[name]
    )
    fake = types.SimpleNamespace(error=RuntimeError, newest_frame=lambda: frame)

    assert bt_gdb.read_armv8m_regs(fake) == (0x20001000, 2)
    assert bt_gdb.read_armv8m_regs(None) == (None, None)


def test_read_armv8m_regs_degrades_when_a_register_is_missing():
    frame = types.SimpleNamespace(
        read_register=lambda name: (_ for _ in ()).throw(KeyError(name))
    )
    fake = types.SimpleNamespace(error=RuntimeError, newest_frame=lambda: frame)

    assert bt_gdb.read_armv8m_regs(fake) == (None, None)


def test_stop_report_uses_the_task_or_the_requested_target():
    task = _TaskIdentity("worker", 0x20001000)

    report = bt_gdb.stop_report(task, "armv7-m", "aapcs32", 8, "refused", "no stack")
    assert (report.task, report.address) == ("worker", 0x20001000)
    assert report.method == "none" and report.frames == []
    assert report.messages == ["no stack"]
    assert report.abi == "aapcs32"

    named = bt_gdb.stop_report(
        _TaskIdentity("", 0x20001000),
        "armv7-m",
        None,
        8,
        "refused",
        "no stack",
        target="0x1234",
        address=0x1234,
        source="saved",
        bounds="unknown",
    )
    assert (named.task, named.address, named.source, named.bounds) == (
        "0x1234",
        0x1234,
        "saved",
        "unknown",
    )

    anonymous = bt_gdb.stop_report(None, "riscv32", None, 4, "refused", "no image")
    assert anonymous.task == "" and anonymous.address == 0


def _context(**overrides) -> bt_gdb.TaskUnwindContext:
    values: dict[str, Any] = {
        "task": _TaskIdentity("worker", 0x20001000),
        "target": "worker",
        "selection": StackContextSelection(
            isa="armv7-m", family="arm", context=None, reason="ok", abi="aapcs32"
        ),
        "low": 0x20001000,
        "high": 0x20002000,
        "metadata": None,
        "max_depth": 8,
    }
    values.update(overrides)
    return bt_gdb.TaskUnwindContext(**values)


def test_task_unwind_context_reports_identity_and_segments():
    ctx = _context()

    assert ctx.architecture == "armv7-m"
    assert ctx.stop_source == "current"
    stop = ctx.stop("refused", "no stack")
    assert (stop.task, stop.architecture, stop.bounds) == (
        "worker",
        "armv7-m",
        "recorded",
    )
    overridden = ctx.stop("refused", "no stack", source="saved")
    assert overridden.source == "saved"

    segment = ctx.task_segment()
    assert segment.ident == "task:0x20001000" and segment.owner == "worker"
    assert ctx.task_segment(owner="spin").owner == "spin"

    unknown = _context(
        selection=StackContextSelection(
            isa=None, family="unknown", context=None, reason="ok"
        )
    )
    assert unknown.architecture == "unknown"


def test_handler_setup_factories_capture_transition_evidence():
    segment = _task_segment()
    seed = SeedFrame(0x80002000, 0x20001000, {})

    setup = bt_gdb.HandlerSetup.process_stack(seed, None, segment, None, _handler())
    assert setup.segments == (segment,)
    assert setup.current_segment == segment.ident
    assert setup.scheduler_handler is not None

    exception_segment = StackSegment(
        "exception:11", "exception:11", 0x2000F000, 0x20010000, "s", "main", "exception"
    )

    def hook(_ctx):
        return None

    def guard(_mcause, _pc):
        return None

    def detector(_pc):
        return True

    arm_setup = ArmHandlerSetup(
        seed=seed,
        exception_segment=exception_segment,
        stkalign=True,
        exception_detector=detector,
        exception_hook=hook,
        exception_guard=guard,
    )

    from_exception = bt_gdb.HandlerSetup.exception_stack(
        arm_setup, segment, None, stkalign=False
    )
    assert from_exception.segments == (segment, exception_segment)
    assert from_exception.current_segment == exception_segment.ident
    assert from_exception.detector is detector
    assert from_exception.hook is hook and from_exception.guard is guard
    assert from_exception.stkalign is False


def test_task_exit_root_only_applies_to_started_tasks():
    started = SeedFrame(0x80002000, 0x20001000, {}, source="saved")
    assert bt_gdb.task_exit_root(started, None) is started
    assert bt_gdb.task_exit_root(
        SeedFrame(0, 0, {}, source="unstarted"), 0x80003000
    ) == SeedFrame(0, 0, {}, source="unstarted")

    rooted = bt_gdb.task_exit_root(started, 0x80003000)
    assert rooted.root_pc == 0x80003000 and rooted.root_reason == "task-exit"


def test_unwind_task_report_bridges_the_context_and_handler():
    ctx = _context(target="")
    handler = bt_gdb.HandlerSetup.process_stack(
        SeedFrame(0x80002000, 0x20001000, {}), None, _task_segment(), None
    )

    report = bt_gdb.unwind_task_report(
        ctx,
        handler,
        read=lambda _a, _s: None,
        symbol_lookup=lambda _pc: "worker",
        source_lookup=lambda _pc: None,
        unwinder=lambda *_args, **_kwargs: _result(
            (UnwindFrame(0, 0x80002000, "seed"),)
        ),
        messages=("seed read from the saved context",),
    )

    assert report.task == "worker"
    assert report.address == 0x20001000
    assert report.architecture == "armv7-m"
    assert "seed read from the saved context" in report.messages


def test_arm_boot_state_classifies_only_m_profile_stops():
    snapshot = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFE0, msp=0x2000FFE0, psp=0, xpsr=0
    )
    assert bt_gdb.arm_boot_state("armv7-a") == "other"
    assert (
        bt_gdb.arm_boot_state(
            "armv7-m", snapshot_reader=lambda: (None, "live-registers-unavailable")
        )
        == "other"
    )
    assert (
        bt_gdb.arm_boot_state("armv7-m", snapshot_reader=lambda: (snapshot, "ok"))
        == "pre-first-task"
    )

    preemptive = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFF0, msp=0x2000FFE0, psp=0x20001000, xpsr=0
    )
    assert (
        bt_gdb.arm_boot_state("armv7-m", snapshot_reader=lambda: (preemptive, "ok"))
        == "other"
    )
    handling = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFF0, msp=0x2000FFE0, psp=0, xpsr=0x0B
    )
    assert (
        bt_gdb.arm_boot_state("armv7-m", snapshot_reader=lambda: (handling, "ok"))
        == "other"
    )

    metadata = cast(
        Any,
        types.SimpleNamespace(
            elf=types.SimpleNamespace(
                function_containing=lambda _pc: types.SimpleNamespace(
                    name="vTaskSwitch"
                )
            )
        ),
    )
    assert (
        bt_gdb.arm_boot_state(
            "armv7-m",
            metadata=metadata,
            scheduler_symbols=frozenset({"vTaskSwitch"}),
            snapshot_reader=lambda: (handling, "ok"),
        )
        == "scheduler-symbol"
    )
    assert (
        bt_gdb.arm_boot_state(
            "armv7-m",
            metadata=metadata,
            scheduler_symbols=frozenset({"other"}),
            snapshot_reader=lambda: (handling, "ok"),
        )
        == "other"
    )
    assert (
        bt_gdb.arm_boot_state(
            "armv7-m",
            metadata=cast(
                Any,
                types.SimpleNamespace(
                    elf=types.SimpleNamespace(function_containing=lambda _pc: None)
                ),
            ),
            scheduler_symbols=frozenset({"vTaskSwitch"}),
            snapshot_reader=lambda: (handling, "ok"),
        )
        == "other"
    )


def test_arm_boot_state_reads_the_live_snapshot_when_no_reader_is_given():
    assert bt_gdb.arm_boot_state("armv7-m", gdb_module=None) == "other"


def test_resolve_boot_riscv_bounds_prefers_verified_bounds(monkeypatch):
    monkeypatch.setattr(
        "core.backtrace.unwind_riscv.resolve_riscv_irq_stack_bounds_detail",
        lambda **_kwargs: (0x2000F000, 0x20010000, "symbol:isr_stack"),
    )
    seed = SeedFrame(0x80001000, 0x2000FFE0, {})

    assert bt_gdb._resolve_boot_riscv_bounds(
        seed=seed,
        elf=None,
        hart_id=0,
        symbol_lookup=lambda _name: None,
        extra_irq_stack_top_symbols=(),
    ) == (0x2000F000, 0x20010000, "symbol:isr_stack")


def test_resolve_boot_riscv_bounds_infers_a_live_sp_top(monkeypatch):
    monkeypatch.setattr(
        "core.backtrace.unwind_riscv.resolve_riscv_irq_stack_bounds_detail",
        lambda **_kwargs: None,
    )
    seed = SeedFrame(0x80001000, 0x2000FFE0, {})
    symbols = {"_estack": 0x20010000}

    assert bt_gdb._resolve_boot_riscv_bounds(
        seed=seed,
        elf=None,
        hart_id=0,
        symbol_lookup=symbols.get,
        extra_irq_stack_top_symbols=(),
    ) == (0x2000FFE0, 0x20010000, "sp:live.._estack")

    too_far = {"_estack": 0x40000000}
    assert (
        bt_gdb._resolve_boot_riscv_bounds(
            seed=seed,
            elf=None,
            hart_id=0,
            symbol_lookup=too_far.get,
            extra_irq_stack_top_symbols=(),
        )
        is None
    )


def _arm_snapshot_module(monkeypatch, snapshot, bounds=(0x2000F000, 0x20010000)):
    import core.backtrace.unwind_arm as arm

    monkeypatch.setattr(arm, "arm_snapshot", lambda **_kwargs: (snapshot, "ok"))
    monkeypatch.setattr(
        arm,
        "resolve_arm_irq_stack_bounds_detail",
        lambda **_kwargs: (bounds[0], bounds[1], "symbol:isr_stack"),
    )
    return arm


def test_live_boot_unwind_validates_an_m_profile_snapshot(monkeypatch):
    halted = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFE0, msp=0x2000FFE0, psp=0, xpsr=0, registers={}
    )
    _arm_snapshot_module(monkeypatch, halted)
    monkeypatch.setattr(
        bt_gdb, "unwind_chain", lambda *_a, **_k: _result(complete=True)
    )
    monkeypatch.setattr(
        bt_gdb, "read_bytes", lambda _addr, _size: pytest.fail("unexpected read")
    )

    result, reason, message, bounds = bt_gdb.live_boot_unwind("arm", "armv7-m", None)

    assert result is not None and reason == "task-entry"
    assert message == "" and bounds == "recorded"


def test_live_boot_unwind_refuses_unusable_m_profile_snapshots(monkeypatch):
    def run(snapshot, **kwargs):
        _arm_snapshot_module(monkeypatch, snapshot)
        return bt_gdb.live_boot_unwind("arm", "armv7-m", None, **kwargs)

    missing = run(None)
    assert missing[0] is None and missing[1] == "ok"
    assert "exception/stack registers" in missing[2]

    handling = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFE0, msp=0x2000FFE0, psp=0, xpsr=0x0B, registers={}
    )
    not_running = run(handling)
    assert not_running[1] == "scheduler-not-running"

    wrong_stack = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFF0, msp=0x2000FFE0, psp=0, xpsr=0, registers={}
    )
    invalid = run(wrong_stack)
    assert invalid[1] == "live-stack-selection-invalid"

    no_bounds = types.SimpleNamespace(
        pc=0x80001011, sp=0x2000FFE0, msp=0x2000FFE0, psp=0, xpsr=0, registers={}
    )
    import core.backtrace.unwind_arm as arm

    _arm_snapshot_module(monkeypatch, no_bounds)
    monkeypatch.setattr(arm, "resolve_arm_irq_stack_bounds_detail", lambda **_k: None)
    unavailable = bt_gdb.live_boot_unwind("arm", "armv7-m", None)
    assert unavailable[1] == "stack-bounds-unavailable"


def test_live_boot_unwind_checks_the_armv7_a_cpsr_mode(monkeypatch):
    import core.backtrace.unwind_arm as arm

    monkeypatch.setattr(arm, "resolve_arm_irq_stack_bounds_detail", lambda **_k: None)
    monkeypatch.setattr(bt_gdb, "live_seed_detail", lambda *_a, **_k: (None, "no-regs"))

    seedless = bt_gdb.live_boot_unwind("arm", "armv7-a", None, gdb_module=None)
    assert seedless[1] == "no-regs"

    seed = SeedFrame(0x80001000, 0x2000FFE0, {}, source="current")
    monkeypatch.setattr(bt_gdb, "live_seed_detail", lambda *_a, **_k: (seed, "ok"))

    missing_cpsr = bt_gdb.live_boot_unwind("arm", "armv7-a", None, gdb_module=None)
    assert missing_cpsr[1] == "live-registers-unavailable"

    frame = types.SimpleNamespace(read_register=lambda _name: 0x1F)
    active = types.SimpleNamespace(error=RuntimeError, newest_frame=lambda: frame)
    success = bt_gdb.live_boot_unwind("arm", "armv7-a", None, gdb_module=active)
    assert success[1] == "stack-bounds-unavailable"

    def broken(_name):
        raise RuntimeError("cpsr unavailable")

    broken_frame = types.SimpleNamespace(read_register=broken)
    broken_gdb = types.SimpleNamespace(
        error=RuntimeError, newest_frame=lambda: broken_frame
    )
    unreadable = bt_gdb.live_boot_unwind("arm", "armv7-a", None, gdb_module=broken_gdb)
    assert unreadable[1] == "live-registers-unavailable"

    user_frame = types.SimpleNamespace(read_register=lambda _name: 0x10)
    user_gdb = types.SimpleNamespace(
        error=RuntimeError, newest_frame=lambda: user_frame
    )
    refused = bt_gdb.live_boot_unwind("arm", "armv7-a", None, gdb_module=user_gdb)
    assert refused[1] == "unsupported-exception-model"

    non_m_profile = bt_gdb.live_boot_unwind("arm", None, None, gdb_module=active)
    assert non_m_profile[1] == "stack-bounds-unavailable"


def test_live_boot_unwind_resolves_riscv_bounds_and_rejects_other_arches(monkeypatch):
    seed = SeedFrame(0x80001000, 0x2000FFE0, {}, source="current")
    monkeypatch.setattr(bt_gdb, "live_seed_detail", lambda *_a, **_k: (seed, "ok"))
    monkeypatch.setattr(
        bt_gdb,
        "_resolve_boot_riscv_bounds",
        lambda **_kwargs: (0x2000F000, 0x20010000, "symbol:isr_stack"),
    )
    monkeypatch.setattr(
        bt_gdb, "unwind_chain", lambda *_a, **_k: _result(complete=True)
    )

    result, reason, _message, bounds = bt_gdb.live_boot_unwind("riscv", "riscv32", None)
    assert result is not None and reason == "task-entry" and bounds == "recorded"

    monkeypatch.setattr(bt_gdb, "live_seed_detail", lambda *_a, **_k: (None, "no-regs"))
    assert bt_gdb.live_boot_unwind("riscv", "riscv32", None)[1] == "no-regs"

    unsupported = bt_gdb.live_boot_unwind(cast(Any, "x86"), None, None)
    assert unsupported[1] == "unsupported-architecture"
    assert "x86" in unsupported[2]


def test_live_boot_backtrace_report_wraps_refusals_and_results(monkeypatch):
    unsupported = bt_gdb.live_boot_backtrace_report(
        architecture="x86",
        abi=None,
        family="x86",
        max_depth=4,
        metadata=None,
        symbol_lookup=lambda _pc: None,
        source_lookup=lambda _pc: None,
        linker_lookup=lambda _name: None,
        read=lambda _a, _s: None,
    )
    assert unsupported.stop_reason == "unsupported-architecture"
    assert unsupported.messages == ["unsupported architecture family 'x86'"]

    monkeypatch.setattr(
        bt_gdb,
        "live_boot_unwind",
        lambda *_a, **_k: (None, "no-regs", "no registers", "unknown"),
    )
    refused = bt_gdb.live_boot_backtrace_report(
        architecture="armv7-m",
        abi="aapcs32",
        family="arm",
        max_depth=4,
        metadata=None,
        symbol_lookup=lambda _pc: None,
        source_lookup=lambda _pc: None,
        linker_lookup=lambda _name: None,
        read=lambda _a, _s: None,
    )
    assert refused.stop_reason == "no-regs"
    assert refused.messages == ["no registers"]
    assert refused.bounds == "unknown"

    monkeypatch.setattr(
        bt_gdb,
        "live_boot_unwind",
        lambda *_a, **_k: (
            _result((UnwindFrame(0, 0x80001000, "seed"),)),
            "seed-pc-invalid",
            "",
            "recorded",
        ),
    )
    built = bt_gdb.live_boot_backtrace_report(
        architecture="",
        abi=None,
        family="riscv",
        max_depth=4,
        metadata=None,
        symbol_lookup=lambda _pc: None,
        source_lookup=lambda _pc: None,
        linker_lookup=lambda _name: None,
        read=lambda _a, _s: None,
    )
    assert built.architecture == "unknown"
    assert [frame.pc for frame in built.frames] == [0x80001000]
    assert built.stop_reason == "task-entry"
