"""Pure host unit tests for the differential unwind oracle classifier."""

from __future__ import annotations

import pytest

from ci.fuzz.harness.runner import (
    ExecutionSnapshot,
    SnapshotEvaluation,
    StackReaderStats,
)
from ci.fuzz.oracle import OracleCellPolicy, OracleTelemetry, classify_evaluation
from ci.fuzz.shadow_stack import ShadowFrame
from core.backtrace.unwind import UnwindFrame, UnwindMetadata, UnwindResult
from core.elf import MAX_FRAMES, ElfImage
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


def _snapshot(
    *,
    stop_pc: int = 0x08000040,
    root_pc: int = 0x08000000,
    expected_callers: tuple[int, ...] = (0x08000020, 0x08000000),
    tail_elided: tuple[int, ...] = (),
) -> ExecutionSnapshot:
    frames = (
        ShadowFrame(0, root_pc, 0x08000010, 14),
        ShadowFrame(0x0800001C, 0x08000020, stop_pc, 14, tail_elided_pcs=tail_elided),
    )
    return ExecutionSnapshot(
        stop_pc=stop_pc,
        sp=0x2000FFE0,
        regs={13: 0x2000FFE0, 14: 0x08000021, 15: stop_pc},
        stack_low=0x20000000,
        stack_high=0x20010000,
        stack_bytes=b"\x00" * 16,
        root_sentinel_pc=root_pc,
        shadow_frames=frames,
        expected_callers=expected_callers,
        instruction_count=20,
    )


def _result(
    pcs: tuple[int, ...],
    *,
    stop_reason: str = "task-entry",
    complete: bool = True,
    truncated: bool = False,
    methods: tuple[str, ...] | None = None,
) -> UnwindResult:
    frames = []
    for idx, pc in enumerate(pcs):
        method = (
            methods[idx] if methods is not None else ("seed" if idx == 0 else "cfi")
        )
        frames.append(
            UnwindFrame(
                index=idx,
                pc=pc,
                method=method,  # type: ignore[arg-type]
                lookup_pc=None if idx == 0 else pc - 1,
            )
        )
    return UnwindResult(
        frames=tuple(frames),
        stop_reason=stop_reason,
        complete=complete,
        truncated=truncated,
        seed_source="live",
        method="cfi",
    )


def test_oracle_accepts_clean_and_tail_call_elided_runs():
    policy = OracleCellPolicy("m4f", "armv7em-fpu", "arm", expects_vfp=True)
    snap_clean = _snapshot()
    ev_clean = SnapshotEvaluation(
        snap_clean,
        _result((0x08000040, 0x08000020, 0x08000000)),
        None,
        StackReaderStats(reads=2, bytes_read=8),
    )
    v_clean = classify_evaluation(ev_clean, policy)
    assert not v_clean.is_defect
    assert v_clean.classification == "pass"
    assert v_clean.bucket == "clean"

    snap_tail = _snapshot(tail_elided=(0x08000030,))
    ev_tail = SnapshotEvaluation(
        snap_tail,
        _result((0x08000040, 0x08000020, 0x08000000)),
        None,
        StackReaderStats(reads=2, bytes_read=8),
    )
    v_tail = classify_evaluation(ev_tail, policy)
    assert not v_tail.is_defect
    assert v_tail.bucket == "tail-call-elided"


@pytest.mark.parametrize(
    ("bucket", "evaluation", "policy"),
    [
        (
            "uncaught-exception",
            SnapshotEvaluation(
                _snapshot(),
                None,
                RuntimeError("boom"),
                StackReaderStats(),
            ),
            OracleCellPolicy("c1", "armv7m-thumb2", "arm"),
        ),
        (
            "memory-budget-violation",
            SnapshotEvaluation(
                _snapshot(),
                _result((0x08000040, 0x08000020, 0x08000000)),
                None,
                StackReaderStats(oob_attempts=1),
            ),
            OracleCellPolicy("c2", "armv7m-thumb2", "arm"),
        ),
        (
            "wrong-caller-pc",
            SnapshotEvaluation(
                _snapshot(),
                _result((0x08000040, 0x08000024, 0x08000000)),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("c3", "armv7m-thumb2", "arm"),
        ),
        (
            "extra-frames",
            SnapshotEvaluation(
                _snapshot(),
                _result((0x08000040, 0x08000020, 0x08000000, 0x08000090)),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("c4", "armv7m-thumb2", "arm"),
        ),
        (
            "false-completeness",
            SnapshotEvaluation(
                _snapshot(expected_callers=(0x08000020, 0x08000000)),
                _result((0x08000040, 0x08000020), complete=True),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("c5", "armv7m-thumb2", "arm"),
        ),
        (
            "false-completeness",
            SnapshotEvaluation(
                _snapshot(),
                _result(
                    (0x08000040, 0x08000020, 0x08000000),
                    complete=True,
                    truncated=True,
                ),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("c5b", "armv7m-thumb2", "arm"),
        ),
        (
            "illegal-fp-fallback",
            SnapshotEvaluation(
                _snapshot(),
                _result(
                    (0x08000040, 0x08000020, 0x08000000),
                    methods=("seed", "frame-pointer", "cfi"),
                ),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("c6", "armv7a-a32", "arm", allow_frame_pointer=False),
        ),
        (
            "spurious-loop",
            SnapshotEvaluation(
                _snapshot(),
                _result(
                    (0x08000040, 0x08000020),
                    stop_reason="loop",
                    complete=False,
                ),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("c7", "rv64-lp64", "riscv"),
        ),
        (
            "unexpected-unwind-refusal",
            SnapshotEvaluation(
                _snapshot(),
                _result(
                    (0x08000040,),
                    stop_reason="ehabi-opcode-unsupported",
                    complete=False,
                ),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy(
                "m4f-vfp",
                "armv7em-fpu",
                "arm",
                strip_mode="no-debug-frame",
                expects_vfp=True,
            ),
        ),
        (
            "unexpected-unwind-refusal",
            SnapshotEvaluation(
                _snapshot(),
                _result(
                    (0x08000040,),
                    stop_reason="cfi-register-unsupported",
                    complete=False,
                ),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy("m3-full", "armv7m-thumb2", "arm"),
        ),
        (
            "unexpected-unwind-refusal",
            SnapshotEvaluation(
                _snapshot(),
                _result(
                    (0x08000040,),
                    stop_reason="cfi-return-address-missing",
                    complete=False,
                ),
                None,
                StackReaderStats(),
            ),
            OracleCellPolicy(
                "rv32-sr",
                "rv32-ilp32",
                "riscv",
                expects_save_restore=True,
            ),
        ),
    ],
)
def test_oracle_catches_every_injected_defect(
    bucket: str, evaluation: SnapshotEvaluation, policy: OracleCellPolicy
):
    verdict = classify_evaluation(evaluation, policy)
    assert verdict.is_defect is True
    assert verdict.bucket == bucket


def test_oracle_accepts_documented_fail_closed_buckets_with_prefix_check():
    telemetry = OracleTelemetry()

    # 1. Stripped / -fno-unwind-tables gap
    v_stripped = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(),
            _result(
                (0x08000040, 0x08000020), stop_reason="no-unwind-info", complete=False
            ),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy(
            "s1",
            "armv7m-thumb2",
            "arm",
            strip_mode="stripped",
            expects_unwind_tables=False,
        ),
    )
    assert v_stripped.classification == "expected_fail_closed"
    assert v_stripped.bucket == "stripped-unwind-gap"
    telemetry.record(v_stripped)

    # 2. Intentionally .debug_frame-stripped Arm EHABI-only gap
    v_ehabi_gap = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(),
            _result(
                (0x08000040,), stop_reason="ehabi-no-matching-function", complete=False
            ),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy("s2", "armv7m-thumb2", "arm", strip_mode="no-debug-frame"),
    )
    assert v_ehabi_gap.classification == "expected_fail_closed"
    assert v_ehabi_gap.bucket == "ehabi-only-debug-frame-gap"
    telemetry.record(v_ehabi_gap)

    # 3. DW_OP_reg* / DW_OP_regx refusal
    v_expr_reg = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(),
            _result(
                (0x08000040,),
                stop_reason="cfi-expression-register-location",
                complete=False,
            ),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy("s3", "rv64-lp64", "riscv"),
    )
    assert v_expr_reg.classification == "expected_fail_closed"
    assert v_expr_reg.bucket == "cfi-expression-register-location"
    telemetry.record(v_expr_reg)

    # 4. Negative/mutation cell with unmodeled opcode
    v_mut = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(),
            _result((0x08000040,), stop_reason="ehabi-spare", complete=False),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy("s4", "armv7m-thumb2", "arm", is_negative_or_mutation=True),
    )
    assert v_mut.classification == "expected_fail_closed"
    assert v_mut.bucket == "metadata-mutation-refusal"
    telemetry.record(v_mut)

    # 5. Negative/mutation cell STILL fails if prefix PC is wrong!
    v_mut_bad_pc = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(),
            _result(
                (0x08000040, 0x0800DEAD), stop_reason="ehabi-spare", complete=False
            ),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy(
            "s4-bad", "armv7m-thumb2", "arm", is_negative_or_mutation=True
        ),
    )
    assert v_mut_bad_pc.is_defect is True
    assert v_mut_bad_pc.bucket == "wrong-caller-pc"

    # 6. MAX_FRAMES truncation
    deep_callers = tuple(0x08000020 + i * 4 for i in range(MAX_FRAMES + 4))
    deep_pcs = (0x08000040, *deep_callers[: MAX_FRAMES - 1])
    v_depth = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(expected_callers=deep_callers),
            _result(deep_pcs, stop_reason="max-depth", complete=False, truncated=True),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy("s5", "armv7m-thumb2", "arm"),
    )
    assert v_depth.classification == "expected_fail_closed"
    assert v_depth.bucket == "max-depth-truncation"
    telemetry.record(v_depth)

    assert telemetry.total == 5
    assert telemetry.defects == 0
    assert telemetry.expected_fail_closed == 5


def test_oracle_accepts_stripped_libgcc_riscv_save_restore_gap():
    base = 0x80000000
    rv_attrs = attributes_blob(b"riscv", ((5, "rv32i2p1_m2p0_a2p1_c2p0"), (4, 16)))
    elf_bytes = build_elf(
        is_64=False,
        endian="little",
        machine=243,
        sections=(
            SectionSpec(
                ".text",
                base,
                b"\x13\x00\x00\x00" * 8,
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
            ),
            SectionSpec(".riscv.attributes", 0, rv_attrs, SHT_ATTRIBUTES),
        ),
        symbols=(SymbolSpec("__riscv_save_0", base + 4, 12, 2),),
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    metadata = UnwindMetadata.from_elf(elf)
    snap = _snapshot(
        stop_pc=base + 8,
        root_pc=base,
        expected_callers=(base,),
    )
    ev = SnapshotEvaluation(
        snap,
        _result((base + 8,), stop_reason="no-unwind-info", complete=False),
        None,
        StackReaderStats(),
    )
    verdict = classify_evaluation(
        ev,
        OracleCellPolicy("rv32-sr", "rv32-ilp32", "riscv", expects_save_restore=True),
        metadata=metadata,
    )
    assert verdict.classification == "expected_fail_closed"
    assert verdict.bucket == "libgcc-save-restore-no-cfi"


def test_oracle_classifies_libgcc_asm_leaf_and_non_async_epilogue_buckets():
    import struct

    from ci.fuzz.shadow_stack import ControlFlowSite, StaticControlFlowTable
    from tests.unit.core.oracle_support import SHT_ARM_EXIDX

    base = 0x08000000
    arm_attrs = attributes_blob(b"aeabi", ((5, "7E-M"), (6, 10), (7, "M")))
    exidx = struct.pack(
        "<II II",
        (base + 0x20 - (base + 0x200)) & 0x7FFFFFFF,
        0x00000001,
        (base + 0x30 - (base + 0x208)) & 0x7FFFFFFF,
        0x00000001,
    )
    arm_elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=40,
            sections=(
                SectionSpec(
                    ".text",
                    base,
                    b"\x00\xbf" * 0x40,
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_EXECINSTR,
                ),
                SectionSpec(".ARM.attributes", 0, arm_attrs, SHT_ATTRIBUTES),
                SectionSpec(
                    ".ARM.exidx", base + 0x200, exidx, SHT_ARM_EXIDX, SHF_ALLOC | 0x80
                ),
            ),
            symbols=(
                SymbolSpec("__aeabi_uidiv", base, 0x10, 2, thumb=True),
                SymbolSpec("fuzz_asm_nonscalar_leaf", base + 0x10, 0x10, 2, thumb=True),
                SymbolSpec("fuzz_asm_scalar_leaf", base + 0x20, 0x10, 2, thumb=True),
                SymbolSpec("c_fn", base + 0x30, 0x20, 2, thumb=True),
            ),
        )
    )
    assert arm_elf is not None
    arm_meta = UnwindMetadata.from_elf(arm_elf)
    arm_policy = OracleCellPolicy(
        "m4f-Os",
        "armv7em-fpu",
        "arm",
        has_async_unwind_tables=False,
    )

    v_libgcc = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 4),
            _result((base + 4,), stop_reason="no-unwind-info", complete=False),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
    )
    assert v_libgcc.classification == "expected_fail_closed"
    assert v_libgcc.bucket == "libgcc-no-unwind-info"

    v_nonscalar = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x14),
            _result(
                (base + 0x14,),
                stop_reason="fp-disabled",
                complete=False,
            ),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
    )
    assert v_nonscalar.classification == "expected_fail_closed"
    assert v_nonscalar.bucket == "nonscalar-asm-leaf"

    v_cantunwind = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x24),
            _result((base + 0x24,), stop_reason="ehabi-cantunwind", complete=False),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
    )
    assert v_cantunwind.classification == "expected_fail_closed"
    assert v_cantunwind.bucket == "ehabi-cantunwind-sentinel"

    cfg_table = StaticControlFlowTable(
        arch="arm",
        pointer_size=4,
        sites={
            base + 0x48: ControlFlowSite(
                base + 0x48, 2, "return", 14, None, False, "bx"
            ),
        },
        func_starts={},
        func_ranges=(),
    )
    v_epilogue = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x48),
            _result((base + 0x48,), stop_reason="eh-memory-error", complete=False),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
        cfg_table=cfg_table,
    )
    assert v_epilogue.classification == "expected_fail_closed"
    assert v_epilogue.bucket == "non-async-epilogue-gap"

    # Multi-instruction Thumb-1 epilogue teardown (4 bytes before return) without
    # -fasynchronous-unwind-tables classifies both refusal and stale-CFA mismatch
    # as non-async-epilogue-gap, while -fasynchronous-unwind-tables flags defects.
    v_teardown_refusal = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x44),
            _result((base + 0x44,), stop_reason="return-address-zero", complete=False),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
        cfg_table=cfg_table,
    )
    assert v_teardown_refusal.classification == "expected_fail_closed"
    assert v_teardown_refusal.bucket == "non-async-epilogue-gap"

    v_teardown_mismatch = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x44, expected_callers=(base + 0x10, base)),
            _result((base + 0x44, base), stop_reason="task-entry", complete=True),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
        cfg_table=cfg_table,
    )
    assert v_teardown_mismatch.classification == "expected_fail_closed"
    assert v_teardown_mismatch.bucket == "non-async-epilogue-gap"

    async_policy = OracleCellPolicy(
        "armv6m-async",
        "armv6m-thumb1",
        "arm",
        has_async_unwind_tables=True,
    )
    v_async_defect = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x44, expected_callers=(base + 0x10, base)),
            _result((base + 0x44, base), stop_reason="task-entry", complete=True),
            None,
            StackReaderStats(),
        ),
        async_policy,
        metadata=arm_meta,
        cfg_table=cfg_table,
    )
    assert v_async_defect.is_defect is True
    assert v_async_defect.bucket == "wrong-caller-pc"

    v_body_defect = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(stop_pc=base + 0x38),
            _result((base + 0x38,), stop_reason="eh-memory-error", complete=False),
            None,
            StackReaderStats(),
        ),
        arm_policy,
        metadata=arm_meta,
        cfg_table=cfg_table,
    )
    assert v_body_defect.is_defect is True
    assert v_body_defect.bucket == "unexpected-unwind-refusal"

    # Shared __riscv_save_* FDE mismatch when unwinding __riscv_save_10
    rv_base = 0x80000000
    rv_attrs = attributes_blob(b"riscv", ((5, "rv32i2p1_m2p0_a2p1_c2p0"), (4, 16)))
    rv_elf = ElfImage.from_bytes(
        build_elf(
            is_64=False,
            endian="little",
            machine=243,
            sections=(
                SectionSpec(
                    ".text",
                    rv_base,
                    b"\x13\x00\x00\x00" * 8,
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_EXECINSTR,
                ),
                SectionSpec(".riscv.attributes", 0, rv_attrs, SHT_ATTRIBUTES),
            ),
            symbols=(SymbolSpec("__riscv_save_10", rv_base + 4, 16, 2),),
        )
    )
    assert rv_elf is not None
    v_sr_shared = classify_evaluation(
        SnapshotEvaluation(
            _snapshot(
                stop_pc=rv_base + 8, root_pc=rv_base, expected_callers=(rv_base,)
            ),
            _result(
                (rv_base + 8,),
                stop_reason="cfi-stack-overflow",
                complete=False,
            ),
            None,
            StackReaderStats(),
        ),
        OracleCellPolicy("rv32-sr", "rv32-ilp32", "riscv", expects_save_restore=True),
        metadata=UnwindMetadata.from_elf(rv_elf),
    )
    assert v_sr_shared.classification == "expected_fail_closed"
    assert v_sr_shared.bucket == "libgcc-save-restore-shared-fde"
