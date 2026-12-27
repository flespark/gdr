"""Differential oracle classifying UnwindResult against dynamic shadow stacks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from core.backtrace.unwind import UnwindMetadata
from core.backtrace.unwind_epilogue import (
    MAX_EPILOGUE_BYTES,
    MAX_EPILOGUE_LOOKAHEAD,
    _in_it_shadow,
)
from core.backtrace.unwind_types import MAX_FRAMES
from core.elf import cpu_of
from core.insn_arm import decode_arm
from core.insn_thumb import decode_thumb
from tests.fuzz.corpus.build import BuiltArtifact
from tests.fuzz.harness.runner import SnapshotEvaluation
from tests.fuzz.shadow_stack import StaticControlFlowTable

Classification = Literal["pass", "defect", "expected_fail_closed"]


@dataclass(frozen=True)
class OracleCellPolicy:
    """Expected metadata, ABI, and fail-closed boundaries for one corpus cell."""

    cell_id: str
    target: str
    arch: Literal["arm", "riscv"]
    strip_mode: str = "full"
    exidx_merge: bool | None = None
    expects_unwind_tables: bool = True
    expects_vfp: bool = False
    expects_save_restore: bool = False
    allow_frame_pointer: bool = True
    has_async_unwind_tables: bool = False
    is_negative_or_mutation: bool = False
    max_depth: int = MAX_FRAMES
    root_reason: str = "task-entry"

    @classmethod
    def from_artifact(
        cls,
        artifact: BuiltArtifact,
        *,
        is_negative_or_mutation: bool = False,
        max_depth: int = MAX_FRAMES,
    ) -> OracleCellPolicy:
        """Construct an ``OracleCellPolicy`` from a built corpus manifest entry."""
        arch: Literal["arm", "riscv"] = "riscv" if artifact.arch == "riscv" else "arm"
        return cls(
            cell_id=artifact.cell_id,
            target=artifact.target,
            arch=arch,
            strip_mode=artifact.strip_mode,
            exidx_merge=artifact.exidx_merge,
            expects_unwind_tables=artifact.expects_unwind_tables,
            expects_vfp=artifact.expects_vfp,
            expects_save_restore=artifact.expects_save_restore,
            allow_frame_pointer=artifact.allow_frame_pointer,
            has_async_unwind_tables="-fasynchronous-unwind-tables" in artifact.cflags,
            is_negative_or_mutation=is_negative_or_mutation,
            max_depth=max_depth,
        )


@dataclass(frozen=True)
class OracleVerdict:
    """Classification outcome for one evaluated snapshot."""

    classification: Classification
    bucket: str
    detail: str
    stop_reason: str
    mismatch_index: int | None = None
    expected_pc: int | None = None
    actual_pc: int | None = None

    @property
    def is_defect(self) -> bool:
        """Whether this evaluation represents an actionable unwinder defect."""
        return self.classification == "defect"


@dataclass
class OracleTelemetry:
    """Aggregated counts across verdicts by classification and bucket."""

    total: int = 0
    passes: int = 0
    defects: int = 0
    expected_fail_closed: int = 0
    buckets: dict[str, int] = field(default_factory=dict)

    def record(self, verdict: OracleVerdict) -> None:
        """Update counters from *verdict*."""
        self.total += 1
        if verdict.classification == "pass":
            self.passes += 1
        elif verdict.classification == "defect":
            self.defects += 1
        else:
            self.expected_fail_closed += 1
        self.buckets[verdict.bucket] = self.buckets.get(verdict.bucket, 0) + 1


def _normalize(pc: int, arch: Literal["arm", "riscv"]) -> int:
    return pc & ~1 if arch == "arm" else pc


def _metadata_covers_pc(metadata: UnwindMetadata | None, pc: int) -> bool:
    if metadata is None:
        return False
    for table in metadata.cfi_tables:
        if table.row_for(pc) is not None:
            return True
    return _ehabi_covers_pc(metadata, pc)


def _ehabi_covers_pc(metadata: UnwindMetadata, pc: int) -> bool:
    if metadata.ehabi is None:
        return False
    sym = metadata.elf.function_containing(pc)
    entry = metadata.ehabi.entry_for(pc)
    return (
        entry is not None
        and sym is not None
        and (entry.start & ~1) == sym.start
        and not entry.cant_unwind
    )


def _is_save_restore_helper_gap(
    metadata: UnwindMetadata | None, failing_pc: int
) -> bool:
    if metadata is None or metadata.arch != "riscv":
        return False
    sym = metadata.elf.function_containing(failing_pc)
    if sym is None or not sym.name.startswith(("__riscv_save_", "__riscv_restore_")):
        return False
    return all(table.row_for(failing_pc) is None for table in metadata.cfi_tables)


def _is_libgcc_symbol_name(name: str) -> bool:
    return name.startswith(
        (
            "__aeabi_",
            "__clz",
            "__float",
            "__mul",
            "__div",
            "__udiv",
            "__mod",
            "__umod",
            "__gnu_thumb1",
            "__riscv_save_",
            "__riscv_restore_",
        )
    )


def _is_libgcc_uncovered(metadata: UnwindMetadata | None, pc: int) -> bool:
    if metadata is None:
        return False
    sym = metadata.elf.function_containing(pc)
    if sym is None or not _is_libgcc_symbol_name(sym.name):
        return False
    return not _metadata_covers_pc(metadata, pc)


def _is_save_restore_shared_fde_pc(
    metadata: UnwindMetadata | None,
    snapshot: object,
    pc: int,
) -> bool:
    if metadata is None or metadata.arch != "riscv":
        return False
    sym = metadata.elf.function_containing(pc)
    if sym is None or not sym.name.startswith(("__riscv_save_", "__riscv_restore_")):
        return False
    shadow_frames = getattr(snapshot, "shadow_frames", ())
    if shadow_frames:
        callee_pc = getattr(shadow_frames[-1], "callee_pc", None)
        if callee_pc is not None:
            for cand in metadata.elf.symbols:
                if cand.start == callee_pc and cand.name.startswith("__riscv_save_"):
                    return cand.name != "__riscv_save_0"
    return True


def _is_non_async_epilogue_pc(
    metadata: UnwindMetadata | None,
    cfg_table: StaticControlFlowTable | None,
    pc: int,
) -> bool:
    """Return True when *pc* sits in an unannotated epilogue teardown before return."""
    if cfg_table is None:
        return False
    site = cfg_table.sites.get(pc)
    if site is not None and site.kind == "return":
        return True
    if metadata is None:
        return False
    sym = metadata.elf.function_containing(pc)
    if sym is None:
        return False
    sym_end = sym.start + sym.size if sym.size > 0 else pc + 16
    ret_pc: int | None = None
    for cand_pc, cand_site in cfg_table.sites.items():
        if (
            cand_site.kind == "return"
            and pc < cand_pc < sym_end
            and cand_pc - pc <= 12
            and (ret_pc is None or cand_pc < ret_pc)
        ):
            ret_pc = cand_pc
    if ret_pc is None:
        return False
    for mid_pc, mid_site in cfg_table.sites.items():
        if pc < mid_pc < ret_pc and mid_site.kind in ("call", "tail"):
            return False
    for table in metadata.cfi_tables:
        row_pc = table.row_for(pc)
        row_ret = table.row_for(ret_pc)
        if row_pc is not None and row_ret is not None and row_ret.cfa != row_pc.cfa:
            return False
    return True


def _is_arm_epilogue(
    metadata: UnwindMetadata | None,
    cfg_table: StaticControlFlowTable | None,
    pc: int,
) -> bool:
    """Recognize an unconditional return suffix without evaluating stack values."""
    if metadata is None or metadata.arch != "arm":
        return False
    elf = metadata.elf
    sym = metadata.elf.function_containing(pc)
    if sym is None:
        return False
    first_site = cfg_table.sites.get(pc) if cfg_table is not None else None
    if first_site is not None and first_site.kind == "return":
        return not first_site.conditional
    thumb = sym.thumb if sym.thumb is not None else cpu_of(elf).isa != "armv7-a"
    if thumb and _in_it_shadow(elf, sym.start, pc, sym.end):
        return False

    decode = decode_thumb if thumb else decode_arm
    end = min(sym.end, pc + MAX_EPILOGUE_BYTES)
    popped: set[int] = set()
    for _ in range(MAX_EPILOGUE_LOOKAHEAD):
        site = cfg_table.sites.get(pc) if cfg_table is not None else None
        if site is not None and (site.conditional or site.kind == "call"):
            return False
        if site is not None and site.kind == "return":
            return True
        insn = decode(elf, pc, end)
        if isinstance(insn, str) or insn.operands.get("cond", "al") != "al":
            return False
        mnemonic, operands = insn.mnemonic, insn.operands
        rn, rd, rm = operands.get("rn"), operands.get("rd"), operands.get("rm")
        dest = operands.get("rd", operands.get("rt"))
        if mnemonic == "bx":
            return rm == 14 or (thumb and rm in (0, 1, 2, 3) and rm in popped)
        if mnemonic == "mov" and rd == 15:
            return rm == 14 and not operands.get("set_flags")
        if site is not None and site.kind == "tail":
            return False
        if mnemonic in {"pop", "ldmia"}:
            if mnemonic == "ldmia" and (
                rn != 13 or not operands.get("wback") or operands.get("user_bank")
            ):
                return False
            reglist = int(operands["reglist"])
            if reglist & (0x100 if mnemonic == "pop" else 1 << 15):
                return True
            popped.update(reg for reg in range(4) if reglist & (1 << reg))
        elif mnemonic == "ldr_post" or (mnemonic == "ldr" and not operands.get("pre")):
            if rn != 13 or dest == 13 or operands.get("byte") or operands.get("wback"):
                return False
            if dest == 15:
                return True
            if isinstance(dest, int):
                popped.add(dest)
        elif mnemonic == "vldmia":
            if rn != 13 or (not thumb and not operands.get("wback")):
                return False
        elif mnemonic == "add_sp":
            pass
        elif dest == 13:
            if not (
                (
                    mnemonic in {"add", "addw", "sub", "subw"}
                    and ("imm" in operands or "immediate" in operands)
                    and (rn in (7, 11) or (rn == 13 and mnemonic in {"add", "addw"}))
                )
                or (mnemonic == "mov" and rm in (7, 11))
            ):
                return False
        elif mnemonic == "mov" and isinstance(rm, int) and isinstance(rd, int):
            if rm in popped:
                popped.add(rd)
            else:
                popped.discard(rd)
        elif mnemonic != "nop":
            if (
                dest not in (0, 1, 2, 3, 12)
                or mnemonic.startswith(("str", "stm"))
                or mnemonic == "mrs"
                or operands.get("wback")
            ):
                return False
            popped.discard(int(dest))
        pc += insn.size
    return False


def _non_async_gap_bucket(
    policy: OracleCellPolicy,
    metadata: UnwindMetadata | None,
    cfg_table: StaticControlFlowTable | None,
    pc: int,
) -> str | None:
    if policy.has_async_unwind_tables:
        return None
    if policy.arch == "riscv" and _is_non_async_epilogue_pc(metadata, cfg_table, pc):
        return "non-async-epilogue-gap"
    if (
        policy.arch == "arm"
        and metadata is not None
        and not _ehabi_covers_pc(metadata, pc)
        and _is_arm_epilogue(metadata, cfg_table, pc)
    ):
        return "arm-epilogue-no-exidx"
    return None


def _is_ehabi_only_entry_or_branch_gap(
    metadata: UnwindMetadata | None,
    cfg_table: StaticControlFlowTable | None,
    pc: int,
) -> bool:
    if metadata is None:
        return False
    sym = metadata.elf.function_containing(pc)
    if sym is None:
        return False
    if not _ehabi_covers_pc(metadata, pc):
        return True
    site = cfg_table.sites.get(pc) if cfg_table is not None else None
    return (
        pc - sym.start <= 12
        or (site is not None and (site.kind == "tail" or site.conditional))
    ) and not _is_arm_epilogue(metadata, cfg_table, pc)


def classify_evaluation(
    evaluation: SnapshotEvaluation,
    policy: OracleCellPolicy,
    *,
    metadata: UnwindMetadata | None = None,
    cfg_table: StaticControlFlowTable | None = None,
) -> OracleVerdict:
    """Classify one ``SnapshotEvaluation`` against *policy* and dynamic shadow stack."""
    snapshot = evaluation.snapshot
    if evaluation.exception is not None or evaluation.result is None:
        exc_name = (
            type(evaluation.exception).__name__
            if evaluation.exception is not None
            else "MissingResult"
        )
        return OracleVerdict(
            classification="defect",
            bucket="uncaught-exception",
            detail=f"{exc_name}: {evaluation.exception}",
            stop_reason="exception",
        )

    stats = evaluation.reader_stats
    if stats.oob_attempts > 0 or stats.oversize_attempts > 0:
        return OracleVerdict(
            classification="defect",
            bucket="memory-budget-violation",
            detail=(
                f"oob_attempts={stats.oob_attempts} "
                f"oversize_attempts={stats.oversize_attempts}"
            ),
            stop_reason=evaluation.result.stop_reason,
        )

    result = evaluation.result
    if not result.frames:
        return OracleVerdict(
            classification="defect",
            bucket="empty-frames",
            detail="unwind_chain returned empty frames",
            stop_reason=result.stop_reason,
        )

    if len(result.frames) > policy.max_depth or len(result.frames) > MAX_FRAMES:
        return OracleVerdict(
            classification="defect",
            bucket="depth-budget-violation",
            detail=f"returned {len(result.frames)} frames (limit {policy.max_depth})",
            stop_reason=result.stop_reason,
        )

    arch = policy.arch
    norm_seed = _normalize(snapshot.stop_pc, arch)
    if _normalize(result.frames[0].pc, arch) != norm_seed:
        return OracleVerdict(
            classification="defect",
            bucket="seed-pc-mismatch",
            detail=(f"frame 0 PC {result.frames[0].pc:#x} != seed {norm_seed:#x}"),
            stop_reason=result.stop_reason,
            mismatch_index=0,
            expected_pc=norm_seed,
            actual_pc=result.frames[0].pc,
        )

    expected_callers = tuple(_normalize(pc, arch) for pc in snapshot.expected_callers)
    for idx, frame in enumerate(result.frames[1:], start=1):
        prev_pc = result.frames[idx - 1].address_in_block
        if frame.method == "frame-pointer" and (
            not policy.allow_frame_pointer
            or policy.target == "armv7a-a32"
            or (
                policy.expects_unwind_tables
                and policy.strip_mode == "full"
                and _metadata_covers_pc(metadata, prev_pc)
            )
        ):
            return OracleVerdict(
                classification="defect",
                bucket="illegal-fp-fallback",
                detail=f"frame {idx} used frame-pointer illegally at {prev_pc:#x}",
                stop_reason=result.stop_reason,
                mismatch_index=idx,
            )

        if idx - 1 >= len(expected_callers):
            return OracleVerdict(
                classification="defect",
                bucket="extra-frames",
                detail=(
                    f"frame {idx} ({frame.pc:#x}) exceeds shadow stack depth "
                    f"{len(expected_callers)}"
                ),
                stop_reason=result.stop_reason,
                mismatch_index=idx,
                actual_pc=frame.pc,
            )

        expected_pc = expected_callers[idx - 1]
        actual_pc = _normalize(frame.pc, arch)
        if actual_pc != expected_pc:
            if (
                idx == 1
                and frame.method == "frame-pointer"
                and _is_libgcc_uncovered(metadata, prev_pc)
            ):
                return OracleVerdict(
                    classification="expected_fail_closed",
                    bucket="libgcc-no-unwind-info",
                    detail=f"uncovered libgcc helper at {prev_pc:#x} skipped by frame-pointer",
                    stop_reason=result.stop_reason,
                )
            if (
                policy.expects_save_restore
                and idx >= 1
                and _is_save_restore_shared_fde_pc(metadata, snapshot, snapshot.stop_pc)
            ):
                return OracleVerdict(
                    classification="expected_fail_closed",
                    bucket="libgcc-save-restore-shared-fde",
                    detail=f"libgcc shared save/restore FDE mismatch at {snapshot.stop_pc:#x}",
                    stop_reason=result.stop_reason,
                )
            if (
                idx == 1
                and policy.strip_mode == "no-debug-frame"
                and policy.arch == "arm"
                and _is_ehabi_only_entry_or_branch_gap(metadata, cfg_table, prev_pc)
            ):
                return OracleVerdict(
                    classification="expected_fail_closed",
                    bucket="ehabi-only-debug-frame-gap",
                    detail=f"EHABI-only entry or branch divergence at {prev_pc:#x}",
                    stop_reason=result.stop_reason,
                )
            if (
                idx == 1
                and (
                    bucket := _non_async_gap_bucket(
                        policy, metadata, cfg_table, prev_pc
                    )
                )
                is not None
            ):
                return OracleVerdict(
                    classification="expected_fail_closed",
                    bucket=bucket,
                    detail=(
                        f"epilogue teardown without -fasynchronous-unwind-tables at {prev_pc:#x}"
                    ),
                    stop_reason=result.stop_reason,
                )
            return OracleVerdict(
                classification="defect",
                bucket="wrong-caller-pc",
                detail=(
                    f"frame {idx} recovered {actual_pc:#x}, expected {expected_pc:#x}"
                ),
                stop_reason=result.stop_reason,
                mismatch_index=idx,
                expected_pc=expected_pc,
                actual_pc=actual_pc,
            )

    norm_root = _normalize(snapshot.root_sentinel_pc, arch)
    if result.complete:
        if (
            result.truncated
            or result.stop_reason != policy.root_reason
            or _normalize(result.frames[-1].pc, arch) != norm_root
            or len(result.frames) - 1 != len(expected_callers)
        ):
            return OracleVerdict(
                classification="defect",
                bucket="false-completeness",
                detail=(
                    f"complete=True with stop_reason={result.stop_reason!r}, "
                    f"frames={len(result.frames) - 1}, expected={len(expected_callers)}, "
                    f"last_pc={result.frames[-1].pc:#x}, root={norm_root:#x}"
                ),
                stop_reason=result.stop_reason,
            )
        has_tail_elision = any(
            frame.tail_elided_pcs for frame in snapshot.shadow_frames
        )
        return OracleVerdict(
            classification="pass",
            bucket=(
                "epilogue"
                if any(frame.method == "epilogue" for frame in result.frames)
                else "tail-call-elided"
                if has_tail_elision
                else "clean"
            ),
            detail="complete unwind matches dynamic shadow stack",
            stop_reason=result.stop_reason,
        )

    reason = result.stop_reason
    if reason == "max-depth":
        if (
            result.truncated
            and len(result.frames) == policy.max_depth
            and len(expected_callers) + 1 > policy.max_depth
        ):
            return OracleVerdict(
                classification="expected_fail_closed",
                bucket="max-depth-truncation",
                detail=f"bounded walk stopped at max-depth ({policy.max_depth})",
                stop_reason=reason,
            )
        return OracleVerdict(
            classification="defect",
            bucket="false-max-depth",
            detail=f"max-depth reported prematurely at {len(result.frames)} frames",
            stop_reason=reason,
        )

    if reason == "loop" and not policy.is_negative_or_mutation:
        return OracleVerdict(
            classification="defect",
            bucket="spurious-loop",
            detail="silent loop detected on acyclic stack",
            stop_reason=reason,
        )

    if policy.is_negative_or_mutation and reason.startswith(
        (
            "cfi-",
            "eh-",
            "ehabi-",
            "no-unwind-info",
            "fp-",
            "leaf-",
            "return-address-",
            "no-progress",
            "stack-",
        )
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="metadata-mutation-refusal",
            detail=f"negative/mutation cell failed closed with {reason}",
            stop_reason=reason,
        )

    if (
        arch == "arm"
        and len(result.frames) == 1
        and metadata is not None
        and _ehabi_covers_pc(metadata, norm_seed)
        and _is_arm_epilogue(metadata, cfg_table, norm_seed)
    ):
        return OracleVerdict(
            classification="defect",
            bucket="unexpected-unwind-refusal",
            detail=f"covered Arm epilogue at {norm_seed:#x} stopped with {reason}",
            stop_reason=reason,
        )

    if reason == "cfi-expression-register-location":
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="cfi-expression-register-location",
            detail="DWARF DW_OP_reg*/DW_OP_regx location refused fail-closed",
            stop_reason=reason,
        )

    if (
        policy.strip_mode in ("stripped", "no-exidx", "no-eh-frame")
        or not policy.expects_unwind_tables
    ) and (
        reason
        in (
            "no-unwind-info",
            "ehabi-cantunwind",
            "return-address-outside-code",
            "return-address-zero",
            "stack-overflow",
        )
        or reason.startswith(("fp-", "leaf-"))
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="stripped-unwind-gap",
            detail=f"stripped/no-unwind cell stopped fail-closed with {reason}",
            stop_reason=reason,
        )

    failing_pc = result.frames[-1].address_in_block
    if (
        policy.strip_mode == "no-debug-frame"
        and policy.arch == "arm"
        and (
            _is_ehabi_only_entry_or_branch_gap(metadata, cfg_table, failing_pc)
            or (metadata is None and reason == "ehabi-no-matching-function")
            or (
                len(result.frames) >= 2
                and result.frames[1].method == "ehabi"
                and _is_ehabi_only_entry_or_branch_gap(metadata, cfg_table, norm_seed)
            )
        )
        and (
            reason
            in (
                "no-unwind-info",
                "ehabi-no-matching-function",
                "ehabi-cantunwind",
                "ehabi-prologue-unexecuted",
                "eh-memory-error",
                "ehabi-zero-return-address",
                "return-address-outside-code",
            )
            or reason.startswith(("fp-", "leaf-"))
        )
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="ehabi-only-debug-frame-gap",
            detail=f"EHABI-only cell stopped on missing .debug_frame gap ({reason})",
            stop_reason=reason,
        )

    failing_sym = metadata.elf.function_containing(failing_pc) if metadata else None
    if (
        policy.expects_save_restore
        and reason == "no-unwind-info"
        and _is_save_restore_helper_gap(metadata, failing_pc)
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="libgcc-save-restore-no-cfi",
            detail=f"stripped libgcc save/restore helper at {failing_pc:#x}",
            stop_reason=reason,
        )

    if (
        policy.expects_save_restore
        and reason
        in (
            "cfi-stack-overflow",
            "cfi-return-address-missing",
            "return-address-outside-code",
            "return-address-zero",
        )
        and (
            _is_save_restore_shared_fde_pc(metadata, snapshot, failing_pc)
            or _is_save_restore_shared_fde_pc(metadata, snapshot, snapshot.stop_pc)
        )
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="libgcc-save-restore-shared-fde",
            detail=f"libgcc shared save/restore FDE stopped with {reason} at {failing_pc:#x}",
            stop_reason=reason,
        )

    if _is_libgcc_uncovered(metadata, failing_pc) and (
        reason
        in (
            "no-unwind-info",
            "ehabi-cantunwind",
            "return-address-outside-code",
            "return-address-zero",
        )
        or reason.startswith(("fp-", "leaf-"))
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="libgcc-no-unwind-info",
            detail=f"uncovered libgcc helper stopped fail-closed with {reason}",
            stop_reason=reason,
        )

    if (
        failing_sym is not None
        and failing_sym.name == "fuzz_asm_nonscalar_leaf"
        and (
            reason
            in (
                "no-unwind-info",
                "ehabi-cantunwind",
                "return-address-outside-code",
                "return-address-zero",
            )
            or reason.startswith(("fp-", "leaf-"))
        )
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="nonscalar-asm-leaf",
            detail=f"non-scalar assembly leaf refused fail-closed ({reason})",
            stop_reason=reason,
        )

    if (
        failing_sym is not None
        and failing_sym.name == "fuzz_asm_scalar_leaf"
        and reason == "ehabi-cantunwind"
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket="ehabi-cantunwind-sentinel",
            detail=f"linker cantunwind sentinel at {failing_sym.name}",
            stop_reason=reason,
        )

    if (
        len(result.frames) == 1
        and reason
        in (
            "cfi-stack-overflow",
            "eh-memory-error",
            "return-address-outside-code",
            "return-address-zero",
            "ehabi-zero-return-address",
        )
        and (bucket := _non_async_gap_bucket(policy, metadata, cfg_table, norm_seed))
        is not None
    ):
        return OracleVerdict(
            classification="expected_fail_closed",
            bucket=bucket,
            detail=f"epilogue site without -fasynchronous-unwind-tables ({reason})",
            stop_reason=reason,
        )

    return OracleVerdict(
        classification="defect",
        bucket="unexpected-unwind-refusal",
        detail=f"unexpected early refusal ({reason}) on covered cell {policy.cell_id}",
        stop_reason=reason,
    )
