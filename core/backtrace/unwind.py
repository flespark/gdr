"""Bounded, read-only task stack unwinding over ELF unwind metadata (pure).

The driver consumes :mod:`core.backtrace.unwind_ehabi` and :mod:`core.backtrace.unwind_cfi`
tables. Arm epilogue proofs recover caller state when metadata describes a stack
that the epilogue has dismantled. Instruction-proven leaf returns and validated
frame-pointer chains handle clean uncovered PCs. The driver never calls an
inferior function or writes target memory. Every ordinary frame preserves or
advances SP inside the current stack segment. Crossing to another segment
requires an architecture-owned exception transition proof. The driver bounds
walk depth and reports malformed or unsupported records as stop reasons.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from ..elf import (
    EM_RISCV,
    MAX_FRAMES,
    Arch,
    CodeSymbol,
    ElfImage,
    Endian,
    Method,
    Reader,
    RegisterConvention,
    convention_for_arch,
)
from ..insn_arm import ArmInstruction, decode_arm
from ..insn_thumb import ThumbInstruction, decode_thumb
from ..stack_frame_parser import read_block as read_block
from ..stack_frame_parser import read_slot as read_slot
from .unwind_cfi import (
    CfaRule,
    CfiRow,
    CfiTable,
    EncodedPointerContext,
    RegisterRule,
    parse_cfi_section,
)
from .unwind_ehabi import EhabiTable, parse_ehabi, unwind_ehabi
from .unwind_epilogue import unwind_arm_epilogue
from .unwind_expr import evaluate_cfi_expression
from .unwind_leaf import prove_leaf_return
from .unwind_segments import (
    MAX_EXCEPTION_DEPTH,
    MAX_EXCEPTION_READ_BYTES,
    ExceptionBudget,
    ExceptionDetector,
    ExceptionHook,
    ExceptionTransitionContext,
    ExceptionTransitionResult,
    SegmentTransition,
    StackSegment,
    TransitionGuard,
)

# ---------------------------------------------------------------------------
# Unwind driver
# ---------------------------------------------------------------------------

_STALE_EHABI_ERRORS = {
    "eh-memory-error",
    "eh-stack-overflow",
    "eh-stack-underflow",
    "eh-no-progress",
    "ehabi-zero-return-address",
    "ehabi-set-vsp-unsupported",
}
_STALE_CFI_ERRORS = {
    "cfi-memory-error",
    "cfi-stack-overflow",
    "cfi-stack-underflow",
    "cfi-no-progress",
    "cfi-return-address-missing",
}
_FrameState = tuple[dict[int, int], int, int]


@dataclass(frozen=True)
class SeedFrame:
    """The first frame of a task: registers decoded by the RTOS adapter.

    ``process_sp``, ``exception_number`` and ``at_exception_entry`` describe a
    live handler seed; a saved task seed leaves them unset.
    """

    pc: int
    sp: int
    regs: Mapping[int, int]
    source: str = "saved"
    root_pc: int | None = None
    root_reason: str = "task-entry"
    process_sp: int | None = None
    exception_number: int | None = None
    at_exception_entry: bool = False


@dataclass(frozen=True)
class UnwindFrame:
    """One recovered frame; ``method`` names the evidence that produced it."""

    index: int
    pc: int
    method: Method
    lookup_pc: int | None = None
    segment: str | None = None
    evidence: tuple[str, ...] = ()

    @property
    def address_in_block(self) -> int:
        """Return the metadata/symbol address, retaining the raw resume PC."""
        return self.pc if self.lookup_pc is None else self.lookup_pc


@dataclass(frozen=True)
class UnwindResult:
    """A bounded backtrace and the exact reason it stopped."""

    frames: tuple[UnwindFrame, ...]
    stop_reason: str
    complete: bool
    truncated: bool
    seed_source: str
    method: str
    segments: tuple[StackSegment, ...] = ()
    transitions: tuple[SegmentTransition, ...] = ()


@dataclass(frozen=True)
class UnwindMetadata:
    """All metadata sources for one ELF image, in preference order."""

    elf: ElfImage
    arch: Arch
    cfi_tables: tuple[CfiTable, ...]
    ehabi: EhabiTable | None
    return_register: int
    frame_pointer_register: int | None

    @classmethod
    def from_elf(
        cls,
        elf: ElfImage,
        *,
        pointer_context: EncodedPointerContext | None = None,
    ) -> UnwindMetadata:
        """Build every available source; an absent source stays ``None``.

        ``pointer_context`` is only passed through to CFI parsing; the ELF
        sections do not provide the ABI's ``.got``/``.eh_frame_hdr`` data base,
        so non-PC-relative encodings stay unavailable unless the caller
        supplies explicit bases.
        """
        arch: Arch = "riscv" if elf.machine == EM_RISCV else "arm"
        convention = convention_for_arch(arch)
        cfi_tables: list[CfiTable] = []
        for name, is_eh in ((".eh_frame", True), (".debug_frame", False)):
            section = elf.section(name)
            if section is None or not section.data:
                continue
            hdr_source, hdr_error = elf.eh_frame_hdr_source() if is_eh else (None, None)
            cfi_tables.append(
                parse_cfi_section(
                    section.data,
                    section_address=section.address,
                    address_size=elf.pointer_size,
                    endian=elf.endian,
                    is_eh_frame=is_eh,
                    pointer_context=pointer_context,
                    eh_frame_hdr=hdr_source,
                    eh_frame_hdr_error=hdr_error,
                )
            )
        ehabi = None
        exidx = elf.section(".ARM.exidx")
        if arch == "arm" and exidx is not None and exidx.data:
            ehabi = parse_ehabi(
                exidx.data,
                section_address=exidx.address,
                read_at=elf.read_at,
                text_end=elf.code_end(),
                endian=elf.endian,
            )
        return cls(
            elf=elf,
            arch=arch,
            cfi_tables=tuple(cfi_tables),
            ehabi=ehabi,
            return_register=convention.return_register,
            frame_pointer_register=convention.frame_pointer_register,
        )

    def available(self) -> bool:
        """Whether any table can cover a PC (frame pointers may still work)."""
        return bool(self.ehabi) or any(self.cfi_tables)


_read_value = read_slot


class _RecoveredRegisters(dict[int, int]):
    """Keep unavailable-register reasons outside the readable register values."""

    def __init__(self, regs: Mapping[int, int]) -> None:
        super().__init__(regs)
        self.unavailable: dict[int, str] = (
            dict(regs.unavailable) if isinstance(regs, _RecoveredRegisters) else {}
        )


def _register_failure(regs: Mapping[int, int], register: int, default: str) -> str:
    if isinstance(regs, _RecoveredRegisters):
        return regs.unavailable.get(register, default)
    return default


def _rule_value(
    rule: RegisterRule,
    *,
    cfa: int,
    regs: Mapping[int, int],
    read: Reader,
    ptr_size: int,
    endian: Endian,
    stack_low: int | None,
    stack_high: int | None,
    register_count: int | None = None,
) -> tuple[int | None, str | None]:
    if rule.kind == "same":
        return None, None
    if rule.kind == "undefined":
        return None, "cfi-register-undefined"
    if rule.kind == "register":
        source = rule.register
        if source is None or source not in regs:
            if source is not None:
                return None, _register_failure(
                    regs, source, "cfi-register-source-missing"
                )
            return None, "cfi-register-source-missing"
        return regs[source], None
    if rule.kind in ("expression", "val_expression"):
        if rule.expression is None:
            return None, "cfi-expression-missing"
        result = evaluate_cfi_expression(
            rule.expression,
            registers=regs,
            initial_stack=(cfa,),
            read=read,
            address_size=ptr_size,
            endian=endian,
            purpose="value" if rule.kind == "val_expression" else "address",
            stack_low=stack_low,
            stack_high=stack_high,
            register_limit=register_count,
            register_failure=lambda register: _register_failure(
                regs, register, "cfi-expression-register-missing"
            ),
        )
        if isinstance(result, str):
            return None, result
        if rule.kind == "val_expression":
            return result, None
        value = _read_value(
            read,
            result,
            ptr_size,
            endian,
            stack_low=stack_low,
            stack_high=stack_high,
        )
        if value is None:
            return None, "cfi-memory-error"
        return value, None
    if rule.kind == "val_offset":
        return cfa + rule.value, None
    value = _read_value(
        read,
        cfa + rule.value,
        ptr_size,
        endian,
        stack_low=stack_low,
        stack_high=stack_high,
    )
    if value is None:
        return None, "cfi-memory-error"
    return value, None


def _is_ignored_fp_register(register: int, *, sp_register: int) -> bool:
    if sp_register == 13:
        return 64 <= register <= 95 or 256 <= register <= 287
    if sp_register == 2:
        return 32 <= register <= 63
    return False


def _unwind_cfi(
    row: CfiRow,
    *,
    regs: Mapping[int, int],
    sp: int,
    read: Reader,
    ptr_size: int,
    endian: Endian,
    return_register: int,
    sp_register: int,
    stack_low: int | None,
    stack_high: int | None,
) -> tuple[_RecoveredRegisters, int, int] | str:
    if row.error is not None:
        return row.error
    return_register = (
        row.return_register if row.return_register is not None else return_register
    )
    register_count = 16 if sp_register == 13 else 32
    return_rule = row.registers.get(return_register)
    if (
        return_register < 0
        or return_register == sp_register
        or (
            return_register >= register_count
            and (return_rule is None or return_rule.kind == "same")
        )
    ):
        return "cfi-return-register-unsupported"
    if return_rule is not None and return_rule.kind == "undefined":
        return "cfi-return-address-undefined"
    if row.cfa.expression is None:
        if row.cfa.register is None:
            return "cfi-no-cfa"
        if not 0 <= row.cfa.register < register_count:
            return "cfi-cfa-register-unsupported"
    elif row.cfa.register is not None or row.cfa.offset:
        return "cfi-cfa-rule-invalid"
    for register, rule in row.registers.items():
        if (
            _is_ignored_fp_register(register, sp_register=sp_register)
            and register != return_register
        ):
            continue
        if (not 0 <= register < register_count and register != return_register) or (
            rule.register is not None and not 0 <= rule.register < register_count
        ):
            return "cfi-register-unsupported"
    if row.cfa.expression is not None:
        cfa_result = evaluate_cfi_expression(
            row.cfa.expression,
            registers=regs,
            read=read,
            address_size=ptr_size,
            endian=endian,
            purpose="cfa",
            stack_low=stack_low,
            stack_high=stack_high,
            register_limit=register_count,
            register_failure=lambda register: _register_failure(
                regs, register, "cfi-expression-register-missing"
            ),
        )
        if isinstance(cfa_result, str):
            return cfa_result
        cfa = cfa_result
    else:
        cfa_register = row.cfa.register
        if cfa_register is None:
            return "cfi-no-cfa"
        cfa_base = regs.get(cfa_register)
        if cfa_base is None:
            return _register_failure(regs, cfa_register, "cfi-cfa-register-missing")
        cfa = cfa_base + row.cfa.offset
    if cfa < sp:
        return "cfi-no-progress"
    if stack_low is not None and cfa < stack_low:
        return "cfi-stack-underflow"
    if stack_high is not None and cfa > stack_high:
        return "cfi-stack-overflow"
    new_regs = _RecoveredRegisters(regs)
    for register, rule in row.registers.items():
        if (
            _is_ignored_fp_register(register, sp_register=sp_register)
            and register != return_register
        ):
            continue
        value, failure = _rule_value(
            rule,
            cfa=cfa,
            regs=regs,
            read=read,
            ptr_size=ptr_size,
            endian=endian,
            stack_low=stack_low,
            stack_high=stack_high,
            register_count=register_count,
        )
        if failure is not None:
            if register == return_register:
                return failure
            new_regs.pop(register, None)
            new_regs.unavailable[register] = failure
            continue
        if value is not None:
            new_regs[register] = value
            new_regs.unavailable.pop(register, None)
    return_rule = row.registers.get(return_register)
    if return_rule is None or return_rule.kind == "same":
        caller_pc = regs.get(return_register)
    else:
        caller_pc, failure = _rule_value(
            return_rule,
            cfa=cfa,
            regs=regs,
            read=read,
            ptr_size=ptr_size,
            endian=endian,
            stack_low=stack_low,
            stack_high=stack_high,
            register_count=register_count,
        )
        if failure is not None:
            return failure
    if caller_pc is None:
        return _register_failure(regs, return_register, "cfi-return-address-missing")
    if return_register < register_count:
        new_regs[return_register] = caller_pc
    else:
        new_regs.pop(return_register, None)
    new_regs[sp_register] = cfa
    new_regs.unavailable.pop(return_register, None)
    new_regs.unavailable.pop(sp_register, None)
    return new_regs, cfa, caller_pc


def _unwind_frame_pointer(
    *,
    arch: Arch,
    regs: Mapping[int, int],
    sp: int,
    read: Reader,
    ptr_size: int,
    endian: Endian,
    frame_pointer_register: int | None,
    stack_low: int | None,
    stack_high: int | None,
) -> tuple[_RecoveredRegisters, int, int] | str:
    if frame_pointer_register is None:
        return "fp-register-missing"
    if frame_pointer_register not in regs:
        return _register_failure(regs, frame_pointer_register, "fp-register-missing")
    frame_pointer = regs[frame_pointer_register]
    if frame_pointer <= 0 or frame_pointer % ptr_size != 0:
        return "fp-misaligned"
    if stack_low is not None and frame_pointer < stack_low:
        return "fp-stack-underflow"
    if stack_high is not None and frame_pointer + ptr_size * 2 > stack_high:
        return "fp-stack-overflow"
    if arch == "riscv":
        if frame_pointer <= sp:
            return "fp-no-progress"
        caller_pc = _read_value(
            read,
            frame_pointer - ptr_size,
            ptr_size,
            endian,
            stack_low=stack_low,
            stack_high=stack_high,
        )
        caller_fp = _read_value(
            read,
            frame_pointer - 2 * ptr_size,
            ptr_size,
            endian,
            stack_low=stack_low,
            stack_high=stack_high,
        )
        caller_sp = frame_pointer
    else:
        if frame_pointer < sp:
            return "fp-below-sp"
        caller_fp = _read_value(
            read,
            frame_pointer,
            ptr_size,
            endian,
            stack_low=stack_low,
            stack_high=stack_high,
        )
        caller_pc = _read_value(
            read,
            frame_pointer + ptr_size,
            ptr_size,
            endian,
            stack_low=stack_low,
            stack_high=stack_high,
        )
        caller_sp = frame_pointer + 2 * ptr_size
    if not caller_pc or caller_fp is None:
        return "fp-memory-error"
    if caller_sp <= sp:
        return "fp-no-progress"
    convention = convention_for_arch(arch)
    new_regs = _RecoveredRegisters(regs)
    new_regs[frame_pointer_register] = caller_fp
    new_regs[convention.sp_register] = caller_sp
    new_regs.unavailable.pop(frame_pointer_register, None)
    new_regs.unavailable.pop(convention.sp_register, None)
    return new_regs, caller_sp, caller_pc


def _lookup_cfi_row(
    cfi_tables: Sequence[CfiTable], lookup_pc: int
) -> tuple[CfiRow | None, list[str], bool]:
    """Return the first valid CFI row for *lookup_pc*, parse failures, and row-error flag."""
    failures: list[str] = []
    saw_row_error = False
    for table in cfi_tables:
        row = table.row_for(lookup_pc)
        if row is not None:
            if row.error is not None:
                saw_row_error = True
                failures.append(row.error)
                continue
            return row, failures, saw_row_error
        if table.error is not None:
            failures.append(table.error)
    return None, failures, saw_row_error


def _caller_position(
    state: _FrameState, convention: RegisterConvention
) -> tuple[int, int]:
    return state[1], convention.normalize_pc(state[2])


def _cfi_return_rules(
    row: CfiRow, return_register: int
) -> tuple[CfaRule, int, RegisterRule | None]:
    register = (
        row.return_register if row.return_register is not None else return_register
    )
    return row.cfa, register, row.registers.get(register)


_EHABI_PRE_PROLOGUE_MAX_INSTRUCTIONS = 8
_EHABI_PRE_PROLOGUE_MAX_BYTES = 24
_ARM_SP_REGISTER = 13
_ARM_LR_REGISTER = 14
_ARM_PC_REGISTER = 15
_EHABI_PRE_PROLOGUE_FLAG_TESTS = frozenset(("cmn", "cmp", "teq", "tst", "tst_imm"))
_EHABI_PRE_PROLOGUE_SCALARS = frozenset(
    (
        "adc",
        "adcs",
        "add",
        "add_imm",
        "adds",
        "addw",
        "and",
        "and_imm",
        "ands",
        "asrs",
        "bic",
        "bic_imm",
        "bics",
        "clz",
        "eor",
        "eors",
        "ldr",
        "ldr_imm",
        "ldr_literal",
        "ldr_reg",
        "lsls",
        "lsrs",
        "rors",
        "mov",
        "mov_imm",
        "movt",
        "movw",
        "muls",
        "mvn",
        "mvns",
        "nop",
        "orn",
        "orr",
        "orr_imm",
        "orrs",
        "rsb",
        "rsbs",
        "rsc",
        "sbc",
        "sbcs",
        "sub",
        "subs",
        "subw",
        "sxtb",
        "sxth",
        "uxtb",
        "uxth",
    )
)


def _is_pre_prologue_scalar(
    instruction: ArmInstruction | ThumbInstruction,
) -> bool:
    """Whether one decoded instruction provably preserves SP, LR, and stack bytes.

    Admits only unconditional flag tests and allowlisted scalar or load forms
    whose destination register is neither SP, LR, nor PC; the A32 ``ldr`` form
    must additionally avoid register writeback. Everything else, including
    unknown encodings, fails closed.
    """
    mnemonic = instruction.mnemonic
    operands = instruction.operands
    if operands.get("cond") not in ("al", "unconditional", None):
        return False
    if mnemonic in _EHABI_PRE_PROLOGUE_FLAG_TESTS:
        return True
    if mnemonic not in _EHABI_PRE_PROLOGUE_SCALARS:
        return False
    if mnemonic == "ldr" and (
        operands.get("pre") is not True or operands.get("wback") is not False
    ):
        return False
    destination = operands.get("rd", operands.get("rt"))
    return isinstance(destination, int) and destination not in (
        _ARM_SP_REGISTER,
        _ARM_LR_REGISTER,
        _ARM_PC_REGISTER,
    )


def _is_arm_ehabi_pre_prologue(
    elf: ElfImage, symbol: CodeSymbol, lookup_pc: int
) -> bool:
    """Whether the span ``[symbol.start, lookup_pc)`` proves an entry-state PC.

    The span qualifies when it is empty or decodes completely into
    SP/LR-preserving scalar instructions within the instruction and byte
    budgets, without crossing a literal-pool anchor, switching ISA state, or
    leaving any byte undecoded. Register state at such a *lookup_pc* equals
    function entry, where a post-prologue EHABI program cannot apply. Reads
    ELF file bytes only; every refusal is a fail-closed ``False``.
    """
    span = lookup_pc - symbol.start
    if span == 0:
        return True
    if span < 0 or span > _EHABI_PRE_PROLOGUE_MAX_BYTES:
        return False
    if symbol.thumb is False:
        decode, mode_anchor = decode_arm, "$t"
    elif symbol.thumb is True:
        decode, mode_anchor = decode_thumb, "$a"
    else:
        return False
    for name, address in elf.anchors:
        if symbol.start <= address < lookup_pc and name.startswith("$d"):
            return False
        if symbol.start < address < lookup_pc and name.startswith(mode_anchor):
            return False
    address = symbol.start
    for _ in range(_EHABI_PRE_PROLOGUE_MAX_INSTRUCTIONS):
        if address == lookup_pc:
            return True
        instruction = decode(elf, address, lookup_pc)
        if isinstance(instruction, str) or not _is_pre_prologue_scalar(instruction):
            return False
        address += instruction.size
    return address == lookup_pc


def unwind_chain(
    seed: SeedFrame,
    metadata: UnwindMetadata | None,
    *,
    read: Reader,
    max_depth: int = 32,
    stack_low: int | None = None,
    stack_high: int | None = None,
    allow_frame_pointer: bool = True,
    is_code: Callable[[int], bool] | None = None,
    segments: Sequence[StackSegment] | None = None,
    current_segment: str | None = None,
    exception_detector: ExceptionDetector | None = None,
    exception_hook: ExceptionHook | None = None,
    exception_guard: TransitionGuard | None = None,
    max_exception_depth: int = MAX_EXCEPTION_DEPTH,
    max_exception_bytes: int = MAX_EXCEPTION_READ_BYTES,
    stkalign: bool = True,
) -> UnwindResult:
    """Walk a seed frame through metadata, bounded by *max_depth*.

    The first frame is the seed exactly as the RTOS adapter decoded it.  Each
    further frame must either stay inside the current stack segment or cross
    only through an architecture hook that proves and decodes an exception
    frame.  Ordinary steps must not decrease the stack pointer, must stay
    inside the current segment and be produced by metadata, an instruction
    proof or a validated frame-pointer record. Repeated segment/PC/SP triples are loops.
    ``complete`` requires the adapter's independently supplied root or exit
    sentinel; other termination is partial.

    Args:
        seed: Decoded PC/SP/registers and the optional task entry.
        metadata: Parsed ELF tables; ``None`` permits only a frame-pointer walk.
        read: Bounded target-memory reader ``(address, size) -> bytes|None``.
        max_depth: Maximum returned frames, clamped to ``1..MAX_FRAMES``.
        stack_low: Lowest valid stack byte, or ``None`` when unknown.
        stack_high: One-past-highest valid stack byte, or ``None``.
        allow_frame_pointer: Permit the validated frame-pointer fallback.
        is_code: Executable-address predicate; defaults to the ELF text ranges.
        segments: Optional typed stack segments.  When present, the segment
            bounds replace *stack_low*/*stack_high* for ordinary steps.
        current_segment: Identity of the seed's segment in *segments*.
        exception_detector: Whether a raw return value is an exception-return
            candidate; no candidate is ever decoded without this hook.
        exception_hook: Architecture-owned proof/decoder for one transition.
        exception_guard: Optional policy hook returning a stop reason for a
            proven interrupted exception number (the adapter decides which
            exception contexts the driver must not interpret further).
        max_exception_depth: Independent maximum number of crossed frames.
        max_exception_bytes: Independent budget for exception-frame reads.
        stkalign: Whether the target enforces 8-byte exception stack alignment.

    Returns:
        Frames, the exact stop reason, completeness, truncation state and the
        typed segment/transition evidence used by the walk.
    """
    if max_depth < 1:
        max_depth = 1
    max_depth = min(max_depth, MAX_FRAMES)
    arch: Arch = metadata.arch if metadata is not None else "arm"
    convention = convention_for_arch(arch)
    ptr_size = metadata.elf.pointer_size if metadata is not None else 4
    endian: Endian = metadata.elf.endian if metadata is not None else "little"
    code = is_code or (metadata.elf.is_code if metadata is not None else None)
    if code is None:
        # Without an ELF text range there is no proof that a recovered return
        # address is executable; refuse further frames rather than guessing.
        code = lambda _address: False  # noqa: E731
    fp_register = (
        metadata.frame_pointer_register
        if metadata is not None
        else convention.frame_pointer_register
    )
    return_register = (
        metadata.return_register if metadata is not None else convention.return_register
    )
    sp_register = convention.sp_register

    segment_index: dict[str, StackSegment] = {}
    current: StackSegment | None = None
    if segments is not None:
        for segment in segments:
            if segment.ident in segment_index:
                return UnwindResult(
                    (), "segment-duplicate", False, False, seed.source, seed.source
                )
            segment_index[segment.ident] = segment
        if current_segment is None:
            return UnwindResult(
                (), "segment-unknown", False, False, seed.source, seed.source
            )
        current = segment_index.get(current_segment)
        if current is None:
            return UnwindResult(
                (), "segment-unknown", False, False, seed.source, seed.source
            )
    low = current.low if current is not None else stack_low
    high = current.high if current is not None else stack_high
    budget = ExceptionBudget(
        max_depth=max(0, max_exception_depth),
        max_bytes=max(0, max_exception_bytes),
    )
    transitions: list[SegmentTransition] = []
    process_sp = seed.process_sp

    def _result(
        frames: list[UnwindFrame],
        reason: str,
        complete: bool,
        truncated: bool,
        method: str,
    ) -> UnwindResult:
        return UnwindResult(
            tuple(frames),
            reason,
            complete,
            truncated,
            seed.source,
            method,
            tuple(segment_index.values()),
            tuple(transitions),
        )

    def _apply_transition(
        raw_pc: int,
        source_regs: Mapping[int, int],
        frame_sp: int,
        source_segment: StackSegment | None,
    ) -> ExceptionTransitionResult | str | None:
        if (
            source_segment is None
            or exception_detector is None
            or exception_hook is None
        ):
            return None
        if not exception_detector(raw_pc):
            return None
        if budget.depth >= budget.max_depth:
            return "exception-depth-exceeded"
        context = ExceptionTransitionContext(
            value=raw_pc,
            registers=source_regs,
            frame_sp=frame_sp,
            current_segment=source_segment,
            segments=segment_index,
            process_sp=process_sp,
            read=read,
            stkalign=stkalign,
            remaining_exception_bytes=budget.remaining_bytes,
            guard=exception_guard,
        )
        result = exception_hook(context)
        if result is None:
            return "exception-context-unproven"
        if isinstance(result, str):
            return result
        if result.bytes_read < 0 or result.bytes_read > budget.remaining_bytes:
            return "exception-read-budget-exceeded"
        if result.segment.low is None or result.segment.high is None:
            return "exception-target-bounds-unavailable"
        if not result.segment.contains(result.sp, 0):
            return "exception-target-outside-bounds"
        if result.pc <= 0 or not code(result.pc):
            return "exception-frame-pc-outside-code"
        existing = segment_index.get(result.segment.ident)
        if existing is not None and (
            existing.low != result.segment.low
            or existing.high != result.segment.high
            or existing.owner != result.segment.owner
            or existing.stack != result.segment.stack
            or existing.source != result.segment.source
            or existing.kind != result.segment.kind
        ):
            return "exception-context-conflict"
        budget.depth += 1
        budget.bytes += result.bytes_read
        segment_index[result.segment.ident] = result.segment
        return result

    pc = convention.normalize_pc(seed.pc)
    sp = seed.sp
    regs = dict(seed.regs)
    if pc <= 0:
        return _result([], "seed-pc-invalid", False, False, seed.source)
    if low is not None and sp < low:
        return _result([], "seed-stack-underflow", False, False, seed.source)
    if high is not None and sp > high:
        return _result([], "seed-stack-overflow", False, False, seed.source)
    if metadata is not None and not metadata.elf.is_code(pc):
        return _result([], "seed-pc-outside-code", False, False, seed.source)
    if convention.pc_register is not None:
        regs[convention.pc_register] = pc
    regs[sp_register] = sp
    frames: list[UnwindFrame] = [
        UnwindFrame(
            0,
            pc,
            "seed",
            segment=current.ident if current is not None else None,
        )
    ]
    lookup_pc = pc
    segment_key = current.ident if current is not None else ""
    seen: set[tuple[str, int, int]] = {(segment_key, pc, sp)}
    method = seed.source
    stop_reason = "no-unwind-info"
    complete = False
    truncated = False
    root_pc = (
        convention.normalize_pc(seed.root_pc) if seed.root_pc is not None else None
    )
    if root_pc is not None and pc == root_pc:
        return _result(frames, seed.root_reason, True, False, method)

    next_index = 1
    if seed.at_exception_entry and current is not None and max_depth > 1:
        raw_entry = regs.get(return_register)
        if exception_detector is None or exception_hook is None:
            return _result(frames, "exception-return-unproven", False, False, method)
        if raw_entry is None or not exception_detector(raw_entry):
            if exception_detector(pc):
                raw_entry = pc
            else:
                return _result(
                    frames, "exception-return-unproven", False, False, method
                )
        assert raw_entry is not None
        transition = _apply_transition(raw_entry, regs, sp, current)
        if isinstance(transition, str):
            return _result(frames, transition, False, False, method)
        if transition is not None:
            key = (transition.segment.ident, transition.pc, transition.sp)
            if key in seen:
                return _result(frames, "loop", False, False, method)
            seen.add(key)
            frames.append(
                UnwindFrame(
                    1,
                    transition.pc,
                    transition.method,
                    transition.pc,
                    segment=transition.segment.ident,
                )
            )
            transitions.append(
                SegmentTransition(
                    from_segment=current.ident,
                    to_segment=transition.segment.ident,
                    method=transition.method,
                    source=transition.source,
                    pc=transition.pc,
                    sp=transition.sp,
                    value=transition.value,
                    exact_pc=transition.exact_pc,
                    evidence=transition.evidence,
                )
            )
            recovered_entry = _RecoveredRegisters(transition.registers)
            if isinstance(regs, _RecoveredRegisters):
                for register, reason in regs.unavailable.items():
                    if register not in recovered_entry:
                        recovered_entry.unavailable[register] = reason
            regs = recovered_entry
            regs[sp_register] = transition.sp
            regs.unavailable.pop(sp_register, None)
            if convention.pc_register is not None:
                regs[convention.pc_register] = transition.pc
                regs.unavailable.pop(convention.pc_register, None)
            current = transition.segment
            pc = transition.pc
            lookup_pc = transition.pc
            sp = transition.sp
            method = transition.method
            next_index = 2
            if root_pc is not None and pc == root_pc:
                return _result(frames, seed.root_reason, True, False, method)

    for index in range(next_index, max_depth):
        low = current.low if current is not None else stack_low
        high = current.high if current is not None else stack_high
        attempts: list[str] = []
        has_metadata = False
        ehabi_unexecuted_prologue = False
        parse_failures: list[str] = []
        exact_caller_pc = False
        frame_evidence: tuple[str, ...] = ()
        outcome: _FrameState | None = None
        check_epilogue = False
        cfi_row: CfiRow | None = None
        cfi_outcome: _FrameState | str | None = None
        saw_row_error = False
        step_method: Method = "cfi"
        if metadata is not None and metadata.ehabi is not None:
            symbol = metadata.elf.function_containing(lookup_pc)
            entry = metadata.ehabi.entry_for(lookup_pc)
            if (
                entry is not None
                and symbol is not None
                and (entry.start & ~1) == symbol.start
            ):
                has_metadata = True
                ehabi_outcome = unwind_ehabi(
                    entry,
                    table=metadata.ehabi,
                    sp=sp,
                    regs=regs,
                    read=read,
                    stack_low=low,
                    stack_high=high,
                    endian=endian,
                )
                check_epilogue = (
                    arch == "arm"
                    and lookup_pc == pc
                    and (
                        isinstance(ehabi_outcome, tuple)
                        or ehabi_outcome in _STALE_EHABI_ERRORS
                    )
                    and not entry.cant_unwind
                )
                # NOTE: .ARM.exidx encodes a single post-prologue unwind program
                # per function. No prologue push has executed at the first
                # instruction, and compilers under -Os schedule bounded
                # straight-line SP/LR-preserving scalar instructions ahead of
                # the prologue, so an exact stop PC inside such a span is still
                # pre-prologue. A non-zero VSP delta or clean-program
                # evaluation failure from reading an unpushed frame cannot apply
                # there.
                if (
                    lookup_pc == symbol.start
                    or (
                        lookup_pc == pc
                        and _is_arm_ehabi_pre_prologue(metadata.elf, symbol, lookup_pc)
                    )
                ) and (
                    (isinstance(ehabi_outcome, tuple) and ehabi_outcome[1] != sp)
                    or ehabi_outcome
                    in (
                        "eh-memory-error",
                        "eh-stack-overflow",
                        "ehabi-zero-return-address",
                    )
                ):
                    ehabi_unexecuted_prologue = True
                    attempts.append("ehabi-prologue-unexecuted")
                elif isinstance(ehabi_outcome, tuple):
                    outcome = ehabi_outcome
                    step_method = "ehabi"
                else:
                    attempts.append(ehabi_outcome)
            else:
                attempts.append("ehabi-no-matching-function")
        if metadata is not None:
            cfi_row, parse_failures, saw_row_error = _lookup_cfi_row(
                metadata.cfi_tables, lookup_pc
            )
            has_metadata |= cfi_row is not None or bool(parse_failures)
            if cfi_row is not None:
                cfi_outcome = _unwind_cfi(
                    cfi_row,
                    regs=regs,
                    sp=sp,
                    read=read,
                    ptr_size=ptr_size,
                    endian=endian,
                    return_register=return_register,
                    sp_register=sp_register,
                    stack_low=low,
                    stack_high=high,
                )
                if isinstance(cfi_outcome, tuple) and (
                    outcome is None
                    or _caller_position(cfi_outcome, convention)
                    != _caller_position(outcome, convention)
                ):
                    outcome = cfi_outcome
                    step_method = "cfi"
                    exact_caller_pc = cfi_row.signal_frame
                elif isinstance(cfi_outcome, str) and outcome is None:
                    attempts.append(cfi_outcome)
            elif outcome is None:
                attempts.extend(parse_failures or ["cfi-no-fde"])
        if (
            outcome is None
            and (
                not has_metadata
                or (
                    ehabi_unexecuted_prologue and cfi_row is None and not parse_failures
                )
            )
            and metadata is not None
        ):
            exidx = metadata.elf.section(".ARM.exidx")
            if exidx is not None and len(exidx.data) % 8:
                stop_reason = "ehabi-truncated-table"
                break
            proof = prove_leaf_return(metadata.elf, lookup_pc)
            if proof is not None:
                raw_return = regs.get(proof.return_register)
                if raw_return is None:
                    stop_reason = _register_failure(
                        regs, proof.return_register, "leaf-return-address-missing"
                    )
                    break
                leaf_regs = _RecoveredRegisters(regs)
                for register in (*proof.clobbered, proof.return_register):
                    leaf_regs.pop(register, None)
                    leaf_regs.unavailable[register] = "leaf-register-unavailable"
                outcome = leaf_regs, sp, raw_return
                step_method = "leaf"
                frame_evidence = proof.evidence
        if (
            check_epilogue
            and metadata is not None
            and step_method != "leaf"
            and not saw_row_error
            and (cfi_row is not None or not parse_failures)
            and (
                cfi_outcome is None
                or isinstance(cfi_outcome, tuple)
                or cfi_outcome in _STALE_CFI_ERRORS
            )
        ):
            exidx = metadata.elf.section(".ARM.exidx")
            epilogue = (
                unwind_arm_epilogue(
                    metadata.elf,
                    lookup_pc,
                    sp=sp,
                    regs=regs,
                    read=read,
                    stack_low=low,
                    stack_high=high,
                    endian=endian,
                )
                if exidx is None or len(exidx.data) % 8 == 0
                else None
            )
            if epilogue is not None:
                position = epilogue.sp, convention.normalize_pc(epilogue.pc)
                cfi_agrees = (
                    isinstance(cfi_outcome, tuple)
                    and _caller_position(cfi_outcome, convention) == position
                )
                cfi_async = False
                unsafe_return_row = False
                if (
                    cfi_row is not None
                    and not cfi_agrees
                    and epilogue.return_pc != lookup_pc
                ):
                    ret_row, ret_failures, ret_row_error = _lookup_cfi_row(
                        metadata.cfi_tables, epilogue.return_pc
                    )
                    unsafe_return_row = ret_row_error or (
                        ret_row is None and bool(ret_failures)
                    )
                    cfi_async = ret_row is not None and (
                        _cfi_return_rules(cfi_row, return_register)
                        != _cfi_return_rules(ret_row, return_register)
                    )
                if (
                    cfi_row is not None
                    and isinstance(cfi_outcome, tuple)
                    and (cfi_agrees or (cfi_async and not unsafe_return_row))
                ):
                    outcome = cfi_outcome
                    step_method = "cfi"
                    exact_caller_pc = cfi_row.signal_frame
                elif (
                    not cfi_async
                    and not unsafe_return_row
                    and (
                        outcome is None
                        or _caller_position(outcome, convention) != position
                    )
                ):
                    epilogue_regs = _RecoveredRegisters(epilogue.regs)
                    for register in epilogue.clobbered:
                        epilogue_regs.pop(register, None)
                        epilogue_regs.unavailable[register] = (
                            "epilogue-register-unavailable"
                        )
                    outcome = epilogue_regs, epilogue.sp, epilogue.pc
                    step_method = "epilogue"
                    exact_caller_pc = False
                    frame_evidence = epilogue.evidence
        if outcome is None and allow_frame_pointer and not has_metadata:
            fp_outcome = _unwind_frame_pointer(
                arch=arch,
                regs=regs,
                sp=sp,
                read=read,
                ptr_size=ptr_size,
                endian=endian,
                frame_pointer_register=fp_register,
                stack_low=low,
                stack_high=high,
            )
            if isinstance(fp_outcome, tuple):
                outcome = fp_outcome
                step_method = "frame-pointer"
            else:
                attempts.append(fp_outcome)
        if outcome is None:
            cfi_failures = [
                reason for reason in attempts if reason.startswith(("cfi-", "eh-"))
            ]
            specific_cfi = [reason for reason in cfi_failures if reason != "cfi-no-fde"]
            if specific_cfi:
                stop_reason = specific_cfi[0]
            else:
                fatal_ehabi = [
                    reason
                    for reason in attempts
                    if reason.startswith("ehabi-")
                    and reason
                    not in ("ehabi-no-matching-function", "ehabi-prologue-unexecuted")
                ]
                if fatal_ehabi:
                    stop_reason = fatal_ehabi[0]
                elif ehabi_unexecuted_prologue:
                    stop_reason = "ehabi-prologue-unexecuted"
                elif cfi_failures:
                    stop_reason = "no-unwind-info"
                else:
                    stop_reason = attempts[0] if attempts else "no-unwind-info"
            break

        new_regs, new_sp, raw_caller = outcome
        transition = _apply_transition(raw_caller, new_regs, new_sp, current)
        if isinstance(transition, str):
            stop_reason = transition
            break
        if transition is not None:
            key = (transition.segment.ident, transition.pc, transition.sp)
            if key in seen:
                stop_reason = "loop"
                break
            seen.add(key)
            frames.append(
                UnwindFrame(
                    index,
                    transition.pc,
                    transition.method,
                    transition.pc,
                    segment=transition.segment.ident,
                )
            )
            transitions.append(
                SegmentTransition(
                    from_segment=current.ident if current is not None else "",
                    to_segment=transition.segment.ident,
                    method=transition.method,
                    source=transition.source,
                    pc=transition.pc,
                    sp=transition.sp,
                    value=transition.value,
                    exact_pc=transition.exact_pc,
                    evidence=transition.evidence,
                )
            )
            recovered_transition = _RecoveredRegisters(transition.registers)
            if isinstance(new_regs, _RecoveredRegisters):
                for register, reason in new_regs.unavailable.items():
                    if register not in recovered_transition:
                        recovered_transition.unavailable[register] = reason
            regs = recovered_transition
            regs[sp_register] = transition.sp
            regs.unavailable.pop(sp_register, None)
            if convention.pc_register is not None:
                regs[convention.pc_register] = transition.pc
                regs.unavailable.pop(convention.pc_register, None)
            current = transition.segment
            pc = transition.pc
            lookup_pc = transition.pc
            sp = transition.sp
            method = transition.method
            if root_pc is not None and pc == root_pc:
                stop_reason = seed.root_reason
                complete = True
                break
            continue

        caller_pc = convention.normalize_pc(raw_caller)
        if caller_pc == 0:
            complete = seed.root_pc == 0
            stop_reason = seed.root_reason if complete else "return-address-zero"
            break
        at_root = root_pc is not None and caller_pc == root_pc
        caller_lookup_pc = caller_pc if exact_caller_pc or at_root else caller_pc - 1
        if not code(caller_lookup_pc):
            stop_reason = "return-address-outside-code"
            break
        if new_sp < sp:
            stop_reason = "no-progress"
            break
        if low is not None and new_sp < low:
            stop_reason = "stack-underflow"
            break
        if high is not None and new_sp > high:
            stop_reason = "stack-overflow"
            break
        segment_id = current.ident if current is not None else ""
        if (segment_id, caller_pc, new_sp) in seen:
            stop_reason = "loop"
            break
        seen.add((segment_id, caller_pc, new_sp))
        frames.append(
            UnwindFrame(
                index,
                caller_pc,
                step_method,
                caller_lookup_pc,
                segment=current.ident if current is not None else None,
                evidence=frame_evidence,
            )
        )
        method = step_method
        pc = caller_pc
        lookup_pc = caller_lookup_pc
        sp = new_sp
        recovered = _RecoveredRegisters(new_regs)
        if isinstance(regs, _RecoveredRegisters):
            for register, reason in regs.unavailable.items():
                if register not in recovered:
                    recovered.unavailable.setdefault(register, reason)
        regs = recovered
        if convention.pc_register is not None:
            regs[convention.pc_register] = pc
            regs.unavailable.pop(convention.pc_register, None)
        if at_root:
            stop_reason = seed.root_reason
            complete = True
            break
    else:
        stop_reason = "max-depth"
        truncated = True
    return _result(frames, stop_reason, complete, truncated, method)
