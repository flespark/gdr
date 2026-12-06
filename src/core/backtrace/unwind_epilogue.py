"""Bounded simulation of straight-line Arm epilogues."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ..elf import ElfImage, Endian, Reader, cpu_of
from ..insn_arm import decode_arm
from ..insn_thumb import decode_thumb, decode_thumb16, read_thumb_u16
from ..stack_frame_parser import read_slot

MAX_EPILOGUE_LOOKAHEAD = 8
MAX_EPILOGUE_BYTES = 32

_SP, _LR, _PC = 13, 14, 15
_FRAME_POINTERS = (7, 11)
_CALLER_SAVED = {0, 1, 2, 3, 12}
_SCALAR_WRITES = {
    "adc", "adcs", "add", "add_imm", "adds", "addw", "muls",
    "rsb", "rsbs", "rsc", "sbc", "sbcs", "sub", "subs", "subw",
    "and", "and_imm", "ands", "bic", "bic_imm", "bics", "eor", "eors",
    "mvn", "mvns", "orn", "orr", "orr_imm", "orrs",
    "asrs", "clz", "lsls", "lsrs", "rors", "sxtb", "sxth", "uxtb", "uxth",
    "ldr_imm", "ldr_literal", "mov", "mov_imm", "movt", "movw",
}  # fmt: skip

_Operands = Mapping[str, int | bool | str]


@dataclass(frozen=True)
class EpilogueProof:
    """Recovered caller state and the address of the instruction that returns."""

    regs: dict[int, int]
    sp: int
    pc: int
    return_pc: int
    insns_scanned: int
    clobbered: tuple[int, ...]
    evidence: tuple[str, ...]


def _in_it_shadow(elf: ElfImage, start: int, pc: int, end: int) -> bool:
    """Refuse PCs that a preceding Thumb halfword could predicate."""
    for probe in range(max(start, pc - 14), pc, 2):
        halfword = read_thumb_u16(elf, probe)
        if halfword is None:
            return True
        candidate = decode_thumb16(probe, halfword)
        if candidate.mnemonic != "it":
            continue
        mask = int(candidate.operands["mask"])
        count = 5 - (mask & -mask).bit_length()
        address = probe + 2
        for _ in range(count):
            if address == pc:
                return True
            instruction = decode_thumb(elf, address, end)
            if isinstance(instruction, str):
                return True
            address += instruction.size
            if address > pc:
                return True
    return False


def _valid_sp(sp: int, stack_low: int | None, stack_high: int | None) -> bool:
    return (
        0 < sp < 2**32
        and sp % 4 == 0
        and (stack_low is None or sp >= stack_low)
        and (stack_high is None or sp <= stack_high)
    )


def _move_source(operands: _Operands) -> int | None:
    source = operands.get("rm")
    if (
        not isinstance(source, int)
        or source == _PC
        or "shift_register" in operands
        or operands.get("shift", 0) != 0
        or operands.get("shift_amount", 0) != 0
    ):
        return None
    return source


def _adjusted_sp(
    mnemonic: str, operands: _Operands, sp: int, regs: Mapping[int, int]
) -> int | None:
    if mnemonic == "mov":
        source = _move_source(operands)
        return regs.get(source) if source in _FRAME_POINTERS else None
    immediate = operands.get("immediate", operands.get("imm"))
    if not isinstance(immediate, int) or immediate < 0:
        return None
    if mnemonic == "add_sp":
        return sp + immediate if immediate > 0 else None
    base = operands.get("rn")
    if base == _SP and mnemonic in {"add", "addw"} and immediate > 0:
        return sp + immediate
    if isinstance(base, int) and base in _FRAME_POINTERS and base in regs:
        if mnemonic in {"add", "addw"}:
            return regs[base] + immediate
        if mnemonic in {"sub", "subw"}:
            return regs[base] - immediate
    return None


def _integer_pop(
    mnemonic: str, operands: _Operands, thumb: bool
) -> tuple[tuple[int, ...], int] | None:
    """Return destination registers in slot order and the writeback increment."""
    if mnemonic in {"pop", "ldmia"}:
        if mnemonic == "ldmia" and (
            operands.get("rn") != _SP
            or operands.get("wback") is not True
            or (not thumb and operands.get("user_bank") is not False)
        ):
            return None
        narrow = mnemonic == "pop"
        reglist = int(operands["reglist"])
        registers = tuple(
            _PC if narrow and register == 8 else register
            for register in range(9 if narrow else 16)
            if reglist & (1 << register)
        )
        if not registers or _SP in registers:
            return None
        return registers, 4 * len(registers)
    if operands.get("rn") != _SP:
        return None
    if mnemonic == "ldr_post":
        register, advance = int(operands["rt"]), int(operands["imm"])
    elif (
        operands.get("pre") is False
        and operands.get("up") is True
        and operands.get("byte") is False
        and operands.get("wback") is False
    ):
        register, advance = int(operands["rd"]), int(operands["offset"])
    else:
        return None
    if register == _SP or advance < 4 or advance % 4 != 0:
        return None
    return (register,), advance


def _scalar_destination(mnemonic: str, operands: _Operands) -> int | None:
    destination = operands.get("rd", operands.get("rt"))
    if not isinstance(destination, int) or destination not in _CALLER_SAVED:
        return None
    if mnemonic in _SCALAR_WRITES:
        return destination
    if (
        mnemonic == "ldr"
        and operands.get("pre") is True
        and operands.get("wback") is False
    ):
        return destination
    return None


def unwind_arm_epilogue(
    elf: ElfImage,
    pc: int,
    *,
    sp: int,
    regs: Mapping[int, int],
    read: Reader,
    stack_low: int | None,
    stack_high: int | None,
    endian: Endian,
    max_instructions: int = MAX_EPILOGUE_LOOKAHEAD,
) -> EpilogueProof | None:
    """Recover caller registers by simulating the remaining Arm epilogue.

    Args:
        elf: Image containing the code and sized function symbol for the scan.
        pc: Exact instruction address at which to start.
        sp: Stack pointer at that instruction.
        regs: Known register values at that instruction.
        read: Reader for integer stack slots.
        stack_low: Lowest stack byte if known.
        stack_high: First byte past the stack if known.
        endian: Stack-slot byte order.
        max_instructions: Scan limit, capped by `MAX_EPILOGUE_LOOKAHEAD`.

    Returns:
        The caller state if an unconditional return can be proved, or `None`
        when instruction evidence, register values, or stack bounds are insufficient.
    """
    if endian != "little" or elf.endian != "little" or max_instructions <= 0:
        return None
    cpu = cpu_of(elf)
    if cpu.reason != "ok" or cpu.family != "arm":
        return None
    symbol = elf.function_containing(pc)
    if (
        symbol is None
        or symbol.size <= 0
        or not symbol.start <= pc < symbol.end
        or not elf.is_code(symbol.start)
        or not elf.is_code(symbol.end - 1)
    ):
        return None
    if cpu.isa == "armv7-a":
        if symbol.thumb is None:
            return None
        thumb = symbol.thumb
    else:
        if symbol.thumb is False:
            return None
        thumb = True
    alignment = 2 if thumb else 4
    if (
        symbol.start % alignment
        or pc % alignment
        or not _valid_sp(sp, stack_low, stack_high)
    ):
        return None
    if thumb and _in_it_shadow(elf, symbol.start, pc, symbol.end):
        return None

    decode = decode_thumb if thumb else decode_arm
    end = min(symbol.end, pc + MAX_EPILOGUE_BYTES)
    address = pc
    sim_sp = sp
    sim_regs = dict(regs)
    sim_regs[_SP] = sp
    popped_regs: set[int] = set()
    clobbered: set[int] = set()
    step_count = 0
    for _ in range(min(max_instructions, MAX_EPILOGUE_LOOKAHEAD)):
        step_count += 1
        instruction = decode(elf, address, end)
        if isinstance(instruction, str) or not elf.is_code(address):
            return None
        mnemonic, operands = instruction.mnemonic, instruction.operands
        if (not thumb and operands.get("cond") != "al") or mnemonic in {"it", "other"}:
            return None
        rd = operands.get("rd")
        if mnemonic == "bx":
            rm = int(operands["rm"])
            if rm != _LR and (
                not thumb or rm not in (0, 1, 2, 3) or rm not in popped_regs
            ):
                return None
            ret_pc = sim_regs.get(rm)
            break
        if mnemonic == "add_sp" or rd == _SP:
            new_sp = _adjusted_sp(mnemonic, operands, sim_sp, sim_regs)
            if (
                new_sp is None
                or new_sp < sim_sp
                or not _valid_sp(new_sp, stack_low, stack_high)
            ):
                return None
            sim_sp = new_sp
        elif mnemonic in {"pop", "ldmia", "ldr_post"} or (
            mnemonic == "ldr" and operands.get("pre") is False
        ):
            pop = _integer_pop(mnemonic, operands, thumb)
            if pop is None:
                return None
            registers, advance = pop
            if not _valid_sp(sim_sp + advance, stack_low, stack_high):
                return None
            for index, register in enumerate(registers):
                value = read_slot(
                    read,
                    sim_sp + index * 4,
                    4,
                    endian,
                    stack_low=stack_low,
                    stack_high=stack_high,
                )
                if value is None:
                    return None
                sim_regs[register] = value
                popped_regs.add(register)
                clobbered.discard(register)
            sim_sp += advance
            if _PC in registers:
                ret_pc = sim_regs[_PC]
                break
        elif mnemonic == "vldmia":
            count = int(operands["count"])
            if (
                operands.get("rn") != _SP
                or (not thumb and operands.get("wback") is not True)
                or count <= 0
            ):
                return None
            sim_sp += count * (4 if operands.get("single") else 8)
            if not _valid_sp(sim_sp, stack_low, stack_high):
                return None
        elif mnemonic == "mov" and (rm := _move_source(operands)) is not None:
            assert isinstance(rd, int)
            if rd == _PC:
                if rm != _LR or operands.get("set_flags") is not False:
                    return None
                ret_pc = sim_regs.get(_LR)
                break
            if rm in sim_regs:
                sim_regs[rd] = sim_regs[rm]
                clobbered.discard(rd)
            else:
                sim_regs.pop(rd, None)
                clobbered.add(rd)
            if rm in popped_regs:
                popped_regs.add(rd)
            else:
                popped_regs.discard(rd)
        elif mnemonic != "nop":
            destination = _scalar_destination(mnemonic, operands)
            if destination is None:
                return None
            sim_regs.pop(destination, None)
            popped_regs.discard(destination)
            clobbered.add(destination)
        sim_regs[_SP] = sim_sp
        address += instruction.size
    else:
        return None

    if ret_pc is None or ret_pc <= 0:
        return None
    if sim_sp < sp or not _valid_sp(sim_sp, stack_low, stack_high):
        return None
    sim_regs[_SP] = sim_sp
    sim_regs[_PC] = ret_pc
    evidence = (
        f"arm-epilogue-lookahead {cpu.isa} {symbol.name}+{pc - symbol.start:#x} ({step_count} insns)",
    )
    return EpilogueProof(
        sim_regs,
        sim_sp,
        ret_pc,
        address,
        step_count,
        tuple(sorted(clobbered)),
        evidence,
    )
