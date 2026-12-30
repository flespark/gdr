"""Bounded RISC-V instruction decoding and ELF code-range evidence (pure).

This module is RTOS-agnostic. It provides the scalar RV32I/RV64I/RVC instruction
decoder and symbol-anchored code parser that adapters use to prove compiled
context-save and context-restore conventions from ELF text sections.
"""

from __future__ import annotations

from collections import deque

from .elf import ElfImage, _sign_extend


class EvidenceError(ValueError):
    """An instruction or symbol does not prove the requested convention."""


def riscv_instruction_size(raw: bytes) -> int:
    """Decode the 16/32-bit instruction width from its first halfword."""
    return 4 if int.from_bytes(raw, "little") & 3 == 3 else 2


def riscv_code_decoder(word: int, size: int, pc: int, xlen: int) -> tuple:
    """Normalize the scalar RISC-V instructions used by port evidence checks."""
    if size == 4:
        op = word & 127
        rd, rs, rt = (word >> 7) & 31, (word >> 15) & 31, (word >> 20) & 31
        fn = (word >> 12) & 7
        imm = _sign_extend(word >> 20, 12)
        if op == 3 and fn in (2, 3) and (fn == 2 or xlen == 64):
            return ("lw" if fn == 2 else "ld", rd, rs, imm)
        if op == 35 and fn in (2, 3) and (fn == 2 or xlen == 64):
            offset = _sign_extend(((word >> 7) & 31) | ((word >> 25) << 5), 12)
            return ("sw" if fn == 2 else "sd", rt, rs, offset)
        if op == 7 and fn in (2, 3):
            return ("flw" if fn == 2 else "fld", rd, rs, imm)
        if op == 39 and fn in (2, 3):
            offset = _sign_extend(((word >> 7) & 31) | ((word >> 25) << 5), 12)
            return ("fsw" if fn == 2 else "fsd", rt, rs, offset)
        if op == 19 and fn in (0, 6, 7):
            return ({0: "addi", 6: "ori", 7: "andi"}[fn], rd, rs, imm)
        if op == 19 and fn == 4:
            return ("xori", rd, rs, imm)
        if op == 19 and fn == 1 and (word >> 20) < xlen:
            return ("slli", rd, rs, word >> 20)
        if op == 19 and fn == 5 and (word >> 26) == 0 and (word >> 20) < xlen:
            return ("srli", rd, rs, word >> 20)
        if op == 27 and fn == 0 and xlen == 64:
            return ("addiw", rd, rs, imm)
        if op == 51 and fn in (0, 3, 4, 6, 7) and word >> 25 == 0:
            return ({0: "add", 3: "sltu", 4: "xor", 6: "or", 7: "and"}[fn], rd, rs, rt)
        if op == 51 and fn == 0 and word >> 25 == 1:
            return ("mul", rd, rs, rt)
        if op == 51 and fn == 0 and word >> 25 == 0x20:
            return ("sub", rd, rs, rt)
        if op in (23, 55):
            return ("auipc" if op == 23 else "lui", rd, _sign_extend(word & ~4095, 32))
        if word == 0x30200073:
            return ("mret",)
        if word == 0x10200073:
            return ("sret",)
        if op == 115 and fn == 2 and rs == 0:
            return ("csrr", rd, word >> 20)
        if op == 115 and rd == 0 and fn in (1, 2):
            return ("csrw" if fn == 1 else "csrs", word >> 20, rs)
        if word == 0x00008067:
            return ("ret",)
        if op == 99 and fn in (0, 1, 4, 5, 6, 7):
            offset = ((word >> 8) & 15) << 1 | ((word >> 25) & 63) << 5
            offset |= ((word >> 7) & 1) << 11 | (word >> 31) << 12
            mnemonic = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}[
                fn
            ]
            return (mnemonic, rs, rt, pc + _sign_extend(offset, 13))
        if op == 111:
            offset = ((word >> 21) & 1023) << 1 | ((word >> 20) & 1) << 11
            offset |= ((word >> 12) & 255) << 12 | (word >> 31) << 20
            return ("jal", rd, pc + _sign_extend(offset, 21))
        if op == 103 and fn == 0:
            return ("jalr", rd, rs, imm)
        raise EvidenceError("unsupported instruction")
    if size != 2:
        raise EvidenceError("invalid instruction size")
    quadrant, fn = word & 3, word >> 13
    rd, rt = (word >> 7) & 31, (word >> 2) & 31
    imm = _sign_extend(((word >> 2) & 31) | ((word >> 12) & 1) << 5, 6)
    if quadrant == 1:
        if fn == 0:
            return ("addi", rd, rd, imm) if rd and imm else ("nop",)
        if fn == 2 and rd:
            return ("addi", rd, 0, imm)
        if fn == 1 and rd and xlen == 64:
            return ("addiw", rd, rd, imm)
        if fn == 3 and rd == 2:
            offset = ((word >> 6) & 1) << 4 | ((word >> 2) & 1) << 5
            offset |= ((word >> 5) & 1) << 6 | ((word >> 3) & 3) << 7
            offset |= ((word >> 12) & 1) << 9
            if offset:
                return ("addi", 2, 2, _sign_extend(offset, 10))
        if fn == 3 and rd not in (0, 2):
            value = _sign_extend(((word >> 2) & 31) | ((word >> 12) & 1) << 5, 6)
            if value:
                return ("lui", rd, _sign_extend(value << 12, 32))
        if fn == 4:
            subop = (word >> 10) & 3
            compact = 8 + ((word >> 7) & 7)
            if subop == 0:
                return (
                    "srli",
                    compact,
                    compact,
                    ((word >> 2) & 31) | ((word >> 12) & 1) << 5,
                )
            if subop == 1 and xlen == 64:
                return (
                    "srai",
                    compact,
                    compact,
                    ((word >> 2) & 31) | ((word >> 12) & 1) << 5,
                )
            if subop == 2:
                return ("andi", compact, compact, imm)
            if not (word & 0x1000):
                operation = {0: "sub", 1: "xor", 2: "or", 3: "and"}[(word >> 5) & 3]
                return (operation, compact, compact, 8 + ((word >> 2) & 7))
        if fn in (6, 7):
            offset = ((word >> 3) & 3) << 1 | ((word >> 10) & 3) << 3
            offset |= ((word >> 2) & 1) << 5 | ((word >> 5) & 3) << 6
            offset |= ((word >> 12) & 1) << 8
            return (
                "beq" if fn == 6 else "bne",
                8 + ((word >> 7) & 7),
                0,
                pc + _sign_extend(offset, 9),
            )
        if fn == 5 or (fn == 1 and xlen == 32):
            offset = ((word >> 3) & 7) << 1 | ((word >> 11) & 1) << 4
            offset |= ((word >> 2) & 1) << 5 | ((word >> 7) & 1) << 6
            offset |= ((word >> 6) & 1) << 7 | ((word >> 9) & 3) << 8
            offset |= ((word >> 8) & 1) << 10 | ((word >> 12) & 1) << 11
            return ("jal", 1 if fn == 1 else 0, pc + _sign_extend(offset, 12))
    if quadrant == 2:
        if fn == 0 and rd == 0:
            return ("nop",)
        if word == 0x8082:
            return ("ret",)
        if fn == 0 and rd and 0 < (imm & 63) < xlen:
            return ("slli", rd, rd, imm & 63)
        if fn == 1:
            offset = (
                ((word >> 5) & 3) << 3
                | ((word >> 12) & 1) << 5
                | ((word >> 2) & 7) << 6
            )
            return ("fld", rd, 2, offset)
        if fn == 2 and rd:
            offset = (
                ((word >> 4) & 7) << 2
                | ((word >> 12) & 1) << 5
                | ((word >> 2) & 3) << 6
            )
            return ("lw", rd, 2, offset)
        if fn == 3 and xlen == 32:
            offset = (
                ((word >> 4) & 7) << 2
                | ((word >> 12) & 1) << 5
                | ((word >> 2) & 3) << 6
            )
            return ("flw", rd, 2, offset)
        if fn == 3 and rd and xlen == 64:
            offset = (
                ((word >> 5) & 3) << 3
                | ((word >> 12) & 1) << 5
                | ((word >> 2) & 7) << 6
            )
            return ("ld", rd, 2, offset)
        if fn == 4 and rd:
            rs2 = (word >> 2) & 31
            if word & 0x1000:
                if rs2 == 0:
                    return ("jalr", 1, rd, 0)
                return ("add", rd, rd, rs2)
            if rs2 == 0:
                return ("jalr", 0, rd, 0)
            return ("add", rd, 0, rs2)
        if fn == 5:
            return ("fsd", rt, 2, ((word >> 10) & 7) << 3 | ((word >> 7) & 7) << 6)
        if fn == 6:
            return ("sw", rt, 2, ((word >> 9) & 15) << 2 | ((word >> 7) & 3) << 6)
        if fn == 7 and xlen == 32:
            return ("fsw", rt, 2, ((word >> 9) & 15) << 2 | ((word >> 7) & 3) << 6)
        if fn == 7 and xlen == 64:
            return ("sd", rt, 2, ((word >> 10) & 7) << 3 | ((word >> 7) & 7) << 6)
    if quadrant == 0 and fn == 0:
        offset = (
            ((word >> 7) & 15) << 6
            | ((word >> 11) & 3) << 4
            | ((word >> 5) & 1) << 3
            | ((word >> 6) & 1) << 2
        )
        if offset:
            return ("addi", 8 + ((word >> 2) & 7), 2, offset)
    if quadrant == 0 and fn in (1, 2, 3, 5, 6, 7):
        dest = 8 + ((word >> 2) & 7)
        base = 8 + ((word >> 7) & 7)
        if fn in (1, 5):
            offset = ((word >> 10) & 7) << 3 | ((word >> 5) & 3) << 6
            return ("fld" if fn == 1 else "fsd", dest, base, offset)
        wide = fn in (3, 7)
        if wide and xlen == 32:
            offset = (
                ((word >> 10) & 7) << 3
                | ((word >> 6) & 1) << 2
                | ((word >> 5) & 1) << 6
            )
            return ("flw" if fn == 3 else "fsw", dest, base, offset)
        if wide and xlen != 64:
            raise EvidenceError("non-integer compressed instruction")
        offset = ((word >> 10) & 7) << 3
        offset |= (
            ((word >> 5) & 3) << 6
            if wide
            else ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
        )
        mnemonic = {2: "lw", 3: "ld", 6: "sw", 7: "sd"}[fn]
        return (mnemonic, dest, base, offset)
    raise EvidenceError("unsupported compressed instruction")


class RiscvCodeParser:
    """A bounded view of file-backed instructions between ELF anchors."""

    def __init__(
        self, elf: ElfImage, symbol: str, end_symbol: str | None = None
    ) -> None:
        start = elf.symbol_address(symbol)
        end = elf.symbol_address(end_symbol) if end_symbol else None
        section = next(
            (
                item
                for item in elf.sections
                if item.flags & 4
                and start is not None
                and item.address <= start < item.address + len(item.data)
            ),
            None,
        )
        sized = next(
            (
                item
                for item in elf.symbols
                if item.name == symbol and item.start == start
            ),
            None,
        )
        if start is None or section is None or start % 2:
            raise EvidenceError("code anchor unavailable")
        if end is None and sized is not None:
            end = sized.end
        if end is None:
            end = min(
                (
                    address
                    for _name, address in elf.anchors
                    if start < address < section.address + len(section.data)
                ),
                default=section.address + len(section.data),
            )
        if end <= start or end > section.address + len(section.data):
            raise EvidenceError("invalid code range")
        self.elf = elf
        self.start = start
        self.end = end
        self.xlen = elf.pointer_size * 8

    def instructions(self, *, terminal: tuple[str, ...] = ()) -> dict[int, tuple]:
        """Decode sequential instructions through the range or a terminal opcode."""
        result: dict[int, tuple] = {}
        pc = self.start
        while pc < self.end and len(result) < 2048:
            raw = self.elf.read_at(pc, 2)
            if raw is None:
                raise EvidenceError("instruction unavailable")
            size = riscv_instruction_size(raw)
            if pc + size > self.end:
                raise EvidenceError("instruction outside code range")
            word_raw = raw if size == 2 else self.elf.read_at(pc, 4)
            assert word_raw is not None
            op = riscv_code_decoder(
                int.from_bytes(word_raw, "little"), size, pc, self.xlen
            )
            result[pc] = op
            pc += size
            if op[0] in terminal:
                return result
        if pc != self.end and len(result) >= 2048:
            raise EvidenceError("instruction budget exceeded")
        return result

    def take(self) -> tuple:
        """Decode the instruction at the current cursor and advance it."""
        if not hasattr(self, "_cursor"):
            self._cursor = self.start
        if self._cursor >= self.end:
            raise EvidenceError("instruction unavailable")
        raw = self.elf.read_at(self._cursor, 2)
        if raw is None:
            raise EvidenceError("instruction unavailable")
        size = riscv_instruction_size(raw)
        if self._cursor + size > self.end:
            raise EvidenceError("instruction unavailable")
        word_raw = raw if size == 2 else self.elf.read_at(self._cursor, 4)
        assert word_raw is not None
        op = riscv_code_decoder(
            int.from_bytes(word_raw, "little"), size, self._cursor, self.xlen
        )
        self._cursor += size
        return op

    def expect(self, *expected) -> None:
        """Require a decoded instruction tuple at the current cursor."""
        if self.take() != expected:
            raise EvidenceError("instruction mismatch")

    def load_symbol(self, register: int, name: str) -> None:
        """Require an adjacent PC-relative load resolving to *name*."""
        pc = self._cursor if hasattr(self, "_cursor") else self.start
        upper, lower = self.take(), self.take()
        if upper[0] != "auipc" or lower[0] not in ("lw", "ld"):
            raise EvidenceError("symbol load mismatch")
        if upper[1] != register or lower[1] != register or lower[2] != register:
            raise EvidenceError("symbol load mismatch")
        address = (pc + upper[2] + lower[3]) % (1 << (self.elf.pointer_size * 8))
        if name not in {
            symbol for symbol, value in self.elf.anchors if value == address
        }:
            raise EvidenceError("symbol load mismatch")

    @property
    def store(self) -> str:
        return "sd" if self.elf.pointer_size == 8 else "sw"

    @property
    def load(self) -> str:
        return "ld" if self.elf.pointer_size == 8 else "lw"

    def next_address(self, address: int) -> int:
        """Return the next instruction address for a decoded address."""
        raw = self.elf.read_at(address, 2)
        if raw is None:
            raise EvidenceError("instruction unavailable")
        return address + (4 if int.from_bytes(raw, "little") & 3 == 3 else 2)


def riscv_next_pc(code: dict[int, tuple], pc: int) -> int | None:
    """Return the next decoded instruction address, or ``None`` at the end."""
    return next((candidate for candidate in code if candidate > pc), None)


def riscv_frame_accesses(
    code: dict[int, tuple], operation: str, base: int
) -> dict[int, set[int]]:
    """Map frame offsets to all GPRs saved or restored there."""
    accesses: dict[int, set[int]] = {}
    allowed = ("sw", "sd") if operation == "store" else ("lw", "ld")
    for op in code.values():
        if op[0] in allowed and op[2] == base:
            accesses.setdefault(op[3], set()).add(op[1])
    return accesses


def riscv_fp_frame_accesses(
    code: dict[int, tuple], operation: str, base: int
) -> dict[int, set[int]]:
    """Map frame offsets to all floating-point registers saved or restored there."""
    accesses: dict[int, set[int]] = {}
    allowed = ("fsw", "fsd") if operation == "store" else ("flw", "fld")
    for op in code.values():
        if op[0] in allowed and op[2] == base:
            accesses.setdefault(op[3], set()).add(op[1])
    return accesses


def riscv_all_store_offsets(code: dict[int, tuple], base: int) -> set[int]:
    """Return every frame offset stored through *base*."""
    return {op[3] for op in code.values() if op[0] in ("sw", "sd") and op[2] == base}


def riscv_slot_map(accesses: dict[int, set[int]]) -> dict[int, set[int]]:
    """Invert frame-offset accesses into register-to-offsets slots."""
    return (
        {
            register: {
                offset for offset, values in accesses.items() if register in values
            }
            for register in set().union(*accesses.values())
        }
        if accesses
        else {}
    )


def riscv_stack_frame_size(code: dict[int, tuple]) -> int | None:
    """Return the single stack decrement in a frame prologue, or ``None``."""
    sizes = {
        -op[3]
        for op in code.values()
        if op[0] == "addi" and op[1:3] == (2, 2) and op[3] < 0
    }
    return next(iter(sizes)) if len(sizes) == 1 else None


def riscv_initial_const_addrs(
    elf: ElfImage | None = None, *, gp_addr: int | None = None
) -> dict[int, int]:
    """Return initial constant register addresses (seeding ``gp`` when present)."""
    gp = gp_addr
    if gp is None and elf is not None:
        gp = elf.symbol_address("__global_pointer$")
    if gp is None:
        return {}
    if elf is not None:
        mask = (1 << (elf.pointer_size * 8)) - 1
        return {3: gp & mask}
    return {3: gp}


def riscv_target_loads(elf: ElfImage, code: dict[int, tuple]) -> dict[int, str]:
    """Resolve AUIPC/load and ``gp``-relative loads to unique symbol names."""
    loads: dict[int, str] = {}
    mask = (1 << (elf.pointer_size * 8)) - 1
    const_addrs = riscv_initial_const_addrs(elf)
    for pc in sorted(code):
        op = code[pc]
        if op[0] in ("lw", "ld") and op[2] in const_addrs:
            address = (const_addrs[op[2]] + op[3]) & mask
            names = {name for name, candidate in elf.anchors if candidate == address}
            if len(names) == 1:
                loads[op[1]] = next(iter(names))
        riscv_update_const_addr(op, pc, mask, const_addrs)
    return loads


def riscv_written_register(op: tuple) -> int | None:
    """Return the GPR written by *op*, or ``None`` when no GPR changes."""
    mnemonic = op[0]
    if mnemonic in (
        "lw",
        "ld",
        "addi",
        "addiw",
        "andi",
        "ori",
        "xori",
        "slli",
        "srli",
        "srai",
        "add",
        "sub",
        "sltu",
        "xor",
        "or",
        "and",
        "mul",
        "auipc",
        "lui",
        "csrr",
        "jal",
        "jalr",
    ):
        rd = op[1]
        return rd if isinstance(rd, int) and rd > 0 else None
    return None


def riscv_update_const_addr(
    op: tuple,
    pc: int,
    mask: int,
    const_addrs: dict[int, int],
    *,
    gp_addr: int | None = None,
) -> None:
    """Update *const_addrs* for PC-relative or upper-immediate address synthesis."""
    mnemonic = op[0]
    written = riscv_written_register(op)
    if mnemonic == "auipc":
        if written is not None:
            const_addrs[written] = (pc + op[2]) & mask
        return
    if mnemonic == "lui":
        if written is not None:
            const_addrs[written] = op[2] & mask
        return
    if mnemonic == "addi" and written is not None:
        base_val = (
            0
            if op[2] == 0
            else const_addrs.get(
                op[2], (gp_addr & mask) if op[2] == 3 and gp_addr is not None else None
            )
        )
        if base_val is not None:
            const_addrs[written] = (base_val + op[3]) & mask
        else:
            const_addrs.pop(written, None)
        return
    if mnemonic == "add" and written is not None:
        src3 = const_addrs.get(
            op[3], (gp_addr & mask) if op[3] == 3 and gp_addr is not None else None
        )
        src2 = const_addrs.get(
            op[2], (gp_addr & mask) if op[2] == 3 and gp_addr is not None else None
        )
        if op[2] == 0 and src3 is not None:
            const_addrs[written] = src3
        elif op[3] == 0 and src2 is not None:
            const_addrs[written] = src2
        else:
            const_addrs.pop(written, None)
        return
    if written is not None:
        const_addrs.pop(written, None)


def riscv_store_completion_slots(
    code: dict[int, tuple],
    store_op: str,
    *,
    base: int = 2,
    expected_offsets: dict[int, int],
) -> tuple[tuple[int, int, int], ...] | None:
    """Return ``(reg, offset, done_pc)`` for each saved GPR, or ``None`` if clobbered."""
    ordered = sorted(code)
    clobbered: set[int] = set()
    recorded: dict[int, tuple[int, int]] = {}
    for idx, pc in enumerate(ordered):
        op = code[pc]
        if op[0] == store_op and op[2] == base:
            reg, offset = op[1], op[3]
            if (
                expected_offsets.get(reg) == offset
                and reg not in recorded
                and reg not in clobbered
            ):
                done_pc = ordered[idx + 1] if idx + 1 < len(ordered) else pc + 4
                recorded[reg] = (offset, done_pc)
        written = riscv_written_register(op)
        if written is not None and written in expected_offsets:
            clobbered.add(written)
    if len(recorded) != len(expected_offsets):
        return None
    return tuple(
        (reg, recorded[reg][0], recorded[reg][1]) for reg in sorted(expected_offsets)
    )


_CFG_BRANCH_MNEMONICS = frozenset({"beq", "bne", "blt", "bge", "bltu", "bgeu"})


def riscv_cfg_successors(code: dict[int, tuple]) -> dict[int, tuple[int, ...]]:
    """Build local control-flow successor PCs for each decoded RISC-V instruction."""
    succs: dict[int, tuple[int, ...]] = {}
    for pc in sorted(code):
        op = code[pc]
        fallthrough = riscv_next_pc(code, pc)
        if op[0] in _CFG_BRANCH_MNEMONICS:
            targets = [t for t in (fallthrough, op[3]) if t is not None and t in code]
            succs[pc] = tuple(dict.fromkeys(targets))
        elif op[0] == "jal" and op[1] == 0:
            succs[pc] = (op[2],) if op[2] in code else ()
        elif op[0] in ("ret", "jalr", "mret"):
            succs[pc] = ()
        else:
            succs[pc] = (
                (fallthrough,)
                if fallthrough is not None and fallthrough in code
                else ()
            )
    return succs


def riscv_reachable_pcs(code: dict[int, tuple], start: int) -> set[int]:
    """Return every PC in *code* reachable from *start* along local CFG edges."""
    succs = riscv_cfg_successors(code)
    seen: set[int] = set()
    queue: deque[int] = deque([start])
    while queue:
        pc = queue.popleft()
        if pc in seen or pc not in code:
            continue
        seen.add(pc)
        for nxt in succs.get(pc, ()):
            queue.append(nxt)
    return seen


def riscv_partition_by_sp_loads(
    code: dict[int, tuple], start: int, sp_loads: set[int]
) -> tuple[set[int], set[int]]:
    """Split reachable PCs in *code* from *start* into before vs after *sp_loads*."""
    succs = riscv_cfg_successors(code)
    pre: set[int] = set()
    post: set[int] = set()
    queue: deque[tuple[int, bool]] = deque([(start, False)])
    seen: set[tuple[int, bool]] = set()
    while queue:
        pc, switched = queue.popleft()
        if (pc, switched) in seen or pc not in code:
            continue
        seen.add((pc, switched))
        if switched:
            post.add(pc)
        else:
            pre.add(pc)
        next_switched = switched or (pc in sp_loads)
        for nxt in succs.get(pc, ()):
            queue.append((nxt, next_switched))
    return pre, post


def riscv_find_sp_loads_from_symbol(
    code: dict[int, tuple],
    *,
    symbol_addr: int,
    word: int,
    mask: int,
    gp_addr: int | None = None,
) -> set[int]:
    """Return PCs in *code* that load ``sp`` from global slot *symbol_addr*."""
    load_op = "ld" if word == 8 else "lw"
    const_addrs: dict[int, int] = {3: gp_addr & mask} if gp_addr is not None else {}
    hits: set[int] = set()
    for pc in sorted(code):
        op = code[pc]
        if op[0] == load_op and op[1] == 2:
            rn, imm = op[2], op[3]
            if rn in const_addrs and ((const_addrs[rn] + imm) & mask) == symbol_addr:
                hits.add(pc)
        riscv_update_const_addr(op, pc, mask, const_addrs)
    return hits


def riscv_route_epc_store(
    code: dict[int, tuple],
    *,
    mepc_register: int,
    addend: int,
    store_ops: tuple[str, ...] = ("sd", "sw"),
) -> int | None:
    """Return the PC storing ``mepc + addend`` into ``0(sp)``, or ``None``."""
    values: dict[int, tuple[str, int]] = {mepc_register: ("mepc", 0)}
    for pc in sorted(code):
        op = code[pc]
        if op[0] == "addi":
            source = values.get(op[2])
            if source is None:
                values.pop(op[1], None)
            else:
                values[op[1]] = (source[0], source[1] + op[3])
        elif op[0] in store_ops and op[2] == 2 and op[3] == 0:
            if values.get(op[1]) == ("mepc", addend):
                return pc
        else:
            written = riscv_written_register(op)
            if written is not None:
                values.pop(written, None)
    return None


def riscv_decode_until_return(
    elf: ElfImage, start: int, *, limit: int = 128
) -> dict[int, tuple]:
    """Decode sequential RISC-V instructions from *start* through ``ret``/``jalr``."""
    section = next(
        (
            item
            for item in elf.sections
            if item.flags & 4 and item.address <= start < item.address + len(item.data)
        ),
        None,
    )
    if section is None or start % 2:
        raise EvidenceError("code anchor unavailable")
    end = section.address + len(section.data)
    xlen = elf.pointer_size * 8
    result: dict[int, tuple] = {}
    pc = start
    while pc < end and len(result) < limit:
        raw = elf.read_at(pc, 2)
        if raw is None:
            raise EvidenceError("instruction unavailable")
        size = riscv_instruction_size(raw)
        if pc + size > end:
            raise EvidenceError("instruction outside code range")
        word_raw = raw if size == 2 else elf.read_at(pc, 4)
        assert word_raw is not None
        op = riscv_code_decoder(int.from_bytes(word_raw, "little"), size, pc, xlen)
        result[pc] = op
        pc += size
        if op[0] in ("ret", "jalr"):
            return result
    raise EvidenceError("instruction budget exceeded")
