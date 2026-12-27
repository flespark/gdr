"""Static call/return/tail pre-decoder and dynamic shadow call stack tracker."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from core.elf import EM_ARM, EM_RISCV, ElfImage, _sign_extend, cpu_of
from core.insn_arm import decode_arm
from core.insn_riscv import EvidenceError, riscv_code_decoder, riscv_instruction_size
from core.insn_thumb import decode_thumb, read_thumb_u16

EventKind = Literal["call", "return", "tail"]


@dataclass(frozen=True)
class ControlFlowSite:
    """One statically decoded call, return, or candidate tail-branch site."""

    pc: int
    size: int
    kind: EventKind
    link_reg: int
    target: int | None
    conditional: bool
    mnemonic: str


@dataclass(frozen=True)
class ShadowFrame:
    """One active frame on the dynamic shadow call stack."""

    call_pc: int
    return_pc: int
    callee_pc: int
    link_reg: int
    tail_elided_pcs: tuple[int, ...] = ()
    caller_sp: int | None = None


def _base_function_name(name: str) -> str:
    return name.split(".cold", 1)[0]


def _it_count(mask: int) -> int:
    if mask == 0:
        return 0
    for bit in range(4):
        if mask & (1 << bit):
            return 4 - bit
    return 0


def _decode_thumb_extra(
    elf: ElfImage, addr: int, end: int
) -> tuple[str, int | None, int, bool] | None:
    """Decode Thumb call/branch encodings omitted from the leaf subset."""
    first = read_thumb_u16(elf, addr)
    if first is None:
        return None
    if first & 0xFF87 == 0x4780:
        return ("blx_reg", None, 2, False)
    if addr + 4 > end:
        return None
    if first & 0xF800 != 0xF000:
        return None
    second = read_thumb_u16(elf, addr + 2)
    if second is None:
        return None
    # B.W (unconditional T4)
    if second & 0xD000 == 0x9000:
        s = (first >> 10) & 1
        i1 = (~(((second >> 13) & 1) ^ s)) & 1
        i2 = (~(((second >> 11) & 1) ^ s)) & 1
        offset = _sign_extend(
            (s << 24)
            | (i1 << 23)
            | (i2 << 22)
            | ((first & 0x3FF) << 12)
            | ((second & 0x7FF) << 1),
            25,
        )
        return ("b_w", (addr + 4 + offset) & ~1, 4, False)
    # B<cond>.W (conditional T3, excluding architectural barrier/MSR space)
    if second & 0xD000 == 0x8000 and (first & 0x0380) != 0x0380:
        s = (first >> 10) & 1
        j2 = (second >> 11) & 1
        j1 = (second >> 13) & 1
        offset = _sign_extend(
            (s << 20)
            | (j2 << 19)
            | (j1 << 18)
            | ((first & 0x3F) << 12)
            | ((second & 0x7FF) << 1),
            21,
        )
        return ("b_cond_w", (addr + 4 + offset) & ~1, 4, True)
    # BLX <label>
    if second & 0xD001 == 0xC000:
        s = (first >> 10) & 1
        i1 = (~(((second >> 13) & 1) ^ s)) & 1
        i2 = (~(((second >> 11) & 1) ^ s)) & 1
        offset = _sign_extend(
            (s << 24)
            | (i1 << 23)
            | (i2 << 22)
            | ((first & 0x3FF) << 12)
            | ((second & 0x7FE) << 1),
            25,
        )
        return ("blx", ((addr + 4) & ~3) + offset, 4, False)
    return None


def _decode_riscv_site(
    raw: bytes, pc: int, xlen: int
) -> tuple[str, int, int | None, int | None] | None:
    """Decode RISC-V call/return/branch site including RV32 C.JAL."""
    size = riscv_instruction_size(raw)
    word = int.from_bytes(raw[:size], "little")
    if size == 2 and xlen == 32 and (word & 3) == 1 and (word >> 13) == 1:
        offset = (
            (((word >> 3) & 7) << 1)
            | (((word >> 11) & 1) << 4)
            | (((word >> 2) & 1) << 5)
            | (((word >> 7) & 1) << 6)
            | (((word >> 6) & 1) << 7)
            | (((word >> 9) & 3) << 8)
            | (((word >> 8) & 1) << 10)
            | (((word >> 12) & 1) << 11)
        )
        return ("jal", 1, pc + _sign_extend(offset, 12), None)
    try:
        op = riscv_code_decoder(word, size, pc, xlen)
    except EvidenceError:
        return None
    mnemonic = op[0]
    if mnemonic == "ret":
        return ("ret", 0, None, 1)
    if mnemonic == "jal":
        return ("jal", int(op[1]), int(op[2]), None)
    if mnemonic == "jalr":
        return ("jalr", int(op[1]), None, int(op[2]))
    return None


def _arm_code_spans(
    elf: ElfImage, sec_start: int, sec_end: int, default_thumb: bool
) -> list[tuple[int, int, bool]]:
    """Partition an Arm executable section into Thumb/A32 spans skipping ``$d`` data."""
    markers: list[tuple[int, str]] = []
    for name, addr in elf.anchors:
        prefix = name.split(".", 1)[0]
        if prefix in ("$t", "$a", "$d") and sec_start <= addr < sec_end:
            markers.append((addr, prefix))
    if markers:
        markers.sort(key=lambda item: item[0])
        deduped: list[tuple[int, str]] = []
        for addr, kind in markers:
            if deduped and deduped[-1][0] == addr:
                deduped[-1] = (addr, kind)
            else:
                deduped.append((addr, kind))
        spans: list[tuple[int, int, bool]] = []
        for idx, (addr, kind) in enumerate(deduped):
            span_end = deduped[idx + 1][0] if idx + 1 < len(deduped) else sec_end
            if span_end <= addr or kind == "$d":
                continue
            spans.append((addr, span_end, kind == "$t"))
        return spans

    if elf.symbols:
        spans = []
        for sym in elf.symbols:
            if sec_start <= sym.start < sec_end:
                is_thumb = default_thumb if sym.thumb is None else sym.thumb
                spans.append((sym.start, min(sym.end, sec_end), is_thumb))
        if spans:
            return spans
    return [(sec_start, sec_end, default_thumb)]


def _riscv_code_spans(
    elf: ElfImage, sec_start: int, sec_end: int
) -> list[tuple[int, int]]:
    """Partition a RISC-V executable section skipping ``$d`` data anchors."""
    markers: list[tuple[int, str]] = []
    for name, addr in elf.anchors:
        prefix = name.split(".", 1)[0]
        if prefix in ("$x", "$d") and sec_start <= addr < sec_end:
            markers.append((addr, prefix))
    if not markers:
        return [(sec_start, sec_end)]
    markers.sort(key=lambda item: item[0])
    spans: list[tuple[int, int]] = []
    for idx, (addr, kind) in enumerate(markers):
        span_end = markers[idx + 1][0] if idx + 1 < len(markers) else sec_end
        if span_end <= addr or kind == "$d":
            continue
        spans.append((addr, span_end))
    return spans


@dataclass(frozen=True)
class StaticControlFlowTable:
    """Pre-decoded ELF call, return, and tail-branch sites for one image."""

    arch: Literal["arm", "riscv"]
    pointer_size: int
    sites: dict[int, ControlFlowSite]
    func_starts: dict[int, str]
    func_ranges: tuple[tuple[int, int, str], ...]

    def enclosing_function(self, pc: int) -> str | None:
        """Return the enclosing function name for *pc*, if known."""
        norm = pc & ~1 if self.arch == "arm" else pc
        for start, end, name in self.func_ranges:
            if start <= norm < end:
                return name
        return None

    def is_tail_target(self, target_pc: int, *, from_pc: int) -> bool:
        """Whether jumping from *from_pc* to *target_pc* enters a distinct function."""
        norm_target = target_pc & ~1 if self.arch == "arm" else target_pc
        target_name = self.func_starts.get(norm_target)
        if target_name is None:
            return False
        source_name = self.enclosing_function(from_pc)
        if source_name is None:
            return True
        if norm_target == (from_pc & ~1 if self.arch == "arm" else from_pc):
            return False
        return _base_function_name(target_name) != _base_function_name(source_name)

    @classmethod
    def from_elf(cls, elf: ElfImage) -> StaticControlFlowTable:
        """Decode all control-flow transfer instructions from *elf* once."""
        arch: Literal["arm", "riscv"] = "riscv" if elf.machine == EM_RISCV else "arm"
        func_starts: dict[int, str] = {}
        func_ranges_list: list[tuple[int, int, str]] = []
        for sym in (*elf.symbols, *elf.zero_size_functions):
            start = sym.start & ~1 if arch == "arm" else sym.start
            func_starts.setdefault(start, sym.name)
            if sym.size > 0:
                func_ranges_list.append((start, start + sym.size, sym.name))
        func_ranges_list.sort(key=lambda item: item[0])
        func_ranges = tuple(func_ranges_list)

        def _is_distinct_func(target: int, source_pc: int) -> bool:
            norm_target = target & ~1 if arch == "arm" else target
            target_name = func_starts.get(norm_target)
            if target_name is None:
                return False
            for start, end, name in func_ranges:
                if start <= source_pc < end:
                    return _base_function_name(target_name) != _base_function_name(name)
            return True

        sites: dict[int, ControlFlowSite] = {}
        cpu = cpu_of(elf)
        default_thumb = cpu.isa != "armv7-a"

        if elf.machine == EM_ARM:
            for sec in elf.sections:
                if not sec.flags & 4 or not sec.data:
                    continue
                sec_start = sec.address
                sec_end = sec.address + len(sec.data)
                for span_start, span_end, is_thumb in _arm_code_spans(
                    elf, sec_start, sec_end, default_thumb
                ):
                    if is_thumb:
                        _scan_thumb_span(
                            elf,
                            span_start,
                            span_end,
                            sites,
                            _is_distinct_func,
                        )
                    else:
                        _scan_arm_span(
                            elf,
                            span_start,
                            span_end,
                            sites,
                            _is_distinct_func,
                        )
        elif elf.machine == EM_RISCV:
            xlen = elf.pointer_size * 8
            for sec in elf.sections:
                if not sec.flags & 4 or not sec.data:
                    continue
                sec_start = sec.address
                sec_end = sec.address + len(sec.data)
                for span_start, span_end in _riscv_code_spans(elf, sec_start, sec_end):
                    _scan_riscv_span(
                        elf,
                        span_start,
                        span_end,
                        xlen,
                        sites,
                        _is_distinct_func,
                    )

        return cls(
            arch=arch,
            pointer_size=elf.pointer_size,
            sites=sites,
            func_starts=func_starts,
            func_ranges=func_ranges,
        )


def _scan_thumb_span(
    elf: ElfImage,
    start: int,
    end: int,
    sites: dict[int, ControlFlowSite],
    is_distinct_func: object,
) -> None:
    addr = start
    it_remaining = 0
    while addr + 2 <= end:
        decoded = decode_thumb(elf, addr, end)
        if isinstance(decoded, str):
            addr += 2
            it_remaining = max(0, it_remaining - 1)
            continue
        in_it = it_remaining > 0
        if decoded.mnemonic == "it":
            it_remaining = _it_count(int(decoded.operands.get("mask", 0)))
            addr += decoded.size
            continue
        if it_remaining > 0:
            it_remaining -= 1

        mnemonic = decoded.mnemonic
        ops = decoded.operands
        size = decoded.size

        if mnemonic == "bl":
            target = int(ops["target"]) & ~1
            sites[addr] = ControlFlowSite(addr, size, "call", 14, target, in_it, "bl")
        elif mnemonic == "bx":
            rm = int(ops["rm"])
            if rm == 14:
                sites[addr] = ControlFlowSite(
                    addr, size, "return", 14, None, in_it, "bx_lr"
                )
            else:
                sites[addr] = ControlFlowSite(
                    addr, size, "tail", 14, None, in_it, "bx_reg"
                )
        elif mnemonic == "mov" and ops.get("rd") == 15 and ops.get("rm") == 14:
            sites[addr] = ControlFlowSite(
                addr, size, "return", 14, None, in_it, "mov_pc_lr"
            )
        elif mnemonic == "pop" and int(ops.get("reglist", 0)) & 0x100:
            sites[addr] = ControlFlowSite(
                addr, size, "return", 14, None, in_it, "pop_pc"
            )
        elif (
            mnemonic == "ldmia"
            and ops.get("rn") == 13
            and ops.get("wback")
            and (int(ops.get("reglist", 0)) & (1 << 15))
        ):
            sites[addr] = ControlFlowSite(
                addr, size, "return", 14, None, in_it, "ldmia_pc"
            )
        elif mnemonic == "ldr_post" and ops.get("rt") == 15 and ops.get("rn") == 13:
            sites[addr] = ControlFlowSite(
                addr, size, "return", 14, None, in_it, "ldr_pc_post"
            )
        elif mnemonic in ("b", "b_cond"):
            target = int(ops["target"]) & ~1
            if callable(is_distinct_func) and is_distinct_func(target, addr):
                sites[addr] = ControlFlowSite(
                    addr,
                    size,
                    "tail",
                    14,
                    target,
                    in_it or mnemonic == "b_cond",
                    mnemonic,
                )
        elif mnemonic == "other":
            extra = _decode_thumb_extra(elf, addr, end)
            if extra is not None:
                ex_mnem, ex_target, ex_size, ex_cond = extra
                if ex_mnem in ("blx_reg", "blx"):
                    sites[addr] = ControlFlowSite(
                        addr, ex_size, "call", 14, ex_target, in_it, ex_mnem
                    )
                elif (
                    ex_target is not None
                    and callable(is_distinct_func)
                    and is_distinct_func(ex_target, addr)
                ):
                    sites[addr] = ControlFlowSite(
                        addr,
                        ex_size,
                        "tail",
                        14,
                        ex_target,
                        in_it or ex_cond,
                        ex_mnem,
                    )
        addr += size


def _scan_arm_span(
    elf: ElfImage,
    start: int,
    end: int,
    sites: dict[int, ControlFlowSite],
    is_distinct_func: object,
) -> None:
    addr = start
    while addr + 4 <= end:
        decoded = decode_arm(elf, addr, end)
        if isinstance(decoded, str):
            addr += 4
            continue
        mnemonic = decoded.mnemonic
        ops = decoded.operands
        cond = ops.get("cond", "al")
        conditional = cond not in ("al", "unconditional")

        if mnemonic in ("bl", "blx"):
            target = int(ops["target"]) & ~1
            sites[addr] = ControlFlowSite(
                addr, 4, "call", 14, target, conditional, mnemonic
            )
        elif mnemonic == "bx":
            rm = int(ops["rm"])
            if rm == 14:
                sites[addr] = ControlFlowSite(
                    addr, 4, "return", 14, None, conditional, "bx_lr"
                )
            else:
                sites[addr] = ControlFlowSite(
                    addr, 4, "tail", 14, None, conditional, "bx_reg"
                )
        elif mnemonic == "mov" and ops.get("rd") == 15 and ops.get("rm") == 14:
            sites[addr] = ControlFlowSite(
                addr, 4, "return", 14, None, conditional, "mov_pc_lr"
            )
        elif (
            mnemonic.startswith("ldm")
            and ops.get("rn") == 13
            and ops.get("wback")
            and (int(ops.get("reglist", 0)) & (1 << 15))
        ):
            sites[addr] = ControlFlowSite(
                addr, 4, "return", 14, None, conditional, f"{mnemonic}_pc"
            )
        elif (
            mnemonic == "ldr"
            and ops.get("rd") == 15
            and ops.get("rn") == 13
            and not ops.get("pre")
        ):
            sites[addr] = ControlFlowSite(
                addr, 4, "return", 14, None, conditional, "ldr_pc_post"
            )
        elif (
            mnemonic == "b"
            and callable(is_distinct_func)
            and is_distinct_func(int(ops["target"]) & ~1, addr)
        ):
            sites[addr] = ControlFlowSite(
                addr,
                4,
                "tail",
                14,
                int(ops["target"]) & ~1,
                conditional,
                "b",
            )
        elif mnemonic == "other":
            word = int(ops.get("word", 0))
            if word & 0x0FFFFFF0 == 0x012FFF30:
                sites[addr] = ControlFlowSite(
                    addr, 4, "call", 14, None, conditional, "blx_reg"
                )
        addr += 4


def _scan_riscv_span(
    elf: ElfImage,
    start: int,
    end: int,
    xlen: int,
    sites: dict[int, ControlFlowSite],
    is_distinct_func: object,
) -> None:
    addr = start
    while addr + 2 <= end:
        half = elf.read_at(addr, 2)
        if half is None:
            addr += 2
            continue
        size = riscv_instruction_size(half)
        if addr + size > end:
            break
        raw = elf.read_at(addr, size)
        if raw is None:
            addr += size
            continue
        decoded = _decode_riscv_site(raw, addr, xlen)
        if decoded is not None:
            mnemonic, rd, target, rs1 = decoded
            if mnemonic == "ret":
                sites[addr] = ControlFlowSite(
                    addr, size, "return", 1, None, False, "ret"
                )
            elif mnemonic == "jal":
                if rd in (1, 5):
                    sites[addr] = ControlFlowSite(
                        addr, size, "call", rd, target, False, "jal"
                    )
                elif (
                    rd == 0
                    and target is not None
                    and callable(is_distinct_func)
                    and is_distinct_func(target, addr)
                ):
                    sites[addr] = ControlFlowSite(
                        addr, size, "tail", 1, target, False, "j_tail"
                    )
            elif mnemonic == "jalr":
                if rd in (1, 5):
                    sites[addr] = ControlFlowSite(
                        addr, size, "call", rd, None, False, "jalr"
                    )
                elif rd == 0 and rs1 in (1, 5):
                    sites[addr] = ControlFlowSite(
                        addr,
                        size,
                        "return",
                        rs1,
                        None,
                        False,
                        "jr_ra" if rs1 == 1 else "jr_t0",
                    )
                elif rd == 0 and rs1 is not None:
                    sites[addr] = ControlFlowSite(
                        addr, size, "tail", 1, None, False, "jr_tail"
                    )
        addr += size


class ShadowStackTracker:
    """Dynamic ground-truth shadow call stack updated at pre-decoded sites."""

    def __init__(
        self,
        table: StaticControlFlowTable,
        *,
        entry_pc: int,
        root_sentinel_pc: int,
    ) -> None:
        self.table = table
        default_lr = 14 if table.arch == "arm" else 1
        norm_entry = entry_pc & ~1 if table.arch == "arm" else entry_pc
        norm_root = root_sentinel_pc & ~1 if table.arch == "arm" else root_sentinel_pc
        self.root_sentinel_pc = norm_root
        self.frames: list[ShadowFrame] = [
            ShadowFrame(
                call_pc=0,
                return_pc=norm_root,
                callee_pc=norm_entry,
                link_reg=default_lr,
            )
        ]
        self._pending: tuple[ControlFlowSite, int | None] | None = None

    def _normalize(self, pc: int) -> int:
        return pc & ~1 if self.table.arch == "arm" else pc

    def on_step(self, pc: int, sp: int | None = None) -> None:
        """Advance shadow state on execution reaching *pc* after any pending transfer."""
        norm_pc = self._normalize(pc)
        if self._pending is not None:
            site, prev_sp = self._pending
            self._pending = None
            self._commit(site, norm_pc, prev_sp)
        site = self.table.sites.get(norm_pc)
        if site is not None:
            self._pending = (site, sp)

    def _commit(
        self, site: ControlFlowSite, next_pc: int, caller_sp: int | None
    ) -> None:
        fallthrough = site.pc + site.size
        if site.kind == "call":
            if site.conditional and next_pc == fallthrough:
                return
            self.frames.append(
                ShadowFrame(
                    call_pc=site.pc,
                    return_pc=fallthrough,
                    callee_pc=next_pc,
                    link_reg=site.link_reg,
                    caller_sp=caller_sp,
                )
            )
            return

        if site.kind == "return":
            if next_pc == fallthrough:
                return
            for idx in range(len(self.frames) - 1, -1, -1):
                if self.frames[idx].link_reg == site.link_reg:
                    del self.frames[idx:]
                    return
            return

        if site.kind == "tail":
            if next_pc == fallthrough:
                return
            if self.frames and self.table.is_tail_target(next_pc, from_pc=site.pc):
                top = self.frames[-1]
                self.frames[-1] = replace(
                    top,
                    callee_pc=next_pc,
                    tail_elided_pcs=(*top.tail_elided_pcs, site.pc),
                )

    def expected_caller_pcs(self) -> tuple[int, ...]:
        """Return expected caller PCs from innermost frame out to ``root_sentinel_pc``."""
        return tuple(frame.return_pc for frame in reversed(self.frames))

    def snapshot_frames(self) -> tuple[ShadowFrame, ...]:
        """Return an immutable snapshot of active shadow frames."""
        return tuple(self.frames)
