"""Static Thumb analysis helpers for FreeRTOS ``vTaskSwitchContext`` (pure)."""

from __future__ import annotations

from collections import deque

from core.elf import ElfImage
from core.insn_thumb import ThumbInstruction
from core.insn_thumb import decode_thumb as _decode_thumb
from core.insn_thumb import literal_pool_start as _literal_pool_start
from core.insn_thumb import resolved_literal as _resolved_literal
from core.insn_thumb import semantic_token as _semantic_token

_MAX_SWITCH_INSTRUCTIONS = 512
_MAX_SWITCH_PARTS = 8
_AAPCS_CALLER_SAVED = frozenset({0, 1, 2, 3, 12, 14})

# NOTE: Decoder mnemonics grouped by register-write behavior; register-source
# tracking trusts only deterministic single-register dataflow inside one basic
# block and drops tracked state on every other write.
_LOAD_RT = frozenset({"ldr_imm", "ldr_literal", "ldr_reg"})
_MULTI_LOAD = frozenset({"pop", "ldm", "ldmia", "ldmdb"})
_MULTI_STORE = frozenset({"push", "stm", "stmia", "stmdb"})
_SINGLE_STORE = frozenset({"str_imm", "str_reg"})
_STORES = _SINGLE_STORE | _MULTI_STORE
_CALL_MNEMONICS = frozenset({"bl", "blx", "blx_reg", "bx"})
_BRANCH_MNEMONICS = frozenset({"b", "b_cond", "cbz", "cbnz"})
_SWITCH_EDGE_MNEMONICS = _BRANCH_MNEMONICS | {"bl"}


def _mapping_code_spans(
    elf: ElfImage, start: int, end: int
) -> tuple[tuple[int, int], ...]:
    """Split one symbol span into pure-code intervals at mapping anchors.

    ``$d`` starts a data region and ``$t``/``$a``/``$x`` resumes code, so a
    compiler-emitted inline literal pool does not get decoded as instructions.
    """
    anchors = sorted(
        (address, name)
        for name, address in elf.anchors
        if start < address < end and name.startswith(("$d", "$t", "$a", "$x"))
    )
    spans: list[tuple[int, int]] = []
    cursor = start
    in_code = True
    for address, name in anchors:
        if name.startswith("$d"):
            if in_code:
                if address > cursor:
                    spans.append((cursor, address))
                in_code = False
        elif not in_code:
            cursor = address
            in_code = True
    if in_code and end > cursor:
        spans.append((cursor, end))
    return tuple(spans)


def code_stream_end(elf: ElfImage, start: int, end: int) -> int:
    """Return the exclusive end of a function's trailing pure-code region."""
    spans = _mapping_code_spans(elf, start, end)
    if not spans:
        return start
    last_start = spans[-1][0]
    code_end = spans[-1][1]
    pool = _literal_pool_start(elf, start, end)
    if last_start <= pool < code_end:
        code_end = pool
    # NOTE: Only the trailing literal pool shrinks the code bound; an inline pool
    # targeted from an earlier code span belongs to that span's data gap.
    address = last_start
    while address < code_end:
        decoded = _decode_thumb(elf, address, code_end)
        if isinstance(decoded, str):
            break
        if decoded.mnemonic == "ldr_literal":
            target = decoded.operands.get("literal")
            if isinstance(target, int) and last_start < target < code_end:
                code_end = min(code_end, target)
        address += decoded.size
    return code_end


def _code_spans(elf: ElfImage, start: int, end: int) -> tuple[tuple[int, int], ...]:
    """Pure-code intervals with the trailing literal pool removed."""
    spans = list(_mapping_code_spans(elf, start, end))
    if not spans:
        return ()
    code_end = code_stream_end(elf, start, end)
    last_start, last_end = spans[-1]
    if code_end <= last_start:
        spans.pop()
    elif code_end < last_end:
        spans[-1] = (last_start, code_end)
    return tuple((low, high) for low, high in spans if high > low)


def collect_switch_spans(
    elf: ElfImage, start: int, end: int
) -> tuple[tuple[int, int], ...]:
    """Return ``vTaskSwitchContext``'s span plus directly targeted split clones."""
    clones = elf.clone_symbols("vTaskSwitchContext")
    if not clones:
        return ((start, end),)
    by_start: dict[int, set[int]] = {}
    for symbol in clones:
        by_start.setdefault(symbol.start, set()).add(symbol.end)
    companions = {
        sym_start: (sym_start, next(iter(ends)))
        for sym_start, ends in by_start.items()
        if len(ends) == 1
    }
    spans: list[tuple[int, int]] = [(start, end)]
    seen = {(start, end)}
    queue: deque[tuple[int, int]] = deque(spans)
    while queue:
        cur_start, cur_end = queue.popleft()
        instructions, _reason = decode_switch_instructions(elf, cur_start, cur_end)
        if instructions is None:
            continue
        for instruction in instructions:
            if instruction.mnemonic not in _SWITCH_EDGE_MNEMONICS:
                continue
            target = instruction.operands.get("target")
            if isinstance(target, int) and target in companions:
                comp = companions[target]
                if comp not in seen:
                    seen.add(comp)
                    spans.append(comp)
                    if len(spans) >= _MAX_SWITCH_PARTS:
                        return tuple(spans)
                    queue.append(comp)
    return tuple(spans)


def decode_switch_instructions(
    elf: ElfImage,
    start: int,
    end: int,
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
) -> tuple[tuple[ThumbInstruction, ...] | None, str]:
    """Decode every instruction in the switch function's pure-code spans."""
    spans: list[tuple[int, int]] = []
    for raw_start, raw_end in ((start, end), *extra_spans):
        spans.extend(_code_spans(elf, raw_start, raw_end))
    if not spans:
        return None, "scheduler-profile-mismatch:vTaskSwitchContext:no-code"
    instructions: list[ThumbInstruction] = []
    for span_start, span_end in spans:
        address = span_start
        while address < span_end:
            if len(instructions) >= _MAX_SWITCH_INSTRUCTIONS:
                return None, "scheduler-profile-mismatch:vTaskSwitchContext:budget"
            decoded = _decode_thumb(elf, address, span_end)
            if isinstance(decoded, str):
                return None, "scheduler-profile-mismatch:vTaskSwitchContext:unreadable"
            instructions.append(decoded)
            address += decoded.size
    return tuple(instructions), "ok"


def _written_registers(instruction: ThumbInstruction) -> set[int] | None:
    """Registers an instruction certainly writes; ``None`` means unknown."""
    operands = instruction.operands
    mnemonic = instruction.mnemonic
    if mnemonic == "other":
        return None
    written: set[int] = set()
    if mnemonic in _MULTI_LOAD:
        reglist = operands.get("reglist")
        if isinstance(reglist, int):
            written.update(
                register for register in range(16) if reglist >> register & 1
            )
        written.add(13)
        if operands.get("wback") and isinstance(operands.get("rn"), int):
            written.add(int(operands["rn"]))
    elif mnemonic == "push":
        written.add(13)
    elif mnemonic in _MULTI_STORE:
        if operands.get("wback") and isinstance(operands.get("rn"), int):
            written.add(int(operands["rn"]))
    elif mnemonic in _LOAD_RT:
        rt = operands.get("rt")
        if isinstance(rt, int):
            written.add(int(rt))
    elif mnemonic not in _STORES:
        rd = operands.get("rd")
        if isinstance(rd, int):
            written.add(int(rd))
    return written


def _switch_edges(
    instructions: tuple[ThumbInstruction, ...],
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
) -> dict[int, tuple[int, ...]]:
    """Return local Thumb control-flow successors for one decoded switch body."""
    by_addr = {instruction.address for instruction in instructions}
    edges: dict[int, list[int]] = {
        instruction.address: [] for instruction in instructions
    }
    companion_entries = {es for es, _ in extra_spans}
    call_returns: dict[int, list[int]] = {}
    for instruction in instructions:
        if instruction.mnemonic == "bl":
            call_target = instruction.operands.get("target")
            if isinstance(call_target, int) and call_target in companion_entries:
                ret_addr = instruction.address + instruction.size
                if ret_addr in by_addr:
                    call_returns.setdefault(call_target, []).append(ret_addr)
    it_remaining = 0
    for instruction in instructions:
        in_it = it_remaining > 0
        if instruction.mnemonic == "it":
            it_remaining = int(instruction.operands.get("count", 1))
        elif in_it:
            it_remaining -= 1
        mnemonic = instruction.mnemonic
        next_addr = instruction.address + instruction.size
        fallthrough = next_addr if next_addr in by_addr else None
        reglist = instruction.operands.get("reglist")
        reglist_int = int(reglist) if isinstance(reglist, int) else 0
        pop_pc = (
            mnemonic == "pop" and instruction.size == 2 and bool(reglist_int & (1 << 8))
        ) or (mnemonic in {"pop", "ldmia", "ldmdb"} and bool(reglist_int & (1 << 15)))
        target = instruction.operands.get("target")
        target_addr = target if isinstance(target, int) and target in by_addr else None
        if mnemonic == "b":
            if target_addr is not None:
                edges[instruction.address].append(target_addr)
            if in_it and fallthrough is not None:
                edges[instruction.address].append(fallthrough)
        elif mnemonic == "bl" and target_addr in companion_entries:
            edges[instruction.address].append(target_addr)
        elif mnemonic in {"b_cond", "cbz", "cbnz"}:
            if fallthrough is not None:
                edges[instruction.address].append(fallthrough)
            if target_addr is not None:
                edges[instruction.address].append(target_addr)
        elif pop_pc or mnemonic == "bx":
            if in_it and fallthrough is not None:
                edges[instruction.address].append(fallthrough)
            for es, ee in extra_spans:
                if es <= instruction.address < ee and es in call_returns:
                    edges[instruction.address].extend(call_returns[es])
        elif fallthrough is not None:
            edges[instruction.address].append(fallthrough)
    return {address: tuple(targets) for address, targets in edges.items()}


def _indexed_store_candidates(
    elf: ElfImage,
    instructions: tuple[ThumbInstruction, ...],
    tcb_pointer: int,
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
) -> list[ThumbInstruction] | str:
    """Find indexed stores through a provably literal ``&pxCurrentTCBs`` base."""
    edges = _switch_edges(instructions, extra_spans=extra_spans)
    by_addr = {instruction.address: instruction for instruction in instructions}
    entry = instructions[0].address
    states: dict[int, frozenset[int]] = {entry: frozenset()}
    queue: deque[int] = deque([entry])
    candidates: dict[int, ThumbInstruction] = {}
    while queue:
        address = queue.popleft()
        instruction = by_addr[address]
        state = states[address]
        mnemonic = instruction.mnemonic
        rn = instruction.operands.get("rn")
        if mnemonic in _STORES and isinstance(rn, int) and rn in state:
            rt = instruction.operands.get("rt")
            if (
                mnemonic == "str_reg"
                and instruction.operands.get("shift_amount") == 2
                and isinstance(rt, int)
                and rt != rn
            ):
                candidates[instruction.address] = instruction
            else:
                return "scheduler-profile-mismatch:vTaskSwitchContext:ambiguous-store"
        written = _written_registers(instruction)
        if written is None:
            out: set[int] = set()
        else:
            out = set(state).difference(written)
        if mnemonic == "bl":
            out.difference_update(_AAPCS_CALLER_SAVED)
        if mnemonic == "ldr_literal":
            rt = instruction.operands.get("rt")
            if (
                isinstance(rt, int)
                and _resolved_literal(elf, instruction) == tcb_pointer
            ):
                out.add(rt)
        next_state = frozenset(out)
        for target in edges[address]:
            if target == entry:
                continue
            previous = states.get(target)
            merged = next_state if previous is None else previous & next_state
            if previous is None or merged != previous:
                states[target] = merged
                queue.append(target)
    if not candidates:
        return []
    store = next(iter(candidates.values()))
    if any(
        instruction.mnemonic == "other" and instruction.address < store.address
        for instruction in instructions
    ):
        return "scheduler-profile-mismatch:vTaskSwitchContext:opaque-instruction"
    return list(candidates.values())


def _indexed_switch_update(
    elf: ElfImage,
    instructions: tuple[ThumbInstruction, ...],
    tcb_pointer: int,
    *,
    extra_spans: tuple[tuple[int, int], ...],
) -> tuple[ThumbInstruction, str] | str:
    """Prove the SMP ``vTaskSwitchContext`` barrier (owner update or select call)."""
    barriers: list[tuple[ThumbInstruction, bool]] = []
    select = elf.symbol_address("prvSelectHighestPriorityTask")
    if select is not None:
        calls = [
            instruction
            for instruction in instructions
            if instruction.mnemonic == "bl"
            and isinstance(instruction.operands.get("target"), int)
            and (int(instruction.operands["target"]) & ~1) == (select & ~1)
        ]
        if len(calls) > 1:
            return "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
        if calls:
            barriers.append((calls[0], False))
    found = _indexed_store_candidates(
        elf, instructions, tcb_pointer, extra_spans=extra_spans
    )
    if isinstance(found, str):
        return found
    if len(found) > 1:
        return "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    barriers.extend((store, True) for store in found)
    if len(barriers) != 1:
        return "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    barrier, indexed = barriers[0]
    following = next(
        (
            instruction.mnemonic
            for instruction in instructions
            if instruction.address == barrier.address + barrier.size
        ),
        None,
    )
    if following is None:
        return "scheduler-profile-mismatch:vTaskSwitchContext:update-boundary"
    signature = (
        f"vTaskSwitchContext:count={len(instructions)}"
        f":store={_semantic_token(elf, barrier)}"
        f":base={'literal' if indexed else 'select-call'}"
        f":source={'indexed-store' if indexed else 'out-of-line'}"
        f":after={following}"
    )
    return barrier, signature


def find_switch_update(
    elf: ElfImage,
    start: int,
    end: int,
    tcb_pointer: int,
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
    indexed: bool = False,
) -> tuple[ThumbInstruction, str] | str:
    """Prove one globally unique pxCurrentTCB store fed by a ready-list owner.

    Forward basic-block register-source tracking records registers that hold
    ``&pxCurrentTCB``, a ready-list item pointer or that item's owner.  A store
    through a proven ``&pxCurrentTCB`` base is accepted only when it is the
    single ``str rt, [rn, #0]`` whose source is a proven owner.  Control-flow
    joins, calls and opaque instructions invalidate the tracked state.  With
    ``indexed=True`` (SMP), the unique indexed ``pxCurrentTCBs`` store or the
    unique out-of-line ``prvSelectHighestPriorityTask`` call is accepted as the
    switch barrier.
    """
    instructions, reason = decode_switch_instructions(
        elf, start, end, extra_spans=extra_spans
    )
    if instructions is None:
        return reason
    first = instructions[0]
    if (
        first.address != start
        or first.mnemonic == "nop"
        or first.mnemonic in _SINGLE_STORE
    ):
        return "scheduler-profile-mismatch:vTaskSwitchContext:entry"
    if indexed:
        return _indexed_switch_update(
            elf, instructions, tcb_pointer, extra_spans=extra_spans
        )
    branch_targets = {es for es, _ in extra_spans} | {
        int(instruction.operands["target"])
        for instruction in instructions
        if instruction.mnemonic in _BRANCH_MNEMONICS
        and isinstance(instruction.operands.get("target"), int)
    }
    const_low16: dict[int, int] = {}
    tcb_addr_regs: set[int] = set()
    tcb_addr_origin: dict[int, str] = {}
    list_item_regs: set[int] = set()
    owner_regs: set[int] = set()

    def clear(register: int) -> None:
        const_low16.pop(register, None)
        tcb_addr_regs.discard(register)
        tcb_addr_origin.pop(register, None)
        list_item_regs.discard(register)
        owner_regs.discard(register)

    def clear_all() -> None:
        const_low16.clear()
        tcb_addr_regs.clear()
        tcb_addr_origin.clear()
        list_item_regs.clear()
        owner_regs.clear()

    candidates: list[tuple[ThumbInstruction, int, int, bool, str]] = []
    for instruction in instructions:
        if instruction.address in branch_targets:
            clear_all()
        operands = instruction.operands
        mnemonic = instruction.mnemonic
        rt = operands.get("rt") if isinstance(operands.get("rt"), int) else None
        rn = operands.get("rn") if isinstance(operands.get("rn"), int) else None
        imm = operands.get("imm") if isinstance(operands.get("imm"), int) else None
        base = 13 if mnemonic == "push" else rn
        base_is_list = rn is not None and rn in list_item_regs
        base_is_tcb = rn is not None and rn in tcb_addr_regs
        if mnemonic in _STORES and base in tcb_addr_regs:
            if mnemonic != "str_imm" or imm != 0 or rt is None:
                return "scheduler-profile-mismatch:vTaskSwitchContext:ambiguous-store"
            candidates.append(
                (
                    instruction,
                    int(rt),
                    int(base),
                    int(rt) in owner_regs,
                    tcb_addr_origin[int(base)],
                )
            )
        movt_low16 = (
            const_low16.get(int(operands["rd"]))
            if mnemonic == "movt" and isinstance(operands.get("rd"), int)
            else None
        )
        written = _written_registers(instruction)
        if written is None:
            clear_all()
        else:
            for register in written:
                clear(register)
        if mnemonic in _CALL_MNEMONICS:
            if mnemonic == "bx" and operands.get("rm") == 14:
                clear_all()
            else:
                for register in _AAPCS_CALLER_SAVED:
                    clear(register)
        if mnemonic == "ldr_literal":
            if rt is not None and _resolved_literal(elf, instruction) == tcb_pointer:
                tcb_addr_regs.add(int(rt))
                tcb_addr_origin[int(rt)] = "literal"
        elif (
            mnemonic in {"movw", "movt"}
            and isinstance(rd := operands.get("rd"), int)
            and imm is not None
        ):
            if mnemonic == "movw":
                const_low16[int(rd)] = int(imm) & 0xFFFF
            elif (
                movt_low16 is not None
                and ((int(imm) << 16) | movt_low16) == tcb_pointer
            ):
                tcb_addr_regs.add(int(rd))
                tcb_addr_origin[int(rd)] = "movw-movt"
        elif (
            mnemonic == "mov"
            and isinstance(rm := operands.get("rm"), int)
            and isinstance(target := operands.get("rd"), int)
        ):
            source = int(rm)
            if source in tcb_addr_regs:
                tcb_addr_regs.add(int(target))
                tcb_addr_origin[int(target)] = tcb_addr_origin[source]
            if source in list_item_regs:
                list_item_regs.add(int(target))
            if source in owner_regs:
                owner_regs.add(int(target))
        elif (
            mnemonic == "ldr_imm"
            and rt is not None
            and imm is not None
            and int(imm) > 0
        ):
            if base_is_list:
                owner_regs.add(int(rt))
            elif not base_is_tcb and rn != 13:
                list_item_regs.add(int(rt))
    if len(candidates) != 1:
        return "scheduler-profile-mismatch:vTaskSwitchContext:update-count"
    store, source, base, owner_proven, origin = candidates[0]
    if not owner_proven or source == base:
        return "scheduler-profile-mismatch:vTaskSwitchContext:update-source"
    following = store.address + store.size
    following_mnemonic = next(
        (
            instruction.mnemonic
            for instruction in instructions
            if instruction.address == following
        ),
        None,
    )
    if following_mnemonic is None:
        return "scheduler-profile-mismatch:vTaskSwitchContext:update-boundary"
    signature = (
        f"vTaskSwitchContext:count={len(instructions)}"
        f":store={_semantic_token(elf, store)}"
        f":base={origin}:source=list-item-owner"
        f":after={following_mnemonic}"
    )
    return store, signature


def switch_cfg_partition(
    instructions: tuple[ThumbInstruction, ...],
    store_address: int,
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
) -> tuple[frozenset[int], frozenset[int], frozenset[int]]:
    """Partition ``vTaskSwitchContext`` PCs relative to the unique TCB store.

    Follows intra-function Thumb control flow (including tail branches and
    direct ``bl`` calls into compiler-split companion clones) so cold blocks
    placed after the normal return keep their pre-update ownership. Returns
    the pre-update, post-update and shared sets.
    """
    edges = _switch_edges(instructions, extra_spans=extra_spans)

    pre: set[int] = set()
    queue = deque([instructions[0].address])
    while queue:
        addr = queue.popleft()
        if addr in pre:
            continue
        pre.add(addr)
        if addr == store_address:
            continue
        for nxt in edges[addr]:
            if nxt not in pre:
                queue.append(nxt)

    post: set[int] = set()
    queue = deque(edges.get(store_address, ()))
    while queue:
        addr = queue.popleft()
        if addr in post:
            continue
        post.add(addr)
        for nxt in edges[addr]:
            if nxt not in post:
                queue.append(nxt)

    return frozenset(pre - post), frozenset(post - pre), frozenset(pre & post)
