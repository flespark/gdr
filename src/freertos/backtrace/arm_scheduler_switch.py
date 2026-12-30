"""Compiled FreeRTOS ARM M-profile scheduler-transition evidence (pure).

The module proves the PendSV/SVC/start-first-task instruction sequences of the
supported FreeRTOS GCC ports (``ARM_CM0``, ``ARM_CM3``, ``ARM_CM4F``, and
``ARM_CM33_NTZ`` basic, FPU, SMP, and MPU wrappers v2 profiles) from the loaded
ELF and classifies a live stop inside them.  A symbol-relative decoder keeps
this independent of any one fixture's link address.  Owner-consistent seeds
for classified stages live in :mod:`freertos.backtrace.scheduler_seed_arm`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass

from core.elf import EM_ARM, ElfImage
from core.insn_thumb import (
    ThumbInstruction,
    decode_expected_thumb,
    decode_thumb_stream,
)
from core.insn_thumb import (
    decode_thumb as _decode_thumb,
)
from core.insn_thumb import (
    expect_thumb as _expect,
)
from core.insn_thumb import (
    resolved_literal as _resolved_literal,
)

from .arm_scheduler_specs import (
    _CORE_LR_REGLIST,
    _MASK_PRIORITY_TOKEN,
    _MAX_PROFILE_INSTRUCTIONS,
    _PSPLIM_SYSM,
    _VTOR_ADDRESS,
    _port_spec,
    _PortSpec,
)
from .arm_switch_static import (
    code_stream_end as _code_stream_end,
)
from .arm_switch_static import (
    collect_switch_spans as _collect_switch_spans,
)
from .arm_switch_static import (
    decode_switch_instructions as _decode_switch_instructions,
)
from .arm_switch_static import (
    find_switch_update as _find_switch_update,
)
from .arm_switch_static import (
    switch_cfg_partition as _switch_cfg_partition,
)

ARM_SCHEDULER_SYMBOLS = frozenset(
    (
        "PendSV_Handler",
        "SVC_Handler",
        "prvPortStartFirstTask",
        "vStartFirstTask",
        "vRestoreContextOfFirstTask",
        "vTaskSwitchContext",
    )
)


@dataclass(frozen=True)
class SchedulerProfile:
    """Verified symbol-relative addresses of one ARM M-profile switch sequence.

    Stage addresses are instruction addresses: a breakpoint there stops
    *before* that instruction executes.  The profile is invalid unless every
    sequence and the ``pxCurrentTCB`` update inside ``vTaskSwitchContext``
    matched the compiled bytes.
    """

    profile_id: str
    fingerprint: str
    pendsv_start: int
    pendsv_end: int
    svc_start: int
    svc_end: int
    start_first_start: int
    start_first_end: int
    switch_start: int
    switch_end: int
    pendsv_entry: int
    pendsv_save_pending: int
    pendsv_save_written: int | None
    pendsv_writeback: int
    pendsv_switch_call: int
    pendsv_after_switch: int
    pendsv_select: int
    pendsv_saved_sp: int
    pendsv_restored_pending_psp: int
    pendsv_psp_written: int | None
    pendsv_exception_return: int
    svc_entry: int
    svc_saved_sp: int
    svc_restored_pending_psp: int
    svc_psp_written: int
    svc_exception_return: int
    start_first_svc: int
    switch_entry: int
    switch_update: int | None
    switch_after_update: int | None
    switch_return: int
    px_current_tcb: int
    port: str = "arm-cm3"
    svc_symbol: str = "SVC_Handler"
    start_first_symbol: str = "prvPortStartFirstTask"
    switch_pre_pcs: frozenset[int] = frozenset()
    switch_post_pcs: frozenset[int] = frozenset()
    switch_static_reason: str = "ok"
    switch_shared_pcs: frozenset[int] = frozenset()
    switch_spans: tuple[tuple[int, int], ...] = ()
    is_smp: bool = False
    switch_signature: str = ""
    context_in_tcb: bool = False
    mpu_regions: int | None = None
    pendsv_save_partial: int | None = None
    pendsv_program_mpu: int | None = None
    pendsv_restore_context: int | None = None
    pendsv_restore_context_done: int | None = None
    svc_restore_context_done: int | None = None

    @property
    def all_switch_spans(self) -> tuple[tuple[int, int], ...]:
        """Return all verified ``vTaskSwitchContext`` spans (entry plus split parts)."""
        return self.switch_spans or ((self.switch_start, self.switch_end),)

    def in_switch_span(self, pc: int) -> bool:
        """Return whether *pc* lies inside ``vTaskSwitchContext`` or a split part."""
        return any(start <= pc < end for start, end in self.all_switch_spans)


@dataclass(frozen=True)
class SchedulerStage:
    """One exact scheduler stop and the context that owns it."""

    name: str
    owner: str
    seed: str
    pc: int


def _decode_stream(
    elf: ElfImage, symbol: str, start: int, end: int, limit: int
) -> tuple[tuple[str, ...] | None, str]:
    """Decode every instruction in one pure-code span."""
    return decode_thumb_stream(
        elf, symbol, start, end, limit, prefix="scheduler-profile"
    )


def _basepri_mask_ok(instruction: ThumbInstruction) -> bool:
    """Accept any legal non-zero 8-bit BASEPRI mask loaded into r0."""
    if instruction.mnemonic not in {"mov_imm", "movw"}:
        return False
    if instruction.operands.get("rd") != 0:
        return False
    imm = instruction.operands.get("imm")
    return isinstance(imm, int) and 0 < imm <= 0xFF


def _decode_expected(
    elf: ElfImage,
    symbol: str,
    start: int,
    end: int,
    expected: tuple[tuple[str, Mapping[str, int | bool | str]], ...],
    *,
    mask_index: int | None = None,
) -> tuple[tuple[ThumbInstruction, ...] | None, str]:
    """Decode a fixed naked-assembly sequence; one slot uses a mask predicate."""
    if mask_index is None:
        return decode_expected_thumb(
            elf,
            symbol,
            start,
            end,
            expected,
            prefix="scheduler-profile",
        )
    instructions: list[ThumbInstruction] = []
    address = start
    for index, (mnemonic, operands) in enumerate(expected):
        if address < start or address >= end or index >= _MAX_PROFILE_INSTRUCTIONS:
            return None, f"scheduler-profile-mismatch:{symbol}:{index}:truncated"
        decoded = _decode_thumb(elf, address, end)
        if isinstance(decoded, str):
            return None, f"scheduler-profile-mismatch:{symbol}:{index}:{decoded}"
        if index == mask_index:
            if not _basepri_mask_ok(decoded):
                return None, f"scheduler-profile-mismatch:{symbol}:{index}:basepri-mask"
        elif not _expect(decoded, mnemonic, operands):
            return None, f"scheduler-profile-mismatch:{symbol}:{index}"
        instructions.append(decoded)
        address += decoded.size
    return tuple(instructions), "ok"


def _symbol_span(elf: ElfImage, name: str) -> tuple[int, int] | str:
    """Return one sized, unambiguous code span or the exact refusal reason."""
    candidates = {
        (symbol.start, symbol.end)
        for symbol in elf.symbols
        if symbol.name == name and symbol.size > 0
    }
    if not candidates:
        return f"scheduler-profile-symbol-missing:{name}"
    if len(candidates) != 1:
        return f"scheduler-profile-symbol-ambiguous:{name}"
    return next(iter(candidates))


def _has_sized_symbol(elf: ElfImage, name: str) -> bool:
    return any(symbol.name == name and symbol.size > 0 for symbol in elf.symbols)


def _stream_has_fpu_stacking(elf: ElfImage, symbol: str) -> bool:
    span = _symbol_span(elf, symbol)
    if not isinstance(span, tuple):
        return False
    code_end = _code_stream_end(elf, span[0], span[1])
    addr = span[0]
    count = 0
    while addr < code_end and count < _MAX_PROFILE_INSTRUCTIONS:
        decoded = _decode_thumb(elf, addr, code_end)
        if isinstance(decoded, str):
            break
        if decoded.mnemonic in {"vstmdb", "vldmia"}:
            return True
        addr += decoded.size
        count += 1
    return False


def _is_smp_image(elf: ElfImage) -> bool:
    """Whether the image exposes the SMP current-TCB array without a scalar."""
    return (
        elf.symbol_address("pxCurrentTCBs") is not None
        and elf.symbol_address("pxCurrentTCB") is None
    )


def _is_mpu_sequence(elf: ElfImage) -> bool:
    """Whether ``vRestoreContextOfFirstTask`` opens with the MPU program block."""
    span = _symbol_span(elf, "vRestoreContextOfFirstTask")
    if not isinstance(span, tuple):
        return False
    address = span[0]
    for mnemonic in ("ldr_literal", "ldr_imm", "dmb"):
        if address >= span[1]:
            return False
        decoded = _decode_thumb(elf, address, span[1])
        if isinstance(decoded, str) or decoded.mnemonic != mnemonic:
            return False
        address += decoded.size
    return True


def _select_port(elf: ElfImage) -> str:
    """Identify which compiled FreeRTOS ARM M-profile port the image carries."""
    if _has_sized_symbol(elf, "vStartFirstTask") or _has_sized_symbol(
        elf, "vRestoreContextOfFirstTask"
    ):
        is_cm33 = False
        start_span = _symbol_span(elf, "vStartFirstTask")
        if isinstance(start_span, tuple):
            first = _decode_thumb(elf, start_span[0], start_span[1])
            is_cm33 = not isinstance(first, str) and first.mnemonic == "ldr_literal"
        if not is_cm33:
            pendsv_span = _symbol_span(elf, "PendSV_Handler")
            if isinstance(pendsv_span, tuple):
                for offset in (4, 14):
                    if pendsv_span[0] + offset >= pendsv_span[1]:
                        continue
                    insn = _decode_thumb(elf, pendsv_span[0] + offset, pendsv_span[1])
                    if (
                        not isinstance(insn, str)
                        and insn.mnemonic == "mrs"
                        and insn.operands.get("sysm") == _PSPLIM_SYSM
                    ):
                        is_cm33 = True
                        break
        if is_cm33:
            fpu = _stream_has_fpu_stacking(elf, "PendSV_Handler")
            if _is_mpu_sequence(elf):
                if elf.symbol_address("pxCurrentTCBs") is not None:
                    return "arm-cm33-mpu-smp"
                if elf.symbol_address("pxCurrentTCB") is None:
                    return "arm-cm33-mpu-missing-tcb"
                if elf.symbol_address("vSystemCallEnter") is None or (
                    elf.symbol_address("vRequestSystemCallExit") is None
                ):
                    return "arm-cm33-mpu-v1"
                return "arm-cm33-mpu-fpu" if fpu else "arm-cm33-mpu"
            if _is_smp_image(elf):
                return "arm-cm33-smp-fpu" if fpu else "arm-cm33-smp"
            return "arm-cm33-fpu" if fpu else "arm-cm33"
        return "arm-cm0"
    for sym in ("PendSV_Handler", "SVC_Handler"):
        span = _symbol_span(elf, sym)
        if not isinstance(span, tuple):
            continue
        code_end = _code_stream_end(elf, span[0], span[1])
        addr = span[0]
        count = 0
        while addr < code_end and count < _MAX_PROFILE_INSTRUCTIONS:
            decoded = _decode_thumb(elf, addr, code_end)
            if isinstance(decoded, str):
                break
            if decoded.mnemonic in {"vstmdb", "vldmia"} or (
                decoded.mnemonic in {"stmdb", "ldmia"}
                and decoded.operands.get("reglist") == _CORE_LR_REGLIST
            ):
                return "arm-cm4f"
            addr += decoded.size
            count += 1
    return "arm-cm3"


def _check_smp_pools(
    elf: ElfImage,
    instructions: tuple[ThumbInstruction, ...],
    indices: tuple[int, ...],
    tcb_pointer: int,
    symbol: str,
) -> str | None:
    """Verify each SMP two-word literal pool (core-id register, TCB array)."""
    for index in indices:
        pool = _resolved_literal(elf, instructions[index])
        if pool is None or pool & 0x3:
            return f"scheduler-profile-mismatch:{symbol}:smp-literal"
        raw = elf.read_at(pool, 8)
        if raw is None or len(raw) != 8:
            return f"scheduler-profile-mismatch:{symbol}:smp-literal"
        if raw[:4] == b"\x00\x00\x00\x00" or raw[4:] != tcb_pointer.to_bytes(
            4, "little"
        ):
            return f"scheduler-profile-mismatch:{symbol}:smp-literal"
    return None


def _decode_mpu_svc_handler(
    elf: ElfImage,
    spec: _PortSpec,
    start: int,
    code_end: int,
) -> tuple[tuple[ThumbInstruction, ...] | None, str]:
    """Verify the MPU v2 ``SVC_Handler`` dispatch and its branch targets."""
    symbol = spec.svc_handler_symbol
    if symbol is None:
        return (), "ok"
    address = start
    instructions: list[ThumbInstruction] = []
    for index, (mnemonic, operands) in enumerate(spec.svc_handler_expected):
        if address >= code_end:
            return None, f"scheduler-profile-mismatch:{symbol}:{index}:truncated"
        decoded = _decode_thumb(elf, address, code_end)
        if isinstance(decoded, str):
            return None, f"scheduler-profile-mismatch:{symbol}:{index}:{decoded}"
        if not _expect(
            decoded,
            mnemonic,
            {key: value for key, value in operands.items() if key != "target"},
        ):
            return None, f"scheduler-profile-mismatch:{symbol}:{index}"
        instructions.append(decoded)
        address += decoded.size
    if address != code_end:
        return None, f"scheduler-profile-mismatch:{symbol}:length"
    label_indices = {"syscall_enter": 11, "syscall_exit": 13}
    for index, target_name in spec.svc_handler_targets:
        if index >= len(instructions):
            return None, f"scheduler-profile-mismatch:{symbol}:{index}"
        target = instructions[index].operands.get("target")
        if target_name in label_indices:
            expected_target = instructions[label_indices[target_name]].address
        else:
            expected_target = elf.symbol_address(target_name)
            if expected_target is None:
                return None, f"scheduler-profile-symbol-missing:{target_name}"
        if not isinstance(target, int) or (target & ~1) != (expected_target & ~1):
            return None, (f"scheduler-profile-mismatch:{symbol}:target:{target_name}")
    return tuple(instructions), "ok"


def _decode_mpu_candidate(
    elf: ElfImage,
    spec: _PortSpec,
    spans: dict[str, tuple[int, int]],
    code_ends: dict[str, int],
    tcb_pointer: int,
) -> tuple[
    tuple[
        tuple[ThumbInstruction, ...],
        tuple[ThumbInstruction, ...],
        tuple[ThumbInstruction, ...],
        tuple[ThumbInstruction, ...],
    ]
    | None,
    str,
]:
    """Decode every MPU v2 transition sequence for one region-count spec."""
    pendsv_start, _pendsv_end = spans[spec.pendsv_symbol]
    svc_start, _svc_end = spans[spec.svc_symbol]
    start_start, _start_end = spans[spec.start_first_symbol]
    pendsv, reason = _decode_expected(
        elf,
        spec.pendsv_symbol,
        pendsv_start,
        code_ends[spec.pendsv_symbol],
        spec.pendsv_expected,
        mask_index=spec.basepri_mask_index,
    )
    if pendsv is None:
        return None, reason
    if pendsv[-1].address + pendsv[-1].size != code_ends[spec.pendsv_symbol]:
        return None, f"scheduler-profile-mismatch:{spec.pendsv_symbol}:length"
    for lit_idx in spec.pendsv_tcb_literals:
        if _resolved_literal(elf, pendsv[lit_idx]) != tcb_pointer:
            return None, f"scheduler-profile-mismatch:{spec.pendsv_symbol}:tcb-literal"
    for lit_idx, expected in spec.pendsv_extra_literals:
        if _resolved_literal(elf, pendsv[lit_idx]) != expected:
            return None, f"scheduler-profile-mismatch:{spec.pendsv_symbol}:literal"
    svc, reason = _decode_expected(
        elf, spec.svc_symbol, svc_start, code_ends[spec.svc_symbol], spec.svc_expected
    )
    if svc is None:
        return None, reason
    if svc[-1].address + svc[-1].size != code_ends[spec.svc_symbol]:
        return None, f"scheduler-profile-mismatch:{spec.svc_symbol}:length"
    for lit_idx in spec.svc_tcb_literals:
        if _resolved_literal(elf, svc[lit_idx]) != tcb_pointer:
            return None, f"scheduler-profile-mismatch:{spec.svc_symbol}:tcb-literal"
    for lit_idx, expected in spec.svc_extra_literals:
        if _resolved_literal(elf, svc[lit_idx]) != expected:
            return None, f"scheduler-profile-mismatch:{spec.svc_symbol}:literal"
    start_first, reason = _decode_expected(
        elf,
        spec.start_first_symbol,
        start_start,
        code_ends[spec.start_first_symbol],
        spec.start_expected,
    )
    if start_first is None:
        return None, reason
    if (
        start_first[-1].address + start_first[-1].size
        != code_ends[spec.start_first_symbol]
    ):
        return None, f"scheduler-profile-mismatch:{spec.start_first_symbol}:length"
    if (
        spec.start_vtor_literal is not None
        and _resolved_literal(elf, start_first[spec.start_vtor_literal])
        != _VTOR_ADDRESS
    ):
        return (
            None,
            f"scheduler-profile-mismatch:{spec.start_first_symbol}:vtor",
        )
    handler_symbol = spec.svc_handler_symbol
    if handler_symbol is not None:
        handler_start, _handler_end = spans[handler_symbol]
        handler, reason = _decode_mpu_svc_handler(
            elf, spec, handler_start, code_ends[handler_symbol]
        )
        if handler is None:
            return None, reason
    else:
        handler = ()
    return (pendsv, svc, start_first, handler), "ok"


def build_profile(elf: ElfImage) -> tuple[SchedulerProfile | None, str]:
    """Verify every compiled transition sequence and return its stage map.

    A missing symbol, non-ARM/non-32-bit image, unrecognized instruction,
    wrong literal target, truncated function or ambiguous ``pxCurrentTCB``
    update returns ``(None, reason)``.  No stage address is guessed.
    """
    if elf.machine != EM_ARM or elf.pointer_size != 4:
        return None, "scheduler-profile-unsupported-image"
    if elf.endian != "little":
        return None, "scheduler-profile-unsupported-endian"
    port = _select_port(elf)
    if port == "arm-cm33-mpu-v1":
        return None, "scheduler-profile-unsupported-mpu-v1"
    if port == "arm-cm33-mpu-smp":
        return None, "scheduler-profile-symbol-conflict:combined-smp-mpu"
    if port == "arm-cm33-mpu-missing-tcb":
        return None, "scheduler-profile-symbol-missing:pxCurrentTCB"
    placeholder = _port_spec(port, 0)
    names = (
        placeholder.pendsv_symbol,
        placeholder.svc_symbol,
        placeholder.start_first_symbol,
        placeholder.switch_symbol,
    )
    if placeholder.svc_handler_symbol is not None:
        names += (placeholder.svc_handler_symbol,)
    spans: dict[str, tuple[int, int]] = {}
    for name in names:
        span = _symbol_span(elf, name)
        if isinstance(span, str):
            return None, span
        spans[name] = span
    pendsv_start, pendsv_end = spans[placeholder.pendsv_symbol]
    svc_start, svc_end = spans[placeholder.svc_symbol]
    start_start, start_end = spans[placeholder.start_first_symbol]
    switch_start, switch_end = spans[placeholder.switch_symbol]
    if min(pendsv_end, svc_end, start_end, switch_end) <= 0:
        return None, "scheduler-profile-symbol-unbounded"
    switch_spans = _collect_switch_spans(elf, switch_start, switch_end)
    extra_switch_spans = switch_spans[1:]
    all_named_spans = list(spans.items()) + [
        (f"{placeholder.switch_symbol}.part", part_span)
        for part_span in extra_switch_spans
    ]
    ordered = sorted(all_named_spans, key=lambda item: item[1][0])
    for (previous, (_pstart, pend)), (current, (cstart, _cend)) in zip(
        ordered, ordered[1:], strict=False
    ):
        if cstart < pend:
            return None, (f"scheduler-profile-symbol-overlap:{previous}:{current}")
    code_ends = {
        name: _code_stream_end(elf, span[0], span[1]) for name, span in spans.items()
    }
    if (
        elf.symbol_address("pxCurrentTCB") is not None
        and elf.symbol_address("pxCurrentTCBs") is not None
    ):
        return None, "scheduler-profile-symbol-conflict:pxCurrentTCB"
    mpu = placeholder.context_in_tcb
    tcb_symbol = "pxCurrentTCBs" if placeholder.is_smp else "pxCurrentTCB"
    tcb_pointer = elf.symbol_address(tcb_symbol)
    if tcb_pointer is None:
        return None, f"scheduler-profile-symbol-missing:{tcb_symbol}"
    if mpu:
        candidates: list[
            tuple[
                _PortSpec,
                tuple[ThumbInstruction, ...],
                tuple[ThumbInstruction, ...],
                tuple[ThumbInstruction, ...],
                tuple[ThumbInstruction, ...],
            ]
        ] = []
        first_reason = "scheduler-profile-mismatch:PendSV_Handler:mpu-regions"
        for regions in (8, 16):
            candidate = _port_spec(port, switch_start, regions=regions)
            decoded, reason = _decode_mpu_candidate(
                elf, candidate, spans, code_ends, tcb_pointer
            )
            if decoded is not None:
                candidates.append((candidate, *decoded))
            elif first_reason.startswith(
                "scheduler-profile-mismatch:PendSV_Handler:mpu-regions"
            ):
                first_reason = reason
        if len(candidates) != 1:
            return None, first_reason
        spec, pendsv, svc, start_first, _svc_handler = candidates[0]
    else:
        spec = _port_spec(port, switch_start)
        pendsv, reason = _decode_expected(
            elf,
            spec.pendsv_symbol,
            pendsv_start,
            code_ends[spec.pendsv_symbol],
            spec.pendsv_expected,
            mask_index=spec.basepri_mask_index,
        )
        if pendsv is None:
            return None, reason
        for lit_idx in spec.pendsv_tcb_literals:
            if _resolved_literal(elf, pendsv[lit_idx]) != tcb_pointer:
                return (
                    None,
                    f"scheduler-profile-mismatch:{spec.pendsv_symbol}:tcb-literal",
                )
        if spec.is_smp:
            reason = _check_smp_pools(
                elf, pendsv, spec.pendsv_smp_pools, tcb_pointer, spec.pendsv_symbol
            )
            if reason is not None:
                return None, reason
        svc, reason = _decode_expected(
            elf,
            spec.svc_symbol,
            svc_start,
            code_ends[spec.svc_symbol],
            spec.svc_expected,
        )
        if svc is None:
            return None, reason
        for lit_idx in spec.svc_tcb_literals:
            if _resolved_literal(elf, svc[lit_idx]) != tcb_pointer:
                return (
                    None,
                    f"scheduler-profile-mismatch:{spec.svc_symbol}:tcb-literal",
                )
        if spec.is_smp:
            reason = _check_smp_pools(
                elf, svc, spec.svc_smp_pools, tcb_pointer, spec.svc_symbol
            )
            if reason is not None:
                return None, reason
        start_first, reason = _decode_expected(
            elf,
            spec.start_first_symbol,
            start_start,
            code_ends[spec.start_first_symbol],
            spec.start_expected,
        )
        if start_first is None:
            return None, reason
        if (
            spec.start_vtor_literal is not None
            and _resolved_literal(elf, start_first[spec.start_vtor_literal])
            != _VTOR_ADDRESS
        ):
            return (
                None,
                f"scheduler-profile-mismatch:{spec.start_first_symbol}:vtor",
            )
    streams: dict[str, tuple[str, ...]] = {}
    stream_symbols = [
        spec.pendsv_symbol,
        spec.svc_symbol,
        spec.start_first_symbol,
    ]
    if spec.svc_handler_symbol is not None:
        stream_symbols.append(spec.svc_handler_symbol)
    for symbol in stream_symbols:
        start, _end = spans[symbol]
        mask_index = spec.basepri_mask_index if symbol == spec.pendsv_symbol else None
        stream, reason = _decode_stream(
            elf, symbol, start, code_ends[symbol], _MAX_PROFILE_INSTRUCTIONS
        )
        if stream is None:
            return None, reason
        tokens = list(stream)
        if mask_index is not None and mask_index < len(tokens):
            tokens[mask_index] = _MASK_PRIORITY_TOKEN
        streams[symbol] = tuple(tokens)
    switch_update: int | None = None
    switch_after_update: int | None = None
    switch_pre_pcs: frozenset[int] = frozenset()
    switch_post_pcs: frozenset[int] = frozenset()
    switch_shared_pcs: frozenset[int] = frozenset()
    switch_static_reason = "ok"
    update = _find_switch_update(
        elf,
        switch_start,
        switch_end,
        tcb_pointer,
        extra_spans=extra_switch_spans,
        indexed=spec.is_smp,
    )
    if isinstance(update, str):
        switch_static_reason = update
        total_switch_bytes = sum(hi - lo for lo, hi in switch_spans)
        switch_signature = f"vTaskSwitchContext:runtime:{total_switch_bytes}"
    else:
        store, switch_signature = update
        switch_insns = (
            _decode_switch_instructions(
                elf, switch_start, switch_end, extra_spans=extra_switch_spans
            )[0]
            or ()
        )
        switch_update = store.address
        switch_after_update = store.address + store.size
        switch_pre_pcs, switch_post_pcs, switch_shared_pcs = _switch_cfg_partition(
            switch_insns, store.address, extra_spans=extra_switch_spans
        )
    fingerprint = hashlib.sha256(
        "\n".join(
            [token for symbol in stream_symbols for token in streams[symbol]]
            + [switch_signature]
        ).encode("utf-8")
    ).hexdigest()[:16]
    call_insn = pendsv[spec.pendsv_switch_call_idx]
    return (
        SchedulerProfile(
            profile_id=spec.profile_id,
            fingerprint=fingerprint,
            pendsv_start=pendsv_start,
            pendsv_end=pendsv_end,
            svc_start=svc_start,
            svc_end=svc_end,
            start_first_start=start_start,
            start_first_end=start_end,
            switch_start=switch_start,
            switch_end=switch_end,
            pendsv_entry=pendsv[spec.pendsv_entry_idx].address,
            pendsv_save_pending=pendsv[spec.pendsv_save_pending_idx].address,
            pendsv_save_written=(
                pendsv[spec.pendsv_save_written_idx].address
                if spec.pendsv_save_written_idx is not None
                else None
            ),
            pendsv_writeback=pendsv[spec.pendsv_writeback_idx].address,
            pendsv_switch_call=call_insn.address,
            pendsv_after_switch=pendsv[spec.pendsv_after_switch_idx].address,
            pendsv_select=pendsv[spec.pendsv_select_idx].address,
            pendsv_saved_sp=pendsv[spec.pendsv_saved_sp_idx].address,
            pendsv_restored_pending_psp=pendsv[
                spec.pendsv_restored_pending_psp_idx
            ].address,
            pendsv_psp_written=(
                pendsv[spec.pendsv_psp_written_idx].address
                if spec.pendsv_psp_written_idx is not None
                else None
            ),
            pendsv_exception_return=pendsv[spec.pendsv_exception_return_idx].address,
            svc_entry=svc[spec.svc_entry_idx].address,
            svc_saved_sp=svc[spec.svc_saved_sp_idx].address,
            svc_restored_pending_psp=svc[spec.svc_restored_pending_psp_idx].address,
            svc_psp_written=svc[spec.svc_psp_written_idx].address,
            svc_exception_return=svc[spec.svc_exception_return_idx].address,
            start_first_svc=start_first[spec.start_first_svc_idx].address,
            switch_entry=switch_start,
            switch_update=switch_update,
            switch_after_update=switch_after_update,
            switch_return=call_insn.address + call_insn.size,
            px_current_tcb=tcb_pointer,
            port=spec.port,
            svc_symbol=spec.svc_symbol,
            start_first_symbol=spec.start_first_symbol,
            switch_pre_pcs=switch_pre_pcs,
            switch_post_pcs=switch_post_pcs,
            switch_static_reason=switch_static_reason,
            switch_shared_pcs=switch_shared_pcs,
            switch_spans=switch_spans,
            is_smp=spec.is_smp,
            switch_signature=switch_signature,
            context_in_tcb=spec.context_in_tcb,
            mpu_regions=spec.mpu_regions,
            pendsv_save_partial=(
                pendsv[spec.pendsv_save_partial_idx].address
                if spec.pendsv_save_partial_idx is not None
                else None
            ),
            pendsv_program_mpu=(
                pendsv[spec.pendsv_program_mpu_idx].address
                if spec.pendsv_program_mpu_idx is not None
                else None
            ),
            pendsv_restore_context=(
                pendsv[spec.pendsv_restore_context_idx].address
                if spec.pendsv_restore_context_idx is not None
                else None
            ),
            pendsv_restore_context_done=(
                pendsv[spec.pendsv_restore_context_done_idx].address
                if spec.pendsv_restore_context_done_idx is not None
                else None
            ),
            svc_restore_context_done=(
                svc[spec.svc_restore_context_done_idx].address
                if spec.svc_restore_context_done_idx is not None
                else None
            ),
        ),
        "ok",
    )


def classify_stage(profile: SchedulerProfile, pc: int) -> SchedulerStage | str | None:
    """Classify one exact PC; unknown PCs inside a verified range are refused."""
    exact: dict[int, SchedulerStage] = {
        profile.pendsv_entry: SchedulerStage(
            "pendsv-entry", "old", "live-frame", profile.pendsv_entry
        ),
        profile.pendsv_save_pending: SchedulerStage(
            "pendsv-save-pending", "old", "live-frame", profile.pendsv_save_pending
        ),
        profile.pendsv_writeback: SchedulerStage(
            "pendsv-writeback", "old", "saved-tcb", profile.pendsv_writeback
        ),
        profile.pendsv_switch_call: SchedulerStage(
            "pendsv-switch-call", "old", "saved-tcb", profile.pendsv_switch_call
        ),
        profile.pendsv_after_switch: SchedulerStage(
            "pendsv-after-switch", "new", "saved-tcb", profile.pendsv_after_switch
        ),
        profile.pendsv_select: SchedulerStage(
            "pendsv-select", "new", "saved-tcb", profile.pendsv_select
        ),
        profile.pendsv_saved_sp: SchedulerStage(
            "pendsv-saved-sp", "new", "saved-tcb", profile.pendsv_saved_sp
        ),
        profile.pendsv_restored_pending_psp: SchedulerStage(
            "pendsv-restore-general-regs"
            if profile.context_in_tcb
            else "pendsv-restored-pending-psp",
            "new",
            "saved-tcb" if profile.context_in_tcb else "restore-buffer",
            profile.pendsv_restored_pending_psp,
        ),
        profile.pendsv_exception_return: SchedulerStage(
            "pendsv-exception-return",
            "new",
            "live-frame-new",
            profile.pendsv_exception_return,
        ),
        profile.svc_entry: SchedulerStage(
            "svc-entry", "new", "first-start-saved", profile.svc_entry
        ),
        profile.svc_saved_sp: SchedulerStage(
            "svc-saved-sp", "new", "first-start-saved", profile.svc_saved_sp
        ),
        profile.svc_restored_pending_psp: SchedulerStage(
            "svc-restore-general-regs"
            if profile.context_in_tcb
            else "svc-restored-pending-psp",
            "new",
            "first-start-saved" if profile.context_in_tcb else "first-start-buffer",
            profile.svc_restored_pending_psp,
        ),
        profile.svc_psp_written: SchedulerStage(
            "svc-psp-written", "new", "first-start-live", profile.svc_psp_written
        ),
        profile.svc_exception_return: SchedulerStage(
            "svc-exception-return",
            "new",
            "first-start-live",
            profile.svc_exception_return,
        ),
        profile.switch_entry: SchedulerStage(
            "switch-entry", "old", "saved-tcb", profile.switch_entry
        ),
    }
    if profile.switch_update is not None:
        exact[profile.switch_update] = SchedulerStage(
            "switch-before-update", "old", "saved-tcb", profile.switch_update
        )
    if profile.switch_after_update is not None:
        exact[profile.switch_after_update] = SchedulerStage(
            "switch-after-update", "new", "saved-tcb", profile.switch_after_update
        )
    if profile.pendsv_save_written is not None:
        exact[profile.pendsv_save_written] = SchedulerStage(
            "pendsv-save-written", "old", "saved-buffer", profile.pendsv_save_written
        )
    if profile.pendsv_psp_written is not None:
        exact[profile.pendsv_psp_written] = SchedulerStage(
            "pendsv-psp-written", "new", "live-frame-new", profile.pendsv_psp_written
        )
    if profile.pendsv_program_mpu is not None:
        exact[profile.pendsv_program_mpu] = SchedulerStage(
            "pendsv-program-mpu", "new", "saved-tcb", profile.pendsv_program_mpu
        )
    if profile.pendsv_restore_context is not None:
        exact[profile.pendsv_restore_context] = SchedulerStage(
            "pendsv-restore-context",
            "new",
            "saved-tcb",
            profile.pendsv_restore_context,
        )
    if profile.pendsv_restore_context_done is not None:
        exact[profile.pendsv_restore_context_done] = SchedulerStage(
            "pendsv-restore-context-done",
            "new",
            "saved-tcb",
            profile.pendsv_restore_context_done,
        )
    if profile.svc_restore_context_done is not None:
        exact[profile.svc_restore_context_done] = SchedulerStage(
            "svc-restore-context-done",
            "new",
            "first-start-saved",
            profile.svc_restore_context_done,
        )
    if pc in profile.switch_shared_pcs:
        return SchedulerStage("switch-runtime-pending", "runtime", "saved-tcb", pc)
    if pc in exact:
        return exact[pc]
    if (
        profile.pendsv_save_partial is not None
        and profile.pendsv_save_partial <= pc < profile.pendsv_writeback
    ):
        return SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", pc)
    if pc in profile.switch_pre_pcs:
        return SchedulerStage("switch-before-update", "old", "saved-tcb", pc)
    if pc in profile.switch_post_pcs:
        return SchedulerStage("switch-after-update", "new", "saved-tcb", pc)
    if pc == profile.start_first_svc:
        return SchedulerStage(
            "start-first-svc-pending", "pending", "none", profile.start_first_svc
        )
    if profile.switch_update is None and profile.in_switch_span(pc):
        return SchedulerStage("switch-runtime-pending", "runtime", "saved-tcb", pc)
    for start, end, name in (
        (profile.pendsv_start, profile.pendsv_end, "PendSV_Handler"),
        (profile.svc_start, profile.svc_end, profile.svc_symbol),
        (
            profile.start_first_start,
            profile.start_first_end,
            profile.start_first_symbol,
        ),
        *(
            (part_start, part_end, "vTaskSwitchContext")
            for part_start, part_end in profile.all_switch_spans
        ),
    ):
        if start <= pc < end:
            return f"scheduler-stage-ambiguous:{name}"
    return None
