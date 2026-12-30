"""FreeRTOS saved-frame profile selection from ELF and kernel configuration."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, cast

from core.backtrace.unwind_riscv import (
    MSTATUS_FS_CLEAN,
    MSTATUS_FS_MASK,
    RiscvTrapFrameLayout,
    RiscvTrapSpan,
)
from core.backtrace.unwind_types import MAX_FRAME_READ
from core.elf import EM_RISCV, Cpu, ElfImage, Isa, cpu_of
from core.insn_riscv import (
    EvidenceError,
    RiscvCodeParser,
    riscv_decode_until_return,
    riscv_frame_accesses,
    riscv_initial_const_addrs,
    riscv_next_pc,
    riscv_slot_map,
    riscv_target_loads,
    riscv_written_register,
)
from core.insn_thumb import ThumbInstruction, decode_thumb, literal_pool_start
from core.stack_frame_parser import (
    SavedStackContext,
    StackContextSelection,
)

from .backtrace.riscv_trap_profile import (
    RiscvTrapAnalysis,
    RiscvTrapDispatch,
    RiscvTrapPrologue,
    RiscvTrapRestore,
    _riscv_slots_include,
    analyze_riscv_trap_blocks,
    analyze_riscv_trap_profile,
)
from .backtrace.riscv_trap_profile import (
    _analyze_trap_dispatch as _analyze_trap_dispatch,
)
from .backtrace.riscv_trap_profile import (
    _analyze_trap_prologue as _analyze_trap_prologue,
)
from .backtrace.riscv_trap_profile import (
    _analyze_trap_restore as _analyze_trap_restore,
)
from .backtrace.riscv_trap_profile import (
    _decode_trap_sections as _decode_trap_sections,
)
from .backtrace.riscv_trap_profile import (
    _derive_prologue_slots as _derive_prologue_slots,
)
from .backtrace.riscv_trap_profile import (
    _find_prologue_branch as _find_prologue_branch,
)
from .backtrace.unwind import (
    ARMV6M_INTEGER,
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
    ARMV8M_MAINLINE_SMP_FPU,
    ARMV8M_MAINLINE_SMP_INTEGER,
    build_riscv_saved_context,
)

# --- Common -----------------------------------------------------------------


def select_context(
    elf: ElfImage,
    *,
    smp: bool = False,
    mpu: bool = False,
    macros: Mapping[str, str] | None = None,
) -> StackContextSelection:
    """Select a verified profile, retaining explicit missing/conflict reasons."""
    cpu = cpu_of(elf)
    if cpu.reason != "ok":
        return StackContextSelection.from_cpu(cpu, None, cpu.reason)
    if cpu.family == "riscv":
        return _select_riscv_context(elf, cpu, smp=smp, mpu=mpu, macros=macros)
    return _select_arm_context(elf, cpu, smp=smp, mpu=mpu, macros=macros)


# --- RISC-V -----------------------------------------------------------------


_CSR_MSTATUS = 0x300
_INITIAL_MSTATUS_SET = 0x1880
_MSTATUS_MIE = 1 << 3


def _select_riscv_context(
    elf: ElfImage,
    cpu: Cpu,
    *,
    smp: bool,
    mpu: bool,
    macros: Mapping[str, str] | None = None,
) -> StackContextSelection:
    """Select and verify the RISC-V integer or FPU saved-context profile."""
    if cpu.isa not in ("riscv32", "riscv64"):
        return StackContextSelection.from_cpu(cpu, None, "unverified-port")
    if smp or mpu:
        return StackContextSelection.from_cpu(
            cpu, None, "unsupported-extension-context"
        )
    analysis = analyze_riscv_trap_blocks(elf)
    if isinstance(analysis, str) or not _riscv_verify_switch_parts(elf, analysis):
        return StackContextSelection.from_cpu(
            cpu, None, "unrecognizable-stack-frame-layout"
        )
    prologue = analysis.prologue
    basic = build_riscv_saved_context(
        cast(Isa, cpu.isa),
        elf.pointer_size,
        gpr_offsets=prologue.gpr_offsets,
        frame_bytes=prologue.frame_bytes,
    )
    evidence = (
        ".riscv.attributes",
        "ELF e_flags",
        "compiled save/restore/initial context",
    )
    if prologue.fpu_context_bytes > 0:
        if macros is not None and macros.get("configENABLE_VPU") == "1":
            return StackContextSelection.from_cpu(
                cpu, None, "unsupported-extension-context"
            )
        if macros is not None and macros.get("configENABLE_FPU") == "0":
            return StackContextSelection.from_cpu(
                cpu, None, "port-configuration-conflict"
            )
        required_extension = "d" if prologue.fpu_reg_size == 8 else "f"
        if required_extension not in cpu.extensions:
            return StackContextSelection.from_cpu(
                cpu, None, "unsupported-extension-context"
            )
        fpu_context = build_riscv_saved_context(
            cast(Isa, cpu.isa),
            elf.pointer_size,
            gpr_offsets=prologue.gpr_offsets,
            frame_bytes=prologue.frame_bytes,
            fpu=True,
            fpu_context_bytes=prologue.fpu_context_bytes,
        )
        return StackContextSelection.from_cpu(
            cpu, basic, "ok", evidence, alt_context=fpu_context
        )
    return StackContextSelection.from_cpu(cpu, basic, "ok", evidence)


def _riscv_verify_switch_parts(elf: ElfImage, analysis: RiscvTrapAnalysis) -> bool:
    """Compare FreeRTOS initial-stack setup and first-task restore against trap layout."""
    word = elf.pointer_size
    prologue = analysis.prologue
    expected_saves = prologue.gpr_offsets
    try:
        initial = _riscv_initial_stack(elf, word)
        if initial is None:
            return False
        initial_size, initial_stores = initial
        if prologue.fpu_context_bytes > 0:
            if initial_size != 31 * word:
                return False
        elif initial_size != prologue.frame_bytes:
            return False
        expected_lr: _InitialValue = (
            ("symbol", "xTaskReturnAddress")
            if elf.symbol_address("xTaskReturnAddress") is not None
            else 0
        )
        expected_initial: dict[int, _InitialValue] = {
            0: ("arg", 1),
            expected_saves[1]: expected_lr,
            expected_saves[10]: ("arg", 2),
        }
        if prologue.critical_nesting_offset is not None:
            expected_initial[prologue.critical_nesting_offset] = 0
        if any(
            initial_stores.get(offset) != value
            for offset, value in expected_initial.items()
        ):
            return False
        mask = (1 << (word * 8)) - 1
        if prologue.fpu_context_bytes > 0:
            expected_status = _InitialMstatus(
                mask & ~(_INITIAL_MSTATUS_SET | _MSTATUS_MIE | MSTATUS_FS_MASK),
                _INITIAL_MSTATUS_SET | MSTATUS_FS_CLEAN,
            )
        else:
            expected_status = _InitialMstatus(
                mask & ~(_INITIAL_MSTATUS_SET | _MSTATUS_MIE), _INITIAL_MSTATUS_SET
            )
        status = initial_stores.get(prologue.mstatus_offset)
        # NOTE: The 30-word FreeRTOS 10.3 port preserves MIE in its initial mstatus.
        if status != expected_status and (
            prologue.critical_nesting_offset is not None
            or status
            != _InitialMstatus(mask & ~_INITIAL_MSTATUS_SET, _INITIAL_MSTATUS_SET)
        ):
            return False
        first = RiscvCodeParser(elf, "xPortStartFirstTask").instructions(
            terminal=("ret",)
        )
        first_loads = riscv_frame_accesses(first, "load", 2)
        first_maps = riscv_slot_map(first_loads)
        expected_first = {
            register: offset
            for register, offset in expected_saves.items()
            if register != 1
        }
        if not _riscv_slots_include(first_maps, expected_first):
            return False
        if first_maps.get(1) is None or 0 not in first_maps[1]:
            return False
        if prologue.mstatus_offset not in first_loads or (
            prologue.critical_nesting_offset is not None
            and prologue.critical_nesting_offset not in first_loads
        ):
            return False
        if not any(
            op[0] == "addi" and op[1:3] == (2, 2) and op[3] == prologue.frame_bytes
            for op in first.values()
        ):
            return False
        first_symbols = riscv_target_loads(elf, first)
        return "pxCurrentTCB" in first_symbols.values() and any(
            op[0] == "ret" for op in first.values()
        )
    except (EvidenceError, StopIteration, ValueError, TypeError):
        return False


def _riscv_verify_context_switch(elf: ElfImage) -> bool:
    """Compare FreeRTOS frame effects, trap routes, startup restore and initializer."""
    analysis = analyze_riscv_trap_blocks(elf)
    return isinstance(analysis, RiscvTrapAnalysis) and _riscv_verify_switch_parts(
        elf, analysis
    )


def riscv_zero_lr_sentinel(elf: ElfImage | None) -> bool:
    """Return whether compiled RISC-V ``pxPortInitialiseStack`` writes zero to ``ra``."""
    if elf is None or elf.machine != EM_RISCV or elf.pointer_size not in (4, 8):
        return False
    if elf.symbol_address("xTaskReturnAddress") is not None:
        return False
    analysis = analyze_riscv_trap_blocks(elf)
    if isinstance(analysis, str):
        return False
    try:
        initial = _riscv_initial_stack(elf, elf.pointer_size)
    except EvidenceError:
        return False
    return (
        initial is not None
        and initial[0] == analysis.prologue.frame_bytes
        and initial[1].get(analysis.prologue.gpr_offsets[1]) == 0
    )


@dataclass(frozen=True)
class _InitialStackAddress:
    region: Literal["task", "caller"]
    offset: int


@dataclass(frozen=True)
class _InitialMstatus:
    """mstatus bits propagated unchanged or forced to one by the initializer."""

    passthrough: int
    ones: int


_InitialValue = int | tuple[str, int | str] | _InitialStackAddress | _InitialMstatus
_INITIAL_IMMEDIATE_OPS = {
    "addi": "add",
    "addiw": "addiw",
    "andi": "and",
    "ori": "or",
    "xori": "xor",
    "slli": "slli",
}


def _riscv_initial_alu(
    mnemonic: str, left: _InitialValue | None, right: _InitialValue | None, mask: int
) -> _InitialValue | None:
    if mnemonic in ("add", "sub"):
        if right == 0:
            return left
        if mnemonic == "add":
            if left == 0:
                return right
            if isinstance(right, _InitialStackAddress):
                left, right = right, left
        if isinstance(left, _InitialStackAddress) and isinstance(right, int):
            signed = (mask + 1) // 2
            delta = ((right + signed) & mask) - signed
            offset = left.offset + (delta if mnemonic == "add" else -delta)
            if -MAX_FRAME_READ <= offset <= MAX_FRAME_READ:
                return _InitialStackAddress(left.region, offset)
            return None
    if mnemonic in ("and", "or", "xor") and isinstance(right, _InitialMstatus):
        left, right = right, left
    if isinstance(left, _InitialMstatus) and isinstance(right, int):
        if mnemonic == "and":
            return _InitialMstatus(left.passthrough & right, left.ones & right)
        if mnemonic == "or":
            return _InitialMstatus(
                left.passthrough & ~right, (left.ones | right) & mask
            )
        if mnemonic == "xor" and not left.passthrough & right:
            return _InitialMstatus(left.passthrough, (left.ones ^ right) & mask)
    if not isinstance(left, int) or not isinstance(right, int):
        return None
    match mnemonic:
        case "add":
            return (left + right) & mask
        case "addiw":
            added = (left + right) & 0xFFFFFFFF
            return (added - ((added & 0x80000000) << 1)) & mask
        case "sub":
            return (left - right) & mask
        case "and":
            return left & right
        case "or":
            return (left | right) & mask
        case "xor":
            return (left ^ right) & mask
        case "slli":
            return (left << right) & mask
    return None


_MAX_PORT_SPAN_BYTES = 1024


def _unique_port_span(elf: ElfImage, name: str, start: int) -> int | None:
    """Return the unique bounded function size for *name* at *start*, if any."""
    sizes = {
        symbol.size
        for symbol in elf.symbols
        if symbol.name == name
        and symbol.start == start
        and 0 < symbol.size <= _MAX_PORT_SPAN_BYTES
    }
    return next(iter(sizes)) if len(sizes) == 1 else None


def _riscv_initial_stack(
    elf: ElfImage, word: int
) -> tuple[int, dict[int, _InitialValue]] | None:
    """Evaluate bounded initializer code with disjoint task and caller stacks."""
    init_addr = elf.symbol_address("pxPortInitialiseStack")
    if init_addr is None:
        return None
    # A unique sized initializer function bounds the decode to its own bytes so
    # section reordering under -ffunction-sections never decodes an intervening
    # function; adjacent assembly labels keep the boundary-symbol fallback.
    if _unique_port_span(elf, "pxPortInitialiseStack", init_addr) is not None:
        code = RiscvCodeParser(elf, "pxPortInitialiseStack").instructions()
    else:
        first_addr = elf.symbol_address("xPortStartFirstTask")
        if first_addr is not None and init_addr < first_addr:
            code = RiscvCodeParser(
                elf, "pxPortInitialiseStack", "xPortStartFirstTask"
            ).instructions()
        else:
            code = riscv_decode_until_return(elf, init_addr)

    mask = (1 << (word * 8)) - 1
    return_address = ("register", 1)
    caller_sp = _InitialStackAddress("caller", 0)
    registers: dict[int, _InitialValue | None] = {
        0: 0,
        1: return_address,
        2: caller_sp,
        10: _InitialStackAddress("task", 0),
        11: ("arg", 1),
        12: ("arg", 2),
        **riscv_initial_const_addrs(elf),
    }
    caller_slots: dict[int, _InitialValue | None] = {}
    task_slots: dict[int, _InitialValue] = {}
    ra_symbol = elf.symbol_address("xTaskReturnAddress")
    native_store, native_load = ("sd", "ld") if word == 8 else ("sw", "lw")
    pc = init_addr
    for _ in range(2 * len(code)):
        if pc not in code:
            return None
        op = code[pc]
        following = riscv_next_pc(code, pc)
        mnemonic = op[0]
        value: _InitialValue | None = None
        if mnemonic in (native_store, native_load):
            address = _riscv_initial_alu("add", registers.get(op[2]), op[3], mask)
            if isinstance(address, _InitialStackAddress):
                offset = address.offset
                if offset >= 0 or offset % word:
                    return None
                if address.region == "caller":
                    local_sp = registers[2]
                    if (
                        not isinstance(local_sp, _InitialStackAddress)
                        or offset < local_sp.offset
                    ):
                        return None
                    if mnemonic == native_store:
                        caller_slots[offset] = registers.get(op[1])
                    elif offset in caller_slots:
                        value = caller_slots[offset]
                    else:
                        return None
                elif mnemonic == native_store:
                    source = registers.get(op[1])
                    if source is None or (
                        offset in task_slots and task_slots[offset] != source
                    ):
                        return None
                    task_slots[offset] = source
                else:
                    return None
            elif (
                mnemonic == native_load
                and isinstance(address, int)
                and address == ra_symbol
            ):
                value = ("symbol", "xTaskReturnAddress")
            else:
                return None
        elif mnemonic in _INITIAL_IMMEDIATE_OPS:
            value = _riscv_initial_alu(
                _INITIAL_IMMEDIATE_OPS[mnemonic], registers.get(op[2]), op[3], mask
            )
        elif mnemonic in ("add", "sub", "and", "or", "xor"):
            value = _riscv_initial_alu(
                mnemonic, registers.get(op[2]), registers.get(op[3]), mask
            )
        elif mnemonic == "csrr":
            if op[2] != _CSR_MSTATUS:
                return None
            value = _InitialMstatus(mask, 0)
        elif mnemonic in ("auipc", "lui"):
            value = ((pc if mnemonic == "auipc" else 0) + op[2]) & mask
        elif mnemonic in ("beq", "bne"):
            left, right = registers.get(op[1]), registers.get(op[2])
            if not isinstance(left, int) or not isinstance(right, int):
                return None
            if (left == right) == (mnemonic == "beq"):
                pc = op[3]
                continue
        elif mnemonic == "jal" and op[1] == 0:
            pc = op[2]
            continue
        elif mnemonic == "ret":
            top = registers.get(10)
            if (
                not isinstance(top, _InitialStackAddress)
                or top.region != "task"
                or top.offset >= 0
                or top.offset % word
                or registers[2] != caller_sp
                or registers[1] != return_address
                or any(offset < top.offset for offset in task_slots)
            ):
                return None
            return -top.offset, {
                offset - top.offset: val for offset, val in task_slots.items()
            }
        elif mnemonic != "nop":
            return None
        destination = riscv_written_register(op)
        if destination is not None:
            if destination == 2:
                if (
                    not isinstance(value, _InitialStackAddress)
                    or value.region != "caller"
                    or value.offset > 0
                    or value.offset % word
                ):
                    return None
                caller_slots = {
                    offset: slot
                    for offset, slot in caller_slots.items()
                    if offset >= value.offset
                }
            registers[destination] = value
        if following is None:
            break
        pc = following
    return None


# --- Arm --------------------------------------------------------------------


def _select_arm_context(
    elf: ElfImage,
    cpu: Cpu,
    *,
    smp: bool,
    mpu: bool,
    macros: Mapping[str, str] | None,
) -> StackContextSelection:
    """Select and verify the Arm profile from symbols and kernel configuration."""
    if cpu.isa in ("armv7-m", "armv7e-m", "armv8-m.mainline"):
        if (
            cpu.abi in ("aapcs32", "aapcs32-vfp")
            and not smp
            and not mpu
            and _is_cm4f_port(elf, cpu)
            and ARMV7M_CM4F_BASIC.verified
            and ARMV7M_CM4F_FPU.verified
        ):
            return StackContextSelection.from_cpu(
                cpu,
                ARMV7M_CM4F_BASIC,
                "ok",
                (f"{cpu.abi} ABI", "port symbols"),
                alt_context=ARMV7M_CM4F_FPU,
            )
        if (
            cpu.isa == "armv8-m.mainline"
            and cpu.abi in ("aapcs32", "aapcs32-vfp")
            and not (smp and mpu)
            and (macros or {}).get("configENABLE_FPU") == "1"
        ):
            reason = _arm_configuration_evidence(macros or {}, mpu=mpu, allow_fpu=True)
            if reason is not None:
                return StackContextSelection.from_cpu(cpu, None, reason)
            basic, fpu_context = (
                (ARMV8M_MAINLINE_MPU_INTEGER, ARMV8M_MAINLINE_MPU_FPU)
                if mpu
                else (ARMV8M_MAINLINE_SMP_INTEGER, ARMV8M_MAINLINE_SMP_FPU)
                if smp
                else (ARMV8M_MAINLINE_INTEGER, ARMV8M_MAINLINE_FPU)
            )
            if not (basic.verified and fpu_context.verified):
                return StackContextSelection.from_cpu(cpu, None, "unverified-port")
            if any(
                elf.symbol_address(name) is None
                for name in ("PendSV_Handler", "pxPortInitialiseStack")
            ) or (
                elf.symbol_address("prvSetupFPU") is None
                and not _pendsv_has_vfp_stacking(elf)
            ):
                return StackContextSelection.from_cpu(
                    cpu, None, "unrecognizable-stack-frame-layout"
                )
            return StackContextSelection.from_cpu(
                cpu,
                basic,
                "ok",
                (
                    f"{cpu.abi} ABI",
                    "port symbols",
                    "kernel configuration",
                ),
                alt_context=fpu_context,
            )
        if cpu.abi == "aapcs32-vfp":
            return StackContextSelection.from_cpu(
                cpu, None, "unsupported-extension-context", ("aapcs32-vfp ABI",)
            )
    context = _arm_profile(cpu.isa, smp=smp, mpu=mpu)
    if context is None or not context.verified:
        return StackContextSelection.from_cpu(cpu, None, "unverified-port")
    if any(
        elf.symbol_address(name) is None
        for name in ("PendSV_Handler", "pxPortInitialiseStack")
    ):
        return StackContextSelection.from_cpu(
            cpu, None, "unrecognizable-stack-frame-layout"
        )
    if cpu.isa == "armv8-m.mainline":
        reason = _arm_configuration_evidence(macros or {}, mpu=mpu)
        if reason is not None:
            return StackContextSelection.from_cpu(cpu, None, reason)
    return StackContextSelection.from_cpu(
        cpu,
        context,
        "ok",
        (
            ".ARM.attributes Tag_CPU_arch/profile",
            "port symbols",
            *(("kernel configuration",) if cpu.isa == "armv8-m.mainline" else ()),
        ),
    )


def _pendsv_thumb_instructions(elf: ElfImage) -> tuple[ThumbInstruction, ...]:
    """Decode ``PendSV_Handler`` Thumb instructions when bounded ELF bytes exist."""
    symbols = getattr(elf, "symbols", ())
    sections = getattr(elf, "sections", ())
    if not symbols or not sections:
        return ()
    candidates = [
        (symbol.start, symbol.end)
        for symbol in symbols
        if symbol.name == "PendSV_Handler" and symbol.size > 0
    ]
    if len(candidates) != 1:
        return ()
    start, end = candidates[0]
    if not elf.is_code(start) or not elf.is_code(end - 1) or end - start > 1024:
        return ()
    code_end = literal_pool_start(elf, start, end)
    insns: list[ThumbInstruction] = []
    address = start
    while address < code_end and len(insns) < 256:
        decoded = decode_thumb(elf, address, code_end)
        if isinstance(decoded, str):
            break
        insns.append(decoded)
        address += decoded.size
    return tuple(insns)


def _pendsv_has_vfp_stacking(elf: ElfImage) -> bool:
    return any(
        insn.mnemonic in ("vstmdb", "vldmia", "vstmia", "vldmdb")
        for insn in _pendsv_thumb_instructions(elf)
    )


def _pendsv_uses_psplim(elf: ElfImage) -> bool:
    return any(
        insn.mnemonic in ("mrs", "msr") and insn.operands.get("sysm") == 0x0B
        for insn in _pendsv_thumb_instructions(elf)
    )


def _is_cm4f_port(elf: ElfImage, cpu: Cpu) -> bool:
    """Whether the image links the CM4F port, from symbols or PendSV VFP stacking."""
    cm4f_vfp = elf.symbol_address("vPortEnableVFP") is not None or (
        elf.symbol_address("xPortSysTickHandler") is not None
        and _pendsv_has_vfp_stacking(elf)
        and not _pendsv_uses_psplim(elf)
    )
    if cpu.isa in ("armv7-m", "armv7e-m"):
        return cm4f_vfp
    return cpu.isa == "armv8-m.mainline" and (
        cm4f_vfp and elf.symbol_address("xPortSysTickHandler") is not None
    )


def _arm_profile(isa: str | None, *, smp: bool, mpu: bool) -> SavedStackContext | None:
    """Return the Arm integer profile matching the ISA and context mode."""
    if isa == "armv6-m" and not smp and not mpu:
        return ARMV6M_INTEGER
    if isa in ("armv7-m", "armv7e-m") and not smp and not mpu:
        return ARMV7M_INTEGER
    if isa == "armv8-m.mainline" and not smp and not mpu:
        return ARMV8M_MAINLINE_INTEGER
    if isa == "armv8-m.mainline" and smp and not mpu:
        return ARMV8M_MAINLINE_SMP_INTEGER
    if isa == "armv8-m.mainline" and mpu and not smp:
        return ARMV8M_MAINLINE_MPU_INTEGER
    return None


def _arm_configuration_evidence(
    macros: Mapping[str, str], *, mpu: bool, allow_fpu: bool = False
) -> str | None:
    """Return a rejection reason for an unsupported Armv8-M Mainline configuration."""
    required = ("configENABLE_FPU", "configENABLE_TRUSTZONE", "configENABLE_MPU")
    if mpu:
        required += ("configUSE_MPU_WRAPPERS_V1",)
    if any(name not in macros for name in required):
        return "port-configuration-unavailable"
    if not allow_fpu and macros["configENABLE_FPU"] != "0":
        return "unsupported-extension-context"
    if macros.get("configENABLE_MVE", "0") != "0":
        return "unsupported-extension-context"
    if macros["configENABLE_TRUSTZONE"] != "0":
        return "port-configuration-unavailable"
    if macros.get("configENABLE_MPU") != ("1" if mpu else "0") or (
        mpu and macros.get("configUSE_MPU_WRAPPERS_V1") != "0"
    ):
        return "port-configuration-conflict"
    return None


__all__ = [
    "RiscvTrapAnalysis",
    "RiscvTrapDispatch",
    "RiscvTrapFrameLayout",
    "RiscvTrapPrologue",
    "RiscvTrapRestore",
    "RiscvTrapSpan",
    "analyze_riscv_trap_blocks",
    "analyze_riscv_trap_profile",
]
