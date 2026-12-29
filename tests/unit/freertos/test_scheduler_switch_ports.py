"""Arm Cortex-M0, Cortex-M4F, and Cortex-M33 FreeRTOS scheduler-transition tests."""

from __future__ import annotations

import struct
from typing import Any

import pytest

from core.backtrace.unwind import UnwindMetadata
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.elf import SHF_EXECINSTR, CodeSymbol, ElfImage, ElfSection
from freertos.backtrace.arm_scheduler_switch import (
    SchedulerStage,
    build_profile,
    classify_stage,
)
from freertos.backtrace.scheduler_seed import (
    XPSR_T_BIT,
    _decode_frame,
    _initial_pattern,
    build_stage_seed,
)
from freertos.backtrace.switch_runtime import resolve_arm_switch_runtime_stage
from freertos.backtrace.unwind import (
    ARMV6M_INTEGER,
    ARMV7M_CM4F_BASIC,
    ARMV7M_CM4F_FPU,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
    ARMV8M_MAINLINE_SMP_FPU,
    ARMV8M_MAINLINE_SMP_INTEGER,
)
from tests.support.loader import cached_elfs, fixture_cache_root

# Compiled GCC port sequences captured from the FreeRTOS fixtures.
CM0_PENDSV = bytes.fromhex(
    "eff309800e4a1168243808607346f8c044464d4656465f46f0c072b6fef78cfa"
    "62b6074a116808681430f0c8a046a946b246bb4680f309882438f8c81847c046"
)
CM0_SVC = bytes.fromhex(
    "074a1168086804c8022181f31488203080f30988bff36f8f1047c046c046c046"
)
CM0_START = bytes.fromhex("62b6bff34f8fbff36f8f64dfc046c046")
CM0_SWITCH = bytes.fromhex(
    "10b5354b1b68002b03d0344b01221a6010bd324b00221a60fff79afb304b1860"
    "1a68304b1b689a4207d92d4a1268d21a2d4b19680b6e9b180b66294b1a68294b"
    "1a60294b1b681b6b1968284a914202d15968914208d0244b196834311868fff7"
    "4ff8234b1c6807e099689142f3d1da688a42f0d1f5e7013c1e4aa3001b199b00"
    "9b58002b05d1002cf5d11b48fef7d8fff1e71100a3001a1992008a1850684068"
    "50601b199b0008335b1898420cd0114ba200121992009b185b68da680a4b1a60"
    "0b4a14601b68a3e7a200121992008b18da685a60ebe7c046ac000020c0000020"
    "a4000020a8000020c0010020a5a5a5a5cc00002048010020fa130000"
)

CM4F_PENDSV = bytes.fromhex(
    "eff30980bff36f8f134b1a681ef0100f08bf20ed108a20e9f04f106009b44ff0"
    "040080f31188bff34f8fbff36f8ffef769fb4ff0000080f3118809bc19680868"
    "b0e8f04f1ef0100f08bfb0ec108a80f30988bff36f8f7047c0010020"
)
CM4F_SVC = bytes.fromhex(
    "064b19680868b0e8f04f80f30988bff36f8f4ff0000080f311887047c0010020"
)
CM4F_START = bytes.fromhex(
    "08480068006880f308884ff0000080f3148862b661b6bff34f8fbff36f8f00df00bf000008ed00e0"
)
CM4F_SWITCH = bytes.fromhex(
    "394b1b681bb1394b01221a60704710b5364b00221a60fff75dfb354b18601a68"
    "344b1b689a4207d9314a1268d21a324b19680b6e13440b662d4b1a682d4b1a60"
    "2d4b1a68116b1a6812681b681b6b9a4203d90b68b3f1a53f2cd0274b19681868"
    "3431fff71bf8254b1c68b4fa84f4e4b2c4f11f0404eb8402214b53f8223033b3"
    "1f4904eb840301eb83035a6852685a6004eb84039b0008330b449a421cd004eb"
    "8404174b03eb84035b68da68124b1a601b6810bd4b68b3f1a53fced18b68b3f1"
    "a53fcad1cb68b3f1a53fc6d1cbe741f29940fef77dffd3e704eb840201eb8203"
    "da685a60dbe700bfac000020c0000020a4000020a8000020c0010020cc000020"
    "48010020"
)

CM33_PENDSV = bytes.fromhex(
    "eff30980eff30b82734620e9fc0f0d4a116808604ff0040080f31188bff34f8f"
    "bff36f8ffef762fa4ff0000080f31188044a11680868b0e8fc0f82f30b8880f3"
    "09881847"
)
CM33_FPU_PENDSV = bytes.fromhex(
    "eff309801ef0100f08bf20ed108aeff30b82734620e9fc0f0f4a116808604ff0"
    "040080f31188bff34f8fbff36f8ffef703fb4ff0000080f31188074a11680868"
    "b0e8fc0f13f0100f08bfb0ec108a82f30b8880f309881847"
)
CM33_SVC = bytes.fromhex(
    "0a4a1168086806c881f30b88eff3148151f0020181f31488203080f30988bff3"
    "6f8f4ff0000080f311881047"
)
CM33_START = bytes.fromhex("06480068006880f3088862b661b6bff34f8fbff36f8f66df00bf")
CM33_SWITCH = bytes.fromhex(
    "384b1b681bb1384b01221a60704710b5354b00221a60fff77ffb344b18601a68"
    "334b1b689a4207d9304a1268d21a314b19680b6e13440b662c4b1a682c4b1a60"
    "2c4b1a68116b1a6812681b681b6b9a4203d90b68b3f1a53f2bd0264b19681868"
    "3431fff74ff8244b1c68b4fa84f4c4f11f0404eb8402214b53f8223033b31f49"
    "04eb840301eb83035a6852685a6004eb84039b0008330b449a421cd004eb8404"
    "164b03eb84035b68da68124b1a601b6810bd4b68b3f1a53fcfd18b68b3f1a53f"
    "cbd1cb68b3f1a53fc7d1cce741f29940fef7b6ffd3e704eb840201eb8203da68"
    "5a60dbe7a4000028b80000289c000028a0000028b8010028c400002840010028"
)

TASK_TCB = 0x20001000
TASK_LOW = 0x20001000
TASK_HIGH = 0x20003000
EXIT_PC = 0x0500
ENTRY_PC = 0x0800


def _cm0_image(*, pendsv: bytes = CM0_PENDSV, svc: bytes = CM0_SVC) -> ElfImage:
    base = bytearray(0x4000)
    base[0x11E8 : 0x11E8 + len(CM0_SWITCH)] = CM0_SWITCH
    base[0x2C60 : 0x2C60 + len(svc)] = svc
    base[0x2C80:0x2C84] = (0x200001C0).to_bytes(4, "little")
    base[0x2C90 : 0x2C90 + len(CM0_START)] = CM0_START
    base[0x2CB0 : 0x2CB0 + len(pendsv)] = pendsv
    base[0x2CF0:0x2CF4] = (0x200001C0).to_bytes(4, "little")
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0, bytes(base), SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vTaskSwitchContext", 0x11E8, len(CM0_SWITCH)),
            CodeSymbol("vRestoreContextOfFirstTask", 0x2C60, len(CM0_SVC)),
            CodeSymbol("vStartFirstTask", 0x2C90, len(CM0_START)),
            CodeSymbol("PendSV_Handler", 0x2CB0, len(CM0_PENDSV)),
            CodeSymbol("task_entry", ENTRY_PC, 0x20),
        ),
        anchors=(("pxCurrentTCB", 0x200001C0),),
    )


def _cm4f_image(*, pendsv: bytes = CM4F_PENDSV, svc: bytes = CM4F_SVC) -> ElfImage:
    base = bytearray(0x4000)
    base[0x1228 : 0x1228 + len(CM4F_SWITCH)] = CM4F_SWITCH
    base[0x2ADC : 0x2ADC + len(svc)] = svc
    base[0x2AFC : 0x2AFC + len(CM4F_START)] = CM4F_START
    base[0x2B24 : 0x2B24 + len(pendsv)] = pendsv
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0, bytes(base), SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vTaskSwitchContext", 0x1228, len(CM4F_SWITCH)),
            CodeSymbol("SVC_Handler", 0x2ADC, len(CM4F_SVC)),
            CodeSymbol("prvPortStartFirstTask", 0x2AFC, len(CM4F_START)),
            CodeSymbol("PendSV_Handler", 0x2B24, len(CM4F_PENDSV)),
            CodeSymbol("task_entry", ENTRY_PC, 0x20),
        ),
        anchors=(("pxCurrentTCB", 0x200001C0),),
    )


def _cm33_image(*, pendsv: bytes = CM33_PENDSV, svc: bytes = CM33_SVC) -> ElfImage:
    text_base = 0x10000000
    base = bytearray(0x4000)
    base[0x1174 : 0x1174 + len(CM33_SWITCH)] = CM33_SWITCH
    base[0x2C14 : 0x2C14 + len(svc)] = svc
    base[0x2C40:0x2C44] = (0x280001B8).to_bytes(4, "little")
    base[0x2C44 : 0x2C44 + len(CM33_START)] = CM33_START
    base[0x2C60:0x2C64] = (0xE000ED08).to_bytes(4, "little")
    base[0x2C88 : 0x2C88 + len(pendsv)] = pendsv
    base[0x2CCC:0x2CD0] = (0x280001B8).to_bytes(4, "little")
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", text_base, bytes(base), SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vTaskSwitchContext", text_base + 0x1174, len(CM33_SWITCH)),
            CodeSymbol("vRestoreContextOfFirstTask", text_base + 0x2C14, len(CM33_SVC)),
            CodeSymbol("vStartFirstTask", text_base + 0x2C44, len(CM33_START)),
            CodeSymbol("PendSV_Handler", text_base + 0x2C88, len(CM33_PENDSV)),
            CodeSymbol("task_entry", text_base + ENTRY_PC, 0x20),
        ),
        anchors=(("pxCurrentTCB", 0x280001B8),),
    )


def _cm33_fpu_image(*, pendsv: bytes = CM33_FPU_PENDSV) -> ElfImage:
    text_base = 0x10000000
    base = bytearray(0x4000)
    base[0x11E8 : 0x11E8 + len(CM33_SWITCH)] = CM33_SWITCH
    base[0x2C14 : 0x2C14 + len(CM33_SVC)] = CM33_SVC
    base[0x2C40:0x2C44] = (0x280001B8).to_bytes(4, "little")
    base[0x2C44 : 0x2C44 + len(CM33_START)] = CM33_START
    base[0x2C60:0x2C64] = (0xE000ED08).to_bytes(4, "little")
    base[0x2BB0 : 0x2BB0 + len(pendsv)] = pendsv
    base[0x2C08:0x2C0C] = (0x280001B8).to_bytes(4, "little")
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", text_base, bytes(base), SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vTaskSwitchContext", text_base + 0x11E8, len(CM33_SWITCH)),
            CodeSymbol("vRestoreContextOfFirstTask", text_base + 0x2C14, len(CM33_SVC)),
            CodeSymbol("vStartFirstTask", text_base + 0x2C44, len(CM33_START)),
            CodeSymbol("PendSV_Handler", text_base + 0x2BB0, len(pendsv)),
            CodeSymbol("task_entry", text_base + ENTRY_PC, 0x20),
        ),
        anchors=(("pxCurrentTCB", 0x280001B8),),
    )


class _Memory(dict[int, int]):
    def read(self, address: int, size: int) -> bytes | None:
        chunks = []
        for offset in range(0, size, 4):
            word = self.get(address + offset)
            if word is None:
                return None
            chunks.append(word.to_bytes(4, "little"))
        return b"".join(chunks)


def _write_basic_frame(
    mem: _Memory, base: int, *, core: tuple[int, ...], pc: int, lr: int, exc: int | None
) -> None:
    words = []
    if exc is not None:
        words.append(exc)
    words.extend(core)
    if exc == 0xFFFFFFFD and len(words) == 8:
        pass
    hw = [0x01010101, 0, 0, 0, 0, lr, pc, 0x01000000]
    for idx, word in enumerate(words + hw):
        mem[base + idx * 4] = word


def test_cm0_shared_switch_epilogue_resolves_both_owners():
    elf = _cm0_image()
    profile, reason = build_profile(elf)
    assert reason == "ok" and profile is not None
    epilogue = 0x11F8
    assert epilogue in profile.switch_shared_pcs
    assert classify_stage(profile, epilogue) == SchedulerStage(
        "switch-runtime-pending", "runtime", "saved-tcb", epilogue
    )
    assert (
        classify_stage(profile, profile.switch_end - 2)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    metadata = UnwindMetadata(
        elf=elf,
        arch="arm",
        cfi_tables=(
            CfiTable.from_rows(
                [
                    (
                        epilogue,
                        epilogue + 2,
                        CfiRow(
                            CfaRule(13, 8),
                            {
                                4: RegisterRule("offset", -8),
                                14: RegisterRule("offset", -4),
                            },
                        ),
                    )
                ],
                return_register=14,
                address_size=4,
            ),
        ),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )
    msp = 0x20004100
    mem = _Memory({msp: 0x4444, msp + 4: profile.pendsv_after_switch | 1})
    top_offset = 0x104
    for owner, tcb, low, stage_name in (
        ("old", TASK_TCB, TASK_LOW, "switch-before-update"),
        ("new", TASK_TCB + 0x1000, TASK_LOW + 0x1000, "switch-after-update"),
    ):
        top = low + top_offset
        _write_basic_frame(
            mem,
            top,
            core=tuple(range(4, 12)),
            pc=ENTRY_PC + 4,
            lr=EXIT_PC | 1,
            exc=0xFFFFFFFD,
        )
        assert resolve_arm_switch_runtime_stage(
            profile,
            epilogue,
            elf=elf,
            metadata=metadata,
            read=mem.read,
            context=ARMV6M_INTEGER,
            fpu_context=None,
            task_tcb=tcb,
            task_top=top,
            task_low=low,
            task_high=low + 0x1000,
            psp=TASK_LOW + top_offset + 36,
            msp=msp,
            registers={13: msp},
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=tcb,
            irq_low=msp - 0x100,
            irq_high=msp + 0x100,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == ENTRY_PC,
        ) == SchedulerStage(stage_name, owner, "saved-tcb", epilogue)


def test_arm_switch_runtime_stage_gates_fpu_and_failure_modes():
    """Runtime Arm switch classification verifies handler state, linkage, FPU EXC_RETURN, and frame bounds."""
    from dataclasses import replace

    cm0_elf = _cm0_image()
    cm0_prof, reason = build_profile(cm0_elf)
    assert reason == "ok" and cm0_prof is not None
    epilogue = 0x11F8
    msp = 0x20004100
    low = TASK_LOW
    high = TASK_HIGH
    top = low + 0x104
    psp_before = top + 36
    mem = _Memory({msp: 0x4444, msp + 4: cm0_prof.pendsv_after_switch | 1})
    _write_basic_frame(
        mem,
        top,
        core=tuple(range(4, 12)),
        pc=ENTRY_PC + 4,
        lr=EXIT_PC | 1,
        exc=0xFFFFFFFD,
    )
    metadata = UnwindMetadata(
        elf=cm0_elf,
        arch="arm",
        cfi_tables=(
            CfiTable.from_rows(
                [
                    (
                        epilogue,
                        epilogue + 2,
                        CfiRow(
                            CfaRule(13, 8),
                            {
                                4: RegisterRule("offset", -8),
                                14: RegisterRule("offset", -4),
                            },
                        ),
                    )
                ],
                return_register=14,
                address_size=4,
            ),
        ),
        ehabi=None,
        return_register=14,
        frame_pointer_register=7,
    )

    def _call_cm0(**overrides):
        kwargs = {
            "elf": cm0_elf,
            "metadata": metadata,
            "read": mem.read,
            "context": ARMV6M_INTEGER,
            "fpu_context": None,
            "task_tcb": TASK_TCB,
            "task_top": top,
            "task_low": low,
            "task_high": high,
            "psp": psp_before,
            "msp": msp,
            "registers": {13: msp, 14: cm0_prof.pendsv_after_switch | 1},
            "xpsr": 0x0100020E,
            "stkalign": True,
            "current_tcb": TASK_TCB,
            "irq_low": msp - 0x100,
            "irq_high": msp + 0x100,
            "exit_pc": EXIT_PC,
            "is_entry": lambda pc: pc == ENTRY_PC,
        }
        kwargs.update(overrides)
        return resolve_arm_switch_runtime_stage(
            cm0_prof, kwargs.pop("pc", cm0_prof.switch_entry), **kwargs
        )

    # Entry PC accepts matching LR (with Thumb bit) and rejects mismatch / wrong alignment.
    assert _call_cm0() == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_prof.switch_entry
    )
    assert (
        _call_cm0(registers={13: msp, 14: (cm0_prof.pendsv_after_switch & ~1) | 2})
        == "scheduler-switch-call-unproven"
    )
    assert _call_cm0(registers={13: msp}) == "scheduler-switch-call-unproven"

    # Handler mode, T-bit, STKALIGN, and TCB ownership gates.
    assert _call_cm0(xpsr=0x0100010E) == "scheduler-handler-mode-unproven"
    assert _call_cm0(xpsr=0x0100000F) == "scheduler-handler-mode-unproven"
    assert _call_cm0(xpsr=0x0100000D) == "scheduler-handler-mode-unproven"
    assert _call_cm0(registers={13: msp + 4, 14: cm0_prof.pendsv_after_switch | 1}) == (
        "scheduler-handler-mode-unproven"
    )
    assert _call_cm0(xpsr=0x0000000E) == "scheduler-frame-not-thumb"
    assert _call_cm0(xpsr=0x0100020E, stkalign=False) == (
        "exception-frame-alignment-invalid"
    )
    assert _call_cm0(xpsr=0x0100000E, stkalign=False) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_prof.switch_entry
    )
    assert _call_cm0(current_tcb=TASK_TCB + 4) == "scheduler-current-tcb-mismatch"

    # metadata=None falls back to UnwindMetadata.from_elf(elf) and succeeds when .debug_frame exists
    # across a 2-frame chain (epilogue -> helper -> pendsv_after_switch).
    assert _call_cm0(pc=epilogue, metadata=None) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    import struct as _struct

    helper_pc = epilogue + 0x10
    cie_body = b"\xff\xff\xff\xff\x01\x00\x01\x7c\x0e\x0c\x0d\x00"
    cie = _struct.pack("<I", len(cie_body)) + cie_body
    fde1 = _struct.pack("<III", 0, epilogue, 4) + b"\x40\x0e\x08\x8e\x01\x84\x02"
    fde2 = _struct.pack("<III", 0, helper_pc - 4, 8) + b"\x0e\x08\x8e\x01\x84\x02"
    debug_frame_blob = (
        cie
        + _struct.pack("<I", len(fde1))
        + fde1
        + _struct.pack("<I", len(fde2))
        + fde2
    )
    cm0_cfi_elf = ElfImage(
        pointer_size=cm0_elf.pointer_size,
        endian=cm0_elf.endian,
        machine=cm0_elf.machine,
        sections=(
            *cm0_elf.sections,
            ElfSection(".debug_frame", 0, debug_frame_blob, 0, 1),
        ),
        symbols=cm0_elf.symbols,
        anchors=cm0_elf.anchors,
    )
    two_frame_mem = _Memory(dict(mem))
    two_frame_mem[msp + 4] = helper_pc | 1
    two_frame_mem[msp + 8] = 0x5555
    two_frame_mem[msp + 12] = cm0_prof.pendsv_after_switch | 1
    assert _call_cm0(
        elf=cm0_cfi_elf, pc=epilogue, metadata=None, read=two_frame_mem.read
    ) == SchedulerStage("switch-before-update", "old", "saved-tcb", epilogue)
    mismatch_ret_mem = _Memory(dict(two_frame_mem))
    mismatch_ret_mem[msp + 12] = cm0_prof.pendsv_after_switch + 0x10
    assert (
        _call_cm0(
            elf=cm0_cfi_elf, pc=epilogue, metadata=None, read=mismatch_ret_mem.read
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    # allow_frame_pointer=False prevents unwinding via r7 frame pointer when CFI is absent.
    fp_mem = _Memory(dict(mem))
    fp_addr = msp + 0x20
    fp_mem[fp_addr] = 0
    fp_mem[fp_addr + 4] = cm0_prof.pendsv_after_switch | 1
    assert (
        _call_cm0(
            pc=epilogue,
            metadata=UnwindMetadata(
                elf=cm0_elf,
                arch="arm",
                cfi_tables=(),
                ehabi=None,
                return_register=14,
                frame_pointer_register=7,
            ),
            registers={13: msp, 7: fp_addr},
            read=fp_mem.read,
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    # Tight task_high boundary distinguishes _HARDWARE_FRAME_SIZE (0x20) from extended (0x68).
    assert _call_cm0(task_high=psp_before + 0x20) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_prof.switch_entry
    )

    # Unwind bounds, bit-1 return PC, and wrong unwind return address fail closed.
    assert _call_cm0(pc=epilogue, irq_low=msp + 4) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(pc=epilogue, irq_high=msp + 4) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    bit1_ret_mem = _Memory(dict(mem))
    bit1_ret_mem[msp + 4] = (cm0_prof.pendsv_after_switch & ~1) | 2
    assert _call_cm0(pc=epilogue, read=bit1_ret_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    bad_ret_mem = _Memory(dict(mem))
    bad_ret_mem[msp + 4] = cm0_prof.pendsv_after_switch + 0x10
    assert _call_cm0(pc=epilogue, read=bad_ret_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    # PSP / task_top validation gates.
    assert _call_cm0(psp=0) == "scheduler-stage-ambiguous:vTaskSwitchContext"
    assert _call_cm0(psp=psp_before + 1) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(psp=high + 0x101) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(psp=psp_before + 2) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(task_top=0) == "scheduler-stage-ambiguous:vTaskSwitchContext"

    # A bounded EXC_RETURN slot read keeps the FPU evidence unproven.
    assert (
        _call_cm0(
            context=ARMV7M_CM4F_FPU,
            fpu_context=ARMV7M_CM4F_FPU,
            task_low=top + 8,
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert (
        _call_cm0(
            context=ARMV7M_CM4F_FPU,
            fpu_context=ARMV7M_CM4F_FPU,
            task_high=top,
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    aligned_frame_mem = _Memory(dict(mem))
    aligned_frame_mem[top + 64] = 0x01000200
    assert _call_cm0(read=aligned_frame_mem.read) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_prof.switch_entry
    )
    bad_slot_mem = _Memory(dict(mem))
    bad_slot_mem[top] = 0x12345678
    assert (
        _call_cm0(
            context=ARMV7M_CM4F_FPU,
            fpu_context=ARMV7M_CM4F_FPU,
            read=bad_slot_mem.read,
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    # task_top == task_low boundary passes in switch-before-update.
    low_aligned = low + 4
    low_mem = _Memory(dict(mem))
    _write_basic_frame(
        low_mem,
        low_aligned,
        core=tuple(range(4, 12)),
        pc=ENTRY_PC + 4,
        lr=EXIT_PC | 1,
        exc=0xFFFFFFFD,
    )
    assert _call_cm0(
        task_low=low_aligned,
        task_top=low_aligned,
        psp=low_aligned + 36,
        read=low_mem.read,
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_prof.switch_entry
    )

    # Statusless effective profile fails closed.
    no_status_ctx = replace(ARMV6M_INTEGER, status_offset=None)
    assert _call_cm0(context=no_status_ctx) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    # Before-update window with corrupt frame (non-Thumb xPSR) or unstarted frame fails closed.
    bad_xpsr_mem = _Memory(dict(mem))
    bad_xpsr_mem[psp_before + 28] = 0x00000000
    assert _call_cm0(read=bad_xpsr_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    unstarted_mem = _Memory(dict(mem))
    _write_basic_frame(
        unstarted_mem,
        top,
        core=ARMV6M_INTEGER.initial_registers or (),
        pc=ENTRY_PC | 1,
        lr=EXIT_PC | 1,
        exc=0xFFFFFFFD,
    )
    assert _call_cm0(read=unstarted_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    # After-update window: corrupt frame outside [low, high] hits after_seed is None branch.
    assert _call_cm0(psp=high + 0x100, read=bad_xpsr_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(psp=low - 0x100, task_top=high - 4) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    # Unstarted task in after-update window requires is_entry (when exit_pc matches) and allow_unstarted=True.
    assert _call_cm0(psp=high + 0x100, read=unstarted_mem.read) == SchedulerStage(
        "switch-after-update", "new", "saved-tcb", cm0_prof.switch_entry
    )
    assert (
        _call_cm0(psp=high + 0x100, read=unstarted_mem.read, is_entry=None)
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(
        psp=high + 0x100, read=unstarted_mem.read, exit_pc=None, is_entry=None
    ) == SchedulerStage(
        "switch-after-update", "new", "saved-tcb", cm0_prof.switch_entry
    )
    # PSP == low or high inside [low, high] does not enter after-update window.
    assert _call_cm0(psp=low, read=unstarted_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert _call_cm0(psp=high, read=unstarted_mem.read) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    # PSP inside task stack but mismatched with task_top + sw_size fails closed.
    assert _call_cm0(psp=psp_before + 4) == (
        "scheduler-stage-ambiguous:vTaskSwitchContext"
    )

    # FPU ports: CM4F and CM33-FPU exercise EXC_RETURN slot selection, extended frames, and errors.
    for img, port_name, fpu_ctx, basic_ctx, exc_slot, other_slot in (
        (_cm4f_image(), "arm-cm4f", ARMV7M_CM4F_FPU, ARMV7M_CM4F_BASIC, 32, 4),
        (
            _cm33_fpu_image(),
            "arm-cm33-fpu",
            ARMV8M_MAINLINE_FPU,
            ARMV8M_MAINLINE_INTEGER,
            4,
            32,
        ),
    ):
        prof, p_reason = build_profile(img)
        assert p_reason == "ok" and prof is not None and prof.port == port_name
        port_top = low + (0x100 if port_name == "arm-cm33-fpu" else 0x104)
        port_psp = port_top + (40 if port_name == "arm-cm33-fpu" else 36)
        # Missing EXC_RETURN read fails closed.
        assert (
            resolve_arm_switch_runtime_stage(
                prof,
                prof.switch_entry,
                elf=img,
                metadata=None,
                read=_Memory().read,
                context=basic_ctx,
                fpu_context=fpu_ctx,
                task_tcb=TASK_TCB,
                task_top=port_top,
                task_low=low,
                task_high=high,
                psp=port_psp,
                msp=msp,
                registers={13: msp, 14: prof.pendsv_after_switch | 1},
                xpsr=0x0100000E,
                stkalign=True,
                current_tcb=TASK_TCB,
                irq_low=msp - 0x100,
                irq_high=msp + 0x100,
                exit_pc=EXIT_PC,
                is_entry=None,
            )
            == "scheduler-stage-ambiguous:vTaskSwitchContext"
        )
        # Valid basic EXC_RETURN succeeds through _saved_slot_extended + _resolve_pair_profile.
        fpu_mem = _Memory()
        core_regs = (
            (low, 0xFFFFFFFD, *range(4, 12))
            if port_name == "arm-cm33-fpu"
            else (*range(4, 12), 0xFFFFFFFD)
        )
        _write_basic_frame(
            fpu_mem,
            port_top,
            core=core_regs,
            pc=(img.sections[0].address + ENTRY_PC) | 1,
            lr=EXIT_PC | 1,
            exc=None,
        )
        assert fpu_mem.read(port_top + exc_slot, 4) == (0xFFFFFFFD).to_bytes(
            4, "little"
        )
        assert resolve_arm_switch_runtime_stage(
            prof,
            prof.switch_entry,
            elf=img,
            metadata=None,
            read=fpu_mem.read,
            context=basic_ctx,
            fpu_context=fpu_ctx,
            task_tcb=TASK_TCB,
            task_top=port_top,
            task_low=low,
            task_high=high,
            psp=port_psp,
            msp=msp,
            registers={13: msp, 14: prof.pendsv_after_switch | 1},
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            irq_low=msp - 0x100,
            irq_high=msp + 0x100,
            exit_pc=EXIT_PC,
            is_entry=lambda pc, sections=img.sections: (
                (pc & ~1) == (sections[0].address + ENTRY_PC)
            ),
        ) == SchedulerStage(
            "switch-before-update", "old", "saved-tcb", prof.switch_entry
        )

        # Valid extended FPU frame (0xFFFFFFED at exc_slot, non-magic at other_slot) upgrades basic_ctx -> fpu_ctx
        # and also works when context=fpu_ctx, fpu_context=None.
        ext_top = low + (0x100 if port_name == "arm-cm33-fpu" else 0x104)
        ext_sw = 104 if port_name == "arm-cm33-fpu" else 100
        ext_psp = ext_top + ext_sw
        ext_mem = _Memory()
        for off in range(0, ext_sw + 0x68, 4):
            ext_mem[ext_top + off] = 0
        for idx, val in enumerate(range(4, 12)):
            ext_mem[ext_top + (8 if port_name == "arm-cm33-fpu" else 0) + idx * 4] = val
        if port_name == "arm-cm33-fpu":
            ext_mem[ext_top] = low
        ext_mem[ext_top + exc_slot] = 0xFFFFFFED
        ext_mem[ext_top + other_slot] = 0x11223344
        ext_mem[ext_psp + 20] = EXIT_PC | 1
        ext_mem[ext_psp + 24] = (img.sections[0].address + ENTRY_PC) | 1
        ext_mem[ext_psp + 28] = 0x01000000
        for use_ctx, use_fpu in ((basic_ctx, fpu_ctx), (fpu_ctx, None)):
            assert resolve_arm_switch_runtime_stage(
                prof,
                prof.switch_entry,
                elf=img,
                metadata=None,
                read=ext_mem.read,
                context=use_ctx,
                fpu_context=use_fpu,
                task_tcb=TASK_TCB,
                task_top=ext_top,
                task_low=low,
                task_high=high,
                psp=ext_psp,
                msp=msp,
                registers={13: msp, 14: prof.pendsv_after_switch | 1},
                xpsr=0x0100000E,
                stkalign=True,
                current_tcb=TASK_TCB,
                irq_low=msp - 0x100,
                irq_high=msp + 0x100,
                exit_pc=EXIT_PC,
                is_entry=lambda pc, sections=img.sections: (
                    (pc & ~1) == (sections[0].address + ENTRY_PC)
                ),
            ) == SchedulerStage(
                "switch-before-update", "old", "saved-tcb", prof.switch_entry
            )
        assert (
            resolve_arm_switch_runtime_stage(
                prof,
                prof.switch_entry,
                elf=img,
                metadata=None,
                read=ext_mem.read,
                context=basic_ctx,
                fpu_context=fpu_ctx,
                task_tcb=TASK_TCB,
                task_top=ext_top,
                task_low=low,
                task_high=ext_psp + 0x64,
                psp=ext_psp,
                msp=msp,
                registers={13: msp, 14: prof.pendsv_after_switch | 1},
                xpsr=0x0100000E,
                stkalign=True,
                current_tcb=TASK_TCB,
                irq_low=msp - 0x100,
                irq_high=msp + 0x100,
                exit_pc=EXIT_PC,
                is_entry=lambda pc, sections=img.sections: (
                    (pc & ~1) == (sections[0].address + ENTRY_PC)
                ),
            )
            == "scheduler-stage-ambiguous:vTaskSwitchContext"
        )

        # Unrecognised EXC_RETURN when context.fpu=True fails closed via _saved_slot_extended.
        bad_exc_mem = _Memory(dict(fpu_mem))
        bad_exc_mem[port_top + exc_slot] = 0x12345678
        assert (
            resolve_arm_switch_runtime_stage(
                prof,
                prof.switch_entry,
                elf=img,
                metadata=None,
                read=bad_exc_mem.read,
                context=fpu_ctx,
                fpu_context=None,
                task_tcb=TASK_TCB,
                task_top=port_top,
                task_low=low,
                task_high=high,
                psp=port_psp,
                msp=msp,
                registers={13: msp, 14: prof.pendsv_after_switch | 1},
                xpsr=0x0100000E,
                stkalign=True,
                current_tcb=TASK_TCB,
                irq_low=msp - 0x100,
                irq_high=msp + 0x100,
                exit_pc=EXIT_PC,
                is_entry=None,
            )
            == "scheduler-stage-ambiguous:vTaskSwitchContext"
        )
        # Basic EXC_RETURN with fpu_ctx alone fails closed via _resolve_pair_profile.
        assert (
            resolve_arm_switch_runtime_stage(
                prof,
                prof.switch_entry,
                elf=img,
                metadata=None,
                read=fpu_mem.read,
                context=fpu_ctx,
                fpu_context=None,
                task_tcb=TASK_TCB,
                task_top=port_top,
                task_low=low,
                task_high=high,
                psp=port_psp,
                msp=msp,
                registers={13: msp, 14: prof.pendsv_after_switch | 1},
                xpsr=0x0100000E,
                stkalign=True,
                current_tcb=TASK_TCB,
                irq_low=msp - 0x100,
                irq_high=msp + 0x100,
                exit_pc=EXIT_PC,
                is_entry=None,
            )
            == "scheduler-stage-ambiguous:vTaskSwitchContext"
        )

    # Non-FPU CM33 profile distinguishes arm-cm33 from arm-cm4f when context.fpu=True.
    cm33_prof, cm33_reason = build_profile(_cm33_image())
    assert (
        cm33_reason == "ok" and cm33_prof is not None and cm33_prof.port == "arm-cm33"
    )
    cm33_ext_top = low + 0x100
    cm33_ext_psp = cm33_ext_top + 104
    cm33_ext_mem = _Memory()
    for off in range(0, 104 + 0x68, 4):
        cm33_ext_mem[cm33_ext_top + off] = 0
    cm33_ext_mem[cm33_ext_top] = low
    cm33_ext_mem[cm33_ext_top + 4] = 0xFFFFFFED
    cm33_ext_mem[cm33_ext_top + 32] = 0x11223344
    cm33_ext_mem[cm33_ext_psp + 20] = EXIT_PC | 1
    cm33_ext_mem[cm33_ext_psp + 24] = (0x10000000 + ENTRY_PC) | 1
    cm33_ext_mem[cm33_ext_psp + 28] = 0x01000000
    assert resolve_arm_switch_runtime_stage(
        cm33_prof,
        cm33_prof.switch_entry,
        elf=_cm33_image(),
        metadata=None,
        read=cm33_ext_mem.read,
        context=ARMV8M_MAINLINE_FPU,
        fpu_context=None,
        task_tcb=TASK_TCB,
        task_top=cm33_ext_top,
        task_low=low,
        task_high=high,
        psp=cm33_ext_psp,
        msp=msp,
        registers={13: msp, 14: cm33_prof.pendsv_after_switch | 1},
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        irq_low=msp - 0x100,
        irq_high=msp + 0x100,
        exit_pc=EXIT_PC,
        is_entry=None,
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm33_prof.switch_entry
    )


def test_cm33_fpu_pendsv_and_live_psplim_gates():
    profile, reason = build_profile(_cm33_fpu_image())
    assert reason == "ok" and profile is not None
    assert profile.port == "arm-cm33-fpu"
    assert profile.pendsv_save_pending is not None

    entry = 0x10000000 + ENTRY_PC
    core = ARMV8M_MAINLINE_FPU.initial_registers or ()
    top = 0x20002100
    mem = _Memory()
    mem[top] = TASK_LOW
    mem[top + 4] = 0xFFFFFFED
    words = [core[i] for i in range(8)] + [0] * 16
    for idx, word in enumerate(words):
        mem[top + 8 + idx * 4] = word
    _write_basic_frame(mem, top + 104, core=(), pc=entry, lr=EXIT_PC | 1, exc=None)

    save_stage = classify_stage(profile, profile.pendsv_save_pending)
    assert (
        isinstance(save_stage, SchedulerStage)
        and save_stage.name == "pendsv-save-pending"
    )
    save_regs = {r: core[r - 4] for r in range(4, 12)}
    save_regs.update({0: top + 104, 13: 0x20004000, 14: 0xFFFFFFED})
    save_seed = build_stage_seed(
        profile,
        save_stage,
        read=mem.read,
        context=ARMV8M_MAINLINE_INTEGER,
        fpu_context=ARMV8M_MAINLINE_FPU,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 104,
        msp=0x20004000,
        registers=save_regs,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == entry,
        live_psplim=TASK_LOW,
    )
    assert not isinstance(save_seed, str) and save_seed.seed.pc == entry

    restored_stage = classify_stage(profile, profile.pendsv_restored_pending_psp)
    assert isinstance(restored_stage, SchedulerStage)
    restored_regs = {r: core[r - 4] for r in range(4, 12)}
    restored_regs.update(
        {0: top + 104, 2: TASK_LOW, 3: 0xFFFFFFED, 13: 0x20004000, 14: 0xFFFFFFB8}
    )
    bad_psplim = build_stage_seed(
        profile,
        restored_stage,
        read=mem.read,
        context=ARMV8M_MAINLINE_INTEGER,
        fpu_context=ARMV8M_MAINLINE_FPU,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 104,
        msp=0x20004000,
        registers=restored_regs,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == entry,
        live_psplim=TASK_LOW + 8,
    )
    assert bad_psplim == "unsupported-extension-context"

    good_restored = build_stage_seed(
        profile,
        restored_stage,
        read=mem.read,
        context=ARMV8M_MAINLINE_INTEGER,
        fpu_context=ARMV8M_MAINLINE_FPU,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 104,
        msp=0x20004000,
        registers=restored_regs,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == entry,
        live_psplim=TASK_LOW,
    )
    assert not isinstance(good_restored, str) and good_restored.seed.pc == entry


@pytest.mark.parametrize(
    ("builder", "expected_port", "expected_svc", "has_psp_written"),
    [
        (_cm0_image, "arm-cm0", "vRestoreContextOfFirstTask", True),
        (_cm4f_image, "arm-cm4f", "SVC_Handler", True),
        (_cm33_image, "arm-cm33", "vRestoreContextOfFirstTask", False),
        (_cm33_fpu_image, "arm-cm33-fpu", "vRestoreContextOfFirstTask", False),
    ],
)
def test_build_profile_and_classify_ports(
    builder, expected_port, expected_svc, has_psp_written
):
    profile, reason = build_profile(builder())
    assert reason == "ok" and profile is not None, reason
    assert profile.port == expected_port
    assert profile.svc_symbol == expected_svc
    assert (profile.pendsv_psp_written is not None) is has_psp_written

    assert profile.switch_update is not None and profile.switch_after_update is not None
    assert profile.switch_return == profile.pendsv_after_switch
    expected_profile_ids = {
        "arm-cm0": "freertos/armv6-m/arm-cm0-pendsv-v1",
        "arm-cm4f": "freertos/armv7e-m/arm-cm4f-pendsv-v1",
        "arm-cm33": "freertos/armv8-m.mainline/arm-cm33-pendsv-v1",
        "arm-cm33-fpu": "freertos/armv8-m.mainline/arm-cm33-fpu-pendsv-v1",
    }
    assert profile.profile_id == expected_profile_ids[expected_port]
    assert profile.start_first_symbol == (
        "vStartFirstTask" if expected_port != "arm-cm4f" else "prvPortStartFirstTask"
    )
    stage_checks = [
        (profile.pendsv_entry, "pendsv-entry", "old", "live-frame"),
        (profile.pendsv_save_pending, "pendsv-save-pending", "old", "live-frame"),
        (profile.pendsv_writeback, "pendsv-writeback", "old", "saved-tcb"),
        (profile.pendsv_switch_call, "pendsv-switch-call", "old", "saved-tcb"),
        (profile.pendsv_after_switch, "pendsv-after-switch", "new", "saved-tcb"),
        (profile.pendsv_select, "pendsv-select", "new", "saved-tcb"),
        (profile.pendsv_saved_sp, "pendsv-saved-sp", "new", "saved-tcb"),
        (
            profile.pendsv_restored_pending_psp,
            "pendsv-restored-pending-psp",
            "new",
            "restore-buffer",
        ),
        (
            profile.pendsv_exception_return,
            "pendsv-exception-return",
            "new",
            "live-frame-new",
        ),
        (profile.svc_entry, "svc-entry", "new", "first-start-saved"),
        (profile.svc_saved_sp, "svc-saved-sp", "new", "first-start-saved"),
        (
            profile.svc_restored_pending_psp,
            "svc-restored-pending-psp",
            "new",
            "first-start-buffer",
        ),
        (profile.svc_psp_written, "svc-psp-written", "new", "first-start-live"),
        (
            profile.svc_exception_return,
            "svc-exception-return",
            "new",
            "first-start-live",
        ),
        (profile.switch_entry, "switch-entry", "old", "saved-tcb"),
        (profile.switch_update, "switch-before-update", "old", "saved-tcb"),
        (profile.switch_after_update, "switch-after-update", "new", "saved-tcb"),
        (profile.start_first_svc, "start-first-svc-pending", "pending", "none"),
    ]
    if profile.pendsv_save_written is not None:
        stage_checks.append(
            (profile.pendsv_save_written, "pendsv-save-written", "old", "saved-buffer")
        )
    if profile.pendsv_psp_written is not None:
        stage_checks.append(
            (profile.pendsv_psp_written, "pendsv-psp-written", "new", "live-frame-new")
        )
    for addr, expected_name, owner, seed in stage_checks:
        assert classify_stage(profile, addr) == SchedulerStage(
            expected_name, owner, seed, addr
        )

    switch_mid = classify_stage(profile, profile.switch_start + 2)
    assert not isinstance(switch_mid, str) and switch_mid is not None
    assert switch_mid.name == "switch-before-update"

    ambig_offset = 8 if expected_port == "arm-cm33-fpu" else 4
    ambiguous = classify_stage(profile, profile.pendsv_entry + ambig_offset)
    assert isinstance(ambiguous, str) and ambiguous.startswith(
        "scheduler-stage-ambiguous:"
    )


def test_mutated_port_bodies_are_refused():
    # Corrupt one word inside PendSV so verification rejects instead of guessing.
    bad_cm0 = CM0_PENDSV[:4] + b"\x00\xbf\x00\xbf" + CM0_PENDSV[8:]
    profile, reason = build_profile(_cm0_image(pendsv=bad_cm0))
    assert profile is None and reason.startswith("scheduler-profile-mismatch:")

    bad_cm4f = CM4F_PENDSV[:8] + b"\x00\xbf\x00\xbf" + CM4F_PENDSV[12:]
    profile, reason = build_profile(_cm4f_image(pendsv=bad_cm4f))
    assert profile is None and reason.startswith("scheduler-profile-mismatch:")

    bad_cm33 = CM33_SVC[:4] + b"\x00\xbf\x00\xbf" + CM33_SVC[8:]
    profile, reason = build_profile(_cm33_image(svc=bad_cm33))
    assert profile is None and reason.startswith("scheduler-profile-mismatch:")


def test_cm0_and_cm33_first_start_buffer_accepts_thumb_entry_and_cm0_partial_restore():
    cm0_prof, _ = build_profile(_cm0_image())
    assert cm0_prof is not None
    # Simulate an unstarted CM0 task with Thumb entry bit set in hardware frame PC.
    top = 0x20002000
    mem = _Memory()
    init_core = ARMV6M_INTEGER.initial_registers or ()
    _write_basic_frame(
        mem, top, core=init_core, pc=ENTRY_PC | 1, lr=EXIT_PC | 1, exc=0xFFFFFFFD
    )
    svc_stage = classify_stage(cm0_prof, cm0_prof.svc_restored_pending_psp)
    assert not isinstance(svc_stage, str) and svc_stage is not None
    outcome = build_stage_seed(
        cm0_prof,
        svc_stage,
        read=mem.read,
        context=ARMV6M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=0,
        msp=0x20004000,
        registers={
            **dict.fromkeys(range(4, 12), 0),
            0: top + 36,
            2: 0xFFFFFFFD,
            13: 0x20004000,
            14: 0xFFFFFFF9,
        },
        xpsr=0x0100000B,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert not isinstance(outcome, str), outcome
    assert outcome.seed.source == "unstarted"
    assert outcome.seed.pc == ENTRY_PC

    # Partial CM0 restore at pendsv-restored-pending-psp has only r8..r11 live in regs.
    # Software block is 36B so top ending in +4 gives an 8-byte aligned HW frame.
    pendsv_top = 0x20002004
    saved = tuple(0x10 + i for i in range(8))
    _write_basic_frame(
        mem, pendsv_top, core=saved, pc=0x1000, lr=0x1200 | 1, exc=0xFFFFFFFD
    )
    pendsv_stage = classify_stage(cm0_prof, cm0_prof.pendsv_restored_pending_psp)
    assert not isinstance(pendsv_stage, str) and pendsv_stage is not None
    regs = {r: saved[r - 4] for r in range(8, 12)}
    regs.update({4: saved[4], 5: saved[5], 6: saved[6], 7: saved[7]})
    regs.update({0: pendsv_top + 36, 13: 0x20004000, 14: 0xFFFFFFF9})
    outcome = build_stage_seed(
        cm0_prof,
        pendsv_stage,
        read=mem.read,
        context=ARMV6M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=pendsv_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=0x20001800,
        msp=0x20004000,
        registers=regs,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert not isinstance(outcome, str), outcome
    assert outcome.seed.pc == 0x1000

    # CM33 first-start buffer uses r2 as EXC_RETURN and 40-byte software header.
    cm33_prof, _ = build_profile(_cm33_image())
    assert cm33_prof is not None
    cm33_top = 0x20002100
    cm33_mem = _Memory()
    cm33_mem[cm33_top] = 0x20001000  # PSPLIM
    cm33_mem[cm33_top + 4] = 0xFFFFFFFD  # EXC_RETURN
    _write_basic_frame(
        cm33_mem,
        cm33_top + 8,
        core=ARMV8M_MAINLINE_INTEGER.initial_registers or (),
        pc=(0x10000000 + ENTRY_PC) | 1,
        lr=EXIT_PC | 1,
        exc=None,
    )
    cm33_stage = classify_stage(cm33_prof, cm33_prof.svc_restored_pending_psp)
    assert not isinstance(cm33_stage, str) and cm33_stage is not None
    outcome = build_stage_seed(
        cm33_prof,
        cm33_stage,
        read=cm33_mem.read,
        context=ARMV8M_MAINLINE_INTEGER,
        task_tcb=TASK_TCB,
        task_top=cm33_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=0,
        msp=0x20004000,
        registers={
            **dict.fromkeys(range(4, 12), 0),
            0: cm33_top + 40,
            2: 0xFFFFFFFD,
            13: 0x20004000,
            14: 0xFFFFFFB8,
        },
        xpsr=0x0100000B,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == 0x10000000 + ENTRY_PC,
    )
    assert not isinstance(outcome, str), outcome
    assert outcome.seed.source == "unstarted"

    # CM4F extended EXC_RETURN mismatch refuses instead of mis-decoding as basic.
    cm4f_prof, _ = build_profile(_cm4f_image())
    assert cm4f_prof is not None
    cm4f_top = 0x20002200
    cm4f_mem = _Memory()
    for off in range(0, 168, 4):
        cm4f_mem[cm4f_top + off] = 0
    cm4f_mem[cm4f_top + 32] = 0xFFFFFFED  # extended EXC_RETURN
    cm4f_stage = classify_stage(cm4f_prof, cm4f_prof.pendsv_writeback)
    assert not isinstance(cm4f_stage, str) and cm4f_stage is not None
    refused = build_stage_seed(
        cm4f_prof,
        cm4f_stage,
        read=cm4f_mem.read,
        context=ARMV7M_CM4F_BASIC,
        task_tcb=TASK_TCB,
        task_top=cm4f_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=cm4f_top + 36,
        msp=0x20004000,
        registers={
            **dict.fromkeys(range(4, 12), 0),
            13: 0x20004000,
            14: 0xFFFFFFFD,
        },  # basic live LR conflicts
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=None,
        fpu_context=ARMV7M_CM4F_FPU,
    )
    assert isinstance(refused, str)


def test_cm0_and_cm33_pendsv_admit_unstarted_tasks_with_thumb_bit_pc():
    cm0_prof, _ = build_profile(_cm0_image())
    assert cm0_prof is not None
    cm0_top = 0x20002004
    cm0_mem = _Memory()
    cm0_init = ARMV6M_INTEGER.initial_registers or ()
    _write_basic_frame(
        cm0_mem,
        cm0_top,
        core=cm0_init,
        pc=ENTRY_PC | 1,
        lr=EXIT_PC | 1,
        exc=0xFFFFFFFD,
    )
    cm0_regs = {r: cm0_init[r - 4] for r in range(4, 12)}
    cm0_regs.update({0: cm0_top + 36, 3: 0xFFFFFFFD, 13: 0x20004000, 14: 0xFFFFFFF9})
    for stage_name, psp in (
        ("pendsv-saved-sp", 0x20001800),
        ("pendsv-restored-pending-psp", 0x20001800),
        ("pendsv-exception-return", cm0_top + 36),
    ):
        stage = classify_stage(
            cm0_prof, getattr(cm0_prof, stage_name.replace("-", "_"))
        )
        assert isinstance(stage, SchedulerStage)
        seed = build_stage_seed(
            cm0_prof,
            stage,
            read=cm0_mem.read,
            context=ARMV6M_INTEGER,
            task_tcb=TASK_TCB,
            task_top=cm0_top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp,
            msp=0x20004000,
            registers={
                **cm0_regs,
                0: cm0_top if stage_name == "pendsv-saved-sp" else cm0_top + 36,
            },
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == ENTRY_PC,
        )
        assert not isinstance(seed, str), (stage_name, seed)
        assert seed.seed.source == "unstarted"
        assert seed.seed.pc == ENTRY_PC
        assert seed.seed.root_pc == ENTRY_PC
        assert seed.seed.root_reason == "task-entry"

    cm33_prof, _ = build_profile(_cm33_image())
    assert cm33_prof is not None
    cm33_top = 0x20002100
    cm33_entry = 0x10000000 + ENTRY_PC
    cm33_mem = _Memory()
    cm33_init = ARMV8M_MAINLINE_INTEGER.initial_registers or ()
    cm33_mem[cm33_top] = 0x20001000
    cm33_mem[cm33_top + 4] = 0xFFFFFFFD
    _write_basic_frame(
        cm33_mem,
        cm33_top + 8,
        core=cm33_init,
        pc=cm33_entry | 1,
        lr=EXIT_PC | 1,
        exc=None,
    )
    cm33_regs = {r: cm33_init[r - 4] for r in range(4, 12)}
    cm33_regs.update({3: 0xFFFFFFFD, 13: 0x20004000, 14: 0xFFFFFFB8})
    for stage_name, psp in (
        ("pendsv-saved-sp", 0x20001800),
        ("pendsv-restored-pending-psp", 0x20001800),
        ("pendsv-exception-return", cm33_top + 40),
    ):
        stage = classify_stage(
            cm33_prof, getattr(cm33_prof, stage_name.replace("-", "_"))
        )
        assert isinstance(stage, SchedulerStage)
        seed = build_stage_seed(
            cm33_prof,
            stage,
            read=cm33_mem.read,
            context=ARMV8M_MAINLINE_INTEGER,
            task_tcb=TASK_TCB,
            task_top=cm33_top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp,
            msp=0x20004000,
            registers={
                **cm33_regs,
                0: cm33_top if stage_name == "pendsv-saved-sp" else cm33_top + 40,
            },
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == cm33_entry,
        )
        assert not isinstance(seed, str), (stage_name, seed)
        assert seed.seed.source == "unstarted"
        assert seed.seed.pc == cm33_entry
        assert seed.seed.root_pc == cm33_entry
        assert seed.seed.root_reason == "task-entry"


_CACHED_PORT_ELFS = tuple(
    path
    for path in cached_elfs()
    if path.name == "freertos.elf"
    and path.relative_to(fixture_cache_root()).parts[:2]
    in {
        ("freertos", "microbit"),
        ("freertos", "mps2-an386"),
        ("freertos", "mps2-an505"),
    }
    and "mpu" not in str(path)
    and "smp" not in str(path)
)


@pytest.mark.skipif(not _CACHED_PORT_ELFS, reason="no cached CM0/CM4F/CM33 fixtures")
@pytest.mark.parametrize(
    "path", _CACHED_PORT_ELFS, ids=lambda p: "/".join(p.parts[-5:-2])
)
def test_cached_non_cm3_port_fixtures_prove_profiles(path):
    image = ElfImage.from_path(path)
    assert image is not None
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason


def test_arm_scheduler_switch_port_selection_fpu_scan_and_build_errors():
    """Cover _select_port, _stream_has_fpu_stacking, _decode_expected mask paths, and build_profile errors."""
    from dataclasses import replace

    from freertos.backtrace.arm_scheduler_switch import (
        _select_port,
        _stream_has_fpu_stacking,
    )

    # _stream_has_fpu_stacking edge paths: missing symbol, broken halfword, vldmia, 64+ nops.
    def _mk_scan_elf(sym_name: str, body: bytes, extra_syms: tuple = ()) -> ElfImage:
        return ElfImage(
            pointer_size=4,
            endian="little",
            machine=40,
            sections=(ElfSection(".text", 0x1000, body, SHF_EXECINSTR, 1),),
            symbols=(CodeSymbol(sym_name, 0x1000, len(body)), *extra_syms),
            anchors=(),
        )

    assert not _stream_has_fpu_stacking(
        _mk_scan_elf("Other", b"\x00\xbf"), "PendSV_Handler"
    )
    assert not _stream_has_fpu_stacking(
        _mk_scan_elf("PendSV_Handler", b"\x00\xbf\x80\xf3"), "PendSV_Handler"
    )
    assert _stream_has_fpu_stacking(
        _mk_scan_elf("PendSV_Handler", b"\x00\xbf\xb0\xec\x10\x8a"), "PendSV_Handler"
    )
    assert not _stream_has_fpu_stacking(
        _mk_scan_elf("PendSV_Handler", b"\x00\xbf" * 65), "PendSV_Handler"
    )

    # _select_port across CM0/CM33/CM3/CM4F variants and fallback symbols.
    # 1. vRestoreContextOfFirstTask alone with short PendSV (< 4 bytes) -> arm-cm0.
    short_cm0 = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, b"\x00\xbf" * 8, SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vRestoreContextOfFirstTask", 0x1000, 4),
            CodeSymbol("PendSV_Handler", 0x1004, 2),
        ),
        anchors=(),
    )
    assert _select_port(short_cm0) == "arm-cm0"
    assert (
        _select_port(_mk_scan_elf("vRestoreContextOfFirstTask", b"\x00\xbf"))
        == "arm-cm0"
    )
    # Size-0 symbol must not match _has_sized_symbol; size-1 symbol must match.
    zero_vsf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, b"\x00\xbf" * 4, SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vStartFirstTask", 0x1000, 0),
            CodeSymbol("PendSV_Handler", 0x1002, 4),
        ),
        anchors=(),
    )
    assert _select_port(zero_vsf) == "arm-cm3"
    one_rcf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, b"\x00\xbf" * 4, SHF_EXECINSTR, 1),),
        symbols=(
            CodeSymbol("vRestoreContextOfFirstTask", 0x1000, 1),
            CodeSymbol("PendSV_Handler", 0x1002, 2),
        ),
        anchors=(),
    )
    assert _select_port(one_rcf) == "arm-cm0"

    # 2. vRestoreContextOfFirstTask alone with mrs psplim at offset 4 and at offset 14 -> arm-cm33(-fpu).
    mrs_psplim = b"\xef\xf3\x0b\x82"  # mrs r2, psplim
    for off in (4, 14):
        body = bytearray(b"\x00\xbf" * 16)
        body[off : off + 4] = mrs_psplim
        cm33_only = ElfImage(
            pointer_size=4,
            endian="little",
            machine=40,
            sections=(ElfSection(".text", 0x1000, bytes(body), SHF_EXECINSTR, 1),),
            symbols=(
                CodeSymbol("vRestoreContextOfFirstTask", 0x1000, 2),
                CodeSymbol("PendSV_Handler", 0x1000, len(body)),
            ),
            anchors=(),
        )
        assert _select_port(cm33_only) == "arm-cm33"

    # 3. No vStartFirstTask/vRestoreContextOfFirstTask: SVC_Handler alone (no PendSV_Handler)
    #    with vldmia -> arm-cm4f, with ldmia -> arm-cm3, with broken halfword -> arm-cm3.
    assert (
        _select_port(_mk_scan_elf("SVC_Handler", b"\x00\xbf\xb0\xec\x10\x8a"))
        == "arm-cm4f"
    )
    assert (
        _select_port(_mk_scan_elf("SVC_Handler", b"\x00\xbf\x90\xe8\xf0\x0f"))
        == "arm-cm3"
    )
    assert (
        _select_port(_mk_scan_elf("PendSV_Handler", b"\x00\xbf\x80\xf3")) == "arm-cm3"
    )
    assert _select_port(_mk_scan_elf("PendSV_Handler", b"\x00\xbf" * 65)) == "arm-cm3"
    assert (
        _select_port(
            _mk_scan_elf(
                "PendSV_Handler", b"\x00\xbf", (CodeSymbol("SVC_Handler", 0x1002, 1),)
            )
        )
        == "arm-cm3"
    )

    # _decode_expected with basepri_mask_index on CM4F truncated PendSV.
    cm4f_base = _cm4f_image()
    cm4f_syms = tuple(
        CodeSymbol(s.name, s.start, 4) if s.name == "PendSV_Handler" else s
        for s in cm4f_base.symbols
    )
    assert build_profile(replace(cm4f_base, symbols=cm4f_syms)) == (
        None,
        "scheduler-profile-mismatch:PendSV_Handler:1:truncated",
    )
    # Truncated mid-32-bit instruction at mask_index-adjacent slot on CM4F.
    cm4f_syms_mid = tuple(
        CodeSymbol(s.name, s.start, 6) if s.name == "PendSV_Handler" else s
        for s in cm4f_base.symbols
    )
    p_mid, r_mid = build_profile(replace(cm4f_base, symbols=cm4f_syms_mid))
    assert p_mid is None and r_mid.startswith(
        "scheduler-profile-mismatch:PendSV_Handler:1:"
    )

    # build_profile negative symbol end, missing pxCurrentTCB, wrong literals, truncated start,
    # and trailing truncated halfword caught by _decode_stream.
    cm0_base = _cm0_image()
    neg_syms = tuple(
        CodeSymbol(s.name, -0x10, 4) if s.name == "PendSV_Handler" else s
        for s in cm0_base.symbols
    )
    assert build_profile(replace(cm0_base, symbols=neg_syms)) == (
        None,
        "scheduler-profile-symbol-unbounded",
    )
    assert build_profile(replace(cm0_base, anchors=())) == (
        None,
        "scheduler-profile-symbol-missing:pxCurrentTCB",
    )

    # Wrong PendSV TCB literal, wrong SVC TCB literal, truncated vStartFirstTask, wrong VTOR literal.
    bad_lit_data = bytearray(cm0_base.sections[0].data)
    bad_lit_data[0x2CF0:0x2CF4] = (0x20009999).to_bytes(4, "little")
    bad_lit_elf = replace(
        cm0_base,
        sections=(ElfSection(".text", 0, bytes(bad_lit_data), SHF_EXECINSTR, 1),),
    )
    assert build_profile(bad_lit_elf) == (
        None,
        "scheduler-profile-mismatch:PendSV_Handler:tcb-literal",
    )

    bad_svc_lit_elf = _cm4f_image()
    svc_lit_data = bytearray(bad_svc_lit_elf.sections[0].data)
    # CM4F SVC literal is at 0x2AE8+0x1C? Find all occurrences of 0x200001C0 in SVC range [0x2AE0..0x2B00].
    for off in range(0x2AE0, 0x2B00, 4):
        if int.from_bytes(svc_lit_data[off : off + 4], "little") == 0x200001C0:
            svc_lit_data[off : off + 4] = (0x20008888).to_bytes(4, "little")
    assert build_profile(
        replace(
            bad_svc_lit_elf,
            sections=(ElfSection(".text", 0, bytes(svc_lit_data), SHF_EXECINSTR, 1),),
        )
    ) == (None, "scheduler-profile-mismatch:SVC_Handler:tcb-literal")

    # Truncated prvPortStartFirstTask in CM4F.
    short_start_syms = tuple(
        CodeSymbol(s.name, s.start, 2) if s.name == "prvPortStartFirstTask" else s
        for s in bad_svc_lit_elf.symbols
    )
    p_st, r_st = build_profile(replace(bad_svc_lit_elf, symbols=short_start_syms))
    assert p_st is None and r_st.startswith(
        "scheduler-profile-mismatch:prvPortStartFirstTask:"
    )

    # Check exact stage offsets for CM33-FPU vs CM33 and CM4F VTOR literal check.
    cm33_fpu_prof, cm33_fpu_reason = build_profile(_cm33_fpu_image())
    assert cm33_fpu_reason == "ok" and cm33_fpu_prof is not None
    assert cm33_fpu_prof.pendsv_restored_pending_psp - cm33_fpu_prof.pendsv_start == 82
    assert cm33_fpu_prof.svc_psp_written - cm33_fpu_prof.svc_start == 30
    assert cm33_fpu_prof.start_first_svc - cm33_fpu_prof.start_first_start == 22

    cm4f_vtor_data = bytearray(bad_svc_lit_elf.sections[0].data)
    # CM4F prvPortStartFirstTask is at 0x2AFC (0x28 bytes), VTOR literal 0xE000ED08 is at 0x2B20.
    cm4f_vtor_data[0x2B20:0x2B24] = (0xE000ED00).to_bytes(4, "little")
    assert build_profile(
        replace(
            bad_svc_lit_elf,
            sections=(ElfSection(".text", 0, bytes(cm4f_vtor_data), SHF_EXECINSTR, 1),),
        )
    ) == (None, "scheduler-profile-mismatch:prvPortStartFirstTask:vtor")

    # Wrong VTOR literal in CM33 vStartFirstTask (at text_base + 0x2C60).
    cm33_base = _cm33_image()
    cm33_data = bytearray(cm33_base.sections[0].data)
    cm33_data[0x2C60:0x2C64] = (0xE000ED00).to_bytes(4, "little")
    assert build_profile(
        replace(
            cm33_base,
            sections=(
                ElfSection(".text", 0x10000000, bytes(cm33_data), SHF_EXECINSTR, 1),
            ),
        )
    ) == (None, "scheduler-profile-mismatch:vStartFirstTask:vtor")

    # Trailing truncated halfword after valid CM0 vStartFirstTask body triggers _decode_stream failure.
    trail_data = bytearray(cm0_base.sections[0].data)
    start_sym = next(s for s in cm0_base.symbols if s.name == "vStartFirstTask")
    trail_data[start_sym.end : start_sym.end + 2] = b"\x80\xf3"
    trail_syms = tuple(
        CodeSymbol("vStartFirstTask", s.start, s.size + 2)
        if s.name == "vStartFirstTask"
        else s
        for s in cm0_base.symbols
    )
    p_tr, r_tr = build_profile(
        replace(
            cm0_base,
            sections=(ElfSection(".text", 0, bytes(trail_data), SHF_EXECINSTR, 1),),
            symbols=trail_syms,
        )
    )
    assert (
        p_tr is None
        and r_tr
        == "scheduler-profile-mismatch:vStartFirstTask:instruction-outside-function"
    )


def test_arm_scheduler_seed_edge_guards_and_port_branches():
    from dataclasses import replace

    from core.stack_frame_parser import SavedStackContext
    from freertos.backtrace.scheduler_seed import (
        EXC_RETURN_THREAD_PROCESS,
        XPSR_ALIGN_BIT,
        XPSR_T_BIT,
        _frame_restored_sp,
        _saved_seed,
    )
    from freertos.backtrace.unwind import ARMV7M_INTEGER

    cm3_mem = _Memory()
    cm3_top = 0x20002000
    cm3_init = ARMV6M_INTEGER.initial_registers or ()
    _write_basic_frame(
        cm3_mem,
        cm3_top,
        core=cm3_init,
        pc=ENTRY_PC | 1,
        lr=EXIT_PC | 1,
        exc=None,
    )

    assert _frame_restored_sp(
        top=cm3_top,
        context=replace(ARMV7M_INTEGER, status_offset=None),
        frame_xpsr=XPSR_T_BIT,
        stkalign=True,
        hardware_frame=True,
        low=TASK_LOW,
        high=TASK_HIGH,
    ) == (None, "scheduler-frame-layout-unproven")
    assert _frame_restored_sp(
        top=cm3_top,
        context=replace(ARMV7M_INTEGER, sp_offset=ARMV7M_INTEGER.sp_offset + 4),
        frame_xpsr=XPSR_T_BIT,
        stkalign=True,
        hardware_frame=True,
        low=TASK_LOW,
        high=TASK_HIGH,
    ) == (None, "scheduler-frame-layout-unproven")
    assert _frame_restored_sp(
        top=cm3_top,
        context=ARMV7M_INTEGER,
        frame_xpsr=XPSR_T_BIT,
        stkalign=True,
        hardware_frame=True,
        low=cm3_top + (ARMV7M_INTEGER.status_offset or 0),
        high=TASK_HIGH,
    ) == (None, "scheduler-frame-outside-task-stack")
    assert _frame_restored_sp(
        top=cm3_top + 2,
        context=ARMV7M_INTEGER,
        frame_xpsr=XPSR_T_BIT,
        stkalign=False,
        hardware_frame=True,
        low=TASK_LOW,
        high=TASK_HIGH,
    ) == (None, "exception-frame-alignment-invalid")
    assert _frame_restored_sp(
        top=cm3_top,
        context=ARMV7M_INTEGER,
        frame_xpsr=XPSR_T_BIT | XPSR_ALIGN_BIT,
        stkalign=True,
        hardware_frame=True,
        low=TASK_LOW,
        high=cm3_top + ARMV7M_INTEGER.sp_offset,
    ) == (None, "scheduler-frame-outside-task-stack")

    assert _saved_seed(
        context=replace(ARMV7M_INTEGER, status_offset=None),
        top=cm3_top,
        read=cm3_mem.read,
        low=TASK_LOW,
        high=TASK_HIGH,
        exit_pc=EXIT_PC,
        first_start=False,
        is_entry=None,
        stkalign=True,
    ) == (None, "scheduler-frame-layout-unproven")
    sp_slot_mem = _Memory(cm3_mem)
    sp_slot_mem[cm3_top - 4] = cm3_top + 0x100
    assert _saved_seed(
        context=replace(
            ARMV7M_INTEGER,
            context_span=(-4, ARMV7M_INTEGER.context_span[1]),
            sp_slot_offset=-4,
        ),
        top=cm3_top,
        read=sp_slot_mem.read,
        low=TASK_LOW,
        high=TASK_HIGH,
        exit_pc=EXIT_PC,
        first_start=False,
        is_entry=None,
        stkalign=True,
    ) == (None, "scheduler-frame-layout-unproven")
    started_mem = _Memory(cm3_mem)
    started_mem[cm3_top] = 0x12345678
    assert _saved_seed(
        context=ARMV7M_INTEGER,
        top=cm3_top,
        read=started_mem.read,
        low=TASK_LOW,
        high=TASK_HIGH,
        exit_pc=EXIT_PC,
        first_start=True,
        is_entry=lambda pc: pc == ENTRY_PC,
        stkalign=True,
    ) == (None, "scheduler-first-start-context-unproven")

    cm0_prof, _ = build_profile(_cm0_image())
    cm4f_prof, _ = build_profile(_cm4f_image())
    cm33_prof, _ = build_profile(_cm33_image())
    assert cm0_prof is not None and cm4f_prof is not None and cm33_prof is not None
    cm33_entry = 0x10000000 + ENTRY_PC

    cm0_top = 0x20002004
    cm0_sw = 36
    cm0_psp = cm0_top + cm0_sw
    cm0_mem = _Memory()
    cm0_init = ARMV6M_INTEGER.initial_registers or ()
    _write_basic_frame(
        cm0_mem,
        cm0_top,
        core=cm0_init,
        pc=ENTRY_PC | 1,
        lr=EXIT_PC | 1,
        exc=0xFFFFFFFD,
    )
    cm0_core = {r: cm0_init[r - 4] for r in range(4, 12)}
    base_regs = {
        **cm0_core,
        0: cm0_top,
        1: TASK_TCB,
        3: EXC_RETURN_THREAD_PROCESS,
        13: 0x20004000,
        14: EXC_RETURN_THREAD_PROCESS,
    }

    def _call(
        prof,
        stage,
        *,
        mem=cm0_mem,
        ctx=ARMV6M_INTEGER,
        fpu_ctx=None,
        top=cm0_top,
        low=TASK_LOW,
        high=TASK_HIGH,
        psp=cm0_psp,
        regs=base_regs,
        xpsr=XPSR_T_BIT | 14,
        is_entry=lambda pc: pc == ENTRY_PC,
        exit_pc: int | None = EXIT_PC,
    ):
        return build_stage_seed(
            prof,
            stage,
            read=mem.read,
            context=ctx,
            task_tcb=TASK_TCB,
            task_top=top,
            task_low=low,
            task_high=high,
            psp=psp,
            msp=0x20004000,
            registers=regs,
            xpsr=xpsr,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=exit_pc,
            is_entry=is_entry,
            fpu_context=fpu_ctx,
        )

    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "start-first-svc", "new", "first-start-saved", cm0_prof.start_first_svc
            ),
            xpsr=XPSR_T_BIT,
        )
        == "scheduler-first-start-pending"
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage("switch-entry", "old", "saved-tcb", cm0_prof.switch_start),
            xpsr=XPSR_T_BIT,
        )
        == "scheduler-handler-mode-unproven"
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage("svc-entry", "new", "first-start-saved", cm0_prof.svc_start),
            xpsr=XPSR_T_BIT,
        )
        == "scheduler-handler-mode-unproven"
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage("other", "old", "saved-tcb", 0x9000),
        )
        == "scheduler-stage-ambiguous"
    )

    # Bad lr at pendsv-entry hits non-EXC_RETURN and handler-mode branches of _require_exception_return.
    entry_stage = SchedulerStage(
        "pendsv-entry", "old", "live-frame", cm0_prof.pendsv_start
    )
    assert (
        _call(cm0_prof, entry_stage, regs={**base_regs, 14: 0x1234})
        == "exception-return-illegal"
    )
    assert (
        _call(cm0_prof, entry_stage, regs={**base_regs, 14: 0xFFFFFFF1})
        == "scheduler-handler-mode-unproven"
    )

    # Non-EXC_RETURN live LR in live-frame via switch range stage triggers live_extended is None.
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "switch-post", "old", "live-frame", cm0_prof.switch_start + 4
            ),
            regs={**base_regs, 14: 0x1234},
        )
        == "scheduler-fpu-context-unproven"
    )

    # arm-cm0 unreadable task_top during pendsv-restored-pending-psp hits _check_pendsv_exc_return read error.
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-restored-pending-psp",
                "new",
                "restore-buffer",
                cm0_prof.pendsv_restored_pending_psp,
            ),
            mem=_Memory(),
            regs={**base_regs, 0: cm0_top + cm0_sw},
        )
        == "scheduler-context-unreadable"
    )

    # _check_svc_exc_return on cm0/cm33 svc-entry returns None and on cm4f svc-psp-written validates process stack.
    svc_mem = _Memory()
    _write_basic_frame(
        svc_mem, cm0_top, core=cm0_init, pc=ENTRY_PC | 1, lr=EXIT_PC | 1, exc=None
    )
    cm0_unstarted_ctx = replace(ARMV6M_INTEGER, registers=ARMV6M_INTEGER.registers)
    assert not isinstance(
        _call(
            cm0_prof,
            SchedulerStage("svc-entry", "new", "first-start-saved", cm0_prof.svc_start),
            mem=svc_mem,
            ctx=SavedStackContext(
                profile_id=ARMV6M_INTEGER.profile_id,
                validation="live",
                pointer_size=4,
                registers=tuple((r, (r - 4) * 4) for r in range(4, 12)),
                pc_offset=56,
                lr_offset=52,
                status_offset=60,
                sp_offset=64,
                context_span=(0, 64),
                fill_word=ARMV6M_INTEGER.fill_word,
                initial_registers=ARMV6M_INTEGER.initial_registers,
            ),
            xpsr=XPSR_T_BIT | 11,
        ),
        str,
    )
    assert (
        _call(
            cm4f_prof,
            SchedulerStage(
                "svc-psp-written", "new", "first-start-live", cm4f_prof.svc_psp_written
            ),
            xpsr=XPSR_T_BIT | 11,
            regs={**base_regs, 14: 0xFFFFFFF9},
        )
        == "scheduler-stack-selection-unproven"
    )
    assert (
        _call(
            cm4f_prof,
            SchedulerStage(
                "svc-exception-return",
                "new",
                "first-start-live",
                cm4f_prof.svc_exception_return,
            ),
            xpsr=XPSR_T_BIT | 11,
            regs={**base_regs, 14: 0xFFFFFFF9},
        )
        == "scheduler-stack-selection-unproven"
    )

    # CM4F/CM33 FPU saved-tcb with missing EXC_RETURN slot refuses via evidenced str check.
    bad_exc_mem = _Memory(cm0_mem)
    bad_exc_mem[cm0_top] = 0x12345678
    assert (
        _call(
            cm4f_prof,
            SchedulerStage(
                "pendsv-select", "new", "saved-tcb", cm4f_prof.pendsv_select
            ),
            mem=bad_exc_mem,
            ctx=ARMV7M_CM4F_FPU,
            regs={**base_regs, 1: TASK_TCB},
        )
        == "scheduler-fpu-context-unproven"
    )

    # effective.status_offset is None hits scheduler-frame-layout-unproven.
    assert (
        _call(
            cm0_prof,
            entry_stage,
            ctx=SavedStackContext(
                profile_id="no-status",
                validation="live",
                pointer_size=4,
                registers=ARMV6M_INTEGER.registers,
                pc_offset=60,
                lr_offset=56,
                status_offset=None,
                sp_offset=68,
                context_span=(0, 68),
            ),
        )
        == "scheduler-frame-layout-unproven"
    )

    # live-frame: psp out of stack, context_span out of stack, and stacked pc | 1 -> refusal.
    assert (
        _call(cm0_prof, entry_stage, psp=TASK_HIGH - 8)
        == "scheduler-psp-outside-task-stack"
    )
    assert (
        _call(cm0_prof, entry_stage, low=cm0_top + 4)
        == "scheduler-frame-outside-task-stack"
    )
    odd_pc_mem = _Memory(cm0_mem)
    odd_pc_mem[cm0_top + 60] = ENTRY_PC | 1
    assert _call(cm0_prof, entry_stage, mem=odd_pc_mem) == "scheduler-frame-pc-invalid"

    # first-start-buffer on CM0 reads r4..r11, pc, lr, xpsr from memory and rejects bad words/xpsr/pc/core.
    fs_ctx = SavedStackContext(
        profile_id=ARMV6M_INTEGER.profile_id,
        validation="live",
        pointer_size=4,
        registers=tuple((r, (r - 4) * 4) for r in range(4, 12)),
        pc_offset=56,
        lr_offset=52,
        status_offset=60,
        sp_offset=64,
        context_span=(0, 64),
        fill_word=ARMV6M_INTEGER.fill_word,
        initial_registers=ARMV6M_INTEGER.initial_registers,
    )
    fs_buf_stage = SchedulerStage(
        "svc-restored-pending-psp",
        "new",
        "first-start-buffer",
        cm0_prof.svc_restored_pending_psp,
    )
    _write_basic_frame(
        svc_mem, cm0_top, core=cm0_init, pc=ENTRY_PC | 1, lr=EXIT_PC | 1, exc=None
    )
    svc_regs = {**base_regs, 0: cm0_top + 32, 2: EXC_RETURN_THREAD_PROCESS}
    for miss_off, expected in (
        (0, "scheduler-context-unreadable"),
        (56, "scheduler-context-unreadable"),
        (52, "scheduler-context-unreadable"),
        (60, "scheduler-context-unreadable"),
    ):
        short_mem = _Memory(svc_mem)
        del short_mem[cm0_top + miss_off]
        assert (
            _call(
                cm0_prof,
                fs_buf_stage,
                mem=short_mem,
                ctx=fs_ctx,
                regs=svc_regs,
                xpsr=XPSR_T_BIT | 11,
            )
            == expected
        )
    for patch_off, bad_val, expected in (
        (60, 0, "scheduler-frame-not-thumb"),
        (60, XPSR_T_BIT | 5, "scheduler-frame-ipsr-invalid"),
        (56, 0, "scheduler-frame-pc-invalid"),
        (0, 0x1234, "scheduler-first-start-context-unproven"),
    ):
        bad_mem = _Memory(svc_mem)
        bad_mem[cm0_top + patch_off] = bad_val
        assert (
            _call(
                cm0_prof,
                fs_buf_stage,
                mem=bad_mem,
                ctx=fs_ctx,
                regs=svc_regs,
                xpsr=XPSR_T_BIT | 11,
            )
            == expected
        )
    assert (
        _call(
            cm0_prof,
            fs_buf_stage,
            mem=svc_mem,
            ctx=fs_ctx,
            regs={**svc_regs, 0: cm0_top},
            xpsr=XPSR_T_BIT | 11,
        )
        == "scheduler-restore-window-inconsistent"
    )
    bad_buf_mem = _Memory(svc_mem)
    bad_buf_mem[cm0_top + 4] = 0x1234
    assert (
        _call(
            cm33_prof,
            SchedulerStage(
                "svc-restored-pending-psp",
                "new",
                "first-start-buffer",
                cm33_prof.svc_restored_pending_psp,
            ),
            mem=bad_buf_mem,
            ctx=replace(fs_ctx, registers=((4, 0),)),
            regs={**svc_regs, 0: cm0_top + 32},
            xpsr=XPSR_T_BIT | 11,
        )
        == "scheduler-first-start-context-unproven"
    )
    # first-start-buffer passes saved_core_matches when match_regs=() (CM0/CM33) and triggers _looks_unstarted via wrong lr.
    wrong_lr_mem = _Memory(svc_mem)
    wrong_lr_mem[cm0_top + 52] = ENTRY_PC | 1
    assert (
        _call(
            cm0_prof,
            fs_buf_stage,
            mem=wrong_lr_mem,
            ctx=fs_ctx,
            regs=svc_regs,
            xpsr=XPSR_T_BIT | 11,
        )
        == "scheduler-first-start-context-unproven"
    )

    # saved-buffer checks r0 == psp - sw_size and saved_core_matches.
    save_stage = SchedulerStage(
        "pendsv-save-pending", "old", "saved-buffer", cm0_prof.pendsv_save_pending
    )
    assert (
        _call(cm0_prof, save_stage, regs={**base_regs, 0: cm0_top - 4})
        == "scheduler-saved-sp-inconsistent"
    )
    corrupt_mem = _Memory(cm0_mem)
    corrupt_mem[cm0_top + 20] = 0x99999999
    assert (
        _call(cm0_prof, save_stage, mem=corrupt_mem)
        == "scheduler-saved-buffer-inconsistent"
    )

    # CM4F first-start-buffer checks saved_core_matches against _CORE_REGS.
    cm4f_mem = _Memory()
    for idx, val in enumerate(cm0_init):
        cm4f_mem[cm0_top + idx * 4] = val
    cm4f_mem[cm0_top + 32] = EXC_RETURN_THREAD_PROCESS
    _write_basic_frame(
        cm4f_mem, cm0_top + 36, core=(), pc=cm33_entry | 1, lr=EXIT_PC | 1, exc=None
    )
    bad_cm4f_buf_mem = _Memory(cm4f_mem)
    bad_cm4f_buf_mem[cm0_top + 4] = 0x1234
    cm4f_fs_regs = {
        **cm0_core,
        0: cm0_top + 36,
        13: 0x20004000,
        14: EXC_RETURN_THREAD_PROCESS,
    }
    assert (
        _call(
            cm4f_prof,
            SchedulerStage(
                "svc-restored-pending-psp",
                "new",
                "first-start-buffer",
                cm4f_prof.svc_restored_pending_psp,
            ),
            mem=bad_cm4f_buf_mem,
            ctx=ARMV7M_CM4F_BASIC,
            regs=cm4f_fs_regs,
            xpsr=XPSR_T_BIT | 11,
        )
        == "scheduler-saved-buffer-inconsistent"
    )

    # saved-tcb checks task_top <= 0, pendsv-select r1 != task_tcb, and pendsv-saved-sp r0 != task_top.
    assert (
        _call(
            cm0_prof,
            SchedulerStage("pendsv-select", "new", "saved-tcb", cm0_prof.pendsv_select),
            top=0,
        )
        == "scheduler-saved-context-unavailable"
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage("pendsv-select", "new", "saved-tcb", cm0_prof.pendsv_select),
            regs={**base_regs, 1: 0},
        )
        == "scheduler-new-tcb-inconsistent"
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-saved-sp", "new", "saved-tcb", cm0_prof.pendsv_saved_sp
            ),
            regs={**base_regs, 0: 0},
        )
        == "scheduler-new-tcb-inconsistent"
    )

    # restore-buffer checks saved_core_matches and live-frame-new checks psp / core / exc_reg.
    rest_stage = SchedulerStage(
        "pendsv-restored-pending-psp",
        "new",
        "restore-buffer",
        cm0_prof.pendsv_restored_pending_psp,
    )
    assert (
        _call(
            cm0_prof,
            rest_stage,
            mem=corrupt_mem,
            regs={**base_regs, 0: cm0_top + cm0_sw},
        )
        == "scheduler-restore-window-inconsistent"
    )
    live_new_stage = SchedulerStage(
        "pendsv-exception-return",
        "new",
        "live-frame-new",
        cm0_prof.pendsv_exception_return,
    )
    assert (
        _call(cm0_prof, live_new_stage, psp=cm0_psp + 4) == "scheduler-psp-inconsistent"
    )
    assert (
        _call(cm0_prof, live_new_stage, mem=corrupt_mem)
        == "scheduler-restore-window-inconsistent"
    )

    # first-start-live checks psp, exc_reg on svc-exception-return, and context-unproven.
    cm4f_svc_live = SchedulerStage(
        "svc-exception-return",
        "new",
        "first-start-live",
        cm4f_prof.svc_exception_return,
    )
    cm4f_regs = {**cm0_core, 13: 0x20004000, 14: EXC_RETURN_THREAD_PROCESS}
    assert (
        _call(
            cm4f_prof,
            cm4f_svc_live,
            mem=cm4f_mem,
            ctx=ARMV7M_CM4F_BASIC,
            regs=cm4f_regs,
            psp=cm0_top + 40,
            xpsr=XPSR_T_BIT | 11,
            is_entry=lambda pc: pc == cm33_entry,
        )
        == "scheduler-psp-inconsistent"
    )
    assert (
        _call(
            cm4f_prof,
            cm4f_svc_live,
            mem=cm4f_mem,
            ctx=ARMV7M_CM4F_BASIC,
            regs={**cm4f_regs, 14: 0xFFFFFFED},
            psp=cm0_top + 36,
            xpsr=XPSR_T_BIT | 11,
            is_entry=lambda pc: pc == cm33_entry,
        )
        == "scheduler-exception-return-unproven"
    )
    assert (
        _call(
            cm4f_prof,
            cm4f_svc_live,
            mem=cm4f_mem,
            ctx=ARMV7M_CM4F_BASIC,
            regs=cm4f_regs,
            psp=cm0_top + 36,
            xpsr=XPSR_T_BIT | 11,
            is_entry=lambda pc: pc == cm33_entry,
            exit_pc=None,
        )
        == "scheduler-first-start-context-unproven"
    )

    # Fallback pendsv unknown stage hits end of _check_pendsv_exc_return and scheduler-stage-ambiguous.
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-other", "old", "unknown-seed", cm0_prof.pendsv_start + 4
            ),
        )
        == "scheduler-stage-ambiguous"
    )
    assert cm0_unstarted_ctx is not None

    # Exact SchedulerSeed fields, bounds enforcement with populated outside-stack memory,
    # odd-halfword (| 2) addresses, default .get() missing keys, and port-specific checks.
    class _FilledMem(_Memory):
        def __init__(self, fill_base: _Memory, *, word: int = 0x11111111) -> None:
            super().__init__(fill_base)
            self.fill_word = word

        def read(self, address: int, size: int) -> bytes | None:
            out = bytearray()
            for offset in range(0, size, 4):
                w = self.get(address + offset, self.fill_word)
                out.extend(w.to_bytes(4, "little"))
            return bytes(out)

    cm33_fpu_prof, _ = build_profile(_cm33_fpu_image())
    assert cm33_fpu_prof is not None
    # arm-cm33-fpu across pendsv-exception-return (reg 3), first-start-buffer, first-start-live (reg 2)
    fpu_mem = _Memory()
    cm33_fpu_init: tuple[int, ...] = tuple(ARMV8M_MAINLINE_FPU.initial_registers or ())
    fpu_mem[cm0_top] = 0x20001000
    fpu_mem[cm0_top + 4] = EXC_RETURN_THREAD_PROCESS
    for i, val in enumerate(cm33_fpu_init):
        fpu_mem[cm0_top + 8 + i * 4] = val
    for off in range(40, 104, 4):
        fpu_mem[cm0_top + off] = 0
    _write_basic_frame(
        fpu_mem, cm0_top + 104, core=(), pc=0x0802 | 1, lr=0x0502 | 1, exc=None
    )
    for off in range(136, 208, 4):
        fpu_mem[cm0_top + off] = 0

    fpu_ext_top = 0x20002000
    ext_mem = _Memory()
    ext_mem[fpu_ext_top] = 0x20001000
    ext_mem[fpu_ext_top + 4] = 0xFFFFFFED
    for i, val in enumerate(cm33_fpu_init):
        ext_mem[fpu_ext_top + 8 + i * 4] = val
    for off in range(40, 104, 4):
        ext_mem[fpu_ext_top + off] = 0
    _write_basic_frame(
        ext_mem, fpu_ext_top + 104, core=(), pc=0x0802, lr=0x0502 | 1, exc=None
    )
    for off in range(136, 208, 4):
        ext_mem[fpu_ext_top + off] = 0
    ext_mem[fpu_ext_top + 128] = 0x0802
    ext_mem[fpu_ext_top + 124] = 0x0902 | 1
    filled_ext_mem = _FilledMem(ext_mem)
    assert (
        build_stage_seed(
            cm33_fpu_prof,
            SchedulerStage(
                "pendsv-exception-return",
                "new",
                "live-frame-new",
                cm33_fpu_prof.pendsv_exception_return,
            ),
            read=filled_ext_mem.read,
            context=ARMV8M_MAINLINE_FPU,
            task_tcb=TASK_TCB,
            task_top=fpu_ext_top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=fpu_ext_top + 104,
            msp=0x20004000,
            registers={
                **{r: cm33_fpu_init[r - 4] for r in range(4, 12)},
                3: 0xFFFFFFED,
                13: 0x20004000,
                14: 0xFFFFFFB8,
            },
            xpsr=XPSR_T_BIT | 14,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=0x0502,
            is_entry=lambda pc: pc == 0x0802,
        )
        is not None
    )
    # Omit reg 3 from registers on cm33-fpu pendsv-exception-return -> .get(3, 0) fails cleanly (not KeyError/TypeError).
    assert (
        build_stage_seed(
            cm33_fpu_prof,
            SchedulerStage(
                "pendsv-exception-return",
                "new",
                "live-frame-new",
                cm33_fpu_prof.pendsv_exception_return,
            ),
            read=filled_ext_mem.read,
            context=ARMV8M_MAINLINE_FPU,
            task_tcb=TASK_TCB,
            task_top=fpu_ext_top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=fpu_ext_top + 104,
            msp=0x20004000,
            registers={
                **{r: cm33_fpu_init[r - 4] for r in range(4, 12)},
                13: 0x20004000,
                14: 0xFFFFFFB8,
            },
            xpsr=XPSR_T_BIT | 14,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=0x0502,
            is_entry=lambda pc: pc == 0x0802,
        )
        == "exception-return-illegal"
    )
    # Missing slot 4 (EXC_RETURN) fails _saved_slot_extended when outside [low, high].
    assert (
        build_stage_seed(
            cm33_fpu_prof,
            SchedulerStage(
                "pendsv-exception-return",
                "new",
                "live-frame-new",
                cm33_fpu_prof.pendsv_exception_return,
            ),
            read=filled_ext_mem.read,
            context=ARMV8M_MAINLINE_FPU,
            task_tcb=TASK_TCB,
            task_top=fpu_ext_top,
            task_low=fpu_ext_top + 8,
            task_high=TASK_HIGH,
            psp=fpu_ext_top + 104,
            msp=0x20004000,
            registers={
                **{r: cm33_fpu_init[r - 4] for r in range(4, 12)},
                3: 0xFFFFFFED,
                13: 0x20004000,
                14: 0xFFFFFFB8,
            },
            xpsr=XPSR_T_BIT | 14,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=0x0502,
            is_entry=lambda pc: pc == 0x0802,
        )
        == "scheduler-fpu-context-unproven"
    )

    # First-start cm33-fpu validates reg 2 (not reg 3) and uses empty live_core / match_regs=().
    cm33_fs_ctx = SavedStackContext(
        profile_id=ARMV8M_MAINLINE_INTEGER.profile_id,
        validation="live",
        pointer_size=4,
        registers=tuple((r, 8 + (r - 4) * 4) for r in range(4, 12)),
        pc_offset=64,
        lr_offset=60,
        status_offset=68,
        sp_offset=72,
        context_span=(0, 72),
        fill_word=ARMV8M_MAINLINE_INTEGER.fill_word,
        initial_registers=ARMV8M_MAINLINE_INTEGER.initial_registers,
    )
    cm33_fs_mem = _Memory()
    cm33_fs_mem[cm0_top] = 0x20001000
    cm33_fs_mem[cm0_top + 4] = EXC_RETURN_THREAD_PROCESS
    for i, val in enumerate(cm33_fpu_init):
        cm33_fs_mem[cm0_top + 8 + i * 4] = val
    _write_basic_frame(
        cm33_fs_mem, cm0_top + 40, core=(), pc=0x0802 | 1, lr=0x0502 | 1, exc=None
    )
    filled_cm33_fs = _FilledMem(cm33_fs_mem)
    garbage_live = {
        **{r: 0xDEAD0000 + r for r in range(4, 12)},
        0: cm0_top + 40,
        2: EXC_RETURN_THREAD_PROCESS,
        13: 0x20004000,
        14: 0xFFFFFFB8,
    }
    cm33_fs_seed = build_stage_seed(
        cm33_fpu_prof,
        SchedulerStage(
            "svc-psp-written", "new", "first-start-live", cm33_fpu_prof.svc_psp_written
        ),
        read=filled_cm33_fs.read,
        context=cm33_fs_ctx,
        task_tcb=TASK_TCB,
        task_top=cm0_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=cm0_top + 40,
        msp=0x20004000,
        registers=garbage_live,
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert not isinstance(cm33_fs_seed, str), cm33_fs_seed
    assert cm33_fs_seed.stage == "svc-psp-written"
    assert cm33_fs_seed.owner == "new"
    assert (
        f"profile={cm33_fpu_prof.profile_id}@{cm33_fpu_prof.fingerprint}"
        in cm33_fs_seed.evidence
    )
    assert cm33_fs_seed.seed.sp == cm0_top + 72
    assert cm33_fs_seed.seed.root_pc == 0x0802
    assert cm33_fs_seed.seed.root_reason == "task-entry"
    assert cm33_fs_seed.seed.regs[4] == cm33_fpu_init[0]
    # Omitting reg 2 on cm33-fpu svc-exception-return returns exception-return-illegal (not reg 3!).
    assert (
        build_stage_seed(
            cm33_fpu_prof,
            SchedulerStage(
                "svc-exception-return",
                "new",
                "first-start-live",
                cm33_fpu_prof.svc_exception_return,
            ),
            read=filled_cm33_fs.read,
            context=cm33_fs_ctx,
            task_tcb=TASK_TCB,
            task_top=cm0_top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=cm0_top + 40,
            msp=0x20004000,
            registers={
                **{r: 0xDEAD0000 + r for r in range(4, 12)},
                3: EXC_RETURN_THREAD_PROCESS,
                13: 0x20004000,
                14: 0xFFFFFFB8,
            },
            xpsr=XPSR_T_BIT | 11,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=0x0502,
            is_entry=lambda pc: pc == 0x0802,
        )
        == "exception-return-illegal"
    )
    # first-start-buffer on cm33-fpu with garbage live regs reads from memory and asserts SchedulerSeed fields.
    cm33_fb_seed = build_stage_seed(
        cm33_fpu_prof,
        SchedulerStage(
            "svc-restored-pending-psp",
            "new",
            "first-start-buffer",
            cm33_fpu_prof.svc_restored_pending_psp,
        ),
        read=filled_cm33_fs.read,
        context=cm33_fs_ctx,
        task_tcb=TASK_TCB,
        task_top=cm0_top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=cm0_top + 40,
        msp=0x20004000,
        registers=garbage_live,
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert (
        not isinstance(cm33_fb_seed, str)
        and cm33_fb_seed.stage == "svc-restored-pending-psp"
    )
    assert cm33_fb_seed.owner == "new" and cm33_fb_seed.seed.root_reason == "task-entry"
    assert (
        cm33_fb_seed.seed.sp == cm0_top + 72
        and cm33_fb_seed.seed.regs[4] == cm33_fpu_init[0]
    )
    assert f"psp={cm0_top + 40:#x}" in cm33_fb_seed.evidence

    # arm-cm0 restore-buffer ignores live r4..r7 mismatches and asserts r8..r11 exact match;
    # arm-cm0 pendsv-exception-return checks ALL _CORE_REGS r4..r11!
    cm0_run_top = 0x20002004
    cm0_run_mem = _Memory()
    _write_basic_frame(
        cm0_run_mem,
        cm0_run_top,
        core=tuple(range(100, 108)),
        pc=0x0802,
        lr=0x0502 | 1,
        exc=EXC_RETURN_THREAD_PROCESS,
    )
    filled_cm0_run = _FilledMem(cm0_run_mem)
    cm0_partial_live = {
        4: 0xDEAD4,
        5: 0xDEAD5,
        6: 0xDEAD6,
        7: 0xDEAD7,
        8: 104,
        9: 105,
        10: 106,
        11: 107,
        0: cm0_run_top + 36,
        3: EXC_RETURN_THREAD_PROCESS,
        13: 0x20004000,
        14: 0xFFFFFFF9,
    }
    cm0_psp_written = cm0_prof.pendsv_psp_written
    assert cm0_psp_written is not None
    cm0_rb_seed = _call(
        cm0_prof,
        SchedulerStage("pendsv-psp-written", "new", "restore-buffer", cm0_psp_written),
        mem=filled_cm0_run,
        regs=cm0_partial_live,
        top=cm0_run_top,
        psp=cm0_run_top + 36,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert (
        not isinstance(cm0_rb_seed, str)
        and cm0_rb_seed.seed.regs[4] == 100
        and cm0_rb_seed.seed.regs[8] == 104
    )
    assert (
        cm0_rb_seed.seed.regs[13] == cm0_run_top + 68
        and cm0_rb_seed.seed.regs[15] == 0x0802
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-exception-return",
                "new",
                "live-frame-new",
                cm0_prof.pendsv_exception_return,
            ),
            mem=filled_cm0_run,
            regs=cm0_partial_live,
            top=cm0_run_top,
            psp=cm0_run_top + 36,
            exit_pc=0x0502,
            is_entry=lambda pc: pc == 0x0802,
        )
        == "scheduler-restore-window-inconsistent"
    )
    # Missing CM0 slot on restore-buffer with populated memory outside [low, high] catches stack_low=None/stack_high=None!
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-restored-pending-psp",
                "new",
                "restore-buffer",
                cm0_prof.pendsv_restored_pending_psp,
            ),
            mem=filled_cm0_run,
            regs=cm0_partial_live,
            top=cm0_run_top,
            low=cm0_run_top + 4,
            high=TASK_HIGH,
            psp=cm0_run_top + 36,
        )
        == "scheduler-context-unreadable"
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-psp-written", "new", "restore-buffer", cm0_psp_written
            ),
            mem=filled_cm0_run,
            regs=cm0_partial_live,
            top=cm0_run_top,
            low=TASK_LOW,
            high=cm0_run_top + 64,
            psp=cm0_run_top + 36,
        )
        == "scheduler-frame-outside-task-stack"
    )

    # All pendsv stage names, svc stage names (cm4f), switch-entry lr | 1 check, and _saved_seed bounds with filled memory.
    for st_name, pc_val in (
        ("pendsv-save-pending", cm4f_prof.pendsv_save_pending),
        ("pendsv-save-written", cm4f_prof.pendsv_save_written),
        ("pendsv-writeback", cm4f_prof.pendsv_writeback),
        ("pendsv-switch-call", cm4f_prof.pendsv_switch_call),
    ):
        assert pc_val is not None
        assert (
            _call(
                cm4f_prof,
                SchedulerStage(st_name, "old", "live-frame", pc_val),
                mem=cm4f_mem,
                ctx=ARMV7M_CM4F_BASIC,
                regs={**cm4f_regs, 14: 0x1234},
            )
            == "exception-return-illegal"
        )
    assert (
        _call(
            cm0_prof,
            SchedulerStage(
                "pendsv-after-switch", "old", "saved-tcb", cm0_prof.pendsv_after_switch
            ),
            mem=filled_cm0_run,
            regs={**cm0_partial_live, 14: 0x1234},
            top=cm0_run_top,
            psp=cm0_run_top + 36,
        )
    ) is not None
    cm3_prof_local, _ = build_profile(_cm0_image())
    assert cm3_prof_local is not None
    cm3_port_prof = replace(cm3_prof_local, port="arm-cm3")
    for st_name, pc_val in (
        ("pendsv-select", cm3_port_prof.pendsv_select),
        ("pendsv-saved-sp", cm3_port_prof.pendsv_saved_sp),
    ):
        assert (
            _call(
                cm3_port_prof,
                SchedulerStage(st_name, "new", "saved-tcb", pc_val),
                regs={**base_regs, 1: TASK_TCB, 0: cm0_top, 14: 0x1234},
            )
            == "exception-return-illegal"
        )
    for st_name, pc_val in (
        ("svc-entry", cm4f_prof.svc_start),
        ("svc-restored-pending-psp", cm4f_prof.svc_restored_pending_psp),
        ("svc-psp-written", cm4f_prof.svc_psp_written),
    ):
        bad_lr = EXC_RETURN_THREAD_PROCESS if st_name == "svc-entry" else 0xFFFFFFF9
        assert (
            _call(
                cm4f_prof,
                SchedulerStage(st_name, "new", "first-start-live", pc_val),
                mem=cm4f_mem,
                ctx=ARMV7M_CM4F_BASIC,
                regs={**cm4f_regs, 14: bad_lr},
                psp=cm0_top + 36,
                xpsr=XPSR_T_BIT | 11,
            )
            == "scheduler-stack-selection-unproven"
        )
    assert (
        _call(
            cm0_prof,
            SchedulerStage("switch-entry", "old", "saved-tcb", cm0_prof.switch_start),
            regs={**base_regs, 14: cm0_prof.switch_return ^ 2},
            xpsr=XPSR_T_BIT | 14,
        )
        == "scheduler-switch-call-unproven"
    )
    # _saved_seed and _decode_frame bounds checks against _FilledMem (catches stack_low=None / stack_high=None).
    filled_cm3_mem = _FilledMem(cm3_mem)
    assert _saved_seed(
        context=ARMV7M_INTEGER,
        top=cm3_top,
        read=filled_cm3_mem.read,
        low=cm3_top + 4,
        high=TASK_HIGH,
        exit_pc=EXIT_PC,
        first_start=False,
        is_entry=None,
        stkalign=True,
    ) == (None, "saved-context-unreadable")
    # The stacked xPSR word ends past stack_high, so the fill-backed fixture proves
    # the status read is bounded: bounding it yields scheduler-context-unreadable,
    # and dropping the bound instead falls through to scheduler-frame-outside-task-stack.
    assert _saved_seed(
        context=ARMV7M_INTEGER,
        top=cm3_top,
        read=filled_cm3_mem.read,
        low=TASK_LOW,
        high=cm3_top + 60,
        exit_pc=EXIT_PC,
        first_start=False,
        is_entry=None,
        stkalign=True,
    ) == (None, "scheduler-context-unreadable")
    # _decode_frame register read bounds with populated memory and odd-halfword PC/LR.
    dec_mem = _Memory()
    dec_mem[cm3_top + 52] = 0x0502 | 1
    dec_mem[cm3_top + 56] = 0x0802
    dec_mem[cm3_top + 60] = XPSR_T_BIT
    dec_seed, dec_xpsr, dec_reason = _decode_frame(
        top=cm3_top,
        core={},
        context=replace(ARMV7M_INTEGER, registers=((4, 0),)),
        read=_FilledMem(dec_mem).read,
        low=cm3_top,
        high=cm3_top + 64,
        source="current",
        stkalign=True,
        hardware_frame=True,
        check_initial=True,
        allow_unstarted=True,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert dec_reason == "ok" and dec_xpsr == XPSR_T_BIT and dec_seed is not None
    assert (
        dec_seed.regs[13] == cm3_top + 64
        and dec_seed.regs[14] == 0x0503
        and dec_seed.regs[15] == 0x0802
    )
    # Odd exit_pc bit-1 mismatch on _initial_pattern catches exit_pc & ~2!
    assert (
        _initial_pattern(
            dec_seed,
            frame_xpsr=0x01000000,
            exit_pc=0x0500,
            fill_word=0x11111111,
        )
        is False
    )
    # Live-frame SeedFrame exact fields check + top<=0 vs top=1 check on saved-tcb.
    lf_seed = _call(
        cm0_prof,
        SchedulerStage("pendsv-entry", "old", "live-frame", cm0_prof.pendsv_start),
        mem=filled_cm0_run,
        regs={
            **cm0_partial_live,
            **{r: 100 + r - 4 for r in range(4, 12)},
            14: EXC_RETURN_THREAD_PROCESS,
        },
        top=cm0_run_top,
        psp=cm0_run_top + 36,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert (
        not isinstance(lf_seed, str)
        and lf_seed.stage == "pendsv-entry"
        and lf_seed.owner == "old"
    )
    assert (
        f"stage=pendsv-entry seed=live-frame pc={cm0_prof.pendsv_start:#x}"
        in lf_seed.evidence
    )
    assert (
        lf_seed.seed.source == "current"
        and lf_seed.seed.sp == cm0_run_top + 68
        and lf_seed.seed.pc == 0x0802
    )
    assert (
        _call(
            cm0_prof,
            SchedulerStage("pendsv-select", "new", "saved-tcb", cm0_prof.pendsv_select),
            top=1,
            regs={**base_regs, 1: TASK_TCB},
        )
        != "scheduler-saved-context-unavailable"
    )


def test_cm0_live_frame_new_reads_only_the_high_callee_saved_registers():
    profile, reason = build_profile(_cm0_image())
    assert reason == "ok" and profile is not None
    top = 0x20002004
    memory = _Memory()
    _write_basic_frame(
        memory,
        top,
        core=tuple(range(100, 108)),
        pc=0x0802,
        lr=0x0502 | 1,
        exc=0xFFFFFFFD,
    )
    live = {register: 0x1000 + register for register in range(4, 8)}
    live.update({8: 104, 9: 105, 10: 106, 11: 107})
    live.update({13: 0x20004000, 14: 0xFFFFFFF9})
    assert profile.pendsv_psp_written is not None
    stage = SchedulerStage(
        "pendsv-psp-written", "new", "live-frame-new", profile.pendsv_psp_written
    )

    def _build(registers):
        return build_stage_seed(
            profile,
            stage,
            read=memory.read,
            context=ARMV6M_INTEGER,
            task_tcb=TASK_TCB,
            task_top=top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=top + 36,
            msp=0x20004000,
            registers={**registers, 0: top + 36, 2: 0xFFFFFFFD},
            xpsr=XPSR_T_BIT | 14,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=0x0502,
            is_entry=lambda pc: pc == 0x0802,
        )

    seed = _build(live)
    assert not isinstance(seed, str), seed
    assert seed.seed.regs[4] == 100 and seed.seed.regs[7] == 103
    assert seed.seed.regs[8] == 104 and seed.seed.regs[11] == 107
    assert seed.seed.sp == top + 68 and seed.seed.source == "current"

    for register in (9, 10):
        mismatch = {**live, register: 0x999}
        assert _build(mismatch) == "scheduler-restore-window-inconsistent"


def test_cm33_saved_tcb_requires_a_live_psplim_inside_the_task_stack():
    profile, reason = build_profile(_cm33_image())
    assert reason == "ok" and profile is not None
    top = 0x20002008
    memory = _Memory()
    memory[top] = 0
    for index, value in enumerate((0x04040404,) * 8):
        memory[top + 8 + index * 4] = value
    for offset in (40, 44, 48, 52, 56):
        memory[top + offset] = 0
    memory[top + 60] = 0x0502 | 1
    memory[top + 64] = 0x0802
    memory[top + 68] = 0x01000000
    registers = dict.fromkeys(range(4, 12), 0x04040404)
    registers.update({13: 0x20004000, 14: 0xFFFFFFFD})
    stage = SchedulerStage(
        "pendsv-writeback", "old", "saved-tcb", profile.pendsv_writeback
    )
    seed = build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=ARMV8M_MAINLINE_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 40,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 14,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "saved" and seed.seed.sp == top + 72

    refusal = build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=ARMV8M_MAINLINE_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 40,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 14,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
        live_psplim=TASK_HIGH - 8,
    )
    assert refusal == "unsupported-extension-context"


def test_cm33_saved_buffer_validates_the_saved_psplim_slot():
    profile, reason = build_profile(_cm33_image())
    assert reason == "ok" and profile is not None
    top = 0x20002008
    memory = _Memory()
    memory[top] = 0
    memory[top + 4] = 0xFFFFFFFD
    for index, value in enumerate((0x04040404,) * 8):
        memory[top + 8 + index * 4] = value
    for offset in (40, 44, 48, 52, 56):
        memory[top + offset] = 0
    memory[top + 60] = 0x0502 | 1
    memory[top + 64] = 0x0802
    memory[top + 68] = 0x01000000
    registers = dict.fromkeys(range(4, 12), 0x04040404)
    registers.update({0: top, 13: 0x20004000, 14: 0xFFFFFFFD})
    assert profile.pendsv_save_written is not None
    seed = build_stage_seed(
        profile,
        SchedulerStage(
            "pendsv-save-written",
            "old",
            "saved-buffer",
            profile.pendsv_save_written,
        ),
        read=memory.read,
        context=ARMV8M_MAINLINE_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 40,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 14,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "current" and seed.seed.pc == 0x0802

    memory[top] = 0x2
    refusal = build_stage_seed(
        profile,
        SchedulerStage(
            "pendsv-save-written",
            "old",
            "saved-buffer",
            profile.pendsv_save_written,
        ),
        read=memory.read,
        context=ARMV8M_MAINLINE_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 40,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 14,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=0x0502,
        is_entry=lambda pc: pc == 0x0802,
    )
    assert refusal == "unsupported-extension-context"


def _cm0_first_start_live_inputs():
    profile, reason = build_profile(_cm0_image())
    assert reason == "ok" and profile is not None
    top = 0x20002004
    memory = _Memory()
    initial = ARMV6M_INTEGER.initial_registers or ()
    for index, value in enumerate(initial):
        memory[top + 4 + index * 4] = value
    for offset in (36, 40, 44, 48, 52):
        memory[top + offset] = 0
    memory[top + 56] = EXIT_PC | 1
    memory[top + 60] = ENTRY_PC | 1
    memory[top + 64] = 0x01000000
    stage = SchedulerStage(
        "svc-exception-return", "new", "first-start-live", profile.svc_psp_written
    )
    return profile, top, memory, stage


def test_cm0_first_start_live_reads_exc_return_from_r2():
    profile, top, memory, stage = _cm0_first_start_live_inputs()
    registers = {
        **dict(enumerate(ARMV6M_INTEGER.initial_registers or (), start=4)),
        0: top + 36,
        1: 0,
        2: 0xFFFFFFFD,
        3: 0,
        13: 0x20004000,
        14: 0x1234,
    }
    seed = build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=ARMV6M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 36,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted" and seed.seed.pc == ENTRY_PC
    refusal = build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=ARMV6M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 36,
        msp=0x20004000,
        registers={**registers, 2: 0},
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert refusal == "exception-return-illegal"


def test_cm33_first_start_live_reads_exc_return_from_r2():
    profile, reason = build_profile(_cm33_image())
    assert reason == "ok" and profile is not None
    top = 0x20002008
    memory = _Memory()
    memory[top] = 0
    memory[top + 4] = 0xFFFFFFFD
    initial = ARMV8M_MAINLINE_INTEGER.initial_registers or ()
    for index, value in enumerate(initial):
        memory[top + 8 + index * 4] = value
    for offset in (40, 44, 48, 52, 56):
        memory[top + offset] = 0
    memory[top + 60] = EXIT_PC | 1
    memory[top + 64] = ENTRY_PC | 1
    memory[top + 68] = 0x01000000
    stage = SchedulerStage(
        "svc-exception-return", "new", "first-start-live", profile.svc_psp_written
    )
    registers = {
        **dict(enumerate(initial, start=4)),
        0: top + 40,
        1: 0,
        2: 0xFFFFFFFD,
        3: 0,
        13: 0x20004000,
        14: 0x1234,
    }
    seed = build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=ARMV8M_MAINLINE_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 40,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted" and seed.seed.pc == ENTRY_PC
    for broken in ({2: 0}, {2: 0xFFFFFFF9}):
        refusal = build_stage_seed(
            profile,
            stage,
            read=memory.read,
            context=ARMV8M_MAINLINE_INTEGER,
            task_tcb=TASK_TCB,
            task_top=top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=top + 40,
            msp=0x20004000,
            registers={**registers, **broken},
            xpsr=XPSR_T_BIT | 11,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == ENTRY_PC,
        )
        assert isinstance(refusal, str)


def _riscv_seed_fixture(xlen: int = 32):
    from freertos.backtrace.riscv_scheduler_switch import build_riscv_profile
    from freertos.backtrace.unwind import RISCV32_INTEGER, RISCV64_INTEGER
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _OLD_TOP,
        _TASK_ENTRY_PC,
        _TASK_LEAF_PC,
        _build_rv_elf,
        _Mem,
    )

    elf = _build_rv_elf(xlen)
    profile, reason = build_riscv_profile(elf)
    assert reason == "ok" and profile is not None
    context = RISCV64_INTEGER if xlen == 64 else RISCV32_INTEGER
    memory = _Mem(xlen // 8)
    memory.write_frame(
        _OLD_TOP, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=context.fill_word
    )
    return elf, profile, context, memory


def _riscv_is_entry(elf, address: int) -> bool:
    symbol = elf.function_containing(address)
    return symbol is not None and symbol.start == address


def test_riscv_stage_seeds_report_exact_stage_owner_and_evidence():
    from core.backtrace.scheduler_seed import SchedulerSeed
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _NEW_HIGH,
        _NEW_LOW,
        _NEW_TCB,
        _NEW_TOP,
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TCB,
        _OLD_TOP,
        _TASK_ENTRY_PC,
        _TASK_LEAF_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()

    def is_entry(address: int) -> bool:
        return _riscv_is_entry(elf, address)

    memory.write_frame(
        _NEW_TOP,
        epc=_TASK_ENTRY_PC,
        ra=_EXIT_PC,
        fill=context.fill_word,
        unstarted=True,
    )

    def _expected_evidence(stage, snapshot, current):
        return (
            f"stage={stage.name} seed={stage.seed} pc={stage.pc:#x}"
            f" profile={profile.profile_id}@{profile.fingerprint}"
            f" owner={stage.owner} current={current:#x} tcb={current:#x}"
            f" sp={snapshot.sp:#x} mcause={snapshot.mcause:#x} mepc={snapshot.mepc:#x}"
        )

    def _run(pc, *, sp, top, low, high, current, mepc, mcause=None, regs=None):
        stage = classify_riscv_stage(profile, pc)
        assert not isinstance(stage, str) and stage is not None
        snapshot = _snap(profile, pc, sp=sp, mepc=mepc, mcause=mcause, regs=regs)
        outcome = build_riscv_stage_seed(
            profile,
            stage,
            snapshot=snapshot,
            read=memory.read,
            context=context,
            endian="little",
            task_tcb=current,
            task_top=top,
            task_low=low,
            task_high=high,
            current_tcb=current,
            exit_pc=_EXIT_PC,
            is_entry=is_entry,
            irq_bounds=(0x8001E000, 0x8001F000),
        )
        assert isinstance(outcome, SchedulerSeed), outcome
        assert outcome.stage == stage.name and outcome.owner == stage.owner
        assert outcome.evidence == _expected_evidence(stage, snapshot, current)
        return stage, outcome

    stage, seed = _run(
        profile.switch_after_update_pc,
        sp=0x8001EFE0,
        top=_OLD_TOP,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        current=_OLD_TCB,
        mepc=_TASK_LEAF_PC,
    )
    assert stage.name == "switch-after-update"
    assert seed.seed.source == "saved" and seed.seed.pc == _TASK_LEAF_PC

    stage, seed = _run(
        profile.restore_pop_sp_pc,
        sp=_OLD_TOP,
        top=_OLD_TOP,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        current=_OLD_TCB,
        mepc=_TASK_LEAF_PC,
    )
    assert stage.name == "restore-sp-loaded"
    assert seed.seed.source == "current"
    assert seed.seed.sp == _OLD_TOP + profile.frame_bytes
    assert seed.seed.pc == _TASK_LEAF_PC
    assert seed.seed.regs[5] == 0x1005

    stage, seed = _run(
        profile.restore_pop_sp_pc,
        sp=_NEW_TOP,
        top=_NEW_TOP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        current=_NEW_TCB,
        mepc=_TASK_ENTRY_PC,
    )
    assert stage.name == "restore-sp-loaded" and seed.seed.source == "unstarted"
    assert seed.seed.pc == _TASK_ENTRY_PC

    stage, seed = _run(
        profile.restore_mret_pc,
        sp=_OLD_TOP + profile.frame_bytes,
        top=_OLD_TOP,
        low=_OLD_LOW,
        high=_OLD_HIGH,
        current=_OLD_TCB,
        mepc=_TASK_LEAF_PC,
    )
    assert stage.name == "restore-sp-popped"
    assert seed.seed.source == "current"
    assert seed.seed.sp == (_OLD_TOP + profile.frame_bytes) & 0xFFFFFFFF
    assert seed.seed.pc == _TASK_LEAF_PC

    stage, seed = _run(
        profile.restore_mret_pc,
        sp=_NEW_TOP + profile.frame_bytes,
        top=_NEW_TOP,
        low=_NEW_LOW,
        high=_NEW_HIGH,
        current=_NEW_TCB,
        mepc=_TASK_ENTRY_PC,
        regs={1: _TASK_ENTRY_PC},
    )
    assert stage.name == "restore-sp-popped" and seed.seed.source == "unstarted"
    assert seed.seed.pc == _TASK_ENTRY_PC
    assert seed.seed.root_pc == _TASK_ENTRY_PC


def test_riscv_sync_fault_evidence_is_exact():
    from dataclasses import replace

    from core.backtrace.scheduler_seed import SchedulerSeed
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TCB,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()
    stage = classify_riscv_stage(profile, profile.trap_start)
    assert not isinstance(stage, str) and stage is not None
    snapshot = _snap(
        profile,
        profile.trap_start,
        sp=_OLD_TOP + profile.frame_bytes,
        mcause=2,
        mepc=_TASK_LEAF_PC,
    )
    snapshot = replace(snapshot, mtval=0x1234)
    seed = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=snapshot,
        read=memory.read,
        context=context,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: _riscv_is_entry(elf, address),
    )
    assert isinstance(seed, SchedulerSeed), seed
    assert seed.fault is not None and seed.fault.fault == "Exception:IllegalInstruction"
    assert seed.fault.precise is True
    assert seed.fault.evidence == (
        f"mcause={2:#x} mepc={_TASK_LEAF_PC:#x} mtval={snapshot.mtval:#x}"
    )


def test_cm0_pendsv_stage_forwards_the_task_high_bound():
    profile, reason = build_profile(_cm0_image())
    assert reason == "ok" and profile is not None
    top = 0x20002008
    fill = 0x11111111
    memory = _FilledWords(fill)
    registers = dict.fromkeys(range(4, 12), fill)
    registers.update({0: top + 0x20, 13: TASK_HIGH, 14: 0xFFFFFFFD})
    refusal = build_stage_seed(
        profile,
        SchedulerStage(
            "pendsv-restored-pending-psp",
            "new",
            "restore-buffer",
            profile.pendsv_restored_pending_psp,
        ),
        read=memory.read,
        context=ARMV6M_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=top + 2,
        psp=TASK_LOW + 0x100,
        msp=TASK_HIGH,
        registers=registers,
        xpsr=XPSR_T_BIT | 14,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert refusal == "scheduler-context-unreadable"


class _FilledWords(dict[int, int]):
    def __init__(self, fill: int) -> None:
        super().__init__()
        self.fill = fill

    def read(self, address: int, size: int) -> bytes | None:
        out = bytearray()
        for offset in range(0, size, 4):
            out.extend(self.get(address + offset, self.fill).to_bytes(4, "little"))
        return bytes(out)


def test_cm33_saved_tcb_reads_the_psplim_wide_exc_return_slot():
    profile, reason = build_profile(_cm33_image())
    assert reason == "ok" and profile is not None
    top = 0x20002100
    memory = _Memory()
    memory[top] = TASK_LOW
    memory[top + 4] = 0xFFFFFFED
    for index, value in enumerate(tuple(range(0x40, 0x48))):
        memory[top + 8 + index * 4] = value
    for offset in range(40, 104, 4):
        memory[top + offset] = 0
    memory[top + 104] = 0
    memory[top + 108] = 1
    memory[top + 112] = 2
    memory[top + 116] = 12
    memory[top + 120] = 0
    memory[top + 124] = EXIT_PC | 1
    memory[top + 128] = ENTRY_PC
    memory[top + 132] = 0x01000000
    for offset in range(136, 208, 4):
        memory[top + offset] = 0
    registers = {register: 0x40 + register - 4 for register in range(4, 12)}
    registers.update({13: 0x20004000, 14: 0xFFFFFFED})
    seed = build_stage_seed(
        profile,
        SchedulerStage(
            "pendsv-writeback", "old", "saved-tcb", profile.pendsv_writeback
        ),
        read=memory.read,
        context=ARMV8M_MAINLINE_FPU,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 104,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 14,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.sp == top + 208 and seed.seed.pc == ENTRY_PC


def test_cm33_fpu_first_start_live_reads_exc_return_from_r2():
    profile, reason = build_profile(_cm33_fpu_image())
    assert reason == "ok" and profile is not None
    top = 0x20002100
    memory = _Memory()
    memory[top] = TASK_LOW
    memory[top + 4] = 0xFFFFFFED
    initial = ARMV8M_MAINLINE_FPU.initial_registers or ()
    for index, value in enumerate(initial):
        memory[top + 8 + index * 4] = value
    for offset in range(40, 104, 4):
        memory[top + offset] = 0
    for offset in (104, 108, 112, 116, 120):
        memory[top + offset] = 0
    memory[top + 124] = EXIT_PC | 1
    memory[top + 128] = ENTRY_PC | 1
    memory[top + 132] = 0x01000000
    registers = {
        **dict(enumerate(initial, start=4)),
        0: top + 208,
        1: 0,
        2: 0xFFFFFFFD,
        3: 0,
        13: 0x20004000,
        14: 0x1234,
    }
    stage = SchedulerStage(
        "svc-exception-return", "new", "first-start-live", profile.svc_psp_written
    )
    seed = build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=ARMV8M_MAINLINE_FPU,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 104,
        msp=0x20004000,
        registers=registers,
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == ENTRY_PC,
        live_psplim=TASK_LOW,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.source == "unstarted" and seed.seed.pc == ENTRY_PC


_RISCV_BOUND_STAGES = [
    ("async_epc_store_pc", "irq"),
    ("switch_update_pc", "irq"),
    ("switch_after_update_pc", "irq"),
    ("restore_pop_sp_pc", "sp-at-top"),
    ("restore_mret_pc", "sp-above-top"),
]


@pytest.mark.parametrize(("field", "sp_mode"), _RISCV_BOUND_STAGES)
@pytest.mark.parametrize("side", ["below-stack", "above-stack"])
def test_riscv_task_frame_reads_are_bounded_by_the_task_stack(field, sp_mode, side):
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _ISR_HIGH,
        _ISR_LOW,
        _ISR_SP,
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TCB,
        _TASK_ENTRY_PC,
        _TASK_LEAF_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()
    top = _OLD_LOW - 0x200 if side == "below-stack" else _OLD_HIGH + 0x200
    memory.write_frame(
        top, epc=_TASK_LEAF_PC, ra=_TASK_ENTRY_PC + 8, fill=context.fill_word
    )
    pc = getattr(profile, field)
    if field == "async_epc_store_pc":
        pc += 4
    stage = classify_riscv_stage(profile, pc)
    assert not isinstance(stage, str) and stage is not None, stage
    sp = {
        "irq": _ISR_SP,
        "sp-at-top": top,
        "sp-above-top": (top + profile.frame_bytes) & 0xFFFFFFFF,
    }[sp_mode]
    refusal = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=_snap(profile, pc, sp=sp, mepc=_TASK_LEAF_PC),
        read=memory.read,
        context=context,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=top,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: _riscv_is_entry(elf, address),
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
    )
    assert refusal == "no-saved-context"


def test_riscv_trap_entry_admits_the_task_stack_top_boundary():
    from core.backtrace.scheduler_seed import SchedulerSeed
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TCB,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()
    stage = classify_riscv_stage(profile, profile.trap_start)
    assert not isinstance(stage, str) and stage is not None
    snapshot = _snap(profile, profile.trap_start, sp=_OLD_HIGH, mepc=_TASK_LEAF_PC)
    seed = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=snapshot,
        read=memory.read,
        context=context,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: _riscv_is_entry(elf, address),
    )
    assert isinstance(seed, SchedulerSeed), seed
    assert seed.seed.sp == _OLD_HIGH


def test_riscv_stacked_frame_epc_must_match_the_fault_instruction():
    from core.backtrace.scheduler_seed import SchedulerSeed
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _ISR_HIGH,
        _ISR_LOW,
        _ISR_SP,
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TCB,
        _OLD_TOP,
        _TASK_ENTRY_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()
    memory.write_frame(_OLD_TOP, epc=10, ra=_TASK_ENTRY_PC + 8, fill=context.fill_word)
    pc = profile.sync_epc_store_pc + 4
    stage = classify_riscv_stage(profile, pc)
    assert not isinstance(stage, str) and stage is not None
    snapshot = _snap(profile, pc, sp=_ISR_SP, mcause=2, mepc=6)
    seed = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=snapshot,
        read=memory.read,
        context=context,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: _riscv_is_entry(elf, address),
        irq_bounds=(_ISR_LOW, _ISR_HIGH),
    )
    assert isinstance(seed, SchedulerSeed), seed
    assert seed.seed.pc == 6


def test_riscv_start_first_requires_a_nonzero_entry_word():
    from core.backtrace.scheduler_seed import SchedulerSeed
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _NEW_HIGH,
        _NEW_LOW,
        _NEW_TCB,
        _NEW_TOP,
        _snap,
    )

    _, profile, context, memory = _riscv_seed_fixture()
    stage = classify_riscv_stage(profile, profile.start_first_start)
    assert not isinstance(stage, str) and stage is not None

    def _run(entry_word, entry_pc):
        memory.write_frame(
            _NEW_TOP,
            epc=entry_word,
            ra=_EXIT_PC,
            fill=context.fill_word,
            unstarted=True,
        )
        return build_riscv_stage_seed(
            profile,
            stage,
            snapshot=_snap(profile, profile.start_first_start, sp=_NEW_TOP),
            read=memory.read,
            context=context,
            endian="little",
            task_tcb=_NEW_TCB,
            task_top=_NEW_TOP,
            task_low=_NEW_LOW,
            task_high=_NEW_HIGH,
            current_tcb=_NEW_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda address: address == entry_pc,
        )

    assert _run(1, 0) == "scheduler-first-start-entry-unproven"
    seed = _run(2, 2)
    assert isinstance(seed, SchedulerSeed), seed
    assert seed.seed.pc == 2 and seed.seed.source == "unstarted"


def test_riscv_trap_entry_accepts_a_sync_fault_and_wide_interrupt_cause():
    from core.backtrace.scheduler_seed import SchedulerSeed
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TCB,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()
    stage = classify_riscv_stage(profile, profile.trap_start)
    assert not isinstance(stage, str) and stage is not None
    seed = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=_snap(
            profile,
            profile.trap_start,
            sp=_OLD_TOP + profile.frame_bytes,
            mcause=2,
            mepc=_TASK_LEAF_PC,
        ),
        read=memory.read,
        context=context,
        endian="little",
        task_tcb=_OLD_TCB,
        task_top=_OLD_TOP,
        task_low=_OLD_LOW,
        task_high=_OLD_HIGH,
        current_tcb=_OLD_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: _riscv_is_entry(elf, address),
    )
    assert isinstance(seed, SchedulerSeed), seed

    wide_elf, wide_profile, wide_context, wide_memory = _riscv_seed_fixture(64)
    wide_stage = classify_riscv_stage(wide_profile, wide_profile.trap_start)
    assert not isinstance(wide_stage, str) and wide_stage is not None

    def _wide_seed(mcause: int):
        return build_riscv_stage_seed(
            wide_profile,
            wide_stage,
            snapshot=_snap(
                wide_profile,
                wide_profile.trap_start,
                sp=_OLD_TOP + wide_profile.frame_bytes,
                mcause=mcause,
                mepc=_TASK_LEAF_PC,
            ),
            read=wide_memory.read,
            context=wide_context,
            endian="little",
            task_tcb=_OLD_TCB,
            task_top=_OLD_TOP,
            task_low=_OLD_LOW,
            task_high=_OLD_HIGH,
            current_tcb=_OLD_TCB,
            exit_pc=_EXIT_PC,
            is_entry=lambda address: _riscv_is_entry(wide_elf, address),
        )

    assert isinstance(_wide_seed((1 << 63) | 7), SchedulerSeed)
    assert _wide_seed(1 << 63) == "exception-number-unverified"


def _riscv_frame_reader(frame: bytes):
    def _read(address: int, size: int) -> bytes:
        del address
        return frame[:size]

    return _read


def _riscv_fault_frame(epc: int, *, status: int = 0) -> bytes:
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _TASK_ENTRY_PC,
        MSTATUS_MPP_MACHINE,
    )

    words = [0xA5A5A5A5] * 31
    words[0] = epc
    words[1] = _TASK_ENTRY_PC + 8
    words[29] = status
    words[30] = MSTATUS_MPP_MACHINE | 0x80
    return b"".join((value & 0xFFFFFFFF).to_bytes(4, "little") for value in words)


def test_riscv_interrupted_frame_rejects_a_misaligned_frame_top():
    from freertos.backtrace.scheduler_seed import riscv_interrupted_frame_matches
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    _, profile, context, _ = _riscv_seed_fixture()
    frame = _riscv_fault_frame(_TASK_LEAF_PC)
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP + 2,
            _OLD_LOW,
            _OLD_HIGH,
            _snap(profile, profile.trap_start, sp=_OLD_TOP),
            context,
            read=_riscv_frame_reader(frame),
            endian="little",
            expected_epc=_TASK_LEAF_PC,
        )
        is False
    )


def test_riscv_interrupted_frame_requires_both_stack_bounds():
    from freertos.backtrace.scheduler_seed import riscv_interrupted_frame_matches
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    _, profile, context, _ = _riscv_seed_fixture()
    frame = _riscv_fault_frame(_TASK_LEAF_PC)
    snapshot = _snap(profile, profile.trap_start, sp=_OLD_TOP)
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            None,
            _OLD_HIGH,
            snapshot,
            context,
            read=_riscv_frame_reader(frame),
            endian="little",
            expected_epc=_TASK_LEAF_PC,
        )
        is False
    )
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            None,
            snapshot,
            context,
            read=_riscv_frame_reader(frame),
            endian="little",
            expected_epc=_TASK_LEAF_PC,
        )
        is False
    )


def test_riscv_interrupted_frame_accepts_a_zero_status_offset():
    from freertos.backtrace.scheduler_seed import riscv_interrupted_frame_matches
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TOP,
        _snap,
    )

    _, profile, context, _ = _riscv_seed_fixture()
    epc = 0x80001840
    frame = _riscv_fault_frame(epc, status=0)
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            _snap(profile, profile.trap_start, sp=_OLD_TOP),
            context,
            read=_riscv_frame_reader(frame),
            endian="little",
            expected_epc=epc,
            mstatus_offset=0,
        )
        is True
    )


def test_riscv_interrupted_frame_rejects_a_status_offset_past_the_frame():
    from freertos.backtrace.scheduler_seed import riscv_interrupted_frame_matches
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    _, profile, context, _ = _riscv_seed_fixture()
    frame = bytearray(_riscv_fault_frame(_TASK_LEAF_PC))
    status_off = context.sp_offset - 3
    frame[status_off : status_off + 3] = b"\x00\x18\x00"
    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            _snap(profile, profile.trap_start, sp=_OLD_TOP),
            context,
            read=_riscv_frame_reader(bytes(frame)),
            endian="little",
            expected_epc=_TASK_LEAF_PC,
            mstatus_offset=status_off,
        )
        is False
    )


def test_riscv_interrupted_frame_requires_the_exact_frame_size():
    from freertos.backtrace.scheduler_seed import riscv_interrupted_frame_matches
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _OLD_HIGH,
        _OLD_LOW,
        _OLD_TOP,
        _TASK_LEAF_PC,
        _snap,
    )

    _, profile, context, _ = _riscv_seed_fixture()
    frame = _riscv_fault_frame(_TASK_LEAF_PC)

    def _long_frame_read(address: int, size: int) -> bytes:
        del address
        return frame + b"\x00" * 4 if size == context.sp_offset else frame[:size]

    assert (
        riscv_interrupted_frame_matches(
            _OLD_TOP,
            _OLD_LOW,
            _OLD_HIGH,
            _snap(profile, profile.trap_start, sp=_OLD_TOP),
            context,
            read=_long_frame_read,
            endian="little",
            expected_epc=_TASK_LEAF_PC,
        )
        is False
    )


@pytest.mark.parametrize("side", ["below-stack", "above-stack"])
def test_riscv_start_first_frame_reads_are_bounded_by_the_task_stack(side):
    from freertos.backtrace.riscv_scheduler_switch import classify_riscv_stage
    from freertos.backtrace.scheduler_seed import build_riscv_stage_seed
    from tests.unit.freertos.test_riscv_scheduler_seed import (
        _EXIT_PC,
        _NEW_HIGH,
        _NEW_LOW,
        _NEW_TCB,
        _TASK_ENTRY_PC,
        _snap,
    )

    elf, profile, context, memory = _riscv_seed_fixture()
    top = _NEW_LOW - 0x200 if side == "below-stack" else _NEW_HIGH + 0x200
    memory.write_frame(
        top,
        epc=_TASK_ENTRY_PC,
        ra=_EXIT_PC,
        fill=context.fill_word,
        unstarted=True,
    )
    stage = classify_riscv_stage(profile, profile.start_first_start)
    assert not isinstance(stage, str) and stage is not None
    refusal = build_riscv_stage_seed(
        profile,
        stage,
        snapshot=_snap(profile, profile.start_first_start, sp=top),
        read=memory.read,
        context=context,
        endian="little",
        task_tcb=_NEW_TCB,
        task_top=top,
        task_low=_NEW_LOW,
        task_high=_NEW_HIGH,
        current_tcb=_NEW_TCB,
        exit_pc=_EXIT_PC,
        is_entry=lambda address: _riscv_is_entry(elf, address),
    )
    assert refusal == "scheduler-first-start-entry-unproven"


# --- Armv8-M Mainline SMP port specifications and stage contracts ------------

SMP_PENDSV = bytes.fromhex(
    "eff30980eff30b82734620e9fc0f16490cc9126853f8221008604ff0040080f31188"
    "bff34f8fbff36f8f1046fdf710ff4ff0000080f311880b490cc9126853f822100868"
    "b0e8fc0f82f30b8880f30988184700bfaff30080aff30080aff3008000f00150b4"
    "010028"
)
SMP_PENDSV_FPU = bytes.fromhex(
    "eff309801ef0100f08bf20ed108aeff30b82734620e9fc0f17490cc9126853f82210"
    "08604ff0040080f31188bff34f8fbff36f8f1046fdf7fffe4ff0000080f311880d"
    "490cc9126853f822100868b0e8fc0f13f0100f08bfb0ec108a82f30b8880f30988"
    "184700bfaff30080aff3008000f00150b8010028"
)
SMP_SVC = bytes.fromhex(
    "11490cc9126853f82210086806c881f30b88eff3148151f0020181f314882030"
    "80f30988bff36f8f4ff0000080f31188104700bfaff30080aff30080aff300"
    "8000f00150b4010028"
)
SMP_START = bytes.fromhex("06480068006880f3088862b661b6bff34f8fbff36f8f66df00bf")
SMP_SWITCH = bytes.fromhex(
    "38b50546c4b201221146204601f064ff01220021204601f05fff144b53f82430"
    "8bb9134b1b689bb1124b012243f8252000221146204601f04fff002201212046"
    "01f04aff38bd41f2c640fff725f8e8e7084b002243f825202846fff73bfd01f0"
    "ebff054b53f82030e2e700bf5c02002898000028b0000028b4010028"
)
SMP_SWITCH_FPU = bytes.fromhex(
    "38b50546c4b201221146204601f06cff01220021204601f067ff144b53f82430"
    "8bb9134b1b689bb1124b012243f8252000221146204601f057ff002201212046"
    "01f052ff38bd41f2c640fff72df8e8e7084b002243f825202846fff741fd01f0"
    "f3ff054b53f82030e2e700bf600200289c000028b4000028b8010028"
)
SMP_TCB_POINTER = 0x280001B4
SMP_FPU_TCB_POINTER = 0x280001B8
SMP_SWITCH_OFFSET = 0x2000


def _smp_encode_bl(address: int, target: int) -> bytes:
    offset = target - (address + 4)
    s = (offset >> 24) & 1
    i1 = (offset >> 23) & 1
    i2 = (offset >> 22) & 1
    imm10 = (offset >> 12) & 0x3FF
    imm11 = (offset >> 1) & 0x7FF
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    return struct.pack(
        "<HH", 0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    )


def _cm33_smp_image(
    *,
    fpu: bool = False,
    pendsv: bytes | None = None,
    svc: bytes | None = None,
    switch: bytes | None = None,
    switch_offset: int | None = None,
    pool_core: int = 0x5001F000,
    pool_array: int | None = None,
    pool_pointer: int | None = None,
    svc_pool_core: int = 0x5001F000,
    svc_pool_array: int | None = None,
    svc_pool_pointer: int | None = None,
    select_symbol: bool = True,
    scalar_tcb: bool = False,
) -> ElfImage:
    text_base = 0x10000000
    base = bytearray(0x4000)
    tcb_ptr = SMP_FPU_TCB_POINTER if fpu else SMP_TCB_POINTER
    array_ptr = tcb_ptr if pool_array is None else pool_array
    svc_array_ptr = tcb_ptr if svc_pool_array is None else svc_pool_array
    svc_off = 0x37C0 if fpu else 0x3780
    start_off = svc_off + 0x4C
    pendsv_off = svc_off + 0x90
    switch_off = (0x1688 if fpu else 0x1660) if switch_offset is None else switch_offset
    select_off = 0x1168 if fpu else 0x1134
    svc_bytes = bytearray(svc if svc is not None else SMP_SVC)
    pendsv_bytes = bytearray(
        pendsv if pendsv is not None else (SMP_PENDSV_FPU if fpu else SMP_PENDSV)
    )
    switch_bytes = (
        switch if switch is not None else (SMP_SWITCH_FPU if fpu else SMP_SWITCH)
    )
    svc_pool_off = 0x40
    svc_bytes[svc_pool_off : svc_pool_off + 8] = struct.pack(
        "<II", svc_pool_core, svc_array_ptr
    )
    pendsv_pool_off = len(pendsv_bytes) - 8
    pendsv_bytes[pendsv_pool_off : pendsv_pool_off + 8] = struct.pack(
        "<II", pool_core, array_ptr
    )
    base[svc_off : svc_off + len(svc_bytes)] = svc_bytes
    base[svc_off + len(svc_bytes) : svc_off + len(svc_bytes) + 4] = struct.pack(
        "<I",
        text_base + svc_off + svc_pool_off
        if svc_pool_pointer is None
        else svc_pool_pointer,
    )
    base[start_off : start_off + len(SMP_START)] = SMP_START
    base[start_off + 0x1C : start_off + 0x20] = struct.pack("<I", 0xE000ED08)
    base[pendsv_off : pendsv_off + len(pendsv_bytes)] = pendsv_bytes
    base[pendsv_off + len(pendsv_bytes) : pendsv_off + len(pendsv_bytes) + 4] = (
        struct.pack(
            "<I",
            text_base + pendsv_off + pendsv_pool_off
            if pool_pointer is None
            else pool_pointer,
        )
    )
    if switch_off >= 0 and switch_off + len(switch_bytes) <= len(base):
        base[switch_off : switch_off + len(switch_bytes)] = switch_bytes
    if select_symbol:
        base[select_off : select_off + 2] = bytes.fromhex("7047")
    anchors = [
        ("pxCurrentTCBs", tcb_ptr),
        ("ulFirstTaskLiteralPool", text_base + svc_off + svc_pool_off),
        ("ulPendSVLiteralPool", text_base + pendsv_off + pendsv_pool_off),
    ]
    symbols = [
        CodeSymbol("vTaskSwitchContext", text_base + switch_off, len(switch_bytes)),
        CodeSymbol("vRestoreContextOfFirstTask", text_base + svc_off, len(svc_bytes)),
        CodeSymbol("vStartFirstTask", text_base + start_off, len(SMP_START)),
        CodeSymbol("PendSV_Handler", text_base + pendsv_off, len(pendsv_bytes)),
        CodeSymbol("task_entry", text_base + ENTRY_PC, 0x20),
    ]
    if select_symbol:
        symbols.append(
            CodeSymbol("prvSelectHighestPriorityTask", text_base + select_off, 4)
        )
        anchors.append(("prvSelectHighestPriorityTask", text_base + select_off))
    if scalar_tcb:
        anchors.append(("pxCurrentTCB", 0x28000200))
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", text_base, bytes(base), SHF_EXECINSTR, 1),),
        symbols=tuple(symbols),
        anchors=tuple(anchors),
    )


def _smp_switch_address() -> int:
    return 0x10000000 + 0x1660


def _smp_inlined_switch(
    kind: str = "valid",
    *,
    base: int = 0x10001660,
    select_address: int = 0x10001134,
) -> bytes:
    if kind == "valid":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D02)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<HH", 0x4770, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "shift_one":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D02)
            + struct.pack("<HH", 0xF845, 0x2014)
            + struct.pack("<HH", 0x4770, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "rt_is_base":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D02)
            + struct.pack("<HH", 0xF845, 0x5024)
            + struct.pack("<HH", 0x4770, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "str_imm":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D01)
            + struct.pack("<H", 0x602A)
            + struct.pack("<H", 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "double_store":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D03)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<HH", 0x4770, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "no_barrier":
        return struct.pack("<HH", 0x4604, 0x4770)
    if kind == "boundary":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D01)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "opaque_reload":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D03)
            + struct.pack("<H", 0x4780)
            + struct.pack("<H", 0x4D02)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<HH", 0x4770, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "branch_entry":
        return (
            struct.pack("<H", 0x4604)
            + struct.pack("<H", 0x4D02)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<HH", 0xE7FA, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "merge_conflict":
        return (
            struct.pack("<H", 0x4D02)
            + struct.pack("<H", 0xB100)
            + struct.pack("<H", 0x2500)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<H", 0x4770)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "merge_equal":
        return (
            struct.pack("<H", 0xB108)
            + struct.pack("<H", 0x4D04)
            + struct.pack("<H", 0xE002)
            + struct.pack("<H", 0xBF00)
            + struct.pack("<H", 0x4D02)
            + struct.pack("<H", 0xBF00)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<HH", 0x4770, 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "caller_saved_bl":
        return (
            struct.pack("<H", 0x4A02)
            + _smp_encode_bl(base + 2, base + 0x200)
            + struct.pack("<HH", 0xF842, 0x3024)
            + struct.pack("<H", 0x4770)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "load_first":
        return (
            struct.pack("<H", 0x4D01)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<H", 0x4770)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "merge_order":
        return (
            struct.pack("<H", 0xB110)
            + struct.pack("<H", 0x4D03)
            + struct.pack("<HH", 0xBF00, 0xBF00)
            + struct.pack("<HH", 0xF845, 0x2024)
            + struct.pack("<H", 0x4770)
            + struct.pack("<H", 0xBF00)
            + struct.pack("<I", SMP_TCB_POINTER)
        )
    if kind == "double_bl":
        return (
            struct.pack("<H", 0x4604)
            + _smp_encode_bl(base + 2, select_address)
            + _smp_encode_bl(base + 6, select_address)
            + struct.pack("<HH", 0x4770, 0xBF00)
        )
    if kind == "single_bl":
        return (
            struct.pack("<H", 0x4604)
            + _smp_encode_bl(base + 2, select_address)
            + struct.pack("<HH", 0x4770, 0xBF00)
        )
    raise AssertionError(kind)


@pytest.mark.parametrize(
    ("fpu", "expected_port", "expected_profile_id", "expected_tcb"),
    [
        (
            False,
            "arm-cm33-smp",
            "freertos/armv8-m.mainline/arm-cm33-smp-pendsv-v1",
            SMP_TCB_POINTER,
        ),
        (
            True,
            "arm-cm33-smp-fpu",
            "freertos/armv8-m.mainline/arm-cm33-smp-fpu-pendsv-v1",
            SMP_FPU_TCB_POINTER,
        ),
    ],
)
def test_cm33_smp_profiles_verify_two_word_pools_and_stages(
    fpu, expected_port, expected_profile_id, expected_tcb
):
    image = _cm33_smp_image(fpu=fpu)
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    assert profile.port == expected_port
    assert profile.profile_id == expected_profile_id
    assert profile.px_current_tcb == expected_tcb
    assert profile.is_smp is True
    assert profile.svc_symbol == "vRestoreContextOfFirstTask"
    assert profile.start_first_symbol == "vStartFirstTask"
    assert profile.switch_update is not None
    assert profile.switch_after_update is not None
    assert profile.switch_static_reason == "ok"
    assert profile.switch_signature == (
        "vTaskSwitchContext:count=42:"
        "store=bl:fn:prvSelectHighestPriorityTask:"
        "base=select-call:source=out-of-line:after=bl"
    )
    stage_checks = [
        ("pendsv_entry", "pendsv-entry", "old", "live-frame"),
        ("pendsv_save_pending", "pendsv-save-pending", "old", "live-frame"),
        ("pendsv_writeback", "pendsv-writeback", "old", "saved-tcb"),
        ("pendsv_switch_call", "pendsv-switch-call", "old", "saved-tcb"),
        ("pendsv_after_switch", "pendsv-after-switch", "new", "saved-tcb"),
        ("pendsv_select", "pendsv-select", "new", "saved-tcb"),
        ("pendsv_saved_sp", "pendsv-saved-sp", "new", "saved-tcb"),
        (
            "pendsv_restored_pending_psp",
            "pendsv-restored-pending-psp",
            "new",
            "restore-buffer",
        ),
        (
            "pendsv_exception_return",
            "pendsv-exception-return",
            "new",
            "live-frame-new",
        ),
        ("svc_entry", "svc-entry", "new", "first-start-saved"),
        ("svc_saved_sp", "svc-saved-sp", "new", "first-start-saved"),
        (
            "svc_restored_pending_psp",
            "svc-restored-pending-psp",
            "new",
            "first-start-buffer",
        ),
        ("svc_psp_written", "svc-psp-written", "new", "first-start-live"),
        ("svc_exception_return", "svc-exception-return", "new", "first-start-live"),
        ("switch_entry", "switch-entry", "old", "saved-tcb"),
        ("switch_update", "switch-before-update", "old", "saved-tcb"),
        ("switch_after_update", "switch-after-update", "new", "saved-tcb"),
        ("start_first_svc", "start-first-svc-pending", "pending", "none"),
    ]
    if profile.pendsv_save_written is not None:
        stage_checks.append(
            ("pendsv_save_written", "pendsv-save-written", "old", "saved-buffer")
        )
    if profile.pendsv_psp_written is not None:
        stage_checks.append(
            ("pendsv_psp_written", "pendsv-psp-written", "new", "live-frame-new")
        )
    for attribute, name, owner, seed in stage_checks:
        address = getattr(profile, attribute)
        assert classify_stage(profile, address) == SchedulerStage(
            name, owner, seed, address
        )
    assert profile.switch_update == (0x100016E2 if fpu else 0x100016BA)
    ambiguous_offset = 8 if fpu else 4
    ambiguous = classify_stage(profile, profile.pendsv_entry + ambiguous_offset)
    assert isinstance(ambiguous, str) and ambiguous.startswith(
        "scheduler-stage-ambiguous:"
    )


def test_cm33_smp_pool_and_instruction_mismatches_fail_closed():
    cases = [
        (
            _cm33_smp_image(pool_core=0),
            "scheduler-profile-mismatch:PendSV_Handler:smp-literal",
        ),
        (
            _cm33_smp_image(pool_array=0x28000100),
            "scheduler-profile-mismatch:PendSV_Handler:smp-literal",
        ),
        (
            _cm33_smp_image(pool_pointer=0x10003871),
            "scheduler-profile-mismatch:PendSV_Handler:smp-literal",
        ),
        (
            _cm33_smp_image(pool_pointer=0x20000000),
            "scheduler-profile-mismatch:PendSV_Handler:smp-literal",
        ),
        (
            _cm33_smp_image(svc_pool_core=0),
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:smp-literal",
        ),
        (
            _cm33_smp_image(svc_pool_array=0x28000100),
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:smp-literal",
        ),
        (
            _cm33_smp_image(svc_pool_pointer=0x20000000),
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:smp-literal",
        ),
    ]
    for image, expected in cases:
        profile, reason = build_profile(image)
        assert profile is None and reason == expected, reason

    bad_pendsv = bytes([0xBF, 0x00]) + SMP_PENDSV[2:]
    profile, reason = build_profile(_cm33_smp_image(pendsv=bad_pendsv))
    assert profile is None and reason.startswith(
        "scheduler-profile-mismatch:PendSV_Handler:"
    )
    bad_svc = bytes([0xBF, 0x00]) + SMP_SVC[2:]
    profile, reason = build_profile(_cm33_smp_image(svc=bad_svc))
    assert profile is None and reason.startswith(
        "scheduler-profile-mismatch:vRestoreContextOfFirstTask:"
    )


def test_cm33_smp_combined_mpu_and_scalar_symbol_conflicts_are_refused(monkeypatch):
    import freertos.stack_frame_profile as stack_frame_profile
    from core.elf import Cpu

    monkeypatch.setattr(
        stack_frame_profile, "cpu_of", lambda _elf: Cpu("armv8-m.mainline", "arm", "ok")
    )
    macros = {
        "configENABLE_FPU": "0",
        "configENABLE_TRUSTZONE": "0",
        "configENABLE_MPU": "1",
        "configUSE_MPU_WRAPPERS_V1": "0",
    }
    combined = stack_frame_profile.select_context(
        _cm33_smp_image(), smp=True, mpu=True, macros=macros
    )
    assert combined.context is None and combined.reason in {
        "unsupported-extension-context",
        "port-configuration-conflict",
        "unverified-port",
    }
    profile, reason = build_profile(_cm33_smp_image(scalar_tcb=True))
    assert (
        profile is None and reason == "scheduler-profile-symbol-conflict:pxCurrentTCB"
    )


@pytest.mark.parametrize(
    ("kind", "expected_reason", "has_update"),
    [
        ("valid", "ok", True),
        ("shift_one", "ambiguous-store", False),
        ("rt_is_base", "ambiguous-store", False),
        ("str_imm", "ambiguous-store", False),
        ("double_store", "update-count", False),
        ("no_barrier", "update-count", False),
        ("boundary", "update-boundary", False),
        ("opaque_reload", "opaque-instruction", False),
        ("branch_entry", "ok", True),
        ("merge_conflict", "update-count", False),
        ("merge_equal", "ok", True),
        ("double_bl", "update-count", False),
        ("single_bl", "ok", True),
        ("caller_saved_bl", "update-count", False),
        ("load_first", "ok", True),
        ("merge_order", "update-count", False),
    ],
)
def test_cm33_smp_indexed_switch_partition_and_refusals(
    kind, expected_reason, has_update
):
    image = _cm33_smp_image(
        switch=_smp_inlined_switch(kind),
        select_symbol=True,
    )
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    if has_update:
        assert profile.switch_update is not None
        assert profile.switch_static_reason == "ok"
        if kind == "valid":
            assert profile.switch_signature == (
                "vTaskSwitchContext:count=5:"
                "store=str_reg:rm=4,rn=5,rt=2,shift_amount=2:"
                "base=literal:source=indexed-store:after=bx"
            )
        update_addr = profile.switch_update
        assert update_addr is not None
        update = classify_stage(profile, update_addr)
        assert isinstance(update, SchedulerStage)
        if kind == "branch_entry":
            assert update.name == "switch-runtime-pending"
        else:
            assert update.name == "switch-before-update" and update.owner == "old"
            after_addr = profile.switch_after_update
            assert after_addr is not None
            after = classify_stage(profile, after_addr)
            assert isinstance(after, SchedulerStage)
            assert after.name == "switch-after-update" and after.owner == "new"
    else:
        assert profile.switch_update is None
        assert profile.switch_after_update is None
        assert profile.switch_static_reason == (
            f"scheduler-profile-mismatch:vTaskSwitchContext:{expected_reason}"
        )
        pending = classify_stage(profile, profile.switch_entry + 2)
        assert pending == SchedulerStage(
            "switch-runtime-pending", "runtime", "saved-tcb", profile.switch_entry + 2
        )
    if kind == "valid":
        no_select, no_select_reason = build_profile(
            _cm33_smp_image(switch=_smp_inlined_switch("valid"), select_symbol=False)
        )
        assert no_select_reason == "ok" and no_select is not None
        assert no_select.switch_update == _smp_switch_address() + 4
    if kind == "single_bl":
        from dataclasses import replace as dataclass_replace

        base_image = _cm33_smp_image(
            switch=_smp_inlined_switch("single_bl", select_address=0x10001136),
        )
        odd_image = dataclass_replace(
            base_image,
            anchors=tuple(
                (
                    name,
                    0x10001137 if name == "prvSelectHighestPriorityTask" else address,
                )
                for name, address in base_image.anchors
            ),
        )
        odd_profile, odd_reason = build_profile(odd_image)
        assert odd_reason == "ok" and odd_profile is not None
        assert odd_profile.switch_update == 0x10001660 + 2


def _smp_saved_memory(
    top: int,
    *,
    core: tuple[int, ...] = tuple(0x40 + index for index in range(8)),
    lr: int = EXIT_PC,
    pc: int = ENTRY_PC,
    xpsr: int = 0x01000000,
    exc_return: int = 0xFFFFFFFD,
) -> _Memory:
    mem = _Memory()
    mem[top] = TASK_LOW
    mem[top + 4] = exc_return
    for index, value in enumerate(core):
        mem[top + 8 + index * 4] = value
    for offset in range(40, 60, 4):
        mem[top + offset] = 0x01010101
    mem[top + 60] = lr
    mem[top + 64] = pc
    mem[top + 68] = xpsr
    return mem


def _smp_live_registers() -> dict[int, int]:
    registers = {register: 0x40 + register - 4 for register in range(4, 12)}
    registers.update(
        {0: 0, 1: 0, 2: 0, 3: 0xFFFFFFFD, 12: 0, 13: 0x20004000, 14: 0xFFFFFFFD}
    )
    return registers


def test_cm33_smp_pendsv_stages_build_owner_consistent_seeds():
    profile, reason = build_profile(_cm33_smp_image())
    assert reason == "ok" and profile is not None
    top = 0x20002100
    psp = top + 40
    msp = 0x20004000
    entry = 0x10000000 + ENTRY_PC
    memory = _smp_saved_memory(top, pc=entry)
    base_regs = _smp_live_registers()
    for stage_name, overrides, psp_override in (
        ("pendsv_entry", {}, psp),
        ("pendsv_save_pending", {}, psp),
        ("pendsv_save_written", {0: top}, psp),
        ("pendsv_writeback", {}, psp),
        ("pendsv_switch_call", {}, psp),
        ("pendsv_after_switch", {}, psp),
        ("pendsv_select", {1: TASK_TCB}, psp),
        ("pendsv_saved_sp", {0: top}, psp),
        ("pendsv_restored_pending_psp", {0: psp}, psp),
        ("pendsv_exception_return", {}, psp),
    ):
        stage = classify_stage(profile, getattr(profile, stage_name))
        assert isinstance(stage, SchedulerStage), (stage_name, stage)
        seed = build_stage_seed(
            profile,
            stage,
            read=memory.read,
            context=ARMV8M_MAINLINE_SMP_INTEGER,
            task_tcb=TASK_TCB,
            task_top=top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp_override,
            msp=msp,
            registers={**base_regs, **overrides},
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == entry,
            live_psplim=TASK_LOW,
        )
        assert not isinstance(seed, str), (stage_name, seed)
        assert seed.seed.pc == entry, (stage_name, seed.seed)


def test_cm33_smp_pendsv_new_owner_proves_unstarted_and_refuses_bad_psplim():
    profile, reason = build_profile(_cm33_smp_image())
    assert reason == "ok" and profile is not None
    top = 0x20002100
    psp = top + 40
    entry = 0x10000000 + ENTRY_PC
    initial = ARMV8M_MAINLINE_SMP_INTEGER.initial_registers or ()
    memory = _smp_saved_memory(top, core=initial)
    memory[top + 60] = EXIT_PC
    memory[top + 64] = entry
    memory[top + 68] = 0x01000000
    base_regs = _smp_live_registers()
    for register, value in enumerate(initial, start=4):
        base_regs[register] = value
    for stage_name, overrides in (
        ("pendsv_after_switch", {}),
        ("pendsv_select", {1: TASK_TCB}),
        ("pendsv_saved_sp", {0: top}),
        ("pendsv_restored_pending_psp", {0: psp}),
        ("pendsv_exception_return", {}),
    ):
        stage = classify_stage(profile, getattr(profile, stage_name))
        assert isinstance(stage, SchedulerStage)
        seed = build_stage_seed(
            profile,
            stage,
            read=memory.read,
            context=ARMV8M_MAINLINE_SMP_INTEGER,
            task_tcb=TASK_TCB,
            task_top=top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp,
            msp=0x20004000,
            registers={**base_regs, **overrides},
            xpsr=0x0100000E,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == entry,
            live_psplim=TASK_LOW,
        )
        assert not isinstance(seed, str), (stage_name, seed)
        assert seed.seed.source == "unstarted", stage_name
        assert seed.seed.root_reason == "task-entry", stage_name

    # PSPlLIM outside the task stack fails closed for a saved old-owner stage.
    stage = classify_stage(profile, profile.pendsv_writeback)
    assert isinstance(stage, SchedulerStage)
    refused = build_stage_seed(
        profile,
        stage,
        read=_smp_saved_memory(top).read,
        context=ARMV8M_MAINLINE_SMP_INTEGER,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=psp,
        msp=0x20004000,
        registers=base_regs,
        xpsr=0x0100000E,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == entry,
        live_psplim=TASK_LOW + 4,
    )
    assert refused == "unsupported-extension-context"


def test_cm33_smp_svc_first_start_stages_prove_unstarted_entry():
    profile, reason = build_profile(_cm33_smp_image(fpu=True))
    assert reason == "ok" and profile is not None
    top = 0x20002100
    entry = 0x10000000 + ENTRY_PC
    initial = ARMV8M_MAINLINE_SMP_FPU.initial_registers or ()
    memory = _Memory()
    memory[top] = TASK_LOW
    memory[top + 4] = 0xFFFFFFED
    for index, value in enumerate(initial):
        memory[top + 8 + index * 4] = value
    for offset in range(40, 104, 4):
        memory[top + offset] = 0
    for offset in range(104, 124, 4):
        memory[top + offset] = 0
    memory[top + 124] = EXIT_PC | 1
    memory[top + 128] = entry | 1
    memory[top + 132] = 0x01000000
    for offset in range(136, 208, 4):
        memory[top + offset] = 0
    base_regs = {
        **dict(enumerate(initial, start=4)),
        0: top + 104,
        1: 0,
        2: 0xFFFFFFFD,
        3: 0,
        13: 0x20004000,
        14: 0xFFFFFFF9,
    }
    for stage_name, psp in (
        ("svc_entry", 0),
        ("svc_saved_sp", 0),
        ("svc_restored_pending_psp", 0),
        ("svc_psp_written", top + 104),
        ("svc_exception_return", top + 104),
    ):
        stage = classify_stage(profile, getattr(profile, stage_name))
        assert isinstance(stage, SchedulerStage), stage_name
        seed = build_stage_seed(
            profile,
            stage,
            read=memory.read,
            context=ARMV8M_MAINLINE_SMP_FPU,
            task_tcb=TASK_TCB,
            task_top=top,
            task_low=TASK_LOW,
            task_high=TASK_HIGH,
            psp=psp,
            msp=0x20004000,
            registers=base_regs,
            xpsr=XPSR_T_BIT | 11,
            stkalign=True,
            current_tcb=TASK_TCB,
            exit_pc=EXIT_PC,
            is_entry=lambda pc: pc == entry,
            live_psplim=TASK_LOW,
        )
        assert not isinstance(seed, str), (stage_name, seed)
        assert seed.seed.source == "unstarted", stage_name
        assert seed.seed.root_reason == "task-entry", stage_name

    exception_return_stage = classify_stage(profile, profile.svc_exception_return)
    assert isinstance(exception_return_stage, SchedulerStage)
    broken = build_stage_seed(
        profile,
        exception_return_stage,
        read=memory.read,
        context=ARMV8M_MAINLINE_SMP_FPU,
        task_tcb=TASK_TCB,
        task_top=top,
        task_low=TASK_LOW,
        task_high=TASK_HIGH,
        psp=top + 104,
        msp=0x20004000,
        registers={**base_regs, 2: 0xFFFFFFF9},
        xpsr=XPSR_T_BIT | 11,
        stkalign=True,
        current_tcb=TASK_TCB,
        exit_pc=EXIT_PC,
        is_entry=lambda pc: pc == entry,
        live_psplim=TASK_LOW,
    )
    assert isinstance(broken, str) and broken == "scheduler-stack-selection-unproven"


def test_cm33_smp_switch_runtime_stage_and_psplim_bounds():
    image = _cm33_smp_image()
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None
    top = 0x20002100
    psp = top + 40
    msp = 0x20004000
    entry = 0x10000000 + ENTRY_PC
    memory = _smp_saved_memory(top)
    common: dict[str, Any] = {
        "elf": image,
        "metadata": None,
        "read": memory.read,
        "context": ARMV8M_MAINLINE_SMP_INTEGER,
        "fpu_context": None,
        "task_tcb": TASK_TCB,
        "task_top": top,
        "task_low": TASK_LOW,
        "task_high": TASK_HIGH,
        "msp": msp,
        "registers": {13: msp, 14: profile.pendsv_after_switch | 1},
        "xpsr": 0x0100000E,
        "stkalign": True,
        "current_tcb": TASK_TCB,
        "irq_low": msp - 0x100,
        "irq_high": msp + 0x100,
        "exit_pc": EXIT_PC,
        "is_entry": lambda pc: pc == entry,
    }
    assert resolve_arm_switch_runtime_stage(
        profile, profile.switch_entry, psp=psp, **common
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_entry
    )
    assert resolve_arm_switch_runtime_stage(
        profile, profile.switch_entry, psp=TASK_LOW - 0x100, **common
    ) == SchedulerStage("switch-after-update", "new", "saved-tcb", profile.switch_entry)
