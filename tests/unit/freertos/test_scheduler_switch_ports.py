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
from freertos.backtrace.scheduler_seed_arm import (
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
    from freertos.backtrace.scheduler_seed_arm import (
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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
    from freertos.backtrace.scheduler_seed_riscv import riscv_interrupted_frame_matches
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
    from freertos.backtrace.scheduler_seed_riscv import riscv_interrupted_frame_matches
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
    from freertos.backtrace.scheduler_seed_riscv import riscv_interrupted_frame_matches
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
    from freertos.backtrace.scheduler_seed_riscv import riscv_interrupted_frame_matches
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
    from freertos.backtrace.scheduler_seed_riscv import riscv_interrupted_frame_matches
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
    from freertos.backtrace.scheduler_seed_riscv import build_riscv_stage_seed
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


# ---------------------------------------------------------------------------
# Armv8-M Mainline MPU v2 port profiles and scheduler seeds
# ---------------------------------------------------------------------------

from freertos.backtrace.arm_scheduler_specs import (  # noqa: E402
    _MPU_CTRL_ADDRESS,
    _MPU_MAIR0_ADDRESS,
    _MPU_RBAR_ADDRESS,
    _MPU_RNR_ADDRESS,
    _port_spec,
)
from freertos.backtrace.arm_scheduler_switch import SchedulerProfile  # noqa: E402
from freertos.backtrace.unwind import (  # noqa: E402
    ARMV8M_MAINLINE_MPU_FPU,
    ARMV8M_MAINLINE_MPU_INTEGER,
    MpuSyscallContext,
)

_MPU_CACHE_LANES = {
    "arm-cm33-mpu": ("mps2-an521", "mpu"),
    "arm-cm33-mpu-fpu": ("mps2-an505", "mpu-fpu"),
}
_MPU_EXPECTED_STAGES = (
    ("pendsv_entry", "pendsv-entry", "old", "live-frame"),
    ("pendsv_save_pending", "pendsv-save-pending", "old", "live-frame"),
    ("pendsv_save_partial", "pendsv-save-partial", "old", "saved-tcb-partial"),
    ("pendsv_writeback", "pendsv-writeback", "old", "saved-tcb"),
    ("pendsv_switch_call", "pendsv-switch-call", "old", "saved-tcb"),
    ("pendsv_after_switch", "pendsv-after-switch", "new", "saved-tcb"),
    ("pendsv_program_mpu", "pendsv-program-mpu", "new", "saved-tcb"),
    ("pendsv_restore_context", "pendsv-restore-context", "new", "saved-tcb"),
    ("pendsv_select", "pendsv-select", "new", "saved-tcb"),
    ("pendsv_saved_sp", "pendsv-saved-sp", "new", "saved-tcb"),
    (
        "pendsv_restored_pending_psp",
        "pendsv-restore-general-regs",
        "new",
        "saved-tcb",
    ),
    (
        "pendsv_restore_context_done",
        "pendsv-restore-context-done",
        "new",
        "saved-tcb",
    ),
    ("pendsv_exception_return", "pendsv-exception-return", "new", "live-frame-new"),
    ("svc_entry", "svc-entry", "new", "first-start-saved"),
    ("svc_saved_sp", "svc-saved-sp", "new", "first-start-saved"),
    (
        "svc_restored_pending_psp",
        "svc-restore-general-regs",
        "new",
        "first-start-saved",
    ),
    (
        "svc_restore_context_done",
        "svc-restore-context-done",
        "new",
        "first-start-saved",
    ),
    ("svc_psp_written", "svc-psp-written", "new", "first-start-live"),
    ("svc_exception_return", "svc-exception-return", "new", "first-start-live"),
)


def _mpu_cache_elf(port_name: str) -> ElfImage:
    target, variant = _MPU_CACHE_LANES[port_name]
    path = (
        fixture_cache_root() / "freertos" / target / "11.3.1" / variant / "freertos.elf"
    )
    if not path.is_file():
        pytest.skip(f"cached {target}/{variant} fixture not built")
    image = ElfImage.from_path(path)
    assert image is not None
    return image


@pytest.mark.parametrize("port_name", tuple(_MPU_CACHE_LANES))
def test_cached_cm33_mpu_profiles_and_stages(port_name):
    image = _mpu_cache_elf(port_name)
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    expected_profile = (
        "freertos/armv8-m.mainline/arm-cm33-mpu-fpu-pendsv-v1"
        if port_name == "arm-cm33-mpu-fpu"
        else "freertos/armv8-m.mainline/arm-cm33-mpu-pendsv-v1"
    )
    assert profile.port == port_name
    assert profile.profile_id == expected_profile
    assert profile.context_in_tcb is True
    assert profile.mpu_regions == 8
    assert profile.is_smp is False
    assert profile.svc_symbol == "vRestoreContextOfFirstTask"
    assert profile.start_first_symbol == "vStartFirstTask"
    assert profile.switch_static_reason == "ok"
    assert profile.switch_update is not None
    assert profile.switch_after_update is not None
    assert profile.switch_after_update == profile.switch_update + 2
    for attribute, name, owner, seed in _MPU_EXPECTED_STAGES:
        address = getattr(profile, attribute)
        assert address is not None, attribute
        assert classify_stage(profile, address) == SchedulerStage(
            name, owner, seed, address
        )
    assert classify_stage(profile, profile.switch_entry) == SchedulerStage(
        "switch-entry", "old", "saved-tcb", profile.switch_entry
    )
    assert classify_stage(profile, profile.switch_update) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_update
    )
    assert classify_stage(profile, profile.switch_after_update) == SchedulerStage(
        "switch-after-update", "new", "saved-tcb", profile.switch_after_update
    )
    assert classify_stage(profile, profile.start_first_svc) == SchedulerStage(
        "start-first-svc-pending", "pending", "none", profile.start_first_svc
    )
    ambiguous = classify_stage(profile, profile.pendsv_entry + 4)
    assert isinstance(ambiguous, str) and ambiguous.startswith(
        "scheduler-stage-ambiguous:"
    )
    assert profile.pendsv_save_partial is not None
    partial = classify_stage(profile, profile.pendsv_save_partial + 2)
    assert partial == SchedulerStage(
        "pendsv-save-partial",
        "old",
        "saved-tcb-partial",
        profile.pendsv_save_partial + 2,
    )


@pytest.mark.parametrize("port_name", tuple(_MPU_CACHE_LANES))
def test_cm33_mpu_port_specs_support_sixteen_region_blocks(port_name):
    spec8 = _port_spec(port_name, 0x10000100, regions=8)
    spec16 = _port_spec(port_name, 0x10000100, regions=16)
    assert spec8.pendsv_program_mpu_idx is not None
    assert spec8.pendsv_restore_context_idx is not None
    assert spec8.pendsv_restore_context_done_idx is not None
    assert spec8.pendsv_restore_context_done_idx is not None
    assert spec8.pendsv_restore_context_done_idx is not None
    assert spec16.pendsv_program_mpu_idx is not None
    assert spec16.pendsv_restore_context_idx is not None
    assert spec16.pendsv_restore_context_done_idx is not None
    assert spec16.svc_restore_context_done_idx is not None
    assert spec8.svc_restore_context_done_idx is not None
    assert spec8.mpu_regions == 8 and spec16.mpu_regions == 16
    assert len(spec16.pendsv_expected) == len(spec8.pendsv_expected) + 8
    assert len(spec16.svc_expected) == len(spec8.svc_expected) + 8
    for spec in (spec8, spec16):
        for expected in (spec.pendsv_expected, spec.svc_expected):
            rnr_numbers = [
                operands["imm"]
                for mnemonic, operands in expected
                if mnemonic == "mov_imm" and operands.get("rd") == 3
            ]
            assert rnr_numbers == ([4] if spec.mpu_regions == 8 else [4, 8, 12])
        seen_literals = set(spec.pendsv_extra_literals)
        assert (min(spec.pendsv_extra_literals)[0], _MPU_CTRL_ADDRESS) in seen_literals
    assert spec16.pendsv_restore_context_idx == spec8.pendsv_restore_context_idx + 8
    assert spec16.pendsv_exception_return_idx == spec8.pendsv_exception_return_idx + 8
    assert spec16.svc_exception_return_idx == spec8.svc_exception_return_idx + 8
    assert spec8.pendsv_tcb_literals == (
        0,
        spec8.pendsv_program_mpu_idx,
        spec8.pendsv_restore_context_idx,
    )
    assert spec16.pendsv_tcb_literals == (
        0,
        spec16.pendsv_program_mpu_idx,
        spec16.pendsv_restore_context_idx,
    )
    assert spec8.svc_tcb_literals == (0, 23)
    assert spec16.svc_tcb_literals == (0, 31)
    assert spec8.pendsv_extra_literals == (
        (spec8.pendsv_program_mpu_idx + 3, _MPU_CTRL_ADDRESS),
        (spec8.pendsv_program_mpu_idx + 9, _MPU_MAIR0_ADDRESS),
        (spec8.pendsv_program_mpu_idx + 12, _MPU_RNR_ADDRESS),
        (spec8.pendsv_program_mpu_idx + 13, _MPU_RBAR_ADDRESS),
        (
            spec8.pendsv_program_mpu_idx + 18,
            _MPU_CTRL_ADDRESS,
        ),
    )
    assert spec8.svc_extra_literals == (
        (3, _MPU_CTRL_ADDRESS),
        (9, _MPU_MAIR0_ADDRESS),
        (12, _MPU_RNR_ADDRESS),
        (13, _MPU_RBAR_ADDRESS),
        (18, _MPU_CTRL_ADDRESS),
    )
    assert spec16.svc_extra_literals[-1] == (26, _MPU_CTRL_ADDRESS)
    assert spec8.svc_restore_context_done_idx == 33
    assert spec16.svc_restore_context_done_idx == 41


def test_mpu_port_selection_rejects_v1_combined_and_missing_tcb():
    from freertos.backtrace.arm_scheduler_switch import _select_port

    restore_mpu = bytes.fromhex("004a1068bff35f8f")
    start_literal = bytes.fromhex("0048")
    start_address = 0x1000 + len(restore_mpu) + 16
    base = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(
            ElfSection(
                ".text",
                0x1000,
                restore_mpu + b"\x00\xbf" * 8 + start_literal,
                SHF_EXECINSTR,
                1,
            ),
        ),
        symbols=(
            CodeSymbol("vRestoreContextOfFirstTask", 0x1000, len(restore_mpu)),
            CodeSymbol("vStartFirstTask", start_address, len(start_literal)),
        ),
        anchors=(("pxCurrentTCB", 0x28000114),),
    )
    assert _select_port(base) == "arm-cm33-mpu-v1"
    assert build_profile(base) == (None, "scheduler-profile-unsupported-mpu-v1")

    v2 = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=base.sections,
        symbols=base.symbols,
        anchors=(
            ("pxCurrentTCB", 0x28000114),
            ("vSystemCallEnter", 0x2000),
            ("vRequestSystemCallExit", 0x2004),
        ),
    )
    assert _select_port(v2) == "arm-cm33-mpu"

    missing_tcb = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=base.sections,
        symbols=base.symbols,
        anchors=(("vSystemCallEnter", 0x2000), ("vRequestSystemCallExit", 0x2004)),
    )
    assert _select_port(missing_tcb) == "arm-cm33-mpu-missing-tcb"
    assert build_profile(missing_tcb) == (
        None,
        "scheduler-profile-symbol-missing:pxCurrentTCB",
    )

    combined = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=base.sections,
        symbols=base.symbols,
        anchors=(
            ("pxCurrentTCBs", 0x28000114),
            ("vSystemCallEnter", 0x2000),
            ("vRequestSystemCallExit", 0x2004),
        ),
    )
    assert _select_port(combined) == "arm-cm33-mpu-smp"
    assert build_profile(combined) == (
        None,
        "scheduler-profile-symbol-conflict:combined-smp-mpu",
    )


class _MpuMemory:
    def __init__(self):
        self.words: dict[int, int] = {}

    def word(self, address: int, value: int) -> None:
        self.words[address] = value & 0xFFFFFFFF

    def read(self, address: int, size: int) -> bytes | None:
        if size != 4 or address not in self.words:
            return None
        return self.words[address].to_bytes(4, "little")


_MPU_CTX_LOW = 0x20001000
_MPU_CTX_HIGH = _MPU_CTX_LOW + 216
_MPU_TASK_LOW = 0x28000000
_MPU_TASK_HIGH = 0x28001000
_MPU_PSP = _MPU_TASK_HIGH - 0x200
_MPU_TCB = 0x20002000
_MPU_ENTRY = 0x10001234
_MPU_EXIT = 0x10009999
_MPU_MSP = 0x20004000
_MPU_INITIAL = (
    0x04040404,
    0x05050505,
    0x06060606,
    0x07070707,
    0x08080808,
    0x09090909,
    0x10101010,
    0x11111111,
)


def _mpu_profile(*, fpu: bool = False) -> SchedulerProfile:
    return SchedulerProfile(
        profile_id=("test-mpu-fpu" if fpu else "test-mpu"),
        fingerprint="mpufp",
        port="arm-cm33-mpu-fpu" if fpu else "arm-cm33-mpu",
        pendsv_start=0x1000,
        pendsv_end=0x1100,
        svc_start=0x2000,
        svc_end=0x2100,
        start_first_start=0x3000,
        start_first_end=0x3100,
        switch_start=0x4000,
        switch_end=0x4100,
        pendsv_entry=0x1000,
        pendsv_save_pending=0x1010,
        pendsv_save_written=None,
        pendsv_writeback=0x1040,
        pendsv_switch_call=0x1050,
        pendsv_after_switch=0x1060,
        pendsv_select=0x1090,
        pendsv_saved_sp=0x10A0,
        pendsv_restored_pending_psp=0x10B0,
        pendsv_psp_written=None,
        pendsv_exception_return=0x10D0,
        svc_entry=0x2000,
        svc_saved_sp=0x2020,
        svc_restored_pending_psp=0x2030,
        svc_psp_written=0x2050,
        svc_exception_return=0x2060,
        start_first_svc=0x3000,
        switch_entry=0x4000,
        switch_update=0x4020,
        switch_after_update=0x4024,
        switch_return=0x1060,
        px_current_tcb=0x28000114,
        context_in_tcb=True,
        mpu_regions=8,
        pendsv_save_partial=0x1020,
        pendsv_program_mpu=0x1070,
        pendsv_restore_context=0x1080,
        pendsv_restore_context_done=0x10C0,
        svc_restore_context_done=0x2040,
        switch_spans=((0x4000, 0x4100),),
    )


def _write_mpu_context(
    memory: _MpuMemory,
    top: int,
    *,
    r4vals: tuple[int, ...] = tuple(0x40 + index for index in range(8)),
    psp: int = _MPU_PSP,
    psplim: int = _MPU_TASK_LOW,
    exc: int = 0xFFFFFFFD,
    pc: int = _MPU_ENTRY,
    lr: int = _MPU_EXIT,
    xpsr: int = 0x01000000,
) -> None:
    for index, value in enumerate(r4vals):
        memory.word(top - 80 + index * 4, value)
    for index in range(5):
        memory.word(top - 48 + index * 4, 0x100 + index)
    memory.word(top - 28, lr)
    memory.word(top - 24, pc)
    memory.word(top - 20, xpsr)
    memory.word(top - 16, psp)
    memory.word(top - 12, psplim)
    memory.word(top - 4, exc)


def _write_mpu_hw_frame(
    memory: _MpuMemory,
    base: int = _MPU_PSP,
    *,
    pc: int = _MPU_ENTRY,
    lr: int = _MPU_EXIT,
    xpsr: int = 0x01000000,
) -> None:
    for index, value in enumerate((0x200, 0x201, 0x202, 0x203, 0x212)):
        memory.word(base + index * 4, value)
    memory.word(base + 20, lr)
    memory.word(base + 24, pc)
    memory.word(base + 28, xpsr)


def _mpu_registers(
    r4vals: tuple[int, ...] = tuple(0x40 + index for index in range(8)),
    *,
    lr: int = 0xFFFFFFFD,
    overrides: dict[int, int] | None = None,
) -> dict[int, int]:
    registers = {register: r4vals[register - 4] for register in range(4, 12)}
    registers.update(
        {0: 0, 1: 0, 2: _MPU_PSP, 3: 0, 12: 0, 13: _MPU_MSP, 14: lr, 15: _MPU_ENTRY}
    )
    if overrides:
        registers.update(overrides)
    return registers


def _mpu_build(
    profile,
    stage: SchedulerStage,
    memory: _MpuMemory,
    registers: dict[int, int],
    *,
    context=ARMV8M_MAINLINE_MPU_INTEGER,
    fpu_context=None,
    task_top: int | None = None,
    task_low: int = _MPU_TASK_LOW,
    task_high: int = _MPU_TASK_HIGH,
    psp: int = _MPU_PSP,
    msp: int = _MPU_MSP,
    xpsr: int = 0x0100000E,
    context_low: int | None = _MPU_CTX_LOW,
    context_high: int | None = _MPU_CTX_HIGH,
    live_psplim: int | None = _MPU_TASK_LOW,
    syscall: MpuSyscallContext | None = None,
    current_tcb: int = _MPU_TCB,
):
    return build_stage_seed(
        profile,
        stage,
        read=memory.read,
        context=context,
        task_tcb=_MPU_TCB,
        task_top=_MPU_CTX_LOW + 80 if task_top is None else task_top,
        task_low=task_low,
        task_high=task_high,
        psp=psp,
        msp=msp,
        registers=registers,
        xpsr=xpsr,
        stkalign=True,
        current_tcb=current_tcb,
        exit_pc=_MPU_EXIT,
        is_entry=lambda address: address == _MPU_ENTRY,
        fpu_context=fpu_context,
        live_psplim=live_psplim,
        context_low=context_low,
        context_high=context_high,
        syscall=syscall,
    )


def test_cm33_mpu_saved_tcb_and_live_stage_seeds():
    profile = _mpu_profile()
    memory = _MpuMemory()
    _write_mpu_context(memory, _MPU_CTX_LOW + 80)
    _write_mpu_hw_frame(memory)
    registers = _mpu_registers()

    saved_stages = (
        SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
        SchedulerStage("pendsv-switch-call", "old", "saved-tcb", 0x1050),
        SchedulerStage("pendsv-program-mpu", "new", "saved-tcb", 0x1070),
        SchedulerStage("pendsv-restore-context", "new", "saved-tcb", 0x1080),
        SchedulerStage("pendsv-select", "new", "saved-tcb", 0x1090),
        SchedulerStage("pendsv-saved-sp", "new", "saved-tcb", 0x10A0),
        SchedulerStage("pendsv-restore-general-regs", "new", "saved-tcb", 0x10B0),
        SchedulerStage("pendsv-restore-context-done", "new", "saved-tcb", 0x10C0),
    )
    for stage in saved_stages:
        overrides: dict[int, int] = {}
        if stage.name == "pendsv-select":
            overrides[0] = _MPU_TCB
        if stage.name == "pendsv-saved-sp":
            overrides[1] = _MPU_CTX_LOW + 80
        seed = _mpu_build(profile, stage, memory, _mpu_registers(overrides=overrides))
        assert not isinstance(seed, str), (stage.name, seed)
        assert seed.seed.source == "saved"
        assert seed.seed.pc == _MPU_ENTRY
        assert seed.seed.sp == _MPU_PSP + 32
        assert [seed.seed.regs[register] for register in range(4, 12)] == [
            0x40 + index for index in range(8)
        ]

    for stage in (
        SchedulerStage("switch-entry", "old", "saved-tcb", 0x4000),
        SchedulerStage("switch-before-update", "old", "saved-tcb", 0x4020),
        SchedulerStage("switch-after-update", "new", "saved-tcb", 0x4024),
    ):
        registers_for_switch = _mpu_registers(overrides={14: profile.switch_return | 1})
        seed = _mpu_build(profile, stage, memory, registers_for_switch)
        assert not isinstance(seed, str), (stage.name, seed)
        assert seed.seed.pc == _MPU_ENTRY

    for stage in (
        SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
        SchedulerStage("pendsv-save-pending", "old", "live-frame", 0x1010),
    ):
        seed = _mpu_build(profile, stage, memory, registers)
        assert not isinstance(seed, str), (stage.name, seed)
        assert seed.seed.source == "current"
        assert seed.seed.sp == _MPU_PSP + 32
        assert seed.seed.regs[4] == 0x40

    partial_memory = _MpuMemory()
    for index, value in enumerate(_MPU_INITIAL):
        partial_memory.word(_MPU_CTX_LOW + index * 4, value)
    _write_mpu_hw_frame(partial_memory)
    clobbered = _mpu_registers(tuple(0xDEAD0000 + index for index in range(8)))
    partial = _mpu_build(
        profile,
        SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
        partial_memory,
        clobbered,
        task_top=_MPU_CTX_LOW,
    )
    assert not isinstance(partial, str), partial
    assert partial.seed.source == "current"
    assert [partial.seed.regs[register] for register in range(4, 12)] == list(
        _MPU_INITIAL
    )
    assert partial.seed.sp == _MPU_PSP + 32

    live_new = _mpu_build(
        profile,
        SchedulerStage("pendsv-exception-return", "new", "live-frame-new", 0x10D0),
        partial_memory,
        registers,
    )
    assert not isinstance(live_new, str), live_new
    assert live_new.seed.source == "current"
    assert live_new.seed.pc == _MPU_ENTRY


def test_cm33_mpu_first_start_and_incoming_unstarted_proofs():
    profile = _mpu_profile()
    saved_memory = _MpuMemory()
    _write_mpu_context(
        saved_memory,
        _MPU_CTX_LOW + 80,
        r4vals=_MPU_INITIAL,
        pc=_MPU_ENTRY | 1,
        lr=_MPU_EXIT | 1,
    )
    _write_mpu_hw_frame(saved_memory, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT | 1)

    for name, seed_kind, pc in (
        ("svc-entry", "first-start-saved", 0x2000),
        ("svc-saved-sp", "first-start-saved", 0x2020),
        ("svc-restore-general-regs", "first-start-saved", 0x2030),
        ("svc-restore-context-done", "first-start-saved", 0x2040),
        ("svc-psp-written", "first-start-live", 0x2050),
        ("svc-exception-return", "first-start-live", 0x2060),
    ):
        stage = SchedulerStage(name, "new", seed_kind, pc)
        registers = _mpu_registers(
            _MPU_INITIAL if seed_kind == "first-start-live" else tuple(range(8)),
            lr=0xFFFFFFFD,
            overrides={13: _MPU_MSP},
        )
        seed = _mpu_build(
            profile,
            stage,
            saved_memory,
            registers,
            xpsr=0x0100000B,
        )
        assert not isinstance(seed, str), (name, seed)
        assert seed.seed.source == "unstarted"
        assert seed.seed.pc == _MPU_ENTRY
        assert seed.seed.root_pc == _MPU_ENTRY
        assert seed.seed.root_reason == "task-entry"

    incoming = _mpu_build(
        profile,
        SchedulerStage("pendsv-exception-return", "new", "live-frame-new", 0x10D0),
        saved_memory,
        _mpu_registers(_MPU_INITIAL, overrides={13: _MPU_MSP}),
    )
    assert not isinstance(incoming, str), incoming
    assert incoming.seed.source == "unstarted"
    assert incoming.seed.root_reason == "task-entry"

    saved_incoming = _mpu_build(
        profile,
        SchedulerStage("pendsv-after-switch", "new", "saved-tcb", 0x1060),
        saved_memory,
        _mpu_registers(tuple(range(8))),
    )
    assert not isinstance(saved_incoming, str), saved_incoming
    assert saved_incoming.seed.source == "unstarted"


def test_cm33_mpu_seed_fail_closed_negatives():
    profile = _mpu_profile()
    memory = _MpuMemory()
    _write_mpu_context(memory, _MPU_CTX_LOW + 80)
    _write_mpu_hw_frame(memory)

    # Missing TCB context bounds.
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            memory,
            _mpu_registers(),
            context_low=None,
            context_high=None,
        )
        == "context-bounds-unavailable"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
            memory,
            _mpu_registers(lr=0x10001235),
            context_low=None,
            context_high=None,
            xpsr=0x0100000B,
        )
        == "context-bounds-unavailable"
    )

    # Invalid saved EXC_RETURN slot and missing context frame slots.
    bad_exc = _MpuMemory()
    _write_mpu_context(bad_exc, _MPU_CTX_LOW + 80, exc=0xFFFFFFF0)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            bad_exc,
            _mpu_registers(),
        )
        == "scheduler-context-exc-return-unproven"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            _MpuMemory(),
            _mpu_registers(),
        )
        == "scheduler-context-exc-return-unproven"
    )
    empty_frame = _MpuMemory()
    empty_frame.word(_MPU_CTX_LOW + 80 - 4, 0xFFFFFFFD)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            empty_frame,
            _mpu_registers(),
        )
        == "scheduler-context-unreadable"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            memory,
            _mpu_registers(),
            context_low=_MPU_CTX_LOW + 40,
            context_high=_MPU_CTX_LOW + 100,
        )
        == "scheduler-context-outside-bounds"
    )

    # Old-owner saved PSP must match the live PSP; new-owner stage registers.
    bad_psp = _MpuMemory()
    _write_mpu_context(bad_psp, _MPU_CTX_LOW + 80, psp=_MPU_PSP + 0x40)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            bad_psp,
            _mpu_registers(),
        )
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-select", "new", "saved-tcb", 0x1090),
            memory,
            _mpu_registers(),
        )
        == "scheduler-new-tcb-inconsistent"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-saved-sp", "new", "saved-tcb", 0x10A0),
            memory,
            _mpu_registers(),
        )
        == "scheduler-new-tcb-inconsistent"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            memory,
            _mpu_registers(),
            current_tcb=_MPU_TCB + 4,
        )
        == "scheduler-current-tcb-mismatch"
    )

    # Live-frame failures.
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
            memory,
            _mpu_registers(lr=0x10001235),
        )
        == "exception-return-illegal"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
            memory,
            _mpu_registers(),
            psp=_MPU_TASK_HIGH - 4,
        )
        == "scheduler-frame-outside-task-stack"
    )
    bad_frame = _MpuMemory()
    _write_mpu_context(bad_frame, _MPU_CTX_LOW + 80)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
            bad_frame,
            _mpu_registers(),
        )
        == "scheduler-context-unreadable"
    )

    # Partial-save failures.
    partial_memory = _MpuMemory()
    for index, value in enumerate(_MPU_INITIAL):
        partial_memory.word(_MPU_CTX_LOW + index * 4, value)
    _write_mpu_hw_frame(partial_memory)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
            partial_memory,
            _mpu_registers(),
            task_top=_MPU_CTX_HIGH,
        )
        == "scheduler-saved-context-unavailable"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
            _MpuMemory(),
            _mpu_registers(),
            task_top=_MPU_CTX_LOW,
        )
        == "scheduler-context-unreadable"
    )

    # First-start proof failures.
    initial = _MpuMemory()
    _write_mpu_context(
        initial,
        _MPU_CTX_LOW + 80,
        r4vals=_MPU_INITIAL,
        pc=_MPU_ENTRY | 1,
        lr=_MPU_EXIT | 1,
    )
    _write_mpu_hw_frame(initial, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT | 1)
    initial_seed = _mpu_build(
        profile,
        SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
        initial,
        _mpu_registers(lr=0x10001235),
        xpsr=0x0100000B,
    )
    assert not isinstance(initial_seed, str), initial_seed
    assert initial_seed.seed.source == "unstarted"
    wrong_entry_memory = _MpuMemory()
    _write_mpu_context(
        wrong_entry_memory,
        _MPU_CTX_LOW + 80,
        r4vals=_MPU_INITIAL,
        pc=_MPU_ENTRY + 2,
        lr=_MPU_EXIT,
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
            wrong_entry_memory,
            _mpu_registers(lr=0x10001235),
            xpsr=0x0100000B,
        )
        == "scheduler-first-start-entry-unproven"
    )
    wrong_context = _MpuMemory()
    _write_mpu_context(
        wrong_context,
        _MPU_CTX_LOW + 80,
        r4vals=tuple(range(8)),
        pc=_MPU_ENTRY,
        lr=_MPU_EXIT,
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
            wrong_context,
            _mpu_registers(lr=0x10001235),
            xpsr=0x0100000B,
        )
        == "scheduler-first-start-context-unproven"
    )
    first_start_live = _mpu_build(
        profile,
        SchedulerStage("svc-psp-written", "new", "first-start-live", 0x2050),
        initial,
        _mpu_registers(_MPU_INITIAL, lr=0xFFFFFFFD),
        xpsr=0x0100000B,
    )
    assert not isinstance(first_start_live, str)
    assert first_start_live.seed.source == "unstarted"
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-psp-written", "new", "first-start-live", 0x2050),
            initial,
            _mpu_registers(tuple(range(8)), lr=0xFFFFFFFD),
            xpsr=0x0100000B,
        )
        == "scheduler-first-start-context-unproven"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-exception-return", "new", "first-start-live", 0x2060),
            initial,
            _mpu_registers(_MPU_INITIAL, lr=0xFFFFFFED),
            context=ARMV8M_MAINLINE_MPU_FPU,
            xpsr=0x0100000B,
        )
        == "scheduler-exception-return-unproven"
    )


def test_cm33_mpu_syscall_scheduler_seed_validation():
    profile = _mpu_profile()
    syscall = MpuSyscallContext(
        syscall_low=0x20005000,
        syscall_high=0x20005200,
        pul_task_stack=0x28000C00,
        entry_lr=0x10001235,
        entry_psplim=_MPU_TASK_LOW + 0x20,
        has_padding=False,
    )
    memory = _MpuMemory()
    syscall_frame = 0x20005080
    _write_mpu_context(
        memory,
        _MPU_CTX_LOW + 80,
        psp=syscall_frame,
        psplim=0x20005000,
    )
    _write_mpu_hw_frame(memory, base=syscall_frame)
    seed = _mpu_build(
        profile,
        SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
        memory,
        _mpu_registers(),
        psp=syscall_frame,
        live_psplim=0x20005000,
        syscall=syscall,
    )
    assert not isinstance(seed, str), seed
    assert seed.seed.sp == syscall_frame + 32

    live_memory = _MpuMemory()
    _write_mpu_hw_frame(live_memory, base=syscall_frame)
    live = _mpu_build(
        profile,
        SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
        live_memory,
        _mpu_registers(),
        psp=syscall_frame,
        live_psplim=0x20005000,
        syscall=syscall,
    )
    assert not isinstance(live, str), live
    assert live.seed.sp == syscall_frame + 32

    padded = MpuSyscallContext(
        syscall_low=syscall.syscall_low,
        syscall_high=syscall.syscall_high,
        pul_task_stack=syscall.pul_task_stack,
        entry_lr=syscall.entry_lr,
        entry_psplim=syscall.entry_psplim,
        has_padding=True,
    )
    for bad_syscall, live_psplim in (
        (
            MpuSyscallContext(**{**syscall.__dict__, "pul_task_stack": 0x30000000}),
            0x20005000,
        ),
        (
            MpuSyscallContext(
                **{**syscall.__dict__, "entry_psplim": _MPU_TASK_LOW - 0x100}
            ),
            0x20005000,
        ),
        (syscall, 0x20004F00),
    ):
        refusal = _mpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
            live_memory,
            _mpu_registers(),
            psp=syscall_frame,
            live_psplim=live_psplim,
            syscall=bad_syscall,
        )
        assert refusal == "unsupported-extension-context", refusal
    ok_padded = _mpu_build(
        profile,
        SchedulerStage("pendsv-entry", "old", "live-frame", 0x1000),
        live_memory,
        _mpu_registers(),
        psp=syscall_frame,
        live_psplim=0x20005000,
        syscall=padded,
    )
    assert not isinstance(ok_padded, str), ok_padded

    partial_memory = _MpuMemory()
    for index, value in enumerate(_MPU_INITIAL):
        partial_memory.word(_MPU_CTX_LOW + index * 4, value)
    _write_mpu_hw_frame(partial_memory, base=syscall_frame)
    partial = _mpu_build(
        profile,
        SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
        partial_memory,
        _mpu_registers(),
        task_top=_MPU_CTX_LOW,
        psp=syscall_frame,
        live_psplim=0x20005000,
        syscall=syscall,
    )
    assert not isinstance(partial, str), partial
    assert partial.seed.sp == syscall_frame + 32


def test_cm33_mpu_switch_runtime_stage_and_bounds():
    profile = _mpu_profile()
    top = _MPU_CTX_LOW + 80
    memory = _MpuMemory()
    _write_mpu_context(memory, top)
    common: dict[str, Any] = {
        "elf": object(),
        "metadata": None,
        "read": memory.read,
        "context": ARMV8M_MAINLINE_MPU_INTEGER,
        "fpu_context": None,
        "task_tcb": _MPU_TCB,
        "task_top": top,
        "task_low": _MPU_TASK_LOW,
        "task_high": _MPU_TASK_HIGH,
        "msp": _MPU_MSP,
        "registers": {13: _MPU_MSP, 14: profile.pendsv_after_switch | 1},
        "xpsr": 0x0100000E,
        "stkalign": True,
        "current_tcb": _MPU_TCB,
        "irq_low": _MPU_MSP - 0x100,
        "irq_high": _MPU_MSP + 0x100,
        "exit_pc": _MPU_EXIT,
        "is_entry": lambda address: address == _MPU_ENTRY,
        "context_low": _MPU_CTX_LOW,
        "context_high": _MPU_CTX_HIGH,
    }
    assert resolve_arm_switch_runtime_stage(
        profile,
        profile.switch_entry,
        psp=_MPU_PSP,
        **common,
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_entry
    )
    after_memory = _MpuMemory()
    _write_mpu_context(after_memory, top, psp=_MPU_PSP + 0x40)
    after_common = {**common, "read": after_memory.read}
    assert resolve_arm_switch_runtime_stage(
        profile,
        profile.switch_entry,
        psp=_MPU_PSP,
        **after_common,
    ) == SchedulerStage("switch-after-update", "new", "saved-tcb", profile.switch_entry)
    assert (
        resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "context_low": None},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    bad_memory = _MpuMemory()
    _write_mpu_context(bad_memory, top, exc=0xFFFFFFF0)
    assert (
        resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "read": bad_memory.read},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    extended_memory = _MpuMemory()
    _write_mpu_context(extended_memory, top, exc=0xFFFFFFED)
    assert (
        resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "read": extended_memory.read},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    missing_psp = _MpuMemory()
    missing_psp.word(top - 4, 0xFFFFFFFD)
    assert (
        resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "read": missing_psp.read},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    syscall = MpuSyscallContext(
        syscall_low=0x20005000,
        syscall_high=0x20005200,
        pul_task_stack=0x28000C00,
        entry_lr=0x10001235,
        entry_psplim=_MPU_TASK_LOW,
        has_padding=False,
    )
    syscall_memory = _MpuMemory()
    _write_mpu_context(
        syscall_memory,
        top,
        psp=0x20005080,
        psplim=0x20005000,
    )
    assert resolve_arm_switch_runtime_stage(
        profile,
        profile.switch_entry,
        psp=0x20005080,
        **{**common, "read": syscall_memory.read, "syscall": syscall},
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_entry
    )
    incomplete_before = _MpuMemory()
    incomplete_before.word(top - 4, 0xFFFFFFFD)
    incomplete_before.word(top - 16, _MPU_PSP)
    assert (
        resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "read": incomplete_before.read},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    incomplete_after = _MpuMemory()
    incomplete_after.word(top - 4, 0xFFFFFFFD)
    incomplete_after.word(top - 16, _MPU_PSP + 0x40)
    assert (
        resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "read": incomplete_after.read},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )


def test_cm33_mpu_frame_restored_sp_and_hardware_seed_guards():
    from dataclasses import replace as dc_replace

    from freertos.backtrace.scheduler_seed_arm import (
        _frame_restored_sp,
        _mpu_hardware_seed,
        _saved_seed,
    )

    context = ARMV8M_MAINLINE_MPU_INTEGER
    top = _MPU_CTX_LOW + 80
    memory = _MpuMemory()
    _write_mpu_context(memory, top)
    base_kwargs = {
        "top": top,
        "context": context,
        "frame_xpsr": 0x01000000,
        "stkalign": True,
        "hardware_frame": True,
        "low": _MPU_TASK_LOW,
        "high": _MPU_TASK_HIGH,
        "read": memory.read,
        "context_low": _MPU_CTX_LOW,
        "context_high": _MPU_CTX_HIGH,
    }
    assert _frame_restored_sp(
        **{**base_kwargs, "context": replace_status_none(context)}
    ) == (None, "scheduler-frame-layout-unproven")
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "context": dc_replace(context, sp_slot_bias=36),
        }
    ) == (None, "scheduler-frame-layout-unproven")
    assert _frame_restored_sp(**{**base_kwargs, "context_low": None}) == (
        None,
        "scheduler-frame-layout-unproven",
    )
    assert _frame_restored_sp(**{**base_kwargs, "read": None}) == (
        None,
        "scheduler-frame-layout-unproven",
    )
    assert _frame_restored_sp(**{**base_kwargs, "read": _MpuMemory().read}) == (
        None,
        "scheduler-context-unreadable",
    )

    # hardware_frame=False alignment and bounds failures.
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "context": ARMV8M_MAINLINE_MPU_FPU,
            "frame_xpsr": 0x01000200,
            "hardware_frame": False,
        }
    ) == (None, "exception-frame-alignment-invalid")
    outside_psp = _MpuMemory()
    _write_mpu_context(outside_psp, top, psp=_MPU_TASK_HIGH - 8)
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "read": outside_psp.read,
            "hardware_frame": False,
        }
    ) == (None, "scheduler-frame-outside-task-stack")

    # hardware_frame=True failures: PSP bounds, alignment, alignment bit, SP.
    outside_frame = _MpuMemory()
    _write_mpu_context(outside_frame, top, psp=_MPU_TASK_HIGH - 8)
    assert _frame_restored_sp(**{**base_kwargs, "read": outside_frame.read}) == (
        None,
        "scheduler-frame-outside-task-stack",
    )
    misaligned = _MpuMemory()
    _write_mpu_context(misaligned, top, psp=_MPU_PSP + 4)
    assert _frame_restored_sp(**{**base_kwargs, "read": misaligned.read}) == (
        None,
        "exception-frame-alignment-invalid",
    )
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "read": misaligned.read,
            "stkalign": False,
        }
    ) == (_MPU_PSP + 4 + 32, "ok")
    misaligned2 = _MpuMemory()
    _write_mpu_context(misaligned2, top, psp=_MPU_PSP + 2)
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "read": misaligned2.read,
            "stkalign": False,
            "context": context,
        }
    ) == (None, "exception-frame-alignment-invalid")
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "read": misaligned.read,
            "stkalign": False,
            "frame_xpsr": 0x01000200,
            "context": context,
        }
    ) == (None, "exception-frame-alignment-invalid")
    near_top = _MpuMemory()
    _write_mpu_context(near_top, top, psp=_MPU_TASK_HIGH - 32)
    assert _frame_restored_sp(
        **{
            **base_kwargs,
            "read": near_top.read,
            "frame_xpsr": 0x01000200,
        }
    ) == (None, "scheduler-frame-outside-task-stack")

    def _hw(lr=0xFFFFFFFD, psp=_MPU_PSP, mem=None, **kwargs):
        return _mpu_hardware_seed(
            lr=lr,
            core={register: 0x40 + register - 4 for register in range(4, 12)},
            context=context,
            psp=psp,
            read=(mem or memory).read,
            stkalign=True,
            low=_MPU_TASK_LOW,
            high=_MPU_TASK_HIGH,
            source="current",
            **kwargs,
        )

    assert _hw(lr=0x10001235) == (None, None, "scheduler-fpu-context-unproven")
    assert _hw(psp=_MPU_TASK_HIGH - 4) == (
        None,
        None,
        "scheduler-frame-outside-task-stack",
    )
    slow_mem = _MpuMemory()
    _write_mpu_hw_frame(slow_mem, xpsr=0x01000000)
    assert _mpu_hardware_seed(
        lr=0xFFFFFFFD,
        core={register: 0x40 + register - 4 for register in range(4, 12)},
        context=context,
        psp=_MPU_PSP + 2,
        read=slow_mem.read,
        stkalign=False,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
    ) == (None, None, "exception-frame-alignment-invalid")
    for xpsr, expected in (
        (0x00000000, "scheduler-frame-not-thumb"),
        (0x01000001, "scheduler-frame-ipsr-invalid"),
    ):
        mem = _MpuMemory()
        _write_mpu_hw_frame(mem, xpsr=xpsr)
        assert _hw(mem=mem) == (None, xpsr, expected)
    align_mem = _MpuMemory()
    _write_mpu_hw_frame(align_mem, xpsr=0x01000200)
    assert _mpu_hardware_seed(
        lr=0xFFFFFFFD,
        core={register: 0x40 + register - 4 for register in range(4, 12)},
        context=context,
        psp=_MPU_PSP,
        read=align_mem.read,
        stkalign=False,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
    ) == (None, 0x01000200, "exception-frame-alignment-invalid")
    zero_pc_mem = _MpuMemory()
    _write_mpu_hw_frame(zero_pc_mem, pc=0)
    assert _hw(mem=zero_pc_mem) == (None, 0x01000000, "scheduler-frame-pc-invalid")
    sp_over = _MpuMemory()
    _write_mpu_hw_frame(sp_over, base=_MPU_TASK_HIGH - 32, xpsr=0x01000200)
    assert _hw(mem=sp_over, psp=_MPU_TASK_HIGH - 32) == (
        None,
        0x01000200,
        "scheduler-frame-outside-task-stack",
    )
    assert _hw(mem=align_mem, first_start=True, is_entry=None) == (
        None,
        0x01000200,
        "scheduler-first-start-entry-unproven",
    )
    assert _hw(mem=align_mem, first_start=True, is_entry=lambda _pc: False) == (
        None,
        0x01000200,
        "scheduler-first-start-entry-unproven",
    )
    assert _hw(
        mem=align_mem,
        first_start=True,
        is_entry=lambda _pc: True,
    ) == (None, 0x01000200, "scheduler-first-start-context-unproven")
    initial_mem = _MpuMemory()
    _write_mpu_hw_frame(initial_mem, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT | 1)
    assert _mpu_hardware_seed(
        lr=0xFFFFFFFD,
        core=dict(enumerate(_MPU_INITIAL, start=4)),
        context=context,
        psp=_MPU_PSP,
        read=initial_mem.read,
        stkalign=True,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
        check_initial=True,
        allow_unstarted=False,
        exit_pc=_MPU_EXIT,
        is_entry=lambda _pc: True,
    ) == (None, 0x01000000, "scheduler-unstarted-selection-unproven")
    odd_pc_mem = _MpuMemory()
    _write_mpu_hw_frame(odd_pc_mem, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT)
    assert _hw(mem=odd_pc_mem) == (None, 0x01000000, "scheduler-frame-pc-invalid")

    # Direct _saved_seed guard branches.
    missing_exc = _MpuMemory()
    missing_exc.word(top - 20, 0x01000000)
    assert _saved_seed(
        context=context,
        top=top,
        read=missing_exc.read,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        exit_pc=_MPU_EXIT,
        first_start=False,
        is_entry=None,
        stkalign=True,
        context_low=_MPU_CTX_LOW,
        context_high=_MPU_CTX_HIGH,
    ) == (None, "scheduler-context-unreadable")
    ext_mismatch = _MpuMemory()
    _write_mpu_context(ext_mismatch, top, exc=0xFFFFFFED)
    assert _saved_seed(
        context=context,
        top=top,
        read=ext_mismatch.read,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        exit_pc=_MPU_EXIT,
        first_start=False,
        is_entry=None,
        stkalign=True,
        context_low=_MPU_CTX_LOW,
        context_high=_MPU_CTX_HIGH,
    ) == (None, "scheduler-fpu-context-unproven")
    assert _saved_seed(
        context=context,
        top=top,
        read=memory.read,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        exit_pc=_MPU_EXIT,
        first_start=False,
        is_entry=None,
        stkalign=True,
        context_low=None,
        context_high=_MPU_CTX_HIGH,
    ) == (None, "context-bounds-unavailable")
    bad_exc_memory = _MpuMemory()
    _write_mpu_context(bad_exc_memory, top, exc=0x10000000)
    assert _saved_seed(
        context=context,
        top=top,
        read=bad_exc_memory.read,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        exit_pc=_MPU_EXIT,
        first_start=False,
        is_entry=None,
        stkalign=True,
        context_low=_MPU_CTX_LOW,
        context_high=_MPU_CTX_HIGH,
    ) == (None, "scheduler-context-exc-return-unproven")


def replace_status_none(context):
    from dataclasses import replace

    return replace(context, status_offset=None)


def test_cm33_mpu_build_stage_seed_remaining_fail_closed_branches():
    profile = _mpu_profile()
    memory = _MpuMemory()
    _write_mpu_context(memory, _MPU_CTX_LOW + 80)
    _write_mpu_hw_frame(memory)

    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-entry", "old", "saved-buffer", 0x1000),
            memory,
            _mpu_registers(),
        )
        == "scheduler-stage-ambiguous"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-after-switch", "new", "live-frame-new", 0x1060),
            memory,
            _mpu_registers(lr=0x10001235),
        )
        == "scheduler-fpu-context-unproven"
    )
    partial_memory = _MpuMemory()
    for index, value in enumerate(_MPU_INITIAL):
        partial_memory.word(_MPU_CTX_LOW + index * 4, value)
    _write_mpu_hw_frame(partial_memory)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
            partial_memory,
            _mpu_registers(),
            task_top=_MPU_CTX_LOW,
            context_low=None,
            context_high=None,
        )
        == "context-bounds-unavailable"
    )
    no_frame_memory = _MpuMemory()
    for index, value in enumerate(_MPU_INITIAL):
        no_frame_memory.word(_MPU_CTX_LOW + index * 4, value)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-save-partial", "old", "saved-tcb-partial", 0x1024),
            no_frame_memory,
            _mpu_registers(),
            task_top=_MPU_CTX_LOW,
        )
        == "scheduler-context-unreadable"
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-writeback", "old", "saved-tcb", 0x1040),
            memory,
            _mpu_registers(),
            task_top=0,
        )
        == "scheduler-saved-context-unavailable"
    )
    missing_psp = _MpuMemory()
    for index, value in enumerate(_MPU_INITIAL):
        missing_psp.word(_MPU_CTX_LOW + index * 4, value)
    missing_psp.word(_MPU_CTX_LOW + 80 - 20, 0x01000000)
    missing_psp.word(_MPU_CTX_LOW + 80 - 4, 0xFFFFFFFD)
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
            missing_psp,
            _mpu_registers(lr=0x10001235),
            xpsr=0x0100000B,
        )
        == "scheduler-context-unreadable"
    )
    outside_psp = _MpuMemory()
    _write_mpu_context(
        outside_psp,
        _MPU_CTX_LOW + 80,
        r4vals=_MPU_INITIAL,
        psp=0x1000,
        exc=0xFFFFFFFD,
        pc=_MPU_ENTRY | 1,
        lr=_MPU_EXIT | 1,
    )
    assert (
        _mpu_build(
            profile,
            SchedulerStage("svc-entry", "new", "first-start-saved", 0x2000),
            outside_psp,
            _mpu_registers(lr=0x10001235),
            xpsr=0x0100000B,
        )
        == "scheduler-frame-outside-task-stack"
    )
    empty = _MpuMemory()
    assert (
        _mpu_build(
            profile,
            SchedulerStage("pendsv-exception-return", "new", "live-frame-new", 0x10D0),
            empty,
            _mpu_registers(),
        )
        == "scheduler-context-unreadable"
    )
    saved_sp_seed = _mpu_build(
        profile,
        SchedulerStage("pendsv-saved-sp", "new", "saved-tcb", 0x10A0),
        memory,
        _mpu_registers(overrides={1: _MPU_CTX_LOW + 80}),
    )
    assert not isinstance(saved_sp_seed, str)
    assert saved_sp_seed.seed.pc == _MPU_ENTRY


def _patch_elf_bytes(elf: ElfImage, address: int, data: bytes) -> ElfImage:
    from dataclasses import replace

    sections = []
    patched = False
    for section in elf.sections:
        if section.address <= address and address + len(data) <= (
            section.address + len(section.data)
        ):
            blob = bytearray(section.data)
            offset = address - section.address
            blob[offset : offset + len(data)] = data
            sections.append(
                ElfSection(
                    section.name,
                    section.address,
                    bytes(blob),
                    section.flags,
                    section.section_type,
                )
            )
            patched = True
        else:
            sections.append(section)
    assert patched
    return replace(elf, sections=tuple(sections))


def test_cm33_mpu_port_sequence_and_candidate_edge_refusals():
    from dataclasses import replace

    from core.insn_thumb import decode_thumb
    from freertos.backtrace.arm_scheduler_switch import (
        _decode_mpu_candidate,
        _decode_mpu_svc_handler,
        _is_mpu_sequence,
        _select_port,
        _symbol_span,
    )
    from freertos.backtrace.arm_switch_static import code_stream_end

    start_literal = bytes.fromhex("0048")

    def _scan_elf(restore_body: bytes, *, restore_size: int | None = None) -> ElfImage:
        restore_size = len(restore_body) if restore_size is None else restore_size
        start_address = 0x1000 + len(restore_body)
        return ElfImage(
            pointer_size=4,
            endian="little",
            machine=40,
            sections=(
                ElfSection(
                    ".text",
                    0x1000,
                    restore_body + start_literal,
                    SHF_EXECINSTR,
                    1,
                ),
            ),
            symbols=(
                CodeSymbol("vRestoreContextOfFirstTask", 0x1000, restore_size),
                CodeSymbol("vStartFirstTask", start_address, len(start_literal)),
            ),
            anchors=(("pxCurrentTCB", 0x28000114),),
        )

    no_restore = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, start_literal, SHF_EXECINSTR, 1),),
        symbols=(CodeSymbol("vStartFirstTask", 0x1000, 2),),
        anchors=(("pxCurrentTCB", 0x28000114),),
    )
    assert _is_mpu_sequence(no_restore) is False
    assert _select_port(no_restore) == "arm-cm33"

    short_restore = _scan_elf(bytes.fromhex("0048"))
    assert _is_mpu_sequence(short_restore) is False
    assert _select_port(short_restore) == "arm-cm33"

    elf = _cm33_mpu_image("arm-cm33-mpu")
    placeholder = _port_spec("arm-cm33-mpu", 0)
    names = tuple(
        name
        for name in (
            placeholder.pendsv_symbol,
            placeholder.svc_symbol,
            placeholder.start_first_symbol,
            placeholder.switch_symbol,
            placeholder.svc_handler_symbol,
        )
        if name is not None
    )
    spans: dict[str, tuple[int, int]] = {}
    for name in names:
        span = _symbol_span(elf, name)
        assert isinstance(span, tuple), span
        spans[name] = span
    switch_start = spans[placeholder.switch_symbol][0]
    spec = _port_spec("arm-cm33-mpu", switch_start)
    code_ends = {
        name: code_stream_end(elf, spans[name][0], spans[name][1]) for name in names
    }
    tcb_pointer = elf.symbol_address("pxCurrentTCB")
    assert tcb_pointer is not None
    decoded, reason = _decode_mpu_candidate(elf, spec, spans, code_ends, tcb_pointer)
    assert reason == "ok" and decoded is not None
    assert len(decoded[3]) == 15

    svc_start = spans["SVC_Handler"][0]
    svc_code_end = code_ends["SVC_Handler"]
    assert _decode_mpu_svc_handler(elf, _port_spec("arm-cm33", 0), 0, 0) == ((), "ok")
    assert _decode_mpu_svc_handler(elf, spec, svc_start, svc_start) == (
        None,
        "scheduler-profile-mismatch:SVC_Handler:0:truncated",
    )
    empty_elf = ElfImage(4, "little", 40, sections=())
    assert _decode_mpu_svc_handler(empty_elf, spec, svc_start, svc_code_end) == (
        None,
        "scheduler-profile-mismatch:SVC_Handler:0:instruction-unreadable",
    )
    mismatch = _patch_elf_bytes(elf, svc_start, b"\x00\xbf")
    assert _decode_mpu_svc_handler(mismatch, spec, svc_start, svc_code_end) == (
        None,
        "scheduler-profile-mismatch:SVC_Handler:0",
    )
    assert _decode_mpu_svc_handler(elf, spec, svc_start, svc_code_end + 2) == (
        None,
        "scheduler-profile-mismatch:SVC_Handler:length",
    )
    assert _decode_mpu_svc_handler(
        elf,
        replace(spec, svc_handler_targets=((99, "syscall_enter"),)),
        svc_start,
        svc_code_end,
    ) == (None, "scheduler-profile-mismatch:SVC_Handler:99")
    assert _decode_mpu_svc_handler(
        elf,
        replace(spec, svc_handler_targets=((10, "NoSuchSymbol"),)),
        svc_start,
        svc_code_end,
    ) == (None, "scheduler-profile-symbol-missing:NoSuchSymbol")
    shifted = replace(
        elf,
        anchors=tuple(
            (name, address + 4 if name == "vSystemCallEnter" else address)
            for name, address in elf.anchors
        ),
    )
    assert _decode_mpu_svc_handler(shifted, spec, svc_start, svc_code_end) == (
        None,
        "scheduler-profile-mismatch:SVC_Handler:target:vSystemCallEnter",
    )

    candidate_cases = (
        (
            replace(spec, pendsv_expected=spec.pendsv_expected[:1]),
            elf,
            "scheduler-profile-mismatch:PendSV_Handler:length",
        ),
        (
            replace(spec, svc_expected=spec.svc_expected[:1]),
            elf,
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:length",
        ),
        (
            replace(spec, start_expected=spec.start_expected[:1]),
            elf,
            "scheduler-profile-mismatch:vStartFirstTask:length",
        ),
        (
            replace(spec, pendsv_expected=spec.pendsv_expected[:-1]),
            elf,
            "scheduler-profile-mismatch:PendSV_Handler:length",
        ),
        (
            replace(spec, pendsv_tcb_literals=(1,)),
            elf,
            "scheduler-profile-mismatch:PendSV_Handler:tcb-literal",
        ),
        (
            replace(spec, pendsv_extra_literals=((3, 0x1234),)),
            elf,
            "scheduler-profile-mismatch:PendSV_Handler:literal",
        ),
        (
            replace(spec, svc_expected=(("nop", {}),)),
            elf,
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:0",
        ),
        (
            replace(spec, svc_expected=spec.svc_expected[:-1]),
            elf,
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:length",
        ),
        (
            replace(spec, svc_tcb_literals=(1,)),
            elf,
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:tcb-literal",
        ),
        (
            replace(spec, svc_extra_literals=((3, 0x1234),)),
            elf,
            "scheduler-profile-mismatch:vRestoreContextOfFirstTask:literal",
        ),
        (
            replace(spec, start_expected=(("nop", {}),)),
            elf,
            "scheduler-profile-mismatch:vStartFirstTask:0",
        ),
        (
            replace(spec, start_expected=spec.start_expected[:-1]),
            elf,
            "scheduler-profile-mismatch:vStartFirstTask:length",
        ),
        (
            replace(spec, svc_handler_targets=((10, "NoSuchSymbol"),)),
            elf,
            "scheduler-profile-symbol-missing:NoSuchSymbol",
        ),
    )
    for candidate_spec, candidate_elf, expected in candidate_cases:
        assert _decode_mpu_candidate(
            candidate_elf, candidate_spec, spans, code_ends, tcb_pointer
        ) == (None, expected)

    start_start, start_end = spans["vStartFirstTask"]
    vtor_insn = decode_thumb(elf, start_start, start_end)
    assert not isinstance(vtor_insn, str)
    vtor_literal = vtor_insn.operands["literal"]
    assert isinstance(vtor_literal, int)
    patched_vtor = _patch_elf_bytes(
        elf, vtor_literal, (0xE000ED00).to_bytes(4, "little")
    )
    assert _decode_mpu_candidate(patched_vtor, spec, spans, code_ends, tcb_pointer) == (
        None,
        "scheduler-profile-mismatch:vStartFirstTask:vtor",
    )

    no_handler_spec = replace(spec, svc_handler_symbol=None)
    decoded_no_handler, reason = _decode_mpu_candidate(
        elf, no_handler_spec, spans, code_ends, tcb_pointer
    )
    assert reason == "ok" and decoded_no_handler is not None
    assert decoded_no_handler[3] == ()

    pendsv_start = spans["PendSV_Handler"][0]
    broken = _patch_elf_bytes(elf, pendsv_start, b"\x00\xbf")
    profile, reason = build_profile(broken)
    assert profile is None and reason.startswith(
        "scheduler-profile-mismatch:PendSV_Handler:"
    )


_MPU_SYNTHETIC = {
    "arm-cm33-mpu": {
        "base": 0x10000000,
        "chunks": (
            (
                0x10001A50,
                "1e4b1b681bb11e4b01221a60704710b51b4b00221a601b4b1c68b4fa84f4"
                "c4f11f0404eb8402184b53f82230cbb1164904eb840301eb83035a685268"
                "5a6004eb84039b0008330b449a420fd004eb84040d4b03eb84035b68da68"
                "0c4b1a601b6810bd41f2994004f06dfce0e704eb840201eb8203da685a60"
                "e8e700bf0000002814000028200000289c00002814010028",
            ),
            (
                0x10004468,
                "5f4a1068bff35f8f5e490a6822f001020a60043001685c4a116004305b49"
                "5c4a04230b60b0e8f00f82e8f00f55490a6842f001020a60bff34f8f514a"
                "1068016831e91c4082f3098883f30b8884f3148831e9f00fa2e8f00f31e9"
                "f00f01604ff0000080f311887047eff3148020f0010080f3148870474748"
                "0068006880f3088862b661b6bff34f8fbff36f8f66df00bfeff311804ff0"
                "040181f31188bff34f8fbff36f8f704780f31188bff34f8fbff36f8f7047"
                "324a10680168eff30982a1e8f00f92e8f00fa1e8f00feff30b83eff31484"
                "a1e81c4001604ff0040080f31188bff34f8fbff36f8ffdf77efa4ff00000"
                "80f31188224a1068bff35f8f21490a6822f001020a60043001681f4a1160"
                "04301e491f4a04230b60b0e8f00f82e8f00f18490a6842f001020a60bff3"
                "4f8f144a1068016831e91c4082f3098883f30b8884f3148831e9f00fa2e8"
                "f00f31e9f00f016070471ef0040f0cbfeff30880eff30980816911f8022c"
                "462a03db682a04d0fff7e3bd7146fff7fdbd7146fff75cbe1401002894ed"
                "00e0c0ed00e098ed00e09ced00e008ed00e0",
            ),
        ),
        "symbols": (
            ("PendSV_Handler", 0x1000451C, 160),
            ("SVC_Handler", 0x100045BC, 44),
            ("vRestoreContextOfFirstTask", 0x10004468, 104),
            ("vStartFirstTask", 0x100044DE, 26),
            ("vTaskSwitchContext", 0x10001A50, 144),
            ("vPortSVCHandler_C", 0x100041A2, 58),
            ("vSystemCallEnter", 0x100041DC, 196),
            ("vSystemCallExit", 0x100042A0, 144),
            ("vRequestSystemCallExit", 0x10003E98, 2),
        ),
    },
    "arm-cm33-mpu-fpu": {
        "base": 0x10000000,
        "chunks": (
            (
                0x10001A8C,
                "1e4b1b681bb11e4b01221a60704710b51b4b00221a601b4b1c68b4fa84f4"
                "c4f11f0404eb8402184b53f82230cbb1164904eb840301eb83035a685268"
                "5a6004eb84039b0008330b449a420fd004eb84040d4b03eb84035b68da68"
                "0c4b1a601b6810bd41f2994004f0bbfce0e704eb840201eb8203da685a60"
                "e8e700bf0000002814000028200000289c00002814010028",
            ),
            (
                0x100044F0,
                "6a4a1068bff35f8f69490a6822f001020a6004300168674a116004306649"
                "674a04230b60b0e8f00f82e8f00f60490a6842f001020a60bff34f8f5c4a"
                "1068016831e91c4082f3098883f30b8884f3148831e9f00fa2e8f00f31e9"
                "f00f01604ff0000080f311887047eff3148020f0010080f3148870475248"
                "0068006880f3088862b661b6bff34f8fbff36f8f66df00bfeff311804ff0"
                "040181f31188bff34f8fbff36f8f704780f31188bff34f8fbff36f8f7047"
                "3d4a10680168eff3098202f120021ef0100f02bfa1ec108a92ec110aa1ec"
                "110aa2f12002a1e8f00f92e8f00fa1e8f00feff30b83eff31484a1e81c40"
                "01604ff0040080f31188bff34f8fbff36f8ffdf74bfa4ff0000080f31188"
                "274a1068bff35f8f26490a6822f001020a6004300168234a116004302349"
                "234a04230b60b0e8f00f82e8f00f1d490a6842f001020a60bff34f8f184a"
                "1068016831e91c4082f3098883f30b8884f3148831e9f00fa2e8f00f31e9"
                "f00f1ef0100f02bf31ed110aa2ec110a31ed108a016070471ef0040f0cbf"
                "eff30880eff30980816911f8022c462a03db682a04d0fff7b9bd7146fff7"
                "d5bd7146fff740be1401002894ed00e0c0ed00e098ed00e09ced00e008ed"
                "00e0",
            ),
        ),
        "symbols": (
            ("PendSV_Handler", 0x100045A4, 204),
            ("SVC_Handler", 0x10004670, 44),
            ("vRestoreContextOfFirstTask", 0x100044F0, 104),
            ("vStartFirstTask", 0x10004566, 26),
            ("vTaskSwitchContext", 0x10001A8C, 144),
            ("vPortSVCHandler_C", 0x10004202, 62),
            ("vSystemCallEnter", 0x10004240, 220),
            ("vSystemCallExit", 0x1000431C, 156),
            ("vRequestSystemCallExit", 0x10003EF2, 2),
        ),
    },
}


def _cm33_mpu_image(
    port_name: str, *, patches: dict[int, bytes] | None = None
) -> ElfImage:
    spec = _MPU_SYNTHETIC[port_name]
    base = spec["base"]
    data = bytearray(0x4800)
    for address, body in spec["chunks"]:
        offset = address - base
        text = bytes.fromhex(body)
        data[offset : offset + len(text)] = text
    for address, patch in (patches or {}).items():
        offset = address - base
        data[offset : offset + len(patch)] = patch
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", base, bytes(data), SHF_EXECINSTR, 1),),
        symbols=tuple(
            CodeSymbol(name, address, size) for name, address, size in spec["symbols"]
        ),
        anchors=(
            ("pxCurrentTCB", 0x28000114),
            *(
                (name, address)
                for name, address, _size in spec["symbols"]
                if name
                in {
                    "vPortSVCHandler_C",
                    "vSystemCallEnter",
                    "vSystemCallExit",
                    "vRequestSystemCallExit",
                }
            ),
        ),
    )


@pytest.mark.parametrize("port_name", tuple(_MPU_SYNTHETIC))
def test_synthetic_cm33_mpu_profiles_certify_every_stage_and_boundary(port_name):
    image = _cm33_mpu_image(port_name)
    profile, reason = build_profile(image)
    assert reason == "ok" and profile is not None, reason
    assert profile.port == port_name
    assert profile.profile_id == (
        "freertos/armv8-m.mainline/arm-cm33-mpu-fpu-pendsv-v1"
        if port_name == "arm-cm33-mpu-fpu"
        else "freertos/armv8-m.mainline/arm-cm33-mpu-pendsv-v1"
    )
    assert profile.context_in_tcb is True
    assert profile.mpu_regions == 8
    assert profile.is_smp is False
    assert profile.svc_symbol == "vRestoreContextOfFirstTask"
    assert profile.start_first_symbol == "vStartFirstTask"
    assert profile.switch_static_reason == "ok"
    assert profile.switch_update is not None
    assert profile.switch_after_update == profile.switch_update + 2
    assert profile.px_current_tcb == 0x28000114
    if port_name == "arm-cm33-mpu-fpu":
        assert profile.svc_start == 0x100044F0
    else:
        assert profile.svc_start == 0x10004468
    assert all(
        address is not None
        for address in (
            profile.pendsv_entry,
            profile.pendsv_save_pending,
            profile.pendsv_save_partial,
            profile.pendsv_writeback,
            profile.pendsv_switch_call,
            profile.pendsv_after_switch,
            profile.pendsv_program_mpu,
            profile.pendsv_restore_context,
            profile.pendsv_select,
            profile.pendsv_saved_sp,
            profile.pendsv_restored_pending_psp,
            profile.pendsv_restore_context_done,
            profile.pendsv_exception_return,
        )
    )
    for attribute, name, owner, seed in _MPU_EXPECTED_STAGES:
        address = getattr(profile, attribute)
        assert address is not None, attribute
        assert classify_stage(profile, address) == SchedulerStage(
            name, owner, seed, address
        )
    assert profile.pendsv_save_partial is not None
    assert profile.switch_update is not None
    assert profile.switch_after_update is not None
    assert classify_stage(profile, profile.pendsv_save_partial) == SchedulerStage(
        "pendsv-save-partial",
        "old",
        "saved-tcb-partial",
        profile.pendsv_save_partial,
    )
    assert classify_stage(profile, profile.pendsv_save_partial + 2) == SchedulerStage(
        "pendsv-save-partial",
        "old",
        "saved-tcb-partial",
        profile.pendsv_save_partial + 2,
    )
    assert classify_stage(profile, profile.pendsv_writeback - 2) == SchedulerStage(
        "pendsv-save-partial",
        "old",
        "saved-tcb-partial",
        profile.pendsv_writeback - 2,
    )
    assert classify_stage(profile, profile.switch_entry) == SchedulerStage(
        "switch-entry", "old", "saved-tcb", profile.switch_entry
    )
    assert classify_stage(profile, profile.switch_update) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_update
    )
    assert classify_stage(profile, profile.switch_after_update) == SchedulerStage(
        "switch-after-update", "new", "saved-tcb", profile.switch_after_update
    )
    assert classify_stage(profile, profile.start_first_svc) == SchedulerStage(
        "start-first-svc-pending", "pending", "none", profile.start_first_svc
    )
    ambiguous = classify_stage(profile, profile.pendsv_entry + 4)
    assert isinstance(ambiguous, str) and ambiguous.startswith(
        "scheduler-stage-ambiguous:"
    )
    # Legacy non-MPU fields must remain unset for an MPU profile.
    assert profile.pendsv_save_written is None
    assert profile.pendsv_psp_written is None


def test_synthetic_cm33_mpu_profile_16_region_extra_blocks():
    block8 = (
        ("mov_imm", {"rd": 3, "imm": 8}),
        ("str_imm", {"rt": 3, "rn": 1, "imm": 0}),
        (
            "ldmia",
            {
                "rn": 0,
                "wback": True,
                "load": True,
                "direction": "ia",
                "reglist": 0xFF0,
            },
        ),
        (
            "stmia",
            {
                "rn": 2,
                "wback": False,
                "load": False,
                "direction": "ia",
                "reglist": 0xFF0,
            },
        ),
    )
    block12 = (
        ("mov_imm", {"rd": 3, "imm": 12}),
        *block8[1:],
    )
    for port_name in _MPU_SYNTHETIC:
        spec8 = _port_spec(port_name, 0x10000100, regions=8)
        spec16 = _port_spec(port_name, 0x10000100, regions=16)
        assert spec16.mpu_regions == 16
        assert len(spec16.pendsv_expected) == len(spec8.pendsv_expected) + 8
        assert len(spec16.svc_expected) == len(spec8.svc_expected) + 8
        pendsv_program = spec8.pendsv_program_mpu_idx
        assert pendsv_program is not None
        assert spec16.pendsv_expected[pendsv_program + 18 : pendsv_program + 26] == (
            *block8,
            *block12,
        )
        assert spec16.svc_expected[18:26] == (*block8, *block12)
        assert (
            spec16.pendsv_expected[: pendsv_program + 18]
            == spec8.pendsv_expected[: pendsv_program + 18]
        )
        assert spec16.svc_expected[:18] == spec8.svc_expected[:18]
        rnr16 = [
            operands["imm"]
            for mnemonic, operands in spec16.pendsv_expected
            if mnemonic == "mov_imm" and operands.get("rd") == 3
        ]
        assert rnr16 == [4, 8, 12]
        assert spec8.pendsv_restore_context_idx is not None
        assert spec8.pendsv_restore_context_done_idx is not None
        assert spec8.svc_restore_context_done_idx is not None
        assert spec16.pendsv_restore_context_idx is not None
        assert spec16.pendsv_restore_context_done_idx is not None
        assert spec16.svc_restore_context_done_idx is not None
        assert spec16.pendsv_restore_context_idx == spec8.pendsv_restore_context_idx + 8
        assert (
            spec16.pendsv_restore_context_done_idx
            == spec8.pendsv_restore_context_done_idx + 8
        )
        assert (
            spec16.svc_restore_context_done_idx
            == spec8.svc_restore_context_done_idx + 8
        )
        assert spec16.svc_extra_literals[-1] == (
            spec8.svc_extra_literals[-1][0] + 8,
            0xE000ED94,
        )


def _scan_elf(body: bytes, name: str = "PendSV_Handler") -> ElfImage:
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(ElfSection(".text", 0x1000, body, SHF_EXECINSTR, 1),),
        symbols=(CodeSymbol(name, 0x1000, len(body)),),
        anchors=(),
    )


def test_arm_scheduler_switch_direct_helper_and_select_port_boundaries():
    from dataclasses import replace

    from core.insn_thumb import ThumbInstruction
    from freertos.backtrace.arm_scheduler_switch import (
        _check_smp_pools,
        _decode_expected,
        _select_port,
        _stream_has_fpu_stacking,
        _symbol_span,
    )

    one = ElfImage(
        4,
        "little",
        40,
        (ElfSection(".text", 0x1000, b"\x00\xbf", SHF_EXECINSTR, 1),),
        (CodeSymbol("f", 0x1000, 1),),
    )
    assert _symbol_span(one, "f") == (0x1000, 0x1001)
    zero = replace(one, symbols=(CodeSymbol("f", 0x1000, 0),))
    assert _symbol_span(zero, "f") == "scheduler-profile-symbol-missing:f"
    ambiguous = replace(
        one,
        symbols=(CodeSymbol("f", 0x1000, 2), CodeSymbol("f", 0x1000, 4)),
    )
    assert _symbol_span(ambiguous, "f") == "scheduler-profile-symbol-ambiguous:f"

    cm4f = _cm4f_image()
    cm4f_spec = _port_spec("arm-cm4f", 0x1228)
    decoded, reason = _decode_expected(
        cm4f,
        "PendSV_Handler",
        0x2B24,
        0x2B24 + len(CM4F_PENDSV),
        cm4f_spec.pendsv_expected,
        mask_index=cm4f_spec.basepri_mask_index,
    )
    assert reason == "ok" and decoded is not None
    nops = b"\x00\xbf" * 97
    long_image = ElfImage(
        4,
        "little",
        40,
        (ElfSection(".text", 0x1000, nops, SHF_EXECINSTR, 1),),
        (CodeSymbol("f", 0x1000, len(nops)),),
    )
    assert _decode_expected(
        long_image,
        "f",
        0x1000,
        0x1000 + len(nops),
        tuple(("nop", {}) for _ in range(97)),
    ) == (None, "scheduler-profile-mismatch:f:96:truncated")

    pool_image = ElfImage(
        4,
        "little",
        40,
        (
            ElfSection(
                ".text",
                0,
                bytes([0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x34, 0x12]),
                SHF_EXECINSTR,
                1,
            ),
        ),
        (),
    )
    pool_insn = ThumbInstruction(
        address=0, size=2, mnemonic="ldr_literal", operands={"literal": 4}
    )
    assert (
        _check_smp_pools(pool_image, (pool_insn,), (0,), 0x12340000, "PendSV_Handler")
        == "scheduler-profile-mismatch:PendSV_Handler:smp-literal"
    )
    missing_literal = ThumbInstruction(
        address=0, size=2, mnemonic="ldr_literal", operands={}
    )
    assert (
        _check_smp_pools(
            pool_image, (missing_literal,), (0,), 0x12340000, "PendSV_Handler"
        )
        == "scheduler-profile-mismatch:PendSV_Handler:smp-literal"
    )

    # Single missing v2 syscall symbol classifies as v1.
    for dropped in ("vSystemCallEnter", "vRequestSystemCallExit"):
        base = _cm33_mpu_image("arm-cm33-mpu")
        missing = replace(
            base,
            anchors=tuple((n, a) for n, a in base.anchors if n != dropped),
        )
        assert _select_port(missing) == "arm-cm33-mpu-v1"
    assert _select_port(_cm33_smp_image(scalar_tcb=True)) == "arm-cm33"

    # CM4F detection scans PendSV alone and both VFP/reglist forms.
    assert _select_port(_scan_elf(b"\x00\xbf\x2d\xed\x10\x0a")) == "arm-cm4f"
    assert _select_port(_scan_elf(b"\x00\xbf\xb0\xec\x10\x8a")) == "arm-cm4f"
    assert _select_port(_scan_elf(b"\x00\xbf\x20\xe9\xf0\x4f")) == "arm-cm4f"
    assert _select_port(_scan_elf(b"\x00\xbf\xb0\xe8\xf0\x4f")) == "arm-cm4f"
    assert _select_port(_scan_elf(b"\x00\xbf\x2d\xed\x10\x0a", "Other")) == "arm-cm3"

    for count in (95, 96, 97):
        body = b"\x00\xbf" * count + b"\x2d\xed\x10\x0a"
        expected = "arm-cm4f" if count == 95 else "arm-cm3"
        assert _select_port(_scan_elf(body)) == expected
        assert _stream_has_fpu_stacking(_scan_elf(body), "PendSV_Handler") is (
            count == 95
        )
    trailing_pool = b"\x00\x48\x00\xbf\x2d\xed\x10\x0a"
    assert _select_port(_scan_elf(trailing_pool)) == "arm-cm3"
    assert _stream_has_fpu_stacking(_scan_elf(trailing_pool), "PendSV_Handler") is False
    assert (
        _stream_has_fpu_stacking(_scan_elf(b"\x00\xbf\x80\xf3"), "PendSV_Handler")
        is False
    )
    assert (
        _stream_has_fpu_stacking(
            _scan_elf(b"\x00\xbf\x2d\xed\x10\x0a"), "PendSV_Handler"
        )
        is True
    )
    assert (
        _stream_has_fpu_stacking(
            _scan_elf(b"\x00\xbf\xb0\xec\x10\x8a"), "PendSV_Handler"
        )
        is True
    )


@pytest.mark.parametrize("port_name", tuple(_MPU_SYNTHETIC))
def test_synthetic_cm33_mpu_malformed_images_report_exact_refusals(port_name):
    from dataclasses import replace

    base = _cm33_mpu_image(port_name)
    literal_slot = 0x100045EC if port_name == "arm-cm33-mpu" else 0x100046A0
    bad_ctrl = _cm33_mpu_image(
        port_name,
        patches={literal_slot: (0xE000ED90).to_bytes(4, "little")},
    )
    assert build_profile(bad_ctrl) == (
        None,
        "scheduler-profile-mismatch:PendSV_Handler:literal",
    )
    for symbol_name in (
        "PendSV_Handler",
        "vRestoreContextOfFirstTask",
        "vStartFirstTask",
        "vTaskSwitchContext",
    ):
        broken_symbols = tuple(
            CodeSymbol(s.name, -0x10, 4) if s.name == symbol_name else s
            for s in base.symbols
        )
        assert build_profile(replace(base, symbols=broken_symbols)) == (
            None,
            "scheduler-profile-symbol-unbounded",
        )
    # Endpoint exactly 1 is not considered unbounded by the positive-end check.
    end_one = tuple(
        CodeSymbol(s.name, -3, 4) if s.name == "vStartFirstTask" else s
        for s in base.symbols
    )
    _, endpoint_reason = build_profile(replace(base, symbols=end_one))
    assert endpoint_reason != "scheduler-profile-symbol-unbounded"


def test_arm_scheduler_switch_fingerprint_probe_and_stage_edges(monkeypatch):
    from dataclasses import replace

    import freertos.backtrace.arm_scheduler_switch as switch
    from freertos.backtrace.arm_scheduler_switch import (
        SchedulerStage,
        build_profile,
        classify_stage,
    )

    seen: list[tuple[str, int, int]] = []
    real_port_spec = switch._port_spec

    def spy(port: str, switch_start: int, *, regions: int = 8):
        seen.append((port, switch_start, regions))
        return real_port_spec(port, switch_start, regions=regions)

    monkeypatch.setattr(switch, "_port_spec", spy)
    profile, reason = build_profile(_cm33_mpu_image("arm-cm33-mpu"))
    assert reason == "ok" and profile is not None
    assert profile.fingerprint == "9278a016fa9d6917"
    assert seen[0] == ("arm-cm33-mpu", 0, 8)
    assert seen[1:] == [
        ("arm-cm33-mpu", 0x10001A50, 8),
        ("arm-cm33-mpu", 0x10001A50, 16),
    ]
    fpu_profile, fpu_reason = build_profile(_cm33_mpu_image("arm-cm33-mpu-fpu"))
    assert fpu_reason == "ok" and fpu_profile is not None
    assert fpu_profile.fingerprint == "116145e2b457a0a4"

    dynamic, dynamic_reason = build_profile(
        _cm33_smp_image(switch=_smp_inlined_switch("merge_order"), select_symbol=True)
    )
    assert dynamic_reason == "ok" and dynamic is not None
    assert dynamic.fingerprint == "012c11a5d288fe95"
    assert dynamic.switch_signature == "vTaskSwitchContext:runtime:20"

    no_after = replace(_mpu_profile(), switch_update=None, switch_after_update=None)
    assert classify_stage(no_after, 0x9000) is None
    pre = replace(
        _mpu_profile(),
        switch_update=0x4020,
        switch_after_update=0x4024,
        switch_pre_pcs=frozenset({0x4050}),
    )
    assert classify_stage(pre, 0x4050) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", 0x4050
    )


def test_arm_switch_runtime_stage_evidence_forwarding_contracts(monkeypatch):
    from types import SimpleNamespace

    import freertos.backtrace.switch_runtime as runtime
    from freertos.backtrace.unwind import (
        ARMV6M_INTEGER,
        ARMV7M_CM4F_FPU,
        ARMV8M_MAINLINE_MPU_INTEGER,
        CM4F_EXC_RETURN_SLOT,
        CM33_MPU_EXC_RETURN_SLOT,
        MpuSyscallContext,
    )

    slot_calls: list[dict[str, Any]] = []
    seed_calls: list[dict[str, Any]] = []
    pair_calls: list[tuple[Any, ...]] = []
    unwind_calls: list[dict[str, Any]] = []
    bounds_calls: list[tuple[Any, ...]] = []
    stub_seed: list[bool] = [False]
    stub_slot: list[Any] = [None]
    stub_pair: list[Any] = [None]
    stub_chain: list[Any] = [None]

    real_slot = runtime._saved_slot_extended
    real_seed = runtime._saved_seed
    real_pair = runtime._resolve_pair_profile
    real_chain = runtime.unwind_chain
    real_bounds = runtime.frame_in_bounds

    def slot_spy(*args, **kwargs):
        slot_calls.append(kwargs)
        if stub_slot[0] is not None:
            return stub_slot[0]
        return real_slot(*args, **kwargs)

    def seed_spy(*args, **kwargs):
        seed_calls.append(kwargs)
        if stub_seed[0]:
            return SimpleNamespace(), "ok"
        return real_seed(*args, **kwargs)

    def pair_spy(*args, **kwargs):
        pair_calls.append(args)
        if stub_pair[0] is not None:
            return stub_pair[0]
        return real_pair(*args, **kwargs)

    def chain_spy(*args, **kwargs):
        unwind_calls.append(kwargs)
        if stub_chain[0] is not None:
            return stub_chain[0]
        return real_chain(*args, **kwargs)

    def bounds_spy(*args, **kwargs):
        bounds_calls.append(args)
        return real_bounds(*args, **kwargs)

    monkeypatch.setattr(runtime, "_saved_slot_extended", slot_spy)
    monkeypatch.setattr(runtime, "_saved_seed", seed_spy)
    monkeypatch.setattr(runtime, "_resolve_pair_profile", pair_spy)
    monkeypatch.setattr(runtime, "unwind_chain", chain_spy)
    monkeypatch.setattr(runtime, "frame_in_bounds", bounds_spy)

    profile = _mpu_profile()
    top = _MPU_CTX_LOW + 80
    memory = _MpuMemory()
    _write_mpu_context(memory, top)
    is_entry = lambda address: address == _MPU_ENTRY  # noqa: E731
    common: dict[str, Any] = {
        "elf": object(),
        "metadata": None,
        "read": memory.read,
        "context": ARMV8M_MAINLINE_MPU_INTEGER,
        "fpu_context": None,
        "task_tcb": _MPU_TCB,
        "task_top": top,
        "task_low": _MPU_TASK_LOW,
        "task_high": _MPU_TASK_HIGH,
        "msp": _MPU_MSP,
        "registers": {13: _MPU_MSP, 14: profile.pendsv_after_switch | 1},
        "xpsr": 0x0100000E,
        "stkalign": True,
        "current_tcb": _MPU_TCB,
        "irq_low": _MPU_MSP - 0x100,
        "irq_high": _MPU_MSP + 0x100,
        "exit_pc": _MPU_EXIT,
        "is_entry": is_entry,
        "context_low": _MPU_CTX_LOW,
        "context_high": _MPU_CTX_HIGH,
    }
    assert runtime.resolve_arm_switch_runtime_stage(
        profile, profile.switch_entry, psp=_MPU_PSP, **common
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_entry
    )
    assert slot_calls[-1] == {
        "top": top,
        "read": memory.read,
        "low": _MPU_CTX_LOW,
        "high": _MPU_CTX_HIGH,
        "fpu": False,
        "slot": CM33_MPU_EXC_RETURN_SLOT,
        "strict": True,
    }
    assert seed_calls[-1]["low"] == _MPU_TASK_LOW
    assert seed_calls[-1]["high"] == _MPU_TASK_HIGH
    assert seed_calls[-1]["exit_pc"] == _MPU_EXIT
    assert seed_calls[-1]["first_start"] is False
    assert seed_calls[-1]["is_entry"] is None
    assert seed_calls[-1]["stkalign"] is True
    assert seed_calls[-1]["context_low"] == _MPU_CTX_LOW
    assert seed_calls[-1]["context_high"] == _MPU_CTX_HIGH

    after_memory = _MpuMemory()
    _write_mpu_context(after_memory, top, psp=_MPU_PSP + 0x40)
    assert runtime.resolve_arm_switch_runtime_stage(
        profile,
        profile.switch_entry,
        psp=_MPU_PSP,
        **{**common, "read": after_memory.read},
    ) == SchedulerStage("switch-after-update", "new", "saved-tcb", profile.switch_entry)
    assert seed_calls[-1]["exit_pc"] == _MPU_EXIT
    assert seed_calls[-1]["first_start"] is False
    assert seed_calls[-1]["is_entry"] is is_entry
    assert seed_calls[-1]["stkalign"] is True
    assert seed_calls[-1]["allow_unstarted"] is True
    assert seed_calls[-1]["context_low"] == _MPU_CTX_LOW
    assert seed_calls[-1]["context_high"] == _MPU_CTX_HIGH

    slot_calls.clear()
    assert (
        runtime.resolve_arm_switch_runtime_stage(
            profile,
            profile.switch_entry,
            psp=_MPU_PSP,
            **{**common, "context_low": None},
        )
        == "scheduler-stage-ambiguous:vTaskSwitchContext"
    )
    assert slot_calls == []

    syscall = MpuSyscallContext(
        syscall_low=0x20005000,
        syscall_high=0x20005200,
        pul_task_stack=0x28000C00,
        entry_lr=0x10001235,
        entry_psplim=_MPU_TASK_LOW,
        has_padding=False,
    )
    syscall_memory = _MpuMemory()
    _write_mpu_context(syscall_memory, top, psp=0x20005080, psplim=0x20005000)
    assert runtime.resolve_arm_switch_runtime_stage(
        profile,
        profile.switch_entry,
        psp=0x20005080,
        **{**common, "read": syscall_memory.read, "syscall": syscall},
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", profile.switch_entry
    )
    assert seed_calls[-1]["low"] == syscall.syscall_low
    assert seed_calls[-1]["high"] == syscall.syscall_high

    # Legacy CM0 before/after branches forward seed arguments and linkage guards.
    cm0_elf = _cm0_image()
    cm0_profile, reason = build_profile(cm0_elf)
    assert reason == "ok" and cm0_profile is not None
    cm0_msp = 0x20004100
    cm0_low = TASK_LOW
    cm0_high = TASK_HIGH
    cm0_top = cm0_low + 0x104
    cm0_memory = _Memory({cm0_msp: 0x4444})
    _write_basic_frame(
        cm0_memory,
        cm0_top,
        core=tuple(range(4, 12)),
        pc=ENTRY_PC + 4,
        lr=EXIT_PC | 1,
        exc=0xFFFFFFFD,
    )
    cm0_entry = lambda address: address == ENTRY_PC  # noqa: E731
    cm0_kwargs: dict[str, Any] = {
        "elf": cm0_elf,
        "metadata": object(),
        "read": cm0_memory.read,
        "context": ARMV6M_INTEGER,
        "fpu_context": None,
        "task_tcb": TASK_TCB,
        "task_top": cm0_top,
        "task_low": cm0_low,
        "task_high": cm0_high,
        "psp": cm0_top + 36,
        "msp": cm0_msp,
        "registers": {13: cm0_msp, 14: cm0_profile.pendsv_after_switch | 1},
        "xpsr": 0x0100000E,
        "stkalign": True,
        "current_tcb": TASK_TCB,
        "irq_low": cm0_msp - 0x100,
        "irq_high": cm0_msp + 0x100,
        "exit_pc": EXIT_PC,
        "is_entry": cm0_entry,
    }
    assert runtime.resolve_arm_switch_runtime_stage(
        cm0_profile, cm0_profile.switch_entry, **cm0_kwargs
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_profile.switch_entry
    )
    assert seed_calls[-1]["exit_pc"] == EXIT_PC
    assert seed_calls[-1]["first_start"] is False
    assert seed_calls[-1]["is_entry"] is None
    assert seed_calls[-1]["stkalign"] is True
    assert seed_calls[-1]["low"] == cm0_low
    assert seed_calls[-1]["high"] == cm0_high

    stub_seed[0] = True
    assert runtime.resolve_arm_switch_runtime_stage(
        cm0_profile,
        cm0_profile.switch_entry,
        **{**cm0_kwargs, "psp": cm0_high + 0x10},
    ) == SchedulerStage(
        "switch-after-update", "new", "saved-tcb", cm0_profile.switch_entry
    )
    assert seed_calls[-1]["exit_pc"] == EXIT_PC
    assert seed_calls[-1]["first_start"] is False
    assert seed_calls[-1]["is_entry"] is cm0_entry
    assert seed_calls[-1]["stkalign"] is True
    assert seed_calls[-1]["allow_unstarted"] is True
    assert seed_calls[-1]["low"] == cm0_low
    assert seed_calls[-1]["high"] == cm0_high

    # Legacy FPU slot forwarding, pair-profile fpu_context forwarding, and hw_size.
    slot_calls.clear()
    pair_calls.clear()
    bounds_calls.clear()
    stop_slot_forward = [False]

    def slot_legacy_spy(*_args, **kwargs):
        slot_calls.append(kwargs)
        if stop_slot_forward[0]:
            assert kwargs["strict"] is None or "strict" not in kwargs
        return False

    monkeypatch.setattr(runtime, "_saved_slot_extended", slot_legacy_spy)
    effective = SimpleNamespace(
        fpu=True, status_offset=runtime._HARDWARE_XPSR_OFFSET + 40
    )
    stub_pair[0] = effective
    fpu_context = ARMV7M_CM4F_FPU
    assert runtime.resolve_arm_switch_runtime_stage(
        cm0_profile,
        cm0_profile.switch_entry,
        **{
            **cm0_kwargs,
            "context": ARMV7M_CM4F_FPU,
            "fpu_context": fpu_context,
            "psp": cm0_top + 40,
            "metadata": None,
            "is_entry": None,
        },
    ) == SchedulerStage(
        "switch-before-update", "old", "saved-tcb", cm0_profile.switch_entry
    )
    assert slot_calls[-1] == {
        "top": cm0_top,
        "read": cm0_memory.read,
        "low": cm0_low,
        "high": cm0_high,
        "fpu": True,
        "slot": CM4F_EXC_RETURN_SLOT,
    }
    assert pair_calls[-1][2] is fpu_context
    assert any(call[3] == 104 for call in bounds_calls)

    # Linkage guards: incomplete chain, empty frames, and thumb-bit final PC.
    expected_return = cm0_profile.pendsv_after_switch & ~1
    linkage_kwargs = {
        **cm0_kwargs,
        "metadata": None,
        "elf": cm0_elf,
        "registers": {13: cm0_msp, 14: expected_return | 1},
    }
    epilogue = 0x11F8
    stub_seed[0] = True
    stub_pair[0] = None
    monkeypatch.setattr(runtime, "_saved_slot_extended", slot_spy)
    slot_calls.clear()
    pair_calls.clear()
    for chain_result, expected in (
        (
            SimpleNamespace(
                complete=False,
                frames=[SimpleNamespace(pc=expected_return | 1)],
            ),
            "scheduler-stage-ambiguous:vTaskSwitchContext",
        ),
        (
            SimpleNamespace(complete=True, frames=[]),
            "scheduler-stage-ambiguous:vTaskSwitchContext",
        ),
        (
            SimpleNamespace(
                complete=True,
                frames=[SimpleNamespace(pc=expected_return | 1)],
            ),
            SchedulerStage("switch-before-update", "old", "saved-tcb", epilogue),
        ),
    ):
        stub_chain[0] = chain_result
        assert (
            runtime.resolve_arm_switch_runtime_stage(
                cm0_profile, epilogue, **linkage_kwargs
            )
            == expected
        )
    assert unwind_calls[-1]["allow_frame_pointer"] is False
    assert unwind_calls[-1]["stack_low"] == cm0_msp - 0x100
    assert unwind_calls[-1]["stack_high"] == cm0_msp + 0x100
    assert seed_calls[-1]["first_start"] is False
    assert seed_calls[-1]["stkalign"] is True
    # Missing LR defaults to zero and cannot satisfy a non-zero return proof.
    assert (
        runtime.resolve_arm_switch_runtime_stage(
            cm0_profile,
            cm0_profile.switch_entry,
            **{
                **cm0_kwargs,
                "registers": {13: cm0_msp},
            },
        )
        == "scheduler-switch-call-unproven"
    )


def test_scheduler_seed_direct_helpers_spies_reasons_and_bounds(monkeypatch):
    from dataclasses import replace

    import freertos.backtrace.scheduler_seed_arm as seed_mod
    from freertos.backtrace.scheduler_seed_arm import (
        _check_pendsv_exc_return,
        _check_svc_exc_return,
        _decode_frame,
        _frame_restored_sp,
        _live_core_mapping,
        _mpu_hardware_seed,
        _saved_seed,
    )
    from freertos.backtrace.unwind import (
        ARMV7M_INTEGER,
        ARMV8M_MAINLINE_MPU_INTEGER,
    )

    read_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    real_read_slot = seed_mod.read_slot

    def read_slot_spy(*args, **kwargs):
        read_calls.append((args, kwargs))
        return real_read_slot(*args, **kwargs)

    restored_calls: list[dict[str, Any]] = []
    real_restored = seed_mod._frame_restored_sp

    def restored_spy(**kwargs):
        restored_calls.append(kwargs)
        return real_restored(**kwargs)

    decode_calls: list[dict[str, Any]] = []
    real_decode_saved = seed_mod.decode_saved_context

    def decode_saved_spy(*args, **kwargs):
        decode_calls.append(kwargs)
        return real_decode_saved(*args, **kwargs)

    monkeypatch.setattr(seed_mod, "read_slot", read_slot_spy)
    monkeypatch.setattr(seed_mod, "_frame_restored_sp", restored_spy)
    monkeypatch.setattr(seed_mod, "decode_saved_context", decode_saved_spy)

    # _frame_restored_sp: ok reasons, bound endpoints, alignment, and bound forwarding.
    context = ARMV8M_MAINLINE_MPU_INTEGER
    top = _MPU_CTX_LOW + 80
    memory = _MpuMemory()
    _write_mpu_context(memory, top)
    _write_mpu_hw_frame(memory)
    params: dict[str, Any] = {
        "top": top,
        "context": context,
        "frame_xpsr": 0x01000000,
        "stkalign": True,
        "hardware_frame": False,
        "low": _MPU_TASK_LOW,
        "high": _MPU_TASK_HIGH,
        "read": memory.read,
        "context_low": _MPU_CTX_LOW,
        "context_high": _MPU_CTX_HIGH,
    }
    read_calls.clear()
    assert _frame_restored_sp(**params) == (_MPU_PSP + 32, "ok")
    assert read_calls and all(
        call[1]["stack_low"] == _MPU_CTX_LOW and call[1]["stack_high"] == _MPU_CTX_HIGH
        for call in read_calls
    )
    for saved_psp, expected in (
        (_MPU_TASK_LOW - context.sp_slot_bias, _MPU_TASK_LOW),
        (_MPU_TASK_HIGH - context.sp_slot_bias, _MPU_TASK_HIGH),
    ):
        edge_memory = _MpuMemory()
        _write_mpu_context(edge_memory, top, psp=saved_psp)
        assert _frame_restored_sp(**{**params, "read": edge_memory.read}) == (
            expected,
            "ok",
        )
    assert _frame_restored_sp(
        **{**params, "hardware_frame": True, "frame_xpsr": 0x01000200}
    ) == (_MPU_PSP + 36, "ok")
    non_tcb_top = _MPU_TASK_HIGH - ARMV7M_INTEGER.sp_offset
    assert _frame_restored_sp(
        top=non_tcb_top,
        context=ARMV7M_INTEGER,
        frame_xpsr=0x01000000,
        stkalign=True,
        hardware_frame=True,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
    ) == (_MPU_TASK_HIGH, "ok")

    # _decode_frame: bound forwarding plus initial-pattern default and root markers.
    frame = _Memory()
    frame_top = _MPU_TASK_LOW + 0x100
    for _register, offset in ARMV7M_INTEGER.registers:
        frame[frame_top + offset] = ARMV7M_INTEGER.fill_word
    frame[frame_top + ARMV7M_INTEGER.lr_offset] = EXIT_PC | 1
    frame[frame_top + ARMV7M_INTEGER.pc_offset] = ENTRY_PC | 1
    assert ARMV7M_INTEGER.status_offset is not None
    frame[frame_top + ARMV7M_INTEGER.status_offset] = 0x01000000
    frame_kwargs: dict[str, Any] = {
        "top": frame_top,
        "core": {},
        "context": ARMV7M_INTEGER,
        "read": frame.read,
        "low": _MPU_TASK_LOW,
        "high": _MPU_TASK_HIGH,
        "source": "current",
        "stkalign": True,
        "hardware_frame": True,
        "check_initial": True,
        "exit_pc": EXIT_PC,
        "is_entry": lambda address: address == ENTRY_PC,
    }
    read_calls.clear()
    seed, _xpsr, reason = _decode_frame(**frame_kwargs)
    assert seed is None and reason == "scheduler-unstarted-selection-unproven"
    seed, _xpsr, reason = _decode_frame(**{**frame_kwargs, "allow_unstarted": True})
    assert reason == "ok" and seed is not None
    assert seed.source == "unstarted"
    assert seed.root_pc == ENTRY_PC
    assert seed.root_reason == "task-entry"
    assert read_calls and all(
        call[1]["stack_low"] == _MPU_TASK_LOW
        and call[1]["stack_high"] == _MPU_TASK_HIGH
        for call in read_calls
    )

    # _mpu_hardware_seed: exact register mapping, reasons, roots, boundaries, and guards.
    hw_context = ARMV8M_MAINLINE_MPU_INTEGER
    hw_memory = _MpuMemory()
    _write_mpu_hw_frame(hw_memory)
    core = {register: 0x500 + register for register in range(4, 12)}
    read_calls.clear()
    seed, xpsr, reason = _mpu_hardware_seed(
        lr=0xFFFFFFFD,
        core=core,
        context=hw_context,
        psp=_MPU_PSP,
        read=hw_memory.read,
        stkalign=True,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
    )
    assert reason == "ok" and seed is not None and xpsr == 0x01000000
    assert seed.pc == _MPU_ENTRY
    assert seed.sp == _MPU_PSP + 32
    assert seed.regs[0] == 0x200
    assert seed.regs[1] == 0x201
    assert seed.regs[2] == 0x202
    assert seed.regs[3] == 0x203
    assert seed.regs[12] == 0x212
    assert {register: seed.regs[register] for register in range(4, 12)} == core
    assert seed.regs[13] == _MPU_PSP + 32
    assert seed.regs[14] == _MPU_EXIT
    assert seed.regs[15] == _MPU_ENTRY
    assert read_calls and all(
        call[1]["stack_low"] == _MPU_TASK_LOW
        and call[1]["stack_high"] == _MPU_TASK_HIGH
        for call in read_calls
    )
    boundary_psp = _MPU_TASK_HIGH - 32
    boundary_mem = _MpuMemory()
    _write_mpu_hw_frame(boundary_mem, base=boundary_psp)
    seed, _xpsr, reason = _mpu_hardware_seed(
        lr=0xFFFFFFFD,
        core=core,
        context=hw_context,
        psp=boundary_psp,
        read=boundary_mem.read,
        stkalign=True,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
    )
    assert reason == "ok" and seed is not None and seed.sp == _MPU_TASK_HIGH
    even_pc_mem = _MpuMemory()
    _write_mpu_hw_frame(even_pc_mem, pc=2)
    seed, _xpsr, reason = _mpu_hardware_seed(
        lr=0xFFFFFFFD,
        core=core,
        context=hw_context,
        psp=_MPU_PSP,
        read=even_pc_mem.read,
        stkalign=True,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
    )
    assert reason == "ok" and seed is not None and seed.pc == 2
    misaligned_mem = _MpuMemory()
    _write_mpu_hw_frame(misaligned_mem, base=_MPU_PSP + 4)
    assert _mpu_hardware_seed(
        lr=0xFFFFFFED,
        core=core,
        context=hw_context,
        psp=_MPU_PSP + 4,
        read=misaligned_mem.read,
        stkalign=False,
        low=_MPU_TASK_LOW,
        high=_MPU_TASK_HIGH,
        source="current",
    ) == (None, None, "exception-frame-alignment-invalid")

    initial_mem = _MpuMemory()
    _write_mpu_hw_frame(initial_mem, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT | 1)
    initial_core = dict(enumerate(_MPU_INITIAL, start=4))
    initial_kwargs: dict[str, Any] = {
        "lr": 0xFFFFFFFD,
        "core": initial_core,
        "context": hw_context,
        "psp": _MPU_PSP,
        "read": initial_mem.read,
        "stkalign": True,
        "low": _MPU_TASK_LOW,
        "high": _MPU_TASK_HIGH,
        "source": "current",
        "exit_pc": _MPU_EXIT,
        "is_entry": lambda address: address == _MPU_ENTRY,
    }
    assert _mpu_hardware_seed(**initial_kwargs, check_initial=True) == (
        None,
        0x01000000,
        "scheduler-unstarted-selection-unproven",
    )
    for kwargs in (
        {**initial_kwargs, "check_initial": True, "allow_unstarted": True},
        {**initial_kwargs, "first_start": True},
    ):
        seed, xpsr, reason = _mpu_hardware_seed(**kwargs)
        assert reason == "ok" and seed is not None and xpsr == 0x01000000
        assert seed.source == "unstarted"
        assert seed.root_pc == _MPU_ENTRY
        assert seed.root_reason == "task-entry"
        assert seed.regs[4] == _MPU_INITIAL[0]
    fill_context = replace(hw_context, initial_registers=None)
    fill_core = dict.fromkeys(range(4, 12), hw_context.fill_word)
    seed, _xpsr, reason = _mpu_hardware_seed(
        **{**initial_kwargs, "context": fill_context, "core": fill_core},
        check_initial=True,
        allow_unstarted=True,
    )
    assert reason == "ok" and seed is not None and seed.source == "unstarted"

    # _saved_seed: bound forwarding, entry_pc, ok reasons, and root markers.
    saved_memory = _MpuMemory()
    _write_mpu_context(saved_memory, top)
    _write_mpu_hw_frame(saved_memory)
    saved_kwargs: dict[str, Any] = {
        "context": context,
        "top": top,
        "read": saved_memory.read,
        "low": _MPU_TASK_LOW,
        "high": _MPU_TASK_HIGH,
        "exit_pc": _MPU_EXIT,
        "first_start": False,
        "is_entry": None,
        "stkalign": True,
        "context_low": _MPU_CTX_LOW,
        "context_high": _MPU_CTX_HIGH,
    }
    read_calls.clear()
    restored_calls.clear()
    decode_calls.clear()
    seed, reason = _saved_seed(**saved_kwargs)
    assert reason == "ok" and seed is not None
    assert restored_calls[-1]["low"] == _MPU_TASK_LOW
    assert restored_calls[-1]["high"] == _MPU_TASK_HIGH
    assert restored_calls[-1]["context_low"] == _MPU_CTX_LOW
    assert restored_calls[-1]["context_high"] == _MPU_CTX_HIGH
    assert decode_calls[-1]["entry_pc"] is None
    assert read_calls and all(
        call[1]["stack_low"] == _MPU_CTX_LOW and call[1]["stack_high"] == _MPU_CTX_HIGH
        for call in read_calls
    )
    unstarted_memory = _MpuMemory()
    _write_mpu_context(
        unstarted_memory,
        top,
        r4vals=_MPU_INITIAL,
        pc=_MPU_ENTRY | 1,
        lr=_MPU_EXIT | 1,
    )
    _write_mpu_hw_frame(unstarted_memory, pc=_MPU_ENTRY | 1, lr=_MPU_EXIT | 1)
    entry = lambda address: address == _MPU_ENTRY  # noqa: E731
    seed, reason = _saved_seed(
        **{
            **saved_kwargs,
            "read": unstarted_memory.read,
            "is_entry": entry,
            "allow_unstarted": True,
        }
    )
    assert reason == "ok" and seed is not None
    assert seed.source == "unstarted"
    assert seed.root_reason == "task-entry"
    seed, reason = _saved_seed(
        **{
            **saved_kwargs,
            "read": unstarted_memory.read,
            "is_entry": entry,
            "first_start": True,
            "allow_unstarted": True,
        }
    )
    assert reason == "ok" and seed is not None
    assert seed.source == "unstarted"
    assert seed.root_reason == "task-entry"

    # EXC_RETURN checks: every guarded stage rejects thread/main EXC_RETURN.
    wrong_stack = 0xFFFFFFF9
    regs = {14: wrong_stack, 3: wrong_stack, 2: wrong_stack, 0: 0}

    def slot_reader(_address, size):
        return wrong_stack.to_bytes(4, "little") if size == 4 else None

    read_task_kwargs = {
        "read": slot_reader,
        "task_top": _MPU_TASK_LOW + 0x100,
        "task_low": _MPU_TASK_LOW,
        "task_high": _MPU_TASK_HIGH,
    }
    for port, stages in (
        (
            "arm-cm33-mpu",
            (
                "pendsv-entry",
                "pendsv-save-pending",
                "pendsv-save-partial",
                "pendsv-writeback",
                "pendsv-switch-call",
                "pendsv-exception-return",
            ),
        ),
        (
            "arm-cm3",
            (
                "pendsv-entry",
                "pendsv-save-pending",
                "pendsv-save-written",
                "pendsv-writeback",
                "pendsv-switch-call",
                "pendsv-select",
                "pendsv-saved-sp",
                "pendsv-restored-pending-psp",
                "pendsv-psp-written",
                "pendsv-exception-return",
            ),
        ),
        (
            "arm-cm4f",
            (
                "pendsv-entry",
                "pendsv-save-pending",
                "pendsv-save-written",
                "pendsv-writeback",
                "pendsv-switch-call",
                "pendsv-restored-pending-psp",
                "pendsv-psp-written",
                "pendsv-exception-return",
            ),
        ),
        (
            "arm-cm33-fpu",
            (
                "pendsv-entry",
                "pendsv-save-pending",
                "pendsv-save-written",
                "pendsv-writeback",
                "pendsv-switch-call",
                "pendsv-restored-pending-psp",
                "pendsv-psp-written",
                "pendsv-exception-return",
            ),
        ),
        (
            "arm-cm0",
            (
                "pendsv-entry",
                "pendsv-save-pending",
                "pendsv-save-written",
                "pendsv-writeback",
                "pendsv-switch-call",
                "pendsv-restored-pending-psp",
                "pendsv-psp-written",
                "pendsv-exception-return",
            ),
        ),
    ):
        for stage in stages:
            assert (
                _check_pendsv_exc_return(port, stage, regs, **read_task_kwargs)
                is not None
            ), (port, stage)
    for port, stages in (
        (
            "arm-cm33-mpu",
            (
                "svc-restore-general-regs",
                "svc-restore-context-done",
                "svc-psp-written",
                "svc-exception-return",
            ),
        ),
        (
            "arm-cm33",
            (
                "svc-restored-pending-psp",
                "svc-psp-written",
                "svc-exception-return",
            ),
        ),
        (
            "arm-cm0",
            (
                "svc-restored-pending-psp",
                "svc-psp-written",
                "svc-exception-return",
            ),
        ),
        (
            "arm-cm4f",
            (
                "svc-restored-pending-psp",
                "svc-psp-written",
                "svc-exception-return",
            ),
        ),
    ):
        for stage in stages:
            assert _check_svc_exc_return(port, stage, regs) is not None, (
                port,
                stage,
            )

    # Live core register mapping contracts.
    mapped = {register: 0x700 + register for register in range(13)}
    assert _live_core_mapping(
        "arm-cm0", "pendsv-exception-return", "restore-buffer", mapped
    ) == {register: mapped[register] for register in range(4, 12)}
    assert _live_core_mapping(
        "arm-cm0", "pendsv-writeback", "restore-buffer", mapped
    ) == {register: mapped[register] for register in (8, 9, 10, 11)}
    assert _live_core_mapping(
        "arm-cm3", "pendsv-exception-return", "live-frame-new", mapped
    ) == {register: mapped[register] for register in range(4, 12)}
    assert (
        _live_core_mapping("arm-cm0", "svc-entry", "first-start-buffer", mapped) == {}
    )
    assert _live_core_mapping("arm-cm33", "svc-entry", "first-start-live", mapped) == {}
    assert _live_core_mapping("arm-cm4f", "svc-entry", "first-start-live", mapped) == {
        register: mapped[register] for register in range(4, 12)
    }
    assert _live_core_mapping("arm-cm3", "pendsv-entry", "live-frame", mapped) == {
        register: mapped[register] for register in range(4, 12)
    }
