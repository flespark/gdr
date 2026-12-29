"""Compiled FreeRTOS ARM M-profile port sequence specifications (pure).

Each port spec lists the exact instruction sequence, literal targets, and stage
indices for the naked assembly transition functions.  The verifier in
:mod:`freertos.backtrace.arm_scheduler_switch` decodes the loaded ELF against
these specs; the specs never touch target memory or RTOS symbols directly.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

PROFILE_ID = "freertos/armv7-m/arm-cm3-pendsv-v1"
CM0_PROFILE_ID = "freertos/armv6-m/arm-cm0-pendsv-v1"
CM4F_PROFILE_ID = "freertos/armv7e-m/arm-cm4f-pendsv-v1"
CM33_PROFILE_ID = "freertos/armv8-m.mainline/arm-cm33-pendsv-v1"
CM33_FPU_PROFILE_ID = "freertos/armv8-m.mainline/arm-cm33-fpu-pendsv-v1"
CM33_SMP_PROFILE_ID = "freertos/armv8-m.mainline/arm-cm33-smp-pendsv-v1"
CM33_SMP_FPU_PROFILE_ID = "freertos/armv8-m.mainline/arm-cm33-smp-fpu-pendsv-v1"
CM33_MPU_PROFILE_ID = "freertos/armv8-m.mainline/arm-cm33-mpu-pendsv-v1"
CM33_MPU_FPU_PROFILE_ID = "freertos/armv8-m.mainline/arm-cm33-mpu-fpu-pendsv-v1"

_CORE_REGLIST = 0xFF0
_CORE_LR_REGLIST = 0x4FF0
_CM33_REGLIST = 0xFFC
_CM0_LOW_REGLIST = 0xF0
_CM0_R3_REGLIST = 0xF8
_CM0_SVC_REGLIST = 0x04
_CM33_SVC_REGLIST = 0x06
_R3_LR_PUSH = 0x108
_R3_LR_LDM = 0x4008
_R0_R3_REGLIST = 0x09
_CONTROL_SYSM = 0x14
_MSP_SYSM = 0x08
_PSP_SYSM = 0x09
_PSPLIM_SYSM = 0x0B
_BASEPRI_SYSM = 0x11
_VTOR_ADDRESS = 0xE000ED08
_MPU_CTRL_ADDRESS = 0xE000ED94
_MPU_RNR_ADDRESS = 0xE000ED98
_MPU_RBAR_ADDRESS = 0xE000ED9C
_MPU_MAIR0_ADDRESS = 0xE000EDC0
_MAX_PROFILE_INSTRUCTIONS = 96
_MASK_PRIORITY_TOKEN = "mov_basepri_mask:r0"


@dataclass(frozen=True)
class _PortSpec:
    """Expected symbol sequences and exact stage indices for one port."""

    port: str
    profile_id: str
    pendsv_symbol: str
    svc_symbol: str
    start_first_symbol: str
    switch_symbol: str
    pendsv_expected: tuple[tuple[str, Mapping[str, int | bool | str]], ...]
    svc_expected: tuple[tuple[str, Mapping[str, int | bool | str]], ...]
    start_expected: tuple[tuple[str, Mapping[str, int | bool | str]], ...]
    pendsv_tcb_literals: tuple[int, ...]
    svc_tcb_literals: tuple[int, ...]
    start_vtor_literal: int | None
    basepri_mask_index: int | None
    pendsv_entry_idx: int
    pendsv_save_pending_idx: int
    pendsv_save_written_idx: int | None
    pendsv_writeback_idx: int
    pendsv_switch_call_idx: int
    pendsv_after_switch_idx: int
    pendsv_select_idx: int
    pendsv_saved_sp_idx: int
    pendsv_restored_pending_psp_idx: int
    pendsv_psp_written_idx: int | None
    pendsv_exception_return_idx: int
    svc_entry_idx: int
    svc_saved_sp_idx: int
    svc_restored_pending_psp_idx: int
    svc_psp_written_idx: int
    svc_exception_return_idx: int
    start_first_svc_idx: int
    pendsv_smp_pools: tuple[int, ...] = ()
    svc_smp_pools: tuple[int, ...] = ()
    is_smp: bool = False
    context_in_tcb: bool = False
    svc_handler_symbol: str | None = None
    svc_handler_expected: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = ()
    svc_handler_targets: tuple[tuple[int, str], ...] = ()
    pendsv_extra_literals: tuple[tuple[int, int], ...] = ()
    svc_extra_literals: tuple[tuple[int, int], ...] = ()
    pendsv_save_partial_idx: int | None = None
    pendsv_program_mpu_idx: int | None = None
    pendsv_restore_context_idx: int | None = None
    pendsv_restore_context_done_idx: int | None = None
    svc_restore_context_done_idx: int | None = None
    mpu_regions: int | None = None


_MPU_SPEC_REGISTERS = (
    ("mov_imm", {"rd": 3, "imm": 4}),
    ("str_imm", {"rt": 3, "rn": 1, "imm": 0}),
    (
        "ldmia",
        {
            "rn": 0,
            "wback": True,
            "load": True,
            "direction": "ia",
            "reglist": _CORE_REGLIST,
        },
    ),
    (
        "stmia",
        {
            "rn": 2,
            "wback": False,
            "load": False,
            "direction": "ia",
            "reglist": _CORE_REGLIST,
        },
    ),
)


def _mpu_region_blocks(
    regions: int,
) -> tuple[tuple[str, Mapping[str, int | bool | str]], ...]:
    numbers = (4,) if regions == 8 else (4, 8, 12)
    blocks: list[tuple[str, Mapping[str, int | bool | str]]] = []
    for number in numbers:
        block = list(_MPU_SPEC_REGISTERS)
        block[0] = ("mov_imm", {"rd": 3, "imm": number})
        blocks.extend(block)
    return tuple(blocks)


def _mpu_program_expected(
    regions: int,
) -> tuple[tuple[tuple[str, Mapping[str, int | bool | str]], ...], dict[str, int]]:
    blocks = _mpu_region_blocks(regions)
    body: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("ldr_literal", {"rt": 2}),
        ("ldr_imm", {"rt": 0, "rn": 2, "imm": 0}),
        ("dmb", {}),
        ("ldr_literal", {"rt": 1}),
        ("ldr_imm", {"rt": 2, "rn": 1, "imm": 0}),
        ("bic_imm", {"rd": 2, "rn": 2, "imm": 1}),
        ("str_imm", {"rt": 2, "rn": 1, "imm": 0}),
        ("adds", {"rd": 0, "rn": 0, "imm": 4, "set_flags": True}),
        ("ldr_imm", {"rt": 1, "rn": 0, "imm": 0}),
        ("ldr_literal", {"rt": 2}),
        ("str_imm", {"rt": 1, "rn": 2, "imm": 0}),
        ("adds", {"rd": 0, "rn": 0, "imm": 4, "set_flags": True}),
        ("ldr_literal", {"rt": 1}),
        ("ldr_literal", {"rt": 2}),
    )
    enable_index = len(body) + len(blocks)
    enable = (
        ("ldr_literal", {"rt": 1}),
        ("ldr_imm", {"rt": 2, "rn": 1, "imm": 0}),
        ("orr_imm", {"rd": 2, "rn": 2, "imm": 1}),
        ("str_imm", {"rt": 2, "rn": 1, "imm": 0}),
        ("dsb", {}),
    )
    return (*body, *blocks, *enable), {
        "mair": 9,
        "rnr": 12,
        "rbar": 13,
        "enable": enable_index,
        "restore": enable_index + len(enable),
    }


def _mpu_svc_handler_expected() -> tuple[
    tuple[str, Mapping[str, int | bool | str]], ...
]:
    return (
        ("tst_imm", {"rn": 14, "imm": 4}),
        ("it", {"firstcond": 0, "mask": 12}),
        ("mrs", {"rd": 0, "sysm": _MSP_SYSM}),
        ("mrs", {"rd": 0, "sysm": _PSP_SYSM}),
        ("ldr_imm", {"rt": 1, "rn": 0, "imm": 24}),
        ("ldrb_imm", {"rt": 2, "rn": 1, "imm": -2}),
        ("cmp", {"rn": 2, "imm": 70}),
        ("b_cond", {"cond": "lt"}),
        ("cmp", {"rn": 2, "imm": 104}),
        ("b_cond", {"cond": "eq"}),
        ("b", {}),
        ("mov", {"rm": 14, "set_flags": False, "rd": 1}),
        ("b", {}),
        ("mov", {"rm": 14, "set_flags": False, "rd": 1}),
        ("b", {}),
    )


def _mpu_port_spec(port: str, switch_start: int, regions: int) -> _PortSpec:
    fpu = port == "arm-cm33-mpu-fpu"
    program, program_idx = _mpu_program_expected(regions)
    fpu_save = (
        (
            ("add", {"rn": 2, "immediate": 32, "set_flags": False, "rd": 2}),
            ("tst_imm", {"rn": 14, "imm": 16}),
            ("it", {"firstcond": 0, "mask": 2}),
            ("vstmia", {"rn": 1, "first": 16, "count": 16, "single": True}),
            (
                "vldmia",
                {"rn": 2, "first": 0, "count": 17, "single": True, "wback": False},
            ),
            ("vstmia", {"rn": 1, "first": 0, "count": 17, "single": True}),
            ("sub", {"rn": 2, "immediate": 32, "set_flags": False, "rd": 2}),
        )
        if fpu
        else ()
    )
    fpu_restore = (
        (
            ("tst_imm", {"rn": 14, "imm": 16}),
            ("it", {"firstcond": 0, "mask": 2}),
            ("vldmdb", {"rn": 1, "first": 0, "count": 17, "single": True}),
            ("vstmia", {"rn": 2, "first": 0, "count": 17, "single": True}),
            ("vldmdb", {"rn": 1, "first": 16, "count": 16, "single": True}),
        )
        if fpu
        else ()
    )
    save_prefix: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("ldr_literal", {"rt": 2}),
        ("ldr_imm", {"rt": 0, "rn": 2, "imm": 0}),
        ("ldr_imm", {"rt": 1, "rn": 0, "imm": 0}),
        ("mrs", {"rd": 2, "sysm": _PSP_SYSM}),
    )
    save_general: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        (
            "stmia",
            {
                "rn": 1,
                "wback": True,
                "load": False,
                "direction": "ia",
                "reglist": _CORE_REGLIST,
            },
        ),
        (
            "ldmia",
            {
                "rn": 2,
                "wback": False,
                "load": True,
                "direction": "ia",
                "reglist": _CORE_REGLIST,
            },
        ),
        (
            "stmia",
            {
                "rn": 1,
                "wback": True,
                "load": False,
                "direction": "ia",
                "reglist": _CORE_REGLIST,
            },
        ),
    )
    save_special: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("mrs", {"rd": 3, "sysm": _PSPLIM_SYSM}),
        ("mrs", {"rd": 4, "sysm": _CONTROL_SYSM}),
        (
            "stmia",
            {
                "rn": 1,
                "wback": True,
                "load": False,
                "direction": "ia",
                "reglist": 16412,
            },
        ),
        ("str_imm", {"rt": 1, "rn": 0, "imm": 0}),
    )
    select: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("mov_imm", {"rd": 0, "imm": 4}),
        ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
        ("dsb", {}),
        ("isb", {}),
        ("bl", {"target": switch_start}),
        ("mov_imm", {"rd": 0, "imm": 0}),
        ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
    )
    restore_prefix: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("ldr_literal", {"rt": 2}),
        ("ldr_imm", {"rt": 0, "rn": 2, "imm": 0}),
        ("ldr_imm", {"rt": 1, "rn": 0, "imm": 0}),
    )
    restore_special: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        (
            "ldmdb",
            {
                "rn": 1,
                "wback": True,
                "load": True,
                "direction": "db",
                "reglist": 16412,
            },
        ),
        ("msr", {"rn": 2, "sysm": _PSP_SYSM}),
        ("msr", {"rn": 3, "sysm": _PSPLIM_SYSM}),
        ("msr", {"rn": 4, "sysm": _CONTROL_SYSM}),
    )
    restore_general: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        (
            "ldmdb",
            {
                "rn": 1,
                "wback": True,
                "load": True,
                "direction": "db",
                "reglist": _CORE_REGLIST,
            },
        ),
        (
            "stmia",
            {
                "rn": 2,
                "wback": True,
                "load": False,
                "direction": "ia",
                "reglist": _CORE_REGLIST,
            },
        ),
        (
            "ldmdb",
            {
                "rn": 1,
                "wback": True,
                "load": True,
                "direction": "db",
                "reglist": _CORE_REGLIST,
            },
        ),
    )
    restore_done: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("str_imm", {"rt": 1, "rn": 0, "imm": 0}),
        ("bx", {"rm": 14}),
    )
    pendsv_prefix = save_prefix + fpu_save
    pendsv_save_pending = len(save_prefix)
    pendsv_save_partial = len(save_prefix) + len(fpu_save) + 1
    pendsv_switch_call = (
        len(pendsv_prefix) + len(save_general) + len(save_special) + len(select) - 3
    )
    pendsv_after_switch = pendsv_switch_call + 1
    program_start = (
        len(pendsv_prefix) + len(save_general) + len(save_special) + len(select)
    )
    restore_start = program_start + len(program)
    select_load_idx = restore_start + 2
    saved_sp_idx = restore_start + len(restore_prefix)
    restored_general_idx = saved_sp_idx + len(restore_special)
    restore_done_idx = (
        saved_sp_idx + len(restore_special) + len(restore_general) + len(fpu_restore)
    )
    exception_return_idx = restore_done_idx + 1
    pendsv_expected = (
        *pendsv_prefix,
        *save_general,
        *save_special,
        *select,
        *program,
        *restore_prefix,
        *restore_special,
        *restore_general,
        *fpu_restore,
        *restore_done,
    )
    pendsv_extra_literals = (
        (program_start + 3, _MPU_CTRL_ADDRESS),
        (program_start + program_idx["mair"], _MPU_MAIR0_ADDRESS),
        (program_start + program_idx["rnr"], _MPU_RNR_ADDRESS),
        (program_start + program_idx["rbar"], _MPU_RBAR_ADDRESS),
        (program_start + program_idx["enable"], _MPU_CTRL_ADDRESS),
    )
    # vRestoreContextOfFirstTask mirrors the MPU program plus first-start restore.
    svc_program, svc_program_idx = _mpu_program_expected(regions)
    first_restore_prefix: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("ldr_literal", {"rt": 2}),
        ("ldr_imm", {"rt": 0, "rn": 2, "imm": 0}),
        ("ldr_imm", {"rt": 1, "rn": 0, "imm": 0}),
    )
    svc_restore_done: tuple[tuple[str, Mapping[str, int | bool | str]], ...] = (
        ("str_imm", {"rt": 1, "rn": 0, "imm": 0}),
        ("mov_imm", {"rd": 0, "imm": 0}),
        ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
        ("bx", {"rm": 14}),
    )
    svc_expected = (
        *svc_program,
        *first_restore_prefix,
        *restore_special,
        *restore_general,
        *svc_restore_done,
    )
    svc_restore_start = len(svc_program)
    svc_saved_sp_idx = svc_restore_start + len(first_restore_prefix)
    svc_restored_general_idx = svc_saved_sp_idx + len(restore_special)
    svc_done_idx = svc_restored_general_idx + len(restore_general)
    svc_live_start_idx = svc_done_idx + 1
    svc_exception_return_idx = svc_done_idx + 3
    svc_extra_literals = (
        (3, _MPU_CTRL_ADDRESS),
        (svc_program_idx["mair"], _MPU_MAIR0_ADDRESS),
        (svc_program_idx["rnr"], _MPU_RNR_ADDRESS),
        (svc_program_idx["rbar"], _MPU_RBAR_ADDRESS),
        (svc_program_idx["enable"], _MPU_CTRL_ADDRESS),
    )
    return _PortSpec(
        port=port,
        profile_id=CM33_MPU_FPU_PROFILE_ID if fpu else CM33_MPU_PROFILE_ID,
        pendsv_symbol="PendSV_Handler",
        svc_symbol="vRestoreContextOfFirstTask",
        start_first_symbol="vStartFirstTask",
        switch_symbol="vTaskSwitchContext",
        pendsv_expected=pendsv_expected,
        svc_expected=svc_expected,
        start_expected=(
            ("ldr_literal", {"rt": 0}),
            ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
            ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
            ("msr", {"rn": 0, "sysm": _MSP_SYSM}),
            ("cpsie", {"flag": "i"}),
            ("cpsie", {"flag": "f"}),
            ("dsb", {}),
            ("isb", {}),
            ("svc", {"imm": 102}),
            ("nop", {}),
        ),
        pendsv_tcb_literals=(0, program_start, restore_start),
        svc_tcb_literals=(0, svc_restore_start),
        start_vtor_literal=0,
        basepri_mask_index=len(pendsv_prefix) + len(save_general) + len(save_special),
        pendsv_entry_idx=0,
        pendsv_save_pending_idx=pendsv_save_pending,
        pendsv_save_written_idx=None,
        pendsv_writeback_idx=len(pendsv_prefix) + len(save_general) + len(save_special),
        pendsv_switch_call_idx=pendsv_switch_call,
        pendsv_after_switch_idx=pendsv_after_switch,
        pendsv_select_idx=select_load_idx,
        pendsv_saved_sp_idx=saved_sp_idx,
        pendsv_restored_pending_psp_idx=restored_general_idx,
        pendsv_psp_written_idx=None,
        pendsv_exception_return_idx=exception_return_idx,
        svc_entry_idx=0,
        svc_saved_sp_idx=svc_saved_sp_idx,
        svc_restored_pending_psp_idx=svc_restored_general_idx,
        svc_psp_written_idx=svc_live_start_idx,
        svc_exception_return_idx=svc_exception_return_idx,
        start_first_svc_idx=8,
        context_in_tcb=True,
        svc_handler_symbol="SVC_Handler",
        svc_handler_expected=_mpu_svc_handler_expected(),
        svc_handler_targets=(
            (7, "syscall_enter"),
            (9, "syscall_exit"),
            (10, "vPortSVCHandler_C"),
            (12, "vSystemCallEnter"),
            (14, "vSystemCallExit"),
        ),
        pendsv_extra_literals=pendsv_extra_literals,
        svc_extra_literals=svc_extra_literals,
        pendsv_save_partial_idx=pendsv_save_partial,
        pendsv_program_mpu_idx=program_start,
        pendsv_restore_context_idx=restore_start,
        pendsv_restore_context_done_idx=restore_done_idx,
        svc_restore_context_done_idx=svc_done_idx,
        mpu_regions=regions,
    )


def _port_spec(port: str, switch_start: int, *, regions: int = 8) -> _PortSpec:
    """Return the exact compiled-sequence specification for ``port``."""
    if port in ("arm-cm33-mpu", "arm-cm33-mpu-fpu"):
        return _mpu_port_spec(port, switch_start, regions)
    if port == "arm-cm4f":
        return _PortSpec(
            port="arm-cm4f",
            profile_id=CM4F_PROFILE_ID,
            pendsv_symbol="PendSV_Handler",
            svc_symbol="SVC_Handler",
            start_first_symbol="prvPortStartFirstTask",
            switch_symbol="vTaskSwitchContext",
            pendsv_expected=(
                ("mrs", {"rd": 0, "sysm": _PSP_SYSM}),
                ("isb", {}),
                ("ldr_literal", {"rt": 3}),
                ("ldr_imm", {"rt": 2, "rn": 3, "imm": 0}),
                ("tst_imm", {"rn": 14, "imm": 16}),
                ("it", {"firstcond": 0, "mask": 8}),
                (
                    "vstmdb",
                    {
                        "rn": 0,
                        "single": True,
                        "first": 16,
                        "count": 16,
                    },
                ),
                (
                    "stmdb",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": False,
                        "direction": "db",
                        "reglist": _CORE_LR_REGLIST,
                    },
                ),
                ("str_imm", {"rt": 0, "rn": 2, "imm": 0}),
                ("push", {"reglist": _R0_R3_REGLIST}),
                ("mov_basepri_mask", {"rd": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("dsb", {}),
                ("isb", {}),
                ("bl", {"target": switch_start}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("pop", {"reglist": _R0_R3_REGLIST}),
                ("ldr_imm", {"rt": 1, "rn": 3, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CORE_LR_REGLIST,
                    },
                ),
                ("tst_imm", {"rn": 14, "imm": 16}),
                ("it", {"firstcond": 0, "mask": 8}),
                (
                    "vldmia",
                    {
                        "rn": 0,
                        "single": True,
                        "first": 16,
                        "count": 16,
                    },
                ),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("isb", {}),
                ("bx", {"rm": 14}),
            ),
            svc_expected=(
                ("ldr_literal", {"rt": 3}),
                ("ldr_imm", {"rt": 1, "rn": 3, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CORE_LR_REGLIST,
                    },
                ),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("isb", {}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("bx", {"rm": 14}),
            ),
            start_expected=(
                ("ldr_literal", {"rt": 0}),
                ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _MSP_SYSM}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _CONTROL_SYSM}),
                ("cpsie", {"flag": "i"}),
                ("cpsie", {"flag": "f"}),
                ("dsb", {}),
                ("isb", {}),
                ("svc", {"imm": 0}),
                ("nop", {}),
            ),
            pendsv_tcb_literals=(2,),
            svc_tcb_literals=(0,),
            start_vtor_literal=0,
            basepri_mask_index=10,
            pendsv_entry_idx=0,
            pendsv_save_pending_idx=4,
            pendsv_save_written_idx=8,
            pendsv_writeback_idx=9,
            pendsv_switch_call_idx=14,
            pendsv_after_switch_idx=15,
            pendsv_select_idx=19,
            pendsv_saved_sp_idx=20,
            pendsv_restored_pending_psp_idx=24,
            pendsv_psp_written_idx=25,
            pendsv_exception_return_idx=26,
            svc_entry_idx=0,
            svc_saved_sp_idx=3,
            svc_restored_pending_psp_idx=4,
            svc_psp_written_idx=5,
            svc_exception_return_idx=8,
            start_first_svc_idx=10,
        )
    if port == "arm-cm0":
        return _PortSpec(
            port="arm-cm0",
            profile_id=CM0_PROFILE_ID,
            pendsv_symbol="PendSV_Handler",
            svc_symbol="vRestoreContextOfFirstTask",
            start_first_symbol="vStartFirstTask",
            switch_symbol="vTaskSwitchContext",
            pendsv_expected=(
                ("mrs", {"rd": 0, "sysm": _PSP_SYSM}),
                ("ldr_literal", {"rt": 2}),
                ("ldr_imm", {"rt": 1, "rn": 2, "imm": 0}),
                ("subs", {"rd": 0, "rn": 0, "imm": 36, "set_flags": True}),
                ("str_imm", {"rt": 0, "rn": 1, "imm": 0}),
                ("mov", {"rd": 3, "rm": 14, "set_flags": False}),
                (
                    "stmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": False,
                        "direction": "ia",
                        "reglist": _CM0_R3_REGLIST,
                    },
                ),
                ("mov", {"rd": 4, "rm": 8, "set_flags": False}),
                ("mov", {"rd": 5, "rm": 9, "set_flags": False}),
                ("mov", {"rd": 6, "rm": 10, "set_flags": False}),
                ("mov", {"rd": 7, "rm": 11, "set_flags": False}),
                (
                    "stmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": False,
                        "direction": "ia",
                        "reglist": _CM0_LOW_REGLIST,
                    },
                ),
                ("cpsid", {"flag": "i"}),
                ("bl", {"target": switch_start}),
                ("cpsie", {"flag": "i"}),
                ("ldr_literal", {"rt": 2}),
                ("ldr_imm", {"rt": 1, "rn": 2, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                ("adds", {"rd": 0, "rn": 0, "imm": 20, "set_flags": True}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM0_LOW_REGLIST,
                    },
                ),
                ("mov", {"rd": 8, "rm": 4, "set_flags": False}),
                ("mov", {"rd": 9, "rm": 5, "set_flags": False}),
                ("mov", {"rd": 10, "rm": 6, "set_flags": False}),
                ("mov", {"rd": 11, "rm": 7, "set_flags": False}),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("subs", {"rd": 0, "rn": 0, "imm": 36, "set_flags": True}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM0_R3_REGLIST,
                    },
                ),
                ("bx", {"rm": 3}),
            ),
            svc_expected=(
                ("ldr_literal", {"rt": 2}),
                ("ldr_imm", {"rt": 1, "rn": 2, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM0_SVC_REGLIST,
                    },
                ),
                ("mov_imm", {"rd": 1, "imm": 2}),
                ("msr", {"rn": 1, "sysm": _CONTROL_SYSM}),
                ("adds", {"rd": 0, "rn": 0, "imm": 32, "set_flags": True}),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("isb", {}),
                ("bx", {"rm": 2}),
            ),
            start_expected=(
                ("cpsie", {"flag": "i"}),
                ("dsb", {}),
                ("isb", {}),
                ("svc", {}),
            ),
            pendsv_tcb_literals=(1, 15),
            svc_tcb_literals=(0,),
            start_vtor_literal=None,
            basepri_mask_index=None,
            pendsv_entry_idx=0,
            pendsv_save_pending_idx=3,
            pendsv_save_written_idx=None,
            pendsv_writeback_idx=12,
            pendsv_switch_call_idx=13,
            pendsv_after_switch_idx=14,
            pendsv_select_idx=17,
            pendsv_saved_sp_idx=18,
            pendsv_restored_pending_psp_idx=24,
            pendsv_psp_written_idx=25,
            pendsv_exception_return_idx=27,
            svc_entry_idx=0,
            svc_saved_sp_idx=3,
            svc_restored_pending_psp_idx=7,
            svc_psp_written_idx=8,
            svc_exception_return_idx=9,
            start_first_svc_idx=3,
        )
    if port in ("arm-cm33-smp", "arm-cm33-smp-fpu"):
        fpu = port == "arm-cm33-smp-fpu"
        fpu_save = (
            (
                ("tst_imm", {"rn": 14, "imm": 16}),
                ("it", {"firstcond": 0, "mask": 8}),
                (
                    "vstmdb",
                    {"rn": 0, "single": True, "first": 16, "count": 16},
                ),
            )
            if fpu
            else ()
        )
        fpu_restore = (
            (
                ("tst_imm", {"rn": 3, "imm": 16}),
                ("it", {"firstcond": 0, "mask": 8}),
                (
                    "vldmia",
                    {"rn": 0, "single": True, "first": 16, "count": 16},
                ),
            )
            if fpu
            else ()
        )
        s_off = 3 if fpu else 0
        r_off = 3 if fpu else 0
        return _PortSpec(
            port=port,
            profile_id=CM33_SMP_FPU_PROFILE_ID if fpu else CM33_SMP_PROFILE_ID,
            pendsv_symbol="PendSV_Handler",
            svc_symbol="vRestoreContextOfFirstTask",
            start_first_symbol="vStartFirstTask",
            switch_symbol="vTaskSwitchContext",
            pendsv_expected=(
                ("mrs", {"rd": 0, "sysm": _PSP_SYSM}),
                *fpu_save,
                ("mrs", {"rd": 2, "sysm": _PSPLIM_SYSM}),
                ("mov", {"rd": 3, "rm": 14, "set_flags": False}),
                (
                    "stmdb",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": False,
                        "direction": "db",
                        "reglist": _CM33_REGLIST,
                    },
                ),
                ("ldr_literal", {"rt": 1}),
                (
                    "ldmia",
                    {
                        "rn": 1,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": 12,
                    },
                ),
                ("ldr_imm", {"rt": 2, "rn": 2, "imm": 0}),
                (
                    "ldr_reg",
                    {"rt": 1, "rn": 3, "rm": 2, "shift_amount": 2},
                ),
                ("str_imm", {"rt": 0, "rn": 1, "imm": 0}),
                ("mov_imm", {"rd": 0, "imm": 4}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("dsb", {}),
                ("isb", {}),
                ("mov", {"rd": 0, "rm": 2, "set_flags": False}),
                ("bl", {"target": switch_start}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("ldr_literal", {"rt": 1}),
                (
                    "ldmia",
                    {
                        "rn": 1,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": 12,
                    },
                ),
                ("ldr_imm", {"rt": 2, "rn": 2, "imm": 0}),
                (
                    "ldr_reg",
                    {"rt": 1, "rn": 3, "rm": 2, "shift_amount": 2},
                ),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM33_REGLIST,
                    },
                ),
                *fpu_restore,
                ("msr", {"rn": 2, "sysm": _PSPLIM_SYSM}),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("bx", {"rm": 3}),
            ),
            svc_expected=(
                ("ldr_literal", {"rt": 1}),
                (
                    "ldmia",
                    {
                        "rn": 1,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": 12,
                    },
                ),
                ("ldr_imm", {"rt": 2, "rn": 2, "imm": 0}),
                (
                    "ldr_reg",
                    {"rt": 1, "rn": 3, "rm": 2, "shift_amount": 2},
                ),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM33_SVC_REGLIST,
                    },
                ),
                ("msr", {"rn": 1, "sysm": _PSPLIM_SYSM}),
                ("mrs", {"rd": 1, "sysm": _CONTROL_SYSM}),
                ("orr_imm", {"rd": 1, "rn": 1, "imm": 2}),
                ("msr", {"rn": 1, "sysm": _CONTROL_SYSM}),
                ("adds", {"rd": 0, "rn": 0, "imm": 32, "set_flags": True}),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("isb", {}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("bx", {"rm": 2}),
            ),
            start_expected=(
                ("ldr_literal", {"rt": 0}),
                ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _MSP_SYSM}),
                ("cpsie", {"flag": "i"}),
                ("cpsie", {"flag": "f"}),
                ("dsb", {}),
                ("isb", {}),
                ("svc", {"imm": 102}),
                ("nop", {}),
            ),
            pendsv_tcb_literals=(),
            svc_tcb_literals=(),
            start_vtor_literal=0,
            basepri_mask_index=9 + s_off,
            pendsv_entry_idx=0,
            pendsv_save_pending_idx=1 if fpu else 3,
            pendsv_save_written_idx=8 + s_off,
            pendsv_writeback_idx=9 + s_off,
            pendsv_switch_call_idx=14 + s_off,
            pendsv_after_switch_idx=15 + s_off,
            pendsv_select_idx=21 + s_off,
            pendsv_saved_sp_idx=22 + s_off,
            pendsv_restored_pending_psp_idx=24 + s_off + r_off,
            pendsv_psp_written_idx=None,
            pendsv_exception_return_idx=25 + s_off + r_off,
            svc_entry_idx=0,
            svc_saved_sp_idx=5,
            svc_restored_pending_psp_idx=11,
            svc_psp_written_idx=12,
            svc_exception_return_idx=15,
            start_first_svc_idx=8,
            pendsv_smp_pools=(4 + s_off, 17 + s_off),
            svc_smp_pools=(0,),
            is_smp=True,
        )
    if port in ("arm-cm33", "arm-cm33-fpu"):
        fpu = port == "arm-cm33-fpu"
        fpu_save = (
            (
                ("tst_imm", {"rn": 14, "imm": 16}),
                ("it", {"firstcond": 0, "mask": 8}),
                (
                    "vstmdb",
                    {"rn": 0, "single": True, "first": 16, "count": 16},
                ),
            )
            if fpu
            else ()
        )
        fpu_restore = (
            (
                ("tst_imm", {"rn": 3, "imm": 16}),
                ("it", {"firstcond": 0, "mask": 8}),
                (
                    "vldmia",
                    {"rn": 0, "single": True, "first": 16, "count": 16},
                ),
            )
            if fpu
            else ()
        )
        s_off = 3 if fpu else 0
        r_off = 3 if fpu else 0
        return _PortSpec(
            port=port,
            profile_id=CM33_FPU_PROFILE_ID if fpu else CM33_PROFILE_ID,
            pendsv_symbol="PendSV_Handler",
            svc_symbol="vRestoreContextOfFirstTask",
            start_first_symbol="vStartFirstTask",
            switch_symbol="vTaskSwitchContext",
            pendsv_expected=(
                ("mrs", {"rd": 0, "sysm": _PSP_SYSM}),
                *fpu_save,
                ("mrs", {"rd": 2, "sysm": _PSPLIM_SYSM}),
                ("mov", {"rd": 3, "rm": 14, "set_flags": False}),
                (
                    "stmdb",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": False,
                        "direction": "db",
                        "reglist": _CM33_REGLIST,
                    },
                ),
                ("ldr_literal", {"rt": 2}),
                ("ldr_imm", {"rt": 1, "rn": 2, "imm": 0}),
                ("str_imm", {"rt": 0, "rn": 1, "imm": 0}),
                ("mov_basepri_mask", {"rd": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("dsb", {}),
                ("isb", {}),
                ("bl", {"target": switch_start}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("ldr_literal", {"rt": 2}),
                ("ldr_imm", {"rt": 1, "rn": 2, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM33_REGLIST,
                    },
                ),
                *fpu_restore,
                ("msr", {"rn": 2, "sysm": _PSPLIM_SYSM}),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("bx", {"rm": 3}),
            ),
            svc_expected=(
                ("ldr_literal", {"rt": 2}),
                ("ldr_imm", {"rt": 1, "rn": 2, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
                (
                    "ldmia",
                    {
                        "rn": 0,
                        "wback": True,
                        "load": True,
                        "direction": "ia",
                        "reglist": _CM33_SVC_REGLIST,
                    },
                ),
                ("msr", {"rn": 1, "sysm": _PSPLIM_SYSM}),
                ("mrs", {"rd": 1, "sysm": _CONTROL_SYSM}),
                ("orr_imm", {"rd": 1, "rn": 1, "imm": 2}),
                ("msr", {"rn": 1, "sysm": _CONTROL_SYSM}),
                ("adds", {"rd": 0, "rn": 0, "imm": 32, "set_flags": True}),
                ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
                ("isb", {}),
                ("mov_imm", {"rd": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
                ("bx", {"rm": 2}),
            ),
            start_expected=(
                ("ldr_literal", {"rt": 0}),
                ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
                ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
                ("msr", {"rn": 0, "sysm": _MSP_SYSM}),
                ("cpsie", {"flag": "i"}),
                ("cpsie", {"flag": "f"}),
                ("dsb", {}),
                ("isb", {}),
                ("svc", {}),
                ("nop", {}),
            ),
            pendsv_tcb_literals=(4 + s_off, 14 + s_off),
            svc_tcb_literals=(0,),
            start_vtor_literal=0,
            basepri_mask_index=7 + s_off,
            pendsv_entry_idx=0,
            pendsv_save_pending_idx=1 if fpu else 3,
            pendsv_save_written_idx=6 + s_off,
            pendsv_writeback_idx=7 + s_off,
            pendsv_switch_call_idx=11 + s_off,
            pendsv_after_switch_idx=12 + s_off,
            pendsv_select_idx=16 + s_off,
            pendsv_saved_sp_idx=17 + s_off,
            pendsv_restored_pending_psp_idx=19 + s_off + r_off,
            pendsv_psp_written_idx=None,
            pendsv_exception_return_idx=20 + s_off + r_off,
            svc_entry_idx=0,
            svc_saved_sp_idx=3,
            svc_restored_pending_psp_idx=9,
            svc_psp_written_idx=10,
            svc_exception_return_idx=13,
            start_first_svc_idx=8,
        )
    return _PortSpec(
        port="arm-cm3",
        profile_id=PROFILE_ID,
        pendsv_symbol="PendSV_Handler",
        svc_symbol="SVC_Handler",
        start_first_symbol="prvPortStartFirstTask",
        switch_symbol="vTaskSwitchContext",
        pendsv_expected=(
            ("mrs", {"rd": 0, "sysm": _PSP_SYSM}),
            ("isb", {}),
            ("ldr_literal", {"rt": 3}),
            ("ldr_imm", {"rt": 2, "rn": 3, "imm": 0}),
            (
                "stmdb",
                {
                    "rn": 0,
                    "wback": True,
                    "load": False,
                    "direction": "db",
                    "reglist": _CORE_REGLIST,
                },
            ),
            ("str_imm", {"rt": 0, "rn": 2, "imm": 0}),
            ("push", {"reglist": _R3_LR_PUSH}),
            ("mov_basepri_mask", {"rd": 0}),
            ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
            ("bl", {"target": switch_start}),
            ("mov_imm", {"rd": 0, "imm": 0}),
            ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
            (
                "ldmia",
                {
                    "rn": 13,
                    "wback": True,
                    "load": True,
                    "direction": "ia",
                    "reglist": _R3_LR_LDM,
                },
            ),
            ("ldr_imm", {"rt": 1, "rn": 3, "imm": 0}),
            ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
            (
                "ldmia",
                {
                    "rn": 0,
                    "wback": True,
                    "load": True,
                    "direction": "ia",
                    "reglist": _CORE_REGLIST,
                },
            ),
            ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
            ("isb", {}),
            ("bx", {"rm": 14}),
        ),
        svc_expected=(
            ("ldr_literal", {"rt": 3}),
            ("ldr_imm", {"rt": 1, "rn": 3, "imm": 0}),
            ("ldr_imm", {"rt": 0, "rn": 1, "imm": 0}),
            (
                "ldmia",
                {
                    "rn": 0,
                    "wback": True,
                    "load": True,
                    "direction": "ia",
                    "reglist": _CORE_REGLIST,
                },
            ),
            ("msr", {"rn": 0, "sysm": _PSP_SYSM}),
            ("isb", {}),
            ("mov_imm", {"rd": 0, "imm": 0}),
            ("msr", {"rn": 0, "sysm": _BASEPRI_SYSM}),
            ("orr_imm", {"rd": 14, "rn": 14, "imm": 13}),
            ("bx", {"rm": 14}),
        ),
        start_expected=(
            ("ldr_literal", {"rt": 0}),
            ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
            ("ldr_imm", {"rt": 0, "rn": 0, "imm": 0}),
            ("msr", {"rn": 0, "sysm": _MSP_SYSM}),
            ("cpsie", {"flag": "i"}),
            ("cpsie", {"flag": "f"}),
            ("dsb", {}),
            ("isb", {}),
            ("svc", {"imm": 0}),
            ("nop", {}),
        ),
        pendsv_tcb_literals=(2,),
        svc_tcb_literals=(0,),
        start_vtor_literal=0,
        basepri_mask_index=7,
        pendsv_entry_idx=0,
        pendsv_save_pending_idx=4,
        pendsv_save_written_idx=5,
        pendsv_writeback_idx=6,
        pendsv_switch_call_idx=9,
        pendsv_after_switch_idx=10,
        pendsv_select_idx=14,
        pendsv_saved_sp_idx=15,
        pendsv_restored_pending_psp_idx=16,
        pendsv_psp_written_idx=17,
        pendsv_exception_return_idx=18,
        svc_entry_idx=0,
        svc_saved_sp_idx=3,
        svc_restored_pending_psp_idx=4,
        svc_psp_written_idx=5,
        svc_exception_return_idx=9,
        start_first_svc_idx=8,
    )
