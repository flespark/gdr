/*
 * SPDX-License-Identifier: MIT
 * Copyright (C) 2021 Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * Integer M-mode frame from FreeRTOS V11.1.0 portable/GCC/RISC-V.
 * The MIT permission notice is in the repository LICENSE.
 */
#include "freertos_riscv.h"
#include "riscv_asm.h"

#define FRAME_BYTES (FRAME_WORDS * WORD_BYTES)
#define MSTATUS_OFFSET (MSTATUS_SLOT * WORD_BYTES)
#define CRITICAL_NESTING_OFFSET (CRITICAL_NESTING_SLOT * WORD_BYTES)

.macro frame_gprs access
    .irp reg,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    \access x\reg, ((\reg - 3) * WORD_BYTES)(sp)
    .endr
.endm

.text
#ifndef SLICE_C_INIT
function pxPortInitialiseStack
    csrr t0, mstatus
    andi t0, t0, ~0x8
    addi t1, zero, 0x188
    slli t1, t1, 4
    or t0, t0, t1

    addi a0, a0, -WORD_BYTES
    STORE t0, 0(a0)
    addi a0, a0, -WORD_BYTES
    STORE zero, 0(a0)
    addi a0, a0, -((CRITICAL_NESTING_SLOT - ARGUMENT_SLOT) * WORD_BYTES)
    STORE a2, 0(a0)
    addi a0, a0, -((ARGUMENT_SLOT - RA_SLOT) * WORD_BYTES)
    LOAD t0, xTaskReturnAddress
    STORE t0, 0(a0)
    addi a0, a0, -WORD_BYTES
    STORE a1, 0(a0)
    ret
.size pxPortInitialiseStack, . - pxPortInitialiseStack
#endif

function xPortStartFirstTask
    LOAD sp, pxCurrentTCB
    LOAD sp, 0(sp)
    LOAD ra, 0(sp)
    frame_gprs LOAD
    LOAD t0, CRITICAL_NESTING_OFFSET(sp)
    LOAD t1, pxCriticalNesting
    STORE t0, 0(t1)
    LOAD t0, MSTATUS_OFFSET(sp)
    addi t0, t0, 8
    csrw mstatus, t0
    LOAD t0, (2 * WORD_BYTES)(sp)
    LOAD t1, (3 * WORD_BYTES)(sp)
    addi sp, sp, FRAME_BYTES
    ret
.size xPortStartFirstTask, . - xPortStartFirstTask

function freertos_risc_v_trap_handler
    addi sp, sp, -FRAME_BYTES
    STORE ra, WORD_BYTES(sp)
    STORE t0, (2 * WORD_BYTES)(sp)
    STORE t1, (3 * WORD_BYTES)(sp)
    frame_gprs STORE
    LOAD t0, xCriticalNesting
    STORE t0, CRITICAL_NESTING_OFFSET(sp)
    csrr t0, mstatus
    STORE t0, MSTATUS_OFFSET(sp)
    LOAD t0, pxCurrentTCB
    STORE sp, 0(t0)
    csrr a0, mcause
    csrr a1, mepc
    bge a0, zero, synchronous_exception

asynchronous_interrupt:
    STORE a1, 0(sp)
    LOAD sp, xISRStackTop
    j handle_interrupt

synchronous_exception:
    addi a1, a1, 4
    STORE a1, 0(sp)
    LOAD sp, xISRStackTop
    j handle_exception

handle_interrupt:
    jal ra, freertos_risc_v_application_interrupt_handler
    j processed_source

handle_exception:
    li t0, 11
    bne a0, t0, .Lapplication_exception
    jal ra, vTaskSwitchContext
    j processed_source
.Lapplication_exception:
    jal ra, freertos_risc_v_application_exception_handler
    j processed_source

function processed_source
    LOAD t0, pxCurrentTCB
    LOAD sp, 0(t0)
    LOAD t0, 0(sp)
    csrw mepc, t0
    LOAD t0, MSTATUS_OFFSET(sp)
    csrw mstatus, t0
    LOAD t0, CRITICAL_NESTING_OFFSET(sp)
    LOAD t1, pxCriticalNesting
    STORE t0, 0(t1)
    LOAD ra, WORD_BYTES(sp)
    LOAD t0, (2 * WORD_BYTES)(sp)
    LOAD t1, (3 * WORD_BYTES)(sp)
    frame_gprs LOAD
    addi sp, sp, FRAME_BYTES
    mret
.size processed_source, . - processed_source
.size freertos_risc_v_trap_handler, . - freertos_risc_v_trap_handler

function vTaskSwitchContext
    ret
.size vTaskSwitchContext, . - vTaskSwitchContext

function freertos_risc_v_application_interrupt_handler
    ret
.size freertos_risc_v_application_interrupt_handler, . - freertos_risc_v_application_interrupt_handler

function freertos_risc_v_application_exception_handler
    ret
.size freertos_risc_v_application_exception_handler, . - freertos_risc_v_application_exception_handler

.section .rodata
.balign WORD_BYTES
#ifndef SLICE_C_INIT
.global xTaskReturnAddress
xTaskReturnAddress:
    WORD 0
#endif
.global xISRStackTop
xISRStackTop:
    WORD __stack_high
.global pxCriticalNesting
pxCriticalNesting:
    WORD xCriticalNesting

.bss
.balign WORD_BYTES
.global xCriticalNesting
xCriticalNesting:
    .space WORD_BYTES
.global pxCurrentTCB
pxCurrentTCB:
    .space WORD_BYTES
