#include "riscv_asm.h"

#define FRAME_BYTES (32 * WORD_BYTES)

.text
function rt_hw_context_switch
    addi sp, sp, -FRAME_BYTES
    STORE ra, 0(sp)
    STORE ra, WORD_BYTES(sp)
    .irp reg,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    STORE x\reg, (\reg * WORD_BYTES)(sp)
    .endr
    csrr t0, mstatus
    STORE t0, (2 * WORD_BYTES)(sp)
    STORE sp, 0(a0)
    LOAD sp, 0(a1)
    j rt_hw_context_switch_exit
.size rt_hw_context_switch, . - rt_hw_context_switch

function rt_hw_context_switch_exit
    LOAD t0, 0(sp)
    csrw mepc, t0
    LOAD t0, (2 * WORD_BYTES)(sp)
    csrw mstatus, t0
    LOAD ra, WORD_BYTES(sp)
    .irp reg,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    LOAD x\reg, (\reg * WORD_BYTES)(sp)
    .endr
    addi sp, sp, FRAME_BYTES
    mret
.size rt_hw_context_switch_exit, . - rt_hw_context_switch_exit
