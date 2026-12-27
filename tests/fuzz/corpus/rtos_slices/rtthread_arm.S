.syntax unified
.text

.macro function name
    .global \name
    .type \name, %function
#if !defined(__ARM_ARCH_7A__)
    .thumb_func
#endif
\name:
.endm

#if defined(__ARM_ARCH_7A__)
.arm
function rt_hw_context_switch
    stmdb sp!, {lr}
    stmdb sp!, {r0-r12, lr}
    mrs r2, cpsr
    str r2, [sp, #-4]!
    sub sp, sp, #8
    str sp, [r0]
    ldr sp, [r1]
    add sp, sp, #8
    ldmia sp!, {r2}
    msr spsr_cxsf, r2
    ldmia sp!, {r0-r12, lr, pc}^
.size rt_hw_context_switch, . - rt_hw_context_switch
function rt_hw_context_switch_interrupt
    bx lr
.size rt_hw_context_switch_interrupt, . - rt_hw_context_switch_interrupt
#else
.thumb
function rt_hw_context_switch
    ldr r2, =rt_interrupt_from_thread
    str r0, [r2]
    str r1, [r2, #4]
    bx lr
.size rt_hw_context_switch, . - rt_hw_context_switch

function PendSV_Handler
    ldr r0, =rt_interrupt_from_thread
    mrs r1, psp
#if defined(__ARM_ARCH_6M__)
    subs r1, #32
    mov r2, r1
    stmia r2!, {r4-r7}
    mov r4, r8
    mov r5, r9
    mov r6, r10
    mov r7, r11
    stmia r2!, {r4-r7}
#else
#if defined(__ARM_FP)
    tst lr, #16
    it eq
    vstmdbeq r1!, {d8-d15}
#endif
    stmdb r1!, {r4-r11}
#if defined(__ARM_ARCH_7EM__) && defined(__ARM_FP)
    mov.w r4, #0
    tst lr, #16
    it eq
    moveq.w r4, #1
    str r4, [r1, #-4]!
#elif defined(__ARM_ARCH_8M_MAIN__)
    ldr r2, =rt_trustzone_current_context
    ldr r2, [r2]
    mov r3, lr
    mrs r4, psplim
    mrs r5, control
    stmdb r1!, {r2-r5}
#endif
#endif
    ldr r0, [r0]
    str r1, [r0]
    ldr r2, =rt_interrupt_to_thread
    ldr r2, [r2]
    ldr r1, [r2]
#if defined(__ARM_ARCH_6M__)
    adds r1, #16
    ldmia r1!, {r4-r7}
    mov r8, r4
    mov r9, r5
    mov r10, r6
    mov r11, r7
    msr psp, r1
    subs r1, #32
    ldmia r1!, {r4-r7}
#elif defined(__ARM_ARCH_7EM__) && defined(__ARM_FP)
    ldmia r1!, {r3}
    ldmia r1!, {r4-r11}
    cmp r3, #0
    it ne
    vldmiane r1!, {d8-d15}
    msr psp, r1
    orr lr, lr, #16
    cmp r3, #0
    it ne
    bicne lr, lr, #16
#else
#if defined(__ARM_ARCH_8M_MAIN__)
    ldmia r1!, {r2-r5}
    msr psplim, r4
    msr control, r5
    mov lr, r3
    ldr r6, =rt_trustzone_current_context
    str r2, [r6]
#endif
    ldmia r1!, {r4-r11}
#if defined(__ARM_ARCH_8M_MAIN__) && defined(__ARM_FP)
    tst lr, #16
    it eq
    vldmiaeq r1!, {d8-d15}
#endif
    msr psp, r1
#endif
    bx lr
.size PendSV_Handler, . - PendSV_Handler

function rt_hw_context_switch_to
    bx lr
.size rt_hw_context_switch_to, . - rt_hw_context_switch_to
.ltorg

.bss
.balign 4
rt_interrupt_from_thread:
    .space 4
rt_interrupt_to_thread:
    .space 4
#if defined(__ARM_ARCH_8M_MAIN__)
.global rt_trustzone_current_context
rt_trustzone_current_context:
    .space 4
#endif
#endif
