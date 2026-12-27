.syntax unified
.thumb
.text

.macro function name
    .global \name
    .type \name, %function
    .thumb_func
\name:
.endm

function PendSV_Handler
    mrs r0, psp
#if defined(__ARM_ARCH_6M__)
    subs r0, #36
    mov r3, lr
    stmia r0!, {r3-r7}
    mov r4, r8
    mov r5, r9
    mov r6, r10
    mov r7, r11
    stmia r0!, {r4-r7}
    msr psp, r0
    subs r0, #16
    ldmia r0!, {r4-r7}
    mov r8, r4
    mov r9, r5
    mov r10, r6
    mov r11, r7
    subs r0, #36
    ldmia r0!, {r3-r7}
    mov lr, r3
#else
#if defined(__ARM_FP)
    tst lr, #16
    it eq
    vstmdbeq r0!, {d8-d15}
#endif
#if defined(__ARM_ARCH_7EM__)
    stmdb r0!, {r4-r11, lr}
    ldmia r0!, {r4-r11, lr}
#else
    stmdb r0!, {r4-r11}
#if defined(__ARM_ARCH_8M_MAIN__)
    mrs r1, psplim
    mov r2, lr
    stmdb r0!, {r1-r2}
    ldmia r0!, {r1-r2}
    msr psplim, r1
    mov lr, r2
#endif
    ldmia r0!, {r4-r11}
#endif
#if defined(__ARM_FP)
    tst lr, #16
    it eq
    vldmiaeq r0!, {d8-d15}
#endif
    msr psp, r0
#endif
    bx lr
.size PendSV_Handler, . - PendSV_Handler

#if defined(__ARM_ARCH_7EM__)
function xPortSysTickHandler
    bx lr
.size xPortSysTickHandler, . - xPortSysTickHandler
#endif
