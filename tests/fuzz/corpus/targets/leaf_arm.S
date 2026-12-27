    .syntax unified

    .section .text.fuzz_root_sentinel, "ax", %progbits
    .global fuzz_root_sentinel
    .type fuzz_root_sentinel, %function
#ifdef __thumb__
    .thumb
    .thumb_func
#else
    .arm
#endif
fuzz_root_sentinel:
    b fuzz_root_sentinel
    .size fuzz_root_sentinel, . - fuzz_root_sentinel

    .text
    .global fuzz_asm_scalar_leaf
    .type fuzz_asm_scalar_leaf, %function
#ifdef __thumb__
    .thumb
    .thumb_func
fuzz_asm_scalar_leaf:
    movs r0, #42
    ldr r1, .Lscalar_pool
    nop
    bx lr
    .balign 4
.Lscalar_pool:
    .word 0x12345678
#else
    .arm
fuzz_asm_scalar_leaf:
    mov r0, #42
    add r0, r0, #7
    nop
    bx lr
#endif
    .size fuzz_asm_scalar_leaf, . - fuzz_asm_scalar_leaf

    .global fuzz_asm_nonscalar_leaf
    .type fuzz_asm_nonscalar_leaf, %function
#ifdef __thumb__
    .thumb
    .thumb_func
fuzz_asm_nonscalar_leaf:
    sub sp, sp, #8
    str r0, [sp, #0]
    ldr r0, [sp, #0]
    add sp, sp, #8
    bx lr
#else
    .arm
fuzz_asm_nonscalar_leaf:
    sub sp, sp, #8
    str r0, [sp, #0]
    ldr r0, [sp, #0]
    add sp, sp, #8
    bx lr
#endif
    .size fuzz_asm_nonscalar_leaf, . - fuzz_asm_nonscalar_leaf
