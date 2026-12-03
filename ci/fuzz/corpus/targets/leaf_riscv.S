    .section .text.fuzz_root_sentinel, "ax", @progbits
    .global fuzz_root_sentinel
    .type fuzz_root_sentinel, @function
fuzz_root_sentinel:
    j fuzz_root_sentinel
    .size fuzz_root_sentinel, . - fuzz_root_sentinel

    .text
    .global fuzz_asm_scalar_leaf
    .type fuzz_asm_scalar_leaf, @function
fuzz_asm_scalar_leaf:
    addi a0, a0, 42
    lui a1, 0x12345
    add a0, a0, a1
    ret
    .size fuzz_asm_scalar_leaf, . - fuzz_asm_scalar_leaf

    .global fuzz_asm_nonscalar_leaf
    .type fuzz_asm_nonscalar_leaf, @function
fuzz_asm_nonscalar_leaf:
    addi sp, sp, -16
    sw a0, 0(sp)
    lw a0, 0(sp)
    addi sp, sp, 16
    ret
    .size fuzz_asm_nonscalar_leaf, . - fuzz_asm_nonscalar_leaf
