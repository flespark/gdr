#define WORD_BYTES (__riscv_xlen / 8)

#if __riscv_xlen == 32
#define LOAD lw
#define STORE sw
#define WORD .word
#else
#define LOAD ld
#define STORE sd
#define WORD .dword
#endif

.macro function name
    .global \name
    .type \name, %function
\name:
.endm
