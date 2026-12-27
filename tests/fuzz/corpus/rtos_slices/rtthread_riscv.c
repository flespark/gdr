#include <stdint.h>

/* RT-Thread libcpu/risc-v common and virt64 integer M-mode frames. */
uint8_t *rt_hw_stack_init(void *tentry, void *parameter, uint8_t *stack_addr,
                          void *texit)
{
    uintptr_t top = ((uintptr_t)stack_addr + sizeof(uintptr_t)) & ~(sizeof(uintptr_t) - 1);
    uintptr_t *frame = (uintptr_t *)top - 32;
#if __riscv_xlen == 64
    extern uint8_t __global_pointer$;
    --frame;
#endif
    for (unsigned i = 0; i < 32; ++i)
        frame[i] = 0xdeadbeef;
    frame[0] = (uintptr_t)tentry;
    frame[1] = (uintptr_t)texit;
    frame[2] = 0x7880;
    frame[10] = (uintptr_t)parameter;
#if __riscv_xlen == 64
    frame[3] = (uintptr_t)&__global_pointer$;
    frame[32] = top;
#endif
    return (uint8_t *)frame;
}
