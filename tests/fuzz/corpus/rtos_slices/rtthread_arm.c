#include <stdint.h>

/* RT-Thread libcpu/arm Cortex-M and Cortex-A initial frames. */
uint8_t *rt_hw_stack_init(void *tentry, void *parameter, uint8_t *stack_addr,
                          void *texit)
{
    uint32_t *top = (uint32_t *)(((uintptr_t)stack_addr + sizeof(*top)) & ~(uintptr_t)7);

#if defined(__ARM_ARCH_7A__)
    uint32_t *frame = top - 18;
    frame[0] = 0;
    frame[1] = 0;
    frame[2] = 0x13 | (((uintptr_t)tentry & 1) << 5);
    frame[3] = (uintptr_t)parameter;
    for (unsigned i = 4; i < 16; ++i)
        frame[i] = 0xdeadbeef;
    frame[16] = (uintptr_t)texit;
    frame[17] = (uintptr_t)tentry;
#else
#if defined(__ARM_ARCH_8M_MAIN__)
    uint32_t *frame = top - 20;
    frame[0] = 0;
    frame[1] = 0xfffffffd;
    frame[2] = 0;
    frame[3] = 0;
    uintptr_t pc = (uintptr_t)tentry & ~(uintptr_t)1;
#elif defined(__ARM_ARCH_7EM__) && defined(__ARM_FP)
    uint32_t *frame = top - 17;
    frame[0] = 0;
    uintptr_t pc = (uintptr_t)tentry;
#else
    uint32_t *frame = top - 16;
    uintptr_t pc = (uintptr_t)tentry;
#endif
    uint32_t *saved_registers = top - 16;
    for (unsigned i = 0; i < 8; ++i)
        saved_registers[i] = 0xdeadbeef;
    top[-8] = (uintptr_t)parameter;
    top[-7] = 0;
    top[-6] = 0;
    top[-5] = 0;
    top[-4] = 0;
    top[-3] = (uintptr_t)texit;
    top[-2] = pc;
    top[-1] = 0x01000000;
#endif
    return (uint8_t *)frame;
}
