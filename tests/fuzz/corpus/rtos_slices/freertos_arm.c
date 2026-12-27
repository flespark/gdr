#include <stdint.h>

typedef void (*TaskFunction_t)(void *);
typedef uint32_t StackType_t;

static void prvTaskExitError(void)
{
    for (;;)
        ;
}

/* FreeRTOS portable/GCC ARM_CM0, ARM_CM3, ARM_CM4F, and ARM_CM33_NTZ. */
StackType_t *pxPortInitialiseStack(StackType_t *pxTopOfStack,
#if defined(__ARM_ARCH_8M_MAIN__)
                                   StackType_t *pxEndOfStack,
#endif
                                   TaskFunction_t pxCode, void *pvParameters)
{
    uintptr_t pc = (uintptr_t)pxCode;
#if defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_7EM__)
    pc &= ~(uintptr_t)1;
#endif
    StackType_t *sp = pxTopOfStack - 8;
    sp[0] = (uintptr_t)pvParameters;
    sp[5] = (uintptr_t)prvTaskExitError;
    sp[6] = pc;
    sp[7] = 0x01000000;

#if defined(__ARM_ARCH_6M__) || defined(__ARM_ARCH_8M_MAIN__)
    sp[1] = 0x01010101;
    sp[2] = 0x02020202;
    sp[3] = 0x03030303;
    sp[4] = 0x12121212;
    sp -= 8;
    sp[0] = 0x04040404;
    sp[1] = 0x05050505;
    sp[2] = 0x06060606;
    sp[3] = 0x07070707;
    sp[4] = 0x08080808;
    sp[5] = 0x09090909;
    sp[6] = 0x10101010;
    sp[7] = 0x11111111;
    *--sp = 0xfffffffd;
#if defined(__ARM_ARCH_8M_MAIN__)
    *--sp = (uintptr_t)pxEndOfStack;
#endif
#else
#if defined(__ARM_ARCH_7EM__)
    *--sp = 0xfffffffd;
#endif
    sp -= 8;
#endif
    return sp;
}
