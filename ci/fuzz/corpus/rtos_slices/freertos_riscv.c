#include <stdint.h>
#include "freertos_riscv.h"

typedef void (*TaskFunction_t)(void *);
typedef uintptr_t StackType_t;

/* C implementation of the FreeRTOS portable/GCC/RISC-V integer frame. */
StackType_t *pxPortInitialiseStack(StackType_t *pxTopOfStack,
                                   TaskFunction_t pxCode, void *pvParameters)
{
    StackType_t status;
    __asm__ volatile ("csrr %0, mstatus" : "=r"(status));

    StackType_t *frame = pxTopOfStack - FRAME_WORDS;
    frame[MSTATUS_SLOT] = (status & ~(StackType_t)8) | 0x1880;
    frame[CRITICAL_NESTING_SLOT] = 0;
    frame[ARGUMENT_SLOT] = (uintptr_t)pvParameters;
    frame[RA_SLOT] = 0;
    frame[PC_SLOT] = (uintptr_t)pxCode;
    return frame;
}
