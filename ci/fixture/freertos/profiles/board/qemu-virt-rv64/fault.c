/* Deterministic synchronous-fault fixture for the FreeRTOS RISC-V port.
 *
 * A low-priority task cycles two precise M-mode synchronous faults when
 * gdr_fault_gate is non-zero: an uncompressed illegal instruction
 * (mcause=2, IllegalInstruction) and a load from unmapped address 0x0
 * (mcause=5, LoadAccessFault).  Both faulting instructions are forced to
 * 4-byte non-RVC encodings so FreeRTOS's synchronous-trap +4 EPC advance
 * resumes cleanly at the next instruction when
 * freertos_risc_v_application_exception_handler returns (V11.x).
 */
#include "FreeRTOS.h"
#include "task.h"

#include <stdint.h>

#if defined(GDR_FIXTURE_FAULT_TESTS) && (GDR_FIXTURE_FAULT_TESTS == 1)

static volatile uint32_t gdr_fault_done;
static volatile uint32_t gdr_fault_scenario;
volatile uint32_t gdr_fault_gate;

#if defined(__riscv) && defined(configENABLE_FPU) && (configENABLE_FPU == 1)
static volatile float gdr_fault_fp_sink;

static __attribute__((noinline)) void gdr_fault_touch_fpu(void)
{
    volatile float value = 1.5f;
    for (uint32_t index = 0; index < 16; index++) {
        value = value * 1.25f + (float)index;
    }
    gdr_fault_fp_sink = value;
}
#define GDR_FAULT_TOUCH_FPU() gdr_fault_touch_fpu()
#else
#define GDR_FAULT_TOUCH_FPU() ((void)0)
#endif

enum {
    GDR_FAULT_SCENARIO_ILLEGAL = 0,
    GDR_FAULT_SCENARIO_LOAD = 1,
};

__attribute__((noinline, used)) void gdr_fault_illegal_leaf(void)
{
    __asm__ volatile(
        ".option push\n"
        ".option norvc\n"
        ".global gdr_fault_illegal_stop\n"
        "gdr_fault_illegal_stop:\n"
        "nop\n"
        ".word 0x00000000\n"
        "nop\n"
        ".option pop\n"
        ::: "memory");
}

__attribute__((noinline, used)) void gdr_fault_load_leaf(void)
{
    __asm__ volatile(
        ".option push\n"
        ".option norvc\n"
        ".global gdr_fault_load_stop\n"
        "gdr_fault_load_stop:\n"
        "nop\n"
        "li t0, 0\n"
        "lw t1, 0(t0)\n"
        "nop\n"
        ".option pop\n"
        ::: "t0", "t1", "memory");
}

__attribute__((noinline, used)) void
freertos_risc_v_application_exception_handler(void)
{
    __asm__ volatile(
        ".global gdr_rv_fault_handler_stop\n"
        "gdr_rv_fault_handler_stop:\n"
        "nop\n"
        ::: "memory");
    gdr_fault_done++;
}

static void gdr_fault_task(void *argument)
{
    (void)argument;
    for (;;) {
        if (gdr_fault_gate == 0U) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        GDR_FAULT_TOUCH_FPU();
        gdr_fault_scenario = GDR_FAULT_SCENARIO_ILLEGAL;
        gdr_fault_illegal_leaf();
        vTaskDelay(pdMS_TO_TICKS(100));
        gdr_fault_scenario = GDR_FAULT_SCENARIO_LOAD;
        gdr_fault_load_leaf();
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

void gdr_fault_fixture_start(void)
{
    configASSERT(xTaskCreate(gdr_fault_task, "gdr_fault", 192, NULL, 2, NULL) ==
                 pdPASS);
}

#endif
