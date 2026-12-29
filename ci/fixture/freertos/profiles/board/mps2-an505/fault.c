/* Deterministic synchronous-fault and MPU v2 syscall fixture for the FreeRTOS CM33 port.
 *
 * A low-priority task cycles three fault scenarios.  On MPU v2 builds the
 * unprivileged task created with xTaskCreateRestricted exercises the system
 * call stack and a per-task read-only region so kernel MPU regions 0..3 are
 * never touched; on non-MPU builds the privileged task keeps the original
 * PMSAv8 read-only region setup.
 */
#include "FreeRTOS.h"
#include "task.h"

#include <stdint.h>

#if defined(GDR_FIXTURE_FAULT_TESTS) && (GDR_FIXTURE_FAULT_TESTS == 1)

#define GDR_SCB_SHCSR (*(volatile uint32_t *)0xE000ED24UL)
#define GDR_SCB_CFSR (*(volatile uint32_t *)0xE000ED28UL)
#define GDR_SCB_HFSR (*(volatile uint32_t *)0xE000ED2CUL)
#define GDR_MPU_CTRL (*(volatile uint32_t *)0xE000ED94UL)
#define GDR_MPU_RNR (*(volatile uint32_t *)0xE000ED98UL)
#define GDR_MPU_RBAR (*(volatile uint32_t *)0xE000ED9CUL)
#define GDR_MPU_RLAR (*(volatile uint32_t *)0xE000EDA0UL)
#define GDR_MPU_MAIR0 (*(volatile uint32_t *)0xE000EDC0UL)

#define GDR_FAULT_MPU_ADDR 0x60000000UL

#if (configENABLE_MPU == 1)
#define GDR_MPU_SHARED __attribute__((section(".gdr_mpu_shared"), used))
#define GDR_MPU_RO __attribute__((section(".gdr_mpu_ro"), used, aligned(32)))
uint32_t gdr_mpu_ro_region[8] GDR_MPU_RO;
volatile uint32_t gdr_mpu_mode GDR_MPU_SHARED;
volatile uint32_t gdr_fault_gate GDR_MPU_SHARED;
static volatile uint32_t gdr_fault_scenario GDR_MPU_SHARED;
volatile uint32_t gdr_mpu_syscall_irq_gate;
volatile uint32_t gdr_mpu_syscall_irq_hit;
extern void gdr_mpu_syscall_arm_timer0(uint32_t reload);
extern void gdr_mpu_syscall_stop_timer0(void);
static StackType_t gdr_mpu_unpriv_stack[256] __attribute__((aligned(32)));
extern uint32_t __gdr_mpu_ro_start__[];
extern uint32_t __gdr_mpu_ro_end__[];
extern uint32_t __gdr_mpu_shared_start__[];
extern uint32_t __gdr_mpu_shared_end__[];
#else
static volatile uint32_t gdr_fault_scenario;
volatile uint32_t gdr_fault_gate;
#endif

static volatile uint32_t gdr_fault_done;

enum {
    GDR_FAULT_SCENARIO_UNDEFINSTR = 0,
    GDR_FAULT_SCENARIO_BUS = 1,
    GDR_FAULT_SCENARIO_MEMMANAGE = 2,
};

__attribute__((noinline, used)) void gdr_fault_undefinstr_leaf(void)
{
    __asm volatile(".global gdr_fault_ud_stop\ngdr_fault_ud_stop:\nnop" ::: "memory");
    __asm__ volatile(".word 0xFFFFFFFF");
    __asm__ volatile("" ::: "memory");
}

__attribute__((noinline, used)) void gdr_fault_bus_leaf(void)
{
    __asm volatile(".global gdr_fault_bus_stop\ngdr_fault_bus_stop:\nnop" ::: "memory");
    __asm__ volatile(
        "ldr r0, =0xA0000000\n"
        "ldr.n r1, [r0]\n"
        ::: "r0", "r1", "memory");
}

__attribute__((noinline, used)) void gdr_fault_memmanage_leaf(void)
{
    __asm volatile(".global gdr_fault_mm_stop\ngdr_fault_mm_stop:\nnop" ::: "memory");
#if (configENABLE_MPU == 1)
    __asm__ volatile(
        "ldr r0, =gdr_mpu_ro_region\n"
        "movs r1, #0\n"
        "str.n r1, [r0]\n"
        ::: "r0", "r1", "memory");
#else
    __asm__ volatile(
        "ldr r0, =0x60000000\n"
        "movs r1, #0\n"
        "str.n r1, [r0]\n"
        ::: "r0", "r1", "memory");
#endif
}

__attribute__((noinline, used)) static uint32_t *gdr_fault_frame(uint32_t exc_return)
{
    uint32_t *frame;

    if (exc_return & 4U) {
        __asm__ volatile("mrs %0, psp" : "=r"(frame)::"memory");
    } else {
        __asm__ volatile("mrs %0, msp" : "=r"(frame)::"memory");
    }
    return frame;
}

void HardFault_Handler(void)
{
    uint32_t exc_return;
    __asm__ volatile("mov %0, lr" : "=r"(exc_return)::"memory");
    uint32_t *frame = gdr_fault_frame(exc_return);

    frame[6] += gdr_fault_scenario == GDR_FAULT_SCENARIO_UNDEFINSTR ? 4 : 2;
    GDR_SCB_CFSR = GDR_SCB_CFSR;
    GDR_SCB_HFSR = GDR_SCB_HFSR;
    gdr_fault_done++;
}

void MemManage_Handler(void)
{
    uint32_t exc_return;
    __asm__ volatile("mov %0, lr" : "=r"(exc_return)::"memory");
    uint32_t *frame = gdr_fault_frame(exc_return);

    frame[6] += 2;
    GDR_SCB_CFSR = GDR_SCB_CFSR;
    gdr_fault_done++;
}

#if (configENABLE_MPU == 0)
static void gdr_fault_mpu_init(void)
{
    GDR_MPU_CTRL = 0U;
    GDR_MPU_MAIR0 = 0x44U;
    GDR_MPU_RNR = 0U;
    GDR_MPU_RBAR = GDR_FAULT_MPU_ADDR | (2U << 1) | 1U;
    GDR_MPU_RLAR = (GDR_FAULT_MPU_ADDR + 0x000FFFE0UL) | 1U;
    GDR_MPU_CTRL = (1U << 0) | (1U << 2);
    GDR_SCB_SHCSR |= 1U << 16;
    __asm__ volatile("dsb\n isb\n" ::: "memory");
}

static void gdr_fault_task(void *argument)
{
    (void)argument;
    for (;;) {
        if (gdr_fault_gate == 0U) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        gdr_fault_scenario = GDR_FAULT_SCENARIO_UNDEFINSTR;
        gdr_fault_undefinstr_leaf();
        vTaskDelay(pdMS_TO_TICKS(100));
        gdr_fault_scenario = GDR_FAULT_SCENARIO_BUS;
        gdr_fault_bus_leaf();
        vTaskDelay(pdMS_TO_TICKS(100));
        gdr_fault_scenario = GDR_FAULT_SCENARIO_MEMMANAGE;
        gdr_fault_memmanage_leaf();
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}
#else
__attribute__((naked, noinline, used)) static void gdr_mpu_delay_misaligned(
    uint32_t ticks __attribute__((unused)))
{
    __asm__ volatile(
        "push {r4, lr}\n"
        ".cfi_def_cfa_offset 8\n"
        ".cfi_rel_offset lr, 4\n"
        "sub sp, sp, #4\n"
        ".cfi_adjust_cfa_offset 4\n"
        "bl MPU_vTaskDelay\n"
        "add sp, sp, #4\n"
        ".cfi_adjust_cfa_offset -4\n"
        "pop {r4, pc}\n"
        ".cfi_def_cfa_offset 0\n");
}

void gdr_mpu_syscall_trace_delay(void)
{
    if (gdr_mpu_syscall_irq_gate == 0U) {
        return;
    }
    if (xPortIsTaskPrivileged() != pdFALSE) {
        return;
    }
    gdr_mpu_syscall_irq_hit = 0U;
    gdr_mpu_syscall_arm_timer0(2000U);
    while (gdr_mpu_syscall_irq_hit == 0U && gdr_mpu_syscall_irq_gate != 0U) {
        __asm__ volatile("" ::: "memory");
    }
    gdr_mpu_syscall_stop_timer0();
}

static void gdr_mpu_unpriv_task(void *argument)
{
    (void)argument;
    for (;;) {
        if (gdr_fault_gate != 0U) {
            gdr_fault_scenario = GDR_FAULT_SCENARIO_UNDEFINSTR;
            gdr_fault_undefinstr_leaf();
            vTaskDelay(pdMS_TO_TICKS(100));
            gdr_fault_scenario = GDR_FAULT_SCENARIO_BUS;
            gdr_fault_bus_leaf();
            vTaskDelay(pdMS_TO_TICKS(100));
            gdr_fault_scenario = GDR_FAULT_SCENARIO_MEMMANAGE;
            gdr_fault_memmanage_leaf();
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (gdr_mpu_mode == 1U) {
            gdr_mpu_delay_misaligned(pdMS_TO_TICKS(20));
            continue;
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}
#endif

void gdr_fault_fixture_start(void)
{
#if (configENABLE_MPU == 1)
    TaskParameters_t params = {0};
    uint32_t ro_bytes = (uint32_t)((uint8_t *)__gdr_mpu_ro_end__ -
                                   (uint8_t *)__gdr_mpu_ro_start__);
    uint32_t shared_bytes = (uint32_t)((uint8_t *)__gdr_mpu_shared_end__ -
                                       (uint8_t *)__gdr_mpu_shared_start__);
    params.pvTaskCode = gdr_mpu_unpriv_task;
    params.pcName = "gdr_mpu_unpriv";
    params.usStackDepth = 256;
    params.pvParameters = NULL;
    params.uxPriority = 2;
    params.puxStackBuffer = gdr_mpu_unpriv_stack;
    params.xRegions[0].pvBaseAddress = (void *)__gdr_mpu_ro_start__;
    params.xRegions[0].ulLengthInBytes = ro_bytes;
    params.xRegions[0].ulParameters =
        tskMPU_REGION_READ_ONLY | tskMPU_REGION_EXECUTE_NEVER;
    params.xRegions[1].pvBaseAddress = (void *)__gdr_mpu_shared_start__;
    params.xRegions[1].ulLengthInBytes = shared_bytes;
    params.xRegions[1].ulParameters =
        tskMPU_REGION_READ_WRITE | tskMPU_REGION_EXECUTE_NEVER;
    params.xRegions[2].pvBaseAddress = (void *)0xA0000000UL;
    params.xRegions[2].ulLengthInBytes = 32U;
    params.xRegions[2].ulParameters = tskMPU_REGION_READ_WRITE |
                                      tskMPU_REGION_EXECUTE_NEVER |
                                      tskMPU_REGION_DEVICE_MEMORY;
    configASSERT(xTaskCreateRestricted(&params, NULL) == pdPASS);
#else
    TaskHandle_t handle = NULL;
    gdr_fault_mpu_init();
    configASSERT(xTaskCreate(gdr_fault_task, "gdr_fault", 192, NULL, 2, &handle) ==
                 pdPASS);
#if (configNUMBER_OF_CORES > 1)
    vTaskCoreAffinitySet(handle, 0x1U);
#endif
#endif
}

#endif
