/* GDR fixture variant: mpu-fpu.
 *
 * Single-core CM33 with configENABLE_MPU 1 and configENABLE_FPU 1, so the
 * ARM_CM33_NTZ port links against MPU wrappers v2 and allocates the 54-word
 * TCB context array for FPU-using tasks.
 */
#ifndef FREERTOS_CONFIG_H
#define FREERTOS_CONFIG_H

#define configENABLE_MPU 1
#define GDR_FIXTURE_IRQ_TESTS 1
#define GDR_FIXTURE_SCHED_TESTS 1
#define GDR_FIXTURE_FAULT_TESTS 1
#define configENABLE_FPU 1
#define configENABLE_TRUSTZONE 0
#define configRUN_FREERTOS_SECURE_ONLY 1

#include "gdr_board.h"

#define configRECORD_STACK_HIGH_ADDRESS 1
#define configUSE_MPU_WRAPPERS_V1 0
#define configPROTECTED_KERNEL_OBJECT_POOL_SIZE 64
#define configSYSTEM_CALL_STACK_SIZE 128

#define configTOTAL_HEAP_SIZE ((size_t)(64 * 1024))
/* MPU v2 system-call window hook: deterministic IRQ-in-syscall gate. */
void gdr_mpu_syscall_trace_delay(void);
#define traceTASK_DELAY() gdr_mpu_syscall_trace_delay()

#include "gdr_fixture_common.h"

#endif
