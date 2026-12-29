/* GDR fixture variant: smp-fpu — dual-core Cortex-M33 with FPU on QEMU mps2-an521.
 *
 * Enables configENABLE_FPU 1 alongside the validated 2-core non-MPU,
 * non-TrustZone CM33_NTZ SMP configuration so both saved extended frames and
 * live FPCA/SFPA contexts run under dual-core scheduling.
 */
#ifndef FREERTOS_CONFIG_H
#define FREERTOS_CONFIG_H

#include "gdr_board.h"
#define configRECORD_STACK_HIGH_ADDRESS 1
#define GDR_FIXTURE_IRQ_TESTS 1
#define GDR_FIXTURE_SCHED_TESTS 1
#define GDR_FIXTURE_FAULT_TESTS 1
#include "gdr_fixture_common.h"

#undef configUSE_PORT_OPTIMISED_TASK_SELECTION
#define configUSE_PORT_OPTIMISED_TASK_SELECTION 0
#define configUSE_PASSIVE_IDLE_HOOK 0

#define configNUMBER_OF_CORES 2
#define configENABLE_TRUSTZONE 0
#define configENABLE_MPU 0
#define configENABLE_FPU 1
#define configRUN_FREERTOS_SECURE_ONLY 1
#define configUSE_CORE_AFFINITY 1
#define configTIMER_SERVICE_TASK_CORE_AFFINITY 0x1U
#define configUSE_TASK_PREEMPTION_DISABLE 1
#define configRUN_MULTIPLE_PRIORITIES 1
#define configCORE_ID_REGISTER 0x5001F000U
#define configWAKE_SECONDARY_CORES ConfigWakeSecondaryCores

#endif
