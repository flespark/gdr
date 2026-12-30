/* GDR fixture variant: rv64-fpu (V11.3.1 RISC-V port with configENABLE_FPU 1).
 *
 * Compiles with rv64imafdc_zicsr/lp64d so the port saves and restores a
 * 264-byte FPU block (33 eight-byte slots: f0..f31 plus fcsr) only when
 * mstatus.FS is Dirty.  The larger minimum stack and heap accommodate the
 * extended frame plus nested delay calls inside each task stack.
 */
#ifndef FREERTOS_CONFIG_H
#define FREERTOS_CONFIG_H

#define configENABLE_FPU 1
#define configMINIMAL_STACK_SIZE ((uint16_t)256)
#define configTOTAL_HEAP_SIZE ((size_t)(96 * 1024))

#include "gdr_board.h"
#define configRECORD_STACK_HIGH_ADDRESS 1

#include "gdr_fixture_common.h"

#ifdef TICK_TYPE_WIDTH_64_BITS
#undef configUSE_16_BIT_TICKS
#define configTICK_TYPE_WIDTH_IN_BITS TICK_TYPE_WIDTH_64_BITS
#endif

#endif
