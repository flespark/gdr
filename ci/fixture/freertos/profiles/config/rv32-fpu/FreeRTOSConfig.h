/* GDR fixture variant: rv32-fpu (V11.3.1 RISC-V port with configENABLE_FPU 1).
 *
 * Compiles with rv32imafc_zicsr/ilp32f so the port saves and restores a
 * 132-byte FPU block (33 four-byte slots: f0..f31 plus fcsr) only when
 * mstatus.FS is Dirty.  The larger minimum stack accommodates the extended
 * frame plus nested delay calls inside the task stack.
 */
#ifndef FREERTOS_CONFIG_H
#define FREERTOS_CONFIG_H

#define configENABLE_FPU 1
#define configMINIMAL_STACK_SIZE ((uint16_t)256)

#include "gdr_board.h"
#include "gdr_fixture_common.h"

#endif
