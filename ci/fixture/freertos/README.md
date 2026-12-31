# FreeRTOS fixture builds

<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

Use the [shared CLI](../../README.md) for cache setup, tools, firmware
preparation and test execution. This document owns FreeRTOS-specific
compilation and measured platform facts; coverage and matrix coordinates
are described in [testing](../../../docs/dev/testing.md).

| Variant family | Internal builder | Inputs |
| --- | --- | --- |
| Live kernel-direct | `build.sh` | Clean `FreeRTOS-Kernel` tag, shared application, board and config headers. |
| File-only `snapshot` | `build.sh` | Kernel headers and `profiles/config/snapshot/` data-only sources. |
| Isolated `eh-frame` | `../../bare/eh-frame/build.sh` | GNU assembly and linker script; no kernel checkout. |
| ARM M-profile IRQ / sched / fault fixtures | `build.sh` | Board-specific `irq.c`, `sched.c` and `fault.c` under `profiles/board/<target>/` (`microbit`, `mps2-an385`, `mps2-an386`, `mps2-an505`) plus linker-reserved `.irq_stack`, all linked into `full` (`fpu`/`softfp`/`soft` on `mps2-an386`, `fpu` on `mps2-an505`) under explicit runtime gate symbols. |

`build.sh` rejects a modified or mismatched tag checkout, never modifies
cached kernel sources, and publishes artifacts only after a complete successful
build. The shared CLI's `doctor` command probes selected tools before source
preparation.

## BSP and patch selection

| Target | ISA | Releases | Variants | Port / board source | Unwind coverage |
| --- | --- | --- | --- | --- | --- |
| `microbit` | Armv6-M | `11.1.0` | `full` | `portable/GCC/ARM_CM0`, `profiles/board/microbit/` | `sched` (PendSV/SVC stages), `irq` (single, nested, 4B `STKALIGN`), `fault` (`fault-frame-imprecise` on M0 `udf`), saved/live Thumb-1 + EHABI |
| `mps2-an385` | Armv7-M | `10.3.1`, `10.4.6`, `10.5.1`, `11.1.0` | `10.3.1`: config matrix (`base`, `full`, `tick16`, heap/static/stream); `10.4.6–10.5.1`: `base`; `11.1.0`: `base`, `full`, `tick16`, `streams` | `portable/GCC/ARM_CM3`, `profiles/board/mps2-an385/` | `sched` (cooperative/tick/nested-IRQ PendSV & `vTaskSwitchContext`), `irq` (single, nested, 4B `STKALIGN`, SysTick `xTaskIncrementTick`), `fault` (`UNDEFINSTR`, precise `BusFault`, `MemManage` `DACCVIOL`), EHABI `.ARM.exidx` |
| `mps2-an386` | Armv7E-M | `11.3.1` | `fpu`, `softfp`, `soft` | `portable/GCC/ARM_CM4F` (`fpu`, `softfp`), `portable/GCC/ARM_CM3` (`soft`), `profiles/board/mps2-an386/` | `sched` (CM3 integer + CM4F basic/FPU stages), `irq` (single, nested, 4B `STKALIGN`, FP `FPCA` lazy stacking on `fpu`/`softfp`, SysTick), `fault` (`UNDEFINSTR`, precise `BusFault`, `MemManage` `DACCVIOL`) |
| `mps2-an505` | Armv8-M Mainline | `11.3.1` | `full`, `fpu`, `mpu-fpu` | `portable/GCC/ARM_CM33_NTZ/non_secure`, `profiles/board/mps2-an505/` | `sched` (single Secure state CM33 integer/FPU/`arm-cm33-mpu-fpu` stages), `irq` (single, nested, 4B `STKALIGN`, FP `FPCA` lazy stacking on `fpu`/`mpu-fpu`, SysTick, syscall-stack IRQ gate on `mpu-fpu`), `fault` (`UNDEFINSTR`, precise `BusFault`, `MemManage` `DACCVIOL` via PMSAv8 read-only store; restricted unprivileged `gdr_mpu_unpriv` on `mpu-fpu`), plus `mpu-fpu` (`mpu-pool`, basic/extended TCB context, live `FPCA`/`SFPA`, dual-segment syscall bridge); TZ dual-world unsupported |
| `mps2-an521` | Armv8-M Mainline | `11.3.1`, `11.1.0` | `11.3.1`: `smp`, `smp-fpu`, `mpu`; `11.1.0`: `snapshot` | `portable/GCC/ARM_CM33_NTZ/non_secure`, `profiles/board/mps2-an521/` | `sched` (`arm-cm33-smp`/`arm-cm33-smp-fpu` and `arm-cm33-mpu` PendSV/SVC/vTaskSwitchContext stages), `irq` (single, nested, 4B `STKALIGN`, SysTick on CPU0, syscall-stack IRQ gate on `mpu`), `fault` (`UNDEFINSTR`, precise `BusFault`, `MemManage` `DACCVIOL`; restricted unprivileged `gdr_mpu_unpriv` on `mpu`) on `smp`/`smp-fpu`/`mpu`; saved/live task unwind on `smp`/`smp-fpu` with `smp-no-context` and CPU1 extended FPU saved frames on `smp-fpu` (SSE-200 CPU0 lacks FPU hardware, so live lazy-FPU IRQs are a board/fixture limit), plus `mpu` (`mpu-pool`, first-start/incoming unstarted, dual-segment syscall bridge); `snapshot` file-only negative ELF |
| — | Armv8-M Baseline | — | — | — | No QEMU Cortex-M23 CPU/machine model; verified in unit tests only |
| `qemu-virt-rv32` | RV32 | `10.3.1`, `10.4.6`, `11.1.0`, `11.3.1` | `10.3.x–11.3.1`: `base`; `11.3.1`: `rv32-fpu` | `portable/GCC/RISC-V`, `profiles/board/qemu-virt-rv32/` | Saved/live CFI (`ilp32`, `ilp32f`), M-mode `freertos_risc_v_trap_handler` IRQs, `ecall` yield, live `IllegalInstruction` / `LoadAccessFault` sync faults, `xPortStartFirstTask`, trap prologue, `vTaskSwitchContext`, `processed_source` restore stages across `10.3.x–11.3.1` trap layouts, plus `11.3.1` `rv32-fpu` conditional clean/dirty FPU frames and `trap-prologue-fpu-saving`/`restore-fpu-popped` stages (unmodeled sync faults fail closed); no vendor IRQ/fault extensions |
| `qemu-virt-rv64` | RV64 | `10.4.6`, `11.1.0`, `11.3.1` | `10.4.x–11.3.1`: `rv64`; `11.3.1`: `rv64-fpu` | `portable/GCC/RISC-V`, `profiles/board/qemu-virt-rv64/` | Saved/live CFI (`lp64`/`lp64d`, 64-bit tick), M-mode `freertos_risc_v_trap_handler` IRQs, `ecall` yield, live `IllegalInstruction` / `LoadAccessFault` sync faults, `xPortStartFirstTask`, trap prologue, `vTaskSwitchContext`, `processed_source` restore stages across `10.4.x–11.3.1` trap layouts, plus `11.3.1` `rv64-fpu` conditional clean/dirty FPU frames and `trap-prologue-fpu-saving`/`restore-fpu-popped` stages (unmodeled sync faults fail closed); no vendor IRQ/fault extensions |

## Build dependencies and overrides

The compiler family follows the board (`arm-none-eabi-*` for Arm targets,
`riscv-none-elf-*` for RV32 and RV64); GDB must include embedded Python and
support the matching target ISA. `build.sh` receives explicit source, build,
install, and `--toolchain-path` directories from the shared runner
(`python3 ci/test.py ... --toolchain DIR` overrides the registered compiler
directory without modifying host toolchains).

Passing `--opt <O0|Og|O2|O3|Os|Ofast>` (mapped to `--opt-level` in `build.sh`)
replaces only the default `-Og` optimization flag on live FreeRTOS lanes
(`snapshot` rejects `--opt`) while keeping `-g3 -fno-lto -funwind-tables`,
`-ffunction-sections -fdata-sections`, `-Wl,--gc-sections`, and
`-Wl,--no-merge-exidx-entries` (on `mps2-an385`) unchanged; test handles stay
anchored with `GDR_USED` (`__attribute__((used))`) so garbage collection cannot
strip them. Per-target `### Build option` sections below list the default `-Og`
baseline flags overridden by `--opt`.

CLI flags, `opt-<level>/` and `tc-<slug>/` cache isolation, and container tool
links live in the [shared CLI guide](../../README.md); standing optimization
lanes (`freertos-opt`) are declared in `ci/testing/matrix.py`
(`python3 ci/test.py list freertos-opt`) and summarized in
[testing](../../../docs/dev/testing.md#freertos-testsintegrationfreertos).

## `microbit` (Armv6-M)

```bash
python3 ci/test.py run freertos microbit 11.1.0 full
```

### RTOS config

Links `portable/GCC/ARM_CM0` plus `portasm.c` and `profiles/board/microbit/`
(`configCPU_CLOCK_HZ=16000000`, `configPRIO_BITS=8`, `configENABLE_MPU=0`,
CLZ priority selection disabled for Thumb-1). Flash is 256 KiB at `0x0` and
RAM is expanded to 256 KiB at `0x20000000` (a fixture setting so `full` fits,
not physical micro:bit SRAM capacity). The top 4 KiB of RAM is `.irq_stack`
(`__gdr_irq_stack_low=0x2003F000`, `__gdr_irq_stack_top=0x20040000`, protected
by overlap assertions against `.bss` and heap). `g_pfnVectors` starts at `0`,
`__gdr_vector_table_end` is `192`, and `__gdr_armv6m_irq_count` is `32` (16
system + 32 external vectors). nRF51 TIMER0 (`0x40008000`, IRQ8, priority `0xC0`)
and TIMER1 (`0x40009000`, IRQ9, priority `0x40`) drive external interrupts.

### Build option

Built with `arm-none-eabi-*`, `-mcpu=cortex-m0 -mthumb -Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables -Wall -Wextra -Werror -std=c11`, `-Wl,--gc-sections -Wl,--undefined=gdr_freertos_version_num`, and `-nostartfiles`. Links `board/microbit/irq.c`, `sched.c`, and `fault.c` into `full`.

### QEMU boot

`qemu-system-arm -M microbit -global nrf51-soc.sram-size=262144 -semihosting-config enable=on,target=native -kernel freertos.elf`;
GDB uses `arm` and waits for semihosting `"GDR FreeRTOS fixture ready."`.

### Unwind testcase

- **Scheduled & saved**: Verifies Cortex-M0 saved-context slot layout (`EXC_RETURN` at top, PC at +60, xPSR at +64), Thumb-1 C CFI chains, and `gdr_sched_gate`-controlled PendSV/SVC ownership across `ARM_CM0`.
- **IRQ (`gdr_irq_gate`)**: `gdr_irq_task` runs `GDR_IRQ_SCENARIO_SINGLE`, `GDR_IRQ_SCENARIO_NESTED` (TIMER1 preempting TIMER0 across MSP), and `GDR_IRQ_SCENARIO_ALIGN` (4-byte SP misalignment exercising `STKALIGN` padding).
- **Fault (`gdr_fault_gate`)**: `gdr_fault_trigger` executes `udf #0` (`gdr_fault_udf_leaf`); M0 lacks fault status registers (`CFSR`), so GDR stops cleanly with `fault-frame-imprecise` while the handler advances stacked PC to keep the session healthy. Acceptance and limits live in [testing](../../../docs/dev/testing.md#exception-unwind-acceptance) and [FreeRTOS backtrace matrix](../../../docs/dev/backtrace/freertos.md#freertos-backtrace-matrix).

## `mps2-an385` (Armv7-M)

```bash
python3 ci/test.py run freertos mps2-an385 10.3.1 base
python3 ci/test.py run freertos mps2-an385 10.3.1 full
python3 ci/test.py run freertos mps2-an385 11.1.0 full
```

### RTOS config

Links `portable/GCC/ARM_CM3` and `profiles/board/mps2-an385/`
(`configCPU_CLOCK_HZ=25000000`, 4 MiB flash at `0x0`, 4 MiB RAM at `0x20000000`,
top 16 KiB `.irq_stack` exporting `__gdr_irq_stack_low=0x203FC000` and
`__gdr_irq_stack_top=0x20400000`, equal to `_estack`). CMSDK Timer0 (`0x40000000`,
IRQ8, priority `0xFF`) and Timer1 (`0x40001000`, IRQ9, priority `0x40`) drive
external interrupt and scheduler IRQ tests.

Measured NVIC requirement: QEMU's `cortex-m3` model implements all 8 priority
bits (`0xFF` reads back `0xFF`). V10.4/V10.5 `ARM_CM3/port.c` asserts probed
priority bits equal `configPRIO_BITS`, so the board sets `configPRIO_BITS=8`.
V11.1.0 requires even syscall priority (sub-priority guard), so
`configLIBRARY_MAX_SYSCALL_INTERRUPT_PRIORITY=4`.

### Build option

Built with `arm-none-eabi-*`, `-mcpu=cortex-m3 -mthumb -Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables -Wall -Wextra -Werror -std=c11`.
Links `irq.c`, `sched.c`, and `fault.c` into `full`. With `--no-merge-exidx-entries`,
the linker preserves distinct `.ARM.exidx` entries for adjacent kernel functions
with identical unwind opcodes so EHABI coverage can be asserted directly against
compiler tables.

Carries both the `10.3.1` (`V10.3.1-kernel-only`) config matrix and the
`10.4.6` / `10.5.1` / `11.1.0` version sweep (`base`, `full`, `tick16`, `streams`).

### QEMU boot

`qemu-system-arm -M mps2-an385 -semihosting-config enable=on,target=native -kernel freertos.elf`;
GDB uses `arm` and waits for `"GDR FreeRTOS fixture ready."`.

### Unwind testcase

- **Scheduled (`gdr_sched_gate`)**: `gdr_sched_gate` selects cooperative yield, tick preemption (`vTaskSwitchContext`), and nested CMSDK Timer0/Timer1 IRQ scheduling; `gdr_sched_first` tests the initial SVC restore path on a reset session.
- **IRQ (`gdr_irq_gate`)**: `gdr_irq` cycles `GDR_IRQ_SCENARIO_SINGLE`, `GDR_IRQ_SCENARIO_NESTED`, `GDR_IRQ_SCENARIO_ALIGN`, C callee chains inside handlers, and SysTick (`xTaskIncrementTick`) cross-stack unwinding across MSP/PSP.
- **Fault (`gdr_fault_gate`)**: `gdr_fault` cycles `GDR_FAULT_SCENARIO_UNDEFINSTR` (`FORCED` + `UFSR.UNDEFINSTR` escalated to HardFault), `GDR_FAULT_SCENARIO_BUS` (`0x50000000` precise BusFault `PRECISERR` + `BFARVALID`), and `GDR_FAULT_SCENARIO_MEMMANAGE` (MPU-blocked load `DACCVIOL` + `MMARVALID` + `MMFAR`) at global `gdr_fault_*_stop` labels. Each handler advances stacked PC (MemManage resumes at stacked LR) so the halted session remains healthy; `IACCVIOL` stays unit-only because branching into an execute-never region does not raise a recoverable direct fault on QEMU MPS2.

## `mps2-an386` (Armv7E-M)

```bash
python3 ci/test.py run freertos mps2-an386 11.3.1 fpu
python3 ci/test.py run freertos mps2-an386 11.3.1 softfp
python3 ci/test.py run freertos mps2-an386 11.3.1 soft
```

### RTOS config

Links `V11.3.1` `portable/GCC/ARM_CM4F` (`fpu`, `softfp`) or
`portable/GCC/ARM_CM3` (`soft`) with `profiles/board/mps2-an386/`
(single Cortex-M4 with FPU: `MVFR0` nonzero, `CPACR` writable; `configCPU_CLOCK_HZ=25000000`,
`configPRIO_BITS=8`, 4 MiB flash at `0x0`, 4 MiB RAM at `0x20000000`, top 16 KiB
`.irq_stack`, CMSDK Timer0/1). Variants `fpu` and `softfp` enable `configENABLE_FPU 1`
and add `gdr_fpu_task` executing VFP instructions before blocking; `soft` sets
`configENABLE_FPU 0` because `ARM_CM4F/port.c` rejects integer-only builds without
`__VFP_FP__`. All three link `irq.c`, `sched.c`, and `fault.c`; AN521 runs
integer-only `smp`/`mpu` while AN505 covers CM33 FPU below.

### Build option

Built with `arm-none-eabi-*`, `-mcpu=cortex-m4 -mthumb` plus `-mfloat-abi=hard -mfpu=fpv4-sp-d16` (`fpu`), `-mfloat-abi=softfp -mfpu=fpv4-sp-d16` (`softfp`), or `-mfloat-abi=soft` (`soft`), and `-Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables -Wall -Wextra -Werror -std=c11`.

### QEMU boot

`qemu-system-arm -M mps2-an386 -semihosting-config enable=on,target=native -kernel freertos.elf`;
GDB uses `arm`.

### Unwind testcase

- **Scheduled & FPU (`gdr_sched_gate`)**: Verifies CM4F basic/FPU switch profiles alongside extended saved FPU frames (`s16-s31` / `EXC_RETURN`).
- **IRQ (`gdr_irq_gate`)**: `gdr_irq` runs `GDR_IRQ_SCENARIO_SINGLE`, `GDR_IRQ_SCENARIO_NESTED`, `GDR_IRQ_SCENARIO_ALIGN`, and `GDR_IRQ_SCENARIO_FP` (`FPCA` lazy stacking across MSP).
- **Fault (`gdr_fault_gate`)**: `gdr_fault` cycles `GDR_FAULT_SCENARIO_UNDEFINSTR`, `GDR_FAULT_SCENARIO_BUS`, and `GDR_FAULT_SCENARIO_MEMMANAGE` (`DACCVIOL`), exercising both precise HardFault escalation and direct MemManage cross-stack unwinding.

## `mps2-an505` (Armv8-M Mainline)

```bash
python3 ci/test.py run freertos mps2-an505 11.3.1 full
python3 ci/test.py run freertos mps2-an505 11.3.1 fpu
python3 ci/test.py run freertos mps2-an505 11.3.1 mpu-fpu
```

### RTOS config

Links `V11.3.1` `portable/GCC/ARM_CM33_NTZ/non_secure` single-core Secure-only
(`configENABLE_TRUSTZONE=0`, `configENABLE_MPU=0` in `full`/`fpu` or `1` in
`mpu-fpu`, `configENABLE_FPU=0` in `full` or `1` in `fpu`/`mpu-fpu`,
`configRUN_FREERTOS_SECURE_ONLY=1`) with
`profiles/board/mps2-an505/` (`configCPU_CLOCK_HZ=20000000`, `configPRIO_BITS=8`).
Maps 4 MiB flash at `0x10000000` (Secure SSRAM alias), 2 MiB RAM at
`0x28000000`, top 16 KiB `.irq_stack`, and Secure APB Timer0 (`0x50000000`,
IRQ3 / exception 19) and Timer1 (`0x50001000`, IRQ4 / exception 20). `mpu-fpu`
links `mpu_wrappers_v2.c` and `mpu_wrappers_v2_asm.c` with 54-word `ulContext[]`
extended TCB frames, a 64 KiB heap, 64-slot kernel object pool, 128-word system
call stack, and a `traceTASK_DELAY()` hook (`gdr_mpu_syscall_trace_delay`) that
arms Timer0 inside an MPU system call for deterministic IRQ-in-syscall stops.
Its restricted unprivileged task `gdr_mpu_unpriv` (`xTaskCreateRestricted`)
owns `.gdr_mpu_ro` (read-only) and `.gdr_mpu_shared` (read-write) regions so
precise `MemManage`/`BusFault` scenarios never disturb kernel MPU regions `0..3`.

### Build option

Built with `arm-none-eabi-*`, `-mcpu=cortex-m33 -mthumb` plus `-mfloat-abi=soft`
(`full`), `-mfloat-abi=hard -mfpu=fpv5-sp-d16` (`fpu`, `mpu-fpu`), or `-mfloat-abi=softfp -mfpu=fpv5-sp-d16` (`softfp`), and `-Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables -Wall -Wextra -Werror -std=c11`
(adding `-Wno-unused-parameter` for `mpu-fpu`).
Links `irq.c`, `sched.c`, and `fault.c` into `full`, `fpu`, `softfp`, and `mpu-fpu`.

### QEMU boot

`qemu-system-arm -M mps2-an505 -semihosting-config enable=on,target=native -kernel freertos.elf`;
GDB uses `arm`.

### Unwind testcase

- **Scheduled (`gdr_sched_gate`)**: `ARM_CM33` basic (`full`) and `arm-cm33-fpu` (`fpu`/`softfp`) PendSV/SVC transition stages (`s16-s31` / `EXC_RETURN`) and `vTaskSwitchContext` ownership in single Secure state (dual-world TZ switching is unsupported).
- **IRQ (`gdr_irq_gate`)**: `GDR_IRQ_SCENARIO_SINGLE`, `GDR_IRQ_SCENARIO_NESTED`, `GDR_IRQ_SCENARIO_ALIGN`, `GDR_IRQ_SCENARIO_FP` (`FPCA` lazy stacking across MSP on `fpu`/`softfp`), and SysTick cross-stack unwind using exceptions 19/20.
- **Fault (`gdr_fault_gate`)**: `GDR_FAULT_SCENARIO_UNDEFINSTR`, `GDR_FAULT_SCENARIO_BUS` (`0xA0000000` precise BusFault), and `GDR_FAULT_SCENARIO_MEMMANAGE` (privileged store to PMSAv8 read-only MPU region at `0x60000000` raising direct MemManage `DACCVIOL` + `MMARVALID`; on `mpu-fpu` the unprivileged `gdr_mpu_unpriv` task stores to its `.gdr_mpu_ro` region instead).
- **MPU + FPU (`mpu-fpu`)**: Saved and live task unwinding for basic (`0xFFFFFFFD`) and extended (`0xFFFFFFED`) TCB contexts, active `FPCA`/`SFPA` live control state, `arm-cm33-mpu-fpu` PendSV/SVC scheduler stages (save-copy partial, restore and first-start/incoming unstarted proofs), live IRQ/fault cross-stack unwinding, saved/live/padded syscall-stack dual-segment bridging across `vRequestSystemCallExit`, and `mpu-pool` (`xKernelObjectPool`) discovery.

## `mps2-an521` (Armv8-M Mainline)

```bash
python3 ci/test.py run freertos mps2-an521 11.3.1 smp
python3 ci/test.py run freertos mps2-an521 11.3.1 smp-fpu
python3 ci/test.py run freertos mps2-an521 11.3.1 mpu
python3 ci/test.py run freertos mps2-an521 11.1.0 snapshot
```

### RTOS config

Links `portable/GCC/ARM_CM33_NTZ/non_secure` with `profiles/board/mps2-an521/`
(SSE-200 dual Cortex-M33, 20 MHz `configCPU_CLOCK_HZ`, `configPRIO_BITS=8`,
4 MiB Secure SSRAM alias at `0x10000000`, 2 MiB RAM at `0x28000000`).

- **`smp` / `smp-fpu` (`V11.3.1`)**: Requires `V11.3.1+` (`portVALIDATED_FOR_SMP == 1`; earlier tags lack `configCORE_ID_REGISTER` / `configWAKE_SECONDARY_CORES`). `config/smp/FreeRTOSConfig.h` sets `configNUMBER_OF_CORES=2`, `configRUN_MULTIPLE_PRIORITIES`, `configUSE_PASSIVE_IDLE_HOOK`, `configUSE_PORT_OPTIMISED_TASK_SELECTION=0`, `configCORE_ID_REGISTER` pointing to `0x5001F000` (reads `0` on CPU0, `1` on CPU1; `SCB->CPUID` reads identically on both cores), and `configWAKE_SECONDARY_CORES` clearing `CPUWAIT` bit 1 after setting `INITSVTOR1`. `smp-fpu` adds `configENABLE_FPU=1` with `-mfloat-abi=softfp -mfpu=fpv5-sp-d16`: ARM SSE-200 equips only CPU1 with an FPU (`MVFR0` is zero on CPU0), so `cpu1_start.c` enables FPU on CPU1 and `gdr_fpu` pins to core 1 to execute hardware VFP and save extended frames into shared RAM while shared waiter tasks stay pinned to core 0. Because CPU0 has no FPU, live CPU0 lazy-FPU IRQ stacking is not exercised on `mps2-an521` (`test_fp_isr_grows_the_msp_frame_with_lazy_stacking` skips as a board/fixture limit); `smp-fpu` verifies extended frames through CPU1 saved contexts. The linker reserves the top 16 KiB of RAM as `.irq_stack` (`__gdr_irq_stack_low`/`__gdr_irq_stack_top == _estack`), `cpu1_start.c` exports `__gdr_irq_stack_low_cpu1`/`__gdr_irq_stack_top_cpu1` for the CPU1 private stack, implements `vInterruptCore()` and `MHU0_Handler()` over SSE-200 Secure MHU0 (`0x50003000`, IRQ 6) so cross-core yields deliver `PendSV` on both cores, and `startup.s` wires IRQ 3/4/6 to `Timer0_Handler`/`Timer1_Handler`/`MHU0_Handler`. `irq.c`, `sched.c`, and `fault.c` are linked for `smp`/`smp-fpu`; their tasks are pinned to core 0, and `gdr_sched_timer0_begin` reads `pxCurrentTCBs[0]`.
- **`mpu` (`V11.3.1`)**: Single-core (`configNUMBER_OF_CORES=1`, `configENABLE_MPU=1`, `configRUN_FREERTOS_SECURE_ONLY=1`, `configENABLE_TRUSTZONE=0`; SMP + MPU triggers compile `#error`). Links `portable/Common/mpu_wrappers_v2.c` and `mpu_wrappers_v2_asm.c`, enabling IRQ/sched/fault fixture hooks plus a 64 KiB heap, 64-slot kernel object pool, 128-word system call stack, and `traceTASK_DELAY()` syscall IRQ gate. The restricted task `gdr_mpu_unpriv` uses `.gdr_mpu_ro` and `.gdr_mpu_shared` linker regions while preserving kernel MPU regions `0..3`; all other fixture tasks are created with `portPRIVILEGE_BIT`. Because SSE-200 CPU0 lacks FPU hardware, the single-core `mpu-fpu` lane runs on `mps2-an505`.
- **`snapshot` (`V11.1.0`)**: Offline Cortex-M33 SMP ELF pair (`snapshot.elf`, `snapshot_heap.elf`); never booted on QEMU.

### Build option

Built with `arm-none-eabi-*`, `-mcpu=cortex-m33 -mthumb` plus `-mfloat-abi=soft` (`smp`/`mpu`) or `-mfloat-abi=softfp -mfpu=fpv5-sp-d16` (`smp-fpu`), `-Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables`
(adding `-Wno-unused-parameter` for upstream `mpu_wrappers_v2*`). Shared `board/mps2-an521/linker.ld` retains `.ARM.exidx`/`.ARM.extab` and satisfies PMSAv8 requirements: it collects un-dotted `*(privileged_functions*)`, `*(freertos_system_calls*)`, and `*(privileged_data*)` sections (non-empty bounds required by `port.c`'s SVC check), places the three flash windows in disjoint subregions with inclusive `RLAR` end bounds (`__*_end__ = start + size - 1`) to avoid `UFSR.INVPC` in `prvSetupMPU`, and reserves aligned `.gdr_mpu_ro`/`.gdr_mpu_shared` regions inside `.bss` for the unprivileged task. `irq.c`, `sched.c`, and `fault.c` are compiled for `smp`, `smp-fpu`, and `mpu`.

### QEMU boot

`qemu-system-arm -M mps2-an521 -semihosting-config enable=on,target=native -kernel freertos.elf`
(uses machine default two CPUs; do not pass `-smp 1`). `snapshot` loads ELF files directly via GDB `file` without QEMU.

### Unwind testcase

Verifies dual-core SMP task discovery (`CPU`, `Affinity`, `RunState`, `PreemptionDisable`), `smp-no-context` refusal on running secondary-core contexts without register inferiors, saved/live task backtrace on `smp`, `smp-fpu` (CPU1 extended FPU frames), and `mpu`, plus `mpu-pool` (`xKernelObjectPool`) object discovery. Live `smp`/`smp-fpu` lanes exercise selected-core (CPU0) single/nested timer IRQs, SysTick, synchronous `UNDEFINSTR`/precise `BusFault`/PMSAv8 `MemManage` `DACCVIOL` faults, `arm-cm33-smp`/`arm-cm33-smp-fpu` scheduler transitions (`PendSV_Handler`, `vTaskSwitchContext` out-of-line select call and inlined indexed store including `-Os`, `vRestoreContextOfFirstTask` first-start `unstarted` proof), per-core MSP bounds, and `smp-fpu` CPU1 extended FPU saved frames. Live `mpu` exercises `arm-cm33-mpu` 8-region scheduler stages (save-copy partial context, restore and first-start/incoming unstarted proofs), single/nested/SysTick IRQs and precise faults from the restricted `gdr_mpu_unpriv` task, and saved/live/IRQ-in-syscall dual-segment (`task` + `task-syscall`) `vRequestSystemCallExit` bridging with padding.

## `qemu-virt-rv32` (RV32)

```bash
python3 ci/test.py run freertos qemu-virt-rv32 11.1.0 base
python3 ci/test.py run freertos qemu-virt-rv32 11.3.1 rv32-fpu
```

### RTOS config

Links `V11.1.0`/`V11.3.1` `portable/GCC/RISC-V` with `profiles/board/qemu-virt-rv32/`
(QEMU `virt` RAM: 128 MiB at `0x80000000`, no flash, 10 MHz CLINT timer `configCPU_CLOCK_HZ=10000000`, `configISR_STACK_SIZE_WORDS=512`). Retains `.eh_frame` with `KEEP` in `linker.ld` so `--gc-sections` does not discard unwind tables. Variant `rv32-fpu` adds `configENABLE_FPU 1` and a larger minimum task stack in `profiles/config/rv32-fpu/FreeRTOSConfig.h`; `startup.s` initializes `mstatus.FS` to Initial so boot FP code never traps on an Off status. `fault.c` performs FP work on `rv32-fpu` builds so synchronous faults land on a dirty FPU frame, and `gdr_fpu_gate` lets live tests keep the dirty `gdr_fpu` task executing FP instructions while `gdr_normal` stays clean.

### Build option

Built with `riscv-none-elf-*`, `-march=rv32imac_zicsr -mabi=ilp32 -mcmodel=medany -Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables --specs=nano.specs --specs=nosys.specs`, producing `freertos.elf` and `freertos.bin`. Variant `rv32-fpu` switches to `-march=rv32imafc_zicsr -mabi=ilp32f -mcmodel=medany` and passes `-DconfigENABLE_FPU=1` so `portASM.S` selects the V11.3.1 FPU save/restore blocks in `portContext.h` (`portASM.S` includes `portContext.h` without `FreeRTOSConfig.h`).

### QEMU boot

`qemu-system-riscv32 -M virt -cpu rv32 -m 256M -semihosting-config enable=on -bios freertos.bin`;
GDB loads `freertos.elf` (`riscv:rv32`).

### Unwind testcase

Covers 32-bit pointer width (`ilp32`), saved-context and live C CFI chains (matching RV64's first saved PC slot layout with 4-byte words), M-mode `freertos_risc_v_trap_handler` -> `xTaskIncrementTick` -> multi-frame task cross-stack unwinding, `xPortStartFirstTask`, trap prologue, `ecall` yield, `vTaskSwitchContext` before/after writeback, `processed_source` restore stages, live `gdr_fault_gate`-controlled `IllegalInstruction` / `LoadAccessFault` sync faults (resumable via `freertos_risc_v_application_exception_handler` on V11.x), and fail-closed unmodeled sync-fault refusal. Variant `rv32-fpu` additionally covers clean and dirty `mstatus.FS` FPU saved frames, `frt tasks` saved PCs, M-mode IRQs and precise faults on `gdr_fpu` dirty frames, and live `trap-prologue-fpu-saving`/`restore-fpu-popped` scheduler stages. Vendor RISC-V IRQ/fault extensions (XuanTie, Nuclei ECLIC, WCH PFIC) are unsupported.

## `qemu-virt-rv64` (RV64)

```bash
python3 ci/test.py run freertos qemu-virt-rv64 11.1.0 rv64
python3 ci/test.py run freertos qemu-virt-rv64 11.3.1 rv64-fpu
```

### RTOS config

Links `V11.1.0`/`V11.3.1` `portable/GCC/RISC-V` with `profiles/board/qemu-virt-rv64/`
(128 MiB RAM at `0x80000000`, 10 MHz CLINT timer, `configISR_STACK_SIZE_WORDS=512`).
Requires variant `rv64`: the RISC-V port hardcodes `TickType_t` to 64 bits on
RV64, whereas plain `base` leaves `configTICK_TYPE_WIDTH_IN_BITS` at 32 and
misplaces event-group control bits; `config/rv64/FreeRTOSConfig.h` sets
`TICK_TYPE_WIDTH_64_BITS`. Retains `.eh_frame` with `KEEP` in `linker.ld`.
Variant `rv64-fpu` adds `configENABLE_FPU 1`, `TICK_TYPE_WIDTH_64_BITS`, a
larger minimum task stack, and a 96 KiB heap in
`profiles/config/rv64-fpu/FreeRTOSConfig.h`; `startup.s` initializes `mstatus.FS`
to Initial, `fault.c` touches FP state on dirty FPU faults, and `gdr_fpu_gate`
holds the dirty `gdr_fpu` task in FP work for live IRQ/scheduler tests while
`gdr_normal` stays clean.

### Build option

Built with `riscv-none-elf-*`, `-march=rv64imac_zicsr -mabi=lp64 -mcmodel=medany -Og -g3 -ffunction-sections -fdata-sections -fno-lto -funwind-tables --specs=nano.specs --specs=nosys.specs`, producing `freertos.elf` and `freertos.bin`. Variant `rv64-fpu` switches to `-march=rv64imafdc_zicsr -mabi=lp64d -mcmodel=medany` and passes `-DconfigENABLE_FPU=1` so `portASM.S` selects the V11.3.1 FPU save/restore blocks.

### QEMU boot

`qemu-system-riscv64 -M virt -cpu rv64 -m 256M -semihosting-config enable=on -bios freertos.bin`;
GDB loads `freertos.elf` (`riscv:rv64`).

### Unwind testcase

Covers 64-bit pointer/tick width (`lp64`), non-first task exit sentinel (`0`), live CFI chains, M-mode `freertos_risc_v_trap_handler` -> `xTaskIncrementTick` -> multi-frame task cross-stack unwinding, `xPortStartFirstTask`, trap prologue, `ecall` yield, `vTaskSwitchContext`, `processed_source` restore stages, live `gdr_fault_gate`-controlled `IllegalInstruction` / `LoadAccessFault` sync faults, and fail-closed unmodeled sync-fault refusal. Variant `rv64-fpu` additionally covers clean and dirty `mstatus.FS` FPU saved frames, `frt tasks` saved PCs, M-mode IRQs and precise faults on dirty `gdr_fpu` frames, and live `trap-prologue-fpu-saving`/`restore-fpu-popped` scheduler stages. Vendor RISC-V IRQ/fault extensions are unsupported.

## Shared config variants

- **16-bit tick (`tick16`)**: `config/tick16/FreeRTOSConfig.h` defines
  `configUSE_16_BIT_TICKS 1` before `gdr_fixture_common.h` (`configTICK_TYPE_WIDTH_IN_BITS`
  exists only from V10.6.0, and `FreeRTOS.h` rejects configs defining both).
  `sizeof(TickType_t) == 2` and `portMAX_DELAY == 0xffff` at 1000 Hz (~65.5 s
  wrap, so assertions never hardcode absolute ticks); exercises tick-width
  event-group masks, sentinels, and list-value reads across `10.3.1` and `11.1.0`.
- **Cross-version ABI deltas (`mps2-an385` `10.3.1`–`11.1.0`)**: Notification
  fields become arrays in `V10.4.0`; `configUSE_MINI_LIST_ITEM` arrives in
  `V10.5.0`; `V11.0.0` removes `xBlockAllocatedBit`, adds `configENABLE_HEAP_PROTECTOR` /
  `xHeapCanary`, and turns `ulTotalRunTime` into an array in every build.
  `configENABLE_HEAP_PROTECTOR` links `vApplicationGetRandomHeapCanary` returning
  non-zero `0xBEEF` so heap XOR obfuscation is provably active.

## Static snapshot variant

`build.sh --variant snapshot` compiles `profiles/config/snapshot/snapshot.c` for
Cortex-M33 into `snapshot.elf` and pairs it with `snapshot_heap.elf`
(`snapshot_heap.c`) on cell `mps2-an521/11.1.0/snapshot`.
`tests/integration/freertos/test_snapshot.py` loads each ELF with GDB `file`
only (no QEMU, no `target remote`), keeping 4-byte pointers and target ABI types.
A separate `snapshot_heap.elf` isolates the free-list-member-with-allocated-bit
corruption because `cross_validate` refuses to compare metrics across one
corrupt walk.

Measured file-only GDB rules shaping the snapshot sources:

1. `.data` returns programmed bytes to both `read_memory()` and `parse_and_eval`,
   whereas unallocated `.bss` synthesises zeros instead of raising `MemoryError`;
   every decoded snapshot global carries a non-zero initialiser so it lands in
   `.data`.
2. Snapshot TCBs mirror V11.0.0+ SMP (`configNUMBER_OF_CORES=2`, pinned to
   `11.1.0`) with stack-fill words `0xa5a5a5a5` (matching byte-wise stack fill
   for high-water scans). Because `struct tskTaskControlBlock` enables all SMP
   and stats fields unconditionally, field-gating probes remain validated on
   live config variants.

## Variants that no fixture can reach

- **Upward-growing stacks** (`portSTACK_GROWTH +1`) exist only in
  `portable/SDCC/Cygnal`. No GCC port and no QEMU machine can host it; GDR
  treats stacks as grow-down only (`stack_grows_up` is absent).
