# Spec Delta

## Purpose

Defines GDR's behavioral contract for inspecting and unwinding RT-Thread and FreeRTOS firmware compiled with GCC `-Os`, `-O2`, or `-O3` alongside `-fno-lto -g3 -gdwarf-4 -funwind-tables` and `-ffunction-sections -fdata-sections -Wl,--gc-sections`, while maintaining explicit fail-closed boundaries for `-flto`, ISA architectural limits, and board/fixture limits.

## ADDED Requirements

### Requirement: Bounded Arm EHABI pre-prologue detection beyond offset zero

`core.backtrace.unwind` MUST classify an exact Arm stop PC inside an `.ARM.exidx`-covered sized function as `ehabi-prologue-unexecuted` whenever every instruction in the bounded straight-line span `[symbol.start, lookup_pc)` preserves `SP` and `LR` without branches, calls, or stack writes, deferring to per-PC DWARF CFI or `leaf` proof instead of executing a post-prologue EHABI program on an unpushed stack. Unbounded or non-straight-line prefixes MUST fail closed without guessing.

#### Scenario: GCC -Os instruction scheduled ahead of push avoids SP shift in EHABI-only image

- **WHEN** an Arm Thumb-2 function compiled at `-Os` without `.debug_frame` executes a stack-neutral instruction (`lsls r3, r0, #31`) at `symbol.start` before `push {r4}` at `symbol.start + 2` and halts at `symbol.start + 2`
- **THEN** `unwind_chain` classifies Frame 0 as `ehabi-prologue-unexecuted`, recovers Frame 0 via `leaf` proof without shifting `SP` by `+4`, and unwinds Frame 1 and all remaining caller frames cleanly instead of failing with `ehabi-zero-return-address`

#### Scenario: Fuzz oracle accounts for EHABI-only pre-prologue propagation

- **WHEN** `ci/fuzz/oracle.py` evaluates an Arm `strip_mode == "no-debug-frame"` failure whose Frame 0 stopped in an EHABI-only pre-prologue window and stepped via `ehabi`
- **THEN** the oracle classifies propagated Frame 1 stop reasons as `ehabi-only-debug-frame-gap` rather than misclassifying them as `unexpected-unwind-refusal` while still flagging genuine covered epilogue or mid-body defects

### Requirement: FreeRTOS RISC-V vTaskSwitchContext 3-way CFG partition

`freertos/backtrace/riscv_scheduler_switch.py` MUST partition verified `vTaskSwitchContext` PCs into disjoint `pre - post`, `post - pre`, and `shared = pre & post` sets whenever a unique `pxCurrentTCB` store covers all function PCs. Exclusive PCs MUST keep static stage entries while shared epilogue PCs route to `switch_runtime.py`; unverifiable stores MUST fall back to runtime classification or fail closed.

#### Scenario: Optimized RISC-V vTaskSwitchContext with shared return epilogue preserves static partition

- **WHEN** FreeRTOS RISC-V `vTaskSwitchContext` compiled at `-Os` or `-O2` branches from an early-return path into the same `ret` epilogue as the post-`pxCurrentTCB`-store path
- **THEN** `build_profile` keeps static `switch-before-update` and `switch-after-update` stages for exclusive PCs and routes only the shared epilogue PCs to runtime classification instead of discarding the entire static partition

### Requirement: Symbol-size-first port code spans under section reordering

`freertos/stack_frame_profile.py` and `rtthread/stack_frame_profile.py` MUST bound compiled port functions using a unique non-zero `STT_FUNC` `symbol.size` whenever present, falling back to an adjacent symbol end boundary only when `symbol.size == 0`. Section reordering MUST NOT cause intervening functions to be decoded, and truncated or non-code spans MUST fail closed with `unrecognizable-stack-frame-layout`.

#### Scenario: Function placed between pxPortInitialiseStack and xPortStartFirstTask does not break RV32/RV64 profile

- **WHEN** a FreeRTOS RV32 or RV64 ELF compiled with `-ffunction-sections` places an unrelated function between sized `pxPortInitialiseStack` and `xPortStartFirstTask`
- **THEN** `_riscv_initial_stack` decodes only `[pxPortInitialiseStack.start, pxPortInitialiseStack.end)` and selects the verified RISC-V saved-frame profile cleanly

### Requirement: GC-sections-resilient RTOS feature probing across kernel versions and config toggles

Each `RtosAdapter` configuration probe MUST detect enabled subsystems across RT-Thread `3.1.0–3.1.5` and `4.0.0–4.1.1` and FreeRTOS `10.3.0–11.3.x` when compiled with `-Os`/`-O2`/`-O3` and `-ffunction-sections -fdata-sections -Wl,--gc-sections` without `-flto`. Probes MUST recognize dynamic-only RT-Thread IPC/memory/device/SMP builds when `rt_*_init` or `rt_cpu_index` is stripped and FreeRTOS static builds when `xTaskCreateStatic` is stripped, while keeping disabled subsystems `False`.

#### Scenario: RT-Thread dynamic-only IPC build under --gc-sections enables IPC inspection

- **WHEN** an RT-Thread `3.1.x` or `4.x` ELF compiled with `-Os -ffunction-sections -fdata-sections -Wl,--gc-sections` creates IPC or memory-pool objects exclusively via `rt_*_create` so `rt_*_init` is discarded
- **THEN** RT-Thread configuration probing detects the enabled subsystems from surviving API symbols or `#ifdef`-guarded DWARF struct definitions and enables the matching `rtt` tables and `rtt check` diagnostics

#### Scenario: FreeRTOS static-IPC build without xTaskCreateStatic detects static allocation

- **WHEN** a FreeRTOS `10.3.x–11.3.x` ELF compiled with `-Os -ffunction-sections -Wl,--gc-sections` links static queues, timers, event groups, or stream buffers without calling `xTaskCreateStatic`
- **THEN** FreeRTOS configuration probing sets `static_allocation == True` from linked `x*CreateStatic` APIs or TCB `ucStaticallyAllocated` DWARF fields while leaving disabled subsystems `False`

### Requirement: Optimization-safe GDB symbol resolution and FreeRTOS Channel 4 array handling

`core.gdb_bridge` MUST treat `is_optimized_out` values as `None`, fall back to global/static symbols when a `needs_frame` local is unreadable in `lookup_symbol`, and strip GCC clone/static suffixes before `is_plain_identifier` in `source_definition_at`. FreeRTOS Channel 4 MUST iterate bounded array elements for `Static*_t` and `*Handle_t` arrays instead of reading an array address as a handle, skipping unreadable elements cleanly.

#### Scenario: Optimized-out frame-local variable never shadows a kernel global or static symbol

- **WHEN** GDB halts inside an optimized function containing an `<optimized out>` local variable named `system_heap` or `_heap`
- **THEN** `lookup_symbol` ignores the optimized-out local and returns the live global or file-static kernel symbol value, while still returning live `needs_frame` local values when readable

#### Scenario: GCC clone suffix resolves source declaration and Channel 4 handles array declarations safely

- **WHEN** `source_definition_at` resolves `timer_cb.constprop.0` or `local_buf.0`, or Channel 4 encounters `QueueHandle_t q[2]` and `StaticQueue_t bufs[2]`
- **THEN** `source_definition_at` strips the suffix and resolves the base identifier without evaluating expressions, and Channel 4 yields valid per-element handles/addresses (`q[0]`, `q[1]`, `&bufs[0]`, `&bufs[1]`) without fabricating a handle from the array's own address

### Requirement: Explicit ISA and execution-context compatibility contract under -Os/-O2/-O3

Under `-Os`, `-O2`, or `-O3` with `-fno-lto -g3 -gdwarf-4 -funwind-tables`, GDR MUST support RTOS inspection, diagnostics, task `PC`, ordinary/unstarted/IRQ/fault backtraces, and scheduler transitions across supported Arm and RISC-V cells, while failing closed on `Excluded (ISA architectural limit)`, `Excluded (Board/Fixture limit)`, and `Deferred` cells (`-flto`, Armv7-A IRQ/fault/scheduler).

#### Scenario: Documentation clearly distinguishes verified -Os/-O2/-O3 support from unsupported -flto

- **WHEN** a user reads `docs/dev/backtrace.md`, `docs/dev/boundary.md`, `docs/dev/boundaries/{rtthread,freertos}.md`, or bilingual user backtrace guides
- **THEN** the documentation states that `-Os`, `-O2`, and `-O3` are supported with `-fno-lto -g3 -gdwarf-4 -funwind-tables`, lists `-Os`/`-O2`/`-O3` degradation boundaries (Channel 4 write-only static handles, `heap_5` protector without `configASSERT`, `xIdleTaskHandle`, `-fipa-icf` callback aliasing, multi-task identical-EPC RISC-V runtime collisions), and explains why `-flto` remains unsupported

### Requirement: Closed-loop QEMU verification of -Os/-O2 RTOS lanes

The CI fixture builders and `ci/testing/` runner MUST support representative `-Os` and `-O2` QEMU firmware lanes for both RT-Thread and FreeRTOS across Arm and RISC-V without modifying existing `-O0`/`-Og` baseline lanes. Every `opt` lane MUST assert exact expected task/timer/IPC/heap outputs, passing `rtt check`/`frt check` verdicts, non-`N/A` saved task `PC` values, ordinary saved-task backtrace frames, and FreeRTOS `switch_runtime.py` transition behavior rather than non-crash execution.

#### Scenario: Six representative -Os/-O2 QEMU lanes pass closed-loop assertions

- **WHEN** `python3 ci/test.py` builds and runs the `opt` group (`freertos` `mps2-an385` `11.1.0` `full-os`, `mps2-an505` `11.3.1` `fpu-os`, `qemu-virt-rv32` `11.1.0` `base-os`; `rtthread` `mps2-an385` `4.0.5` `os`, `mps2-an505` `4.0.5` `fpu-os`, `rv32` `4.0.5` `o2`)
- **THEN** all integration suites verify exact object counts and fields, healthy `rtt check`/`frt check` output, non-`N/A` saved task `PC` symbols, and expected backtrace caller chains
