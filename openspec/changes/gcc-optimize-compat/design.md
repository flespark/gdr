# Design

## Context

See [`proposal.md`](proposal.md) for motivation and coverage matrices, and [`specs/gcc-optimize-compat/spec.md`](specs/gcc-optimize-compat/spec.md) for behavioral contracts.

On `main` (`19a690c`), `unwind-fuzzing` v1+v2 already landed the largest backtrace prerequisites for GCC optimization compatibility:

- `rtthread/stack_frame_profile.py` decoupled all 5 Arm context verifiers from compiled-C `rt_hw_stack_init` instructions (`:354, 559, 616, 664, 745`).
- `freertos/stack_frame_profile.py` added `_pendsv_has_vfp_stacking` fallback for inlined `prvSetupFPU` / `vPortEnableVFP` (`:1173, 1264`).
- `core/backtrace/unwind_ehabi.py` and `core/backtrace/unwind.py` added VFP pop opcodes and FP-register skipping; `core/elf.py` expanded `RISCV_CONVENTION.live_registers` to all 31 GPRs (supporting `-msave-restore` `t0`); `core/backtrace/unwind_epilogue.py` added Arm/Thumb epilogue forward lookahead.
- `freertos/backtrace/switch_runtime.py` added runtime classification inside `vTaskSwitchContext` when static analysis fails.

Remaining defects blocking full `-Os`/`-O2`/`-O3` support (`-fno-lto -g3 -gdwarf-4 -funwind-tables` + `--gc-sections`) are concentrated in five targeted areas verified directly against `19a690c` and CNB build `cnb-9t4-1k8vt3d3c`.

## Goals / Non-Goals

**Goals:**

- Resolve the 2 CNB `fuzz-unwind` `*-Os-ehabi-only` defects cleanly at the root (`core/backtrace/unwind.py` + `ci/fuzz/oracle.py`).
- Align FreeRTOS RISC-V `vTaskSwitchContext` 3-way CFG partitioning with Arm and make port code spans symbol-size-first under `-ffunction-sections`.
- Harden RTOS config probing (`rtthread/layout.py`, `freertos/layout.py`), FreeRTOS Channel 4 array discovery (`freertos/navigation.py`), and `core/gdb_bridge.py` under `-Os`/`-O2`/`-O3` and `--gc-sections`.
- Add a focused 6-lane `-Os`/`-O2` QEMU integration group (`opt`) and update HEAD documentation to formally support `-Os`/`-O2`/`-O3` (`-fno-lto -g3 -gdwarf-4 -funwind-tables`).

**Non-Goals:**

- Supporting `-flto` across RTOS inspection (`core/gdb_bridge.py` + ~40 file-static kernel globals, `.debug_macro` retention, `vPortDefineHeapRegions` inlining, and DWARF typedef preservation remain deferred).
- Adding RISC-V epilogue lookahead or libgcc `-msave-restore` shared-FDE emulation (all RV32/RV64 `fuzz-unwind` cells already pass with `0` defects).

## Decisions

### Decision 1: Extend Arm `ehabi-prologue-unexecuted` to bounded straight-line pre-prologue spans + tighten `ci/fuzz/oracle.py`

- **Root cause verified from `cnb-9t4-1k8vt3d3c`**: Under `-Os`, GCC 15.2.1 compiles `fuzz_lto_dispatch` with `+0x00: lsls r3, r0, #31; +0x02: push {r4}`. Stopping at `+0x02` in `armv7m-thumb2-Os-ehabi-only` / `armv7em-fpu-Os-ehabi-only` (`strip_mode="no-debug-frame"`) bypasses `core/backtrace/unwind.py:868` (`lookup_pc == symbol.start`), executes `.save {r4}`, shifts `SP` by `+4` while keeping `LR` (matching Frame 0's expected caller `0x80005b6`/`0x800057e`), and then makes Frame 1 read `0x00000000` (`ehabi-zero-return-address`).
- **Choice**:
  1. Add a small, pure helper `_is_arm_ehabi_pre_prologue(elf, symbol, lookup_pc)` in `core/backtrace/unwind.py` (using `core/insn_thumb.py:decode_thumb` / `core/insn_arm.py:decode_arm`, bounded to e.g. `<= 8` instructions and `<= 24` bytes from `symbol.start` to `lookup_pc`, only when `lookup_pc == pc` i.e. exact halted seed PC): return `True` if `lookup_pc == symbol.start` OR every decoded instruction in `[symbol.start, lookup_pc)` is a straight-line scalar instruction that does NOT write `SP` (`r13`), `LR` (`r14`), or `PC` (`r15`), is NOT a branch/call/store/push/pop/IT/unknown (`"other"`), and does not cross a `$d` anchor. When `True` and EHABI computes `vsp != sp` or fails with an unpushed-frame error, mark `ehabi_unexecuted_prologue = True` so per-PC CFI or `prove_leaf_return` handles the frame cleanly (note: also allow `prove_leaf_return` or a direct stack-neutral pre-prologue step when `ehabi_unexecuted_prologue` holds — wait: `prove_leaf_return` scans forward from `lookup_pc` and would hit `push {r4}`! So on a proven pre-prologue at `lookup_pc`, `SP` and `LR` are ALREADY unmodified from function entry! Returning `(regs_without_clobbered_or_lr, sp, regs[14])` OR letting `ehabi_unexecuted_prologue` check whether `[symbol.start, lookup_pc)` preserved `SP`/`LR` and recover `(cleaned_regs, sp, regs[14])` directly as `method="leaf"` / pre-prologue proof avoids pushing into `push {r4}` while keeping Frame 0's `SP` exact!).
     - Let's verify that carefully! At `symbol.start` (offset 0), what did `unwind.py` do on `ehabi-only` when `lookup_pc == symbol.start`? At offset 0, `ehabi_unexecuted_prologue = True`, then `prove_leaf_return` runs forward from `symbol.start` — if `symbol.start` is `push {r4}`, `prove_leaf_return` returns `None`, so `ehabi-only` stops cleanly with `ehabi-prologue-unexecuted` (which `oracle.py:661` already accepts as `ehabi-only-debug-frame-gap` — AND never corrupts `SP` to step into Frame 1!).
     - **Even better**: simply setting `ehabi_unexecuted_prologue = True` on `_is_arm_ehabi_pre_prologue(elf, symbol, lookup_pc)` guarantees:
       1. When `.debug_frame` IS present, per-PC DWARF CFI takes over and unwinds accurately (`method="cfi"`).
       2. When `.debug_frame` is stripped (`ehabi-only`), `unwind_ehabi` is NOT allowed to apply post-prologue `.save {r4}` and corrupt `SP` by `+4`; it fails closed cleanly on Frame 0 with `ehabi-prologue-unexecuted` (never propagating corrupted `SP` to Frame 1!).
  2. In `ci/fuzz/oracle.py` (`:481-492` and `:647-674`), also check `_is_ehabi_only_entry_or_branch_gap(metadata, cfg_table, norm_seed)` when `len(result.frames) >= 2` and `result.frames[1].method == "ehabi"` on `strip_mode == "no-debug-frame"` so any shrink-wrapped pre-prologue branch outside the straight-line window still classifies accurately as `ehabi-only-debug-frame-gap` instead of `unexpected-unwind-refusal`.
- **Alternatives considered**:
  - *Only patch `ci/fuzz/oracle.py` and leave `unwind.py:868` untouched*: Rejected because leaving `unwind.py` returning a `+4`-shifted `SP` at `symbol.start + 2` is a real silent stack-pointer corruption in EHABI-only images.
  - *Directly emit caller `(sp, lr)` at pre-prologue without `leaf` proof*: Rejected because without proving the function didn't enter via a custom ABI or already clobber `lr` before `symbol.start + 2`, failing closed with `ehabi-prologue-unexecuted` (and deferring to `.debug_frame` CFI when present) strictly preserves GDR's fail-closed contract.

### Decision 2: FreeRTOS RISC-V `vTaskSwitchContext` 3-way CFG partition & symbol-size-first port spans

- **Choice**:
  1. In `freertos/backtrace/riscv_scheduler_switch.py` (`:389-402, 405-415, 666-717, 780-791`), replace the strict `not pre_pcs.isdisjoint(post_pcs)` rejection with Arm's 3-way split (`exclusive_pre = pre_pcs - post_pcs`, `exclusive_post = post_pcs - pre_pcs`, `shared = pre_pcs & post_pcs`), keeping the check that `store_pc in exclusive_pre`, `bool(exclusive_post)`, and `(pre_pcs | post_pcs) == set(pcs)`. Populate static stages for `exclusive_pre` and `exclusive_post`, store `switch_shared_pcs = frozenset(shared)` on `RiscvSchedulerProfile`, and route only `shared` PCs (or full fallback when `_verify_vtask_switch` fails) to `resolve_riscv_switch_runtime_stage`.
  2. In `freertos/stack_frame_profile.py` (`_riscv_initial_stack`, `:989-995`) and `rtthread/stack_frame_profile.py` (`_code_span`, `:400-418`), check for a unique sized `STT_FUNC` symbol (`symbol.size > 0` and `0 < symbol.size <= 1024`) FIRST, and fall back to `end_name` (`xPortStartFirstTask` / `rt_hw_context_switch_to`) only when no unique non-zero `symbol.size` exists (keeping exact compatibility with zero-size assembly labels in `.S` files while protecting sized functions under `-ffunction-sections`).
- **Alternatives considered**:
  - *Keep dropping the full RISC-V static CFG on shared epilogues and rewrite `switch_runtime.py`*: Rejected because preserving static classification for ~95% of `vTaskSwitchContext` PCs avoids identical-EPC collisions at `portYIELD()` everywhere outside the 1–2 shared `ret` instructions, with ~30 lines of symmetric code matching `arm_switch_static.py`.

### Decision 3: GC-sections-resilient RTOS config probing, Channel 4 array fix, and `core/gdb_bridge.py` hardening

- **Choice**:
  1. `rtthread/layout.py:detect_config()` (`:390-403`):
     - Audit `rtdef.h` in RT-Thread `3.1.x` and `4.x` (`ci/.cache` or upstream check) before choosing struct-type fallbacks; for every subsystem, probe `symbol_exists("rt_<kind>_init") or symbol_exists("rt_<kind>_create")` (and guarded `lookup_type("struct rt_<type>") is not None` only where confirmed `#ifdef RT_USING_*` guarded across `3.1.x`–`4.1.x`). For `cfg.smp`, check `symbol_exists("rt_cpu_index") or any(symbol_exists(n) for n in ("_cpus", "_rt_cpus", "rt_cpus", "rt_cpu_table")) or ("oncpu" in thread_fields)`. For `using_memheap`, include `rt_memheap_alloc`; for `using_device`, include `rt_device_find`; for `using_signals`, include `rt_signal_install`.
  2. `freertos/layout.py:detect_config()` (`:334`):
     - Compute `cfg.static_and_dynamic = "ucStaticallyAllocated" in fields` first, then `cfg.static_allocation = any(symbol_exists(n) for n in ("xTaskCreateStatic", "xQueueGenericCreateStatic", "xTimerCreateStatic", "xEventGroupCreateStatic", "xStreamBufferGenericCreateStatic")) or cfg.static_and_dynamic`.
  3. `core/gdb_bridge.py`:
     - `_read_symbol_value(symbol)` (`:258-262`): return `None` when `getattr(val, "is_optimized_out", False)` is `True`.
     - `lookup_symbol(name)` (`:265-272`): keep live `needs_frame` local support (`test_lookup_symbol_never_caches_frame_local_symbols`), but when `gdb.lookup_symbol(name)` returns a `needs_frame` local whose `_read_symbol_value` is `None` (error or `is_optimized_out`), fall through to cached global/file-static lookup (`_lookup_global_or_static_symbol(name)`).
     - `source_definition_at(addr)` (`:364-385`): strip trailing GCC clone/local-static suffixes (`(?:\.(?:constprop|isra|part|cold|lto_priv)(?:\.\d+)?|\.\d+)+$`) after `[+-]offset` splitting before `is_plain_identifier(name)`.
  4. `freertos/navigation.py` Channel 4 (`:685-760`):
     - When `lookup_symbols` returns an array `gdb.Value` (`stripped_type.code == gdb.TYPE_CODE_ARRAY`), derive the bounded element count from `type.range()` (capped at a safe bound, e.g. `<= 256`) and iterate `value[i]` cleanly: take `value_address(value[i])` for `Static*_t` arrays (naming `f"{symbol_name}[{i}]"`) and `safe_int(value[i])` (with MPU translation) for `*Handle_t` arrays (naming `f"{symbol_name}[{i}]"`), skipping null/unreadable/optimized-out elements. For non-array values, keep existing behavior unchanged.
- **Alternatives considered**:
  - *Skip all array declarations in `_DECLARATION_RE`*: Rejected because embedded firmware commonly stores pools of handles or `StaticQueue_t` buffers in small arrays; iterating bounded array elements both eliminates the bogus-address bug and improves real-world object discovery.

### Decision 4: Add a focused 6-lane `-Os`/`-O2` QEMU `opt` matrix group

- **Choice**:
  - Add `--opt-level <O0|Og|Os|O2>` (or variant suffix parsing `-os`/`-o2`) to `ci/fixture/freertos/build.sh` and `ci/fixture/rtthread/build.sh` (defaulting to existing `-Og` / `-O0` for all existing lanes).
  - Register `GROUPS["opt"]` in `ci/testing/matrix.py` and wire `ci/testing/runner.py`:
    1. `freertos` / `mps2-an385` / `11.1.0` / `full-os` (`-Os`, Armv7-M)
    2. `freertos` / `mps2-an505` / `11.3.1` / `fpu-os` (`-Os`, Armv8-M Mainline FPU)
    3. `freertos` / `qemu-virt-rv32` / `11.1.0` / `base-os` (`-Os`, RV32)
    4. `rtthread` / `mps2-an385` / `4.0.5` / `os` (`-Os`, Armv7-M)
    5. `rtthread` / `mps2-an505` / `4.0.5` / `fpu-os` (`-Os`, Armv8-M Mainline FPU)
    6. `rtthread` / `rv32` / `4.0.5` / `o2` (`-O2`, RV32)
  - Reuse existing integration suites (`tests/integration/`) with exact assertions for task/timer/IPC/heap tables, `rtt check`/`frt check`, non-`N/A` saved task `PC`, ordinary backtraces, and FreeRTOS `vTaskSwitchContext` stops via `switch_runtime.py`.

## Matrix Reconciliation

### ISA × Execution-Context × RTOS Reconciliation

| Matrix cell | Concrete module / verifier | Status | Evidence / gate |
| --- | --- | --- | --- |
| Armv6-M, Armv7-M, Armv7E-M (`soft`/`softfp`/`fpu`), Armv8-M Mainline (integer/`fpu`) — RT-Thread & FreeRTOS saved-frame profile, task `PC`, ordinary/unstarted/IRQ/fault backtraces | `rtthread/stack_frame_profile.py`, `freertos/stack_frame_profile.py`, `core/backtrace/{unwind,unwind_ehabi,unwind_epilogue,unwind_arm}.py` | **Supported** (Armv6-M sync fault **Excluded (ISA architectural limit)**; AN505 `DACCVIOL` **Excluded (Board/Fixture limit)**) | Assembly/naked handlers + VFP pop + pre-prologue EHABI fix + `opt` QEMU lanes (`mps2-an385`, `mps2-an505` FPU) |
| Armv8-M Mainline SMP+MPU (`mps2-an521`) — FreeRTOS | `freertos/stack_frame_profile.py`, `freertos/adapter.py` | **Supported** (selected core inspection & ordinary backtrace); other cores **Excluded (ISA architectural limit)** (`smp-no-context`); unstarted/IRQ/fault/scheduler **Excluded (Board/Fixture limit)** | Preserves existing boundary with `-g3` macros |
| Armv8-M Baseline (`Cortex-M23`) — RT-Thread & FreeRTOS | `core/elf.py`, `<rtos>/stack_frame_profile.py` | **Excluded (ISA architectural limit)** (`unverified-port`) | Unchanged |
| Armv7-A (`cortex-a9`) — RT-Thread & FreeRTOS | `rtthread/stack_frame_profile.py` | RT-Thread `4.0.x–4.1.1` saved/live/unstarted **Supported** (`3.1.x` unwind **Excluded (Board/Fixture limit)**; IRQ/fault/scheduler **Deferred**); FreeRTOS **Excluded (Board/Fixture limit)** | Unchanged |
| RV32 & RV64 — RT-Thread & FreeRTOS saved-frame profile, task `PC`, ordinary/unstarted/IRQ backtraces | `rtthread/stack_frame_profile.py`, `freertos/stack_frame_profile.py`, `core/backtrace/{unwind,unwind_riscv}.py` | **Supported** (non-`ecall` sync fault **Excluded (ISA architectural limit)**; E310 nested trap `> 1` **Excluded (Board/Fixture limit)**) | Symbol-size-first `_riscv_initial_stack`, 31 GPR live seed, `opt` QEMU RV32 lanes |
| FreeRTOS Arm & RISC-V — `vTaskSwitchContext` scheduler transitions | `freertos/backtrace/{arm_scheduler_switch,arm_switch_static,riscv_scheduler_switch,switch_runtime}.py` | **Supported** (static 3-way partition + `switch_runtime.py`; multi-task identical-EPC RISC-V runtime collisions fail closed) | Verified by unit tests + `opt` QEMU lanes |

### RTOS × Kernel-Version / Config-Toggle Reconciliation

| RTOS & version/config axis | Concrete modules & branches | Contract under `-Os`/`-O2`/`-O3` + `--gc-sections` (no `-flto`) |
| --- | --- | --- |
| RT-Thread `3.1.0–3.1.5` & `4.0.0–4.1.1` (`small_mem`/`slab`/`memheap`, `RT_USING_MEMTRACE`, SMP, LWP, signals, dynamic-only IPC) | `rtthread/layout.py:detect_config`, `rtthread/navigation.py`, `rtthread/diagnostics.py`, `core/gdb_bridge.py` | Full inspection and `rtt check` supported; dynamic-only IPC and SMP survive `--gc-sections`; optimized-out locals never shadow `system_heap`/`_heap`; GCC clone suffixes stripped in `source_definition_at` |
| FreeRTOS `10.3.0–11.3.x` (`base`, `full`, `trace-off`, `static-*`, `registry-0`, `streams`, `pend-callback`, `tick16`, `heap-1..5`, `heap-protector`, `fpu`/`softfp`, `smp`, `mpu`) | `freertos/layout.py:detect_config`, `freertos/navigation.py`, `freertos/heap.py`, `freertos/diagnostics.py`, `core/gdb_bridge.py` | Full inspection and `frt check` supported; `static_allocation` survives `--gc-sections`; Channel 4 array elements iterated safely; documented degradation boundaries for Channel 4 write-only static handles, `heap_5` protector without `configASSERT`, and `xIdleTaskHandle` |

## Risks / Trade-offs

- **[Risk] Pre-prologue check in `core/backtrace/unwind.py` could be overly permissive if a prefix instruction modifies `SP`/`LR` indirectly** → **Mitigation**: Restrict `_is_arm_ehabi_pre_prologue` strictly to an explicit allowlist of pure register/immediate scalar instructions (matching `unwind_epilogue.py`'s scalar set, excluding `SP`/`LR`/`PC` destinations, all memory stores/loads-to-`SP`/`LR`/`PC`, branches, calls, `IT`, and `"other"`), bounded to `<= 8` instructions and `<= 24` bytes.
- **[Risk] RT-Thread `rtdef.h` struct guards could differ between `3.1.x` and `4.x`** → **Mitigation**: Verify `rtdef.h` across cached/upstream `3.1.x` and `4.x` before adding any `lookup_type` fallback; where a struct is unconditionally visible, rely strictly on function symbol disjuncts (`rt_*_init` / `rt_*_create` / `rt_*_alloc` / `rt_*_find`).
- **[Risk] FreeRTOS fixture harness under `-Os` could dead-strip test-only static handles expected by `tests/integration/`** → **Mitigation**: Keep fixture-only `volatile` / live anchors in `ci/fixture/freertos/profiles/main.c` only where the test harness intentionally creates a Channel 4 test handle, and verify real `-Os` behavior without weakening production assertions.
- **[Risk] Local host may lack QEMU/xPack toolchains if `ci/.cache` is uninitialized** → **Mitigation**: Check `python3 ci/test.py doctor` / local cache first and run available `opt` lanes directly or via `python3 ci/test.py container run` if Docker is available; report exact verification commands and outcomes clearly.
