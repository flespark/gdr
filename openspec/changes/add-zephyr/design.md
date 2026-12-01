# Design

## Context

See [`proposal.md`](proposal.md) for motivation, release targets, non-goals, and deliverables. GDR's current `HEAD` enforces strict layering between the composition root (`gdr.py`), the RTOS-agnostic core (`core/`), and concrete adapter packages (`rtthread/`, `freertos/`):

- **Composition root (`gdr.py`)**: owns `_register_probes()`, `_resolve_auto()`, `_RTOS_CLI_PREFIX`, `_setup_rtos()`, `_root_help_tree()`, `_reset_command()`, and `_register_session_events()`. Only `gdr.py` imports adapter packages; `core/` never imports or mentions any RTOS name (`tests/unit/core/test_boundary.py`).
- **Adapter protocol (`core/adapter.py`)**: `RtosAdapter` defines the exact methods consumed by `core/commands.py` and `core/api.py`: `find_task`, `find_object`, `object_counts`, `object_table`, `object_detail`, `iter_tasks`, `task_table`, `system_summary`, `object_summary_table`, `heap_report`, `capabilities`, `detail_table`, `heap_map`, `reset`, `diagnostics_report`, and `backtrace`.
- **Shared core primitives** (reused directly per `.agents/skills/gdr-arch-audit/SKILL.md` Check 3 — never duplicated inside `zephyr/`):
  - `core/gdb_bridge.py`: `TARGET_ACCESS_ERRORS`, `eval_identifier`, `lookup_symbol`, `lookup_symbols`, `lookup_symbol_at`, `symbol_exists`, `lookup_type`, `type_size`, `array_bound`, `type_field_names`, `safe_int`, `value_address`, `safe_dereference`, `read_int`, `read_uint_at`, `read_cstring`, `read_bytes`, `array_item`, `make_pointer_array`, `linker_symbol_address`, `read_macro_int`, `read_macro_int_in_source`, `read_macro_text`, `read_macro_text_in_source`, `macro_definitions_from_elf`, `loadable_ranges`, `loaded_object_path`, `source_location_at`, `source_definition_at`, `gdb_command_guard`, `warn`, `info`.
  - `core/layout.py`: `SupportsStructs`, `StructField`, `StructLayout`, `ListHook`, `member_offset`, `container_of`, `value_at`, `read_field_at`, `read_field`, `resolve_list_head`, `iter_list`, `LayoutPrinter`, `register_printers`, `unregister_printers`.
  - `core/version.py`: `Version`, `VersionRange`, `TargetVerdict`, `parse_version`, `format_version`, `version_in_ranges`, `decode_packed_hex_version`, `decode_version`, `ProbeCandidate`, `register_probe`.
  - `core/object_ref.py`: `ObjectCandidate`, `ObjectResolution`, `resolve_object_ref`, `resolve_or_legacy`, `symbol_addresses_for`, `symbol_value_address`, `format_ambiguity_message`.
  - `core/formatting.py`: `SourceLoc`, `format_optional_int`, `format_optional_bytes`, `format_address`, `format_symbol_or_address`, `fill_watermark`, `waiter_cell`.
  - `core/help.py`: `HelpField`, `HelpTopic`, `CommandHelp`, `HelpTree`, `command_aliases`, `command_topics`, `find_topic`, `render_terminal`, `pretty_printer_topic`, `functions_topic`.
  - `core/heapmap.py`: `build_palette`, `grid_layout`, `render_png`, `summary_lines`, `output_mode`, `inline_sequence`.
  - `core/stack_frame_parser.py` and `core/backtrace/`: `SavedStackContext`, `StackContextSelection`, `DecodedProfileSlots`, `decode_profile_slots`, `armv8m_psplim_valid`, `SeedFrame`, `UnwindMetadata`, `UnwindResult`, `unwind_chain`, `cached_unwind_metadata`, `live_seed_detail`, `SchedulerHandlerContext`, `build_arm_scheduler_handler`, `unwind_scheduler_stage`, `unwind_task_or_scheduler_stage`, `arm_boot_state`, `live_boot_unwind`, `unwind_arm.py`, `unwind_riscv.py`, `unwind_segments.py`, `core/elf.py`, `core/insn_thumb.py`, `core/insn_riscv.py`.

## Package Layout and Symmetric Architecture

The `zephyr/` package mirrors `freertos/` and `rtthread/` module-for-module and keeps every peer architecture module and symbol qualified symmetrically (`arm_*` alongside `riscv_*`, never leaving one ISA unprefixed):

```text
zephyr/
  __init__.py
  layout.py                      ZephyrConfig, DWARF/symbol probes, StructLayout builders,
                                 version verification (check_target), and gdr probe evidence
  navigation.py                  _kernel.threads / ready_q / _timeout_q / userspace / symbol /
                                 waiter traversal, wait-queue walking, and three-tier object resolution
  objects.py                     Per-kind decoders: k_timer (+ _timeout_q delta expiry), k_sem,
                                 k_mutex, k_msgq, k_queue (FIFO/LIFO), k_event
  heap.py                        sys_heap / k_heap / z_malloc_heap chunk-header linear walk,
                                 free-bucket walk, runtime-stats cross-check, HeapMap builder
  adapter.py                     ZephyrAdapter (RtosAdapter), ZephyrThread & object models,
                                 summaries, capabilities, and task/object tables
  views.py                       ColumnSpec contracts, typed Cell rows, vertical detail builders,
                                 and merged_detail_table helpers
  diagnostics.py                 Bounded raw-memory consistency checks and `zph check`
  commands.py                    `zephyr` / `zph` command router, tab completion, watch set,
                                 and build_help_tree() for core/help.py + ci/scripts/gen_docs.py
  stackpc.py                     Proven saved-PC projection from verified saved-context profiles
  stack_frame_profile.py         ELF ISA/ABI + compiled Arm/RISC-V switch/ISR evidence checks
                                 (arm_* and riscv_* symmetric helpers; zero stream hashes)
  backtrace/
    __init__.py
    unwind.py                    Pure Zephyr saved-context profiles (callee_saved + arch_esf)
                                 and seed decoding (Arm M-profile & RISC-V)
    unwind_gdb.py                GDB-facing thread backtrace orchestration, live/boot/handler
                                 and scheduler-stage dispatch
    arm_scheduler_switch.py      Compiled Arm M-profile (z_arm_pendsv, arch_swap, z_arm_exc_exit)
                                 transition profiles and stage classification
    riscv_scheduler_switch.py    Compiled RISC-V (z_riscv_switch, _isr_wrapper) transition
                                 profiles and stage classification
    scheduler_seed.py            Owner-consistent SeedFrame builders for classified Arm & RISC-V stages
```

Domain symbol ownership (enforced in `tests/unit/core/test_boundary.py` via `_ZEPHYR_DOMAIN_FILES`):

- `layout.py`, `navigation.py`, `objects.py`, and `heap.py` are the sole modules permitted to name Zephyr kernel symbols or DWARF struct types (`lookup_symbol`, `lookup_type`, `symbol_exists`).
- `adapter.py`, `views.py`, `diagnostics.py`, `commands.py`, and `backtrace/` consume `ZephyrLayout` via `core.layout.read_field` / `core.layout.value_at` / `core.gdb_bridge.{type_size,array_bound,type_field_names}` and never invoke raw `read_path(...)` or `gdb.lookup_type(...)`.
- Every production module stays below the 1500-line ceiling enforced by `tests/unit/core/test_code_hygiene.py`.

## Version Verification and `gdr probe` (`zephyr/layout.py`)

Zephyr follows the identical evidence ladder documented in `docs/dev/decisions.md` and shared by `rtthread/layout.py` and `freertos/layout.py`:

1. **Presence markers (`PROBE_MARKERS`)**:
   - Required kernel symbols/types: `_kernel` (with DWARF type `struct z_kernel`), `struct k_thread`, plus secondary markers `z_main_thread`, `z_idle_threads`, `_timeout_q`, and `z_cstart`.
   - When no marker matches, `probe()` returns `None` and `check_target()` refuses initialization (`code="target_unverified"`) unless `--allow-unverified` is supplied (which records a persistent warning on `core.adapter.register(..., verification_note=...)` emitted in every API response).
2. **Supported version ranges (`SUPPORTED_VERSION_RANGES`)**:
   - `((3, 7, 0), (3, 7, 99))` (Zephyr `3.7.x` LTS) and `((4, 0, 0), (4, 2, 99))` (Zephyr `4.x` releases, expanded only as new releases gain verified QEMU fixtures).
   - Input must parse as exact `X.Y.Z` via `core.version.parse_version` and fall inside `SUPPORTED_VERSION_RANGES` via `core.version.version_in_ranges`.
3. **Target version extraction (zero inferior calls)**:
   - Anchor compilation units for `-g3` DWARF macro reading (`read_macro_int_in_source` / `read_macro_text_in_source`): `sys_kernel_version_get` (`kernel/version.c`), `z_cstart` (`kernel/init.c`), and `z_setup_new_thread` (`kernel/thread.c`).
   - Extraction precedence:
     1. Macro triplet `KERNEL_VERSION_MAJOR`, `KERNEL_VERSION_MINOR`, `KERNEL_PATCHLEVEL`.
     2. Packed 24-bit macro `KERNEL_VERSION_NUMBER` (or `ZEPHYR_VERSION_CODE`), encoded as `(major << 16) | (minor << 8) | patch` (for example `0x030700` for `3.7.0`), decoded via `core.version.decode_packed_hex_version` / `core.version.decode_version(..., ("packed-hex",), SUPPORTED_VERSION_RANGES)`.
     3. Optional symbol constant `gdr_zephyr_version_num` (mirroring `gdr_rtthread_version_num` and `gdr_freertos_version_num` for stripped-macro test lanes).
   - `APPVERSION` / `APP_VERSION_NUMBER` describes application version rather than kernel ABI version; `probe()` may report it as auxiliary evidence when present, and never uses it to override or fabricate the Zephyr kernel version.
   - `sys_kernel_version_get()` is never invoked (inferior calls are prohibited).
   - Mismatch between requested `X.Y.Z` and detected target version refuses initialization with `code="version_mismatch"`. When markers match without readable `-g3` version macros, `probe()` returns `ProbeCandidate(rtos="zephyr", confidence="undetected", ...)` (or `"range"` if `struct z_object` / `4.x`-only DWARF fields unambiguously narrow the era), and `check_target()` accepts the user-declared version with an unverified-version warning note.

## Config and DWARF Probing (`zephyr/layout.py`)

`ZephyrConfig` captures every debugger-visible Kconfig option from ELF/DWARF type fields, symbol presence, array bounds, and `-g3` macros without ever reading `.config` or `autoconf.h`:

| `ZephyrConfig` field | Kconfig option | DWARF / ELF probe mechanism | Fallback when absent |
| --- | --- | --- | --- |
| `thread_monitor` | `CONFIG_THREAD_MONITOR` | `"threads" in type_field_names("struct z_kernel")` and `"next_thread" in type_field_names("struct k_thread")` | Degraded thread enumeration + warning + build hint |
| `thread_name` | `CONFIG_THREAD_NAME` | `"name" in type_field_names("struct k_thread")` (char array bound via `array_bound`) | Thread name falls back to symbol at TCB address or hex address |
| `thread_stack_info` | `CONFIG_THREAD_STACK_INFO` | `"stack_info" in type_field_names("struct k_thread")` and `type_field_names("struct _thread_stack_info")` (`start`, `size`, `delta`) | `Stack`, `Used`, `HighWater` columns omitted; backtrace fails with `stack-bounds-unavailable` |
| `init_stacks` | `CONFIG_INIT_STACKS` | `read_macro_int_in_source("CONFIG_INIT_STACKS", "z_setup_new_thread")` or runtime detection of `0xAA` stack prefix bytes via `core.formatting.fill_watermark(..., fill_byte=0xAA)` | `HighWater` omitted when no stack shows `0xAA` watermark fill |
| `smp`, `cpu_count` | `CONFIG_SMP`, `CONFIG_MP_MAX_NUM_CPUS` | Length of `cpus` array member in `struct z_kernel` (`> 1` sets `smp=True`, `cpu_count=N`); `"cpu" in type_field_names("struct _thread_base")` | Single-core (`smp=False`, `cpu_count=1`), SMP columns omitted |
| `cpu_mask` | `CONFIG_SCHED_CPU_MASK` | `"cpu_mask" in type_field_names("struct _thread_base")` | `Affinity` column omitted |
| `userspace`, `object_struct_name` | `CONFIG_USERSPACE` | `symbol_exists("_k_object_find")` and presence of `struct k_object` or `struct z_object` (`_k_object_wordlist` / `k_object` array) | `userspace` discovery channel disabled |
| `sched_kind` | `CONFIG_SCHED_DUMB` / `SCALABLE` / `MULTIQ` | Field inspection of `struct _ready_q` (`runq` type: `sys_dlist_t` -> `"dumb"`, `struct _priq_rb` -> `"scalable"`, `struct _priq_mq` -> `"multiq"`) | `"unknown"` (skips ready-queue walk with diagnostic note) |
| `waitq_kind` | `CONFIG_WAITQ_DUMB` / `SCALABLE` | Field inspection of `struct _wait_q` (`waitq` type: `sys_dlist_t` -> `"dumb"`, `struct rbtree` -> `"scalable"`) | `"unknown"` (waiters render `N/A`) |
| `runtime_stats` | `CONFIG_THREAD_RUNTIME_STATS` | `"usage" in type_field_names("struct _thread_base")` | `Runtime` column omitted |
| `timeout_64bit` | `CONFIG_TIMEOUT_64BIT` | `type_size` of `dticks` member in `struct _timeout` (`8` -> 64-bit, `4` -> 32-bit) | Defaults to `4` bytes (32-bit) |
| `has_system_heap`, `system_heap_symbol` | `CONFIG_HEAP_MEM_POOL_SIZE` / `CONFIG_COMMON_LIBC_MALLOC` | `symbol_exists("_system_heap")` / `symbol_exists("z_malloc_heap")` + `lookup_type("struct z_heap")` | `heap_report()` reports no system heap |
| `sys_heap_runtime_stats` | `CONFIG_SYS_HEAP_RUNTIME_STATS` | `"allocated_bytes" in type_field_names("struct z_heap")` | Cross-check skips counter comparison (`skipped: runtime stats disabled`) |
| `use_switch` | `CONFIG_USE_SWITCH` | `"switch_handle" in type_field_names("struct k_thread")` | Uses `k_thread.callee_saved` directly |
| `fpu_sharing` | `CONFIG_FPU_SHARING` | `"preempt_float" in type_field_names("struct _thread_arch")` or `"saved_fp_context" in type_field_names("struct _thread_arch")` | Integer-only saved context profile |
| `arm_mpu` | `CONFIG_ARM_MPU` | `"mode" in type_field_names("struct _thread_arch")` / `"priv_stack_start" in type_field_names("struct _thread_arch")` | Standard privileged Thread-mode profile |

`build_layout(config: ZephyrConfig, version: Version) -> ZephyrLayout` returns a layout object satisfying `core.layout.SupportsStructs` (`structs: dict[str, StructLayout]`), registering pretty-printer summaries for `struct k_thread`, `struct k_sem`, `struct k_mutex`, `struct k_msgq`, `struct k_queue`, `struct k_event`, `struct k_timer`, and `struct k_heap`. `gdr.py::_format_zephyr_config(cfg)` prints one concise startup banner mirroring `_format_rtthread_config` and `_format_freertos_config`.

## Multi-Channel Object Discovery, Thread State, and Heap (`navigation.py`, `objects.py`, `heap.py`)

### Thread Discovery and State Decoding

- **Primary path (`CONFIG_THREAD_MONITOR=y`)**: walks `_kernel.threads` through `k_thread.next_thread`, bounded by `GDR_MAX_TRAVERSAL_COUNT` with cycle and `NULL`-pointer guards.
- **Degraded path (`CONFIG_THREAD_MONITOR=n`)**: deduplicates TCB addresses across `_kernel.cpus[i].current`, `_kernel.ready_q` (traversing `sys_dlist_t` for `dumb`, bounded iterative in-order `rbtree` traversal for `scalable`, or active priority bitmask lists for `multiq`), `_timeout_q` (entries whose `fn` resolves to `z_thread_timeout` via `container_of` to `k_thread.base.timeout`), and global `struct k_thread` variables (`info variables`, including `z_main_thread` and `z_idle_threads`). Emits an explicit message in `ObjectTable.messages` and a recommendation in `Capabilities.build_hints` (`Enable CONFIG_THREAD_MONITOR=y for complete thread enumeration`).
- **State decoding (`k_thread.base.thread_state`)**:
  - First checks `_kernel.cpus[i].current == thread_addr` -> `"Running"` (marks `Name` with `*` and populates `CPU` under `CONFIG_SMP=y`).
  - Otherwise decodes Zephyr's bitmask (`_THREAD_DUMMY=0x01`, `_THREAD_PENDING=0x02`, `_THREAD_PRESTART=0x04`, `_THREAD_DEAD=0x08`, `_THREAD_SUSPENDED=0x10`, `_THREAD_ABORTING=0x20`, `_THREAD_SUSPENDING=0x40`, `_THREAD_QUEUED=0x80`) into canonical display labels (`Ready`, `Pending`, `Prestart`, `Suspended`, `Dead`, `Dummy`, or combined flags when multiple bits are set).
- **Stack metrics (`CONFIG_THREAD_STACK_INFO=y`)**:
  - Downward-growing stack span is `[stack_info.start, stack_info.start + stack_info.size - stack_info.delta)` (accounting for Zephyr's `stack_info.delta` reserved guard/TLS tail bytes).
  - `Used = stack_high - current_sp` (using live SP for the halted core's running thread, or saved `psp`/`sp` for non-running threads).
  - `HighWater = max(Used, usable_span - leading_0xAA_bytes)` via `core.formatting.fill_watermark(..., fill_byte=0xAA)`, matching FreeRTOS's `HighWater >= Used` invariant.

### Five-Channel Kernel Object Discovery

Zephyr has no universal registry across all kernel objects unless `CONFIG_USERSPACE=y`. `zephyr/navigation.py` therefore mirrors `freertos/navigation.py`'s priority-ordered channel merge with explicit `Src` evidence and address deduplication:

| Priority | Channel (`Src`) | Source & Scope | Limits & Guards |
| --- | --- | --- | --- |
| 1 | `userspace` | `_k_object_wordlist` / `k_object` array when `CONFIG_USERSPACE=y` | Covers every kernel-tracked userspace object with exact `enum k_objects` type tag (`K_OBJ_SEM`, `K_OBJ_MUTEX`, `K_OBJ_MSGQ`, `K_OBJ_QUEUE`, `K_OBJ_EVENT`, `K_OBJ_TIMER`, `K_OBJ_THREAD`). Absent when `CONFIG_USERSPACE=n`. |
| 2 | `active` | `_timeout_q` (`struct _timeout` delta queue) | Active `struct k_timer` objects proven by `timeout.fn == address(z_timer_expiration_handler)` + `container_of(..., "struct k_timer", ("timeout",))`. Stopped/expired timers are unlinked. |
| 3 | `symbol` | Session-cached `info variables` scan (cleared on `ZephyrAdapter.reset()` / `new_objfile`) + Zephyr iterable section bounds (`_k_sem_list_start..end`, `_k_mutex_list_start..end`, `_k_msgq_list_start..end`, `_k_timer_list_start..end`, `_k_heap_list_start..end` when linker-exported) | Static objects (`K_SEM_DEFINE`, `K_MUTEX_DEFINE`, `K_MSGQ_DEFINE`, `K_TIMER_DEFINE`, `K_HEAP_DEFINE`) and global pointer handles. Local stack-only or unnamed dynamic objects without global handles remain unreachable unless discovered by channels 1, 2, or 4. |
| 4 | `waiter` | Blocked threads' `base.pended_on` (`_wait_q_t *`) -> `container_of` | Recovers dynamically allocated objects with active waiters; gated by mapped-range checks (`core.gdb_bridge.loadable_ranges`) and structural back-link proof (the object's wait queue contains the blocked thread). |
| 5 | `user` | Explicit singular argument (`zph sem <ref>`, `$gdr_object`) via `core/object_ref.py::resolve_object_ref` | Resolves name -> C symbol (static struct or pointer handle) -> explicit `0x`-hex/decimal address; reports conflicting addresses on ambiguity rather than picking arbitrarily. |

### Object Decoders (`zephyr/objects.py`)

- **`k_timer` (`_timeout_q` delta-tick calculation)**: Zephyr stores relative `dticks` in each `_timeout_q` node rather than absolute expiry ticks. `zephyr/objects.py` walks `_timeout_q` once per snapshot (bounded by `GDR_MAX_TRAVERSAL_COUNT`), accumulating `cumulative_ticks += node.dticks` for every node so active timers report exact `ExpiresIn` ticks (or `overdue` when `dticks <= 0`), alongside `Period`, `ExpiryFn`, `StopFn`, `Status`, and `Src`.
- **`k_sem`**: `count`, `limit`, `Waiters` (`count@names` via `core.formatting.waiter_cell` walking `wait_q`), and check `count <= limit`.
- **`k_mutex`**: `owner` (resolved thread name/address), `lock_count`, `owner_orig_prio`, `Waiters`, and consistency check `(owner == NULL) == (lock_count == 0)`.
- **`k_msgq`**: `msg_size`, `max_msgs`, `used_msgs`, `buffer_start`/`buffer_end`, `read_ptr`/`write_ptr`, `Waiters`, and pointer-window checks (`buffer_start <= read_ptr, write_ptr < buffer_end`, `used_msgs <= max_msgs`).
- **`k_queue` (`k_fifo` / `k_lifo` wrappers)**: `data_q` (`sys_sflist_t`) bounded item count, `Waiters`, and wait/data mutual-exclusion check (`data_q` non-empty and `Waiters` non-empty simultaneously flags transient or corrupt state).
- **`k_event`**: `events` (hex 32-bit bitmask), `Waiters` (with per-waiter `events`/`event_options` from `k_thread.events` / `event_options` when present).

### `sys_heap` Inspection and Bitmap (`zephyr/heap.py`)

Zephyr's `k_heap`, `_system_heap`, and `z_malloc_heap` all delegate to `struct sys_heap` -> `struct z_heap` (`lib/heap/heap.h`):

1. **Header geometry (no hardcoded struct offsets for `z_heap`, exact chunk-unit math)**:
   - `CHUNK_UNIT = 8` bytes; `end_chunk = read_field(z_heap, "end_chunk")`.
   - Big-heap discriminator: `big = end_chunk > 0x7FFF` (small heaps use `uint16_t` `left_size` / `size_and_used` fields in chunk headers; big heaps use `uint32_t`).
   - Chunk 0 starts at `heap_base = value_address(z_heap)` and spans `struct z_heap` plus `buckets[]`. Chunk `end_chunk` is the terminal sentinel (`size == 0`, `used == 1`).
2. **Dual walk and cross-check verdicts**:
   - **Linear chunk walk**: steps `c -> c + size(c)` from chunk `0` to `end_chunk` (bounded by `GDR_MAX_TRAVERSAL_COUNT`), verifying `size > 0`, `c + size <= end_chunk`, `left_size(next) == size(c)`, terminal sentinel integrity, and no two adjacent free (`used == 0`) chunks (uncoalesced corruption).
   - **Free-bucket walk**: iterates `buckets[0..num_buckets-1]` (`bucket_idx = bit_length(chunk_sz) - 1`), checking circular doubly-linked `next_free_chunk` / `prev_free_chunk` symmetry, `used == 0` on every bucket entry, and bucket-size class membership.
   - **Triple accounting check**: compares linear-walk free/used bytes against free-bucket totals and, when `CONFIG_SYS_HEAP_RUNTIME_STATS=y`, against `z_heap.allocated_bytes` and `z_heap.free_bytes` (`skipped: CONFIG_SYS_HEAP_RUNTIME_STATS disabled` when absent).
3. **`HeapMap` integration**: populates `core.adapter.HeapMap(algorithm="sys_heap", base=heap_base, end=heap_base + end_chunk * 8, blocks=..., owners=False)` so `zph heap dump` and `gdr api heap-dump` reuse `core/heapmap.py` and the VSCode panel heap card without changes to `core/`.

## Saved PC and Backtrace Design (`stackpc.py`, `stack_frame_profile.py`, `backtrace/`)

### Reusing `core/stack_frame_parser.py` and `core/backtrace/`

Zephyr's saved-context ABI differs from RT-Thread and FreeRTOS in one key structural way:

- **Arm Cortex-M (`arch/arm/core/cortex_m/swap_helper.S`)**:
  - `k_thread.callee_saved` (`struct _callee_saved`) stores `v1..v8` (`r4..r11`) and `psp` directly inside the `k_thread` TCB (not pushed on the task stack).
  - `callee_saved.psp` points to the hardware-stacked exception frame (`struct arch_esf`: `r0, r1, r2, r3, r12, lr, pc, xpsr`, `0x20` bytes basic or `0x68` bytes extended FPU when `arch.mode_exc_return` bit 4 is `0`).
  - `zephyr/backtrace/unwind.py` reads `v1..v8` and `psp` through `core.layout.read_field` (via DWARF member paths in `zephyr/layout.py`, zero hardcoded TCB offsets), validates `psp` inside the thread's `StackSegment([stack_low, stack_high))`, and decodes the hardware `arch_esf` at `psp` using `core/stack_frame_parser.py::decode_profile_slots` (checking `xPSR.T == 1`, `IPSR == 0`, `STKALIGN` bit 9 `+4` adjustment, and `PSPLIM` via `armv8m_psplim_valid` on Armv8-M Mainline).
  - **Unstarted thread proof**: `arch_new_thread` initializes `arch_esf.pc = z_thread_entry`, `r0 = entry`, and sets `_THREAD_PRESTART` in `base.thread_state` (or retains untouched `0xAA` stack fill below `psp` when `CONFIG_INIT_STACKS=y`). A thread whose decoded `code_pc == address(z_thread_entry)` AND (`_THREAD_PRESTART` is set OR (`CONFIG_THREAD_MONITOR=y` and `r0 == k_thread.entry.pEntry` with `lr == 0` / sentinel)) resolves cleanly as `source="unstarted"`, `complete=True`, `stop_reason="task-entry"`.
  - **Root termination**: Started threads unwind up to `z_thread_entry` (passed as `SeedFrame.root_pc = address(z_thread_entry)`), producing `complete=True`, `stop_reason="task-entry"` without fabricating frames above `z_thread_entry`.
  - **IRQ / Fault cross-stack unwinding**: Reuses `core/backtrace/unwind_arm.py` verbatim, supplying `z_interrupt_stacks` bounds (`[addr, addr + size)` from `lookup_symbol("z_interrupt_stacks")` and `type_size`), `CPUID`/`ICTR`/`VTOR`/`SCB` readers, and Zephyr running-thread ownership (`_kernel.cpus[cpu].current`).
  - **Compiled scheduler-switch verification (`zephyr/backtrace/arm_scheduler_switch.py`)**: Inspects compiled `z_arm_pendsv` and `arch_swap` / `z_arm_exc_exit` instructions via `core/insn_thumb.py` (never raw opcode literals or binary hashes) to verify register-save/restore offsets into `k_thread.callee_saved`, distinguish pre-writeback (`old_thread` still owns live PSP) vs post-writeback (`new_thread` owns PSP) stages, and construct owner-consistent seeds in `zephyr/backtrace/scheduler_seed.py` passed to `core.backtrace.unwind_gdb.unwind_scheduler_stage`.
- **RISC-V RV32 / RV64 (`arch/riscv/core/switch.S`, `arch/riscv/core/isr.S`)**:
  - Under Zephyr `3.7.x` and `4.x` (`CONFIG_USE_SWITCH=y`), `k_thread.switch_handle` addresses the saved context (`struct _callee_saved` / `struct arch_esf`). `z_riscv_switch` saves callee-saved registers (`sp`, `s0..s11`, `ra` / `mepc` depending on cooperative vs trap-preempted entry) while `_isr_wrapper` saves caller-saved registers + `mepc` + `mstatus` onto the thread stack and switches `sp` to `z_interrupt_stacks[cpu_id]`.
  - `zephyr/stack_frame_profile.py` inspects compiled `z_riscv_switch` and `_isr_wrapper` instructions through `core/insn_riscv.py` and `core/backtrace/unwind_riscv.py` (`riscv_decode_until_return`, `riscv_frame_accesses`, `riscv_slot_map`, `riscv_partition_by_sp_loads`) to derive verified `SavedStackContext` profiles for `riscv32` (`ilp32`) and `riscv64` (`lp64`).
  - `zephyr/backtrace/riscv_scheduler_switch.py` classifies stops inside `z_riscv_switch` and `_isr_wrapper` (prologue before ISR-stack switch, dispatch on `z_interrupt_stacks`, epilogue after restore) and hands owner-consistent seeds to `zephyr/backtrace/scheduler_seed.py`.
  - **Saved PC (`zephyr/stackpc.py`)**: Projects only the verified PC/status slot from the selected `StackContextSelection`, admitting a PC only when it equals `z_thread_entry` (unstarted) or resolves to a symbolised code address with valid Arm `xPSR.T` bit (Arm M-profile) or executable ELF range (RISC-V); unproven values render `N/A`.

## Reconciliation of Both Orthogonal Coverage Matrices

### Reconciling Matrix 1 (`RTOS × Kernel Version / Config Toggle`) Against Modules

| Config / Version Cell | Layout (`zephyr/layout.py`) | Navigation / Objects / Heap (`navigation.py`, `objects.py`, `heap.py`) | Views / Diagnostics (`views.py`, `diagnostics.py`) | Sibling Parity (`rtthread/`, `freertos/`) |
| --- | --- | --- | --- | --- |
| `3.7.x` LTS vs `4.x` version delta | `SUPPORTED_VERSION_RANGES` + `check_target` (`KERNEL_VERSION_*` triplet then 24-bit `KERNEL_VERSION_NUMBER`); probes both `struct k_object` and `struct z_object` | Identical traversal driven by DWARF field paths (`read_field`), no hardcoded struct offsets | Version recorded in session metadata and the JSON response's `rtos_version` field | Mirrors `rtthread/layout.py` (`3.1.x` vs `4.x` enum shift) and `freertos/layout.py` (`10.3.x–11.3.x` feature deltas) |
| `CONFIG_THREAD_MONITOR=y/n` | `cfg.thread_monitor` | `=y`: `_kernel.threads` walk; `=n`: degraded `cpus[].current` + `ready_q` + `_timeout_q` + `info variables` union | `=n` emits `ObjectTable.messages` warning + `Capabilities.build_hints` | FreeRTOS always walks scheduler lists; RT-Thread always walks `rt_object_container` |
| `CONFIG_THREAD_NAME=y/n` | `cfg.thread_name` | `=y`: `read_cstring(k_thread.name)`; `=n`: `lookup_symbol_at(addr)` or hex address | `Name` column populated in both modes; `resolve_object_ref` resolves symbol/address when unnamed | Matches FreeRTOS unnamed queue/timer fallback |
| `CONFIG_THREAD_STACK_INFO=y/n` + `CONFIG_INIT_STACKS=y/n` | `cfg.thread_stack_info`, `cfg.init_stacks` | Computes `[start, start + size - delta)` and `fill_watermark(..., 0xAA)` | Omits `Stack`/`Used`/`HighWater` when disabled; `stack-bounds-unavailable` in backtrace | Mirrors FreeRTOS `configRECORD_STACK_HIGH_ADDRESS` (`0xA5`) and RT-Thread (`0x23`) |
| `CONFIG_SCHED_DUMB` / `SCALABLE` / `MULTIQ` & `CONFIG_WAITQ_DUMB` / `SCALABLE` | `cfg.sched_kind`, `cfg.waitq_kind` | Dispatches ready-queue and wait-queue walkers across `sys_dlist_t`, bounded `rbtree`, and priority bitmask arrays | Waiter lists render identical `count@names` via `core.formatting.waiter_cell`; `zph check` validates list/tree cycles | FreeRTOS/RT-Thread have fixed list structures; Zephyr probes and dispatches cleanly |
| `CONFIG_USERSPACE=y/n` | `cfg.userspace`, `cfg.object_struct_name` | Adds `userspace` channel at priority 1 in `navigation.py` | Reflected in `Src` column and `zph objects` overview table | Mirrors FreeRTOS `mpu-pool` priority-1 channel |
| `CONFIG_SYS_HEAP_RUNTIME_STATS=y/n` + small/big `sys_heap` | `cfg.has_system_heap`, `cfg.sys_heap_runtime_stats` | `heap.py` selects 16-bit vs 32-bit chunk headers from `end_chunk > 0x7FFF`, runs linear + bucket walks | Cross-check reports `ok`/`fail:` when stats enabled, `skipped:` when disabled | Mirrors FreeRTOS `heap_1..5` + protector and RT-Thread `small_mem`/`slab`/`memheap` |
| `CONFIG_SMP=y/n` + `CONFIG_SCHED_CPU_MASK` | `cfg.smp`, `cfg.cpu_count`, `cfg.cpu_mask` | Reads `_kernel.cpus[0..N-1].current` without switching GDB inferiors; backtrace on other cores returns `smp-no-context` | Adds `CPU` and `Affinity` columns conditionally in `views.py` | Matches FreeRTOS `pxCurrentTCBs[]` and RT-Thread `_cpus[]` SMP policy in `docs/dev/boundary.md` |
| `CONFIG_TIMEOUT_64BIT=y/n` + `CONFIG_THREAD_RUNTIME_STATS=y/n` | `cfg.timeout_64bit`, `cfg.runtime_stats` | Reads 32-bit or 64-bit `dticks` in `_timeout_q`; reads `base.usage` cycle counters | `ExpiresIn` and optional `Runtime` columns | Mirrors FreeRTOS `tick16`/32/64 and `configGENERATE_RUN_TIME_STATS` |

### Reconciling Matrix 2 (`ISA × Execution Context × RTOS`) Against Modules and Concrete Evidence

| ISA | Target / Fixture | Saved & Live | Pre-scheduler & Unstarted | Async IRQ / Trap | Sync Fault | Scheduler Switch | Concrete Module & Limit Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Armv6-M | `qemu_cortex_m0` | Supported | Supported (`z_main_stack` boot + `z_thread_entry` unstarted) | Supported (`z_interrupt_stacks`, fixed VTOR=0, `CPUID` Cortex-M0) | **Excluded (ISA architectural limit)**: Armv6-M lacks `CFSR`/`HFSR`/`MMFAR`/`BFAR`/`ICTR`/`VTOR`/`CCR` -> `fault-frame-imprecise` | Supported (`z_arm_pendsv`, `arch_swap`) | `zephyr/backtrace/{unwind,arm_scheduler_switch,scheduler_seed}.py` + `core/backtrace/unwind_arm.py` |
| Armv7-M | `qemu_cortex_m3` | Supported | Supported | Supported (`ICTR <= 47`, `CCR.STKALIGN`, `z_interrupt_stacks`) | Supported (precise `CFSR`/`HFSR` via `z_arm_fault`); `IACCVIOL` **Excluded (Board/Fixture limit)** (no QEMU trigger); FPU **Excluded (Board/Fixture limit)** (`qemu_cortex_m3` has no FPU) | Supported (`z_arm_pendsv`, `arch_swap`, `z_arm_exc_exit`) | `zephyr/backtrace/{unwind,arm_scheduler_switch,scheduler_seed}.py` + `core/backtrace/unwind_arm.py` |
| Armv7E-M (Int / FPU) | Deferred (`mps2/an386`) | **Deferred** | **Deferred** | **Deferred** | **Deferred** | **Deferred** | Requires dedicated Zephyr `mps2/an386` fixture validating `CONFIG_FPU_SHARING` (`arch.preempt_float` + `mode_exc_return` `0xFFFFFFE1/E9/ED`) before opening `validation="live"` |
| Armv8-M Mainline (Int / FPU) | Deferred (`mps2/an505`, `mps2/an521`) | **Deferred** | **Deferred** | **Deferred** | **Deferred** (`DACCVIOL` **Excluded (Board/Fixture limit)** on AN505; dual-world TZ **Excluded (ISA architectural limit)** without Non-Secure register banking) | **Deferred** | Requires Zephyr `mps2/an505` / `mps2/an521` fixture validating `PSPLIM` (`armv8m_psplim_valid`) and single-Secure NTZ save/restore |
| Armv8-M Baseline | None | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | **Excluded (ISA architectural limit)** | Lacks Armv8-M Mainline fault status registers and Thumb-2 save paths; refused with `unverified-port` across RT-Thread, FreeRTOS, and Zephyr |
| Armv7-A | Deferred | **Deferred** | **Deferred** | **Deferred** | **Deferred** | **Deferred** | RT-Thread supports `cortex-a9` saved/live only; Zephyr Armv7-A deferred until a dedicated QEMU Cortex-A9 Zephyr fixture exists |
| RV32 (`ilp32`) | `qemu_riscv32` | Supported | Supported (`z_thread_entry_wrapper`) | Supported (`_isr_wrapper`, direct `mtvec`, `z_interrupt_stacks`) | **Deferred** (non-`ecall` sync faults fail closed with `exception-frame-type-unproven`; RV FPU **Deferred**) | Supported (`z_riscv_switch`, `_isr_wrapper`) | `zephyr/backtrace/{unwind,riscv_scheduler_switch,scheduler_seed}.py` + `core/backtrace/unwind_riscv.py` + `core/insn_riscv.py` |
| RV64 (`lp64`) | `qemu_riscv64` | Supported | Supported (`z_thread_entry_wrapper`) | Supported (`_isr_wrapper`, direct `mtvec`, `z_interrupt_stacks`) | **Deferred** (non-`ecall` sync faults fail closed; RV FPU **Deferred**) | Supported (`z_riscv_switch`, `_isr_wrapper`) | `zephyr/backtrace/{unwind,riscv_scheduler_switch,scheduler_seed}.py` + `core/backtrace/unwind_riscv.py` + `core/insn_riscv.py` |

Every unverified or deferred port returns an explicit structured refusal (`unverified-port`, `port-configuration-unavailable`, `smp-no-context`, `stack-bounds-unavailable`, `fault-frame-imprecise`, `exception-frame-type-unproven`, or `scheduler-stage-ambiguous:*`) rather than guessing register slots.

## Falsifiable QEMU Fixture and CI Plan (`ci/fixture/zephyr/`)

Following GDR's falsifiable-fixture-first policy (`AGENTS.md`, `docs/dev/testing.md`, `ci/README.md`), every config toggle and ISA profile in Matrix 1 and Matrix 2 must have a reproducible QEMU firmware lane before production support is marked verified:

1. **Deterministic QEMU targets**:
   - `qemu_cortex_m3` (Armv7-M, `qemu-system-arm -M lm3s6965evb -kernel zephyr.elf` — or Zephyr's `mps2/an385` board for parity with RT-Thread/FreeRTOS `mps2-an385` and `ICTR`/fault testing; note `qemu_cortex_m3` uses LM3S6965 while `mps2/an385` gives identical MPS2 memory map and NVIC behavior — Stage 1 benchmarks both and locks the board with cleanest QEMU GDB stub and fault/IRQ injection).
   - `qemu_cortex_m0` (Armv6-M, `qemu-system-arm -M microbit` — matching Zephyr's upstream `qemu_cortex_m0` / `bbc_microbit` target for Armv6-M Thumb-1 and fixed VTOR=0).
   - `qemu_riscv32` (RV32 `ilp32`, `qemu-system-riscv32 -M virt -bios none -kernel zephyr.elf` or `-bios zephyr.bin` matching `tests/support/qemu_harness.py`).
   - `qemu_riscv64` (RV64 `lp64`, `qemu-system-riscv64 -M virt -bios none -kernel zephyr.elf` + SMP variant `smp` with `-smp 2` for `CONFIG_SMP=y` verification).
2. **Fixture config variants (`ci/fixture/zephyr/prj_*.conf`)**:
   - `full`: `CONFIG_THREAD_MONITOR=y`, `CONFIG_THREAD_NAME=y`, `CONFIG_THREAD_STACK_INFO=y`, `CONFIG_INIT_STACKS=y`, `CONFIG_THREAD_RUNTIME_STATS=y`, `CONFIG_SCHED_DUMB=y`, `CONFIG_HEAP_MEM_POOL_SIZE=16384`, `CONFIG_SYS_HEAP_RUNTIME_STATS=y`, `-g3 -gdwarf-4 -funwind-tables -fno-lto`, deterministic worker threads (`worker_ready`, `worker_sem`, `worker_mutex`, `worker_msgq`, `worker_event`, `worker_sleep`, `worker_unstarted`), canonical IPC objects (`gdr_sem`, `gdr_mutex`, `gdr_msgq`, `gdr_queue`, `gdr_event`, `gdr_timer`, `gdr_heap`), and gated IRQ/fault hooks (`gdr_irq_gate`, `gdr_fault_gate`).
   - `minimal`: `CONFIG_THREAD_MONITOR=n`, `CONFIG_THREAD_NAME=n`, `CONFIG_THREAD_STACK_INFO=n`, `CONFIG_INIT_STACKS=n`, `CONFIG_SYS_HEAP_RUNTIME_STATS=n` — falsifies graceful degradation paths and `stack-bounds-unavailable` refusals.
   - `sched-scalable`: `CONFIG_SCHED_SCALABLE=y`, `CONFIG_WAITQ_SCALABLE=y` — falsifies `rbtree` ready-queue and wait-queue walkers.
   - `sched-multiq`: `CONFIG_SCHED_MULTIQ=y` — falsifies priority-bitmask ready-queue traversal.
   - `userspace`: `CONFIG_USERSPACE=y` (on MPU/PMP-capable lane such as `qemu_riscv32` / `qemu_cortex_m3`) — falsifies `userspace` gperf table channel and `struct k_object`/`z_object` discovery.
   - `smp`: `CONFIG_SMP=y`, `CONFIG_MP_MAX_NUM_CPUS=2`, `CONFIG_SCHED_CPU_MASK=y` (on `qemu_riscv64` / `qemu_riscv32`) — falsifies multi-CPU `_kernel.cpus[]` running detection, `Affinity`, and `smp-no-context` on non-selected cores.
   - `timeout32`: `CONFIG_TIMEOUT_64BIT=n` — falsifies 32-bit `dticks` decoding alongside default 64-bit timeouts.
3. **Reproducible build strategy and `ci/.cache/` integration**:
   - Avoids pulling the multi-gigabyte full Zephyr West workspace with every vendor HAL! Uses a pinned minimal West manifest (`ci/fixture/zephyr/west.yml`) fetching only the pinned `zephyr` tag (`v3.7.0` LTS and `v4.x.y`) plus `cmsis` (for Cortex-M headers) into `ci/.cache/sources/zephyr/<tag>/`.
   - Compiles via `ZEPHYR_TOOLCHAIN_VARIANT=cross-compile` pointing at GDR's already-pinned xPack `arm-none-eabi-gcc` and `riscv-none-elf-gcc` toolchains in `ci/containers/Dockerfile` (zero duplicate Zephyr SDK gigabyte downloads!), adding only `cmake`, `ninja-build`, `dtc`, and pinned `west`/`pyelftools`/`kconfiglib` in a dedicated `zephyr` container profile (`ci/containers/Dockerfile.zephyr`) or `ci/containers/Dockerfile` once validated.
   - Publishes fingerprinted artifacts (`zephyr.elf`, `zephyr.bin`, `manifest.json`) into `ci/.cache/fixtures/zephyr/<target>/<version>/<variant>/` through `ci/testing/matrix.py` (`Lane`, `GROUPS["zephyr-*"]`, `GROUPS["zephyr"]`) and `ci/testing/runner.py`.
   - Adds independent `tests/support/zephyr_qemu_profiles.py` and `tests/support/zephyr_fixture_profiles.py` (never importing `zephyr/layout.py`, matching `tests/support/freertos_fixture_profiles.py` and `tests/support/rtthread_fixture_profiles.py`).

## Rejected Alternatives

1. **Parsing Zephyr build-directory `.config` or `autoconf.h` files instead of DWARF/symbol probing**:
   - *Rejected*: Violates GDR's standalone ELF debugging model (`docs/dev/decisions.md`). Users frequently attach GDB to an ELF transferred from a build server or CI artifact without a local build tree. Reading `.config` also introduces host-filesystem path coupling and silent drift when the `.config` on disk does not match the loaded ELF. DWARF field presence (`type_field_names`), symbol existence (`symbol_exists`), array bounds (`array_bound`), and `-g3` macro tables (`read_macro_int_in_source`) derive every required toggle directly from the ELF itself.
2. **Requiring `CONFIG_THREAD_MONITOR=y` unconditionally and refusing initialization when disabled**:
   - *Rejected*: Production Zephyr images often disable `CONFIG_THREAD_MONITOR` to save RAM/code size. Refusing `gdr init` would block inspection of running threads, ready queues, timers, IPC objects, and `sys_heap`. Instead, `zephyr/navigation.py` uses `_kernel.threads` as the primary complete channel when present, and degrades to a union of `_kernel.cpus[].current`, `_kernel.ready_q`, `_timeout_q`, and `info variables` when absent, surfacing an explicit warning and build hint so the user never mistakes a partial list for complete coverage.
3. **Calling Zephyr target helper functions (`k_thread_name_get`, `k_thread_stack_space_get`, `sys_kernel_version_get`, `sys_heap_runtime_stats_get`) via `gdb.parse_and_eval`**:
   - *Rejected*: Violates GDR's hard non-intrusive halted-target invariant (`docs/dev/decisions.md`). Any inferior function call resumes the CPU, allows SysTick/CLINT/peripheral ISRs to run, mutates kernel tick counters and scheduler state, and crashes when halted inside an ISR or fault handler. Every value is read passively from halted memory and DWARF metadata.
4. **Adding Zephyr-specific branches (`if rtos == "zephyr":`) or `k_thread` / `sys_heap` helpers inside `core/`**:
   - *Rejected*: Breaks `core/` isolation enforced by `tests/unit/core/test_boundary.py`. All Zephyr-specific struct traversal, `callee_saved` + `arch_esf` split decoding, `_timeout_q` delta accumulation, and `sys_heap` chunk math live exclusively under `zephyr/`, reusing `core/` generic primitives (`RtosAdapter`, `StructLayout`, `resolve_object_ref`, `fill_watermark`, `HeapMap`, `SavedStackContext`, `unwind_chain`, `unwind_arm.py`, `unwind_riscv.py`).
5. **Hardcoding `k_thread.callee_saved` byte offsets or SHA-256 instruction-stream hashes for `z_arm_pendsv` / `z_riscv_switch`**:
   - *Rejected*: Zephyr's `struct k_thread` layout varies sharply across Kconfig toggles (`CONFIG_THREAD_MONITOR`, `CONFIG_THREAD_NAME`, `CONFIG_USERSPACE`, `CONFIG_SMP`, `CONFIG_THREAD_STACK_INFO`, `CONFIG_FPU_SHARING`), and compiler versions vary instruction scheduling. Reading TCB fields via DWARF (`core.layout.read_field`) and verifying switch/ISR routines via decoded instructions (`core/insn_thumb.py`, `core/insn_riscv.py`) keeps the adapter resilient across builds while still failing closed on unverified ports (`tests/unit/core/test_boundary.py::test_production_never_hardcodes_compiled_stream_fingerprints`).
6. **Requiring the multi-gigabyte Zephyr SDK inside `ci/containers/Dockerfile`**:
   - *Rejected*: GDR's CI container already bundles pinned xPack `arm-none-eabi-gcc` and `riscv-none-elf-gcc` toolchains. Zephyr's `ZEPHYR_TOOLCHAIN_VARIANT=cross-compile` builds cleanly with standard GNU cross-compilers, keeping image sizes and build times bounded and matching the compiler versions already validated against GDR's unwinders.
