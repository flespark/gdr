# Tasks

## 1. Stage 1: Falsifiable QEMU Fixtures, Build Runner, and Test Profiles

- [ ] 1.1 Create `ci/fixture/zephyr/` with a minimal pinned West manifest (`west.yml` targeting Zephyr `3.7.x` LTS and `4.x` plus `cmsis` only), deterministic application source (`app/src/main.c` spawning `worker_ready`, `worker_sem`, `worker_mutex`, `worker_msgq`, `worker_event`, `worker_sleep`, `worker_unstarted`, canonical IPC/timer/heap objects, and gated `gdr_irq_gate`/`gdr_fault_gate` triggers), and Kconfig overlays (`prj_full.conf`, `prj_minimal.conf`, `prj_sched_scalable.conf`, `prj_sched_multiq.conf`, `prj_userspace.conf`, `prj_smp.conf`, `prj_timeout32.conf`) compiled with `-g3 -gdwarf-4 -funwind-tables -fno-lto`.
- [ ] 1.2 Implement `ci/fixture/zephyr/build.sh` using `ZEPHYR_TOOLCHAIN_VARIANT=cross-compile` over GDR's pinned xPack ARM/RISC-V GCC toolchains (caching sources under `ci/.cache/sources/zephyr/<tag>/` and publishing `zephyr.elf`, `zephyr.bin`, and `manifest.json` under `ci/.cache/fixtures/zephyr/<target>/<version>/<variant>/`), and benchmark `qemu_cortex_m3` vs `mps2/an385` for clean GDB stub and fault/IRQ injection.
- [ ] 1.3 Register `zephyr` lanes (`qemu_cortex_m3`, `qemu_cortex_m0`, `qemu_riscv32`, `qemu_riscv64`, plus config variants) and matrix groups (`zephyr-arm`, `zephyr-riscv`, `zephyr-config`, `zephyr`) in `ci/testing/matrix.py` and `ci/testing/runner.py` (with unit coverage in `tests/unit/ci/test_ci_testing.py`).
- [ ] 1.4 Add `tests/support/zephyr_qemu_profiles.py` (`QemuProfile` launch definitions) and independent expectation oracle `tests/support/zephyr_fixture_profiles.py` (never importing `zephyr/layout.py`), wire `zephyr` into `tests/support/loader.py`, and verify `python3 ci/test.py build zephyr qemu_cortex_m3 3.7.0 full` (and `qemu_cortex_m0`, `qemu_riscv32`, `qemu_riscv64`) builds and boots cleanly under QEMU.

## 2. Stage 2: Layout, Config Probing, Version Policy, and Multi-Channel Navigation

- [ ] 2.1 Implement `zephyr/layout.py` (`ZephyrConfig`, `ZephyrLayout` satisfying `core.layout.SupportsStructs`, `PROBE_MARKERS`, `SUPPORTED_VERSION_RANGES`, `probe()`, `check_target()`, `detect_config()`, and `build_layout()` with pretty-printer summary fields for `k_thread`, `k_sem`, `k_mutex`, `k_msgq`, `k_queue`, `k_event`, `k_timer`, and `k_heap`) and mirror unit tests in `tests/unit/zephyr/test_layout.py`.
- [ ] 2.2 Implement `zephyr/navigation.py` (primary `_kernel.threads` walk, degraded `CONFIG_THREAD_MONITOR=n` union walk, `sys_dlist_t` / `rbtree` / `multiq` ready-queue and wait-queue walkers, five-channel `userspace`/`active`/`symbol`/`waiter`/`user` object discovery with address deduplication, and `core/object_ref.py::resolve_object_ref` integration) with unit tests in `tests/unit/zephyr/test_navigation.py`.
- [ ] 2.3 Implement `zephyr/objects.py` (`k_timer` + `_timeout_q` cumulative delta-tick expiry, `k_sem`, `k_mutex`, `k_msgq`, `k_queue`, `k_event` decoders) and `zephyr/heap.py` (`struct z_heap` 16-bit/32-bit chunk linear walk, free-bucket walk, `CONFIG_SYS_HEAP_RUNTIME_STATS` cross-checks, and `HeapMap` builder), with unit tests in `tests/unit/zephyr/test_objects.py` and `tests/unit/zephyr/test_heap.py`.

## 3. Stage 3: Adapter, Views, Diagnostics, Commands, and `gdr.py` Registration

- [ ] 3.1 Implement `zephyr/views.py` (`ColumnSpec` contracts, typed `Cell` tables, vertical detail builders, and `merged_detail_table` helpers) and `zephyr/diagnostics.py` (bounded consistency checks for scheduler lists/trees, threads, IPC objects, timers, and `sys_heap`, plus `zph check` rendering) with unit tests in `tests/unit/zephyr/test_views.py` and `tests/unit/zephyr/test_diagnostics.py`.
- [ ] 3.2 Implement `zephyr/adapter.py` (`ZephyrAdapter` fulfilling `core/adapter.py::RtosAdapter`, `Capabilities`, `build_hints`, `SystemSummary`, `HeapReport`, `HeapMap`, `reset()`) and `zephyr/commands.py` (`zephyr` / `zph` router, tab completion via `CommandTreeSpec` / `WatchSpec`, stop-time watches, and single-sourced `build_help_tree()` via `core/help.py`) with unit tests in `tests/unit/zephyr/test_adapter.py` and `tests/unit/zephyr/test_commands.py`.
- [ ] 3.3 Register `zephyr` / `zph` in `gdr.py` (`_setup_zephyr`, `_format_zephyr_config`, `_setup_rtos`, `_resolve_auto`, `_register_probes`, `_RTOS_CLI_PREFIX`, `_root_help_tree`), add `zephyr/` runtime modules to `[tool.coverage.run]` in `pyproject.toml`, and add closed-loop integration tests in `tests/integration/zephyr/{test_boot,test_variants,test_printers,test_functions,test_commands,test_api,test_startup,test_smp}.py` plus shared `tests/integration/test_panel_tables.py` verification.

## 4. Stage 4: Proven Saved PC and Arm / RISC-V Task Backtrace

- [ ] 4.1 Implement `zephyr/backtrace/unwind.py` (pure saved-context decoding for Arm M-profile `k_thread.callee_saved` + stack `arch_esf` and RISC-V `z_riscv_switch` / `arch_esf`, reusing `core/stack_frame_parser.py`), `zephyr/stack_frame_profile.py` (symmetric `arm_*` / `riscv_*` compiled evidence verification via `core/insn_thumb.py`, `core/insn_riscv.py`, and `core/backtrace/unwind_riscv.py` with zero hardcoded instruction hashes), and `zephyr/stackpc.py` (proven saved-PC projection).
- [ ] 4.2 Implement `zephyr/backtrace/arm_scheduler_switch.py`, `zephyr/backtrace/riscv_scheduler_switch.py`, `zephyr/backtrace/scheduler_seed.py`, and `zephyr/backtrace/unwind_gdb.py` (reusing `core/backtrace/unwind_gdb.py`, `core/backtrace/unwind_arm.py`, and `core/backtrace/unwind_riscv.py` for `z_interrupt_stacks` bounds, `SCB` fault checks, unstarted `z_thread_entry` roots, `smp-no-context`, `stack-bounds-unavailable`, and fail-closed refusals for deferred/excluded ISA cells).
- [ ] 4.3 Add host unit tests in `tests/unit/zephyr/{test_stackpc,test_stack_frame_profile,test_backtrace,test_backtrace_armv6m,test_backtrace_armv7m,test_backtrace_riscv,test_arm_scheduler_switch,test_riscv_scheduler_switch,test_backtrace_gdb}.py` and closed-loop QEMU backtrace tests in `tests/integration/zephyr/test_backtrace.py` verifying every `Supported`, `Excluded (ISA architectural limit)`, `Excluded (Board/Fixture limit)`, and `Deferred` cell of Matrix 2 with independent raw-memory/register oracles and unchanged halted target state.

## 5. Stage 5: Boundary Isolation, Documentation Parity, Extension Refresh, and CI

- [ ] 5.1 Update `tests/unit/core/test_boundary.py` to add `_ZEPHYR_TERMS`, `test_core_source_contains_no_zephyr_coupling`, `"zephyr"` in `test_core_never_imports_an_rtos_adapter_package`, `_ZEPHYR_DIR` / `_ZEPHYR_DOMAIN_FILES` raw-symbol/raw-`read_path`/raw-`gdb.lookup_type`/raw-DWARF guards, and `zephyr` in stream-fingerprint and oracle-import checks.
- [ ] 5.2 Add `zephyr` help-tree generation to `ci/scripts/gen_docs.py`, run `python3 ci/scripts/gen_docs.py` to produce `docs/user/{en,zh}/reference/generated/zephyr.md`, register both outputs in `docs/generated.json`, and add Zephyr CLI navigation entries to `zensical.toml` and `zensical.zh.toml`.
- [ ] 5.3 Create `docs/dev/boundaries/zephyr.md` (linking `../boundary.md` and `ci/fixture/zephyr/README.md`) and `ci/fixture/zephyr/README.md` (with the mandatory 4-section per-target template: `### RTOS config`, `### Build option`, `### QEMU boot`, `### Unwind testcase` for every verified target).
- [ ] 5.4 Update top-level index tables with concise one-line rows and relative links (obeying `docs/budgets.json`): `docs/dev/boundary.md`, `README.md`, `README.zh-CN.md`, `docs/user/{en,zh}/reference/support-matrix.md`, `AGENTS.md`, `docs/dev/architecture.md`, `docs/dev/testing.md`, `ci/README.md`, `.cnb.yml` (`zephyr` pipeline), `CHANGELOG.md` (`### Added` user-visible bullet <=3 lines), and refresh `vscode/` (`cd vscode && npm run vendor && npm run check-types && npm test`).
- [ ] 5.5 Run `gdr-arch-audit` and `gdr-prose-audit`, then verify all repository gates exit `0`:
  - `uv run ruff check . && uv run ruff format --check . && uv run pyright`
  - `uv run pytest tests/unit --cov` (>=85% branch coverage, `test_boundary.py` and `test_code_hygiene.py` pass)
  - `python3 ci/checks/docs_gate.py` (including `--only adapters` parity)
  - `uv run vale <changed-files>` and `uv run pre-commit run --all-files`
  - `python3 ci/test.py matrix zephyr`

## Workflow follow-up

- Archive `openspec/changes/add-zephyr/` via `/opsx:archive` after implementation and review are complete, keeping `openspec/specs/zephyr-adapter/spec.md` concise and recording any new durable cross-RTOS rule in `docs/dev/decisions.md`.
