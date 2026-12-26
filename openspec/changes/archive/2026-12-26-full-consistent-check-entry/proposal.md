# Proposal

## Why

GDR exposes consistency checks through `rtt check` and `frt check` (alias `frt checks`), and through the structured JSON API `gdr api check` (alias `gdr api checks`). Today, running bare `rtt check` or `frt check` only runs the `system` scope, leaving heap, tasks/threads, timers, IPC objects, and stream buffers unchecked unless the user manually invokes every single-scope subcommand one by one. At the same time, three existing single-scope paths have coverage or classification defects (`rtt check messagequeue` fails to resolve because of a `"messagequeue"` vs `"msgqueue"` key mismatch, `verdict_severity` drops RT-Thread `Consistency` verdicts and misclassifies healthy `mempool` `FreeCountCheck: ok (N)` as `fail`, and `frt check` omits the `streambuffer` scope even though `bounds_check` already exists), and `gdr api check` rejects scope arguments altogether.

Providing a unified full-path consistency check entry—while keeping the JSON API schema version and payload layout unchanged—gives GDB users a single halt-time health check across all active kernel subsystems and fixes the broken/missing object check paths that would otherwise create blind spots or false positives during a full sweep.

## What Changes

- **BREAKING (CLI bare default)**: Bare `rtt check` and bare `frt check` (and `frt checks`) execute the full-path `all` scope across system, heap, tasks/threads, timers, and enabled IPC/sync/buffer scopes instead of running only `system`. Users who want only the system-level invariants invoke `rtt check system` or `frt check system`.
- Add an explicit `all` check scope (`rtt check all`, `frt check all`) to both adapters' `_CHECK_SCOPES`, help trees, and tab completion.
- Extend `RtosAdapter` (`src/core/adapter.py`) with a scoped check collector method (`check_report(scope, target)`) that returns structured `CheckFinding` entries plus diagnostic warnings, shared by both CLI renderers and `gdr api check` without introducing RTOS-specific logic into `src/core/`.
- Keep the JSON API schema (`GDR_API_SCHEMA_VERSION` and `{"findings": [{"name", "verdict", "detail", "scope"}], "counts": {...}}`) and no-arg `gdr api check` behavior unchanged, while accepting optional `[scope [target]]` arguments (including `all`) on `gdr api check` / `gdr api checks` and `$gdr_json("check", ...)`.
- Fix RT-Thread single-scope check defects and trim check-only memory reads:
  - Normalize `"messagequeue"` / `"msgqueue"` (and `"task"` / `"thread"`) scope names so `rtt check messagequeue [target]` and `rtt check all` inspect RT-Thread message queues cleanly.
  - Extend `verdict_severity` (`src/core/adapter.py`) and `_verdict_statuses` (`src/rtthread/diagnostics.py`) so `Consistency` (`ok (...)`, `mismatch: ...`, `N/A (...)`) and `FreeCountCheck: ok (N)` classify accurately as `ok` / `fail` / `skipped` without false positives or silent drops.
  - Evaluate RT-Thread `mailbox` and `messagequeue` consistency checks without reading per-slot values or message payload prefixes (`read_bytes`) when invoked through `check`, keeping `rtt mailbox <target>` / `rtt messagequeue <target>` detail views unchanged.
- Add delayed per-scope CLI progress reporting for full-path `all` checks:
  - Emit flushed per-scope progress to `gdb.STDERR` only after elapsed wall time exceeds a short threshold (`0.5s`), using a single `\r`-overwritten line cleared before table output on interactive TTYs and plain newline-terminated status lines on non-TTY consoles; keep `gdr api check` / `$gdr_json` completely silent on progress.
- Close the FreeRTOS single-scope gap:
  - Add `streambuffer` (`BoundsCheck`, backed by `freertos.objects.bounds_check`) to FreeRTOS `_CHECK_SCOPES`, `render_checks`, and full-path `all` traversal.
  - Reuse `freertos.navigation.discover_all` once during `frt check all` and avoid duplicating the `heap_snapshot` walk already performed inside `system_checks`.
- Update generated and hand-written command/guide documentation (`docs/user/{en,zh}/guides/diagnostics.md`, `docs/user/{en,zh}/reference/generated/{rtthread,freertos}.md`, `docs/dev/architecture.md` if needed) and unit/integration test coverage.

## Capabilities

### New Capabilities

- `consistency-check-entry`: Full-path (`all` / bare default) and per-scope consistency check execution across CLI (`rtt check`, `frt check`) and schema-stable JSON API (`gdr api check [scope [target]]`), including per-subsystem fault isolation, RT-Thread `messagequeue`/`mempool` verdict fidelity, and FreeRTOS `streambuffer` check coverage.

### Modified Capabilities
<!-- openspec/specs/ is intentionally empty in this repository; all behavioral requirements live under this change's delta spec. -->

## RTOS × Kernel-Version / Config-Toggle Matrix

This change modifies kernel-object inspection, diagnostics, CLI commands, and API dispatch (no ISA-specific unwinding logic). Coverage across supported RTOS versions and compile-time configuration toggles:

| RTOS | Version / Config Toggle | Scopes & Behavior in `check` / `check all` / `gdr api check <scope>` | Status |
| --- | --- | --- | --- |
| RT-Thread | `3.1.0–3.1.2` vs `3.1.3–3.1.5` vs `4.0.0–4.1.1` (object enum shift & `suspend_sender_thread` presence) | Uses `KernelLayout.object_codes` via `resolve_object_type_code` after scope normalization (`"messagequeue"` -> `"msgqueue"`); sender wait list absence on `3.1.0–3.1.3` / `4.0.0–4.0.1` degrades cleanly via `_detail_pairs_for`. | Supported |
| RT-Thread | `RT_USING_SEMAPHORE` / `MUTEX` / `EVENT` / `MAILBOX` / `MESSAGEQUEUE` / `MEMPOOL` enabled vs disabled | Enabled classes are walked in `all` (0 live objects emits 0 rows without error); disabled classes (`not type_info.enabled`) are omitted in `all` with no false positives, and warn cleanly if requested explicitly. | Supported |
| RT-Thread | `heap_type` (`small_mem`, `memheap`, `slab`, `none`) & `RT_USING_MEMTRACE` | `heap` scope and `all` reuse `RtThreadAdapter._heap_findings`; `none` emits `HeapChain: skipped`; `slab` skips `HeapAccounting` when exact byte counts are unavailable. | Supported |
| RT-Thread | `RT_USING_SMP` enabled vs disabled | `thread` / `system` checks operate on registry threads and current thread; SMP thread fields do not alter `SpBounds`/`PriorityRange`/`ObjectType`/`NameUnique`. | Supported |
| RT-Thread | `RT_USING_TIMER_SOFT` enabled vs disabled | `timer` scope checks `ListMembership` against active hard/soft timer lists (`active_timer_addresses`), `ObjectType`, `Lifetime`, and `NameUnique`. | Supported |
| RT-Thread | Pre-scheduler halt / stripped symbols (`rt_tick` or `RT_THREAD_PRIORITY_MAX` missing) | `system` reports `CurrentThread: fail` / `Tick: skipped` / `RegistryTypes: skipped`; `thread` skips `PriorityRange`; `all` continues across remaining scopes without aborting. | Supported |
| FreeRTOS | `10.3.0–10.6.x` vs `11.0.0–11.3.x` (SMP `pxCurrentTCBs`, `xListEnd` mini-list, `uxNotificationIndex` on `>=11.1`) | `system_checks`, `task_checks`, `queue_checks`, `timer_checks`, `event_checks`, and `bounds_check` consume probed `FreeRtosLayout` struct paths and config flags. | Supported |
| FreeRTOS | `configUSE_QUEUE_SETS`, `configUSE_TRACE_FACILITY`, `configQUEUE_REGISTRY_SIZE` | `discover_all` refines queue/semaphore/mutex once across all available discovery channels; inferred vs exact kinds follow existing `queue_checks` rules (`skipped` when inapplicable). | Supported |
| FreeRTOS | `configUSE_TIMERS` enabled vs disabled | `timer` scope runs `timer_checks` in `all` only when `config.timers` is true (or discovered timers exist); disabled builds omit timer checks in `all` without false positives. | Supported |
| FreeRTOS | `configUSE_EVENT_GROUPS` enabled vs disabled | `eventgroup` scope runs `event_checks` in `all` when `config.event_groups` is true; disabled builds omit event-group checks in `all` cleanly. | Supported |
| FreeRTOS | `configUSE_STREAM_BUFFERS` enabled vs disabled | New `streambuffer` scope runs `BoundsCheck` (`freertos.objects.bounds_check`) for discovered stream/message/batching buffers (deleted buffers report `skipped: deleted buffer`); disabled builds omit it in `all` and report empty/disabled on explicit request. | Supported |
| FreeRTOS | `heap_1..heap_5` (`heap_3` libc wrap, `none`) & `configENABLE_HEAP_PROTECTOR` | `system_checks` includes `HeapCrossCheck` (`ok` / `fail` / `skipped: unavailable: ...`); `all` executes `heap_snapshot` once via `system_checks` without a redundant second walk, while explicit `frt check heap` retains its dedicated `heap` / `CrossCheck` output. | Supported |
| FreeRTOS | `configUSE_LIST_DATA_INTEGRITY_CHECK_BYTES`, `configRECORD_STACK_HIGH_ADDRESS`, `tskSET_NEW_STACKS_TO_KNOWN_VALUE` | `task_checks` and `list_checks` report `ok`, `fail`, or explicit `skipped` per toggled build feature; no false failures when a check byte or prefill option is off. | Supported |
| FreeRTOS | Pre-scheduler halt (`xSchedulerRunning == 0`) / `vTaskSuspendAll` (`uxSchedulerSuspended > 0`) | `NextUnblockTime` and `SchedulerSuspended` report `skipped` (not `fail`); `all` still completes and renders `system` plus any created pre-start tasks/objects safely. | Supported |

## Impact

- **Core**: `src/core/adapter.py` (`verdict_severity`, `CheckReport` dataclass, `RtosAdapter.check_report`), `src/core/printers.py` (delayed TTY-aware `ProgressReporter` writing to `gdb.STDERR` with `gdb.flush`), `src/core/commands.py` (bare `check` defaults to `"all"`), `src/core/api.py` (`_check_operation` accepts optional `[scope [target]]`, schema unchanged).
- **RT-Thread**: `src/rtthread/commands.py` (`_CHECK_SCOPES` + help usage), `src/rtthread/diagnostics.py` (shared `collect_check_report` with optional `on_progress`, `"all"` aggregation, scope normalization for `"messagequeue"`/`"msgqueue"`, check-only `mailbox`/`messagequeue` helpers skipping slot/payload reads, `_verdict_statuses` alignment), `src/rtthread/adapter.py` (`check_report` implementation).
- **FreeRTOS**: `src/freertos/commands.py` (`_CHECK_SCOPES` with `all` and `streambuffer` + help usage), `src/freertos/diagnostics.py` (shared `collect_check_report` with optional `on_progress`, `"all"` aggregation via single `discover_all`, `streambuffer_checks`), `src/freertos/adapter.py` (`check_report` implementation).
- **Tests**: Unit tests in `tests/unit/core/`, `tests/unit/rtthread/`, `tests/unit/freertos/`, and integration tests in `tests/integration/rtthread/` and `tests/integration/freertos/`.
- **Docs**: Regenerated `docs/user/{en,zh}/reference/generated/{rtthread,freertos}.md` via `ci/scripts/gen_docs.py` and updated `docs/user/{en,zh}/guides/diagnostics.md`.
- **Non-Goals**:
  - Changing `GDR_API_SCHEMA_VERSION` or altering the JSON `data` schema of `gdr api check` (`findings` + `counts`).
  - Changing no-arg `gdr api check` behavior (it remains system-level `diagnostics_report()`).
  - Adding VS Code panel UI changes or new `snapshot` payload sections.
  - Introducing new per-field kernel invariants beyond the existing checks and `streambuffer` `BoundsCheck`.
  - Adding target-driving or inferior-call logic (inspection remains strictly read-only on halted memory).
