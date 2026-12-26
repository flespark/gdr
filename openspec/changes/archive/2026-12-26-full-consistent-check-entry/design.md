# Design

## Context

See `proposal.md` for motivation and scope. Current HEAD code routes consistency checks through three places:

- `src/core/commands.py` (`RtosCommandRuntime._command`, `_check_child`, `with_inspection_help`) maps bare `<rtos> check` to `render_check("system", None)` and dispatches `<rtos> check <scope> [target]` to `render_check(scope.name, target)` using each adapter's `_CHECK_SCOPES`.
- `src/rtthread/diagnostics.py` (`render_check`, `system_checks`, `thread_checks`, `timer_checks`, `object_identity_checks`, `_verdict_statuses`, `_IPC_STRUCTS`) and `src/freertos/diagnostics.py` (`render_checks`, `system_checks`, `task_checks`, `queue_checks`, `timer_checks`, `event_checks`) render CLI tables directly without returning structured `CheckFinding` objects.
- `src/core/api.py` (`_check_operation`, `checks_to_dict`) rejects all arguments and calls `RtosAdapter.diagnostics_report()`, which only returns system-level verdicts (`RtThreadAdapter.diagnostics_report` adds `_heap_findings`; `FreeRtosAdapter.diagnostics_report` wraps `system_checks`, which includes `_heap_cross_check`).

Constraints:

- `src/core/` must remain free of RTOS-specific names or behavior.
- `GDR_API_SCHEMA_VERSION` and the `gdr api check` JSON payload (`{"findings": [{"name", "verdict", "detail", "scope"}], "counts": {...}}`) must remain unchanged.
- No-arg `gdr api check` / `gdr api checks` must preserve its current system-level result so existing API clients and integration tests do not change unexpectedly.
- All target inspection remains read-only on halted memory with zero inferior calls.

## Goals / Non-Goals

**Goals:**

- Route bare `rtt check` and bare `frt check` (and `frt checks`), as well as explicit `rtt check all` and `frt check all`, through one deterministic full-path collector per adapter.
- Share one structured collector between CLI rendering and `gdr api check [scope [target]]` via `RtosAdapter` so CLI and JSON API cannot drift.
- Isolate `TARGET_ACCESS_ERRORS` per subsystem during `all` so one unreadable subsystem emits a `skipped` finding without aborting subsequent scopes.
- Provide delayed, TTY-aware per-scope CLI progress feedback on `gdb.STDERR` during slow full-path `all` runs without polluting fast runs, table output, or JSON API responses.
- Fix RT-Thread `messagequeue` routing, RT-Thread `Consistency` / `FreeCountCheck` verdict classification, check-only RT-Thread `mailbox`/`messagequeue` read overhead, and FreeRTOS `streambuffer` check coverage.

**Non-Goals:**

- Bumping `GDR_API_SCHEMA_VERSION` or adding new JSON response keys to `checks_to_dict`.
- Changing no-arg `gdr api check` semantics away from `adapter.diagnostics_report()`.
- Changing `gdr api snapshot` or the VS Code webview extension.
- Adding inferior calls or caching target memory across separate GDB commands.

## Decisions

### 1. Shared `CheckReport` dataclass and `RtosAdapter.check_report`

Add a small immutable dataclass in `src/core/adapter.py`:

```python
@dataclass(frozen=True)
class CheckReport:
    findings: list[CheckFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    empty_message: str | None = None
```

Add an optional protocol method on `RtosAdapter` (`src/core/adapter.py`):

```python
def check_report(
    self, scope: str, target: str | None = None
) -> CheckReport | None:
    del scope, target
    return None
```

With error signaling via a dedicated `ValueError` subclass (or `CheckScopeError(ValueError)`) for invalid scope names or unexpected targets on non-object scopes (`all`, `system`, `heap`), so:

- `src/core/api.py` (`_check_operation`):
  - `len(args) == 0`: calls `adapter.diagnostics_report()` (unchanged behavior).
  - `len(args) in (1, 2)`: validates non-empty scope (and non-empty target when present), calls `adapter.check_report(scope, target)`. Maps `None` to an empty report with capability warning (matching no-arg behavior) and `CheckScopeError` to `ApiError("bad_args", str(exc))`. Serializes `report.findings` with the existing `checks_to_dict` unchanged, and returns `report.warnings` (plus `report.empty_message` if `findings` is empty and no warning was already emitted) in the existing top-level response `warnings` list.
  - `len(args) > 2`: raises `ApiError("bad_args", "check takes at most <scope> [target]")`.
- CLI renderers (`rtthread.diagnostics.render_check` and `freertos.diagnostics.render_checks`):
  - Call the same underlying adapter/module collector (`collect_check_report`), emit `warn(...)` for each entry in `report.warnings`, emit `info(report.empty_message)` when `report.findings` is empty and no warning prevented output, and print the existing 4-column table `["Object", "Check", "Verdict", "Evidence"]` formatted from each `CheckFinding` (`scope`, `name`, `verdict`, `detail or "-"`).

**Alternatives considered:**

- *Keeping CLI and API collectors separate*: Rejected because `render_check` and `gdr api check <scope>` would duplicate scope dispatch, alias normalization, target resolution, and fault isolation, violating GDR's single-collector invariant (`docs/dev/architecture.md`).
- *Replacing `diagnostics_report()` with `check_report("system")`*: Rejected to preserve backward compatibility for tests and third-party adapters implementing only `diagnostics_report()`.

### 2. Bare CLI Default (`all`) and Explicit `all` Scope

In `src/core/commands.py`:

- `RtosCommandRuntime._command` routes `topic.action == "check"` (no subcommand) to `self.render_check("all", None)`.
- Both `src/rtthread/commands.py` and `src/freertos/commands.py` place `CheckScope("all")` at the front of `_CHECK_SCOPES` (ahead of `system`), updating `_check_command` / `_check_command_help` usage strings to document `all` and that omitting the scope runs `all`.
- Because `CheckScope("all")` has `kind=None`, `CommandParser` automatically rejects `rtt check all foo` / `frt check all foo` with the standard usage message, and tab completion offers `all` alongside the per-subsystem scopes.

**Alternatives considered:**

- *Keeping bare `check` mapped to `system` and only adding `check all`*: Rejected per user decision; users expect bare `<rtos> check` to execute a full health sweep, while `<rtos> check system` remains the targeted system-only check.

### 3. Full-Path (`all`) Execution Order, Performance, and Fault Isolation

- **RT-Thread `all` order** (`src/rtthread/diagnostics.py`):
  1. `system` (`system_checks(layout)`)
  2. `heap` (`selected._heap_findings(...)`)
  3. `thread` (all threads from `iter_threads(layout)` with `thread_checks`, `object_identity_checks`, `_name_uniqueness`)
  4. Enabled IPC object scopes in `_CHECK_SCOPES` order: `semaphore`, `mutex`, `event`, `mailbox`, `msgqueue` (CLI name `messagequeue`), `mempool`. Only classes where `layout.object_types[code].enabled` is true are walked; disabled classes are silently skipped in `all` (zero false positives).
  5. `timer` (all timers from `iter_timers(layout)` with `timer_checks`, `object_identity_checks`, `_name_uniqueness`).
- **FreeRTOS `all` order** (`src/freertos/diagnostics.py`):
  1. `system` (`system_checks(layout)`, which evaluates `TaskCount`, `SchedulerSuspended`, `NextUnblockTime`, and `HeapCrossCheck`). `all` does **not** re-run `heap_snapshot(layout)` a second time for the `heap` scope, preventing a redundant full-heap memory walk over GDB RSP and duplicate verdicts. Explicit `frt check heap` keeps its existing `heap` / `CrossCheck` verdict.
  2. `task` (all tasks from `iter_tasks(layout)` via `task_checks`).
  3. One `discover_all(layout)` pass to avoid repeating the five-channel (especially waiter-host) scan per object kind, then iterating buckets in deterministic order:
     - `queue`, `semaphore`, `mutex` (when `layout.config.queue_support` or discovered objects exist): `queue_checks`
     - `timer` (when `layout.config.timers` or discovered objects exist): `timer_checks`
     - `eventgroup` (when `layout.config.event_groups` or discovered objects exist): `event_checks`
     - `streambuffer` (when `layout.config.stream_buffers` or discovered objects exist): `streambuffer_checks` (`BoundsCheck`).
- **Per-scope isolation during `all`**: Each scope block inside `all` runs inside `try ... except TARGET_ACCESS_ERRORS as exc:` and appends `CheckFinding(f"{scope.capitalize()}Checks", "skipped", str(exc), scope)` on read failure, allowing remaining scopes to finish. Empty live object lists within an enabled scope contribute zero rows in `all` (whereas explicit `<rtos> check <object-scope>` still sets `empty_message = f"no {scope} objects matched {target!r}"`).

**Alternatives considered:**

- *Running `heap_snapshot` twice in FreeRTOS `all` (once in `system_checks`, once in `heap`)*: Rejected because `heap_snapshot` walks target RAM block-by-block; repeating it doubles GDB RSP latency and duplicates the exact same cross-check result.
- *Calling `discover(kind, layout)` per kind in FreeRTOS `all`*: Rejected because `iter_waiter_hosts` scans every task list; `discover_all(layout)` already exists in `src/freertos/navigation.py` for single-pass multi-kind discovery.

### 4. RT-Thread Scope Normalization and Verdict Classification Fixes

- **Scope normalization (`src/rtthread/diagnostics.py`)**:
  - Normalize incoming scope names through a canonical map: `"task"` -> `"thread"`, `"messagequeue"` -> `"msgqueue"`.
  - Keep `CheckScope("messagequeue", "msgqueue", ("msgqueue",))` in `src/rtthread/commands.py` so both `rtt check messagequeue [target]` and `rtt check msgqueue [target]` work in CLI and API, while preserving `test_commands.py` expectations on `thread` / `task`.
  - `_IPC_STRUCTS` (`"semaphore"`, `"mutex"`, `"event"`, `"mailbox"`, `"msgqueue"`, `"mempool"`), `resolve_object_type_code`, and `RtThreadAdapter._detail_pairs_for` all use `"msgqueue"`, so normalizing `"messagequeue"` -> `"msgqueue"` makes the entire chain consistent.
- **`verdict_severity` (`src/core/adapter.py`) and `_verdict_statuses` (`src/rtthread/diagnostics.py`)**:
  - In `verdict_severity(key, value)`:
    - Treat `key.endswith("Check") or key == "Consistency"` uniformly as named verdict rows.
    - Recognize `"ok"` and parenthesized ok details (`text == "ok" or text.startswith("ok (")`) as `"ok"` instead of falling through to `"fail"`.
    - Recognize `text.startswith(("n/a", "unavailable", "invalid", "<invalid>"))` as `"skipped"`, and all other values (including `"mismatch: ..."` and bare failure reasons) as `"fail"`.
  - In `_verdict_statuses(pairs)`:
    - When `severity == "ok"`, preserve parenthesized or colon-separated detail when present or normalize cleanly to `"ok"` (matching existing `test_verdict_statuses_keep_only_checks_and_normalize` expectations: `"ok"` stays `"ok"`, `"ok (3)"` yields `("FreeCountCheck", "ok: (3)")` or `("FreeCountCheck", "ok")` — normalizing `ok` to `"ok"` keeps `CheckFinding.detail == ""` consistent with `check_findings` in `src/core/adapter.py:517`).
    - When `severity == "fail"` and `text` starts with `"mismatch:"`, prefix with `"fail: "` (`"fail: mismatch: ..."`) so `status.partition(":")` yields `verdict == "fail"` and `detail == "mismatch: ..."`.

### 5. Delayed CLI Progress Reporting and Check-Only Read Reduction

- **Shared `ProgressReporter` (`src/core/printers.py`)**:
  - A small context-managed helper (`ProgressReporter(delay_s=0.5, clock=time.monotonic, is_tty=...)`) passed as `on_progress: Callable[[int, int, str], None] | None` into `collect_check_report` by CLI `render_check` / `render_checks` only when `scope == "all"`; `gdr api check` passes `on_progress=None` so JSON responses and machine-readable sessions never emit progress text.
  - Before each stage (`(index, total, label)`), `ProgressReporter.update` checks `clock() - started >= delay_s`:
    - While below `delay_s`, nothing is written (fast QEMU and high-speed J-Link runs produce zero progress noise).
    - Once at or above `delay_s`, it writes `[gdr] checking (<index>/<total>) <label>...` to `gdb.STDERR` and calls `gdb.flush(gdb.STDERR)` so GDB flushes immediately over slow RSP links.
    - When `is_tty` is true (`sys.stderr.isatty()`), updates overwrite one line with `\r` (padded to erase prior characters) and `finish()` clears that line before `print_table` writes the final table to `gdb.STDOUT`.
    - When `is_tty` is false (VS Code Debug Console, MI frontends, pipes, pexpect harnesses), each reported stage prints one plain `\n`-terminated line to `gdb.STDERR` with no `\r` control characters.
  - `delay_s` and `clock` are constructor parameters (with `0.5` default) so unit tests verify threshold gating, TTY overwrite/clear, non-TTY plain lines, and API silence deterministically without sleeping.
- **Check-only RT-Thread `mailbox` / `messagequeue` reads (`src/rtthread/views.py` / `src/rtthread/diagnostics.py`)**:
  - Add dedicated check helpers (or a `read_payloads: bool = True` flag on `_mailbox_slot_pairs` / `_messagequeue_node_pairs`, keeping detail views unchanged) so `rtt check mailbox`, `rtt check messagequeue`, and `rtt check all` validate ring offsets, `msg_pool`, and active/free node chains without issuing per-slot `_read_slot` or per-message 64-byte `read_bytes` RSP reads that `check` discards anyway.

**Alternatives considered:**

- *Unconditional per-scope progress printing*: Rejected because fast 30ms runs on QEMU or high-speed probes would emit 8–10 lines of unnecessary chatter on every `rtt check` / `frt check`.
- *Streaming partial tables per scope*: Rejected because column widths cannot align across scopes and GDB's default `set pagination on` pauses collection midway through an `all` sweep.

### 6. FreeRTOS `streambuffer` Check Scope

- Add `CheckScope("streambuffer", "streambuffer", ("sb",))` to `src/freertos/commands.py` `_CHECK_SCOPES` and update `_check_command_help` usage text.
- Add `streambuffer_checks(obj: FreeRtosStreamBufferObject, value, layout: FreeRtosLayout) -> list[tuple[str, str]]` in `src/freertos/diagnostics.py` calling `freertos.objects.bounds_check(obj, value, layout)` and returning `[("BoundsCheck", status)]`.
- Support `kind == "streambuffer"` (and alias `"sb"`) in FreeRTOS `collect_check_report` / `render_checks`, converting raw values with `value_to_stream_buffer` (or passing `value` + `obj`) so both explicit `frt check streambuffer [target]` and `frt check all` evaluate `BoundsCheck`.

### 7. Reconciling the RTOS × Kernel-Version / Config-Toggle Matrix

| RTOS | Matrix Cell | Concrete Layout / Navigation / View / Diagnostic Branch |
| --- | --- | --- |
| RT-Thread | `3.1.0–3.1.2` vs `3.1.3–3.1.5` vs `4.0.0–4.1.1` | `rtthread/layout.py` (`_object_codes`, `resolve_object_type_code`, `_messagequeue_has_sender_list`) + `rtthread/adapter.py` (`_detail_pairs_for` handles missing `suspend_sender_thread` via `available=field_name in struct_layout.fields`). |
| RT-Thread | `RT_USING_*` IPC toggles | `rtthread/layout.py` (`layout.object_types[code].enabled`) gates which IPC scopes `collect_check_report("all")` walks; disabled scopes emit no false failures in `all`. |
| RT-Thread | `heap_type` (`small_mem` / `memheap` / `slab` / `none`) & `RT_USING_MEMTRACE` | `rtthread/adapter.py` (`_heap_findings`) + `rtthread/diagnostics.py` (`walk_system_heap`, `heap_chain_finding`, `heap_accounting_finding`). |
| RT-Thread | `RT_USING_SMP`, `RT_USING_TIMER_SOFT` | `rtthread/navigation.py` (`get_current_thread`, `iter_threads`, `iter_timers`, `active_timer_addresses`) + `rtthread/diagnostics.py` (`system_checks`, `thread_checks`, `timer_checks`). |
| RT-Thread | Pre-scheduler halt / stripped symbols | `rtthread/diagnostics.py` (`system_checks` handles `current is None` / `tick is None` / `total == 0`; `thread_checks` skips `PriorityRange` when `RT_THREAD_PRIORITY_MAX` is absent; `all` catches `TARGET_ACCESS_ERRORS` per scope). |
| FreeRTOS | `10.3.0–10.6.x` vs `11.0.0–11.3.x` | `freertos/layout.py` (`FreeRtosConfig`, `build_layout`) drives field paths in `freertos/diagnostics.py` (`system_checks`, `task_checks`, `queue_checks`, `timer_checks`, `event_checks`) and `freertos/objects.py` (`bounds_check`). |
| FreeRTOS | `configUSE_QUEUE_SETS`, `configUSE_TRACE_FACILITY`, `configQUEUE_REGISTRY_SIZE` | `freertos/navigation.py` (`discover_all`, `_refine_queue_object`) + `freertos/diagnostics.py` (`queue_checks` respects `data_queue` and `inferred_kind`). |
| FreeRTOS | `configUSE_TIMERS`, `configUSE_EVENT_GROUPS`, `configUSE_STREAM_BUFFERS` | `freertos/layout.py` (`config.timers`, `config.event_groups`, `config.stream_buffers`) gate object buckets in `all`; `streambuffer_checks` invokes `freertos/objects.py:bounds_check` (returning `skipped: deleted buffer` for deleted static buffers). |
| FreeRTOS | `heap_1..heap_5` & `configENABLE_HEAP_PROTECTOR` | `freertos/heap.py` (`heap_snapshot`, `cross_validate`) called once via `system_checks` in `all` and directly in `check heap`. |
| FreeRTOS | `configUSE_LIST_DATA_INTEGRITY_CHECK_BYTES`, `configRECORD_STACK_HIGH_ADDRESS`, `tskSET_NEW_STACKS_TO_KNOWN_VALUE` | `freertos/diagnostics.py` (`list_checks`, `_build_prefills_stacks`, `_stack_fill_present`, `task_checks`). |
| FreeRTOS | Pre-scheduler halt / `vTaskSuspendAll` | `freertos/diagnostics.py` (`_next_unblock_check` returns `skipped: scheduler not started`; `system_checks` returns `skipped: uxSchedulerSuspended=...`; `all` still prints remaining scopes). |

## Risks / Trade-offs

- **[Risk] Larger CLI output and longer GDB RSP time on bare `rtt check` / `frt check`** → Mitigation: FreeRTOS `all` reuses a single `discover_all` pass and avoids double-walking the heap; RT-Thread `mailbox`/`messagequeue` checks skip unnecessary slot/payload memory reads; every underlying walk remains bounded by `GDR_MAX_TRAVERSAL_COUNT`; CLI `all` emits delayed per-scope progress on `gdb.STDERR` with immediate flush when runs exceed `0.5s`; users who only want fast system checks can run `<rtos> check system`.
- **[Risk] Existing unit or integration tests asserting bare `rtt check` / `frt check` only calls `render_check("system", None)`** → Mitigation: Audit and update `tests/unit/core/test_commands.py`, `tests/unit/rtthread/test_commands.py`, `tests/unit/freertos/test_commands.py`, `tests/unit/rtthread/test_diagnostics.py`, `tests/unit/freertos/test_diagnostics.py`, and `tests/integration/freertos/test_startup.py` (note: `test_startup.py` checks `"scheduler not started" in checks`, which remains present because `all` starts with `system`).
- **[Risk] `verdict_severity` change affecting `DetailSection` in `detail` / `table` JSON responses for RT-Thread `messagequeue` and `mempool`** → Mitigation: Previously `FreeCountCheck: ok (N)` was misbadged as `fail` and `Consistency` was unbadged (`info`), so fixing `verdict_severity` strictly improves `detail` and `table` accuracy too; add unit tests covering both `verdict_severity` and `sections_from_pairs`.
- **[Risk] Generated user docs drifting from `HelpTree`** → Mitigation: Re-run `python3 ci/scripts/gen_docs.py`, `python3 ci/checks/docs_gate.py`, Vale, and markdownlint before finishing.
