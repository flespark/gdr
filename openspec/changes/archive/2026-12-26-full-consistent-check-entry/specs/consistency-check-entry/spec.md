# Spec Delta

## Purpose

Defines the full-path and per-scope consistency check entry for GDR across the RT-Thread and FreeRTOS CLI commands and the schema-stable JSON API, covering subsystem fault isolation, verdict classification, and object scope parity.

## ADDED Requirements

### Requirement: Full-path default and explicit all scope on CLI

When a GDB user invokes bare `rtt check`, bare `frt check`, bare `frt checks`, `rtt check all`, `frt check all`, or `frt checks all` in an initialized session, GDR MUST run consistency checks across the active RTOS adapter's system, heap, task or thread, timer, and enabled IPC or buffer scopes in deterministic order and print one consolidated table. When a user supplies an unexpected target argument to `all`, `system`, or `heap`, GDR MUST reject the invocation with a usage diagnostic.

#### Scenario: Bare rtt check runs all enabled RT-Thread scopes

- **WHEN** an RT-Thread session has an active heap, registered threads, timers, and enabled IPC objects (including a message queue and a memory pool), and the user executes `rtt check`
- **THEN** GDR prints rows covering `system`, `heap`, each registered `thread`, each enabled IPC object, and each `timer` in one table without requiring separate per-scope commands

#### Scenario: Explicit frt check all runs all enabled FreeRTOS scopes without double heap walk

- **WHEN** a FreeRTOS session has tasks, discovered queues, semaphores, mutexes, timers, event groups, and stream buffers, and the user executes `frt check` or `frt check all`
- **THEN** GDR prints rows covering `system` (including `HeapCrossCheck`), each `task`, each discovered `queue`, `semaphore`, `mutex`, `timer`, `eventgroup`, and `streambuffer` in one table while performing at most one heap snapshot walk and one multi-channel object discovery pass

#### Scenario: Explicit system scope remains narrow

- **WHEN** a user executes `rtt check system` or `frt check system`
- **THEN** GDR reports only system-scope invariants and omits per-object rows

#### Scenario: Extra target argument on non-object scope is rejected

- **WHEN** a user executes `rtt check all worker1` or `frt check all idle`
- **THEN** GDR prints the scope usage diagnostic and executes no checks

### Requirement: Schema-stable JSON API scoped check entry

When a client calls `gdr api check` or `gdr api checks`, GDR MUST preserve `GDR_API_SCHEMA_VERSION` and the `{findings, counts}` payload. With no arguments, GDR SHALL return the adapter's system-level report. With `<scope>` or `<scope> <target>` (including `all`), GDR SHALL return structured findings for that scope, or return `error.code == "bad_args"` when the scope is unknown, empty, or given an illegal target argument.

#### Scenario: No-arg gdr api check preserves system-level behavior and schema

- **WHEN** a client calls `gdr api check` with no arguments on an initialized RT-Thread or FreeRTOS session
- **THEN** GDR returns `ok: true` with the unchanged schema version and the adapter's system-level `findings` and `counts`

#### Scenario: Scoped gdr api check all returns full-path structured findings

- **WHEN** a client calls `gdr api check all` on an initialized RT-Thread or FreeRTOS session
- **THEN** GDR returns `ok: true` with the unchanged `{findings, counts}` payload containing system, heap, task or thread, timer, and enabled object findings whose `scope` values identify each scope or object (`name@0xaddr`)

#### Scenario: Scoped gdr api check with target filters one object

- **WHEN** a client calls `gdr api check thread main` on RT-Thread or `gdr api check streambuffer sb0` on FreeRTOS
- **THEN** GDR returns `ok: true` with findings only for the resolved target object

#### Scenario: Invalid scope or illegal target argument returns bad_args

- **WHEN** a client calls `gdr api check unknown_scope`, `gdr api check all extra`, or `gdr api check system extra`
- **THEN** GDR returns `ok: false` with `error.code == "bad_args"`

### Requirement: Per-scope fault isolation and config-toggle gating during full-path checks

When GDR runs the `all` check scope across RT-Thread (`3.1.0–3.1.5`, `4.0.0–4.1.1`) or FreeRTOS (`10.3.0–11.3.x`) configurations, GDR MUST skip disabled compile-time subsystems without false-positive failures, tolerate empty live object sets within enabled subsystems without aborting, and catch target memory-read failures per subsystem as a `skipped` finding so subsequent scopes still execute.

#### Scenario: Disabled RT-Thread IPC components produce no false failures in rtt check all

- **WHEN** an RT-Thread firmware disables `RT_USING_MAILBOX`, `RT_USING_MESSAGEQUEUE`, or `RT_USING_MEMPOOL` (or sets `heap_type` to `none`) and the user runs `rtt check`
- **THEN** GDR omits disabled IPC classes without errors, reports `HeapChain` as `skipped` when no heap exists, and completes `system`, `thread`, and `timer` checks

#### Scenario: Disabled FreeRTOS subsystems and pre-scheduler halts complete cleanly in frt check all

- **WHEN** a FreeRTOS firmware disables `configUSE_TIMERS`, `configUSE_EVENT_GROUPS`, or `configUSE_STREAM_BUFFERS`, or is halted before `vTaskStartScheduler` (`xSchedulerRunning == 0`) or inside `vTaskSuspendAll`, and the user runs `frt check`
- **THEN** GDR reports `NextUnblockTime` or `SchedulerSuspended` as `skipped` as applicable, omits disabled object subsystems without false failures, and still checks all created tasks and enabled objects

#### Scenario: Target access error in one subsystem does not abort full-path check

- **WHEN** reading one subsystem raises a target access error during `rtt check all` or `frt check all`
- **THEN** GDR records a `skipped` finding carrying the error reason for that subsystem and continues checking all remaining scopes

### Requirement: Delayed CLI progress feedback for slow full-path checks

When a CLI user runs full-path `rtt check` / `rtt check all` or `frt check` / `frt check all` and elapsed wall time reaches the progress delay threshold, GDR MUST emit flushed per-scope progress messages to `gdb.STDERR` using single-line `\r` updates cleared before table output on interactive TTYs or newline-terminated lines on non-TTY consoles. When elapsed time stays below the threshold or the request arrives through `gdr api check`, GDR MUST emit zero progress output.

#### Scenario: Slow full-path CLI check reports flushed progress on non-TTY stderr

- **WHEN** a user runs `rtt check` or `frt check` on a non-TTY console and elapsed time reaches the progress delay threshold before all scopes finish
- **THEN** GDR writes newline-terminated `[gdr] checking (i/n) <scope>...` progress lines to `gdb.STDERR` and flushes each line without emitting raw `\r` carriage returns

#### Scenario: Slow full-path CLI check overwrites and clears progress on an interactive TTY

- **WHEN** a user runs `rtt check` or `frt check` on an interactive TTY and elapsed time reaches the progress delay threshold
- **THEN** GDR overwrites a single progress line on `gdb.STDERR` via `\r` with flush and clears that line before printing the consolidated result table to `gdb.STDOUT`

#### Scenario: Fast full-path CLI check and JSON API emit no progress output

- **WHEN** a CLI `rtt check` / `frt check` completes below the delay threshold, or a client invokes `gdr api check all` regardless of duration
- **THEN** GDR writes no progress text to `gdb.STDERR` or `gdb.STDOUT`

### Requirement: RT-Thread messagequeue routing and IPC verdict classification

When a user or API client checks RT-Thread `messagequeue` (or alias `msgqueue`), `mailbox`, or `mempool` objects across RT-Thread `3.1.0–3.1.5` and `4.0.0–4.1.1`, GDR MUST resolve the message-queue class via the active layout's object code, classify `Consistency` and healthy `FreeCountCheck` (`ok (N)`) accurately without false `fail` verdicts, and skip per-slot or payload memory reads unneeded for consistency checks.

#### Scenario: rtt check messagequeue resolves and reports Consistency verdicts

- **WHEN** an RT-Thread session enables `RT_USING_MESSAGEQUEUE` and the user runs `rtt check messagequeue` (or `rtt check msgqueue <name>`)
- **THEN** GDR resolves the `msgqueue` object class, emits `Consistency` as `ok` when node counts match, `fail` when counts mismatch, or `skipped` when list pointers are unavailable, alongside `ObjectType`, `Lifetime`, and `NameUnique`

#### Scenario: Healthy mempool FreeCountCheck classifies as ok

- **WHEN** an RT-Thread `mempool` has a free-list count matching `block_free_count` and the user runs `rtt check mempool` or `rtt check`
- **THEN** GDR classifies `FreeCountCheck` as `ok` and never reports it as `fail`

#### Scenario: RT-Thread 3.1.0-3.1.2 shifted enum and missing sender wait list degrade cleanly

- **WHEN** an RT-Thread `3.1.0–3.1.2` or `4.0.0–4.0.1` session lacks `suspend_sender_thread` on `struct rt_messagequeue` and the user runs `rtt check messagequeue`
- **THEN** GDR uses the version-specific `KernelLayout.object_codes` entry and completes `Consistency` and object identity checks without failing on the absent sender list field

### Requirement: FreeRTOS streambuffer check scope parity

When a user or API client invokes `frt check streambuffer [target]` (or alias `sb`) or full-path `frt check` on a FreeRTOS build (`10.3.0–11.3.x`), GDR MUST evaluate `BoundsCheck` for each discovered stream, message, or batching buffer, reporting `ok` for valid ring offsets and non-NULL storage, `fail` for corrupt offsets or NULL storage on a live buffer, and `skipped` for deleted or unreadable buffers.

#### Scenario: Live and deleted stream buffers report accurate BoundsCheck verdicts

- **WHEN** a FreeRTOS build enables `configUSE_STREAM_BUFFERS` with a healthy live buffer, a corrupt buffer whose `xHead >= xLength`, and a deleted static buffer, and the user runs `frt check streambuffer` or `frt check`
- **THEN** GDR reports `BoundsCheck` as `ok` for the healthy buffer, `fail` for the corrupt buffer, and `skipped` for the deleted buffer

#### Scenario: Explicit target selector resolves one stream buffer

- **WHEN** a user runs `frt check streambuffer sb0` or `gdr api check streambuffer sb0`
- **THEN** GDR resolves `sb0` through the shared object reference resolver and reports `BoundsCheck` only for `sb0`
