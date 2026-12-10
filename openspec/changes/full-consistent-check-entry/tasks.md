# Tasks

## 1. Core Check Contract, Verdict Classification, and API/CLI Routing

- [ ] 1.1 Add `CheckReport`, `CheckScopeError`, and `RtosAdapter.check_report(scope, target)` to `src/core/adapter.py`, and fix `verdict_severity` to recognize `Consistency` (`ok (...)`, `mismatch: ...`, `N/A (...)`) and `FreeCountCheck: ok (N)` accurately; verify with `uv run pytest tests/unit/core/test_adapter.py`.
- [ ] 1.2 Update `RtosCommandRuntime._command` in `src/core/commands.py` so bare `check` dispatches `"all"` instead of `"system"`, and update `tests/unit/core/test_commands.py`; verify with `uv run pytest tests/unit/core/test_commands.py`.
- [ ] 1.3 Extend `_check_operation` in `src/core/api.py` to accept optional `[scope [target]]` (preserving `GDR_API_SCHEMA_VERSION`, `checks_to_dict` structure, and no-arg `diagnostics_report()` behavior, while mapping `CheckScopeError` and invalid argument counts to `bad_args` and emitting zero progress text); verify with `uv run pytest tests/unit/core/test_api.py`.
- [ ] 1.4 Add `ProgressReporter` in `src/core/printers.py` (delayed `0.5s` default threshold, injectable clock/TTY detection, `gdb.STDERR` + `gdb.flush`, TTY `\r` overwrite + clear before table output, non-TTY plain lines) and unit tests covering fast-silent, TTY, and non-TTY paths; verify with `uv run pytest tests/unit/core/test_printers.py`.

## 2. RT-Thread Full-Path Check, MessageQueue Fix, and Adapter Integration

- [ ] 2.1 Implement `collect_check_report(selected, scope, target, *, on_progress=None)` in `src/rtthread/diagnostics.py` supporting `"all"` (ordered `system`, `heap`, `thread`, enabled IPC classes, `timer` with per-scope `TARGET_ACCESS_ERRORS` isolation and progress callbacks), scope normalization (`"messagequeue"` -> `"msgqueue"`, `"task"` -> `"thread"`), check-only `mailbox`/`messagequeue` validation skipping unneeded slot/payload reads, and updated `_verdict_statuses` for `Consistency` and `FreeCountCheck`; route `render_check` (with `ProgressReporter` for `"all"`) and `RtThreadAdapter.check_report` (silent) through it, and verify with `uv run pytest tests/unit/rtthread/test_diagnostics.py tests/unit/rtthread/test_adapter.py tests/unit/rtthread/test_views.py`.
- [ ] 2.2 Add `CheckScope("all")` and `"msgqueue"` alias on `messagequeue` to `_CHECK_SCOPES` and update `_check_command` usage/help in `src/rtthread/commands.py`; update `tests/unit/rtthread/test_commands.py` and verify with `uv run pytest tests/unit/rtthread/test_commands.py`.

## 3. FreeRTOS Full-Path Check, StreamBuffer Scope, and Adapter Integration

- [ ] 3.1 Implement `streambuffer_checks` (calling `freertos.objects.bounds_check`) and `collect_check_report(selected, scope, target, *, on_progress=None)` in `src/freertos/diagnostics.py` supporting `"all"` (ordered `system` with single `heap_snapshot`, `task`, and single-pass `discover_all` across enabled `queue`, `semaphore`, `mutex`, `timer`, `eventgroup`, `streambuffer` with per-scope `TARGET_ACCESS_ERRORS` isolation and progress callbacks); route `render_checks` (with `ProgressReporter` for `"all"`) and `FreeRtosAdapter.check_report` (silent) through it, and verify with `uv run pytest tests/unit/freertos/test_diagnostics.py tests/unit/freertos/test_adapter.py tests/unit/freertos/test_views.py`.
- [ ] 3.2 Add `CheckScope("all")` and `CheckScope("streambuffer", "streambuffer", ("sb",))` to `_CHECK_SCOPES` and update `_check_command_help` usage/help in `src/freertos/commands.py`; update `tests/unit/freertos/test_commands.py` and verify with `uv run pytest tests/unit/freertos/test_commands.py`.

## 4. Documentation Synchronization

- [ ] 4.1 Regenerate `docs/user/{en,zh}/reference/generated/{rtthread,freertos}.md` via `python3 ci/scripts/gen_docs.py` and update `docs/user/{en,zh}/guides/diagnostics.md` (and `docs/dev/architecture.md` if adapter capability summary changes) to document bare `check` / `check all`, `frt check streambuffer`, and `gdr api check [scope [target]]`; verify with `python3 ci/scripts/gen_docs.py --check`, `python3 ci/checks/docs_gate.py`, `uv run vale`, and `uv run pre-commit run markdownlint --files <changed-md-files>`.

## 5. End-to-End Verification and Quality Gates

- [ ] 5.1 Run full unit suite and coverage gate (`uv run pytest tests/unit --cov` and `uv run python3 ci/checks/coverage_gate.py --coverage-json <path>`) plus `uv run ruff check .`, `uv run ruff format --check .`, and `uv run pyright` to confirm zero regressions and Tier 1/Tier 2 branch coverage compliance.
- [ ] 5.2 Add or update closed-loop QEMU / snapshot integration tests for `rtt check` (`all`, `messagequeue`, `mempool`), `frt check` (`all`, `streambuffer`), and `gdr api check all` in `tests/integration/rtthread/` and `tests/integration/freertos/`, and verify affected lanes via `python3 ci/test.py` (when local QEMU toolchains/fixtures are available).

## Workflow follow-up

- Run `gdr-arch-audit` and `gdr-prose-audit` before finalizing implementation.
- Archive the change without syncing into `openspec/specs/` after review requirements are satisfied.
