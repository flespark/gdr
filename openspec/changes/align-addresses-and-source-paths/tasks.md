# Tasks

## 1. Core address presentation

- [x] 1.1 Give `format_address` an eight-digit floor and move column/block alignment into `align_hex_addresses` and `align_detail_addresses` (including `embedded_prefixes`) in `src/core/formatting.py`; verify with `uv run pytest tests/unit/core/test_formatting.py`.
- [x] 1.2 Derive right alignment from the column kind in `src/core/adapter.py`, store it on `ObjectTable`, and expose `right_align_keys`; verify with `uv run pytest tests/unit/core/test_adapter.py`.
- [x] 1.3 Render tables and backtraces through those two helpers in `src/core/commands.py`; verify with `uv run pytest tests/unit/core/test_commands.py`.

## 2. Adapter detail funnels

- [x] 2.1 Declare the RT-Thread detail address keys in `src/rtthread/views.py` and align every block in `RtThreadAdapter._detail_pairs_for`; verify with `uv run pytest tests/unit/rtthread`.
- [x] 2.2 Declare the FreeRTOS detail address keys in `src/freertos/views.py` and align every block through `detail_object` and `views.detail_table`; verify with `uv run pytest tests/unit/freertos`.

## 3. Source-path shortening

- [x] 3.1 Infer ELF fallback roots in `src/core/source_paths.py`, apply them in `SourcePathResolver`, and count compile units only for `-ffile-prefix-map` detection; verify with `uv run pytest tests/unit/core/test_source_paths.py`.

## 4. Closed-loop verification

- [x] 4.1 Assert zero-padded, right-aligned address columns and normalized backtrace `Source` cells in `tests/integration/rtthread/` and `tests/integration/freertos/`, including a redirected narrow-width capture; run the affected lanes with `python3 ci/test.py` when QEMU toolchains and fixtures are available.
- [x] 4.2 Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, `uv run pytest tests/unit --cov`, `uv run python3 ci/checks/coverage_gate.py --coverage-json <path>`, `uv run vale <changed files>`, and `python3 ci/checks/docs_gate.py`.

## 5. Documentation

- [x] 5.1 Record the presentation contract in `docs/dev/architecture.md`, the test-support helper in `docs/dev/testing.md`, mirrored user-doc updates in `docs/user/{en,zh}/`, and the user-visible change in `CHANGELOG.md`.

## Workflow follow-up

- Run `gdr-arch-audit` and `gdr-prose-audit` before finalizing.
- Archive the change without syncing into `openspec/specs/` after review requirements are satisfied.
