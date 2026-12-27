# Spec Delta

## Purpose

Defines orthogonal GCC optimization and toolchain configuration across the CLI, fixture builders, cache layout, integration loader, and standing optimization matrix so any supported live firmware lane builds and runs cleanly under explicit optimization levels.

## ADDED Requirements

### Requirement: Orthogonal CLI optimization and toolchain options

`ci/test.py` `doctor`, `build`, `run`, and `matrix` MUST accept an orthogonal `--opt` option (`O0`, `Og`, `O2`, `O3`, `Os`, `Ofast`, with or without leading `-`) and an optional `--toolchain` directory override, independent of the fixture config `variant`. Invalid optimization levels or `--opt` on non-optimizable lanes (`snapshot`, `eh-frame`) MUST exit non-zero before creating cache directories or invoking compilers.

#### Scenario: Selecting an explicit optimization level on any live lane

- **WHEN** a caller invokes `python3 ci/test.py build freertos microbit 11.1.0 full --opt O2` or `python3 ci/test.py run rtthread cortex-a9 4.0.5 --opt Os`
- **THEN** `ci/testing/matrix.py` resolves the pure config variant (`full` or `""`) paired with `opt="O2"` or `opt="Os"` and passes `--opt-level -O2` or `--opt-level -Os` to the owning firmware builder

#### Scenario: Rejecting optimization flags on non-optimizable lanes

- **WHEN** a caller invokes `python3 ci/test.py build freertos mps2-an521 11.1.0 snapshot --opt Os` or `python3 ci/test.py build bare qemu-virt-rv64 none eh-frame --opt O2`
- **THEN** `ci/test.py` exits non-zero with a clear diagnostic and does not build or write cache files

### Requirement: Baseline-preserving orthogonal fixture cache layout

Fixtures built without `--opt` and without a custom `--toolchain` MUST retain the cache path `ci/.cache/fixtures/<rtos>/<target>/<version>[/<variant>]/`. Fixtures built with an explicit `--opt` MUST publish into an isolated `opt-<level>/` subdirectory under that lane (and `tc-<slug>/` when a custom `--toolchain` is set), and `tests/support/loader.py` MUST resolve `IntegrationSpec.fixture_dir()` from pure `GDR_FIXTURE_VARIANT` and `GDR_OPT_LEVEL` without suffix parsing.

#### Scenario: Baseline and optimized builds coexist in the cache

- **WHEN** `freertos/mps2-an385/11.1.0/full` is built at default optimization and again with `--opt Os`
- **THEN** the baseline ELF publishes to `ci/.cache/fixtures/freertos/mps2-an385/11.1.0/full/freertos.elf`, the `-Os` ELF publishes to `ci/.cache/fixtures/freertos/mps2-an385/11.1.0/full/opt-Os/freertos.elf`, and `tests/support/loader.py` maps each run to its exact ELF

### Requirement: Builder optimization flag support across all RT-Thread and FreeRTOS boards

Both `ci/fixture/freertos/build.sh` and `ci/fixture/rtthread/build.sh` MUST accept `--opt-level <FLAG>` directly without parsing variant suffixes. `ci/fixture/rtthread/build.sh` MUST update optimization flags across both custom `gdr-*` BSP `rtconfig.py` files and upstream `cortex-a9` and `rv64` BSP `rtconfig.py` files so the compiled DWARF producer records the requested flag.

#### Scenario: RT-Thread upstream and custom BSPs compile with requested optimization

- **WHEN** `ci/fixture/rtthread/build.sh` is invoked with `--opt-level -O2` for `cortex-a9`, `rv64`, or `mps2-an385`
- **THEN** the builder rewrites the BSP `rtconfig.py` optimization flag to `-O2` without mutating patch series or baseline config selection

### Requirement: Expanded standing GCC optimization matrix

The standing `opt` matrix group (`freertos-opt` + `rtthread-opt`) MUST cover Armv6-M (`microbit`), Armv7-M (`mps2-an385`), Armv7E-M FPU (`mps2-an386`), Armv8-M Mainline FPU (`mps2-an505`), Armv7-A (`cortex-a9`), RV32 (`rv32` / `qemu-virt-rv32`), and RV64 (`rv64` / `qemu-virt-rv64`), exercising both `-Os` and `-O2` across RT-Thread and FreeRTOS (plus empirically verified `-Ofast` lanes).

#### Scenario: Listing the opt matrix exposes cross-ISA orthogonal lanes

- **WHEN** a caller runs `python3 ci/test.py list opt`
- **THEN** the output lists orthogonal `.../opt-<level>` lane keys spanning Armv6-M, Armv7-M, Armv7E-M FPU, Armv8-M Mainline FPU, Armv7-A, RV32, and RV64 across both RT-Thread and FreeRTOS
