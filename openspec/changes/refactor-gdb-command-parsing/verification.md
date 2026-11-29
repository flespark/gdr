# GDB command validation and OpenSpec comparison

## Initial verification

All 23 QEMU/GDB Smoke lanes passed through `ci/test.py run`. The final
diagnostics command declarations were also checked with the command and API
suites on Cortex-A9 RT-Thread 4.0.5 (43 passed) and MPS2-AN385 FreeRTOS
11.1.0 base (34 passed). The Cortex-A9 RT-Thread 3.1.5 command and API suite
passed 43 tests in the QEMU container with Python 2 and SCons 3 available
for fixture builds. FreeRTOS 10.3.1 passed the targeted `trace-off`,
`static-only`, and `heap-5` lanes.

GDB 12.1 with embedded Python 3.10.12 passed the Cortex-A9 compatibility
lane (67 passed, 49 fixture-dependent skips). Unit coverage was 86.04%
across 3,983 passing tests. VSCode passed 211 tests with one skipped.

## Design and functional comparison

The `gdr-eval-cli-v2` checkout's `refactor-cli-argparse` OpenSpec provided the
comparison scenarios. The updated [GDR specification](specs/gdb-command-parsing/spec.md)
requires double quotes for multi-word object names. The API still receives
tokenized arguments and owns its error codes.

| Area | Evidence |
| --- | --- |
| Routing and help | Each registered path has one cached parser. Native GDB returns identical output for explicit and flag help on watch and heap routes. |
| Lexical rejection | Invalid forced initialization and reset preserve adapter generation, task data and the watch list. An option in place of an output path produces a usage warning. |
| Object selectors | FreeRTOS resolves its timer daemon by double-quoted name. Unquoted multi-word input fails. A quoted name containing two spaces reaches the diagnostic renderer with those spaces. |
| Depth and completion | The timer daemon backtrace is identical with depth before or after the target. Native completion returns valid option spellings. GDB Tab inserts a quoted name after the depth value. |
| Export bounds | Invalid repeated dimensions and widths below a cell's default size are rejected without creating a PNG. |

## Verification of the revised contract

- The full unit suite passed 3,987 tests with 86.07% coverage.
- RT-Thread 4.0.5 Cortex-A9 command and API suite passed 43 tests.
- FreeRTOS 11.1.0 MPS2-AN385 base command and API suite passed 34 tests.
  Six tests require other fixture configurations.
- GDB 16.3.90 with embedded Python 3.13.12 passed the GDB API check and a
  native Tab completion probe. The parser dispatch also ran on Python 3.10.20.
