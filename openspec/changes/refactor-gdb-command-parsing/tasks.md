# GDB command parser tasks

## 1. Shared parser and command model

- [x] 1.1 Implement the RTOS-neutral command definitions and cached Python 3.10 `argparse` parser. Test nested handlers, aliases, exact option matching, missing arguments, and parser exits. Update the architecture and coverage inventories for the parser module.
- [x] 1.2 Connect structured help and GDB completion to the command definitions. Test incomplete commands, aliases, option positions, quoted prefixes, and an unavailable live-name provider without handler dispatch or output from completion.

## 2. Bootstrap commands

- [x] 2.1 Migrate `init`, `probe`, `reset`, and bare-metal `backtrace`. Through the GDB entry point, verify that help and rejected arguments leave the session untouched, valid aliases dispatch, and invalid `init --force` leaves the active adapter registered.
- [x] 2.2 Migrate the `gdr api` transport wrapper. Compare ordered operation arguments, compact and pretty output, quoted file paths, and coded errors with the Phase 2 contracts. Verify that VS Code initialization and convenience-function transport decode the same JSON responses.

## 3. RTOS command trees

- [x] 3.1 Migrate both adapters' listing, detail, check, watch, unwatch, backtrace, and heap routes. Test object name spacing, argument rejection, watch labels, accepted depth and image dimensions, and rejection without file output.
- [x] 3.2 Verify native GDB alias registration and retry, nested help, and live completion for both adapters. Remove superseded parser and completion branches. Regenerate command references if the help definitions change and document the new help and rejection behavior in the owning user docs and changelog.

## 4. Integration and baseline evaluation

- [x] 4.1 Run the architecture audit, strict OpenSpec validation, static and prose gates, unit coverage, GDB 12 compatibility checks, and the QEMU/GDB Smoke matrix. Add targeted checks for RT-Thread 3.1.x and FreeRTOS 10.x and config variants missing from Smoke.
- [x] 4.2 Evaluate current design and functional coverage against the OpenSpec in `~/Project/gdr-eval-cli-v2`.

## 5. Review findings and quoted object selectors

- [x] 5.1 Move shared parsing, registration and bootstrap routes into `core/cli.py`. Resolve each route once and share its arguments with completion.
- [x] 5.2 Require double quotes for multi-word selectors, preserve whitespace, accept depth flags on either side and reject invalid arguments before session changes, target inspection or file output.
- [x] 5.3 Unify nested help and native completion, pass canonical check scope and exact target to diagnostics, and share backtrace depth validation with the API.
- [x] 5.4 Update architecture and user documentation, regenerate command references, and verify parsing, completion and side effects through unit tests and native GDB.
