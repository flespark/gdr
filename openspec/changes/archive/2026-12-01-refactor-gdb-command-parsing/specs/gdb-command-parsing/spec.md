# GDB command parsing

## Purpose

GDR provides consistent command discovery and argument validation inside GDB
while preserving the syntax used by RTOS users and JSON API clients.

## ADDED Requirements

### Requirement: Structured help for registered commands

GDR SHALL render structured help for registered command paths when users
request help. Help SHALL return to the GDB prompt without invoking the
command handler. An unknown help path SHALL produce a usage diagnostic.

#### Scenario: Help at root or nested command

- **WHEN** a user invokes a command-tree root without arguments, or requests
  help with `help [topic]`, `-h`, or `--help` at a registered command path
- **THEN** GDR SHALL display the matching help topic, including available
  child commands, and SHALL keep GDB usable

#### Scenario: Help for an alias

- **WHEN** a user requests `rtt bt -h` or `frt heap dump --help`
- **THEN** GDR SHALL display help for `backtrace` or `heap dump`,
  respectively, without reading a backtrace or exporting an image

### Requirement: Command completion follows registered arguments

GDR SHALL complete registered commands, existing help topics, and valid
options for the current GDB input position. Where a target accepts a live
object name, GDR SHALL use the adapter's name provider and SHALL return no
target candidates if the provider is unavailable.

#### Scenario: Completion in an incomplete command

- **WHEN** GDB requests completion within a subcommand or after valid
  positional arguments and options
- **THEN** GDR SHALL return matching aliases, options, or targets valid at
  that position without invoking the command handler

### Requirement: Invalid command input leaves session state intact

GDR SHALL issue a command-specific argument diagnostic on malformed input
and return to GDB without dispatching the rejected command or changing
session state.

#### Scenario: Invalid forced initialization or reset

- **WHEN** `gdr init` contains an unknown option, including when
  `--force` is present, or `gdr reset` receives a surplus argument
- **THEN** GDR SHALL report the invalid input without resetting or replacing
  the active adapter and SHALL accept subsequent GDB commands

#### Scenario: Unclosed double quote

- **WHEN** a GDB command contains an unclosed double quote, such as
  `gdr reset"` or `gdr init --force rtthread "4.0.5`
- **THEN** GDR SHALL emit one usage warning and preserve session state.

#### Scenario: Missing or invalid option value

- **WHEN** a command is missing a required argument or receives an invalid
  depth or heap image dimension
- **THEN** GDR SHALL report the offending argument and SHALL neither begin
  the requested inspection nor write an output file. This includes invalid
  repeated dimensions, widths below the default cell size, and
  `gdr api backtrace --out --json`.

### Requirement: Adapter arguments preserve object identity

GDR SHALL preserve each registered route's accepted name, symbol, and address
forms and pass the same target to the adapter for valid input. A target that
violates the route's grammar SHALL receive a usage diagnostic.

#### Scenario: Double-quoted object names

- **WHEN** a user supplies a name with internal whitespace to a detail,
  backtrace, watch, unwatch, check, or object-taking API CLI route
- **THEN** the command SHALL accept the name as one double-quoted argument
  and preserve the exact internal whitespace. An unquoted or single-quoted
  multi-word name SHALL be rejected before object lookup or watch changes.

#### Scenario: Depth option before or after the target

- **WHEN** a user runs `frt bt --max-depth 8 "Tmr Svc"` or
  `frt bt "Tmr Svc" --max-depth=8`, or uses an equivalent watch or
  RT-Thread route
- **THEN** GDR SHALL pass the same target and depth to the handler.
  Completion after `--max-depth 8` followed by a space SHALL support target
  names and SHALL produce a double-quoted candidate for a name containing
  whitespace.

#### Scenario: Kernel configuration determines available object evidence

- **WHEN** a user runs a valid inspection command against RT-Thread 3.1.x or
  4.x with configured IPC, heap, or SMP options, or against FreeRTOS 10.x
  or 11.x with trace, registry, allocation, heap, SMP, or MPU options where
  supported by that kernel
- **THEN** GDR SHALL dispatch to the selected adapter, which SHALL supply
  the configured output and its existing missing-capability diagnostics

#### Scenario: Canonical check scope and exact target

- **WHEN** a user runs `rtt check task worker`, `frt check task "Tmr  Svc"`
  or `rtt check heap extra`
- **THEN** GDR SHALL dispatch canonical scope `thread` for the RT-Thread
  task alias, preserve the FreeRTOS target's spacing, and reject extra
  arguments for a scope that accepts no target.

### Requirement: API transport forwards operation arguments

For a valid `gdr api` invocation, GDR SHALL process the CLI transport
options and pass the remaining operation arguments in order to the API dispatcher.
JSON responses for operation failures SHALL retain the existing schema and error codes.

#### Scenario: Transport and backtrace options

- **WHEN** `gdr api backtrace` receives the backtrace option `--max-depth`
  and a CLI transport option such as `--json` or `--out <path>`
- **THEN** the CLI SHALL forward the depth argument to the API and SHALL
  emit or write the resulting JSON response using the requested transport

#### Scenario: Unknown operation option

- **WHEN** `gdr api backtrace --unknown --json` reaches the API dispatcher
- **THEN** the dispatcher SHALL return its existing coded JSON error to the
  client
