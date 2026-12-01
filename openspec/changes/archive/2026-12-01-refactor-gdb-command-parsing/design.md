# GDB command parser design

## Context

[The proposal](proposal.md) starts from the Phase 2 command runtime.
`core/commands.py` builds command and watch lookup tables from each adapter's
`HelpTree`. `gdr.py` dispatches bootstrap commands separately and tokenizes
them with `gdb.string_to_argv`. `core/api.py` defines the operation arguments
and JSON error responses for both CLI and convenience-function callers.

## Goals / Non-Goals

Use one bounded command model for parser construction, in-GDB help, and
completion. Keep the GDB entry and alias registration lifecycle, adapter
evidence readers, and JSON transports in their current layers.

## Decisions

1. **Resolve the path once and parse its arguments.** An explicit command tree
   maps registered names and aliases to handlers. Each route owns a cached
   Python 3.10 `argparse` parser with exact options and non-exiting errors.
   This avoids repeating route selection through argparse subparsers and
   exposing Python attributes through automatic discovery.
   [Python Fire guide](https://google.github.io/python-fire/guide/)

2. **Put GDB command plumbing in `core/cli.py`.** The shared lexer, registration
   wrapper, bootstrap route declarations, transport extraction, help and
   completion live there. The entry point supplies bootstrap handlers and
   RTOS registration callbacks. Adapters supply their own command topics,
   renderers and live object providers. Diagnostic scopes explicitly declare
   target support and aliases and pass canonical scope and exact target to
   the renderer.

3. **Tokenize GDB command input once.** The same lexer serves execution and
   completion. A whitespace-containing object name is one double-quoted
   argument, with whitespace preserved. Single quotes within a bare name
   are literal. Place `--` before an operand that starts with a dash.
   Single or double quotes can group an output path. Double quotes can
   follow an option's equals sign for a quoted value. Reject unclosed
   quotes before dispatch. Each RTOS backtrace route accepts one optional
   target with depth on either side. `--` terminates options. Splitting and rejoining raw targets
   would lose object identity and make flag boundaries ambiguous.

4. **Delegate operation arguments to the API.** `gdr api` extracts `--json` and
   `--out <path>` and forwards other arguments in order. A missing or
   option-like bare path is a transport error. API callers supply already
   tokenized arguments, and the API retains coded errors and their existing
   precedence. CLI and API share the backtrace depth default and bounds.
   Heap dimensions validate each occurrence and compare effective defaults
   before calling the renderer.

5. **Use matching help and completion contracts.** Registered nested routes
   have structured topics with usage and aliases. Both help request forms
   render the same topic. Completion interprets partial input from the same
   route arguments, consults target providers only for target candidates, and
   returns replacements for GDB's current word.

## Risks / Trade-offs

- The double-quote rule changes interactive commands that formerly accepted
  unquoted multi-word names. User guides, command reference examples, and
  completion teach the same spelling. Typed API callers keep passing the
  original name as one argument.
- The grammar applies to every supported adapter configuration. Command
  checks cover both RTOS families before renderer handoff, while QEMU/GDB
  fixtures cover kernel-specific reads and output.

## Migration Plan

Rename the parser to `core/cli.py` and migrate bootstrap registration and
transport there. Migrate both adapter trees together and regenerate command
references. Verify each design and functional scenario against the OpenSpec
comparison, with real GDB probes for diagnostics, help, session or file side
effects and complete candidate lines.
