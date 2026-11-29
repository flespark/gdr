# Spec Delta

## Purpose

Define the shared behavior of session inspection, output, and adapter
collection while the inferior is halted.

## ADDED Requirements

### Requirement: Isolated GDB session inspection

GDR SHALL resolve target symbols, memory, and macros without resuming the
inferior. A failed query SHALL preserve the caller's source selection and
list size and report the normal unavailable result.

#### Scenario: Macro definition from a different compilation unit

- **WHEN** a supported RT-Thread version probe or FreeRTOS heap probe requires a macro from another compilation unit.
- **THEN** GDR returns the available integer evidence and restores GDB's source context and list size.

#### Scenario: Refresh after replacing an image

- **WHEN** a session resets or loads another image and runs a display or data command.
- **THEN** symbols, macros, raw memory ranges, and source paths describe the current image.

### Requirement: GDB-owned source path inputs

The GDR runtime SHALL resolve display paths using the GDB process working
directory, the loaded ELF path and DWARF source metadata, and local files
reachable from those inputs. It SHALL ignore editor launch configuration
when choosing search roots.

#### Scenario: Editor configuration differs from the GDB session

- **WHEN** an editor launch file specifies a working directory different from GDB's.
- **THEN** the same GDB session and ELF yield the same source path with or without the launch file.

### Requirement: Stable inspection views

GDR SHALL retain command output and JSON envelope fields across supported
kernel configurations. Display paths SHALL follow the GDB-owned source
path inputs. Missing or unreadable data SHALL yield the existing unavailable
values or diagnostic verdicts.

#### Scenario: A command or function encounters an exception

- **WHEN** a target read fails or a command raises an unexpected exception.
- **THEN** the command reports the existing warning or error, the convenience function reports a GDB error, and both honor the debug settings.

#### Scenario: Adapter details on supported kernel configurations

- **WHEN** RT-Thread 3.1.x/4.x or FreeRTOS 10.x/11.x exposes optional IPC objects, task fields, or an allocator selected at compile time.
- **THEN** readable fields have the same values and source locations through terminal and JSON entry points and missing fields retain their existing fallbacks.

#### Scenario: Bounded list and heap diagnostics

- **WHEN** either adapter observes incomplete, corrupt, or unreadable list or heap data.
- **THEN** diagnostics retain their bounded traversal and report the applicable incomplete or corrupt verdict.

### Requirement: Profile-gated unwind evidence

GDR SHALL use bounded decoders and the selected context profile for the
Arm and RISC-V tasks, scheduler stages, and interrupt contexts described
in the adapter boundaries. Unverified evidence SHALL retain the existing
refusal behavior.

#### Scenario: Saved and live contexts on verified configurations

- **WHEN** a backtrace reads a verified Arm integer/FPU context, RT-Thread Armv7-A saved task, or a RISC-V integer context on either adapter.
- **THEN** the same stopped task or core supplies the seed and the report preserves frame order, bounds, and stop reason.

#### Scenario: Refused interruption or unavailable evidence

- **WHEN** a halted handler is outside its verified ISA or fixture coverage or its required registers and stack bytes are unreadable.
- **THEN** GDR returns the applicable refusal instead of guessing a context or moving the inferior.
