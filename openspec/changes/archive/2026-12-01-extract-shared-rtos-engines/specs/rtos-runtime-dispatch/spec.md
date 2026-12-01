# RTOS runtime dispatch

## ADDED Requirements

### Requirement: Adapter command grammar

GDR SHALL dispatch commands using the selected adapter's help metadata and
object name grammar. Invalid input SHALL report usage without leaving GDB.

#### Scenario: Object name spacing

- **WHEN** a user supplies a FreeRTOS detail or watch target with an internal space
- **THEN** dispatch SHALL pass the complete target to the adapter

#### Scenario: RT-Thread requires one object token

- **WHEN** a user supplies multiple object-name tokens to an RT-Thread detail or watch command
- **THEN** dispatch SHALL report usage without registering a watch or rendering details

#### Scenario: Kernel configuration controls inspection

- **WHEN** a user inspects RT-Thread 3.1.x or 4.x with a configured IPC or heap manager, or FreeRTOS 10.x or 11.x with an SMP, MPU, trace, allocation, or heap configuration
- **THEN** the command SHALL use the selected layout and adapter collectors and SHALL retain their diagnostics for unavailable objects

### Requirement: Evidence-gated registration

GDR SHALL verify the explicit adapter and version before activation. It SHALL
publish the active session only after all registration steps succeed.

#### Scenario: Conflicting exported version

- **WHEN** the adapter detects a target version that differs from the requested version
- **THEN** initialization SHALL report a version mismatch even with `--allow-unverified`

#### Scenario: Missing target evidence

- **WHEN** no presence marker matches and there is no version conflict
- **THEN** initialization SHALL refuse registration unless `--allow-unverified` is present, in which case it SHALL record the override in the verdict

#### Scenario: Partial command registration

- **WHEN** GDB accepts the adapter command and fails to install its alias
- **THEN** the session SHALL remain inactive and a retry SHALL resume alias registration

### Requirement: Bounded adapter task unwind

GDR SHALL unwind task frames within adapter-proven stack segments and SHALL
report a bounded stop when required owner, ISA, or frame evidence is missing.
The supported and excluded execution contexts are defined in the RT-Thread
and FreeRTOS matrices under `docs/dev/boundaries/`.

#### Scenario: Proven task or handler context

- **WHEN** a supported adapter and ISA provides a proven saved, live, unstarted, scheduler, IRQ, trap, or fault context
- **THEN** GDR SHALL report the seed origin, stack ownership, frames and stop reason from that context

#### Scenario: Unsupported execution context

- **WHEN** a task is live on another core, a port excludes fault recovery, or a trap lacks independently proven exception state
- **THEN** GDR SHALL report the adapter's refusal without fabricating a task frame
