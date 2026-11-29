# Shared RTOS engine tasks

## 1. Shared command and startup flow

- [x] 1.1 Share command dispatch, watch parsing, completion, and retryable registration.
- [x] 1.2 Share version verdicts and adapter bootstrap while retaining evidence and diagnostics.

## 2. Shared task backtrace flow

- [x] 2.1 Share task context, handler setup, segment construction, and unwind orchestration.
- [x] 2.2 Share compatible scheduler evidence primitives and preserve port-specific policy.

## 3. Verification

- [x] 3.1 Synchronize architecture inventories and audit module ownership and runtime boundaries.
- [x] 3.2 Verify OpenSpec, static and prose checks, unit coverage, and QEMU/GDB smoke lanes.
