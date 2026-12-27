# RT-Thread Adapter Reference

RT-Thread version verification, ISA scope, subsystem probing, and probed heap
managers. Cross-RTOS adapter contracts live in
[`rtos-adapter.md`](../rtos-adapter.md); RT-Thread backtrace matrices and port
exclusions live in [`backtrace/rtthread.md`](../backtrace/rtthread.md);
RT-Thread firmware fixtures live in
[`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md).

## Version and ISA Scope

Accepts versions `3.1.0–3.1.5` and `4.0.0–4.1.1` across Armv6-M, Armv7-M,
Armv7E-M, Armv8-M Mainline, Armv7-A, RV32, and RV64: `3.1.x`
covers Armv7-A (`cortex-a9`, where `ObjectType` `Null` exists only prior to
`3.1.3`) and lacks verified saved-context unwinding beyond saved-PC projection
or RV64 support; `4.0.x–4.1.1` cover Armv6-M/Armv7-M/Armv7E-M/Armv8-M
Mainline/Armv7-A, RV32 (`4.0.5`), and RV64 (`4.0.4–4.1.1`). Armv8-M Baseline is
unsupported.

GCC `-Os`, `-O2`, and `-O3` builds are supported with
`-fno-lto -g3 -gdwarf-4 -funwind-tables` (see
[`backtrace.md`](../backtrace.md#recommended-build-options)); closed-loop
cross-ISA optimization lanes (`-Os`/`-O2`/`-Ofast`) are tracked in
[`testing.md`](../testing.md#rt-thread-testsintegrationrtthread) and built via
[`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md#build-dependencies-and-overrides).

## Subsystem and Version Probing

Subsystem probing checks init, dynamic-creation, and lookup APIs alongside
guarded kernel DWARF structs and SMP thread/CPU markers so `--gc-sections`
builds that omit `rt_*_init` or `rt_cpu_index` retain their tables and
`rtt check` diagnostics without false positives on disabled subsystems.

Version verification checks explicit `X.Y.Z` input against the supported ranges,
confirms target presence via RT-Thread core symbols (overridable only with
`--allow-unverified`), and probes target version constants in `rt_thread_init`'s
compilation unit (`RT_VERSION`/`RT_SUBVERSION`/`RT_REVISION` triplet first to
cover `3.1.x`, then packed-hex/decimal `RT_VER_NUM`, `RTTHREAD_VERSION`, or
`gdr_rtthread_version_num`). Any detected mismatch refuses initialization
(`version_mismatch`); if markers match without exported version macros,
`gdr probe` reports `undetected` and `gdr init` accepts the user version with an
unverified-version warning.

## Probed Heap Managers

Because `small_mem`, `slab`, and `memheap` use distinct block headers, heap
walks dispatch from the probed heap manager type and render missing counters as
`N/A` rather than `0`.

## Related References

- [`rtos-adapter.md`](../rtos-adapter.md) — RTOS-agnostic adapter protocol, layout metadata, and object reference resolution.
- [`backtrace/rtthread.md`](../backtrace/rtthread.md) — RT-Thread backtrace matrix and port exclusions.
- [`ci/fixture/rtthread/README.md`](../../../ci/fixture/rtthread/README.md) — RT-Thread QEMU targets, build options, and compiler overrides.
