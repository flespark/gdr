"""GDB-facing task, pre-scheduler, and live backtraces."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Generic, Protocol, TypeVar

from ..elf import (
    Arch,
    Cpu,
    ElfImage,
    Reader,
    cpu_of,
    is_clone_symbol,
    resolve_symbol_or_elf,
)
from ..formatting import SourceLoc
from ..gdb_bridge import (
    linker_symbol_address,
    loaded_object_path,
    lookup_symbol_at,
    read_bytes,
    source_location_at,
)
from ..presentation import BacktraceReport, build_backtrace_report
from ..stack_frame_parser import StackContextSelection
from .unwind import (
    SeedFrame,
    UnwindFrame,
    UnwindMetadata,
    UnwindResult,
    unwind_chain,
)
from .unwind_segments import (
    ExceptionDetector,
    ExceptionHook,
    SegmentTransition,
    StackSegment,
    TransitionGuard,
)

if TYPE_CHECKING:
    from .unwind_arm import ArmHandlerSetup, FaultPrecision
    from .unwind_riscv import RiscvTrapSetup

try:
    import gdb
except ImportError:
    gdb = None  # type: ignore[assignment]

_boot_metadata_cache: tuple[str, tuple[Cpu, UnwindMetadata | None]] | None = None


def reset_boot_metadata_cache() -> None:
    """Drop cached ELF CPU/metadata used by RTOS-agnostic live backtraces."""
    global _boot_metadata_cache
    _boot_metadata_cache = None


def cached_unwind_metadata(
    adapter: Any,
    *,
    path_reader: Callable[[], str | None] = loaded_object_path,
) -> UnwindMetadata | None:
    """Parse the loaded image's unwind tables once per ELF path."""
    path = path_reader()
    if path is None:
        return None
    cache = getattr(adapter, "_unwind_cache", None)
    if cache is not None and cache[0] == path:
        return cache[1]
    elf = ElfImage.from_path(path)
    metadata = UnwindMetadata.from_elf(elf) if elf is not None else None
    adapter._unwind_cache = (path, metadata)
    return metadata


def _boot_image_info(
    *,
    path_reader: Callable[[], str | None] = loaded_object_path,
) -> tuple[str | None, Cpu | None, UnwindMetadata | None]:
    global _boot_metadata_cache
    path = path_reader()
    if path is None:
        return None, None, None
    if _boot_metadata_cache is not None and _boot_metadata_cache[0] == path:
        cpu, metadata = _boot_metadata_cache[1]
        return path, cpu, metadata
    elf = ElfImage.from_path(path)
    if elf is None:
        return path, None, None
    cpu = cpu_of(elf)
    metadata = UnwindMetadata.from_elf(elf)
    _boot_metadata_cache = (path, (cpu, metadata))
    return path, cpu, metadata


def live_seed_detail(
    arch: str,
    isa: str | None = None,
    *,
    root_pc: int | None = None,
    require_exception_registers: bool = True,
    gdb_module: Any = None,
    snapshot_reader: Callable[[], tuple[Any, str]] | None = None,
) -> tuple[SeedFrame | None, str]:
    """Read the selected core's live registers without driving the target.

    ``isa`` is the selected profile evidence. A live handler seed requires it
    so architecture-specific exception-number rules are applied only to the
    matching profile; an unknown profile is refused rather than assumed.
    """
    active_gdb = gdb if gdb_module is None else gdb_module
    if arch.startswith("arm"):
        from .unwind_arm import arm_live_seed_detail

        return arm_live_seed_detail(
            isa,
            root_pc=root_pc,
            require_exception_registers=require_exception_registers,
            gdb_module=active_gdb,
            snapshot_reader=snapshot_reader,
        )
    from .unwind_riscv import riscv_live_seed_detail

    return riscv_live_seed_detail(isa, root_pc=root_pc, gdb_module=active_gdb)


@dataclass(frozen=True)
class SchedulerHandlerContext:
    """Live handler MSP frame context captured at a verified scheduler stage."""

    pc: int
    sp: int
    registers: dict[int, int]
    exception_number: int
    exception_bounds: tuple[int, int]
    return_pc: int | None
    stage_name: str
    transition_value: int


def build_arm_scheduler_handler(
    snapshot: Any,
    *,
    stage_name: str,
    bounds: tuple[int, int],
    return_pc: int | None = None,
) -> SchedulerHandlerContext:
    """Capture active ARM M-profile handler MSP state for scheduler-stage unwinding."""
    from .unwind_arm import XPSR_IPSR_MAX_MASK

    lr_val = snapshot.registers.get(14, 0) & 0xFFFFFFFF
    exc_value = (
        lr_val
        if lr_val
        in (0xFFFFFFE1, 0xFFFFFFE9, 0xFFFFFFED, 0xFFFFFFF1, 0xFFFFFFF9, 0xFFFFFFFD)
        else 0xFFFFFFFD
    )
    return SchedulerHandlerContext(
        pc=snapshot.pc & ~1,
        sp=snapshot.sp,
        registers=dict(snapshot.registers),
        exception_number=snapshot.xpsr & XPSR_IPSR_MAX_MASK,
        exception_bounds=bounds,
        return_pc=return_pc,
        stage_name=stage_name,
        transition_value=exc_value,
    )


def unwind_scheduler_stage(
    handler: SchedulerHandlerContext,
    *,
    task_seed: SeedFrame,
    task_segment: StackSegment,
    metadata: UnwindMetadata | None,
    read: Reader,
    max_depth: int,
    allow_frame_pointer: bool = True,
    evidence: str = "",
    unwinder: Callable[..., UnwindResult] = unwind_chain,
    task_segments: tuple[StackSegment, ...] | None = None,
    task_current_segment: str | None = None,
    exception_detector: ExceptionDetector | None = None,
    exception_hook: ExceptionHook | None = None,
    exception_guard: TransitionGuard | None = None,
    stkalign: bool = True,
) -> UnwindResult:
    """Unwind active scheduler handler frame(s) and bridge into the task stack."""
    exception_segment = StackSegment(
        ident=f"exception:{handler.exception_number}",
        owner=f"exception:{handler.exception_number}",
        low=handler.exception_bounds[0],
        high=handler.exception_bounds[1],
        source="scheduler-msp",
        stack="main",
        kind="exception",
    )
    seed_segments = task_segments if task_segments is not None else (task_segment,)
    seed_segment_id = (
        task_current_segment if task_current_segment is not None else task_segment.ident
    )
    segments: tuple[StackSegment, ...] = (*seed_segments, exception_segment)
    if max_depth <= 0:
        return UnwindResult(
            (),
            "max-depth",
            False,
            True,
            task_seed.source,
            "seed",
            segments=segments,
        )
    if handler.return_pc is None:
        if (
            handler.pc <= 0
            or (metadata is not None and not metadata.elf.is_code(handler.pc))
            or not exception_segment.contains(handler.sp, 0)
        ):
            return UnwindResult(
                (),
                "seed-pc-outside-code"
                if handler.pc <= 0
                or (metadata is not None and not metadata.elf.is_code(handler.pc))
                else "seed-stack-underflow",
                False,
                False,
                task_seed.source,
                "seed",
                segments=segments,
            )
        handler_frames: tuple[UnwindFrame, ...] = (
            UnwindFrame(0, handler.pc, "seed", segment=exception_segment.ident),
        )
        handler_method = "seed"
    else:
        handler_seed = SeedFrame(
            pc=handler.pc,
            sp=handler.sp,
            regs=dict(handler.registers),
            source="current",
            root_pc=handler.return_pc,
            root_reason="scheduler-switch-return",
        )
        handler_result = unwinder(
            handler_seed,
            metadata,
            read=read,
            max_depth=max_depth,
            stack_low=handler.exception_bounds[0],
            stack_high=handler.exception_bounds[1],
            allow_frame_pointer=allow_frame_pointer,
            segments=(exception_segment,),
            current_segment=exception_segment.ident,
        )
        if not handler_result.complete:
            return UnwindResult(
                frames=handler_result.frames,
                stop_reason=handler_result.stop_reason,
                complete=False,
                truncated=handler_result.truncated,
                seed_source=task_seed.source,
                method=handler_result.method,
                segments=segments,
                transitions=handler_result.transitions,
            )
        handler_frames = handler_result.frames
        handler_method = (
            handler_result.frames[1].method
            if len(handler_result.frames) > 1
            else handler_result.method
        )

    remaining = max_depth - len(handler_frames)
    if remaining <= 0:
        return UnwindResult(
            frames=handler_frames,
            stop_reason="max-depth",
            complete=False,
            truncated=True,
            seed_source=task_seed.source,
            method=handler_method,
            segments=segments,
        )

    task_result = unwinder(
        task_seed,
        metadata,
        read=read,
        max_depth=remaining,
        stack_low=task_segment.low,
        stack_high=task_segment.high,
        allow_frame_pointer=allow_frame_pointer,
        segments=seed_segments,
        current_segment=seed_segment_id,
        exception_detector=exception_detector,
        exception_hook=exception_hook,
        exception_guard=exception_guard,
        stkalign=stkalign,
    )
    if not task_result.frames:
        return UnwindResult(
            frames=handler_frames,
            stop_reason=task_result.stop_reason,
            complete=False,
            truncated=task_result.truncated,
            seed_source=task_seed.source,
            method=handler_method,
            segments=segments,
        )
    offset = len(handler_frames)
    first_task = task_result.frames[0]
    bridged_first = UnwindFrame(
        index=offset,
        pc=first_task.pc,
        method="exception",
        lookup_pc=first_task.pc,
        segment=first_task.segment or seed_segment_id,
        evidence=first_task.evidence,
    )
    tail_frames = tuple(
        replace(frame, index=offset + frame.index) for frame in task_result.frames[1:]
    )
    transition = SegmentTransition(
        from_segment=exception_segment.ident,
        to_segment=seed_segment_id,
        method="exception",
        source=f"scheduler-{handler.stage_name}",
        pc=first_task.pc,
        sp=task_seed.sp,
        value=handler.transition_value,
        exact_pc=True,
        evidence=evidence,
    )
    return UnwindResult(
        frames=(*handler_frames, bridged_first, *tail_frames),
        stop_reason=task_result.stop_reason,
        complete=task_result.complete,
        truncated=task_result.truncated,
        seed_source=task_seed.source,
        method="exception",
        segments=segments,
        transitions=(transition, *task_result.transitions),
    )


def unwind_task_or_scheduler_stage(
    seed: SeedFrame,
    metadata: UnwindMetadata | None,
    *,
    read: Reader,
    max_depth: int,
    stack_low: int,
    stack_high: int,
    scheduler_handler: SchedulerHandlerContext | None,
    segments: tuple[StackSegment, ...] | None,
    current_segment: str | None,
    allow_frame_pointer: bool = True,
    exception_detector: Any = None,
    exception_hook: Any = None,
    exception_guard: Any = None,
    stkalign: bool = True,
    evidence: str = "",
    unwinder: Callable[..., UnwindResult] = unwind_chain,
) -> UnwindResult:
    """Dispatch task unwind either through a live scheduler handler bridge or directly."""
    if scheduler_handler is not None and segments is not None:
        return unwind_scheduler_stage(
            scheduler_handler,
            task_seed=seed,
            task_segment=segments[0],
            metadata=metadata,
            read=read,
            max_depth=max_depth,
            allow_frame_pointer=allow_frame_pointer,
            evidence=evidence,
            unwinder=unwinder,
            task_segments=segments,
            task_current_segment=current_segment,
            exception_detector=exception_detector,
            exception_hook=exception_hook,
            exception_guard=exception_guard,
            stkalign=stkalign,
        )
    return unwinder(
        seed,
        metadata,
        read=read,
        max_depth=max_depth,
        stack_low=stack_low,
        stack_high=stack_high,
        allow_frame_pointer=allow_frame_pointer,
        segments=segments,
        current_segment=current_segment,
        exception_detector=exception_detector,
        exception_hook=exception_hook,
        exception_guard=exception_guard,
        stkalign=stkalign,
    )


def selected_core(gdb_module: Any) -> int:
    """Return the selected GDB thread's zero-based core index, or zero."""
    if gdb_module is not None:
        try:
            thread = gdb_module.selected_thread()
            if thread is not None and (number := int(thread.num)) >= 1:
                return number - 1
        except (gdb_module.error, AttributeError, RuntimeError, TypeError, ValueError):
            pass
    return 0


def read_armv8m_regs(gdb_module: Any) -> tuple[int | None, int | None]:
    """Read PSPLIM and CONTROL together from the selected GDB frame."""
    if gdb_module is not None:
        try:
            frame = gdb_module.newest_frame()
            return int(frame.read_register("psplim")), int(
                frame.read_register("control")
            )
        except (
            KeyError,
            gdb_module.error,
            AttributeError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            pass
    return None, None


class TaskIdentity(Protocol):
    name: str
    address: int


_Task = TypeVar("_Task", bound=TaskIdentity)


def stop_report(
    task: TaskIdentity | None,
    architecture: str,
    abi: str | None,
    max_depth: int,
    reason: str,
    message: str,
    *,
    source: str = "current",
    bounds: str = "recorded",
    target: str = "",
    address: int | None = None,
) -> BacktraceReport:
    """Describe a refused unwind without emitting any frames."""
    return BacktraceReport(
        task=(task.name or target) if task is not None else target,
        address=address
        if address is not None
        else (task.address if task is not None else 0),
        architecture=architecture,
        method="none",
        source=source,
        complete=False,
        stop_reason=reason,
        truncated=False,
        max_depth=max_depth,
        bounds=bounds,
        frames=[],
        messages=[message],
        abi=abi,
    )


@dataclass(frozen=True, kw_only=True)
class TaskUnwindContext(Generic[_Task]):
    """Task identity, verified stack bounds, and image evidence for one unwind."""

    task: _Task
    target: str
    selection: StackContextSelection
    low: int
    high: int
    metadata: UnwindMetadata | None
    max_depth: int
    bounds: str = "recorded"

    @property
    def architecture(self) -> str:
        return self.selection.isa or "unknown"

    @property
    def stop_source(self) -> str:
        return "current"

    def stop(
        self, reason: str, message: str, *, source: str | None = None
    ) -> BacktraceReport:
        """Report the task and evidence available at a refused unwind step."""
        return stop_report(
            self.task,
            self.architecture,
            self.selection.abi,
            self.max_depth,
            reason,
            message,
            source=self.stop_source if source is None else source,
            bounds=self.bounds,
            target=self.target,
        )

    def task_segment(self, *, owner: str | None = None) -> StackSegment:
        """Build the process segment from the task's recorded stack bounds."""
        return StackSegment(
            ident=f"task:{self.task.address:#x}",
            owner=self.task.name if owner is None else owner,
            low=self.low,
            high=self.high,
            source="task-recorded",
            stack="process",
            kind="task",
        )


@dataclass(frozen=True)
class HandlerSetup:
    """Validated seed, segments, and transition callbacks for a task unwind."""

    seed: SeedFrame
    fault: FaultPrecision | None
    segments: tuple[StackSegment, ...] | None = None
    current_segment: str | None = None
    detector: ExceptionDetector | None = None
    hook: ExceptionHook | None = None
    guard: TransitionGuard | None = None
    stkalign: bool = True
    metadata: UnwindMetadata | None = None
    scheduler_handler: SchedulerHandlerContext | None = None

    @classmethod
    def process_stack(
        cls,
        seed: SeedFrame,
        fault: FaultPrecision | None,
        segment: StackSegment,
        metadata: UnwindMetadata | None,
        scheduler_handler: SchedulerHandlerContext | None = None,
    ) -> HandlerSetup:
        """Start on a proven task segment, optionally through a scheduler frame."""
        return cls(
            seed,
            fault,
            (segment,),
            segment.ident,
            metadata=metadata,
            scheduler_handler=scheduler_handler,
        )

    @classmethod
    def exception_stack(
        cls,
        setup: ArmHandlerSetup | RiscvTrapSetup,
        task_segment: StackSegment,
        metadata: UnwindMetadata | None,
        *,
        stkalign: bool = True,
    ) -> HandlerSetup:
        """Start on the exception segment and retain the task transition hooks."""
        return cls(
            seed=setup.seed,
            fault=setup.fault,
            segments=(task_segment, setup.exception_segment),
            current_segment=setup.exception_segment.ident,
            detector=setup.exception_detector,
            hook=setup.exception_hook,
            guard=setup.exception_guard,
            stkalign=stkalign,
            metadata=metadata,
        )


def task_exit_root(seed: SeedFrame, exit_pc: int | None) -> SeedFrame:
    """Use a proven task-exit PC as the root of a started task's unwind."""
    if seed.source == "unstarted" or exit_pc is None:
        return seed
    return replace(seed, root_pc=exit_pc, root_reason="task-exit")


def unwind_task_report(
    ctx: TaskUnwindContext,
    handler: HandlerSetup,
    *,
    read: Reader,
    symbol_lookup: Callable[[int], str | None],
    source_lookup: Callable[[int], SourceLoc | None],
    unwinder: Callable[..., UnwindResult],
    evidence: str | None = None,
    allow_frame_pointer: bool = True,
    messages: Sequence[str] = (),
) -> BacktraceReport:
    """Run the bounded task driver and symbolize only the recovered frames."""
    result = unwind_task_or_scheduler_stage(
        handler.seed,
        handler.metadata,
        read=read,
        max_depth=ctx.max_depth,
        stack_low=ctx.low,
        stack_high=ctx.high,
        scheduler_handler=handler.scheduler_handler,
        allow_frame_pointer=allow_frame_pointer,
        segments=handler.segments,
        current_segment=handler.current_segment,
        exception_detector=handler.detector,
        exception_hook=handler.hook,
        exception_guard=handler.guard,
        stkalign=handler.stkalign,
        evidence=evidence or "",
        unwinder=unwinder,
    )
    return build_backtrace_report(
        task=ctx.task.name or ctx.target,
        address=ctx.task.address,
        architecture=ctx.architecture,
        abi=ctx.selection.abi,
        source=handler.seed.source,
        bounds=ctx.bounds,
        max_depth=ctx.max_depth,
        result=result,
        metadata=handler.metadata,
        symbol_lookup=symbol_lookup,
        source_lookup=source_lookup,
        initial_messages=messages,
        fault=handler.fault,
    )


def arm_boot_state(
    isa: str | None,
    *,
    metadata: UnwindMetadata | None = None,
    scheduler_symbols: frozenset[str] = frozenset(),
    snapshot_reader: Callable[[], tuple[Any, str]] | None = None,
    gdb_module: Any = None,
) -> str:
    """Classify an ARM M-profile stop as ``scheduler-symbol``, ``pre-first-task``, or ``other``."""
    if isa not in (
        "armv6-m",
        "armv7-m",
        "armv7e-m",
        "armv8-m.baseline",
        "armv8-m.mainline",
    ):
        return "other"
    from .unwind_arm import XPSR_IPSR_MAX_MASK, arm_snapshot

    active_gdb = gdb if gdb_module is None else gdb_module
    snapshot, _reason = (
        snapshot_reader()
        if snapshot_reader is not None
        else arm_snapshot(gdb_module=active_gdb)
    )
    if snapshot is None:
        return "other"
    if metadata is not None and scheduler_symbols:
        symbol = metadata.elf.function_containing(snapshot.pc & ~1)
        if symbol is not None and (
            symbol.name in scheduler_symbols
            or any(is_clone_symbol(symbol.name, base) for base in scheduler_symbols)
        ):
            return "scheduler-symbol"
    if (
        not (snapshot.xpsr & XPSR_IPSR_MAX_MASK)
        and snapshot.msp > 0
        and snapshot.sp == snapshot.msp
        and snapshot.psp <= 0
    ):
        return "pre-first-task"
    return "other"


def _resolve_boot_riscv_bounds(
    *,
    seed: SeedFrame,
    elf: ElfImage | None,
    hart_id: int,
    symbol_lookup: Callable[[str], int | None],
    extra_irq_stack_top_symbols: tuple[str, ...],
) -> tuple[int, int, str] | None:
    from .unwind_arm import MAX_INFERRED_IRQ_STACK_BYTES
    from .unwind_riscv import resolve_riscv_irq_stack_bounds_detail

    bounds = resolve_riscv_irq_stack_bounds_detail(
        symbol_lookup=symbol_lookup,
        elf=elf,
        hart_id=hart_id,
    )
    if bounds is not None:
        return bounds
    for name in (
        "_stack_top",
        "_estack",
        "__stack_end__",
        *extra_irq_stack_top_symbols,
    ):
        top = resolve_symbol_or_elf(name, symbol_lookup, elf)
        if (
            top is not None
            and 0 < seed.sp <= top
            and top - seed.sp <= MAX_INFERRED_IRQ_STACK_BYTES
        ):
            return seed.sp, top, f"sp:live..{name}"
    return None


def live_boot_unwind(
    arch: Arch,
    isa: str | None,
    metadata: UnwindMetadata | None,
    *,
    max_depth: int = 32,
    hart_id: int = 0,
    gdb_module: Any = None,
    read: Reader | None = None,
    symbol_lookup: Callable[[str], int | None] | None = None,
    arm_snapshot_reader: Callable[[], tuple[Any, str]] | None = None,
    extra_irq_stack_top_symbols: tuple[str, ...] = (),
) -> tuple[UnwindResult | None, str, str, str]:
    """Unwind the halted core's current pre-scheduler or bare-metal stack.

    For RISC-V, try caller-supplied stack-top symbols after the standard
    bounds and stack-top lookups.
    """
    from .unwind_arm import (
        XPSR_IPSR_MAX_MASK,
        arm_snapshot,
        resolve_arm_irq_stack_bounds_detail,
    )

    active_gdb = gdb if gdb_module is None else gdb_module
    reader = read_bytes if read is None else read
    lookup = linker_symbol_address if symbol_lookup is None else symbol_lookup
    elf = metadata.elf if metadata is not None else None
    m_profile = isa in (
        "armv6-m",
        "armv7-m",
        "armv7e-m",
        "armv8-m.baseline",
        "armv8-m.mainline",
    )

    if arch == "arm" and m_profile:
        snapshot, snap_reason = (
            arm_snapshot_reader()
            if arm_snapshot_reader is not None
            else arm_snapshot(gdb_module=active_gdb)
        )
        if snapshot is None:
            return (
                None,
                snap_reason,
                "the selected core's exception/stack registers are unavailable",
                "unknown",
            )
        if snapshot.xpsr & XPSR_IPSR_MAX_MASK:
            return (
                None,
                "scheduler-not-running",
                "an ARM M-profile exception handler is active before the scheduler is started",
                "unknown",
            )
        if snapshot.msp <= 0 or snapshot.sp != snapshot.msp:
            return (
                None,
                "live-stack-selection-invalid",
                "the live pre-scheduler SP is not the active MSP",
                "unknown",
            )
        seed = SeedFrame(
            pc=snapshot.pc & ~1,
            sp=snapshot.sp,
            regs=dict(snapshot.registers),
            source="current",
        )
        bounds = resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=lookup,
            read=reader,
            isa=isa,
            elf=elf,
            live_msp=seed.sp,
        )
    elif arch == "arm":
        seed_or_none, seed_reason = live_seed_detail(
            "arm",
            isa,
            require_exception_registers=False,
            gdb_module=active_gdb,
        )
        if seed_or_none is None:
            return (
                None,
                seed_reason,
                "the selected core's live registers are unavailable",
                "unknown",
            )
        if isa == "armv7-a":
            if active_gdb is None:
                return (
                    None,
                    "live-registers-unavailable",
                    "the selected core's CPSR is unavailable",
                    "unknown",
                )
            try:
                cpsr = int(active_gdb.newest_frame().read_register("cpsr"))
            except (active_gdb.error, AttributeError, RuntimeError, TypeError):
                return (
                    None,
                    "live-registers-unavailable",
                    "the selected core's CPSR is unavailable",
                    "unknown",
                )
            if cpsr & 0x1F not in (0x13, 0x1F):
                return (
                    None,
                    "unsupported-exception-model",
                    "pre-scheduler Armv7-A unwind requires SVC or System mode",
                    "unknown",
                )
        seed = seed_or_none
        bounds = resolve_arm_irq_stack_bounds_detail(
            symbol_lookup=lookup,
            read=reader,
            isa=isa,
            elf=elf,
            live_msp=seed.sp,
        )
    elif arch == "riscv":
        seed_or_none, seed_reason = live_seed_detail(
            "riscv",
            isa,
            gdb_module=active_gdb,
        )
        if seed_or_none is None:
            return (
                None,
                seed_reason,
                "the selected core's live registers are unavailable",
                "unknown",
            )
        seed = seed_or_none
        bounds = _resolve_boot_riscv_bounds(
            seed=seed,
            elf=elf,
            hart_id=hart_id,
            symbol_lookup=lookup,
            extra_irq_stack_top_symbols=extra_irq_stack_top_symbols,
        )
    else:
        return (
            None,
            "unsupported-architecture",
            f"pre-scheduler live unwind is unsupported for {arch!r}",
            "unknown",
        )

    if bounds is None:
        return (
            None,
            "stack-bounds-unavailable",
            "live boot stack bounds could not be resolved",
            "unknown",
        )
    low, high, _ = bounds
    result = unwind_chain(
        seed,
        metadata,
        read=reader,
        max_depth=max_depth,
        stack_low=low,
        stack_high=high,
        allow_frame_pointer=isa != "armv7-a",
    )
    return result, result.stop_reason, "", "recorded"


def live_boot_backtrace_report(
    *,
    architecture: str,
    abi: str | None,
    family: str,
    max_depth: int,
    metadata,
    symbol_lookup,
    source_lookup,
    linker_lookup,
    read,
    hart_id: int = 0,
    arm_snapshot_reader=None,
    extra_irq_stack_top_symbols: tuple[str, ...] = (),
) -> BacktraceReport:
    """Build a bounded live backtrace report before the RTOS scheduler starts."""
    if family not in ("arm", "riscv"):
        return BacktraceReport(
            task="<current>",
            address=0,
            architecture=architecture or "unknown",
            method="none",
            source="current",
            complete=False,
            stop_reason="unsupported-architecture",
            truncated=False,
            max_depth=max_depth,
            bounds="unknown",
            frames=[],
            messages=[f"unsupported architecture family {family!r}"],
            abi=abi,
        )
    arch: Arch = "arm" if family == "arm" else "riscv"
    result, stop_reason, message, bounds = live_boot_unwind(
        arch,
        architecture,
        metadata,
        max_depth=max_depth,
        hart_id=hart_id,
        read=read,
        symbol_lookup=linker_lookup,
        arm_snapshot_reader=arm_snapshot_reader,
        extra_irq_stack_top_symbols=extra_irq_stack_top_symbols,
    )
    if result is None:
        return BacktraceReport(
            task="<current>",
            address=0,
            architecture=architecture or "unknown",
            method="none",
            source="current",
            complete=False,
            stop_reason=stop_reason,
            truncated=False,
            max_depth=max_depth,
            bounds=bounds,
            frames=[],
            messages=[message],
            abi=abi,
        )
    return build_backtrace_report(
        task="<current>",
        address=0,
        architecture=architecture or "unknown",
        abi=abi,
        source="current",
        bounds=bounds,
        max_depth=max_depth,
        result=result,
        metadata=metadata,
        symbol_lookup=symbol_lookup,
        source_lookup=source_lookup,
    )


def live_backtrace(
    max_depth: int = 32,
    *,
    path_reader: Callable[[], str | None] = loaded_object_path,
) -> BacktraceReport:
    """Unwind the halted core from ELF attributes, metadata, and live registers."""
    path, cpu, metadata = _boot_image_info(path_reader=path_reader)
    if path is None or cpu is None or metadata is None:
        message = (
            "no symbol file loaded; run `file <elf>` first"
            if path is None
            else f"cannot read ELF metadata from {path}"
        )
        return BacktraceReport(
            task="<current>",
            address=0,
            architecture="unknown",
            method="none",
            source="current",
            complete=False,
            stop_reason="no-unwind-info",
            truncated=False,
            max_depth=max_depth,
            bounds="unknown",
            frames=[],
            messages=[message],
            abi=None,
        )
    return live_boot_backtrace_report(
        architecture=cpu.isa or "unknown",
        abi=cpu.abi,
        family=cpu.family,
        max_depth=max_depth,
        metadata=metadata,
        symbol_lookup=lookup_symbol_at,
        source_lookup=source_location_at,
        linker_lookup=linker_symbol_address,
        read=read_bytes,
        hart_id=0,
    )
