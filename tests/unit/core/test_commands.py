"""Fast unit tests for shared command rendering and error boundaries."""

from __future__ import annotations

from dataclasses import (
    dataclass,
    field,
)

import pytest

import core.commands as commands
import core.gdb_bridge as bridge
from core import commands as watch_module
from core.presentation import (
    ObjectDetail,
    ObjectTable,
    SystemSummary,
)


@dataclass
class _Adapter:
    task_output: ObjectTable = field(default_factory=ObjectTable)
    counts: dict[str, int] = field(default_factory=dict)
    tables: dict[str, ObjectTable] = field(default_factory=dict)
    detail_tables: dict[str, ObjectTable] = field(default_factory=dict)
    details: dict[str, ObjectDetail] = field(default_factory=dict)
    summary: SystemSummary = field(default_factory=SystemSummary)
    count_calls: int = 0

    def iter_tasks(self):
        raise AssertionError("raw task iteration is not used for rendering")

    def task_table(self):
        return self.task_output

    def object_counts(self) -> dict[str, int]:
        self.count_calls += 1
        return self.counts

    def object_table(self, kind: str) -> ObjectTable | None:
        return self.tables.get(kind)

    def object_detail(self, kind: str, name: str) -> ObjectDetail | None:  # noqa: ARG002
        return self.details.get(kind)

    def detail_table(self, kind: str) -> ObjectTable | None:
        return self.detail_tables.get(kind)

    def system_summary(self) -> SystemSummary:
        return self.summary


def test_tasks_renders_adapter_owned_table(monkeypatch):
    """The shared renderer forwards an adapter-owned task table unchanged."""
    adapter = _Adapter(
        task_output=ObjectTable(
            headers=["Task", "Runtime"],
            rows=[["worker *", "0"]],
            messages=["snapshot complete"],
            elastic=("Task",),
        )
    )
    tables = []
    messages = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "info", messages.append)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **kwargs: tables.append((rows, headers, kwargs)),
    )

    commands.render_tasks()

    assert messages == ["snapshot complete"]
    assert tables == [
        (
            [["worker *", "0"]],
            ["Task", "Runtime"],
            {"elastic": ("Task",), "elastic_modes": {}, "right_align": ()},
        )
    ]


def test_tasks_renders_an_empty_adapter_without_target_access(monkeypatch):
    """An initialized adapter with no tasks still emits an empty table."""
    tables: list[tuple[list[list[str]], list[str]]] = []
    monkeypatch.setattr(commands, "active", _Adapter)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **_kwargs: tables.append((rows, headers)),
    )

    commands.render_tasks()

    assert tables[0][0] == []


def test_tasks_warns_before_initialization(monkeypatch):
    """The renderer rejects use before an adapter has been selected."""
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: None)
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unexpected table")),
    )

    commands.render_tasks()

    assert warnings == ["run `gdr init <rtos> <version>` first"]


def test_system_renders_summary_and_sorted_object_counts(monkeypatch):
    """The system renderer preserves normalized fields and stable count order."""
    adapter = _Adapter(
        counts={"timer": 2, "task": 3},
        summary=SystemSummary(
            current_task="worker",
            task_count=3,
            tick_count=123,
            scheduler_state="running",
            state_counts={"Ready": 2, "Suspended": 1},
            object_counts={"timer": 2, "task": 3},
        ),
    )
    written: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "print_detail", written.append)

    commands.render_system()

    assert written == [
        [
            ("Current task", "worker"),
            ("Task number", "3"),
            ("Tick count", "123"),
            ("Scheduler state", "running"),
            ("Ready", "2"),
            ("Suspended", "1"),
            ("task", "3"),
            ("timer", "2"),
            ("Heap allocator", "N/A"),
        ]
    ]
    assert adapter.count_calls == 0


def test_system_renders_heap_allocator_from_snapshot_fields(monkeypatch):
    """Used/total become their own aligned keys; status is adapter-owned."""
    adapter = _Adapter(
        summary=SystemSummary(
            heap_allocator="small_mem",
            heap_used=4096,
            heap_total=65536,
            heap_status="good",
        )
    )
    written: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "print_detail", written.append)

    commands.render_system()

    by_label = dict(written[-1])
    assert by_label["Heap allocator"] == "small_mem"
    assert by_label["Heap used"] == "4096 B"
    assert by_label["Heap total"] == "65536 B"
    assert by_label["Heap status"] == "good"


def test_system_renders_partial_heap_counters_as_na(monkeypatch):
    """A one-sided snapshot still names the allocator; the missing side is N/A."""
    adapter = _Adapter(
        summary=SystemSummary(
            heap_allocator="small_mem", heap_total=65536, heap_status="good"
        )
    )
    written: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "print_detail", written.append)

    commands.render_system()

    by_label = dict(written[-1])
    assert by_label["Heap allocator"] == "small_mem"
    assert by_label["Heap used"] == "N/A"
    assert by_label["Heap total"] == "65536 B"
    assert by_label["Heap status"] == "good"

    adapter.summary = SystemSummary(
        heap_allocator="small_mem", heap_used=0, heap_status="good"
    )
    written.clear()
    commands.render_system()
    by_label = dict(written[-1])
    assert by_label["Heap used"] == "0 B"
    assert by_label["Heap total"] == "N/A"


def test_system_renders_heap_status(monkeypatch):
    """The renderer prints the adapter's heap_status without re-deriving it."""
    adapter = _Adapter(
        summary=SystemSummary(
            heap_allocator="small_mem",
            heap_used=160,
            heap_total=256,
            heap_status="corrupt",
        )
    )
    written: list[list[tuple[str, str]]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "print_detail", written.append)

    commands.render_system()
    by_label = dict(written[-1])
    assert by_label["Heap allocator"] == "small_mem"
    assert by_label["Heap used"] == "160 B"
    assert by_label["Heap total"] == "256 B"
    assert by_label["Heap status"] == "corrupt"
    assert "Heap source" not in by_label

    adapter.summary.heap_status = "overrun"
    written.clear()
    commands.render_system()
    assert dict(written[-1])["Heap status"] == "overrun"

    adapter.summary.heap_status = "good"
    written.clear()
    commands.render_system()
    assert dict(written[-1])["Heap status"] == "good"

    adapter.summary.heap_status = None
    written.clear()
    commands.render_system()
    assert "Heap status" not in dict(written[-1])


def test_objects_normalizes_kind_and_renders_adapter_table(monkeypatch):
    """Plural command names select the matching semantic object table."""
    adapter = _Adapter(
        counts={"timer": 1},
        tables={
            "timer": ObjectTable(
                headers=["Name", "Callback"],
                rows=[["heartbeat", "<tick>"]],
                messages=["Kernel tick: 10"],
                elastic=("Name", "Callback"),
            )
        },
    )
    messages: list[str] = []
    tables: list[tuple[list[list[str]], list[str], tuple[str, ...]]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "info", messages.append)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **_kwargs: tables.append(
            (rows, headers, _kwargs.get("elastic", ()))
        ),
    )

    commands.render_objects("timer")

    assert messages == ["Kernel tick: 10"]
    assert tables == [
        ([["heartbeat", "<tick>"]], ["Name", "Callback"], ("Name", "Callback"))
    ]
    assert adapter.count_calls == 0


def test_objects_only_counts_when_no_detailed_table_is_available(monkeypatch):
    """Count traversal remains a fallback for kinds without detailed tables."""
    adapter = _Adapter(counts={"msgqueue": 2})
    tables: list[tuple[list[list[str]], list[str]]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **_kwargs: tables.append((rows, headers)),
    )

    commands.render_objects("msgqueue")

    assert adapter.count_calls == 1
    assert tables == [([["msgqueue", "2"]], ["Kind", "Count"])]


def test_shared_renderer_guard_contains_unexpected_adapter_errors(monkeypatch):
    """A broken adapter cannot leak a Python exception through a GDB command."""
    errors: list[str] = []

    class _BrokenAdapter(_Adapter):
        def task_table(self):
            raise ValueError("corrupt task list")

    monkeypatch.setattr(commands, "active", _BrokenAdapter)
    monkeypatch.setattr(bridge, "err", errors.append)
    monkeypatch.setattr(bridge, "is_debug", lambda: False)

    assert commands.render_tasks() is None
    assert errors == ["render_tasks: ValueError: corrupt task list"]


def test_object_detail_selects_one_object_even_when_panel_tables_exist(monkeypatch):
    """CLI detail never collects the all-object Panel table or truncates entries."""
    pairs = [
        ("Name", "test_sem"),
        ("Value", "3"),
        ("Check[ListCount]", "fail: " + "long diagnostic evidence " * 12),
        ("Waiter[0]", "worker"),
    ]
    adapter = _Adapter(details={"semaphore": ObjectDetail(pairs=pairs)})
    selected = []
    written = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        adapter,
        "detail_table",
        lambda *_args: (_ for _ in ()).throw(
            AssertionError("unexpected all-object traversal")
        ),
    )
    monkeypatch.setattr(
        adapter,
        "object_detail",
        lambda kind, name: selected.append((kind, name)) or adapter.details[kind],
    )
    monkeypatch.setattr(commands, "print_detail", written.append)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda *_args, **_kw: (_ for _ in ()).throw(AssertionError("unexpected table")),
    )

    commands.render_object_detail(" SEMAPHORE ", "test_sem")

    assert selected == [("semaphore", "test_sem")]
    assert written == [pairs]


def test_object_detail_renders_the_vertical_block(monkeypatch):
    """The selected object is printed as ordered Key: Value pairs."""
    adapter = _Adapter(
        details={
            "semaphore": ObjectDetail(pairs=[("Name", "test_sem"), ("Value", "3")])
        }
    )
    written: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "print_detail", written.append)

    commands.render_object_detail("semaphore", "test_sem")

    assert written == [[("Name", "test_sem"), ("Value", "3")]]


def test_object_detail_warns_when_kind_is_not_enumerable(monkeypatch):
    """Adapters that cannot enumerate a kind produce an explicit warning."""
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: _Adapter())
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(
        commands,
        "print_detail",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unexpected detail")),
    )

    commands.render_object_detail("mempool", "x")

    assert warnings == ["object kind 'mempool' is not reliably enumerable"]


def test_object_detail_warns_when_object_is_missing(monkeypatch):
    """A missing or disabled object reports a clear not-found diagnostic."""
    adapter = _Adapter(details={"semaphore": ObjectDetail(found=False)})
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda *_args, **_kw: (_ for _ in ()).throw(AssertionError("unexpected table")),
    )

    commands.render_object_detail("semaphore", "missing")

    assert warnings == ["semaphore 'missing': not found or type not enabled"]


def test_object_detail_preserves_address_selection_and_type_redirect(monkeypatch):
    adapter = _Adapter()
    selected = []
    message = "'0x2000' is a mutex, not a semaphore; try `freertos mutex 0x2000`"
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(
        adapter,
        "object_detail",
        lambda kind, name: (
            selected.append((kind, name)) or ObjectDetail(found=False, message=message)
        ),
    )
    warnings = []
    monkeypatch.setattr(commands, "warn", warnings.append)

    commands.render_object_detail("semaphore", "0x2000")

    assert selected == [("semaphore", "0x2000")]
    assert warnings == [message]


def test_object_detail_warns_before_initialization(monkeypatch):
    """The detail renderer rejects use before an adapter has been selected."""
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: None)
    monkeypatch.setattr(commands, "warn", warnings.append)

    commands.render_object_detail("semaphore", "test_sem")

    assert warnings == ["run `gdr init <rtos> <version>` first"]


def test_object_detail_warns_for_an_empty_name(monkeypatch):
    """A missing object name receives a generic renderer diagnostic."""
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: _Adapter())
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(
        commands,
        "print_detail",
        lambda *_args: (_ for _ in ()).throw(AssertionError("unexpected detail")),
    )

    commands.render_object_detail("semaphore", "  ")

    assert warnings == ["object name or address must not be empty"]


class _WatchAdapter:
    """Minimal adapter stand-in behind the watch collectors."""

    def __init__(self) -> None:
        self.counts = {"task": 1, "semaphore": 1}
        self.objects: dict[tuple[str, str], object | None] = {}
        self.details: dict[tuple[str, str], ObjectDetail | None] = {}
        self.unreadable: set[tuple[str, str]] = set()

    def object_counts(self) -> dict[str, int]:
        return dict(self.counts)

    def task_table(self) -> ObjectTable:
        return ObjectTable(headers=["Name"], rows=[["worker"]])

    def object_table(self, kind: str) -> ObjectTable | None:
        if kind == "semaphore":
            return ObjectTable(headers=["Name"], rows=[["work_sem"]])
        return None

    def object_detail(self, kind: str, target: str) -> ObjectDetail | None:
        return self.details.get((kind, target))

    def find_task(self, target: str):
        return self._find(("task", target))

    def find_object(self, kind: str, target: str):
        return self._find((kind, target))

    def _find(self, key: tuple[str, str]):
        if key in self.unreadable:
            raise ValueError("bad target read")
        return self.objects.get(key)


@pytest.fixture
def adapter(monkeypatch):
    watch_module.clear()
    adapter = _WatchAdapter()
    monkeypatch.setattr(watch_module, "active", lambda: adapter)
    printed: list[tuple] = []
    monkeypatch.setattr(
        watch_module,
        "print_table",
        lambda rows, headers, **_kw: printed.append(("table", rows, headers)),
    )
    monkeypatch.setattr(
        watch_module, "print_detail", lambda pairs: printed.append(("detail", pairs))
    )
    messages: list[str] = []
    monkeypatch.setattr(watch_module, "info", messages.append)
    return adapter, printed, messages


def test_add_kind_watch_validates_enumerability(adapter):
    adapter, _printed, _messages = adapter
    assert watch_module.add_watch("rtt threads", "task", None) is None
    assert watch_module.list_watches() == [
        watch_module.Watch(kind="task", target=None, label="rtt threads")
    ]
    assert (
        watch_module.add_watch("rtt heap", "heap", None)
        == "object kind 'heap' is not reliably enumerable"
    )
    assert len(watch_module.list_watches()) == 1


def test_add_singleton_requires_a_live_object(adapter):
    adapter, _printed, _messages = adapter
    adapter.objects[("semaphore", "work_sem")] = object()
    assert (
        watch_module.add_watch("rtt semaphore work_sem", "semaphore", "work_sem")
        is None
    )
    assert (
        watch_module.add_watch("rtt semaphore missing", "semaphore", "missing")
        == "semaphore 'missing': not found or type not enabled"
    )
    adapter.unreadable.add(("semaphore", "broken"))
    assert watch_module.add_watch(
        "rtt semaphore broken", "semaphore", "broken"
    ).endswith("(target halted?)")
    assert (
        watch_module.add_watch("rtt semaphore work_sem", "semaphore", "work_sem")
        == "already watching rtt semaphore work_sem"
    )


def test_add_without_an_adapter_names_init(adapter, monkeypatch):
    _adapter, _printed, _messages = adapter
    monkeypatch.setattr(watch_module, "active", lambda: None)
    assert watch_module.add_watch("rtt threads", "task", None).startswith(
        "run `gdr init"
    )


def test_remove_and_clear(adapter):
    adapter, _printed, _messages = adapter
    watch_module.add_watch("rtt threads", "task", None)
    assert watch_module.remove_watch("task", None) is True
    assert watch_module.remove_watch("task", None) is False
    watch_module.add_watch("rtt threads", "task", None)
    watch_module.clear()
    assert watch_module.list_watches() == []


def test_render_watch_list_states(adapter):
    _adapter, _printed, messages = adapter
    watch_module.render_watch_list()
    assert messages == ["no watches (add one with `<rtos> watch <kind>`)"]
    watch_module.add_watch("rtt threads", "task", None)
    watch_module.render_watch_list()
    assert messages[-1] == "[watch 0] rtt threads"


def test_render_watches_is_silent_when_empty(adapter, monkeypatch):
    _adapter, printed, _messages = adapter
    watch_module.render_watches()
    assert printed == []
    monkeypatch.setattr(watch_module, "active", lambda: None)
    watch_module.add_watch("rtt threads", "task", None)
    watch_module.render_watches()
    assert printed == []


def test_render_kind_and_singleton_blocks(adapter):
    adapter, printed, messages = adapter
    adapter.objects[("semaphore", "work_sem")] = object()
    adapter.details[("semaphore", "work_sem")] = ObjectDetail(
        pairs=[("Name", "work_sem")]
    )
    watch_module.add_watch("rtt threads", "task", None)
    watch_module.add_watch("rtt semaphores", "semaphore", None)
    watch_module.add_watch("rtt semaphore work_sem", "semaphore", "work_sem")

    watch_module.render_watches()

    assert ("table", [["worker"]], ["Name"]) in printed
    assert ("table", [["work_sem"]], ["Name"]) in printed
    assert ("detail", [("Name", "work_sem")]) in printed
    assert "[gdr watch: rtt threads]" in messages
    assert "[gdr watch: rtt semaphore work_sem]" in messages


def test_render_gone_and_stale_entries(adapter):
    adapter, printed, messages = adapter
    adapter.objects[("semaphore", "work_sem")] = object()
    adapter.details[("semaphore", "work_sem")] = ObjectDetail(found=False)
    watch_module.add_watch("rtt semaphore work_sem", "semaphore", "work_sem")
    watch_module.add_watch("rtt threads", "task", None)
    del adapter.counts["task"]

    watch_module.render_watches()

    assert printed == []
    assert "[gdr watch: rtt semaphore work_sem] gone (detached?)" in messages
    assert "[gdr watch: rtt threads] skipped: kind not enumerable now" in messages


def test_render_one_bad_entry_cannot_silence_the_rest(adapter, monkeypatch):
    adapter, printed, _messages = adapter
    adapter.objects[("semaphore", "work_sem")] = object()
    adapter.details[("semaphore", "work_sem")] = ObjectDetail(
        pairs=[("Name", "work_sem")]
    )

    def boom_table(_adapter):
        raise RuntimeError("transient walk failure")

    monkeypatch.setattr(watch_module, "collect_task_table", boom_table)
    watch_module.add_watch("rtt threads", "task", None)
    watch_module.add_watch("rtt semaphore work_sem", "semaphore", "work_sem")

    watch_module.render_watches()

    assert ("detail", [("Name", "work_sem")]) in printed


def test_format_backtrace_watch_label():
    assert commands.format_backtrace_watch_label("rtt", "bt", None) == "rtt bt"
    assert (
        commands.format_backtrace_watch_label("frt", "backtrace", "Tmr Svc", 8)
        == 'frt backtrace "Tmr Svc" --max-depth 8'
    )
    assert (
        commands.format_backtrace_watch_label("", "BT", "worker1", 32) == "bt worker1"
    )


class _BacktraceWatchAdapter(_WatchAdapter):
    """Watch adapter stand-in with concrete ``backtrace`` support."""

    def __init__(self) -> None:
        super().__init__()
        self.bt_calls: list[tuple[str | None, int]] = []
        self.bt_reports: dict[str | None, object] = {}

    def backtrace(self, target: str | None = None, max_depth: int = 32):
        self.bt_calls.append((target, max_depth))
        return self.bt_reports.get(target)


def test_add_backtrace_watch_validates_support_depth_and_target(adapter, monkeypatch):
    _plain_adapter, _printed, _messages = adapter
    assert (
        watch_module.add_watch("rtt bt", "backtrace", None)
        == "this adapter cannot unwind task stacks"
    )

    from core.adapter import RtosAdapter

    class _BaseOnlyAdapter(_WatchAdapter):
        backtrace = RtosAdapter.backtrace

    monkeypatch.setattr(watch_module, "active", lambda: _BaseOnlyAdapter())
    assert (
        watch_module.add_watch("rtt bt", "backtrace", None)
        == "this adapter cannot unwind task stacks"
    )

    bt_adapter = _BacktraceWatchAdapter()
    bt_adapter.objects[("task", "worker")] = object()
    monkeypatch.setattr(watch_module, "active", lambda: bt_adapter)

    assert (
        watch_module.add_watch("rtt bt --max-depth 0", "backtrace", None, max_depth=0)
        == "--max-depth must be between 1 and 64"
    )
    assert (
        watch_module.add_watch("rtt bt --max-depth 65", "backtrace", None, max_depth=65)
        == "--max-depth must be between 1 and 64"
    )
    assert (
        watch_module.add_watch("rtt bt", "backtrace", "   ")
        == "task name or address must not be empty"
    )
    assert (
        watch_module.add_watch("rtt bt missing", "backtrace", "missing")
        == "task 'missing': not found or type not enabled"
    )

    assert watch_module.add_watch("rtt bt", "backtrace", None, max_depth=16) is None
    assert (
        watch_module.add_watch("rtt backtrace", "backtrace", None, max_depth=32)
        == "already watching rtt bt"
    )
    assert (
        watch_module.add_watch("rtt bt worker", "backtrace", "worker", max_depth=8)
        is None
    )
    assert watch_module.list_watches() == [
        watch_module.Watch(kind="backtrace", target=None, label="rtt bt", max_depth=16),
        watch_module.Watch(
            kind="backtrace", target="worker", label="rtt bt worker", max_depth=8
        ),
    ]
    assert watch_module.remove_watch("backtrace", "worker") is True
    assert watch_module.remove_watch("backtrace", "worker") is False
    assert watch_module.remove_watch("backtrace", None) is True


def test_render_backtrace_watches_covers_normal_gone_ambiguous_and_skipped(
    adapter, monkeypatch
):
    from core.presentation import BacktraceFrame, BacktraceReport

    _plain, _printed, messages = adapter
    bt_adapter = _BacktraceWatchAdapter()
    bt_adapter.objects[("task", "worker")] = object()
    bt_adapter.objects[("task", "gone")] = object()
    bt_adapter.objects[("task", "dup")] = object()
    bt_adapter.objects[("task", "none")] = object()
    monkeypatch.setattr(watch_module, "active", lambda: bt_adapter)

    rendered_reports: list[BacktraceReport] = []
    monkeypatch.setattr(
        watch_module, "render_backtrace_report", rendered_reports.append
    )

    normal_report = BacktraceReport(
        task="worker",
        address=0x20001000,
        architecture="armv7-m",
        method="saved-context",
        source="saved",
        complete=True,
        stop_reason="task-exit",
        truncated=False,
        max_depth=12,
        bounds="recorded",
        frames=[BacktraceFrame(index=0, pc=0x08001000, method="seed", symbol="work")],
    )
    bt_adapter.bt_reports[None] = normal_report
    bt_adapter.bt_reports["gone"] = BacktraceReport(
        task="gone",
        address=0,
        architecture="armv7-m",
        method="unavailable",
        source="saved",
        complete=False,
        stop_reason="task-not-found",
        truncated=False,
        max_depth=32,
        bounds="none",
        frames=[],
        messages=[],
    )
    bt_adapter.bt_reports["dup"] = BacktraceReport(
        task="dup",
        address=0,
        architecture="armv7-m",
        method="unavailable",
        source="saved",
        complete=False,
        stop_reason="ambiguous-target",
        truncated=False,
        max_depth=32,
        bounds="none",
        frames=[],
        messages=["task 'dup': matches 2 objects"],
    )
    bt_adapter.bt_reports["none"] = None

    assert (
        watch_module.add_watch("rtt bt --max-depth 12", "backtrace", None, max_depth=12)
        is None
    )
    assert watch_module.add_watch("rtt bt gone", "backtrace", "gone") is None
    assert watch_module.add_watch("rtt bt dup", "backtrace", "dup") is None
    assert watch_module.add_watch("rtt bt none", "backtrace", "none") is None

    watch_module.render_watches()

    assert bt_adapter.bt_calls == [
        (None, 12),
        ("gone", 32),
        ("dup", 32),
        ("none", 32),
    ]
    assert rendered_reports == [normal_report]
    assert "[gdr watch: rtt bt --max-depth 12]" in messages
    assert "[gdr watch: rtt bt gone] gone (detached?)" in messages
    assert "[gdr watch: rtt bt dup] task 'dup': matches 2 objects" in messages
    assert (
        "[gdr watch: rtt bt none] skipped: this adapter cannot unwind task stacks"
        in messages
    )


def test_render_backtrace_report_gates_logs_on_debug(monkeypatch, capsys):
    from core.formatting import SourceLoc
    from core.presentation import BacktraceFrame, BacktraceReport

    report = BacktraceReport(
        task="gdr_spin",
        address=0x280033A0,
        architecture="armv8-m.mainline",
        method="exception",
        source="current",
        complete=True,
        stop_reason="task-exit",
        truncated=False,
        max_depth=32,
        bounds="recorded",
        frames=[
            BacktraceFrame(
                index=0,
                pc=0x10002910,
                method="seed",
                symbol="SysTick_Handler",
                source=SourceLoc(
                    "/Users/simon/Source/FreeRTOS-Kernel/portable/GCC/ARM_CM33_NTZ/non_secure/port.c",
                    1078,
                    "/Users/simon/Source/FreeRTOS-Kernel/portable/GCC/ARM_CM33_NTZ/non_secure/port.c",
                ),
            )
        ],
        messages=["exception transition exception:15 -> task:0x280033a0 at 0x100028bc"],
    )
    infos: list[str] = []
    monkeypatch.setattr(commands, "info", infos.append)
    tables: list[tuple[list[list[str]], list[str], dict[str, object]]] = []
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **kwargs: tables.append((rows, headers, kwargs)),
    )
    monkeypatch.setattr(
        commands,
        "format_source_loc",
        lambda source: (
            f"portable/GCC/ARM_CM33_NTZ/non_secure/port.c:{source.line}"
            if source is not None
            else ""
        ),
    )

    monkeypatch.setattr(commands, "is_debug", lambda: False)
    commands.render_backtrace_report(report)
    assert infos == []
    assert tables[-1] == (
        [
            [
                "0",
                "0x10002910",
                "SysTick_Handler",
                "portable/GCC/ARM_CM33_NTZ/non_secure/port.c:1078",
                "seed",
            ]
        ],
        ["#", "PC", "Function", "Source", "Method"],
        {"elastic": {"Source": "right"}, "right_align": ("#", "PC")},
    )
    assert "gdr_spin: armv8-m.mainline, current, exception, complete (task-exit)" in (
        capsys.readouterr().out
    )

    monkeypatch.setattr(commands, "is_debug", lambda: True)
    commands.render_backtrace_report(report)
    assert infos == [
        "exception transition exception:15 -> task:0x280033a0 at 0x100028bc"
    ]


def test_render_object_table_shortens_file_columns_and_passes_modes(monkeypatch):
    from core.presentation import ColumnSpec, ObjectTable, text_cell

    tables: list[tuple[list[list[str]], list[str], dict[str, object]]] = []
    monkeypatch.setattr(
        commands, "display_path", lambda path: "src/" + path.rsplit("/", 1)[-1]
    )
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **kwargs: tables.append((rows, headers, kwargs)),
    )
    table = ObjectTable.from_specs(
        (
            ColumnSpec("Name", elastic="left"),
            ColumnSpec("File", kind="file", elastic="right"),
            ColumnSpec("Addr", kind="addr"),
        ),
        [
            [
                text_cell("worker"),
                text_cell("/abs/ws/src/main.c"),
                text_cell("0x136"),
            ]
        ],
    )
    commands._render_object_table(table)
    assert tables == [
        (
            [["worker", "src/main.c", "0x00000136"]],
            ["Name", "File", "Addr"],
            {
                "elastic": ("Name", "File"),
                "elastic_modes": {"Name": "left", "File": "right"},
                "right_align": ("Addr",),
            },
        )
    ]


def test_render_backtrace_report_zero_pads_and_aligns_32bit_and_64bit_pcs(monkeypatch):
    from core.presentation import BacktraceFrame, BacktraceReport

    tables: list[tuple[list[list[str]], list[str], dict[str, object]]] = []
    monkeypatch.setattr(commands, "is_debug", lambda: False)
    monkeypatch.setattr(commands, "format_source_loc", lambda _src: "")
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **kwargs: tables.append((rows, headers, kwargs)),
    )

    report32 = BacktraceReport(
        task="worker4",
        address=0x20001D00,
        architecture="armv7-m",
        method="ehabi",
        source="saved",
        complete=True,
        stop_reason="task-exit",
        truncated=False,
        max_depth=32,
        bounds="",
        frames=[
            BacktraceFrame(index=0, pc=0x5A6C, method="seed", symbol="fn0"),
            BacktraceFrame(index=1, pc=0x136, method="ehabi", symbol=None),
        ],
    )
    commands.render_backtrace_report(report32)
    assert tables[-1][0] == [
        ["0", "0x00005a6c", "fn0", "", "seed"],
        ["1", "0x00000136", "0x00000136", "", "ehabi"],
    ]
    assert tables[-1][2]["right_align"] == ("#", "PC")

    report64 = BacktraceReport(
        task="worker64",
        address=0x80201000,
        architecture="rv64",
        method="cfi",
        source="saved",
        complete=True,
        stop_reason="task-exit",
        truncated=False,
        max_depth=32,
        bounds="",
        frames=[
            BacktraceFrame(index=0, pc=0x1000005A6C, method="seed", symbol="hi"),
            BacktraceFrame(index=1, pc=0x136, method="cfi", symbol=None),
        ],
    )
    commands.render_backtrace_report(report64)
    assert tables[-1][0] == [
        ["0", "0x1000005a6c", "hi", "", "seed"],
        ["1", "0x0000000136", "0x0000000136", "", "cfi"],
    ]


def test_renderers_warn_before_initialization(monkeypatch):
    """Every renderer refuses to guess an adapter before ``gdr init``."""
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: None)
    monkeypatch.setattr(commands, "warn", warnings.append)

    commands.render_backtrace()
    commands.render_system()
    commands.render_objects()
    commands.render_heap_dump("rtt")
    commands.render_heap()

    assert warnings == ["run `gdr init <rtos> <version>` first"] * 5


@dataclass
class _OverviewAdapter:
    summary_table: ObjectTable | None = None
    counts: dict[str, int] = field(default_factory=lambda: {"task": 1})
    tables: dict[str, ObjectTable] = field(default_factory=dict)
    task_output: ObjectTable = field(
        default_factory=lambda: ObjectTable(headers=["Name"], rows=[["worker"]])
    )

    def object_summary_table(self) -> ObjectTable | None:
        return self.summary_table

    def object_counts(self) -> dict[str, int]:
        return dict(self.counts)

    def object_table(self, kind: str) -> ObjectTable | None:
        return self.tables.get(kind)

    def task_table(self) -> ObjectTable:
        return self.task_output


def test_objects_renderer_dispatches_tasks_listing_and_overview(monkeypatch):
    """One renderer serves ``tasks``, a kind listing and the provenance overview."""
    adapter = _OverviewAdapter()
    tables: list[tuple[list[list[str]], list[str]]] = []
    warnings: list[str] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(commands, "info", lambda _message: None)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda rows, headers, **_kwargs: tables.append((rows, headers)),
    )

    commands.render_objects("task")
    commands.render_objects("mutex")
    commands.render_objects("")
    adapter.summary_table = ObjectTable(
        headers=["Kind", "Source"], rows=[["task", "registry"]]
    )
    commands.render_objects("  ")

    assert tables == [
        ([["worker"]], ["Name"]),
        ([["task", "1"]], ["Kind", "Count"]),
        ([["task", "registry"]], ["Kind", "Source"]),
    ]
    assert warnings == ["object kind 'mutex' is not reliably enumerable"]


def test_render_backtrace_warns_for_an_empty_target_and_missing_report(monkeypatch):
    """Unwind requests fail closed with an actionable line, never a traceback."""
    from types import SimpleNamespace

    from core.presentation import BacktraceReport

    warnings: list[str] = []
    reports: list[BacktraceReport] = []
    calls: list[tuple[str | None, int]] = []
    report = BacktraceReport(
        task="<current>",
        address=0,
        architecture="armv7m",
        abi="eabi",
        method="seed",
        source="current",
        complete=True,
        stop_reason="task-exit",
        truncated=False,
        max_depth=8,
        bounds="recorded",
        frames=[],
    )
    state: dict[str, object] = {"report": report}

    def _backtrace(target: str | None = None, max_depth: int = 32):
        calls.append((target, max_depth))
        return state["report"]

    adapter = SimpleNamespace(backtrace=_backtrace)
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(commands, "render_backtrace_report", reports.append)

    commands.render_backtrace()
    commands.render_backtrace("  worker  ", 8)
    commands.render_backtrace("   ")
    state["report"] = None
    commands.render_backtrace("worker")

    assert calls == [(None, 32), ("worker", 8), ("worker", 32)]
    assert reports == [report, report]
    assert warnings == [
        "task name or address must not be empty",
        "this adapter cannot unwind task stacks",
    ]


def test_render_backtrace_report_prints_only_an_ambiguous_target_reason(monkeypatch):
    """An ambiguous target has no frames to table, so its reason is the output."""
    from core.presentation import BacktraceReport

    report = BacktraceReport(
        task="worker",
        address=0x1000,
        architecture="armv7m",
        abi="eabi",
        method="none",
        source="task",
        complete=False,
        stop_reason="ambiguous-target",
        truncated=False,
        max_depth=8,
        bounds="recorded",
        frames=[],
        messages=["task 'worker': matches 2 objects"],
    )
    warnings: list[str] = []
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(
        commands,
        "print_table",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("no table for an ambiguous target")
        ),
    )

    commands.render_backtrace_report(report)

    assert warnings == ["task 'worker': matches 2 objects"]


def test_render_heap_prints_pairs_messages_and_the_block_table(monkeypatch):
    """The neutral heap renderer owns the detail/messages/table order."""
    from core.presentation import HeapReport

    report = HeapReport(
        pairs=[("Algorithm", "small_mem")],
        messages=["no allocator on this build"],
        table=ObjectTable(headers=["Name"], rows=[["free"]]),
    )
    details: list[list[tuple[str, str]]] = []
    infos: list[str] = []
    tables: list[ObjectTable] = []
    monkeypatch.setattr(commands, "active", lambda: _OverviewAdapter())
    monkeypatch.setattr(commands, "collect_heap_report", lambda _adapter: report)
    monkeypatch.setattr(commands, "print_detail", details.append)
    monkeypatch.setattr(commands, "info", infos.append)
    monkeypatch.setattr(
        commands, "_render_object_table", lambda table: tables.append(table)
    )

    commands.render_heap()

    assert details == [[("Algorithm", "small_mem")]]
    assert infos == ["no allocator on this build"]
    assert tables == [report.table]

    monkeypatch.setattr(
        commands,
        "collect_heap_report",
        lambda _adapter: HeapReport(pairs=[("Algorithm", "heap_4")]),
    )
    commands.render_heap()

    assert details[-1] == [("Algorithm", "heap_4")]

    monkeypatch.setattr(commands, "collect_heap_report", lambda _adapter: None)
    commands.render_heap()

    assert len(details) == 2


def test_heap_dump_reports_a_missing_chain_and_a_render_failure(monkeypatch):
    """A heap the adapter cannot walk, or a bitmap it cannot draw, ends in a warning."""
    from types import SimpleNamespace

    from core.presentation import HeapMap

    warnings: list[str] = []
    infos: list[str] = []
    state: dict[str, object] = {"heap": None}
    monkeypatch.setattr(
        commands, "active", lambda: SimpleNamespace(heap_map=lambda: state["heap"])
    )
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(commands, "info", infos.append)

    commands.render_heap_dump("rtt")

    assert warnings == [
        "no heap block chain to draw (no heap, or the chain is not resolvable)"
    ]

    state["heap"] = HeapMap(
        algorithm="heap_4", base=0x1000, end=0x1100, messages=["walk truncated"]
    )

    def _too_narrow(*_args, **_kwargs):
        raise ValueError("bitmap width 8 is narrower than one 16-pixel cell")

    monkeypatch.setattr(commands.heapmap, "render_png", _too_narrow)

    commands.render_heap_dump("rtt", max_px=8, cell_px=16)

    assert infos == ["walk truncated"]
    assert warnings[-1] == "bitmap width 8 is narrower than one 16-pixel cell"


def test_default_heap_image_path_names_the_generation(monkeypatch):
    """Successive dumps must not overwrite each other's bitmap."""
    import os

    monkeypatch.setattr(commands, "current_generation", lambda: 7)

    assert commands._default_heap_image("rtt") == os.path.join(
        os.getcwd(), "gdr-heap-rtt-gen7.png"
    )


def test_argument_validators_reject_empty_and_out_of_range_values():
    """Converters bound the values the GDB command line can pass through."""
    from argparse import ArgumentTypeError

    assert commands._object_target("worker") == "worker"
    assert commands._positive_dimension("4") == 4
    assert commands._cell_dimension("64") == 64

    with pytest.raises(ArgumentTypeError, match="object selector must not be empty"):
        commands._object_target("  ")
    with pytest.raises(ArgumentTypeError, match="must be a positive integer"):
        commands._positive_dimension("0")
    with pytest.raises(ArgumentTypeError, match="must be between 1 and 64"):
        commands._cell_dimension("65")
    with pytest.raises(ArgumentTypeError, match="must be between 1 and 64"):
        commands._cell_dimension("0")


class _RuntimeAdapter:
    """Adapter stand-in behind a registered command tree."""

    def __init__(self) -> None:
        self.counts = {"task": 1, "semaphore": 1}
        self.resolution: object | None = None

    def object_counts(self) -> dict[str, int]:
        return dict(self.counts)

    def task_table(self) -> ObjectTable:
        return ObjectTable(headers=["Name"], rows=[["worker"]])

    def object_table(self, kind: str) -> ObjectTable | None:
        return (
            ObjectTable(headers=["Name"], rows=[["work_sem"]])
            if kind == "semaphore"
            else None
        )

    def object_summary_table(self) -> ObjectTable | None:
        return None

    def object_detail(self, kind: str, target: str) -> ObjectDetail | None:  # noqa: ARG002
        return ObjectDetail(pairs=[("Name", target)])

    def system_summary(self):
        from core.presentation import SystemSummary

        return SystemSummary(current_task="worker")

    def heap_report(self):
        from core.presentation import HeapReport

        return HeapReport(pairs=[("Algorithm", "small_mem")])

    def heap_map(self):
        return None

    def backtrace(self, target: str | None = None, max_depth: int = 32):  # noqa: ARG002
        return None

    def find_task(self, target: str):  # noqa: ARG002
        return object()

    def find_object(self, kind: str, target: str):  # noqa: ARG002
        return object()

    def resolve_target(self, kind: str, target: str):  # noqa: ARG002
        return self.resolution


def _runtime(monkeypatch) -> tuple[commands.RtosCommandRuntime, _RuntimeAdapter, list]:
    from rtthread.commands import build_help_tree

    adapter = _RuntimeAdapter()
    checks: list[tuple[str, str | None]] = []
    monkeypatch.setattr(commands, "active", lambda: adapter)
    monkeypatch.setattr(commands, "info", lambda _message: None)
    monkeypatch.setattr(commands, "warn", lambda _message: None)
    monkeypatch.setattr(commands, "print_table", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(commands, "print_detail", lambda _pairs: None)
    monkeypatch.setattr(commands, "collect_heap_report", lambda _adapter: None)
    monkeypatch.setattr(commands, "render_heap_dump", lambda *_args, **_kwargs: None)
    runtime = commands.RtosCommandRuntime(
        "rtthread",
        "rtt",
        build_help_tree(),
        gdb_help="RT-Thread command tree. Run `rtt help` for available commands.",
        help_tree=build_help_tree,
        object_names=lambda _kind: ["worker"],
        render_check=lambda scope, target: checks.append((scope, target)),
        usage="usage: rtthread <command>",
        watch_usage="usage: rtthread watch <kind>",
        unwatch_usage="usage: rtthread unwatch <kind>",
        backtrace_usage="usage: rtthread backtrace [<task>] [--max-depth N]",
    )
    commands.clear()
    return runtime, adapter, checks


def test_runtime_dispatches_each_topic_action(monkeypatch):
    """Listings, details, backtraces, checks and the heap dump route by action."""

    runtime, adapter, checks = _runtime(monkeypatch)
    rendered: list[tuple] = []
    monkeypatch.setattr(
        commands, "render_objects", lambda kind: rendered.append(("objects", kind))
    )
    monkeypatch.setattr(commands, "render_tasks", lambda: rendered.append(("tasks",)))
    monkeypatch.setattr(commands, "render_system", lambda: rendered.append(("system",)))
    monkeypatch.setattr(
        commands,
        "render_object_detail",
        lambda kind, target: rendered.append(("detail", kind, target)),
    )
    monkeypatch.setattr(
        commands,
        "render_backtrace",
        lambda target, depth: rendered.append(("backtrace", target, depth)),
    )
    monkeypatch.setattr(commands, "render_heap", lambda: rendered.append(("heap",)))
    heap_dumps: list[tuple] = []
    monkeypatch.setattr(
        commands,
        "render_heap_dump",
        lambda *args, **kwargs: heap_dumps.append((args, kwargs)),
    )

    runtime.invoke("threads")
    runtime.invoke("semaphore work_sem")
    runtime.invoke("backtrace worker --max-depth 6")
    runtime.invoke("backtrace")
    runtime.invoke("heap")
    runtime.invoke("heap dump")
    runtime.invoke("heap dump --cell-pixel 4 --width 8")
    runtime.invoke("check")
    runtime.invoke("check thread worker")
    runtime.invoke("system")
    runtime.invoke("objects")

    assert [entry[0] for entry in rendered] == [
        "tasks",
        "detail",
        "backtrace",
        "backtrace",
        "heap",
        "system",
        "objects",
    ]
    assert rendered[1] == ("detail", "semaphore", "work_sem")
    assert rendered[2] == ("backtrace", "worker", 6)
    assert rendered[3] == ("backtrace", None, 32)
    assert checks == [("all", None), ("thread", "worker")]
    assert [dump[0] for dump in heap_dumps] == [
        ("rtthread", ""),
        ("rtthread", ""),
    ]
    assert adapter.counts["semaphore"] == 1


def test_runtime_rejects_a_heap_bitmap_narrower_than_its_cells(monkeypatch):
    """``--width`` below ``--cell-pixel`` is an argument error, not a crash."""
    warnings: list[str] = []
    runtime, _adapter, _checks = _runtime(monkeypatch)
    monkeypatch.setattr(commands, "warn", warnings.append)

    runtime.invoke("heap dump --cell-pixel 16 --width 8")

    assert warnings == [
        "usage: rtt heap dump [path] [--cell-pixel N] [--width W] [--row-bytes N]: "
        "heap bitmap width 8 is narrower than one 16-pixel cell"
    ]


def test_runtime_watch_and_unwatch_round_trip(monkeypatch):
    """Watch labels come from the typed command line and unwatch removes them."""
    infos: list[str] = []
    warnings: list[str] = []
    runtime, _adapter, _checks = _runtime(monkeypatch)
    monkeypatch.setattr(commands, "info", infos.append)
    monkeypatch.setattr(commands, "warn", warnings.append)

    runtime.invoke("watch semaphore work_sem")
    runtime.invoke("watch backtrace --max-depth 6")

    assert [entry.label for entry in commands.list_watches()] == [
        "rtt semaphore work_sem",
        "rtt backtrace --max-depth 6",
    ]
    assert infos == [
        "watching semaphore work_sem",
        "watching backtrace --max-depth 6",
    ]

    runtime.invoke("unwatch semaphore work_sem")
    runtime.invoke("unwatch backtrace")

    assert commands.list_watches() == []
    assert infos[-2:] == [
        "unwatched semaphore work_sem",
        "unwatched backtrace",
    ]

    runtime.invoke("unwatch semaphore absent")

    assert warnings == ["no such watch: semaphore absent"]


def test_runtime_reports_a_refused_watch(monkeypatch):
    """A refused watch is a warning naming the reason, and the set stays unchanged."""
    warnings: list[str] = []
    runtime, _adapter, _checks = _runtime(monkeypatch)
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(
        commands, "add_watch", lambda *_args, **_kwargs: "this adapter cannot unwind"
    )

    runtime.invoke("watch tasks")
    runtime.invoke("watch semaphore work_sem")

    assert warnings == [
        "this adapter cannot unwind",
        "this adapter cannot unwind",
    ]
    assert commands.list_watches() == []


def test_runtime_clear_watches_requires_the_all_flag(monkeypatch):
    """Bare ``unwatch`` cannot silently drop the whole set."""
    warnings: list[str] = []
    runtime, _adapter, _checks = _runtime(monkeypatch)
    monkeypatch.setattr(commands, "warn", warnings.append)
    monkeypatch.setattr(commands, "info", lambda _message: None)
    commands.add_watch("rtt tasks", "task", None)

    runtime.invoke("unwatch")
    assert len(commands.list_watches()) == 1

    runtime.invoke("unwatch --all")

    assert commands.list_watches() == []
    assert warnings == [
        "usage: rtthread unwatch <kind>: provide a watch target or --all"
    ]


def test_watch_refusals_use_the_structured_resolution(monkeypatch):
    """An adapter-owned resolver decides ambiguity and absence, not string parsing."""
    from core.object_ref import ObjectResolution

    runtime_adapter = _RuntimeAdapter()
    monkeypatch.setattr(commands, "active", lambda: runtime_adapter)
    commands.clear()

    runtime_adapter.resolution = ObjectResolution(
        status="ambiguous", message="semaphore 'x': matches 2 objects"
    )
    assert commands.add_watch("rtt sem", "semaphore", "x") == (
        "semaphore 'x': matches 2 objects"
    )

    runtime_adapter.resolution = ObjectResolution(status="ambiguous")
    assert commands.add_watch("rtt sem", "semaphore", "x") == (
        "semaphore 'x': ambiguous reference; specify a unique symbol or address"
    )

    runtime_adapter.resolution = ObjectResolution(status="not_found")
    assert commands.add_watch("rtt sem", "semaphore", "x") == (
        "semaphore 'x': not found or type not enabled"
    )

    runtime_adapter.resolution = ObjectResolution(status="found", value=object())
    assert commands.add_watch("rtt sem", "semaphore", "x") is None
    assert [entry.target for entry in commands.list_watches()] == ["x"]
    commands.clear()


def test_render_watches_is_silent_when_the_watch_outlives_its_adapter(monkeypatch):
    """A stop after ``gdr reset`` must not print stale snapshots."""
    commands.clear()
    monkeypatch.setattr(commands, "active", lambda: _WatchAdapter())
    commands.add_watch("rtt tasks", "task", None)
    infos: list[str] = []
    monkeypatch.setattr(commands, "info", infos.append)
    monkeypatch.setattr(commands, "active", lambda: None)

    commands.render_watches()

    assert infos == []
    assert len(commands.list_watches()) == 1
    commands.clear()


def test_render_entry_skips_an_adapter_that_lost_a_capability(monkeypatch):
    """A watch stays registered; a capability that disappeared renders as skipped."""
    from types import SimpleNamespace

    infos: list[str] = []
    monkeypatch.setattr(commands, "info", infos.append)
    adapter = _RuntimeAdapter()
    entry = commands.Watch(kind="backtrace", target=None, label="rtt backtrace")

    commands._render_entry(SimpleNamespace(object_counts=adapter.object_counts), entry)
    commands._render_entry(
        adapter, commands.Watch(kind="mutex", target=None, label="rtt mutex")
    )

    adapter.counts = {"task": 1, "semaphore": 1, "mutex": 1}
    monkeypatch.setattr(commands, "collect_object_listing", lambda _a, _k: None)
    commands._render_entry(
        adapter, commands.Watch(kind="mutex", target=None, label="rtt mutex")
    )

    monkeypatch.setattr(commands, "collect_object_detail", lambda _a, _k, _t: None)
    commands._render_entry(
        adapter, commands.Watch(kind="mutex", target="m1", label="rtt mutex m1")
    )

    assert infos == [
        "[gdr watch: rtt backtrace] skipped: this adapter cannot unwind task stacks",
        "[gdr watch: rtt mutex] skipped: kind not enumerable now",
        "[gdr watch: rtt mutex] skipped: kind not enumerable now",
        "[gdr watch: rtt mutex m1] skipped: kind not enumerable now",
    ]


def test_runtime_register_types_once_and_requires_gdb(monkeypatch):
    """Registration resumes after a partial failure and never double-registers."""
    from types import SimpleNamespace

    runtime, _adapter, _checks = _runtime(monkeypatch)
    registered: list[str] = []
    executed: list[str] = []
    infos: list[str] = []
    monkeypatch.setattr(
        commands,
        "gdb",
        SimpleNamespace(execute=executed.append),
    )
    monkeypatch.setattr(
        commands,
        "register_gdb_command",
        lambda _gdb, name, *_rest: registered.append(name),
    )
    monkeypatch.setattr(commands, "info", infos.append)

    runtime.register()
    runtime.register()

    assert registered == ["rtthread"]
    assert executed == ["alias rtt = rtthread"]
    assert infos == ["rtthread commands registered (alias: rtt)"]

    resumed, _adapter, _checks = _runtime(monkeypatch)
    resumed._command_registered = True
    monkeypatch.setattr(commands, "info", lambda _message: None)
    resumed.register()

    assert executed == ["alias rtt = rtthread", "alias rtt = rtthread"]
    assert registered == ["rtthread"]

    monkeypatch.setattr(commands, "gdb", None)
    without_gdb, _adapter, _checks = _runtime(monkeypatch)

    with pytest.raises(RuntimeError, match="not running inside GDB"):
        without_gdb.register()


def test_register_functions_requires_gdb():
    """Outside GDB the function registration refuses instead of half-registering."""
    commands._registered_functions.clear()

    with pytest.raises(RuntimeError, match="not running inside GDB"):
        commands.register_functions()


def _load_commands_module_with_gdb(monkeypatch, fake_gdb):
    import importlib.util
    import sys
    from pathlib import Path

    monkeypatch.setitem(sys.modules, "gdb", fake_gdb)
    path = Path(commands.__file__)
    spec = importlib.util.spec_from_file_location("core.commands_probe", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "core.commands_probe", module)
    spec.loader.exec_module(module)
    module._registered_functions.clear()
    return module


def test_make_pointer_array_packs_target_pointers(monkeypatch):
    """``$gdr_tasks()`` must return a typed host value, never a target write."""
    from types import ModuleType, SimpleNamespace

    packed: list[tuple] = []

    class _Value:
        def __init__(self, value, type_=None) -> None:
            self.value = value
            self.type = type_

        def __int__(self) -> int:
            return int(self.value)

    class _Type:
        def __init__(self, code: int = 0) -> None:
            self.code = code

        def strip_typedefs(self) -> _Type:
            return self

        def pointer(self) -> _Type:
            return _Type(3)

        def array(self, upper: int) -> tuple[str, int]:
            return ("array", upper)

    class _Pointer:
        def __init__(self, address: int) -> None:
            self.type = _Type(3)
            self.address = _Value(0)
            self._address = address

        def __int__(self) -> int:
            return self._address

    class _UnreadablePointer:
        type = _Type(3)

        def __int__(self) -> int:
            raise TypeError("unreadable")

    class _Struct:
        def __init__(self, address: int | None) -> None:
            self.type = _Type(4)
            self.address = None if address is None else _Value(address)

    fake_gdb = ModuleType("gdb")
    fake_gdb.Value = _Value  # type: ignore[attr-defined]
    fake_gdb.Function = type("_Function", (), {"__init__": lambda _self, _name: None})  # type: ignore[attr-defined]
    fake_gdb.TYPE_CODE_PTR = 3  # type: ignore[attr-defined]
    fake_gdb.error = RuntimeError  # type: ignore[attr-defined]
    module = _load_commands_module_with_gdb(monkeypatch, fake_gdb)
    module.gdb.Value = lambda *args: packed.append(args) or _Value(*args)  # type: ignore[assignment]
    monkeypatch.setattr(
        module,
        "get_arch_info",
        lambda: SimpleNamespace(endian="little", ptrsize=4),
    )

    assert module._make_pointer_array([]).value == 0
    assert module._make_pointer_array([_Struct(None)]).value == 0

    monkeypatch.setattr(module, "get_arch_info", lambda: None)
    assert module._make_pointer_array([_Pointer(0x1000)]).value == 0

    monkeypatch.setattr(
        module, "get_arch_info", lambda: SimpleNamespace(endian="big", ptrsize=3)
    )
    assert module._make_pointer_array([_Pointer(0x1000)]).value == 0

    monkeypatch.setattr(
        module, "get_arch_info", lambda: SimpleNamespace(endian="little", ptrsize=4)
    )
    packed.clear()

    pointer_buffer = module._make_pointer_array(
        [_Pointer(0x20000000), _UnreadablePointer(), _Pointer(0x20003000)]
    )
    struct_buffer = module._make_pointer_array(
        [_Struct(None), _Struct(0x20001000), _Struct(0x20002000)]
    )

    assert packed == [
        (b"\x00\x00\x00\x20\x00\x30\x00\x20", ("array", 1)),
        (b"\x00\x10\x00\x20\x00\x20\x00\x20", ("array", 1)),
    ]
    assert pointer_buffer.value == b"\x00\x00\x00\x20\x00\x30\x00\x20"
    assert struct_buffer.value == b"\x00\x10\x00\x20\x00\x20\x00\x20"


def test_register_functions_registers_the_three_names_once(monkeypatch):
    """``gdr init`` re-registers nothing, matching the API transport contract."""
    from types import ModuleType

    created: list[str] = []

    class _GdbFunction:
        def __init__(self, name: str) -> None:
            self.name = name
            created.append(name)

    fake_gdb = ModuleType("gdb")
    fake_gdb.Function = _GdbFunction  # type: ignore[attr-defined]
    fake_gdb.Value = lambda value, *_rest: value  # type: ignore[attr-defined]
    fake_gdb.TYPE_CODE_PTR = 3  # type: ignore[attr-defined]
    fake_gdb.error = RuntimeError  # type: ignore[attr-defined]
    module = _load_commands_module_with_gdb(monkeypatch, fake_gdb)

    module.register_functions()
    module.register_functions()

    assert created == ["gdr_task", "gdr_tasks", "gdr_object"]
