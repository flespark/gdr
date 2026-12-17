"""Unit tests for RT-Thread layout metadata."""

from __future__ import annotations

import pytest

import rtthread.layout as layout_module
import rtthread.layout as probe_module
import rtthread.layout as version
from core import gdb_macros
from rtthread.layout import (
    RT_OBJECT_CLASS_THREAD,
    RtConfig,
    ThreadState,
    build_layouts,
)
from rtthread.navigation import PROBE_MARKERS
from tests.support.rtthread_fixture_profiles import get_rtthread_test_profile


class _FakeGdb:
    """GDB constants needed by the heap-type probe."""

    TYPE_CODE_TYPEDEF = 1
    TYPE_CODE_PTR = 2
    TYPE_CODE_STRUCT = 3

    class error(Exception):
        pass


class _Handle:
    """Minimal ``system_heap`` handle stand-in with a GDB-like type."""

    def __init__(self, type_obj):
        self.type = type_obj


class _TypedefType:
    """``TYPE_CODE_TYPEDEF`` wrapper; the alias name lives here, not on the PTR."""

    def __init__(self, name: str, stripped):
        self.code = _FakeGdb.TYPE_CODE_TYPEDEF
        self.name = name
        self.tag = None
        self._stripped = stripped

    def strip_typedefs(self):
        return self._stripped


class _PointerType:
    """Nameless pointer after ``strip_typedefs()``, matching real GDB."""

    def __init__(self, target):
        self.code = _FakeGdb.TYPE_CODE_PTR
        self.name = None
        self.tag = None
        self._target = target

    def target(self):
        return self._target

    def strip_typedefs(self):
        return self


class _StructType:
    def __init__(self, name: str | None, tag: str | None = None):
        self.name = name
        self.tag = name if tag is None else tag
        self.code = _FakeGdb.TYPE_CODE_STRUCT

    def strip_typedefs(self):
        return self

    def fields(self):
        return ()


def _typedef_ptr_handle(typedef_name: str, target_name: str = "rt_memory") -> _Handle:
    """Build a 4.1 ``rt_smem_t`` / ``rt_slab_t`` system_heap handle."""
    return _Handle(_TypedefType(typedef_name, _PointerType(_StructType(target_name))))


def test_layout_retains_probed_stack_direction():
    """The adapter passes its target stack direction into the generic layout."""
    assert build_layouts(RtConfig(stack_grows_up=True)).stack_grows_up is True


def test_thread_state_masks_flags_and_handles_unknown_values():
    """RT-Thread state decoding belongs to the RT-Thread adapter."""
    assert ThreadState.from_raw(0x83) is ThreadState.RUNNING
    assert ThreadState.from_raw(0x07) is ThreadState.UNKNOWN


def test_layout_supplies_display_and_intrusive_list_metadata():
    """Core printers and traversal consume metadata rather than RT-Thread names."""
    layout = build_layouts(RtConfig(using_mutex=True))

    assert layout.structs["struct rt_thread"].display_name == "Thread"
    assert layout.structs["struct rt_mutex"].fields["owner"].pointee_string_path == (
        "name",
    )
    assert layout.object_types[RT_OBJECT_CLASS_THREAD].next_path == ("next",)


def test_legacy_31_profile_uses_pre_null_object_codes_and_flags_field():
    """3.1.0-3.1.2 predate the ``Null = 0`` object enum entry."""
    layout = build_layouts(RtConfig(using_semaphore=True), (3, 1, 0))

    assert layout.object_codes["thread"] == 0
    assert layout.object_codes["semaphore"] == 1
    assert layout.structs["struct rt_thread"].fields["flag"].path == ("flags",)
    assert layout.structs["struct rt_thread"].fields["stat"].path == ("stat",)
    assert "reserved" not in layout.structs["struct rt_semaphore"].fields
    from rtthread.layout import resolve_object_type_code

    assert resolve_object_type_code("semaphore", layout) == 1
    assert resolve_object_type_code("SEMAPHORE", layout) == 1


def test_resolve_object_type_code_accepts_display_and_semantic_names():
    """Type-name lookup is case-insensitive for command and convenience use."""
    from rtthread.layout import resolve_object_type_code

    layout = build_layouts(RtConfig(using_semaphore=True), (4, 0, 5))

    assert resolve_object_type_code("SEMAPHORE", layout) == 2
    assert resolve_object_type_code("semaphore", layout) == 2
    assert resolve_object_type_code("MSGQUEUE", layout) == 6
    assert resolve_object_type_code("missing", layout) is None


def test_modern_31_profile_uses_null_shifted_object_codes():
    """3.1.3 retains its enum migration and added semaphore field."""
    layout = build_layouts(
        RtConfig(using_semaphore=True, using_soft_timer=True), (3, 1, 3)
    )

    assert layout.object_codes["thread"] == 1
    assert layout.object_codes["semaphore"] == 2
    assert layout.object_types[2].name == "semaphore"
    assert "reserved" in layout.structs["struct rt_semaphore"].fields
    assert layout.list_hooks["timer_list"].head_symbol == "rt_timer_list"
    assert layout.list_hooks["timer_list"].head_index == 0
    assert layout.list_hooks["soft_timer_list"].head_symbol == "rt_soft_timer_list"
    assert layout.list_hooks["soft_timer_list"].head_index == 0


def test_4x_soft_timer_hook_requires_its_own_config_probe():
    """A device-enabled target alone does not prove soft timers are compiled."""
    no_soft = build_layouts(RtConfig(using_device=True), (4, 0, 5))
    soft = build_layouts(RtConfig(using_soft_timer=True), (4, 0, 5))

    assert "soft_timer_list" not in no_soft.list_hooks
    assert no_soft.list_hooks["timer_list"].head_symbol == "_timer_list"
    assert no_soft.list_hooks["timer_list"].head_index == 0
    assert soft.list_hooks["soft_timer_list"].head_symbol == "_soft_timer_list"
    assert soft.list_hooks["soft_timer_list"].head_index == 0


def test_messagequeue_layout_describes_receiver_suspend_list():
    """MQ always describes the receiver suspend list on the current version."""
    layout = build_layouts(RtConfig(using_messagequeue=True), (4, 0, 5))
    mq_fields = layout.structs["struct rt_messagequeue"].fields

    assert "suspend_thread" in mq_fields
    assert mq_fields["suspend_thread"].path == ("parent", "suspend_thread")


def test_mempool_layout_describes_suspend_thread_list():
    """Waiter counts come from the list, never the removed count field."""
    layout = build_layouts(RtConfig(using_mempool=True), (4, 1, 1))
    mempool = layout.structs["struct rt_mempool"].fields

    assert mempool["suspend_thread"].path == ("suspend_thread",)
    assert mempool["suspend_thread"].kind == ""
    # The old cached count field is deliberately not part of the layout.
    assert "suspend_thread_count" not in mempool


def test_mempool_layout_describes_block_list_for_detail():
    """block_list exists for detail diagnostics, not the default table."""
    layout = build_layouts(RtConfig(using_mempool=True), (4, 1, 1))
    mempool = layout.structs["struct rt_mempool"].fields

    assert mempool["block_list"].path == ("block_list",)
    assert mempool["block_list"].kind == "ptr"


def test_timer_layout_describes_parameter_field():
    """Timer detail exposes the callback parameter pointer."""
    layout = build_layouts(RtConfig(), (4, 1, 1))
    timer = layout.structs["struct rt_timer"].fields

    assert timer["parameter"].path == ("parameter",)
    assert timer["parameter"].kind == "ptr"


def test_system_heap_allocator_returns_none_without_a_handle():
    """No ``system_heap`` symbol means the 4.0 globals decide."""
    assert layout_module._system_heap_allocator(None, lambda _name: False) is None


def test_system_heap_allocator_classifies_memheap_value(monkeypatch):
    """A plain ``struct rt_memheap`` system_heap handle is memheap."""
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)
    handle = _Handle(_StructType("rt_memheap"))

    assert (
        layout_module._system_heap_allocator(handle, lambda _name: False) == "memheap"
    )


def test_system_heap_allocator_classifies_memheap_from_type_tag(monkeypatch):
    """Some GDB builds expose the struct identity on ``tag`` only."""
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)
    handle = _Handle(_StructType(None, tag="rt_memheap"))

    assert (
        layout_module._system_heap_allocator(handle, lambda _name: False) == "memheap"
    )


def test_system_heap_allocator_classifies_slab_typedef(monkeypatch):
    """A ``rt_slab_t`` typedef wins over the shared ``struct rt_memory *`` shape."""
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)
    handle = _typedef_ptr_handle("rt_slab_t")

    assert layout_module._system_heap_allocator(handle, lambda _name: False) == "slab"


def test_system_heap_allocator_defaults_to_small_mem_for_memory_pointer(monkeypatch):
    """A ``rt_smem_t`` typedef to ``struct rt_memory *`` classifies as small_mem."""
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)
    handle = _typedef_ptr_handle("rt_smem_t")

    assert (
        layout_module._system_heap_allocator(handle, lambda _name: False) == "small_mem"
    )


def test_detect_config_uses_heap_end_for_40_small_mem(monkeypatch):
    """4.0 kernels expose the system heap as static globals, not a handle."""
    import core.gdb_bridge as bridge

    present = {"heap_end", "heap_ptr", "used_mem"}
    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(
        bridge, "lookup_symbol", lambda name: object() if name in present else None
    )
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.heap_type == "small_mem"


def test_detect_config_prefers_system_heap_type_over_init_symbols(monkeypatch):
    """A 4.1 ``system_heap`` handle wins even when several allocators compile.

    The QEMU 4.1 fixture compiles ``rt_smem_init``, ``rt_slab_init`` and
    ``rt_memheap_init`` together, so the init symbols alone cannot select the
    active ``*_AS_HEAP``; the ``system_heap`` handle must decide.
    """
    import core.gdb_bridge as bridge

    present = {"rt_smem_init", "rt_slab_init", "rt_memheap_init"}
    handle = _typedef_ptr_handle("rt_smem_t")
    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(
        bridge, "lookup_symbol", lambda name: handle if name == "system_heap" else None
    )
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.heap_type == "small_mem"


def test_detect_config_classifies_slab_typedef_despite_smem_init(monkeypatch):
    """``rt_slab_t system_heap`` wins even when ``rt_smem_init`` is also linked."""
    import core.gdb_bridge as bridge

    present = {"rt_smem_init", "rt_slab_init", "rt_memheap_init"}
    handle = _typedef_ptr_handle("rt_slab_t")
    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(
        bridge, "lookup_symbol", lambda name: handle if name == "system_heap" else None
    )
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.heap_type == "slab"


def test_detect_config_probes_memtrace_from_block_header(monkeypatch):
    """MEMTRACE is proven by a block-header owner field, not a FINSH symbol."""
    import core.gdb_bridge as bridge

    present = {"heap_end"}
    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(
        bridge, "lookup_symbol", lambda name: object() if name in present else None
    )

    class _Field:
        def __init__(self, name: str):
            self.name = name

    def fake_lookup_type(name: str):
        if name == "struct heap_mem":
            return type(
                "_T",
                (),
                {
                    "fields": lambda _self=None: [_Field("magic"), _Field("thread")],
                    "strip_typedefs": lambda _self=None: _self,
                },
            )()
        return None

    monkeypatch.setattr(bridge, "lookup_type", fake_lookup_type)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.using_memtrace is True


def test_detect_config_survives_gc_sections_dynamic_only_builds(monkeypatch):
    """Dynamic-only ``rt_*_create`` builds stay detected without ``rt_*_init``."""
    import core.gdb_bridge as bridge

    present = {
        "rt_sem_create",
        "rt_mutex_create",
        "rt_event_create",
        "rt_mb_create",
        "rt_mq_create",
        "rt_mp_create",
        "rt_memheap_alloc",
        "rt_device_find",
        "rt_signal_install",
    }
    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(bridge, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.using_semaphore is True
    assert cfg.using_mutex is True
    assert cfg.using_event is True
    assert cfg.using_mailbox is True
    assert cfg.using_messagequeue is True
    assert cfg.using_mempool is True
    assert cfg.using_memheap is True
    assert cfg.using_device is True
    assert cfg.using_signals is True
    assert cfg.smp is False


def test_detect_config_uses_guarded_structs_without_any_symbols(monkeypatch):
    """``#ifdef RT_USING_*``-guarded DWARF structs alone prove each subsystem."""
    import core.gdb_bridge as bridge

    guarded = {
        "struct rt_semaphore",
        "struct rt_mutex",
        "struct rt_event",
        "struct rt_mailbox",
        "struct rt_messagequeue",
        "struct rt_memheap",
        "struct rt_mempool",
        "struct rt_device",
    }
    monkeypatch.setattr(bridge, "symbol_exists", lambda _name: False)
    monkeypatch.setattr(bridge, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(
        bridge, "lookup_type", lambda name: object() if name in guarded else None
    )
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.using_semaphore is True
    assert cfg.using_mutex is True
    assert cfg.using_event is True
    assert cfg.using_mailbox is True
    assert cfg.using_messagequeue is True
    assert cfg.using_mempool is True
    assert cfg.using_memheap is True
    assert cfg.using_device is True


def test_detect_config_keeps_disabled_subsystems_false(monkeypatch):
    """A kernel compiled without a subsystem probes it False by every route."""
    import core.gdb_bridge as bridge

    monkeypatch.setattr(bridge, "symbol_exists", lambda _name: False)
    monkeypatch.setattr(bridge, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.using_semaphore is False
    assert cfg.using_mutex is False
    assert cfg.using_event is False
    assert cfg.using_mailbox is False
    assert cfg.using_messagequeue is False
    assert cfg.using_mempool is False
    assert cfg.using_memheap is False
    assert cfg.using_device is False
    assert cfg.using_signals is False
    assert cfg.smp is False
    assert cfg.heap_type == "none"


@pytest.mark.parametrize(
    "witness",
    ("rt_cpu_index", "_cpus", "_rt_cpus", "rt_cpus", "rt_cpu_table"),
)
def test_detect_config_detects_smp_from_any_cpu_witness(witness, monkeypatch):
    """SMP detection survives ``rt_cpu_index`` inlining and renaming."""
    import core.gdb_bridge as bridge

    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name == witness)
    monkeypatch.setattr(bridge, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.smp is True


def test_detect_config_detects_smp_from_the_oncpu_thread_field(monkeypatch):
    """An RT_SMP-guarded ``oncpu`` member proves SMP without cpu globals."""
    import core.gdb_bridge as bridge

    class _Field:
        def __init__(self, name: str):
            self.name = name

    def fake_lookup_type(name: str):
        if name == "struct rt_thread":
            return type(
                "_T",
                (),
                {
                    "fields": lambda _self=None: [
                        _Field("oncpu"),
                        _Field("duration_tick"),
                    ],
                    "strip_typedefs": lambda _self=None: _self,
                },
            )()
        return None

    monkeypatch.setattr(bridge, "symbol_exists", lambda _name: False)
    monkeypatch.setattr(bridge, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(bridge, "lookup_type", fake_lookup_type)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    cfg = layout_module.detect_config()

    assert cfg.smp is True
    assert cfg.using_cpu_usage is True


def test_build_layouts_adds_heap_block_headers_for_the_probed_algorithm():
    """Only the active system-heap ABI is described; MEMTRACE fields stay optional."""
    small_40 = build_layouts(RtConfig(heap_type="small_mem", using_memtrace=True))
    assert "struct heap_mem" in small_40.structs
    assert "struct rt_small_mem" not in small_40.structs
    assert "thread" in small_40.structs["struct heap_mem"].fields

    small_41 = build_layouts(
        RtConfig(heap_type="small_mem", using_memory_object=True, using_memtrace=True)
    )
    assert "struct rt_small_mem" in small_41.structs
    assert "struct rt_small_mem_item" in small_41.structs
    assert "struct heap_mem" not in small_41.structs
    assert "thread" in small_41.structs["struct rt_small_mem_item"].fields

    memheap = build_layouts(RtConfig(heap_type="memheap", using_memtrace=True))
    assert "struct rt_memheap_item" in memheap.structs
    assert "owner_thread_name" in memheap.structs["struct rt_memheap_item"].fields
    assert "struct heap_mem" not in memheap.structs

    slab = build_layouts(RtConfig(heap_type="slab", using_memory_object=True))
    assert "struct rt_slab" in slab.structs
    assert "struct heap_mem" not in slab.structs

    unused = build_layouts(RtConfig())
    assert "struct heap_mem" not in unused.structs
    assert "struct rt_memheap_item" not in unused.structs
    assert "struct rt_slab" not in unused.structs


@pytest.mark.parametrize("value", ("3.1.0", "3.1.5", "4.0.0", "4.1.1"))
def test_validate_version_accepts_supported_interval_endpoints(value, monkeypatch):
    """Both explicitly verified intervals accept their boundary releases."""
    monkeypatch.setattr(version, "warn", lambda _message: None)

    assert version.validate_version(value) == tuple(map(int, value.split(".")))


@pytest.mark.parametrize("value", ("3.0.9", "3.1.6", "3.2.0", "4.1.2"))
def test_validate_version_rejects_unverified_gaps(value, monkeypatch):
    """Adjacent and intermediate releases are not implied by range support."""
    monkeypatch.setattr(version, "warn", lambda _message: None)

    assert version.validate_version(value) is None


def test_check_target_returns_the_parsed_target_profile(monkeypatch):
    """Bootstrap receives the parsed version the layout factory needs."""
    monkeypatch.setattr(version, "detect_target_version", lambda: None)
    monkeypatch.setattr(version, "warn", lambda _message: None)
    monkeypatch.setattr(version, "symbol_exists", lambda _name: True)

    verdict = version.check_target("3.1.3")

    assert verdict.accepted
    assert verdict.version == (3, 1, 3)
    assert verdict.note is not None, "an unexported version is recorded, not hidden"
    assert verdict.markers == PROBE_MARKERS


def test_detect_target_version_uses_declared_packed_hex_encoding(monkeypatch):
    monkeypatch.setattr(
        version,
        "lookup_symbol",
        lambda name: 0x40005 if name == "RT_VER_NUM" else None,
    )
    monkeypatch.setattr(version, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(
        version, "read_macro_int_in_source", lambda _name, _source: None
    )
    monkeypatch.setattr(version, "read_int", lambda value: value)

    assert version.detect_target_version() == (4, 0, 5)


def test_detect_target_version_uses_macros_when_symbols_are_absent(monkeypatch):
    """Version macros are read through ``info macro``, not inferior evaluation."""
    monkeypatch.setattr(version, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(
        version,
        "read_macro_int_in_source",
        lambda name, _source: 0x40005 if name == "RT_VER_NUM" else None,
    )
    monkeypatch.setattr(version, "read_int", lambda value: value)

    assert version.detect_target_version() == (4, 0, 5)


@pytest.mark.parametrize("allow_unverified", [False, True])
def test_check_target_rejects_a_target_mismatch(monkeypatch, allow_unverified):
    """A mismatch refuses registration; the GDB session keeps running."""
    warnings: list[str] = []
    monkeypatch.setattr(version, "warn", warnings.append)
    monkeypatch.setattr(version, "detect_target_version", lambda: (4, 0, 5))
    monkeypatch.setattr(version, "symbol_exists", lambda _name: False)

    verdict = version.check_target("3.1.3", allow_unverified=allow_unverified)

    assert not verdict.accepted
    assert verdict.code == "version_mismatch"
    assert warnings == [
        "RT-Thread version mismatch: requested 3.1.3, but target exports 4.0.5"
    ]
    assert verdict.message == warnings[0]


def test_check_target_refuses_a_target_without_any_marker(monkeypatch):
    """No RT-Thread symbol means no adapter: every read would come back empty."""
    warnings: list[str] = []
    monkeypatch.setattr(version, "warn", warnings.append)
    monkeypatch.setattr(version, "symbol_exists", lambda _name: False)
    monkeypatch.setattr(version, "detect_target_version", lambda: None)
    monkeypatch.setattr(version, "loaded_object_path", lambda: "/fw/rtthread.elf")

    verdict = version.check_target("4.0.5")

    assert not verdict.accepted
    assert verdict.code == "no_target_evidence"
    assert "--allow-unverified" in warnings[-1]


def test_check_target_without_a_symbol_file_names_file(monkeypatch):
    """`load` without `file` gets the actionable hint, not the load hint."""
    warnings: list[str] = []
    monkeypatch.setattr(version, "warn", warnings.append)
    monkeypatch.setattr(version, "symbol_exists", lambda _name: False)
    monkeypatch.setattr(version, "detect_target_version", lambda: None)
    monkeypatch.setattr(version, "loaded_object_path", lambda: None)

    verdict = version.check_target("4.0.5")

    assert not verdict.accepted
    assert verdict.code == "no_target_evidence"
    assert "`file <elf>`" in warnings[-1]
    assert "`load` only writes the target memory" in warnings[-1]


def test_allow_unverified_keeps_the_escape_hatch_open(monkeypatch):
    """A modified or stripped kernel must still be debuggable on request."""
    warnings: list[str] = []
    monkeypatch.setattr(version, "warn", warnings.append)
    monkeypatch.setattr(version, "symbol_exists", lambda _name: False)
    monkeypatch.setattr(version, "detect_target_version", lambda: None)

    verdict = version.check_target("4.0.5", allow_unverified=True)

    assert verdict.accepted
    assert verdict.version == (4, 0, 5)
    assert verdict.markers == ()
    assert verdict.note is not None and "--allow-unverified" in verdict.note


def test_check_target_rejects_an_unsupported_version_argument(monkeypatch):
    monkeypatch.setattr(version, "warn", lambda _message: None)

    verdict = version.check_target("9.9.9")

    assert not verdict.accepted
    assert verdict.code == "unsupported_version"


def _stub(monkeypatch, *, present: tuple[str, ...], version):
    """Make only *present* markers resolve, and pin the version detection."""
    monkeypatch.setattr(probe_module, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(probe_module, "detect_target_version", lambda: version)


def test_probe_returns_none_when_no_marker_matches(monkeypatch):
    """An adapter with nothing to claim must not appear in the report."""
    _stub(monkeypatch, present=(), version=None)

    assert probe_module.probe() is None


def test_probe_reports_an_exact_version_with_its_evidence(monkeypatch):
    """A resolvable version is ``exact``, and the evidence names its source."""
    _stub(monkeypatch, present=PROBE_MARKERS[:2], version=(4, 0, 5))

    candidate = probe_module.probe()

    assert candidate is not None
    assert candidate.confidence == "exact"
    assert candidate.version == "4.0.5"
    assert candidate.evidence[0] == f"symbol: {PROBE_MARKERS[0]}"
    assert "RT_VER_NUM" in candidate.evidence[-1]


def test_probe_reports_an_unreadable_version_as_undetected(monkeypatch):
    """Detected, but versionless: the caller must ask, and is told how to fix it."""
    _stub(monkeypatch, present=PROBE_MARKERS[:1], version=None)

    candidate = probe_module.probe()

    assert candidate is not None
    assert candidate.confidence == "undetected"
    assert candidate.version is None
    assert "readable" in candidate.evidence[-1]
    assert "-g3" in candidate.detail


def test_legacy_31_profile_has_pre_null_object_codes():
    """3.1.0-3.1.2 use object codes before the Null enum entry."""
    profile = get_rtthread_test_profile("3.1.2", "cortex-a9")

    assert profile.semaphore_code == 0x01
    assert profile.mutex_code == 0x02
    assert profile.event_code == 0x03
    assert profile.mailbox_code == 0x04
    assert profile.msgqueue_code == 0x05
    assert profile.mempool_code == 0x07
    assert profile.timer_code == 0x09
    assert profile.semaphore_name == "test_sem"
    assert profile.mutex_name == "test_mutex"
    assert profile.event_name == "test_event"
    assert profile.mailbox_name == "test_mailbox"
    assert profile.msgqueue_name == "test_msgqueue"
    assert profile.mempool_name == "test_mempool"
    assert profile.timer_name == "test_timer"
    assert profile.current_thread_expression == "rt_current_thread"


def test_modern_31_profile_has_null_shifted_object_codes():
    """3.1.3 inserted the Null object enum member at zero."""
    profile = get_rtthread_test_profile("3.1.3", "cortex-a9")

    assert profile.semaphore_code == 0x02
    assert profile.mutex_code == 0x03
    assert profile.event_code == 0x04
    assert profile.mailbox_code == 0x05
    assert profile.msgqueue_code == 0x06
    assert profile.mempool_code == 0x08
    assert profile.timer_code == 0x0A
    assert profile.current_thread_expression == "rt_current_thread"


def test_modern_profile_has_null_shifted_codes_and_smp_current_thread():
    """Cortex-A9 4.x uses shifted codes and the per-CPU table as current thread."""
    profile = get_rtthread_test_profile("4.0.5", "cortex-a9")

    assert profile.semaphore_code == 0x02
    assert profile.mutex_code == 0x03
    assert profile.event_code == 0x04
    assert profile.mailbox_code == 0x05
    assert profile.msgqueue_code == 0x06
    assert profile.mempool_code == 0x08
    assert profile.timer_code == 0x0A
    assert profile.semaphore_name == "test_sem"
    assert profile.mutex_name == "test_mutex"
    assert profile.timer_name == "test_timer"
    assert profile.current_thread_expression == "_cpus"


def test_rv64_profile_uses_global_current_thread():
    """The RV64 fixture keeps the global current-thread handle."""
    profile = get_rtthread_test_profile("4.1.1", "rv64")

    assert profile.semaphore_code == 0x02
    assert profile.mutex_code == 0x03
    assert profile.event_code == 0x04
    assert profile.mailbox_code == 0x05
    assert profile.msgqueue_code == 0x06
    assert profile.mempool_code == 0x08
    assert profile.timer_code == 0x0A
    assert profile.mutex_name == "test_mutex"
    assert profile.timer_name == "test_timer"
    assert profile.current_thread_expression == "rt_current_thread"


class _ArrayGdb:
    """GDB constants needed by the CPU-count probe."""

    TYPE_CODE_ARRAY = 7

    class error(Exception):
        pass


class _ArrayType:
    """``_cpus[RT_CPUS_NR]`` type stand-in with a GDB range tuple."""

    def __init__(self, low: int, high: int, code: int = _ArrayGdb.TYPE_CODE_ARRAY):
        self.code = code
        self._range = (low, high)

    def range(self) -> tuple[int, int]:
        return self._range

    def strip_typedefs(self):
        return self


class _ArraySymbol:
    def __init__(self, type_obj) -> None:
        self.type = type_obj


def test_probe_cpu_count_reads_the_cpu_table_length(monkeypatch):
    """The array length is the configured CPU count, not a platform default."""
    monkeypatch.setattr(layout_module, "gdb", _ArrayGdb)
    symbols = {"_cpus": _ArraySymbol(_ArrayType(0, 3))}

    assert layout_module._probe_cpu_count(symbols.get) == 4


def test_probe_cpu_count_skips_a_table_that_is_not_an_array(monkeypatch):
    """A scalar CPU handle is not a count, so the macro probe answers."""
    monkeypatch.setattr(layout_module, "gdb", _ArrayGdb)
    monkeypatch.setattr(layout_module, "read_macro_int", lambda _name: 2)
    symbols = {"_cpus": _ArraySymbol(_ArrayType(0, 3, code=0))}

    assert layout_module._probe_cpu_count(symbols.get) == 2


def test_probe_cpu_count_is_unknown_without_an_inspectable_table(monkeypatch):
    """An unreadable table and an absent macro leave the count unknown."""
    monkeypatch.setattr(layout_module, "gdb", _ArrayGdb)
    monkeypatch.setattr(layout_module, "read_macro_int", lambda _name: 0)

    class _UnreadableSymbol:
        @property
        def type(self):
            raise TypeError("no type")

    assert layout_module._probe_cpu_count(lambda _name: _UnreadableSymbol()) is None


def test_messagequeue_sender_list_gates_on_the_version_window():
    """The sender wait list exists only on 3.1.4-3.1.5 and 4.0.2 and later."""
    assert layout_module._messagequeue_has_sender_list((3, 1, 4)) is True
    assert layout_module._messagequeue_has_sender_list((3, 1, 5)) is True
    assert layout_module._messagequeue_has_sender_list((3, 1, 3)) is False
    assert layout_module._messagequeue_has_sender_list((4, 0, 1)) is False
    assert layout_module._messagequeue_has_sender_list((4, 0, 2)) is True


def test_messagequeue_layout_omits_the_sender_list_on_400_and_401():
    """4.0.0-4.0.1 dropped ``suspend_sender_thread``; the field is not described."""
    fields = (
        build_layouts(RtConfig(using_messagequeue=True), (4, 0, 1))
        .structs["struct rt_messagequeue"]
        .fields
    )

    assert "suspend_sender_thread" not in fields
    assert "suspend_thread" in fields


def test_resolve_object_type_code_rejects_an_unnamed_type():
    """A blank type name cannot resolve to an object code."""
    from rtthread.layout import resolve_object_type_code

    assert resolve_object_type_code("   ", build_layouts(RtConfig())) is None


def test_resolve_object_type_code_falls_back_to_the_registry_names():
    """A layout without semantic codes still resolves through the type names."""
    from rtthread.layout import (
        ObjectTypeInfo,
        RtThreadLayout,
        resolve_object_type_code,
    )

    layout = RtThreadLayout(
        object_types={
            7: ObjectTypeInfo(
                7,
                "struct rt_event",
                ("parent", "list"),
                ("next",),
                name="Event",
            )
        }
    )

    assert resolve_object_type_code("event", layout) == 7
    assert resolve_object_type_code("missing", layout) is None


def test_system_heap_allocator_falls_back_to_the_smem_init_symbol(monkeypatch):
    """An unnamed handle is small_mem only when ``rt_smem_init`` is exported."""
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)
    handle = _Handle(_StructType("rt_unknown"))

    assert (
        layout_module._system_heap_allocator(
            handle, lambda name: name == "rt_smem_init"
        )
        == "small_mem"
    )
    assert layout_module._system_heap_allocator(handle, lambda _name: False) is None


def test_system_heap_allocator_degrades_on_an_uninspectable_handle(monkeypatch):
    """A handle whose type cannot be read is not classified."""
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    class _UnreadableHandle:
        @property
        def type(self):
            raise TypeError("no type")

    assert (
        layout_module._system_heap_allocator(_UnreadableHandle(), lambda _name: False)
        is None
    )


def test_probe_using_memtrace_continues_past_a_header_without_an_owner_field():
    """A block header without an owner member is not memtrace evidence."""

    class _Field:
        def __init__(self, name: str) -> None:
            self.name = name

    class _TypeWithFields:
        def __init__(self, *names: str) -> None:
            self._names = names

        def strip_typedefs(self):
            return self

        def fields(self):
            return tuple(_Field(name) for name in self._names)

    def lookup_type(name: str):
        return _TypeWithFields("magic", "used") if name == "struct heap_mem" else None

    assert (
        layout_module._probe_using_memtrace(
            lookup_type, lambda name: name == "memcheck"
        )
        is True
    )
    assert layout_module._probe_using_memtrace(
        lambda _name: None, lambda _n: False
    ) is (False)


@pytest.mark.parametrize(
    ("present", "expected"),
    [({"memusage"}, "slab"), ({"_heap"}, "memheap")],
)
def test_detect_config_classifies_the_40_heap_globals(present, expected, monkeypatch):
    """4.0 kernels name the allocator through their static heap globals."""
    import core.gdb_bridge as bridge

    monkeypatch.setattr(bridge, "symbol_exists", lambda name: name in present)
    monkeypatch.setattr(
        bridge, "lookup_symbol", lambda name: object() if name in present else None
    )
    monkeypatch.setattr(bridge, "lookup_type", lambda _name: None)
    monkeypatch.setattr(gdb_macros, "macro_defined", lambda _name: False)
    monkeypatch.setattr(layout_module, "read_macro_int", lambda _name: None)
    monkeypatch.setattr(layout_module, "gdb", _FakeGdb)

    assert layout_module.detect_config().heap_type == expected


def test_thread_layout_adds_smp_and_optional_config_fields():
    """SMP and the optional thread members are described only when compiled in."""
    cfg = RtConfig(
        smp=True,
        using_event=True,
        using_cpu_usage=True,
        thread_has_pthread_data=True,
    )
    thread = build_layouts(cfg, (4, 1, 1)).structs["struct rt_thread"].fields

    assert thread["bind_cpu"].path == ("bind_cpu",)
    assert thread["oncpu"].summary is True
    assert thread["scheduler_lock_nest"].path == ("scheduler_lock_nest",)
    assert thread["cpus_lock_nest"].path == ("cpus_lock_nest",)
    assert thread["critical_lock_nest"].path == ("critical_lock_nest",)
    assert thread["event_set"].path == ("event_set",)
    assert thread["event_info"].path == ("event_info",)
    assert thread["duration_tick"].path == ("duration_tick",)
    assert thread["pthread_data"].kind == "ptr"


def test_thread_layout_omits_fields_the_kernel_did_not_compile():
    """A kernel without init_priority or SMP gets neither field."""
    thread = (
        build_layouts(RtConfig(thread_has_init_priority=False), (4, 1, 1))
        .structs["struct rt_thread"]
        .fields
    )

    assert "init_priority" not in thread
    assert "bind_cpu" not in thread
    assert "event_set" not in thread
    assert "duration_tick" not in thread
    assert "pthread_data" not in thread


def test_build_layouts_describes_event_mailbox_and_memheap_structs():
    """Each enabled IPC struct is described with its field kinds and summaries."""
    layout = build_layouts(
        RtConfig(using_event=True, using_mailbox=True, using_memheap=True), (4, 1, 1)
    )
    event = layout.structs["struct rt_event"].fields
    mailbox = layout.structs["struct rt_mailbox"].fields
    memheap = layout.structs["struct rt_memheap"].fields

    assert event["set"].kind == "hex"
    assert event["set"].summary is True
    assert mailbox["msg_pool"].kind == "ptr"
    assert mailbox["size"].summary is True
    assert mailbox["in_offset"].summary is True
    assert mailbox["out_offset"].summary is True
    assert mailbox["suspend_sender_thread"].path == ("suspend_sender_thread",)
    assert mailbox["suspend_sender_thread"].kind == ""
    assert memheap["start_addr"].kind == "ptr"
    assert memheap["pool_size"].summary is True
    assert memheap["available_size"].summary is True
    assert memheap["max_used_size"].path == ("max_used_size",)


def test_heap_block_headers_omit_memtrace_owner_fields():
    """Without MEMTRACE the block headers carry no owner member."""
    small_40 = build_layouts(RtConfig(heap_type="small_mem"))
    small_41 = build_layouts(RtConfig(heap_type="small_mem", using_memory_object=True))
    memheap = build_layouts(RtConfig(heap_type="memheap"))

    assert "thread" not in small_40.structs["struct heap_mem"].fields
    assert "thread" not in small_41.structs["struct rt_small_mem_item"].fields
    assert "owner_thread_name" not in memheap.structs["struct rt_memheap_item"].fields


def test_detect_target_version_prefers_the_ordinal_triplet(monkeypatch):
    """The 3.1.x ordinals are readable where no packed version exists."""
    monkeypatch.setattr(version, "_version_triplet", lambda: (3, 1, 3))

    assert version.detect_target_version() == (3, 1, 3)


def test_detect_target_version_is_none_without_any_exported_constant(monkeypatch):
    """No packed constant and no readable macro leaves the version unknown."""
    monkeypatch.setattr(version, "_version_triplet", lambda: None)
    monkeypatch.setattr(version, "lookup_symbol", lambda _name: None)
    monkeypatch.setattr(
        version, "read_macro_int_in_source", lambda _name, _source: None
    )
    monkeypatch.setattr(version, "read_int", lambda value: value)

    assert version.detect_target_version() is None


def test_object_information_layout_is_read_from_the_kernel_layout():
    """Registry traversal borrows the struct layout instead of rebuilding it."""
    from rtthread.layout import RtThreadLayout

    layout = build_layouts(RtConfig())

    assert (
        layout_module.object_information_layout(layout)
        is layout.structs["struct rt_object_information"]
    )
    assert layout_module.object_information_layout(RtThreadLayout()) is None
