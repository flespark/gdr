"""Unit tests for the active adapter registry and convenience-function registration."""

from __future__ import annotations

import pytest

import core.adapter as adapter_api
import core.commands as functions
from core.adapter import RtosAdapter
from core.layout import FieldKind, ListHook, StructField, StructLayout, SupportsStructs
from core.presentation import ObjectTable


class _Adapter(RtosAdapter):
    def find_task(self, name):  # noqa: ARG002
        return None

    def find_object(self, kind, name):  # noqa: ARG002
        return None

    def object_counts(self):
        return {}

    def object_table(self, kind):  # noqa: ARG002
        return None

    def object_detail(self, kind, name):  # noqa: ARG002
        return None

    def iter_tasks(self):
        return iter(())

    def task_table(self):
        return ObjectTable()

    def system_summary(self):
        raise AssertionError("not called")


def test_adapter_api_rejects_replacing_the_active_adapter(monkeypatch):
    first = _Adapter()
    second = _Adapter()
    monkeypatch.setattr(adapter_api, "_active", None)
    adapter_api.register(first)
    adapter_api.register(first)
    with pytest.raises(RuntimeError, match="already initialized"):
        adapter_api.register(second)
    assert adapter_api.active() is first


def test_session_identity_carries_the_verification_note(monkeypatch):
    """A plugin cannot read init output, so the caveat lives on the session."""
    monkeypatch.setattr(adapter_api, "_active", None)
    adapter_api.register(
        _Adapter(),
        rtos="rtthread",
        version="4.0.5",
        verification_note="no RT-Thread symbol matched",
    )

    assert adapter_api.session_meta() == ("rtthread", "4.0.5")
    assert adapter_api.verification_note() == "no RT-Thread symbol matched"

    adapter_api.reset()

    assert adapter_api.verification_note() is None, "reset must drop the caveat"


def test_register_functions_resumes_after_a_partial_failure(monkeypatch):
    calls: list[str] = []
    task_array_attempts = 0

    def register_task_array():
        nonlocal task_array_attempts
        task_array_attempts += 1
        calls.append("gdr_tasks")
        if task_array_attempts == 1:
            raise RuntimeError("registration interrupted")

    monkeypatch.setattr(functions, "gdb", object())
    monkeypatch.setattr(functions, "_registered_functions", set())
    monkeypatch.setattr(
        functions, "GdrTaskFunction", lambda: calls.append("gdr_task"), raising=False
    )
    monkeypatch.setattr(
        functions, "GdrTasksFunction", register_task_array, raising=False
    )
    monkeypatch.setattr(
        functions,
        "GdrObjectFunction",
        lambda: calls.append("gdr_object"),
        raising=False,
    )

    with pytest.raises(RuntimeError, match="registration interrupted"):
        functions.register_functions()

    functions.register_functions()
    functions.register_functions()

    assert calls == ["gdr_task", "gdr_tasks", "gdr_tasks", "gdr_object"]
    assert functions._registered_functions == {
        "gdr_task",
        "gdr_tasks",
        "gdr_object",
    }


def test_layout_metadata_defaults_and_supports_structs_protocol():
    """Core layout metadata dataclasses carry stable defaults and satisfy SupportsStructs."""
    field_spec = StructField(("stat",))
    assert field_spec.kind == ""
    assert field_spec.summary is False
    assert field_spec.enum_map is None
    assert field_spec.pointee_string_path is None
    assert field_spec.formatter is None

    struct_spec = StructLayout("struct item")
    assert struct_spec.fields == {}
    assert struct_spec.display_name is None

    hook = ListHook("head", ("node",), "struct item", ("next",))
    assert hook.head_index is None

    class _AdapterLayout:
        def __init__(self, structs: dict[str, StructLayout]) -> None:
            self.structs = structs

    def _accept_structs(layout: SupportsStructs) -> dict[str, StructLayout]:
        return layout.structs

    adapter_layout = _AdapterLayout({"struct item": struct_spec})
    assert _accept_structs(adapter_layout) == {"struct item": struct_spec}
    kind: FieldKind = "hex"
    assert StructField(("mask",), kind=kind).kind == "hex"
