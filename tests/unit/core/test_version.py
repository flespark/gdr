"""Tests for shared version parsing and target-number decoding."""

from __future__ import annotations

from typing import Any, cast

import pytest

from core.api import probe_to_dict
from core.version import (
    ProbeCandidate,
    TargetVerdict,
    VersionPolicy,
    check_target_verdict,
    collect_candidates,
    decode_decimal_version,
    decode_packed_hex_version,
    decode_version,
    format_version,
    parse_version,
    read_version_triplet,
    register_probe,
    registered_probes,
    reset_probes,
    resolve_candidate,
    validate_target_version,
    version_in_ranges,
)


def test_shared_version_parser_and_formatter():
    value = parse_version("4.0.5")
    assert value == (4, 0, 5)
    assert value is not None and format_version(value) == "4.0.5"
    assert format_version((0, 0, 0)) == "0.0.0"
    assert parse_version("0.0.0") == (0, 0, 0)
    assert parse_version("4.0") is None
    assert parse_version("4.0.5.1") is None
    assert parse_version("4.0.a") is None
    assert parse_version("") is None


def test_decode_version_respects_declared_encoding_and_ranges():
    ranges = (((4, 0, 0), (4, 1, 1)),)
    assert decode_version(40005, ("decimal",), ranges) == (4, 0, 5)
    assert decode_version(0x40005, ("packed-hex",), ranges) == (4, 0, 5)
    assert decode_version(40005, ("packed-hex",), ranges) is None
    assert version_in_ranges((4, 0, 0), ranges)
    assert version_in_ranges((4, 1, 1), ranges)
    assert not version_in_ranges((3, 9, 9), ranges)
    assert not version_in_ranges((4, 1, 2), ranges)
    assert not version_in_ranges((4, 0, 5), ())


def test_decode_decimal_and_packed_hex_boundaries():
    assert decode_decimal_version(9999) is None
    assert decode_decimal_version(0) is None
    assert decode_decimal_version(-1) is None
    assert decode_decimal_version(10000) == (1, 0, 0)
    assert decode_decimal_version(40100) == (4, 1, 0)
    assert decode_decimal_version(40205) == (4, 2, 5)
    assert decode_decimal_version(123456) == (12, 34, 56)

    assert decode_packed_hex_version(0) is None
    assert decode_packed_hex_version(-1) is None
    assert decode_packed_hex_version(0x1000000) is None
    assert decode_packed_hex_version(1) == (0, 0, 1)
    assert decode_packed_hex_version(0x040302) == (4, 3, 2)
    assert decode_packed_hex_version(0xFFFFFF) == (255, 255, 255)


def test_decode_version_skips_none_and_duplicate_candidates():
    # 0x000201 == 513 (< 10000 for decimal, (0, 2, 1) for packed-hex).
    assert decode_version(
        513, ("decimal", "packed-hex"), (((0, 2, 0), (0, 2, 9)),)
    ) == (0, 2, 1)
    # Repeated encoding hits the `candidate in seen` guard before returning None
    # without re-checking ranges for the duplicate candidate.
    comparisons = 0

    class _CountingVersion(tuple):
        def __le__(self, other: tuple[Any, ...]) -> bool:
            nonlocal comparisons
            comparisons += 1
            return super().__le__(other)

    lower = _CountingVersion((5, 0, 0))
    assert (
        decode_version(
            40005,
            ("decimal", "decimal"),
            ((cast(Any, lower), (5, 1, 0)),),
        )
        is None
    )
    assert comparisons == 1
    # First encoding out of range, second encoding in range.
    assert decode_version(
        0x40005, ("decimal", "packed-hex"), (((4, 0, 0), (4, 1, 0)),)
    ) == (4, 0, 5)


def _dict_list(value: object) -> list[dict[str, object]]:
    """Narrow a serialized list of objects for typed assertions."""
    assert isinstance(value, list)
    result: list[dict[str, object]] = []
    for item in value:
        assert isinstance(item, dict)
        result.append(item)
    return result


@pytest.fixture(autouse=True)
def _clean_registry():
    """Every test starts and ends with an empty probe registry."""
    reset_probes()
    yield
    reset_probes()


def _strings(value: object) -> list[str]:
    """Narrow a serialized list of strings for typed assertions."""
    assert isinstance(value, list)
    result: list[str] = []
    for item in value:
        assert isinstance(item, str)
        result.append(item)
    return result


def test_registry_is_idempotent_and_resettable():
    """Re-sourcing core.py must not register the same probe twice."""

    def probe() -> ProbeCandidate | None:
        return None

    register_probe(probe)
    register_probe(probe)

    assert registered_probes() == (probe,)
    reset_probes()
    assert registered_probes() == ()


def test_candidates_are_ordered_by_confidence_then_name():
    """A client can take the first row without re-implementing the ranking."""
    register_probe(
        lambda: ProbeCandidate("aaa-undetected", "undetected", detail="only markers")
    )
    register_probe(lambda: ProbeCandidate("mmm-range", "range"))
    register_probe(lambda: ProbeCandidate("zzz-exact", "exact", version="1.0.0"))
    register_probe(lambda: ProbeCandidate("a-first", "exact", version="2.0.0"))
    register_probe(lambda: None)

    ordered = collect_candidates()

    assert [(item.rtos, item.confidence) for item in ordered] == [
        ("a-first", "exact"),
        ("zzz-exact", "exact"),
        ("mmm-range", "range"),
        ("aaa-undetected", "undetected"),
    ]


def test_collect_candidates_uses_explicit_probes_and_fallback_order():
    """Explicit probe iterables bypass the global registry and fallback ranks last."""
    register_probe(lambda: ProbeCandidate("from-registry", "exact", version="1.0.0"))

    explicit = collect_candidates(
        [
            lambda: ProbeCandidate("aaa-unknown", cast(Any, "unknown")),
            lambda: ProbeCandidate("zzz-undetected", "undetected"),
            lambda: None,
        ]
    )

    assert [(item.rtos, item.confidence) for item in explicit] == [
        ("zzz-undetected", "undetected"),
        ("aaa-unknown", "unknown"),
    ]


def test_resolution_requires_exactly_one_exact_candidate():
    """A range, an undetected version or two adapters must be a question."""
    exact = ProbeCandidate("rtthread", "exact", version="4.0.5")
    assert resolve_candidate([exact]).version == "4.0.5"

    assert resolve_candidate([]) is None
    assert resolve_candidate([ProbeCandidate("rtthread", "range")]) is None
    assert (
        resolve_candidate(
            [exact, ProbeCandidate("freertos", "exact", version="10.3.1")]
        )
        is None
    )


def test_probe_payload_carries_evidence_and_the_resolved_pair():
    """The machine reader sees the proof, not only a verdict."""
    payload = probe_to_dict(
        [
            ProbeCandidate(
                rtos="freertos",
                confidence="range",
                evidence=("symbol: pxCurrentTCB", "layout: xTaskRunState absent"),
                detail="confirm the version manually",
            )
        ]
    )

    assert payload["resolved"] is None
    candidate = _dict_list(payload["candidates"])[0]
    assert candidate["rtos"] == "freertos"
    assert candidate["version"] is None
    assert _strings(candidate["evidence"])[1] == "layout: xTaskRunState absent"
    assert candidate["detail"] == "confirm the version manually"


def test_a_raising_probe_propagates_instead_of_blanking_the_report():
    """A probe defect is a programming error, not a silent empty report.

    Expected target-access failures are already absorbed by the probe helpers
    (``symbol_exists`` and the read helpers degrade to safe defaults), so a
    raise that reaches here is a defect: it must surface through the command
    guard instead of being swallowed into "no RTOS detected".
    """

    def explode() -> ProbeCandidate | None:
        raise RuntimeError("probe defect")

    register_probe(explode)

    with pytest.raises(RuntimeError, match="probe defect"):
        collect_candidates()


def _policy(*, invalid: tuple[str, ...] = ("bad version: {value}",)) -> VersionPolicy:
    return VersionPolicy(
        name="demo",
        ranges=(((4, 0, 0), (4, 1, 9)),),
        invalid=invalid,
        supported="supported: 4.0.0-4.1.9",
        unverified="demo target did not export version",
    )


def test_validate_target_version_covers_invalid_out_of_range_and_valid():
    warnings: list[str] = []
    assert validate_target_version("4.0", _policy(), warnings.append) is None
    assert warnings == ["bad version: 4.0"]

    no_msg_warnings: list[str] = []
    assert (
        validate_target_version("bad", _policy(invalid=()), no_msg_warnings.append)
        is None
    )
    assert no_msg_warnings == []

    range_warnings: list[str] = []
    assert validate_target_version("3.9.9", _policy(), range_warnings.append) is None
    assert range_warnings == [
        "unsupported demo version: '3.9.9'",
        "supported: 4.0.0-4.1.9",
    ]

    ok_warnings: list[str] = []
    assert validate_target_version("4.0.5", _policy(), ok_warnings.append) == (4, 0, 5)
    assert ok_warnings == []


def test_read_version_triplet_stops_at_missing_and_preserves_zero():
    calls: list[str] = []

    def make_reader(values: dict[str, int | None]):
        def _read(name: str) -> int | None:
            calls.append(name)
            return values.get(name)

        return _read

    names = ("MAJ", "MIN", "PAT")

    calls.clear()
    assert read_version_triplet(names, make_reader({})) is None
    assert calls == ["MAJ"]

    calls.clear()
    assert read_version_triplet(names, make_reader({"MAJ": 0})) is None
    assert calls == ["MAJ", "MIN"]

    calls.clear()
    assert read_version_triplet(names, make_reader({"MAJ": 0, "MIN": 0})) is None
    assert calls == ["MAJ", "MIN", "PAT"]

    calls.clear()
    assert read_version_triplet(names, make_reader({"MAJ": 0, "MIN": 0, "PAT": 0})) == (
        0,
        0,
        0,
    )
    assert calls == ["MAJ", "MIN", "PAT"]


def test_check_target_verdict_covers_refusals_notes_and_exact_match():
    policy = _policy()

    # 1. Invalid / unsupported version
    warns: list[str] = []
    v_bad = check_target_verdict(
        "4.0",
        policy,
        markers=("sym_a",),
        has_symbol=lambda _s: True,
        detect_version=lambda: (4, 0, 5),
        object_path=lambda: "/app.elf",
        warn=warns.append,
    )
    assert v_bad == TargetVerdict(
        code="unsupported_version",
        message="invalid or unsupported demo version: '4.0'",
    )
    assert v_bad.accepted is False
    assert warns == ["bad version: 4.0"]

    # 2. Version mismatch
    warns.clear()
    v_mismatch = check_target_verdict(
        "4.0.5",
        policy,
        markers=("sym_a",),
        has_symbol=lambda _s: True,
        detect_version=lambda: (4, 1, 0),
        object_path=lambda: "/app.elf",
        warn=warns.append,
    )
    expected_msg = "demo version mismatch: requested 4.0.5, but target exports 4.1.0"
    assert v_mismatch == TargetVerdict(code="version_mismatch", message=expected_msg)
    assert v_mismatch.accepted is False
    assert warns == [expected_msg]

    # 3. No target evidence, no symbol file loaded
    warns.clear()
    v_no_file = check_target_verdict(
        "4.0.5",
        policy,
        markers=("sym_a", "sym_b"),
        has_symbol=lambda _s: False,
        detect_version=lambda: None,
        object_path=lambda: None,
        warn=warns.append,
    )
    expected_no_file = (
        "no demo symbol matched on this target; "
        "GDB has no symbol file loaded -- run `file <elf>` first "
        "(`load` only writes the target memory), "
        "or pass --allow-unverified to register anyway"
    )
    assert v_no_file == TargetVerdict(
        code="no_target_evidence", message=expected_no_file
    )
    assert v_no_file.accepted is False
    assert warns == [expected_no_file]

    # 4. No target evidence, symbol file loaded
    warns.clear()
    v_no_img = check_target_verdict(
        "4.0.5",
        policy,
        markers=("sym_a",),
        has_symbol=lambda _s: False,
        detect_version=lambda: None,
        object_path=lambda: "/app.elf",
        warn=warns.append,
    )
    expected_no_img = (
        "no demo symbol matched on this target; load the image first, "
        "or pass --allow-unverified to register anyway"
    )
    assert v_no_img == TargetVerdict(code="no_target_evidence", message=expected_no_img)
    assert v_no_img.accepted is False
    assert warns == [expected_no_img]

    # 5. No target evidence, allow_unverified=True
    warns.clear()
    v_forced = check_target_verdict(
        "4.0.5",
        policy,
        markers=("sym_a",),
        has_symbol=lambda _s: False,
        detect_version=lambda: None,
        object_path=lambda: None,
        warn=warns.append,
        allow_unverified=True,
    )
    forced_note = (
        "no demo symbol matched; registration was forced with --allow-unverified"
    )
    assert v_forced == TargetVerdict(version=(4, 0, 5), note=forced_note, markers=())
    assert v_forced.accepted is True
    assert warns == [forced_note]

    # 6. Markers matched, actual version None -> unverified note
    warns.clear()
    v_unverified = check_target_verdict(
        "4.0.5",
        policy,
        markers=("sym_a", "sym_b"),
        has_symbol=lambda s: s == "sym_b",
        detect_version=lambda: None,
        object_path=lambda: "/app.elf",
        warn=warns.append,
    )
    assert v_unverified == TargetVerdict(
        version=(4, 0, 5), note=policy.unverified, markers=("sym_b",)
    )
    assert v_unverified.accepted is True
    assert warns == [policy.unverified]

    # 7. Markers matched and actual version matches -> no note, no warnings
    warns.clear()
    v_exact = check_target_verdict(
        "4.0.5",
        policy,
        markers=("sym_a", "sym_b"),
        has_symbol=lambda s: s == "sym_a",
        detect_version=lambda: (4, 0, 5),
        object_path=lambda: "/app.elf",
        warn=warns.append,
    )
    assert v_exact == TargetVerdict(version=(4, 0, 5), note=None, markers=("sym_a",))
    assert v_exact.accepted is True
    assert warns == []
