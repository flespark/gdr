"""Defect deduplication, delta minimization, snapshot serialization, and promotion."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import zlib
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from core.elf import (
    SHF_EXECINSTR,
    SHT_ARM_EXIDX,
    SHT_ATTRIBUTES,
    SHT_PROGBITS,
    ElfImage,
)
from tests.fuzz.harness.runner import ExecutionSnapshot, SnapshotEvaluation
from tests.fuzz.oracle import OracleCellPolicy, OracleVerdict

SHF_ALLOC = 0x2

KEEP_ELF_SECTIONS = frozenset(
    {
        ".text",
        ".rodata",
        ".ARM.attributes",
        ".riscv.attributes",
        ".ARM.exidx",
        ".ARM.extab",
        ".eh_frame",
        ".eh_frame_hdr",
        ".debug_frame",
    }
)


@dataclass(frozen=True)
class FindingRecord:
    """Self-contained minimized finding snapshot for replay and pytest promotion."""

    finding_id: str
    cell_id: str
    target: str
    arch: Literal["arm", "riscv"]
    opt_flags: tuple[str, ...]
    defect_kind: str
    failing_symbol_or_stop_reason: str
    opcode_signature: str
    input_bytes: bytes
    stop_pc: int
    sp: int
    regs: dict[int, int]
    stack_low: int
    stack_high: int
    stack_slice_base: int
    stack_slice_bytes: bytes
    root_sentinel_pc: int
    expected_callers: tuple[int, ...]
    allow_frame_pointer: bool
    actual_frames: tuple[tuple[int, str], ...]
    stop_reason: str
    complete: bool
    elf_machine: int
    elf_is_64: bool
    elf_flags: int
    elf_sections: tuple[dict[str, Any], ...]
    elf_symbols: tuple[dict[str, Any], ...]


def finding_fingerprint(
    *,
    isa: str,
    opt_flags: Sequence[str],
    defect_kind: str,
    failing_symbol_or_stop_reason: str,
    opcode_signature: str,
) -> str:
    """Return a stable 16-character SHA-256 finding deduplication key."""
    payload = json.dumps(
        {
            "isa": isa,
            "opt_flags": list(opt_flags),
            "defect_kind": defect_kind,
            "failing_symbol_or_stop_reason": failing_symbol_or_stop_reason,
            "opcode_signature": opcode_signature,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def minimize_input(
    input_bytes: bytes,
    predicate: Callable[[bytes], bool],
    *,
    afl_tmin_bin: Path | None = None,
    target_cmd: Sequence[str] | None = None,
    work_dir: Path | None = None,
    timeout_seconds: float = 30.0,
) -> bytes:
    """Minimize *input_bytes* via ``afl-tmin`` when wired or deterministic ddmin."""
    if (
        afl_tmin_bin is not None
        and target_cmd is not None
        and work_dir is not None
        and (afl_tmin_bin.is_file() or shutil.which(str(afl_tmin_bin)))
    ):
        work_dir.mkdir(parents=True, exist_ok=True)
        in_file = work_dir / "tmin.in"
        out_file = work_dir / "tmin.out"
        in_file.write_bytes(input_bytes)
        proc = subprocess.run(
            [
                str(afl_tmin_bin),
                "-i",
                str(in_file),
                "-o",
                str(out_file),
                "--",
                *target_cmd,
            ],
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 0 and out_file.is_file():
            return out_file.read_bytes()

    if not predicate(input_bytes):
        return input_bytes
    if len(input_bytes) == 0 or predicate(b""):
        return b""

    current = input_bytes
    granularity = 2
    while len(current) > 1:
        chunk_size = max(1, len(current) // granularity)
        reduced = False
        for start in range(0, len(current), chunk_size):
            candidate = current[:start] + current[start + chunk_size :]
            if candidate and predicate(candidate):
                current = candidate
                granularity = max(2, granularity - 1)
                reduced = True
                break
        if reduced:
            continue
        if granularity >= len(current):
            break
        granularity = min(len(current), granularity * 2)

    # Normalize non-critical bytes toward 0x00 while preserving the failure.
    normalized = bytearray(current)
    for idx in range(len(normalized)):
        if normalized[idx] == 0:
            continue
        saved = normalized[idx]
        normalized[idx] = 0
        if not predicate(bytes(normalized)):
            normalized[idx] = saved
    return bytes(normalized)


def _encode_blob(data: bytes) -> str:
    return base64.b64encode(zlib.compress(data, level=9)).decode("ascii")


def _decode_blob(encoded: str) -> bytes:
    return zlib.decompress(base64.b64decode(encoded.encode("ascii")))


def build_finding_record(
    *,
    elf: ElfImage,
    evaluation: SnapshotEvaluation,
    verdict: OracleVerdict,
    policy: OracleCellPolicy,
    opt_flags: Sequence[str],
    input_bytes: bytes,
    opcode_signature: str = "",
) -> FindingRecord:
    """Create a compact ``FindingRecord`` from an evaluated snapshot and ELF."""
    snap: ExecutionSnapshot = evaluation.snapshot
    res = evaluation.result
    failing_sym = elf.function_containing(snap.stop_pc)
    sym_or_reason = (
        failing_sym.name
        if failing_sym is not None
        else (res.stop_reason if res is not None else verdict.stop_reason)
    )
    fid = finding_fingerprint(
        isa=policy.target,
        opt_flags=opt_flags,
        defect_kind=verdict.bucket,
        failing_symbol_or_stop_reason=sym_or_reason,
        opcode_signature=opcode_signature or verdict.stop_reason,
    )

    slice_start = max(snap.stack_low, min(snap.sp, snap.stack_high))
    slice_end = min(snap.stack_high, slice_start + 4096)
    rel_start = slice_start - snap.stack_low
    rel_end = slice_end - snap.stack_low
    stack_slice = snap.stack_bytes[rel_start:rel_end]

    sections_payload: list[dict[str, Any]] = []
    sec_index_by_name: dict[str, int] = {}
    for sec in elf.sections:
        if sec.name not in KEEP_ELF_SECTIONS:
            continue
        sec_index_by_name[sec.name] = 2 + len(sections_payload)
        sections_payload.append(
            {
                "name": sec.name,
                "address": sec.address,
                "section_type": sec.section_type,
                "flags": sec.flags,
                "data_b64z": _encode_blob(sec.data),
            }
        )

    text_idx = sec_index_by_name.get(".text", 2)
    symbols_payload = [
        {
            "name": sym.name,
            "value": sym.start,
            "size": sym.size,
            "shndx": text_idx,
            "thumb": bool(sym.thumb),
        }
        for sym in elf.symbols
    ]
    actual_frames = (
        tuple((f.pc, f.method) for f in res.frames) if res is not None else ()
    )

    return FindingRecord(
        finding_id=fid,
        cell_id=policy.cell_id,
        target=policy.target,
        arch=policy.arch,
        opt_flags=tuple(opt_flags),
        defect_kind=verdict.bucket,
        failing_symbol_or_stop_reason=sym_or_reason,
        opcode_signature=opcode_signature or verdict.stop_reason,
        input_bytes=input_bytes,
        stop_pc=snap.stop_pc,
        sp=snap.sp,
        regs=dict(snap.regs),
        stack_low=snap.stack_low,
        stack_high=snap.stack_high,
        stack_slice_base=slice_start,
        stack_slice_bytes=stack_slice,
        root_sentinel_pc=snap.root_sentinel_pc,
        expected_callers=snap.expected_callers,
        allow_frame_pointer=policy.allow_frame_pointer,
        actual_frames=actual_frames,
        stop_reason=res.stop_reason if res is not None else verdict.stop_reason,
        complete=bool(res.complete) if res is not None else False,
        elf_machine=elf.machine,
        elf_is_64=elf.pointer_size == 8,
        elf_flags=elf.flags,
        elf_sections=tuple(sections_payload),
        elf_symbols=tuple(symbols_payload),
    )


def save_finding(findings_dir: Path, record: FindingRecord) -> tuple[Path, bool]:
    """Persist *record* under ``findings_dir/<cell>/<id>/`` with deduplication."""
    target_dir = findings_dir / record.cell_id / record.finding_id
    finding_path = target_dir / "finding.json"
    if finding_path.is_file():
        return finding_path, False

    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "input.bin").write_bytes(record.input_bytes)
    serial = asdict(record)
    serial["input_bytes_hex"] = record.input_bytes.hex()
    serial.pop("input_bytes", None)
    serial["stack_slice_b64z"] = _encode_blob(record.stack_slice_bytes)
    serial.pop("stack_slice_bytes", None)
    finding_path.write_text(json.dumps(serial, indent=2) + "\n")
    return finding_path, True


def load_finding(finding_path: Path) -> FindingRecord:
    """Load one serialized ``FindingRecord`` from *finding_path*."""
    raw = json.loads(finding_path.read_text())
    return FindingRecord(
        finding_id=raw["finding_id"],
        cell_id=raw["cell_id"],
        target=raw["target"],
        arch=raw["arch"],
        opt_flags=tuple(raw["opt_flags"]),
        defect_kind=raw["defect_kind"],
        failing_symbol_or_stop_reason=raw["failing_symbol_or_stop_reason"],
        opcode_signature=raw["opcode_signature"],
        input_bytes=bytes.fromhex(raw["input_bytes_hex"]),
        stop_pc=int(raw["stop_pc"]),
        sp=int(raw["sp"]),
        regs={int(k): int(v) for k, v in raw["regs"].items()},
        stack_low=int(raw["stack_low"]),
        stack_high=int(raw["stack_high"]),
        stack_slice_base=int(raw["stack_slice_base"]),
        stack_slice_bytes=_decode_blob(raw["stack_slice_b64z"]),
        root_sentinel_pc=int(raw["root_sentinel_pc"]),
        expected_callers=tuple(int(pc) for pc in raw["expected_callers"]),
        allow_frame_pointer=bool(raw["allow_frame_pointer"]),
        actual_frames=tuple((int(pc), str(m)) for pc, m in raw["actual_frames"]),
        stop_reason=raw["stop_reason"],
        complete=bool(raw["complete"]),
        elf_machine=int(raw["elf_machine"]),
        elf_is_64=bool(raw["elf_is_64"]),
        elf_flags=int(raw["elf_flags"]),
        elf_sections=tuple(raw["elf_sections"]),
        elf_symbols=tuple(raw["elf_symbols"]),
    )


def rebuild_elf_from_finding(record: FindingRecord) -> ElfImage:
    """Reconstruct an ``ElfImage`` from a finding's compact section payload."""
    from tests.unit.core.oracle_support import SectionSpec, SymbolSpec, build_elf

    section_specs = tuple(
        SectionSpec(
            name=sec["name"],
            address=int(sec["address"]),
            data=_decode_blob(sec["data_b64z"]),
            section_type=int(sec["section_type"]),
            flags=int(sec["flags"]),
        )
        for sec in record.elf_sections
    )
    symbol_specs = tuple(
        SymbolSpec(
            name=sym["name"],
            value=int(sym["value"]),
            size=int(sym["size"]),
            shndx=int(sym["shndx"]),
            thumb=bool(sym["thumb"]),
        )
        for sym in record.elf_symbols
    )
    has_hdr = any(sec.name == ".eh_frame_hdr" for sec in section_specs)
    blob = build_elf(
        is_64=record.elf_is_64,
        endian="little",
        machine=record.elf_machine,
        sections=section_specs,
        symbols=symbol_specs,
        flags=record.elf_flags,
        gnu_eh_frame=has_hdr,
    )
    elf = ElfImage.from_bytes(blob)
    if elf is None:
        raise ValueError(f"failed to rebuild ELF for finding {record.finding_id}")
    return elf


def promote_to_pytest(
    record: FindingRecord,
    output_path: Path,
    *,
    test_name: str | None = None,
    expect_complete: bool = True,
    expect_stop_reason: str = "task-entry",
) -> Path:
    """Export *record* as a standalone deterministic ``pytest`` regression test."""
    fn_name = test_name or f"test_promoted_{record.finding_id}"
    expected_pcs = (record.stop_pc, *record.expected_callers)
    has_hdr = any(sec["name"] == ".eh_frame_hdr" for sec in record.elf_sections)

    used_constants: set[str] = set()
    section_lines: list[str] = []
    for sec in record.elf_sections:
        sec_type_map = {
            SHT_PROGBITS: "SHT_PROGBITS",
            SHT_ARM_EXIDX: "SHT_ARM_EXIDX",
            SHT_ATTRIBUTES: "SHT_ATTRIBUTES",
        }
        sec_type_int = int(sec["section_type"])
        if sec_type_int in sec_type_map:
            sec_type_expr = sec_type_map[sec_type_int]
            used_constants.add(sec_type_expr)
        else:
            sec_type_expr = repr(sec_type_int)
        flags_val = int(sec["flags"])
        flags_parts: list[str] = []
        if flags_val & SHF_ALLOC:
            flags_parts.append("SHF_ALLOC")
            used_constants.add("SHF_ALLOC")
        if flags_val & SHF_EXECINSTR:
            flags_parts.append("SHF_EXECINSTR")
            used_constants.add("SHF_EXECINSTR")
        rem = flags_val & ~(SHF_ALLOC | SHF_EXECINSTR)
        if rem:
            flags_parts.append(hex(rem))
        flags_expr = " | ".join(flags_parts) if flags_parts else "0"
        section_lines.append(
            "        SectionSpec("
            f"{sec['name']!r}, {hex(int(sec['address']))}, "
            f"_unpack({sec['data_b64z']!r}), "
            f"{sec_type_expr}, {flags_expr}),"
        )

    symbol_lines = [
        "        SymbolSpec("
        f"{sym['name']!r}, {hex(int(sym['value']))}, {int(sym['size'])}, "
        f"{int(sym['shndx'])}, thumb={bool(sym['thumb'])!r}),"
        for sym in record.elf_symbols
    ]
    regs_literal = ", ".join(
        f"{reg}: {hex(val)}" for reg, val in sorted(record.regs.items())
    )
    expected_literal = ", ".join(hex(pc) for pc in expected_pcs) + (
        "," if len(expected_pcs) == 1 else ""
    )
    stack_b64z = _encode_blob(record.stack_slice_bytes)
    import_names = sorted((*used_constants, "SectionSpec", "SymbolSpec", "build_elf"))
    import_lines = "\n".join(f"    {name}," for name in import_names)

    body = f'''"""Promoted deterministic unwind regression for {record.cell_id}."""

from __future__ import annotations

import base64
import zlib

from core.backtrace.unwind import SeedFrame, UnwindMetadata, unwind_chain
from core.elf import ElfImage
from tests.unit.core.oracle_support import (
{import_lines}
)


def _unpack(payload: str) -> bytes:
    return zlib.decompress(base64.b64decode(payload.encode("ascii")))


def {fn_name}() -> None:
    """Verify optimized unwinding on promoted snapshot {record.finding_id}."""
    sections = (
{chr(10).join(section_lines)}
    )
    symbols = (
{chr(10).join(symbol_lines)}
    )
    elf_bytes = build_elf(
        is_64={record.elf_is_64!r},
        endian="little",
        machine={record.elf_machine},
        sections=sections,
        symbols=symbols,
        flags={hex(record.elf_flags)},
        gnu_eh_frame={has_hdr!r},
    )
    elf = ElfImage.from_bytes(elf_bytes)
    assert elf is not None
    metadata = UnwindMetadata.from_elf(elf)

    stack_base = {hex(record.stack_slice_base)}
    stack_bytes = _unpack({stack_b64z!r})

    def _read(addr: int, size: int) -> bytes | None:
        if addr < stack_base or addr + size > stack_base + len(stack_bytes):
            return None
        offset = addr - stack_base
        return stack_bytes[offset : offset + size]

    seed = SeedFrame(
        pc={hex(record.stop_pc)},
        sp={hex(record.sp)},
        regs={{{regs_literal}}},
        source="live",
        root_pc={hex(record.root_sentinel_pc)},
        root_reason="task-entry",
    )
    result = unwind_chain(
        seed,
        metadata,
        read=_read,
        stack_low={hex(record.stack_low)},
        stack_high={hex(record.stack_high)},
        allow_frame_pointer={record.allow_frame_pointer!r},
    )
    assert result.complete is {expect_complete!r}
    assert result.stop_reason == {expect_stop_reason!r}
    assert tuple(frame.pc for frame in result.frames) == ({expected_literal})
'''
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(body)
    return output_path
