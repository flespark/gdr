"""Source path resolution for GDB's loaded ELF and working directory.

DWARF compile-unit paths identify prefix-mapped builds. For other builds,
matching local source paths under the GDB process working directories can
identify an SDK root from the debug paths, and unresolved absolute paths fall
back to the ELF's common compile-unit root and directory. Bounded local
searches expand parent traversal. Unresolved traversal displays the tail after
the last parent segment with a `+` prefix.
"""

from __future__ import annotations

import os
import re
import struct
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from core.elf import (
    MAX_ELF_BYTES,
    iter_elf_section_headers,
    read_cstring_at,
    read_uleb128,
)
from core.formatting import SourceLoc
from core.gdb_bridge import loaded_object_path

_DRIVE_RE = re.compile(r"^[A-Za-z]:(?:[\\/]|$)")
_PARENT_SEG_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_PREFIX_MAP_FLAG_RE = re.compile(
    r"(?:^|\s)-f(?:file|debug|macro)-prefix-map=[^\s=]+=\./?(?=\s|$)"
)
_COMPILE_UNIT_EXTS = frozenset(
    {
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".c++",
        ".s",
        ".S",
        ".asm",
    }
)
_SOURCE_EXTS = _COMPILE_UNIT_EXTS | frozenset(
    {
        ".h",
        ".hh",
        ".hpp",
        ".hxx",
        ".inc",
        ".ipp",
        ".tcc",
    }
)
_PRUNED_WALK_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", ".tox"}
)
_MAX_ELF_PATHS = 8192
_MAX_LINE_UNITS = 4096
_MAX_LOCAL_WALK_ENTRIES = 100_000


@dataclass(frozen=True)
class ElfSourceInfo:
    """Source-path metadata recovered statically from an ELF's DWARF sections."""

    paths: tuple[str, ...] = ()
    file_prefix_map: bool = False


def is_abs_path(path: str) -> bool:
    """Return whether *path* is an absolute POSIX, UNC, or Windows drive path."""
    return bool(
        path.startswith(("/", "\\")) or (len(path) >= 3 and _DRIVE_RE.match(path))
    )


def has_parent_traversal(path: str) -> bool:
    """Return whether raw *path* contains any uncollapsed ``..`` segment."""
    return bool(_PARENT_SEG_RE.search(path))


def strip_after_last_parent(path: str) -> str | None:
    """Drop everything up to and including the last ``../``, prefixed with ``+``.

    Returns ``None`` when no segment follows the last ``..``.
    """
    unified = path.replace("\\", "/")
    raw_segs = unified.split("/")
    last_parent = -1
    for idx, seg in enumerate(raw_segs):
        if seg == "..":
            last_parent = idx
    if last_parent < 0:
        return None
    tail = [seg for seg in raw_segs[last_parent + 1 :] if seg and seg != "."]
    if not tail:
        return None
    return "+" + "/".join(tail)


def split_segments(path: str) -> tuple[str, tuple[str, ...]]:
    """Split *path* into ``(anchor, raw_segments)`` across ``/`` and ``\\``."""
    unified = path.replace("\\", "/")
    anchor = ""
    rest = unified
    if len(unified) >= 2 and unified[1] == ":" and unified[0].isalpha():
        if len(unified) >= 3 and unified[2] == "/":
            anchor = unified[:2].upper() + "/"
            rest = unified[3:]
        else:
            anchor = unified[:2].upper()
            rest = unified[2:]
    elif unified.startswith("//"):
        anchor = "/"
        rest = unified.lstrip("/")
    elif unified.startswith("/"):
        anchor = "/"
        rest = unified[1:]
    parts = tuple(seg for seg in rest.split("/") if seg and seg != ".")
    return anchor, parts


def normalize_path(path: str) -> str:
    """Lexically collapse ``.`` and ``..`` across POSIX and Windows paths."""
    if not path:
        return path
    anchor, parts = split_segments(path)
    stack: list[str] = []
    for seg in parts:
        if seg == "..":
            if stack and stack[-1] != "..":
                stack.pop()
            elif not anchor:
                stack.append("..")
        else:
            stack.append(seg)
    body = "/".join(stack)
    if anchor:
        return f"{anchor}{body}"
    return body or "."


def relative_under_root(path: str, root: str) -> str | None:
    """Return *path* relative to *root* using forward slashes, or ``None``."""
    p_anchor, p_segs = split_segments(normalize_path(path))
    r_anchor, r_segs = split_segments(normalize_path(root))
    if p_anchor and r_anchor and p_anchor == r_anchor:
        case_fold = p_anchor.endswith(":/")
        if len(p_segs) > len(r_segs) and _segs_equal(
            p_segs[: len(r_segs)], r_segs, case_fold=case_fold
        ):
            return "/".join(p_segs[len(r_segs) :])
    norm_path = os.path.normpath(path)
    norm_root = os.path.normpath(root)
    if "\\" not in path and "\\" not in root:
        try:
            real_path = os.path.realpath(norm_path)
            real_root = os.path.realpath(norm_root)
            rel = os.path.relpath(real_path, real_root)
        except (OSError, ValueError):
            return None
        if rel != "." and not rel.startswith("..") and not is_abs_path(rel):
            return rel.replace("\\", "/")
    return None


def _seg_equal(left: str, right: str, *, case_fold: bool) -> bool:
    return left.lower() == right.lower() if case_fold else left == right


def _segs_equal(
    left: Sequence[str], right: Sequence[str], *, case_fold: bool = False
) -> bool:
    if len(left) != len(right):
        return False
    return all(
        _seg_equal(a, b, case_fold=case_fold) for a, b in zip(left, right, strict=True)
    )


def _is_prefix_mapped_rel(text: str) -> bool:
    if text == ".":
        return False
    return text.startswith(("./", ".\\")) and not text.startswith(("./..", ".\\.."))


def _looks_like_source_path(text: str) -> bool:
    if not text or len(text) > 512:
        return False
    if any(ch in text for ch in ("\n", "\r", "\t")):
        return False
    if text.startswith("__") or "#define" in text:
        return False
    if "GNU C" in text and (" -m" in text or " -g" in text or " -O" in text):
        return False
    suffix = Path(text.replace("\\", "/")).suffix
    has_sep = "/" in text or "\\" in text
    return suffix in _SOURCE_EXTS and (
        has_sep or is_abs_path(text) or text.startswith("./")
    )


def _scan_debug_line_v2_v4(blob: bytes, endian: str) -> list[str]:
    """Extract directory/file combinations from DWARF v2-v4 ``.debug_line`` units."""
    endian_ch = "<" if endian == "little" else ">"
    paths: list[str] = []
    offset = 0
    units = 0
    while offset + 10 <= len(blob) and units < _MAX_LINE_UNITS:
        units += 1
        (unit_len,) = struct.unpack_from(f"{endian_ch}I", blob, offset)
        if unit_len in {0, 0xFFFFFFFF}:
            break
        unit_end = offset + 4 + unit_len
        if unit_end > len(blob) or offset + 12 > unit_end:
            break
        (version,) = struct.unpack_from(f"{endian_ch}H", blob, offset + 4)
        cursor = offset + 6
        if version not in (2, 3, 4):
            offset = unit_end
            continue
        if cursor + 4 > unit_end:
            offset = unit_end
            continue
        cursor += 4  # header_length
        # min_insn_len, [max_ops_per_insn if v4], default_is_stmt, line_base, line_range, opcode_base
        fixed_bytes = 6 if version >= 4 else 5
        if cursor + fixed_bytes > unit_end:
            offset = unit_end
            continue
        opcode_base = blob[cursor + fixed_bytes - 1]
        cursor += fixed_bytes + max(0, opcode_base - 1)
        if cursor >= unit_end:
            offset = unit_end
            continue
        include_dirs: list[str] = []
        while cursor < unit_end:
            if blob[cursor] == 0:
                cursor += 1
                break
            entry, cursor = read_cstring_at(blob, cursor)
            if entry is None:
                break
            include_dirs.append(entry)
        while cursor < unit_end:
            if blob[cursor] == 0:
                break
            fname, cursor = read_cstring_at(blob, cursor)
            if fname is None:
                break
            dir_idx, cursor = read_uleb128(blob, cursor, len(blob)) or (None, len(blob))
            _, cursor = read_uleb128(blob, cursor, len(blob)) or (None, len(blob))
            _, cursor = read_uleb128(blob, cursor, len(blob)) or (None, len(blob))
            if dir_idx is None:
                break
            if dir_idx == 0:
                full = fname
            elif 1 <= dir_idx <= len(include_dirs):
                base_dir = include_dirs[dir_idx - 1].rstrip("/\\")
                full = f"{base_dir}/{fname}" if base_dir else fname
            else:
                full = fname
            if full:
                paths.append(full)
            if len(paths) >= _MAX_ELF_PATHS:
                return paths
        offset = unit_end
    return paths


def _has_structural_prefix_map(paths: Sequence[str]) -> bool:
    """Return whether any compiled source path shows ``-ffile-prefix-map=.`` layout.

    Only compile units count: an ``-I.`` build records headers such as
    ``./rtconfig.h`` and a ``.`` include directory without being prefix
    mapped. One mapped compile unit is enough, because a prefix-mapped
    project links absolute-path toolchain units (libgcc, newlib) whose
    DWARF keeps its own build paths.
    """
    return any(
        Path(path.replace("\\", "/")).suffix in _COMPILE_UNIT_EXTS
        and (_is_prefix_mapped_rel(path) or "/./" in path.replace("\\", "/"))
        for path in paths
    )


def scan_elf_source_info(data: bytes) -> ElfSourceInfo:
    """Scan ELF DWARF string/line sections for source paths and prefix-map hints."""
    if len(data) < 0x40 or len(data) > MAX_ELF_BYTES or data[:4] != b"\x7fELF":
        return ElfSourceInfo()
    endian = "big" if data[5] == 2 else "little"
    table = iter_elf_section_headers(data)
    if table is None:
        return ElfSourceInfo()
    wanted = {".debug_str", ".debug_line_str", ".debug_line"}
    payloads: dict[str, bytes] = {}
    for header in table.headers:
        sec_name, _ = read_cstring_at(table.names, header.name_offset)
        if sec_name in wanted and header.offset and header.size:
            payloads[sec_name] = data[header.offset : header.offset + header.size]
    if not payloads:
        return ElfSourceInfo()

    found_paths: list[str] = []
    seen_paths: set[str] = set()
    explicit_flag = False

    def _add(path: str) -> None:
        if len(found_paths) >= _MAX_ELF_PATHS or path in seen_paths:
            return
        seen_paths.add(path)
        found_paths.append(path)

    for sec_name in (".debug_str", ".debug_line_str"):
        blob = payloads.get(sec_name)
        if not blob:
            continue
        for chunk in blob.split(b"\x00"):
            if not chunk:
                continue
            text = chunk.decode("utf-8", errors="replace")
            if _PREFIX_MAP_FLAG_RE.search(text):
                explicit_flag = True
            if _looks_like_source_path(text):
                _add(text)

    line_blob = payloads.get(".debug_line")
    if line_blob:
        for lp in _scan_debug_line_v2_v4(line_blob, endian):
            _add(lp)

    file_prefix_map = explicit_flag or _has_structural_prefix_map(found_paths)
    return ElfSourceInfo(paths=tuple(found_paths), file_prefix_map=file_prefix_map)


def inspect_elf_sources(path: str | Path) -> ElfSourceInfo:
    """Read an ELF from *path* and extract its DWARF source-path metadata."""
    try:
        file_obj = Path(path)
        if file_obj.stat().st_size > MAX_ELF_BYTES:
            return ElfSourceInfo()
        return scan_elf_source_info(file_obj.read_bytes())
    except OSError:
        return ElfSourceInfo()


def collect_local_source_files(
    roots: Sequence[str],
    *,
    target_basenames: frozenset[str] | None = None,
    max_entries: int = _MAX_LOCAL_WALK_ENTRIES,
) -> list[str]:
    """Collect local source/header paths under *roots*, pruned and bounded."""
    lower_targets = (
        frozenset(name.lower() for name in target_basenames)
        if target_basenames is not None
        else None
    )
    results: list[str] = []
    seen_real: set[str] = set()
    visited = 0
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in _PRUNED_WALK_DIRS and not d.startswith(".")
            )
            for fname in filenames:
                visited += 1
                if visited > max_entries:
                    return results
                if lower_targets is not None and fname.lower() not in lower_targets:
                    continue
                if lower_targets is None and Path(fname).suffix not in _SOURCE_EXTS:
                    continue
                full = os.path.join(dirpath, fname)
                real = os.path.realpath(full)
                if real not in seen_real:
                    seen_real.add(real)
                    results.append(os.path.normpath(full))
    return results


def _shared_suffix_len(
    a_segs: tuple[str, ...], b_segs: tuple[str, ...], *, case_fold: bool
) -> int:
    count = 0
    limit = min(len(a_segs), len(b_segs))
    while count < limit:
        a = a_segs[len(a_segs) - 1 - count]
        b = b_segs[len(b_segs) - 1 - count]
        if a != b and (not case_fold or a.lower() != b.lower()):
            break
        count += 1
    return count


def _dir_token_overlap(a_prefix: tuple[str, ...], b_prefix: tuple[str, ...]) -> int:
    a_set = {seg.lower() for seg in a_prefix if seg}
    b_set = {seg.lower() for seg in b_prefix if seg}
    return len(a_set & b_set)


def _join_anchor_segments(anchor: str, segs: tuple[str, ...]) -> str:
    body = "/".join(segs)
    if anchor:
        return f"{anchor}{body}" if body else anchor.rstrip("/") or "/"
    return body or "."


def infer_elf_prefix_mappings(
    elf_paths: Sequence[str],
    local_files: Sequence[str],
    local_roots: Sequence[str] = (),
) -> tuple[tuple[str, str], ...]:
    """Infer ordered ``(elf_root, local_root)`` pairs via suffix consensus."""
    if not elf_paths or not local_files:
        return ()

    norm_local_roots = {
        normalize_path(root).rstrip("/").lower() for root in local_roots if root
    }
    by_name: dict[str, list[tuple[str, tuple[str, ...]]]] = defaultdict(list)
    for local_file in local_files:
        l_norm = normalize_path(local_file)
        l_anchor, l_segs = split_segments(l_norm)
        if l_segs:
            by_name[l_segs[-1].lower()].append((l_anchor, l_segs))

    # Votes keyed by (elf_anchor, elf_prefix_segs, local_anchor, local_prefix_segs)
    votes: dict[
        tuple[str, tuple[str, ...], str, tuple[str, ...]],
        list[int],  # [score, file_count, max_depth]
    ] = {}
    seen_elf: set[str] = set()

    for raw_elf in elf_paths:
        e_norm = normalize_path(raw_elf)
        if not is_abs_path(e_norm) or e_norm in seen_elf:
            continue
        seen_elf.add(e_norm)
        e_anchor, e_segs = split_segments(e_norm)
        if len(e_segs) < 2:
            continue
        candidates = by_name.get(e_segs[-1].lower())
        if not candidates:
            continue
        fold_case = e_anchor.endswith(":/")
        best_rank: tuple[int, int, int, int] = (-1, -1, -1, -1)
        best_pairs: list[tuple[tuple[str, ...], str, tuple[str, ...], int]] = []
        for l_anchor, l_segs in candidates:
            if fold_case or l_anchor.endswith(":/"):
                depth = _shared_suffix_len(e_segs, l_segs, case_fold=True)
            else:
                depth = _shared_suffix_len(e_segs, l_segs, case_fold=False)
                if depth == 0:
                    depth = _shared_suffix_len(e_segs, l_segs, case_fold=True)
            if depth == 0 or depth >= len(e_segs) or depth >= len(l_segs):
                continue
            e_pref = e_segs[:-depth]
            l_pref = l_segs[:-depth]
            exact_case = int(
                _segs_equal(e_segs[-depth:], l_segs[-depth:], case_fold=False)
            )
            l_pref_str = _join_anchor_segments(l_anchor, l_pref).rstrip("/").lower()
            is_known_root = int(l_pref_str in norm_local_roots)
            dir_overlap = _dir_token_overlap(e_pref, l_pref)
            rank = (depth, exact_case, is_known_root, dir_overlap)
            if rank > best_rank:
                best_rank = rank
                best_pairs = [(e_pref, l_anchor, l_pref, depth)]
            elif rank == best_rank:
                best_pairs.append((e_pref, l_anchor, l_pref, depth))
        for e_pref, l_anchor, l_pref, depth in best_pairs:
            l_pref_str = _join_anchor_segments(l_anchor, l_pref).rstrip("/").lower()
            weight = depth * depth + (2 if l_pref_str in norm_local_roots else 0)
            key = (e_anchor, e_pref, l_anchor, l_pref)
            acc = votes.get(key)
            if acc is None:
                votes[key] = [weight, 1, depth]
            else:
                acc[0] += weight
                acc[1] += 1
                if depth > acc[2]:
                    acc[2] = depth

    if not votes:
        return ()

    # Consolidate child votes that strictly sit inside a parent vote at equal offsets.
    vote_keys = list(votes)
    for child in vote_keys:
        c_ea, c_ep, c_la, c_lp = child
        c_case = c_ea.endswith(":/") or c_la.endswith(":/")
        for parent in vote_keys:
            if parent == child:
                continue
            p_ea, p_ep, p_la, p_lp = parent
            if p_ea != c_ea or p_la != c_la:
                continue
            if len(p_ep) >= len(c_ep) or len(p_lp) >= len(c_lp):
                continue
            e_delta = c_ep[len(p_ep) :]
            l_delta = c_lp[len(p_lp) :]
            if (
                _segs_equal(c_ep[: len(p_ep)], p_ep, case_fold=c_case)
                and _segs_equal(c_lp[: len(p_lp)], p_lp, case_fold=c_case)
                and _segs_equal(e_delta, l_delta, case_fold=c_case)
            ):
                p_acc = votes[parent]
                c_acc = votes[child]
                p_acc[0] += c_acc[0]
                p_acc[1] += c_acc[1]
                p_acc[2] = max(p_acc[2], c_acc[2] + len(e_delta))

    accepted: list[tuple[int, int, int, str, str]] = []
    for (e_anchor, e_pref, l_anchor, l_pref), (
        score,
        count,
        max_depth,
    ) in votes.items():
        local_str = _join_anchor_segments(l_anchor, l_pref)
        is_known = local_str.rstrip("/").lower() in norm_local_roots
        root_seg_match = (
            bool(e_pref) and bool(l_pref) and e_pref[-1].lower() == l_pref[-1].lower()
        )
        if (
            max_depth >= 2
            or count >= 2
            or (is_known and (count >= 1 or root_seg_match))
        ):
            elf_str = _join_anchor_segments(e_anchor, e_pref)
            accepted.append((score, count, -len(e_pref), elf_str, local_str))

    accepted.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    result: list[tuple[str, str]] = []
    seen_elf_roots: set[str] = set()
    for _score, _count, _neg_len, elf_str, local_str in accepted:
        key = elf_str.rstrip("/").lower()
        if key not in seen_elf_roots:
            seen_elf_roots.add(key)
            result.append((elf_str, local_str))
    # Sort longer remote sub-prefixes ahead of ancestors if distinct non-merged pairs exist.
    return tuple(result)


def _common_dir_prefix(
    entries: Sequence[tuple[str, tuple[str, ...]]],
) -> tuple[str, tuple[str, ...]]:
    anchor, first = entries[0]
    case_fold = anchor.endswith(":/")
    prefix = list(first)
    for _other_anchor, segs in entries[1:]:
        limit = min(len(prefix), len(segs))
        idx = 0
        while idx < limit and _seg_equal(prefix[idx], segs[idx], case_fold=case_fold):
            idx += 1
        prefix = prefix[:idx]
    return anchor, tuple(prefix)


def _absolute_elf_paths(elf_paths: Sequence[str]) -> list[str]:
    """Normalized, de-duplicated absolute paths among *elf_paths*, in first-seen order."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in elf_paths:
        norm = normalize_path(raw)
        if not is_abs_path(norm) or norm in seen:
            continue
        seen.add(norm)
        result.append(norm)
    return result


def infer_elf_source_roots(
    elf_paths: Sequence[str],
    elf_path: str | None = None,
) -> tuple[str, ...]:
    """Infer fallback shortening roots from compiled ELF source paths and ELF dir.

    Returns the common directory of the ELF's own compile units first, then
    the ELF's directory. An ELF whose source paths are unreadable still
    yields its directory, so a path under the build tree shortens without
    DWARF evidence; an ELF with neither paths nor a location yields nothing.
    """
    elf_dir: str | None = None
    if elf_path:
        cand_dir = normalize_path(str(Path(os.path.abspath(elf_path)).parent))
        if split_segments(cand_dir)[1]:
            elf_dir = cand_dir

    abs_cus = [
        path
        for path in _absolute_elf_paths(elf_paths)
        if Path(path).suffix in _COMPILE_UNIT_EXTS
    ]

    common_root: str | None = None
    under_elf = (
        [p for p in abs_cus if relative_under_root(p, elf_dir) is not None]
        if elf_dir is not None
        else []
    )
    candidates = under_elf if len(under_elf) >= 2 else abs_cus
    if len(candidates) >= 2:
        clusters: dict[tuple[str, str], list[tuple[str, tuple[str, ...]]]] = {}
        for path in candidates:
            anchor, segs = split_segments(path)
            if len(segs) < 2:
                continue
            key_seg = segs[0].lower() if anchor.endswith(":/") else segs[0]
            clusters.setdefault((anchor, key_seg), []).append((anchor, segs[:-1]))
        if clusters:
            best_cluster = max(clusters.values(), key=len)
            if len(best_cluster) >= 2 and len(best_cluster) * 2 > len(candidates):
                anchor, prefix = _common_dir_prefix(best_cluster)
                min_depth = 1 if len(under_elf) >= 2 else 2
                if len(prefix) >= min_depth:
                    common_root = _join_anchor_segments(anchor, prefix)

    roots: list[str] = []
    for root in (common_root, elf_dir):
        if root and root not in roots:
            roots.append(root)
    return tuple(roots)


def _shared_tail(left: str, right: str) -> tuple[str, ...]:
    """The trailing path segments *left* and *right* share below their roots.

    Empty when either path is relative, when the two are the same path, or
    when only one of them keeps the whole shared tail.
    """
    if not is_abs_path(left) or not is_abs_path(right):
        return ()
    _left_anchor, left_segs = split_segments(normalize_path(left))
    _right_anchor, right_segs = split_segments(normalize_path(right))
    count = 0
    limit = min(len(left_segs), len(right_segs))
    while count < limit and left_segs[-1 - count] == right_segs[-1 - count]:
        count += 1
    if count == 0 or count == len(left_segs) or count == len(right_segs):
        return ()
    return left_segs[len(left_segs) - count :]


def _strip_prefix_map_seam(path: str) -> str:
    """Unwrap ``<comp_dir>/./<subpath>`` emitted by GDB with ``-ffile-prefix-map``."""
    unified = path.replace("\\", "/")
    idx = unified.find("/./")
    if idx < 0:
        return path
    tail = unified[idx + 3 :]
    if tail and not tail.startswith(".."):
        return tail
    return path


class SourcePathResolver:
    """Shorten debug-info file paths against local roots, remote SDK inference,
    and bounded ``../`` local expansion.
    """

    def __init__(
        self,
        local_roots: Sequence[str] = (),
        prefix_mappings: Sequence[tuple[str, str]] = (),
        *,
        fallback_roots: Sequence[str] = (),
        search_dirs: Sequence[str] = (),
        file_prefix_map: bool = False,
        exists_fn: Callable[[str], bool] = os.path.exists,
    ) -> None:
        self.local_roots = tuple(root for root in local_roots if root)
        self.fallback_roots = tuple(root for root in fallback_roots if root)
        # Longest elf_prefix first for accurate matching if submodules overlap.
        self.prefix_mappings = (
            ()
            if file_prefix_map
            else tuple(
                sorted(
                    prefix_mappings,
                    key=lambda pair: len(split_segments(pair[0])[1]),
                    reverse=True,
                )
            )
        )
        dirs: list[str] = []
        seen: set[str] = set()
        for cand in (
            *search_dirs,
            *(local for _elf, local in self.prefix_mappings),
            *self.local_roots,
        ):
            if not cand:
                continue
            norm_c = normalize_path(cand)
            if norm_c not in seen:
                seen.add(norm_c)
                dirs.append(norm_c)
        self.search_dirs = tuple(dirs)
        self.file_prefix_map = file_prefix_map
        self.exists_fn = exists_fn

    def _shorten_under(self, path: str, roots: Sequence[str]) -> str | None:
        """Return *path* relative to the first containing root, or ``None``."""
        for root in roots:
            rel = relative_under_root(path, root)
            if rel is not None:
                return rel
        return None

    def _prefer_deeper_fallback(self, path: str, local_rel: str) -> str:
        """Prefer a fallback root at least two directory levels below a local root.

        When GDB runs in an ancestor directory (such as a repo root or home
        directory) containing a nested build tree, shortening only against
        ``local_roots`` keeps the nested build prefix. A single-level
        subdirectory (such as ``src/``) stays relative to ``local_roots``.
        """
        fallback_rel = self._shorten_under(path, self.fallback_roots)
        if (
            fallback_rel is not None
            and local_rel.count("/") - fallback_rel.count("/") >= 2
        ):
            return fallback_rel
        return local_rel

    def _match_prefix_mapping(self, norm: str) -> tuple[str, str] | None:
        """Return ``(relative_tail, mapped_local_root)`` if *norm* falls under an ELF root."""
        for elf_root, local_root in self.prefix_mappings:
            rel = relative_under_root(norm, elf_root)
            if rel is not None:
                return rel, local_root
        return None

    def _expand_locally(
        self,
        raw_path: str,
        norm: str,
        *,
        mapped_local_root: str | None = None,
        mapped_rel: str | None = None,
    ) -> str | None:
        candidates: list[str] = []
        if mapped_local_root is not None:
            # Also replay raw ../ traversal from the mapped root if raw had ..
            for elf_root, local_root in self.prefix_mappings:
                if local_root == mapped_local_root:
                    raw_unified = raw_path.replace("\\", "/")
                    raw_tail = _tail_after_prefix(raw_unified, elf_root)
                    if raw_tail is not None:
                        candidates.append(normalize_path(f"{local_root}/{raw_tail}"))
            if mapped_rel is not None:
                candidates.append(normalize_path(f"{mapped_local_root}/{mapped_rel}"))
        if is_abs_path(norm):
            candidates.append(norm)
        elif not is_abs_path(raw_path):
            raw_clean = raw_path.replace("\\", "/").removeprefix("./")
            for base in self.search_dirs:
                candidates.append(normalize_path(f"{base}/{raw_clean}"))
                if norm != raw_clean and not norm.startswith(".."):
                    candidates.append(normalize_path(f"{base}/{norm}"))
        else:
            candidates.append(norm)

        # If raw starts inside a remote prefix even though norm escaped it via ../
        if is_abs_path(raw_path) and has_parent_traversal(raw_path):
            for elf_root, local_root in self.prefix_mappings:
                raw_tail = _tail_after_prefix(raw_path.replace("\\", "/"), elf_root)
                if raw_tail is not None:
                    candidates.append(normalize_path(f"{local_root}/{raw_tail}"))

        seen: set[str] = set()
        for cand in candidates:
            if not cand or cand in seen:
                continue
            seen.add(cand)
            if self.exists_fn(cand):
                return cand
        return None

    def resolve_path(self, raw_path: str) -> str:
        """Resolve and shorten *raw_path* according to configured roots and mode."""
        if not raw_path:
            return raw_path
        had_parent = has_parent_traversal(raw_path)
        seam_path = _strip_prefix_map_seam(raw_path)
        if seam_path != raw_path and (
            self.file_prefix_map
            or not is_abs_path(raw_path)
            or self.exists_fn(
                normalize_path(f"{self.local_roots[0]}/{seam_path}")
                if self.local_roots
                else seam_path
            )
        ):
            return self.resolve_path(seam_path)

        norm = normalize_path(raw_path)

        # Step 1: SDK root truncation (local workspace roots, or fuzzy ELF root).
        sdk_rel: str | None = None
        mapped_local_root: str | None = None
        if is_abs_path(norm):
            sdk_rel = self._shorten_under(norm, self.local_roots)
            if sdk_rel is not None:
                sdk_rel = self._prefer_deeper_fallback(norm, sdk_rel)
            elif not self.file_prefix_map:
                matched = self._match_prefix_mapping(norm)
                if matched is not None:
                    sdk_rel, mapped_local_root = matched
            if sdk_rel is None:
                sdk_rel = self._shorten_under(norm, self.fallback_roots)
        else:
            norm = norm.removeprefix("./")
            if not norm.startswith(".."):
                sdk_rel = norm

        # Step 2: Try local expansion regardless of whether Step 1 succeeded.
        should_expand = (
            had_parent
            or mapped_local_root is not None
            or (not is_abs_path(norm) and bool(self.search_dirs))
        )
        if should_expand:
            expanded = self._expand_locally(
                raw_path,
                norm,
                mapped_local_root=mapped_local_root,
                mapped_rel=sdk_rel,
            )
            if expanded is not None:
                rel = self._shorten_under(expanded, self.local_roots)
                if rel is not None:
                    return self._prefer_deeper_fallback(expanded, rel)
                rel = self._shorten_under(expanded, self.fallback_roots)
                return rel if rel is not None else expanded
            if had_parent:
                plus_tail = strip_after_last_parent(raw_path)
                if plus_tail is not None:
                    return plus_tail

        if sdk_rel is not None:
            return sdk_rel
        return norm

    def resolve_source_location(self, source: SourceLoc | None) -> str:
        """Render *source* as a shortened ``path:line`` display string."""
        if source is None:
            return ""
        fullname = source.fullname
        name = source.name
        if (
            fullname
            and name
            and _is_prefix_mapped_rel(name)
            and ("/./" in fullname.replace("\\", "/") or self.file_prefix_map)
        ):
            display = self.resolve_path(name)
        else:
            primary = fullname or name
            display = self.resolve_path(primary) if primary else ""
            if (
                is_abs_path(display)
                and not self.exists_fn(display)
                and name
                and name != primary
                and (not is_abs_path(name) or has_parent_traversal(name))
            ):
                alt = self.resolve_path(name)
                if not is_abs_path(alt) or self.exists_fn(alt):
                    display = alt
            display = self._shorten_to_shared_tail(display, name, fullname)
        return f"{display}:{source.line}" if display else str(source.line)

    def _shorten_to_shared_tail(self, display: str, name: str, fullname: str) -> str:
        """Drop a machine-specific root when GDB resolved the file under another one.

        ``fullname`` is where GDB found the file, which can sit under a
        different root than the DWARF-recorded ``name`` when a build tree
        moved; the segments both agree on are the file's path below those
        roots.
        """
        if not (is_abs_path(display) and name and fullname and name != fullname):
            return display
        tail = _shared_tail(name, fullname)
        return "/".join(tail) if tail else display


def relative_path(path: str, roots: Sequence[str] = ()) -> str:
    """Shorten a file path relative to the first containing root."""
    return SourcePathResolver(local_roots=roots).resolve_path(path)


def format_source_location(source: SourceLoc | None, roots: Sequence[str] = ()) -> str:
    """Render one :class:`SourceLoc` as a concise ``path:line`` cell."""
    return SourcePathResolver(local_roots=roots).resolve_source_location(source)


def _tail_after_prefix(raw_unified: str, prefix: str) -> str | None:
    """Return raw suffix after *prefix* when *raw_unified* starts with it."""
    p_norm = normalize_path(prefix).rstrip("/")
    r_clean = raw_unified.rstrip("/")
    fold = len(p_norm) >= 2 and p_norm[1] == ":"
    lhs = r_clean.lower() if fold else r_clean
    rhs = p_norm.lower() if fold else p_norm
    if lhs == rhs:
        return ""
    sep_rhs = rhs + "/"
    if lhs.startswith(sep_rhs):
        return r_clean[len(sep_rhs) :]
    return None


try:
    _STARTUP_CWD = os.getcwd()
except OSError:
    _STARTUP_CWD = ""


_source_resolver_cache: dict[tuple[str | None, str], SourcePathResolver] = {}


def reset_source_caches() -> None:
    """Discard cached source path resolvers after a session change."""
    _source_resolver_cache.clear()


def _current_cwd() -> str:
    try:
        return os.getcwd()
    except OSError:
        return _STARTUP_CWD


def _source_roots(cwd: str) -> tuple[str, ...]:
    """Return the current and original working directories of the GDB process."""
    roots: list[str] = []
    seen: set[str] = set()
    for root in (cwd, _STARTUP_CWD):
        if not root:
            continue
        real = os.path.realpath(root)
        if real not in seen:
            seen.add(real)
            roots.append(os.path.normpath(root))
    return tuple(roots)


def _build_search_dirs(roots: tuple[str, ...], elf_path: str | None) -> tuple[str, ...]:
    """Collect candidate local base directories for expanding ``../`` paths."""
    dirs: list[str] = []
    if elf_path:
        dirs.append(str(Path(os.path.abspath(elf_path)).parent))
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        dirs.append(root)
        try:
            with os.scandir(root) as entries:
                subdirs = sorted(
                    entry.path
                    for entry in entries
                    if entry.is_dir(follow_symlinks=False)
                    and not entry.name.startswith(".")
                )
        except OSError:
            subdirs = []
        dirs.extend(subdirs[:32])
    return tuple(dict.fromkeys(dirs))


def source_path_resolver() -> SourcePathResolver:
    """Return a cached resolver for the loaded ELF and GDB working directory."""
    elf_path = loaded_object_path()
    cwd = _current_cwd()
    key = (elf_path, cwd)
    cached = _source_resolver_cache.get(key)
    if cached is not None:
        return cached
    roots = _source_roots(cwd)
    elf_info = inspect_elf_sources(elf_path) if elf_path else ElfSourceInfo()
    mappings: tuple[tuple[str, str], ...] = ()
    if not elf_info.file_prefix_map and elf_info.paths:
        unmatched = [
            path
            for path in _absolute_elf_paths(elf_info.paths)
            if not any(relative_under_root(path, root) is not None for root in roots)
        ]
        if unmatched:
            basenames = frozenset(
                Path(path.replace("\\", "/")).name for path in unmatched if path
            )
            local_files = collect_local_source_files(roots, target_basenames=basenames)
            mappings = infer_elf_prefix_mappings(unmatched, local_files, roots)
    fallback_roots = (
        ()
        if elf_info.file_prefix_map
        else infer_elf_source_roots(elf_info.paths, elf_path)
    )
    resolver = SourcePathResolver(
        roots,
        mappings,
        fallback_roots=fallback_roots,
        search_dirs=_build_search_dirs(roots, elf_path),
        file_prefix_map=elf_info.file_prefix_map,
    )
    _source_resolver_cache[key] = resolver
    return resolver


def display_path(path: str) -> str:
    """Shorten *path* relative to GDB roots, remote SDK matching, and ``../`` expansion."""
    return source_path_resolver().resolve_path(path)


def format_source_loc(source: SourceLoc | None) -> str:
    """Render *source* concisely using paths relative to GDB's working directory when available."""
    if source is None:
        return ""
    return source_path_resolver().resolve_source_location(source)
