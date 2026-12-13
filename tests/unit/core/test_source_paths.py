"""Unit tests for ELF/DWARF source-path inference, expansion, and shortening."""

from __future__ import annotations

import shutil
import struct
import subprocess

import pytest

import core.source_paths as sources
from core.formatting import SourceLoc, format_table
from core.source_paths import (
    SourcePathResolver,
    collect_local_source_files,
    format_source_location,
    infer_elf_prefix_mappings,
    normalize_path,
    relative_path,
    scan_elf_source_info,
    strip_after_last_parent,
)


def _build_synthetic_elf(sections: dict[str, bytes], *, endian: str = "<") -> bytes:
    """Construct a minimal ELF32 binary with the given named PROGBITS sections."""
    shstrtab = bytearray(b"\x00")
    entries: list[tuple[int, int, int]] = [(0, 0, 0)]
    payload_blobs: list[bytes] = []
    # Reserve space for ehdr (52) + shdrs ((len(sections)+2)*40)
    num_sections = len(sections) + 2
    shoff = 52
    cursor = shoff + num_sections * 40
    for name, content in sections.items():
        name_off = len(shstrtab)
        shstrtab.extend(name.encode("ascii") + b"\x00")
        entries.append((name_off, cursor, len(content)))
        payload_blobs.append(content)
        cursor += len(content)
    shstr_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")
    shstrtab_bytes = bytes(shstrtab)
    entries.append((shstr_off, cursor, len(shstrtab_bytes)))
    payload_blobs.append(shstrtab_bytes)

    ei_data = 1 if endian == "<" else 2
    e_ident = b"\x7fELF" + bytes((1, ei_data, 1)) + b"\x00" * 9
    ehdr = struct.pack(
        f"{endian}16sHHIIIIIHHHHHH",
        e_ident,
        2,  # ET_EXEC
        40,  # EM_ARM
        1,
        0,
        0,
        shoff,
        0,
        52,
        0,
        0,
        40,
        num_sections,
        num_sections - 1,
    )
    shdrs = bytearray()
    for name_off, off, size in entries:
        sh_type = 0 if (off == 0 and size == 0) else 1
        if name_off == shstr_off:
            sh_type = 3
        shdrs.extend(
            struct.pack(
                f"{endian}10I",
                name_off,
                sh_type,
                0,
                0,
                off,
                size,
                0,
                0,
                1,
                0,
            )
        )
    return ehdr + bytes(shdrs) + b"".join(payload_blobs)


def _build_debug_line_v4(dirs: list[str], files: list[tuple[str, int]]) -> bytes:
    """Build one minimal DWARF 4 ``.debug_line`` compilation unit header."""
    header_body = bytearray()
    header_body.append(2)  # minimum_instruction_length
    header_body.append(1)  # maximum_operations_per_instruction (v4)
    header_body.append(1)  # default_is_stmt
    header_body.extend(b"\xfb\x0e\x0d")  # line_base=-5, line_range=14, opcode_base=13
    header_body.extend(bytes([0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]))
    for d in dirs:
        header_body.extend(d.encode("utf-8") + b"\x00")
    header_body.append(0)
    for fname, dir_idx in files:
        header_body.extend(fname.encode("utf-8") + b"\x00")
        header_body.extend(bytes((dir_idx, 0, 0)))
    header_body.append(0)

    unit_body = bytearray()
    unit_body.extend(struct.pack("<H", 4))  # version
    unit_body.extend(struct.pack("<I", len(header_body)))
    unit_body.extend(header_body)
    return struct.pack("<I", len(unit_body)) + bytes(unit_body)


def test_relative_path_and_format_source_location_shorten_under_roots():
    roots = ("/ws/app", "/ws")
    assert relative_path("/ws/app/src/main.c", roots) == "src/main.c"
    assert relative_path("/ws/lib/util.c", roots) == "lib/util.c"
    assert relative_path("/opt/sdk/libc.c", roots) == "/opt/sdk/libc.c"
    assert (
        format_source_location(
            SourceLoc("/ws/app/portable/port.c", 42, "/ws/app/portable/port.c"), roots
        )
        == "portable/port.c:42"
    )
    assert (
        format_source_location(SourceLoc("/ci/build/src/a.c", 7, "src/a.c"), roots)
        == "src/a.c:7"
    )


def test_normalize_and_strip_after_last_parent():
    assert normalize_path(r"D:\ws\sdk\app\..\..\ext\hdr.h") == "D:/ws/ext/hdr.h"
    assert strip_after_last_parent("/a/b/c/../../../d/e.c") == "+d/e.c"
    assert strip_after_last_parent(r"D:\ws\build\..\..\ext\hdr.h") == "+ext/hdr.h"
    assert strip_after_last_parent("../../foo/bar.c") == "+foo/bar.c"
    assert strip_after_last_parent("no/parent/here.c") is None
    assert strip_after_last_parent("../..") is None


def test_fuzzy_prefix_mapping_remote_posix_and_windows_sdk(tmp_path):
    local_sdk = tmp_path / "freertos-local"
    for rel in (
        "tasks.c",
        "portable/GCC/ARM_CM33/port.c",
        "demos/blinky/main.c",
        "gdr-fixture/profiles/main.c",
        "compat/stdint.h",
    ):
        p = local_sdk / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("", encoding="utf-8")

    elf_paths = [
        "/home/ci/runner/work/FreeRTOS-v11/tasks.c",
        "/home/ci/runner/work/FreeRTOS-v11/portable/GCC/ARM_CM33/port.c",
        "/home/ci/runner/work/FreeRTOS-v11/gdr-fixture/profiles/main.c",
        "/opt/toolchain/arm-gnu/arm-none-eabi/include/stdint.h",
    ]
    local_files = collect_local_source_files([str(local_sdk)])
    mappings = infer_elf_prefix_mappings(elf_paths, local_files, [str(local_sdk)])
    assert mappings == (("/home/ci/runner/work/FreeRTOS-v11", str(local_sdk)),)

    # Windows build path -> macOS/POSIX local SDK
    win_elf_paths = [
        r"D:\jenkins\ws\rt-thread-repo\portable\GCC\ARM_CM33\port.c",
        r"D:\jenkins\ws\rt-thread-repo\gdr-fixture\profiles\main.c",
    ]
    win_mappings = infer_elf_prefix_mappings(
        win_elf_paths, local_files, [str(local_sdk)]
    )
    assert win_mappings == (("D:/jenkins/ws/rt-thread-repo", str(local_sdk)),)


def test_resolver_parent_expansion_and_plus_fallback(tmp_path):
    ws = tmp_path / "ws"
    sdk = ws / "sdk"
    ext = ws / "ext"
    build = sdk / "build"
    for folder in (sdk / "kernel", ext / "inc", build):
        folder.mkdir(parents=True, exist_ok=True)
    tasks = sdk / "kernel" / "tasks.c"
    hdr = ext / "inc" / "common.h"
    toolchain_hdr = ws / "toolchain" / "arm-none-eabi" / "include" / "stdint.h"
    toolchain_hdr.parent.mkdir(parents=True, exist_ok=True)
    tasks.write_text("", encoding="utf-8")
    hdr.write_text("", encoding="utf-8")
    toolchain_hdr.write_text("", encoding="utf-8")

    resolver = SourcePathResolver(
        local_roots=(str(sdk),),
        prefix_mappings=(("/remote/ci/project", str(sdk)),),
        search_dirs=(str(build), str(sdk)),
    )

    # 1. Remote path with internal ../ resolves cleanly to local SDK relative path
    assert (
        resolver.resolve_path("/remote/ci/project/examples/a/../../kernel/tasks.c")
        == "kernel/tasks.c"
    )
    # 2. Remote path escaping SDK into sibling external dir that exists locally
    assert resolver.resolve_path(
        "/remote/ci/project/build/../../ext/inc/common.h"
    ) == normalize_path(str(hdr))
    # 3. Relative ../ escaping SDK that exists locally via build search_dir
    assert resolver.resolve_path("../../ext/inc/common.h") == normalize_path(str(hdr))
    # 4. Local toolchain header with ../ simplifies to clean expanded local path
    local_tc_raw = str(
        ws
        / "toolchain"
        / "bin"
        / ".."
        / "lib"
        / ".."
        / "arm-none-eabi"
        / "include"
        / "stdint.h"
    )
    assert resolver.resolve_path(local_tc_raw) == normalize_path(str(toolchain_hdr))
    # 5. Remote path with ../ whose target does NOT exist locally -> + tail after last ../
    assert (
        resolver.resolve_path(
            "/remote/ci/arm-gcc/bin/../lib/gcc/15.2/../../../../arm-none-eabi/include/stdlib.h"
        )
        == "+arm-none-eabi/include/stdlib.h"
    )
    # 6. SDK-stripped relative path with ../ that fails local existence -> + tail
    assert (
        resolver.resolve_path("../../missing/vendor/hal.c") == "+missing/vendor/hal.c"
    )

    # 7. '+' prefix renders intact at wide width and can elide under right-compression
    table_wide = format_table(
        [["0", "0x1000", "fn", "+missing/vendor/hal.c:12", "cfi"]],
        ["#", "PC", "Function", "Source", "Method"],
        elastic={"Source": "right"},
        width=80,
    )
    assert "+missing/vendor/hal.c:12" in table_wide
    table_narrow = format_table(
        [["0", "0x1000", "fn", "+missing/vendor/hal.c:12", "cfi"]],
        ["#", "PC", "Function", "Source", "Method"],
        elastic={"Source": "right"},
        width=42,
    )
    assert "fn" in table_narrow
    assert "..or/hal.c:12" in table_narrow


def test_file_prefix_map_detection_skips_remote_root_inference(tmp_path):
    # A: Explicit compiler flag in .debug_str
    elf_flag = _build_synthetic_elf(
        {
            ".debug_str": b"GNU C11 15.2.1 -ffile-prefix-map=/ci/sdk=. -g\x00./src/main.c\x00",
        }
    )
    info_flag = scan_elf_source_info(elf_flag)
    assert info_flag.file_prefix_map is True
    assert "./src/main.c" in info_flag.paths

    # B: Structural DWARF .debug_line v4 paths (no flag in producer, as with real GCC)
    elf_dwarf = _build_synthetic_elf(
        {
            ".debug_str": b"GNU C11 15.2.1 -g\x00",
            ".debug_line": _build_debug_line_v4(["./inc", "./src"], [("main.c", 2)]),
        }
    )
    info_dwarf = scan_elf_source_info(elf_dwarf)
    assert info_dwarf.file_prefix_map is True
    assert "./src/main.c" in info_dwarf.paths

    # C: Non-prefix-mapped remote DWARF paths
    elf_remote = _build_synthetic_elf(
        {
            ".debug_str": b"GNU C11 15.2.1 -g\x00",
            ".debug_line": _build_debug_line_v4(
                ["/remote/sdk/src", "/remote/sdk/inc"], [("main.c", 1), ("cfg.h", 2)]
            ),
        }
    )
    info_remote = scan_elf_source_info(elf_remote)
    assert info_remote.file_prefix_map is False
    assert "/remote/sdk/src/main.c" in info_remote.paths

    # Resolver skips prefix_mappings when file_prefix_map=True and unwraps /./ seams
    resolver = SourcePathResolver(
        local_roots=(str(tmp_path),),
        prefix_mappings=(("/some/other", str(tmp_path)),),
        file_prefix_map=True,
    )
    assert resolver.prefix_mappings == ()
    assert (
        resolver.resolve_source_location(
            SourceLoc("./build/./src/main.c", 18, "./src/main.c")
        )
        == "src/main.c:18"
    )
    assert (
        resolver.resolve_source_location(
            SourceLoc("/remote/build/./src/main.c", 18, "./src/main.c")
        )
        == "src/main.c:18"
    )


@pytest.mark.skipif(
    shutil.which("arm-none-eabi-gcc") is None,
    reason="arm-none-eabi-gcc not installed",
)
def test_real_gcc_ffile_prefix_map_elf_detected(tmp_path):
    sdk = tmp_path / "sdk"
    sub = sdk / "sub"
    bdir = sdk / "build"
    sub.mkdir(parents=True)
    bdir.mkdir(parents=True)
    src = sub / "hello.c"
    src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    obj = bdir / "hello.o"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-g",
            "-c",
            f"-ffile-prefix-map={sdk}=.",
            str(src),
            "-o",
            str(obj),
        ],
        cwd=str(bdir),
        check=True,
    )
    info = scan_elf_source_info(obj.read_bytes())
    assert info.file_prefix_map is True
    assert any(path.endswith("sub/hello.c") for path in info.paths)


def test_display_paths_use_gdb_working_directory_and_ignore_editor_launch(
    monkeypatch, tmp_path
):
    workspace = tmp_path / "workspace"
    debugger_cwd = tmp_path / "gdb-cwd"
    editor_cwd = workspace / "app"
    elf = workspace / "build" / "app.elf"
    launch = workspace / ".vscode" / "launch.json"
    for directory in (debugger_cwd, editor_cwd, elf.parent, launch.parent):
        directory.mkdir(parents=True)
    elf.touch()
    editor_source = editor_cwd / "main.c"
    editor_source.touch()
    gdb_source = debugger_cwd / "runnable.c"
    gdb_source.touch()
    monkeypatch.chdir(debugger_cwd)
    monkeypatch.setattr(sources, "_STARTUP_CWD", str(debugger_cwd))
    monkeypatch.setattr(sources, "loaded_object_path", lambda: str(elf))
    sources.reset_source_caches()

    expected = sources.display_path(str(editor_source))
    launch.write_text(
        '{"configurations":[{"cwd":"${workspaceFolder}/app",'
        '"executable":"${workspaceFolder}/build/app.elf"}]}',
        encoding="utf-8",
    )
    sources.reset_source_caches()

    assert expected == editor_source.as_posix()
    assert sources.display_path(str(editor_source)) == expected
    assert sources.format_source_loc(
        SourceLoc(str(gdb_source), 42, gdb_source.name)
    ) == ("runnable.c:42")


def test_loaded_elf_infers_remote_root_and_skips_when_prefix_mapped(
    monkeypatch, tmp_path
):
    ws = tmp_path / "sdk"
    (ws / "portable" / "CM33").mkdir(parents=True)
    (ws / "portable" / "CM33" / "port.c").write_text("", encoding="utf-8")

    # 1) Remote ELF (no -ffile-prefix-map): fuzzy inference shortens remote path
    remote_elf = tmp_path / "remote.elf"
    remote_elf.write_bytes(
        _build_synthetic_elf(
            {
                ".debug_str": b"GNU C11 -g\x00",
                ".debug_line": _build_debug_line_v4(
                    ["/builder/ws/FreeRTOS/portable/CM33"], [("port.c", 1)]
                ),
            }
        )
    )
    monkeypatch.setattr(sources, "loaded_object_path", lambda: str(remote_elf))
    monkeypatch.setattr(sources, "_current_cwd", lambda: str(ws))
    monkeypatch.setattr(sources, "_STARTUP_CWD", str(ws))
    sources.reset_source_caches()

    assert (
        sources.display_path("/builder/ws/FreeRTOS/portable/CM33/port.c")
        == "portable/CM33/port.c"
    )
    assert (
        sources.display_path(
            "/builder/toolchain/bin/../../../arm-none-eabi/include/stdint.h"
        )
        == "+arm-none-eabi/include/stdint.h"
    )

    # 2) Same layout, but ELF compiled with -ffile-prefix-map=...=.: skip remote root inference
    remote_elf.write_bytes(
        _build_synthetic_elf(
            {
                ".debug_str": b"GNU C11 -ffile-prefix-map=/builder/ws/FreeRTOS=. -g\x00./portable/CM33/port.c\x00",
                ".debug_line": _build_debug_line_v4(
                    ["./portable/CM33"], [("port.c", 1)]
                ),
            }
        )
    )
    assert sources.source_path_resolver().file_prefix_map is False
    sources.reset_source_caches()

    resolver = sources.source_path_resolver()
    assert resolver.file_prefix_map is True
    assert resolver.prefix_mappings == ()
    assert (
        sources.format_source_loc(
            SourceLoc("./build/./portable/CM33/port.c", 99, "./portable/CM33/port.c")
        )
        == "portable/CM33/port.c:99"
    )


def test_segment_split_covers_drive_unc_and_collapsed_parents():
    assert sources.split_segments("D:foo/bar.c") == ("D:", ("foo", "bar.c"))
    assert sources.split_segments("//host/share/a.c") == ("/", ("host", "share", "a.c"))
    assert sources.split_segments(r"\\host\share\a.c") == (
        "/",
        ("host", "share", "a.c"),
    )
    assert sources.split_segments("/a/./b/../c.c") == ("/", ("a", "b", "..", "c.c"))
    assert sources.normalize_path("") == ""
    assert sources.normalize_path("/../a.c") == "/a.c"
    assert sources.normalize_path("a/../../b.c") == "../b.c"
    assert sources.normalize_path("./a/./b.c") == "a/b.c"


def test_relative_under_root_falls_back_to_realpath_or_reports_none(monkeypatch):
    assert sources.relative_under_root("/a/b.c", "D:/a") is None
    assert sources.relative_under_root("/a/b.c", r"D:\a") is None
    assert sources.relative_under_root("a/b.c", "a") == "b.c"

    def _broken_relpath(*_args, **_kwargs):
        raise ValueError("different drives")

    monkeypatch.setattr(sources.os.path, "relpath", _broken_relpath)

    assert sources.relative_under_root("/ws/b.c", "/a") is None


def test_segment_equality_and_path_shape_predicates():
    assert sources._segs_equal(("a",), ("a", "b")) is False
    assert sources._segs_equal(("A", "b"), ("a", "B"), case_fold=True) is True
    assert sources._is_prefix_mapped_rel(".") is False
    assert sources._is_prefix_mapped_rel("./src/main.c") is True

    assert sources._looks_like_source_path("") is False
    assert sources._looks_like_source_path("a/" + "b" * 512 + ".c") is False
    assert sources._looks_like_source_path("src/main.c\n") is False
    assert sources._looks_like_source_path("__init.c") is False
    assert sources._looks_like_source_path("#define SRC main.c") is False
    assert sources._looks_like_source_path("GNU C11 15.2 -g -O2") is False
    assert sources._looks_like_source_path("src/main.c") is True
    assert sources._join_anchor_segments("", ()) == "."
    assert sources._join_anchor_segments("/", ()) == "/"
    assert sources._shared_suffix_len(("a",), (), case_fold=False) == 0
    assert sources._dir_token_overlap(("A", "b"), ("a", "c")) == 1


def test_prefix_map_seam_and_prefix_tail_helpers():
    assert sources._strip_prefix_map_seam("/ws/build/./src/main.c") == "src/main.c"
    assert sources._strip_prefix_map_seam("/ws/build/./../x.c") == "/ws/build/./../x.c"
    assert sources._strip_prefix_map_seam("/ws/build/src/main.c") == (
        "/ws/build/src/main.c"
    )
    assert sources._tail_after_prefix("/a/b.c", "/a/b.c") == ""
    assert sources._tail_after_prefix("/a/bc.c", "/a/b") is None
    assert sources._tail_after_prefix("D:/ws/a.c", "d:/ws") == "a.c"


def test_elf_scan_rejects_malformed_headers_and_payload_free_images(monkeypatch):
    malformed = bytearray(64)
    malformed[0:4] = b"\x7fELF"
    malformed[4] = 1
    malformed[5] = 1

    assert sources.scan_elf_source_info(bytes(malformed)) == sources.ElfSourceInfo()
    assert sources.scan_elf_source_info(b"not an elf") == sources.ElfSourceInfo()
    assert (
        sources.scan_elf_source_info(_build_synthetic_elf({".text": b"\x00"}))
        == sources.ElfSourceInfo()
    )

    monkeypatch.setattr(sources, "MAX_ELF_BYTES", 4)
    oversized = tmp_path_file = None
    del oversized, tmp_path_file
    assert sources.inspect_elf_sources("/definitely/missing/app.elf") == (
        sources.ElfSourceInfo()
    )


def test_inspect_elf_sources_skips_an_oversized_file(monkeypatch, tmp_path):
    oversized = tmp_path / "app.elf"
    oversized.write_bytes(b"\x7fELF" + b"\x00" * 60)
    monkeypatch.setattr(sources, "MAX_ELF_BYTES", 8)

    assert sources.inspect_elf_sources(oversized) == sources.ElfSourceInfo()


def test_debug_str_paths_without_prefix_map_seams_do_not_flag_the_build():
    info = sources.scan_elf_source_info(
        _build_synthetic_elf({".debug_str": b"/remote/sdk/src/main.c\x00"})
    )

    assert info.paths == ("/remote/sdk/src/main.c",)
    assert info.file_prefix_map is False


def test_local_file_collection_honours_bounds_and_name_filters(tmp_path):
    root = tmp_path / "sdk"
    (root / "kernel").mkdir(parents=True)
    (root / "kernel" / "tasks.c").write_text("", encoding="utf-8")
    (root / "kernel" / "notes.txt").write_text("", encoding="utf-8")
    (root / ".cache").mkdir()
    (root / ".cache" / "tasks.c").write_text("", encoding="utf-8")

    assert sources.collect_local_source_files(["", str(tmp_path / "missing")]) == []
    assert sources.collect_local_source_files([str(root)], max_entries=0) == []
    assert sources.collect_local_source_files(
        [str(root)], target_basenames=frozenset({"TASKS.C"})
    ) == [str(root / "kernel" / "tasks.c")]
    assert sources.collect_local_source_files([str(root)]) == [
        str(root / "kernel" / "tasks.c")
    ]
    assert sources.collect_local_source_files([str(root), str(root)]) == [
        str(root / "kernel" / "tasks.c")
    ]


def test_prefix_mapping_inference_requires_two_segments_and_a_local_match(tmp_path):
    sdk = tmp_path / "sdk"
    (sdk / "kernel").mkdir(parents=True)
    tasks = sdk / "kernel" / "tasks.c"
    tasks.write_text("", encoding="utf-8")
    local_files = [str(tasks)]

    assert sources.infer_elf_prefix_mappings([], []) == ()
    assert sources.infer_elf_prefix_mappings(["kernel/tasks.c"], local_files) == ()
    assert sources.infer_elf_prefix_mappings(["/tasks.c"], local_files) == ()
    assert sources.infer_elf_prefix_mappings(["/remote/other.c"], local_files) == ()
    assert sources.infer_elf_prefix_mappings([str(tasks)], local_files) == ()
    assert sources.infer_elf_prefix_mappings(
        ["/remote/sdk/kernel/tasks.c", "/remote/sdk/kernel/tasks.c"],
        local_files,
        [str(sdk)],
    ) == (("/remote", str(tmp_path)),)


def test_prefix_mapping_inference_dedupes_equally_ranked_local_roots(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    for base in (first, second):
        (base / "kernel").mkdir(parents=True)
        (base / "kernel" / "tasks.c").write_text("", encoding="utf-8")
    local_files = [
        str(first / "kernel" / "tasks.c"),
        str(second / "kernel" / "tasks.c"),
    ]

    mappings = sources.infer_elf_prefix_mappings(
        ["/remote/x/kernel/tasks.c"], local_files
    )

    assert len(mappings) == 1
    assert mappings[0][0] == "/remote/x"
    assert mappings[0][1] in {str(first), str(second)}


def test_resolver_skips_blank_roots_and_replays_mapped_parent_traversal(tmp_path):
    sdk = tmp_path / "sdk"
    (sdk / "kernel").mkdir(parents=True)
    (sdk / "kernel" / "tasks.c").write_text("", encoding="utf-8")
    resolver = SourcePathResolver(
        local_roots=("",),
        prefix_mappings=(("/remote/project", str(sdk)),),
        search_dirs=("",),
    )

    assert resolver.search_dirs == (normalize_path(str(sdk)),)
    assert resolver.resolve_path(
        "/remote/project/build/../kernel/tasks.c"
    ) == normalize_path(str(sdk / "kernel" / "tasks.c"))
    assert resolver.resolve_path("") == ""


def test_resolver_with_two_remote_roots_sharing_one_local_root(tmp_path):
    sdk = tmp_path / "sdk"
    (sdk / "src").mkdir(parents=True)
    (sdk / "src" / "main.c").write_text("", encoding="utf-8")
    resolver = SourcePathResolver(
        prefix_mappings=(
            ("/remote/one", str(sdk)),
            ("/remote/two", str(sdk)),
        )
    )

    assert resolver.resolve_path("/remote/one/build/../src/main.c") == normalize_path(
        str(sdk / "src" / "main.c")
    )


def test_resolver_unwraps_a_prefix_map_seam_and_source_location_none():
    resolver = SourcePathResolver(file_prefix_map=True)

    assert resolver.resolve_path("/ws/build/./src/main.c") == "src/main.c"
    assert resolver.resolve_source_location(None) == ""
    assert format_source_location(None) == ""


def test_resolver_falls_back_to_the_short_name_when_the_full_path_is_missing():
    resolver = SourcePathResolver()

    assert (
        resolver.resolve_source_location(
            SourceLoc("/missing/sdk/src/main.c", 12, "main.c")
        )
        == "main.c:12"
    )


def test_current_cwd_and_search_dirs_tolerate_unreadable_directories(
    monkeypatch, tmp_path
):
    def _broken_getcwd():
        raise OSError("no working directory")

    monkeypatch.setattr(sources.os, "getcwd", _broken_getcwd)

    assert sources._current_cwd() == sources._STARTUP_CWD
    assert sources._source_roots("") == (normalize_path(sources._STARTUP_CWD),)

    root = tmp_path / "sdk"
    root.mkdir()
    assert sources._build_search_dirs(("", str(tmp_path / "missing")), None) == ()
    assert sources._build_search_dirs((str(root),), "/images/app.elf") == (
        "/images",
        normalize_path(str(root)),
    )

    def _broken_scandir(_path):
        raise OSError("permission denied")

    monkeypatch.setattr(sources.os, "scandir", _broken_scandir)

    assert sources._build_search_dirs((str(root),), None) == (
        normalize_path(str(root)),
    )


def _line_unit_material(version: int, tail: bytes, *, opcode_base: int = 13) -> bytes:
    """Assemble one ``.debug_line`` unit with the parser's positional prologue."""
    fixed = [2]
    if version >= 4:
        fixed.append(1)
    fixed.extend([1, 0xFB, 0x0E, opcode_base])
    body = bytes(fixed) + bytes(opcode_base - 1) + tail
    unit = struct.pack("<H", version) + struct.pack("<I", len(body)) + body
    return struct.pack("<I", len(unit)) + unit


def test_debug_line_parser_rejects_truncated_and_unknown_units():
    assert (
        sources._scan_debug_line_v2_v4(struct.pack("<I", 0) + b"\x00" * 10, "little")
        == []
    )
    assert (
        sources._scan_debug_line_v2_v4(
            struct.pack("<I", 0xFFFFFFFF) + b"\x00" * 10, "little"
        )
        == []
    )
    assert (
        sources._scan_debug_line_v2_v4(struct.pack("<I", 1000) + b"\x00" * 8, "little")
        == []
    )
    assert (
        sources._scan_debug_line_v2_v4(
            struct.pack("<I", 20) + struct.pack("<H", 5) + b"\x00" * 18, "little"
        )
        == []
    )
    assert (
        sources._scan_debug_line_v2_v4(
            struct.pack("<I", 8) + struct.pack("<H", 4) + b"\x00" * 6, "little"
        )
        == []
    )
    assert (
        sources._scan_debug_line_v2_v4(_line_unit_material(4, bytes(12)), "little")
        == []
    )
    assert sources._scan_debug_line_v2_v4(_line_unit_material(3, bytes(8)), "big") == []


def test_debug_line_parser_handles_empty_include_dirs_and_all_dir_indexes():
    no_terminator = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"\x00main.c"), "little"
    )
    unterminated_dir = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"AAAA"), "little"
    )
    cut_dir_index = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"\x00main.c\x00\x80"), "little"
    )
    zero_index = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"\x00main.c\x00\x00\x00\x00"), "little"
    )
    missing_dir = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"\x00main.c\x00\x05\x00\x00"), "little"
    )
    dir_ends_the_unit = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"a\x00"), "little"
    )

    assert no_terminator == []
    assert unterminated_dir == []
    assert cut_dir_index == []
    assert zero_index == ["main.c"]
    assert missing_dir == ["main.c"]
    assert dir_ends_the_unit == []


def test_debug_line_parser_stops_at_the_path_cap():
    entries = b"".join(b"main.c\x00\x00\x00\x00" for _ in range(8192))

    paths = sources._scan_debug_line_v2_v4(
        _line_unit_material(4, b"\x00" + entries), "little"
    )

    assert len(paths) == 8192


def test_prefix_mapping_inference_skips_anchor_only_local_files(tmp_path):
    tasks = tmp_path / "kernel" / "tasks.c"
    tasks.parent.mkdir(parents=True)
    tasks.write_text("", encoding="utf-8")

    assert sources.infer_elf_prefix_mappings(["/remote/a/tasks.c"], ["/"]) == ()
    assert sources.infer_elf_prefix_mappings(["/remote/a/tasks.c"], [str(tasks)]) == ()


def test_prefix_mapping_inference_keeps_the_deeper_candidate(tmp_path):
    deep = tmp_path / "deep"
    shallow = tmp_path / "shallow"
    for base in (deep, shallow):
        base.mkdir()
    (deep / "tasks.c").write_text("", encoding="utf-8")
    (shallow / "other").mkdir()
    (shallow / "other" / "tasks.c").write_text("", encoding="utf-8")

    assert sources.infer_elf_prefix_mappings(
        ["/remote/a/tasks.c"],
        [str(deep / "tasks.c"), str(shallow / "other" / "tasks.c")],
        [str(deep)],
    ) == (("/remote/a", str(deep)),)


def test_resolver_iterates_every_mapping_with_a_different_local_root(tmp_path):
    sdk = tmp_path / "sdk"
    other = tmp_path / "other"
    for base in (sdk, other):
        (base / "src").mkdir(parents=True)
    (sdk / "src" / "main.c").write_text("", encoding="utf-8")
    resolver = SourcePathResolver(
        prefix_mappings=(
            ("/remote/longer/prefix", str(other)),
            ("/remote/one", str(sdk)),
        )
    )

    assert resolver.resolve_path("/remote/one/build/../src/main.c") == normalize_path(
        str(sdk / "src" / "main.c")
    )


def test_resolver_expands_search_dirs_with_the_collapsed_relative_path(tmp_path):
    sdk = tmp_path / "sdk"
    (sdk / "kernel").mkdir(parents=True)
    (sdk / "kernel" / "tasks.c").write_text("", encoding="utf-8")
    resolver = SourcePathResolver(search_dirs=(str(sdk),))

    assert resolver.resolve_path("missing/../kernel/tasks.c") == normalize_path(
        str(sdk / "kernel" / "tasks.c")
    )


def test_resolver_skips_a_repeated_candidate_before_the_plus_fallback(tmp_path):
    sdk = tmp_path / "sdk"
    sdk.mkdir()
    resolver = SourcePathResolver(
        prefix_mappings=(("/remote/project", str(sdk)),),
        exists_fn=lambda _path: False,
    )

    assert resolver.resolve_path("/remote/project/x/../vendor/hal.c") == (
        "+vendor/hal.c"
    )


def test_module_import_survives_a_missing_working_directory(monkeypatch):
    import importlib.util
    import sys
    from pathlib import Path

    def _broken_getcwd():
        raise OSError("no working directory")

    monkeypatch.setattr(sources.os, "getcwd", _broken_getcwd)
    path = Path(sources.__file__)
    spec = importlib.util.spec_from_file_location("source_paths_probe", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "source_paths_probe", module)

    spec.loader.exec_module(module)

    assert module._STARTUP_CWD == ""


def test_debug_line_parser_skips_a_unit_whose_prologue_overruns():
    """An opcode_base that eats the unit body is skipped, not parsed."""
    assert sources._scan_debug_line_v2_v4(_line_unit_material(4, b""), "little") == []


def test_prefix_mapping_inference_folds_case_for_a_mismatched_basename(tmp_path):
    sdk = tmp_path / "sdk"
    sdk.mkdir()
    (sdk / "MAIN.C").write_text("", encoding="utf-8")

    assert sources.infer_elf_prefix_mappings(
        ["/remote/a/main.c"], [str(sdk / "MAIN.C")], [str(sdk)]
    ) == (("/remote/a", str(sdk)),)


def test_resolver_keeps_the_raw_tail_when_only_parents_remain():
    resolver = SourcePathResolver()

    assert resolver.resolve_path("../../..") == "../../.."
    assert resolver.resolve_path("/../../..") == "/"


def test_loaded_elf_with_only_local_paths_needs_no_prefix_inference(
    monkeypatch, tmp_path
):
    source = tmp_path / "src"
    source.mkdir()
    elf = tmp_path / "app.elf"
    elf.write_bytes(
        _build_synthetic_elf({".debug_str": f"{source}/main.c\x00".encode()})
    )
    monkeypatch.setattr(sources, "loaded_object_path", lambda: str(elf))
    monkeypatch.setattr(sources, "_current_cwd", lambda: str(tmp_path))
    monkeypatch.setattr(sources, "_STARTUP_CWD", str(tmp_path))
    sources.reset_source_caches()
    try:
        resolver = sources.source_path_resolver()
    finally:
        sources.reset_source_caches()

    assert resolver.prefix_mappings == ()
    assert resolver.resolve_path(f"{source}/main.c") == "src/main.c"


def test_single_dot_relative_header_does_not_flag_file_prefix_map():
    """An ``-I.`` header such as ``./rtconfig.h`` does not mark an absolute ELF prefix-mapped."""
    elf = _build_synthetic_elf(
        {
            ".debug_str": (
                b"GNU C11 -g\x00"
                b"/build/out/source/src/clock.c\x00"
                b"/build/out/source/libcpu/context_gcc.S\x00"
            ),
            ".debug_line": _build_debug_line_v4(
                [".", "/build/out/source/src", "/build/out/source/include"],
                [("rtconfig.h", 1), ("clock.c", 2), ("rtthread.h", 3)],
            ),
        }
    )
    info = scan_elf_source_info(elf)
    assert info.file_prefix_map is False
    assert "./rtconfig.h" in info.paths

    mixed_prefix_mapped = _build_synthetic_elf(
        {
            ".debug_str": (
                b"GNU C11 -g\x00"
                b"./src/main.c\x00"
                b"./src/ipc.c\x00"
                b"/opt/gcc/lib/memcpy.S\x00"
            ),
        }
    )
    assert scan_elf_source_info(mixed_prefix_mapped).file_prefix_map is True


def test_prefix_mapped_project_with_absolute_toolchain_units_still_flags():
    """One mapped compile unit flags the build even when toolchain units dominate.

    A prefix-mapped project links libgcc and newlib objects whose DWARF keeps
    its own absolute build paths, so a majority vote over compile units would
    misread the build as unmapped and re-enable remote-root inference.
    """
    elf = _build_synthetic_elf(
        {
            ".debug_str": (
                b"GNU C11 15.2.1 -g\x00"
                b"./src/main.c\x00"
                b"/opt/gcc/lib/gcc/arm-none-eabi/15.2.1/libgcc.a/addsubsf3.c\x00"
                b"/opt/gcc/lib/gcc/arm-none-eabi/15.2.1/libgcc.a/aeabi_fadd.c\x00"
                b"/opt/gcc/lib/gcc/arm-none-eabi/15.2.1/libgcc.a/dvmd_tls.c\x00"
            ),
        }
    )

    info = scan_elf_source_info(elf)

    assert info.file_prefix_map is True


def test_infer_elf_source_roots_falls_back_to_the_elf_directory_without_paths():
    """An ELF with unreadable source paths still yields its own directory."""
    assert sources.infer_elf_source_roots([], "/build/out/rtthread.elf") == (
        "/build/out",
    )
    assert sources.infer_elf_source_roots([], None) == ()


def test_infer_elf_source_roots_prefers_elf_tree_and_dominant_cluster(tmp_path):
    elf_dir = tmp_path / "build-abc"
    elf = elf_dir / "rtthread.elf"
    paths = [
        f"{elf_dir}/source/src/scheduler.c",
        f"{elf_dir}/source/src/ipc.c",
        f"{elf_dir}/source/libcpu/arm/cortex-m3/context_gcc.S",
        f"{elf_dir}/source/bsp/gdr-mps2-an385/main.c",
        "/opt/toolchain/arm-none-eabi/include/stdarg.h",
        "main.c",
        f"{elf_dir}/source/src/ipc.c",
    ]
    roots = sources.infer_elf_source_roots(paths, str(elf))
    assert roots == (
        normalize_path(str(elf_dir / "source")),
        normalize_path(str(elf_dir)),
    )

    out_of_tree = sources.infer_elf_source_roots(
        [
            "/Users/dev/project/ci/freertos/main.c",
            "/Users/dev/project/ci/freertos/tasks.c",
            "/Users/dev/project/ci/common/syscalls.c",
            "/opt/arm-gcc/lib/memcpy.S",
        ],
        str(elf),
    )
    assert out_of_tree == (
        "/Users/dev/project/ci",
        normalize_path(str(elf_dir)),
    )

    win_roots = sources.infer_elf_source_roots(
        [
            r"D:\Work\SDK\src\main.c",
            r"d:\work\sdk\lib\util.c",
        ],
        None,
    )
    assert win_roots == ("D:/Work/SDK",)

    assert sources.infer_elf_source_roots(["/a.c", "/b.c"], "/app.elf") == ()
    assert sources.infer_elf_source_roots(["/one/a/x.c", "/two/b/y.c"], None) == ()
    assert sources.infer_elf_source_roots(["/one/x.c", "/one/y.c"], None) == ()


def test_source_path_resolver_shortens_under_fallback_roots_from_unrelated_cwd(
    monkeypatch, tmp_path
):
    unrelated_cwd = tmp_path / "gdr-repo"
    unrelated_cwd.mkdir()
    build_dir = tmp_path / "ci-cache" / "build-xyz"
    src_dir = build_dir / "source"
    (src_dir / "src").mkdir(parents=True)
    (src_dir / "libcpu" / "arm" / "cortex-m3").mkdir(parents=True)
    (src_dir / "bsp" / "gdr-mps2-an385").mkdir(parents=True)
    sched = src_dir / "src" / "scheduler.c"
    ctx = src_dir / "libcpu" / "arm" / "cortex-m3" / "context_gcc.S"
    main_c = src_dir / "bsp" / "gdr-mps2-an385" / "main.c"
    for f in (sched, ctx, main_c):
        f.write_text("", encoding="utf-8")

    elf = build_dir / "rtthread.elf"
    elf.write_bytes(
        _build_synthetic_elf(
            {
                ".debug_str": b"GNU C11 -g\x00",
                ".debug_line": _build_debug_line_v4(
                    [
                        ".",
                        str(src_dir / "src"),
                        str(src_dir / "libcpu" / "arm" / "cortex-m3"),
                        str(src_dir / "bsp" / "gdr-mps2-an385"),
                    ],
                    [
                        ("rtconfig.h", 1),
                        ("scheduler.c", 2),
                        ("context_gcc.S", 3),
                        ("main.c", 4),
                    ],
                ),
            }
        )
    )
    monkeypatch.setattr(sources, "loaded_object_path", lambda: str(elf))
    monkeypatch.setattr(sources, "_current_cwd", lambda: str(unrelated_cwd))
    monkeypatch.setattr(sources, "_STARTUP_CWD", str(unrelated_cwd))
    sources.reset_source_caches()
    try:
        assert (
            sources.format_source_loc(SourceLoc(str(ctx), 46, str(ctx)))
            == "libcpu/arm/cortex-m3/context_gcc.S:46"
        )
        assert (
            sources.format_source_loc(SourceLoc(str(sched), 494, str(sched)))
            == "src/scheduler.c:494"
        )
        assert (
            sources.format_source_loc(SourceLoc(str(main_c), 102, "main.c"))
            == "bsp/gdr-mps2-an385/main.c:102"
        )
        raw_parent = f"{src_dir}/bsp/gdr-mps2-an385/../../src/scheduler.c"
        assert sources.display_path(raw_parent) == "src/scheduler.c"
    finally:
        sources.reset_source_caches()


def test_source_location_shortens_when_gdb_resolves_under_another_root():
    """A moved build tree keeps the shared tail instead of its machine root."""
    resolver = SourcePathResolver(
        fallback_roots=("/Users/simon/Project/gdr/ci",),
        exists_fn=lambda _path: True,
    )
    source = SourceLoc(
        "/Volumes/cache/sources/freertos/V11.1.0/queue.c",
        42,
        "/Users/simon/Project/gdr/ci/.cache/sources/freertos/V11.1.0/queue.c",
    )

    assert resolver.resolve_source_location(source) == (
        "sources/freertos/V11.1.0/queue.c:42"
    )


def test_source_location_keeps_an_absolute_path_without_a_shared_tail():
    """One path, or two paths that agree on no segment below their roots, stay as resolved."""
    resolver = SourcePathResolver(exists_fn=lambda _path: True)

    assert (
        resolver.resolve_source_location(
            SourceLoc("/opt/sdk/libc.c", 42, "/opt/sdk/libc.c")
        )
        == "/opt/sdk/libc.c:42"
    )
    assert (
        resolver.resolve_source_location(
            SourceLoc("/opt/sdk/libc.c", 42, "/other/tree/queue.c")
        )
        == "/opt/sdk/libc.c:42"
    )
    assert (
        resolver.resolve_source_location(SourceLoc("/opt/sdk/libc.c", 42, "./src/x.c"))
        == "/opt/sdk/libc.c:42"
    )


def test_source_path_resolver_prefers_nested_elf_root_under_ancestor_cwd(
    monkeypatch, tmp_path
):
    """A build tree nested two or more levels under cwd drops the nested prefix."""
    repo_root = tmp_path / "workspace"
    build_src = (
        repo_root
        / "ci"
        / ".cache"
        / "build"
        / "rtthread"
        / "mps2-an385"
        / "build-xyz"
        / "source"
    )
    (build_src / "src").mkdir(parents=True)
    (build_src / "libcpu" / "arm" / "cortex-m3").mkdir(parents=True)
    (build_src / "bsp" / "gdr-mps2-an385").mkdir(parents=True)
    cpuport = build_src / "libcpu" / "arm" / "cortex-m3" / "cpuport.c"
    sched = build_src / "src" / "scheduler.c"
    main_c = build_src / "bsp" / "gdr-mps2-an385" / "main.c"
    for f in (cpuport, sched, main_c):
        f.write_text("", encoding="utf-8")

    elf_dir = repo_root / "ci" / ".cache" / "fixtures" / "rtthread" / "mps2-an385"
    elf_dir.mkdir(parents=True)
    elf = elf_dir / "rtthread.elf"
    elf.write_bytes(
        _build_synthetic_elf(
            {
                ".debug_str": b"GNU C11 -g\x00",
                ".debug_line": _build_debug_line_v4(
                    [
                        ".",
                        str(build_src / "libcpu" / "arm" / "cortex-m3"),
                        str(build_src / "src"),
                        str(build_src / "bsp" / "gdr-mps2-an385"),
                    ],
                    [
                        ("rtconfig.h", 1),
                        ("cpuport.c", 2),
                        ("scheduler.c", 3),
                        ("main.c", 4),
                    ],
                ),
            }
        )
    )
    monkeypatch.setattr(sources, "loaded_object_path", lambda: str(elf))
    monkeypatch.setattr(sources, "_current_cwd", lambda: str(repo_root))
    monkeypatch.setattr(sources, "_STARTUP_CWD", str(repo_root))
    sources.reset_source_caches()
    try:
        assert (
            sources.format_source_loc(SourceLoc(str(cpuport), 46, str(cpuport)))
            == "libcpu/arm/cortex-m3/cpuport.c:46"
        )
        raw_parent = f"{build_src}/bsp/gdr-mps2-an385/../../src/scheduler.c"
        assert sources.display_path(raw_parent) == "src/scheduler.c"
    finally:
        sources.reset_source_caches()


def test_source_path_resolver_keeps_one_level_subdir_under_local_root():
    """A fallback root only one level below a local root stays relative to cwd."""
    resolver = SourcePathResolver(
        local_roots=("/workspace",),
        fallback_roots=("/workspace/src",),
    )

    assert resolver.resolve_path("/workspace/src/main.c") == "src/main.c"
    assert resolver.resolve_path("/workspace/src/core/sched.c") == "src/core/sched.c"
