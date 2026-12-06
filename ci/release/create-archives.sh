#!/usr/bin/env bash
# Create runtime archives from an exact Git reference.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <release-tag> [output-directory]" >&2
    exit 2
fi

release_tag="$1"
shift
if [[ ! "$release_tag" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]]; then
    echo "release tag may contain only letters, digits, '.', '_', and '-'" >&2
    exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../.." && pwd)"
output_dir="dist"
if [[ $# -gt 0 && "$1" != --* ]]; then
    output_dir="$1"
    shift
fi
if [[ $# -gt 0 ]]; then
    echo "unknown option: $1" >&2
    exit 2
fi

if [[ "$output_dir" != /* ]]; then
    output_dir="$repo_root/$output_dir"
fi

# NOTE: concurrent branch+tag pushes can leave a shallow/cached clone without
# the pushed tag ref locally; fetch the exact tag on demand before resolving it.
if ! git -C "$repo_root" rev-parse --verify "${release_tag}^{commit}" >/dev/null 2>&1; then
    git -C "$repo_root" fetch --force origin \
        "refs/tags/${release_tag}:refs/tags/${release_tag}"
fi
commit="$(git -C "$repo_root" rev-parse --verify "${release_tag}^{commit}")"
archive_paths=(LICENSE src/gdr.py src/core src/rtthread src/freertos)
for source_path in "${archive_paths[@]}"; do
    if ! git -C "$repo_root" cat-file -e "${commit}:${source_path}"; then
        echo "release reference is missing required runtime path: $source_path" >&2
        exit 1
    fi
done

archive_stem="gdr"
versioned_tarball="$output_dir/${archive_stem}-${release_tag}.tar.gz"
versioned_zipfile="$output_dir/${archive_stem}-${release_tag}.zip"
latest_tarball="$output_dir/${archive_stem}-latest.tar.gz"
latest_zipfile="$output_dir/${archive_stem}-latest.zip"

mkdir -p "$output_dir"
for archive in "$versioned_tarball" "$versioned_zipfile" "$latest_tarball" "$latest_zipfile"; do
    if [[ -e "$archive" ]]; then
        echo "refusing to overwrite existing archive: $archive" >&2
        exit 1
    fi
done

# NOTE: one runtime archive keeps all supported adapters available to users
# without exposing CI, tests, fixtures, or other repository-only files.
# Strip the repo's `src/` container prefix so release archives retain `gdr/gdr.py`
# and `gdr/<pkg>/...` at archive root, using Python stdlib so minimal release
# containers need no external `zip` binary.
python3 - "$repo_root" "$commit" "$archive_stem" "$versioned_tarball" "$versioned_zipfile" "${archive_paths[@]}" <<'PY'
import copy
import datetime
import io
import stat
import subprocess
import sys
import tarfile
import zipfile

repo_root, commit, stem, tarball_path, zipfile_path, *paths = sys.argv[1:]
proc = subprocess.run(
    ["git", "-C", repo_root, "archive", "--format=tar", commit, *paths],
    check=True,
    stdout=subprocess.PIPE,
)

with (
    tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as src_tar,
    tarfile.open(tarball_path, "w:gz") as out_tar,
    zipfile.ZipFile(zipfile_path, "w", compression=zipfile.ZIP_DEFLATED) as out_zip,
):
    for member in src_tar.getmembers():
        if member.type == tarfile.XGLTYPE:
            continue
        rel = member.name.lstrip("./")
        if rel in ("src", "src/"):
            continue
        if rel.startswith("src/"):
            rel = rel[len("src/") :]
        archived_name = f"{stem}/{rel}"
        if member.isdir() and not archived_name.endswith("/"):
            archived_name += "/"

        tar_item = copy.copy(member)
        tar_item.name = archived_name.rstrip("/") if not member.isdir() else archived_name
        fileobj = src_tar.extractfile(member) if member.isreg() else None
        payload = fileobj.read() if fileobj is not None else b""
        if member.isreg():
            tar_item.size = len(payload)
            out_tar.addfile(tar_item, io.BytesIO(payload))
        else:
            out_tar.addfile(tar_item)

        dt = datetime.datetime.fromtimestamp(
            member.mtime, tz=datetime.timezone.utc
        )
        date_time = max((1980, 1, 1, 0, 0, 0), dt.timetuple()[:6])
        if member.isdir():
            zinfo = zipfile.ZipInfo(archived_name, date_time=date_time)
            zinfo.external_attr = (stat.S_IFDIR | (member.mode & 0o777)) << 16 | 0x10
            out_zip.writestr(zinfo, b"")
        elif member.issym():
            zinfo = zipfile.ZipInfo(archived_name, date_time=date_time)
            zinfo.create_system = 3
            zinfo.external_attr = (stat.S_IFLNK | 0o777) << 16
            out_zip.writestr(zinfo, member.linkname.encode("utf-8"))
        elif member.isreg():
            zinfo = zipfile.ZipInfo(archived_name, date_time=date_time)
            zinfo.create_system = 3
            zinfo.external_attr = (stat.S_IFREG | (member.mode & 0o777)) << 16
            out_zip.writestr(zinfo, payload)
PY
cp "$versioned_tarball" "$latest_tarball"
cp "$versioned_zipfile" "$latest_zipfile"

printf 'created %s\ncreated %s\ncreated %s\ncreated %s\n' \
    "$versioned_tarball" "$versioned_zipfile" "$latest_tarball" "$latest_zipfile"
