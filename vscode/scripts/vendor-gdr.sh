#!/usr/bin/env bash
# Bundle the GDR runtime into this extension.
#
# The extension reads responses from the runtime bundled under resources/gdr.
# VERSION records the runtime version and JSON schema version. The extension
# rejects an incompatible JSON schema version.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vscode_dir="$(cd "$script_dir/.." && pwd)"
repo_root="$(cd "$vscode_dir/.." && pwd)"
destination="${1:-$vscode_dir/resources/gdr}"

src_dir="$repo_root/src"

if [[ ! -f "$src_dir/gdr.py" ]]; then
    echo "vendor-gdr: $repo_root is not a GDR checkout (src/gdr.py is missing)" >&2
    exit 1
fi

runtime_paths=(gdr.py core rtthread freertos)
for path in "${runtime_paths[@]}"; do
    if [[ ! -e "$src_dir/$path" ]]; then
        echo "vendor-gdr: required runtime path is missing: src/$path" >&2
        exit 1
    fi
done
if [[ ! -e "$repo_root/LICENSE" ]]; then
    echo "vendor-gdr: required runtime path is missing: LICENSE" >&2
    exit 1
fi

version="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$src_dir/core/__init__.py")"
schema="$(sed -n 's/^GDR_API_SCHEMA_VERSION = \([0-9][0-9]*\)$/\1/p' "$src_dir/core/constants.py")"
if [[ -z "$version" || -z "$schema" ]]; then
    echo "vendor-gdr: could not read the runtime version or the JSON schema version" >&2
    exit 1
fi

rm -rf "$destination"
mkdir -p "$destination"
for path in "${runtime_paths[@]}"; do
    cp -R "$src_dir/$path" "$destination/"
done
cp "$repo_root/LICENSE" "$destination/"
# NOTE: byte-compiled caches are host- and interpreter-specific; shipping one
# could shadow a stale module inside GDB's own interpreter.
find "$destination" -name '__pycache__' -type d -prune -exec rm -rf {} +

printf '{"version": "%s", "schema_version": %s}\n' "$version" "$schema" >"$destination/VERSION"
echo "vendor-gdr: bundled GDR $version (JSON schema $schema) into $destination"
