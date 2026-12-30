#!/bin/bash
# Rebuild a relocatable, local one-user MCP kit. No accounts or model access.
set -euo pipefail
export PATH=/usr/bin:/bin LC_ALL=C
umask 077
[[ $# == 4 ]] || { echo "usage: kit.sh HEPTA LOCAL_BRIDGE HIA_DISPATCH NEW_DIR" >&2; exit 64; }
here=$(dirname "$(realpath -e -- "$0")")
engine=$(realpath -e -- "$1")
bridge=$(realpath -e -- "$2")
image=$(realpath -e -- "$3")
mkdir -m700 -- "$4"
cd -- "$4"
name=hia-teach-mcp-linux-x86_64
python3 -IBS "$here/install.py" --root "$engine" --bridge "$bridge" --assembler "$image" --out "$name" > local.json
install -m400 "$here/USAGE.md" "$name/"
(
    cd -- "$name"
    find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
    sha256sum --strict --quiet -c SHA256SUMS
    python3 -IBS agent.py guide > /dev/null
)
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu -cf - "$name" |
    xz -6 --threads=1 --check=crc64 > "$name.tar.xz"
sha256sum "$name.tar.xz"
