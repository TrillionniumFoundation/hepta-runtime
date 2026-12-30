#!/bin/bash -p
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Emit a client fragment without reading or modifying a client configuration.
set -euo pipefail
export PATH=/usr/bin:/bin LC_ALL=C
[[ $# -le 1 ]] || exit 64
cd -P -- "$(dirname -- "$(realpath -e -- "$0")")"
[[ $PWD != *[[:cntrl:]]* ]] || exit 64
command_path=$PWD/hia-mcp
command_path=${command_path//\\/\\\\}
command_path=${command_path//\"/\\\"}
case "${1---json}" in
    --json) printf '{"mcpServers":{"hia":{"command":"%s","args":[]}}}\n' "$command_path" ;;
    --toml) printf '[mcp_servers.hia]\ncommand = "%s"\nargs = []\n' "$command_path" ;;
    *) echo 'usage: config.sh [--json|--toml]' >&2; exit 64 ;;
esac
