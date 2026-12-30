#!/bin/bash -p
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Exercise the installed stdio process. Decode output to a hash pipe only.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C
[[ $# == 0 ]] || exit 64
cd -P -- "$(dirname -- "$(realpath -e -- "$0")")"
command -v jq >/dev/null && command -v basenc >/dev/null || {
    echo 'selftest requires jq and GNU basenc' >&2; exit 69;
}
coproc MCP { exec ./hia-mcp; }
pid=$MCP_PID
write_fd=${MCP[1]}
exec 8>&"$write_fd" 7<&"${MCP[0]}"
exec {write_fd}>&-
trap 'exec 8>&-; wait "$pid" || :' EXIT
id=0
call() {
    ((id+=1))
    printf '%s\n' "$1" >&8
    IFS= read -r -u 7 -t 145 reply
    printf '%s\n' "$reply" | jq -e --argjson id "$id" '
        .jsonrpc=="2.0" and .id==$id and .error==null and (.result | type=="object")' >/dev/null
}
call '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"hia-offline-check","version":"1"}}}'
printf '%s\n' "$reply" | jq -e '.result.protocolVersion=="2025-03-26"' >/dev/null
printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' >&8
call '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
printf '%s\n' "$reply" | jq -e '[.result.tools[].name]==["hia_inventory_describe","hia_inventory_assemble","hia_inventory_read"]' >/dev/null
call '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hia_inventory_describe","arguments":{}}}'
printf '%s\n' "$reply" | jq -e '.result.structuredContent | .status=="ready" and .max_page_bytes==32768 and (.examples|length)==8' >/dev/null

check_object() {
    local generation=$1 source=$2 mode=$3 size=$4 digest=$5
    local input offset=0 pages=0 hex='' part actual
    input=$(sha256sum -- "$source")
    input=${input%% *}
    call "$(jq -cn --argjson id "$((id+1))" --rawfile source "$source" --arg mode "$mode" '
        {jsonrpc:"2.0",id:$id,method:"tools/call",params:{name:"hia_inventory_assemble",
        arguments:({mode:$mode,source:$source} + if $mode=="core-exports" then
        {exports:["count"],max_bytes_per_buffer:65536} else {} end)}}')"
    while :; do
        part=$(printf '%s\n' "$reply" | jq -er --arg mode "$mode" --arg src "$input" --arg sha "$digest" \
          --argjson start "$offset" --argjson size "$size" --argjson gen "$generation" '
            .result as $r | $r.structuredContent as $p | ([$size, $start + 32768] | min) as $end |
            select($r.isError==false and ($r.content[0].text|fromjson)==$p and
                $p.status=="assembled" and $p.mode==$mode and $p.executed==false and
                $p.generation==$gen and $p.source_sha256==$src and $p.sha256==$sha and
                $p.total_bytes==$size and $p.offset==$start and
                $p.next_offset==(if $end==$size then null else $end end) and
                ($p.bytes_hex|length)==2*($end-$start)) | $p.bytes_hex')
        hex+=$part
        ((pages+=1))
        offset=$(("${#hex}"/2))
        [[ $offset -lt $size ]] || break
        call "$(jq -cn --argjson id "$((id+1))" --argjson offset "$offset" --argjson gen "$generation" \
          --arg sha "$digest" --arg src "$input" '
            {jsonrpc:"2.0",id:$id,method:"tools/call",params:{name:"hia_inventory_read",
            arguments:{offset:$offset,generation:$gen,sha256:$sha,source_sha256:$src}}}')"
    done
    actual=$(printf '%s' "$hex" | tr a-f A-F | basenc --base16 --decode | sha256sum)
    [[ ${actual%% *} == "$digest" ]]
    printf '%s  %s bytes  pages=%s  %s\n' "$source" "$size" "$pages" "$digest"
}
check_object 1 examples/shift.hepta elf 808 71480feab34cd2e7f3db96a1c085c6061adaaffb44c2f84ba9c27e7c66aaab8a
check_object 2 examples/count.json core-exports 896 d9d380ffba8bbdd64720c9f7c6a7860c988de73b00ad025326a35452962ada4b
check_object 3 examples/legacy_core.json core-elf 78568 c198dc4206c45c84ef270bd07b50b8a5f7e3b69fbc0d8132cb1680aa290059ee
exec 8>&-
trap - EXIT
wait "$pid"
printf '%s\n' 'HIA MCP offline check passed'
