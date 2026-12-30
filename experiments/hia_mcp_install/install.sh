#!/bin/bash -p
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Copy only the checked release files. Never copy scratch state.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C
[[ $# == 1 && -n $1 && $1 != *[[:cntrl:]]* ]] || {
    echo 'usage: bash install.sh NEW_DIRECTORY' >&2; exit 64;
}
parent=$(realpath -e -- "$(dirname -- "$1")")
name=$(basename -- "$1")
[[ -d "$parent" && $parent != *[[:cntrl:]]* && $name != . && $name != .. && $name != / ]] || exit 64
destination=$parent/$name
[[ ! -e "$destination" && ! -L "$destination" ]] || {
    echo 'destination exists, choose a new directory' >&2; exit 73;
}
cd -P -- "$(dirname -- "$(realpath -e -- "$0")")"
[[ $(uname -sm) == "Linux x86_64" && -x /usr/bin/prlimit && -x /usr/bin/flock ]] || {
    echo 'requires Linux x86-64, util-linux prlimit and flock' >&2; exit 69;
}
sha256sum --quiet --strict --check SHA256SUMS >&2
stage=$(mktemp -d -- "$parent/.hia-mcp.XXXXXXXX")
cleanup() {
    if [[ -n $stage && -d $stage ]]; then
        chmod u+w -- "$stage/session" "$stage/session/bin" 2>/dev/null || :
        rm -rf -- "$stage"
    fi
}
trap cleanup EXIT
mkdir -m 700 -- "$stage"/{examples,session,session/bin,session/scratch}
install -m 500 -- install.sh config.sh hia-mcp selftest.sh "$stage/"
install -m 400 -- README.md LICENSES.txt SHA256SUMS client.example.json "$stage/"
install -m 400 -- examples/{shift.hepta,count.json,legacy_core.json} "$stage/examples/"
install -m 500 -- session/server "$stage/session/"
install -m 400 -- session/bin/{commands.sha256,extra.sha256} "$stage/session/bin/"
install -m 500 -- session/bin/{admit,admit4,emit,frontend,gate,hia-json-core,hia-x64,normalize,render,render-flat,version} "$stage/session/bin/"
chmod 500 -- "$stage/session/bin" "$stage/session" "$stage/examples"
(cd -P -- "$stage" && sha256sum --quiet --strict --check SHA256SUMS >&2)
mv -Tn -- "$stage" "$destination"
[[ ! -d $stage ]] || exit 73
stage=''
exec "$destination/config.sh" --json
