#!/usr/bin/env bash
# Run explicitly with bash in a trusted hepta-runtime checkout.
set -euo pipefail
umask 077
if [[ $# != 1 || ! -d $1 ]]; then
    printf 'usage: bash check.sh TRUSTED_HEPTA_ROOT\n' >&2
    exit 64
fi
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
for source in "$here"/*.mjs; do
    node --check "$source"
done
node --input-type=module -e '
  import {DatabaseSync} from "node:sqlite"
  const [major,minor]=process.versions.node.split(".").map(Number)
  if (process.platform!=="linux" || major<22 || (major===22 && minor<13)) throw Error("Linux Node 22.13+")
  const db=new DatabaseSync(":memory:")
  db.close()
'
node "$here/run.mjs" test "$1"
