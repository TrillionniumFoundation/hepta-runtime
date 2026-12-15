# Indexed Worker entry candidate

The JSON framer accepts up to 64 MiB of request bytes. Its HSRQ output includes
a 128-byte header in addition to the decoded body and optional expected digest.
The frozen indexed stage and its observer both imposed a 16 MiB frame limit.
For three of the four captured boundary requests that prevented the original
semantic error from reaching the caller.

This candidate admits frames through 67,108,992 bytes. The observer still
checks output and workspace sizes independently. The native image differs
from the frozen linked image at just offsets 17163 and 17166. Both the HIA
source edit and its matching pseudocode are generated outside the package.
The frozen manifest, the deployed Worker and production loader are unchanged.

## Reproduce on Linux x86-64

Use the checkout and development compiler specified in
[the indexed stage instructions](../stage1_indexed/README.md).
Set HEPTA09 to Hepta commit `09b54a915d22d268cb8912600b91783923da9c87`
and DEVELOPMENT_B3 to the raw compiler image with SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.
Run from this directory with a fresh output path.

```sh
set -eu
work=$(mktemp -d)
python3 -I -B build.py --hepta "$HEPTA09" --compiler "$DEVELOPMENT_B3" --output "$work/candidate"
python3 -I -B verify.py --candidate "$work/candidate"
```

The verifier replays all 70 captured stage-one inputs and compares the status,
full output and complete workspace byte for byte. It then runs four raw JSON
requests through the pinned native framer, checks each HSRQ digest and compares
the semantic errors against captured Rust results. Finally it tries lengths
one below, equal to and one above each entry bound. The largest case must
stop in the observer before invoking the native image. These checks include
79 stage calls and four framer calls. They cover this entry point only and
make no claim about fresh Rust execution or unrestricted application inputs.
