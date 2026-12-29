# Ask an agent tool to reproduce a complete HIA backend

The [small-source service](README.md) accepts up to 65,536 source bytes.
This optional [backend service](backend.py) allows a caller to select
one of five complete compiler recipes locally. It accepts no caller path,
source fragment, executable or shell command. The operator supplies trusted
tools and a matching checkout.

## Start

Use Linux x86-64, the Python 3.12 project environment and mcp 1.29.0.
Build the [standalone profile](https://github.com/TrillionniumFoundation/Hepta/blob/7abcf51df6f44c69162ec47deed9b46a14bf2865/examples/hia_selfhost_capacity/standalone/PROFILE.md)
and [dual tool](https://github.com/TrillionniumFoundation/Hepta/blob/7abcf51df6f44c69162ec47deed9b46a14bf2865/examples/hia_selfhost_capacity/standalone/DUAL.md).
Set H to the Hepta checkout with the matching verifier and source files,
P to the profile output directory and U to the dual output directory.
All paths below are absolute. Start in this service's directory.

```bash
set -euo pipefail
S="$H/examples/hia_selfhost_capacity/standalone"
args=(--hepta "$H" --standalone "$S" --profile "$P")
python3 -IB backend.py "${args[@]}" --transport mcp
```

Use `--transport json` instead for a line-oriented client. Begin with
`{"tool":"hia_backend_guide","arguments":{}}`. Keep the same process
for the rebuild and all reads.

1. Call `hia_backend_plan` with a recipe from the guide. Select
   `bootstrap`, `compiler`, `wide`, `full` or `both`. Check the expected
   source, Core and image identities. Full changes the emitter selection.
   Both keeps ordinary dispatch with large startup buffers. A program can
   observe the difference in buffer lengths.
2. Call `hia_backend_rebuild` with the recipe and plan_sha256.
   Wait for full output. A complete compiler rebuild may take minutes.
   The service compares HIA group boundaries and calls with a separate
   plan, submits every group to the public assembly and Core APIs, checks
   each original body and imported signature, and joins only the original
   functions. The complete bytes must equal a separate HIA reader and
   canonicalizer run and the recorded digest. The pinned HIA full
   assembler consumes those bytes. A successful rebuild replaces the one
   image held in memory. A refused request retains the last success.
3. Call `hia_backend_read` with plan_sha256, image_sha256 and a zero-based
   chunk index. Verify the index, offset, decoded length, chunk_sha256
   and eof. Concatenate in order and check both the total image size
   and the SHA-256 from the original plan. Chunks carry up to 49,152
   raw bytes. Restarting the process clears the staged image.

## Reproduce

```bash
for t in json mcp
do
    python3 -IB backend_trial.py "${args[@]}" --dual "$U" --transport "$t" | cmp - backend-trial.json
done
```

[The client](backend_trial.py) fetches chunks in reverse order, repeats
one read and compares each complete result with an independent build.
It verifies that restart clears the staged artifact, plans are
reproducible, and a refused rebuild does not replace the previous result.
The same [receipt](backend-trial.json) was reproduced separately on
Xeon and Ryzen using JSON and MCP. Each run uses two processes, 417
requests, 378 successes and 39 expected refusals.

| Recipe | Functions | Groups | Image bytes | Chunks |
|---|---:|---:|---:|---:|
| bootstrap | 126 | 2 | 628,752 | 13 |
| compiler | 951 | 9 | 4,221,311 | 86 |
| wide | 951 | 9 | 4,221,322 | 86 |
| full | 952 | 9 | 4,221,872 | 86 |
| both | 951 | 9 | 4,221,333 | 86 |

The service trusts the operator's Python environment, installed Hepta
package, local file custody and pinned HIA tools. Python performs source
assembly from fragments and checked body recomposition in this version.
A temporary private directory holds tool copies and the HIA partitioner.
The rebuilt images are never run, installed or deployed here. This
experiment supplies reproducible bytes. It does not provide a first seed,
a production installation or a proof of machine behavior.
