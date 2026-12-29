# Native edit of a measured MCP request path

Run the [request workload](HIA_REQUEST_WORKLOAD.md) first. Keep its JSON
report and all adjacent scripts. Use the same trusted local inputs,
private build and Python environment.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_request_edit.py \
  "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat" \
  "$COLD/service/bootstrap/private/g3" "$WORKLOAD_REPORT"
```

The driver rebuilds the decision program, stream digest implementation
and HIA editor. It reconstructs short, sustained, reverse and holdout
decisions from the input report. It checks their ordered source and
image identities against the fixed two-version experiment. The private
adapter is responsible for keeping the report trustworthy. Matching
digests and arithmetic alone cannot attest to a timing source.

The editor receives HIAEDIT1, one unsigned little-endian decision word,
a 32-byte digest of the unmodified source followed by the replacement
definitions, and those same concatenated bytes. The digest comes from
the HIA stream implementation and is independently checked by hashlib.
The editor emits the exact original for zero, or replaces only f7 and
f8 for one. It checks the expected pair identity. It depends on the
adapter to calculate that identity over the bytes it supplies. The
Python driver independently pins each allowed resulting source before
any assembly.

The HIA selector and bounded assembler process both potential outcomes
and then both actual decision results. The parser image for the sustained
scenario is used in a new private SDK session. The other loaded images
remain unchanged. A rejection or identity difference ends this check
without changing installed software.

The new trace is split into discovery, artifact intake, reads, compiler
work and state transitions. Each category retains its own message mix.
The report includes twelve paired blocks, each with 128 invocations per
image. The third and tenth ordered paired savings divided by 128 form
the reported interval per message. Positive lower and negative upper
endpoints distinguish the directions. Intervals containing zero are
reported as mixed. These are descriptive comparisons. Replaying one
session cannot establish independent observations, representative
production demand, or simultaneous confidence across categories.
