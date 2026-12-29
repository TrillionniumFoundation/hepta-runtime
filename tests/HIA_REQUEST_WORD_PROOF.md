# Request helper rewrite check

Run the [request workload](HIA_REQUEST_WORKLOAD.md) and keep its pinned
mcp_sdk_request_words.hepta.inc alongside this script. The proof check
only needs the original Hepta checkout and the project Python environment
with Z3 4.15.4.

```bash
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_request_word_proof.py "$ROOT"
```

This check reads both exact source bodies. The new fallback paths must
receive the same arguments as the old definitions and reproduce every
instruction after parameter renaming. This preserves partial stores
and the order of faults in the byte path under the local source model.

An independent interpreter builds bit-vector and byte-array formulas
for the new guard, old straight-line path and proposed word path.
Each helper requires both branches to be reachable. The guard must
match the full nonwrapping extent check using 65-bit arithmetic.
Whenever it holds, all eight individual accesses and the single word
access must be legal, and neither the returned value nor the resulting
memory may differ. A deliberate changed-return control must produce
a satisfiable difference. The script records each query digest and
the identity of the loaded project solver.

The model uses arbitrary uint64 lengths, offsets, stored values and a
single sequential buffer. It omits execution step budgets, concurrent
writes and generated machine behavior. This evidence cannot authorize
installation or establish that a different parser or compiler is safe.
