# Guarded ASCII scan experiment

Use the private build and local environment from the
[request workload](HIA_REQUEST_WORKLOAD.md). This trial uses the original
parser as its baseline. The first little-endian helper experiment remains
separate. Keep the earlier workload, request-edit, SDK loop and timing
scripts together with context_decision.hepta and mcp_sdk_request_ascii.hepta.inc.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
for mode in proof run
do
    if [ "$mode" = proof ]
    then
        set -- --prove "$ROOT"
    else
        set -- "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat" \
            "$COLD/service/bootstrap/private/g3"
    fi
    env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
      LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_scan_workload.py "$@"
done
```

## Candidate source

The caller supplies four HIA replacement functions for mcp_sdk_request.
They preserve the original function signatures. The f3 whitespace loop
returns immediately on bytes greater than 32. Functions f22, f28 and
f37 check eight bytes at once in strings. The wide path admits only
bytes 32 through 127 excluding quotation marks and backslashes.
The scalar path still handles escapes, non-ASCII characters, short
tails and control bytes. The f37 key decoder also checks the remaining
space within its 96-byte destination.

The proof command requires the project's Z3 4.15.4 environment. It
extracts the three packed predicates directly from the resulting HIA,
requires identical expressions, and compares their meaning against
eight independent byte conditions over all uint64 values. Separate
lemmas check the position and output bounds under their stated guards.
The proof covers the packed predicate and explicit arithmetic side
conditions. It does not establish complete parser equivalence, decoder
control flow, instruction-count budgets or native refinement.

## Measurement scope

Both versions use the same recursion profile, selector, assembler and
application fixture. The independent HIA source execution produces
365,229 and 368,086 flat bytes. A larger binary may still reduce
processing time. Training and holdout runs use different private
SDK stores. Both require exact agreement on descriptors, input and
scratch for all observed protocol messages. One-trace, sustained,
reverse and holdout decisions follow the same timing rules as the
earlier experiment. Category comparisons use the holdout traffic as
described in [the edit trial](HIA_REQUEST_EDIT.md). Include losses and
mixed results when interpreting the observations. The test never
changes an installation or authorizes a rollout.

## First recorded trial

* [Predicate and extent checks](hia_scan_proof.json) include three unsatisfiable discrepancy queries, two reachable branches and one refuted change.
* [Recorded measurements](hia_scan_workload.json) include 24,576 holdout projections per image. Their totals were 2,599,399,533 ns for the original and 2,087,656,137 ns for the rewrite, a reduction of 19.69%. Discovery was mixed. Four other category intervals favored the rewrite.
* Measured savings were 511,743,396 ns before costs, 33,253,990 ns after incremental preparation and −10,626,890,194 ns after the entire training charge plus reserve. These are alternative accounts of the same trial. The 100 million message scenario remains hypothetical.
