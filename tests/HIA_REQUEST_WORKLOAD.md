# Timing a rewrite of the SDK request parser

This experiment changes the HIA code of a real MCP role. Both SDK
sessions are private. Use the same trusted checkout and cold build as
the [component tests](HIA_NATIVE_SDK.md). Keep the adjacent scripts,
context_decision.hepta and mcp_sdk_request_words.hepta.inc together.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_request_workload.py \
  "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat" \
  "$COLD/service/bootstrap/private/g3"
```

The caller replaces only the f7 and f8 definitions of the pinned
mcp_sdk_request.hepta source. The added branch uses HIA v9 little-endian
word operations when at least eight bytes remain at the requested
offset. Short ranges follow the prior sequence of byte operations,
including its partial-write behavior. Both versions must refuse
untagged recursion. The HIA selector and bounded assembler supply both
flat and ELF files. Their executable bytes must agree. The revised flat
image grows from 365,229 to 366,094 bytes. A size-only policy would
penalize this rewrite.

The real twelve-tool application fixture runs twice with separate
temporary stores. The parser on the first run is the original image.
After collecting all training timings and decisions, the second run
uses the revised in-memory parser for new messages. Each trace includes
initial protocol negotiation, imports, verification, emission, reads,
adoption, stale-state rejection and rollback. Both images must match
the observed 160-byte descriptor, full scratch digest and unchanged
input on every captured message before and after timing. The report
contains aggregate counts and timings. Request bodies stay in memory.

Timing covers request projection through ctypes with input buffers
already prepared, including zeroing the output and scratch. Each arm
cycles through the actual trace for 1,024 messages, rotating the start
between blocks. The twelve blocks alternate ABBA and BAAB. The
[HIA timing rule](HIA_CONTEXT_DECISION.md) consumes the paired totals.
Nineteen private image switches include a fresh mapping and complete
training-trace check. Each restoration also checks the full trace.
These costs represent the local adapter only.

The one-trace decision and the illustrative 100-million-message forecast
use the training wall time plus future reserve. The reverse comparison
swaps both implementations and the observed timing directions. Its
charge uses the same training cost for comparison. It does not repeat
the search. The holdout reports actual elapsed time for each image,
savings before charges, savings after incremental preparation, and
savings after the full training charge. Negative values indicate losses.
The held-out forecast uses the same frozen charge and new observations.
No positive timing result is required to pass. Repeated traffic from a
single fixture cannot establish a production distribution, a universal
speedup, formal equivalence or economic authorization.

## Recorded result

The [local run](hia_request_workload.json) used 24,576 projections per image in each phase.
The candidate grew from 365,229 to 366,094 bytes. Training saved 62,625,930 ns in aggregate.
The holdout lost 19,810,562 ns, about 0.65% of the original projection time.
The timing intervals crossed zero. Both decisions kept the baseline.
This comparison applies to the projection adapter and this trace only.

See the [helper model](HIA_REQUEST_WORD_PROOF.md) and [HIA source editing replay](HIA_REQUEST_EDIT.md).
The fresh SDK session after selection ran the baseline.
