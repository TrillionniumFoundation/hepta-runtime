# Fixed-volume parser comparison

Use the local setup from the [guarded ASCII scan](HIA_SCAN_WORKLOAD.md)
including Z3 4.15.4. Keep the prior measured
[scan report](hia_scan_workload.json) unmodified. Its SHA-256 is
`9f1291ae2233a4234084c1a226b21962471dddd83d120f3ea85a6f9df63be97c`.
That trial suggested an illustrative crossover at 553,542 projections.
This prompted a fixed 1,048,576 projections **per image** in a separate
run. Its duration can be several minutes. There is no early success
criterion or extension until a win.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_scan_horizon.py \
  "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat" \
  "$COLD/service/bootstrap/private/g3" tests/hia_scan_workload.json \
  > "$TRIAL/horizon.json" 2> "$TRIAL/horizon.progress"
"$PYTHON" -IB tests/check_hia_scan_horizon.py --replay "$TRIAL/horizon.json"
```

Keep the progress log, including on interruption. It records registration,
the private decision and timings after each complete block. An incomplete
run has no accepted result. Arithmetic replay needs only the standard
library and a completed JSON report. It cannot attest to the measurements.

## Fresh trial

A private child runs the existing packed-predicate checks, validates
the pinned original and four replacement functions, and uses the HIA
stream digest to check the source pair. A new HIA editor emits either
the original source or the four-function rewrite. The HIA selector
and bounded assembler rebuild flat and ELF versions. Untagged
recursion still has to be refused. Both sources must reproduce the
originally measured image identities.

A new SDK fixture supplies training traffic. Nineteen local mapping
changes and restorations plus twelve paired timing blocks precede the
decision. The HIA timing program receives the actual registered volume.
The HIA editor and assembler prepare the selected image again before
generating a new private holdout trace. The chosen image is used for
that trace. Both images are compared even when the signal retains the
original. All private mappings are restored.

The 32 holdout blocks alternate ABBA and BAAB. Each arm projects a
sequence of 16,384 real SDK messages. Every arm of the same block uses
the same sequence. The input trace cycles, with the starting offset
rotating between blocks. The 2,097,152 timed projections are repeated
uses of the held-out messages. They do not represent independent users
or entire application sessions. Each block rechecks complete output
descriptors and scratch digests on the full trace for both images.

## Accounting

The parent clock runs from child launch through exit and receipt of
the result. It includes setup, proof, training, reconstruction, both
private captures, mapping changes, all held-out calls, validation,
progress output, restoration and child teardown. Parent interpreter
startup and final reporting are outside it. Previous development and
the original pilot are separate experiments. This trial uses no model.

Let A and B denote total measured projection time for the original and
rewritten image. The fixed charge equals child wall time minus A and B.
Charging that remainder to the rewrite gives a comparison of A against
B plus the full fixed charge. All nested phases and both timed arms
are counted once. The report also lists a separate sensitivity result
with the additional historical switch reserve. It is excluded from the
observed full charge to keep hypothetical costs distinct.

Each prefix compares cumulative saving with the entire final fixed
charge. The first positive block and the first block remaining positive
through the end are reported at 32,768-call resolution per image.
They can both be absent. The paired interval uses ordered positions
10 and 23 of the 32 blocks. Under independent continuous identically
distributed block measurements its nominal median coverage is 97.99%.
The cycled trace and changing machine conditions limit that interpretation.
The experiment requires complete data and consistent accounting. A
loss, order effect or disagreement with the forecast must be retained.

This trial concerns one in-memory MCP role. Its result cannot authorize
production rollout or establish an overall SDK, Rust or C++ speedup.

## Recorded comparisons

Each measured run used the same fixed per-image count and a new private SDK fixture.
Times below are seconds. A shorter standalone pilot and the human or model development effort
are outside both measured windows. Both runs used the same host. Neither represents independent
customer traffic.

| Trial | A | B | Other experiment time | Net saving | First positive measured prefix |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Initial](hia_scan_horizon.json) | 119.868 | 97.069 | 17.807 | 4.993 | 819,200 |
| [Repeat](hia_scan_repeat.json) | 118.498 | 95.862 | 18.209 | 4.427 | 851,968 |

Both orders and all 32 paired blocks in each trial favored the rewrite before fixed costs.
The net savings after the trial charge were 4.17% and 3.74% of the baseline projection time.
Use --replay separately on both files. The [first progress log](hia_scan_horizon.progress)
and [repeat progress log](hia_scan_repeat.progress) preserve the order of registration,
selection and completed blocks. The pilot's threshold underestimates the measured crossover
when setup and qualification are charged in full.
