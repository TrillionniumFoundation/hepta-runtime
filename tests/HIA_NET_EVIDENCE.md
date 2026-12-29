# Two-trial HIA accounting replay

This check reads the exact [first](hia_scan_horizon.json) and
[repeat](hia_scan_repeat.json) observations from the
[request projection comparison](HIA_SCAN_HORIZON.md). Each trial cycled
44 held-out SDK messages through the original and edited parser on one
host. The data concern this projection and two independently timed child
windows on that host. They give no production adoption authority or
end-to-end SDK speed claim.

## Run

Use the same trusted Hepta checkout and private build paths. This test
needs `G3/flat` and `DIRECT/sha256_stream.raw`. It neither launches the
benchmark nor opens a service or database.

```sh
python3 -IB tests/check_hia_net_evidence.py "$ROOT" "$DIRECT" "$G3"
python3 -IB tests/check_hia_net_evidence.py --counterfactual "$ROOT" "$DIRECT" "$G3"
```

Keep the two JSON outputs separate. The first command uses recorded time
only. The second adds a deliberately hypothetical charge to each original
window. The second output has a different schema and cannot be used as
a measured cost record.

## Evidence and decision

The first check runs before the driver reads either report. A forecast of
1,048,576 calls with no history must retain the baseline. The driver then
pins the original report bytes, gets their digests from the native HIA
streaming SHA-256 image and independently verifies the digests in Python.
The native reader receives the same bytes with no JSON reserialization.
Its exact-layout reader is for these pinned reports only.

The HIA program checks both program identities, alternating arm order,
all 256 timed arms across both trials, the twelve training blocks and
nineteen switch pairs within each trial, capture counts, the private
restore and the original eight phase intervals. It verifies that nested
measurements fit within the enclosing phases. It reconstructs the fixed
bill in two ways, using integer nanoseconds.

1. Subtract the two timed arms' full totals from the complete child wall.
2. Sum the seven other phases, the untimed part of the held-out phase
   and time outside the eight named phases.

Both totals must agree exactly. Training, private mapping, qualification,
startup, checks and restoration are charged through those intervals. An
additional historical reserve would double count costs here. Every prefix
carries its own trial's full fixed charge. No prefix receives a prorated
discount. The HIA output supplies the two actual prefix totals and the
fixed costs for independent reconciliation.

| Input or signal | Code | Meaning |
| --- | --- | --- |
| No prior pair | 1 | Retain before taking history into account |
| Measured prefix | 2 | At least one trial has not cleared its full charge |
| Measured prefix | 3 | Both trials show a strictly positive result at this endpoint |
| Hypothetical fee | 4 | At least one adjusted result would be zero or negative |
| Hypothetical fee | 5 | Both adjusted results would remain positive |
| Full external accounting required | 6 | Retain because the records lack that evidence |
| Unmeasured prefix | 7 | Retain without interpolating or extrapolating |

The 32 measured endpoints are separated by 32,768 calls per image.
Malformed or incomplete packets produce no decision bytes. The driver
tests 23 refusal cases. Code 3 is a retrospective observation on the
measured windows. The parent process, earlier design and pilot work,
human and model costs and the new reader run are outside those windows.
The reader's own wall time is reported separately. Strict full-cost
selection stays closed.

## Results recoverable from the original timings

| Trial | Gross saving in ns | Fixed charge in ns | Net saving in ns | First positive endpoint |
| --- | ---: | ---: | ---: | ---: |
| First | 22,799,576,796 | 17,806,818,753 | 4,992,758,043 | 819,200 |
| Repeat | 22,635,440,201 | 18,208,578,133 | 4,426,862,068 | 851,968 |

At 819,200 calls the first trial is positive by 57,069,038 ns and the
repeat remains negative by 535,084,313 ns. Both are positive at 851,968
calls. The shorter pilot estimate of 553,542 is outside this endpoint
grid. The reader returns code 7 for it.

The separate counterfactual command explores a boundary. Adding
4,426,862,067 ns per trial would leave one nanosecond on the repeat.
One more nanosecond would yield equality and code 4. Neither added amount
was incurred or measured in the recorded trials.
