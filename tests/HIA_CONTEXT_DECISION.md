# HIA timing decision experiment

[The SDK experiment](HIA_NATIVE_SDK_DECISION.md) records actual timing
samples and computes a conditional forecast in Python. The independent
[HIA program](context_decision.hepta) evaluates the same strict comparison
using only bounded unsigned arithmetic and counts of wins. It cannot
select an active image or alter the SDK's public cost policy.

Use the same isolated inputs as the SDK tests. The report path is optional.
Without it, the test runs the fixed 5,784 control cases. With a report,
first check its arithmetic using the SDK replay command.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_context_decision.py \
  "$ROOT" "$COLD/service/bootstrap/private/g3/flat" "$DECISION_REPORT"
```

The script pins the assembly v2 source and private G3 flat-profile agent,
assembles the program twice and checks the 6,066-byte result before
calling it through the project's image adapter. Python independently
sorts observations to verify the returned bit. No other author-supplied
programs or machine images enter the adapter. The fixture covers exact
break-even, both orderings, rank boundaries, incomplete timings, outer
integer bounds and all short frame lengths.

## Local binary input

All 90 words are unsigned little-endian integers of 64 bits. The first
four words are the eight bytes HIACTX01, measured wall nanoseconds,
forecast calls and a completion flag equal to 1. Nineteen pairs of
adoption and rollback durations follow. Each of twelve subsequent
blocks has four durations in the fixed order AB_A, AB_B, BA_A, BA_B.
The test adapter checks trial metadata and order before packing. This
frame alone cannot attest to the origin, accuracy or identity of any
observation.

Wall and history values must lie in 1 through 10^12 nanoseconds.
Forecast demand is between 1 and 10^9 calls. Each batch duration lies
between 1 and 4 * 10^9 nanoseconds. Measured wall time must exceed
the sum of these disjoint inner intervals. These limits keep both sides
of the strict comparison representable by u64. An invalid frame returns
length zero and leaves output untouched. Only length eight with the
word 1 signals that a rewrite may be worth considering. Every other
outcome retains the baseline.

## Rank equivalence

A block contributes a win when the total time saved over its 2,048
calls per image, multiplied by the forecast count, strictly exceeds
2,048 times the measured wall time and future reserve combined. Losses
saturate at zero before multiplication. The third-smallest saving
clears that threshold exactly when at least 10 of 12 blocks win. The
sixth-smallest saving in each order is positive exactly when at least
seven observations in that order are positive. This avoids sorting,
floating-point rounding and signed subtraction in the HIA program.

The signal concerns a hypothetical timing scenario. It cannot certify
the model's assumptions, future load or net gain. Even a positive signal
must leave the public decision at keep_baseline.
