# A necessary restriction on all-cost-preserving edits

This result applies only to the new fixed-reference cost-only NDU contract: unit
discount, separately rounded nonnegative Q32 edge fees, realized terminal
utility in `{-1,0,1}`, clipping to `[-1,1]`, and an additional cost `C` that never
enters the native State, features, legality or environment law. It is not a
theorem about discounted production NDU or market profit.

Fix one native State and one common admissible environment law. Suppose the
baseline immediately submits, with correct-decision probability `p > 0`.
Suppose a proposed continuing action pays at least `f_min > 0` on **every**
possible first-step branch. Its later fees are nonnegative. For every

`C in [max(0, 2 - f_min), 2)`,

the candidate has already accumulated at least two utility units after its
first edge. Even a subsequent correct decision has clipped value `-1`.
Every other terminal outcome also has value `-1`, independently of how useful
the later observation or policy would otherwise be. In contrast, the old
immediate submission has value

`V_old(C) = -1 + p * (2 - C) > -1`.

Therefore `V_new(C) - V_old(C) = -p * (2 - C) < 0`. Such a change cannot preserve
value for every nonnegative additional cost. A positive certified lower bound
on `p` proves the rejection uniformly over the admitted probability enclosure.
This is a necessary restriction on this class of action changes, not a complete
characterization of all possible all-cost-safe policies or weight edits.

## Actual frozen joint91 witness

The complete original 64-TRAIN qualification used the same joint91 candidate
`1baf14262fae5adb2bfdbfe4e8dca6332492b644612ac4f97cf29fd1b6ed1ead`
against the true trained checkpoint
`608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937`.
The first counterexample in the predeclared world/state order is world ordinal
1, native State 216: `SUBMIT0` becomes `WAIT`.

Each of its three actual first-edge F64 fee words is `a09999999999893f` in
little-endian notation. That is the exact rational
`225179981368525 / 18014398509481984`, approximately
`0.012500000000000011`. Each fee separately rounds ties-to-even to Q32 raw
`53687091`. With `S = 2^32`, take the actual breakpoint

`C_raw = 2*S - 53687091 = 8536247501`.

The correctness-probability enclosure for the old `SUBMIT0` is approximately
`[0.6709512574785657, 0.6709512574795609]`. At that cost the candidate's value is
exactly `-1`; the old value is enclosed by
`[-0.9916131093127614, -0.9916131093127489]`. The exact certified difference is
enclosed by `[-0.008386890687250907, -0.008386890687238465]`.

`verify_first_counterexample.py` independently decodes the exact F64 words,
rounds each fee using integer arithmetic, and recomputes these rational value
bounds. It requires exact equality with the original native witness and makes
no forward call. Its input is the archived
`FIRST_COUNTEREXAMPLE_INPUT.json`, SHA256
`0d018a2c8724457532335aef48134861d4aaf27d2f9f4f325a4172f58c12d343`.

The archived action cross-tab contains 28 terminal-to-continuation changes.
That count alone is not a certificate for all 28: applying this necessary
condition to any other row still requires checking that row's probability and
positive fee premises. The full native all-C run separately found 229 negative
common breakpoints across 35 worlds, with zero unresolved breakpoints. Its
positive C=0 mean does not remove these counterexamples.
