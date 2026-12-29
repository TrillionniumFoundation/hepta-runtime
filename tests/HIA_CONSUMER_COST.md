# Observed consumer costs

This replay uses the exact [consumer trial](hia_native_sdk_consumers.json)
and checks that its two artifact identities match the earlier
[forecast experiment](hia_native_sdk_decision.json). The forecast
supplies identities only. No expected call count enters the arithmetic.

```bash
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_consumer_cost.py \
  "$ROOT" "$COLD/service/bootstrap/private/g3/flat" \
  tests/hia_native_sdk_consumers.json tests/hia_native_sdk_decision.json
```

The HIA program reads the overall wall time, observed update and rollback
times and sixteen balanced blocks of four calls each. Each image ran 32
times. The rewrite had lower call time in 15 of 16 blocks. The fourth
and thirteenth sorted block savings per call were 2,949,468.5 and
5,399,859.5 ns. These describe this sample only.

| Cost scope | Observed residual |
| --- | ---: |
| Calls alone | +96,624,656 ns |
| Calls and update only | +22,511,557 ns |
| Calls, update and rollback | -26,813,720 ns |
| Calls and all remaining trial wall time | -4,903,424,413 ns |

Each row starts from the same raw difference. They are alternative
accounting scopes. The update-only row deliberately omits the rollback
that actually occurred. The last row includes update, rollback, setup,
validation and cleanup exactly once. A faster call in this sample
therefore supplies no evidence of a net gain over the entire trial.
The script checks 340 additional arithmetic controls, including 207
invalid frames. No live slot is accessed.
