# Private SDK cost and timing experiment

Run the [existing SDK checks](HIA_NATIVE_SDK.md) first. Use the same
trusted inputs and an empty private trial directory. The measurement
script requires its sibling check_hia_native_sdk_loop.py. The arithmetic
replay uses only the Python standard library.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_native_sdk_decision.py \
  "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat" > "$TRIAL/decision.json"
"$PYTHON" -IB tests/check_hia_native_sdk_decision.py --replay "$TRIAL/decision.json"
```

Replay checks the arithmetic on the supplied measurements and executes
eight deterministic decision controls. The original run is necessary to
observe the two machine images and the actual adoption, rollback and
refusal. Keep the raw report to distinguish repeated trials on the same
machine.

## Measurement and decision

* The experiment checks both directions of the fixed unsigned-byte
  rewrite across all 256 inputs. A denotes the original and B the rewrite.
  Both directions require their own semantic and encoding receipts.
* The first private context follows an artifact-size objective. It
  creates a temporary slot and restores A. Nineteen further updates from
  A to B and back measure the existing-slot adoption and rollback path.
  The first empty-slot operation is reported separately. The maximum
  observed client times are empirical and cannot guarantee future
  latency. The experiment reserves twice their sum for one possible
  future adoption and rollback. This multiplier is a policy assumption.
* A new context freezes a strict net-benefit policy. It uses the same
  artifact hashes. A null baseline in both contexts allows paired runs
  in either order. Every evaluation checks its own concrete baseline.
  The observed SDK outcome refers to bytes. Separate timings record
  ctypes calls including FFI overhead, excluding subprocess startup.
* Each of twelve blocks contains two evaluations. AB and BA alternate
  as the first pair. Each image sees eight specified input values with
  16 warmups and 128 timed calls per value in each evaluation. The
  paired saving is the sum of the two original durations minus the two
  rewrite durations, divided by 2,048 calls per image in a block.
* The third and tenth sorted block savings define a two-sided sign
  interval for the median block saving per call. Its nominal coverage
  is 3,938 / 4,096 or 96.14 percent under independent, identically
  distributed continuous observations. Serial dependence, changing CPU
  frequency or workload drift can invalidate that interpretation. It
  gives no bound on the mean or future total. Each order must also
  show positive savings at its lower middle observation.
* The experimental time charge includes elapsed wall time from main
  entry through cleanup, including calibration, discovery, generation,
  failed adoption and all measurements. The future reserve is added
  once. Nested timings are never added again. Interpreter startup,
  development effort, reporting and unknown future workload changes
  are outside the experiment. The deterministic fixture invokes no model.
* The hypothetical demand is one billion calls with the measured input
  mix. Missing costs or demand, incomplete history, inconsistent order,
  a nonpositive interval floor or failure to recover the charge retain
  the baseline. Only a strictly positive conditional estimate yields a
  signal to consider the rewrite. The one-call scenario and the exact
  break-even arithmetic control must retain the baseline.

The current public policy always remains in force. The strict adoption
must return E_HIA_COST_INCOMPLETE with the private baseline unchanged,
including when a conditional estimate is positive. The experiment
does not activate a Worker, start a server or modify an installation.
