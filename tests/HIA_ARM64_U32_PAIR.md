# Independent ARM64 u32 object check

This observer runs a separate workload on a fresh controller state directory and
a new remote state directory for each target. It never recovers a previous test.
Keep all existing owners, idempotency keys, campaign labels, unknown requests,
reports and leases untouched. In particular, an observed object here cannot
resolve another request or certify the lifecycle of any older campaign.

Use the [two-host preparation](HIA_ARM64_HOST_PAIR.md) for the pinned Hepta,
Runtime, template, measured binary digest, six host images and installation
calibration. Keep the same source checkout and existing authorized SSH route.
Choose a fresh campaign label and new absolute paths for SESSION and TRIAL per
target. Use TARGET=android or TARGET=macos. Run from the Runtime checkout.

```bash
set -eu
umask 077
python3 -IB tests/test_hia_arm64_u32_pair.py -v
python3 -IB tests/hia_arm64_pair_inputs.py prepare \
  --template "$TEMPLATE" --calibration "$CALIBRATION" --expected "$BINDING" \
  --source "$REMOTE_SOURCE" --remote "$SESSION" --target "$TARGET" \
  --output "$TRIAL"
python3 -IB tests/hia_arm64_u32_pair.py \
  --runtime "$RUNTIME" --runtime-sha256 "$RUNTIME_SHA" \
  --hepta "$LOCAL_SOURCE" --hepta-revision a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b \
  --config "$TRIAL/qa.json" --output "$TRIAL/qualified" \
  --remote-root "$SESSION" --campaign "$LABEL" --mode arm64 --group "${TARGET}-u32"
```

The Android group emits the add and multiply objects. The macOS group emits
the multiply object. The 15 cases of each fixture appear in reverse order
with zero warmup and two repetitions in the workload description. No target
code runs. Every request belongs to a new operation. The observer verifies
the frozen ARM and lifecycle drivers and adds the [bounded stdout check](HIA_CROSS_HOST_STDOUT.md).

Expect 36 distinct owners on Android and 21 on macOS, with identical responses
after controller restart. Require all five checks, normal exits and stdout EOF
on both sessions, no pending bytes, unchanged provenance and matching object,
text and canonical Core digests against the independent local check. Keep
installation paths and owner reports private. A failure or an unobserved
terminal state remains unresolved. Never create a replacement operation to
infer an earlier outcome.
