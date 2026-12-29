# Bound SDK comparison and HIA source replay

Use the private G3 build and Python environment from the
[SDK component tests](HIA_NATIVE_SDK.md). This replay uses the exact
[recorded decision](hia_native_sdk_decision.json) including its byte
format. A new timing run requires a fresh binding. A change in whitespace
alone changes the recorded digest. Keep the input file unmodified.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_context_replay.py \
  "$ROOT" "$COLD/service/bootstrap/private/g3" tests/hia_native_sdk_decision.json
```

## Fixed inputs and boundaries

The 149-request SDK trial has SHA-256
`3c12e9f5179ac9a517b0daa01d49c62aff11ce536a153a00760baaa22f4c9a23`.
Its 720-byte [timing frame](HIA_CONTEXT_DECISION.md) has digest
`51125fe81dba1a827978b7ede718347b449d7e3ff89e355286f151942addbf02`.

A private immutable byte string starts with HIABIND1. Its next seven
32-byte fields are the report digest, ordered SDK image digests A and B,
original frame digest, timing image digest and direct assembly source
digests A and B. The two source texts follow at byte offsets 232 and
7,547 with lengths 7,315 and 289. The complete digest is
`7775ace40a7b84f49a2d722d50136acfd59d4cb474691a776c69f1afce559789`.

The Python adapter holds these bytes, validates the trial, constructs
frames and compares HIA stream digests against hashlib. The HIA timing
program returns a bit. The HIA selector checks the binding digest and
bit, then returns a slice of the same immutable bytes. The G3 ELF agent
assembles that selected text. Python independently checks the exact
source slice, decision, object and behavior. GNU ld links only the
matched objects for the execution test. The binding is a fixed test
identity. The selector relies on the adapter to pair a genuine digest
and decision with the same input bytes. This provides no signature or
independent attestation of host measurements.

## Measured inputs and hypothetical changes

The paired lower order statistic is 137,786 ns over 2,048 calls. The
charge is 27,862,233,670 ns including the future reserve. The original
forecast is one billion calls. Only the cost or call count changes
between scenarios. Source bytes, measured timing rows, historical
adoption and rollback durations, and ordered image identities stay fixed.

| Added cost in ns | Forecast calls | Expected source | Expected direct object |
| ---: | ---: | --- | ---: |
| 0 | 1,000,000,000 | Rewrite | 808 bytes |
| 39,416,086,642 | 1,000,000,000 | Rewrite | 808 bytes |
| 39,416,086,643 | 1,000,000,000 | Original | 4,168 bytes |
| 0 | 414,133,907 | Original | 4,168 bytes |
| 0 | 414,133,908 | Rewrite | 808 bytes |
| 0 | 1 | Original | 4,168 bytes |

The one-nanosecond and one-call differences test strict integer boundary
handling. They do not indicate nanosecond measurement precision. The
extra costs and future demands are hypothetical. The SDK measured
shared-library fixtures. The direct objects use an explicit scalar export
and are separate artifacts. No direct-object speedup follows from the
SDK timings. Both outputs must still implement wrapping addition by seven
on all 256 byte inputs.

The test checks 101 selector refusals and an incomplete cost report.
No active installation or SDK slot changes. Public net-benefit adoption
remains refused.
