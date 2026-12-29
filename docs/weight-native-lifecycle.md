# Typed native lifecycle slice

`NativeOwnedSession` is a separate session implementation for administrator
selected HIA services and a fixed role profile. It does not import Torch or
represent HIA byte buffers as tensors. This commit supplies the typed API and
its portable qualification; the generic Dispatcher and Rust close fence need
the additional routing work described in `weight-native-lifecycle-integration.md`.

Before any owner or acquisition is created, open persists the complete role
plan and recovery bindings. Patch, quality and affine roles each obtain their
own fresh lease, even when roles share an image. A restored prior process may
observe and safely clean up its old plan; old descriptors do not grant new
execution permission. A new executable admission needs a new session/boot.

Probe receives the original transport request ID as a separate keyword,
commits intent and budget before native invocation, replays confirmed responses
without another call, and blocks all new work after an unfinished attempt.
Caller params cannot supply a replacement transport identity. Profile function
allowlists and source/artifact bindings bound the admitted work.

## Closing and recovery

- `close({})` persists the original close intent and retains the first ACK,
  including `closed:false`.
- `cleanup_status({close_intent_sha256})` only observes the original plan,
  intent and official owner snapshots. It does not release or rewrite ACKs.
- `resume_original_close({close_intent_sha256, attempt})` explicitly performs
  the next bounded safe cleanup attempt, retaining its own immutable receipt.
  Attempts 1 and 2 require the prior intent to exist.

None of these operations replays an unknown native invocation or infers its
termination from process death. Cleanup confirmation and the Runtime worker's
terminal state are separate facts.

## Completed evidence

The final frozen q4 run passed all 10 cases with no skip and no Torch import,
in 11.452 seconds. It uses real SQLite and official owned APIs, includes two
SIGKILL cases, and exercises actual compiled/evaluated HIA through two services
and three role leases. The three real native u8 probes are distinct from the
counted user-kernel fixture used by the other lifecycle cases. Duplicate probes
add zero native invocations.

The first full run had 9 passes and one read-only trace assertion failure
because the trace whitelist omitted ROLLBACK on rejected observation. Its
original logs remain. A later inspect metadata guard was corrected, and the
complete ten-case suite was rerun on the final source. The published summary
preserves each run rather than replacing early failures with the final result.

Run the portable entry against two explicit pinned source checkouts:

```sh
python -B workers/weight/qualify_native_lifecycle.py \
  --hepta-source /absolute/pinned/Hepta \
  --weight-runtime /absolute/pinned/hepta-runtime/workers/weight \
  --output /absolute/new/private/qualification
```

The Hepta source must include the qualified `observe` and `close_existing`
APIs. Its module identity and the exact Runtime source identities are recorded
in `weight-native-lifecycle-qualification.json`. The original Rust close patch
and its 28-test result remain a separate qualification. This slice establishes
neither full resident dispatch nor eta=1/READ-bias quality admission, joint
root/continuation publication, population improvement, or live model benefit.
